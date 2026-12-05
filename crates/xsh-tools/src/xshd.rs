//! xshd: the xsh server. See docs/XSH.md.
mod common;

use common::{fail, home, keygen, load_identity, random, read_message, write_message, Link, PORT};
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xsh::handshake::REFUSED_UNKNOWN_KEY;
use xsh::keys::parse_fingerprint;
use xsh::{Fingerprint, Frame, Identity, Kind, ServerHandshake};

const HELP: &str = "xshd: the xsh server

  xshd keygen                 make this server's identity and show its fingerprint
  xshd fingerprint            show the fingerprint again
  xshd [options]              serve

  --listen ADDRESS:PORT       where to listen (default 0.0.0.0:9022)
  --identity FILE             this server's identity (default ~/.xsh/server_identity)
  --authorized FILE           who may connect (default ~/.xsh/authorized)

The authorized file holds one client fingerprint per line, as `xsh fingerprint`
prints it on the client, with an optional note after it. A client gets a shell as
the user xshd runs as.";

/// A running program on one stream.
struct Running {
    input: Option<Box<dyn Write + Send>>,
    terminal: Option<Box<dyn MasterPty + Send>>,
    killer: Box<dyn FnMut() + Send>,
}

fn allowed(file: &Path, who: &Fingerprint) -> bool {
    let Ok(text) = std::fs::read_to_string(file) else { return false };
    text.lines().filter_map(|l| parse_fingerprint(l.split_whitespace().next()?)).any(|fp| &fp == who)
}

fn pump(mut from: impl Read, link: &Link, stream: u32, lane: u8) {
    let mut buf = vec![0u8; common::CHUNK];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if link.send_data(stream, lane, &buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
}

fn run_command(link: &Arc<Link>, stream: u32, line: &str) -> Result<Running, String> {
    let mut command = if cfg!(windows) { Command::new("cmd") } else { Command::new("/bin/sh") };
    command.arg(if cfg!(windows) { "/C" } else { "-c" }).arg(line);
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    let input = child.stdin.take().map(|i| Box::new(i) as Box<dyn Write + Send>);
    let (out, err) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
    let child = Arc::new(Mutex::new(child));
    let (l1, l2) = (link.clone(), link.clone());
    let errors = std::thread::spawn(move || pump(err, &l1, stream, 1));
    let waiting = child.clone();
    std::thread::spawn(move || {
        pump(out, &l2, stream, 0);
        let _ = errors.join();
        let status = loop {
            match waiting.lock().unwrap().try_wait() {
                Ok(Some(status)) => break status.code().unwrap_or(-1),
                Ok(None) => {}
                Err(_) => break -1,
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let _ = l2.send(&[Frame::Exit { stream, status }]);
    });
    Ok(Running { input, terminal: None, killer: Box::new(move || drop(child.lock().unwrap().kill())) })
}

fn run_terminal(link: &Arc<Link>, stream: u32, term: &str, cols: u16, rows: u16) -> Result<Running, String> {
    let size = PtySize { rows: rows.max(1), cols: cols.max(1), pixel_width: 0, pixel_height: 0 };
    let pair = native_pty_system().openpty(size).map_err(|e| e.to_string())?;
    let mut command = CommandBuilder::new_default_prog();
    if !term.is_empty() {
        command.env("TERM", term);
    }
    let mut child = pair.slave.spawn_command(command).map_err(|e| e.to_string())?;
    drop(pair.slave);
    let reader = pair.master.try_clone_reader().map_err(|e| e.to_string())?;
    let input = pair.master.take_writer().map_err(|e| e.to_string())?;
    let mut killer: Box<dyn ChildKiller + Send + Sync> = child.clone_killer();
    let link = link.clone();
    std::thread::spawn(move || {
        pump(reader, &link, stream, 0);
        let status = child.wait().map(|s| s.exit_code() as i32).unwrap_or(-1);
        let _ = link.send(&[Frame::Exit { stream, status }]);
    });
    Ok(Running { input: Some(input), terminal: Some(pair.master), killer: Box::new(move || drop(killer.kill())) })
}

fn serve(mut sock: TcpStream, me: &Identity, authorized: &Path) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    let proto = |e: xsh::Error| e.to_string();
    let peer = sock.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    sock.set_nodelay(true).ok();
    // Someone who connects and says nothing does not hold a thread for ever.
    sock.set_read_timeout(Some(Duration::from_secs(20))).map_err(io)?;
    let mut rng = random;
    let m1 = read_message(&mut sock, 4096).map_err(io)?;
    let (mut hs, m2) = ServerHandshake::hello(&m1, me, &mut rng).map_err(proto)?;
    write_message(&mut sock, &m2).map_err(io)?;
    let m3 = read_message(&mut sock, 16 * 1024).map_err(io)?;
    let client = hs.auth(&m3).map_err(proto)?;
    if !allowed(authorized, &client.fingerprint()) {
        write_message(&mut sock, &hs.refuse(REFUSED_UNKNOWN_KEY)).map_err(io)?;
        return Err(format!("refused {}: not in {}", client.fingerprint_text(), authorized.display()));
    }
    let (m4, session) = hs.welcome(&mut rng);
    write_message(&mut sock, &m4).map_err(io)?;
    sock.set_read_timeout(None).map_err(io)?;
    eprintln!("xshd: {peer} is {}", client.fingerprint_text());

    let link = Arc::new(Link::new(session, &sock).map_err(io)?);
    let mut running: HashMap<u32, Running> = HashMap::new();
    let result = (|| -> Result<(), String> {
        loop {
            let Ok(frames) = link.receive(&mut sock) else { return Ok(()) };
            for frame in frames {
                match frame {
                    Frame::Open { stream, kind, arg, cols, rows } => {
                        let started = if stream % 2 == 0 || running.contains_key(&stream) {
                            Err("stream number is not free".to_string())
                        } else {
                            match kind {
                                Kind::Command => run_command(&link, stream, &arg),
                                Kind::Terminal => run_terminal(&link, stream, &arg, cols, rows),
                                _ => Err("this server does not offer that kind of stream yet".to_string()),
                            }
                        };
                        match started {
                            Ok(r) => {
                                // The accept goes out before the program's first output.
                                link.send(&[Frame::Accept { stream }]).map_err(io)?;
                                running.insert(stream, r);
                            }
                            Err(reason) => link.send(&[Frame::Refuse { stream, reason }]).map_err(io)?,
                        }
                    }
                    Frame::Data { stream, bytes, .. } => {
                        if let Some(input) = running.get_mut(&stream).and_then(|r| r.input.as_mut()) {
                            let _ = input.write_all(&bytes).and_then(|_| input.flush());
                        }
                    }
                    Frame::End { stream } => {
                        if let Some(r) = running.get_mut(&stream) {
                            match &r.terminal {
                                // A terminal has no end of input; its shell gets the end-of-file key.
                                Some(_) => drop(r.input.as_mut().map(|i| i.write_all(&[4]))),
                                None => r.input = None,
                            }
                        }
                    }
                    Frame::Resize { stream, cols, rows } => {
                        if let Some(t) = running.get(&stream).and_then(|r| r.terminal.as_ref()) {
                            let _ = t.resize(PtySize { rows: rows.max(1), cols: cols.max(1), pixel_width: 0, pixel_height: 0 });
                        }
                    }
                    Frame::Signal { stream, name } => {
                        if let Some(r) = running.get_mut(&stream) {
                            match (&r.terminal, name.as_str()) {
                                (Some(_), "INT") => drop(r.input.as_mut().map(|i| i.write_all(&[3]))),
                                _ => (r.killer)(),
                            }
                        }
                    }
                    Frame::Ping { number } => link.send(&[Frame::Pong { number }]).map_err(io)?,
                    Frame::Bye { .. } => return Ok(()),
                    _ => {}
                }
            }
        }
    })();
    for r in running.values_mut() {
        (r.killer)();
    }
    link.shutdown();
    eprintln!("xshd: {peer} left");
    result
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut listen = format!("0.0.0.0:{PORT}");
    let mut identity = home().join("server_identity");
    let mut authorized = home().join("authorized");
    let mut action = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |what: &str| it.next().cloned().unwrap_or_else(|| fail(format!("{arg} needs {what}")));
        match arg.as_str() {
            "--listen" => listen = value("an address"),
            "--identity" => identity = PathBuf::from(value("a file")),
            "--authorized" => authorized = PathBuf::from(value("a file")),
            "keygen" | "fingerprint" => action = Some(arg.clone()),
            "-h" | "--help" | "help" => {
                println!("{HELP}");
                return;
            }
            other => fail(format!("xshd does not know `{other}`. Try xshd --help.")),
        }
    }
    match action.as_deref() {
        Some("keygen") => {
            let me = keygen(&identity).unwrap_or_else(|e| fail(format!("cannot make {}: {e}", identity.display())));
            println!("{}", me.public().fingerprint_text());
            return;
        }
        Some(_) => {
            println!("{}", load_identity(&identity).unwrap_or_else(|e| fail(e)).public().fingerprint_text());
            return;
        }
        None => {}
    }
    let me = Arc::new(load_identity(&identity).unwrap_or_else(|e| fail(format!("{e}\nMake one with: xshd keygen"))));
    let listener = TcpListener::bind(&listen).unwrap_or_else(|e| fail(format!("cannot listen on {listen}: {e}")));
    // Written without `println!`, which would stop the server if nobody reads its output.
    let mut out = std::io::stdout();
    let _ = writeln!(out, "xshd listening on {}", listener.local_addr().map(|a| a.to_string()).unwrap_or(listen));
    let _ = writeln!(out, "server fingerprint {}", me.public().fingerprint_text());
    for sock in listener.incoming().flatten() {
        let (me, authorized) = (me.clone(), authorized.clone());
        std::thread::spawn(move || {
            if let Err(e) = serve(sock, &me, &authorized) {
                eprintln!("xshd: {e}");
            }
        });
    }
}
