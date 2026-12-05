//! xsh: the xsh client. See docs/XSH.md.
mod common;

use common::{fail, home, keygen, load_identity, random, read_message, write_message, Link, PORT};
use std::io::{IsTerminal, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use xsh::keys::parse_fingerprint;
use xsh::{ClientHandshake, Fingerprint, Frame, Kind};

const HELP: &str = "xsh: the X9 secure shell

  xsh keygen                      make your identity and show its fingerprint
  xsh fingerprint                 show the fingerprint again
  xsh [options] HOST              open a shell on HOST
  xsh [options] HOST COMMAND...   run one command on HOST

  -p PORT          the server's port (default 9022)
  -i FILE          your identity (default ~/.xsh/identity)
  -k FINGERPRINT   the server's fingerprint, as `xshd fingerprint` prints it.
                   Without it xsh uses the one it kept from the first visit.

Give your fingerprint to the server's owner to be let in.";

const STREAM: u32 = 1;

fn known(file: &Path, name: &str) -> Option<Fingerprint> {
    let text = std::fs::read_to_string(file).ok()?;
    text.lines().find_map(|l| {
        let mut words = l.split_whitespace();
        (words.next()? == name).then(|| parse_fingerprint(words.next()?))?
    })
}

fn remember(file: &Path, name: &str, fingerprint: &str) {
    if let Some(dir) = file.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let line = format!("{name} {fingerprint}\n");
    let saved = std::fs::OpenOptions::new().append(true).create(true).open(file).and_then(|mut f| f.write_all(line.as_bytes()));
    if let Err(e) = saved {
        eprintln!("xsh: could not keep the fingerprint in {}: {e}", file.display());
    }
}

/// Puts the terminal back however the program ends.
struct Raw(bool);

impl Drop for Raw {
    fn drop(&mut self) {
        if self.0 {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

fn leave(raw: &mut Raw, code: i32) -> ! {
    if raw.0 {
        let _ = crossterm::terminal::disable_raw_mode();
        raw.0 = false;
    }
    let _ = std::io::stdout().flush();
    std::process::exit(code);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut port = PORT;
    let mut identity = home().join("identity");
    let mut pinned: Option<Fingerprint> = None;
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if !rest.is_empty() {
            rest.push(arg.clone());
            continue;
        }
        let mut value = |what: &str| it.next().cloned().unwrap_or_else(|| fail(format!("{arg} needs {what}")));
        match arg.as_str() {
            "-p" => port = value("a port").parse().unwrap_or_else(|_| fail("-p needs a port number")),
            "-i" => identity = PathBuf::from(value("a file")),
            "-k" => pinned = Some(parse_fingerprint(&value("a fingerprint")).unwrap_or_else(|| fail("-k needs a fingerprint that starts with xsh-sha384:"))),
            "-h" | "--help" | "help" => {
                println!("{HELP}");
                return;
            }
            other if other.starts_with('-') => fail(format!("xsh does not know `{other}`. Try xsh --help.")),
            _ => rest.push(arg.clone()),
        }
    }
    match rest.first().map(String::as_str) {
        None => fail(HELP),
        Some("keygen") => {
            let me = keygen(&identity).unwrap_or_else(|e| fail(format!("cannot make {}: {e}", identity.display())));
            println!("{}", me.public().fingerprint_text());
            return;
        }
        Some("fingerprint") => {
            println!("{}", load_identity(&identity).unwrap_or_else(|e| fail(e)).public().fingerprint_text());
            return;
        }
        Some(_) => {}
    }
    let host = rest.remove(0);
    let command = rest.join(" ");
    let me = load_identity(&identity).unwrap_or_else(|e| fail(format!("{e}\nMake one with: xsh keygen")));
    let name = format!("{host}:{port}");
    let known_file = home().join("known_servers");
    let expected = pinned.or_else(|| known(&known_file, &name));

    let mut sock = TcpStream::connect((host.as_str(), port)).unwrap_or_else(|e| fail(format!("xsh: cannot reach {name}: {e}")));
    sock.set_nodelay(true).ok();
    let lost = |e: std::io::Error| -> ! { fail(format!("xsh: the connection to {name} failed: {e}")) };
    let mut rng = random;
    let (mut hs, m1) = ClientHandshake::start(&mut rng);
    write_message(&mut sock, &m1).unwrap_or_else(|e| lost(e));
    let m2 = read_message(&mut sock, 16 * 1024).unwrap_or_else(|e| lost(e));
    let (m3, server) = match hs.hello(&m2, &me, expected.as_ref(), &mut rng) {
        Ok(done) => done,
        Err(xsh::Error::WrongServer) => fail(format!(
            "xsh: {name} is NOT the server expected here. Its identity does not match the fingerprint on record.\nSomeone may be in the middle, or the server was set up again. Nothing was sent to it.\nIf its owner confirms the change, remove the {name} line from {} and connect again.",
            known_file.display()
        )),
        Err(e) => fail(format!("xsh: {name}: {e}")),
    };
    if expected.is_none() {
        // Nothing about this client has been sent yet: message 3 waits for the answer.
        if !std::io::stdin().is_terminal() {
            fail(format!("xsh: {name} is new here. Its fingerprint is\n  {}\nCheck it with the server's owner, then pass it with -k.", server.fingerprint_text()));
        }
        eprint!("{name} is new here. Its fingerprint is\n  {}\nCheck it with the server's owner. Trust it? (yes/no) ", server.fingerprint_text());
        let mut answer = String::new();
        let _ = std::io::stdin().read_line(&mut answer);
        if answer.trim() != "yes" {
            fail("xsh: not connected.");
        }
        remember(&known_file, &name, &server.fingerprint_text());
    }
    write_message(&mut sock, &m3).unwrap_or_else(|e| lost(e));
    let m4 = read_message(&mut sock, 4096).unwrap_or_else(|e| lost(e));
    let session = match hs.finish(&m4) {
        Ok(s) => s,
        Err(xsh::Error::Refused(1)) => fail(format!("xsh: {name} does not know your key. Give its owner your fingerprint:\n  {}", me.public().fingerprint_text())),
        Err(e) => fail(format!("xsh: {name}: {e}")),
    };
    let link = Arc::new(Link::new(session, &sock).unwrap_or_else(|e| lost(e)));

    let interactive = command.is_empty();
    let mut raw = Raw(false);
    if interactive {
        if !std::io::stdin().is_terminal() {
            fail("xsh: a shell needs a terminal. Give a command to run instead.");
        }
        let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
        link.send(&[Frame::Open { stream: STREAM, kind: Kind::Terminal, arg: term, cols, rows }]).unwrap_or_else(|e| lost(e));
        raw.0 = crossterm::terminal::enable_raw_mode().is_ok();
        let sizes = link.clone();
        std::thread::spawn(move || {
            let mut last = (cols, rows);
            loop {
                std::thread::sleep(Duration::from_millis(250));
                if let Ok(now) = crossterm::terminal::size() {
                    if now != last {
                        last = now;
                        if sizes.send(&[Frame::Resize { stream: STREAM, cols: now.0, rows: now.1 }]).is_err() {
                            return;
                        }
                    }
                }
            }
        });
    } else {
        link.send(&[Frame::Open { stream: STREAM, kind: Kind::Command, arg: command, cols: 0, rows: 0 }]).unwrap_or_else(|e| lost(e));
    }
    let typing = link.clone();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; common::CHUNK];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = typing.send(&[Frame::End { stream: STREAM }]);
                    return;
                }
                Ok(n) => {
                    if typing.send_data(STREAM, 0, &buf[..n]).is_err() {
                        return;
                    }
                }
            }
        }
    });

    let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
    loop {
        let frames = match link.receive(&mut sock) {
            Ok(f) => f,
            Err(e) => {
                drop(std::mem::replace(&mut raw, Raw(false)));
                eprintln!("xsh: the connection to {name} was lost: {e}");
                std::process::exit(255);
            }
        };
        for frame in frames {
            match frame {
                Frame::Data { lane: 1, bytes, .. } => drop(err.write_all(&bytes)),
                Frame::Data { bytes, .. } => drop(out.write_all(&bytes).and_then(|_| out.flush())),
                Frame::Refuse { reason, .. } => {
                    drop(std::mem::replace(&mut raw, Raw(false)));
                    eprintln!("xsh: {name} refused: {reason}");
                    std::process::exit(255);
                }
                Frame::Exit { status, .. } => {
                    let _ = link.send(&[Frame::Bye { reason: String::new() }]);
                    leave(&mut raw, status);
                }
                Frame::Ping { number } => drop(link.send(&[Frame::Pong { number }])),
                Frame::Bye { reason } => {
                    drop(std::mem::replace(&mut raw, Raw(false)));
                    eprintln!("xsh: {name} closed the session: {reason}");
                    std::process::exit(255);
                }
                _ => {}
            }
        }
    }
}
