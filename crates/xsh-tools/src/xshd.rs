//! xshd: the xsh server. See docs/XSH.md.
mod common;
mod x9;

use common::{fail, home, keygen, load_identity, random, read_message, write_message, Link, PORT};
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use sxp_share::ShareDir;
use xsh::datagram::{as_record, pieces, Assembler, BYTES_BEFORE_ANSWER};
use xsh::handshake::REFUSED_UNKNOWN_KEY;
use xsh::grant::{Allowed, Grant, Ops};
use xsh::keys::parse_fingerprint;
use xsh::{Fingerprint, Frame, Identity, Kind, ServerHandshake, Session};

const HELP: &str = "xshd: the xsh server

  xshd keygen                 make this server's identity and show its fingerprint
  xshd fingerprint            show the fingerprint again
  xshd [options]              serve

  --listen ADDRESS:PORT       where to listen, on TCP and UDP (default 0.0.0.0:9022)
  --identity FILE             this server's identity (default ~/.xsh/server_identity)
  --authorized FILE           who may connect (default ~/.xsh/authorized)
  --roots FILE                whose grants are honoured (default ~/.xsh/roots)
  --share FOLDER              serve this folder's files (xsh ls, get, put, ...)

The authorized file holds one client fingerprint per line, as `xsh fingerprint`
prints it on the client, with an optional note after it. A client gets a shell as
the user xshd runs as.

The roots file holds fingerprints the same way. A key that is not authorized may
then come in with a grant made by one of them (`xsh grant`): permission for one
key, until a set time, that needs no change on the server.

With --share, an authorized client may read and change the files in FOLDER. A
grant gives only the file rights it names (r read, w write, c create, d delete),
only in its folder (/share is FOLDER itself), and only until it ends.";

/// A running program on one stream.
struct Running {
    input: Option<Box<dyn Write + Send>>,
    terminal: Option<Box<dyn MasterPty + Send>>,
    killer: Box<dyn FnMut() + Send>,
}

/// The fingerprints in a file: one at the start of each line, a note after it.
fn fingerprints(file: &Path) -> Vec<Fingerprint> {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    text.lines().filter_map(|l| parse_fingerprint(l.split_whitespace().next()?)).collect()
}

fn allowed(file: &Path, who: &Fingerprint) -> bool {
    fingerprints(file).contains(who)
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

/// The programs one session runs, and what its frames do to them.
struct Streams {
    running: HashMap<u32, Running>,
    /// The client's key, and whether the authorized file lists it.
    who: Fingerprint,
    listed: bool,
    /// Keys trusted to issue grants.
    roots: Vec<Fingerprint>,
    /// Grants the client presented, by the stream they are for.
    grants: HashMap<u32, Allowed>,
    /// The folder served to X9 streams, when there is one.
    share: Option<ShareDir>,
}

impl Drop for Streams {
    fn drop(&mut self) {
        for r in self.running.values_mut() {
            (r.killer)();
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Streams {
    fn new(who: Fingerprint, listed: bool, roots: Vec<Fingerprint>, share: Option<ShareDir>) -> Streams {
        Streams { running: HashMap::new(), who, listed, roots, grants: HashMap::new(), share }
    }

    /// A stream of X9 file operations, held to the client's standing: a listed
    /// key has the whole share, any other key what its grant for this stream says.
    fn files(&self, link: &Arc<Link>, stream: u32) -> Result<Running, String> {
        let share = self.share.clone().ok_or("this server shares no files")?;
        let cap = if self.listed {
            x9::cap_for_listed()
        } else {
            x9::cap_for_grant(self.grants.get(&stream).ok_or("this key needs a grant to open a stream")?, now())?
        };
        let (answers, last) = (link.clone(), link.clone());
        let input = x9::serve(
            x9::Files::new(share, cap),
            move |lane, bytes| answers.send_data(stream, lane, bytes),
            move |status| drop(last.send(&[Frame::Exit { stream, status }])),
            now,
        );
        Ok(Running { input: Some(Box::new(input)), terminal: None, killer: Box::new(|| {}) })
    }

    /// A listed key may run anything. Any other key needs a grant, presented for
    /// this stream, that allows running programs on the whole system.
    fn may_run(&self, stream: u32) -> Result<(), String> {
        if self.listed {
            return Ok(());
        }
        match self.grants.get(&stream) {
            Some(grant) if grant.allows("/", Ops::EXEC, now()) => Ok(()),
            Some(_) => Err("your grant does not allow running programs here, or it has ended".to_string()),
            None => Err("this key needs a grant to open a stream".to_string()),
        }
    }

    /// Acts on one frame. False when the client said goodbye.
    fn handle(&mut self, frame: Frame, link: &Arc<Link>) -> std::io::Result<bool> {
        let allowed = match &frame {
            Frame::Open { stream, .. } if stream % 2 == 0 || self.running.contains_key(stream) => Err("stream number is not free".to_string()),
            Frame::Open { kind: Kind::X9, stream, .. } => self.files(link, *stream).map(Some),
            Frame::Open { stream, .. } => self.may_run(*stream).map(|_| None),
            _ => Ok(None),
        };
        let running = &mut self.running;
        match frame {
            Frame::Delegate { stream, token } => {
                match Grant::decode(&token).and_then(|g| g.verify(&self.roots, &self.who, now())) {
                    Ok(grant) => drop(self.grants.insert(stream, grant)),
                    Err(e) => eprintln!("xshd: a grant was not accepted: {e:?}"),
                }
            }
            Frame::Open { stream, kind, arg, cols, rows } => {
                let started = match (allowed, kind) {
                    (Err(why), _) => Err(why),
                    (Ok(Some(files)), _) => Ok(files),
                    (Ok(None), Kind::Command) => run_command(link, stream, &arg),
                    (Ok(None), Kind::Terminal) => run_terminal(link, stream, &arg, cols, rows),
                    (Ok(None), _) => Err("this server does not offer that kind of stream yet".to_string()),
                };
                match started {
                    Ok(r) => {
                        link.send_now(&[Frame::Accept { stream }])?;
                        running.insert(stream, r);
                    }
                    Err(reason) => link.send_now(&[Frame::Refuse { stream, reason }])?,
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
            Frame::Ping { number } => link.send_now(&[Frame::Pong { number }])?,
            Frame::Bye { .. } => return Ok(false),
            _ => {}
        }
        Ok(true)
    }
}

fn serve(mut sock: TcpStream, me: &Identity, authorized: &Path, roots: &Path, share: Option<ShareDir>) -> Result<(), String> {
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
    let listed = allowed(authorized, &client.fingerprint());
    let roots = fingerprints(roots);
    // With roots set, a key that is not listed may still come in: it can do
    // nothing until it presents a grant one of the roots stands behind.
    if !listed && roots.is_empty() {
        write_message(&mut sock, &hs.refuse(REFUSED_UNKNOWN_KEY)).map_err(io)?;
        return Err(format!("refused {}: not in {}", client.fingerprint_text(), authorized.display()));
    }
    let (m4, session) = hs.welcome(&mut rng);
    write_message(&mut sock, &m4).map_err(io)?;
    sock.set_read_timeout(None).map_err(io)?;
    eprintln!("xshd: {peer} is {}", client.fingerprint_text());

    let link = Arc::new(Link::new(session, &sock).map_err(io)?);
    let mut streams = Streams::new(client.fingerprint(), listed, roots, share);
    let result = (|| -> Result<(), String> {
        loop {
            let Ok(frames) = link.receive(&mut sock) else { return Ok(()) };
            for frame in frames {
                if !streams.handle(frame, &link).map_err(io)? {
                    return Ok(());
                }
            }
        }
    })();
    drop(streams);
    link.shutdown();
    eprintln!("xshd: {peer} left");
    result
}

/// A UDP session with no datagram for this long is over.
const UDP_IDLE: Duration = Duration::from_secs(15 * 60);
/// A UDP handshake that has not finished in this time is forgotten.
const HANDSHAKE_LIFE: Duration = Duration::from_secs(30);
const MAX_HANDSHAKES: usize = 1024;
const MAX_RESENDS: u32 = 5;

enum Stage {
    /// Message 1 is not whole yet, or the client has not sent enough.
    Hello { whole: Option<Vec<u8>> },
    /// Message 2 went out; waiting for message 3.
    Answered { hs: Option<ServerHandshake>, m2: Vec<Vec<u8>>, m3: Assembler },
    /// Message 4 went out, and is kept in case it was lost.
    Finished { m4: Vec<Vec<u8>> },
}

/// A UDP handshake under way from one address.
struct Greeting {
    born: Instant,
    received: usize,
    m1: Assembler,
    resends: u32,
    stage: Stage,
}

/// One UDP session: its frames arrive here from the socket's reader.
fn session_udp(link: Arc<Link>, datagrams: mpsc::Receiver<(Vec<u8>, SocketAddr)>, who: String, mut streams: Streams) {
    let mut heard = Instant::now();
    'session: loop {
        match datagrams.recv_timeout(Duration::from_millis(20)) {
            Ok((d, from)) => {
                heard = Instant::now();
                for frame in link.udp_receive(&d, Some(from)) {
                    if !streams.handle(frame, &link).unwrap_or(false) {
                        break 'session;
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        link.udp_poll();
        if heard.elapsed() > UDP_IDLE {
            break;
        }
    }
    drop(streams);
    link.shutdown();
    eprintln!("xshd: {who} left");
}

fn serve_udp(sock: UdpSocket, me: Arc<Identity>, authorized: PathBuf, roots: PathBuf, share: Option<ShareDir>) {
    let mut greetings: HashMap<SocketAddr, Greeting> = HashMap::new();
    let mut sessions: HashMap<[u8; 16], mpsc::Sender<(Vec<u8>, SocketAddr)>> = HashMap::new();
    let mut rng = random;
    let mut buf = vec![0u8; 65536];
    let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
    let send_all = |parts: &[Vec<u8>], to: SocketAddr| {
        for p in parts {
            let _ = sock.send_to(p, to);
        }
    };
    loop {
        greetings.retain(|_, g| g.born.elapsed() < HANDSHAKE_LIFE);
        let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
        let d = &buf[..n];
        if let Some(record) = as_record(d) {
            if let Some(id) = Session::id_of(record) {
                if sessions.get(&id).is_some_and(|tx| tx.send((d.to_vec(), from)).is_err()) {
                    sessions.remove(&id);
                }
            }
            continue;
        }
        if !greetings.contains_key(&from) && greetings.len() >= MAX_HANDSHAKES {
            continue;
        }
        let g = greetings.entry(from).or_insert_with(|| Greeting { born: Instant::now(), received: 0, m1: Assembler::new(1), resends: 0, stage: Stage::Hello { whole: None } });
        g.received += n;
        let again = |g: &mut Greeting, message: u8| {
            let first = d.len() > 3 && d[1] == message && d[2] == 0;
            first && g.resends < MAX_RESENDS && {
                g.resends += 1;
                true
            }
        };
        match &mut g.stage {
            Stage::Hello { whole } => {
                if whole.is_none() {
                    *whole = g.m1.add(d);
                }
                // Nothing is sent until the client has sent a third of the answer's
                // size, so this server cannot be pointed at someone else's address.
                let Some(m1) = whole.as_ref().filter(|_| g.received >= BYTES_BEFORE_ANSWER) else { continue };
                match ServerHandshake::hello(m1, &me, &mut rng) {
                    Ok((hs, m2)) => {
                        let m2 = pieces(2, &m2);
                        send_all(&m2, from);
                        g.stage = Stage::Answered { hs: Some(hs), m2, m3: Assembler::new(3) };
                    }
                    Err(_) => drop(greetings.remove(&from)),
                }
            }
            Stage::Answered { hs, m2, m3 } => {
                let Some(m3) = m3.add(d) else {
                    if again(g, 1) {
                        if let Stage::Answered { m2, .. } = &g.stage {
                            send_all(m2, from);
                        }
                    }
                    continue;
                };
                let _ = m2;
                let Some(mut hs) = hs.take() else { continue };
                let m4 = match hs.auth(&m3) {
                    Ok(client) if allowed(&authorized, &client.fingerprint()) || !fingerprints(&roots).is_empty() => {
                        let streams = Streams::new(client.fingerprint(), allowed(&authorized, &client.fingerprint()), fingerprints(&roots), share.clone());
                        let (m4, session) = hs.welcome(&mut rng);
                        let id = *session.id();
                        let who = format!("{} (UDP)", client.fingerprint_text());
                        match Link::udp(session, &sock, from) {
                            Ok(link) => {
                                let (tx, rx) = mpsc::channel();
                                sessions.insert(id, tx);
                                eprintln!("xshd: {from} is {who}");
                                std::thread::spawn(move || session_udp(Arc::new(link), rx, who, streams));
                                m4
                            }
                            Err(_) => continue,
                        }
                    }
                    Ok(client) => {
                        eprintln!("xshd: refused {}: not in {}", client.fingerprint_text(), authorized.display());
                        hs.refuse(REFUSED_UNKNOWN_KEY)
                    }
                    Err(_) => {
                        greetings.remove(&from);
                        continue;
                    }
                };
                let m4 = pieces(4, &m4);
                send_all(&m4, from);
                g.resends = 0;
                g.stage = Stage::Finished { m4 };
            }
            Stage::Finished { .. } => {
                if again(g, 3) {
                    if let Stage::Finished { m4 } = &g.stage {
                        send_all(m4, from);
                    }
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut listen = format!("0.0.0.0:{PORT}");
    let mut identity = home().join("server_identity");
    let mut authorized = home().join("authorized");
    let mut roots = home().join("roots");
    let mut share = None;
    let mut action = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |what: &str| it.next().cloned().unwrap_or_else(|| fail(format!("{arg} needs {what}")));
        match arg.as_str() {
            "--listen" => listen = value("an address"),
            "--identity" => identity = PathBuf::from(value("a file")),
            "--authorized" => authorized = PathBuf::from(value("a file")),
            "--roots" => roots = PathBuf::from(value("a file")),
            "--share" => share = Some(PathBuf::from(value("a folder"))),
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
    let share = share.map(|folder| ShareDir::new(&folder).unwrap_or_else(|e| fail(format!("xshd: cannot share that folder: {e}"))));
    let listener = TcpListener::bind(&listen).unwrap_or_else(|e| fail(format!("cannot listen on {listen}: {e}")));
    // Written without `println!`, which would stop the server if nobody reads its output.
    let mut out = std::io::stdout();
    let _ = writeln!(out, "xshd listening on {}", listener.local_addr().map(|a| a.to_string()).unwrap_or(listen));
    let _ = writeln!(out, "server fingerprint {}", me.public().fingerprint_text());
    // The same address serves xsh over UDP, which is what lets a client roam.
    match UdpSocket::bind(listener.local_addr().map(|a| a.to_string()).unwrap_or_default()) {
        Ok(udp) => {
            let (me, authorized, roots, share) = (me.clone(), authorized.clone(), roots.clone(), share.clone());
            std::thread::spawn(move || serve_udp(udp, me, authorized, roots, share));
        }
        Err(e) => eprintln!("xshd: no UDP on this address ({e}); serving TCP only"),
    }
    for sock in listener.incoming().flatten() {
        let (me, authorized, roots, share) = (me.clone(), authorized.clone(), roots.clone(), share.clone());
        std::thread::spawn(move || {
            if let Err(e) = serve(sock, &me, &authorized, &roots, share) {
                eprintln!("xshd: {e}");
            }
        });
    }
}
