//! xsh: the xsh client. See docs/XSH.md.
mod common;

use common::{fail, home, keygen, load_identity, random, read_message, write_message, Link, PORT};
use std::io::{IsTerminal, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use xsh::datagram::{padding, pieces, Assembler};
use xsh::keys::parse_fingerprint;
use xsh::{ClientHandshake, Fingerprint, Frame, Kind};

const HELP: &str = "xsh: the X9 secure shell

  xsh keygen                      make your identity and show its fingerprint
  xsh fingerprint                 show the fingerprint again
  xsh [options] HOST              open a shell on HOST
  xsh [options] HOST COMMAND...   run one command on HOST

  -u               use UDP: the session survives a change of network, sleep and
                   lost packets. In a shell, Enter then ~ then . leaves at once.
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

/// What carries the session: a TCP connection, or UDP datagrams to `peer`.
enum Wire {
    Tcp(TcpStream),
    Udp { sock: UdpSocket, peer: SocketAddr },
}

enum Met {
    Connected(Wire, xsh::Session),
    /// The server is not known yet and nothing has been sent to it about us.
    Stranger(xsh::PublicIdentity),
}

/// UDP: sends `out` until handshake message number `want` has come back whole.
fn exchange(sock: &UdpSocket, peer: SocketAddr, out: &[Vec<u8>], want: u8) -> std::io::Result<Vec<u8>> {
    let mut whole = Assembler::new(want);
    let mut buf = vec![0u8; 65536];
    sock.set_read_timeout(Some(Duration::from_millis(100)))?;
    for _ in 0..12 {
        for d in out {
            sock.send_to(d, peer)?;
        }
        let until = Instant::now() + Duration::from_millis(500);
        while Instant::now() < until {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                if from == peer {
                    if let Some(message) = whole.add(&buf[..n]) {
                        return Ok(message);
                    }
                }
            }
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer"))
}

/// The whole handshake. With `expected` unset it stops before telling the server
/// anything about this client and returns the server's identity to be judged.
fn connect(host: &str, port: u16, udp: bool, me: &xsh::Identity, expected: Option<&Fingerprint>) -> Met {
    let name = format!("{host}:{port}");
    let lost = |e: std::io::Error| -> ! { fail(format!("xsh: cannot reach {name}: {e}")) };
    let mut rng = random;
    let (mut hs, m1) = ClientHandshake::start(&mut rng);
    let mut wire = if udp {
        let peer = (host, port).to_socket_addrs().unwrap_or_else(|e| lost(e)).next().unwrap_or_else(|| fail(format!("xsh: {host} has no address")));
        let sock = UdpSocket::bind(if peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).unwrap_or_else(|e| lost(e));
        Wire::Udp { sock, peer }
    } else {
        let sock = TcpStream::connect((host, port)).unwrap_or_else(|e| lost(e));
        sock.set_nodelay(true).ok();
        Wire::Tcp(sock)
    };
    let m2 = match &mut wire {
        Wire::Tcp(sock) => write_message(sock, &m1).and_then(|_| read_message(sock, 16 * 1024)),
        Wire::Udp { sock, peer } => {
            // Padding first: the server answers only once it has had a third of its answer's size.
            let mut out = vec![padding(), padding()];
            out.extend(pieces(1, &m1));
            exchange(sock, *peer, &out, 2)
        }
    }
    .unwrap_or_else(|e| lost(e));
    let (m3, server) = match hs.hello(&m2, me, expected, &mut rng) {
        Ok(done) => done,
        Err(xsh::Error::WrongServer) => fail(format!(
            "xsh: {name} is NOT the server expected here. Its identity does not match the fingerprint on record.\nSomeone may be in the middle, or the server was set up again. Nothing was sent to it.\nIf its owner confirms the change, remove the {name} line from {} and connect again.",
            home().join("known_servers").display()
        )),
        Err(e) => fail(format!("xsh: {name}: {e}")),
    };
    if expected.is_none() {
        return Met::Stranger(server);
    }
    let m4 = match &mut wire {
        Wire::Tcp(sock) => write_message(sock, &m3).and_then(|_| read_message(sock, 4096)),
        Wire::Udp { sock, peer } => exchange(sock, *peer, &pieces(3, &m3), 4),
    }
    .unwrap_or_else(|e| lost(e));
    match hs.finish(&m4) {
        Ok(session) => Met::Connected(wire, session),
        Err(xsh::Error::Refused(1)) => fail(format!("xsh: {name} does not know your key. Give its owner your fingerprint:\n  {}", me.public().fingerprint_text())),
        Err(e) => fail(format!("xsh: {name}: {e}")),
    }
}

/// The next frames from the server. Over UDP this also keeps the session alive:
/// it sends what is due and, when quiet, a ping so the server always knows where
/// this client is now.
fn next_frames(wire: &mut Wire, link: &Link, pinged: &mut Instant) -> std::io::Result<Vec<Frame>> {
    match wire {
        Wire::Tcp(sock) => link.receive(sock),
        Wire::Udp { sock, peer } => {
            let mut buf = vec![0u8; 65536];
            sock.set_read_timeout(Some(Duration::from_millis(20)))?;
            loop {
                let frames = match sock.recv_from(&mut buf) {
                    Ok((n, from)) if from == *peer => link.udp_receive(&buf[..n], None),
                    _ => Vec::new(),
                };
                link.udp_poll();
                if !frames.is_empty() {
                    return Ok(frames);
                }
                if pinged.elapsed() > Duration::from_secs(15) {
                    *pinged = Instant::now();
                    link.send_now(&[Frame::Ping { number: 0 }])?;
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut port = PORT;
    let mut udp = false;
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
            "-u" => udp = true,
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

    let (mut wire, session) = match connect(&host, port, udp, &me, expected.as_ref()) {
        Met::Connected(wire, session) => (wire, session),
        Met::Stranger(server) => {
            // Nothing about this client was sent: the handshake stopped before message 3.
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
            match connect(&host, port, udp, &me, Some(&server.fingerprint())) {
                Met::Connected(wire, session) => (wire, session),
                Met::Stranger(_) => unreachable!("a pinned handshake never returns a stranger"),
            }
        }
    };
    let lost = |e: std::io::Error| -> ! { fail(format!("xsh: the connection to {name} failed: {e}")) };
    let link = Arc::new(match &wire {
        Wire::Tcp(sock) => Link::new(session, sock),
        Wire::Udp { sock, peer } => Link::udp(session, sock, *peer),
    }
    .unwrap_or_else(|e| lost(e)));

    let interactive = command.is_empty();
    let mut raw = Raw(false);
    if interactive {
        if !std::io::stdin().is_terminal() {
            fail("xsh: a shell needs a terminal. Give a command to run instead.");
        }
        let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
        link.send_now(&[Frame::Open { stream: STREAM, kind: Kind::Terminal, arg: term, cols, rows }]).unwrap_or_else(|e| lost(e));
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
        link.send_now(&[Frame::Open { stream: STREAM, kind: Kind::Command, arg: command, cols: 0, rows: 0 }]).unwrap_or_else(|e| lost(e));
    }
    let typing = link.clone();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; common::CHUNK];
        // 1 after Enter, 2 after Enter and ~.
        let mut state = 1u8;
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = typing.send(&[Frame::End { stream: STREAM }]);
                    return;
                }
                Ok(n) => {
                    // In a shell, Enter ~ . leaves at once, for when the far side is gone.
                    let mut typed = Vec::with_capacity(n + 1);
                    for &b in &buf[..n] {
                        match (interactive, state, b) {
                            (true, 1, b'~') => state = 2,
                            (true, 2, b'.') => {
                                let _ = crossterm::terminal::disable_raw_mode();
                                eprintln!("\r\nxsh: left.");
                                std::process::exit(255);
                            }
                            _ => {
                                if state == 2 {
                                    typed.push(b'~');
                                }
                                typed.push(b);
                                state = (b == b'\r' || b == b'\n') as u8;
                            }
                        }
                    }
                    if typing.send_data(STREAM, 0, &typed).is_err() {
                        return;
                    }
                }
            }
        }
    });

    let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
    let mut pinged = Instant::now();
    loop {
        let frames = match next_frames(&mut wire, &link, &mut pinged) {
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
                    let _ = link.send_now(&[Frame::Bye { reason: String::new() }]);
                    // Over UDP, stay a moment so the goodbye is known to have arrived.
                    let until = Instant::now() + Duration::from_millis(500);
                    while !link.settled() && Instant::now() < until {
                        if let Wire::Udp { sock, .. } = &wire {
                            let mut buf = [0u8; 2048];
                            if let Ok((n, _)) = sock.recv_from(&mut buf) {
                                link.udp_receive(&buf[..n], None);
                            }
                        }
                        link.udp_poll();
                    }
                    leave(&mut raw, status);
                }
                Frame::Ping { number } => drop(link.send_now(&[Frame::Pong { number }])),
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
