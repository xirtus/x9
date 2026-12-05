//! What the client and the server share: files, random numbers and the TCP link.
// Each program uses its own part of this file.
#![allow(dead_code)]
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use xsh::datagram::Reliable;
use xsh::{Frame, Identity, Session};

/// The port xshd listens on unless told otherwise.
pub const PORT: u16 = 9022;
/// The most data bytes put in one frame.
pub const CHUNK: usize = 32 * 1024;
const MAX_RECORD: usize = (1 << 20) + xsh::record::OVERHEAD;

pub fn random(buf: &mut [u8]) {
    getrandom::getrandom(buf).expect("the system's random number generator failed");
}

pub fn fail(message: impl AsRef<str>) -> ! {
    eprintln!("{}", message.as_ref());
    std::process::exit(255);
}

/// `~/.xsh`, where keys and pinned fingerprints live.
pub fn home() -> PathBuf {
    let base = std::env::var_os("XSH_HOME").map(PathBuf::from).or_else(|| {
        let user = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
        Some(PathBuf::from(user).join(".xsh"))
    });
    base.unwrap_or_else(|| PathBuf::from(".xsh"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let t = text.trim().as_bytes();
    if t.len() % 2 != 0 {
        return None;
    }
    t.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()).collect()
}

/// Makes a new identity file. An existing file is never overwritten.
pub fn keygen(path: &Path) -> io::Result<Identity> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut seed = [0u8; 64];
    random(&mut seed);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    writeln!(file, "{}", hex(&seed))?;
    Ok(Identity::from_seed(&seed))
}

pub fn load_identity(path: &Path) -> Result<Identity, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read the identity file {}: {e}", path.display()))?;
    let seed: [u8; 64] = unhex(&text).and_then(|v| v.try_into().ok()).ok_or_else(|| format!("{} is not an xsh identity file", path.display()))?;
    Ok(Identity::from_seed(&seed))
}

/// Handshake messages and records go over TCP with a 4-byte length in front.
pub fn write_message(sock: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    sock.write_all(&out)
}

pub fn read_message(sock: &mut TcpStream, most: usize) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    sock.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > most {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "xsh message too long"));
    }
    let mut bytes = vec![0u8; len];
    sock.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// The most data bytes in one frame over UDP, so a datagram fits any path.
pub const UDP_CHUNK: usize = 1100;

struct Udp {
    state: Mutex<(Reliable, SocketAddr)>,
    sock: UdpSocket,
    start: Instant,
    closed: AtomicBool,
}

enum Carrier {
    Tcp(Mutex<(Session, TcpStream)>),
    Udp(Udp),
}

/// An established session on a TCP connection or over UDP. Any thread may send.
pub struct Link {
    carrier: Carrier,
}

fn bad(e: xsh::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

impl Link {
    pub fn new(session: Session, sock: &TcpStream) -> io::Result<Link> {
        Ok(Link { carrier: Carrier::Tcp(Mutex::new((session, sock.try_clone()?))) })
    }

    /// Over UDP, sending to `peer` until the other side is heard from elsewhere.
    pub fn udp(session: Session, sock: &UdpSocket, peer: SocketAddr) -> io::Result<Link> {
        let udp = Udp { state: Mutex::new((Reliable::new(session), peer)), sock: sock.try_clone()?, start: Instant::now(), closed: AtomicBool::new(false) };
        Ok(Link { carrier: Carrier::Udp(udp) })
    }

    fn put(&self, frames: &[Frame], wait: bool) -> io::Result<()> {
        let payload = Frame::encode_all(frames);
        match &self.carrier {
            Carrier::Tcp(inner) => {
                let mut guard = inner.lock().unwrap();
                let (session, sock) = &mut *guard;
                let record = session.seal(&payload);
                write_message(sock, &record)
            }
            Carrier::Udp(udp) => loop {
                if udp.closed.load(Ordering::Relaxed) {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "xsh session closed"));
                }
                let mut guard = udp.state.lock().unwrap();
                let now = udp.start.elapsed().as_millis() as u64;
                if !wait || guard.0.can_send() {
                    // Frames too large for a datagram, such as a grant, go in parts.
                    let parts: Vec<&[u8]> = if payload.is_empty() { vec![&payload[..]] } else { payload.chunks(UDP_CHUNK + 64).collect() };
                    let datagrams: Vec<Vec<u8>> = parts.iter().enumerate().map(|(i, part)| guard.0.send_part(part, i + 1 < parts.len(), now)).collect();
                    let peer = guard.1;
                    drop(guard);
                    // A send that fails (no route just now) is made good by the resend.
                    for datagram in &datagrams {
                        let _ = udp.sock.send_to(datagram, peer);
                    }
                    return Ok(());
                }
                drop(guard);
                std::thread::sleep(Duration::from_millis(2));
            },
        }
    }

    /// Sends frames, waiting for room when the other side is behind.
    pub fn send(&self, frames: &[Frame]) -> io::Result<()> {
        self.put(frames, true)
    }

    /// Sends frames at once. For the thread that reads the network, which must
    /// not wait for room that only its own reading can make.
    pub fn send_now(&self, frames: &[Frame]) -> io::Result<()> {
        self.put(frames, false)
    }

    /// Sends `bytes` as data frames of a size a record carries.
    pub fn send_data(&self, stream: u32, lane: u8, bytes: &[u8]) -> io::Result<()> {
        let size = if matches!(self.carrier, Carrier::Udp(_)) { UDP_CHUNK } else { CHUNK };
        for part in bytes.chunks(size) {
            self.send(&[Frame::Data { stream, lane, bytes: part.to_vec() }])?;
        }
        Ok(())
    }

    /// TCP: the next record's frames, read from the reader's own handle to the socket.
    pub fn receive(&self, sock: &mut TcpStream) -> io::Result<Vec<Frame>> {
        let Carrier::Tcp(inner) = &self.carrier else { unreachable!("receive is for TCP links") };
        let record = read_message(sock, MAX_RECORD)?;
        let opened = inner.lock().unwrap().0.open(&record).map_err(bad)?;
        Frame::decode_all(&opened.payload).map_err(bad)
    }

    /// UDP: takes one datagram. With `from`, the session follows the sender when
    /// the datagram is the newest so far: that is how a server keeps up with a
    /// client that changed network. Datagrams that do not belong are ignored.
    pub fn udp_receive(&self, datagram: &[u8], from: Option<SocketAddr>) -> Vec<Frame> {
        let Carrier::Udp(udp) = &self.carrier else { unreachable!("udp_receive is for UDP links") };
        let mut guard = udp.state.lock().unwrap();
        let Ok(got) = guard.0.receive(datagram) else { return Vec::new() };
        if let (true, Some(from)) = (got.newest, from) {
            guard.1 = from;
        }
        drop(guard);
        got.payloads.iter().filter_map(|p| Frame::decode_all(p).ok()).flatten().collect()
    }

    /// UDP: sends what is due, resends and acknowledgements. Call it often.
    pub fn udp_poll(&self) {
        let Carrier::Udp(udp) = &self.carrier else { return };
        let mut guard = udp.state.lock().unwrap();
        let due = guard.0.poll(udp.start.elapsed().as_millis() as u64);
        let peer = guard.1;
        drop(guard);
        for d in due {
            let _ = udp.sock.send_to(&d, peer);
        }
    }

    /// UDP: true when the other side has everything that was sent.
    pub fn settled(&self) -> bool {
        match &self.carrier {
            Carrier::Udp(udp) => udp.state.lock().unwrap().0.settled(),
            Carrier::Tcp(_) => true,
        }
    }

    pub fn shutdown(&self) {
        match &self.carrier {
            Carrier::Tcp(inner) => drop(inner.lock().unwrap().1.shutdown(std::net::Shutdown::Both)),
            Carrier::Udp(udp) => udp.closed.store(true, Ordering::Relaxed),
        }
    }
}
