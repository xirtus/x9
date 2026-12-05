//! What the client and the server share: files, random numbers and the TCP link.
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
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

/// An established session on a TCP connection. Any thread may send.
pub struct Link {
    inner: Mutex<(Session, TcpStream)>,
}

impl Link {
    pub fn new(session: Session, sock: &TcpStream) -> io::Result<Link> {
        Ok(Link { inner: Mutex::new((session, sock.try_clone()?)) })
    }

    pub fn send(&self, frames: &[Frame]) -> io::Result<()> {
        let mut guard = self.inner.lock().unwrap();
        let (session, sock) = &mut *guard;
        let record = session.seal(&Frame::encode_all(frames));
        write_message(sock, &record)
    }

    /// Sends `bytes` as data frames of a size a record carries.
    pub fn send_data(&self, stream: u32, lane: u8, bytes: &[u8]) -> io::Result<()> {
        for part in bytes.chunks(CHUNK) {
            self.send(&[Frame::Data { stream, lane, bytes: part.to_vec() }])?;
        }
        Ok(())
    }

    /// The next record's frames, read from the reader's own handle to the socket.
    pub fn receive(&self, sock: &mut TcpStream) -> io::Result<Vec<Frame>> {
        let record = read_message(sock, MAX_RECORD)?;
        let opened = self.inner.lock().unwrap().0.open(&record).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Frame::decode_all(&opened.payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn shutdown(&self) {
        let _ = self.inner.lock().unwrap().1.shutdown(std::net::Shutdown::Both);
    }
}
