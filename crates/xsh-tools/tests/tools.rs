//! The real `xsh` and `xshd` programs talking over TCP on this machine.
#![cfg(unix)]
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const XSH: &str = env!("CARGO_BIN_EXE_xsh");
const XSHD: &str = env!("CARGO_BIN_EXE_xshd");

struct Bench {
    dir: PathBuf,
    server: Child,
    port: String,
    server_key: String,
    /// Held open so the server can go on writing to it.
    _said: BufReader<std::process::ChildStdout>,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn line_of(out: Output) -> String {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// A server with its own identity, and a client whose key it allows.
fn bench(name: &str) -> Bench {
    let dir = std::env::temp_dir().join(format!("xsh-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let server_key = line_of(Command::new(XSHD).env("XSH_HOME", &dir).arg("keygen").output().unwrap());
    let client_key = line_of(Command::new(XSH).env("XSH_HOME", &dir).arg("keygen").output().unwrap());
    assert!(server_key.starts_with("xsh-sha384:") && client_key.starts_with("xsh-sha384:") && server_key != client_key);
    std::fs::write(dir.join("authorized"), format!("# who may come in\n{client_key} the test client\n")).unwrap();
    let mut server = Command::new(XSHD).env("XSH_HOME", &dir).args(["--listen", "127.0.0.1:0"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut first = String::new();
    let mut said = BufReader::new(server.stdout.take().unwrap());
    said.read_line(&mut first).unwrap();
    let port = first.trim().rsplit(':').next().unwrap().to_string();
    Bench { dir, server, port, server_key, _said: said }
}

fn xsh(home: &Path) -> Command {
    let mut c = Command::new(XSH);
    c.env("XSH_HOME", home);
    c
}

#[test]
fn runs_a_command_and_brings_back_its_output_and_status() {
    let b = bench("command");
    let out = xsh(&b.dir).args(["-p", &b.port, "-k", &b.server_key, "127.0.0.1", "echo", "out;", "echo", "err", ">&2;", "exit", "7"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "out\n");
    assert_eq!(String::from_utf8_lossy(&out.stderr), "err\n");
    assert_eq!(out.status.code(), Some(7));
}

#[test]
fn carries_megabytes_through_unchanged() {
    let b = bench("bulk");
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let mut child = xsh(&b.dir).args(["-p", &b.port, "-k", &b.server_key, "127.0.0.1", "cat"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let sent = data.clone();
    let writer = std::thread::spawn(move || stdin.write_all(&sent).unwrap());
    let mut back = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut back).unwrap();
    writer.join().unwrap();
    assert!(child.wait().unwrap().success());
    assert!(back == data, "{} bytes came back of {}", back.len(), data.len());
}

#[test]
fn a_key_the_server_does_not_know_is_turned_away() {
    let b = bench("stranger");
    let other = b.dir.join("stranger");
    let key = line_of(xsh(&other).arg("keygen").output().unwrap());
    let out = xsh(&other).args(["-p", &b.port, "-k", &b.server_key, "127.0.0.1", "echo", "in"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(255));
    assert!(out.stdout.is_empty());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("does not know your key") && said.contains(&key), "{said}");
}

#[test]
fn the_wrong_server_is_noticed_before_anything_is_sent() {
    let b = bench("wrong");
    let wrong = format!("xsh-sha384:{}", "ab".repeat(48));
    let out = xsh(&b.dir).args(["-p", &b.port, "-k", &wrong, "127.0.0.1", "echo", "in"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(255));
    assert!(String::from_utf8_lossy(&out.stderr).contains("NOT the server expected"));
    // With no fingerprint and nobody to ask, xsh shows the fingerprint and stops.
    let out = xsh(&b.dir).args(["-p", &b.port, "127.0.0.1", "echo", "in"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(255));
    assert!(String::from_utf8_lossy(&out.stderr).contains(&b.server_key));
}

#[test]
fn opens_a_shell_on_a_terminal_and_remembers_the_server() {
    let b = bench("shell");
    let pair = native_pty_system().openpty(PtySize { rows: 30, cols: 100, pixel_width: 0, pixel_height: 0 }).unwrap();
    let mut cmd = CommandBuilder::new(XSH);
    cmd.env("XSH_HOME", &b.dir);
    cmd.env("TERM", "xterm");
    cmd.args(["-p", &b.port, "127.0.0.1"]);
    let mut child = pair.slave.spawn_command(cmd).unwrap();
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().unwrap();
    let mut writer = pair.master.take_writer().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut seen = String::new();
    let wait_for = |what: &str, seen: &mut String| {
        let until = Instant::now() + Duration::from_secs(30);
        while !seen.contains(what) {
            let left = until.checked_duration_since(Instant::now()).unwrap_or_else(|| panic!("never saw {what:?} in {seen:?}"));
            if let Ok(bytes) = rx.recv_timeout(left) {
                seen.push_str(&String::from_utf8_lossy(&bytes));
            }
        }
    };
    wait_for("Trust it? (yes/no)", &mut seen);
    assert!(seen.contains(&b.server_key), "the first visit shows the server's fingerprint");
    writer.write_all(b"yes\n").unwrap();
    // The size reached the far terminal, and arithmetic proves a real shell answered.
    writer.write_all(b"stty size; echo sum-$((40+2)); exit 3\n").unwrap();
    wait_for("30 100", &mut seen);
    wait_for("sum-42", &mut seen);
    let status = child.wait().unwrap();
    assert_eq!(status.exit_code(), 3);
    let kept = std::fs::read_to_string(b.dir.join("known_servers")).unwrap();
    assert_eq!(kept.trim(), format!("127.0.0.1:{} {}", b.port, b.server_key));
    // The second visit asks nothing.
    let out = xsh(&b.dir).args(["-p", &b.port, "127.0.0.1", "echo", "again"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "again\n");
}

#[test]
fn udp_runs_a_command_and_turns_strangers_away() {
    let b = bench("udp");
    let out = xsh(&b.dir).args(["-u", "-p", &b.port, "-k", &b.server_key, "127.0.0.1", "echo", "over", "udp;", "exit", "5"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "over udp\n", "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(5));
    let other = b.dir.join("stranger");
    line_of(xsh(&other).arg("keygen").output().unwrap());
    let out = xsh(&other).args(["-u", "-p", &b.port, "-k", &b.server_key, "127.0.0.1", "echo", "in"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(255));
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not know your key"));
}

/// Stands between client and server on UDP. It loses one datagram in six each
/// way, and half-way through it starts sending to the server from another port:
/// to the server that is the client having moved to another network.
fn bad_network(server_port: u16) -> u16 {
    use std::net::UdpSocket;
    let front = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = front.local_addr().unwrap().port();
    let server = std::net::SocketAddr::from(([127, 0, 0, 1], server_port));
    std::thread::spawn(move || {
        let backs = [UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap()];
        for s in backs.iter().chain([&front]) {
            s.set_nonblocking(true).unwrap();
        }
        let (mut client, mut count, mut buf) = (None, 0u32, [0u8; 65536]);
        let mut chance = 0x9e3779b97f4a7c15u64;
        let mut lost = move || {
            chance ^= chance << 13;
            chance ^= chance >> 7;
            chance ^= chance << 17;
            chance % 6 == 0
        };
        loop {
            let mut idle = true;
            let back = &backs[(count >= 400) as usize];
            if let Ok((n, from)) = front.recv_from(&mut buf) {
                idle = false;
                client = Some(from);
                count += 1;
                if !lost() {
                    let _ = back.send_to(&buf[..n], server);
                }
            }
            for b in &backs {
                if let Ok((n, _)) = b.recv_from(&mut buf) {
                    idle = false;
                    if let (Some(c), false) = (client, lost()) {
                        let _ = front.send_to(&buf[..n], c);
                    }
                }
            }
            if idle {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    });
    port
}

#[test]
fn udp_survives_lost_datagrams_and_a_change_of_address() {
    let b = bench("roam");
    let through = bad_network(b.port.parse().unwrap()).to_string();
    let data: Vec<u8> = (0..400_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
    let mut child = xsh(&b.dir).args(["-u", "-p", &through, "-k", &b.server_key, "127.0.0.1", "cat"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let sent = data.clone();
    let writer = std::thread::spawn(move || stdin.write_all(&sent).unwrap());
    let mut back = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut back).unwrap();
    writer.join().unwrap();
    assert!(child.wait().unwrap().success());
    assert!(back == data, "{} bytes came back of {}", back.len(), data.len());
}

#[test]
fn a_grant_lets_an_unlisted_key_in_and_cannot_be_widened() {
    let b = bench("grant");
    // The listed client's key is made a root: its grants are honoured.
    let root = line_of(xsh(&b.dir).arg("fingerprint").output().unwrap());
    std::fs::write(b.dir.join("roots"), format!("{root} the owner\n")).unwrap();
    let (guest, friend) = (b.dir.join("guest"), b.dir.join("friend"));
    let guest_key = line_of(xsh(&guest).arg("keygen").output().unwrap());
    let friend_key = line_of(xsh(&friend).arg("keygen").output().unwrap());
    let file = |name: &str| b.dir.join(name).to_str().unwrap().to_string();
    let run = |home: &Path, udp: bool, grant: Option<&str>| {
        let mut c = xsh(home);
        if udp {
            c.arg("-u");
        }
        if let Some(g) = grant {
            c.args(["-g", g]);
        }
        c.args(["-p", &b.port, "-k", &b.server_key, "127.0.0.1", "echo", "inside"]).stdin(Stdio::null()).output().unwrap()
    };

    // Without a grant the guest gets a session but may open nothing.
    let out = run(&guest, false, None);
    assert_eq!(out.status.code(), Some(255));
    assert!(String::from_utf8_lossy(&out.stderr).contains("needs a grant"), "{}", String::from_utf8_lossy(&out.stderr));

    // The owner writes a grant the guest may hand on; it works over TCP and UDP.
    line_of(xsh(&b.dir).args(["grant", "--to", &guest_key, "--ops", "xg", "--hours", "2", "--out", &file("guest.grant")]).output().unwrap());
    for udp in [false, true] {
        let out = run(&guest, udp, Some(&file("guest.grant")));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "inside\n", "udp={udp} {}", String::from_utf8_lossy(&out.stderr));
    }
    // It is for the guest's key only.
    let out = run(&friend, false, Some(&file("guest.grant")));
    assert!(out.stdout.is_empty() && String::from_utf8_lossy(&out.stderr).contains("needs a grant"));

    // The guest hands a shorter one to a friend, who gets in with it.
    line_of(xsh(&guest).args(["grant", "--from", &file("guest.grant"), "--to", &friend_key, "--hours", "1", "--out", &file("friend.grant")]).output().unwrap());
    let out = run(&friend, false, Some(&file("friend.grant")));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "inside\n", "{}", String::from_utf8_lossy(&out.stderr));
    // The friend's grant has no g, and the guest cannot make one that lasts longer than its own.
    let out = xsh(&friend).args(["grant", "--from", &file("friend.grant"), "--to", &guest_key, "--out", &file("no.grant")]).output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("may not be handed on"));
    let out = xsh(&guest).args(["grant", "--from", &file("guest.grant"), "--to", &friend_key, "--hours", "3", "--out", &file("no.grant")]).output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("more than the grant you hold"));
    // A grant signed by a key that is not a root is worth nothing.
    line_of(xsh(&friend).args(["grant", "--to", &guest_key, "--out", &file("self.grant")]).output().unwrap());
    let out = run(&guest, false, Some(&file("self.grant")));
    assert!(out.stdout.is_empty() && String::from_utf8_lossy(&out.stderr).contains("needs a grant"));
}
