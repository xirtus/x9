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
    std::fs::create_dir_all(dir.join("shared")).unwrap();
    let mut server = Command::new(XSHD).env("XSH_HOME", &dir).args(["--listen", "127.0.0.1:0", "--share", dir.join("shared").to_str().unwrap()]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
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

/// Runs a file command and returns (status, stdout, stderr).
fn files(b: &Bench, home: &Path, before: &[&str], args: &[&str]) -> (Option<i32>, String, String) {
    let out = xsh(home).args(before).args(["-p", &b.port, "-k", &b.server_key]).args(args).current_dir(&b.dir).stdin(Stdio::null()).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn files_go_up_and_down_whole_over_tcp_and_udp() {
    let b = bench("files");
    let shared = b.dir.join("shared");
    let data: Vec<u8> = (0..1_500_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
    std::fs::write(b.dir.join("big.bin"), &data).unwrap();
    std::fs::write(b.dir.join("small.txt"), b"second version").unwrap();
    for (udp, folder) in [(&[][..], "tcp"), (&["-u"][..], "udp")] {
        let at = |path: &str| format!("127.0.0.1:{folder}/{path}");
        let ok = |args: &[&str]| {
            let (code, out, err) = files(&b, &b.dir, udp, args);
            assert_eq!(code, Some(0), "{args:?}: {err}");
            out
        };
        ok(&["mkdir", &at("")]);
        ok(&["put", "big.bin", &at("")]);
        assert!(std::fs::read(shared.join(folder).join("big.bin")).unwrap() == data, "the file on the server's disk is the one sent");
        assert_eq!(std::fs::read_dir(shared.join(".x9-stage")).unwrap().count(), 0, "nothing left in the staging folder");
        ok(&["mkdir", &at("deep")]);
        ok(&["mv", &at("big.bin"), &format!("{folder}/deep/moved.bin")]);
        let listing = ok(&["ls", &format!("127.0.0.1:{folder}")]);
        assert!(listing.contains("deep/") && !listing.contains("big.bin"), "{listing}");
        let listing = ok(&["ls", &at("deep")]);
        assert!(listing.contains("1500000  moved.bin"), "{listing}");
        let back = b.dir.join(format!("back-{folder}.bin"));
        ok(&["get", &at("deep/moved.bin"), back.to_str().unwrap()]);
        assert!(std::fs::read(&back).unwrap() == data, "the file came back unchanged");

        // A name that is taken is kept unless --replace is given.
        std::fs::write(shared.join(folder).join("small.txt"), b"first version").unwrap();
        let (code, _, err) = files(&b, &b.dir, udp, &["put", "small.txt", &at("small.txt")]);
        assert_eq!(code, Some(255));
        assert!(err.contains("already there"), "{err}");
        assert_eq!(std::fs::read(shared.join(folder).join("small.txt")).unwrap(), b"first version");
        ok(&["put", "small.txt", &at("small.txt"), "--replace"]);
        assert_eq!(std::fs::read(shared.join(folder).join("small.txt")).unwrap(), b"second version");
        assert_eq!(ok(&["get", &at("small.txt"), "-"]), "second version");

        // A folder goes only when empty; nothing reaches outside the shared folder.
        let (code, _, err) = files(&b, &b.dir, udp, &["rm", &at("deep")]);
        assert_eq!(code, Some(255));
        assert!(err.contains("not empty"), "{err}");
        ok(&["rm", &at("deep/moved.bin")]);
        ok(&["rm", &at("deep")]);
        assert!(!shared.join(folder).join("deep").exists());
        let (code, _, err) = files(&b, &b.dir, udp, &["get", "127.0.0.1:../identity", "-"]);
        assert_eq!(code, Some(255));
        assert!(err.contains(".."), "{err}");
        let (code, _, err) = files(&b, &b.dir, udp, &["get", &at("nothing-here"), "-"]);
        assert_eq!(code, Some(255));
        assert!(err.contains("no such file"), "{err}");
    }
}

#[test]
fn an_upload_that_was_cut_off_continues_where_it_stopped() {
    let b = bench("resume");
    let shared = b.dir.join("shared");
    let data: Vec<u8> = (0..700_000u32).map(|i| (i.wrapping_mul(40_503) >> 7) as u8).collect();
    std::fs::write(b.dir.join("film.bin"), &data).unwrap();
    // What an interrupted upload leaves behind: the first part, under the name
    // made from the file's checksum and size.
    let digest = blake3::hash(&data);
    let key = format!("{}-{}", &digest.to_hex()[..32], data.len());
    std::fs::write(shared.join(".x9-stage").join(&key), &data[..400_000]).unwrap();
    let (code, _, err) = files(&b, &b.dir, &[], &["put", "film.bin", "127.0.0.1:film.bin"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(std::fs::read(shared.join("film.bin")).unwrap() == data);
    assert!(!shared.join(".x9-stage").join(&key).exists());

    // Staged bytes that are not this file's are thrown away, never linked in.
    std::fs::remove_file(shared.join("film.bin")).unwrap();
    let mut wrong = data[..400_000].to_vec();
    wrong[1000] ^= 1;
    std::fs::write(shared.join(".x9-stage").join(&key), &wrong).unwrap();
    let (code, _, err) = files(&b, &b.dir, &[], &["put", "film.bin", "127.0.0.1:film.bin"]);
    assert_eq!(code, Some(255));
    assert!(err.contains("nothing was kept") || err.contains("damaged"), "{err}");
    assert!(!shared.join("film.bin").exists());
    let (code, _, err) = files(&b, &b.dir, &[], &["put", "film.bin", "127.0.0.1:film.bin"]);
    assert_eq!(code, Some(0), "the next try starts clean: {err}");
    assert!(std::fs::read(shared.join("film.bin")).unwrap() == data);
}

#[test]
fn a_grant_for_files_holds_to_its_folder_and_rights() {
    let b = bench("filegrant");
    let shared = b.dir.join("shared");
    std::fs::create_dir_all(shared.join("pub")).unwrap();
    std::fs::write(shared.join("pub/notes.txt"), b"for guests").unwrap();
    std::fs::write(shared.join("diary.txt"), b"not for guests").unwrap();
    std::fs::write(b.dir.join("new.txt"), b"from the guest").unwrap();
    let root = line_of(xsh(&b.dir).arg("fingerprint").output().unwrap());
    std::fs::write(b.dir.join("roots"), format!("{root} the owner\n")).unwrap();
    let guest = b.dir.join("guest");
    let guest_key = line_of(xsh(&guest).arg("keygen").output().unwrap());
    let file = |name: &str| b.dir.join(name).to_str().unwrap().to_string();
    let grant = |ops: &str, path: &str, out: &str| line_of(xsh(&b.dir).args(["grant", "--to", &guest_key, "--ops", ops, "--path", path, "--out", &file(out)]).output().unwrap());

    // No grant: no files.
    let (code, _, err) = files(&b, &guest, &[], &["ls", "127.0.0.1:pub"]);
    assert_eq!(code, Some(255));
    assert!(err.contains("needs a grant"), "{err}");

    // Read-only, one folder.
    grant("r", "/share/pub", "read.grant");
    let with = |g: &str, args: &[&str]| files(&b, &guest, &["-g", &file(g)], args);
    let (code, out, err) = with("read.grant", &["get", "127.0.0.1:pub/notes.txt", "-"]);
    assert_eq!((code, out.as_str()), (Some(0), "for guests"), "{err}");
    let (code, out, _) = with("read.grant", &["ls", "127.0.0.1:pub"]);
    assert!(code == Some(0) && out.contains("notes.txt"));
    for refused in [&["get", "127.0.0.1:diary.txt", "-"][..], &["ls", "127.0.0.1:"], &["put", "new.txt", "127.0.0.1:pub/new.txt"], &["rm", "127.0.0.1:pub/notes.txt"], &["mv", "127.0.0.1:pub/notes.txt", "pub/gone.txt"], &["mkdir", "127.0.0.1:pub/sub"]] {
        let (code, out, err) = with("read.grant", refused);
        assert_eq!(code, Some(255), "{refused:?}");
        assert!(out.is_empty() && err.contains("not allowed"), "{refused:?}: {err}");
    }
    assert_eq!(std::fs::read_dir(shared.join("pub")).unwrap().count(), 1, "nothing changed");
    // It does not run programs either.
    let out = xsh(&guest).args(["-g", &file("read.grant"), "-p", &b.port, "-k", &b.server_key, "127.0.0.1", "echo", "in"]).stdin(Stdio::null()).output().unwrap();
    assert!(out.stdout.is_empty() && out.status.code() == Some(255));

    // Read, write and create, but not delete: new files go in, nothing is replaced or removed.
    grant("rwc", "/share/pub", "add.grant");
    let (code, _, err) = with("add.grant", &["put", "new.txt", "127.0.0.1:pub/"]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(std::fs::read(shared.join("pub/new.txt")).unwrap(), b"from the guest");
    let (code, _, err) = with("add.grant", &["put", "new.txt", "127.0.0.1:pub/notes.txt", "--replace"]);
    assert!(code == Some(255) && err.contains("not allowed"), "{err}");
    assert_eq!(std::fs::read(shared.join("pub/notes.txt")).unwrap(), b"for guests");

    // A grant to run programs gives no files, and one for another place gives none here.
    grant("x", "/", "run.grant");
    let (code, _, err) = with("run.grant", &["ls", "127.0.0.1:pub"]);
    assert!(code == Some(255) && err.contains("no rights to files"), "{err}");
    grant("r", "/etc", "elsewhere.grant");
    let (code, _, err) = with("elsewhere.grant", &["ls", "127.0.0.1:pub"]);
    assert!(code == Some(255) && err.contains("not in the shared folder"), "{err}");
}
