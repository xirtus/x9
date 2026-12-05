extern crate std;
use crate::handshake::{REFUSED_BUSY, SUITE};
use crate::keys::{parse_fingerprint, PUBLIC_LEN, SIGNATURE_LEN};
use crate::record::{OVERHEAD, RECORDS_PER_EPOCH};
use crate::*;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

fn rng(seed: u64) -> impl FnMut(&mut [u8]) {
    let mut n = seed | 1;
    move |b: &mut [u8]| {
        for x in b {
            n ^= n << 13;
            n ^= n >> 7;
            n ^= n << 17;
            *x = (n >> 24) as u8;
        }
    }
}

fn identity(seed: u8) -> Identity {
    Identity::from_seed(&[seed; 64])
}

/// A whole handshake between `client` and `server`.
fn connect(client: &Identity, server: &Identity) -> (Session, Session) {
    let (mut a, mut b) = (rng(11), rng(22));
    let (mut c, m1) = ClientHandshake::start(&mut a);
    let (mut s, m2) = ServerHandshake::hello(&m1, server, &mut b).unwrap();
    let (m3, seen_server) = c.hello(&m2, client, Some(&server.public().fingerprint()), &mut a).unwrap();
    assert_eq!(&seen_server, server.public());
    assert_eq!(&s.auth(&m3).unwrap(), client.public());
    let (m4, server_session) = s.welcome(&mut b);
    (c.finish(&m4).unwrap(), server_session)
}

#[test]
fn signatures_need_both_halves() {
    let me = identity(1);
    let mut r = rng(5);
    let sig = me.sign(b"hello", &mut r);
    assert_eq!(sig.len(), SIGNATURE_LEN);
    assert_eq!(me.public().encode().len(), PUBLIC_LEN);
    assert!(me.public().verify(b"hello", &sig));
    assert!(!me.public().verify(b"hullo", &sig));
    assert!(!identity(2).public().verify(b"hello", &sig));
    // Break only the Ed25519 half, then only the ML-DSA half.
    let mut bad = sig.clone();
    bad[3] ^= 1;
    assert!(!me.public().verify(b"hello", &bad));
    let mut bad = sig.clone();
    bad[1000] ^= 1;
    assert!(!me.public().verify(b"hello", &bad));
    let again = PublicIdentity::decode(&me.public().encode()).unwrap();
    assert!(again.verify(b"hello", &sig));
    let text = me.public().fingerprint_text();
    assert_eq!(parse_fingerprint(&text), Some(me.public().fingerprint()));
    assert_eq!(parse_fingerprint(&text.to_uppercase().replace("XSH-SHA384", "xsh-sha384")), Some(me.public().fingerprint()));
    assert_eq!(parse_fingerprint("xsh-sha384:abcd"), None);
}

#[test]
fn handshake_then_records_both_ways() {
    let (mut c, mut s) = connect(&identity(1), &identity(2));
    assert_eq!(c.id(), s.id());
    let r = c.seal(b"ls -l");
    assert_eq!(r.len(), 5 + OVERHEAD);
    assert_eq!(Session::id_of(&r).as_ref(), Some(s.id()));
    assert_eq!(s.open(&r).unwrap(), Opened { payload: b"ls -l".to_vec(), newest: true });
    let r = s.seal(b"total 0");
    assert_eq!(c.open(&r).unwrap().payload, b"total 0");
    // A side cannot open its own records: the two directions have different keys.
    let own = c.seal(b"x");
    assert_eq!(c.open(&own), Err(Error::Sealed));
}

#[test]
fn a_pinned_client_refuses_another_server() {
    let (client, server, other) = (identity(1), identity(2), identity(3));
    let (mut a, mut b) = (rng(1), rng(2));
    let (mut c, m1) = ClientHandshake::start(&mut a);
    let (_, m2) = ServerHandshake::hello(&m1, &other, &mut b).unwrap();
    assert_eq!(c.hello(&m2, &client, Some(&server.public().fingerprint()), &mut a).err(), Some(Error::WrongServer));
    // Unpinned, the caller is handed the identity to judge.
    let (mut c, m1) = ClientHandshake::start(&mut a);
    let (_, m2) = ServerHandshake::hello(&m1, &other, &mut b).unwrap();
    assert_eq!(&c.hello(&m2, &client, None, &mut a).unwrap().1, other.public());
}

#[test]
fn a_refused_client_gets_the_code_and_no_session() {
    let (client, server) = (identity(1), identity(2));
    let (mut a, mut b) = (rng(1), rng(2));
    let (mut c, m1) = ClientHandshake::start(&mut a);
    let (mut s, m2) = ServerHandshake::hello(&m1, &server, &mut b).unwrap();
    let (m3, _) = c.hello(&m2, &client, None, &mut a).unwrap();
    s.auth(&m3).unwrap();
    assert_eq!(c.finish(&s.refuse(REFUSED_BUSY)).err(), Some(Error::Refused(REFUSED_BUSY)));
}

#[test]
fn any_changed_byte_stops_the_handshake() {
    let (client, server) = (identity(1), identity(2));
    let run = |hit: usize, at: usize| -> bool {
        let (mut a, mut b) = (rng(1), rng(2));
        let flip = |m: &mut Vec<u8>, n: usize| {
            if n == hit {
                let i = at % m.len();
                m[i] ^= 0x40;
            }
        };
        let (mut c, mut m1) = ClientHandshake::start(&mut a);
        flip(&mut m1, 1);
        let Ok((mut s, mut m2)) = ServerHandshake::hello(&m1, &server, &mut b) else { return false };
        flip(&mut m2, 2);
        let Ok((mut m3, _)) = c.hello(&m2, &client, None, &mut a) else { return false };
        flip(&mut m3, 3);
        if s.auth(&m3).is_err() {
            return false;
        }
        let (mut m4, _) = s.welcome(&mut b);
        flip(&mut m4, 4);
        c.finish(&m4).is_ok()
    };
    assert!(run(0, 0), "an untouched handshake completes");
    for hit in 1..=4 {
        for at in [0, 1, 7, 40, 600, 1700, 3000, 9000, 10_000] {
            assert!(!run(hit, at), "message {hit} byte {at} was changed and nobody noticed");
        }
    }
}

#[test]
fn a_signature_from_another_handshake_is_no_use() {
    // The same server answers two clients; message 2 from one run does not fit the other.
    let (client, server) = (identity(1), identity(2));
    let (mut a, mut b) = (rng(1), rng(2));
    let (_, m1_first) = ClientHandshake::start(&mut a);
    let (mut c, _m1_second) = ClientHandshake::start(&mut a);
    let (_, m2) = ServerHandshake::hello(&m1_first, &server, &mut b).unwrap();
    assert!(c.hello(&m2, &client, None, &mut a).is_err());
}

#[test]
fn junk_and_low_order_points_are_refused() {
    let server = identity(2);
    let mut b = rng(2);
    assert!(ServerHandshake::hello(&[], &server, &mut b).is_err());
    assert!(ServerHandshake::hello(&[1; 50], &server, &mut b).is_err());
    let (_, mut m1) = ClientHandshake::start(&mut rng(1));
    m1[5..37].fill(0);
    assert_eq!(ServerHandshake::hello(&m1, &server, &mut b).err(), Some(Error::Malformed));
    let (_, mut m1) = ClientHandshake::start(&mut rng(1));
    m1[37..].fill(0xff);
    assert_eq!(ServerHandshake::hello(&m1, &server, &mut b).err(), Some(Error::Malformed), "ML-KEM key fails the modulus check");
    assert!(SUITE.starts_with(b"xsh/1"));
}

#[test]
fn records_out_of_order_once_each() {
    let (mut c, mut s) = connect(&identity(1), &identity(2));
    let records: Vec<_> = (0..100u32).map(|i| c.seal(&i.to_be_bytes())).collect();
    assert!(s.open(&records[5]).unwrap().newest);
    assert!(!s.open(&records[2]).unwrap().newest, "late but inside the window: taken, not newest");
    assert_eq!(s.open(&records[2]), Err(Error::Replay));
    assert_eq!(s.open(&records[5]), Err(Error::Replay));
    assert!(s.open(&records[99]).unwrap().newest);
    assert_eq!(s.open(&records[10]), Err(Error::Replay), "older than the window");
    assert_eq!(s.open(&records[40]).unwrap().payload, 40u32.to_be_bytes());
    let mut bent = records[50].clone();
    *bent.last_mut().unwrap() ^= 1;
    assert_eq!(s.open(&bent), Err(Error::Sealed));
    assert!(s.open(&records[50]).is_ok(), "a forgery does not use up the real record");
    let mut renumbered = records[60].clone();
    renumbered[27] ^= 1;
    assert_eq!(s.open(&renumbered), Err(Error::Sealed), "the header is authenticated");
    assert_eq!(s.open(&records[60][..20]), Err(Error::Malformed));
}

#[test]
fn rekeying_carries_the_other_side_along() {
    let (mut c, mut s) = connect(&identity(1), &identity(2));
    let before = c.seal(b"old epoch");
    c.rekey();
    let after = c.seal(b"new epoch");
    // A forged header claiming the next epoch does not move the receiver.
    let mut forged = before.clone();
    forged[19] = 1;
    assert_eq!(s.open(&forged), Err(Error::Sealed));
    assert_eq!(s.open(&before).unwrap().payload, b"old epoch");
    assert_eq!(s.open(&after).unwrap().payload, b"new epoch");
    assert_eq!(s.open(&after), Err(Error::Replay));
    c.rekey();
    c.rekey();
    assert_eq!(s.open(&c.seal(b"two ahead")), Err(Error::Epoch));
    // The other direction is untouched by all this.
    assert_eq!(c.open(&s.seal(b"still fine")).unwrap().payload, b"still fine");
    assert!(RECORDS_PER_EPOCH > 1);
}

#[test]
fn two_sessions_never_share_keys() {
    let (client, server) = (identity(1), identity(2));
    let (mut c1, _) = connect(&client, &server);
    let (mut a, mut b) = (rng(77), rng(88));
    let (mut c, m1) = ClientHandshake::start(&mut a);
    let (mut s, m2) = ServerHandshake::hello(&m1, &server, &mut b).unwrap();
    let (m3, _) = c.hello(&m2, &client, None, &mut a).unwrap();
    s.auth(&m3).unwrap();
    let (_, mut s2) = s.welcome(&mut b);
    assert!(s2.open(&c1.seal(b"x")).is_err());
}

#[test]
fn frames_round_trip_and_unknown_ones_are_skipped() {
    let frames = vec![
        Frame::Open { stream: 1, kind: Kind::Terminal, arg: "xterm-256color".to_string(), cols: 120, rows: 40 },
        Frame::Open { stream: 3, kind: Kind::Command, arg: "uname -a".to_string(), cols: 0, rows: 0 },
        Frame::Open { stream: 5, kind: Kind::Other(99), arg: "".to_string(), cols: 0, rows: 0 },
        Frame::Accept { stream: 1 },
        Frame::Refuse { stream: 5, reason: "no such kind".to_string() },
        Frame::Data { stream: 1, lane: 0, bytes: b"echo hi\n".to_vec() },
        Frame::Data { stream: 3, lane: 1, bytes: vec![] },
        Frame::Credit { stream: 1, credit: 65536 },
        Frame::Resize { stream: 1, cols: 80, rows: 24 },
        Frame::Signal { stream: 1, name: "INT".to_string() },
        Frame::Mark { stream: 1, mark: Mark::Run, text: "echo hi".to_string() },
        Frame::Mark { stream: 1, mark: Mark::Done, text: "0".to_string() },
        Frame::Mark { stream: 1, mark: Mark::Other(200), text: "später".to_string() },
        Frame::Delegate { stream: 1, token: vec![1, 2, 3] },
        Frame::End { stream: 3 },
        Frame::Exit { stream: 3, status: -1 },
        Frame::Ping { number: 7 },
        Frame::Pong { number: 7 },
        Frame::Bye { reason: "done".to_string() },
    ];
    let bytes = Frame::encode_all(&frames);
    assert_eq!(Frame::decode_all(&bytes).unwrap(), frames);

    // A type from the future sits between two known frames and is passed over.
    let mut mixed = Frame::encode_all(&frames[..1]);
    mixed.extend_from_slice(&[250, 0, 0, 0, 9, 0, 0, 0, 3, 1, 2, 3]);
    mixed.extend_from_slice(&Frame::encode_all(&frames[3..4]));
    assert_eq!(Frame::decode_all(&mixed).unwrap(), vec![frames[0].clone(), frames[3].clone()]);

    for cut in 1..bytes.len().min(60) {
        let _ = Frame::decode_all(&bytes[..cut]);
    }
    assert_eq!(Frame::decode_all(&bytes[..bytes.len() - 1]), Err(Error::Malformed));
    assert_eq!(Frame::decode_all(&[4, 0, 0, 0, 1, 0, 0, 0, 0]), Err(Error::Malformed), "data with no lane byte");
    assert_eq!(Frame::decode_all(&[3, 0, 0, 0, 1, 0, 0, 0, 1, 0xff]), Err(Error::Malformed), "text must be UTF-8");
    assert_eq!(Frame::decode_all(&[]).unwrap(), vec![]);
}
