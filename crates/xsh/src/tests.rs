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

pub(crate) fn sessions() -> (Session, Session) {
    connect(&identity(1), &identity(2))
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

mod datagram {
    use super::{rng, sessions};
    use crate::datagram::*;
    use crate::Error;
    use alloc::collections::VecDeque;
    use alloc::vec::Vec;

    #[test]
    fn handshake_messages_cross_in_pieces_in_any_order() {
        let message: Vec<u8> = (0..9300u32).map(|i| (i * 7) as u8).collect();
        let mut parts = pieces(2, &message);
        assert_eq!(parts.len(), 8);
        assert!(parts.iter().all(|p| p.len() <= 1204));
        parts.reverse();
        parts.insert(3, parts[0].clone());
        let mut a = Assembler::new(2);
        let mut whole = None;
        for p in &parts {
            assert!(Assembler::new(3).add(p).is_none(), "a piece of another message is ignored");
            whole = a.add(p).or(whole);
        }
        assert_eq!(whole, Some(message));
        let mut a = Assembler::new(1);
        for junk in [&[][..], &[0, 1, 0, 0, 9], &[0, 1, 5, 2, 9], &[0, 1, 0, 200, 9], &[1, 1, 0, 1, 9], &[0, 1, 0, 1]] {
            assert!(a.add(junk).is_none());
        }
        assert_eq!(a.add(&[0, 1, 0, 1, 9]), Some(alloc::vec![9]));
    }

    /// Carries datagrams between two sides while losing, repeating and shuffling them.
    #[test]
    fn everything_arrives_once_and_in_order_over_a_bad_network() {
        let (c, s) = sessions();
        let (mut c, mut s) = (Reliable::new(c), Reliable::new(s));
        let mut chance = rng(99);
        let mut roll = move || {
            let mut b = [0u8; 1];
            chance(&mut b);
            b[0]
        };
        let total = 600u32;
        let (mut to_s, mut to_c): (VecDeque<Vec<u8>>, VecDeque<Vec<u8>>) = Default::default();
        let (mut sent_c, mut sent_s) = (0u32, 0u32);
        let (mut got_s, mut got_c): (Vec<u32>, Vec<u32>) = Default::default();
        let mut now = 0u64;
        let mut hop = |from: Vec<Vec<u8>>, wire: &mut VecDeque<Vec<u8>>, roll: &mut dyn FnMut() -> u8| {
            for d in from {
                match roll() % 10 {
                    0..=2 => {}
                    3 => {
                        wire.push_back(d.clone());
                        wire.push_front(d);
                    }
                    4 => wire.push_front(d),
                    _ => wire.push_back(d),
                }
            }
        };
        while (got_s.len() as u32) < total || (got_c.len() as u32) < total || !c.settled() || !s.settled() {
            now += 20;
            assert!(now < 3_000_000, "stuck: {} and {} of {total}", got_s.len(), got_c.len());
            let mut out = Vec::new();
            while sent_c < total && c.can_send() && roll() < 60 {
                out.push(c.send(&sent_c.to_be_bytes(), now).unwrap());
                sent_c += 1;
            }
            out.extend(c.poll(now));
            hop(out, &mut to_s, &mut roll);
            let mut out = Vec::new();
            while sent_s < total && s.can_send() && roll() < 60 {
                out.push(s.send(&sent_s.to_be_bytes(), now).unwrap());
                sent_s += 1;
            }
            out.extend(s.poll(now));
            hop(out, &mut to_c, &mut roll);
            for _ in 0..4 {
                if let Some(d) = to_s.pop_front() {
                    match s.receive(&d) {
                        Ok(r) => got_s.extend(r.payloads.iter().map(|p| u32::from_be_bytes(p[..].try_into().unwrap()))),
                        Err(e) => assert_eq!(e, Error::Replay, "only repeats are refused"),
                    }
                }
                if let Some(d) = to_c.pop_front() {
                    match c.receive(&d) {
                        Ok(r) => got_c.extend(r.payloads.iter().map(|p| u32::from_be_bytes(p[..].try_into().unwrap()))),
                        Err(e) => assert_eq!(e, Error::Replay, "only repeats are refused"),
                    }
                }
            }
        }
        let want: Vec<u32> = (0..total).collect();
        assert_eq!(got_s, want);
        assert_eq!(got_c, want);
    }

    #[test]
    fn a_full_window_waits_and_silence_is_measured() {
        let (c, s) = sessions();
        let (mut c, mut s) = (Reliable::new(c), Reliable::new(s));
        let sent: Vec<_> = (0..SEND_WINDOW).map(|i| c.send(&[i as u8], 1000).unwrap()).collect();
        assert!(!c.can_send() && c.send(b"x", 1000).is_none());
        assert_eq!(c.silent_for(4000), 3000);
        assert!(c.poll(1100).is_empty(), "nothing is sent again before its time");
        assert_eq!(c.poll(1250).len(), SEND_WINDOW);
        let first = s.receive(&sent[0]).unwrap();
        assert_eq!(first.payloads, alloc::vec![alloc::vec![0u8]]);
        assert!(first.newest);
        let ack = s.poll(1300);
        assert_eq!(ack.len(), 1, "one acknowledgement, and it is not repeated");
        assert!(s.poll(1300).is_empty());
        assert!(c.receive(&ack[0]).unwrap().payloads.is_empty());
        assert!(c.can_send());
        assert!(s.receive(&[1, 2, 3]).is_err() && s.receive(&[0, 1, 0, 1, 9]).is_err());

        // A payload too large for a datagram crosses in parts, even out of order.
        let big: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        let chunks: Vec<&[u8]> = big.chunks(1100).collect();
        let mut parts: Vec<_> = chunks.iter().enumerate().map(|(i, part)| c.send_part(part, i + 1 < chunks.len(), 2000)).collect();
        let after = c.send_now(b"after", 2000);
        parts.swap(0, 3);
        let mut got = Vec::new();
        for d in sent[1..].iter().chain(&parts).chain([&after]) {
            got.extend(s.receive(d).unwrap().payloads);
        }
        assert_eq!(got.len(), SEND_WINDOW - 1 + 2);
        assert!(got[SEND_WINDOW - 1] == big && got[SEND_WINDOW] == b"after");
    }
}

mod grant {
    use super::{identity, rng};
    use crate::grant::*;

    #[test]
    fn letters_and_paths() {
        assert_eq!(Ops::from_letters("rwx"), Some(Ops::READ.with(Ops::WRITE).with(Ops::EXEC)));
        assert_eq!(Ops::from_letters("rq"), None);
        assert_eq!(Ops(0x7f).letters(), "rwcdsxg");
        assert!(within("/a/b", "/a") && within("/a", "/a") && within("/x", "/"));
        assert!(!within("/ab", "/a") && !within("/", "/a"));
    }

    #[test]
    fn a_grant_can_be_handed_on_only_narrower() {
        let (root, alice, bob, eve) = (identity(1), identity(2), identity(3), identity(4));
        let (a, b, e) = (alice.public().fingerprint(), bob.public().fingerprint(), eve.public().fingerprint());
        let roots = [root.public().fingerprint()];
        let mut r = rng(7);
        let all = Ops::READ.with(Ops::WRITE).with(Ops::EXEC).with(Ops::DELEGATE);
        let g = Grant::issue(&root, &a, all, 2000, "/srv", &mut r).unwrap();
        let allowed = g.verify(&roots, &a, 1000).unwrap();
        assert!(allowed.allows("/srv/site/index.html", Ops::WRITE, 1000));
        assert!(!allowed.allows("/etc/passwd", Ops::READ, 1000), "outside the path");
        assert!(!allowed.allows("/srv/../etc", Ops::READ, 1000));
        assert!(!allowed.allows("/srv/x", Ops::DELETE, 1000), "a right it does not have");
        assert!(!allowed.allows("/srv/x", Ops::READ, 2001), "after its end");
        assert_eq!(g.verify(&roots, &a, 2001), Err(GrantError::Expired));
        assert_eq!(g.verify(&roots, &b, 1000), Err(GrantError::NotYours));
        assert_eq!(g.verify(&[e], &a, 1000), Err(GrantError::UnknownRoot));

        // Alice passes read-only access to one folder to Bob for a shorter time.
        let for_bob = g.hand_on(&alice, &b, Ops::READ, 1500, "/srv/site", &mut r).unwrap();
        let bytes = for_bob.encode();
        let back = Grant::decode(&bytes).unwrap();
        assert_eq!(back, for_bob);
        assert_eq!(back.holder(), Some(&b));
        let allowed = back.verify(&roots, &b, 1000).unwrap();
        assert!(allowed.allows("/srv/site/a", Ops::READ, 1000) && !allowed.allows("/srv/other", Ops::READ, 1000));
        assert_eq!(back.verify(&roots, &b, 1600), Err(GrantError::Expired));
        assert_eq!(back.verify(&roots, &a, 1000), Err(GrantError::NotYours));

        // Nothing wider can be made.
        assert_eq!(g.hand_on(&alice, &b, all.with(Ops::DELETE), 1500, "/srv", &mut r), Err(GrantError::Widened));
        assert_eq!(g.hand_on(&alice, &b, Ops::READ, 1500, "/", &mut r), Err(GrantError::Widened));
        assert_eq!(g.hand_on(&alice, &b, Ops::READ, 0, "/srv", &mut r), Err(GrantError::Widened));
        assert_eq!(g.hand_on(&alice, &b, Ops::READ, 2001, "/srv", &mut r), Err(GrantError::Widened));
        assert_eq!(g.hand_on(&alice, &b, Ops::READ, 1500, "/srv/../etc", &mut r), Err(GrantError::BadPath));
        // Bob's read-only link has no right to hand on.
        assert_eq!(for_bob.hand_on(&bob, &e, Ops::READ, 1500, "/srv/site", &mut r), Err(GrantError::MayNotDelegate));
        // Eve does not hold the grant, so a link she adds does not chain.
        let stolen = g.hand_on(&eve, &e, Ops::READ, 1500, "/srv", &mut r).unwrap();
        assert_eq!(stolen.verify(&roots, &e, 1000), Err(GrantError::BrokenChain));
    }

    #[test]
    fn changed_or_cut_grants_are_refused() {
        let (root, alice, bob) = (identity(1), identity(2), identity(3));
        let roots = [root.public().fingerprint()];
        let (a, b) = (alice.public().fingerprint(), bob.public().fingerprint());
        let mut r = rng(8);
        let g = Grant::issue(&root, &a, Ops::READ.with(Ops::DELEGATE), 0, "/srv", &mut r).unwrap();
        let g = g.hand_on(&alice, &b, Ops::READ, 0, "/srv/a", &mut r).unwrap();
        let bytes = g.encode();
        assert!(g.verify(&roots, &b, 5).is_ok());
        let link = 2624 + 48 + 2 + 8 + 2 + "/srv".len() + 4691;
        // The ops of the first link, its path, a signature byte, and the second link's path.
        for at in [1 + 2624 + 48 + 1, 1 + 2624 + 48 + 2 + 8 + 3, 1 + link - 9, 1 + link + 2624 + 48 + 2 + 8 + 4] {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            let verdict = Grant::decode(&bad).and_then(|g| g.verify(&roots, &b, 5));
            assert!(verdict.is_err(), "byte {at} was changed and the grant still passed");
        }
        // The second link alone, presented as if it were a root grant.
        let mut alone = alloc::vec![1u8];
        alone.extend_from_slice(&bytes[1 + link..]);
        assert_eq!(Grant::decode(&alone).unwrap().verify(&[a], &b, 5), Err(GrantError::Signature), "a link is tied to the one before it");
        assert_eq!(Grant::decode(&bytes[..bytes.len() - 1]), Err(GrantError::Malformed));
        assert_eq!(Grant::decode(&[]), Err(GrantError::Malformed));
        assert_eq!(Grant::decode(&[0]), Err(GrantError::Malformed));
        assert_eq!(Grant::decode(&[9]), Err(GrantError::TooLong));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(Grant::decode(&longer), Err(GrantError::Malformed));
    }
}
