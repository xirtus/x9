//! Encrypted multiplayer CRDT chat room over UDP + `Noise_IK` — zero HTTP,
//! zero WebSockets, zero Redis, zero OAuth, and zero JavaScript.
//!
//! Boots two live encrypted X9 nodes (Alice & Bob), writes concurrent chat
//! messages, exchanges compact binary `LwwMap` CRDT deltas over `Noise_IK` UDP,
//! verifies both rooms converge to the exact same BLAKE3 `state_digest()`, and
//! prints the converged chat log.
//!
//! Run with:
//! ```bash
//! cargo run -p x9-sdk --example x9_chat
//! ```

use sxp_wire::payload::{ReadReq, WalkReq};
use sxp_wire::{decompress_frame_payload, flags, FRAME_HEADER_LEN};
use x9_sdk::*;

const MAX_BUF: usize = 320 * 1024;

fn maybe_decompress(frame: &[u8]) -> Vec<u8> {
    if frame.len() >= FRAME_HEADER_LEN && (frame[5] & flags::COMPRESSED) != 0 {
        let mut out = vec![0u8; MAX_BUF];
        let n = decompress_frame_payload(frame, &mut out).expect("decompress SXP response");
        out.truncate(n);
        out
    } else {
        frame.to_vec()
    }
}

async fn sxp_read(
    client: &SxpUdpClient,
    seq: u64,
    fid: u32,
    path: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buf = vec![0u8; 512];
    let mut w = FrameWriter::new(&mut buf, 1, seq, 0, 0).map_err(|e| format!("{e:?}"))?;
    let mut walk_body = [0u8; 128];
    let wn = WalkReq { new_fid: fid, path }
        .encode(&mut walk_body)
        .map_err(|e| format!("{e:?}"))?;
    let mut read_body = [0u8; ReadReq::ENCODED_LEN];
    ReadReq {
        offset: 0,
        max_len: 65536,
    }
    .encode(&mut read_body)
    .map_err(|e| format!("{e:?}"))?;
    w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body[..wn])
        .map_err(|e| format!("{e:?}"))?
        .push_op(Opcode::Read, fid, Status::Ok, &read_body)
        .map_err(|e| format!("{e:?}"))?
        .push_op(Opcode::Clunk, fid, Status::Ok, &[])
        .map_err(|e| format!("{e:?}"))?;
    let len = w.finish().map_err(|e| format!("{e:?}"))?;

    let raw = client.send_frame(&buf[..len]).await?;
    let resp = maybe_decompress(&raw);
    let view = FrameView::parse_and_validate(&resp).map_err(|e| format!("{e:?}"))?;
    let read_op = view.ops().nth(1).ok_or("missing Read response op")?;
    if Status::from_u16(read_op.header.status) != Status::Ok {
        return Err(format!("read failed for {path}: status={}", read_op.header.status).into());
    }
    Ok(read_op.body.to_vec())
}

async fn sxp_write(
    client: &SxpUdpClient,
    seq: u64,
    fid: u32,
    path: &str,
    payload: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = vec![0u8; 512 + payload.len()];
    let mut w = FrameWriter::new(&mut buf, 1, seq, 0, 0).map_err(|e| format!("{e:?}"))?;
    let mut walk_body = [0u8; 128];
    let wn = WalkReq { new_fid: fid, path }
        .encode(&mut walk_body)
        .map_err(|e| format!("{e:?}"))?;
    w.push_op(Opcode::Walk, 0, Status::Ok, &walk_body[..wn])
        .map_err(|e| format!("{e:?}"))?
        .push_op(Opcode::Write, fid, Status::Ok, payload)
        .map_err(|e| format!("{e:?}"))?
        .push_op(Opcode::Clunk, fid, Status::Ok, &[])
        .map_err(|e| format!("{e:?}"))?;
    let len = w.finish().map_err(|e| format!("{e:?}"))?;

    let raw = client.send_frame(&buf[..len]).await?;
    let resp = maybe_decompress(&raw);
    let view = FrameView::parse_and_validate(&resp).map_err(|e| format!("{e:?}"))?;
    let write_op = view.ops().nth(1).ok_or("missing Write response op")?;
    if Status::from_u16(write_op.header.status) != Status::Ok {
        return Err(format!("write failed for {path}: status={}", write_op.header.status).into());
    }
    Ok(())
}

fn build_chat_node(peer_label: &str) -> X9NodeHandle {
    let title = format!("x9-chat ({peer_label})");
    X9App::new("x9-chat")
        .crdt_map("/chat/room")
        .ui("/ui/index", |ui| {
            let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, &title, "", 0);
            ui.add(
                root,
                UiKind::Metric,
                style::MONO,
                "Room Digest",
                "/chat/room/digest",
                0,
            );
            ui.add(
                root,
                UiKind::Text,
                style::BORDER,
                "Messages",
                "/chat/room/summary",
                0,
            );
            ui.add(
                root,
                UiKind::Button,
                style::ACCENT,
                "Send Message",
                "/chat/room",
                1,
            );
        })
        .build_server()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Boot two live encrypted X9 chat nodes on ephemeral UDP ports.
    let alice_node = build_chat_node("alice");
    let bob_node = build_chat_node("bob");

    let alice_pub = alice_node.noise_pubkey();
    let bob_pub = bob_node.noise_pubkey();

    let (alice_addr, alice_task) = alice_node.spawn_udp("127.0.0.1:0").await?;
    let (bob_addr, bob_task) = bob_node.spawn_udp("127.0.0.1:0").await?;

    println!("x9-chat: alice node listening on udp://{alice_addr}");
    println!("x9-chat: bob   node listening on udp://{bob_addr}");

    let alice_client = SxpUdpClient::connect(alice_addr, alice_pub).await?;
    let bob_client = SxpUdpClient::connect(bob_addr, bob_pub).await?;

    // Verify binary SXUI is served over encrypted Noise_IK UDP.
    let ui_bytes = sxp_read(&alice_client, 1, 10, "/ui/index").await?;
    let ui_tree = UiTreeView::parse(&ui_bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(ui_tree.node_count(), 4);

    // Alice and Bob each write messages to their local CRDT room over encrypted UDP.
    let mut alice_msgs = LwwMap::new();
    alice_msgs.set("0001_alice", b"[alice] Welcome to #x9-chat -- zero JS, zero broker!", 100, 1);
    alice_msgs.set("0003_alice", b"[alice] Shipping encrypted LwwMap deltas over Noise_IK UDP.", 300, 1);
    sxp_write(
        &alice_client,
        2,
        11,
        "/chat/room",
        &alice_msgs.encode_binary(),
    )
    .await?;

    let mut bob_msgs = LwwMap::new();
    bob_msgs.set("0002_bob", b"[bob] Hey Alice! Reading live from my own X9 node.", 200, 2);
    bob_msgs.set("0004_bob", b"[bob] Let's sync deltas and check our BLAKE3 state_digest().", 400, 2);
    sxp_write(
        &bob_client,
        1,
        11,
        "/chat/room",
        &bob_msgs.encode_binary(),
    )
    .await?;

    // Exchange compact binary LwwMap CRDT deltas over Noise_IK UDP.
    let alice_delta = sxp_read(&alice_client, 3, 12, "/chat/room").await?;
    let bob_delta = sxp_read(&bob_client, 2, 12, "/chat/room").await?;
    println!(
        "\nExchanging binary LwwMap deltas: alice={}B, bob={}B",
        alice_delta.len(),
        bob_delta.len()
    );

    sxp_write(&alice_client, 4, 13, "/chat/room", &bob_delta).await?;
    sxp_write(&bob_client, 3, 13, "/chat/room", &alice_delta).await?;

    // Verify both rooms converge to the exact same BLAKE3 state_digest().
    let alice_wire = sxp_read(&alice_client, 5, 14, "/chat/room").await?;
    let bob_wire = sxp_read(&bob_client, 4, 14, "/chat/room").await?;
    let alice_map = LwwMap::decode_binary(&alice_wire).ok_or("invalid alice LwwMap")?;
    let bob_map = LwwMap::decode_binary(&bob_wire).ok_or("invalid bob LwwMap")?;

    assert_eq!(
        alice_map.state_digest(),
        bob_map.state_digest(),
        "CRDT state_digest() must converge identically"
    );

    let alice_digest =
        String::from_utf8(sxp_read(&alice_client, 6, 15, "/chat/room/digest").await?)?;
    let bob_digest =
        String::from_utf8(sxp_read(&bob_client, 5, 15, "/chat/room/digest").await?)?;
    assert_eq!(alice_digest, bob_digest);

    let chat_log =
        String::from_utf8(sxp_read(&alice_client, 7, 16, "/chat/room/summary").await?)?;

    println!("\nConverged BLAKE3 state_digest: {alice_digest}");
    println!("Converged chat log ({} messages):", alice_map.len());
    for line in chat_log.lines() {
        if let Some((_, msg)) = line.split_once('=') {
            println!("  {msg}");
        }
    }

    alice_task.abort();
    bob_task.abort();
    Ok(())
}
