//! Two encrypted X9 nodes synchronizing a live multiplayer CRDT (`LwwMap`)
//! over UDP + `Noise_IK` and converging to the exact same BLAKE3 `state_digest()`.
//!
//! Run with:
//! ```bash
//! cargo run -p x9-sdk --example collab_board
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
        .map_err(|e| format!("{e:?}"))?;
    let len = w.finish().map_err(|e| format!("{e:?}"))?;

    let raw = client.send_frame(&buf[..len]).await?;
    let resp = maybe_decompress(&raw);
    let view = FrameView::parse_and_validate(&resp).map_err(|e| format!("{e:?}"))?;
    let read_op = view.ops().nth(1).ok_or("missing Read response op")?;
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
        .map_err(|e| format!("{e:?}"))?;
    let len = w.finish().map_err(|e| format!("{e:?}"))?;

    let raw = client.send_frame(&buf[..len]).await?;
    let resp = maybe_decompress(&raw);
    let view = FrameView::parse_and_validate(&resp).map_err(|e| format!("{e:?}"))?;
    let write_op = view.ops().nth(1).ok_or("missing Write response op")?;
    if Status::from_u16(write_op.header.status) != Status::Ok {
        return Err(format!("write failed: status={}", write_op.header.status).into());
    }
    Ok(())
}

fn build_board_node(name: &str) -> X9NodeHandle {
    X9App::new(name)
        .ui("/ui/index", |ui| {
            let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, name, "", 0);
            ui.add(root, UiKind::Metric, style::MONO, "BLAKE3 Digest", "/state/shared/digest", 0);
            ui.add(root, UiKind::Text, style::BORDER, "Shared Board", "/state/shared/summary", 0);
        })
        .crdt_map("/state/shared")
        .build_server()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let alpha = build_board_node("collab-alpha");
    let beta = build_board_node("collab-beta");

    let alpha_pub = alpha.noise_pubkey();
    let beta_pub = beta.noise_pubkey();

    let (alpha_addr, alpha_task) = alpha.spawn_udp("127.0.0.1:0").await?;
    let (beta_addr, beta_task) = beta.spawn_udp("127.0.0.1:0").await?;

    println!("Spawned collab-alpha on udp://{alpha_addr}");
    println!("Spawned collab-beta  on udp://{beta_addr}");

    let client_alpha = SxpUdpClient::connect(alpha_addr, alpha_pub).await?;
    let client_beta = SxpUdpClient::connect(beta_addr, beta_pub).await?;

    // 1. Ergonomic UTF-8 "key=value" writes directly over encrypted UDP + Noise_IK
    sxp_write(
        &client_alpha,
        1,
        10,
        "/state/shared",
        b"room=launch-war-room\nalpha_status=editing",
    )
    .await?;
    sxp_write(
        &client_beta,
        1,
        10,
        "/state/shared",
        b"beta_status=reviewing",
    )
    .await?;

    // 2. Concurrent conflicting binary LwwMap deltas at the same timestamp (actor_id breaks ties)
    let mut delta_alpha = LwwMap::new();
    delta_alpha.set("headline", b"Draft v1 (Alpha)", 1_000, 1);
    sxp_write(
        &client_alpha,
        2,
        11,
        "/state/shared",
        &delta_alpha.encode_binary(),
    )
    .await?;

    let mut delta_beta = LwwMap::new();
    delta_beta.set("headline", b"Final v1 (Beta)", 1_000, 2);
    sxp_write(
        &client_beta,
        2,
        11,
        "/state/shared",
        &delta_beta.encode_binary(),
    )
    .await?;

    let alpha_digest_pre =
        String::from_utf8(sxp_read(&client_alpha, 3, 12, "/state/shared/digest").await?)?;
    let beta_digest_pre =
        String::from_utf8(sxp_read(&client_beta, 3, 12, "/state/shared/digest").await?)?;
    println!("\nBefore sync:");
    println!("  alpha digest: {alpha_digest_pre}");
    println!("  beta  digest: {beta_digest_pre}");

    // 3. Exchange compact binary LwwMap wire snapshots over Noise_IK UDP
    let alpha_wire = sxp_read(&client_alpha, 4, 13, "/state/shared").await?;
    let beta_wire = sxp_read(&client_beta, 4, 13, "/state/shared").await?;
    println!(
        "\nSyncing binary deltas: alpha={} bytes, beta={} bytes",
        alpha_wire.len(),
        beta_wire.len()
    );

    sxp_write(&client_alpha, 5, 14, "/state/shared", &beta_wire).await?;
    sxp_write(&client_beta, 5, 14, "/state/shared", &alpha_wire).await?;

    // 4. Verify both nodes converged to the exact same BLAKE3 state digest & summary
    let alpha_digest =
        String::from_utf8(sxp_read(&client_alpha, 6, 15, "/state/shared/digest").await?)?;
    let beta_digest =
        String::from_utf8(sxp_read(&client_beta, 6, 15, "/state/shared/digest").await?)?;
    let alpha_summary =
        String::from_utf8(sxp_read(&client_alpha, 7, 16, "/state/shared/summary").await?)?;
    let beta_summary =
        String::from_utf8(sxp_read(&client_beta, 7, 16, "/state/shared/summary").await?)?;

    assert_eq!(alpha_digest, beta_digest, "CRDT BLAKE3 digests must match");
    assert_eq!(alpha_summary, beta_summary, "CRDT summaries must match");

    println!("\nAfter sync (CONVERGED!):");
    println!("  shared digest: {alpha_digest}");
    println!("  shared state:\n{}", alpha_summary
        .lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n"));

    alpha_task.abort();
    beta_task.abort();
    Ok(())
}
