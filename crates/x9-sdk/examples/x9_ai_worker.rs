//! Distributed AI inference worker over encrypted `Noise_IK` UDP — zero REST,
//! zero gRPC boilerplate, zero Redis queue, and zero JavaScript.
//!
//! Exports a declarative binary `SXUI` telemetry + action UI at `/ui/index`,
//! live GPU queue telemetry at `/gpu0/queue`, and an interactive inference
//! endpoint at `/actions/infer` -> `/actions/infer/out`. Dispatches a prompt
//! via a single compound `Walk + Write + Clunk` frame over encrypted UDP, reads
//! the result from `/actions/infer/out`, and prints end-to-end latency in µs.
//!
//! Run with:
//! ```bash
//! cargo run -p x9-sdk --example x9_ai_worker
//! ```

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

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

async fn sxp_write_clunk(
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
    let ops: Vec<_> = view.ops().collect();
    if ops.len() != 3 {
        return Err(format!("expected 3 ops (Walk+Write+Clunk), got {}", ops.len()).into());
    }
    for (idx, op) in ops.iter().enumerate() {
        if Status::from_u16(op.header.status) != Status::Ok {
            return Err(format!("op[{idx}] failed: status={}", op.header.status).into());
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let completed = Arc::new(AtomicU64::new(0));
    let completed_for_queue = Arc::clone(&completed);
    let completed_for_infer = Arc::clone(&completed);

    let worker = X9App::new("x9-ai-worker")
        .ui("/ui/index", |ui| {
            let root = ui.add(
                NO_NODE,
                UiKind::StackV,
                style::FILL,
                "X9 AI Inference Worker (gpu0)",
                "",
                0,
            );
            ui.add(
                root,
                UiKind::Metric,
                style::MONO,
                "GPU Queue",
                "/gpu0/queue",
                0,
            );
            ui.add(
                root,
                UiKind::Button,
                style::ACCENT,
                "Run Inference",
                "/actions/infer",
                1,
            );
            ui.add(
                root,
                UiKind::Text,
                style::BORDER,
                "Inference Output",
                "/actions/infer/out",
                0,
            );
        })
        .route_read("/gpu0/queue", move || {
            let done = completed_for_queue.load(Ordering::SeqCst);
            format!("device=gpu0 model=x9-tiny-7b-q4 queued=0 completed={done}").into_bytes()
        })
        .route_action("/actions/infer", move |input| {
            let job_id = completed_for_infer.fetch_add(1, Ordering::SeqCst) + 1;
            let prompt = String::from_utf8_lossy(input);
            let token_count = prompt.split_whitespace().count();
            format!(
                "[job #{job_id} | gpu0 | {token_count} prompt tokens]\n\
                 Response: X9 replaces HTTP + JSON + JS + OAuth with encrypted Plan 9 namespaces over Noise_IK UDP."
            )
            .into_bytes()
        })
        .build_server();

    let pubkey = worker.noise_pubkey();
    let (addr, server_task) = worker.spawn_udp("127.0.0.1:0").await?;
    println!("x9-ai-worker: listening on udp://{addr}");

    let client = SxpUdpClient::connect(addr, pubkey).await?;

    // 1. Inspect binary SXUI and initial /gpu0/queue telemetry over encrypted UDP.
    let ui_bytes = sxp_read(&client, 1, 10, "/ui/index").await?;
    let ui_tree = UiTreeView::parse(&ui_bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(ui_tree.node_count(), 4);

    let queue_before = String::from_utf8(sxp_read(&client, 2, 11, "/gpu0/queue").await?)?;
    println!("Telemetry (before): {queue_before}");

    // 2. Dispatch prompt via compound Walk + Write + Clunk and read /actions/infer/out.
    let prompt = b"Summarize why X9 needs zero JavaScript for distributed AI workers.";
    let t0 = Instant::now();
    sxp_write_clunk(&client, 3, 12, "/actions/infer", prompt).await?;
    let result = String::from_utf8(sxp_read(&client, 4, 13, "/actions/infer/out").await?)?;
    let elapsed_us = t0.elapsed().as_micros();

    let queue_after = String::from_utf8(sxp_read(&client, 5, 14, "/gpu0/queue").await?)?;
    assert!(result.contains("[job #1 | gpu0 |"));
    assert!(queue_after.contains("completed=1"));

    println!("\nPrompt:  {}", String::from_utf8_lossy(prompt));
    println!("Output:\n{result}");
    println!("\nTelemetry (after):  {queue_after}");
    println!("Encrypted Noise_IK roundtrip latency: {elapsed_us} µs");

    server_task.abort();
    Ok(())
}
