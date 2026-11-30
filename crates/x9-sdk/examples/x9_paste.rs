//! Encrypted content-addressed BLAKE3 pastebin (`hash://blake3:...`) with zero
//! database, automatic deduplication, and zero JavaScript.
//!
//! Boots an `X9App` serving a binary `SXUI` `/ui/index`, stores a code snippet
//! via `.blob(...)`, proves identical content hashes to the exact same URI, and
//! fetches + cryptographically verifies the snippet over encrypted `Noise_IK`
//! UDP using `Opcode::HashFetch`.
//!
//! Run with:
//! ```bash
//! cargo run -p x9-sdk --example x9_paste
//! ```

use sxp_wire::payload::{HashChunkResp, HashFetchReq, ReadReq, WalkReq};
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

async fn sxp_hash_fetch(
    client: &SxpUdpClient,
    seq: u64,
    digest: [u8; 32],
    chunk_index: u32,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buf = vec![0u8; 256];
    let mut w = FrameWriter::new(&mut buf, 1, seq, 0, 0).map_err(|e| format!("{e:?}"))?;
    let mut req_body = [0u8; HashFetchReq::ENCODED_LEN];
    HashFetchReq {
        digest,
        chunk_index,
    }
    .encode(&mut req_body)
    .map_err(|e| format!("{e:?}"))?;
    w.push_op(Opcode::HashFetch, 0, Status::Ok, &req_body)
        .map_err(|e| format!("{e:?}"))?;
    let len = w.finish().map_err(|e| format!("{e:?}"))?;

    let raw = client.send_frame(&buf[..len]).await?;
    let resp = maybe_decompress(&raw);
    let view = FrameView::parse_and_validate(&resp).map_err(|e| format!("{e:?}"))?;
    let op = view.ops().next().ok_or("missing HashFetch response op")?;
    if Status::from_u16(op.header.status) != Status::Ok {
        return Err(format!("HashFetch failed: status={}", op.header.status).into());
    }
    let chunk = HashChunkResp::decode(op.body).map_err(|e| format!("{e:?}"))?;
    Ok(chunk.data.to_vec())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let snippet = br#"fn fib(n: u64) -> u64 {
    (0..n).fold((0, 1), |(a, b), _| (b, a + b)).0
}"#;

    // Store the snippet twice to prove automatic content-addressed deduplication.
    let (app, paste_uri) = X9App::new("x9-paste").blob(snippet);
    let (app, duplicate_uri) = app.blob(snippet);
    assert_eq!(
        paste_uri, duplicate_uri,
        "identical content must hash to the exact same BLAKE3 URI"
    );

    let handle = app
        .ui("/ui/index", |ui| {
            let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, "x9-paste", "", 0);
            ui.add(
                root,
                UiKind::Metric,
                style::MONO,
                "Paste URI",
                &paste_uri,
                0,
            );
            ui.add(
                root,
                UiKind::Text,
                style::BORDER | style::MONO,
                "Snippet",
                &paste_uri,
                0,
            );
        })
        .build_server();

    let pubkey = handle.noise_pubkey();
    let (addr, server_task) = handle.spawn_udp("127.0.0.1:0").await?;
    println!("x9-paste: listening on udp://{addr}");
    println!("x9-paste: deduplicated URI = {paste_uri}");

    let client = SxpUdpClient::connect(addr, pubkey).await?;

    // 1. Fetch binary SXUI at /ui/index over Noise_IK UDP and discover the blob URI.
    let ui_bytes = sxp_read(&client, 1, 10, "/ui/index").await?;
    let ui_tree = UiTreeView::parse(&ui_bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(ui_tree.node_count(), 3);
    let discovered_uri = ui_tree.binding(&ui_tree.node(2).ok_or("missing snippet node")?);
    assert_eq!(discovered_uri, paste_uri);

    // 2. Fetch the content-addressed blob via Opcode::HashFetch and cryptographically verify it.
    let digest = parse_hash_uri(discovered_uri).ok_or("invalid hash://blake3 URI")?;
    let fetched = sxp_hash_fetch(&client, 2, digest, 0).await?;
    assert!(
        verify_blob(&digest, &fetched),
        "BLAKE3 cryptographic verification failed"
    );
    assert_eq!(fetched.as_slice(), snippet);

    println!("\nHashFetch verified ({} bytes, BLAKE3 integrity OK):", fetched.len());
    println!("{}", String::from_utf8_lossy(&fetched));
    println!("\nDeduplication proof: put #1 == put #2 == {duplicate_uri}");

    server_task.abort();
    Ok(())
}
