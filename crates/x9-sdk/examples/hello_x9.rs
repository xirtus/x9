use x9_sdk::*;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (app, banner_uri) = X9App::new("hello-x9")
        .blob(b"Welcome to X9: zero HTML, zero JS, 100% encrypted Noise_IK + BLAKE3.");

    let handle = app
        .ui("/ui/index", |ui| {
            let root = ui.add(NO_NODE, UiKind::StackV, style::FILL, "Hello X9", "", 0);
            ui.add(root, UiKind::Text, style::BORDER, "Banner", &banner_uri, 0);
            ui.add(root, UiKind::Metric, style::MONO, "Status", "/api/status", 0);
            ui.add(
                root,
                UiKind::Button,
                style::ACCENT,
                "Greet",
                "/actions/greet",
                1,
            );
            ui.add(
                root,
                UiKind::Text,
                style::MONO,
                "Last Greeting",
                "/actions/greet/out",
                0,
            );
        })
        .route_read("/api/status", || b"online // 0ms".to_vec())
        .route_action("/actions/greet", |input| {
            let name = String::from_utf8_lossy(input);
            format!("Hello, {}!", name.trim()).into_bytes()
        })
        .build_server();

    println!("Serving '{}' on udp://127.0.0.1:9000", handle.name());
    println!("Noise pubkey: {}", encode_hex(&handle.noise_pubkey()));
    println!("Banner blob:  {banner_uri}");

    handle.serve("127.0.0.1:9000").await
}
