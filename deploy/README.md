# X9 Fleet Deployment Kit (5-Minute Rollout)

Deploy a persistent, encrypted `Noise_IK` UDP mesh across a Headscale / WAN fleet (**VPS Seed → ZimaCube → Beau-5090 → MacBook**) using hardened `systemd` units on Linux and a `launchd` user agent on macOS.

## Prerequisites

1. **Install `x9d` and `x9`** on each machine:
   ```sh
   curl -fsSL https://raw.githubusercontent.com/xirtus/x9/main/install.sh | sh
   ```
   *(If no prebuilt binary exists for your Linux arch, install via `cargo install --git https://github.com/xirtus/x9`.)*
2. **Allow UDP `7978`** on your Headscale tailnet or VPS firewall (`ufw allow 7978/udp`).
   - `:7979` (binary WebSocket) and `:7980` (HTTP bridge) bind to `127.0.0.1` only.

---

## Step 1: Boot the VPS Seed Node

On your always-on VPS (public IP or Headscale IP, e.g. `100.64.0.1`):

```bash
./deploy/install-service.sh --name vps-seed
```

Grab the VPS node's persistent **Noise PubKey** from the startup banner:

```bash
sudo journalctl -u x9d -n 30 --no-pager | grep -i pubkey
# Copy the 64-hex key, e.g. SEED_PUBKEY=<64-hex>
```

---

## Step 2: Join ZimaCube (Linux `systemd`)

On ZimaCube, point `x9d` at the VPS seed:

```bash
./deploy/install-service.sh \
  --name zimacube \
  --seed 100.64.0.1:7978:<SEED_PUBKEY>
```

The installer writes `/etc/x9/x9d.env`, installs `/etc/systemd/system/x9d.service` (`Restart=always`, `NoNewPrivileges=yes`, `ProtectSystem=strict`), and enables it on boot.

---

## Step 3: Join Beau-5090 (Linux `systemd`)

On your GPU workstation (`beau-5090`), join the same seed:

```bash
./deploy/install-service.sh \
  --name beau-5090 \
  --seed 100.64.0.1:7978:<SEED_PUBKEY>
```

If Ollama is running locally on `127.0.0.1:11434`, `x9d` automatically exposes `/actions/infer` over the encrypted mesh.

---

## Step 4: Join MacBook (macOS `launchd`)

On your MacBook:

```bash
./deploy/install-service.sh \
  --name macbook \
  --seed 100.64.0.1:7978:<SEED_PUBKEY>
```

This installs and loads `~/Library/LaunchAgents/com.xirtus.x9d.plist` with `RunAtLoad` and `KeepAlive`, storing persistent keys/blobs in `~/Library/Application Support/x9` and logs in `~/Library/Logs/x9/x9d.log`.

---

## Step 5: Verify Mesh Convergence

From any node (e.g. your MacBook), inspect the gossip table and measure encrypted RTT:

```bash
# View discovered fleet peers (vps-seed, zimacube, beau-5090, macbook)
x9 gossip 127.0.0.1:7978 <LOCAL_PUBKEY>

# Ping a remote node over Noise_IK UDP
x9 ping 100.64.0.1:7978 <SEED_PUBKEY> --count 5

# Open an interactive Plan 9 / X9 shell to any peer
x9 shell 100.64.0.1:7978 <SEED_PUBKEY>
```

### Managing Services

| Platform | Status / Logs | Restart | Stop / Uninstall |
| :--- | :--- | :--- | :--- |
| **Linux (`systemd`)** | `sudo journalctl -u x9d -f` | `sudo systemctl restart x9d` | `sudo systemctl disable --now x9d` |
| **macOS (`launchd`)** | `tail -f ~/Library/Logs/x9/x9d.log` | `launchctl kickstart -k gui/$(id -u)/com.xirtus.x9d` | `launchctl bootout gui/$(id -u)/com.xirtus.x9d` |
