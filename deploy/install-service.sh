#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

NODE_NAME="$(hostname -s 2>/dev/null || hostname || echo "x9-node")"
X9D_BIN=""
SEEDS=()

usage() {
    cat <<'EOF'
Usage: install-service.sh [OPTIONS]

Install and enable the X9 Protocol daemon (x9d) as a persistent service
(systemd on Linux, launchd user agent on macOS).

Options:
  --name <node>          Human-readable node name (default: system hostname)
  --seed <addr:pubkey>   WAN / Headscale gossip seed peer (repeatable)
  --bin <path>           Path to x9d binary (auto-detected if omitted)
  -h, --help             Show this help message

Examples:
  ./deploy/install-service.sh --name vps-seed
  ./deploy/install-service.sh --name zimacube --seed 100.64.0.1:7978:<64-hex-pubkey>
  ./deploy/install-service.sh --name macbook --seed 100.64.0.1:7978:<64-hex-pubkey>
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --name)
            [ $# -ge 2 ] || { echo "error: --name requires a value" >&2; exit 1; }
            NODE_NAME="$2"
            shift 2
            ;;
        --seed)
            [ $# -ge 2 ] || { echo "error: --seed requires <addr:pubkey>" >&2; exit 1; }
            SEEDS+=("$2")
            shift 2
            ;;
        --bin)
            [ $# -ge 2 ] || { echo "error: --bin requires a path" >&2; exit 1; }
            X9D_BIN="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

find_x9d() {
    if [ -n "$X9D_BIN" ]; then
        if [ ! -x "$X9D_BIN" ]; then
            echo "error: x9d binary not executable at $X9D_BIN" >&2
            exit 1
        fi
        printf '%s' "$X9D_BIN"
        return
    fi

    for candidate in \
        "$HOME/.local/bin/x9d" \
        "/usr/local/bin/x9d" \
        "$(command -v x9d 2>/dev/null || true)"; do
        if [ -n "$candidate" ] && [ -x "$candidate" ]; then
            printf '%s' "$candidate"
            return
        fi
    done

    echo "error: could not find x9d binary. Install it first via install.sh or pass --bin <path>." >&2
    exit 1
}

install_macos() {
    local bin_path data_dir log_dir plist_dir plist_path uid
    bin_path="$(find_x9d)"
    data_dir="$HOME/Library/Application Support/x9"
    log_dir="$HOME/Library/Logs/x9"
    plist_dir="$HOME/Library/LaunchAgents"
    plist_path="${plist_dir}/com.xirtus.x9d.plist"
    uid="$(id -u)"

    mkdir -p "$data_dir" "$log_dir" "$plist_dir"

    {
        cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.xirtus.x9d</string>

    <key>ProgramArguments</key>
    <array>
        <string>${bin_path}</string>
        <string>--name</string>
        <string>${NODE_NAME}</string>
        <string>--data-dir</string>
        <string>${data_dir}</string>
        <string>--udp-bind</string>
        <string>0.0.0.0:7978</string>
        <string>--ws-bind</string>
        <string>127.0.0.1:7979</string>
        <string>--http-bridge</string>
        <string>127.0.0.1:7980</string>
EOF
        if [ "${#SEEDS[@]}" -gt 0 ]; then
            for seed in "${SEEDS[@]}"; do
                printf '        <string>--seed</string>\n'
                printf '        <string>%s</string>\n' "$seed"
            done
        fi
        cat <<EOF
    </array>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <true/>

    <key>StandardOutPath</key>
    <string>${log_dir}/x9d.log</string>

    <key>StandardErrorPath</key>
    <string>${log_dir}/x9d.err.log</string>
</dict>
</plist>
EOF
    } > "$plist_path"

    launchctl bootout "gui/${uid}/com.xirtus.x9d" >/dev/null 2>&1 || true
    if ! launchctl bootstrap "gui/${uid}" "$plist_path" 2>/dev/null; then
        launchctl unload "$plist_path" >/dev/null 2>&1 || true
        launchctl load -w "$plist_path"
    fi

    echo "==> Installed and started macOS launchd agent: com.xirtus.x9d"
    echo "    Node name: ${NODE_NAME}"
    echo "    Binary:    ${bin_path}"
    echo "    Plist:     ${plist_path}"
    echo "    Logs:      ${log_dir}/x9d.log"
    echo ""
    echo "View startup banner & Noise PubKey:"
    echo "  tail -n 30 \"${log_dir}/x9d.log\""
}

install_linux() {
    local bin_path sudo_cmd="" seed_args=""
    bin_path="$(find_x9d)"

    if [ "$(id -u)" -ne 0 ]; then
        if command -v sudo >/dev/null 2>&1; then
            sudo_cmd="sudo"
        else
            echo "error: installing systemd service on Linux requires root or sudo" >&2
            exit 1
        fi
    fi

    if [ "$bin_path" != "/usr/local/bin/x9d" ]; then
        $sudo_cmd install -m 0755 "$bin_path" /usr/local/bin/x9d
    fi

    if ! id -u x9 >/dev/null 2>&1; then
        $sudo_cmd useradd --system --no-create-home --home-dir /var/lib/x9 --shell /usr/sbin/nologin x9 \
            || $sudo_cmd useradd --system --no-create-home --home-dir /var/lib/x9 --shell /sbin/nologin x9
    fi

    $sudo_cmd mkdir -p /var/lib/x9 /etc/x9
    $sudo_cmd chown -R x9:x9 /var/lib/x9

    if [ "${#SEEDS[@]}" -gt 0 ]; then
        for seed in "${SEEDS[@]}"; do
            seed_args="${seed_args:+${seed_args} }--seed ${seed}"
        done
    fi

    {
        printf 'X9_NODE_NAME=%s\n' "$NODE_NAME"
        printf 'X9_SEED_ARGS=%s\n' "$seed_args"
    } | $sudo_cmd tee /etc/x9/x9d.env >/dev/null
    $sudo_cmd chmod 0644 /etc/x9/x9d.env

    $sudo_cmd install -m 0644 "${SCRIPT_DIR}/x9d.service" /etc/systemd/system/x9d.service
    $sudo_cmd systemctl daemon-reload
    $sudo_cmd systemctl enable --now x9d.service

    echo "==> Installed and started Linux systemd unit: x9d.service"
    echo "    Node name: ${NODE_NAME}"
    echo "    Env file:  /etc/x9/x9d.env"
    echo "    Unit:      /etc/systemd/system/x9d.service"
    echo ""
    echo "View startup banner & Noise PubKey:"
    echo "  sudo journalctl -u x9d -n 30 --no-pager"
}

case "$(uname -s)" in
    Darwin) install_macos ;;
    Linux)  install_linux ;;
    *)
        echo "error: unsupported OS: $(uname -s)" >&2
        exit 1
        ;;
esac
