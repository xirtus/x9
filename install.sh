#!/bin/sh
set -eu

REPO="${X9_REPO:-xirtus/x9}"
VERSION="${X9_VERSION:-v0.1.0}"
INSTALL_DIR="${X9_INSTALL_DIR:-$HOME/.local/bin}"

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
}

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        err "required command not found: $1"
        exit 1
    fi
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Darwin) os_id="darwin" ;;
        Linux)  os_id="linux" ;;
        *)      os_id="unknown" ;;
    esac

    case "$arch" in
        arm64|aarch64) arch_id="arm64" ;;
        x86_64|amd64)  arch_id="x86_64" ;;
        *)             arch_id="unknown" ;;
    esac

    if [ "$os_id" = "unknown" ] || [ "$arch_id" = "unknown" ]; then
        printf '%s' "unsupported:${os}-${arch}"
    else
        printf '%s-%s' "$os_id" "$arch_id"
    fi
}

print_cargo_fallback() {
    say ""
    say "No prebuilt binary is available for this platform (${1})."
    say "Build and install from source with Rust/Cargo instead:"
    say ""
    say "  cargo install --git https://github.com/${REPO}"
    say ""
}

verify_sha256() {
    archive_file="$1"
    sums_file="$2"
    archive_name="$3"

    expected="$(awk -v name="$archive_name" '$2 == name || $2 == "*" name { print $1; exit }' "$sums_file")"
    if [ -z "$expected" ]; then
        err "could not find checksum entry for ${archive_name} in SHA256SUMS"
        exit 1
    fi

    if command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive_file" | awk '{ print $1 }')"
    elif command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive_file" | awk '{ print $1 }')"
    else
        err "neither shasum nor sha256sum is available to verify checksum"
        exit 1
    fi

    if [ "$actual" != "$expected" ]; then
        err "SHA-256 mismatch for ${archive_name}"
        err "  expected: ${expected}"
        err "  actual:   ${actual}"
        exit 1
    fi
    say "==> Verified SHA-256 checksum (${actual})"
}

main() {
    need_cmd curl
    need_cmd tar

    target="$(detect_target)"
    case "$target" in
        unsupported:*)
            print_cargo_fallback "${target#unsupported:}"
            exit 1
            ;;
    esac

    archive_name="x9-${VERSION}-${target}.tar.gz"
    base_url="https://github.com/${REPO}/releases/latest/download"
    archive_url="${base_url}/${archive_name}"
    sums_url="${base_url}/SHA256SUMS"

    tmp_dir="$(mktemp -d 2>/dev/null || mktemp -d -t x9-install)"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    say "==> Installing X9 Protocol (${VERSION}) for ${target}..."
    say "==> Downloading ${archive_url}"
    if ! curl -fsSL -o "${tmp_dir}/${archive_name}" "$archive_url"; then
        print_cargo_fallback "$target"
        exit 1
    fi

    say "==> Downloading ${sums_url}"
    if ! curl -fsSL -o "${tmp_dir}/SHA256SUMS" "$sums_url"; then
        err "failed to download SHA256SUMS from ${sums_url}"
        exit 1
    fi

    verify_sha256 "${tmp_dir}/${archive_name}" "${tmp_dir}/SHA256SUMS" "$archive_name"

    tar -xzf "${tmp_dir}/${archive_name}" -C "$tmp_dir"

    mkdir -p "$INSTALL_DIR"
    cp "${tmp_dir}/x9d" "${INSTALL_DIR}/x9d"
    cp "${tmp_dir}/x9" "${INSTALL_DIR}/x9"
    chmod 755 "${INSTALL_DIR}/x9d" "${INSTALL_DIR}/x9"

    say "==> Installed x9d and x9 to ${INSTALL_DIR}"
    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*) ;;
        *)
            say ""
            say "Add ${INSTALL_DIR} to your PATH:"
            say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
            ;;
    esac

    say ""
    say "Quickstart:"
    say "  x9 demo                                        # 1-second encrypted mesh showcase"
    say "  x9d --name local --http-bridge 127.0.0.1:7980  # boot local X9 daemon"
}

main "$@"
