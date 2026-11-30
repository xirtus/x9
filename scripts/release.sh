#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"

cd "${ROOT_DIR}"

echo "==> Building release binaries (x9d, x9)..."
cargo build --release --bin x9d --bin x9

mkdir -p "${DIST_DIR}"
cp target/release/x9d "${DIST_DIR}/x9d"
cp target/release/x9 "${DIST_DIR}/x9"

echo "==> Computing SHA-256 checksums..."
(
  cd "${DIST_DIR}"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 x9d x9 > SHA256SUMS
  else
    sha256sum x9d x9 > SHA256SUMS
  fi
)

echo "==> Release artifacts in ${DIST_DIR}:"
ls -lh "${DIST_DIR}/x9d" "${DIST_DIR}/x9" "${DIST_DIR}/SHA256SUMS"
echo ""
cat "${DIST_DIR}/SHA256SUMS"
