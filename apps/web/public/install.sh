#!/usr/bin/env sh
set -eu

REPO="BurhaanAshraf/HookTap"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

for cmd in curl tar awk; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required command '$cmd' not found in PATH" >&2
    exit 1
  fi
done

RAW_OS="$(uname -s)"
case "$RAW_OS" in
  Linux)  OS="linux" ;;
  Darwin) OS="darwin" ;;
  *)
    echo "Error: unsupported OS '$RAW_OS' (supported: linux, darwin)" >&2
    exit 1
    ;;
esac

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64)  ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "Error: unsupported architecture '$RAW_ARCH' (supported: amd64, arm64)" >&2
    exit 1
    ;;
esac

ARCHIVE="hooktap_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/latest/download"

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t hooktap-install)"
STAGE_BIN=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [ -n "$STAGE_BIN" ]; then
    rm -f "$STAGE_BIN"
  fi
}
trap cleanup EXIT INT TERM HUP

echo "Downloading ${ARCHIVE} from ${REPO}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

EXPECTED_SUM="$(awk -v file="$ARCHIVE" '{ name = $2; sub(/^\*/, "", name); if (name == file) { print $1; exit } }' "${TMP_DIR}/checksums.txt")"
if [ -z "$EXPECTED_SUM" ]; then
  echo "Error: checksum entry for '${ARCHIVE}' not found in checksums.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SUM="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SUM="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "Error: neither sha256sum nor shasum found; cannot verify SHA256 checksum" >&2
  exit 1
fi

if [ "$ACTUAL_SUM" != "$EXPECTED_SUM" ]; then
  echo "Error: SHA256 checksum verification failed for ${ARCHIVE}" >&2
  echo "  expected: ${EXPECTED_SUM}" >&2
  echo "  actual:   ${ACTUAL_SUM}" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
if [ ! -f "${TMP_DIR}/hooktap" ]; then
  echo "Error: hooktap binary not found inside ${ARCHIVE}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
STAGE_BIN="${INSTALL_DIR}/.hooktap.tmp.$$"
cp "${TMP_DIR}/hooktap" "$STAGE_BIN"
chmod +x "$STAGE_BIN"
mv -f "$STAGE_BIN" "${INSTALL_DIR}/hooktap"
STAGE_BIN=""

echo "Installed hooktap to ${INSTALL_DIR}/hooktap"

case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    echo ""
    echo "Note: ${INSTALL_DIR} is not in your PATH."
    echo "Add it to your shell profile (e.g. ~/.bashrc or ~/.zshrc):"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
