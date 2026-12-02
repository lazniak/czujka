#!/bin/sh
# Czujka installer for Linux and macOS. No root. Safe to run again (upgrade or repair).
#   sh scripts/install.sh [--source <binary>] [--no-start] [--skip-verify]
# The binary must match its line in SHA256SUMS next to it (S-15). --skip-verify installs without that check (your
# own build you trust); it prints a warning. The macOS quarantine flag is never removed by this script.
# Copies the binary to ~/.local/bin/czujka, records its SHA-256 in install.json (self-check binary.hash),
# adds ~/.local/bin to PATH in the shell profile when missing, installs autostart, starts the daemon.
set -eu

SOURCE=""
START=1
SKIP_VERIFY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --source) SOURCE="$2"; shift 2 ;;
    --no-start) START=0; shift ;;
    --skip-verify) SKIP_VERIFY=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$(uname -s)" in
  Linux) OS=linux; DATA_HOME="${CZUJKA_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/czujka}" ;;
  Darwin) OS=darwin; DATA_HOME="${CZUJKA_HOME:-$HOME/Library/Application Support/Czujka}" ;;
  *) echo "unsupported system: $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH=x64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

HERE="$(cd "$(dirname "$0")" && pwd)"
NAME="czujka-$OS-$ARCH"
if [ -z "$SOURCE" ]; then
  for c in "$HERE/czujka" "$HERE/$NAME" "$HERE/../dist/$NAME"; do
    if [ -f "$c" ]; then SOURCE="$c"; break; fi
  done
fi
[ -n "$SOURCE" ] && [ -f "$SOURCE" ] || { echo "binary not found; build it with: bun scripts/build.ts --target bun-$OS-$ARCH" >&2; exit 1; }

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

SRC_HASH="$(sha256 "$SOURCE")"
SUMS="$(dirname "$SOURCE")/SHA256SUMS"
WANT=""
if [ -f "$SUMS" ]; then
  WANT="$(grep " \*\{0,1\}$(basename "$SOURCE")\$" "$SUMS" | cut -d' ' -f1 | head -n 1 || true)"
fi
if [ -n "$WANT" ]; then
  if [ "$WANT" != "$SRC_HASH" ]; then echo "checksum mismatch for $(basename "$SOURCE"); download again" >&2; exit 1; fi
elif [ "$SKIP_VERIFY" = 1 ]; then
  echo "!!! WARNING: SHA256SUMS check SKIPPED (--skip-verify). Install only a binary you built yourself or verified another way. !!!" >&2
else
  echo "no SHA256SUMS line for $(basename "$SOURCE") next to the binary; use the release files as they are, or --skip-verify for your own build" >&2
  exit 1
fi

BIN_DIR="$HOME/.local/bin"
DEST="$BIN_DIR/czujka"
mkdir -p "$BIN_DIR"
umask 077
mkdir -p "$DATA_HOME"
chmod 700 "$DATA_HOME"

if [ -x "$DEST" ]; then "$DEST" stop >/dev/null 2>&1 || true; fi

TMP="$BIN_DIR/.czujka.$$.tmp"
cp "$SOURCE" "$TMP"
chmod 755 "$TMP"
mv -f "$TMP" "$DEST"
HASH="$(sha256 "$DEST")"
[ "$HASH" = "$SRC_HASH" ] || { echo "copy verification failed" >&2; exit 1; }
# Gatekeeper: the quarantine flag stays. When macOS blocks the first start, the user decides (S-15).
if [ "$OS" = darwin ] && /usr/bin/xattr -p com.apple.quarantine "$DEST" >/dev/null 2>&1; then
  echo "macOS marked this binary as downloaded. If it does not start, check where it came from, then allow it in" >&2
  echo "System Settings > Privacy & Security (\"Open Anyway\"). This script does not remove the mark." >&2
fi

json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
VERSION="$("$DEST" version)"
VERSION="${VERSION#czujka }"
INFO_TMP="$DATA_HOME/.install.$$.tmp"
printf '{\n  "name": "czujka",\n  "version": "%s",\n  "path": "%s",\n  "sha256": "%s",\n  "installedAt": "%s"\n}\n' \
  "$(json_escape "$VERSION")" "$(json_escape "$DEST")" "$HASH" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$INFO_TMP"
chmod 600 "$INFO_TMP"
mv -f "$INFO_TMP" "$DATA_HOME/install.json"

# PATH: one guarded line in the login profile(s), only when ~/.local/bin is not on PATH yet.
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    LINE='export PATH="$HOME/.local/bin:$PATH" # czujka'
    for PROFILE in "$HOME/.profile" "$HOME/.zprofile"; do
      if [ "$PROFILE" = "$HOME/.zprofile" ] && [ "$OS" != darwin ] && [ ! -f "$PROFILE" ]; then continue; fi
      if [ ! -f "$PROFILE" ] || ! grep -q '# czujka$' "$PROFILE"; then printf '\n%s\n' "$LINE" >> "$PROFILE"; fi
    done
    echo "Added ~/.local/bin to PATH (new terminals)."
    ;;
esac

"$DEST" service install
if [ "$START" = 1 ]; then "$DEST" start; fi
echo "Czujka $VERSION installed: $DEST"
