#!/bin/sh
# Czujka uninstaller for Linux and macOS. Removes autostart, the binary and the PATH line we added.
# User data stays unless --purge is given.
#   sh scripts/uninstall.sh [--purge]
set -eu

PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

case "$(uname -s)" in
  Linux) DATA_HOME="${CZUJKA_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/czujka}" ;;
  Darwin) DATA_HOME="${CZUJKA_HOME:-$HOME/Library/Application Support/Czujka}" ;;
  *) echo "unsupported system" >&2; exit 1 ;;
esac

DEST="$HOME/.local/bin/czujka"
if [ -x "$DEST" ]; then
  "$DEST" service uninstall || echo "service uninstall failed, continuing" >&2
  "$DEST" stop >/dev/null 2>&1 || true
  rm -f "$DEST"
fi

# Remove only the line we added (marked "# czujka").
for PROFILE in "$HOME/.profile" "$HOME/.zprofile"; do
  if [ -f "$PROFILE" ] && grep -q '# czujka$' "$PROFILE"; then
    TMP="$PROFILE.czujka.$$.tmp"
    grep -v '# czujka$' "$PROFILE" > "$TMP" || true
    cat "$TMP" > "$PROFILE"
    rm -f "$TMP"
  fi
done

rm -f "$DATA_HOME/install.json"
if [ "$PURGE" = 1 ]; then
  rm -rf "$DATA_HOME"
  echo "Removed data: $DATA_HOME"
else
  echo "Data kept: $DATA_HOME (use --purge to remove it)"
fi
echo "Czujka removed."
