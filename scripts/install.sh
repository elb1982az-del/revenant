#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
BIN="$REPO_DIR/bin/revenant.js"

if [ -f "$BIN" ]; then
  chmod +x "$BIN" 2>/dev/null || true
fi

if command -v npm >/dev/null 2>&1; then
  echo "Installing revenant with npm link..."
  if (cd "$REPO_DIR" && npm link); then
    echo "Installed. Run: revenant --help"
    exit 0
  fi
  echo "npm link failed; falling back to ~/.local/bin." >&2
fi

TARGET_DIR="$HOME/.local/bin"
TARGET="$TARGET_DIR/revenant"
mkdir -p "$TARGET_DIR"

if [ -e "$TARGET" ] && [ ! -L "$TARGET" ]; then
  echo "Error: $TARGET already exists and is not a symlink." >&2
  exit 1
fi

ln -sfn "$BIN" "$TARGET"
echo "Installed launcher: $TARGET -> $BIN"
echo "Add ~/.local/bin to PATH if needed:"
echo '  export PATH="$HOME/.local/bin:$PATH"'
