#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
BIN="$REPO_DIR/bin/revenant.js"
RUN_DEMO=0

for arg in "$@"; do
  case "$arg" in
    --demo)
      RUN_DEMO=1
      ;;
    --help|-h)
      echo "Usage: ./scripts/install.sh [--demo]"
      echo "  Installs the revenant launcher; --demo also runs 'revenant demo'."
      exit 0
      ;;
    *)
      echo "Error: unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

if [ -f "$BIN" ]; then
  chmod +x "$BIN" 2>/dev/null || true
fi

INSTALLED=0
if command -v npm >/dev/null 2>&1; then
  echo "Installing revenant with npm link..."
  if (cd "$REPO_DIR" && npm link); then
    echo "Installed. Run: revenant --help"
    INSTALLED=1
  else
    echo "npm link failed; falling back to ~/.local/bin." >&2
  fi
fi

if [ "$INSTALLED" -eq 0 ]; then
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
  INSTALLED=1
fi

if [ "$RUN_DEMO" -eq 1 ]; then
  if command -v revenant >/dev/null 2>&1; then
    exec revenant demo
  fi
  echo "Running bundled demo via node..."
  exec node "$BIN" demo
fi
