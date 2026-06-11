#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS_DIR="${BOASAN_TOOLS_DIR:-$ROOT_DIR/.tools}"
SRC_DIR="${E9PATCH_SRC_DIR:-$TOOLS_DIR/e9patch}"
BIN_DIR="$TOOLS_DIR/bin"
REPO_URL="${E9PATCH_REPO_URL:-https://github.com/GJDuck/e9patch.git}"
REF="${E9PATCH_REF:-v1.0.0}"

usage() {
  cat >&2 <<'USAGE'
Usage:
  scripts/install_e9patch.sh [--apt]

Options:
  --apt   install Ubuntu/Debian build dependencies with sudo apt-get first

Environment:
  BOASAN_TOOLS_DIR   install root, default .tools
  E9PATCH_SRC_DIR    source checkout directory, default .tools/e9patch
  E9PATCH_REPO_URL   repository URL, default https://github.com/GJDuck/e9patch.git
  E9PATCH_REF        git ref, default v1.0.0
USAGE
}

APT=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --apt)
      APT=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage
      exit 2
      ;;
  esac
  shift
done

if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
  echo "E9Patch must be built on x86-64 Linux for BOASan's current backend." >&2
  exit 1
fi

if [[ "$APT" -eq 1 ]]; then
  sudo apt-get update
  sudo apt-get install -y build-essential git xxd markdown zlib1g-dev
fi

mkdir -p "$TOOLS_DIR" "$BIN_DIR"
if [[ ! -d "$SRC_DIR/.git" ]]; then
  git clone "$REPO_URL" "$SRC_DIR"
fi

git -C "$SRC_DIR" fetch --tags origin
git -C "$SRC_DIR" checkout "$REF"

if [[ -f "$SRC_DIR/src/e9tool/e9action.cpp" ]] && ! grep -q '#include <sstream>' "$SRC_DIR/src/e9tool/e9action.cpp"; then
  python3 - "$SRC_DIR/src/e9tool/e9action.cpp" <<'PY'
from __future__ import annotations

import sys
from pathlib import Path

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
needle = "#include <string>\n"
if needle in text:
    text = text.replace(needle, needle + "#include <sstream>\n", 1)
else:
    text = "#include <sstream>\n" + text
path.write_text(text, encoding="utf-8")
PY
fi

(
  cd "$SRC_DIR"
  ./build.sh
)

ln -sf "$SRC_DIR/e9tool" "$BIN_DIR/e9tool"
ln -sf "$SRC_DIR/e9patch" "$BIN_DIR/e9patch"
if [[ -x "$SRC_DIR/e9compile.sh" ]]; then
  ln -sf "$SRC_DIR/e9compile.sh" "$BIN_DIR/e9compile.sh"
fi

cat <<EOF
E9Patch installed.
  source: $SRC_DIR
  e9tool: $BIN_DIR/e9tool

Add to PATH:
  export PATH="$BIN_DIR:\$PATH"
EOF
