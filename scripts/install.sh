#!/bin/sh
# tidegate setup for macOS and Linux: build (if needed), install, connect agents.
# Usage, from the repository:  sh scripts/install.sh [--yes] [--browser brave|edge|chrome|chromium|none]
# Nothing here needs root. Every agent change is shown before it is made.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
browser=brave
yes=""
while [ $# -gt 0 ]; do
  case "$1" in
    --yes) yes="--yes" ;;
    --browser) shift; browser="$1" ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if ! command -v cargo >/dev/null 2>&1; then
  echo "Rust is needed to build tidegate: install it from https://rustup.rs, then run this again." >&2
  exit 1
fi
echo "Building tidegate (first build takes a few minutes)..."
cargo build --release --manifest-path "$repo/Cargo.toml"
target=$(cargo metadata --format-version 1 --no-deps --manifest-path "$repo/Cargo.toml" | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
built="$target/release/tidegate"

"$built" install --browser "$browser" $yes

state="${XDG_STATE_HOME:-$HOME/.local/state}"
echo
"$state/tidegate/bin/tidegate" doctor
