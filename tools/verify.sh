#!/bin/sh
# Complete deterministic engine/backend suite; --sockets selects actual TCP/Unix listeners.
set -eu
client_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
api_root="$client_root/../quorum-api"
if [ "$#" -eq 1 ] && [ "$1" = "--sockets" ]; then
    export COPPICE_TEST_SOCKET_TRANSPORT=1
elif [ "$#" -ne 0 ]; then
    echo "usage: sh tools/verify.sh [--sockets]" >&2
    exit 2
fi
cargo fmt --manifest-path "$client_root/Cargo.toml" --all -- --check
cargo fmt --manifest-path "$api_root/coppice/Cargo.toml" -- --check
cargo test --manifest-path "$client_root/Cargo.toml" --locked --offline --workspace --all-features --all-targets
cargo clippy --manifest-path "$client_root/Cargo.toml" --locked --offline --workspace --all-features --all-targets -- -D warnings
cargo test --manifest-path "$api_root/coppice/Cargo.toml" --locked --offline --all-targets
cargo clippy --manifest-path "$api_root/coppice/Cargo.toml" --locked --offline --all-targets -- -D warnings
python3 "$client_root/tools/check_engine_origin.py"
python3 "$api_root/tools/sync_bundle.py" --check
cd "$api_root"
"${GO:-go}" test ./...
