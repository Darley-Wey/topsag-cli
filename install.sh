#!/bin/sh
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bin_dir=${TOPSAG_BIN_DIR:-"$HOME/.local/bin"}
source_binary=${1:-"$repo/dist/topsag"}

if [ "$#" -gt 1 ]; then
    echo "Usage: ./install.sh [path/to/topsag]" >&2
    exit 2
fi
if [ ! -f "$source_binary" ]; then
    if [ "$#" -ne 0 ]; then
        echo "Binary not found: $source_binary" >&2
        exit 1
    fi
    (cd "$repo" && make build)
fi
mkdir -p "$bin_dir"
install -m 755 "$source_binary" "$bin_dir/topsag"
printf 'Installed %s/topsag\nRun: %s/topsag login\n' "$bin_dir" "$bin_dir"
printf 'Add this directory to PATH if needed: %s\n' "$bin_dir"
