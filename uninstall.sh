#!/bin/sh
set -eu

if [ "$#" -ne 0 ]; then
    echo 'Usage: ./uninstall.sh (configuration and credentials are preserved)' >&2
    exit 2
fi
bin_dir=${TOPSAG_BIN_DIR:-"$HOME/.local/bin"}
rm -f "$bin_dir/topsag"
printf 'Removed %s/topsag\nConfiguration and credentials are preserved.\n' "$bin_dir"
