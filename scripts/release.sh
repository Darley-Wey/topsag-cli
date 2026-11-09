#!/bin/sh
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
go_cmd=${GO:-go}
version=${VERSION:-dev}
case "$version" in *[!a-zA-Z0-9._-]*|'') echo 'Invalid VERSION' >&2; exit 2;; esac
out="dist/release/$version"
mkdir -p "$out"
for platform in darwin/arm64 darwin/amd64 linux/arm64 linux/amd64 windows/arm64 windows/amd64; do
    target_os=${platform%/*}
    target_arch=${platform#*/}
    name="topsag_${version}_${target_os}_${target_arch}"
    staging=$(mktemp -d "${TMPDIR:-/tmp}/topsag-release.XXXXXX")
    trap 'rm -rf "$staging"' EXIT HUP INT TERM
    executable=topsag
    if [ "$target_os" = windows ]; then executable=topsag.exe; fi
    CGO_ENABLED=0 GOOS="$target_os" GOARCH="$target_arch" "$go_cmd" build \
        -trimpath -ldflags "-s -w -X main.version=$version" -o "$staging/$executable" ./cmd/topsag
    cp README.md LICENSE "$staging/"
    if [ "$target_os" = windows ]; then
        archive="$repo/$out/$name.zip"
        rm -f "$archive"
        (cd "$staging" && zip -q "$archive" "$executable" README.md LICENSE)
    else
        COPYFILE_DISABLE=1 tar -czf "$out/$name.tar.gz" -C "$staging" "$executable" README.md LICENSE
    fi
    rm -rf "$staging"
    trap - EXIT HUP INT TERM
    printf 'Built %s\n' "$name"
done
(
    cd "$out"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum ./*.tar.gz ./*.zip > checksums.txt
    else
        shasum -a 256 ./*.tar.gz ./*.zip > checksums.txt
    fi
)
printf 'Release artifacts: %s\n' "$out"
