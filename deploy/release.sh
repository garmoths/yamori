#!/bin/sh
# Builds the program for every supported system into bin/release, with checksums:
#   sh deploy/release.sh
# The same source gives the same files, so others can check them.
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n 's/^const Number = "\(.*\)"$/\1/p' internal/build/build.go)
[ -n "$version" ] || { echo "no version found" >&2; exit 1; }
out=bin/release/$version
mkdir -p "$out"
for target in linux/amd64 linux/arm64 darwin/arm64 windows/amd64; do
	os=${target%/*} arch=${target#*/} ext=
	[ "$os" = windows ] && ext=.exe
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o "$out/nazar-$os-$arch$ext" ./cmd/nazar
done
cd "$out"
if command -v sha256sum >/dev/null; then sha256sum nazar-* >SHA256SUMS; else shasum -a 256 nazar-* >SHA256SUMS; fi
ls -l
