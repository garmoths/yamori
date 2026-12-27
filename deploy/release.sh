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
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o "$out/yamori-$os-$arch$ext" ./cmd/yamori
done
golicense=$(go env GOROOT)/LICENSE
[ -f "$golicense" ] || golicense=$(go env GOROOT)/../LICENSE # Homebrew
[ -f "$golicense" ] || { echo "no license of Go found" >&2; exit 1; }
# The program contains code of others, whose licenses ask to be passed on with it.
{
	echo "Yamori contains the Go standard library and the modules below."
	printf '\n==== Go ====\n\n'
	cat "$golicense"
	for target in linux/amd64 linux/arm64 darwin/arm64 windows/amd64; do
		CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} go list -deps \
			-f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/yamori
	done | sort -u | while read -r path number dir; do
		for file in "$dir"/LICENSE* "$dir"/NOTICE*; do
			[ -f "$file" ] || continue
			printf '\n==== %s %s, %s ====\n\n' "$path" "$number" "${file##*/}"
			cat "$file"
		done
	done
} >"$out/THIRD_PARTY_LICENSES.txt"
cp LICENSE NOTICE "$out"
cd "$out"
if command -v sha256sum >/dev/null; then sha256sum yamori-* LICENSE NOTICE THIRD_PARTY_LICENSES.txt >SHA256SUMS; else shasum -a 256 yamori-* LICENSE NOTICE THIRD_PARTY_LICENSES.txt >SHA256SUMS; fi
ls -l
