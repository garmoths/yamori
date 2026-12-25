#!/bin/sh
# Connects this machine to a Yamori server. The server shows the full command:
#   curl ... https://siem.example.com:8787/install.sh | sudo sh -s -- URL CODE [PIN]
# PIN is the public key of the server. With it, a certificate that no browser knows is still
# checked, so nobody in between can hand out another program.
set -eu

fail() { echo "yamori: $1" >&2; exit 1; }

# Everything is inside a function, so that a download that breaks off runs nothing.
main() {
	[ $# -ge 2 ] || fail "the address of the server and a code are needed"
	url=${1%/} code=$2 pin=${3:-}
	case $url in
	https://* | http://127.0.0.1:* | http://localhost:*) ;;
	*) fail "the address must start with https://" ;;
	esac
	[ "$(id -u)" = 0 ] || fail "run this with sudo"
	[ "$(uname -s)" = Linux ] || fail "this script is for Linux"
	command -v systemctl >/dev/null || fail "this machine has no systemd"
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) fail "there is no program for $(uname -m)" ;;
	esac
	if [ -n "$pin" ]; then set -- --insecure --pinnedpubkey "$pin"; else set --; fi

	dir=${YAMORI_BIN_DIR:-/usr/local/bin}
	mkdir -p "$dir"
	new=$dir/.yamori.new
	trap 'rm -f "$new"' EXIT
	echo "Downloading the program from $url"
	curl -fsS "$@" -H "Yamori-Code: $code" -o "$new" "$url/download/yamori-linux-$arch" ||
		fail "the program could not be downloaded; the code may be used up or older than an hour"
	chmod 755 "$new"
	mv -f "$new" "$dir/yamori"
	"$dir/yamori" join ${pin:+-pin "$pin"} "$url" "$code"
}

main "$@"
