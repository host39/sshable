#!/usr/bin/env bash
# Build only the minimum supported client for the disposable OpenSSH tests.
set -euo pipefail

output=$(realpath "$1")
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"

source=openssh-8.5p1.tar.gz
ssl=libssl-dev_1.1.1w-0+deb11u1_amd64.deb
curl -fsSLo "$source" "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/$source"
curl -fsSLo "$ssl" "https://deb.debian.org/debian/pool/main/o/openssl/$ssl"
# OpenSSH's 8.5 release notes and Debian's signed bullseye package index.
sha256sum --check <<'CHECKSUMS'
f52f3f41d429aa9918e38cf200af225ccdd8e66f052da572870c89737646ec25  openssh-8.5p1.tar.gz
56aab36e214954ff19e55cb7ebc96921ebd6387c266c906649ad909933d455b7  libssl-dev_1.1.1w-0+deb11u1_amd64.deb
CHECKSUMS

# OpenSSH 8.5 needs OpenSSL 1.1. Link the fixture against the extracted
# static archive so it can run on the runner without installing an old library.
dpkg-deb -x "$ssl" debian
mkdir -p openssl/include/openssl openssl/lib
cp debian/usr/include/openssl/*.h \
  debian/usr/include/x86_64-linux-gnu/openssl/opensslconf.h openssl/include/openssl/
cp debian/usr/lib/x86_64-linux-gnu/libcrypto.a openssl/lib/

tar -xzf "$source"
cd openssh-8.5p1
# The old source calls arc4random_uniform without its modern glibc declaration.
if ! {
  ./configure CFLAGS=-Wno-error=implicit-function-declaration \
    --with-ssl-dir="$scratch/openssl" --sysconfdir=/etc/ssh &&
  make -j2 ssh
} > "$scratch/build.log" 2>&1; then
  tail -100 "$scratch/build.log" >&2
  exit 1
fi
install -m 0755 ssh "$output/ssh"
