#!/bin/bash
# Builds build/bloodgate for Linux. It needs clang 16 or newer, g++, cmake, ninja, git and curl.
# The Blood compiler comes from BLOOD, or is fetched into build/blood. BoringSSL is built once into tls/boringssl.
set -euo pipefail
cd "$(dirname "$0")"
VERSION=0.0.25
case $(uname -m) in
    x86_64) arch=x86_64 ;;
    aarch64) arch=arm64 ;;
    *) echo "Blood $VERSION has no compiler for $(uname -m)" >&2; exit 1 ;;
esac
mkdir -p build
if [ -z "${BLOOD:-}" ]; then
    BLOOD=$PWD/build/blood/blood
    if [ ! -x "$BLOOD" ]; then
        name=blood-$VERSION-linux-$arch.tar.gz from=https://github.com/anomalyco/blood/releases/download/v$VERSION
        curl -fsSL -o "build/$name" "$from/$name"
        curl -fsSL "$from/SHA256SUMS.txt" | grep -F " $name" | (cd build && sha256sum -c -)
        mkdir -p build/blood
        tar -xzf "build/$name" -C build/blood
    fi
fi
[ -f tls/boringssl/lib/libssl.a ] || tls/boringssl.sh
"$BLOOD" pkg fetch
"$BLOOD" build bloodgate.main -o build/bloodgate
