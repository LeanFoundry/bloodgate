#!/bin/bash
# Builds BoringSSL for size into tls/boringssl, as static libraries. It needs git, cmake, ninja and a C++ compiler.
# usage: tls/boringssl.sh [SOURCES]   Without a folder with its sources, it fetches them.
set -euo pipefail
COMMIT=f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3
to=$(cd "$(dirname "$0")" && pwd)/boringssl; mkdir -p "$to"
from=${1:-$to/source}
if [ ! -d "$from" ]; then
    git init -q "$from"
    git -C "$from" fetch -q --depth 1 https://boringssl.googlesource.com/boringssl $COMMIT
    git -C "$from" checkout -q FETCH_HEAD
fi
found=$(git -C "$from" rev-parse HEAD)
[ "$found" = $COMMIT ] || { echo "$from holds $found, and not $COMMIT" >&2; exit 1; }
flags="-ffunction-sections -fdata-sections"
cmake -G Ninja -S "$from" -B "$to/build" -DCMAKE_BUILD_TYPE=MinSizeRel -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DOPENSSL_SMALL=1 \
    -DCMAKE_C_FLAGS="$flags" -DCMAKE_CXX_FLAGS="$flags -fno-exceptions -fno-rtti" > /dev/null
ninja -C "$to/build" -j "${JOBS:-4}" crypto ssl
rm -rf "$to/lib" "$to/include"; mkdir -p "$to/lib"
cp "$to/build/libssl.a" "$to/build/libcrypto.a" "$to/lib/"; cp -r "$from/include" "$to/include"
# The two parts of the C++ library that it uses, so that the program needs none on the machine where it runs.
for name in libstdc++.a libgcc_eh.a; do cp "$(gcc -print-file-name=$name)" "$to/lib/"; done
