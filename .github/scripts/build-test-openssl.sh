#!/usr/bin/env bash
set -euo pipefail

version=${1:?supply a fixture version}
build_dir=${2:?supply an empty build directory}
case "$version" in
  3.5.10) sha=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 ;;
  4.1.1)  sha=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62 ;;
  *) echo "Unknown OpenSSL test fixture: $version" >&2; exit 2 ;;
esac

mkdir -p "$build_dir"
cd "$build_dir"
archive="openssl-$version.tar.gz"
curl --fail --silent --show-error --location --retry 3 \
  "https://github.com/openssl/openssl/releases/download/openssl-$version/$archive" -o "$archive"
echo "$sha  $archive" | sha256sum --check
tar xzf "$archive"
cd "openssl-$version"
# Static linking keeps the two fixtures independent of the host libcrypto.
./Configure no-shared no-tests --prefix="$PWD/local" > configure.log
make -j4 build_sw > build.log 2>&1 || { tail -40 build.log >&2; exit 1; }
./apps/openssl version
