#!/usr/bin/env bash
# Build the release files from the current commit and record their digests.
# Run from the repository root of a clean checkout. The crate and the source archive
# both come from that one commit, so a file left over from an earlier build cannot
# be published under the current version.
set -euo pipefail

out=${1:?supply a new output directory}
if [ -e "$out" ]; then
  echo "The output directory already exists: $out" >&2
  exit 1
fi
if [ ! -f Cargo.toml ] || [ -n "$(git status --porcelain)" ]; then
  echo "Run from the repository root with no uncommitted changes." >&2
  exit 1
fi
# Cargo packages the files as they are on disk. A working tree checked out before the
# LF rule can still hold CRLF files that Git reports as unchanged.
if git ls-files --eol | awk '{ sub("^i/", "", $1); sub("^w/", "", $2); if ($1 != $2) differs = 1 } END { exit !differs }'; then
  echo "Some files on disk have other line endings than the commit. Use a fresh checkout." >&2
  exit 1
fi

commit=$(git rev-parse HEAD)
package=$(cargo pkgid --locked)
version=${package##*[#@]}
crate="${CARGO_TARGET_DIR:-target}/package/pqtandem-$version.crate"

cargo package --locked

# Cargo records the commit a package was built from. Compare it with this checkout.
recorded=$(tar -xOzf "$crate" "pqtandem-$version/.cargo_vcs_info.json")
if ! grep -q "\"sha1\": \"$commit\"" <<<"$recorded" || grep -q '"dirty": true' <<<"$recorded"; then
  echo "The package does not record the clean commit $commit." >&2
  exit 1
fi

mkdir -p "$out"
cp "$crate" "$out/"
git archive --format=tar.gz --prefix="pqtandem-$version/" \
  -o "$out/pqtandem-$version-source.tar.gz" "$commit"
printf '%s\n' "$commit" > "$out/COMMIT"
# Write the lines here. On Windows sha256sum marks each name with '*', which would
# make this file differ from the one written on Linux.
for name in "pqtandem-$version.crate" "pqtandem-$version-source.tar.gz"; do
  digest=$(sha256sum "$out/$name")
  printf '%s  %s\n' "${digest:0:64}" "$name"
done > "$out/SHA256SUMS"
(cd "$out" && sha256sum --check --quiet SHA256SUMS)
cat "$out/SHA256SUMS"
