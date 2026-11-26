#!/usr/bin/env bash
# scripts/update_psl.sh — refreshes the Public Suffix List the agent tier
# test embeds (src/mcp/data/public_suffix_list.dat) and the PSL_DATE
# constant in src/mcp/psl.rs. Each release runs it once (release checklist),
# reviews the data diff, then runs `cargo test --lib mcp::`.
#
# Downloads one file of about 0.35 MB. Needs bash, curl, sha256sum.
#
# Usage: scripts/update_psl.sh

set -euo pipefail
cd "$(dirname "$0")/.."

URL="https://publicsuffix.org/list/public_suffix_list.dat"
DATA="src/mcp/data/public_suffix_list.dat"
CODE="src/mcp/psl.rs"

die() {
  echo "update_psl: $*" >&2
  exit 1
}

for bin in curl sha256sum; do
  command -v "$bin" >/dev/null 2>&1 || die "required command '$bin' not found"
done

tmp=$(mktemp "$DATA.XXXXXX")
trap 'rm -f "$tmp"' EXIT
curl --fail --silent --show-error --location --proto '=https' --max-time 120 \
  -o "$tmp" "$URL"

# A truncated or wrong body never replaces the list.
grep -q '^// This Source Code Form is subject to the terms of the Mozilla Public' "$tmp" \
  || die "no MPL-2.0 header"
grep -q '^// ===BEGIN ICANN DOMAINS===' "$tmp" || die "no ICANN section"
grep -q '^// ===END PRIVATE DOMAINS===' "$tmp" || die "no end of the private section"
version=$(sed -n 's|^// VERSION: \([0-9]\{4\}-[0-9]\{2\}-[0-9]\{2\}\)_.*|\1|p' "$tmp" | head -1)
[[ -n "$version" ]] || die "no VERSION line"

chmod 644 "$tmp"
mv "$tmp" "$DATA"
trap - EXIT
sed -i "s|^pub const PSL_DATE: &str = \"[0-9-]*\";|pub const PSL_DATE: \&str = \"$version\";|" "$CODE"
grep -q "^pub const PSL_DATE: &str = \"$version\";" "$CODE" || die "PSL_DATE not updated in $CODE"

echo "Public Suffix List $version, sha256 $(sha256sum "$DATA" | cut -d' ' -f1)"
# The upstream VERSION and COMMIT lines name the exact list for the review.
grep -m 2 -E '^// (VERSION|COMMIT): ' "$DATA"
echo "Review the change: git diff --stat -- $DATA $CODE"
