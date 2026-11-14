#!/bin/sh
# Fails when testdata/vectors differs from the snps repository's vectors/ (the shared conformance suite).
#   scripts/check-vectors.sh [path/to/snps/vectors]     default: ../snps/vectors
#   scripts/check-vectors.sh --sync [path]              copy them over first
set -eu
cd "$(dirname "$0")/.."
sync=0
if [ "${1:-}" = "--sync" ]; then sync=1; shift; fi
src="${1:-../snps/vectors}"
[ -d "$src" ] || { echo "snps vectors not found at $src" >&2; exit 2; }
if [ "$sync" = 1 ]; then cp "$src"/*.json testdata/vectors/; fi
status=0
for f in "$src"/*.json; do
	n=$(basename "$f")
	if ! cmp -s "$f" "testdata/vectors/$n"; then echo "differs or missing: testdata/vectors/$n" >&2; status=1; fi
done
for f in testdata/vectors/*.json; do
	n=$(basename "$f")
	[ -f "$src/$n" ] || { echo "not in snps: testdata/vectors/$n" >&2; status=1; }
done
[ "$status" = 0 ] && echo "vectors in sync with $src"
exit $status
