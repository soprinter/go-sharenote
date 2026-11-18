#!/bin/sh
# Fails when testdata/vectors differs from the snps repository's vectors/ (the shared conformance suite), or
# snp07/proto/sharenote/snp07/v1/snp07.proto from its proto/snp07.proto.
#   scripts/check-vectors.sh [path/to/snps/vectors]     default: ../snps/vectors
#   scripts/check-vectors.sh --sync [path]              copy them over first
set -eu
cd "$(dirname "$0")/.."
sync=0
if [ "${1:-}" = "--sync" ]; then sync=1; shift; fi
src="${1:-../snps/vectors}"
[ -d "$src" ] || { echo "snps vectors not found at $src" >&2; exit 2; }
proto="$src/../proto/snp07.proto"
# snp07.json and the SNP-07 proto are generated here (go run ./snp07/snp07test/gen) and flow the other way: --sync
# never overwrites them; copy them to snps instead.
if [ "$sync" = 1 ]; then
	for f in "$src"/*.json; do [ "$(basename "$f")" = snp07.json ] || cp "$f" testdata/vectors/; done
fi
status=0
for f in "$src"/*.json; do
	n=$(basename "$f")
	if ! cmp -s "$f" "testdata/vectors/$n"; then echo "differs or missing: testdata/vectors/$n" >&2; status=1; fi
done
for f in testdata/vectors/*.json; do
	n=$(basename "$f")
	[ -f "$src/$n" ] || { echo "not in snps: testdata/vectors/$n" >&2; status=1; }
done
if ! cmp -s "$proto" snp07/proto/sharenote/snp07/v1/snp07.proto; then
	echo "differs: snp07/proto/sharenote/snp07/v1/snp07.proto (copy it to snps proto/snp07.proto)" >&2; status=1
fi
[ "$status" = 0 ] && echo "vectors in sync with $src"
exit $status
