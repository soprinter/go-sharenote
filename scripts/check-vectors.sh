#!/bin/sh
# Fails when testdata/vectors differs from the snps repository's vectors/ (the shared conformance suite), or a proto of
# this SDK (snp03/proto, snp07/proto, types/proto) from its copy under snps proto/.
#   scripts/check-vectors.sh [path/to/snps/vectors]     default: ../snps/vectors
#   scripts/check-vectors.sh --sync [path]              copy them over first
set -eu
cd "$(dirname "$0")/.."
sync=0
if [ "${1:-}" = "--sync" ]; then sync=1; shift; fi
src="${1:-../snps/vectors}"
[ -d "$src" ] || { echo "snps vectors not found at $src" >&2; exit 2; }
protos="$src/../proto"
# The files generated here flow the other way (snps ships them under these names, INT-2): --sync refreshes their
# copies in testdata/vectors from the generators' outputs and never takes them from snps; copy them to snps instead.
generated="descriptors.json:testdata/vectors-p3/descriptors.json snp01-events.json:testdata/vectors-p3/snp01-events.json snp03-nsp.json:testdata/vectors-p3/snp03-nsp.json snp04.json:testdata/vectors-p3/snp04-pricing.json
snp05.json:testdata/vectors-p3/snp05-zaps.json snp06.json:testdata/vectors-p3/snp06-zap.json
snp07.json:testdata/vectors/snp07.json snp08.json:testdata/vectors-p3/snp08-reports.json
snp08-asks.json:testdata/vectors-p3/snp08-asks.json types.json:types/testdata/vectors/types.json"
is_generated() { for g in $generated; do [ "${g%%:*}" = "$1" ] && return 0; done; return 1; }
status=0
for g in $generated; do
	n=${g%%:*}; s=${g#*:}
	if [ "$sync" = 1 ] && [ "$s" != "testdata/vectors/$n" ]; then cp "$s" "testdata/vectors/$n"; fi
	cmp -s "$s" "testdata/vectors/$n" || { echo "differs: testdata/vectors/$n from $s" >&2; status=1; }
done
if [ "$sync" = 1 ]; then
	for f in "$src"/*.json; do is_generated "$(basename "$f")" || cp "$f" testdata/vectors/; done
fi
for f in "$src"/*.json; do
	n=$(basename "$f")
	if ! cmp -s "$f" "testdata/vectors/$n"; then
		if is_generated "$n"; then echo "differs: $n is generated here (copy testdata/vectors/$n to snps)" >&2
		else echo "differs or missing: testdata/vectors/$n" >&2; fi
		status=1
	fi
done
for f in testdata/vectors/*.json; do
	n=$(basename "$f")
	[ -f "$src/$n" ] || { echo "not in snps: testdata/vectors/$n" >&2; status=1; }
done
for p in snp03/proto/sharenote/snp03/v1/snp03.proto snp07/proto/sharenote/snp07/v1/snp07.proto \
	snp07/proto/google/rpc/error_details.proto types/proto/sharenote/types/v1/types.proto; do
	q="$protos/${p#*/proto/}"
	cmp -s "$p" "$q" || { echo "differs or missing: $q (copy $p to snps)" >&2; status=1; }
done
[ "$status" = 0 ] && echo "vectors and protos in sync with $src"
exit $status
