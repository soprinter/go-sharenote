#!/bin/sh
# Differential fuzz of SNP-05 receipt reading (P3F10-8, E-CROSS-31): genreceipts writes ROUNDS random vector files of
# N cases each — bolt11 strings read alone by the grammar and signed zap receipts carrying them, with lnurl, e, P,
# nonce, receipt-e and signature-case edits — and the three SDKs' vector CLIs read every file; any difference fails, and the
# file is kept for reproduction (scripts/parity/README.md).
#   scripts/parity/fuzz-receipts.sh
# Environment: as run.sh (JS_DIR, PY_DIR, PYTHON), plus N (cases per round, default 2000), ROUNDS (default 5) and
# SEED (the first round's seed, default the time: each round prints its seed).
set -u
cd "$(dirname "$0")/../.." || exit 2
JS_DIR=$(cd "${JS_DIR:-../sharenotejs}" && pwd) || exit 2
PY_DIR=$(cd "${PY_DIR:-../sharenotelib}" && pwd) || exit 2
if [ -z "${PYTHON:-}" ]; then
	if [ -x "$PY_DIR/.venv/bin/python" ]; then PYTHON="$PY_DIR/.venv/bin/python"; else PYTHON=python3; fi
fi
N=${N:-2000}
ROUNDS=${ROUNDS:-5}
SEED=${SEED:-$(date +%s)}
[ -f "$JS_DIR/dist/index.js" ] || { echo "sharenotejs is not built: run npm run build in $JS_DIR" >&2; exit 2; }
stale=$(find "$JS_DIR/src" -type f -newer "$JS_DIR/dist/index.js" | head -n 1)
[ -z "$stale" ] || { echo "sharenotejs dist is older than $stale: run npm run build in $JS_DIR" >&2; exit 2; }

out=$(mktemp -d)
keep=0
trap '[ "$keep" = 1 ] || rm -rf "$out"' EXIT
go build -o "$out/sharenote-vectors" ./cmd/sharenote-vectors || exit 2
go build -o "$out/genreceipts" ./scripts/parity/genreceipts || exit 2

status=0
r=0
while [ "$r" -lt "$ROUNDS" ]; do
	seed=$((SEED + r))
	f="$out/receipts-$seed.json"
	"$out/genreceipts" -n "$N" -seed "$seed" >"$f" || exit 2
	bad=0
	"$out/sharenote-vectors" "$f" >"$f.go" 2>"$f.go.err" || { echo "FAILED: seed $seed (go): $(head -c 300 "$f.go.err")" >&2; bad=1; }
	(cd "$JS_DIR" && node scripts/vectors-cli.mjs "$f") >"$f.js" 2>"$f.js.err" || { echo "FAILED: seed $seed (js): $(head -c 300 "$f.js.err")" >&2; bad=1; }
	(cd "$PY_DIR" && "$PYTHON" -m sharenotelib.vectors_cli "$f") >"$f.py" 2>"$f.py.err" || { echo "FAILED: seed $seed (py): $(head -c 300 "$f.py.err")" >&2; bad=1; }
	if [ "$bad" = 0 ]; then
		for sdk in js py; do
			cmp -s "$f.go" "$f.$sdk" && continue
			bad=1
			"$PYTHON" - "$f" "$f.go" "$f.$sdk" "$sdk" <<'PY' >&2
import json, sys
src, go, other, sdk = sys.argv[1:]
cases = json.load(open(src))["cases"]
a, b = json.load(open(go))["cases"], json.load(open(other))["cases"]
diff = [(c, x, y) for c, x, y in zip(cases, a, b) if x != y]
print(f"DIFFERENT: {src} (go vs {sdk}): {len(diff)} of {len(cases)} cases")
for c, x, y in diff[:5]:
    print(" ", c["case"], json.dumps(c.get("bolt11") or next((t[1] for t in c["receipt"]["tags"] if t[:1] == ["bolt11"] and len(t) > 1), None))[:120])
    print("    go: ", json.dumps(x, sort_keys=True)[:200])
    print(f"    {sdk}:", json.dumps(y, sort_keys=True)[:200])
PY
		done
	fi
	if [ "$bad" = 1 ]; then status=1; keep=1; fi
	r=$((r + 1))
done
if [ "$status" = 0 ]; then echo "fuzz-receipts: $ROUNDS rounds of $N from seed $SEED, go = js = py"
else echo "fuzz-receipts: mismatches kept in $out (rerun one round: SEED=<seed> ROUNDS=1 N=$N $0)" >&2; fi
exit $status
