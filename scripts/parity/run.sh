#!/bin/sh
# Cross-SDK parity: run go-sharenote, sharenotejs and sharenotelib over every vector file and extra.json and fail on
# any difference in their canonical outputs (scripts/parity/README.md).
#   scripts/parity/run.sh
# Environment: JS_DIR (default ../sharenotejs, built), PY_DIR (default ../sharenotelib), PYTHON (default
# $PY_DIR/.venv/bin/python, else python3), VECTORS (default testdata/vectors), P3_VECTORS (default
# testdata/vectors-p3: the generator's outputs that snps ships, scripts/check-vectors.sh maps each to its snps name).
set -u
cd "$(dirname "$0")/../.." || exit 2
root=$(pwd)
JS_DIR=$(cd "${JS_DIR:-../sharenotejs}" && pwd) || exit 2
PY_DIR=$(cd "${PY_DIR:-../sharenotelib}" && pwd) || exit 2
if [ -z "${PYTHON:-}" ]; then
	if [ -x "$PY_DIR/.venv/bin/python" ]; then PYTHON="$PY_DIR/.venv/bin/python"; else PYTHON=python3; fi
fi
# P3R12-PAR-L04: one setup error (a Python without sharenotelib's dependencies, e.g. a worktree with no .venv) is
# named once, never reported as every file mismatched.
(cd "$PY_DIR" && "$PYTHON" -c 'import sharenotelib.vectors_cli') 2>/dev/null || {
	echo "$PYTHON cannot import sharenotelib from $PY_DIR: set PYTHON to a venv with its dependencies (e.g. the main checkout's .venv/bin/python)" >&2
	exit 2
}
VECTORS=${VECTORS:-testdata/vectors}
P3_VECTORS=${P3_VECTORS:-testdata/vectors-p3}
[ -f "$JS_DIR/dist/index.js" ] || { echo "sharenotejs is not built: run npm run build in $JS_DIR" >&2; exit 2; }
# P3R6-COR-10: a stale build would compare yesterday's JS: refuse when any source is newer than the build.
stale=$(find "$JS_DIR/src" -type f -newer "$JS_DIR/dist/index.js" | head -n 1)
[ -z "$stale" ] || { echo "sharenotejs dist is older than $stale: run npm run build in $JS_DIR" >&2; exit 2; }

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
go build -o "$out/sharenote-vectors" ./cmd/sharenote-vectors || exit 2

# Every file is run by all three CLIs and compared, whatever an earlier file gave: a CLI that fails on a file (no
# outcomes defined, a crash) is a mismatch of that file, reported, never an abort that hides the files after it.
status=0
n=0
failed=""
for f in "$VECTORS"/*.json "$P3_VECTORS"/*.json scripts/parity/extra.json; do
	name=$(basename "$(dirname "$f")")-$(basename "$f" .json)
	abs="$root/$f"
	bad=0
	"$out/sharenote-vectors" "$abs" >"$out/$name.go.json" 2>"$out/$name.go.err" || { echo "FAILED: $f (go): $(head -c 300 "$out/$name.go.err")" >&2; bad=1; }
	(cd "$JS_DIR" && node scripts/vectors-cli.mjs "$abs") >"$out/$name.js.json" 2>"$out/$name.js.err" || { echo "FAILED: $f (js): $(head -c 300 "$out/$name.js.err")" >&2; bad=1; }
	(cd "$PY_DIR" && "$PYTHON" -m sharenotelib.vectors_cli "$abs") >"$out/$name.py.json" 2>"$out/$name.py.err" || { echo "FAILED: $f (py): $(head -c 300 "$out/$name.py.err")" >&2; bad=1; }
	if [ "$bad" = 0 ]; then
		for sdk in js py; do
			if ! cmp -s "$out/$name.go.json" "$out/$name.$sdk.json"; then
				echo "DIFFERENT: $f (go vs $sdk)" >&2
				"$PYTHON" -c 'import json,sys
for p in sys.argv[1:]: json.dump(json.load(open(p)), open(p + ".pretty", "w"), indent=1, sort_keys=True, ensure_ascii=False)' \
					"$out/$name.go.json" "$out/$name.$sdk.json"
				diff -u "$out/$name.go.json.pretty" "$out/$name.$sdk.json.pretty" | head -80 >&2 || true
				bad=1
			fi
		done
	fi
	if [ "$bad" = 1 ]; then status=1; failed="$failed $f"; fi
	n=$((n + 1))
done
if [ "$status" = 0 ]; then echo "parity: $n files, go = js = py"; else echo "parity: $n files, mismatched:$failed" >&2; fi
exit $status
