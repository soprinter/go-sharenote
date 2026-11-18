#!/bin/sh
# Cross-SDK parity: run go-sharenote, sharenotejs and sharenotelib over every vector file and extra.json and fail on
# any difference in their canonical outputs (scripts/parity/README.md).
#   scripts/parity/run.sh
# Environment: JS_DIR (default ../sharenotejs, built), PY_DIR (default ../sharenotelib), PYTHON (default
# $PY_DIR/.venv/bin/python, else python3), VECTORS (default testdata/vectors), P3_VECTORS (default
# testdata/vectors-p3: the files this SDK generates for rules snps does not hold yet).
set -eu
cd "$(dirname "$0")/../.."
root=$(pwd)
JS_DIR=$(cd "${JS_DIR:-../sharenotejs}" && pwd)
PY_DIR=$(cd "${PY_DIR:-../sharenotelib}" && pwd)
if [ -z "${PYTHON:-}" ]; then
	if [ -x "$PY_DIR/.venv/bin/python" ]; then PYTHON="$PY_DIR/.venv/bin/python"; else PYTHON=python3; fi
fi
VECTORS=${VECTORS:-testdata/vectors}
P3_VECTORS=${P3_VECTORS:-testdata/vectors-p3}
[ -f "$JS_DIR/dist/index.js" ] || { echo "sharenotejs is not built: run npm run build in $JS_DIR" >&2; exit 2; }

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
go build -o "$out/sharenote-vectors" ./cmd/sharenote-vectors

status=0
n=0
for f in "$VECTORS"/*.json "$P3_VECTORS"/*.json scripts/parity/extra.json; do
	name=$(basename "$f" .json)
	abs="$root/$f"
	"$out/sharenote-vectors" "$abs" >"$out/$name.go.json"
	(cd "$JS_DIR" && node scripts/vectors-cli.mjs "$abs") >"$out/$name.js.json"
	(cd "$PY_DIR" && "$PYTHON" -m sharenotelib.vectors_cli "$abs") >"$out/$name.py.json"
	for sdk in js py; do
		if ! cmp -s "$out/$name.go.json" "$out/$name.$sdk.json"; then
			echo "DIFFERENT: $name (go vs $sdk)" >&2
			"$PYTHON" -c 'import json,sys
for p in sys.argv[1:]: json.dump(json.load(open(p)), open(p + ".pretty", "w"), indent=1, sort_keys=True, ensure_ascii=False)' \
				"$out/$name.go.json" "$out/$name.$sdk.json"
			diff -u "$out/$name.go.json.pretty" "$out/$name.$sdk.json.pretty" | head -80 >&2 || true
			status=1
		fi
	done
	n=$((n + 1))
done
if [ "$status" = 0 ]; then echo "parity: $n files, go = js = py"; fi
exit $status
