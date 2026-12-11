#!/bin/sh
# make dast-smoke: the DAST benchmark (step 6, unit 11). Runs vet.py dast against a throwaway
# clone that starts OWASP Juice Shop as a --target-image, baseline then --active, and grades
# each dast-summary.json with dast_smoke.py. Needs Docker; nothing leaves the machine. Juice
# Shop is a known, intentionally vulnerable app: a stand-in for a real web target, never a
# site of the owner's.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
unset TOOLS_CONFIG
export JQ_TOOLS_CONFIG="$tmp/config"
py="uv run -q --no-project --with pyyaml python -I"
vet="$py $repo/jq-vet/scripts/vet.py"
grade="$py $repo/jq-vet/scripts/dast_smoke.py"
target="$tmp/target"
mkdir -p "$target"
echo "<html></html>" > "$target/index.html"  # makes has_lockfile/is_web_app true (index.html)
git -C "$target" init -q
git -C "$target" add -A
git -C "$target" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -q -m fixture

fail=0

echo "== dast-smoke: baseline"
out="$tmp/baseline"
$vet run "$target" --out "$out" --only dast --profile deep
$vet dast "$out" --target-image bkimminich/juice-shop:latest --port 3000
$grade baseline "$out/raw/dast-summary.json" || fail=1

echo
echo "== dast-smoke: active"
out="$tmp/active"
$vet run "$target" --out "$out" --only dast --profile deep
$vet dast "$out" --target-image bkimminich/juice-shop:latest --port 3000 --active
$grade active "$out/raw/dast-summary.json" --zap-plus "$out/raw/zap-plus.json" || fail=1

exit $fail
