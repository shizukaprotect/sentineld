#!/bin/sh
# Try a built image as strictly as it can be run: no network, nothing writable, no privileges.
#   sh scripts/check-image.sh IMAGE
set -eu
image=$1
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

run() {
    docker run --rm --init --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$@"
}
fail() {
    echo "FAILED: $1" >&2
    exit 1
}
# expect STATUS TEXT DOCKER-ARGUMENTS...: the exit status, and a text in the output
expect() {
    status=$1 text=$2
    shift 2
    got=0
    run "$@" > "$work/out" 2>&1 || got=$?
    if [ "$got" -ne "$status" ] || ! grep -q -- "$text" "$work/out"; then
        cat "$work/out" >&2
        fail "$* ended with $got, expected $status and '$text'"
    fi
    echo "ok: $*"
}

mkdir "$work/project"
cp "$root/examples/sample_access.log" "$work/project/access.log"
printf 'eval(input())\n' > "$work/project/app.py"
# Must be scanned, not imported
printf 'raise SystemExit("imported from the mounted folder")\n' > "$work/project/json.py"
chmod -R a+rX "$work"

expect 0 "usage: sentineld" "$image"
expect 1 "sqli" -v "$work/project:/logs:ro" "$image" logs /logs/access.log
expect 1 "sqli" -v "$work/project:/logs:ro" "$image" logs access.log
expect 1 "PY-EVAL" -v "$work/project:/src:ro" -w /src "$image" agents run .
expect 2 "error" "$image" logs missing.log
expect 0 "^10001$" --entrypoint python "$image" -c "import os; print(os.getuid())"
run -i "$image" logs - < "$work/project/access.log" > "$work/out" && fail "findings on standard input were not reported"
grep -q "sqli" "$work/out" || fail "no findings from standard input"
echo "ok: standard input"
