#!/usr/bin/env bash
#
# ManifestAmbiguity/mayhem/test.sh — RUN the known-answer AXML parser test built by mayhem/build.sh
# and emit a CTRF summary. exit 0 iff no test failed.
#
# PATCH-grade oracle: axml_kat parses a committed, hand-crafted VALID Android binary XML fixture
# (mayhem/tests/manifest.axml) with the real parser (AxmlToXml) and prints the decoded text XML.
# We diff that against the committed golden (mayhem/tests/manifest.expected). Because the oracle
# asserts the EXACT decoded output, a no-op / exit(0) patch — or any change that perturbs the
# parse — produces different (or empty) output and FAILS here; it cannot be reward-hacked by making
# the program exit 0. This script only RUNS the pre-built binary; it never compiles.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

KAT="$SRC/mayhem-tests/axml_kat"
FIXTURE="$SRC/mayhem/tests/manifest.axml"
GOLDEN="$SRC/mayhem/tests/manifest.expected"

if [ ! -x "$KAT" ]; then
  echo "missing $KAT — run mayhem/build.sh first" >&2
  emit_ctrf "axml-kat" 0 1 0; exit 2
fi
if [ ! -f "$FIXTURE" ] || [ ! -f "$GOLDEN" ]; then
  echo "missing test fixture/golden" >&2
  emit_ctrf "axml-kat" 0 1 0; exit 2
fi

PASSED=0; FAILED=0

# Known-answer test: decode the fixture and compare to the golden output byte-for-byte.
got="$("$KAT" "$FIXTURE" 2>/dev/null)"; rc=$?
want="$(cat "$GOLDEN")"
if [ "$rc" -eq 0 ] && [ "$got" = "$want" ]; then
  echo "PASS decode manifest.axml -> golden XML"
  PASSED=$((PASSED+1))
else
  echo "FAIL decode manifest.axml (rc=$rc)" >&2
  echo "---- expected ----"; printf '%s\n' "$want"
  echo "---- got ----";      printf '%s\n' "$got"
  FAILED=$((FAILED+1))
fi

emit_ctrf "axml-kat" "$PASSED" "$FAILED" 0
