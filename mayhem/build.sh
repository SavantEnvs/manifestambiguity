#!/usr/bin/env bash
#
# ManifestAmbiguity/mayhem/build.sh — build TWO sanitized libFuzzer harnesses (+ standalone
# reproducers each), AND a normal-flags known-answer test binary (axml_kat) for mayhem/test.sh
# to RUN.
#
# ManifestAmbiguity is a small C tool that parses/rewrites AndroidManifest.xml. fuzz_axml exercises
# the byte-driven AXML parser (AxmlParser.c) directly via its public entry point AxmlToXml(), which
# drives AxmlOpen() (header / string-pool / resource-chunk parsing) and AxmlNext() (tag / namespace
# / attribute decoding). fuzz_axmlmodify exercises the separate rewrite path (AxmlModify.c) that the
# CLI's `-m` flag reaches: it parses first (populating g_* offset globals as a side effect) then
# rewrites using those parser-populated offsets with no bounds checks against its output allocation
# — a distinct, previously-unfuzzed memory-safety surface (see mayhem/harnesses/fuzz_axmlmodify.c).
# We compile AxmlParser.c/AxmlModify.c THEMSELVES with $SANITIZER_FLAGS so the library (not just the
# harness) is instrumented, then link them in.
#
# The build contract comes from the org base ENV (CC/SANITIZER_FLAGS/DEBUG_FLAGS/LIB_FUZZING_ENGINE/
# STANDALONE_FUZZ_MAIN/SRC). Everything is ADDITIVE — no upstream file is edited.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' — must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# `=` (not `:=`) for SANITIZER_FLAGS so an explicit empty --build-arg builds with NO sanitizers.
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}"
: "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC LIB_FUZZING_ENGINE STANDALONE_FUZZ_MAIN MAYHEM_JOBS COVERAGE_FLAGS

# The AXML format's own "no namespace / uninitialised" sentinel is 0xFFFFFFFF, which appears in
# essentially every real AndroidManifest (tagUri, attr uri, unset string ids, ...). Reading those
# 4 bytes hits GetInt32's `p[3] << 24` (p[3] is a promoted unsigned char == 255), i.e. a signed
# left-shift overflow — a PERVASIVE, BENIGN UBSan `shift-base` trip that fires on the very first
# well-formed chunk and would bury the real memory-safety bugs (heap OOB in the offset table, the
# (styleOffset?:chunkSize)-stringOffset length underflow -> multi-GB malloc, unbounded CopyData).
# We therefore keep ASan FULLY halting (heap/stack OOB, UAF) and UBSan halting for everything EXCEPT
# this one shift check, so the campaign can reach those defects. This is the sole, deliberate
# sanitizer narrowing; nothing else in $SANITIZER_FLAGS is relaxed.
SAN_FUZZ="$SANITIZER_FLAGS -fno-sanitize=shift"

cd "$SRC"

HARNESS_AXML="$SRC/mayhem/harnesses/fuzz_axml.c"
HARNESS_MODIFY="$SRC/mayhem/harnesses/fuzz_axmlmodify.c"
PARSER="$SRC/AxmlParser.c"
MODIFY="$SRC/AxmlModify.c"
INC="-I$SRC"

# ── 1) libFuzzer target -> /mayhem/fuzz_axml  (parser compiled WITH sanitizers) ───────────────────
$CC $SAN_FUZZ $DEBUG_FLAGS $INC \
    "$HARNESS_AXML" "$PARSER" $LIB_FUZZING_ENGINE \
    -o /mayhem/fuzz_axml

# ── 2) standalone reproducer -> /mayhem/fuzz_axml-standalone  (no libFuzzer runtime, one input) ────
# Both the harness and StandaloneFuzzTargetMain.c are C, so no extern-"C"/mangling dance is needed.
$CC $SAN_FUZZ $DEBUG_FLAGS $INC \
    "$HARNESS_AXML" "$PARSER" "$STANDALONE_FUZZ_MAIN" \
    -o /mayhem/fuzz_axml-standalone

echo "built fuzz_axml (+ standalone)"

# ── 3) libFuzzer target -> /mayhem/fuzz_axmlmodify  (parser + modify path, both sanitized) ────────
$CC $SAN_FUZZ $DEBUG_FLAGS $INC \
    "$HARNESS_MODIFY" "$PARSER" "$MODIFY" $LIB_FUZZING_ENGINE \
    -o /mayhem/fuzz_axmlmodify

# ── 4) standalone reproducer -> /mayhem/fuzz_axmlmodify-standalone ────────────────────────────────
$CC $SAN_FUZZ $DEBUG_FLAGS $INC \
    "$HARNESS_MODIFY" "$PARSER" "$MODIFY" "$STANDALONE_FUZZ_MAIN" \
    -o /mayhem/fuzz_axmlmodify-standalone

echo "built fuzz_axmlmodify (+ standalone)"

# ── 5) Known-answer test binary (NORMAL flags, no sanitizers) for mayhem/test.sh to RUN. It parses a
#       committed valid AXML fixture with the REAL parser and prints the decoded XML; test.sh diffs
#       that against the committed golden — a behavioural oracle a no-op/exit(0) patch cannot pass. ──
mkdir -p /mayhem/mayhem-tests
$CC -O2 $COVERAGE_FLAGS $INC \
    "$SRC/mayhem/tests/axml_kat.c" "$PARSER" \
    -o /mayhem/mayhem-tests/axml_kat

echo "built axml_kat (known-answer test)"
ls -la /mayhem/fuzz_axml /mayhem/fuzz_axml-standalone /mayhem/fuzz_axmlmodify /mayhem/fuzz_axmlmodify-standalone /mayhem/mayhem-tests/axml_kat 2>&1 || true
