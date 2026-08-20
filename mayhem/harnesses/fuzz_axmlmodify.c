/* fuzz_axmlmodify.c — libFuzzer harness for ManifestAmbiguity's AXML "modify" rewrite path
 * (AxmlModify.c: modifyStringChunk/modifyResourceChunk/modifyAppTagChunk/axmlModify).
 *
 * Mirrors main.c's `-m` flow exactly: AxmlToXml() is called first (unconditionally, as the CLI
 * does), which walks the input and — as a side effect — populates the g_* offset globals that
 * axmlModify() then trusts blindly. Only once that parse succeeds (ret == 0, same guard as
 * main.c's `if (ret < 0) return -1;` before the modify branch) do we call axmlModify() on the
 * same (possibly parser-mutated) buffer, exactly as the CLI does.
 *
 * This is a distinct memory-safety surface from fuzz_axml (which only exercises AxmlToXml):
 * axmlModify allocates a fixed insize+300-byte output buffer and then copies/memsets byte
 * ranges sized from those parser-populated globals (e.g. modifyResourceChunk's
 * `needAppendCount = g_curStringCount - resCount` -> `memset(..., needAppendCount * 4)`) with no
 * bounds check against that allocation — attacker-influenced offsets driving unchecked writes.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "AxmlParser.h"
#include "AxmlModify.h"

/* AxmlToXml (the parser) populates these as a side effect; axmlModify reads them back. */
uint32_t g_styleDataOff = 0x0;
uint32_t g_appTag_nameOff = 0x0;
uint32_t g_curStringCount = 0x0;
uint32_t g_appURIindex = 0x0;
uint32_t g_res_ChunkSizeOffset = 0x0;

/* Same rationale as fuzz_axml.c: the parser leaks its output buffer on early-return error
 * paths (upstream behaviour, not modified here) — keep the campaign on memory-safety/UB. */
const char *__asan_default_options(void) { return "detect_leaks=0"; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    char *inbuf = (char *)malloc(size);
    if (!inbuf)
        return 0;
    memcpy(inbuf, data, size);

    char *outbuf = NULL;
    size_t outsize = 0;
    if (AxmlToXml(&outbuf, &outsize, inbuf, size) == 0) {
        free(outbuf);

        /* axmlModify() only knows how to write to a real file (fopen/fwrite); scratch output
         * goes to /tmp, never the read-only image dir. Per-pid name avoids cross-process
         * collisions under parallel workers. */
        char path[64];
        snprintf(path, sizeof(path), "/tmp/mayhem_axmlmodify_%d.out", (int)getpid());
        axmlModify(inbuf, size, path);
        unlink(path);
    }

    free(inbuf);
    return 0;
}
