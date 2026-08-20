/* fuzz_axml.c — libFuzzer harness for ManifestAmbiguity's Android binary XML parser.
 *
 * Feeds fuzzer bytes straight into the public parser entry point used by main():
 *     AxmlToXml(&outbuf, &outsize, inbuf, insize)
 * which drives AxmlOpen() (header / string-pool / resource-chunk parsing) and, when the
 * header is well-formed enough, AxmlNext() (tag / namespace / attribute decoding). This is
 * the exact surface an attacker controls with a crafted AndroidManifest.xml, and it is
 * riddled with unchecked, attacker-controlled sizes (e.g. malloc(count * 4) then an OOB
 * offset-table read, a (styleOffset?:chunkSize)-stringOffset length underflow, and an
 * unbounded CopyData), so it's a genuine memory-safety target.
 *
 * The parser leaks its internal output buffer on every early-return error path (upstream
 * behaviour we do not modify), so we disable LSan/libFuzzer leak detection to keep the
 * campaign focused on memory-safety (OOB / UAF) and undefined behaviour — the halting
 * ASan+UBSan defects. Leaks are catalogued upstream, not this harness's target class.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "AxmlParser.h"

/* AxmlModify.c (linked into the sanitized lib) references these globals; the parser
 * populates them as a side effect. Define them here so the harness links standalone. */
uint32_t g_styleDataOff = 0x0;
uint32_t g_appTag_nameOff = 0x0;
uint32_t g_curStringCount = 0x0;
uint32_t g_appURIindex = 0x0;
uint32_t g_res_ChunkSizeOffset = 0x0;

/* Turn off leak detection (see file header): honoured by both libFuzzer and the standalone
 * ASan runtime at startup. */
const char *__asan_default_options(void) { return "detect_leaks=0"; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Precondition: a real AXML stream always begins with the 8-byte head chunk (magic +
     * file size). ParseHeadChunk reads those two int32s UNCONDITIONALLY (GetInt32 has no
     * bounds check), so a sub-header runt input trips a trivially-shallow 1-3 byte OOB read
     * that would otherwise crash on libFuzzer's built-in 1-byte seed and mask the genuinely
     * interesting, length-driven defects (attacker-controlled malloc, string-offset-table
     * OOB, the (styleOffset?:chunkSize)-stringOffset length underflow). Skipping < 8-byte
     * inputs keeps the campaign on those deeper bugs; every length-driven OOB (which requires
     * a valid header anyway) stays fully reachable. */
    if (size < 8)
        return 0;

    /* AxmlToXml/AxmlOpen take a mutable char* buffer; copy so we hand it a private,
     * exactly-`size`-byte allocation (lets ASan catch reads past the real end). */
    char *inbuf = (char *)malloc(size);
    if (!inbuf)
        return 0;
    memcpy(inbuf, data, size);

    char *outbuf = NULL;
    size_t outsize = 0;
    int ret = AxmlToXml(&outbuf, &outsize, inbuf, size);
    if (ret == 0)
        free(outbuf);

    free(inbuf);
    return 0;
}
