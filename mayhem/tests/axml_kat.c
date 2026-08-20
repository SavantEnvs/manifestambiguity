/* axml_kat.c — standalone known-answer driver for ManifestAmbiguity's AXML parser.
 *
 * Reads a binary AXML file (argv[1]), runs it through the real parser entry point
 * AxmlToXml(), and writes the produced text XML to stdout. mayhem/test.sh diffs that
 * output against a committed golden file, so the oracle asserts the parser's actual
 * BEHAVIOUR (the exact decoded XML), not merely that it exits 0. Built with the
 * project's normal flags (no sanitizers) by mayhem/build.sh.
 */
#include <stdio.h>
#include <stdlib.h>
#include "AxmlParser.h"

/* AxmlModify.c references these globals; the parser sets them as a side effect. */
uint32_t g_styleDataOff = 0x0;
uint32_t g_appTag_nameOff = 0x0;
uint32_t g_curStringCount = 0x0;
uint32_t g_appURIindex = 0x0;
uint32_t g_res_ChunkSizeOffset = 0x0;

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <axml-file>\n", argv[0]);
        return 2;
    }

    FILE *fp = fopen(argv[1], "rb");
    if (!fp) { perror("fopen"); return 2; }
    fseek(fp, 0, SEEK_END);
    long insize = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (insize <= 0) { fprintf(stderr, "empty input\n"); fclose(fp); return 2; }

    char *inbuf = (char *)malloc((size_t)insize);
    if (!inbuf) { fclose(fp); return 2; }
    if (fread(inbuf, 1, (size_t)insize, fp) != (size_t)insize) {
        fprintf(stderr, "short read\n"); free(inbuf); fclose(fp); return 2;
    }
    fclose(fp);

    char *outbuf = NULL;
    size_t outsize = 0;
    int ret = AxmlToXml(&outbuf, &outsize, inbuf, (size_t)insize);
    if (ret < 0) {
        fprintf(stderr, "parse failed\n");
        free(inbuf);
        return 1;
    }

    fwrite(outbuf, 1, outsize, stdout);
    fflush(stdout);

    free(outbuf);
    free(inbuf);
    return 0;
}
