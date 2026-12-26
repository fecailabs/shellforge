#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bytebuf.h"
#include "format.h"
#include "tests.h"

static char *capture(const unsigned char *data, size_t n, const char *fmt)
{
    char *buf = NULL;
    size_t size = 0;
    FILE *ms = open_memstream(&buf, &size);
    if (!ms)
        return NULL;
    if (formatwrite(ms, fmt, data, n) != 0) {
        fclose(ms);
        free(buf);
        return NULL;
    }
    fclose(ms);
    return buf;
}

void testsuiteformat(void)
{
    unsigned char data[] = {0x31, 0xc0, 0x50, 0x68, 0x2f, 0x2f, 0x73, 0x68};
    char *text;
    struct bytebuf round;

    testcheck(formatvalid("hex") && formatvalid("c") && formatvalid("array") && formatvalid("raw"), "known formats accepted");
    testcheck(!formatvalid("bogus"), "unknown format rejected");

    text = capture(data, sizeof data, "hex");
    testcheck(text != NULL && strcmp(text, "31c050682f2f7368\n") == 0, "hex format text exact");

    bbinit(&round);
    if (text) {
        char *nl = strchr(text, '\n');
        if (nl)
            *nl = '\0';
        testcheck(bbparsehex(text, &round) == 0, "hex output parses back");
        testcheck(round.size == sizeof data && memcmp(round.data, data, sizeof data) == 0, "hex roundtrip restores bytes");
    } else {
        testcheck(0, "hex output parses back");
        testcheck(0, "hex roundtrip restores bytes");
    }
    bbfree(&round);
    free(text);

    text = capture(data, sizeof data, "c");
    testcheck(text != NULL && strstr(text, "unsigned char payload[] = {") == text, "c format declares array");
    testcheck(text != NULL && strstr(text, "0x31, 0xc0") != NULL, "c format lists bytes");
    testcheck(text != NULL && strstr(text, "};") != NULL, "c format closes array");
    free(text);

    text = capture(data, sizeof data, "array");
    testcheck(text != NULL && strstr(text, "0x2f, 0x2f, 0x73, 0x68") != NULL, "array format lists bytes");
    testcheck(text != NULL && strstr(text, "unsigned char") == NULL, "array format omits declaration");
    free(text);

    text = capture(data, sizeof data, "raw");
    testcheck(text != NULL && memcmp(text, data, sizeof data) == 0, "raw format emits exact bytes");
    free(text);

    text = capture(data, sizeof data, "bogus");
    testcheck(text == NULL, "unknown format write fails");
    free(text);
}
