#include <stdlib.h>
#include <string.h>

#include "bytebuf.h"
#include "encode.h"
#include "payload.h"
#include "tests.h"

static const unsigned char badchars3[] = {0x00, 0x0a, 0x0d};

static int outputclean(const struct bytebuf *b, const unsigned char *bad, size_t badn)
{
    size_t i;
    for (i = 0; i < b->size; i++) {
        if (badcharhit(bad, badn, b->data[i]))
            return 0;
    }
    return 1;
}

static void checkstubvector(const char *arch, unsigned char key, size_t len,
                            const unsigned char *expect, size_t expectlen,
                            const char *label)
{
    const struct encoder *e = encoderfind("xor");
    struct bytebuf b;
    bbinit(&b);
    if (!e || e->stub(arch, key, len, NULL, 0, &b) != 0) {
        testcheck(0, label);
        bbfree(&b);
        return;
    }
    testcheck(b.size == expectlen && memcmp(b.data, expect, expectlen) == 0, label);
    bbfree(&b);
}

void testsuiteencoders(void)
{
    const struct encoder *e = encoderfind("xor");
    size_t i;
    int k;

    testcheck(e != NULL, "xor encoder registered");
    testcheck(encoderfind("bogus") == NULL, "unknown encoder rejected");
    testcheck(encoderfind(NULL) == NULL, "null encoder name rejected");
    testcheck(e && e->keymin == 1 && e->keymax == 255, "xor key range 1..255");

    if (e) {
        struct bytebuf out;
        const struct payload *p = payloadfind("x86", "execve");
        unsigned char work[23];
        memcpy(work, expectx86execve, sizeof work);
        for (k = 1; k <= 255; k += 127) {
            unsigned char key = (unsigned char)k;
            unsigned char save[23];
            memcpy(save, work, sizeof work);
            e->apply(work, sizeof work, key);
            e->revert(work, sizeof work, key);
            testcheck(memcmp(work, save, sizeof work) == 0, "xor apply then revert restores bytes");
        }
        e->apply(work, sizeof work, 0x41);
        bbinit(&out);
        testcheck(encodewrite(p, e, 0x41, 0, NULL, 0, &out) == ENC_OK,
                  "fixed key encode succeeds");
        testcheck(out.size == sizeof expectstubx86xor23 + p->size &&
                  memcmp(out.data, expectstubx86xor23, sizeof expectstubx86xor23) == 0 &&
                  memcmp(out.data + sizeof expectstubx86xor23, work, p->size) == 0,
                  "encoded output is stub vector plus encoded body");
        {
            struct bytebuf out2;
            bbinit(&out2);
            testcheck(encodewrite(p, e, 0x41, 0, NULL, 0, &out2) == ENC_OK &&
                      out2.size == out.size &&
                      memcmp(out2.data, out.data, out.size) == 0,
                      "same encode args produce identical bytes");
            bbfree(&out2);
        }
        {
            struct bytebuf outbad;
            const unsigned char badbody[] = {0x11};
            bbinit(&outbad);
            testcheck(encodewrite(p, e, 0x41, 0, badbody, sizeof badbody, &outbad) == ENC_KEYCOLLIDE,
                      "fixed key colliding with badchars reported");
            testcheck(outbad.size == 0, "failed encode leaves output empty");
            bbfree(&outbad);
        }
        bbfree(&out);
    }

    {
        const char *archs[] = {"x86", "x64", "arm", "aarch64"};
        const char *names[] = {"execve", "exit", "execve", "execve"};
        for (i = 0; i < 4; i++) {
            const struct payload *p = payloadfind(archs[i], names[i]);
            const struct encoder *enc = encoderfind("xor");
            struct bytebuf out;
            int rc;
            bbinit(&out);
            rc = encodewrite(p, enc, 0, 1, badchars3, sizeof badchars3, &out);
            testcheck(rc == ENC_OK, "auto key encode avoids badchars");
            if (rc == ENC_OK)
                testcheck(outputclean(&out, badchars3, sizeof badchars3), "auto key output free of badchars");
            bbfree(&out);
        }
    }

    checkstubvector("x86", 0x41, 23, expectstubx86xor23, sizeof expectstubx86xor23,
                    "x86 xor stub matches assembler vector");
    checkstubvector("x86", 0x02, 7, expectstubx86xor7, sizeof expectstubx86xor7,
                    "x86 xor stub with alternate key and length matches vector");
    checkstubvector("x64", 0x41, 25, expectstubx64xor25, sizeof expectstubx64xor25,
                    "x64 xor stub matches assembler vector");
    checkstubvector("x64", 0x41, 10, expectstubx64xor10, sizeof expectstubx64xor10,
                    "x64 xor stub for exit length matches vector");
    checkstubvector("arm", 0x41, 56, expectstubarmxor36, sizeof expectstubarmxor36,
                    "arm xor stub matches assembler vector");
    checkstubvector("aarch64", 0x41, 40, expectstuba64xor41, sizeof expectstuba64xor41,
                    "aarch64 xor stub matches assembler vector");
    checkstubvector("aarch64", 0x02, 40, expectstuba64xor2, sizeof expectstuba64xor2,
                    "aarch64 xor stub with alternate key matches vector");
}
