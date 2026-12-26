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

static void checkstubvector(const char *enc, const char *arch, unsigned char key,
                            size_t len, const unsigned char *expect, size_t expectlen,
                            const char *label)
{
    const struct encoder *e = encoderfind(enc);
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

struct stubvector {
    const char *enc;
    const char *arch;
    unsigned char key;
    size_t len;
    const unsigned char *bytes;
    size_t size;
    const char *label;
};

static const struct stubvector stubvectors[] = {
    { "xor", "x86", 0x41, 23, expectstubx86xor23, sizeof expectstubx86xor23,
      "x86 xor stub matches assembler vector" },
    { "xor", "x86", 0x02, 7, expectstubx86xor7, sizeof expectstubx86xor7,
      "x86 xor stub with alternate key and length matches vector" },
    { "xor", "x64", 0x41, 25, expectstubx64xor25, sizeof expectstubx64xor25,
      "x64 xor stub matches assembler vector" },
    { "xor", "x64", 0x41, 10, expectstubx64xor10, sizeof expectstubx64xor10,
      "x64 xor stub for exit length matches vector" },
    { "xor", "arm", 0x41, 56, expectstubarmxor36, sizeof expectstubarmxor36,
      "arm xor stub matches assembler vector" },
    { "xor", "aarch64", 0x41, 40, expectstuba64xor41, sizeof expectstuba64xor41,
      "aarch64 xor stub matches assembler vector" },
    { "xor", "aarch64", 0x02, 40, expectstuba64xor2, sizeof expectstuba64xor2,
      "aarch64 xor stub with alternate key matches vector" },
    { "add", "x86", 0x41, 23, expectstubx86add23, sizeof expectstubx86add23,
      "x86 add stub matches assembler vector" },
    { "add", "x64", 0x41, 25, expectstubx64add25, sizeof expectstubx64add25,
      "x64 add stub matches assembler vector" },
    { "add", "arm", 0x41, 56, expectstubarmadd36, sizeof expectstubarmadd36,
      "arm add stub matches assembler vector" },
    { "add", "aarch64", 0x41, 40, expectstuba64add41, sizeof expectstuba64add41,
      "aarch64 add stub matches assembler vector" },
    { "rotate", "x86", 0x03, 23, expectstubx86rot23, sizeof expectstubx86rot23,
      "x86 rotate stub matches assembler vector" },
    { "rotate", "x64", 0x03, 25, expectstubx64rot25, sizeof expectstubx64rot25,
      "x64 rotate stub matches assembler vector" },
    { "rotate", "arm", 0x03, 56, expectstubarmrot44, sizeof expectstubarmrot44,
      "arm rotate stub matches assembler vector" },
    { "rotate", "aarch64", 0x03, 40, expectstuba64rot32, sizeof expectstuba64rot32,
      "aarch64 rotate stub matches assembler vector" }
};

void testsuiteencoders(void)
{
    const char *encnames[] = {"xor", "add", "rotate"};
    const int keymins[] = {1, 1, 1};
    const int keymaxs[] = {255, 255, 7};
    const unsigned char fixedkeys[] = {0x41, 0x41, 0x03};
    unsigned char collide[] = {0x11, 0x72, 0x82};
    const char *archs[] = {"x86", "x64", "arm", "aarch64"};
    const char *names[] = {"execve", "exit", "execve", "execve"};
    size_t i;
    int k;

    testcheck(encodercount() == 3, "encoder registry holds three encoders");
    testcheck(encoderfind("bogus") == NULL, "unknown encoder rejected");
    testcheck(encoderfind(NULL) == NULL, "null encoder name rejected");

    for (i = 0; i < sizeof encnames / sizeof encnames[0]; i++) {
        const struct encoder *e = encoderfind(encnames[i]);
        const struct payload *p = payloadfind("x86", "execve");
        struct bytebuf out;
        unsigned char work[23];
        unsigned char save[23];
        int step;

        if (!e) {
            testcheck(0, "encoder registered");
            continue;
        }
        testcheck(e->keymin == keymins[i] && e->keymax == keymaxs[i],
                  "key range matches encoder spec");

        memcpy(work, expectx86execve, sizeof work);
        step = (e->keymax - e->keymin) / 4;
        if (step < 1)
            step = 1;
        for (k = e->keymin; k <= e->keymax; k += step) {
            unsigned char key = (unsigned char)k;
            memcpy(save, work, sizeof work);
            e->apply(work, sizeof work, key);
            e->revert(work, sizeof work, key);
            testcheck(memcmp(work, save, sizeof work) == 0, "apply then revert restores bytes");
        }

        bbinit(&out);
        testcheck(encodewrite(p, e, fixedkeys[i], 0, NULL, 0, &out) == ENC_OK,
                  "fixed key encode succeeds");
        testcheck(out.size > p->size && memcmp(out.data + out.size - p->size,
                                               p->bytes, p->size) != 0,
                  "encoded body differs from plaintext");
        {
            struct bytebuf out2;
            bbinit(&out2);
            testcheck(encodewrite(p, e, fixedkeys[i], 0, NULL, 0, &out2) == ENC_OK &&
                      out2.size == out.size &&
                      memcmp(out2.data, out.data, out.size) == 0,
                      "same encode args produce identical bytes");
            bbfree(&out2);
        }
        {
            struct bytebuf outbad;
            bbinit(&outbad);
            testcheck(encodewrite(p, e, fixedkeys[i], 0, &collide[i], 1, &outbad) == ENC_KEYCOLLIDE,
                      "fixed key colliding with badchars reported");
            testcheck(outbad.size == 0, "failed encode leaves output empty");
            bbfree(&outbad);
        }
        bbfree(&out);
    }

    for (i = 0; i < sizeof encnames / sizeof encnames[0]; i++) {
        const struct encoder *enc = encoderfind(encnames[i]);
        size_t j;
        for (j = 0; j < 4; j++) {
            const struct payload *p = payloadfind(archs[j], names[j]);
            struct bytebuf out;
            int rc;
            int ok;
            if (!enc || !p) {
                testcheck(0, "auto key encode avoids badchars");
                continue;
            }
            ok = !(i == 2 && (j == 2 || j == 3));
            bbinit(&out);
            rc = encodewrite(p, enc, 0, 1, badchars3, sizeof badchars3, &out);
            if (ok) {
                testcheck(rc == ENC_OK, "auto key encode avoids badchars");
                if (rc == ENC_OK)
                    testcheck(outputclean(&out, badchars3, sizeof badchars3),
                              "auto key output free of badchars");
            } else {
                testcheck(rc == ENC_NOKEY && out.size == 0,
                          "rotate reports no key for payloads with zero bytes");
            }
            bbfree(&out);
        }
    }

    for (i = 0; i < sizeof stubvectors / sizeof stubvectors[0]; i++) {
        const struct stubvector *sv = &stubvectors[i];
        checkstubvector(sv->enc, sv->arch, sv->key, sv->len, sv->bytes, sv->size,
                        sv->label);
    }
}
