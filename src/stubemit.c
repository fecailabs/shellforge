#include <string.h>

#include "bytebuf.h"
#include "encode.h"

int stubscanbad(const struct bytebuf *b, const unsigned char *bad, size_t badn)
{
    size_t i;
    for (i = 0; i < b->size; i++) {
        if (badcharhit(bad, badn, b->data[i]))
            return 1;
    }
    return 0;
}

int stubpushword(struct bytebuf *b, unsigned int w)
{
    if (bbpush(b, (unsigned char)(w & 0xff)) != 0)
        return -1;
    if (bbpush(b, (unsigned char)((w >> 8) & 0xff)) != 0)
        return -1;
    if (bbpush(b, (unsigned char)((w >> 16) & 0xff)) != 0)
        return -1;
    if (bbpush(b, (unsigned char)((w >> 24) & 0xff)) != 0)
        return -1;
    return 0;
}

int stublenformx86(size_t len, unsigned char submodrm, const unsigned char *bad,
                   size_t badn, unsigned char *k1, unsigned char *k2)
{
    unsigned int k;
    if (!badcharhit(bad, badn, (unsigned char)(len & 0xff)))
        return 0;
    for (k = len + 1; k <= 255; k++) {
        *k1 = (unsigned char)k;
        *k2 = (unsigned char)(k - len);
        if (!badcharhit(bad, badn, *k1) && !badcharhit(bad, badn, *k2))
            return 1;
    }
    (void)submodrm;
    return -3;
}

int stubemit(const char *arch, const char *op, unsigned char key, size_t len,
             const unsigned char *bad, size_t badn, struct bytebuf *out)
{
    if (!arch || !op)
        return -1;
    if (strcmp(arch, "x86") == 0)
        return stubemitx86(op, key, len, bad, badn, out, 0);
    if (strcmp(arch, "x64") == 0)
        return stubemitx86(op, key, len, bad, badn, out, 1);
    if (strcmp(arch, "arm") == 0)
        return stubemitarm(op, key, len, bad, badn, out);
    if (strcmp(arch, "aarch64") == 0)
        return stubemitaarch64(op, key, len, bad, badn, out);
    return -1;
}
