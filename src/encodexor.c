#include "encode.h"

static void xorapply(unsigned char *data, size_t n, unsigned char key)
{
    size_t i;
    for (i = 0; i < n; i++)
        data[i] ^= key;
}

static int stubxor(const char *arch, unsigned char key, size_t len,
                   const unsigned char *bad, size_t badn, struct bytebuf *out)
{
    return stubemit(arch, "xor", key, len, bad, badn, out);
}

const struct encoder encodexorentry = {
    "xor",
    1,
    255,
    xorapply,
    xorapply,
    stubxor
};
