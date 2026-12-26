#include "encode.h"

static void rotapply(unsigned char *data, size_t n, unsigned char key)
{
    unsigned char r = key & 7;
    size_t i;
    if (r == 0)
        return;
    for (i = 0; i < n; i++)
        data[i] = (unsigned char)((data[i] << r) | (data[i] >> (8 - r)));
}

static void rotrevert(unsigned char *data, size_t n, unsigned char key)
{
    unsigned char r = key & 7;
    size_t i;
    if (r == 0)
        return;
    for (i = 0; i < n; i++)
        data[i] = (unsigned char)((data[i] >> r) | (data[i] << (8 - r)));
}

static int stubrot(const char *arch, unsigned char key, size_t len,
                   const unsigned char *bad, size_t badn, struct bytebuf *out)
{
    return stubemit(arch, "rot", key, len, bad, badn, out);
}

const struct encoder encoderotateentry = {
    "rotate",
    1,
    7,
    rotapply,
    rotrevert,
    stubrot
};
