#include "encode.h"

static void addapply(unsigned char *data, size_t n, unsigned char key)
{
    size_t i;
    for (i = 0; i < n; i++)
        data[i] = (unsigned char)(data[i] + key);
}

static void addrevert(unsigned char *data, size_t n, unsigned char key)
{
    size_t i;
    for (i = 0; i < n; i++)
        data[i] = (unsigned char)(data[i] - key);
}

static int stubadd(const char *arch, unsigned char key, size_t len,
                   const unsigned char *bad, size_t badn, struct bytebuf *out)
{
    return stubemit(arch, "add", key, len, bad, badn, out);
}

const struct encoder encodeaddentry = {
    "add",
    1,
    255,
    addapply,
    addrevert,
    stubadd
};
