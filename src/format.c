#include <string.h>

#include "format.h"

int formatvalid(const char *fmt)
{
    return strcmp(fmt, "hex") == 0 || strcmp(fmt, "c") == 0 ||
           strcmp(fmt, "array") == 0 || strcmp(fmt, "raw") == 0;
}

static int writehex(FILE *out, const unsigned char *data, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (fprintf(out, "%02x", data[i]) < 0)
            return -1;
    }
    if (fprintf(out, "\n") < 0)
        return -1;
    return 0;
}

static int writec(FILE *out, const unsigned char *data, size_t n)
{
    size_t i;
    if (fprintf(out, "unsigned char payload[] = {\n") < 0)
        return -1;
    for (i = 0; i < n; i++) {
        if (fprintf(out, "0x%02x%s", data[i], (i + 1 < n) ? ", " : "") < 0)
            return -1;
        if ((i + 1) % 16 == 0 || i + 1 == n) {
            if (fprintf(out, "\n") < 0)
                return -1;
        }
    }
    if (fprintf(out, "};\n") < 0)
        return -1;
    return 0;
}

static int writearray(FILE *out, const unsigned char *data, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (fprintf(out, "0x%02x%s", data[i], (i + 1 < n) ? ", " : "") < 0)
            return -1;
        if ((i + 1) % 16 == 0 || i + 1 == n) {
            if (fprintf(out, "\n") < 0)
                return -1;
        }
    }
    return 0;
}

int formatwrite(FILE *out, const char *fmt, const unsigned char *data, size_t n)
{
    if (strcmp(fmt, "hex") == 0)
        return writehex(out, data, n);
    if (strcmp(fmt, "c") == 0)
        return writec(out, data, n);
    if (strcmp(fmt, "array") == 0)
        return writearray(out, data, n);
    if (strcmp(fmt, "raw") == 0)
        return fwrite(data, 1, n, out) == n ? 0 : -1;
    return -1;
}
