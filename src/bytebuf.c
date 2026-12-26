#include <stdlib.h>
#include <string.h>

#include "bytebuf.h"

void bbinit(struct bytebuf *b)
{
    b->data = NULL;
    b->size = 0;
    b->cap = 0;
}

static int bbgrow(struct bytebuf *b, size_t need)
{
    size_t ncap;
    unsigned char *nd;
    if (b->size + need <= b->cap)
        return 0;
    ncap = b->cap ? b->cap : 64;
    while (ncap < b->size + need)
        ncap *= 2;
    nd = realloc(b->data, ncap);
    if (!nd)
        return -1;
    b->data = nd;
    b->cap = ncap;
    return 0;
}

int bbpush(struct bytebuf *b, unsigned char c)
{
    if (bbgrow(b, 1) != 0)
        return -1;
    b->data[b->size++] = c;
    return 0;
}

int bbappend(struct bytebuf *b, const void *data, size_t n)
{
    if (bbgrow(b, n) != 0)
        return -1;
    memcpy(b->data + b->size, data, n);
    b->size += n;
    return 0;
}

void bbfree(struct bytebuf *b)
{
    free(b->data);
    bbinit(b);
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

int bbparsehex(const char *text, struct bytebuf *out)
{
    size_t i;
    size_t len = strlen(text);
    if (len % 2 != 0)
        return -1;
    for (i = 0; i < len; i += 2) {
        int hi = hexval(text[i]);
        int lo = hexval(text[i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        if (bbpush(out, (unsigned char)((hi << 4) | lo)) != 0)
            return -1;
    }
    return 0;
}

int bbparseescapes(const char *text, struct bytebuf *out)
{
    size_t i;
    for (i = 0; text[i] != '\0'; i++) {
        if (text[i] != '\\') {
            if (bbpush(out, (unsigned char)text[i]) != 0)
                return -1;
            continue;
        }
        i++;
        switch (text[i]) {
        case 'x': {
            int hi, lo;
            if (text[i + 1] == '\0' || text[i + 2] == '\0')
                return -1;
            hi = hexval(text[i + 1]);
            lo = hexval(text[i + 2]);
            if (hi < 0 || lo < 0)
                return -1;
            if (bbpush(out, (unsigned char)((hi << 4) | lo)) != 0)
                return -1;
            i += 2;
            break;
        }
        case '\\':
            if (bbpush(out, '\\') != 0)
                return -1;
            break;
        case 'n':
            if (bbpush(out, '\n') != 0)
                return -1;
            break;
        case 'r':
            if (bbpush(out, '\r') != 0)
                return -1;
            break;
        case 't':
            if (bbpush(out, '\t') != 0)
                return -1;
            break;
        case '0':
            if (bbpush(out, '\0') != 0)
                return -1;
            break;
        default:
            return -1;
        }
    }
    return 0;
}
