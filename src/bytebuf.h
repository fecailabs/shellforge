#ifndef BYTEBUF_H
#define BYTEBUF_H

#include <stddef.h>

struct bytebuf {
    unsigned char *data;
    size_t size;
    size_t cap;
};

void bbinit(struct bytebuf *b);
int bbpush(struct bytebuf *b, unsigned char c);
int bbappend(struct bytebuf *b, const void *data, size_t n);
void bbfree(struct bytebuf *b);
int bbparsehex(const char *text, struct bytebuf *out);
int bbparseescapes(const char *text, struct bytebuf *out);

#endif
