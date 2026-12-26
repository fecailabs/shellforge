#ifndef ENCODE_H
#define ENCODE_H

#include <stddef.h>

#include "bytebuf.h"
#include "payload.h"

#define ENC_OK 0
#define ENC_LAYOUT 1
#define ENC_NOKEY 2
#define ENC_KEYCOLLIDE 3

struct encoder {
    const char *name;
    int keymin;
    int keymax;
    void (*apply)(unsigned char *data, size_t n, unsigned char key);
    void (*revert)(unsigned char *data, size_t n, unsigned char key);
    int (*stub)(const char *arch, unsigned char key, size_t len,
                const unsigned char *bad, size_t badn, struct bytebuf *out);
};

extern const struct encoder encodexorentry;
extern const struct encoder encodeaddentry;
extern const struct encoder encoderotateentry;

const struct encoder *encoderfind(const char *name);
const struct encoder *encoderat(size_t index);
size_t encodercount(void);
int badcharhit(const unsigned char *bad, size_t badn, unsigned char c);
int encodewrite(const struct payload *p, const struct encoder *e, unsigned char key,
                int autokey, const unsigned char *bad, size_t badn, struct bytebuf *out);
int stubemit(const char *arch, const char *op, unsigned char key, size_t len,
             const unsigned char *bad, size_t badn, struct bytebuf *out);

#endif
