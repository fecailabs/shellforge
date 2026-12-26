#include <string.h>

#include "encode.h"

static const struct encoder *encoders[] = {
    &encodexorentry,
    &encodeaddentry,
    &encoderotateentry
};

const struct encoder *encoderfind(const char *name)
{
    size_t i;
    if (!name)
        return NULL;
    for (i = 0; i < sizeof encoders / sizeof encoders[0]; i++) {
        if (strcmp(encoders[i]->name, name) == 0)
            return encoders[i];
    }
    return NULL;
}

const struct encoder *encoderat(size_t index)
{
    if (index >= sizeof encoders / sizeof encoders[0])
        return NULL;
    return encoders[index];
}

size_t encodercount(void)
{
    return sizeof encoders / sizeof encoders[0];
}

int badcharhit(const unsigned char *bad, size_t badn, unsigned char c)
{
    size_t i;
    for (i = 0; i < badn; i++) {
        if (bad[i] == c)
            return 1;
    }
    return 0;
}

static void bbmove(struct bytebuf *from, struct bytebuf *to)
{
    to->data = from->data;
    to->size = from->size;
    to->cap = from->cap;
    bbinit(from);
}

static int buildencoded(const struct payload *p, const struct encoder *e,
                        unsigned char key, const unsigned char *bad, size_t badn,
                        struct bytebuf *out)
{
    struct bytebuf stub;
    struct bytebuf body;
    struct bytebuf tmp;
    size_t i;
    int rc;
    bbinit(&stub);
    bbinit(&body);
    bbinit(&tmp);
    rc = e->stub(p->arch, key, p->size, bad, badn, &stub);
    if (rc == 0) {
        rc = bbappend(&body, p->bytes, p->size) == 0 ? 0 : -1;
        if (rc == 0) {
            e->apply(body.data, body.size, key);
            if (bbappend(&tmp, stub.data, stub.size) != 0 ||
                bbappend(&tmp, body.data, body.size) != 0) {
                rc = -1;
            } else {
                rc = 0;
                for (i = 0; i < tmp.size; i++) {
                    if (badcharhit(bad, badn, tmp.data[i])) {
                        rc = -2;
                        break;
                    }
                }
            }
        }
        if (rc == 0 && bbappend(out, tmp.data, tmp.size) != 0)
            rc = -1;
    }
    bbfree(&stub);
    bbfree(&body);
    bbfree(&tmp);
    return rc;
}

int encodewrite(const struct payload *p, const struct encoder *e, unsigned char key,
                int autokey, const unsigned char *bad, size_t badn, struct bytebuf *out)
{
    struct bytebuf tmp;
    int k;
    int rc;
    if (!autokey) {
        rc = buildencoded(p, e, key, bad, badn, out);
        if (rc == 0)
            return ENC_OK;
        return rc == -3 ? ENC_LAYOUT : ENC_KEYCOLLIDE;
    }
    for (k = e->keymin; k <= e->keymax; k++) {
        bbinit(&tmp);
        rc = buildencoded(p, e, (unsigned char)k, bad, badn, &tmp);
        if (rc == 0) {
            bbmove(&tmp, out);
            return ENC_OK;
        }
        bbfree(&tmp);
        if (rc == -3)
            return ENC_LAYOUT;
    }
    return ENC_NOKEY;
}
