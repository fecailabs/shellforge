#include <string.h>

#include "bytebuf.h"
#include "encode.h"

int stubemitx86(const char *op, unsigned char key, size_t len,
                const unsigned char *bad, size_t badn, struct bytebuf *out,
                int x64)
{
    struct bytebuf b;
    int isrot = strcmp(op, "rot") == 0;
    int isadd = strcmp(op, "add") == 0;
    unsigned char k1 = 0, k2 = 0;
    int lenform;
    size_t pop_addr, body_addr, jne_addr, call_addr;
    int pad;
    unsigned char bodyop = isadd ? 0x28 : 0x30;
    unsigned char modrm = x64 ? 0x07 : 0x03;
    unsigned char decop = isrot ? 0xca : 0xc9;
    unsigned char submodrm = isrot ? 0xea : 0xe9;
    unsigned char s0, s1, s2;
    unsigned char j0, j1, j2;
    int sc, jc;
    int padcount;

    if (len == 0 || len > 255)
        return -3;
    if (badcharhit(bad, badn, key))
        return -1;
    if (x64) {
        s0 = 0x48;
        s1 = 0x89;
        s2 = isrot ? 0xfb : 0xfa;
        j0 = 0xff;
        j1 = isrot ? 0xe3 : 0xe2;
        j2 = 0;
        sc = 3;
        jc = 2;
    } else {
        s0 = 0x89;
        s1 = isrot ? 0xd8 : 0xda;
        s2 = 0;
        j0 = 0xff;
        j1 = isrot ? 0xe0 : 0xe2;
        j2 = 0;
        sc = 2;
        jc = 2;
    }
    lenform = stublenformx86(len, submodrm, bad, badn, &k1, &k2);
    if (lenform < 0)
        return -1;
    for (padcount = 0; padcount <= 200; padcount++) {
        bbinit(&b);
        if (bbpush(&b, 0xeb) != 0 || bbpush(&b, 0) != 0)
            goto fail;
        pop_addr = b.size;
        if (bbpush(&b, x64 ? 0x5f : 0x5b) != 0)
            goto fail;
        if (bbpush(&b, s0) != 0)
            goto fail;
        if (sc > 1 && bbpush(&b, s1) != 0)
            goto fail;
        if (sc > 2 && bbpush(&b, s2) != 0)
            goto fail;
        if (bbpush(&b, isrot ? 0xb1 : 0xb0) != 0 || bbpush(&b, key) != 0)
            goto fail;
        if (!isrot && bbpush(&b, 0xb1) != 0)
            goto fail;
        if (isrot && bbpush(&b, 0xb2) != 0)
            goto fail;
        if (lenform == 0) {
            if (bbpush(&b, (unsigned char)(len & 0xff)) != 0)
                goto fail;
        } else {
            if (bbpush(&b, k1) != 0 || bbpush(&b, 0x80) != 0 ||
                bbpush(&b, submodrm) != 0 || bbpush(&b, k2) != 0)
                goto fail;
        }
        body_addr = b.size;
        if (bbpush(&b, isrot ? 0xd2 : bodyop) != 0 || bbpush(&b, isrot ? (x64 ? 0x0f : 0x0b) : modrm) != 0)
            goto fail;
        if (bbpush(&b, x64 ? 0x48 : 0x43) != 0)
            goto fail;
        if (x64 && bbpush(&b, 0xff) != 0)
            goto fail;
        if (x64 && bbpush(&b, 0xc7) != 0)
            goto fail;
        if (bbpush(&b, 0xfe) != 0 || bbpush(&b, decop) != 0)
            goto fail;
        jne_addr = b.size;
        if (bbpush(&b, 0x75) != 0)
            goto fail;
        if (bbpush(&b, (unsigned char)(body_addr - (jne_addr + 2))) != 0)
            goto fail;
        if (bbpush(&b, j0) != 0)
            goto fail;
        if (bbpush(&b, j1) != 0)
            goto fail;
        if (jc > 2 && bbpush(&b, j2) != 0)
            goto fail;
        for (pad = 0; pad < padcount; pad++) {
            if (bbpush(&b, 0x90) != 0)
                goto fail;
        }
        call_addr = b.size;
        {
            long rel = (long)pop_addr - (long)(call_addr + 5);
            if (bbpush(&b, 0xe8) != 0 ||
                bbpush(&b, (unsigned char)(rel & 0xff)) != 0 ||
                bbpush(&b, (unsigned char)((rel >> 8) & 0xff)) != 0 ||
                bbpush(&b, (unsigned char)((rel >> 16) & 0xff)) != 0 ||
                bbpush(&b, (unsigned char)((rel >> 24) & 0xff)) != 0)
                goto fail;
        }
        b.data[1] = (unsigned char)(call_addr - 2);
        if (!stubscanbad(&b, bad, badn)) {
            if (bbappend(out, b.data, b.size) != 0)
                goto fail;
            bbfree(&b);
            return 0;
        }
        bbfree(&b);
    }
    return -1;
fail:
    bbfree(&b);
    return -1;
}
