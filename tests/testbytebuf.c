#include <string.h>

#include "bytebuf.h"
#include "tests.h"

void testsuitebytebuf(void)
{
    struct bytebuf b;
    unsigned char expect[] = {0xde, 0xad, 0xbe, 0xef};
    unsigned char big[300];

    memset(big, 0x41, sizeof big);
    bbinit(&b);
    testcheck(bbpush(&b, 0xde) == 0, "bbpush returns zero");
    testcheck(bbappend(&b, expect + 1, 3) == 0, "bbappend returns zero");
    testcheck(b.size == 4, "buffer size tracks writes");
    testcheck(memcmp(b.data, expect, 4) == 0, "buffer bytes match writes");
    testcheck(bbappend(&b, big, sizeof big) == 0, "buffer grows past initial capacity");
    testcheck(b.size == 304, "grown buffer size correct");
    testcheck(memcmp(b.data + 4, big, sizeof big) == 0, "grown buffer preserves bytes");
    bbfree(&b);
    testcheck(b.data == NULL && b.size == 0, "bbfree resets buffer");

    bbinit(&b);
    testcheck(bbparsehex("deadbeef", &b) == 0, "hex text parses");
    testcheck(b.size == 4 && memcmp(b.data, expect, 4) == 0, "hex text bytes correct");
    testcheck(bbparsehex("0A0b", &b) == 0, "hex parses upper and lower case");
    testcheck(b.size == 6 && b.data[4] == 0x0a && b.data[5] == 0x0b, "mixed case hex values correct");
    bbfree(&b);

    bbinit(&b);
    testcheck(bbparsehex("abc", &b) == -1, "odd length hex rejected");
    testcheck(bbparsehex("zz", &b) == -1, "non hex rejected");
    testcheck(bbparsehex("", &b) == 0 && b.size == 0, "empty hex accepted");
    bbfree(&b);

    bbinit(&b);
    testcheck(bbparseescapes("\\x00\\x0a\\x0d", &b) == 0, "escape string parses");
    testcheck(b.size == 3, "escape string byte count");
    testcheck(b.data[0] == 0x00 && b.data[1] == 0x0a && b.data[2] == 0x0d, "escape string values");
    bbfree(&b);

    bbinit(&b);
    testcheck(bbparseescapes("a\\tb\\nc\\\\d\\0e", &b) == 0, "mixed escapes parse");
    testcheck(b.size == 9, "mixed escape count");
    testcheck(b.data[1] == '\t' && b.data[3] == '\n' && b.data[5] == '\\' && b.data[7] == '\0', "mixed escape values");
    bbfree(&b);

    bbinit(&b);
    testcheck(bbparseescapes("\\x4", &b) == -1, "truncated hex escape rejected");
    testcheck(bbparseescapes("\\xzz", &b) == -1, "invalid hex escape rejected");
    testcheck(bbparseescapes("\\q", &b) == -1, "unknown escape rejected");
    bbfree(&b);
}
