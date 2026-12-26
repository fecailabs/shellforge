#include <string.h>

#include "payload.h"
#include "tests.h"

static void checkpayload(const char *arch, const char *name,
                         const unsigned char *expect, size_t expectlen,
                         const char *label)
{
    const struct payload *p = payloadfind(arch, name);
    if (!p) {
        testcheck(0, label);
        return;
    }
    testcheck(p->size == expectlen, label);
    if (p->size == expectlen)
        testcheck(memcmp(p->bytes, expect, expectlen) == 0, label);
    else
        testcheck(0, label);
}

void testsuitevectors(void)
{
    const struct payload *a;
    const struct payload *b;

    checkpayload("x86", "execve", expectx86execve, sizeof expectx86execve,
                 "x86 execve bytes match pinned vector");
    checkpayload("x86", "exit", expectx86exit, sizeof expectx86exit,
                 "x86 exit bytes match pinned vector");
    checkpayload("x64", "execve", expectx64execve, sizeof expectx64execve,
                 "x64 execve bytes match pinned vector");
    checkpayload("x64", "exit", expectx64exit, sizeof expectx64exit,
                 "x64 exit bytes match pinned vector");
    checkpayload("arm", "execve", expectarmexecve, sizeof expectarmexecve,
                 "arm execve bytes match pinned vector");
    checkpayload("aarch64", "execve", expectaarch64execve, sizeof expectaarch64execve,
                 "aarch64 execve bytes match pinned vector");

    a = payloadfind("x86", "execve");
    b = payloadfind("x86", "execve");
    testcheck(a && a == b, "registry lookup is stable");
    testcheck(a && b && a->bytes == b->bytes && a->size == b->size,
              "repeat build resolves to identical bytes");
}
