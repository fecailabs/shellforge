#include <string.h>

#include "payload.h"
#include "tests.h"

static void checksysoffset(const char *arch, const char *name, unsigned char first)
{
    const struct payload *p = payloadfind(arch, name);
    const struct offsetentry *e = NULL;
    size_t i;
    if (!p) {
        testcheck(0, "syscall offset lands on syscall instruction");
        return;
    }
    for (i = 0; i < p->offsetcount; i++) {
        if (strcmp(p->offsets[i].name, "syscall") == 0)
            e = &p->offsets[i];
    }
    if (!e || e->offset >= p->size) {
        testcheck(0, "syscall offset lands on syscall instruction");
        return;
    }
    testcheck(p->bytes[e->offset] == first, "syscall offset lands on syscall instruction");
}

void testsuiteregistry(void)
{
    const struct payload *p;

    testcheck(payloadcount() == 6, "registry holds six payloads");
    testcheck(payloadat(0) != NULL && payloadat(5) != NULL && payloadat(6) == NULL,
              "payloadat honours bounds");

    testcheck(payloadfind("x86", "execve") != NULL, "lookup x86 execve");
    testcheck(payloadfind("x86", "exit") != NULL, "lookup x86 exit");
    testcheck(payloadfind("x64", "execve") != NULL, "lookup x64 execve");
    testcheck(payloadfind("x64", "exit") != NULL, "lookup x64 exit");
    testcheck(payloadfind("arm", "execve") != NULL, "lookup arm execve");
    testcheck(payloadfind("aarch64", "execve") != NULL, "lookup aarch64 execve");

    testcheck(payloadfind("x86", "nope") == NULL, "unknown payload name rejected");
    testcheck(payloadfind("arm", "exit") == NULL, "payload pair without entry rejected");
    testcheck(payloadfind("X86", "execve") == NULL, "arch match is case sensitive");
    testcheck(payloadfind("mips", "execve") == NULL, "unknown arch rejected");
    testcheck(payloadfind(NULL, "execve") == NULL, "null arch rejected");
    testcheck(payloadfind("x86", NULL) == NULL, "null payload rejected");

    p = payloadfind("x86", "execve");
    testcheck(p && p->size == 23 && p->bytes[9] == 0x2f && p->bytes[21] == 0xcd,
              "x86 execve metadata matches bytes");
    p = payloadfind("x64", "exit");
    testcheck(p && p->size == 10 && p->bytes[8] == 0x0f && p->bytes[9] == 0x05,
              "x64 exit metadata matches bytes");
    p = payloadfind("arm", "execve");
    testcheck(p && p->size == 56 && p->bytes[52] == 0x00 && p->bytes[55] == 0xef,
              "arm execve metadata matches bytes");
    p = payloadfind("aarch64", "execve");
    testcheck(p && p->size == 40 && p->bytes[36] == 0x01 && p->bytes[39] == 0xd4,
              "aarch64 execve metadata matches bytes");

    checksysoffset("x86", "execve", 0xcd);
    checksysoffset("x86", "exit", 0xcd);
    checksysoffset("x64", "execve", 0x0f);
    checksysoffset("x64", "exit", 0x0f);
    checksysoffset("arm", "execve", 0x00);
    checksysoffset("aarch64", "execve", 0x01);
}
