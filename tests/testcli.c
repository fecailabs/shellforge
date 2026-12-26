#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bytebuf.h"
#include "encode.h"
#include "payload.h"
#include "tests.h"

#define TMPBIN "/tmp/shellforge-cli.bin"
#define TMPERR "/tmp/shellforge-cli.err"
#define TMPA "/tmp/shellforge-cli.a"
#define TMPB "/tmp/shellforge-cli.b"

static int runcli(const char *args, const char *outpath)
{
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "./shellforge %s > %s 2> " TMPERR, args,
             outpath ? outpath : TMPBIN);
    return system(cmd);
}

static int readfile(const char *path, struct bytebuf *b)
{
    FILE *f;
    unsigned char chunk[4096];
    size_t got;
    bbfree(b);
    bbinit(b);
    f = fopen(path, "rb");
    if (!f)
        return -1;
    while ((got = fread(chunk, 1, sizeof chunk, f)) > 0) {
        if (bbappend(b, chunk, got) != 0) {
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    return 0;
}

static int readhexfile(const char *path, struct bytebuf *b)
{
    struct bytebuf text;
    char *asciiz;
    int rc;
    bbinit(&text);
    if (readfile(path, &text) != 0) {
        bbfree(&text);
        return -1;
    }
    asciiz = malloc(text.size + 1);
    if (!asciiz) {
        bbfree(&text);
        return -1;
    }
    memcpy(asciiz, text.data, text.size);
    asciiz[text.size] = '\0';
    if (asciiz[text.size - 1] == '\n')
        asciiz[text.size - 1] = '\0';
    rc = bbparsehex(asciiz, b);
    free(asciiz);
    bbfree(&text);
    return rc;
}

static int stderrcontains(const char *needle)
{
    FILE *f = fopen(TMPERR, "r");
    char line[512];
    int found = 0;
    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        if (strstr(line, needle)) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

static int textfrom(const char *path, char *text, size_t cap)
{
    struct bytebuf b;
    size_t n;
    bbinit(&b);
    if (readfile(path, &b) != 0) {
        bbfree(&b);
        return -1;
    }
    n = b.size < cap - 1 ? b.size : cap - 1;
    memcpy(text, b.data, n);
    text[n] = '\0';
    bbfree(&b);
    return 0;
}

void testsuitecli(void)
{
    const struct payload *p = payloadfind("x86", "execve");
    const struct payload *px = payloadfind("x64", "exit");
    struct bytebuf built;
    struct bytebuf built2;
    struct bytebuf raw;
    struct bytebuf enc;
    struct bytebuf plain;
    int rc;
    size_t i;

    bbinit(&built);
    bbinit(&built2);
    bbinit(&raw);
    bbinit(&enc);
    bbinit(&plain);

    rc = runcli("build -a x86 -p execve", TMPA);
    readhexfile(TMPA, &built);
    testcheck(rc == 0 && built.size == p->size &&
              memcmp(built.data, p->bytes, p->size) == 0,
              "cli build emits registry bytes");

    rc = runcli("build -a x86 -p execve", TMPB);
    readhexfile(TMPB, &built2);
    testcheck(rc == 0 && built2.size == built.size &&
              memcmp(built2.data, built.data, built.size) == 0,
              "cli build is deterministic");

    rc = runcli("build -a x64 -p exit -F raw -f " TMPBIN, TMPA);
    readfile(TMPBIN, &raw);
    testcheck(rc == 0 && raw.size == px->size &&
              memcmp(raw.data, px->bytes, px->size) == 0,
              "cli build raw file matches registry");
    testcheck(rc == 0 && stderrcontains("wrote x64/exit"), "cli build reports file write");

    rc = runcli("encode -a x86 -p execve -e xor -k 0x41", TMPA);
    readhexfile(TMPA, &enc);
    bbappend(&plain, expectstubx86xor23, sizeof expectstubx86xor23);
    for (i = 0; i < p->size; i++) {
        unsigned char c = p->bytes[i] ^ 0x41;
        bbpush(&plain, c);
    }
    testcheck(rc == 0 && enc.size == plain.size &&
              memcmp(enc.data, plain.data, plain.size) == 0,
              "cli encode fixed key emits stub vector plus encoded body");

    rc = runcli("encode -a x64 -p execve -e xor -i -b '\\x00\\x0a\\x0d'", TMPA);
    readhexfile(TMPA, &built2);
    testcheck(rc == 0 && built2.size > 0, "cli encode auto key runs");
    {
        int clean = 1;
        for (i = 0; i < built2.size; i++) {
            if (built2.data[i] == 0x00 || built2.data[i] == 0x0a ||
                built2.data[i] == 0x0d) {
                clean = 0;
                break;
            }
        }
        testcheck(clean, "cli encode auto key output free of badchars");
        {
            const struct payload *p64 = payloadfind("x64", "execve");
            int decoded = 0;
            int key;
            for (key = 1; key <= 255 && !decoded; key++) {
                size_t off = built2.size - p64->size;
                int match = 1;
                for (i = 0; i < p64->size; i++) {
                    if (built2.data[off + i] != (p64->bytes[i] ^ (unsigned char)key)) {
                        match = 0;
                        break;
                    }
                }
                if (match)
                    decoded = 1;
            }
            testcheck(decoded, "cli encode auto key body decodes to payload");
        }
    }

    rc = runcli("encode -a x86 -p execve -e xor -k 0x0a -b '\\x0a'", TMPA);
    testcheck(rc == 256 && stderrcontains("key collides"),
              "cli encode colliding key exits nonzero");
    rc = runcli("encode -a aarch64 -p execve -e rotate -i -b '\\x00\\x0a\\x0d'", TMPA);
    testcheck(rc == 256 && stderrcontains("no key avoids"), "cli encode impossible combo exits nonzero");

    rc = runcli("list", TMPA);
    {
        char text[4096];
        textfrom(TMPA, text, sizeof text);
        testcheck(rc == 0 && strstr(text, "x86") && strstr(text, "execve") &&
                  strstr(text, "aarch64"),
                  "cli list shows payload registry");
    }

    rc = runcli("disasm-offsets -a x64 -p execve", TMPA);
    {
        char text[512];
        textfrom(TMPA, text, sizeof text);
        testcheck(rc == 0 && strstr(text, "syscall") && strstr(text, "23") &&
                  strstr(text, "path") && strstr(text, "6"),
                  "cli disasm-offsets prints offsets");
    }

    rc = runcli("-version", TMPA);
    {
        char text[64];
        textfrom(TMPA, text, sizeof text);
        testcheck(rc == 0 && strstr(text, "shellforge 0.1.0"), "cli version string");
    }

    rc = runcli("build -a mips -p execve", TMPA);
    testcheck(rc == 256, "cli rejects unknown architecture");
    rc = runcli("frobnicate", TMPA);
    testcheck(rc == 512, "cli rejects unknown mode");
    rc = runcli("build -a x86", TMPA);
    testcheck(rc == 512, "cli requires payload flag");

    bbfree(&built);
    bbfree(&built2);
    bbfree(&raw);
    bbfree(&enc);
    bbfree(&plain);
}
