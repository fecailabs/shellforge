#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bytebuf.h"
#include "encode.h"
#include "format.h"
#include "payload.h"

#define VERSION "0.1.0"

struct options {
    const char *arch;
    const char *payload;
    const char *encoder;
    const char *keytext;
    const char *badtext;
    const char *format;
    const char *outfile;
    int autokey;
    int quiet;
};

static void usage(FILE *out)
{
    fprintf(out, "usage: shellforge <mode> [flags]\n");
    fprintf(out, "\n");
    fprintf(out, "modes:\n");
    fprintf(out, "  list            print the payload registry\n");
    fprintf(out, "  build           emit a known payload body\n");
    fprintf(out, "  encode          emit a decoder stub plus encoded payload\n");
    fprintf(out, "  disasm-offsets  print key instruction offsets for a payload\n");
    fprintf(out, "\n");
    fprintf(out, "flags:\n");
    fprintf(out, "  -a arch     target architecture: x86, x64, arm, aarch64\n");
    fprintf(out, "  -p payload  payload name: execve, exit\n");
    fprintf(out, "  -e encoder  encoder: xor, add, rotate\n");
    fprintf(out, "  -k key      encoder key (0x.. hex or decimal)\n");
    fprintf(out, "  -b chars    bad characters as escape text, e.g. \"\\x00\\x0a\\x0d\"\n");
    fprintf(out, "  -F format   output format: hex (default), c, array, raw\n");
    fprintf(out, "  -f file     write output to file instead of stdout\n");
    fprintf(out, "  -i          search a key that avoids the bad characters\n");
    fprintf(out, "  -q          quiet\n");
    fprintf(out, "  -version    print version\n");
}

static int flagvalue(char **argv, int *i, const char *flag, char **out)
{
    if (argv[*i + 1] == NULL) {
        fprintf(stderr, "shellforge: %s requires a value\n", flag);
        return -1;
    }
    *out = argv[++(*i)];
    return 0;
}

static int parseflags(int argc, char **argv, struct options *o)
{
    int i;
    memset(o, 0, sizeof *o);
    o->format = "hex";
    for (i = 2; i < argc; i++) {
        char *v = NULL;
        if (strcmp(argv[i], "-a") == 0) {
            if (flagvalue(argv, &i, "-a", &v) != 0)
                return 2;
            o->arch = v;
        } else if (strcmp(argv[i], "-p") == 0) {
            if (flagvalue(argv, &i, "-p", &v) != 0)
                return 2;
            o->payload = v;
        } else if (strcmp(argv[i], "-e") == 0) {
            if (flagvalue(argv, &i, "-e", &v) != 0)
                return 2;
            o->encoder = v;
        } else if (strcmp(argv[i], "-k") == 0) {
            if (flagvalue(argv, &i, "-k", &v) != 0)
                return 2;
            o->keytext = v;
        } else if (strcmp(argv[i], "-b") == 0) {
            if (flagvalue(argv, &i, "-b", &v) != 0)
                return 2;
            o->badtext = v;
        } else if (strcmp(argv[i], "-F") == 0) {
            if (flagvalue(argv, &i, "-F", &v) != 0)
                return 2;
            o->format = v;
        } else if (strcmp(argv[i], "-f") == 0) {
            if (flagvalue(argv, &i, "-f", &v) != 0)
                return 2;
            o->outfile = v;
        } else if (strcmp(argv[i], "-i") == 0) {
            o->autokey = 1;
        } else if (strcmp(argv[i], "-q") == 0) {
            o->quiet = 1;
        } else {
            fprintf(stderr, "shellforge: unknown flag %s\n", argv[i]);
            usage(stderr);
            return 2;
        }
    }
    if (!formatvalid(o->format)) {
        fprintf(stderr, "shellforge: unknown format %s\n", o->format);
        return 2;
    }
    return 0;
}

static FILE *openout(const struct options *o)
{
    if (!o->outfile)
        return stdout;
    FILE *f = fopen(o->outfile, "wb");
    if (!f)
        fprintf(stderr, "shellforge: cannot open %s for writing\n", o->outfile);
    return f;
}

static int cmdlist(void)
{
    size_t i;
    printf("%-8s %-8s %5s  %s\n", "arch", "payload", "size", "description");
    for (i = 0; i < payloadcount(); i++) {
        const struct payload *p = payloadat(i);
        printf("%-8s %-8s %5zu  %s\n", p->arch, p->name, p->size, p->desc);
    }
    return 0;
}

static int cmdbuild(const struct options *o)
{
    const struct payload *p;
    FILE *out;
    int rc;
    if (!o->arch || !o->payload) {
        fprintf(stderr, "shellforge: build requires -a and -p\n");
        return 2;
    }
    p = payloadfind(o->arch, o->payload);
    if (!p) {
        fprintf(stderr, "shellforge: unknown payload %s/%s (see list)\n", o->arch, o->payload);
        return 1;
    }
    out = openout(o);
    if (!out)
        return 1;
    rc = formatwrite(out, o->format, p->bytes, p->size);
    if (out != stdout)
        fclose(out);
    if (rc != 0) {
        fprintf(stderr, "shellforge: write failed\n");
        return 1;
    }
    if (o->outfile && !o->quiet)
        fprintf(stderr, "shellforge: wrote %s/%s (%zu bytes, %s) to %s\n",
                p->arch, p->name, p->size, o->format, o->outfile);
    return 0;
}

static int cmdoffsets(const struct options *o)
{
    const struct payload *p;
    size_t i;
    if (!o->arch || !o->payload) {
        fprintf(stderr, "shellforge: disasm-offsets requires -a and -p\n");
        return 2;
    }
    p = payloadfind(o->arch, o->payload);
    if (!p) {
        fprintf(stderr, "shellforge: unknown payload %s/%s (see list)\n", o->arch, o->payload);
        return 1;
    }
    printf("%s/%s key instruction offsets:\n", p->arch, p->name);
    for (i = 0; i < p->offsetcount; i++)
        printf("  %-8s %zu\n", p->offsets[i].name, p->offsets[i].offset);
    return 0;
}

static int cmdencode(const struct options *o)
{
    const struct payload *p;
    const struct encoder *e;
    struct bytebuf bad;
    struct bytebuf out;
    unsigned long key = 0;
    char *end = NULL;
    FILE *fout;
    int rc;
    if (!o->arch || !o->payload || !o->encoder) {
        fprintf(stderr, "shellforge: encode requires -a, -p and -e\n");
        return 2;
    }
    p = payloadfind(o->arch, o->payload);
    if (!p) {
        fprintf(stderr, "shellforge: unknown payload %s/%s (see list)\n", o->arch, o->payload);
        return 1;
    }
    e = encoderfind(o->encoder);
    if (!e) {
        fprintf(stderr, "shellforge: unknown encoder %s\n", o->encoder);
        return 1;
    }
    if (o->keytext) {
        key = strtoul(o->keytext, &end, 0);
        if (end == o->keytext || *end != '\0' || key > 255) {
            fprintf(stderr, "shellforge: invalid key %s\n", o->keytext);
            return 2;
        }
        if ((int)key < e->keymin || (int)key > e->keymax) {
            fprintf(stderr, "shellforge: key %lu out of range %d..%d for %s\n",
                    key, e->keymin, e->keymax, e->name);
            return 2;
        }
    }
    bbinit(&bad);
    if (o->badtext && bbparseescapes(o->badtext, &bad) != 0) {
        fprintf(stderr, "shellforge: invalid bad character string\n");
        bbfree(&bad);
        return 2;
    }
    bbinit(&out);
    rc = encodewrite(p, e, (unsigned char)key, o->autokey || !o->keytext,
                     bad.data, bad.size, &out);
    bbfree(&bad);
    if (rc != ENC_OK) {
        bbfree(&out);
        if (rc == ENC_LAYOUT)
            fprintf(stderr, "shellforge: no bad character safe decoder stub for %s/%s with %s\n",
                    p->arch, p->name, e->name);
        else if (rc == ENC_NOKEY)
            fprintf(stderr, "shellforge: no key avoids the bad characters for %s/%s with %s\n",
                    p->arch, p->name, e->name);
        else
            fprintf(stderr, "shellforge: key collides with bad characters, retry with -i\n");
        return 1;
    }
    if (!o->quiet)
        fprintf(stderr, "shellforge: %s/%s encoded with %s, stub %zu bytes, output %zu bytes\n",
                p->arch, p->name, e->name, out.size - p->size, out.size);
    fout = openout(o);
    if (!fout) {
        bbfree(&out);
        return 1;
    }
    rc = formatwrite(fout, o->format, out.data, out.size);
    if (fout != stdout)
        fclose(fout);
    bbfree(&out);
    if (rc != 0) {
        fprintf(stderr, "shellforge: write failed\n");
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode;
    struct options o;
    int rc;
    if (argc < 2) {
        usage(stderr);
        return 2;
    }
    mode = argv[1];
    if (strcmp(mode, "-version") == 0 || strcmp(mode, "--version") == 0) {
        printf("shellforge %s\n", VERSION);
        return 0;
    }
    if (strcmp(mode, "-h") == 0 || strcmp(mode, "-help") == 0 ||
        strcmp(mode, "--help") == 0) {
        usage(stdout);
        return 0;
    }
    if (strcmp(mode, "list") != 0 && strcmp(mode, "build") != 0 &&
        strcmp(mode, "encode") != 0 && strcmp(mode, "disasm-offsets") != 0) {
        fprintf(stderr, "shellforge: unknown mode %s\n", mode);
        usage(stderr);
        return 2;
    }
    rc = parseflags(argc, argv, &o);
    if (rc != 0)
        return rc;
    if (strcmp(mode, "list") == 0)
        return cmdlist();
    if (strcmp(mode, "build") == 0)
        return cmdbuild(&o);
    if (strcmp(mode, "encode") == 0)
        return cmdencode(&o);
    return cmdoffsets(&o);
}
