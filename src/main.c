#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VERSION "0.1.0"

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

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "-version") == 0 || strcmp(argv[1], "--version") == 0) {
        printf("shellforge %s\n", VERSION);
        return 0;
    }
    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "-help") == 0 ||
        strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return 0;
    }
    fprintf(stderr, "shellforge: mode %s is not wired up yet\n", argv[1]);
    usage(stderr);
    return 1;
}
