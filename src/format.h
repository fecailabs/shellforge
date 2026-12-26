#ifndef FORMAT_H
#define FORMAT_H

#include <stdio.h>
#include <stddef.h>

int formatwrite(FILE *out, const char *fmt, const unsigned char *data, size_t n);
int formatvalid(const char *fmt);

#endif
