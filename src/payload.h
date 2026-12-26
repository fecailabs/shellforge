#ifndef PAYLOAD_H
#define PAYLOAD_H

#include <stddef.h>

struct offsetentry {
    const char *name;
    size_t offset;
};

struct payload {
    const char *arch;
    const char *name;
    const unsigned char *bytes;
    size_t size;
    const char *desc;
    const struct offsetentry *offsets;
    size_t offsetcount;
};

extern const struct payload payloadx86execve;
extern const struct payload payloadx86exit;
extern const struct payload payloadx64execve;
extern const struct payload payloadx64exit;
extern const struct payload payloadarmexecve;
extern const struct payload payloadaarch64execve;

const struct payload *payloadfind(const char *arch, const char *name);
const struct payload *payloadat(size_t index);
size_t payloadcount(void);

#endif
