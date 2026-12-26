#include <string.h>

#include "payload.h"

static const struct payload *payloads[] = {
    &payloadx86execve,
    &payloadx86exit,
    &payloadx64execve,
    &payloadx64exit,
    &payloadarmexecve,
    &payloadaarch64execve
};

const struct payload *payloadfind(const char *arch, const char *name)
{
    size_t i;
    if (!arch || !name)
        return NULL;
    for (i = 0; i < sizeof payloads / sizeof payloads[0]; i++) {
        if (strcmp(payloads[i]->arch, arch) == 0 &&
            strcmp(payloads[i]->name, name) == 0)
            return payloads[i];
    }
    return NULL;
}

const struct payload *payloadat(size_t index)
{
    if (index >= sizeof payloads / sizeof payloads[0])
        return NULL;
    return payloads[index];
}

size_t payloadcount(void)
{
    return sizeof payloads / sizeof payloads[0];
}
