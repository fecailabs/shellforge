#ifndef TESTS_H
#define TESTS_H

#include <stddef.h>

void testcheck(int cond, const char *name);
void testsuitebytebuf(void);
void testsuiteformat(void);
void testsuitevectors(void);
void testsuiteregistry(void);

extern const unsigned char expectx86execve[23];
extern const unsigned char expectx86exit[7];
extern const unsigned char expectx64execve[25];
extern const unsigned char expectx64exit[10];
extern const unsigned char expectarmexecve[56];
extern const unsigned char expectaarch64execve[40];

#endif
