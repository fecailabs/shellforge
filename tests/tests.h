#ifndef TESTS_H
#define TESTS_H

#include <stddef.h>

void testcheck(int cond, const char *name);
void testsuitebytebuf(void);
void testsuiteformat(void);
void testsuitevectors(void);
void testsuiteregistry(void);
void testsuiteencoders(void);
void testsuitecli(void);

extern const unsigned char expectx86execve[23];
extern const unsigned char expectx86exit[7];
extern const unsigned char expectx64execve[25];
extern const unsigned char expectx64exit[10];
extern const unsigned char expectarmexecve[56];
extern const unsigned char expectaarch64execve[40];

extern const unsigned char expectstubx86xor23[23];
extern const unsigned char expectstubx86xor7[23];
extern const unsigned char expectstubx64xor25[26];
extern const unsigned char expectstubx64xor10[26];
extern const unsigned char expectstubarmxor36[36];
extern const unsigned char expectstuba64xor41[36];
extern const unsigned char expectstuba64xor2[36];
extern const unsigned char expectstubx86add23[23];
extern const unsigned char expectstubx64add25[26];
extern const unsigned char expectstubarmadd36[36];
extern const unsigned char expectstuba64add41[36];
extern const unsigned char expectstubx86rot23[23];
extern const unsigned char expectstubx64rot25[26];
extern const unsigned char expectstubarmrot44[44];
extern const unsigned char expectstuba64rot32[32];

#endif
