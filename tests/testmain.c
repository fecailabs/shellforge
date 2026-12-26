#include <stdio.h>

#include "tests.h"

int testcount = 0;
int testfail = 0;

void testcheck(int cond, const char *name)
{
    testcount++;
    if (cond) {
        printf("ok %d %s\n", testcount, name);
    } else {
        testfail++;
        printf("not ok %d %s\n", testcount, name);
    }
}

int main(void)
{
    testsuitebytebuf();
    testsuiteformat();
    testsuitevectors();
    testsuiteregistry();
    testsuiteencoders();
    testsuitecli();
    printf("%d tests, %d failures\n", testcount, testfail);
    return testfail ? 1 : 0;
}
