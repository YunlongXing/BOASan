#include <stdlib.h>

struct Inner {
    char data[16];
};

struct Outer {
    int len;
    struct Inner inner;
    int checksum;
};

int main(void) {
    struct Outer *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->inner.data[15] = 'A';
    p->checksum = 3;
    free(p);
    return 0;
}
