#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

__attribute__((noinline))
static void *xalloc(size_t n) {
    return malloc(n);
}

int main(void) {
    struct Packet *p = xalloc(sizeof(*p));
    if (!p) return 1;
    p->header[15] = 'A';
    p->flag = 1;
    free(p);
    return 0;
}
