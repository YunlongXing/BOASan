#include <stdlib.h>

struct __attribute__((aligned(32))) Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = aligned_alloc(32, sizeof(*p));
    if (!p) return 1;
    p->header[15] = 'A';
    p->flag = 1;
    free(p);
    return 0;
}
