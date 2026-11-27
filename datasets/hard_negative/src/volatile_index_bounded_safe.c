#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    volatile int idx = 15;
    if (!p) return 1;
    p->header[idx] = 'V';
    p->flag = 1;
    free(p);
    return 0;
}
