#include <stdlib.h>

struct Packet {
    unsigned flag:1;
    unsigned kind:7;
    char header[16];
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->flag = 1;
    p->kind = 3;
    p->header[15] = 'B';
    free(p);
    return 0;
}
