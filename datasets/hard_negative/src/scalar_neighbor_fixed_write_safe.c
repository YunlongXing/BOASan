#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->header[0] = 'A';
    p->flag = 1;
    free(p);
    return 0;
}
