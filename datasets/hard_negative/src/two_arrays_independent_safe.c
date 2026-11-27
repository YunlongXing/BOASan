#include <stdlib.h>

struct Packet {
    char header[16];
    char payload[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->header[15] = 'H';
    p->payload[15] = 'P';
    p->flag = 1;
    free(p);
    return 0;
}
