#include <stdlib.h>

struct Packet {
    int len;
    char payload[16];
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->len = 16;
    p->payload[15] = 'P';
    free(p);
    return 0;
}
