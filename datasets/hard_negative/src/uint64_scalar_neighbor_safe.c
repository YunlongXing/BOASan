#include <stdint.h>
#include <stdlib.h>

struct Packet {
    char header[16];
    uint64_t counter;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->header[15] = '8';
    p->counter = 0x1122334455667788ULL;
    free(p);
    return 0;
}
