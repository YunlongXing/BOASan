#include <stdlib.h>

struct Packet {
    int tag;
    union {
        char bytes[16];
        unsigned words[4];
    };
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->tag = 1;
    p->bytes[15] = 'U';
    p->words[0] = 7;
    free(p);
    return 0;
}
