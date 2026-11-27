#include <stdlib.h>

struct Packet {
    int tag;
    union {
        struct {
            char name[16];
            int id;
        } named;
        char raw[20];
    } u;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->tag = 1;
    p->u.named.name[15] = 'K';
    p->u.named.id = 7;
    free(p);
    return 0;
}
