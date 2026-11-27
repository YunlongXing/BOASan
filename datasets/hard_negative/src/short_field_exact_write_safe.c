#include <stdlib.h>

struct Packet {
    char tag[4];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->tag[3] = 'T';
    p->flag = 1;
    free(p);
    return 0;
}
