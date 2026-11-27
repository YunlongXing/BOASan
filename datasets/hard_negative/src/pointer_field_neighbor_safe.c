#include <stdlib.h>

struct Packet {
    char *name;
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->name = p->header;
    p->header[15] = 'A';
    p->flag = 1;
    free(p);
    return 0;
}
