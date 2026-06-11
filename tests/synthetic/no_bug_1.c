#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(struct Packet));
    p->flag = 1;
    p->header[0] = 'A';
    free(p);
    return 0;
}

