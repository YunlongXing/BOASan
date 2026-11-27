#include <stdlib.h>

struct Packet {
    int len;
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    int i;
    if (!p) return 1;
    p->len = 12;
    for (i = 0; i < p->len; i++) {
        p->header[i] = 'R';
    }
    p->flag = 1;
    free(p);
    return 0;
}
