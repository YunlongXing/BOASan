#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = calloc(1, sizeof(*p));
    if (!p) return 1;
    p->header[15] = '0';
    p->flag = 1;
    free(p);
    return 0;
}
