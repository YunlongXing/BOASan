#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    size_t i;
    if (!p) return 1;
    for (i = 0; i < sizeof(p->header); i++) {
        p->header[i] = (char)i;
    }
    p->flag = 1;
    free(p);
    return 0;
}
