#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(struct Packet));
    for (int i = 0; i < 20; i++) {
        p->header[i] = 'A';
    }
    free(p);
    return 0;
}

