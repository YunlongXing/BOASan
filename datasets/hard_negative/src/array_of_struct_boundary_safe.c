#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = calloc(4, sizeof(*p));
    if (!p) return 1;
    p[3].header[15] = 'A';
    p[3].flag = 9;
    free(p);
    return 0;
}
