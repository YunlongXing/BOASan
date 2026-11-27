#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

__attribute__((noinline))
static int first_byte(const char *p) {
    return p[0];
}

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    int value;
    if (!p) return 1;
    p->header[0] = 'E';
    value = first_byte(p->header);
    p->flag = value;
    free(p);
    return 0;
}
