#include <stdlib.h>
#include <string.h>

struct Packet {
    int len;
    char data[];
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p) + 8);
    if (!p) return 1;
    p->len = 8;
    p = realloc(p, sizeof(*p) + 32);
    if (!p) return 1;
    p->len = 32;
    memset(p->data, 'R', 32);
    free(p);
    return 0;
}
