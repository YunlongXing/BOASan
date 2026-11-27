#include <stdlib.h>
#include <string.h>

struct Packet {
    int len;
    char data[];
};

int main(void) {
    int n = 32;
    struct Packet *p = malloc(sizeof(*p) + (size_t)n);
    if (!p) return 1;
    p->len = n;
    memset(p->data, 'A', (size_t)n);
    free(p);
    return 0;
}
