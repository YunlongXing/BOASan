#include <stdlib.h>
#include <string.h>

struct Packet {
    int len;
    char data[0];
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p) + 24);
    if (!p) return 1;
    p->len = 24;
    memset(p->data, 'Z', 24);
    free(p);
    return 0;
}
