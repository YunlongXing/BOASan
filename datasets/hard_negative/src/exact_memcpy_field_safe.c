#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char src[16];
    if (!p) return 1;
    memset(src, 'B', sizeof(src));
    memcpy(p->header, src, sizeof(src));
    free(p);
    return 0;
}
