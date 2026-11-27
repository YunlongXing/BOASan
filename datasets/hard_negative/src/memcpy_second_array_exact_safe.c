#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    char payload[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char src[16];
    if (!p) return 1;
    memset(src, 'Y', sizeof(src));
    memcpy(p->payload, src, sizeof(src));
    p->flag = 1;
    free(p);
    return 0;
}
