#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[32];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char src[8];
    if (!p) return 1;
    memset(src, 'O', sizeof(src));
    memcpy(p->header + 16, src, sizeof(src));
    p->flag = 1;
    free(p);
    return 0;
}
