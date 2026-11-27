#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[32];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char *q;
    if (!p) return 1;
    memset(p->header, 0, sizeof(p->header));
    q = p->header + 8;
    q[7] = 'Q';
    p->flag = 1;
    free(p);
    return 0;
}
