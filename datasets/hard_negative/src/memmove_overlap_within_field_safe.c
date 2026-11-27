#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[32];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    memset(p->header, 'M', sizeof(p->header));
    memmove(p->header + 4, p->header, 16);
    p->flag = 1;
    free(p);
    return 0;
}
