#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[32];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    memset(p->header + 8, 0, 16);
    p->flag = 1;
    free(p);
    return 0;
}
