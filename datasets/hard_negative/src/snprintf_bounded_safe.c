#include <stdio.h>
#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    snprintf(p->header, sizeof(p->header), "%s", "ok");
    p->flag = 1;
    free(p);
    return 0;
}
