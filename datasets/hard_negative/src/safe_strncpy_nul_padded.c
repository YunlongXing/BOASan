#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    strncpy(p->header, "short", sizeof(p->header));
    p->flag = 1;
    free(p);
    return 0;
}
