#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char src[16];
    int ok;
    if (!p) return 1;
    memset(p->header, 'M', sizeof(p->header));
    memset(src, 'M', sizeof(src));
    ok = memcmp(p->header, src, sizeof(src));
    free(p);
    return ok == 0 ? 0 : 1;
}
