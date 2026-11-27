#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

__attribute__((noinline))
static void copy16(char *dst, const char *src) {
    memcpy(dst, src, 16);
}

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char src[16];
    if (!p) return 1;
    memset(src, 'C', sizeof(src));
    copy16(p->header, src);
    p->flag = 1;
    free(p);
    return 0;
}
