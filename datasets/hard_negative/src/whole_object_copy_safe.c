#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet src;
    struct Packet *dst = malloc(sizeof(*dst));
    if (!dst) return 1;
    memset(&src, 0, sizeof(src));
    src.header[0] = 'W';
    src.flag = 2;
    memcpy(dst, &src, sizeof(*dst));
    free(dst);
    return 0;
}
