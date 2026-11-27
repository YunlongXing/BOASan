#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet src = {{0}, 9};
    struct Packet *dst = malloc(sizeof(*dst));
    if (!dst) return 1;
    src.header[15] = 'S';
    *dst = src;
    free(dst);
    return 0;
}
