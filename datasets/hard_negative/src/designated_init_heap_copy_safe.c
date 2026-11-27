#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet init = {.header = "init", .flag = 4};
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    *p = init;
    free(p);
    return 0;
}
