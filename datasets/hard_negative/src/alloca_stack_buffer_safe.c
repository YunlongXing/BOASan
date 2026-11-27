#include <alloca.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = alloca(sizeof(*p));
    memset(p, 0, sizeof(*p));
    p->header[15] = 'A';
    p->flag = 1;
    return 0;
}
