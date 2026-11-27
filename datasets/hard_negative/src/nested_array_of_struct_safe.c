#include <stdlib.h>

struct Cell {
    char data[8];
    int id;
};

struct Packet {
    struct Cell cells[4];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->cells[3].data[7] = 'N';
    p->cells[3].id = 3;
    p->flag = 1;
    free(p);
    return 0;
}
