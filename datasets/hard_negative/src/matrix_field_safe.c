#include <stdlib.h>

struct Packet {
    char matrix[4][8];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->matrix[3][7] = 'X';
    p->flag = 1;
    free(p);
    return 0;
}
