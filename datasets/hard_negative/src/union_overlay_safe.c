#include <stdlib.h>

union U {
    char bytes[16];
    int words[4];
};

int main(void) {
    union U *u = malloc(sizeof(*u));
    if (!u) return 1;
    u->bytes[15] = 'A';
    u->words[0] = 1;
    free(u);
    return 0;
}
