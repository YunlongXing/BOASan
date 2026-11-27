#include <stdlib.h>
#include <string.h>

struct Padded {
    char tag;
    int value;
};

int main(void) {
    struct Padded *p = malloc(sizeof(*p));
    if (!p) return 1;
    memset(p, 0, sizeof(*p));
    p->tag = 1;
    p->value = 7;
    free(p);
    return 0;
}
