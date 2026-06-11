#include <stdlib.h>
#include <string.h>

struct Msg {
    int len;
    char data[32];
    int checksum;
};

int main(void) {
    struct Msg *m = malloc(sizeof(struct Msg));
    memset(m->data, 0, 40);
    free(m);
    return 0;
}

