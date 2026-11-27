#include <string.h>

int main(void) {
    int n = 16;
    char dst[n];
    char src[16];
    memset(src, 'L', sizeof(src));
    memcpy(dst, src, sizeof(src));
    return dst[0] == 'L' ? 0 : 1;
}
