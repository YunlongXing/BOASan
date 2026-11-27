#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    uint32_t flag;
};

__attribute__((noinline)) static void copy_header(struct Packet *packet,
                                                    const char *source,
                                                    size_t length) {
    packet->flag = 0;
    memcpy(packet->header, source, length);
}

__attribute__((noinline)) static void forward_copy(struct Packet *packet,
                                                     const char *source,
                                                     size_t length) {
    copy_header(packet, source, length);
}

int main(int argc, char **argv) {
    struct Packet *packet = malloc(sizeof(*packet));
    char source[20];
    if (packet == NULL) {
        return 2;
    }
    memset(source, 'A', sizeof(source));
    forward_copy(packet, source, argc > 1 ? 18 : 16);
    int result = packet->header[0] != 'A';
    free(packet);
    (void)argv;
    return result;
}
