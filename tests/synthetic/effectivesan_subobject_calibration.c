#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

__attribute__((noinline)) static void write_header(struct Packet *packet, int index) {
    packet->header[index] = 'A';
}

int main(int argc, char **argv) {
    struct Packet *packet = malloc(sizeof(*packet));
    if (packet == NULL) {
        return 2;
    }
    packet->flag = 0;
    write_header(packet, argc > 1 ? 20 : 0);
    int result = packet->flag;
    free(packet);
    return result != 0;
}
