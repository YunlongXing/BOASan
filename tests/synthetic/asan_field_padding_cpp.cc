#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#ifndef HEADER_SIZE
#define HEADER_SIZE 16
#endif

#ifndef MODE
#define MODE 0
#endif

class Packet {
public:
    virtual ~Packet() {}
    char header[HEADER_SIZE];
    int flag;
};

__attribute__((noinline)) static void write_header(Packet *packet, int count) {
#if MODE == 0
    for (int i = 0; i < count; ++i) {
        packet->header[i] = 'A';
    }
#elif MODE == 1
    char source[HEADER_SIZE + 8];
    memset(source, 'A', sizeof(source));
    memcpy(packet->header, source, count);
#elif MODE == 2
    memset(packet->header, 'A', count);
#elif MODE == 3
    char source[HEADER_SIZE + 8];
    memset(source, 'A', sizeof(source));
    memmove(packet->header, source, count);
#endif
}

int main(int argc, char **argv) {
    Packet *packet = new Packet();
    packet->flag = 0;
    const int count = argc > 1 ? atoi(argv[1]) : HEADER_SIZE;
    const auto *base = reinterpret_cast<const char *>(packet);
    printf("size=%zu header=%td flag=%td\n", sizeof(Packet),
                reinterpret_cast<const char *>(packet->header) - base,
                reinterpret_cast<const char *>(&packet->flag) - base);
    write_header(packet, count);
    const int flag = packet->flag;
    delete packet;
    return flag != 0;
}
