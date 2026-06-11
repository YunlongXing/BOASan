#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct Packet {
    char header[64];
    uint64_t marker;
};

static volatile uint64_t g_sink;

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

__attribute__((noinline))
static uint64_t run_loop(struct Packet *packet, uint64_t iterations) {
    uint64_t checksum = 0;
    for (uint64_t i = 0; i < iterations; ++i) {
        packet->header[i & 63u] = (char)i;
        checksum += (unsigned char)packet->header[(i + 17u) & 63u];
    }
    return checksum;
}

__attribute__((noinline))
static uint64_t run_bulk(struct Packet *packet, uint64_t iterations) {
    uint64_t checksum = 0;
    for (uint64_t i = 0; i < iterations; ++i) {
        memset(packet->header, (int)i, sizeof(packet->header));
        checksum += (unsigned char)packet->header[i & 63u];
    }
    return checksum;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "loop";
    uint64_t iterations = argc > 2 ? strtoull(argv[2], NULL, 0) : 20000u;

    struct Packet *packet = (struct Packet *)malloc(sizeof(*packet));
    if (packet == NULL) {
        abort();
    }
    memset(packet->header, 0, sizeof(packet->header));
    packet->marker = 0x1122334455667788ULL;

    double start = now_seconds();
    uint64_t checksum;
    if (strcmp(mode, "bulk") == 0) {
        checksum = run_bulk(packet, iterations);
    } else {
        checksum = run_loop(packet, iterations);
    }
    double elapsed = now_seconds() - start;

    g_sink ^= checksum;
    g_sink ^= packet->marker;
    free(packet);

    printf("mode=%s iterations=%llu seconds=%.9f checksum=%llu\n",
           mode,
           (unsigned long long)iterations,
           elapsed,
           (unsigned long long)g_sink);
    return 0;
}
