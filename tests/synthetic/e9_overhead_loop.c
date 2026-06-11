#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

struct Packet {
    uint64_t header[16];
    uint64_t flag;
};

static volatile uint64_t sink;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv) {
    int iterations = 200000;
    if (argc > 1) {
        iterations = atoi(argv[1]);
    }
    if (iterations < 0) {
        iterations = 0;
    }

    struct Packet *p = (struct Packet *)malloc(sizeof(*p));
    if (p == NULL) {
        return 2;
    }
    for (int i = 0; i < 16; i++) {
        p->header[i] = (uint64_t)i;
    }
    p->flag = 0xfeedfaceu;

    uint64_t start = now_ns();
    for (int i = 0; i < iterations; i++) {
        int idx = i & 15;
        p->header[idx] = (uint64_t)i;
        sink ^= p->header[idx];
    }
    uint64_t elapsed = now_ns() - start;

    printf("iterations=%d elapsed_ns=%llu sink=%llu\n",
           iterations,
           (unsigned long long)elapsed,
           (unsigned long long)sink);
    free(p);
    return 0;
}
