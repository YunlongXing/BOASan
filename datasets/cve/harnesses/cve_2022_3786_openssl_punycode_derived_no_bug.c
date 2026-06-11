#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct openssl_name_constraint_frame {
    char decoded[64];
    char suffix[24];
    uint32_t flags;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void ossl_name_constraint_decode_derived(struct openssl_name_constraint_frame *frame, size_t len) {
    memset(frame->decoded, '.', len);
}

int main(void) {
    struct openssl_name_constraint_frame *frame = malloc(sizeof(*frame));
    if (frame == NULL) {
        abort();
    }
    frame->flags = 0x01010101U;
    ossl_name_constraint_decode_derived(frame, 64);
    g_sink ^= frame->flags;
    free(frame);
    return 0;
}
