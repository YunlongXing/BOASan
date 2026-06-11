#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct openssl_punycode_frame {
    char decoded[64];
    uint32_t codepoint;
    uint32_t name_type;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void ossl_punycode_decode_derived(struct openssl_punycode_frame *frame, const char *input, size_t len) {
    memcpy(frame->decoded, input, len);
}

int main(void) {
    struct openssl_punycode_frame *frame = malloc(sizeof(*frame));
    if (frame == NULL) {
        abort();
    }
    char input[68];
    memset(input, 'X', sizeof(input));
    frame->codepoint = 0xABCD1234U;
    frame->name_type = 0x00000002U;
    ossl_punycode_decode_derived(frame, input, sizeof(input));
    g_sink ^= frame->codepoint ^ frame->name_type;
    free(frame);
    return 0;
}
