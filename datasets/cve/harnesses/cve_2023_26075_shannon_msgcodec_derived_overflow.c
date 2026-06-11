#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_msg_codec {
    uint16_t msg_type;
    uint16_t flags;
    uint32_t decoded_len;
    char service_area_list[32];
    uint32_t security_context;
    uint32_t next_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_service_area(struct nrmm_msg_codec *msg, const char *input, size_t len) {
    memmove(msg->service_area_list, input, len);
}

int main(void) {
    struct nrmm_msg_codec *msg = malloc(sizeof(*msg));
    if (msg == NULL) {
        abort();
    }
    char input[40];
    memset(input, 'S', sizeof(input));
    msg->security_context = 0x11223344U;
    msg->next_state = 0x55667788U;
    decode_service_area(msg, input, sizeof(input));
    g_sink ^= msg->security_context ^ msg->next_state;
    free(msg);
    return 0;
}
