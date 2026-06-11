#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrsm_pco_codec {
    uint32_t session_id;
    uint32_t qos_flow_id;
    char reserved_options[24];
    uint32_t policy_flags;
    uint32_t next_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_pco_options(struct nrsm_pco_codec *msg, const char *input, size_t len) {
    memcpy(msg->reserved_options, input, len);
}

int main(void) {
    struct nrsm_pco_codec *msg = malloc(sizeof(*msg));
    if (msg == NULL) {
        abort();
    }
    char input[24];
    memset(input, 'Q', sizeof(input));
    msg->policy_flags = 0x01020304U;
    msg->next_state = 0x05060708U;
    decode_pco_options(msg, input, sizeof(input));
    g_sink ^= msg->policy_flags ^ msg->next_state;
    free(msg);
    return 0;
}
