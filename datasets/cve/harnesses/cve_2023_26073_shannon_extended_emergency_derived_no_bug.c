#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_extended_emergency_list {
    char entries[48];
    uint32_t entry_count;
    uint32_t decode_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_extended_entries(struct nrmm_extended_emergency_list *list, const char *input, size_t len) {
    memmove(list->entries, input, len);
}

int main(void) {
    struct nrmm_extended_emergency_list *list = malloc(sizeof(*list));
    if (list == NULL) {
        abort();
    }
    char input[48];
    memset(input, 'e', sizeof(input));
    list->entry_count = 1;
    list->decode_state = 0x01010101U;
    decode_extended_entries(list, input, sizeof(input));
    g_sink ^= list->entry_count ^ list->decode_state;
    free(list);
    return 0;
}
