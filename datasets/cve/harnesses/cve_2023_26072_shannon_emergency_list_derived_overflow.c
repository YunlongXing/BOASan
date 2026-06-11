#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_emergency_list {
    char numbers[64];
    uint32_t number_count;
    uint32_t parser_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_emergency_numbers(struct nrmm_emergency_list *list, const char *input, size_t len) {
    memcpy(list->numbers, input, len);
}

int main(void) {
    struct nrmm_emergency_list *list = malloc(sizeof(*list));
    if (list == NULL) {
        abort();
    }
    char input[70];
    memset(input, '9', sizeof(input));
    list->number_count = 3;
    list->parser_state = 0x41424344U;
    decode_emergency_numbers(list, input, sizeof(input));
    g_sink ^= list->number_count ^ list->parser_state;
    free(list);
    return 0;
}
