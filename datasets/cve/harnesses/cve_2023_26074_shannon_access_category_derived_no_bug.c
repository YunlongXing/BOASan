#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_access_category {
    char definitions[40];
    uint32_t qos_policy;
    uint32_t category_mask;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void clear_access_categories(struct nrmm_access_category *category, size_t len) {
    memset(category->definitions, 0, len);
}

int main(void) {
    struct nrmm_access_category *category = malloc(sizeof(*category));
    if (category == NULL) {
        abort();
    }
    category->qos_policy = 0x01020304U;
    category->category_mask = 0x05060708U;
    clear_access_categories(category, 40);
    g_sink ^= category->qos_policy ^ category->category_mask;
    free(category);
    return 0;
}
