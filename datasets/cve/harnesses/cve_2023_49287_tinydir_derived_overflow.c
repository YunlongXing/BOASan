#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct tinydir_file {
    char path[64];
    char name[32];
    uint32_t is_dir;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void tinydir_file_open_derived(struct tinydir_file *file, const char *path) {
    strcpy(file->path, path);
}

int main(void) {
    struct tinydir_file *file = malloc(sizeof(*file));
    if (file == NULL) {
        abort();
    }
    file->is_dir = 0;
    tinydir_file_open_derived(file, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    g_sink ^= file->is_dir;
    free(file);
    return 0;
}
