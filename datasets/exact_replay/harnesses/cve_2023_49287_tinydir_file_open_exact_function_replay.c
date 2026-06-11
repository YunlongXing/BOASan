#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TINYDIR_PATH_MAX_REPLAY 64
#define TINYDIR_FILENAME_MAX_REPLAY 32

struct tinydir_file_replay {
    char path[TINYDIR_PATH_MAX_REPLAY];
    char name[TINYDIR_FILENAME_MAX_REPLAY];
    uint32_t is_dir;
    uintptr_t adjacent_state;
};

static volatile uintptr_t g_sink;

__attribute__((noinline))
static int tinydir_file_open_replay(struct tinydir_file_replay *file, const char *path) {
    memset(file->name, 0, sizeof(file->name));
    file->is_dir = 0;
    strcpy(file->path, path);
    g_sink ^= (uintptr_t)file->name[0];
    g_sink ^= (uintptr_t)file->is_dir;
    return 0;
}

static void print_layout(void) {
    printf("%zu %zu %zu\n",
           sizeof(struct tinydir_file_replay),
           (size_t)0,
           sizeof(((struct tinydir_file_replay *)0)->path));
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--layout") == 0) {
        print_layout();
        return 0;
    }

    size_t length = argc > 1 ? strtoull(argv[1], NULL, 0) : (size_t)80;
    char *input = (char *)malloc(length + 1u);
    struct tinydir_file_replay *file =
        (struct tinydir_file_replay *)malloc(sizeof(*file));
    if (input == NULL || file == NULL) {
        abort();
    }

    memset(input, 'A', length);
    input[length] = '\0';
    file->adjacent_state = 0x5151515152525252ULL;

    int result = tinydir_file_open_replay(file, input);
    g_sink ^= (uintptr_t)result;
    g_sink ^= file->adjacent_state;

    free(input);
    free(file);
    return 0;
}
