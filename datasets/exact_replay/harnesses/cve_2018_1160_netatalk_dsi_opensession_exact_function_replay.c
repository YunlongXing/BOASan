#include <arpa/inet.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DSI_DATASIZ_REPLAY 256
#define DSIOPT_ATTNQUANT 0x01

struct dsi_block_replay {
    uint8_t dsi_flags;
    uint8_t dsi_command;
    uint16_t dsi_requestID;
    uint32_t dsi_code;
    uint32_t dsi_len;
    uint32_t dsi_reserved;
};

typedef struct DSI_replay {
    struct DSI_replay *next;
    void *AFPobj;
    int statuslen;
    char status[1400];
    char *signature;
    struct dsi_block_replay header;
    uint8_t protocol_state[160];
    int tickle;
    int in_write;
    int msg_request;
    int down_request;
    uint32_t attn_quantum;
    uint32_t datasize;
    uint32_t server_quantum;
    uint16_t serverID;
    uint16_t clientID;
    uint8_t *commands;
    uint8_t data[DSI_DATASIZ_REPLAY];
    size_t datalen;
    size_t cmdlen;
    uintptr_t adjacent_state;
} DSI_replay;

static volatile uintptr_t g_sink;

__attribute__((noinline))
static void dsi_opensession_replay(DSI_replay *dsi) {
    size_t i = 0;
    while (i < dsi->cmdlen) {
        switch (dsi->commands[i++]) {
            case DSIOPT_ATTNQUANT: {
                uint8_t option_length = dsi->commands[i];
                memcpy(&dsi->attn_quantum, dsi->commands + i + 1, option_length);
                dsi->attn_quantum = ntohl(dsi->attn_quantum);
                i += (size_t)option_length + 1u;
                break;
            }
            default:
                i += (size_t)dsi->commands[i] + 1u;
                break;
        }
    }
    g_sink ^= dsi->attn_quantum;
    g_sink ^= dsi->datasize;
    g_sink ^= dsi->server_quantum;
}

static void print_layout(void) {
    printf("%zu %zu %zu\n",
           sizeof(DSI_replay),
           offsetof(DSI_replay, attn_quantum),
           sizeof(((DSI_replay *)0)->attn_quantum));
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--layout") == 0) {
        print_layout();
        return 0;
    }

    uint8_t option_length = argc > 1 ? (uint8_t)strtoul(argv[1], NULL, 0) : 12u;
    DSI_replay *dsi = (DSI_replay *)calloc(1u, sizeof(*dsi));
    uint8_t *commands = (uint8_t *)malloc((size_t)option_length + 2u);
    if (dsi == NULL || commands == NULL) {
        abort();
    }

    memset(commands, 0x41, (size_t)option_length + 2u);
    commands[0] = DSIOPT_ATTNQUANT;
    commands[1] = option_length;

    dsi->attn_quantum = 2;
    dsi->datasize = 0x11111111u;
    dsi->server_quantum = 0x22222222u;
    dsi->serverID = 0x3333u;
    dsi->clientID = 0x4444u;
    dsi->commands = commands;
    dsi->cmdlen = (size_t)option_length + 2u;
    dsi->adjacent_state = 0x5151515152525252ULL;

    dsi_opensession_replay(dsi);
    g_sink ^= dsi->serverID;
    g_sink ^= dsi->clientID;
    g_sink ^= dsi->adjacent_state;

    free(commands);
    free(dsi);
    return 0;
}
