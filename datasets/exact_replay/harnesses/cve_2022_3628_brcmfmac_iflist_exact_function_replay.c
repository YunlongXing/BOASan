#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define BRCMF_MAX_IFS 16

struct brcmf_if {
    uint32_t ifidx;
    uint32_t bsscfgidx;
};

struct brcmf_pub {
    struct brcmf_if *iflist[BRCMF_MAX_IFS];
    uintptr_t adjacent_handler_state;
    void *adjacent_handler_ctx;
};

struct brcmf_event_msg {
    uint32_t bsscfgidx;
    uint32_t code;
};

struct brcmf_event {
    struct brcmf_event_msg emsg;
    void *data;
};

static volatile uintptr_t g_sink;

__attribute__((noinline))
static int brcmf_fweh_call_event_handler_replay(struct brcmf_pub *drvr,
                                                struct brcmf_if *ifp,
                                                uint32_t code,
                                                void *data) {
    g_sink ^= (uintptr_t)drvr;
    g_sink ^= (uintptr_t)ifp;
    g_sink ^= (uintptr_t)data;
    return (int)code;
}

__attribute__((noinline))
static int brcmf_fweh_event_worker_replay(struct brcmf_pub *drvr,
                                          const struct brcmf_event *event) {
    struct brcmf_event_msg emsg = event->emsg;
    struct brcmf_if *ifp;

    ifp = drvr->iflist[emsg.bsscfgidx];
    return brcmf_fweh_call_event_handler_replay(drvr, ifp, emsg.code, event->data);
}

int main(int argc, char **argv) {
    uint32_t index = argc > 1 ? (uint32_t)strtoul(argv[1], NULL, 0) : BRCMF_MAX_IFS;
    struct brcmf_pub *drvr = (struct brcmf_pub *)malloc(sizeof(*drvr));
    if (drvr == NULL) {
        abort();
    }

    for (uint32_t i = 0; i < BRCMF_MAX_IFS; ++i) {
        drvr->iflist[i] = (struct brcmf_if *)(uintptr_t)(0x1000u + i);
    }
    drvr->adjacent_handler_state = 0x4141414142424242ULL;
    drvr->adjacent_handler_ctx = drvr;

    struct brcmf_event event = {
        .emsg = {
            .bsscfgidx = index,
            .code = 0x1234,
        },
        .data = drvr,
    };

    int result = brcmf_fweh_event_worker_replay(drvr, &event);
    g_sink ^= (uintptr_t)result;
    free(drvr);
    return 0;
}
