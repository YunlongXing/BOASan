#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef void (*reset_fn_t)(void *);

struct brcmf_usb_devinfo {
    char eventbuf[64];
    reset_fn_t bus_reset_func;
    void *bus_reset_ctx;
};

static volatile uintptr_t g_sink;

__attribute__((noinline))
static void parse_usb_event(struct brcmf_usb_devinfo *dev, const char *msg, size_t len) {
    memcpy(dev->eventbuf, msg, len);
}

int main(void) {
    struct brcmf_usb_devinfo *dev = malloc(sizeof(*dev));
    if (dev == NULL) {
        abort();
    }
    char packet[72];
    memset(packet, 'A', sizeof(packet));
    dev->bus_reset_func = (reset_fn_t)0x4141414142424242ULL;
    dev->bus_reset_ctx = dev;
    parse_usb_event(dev, packet, sizeof(packet));
    g_sink ^= (uintptr_t)dev->bus_reset_func;
    free(dev);
    return 0;
}
