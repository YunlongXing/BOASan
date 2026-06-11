#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Upstream-source-adapted replay for CVE-2024-26889.
 *
 * The vulnerable upstream statement is:
 *   strcpy(di.name, hdev->name);
 * in Linux net/bluetooth/hci_core.c:hci_get_dev_info before commit
 * 81137162bfaa7278785b24c1fd2e9e74f082e8e4.  Kernel device lookup and
 * copy_{from,to}_user are replaced by user-mode stubs, and the destination
 * hci_dev_info object is heap allocated so the BOASan preload runtime can
 * associate recovered field metadata with an allocation.
 */

typedef struct {
    uint8_t b[6];
} bdaddr_t;

struct hci_dev_stats_replay {
    uint32_t err_rx;
    uint32_t err_tx;
    uint32_t cmd_tx;
    uint32_t evt_rx;
    uint32_t acl_tx;
    uint32_t acl_rx;
    uint32_t sco_tx;
    uint32_t sco_rx;
    uint32_t byte_rx;
    uint32_t byte_tx;
};

struct hci_dev_info_replay {
    uint16_t dev_id;
    char name[8];
    bdaddr_t bdaddr;
    uint32_t flags;
    uint8_t type;
    uint8_t features[8];
    uint32_t pkt_type;
    uint32_t link_policy;
    uint32_t link_mode;
    uint16_t acl_mtu;
    uint16_t acl_pkts;
    uint16_t sco_mtu;
    uint16_t sco_pkts;
    struct hci_dev_stats_replay stat;
    uintptr_t adjacent_state;
};

struct hci_dev_replay {
    char name[32];
    bdaddr_t bdaddr;
    unsigned long flags;
    uint8_t bus;
    uint8_t dev_type;
    uint8_t features[8];
    uint32_t pkt_type;
    uint32_t link_policy;
    uint32_t link_mode;
    uint16_t acl_mtu;
    uint16_t acl_pkts;
    uint16_t sco_mtu;
    uint16_t sco_pkts;
    struct hci_dev_stats_replay stat;
};

static volatile uintptr_t g_sink;

__attribute__((noinline))
static int hci_get_dev_info_upstream_adapted(struct hci_dev_info_replay *di,
                                             const struct hci_dev_replay *hdev) {
    unsigned long flags = hdev->flags;

    strcpy(di->name, hdev->name);
    di->bdaddr = hdev->bdaddr;
    di->type = (uint8_t)((hdev->bus & 0x0fu) | ((hdev->dev_type & 0x03u) << 4));
    di->flags = (uint32_t)flags;
    di->pkt_type = hdev->pkt_type;
    di->link_policy = hdev->link_policy;
    di->link_mode = hdev->link_mode;
    di->acl_mtu = hdev->acl_mtu;
    di->acl_pkts = hdev->acl_pkts;
    di->sco_mtu = hdev->sco_mtu;
    di->sco_pkts = hdev->sco_pkts;
    di->stat = hdev->stat;

    g_sink ^= di->flags;
    g_sink ^= di->bdaddr.b[0];
    g_sink ^= di->features[0];
    return 0;
}

static void print_layout(void) {
    printf("%zu %zu %zu\n",
           sizeof(struct hci_dev_info_replay),
           offsetof(struct hci_dev_info_replay, name),
           sizeof(((struct hci_dev_info_replay *)0)->name));
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--layout") == 0) {
        print_layout();
        return 0;
    }

    size_t length = argc > 1 ? strtoull(argv[1], NULL, 0) : (size_t)16;
    if (length >= sizeof(((struct hci_dev_replay *)0)->name)) {
        length = sizeof(((struct hci_dev_replay *)0)->name) - 1u;
    }

    struct hci_dev_replay hdev;
    memset(&hdev, 0, sizeof(hdev));
    memset(hdev.name, 'H', length);
    hdev.name[length] = '\0';
    hdev.flags = 0x12345678u;
    hdev.bus = 1;
    hdev.dev_type = 2;
    hdev.pkt_type = 0x11111111u;

    struct hci_dev_info_replay *di =
        (struct hci_dev_info_replay *)malloc(sizeof(*di));
    if (di == NULL) {
        abort();
    }
    di->dev_id = 0;
    di->name[0] = '\0';
    memset(di->bdaddr.b, 0, sizeof(di->bdaddr.b));
    di->flags = 0;
    di->type = 0;
    memset(di->features, 0, sizeof(di->features));
    di->pkt_type = 0;
    di->link_policy = 0;
    di->link_mode = 0;
    di->acl_mtu = 0;
    di->acl_pkts = 0;
    di->sco_mtu = 0;
    di->sco_pkts = 0;
    di->stat.err_rx = 0;
    di->stat.err_tx = 0;
    di->stat.cmd_tx = 0;
    di->stat.evt_rx = 0;
    di->stat.acl_tx = 0;
    di->stat.acl_rx = 0;
    di->stat.sco_tx = 0;
    di->stat.sco_rx = 0;
    di->stat.byte_rx = 0;
    di->stat.byte_tx = 0;
    di->adjacent_state = 0x5151515152525252ULL;

    int result = hci_get_dev_info_upstream_adapted(di, &hdev);
    g_sink ^= (uintptr_t)result;
    g_sink ^= di->adjacent_state;

    free(di);
    return 0;
}
