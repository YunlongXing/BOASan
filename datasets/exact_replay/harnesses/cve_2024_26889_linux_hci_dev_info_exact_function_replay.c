#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HCI_DEV_INFO_NAME_SIZE_REPLAY 8
#define HCI_DEV_NAME_SIZE_REPLAY 32

struct hci_dev_replay {
    char name[HCI_DEV_NAME_SIZE_REPLAY];
    uint32_t flags;
};

struct hci_dev_info_replay {
    char name[HCI_DEV_INFO_NAME_SIZE_REPLAY];
    uint32_t flags;
    uint8_t bdaddr[6];
    uint16_t dev_id;
    uintptr_t adjacent_state;
};

static volatile uintptr_t g_sink;

__attribute__((noinline))
static void hci_sock_dev_info_replay(struct hci_dev_info_replay *di,
                                     const struct hci_dev_replay *hdev) {
    di->flags = hdev->flags;
    memset(di->bdaddr, 0, sizeof(di->bdaddr));
    strcpy(di->name, hdev->name);
    g_sink ^= di->flags;
    g_sink ^= di->bdaddr[0];
}

static void print_layout(void) {
    printf("%zu %zu %zu\n",
           sizeof(struct hci_dev_info_replay),
           (size_t)0,
           sizeof(((struct hci_dev_info_replay *)0)->name));
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--layout") == 0) {
        print_layout();
        return 0;
    }

    size_t length = argc > 1 ? strtoull(argv[1], NULL, 0) : (size_t)16;
    if (length >= HCI_DEV_NAME_SIZE_REPLAY) {
        length = HCI_DEV_NAME_SIZE_REPLAY - 1u;
    }

    struct hci_dev_replay hdev;
    memset(&hdev, 0, sizeof(hdev));
    memset(hdev.name, 'B', length);
    hdev.name[length] = '\0';
    hdev.flags = 0x12345678u;

    struct hci_dev_info_replay *di =
        (struct hci_dev_info_replay *)malloc(sizeof(*di));
    if (di == NULL) {
        abort();
    }
    di->flags = 0;
    memset(di->bdaddr, 0, sizeof(di->bdaddr));
    di->dev_id = 0;
    di->adjacent_state = 0x5151515152525252ULL;

    hci_sock_dev_info_replay(di, &hdev);
    g_sink ^= di->adjacent_state;

    free(di);
    return 0;
}
