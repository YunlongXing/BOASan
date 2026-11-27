#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "boasan_rt.h"

#include <dlfcn.h>
#include <link.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ucontext.h>
#include <ucontext.h>

static boasan_object_t *g_objects;
static uint32_t g_object_count;
static uint32_t g_object_capacity;
static pthread_mutex_t g_objects_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int g_runtime_depth;
static uint64_t g_field_check_count;
static uint64_t g_field_report_count;
static int g_collect_stats;
static uint64_t g_lookup_misses;
static uint64_t g_whole_object_fills;
static __thread void *g_check_caller;

typedef struct {
    uint64_t object_size;
    uint64_t allocation_site;
    uint8_t has_allocation_site;
    boasan_field_t field;
} boasan_preload_layout_t;

static boasan_preload_layout_t g_preload_layouts[256];
static uint32_t g_preload_layout_count;
static int g_preload_metadata_loaded;

static void *(*g_real_malloc)(size_t);
static void *(*g_real_calloc)(size_t, size_t);
static void *(*g_real_realloc)(void *, size_t);
static void (*g_real_free)(void *);
static void *(*g_real_memcpy)(void *, const void *, size_t);
static void *(*g_real_memmove)(void *, const void *, size_t);
static void *(*g_real_memset)(void *, int, size_t);
static char *(*g_real_strcpy)(char *, const char *);
static char *(*g_real_strncpy)(char *, const char *, size_t);

enum {
    BOASAN_REG_NONE = 0,
    BOASAN_REG_RAX,
    BOASAN_REG_RBX,
    BOASAN_REG_RCX,
    BOASAN_REG_RDX,
    BOASAN_REG_RSI,
    BOASAN_REG_RDI,
    BOASAN_REG_RBP,
    BOASAN_REG_RSP,
    BOASAN_REG_R8,
    BOASAN_REG_R9,
    BOASAN_REG_R10,
    BOASAN_REG_R11,
    BOASAN_REG_R12,
    BOASAN_REG_R13,
    BOASAN_REG_R14,
    BOASAN_REG_R15,
};

enum {
    BOASAN_TRAP_STORE = 0,
    BOASAN_TRAP_LOAD = 1,
};

typedef struct {
    uintptr_t address;
    uintptr_t runtime_address;
    uint8_t instruction_size;
    uint8_t access_size;
    uint8_t operation;
    uint8_t base_reg;
    uint8_t index_reg;
    uint8_t scale;
    int64_t disp;
    uint64_t imm;
    uint8_t value_reg;
    uint8_t target_reg;
    char site[96];
    uint32_t field_offset;
    uint32_t field_size;
} boasan_trap_patch_t;

static boasan_trap_patch_t g_trap_patches[256];
static uint32_t g_trap_patch_count;

static void boasan_check_registered_field_address(void *addr,
                                                  uint64_t access_size,
                                                  int is_write,
                                                  const char *site);
static int boasan_find_mapping_offset(void *addr,
                                      uintptr_t *offset_out,
                                      char *path_out,
                                      size_t path_size);

static void boasan_resolve_allocators(void) {
    if (g_real_malloc != NULL) {
        return;
    }
    g_real_malloc = (void *(*)(size_t))dlsym(RTLD_NEXT, "malloc");
    g_real_calloc = (void *(*)(size_t, size_t))dlsym(RTLD_NEXT, "calloc");
    g_real_realloc = (void *(*)(void *, size_t))dlsym(RTLD_NEXT, "realloc");
    g_real_free = (void (*)(void *))dlsym(RTLD_NEXT, "free");
}

static void boasan_resolve_memory(void) {
    if (g_real_memcpy != NULL) {
        return;
    }
    g_real_memcpy = (void *(*)(void *, const void *, size_t))dlsym(RTLD_NEXT, "memcpy");
    g_real_memmove = (void *(*)(void *, const void *, size_t))dlsym(RTLD_NEXT, "memmove");
    g_real_memset = (void *(*)(void *, int, size_t))dlsym(RTLD_NEXT, "memset");
    g_real_strcpy = (char *(*)(char *, const char *))dlsym(RTLD_NEXT, "strcpy");
    g_real_strncpy = (char *(*)(char *, const char *, size_t))dlsym(RTLD_NEXT, "strncpy");
}

static int boasan_reg_id(const char *name) {
    if (name == NULL || name[0] == '\0' || strcmp(name, "none") == 0) {
        return BOASAN_REG_NONE;
    }
    if (strcmp(name, "rax") == 0 || strcmp(name, "eax") == 0 || strcmp(name, "al") == 0) return BOASAN_REG_RAX;
    if (strcmp(name, "rbx") == 0 || strcmp(name, "ebx") == 0 || strcmp(name, "bl") == 0) return BOASAN_REG_RBX;
    if (strcmp(name, "rcx") == 0 || strcmp(name, "ecx") == 0 || strcmp(name, "cl") == 0) return BOASAN_REG_RCX;
    if (strcmp(name, "rdx") == 0 || strcmp(name, "edx") == 0 || strcmp(name, "dl") == 0) return BOASAN_REG_RDX;
    if (strcmp(name, "rsi") == 0 || strcmp(name, "esi") == 0 || strcmp(name, "sil") == 0) return BOASAN_REG_RSI;
    if (strcmp(name, "rdi") == 0 || strcmp(name, "edi") == 0 || strcmp(name, "dil") == 0) return BOASAN_REG_RDI;
    if (strcmp(name, "rbp") == 0 || strcmp(name, "ebp") == 0 || strcmp(name, "bpl") == 0) return BOASAN_REG_RBP;
    if (strcmp(name, "rsp") == 0 || strcmp(name, "esp") == 0 || strcmp(name, "spl") == 0) return BOASAN_REG_RSP;
    if (strcmp(name, "r8") == 0 || strcmp(name, "r8d") == 0 || strcmp(name, "r8w") == 0 || strcmp(name, "r8b") == 0) return BOASAN_REG_R8;
    if (strcmp(name, "r9") == 0 || strcmp(name, "r9d") == 0 || strcmp(name, "r9w") == 0 || strcmp(name, "r9b") == 0) return BOASAN_REG_R9;
    if (strcmp(name, "r10") == 0 || strcmp(name, "r10d") == 0 || strcmp(name, "r10w") == 0 || strcmp(name, "r10b") == 0) return BOASAN_REG_R10;
    if (strcmp(name, "r11") == 0 || strcmp(name, "r11d") == 0 || strcmp(name, "r11w") == 0 || strcmp(name, "r11b") == 0) return BOASAN_REG_R11;
    if (strcmp(name, "r12") == 0 || strcmp(name, "r12d") == 0 || strcmp(name, "r12w") == 0 || strcmp(name, "r12b") == 0) return BOASAN_REG_R12;
    if (strcmp(name, "r13") == 0 || strcmp(name, "r13d") == 0 || strcmp(name, "r13w") == 0 || strcmp(name, "r13b") == 0) return BOASAN_REG_R13;
    if (strcmp(name, "r14") == 0 || strcmp(name, "r14d") == 0 || strcmp(name, "r14w") == 0 || strcmp(name, "r14b") == 0) return BOASAN_REG_R14;
    if (strcmp(name, "r15") == 0 || strcmp(name, "r15d") == 0 || strcmp(name, "r15w") == 0 || strcmp(name, "r15b") == 0) return BOASAN_REG_R15;
    return BOASAN_REG_NONE;
}

static uint64_t boasan_context_reg(const ucontext_t *context, uint8_t reg) {
#if defined(__x86_64__)
    const greg_t *regs = context->uc_mcontext.gregs;
    switch (reg) {
        case BOASAN_REG_RAX: return (uint64_t)regs[REG_RAX];
        case BOASAN_REG_RBX: return (uint64_t)regs[REG_RBX];
        case BOASAN_REG_RCX: return (uint64_t)regs[REG_RCX];
        case BOASAN_REG_RDX: return (uint64_t)regs[REG_RDX];
        case BOASAN_REG_RSI: return (uint64_t)regs[REG_RSI];
        case BOASAN_REG_RDI: return (uint64_t)regs[REG_RDI];
        case BOASAN_REG_RBP: return (uint64_t)regs[REG_RBP];
        case BOASAN_REG_RSP: return (uint64_t)regs[REG_RSP];
        case BOASAN_REG_R8: return (uint64_t)regs[REG_R8];
        case BOASAN_REG_R9: return (uint64_t)regs[REG_R9];
        case BOASAN_REG_R10: return (uint64_t)regs[REG_R10];
        case BOASAN_REG_R11: return (uint64_t)regs[REG_R11];
        case BOASAN_REG_R12: return (uint64_t)regs[REG_R12];
        case BOASAN_REG_R13: return (uint64_t)regs[REG_R13];
        case BOASAN_REG_R14: return (uint64_t)regs[REG_R14];
        case BOASAN_REG_R15: return (uint64_t)regs[REG_R15];
        default: return 0;
    }
#else
    (void)context;
    (void)reg;
    return 0;
#endif
}

static greg_t *boasan_context_reg_slot(ucontext_t *context, uint8_t reg) {
#if defined(__x86_64__)
    greg_t *regs = context->uc_mcontext.gregs;
    switch (reg) {
        case BOASAN_REG_RAX: return &regs[REG_RAX];
        case BOASAN_REG_RBX: return &regs[REG_RBX];
        case BOASAN_REG_RCX: return &regs[REG_RCX];
        case BOASAN_REG_RDX: return &regs[REG_RDX];
        case BOASAN_REG_RSI: return &regs[REG_RSI];
        case BOASAN_REG_RDI: return &regs[REG_RDI];
        case BOASAN_REG_RBP: return &regs[REG_RBP];
        case BOASAN_REG_RSP: return &regs[REG_RSP];
        case BOASAN_REG_R8: return &regs[REG_R8];
        case BOASAN_REG_R9: return &regs[REG_R9];
        case BOASAN_REG_R10: return &regs[REG_R10];
        case BOASAN_REG_R11: return &regs[REG_R11];
        case BOASAN_REG_R12: return &regs[REG_R12];
        case BOASAN_REG_R13: return &regs[REG_R13];
        case BOASAN_REG_R14: return &regs[REG_R14];
        case BOASAN_REG_R15: return &regs[REG_R15];
        default: return NULL;
    }
#else
    (void)context;
    (void)reg;
    return NULL;
#endif
}

static void boasan_set_context_reg(ucontext_t *context, uint8_t reg, uint64_t value, uint8_t access_size) {
    greg_t *slot = boasan_context_reg_slot(context, reg);
    if (slot == NULL) {
        return;
    }
    uint64_t current = (uint64_t)*slot;
    if (access_size == 1) {
        value = (current & ~0xffULL) | (value & 0xffULL);
    } else if (access_size == 2) {
        value = (current & ~0xffffULL) | (value & 0xffffULL);
    } else if (access_size == 4) {
        value &= 0xffffffffULL;
    }
    *slot = (greg_t)value;
}

static int boasan_halt_on_error(void) {
    const char *options = getenv("BOASAN_OPTIONS");
    if (options == NULL) {
        return 1;
    }
    if (strstr(options, "halt_on_error=0") != NULL) {
        return 0;
    }
    if (strstr(options, "abort_on_error=0") != NULL) {
        return 0;
    }
    return 1;
}

static void boasan_abort_if_configured(void) {
    if (boasan_halt_on_error()) {
        abort();
    }
}

static int boasan_grow_objects_locked(void) {
    uint32_t new_capacity = g_object_capacity == 0 ? 64u : g_object_capacity * 2u;
    boasan_object_t *new_objects = (boasan_object_t *)realloc(
        g_objects,
        (size_t)new_capacity * sizeof(*new_objects));
    if (new_objects == NULL) {
        return 0;
    }
    g_objects = new_objects;
    g_object_capacity = new_capacity;
    return 1;
}

static boasan_field_t *boasan_copy_fields(boasan_field_t *fields, uint32_t field_count) {
    if (fields == NULL || field_count == 0) {
        return NULL;
    }
    boasan_field_t *copy = (boasan_field_t *)malloc((size_t)field_count * sizeof(*copy));
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, fields, (size_t)field_count * sizeof(*copy));
    return copy;
}

static int boasan_find_object_index_locked(void *base) {
    for (uint32_t i = 0; i < g_object_count; ++i) {
        if (g_objects[i].base == base) {
            return (int)i;
        }
    }
    return -1;
}

static int boasan_find_containing_object_index_locked(void *addr) {
    uintptr_t target = (uintptr_t)addr;
    for (uint32_t i = 0; i < g_object_count; ++i) {
        uintptr_t base = (uintptr_t)g_objects[i].base;
        uint64_t size = g_objects[i].size;
        if (size > (uint64_t)(UINTPTR_MAX - base)) {
            continue;
        }
        if (target >= base && target - base < size) {
            return (int)i;
        }
    }
    return -1;
}

static void boasan_load_preload_metadata(void) {
    if (g_preload_metadata_loaded) {
        return;
    }
    g_preload_metadata_loaded = 1;

    const char *path = getenv("BOASAN_PRELOAD_METADATA");
    if (path == NULL || path[0] == '\0') {
        return;
    }

    FILE *file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "BOASan: failed to open preload metadata %s\n", path);
        return;
    }

    char line[256];
    while (fgets(line, sizeof(line), file) != NULL) {
        if (line[0] == '#' || line[0] == '\n') {
            continue;
        }
        unsigned long long allocation_site = 0;
        unsigned long long object_size = 0;
        unsigned int offset = 0;
        unsigned int size = 0;
        unsigned int kind = BOASAN_FIELD_ARRAY;
        unsigned int confidence = 100;
        int parsed = sscanf(
            line,
            "%llx %llu %u %u %u %u",
            &allocation_site,
            &object_size,
            &offset,
            &size,
            &kind,
            &confidence);
        int has_allocation_site = parsed == 6;
        if (!has_allocation_site) {
            allocation_site = 0;
            object_size = 0;
            offset = 0;
            size = 0;
            kind = BOASAN_FIELD_ARRAY;
            confidence = 100;
            parsed = sscanf(
                line,
            "%llu %u %u %u %u",
            &object_size,
            &offset,
            &size,
            &kind,
            &confidence);
        }
        if (parsed < 3 || object_size == 0 || size == 0) {
            continue;
        }
        if (g_preload_layout_count >= sizeof(g_preload_layouts) / sizeof(g_preload_layouts[0])) {
            break;
        }
        g_preload_layouts[g_preload_layout_count].object_size = (uint64_t)object_size;
        g_preload_layouts[g_preload_layout_count].allocation_site = (uint64_t)allocation_site;
        g_preload_layouts[g_preload_layout_count].has_allocation_site = (uint8_t)has_allocation_site;
        g_preload_layouts[g_preload_layout_count].field.offset = (uint32_t)offset;
        g_preload_layouts[g_preload_layout_count].field.size = (uint32_t)size;
        g_preload_layouts[g_preload_layout_count].field.kind = (uint8_t)kind;
        g_preload_layouts[g_preload_layout_count].field.confidence = (uint8_t)confidence;
        ++g_preload_layout_count;
    }

    fclose(file);
}

typedef struct {
    uintptr_t address;
    uintptr_t elf_address;
    int found;
} boasan_address_query_t;

static int boasan_find_elf_address(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    boasan_address_query_t *query = data;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *segment = &info->dlpi_phdr[i];
        if (segment->p_type != PT_LOAD) {
            continue;
        }
        uintptr_t start = (uintptr_t)info->dlpi_addr + segment->p_vaddr;
        if (query->address >= start && query->address - start < segment->p_memsz) {
            query->elf_address = query->address - (uintptr_t)info->dlpi_addr;
            query->found = 1;
            return 1;
        }
    }
    return 0;
}

static void boasan_register_preload_object(void *ptr, uint64_t size, void *caller) {
    if (ptr == NULL || size == 0) {
        return;
    }
    boasan_load_preload_metadata();
    boasan_field_t fields[sizeof(g_preload_layouts) / sizeof(g_preload_layouts[0])];
    uint32_t field_count = 0;
    /* Metadata uses ELF virtual addresses, rather than offsets in the file. */
    boasan_address_query_t query = {.address = (uintptr_t)caller};
    dl_iterate_phdr(boasan_find_elf_address, &query);
    for (uint32_t i = 0; i < g_preload_layout_count; ++i) {
        if (g_preload_layouts[i].object_size != size) {
            continue;
        }
        if (g_preload_layouts[i].has_allocation_site) {
            uint64_t site = g_preload_layouts[i].allocation_site;
            if (!query.found || query.elf_address < site || query.elf_address - site > 8u) {
                continue;
            }
        }
        if (field_count < sizeof(fields) / sizeof(fields[0])) {
            fields[field_count++] = g_preload_layouts[i].field;
        }
    }
    if (field_count != 0) {
        boasan_register_object(ptr, size, fields, field_count);
    }
}

static uint8_t boasan_trap_operation_id(const char *operation) {
    if (operation != NULL && strcmp(operation, "load") == 0) {
        return BOASAN_TRAP_LOAD;
    }
    return BOASAN_TRAP_STORE;
}

typedef struct {
    uintptr_t load_bias;
    int found;
} boasan_load_bias_t;

static int boasan_main_load_bias_callback(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    boasan_load_bias_t *result = (boasan_load_bias_t *)data;
    if (info == NULL || result == NULL) {
        return 0;
    }
    if (info->dlpi_name == NULL || info->dlpi_name[0] == '\0') {
        result->load_bias = (uintptr_t)info->dlpi_addr;
        result->found = 1;
        return 1;
    }
    return 0;
}

static uintptr_t boasan_main_load_bias(void) {
    boasan_load_bias_t result;
    result.load_bias = 0;
    result.found = 0;
    dl_iterate_phdr(boasan_main_load_bias_callback, &result);
    return result.found ? result.load_bias : 0;
}

static int boasan_split_tokens(char *line, char **tokens, int max_tokens) {
    int count = 0;
    char *cursor = line;
    while (count < max_tokens) {
        while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r' || *cursor == '\n') {
            ++cursor;
        }
        if (*cursor == '\0' || *cursor == '#') {
            break;
        }
        tokens[count++] = cursor;
        while (*cursor != '\0' && *cursor != ' ' && *cursor != '\t' && *cursor != '\r' && *cursor != '\n') {
            ++cursor;
        }
        if (*cursor == '\0') {
            break;
        }
        *cursor++ = '\0';
    }
    return count;
}

static void boasan_load_trap_metadata(void) {
    const char *path = getenv("BOASAN_TRAP_METADATA");
    if (path == NULL || path[0] == '\0') {
        return;
    }

    FILE *file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "BOASan: failed to open trap metadata %s\n", path);
        return;
    }

    char line[384];
    uintptr_t load_bias = boasan_main_load_bias();
    while (fgets(line, sizeof(line), file) != NULL) {
        if (line[0] == '#' || line[0] == '\n') {
            continue;
        }
        char *tokens[16] = {0};
        int token_count = boasan_split_tokens(line, tokens, 16);
        if (token_count < 8) {
            continue;
        }
        int has_operation = token_count >= 12
            && (strcmp(tokens[3], "store") == 0 || strcmp(tokens[3], "load") == 0);
        int base_index = has_operation ? 4 : 3;
        unsigned long long address = strtoull(tokens[0], NULL, 16);
        unsigned long instruction_size = strtoul(tokens[1], NULL, 0);
        unsigned long access_size = strtoul(tokens[2], NULL, 0);
        const char *operation = has_operation ? tokens[3] : "store";
        const char *base_reg = tokens[base_index];
        const char *index_reg = tokens[base_index + 1];
        unsigned long scale = strtoul(tokens[base_index + 2], NULL, 0);
        long long disp = strtoll(tokens[base_index + 3], NULL, 0);
        unsigned long long imm = strtoull(tokens[base_index + 4], NULL, 16);
        const char *value_reg = token_count > base_index + 5 ? tokens[base_index + 5] : "none";
        const char *target_reg = has_operation && token_count > base_index + 6 ? tokens[base_index + 6] : "none";
        const char *site = NULL;
        if (has_operation && token_count > base_index + 7) {
            site = tokens[base_index + 7];
        } else if (!has_operation && token_count > base_index + 6) {
            site = tokens[base_index + 6];
        } else if (!has_operation && token_count > base_index + 5) {
            site = tokens[base_index + 5];
            value_reg = "none";
        }
        if (address == 0 || instruction_size == 0 || access_size == 0) {
            continue;
        }
        if (g_trap_patch_count >= sizeof(g_trap_patches) / sizeof(g_trap_patches[0])) {
            break;
        }
        boasan_trap_patch_t *patch = &g_trap_patches[g_trap_patch_count++];
        patch->address = (uintptr_t)address;
        patch->runtime_address = patch->address + load_bias;
        patch->instruction_size = (uint8_t)instruction_size;
        patch->access_size = (uint8_t)access_size;
        patch->operation = boasan_trap_operation_id(operation);
        patch->base_reg = (uint8_t)boasan_reg_id(base_reg);
        patch->index_reg = (uint8_t)boasan_reg_id(index_reg);
        patch->scale = (uint8_t)(scale == 0 ? 1 : scale);
        patch->disp = (int64_t)disp;
        patch->imm = (uint64_t)imm;
        patch->value_reg = (uint8_t)boasan_reg_id(value_reg);
        patch->target_reg = (uint8_t)boasan_reg_id(target_reg);
        if (has_operation && token_count >= 14) {
            patch->field_offset = (uint32_t)strtoul(tokens[12], NULL, 0);
            patch->field_size = (uint32_t)strtoul(tokens[13], NULL, 0);
        }
        if (site != NULL) {
            strncpy(patch->site, site, sizeof(patch->site) - 1u);
        } else {
            snprintf(patch->site, sizeof(patch->site), "trap@0x%llx", address);
        }
    }

    fclose(file);
}

static boasan_trap_patch_t *boasan_find_trap_patch(uintptr_t address) {
    for (uint32_t i = 0; i < g_trap_patch_count; ++i) {
        uintptr_t runtime_address = g_trap_patches[i].runtime_address != 0
            ? g_trap_patches[i].runtime_address
            : g_trap_patches[i].address;
        if (runtime_address == address) {
            return &g_trap_patches[i];
        }
    }
    return NULL;
}

static void boasan_emulate_store(boasan_trap_patch_t *patch, uintptr_t addr, uint64_t value) {
    if (patch->access_size == 1) {
        *(uint8_t *)addr = (uint8_t)value;
    } else if (patch->access_size == 2) {
        *(uint16_t *)addr = (uint16_t)value;
    } else if (patch->access_size == 4) {
        *(uint32_t *)addr = (uint32_t)value;
    } else if (patch->access_size == 8) {
        *(uint64_t *)addr = (uint64_t)value;
    }
}

static uint64_t boasan_emulate_load(boasan_trap_patch_t *patch, uintptr_t addr) {
    if (patch->access_size == 1) {
        return (uint64_t)*(uint8_t *)addr;
    }
    if (patch->access_size == 2) {
        return (uint64_t)*(uint16_t *)addr;
    }
    if (patch->access_size == 4) {
        return (uint64_t)*(uint32_t *)addr;
    }
    if (patch->access_size == 8) {
        return *(uint64_t *)addr;
    }
    return 0;
}

static void boasan_sigtrap_handler(int signal_number, siginfo_t *info, void *ucontext) {
    (void)signal_number;
    (void)info;
#if defined(__x86_64__)
    ucontext_t *context = (ucontext_t *)ucontext;
    uintptr_t trap_addr = (uintptr_t)context->uc_mcontext.gregs[REG_RIP] - 1u;
    boasan_trap_patch_t *patch = boasan_find_trap_patch(trap_addr);
    if (patch == NULL) {
        signal(SIGTRAP, SIG_DFL);
        raise(SIGTRAP);
        return;
    }

    uintptr_t effective = (uintptr_t)boasan_context_reg(context, patch->base_reg);
    effective += (uintptr_t)(boasan_context_reg(context, patch->index_reg) * (uint64_t)patch->scale);
    effective += (uintptr_t)patch->disp;

    if (patch->field_size != 0) {
        boasan_check_field_lookup(
            patch->field_offset, patch->field_size, (void *)effective,
            patch->access_size, patch->operation == BOASAN_TRAP_STORE, patch->site);
    } else {
        boasan_check_registered_field_address(
            (void *)effective, patch->access_size,
            patch->operation == BOASAN_TRAP_STORE, patch->site);
    }
    if (patch->operation == BOASAN_TRAP_LOAD) {
        uint64_t value = boasan_emulate_load(patch, effective);
        boasan_set_context_reg(context, patch->target_reg, value, patch->access_size);
    } else {
        uint64_t value = patch->value_reg == BOASAN_REG_NONE
            ? patch->imm
            : boasan_context_reg(context, patch->value_reg);
        boasan_emulate_store(patch, effective, value);
    }
    uintptr_t next_address = (patch->runtime_address != 0 ? patch->runtime_address : patch->address)
        + patch->instruction_size;
    context->uc_mcontext.gregs[REG_RIP] = (greg_t)next_address;
#else
    signal(SIGTRAP, SIG_DFL);
    raise(SIGTRAP);
#endif
}

__attribute__((constructor))
static void boasan_runtime_init(void) {
    const char *stats_options = getenv("BOASAN_OPTIONS");
    const char *stats_value = getenv("BOASAN_STATS");
    g_collect_stats = (stats_options && strstr(stats_options, "stats=1")) ||
        (stats_value && stats_value[0] && strcmp(stats_value, "0") != 0);
    boasan_load_trap_metadata();
    if (g_trap_patch_count == 0) {
        return;
    }
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = boasan_sigtrap_handler;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    sigaction(SIGTRAP, &action, NULL);
}

void boasan_register_object(void *base,
                            uint64_t size,
                            boasan_field_t *fields,
                            uint32_t field_count) {
    if (base == NULL || size == 0) {
        return;
    }

    ++g_runtime_depth;
    boasan_field_t *field_copy = boasan_copy_fields(fields, field_count);
    if (field_count != 0 && field_copy == NULL) {
        fprintf(stderr, "BOASan: failed to copy field metadata for object %p\n", base);
        boasan_abort_if_configured();
        --g_runtime_depth;
        return;
    }

    pthread_mutex_lock(&g_objects_lock);
    int existing = boasan_find_object_index_locked(base);
    if (existing >= 0) {
        free(g_objects[existing].fields);
        g_objects[existing].size = size;
        g_objects[existing].field_count = field_count;
        g_objects[existing].fields = field_copy;
        pthread_mutex_unlock(&g_objects_lock);
        --g_runtime_depth;
        return;
    }

    if (g_object_count == g_object_capacity && !boasan_grow_objects_locked()) {
        pthread_mutex_unlock(&g_objects_lock);
        free(field_copy);
        fprintf(stderr, "BOASan: failed to grow runtime object table\n");
        boasan_abort_if_configured();
        --g_runtime_depth;
        return;
    }

    g_objects[g_object_count].base = base;
    g_objects[g_object_count].size = size;
    g_objects[g_object_count].field_count = field_count;
    g_objects[g_object_count].fields = field_copy;
    ++g_object_count;
    pthread_mutex_unlock(&g_objects_lock);
    --g_runtime_depth;
}

void boasan_unregister_object(void *base) {
    ++g_runtime_depth;
    pthread_mutex_lock(&g_objects_lock);
    int index = boasan_find_object_index_locked(base);
    if (index < 0) {
        pthread_mutex_unlock(&g_objects_lock);
        --g_runtime_depth;
        return;
    }

    free(g_objects[index].fields);
    uint32_t last = g_object_count - 1u;
    if ((uint32_t)index != last) {
        g_objects[index] = g_objects[last];
    }
    --g_object_count;
    pthread_mutex_unlock(&g_objects_lock);
    --g_runtime_depth;
}

boasan_object_t *boasan_find_object(void *addr) {
    pthread_mutex_lock(&g_objects_lock);
    int index = boasan_find_containing_object_index_locked(addr);
    boasan_object_t *object = index >= 0 ? &g_objects[index] : NULL;
    pthread_mutex_unlock(&g_objects_lock);
    return object;
}

static int boasan_range_inside(uintptr_t start,
                               uint64_t size,
                               uintptr_t bound_start,
                               uint64_t bound_size) {
    if (bound_size > (uint64_t)(UINTPTR_MAX - bound_start)) {
        return 0;
    }
    if (start < bound_start) {
        return 0;
    }
    uintptr_t offset = start - bound_start;
    if (offset > bound_size) {
        return 0;
    }
    return size <= bound_size - offset;
}

static int boasan_add_u32_to_uintptr(uintptr_t base, uint32_t offset, uintptr_t *result) {
    if ((uint64_t)offset > (uint64_t)(UINTPTR_MAX - base)) {
        return 0;
    }
    *result = base + (uintptr_t)offset;
    return 1;
}

static int boasan_stats_enabled(void) {
    const char *options = getenv("BOASAN_OPTIONS");
    if (options != NULL && strstr(options, "stats=1") != NULL) {
        return 1;
    }
    const char *stats = getenv("BOASAN_STATS");
    return stats != NULL && stats[0] != '\0' && strcmp(stats, "0") != 0;
}

__attribute__((destructor))
static void boasan_runtime_fini(void) {
    if (!boasan_stats_enabled()) {
        return;
    }
    pthread_mutex_lock(&g_objects_lock);
    uint32_t live_objects = g_object_count;
    pthread_mutex_unlock(&g_objects_lock);
    fprintf(
        stderr,
        "BOASan: stats field_checks=%llu field_reports=%llu live_objects=%u lookup_misses=%llu whole_object_fills=%llu\n",
        (unsigned long long)g_field_check_count,
        (unsigned long long)g_field_report_count,
        live_objects,
        (unsigned long long)g_lookup_misses,
        (unsigned long long)g_whole_object_fills);
}

static int boasan_find_mapping_offset(void *addr,
                                      uintptr_t *offset_out,
                                      char *path_out,
                                      size_t path_size) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (maps == NULL) {
        return 0;
    }

    uintptr_t target = (uintptr_t)addr;
    char line[512];
    while (fgets(line, sizeof(line), maps) != NULL) {
        unsigned long long start = 0;
        unsigned long long end = 0;
        unsigned long long file_offset = 0;
        char perms[8] = {0};
        char path[256] = {0};
        int parsed = sscanf(
            line,
            "%llx-%llx %7s %llx %*s %*s %255[^\n]",
            &start,
            &end,
            perms,
            &file_offset,
            path);
        if (parsed >= 4 && target >= (uintptr_t)start && target < (uintptr_t)end) {
            fclose(maps);
            if (offset_out != NULL) {
                *offset_out = target - (uintptr_t)start + (uintptr_t)file_offset;
            }
            if (path_out != NULL && path_size != 0) {
                if (parsed >= 5) {
                    snprintf(path_out, path_size, "%s", path);
                } else {
                    snprintf(path_out, path_size, "<anonymous>");
                }
            }
            return 1;
        }
    }

    fclose(maps);
    return 0;
}

static const char *boasan_format_call_site(char *buffer,
                                           size_t buffer_size,
                                           const char *routine,
                                           void *caller) {
    if (buffer == NULL || buffer_size == 0) {
        return routine != NULL ? routine : "<unknown>";
    }

    const char *name = routine != NULL ? routine : "<unknown>";
    if (caller == NULL) {
        snprintf(buffer, buffer_size, "%s", name);
        return buffer;
    }

    Dl_info info;
    if (dladdr(caller, &info) != 0 && info.dli_sname != NULL) {
        uintptr_t offset = (uintptr_t)caller - (uintptr_t)info.dli_saddr;
        snprintf(
            buffer,
            buffer_size,
            "%s caller=%p %s+0x%llx",
            name,
            caller,
            info.dli_sname,
            (unsigned long long)offset);
    } else if (dladdr(caller, &info) != 0 && info.dli_fbase != NULL) {
        uintptr_t offset = (uintptr_t)caller - (uintptr_t)info.dli_fbase;
        snprintf(
            buffer,
            buffer_size,
            "%s caller=%p module_offset=0x%llx",
            name,
            caller,
            (unsigned long long)offset);
    } else {
        uintptr_t map_offset = 0;
        char path[256] = {0};
        if (boasan_find_mapping_offset(caller, &map_offset, path, sizeof(path))) {
            snprintf(
                buffer,
                buffer_size,
                "%s caller=%p map_offset=0x%llx module=%s",
                name,
                caller,
                (unsigned long long)map_offset,
                path);
        } else {
            snprintf(buffer, buffer_size, "%s caller=%p", name, caller);
        }
    }
    return buffer;
}

static void boasan_report_field_oob(void *base,
                                    uint64_t object_size,
                                    uint32_t field_offset,
                                    uint32_t field_size,
                                    void *addr,
                                    uint64_t access_size,
                                    int is_write,
                                    const char *site) {
    fprintf(stderr, "=================================================================\n");
    fprintf(stderr, "BOASan: intra-object overflow\n");
    fprintf(stderr, "  object base:  %p\n", base);
    fprintf(stderr, "  object size:  %llu\n", (unsigned long long)object_size);
    fprintf(stderr, "  field offset: %u\n", field_offset);
    fprintf(stderr, "  field size:   %u\n", field_size);
    fprintf(stderr, "  access addr:  %p\n", addr);
    fprintf(stderr, "  access size:  %llu\n", (unsigned long long)access_size);
    fprintf(stderr, "  access type:  %s\n", is_write ? "write" : "read");
    fprintf(stderr, "  site:         %s\n", site != NULL ? site : "<unknown>");
    fprintf(stderr, "=================================================================\n");
}

void boasan_check_field(void *base,
                        uint64_t object_size,
                        uint32_t field_offset,
                        uint32_t field_size,
                        void *addr,
                        uint64_t access_size,
                        int is_write,
                        const char *site) {
    uintptr_t object_base = (uintptr_t)base;
    uintptr_t access_addr = (uintptr_t)addr;
    uintptr_t field_base = 0;

    if (g_collect_stats) {
        __sync_fetch_and_add(&g_field_check_count, 1u);
    }
    int violation = 0;
    if (base == NULL || addr == NULL) {
        violation = 1;
    } else if (field_offset > object_size || field_size > object_size - field_offset) {
        violation = 1;
    } else if (object_size > (uint64_t)(UINTPTR_MAX - object_base)) {
        violation = 1;
    } else if (!boasan_range_inside(access_addr, access_size, object_base, object_size)) {
        violation = 1;
    } else if (!boasan_add_u32_to_uintptr(object_base, field_offset, &field_base)) {
        violation = 1;
    } else {
        if (!boasan_range_inside(access_addr, access_size, field_base, field_size)) {
            violation = 1;
        }
    }

    if (__builtin_expect(violation, 0)) {
        __sync_fetch_and_add(&g_field_report_count, 1u);
        char formatted_site[192];
        if (g_check_caller != NULL) {
            site = boasan_format_call_site(formatted_site, sizeof(formatted_site), site, g_check_caller);
        }
        boasan_report_field_oob(
            base,
            object_size,
            field_offset,
            field_size,
            addr,
            access_size,
            is_write,
            site);
        boasan_abort_if_configured();
    }
}

static void boasan_check_registered_field_address(void *addr,
                                                  uint64_t access_size,
                                                  int is_write,
                                                  const char *site) {
    void *base = NULL;
    uint64_t object_size = 0;
    uint32_t field_offset = 0;
    uint32_t field_size = 0;
    int found = 0;

    if (addr == NULL || access_size == 0) {
        return;
    }

    pthread_mutex_lock(&g_objects_lock);
    int index = boasan_find_containing_object_index_locked(addr);
    if (index >= 0 && is_write && site &&
        (strcmp(site, "memset") == 0 || strcmp(site, "memcpy") == 0 || strcmp(site, "memmove") == 0) &&
        addr == g_objects[index].base && access_size == g_objects[index].size) {
        pthread_mutex_unlock(&g_objects_lock);
        if (g_collect_stats) {
            __sync_fetch_and_add(&g_whole_object_fills, 1u);
        }
        return;
    }
    if (index >= 0 && g_objects[index].fields != NULL) {
        uintptr_t target = (uintptr_t)addr;
        uintptr_t object_base = (uintptr_t)g_objects[index].base;
        for (uint32_t i = 0; i < g_objects[index].field_count; ++i) {
            uintptr_t field_base = object_base + g_objects[index].fields[i].offset;
            uint32_t candidate_size = g_objects[index].fields[i].size;
            if (target >= field_base && target - field_base < candidate_size) {
                base = g_objects[index].base;
                object_size = g_objects[index].size;
                field_offset = g_objects[index].fields[i].offset;
                field_size = candidate_size;
                found = 1;
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_objects_lock);

    if (!found) {
        return;
    }

    boasan_check_field(
        base,
        object_size,
        field_offset,
        field_size,
        addr,
        access_size,
        is_write,
        site);
}

void boasan_check_field_lookup(uint32_t field_offset,
                               uint32_t field_size,
                               void *addr,
                               uint64_t access_size,
                               int is_write,
                               const char *site) {
    void *base = NULL;
    uint64_t object_size = 0;

    pthread_mutex_lock(&g_objects_lock);
    int index = boasan_find_containing_object_index_locked(addr);
    if (index >= 0) {
        base = g_objects[index].base;
        object_size = g_objects[index].size;
    }
    pthread_mutex_unlock(&g_objects_lock);

    if (base == NULL) {
        /* Missing registration is a coverage gap, not a proven overflow. */
        __sync_fetch_and_add(&g_lookup_misses, 1u);
        return;
    }

    boasan_check_field(
        base,
        object_size,
        field_offset,
        field_size,
        addr,
        access_size,
        is_write,
        site != NULL ? site : "boasan_check_field_lookup");
}

void boasan_check_object(void *base,
                         void *addr,
                         uint64_t access_size,
                         int is_write,
                         const char *site) {
    void *object_base = NULL;
    uint64_t object_size = 0;

    pthread_mutex_lock(&g_objects_lock);
    int index = boasan_find_object_index_locked(base);
    if (index < 0) {
        index = boasan_find_containing_object_index_locked(base);
    }
    if (index >= 0) {
        object_base = g_objects[index].base;
        object_size = g_objects[index].size;
    }
    pthread_mutex_unlock(&g_objects_lock);

    if (object_base == NULL) {
        /*
         * Source-assisted object checks are primarily for heap objects that
         * were registered at allocation sites. Stack/global arrays can also be
         * seen by the source rewriter, but this API does not carry their full
         * object size. Treat missing registration as unknown instead of a
         * violation; field checks still use explicit bounds and remain fatal.
         */
        (void)base;
        (void)addr;
        (void)access_size;
        (void)is_write;
        (void)site;
        return;
    }

    if (object_size > UINT32_MAX) {
        uintptr_t object_addr = (uintptr_t)object_base;
        uintptr_t access_addr = (uintptr_t)addr;
        if (!boasan_range_inside(access_addr, access_size, object_addr, object_size)) {
            boasan_report_field_oob(
                object_base,
                object_size,
                0,
                UINT32_MAX,
                addr,
                access_size,
                is_write,
                site != NULL ? site : "boasan_check_object");
            boasan_abort_if_configured();
        }
        return;
    }

    boasan_check_field(
        object_base,
        object_size,
        0,
        (uint32_t)object_size,
        addr,
        access_size,
        is_write,
        site != NULL ? site : "boasan_check_object");
}

void *boasan_malloc(size_t size) {
    void *ptr = malloc(size);
    if (ptr != NULL) {
        boasan_register_object(ptr, (uint64_t)size, NULL, 0);
    }
    return ptr;
}

void *boasan_calloc(size_t count, size_t size) {
    void *ptr = calloc(count, size);
    if (ptr == NULL) {
        return NULL;
    }
    if (size != 0 && count > UINT64_MAX / size) {
        boasan_register_object(ptr, UINT64_MAX, NULL, 0);
    } else {
        boasan_register_object(ptr, (uint64_t)count * (uint64_t)size, NULL, 0);
    }
    return ptr;
}

void *boasan_realloc(void *ptr, size_t size) {
    void *new_ptr = realloc(ptr, size);
    if (new_ptr == NULL) {
        return NULL;
    }
    if (ptr != NULL) {
        boasan_unregister_object(ptr);
    }
    boasan_register_object(new_ptr, (uint64_t)size, NULL, 0);
    return new_ptr;
}

void boasan_free(void *ptr) {
    if (ptr == NULL) {
        return;
    }
    boasan_unregister_object(ptr);
    free(ptr);
}

void __boasan_check_field(const void *access_addr,
                          size_t access_size,
                          const void *object_base,
                          size_t object_size,
                          size_t field_offset,
                          size_t field_size) {
    boasan_check_field(
        (void *)object_base,
        (uint64_t)object_size,
        (uint32_t)field_offset,
        (uint32_t)field_size,
        (void *)access_addr,
        (uint64_t)access_size,
        0,
        "__boasan_check_field");
}

void *malloc(size_t size) {
    boasan_resolve_allocators();
    if (g_real_malloc == NULL) {
        return NULL;
    }
    void *ptr = g_real_malloc(size);
    if (g_runtime_depth || ptr == NULL) {
        return ptr;
    }
    ++g_runtime_depth;
    boasan_register_preload_object(ptr, (uint64_t)size, __builtin_return_address(0));
    --g_runtime_depth;
    return ptr;
}

void *calloc(size_t count, size_t size) {
    boasan_resolve_allocators();
    if (g_real_calloc == NULL) {
        return NULL;
    }
    void *ptr = g_real_calloc(count, size);
    if (g_runtime_depth || ptr == NULL) {
        return ptr;
    }
    uint64_t object_size = UINT64_MAX;
    if (size == 0 || count <= UINT64_MAX / size) {
        object_size = (uint64_t)count * (uint64_t)size;
    }
    ++g_runtime_depth;
    boasan_register_preload_object(ptr, object_size, __builtin_return_address(0));
    --g_runtime_depth;
    return ptr;
}

void *realloc(void *ptr, size_t size) {
    boasan_resolve_allocators();
    if (g_real_realloc == NULL) {
        return NULL;
    }
    void *new_ptr = g_real_realloc(ptr, size);
    if (g_runtime_depth || new_ptr == NULL) {
        return new_ptr;
    }
    ++g_runtime_depth;
    if (ptr != NULL) {
        boasan_unregister_object(ptr);
    }
    boasan_register_preload_object(new_ptr, (uint64_t)size, __builtin_return_address(0));
    --g_runtime_depth;
    return new_ptr;
}

void free(void *ptr) {
    boasan_resolve_allocators();
    if (g_real_free == NULL) {
        return;
    }
    if (!g_runtime_depth && ptr != NULL) {
        ++g_runtime_depth;
        boasan_unregister_object(ptr);
        --g_runtime_depth;
    }
    g_real_free(ptr);
}

void *memcpy(void *dest, const void *src, size_t n) {
    boasan_resolve_memory();
    if (g_real_memcpy == NULL) {
        return dest;
    }
    if (!g_runtime_depth) {
        ++g_runtime_depth;
        g_check_caller = __builtin_return_address(0);
        boasan_check_registered_field_address(
            dest,
            (uint64_t)n,
            1,
            "memcpy");
        g_check_caller = NULL;
        --g_runtime_depth;
    }
    return g_real_memcpy(dest, src, n);
}

void *memmove(void *dest, const void *src, size_t n) {
    boasan_resolve_memory();
    if (g_real_memmove == NULL) {
        return dest;
    }
    if (!g_runtime_depth) {
        ++g_runtime_depth;
        g_check_caller = __builtin_return_address(0);
        boasan_check_registered_field_address(
            dest,
            (uint64_t)n,
            1,
            "memmove");
        g_check_caller = NULL;
        --g_runtime_depth;
    }
    return g_real_memmove(dest, src, n);
}

void *memset(void *dest, int value, size_t n) {
    boasan_resolve_memory();
    if (g_real_memset == NULL) {
        return dest;
    }
    if (!g_runtime_depth) {
        ++g_runtime_depth;
        g_check_caller = __builtin_return_address(0);
        boasan_check_registered_field_address(
            dest,
            (uint64_t)n,
            1,
            "memset");
        g_check_caller = NULL;
        --g_runtime_depth;
    }
    return g_real_memset(dest, value, n);
}

char *strcpy(char *dest, const char *src) {
    boasan_resolve_memory();
    if (g_real_strcpy == NULL) {
        return dest;
    }
    if (!g_runtime_depth && src != NULL) {
        ++g_runtime_depth;
        g_check_caller = __builtin_return_address(0);
        boasan_check_registered_field_address(
            dest,
            (uint64_t)strlen(src) + 1u,
            1,
            "strcpy");
        g_check_caller = NULL;
        --g_runtime_depth;
    }
    return g_real_strcpy(dest, src);
}

char *strncpy(char *dest, const char *src, size_t n) {
    boasan_resolve_memory();
    if (g_real_strncpy == NULL) {
        return dest;
    }
    if (!g_runtime_depth) {
        ++g_runtime_depth;
        g_check_caller = __builtin_return_address(0);
        boasan_check_registered_field_address(
            dest,
            (uint64_t)n,
            1,
            "strncpy");
        g_check_caller = NULL;
        --g_runtime_depth;
    }
    return g_real_strncpy(dest, src, n);
}
