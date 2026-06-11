#ifndef BOASAN_RT_H
#define BOASAN_RT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    BOASAN_FIELD_UNKNOWN = 0,
    BOASAN_FIELD_SCALAR = 1,
    BOASAN_FIELD_POINTER = 2,
    BOASAN_FIELD_ARRAY = 3,
};

typedef struct {
    uint32_t offset;
    uint32_t size;
    uint8_t kind;
    uint8_t confidence;
} boasan_field_t;

typedef struct {
    void *base;
    uint64_t size;
    uint32_t field_count;
    boasan_field_t *fields;
} boasan_object_t;

void boasan_register_object(void *base,
                            uint64_t size,
                            boasan_field_t *fields,
                            uint32_t field_count);

void boasan_unregister_object(void *base);

void boasan_check_field(void *base,
                        uint64_t object_size,
                        uint32_t field_offset,
                        uint32_t field_size,
                        void *addr,
                        uint64_t access_size,
                        int is_write,
                        const char *site);

void boasan_check_field_lookup(uint32_t field_offset,
                               uint32_t field_size,
                               void *addr,
                               uint64_t access_size,
                               int is_write,
                               const char *site);

void boasan_check_object(void *base,
                         void *addr,
                         uint64_t access_size,
                         int is_write,
                         const char *site);

void *boasan_malloc(size_t size);
void *boasan_calloc(size_t count, size_t size);
void *boasan_realloc(void *ptr, size_t size);
void boasan_free(void *ptr);

boasan_object_t *boasan_find_object(void *addr);

void __boasan_check_field(const void *access_addr,
                          size_t access_size,
                          const void *object_base,
                          size_t object_size,
                          size_t field_offset,
                          size_t field_size);

#ifdef __cplusplus
}
#endif

#endif
