/*
 * Source-adapted exact-function replay for OpenSSL CVE-2022-3602 and
 * CVE-2022-3786.  The vulnerable ossl_a2ulabel copy logic is adapted from
 * OpenSSL 3.0.6 crypto/punycode.c; the punycode decoder dependency is stubbed
 * to produce the decoded codepoint sequences needed by the safe and overflow
 * triggers.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LABEL_BUF_SIZE 512

struct openssl_punycode_frame {
    char decoded[64];
    uint64_t adjacent;
};

struct openssl_name_constraint_frame {
    char decoded[64];
    char adjacent[28];
};

static volatile uint64_t g_sink;
static int g_mode;

__attribute__((noinline))
static int ossl_punycode_decode(const char *in, size_t inlen, unsigned int *out, unsigned int *outlen)
{
    unsigned int count;
    unsigned int value;

    (void)in;
    (void)inlen;
    if (g_mode == 1) {
        count = 16;
        value = 0x1f600U;
    } else if (g_mode == 2) {
        count = 17;
        value = 0x1f600U;
    } else if (g_mode == 3) {
        count = 64;
        value = '.';
    } else {
        count = 80;
        value = '.';
    }

    if (*outlen < count)
        return 0;
    for (unsigned int i = 0; i < count; i++)
        out[i] = value;
    *outlen = count;
    return 1;
}

__attribute__((noinline))
static size_t codepoint2utf8(unsigned char *out, unsigned int utf)
{
    if (utf <= 0x7f) {
        out[0] = (unsigned char)utf;
        out[1] = 0;
        return 1;
    } else if (utf <= 0x7ff) {
        out[0] = (unsigned char)(((utf >> 6) & 0x1f) | 0xc0);
        out[1] = (unsigned char)(((utf >> 0) & 0x3f) | 0x80);
        out[2] = 0;
        return 2;
    } else if (utf <= 0xffff) {
        out[0] = (unsigned char)(((utf >> 12) & 0x0f) | 0xe0);
        out[1] = (unsigned char)(((utf >> 6) & 0x3f) | 0x80);
        out[2] = (unsigned char)(((utf >> 0) & 0x3f) | 0x80);
        out[3] = 0;
        return 3;
    } else if (utf <= 0x10ffff) {
        out[0] = (unsigned char)(((utf >> 18) & 0x07) | 0xf0);
        out[1] = (unsigned char)(((utf >> 12) & 0x3f) | 0x80);
        out[2] = (unsigned char)(((utf >> 6) & 0x3f) | 0x80);
        out[3] = (unsigned char)(((utf >> 0) & 0x3f) | 0x80);
        out[4] = 0;
        return 4;
    }
    out[0] = 0xef;
    out[1] = 0xbf;
    out[2] = 0xbd;
    out[3] = 0;
    return 0;
}

__attribute__((noinline))
static int ossl_a2ulabel_vulnerable_306(const char *in, char *out, size_t *outlen)
{
    char *outptr = out;
    const char *inptr = in;
    size_t size = 0;
    int result = 1;
    unsigned int buf[LABEL_BUF_SIZE];

    if (out == NULL)
        result = 0;

    while (1) {
        char *tmpptr = strchr(inptr, '.');
        size_t delta = tmpptr != NULL ? (size_t)(tmpptr - inptr) : strlen(inptr);

        if (strncmp(inptr, "xn--", 4) != 0) {
            size += delta + 1;
            if (size >= *outlen - 1)
                result = 0;
            if (result > 0) {
                memcpy(outptr, inptr, delta + 1);
                outptr += delta + 1;
            }
        } else {
            unsigned int bufsize = LABEL_BUF_SIZE;

            if (ossl_punycode_decode(inptr + 4, delta - 4, buf, &bufsize) <= 0)
                return -1;

            for (unsigned int i = 0; i < bufsize; i++) {
                unsigned char seed[6];
                size_t utfsize = codepoint2utf8(seed, buf[i]);
                if (utfsize == 0)
                    return -1;

                size += utfsize;
                if (size >= *outlen - 1)
                    result = 0;

                if (result > 0) {
                    memcpy(outptr, seed, utfsize);
                    outptr += utfsize;
                }
            }

            if (tmpptr != NULL) {
                *outptr = '.';
                outptr++;
                size++;
                if (size >= *outlen - 1)
                    result = 0;
            }
        }

        if (tmpptr == NULL)
            break;
        inptr = tmpptr + 1;
    }

    return result;
}

__attribute__((noinline))
static int run_cve_2022_3602(int overflow)
{
    struct openssl_punycode_frame *frame = malloc(sizeof(*frame));
    if (frame == NULL)
        abort();
    memset(frame->decoded, 0, sizeof(frame->decoded));
    frame->adjacent = 0x4242424241414141ULL;
    g_mode = overflow ? 2 : 1;
    size_t outlen = sizeof(*frame);
    int rc = ossl_a2ulabel_vulnerable_306("xn--boasan", frame->decoded, &outlen);
    g_sink ^= frame->adjacent;
    free(frame);
    return rc < 0;
}

__attribute__((noinline))
static int run_cve_2022_3786(int overflow)
{
    struct openssl_name_constraint_frame *frame = malloc(sizeof(*frame));
    if (frame == NULL)
        abort();
    memset(frame->decoded, 0, sizeof(frame->decoded));
    for (size_t i = 0; i < sizeof(frame->adjacent); i++)
        frame->adjacent[i] = 'B';
    g_mode = overflow ? 4 : 3;
    size_t outlen = sizeof(*frame);
    int rc = ossl_a2ulabel_vulnerable_306("xn--boasan", frame->decoded, &outlen);
    g_sink ^= (unsigned char)frame->adjacent[0];
    free(frame);
    return rc < 0;
}

static int print_layout(const char *mode)
{
    if (strcmp(mode, "3602") == 0) {
        printf("%zu %zu %zu\n",
               sizeof(struct openssl_punycode_frame),
               offsetof(struct openssl_punycode_frame, decoded),
               sizeof(((struct openssl_punycode_frame *)0)->decoded));
        return 0;
    }
    if (strcmp(mode, "3786") == 0) {
        printf("%zu %zu %zu\n",
               sizeof(struct openssl_name_constraint_frame),
               offsetof(struct openssl_name_constraint_frame, decoded),
               sizeof(((struct openssl_name_constraint_frame *)0)->decoded));
        return 0;
    }
    return 2;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s 3602-safe|3602-overflow|3786-safe|3786-overflow|--layout 3602|3786\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "--layout") == 0)
        return argc >= 3 ? print_layout(argv[2]) : 2;
    if (strcmp(argv[1], "3602-safe") == 0)
        return run_cve_2022_3602(0);
    if (strcmp(argv[1], "3602-overflow") == 0)
        return run_cve_2022_3602(1);
    if (strcmp(argv[1], "3786-safe") == 0)
        return run_cve_2022_3786(0);
    if (strcmp(argv[1], "3786-overflow") == 0)
        return run_cve_2022_3786(1);
    return 2;
}
