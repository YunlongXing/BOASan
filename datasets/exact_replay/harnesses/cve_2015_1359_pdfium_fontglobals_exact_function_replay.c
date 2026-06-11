#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CIDSET_UNICODE 5

typedef uint16_t FX_WORD;
typedef unsigned char *FX_LPBYTE;

struct FXCMAP_CMap {
    const char *m_Name;
    uint32_t m_Coding;
};

struct CPDF_FontGlobals_vuln {
    struct {
        const struct FXCMAP_CMap *m_pMapList;
        int m_Count;
    } m_EmbeddedCharsets[5];
    struct {
        const FX_WORD *m_pMap;
        int m_Count;
    } m_EmbeddedToUnicodes[5];
    FX_LPBYTE m_pContrastRamps;
    uintptr_t adjacent_state;
};

static const struct FXCMAP_CMap g_cmaps[] = {
    {"GB1", 1},
    {"CNS1", 2},
};
static const FX_WORD g_unicode_map[] = {0x41, 0x42, 0x43, 0x44};
static volatile uintptr_t g_sink;

__attribute__((noinline))
static int FXSYS_strcmp_replay(const char *a, const char *b) {
    return strcmp(a, b);
}

__attribute__((noinline))
static uintptr_t FPDFAPI_FindEmbeddedCMap_replay(struct CPDF_FontGlobals_vuln *pFontGlobals,
                                                 const char *name,
                                                 int charset,
                                                 int coding) {
    const struct FXCMAP_CMap *pCMaps =
        pFontGlobals->m_EmbeddedCharsets[charset].m_pMapList;
    int nCMaps = pFontGlobals->m_EmbeddedCharsets[charset].m_Count;
    const struct FXCMAP_CMap *pMap = NULL;
    for (int i = 0; i < nCMaps; i++) {
        if (FXSYS_strcmp_replay(name, pCMaps[i].m_Name)) {
            continue;
        }
        if ((int)pCMaps[i].m_Coding == coding) {
            pMap = &pCMaps[i];
            break;
        }
    }
    return (uintptr_t)pMap ^ (uintptr_t)pCMaps ^ (uintptr_t)(unsigned)nCMaps;
}

int main(int argc, char **argv) {
    int charset = argc > 1 ? atoi(argv[1]) : CIDSET_UNICODE;
    struct CPDF_FontGlobals_vuln *globals =
        (struct CPDF_FontGlobals_vuln *)malloc(sizeof(*globals));
    if (globals == NULL) {
        abort();
    }

    for (int i = 0; i < 5; ++i) {
        globals->m_EmbeddedCharsets[i].m_pMapList = g_cmaps;
        globals->m_EmbeddedCharsets[i].m_Count = 2;
    }
    globals->m_EmbeddedToUnicodes[0].m_pMap = (const FX_WORD *)g_cmaps;
    globals->m_EmbeddedToUnicodes[0].m_Count = 2;
    globals->m_EmbeddedToUnicodes[1].m_pMap = g_unicode_map;
    globals->m_EmbeddedToUnicodes[1].m_Count = 4;
    globals->m_EmbeddedToUnicodes[2].m_pMap = g_unicode_map;
    globals->m_EmbeddedToUnicodes[2].m_Count = 4;
    globals->m_EmbeddedToUnicodes[3].m_pMap = g_unicode_map;
    globals->m_EmbeddedToUnicodes[3].m_Count = 4;
    globals->m_EmbeddedToUnicodes[4].m_pMap = g_unicode_map;
    globals->m_EmbeddedToUnicodes[4].m_Count = 4;
    globals->m_pContrastRamps = (FX_LPBYTE)globals;
    globals->adjacent_state = 0x5151515152525252ULL;

    uintptr_t result = FPDFAPI_FindEmbeddedCMap_replay(globals, "GB1", charset, 1);
    g_sink ^= result;
    free(globals);
    return 0;
}
