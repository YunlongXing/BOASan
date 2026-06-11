#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct pdfium_font_map {
    char glyph_name[32];
    unsigned char widths[8];
    uint32_t encoding_id;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void pdfium_copy_glyph_name(struct pdfium_font_map *font, const char *name) {
    strcpy(font->glyph_name, name);
}

int main(void) {
    struct pdfium_font_map *font = malloc(sizeof(*font));
    if (font == NULL) {
        abort();
    }
    font->encoding_id = 0xCAFEBABEU;
    pdfium_copy_glyph_name(font, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
    g_sink ^= font->encoding_id;
    free(font);
    return 0;
}
