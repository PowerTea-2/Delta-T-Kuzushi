/* Names announced by a peer, and paths inside a received folder. */
#include "fuzz.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_init();
    char name[256];
    dt3_sanitize_name(data, size, name, sizeof(name));
    FZ_CHECK(name[0] != '\0' && strlen(name) < sizeof(name));
    FZ_CHECK(name[0] != '.');
    FZ_CHECK(!strchr(name, '/') && !strchr(name, '\\'));
    FZ_CHECK(fz_utf8_valid(name) && fz_utf8_safe(name));

    /* folder entries: cleaned per component, then judged */
    char raw[4097], rel[4097];
    size_t n = size < sizeof(raw) - 1 ? size : sizeof(raw) - 1;
    memcpy(raw, data, n);
    raw[n] = '\0';
    dt3_clean_rel(raw, rel, sizeof(rel));
    FZ_CHECK(fz_utf8_valid(rel) && fz_utf8_safe(rel));
    if (dt3_safe_rel(rel)) {
        FZ_CHECK(rel[0] != '/');
        for (const char *p = rel; *p;) { /* no "." or ".." component ("" is skipped) */
            size_t l = strcspn(p, "/");
            FZ_CHECK(!(l == 1 && p[0] == '.') && !(l == 2 && p[0] == '.' && p[1] == '.'));
            p += l;
            if (*p == '/') p++;
        }
    }
    return 0;
}
