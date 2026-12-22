/* The META a sender announces before a file: size, flags, name. */
#include "fuzz.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_init();
    dt3_meta_t m;
    if (dt3_meta_parse(data, size, &m) != MPCP_OK) return 0;
    FZ_CHECK(size >= 50 && size <= DT3_BODY);
    FZ_CHECK(m.size <= (uint64_t)INT64_MAX);
    FZ_CHECK(m.name[0] && strlen(m.name) < sizeof(m.name) && m.name[0] != '.');
    FZ_CHECK(!strchr(m.name, '/') && fz_utf8_valid(m.name) && fz_utf8_safe(m.name));
    if (m.flags & DT3_META_TAR) {
        size_t l = strlen(m.name);
        FZ_CHECK(l >= 4 && !strcmp(m.name + l - 4, ".tar"));
    }
    return 0;
}
