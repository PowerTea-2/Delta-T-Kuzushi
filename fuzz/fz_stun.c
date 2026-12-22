/* STUN answers: only the address they carry is read, within bounds. */
#include "fuzz.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_init();
    if (size < 20) return 0;
    uint8_t txid[12];
    memcpy(txid, data + 8, 12); /* as if it answered our request */
    dt3_addr_t m;
    if (dt3_stun_parse(data, size, txid, &m)) FZ_CHECK(m.sin6_family == AF_INET6);
    return 0;
}
