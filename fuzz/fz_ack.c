/* Acknowledgements from the receiver (after decryption: a peer that holds
 * the keys can still send anything).  The send window must stay sane. */
#include "fuzz.h"

static dt3_tx_t T;
static dt3_link_t L;
static mpcp_config_t C;
static dt3_txslot_t *slots;
static dt3_txrec_t *txq;
static uint64_t *lostq;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_init();
    if (size < 4 || size - 4 > DT3_BODY) return 0;
    if (!slots) { /* as dt3_send_file sets them up */
        slots = calloc(DT3_WIN, sizeof(dt3_txslot_t));
        txq = calloc(DT3_TXQ, sizeof(dt3_txrec_t));
        lostq = calloc(DT3_WIN * 2u, sizeof(uint64_t));
        if (!slots || !txq || !lostq) abort();
    }
    memset(&T, 0, sizeof(T));
    memset(&L, 0, sizeof(L));
    mpcp_config_defaults(&C);
    mpcp_profile_default(&C);
    L.cfg = &C;
    memset(slots, 0, DT3_WIN * sizeof(dt3_txslot_t));
    T.slot = slots;
    T.txq = txq;
    T.lostq = lostq;
    T.total = UINT64_MAX;
    T.cwnd = 32.0;
    T.mode = BBR_STARTUP;
    T.pacing_gain = 2.885;
    T.cwnd_gain = 2.885;
    T.rto = 1000000000ULL;
    uint16_t inflight = (uint16_t)(dt3_get16(data) % (DT3_WIN + 1u));
    T.base = (uint64_t)dt3_get16(data + 2) * 1000u;
    T.next = T.base + inflight;
    for (uint64_t q = T.base; q < T.next; q++) {
        T.slot[q % DT3_WIN].state = TX_FLIGHT;
        T.slot[q % DT3_WIN].len = 100;
        T.slot[q % DT3_WIN].sent_ns = 1;
    }
    T.inflight = inflight;
    dt3_pkt_t pk;
    memset(&pk, 0, sizeof(pk));
    pk.type = DT3_T_ACK;
    pk.blen = (uint16_t)(size - 4);
    memcpy(pk.body, data + 4, pk.blen);
    uint64_t base0 = T.base, next0 = T.next;
    dt3_on_ack(&L, &T, &pk, 1000000000ULL);
    FZ_CHECK(T.base >= base0 && T.base <= T.next && T.next == next0);
    return 0;
}
