/* Files Delta-T reads back: settings, contacts, and the transfer log (a
 * damaged or hostile file must be refused, never trusted or crash it).
 * Input: settings \0 contacts \0 log. */
#include "fuzz.h"

static char root[512], conf[700], cont[700], logp[700];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_init();
    if (!root[0]) {
        if (dt3_tmpdir(root, sizeof(root), "fzfiles") != 0) abort();
        setenv("HOME", root, 1);
        char d[700];
        snprintf(d, sizeof(d), "%s/.config/mpcp", root);
        if (mkdir_p(d) != MPCP_OK) abort();
        snprintf(conf, sizeof(conf), "%s/test.conf", d);
        snprintf(cont, sizeof(cont), "%s/contacts", d);
        snprintf(logp, sizeof(logp), "%s/transfers.log", d);
    }
    const uint8_t *part[3] = { data, NULL, NULL };
    size_t len[3] = { size, 0, 0 };
    for (int i = 0; i < 2; i++) {
        const uint8_t *z = memchr(part[i], 0, len[i]);
        if (!z) break;
        part[i + 1] = z + 1;
        len[i + 1] = len[i] - (size_t)(z + 1 - part[i]);
        len[i] = (size_t)(z - part[i]);
    }
    mpcp_config_t c;
    fz_write_file(conf, part[0], len[0]);
    mpcp_config_defaults(&c);
    FZ_QUIET((void)mpcp_config_load_file(&c, conf));
    FZ_CHECK(c.psk_len < sizeof(c.psk));
    fz_write_file(cont, part[1] ? part[1] : (const uint8_t *)"", len[1]);
    FZ_QUIET((void)contacts_load());
    FZ_CHECK(contact_count >= 0 && contact_count <= MAX_CONTACTS);
    for (int i = 0; i < contact_count; i++) {
        FZ_CHECK(contact_alias_ok(contacts[i].alias));
        FZ_CHECK(strlen(contacts[i].host) < sizeof(contacts[i].host));
    }
    fz_write_file(logp, part[2] ? part[2] : (const uint8_t *)"", len[2]);
    long bad = 0, n = dt3_log_verify(logp, &bad);
    FZ_CHECK(bad >= 0 && (n < 0 || bad <= n + 1));
    return 0;
}
