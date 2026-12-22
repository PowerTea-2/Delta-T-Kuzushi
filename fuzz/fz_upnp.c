/* Router answers on the LAN (UPnP): SSDP, the device description, the
 * external address.  Whatever they say, Delta-T talks only to the device
 * that answered, with a request line nothing can be smuggled into. */
#include "fuzz.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_init();
    char *s = malloc(size + 1);
    if (!s) return 0;
    memcpy(s, data, size);
    s[size] = '\0';
    struct in_addr lan;
    inet_pton(AF_INET, "192.168.1.1", &lan);
    char host[INET_ADDRSTRLEN], path[512], svc[128], ctrl[512];
    uint16_t port = 0, cport = 0;
    if (dt3_ssdp_location(s, &lan, host, &port, path, sizeof(path))) {
        FZ_CHECK(!strcmp(host, "192.168.1.1") && port != 0);
        FZ_CHECK(upnp_path_ok(path));
    }
    if (dt3_igd_parse(s, "192.168.1.1", 5000, svc, sizeof(svc), ctrl, sizeof(ctrl), &cport)) {
        FZ_CHECK(upnp_path_ok(ctrl) && cport != 0);
        FZ_CHECK(strspn(svc, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:.-") == strlen(svc));
    }
    char ip[INET_ADDRSTRLEN];
    (void)xml_extract(s, "NewExternalIPAddress", ip, sizeof(ip));
    (void)upnp_http_ok(s);
    free(s);
    return 0;
}
