// Delta-T — serverless peer-to-peer encrypted file transfer
// Version: 3.0 (single-socket P2P link)
// Author: PowerTea-2 (founding architect, MPCP protocol specification)
//
// Build:
//   gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -O2 Delta-T.c -o delta-t -lsodium -lzstd -lm -lpthread
//
// Link layer (v3):
//   * One UDP socket per peer. No relay, no rendezvous server: peers reach each
//     other directly (LAN, port forward, UPnP-IGD, or simultaneous-open hole punch).
//   * Every datagram is exactly 1280 bytes: [nonce:24][XChaCha20-Poly1305 ct].
//     No plaintext header, no magic, no length signal: a sniffer sees uniform noise.
//   * PSK -> Argon2id -> boot keys; ephemeral X25519 handshake -> per-direction
//     session keys (forward secrecy). Optional Ed25519 identity signatures.
//   * zstd stream compression, selective-repeat ARQ with SACK, BBR-style pacing,
//     ghost (decoy) packets, resumable transfers, BLAKE2b end-to-end file hash.
//   * Tripwire: auth-failure flood or sustained RTT inflation wipes keys and aborts.
//
// v3 replaces the v2 MPCP transport (per-chunk port hopping, blink windows,
// calibration pings), which could not cross NAT and stalled on large files.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sodium.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <zstd.h>
static bool g_ui_colour = false;
/* Dark pastel green palette */
#define C_PLUM    "\033[38;2;140;210;130m"
#define C_VIOLET  "\033[38;2;100;168;92m"
#define C_GRAPE   "\033[38;2;58;112;54m"
#define C_ORCHID  "\033[38;2;120;185;110m"
#define C_WHITE   "\033[38;2;195;228;188m"
#define C_GREY    "\033[38;2;98;122;94m"
#define C_LIME    "\033[38;2;90;220;100m"
#define C_ROSE    "\033[38;2;215;90;85m"
#define C_GOLD    "\033[38;2;210;188;78m"
#define C_CYAN    "\033[38;2;78;200;160m"
#define C_RESET   "\033[0m"
#define C_BOLD    "\033[1m"
#define C_DIM     "\033[2m"
#define C_BLINK   "\033[5m"
#define C_NOCURSOR "\033[?25l"
#define C_CURSOR   "\033[?25h"
/* ASCII-only glyphs — no emoji, fully terminal-safe */
#define GLYPH_DOT   "."
#define GLYPH_STAR  "[*]"
#define GLYPH_LOCK  "[#]"
#define GLYPH_BOLT  "[!]"
#define GLYPH_OK    "[+]"
#define GLYPH_FAIL  "[x]"
#define GLYPH_ARR   "->"
#define GLYPH_WAVE  "~"
#define GLYPH_SKULL "[X]"
#define GLYPH_GEM   "<>"
static void ui_sleep_ms(int ms)
{
struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)ms * 1000000L };
nanosleep(&ts, NULL);
}
static void ui_colour_init(void)
{
const char *term   = getenv("TERM");
const char *no_col = getenv("NO_COLOR");
const char *ui_no  = getenv("UI_NO_COLOUR");
g_ui_colour = isatty(STDOUT_FILENO)
&& no_col == NULL && ui_no == NULL
&& term != NULL && strcmp(term, "dumb") != 0;
}
static void ui_particle_burst(void)
{
if (!g_ui_colour) return;
/* Industrial scatter: ASCII-only chars in green tones */
static const char *sparks[] = { ".", "+", "x", "-", "*" };
const char *cols[] = {
"\033[38;2;140;210;130m",
"\033[38;2;100;168;92m",
"\033[38;2;58;112;54m",
"\033[38;2;120;185;110m",
"\033[38;2;78;160;70m",
};
for (int row = 0; row < 2; row++) {
printf("  ");
for (int col = 0; col < 38; col++) {
int si = (row * 7 + col * 3) % 5;
if ((row + col) % 3 == 0)
printf("%s%s%s", cols[si % 5], sparks[si], C_RESET);
else
printf(" ");
}
printf("\n");
fflush(stdout);
ui_sleep_ms(35);
}
}
static void ui_glow_line(int width)
{
if (!g_ui_colour) { printf("\n"); return; }
printf("  %s", C_PLUM);
for (int i = 0; i < width; i++) printf("=");
printf("%s", C_RESET);
fflush(stdout);
ui_sleep_ms(50);
printf("\r  %s", C_GRAPE);
for (int i = 0; i < width; i++) printf("=");
printf("%s\n", C_RESET);
fflush(stdout);
}
static void ui_print_logo(void)
{
static const char *logo[] = {
"      /-----\\          /-----\\                                       ",
"     | o   o |   -->  | o   o |   C  L  O  C  K     W  O  R  K     ",
"      \\--+--/          \\--+--/                                       ",
"         |      /---\\     |      ######  ##      ######  ######  ##  ##",
"   /--+--\\--+--/ o  |--+--\\--+  ##      ##     ##    ## ##      ## ##  ",
"  | o |  GEAR  |    |  GEAR | | ##      ##     ##    ## ##      ####   ",
"   \\--+--/--+--\\ o  |--+--/--+  ##      ##     ##    ## ##      ## ##  ",
"         |      \\---/     |      ####### ####### ######  ######  ##  ## ",
"      /--+--\\          /--+--\\                                         ",
"     | o   o |        | o   o |   ##   ##  ######  #####   ##  ##     ",
"      \\-----/          \\-----/    ## # ## ##    ## ##  ##  ## ##      ",
"                                  ##   ## ##    ## #####   ####       ",
"   [=== CLOCKWORK TRANSFER v3.0 ===]           ## ##  ##    ## ##  ##      ",
"                                  ##   ##  ######  ##  ## ##  ##      ",
};
static const char *grad[] = {
"\033[38;2;38;80;36m",
"\033[38;2;48;92;44m",
"\033[38;2;58;104;52m",
"\033[38;2;68;116;62m",
"\033[38;2;78;128;72m",
"\033[38;2;88;140;80m",
"\033[38;2;98;152;90m",
"\033[38;2;108;164;100m",
"\033[38;2;118;176;110m",
"\033[38;2;128;188;120m",
"\033[38;2;138;200;128m",
"\033[38;2;148;210;138m",
"\033[38;2;158;218;148m",
"\033[38;2;168;224;158m",
};
int n = 14;
printf("\n");
if (g_ui_colour) printf(C_NOCURSOR);
for (int i = 0; i < n; i++) {
if (g_ui_colour) printf("%s", grad[i]);
printf("%s", logo[i]);
if (g_ui_colour) printf("%s", C_RESET);
printf("\n");
fflush(stdout);
ui_sleep_ms(45);
}
if (g_ui_colour) {
printf("  %s[##]  %sClockWork Transfer Engine%s  %sv3.0%s\n",
C_PLUM, C_VIOLET, C_RESET, C_GREY, C_RESET);
} else {
printf("  [##] ClockWork v3.0\n");
}
ui_glow_line(42);
ui_particle_burst();
if (g_ui_colour) printf(C_CURSOR);
}
typedef enum {
MPCP_OK               =  0,
MPCP_ERR_PARAM        = -1,  
MPCP_ERR_ENTROPY      = -2,  
MPCP_ERR_CRYPTO       = -3,  
MPCP_ERR_ALLOC        = -4,  
MPCP_ERR_IO           = -5,  
MPCP_ERR_TIMEOUT      = -6,  
MPCP_ERR_TRIPWIRE     = -7,  
MPCP_ERR_PROTO        = -8,  
MPCP_ERR_UNSUPPORTED  = -9,  
MPCP_ERR_NAT          = -10,  
} mpcp_err_t;
extern const char *mpcp_strerror(mpcp_err_t err);
#define MPCP_PSK_MAX             256u
typedef enum {
MPCP_AUTH_PSK    = 0,
MPCP_AUTH_ED25519 = 1,
} mpcp_auth_mode_t;
typedef enum {
MPCP_NAT_AUTO   = 0,
MPCP_NAT_DIRECT = 1,
} mpcp_nat_mode_t;
typedef struct {
char        psk[MPCP_PSK_MAX];
size_t      psk_len;
uint32_t    psk_min_entropy;   /* bits */
mpcp_auth_mode_t auth_mode;
char        auth_keydir[512];
bool        slow_mode;         /* jitter the pacing tokens (stealth) */
int         zstd_level;
bool        ghost_chunks_enabled;
uint32_t    ghost_chunk_min;   /* decoy packets per mille of data packets */
uint32_t    ghost_chunk_max;
uint16_t    port_base;         /* local UDP port */
mpcp_nat_mode_t nat_mode;      /* auto = STUN + UPnP discovery, direct = LAN only */
bool        tripwire;
char        canary_log[512];
uint32_t    rate_limit_kbps;   /* 0 = unlimited (congestion control only) */
} mpcp_config_t;
static inline uint64_t mpcp_now_ns(void) {
struct timespec ts;
clock_gettime(CLOCK_MONOTONIC, &ts);
return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
int mpcp_crypto_init(void);
void mpcp_config_defaults(mpcp_config_t *cfg);
int mpcp_config_load_file(mpcp_config_t *cfg, const char *path);
int mpcp_config_load_default(mpcp_config_t *cfg);
void mpcp_profile_default(mpcp_config_t *cfg);
void mpcp_profile_fast(mpcp_config_t *cfg);
void mpcp_profile_stealth(mpcp_config_t *cfg);
void mpcp_profile_lan(mpcp_config_t *cfg);
int mpcp_config_check_psk(const mpcp_config_t *cfg);
double mpcp_psk_entropy(const char *psk, size_t len);
int mpcp_generate_psk(char *out, size_t out_size);
int mpcp_ed25519_keygen(const char *keydir);
int mpcp_ed25519_load_sk(const char *keydir, uint8_t *sk_out);
int mpcp_ed25519_load_pk(const char *keydir, uint8_t *pk_out);
int mpcp_ed25519_load_peer_pk(const char *keydir, uint8_t *pk_out);
/* ============================================================
 * UPnP/IGD helpers: SSDP discovery, HTTP GET, SOAP POST.
 * Used to ask the home router to forward the session port.
 * ============================================================ */
#define SSDP_ADDR   "239.255.255.250"
#define SSDP_PORT   1900


/* --- UPnP helper: HTTP GET a URL (blocking, no libcurl) --- */
static int upnp_http_get(const char *host, uint16_t port,
                          const char *path,
                          char *resp_buf, size_t resp_cap)
{
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", port);
    if (getaddrinfo(host, port_str, &hints, &res) != 0) return -1;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { freeaddrinfo(res); return -1; }
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int rc = connect(s, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (rc < 0) { close(s); return -1; }
    char req[512];
    snprintf(req, sizeof(req),
             "GET %s HTTP/1.0\r\nHost: %s:%u\r\nConnection: close\r\n\r\n",
             path, host, port);
    if (send(s, req, strlen(req), 0) < 0) { close(s); return -1; }
    size_t got = 0;
    ssize_t r;
    while (got < resp_cap - 1 &&
           (r = recv(s, resp_buf + got, resp_cap - 1 - got, 0)) > 0)
        got += (size_t)r;
    close(s);
    resp_buf[got] = '\0';
    return (int)got;
}

/* --- UPnP helper: SOAP POST --- */
static int upnp_soap_post(const char *host, uint16_t port,
                           const char *ctrl_url,
                           const char *soap_action,
                           const char *soap_body,
                           char *resp_buf, size_t resp_cap)
{
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", port);
    if (getaddrinfo(host, port_str, &hints, &res) != 0) return -1;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { freeaddrinfo(res); return -1; }
    struct timeval tv = { .tv_sec = 4, .tv_usec = 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int rc = connect(s, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (rc < 0) { close(s); return -1; }
    char req[2048];
    int req_len = snprintf(req, sizeof(req),
        "POST %s HTTP/1.0\r\n"
        "Host: %s:%u\r\n"
        "Content-Type: text/xml; charset=\"utf-8\"\r\n"
        "SOAPAction: \"%s\"\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n"
        "%s",
        ctrl_url, host, port, soap_action, strlen(soap_body), soap_body);
    if (send(s, req, (size_t)req_len, 0) < 0) { close(s); return -1; }
    size_t got = 0;
    ssize_t r;
    while (got < resp_cap - 1 &&
           (r = recv(s, resp_buf + got, resp_cap - 1 - got, 0)) > 0)
        got += (size_t)r;
    close(s);
    resp_buf[got] = '\0';
    return (int)got;
}

/* --- UPnP: extract tag value from XML string --- */
static int xml_extract(const char *xml, const char *tag,
                        char *out, size_t out_cap)
{
    char open_tag[128], close_tag[128];
    snprintf(open_tag,  sizeof(open_tag),  "<%s>",  tag);
    snprintf(close_tag, sizeof(close_tag), "</%s>", tag);
    const char *p = strstr(xml, open_tag);
    if (!p) return -1;
    p += strlen(open_tag);
    const char *q = strstr(p, close_tag);
    if (!q) return -1;
    size_t len = (size_t)(q - p);
    if (len >= out_cap) len = out_cap - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return 0;
}

  int mpcp_crypto_init(void)
  {
  if (sodium_init() < 0) {
  fprintf(stderr, "[crypto] sodium_init() failed\n");
  return MPCP_ERR_CRYPTO;
  }
  return MPCP_OK;
  }
  const char *mpcp_strerror(mpcp_err_t err)
  {
  switch (err) {
  case MPCP_OK:              return "ok";
  case MPCP_ERR_PARAM:       return "bad parameter";
  case MPCP_ERR_ENTROPY:     return "PSK below minimum entropy";
  case MPCP_ERR_CRYPTO:      return "cryptographic failure";
  case MPCP_ERR_ALLOC:       return "memory allocation failure";
  case MPCP_ERR_IO:          return "I/O error";
  case MPCP_ERR_TIMEOUT:     return "timeout";
  case MPCP_ERR_TRIPWIRE:    return "tripwire - interception detected";
  case MPCP_ERR_PROTO:       return "protocol violation";
  case MPCP_ERR_UNSUPPORTED: return "kernel feature unsupported";
  case MPCP_ERR_NAT:         return "NAT traversal failed";
  default:                   return "unknown error";
  }
  }
  static void mpcp_perror(const char *stage, int rc)
  {
  if (g_ui_colour)
  fprintf(stderr, "\n  %s" GLYPH_FAIL " error [%s]:%s %s\n",
  C_ROSE, stage, C_RESET, mpcp_strerror((mpcp_err_t)rc));
  else
  fprintf(stderr, "\n  error [%s]: %s\n", stage, mpcp_strerror((mpcp_err_t)rc));
  const char *hint = NULL;
  const char *icon = GLYPH_ARR;
  switch ((mpcp_err_t)rc) {
  case MPCP_ERR_ENTROPY:   hint = "use 4+ random words or let MPCP generate a PSK"; break;
  case MPCP_ERR_CRYPTO:    hint = "PSK mismatch between sender and receiver, or packet was tampered"; break;
  case MPCP_ERR_TIMEOUT:   hint = "check the receiver is running and listening on the correct port"; break;
  case MPCP_ERR_PROTO:     hint = "version mismatch or corrupted packet - both sides must run the same build"; break;
  case MPCP_ERR_TRIPWIRE:  hint = "anomalous RTT detected - possible interception; session aborted";
  icon = GLYPH_SKULL; break;
  case MPCP_ERR_NAT:       hint = "NAT traversal failed - try internet profile or forward the port manually"; break;
  case MPCP_ERR_IO:        hint = "check the file path exists and you have read/write permissions"; break;
  case MPCP_ERR_ALLOC:     hint = "out of memory - try a smaller file or a machine with more RAM"; break;
  case MPCP_ERR_UNSUPPORTED: hint = "kernel feature missing - update kernel or disable memory_lock"; break;
  case MPCP_ERR_PARAM:     hint = "internal parameter error - please report this as a bug"; break;
  default: break;
  }
  if (hint) {
  if (g_ui_colour)
  fprintf(stderr, "  %s%s hint:%s  %s\n", C_GOLD, icon, C_RESET, hint);
  else
  fprintf(stderr, "  hint:  %s\n", hint);
  }
  fprintf(stderr, "\n");
  }
  #include <sys/random.h>
  static const char *const psk_words[] = {
  "coral","tandem","velvet","sunrise","hinge","frozen","atlas","drum",
  "river","candle","prism","jackal","mango","quartz","ember","falcon",
  "lemon","cipher","mosaic","tundra","beacon","cobalt","dagger","ferret",
  "gravel","hollow","indigo","juniper","kelp","lantern","mortar","nectar",
  "obsidian","parsley","quarry","radish","saddle","timber","urchin","vapor",
  "walnut","xenon","yarrow","zipper","acorn","brine","castle","divot",
  "elbow","fender","glyph","hatch","ivory","joist","knurl","lathe",
  "mitre","nodule","orbit","pinion","quill","rivet","solder","toggle"
  };
  static const size_t psk_word_count = sizeof(psk_words) / sizeof(psk_words[0]);
  void mpcp_config_defaults(mpcp_config_t *cfg)
  {
  memset(cfg, 0, sizeof(*cfg));
  const char *home = getenv("HOME");
  if (!home) home = "~";
  cfg->psk_min_entropy      = 40;
  cfg->auth_mode            = MPCP_AUTH_PSK;
  snprintf(cfg->auth_keydir, sizeof(cfg->auth_keydir), "%s/.config/mpcp/keys/", home);
  cfg->slow_mode            = false;
  cfg->zstd_level           = 3;
  cfg->ghost_chunks_enabled = true;
  cfg->ghost_chunk_min      = 5;
  cfg->ghost_chunk_max      = 20;
  cfg->port_base            = 10000;
  cfg->nat_mode             = MPCP_NAT_AUTO;
  cfg->tripwire             = true;
  snprintf(cfg->canary_log, sizeof(cfg->canary_log), "%s/.config/mpcp/canary.log", home);
  cfg->rate_limit_kbps      = 0;
  }
  void mpcp_profile_default(mpcp_config_t *cfg)
  {
  cfg->slow_mode            = false;
  cfg->ghost_chunks_enabled = true;
  cfg->ghost_chunk_min      = 5;
  cfg->ghost_chunk_max      = 20;
  cfg->auth_mode            = MPCP_AUTH_PSK;
  cfg->nat_mode             = MPCP_NAT_AUTO;
  cfg->rate_limit_kbps      = 0;
  }
  void mpcp_profile_fast(mpcp_config_t *cfg)
  {
  mpcp_profile_default(cfg);
  cfg->ghost_chunk_min      = 1;
  cfg->ghost_chunk_max      = 5;
  }
  void mpcp_profile_stealth(mpcp_config_t *cfg)
  {
  mpcp_profile_default(cfg);
  cfg->slow_mode            = true;
  cfg->ghost_chunk_min      = 10;
  cfg->ghost_chunk_max      = 30;
  cfg->auth_mode            = MPCP_AUTH_ED25519;
  cfg->rate_limit_kbps      = 1024;   /* slow + jittered pacing */
  }
  void mpcp_profile_lan(mpcp_config_t *cfg)
  {
  mpcp_profile_default(cfg);
  cfg->nat_mode             = MPCP_NAT_DIRECT;   /* no STUN / UPnP traffic */
  }
  static char *strip(char *s)
  {
  while (isspace((unsigned char)*s)) s++;
  char *end = s + strlen(s);
  while (end > s && isspace((unsigned char)*(end-1))) end--;
  *end = '\0';
  return s;
  }
  static bool parse_bool(const char *v, bool *out)
  {
  if (!strcasecmp(v,"true") || !strcasecmp(v,"yes") || !strcmp(v,"1"))
  { *out = true;  return true; }
  if (!strcasecmp(v,"false") || !strcasecmp(v,"no")  || !strcmp(v,"0"))
  { *out = false; return true; }
  return false;
  }
  /* Keys of the v2 transport. Still accepted so old config files load quietly. */
  static const char *const legacy_keys[] = {
  "psk_store", "ping_count_min", "ping_count_max", "batch_size", "slow_mode_min_gap",
  "slow_mode_max_gap", "disguise_calibration", "disguise_protocol", "trim_pct",
  "ewma_alpha", "stddev_multiplier", "floor_buffer", "max_catch_window",
  "key_candidates", "key_exchange_delay", "pipeline_depth", "chunk_pad_size",
  "ack_jitter_max", "chunk_retry_timeout", "decoy_encoding", "port_range",
  "port_hop_interval", "blink_interval_us", "rendezvous_host", "rendezvous_port",
  "rendezvous_timeout", "hole_punch_attempts", "memory_lock", "zerocopy",
  "batch_syscalls", "tripwire_z_threshold", "tripwire_window", "tripwire_chi_pvalue",
  "ring_depth", "timing_core_id", NULL
  };
  static int apply_kv(mpcp_config_t *cfg, const char *key, const char *val)
  {
  #define BOOL_KEY(name, field)   \
  if (!strcmp(key, name)) {   \
  bool b;   \
  if (!parse_bool(val, &b)) return -1;   \
  cfg->field = b;   \
  return 0;   \
  }
  #define UINT_KEY(name, field)   \
  if (!strcmp(key, name)) {   \
  cfg->field = (uint32_t)strtoul(val, NULL, 10);   \
  return 0;   \
  }
  #define STR_KEY(name, field)   \
  if (!strcmp(key, name)) {   \
  snprintf(cfg->field, sizeof(cfg->field), "%s", val);   \
  return 0;   \
  }
  if (!strcmp(key,"psk")) {
  snprintf(cfg->psk, sizeof(cfg->psk), "%s", val);
  cfg->psk_len = strlen(cfg->psk);
  return 0;
  }
  UINT_KEY("psk_min_entropy",   psk_min_entropy)
  if (!strcmp(key,"auth_mode")) {
  if (!strcasecmp(val,"ed25519")) cfg->auth_mode = MPCP_AUTH_ED25519;
  else cfg->auth_mode = MPCP_AUTH_PSK;
  return 0;
  }
  STR_KEY("auth_keydir",        auth_keydir)
  BOOL_KEY("slow_mode",         slow_mode)
  if (!strcmp(key,"zstd_level")) { cfg->zstd_level = atoi(val); return 0; }
  BOOL_KEY("ghost_chunks_enabled", ghost_chunks_enabled)
  UINT_KEY("ghost_chunk_min",   ghost_chunk_min)
  UINT_KEY("ghost_chunk_max",   ghost_chunk_max)
  if (!strcmp(key,"port_base")) {
  unsigned long p = strtoul(val, NULL, 10);
  if (p == 0 || p > 65535) return -1;
  cfg->port_base = (uint16_t)p;
  return 0;
  }
  UINT_KEY("rate_limit_kbps",   rate_limit_kbps)
  if (!strcmp(key,"nat_mode")) {
  if (!strcasecmp(val,"direct")) cfg->nat_mode = MPCP_NAT_DIRECT;
  else cfg->nat_mode = MPCP_NAT_AUTO;
  return 0;
  }
  BOOL_KEY("tripwire",          tripwire)
  STR_KEY("canary_log",         canary_log)
  #undef BOOL_KEY
  #undef UINT_KEY
  #undef STR_KEY
  for (size_t i = 0; legacy_keys[i]; i++)
  if (!strcmp(key, legacy_keys[i])) return 0;
  fprintf(stderr, "[config] unknown key '%s' - ignored\n", key);
  return 0;
  }
  int mpcp_config_load_file(mpcp_config_t *cfg, const char *path)
  {
  FILE *f = fopen(path, "r");
  if (!f) {
  if (errno == ENOENT) return MPCP_OK;
  fprintf(stderr, "[config] cannot open %s: %s\n", path, strerror(errno));
  return MPCP_ERR_IO;
  }
  char line[1024];
  int  lineno = 0;
  while (fgets(line, sizeof(line), f)) {
  lineno++;
  char *s = strip(line);
  if (*s == '\0' || *s == '#') continue;
  char *eq = strchr(s, '=');
  if (!eq) {
  fprintf(stderr, "[config] line %d: no '=' found - skipped\n", lineno);
  continue;
  }
  *eq = '\0';
  char *key = strip(s);
  char *val = strip(eq + 1);
  if (apply_kv(cfg, key, val) != 0)
  fprintf(stderr, "[config] line %d: invalid value for '%s'\n", lineno, key);
  }
  fclose(f);
  return MPCP_OK;
  }
  int mpcp_config_load_default(mpcp_config_t *cfg)
  {
  const char *home = getenv("HOME");
  if (!home) home = "~";
  char path[512];
  snprintf(path, sizeof(path), "%s/.config/mpcp/mpcp.conf", home);
  return mpcp_config_load_file(cfg, path);
  }
  double mpcp_psk_entropy(const char *psk, size_t len)
  {
  if (!psk || len == 0) return 0.0;
  bool has_lower = false, has_upper = false,
  has_digit = false, has_sym   = false;
  for (size_t i = 0; i < len; i++) {
  unsigned char c = (unsigned char)psk[i];
  if (islower(c))                         has_lower = true;
  else if (isupper(c))                    has_upper = true;
  else if (isdigit(c))                    has_digit = true;
  else if (isprint(c) && !isspace(c))     has_sym   = true;
  }
  int alpha = 0;
  if (has_lower) alpha += 26;
  if (has_upper) alpha += 26;
  if (has_digit) alpha += 10;
  if (has_sym)   alpha += 32;
  if (alpha == 0) alpha = 26;
  double h = (double)len * (log((double)alpha) / log(2.0));
  int words = 0;
  bool in_word = false;
  for (size_t i = 0; i <= len; i++) {
  char c = (i < len) ? psk[i] : '\0';
  bool sep = (c == '\0' || c == '-' || c == '_' || c == ' ');
  if (!sep && !in_word) { words++; in_word = true; }
  if (sep)               in_word = false;
  }
  double word_entropy = (double)words * 12.9;
  return (word_entropy < h) ? word_entropy : h;
  }
  int mpcp_config_check_psk(const mpcp_config_t *cfg)
  {
  if (cfg->psk_len == 0) {
  return MPCP_ERR_ENTROPY;
  }
  double h = mpcp_psk_entropy(cfg->psk, cfg->psk_len);
  if (h < (double)cfg->psk_min_entropy) {
  fprintf(stderr,
  "[config] PSK entropy %.1f bits is below minimum %u bits\n"
  "         Use -generate-psk for a strong passphrase.\n",
  h, cfg->psk_min_entropy);
  return MPCP_ERR_ENTROPY;
  }
  return MPCP_OK;
  }
  int mpcp_generate_psk(char *out, size_t out_size)
  {
  const int nwords = 8;
  char buf[512] = {0};
  size_t pos = 0;
  for (int i = 0; i < nwords; i++) {
  uint32_t idx;
  if (getrandom(&idx, sizeof(idx), 0) != (ssize_t)sizeof(idx)) {
  fprintf(stderr, "[config] getrandom failed: %s\n", strerror(errno));
  return MPCP_ERR_CRYPTO;
  }
  idx = idx % (uint32_t)psk_word_count;
  const char *word = psk_words[idx];
  size_t wlen = strlen(word);
  if (pos + wlen + 2 >= sizeof(buf)) break;
  if (i > 0) buf[pos++] = '-';
  memcpy(buf + pos, word, wlen);
  pos += wlen;
  }
  buf[pos] = '\0';
  if (pos + 1 > out_size) {
  return MPCP_ERR_PARAM;
  }
  memcpy(out, buf, pos + 1);
  return MPCP_OK;
  }
static int key_path(const char *keydir, const char *filename,
char *buf, size_t buf_size)
{
int n = snprintf(buf, buf_size, "%s/%s", keydir, filename);
if (n < 0 || (size_t)n >= buf_size) return MPCP_ERR_PARAM;
return MPCP_OK;
}
static int mkdir_p(const char *path)
{
char tmp[512];
snprintf(tmp, sizeof(tmp), "%s", path);
size_t len = strlen(tmp);
if (len && tmp[len-1] == '/') tmp[len-1] = '\0';
for (char *p = tmp + 1; *p; p++) {
if (*p == '/') {
*p = '\0';
if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return MPCP_ERR_IO;
*p = '/';
}
}
if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return MPCP_ERR_IO;
return MPCP_OK;
}
static int write_key_file(const char *path, mode_t mode,
const uint8_t *data, size_t len)
{
int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
if (fd < 0) {
fprintf(stderr, "[keygen] open %s: %s\n", path, strerror(errno));
return MPCP_ERR_IO;
}
ssize_t written = write(fd, data, len);
close(fd);
if (written != (ssize_t)len) {
fprintf(stderr, "[keygen] write %s: short write\n", path);
return MPCP_ERR_IO;
}
return MPCP_OK;
}
static int read_key_file(const char *path, uint8_t *buf, size_t len)
{
int fd = open(path, O_RDONLY);
if (fd < 0) {
fprintf(stderr, "[keygen] open %s: %s\n", path, strerror(errno));
return MPCP_ERR_IO;
}
ssize_t n = read(fd, buf, len);
close(fd);
if (n != (ssize_t)len) {
fprintf(stderr, "[keygen] read %s: expected %zu got %zd\n", path, len, n);
return MPCP_ERR_IO;
}
return MPCP_OK;
}
int mpcp_ed25519_keygen(const char *keydir)
{
if (!keydir) return MPCP_ERR_PARAM;
int rc = mkdir_p(keydir);
if (rc != MPCP_OK) return rc;
char sk_path[512], pk_path[512];
if (key_path(keydir, "mpcp_ed25519.sk", sk_path, sizeof(sk_path)) != MPCP_OK)
return MPCP_ERR_PARAM;
if (key_path(keydir, "mpcp_ed25519.pk", pk_path, sizeof(pk_path)) != MPCP_OK)
return MPCP_ERR_PARAM;
if (access(sk_path, F_OK) == 0) {
fprintf(stderr, "[keygen] keypair already exists in %s\n", keydir);
return MPCP_OK;
}
uint8_t *pk = sodium_malloc(crypto_sign_PUBLICKEYBYTES);
uint8_t *sk = sodium_malloc(crypto_sign_SECRETKEYBYTES);
if (!pk || !sk) {
sodium_free(pk); sodium_free(sk);
return MPCP_ERR_ALLOC;
}
if (crypto_sign_keypair(pk, sk) != 0) {
sodium_memzero(sk, crypto_sign_SECRETKEYBYTES);
sodium_free(pk); sodium_free(sk);
return MPCP_ERR_CRYPTO;
}
rc = write_key_file(sk_path, 0600, sk, crypto_sign_SECRETKEYBYTES);
if (rc == MPCP_OK)
rc = write_key_file(pk_path, 0644, pk, crypto_sign_PUBLICKEYBYTES);
sodium_memzero(sk, crypto_sign_SECRETKEYBYTES);
sodium_free(pk);
sodium_free(sk);
if (rc == MPCP_OK)
fprintf(stderr, "[keygen] Ed25519 keypair written to %s\n", keydir);
return rc;
}
int mpcp_ed25519_load_sk(const char *keydir, uint8_t *sk_out)
{
char path[512];
if (key_path(keydir, "mpcp_ed25519.sk", path, sizeof(path)) != MPCP_OK)
return MPCP_ERR_PARAM;
return read_key_file(path, sk_out, crypto_sign_SECRETKEYBYTES);
}
int mpcp_ed25519_load_pk(const char *keydir, uint8_t *pk_out)
{
char path[512];
if (key_path(keydir, "mpcp_ed25519.pk", path, sizeof(path)) != MPCP_OK)
return MPCP_ERR_PARAM;
return read_key_file(path, pk_out, crypto_sign_PUBLICKEYBYTES);
}
int mpcp_ed25519_load_peer_pk(const char *keydir, uint8_t *pk_out)
{
char path[512];
if (key_path(keydir, "mpcp_ed25519_peer.pk", path, sizeof(path)) != MPCP_OK)
return MPCP_ERR_PARAM;
return read_key_file(path, pk_out, crypto_sign_PUBLICKEYBYTES);
}
  static int main_test(void);
  static bool ask_yn(const char *question, bool default_yes);
  static int  read_line(const char *prompt, char *buf, size_t size);
  typedef enum {
  FW_NONE,
  FW_FIREWALLD,
  FW_UFW,
  FW_IPTABLES,
  } fw_type_t;
  static fw_type_t fw_detect(void)
  {
  if (system("command -v firewall-cmd >/dev/null 2>&1") == 0 &&
  system("systemctl is-active --quiet firewalld 2>/dev/null") == 0)
  return FW_FIREWALLD;
  if (system("command -v ufw >/dev/null 2>&1") == 0 &&
  system("ufw status 2>/dev/null | grep -q 'Status: active'") == 0)
  return FW_UFW;
  if (system("command -v iptables >/dev/null 2>&1") == 0)
  return FW_IPTABLES;
  return FW_NONE;
  }
  static const char *fw_name(fw_type_t fw)
  {
  switch (fw) {
  case FW_FIREWALLD: return "firewalld";
  case FW_UFW:       return "ufw";
  case FW_IPTABLES:  return "iptables";
  default:           return "none";
  }
  }
  static int sudo_run(const char *cmd)
  {
  char buf[512];
  if (geteuid() == 0)
  snprintf(buf, sizeof(buf), "%s", cmd);
  else
  snprintf(buf, sizeof(buf), "sudo %s", cmd);
  return system(buf);
  }
  static void fw_open_ports(fw_type_t fw, uint16_t base, uint32_t range)
  {
  char cmd[256];
  uint32_t top = (uint32_t)base + range - 1u;
  if (top > 65535u) top = 65535u;
  switch (fw) {
  case FW_FIREWALLD:
  snprintf(cmd, sizeof(cmd),
  "firewall-cmd --add-port=%u-%u/udp 2>/dev/null", base, (uint16_t)top);
  sudo_run(cmd);
  break;
  case FW_UFW:
  snprintf(cmd, sizeof(cmd),
  "ufw allow %u:%u/udp 2>/dev/null", base, (uint16_t)top);
  sudo_run(cmd);
  break;
  case FW_IPTABLES:
  snprintf(cmd, sizeof(cmd),
  "iptables -I INPUT 1 -p udp --dport %u:%u -j ACCEPT 2>/dev/null",
  base, (uint16_t)top);
  sudo_run(cmd);
  break;
  default:
  break;
  }
  }
  static void fw_close_ports(fw_type_t fw, uint16_t base, uint32_t range)
  {
  char cmd[256];
  uint32_t top = (uint32_t)base + range - 1u;
  if (top > 65535u) top = 65535u;
  switch (fw) {
  case FW_FIREWALLD:
  snprintf(cmd, sizeof(cmd),
  "firewall-cmd --remove-port=%u-%u/udp 2>/dev/null", base, (uint16_t)top);
  sudo_run(cmd);
  break;
  case FW_UFW:
  snprintf(cmd, sizeof(cmd),
  "ufw delete allow %u:%u/udp 2>/dev/null", base, (uint16_t)top);
  sudo_run(cmd);
  break;
  case FW_IPTABLES:
  snprintf(cmd, sizeof(cmd),
  "iptables -D INPUT -p udp --dport %u:%u -j ACCEPT 2>/dev/null",
  base, (uint16_t)top);
  sudo_run(cmd);
  break;
  default:
  break;
  }
  }
  static fw_type_t g_fw_active = FW_NONE;
  static uint16_t  g_fw_base   = 0;
  static uint32_t  g_fw_range  = 0;
  static void fw_maybe_open(uint16_t base, uint32_t range)
  {
  fw_type_t fw = fw_detect();
  if (fw == FW_NONE) return;
  printf("\n  Detected firewall: %s\n", fw_name(fw));
  if (range <= 1)
  printf("  Delta-T needs UDP port %u open to receive.\n", base);
  else
  printf("  Delta-T needs UDP ports %u-%u open to receive.\n",
  base, (uint16_t)((uint32_t)base + range - 1u));
  if (!ask_yn(range <= 1 ? "  Temporarily open this port? (requires sudo)"
                         : "  Temporarily open these ports? (requires sudo)", true))
  return;
  fw_open_ports(fw, base, range);
  g_fw_active = fw;
  g_fw_base   = base;
  g_fw_range  = range;
  printf("  -> ports opened (will be closed after transfer)\n");
  }
  static void fw_cleanup(void)
  {
  if (g_fw_active == FW_NONE) return;
  printf("  Closing firewall ports…\n");
  fw_close_ports(g_fw_active, g_fw_base, g_fw_range);
  g_fw_active = FW_NONE;
  }
  #define MAX_CONTACTS  64
  #define ALIAS_LEN     64
  typedef struct {
  char     alias[ALIAS_LEN];
  char     ip[128];
  uint16_t port;
  } mpcp_contact_t;
  static mpcp_contact_t contacts[MAX_CONTACTS];
  static int            contact_count = 0;
  static void contacts_path(char *out, size_t size)
  {
  const char *home = getenv("HOME");
  if (!home) home = "~";
  snprintf(out, size, "%s/.config/mpcp/contacts", home);
  }
  static void contacts_load(void)
  {
  char path[512];
  contacts_path(path, sizeof(path));
  FILE *f = fopen(path, "r");
  if (!f) return;
  char line[256];
  while (fgets(line, sizeof(line), f) && contact_count < MAX_CONTACTS) {
  if (line[0] == '#' || line[0] == '\n') continue;
  mpcp_contact_t *c = &contacts[contact_count];
  unsigned port = 10000;
  if (sscanf(line, "%63s %15s %u", c->alias, c->ip, &port) >= 2) {
  c->port = (uint16_t)port;
  contact_count++;
  }
  }
  fclose(f);
  }
  static void contacts_save(void)
  {
  char dir[512];
  const char *home = getenv("HOME");
  if (!home) home = "~";
  snprintf(dir, sizeof(dir), "%s/.config/mpcp", home);
  mkdir(dir, 0700);
  char path[512];
  contacts_path(path, sizeof(path));
  FILE *f = fopen(path, "w");
  if (!f) { fprintf(stderr, "  warning: could not save contacts to %s\n", path); return; }
  fprintf(f, "# MPCP contacts: alias  IP  port\n");
  for (int i = 0; i < contact_count; i++)
  fprintf(f, "%s  %s  %u\n",
  contacts[i].alias, contacts[i].ip, contacts[i].port);
  fclose(f);
  }
  static mpcp_contact_t *contact_find(const char *alias)
  {
  for (int i = 0; i < contact_count; i++)
  if (strcmp(contacts[i].alias, alias) == 0)
  return &contacts[i];
  return NULL;
  }
  static int read_line(const char *prompt, char *buf, size_t size)
  {
  if (g_ui_colour)
  printf("  %s" GLYPH_ARR " %s%s%s ", C_GRAPE, C_VIOLET, prompt, C_RESET);
  else
  printf("%s", prompt);
  fflush(stdout);
  if (!fgets(buf, (int)size, stdin)) return -1;
  buf[strcspn(buf, "\n")] = '\0';
  return 0;
  }
  static bool ask_yn(const char *question, bool default_yes)
  {
  char buf[8];
  if (g_ui_colour)
  printf("  %s%s%s [%s%s%s] ",
  C_WHITE, question, C_RESET,
  C_PLUM, default_yes ? "Y/n" : "y/N", C_RESET);
  else
  printf("%s [%s] ", question, default_yes ? "Y/n" : "y/N");
  fflush(stdout);
  if (!fgets(buf, sizeof(buf), stdin)) return default_yes;
  buf[strcspn(buf, "\n")] = '\0';
  if (buf[0] == '\0') return default_yes;
  return (buf[0] == 'y' || buf[0] == 'Y');
  }
  static void banner(const char *title)
  {
  if (g_ui_colour) {
  printf("\n  %s[==%s %s<> %s%s%s%s ",
  C_GRAPE, C_RESET, C_PLUM, C_BOLD, title, C_RESET, C_RESET);
  int used = 9 + (int)strlen(title);
  printf("%s", C_GRAPE);
  for (int i = used; i < 60; i++) {
  printf("-");
  }
  printf("]%s\n", C_RESET);
  } else {
  printf("\n-- %s ", title);
  int len = 4 + (int)strlen(title);
  for (int i = len; i < 60; i++) putchar('-');
  printf("\n");
  }
  }
  static void cmd_contacts(void)
  {
  banner("Contacts");
  if (contact_count == 0) {
  printf("  (no contacts saved yet)\n");
  } else {
  printf("  %-20s  %-16s  %s\n", "Alias", "IP", "Port");
  printf("  %-20s  %-16s  %s\n", "—--", "--", "----");
  for (int i = 0; i < contact_count; i++)
  printf("  %-20s  %-16s  %u\n",
  contacts[i].alias, contacts[i].ip, contacts[i].port);
  }
  printf("\n  a) Add contact\n");
  printf("  d) Delete contact\n");
  printf("  q) Back\n");
  char buf[8];
  read_line("\nChoice: ", buf, sizeof(buf));
  if (buf[0] == 'a' || buf[0] == 'A') {
  if (contact_count >= MAX_CONTACTS) {
  printf("  Contact list full.\n"); return;
  }
  mpcp_contact_t *c = &contacts[contact_count];
  read_line("  Alias (e.g. alice): ", c->alias, ALIAS_LEN);
  if (c->alias[0] == '\0') { printf("  Cancelled.\n"); return; }
  if (contact_find(c->alias)) {
  printf("  Alias '%s' already exists.\n", c->alias); return;
  }
  read_line("  IP address: ", c->ip, sizeof(c->ip));
  char port_buf[16];
  read_line("  Port [default 10000]: ", port_buf, sizeof(port_buf));
  c->port = (port_buf[0] != '\0') ? (uint16_t)atoi(port_buf) : 10000;
  contact_count++;
  contacts_save();
  printf("  -> saved %s (%s:%u)\n", c->alias, c->ip, c->port);
  } else if (buf[0] == 'd' || buf[0] == 'D') {
  char alias[ALIAS_LEN];
  read_line("  Alias to delete: ", alias, sizeof(alias));
  for (int i = 0; i < contact_count; i++) {
  if (strcmp(contacts[i].alias, alias) == 0) {
  contacts[i] = contacts[--contact_count];
  contacts_save();
  printf("  -> deleted '%s'\n", alias);
  return;
  }
  }
  printf("  Not found.\n");
  }
  }
  static char *expand_tilde(const char *path, char *buf, size_t bufsz)
  {
  if (path[0] == '~' && (path[1] == '/' || path[1] == '\0')) {
  const char *home = getenv("HOME");
  if (!home) home = "/tmp";
  #pragma GCC diagnostic push
  #pragma GCC diagnostic ignored "-Wformat-truncation"
  snprintf(buf, bufsz, "%s%s", home, path + 1);
  #pragma GCC diagnostic pop
  } else {
  snprintf(buf, bufsz, "%s", path);
  }
  return buf;
  }
  /* =========================================================================
   * Delta-T v3 LINK — single-socket peer-to-peer transport
   * -------------------------------------------------------------------------
   * The v2 engine sent every chunk to a different HKDF-derived port inside a
   * 55,000-port range, inside 62 KB datagrams.  A NAT router only forwards
   * the single port a hole was punched for, and a 62 KB datagram is cut into
   * ~43 IP fragments (one lost fragment = whole chunk lost; many routers drop
   * fragments outright).  Result: no transfer across NAT, and transfers that
   * died a few MB in.
   *
   * v3 keeps the security model and runs the whole session over ONE socket:
   *  - every datagram is exactly DT3_WIRE bytes: [nonce 24][XChaCha20-Poly1305]
   *    No plaintext header, magic, or length.  Handshake, data, ACK, ghost and
   *    FIN packets are indistinguishable to a sniffer.
   *  - handshake: the PSK (Argon2id-stretched) authenticates an ephemeral
   *    X25519 exchange -> forward-secret, per-direction session keys.
   *    Optional Ed25519 signatures pin the peer identity (stealth profile).
   *  - both peers send HELLOs at each other = UDP hole punching, no server.
   *  - STUN (public ip:port) + UPnP-IGD (automatic port mapping) discovery.
   *  - zstd stream compression, selective-repeat ARQ with SACK, AIMD
   *    congestion control + pacing; ghost (decoy) packets interleaved.
   *  - end-to-end BLAKE2b-256 file hash; resume of interrupted transfers.
   *  - tripwire: authentication-failure flood or sustained path-RTT shift
   *    -> wipe keys, write canary log, abort without signalling the network.
   * ========================================================================= */
  #include <signal.h>

  #define DT3_VERSION   3u
  #define DT3_WIRE      1280u                         /* bytes per datagram  */
  #define DT3_NONCE     24u
  #define DT3_TAG       16u
  #define DT3_PT        (DT3_WIRE - DT3_NONCE - DT3_TAG)   /* 1240 plaintext */
  #define DT3_HDR       24u
  #define DT3_BODY      (DT3_PT - DT3_HDR)                 /* 1216 payload   */
  #define DT3_WIN       8192u                         /* packets in flight   */
  #define DT3_TXQ       (DT3_WIN * 4u)
  #define DT3_HELLO_LEN (4u + 32u + 32u + 32u + 64u)
  #define DT3_IDLE_NS   (45ULL * 1000000000ULL)       /* peer silence limit  */
  #define DT3_MAX_RETX  60u

  enum {
      DT3_T_HELLO = 1, DT3_T_DATA, DT3_T_GHOST, DT3_T_ACK,
      DT3_T_META, DT3_T_META_ACK, DT3_T_FIN, DT3_T_FIN_ACK, DT3_T_ABORT
  };
  enum { DT3_ROLE_SENDER = 1, DT3_ROLE_RECEIVER = 2 };
  enum { DT3_FIN_OK = 1, DT3_FIN_HASH = 2, DT3_FIN_IO = 3 };

  static volatile sig_atomic_t g_dt3_interrupted = 0;
  static void dt3_on_sigint(int sig) { (void)sig; g_dt3_interrupted = 1; }

  static inline void dt3_put16(uint8_t *p, uint16_t v)
  { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
  static inline void dt3_put32(uint8_t *p, uint32_t v)
  { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
  static inline void dt3_put64(uint8_t *p, uint64_t v)
  { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
  static inline uint16_t dt3_get16(const uint8_t *p)
  { return (uint16_t)(p[0] | (p[1] << 8)); }
  static inline uint32_t dt3_get32(const uint8_t *p)
  { uint32_t v = 0; for (int i = 3; i >= 0; i--) v = (v << 8) | p[i]; return v; }
  static inline uint64_t dt3_get64(const uint8_t *p)
  { uint64_t v = 0; for (int i = 7; i >= 0; i--) v = (v << 8) | p[i]; return v; }

  /* Key material lives in sodium_malloc memory: guard pages + mlock, wiped on free. */
  typedef struct {
      uint8_t k_psk[32];
      uint8_t boot_tx[32], boot_rx[32];
      uint8_t sess_tx[32], sess_rx[32];
      uint8_t eph_sk[32];
      uint8_t ed_sk[64];
  } dt3_secrets_t;

  typedef struct {
      int                  fd;
      uint16_t             local_port;
      bool                 is_sender;
      const mpcp_config_t *cfg;
      dt3_secrets_t       *sec;
      struct sockaddr_in   peer;
      bool                 peer_known;
      uint8_t              eph_pk[32], my_nonce[32];
      uint8_t              peer_eph[32], peer_nonce[32];
      bool                 have_keys;     /* peer HELLO processed, keys derived  */
      bool                 confirmed;     /* peer proved it holds the same keys  */
      bool                 locked;        /* transfer running: no re-keying      */
      bool                 ed_auth;
      uint8_t              ed_peer_pk[32];
      uint64_t             last_rx_ns, last_hello_ns;
      uint32_t             noise;         /* undecryptable datagrams seen        */
      uint32_t             auth_fail;     /* ... from the peer while locked      */
      bool                 role_clash, bad_sig;
      bool                 tripped;
      uint32_t             loss_ppm;      /* test hook: simulated packet loss    */
  } dt3_link_t;

  typedef struct {
      uint8_t            type;
      uint32_t           aux;
      uint64_t           seq, ts;
      uint16_t           blen;
      uint8_t            body[DT3_BODY];
      struct sockaddr_in from;
  } dt3_pkt_t;

  static void dt3_kdf(uint8_t out[32], const uint8_t key[32], const char *label,
                      const uint8_t *ctx, size_t ctx_len)
  {
      crypto_generichash_state st;
      crypto_generichash_init(&st, key, 32, 32);
      crypto_generichash_update(&st, (const uint8_t *)label, strlen(label));
      if (ctx_len) crypto_generichash_update(&st, ctx, ctx_len);
      crypto_generichash_final(&st, out, 32);
  }

  static bool dt3_addr_eq(const struct sockaddr_in *a, const struct sockaddr_in *b)
  {
      return a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port;
  }

  static void dt3_canary(const mpcp_config_t *cfg, const char *what)
  {
      if (!cfg->canary_log[0]) return;
      FILE *f = fopen(cfg->canary_log, "a");
      if (!f) return;
      time_t now = time(NULL);
      struct tm tmv;
      char ts[64];
      strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", gmtime_r(&now, &tmv));
      fprintf(f, "[%s] TRIPWIRE anomaly=%s session=<wiped>\n", ts, what);
      fclose(f);
  }

  /* Tripwire fired: wipe every key immediately, log locally, stay silent on the wire. */
  static void dt3_trip(dt3_link_t *L, const char *what)
  {
      if (L->tripped) return;
      L->tripped = true;
      if (L->sec) sodium_memzero(L->sec, sizeof(*L->sec));
      L->have_keys = false;
      dt3_canary(L->cfg, what);
      fprintf(stderr, "\n  [tripwire] %s - keys wiped, session aborted\n", what);
  }

  static void dt3_link_close(dt3_link_t *L)
  {
      if (L->fd >= 0) close(L->fd);
      L->fd = -1;
      if (L->sec) { sodium_free(L->sec); L->sec = NULL; }
      sodium_memzero(L->peer_eph, sizeof(L->peer_eph));
      sodium_memzero(L->peer_nonce, sizeof(L->peer_nonce));
      sodium_memzero(L->my_nonce, sizeof(L->my_nonce));
  }

  static int dt3_link_open(dt3_link_t *L, const mpcp_config_t *cfg,
                           bool is_sender, uint16_t local_port)
  {
      memset(L, 0, sizeof(*L));
      L->fd = -1;
      L->cfg = cfg;
      L->is_sender = is_sender;
      L->local_port = local_port;
      const char *lp = getenv("DELTA_T_TEST_LOSS_PPM");
      if (lp) L->loss_ppm = (uint32_t)strtoul(lp, NULL, 10);

      L->sec = sodium_malloc(sizeof(dt3_secrets_t));
      if (!L->sec) return MPCP_ERR_ALLOC;
      sodium_memzero(L->sec, sizeof(*L->sec));

      int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      if (fd < 0) { dt3_link_close(L); return MPCP_ERR_IO; }
      L->fd = fd;
      int bufsz = 8 * 1024 * 1024;
      if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &bufsz, sizeof(bufsz)) != 0)
          setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
      if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &bufsz, sizeof(bufsz)) != 0)
          setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
  #ifdef IP_MTU_DISCOVER
      int pmtu = IP_PMTUDISC_DONT;   /* 1280 B datagrams: never rely on PMTU */
      setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu));
  #endif
      struct sockaddr_in a;
      memset(&a, 0, sizeof(a));
      a.sin_family      = AF_INET;
      a.sin_addr.s_addr = htonl(INADDR_ANY);
      a.sin_port        = htons(local_port);
      if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
          fprintf(stderr, "  error [socket]: cannot bind UDP port %u: %s\n",
                  local_port, strerror(errno));
          dt3_link_close(L);
          return MPCP_ERR_IO;
      }
      if (local_port == 0) {
          socklen_t al = sizeof(a);
          if (getsockname(fd, (struct sockaddr *)&a, &al) == 0)
              L->local_port = ntohs(a.sin_port);
      }

      /* PSK -> 256-bit key.  Argon2id makes offline guessing of a captured
       * handshake expensive even for a short passphrase. */
      static const uint8_t salt[crypto_pwhash_SALTBYTES] = "Delta-T/v3/psk!";
      if (crypto_pwhash(L->sec->k_psk, 32, cfg->psk, cfg->psk_len, salt,
                        crypto_pwhash_OPSLIMIT_INTERACTIVE,
                        crypto_pwhash_MEMLIMIT_INTERACTIVE,
                        crypto_pwhash_ALG_ARGON2ID13) != 0) {
          dt3_link_close(L);
          return MPCP_ERR_ALLOC;
      }
      uint8_t s2r[32], r2s[32];
      dt3_kdf(s2r, L->sec->k_psk, "dt3 boot s2r", NULL, 0);
      dt3_kdf(r2s, L->sec->k_psk, "dt3 boot r2s", NULL, 0);
      memcpy(L->sec->boot_tx, is_sender ? s2r : r2s, 32);
      memcpy(L->sec->boot_rx, is_sender ? r2s : s2r, 32);
      sodium_memzero(s2r, 32);
      sodium_memzero(r2s, 32);

      crypto_box_keypair(L->eph_pk, L->sec->eph_sk);
      randombytes_buf(L->my_nonce, sizeof(L->my_nonce));

      if (cfg->auth_mode == MPCP_AUTH_ED25519) {
          if (mpcp_ed25519_load_sk(cfg->auth_keydir, L->sec->ed_sk) == MPCP_OK &&
              mpcp_ed25519_load_peer_pk(cfg->auth_keydir, L->ed_peer_pk) == MPCP_OK) {
              L->ed_auth = true;
          } else {
              fprintf(stderr, "  [auth] Ed25519 keys missing - PSK-only authentication\n");
          }
      }
      return MPCP_OK;
  }

  static ssize_t dt3_tx_raw(dt3_link_t *L, const uint8_t key[32], uint8_t type,
                            uint32_t aux, uint64_t seq,
                            const void *body, size_t blen)
  {
      if (!L->peer_known || blen > DT3_BODY || L->tripped) return -1;
      uint8_t pt[DT3_PT];
      pt[0] = type;
      pt[1] = 0;
      dt3_put16(pt + 2, (uint16_t)blen);
      dt3_put32(pt + 4, aux);
      dt3_put64(pt + 8, seq);
      dt3_put64(pt + 16, mpcp_now_ns());
      if (blen) memcpy(pt + DT3_HDR, body, blen);
      memset(pt + DT3_HDR + blen, 0, DT3_PT - DT3_HDR - blen);
      uint8_t wire[DT3_WIRE];
      randombytes_buf(wire, DT3_NONCE);
      crypto_aead_xchacha20poly1305_ietf_encrypt(wire + DT3_NONCE, NULL, pt, DT3_PT,
                                                 NULL, 0, NULL, wire, key);
      sodium_memzero(pt, sizeof(pt));
      if (L->loss_ppm && randombytes_uniform(1000000u) < L->loss_ppm)
          return DT3_WIRE;   /* simulated loss */
      for (int attempt = 0; attempt < 50; attempt++) {
          ssize_t n = sendto(L->fd, wire, DT3_WIRE, 0,
                             (const struct sockaddr *)&L->peer, sizeof(L->peer));
          if (n >= 0) return n;
          if (errno == EINTR) continue;
          if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
              struct pollfd p = { .fd = L->fd, .events = POLLOUT, .revents = 0 };
              (void)poll(&p, 1, 2);
              continue;
          }
          return -1;   /* e.g. ECONNREFUSED / unreachable: ARQ will retry */
      }
      return -1;
  }

  static ssize_t dt3_send(dt3_link_t *L, uint8_t type, uint32_t aux, uint64_t seq,
                          const void *body, size_t blen)
  {
      if (!L->have_keys) return -1;
      return dt3_tx_raw(L, L->sec->sess_tx, type, aux, seq, body, blen);
  }

  static void dt3_send_hello(dt3_link_t *L)
  {
      uint8_t b[DT3_HELLO_LEN];
      memset(b, 0, sizeof(b));
      b[0] = L->is_sender ? DT3_ROLE_SENDER : DT3_ROLE_RECEIVER;
      b[1] = DT3_VERSION;
      b[2] = L->ed_auth ? 1u : 0u;
      memcpy(b + 4, L->eph_pk, 32);
      memcpy(b + 36, L->my_nonce, 32);
      if (L->have_keys) memcpy(b + 68, L->peer_nonce, 32);
      if (L->ed_auth)
          crypto_sign_detached(b + 100, NULL, b, 68, L->sec->ed_sk);
      (void)dt3_tx_raw(L, L->sec->boot_tx, DT3_T_HELLO, 0, 0, b, sizeof(b));
      L->last_hello_ns = mpcp_now_ns();
  }

  static int dt3_derive_session(dt3_link_t *L)
  {
      uint8_t ctx[32 * 5];
      if (crypto_scalarmult(ctx + 128, L->sec->eph_sk, L->peer_eph) != 0) return MPCP_ERR_CRYPTO;
      const uint8_t *s_pk = L->is_sender ? L->eph_pk     : L->peer_eph;
      const uint8_t *r_pk = L->is_sender ? L->peer_eph   : L->eph_pk;
      const uint8_t *s_n  = L->is_sender ? L->my_nonce   : L->peer_nonce;
      const uint8_t *r_n  = L->is_sender ? L->peer_nonce : L->my_nonce;
      memcpy(ctx,      s_pk, 32);
      memcpy(ctx + 32, r_pk, 32);
      memcpy(ctx + 64, s_n,  32);
      memcpy(ctx + 96, r_n,  32);
      uint8_t master[32], s2r[32], r2s[32];
      dt3_kdf(master, L->sec->k_psk, "dt3 session", ctx, sizeof(ctx));
      dt3_kdf(s2r, master, "dt3 s2r", NULL, 0);
      dt3_kdf(r2s, master, "dt3 r2s", NULL, 0);
      memcpy(L->sec->sess_tx, L->is_sender ? s2r : r2s, 32);
      memcpy(L->sec->sess_rx, L->is_sender ? r2s : s2r, 32);
      sodium_memzero(ctx, sizeof(ctx));
      sodium_memzero(master, 32);
      sodium_memzero(s2r, 32);
      sodium_memzero(r2s, 32);
      return MPCP_OK;
  }

  static void dt3_on_hello(dt3_link_t *L, const uint8_t *b, size_t blen,
                           const struct sockaddr_in *from)
  {
      if (blen < DT3_HELLO_LEN || b[1] != DT3_VERSION) return;
      uint8_t my_role = L->is_sender ? DT3_ROLE_SENDER : DT3_ROLE_RECEIVER;
      if (b[0] == my_role) { L->role_clash = true; return; }
      if (L->ed_auth) {
          if (!(b[2] & 1u) ||
              crypto_sign_verify_detached(b + 100, b, 68, L->ed_peer_pk) != 0) {
              L->bad_sig = true;
              return;
          }
      }
      const uint8_t *eph = b + 4, *nonce = b + 36, *seen = b + 68;
      bool peer_saw_us = sodium_memcmp(seen, L->my_nonce, 32) == 0;
      if (L->have_keys && sodium_memcmp(nonce, L->peer_nonce, 32) == 0 &&
          sodium_memcmp(eph, L->peer_eph, 32) == 0) {
          /* same peer session: maybe its NAT mapping moved */
          L->peer = *from;
          L->peer_known = true;
          L->last_rx_ns = mpcp_now_ns();
          if (peer_saw_us) L->confirmed = true;
          /* the peer only sends HELLOs while it is still unconfirmed: answer */
          if (mpcp_now_ns() - L->last_hello_ns > 50000000ULL) dt3_send_hello(L);
          return;
      }
      if (L->locked) return;   /* a different session while transferring: ignore */
      memcpy(L->peer_eph, eph, 32);
      memcpy(L->peer_nonce, nonce, 32);
      if (dt3_derive_session(L) != MPCP_OK) { L->have_keys = false; return; }
      L->have_keys  = true;
      L->confirmed  = peer_saw_us;
      L->peer       = *from;
      L->peer_known = true;
      L->last_rx_ns = mpcp_now_ns();
      dt3_send_hello(L);
  }

  /* Wait up to timeout_ns for one datagram.  Returns 1 with *pk filled for an
   * authenticated session packet, 0 for timeout / noise / handshake packet
   * (handled internally), <0 on socket error. */
  static int dt3_rx(dt3_link_t *L, uint64_t timeout_ns, dt3_pkt_t *pk)
  {
      if (L->tripped) return MPCP_ERR_TRIPWIRE;
      if (timeout_ns > 0) {
          struct pollfd p = { .fd = L->fd, .events = POLLIN, .revents = 0 };
          struct timespec ts = { .tv_sec = (time_t)(timeout_ns / 1000000000ULL),
                                 .tv_nsec = (long)(timeout_ns % 1000000000ULL) };
          int pr = ppoll(&p, 1, &ts, NULL);
          if (pr <= 0) return 0;
      }
      uint8_t wire[DT3_WIRE + 64];
      struct sockaddr_in from;
      socklen_t fl = sizeof(from);
      ssize_t n = recvfrom(L->fd, wire, sizeof(wire), 0, (struct sockaddr *)&from, &fl);
      if (n < 0) {
          if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ||
              errno == ECONNREFUSED || errno == EHOSTUNREACH || errno == ENETUNREACH)
              return 0;
          return MPCP_ERR_IO;
      }
      if (n != (ssize_t)DT3_WIRE) return 0;
      uint8_t pt[DT3_PT];
      bool sess = false;
      if (L->have_keys &&
          crypto_aead_xchacha20poly1305_ietf_decrypt(pt, NULL, NULL,
              wire + DT3_NONCE, DT3_WIRE - DT3_NONCE, NULL, 0, wire, L->sec->sess_rx) == 0) {
          sess = true;
      } else if (crypto_aead_xchacha20poly1305_ietf_decrypt(pt, NULL, NULL,
              wire + DT3_NONCE, DT3_WIRE - DT3_NONCE, NULL, 0, wire, L->sec->boot_rx) != 0) {
          L->noise++;
          if (L->locked && L->peer_known &&
              from.sin_addr.s_addr == L->peer.sin_addr.s_addr) {
              /* Forged/tampered datagrams from the peer's address while the
               * session runs: active injection.  A few strays are tolerated. */
              if (++L->auth_fail > 64u && L->cfg->tripwire) {
                  dt3_trip(L, "auth_failure_flood");
                  return MPCP_ERR_TRIPWIRE;
              }
          }
          return 0;
      }
      uint8_t  type = pt[0];
      uint16_t blen = dt3_get16(pt + 2);
      if (blen > DT3_BODY) { sodium_memzero(pt, sizeof(pt)); return 0; }
      if (!sess) {
          if (type == DT3_T_HELLO) dt3_on_hello(L, pt + DT3_HDR, blen, &from);
          sodium_memzero(pt, sizeof(pt));
          return 0;
      }
      if (type == DT3_T_HELLO) { sodium_memzero(pt, sizeof(pt)); return 0; }
      L->confirmed  = true;
      L->last_rx_ns = mpcp_now_ns();
      if (!dt3_addr_eq(&from, &L->peer)) L->peer = from;   /* authenticated NAT rebinding */
      pk->type = type;
      pk->aux  = dt3_get32(pt + 4);
      pk->seq  = dt3_get64(pt + 8);
      pk->ts   = dt3_get64(pt + 16);
      pk->blen = blen;
      memcpy(pk->body, pt + DT3_HDR, blen);
      pk->from = from;
      sodium_memzero(pt, sizeof(pt));
      return 1;
  }

  /* Hole punching + key agreement.  Both peers fire HELLOs at each other every
   * 200 ms until each holds the session keys and knows the other does too.
   * The outbound HELLOs open the local NAT mapping; the peer's open theirs. */
  static int dt3_handshake(dt3_link_t *L, uint32_t timeout_s)
  {
      uint64_t start = mpcp_now_ns();
      uint64_t deadline = timeout_s ? start + (uint64_t)timeout_s * 1000000000ULL : UINT64_MAX;
      while (!(L->have_keys && L->confirmed)) {
          if (g_dt3_interrupted) return MPCP_ERR_IO;
          uint64_t now = mpcp_now_ns();
          if (now >= deadline) {
              if (L->role_clash)
                  fprintf(stderr, "  hint:  the peer chose the same mode - one side must send, the other receive\n");
              else if (L->bad_sig)
                  fprintf(stderr, "  hint:  the peer's Ed25519 signature did not verify - re-exchange public keys\n");
              else if (L->noise > 0)
                  fprintf(stderr, "  hint:  %u packet(s) arrived but failed authentication - PSK mismatch?\n", L->noise);
              else if (L->peer_known)
                  fprintf(stderr, "  hint:  nothing came back - check the peer address/port, that the peer is\n"
                                  "         running, and that BOTH sides entered each other's address if both are behind NAT\n");
              return MPCP_ERR_TIMEOUT;
          }
          if (L->peer_known && now - L->last_hello_ns >= 200000000ULL) dt3_send_hello(L);
          dt3_pkt_t pk;
          int r = dt3_rx(L, 50000000ULL, &pk);
          if (r < 0) return r;
      }
      return MPCP_OK;
  }

  /* ---------------------------------------------------------------------
   * Address discovery: STUN on the session socket + UPnP-IGD port mapping
   * --------------------------------------------------------------------- */
  typedef struct {
      bool               ok;
      bool               symmetric;
      struct sockaddr_in mapped;
  } dt3_stun_t;

  static void dt3_stun_probe(dt3_link_t *L, dt3_stun_t *out)
  {
      static const char *const servers[][2] = {
          { "stun.l.google.com",   "19302" },
          { "stun.cloudflare.com", "3478"  },
      };
      enum { NS = 2 };
      memset(out, 0, sizeof(*out));
      uint8_t txid[NS][12];
      bool sent[NS] = { false, false }, got[NS] = { false, false };
      struct sockaddr_in mapped[NS];
      for (int i = 0; i < NS; i++) {
          struct addrinfo hints, *res = NULL;
          memset(&hints, 0, sizeof(hints));
          hints.ai_family = AF_INET;
          hints.ai_socktype = SOCK_DGRAM;
          if (getaddrinfo(servers[i][0], servers[i][1], &hints, &res) != 0 || !res) continue;
          uint8_t req[20] = { 0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42 };
          randombytes_buf(txid[i], 12);
          memcpy(req + 8, txid[i], 12);
          if (sendto(L->fd, req, sizeof(req), 0, res->ai_addr, res->ai_addrlen) == (ssize_t)sizeof(req))
              sent[i] = true;
          freeaddrinfo(res);
      }
      if (!sent[0] && !sent[1]) return;
      uint64_t deadline = mpcp_now_ns() + 1500000000ULL;
      while (mpcp_now_ns() < deadline && !((got[0] || !sent[0]) && (got[1] || !sent[1]))) {
          struct pollfd p = { .fd = L->fd, .events = POLLIN, .revents = 0 };
          if (poll(&p, 1, 100) <= 0) continue;
          uint8_t r[1500];
          ssize_t n = recvfrom(L->fd, r, sizeof(r), 0, NULL, NULL);
          if (n < 20 || r[0] != 0x01 || r[1] != 0x01) continue;
          if (r[4] != 0x21 || r[5] != 0x12 || r[6] != 0xA4 || r[7] != 0x42) continue;
          int idx = -1;
          for (int i = 0; i < NS; i++) if (sent[i] && memcmp(r + 8, txid[i], 12) == 0) idx = i;
          if (idx < 0) continue;
          size_t off = 20;
          while (off + 4 <= (size_t)n) {
              uint16_t at = (uint16_t)((r[off] << 8) | r[off + 1]);
              uint16_t al = (uint16_t)((r[off + 2] << 8) | r[off + 3]);
              if (off + 4 + al > (size_t)n) break;
              if ((at == 0x0020 || at == 0x0001) && al >= 8 && r[off + 5] == 0x01) {
                  uint16_t port = (uint16_t)((r[off + 6] << 8) | r[off + 7]);
                  uint32_t ip;
                  memcpy(&ip, r + off + 8, 4);
                  if (at == 0x0020) { port ^= 0x2112; ip ^= htonl(0x2112A442u); }
                  memset(&mapped[idx], 0, sizeof(mapped[idx]));
                  mapped[idx].sin_family = AF_INET;
                  mapped[idx].sin_port = htons(port);
                  mapped[idx].sin_addr.s_addr = ip;
                  got[idx] = true;
                  if (at == 0x0020) break;
              }
              off += 4 + (((size_t)al + 3u) & ~(size_t)3u);
          }
      }
      for (int i = 0; i < NS; i++) {
          if (!got[i]) continue;
          if (!out->ok) { out->ok = true; out->mapped = mapped[i]; }
          else if (!dt3_addr_eq(&out->mapped, &mapped[i])) out->symmetric = true;
      }
  }

  typedef struct {
      bool     mapped;
      char     host[128];
      uint16_t port;
      char     ctrl[512];
      char     svc[128];
      uint16_t ext_port;
      char     ext_ip[INET_ADDRSTRLEN];
  } dt3_upnp_t;

  static int dt3_upnp_soap(dt3_upnp_t *u, const char *action, const char *args,
                           char *resp, size_t cap)
  {
      char body[2048], soap_action[256];
      snprintf(body, sizeof(body),
               "<?xml version=\"1.0\"?>"
               "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\""
               " s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
               "<s:Body><u:%s xmlns:u=\"%s\">%s</u:%s></s:Body></s:Envelope>",
               action, u->svc, args, action);
      snprintf(soap_action, sizeof(soap_action), "%s#%s", u->svc, action);
      if (upnp_soap_post(u->host, u->port, u->ctrl, soap_action, body, resp, cap) <= 0)
          return -1;
      return (strncmp(resp, "HTTP/1.", 7) == 0 && strncmp(resp + 9, "200", 3) == 0) ? 0 : -1;
  }

  /* Ask the router (UPnP-IGD) to forward UDP `port` to this machine. */
  static int dt3_upnp_map(uint16_t port, dt3_upnp_t *u)
  {
      memset(u, 0, sizeof(*u));
      int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
      if (sock < 0) return -1;
      struct sockaddr_in mc;
      memset(&mc, 0, sizeof(mc));
      mc.sin_family = AF_INET;
      mc.sin_port = htons(SSDP_PORT);
      inet_pton(AF_INET, SSDP_ADDR, &mc.sin_addr);
      const char *msearch =
          "M-SEARCH * HTTP/1.1\r\n"
          "HOST: 239.255.255.250:1900\r\n"
          "MAN: \"ssdp:discover\"\r\n"
          "MX: 2\r\n"
          "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
      if (sendto(sock, msearch, strlen(msearch), 0, (struct sockaddr *)&mc, sizeof(mc)) < 0) {
          close(sock);
          return -1;
      }
      char resp[4096];
      ssize_t n = -1;
      struct pollfd p = { .fd = sock, .events = POLLIN, .revents = 0 };
      if (poll(&p, 1, 2500) > 0) n = recv(sock, resp, sizeof(resp) - 1, 0);
      close(sock);
      if (n <= 0) return -1;
      resp[n] = '\0';
      char *loc = strcasestr(resp, "\nLOCATION:");
      if (!loc) return -1;
      loc += 10;
      while (*loc == ' ') loc++;
      char *eol = strpbrk(loc, "\r\n");
      if (eol) *eol = '\0';
      char path[512] = "/";
      u->port = 80;
      if (sscanf(loc, "http://%127[^:/]:%hu%511s", u->host, &u->port, path) < 2 &&
          sscanf(loc, "http://%127[^:/]%511s", u->host, path) < 1)
          return -1;
      static char xml[32768];
      if (upnp_http_get(u->host, u->port, path, xml, sizeof(xml)) <= 0) return -1;
      const char *svc = strstr(xml, "urn:schemas-upnp-org:service:WANIPConnection:");
      if (!svc) svc = strstr(xml, "urn:schemas-upnp-org:service:WANPPPConnection:");
      if (!svc) return -1;
      size_t sl = strcspn(svc, "<\" \r\n");
      if (sl >= sizeof(u->svc)) return -1;
      memcpy(u->svc, svc, sl);
      u->svc[sl] = '\0';
      const char *c = strstr(svc, "<controlURL>");
      if (!c) return -1;
      c += strlen("<controlURL>");
      size_t cl = strcspn(c, "<");
      if (cl == 0 || cl >= sizeof(u->ctrl)) return -1;
      memcpy(u->ctrl, c, cl);
      u->ctrl[cl] = '\0';
      if (strncmp(u->ctrl, "http://", 7) == 0) {
          char h[128], pth[512] = "/";
          uint16_t pp = 80;
          if (sscanf(u->ctrl, "http://%127[^:/]:%hu%511s", h, &pp, pth) >= 2) {
              snprintf(u->host, sizeof(u->host), "%s", h);
              u->port = pp;
              snprintf(u->ctrl, sizeof(u->ctrl), "%s", pth);
          }
      } else if (u->ctrl[0] != '/') {
          size_t n = strnlen(u->ctrl, sizeof(u->ctrl) - 2);
          memmove(u->ctrl + 1, u->ctrl, n);
          u->ctrl[0] = '/';
          u->ctrl[n + 1] = '\0';
      }
      /* our LAN address as seen on the route to the router */
      char lan_ip[INET_ADDRSTRLEN] = {0};
      {
          int s2 = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
          struct sockaddr_in r;
          memset(&r, 0, sizeof(r));
          r.sin_family = AF_INET;
          r.sin_port = htons(u->port);
          if (s2 < 0 || inet_pton(AF_INET, u->host, &r.sin_addr) != 1 ||
              connect(s2, (struct sockaddr *)&r, sizeof(r)) != 0) {
              if (s2 >= 0) close(s2);
              return -1;
          }
          struct sockaddr_in me;
          socklen_t ml = sizeof(me);
          getsockname(s2, (struct sockaddr *)&me, &ml);
          close(s2);
          inet_ntop(AF_INET, &me.sin_addr, lan_ip, sizeof(lan_ip));
      }
      char args[768], soap_resp[4096];
      snprintf(args, sizeof(args),
               "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
               "<NewProtocol>UDP</NewProtocol><NewInternalPort>%u</NewInternalPort>"
               "<NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled>"
               "<NewPortMappingDescription>Delta-T</NewPortMappingDescription>"
               "<NewLeaseDuration>7200</NewLeaseDuration>",
               port, port, lan_ip);
      if (dt3_upnp_soap(u, "AddPortMapping", args, soap_resp, sizeof(soap_resp)) != 0) {
          /* some routers only accept permanent leases */
          snprintf(args, sizeof(args),
                   "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
                   "<NewProtocol>UDP</NewProtocol><NewInternalPort>%u</NewInternalPort>"
                   "<NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled>"
                   "<NewPortMappingDescription>Delta-T</NewPortMappingDescription>"
                   "<NewLeaseDuration>0</NewLeaseDuration>",
                   port, port, lan_ip);
          if (dt3_upnp_soap(u, "AddPortMapping", args, soap_resp, sizeof(soap_resp)) != 0)
              return -1;
      }
      u->mapped = true;
      u->ext_port = port;
      if (dt3_upnp_soap(u, "GetExternalIPAddress", "", soap_resp, sizeof(soap_resp)) == 0)
          (void)xml_extract(soap_resp, "NewExternalIPAddress", u->ext_ip, sizeof(u->ext_ip));
      return 0;
  }

  static void dt3_upnp_unmap(dt3_upnp_t *u)
  {
      if (!u->mapped) return;
      char args[256], resp[2048];
      snprintf(args, sizeof(args),
               "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
               "<NewProtocol>UDP</NewProtocol>", u->ext_port);
      (void)dt3_upnp_soap(u, "DeletePortMapping", args, resp, sizeof(resp));
      u->mapped = false;
  }

  /* Print every address the peer could use to reach this socket. */
  static void dt3_print_addresses(dt3_link_t *L, dt3_upnp_t *upnp)
  {
      printf("  Your addresses (give the right one to your peer):\n");
      struct ifaddrs *ifap, *ifa;
      if (getifaddrs(&ifap) == 0) {
          for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
              if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
              struct sockaddr_in *sa = (struct sockaddr_in *)ifa->ifa_addr;
              uint32_t ip = ntohl(sa->sin_addr.s_addr);
              if ((ip >> 24) == 127 || (ip >> 16) == 0xA9FE) continue;
              char s[INET_ADDRSTRLEN];
              inet_ntop(AF_INET, &sa->sin_addr, s, sizeof(s));
              printf("    LAN       %s:%u  (%s)\n", s, L->local_port, ifa->ifa_name);
          }
          freeifaddrs(ifap);
      }
      memset(upnp, 0, sizeof(*upnp));
      if (L->cfg->nat_mode == MPCP_NAT_DIRECT) {
          printf("    (internet discovery off: nat_mode = direct)\n");
          return;
      }
      printf("  Probing router (UPnP) and public address (STUN)...\n");
      fflush(stdout);
      if (dt3_upnp_map(L->local_port, upnp) == 0) {
          printf("    INTERNET  %s:%u  (UPnP port mapping on router %s)\n",
                 upnp->ext_ip[0] ? upnp->ext_ip : "?", upnp->ext_port, upnp->host);
      }
      dt3_stun_t st;
      dt3_stun_probe(L, &st);
      if (st.ok) {
          char s[INET_ADDRSTRLEN];
          inet_ntop(AF_INET, &st.mapped.sin_addr, s, sizeof(s));
          printf("    INTERNET  %s:%u  (seen by STUN)\n", s, ntohs(st.mapped.sin_port));
          if (st.symmetric)
              printf("    warning: your NAT is symmetric (port changes per destination).\n"
                     "             Hole punching only works if the peer is reachable\n"
                     "             directly (public IP, UPnP, or forwarded port %u).\n",
                     L->local_port);
      } else if (!upnp->mapped) {
          printf("    INTERNET  unknown (no UPnP router / STUN unreachable)\n");
      }
  }

  /* ---------------------------------------------------------------------
   * Progress line
   * --------------------------------------------------------------------- */
  typedef struct {
      uint64_t start_ns, last_ns;
      bool     tty;
  } dt3_progress_t;

  static void dt3_progress(dt3_progress_t *p, const char *verb, uint64_t done,
                           uint64_t total, bool final)
  {
      uint64_t now = mpcp_now_ns();
      if (!final && now - p->last_ns < (p->tty ? 250000000ULL : 5000000000ULL)) return;
      p->last_ns = now;
      double secs = (double)(now - p->start_ns) / 1e9;
      double mbps = secs > 0.0 ? (double)done / 1048576.0 / secs : 0.0;
      double pct  = total ? 100.0 * (double)done / (double)total : 100.0;
      int bar = (int)(pct / 100.0 * 30.0);
      if (bar > 30) bar = 30;
      char b[31];
      for (int i = 0; i < 30; i++) b[i] = i < bar ? '#' : '.';
      b[30] = '\0';
      double eta = (mbps > 0.0 && total > done) ? (double)(total - done) / 1048576.0 / mbps : 0.0;
      printf("%s  %s [%s] %5.1f%%  %.1f/%.1f MB  %.2f MB/s  ETA %um%02us%s",
             p->tty ? "\r\033[K" : "", verb, b, pct,
             (double)done / 1048576.0, (double)total / 1048576.0, mbps,
             (unsigned)(eta / 60.0), (unsigned)fmod(eta, 60.0),
             (p->tty && !final) ? "" : "\n");
      fflush(stdout);
  }

  /* ---------------------------------------------------------------------
   * File fingerprint (resume identity) and hashing helpers
   * --------------------------------------------------------------------- */
  static int dt3_fingerprint(int fd, const struct stat *st, uint8_t fp[32])
  {
      crypto_generichash_state hs;
      crypto_generichash_init(&hs, (const uint8_t *)"dt3-fp", 6, 32);
      uint8_t meta[16];
      dt3_put64(meta, (uint64_t)st->st_size);
      dt3_put64(meta + 8, (uint64_t)st->st_mtime);
      crypto_generichash_update(&hs, meta, sizeof(meta));
      uint8_t buf[65536];
      off_t offs[2] = { 0, st->st_size > 65536 ? st->st_size - 65536 : 0 };
      for (int i = 0; i < 2; i++) {
          ssize_t n = pread(fd, buf, sizeof(buf), offs[i]);
          if (n < 0) return MPCP_ERR_IO;
          crypto_generichash_update(&hs, buf, (size_t)n);
      }
      crypto_generichash_final(&hs, fp, 32);
      return MPCP_OK;
  }

  static int dt3_hash_prefix(int fd, uint64_t len, crypto_generichash_state *hs)
  {
      uint8_t *buf = malloc(1u << 20);
      if (!buf) return MPCP_ERR_ALLOC;
      uint64_t off = 0;
      while (off < len) {
          size_t want = (len - off) < (1u << 20) ? (size_t)(len - off) : (1u << 20);
          ssize_t n = pread(fd, buf, want, (off_t)off);
          if (n <= 0) { free(buf); return MPCP_ERR_IO; }
          crypto_generichash_update(hs, buf, (size_t)n);
          off += (uint64_t)n;
      }
      free(buf);
      return MPCP_OK;
  }

  static int dt3_write_all(int fd, const uint8_t *p, size_t n)
  {
      while (n > 0) {
          ssize_t w = write(fd, p, n);
          if (w < 0) { if (errno == EINTR) continue; return MPCP_ERR_IO; }
          p += w;
          n -= (size_t)w;
      }
      return MPCP_OK;
  }

  /* ---------------------------------------------------------------------
   * Sender
   * --------------------------------------------------------------------- */
  typedef struct {
      int                      fd;
      bool                     compress;
      ZSTD_CCtx               *cctx;
      uint8_t                 *ibuf, *obuf;
      size_t                   icap, ocap, ipos, ilen, opos, olen;
      bool                     in_eof, zdone, done;
      uint64_t                 in_bytes;
      crypto_generichash_state hs;
  } dt3_src_t;

  static int dt3_src_fill(dt3_src_t *s)
  {
      s->opos = s->olen = 0;
      if (!s->compress) {
          ssize_t r;
          do r = read(s->fd, s->obuf, s->ocap); while (r < 0 && errno == EINTR);
          if (r < 0) return MPCP_ERR_IO;
          if (r == 0) { s->done = true; return MPCP_OK; }
          crypto_generichash_update(&s->hs, s->obuf, (size_t)r);
          s->in_bytes += (uint64_t)r;
          s->olen = (size_t)r;
          return MPCP_OK;
      }
      if (s->zdone) { s->done = true; return MPCP_OK; }
      while (s->olen == 0 && !s->zdone) {
          if (!s->in_eof && s->ipos == s->ilen) {
              ssize_t r;
              do r = read(s->fd, s->ibuf, s->icap); while (r < 0 && errno == EINTR);
              if (r < 0) return MPCP_ERR_IO;
              s->ipos = 0;
              s->ilen = (size_t)r;
              if (r == 0) s->in_eof = true;
              else {
                  crypto_generichash_update(&s->hs, s->ibuf, (size_t)r);
                  s->in_bytes += (uint64_t)r;
              }
          }
          ZSTD_inBuffer  in = { s->ibuf, s->ilen, s->ipos };
          ZSTD_outBuffer ob = { s->obuf, s->ocap, 0 };
          size_t rem = ZSTD_compressStream2(s->cctx, &ob, &in,
                                            s->in_eof ? ZSTD_e_end : ZSTD_e_continue);
          if (ZSTD_isError(rem)) return MPCP_ERR_IO;
          s->ipos = in.pos;
          s->olen = ob.pos;
          if (s->in_eof && in.pos == in.size && rem == 0) s->zdone = true;
      }
      if (s->olen == 0 && s->zdone) s->done = true;
      return MPCP_OK;
  }

  /* Next packet body (up to DT3_BODY bytes of the stream).  *len = 0 at end. */
  static int dt3_src_next(dt3_src_t *s, uint8_t *out, uint16_t *len)
  {
      size_t got = 0;
      while (got < DT3_BODY) {
          if (s->opos < s->olen) {
              size_t k = s->olen - s->opos;
              if (k > DT3_BODY - got) k = DT3_BODY - got;
              memcpy(out + got, s->obuf + s->opos, k);
              s->opos += k;
              got += k;
              continue;
          }
          if (s->done) break;
          int rc = dt3_src_fill(s);
          if (rc != MPCP_OK) return rc;
          if (s->done && s->opos >= s->olen) break;
      }
      *len = (uint16_t)got;
      return MPCP_OK;
  }

  typedef struct {
      uint16_t len;
      uint8_t  state;          /* 0 free, 1 in flight, 2 lost, 3 acked */
      uint8_t  retx;
      uint64_t sent_ns;
      uint64_t del_at_send;      /* delivery-rate sampling (BBR style) */
      uint64_t del_ns_at_send;
      uint64_t first_sent_at_send;
      uint8_t  data[DT3_BODY];
  } dt3_txslot_t;

  typedef struct { uint64_t seq, sent_ns; } dt3_txrec_t;

  enum { TX_FREE = 0, TX_FLIGHT = 1, TX_LOST = 2, TX_ACKED = 3 };

  typedef struct {
      dt3_txslot_t *slot;
      dt3_txrec_t  *txq;     uint32_t txq_head, txq_len;
      uint64_t     *lostq;   uint32_t lost_head, lost_len;
      uint64_t      base, next, total;     /* total = UINT64_MAX until stream ends */
      /* Congestion control: BBR-style model.  Random (non-congestion) loss
       * is common on Wi-Fi/internet paths; loss-driven AIMD collapses there
       * (1 % loss at 100 ms RTT caps Reno near 150 KB/s).  Instead estimate
       * bottleneck bandwidth + min RTT, pace at that rate and keep ~2 BDP
       * in flight; a >20 % per-round loss rate still backs off (policers). */
      double        cwnd;                  /* packets                       */
      uint32_t      inflight;
      uint64_t      delivered, delivered_ns, first_sent_ns;
      uint64_t      next_round_del;
      double        round_max_bw;          /* packets/s this round          */
      double        bw_ring[10];
      uint32_t      bw_idx;
      double        btlbw;                 /* packets/s                     */
      uint64_t      min_rtt, min_rtt_ns, min_rtt_cand;
      int           mode;
      double        full_bw;
      uint32_t      full_cnt, cycle;
      double        pacing_gain, cwnd_gain;
      uint32_t      round_acked, round_lost;
      /* policer detection: goodput over >= 50 ms intervals with > 20 % loss */
      uint64_t      iv_start_ns, iv_start_del;
      uint32_t      iv_acked, iv_lost;
      double        policed_bw;
      uint64_t      policed_until_ns;
      uint64_t      srtt, rttvar, rto;     /* ns */
      bool          have_rtt;
      uint64_t      latest_acked_sent;
      double        tokens;
      uint64_t      token_ns;
      double        cap_pps;
      uint32_t      ghost_ppm;
      uint64_t      sent_pkts, retx_pkts, ghost_pkts;
      /* tripwire RTT tracking */
      uint64_t      tw_base_min, tw_win_min;
      uint32_t      tw_samples, tw_strikes;
  } dt3_tx_t;

  static void dt3_txq_push(dt3_tx_t *T, uint64_t seq, uint64_t sent_ns)
  {
      if (T->txq_len == DT3_TXQ) { T->txq_head = (T->txq_head + 1) % DT3_TXQ; T->txq_len--; }
      T->txq[(T->txq_head + T->txq_len) % DT3_TXQ] = (dt3_txrec_t){ seq, sent_ns };
      T->txq_len++;
  }

  static uint64_t dt3_rto_for(const dt3_tx_t *T, uint8_t retx)
  {
      uint64_t r = T->rto << (retx < 5 ? retx : 5);
      return r > 8000000000ULL ? 8000000000ULL : r;
  }

  enum { BBR_STARTUP = 0, BBR_DRAIN, BBR_PROBE };

  static void dt3_on_loss(dt3_tx_t *T, uint64_t seq)
  {
      (void)seq;
      T->round_lost++;
  }

  static double dt3_bdp(const dt3_tx_t *T)
  {
      double rtt_s = (double)(T->min_rtt ? T->min_rtt : (T->have_rtt ? T->srtt : 100000000ULL)) / 1e9;
      return T->btlbw * rtt_s;
  }

  static void dt3_bbr_set_cwnd(dt3_tx_t *T)
  {
      if (T->btlbw <= 0.0) { T->cwnd = 32.0; return; }
      /* + headroom for the receiver's ACK batching (1 ACK per 16 packets) */
      double c = T->cwnd_gain * dt3_bdp(T) + 48.0;
      if (c < 64.0) c = 64.0;
      if (c > (double)DT3_WIN) c = (double)DT3_WIN;
      T->cwnd = c;
  }

  static void dt3_bbr_round(dt3_tx_t *T, uint64_t now)
  {
      T->bw_ring[T->bw_idx++ % 10u] = T->round_max_bw;
      T->round_max_bw = 0.0;
      double m = 0.0;
      for (int i = 0; i < 10; i++) if (T->bw_ring[i] > m) m = T->bw_ring[i];
      T->btlbw = m;
      /* Token-bucket policers let short bursts through, so instantaneous
       * delivery samples overestimate the rate.  Sustained heavy loss means
       * the real limit is the long-term goodput: cap at it for a while. */
      if (!T->iv_start_ns) { T->iv_start_ns = now; T->iv_start_del = T->delivered; }
      T->iv_acked += T->round_acked;
      T->iv_lost  += T->round_lost;
      if (now - T->iv_start_ns >= 50000000ULL && T->iv_acked + T->iv_lost >= 40u) {
          double gp = (double)(T->delivered - T->iv_start_del) * 1e9 / (double)(now - T->iv_start_ns);
          if (T->iv_lost * 5u > T->iv_acked + T->iv_lost && gp > 0.0) {
              T->policed_bw = (T->policed_until_ns > now && T->policed_bw > 0.0 && T->policed_bw < gp)
                            ? T->policed_bw : gp;
              T->policed_until_ns = now + 4000000000ULL;
          }
          T->iv_start_ns = now;
          T->iv_start_del = T->delivered;
          T->iv_acked = T->iv_lost = 0;
      }
      if (T->policed_until_ns > now && T->policed_bw > 0.0 && T->btlbw > T->policed_bw)
          T->btlbw = T->policed_bw;
      uint32_t tot = T->round_acked + T->round_lost;
      if (tot >= 20u && T->round_lost * 5u > tot) {          /* > 20 % lost */
          for (int i = 0; i < 10; i++) T->bw_ring[i] *= 0.85;
          T->btlbw *= 0.85;
          if (T->mode == BBR_STARTUP) T->mode = BBR_DRAIN;
      }
      T->round_acked = T->round_lost = 0;
      static const double probe_gain[8] = { 1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0 };
      switch (T->mode) {
      case BBR_STARTUP:
          if (T->btlbw >= T->full_bw * 1.25) { T->full_bw = T->btlbw; T->full_cnt = 0; }
          else if (++T->full_cnt >= 3u) T->mode = BBR_DRAIN;
          break;
      case BBR_PROBE:
          T->cycle = (T->cycle + 1u) % 8u;
          break;
      default:
          break;
      }
      if (T->mode == BBR_STARTUP)      { T->pacing_gain = 2.885; T->cwnd_gain = 2.885; }
      else if (T->mode == BBR_DRAIN)   { T->pacing_gain = 1.0 / 2.885; T->cwnd_gain = 2.885; }
      else                             { T->pacing_gain = probe_gain[T->cycle]; T->cwnd_gain = 2.0; }
      dt3_bbr_set_cwnd(T);
  }

  static void dt3_bbr_check_drain(dt3_tx_t *T)
  {
      if (T->mode == BBR_DRAIN && (double)T->inflight <= dt3_bdp(T) + 4.0) {
          T->mode = BBR_PROBE;
          T->cycle = 2u + randombytes_uniform(6);
          T->pacing_gain = 1.0;
          T->cwnd_gain = 2.0;
          dt3_bbr_set_cwnd(T);
      }
  }

  static void dt3_detect_losses(dt3_tx_t *T, uint64_t now)
  {
      uint64_t reo = T->have_rtt ? T->srtt / 4u : 2000000ULL;
      if (reo < 1000000ULL) reo = 1000000ULL;
      while (T->txq_len > 0) {
          dt3_txrec_t e = T->txq[T->txq_head];
          dt3_txslot_t *s = &T->slot[e.seq % DT3_WIN];
          if (e.seq < T->base || e.seq >= T->next || s->state != TX_FLIGHT || s->sent_ns != e.sent_ns) {
              T->txq_head = (T->txq_head + 1) % DT3_TXQ;
              T->txq_len--;
              continue;
          }
          bool lost = (e.sent_ns + reo < T->latest_acked_sent) ||
                      (now > e.sent_ns + dt3_rto_for(T, s->retx));
          if (!lost) break;
          T->txq_head = (T->txq_head + 1) % DT3_TXQ;
          T->txq_len--;
          s->state = TX_LOST;
          if (T->inflight) T->inflight--;
          if (T->lost_len < DT3_WIN * 2u) {
              T->lostq[(T->lost_head + T->lost_len) % (DT3_WIN * 2u)] = e.seq;
              T->lost_len++;
          }
          dt3_on_loss(T, e.seq);
      }
  }

  static void dt3_ack_slot(dt3_tx_t *T, uint64_t seq, uint32_t *newly, bool *new_round,
                           uint64_t now)
  {
      dt3_txslot_t *s = &T->slot[seq % DT3_WIN];
      if (s->state == TX_FLIGHT || s->state == TX_LOST) {
          if (s->state == TX_FLIGHT && T->inflight) T->inflight--;
          s->state = TX_ACKED;
          if (s->sent_ns > T->latest_acked_sent) T->latest_acked_sent = s->sent_ns;
          (*newly)++;
          T->delivered++;
          T->delivered_ns = now;
          T->first_sent_ns = s->sent_ns;
          T->round_acked++;
          /* delivery rate = packets delivered between this packet's send and
           * its ACK, over the longer of the send and ACK intervals */
          uint64_t ack_iv  = now - s->del_ns_at_send;
          uint64_t send_iv = s->sent_ns - s->first_sent_at_send;
          uint64_t iv = ack_iv > send_iv ? ack_iv : send_iv;
          if (iv > 0 && (!T->min_rtt || iv >= T->min_rtt)) {
              double rate = (double)(T->delivered - s->del_at_send) * 1e9 / (double)iv;
              if (rate > T->round_max_bw) T->round_max_bw = rate;
          }
          if (s->del_at_send >= T->next_round_del) {
              T->next_round_del = T->delivered;
              *new_round = true;
          }
      }
  }

  static void dt3_rtt_sample(dt3_link_t *L, dt3_tx_t *T, uint64_t rtt)
  {
      if (!T->have_rtt) {
          T->srtt = rtt;
          T->rttvar = rtt / 2u;
          T->have_rtt = true;
      } else {
          uint64_t d = T->srtt > rtt ? T->srtt - rtt : rtt - T->srtt;
          T->rttvar = (3u * T->rttvar + d) / 4u;
          T->srtt = (7u * T->srtt + rtt) / 8u;
      }
      uint64_t tnow = mpcp_now_ns();
      /* min RTT over a 10 s window; on expiry adopt the window's own minimum */
      if (!T->min_rtt_cand || rtt < T->min_rtt_cand) T->min_rtt_cand = rtt;
      if (!T->min_rtt || rtt <= T->min_rtt) {
          T->min_rtt = rtt;
          T->min_rtt_ns = tnow;
      } else if (tnow - T->min_rtt_ns > 10000000000ULL) {
          T->min_rtt = T->min_rtt_cand;
          T->min_rtt_ns = tnow;
          T->min_rtt_cand = 0;
      }
      uint64_t v = 4u * T->rttvar;
      if (v < 2000000ULL) v = 2000000ULL;
      T->rto = T->srtt + v;
      if (T->rto < 100000000ULL) T->rto = 100000000ULL;
      if (T->rto > 3000000000ULL) T->rto = 3000000000ULL;

      /* Tripwire: the minimum RTT of a path is its propagation delay; queueing
       * cannot lower it.  A relay/MITM re-route raises it permanently, so a
       * windowed minimum that stays far above the baseline is suspicious. */
      if (!L->cfg->tripwire) return;
      T->tw_samples++;
      if (T->tw_samples <= 64) {
          if (T->tw_base_min == 0 || rtt < T->tw_base_min) T->tw_base_min = rtt;
          return;
      }
      if (T->tw_win_min == 0 || rtt < T->tw_win_min) T->tw_win_min = rtt;
      if ((T->tw_samples % 256u) == 0) {
          uint64_t limit = T->tw_base_min * 4u + 50000000ULL;
          if (T->tw_win_min > limit) T->tw_strikes++;
          else T->tw_strikes = 0;
          T->tw_win_min = 0;
          if (T->tw_strikes >= 3) dt3_trip(L, "rtt_path_shift");
      }
  }

  static void dt3_on_ack(dt3_link_t *L, dt3_tx_t *T, const dt3_pkt_t *pk, uint64_t now)
  {
      if (pk->blen < 34) return;
      uint64_t cum     = dt3_get64(pk->body);
      uint64_t echo_ts = dt3_get64(pk->body + 8);
      uint32_t delay   = dt3_get32(pk->body + 16);
      uint64_t start   = dt3_get64(pk->body + 24);
      uint16_t nbytes  = dt3_get16(pk->body + 32);
      if (nbytes > pk->blen - 34) return;
      if (cum > T->next) cum = T->next;
      if (echo_ts && echo_ts <= now) {
          uint64_t rtt = now - echo_ts;
          uint64_t d = (uint64_t)delay * 1000ULL;
          if (rtt > d) rtt -= d;
          if (rtt > 0) dt3_rtt_sample(L, T, rtt);
      }
      uint32_t newly = 0;
      bool new_round = false;
      for (uint64_t q = T->base; q < cum; q++) dt3_ack_slot(T, q, &newly, &new_round, now);
      for (uint16_t i = 0; i < nbytes; i++) {
          uint8_t byte = pk->body[34 + i];
          if (!byte) continue;
          for (int b = 0; b < 8; b++) {
              if (!(byte & (1u << b))) continue;
              uint64_t q = start + (uint64_t)i * 8u + (uint64_t)b;
              if (q >= T->base && q < T->next) dt3_ack_slot(T, q, &newly, &new_round, now);
          }
      }
      while (T->base < T->next && T->slot[T->base % DT3_WIN].state == TX_ACKED) {
          T->slot[T->base % DT3_WIN].state = TX_FREE;
          T->base++;
      }
      if (new_round) dt3_bbr_round(T, now);
      if (newly) dt3_bbr_check_drain(T);
  }

  static int dt3_tx_slot(dt3_link_t *L, dt3_tx_t *T, uint64_t seq, uint64_t now)
  {
      dt3_txslot_t *s = &T->slot[seq % DT3_WIN];
      if (T->inflight == 0) {            /* pipe was idle: restart rate clock */
          T->delivered_ns = now;
          T->first_sent_ns = now;
      }
      s->del_at_send        = T->delivered;
      s->del_ns_at_send     = T->delivered_ns ? T->delivered_ns : now;
      s->first_sent_at_send = T->first_sent_ns ? T->first_sent_ns : now;
      (void)dt3_send(L, DT3_T_DATA, 0, seq, s->data, s->len);
      s->state = TX_FLIGHT;
      s->sent_ns = now;
      T->inflight++;
      dt3_txq_push(T, seq, now);
      T->sent_pkts++;
      if (T->ghost_ppm && randombytes_uniform(1000000u) < T->ghost_ppm) {
          uint8_t junk[DT3_BODY];
          uint16_t gl = (uint16_t)randombytes_uniform(DT3_BODY + 1u);
          randombytes_buf(junk, gl);
          uint64_t gseq;
          randombytes_buf(&gseq, sizeof(gseq));
          (void)dt3_send(L, DT3_T_GHOST, 0, gseq, junk, gl);
          T->ghost_pkts++;
      }
      return MPCP_OK;
  }

  static int dt3_send_file(dt3_link_t *L, const char *path)
  {
      const mpcp_config_t *cfg = L->cfg;
      int fd = open(path, O_RDONLY | O_CLOEXEC);
      if (fd < 0) { fprintf(stderr, "  error [file]: %s: %s\n", path, strerror(errno)); return MPCP_ERR_IO; }
      struct stat st;
      if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return MPCP_ERR_IO; }
      uint64_t fsize = (uint64_t)st.st_size;

      /* compressibility probe: first 1 MB */
      bool compress = false;
      {
          size_t pn = fsize < (1u << 20) ? (size_t)fsize : (1u << 20);
          if (pn > 0) {
              uint8_t *raw = malloc(pn), *tmp = malloc(ZSTD_compressBound(pn));
              if (raw && tmp && pread(fd, raw, pn, 0) == (ssize_t)pn) {
                  size_t c = ZSTD_compress(tmp, ZSTD_compressBound(pn), raw, pn, cfg->zstd_level);
                  compress = !ZSTD_isError(c) && (double)c / (double)pn <= 0.95;
              }
              free(raw);
              free(tmp);
          }
      }
      uint8_t fp[32];
      if (dt3_fingerprint(fd, &st, fp) != MPCP_OK) { close(fd); return MPCP_ERR_IO; }

      /* META until META_ACK (carries the receiver's resume offset) */
      uint8_t meta[DT3_BODY];
      memset(meta, 0, sizeof(meta));
      dt3_put64(meta, fsize);
      meta[8] = compress ? 1u : 0u;
      memcpy(meta + 16, fp, 32);
      const char *base = strrchr(path, '/');
      base = base ? base + 1 : path;
      size_t nl = strlen(base);
      if (nl > 255) nl = 255;
      dt3_put16(meta + 48, (uint16_t)nl);
      memcpy(meta + 50, base, nl);
      uint64_t offset = 0;
      L->locked = true;
      {
          uint64_t last = 0, t0 = mpcp_now_ns();
          bool acked = false;
          while (!acked) {
              uint64_t now = mpcp_now_ns();
              if (g_dt3_interrupted) { close(fd); return MPCP_ERR_IO; }
              if (now - t0 > 30000000000ULL) { close(fd); return MPCP_ERR_TIMEOUT; }
              if (now - last > 300000000ULL) {
                  (void)dt3_send(L, DT3_T_META, 0, 0, meta, 50 + nl);
                  last = now;
              }
              dt3_pkt_t pk;
              int r = dt3_rx(L, 50000000ULL, &pk);
              if (r < 0) { close(fd); return r; }
              if (r == 1 && pk.type == DT3_T_META_ACK && pk.blen >= 9) {
                  if (pk.body[8] != 1) {
                      fprintf(stderr, "  error: receiver rejected the file\n");
                      close(fd);
                      return MPCP_ERR_IO;
                  }
                  offset = dt3_get64(pk.body);
                  acked = true;
              } else if (r == 1 && pk.type == DT3_T_ABORT) {
                  close(fd);
                  return MPCP_ERR_IO;
              }
          }
      }
      if (offset > fsize) offset = 0;
      if (offset > 0)
          printf("  Resuming: receiver already has %.1f MB\n", (double)offset / 1048576.0);
      printf("  Compression: %s\n", compress ? "zstd" : "off (incompressible data)");

      dt3_src_t S;
      memset(&S, 0, sizeof(S));
      S.fd = fd;
      S.compress = compress;
      crypto_generichash_init(&S.hs, NULL, 0, 32);
      int rc = MPCP_OK;
      if (offset > 0) rc = dt3_hash_prefix(fd, offset, &S.hs);
      if (rc == MPCP_OK && lseek(fd, (off_t)offset, SEEK_SET) < 0) rc = MPCP_ERR_IO;
      S.icap = 1u << 18;
      S.ocap = compress ? ZSTD_CStreamOutSize() : (1u << 18);
      S.ibuf = malloc(S.icap);
      S.obuf = malloc(S.ocap);
      if (compress) {
          S.cctx = ZSTD_createCCtx();
          if (S.cctx) ZSTD_CCtx_setParameter(S.cctx, ZSTD_c_compressionLevel, cfg->zstd_level);
      }
      dt3_tx_t T;
      memset(&T, 0, sizeof(T));
      T.slot  = calloc(DT3_WIN, sizeof(dt3_txslot_t));
      T.txq   = calloc(DT3_TXQ, sizeof(dt3_txrec_t));
      T.lostq = calloc(DT3_WIN * 2u, sizeof(uint64_t));
      if (rc == MPCP_OK && (!S.ibuf || !S.obuf || (compress && !S.cctx) || !T.slot || !T.txq || !T.lostq))
          rc = MPCP_ERR_ALLOC;
      T.total    = UINT64_MAX;
      T.cwnd        = 32.0;
      T.mode        = BBR_STARTUP;
      T.pacing_gain = 2.885;
      T.cwnd_gain   = 2.885;
      T.rto      = 1000000000ULL;
      T.token_ns = mpcp_now_ns();
      T.tokens   = 8.0;
      if (cfg->rate_limit_kbps > 0)
          T.cap_pps = (double)cfg->rate_limit_kbps * 1024.0 / (double)DT3_WIRE;
      if (cfg->ghost_chunks_enabled) {
          uint32_t lo = cfg->ghost_chunk_min, hi = cfg->ghost_chunk_max;
          if (hi < lo) hi = lo;
          T.ghost_ppm = (lo + randombytes_uniform(hi - lo + 1u)) * 1000u;   /* per-mille -> ppm */
      }

      dt3_progress_t prog = { .start_ns = mpcp_now_ns(), .last_ns = 0, .tty = isatty(STDOUT_FILENO) };
      uint64_t last_progress_bytes = 0;
      while (rc == MPCP_OK) {
          uint64_t now = mpcp_now_ns();
          if (g_dt3_interrupted) {
              (void)dt3_send(L, DT3_T_ABORT, 0, 0, NULL, 0);
              rc = MPCP_ERR_IO;
              break;
          }
          dt3_pkt_t pk;
          int r;
          while ((r = dt3_rx(L, 0, &pk)) == 1) {
              if (pk.type == DT3_T_ACK) dt3_on_ack(L, &T, &pk, mpcp_now_ns());
              else if (pk.type == DT3_T_ABORT) { r = MPCP_ERR_IO; fprintf(stderr, "\n  receiver aborted the transfer\n"); break; }
          }
          if (r < 0) { rc = r; break; }
          if (L->tripped) { rc = MPCP_ERR_TRIPWIRE; break; }
          now = mpcp_now_ns();
          dt3_detect_losses(&T, now);
          if (T.total != UINT64_MAX && T.base >= T.total) break;   /* all data acknowledged */
          if (now - L->last_rx_ns > DT3_IDLE_NS) { rc = MPCP_ERR_TIMEOUT; break; }

          /* pacing: cwnd per smoothed RTT, optionally capped */
          double srtt_s = T.have_rtt ? (double)T.srtt / 1e9 : 0.05;
          if (srtt_s < 0.0002) srtt_s = 0.0002;
          double pps = T.btlbw > 0.0 ? T.pacing_gain * T.btlbw
                                     : T.pacing_gain * T.cwnd / srtt_s;
          if (T.cap_pps > 0 && pps > T.cap_pps) pps = T.cap_pps;
          if (pps < 20.0) pps = 20.0;
          T.tokens += (double)(now - T.token_ns) / 1e9 * pps;
          T.token_ns = now;
          double burst = cfg->slow_mode ? 1.0 : 16.0;
          if (T.tokens > burst) T.tokens = burst;

          bool want = false;
          while (T.tokens >= 1.0 && rc == MPCP_OK) {
              if (T.lost_len > 0 && (double)T.inflight < T.cwnd) {
                  uint64_t seq = T.lostq[T.lost_head];
                  T.lost_head = (T.lost_head + 1) % (DT3_WIN * 2u);
                  T.lost_len--;
                  dt3_txslot_t *s = &T.slot[seq % DT3_WIN];
                  if (seq < T.base || s->state != TX_LOST) continue;
                  if (++s->retx > DT3_MAX_RETX) { rc = MPCP_ERR_TIMEOUT; break; }
                  dt3_tx_slot(L, &T, seq, now);
                  T.retx_pkts++;
              } else if (T.total == UINT64_MAX && (double)T.inflight < T.cwnd &&
                         T.next - T.base < DT3_WIN) {
                  dt3_txslot_t *s = &T.slot[T.next % DT3_WIN];
                  rc = dt3_src_next(&S, s->data, &s->len);
                  if (rc != MPCP_OK) break;
                  if (s->len == 0) { T.total = T.next; break; }
                  s->retx = 0;
                  dt3_tx_slot(L, &T, T.next, now);
                  T.next++;
              } else {
                  break;
              }
              /* stealth: jittered per-packet cost (+/-30 %) breaks rate fingerprints */
              T.tokens -= cfg->slow_mode ? 0.7 + (double)randombytes_uniform(600) / 1000.0 : 1.0;
          }
          if (rc != MPCP_OK) break;
          want = (T.lost_len > 0 || T.total == UINT64_MAX) && (double)T.inflight < T.cwnd;

          if (getenv("DELTA_T_DEBUG")) {
              static uint64_t dbg_last;
              if (now - dbg_last > 1000000000ULL) {
                  dbg_last = now;
                  fprintf(stderr, "[cc] mode=%d cwnd=%.1f btlbw=%.0f minrtt=%.1fms infl=%u srtt=%.1fms rto=%.0fms base=%" PRIu64 " next=%" PRIu64 " lost=%u retx=%" PRIu64 " pps=%.0f\n",
                          T.mode, T.cwnd, T.btlbw, (double)T.min_rtt / 1e6, T.inflight, (double)T.srtt / 1e6, (double)T.rto / 1e6,
                          T.base, T.next, T.lost_len, T.retx_pkts, pps);
              }
          }
          uint64_t done_bytes = S.in_bytes + offset;
          if (done_bytes != last_progress_bytes || prog.last_ns == 0) {
              dt3_progress(&prog, "Sending  ", done_bytes, fsize, false);
              last_progress_bytes = done_bytes;
          }
          uint64_t wait = 2000000ULL;
          if (want && T.tokens < 1.0) {
              uint64_t w = (uint64_t)((1.0 - T.tokens) / pps * 1e9);
              if (w < wait) wait = w;
          }
          if (wait < 20000ULL) wait = 20000ULL;
          r = dt3_rx(L, wait, &pk);
          if (r == 1) {
              if (pk.type == DT3_T_ACK) dt3_on_ack(L, &T, &pk, mpcp_now_ns());
              else if (pk.type == DT3_T_ABORT) { rc = MPCP_ERR_IO; fprintf(stderr, "\n  receiver aborted the transfer\n"); }
          } else if (r < 0) {
              rc = r;
          }
      }

      uint8_t hash[32];
      crypto_generichash_final(&S.hs, hash, 32);
      if (rc == MPCP_OK) {
          dt3_progress(&prog, "Sending  ", fsize, fsize, true);
          /* FIN until FIN_ACK */
          uint8_t fin[48];
          dt3_put64(fin, T.total);
          dt3_put64(fin + 8, fsize);
          memcpy(fin + 16, hash, 32);
          uint64_t last = 0, t0 = mpcp_now_ns();
          rc = MPCP_ERR_TIMEOUT;
          while (mpcp_now_ns() - t0 < 30000000000ULL && !g_dt3_interrupted) {
              uint64_t now = mpcp_now_ns();
              if (now - last > 250000000ULL) {
                  (void)dt3_send(L, DT3_T_FIN, 0, T.total, fin, sizeof(fin));
                  last = now;
              }
              dt3_pkt_t pk;
              int r = dt3_rx(L, 50000000ULL, &pk);
              if (r < 0) { rc = r; break; }
              if (r == 1 && pk.type == DT3_T_FIN_ACK && pk.blen >= 1) {
                  if (pk.body[0] == DT3_FIN_OK) rc = MPCP_OK;
                  else {
                      fprintf(stderr, "  error: receiver reports %s\n",
                              pk.body[0] == DT3_FIN_HASH ? "file hash MISMATCH (corrupted / stale partial file)"
                                                         : "a write error on its side");
                      rc = MPCP_ERR_IO;
                  }
                  break;
              }
              if (r == 1 && pk.type == DT3_T_ABORT) { rc = MPCP_ERR_IO; break; }
          }
      } else {
          printf("\n");
      }
      if (rc == MPCP_OK) {
          double secs = (double)(mpcp_now_ns() - prog.start_ns) / 1e9;
          printf("  Verified: BLAKE2b-256 matches on both ends.\n");
          printf("  %" PRIu64 " packets, %" PRIu64 " retransmitted, %" PRIu64 " ghost, %.1f s\n",
                 T.sent_pkts - T.retx_pkts, T.retx_pkts, T.ghost_pkts, secs);
      }
      sodium_memzero(hash, sizeof(hash));
      if (T.slot) sodium_memzero(T.slot, DT3_WIN * sizeof(dt3_txslot_t));
      free(T.slot);
      free(T.txq);
      free(T.lostq);
      free(S.ibuf);
      free(S.obuf);
      if (S.cctx) ZSTD_freeCCtx(S.cctx);
      close(fd);
      return rc;
  }

  /* ---------------------------------------------------------------------
   * Receiver
   * --------------------------------------------------------------------- */
  typedef struct {
      int                      fd;
      bool                     compressed;
      ZSTD_DCtx               *dctx;
      uint8_t                 *obuf;
      size_t                   ocap;
      uint64_t                 written;
      bool                     frame_done;
      crypto_generichash_state hs;
  } dt3_sink_t;

  static int dt3_sink_push(dt3_sink_t *k, const uint8_t *data, size_t len)
  {
      if (!k->compressed) {
          if (dt3_write_all(k->fd, data, len) != MPCP_OK) return MPCP_ERR_IO;
          crypto_generichash_update(&k->hs, data, len);
          k->written += len;
          return MPCP_OK;
      }
      ZSTD_inBuffer in = { data, len, 0 };
      while (in.pos < in.size) {
          ZSTD_outBuffer ob = { k->obuf, k->ocap, 0 };
          size_t r = ZSTD_decompressStream(k->dctx, &ob, &in);
          if (ZSTD_isError(r)) return MPCP_ERR_PROTO;
          if (ob.pos) {
              if (dt3_write_all(k->fd, k->obuf, ob.pos) != MPCP_OK) return MPCP_ERR_IO;
              crypto_generichash_update(&k->hs, k->obuf, ob.pos);
              k->written += ob.pos;
          }
          if (r == 0) k->frame_done = true;
      }
      /* drain anything still buffered inside the decoder */
      for (;;) {
          ZSTD_outBuffer ob = { k->obuf, k->ocap, 0 };
          ZSTD_inBuffer  none = { NULL, 0, 0 };
          size_t r = ZSTD_decompressStream(k->dctx, &ob, &none);
          if (ZSTD_isError(r)) return MPCP_ERR_PROTO;
          if (ob.pos == 0) break;
          if (dt3_write_all(k->fd, k->obuf, ob.pos) != MPCP_OK) return MPCP_ERR_IO;
          crypto_generichash_update(&k->hs, k->obuf, ob.pos);
          k->written += ob.pos;
          if (r == 0) { k->frame_done = true; break; }
      }
      return MPCP_OK;
  }

  static void dt3_sanitize_name(const uint8_t *in, size_t n, char *out, size_t cap)
  {
      size_t j = 0;
      for (size_t i = 0; i < n && j + 1 < cap; i++) {
          unsigned char c = in[i];
          if (c == '/' || c == '\\' || c < 0x20 || c == 0x7F) c = '_';
          out[j++] = (char)c;
      }
      out[j] = '\0';
      while (out[0] == '.') memmove(out, out + 1, strlen(out));
      if (out[0] == '\0') snprintf(out, cap, "received.bin");
  }

  /* out_path: file to write.  If out_is_dir, the sender's file name is used
   * inside that directory.  final_path_out (optional) receives the path. */
  static int dt3_recv_file(dt3_link_t *L, const char *out_path, bool out_is_dir,
                           char *final_path_out, size_t final_cap)
  {
      L->locked = true;
      /* wait for META */
      dt3_pkt_t pk;
      uint64_t t0 = mpcp_now_ns();
      bool have_meta = false;
      uint64_t hello_last = 0;
      while (!have_meta) {
          if (g_dt3_interrupted) return MPCP_ERR_IO;
          uint64_t now = mpcp_now_ns();
          if (now - t0 > 30000000000ULL) return MPCP_ERR_TIMEOUT;
          if (!L->confirmed && now - hello_last > 200000000ULL) { dt3_send_hello(L); hello_last = now; }
          int r = dt3_rx(L, 100000000ULL, &pk);
          if (r < 0) return r;
          if (r == 1 && pk.type == DT3_T_META && pk.blen >= 50) have_meta = true;
          if (r == 1 && pk.type == DT3_T_ABORT) return MPCP_ERR_IO;
      }
      uint64_t fsize = dt3_get64(pk.body);
      bool compressed = (pk.body[8] & 1u) != 0;
      uint8_t fp[32];
      memcpy(fp, pk.body + 16, 32);
      uint16_t nl = dt3_get16(pk.body + 48);
      if (nl > pk.blen - 50) nl = (uint16_t)(pk.blen - 50);
      char name[256];
      dt3_sanitize_name(pk.body + 50, nl, name, sizeof(name));

      char path[1024];
      if (out_is_dir) snprintf(path, sizeof(path), "%s/%s", out_path, name);
      else snprintf(path, sizeof(path), "%s", out_path);
      if (final_path_out) snprintf(final_path_out, final_cap, "%s", path);
      char marker[1100];
      snprintf(marker, sizeof(marker), "%s.dtpart", path);

      char fphex[65];
      sodium_bin2hex(fphex, sizeof(fphex), fp, 32);
      uint64_t offset = 0;
      {
          FILE *mf = fopen(marker, "r");
          struct stat st;
          if (mf) {
              char line[160] = {0}, want[160];
              snprintf(want, sizeof(want), "DTRESUME3 %s %" PRIu64, fphex, fsize);
              if (fgets(line, sizeof(line), mf)) line[strcspn(line, "\n")] = '\0';
              fclose(mf);
              if (strcmp(line, want) == 0 && stat(path, &st) == 0 &&
                  (uint64_t)st.st_size <= fsize)
                  offset = (uint64_t)st.st_size;
          }
      }
      printf("  Incoming: %s (%.1f MB)%s\n", name, (double)fsize / 1048576.0,
             offset ? " - resuming partial file" : "");
      int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
      if (fd < 0) {
          fprintf(stderr, "  error [file]: %s: %s\n", path, strerror(errno));
          uint8_t nack[9] = {0};
          for (int i = 0; i < 3; i++) (void)dt3_send(L, DT3_T_META_ACK, 0, 0, nack, sizeof(nack));
          return MPCP_ERR_IO;
      }
      dt3_sink_t K;
      memset(&K, 0, sizeof(K));
      K.fd = fd;
      K.compressed = compressed;
      crypto_generichash_init(&K.hs, NULL, 0, 32);
      int rc = MPCP_OK;
      if (offset > 0 && dt3_hash_prefix(fd, offset, &K.hs) != MPCP_OK) offset = 0;
      if (offset == 0) crypto_generichash_init(&K.hs, NULL, 0, 32);
      if (ftruncate(fd, (off_t)offset) != 0 || lseek(fd, (off_t)offset, SEEK_SET) < 0) {
          close(fd);
          return MPCP_ERR_IO;
      }
      K.written = offset;
      {
          FILE *mf = fopen(marker, "w");
          if (mf) { fprintf(mf, "DTRESUME3 %s %" PRIu64 "\n", fphex, fsize); fclose(mf); }
      }
      if (compressed) {
          K.dctx = ZSTD_createDCtx();
          K.ocap = ZSTD_DStreamOutSize();
          K.obuf = malloc(K.ocap);
          if (!K.dctx || !K.obuf) rc = MPCP_ERR_ALLOC;
      }
      uint8_t meta_ack[9];
      dt3_put64(meta_ack, offset);
      meta_ack[8] = 1;
      (void)dt3_send(L, DT3_T_META_ACK, 0, 0, meta_ack, sizeof(meta_ack));

      typedef struct { uint16_t len; uint8_t data[DT3_BODY]; } rslot_t;
      rslot_t *ring = calloc(DT3_WIN, sizeof(rslot_t));
      uint8_t *bits = calloc(DT3_WIN / 8u, 1);
      if (!ring || !bits) rc = MPCP_ERR_ALLOC;

      uint64_t cum = 0, highest = 0;
      uint32_t pending = 0;
      bool need_ack = false;
      uint64_t first_pending_ns = 0, echo_ts = 0, echo_rx_ns = 0;
      uint64_t total = UINT64_MAX;
      uint8_t  fin_status = 0;
      uint64_t linger_until = 0;
      uint8_t  want_hash[32];
      dt3_progress_t prog = { .start_ns = mpcp_now_ns(), .last_ns = 0, .tty = isatty(STDOUT_FILENO) };

      while (rc == MPCP_OK) {
          uint64_t now = mpcp_now_ns();
          if (g_dt3_interrupted) {
              (void)dt3_send(L, DT3_T_ABORT, 0, 0, NULL, 0);
              rc = MPCP_ERR_IO;
              break;
          }
          if (fin_status && now > linger_until) break;
          if (!fin_status && now - L->last_rx_ns > DT3_IDLE_NS) { rc = MPCP_ERR_TIMEOUT; break; }
          uint64_t wait = 100000000ULL;
          if (pending) {
              uint64_t due = first_pending_ns + 5000000ULL;
              wait = due > now ? due - now : 0;
              if (wait < 20000ULL) wait = 20000ULL;
          }
          int r = dt3_rx(L, wait, &pk);
          if (r < 0) { rc = r; break; }
          now = mpcp_now_ns();
          if (r == 1) {
              switch (pk.type) {
              case DT3_T_META:
                  (void)dt3_send(L, DT3_T_META_ACK, 0, 0, meta_ack, sizeof(meta_ack));
                  break;
              case DT3_T_DATA: {
                  uint64_t seq = pk.seq;
                  echo_ts = pk.ts;
                  echo_rx_ns = now;
                  if (!pending) first_pending_ns = now;
                  pending++;
                  if (seq < cum) { need_ack = true; break; }
                  if (seq >= cum + DT3_WIN || seq >= total) break;
                  uint32_t idx = (uint32_t)(seq % DT3_WIN);
                  if (!(bits[idx >> 3] & (1u << (idx & 7u)))) {
                      bits[idx >> 3] |= (uint8_t)(1u << (idx & 7u));
                      ring[idx].len = pk.blen;
                      memcpy(ring[idx].data, pk.body, pk.blen);
                  }
                  if (seq + 1 > highest) highest = seq + 1;
                  if (seq != cum) need_ack = true;      /* gap -> report quickly */
                  for (;;) {
                      uint32_t ci = (uint32_t)(cum % DT3_WIN);
                      if (!(bits[ci >> 3] & (1u << (ci & 7u)))) break;
                      rc = dt3_sink_push(&K, ring[ci].data, ring[ci].len);
                      if (rc != MPCP_OK) break;
                      bits[ci >> 3] &= (uint8_t)~(1u << (ci & 7u));
                      cum++;
                  }
                  if (rc == MPCP_ERR_PROTO)
                      fprintf(stderr, "\n  error: decompression failed (stream corrupt)\n");
                  break;
              }
              case DT3_T_FIN:
                  if (pk.blen >= 48) {
                      total = dt3_get64(pk.body);
                      memcpy(want_hash, pk.body + 16, 32);
                  }
                  if (!fin_status && total != UINT64_MAX && cum >= total) {
                      uint8_t got_hash[32];
                      crypto_generichash_final(&K.hs, got_hash, 32);
                      if (compressed && !K.frame_done) fin_status = DT3_FIN_IO;
                      else if (K.written != fsize ||
                               sodium_memcmp(got_hash, want_hash, 32) != 0) fin_status = DT3_FIN_HASH;
                      else fin_status = DT3_FIN_OK;
                      if (fsync(fd) != 0 && fin_status == DT3_FIN_OK) fin_status = DT3_FIN_IO;
                      sodium_memzero(got_hash, 32);
                      dt3_progress(&prog, "Receiving", K.written, fsize, true);
                  }
                  if (fin_status) {
                      uint8_t fa[9];
                      fa[0] = fin_status;
                      dt3_put64(fa + 1, K.written);
                      (void)dt3_send(L, DT3_T_FIN_ACK, 0, 0, fa, sizeof(fa));
                      linger_until = now + 1500000000ULL;   /* re-ack lost FIN_ACKs */
                  } else {
                      need_ack = true;
                  }
                  break;
              case DT3_T_ABORT:
                  fprintf(stderr, "\n  sender aborted the transfer\n");
                  rc = MPCP_ERR_IO;
                  break;
              default:
                  break;   /* ghosts and unknown types are dropped silently */
              }
          }
          if (rc != MPCP_OK) break;
          if (pending && (need_ack || pending >= 16 || now - first_pending_ns >= 5000000ULL)) {
              uint8_t ack[DT3_BODY];
              uint64_t start = cum & ~(uint64_t)7;
              uint64_t span = highest > start ? highest - start : 0;
              if (span > DT3_WIN - 8u) span = DT3_WIN - 8u;
              uint16_t nbytes = (uint16_t)((span + 7u) / 8u);
              dt3_put64(ack, cum);
              dt3_put64(ack + 8, echo_ts);
              uint64_t held = (now - echo_rx_ns) / 1000ULL;
              dt3_put32(ack + 16, held > 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)held);
              dt3_put32(ack + 20, 0);
              dt3_put64(ack + 24, start);
              dt3_put16(ack + 32, nbytes);
              uint32_t sb = (uint32_t)((start % DT3_WIN) / 8u);
              for (uint16_t i = 0; i < nbytes; i++)
                  ack[34 + i] = bits[(sb + i) % (DT3_WIN / 8u)];
              (void)dt3_send(L, DT3_T_ACK, 0, 0, ack, 34u + nbytes);
              pending = 0;
              need_ack = false;
          }
          if (!fin_status) dt3_progress(&prog, "Receiving", K.written, fsize, false);
      }
      if (!fin_status && rc != MPCP_OK) printf("\n");
      if (rc == MPCP_OK && fin_status != DT3_FIN_OK) {
          fprintf(stderr, "  error: %s\n", fin_status == DT3_FIN_HASH
                  ? "file hash MISMATCH - output is corrupt; delete it and transfer again"
                  : "could not finish writing the file");
          rc = fin_status == DT3_FIN_HASH ? MPCP_ERR_CRYPTO : MPCP_ERR_IO;
      }
      if (rc == MPCP_OK) {
          unlink(marker);
          printf("  Verified: BLAKE2b-256 matches the sender's file.\n");
      } else if (fin_status == DT3_FIN_HASH) {
          unlink(marker);   /* do not resume from a corrupt prefix */
      }
      if (ring) sodium_memzero(ring, DT3_WIN * sizeof(rslot_t));
      free(ring);
      free(bits);
      free(K.obuf);
      if (K.dctx) ZSTD_freeDCtx(K.dctx);
      close(fd);
      return rc;
  }

  /* ---------------------------------------------------------------------
   * Session driver used by the interactive CLI, listen mode and self-test
   * --------------------------------------------------------------------- */
  static int dt3_parse_peer(const char *in, uint16_t default_port, struct sockaddr_in *out)
  {
      char host[256];
      snprintf(host, sizeof(host), "%s", in);
      uint16_t port = default_port;
      char *colon = strrchr(host, ':');
      if (colon) {
          *colon = '\0';
          long p = strtol(colon + 1, NULL, 10);
          if (p <= 0 || p > 65535) return -1;
          port = (uint16_t)p;
      }
      memset(out, 0, sizeof(*out));
      out->sin_family = AF_INET;
      out->sin_port = htons(port);
      if (inet_pton(AF_INET, host, &out->sin_addr) == 1) return 0;
      struct addrinfo hints, *res = NULL;
      memset(&hints, 0, sizeof(hints));
      hints.ai_family = AF_INET;
      hints.ai_socktype = SOCK_DGRAM;
      if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
      out->sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
      freeaddrinfo(res);
      return 0;
  }

  static void dt3_sigint_install(struct sigaction *old)
  {
      struct sigaction sa;
      memset(&sa, 0, sizeof(sa));
      sa.sa_handler = dt3_on_sigint;
      sigemptyset(&sa.sa_mask);
      g_dt3_interrupted = 0;
      sigaction(SIGINT, &sa, old);
  }

  static void dt3_sigint_restore(const struct sigaction *old)
  {
      sigaction(SIGINT, old, NULL);
  }

  /* ---------------------------------------------------------------------
   * Loopback self-test / benchmark for the v3 link (two sockets, two threads)
   * --------------------------------------------------------------------- */
  typedef struct {
      mpcp_config_t      cfg;
      bool               is_sender;
      const char        *path;
      uint16_t           port;        /* receiver: bound port (0 = ephemeral) */
      struct sockaddr_in peer;        /* sender: receiver address            */
      uint32_t           loss_ppm;
      int                rc;
      pthread_mutex_t   *mu;
      pthread_cond_t    *cv;
      uint16_t          *ready_port;
  } dt3_lb_arg_t;

  static void *dt3_lb_thread(void *arg)
  {
      dt3_lb_arg_t *a = arg;
      dt3_link_t L;
      a->rc = dt3_link_open(&L, &a->cfg, a->is_sender, a->is_sender ? 0 : a->port);
      if (!a->is_sender) {
          pthread_mutex_lock(a->mu);
          *a->ready_port = (a->rc == MPCP_OK) ? L.local_port : 1;
          pthread_cond_broadcast(a->cv);
          pthread_mutex_unlock(a->mu);
      }
      if (a->rc != MPCP_OK) return NULL;
      L.loss_ppm = a->loss_ppm;
      if (a->is_sender) { L.peer = a->peer; L.peer_known = true; }
      a->rc = dt3_handshake(&L, 8);
      if (a->rc == MPCP_OK)
          a->rc = a->is_sender ? dt3_send_file(&L, a->path)
                               : dt3_recv_file(&L, a->path, false, NULL, 0);
      dt3_link_close(&L);
      return NULL;
  }

  static int dt3_loopback(const char *src, const char *dst, const char *psk_s,
                          const char *psk_r, uint32_t loss_ppm, double *secs)
  {
      pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
      pthread_cond_t  cv = PTHREAD_COND_INITIALIZER;
      uint16_t ready = 0;
      dt3_lb_arg_t s, r;
      memset(&s, 0, sizeof(s));
      memset(&r, 0, sizeof(r));
      mpcp_config_defaults(&s.cfg);
      mpcp_profile_default(&s.cfg);
      s.cfg.nat_mode = MPCP_NAT_DIRECT;
      s.cfg.tripwire = false;
      r.cfg = s.cfg;
      snprintf(s.cfg.psk, sizeof(s.cfg.psk), "%s", psk_s);
      s.cfg.psk_len = strlen(s.cfg.psk);
      snprintf(r.cfg.psk, sizeof(r.cfg.psk), "%s", psk_r);
      r.cfg.psk_len = strlen(r.cfg.psk);
      s.is_sender = true;  s.path = src; s.loss_ppm = loss_ppm;
      r.is_sender = false; r.path = dst; r.loss_ppm = loss_ppm;
      r.mu = &mu; r.cv = &cv; r.ready_port = &ready;
      unlink(dst);
      char marker[600];
      snprintf(marker, sizeof(marker), "%s.dtpart", dst);
      unlink(marker);
      uint64_t t0 = mpcp_now_ns();
      pthread_t tr, ts;
      pthread_create(&tr, NULL, dt3_lb_thread, &r);
      pthread_mutex_lock(&mu);
      while (ready == 0) pthread_cond_wait(&cv, &mu);
      pthread_mutex_unlock(&mu);
      s.peer.sin_family = AF_INET;
      s.peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      s.peer.sin_port = htons(ready);
      pthread_create(&ts, NULL, dt3_lb_thread, &s);
      pthread_join(ts, NULL);
      pthread_join(tr, NULL);
      if (secs) *secs = (double)(mpcp_now_ns() - t0) / 1e9;
      sodium_memzero(s.cfg.psk, sizeof(s.cfg.psk));
      sodium_memzero(r.cfg.psk, sizeof(r.cfg.psk));
      if (s.rc != MPCP_OK || r.rc != MPCP_OK) return s.rc != MPCP_OK ? s.rc : r.rc;
      return MPCP_OK;
  }

  static bool dt3_files_equal(const char *a, const char *b)
  {
      FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
      bool ok = fa && fb;
      uint8_t ba[65536], bb[65536];
      while (ok) {
          size_t na = fread(ba, 1, sizeof(ba), fa);
          size_t nb = fread(bb, 1, sizeof(bb), fb);
          if (na != nb || memcmp(ba, bb, na) != 0) ok = false;
          if (na == 0) break;
      }
      if (fa) fclose(fa);
      if (fb) fclose(fb);
      return ok;
  }

  static int dt3_make_file(const char *path, size_t size, bool compressible)
  {
      FILE *f = fopen(path, "wb");
      if (!f) return -1;
      uint8_t buf[65536];
      for (size_t done = 0; done < size; ) {
          size_t k = size - done < sizeof(buf) ? size - done : sizeof(buf);
          if (compressible) {
              for (size_t i = 0; i < k; i++) buf[i] = (uint8_t)("delta-t "[(done + i) % 8] ^ ((done + i) >> 12));
          } else {
              randombytes_buf(buf, k);
          }
          fwrite(buf, 1, k, f);
          done += k;
      }
      fclose(f);
      return 0;
  }

  static int run_bench(void)
  {
      banner("Benchmark");
      char src[] = "/tmp/delta_t_bench_src.bin", dst[] = "/tmp/delta_t_bench_dst.bin";
      size_t sz = 64u * 1024u * 1024u;
      printf("  Loopback, 64 MB random data, full crypto + ARQ path\n");
      if (dt3_make_file(src, sz, false) != 0) { fprintf(stderr, "  cannot create %s\n", src); return 1; }
      double secs = 0;
      int rc = dt3_loopback(src, dst, "bench-coral-tandem-velvet-sunrise",
                            "bench-coral-tandem-velvet-sunrise", 0, &secs);
      bool ok = rc == MPCP_OK && dt3_files_equal(src, dst);
      printf("\n  Transfer time : %.2f s (incl. Argon2id + handshake)\n", secs);
      printf("  Throughput    : %.1f MB/s\n", (double)sz / 1048576.0 / secs);
      printf("  Integrity     : %s\n\n", ok ? "PASS" : "FAIL");
      remove(src);
      remove(dst);
      return ok ? 0 : 1;
  }

  static int run_selftest(void)
  {
      printf("\nDelta-T v3 link self-test (loopback)\n");
      printf("====================================\n");
      char src[] = "/tmp/delta_t_selftest_src.bin", dst[] = "/tmp/delta_t_selftest_dst.bin";
      const char *psk = "selftest-coral-velvet-sunrise-atlas";
      int fails = 0;
      struct { const char *name; size_t size; bool comp; uint32_t loss; } cases[] = {
          { "6 MB compressible, clean link",       6u << 20, true,  0     },
          { "6 MB random, clean link",              6u << 20, false, 0     },
          { "6 MB random, 5% packet loss each way", 6u << 20, false, 50000 },
          { "1 byte file",                          1u,       false, 0     },
      };
      for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
          dt3_make_file(src, cases[i].size, cases[i].comp);
          double secs = 0;
          int rc = dt3_loopback(src, dst, psk, psk, cases[i].loss, &secs);
          bool ok = rc == MPCP_OK && dt3_files_equal(src, dst);
          printf("  [%s] %s (%.2f s)\n", ok ? "PASS" : "FAIL", cases[i].name, secs);
          if (!ok) fails++;
      }
      {
          dt3_make_file(src, 4096, false);
          int rc = dt3_loopback(src, dst, psk, "wrong-coral-velvet-sunrise-atlas", 0, NULL);
          bool ok = rc == MPCP_ERR_TIMEOUT;
          printf("  [%s] wrong PSK is rejected (no session)\n", ok ? "PASS" : "FAIL");
          if (!ok) fails++;
      }
      remove(src);
      remove(dst);
      printf("  Selftest %s\n\n", fails ? "FAILED" : "PASSED");
      return fails ? 1 : 0;
  }
  /* ---------------------------------------------------------------------
   * Unit tests (--test): v3 link building blocks
   * --------------------------------------------------------------------- */
  static int ut_run = 0, ut_fail = 0;
  #define UT(name, expr) do {                                           \
      ut_run++;                                                         \
      if (expr) printf("  [PASS] %s\n", name);                          \
      else { ut_fail++; printf("  [FAIL] %s  (%s)\n", name, #expr); }   \
  } while (0)

  static void ut_cfg(mpcp_config_t *c, const char *psk)
  {
      mpcp_config_defaults(c);
      mpcp_profile_default(c);
      c->nat_mode = MPCP_NAT_DIRECT;
      snprintf(c->psk, sizeof(c->psk), "%s", psk);
      c->psk_len = strlen(c->psk);
  }

  static void ut_psk(void)
  {
      mpcp_config_t c;
      mpcp_config_defaults(&c);
      const struct { const char *psk; int want; const char *name; } v[] = {
          { "hello",                       MPCP_ERR_ENTROPY, "PSK: rejects 'hello'" },
          { "coral-tandem-velvet",         MPCP_ERR_ENTROPY, "PSK: rejects 3 words" },
          { "coral-tandem-velvet-sunrise", MPCP_OK,          "PSK: accepts 4 words" },
          { "",                            MPCP_ERR_ENTROPY, "PSK: rejects empty" },
      };
      for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
          snprintf(c.psk, sizeof(c.psk), "%s", v[i].psk);
          c.psk_len = strlen(c.psk);
          UT(v[i].name, mpcp_config_check_psk(&c) == v[i].want);
      }
      char g[256];
      UT("PSK: generator works", mpcp_generate_psk(g, sizeof(g)) == MPCP_OK);
      snprintf(c.psk, sizeof(c.psk), "%s", g);
      c.psk_len = strlen(c.psk);
      UT("PSK: generated PSK accepted", mpcp_config_check_psk(&c) == MPCP_OK);
  }

  static void ut_profiles(void)
  {
      mpcp_config_t c;
      mpcp_config_defaults(&c);
      mpcp_profile_default(&c);
      UT("profile default: PSK auth, no rate cap", c.auth_mode == MPCP_AUTH_PSK && c.rate_limit_kbps == 0);
      mpcp_config_defaults(&c);
      mpcp_profile_stealth(&c);
      UT("profile stealth: Ed25519 + jittered rate cap",
         c.auth_mode == MPCP_AUTH_ED25519 && c.slow_mode && c.rate_limit_kbps > 0);
      UT("profile stealth: more ghosts", c.ghost_chunks_enabled && c.ghost_chunk_min >= 10);
      mpcp_config_defaults(&c);
      mpcp_profile_lan(&c);
      UT("profile lan: no internet discovery", c.nat_mode == MPCP_NAT_DIRECT);
      mpcp_config_defaults(&c);
      mpcp_profile_fast(&c);
      UT("profile fast: fewer ghosts", c.ghost_chunk_max <= 5 && c.nat_mode == MPCP_NAT_AUTO);
  }

  static void ut_helpers(void)
  {
      struct sockaddr_in a;
      UT("peer: IP uses default port",
         dt3_parse_peer("192.0.2.7", 10000, &a) == 0 && ntohs(a.sin_port) == 10000);
      UT("peer: IP:port", dt3_parse_peer("192.0.2.7:4242", 10000, &a) == 0 && ntohs(a.sin_port) == 4242);
      UT("peer: bad port rejected", dt3_parse_peer("192.0.2.7:99999", 10000, &a) != 0);
      char n[64];
      dt3_sanitize_name((const uint8_t *)"../../etc/passwd", 16, n, sizeof(n));
      UT("name: no path traversal", strchr(n, '/') == NULL && n[0] != '.');
      dt3_sanitize_name((const uint8_t *)"..", 2, n, sizeof(n));
      UT("name: '..' becomes safe default", strcmp(n, "received.bin") == 0);
      uint8_t b[8];
      dt3_put64(b, 0x0123456789ABCDEFULL);
      UT("le64 round-trip", dt3_get64(b) == 0x0123456789ABCDEFULL);
  }

  /* zstd stream: source -> packets -> sink, byte-exact and hash-equal */
  static void ut_stream(bool compress)
  {
      char src[] = "/tmp/delta_t_ut_src.bin", dst[] = "/tmp/delta_t_ut_dst.bin";
      dt3_make_file(src, 3u * 1024u * 1024u + 77u, compress);
      dt3_src_t S;
      memset(&S, 0, sizeof(S));
      S.fd = open(src, O_RDONLY);
      S.compress = compress;
      S.icap = 1u << 18;
      S.ocap = compress ? ZSTD_CStreamOutSize() : (1u << 18);
      S.ibuf = malloc(S.icap);
      S.obuf = malloc(S.ocap);
      if (compress) S.cctx = ZSTD_createCCtx();
      crypto_generichash_init(&S.hs, NULL, 0, 32);
      dt3_sink_t K;
      memset(&K, 0, sizeof(K));
      K.fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0600);
      K.compressed = compress;
      if (compress) { K.dctx = ZSTD_createDCtx(); K.ocap = ZSTD_DStreamOutSize(); K.obuf = malloc(K.ocap); }
      crypto_generichash_init(&K.hs, NULL, 0, 32);
      uint8_t pkt[DT3_BODY];
      uint16_t len;
      uint64_t packets = 0;
      bool ok = S.fd >= 0 && K.fd >= 0;
      while (ok && dt3_src_next(&S, pkt, &len) == MPCP_OK && len > 0) {
          ok = dt3_sink_push(&K, pkt, len) == MPCP_OK;
          packets++;
      }
      uint8_t h1[32], h2[32];
      crypto_generichash_final(&S.hs, h1, 32);
      crypto_generichash_final(&K.hs, h2, 32);
      close(S.fd);
      close(K.fd);
      ok = ok && dt3_files_equal(src, dst) && memcmp(h1, h2, 32) == 0;
      if (compress) ok = ok && K.frame_done && packets < 3u * 1024u * 1024u / DT3_BODY;
      UT(compress ? "stream: zstd source->sink exact, hashes match, compressed"
                  : "stream: raw source->sink exact, hashes match", ok);
      free(S.ibuf); free(S.obuf); free(K.obuf);
      if (S.cctx) ZSTD_freeCCtx(S.cctx);
      if (K.dctx) ZSTD_freeDCtx(K.dctx);
      remove(src);
      remove(dst);
  }

  static uint16_t ut_port(int fd)
  {
      struct sockaddr_in a;
      socklen_t l = sizeof(a);
      getsockname(fd, (struct sockaddr *)&a, &l);
      return ntohs(a.sin_port);
  }

  static ssize_t ut_raw_recv(int fd, uint8_t *buf, size_t cap, int ms)
  {
      struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
      if (poll(&p, 1, ms) <= 0) return -1;
      return recv(fd, buf, cap, 0);
  }

  /* Two links on loopback, keys negotiated by hand (no threads). */
  static void ut_link(void)
  {
      mpcp_config_t cs, cr;
      ut_cfg(&cs, "unit-coral-velvet-sunrise-atlas");
      ut_cfg(&cr, "unit-coral-velvet-sunrise-atlas");
      cs.tripwire = cr.tripwire = true;
      dt3_link_t S, R;
      if (dt3_link_open(&S, &cs, true, 0) != MPCP_OK || dt3_link_open(&R, &cr, false, 0) != MPCP_OK) {
          UT("link: open", false);
          return;
      }
      UT("link: boot keys are per-direction (S.tx == R.rx, S.tx != S.rx)",
         memcmp(S.sec->boot_tx, R.sec->boot_rx, 32) == 0 &&
         memcmp(S.sec->boot_tx, S.sec->boot_rx, 32) != 0);
      struct sockaddr_in lo;
      memset(&lo, 0, sizeof(lo));
      lo.sin_family = AF_INET;
      lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      S.peer = lo; S.peer.sin_port = htons(R.local_port); S.peer_known = true;

      /* HELLO exchange through real sockets */
      dt3_pkt_t pk;
      dt3_send_hello(&S);
      (void)dt3_rx(&R, 500000000ULL, &pk);           /* R processes HELLO, replies */
      UT("handshake: receiver derived keys and learned peer", R.have_keys && R.peer_known);
      (void)dt3_rx(&S, 500000000ULL, &pk);           /* S processes reply */
      UT("handshake: sender derived keys, confirmed", S.have_keys && S.confirmed);
      UT("handshake: session keys match crosswise",
         memcmp(S.sec->sess_tx, R.sec->sess_rx, 32) == 0 &&
         memcmp(S.sec->sess_rx, R.sec->sess_tx, 32) == 0 &&
         memcmp(S.sec->sess_tx, S.sec->sess_rx, 32) != 0);
      UT("handshake: session keys differ from boot keys",
         memcmp(S.sec->sess_tx, S.sec->boot_tx, 32) != 0);

      /* wire format: every packet type is exactly DT3_WIRE bytes, no plaintext */
      int spy = socket(AF_INET, SOCK_DGRAM, 0);
      struct sockaddr_in sb = lo;
      sb.sin_port = 0;
      bind(spy, (struct sockaddr *)&sb, sizeof(sb));
      struct sockaddr_in keep = S.peer;
      S.peer.sin_port = htons(ut_port(spy));
      const char marker[] = "PLAINTEXT-MARKER-0123456789";
      uint8_t w[2048];
      bool sizes_ok = true, leak = false;
      uint8_t types[] = { DT3_T_DATA, DT3_T_GHOST, DT3_T_ACK, DT3_T_FIN };
      for (size_t i = 0; i < sizeof(types); i++) {
          dt3_send(&S, types[i], 0, 7, marker, sizeof(marker));
          ssize_t n = ut_raw_recv(spy, w, sizeof(w), 500);
          if (n != (ssize_t)DT3_WIRE) sizes_ok = false;
          if (n > 0 && memmem(w, (size_t)n, marker, 8)) leak = true;
      }
      dt3_send(&S, DT3_T_ACK, 0, 0, NULL, 0);
      sizes_ok = sizes_ok && ut_raw_recv(spy, w, sizeof(w), 500) == (ssize_t)DT3_WIRE;
      dt3_send_hello(&S);
      sizes_ok = sizes_ok && ut_raw_recv(spy, w, sizeof(w), 500) == (ssize_t)DT3_WIRE;
      UT("wire: data/ghost/ack/fin/hello/empty all exactly 1280 bytes", sizes_ok);
      UT("wire: no plaintext on the wire", !leak);
      S.peer = keep;

      /* authentic delivery, then tamper + reflection rejection */
      for (int i = 0; i < 4; i++) (void)dt3_rx(&R, 50000000ULL, &pk);   /* drain queued HELLOs */
      dt3_send(&S, DT3_T_DATA, 0, 42, marker, sizeof(marker));
      int r = dt3_rx(&R, 500000000ULL, &pk);
      UT("wire: genuine packet decrypts with seq + body intact",
         r == 1 && pk.type == DT3_T_DATA && pk.seq == 42 && memcmp(pk.body, marker, sizeof(marker)) == 0);
      S.peer.sin_port = htons(ut_port(spy));
      dt3_send(&S, DT3_T_DATA, 0, 43, marker, sizeof(marker));
      ssize_t n = ut_raw_recv(spy, w, sizeof(w), 500);
      S.peer = keep;
      struct sockaddr_in to_r = lo, to_s = lo;
      to_r.sin_port = htons(R.local_port);
      to_s.sin_port = htons(S.local_port);
      w[100] ^= 0x01;
      sendto(spy, w, (size_t)n, 0, (struct sockaddr *)&to_r, sizeof(to_r));
      uint32_t noise0 = R.noise;
      r = dt3_rx(&R, 500000000ULL, &pk);
      UT("wire: 1 flipped bit -> packet rejected", r == 0 && R.noise == noise0 + 1);
      w[100] ^= 0x01;
      sendto(spy, w, (size_t)n, 0, (struct sockaddr *)&to_s, sizeof(to_s));
      noise0 = S.noise;
      r = dt3_rx(&S, 500000000ULL, &pk);
      UT("wire: own packet reflected back -> rejected (direction keys)", r == 0 && S.noise == noise0 + 1);

      /* tripwire: forged-packet flood from the peer's address wipes keys */
      R.locked = true;
      R.peer = to_s;                           /* the "peer" is S's socket */
      uint8_t junk[DT3_WIRE];
      int tr = 0;
      for (int i = 0; i < 80 && tr == 0; i++) {
          randombytes_buf(junk, sizeof(junk));
          sendto(S.fd, junk, sizeof(junk), 0, (struct sockaddr *)&to_r, sizeof(to_r));
          tr = dt3_rx(&R, 500000000ULL, &pk);
          if (tr > 0) tr = 0;
      }
      uint8_t zero[32] = {0};
      UT("tripwire: forged-packet flood aborts session", tr == MPCP_ERR_TRIPWIRE && R.tripped);
      UT("tripwire: session keys wiped", memcmp(R.sec->sess_rx, zero, 32) == 0 && !R.have_keys);
      close(spy);
      dt3_link_close(&S);
      dt3_link_close(&R);

      /* role clash: two senders never agree */
      mpcp_config_t c2;
      ut_cfg(&c2, "unit-coral-velvet-sunrise-atlas");
      dt3_link_t A, B;
      dt3_link_open(&A, &c2, true, 0);
      dt3_link_open(&B, &c2, true, 0);
      A.peer = lo; A.peer.sin_port = htons(B.local_port); A.peer_known = true;
      dt3_send_hello(&A);
      (void)dt3_rx(&B, 500000000ULL, &pk);
      UT("handshake: same role on both ends is refused", !B.have_keys);
      dt3_link_close(&A);
      dt3_link_close(&B);
  }

  static int main_test(void)
  {
      printf("\nDelta-T v3 unit tests\n=====================\n");
      ut_run = ut_fail = 0;
      ut_psk();
      ut_profiles();
      ut_helpers();
      ut_stream(true);
      ut_stream(false);
      ut_link();
      printf("\nResults: %d/%d passed%s\n", ut_run - ut_fail, ut_run, ut_fail ? "  <-- FAILURES" : "");
      return ut_fail ? 1 : 0;
  }

  /* Ask for the peer's address (IP, IP:port, hostname or contact alias).
   * Returns 1 = address set, 0 = left empty (only when optional), -1 = EOF. */
  static int dt3_prompt_peer(struct sockaddr_in *out, bool optional, uint16_t default_port,
                             bool offer_save)
  {
      for (;;) {
          char buf[256];
          if (contact_count > 0) {
              printf("  Contacts: ");
              for (int i = 0; i < contact_count; i++)
                  printf("%s%s", contacts[i].alias, i < contact_count - 1 ? ", " : "\n");
          }
          if (read_line(optional ? "  Peer address [Enter = just listen]: "
                                 : "  Peer address (IP or IP:port): ", buf, sizeof(buf)) != 0)
              return -1;
          if (buf[0] == '\0') {
              if (optional) return 0;
              continue;
          }
          mpcp_contact_t *c = contact_find(buf);
          char spec[300];
          if (c) snprintf(spec, sizeof(spec), "%s:%u", c->ip, c->port);
          else snprintf(spec, sizeof(spec), "%s", buf);
          if (dt3_parse_peer(spec, default_port, out) != 0) {
              fprintf(stderr, "  error [peer address]: cannot parse/resolve '%s'\n", buf);
              continue;
          }
          uint32_t ip = ntohl(out->sin_addr.s_addr);
          if ((ip >> 28) == 0xE || ip == 0xFFFFFFFFu || ip == 0) {
              fprintf(stderr, "  error [peer address]: not a unicast address\n");
              continue;
          }
          char ips[INET_ADDRSTRLEN];
          inet_ntop(AF_INET, &out->sin_addr, ips, sizeof(ips));
          if (c) printf("  -> peer %s:%u  (contact %s)\n", ips, ntohs(out->sin_port), c->alias);
          else   printf("  -> peer %s:%u\n", ips, ntohs(out->sin_port));
          if (!c && offer_save && contact_count < MAX_CONTACTS &&
              ask_yn("  Save this peer as a contact?", false)) {
              mpcp_contact_t *nc = &contacts[contact_count];
              memset(nc, 0, sizeof(*nc));
              read_line("  Alias: ", nc->alias, ALIAS_LEN);
              if (nc->alias[0] != '\0') {
                  snprintf(nc->ip, sizeof(nc->ip), "%s", ips);
                  nc->port = ntohs(out->sin_port);
                  contact_count++;
                  contacts_save();
                  printf("  -> saved as '%s'\n", nc->alias);
              }
          }
          return 1;
      }
  }

  typedef struct {
      bool             is_sender;
      const char      *path;          /* file to send / output path or dir   */
      bool             path_is_dir;
      bool             have_peer;
      struct sockaddr_in peer;
      uint16_t         local_port;
      uint32_t         handshake_timeout_s;
      bool             confirm_peer;  /* listen mode: ask before receiving   */
      bool             quiet_addr;    /* self-test: skip address discovery   */
      char             saved_path[1024];
  } dt3_session_opts_t;

  /* One complete session: socket, discovery, hole punching, transfer. */
  static int dt3_run_session(const mpcp_config_t *cfg, dt3_session_opts_t *o)
  {
      dt3_link_t L;
      int rc = dt3_link_open(&L, cfg, o->is_sender, o->local_port);
      if (rc != MPCP_OK) return rc;
      dt3_upnp_t upnp;
      memset(&upnp, 0, sizeof(upnp));
      if (!o->quiet_addr) {
          printf("  Local UDP port: %u\n", L.local_port);
          dt3_print_addresses(&L, &upnp);
          fw_maybe_open(L.local_port, 1);
      }
      if (o->have_peer) {
          L.peer = o->peer;
          L.peer_known = true;
      }
      if (!o->quiet_addr) {
          banner("Connecting");
          if (L.peer_known)
              printf("  Punching through to the peer (HELLO every 200 ms)%s...\n",
                     o->handshake_timeout_s ? "" : " - Ctrl-C to stop");
          else
              printf("  Waiting for the peer to reach this port - Ctrl-C to stop...\n");
          fflush(stdout);
      }
      rc = dt3_handshake(&L, o->handshake_timeout_s);
      if (rc == MPCP_OK) {
          char ips[INET_ADDRSTRLEN];
          inet_ntop(AF_INET, &L.peer.sin_addr, ips, sizeof(ips));
          if (!o->quiet_addr) {
              if (g_ui_colour)
                  printf("  %s" GLYPH_LOCK " Secure channel with %s:%u%s  (X25519 + PSK%s, XChaCha20-Poly1305)\n",
                         C_LIME, ips, ntohs(L.peer.sin_port), C_RESET, L.ed_auth ? " + Ed25519" : "");
              else
                  printf("  Secure channel with %s:%u  (X25519 + PSK%s, XChaCha20-Poly1305)\n",
                         ips, ntohs(L.peer.sin_port), L.ed_auth ? " + Ed25519" : "");
          }
          if (o->confirm_peer) {
              char q[128];
              snprintf(q, sizeof(q), "  Accept the file from %s?", ips);
              if (!ask_yn(q, true)) {
                  (void)dt3_send(&L, DT3_T_ABORT, 0, 0, NULL, 0);
                  rc = MPCP_ERR_IO;
              }
          }
      }
      if (rc == MPCP_OK) {
          if (!o->quiet_addr) banner(o->is_sender ? "Sending" : "Receiving");
          if (o->is_sender)
              rc = dt3_send_file(&L, o->path);
          else
              rc = dt3_recv_file(&L, o->path, o->path_is_dir, o->saved_path, sizeof(o->saved_path));
      }
      dt3_link_close(&L);
      dt3_upnp_unmap(&upnp);
      return rc;
  }

  static int run_transfer(void)
  {
  bool is_sender;
  banner("Mode");
  printf("  1) Send a file\n");
  printf("  2) Receive a file\n");
  char mode_buf[8];
  read_line("Select [1/2]: ", mode_buf, sizeof(mode_buf));
  is_sender = (mode_buf[0] == '1');
  printf("  -> %s mode\n", is_sender ? "Sender" : "Receiver");
  mpcp_config_t cfg;
  mpcp_config_defaults(&cfg);
  mpcp_config_load_default(&cfg);
  banner("Network profile");
  printf("  1) default  - LAN or internet (STUN/UPnP discovery, hole punching)\n");
  printf("  2) fast     - fewer decoy packets\n");
  printf("  3) stealth  - Ed25519 auth, rate-limited jittered pacing, more decoys\n");
  printf("  4) lan      - local network only, no internet discovery traffic\n");
  char prof_buf[8];
  read_line("Profile [1-4, default=1]: ", prof_buf, sizeof(prof_buf));
  switch (prof_buf[0]) {
  case '2': mpcp_profile_fast(&cfg);     printf("  -> fast\n");     break;
  case '3': mpcp_profile_stealth(&cfg);  printf("  -> stealth\n");  break;
  case '4': mpcp_profile_lan(&cfg);      printf("  -> lan\n");      break;
  default:  mpcp_profile_default(&cfg);  printf("  -> default\n");  break;
  }
  mpcp_config_load_default(&cfg);   /* user config file overrides profile defaults */
  banner("Authentication");
  if (cfg.auth_mode == MPCP_AUTH_ED25519) {
  printf("  Stealth mode — Ed25519 + PSK dual auth\n");
  printf("  Key directory: %s\n", cfg.auth_keydir);
  uint8_t _chk[32];
  uint8_t _sk64[64] = {0};
  bool has_sk   = (mpcp_ed25519_load_sk(cfg.auth_keydir, _sk64) == MPCP_OK ||
  mpcp_ed25519_load_pk(cfg.auth_keydir, _chk) == MPCP_OK);
  sodium_memzero(_sk64, sizeof(_sk64));
  bool has_peer = (mpcp_ed25519_load_peer_pk(cfg.auth_keydir, _chk) == MPCP_OK);
  sodium_memzero(_chk, sizeof(_chk));
  if (!has_sk) {
  if (mpcp_ed25519_keygen(cfg.auth_keydir) == MPCP_OK) {
  has_sk = true;
  } else {
  mpcp_perror("ed25519 keygen", MPCP_ERR_CRYPTO);
  }
  } else {
  printf("  Keypair: found\n");
  }
  if (!has_peer) {
  /* Display own public key as hex so the peer can enroll it */
  uint8_t local_pk[crypto_sign_PUBLICKEYBYTES];
  if (mpcp_ed25519_load_pk(cfg.auth_keydir, local_pk) == MPCP_OK) {
  char hex_pk[crypto_sign_PUBLICKEYBYTES * 2 + 1];
  sodium_bin2hex(hex_pk, sizeof(hex_pk),
  local_pk, crypto_sign_PUBLICKEYBYTES);
  sodium_memzero(local_pk, sizeof(local_pk));
  if (g_ui_colour)
  printf("  %sYour public key (share this with your peer):%s\n"
  "  %s%s%s\n", C_GOLD, C_RESET, C_CYAN, hex_pk, C_RESET);
  else
  printf("  Your public key (share with peer):\n  %s\n", hex_pk);
  sodium_memzero(hex_pk, sizeof(hex_pk));
  }
  /* Interactively accept peer's hex public key and save it */
  printf("  Peer public key not found.\n");
  printf("  Paste peer hex public key below (or Enter to skip → PSK-only auth):\n");
  char hex_in[crypto_sign_PUBLICKEYBYTES * 2 + 4];
  memset(hex_in, 0, sizeof(hex_in));
  if (read_line("  Peer hex pk: ", hex_in, sizeof(hex_in)) == 0 &&
  strlen(hex_in) == crypto_sign_PUBLICKEYBYTES * 2) {
  uint8_t peer_pk_buf[crypto_sign_PUBLICKEYBYTES];
  size_t  decoded_len = 0;
  if (sodium_hex2bin(peer_pk_buf, sizeof(peer_pk_buf),
  hex_in, strlen(hex_in),
  NULL, &decoded_len, NULL) == 0 &&
  decoded_len == crypto_sign_PUBLICKEYBYTES) {
  char peer_pk_path[600];
  snprintf(peer_pk_path, sizeof(peer_pk_path),
  "%smpcp_ed25519_peer.pk", cfg.auth_keydir);
  (void)mkdir_p(cfg.auth_keydir);
  int pfd = open(peer_pk_path,
  O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (pfd >= 0) {
  if (write(pfd, peer_pk_buf,
  crypto_sign_PUBLICKEYBYTES)
  == (ssize_t)crypto_sign_PUBLICKEYBYTES) {
  has_peer = true;
  if (g_ui_colour)
  printf("  %s" GLYPH_OK
  " Peer key saved — Ed25519 auth enabled.%s\n",
  C_LIME, C_RESET);
  else
  printf("  Peer key saved. Ed25519 auth enabled.\n");
  }
  close(pfd);
  } else {
  fprintf(stderr, "  [keygen] cannot write peer pk: %s\n",
  strerror(errno));
  }
  sodium_memzero(peer_pk_buf, sizeof(peer_pk_buf));
  } else {
  printf("  Invalid hex — falling back to PSK-only auth.\n");
  }
  sodium_memzero(hex_in, sizeof(hex_in));
  }
  if (!has_peer) {
  printf("  -> Ed25519 mutual auth disabled for this session.\n");
  cfg.auth_mode = MPCP_AUTH_PSK;
  }
  } else {
  printf("  Peer public key: found\n");
  if (g_ui_colour)
  printf("  %s" GLYPH_OK " Ed25519 mutual auth enabled.%s\n",
  C_LIME, C_RESET);
  else
  printf("  Ed25519 mutual auth enabled.\n");
  }
  printf("\n");
  }
  if (cfg.auth_mode != MPCP_AUTH_ED25519 && !is_sender) {
  printf("  You are the receiver. Generate a PSK and share it with the sender\n");
  printf("  over a secure channel (Signal, in person, etc.) before they start.\n\n");
  if (ask_yn("  Generate a PSK for me?", true)) {
  char generated[256];
  if (mpcp_generate_psk(generated, sizeof(generated)) == MPCP_OK) {
  printf("\n  Your PSK: %s\n", generated);
  printf("  ^^^ Share this with the sender NOW, then continue. ^^^\n\n");
  (void)ask_yn("  Done sharing? Continue", true);
  snprintf(cfg.psk, sizeof(cfg.psk), "%s", generated);
  cfg.psk_len = strlen(cfg.psk);
  sodium_memzero(generated, sizeof(generated));
  } else {
  mpcp_perror("PSK generation", MPCP_ERR_CRYPTO);
  return 1;
  }
  } else {
  printf("  Enter the PSK you agreed on with the sender:\n");
  if (read_line("  PSK: ", cfg.psk, sizeof(cfg.psk)) != 0) return 1;
  cfg.psk_len = strlen(cfg.psk);
  }
  } else {
  printf("  Enter the PSK %s:\n", is_sender ? "the receiver gave you" : "you agreed on with the sender");
  if (read_line("  PSK: ", cfg.psk, sizeof(cfg.psk)) != 0) return 1;
  cfg.psk_len = strlen(cfg.psk);
  }
  if (mpcp_config_check_psk(&cfg) != MPCP_OK) {
  mpcp_perror("PSK", MPCP_ERR_ENTROPY);
  sodium_memzero(cfg.psk, sizeof(cfg.psk));
  return 1;
  }
  printf("  -> PSK accepted (%.0f bits)\n", mpcp_psk_entropy(cfg.psk, cfg.psk_len));

  dt3_session_opts_t o;
  memset(&o, 0, sizeof(o));
  o.is_sender = is_sender;
  char file_buf[1024];
  banner(is_sender ? "File to send" : "Save received file to");
  {
  char raw_path[1024];
  if (read_line(is_sender ? "  Path: " : "  Output file or directory: ", raw_path, sizeof(raw_path)) != 0)
      return 1;
  if (raw_path[0] == '\0') { fprintf(stderr, "  error [file]: no path entered\n"); return 1; }
  expand_tilde(raw_path, file_buf, sizeof(file_buf));
  }
  struct stat _st;
  if (is_sender) {
  if (stat(file_buf, &_st) != 0 || !S_ISREG(_st.st_mode)) {
  fprintf(stderr, "  error [file]: %s is not a readable regular file\n", file_buf);
  return 1;
  }
  printf("  -> %s (%.1f MB)\n", file_buf, (double)_st.st_size / 1048576.0);
  } else if (stat(file_buf, &_st) == 0 && S_ISDIR(_st.st_mode)) {
  o.path_is_dir = true;
  printf("  -> directory: the sender's file name will be used\n");
  }
  o.path = file_buf;

  banner("Advanced settings");
  if (ask_yn("  Adjust any settings?", false)) {
  char tmp[64];
  snprintf(tmp, sizeof(tmp), "  Local UDP port [%u]: ", cfg.port_base);
  char in[64];
  read_line(tmp, in, sizeof(in));
  if (in[0] != '\0') cfg.port_base = (uint16_t)atoi(in);
  snprintf(tmp, sizeof(tmp), "  Rate limit KB/s [%u, 0 = unlimited]: ", cfg.rate_limit_kbps);
  read_line(tmp, in, sizeof(in));
  if (in[0] != '\0') cfg.rate_limit_kbps = (uint32_t)atol(in);
  cfg.tripwire = ask_yn("  Enable tripwire?", cfg.tripwire);
  }

  struct sigaction old_sa;
  dt3_sigint_install(&old_sa);
  banner("Network");
  o.local_port = cfg.port_base;
  /* The socket must exist before the peer prompt so the addresses printed
   * (and the NAT mapping) are the ones the session really uses. */
  dt3_link_t probe;
  int rc = dt3_link_open(&probe, &cfg, is_sender, o.local_port);
  if (rc != MPCP_OK) { dt3_sigint_restore(&old_sa); return 1; }
  dt3_upnp_t upnp;
  printf("  Local UDP port: %u\n", probe.local_port);
  dt3_print_addresses(&probe, &upnp);
  fw_maybe_open(probe.local_port, 1);

  banner("Peer");
  if (is_sender) {
  printf("  Enter the receiver's address. Across the internet use the INTERNET\n");
  printf("  address the receiver sees above; on the same network use its LAN address.\n");
  } else {
  printf("  If you are behind NAT without UPnP, also enter the SENDER's address:\n");
  printf("  both sides then punch through at the same time. Otherwise press Enter.\n");
  }
  int pr = dt3_prompt_peer(&o.peer, !is_sender, 10000, is_sender);
  if (pr < 0 || (is_sender && pr == 0)) {
  dt3_link_close(&probe); dt3_upnp_unmap(&upnp); fw_cleanup(); dt3_sigint_restore(&old_sa);
  return 1;
  }
  o.have_peer = (pr == 1);

  banner("Summary");
  printf("  Mode           : %s\n", is_sender ? "send" : "receive");
  printf("  Auth           : %s\n", cfg.auth_mode == MPCP_AUTH_ED25519 ? "PSK + Ed25519" : "PSK (Argon2id)");
  printf("  Key exchange   : ephemeral X25519, forward secret, per-direction keys\n");
  printf("  Wire format    : fixed %u-byte XChaCha20-Poly1305 datagrams (no plaintext)\n", DT3_WIRE);
  printf("  Ghost packets  : %s\n", cfg.ghost_chunks_enabled ? "enabled" : "disabled");
  printf("  Tripwire       : %s\n", cfg.tripwire ? "enabled (auth-failure flood / RTT path shift)" : "disabled");
  printf("  Rate limit     : %s", cfg.rate_limit_kbps ? "" : "none (congestion controlled)\n");
  if (cfg.rate_limit_kbps) printf("%u KB/s%s\n", cfg.rate_limit_kbps, cfg.slow_mode ? ", jittered" : "");
  printf("  Local port     : %u\n", probe.local_port);
  if (o.have_peer) {
  char ips[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &o.peer.sin_addr, ips, sizeof(ips));
  printf("  Peer           : %s:%u\n", ips, ntohs(o.peer.sin_port));
  } else {
  printf("  Peer           : (wait for incoming)\n");
  }
  printf("  %-15s: %s\n", is_sender ? "File" : "Output", file_buf);
  printf("\n");
  if (!ask_yn("Proceed?", true)) {
  printf("Aborted.\n");
  dt3_link_close(&probe); dt3_upnp_unmap(&upnp); fw_cleanup(); dt3_sigint_restore(&old_sa);
  sodium_memzero(cfg.psk, sizeof(cfg.psk));
  return 0;
  }

  /* hand the already-open socket to the session (keeps the NAT/UPnP mapping) */
  if (o.have_peer) { probe.peer = o.peer; probe.peer_known = true; }
  banner("Connecting");
  if (probe.peer_known)
  printf("  Punching through to the peer (HELLO every 200 ms) - Ctrl-C to stop...\n");
  else
  printf("  Waiting for the sender to reach this port - Ctrl-C to stop...\n");
  fflush(stdout);
  rc = dt3_handshake(&probe, is_sender ? 180u : 0u);
  if (rc == MPCP_OK) {
  char ips[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &probe.peer.sin_addr, ips, sizeof(ips));
  if (g_ui_colour)
  printf("  %s" GLYPH_LOCK " Secure channel with %s:%u%s  (X25519 + PSK%s)\n",
         C_LIME, ips, ntohs(probe.peer.sin_port), C_RESET, probe.ed_auth ? " + Ed25519" : "");
  else
  printf("  Secure channel with %s:%u  (X25519 + PSK%s)\n",
         ips, ntohs(probe.peer.sin_port), probe.ed_auth ? " + Ed25519" : "");
  banner(is_sender ? "Sending" : "Receiving");
  if (is_sender)
  rc = dt3_send_file(&probe, file_buf);
  else
  rc = dt3_recv_file(&probe, file_buf, o.path_is_dir, o.saved_path, sizeof(o.saved_path));
  }
  if (rc == MPCP_OK) {
  if (g_ui_colour)
  printf("  %s" GLYPH_OK " %s%s\n", C_LIME, is_sender ? "Transfer complete." : "File saved to: ", C_RESET);
  else
  printf("  %s", is_sender ? "Transfer complete.\n" : "File saved to: ");
  if (!is_sender) printf("%s\n", o.saved_path);
  } else {
  mpcp_perror(is_sender ? "send" : "receive", rc);
  if (!is_sender && rc != MPCP_ERR_CRYPTO && rc != MPCP_ERR_TRIPWIRE)
  printf("  Partial data kept - run the same transfer again to resume.\n");
  }
  dt3_link_close(&probe);
  dt3_upnp_unmap(&upnp);
  sodium_memzero(cfg.psk, sizeof(cfg.psk));
  fw_cleanup();
  dt3_sigint_restore(&old_sa);
  return (rc == MPCP_OK) ? 0 : 1;
  }

  static int run_listen_once(void)
  {
  banner("Listen mode");
  mpcp_config_t cfg;
  mpcp_config_defaults(&cfg);
  mpcp_profile_default(&cfg);
  mpcp_config_load_default(&cfg);
  char outdir_raw[512] = {0}, outdir[1024];
  read_line("  Save received files to directory [~]: ", outdir_raw, sizeof(outdir_raw));
  if (outdir_raw[0] == '\0') snprintf(outdir_raw, sizeof(outdir_raw), "~");
  expand_tilde(outdir_raw, outdir, sizeof(outdir));
  struct stat _st;
  if (stat(outdir, &_st) != 0 || !S_ISDIR(_st.st_mode)) {
  fprintf(stderr, "  error: %s is not a directory\n", outdir);
  return 1;
  }
  printf("  Files will be saved to: %s\n", outdir);
  struct sigaction old_sa;
  dt3_sigint_install(&old_sa);
  for (;;) {
  banner("Authentication");
  printf("  Agree the PSK with your sender, then enter it below.\n");
  if (read_line("  PSK: ", cfg.psk, sizeof(cfg.psk)) != 0) break;
  cfg.psk_len = strlen(cfg.psk);
  if (mpcp_config_check_psk(&cfg) != MPCP_OK) {
  mpcp_perror("PSK", MPCP_ERR_ENTROPY);
  continue;
  }
  dt3_session_opts_t o;
  memset(&o, 0, sizeof(o));
  o.is_sender = false;
  o.path = outdir;
  o.path_is_dir = true;
  o.local_port = cfg.port_base;
  o.handshake_timeout_s = 0;
  o.confirm_peer = true;
  banner("Network");
  int rc = dt3_run_session(&cfg, &o);
  if (rc == MPCP_OK) {
  if (g_ui_colour)
  printf("  %s" GLYPH_OK " File saved: %s%s\n", C_LIME, o.saved_path, C_RESET);
  else
  printf("  File saved: %s\n", o.saved_path);
  } else {
  mpcp_perror("receive", rc);
  }
  sodium_memzero(cfg.psk, sizeof(cfg.psk));
  cfg.psk_len = 0;
  fw_cleanup();
  if (g_dt3_interrupted) break;
  printf("\n");
  if (!ask_yn("  Wait for another sender?", true)) break;
  }
  dt3_sigint_restore(&old_sa);
  fw_cleanup();
  return 0;
  }
  int main(int argc, char **argv)
  {
  if (argc >= 2 && strcmp(argv[1], "--test") == 0) {
  if (mpcp_crypto_init() != MPCP_OK) { fprintf(stderr, "crypto init failed\n"); return 1; }
  return main_test();
  }
  if (argc >= 2 && strcmp(argv[1], "--selftest") == 0) {
  if (mpcp_crypto_init() != MPCP_OK) { fprintf(stderr, "crypto init failed\n"); return 1; }
  int r1 = main_test();
  int r2 = run_selftest();
  return (r1 == 0 && r2 == 0) ? 0 : 1;
  }
  if (argc >= 2 && strcmp(argv[1], "--bench") == 0) {
  if (mpcp_crypto_init() != MPCP_OK) { fprintf(stderr, "crypto init failed\n"); return 1; }
  return run_bench();
  }
  if (mpcp_crypto_init() != MPCP_OK) {
  mpcp_perror("init", MPCP_ERR_CRYPTO);
  return 1;
  }
  contacts_load();
  ui_colour_init();
  ui_print_logo();
  for (;;) {
  if (g_ui_colour) {
  printf("  %s+-------------------------+%s\n",
  C_GRAPE, C_RESET);
  printf("  %s|%s  %s  -={ MENU }=-  %s"
  "             %s|%s\n",
  C_GRAPE,C_RESET, C_PLUM,C_RESET, C_GRAPE,C_RESET);
  printf("  %s+-------------------------+%s\n",
  C_GRAPE, C_RESET);
  printf("  %s|%s  %s1%s  " GLYPH_BOLT "  Send / Receive a file"
  "   %s|%s\n", C_GRAPE,C_RESET, C_PLUM,C_RESET, C_GRAPE,C_RESET);
  printf("  %s|%s  %s2%s  " GLYPH_STAR "  Manage contacts"
  "         %s|%s\n", C_GRAPE,C_RESET, C_PLUM,C_RESET, C_GRAPE,C_RESET);
  printf("  %s|%s  %s3%s  " GLYPH_WAVE "  Run self-test"
  "            %s|%s\n", C_GRAPE,C_RESET, C_PLUM,C_RESET, C_GRAPE,C_RESET);
  printf("  %s|%s  %s4%s  " GLYPH_GEM "  Benchmark"
  "                %s|%s\n", C_GRAPE,C_RESET, C_PLUM,C_RESET, C_GRAPE,C_RESET);
  printf("  %s|%s  %s5%s  " GLYPH_ARR "  Listen (receive loop)"
  "    %s|%s\n", C_GRAPE,C_RESET, C_PLUM,C_RESET, C_GRAPE,C_RESET);
  printf("  %s|%s  %sq%s     Quit"
  "                    %s|%s\n", C_GRAPE,C_RESET, C_VIOLET,C_RESET, C_GRAPE,C_RESET);
  printf("  %s+-------------------------+%s\n\n",
  C_GRAPE, C_RESET);
  } else {
  printf("\n  1) Send / Receive a file\n");
  printf("  2) Manage contacts\n");
  printf("  3) Run self-test (loopback)\n");
  printf("  4) Benchmark (loopback throughput)\n");
  printf("  5) Listen (receive loop)\n");
  printf("  q) Quit\n\n");
  }
  char buf[8];
  read_line("Choice", buf, sizeof(buf));
  if (buf[0] == '1') {
  int rc = run_transfer();
  if (rc != 0) {
  if (g_ui_colour)
  printf("\n  %s" GLYPH_FAIL " Session ended with errors.%s\n", C_ROSE, C_RESET);
  else
  printf("\n  Session ended with errors.\n");
  }
  } else if (buf[0] == '2') {
  cmd_contacts();
  } else if (buf[0] == '3') {
  run_selftest();
  } else if (buf[0] == '4') {
  run_bench();
  } else if (buf[0] == '5') {
  run_listen_once();
  } else if (buf[0] == 'q' || buf[0] == 'Q') {
  if (g_ui_colour)
  printf("\n  %s" GLYPH_GEM " Bye.%s\n\n", C_VIOLET, C_RESET);
  else
  printf("Bye.\n");
  return 0;
  } else {
  if (g_ui_colour)
  printf("  %sUnknown option.%s\n", C_GREY, C_RESET);
  else
  printf("  Unknown option.\n");
  }
  }
  }
