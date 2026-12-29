// Delta-T - serverless peer-to-peer encrypted file transfer
// Version: 5.0
// Author: PowerTea-2 (founding architect, MPCP protocol specification)
//
// Build:
//   gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -O2 Delta-T.c -o delta-t -lsodium -lzstd -lm -lpthread
//
// Transport:
//   * One UDP socket, dual-stack IPv6/IPv4. No relay, no rendezvous server:
//     peers reach each other directly (LAN, IPv6, port forward, UPnP-IGD, or
//     simultaneous-open hole punching).
//   * Every datagram is exactly 1280 bytes: [nonce:24][XChaCha20-Poly1305 ct].
//     No plaintext header, magic or length: a sniffer sees uniform noise.
//   * Ephemeral X25519 handshake -> forward-secret per-direction session keys,
//     ratcheted every 30 s. Authenticated by a one-time PSK (Argon2id) or by
//     a paired contact (Ed25519 identity + 256-bit pair secret).
//   * zstd compression, selective-repeat ARQ with SACK, paced congestion
//     control, decoy packets, size padding, resume, BLAKE2b end-to-end hash.
//   * Authenticated packet counters and handshake times: nothing recorded
//     can be played back.  Tripwire: a lasting RTT path shift wipes the keys
//     and aborts.
//   * On Linux each session runs confined (Landlock) to the folders it needs.
//
// Around it: contacts and pairing, server mode (paired contacts only, files
// quarantined until released), a hash-chained transaction log, folders as
// safely unpacked archives, a console with a file picker, and a command line.
#ifdef _WIN32
#define _FILE_OFFSET_BITS 64
#define __USE_MINGW_ANSI_STDIO 1
#include "dt-win32.h"
#include <ctype.h>
#include <dirent.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <sodium.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <sys/time.h>
#include <time.h>
#include <zstd.h>
#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sodium.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <zstd.h>
#define dt3_sock_close(s) close(s)
#define dt3_is_reparse(p) false /* lstat already sees links */
#endif
#define DT_VERSION "5.0"
static bool g_ui_colour = false;
static bool g_ui_err_colour = false; /* stderr may go elsewhere */
static bool g_noninteractive = false; /* CLI mode: never prompt */
static bool g_cli_open_fw = false;    /* CLI --open-firewall       */
static bool g_dt3_gui = false;        /* desktop app: no terminal  */
/* The terminal's own colours: readable on light and dark ones */
#define C_BOLD   "\033[1m"
#define C_UNDER  "\033[4m"
#define C_GREY   "\033[90m"
#define C_RED    "\033[31m"
#define C_GREEN  "\033[32m"
#define C_YELLOW "\033[33m"
#define C_BLUE   "\033[94m"
#define C_CYAN   "\033[36m"
#define C_RESET  "\033[0m"

static void ui_sleep_ms(int ms)
{
    struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)ms * 1000000L };
    nanosleep(&ts, NULL);
}

static void ui_colour_init(void)
{
    const char *term = getenv("TERM");
    const char *no_col = getenv("NO_COLOR");
    const char *ui_no = getenv("UI_NO_COLOUR");
#ifdef _WIN32
    DWORD mode = 0;
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    bool vt = GetConsoleMode(h, &mode) && SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    if (!term && vt) term = "vt100";
#endif
    g_ui_colour = isatty(STDOUT_FILENO) && no_col == NULL && ui_no == NULL &&
                  term != NULL && strcmp(term, "dumb") != 0;
    g_ui_err_colour = isatty(STDERR_FILENO) && no_col == NULL && ui_no == NULL && term != NULL && strcmp(term, "dumb") != 0;
}

typedef enum {
    MPCP_OK = 0,
    MPCP_ERR_PARAM = -1,
    MPCP_ERR_ENTROPY = -2,
    MPCP_ERR_CRYPTO = -3,
    MPCP_ERR_ALLOC = -4,
    MPCP_ERR_IO = -5,
    MPCP_ERR_TIMEOUT = -6,
    MPCP_ERR_TRIPWIRE = -7,
    MPCP_ERR_PROTO = -8,
    MPCP_ERR_UNSUPPORTED = -9,
    MPCP_ERR_NAT = -10,
    MPCP_ERR_ABORTED = -11,
    MPCP_ERR_NOSPACE = -12,
    MPCP_ERR_CONFINE = -13,
    MPCP_ERR_VERSION = -14,
    MPCP_ERR_MIDDLE = -15, /* the lowest */
} mpcp_err_t;

const char *mpcp_strerror(mpcp_err_t err);

/* ---------------------------------------------------------------------
 * Errors.  Every place that fails notes what it tried, on what, and why
 * (errno), and returns one of the codes above.  Whoever ends the operation
 * shows that note, the way BSD programs do, and under it what a bug report
 * or a script needs: errno, the code, and the source line that failed.
 *
 *   delta-t: send: open /srv/in: Permission denied
 *            errno 13 (EACCES), MPCP_ERR_IO (-5), Delta-T.c:4312
 * --------------------------------------------------------------------- */
typedef enum { /* exit statuses: sysexits.h, and two of our own */
    DT_EX_OK = 0,
    DT_EX_USAGE = 64,
    DT_EX_DATAERR = 65,
    DT_EX_NOINPUT = 66,
    DT_EX_NOUSER = 67,
    DT_EX_NOHOST = 68,
    DT_EX_UNAVAILABLE = 69,
    DT_EX_SOFTWARE = 70,
    DT_EX_OSERR = 71,
    DT_EX_CANTCREAT = 73,
    DT_EX_IOERR = 74,
    DT_EX_TEMPFAIL = 75,
    DT_EX_PROTOCOL = 76,
    DT_EX_NOPERM = 77,
    DT_EX_CONFIG = 78,
    DT_EX_TAMPER = 79,
    DT_EX_INTR = 130,
} dt_ex_t;

static const struct {
    int ex;
    const char *name, *text;
} dt_exits[] = {
    { DT_EX_OK, "EX_OK", "done" },
    { DT_EX_USAGE, "EX_USAGE", "the command line is wrong" },
    { DT_EX_DATAERR, "EX_DATAERR", "a value given is not usable (a weak or mistyped code)" },
    { DT_EX_NOINPUT, "EX_NOINPUT", "a file or folder named is not there" },
    { DT_EX_NOUSER, "EX_NOUSER", "no such contact, or it is not paired" },
    { DT_EX_NOHOST, "EX_NOHOST", "an address could not be resolved" },
    { DT_EX_UNAVAILABLE, "EX_UNAVAILABLE", "the port is taken, no network, or the system lacks something" },
    { DT_EX_SOFTWARE, "EX_SOFTWARE", "a fault in Delta-T itself, or a failed self-test" },
    { DT_EX_OSERR, "EX_OSERR", "no memory, or the session could not be sandboxed" },
    { DT_EX_CANTCREAT, "EX_CANTCREAT", "no disk space, here or on the other side" },
    { DT_EX_IOERR, "EX_IOERR", "reading or writing failed" },
    { DT_EX_TEMPFAIL, "EX_TEMPFAIL", "no answer, or the other side stopped: try again" },
    { DT_EX_PROTOCOL, "EX_PROTOCOL", "the other side is not a matching Delta-T" },
    { DT_EX_NOPERM, "EX_NOPERM", "permission denied" },
    { DT_EX_CONFIG, "EX_CONFIG", "the settings or contacts file cannot be used" },
    { DT_EX_TAMPER, "EX_TAMPER", "data was forged or changed: someone may be interfering" },
    { DT_EX_INTR, "SIGINT", "stopped with Ctrl-C or kill" },
};

static const struct {
    mpcp_err_t rc;
    const char *name;
    dt_ex_t ex;
    const char *text, *hint;
} mpcp_errs[] = {
    { MPCP_OK, "MPCP_OK", DT_EX_OK, "ok", NULL },
    { MPCP_ERR_PARAM, "MPCP_ERR_PARAM", DT_EX_USAGE, "bad parameter", NULL },
    { MPCP_ERR_ENTROPY, "MPCP_ERR_ENTROPY", DT_EX_DATAERR, "PSK below minimum entropy",
      "let Delta-T make the code: 8 words = 64 bits" },
    { MPCP_ERR_CRYPTO, "MPCP_ERR_CRYPTO", DT_EX_TAMPER, "cryptographic failure", NULL },
    { MPCP_ERR_ALLOC, "MPCP_ERR_ALLOC", DT_EX_OSERR, "memory allocation failure", NULL },
    { MPCP_ERR_IO, "MPCP_ERR_IO", DT_EX_IOERR, "I/O error", NULL },
    { MPCP_ERR_TIMEOUT, "MPCP_ERR_TIMEOUT", DT_EX_TEMPFAIL, "timeout",
      "is Delta-T still running there, and reachable?" },
    { MPCP_ERR_TRIPWIRE, "MPCP_ERR_TRIPWIRE", DT_EX_TAMPER, "tripwire - interception detected",
      "a flood of forged packets or a changed path: possible interception; the keys were wiped" },
    { MPCP_ERR_PROTO, "MPCP_ERR_PROTO", DT_EX_PROTOCOL, "protocol violation",
      "both sides must run the same Delta-T version" },
    { MPCP_ERR_UNSUPPORTED, "MPCP_ERR_UNSUPPORTED", DT_EX_UNAVAILABLE, "kernel feature unsupported", NULL },
    { MPCP_ERR_NAT, "MPCP_ERR_NAT", DT_EX_UNAVAILABLE, "NAT traversal failed",
      "forward the UDP port on one router, or use IPv6" },
    { MPCP_ERR_ABORTED, "MPCP_ERR_ABORTED", DT_EX_TEMPFAIL, "the other side stopped the transfer",
      "run the same transfer again to resume" },
    { MPCP_ERR_NOSPACE, "MPCP_ERR_NOSPACE", DT_EX_CANTCREAT, "not enough free disk space on the receiving side",
      "free some space there, or send less at once (some space always stays free)" },
    { MPCP_ERR_CONFINE, "MPCP_ERR_CONFINE", DT_EX_OSERR, "the session could not be sandboxed", NULL },
    { MPCP_ERR_VERSION, "MPCP_ERR_VERSION", DT_EX_PROTOCOL,
      "the other device runs a different Delta-T version, or is not pairing",
      "update Delta-T on both devices, then pair again with a new code" },
    { MPCP_ERR_MIDDLE, "MPCP_ERR_MIDDLE", DT_EX_TAMPER,
      "the other device changed its values midway - someone may be in between",
      "nothing was saved: pair again with a new code, over a channel you trust" },
};
#define MPCP_NERRS (sizeof(mpcp_errs) / sizeof(mpcp_errs[0]))
#define DT_NEXITS (sizeof(dt_exits) / sizeof(dt_exits[0]))
#define DT_NERRNOS (sizeof(dt_errnos) / sizeof(dt_errnos[0]))

const char *mpcp_strerror(mpcp_err_t err)
{
    for (size_t i = 0; i < MPCP_NERRS; i++)
        if (mpcp_errs[i].rc == err) return mpcp_errs[i].text;
    return "unknown error";
}

static const char *mpcp_errname(int rc)
{
    for (size_t i = 0; i < MPCP_NERRS; i++)
        if ((int)mpcp_errs[i].rc == rc) return mpcp_errs[i].name;
    return "?";
}

static const char *dt_exname(int ex)
{
    for (size_t i = 0; i < DT_NEXITS; i++)
        if (dt_exits[i].ex == ex) return dt_exits[i].name;
    return "?";
}

/* The same names and words on every system, whatever its C library says. */
static const struct {
    int e;
    const char *name, *text;
} dt_errnos[] = {
#define X(e, text) { e, #e, text }
    X(EPERM, "Operation not permitted"), X(ENOENT, "No such file or directory"),
    X(EINTR, "Interrupted system call"), X(EIO, "Input/output error"),
    X(EBADF, "Bad file descriptor"), X(EAGAIN, "Resource temporarily unavailable"),
    X(ENOMEM, "Cannot allocate memory"), X(EACCES, "Permission denied"),
    X(EBUSY, "Device or resource busy"), X(EEXIST, "File exists"),
    X(EXDEV, "Cross-device link"), X(ENOTDIR, "Not a directory"),
    X(EISDIR, "Is a directory"), X(EINVAL, "Invalid argument"),
    X(ENFILE, "Too many open files in system"), X(EMFILE, "Too many open files"),
    X(EFBIG, "File too large"), X(ENOSPC, "No space left on device"),
    X(ESPIPE, "Illegal seek"), X(EROFS, "Read-only file system"),
    X(EMLINK, "Too many links"), X(EPIPE, "Broken pipe"),
    X(ENAMETOOLONG, "File name too long"), X(ENOSYS, "Function not implemented"),
    X(ENOTEMPTY, "Directory not empty"), X(EILSEQ, "Illegal byte sequence"),
    X(ELOOP, "Too many levels of symbolic links"),
    X(EMSGSIZE, "Message too long"), X(EAFNOSUPPORT, "Address family not supported"),
    X(EADDRINUSE, "Address already in use"), X(EADDRNOTAVAIL, "Cannot assign requested address"),
    X(ENETDOWN, "Network is down"), X(ENETUNREACH, "Network is unreachable"),
    X(ECONNABORTED, "Connection aborted"), X(ECONNRESET, "Connection reset by peer"),
    X(ENOBUFS, "No buffer space available"), X(ETIMEDOUT, "Connection timed out"),
    X(ECONNREFUSED, "Connection refused"), X(EHOSTUNREACH, "No route to host"),
    X(EOPNOTSUPP, "Operation not supported"),
#ifdef EDQUOT
    X(EDQUOT, "Disk quota exceeded"),
#endif
#ifdef ESTALE
    X(ESTALE, "Stale file handle"),
#endif
#ifdef ENOTCONN
    X(ENOTCONN, "Socket is not connected"),
#endif
#undef X
};

static const char *dt_errname(int e)
{
    for (size_t i = 0; i < DT_NERRNOS; i++)
        if (dt_errnos[i].e == e) return dt_errnos[i].name;
    return "?";
}

static const char *dt_strerror(int e)
{
    for (size_t i = 0; i < DT_NERRNOS; i++)
        if (dt_errnos[i].e == e) return dt_errnos[i].text;
    return strerror(e);
}

typedef struct { /* why the last operation of this thread failed; rc 0 = nothing noted */
    int rc, err, line, ex;
    char text[480], hint[400];
} dt3_cause_t;

static _Thread_local dt3_cause_t g_cause;

#ifdef _WIN32 /* __USE_MINGW_ANSI_STDIO: %zu and the like work */
#define DT_PRINTF(f, a) __attribute__((format(gnu_printf, f, a)))
#else
#define DT_PRINTF(f, a) __attribute__((format(printf, f, a)))
#endif
static volatile sig_atomic_t g_dt3_interrupted;
static atomic_bool g_ui_bar;       /* a progress bar is on the line the cursor is in */

static size_t dt3_utf8_next(const uint8_t *p, size_t n, uint32_t *cp);
static bool dt3_cp_unsafe(uint32_t c);

/* s in place, as far as it is harmless to print: a file's name may hold
 * anything, escape sequences included.  Line ends stay, or not. */
static void dt_printable(char *s, bool lines)
{
    size_t n = strlen(s), j = 0;
    for (size_t i = 0; i < n;) {
        uint32_t cp = 0;
        size_t l = dt3_utf8_next((const uint8_t *)s + i, n - i, &cp);
        if (l == 0 || (dt3_cp_unsafe(cp) && !(lines && cp == '\n'))) s[j++] = l && cp == '\n' ? ' ' : '_';
        else memmove(s + j, s + i, l), j += l;
        i += l ? l : 1;
    }
    s[j] = '\0';
}

/* Note why this fails and return rc.  err: errno, or 0 if it says nothing. */
DT_PRINTF(4, 5) static int dt3_fail(int line, int rc, int err, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    memset(&g_cause, 0, sizeof(g_cause));
    (void)vsnprintf(g_cause.text, sizeof(g_cause.text), fmt, ap);
    va_end(ap);
    dt_printable(g_cause.text, false);
    g_cause.rc = rc;
    g_cause.err = err;
    g_cause.line = line;
    errno = err;
    return rc;
}
#define DT3_SYS(rc, ...) dt3_fail(__LINE__, rc, errno, __VA_ARGS__)
#define DT3_ERR(rc, ...) dt3_fail(__LINE__, rc, 0, __VA_ARGS__)

/* ... with an exit status of its own. */
static int dt3_as(dt_ex_t ex, int rc)
{
    g_cause.ex = (int)ex;
    return rc;
}

/* ... and what to do about it. */
DT_PRINTF(1, 2) static void dt3_hint(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(g_cause.hint, sizeof(g_cause.hint), fmt, ap);
    va_end(ap);
    dt_printable(g_cause.hint, true);
}

/* The note for rc, if there is one. */
static dt3_cause_t dt3_cause(int rc)
{
    dt3_cause_t c = { .rc = rc };
    if (rc != MPCP_OK && g_cause.rc == rc) c = g_cause;
    for (size_t i = 0; i < MPCP_NERRS; i++) {
        if ((int)mpcp_errs[i].rc != rc) continue;
        if (!c.ex) c.ex = (int)mpcp_errs[i].ex;
        if (!c.text[0]) snprintf(c.text, sizeof(c.text), "%s", mpcp_errs[i].text);
        if (!c.hint[0] && mpcp_errs[i].hint) snprintf(c.hint, sizeof(c.hint), "%s", mpcp_errs[i].hint);
    }
    return c;
}

/* "open /srv/in: Permission denied" */
static const char *dt3_why(int rc, char *out, size_t cap)
{
    const dt3_cause_t c = dt3_cause(rc);
    snprintf(out, cap, "%s%s%s", c.text, c.err ? ": " : "", c.err ? dt_strerror(c.err) : "");
    return out;
}

/* The exit status for rc.  What the system said narrows "I/O error" down. */
static int dt_exit_status(int rc)
{
    const dt3_cause_t c = dt3_cause(rc);
    if (rc == MPCP_OK) return DT_EX_OK;
    if (g_dt3_interrupted) return DT_EX_INTR;
    if (rc != MPCP_ERR_IO || c.ex != DT_EX_IOERR) return c.ex ? c.ex : DT_EX_SOFTWARE;
    switch (c.err) {
    case ENOENT:
    case ENOTDIR: return DT_EX_NOINPUT;
    case EACCES:
    case EPERM:
    case EROFS: return DT_EX_NOPERM;
    case ENOSPC:
#ifdef EDQUOT
    case EDQUOT:
#endif
    case EFBIG: return DT_EX_CANTCREAT;
    case EADDRINUSE:
    case EADDRNOTAVAIL:
    case ENETDOWN:
    case ENETUNREACH: return DT_EX_UNAVAILABLE;
    case ENOMEM:
    case EMFILE:
    case ENFILE: return DT_EX_OSERR;
    default: return DT_EX_IOERR;
    }
}

/* --json: one object a line on what was stdout; text goes to stderr then.
 * After the event come pairs of "type:key" and value, up to a NULL.
 * Types: s = string (NULL: null), u = uint64_t, d = int, b = bool. */
static FILE *g_dt_json;

static void dt_json_str(FILE *f, const char *s)
{
    if (!s) {
        fputs("null", f);
        return;
    }
    putc('"', f);
    for (size_t i = 0, n = strlen(s); i < n;) {
        uint32_t cp = 0;
        size_t l = dt3_utf8_next((const uint8_t *)s + i, n - i, &cp);
        if (l == 0) fputs("\\ufffd", f);
        else if (cp == '"' || cp == '\\') fprintf(f, "\\%c", (int)cp);
        else if (cp < 0x10000 && dt3_cp_unsafe(cp)) fprintf(f, "\\u%04x", (unsigned)cp);
        else fwrite(s + i, 1, l, f);
        i += l ? l : 1;
    }
    putc('"', f);
}

__attribute__((sentinel)) static void dt_event(const char *event, ...)
{
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER; /* a server warns from two threads */
    FILE *f = g_dt_json;
    if (!f) return;
    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", gmtime_r(&now, &tmv));
    pthread_mutex_lock(&mu);
    fprintf(f, "{\"time\":\"%s\",\"event\":\"%s\"", ts, event);
    va_list ap;
    va_start(ap, event);
    for (const char *k; (k = va_arg(ap, const char *)) != NULL;) {
        fprintf(f, ",\"%s\":", k + 2);
        if (k[0] == 's') dt_json_str(f, va_arg(ap, const char *));
        else if (k[0] == 'u') fprintf(f, "%" PRIu64, va_arg(ap, uint64_t));
        else if (k[0] == 'd') fprintf(f, "%d", va_arg(ap, int));
        else fputs(va_arg(ap, int) ? "true" : "false", f);
    }
    va_end(ap);
    fputs("}\n", f);
    fflush(f);
    pthread_mutex_unlock(&mu);
}

/* One message on stderr, BSD style: "delta-t: where: [warning: ]text".
 * Further lines of the text are indented under it. */
static void dt_say(const char *where, bool warning, const char *text)
{
    char out[2048];
    const char *a = g_ui_err_colour ? (warning ? C_YELLOW : C_RED) : "", *z = g_ui_err_colour ? C_RESET : "";
    int n = snprintf(out, sizeof(out), "%sdelta-t:%s %s%s%s", a, z, where, *where ? ": " : "", warning ? "warning: " : "");
    size_t j = n > 0 ? (size_t)n : 0;
    for (const char *p = text; *p && j + 12 < sizeof(out); p++) {
        out[j++] = *p;
        if (*p == '\n') memset(out + j, ' ', 9), j += 9;
    }
    out[j++] = '\n';
    if (atomic_exchange(&g_ui_bar, false)) putchar('\n');
    fflush(stdout);
    fwrite(out, 1, j, stderr);
    fflush(stderr);
    if (warning) dt_event("warning", "s:where", where, "s:message", text, NULL);
}

DT_PRINTF(2, 3) static void dt_warnx(const char *where, const char *fmt, ...)
{
    char text[1024];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);
    dt_printable(text, true);
    dt_say(where, true, text);
}

/* ... ending in what the system said (errno). */
DT_PRINTF(2, 3) static void dt_warn(const char *where, const char *fmt, ...)
{
    const int e = errno;
    char text[1024];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);
    dt_printable(text, false);
    size_t l = strlen(text);
    snprintf(text + l, sizeof(text) - l, ": %s (errno %d, %s)", dt_strerror(e), e, dt_errname(e));
    dt_say(where, true, text);
}

/* A warning about something that failed with rc and left a note. */
static void dt_warn_rc(const char *where, int rc)
{
    char why[600];
    const dt3_cause_t c = dt3_cause(rc);
    dt3_why(rc, why, sizeof(why));
    if (c.err) dt_warnx(where, "%s (errno %d, %s)", why, c.err, dt_errname(c.err));
    else dt_warnx(where, "%s", why);
}

/* The error that ended an operation, whole: see the top of this section. */
static void mpcp_perror(const char *where, int rc)
{
    const dt3_cause_t c = dt3_cause(rc);
    char text[1600], why[600];
    dt3_why(rc, why, sizeof(why));
    int n = snprintf(text, sizeof(text), "%s\n", why);
    if (c.err) n += snprintf(text + n, sizeof(text) - (size_t)n, "errno %d (%s), ", c.err, dt_errname(c.err));
    n += snprintf(text + n, sizeof(text) - (size_t)n, "%s (%d)", mpcp_errname(rc), rc);
    if (c.line) n += snprintf(text + n, sizeof(text) - (size_t)n, ", Delta-T.c:%d", c.line);
    if (c.hint[0]) snprintf(text + n, sizeof(text) - (size_t)n, "\nhint: %s", c.hint);
    dt_say(where, false, text);
}

#define MPCP_PSK_MAX 256u
#define MPCP_PSK_FLOOR 60u /* bits; with Argon2id on top, out of reach of guessing */

typedef enum {
    MPCP_AUTH_PSK = 0,
    MPCP_AUTH_ED25519 = 1,
} mpcp_auth_mode_t;

typedef enum {
    MPCP_NAT_AUTO = 0,
    MPCP_NAT_DIRECT = 1,
} mpcp_nat_mode_t;

typedef struct {
    char psk[MPCP_PSK_MAX];
    size_t psk_len;
    uint32_t psk_min_entropy; /* bits */
    mpcp_auth_mode_t auth_mode;
    char auth_keydir[512];
    bool slow_mode; /* jitter the pacing tokens (stealth) */
    int zstd_level;
    bool ghost_chunks_enabled;
    uint32_t ghost_chunk_min; /* decoy packets per mille of data packets */
    uint32_t ghost_chunk_max;
    uint16_t port_base;       /* local UDP port */
    mpcp_nat_mode_t nat_mode; /* auto = STUN + UPnP discovery, direct = LAN only */
    bool tripwire;
    char canary_log[512];
    uint32_t rate_limit_kbps; /* 0 = unlimited (congestion control only) */
    bool pad_traffic;         /* pad the packet count (Padme) so the size leaks less */
    bool stun;                /* ask public STUN servers for our address (nat_mode auto) */
    bool upnp_permanent;      /* accept a forward without expiry from routers that offer no other */
    char server_dir[512];     /* server mode: inbox/ + outbox/ live here */
    char log_file[512];       /* hash-chained transaction log */
    char download_dir[512];   /* where received files go by default */
    char profile[16];         /* default | fast | stealth | lan */
    bool profile_locked;      /* --profile given: the file's profile is ignored */
    bool gui_picker;          /* open a file-picker window when a desktop is running */
} mpcp_config_t;

static inline uint64_t mpcp_now_ns(void)
{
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
/* ============================================================
 * UPnP/IGD helpers: SSDP discovery, HTTP GET, SOAP POST.
 * Used to ask the home router to forward the session port.
 * ============================================================ */
#define SSDP_ADDR "239.255.255.250"
#define SSDP_PORT 1900

/* --- UPnP helper: one HTTP/1.0 exchange with a router on the LAN ---
 * ip must be a literal IPv4 address: nothing is looked up in DNS.  The
 * whole exchange (connect, request, response) has one 5 s deadline, so a
 * device that trickles bytes cannot hold the session start. */
static int upnp_http(const char *ip, uint16_t port, const char *req, size_t req_len,
                     char *resp, size_t cap)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    if (cap < 2 || inet_pton(AF_INET, ip, &a.sin_addr) != 1) return -1;
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    const uint64_t deadline = mpcp_now_ns() + 5000000000ULL;
    size_t sent = 0, got = 0;
    bool ok = connect(s, (struct sockaddr *)&a, sizeof(a)) == 0 || errno == EINPROGRESS ||
              errno == EWOULDBLOCK || errno == EAGAIN;
    while (ok) {
        uint64_t now = mpcp_now_ns();
        if (now >= deadline) break;
        struct pollfd p = { .fd = s, .events = sent < req_len ? POLLOUT : POLLIN, .revents = 0 };
        int pr = poll(&p, 1, (int)((deadline - now) / 1000000ULL) + 1);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        if (sent < req_len) {
            ssize_t w = send(s, req + sent, req_len - sent, 0);
            if (w <= 0) break;
            sent += (size_t)w;
        } else {
            ssize_t r = recv(s, resp + got, cap - 1 - got, 0);
            if (r <= 0) break; /* closed: the whole answer is in */
            got += (size_t)r;
            if (got + 1 >= cap) break;
        }
    }
    dt3_sock_close(s);
    resp[got] = '\0';
    return sent == req_len ? (int)got : -1;
}

/* An HTTP status line saying 200. */
static bool upnp_http_ok(const char *resp)
{
    return strlen(resp) >= 12 && strncmp(resp, "HTTP/1.", 7) == 0 && strncmp(resp + 9, "200", 3) == 0;
}

/* A request path safe to put in an HTTP request line. */
static bool upnp_path_ok(const char *p)
{
    if (p[0] != '/' || strlen(p) >= 512) return false;
    for (; *p; p++)
        if ((unsigned char)*p <= 0x20 || (unsigned char)*p >= 0x7F) return false;
    return true;
}

/* "http://A.B.C.D[:port][/path]" with a literal IPv4 host.  The path,
 * if any, ends the string. */
static bool upnp_parse_url(const char *u, char host[INET_ADDRSTRLEN], uint16_t *port, char *path, size_t pcap)
{
    if (strncasecmp(u, "http://", 7) != 0) return false;
    u += 7;
    size_t hl = strcspn(u, ":/");
    struct in_addr ia;
    if (hl == 0 || hl >= INET_ADDRSTRLEN) return false;
    memcpy(host, u, hl);
    host[hl] = '\0';
    if (inet_pton(AF_INET, host, &ia) != 1) return false;
    u += hl;
    *port = 80;
    if (*u == ':') {
        unsigned long v = 0;
        size_t dl = 0;
        for (u++; isdigit((unsigned char)*u) && dl < 6; u++, dl++) v = v * 10 + (unsigned long)(*u - '0');
        if (dl == 0 || v == 0 || v > 65535) return false;
        *port = (uint16_t)v;
    }
    if (snprintf(path, pcap, "%s", *u ? u : "/") >= (int)pcap) return false;
    return upnp_path_ok(path);
}

/* A private or link-local IPv4 address: where a home router lives. */
static bool upnp_lan_ip(const struct in_addr *a)
{
    uint32_t v = ntohl(a->s_addr);
    return (v >> 24) == 10 || (v >> 20) == 0xAC1 || (v >> 16) == 0xC0A8 || (v >> 16) == 0xA9FE ||
           (v >> 22) == (0x64400000u >> 22);
}

/* The LOCATION of an SSDP answer sent from src.  The description must be
 * served by the device that answered, on the LAN: a forged answer cannot
 * send Delta-T to any other host. */
static bool dt3_ssdp_location(const char *resp, const struct in_addr *src, char host[INET_ADDRSTRLEN],
                              uint16_t *port, char *path, size_t pcap)
{
    if (!upnp_lan_ip(src)) return false;
    for (const char *l = resp; l && *l; l = strchr(l, '\n'), l = l ? l + 1 : NULL) {
        if (strncasecmp(l, "LOCATION:", 9) != 0) continue;
        l += 9;
        while (*l == ' ' || *l == '\t') l++;
        char url[600];
        size_t ul = strcspn(l, "\r\n");
        if (ul >= sizeof(url)) return false;
        memcpy(url, l, ul);
        url[ul] = '\0';
        struct in_addr h;
        return upnp_parse_url(url, host, port, path, pcap) && inet_pton(AF_INET, host, &h) == 1 &&
               h.s_addr == src->s_addr;
    }
    return false;
}

/* The WAN connection service and its control path from a device
 * description served by host:port.  The control URL may only point back
 * at the same device. */
static bool dt3_igd_parse(const char *xml, const char *host, uint16_t port, char *svc, size_t scap,
                          char *ctrl, size_t ccap, uint16_t *ctrl_port)
{
    const char *sv = strstr(xml, "urn:schemas-upnp-org:service:WANIPConnection:");
    if (!sv) sv = strstr(xml, "urn:schemas-upnp-org:service:WANPPPConnection:");
    if (!sv) return false;
    size_t sl = strspn(sv, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:.-");
    if (sl >= scap) return false;
    memcpy(svc, sv, sl);
    svc[sl] = '\0';
    const char *c = strstr(sv, "<controlURL>");
    if (!c) return false;
    c += strlen("<controlURL>");
    while (*c == ' ' || *c == '\t' || *c == '\r' || *c == '\n') c++;
    size_t cl = strcspn(c, "<");
    while (cl > 0 && (c[cl - 1] == ' ' || c[cl - 1] == '\t' || c[cl - 1] == '\r' || c[cl - 1] == '\n')) cl--;
    char raw[600];
    if (cl == 0 || cl >= sizeof(raw)) return false;
    memcpy(raw, c, cl);
    raw[cl] = '\0';
    *ctrl_port = port;
    if (strncasecmp(raw, "http://", 7) == 0) {
        char h[INET_ADDRSTRLEN];
        return upnp_parse_url(raw, h, ctrl_port, ctrl, ccap) && strcmp(h, host) == 0;
    }
    if (snprintf(ctrl, ccap, "%s%s", raw[0] == '/' ? "" : "/", raw) >= (int)ccap) return false;
    return upnp_path_ok(ctrl);
}

/* --- UPnP: extract tag value from XML string --- */
static int xml_extract(const char *xml, const char *tag,
                       char *out, size_t out_cap)
{
    char open_tag[128], close_tag[128];
    snprintf(open_tag, sizeof(open_tag), "<%s>", tag);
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
        return DT3_ERR(MPCP_ERR_CRYPTO, "sodium_init() failed: no usable source of random numbers");
    }
    return MPCP_OK;
}

/* 256 words = exactly 8 bits per word. */
static const char *const psk_words[256] = {
    "acorn", "actor", "adobe", "agent", "alarm", "album", "alien", "amber", "anchor", "angle",
    "ankle", "apple", "apron", "arena", "armor", "arrow", "aspen", "atlas", "attic", "audio",
    "autumn", "avocado", "badge", "bagel", "bamboo", "banjo", "barley", "basil", "basket", "beacon",
    "beaver", "bench", "berry", "bison", "blade", "blaze", "bloom", "bobcat", "bonus", "border",
    "bottle", "branch", "breeze", "brick", "bridge", "brine", "bronze", "brook", "bubble", "bucket",
    "budget", "bugle", "bunny", "butter", "cabin", "cable", "cactus", "camel", "camera", "canal",
    "candle", "canoe", "canyon", "carbon", "cargo", "carpet", "castle", "cedar", "cello", "cement",
    "cherry", "chess", "chili", "cider", "cipher", "circle", "citrus", "clover", "cobalt", "cocoa",
    "comet", "copper", "coral", "cotton", "cougar", "crane", "crater", "crayon", "cycle", "dagger",
    "daisy", "dancer", "delta", "denim", "desert", "diesel", "dinner", "divot", "donkey", "dragon",
    "drum", "eagle", "easel", "echo", "elbow", "ember", "empire", "engine", "falcon", "fender",
    "ferret", "fiddle", "field", "finch", "flame", "flute", "forest", "fossil", "frozen", "gadget",
    "galaxy", "garden", "garlic", "gecko", "geyser", "ginger", "glider", "glyph", "goblet", "gopher",
    "gravel", "guitar", "hammer", "harbor", "hatch", "hazel", "helmet", "heron", "hollow", "honey",
    "hornet", "husky", "igloo", "indigo", "island", "ivory", "jacket", "jaguar", "jelly", "jigsaw",
    "joist", "jungle", "kayak", "kelp", "kernel", "kettle", "kiwi", "koala", "ladder", "lagoon",
    "lasso", "lathe", "lemon", "lentil", "lily", "linen", "lizard", "locket", "lotus", "magnet",
    "mango", "maple", "marble", "meadow", "melon", "mitten", "mocha", "mortar", "mosaic", "muffin",
    "nectar", "needle", "nickel", "noodle", "nutmeg", "oasis", "ocean", "olive", "onion", "opal",
    "orbit", "orchid", "otter", "oyster", "paddle", "panda", "papaya", "peanut", "pebble", "pepper",
    "piano", "pickle", "pillow", "pinion", "pirate", "planet", "plum", "polka", "pony", "poppy",
    "prism", "puzzle", "quarry", "quartz", "quill", "rabbit", "radar", "radish", "raven", "ribbon",
    "rivet", "robin", "rocket", "saddle", "salmon", "sandal", "satin", "scarf", "shadow", "sierra",
    "silver", "sketch", "solder", "spruce", "squid", "summit", "tandem", "teapot", "timber", "toggle",
    "tomato", "topaz", "tulip", "tundra", "turtle", "urchin", "valley", "vapor", "velvet", "violin",
    "walnut", "walrus", "willow", "yarrow", "zebra", "zipper"
};
static const size_t psk_word_count = sizeof(psk_words) / sizeof(psk_words[0]);

void mpcp_config_defaults(mpcp_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    const char *home = getenv("HOME");
    if (!home) home = "~";
    cfg->psk_min_entropy = 60;
    cfg->auth_mode = MPCP_AUTH_PSK;
    snprintf(cfg->auth_keydir, sizeof(cfg->auth_keydir), "%s/.config/mpcp/keys/", home);
    cfg->slow_mode = false;
    cfg->zstd_level = 3;
    cfg->ghost_chunks_enabled = true;
    cfg->ghost_chunk_min = 5;
    cfg->ghost_chunk_max = 20;
    cfg->port_base = 10000;
    cfg->nat_mode = MPCP_NAT_AUTO;
    cfg->tripwire = true;
    snprintf(cfg->canary_log, sizeof(cfg->canary_log), "%s/.config/mpcp/canary.log", home);
    cfg->rate_limit_kbps = 0;
    cfg->pad_traffic = true;
    cfg->stun = true;
    snprintf(cfg->server_dir, sizeof(cfg->server_dir), "%s/Delta-T", home);
    snprintf(cfg->log_file, sizeof(cfg->log_file), "%s/.config/mpcp/transfers.log", home);
    struct stat st;
    snprintf(cfg->download_dir, sizeof(cfg->download_dir), "%s/Downloads", home);
    if (stat(cfg->download_dir, &st) != 0 || !S_ISDIR(st.st_mode))
        snprintf(cfg->download_dir, sizeof(cfg->download_dir), "%s/Delta-T/received", home); /* never all of home */
    snprintf(cfg->profile, sizeof(cfg->profile), "default");
    cfg->gui_picker = true;
}

void mpcp_profile_default(mpcp_config_t *cfg)
{
    cfg->slow_mode = false;
    cfg->ghost_chunks_enabled = true;
    cfg->ghost_chunk_min = 5;
    cfg->ghost_chunk_max = 20;
    cfg->auth_mode = MPCP_AUTH_PSK;
    cfg->nat_mode = MPCP_NAT_AUTO;
    cfg->rate_limit_kbps = 0;
    cfg->pad_traffic = true;
    cfg->stun = true;
}

void mpcp_profile_fast(mpcp_config_t *cfg)
{
    mpcp_profile_default(cfg);
    cfg->ghost_chunk_min = 1;
    cfg->ghost_chunk_max = 5;
    cfg->pad_traffic = false;
}

void mpcp_profile_stealth(mpcp_config_t *cfg)
{
    mpcp_profile_default(cfg);
    cfg->slow_mode = true;
    cfg->ghost_chunk_min = 10;
    cfg->ghost_chunk_max = 30;
    cfg->auth_mode = MPCP_AUTH_ED25519;
    cfg->rate_limit_kbps = 1024; /* slow + jittered pacing */
    cfg->stun = false;           /* no third-party lookups; UPnP only */
}

void mpcp_profile_lan(mpcp_config_t *cfg)
{
    mpcp_profile_default(cfg);
    cfg->nat_mode = MPCP_NAT_DIRECT; /* no STUN / UPnP traffic */
}

static const char *const mpcp_profiles[] = { "default", "fast", "stealth", "lan", NULL };

/* Apply a named profile.  Returns -1 for an unknown name. */
static int mpcp_profile_apply(mpcp_config_t *cfg, const char *name)
{
    if (!strcmp(name, "default")) mpcp_profile_default(cfg);
    else if (!strcmp(name, "fast")) mpcp_profile_fast(cfg);
    else if (!strcmp(name, "stealth")) mpcp_profile_stealth(cfg);
    else if (!strcmp(name, "lan")) mpcp_profile_lan(cfg);
    else return -1;
    snprintf(cfg->profile, sizeof(cfg->profile), "%s", name);
    return 0;
}

static char *expand_tilde(const char *path, char *buf, size_t bufsz);

static char *strip(char *s)
{
    while (isspace((unsigned char)*s)) s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)*(end - 1))) end--;
    *end = '\0';
    return s;
}

static bool parse_bool(const char *v, bool *out)
{
    if (!strcasecmp(v, "true") || !strcasecmp(v, "yes") || !strcasecmp(v, "on") || !strcmp(v, "1")) {
        *out = true;
        return true;
    }
    if (!strcasecmp(v, "false") || !strcasecmp(v, "no") || !strcasecmp(v, "off") || !strcmp(v, "0")) {
        *out = false;
        return true;
    }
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

/* 0 = applied, 1 = no such key, -1 = not a value for it. */
static int apply_kv(mpcp_config_t *cfg, const char *key, const char *val)
{
#define BOOL_KEY(name, field)                \
    if (!strcmp(key, name)) {                \
        bool b;                              \
        if (!parse_bool(val, &b)) return -1; \
        cfg->field = b;                      \
        return 0;                            \
    }
#define UINT_KEY(name, field)                          \
    if (!strcmp(key, name)) {                          \
        cfg->field = (uint32_t)strtoul(val, NULL, 10); \
        return 0;                                      \
    }
#define STR_KEY(name, field)                                 \
    if (!strcmp(key, name)) {                                \
        snprintf(cfg->field, sizeof(cfg->field), "%s", val); \
        return 0;                                            \
    }
    if (!strcmp(key, "profile")) return 0; /* applied first, by mpcp_config_load_file */
    if (!strcmp(key, "download_dir")) {
        if (!*val) return -1;
        expand_tilde(val, cfg->download_dir, sizeof(cfg->download_dir));
        return 0;
    }
    if (!strcmp(key, "file_picker")) {
        if (!strcasecmp(val, "window")) cfg->gui_picker = true;
        else if (!strcasecmp(val, "terminal")) cfg->gui_picker = false;
        else return -1;
        return 0;
    }
    if (!strcmp(key, "psk")) {
        dt_warnx("config", "'psk' is no longer read from the config file (plaintext secret):\n"
                           "pair with the contact, or use --psk-file. Remove the line.");
        return 0;
    }
    UINT_KEY("psk_min_entropy", psk_min_entropy)
    if (!strcmp(key, "auth_mode")) {
        if (!strcasecmp(val, "ed25519")) cfg->auth_mode = MPCP_AUTH_ED25519;
        else cfg->auth_mode = MPCP_AUTH_PSK;
        return 0;
    }
    STR_KEY("auth_keydir", auth_keydir)
    BOOL_KEY("slow_mode", slow_mode)
    if (!strcmp(key, "zstd_level")) {
        cfg->zstd_level = atoi(val);
        return 0;
    }
    BOOL_KEY("ghost_chunks_enabled", ghost_chunks_enabled)
    UINT_KEY("ghost_chunk_min", ghost_chunk_min)
    UINT_KEY("ghost_chunk_max", ghost_chunk_max)
    if (!strcmp(key, "port_base")) {
        unsigned long p = strtoul(val, NULL, 10);
        if (p == 0 || p > 65535) return -1;
        cfg->port_base = (uint16_t)p;
        return 0;
    }
    UINT_KEY("rate_limit_kbps", rate_limit_kbps)
    if (!strcmp(key, "nat_mode")) {
        if (!strcasecmp(val, "direct")) cfg->nat_mode = MPCP_NAT_DIRECT;
        else cfg->nat_mode = MPCP_NAT_AUTO;
        return 0;
    }
    BOOL_KEY("tripwire", tripwire)
    STR_KEY("canary_log", canary_log)
    BOOL_KEY("pad_traffic", pad_traffic)
    BOOL_KEY("stun", stun)
    BOOL_KEY("upnp_permanent", upnp_permanent)
    STR_KEY("server_dir", server_dir)
    STR_KEY("log_file", log_file)
#undef BOOL_KEY
#undef UINT_KEY
#undef STR_KEY
    for (size_t i = 0; legacy_keys[i]; i++)
        if (!strcmp(key, legacy_keys[i])) return 0;
    return 1;
}

int mpcp_config_load_file(mpcp_config_t *cfg, const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        if (errno == ENOENT) return MPCP_OK;
        return dt3_as(DT_EX_CONFIG, DT3_SYS(MPCP_ERR_IO, "open %s", path));
    }
    char line[1024];
    int lineno = 0;
    /* Pass 1: the profile sets the baseline the other keys then adjust. */
    while (fgets(line, sizeof(line), f)) {
        char *s = strip(line);
        char *eq = strchr(s, '=');
        if (*s == '#' || !eq) continue;
        *eq = '\0';
        if (strcmp(strip(s), "profile") != 0 || cfg->profile_locked) continue;
        if (mpcp_profile_apply(cfg, strip(eq + 1)) != 0)
            dt_warnx("config", "%s: unknown profile '%s' - using %s", path, strip(eq + 1), cfg->profile);
    }
    rewind(f);
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        char *s = strip(line);
        if (*s == '\0' || *s == '#') continue;
        char *eq = strchr(s, '=');
        if (!eq) {
            dt_warnx("config", "%s:%d: no '=' in this line - skipped", path, lineno);
            continue;
        }
        *eq = '\0';
        char *key = strip(s);
        char *val = strip(eq + 1);
        int r = apply_kv(cfg, key, val);
        if (r > 0) dt_warnx("config", "%s:%d: unknown key '%s' - ignored", path, lineno, key);
        else if (r < 0) dt_warnx("config", "%s:%d: '%s' is not a value for %s - ignored", path, lineno, val, key);
    }
    sodium_memzero(line, sizeof(line));
    if (ferror(f)) dt_warn("config", "read %s", path);
    fclose(f);
    return MPCP_OK;
}

static void mpcp_config_path(char *out, size_t cap)
{
    const char *home = getenv("HOME");
    snprintf(out, cap, "%s/.config/mpcp/mpcp.conf", home ? home : "~");
}

int mpcp_config_load_default(mpcp_config_t *cfg)
{
    char path[512];
    mpcp_config_path(path, sizeof(path));
    return mpcp_config_load_file(cfg, path);
}

static int mkdir_p(const char *path);

/* Close f and put it, whole and on the disk, in the place of path.  ok:
 * false = what was to go in it is incomplete: only clean up. */
static bool dt3_replace(FILE *f, const char *tmp, const char *path, bool ok)
{
    if (ok && (fflush(f) != 0 || fsync(fileno(f)) != 0)) (void)DT3_SYS(MPCP_ERR_IO, "write %s", tmp), ok = false;
    if (fclose(f) != 0 && ok) (void)DT3_SYS(MPCP_ERR_IO, "write %s", tmp), ok = false;
    if (ok && rename(tmp, path) != 0) (void)DT3_SYS(MPCP_ERR_IO, "rename %s to %s", tmp, path), ok = false;
    if (!ok) unlink(tmp);
    return ok;
}

/* Set (value != NULL) or remove (value == NULL) one key in the config file,
 * keeping every other line and comment.  Written atomically, mode 0600. */
static int mpcp_config_set_in(const char *path, const char *key, const char *value)
{
    if (value && strpbrk(value, "\r\n")) return DT3_ERR(MPCP_ERR_PARAM, "%s: a value is one line", key);
    char dir[512], tmp[600];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = '\0';
        (void)mkdir_p(dir);
    }
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    (void)unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    FILE *out = fd >= 0 ? fdopen(fd, "w") : NULL;
    if (!out) {
        (void)DT3_SYS(MPCP_ERR_IO, "create %s", tmp);
        if (fd >= 0) close(fd);
        return MPCP_ERR_IO;
    }
    FILE *in = fopen(path, "r");
    if (!in && errno != ENOENT) { /* there is one: do not replace what cannot be read */
        (void)DT3_SYS(MPCP_ERR_IO, "open %s", path);
        fclose(out);
        unlink(tmp);
        return MPCP_ERR_IO;
    }
    bool done = false, line_start = true;
    char line[1024];
    while (in && fgets(line, sizeof(line), in)) {
        bool starts = line_start; /* false: rest of an over-long line */
        line_start = strchr(line, '\n') != NULL;
        char copy[1024];
        snprintf(copy, sizeof(copy), "%s", line);
        char *s = strip(copy), *eq = strchr(s, '=');
        if (starts && *s != '#' && eq) {
            *eq = '\0';
            if (!strcmp(strip(s), key)) { /* replace the first, drop repeats */
                if (value && !done) fprintf(out, "%s = %s\n", key, value);
                done = true;
                continue;
            }
        }
        fputs(line, out);
    }
    if (!line_start) fputc('\n', out); /* last line had no line ending */
    bool ok = !in || !ferror(in);
    if (!ok) (void)DT3_SYS(MPCP_ERR_IO, "read %s", path);
    if (in) fclose(in);
    if (value && !done) fprintf(out, "%s = %s\n", key, value);
    return dt3_replace(out, tmp, path, ok) ? MPCP_OK : MPCP_ERR_IO;
}

static int mpcp_config_set(const char *key, const char *value)
{
    char path[512];
    mpcp_config_path(path, sizeof(path));
    return mpcp_config_set_in(path, key, value);
}

double mpcp_psk_entropy(const char *psk, size_t len)
{
    if (!psk || len == 0) return 0.0;
    bool has_lower = false, has_upper = false,
         has_digit = false, has_sym = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)psk[i];
        if (islower(c)) has_lower = true;
        else if (isupper(c)) has_upper = true;
        else if (isdigit(c)) has_digit = true;
        else if (isprint(c) && !isspace(c)) has_sym = true;
    }
    int alpha = 0;
    if (has_lower) alpha += 26;
    if (has_upper) alpha += 26;
    if (has_digit) alpha += 10;
    if (has_sym) alpha += 32;
    if (alpha == 0) alpha = 26;
    double h = (double)len * (log((double)alpha) / log(2.0));
    int words = 0;
    bool in_word = false;
    for (size_t i = 0; i <= len; i++) {
        char c = (i < len) ? psk[i] : '\0';
        bool sep = (c == '\0' || c == '-' || c == '_' || c == ' ');
        if (!sep && !in_word) {
            words++;
            in_word = true;
        }
        if (sep) in_word = false;
    }
    /* Passphrases built from Delta-T's own word list carry exactly 8 bits per
     * word; other words are credited like a large (diceware-size) list. */
    double word_entropy = 0.0;
    {
        const char *p = psk;
        while (p < psk + len) {
            while (p < psk + len && (*p == '-' || *p == '_' || *p == ' ')) p++;
            const char *q = p;
            while (q < psk + len && *q != '-' && *q != '_' && *q != ' ') q++;
            if (q > p) {
                bool listed = false, again = false;
                for (size_t w = 0; w < psk_word_count && !listed; w++)
                    listed = strlen(psk_words[w]) == (size_t)(q - p) && strncmp(psk_words[w], p, (size_t)(q - p)) == 0;
                /* a word said twice adds nothing an attacker has to guess */
                for (const char *r = psk; r < p && !again; r++)
                    again = (r == psk || r[-1] == '-' || r[-1] == '_' || r[-1] == ' ') && r + (q - p) <= p &&
                            strncmp(r, p, (size_t)(q - p)) == 0 &&
                            (r + (q - p) == p || r[q - p] == '-' || r[q - p] == '_' || r[q - p] == ' ');
                if (!again) word_entropy += listed ? 8.0 : 12.9;
            }
            p = q;
        }
    }
    (void)words;
    return (word_entropy < h) ? word_entropy : h;
}

int mpcp_config_check_psk(const mpcp_config_t *cfg)
{
    if (cfg->psk_len == 0) return DT3_ERR(MPCP_ERR_ENTROPY, "the one-time code is empty");
    double h = mpcp_psk_entropy(cfg->psk, cfg->psk_len);
    /* a config file may ask for more, never for less than 60 bits */
    uint32_t min = cfg->psk_min_entropy > MPCP_PSK_FLOOR ? cfg->psk_min_entropy : MPCP_PSK_FLOOR;
    if (h < (double)min) {
        return DT3_ERR(MPCP_ERR_ENTROPY, "the one-time code is only %.0f bits strong (minimum %u) - or it was mistyped", h, min);
    }
    return MPCP_OK;
}

int mpcp_generate_psk(char *out, size_t out_size)
{
    const int nwords = 8;
    char buf[512] = { 0 };
    size_t pos = 0;
    uint32_t used[8];
    for (int i = 0; i < nwords; i++) {
        uint32_t idx;
        bool dup;
        do { /* eight different words: a repeat would add no strength */
            idx = randombytes_uniform((uint32_t)psk_word_count);
            dup = false;
            for (int k = 0; k < i; k++) dup = dup || used[k] == idx;
        } while (dup);
        used[i] = idx;
        const char *word = psk_words[idx];
        size_t wlen = strlen(word);
        if (pos + wlen + 2 >= sizeof(buf)) break;
        if (i > 0) buf[pos++] = '-';
        memcpy(buf + pos, word, wlen);
        pos += wlen;
    }
    buf[pos] = '\0';
    if (pos + 1 > out_size) return DT3_ERR(MPCP_ERR_PARAM, "no room for a one-time code");
    memcpy(out, buf, pos + 1);
    return MPCP_OK;
}

static int key_path(const char *keydir, const char *filename,
                    char *buf, size_t buf_size)
{
    int n = snprintf(buf, buf_size, "%s/%s", keydir, filename);
    if (n < 0 || (size_t)n >= buf_size) return DT3_ERR(MPCP_ERR_PARAM, "%s/%s: path too long", keydir, filename);
    return MPCP_OK;
}

static size_t dt3_path_root(const char *p);

static int mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    if ((size_t)snprintf(tmp, sizeof(tmp), "%s", path) >= sizeof(tmp))
        return DT3_ERR(MPCP_ERR_IO, "mkdir %.60s...: path too long", path);
#ifdef _WIN32
    dt_slashes(tmp);
#endif
    size_t len = strlen(tmp), root = dt3_path_root(tmp);
    if (len > root && tmp[len - 1] == '/') tmp[len - 1] = '\0';
    for (char *p = tmp + (root > 1 ? root : 1); *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return DT3_SYS(MPCP_ERR_IO, "mkdir %s", tmp);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return DT3_SYS(MPCP_ERR_IO, "mkdir %s", tmp);
    return MPCP_OK;
}

static int write_key_file(const char *path, mode_t mode,
                          const uint8_t *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, mode);
    if (fd < 0) return DT3_SYS(MPCP_ERR_IO, "open %s", path);
#ifndef _WIN32
    (void)fchmod(fd, mode); /* a file that already existed keeps its old mode otherwise */
#endif
    ssize_t written = write(fd, data, len);
    if (written < 0) {
        (void)DT3_SYS(MPCP_ERR_IO, "write %s", path);
        close(fd);
        return MPCP_ERR_IO;
    }
    if (close(fd) != 0) return DT3_SYS(MPCP_ERR_IO, "write %s", path);
    if (written != (ssize_t)len) return DT3_ERR(MPCP_ERR_IO, "write %s: %zd of %zu bytes written", path, written, len);
    return MPCP_OK;
}

static int read_key_file(const char *path, uint8_t *buf, size_t len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return DT3_SYS(MPCP_ERR_IO, "open %s", path);
#ifndef _WIN32
    struct stat st;
    if (len == crypto_sign_SECRETKEYBYTES && fstat(fd, &st) == 0 && (st.st_mode & 077)) {
        /* like ssh: a secret key others can read is not private any more */
        dt_warnx("key", "%s was readable by other users - made private (0600).\n"
                        "If others use this machine, pair your contacts again.", path);
        (void)fchmod(fd, 0600);
    }
#endif
    ssize_t n = read(fd, buf, len);
    if (n < 0) (void)DT3_SYS(MPCP_ERR_IO, "read %s", path);
    close(fd);
    if (n < 0) return MPCP_ERR_IO;
    if (n != (ssize_t)len)
        return DT3_ERR(MPCP_ERR_IO, "read %s: %zd bytes, expected %zu: not a key file, or damaged", path, n, len);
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
        return MPCP_OK;
    }
    uint8_t *pk = sodium_malloc(crypto_sign_PUBLICKEYBYTES);
    uint8_t *sk = sodium_malloc(crypto_sign_SECRETKEYBYTES);
    if (!pk || !sk) {
        sodium_free(pk);
        sodium_free(sk);
        return DT3_ERR(MPCP_ERR_ALLOC, "no locked memory for the identity key");
    }
    if (crypto_sign_keypair(pk, sk) != 0) {
        sodium_memzero(sk, crypto_sign_SECRETKEYBYTES);
        sodium_free(pk);
        sodium_free(sk);
        return DT3_ERR(MPCP_ERR_CRYPTO, "making the identity key failed");
    }
    rc = write_key_file(sk_path, 0600, sk, crypto_sign_SECRETKEYBYTES);
    if (rc == MPCP_OK)
        rc = write_key_file(pk_path, 0644, pk, crypto_sign_PUBLICKEYBYTES);
    sodium_memzero(sk, crypto_sign_SECRETKEYBYTES);
    sodium_free(pk);
    sodium_free(sk);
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

static int main_test(void);
static bool ask_yn(const char *question, bool default_yes);
static int read_line(const char *prompt, char *buf, size_t size);

/* ---------------------------------------------------------------------
 * Running helper programs.  No shell is involved: programs are found on
 * PATH and started with an argument vector, so nothing depends on the
 * user's shell (bash, zsh, fish ...) or on quoting.
 * --------------------------------------------------------------------- */
static bool dt3_which(const char *name, char *out, size_t cap)
{
#ifdef _WIN32
    (void)name;
    (void)out;
    (void)cap;
    return false; /* nothing here needs a helper program on Windows */
#else
    const char *path = getenv("PATH");
    if (!path || !*path) path = "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin";
    while (*path) {
        const char *e = strchr(path, ':');
        size_t l = e ? (size_t)(e - path) : strlen(path);
        if (l > 0 && (size_t)snprintf(out, cap, "%.*s/%s", (int)l, path, name) < cap) {
            struct stat st;
            if (stat(out, &st) == 0 && S_ISREG(st.st_mode) && access(out, X_OK) == 0) return true;
        }
        if (!e) break;
        path = e + 1;
    }
    return false;
#endif
}

#ifndef _WIN32
static const char *g_dt3_fake_sys = NULL; /* tests: stand-ins for the tools, run without root */

/* A system program, found only in the system's own directories: what may
 * run as root must not be whatever a writable PATH entry puts first. */
static bool dt3_which_sys(const char *name, char *out, size_t cap)
{
    static const char *const dirs[] = { "/usr/sbin", "/usr/bin", "/sbin", "/bin" };
    if (g_dt3_fake_sys && (size_t)snprintf(out, cap, "%s/%s", g_dt3_fake_sys, name) < cap && access(out, X_OK) == 0)
        return true;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        struct stat st;
        if ((size_t)snprintf(out, cap, "%s/%s", dirs[i], name) < cap && stat(out, &st) == 0 &&
            S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 022) && access(out, X_OK) == 0)
            return true;
    }
    return false;
}
#endif

/* Run argv[0] (an absolute path, or looked up on PATH).  stdout goes to
 * out (if given), stderr and stdin to /dev/null.  Returns the exit status,
 * or -1 if it could not be started. */
static int dt3_spawn(const char *const argv[], char *out, size_t cap)
{
#ifdef _WIN32
    (void)argv;
    (void)out;
    (void)cap;
    return -1;
#else
    char exe[1024];
    if (argv[0][0] == '/') {
        if ((size_t)snprintf(exe, sizeof(exe), "%s", argv[0]) >= sizeof(exe) || access(exe, X_OK) != 0) return -1;
    } else if (!dt3_which(argv[0], exe, sizeof(exe))) {
        return -1;
    }
    int pfd[2] = { -1, -1 };
    if (out && pipe2(pfd, O_CLOEXEC) != 0) return -1;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        if (out) {
            close(pfd[0]);
            close(pfd[1]);
        }
        return -1;
    }
    if (pid == 0) {
        int nul = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (nul >= 0) {
            dup2(nul, STDIN_FILENO);
            dup2(nul, STDERR_FILENO);
        }
        if (out) dup2(pfd[1], STDOUT_FILENO);
        else if (nul >= 0) dup2(nul, STDOUT_FILENO);
        execv(exe, (char *const *)argv);
        _exit(127);
    }
    if (out) {
        close(pfd[1]);
        size_t got = 0;
        char sink[256];
        for (;;) { /* read to EOF so the child never blocks */
            bool room = got + 1 < cap;
            ssize_t n = read(pfd[0], room ? out + got : sink, room ? cap - 1 - got : sizeof(sink));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            if (room) got += (size_t)n;
        }
        close(pfd[0]);
        out[got] = '\0';
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
#endif
}

#ifndef _WIN32
/* As dt3_spawn, as root: through sudo, or pkexec (a password window) in
 * the desktop app, which has no terminal to ask in. */
static int dt3_spawn_root(const char *const argv[])
{
    char tool[512], helper[512];
    if (!dt3_which_sys(argv[0], tool, sizeof(tool))) return -1;
    const char *v[16] = { tool };
    size_t n = 0;
    if (geteuid() != 0 && !g_dt3_fake_sys) {
        if (!dt3_which_sys(g_dt3_gui ? "pkexec" : "sudo", helper, sizeof(helper))) return -1;
        v[0] = helper;
        v[1] = tool; /* absolute: sudo/pkexec never search a PATH for it */
        n = 1;
    }
    for (size_t i = 1; argv[i] && n < 14; i++) v[++n] = argv[i];
    v[n + 1] = NULL;
    return dt3_spawn(v, NULL, 0);
}
#endif

/* ---------------------------------------------------------------------
 * Firewall.  Only an active firewalld or ufw is offered to be opened:
 * those block inbound UDP by default.  A bare iptables/nftables install
 * usually blocks nothing, and asking for sudo there would only annoy.
 * --open-firewall with neither installs plain iptables/ip6tables rules.
 * --------------------------------------------------------------------- */
typedef enum { FW_NONE,
               FW_FIREWALLD,
               FW_UFW,
               FW_IPTABLES } fw_type_t;

#ifndef _WIN32
static fw_type_t fw_detect(void)
{
    char tool[1024], ctl[512];
    if (dt3_which_sys("firewall-cmd", tool, sizeof(tool)) && dt3_which_sys("systemctl", ctl, sizeof(ctl))) {
        const char *const q[] = { ctl, "is-active", "--quiet", "firewalld", NULL };
        if (dt3_spawn(q, NULL, 0) == 0) return FW_FIREWALLD;
    }
    if (dt3_which_sys("ufw", tool, sizeof(tool))) {
        FILE *f = fopen("/etc/ufw/ufw.conf", "r"); /* world-readable, no root needed */
        char line[256];
        bool on = false;
        while (f && fgets(line, sizeof(line), f))
            if (!strncmp(line, "ENABLED=yes", 11)) on = true;
        if (f) fclose(f);
        if (on) return FW_UFW;
    }
    return FW_NONE;
}

static const char *fw_name(fw_type_t fw)
{
    switch (fw) {
    case FW_FIREWALLD: return "firewalld";
    case FW_UFW: return "ufw";
    case FW_IPTABLES: return "iptables";
    default: return "none";
    }
}
#endif

static void contacts_path(char *out, size_t size);

/* name in Delta-T's own private folder (created if needed). */
static bool dt3_own_path(const char *name, char *out, size_t cap)
{
    contacts_path(out, cap);
    char *sl = strrchr(out, '/');
    if (!sl) return false;
    *sl = '\0';
    if (mkdir_p(out) != MPCP_OK) return false;
    size_t at = (size_t)(sl - out);
    return (size_t)snprintf(sl, cap - at, "/%s", name) < cap - at;
}

/* Records of what a session changed outside itself (a firewall rule),
 * one small private file each, locked while its session runs.  Found
 * unlocked, its session crashed: the change is ours, and still there. */

/* Lock and read a record.  -1: there is none, or its session runs. */
static int dt3_rec_take(const char *name, char *line, size_t cap)
{
    char path[600];
    if (!dt3_own_path(name, path, sizeof(path))) return -1;
    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st, now;
    ssize_t n = -1;
    if (flock(fd, LOCK_EX | LOCK_NB) == 0 && fstat(fd, &st) == 0 && lstat(path, &now) == 0 && st.st_ino == now.st_ino)
        n = read(fd, line, cap - 1);
    if (n < 0) {
        close(fd);
        return -1;
    }
    line[n] = '\0';
    return fd;
}

static bool dt3_rec_write(int fd, const char *line)
{
    size_t n = strlen(line);
    return ftruncate(fd, 0) == 0 && lseek(fd, 0, SEEK_SET) == 0 && write(fd, line, n) == (ssize_t)n && fsync(fd) == 0;
}

static void dt3_rec_drop(const char *name, int *fd)
{
    char path[600];
#ifdef _WIN32 /* an open file cannot be deleted */
    if (*fd >= 0) close(*fd);
    if (dt3_own_path(name, path, sizeof(path))) (void)unlink(path);
#else
    if (dt3_own_path(name, path, sizeof(path))) (void)unlink(path);
    if (*fd >= 0) close(*fd);
#endif
    *fd = -1;
}

/* A new record, locked.  -1: it could not be written. */
static int dt3_rec_make(const char *name, const char *line)
{
    char path[600];
    if (!dt3_own_path(name, path, sizeof(path))) return -1;
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd >= 0 && (flock(fd, LOCK_EX | LOCK_NB) != 0 || !dt3_rec_write(fd, line))) dt3_rec_drop(name, &fd);
    return fd;
}

#ifdef _WIN32
static void fw_maybe_open(uint16_t port)
{
    (void)port; /* Windows Firewall asks by itself */
}

static void fw_cleanup(void)
{
}
#else
/* Looking for the user's own rule and adding ours is one root command, so
 * it asks for a password once and nothing changes in between.  The scripts
 * are fixed; tool paths and the port are arguments.  Exit status: */
#define FW_ADDED 40 /* + FW_V4 | FW_V6 (added) | FW_V6_FAILED */
#define FW_THERE 50 /* already open: the user's rule, left alone */
#define FW_OTHER 51 /* the user has another rule for this very port */
#define FW_V4        1
#define FW_V6        2
#define FW_V6_FAILED 4

/* firewalld: remove-port would also cut a hole in a range it is part of. */
static const char fw_sh_firewalld_open[] =
    "\"$1\" --query-port=\"$3/udp\" && exit 50\n"
    "\"$1\" --add-port=\"$3/udp\" && exit 41\n"
    "exit 1\n";
static const char fw_sh_firewalld_close[] =
    "\"$1\" --permanent --query-port=\"$3/udp\" && exit 0\n" /* made permanent meanwhile: the user's */
    "exec \"$1\" --remove-port=\"$3/udp\"\n";
/* ufw: "allow" would replace the user's deny, reject or limit rule.  "show
 * added" prints commands, which are never translated. */
static const char fw_sh_ufw_open[] =
    "r=$(\"$1\" show added) || exit 1\n"
    "IFS='\n'\nset -f\n"
    "for l in $r; do\n"
    "case \"$l \" in\n"
    "\"ufw allow $3 \"*|\"ufw allow $3/udp \"*|\"ufw allow log $3/udp \"*|\"ufw allow log-all $3/udp \"*) exit 50;;\n"
    "\"ufw deny $3 \"*|\"ufw reject $3 \"*|\"ufw limit $3 \"*) exit 51;;\n"
    "\"ufw deny $3/udp \"*|\"ufw reject $3/udp \"*|\"ufw limit $3/udp \"*) exit 51;;\n"
    "\"ufw deny log\"*\" $3/udp \"*|\"ufw reject log\"*\" $3/udp \"*|\"ufw limit log\"*\" $3/udp \"*) exit 51;;\n"
    "esac\ndone\n"
    "\"$1\" allow \"$3/udp\" && exit 41\n"
    "exit 1\n";
static const char fw_sh_ufw_close[] = "exec \"$1\" delete allow \"$3/udp\"\n";
static const char fw_sh_iptables_open[] =
    "b=0\n"
    "if ! \"$1\" -C INPUT -p udp --dport \"$3\" -j ACCEPT; then\n"
    "\"$1\" -I INPUT 1 -p udp --dport \"$3\" -j ACCEPT || exit 1\n"
    "b=1\nfi\n"
    "if [ -n \"$2\" ] && ! \"$2\" -C INPUT -p udp --dport \"$3\" -j ACCEPT; then\n"
    "if \"$2\" -I INPUT 1 -p udp --dport \"$3\" -j ACCEPT; then b=$((b+2)); else b=$((b+4)); fi\n"
    "fi\n"
    "[ $b = 0 ] && exit 50\n"
    "exit $((40+b))\n";
static const char fw_sh_iptables_close[] =
    "r=0\n"
    "for t in \"$1\" \"$2\"; do\n"
    "[ -n \"$t\" ] || continue\n"
    "\"$t\" -C INPUT -p udp --dport \"$3\" -j ACCEPT || continue\n"
    "\"$t\" -D INPUT -p udp --dport \"$3\" -j ACCEPT || r=1\n"
    "done\n"
    "exit $r\n";

/* Open the port, or close what was added (what: FW_V4 | FW_V6). */
static int fw_run(fw_type_t fw, uint16_t port, bool open, int what)
{
    static const struct {
        const char *tool, *open, *close;
    } T[] = {
        [FW_FIREWALLD] = { "firewall-cmd", fw_sh_firewalld_open, fw_sh_firewalld_close },
        [FW_UFW] = { "ufw", fw_sh_ufw_open, fw_sh_ufw_close },
        [FW_IPTABLES] = { "iptables", fw_sh_iptables_open, fw_sh_iptables_close },
    };
    char t1[1024], t6[1024] = { 0 }, spec[8];
    if (fw == FW_NONE || !dt3_which_sys(T[fw].tool, t1, sizeof(t1))) return -1;
    if (fw == FW_IPTABLES && !dt3_which_sys("ip6tables", t6, sizeof(t6))) t6[0] = '\0';
    if (!open && fw == FW_IPTABLES) {
        if (!(what & FW_V4)) t1[0] = '\0';
        if (!(what & FW_V6)) t6[0] = '\0';
    }
    snprintf(spec, sizeof(spec), "%u", port);
    const char *const v[] = { "sh", "-c", open ? T[fw].open : T[fw].close, "delta-t-firewall", t1, t6, spec, NULL };
    return dt3_spawn_root(v);
}

/* What this program added, kept in ~/.config/mpcp/firewall-<port> until it
 * is removed again: "DTFW1 <tool> <added> <boot id>". */
typedef struct {
    fw_type_t fw;
    int what;
    uint16_t port;
    int fd;
} fw_rec_t;

static fw_rec_t g_fw_rec = { FW_NONE, 0, 0, -1 };

static void fw_boot_id(char out[40])
{
    memset(out, 0, 40);
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        if (read(fd, out, 36) != 36) out[0] = '\0';
        close(fd);
    }
    if (!out[0]) snprintf(out, 40, "-");
}

static const char *fw_rec_name(uint16_t port, char out[32])
{
    snprintf(out, 32, "firewall-%u", port);
    return out;
}

static void fw_rec_drop(fw_rec_t *r)
{
    char nm[32];
    dt3_rec_drop(fw_rec_name(r->port, nm), &r->fd);
    r->fw = FW_NONE;
}

/* Lock and read the record for port.  false: none, or its session runs. */
static bool fw_rec_take(uint16_t port, fw_rec_t *r)
{
    char nm[32], line[128], boot[40], was[40] = { 0 };
    int fw = 0;
    r->port = port;
    r->fd = dt3_rec_take(fw_rec_name(port, nm), line, sizeof(line));
    if (r->fd < 0) return false;
    fw_boot_id(boot);
    if (sscanf(line, "DTFW1 %d %d %39s", &fw, &r->what, was) != 3 || fw < FW_FIREWALLD || fw > FW_IPTABLES ||
        (fw != FW_UFW && strcmp(was, boot) != 0)) { /* only ufw rules outlive a restart */
        fw_rec_drop(r);
        return false;
    }
    r->fw = (fw_type_t)fw;
    return true;
}

static bool fw_rec_make(fw_rec_t *r)
{
    char nm[32], line[128], boot[40];
    fw_boot_id(boot);
    snprintf(line, sizeof(line), "DTFW1 %d %d %s\n", (int)r->fw, r->what, boot);
    r->fd = dt3_rec_make(fw_rec_name(r->port, nm), line);
    return r->fd >= 0;
}

/* Rules on other ports that a crash or power loss left behind. */
static void fw_recover(uint16_t port)
{
    char dir[600];
    if (!dt3_own_path("", dir, sizeof(dir))) return;
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        unsigned p = 0;
        char end;
        fw_rec_t r;
        if (sscanf(de->d_name, "firewall-%u%c", &p, &end) != 1 || p == 0 || p > 65535 || p == port ||
            !fw_rec_take((uint16_t)p, &r))
            continue;
        printf("  An earlier session ended without closing UDP port %u in %s.\n", p, fw_name(r.fw));
        if (g_noninteractive ? !g_cli_open_fw : !ask_yn("  Close it now? (asks for your password)", true)) {
            printf("  It stays open; a run with --open-firewall closes it.\n");
            close(r.fd);
        } else if (fw_run(r.fw, r.port, false, r.what) == 0) {
            printf("  Closed.\n");
            fw_rec_drop(&r);
        } else {
            dt_warnx("firewall", "could not close UDP port %u in %s: remove the rule by hand, or try again later", p, fw_name(r.fw));
            close(r.fd);
        }
    }
    closedir(d);
}

/* Open port for this session; true if it is open now.  Only what was
 * really added is removed by fw_cleanup. */
static bool fw_open_port(fw_type_t fw, uint16_t port)
{
    fw_rec_t old;
    bool ours = fw_rec_take(port, &old); /* a crashed session's rule: taken over */
    int st = fw_run(fw, port, true, 0);
    int added = st > FW_ADDED && st < FW_THERE ? st - FW_ADDED : 0;
    if (added & FW_V6_FAILED) dt_warnx("firewall", "ip6tables refused: UDP port %u stays closed for IPv6", port);
    int what = added & (FW_V4 | FW_V6);
    bool open = added || st == FW_THERE;
    if (ours && old.fw == fw && open) {
        what |= old.what;
        fw_rec_drop(&old);
    } else if (ours) {
        close(old.fd); /* kept: still to be removed */
    }
    if (st == FW_OTHER) {
        printf("  %s already has a rule of yours for UDP port %u that does not simply allow it.\n"
               "  Delta-T leaves it alone: change it yourself, or use another port.\n",
               fw_name(fw), port);
        return false;
    }
    if (!open) {
        dt_warnx("firewall", "could not open UDP port %u: %s %s %d (or there are no sudo rights)", port, fw_name(fw),
                 st < 0 ? "could not be run:" : "ended with status", st);
        return false;
    }
    if (!what) {
        printf("  -> UDP port %u is already open in %s: your rule, left as it is\n", port, fw_name(fw));
        return true;
    }
    g_fw_rec.fw = fw;
    g_fw_rec.port = port;
    g_fw_rec.what = what;
    if (!fw_rec_make(&g_fw_rec))
        dt_warnx("firewall", "cannot note the new rule in ~/.config/mpcp: after a crash, remove it by hand");
    printf("  -> UDP port %u opened (closed again afterwards)\n", port);
    return true;
}

static void fw_maybe_open(uint16_t port)
{
    fw_recover(port);
    fw_type_t fw = fw_detect();
    if (fw == FW_NONE && g_cli_open_fw) {
        char tool[1024];
        if (dt3_which_sys("iptables", tool, sizeof(tool))) fw = FW_IPTABLES;
    }
    if (fw == FW_NONE) return;
    if (fw == FW_FIREWALLD) { /* may be asked without a password */
        char tool[1024], q[32];
        snprintf(q, sizeof(q), "--query-port=%u/udp", port);
        const char *const v[] = { tool, q, NULL };
        fw_rec_t old;
        bool ours = fw_rec_take(port, &old);
        if (ours) close(old.fd);
        if (!ours && dt3_which_sys("firewall-cmd", tool, sizeof(tool)) && dt3_spawn(v, NULL, 0) == 0) return;
    }
    if (g_noninteractive && !g_cli_open_fw) {
        printf("  Firewall %s is active: UDP port %u must be open to receive (--open-firewall).\n",
               fw_name(fw), port);
        return;
    }
    if (!g_cli_open_fw) {
        printf("\n  Firewall %s is active and may block UDP port %u.\n", fw_name(fw), port);
        if (!ask_yn("  Open it until this transfer ends? (asks for your password)", true)) return;
    }
    (void)fw_open_port(fw, port);
}

static void fw_cleanup(void)
{
    if (g_fw_rec.fw == FW_NONE) return;
    if (fw_run(g_fw_rec.fw, g_fw_rec.port, false, g_fw_rec.what) == 0) {
        printf("  Firewall port %u closed again.\n", g_fw_rec.port);
        fw_rec_drop(&g_fw_rec);
        return;
    }
    dt_warnx("firewall", "could not close UDP port %u again: remove the rule by hand, or let the next session try",
             g_fw_rec.port);
    if (g_fw_rec.fd >= 0) close(g_fw_rec.fd); /* the record stays */
    g_fw_rec.fd = -1;
    g_fw_rec.fw = FW_NONE;
}
#endif

/* ---------------------------------------------------------------------
 * Confinement (Linux Landlock).  A session parses what someone on the
 * network sends.  Should that code ever have a bug an attacker can use,
 * the code running the session still reaches only what the session needs:
 *   change: the receive folder (or the server's inbox and outbox) and the
 *           notes on interrupted transfers;
 *   read:   those, and the file or folder being sent - not Delta-T's keys,
 *           contacts, settings or log, nor the rest of home;
 *   run:    nothing.
 * Each session runs in a process of its own (see "The session process").
 * --------------------------------------------------------------------- */
typedef struct {
    const char *rw[4]; /* folders it may change (NULL = unused) */
    const char *ro[2]; /* files or folders it may read          */
} dt3_reach_t;

typedef struct dt3_side_s dt3_side_t;

#ifdef __linux__
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule       445
#define __NR_landlock_restrict_self  446
#endif
#define LL_FS_EXECUTE      (1ULL << 0)
#define LL_FS_WRITE_FILE   (1ULL << 1)
#define LL_FS_READ_FILE    (1ULL << 2)
#define LL_FS_READ_DIR     (1ULL << 3)
#define LL_FS_REMOVE_DIR   (1ULL << 4)
#define LL_FS_REMOVE_FILE  (1ULL << 5)
#define LL_FS_MAKE_CHAR    (1ULL << 6)
#define LL_FS_MAKE_DIR     (1ULL << 7)
#define LL_FS_MAKE_REG     (1ULL << 8)
#define LL_FS_MAKE_SOCK    (1ULL << 9)
#define LL_FS_MAKE_FIFO    (1ULL << 10)
#define LL_FS_MAKE_BLOCK   (1ULL << 11)
#define LL_FS_MAKE_SYM     (1ULL << 12)
#define LL_FS_REFER        (1ULL << 13) /* ABI 2 */
#define LL_FS_TRUNCATE     (1ULL << 14) /* ABI 3 */
#define LL_NET_BIND_TCP    (1ULL << 0)  /* ABI 4 */
#define LL_NET_CONNECT_TCP (1ULL << 1)
#define LL_SCOPE_ABSTRACT  (1ULL << 0)  /* ABI 6 */
#define LL_SCOPE_SIGNAL    (1ULL << 1)

struct dt3_ll_ruleset {
    uint64_t fs, net, scoped;
};
struct dt3_ll_beneath {
    uint64_t allowed;
    int32_t parent_fd;
} __attribute__((packed));

/* Landlock ABI version, 0 = none (old kernel, or switched off). */
static int dt3_ll_abi(void)
{
    long v = syscall(__NR_landlock_create_ruleset, NULL, 0, 1u /* LANDLOCK_CREATE_RULESET_VERSION */);
    return v > 0 ? (int)v : 0;
}

/* Allow rights beneath path.  A regular file takes file rights only. */
static int dt3_ll_allow(int rs, const char *path, uint64_t rights, uint64_t handled)
{
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) rights &= LL_FS_READ_FILE | LL_FS_WRITE_FILE | LL_FS_TRUNCATE;
    struct dt3_ll_beneath pb = { rights & handled, fd };
    long r = syscall(__NR_landlock_add_rule, rs, 1 /* LANDLOCK_RULE_PATH_BENEATH */, &pb, 0);
    close(fd);
    return r == 0 ? 0 : -1;
}

/* A ruleset for R: also no TCP, and no reaching outside through abstract
 * sockets or signals.  -1 if a step fails: which one goes to why. */
static int dt3_ll_ruleset(const dt3_reach_t *R, char *why, size_t cap)
{
    int abi = dt3_ll_abi();
    struct dt3_ll_ruleset attr = { 0, 0, 0 };
    attr.fs = LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_READ_DIR | LL_FS_REMOVE_DIR |
              LL_FS_REMOVE_FILE | LL_FS_MAKE_CHAR | LL_FS_MAKE_DIR | LL_FS_MAKE_REG | LL_FS_MAKE_SOCK |
              LL_FS_MAKE_FIFO | LL_FS_MAKE_BLOCK | LL_FS_MAKE_SYM | LL_FS_REFER | (abi >= 3 ? LL_FS_TRUNCATE : 0);
    size_t size = sizeof(uint64_t);
    if (abi >= 4) {
        attr.net = LL_NET_BIND_TCP | LL_NET_CONNECT_TCP; /* sessions are UDP only */
        size = 2 * sizeof(uint64_t);
    }
    if (abi >= 6) {
        attr.scoped = LL_SCOPE_ABSTRACT | LL_SCOPE_SIGNAL;
        size = sizeof(attr);
    }
    int rs = (int)syscall(__NR_landlock_create_ruleset, &attr, size, 0);
    if (rs < 0) {
        snprintf(why, cap, "new ruleset: %s", strerror(errno));
        return -1;
    }
    const uint64_t rd = LL_FS_READ_FILE | LL_FS_READ_DIR;
    const uint64_t rw = rd | LL_FS_WRITE_FILE | LL_FS_REMOVE_DIR | LL_FS_REMOVE_FILE | LL_FS_MAKE_DIR |
                        LL_FS_MAKE_REG | LL_FS_REFER | LL_FS_TRUNCATE;
    for (size_t i = 0; i < 6; i++) {
        const char *p = i < 4 ? R->rw[i] : R->ro[i - 4];
        if (!p || !p[0] || dt3_ll_allow(rs, p, i < 4 ? rw : rd, attr.fs) == 0) continue;
        snprintf(why, cap, "%s: %s", p, strerror(errno));
        close(rs);
        return -1;
    }
    return rs;
}

/* Enter the ruleset: the calling thread (and what it starts) from now on. */
static int dt3_ll_enter(int rs)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    return syscall(__NR_landlock_restrict_self, rs, 0) == 0 ? 0 : -1;
}

/* Confine this process to R.  1 = done.  0 = this kernel cannot.  -1 = it
 * can, but refused.  why: the reason for either. */
static int dt3_confine(const dt3_reach_t *R, bool no_landlock, bool refuse, char *why, size_t cap)
{
    int abi = no_landlock ? 0 : dt3_ll_abi();
    if (abi < 2) { /* before 5.19 a rename between folders cannot be allowed */
        snprintf(why, cap, "%s", abi ? "this kernel's Landlock is too old (Linux 5.19 and later will do)"
                                     : "this kernel has no Landlock, or it is switched off");
        return 0;
    }
    int rs = dt3_ll_ruleset(R, why, cap);
    if (rs < 0) return -1;
    int rc = dt3_ll_enter(refuse ? -1 : rs);
    if (rc != 0) snprintf(why, cap, "entering the sandbox: %s", strerror(errno));
    close(rs);
    return rc == 0 ? 1 : -1;
}
#endif

/* ---------------------------------------------------------------------
 * Contacts.  A *paired* contact carries the peer's Ed25519 identity key and
 * a 256-bit pair secret agreed once during pairing.  Sessions with a paired
 * contact need no PSK: the pair secret keys the (unfingerprintable) outer
 * layer, the identity keys sign the handshake, and the secret is mixed into
 * every session key.  The file therefore holds secrets and is kept 0600.
 * --------------------------------------------------------------------- */
#define MAX_CONTACTS 64
#define ALIAS_LEN    64

typedef struct {
    char alias[ALIAS_LEN];
    char host[128]; /* IP or hostname (dynamic DNS works)   */
    uint16_t port;
    bool paired;
    uint8_t pk[32];     /* peer Ed25519 identity                */
    uint8_t secret[32]; /* pair secret                          */
} mpcp_contact_t;

static mpcp_contact_t contacts[MAX_CONTACTS];
static int contact_count = 0;

static void contacts_path(char *out, size_t size)
{
    const char *home = getenv("HOME");
    if (!home) home = "~";
    snprintf(out, size, "%s/.config/mpcp/contacts", home);
}

static bool contact_alias_ok(const char *a)
{
    if (!a[0] || strlen(a) >= ALIAS_LEN) return false;
    for (const char *p = a; *p; p++)
        if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_' && *p != '.') return false;
    return a[0] != '.';
}

/* One line of the contacts file.  false: a comment, or not a contact. */
static bool contact_parse(const char *line, mpcp_contact_t *c)
{
    if (line[0] == '#' || line[0] == '\n') return false;
    memset(c, 0, sizeof(*c));
    unsigned port = 10000;
    char pkh[80] = { 0 }, sh[80] = { 0 };
    int n = sscanf(line, "%63s %127s %u %79s %79s", c->alias, c->host, &port, pkh, sh);
    if (n < 2 || !contact_alias_ok(c->alias) || port == 0 || port > 65535) return false;
    c->port = (uint16_t)port;
    if (n == 5 &&
        sodium_hex2bin(c->pk, 32, pkh, strlen(pkh), NULL, NULL, NULL) == 0 &&
        sodium_hex2bin(c->secret, 32, sh, strlen(sh), NULL, NULL, NULL) == 0)
        c->paired = true;
    sodium_memzero(sh, sizeof(sh));
    return true;
}

static int contacts_rc = MPCP_OK; /* could the file be read? */

static int contacts_load(void)
{
    static bool locked = false;
    if (!locked) {
        sodium_mlock(contacts, sizeof(contacts));
        locked = true;
    }
    sodium_memzero(contacts, sizeof(contacts));
    contact_count = 0;
    char path[512];
    contacts_path(path, sizeof(path));
    FILE *f = fopen(path, "r");
    contacts_rc = MPCP_OK;
    if (!f && errno == ENOENT) return MPCP_OK;
    if (!f) return contacts_rc = dt3_as(DT_EX_CONFIG, DT3_SYS(MPCP_ERR_IO, "open %s", path));
#ifndef _WIN32 /* Windows: the profile folder's access list keeps it private */
    struct stat st;
    if (fstat(fileno(f), &st) == 0 && (st.st_mode & 077))
        (void)fchmod(fileno(f), 0600); /* holds pair secrets */
#endif
    char line[512];
    static bool told = false;
    int no = 0;
    while (fgets(line, sizeof(line), f)) {
        no++;
        if (line[0] == '#' || !line[strspn(line, " \t\r\n")]) continue;
        const char *bad = contact_count >= MAX_CONTACTS ? "one contact too many" : "not a contact";
        if (contact_count < MAX_CONTACTS && contact_parse(line, &contacts[contact_count])) contact_count++;
        else if (!told) dt_warnx("contacts", "%s:%d: %s - ignored, and gone when contacts are next saved", path, no, bad);
    }
    told = true;
    contacts_rc = ferror(f) ? dt3_as(DT_EX_CONFIG, DT3_SYS(MPCP_ERR_IO, "read %s", path)) : MPCP_OK;
    sodium_memzero(line, sizeof(line));
    fclose(f);
    return contacts_rc;
}

static int contacts_save(void)
{
    const char *home = getenv("HOME");
    if (!home) home = "~";
    char dir[512], path[512], tmp[600];
    contacts_path(path, sizeof(path));
    if (contacts_rc != MPCP_OK) /* what is in it would be lost */
        return dt3_as(DT_EX_CONFIG, DT3_ERR(MPCP_ERR_IO, "%s could not be read, so it is not replaced", path));
    snprintf(dir, sizeof(dir), "%s/.config/mpcp", home);
    if (mkdir_p(dir) != MPCP_OK) return MPCP_ERR_IO;
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    (void)unlink(tmp); /* a stale one would keep its old mode */
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
    if (!f) {
        (void)DT3_SYS(MPCP_ERR_IO, "create %s", tmp);
        if (fd >= 0) close(fd);
        return MPCP_ERR_IO;
    }
    fprintf(f, "# Delta-T contacts: alias host port [ed25519-pk pair-secret]\n"
               "# Contains secrets - keep this file private (mode 0600).\n");
    for (int i = 0; i < contact_count; i++) {
        const mpcp_contact_t *c = &contacts[i];
        fprintf(f, "%s %s %u", c->alias, c->host, c->port);
        if (c->paired) {
            char pkh[65], sh[65];
            sodium_bin2hex(pkh, sizeof(pkh), c->pk, 32);
            sodium_bin2hex(sh, sizeof(sh), c->secret, 32);
            fprintf(f, " %s %s", pkh, sh);
            sodium_memzero(sh, sizeof(sh));
        }
        fputc('\n', f);
    }
    return dt3_replace(f, tmp, path, true) ? MPCP_OK : MPCP_ERR_IO;
}

static mpcp_contact_t *contact_find(const char *alias)
{
    for (int i = 0; i < contact_count; i++)
        if (strcmp(contacts[i].alias, alias) == 0)
            return &contacts[i];
    return NULL;
}

/* One line from stdin without its line ending.  The rest of an over-long
 * line is discarded, so it cannot spill into the next prompt. */
static char *read_input(char *buf, size_t size)
{
    if (!fgets(buf, (int)size, stdin)) {
        buf[0] = '\0';
        return NULL;
    }
    if (!strchr(buf, '\n')) {
        int c;
        while ((c = getchar()) != '\n' && c != EOF) {}
    }
    buf[strcspn(buf, "\r\n")] = '\0';
    return buf;
}

/* Read a line without echoing it (codes, passphrases). */
static int read_secret(const char *prompt, char *buf, size_t size)
{
    printf("%s", prompt);
    fflush(stdout);
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD old = 0;
    bool tty = GetConsoleMode(h, &old) != 0;
    if (tty) SetConsoleMode(h, old & ~(DWORD)ENABLE_ECHO_INPUT);
    char *r = read_input(buf, size);
    if (tty) {
        SetConsoleMode(h, old);
        printf("\n");
    }
#else
    struct termios old, quiet;
    bool tty = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty) {
        quiet = old;
        quiet.c_lflag &= (tcflag_t) ~(ECHO | ECHONL);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
    }
    char *r = read_input(buf, size);
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        printf("\n");
    }
#endif
    return r ? 0 : -1;
}

static int read_line(const char *prompt, char *buf, size_t size)
{
    if (g_ui_colour)
        while (*prompt == ' ') prompt++;
    if (g_ui_colour)
        printf("  %s%s%s ", C_BOLD, prompt, C_RESET);
    else
        printf("%s", prompt);
    fflush(stdout);
    return read_input(buf, size) ? 0 : -1;
}

static bool ask_yn(const char *question, bool default_yes)
{
    if (g_noninteractive) return default_yes;
    char buf[8];
    if (g_ui_colour)
        printf("%s%s%s [%s] ", C_BOLD, question, C_RESET, default_yes ? "Y/n" : "y/N");
    else
        printf("%s [%s] ", question, default_yes ? "Y/n" : "y/N");
    fflush(stdout);
    if (!read_input(buf, sizeof(buf)) || buf[0] == '\0') return default_yes;
    return (buf[0] == 'y' || buf[0] == 'Y');
}

static void banner(const char *title)
{
    const char *b = g_ui_colour ? C_BOLD : "", *g = g_ui_colour ? C_GREY : "", *z = g_ui_colour ? C_RESET : "";
    printf("\n%s--%s %s%s%s %s", g, z, b, title, z, g);
    for (int i = 4 + (int)strlen(title); i < 60; i++) putchar('-');
    printf("%s\n", z);
}

/* Length of the root that starts an absolute path: "/" or, on Windows,
 * "C:/".  0 for a relative path. */
static size_t dt3_path_root(const char *p)
{
#ifdef _WIN32
    if (isalpha((unsigned char)p[0]) && p[1] == ':' && (p[2] == '/' || p[2] == '\\')) return 3;
#endif
    return p[0] == '/' ? 1 : 0;
}

/* "~/x" -> "$HOME/x".  On Windows '\\' also becomes '/': paths inside
 * Delta-T always use '/', which Windows accepts too. */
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
#ifdef _WIN32
    dt_slashes(buf);
#endif
    return buf;
}

/* =========================================================================
 * LINK - single-socket peer-to-peer transport
 * -------------------------------------------------------------------------
 * The whole session runs over ONE UDP socket (the only thing a NAT router
 * forwards), in datagrams small enough never to be fragmented:
 *  - every datagram is exactly DT3_WIRE bytes: [nonce 24][XChaCha20-Poly1305]
 *    No plaintext header, magic, or length.  Handshake, data, ACK, ghost and
 *    FIN packets are indistinguishable to a sniffer.
 *  - handshake: a PSK (Argon2id-stretched) or a contact's pair secret plus
 *    Ed25519 signatures authenticates an ephemeral X25519 exchange
 *    -> forward-secret, per-direction session keys, ratcheted every 30 s.
 *  - both peers send HELLOs at each other = UDP hole punching, no server.
 *  - UPnP-IGD port mapping, optional STUN lookup, IPv6 where available.
 *  - zstd stream compression, selective-repeat ARQ with SACK, paced
 *    congestion control; ghost (decoy) packets interleaved.
 *  - every session packet carries a counter: a replayed or duplicated
 *    datagram is dropped (8192-packet window), and a HELLO must be newer
 *    than the last one seen from that key, so recorded handshakes are dead.
 *  - end-to-end BLAKE2b-256 file hash; resume of interrupted transfers.
 *  - tripwire: sustained path-RTT shift (a relay inserted mid-transfer)
 *    -> wipe keys, write canary log, abort without signalling the network.
 *    Forged packets are only counted and reported: they can never be
 *    accepted, and aborting on them would hand anyone who knows the
 *    address a way to kill transfers.
 * ========================================================================= */
#define DT3_VERSION   5u
#define DT3_PAIR_VERSION 6u /* pairing: with commitments; contacts from before stay valid */
#define DT3_WIRE      1280u /* bytes per datagram  */
#define DT3_NONCE     24u
#define DT3_TAG       16u
#define DT3_PT        (DT3_WIRE - DT3_NONCE - DT3_TAG) /* 1240 plaintext */
#define DT3_HDR       32u
#define DT3_BODY      (DT3_PT - DT3_HDR) /* 1208 payload   */
#define DT3_WIN       8192u              /* packets in flight   */
#define DT3_TXQ       (DT3_WIN * 4u)
#define DT3_REPLAY    8192u /* replay window, packets: as many as can be in flight */
/* role, version, flags, 0 (pairing: see dt3_send_hello) | eph | nonce | nonce seen | time | signature */
#define DT3_HELLO_LEN (4u + 32u + 32u + 32u + 8u + 64u)
#define DT3_IDLE_NS   (45ULL * 1000000000ULL) /* peer silence limit  */
#define DT3_MAX_RETX  60u

enum {
    DT3_T_HELLO = 1,
    DT3_T_DATA,
    DT3_T_GHOST,
    DT3_T_ACK,
    DT3_T_META,
    DT3_T_META_ACK,
    DT3_T_FIN,
    DT3_T_FIN_ACK,
    DT3_T_ABORT,
    DT3_T_PAIR_COMMIT = 11, /* 10: pairing before version 6 */
    DT3_T_PAIR_REVEAL
};

enum { DT3_ROLE_SENDER = 1,
       DT3_ROLE_RECEIVER = 2 };

enum { DT3_FIN_OK = 1,
       DT3_FIN_HASH = 2,
       DT3_FIN_IO = 3 };

static volatile sig_atomic_t g_dt3_interrupted = 0;

#ifndef _WIN32
static void dt3_on_sigint(int sig)
{
    (void)sig;
    g_dt3_interrupted = 1;
}
#endif

static inline void dt3_put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static inline void dt3_put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static inline void dt3_put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static inline uint16_t dt3_get16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static inline uint32_t dt3_get32(const uint8_t *p)
{
    uint32_t v = 0;
    for (int i = 3; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static inline uint64_t dt3_get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

/* Session keys ratchet forward (one-way KDF) on this interval: memory
 * captured mid-session cannot decrypt traffic from earlier epochs. */
#define DT3_REKEY_NS (30ULL * 1000000000ULL)

/* Key material lives in sodium_malloc memory: guard pages + mlock, wiped on free. */
typedef struct {
    uint8_t k_link[32]; /* PSK-derived key or contact pair secret */
    uint8_t boot_tx[32], boot_rx[32];
    uint8_t sess_tx[32], sess_rx[32];
    uint8_t rx_next[32], rx_prev[32]; /* ratchet: next / previous rx epoch      */
    uint8_t exporter[32];             /* session-bound secret (pairing)         */
    uint8_t eph_sk[32];
    uint8_t ed_sk[64];
    uint8_t cand_k[MAX_CONTACTS][32]; /* responder: every candidate contact     */
} dt3_secrets_t;

/* ---------------------------------------------------------------------
 * Addresses.  Every address is kept as IPv6; IPv4 peers as v4-mapped
 * (::ffff:a.b.c.d).  The socket is dual-stack, or plain IPv4 on a kernel
 * without IPv6, and the two helpers below convert at the socket boundary.
 * --------------------------------------------------------------------- */
typedef struct sockaddr_in6 dt3_addr_t;
#define DT3_MAX_ADDR 4 /* addresses kept per peer / contact */
#ifndef IPV6_PREFER_SRC_PUBLIC
#define IPV6_PREFER_SRC_PUBLIC 0x0002
#endif

typedef struct { /* every address a peer name resolved to */
    dt3_addr_t a[DT3_MAX_ADDR];
    int n;
} dt3_peer_t;

static bool dt3_have_v6(void)
{
    static int have = -1;
    if (have < 0) {
        int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        have = fd >= 0;
        if (fd >= 0) dt3_sock_close(fd);
    }
    return have == 1;
}

static void dt3_addr_v4(dt3_addr_t *a, struct in_addr ip, uint16_t port_be)
{
    memset(a, 0, sizeof(*a));
    a->sin6_family = AF_INET6;
    a->sin6_port = port_be;
    a->sin6_addr.s6_addr[10] = 0xff;
    a->sin6_addr.s6_addr[11] = 0xff;
    memcpy(&a->sin6_addr.s6_addr[12], &ip, 4);
}

static bool dt3_addr_is_v4(const dt3_addr_t *a)
{
    return IN6_IS_ADDR_V4MAPPED(&a->sin6_addr);
}

static bool dt3_addr_ip_eq(const dt3_addr_t *a, const dt3_addr_t *b)
{
    return memcmp(&a->sin6_addr, &b->sin6_addr, 16) == 0;
}

static bool dt3_addr_eq(const dt3_addr_t *a, const dt3_addr_t *b)
{
    return dt3_addr_ip_eq(a, b) && a->sin6_port == b->sin6_port;
}

/* Same host for IPv4; same /64 network for IPv6, whose hosts change their
 * interface address (privacy extensions, SLAAC) but keep the prefix. */
static bool dt3_addr_net_eq(const dt3_addr_t *a, const dt3_addr_t *b)
{
    if (dt3_addr_is_v4(a) || dt3_addr_is_v4(b)) return dt3_addr_ip_eq(a, b);
    return memcmp(&a->sin6_addr, &b->sin6_addr, 8) == 0;
}

static bool dt3_addr_unicast(const dt3_addr_t *a)
{
    if (dt3_addr_is_v4(a)) {
        uint32_t ip;
        memcpy(&ip, &a->sin6_addr.s6_addr[12], 4);
        ip = ntohl(ip);
        return ip != 0 && ip != 0xFFFFFFFFu && (ip >> 28) != 0xE;
    }
    return !IN6_IS_ADDR_UNSPECIFIED(&a->sin6_addr) && !IN6_IS_ADDR_MULTICAST(&a->sin6_addr);
}

/* "1.2.3.4:5", "[2001:db8::1]:5"; without the port when port is false. */
static void dt3_addr_str(const dt3_addr_t *a, bool port, char *out, size_t cap)
{
#ifdef _WIN32
    char ip[INET6_ADDRSTRLEN + 16];
#else
    char ip[INET6_ADDRSTRLEN + IF_NAMESIZE + 2];
#endif
    if (dt3_addr_is_v4(a)) {
        inet_ntop(AF_INET, &a->sin6_addr.s6_addr[12], ip, sizeof(ip));
        if (port) snprintf(out, cap, "%s:%u", ip, ntohs(a->sin6_port));
        else snprintf(out, cap, "%s", ip);
        return;
    }
    inet_ntop(AF_INET6, &a->sin6_addr, ip, INET6_ADDRSTRLEN);
#ifdef _WIN32 /* Windows writes link-local scopes as numbers: fe80::1%12 */
    if (a->sin6_scope_id) {
        size_t l = strlen(ip);
        snprintf(ip + l, sizeof(ip) - l, "%%%lu", (unsigned long)a->sin6_scope_id);
    }
#else
    char ifn[IF_NAMESIZE];
    if (a->sin6_scope_id && if_indextoname(a->sin6_scope_id, ifn)) {
        size_t l = strlen(ip);
        snprintf(ip + l, sizeof(ip) - l, "%%%s", ifn);
    }
#endif
    if (port) snprintf(out, cap, "[%s]:%u", ip, ntohs(a->sin6_port));
    else snprintf(out, cap, "%s", ip);
}

static bool dt3_addr_from_sa(dt3_addr_t *out, const struct sockaddr *sa)
{
    if (sa->sa_family == AF_INET6) {
        memcpy(out, sa, sizeof(*out));
        return true;
    }
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        dt3_addr_v4(out, s4->sin_addr, s4->sin_port);
        return true;
    }
    return false;
}

static ssize_t dt3_sendto(int fd, int fam, const void *buf, size_t len, const dt3_addr_t *to)
{
    if (fam == AF_INET6) return sendto(fd, buf, len, 0, (const struct sockaddr *)to, sizeof(*to));
    if (!dt3_addr_is_v4(to)) {
        errno = EAFNOSUPPORT;
        return -1;
    } /* IPv4-only kernel */
    struct sockaddr_in s4;
    memset(&s4, 0, sizeof(s4));
    s4.sin_family = AF_INET;
    s4.sin_port = to->sin6_port;
    memcpy(&s4.sin_addr, &to->sin6_addr.s6_addr[12], 4);
    return sendto(fd, buf, len, 0, (const struct sockaddr *)&s4, sizeof(s4));
}

static ssize_t dt3_recvfrom(int fd, void *buf, size_t cap, dt3_addr_t *from)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    ssize_t n = recvfrom(fd, buf, cap, 0, (struct sockaddr *)&ss, &sl);
    if (n >= 0 && !dt3_addr_from_sa(from, (struct sockaddr *)&ss)) memset(from, 0, sizeof(*from));
    return n;
}

/* "host", "host:port", "[v6]", "[v6]:port", or a bare IPv6 address. */
static int dt3_split_hostport(const char *in, char *host, size_t cap, uint16_t *port, uint16_t def)
{
    const char *h = in, *p = NULL;
    size_t hl;
    *port = def;
    if (in[0] == '[') {
        const char *e = strchr(in, ']');
        if (!e) return -1;
        h = in + 1;
        hl = (size_t)(e - h);
        if (e[1] == ':') p = e + 2;
        else if (e[1]) return -1;
    } else {
        const char *c = strchr(in, ':');
        if (c && !strchr(c + 1, ':')) {
            hl = (size_t)(c - in);
            p = c + 1;
        } else hl = strlen(in); /* no port, or IPv6 without brackets */
    }
    if (hl == 0 || hl >= cap) return -1;
    memcpy(host, h, hl);
    host[hl] = '\0';
    if (p) {
        char *end;
        long v = strtol(p, &end, 10);
        if (*end || v < 1 || v > 65535) return -1;
        *port = (uint16_t)v;
    }
    return 0;
}

/* Every usable address of a name or literal, in the system's preferred
 * order; IPv6 results only when this kernel has IPv6.  Returns the count. */
static int dt3_resolve(const char *spec, uint16_t default_port, dt3_addr_t *out, int max)
{
    char host[256];
    uint16_t port;
    if (dt3_split_hostport(spec, host, sizeof(host), &port, default_port) != 0) {
        (void)dt3_as(DT_EX_USAGE, DT3_ERR(MPCP_ERR_PARAM, "'%s' is not an address: use HOST, HOST:PORT or [IPv6]:PORT", spec));
        return 0;
    }
    struct in_addr v4;
    if (inet_pton(AF_INET, host, &v4) == 1) {
        dt3_addr_v4(&out[0], v4, htons(port));
        return 1;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = dt3_have_v6() ? AF_UNSPEC : AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    int gr = getaddrinfo(host, NULL, &hints, &res);
    if (gr != 0 || !res) {
        (void)dt3_as(DT_EX_NOHOST, DT3_ERR(MPCP_ERR_PARAM, "resolve %s: %s", host, gr ? gai_strerror(gr) : "no address"));
        return 0;
    }
    int n = 0;
    for (struct addrinfo *r = res; r && n < max; r = r->ai_next) {
        dt3_addr_t a;
        if (!dt3_addr_from_sa(&a, r->ai_addr)) continue;
        a.sin6_port = htons(port);
        bool dup = false;
        for (int i = 0; i < n; i++) dup |= dt3_addr_ip_eq(&out[i], &a);
        if (!dup) out[n++] = a;
    }
    freeaddrinfo(res);
    if (n == 0) (void)dt3_as(DT_EX_NOHOST, DT3_ERR(MPCP_ERR_PARAM, "resolve %s: no address this machine can use", host));
    return n;
}

/* host + port as typed: "[v6]:port" for IPv6 literals. */
static void dt3_hostport(const char *host, uint16_t port, char *out, size_t cap)
{
    if (strchr(host, ':')) snprintf(out, cap, "[%s]:%u", host, port);
    else snprintf(out, cap, "%s:%u", host, port);
}

/* Store a typed address in a contact.  Returns false if it does not parse. */
static bool dt3_contact_set_addr(mpcp_contact_t *c, const char *in, uint16_t def_port)
{
    char host[sizeof(c->host)];
    uint16_t port;
    if (dt3_split_hostport(in, host, sizeof(host), &port, def_port) != 0) return false;
    snprintf(c->host, sizeof(c->host), "%s", host);
    c->port = port;
    return true;
}

/* Handshake attempts are limited before anything is decrypted: per source
 * (an IPv4 address or an IPv6 /64) and in all.  Far above what peers send
 * (5 HELLOs a second to each address), far below what a flood costs. */
#define DT3_LIM_SRC   200.0  /* a second; twice that at once */
#define DT3_LIM_ALL   2000.0
#define DT3_LIM_SLOTS 32

typedef struct {
    uint8_t net[16];
    double tokens;
    uint64_t ns; /* last used, 0 = never */
} dt3_bucket_t;

typedef struct {
    dt3_bucket_t src[DT3_LIM_SLOTS], all;
} dt3_limit_t;

static bool dt3_bucket_take(dt3_bucket_t *b, double rate, uint64_t now)
{
    double t = b->ns ? b->tokens + (double)(now - b->ns) / 1e9 * rate : 2.0 * rate;
    if (t > 2.0 * rate) t = 2.0 * rate;
    bool ok = t >= 1.0;
    b->tokens = ok ? t - 1.0 : t;
    b->ns = now;
    return ok;
}

static bool dt3_limit_ok(dt3_limit_t *m, const dt3_addr_t *from, uint64_t now)
{
    uint8_t net[16] = { 0 };
    memcpy(net, &from->sin6_addr, dt3_addr_is_v4(from) ? 16 : 8);
    dt3_bucket_t *b = &m->src[0]; /* its slot, or the one unused for longest */
    for (int i = 0; i < DT3_LIM_SLOTS; i++) {
        if (m->src[i].ns && memcmp(m->src[i].net, net, 16) == 0) {
            b = &m->src[i];
            break;
        }
        if (m->src[i].ns < b->ns) b = &m->src[i];
    }
    if (!b->ns || memcmp(b->net, net, 16) != 0) {
        memcpy(b->net, net, 16);
        b->ns = 0;
    }
    return dt3_bucket_take(b, DT3_LIM_SRC, now) && dt3_bucket_take(&m->all, DT3_LIM_ALL, now);
}

typedef struct dt3_srv_s dt3_srv_t; /* server mode, further down */

typedef struct {
    int fd;
    int fam; /* AF_INET6 (dual-stack) or AF_INET    */
    uint16_t local_port;
    bool is_sender;
    const mpcp_config_t *cfg;
    dt3_secrets_t *sec;
    dt3_addr_t peer;
    bool peer_known;
    dt3_addr_t dial[DT3_MAX_ADDR]; /* HELLOs go to all until one answers */
    int ndial;
    uint8_t eph_pk[32], my_nonce[32];
    uint8_t peer_eph[32], peer_nonce[32];
    bool have_keys; /* peer HELLO processed, keys derived  */
    bool confirmed; /* peer proved it holds the same keys  */
    bool locked;    /* transfer running: no re-keying      */
    /* identity (contact sessions): HELLOs are signed by both ends */
    bool ed_auth;
    uint8_t my_pk[32];
    uint8_t ed_peer_pk[32];
    /* responder with several contacts: chosen by whose key opens a HELLO */
    int ncand;      /* 0 = PSK session                     */
    int sel;        /* selected candidate, -1 = none yet   */
    bool flex_role; /* server: take the role the peer lacks */
    uint8_t cand_pk[MAX_CONTACTS][32];
    int cand_src[MAX_CONTACTS]; /* index into the caller's list */
    dt3_addr_t cand_ip[MAX_CONTACTS][DT3_MAX_ADDR];
    uint8_t cand_nip[MAX_CONTACTS];
    bool cand_ip_check[MAX_CONTACTS];
    uint32_t ip_rejects; /* datagrams from non-contact addresses */
    uint32_t limited;    /* ... dropped by the handshake limit   */
    dt3_limit_t lim;
    dt3_srv_t *srv;      /* server mode, or NULL                 */
    uint32_t names_gen;  /* version of the contacts' addresses   */
    uint64_t sel_ns;     /* when sel was chosen                  */
    bool stalled;        /* the peer kept it open without progress */
    dt3_addr_t last_reject;
    /* key ratchet */
    uint64_t rekey_ns, tx_epoch_ns;
    bool rx_prev_ok;
    uint32_t tx_epochs, rx_epochs;
    uint64_t last_rx_ns, last_hello_ns;
    uint32_t noise;     /* undecryptable datagrams seen        */
    uint32_t auth_fail; /* ... from the peer while locked      */
    uint32_t replays;   /* authentic but already-seen packets  */
    /* replay protection: per-direction packet counters (session keys) */
    uint64_t tx_ctr;
    uint64_t rx_top; /* 1 + highest counter accepted, 0 = none yet */
    uint64_t rx_win[DT3_REPLAY / 64u];
    bool role_clash, bad_sig, ver_clash, stale_hello;
    bool pairing; /* HELLOs carry the version of pairing */
    uint32_t hellos; /* ... sent so far */
    bool tripped;
    uint32_t loss_ppm; /* test hook: simulated packet loss    */
} dt3_link_t;

typedef struct {
    uint8_t type;
    uint32_t aux;
    uint64_t seq, ts;
    uint16_t blen;
    uint8_t body[DT3_BODY];
    dt3_addr_t from;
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

/* ---------------------------------------------------------------------
 * A session runs in a process of its own (the worker, further down), which
 * may not touch the log or the terminal.  What it has to report goes to the
 * program that started it, in messages of one fixed size.
 * --------------------------------------------------------------------- */
typedef enum {
    DT3_M_READY = 1, /* confined, or why not; sent before any network data */
    DT3_M_PROGRESS,
    DT3_M_LOG,
    DT3_M_CANARY,
    DT3_M_SEEN, /* a newer HELLO time under one of the session's keys */
    DT3_M_DONE
} dt3_mtype_t;

typedef struct {
    uint8_t type, flag, mark, has_id; /* mark: progress: 1 = first, 2 = last */
    int32_t rc;
    uint64_t a, b;
    dt3_addr_t addr; /* family 0 = none */
    uint8_t id[32], secret[32], hash[32];
    uint16_t port;
    char what[16], name[256], text[256], path[1024];
} dt3_msg_t;

static int g_dt3_ctl = -1; /* in the worker: its socket to the program */

static void dt3_report(const dt3_msg_t *m, bool wait)
{
#ifdef __linux__
    fflush(stdout); /* what was printed before it comes first */
    while (send(g_dt3_ctl, m, sizeof(*m), MSG_NOSIGNAL | (wait ? 0 : MSG_DONTWAIT)) < 0 && errno == EINTR) {}
#else
    (void)m;
    (void)wait;
#endif
}

static void dt3_canary(const mpcp_config_t *cfg, const char *what)
{
    if (g_dt3_ctl >= 0) {
        dt3_msg_t m = { .type = DT3_M_CANARY };
        snprintf(m.text, sizeof(m.text), "%s", what);
        dt3_report(&m, true);
        return;
    }
    if (!cfg->canary_log[0]) return;
    int fd = open(cfg->canary_log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    FILE *f = fd >= 0 ? fdopen(fd, "a") : NULL;
    if (!f) {
        dt_warn("tripwire", "open %s", cfg->canary_log);
        if (fd >= 0) close(fd);
        return;
    }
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
    (void)DT3_ERR(MPCP_ERR_TRIPWIRE, "tripwire: %s - the keys were wiped and the session ended", what);
}

static void dt3_link_close(dt3_link_t *L)
{
    if (L->fd >= 0) dt3_sock_close(L->fd);
    L->fd = -1;
    if (L->sec) {
        sodium_free(L->sec);
        L->sec = NULL;
    }
    sodium_memzero(L->peer_eph, sizeof(L->peer_eph));
    sodium_memzero(L->peer_nonce, sizeof(L->peer_nonce));
    sodium_memzero(L->my_nonce, sizeof(L->my_nonce));
}

/* Socket + secure memory + fresh ephemeral key.  No long-term keys yet. */
static int dt3_link_socket(dt3_link_t *L, const mpcp_config_t *cfg,
                           bool is_sender, uint16_t local_port)
{
    memset(L, 0, sizeof(*L));
    L->fd = -1;
    L->cfg = cfg;
    L->is_sender = is_sender;
    L->local_port = local_port;
    L->sel = -1;
    L->rekey_ns = DT3_REKEY_NS;
    const char *lp = getenv("DELTA_T_TEST_LOSS_PPM");
    if (lp) L->loss_ppm = (uint32_t)strtoul(lp, NULL, 10);

    L->sec = sodium_malloc(sizeof(dt3_secrets_t));
    if (!L->sec) return DT3_ERR(MPCP_ERR_ALLOC, "no locked memory for the session keys");
    sodium_memzero(L->sec, sizeof(*L->sec));

    /* One dual-stack socket serves IPv4 and IPv6 peers alike. */
    int fd = dt3_have_v6() ? socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) : -1;
    if (fd >= 0) {
        int off = 0;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
#ifdef IPV6_ADDR_PREFERENCES
        /* Send from the stable address (the one printed and stored by the
         * peer), not a rotating privacy address, so firewalls at both ends
         * see one consistent flow. */
        int pref = IPV6_PREFER_SRC_PUBLIC;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_ADDR_PREFERENCES, &pref, sizeof(pref));
#endif
        L->fam = AF_INET6;
    } else {
        fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        L->fam = AF_INET;
    }
    if (fd < 0) {
        (void)DT3_SYS(MPCP_ERR_IO, "open a UDP socket");
        dt3_link_close(L);
        return MPCP_ERR_IO;
    }
    L->fd = fd;
    int bufsz = 8 * 1024 * 1024;
#ifdef SO_RCVBUFFORCE
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &bufsz, sizeof(bufsz)) != 0)
#endif
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
#ifdef SO_SNDBUFFORCE
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &bufsz, sizeof(bufsz)) != 0)
#endif
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
#ifdef IP_MTU_DISCOVER
    int pmtu = IP_PMTUDISC_DONT; /* 1280 B datagrams: never rely on PMTU */
    setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu));
#endif
    struct sockaddr_storage a;
    socklen_t al = 0;
    memset(&a, 0, sizeof(a));
    if (L->fam == AF_INET6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&a;
        a6->sin6_family = AF_INET6;
        a6->sin6_addr = in6addr_any;
        a6->sin6_port = htons(local_port);
        al = sizeof(*a6);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&a;
        a4->sin_family = AF_INET;
        a4->sin_addr.s_addr = htonl(INADDR_ANY);
        a4->sin_port = htons(local_port);
        al = sizeof(*a4);
    }
    int brc = bind(fd, (struct sockaddr *)&a, al);
    if (brc != 0 && errno == EADDRINUSE && is_sender && local_port != 0) {
        /* A sender reaches out first, so any port works for it. */
        printf("  Port %u is busy (Delta-T already running?) - sending from a random port.\n", local_port);
        local_port = 0;
        if (L->fam == AF_INET6) ((struct sockaddr_in6 *)&a)->sin6_port = 0;
        else ((struct sockaddr_in *)&a)->sin_port = 0;
        brc = bind(fd, (struct sockaddr *)&a, al);
    }
    if (brc != 0) {
        int e = errno;
        (void)DT3_SYS(MPCP_ERR_IO, "bind UDP port %u", local_port);
        if (e == EADDRINUSE)
            dt3_hint("another program (another Delta-T, server mode?) holds it: stop it, or use\n"
                     "another port (--port, or port_base in the settings)");
        else if (e == EACCES) dt3_hint("ports below 1024 need root: use 1024-65535");
        dt3_link_close(L);
        return MPCP_ERR_IO;
    }
    if (local_port == 0) {
        dt3_addr_t me;
        al = sizeof(a);
        if (getsockname(fd, (struct sockaddr *)&a, &al) == 0 && dt3_addr_from_sa(&me, (struct sockaddr *)&a))
            L->local_port = ntohs(me.sin6_port);
    }
    crypto_box_keypair(L->eph_pk, L->sec->eph_sk);
    randombytes_buf(L->my_nonce, sizeof(L->my_nonce));
    return MPCP_OK;
}

/* Outer-layer keys for the HELLO exchange, one per direction. */
static void dt3_set_boot(dt3_link_t *L)
{
    uint8_t s2r[32], r2s[32];
    dt3_kdf(s2r, L->sec->k_link, "dt3 boot s2r", NULL, 0);
    dt3_kdf(r2s, L->sec->k_link, "dt3 boot r2s", NULL, 0);
    memcpy(L->sec->boot_tx, L->is_sender ? s2r : r2s, 32);
    memcpy(L->sec->boot_rx, L->is_sender ? r2s : s2r, 32);
    sodium_memzero(s2r, 32);
    sodium_memzero(r2s, 32);
}

/* PSK session: Argon2id makes offline guessing of a captured handshake
 * expensive; the 60-bit minimum makes it infeasible. */
static int dt3_link_use_psk(dt3_link_t *L)
{
    static const uint8_t salt[crypto_pwhash_SALTBYTES] = "Delta-T/v3/psk!";
    if (crypto_pwhash(L->sec->k_link, 32, L->cfg->psk, L->cfg->psk_len, salt,
                      crypto_pwhash_OPSLIMIT_INTERACTIVE,
                      crypto_pwhash_MEMLIMIT_INTERACTIVE,
                      crypto_pwhash_ALG_ARGON2ID13) != 0)
        return DT3_ERR(MPCP_ERR_ALLOC, "no memory to turn the one-time code into a key (Argon2id, 64 MB)");
    L->ncand = 0;
    dt3_set_boot(L);
    return MPCP_OK;
}

static int dt3_link_open(dt3_link_t *L, const mpcp_config_t *cfg,
                         bool is_sender, uint16_t local_port)
{
    int rc = dt3_link_socket(L, cfg, is_sender, local_port);
    if (rc == MPCP_OK && (rc = dt3_link_use_psk(L)) != MPCP_OK) dt3_link_close(L);
    return rc;
}

static const uint8_t *g_dt3_own_sk; /* a server's worker is handed the key: it cannot read the file */

/* This install's Ed25519 identity; created on first use. */
static int dt3_identity(const mpcp_config_t *cfg, uint8_t sk[64], uint8_t pk[32])
{
    if (g_dt3_own_sk) {
        memcpy(sk, g_dt3_own_sk, 64);
        crypto_sign_ed25519_sk_to_pk(pk, sk);
        return MPCP_OK;
    }
    char path[600];
    snprintf(path, sizeof(path), "%s/mpcp_ed25519.sk", cfg->auth_keydir);
    int rc = access(path, F_OK) != 0 ? mpcp_ed25519_keygen(cfg->auth_keydir) : MPCP_OK;
    if (rc == MPCP_OK) rc = mpcp_ed25519_load_sk(cfg->auth_keydir, sk);
    if (rc != MPCP_OK) return rc;
    crypto_sign_ed25519_sk_to_pk(pk, sk);
    return MPCP_OK;
}

static void dt3_select(dt3_link_t *L, int i, bool peer_is_sender)
{
    if (L->flex_role) L->is_sender = !peer_is_sender;
    memcpy(L->sec->k_link, L->sec->cand_k[i], 32);
    memcpy(L->ed_peer_pk, L->cand_pk[i], 32);
    L->ed_auth = true;
    L->sel = i;
    L->sel_ns = mpcp_now_ns();
    dt3_set_boot(L);
}

/* Contact session(s).  One contact: we know who we talk to (initiator).
 * Several: whichever contact's key opens an incoming HELLO is selected
 * (responder / server).  ip_check: also require the contact's stored
 * address as the packet source. */
/* ---------------------------------------------------------------------
 * Server mode: what outlasts a single session.
 *
 * Contacts' names are looked up by a thread of their own, again and again,
 * so a DNS outage or a new dynamic address needs no restart and packets
 * never wait for a name server.
 * --------------------------------------------------------------------- */
typedef struct {
    pthread_mutex_t mu;
    int refs;
    bool stop;
    int n;
    uint32_t gen; /* changes with any address */
    struct {
        char alias[ALIAS_LEN], host[128];
        uint16_t port;
        dt3_addr_t ip[DT3_MAX_ADDR]; /* the last ones that worked */
        int nip;
        bool failing;
        uint64_t due, wait; /* ns */
    } e[MAX_CONTACTS];
} dt3_names_t;

static uint64_t g_dt3_names_every = 120000000000ULL; /* between lookups of a name that works */
static uint64_t g_dt3_names_retry = 2000000000ULL;   /* ... doubling up to that when it fails */
static int (*g_dt3_lookup)(const char *, uint16_t, dt3_addr_t *, int) = dt3_resolve; /* tests: a fake */

struct dt3_srv_s {
    const mpcp_config_t *cfg;
    dt3_names_t *names;
    atomic_uchar *revoked;            /* by place in the contact list; set from outside  */
    uint64_t hold_until[MAX_CONTACTS]; /* a contact that blocked the server waits a while */
    uint32_t refused, garbage, limited; /* since the last report */
    dt3_addr_t last;
    uint64_t reported_ns;
};

static bool dt3_srv_out(const dt3_srv_t *v, int i, uint64_t now)
{
    return atomic_load(&v->revoked[i]) || now < v->hold_until[i];
}

static bool dt3_is_ip(const char *h)
{
    uint8_t a[16];
    return inet_pton(AF_INET, h, a) == 1 || inet_pton(AF_INET6, h, a) == 1;
}

static void dt3_names_put(dt3_names_t *N)
{
    pthread_mutex_lock(&N->mu);
    bool last = --N->refs == 0;
    N->stop = true;
    pthread_mutex_unlock(&N->mu);
    if (!last) return;
    pthread_mutex_destroy(&N->mu);
    free(N);
}

static void *dt3_names_thread(void *arg)
{
    dt3_names_t *N = arg;
    pthread_mutex_lock(&N->mu);
    while (!N->stop) {
        for (int i = 0; i < N->n && !N->stop; i++) {
            if (dt3_is_ip(N->e[i].host) || mpcp_now_ns() < N->e[i].due) continue;
            dt3_addr_t a[DT3_MAX_ADDR];
            pthread_mutex_unlock(&N->mu); /* may take long */
            int k = g_dt3_lookup(N->e[i].host, N->e[i].port, a, DT3_MAX_ADDR);
            const char *why = k <= 0 && g_cause.rc ? g_cause.text : "no address";
            pthread_mutex_lock(&N->mu);
            if (N->stop) break;
            if (k > 0) {
                if (N->e[i].failing) printf("  %s (%s) resolves again.\n", N->e[i].host, N->e[i].alias);
                if (k != N->e[i].nip || memcmp(a, N->e[i].ip, sizeof(a[0]) * (size_t)k) != 0) {
                    memcpy(N->e[i].ip, a, sizeof(a[0]) * (size_t)k);
                    N->e[i].nip = k;
                    N->gen++;
                }
                N->e[i].wait = 0;
            } else if (!N->e[i].failing) {
                dt_warnx("contacts", "%s: %s - %s, trying again", N->e[i].alias, why,
                         N->e[i].nip ? "keeping the last address" : "refused until it resolves");
            }
            N->e[i].failing = k <= 0;
            if (k <= 0) N->e[i].wait = N->e[i].wait ? N->e[i].wait * 2 : g_dt3_names_retry;
            if (k > 0 || N->e[i].wait > g_dt3_names_every) N->e[i].wait = g_dt3_names_every;
            N->e[i].due = mpcp_now_ns() + N->e[i].wait;
            if (k > 0) N->e[i].wait = 0;
            fflush(stdout);
        }
        pthread_mutex_unlock(&N->mu);
        ui_sleep_ms(100);
        pthread_mutex_lock(&N->mu);
    }
    pthread_mutex_unlock(&N->mu);
    dt3_names_put(N);
    return NULL;
}

/* The thread is never waited for: a lookup under way may take long.
 * lookup: false in a worker, which is told the addresses. */
static dt3_names_t *dt3_names_new(mpcp_contact_t *const *list, int n, bool lookup)
{
    dt3_names_t *N = calloc(1, sizeof(*N));
    if (!N) return NULL;
    pthread_mutex_init(&N->mu, NULL);
    N->refs = lookup ? 2 : 1;
    N->n = n;
    N->gen = 1;
    for (int i = 0; i < n; i++) {
        snprintf(N->e[i].alias, sizeof(N->e[i].alias), "%s", list[i]->alias);
        snprintf(N->e[i].host, sizeof(N->e[i].host), "%s", list[i]->host);
        N->e[i].port = list[i]->port;
        if (lookup && dt3_is_ip(list[i]->host)) N->e[i].nip = dt3_resolve(list[i]->host, list[i]->port, N->e[i].ip, DT3_MAX_ADDR);
    }
    pthread_t th;
    if (!lookup) return N;
    if (pthread_create(&th, NULL, dt3_names_thread, N) != 0) {
        pthread_mutex_destroy(&N->mu);
        free(N);
        return NULL;
    }
    pthread_detach(th);
    return N;
}

/* Bring the addresses each contact may come from up to date. */
static void dt3_names_apply(dt3_link_t *L)
{
    dt3_names_t *N = L->srv->names;
    pthread_mutex_lock(&N->mu);
    if (L->names_gen != N->gen) {
        for (int k = 0; k < L->ncand; k++) {
            int i = L->cand_src[k];
            memcpy(L->cand_ip[k], N->e[i].ip, sizeof(L->cand_ip[k]));
            L->cand_nip[k] = (uint8_t)N->e[i].nip;
        }
        L->names_gen = N->gen;
    }
    pthread_mutex_unlock(&N->mu);
}

static int dt3_link_use_contacts(dt3_link_t *L, mpcp_contact_t *const *list, int n,
                                 bool flex_role, bool ip_check)
{
    if (n <= 0 || n > MAX_CONTACTS) return dt3_as(DT_EX_NOUSER, DT3_ERR(MPCP_ERR_PARAM, "no contact to talk to"));
    int k = 0, rc = dt3_identity(L->cfg, L->sec->ed_sk, L->my_pk);
    if (rc != MPCP_OK) return rc;
    for (int i = 0; i < n; i++) {
        const mpcp_contact_t *c = list[i];
        if (!c->paired) continue;
        bool check = L->srv != NULL; /* then the addresses come from dt3_names_apply */
        if (L->srv && atomic_load(&L->srv->revoked[i])) continue;
        if (ip_check && !L->srv) {
            int na = dt3_resolve(c->host, c->port, L->cand_ip[k], DT3_MAX_ADDR);
            if (na <= 0) {
                dt_warnx("contacts", "%s: %s - skipped", c->alias, g_cause.text);
                continue;
            }
            L->cand_nip[k] = (uint8_t)na;
            check = true;
        }
        L->cand_ip_check[k] = check;
        L->cand_src[k] = i;
        memcpy(L->sec->cand_k[k], c->secret, 32);
        memcpy(L->cand_pk[k], c->pk, 32);
        k++;
    }
    if (k == 0) return dt3_as(DT_EX_NOUSER, DT3_ERR(MPCP_ERR_PARAM, "no paired contact to talk to"));
    L->ncand = k;
    L->flex_role = flex_role;
    if (L->srv) dt3_names_apply(L);
    if (k == 1 && !flex_role) dt3_select(L, 0, !L->is_sender);
    return MPCP_OK;
}

/* Responder gave up on a half-open handshake: forget the peer, new keys. */
static void dt3_link_unselect(dt3_link_t *L)
{
    if (L->ncand <= 1 && !L->flex_role) return;
    L->sel = -1;
    L->have_keys = L->confirmed = L->ed_auth = L->peer_known = false;
    sodium_memzero(L->sec->k_link, 32);
    sodium_memzero(L->sec->boot_tx, 32);
    sodium_memzero(L->sec->boot_rx, 32);
    sodium_memzero(L->sec->sess_tx, 32);
    sodium_memzero(L->sec->sess_rx, 32);
    crypto_box_keypair(L->eph_pk, L->sec->eph_sk);
    randombytes_buf(L->my_nonce, sizeof(L->my_nonce));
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
    dt3_put64(pt + 24, L->tx_ctr++);
    if (blen) memcpy(pt + DT3_HDR, body, blen);
    memset(pt + DT3_HDR + blen, 0, DT3_PT - DT3_HDR - blen);
    uint8_t wire[DT3_WIRE];
    randombytes_buf(wire, DT3_NONCE);
    crypto_aead_xchacha20poly1305_ietf_encrypt(wire + DT3_NONCE, NULL, pt, DT3_PT,
                                               NULL, 0, NULL, wire, key);
    sodium_memzero(pt, sizeof(pt));
    if (L->loss_ppm && randombytes_uniform(1000000u) < L->loss_ppm)
        return DT3_WIRE; /* simulated loss */
    for (int attempt = 0; attempt < 50; attempt++) {
        ssize_t n = dt3_sendto(L->fd, L->fam, wire, DT3_WIRE, &L->peer);
        if (n >= 0) return n;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
            struct pollfd p = { .fd = L->fd, .events = POLLOUT, .revents = 0 };
            (void)poll(&p, 1, 2);
            continue;
        }
        return -1; /* e.g. ECONNREFUSED / unreachable: ARQ will retry */
    }
    return -1;
}

static ssize_t dt3_send(dt3_link_t *L, uint8_t type, uint32_t aux, uint64_t seq,
                        const void *body, size_t blen)
{
    if (!L->have_keys) return -1;
    uint64_t now = mpcp_now_ns();
    if (now - L->tx_epoch_ns >= L->rekey_ns) {
        uint8_t nk[32];
        dt3_kdf(nk, L->sec->sess_tx, "dt3 ratchet", NULL, 0);
        memcpy(L->sec->sess_tx, nk, 32);
        sodium_memzero(nk, 32);
        L->tx_epoch_ns = now;
        L->tx_epochs++;
    }
    return dt3_tx_raw(L, L->sec->sess_tx, type, aux, seq, body, blen);
}

/* HELLO signatures cover the sender's HELLO fields, its time AND the
 * intended recipient's identity key: a HELLO cannot be replayed to anyone
 * else, and not to the same peer once it has seen a newer one. */
#define DT3_SIGMSG 108u
static void dt3_hello_sigmsg(uint8_t m[DT3_SIGMSG], const uint8_t *hello, const uint8_t rcpt_pk[32])
{
    memcpy(m, hello, 68);
    memcpy(m + 68, hello + 100, 8);
    memcpy(m + 76, rcpt_pk, 32);
}

/* Wall-clock time for HELLOs, strictly increasing within this process. */
static uint64_t dt3_hello_time(void)
{
    static uint64_t last;
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t now = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    pthread_mutex_lock(&mu);
    if (now <= last) now = last + 1;
    last = now;
    pthread_mutex_unlock(&mu);
    return now;
}

/* Newest HELLO time accepted per link key and sender role, for as long as
 * this process runs (a server runs for days).  A HELLO that starts a new
 * session must be newer: a recorded one, replayed, is refused instead of
 * tearing down a handshake in progress or holding a server busy. */
#define DT3_SEEN_MAX 256
typedef struct {
    uint8_t id[16];
    uint64_t ts;
} dt3_seen_t;
static dt3_seen_t g_dt3_seen[DT3_SEEN_MAX];
static int g_dt3_nseen;
static pthread_mutex_t g_dt3_seen_mu = PTHREAD_MUTEX_INITIALIZER;

static void dt3_seen_id(const uint8_t k_link[32], uint8_t role, uint8_t id[16])
{
    crypto_generichash(id, 16, &role, 1, k_link, 32);
}

/* Is ts newer than every HELLO accepted under id?  commit: record it. */
static bool dt3_seen_newer(const uint8_t id[16], uint64_t ts, bool commit)
{
    pthread_mutex_lock(&g_dt3_seen_mu);
    int at = -1, oldest = 0;
    for (int i = 0; i < g_dt3_nseen; i++) {
        if (sodium_memcmp(g_dt3_seen[i].id, id, 16) == 0) at = i;
        if (g_dt3_seen[i].ts < g_dt3_seen[oldest].ts) oldest = i;
    }
    bool newer = at < 0 || ts > g_dt3_seen[at].ts;
    if (commit && newer) {
        if (at < 0) at = g_dt3_nseen < DT3_SEEN_MAX ? g_dt3_nseen++ : oldest; /* full: forget the stalest */
        memcpy(g_dt3_seen[at].id, id, 16);
        g_dt3_seen[at].ts = ts;
    }
    pthread_mutex_unlock(&g_dt3_seen_mu);
    if (commit && newer && g_dt3_ctl >= 0) { /* for the sessions after this one */
        dt3_msg_t m = { .type = DT3_M_SEEN, .a = ts };
        memcpy(m.id, id, 16);
        dt3_report(&m, true);
    }
    return newer;
}

/* Sliding-window replay check on an authenticated packet counter: each
 * counter is accepted once, and none more than DT3_REPLAY behind the
 * newest.  Only called after the packet decrypted. */
static bool dt3_replay_ok(dt3_link_t *L, uint64_t c)
{
    if (c == UINT64_MAX) return false;
    if (c >= L->rx_top) {
        uint64_t gap = c + 1 - L->rx_top; /* counters skipped over: their bits restart */
        if (gap >= DT3_REPLAY) memset(L->rx_win, 0, sizeof(L->rx_win));
        else
            for (uint64_t k = L->rx_top; k <= c; k++) L->rx_win[(k % DT3_REPLAY) / 64u] &= ~(1ULL << (k % 64u));
        L->rx_top = c + 1;
    } else if (L->rx_top - c > DT3_REPLAY) {
        return false; /* older than the window */
    }
    uint64_t *w = &L->rx_win[(c % DT3_REPLAY) / 64u], bit = 1ULL << (c % 64u);
    if (*w & bit) return false;
    *w |= bit;
    return true;
}

/* Point the link at a peer: HELLOs go to every address it resolved to. */
static void dt3_link_dial(dt3_link_t *L, const dt3_peer_t *p)
{
    if (p->n <= 0) return;
    L->ndial = p->n;
    memcpy(L->dial, p->a, sizeof(p->a[0]) * (size_t)p->n);
    L->peer = p->a[0];
    L->peer_known = true;
}

static void dt3_send_hello(dt3_link_t *L)
{
    uint8_t b[DT3_HELLO_LEN];
    memset(b, 0, sizeof(b));
    b[0] = L->is_sender ? DT3_ROLE_SENDER : DT3_ROLE_RECEIVER;
    b[1] = L->pairing ? DT3_PAIR_VERSION : DT3_VERSION;
    if (L->pairing && !L->have_keys && !L->ver_clash && ++L->hellos % 5u == 0) {
        /* A device from before version 6 that waits says nothing to ours.
         * Ask in its own, marked: only to tell the user what is wrong. */
        b[1] = DT3_VERSION;
        b[3] = DT3_PAIR_VERSION;
    }
    b[2] = L->ed_auth ? 1u : 0u;
    memcpy(b + 4, L->eph_pk, 32);
    memcpy(b + 36, L->my_nonce, 32);
    if (L->have_keys) memcpy(b + 68, L->peer_nonce, 32);
    dt3_put64(b + 100, dt3_hello_time());
    if (L->ed_auth) {
        uint8_t m[DT3_SIGMSG];
        dt3_hello_sigmsg(m, b, L->ed_peer_pk);
        crypto_sign_detached(b + 108, NULL, m, sizeof(m), L->sec->ed_sk);
    }
    if (!L->have_keys && L->ndial > 1) {
        /* several addresses (IPv4 and IPv6, ...): try all, the first
         * authenticated answer decides (dt3_on_hello adopts its source) */
        for (int i = 0; i < L->ndial; i++) {
            L->peer = L->dial[i];
            (void)dt3_tx_raw(L, L->sec->boot_tx, DT3_T_HELLO, 0, 0, b, sizeof(b));
        }
        L->peer = L->dial[0];
    } else {
        (void)dt3_tx_raw(L, L->sec->boot_tx, DT3_T_HELLO, 0, 0, b, sizeof(b));
    }
    L->last_hello_ns = mpcp_now_ns();
}

static int dt3_derive_session(dt3_link_t *L)
{
    uint8_t ctx[32 * 5];
    if (crypto_scalarmult(ctx + 128, L->sec->eph_sk, L->peer_eph) != 0)
        return DT3_ERR(MPCP_ERR_CRYPTO, "the other side sent an unusable session key");
    const uint8_t *s_pk = L->is_sender ? L->eph_pk : L->peer_eph;
    const uint8_t *r_pk = L->is_sender ? L->peer_eph : L->eph_pk;
    const uint8_t *s_n = L->is_sender ? L->my_nonce : L->peer_nonce;
    const uint8_t *r_n = L->is_sender ? L->peer_nonce : L->my_nonce;
    memcpy(ctx, s_pk, 32);
    memcpy(ctx + 32, r_pk, 32);
    memcpy(ctx + 64, s_n, 32);
    memcpy(ctx + 96, r_n, 32);
    /* the link key (PSK or pair secret) is mixed in: breaking X25519 alone
     * (e.g. a future quantum computer) does not reveal recorded sessions */
    uint8_t master[32], s2r[32], r2s[32];
    dt3_kdf(master, L->sec->k_link, "dt3 session", ctx, sizeof(ctx));
    dt3_kdf(s2r, master, "dt3 s2r", NULL, 0);
    dt3_kdf(r2s, master, "dt3 r2s", NULL, 0);
    dt3_kdf(L->sec->exporter, master, "dt3 exporter", NULL, 0);
    memcpy(L->sec->sess_tx, L->is_sender ? s2r : r2s, 32);
    memcpy(L->sec->sess_rx, L->is_sender ? r2s : s2r, 32);
    dt3_kdf(L->sec->rx_next, L->sec->sess_rx, "dt3 ratchet", NULL, 0);
    L->rx_prev_ok = false;
    L->tx_epoch_ns = mpcp_now_ns();
    L->tx_epochs = L->rx_epochs = 0;
    L->tx_ctr = L->rx_top = 0; /* new keys: counters start over */
    memset(L->rx_win, 0, sizeof(L->rx_win));
    sodium_memzero(ctx, sizeof(ctx));
    sodium_memzero(master, 32);
    sodium_memzero(s2r, 32);
    sodium_memzero(r2s, 32);
    return MPCP_OK;
}

/* Returns true if the HELLO was accepted (keys derived or same session). */
static bool dt3_on_hello(dt3_link_t *L, const uint8_t *b, size_t blen,
                         const dt3_addr_t *from)
{
    if (blen < DT3_HELLO_LEN) return false;
    if (L->pairing && b[1] == DT3_VERSION && b[3] == DT3_PAIR_VERSION) return false; /* it pairs as we do */
    if (b[1] != (L->pairing ? DT3_PAIR_VERSION : DT3_VERSION)) {
        L->ver_clash = true;
        if (L->pairing && !L->have_keys) { /* it is told, see dt3_handshake */
            L->peer = *from;
            L->peer_known = true;
        }
        return false;
    }
    uint8_t my_role = L->is_sender ? DT3_ROLE_SENDER : DT3_ROLE_RECEIVER;
    if (b[0] == my_role) {
        L->role_clash = true;
        return false;
    }
    if (L->ed_auth) {
        uint8_t m[DT3_SIGMSG];
        dt3_hello_sigmsg(m, b, L->my_pk);
        if (!(b[2] & 1u) ||
            crypto_sign_verify_detached(b + 108, m, sizeof(m), L->ed_peer_pk) != 0) {
            L->bad_sig = true;
            return false;
        }
    }
    const uint8_t *eph = b + 4, *nonce = b + 36, *seen = b + 68;
    uint64_t ts = dt3_get64(b + 100);
    uint8_t id[16];
    dt3_seen_id(L->sec->k_link, b[0], id);
    bool peer_saw_us = sodium_memcmp(seen, L->my_nonce, 32) == 0;
    if (L->have_keys && sodium_memcmp(nonce, L->peer_nonce, 32) == 0 &&
        sodium_memcmp(eph, L->peer_eph, 32) == 0) {
        /* same peer session: maybe its NAT mapping moved.  Each resend is
         * newer; a copy played back from elsewhere is not, and moves nothing */
        if (!dt3_seen_newer(id, ts, true)) return true;
        L->peer = *from;
        L->peer_known = true;
        L->last_rx_ns = mpcp_now_ns();
        if (peer_saw_us) L->confirmed = true;
        /* the peer only sends HELLOs while it is still unconfirmed: answer */
        if (mpcp_now_ns() - L->last_hello_ns > 50000000ULL) dt3_send_hello(L);
        return true;
    }
    if (L->locked) return false; /* a different session while transferring: ignore */
    if (!dt3_seen_newer(id, ts, false)) {
        L->stale_hello = true; /* a recording, or the peer's clock went back */
        return false;
    }
    memcpy(L->peer_eph, eph, 32);
    memcpy(L->peer_nonce, nonce, 32);
    if (dt3_derive_session(L) != MPCP_OK) {
        L->have_keys = false;
        return false;
    }
    (void)dt3_seen_newer(id, ts, true);
    L->have_keys = true;
    L->confirmed = peer_saw_us;
    L->peer = *from;
    L->peer_known = true;
    L->last_rx_ns = mpcp_now_ns();
    dt3_send_hello(L);
    return true;
}

static bool dt3_open(uint8_t pt[DT3_PT], const uint8_t *wire, const uint8_t key[32])
{
    return crypto_aead_xchacha20poly1305_ietf_decrypt(pt, NULL, NULL,
                                                      wire + DT3_NONCE, DT3_WIRE - DT3_NONCE, NULL, 0, wire, key) == 0;
}

/* Responder with several contacts: find whose key opens this HELLO. */
static void dt3_try_candidates(dt3_link_t *L, const uint8_t *wire, const dt3_addr_t *from)
{
    bool ip_match = false, may[MAX_CONTACTS];
    uint8_t pt[DT3_PT], k[32];
    uint64_t now = mpcp_now_ns();
    for (int i = 0; i < L->ncand; i++) {
        may[i] = !L->cand_ip_check[i];
        for (int j = 0; !may[i] && j < L->cand_nip[i]; j++) may[i] = dt3_addr_net_eq(&L->cand_ip[i][j], from);
        ip_match |= may[i];
        if (L->srv && dt3_srv_out(L->srv, L->cand_src[i], now)) may[i] = false;
    }
    if (!ip_match) {
        L->ip_rejects++;
        L->last_reject = *from;
        return;
    }
    if (!dt3_limit_ok(&L->lim, from, now)) {
        L->limited++;
        L->last_reject = *from;
        return;
    }
    for (int i = 0; i < L->ncand && L->sel < 0; i++) {
        if (!may[i]) continue;
        for (int d = 0; d < 2; d++) {
            bool peer_is_sender = (d == 0);
            if (!L->flex_role && peer_is_sender == L->is_sender) continue;
            dt3_kdf(k, L->sec->cand_k[i], peer_is_sender ? "dt3 boot s2r" : "dt3 boot r2s", NULL, 0);
            bool ok = dt3_open(pt, wire, k);
            sodium_memzero(k, sizeof(k));
            if (!ok) continue;
            uint16_t blen = dt3_get16(pt + 2);
            if (pt[0] == DT3_T_HELLO && blen <= DT3_BODY) {
                dt3_select(L, i, peer_is_sender);
                if (!dt3_on_hello(L, pt + DT3_HDR, blen, from)) dt3_link_unselect(L);
            }
            sodium_memzero(pt, sizeof(pt));
            return;
        }
    }
    sodium_memzero(pt, sizeof(pt));
    L->noise++;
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
    dt3_addr_t from;
    ssize_t n = dt3_recvfrom(L->fd, wire, sizeof(wire), &from);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ||
            errno == ECONNREFUSED || errno == EHOSTUNREACH || errno == ENETUNREACH)
            return 0;
        return DT3_SYS(MPCP_ERR_IO, "receive on UDP port %u", L->local_port);
    }
    if (n != (ssize_t)DT3_WIRE) return 0;
    if (L->ncand > 0 && L->sel < 0) { /* nobody selected yet */
        dt3_try_candidates(L, wire, &from);
        return 0;
    }
    /* responder: the contact it is half-way through a handshake with went
     * quiet (a lone replayed HELLO, or it gave up): let another one in */
    if (L->srv && atomic_load(&L->srv->revoked[L->cand_src[L->sel]]))
        return DT3_ERR(MPCP_ERR_ABORTED, "the contact was removed");
    if (!L->confirmed && L->flex_role && !dt3_limit_ok(&L->lim, &from, mpcp_now_ns())) {
        L->limited++;
        L->last_reject = from;
        return 0;
    }
    bool stale = (L->ncand > 1 || L->flex_role) && !L->confirmed && mpcp_now_ns() - L->last_rx_ns > 1000000000ULL;
    uint8_t pt[DT3_PT];
    bool sess = false;
    if (L->have_keys) {
        if (dt3_open(pt, wire, L->sec->sess_rx)) {
            sess = true;
        } else if (dt3_open(pt, wire, L->sec->rx_next)) {
            /* peer ratcheted: advance, keep one previous epoch for stragglers */
            memcpy(L->sec->rx_prev, L->sec->sess_rx, 32);
            memcpy(L->sec->sess_rx, L->sec->rx_next, 32);
            dt3_kdf(L->sec->rx_next, L->sec->sess_rx, "dt3 ratchet", NULL, 0);
            L->rx_prev_ok = true;
            L->rx_epochs++;
            sess = true;
        } else if (L->rx_prev_ok && dt3_open(pt, wire, L->sec->rx_prev)) {
            sess = true;
        }
    }
    if (!sess && !dt3_open(pt, wire, L->sec->boot_rx)) {
        if (stale) {
            dt3_link_unselect(L);
            dt3_try_candidates(L, wire, &from);
            return 0;
        }
        L->noise++;
        /* Forged or tampered datagrams from the peer's address while the
         * session runs: someone is injecting.  Counted and reported after
         * the session; they are dropped either way. */
        if (L->locked && L->peer_known && dt3_addr_ip_eq(&from, &L->peer)) L->auth_fail++;
        return 0;
    }
    uint8_t type = pt[0];
    uint16_t blen = dt3_get16(pt + 2);
    if (blen > DT3_BODY || (sess && !dt3_replay_ok(L, dt3_get64(pt + 24)))) {
        if (blen <= DT3_BODY) L->replays++;
        sodium_memzero(pt, sizeof(pt));
        return 0;
    }
    if (!sess) {
        if (type == DT3_T_HELLO) (void)dt3_on_hello(L, pt + DT3_HDR, blen, &from);
        sodium_memzero(pt, sizeof(pt));
        return 0;
    }
    if (type == DT3_T_HELLO) {
        sodium_memzero(pt, sizeof(pt));
        return 0;
    }
    L->confirmed = true;
    L->last_rx_ns = mpcp_now_ns();
    if (!dt3_addr_eq(&from, &L->peer)) L->peer = from; /* authenticated NAT rebinding */
    pk->type = type;
    pk->aux = dt3_get32(pt + 4);
    pk->seq = dt3_get64(pt + 8);
    pk->ts = dt3_get64(pt + 16);
    pk->blen = blen;
    memcpy(pk->body, pt + DT3_HDR, blen);
    pk->from = from;
    sodium_memzero(pt, sizeof(pt));
    return 1;
}

/* Hole punching + key agreement.  Both peers fire HELLOs at each other every
 * 200 ms until each holds the session keys and knows the other does too.
 * The outbound HELLOs open the local NAT mapping; the peer's open theirs. */
static uint64_t g_dt3_halfopen_ns = 15000000000ULL; /* a contact that started but never finished */
static bool dt3_srv_tick(dt3_link_t *L);

/* Nobody could be reached: which of the many reasons is it? */
static int dt3_no_handshake(const dt3_link_t *L, uint32_t timeout_s)
{
    char to[96] = "the other side";
    if (L->peer_known) dt3_addr_str(&L->peer, true, to, sizeof(to));
    int rc = DT3_ERR(MPCP_ERR_TIMEOUT, "no session with %s within %u s", to, timeout_s);
    if (L->ver_clash) dt3_hint("the peer runs a different Delta-T version: both sides must update");
    else if (L->role_clash) dt3_hint("the peer chose the same mode: one side must send, the other receive");
    else if (L->bad_sig) dt3_hint("the peer's identity signature did not verify: pair again");
    else if (L->stale_hello)
        dt3_hint("a handshake older than one already seen from that key was refused: a recording\n"
                 "played back, or the peer's clock went back.  If its clock was changed, restart\n"
                 "Delta-T on this side");
    else if (L->noise > 0)
        dt3_hint("%u packet(s) arrived but failed authentication: %s mismatch?", L->noise, L->ncand ? "contact keys" : "PSK");
    else if (L->peer_known)
        dt3_hint("nothing came back: check the peer's address and port, that it is running, and that\n"
                 "BOTH sides entered each other's address if both are behind NAT");
    else dt3_hint("nobody connected: does the other side use this device's current address?");
    return rc;
}

static int dt3_stopped(void)
{
    return DT3_ERR(MPCP_ERR_IO, "stopped");
}

static int dt3_handshake(dt3_link_t *L, uint32_t timeout_s)
{
    uint64_t start = mpcp_now_ns();
    uint64_t deadline = timeout_s ? start + (uint64_t)timeout_s * 1000000000ULL : UINT64_MAX;
    while (!(L->have_keys && L->confirmed)) {
        if (g_dt3_interrupted) return dt3_stopped();
        if (L->pairing && L->ver_clash && !L->have_keys) {
            for (int i = 0; i < 3; i++) dt3_send_hello(L); /* so that the other side can tell, too */
            return DT3_ERR(MPCP_ERR_VERSION, "%s", mpcp_strerror(MPCP_ERR_VERSION));
        }
        uint64_t now = mpcp_now_ns();
        if (now >= deadline) return dt3_no_handshake(L, timeout_s);
        /* responder: a contact that started but never finished is dropped */
        if (L->ncand > 0 && (L->ncand > 1 || L->flex_role) && L->sel >= 0 &&
            !L->confirmed && (now - L->last_rx_ns > g_dt3_halfopen_ns || now - L->sel_ns > g_dt3_halfopen_ns)) {
            if (L->srv && L->ncand > 1) /* the others first */
                L->srv->hold_until[L->cand_src[L->sel]] = now + g_dt3_halfopen_ns / 3;
            dt3_link_unselect(L);
        }
        if (L->srv && !dt3_srv_tick(L)) return DT3_ERR(MPCP_ERR_ABORTED, "no paired contact is left");
        if (L->peer_known && now - L->last_hello_ns >= 200000000ULL &&
            (L->ncand == 0 || L->sel >= 0))
            dt3_send_hello(L);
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
    bool ok;
    bool symmetric;
    dt3_addr_t mapped;
} dt3_stun_t;

/* The mapped address in a STUN Binding success response (RFC 5389) to the
 * request with this transaction id: the XOR form preferred, the plain one
 * accepted. */
static bool dt3_stun_parse(const uint8_t *r, size_t n, const uint8_t txid[12], dt3_addr_t *mapped)
{
    if (n < 20 || r[0] != 0x01 || r[1] != 0x01) return false;
    if (r[4] != 0x21 || r[5] != 0x12 || r[6] != 0xA4 || r[7] != 0x42) return false;
    if (memcmp(r + 8, txid, 12) != 0) return false;
    bool got = false;
    size_t off = 20;
    while (off + 4 <= n) {
        uint16_t at = (uint16_t)((r[off] << 8) | r[off + 1]);
        uint16_t al = (uint16_t)((r[off + 2] << 8) | r[off + 3]);
        if (off + 4 + al > n) break;
        if ((at == 0x0020 || at == 0x0001) && al >= 8 && r[off + 5] == 0x01) {
            uint16_t port = (uint16_t)((r[off + 6] << 8) | r[off + 7]);
            uint32_t ip;
            memcpy(&ip, r + off + 8, 4);
            if (at == 0x0020) {
                port ^= 0x2112;
                ip ^= htonl(0x2112A442u);
            }
            struct in_addr ia;
            memcpy(&ia, &ip, 4);
            dt3_addr_v4(mapped, ia, htons(port));
            got = true;
            if (at == 0x0020) break;
        }
        off += 4 + (((size_t)al + 3u) & ~(size_t)3u);
    }
    return got;
}

static void dt3_stun_probe(dt3_link_t *L, dt3_stun_t *out)
{
    static const char *const servers[][2] = {
        { "stun.l.google.com", "19302" },
        { "stun.cloudflare.com", "3478" },
    };

    enum { NS = 2 };

    memset(out, 0, sizeof(*out));
    uint8_t txid[NS][12];
    bool sent[NS] = { false, false }, got[NS] = { false, false };
    dt3_addr_t mapped[NS];
    for (int i = 0; i < NS; i++) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(servers[i][0], servers[i][1], &hints, &res) != 0 || !res) continue;
        uint8_t req[20] = { 0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42 };
        randombytes_buf(txid[i], 12);
        memcpy(req + 8, txid[i], 12);
        dt3_addr_t to;
        if (dt3_addr_from_sa(&to, res->ai_addr) &&
            dt3_sendto(L->fd, L->fam, req, sizeof(req), &to) == (ssize_t)sizeof(req))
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
        for (int i = 0; n > 0 && i < NS; i++)
            if (sent[i] && !got[i] && dt3_stun_parse(r, (size_t)n, txid[i], &mapped[i])) got[i] = true;
    }
    for (int i = 0; i < NS; i++) {
        if (!got[i]) continue;
        if (!out->ok) {
            out->ok = true;
            out->mapped = mapped[i];
        } else if (!dt3_addr_eq(&out->mapped, &mapped[i])) out->symmetric = true;
    }
}

typedef struct {
    bool mapped;       /* the router forwards the port to this device  */
    bool ours;         /* ... because this session asked for it        */
    bool permanent_ok; /* user opted in to forwards that never expire  */
    uint32_t lease;    /* seconds; 0 = never expires                   */
    int rec;           /* record of our mapping (dt3_rec_*), or -1     */
    char lan_ip[INET_ADDRSTRLEN];
    char host[128];
    uint16_t port;
    char ctrl[512];
    char svc[128];
    uint16_t ext_port;
    char ext_ip[INET_ADDRSTRLEN];
} dt3_upnp_t;

#define UPNP_LEASE        7200u
#define UPNP_NO_ENTRY     714 /* NoSuchEntryInArray                    */
#define UPNP_BAD_INDEX    713 /* some routers say this instead         */
#define UPNP_ONLY_FOREVER 725 /* OnlyPermanentLeasesSupported          */

/* 0 = done, > 0 = the router's UPnP error code, -1 = no usable answer. */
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
    char req[3072];
    int rl = snprintf(req, sizeof(req),
                      "POST %s HTTP/1.0\r\n"
                      "Host: %s:%u\r\n"
                      "Content-Type: text/xml; charset=\"utf-8\"\r\n"
                      "SOAPAction: \"%s\"\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: close\r\n\r\n"
                      "%s",
                      u->ctrl, u->host, u->port, soap_action, strlen(body), body);
    if (rl < 0 || (size_t)rl >= sizeof(req) || upnp_http(u->host, u->port, req, (size_t)rl, resp, cap) <= 0)
        return -1;
    if (upnp_http_ok(resp)) return 0;
    char code[8];
    int c = xml_extract(resp, "errorCode", code, sizeof(code)) == 0 ? atoi(code) : 0;
    return c > 0 ? c : -1;
}

typedef enum { UPNP_FREE,      /* nobody forwards this port            */
               UPNP_HERE,      /* forwarded to the same port here      */
               UPNP_ELSEWHERE, /* forwarded to something else          */
               UPNP_UNKNOWN } dt3_upnp_entry_t;

/* What the router does with incoming UDP port now. */
static dt3_upnp_entry_t dt3_upnp_query(dt3_upnp_t *u, uint16_t port)
{
    char args[256], resp[4096], ip[64], to[8], on[8];
    snprintf(args, sizeof(args),
             "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
             "<NewProtocol>UDP</NewProtocol>",
             port);
    int r = dt3_upnp_soap(u, "GetSpecificPortMappingEntry", args, resp, sizeof(resp));
    if (r == UPNP_NO_ENTRY || r == UPNP_BAD_INDEX) return UPNP_FREE;
    if (r != 0 || xml_extract(resp, "NewInternalClient", ip, sizeof(ip)) != 0 ||
        xml_extract(resp, "NewInternalPort", to, sizeof(to)) != 0)
        return UPNP_UNKNOWN;
    bool enabled = xml_extract(resp, "NewEnabled", on, sizeof(on)) != 0 || strcmp(on, "0") != 0;
    return enabled && !strcmp(ip, u->lan_ip) && atoi(to) == port ? UPNP_HERE : UPNP_ELSEWHERE;
}

/* Add the mapping, or extend it.  Never one without expiry unless the
 * user opted in: after a crash it would stay open for good. */
static int dt3_upnp_add(dt3_upnp_t *u, uint16_t port)
{
    char args[768], resp[4096];
    int r = -1;
    for (u->lease = UPNP_LEASE;; u->lease = 0) {
        snprintf(args, sizeof(args),
                 "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
                 "<NewProtocol>UDP</NewProtocol><NewInternalPort>%u</NewInternalPort>"
                 "<NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled>"
                 "<NewPortMappingDescription>Delta-T</NewPortMappingDescription>"
                 "<NewLeaseDuration>%u</NewLeaseDuration>",
                 port, port, u->lan_ip, u->lease);
        r = dt3_upnp_soap(u, "AddPortMapping", args, resp, sizeof(resp));
        if (r != UPNP_ONLY_FOREVER || !u->permanent_ok || u->lease == 0) return r;
    }
}

static int dt3_upnp_delete(dt3_upnp_t *u, uint16_t port)
{
    char args[256], resp[2048];
    snprintf(args, sizeof(args),
             "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
             "<NewProtocol>UDP</NewProtocol>",
             port);
    int r = dt3_upnp_soap(u, "DeletePortMapping", args, resp, sizeof(resp));
    return r == UPNP_NO_ENTRY ? 0 : r;
}

/* Our mapping's record: "DTNAT1 <this device> <router> <lease> <time>". */
static const char *dt3_upnp_rec(uint16_t port, char out[32])
{
    snprintf(out, 32, "upnp-%u", port);
    return out;
}

static void dt3_upnp_rec_line(const dt3_upnp_t *u, char out[128])
{
    snprintf(out, 128, "DTNAT1 %.15s %.15s %u %" PRId64 "\n", u->lan_ip, u->host, u->lease, (int64_t)time(NULL));
}

/* Take the record a crashed session left for port, if the mapping it
 * tells of was made through this router for this device and still stands.
 * Another router's is kept until it has expired.  -1: none of ours. */
static int dt3_upnp_rec_take(const dt3_upnp_t *u, uint16_t port)
{
    char nm[32], line[128], ip[16] = { 0 }, router[16] = { 0 };
    unsigned lease = 0;
    int64_t t = 0, now = (int64_t)time(NULL);
    int fd = dt3_rec_take(dt3_upnp_rec(port, nm), line, sizeof(line));
    if (fd < 0) return -1;
    bool good = sscanf(line, "DTNAT1 %15s %15s %u %" SCNd64, ip, router, &lease, &t) == 4;
    if (!good || (lease && (now >= t + (int64_t)lease || now < t))) {
        dt3_rec_drop(nm, &fd); /* expired: what is there now is not ours */
        return -1;
    }
    if (strcmp(router, u->host) != 0 || strcmp(ip, u->lan_ip) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Mappings on other ports that a crashed session left behind. */
static void dt3_upnp_recover(dt3_upnp_t *u, uint16_t port)
{
    char dir[600];
    DIR *d = dt3_own_path("", dir, sizeof(dir)) ? opendir(dir) : NULL;
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        unsigned p = 0;
        char end, nm[32];
        if (sscanf(de->d_name, "upnp-%u%c", &p, &end) != 1 || p == 0 || p > 65535 || p == port) continue;
        int fd = dt3_upnp_rec_take(u, (uint16_t)p);
        if (fd < 0) continue;
        dt3_upnp_entry_t e = dt3_upnp_query(u, (uint16_t)p);
        if (e == UPNP_HERE && dt3_upnp_delete(u, (uint16_t)p) == 0)
            printf("    removed the forward of UDP %u that an earlier session left on the router\n", p);
        else if (e == UPNP_HERE || e == UPNP_UNKNOWN) {
            close(fd); /* next time */
            continue;
        }
        dt3_rec_drop(dt3_upnp_rec((uint16_t)p, nm), &fd);
    }
    closedir(d);
}

/* Forward UDP port to this device through the router in u.  A mapping
 * Delta-T did not make is used if it fits, never replaced or deleted. */
static int dt3_upnp_open(dt3_upnp_t *u, uint16_t port)
{
    char nm[32], line[128];
    u->rec = -1;
    u->ext_port = port;
    dt3_upnp_recover(u, port);
    int rec = dt3_upnp_rec_take(u, port);
    dt3_upnp_entry_t e = dt3_upnp_query(u, port);
    if (e == UPNP_HERE && rec < 0) {
        printf("    the router already forwards UDP %u here: that rule is used and left as it is\n", port);
        u->mapped = true;
        return 0;
    }
    if (e == UPNP_ELSEWHERE || e == UPNP_UNKNOWN) {
        if (rec >= 0 && e == UPNP_ELSEWHERE) dt3_rec_drop(dt3_upnp_rec(port, nm), &rec);
        if (rec >= 0) close(rec);
        printf(e == UPNP_ELSEWHERE
                   ? "    the router forwards UDP %u to something else: not changed (pick another port?)\n"
                   : "    the router does not say whether UDP %u is forwarded already: not touched\n",
               port);
        return -1;
    }
    int r = dt3_upnp_add(u, port);
    if (r != 0) {
        if (rec >= 0) close(rec); /* the old one runs out, or is removed next time */
        if (r == UPNP_ONLY_FOREVER)
            printf("    the router only offers port forwards that never expire: not used.  To allow\n"
                   "    them, set upnp_permanent = true (after a crash one stays until the next start)\n");
        else if (r > 0) printf("    the router refused to forward UDP %u (UPnP error %d)\n", port, r);
        return -1;
    }
    u->mapped = u->ours = true;
    if (u->lease == 0)
        dt_warnx("upnp", "this forward never expires; Delta-T removes it when the session ends");
    dt3_upnp_rec_line(u, line);
    if (rec < 0) rec = dt3_rec_make(dt3_upnp_rec(port, nm), line);
    else if (!dt3_rec_write(rec, line)) dt3_rec_drop(dt3_upnp_rec(port, nm), &rec);
    u->rec = rec;
    if (rec < 0 && u->lease == 0)
        dt_warnx("upnp", "cannot note it in ~/.config/mpcp: after a crash, remove it in the router");
    return 0;
}

/* Extend our lease.  If the router forgot it (restarted), it is added
 * again; if the port now goes elsewhere, it is left alone. */
static bool dt3_upnp_renew(dt3_upnp_t *u)
{
    dt3_upnp_entry_t e = dt3_upnp_query(u, u->ext_port);
    if ((e != UPNP_HERE && e != UPNP_FREE) || dt3_upnp_add(u, u->ext_port) != 0) return false;
    char line[128];
    dt3_upnp_rec_line(u, line);
    if (u->rec >= 0) (void)dt3_rec_write(u->rec, line);
    return true;
}

/* While a session or the server runs: renew at half the lease, from the
 * unconfined side.  By the wall clock, which goes on during standby. */
static struct {
    pthread_t th;
    bool running;
    atomic_bool stop;
    dt3_upnp_t *u;
    int64_t every, retry; /* seconds */
} g_upnp_keep;

static void *dt3_upnp_keeper(void *arg)
{
    (void)arg;
    int64_t last = (int64_t)time(NULL), wait = g_upnp_keep.every;
    bool failed = false;
    while (!atomic_load(&g_upnp_keep.stop)) {
        ui_sleep_ms(200);
        int64_t now = (int64_t)time(NULL);
        if (now >= last && now - last < wait) continue;
        last = now;
        bool ok = dt3_upnp_renew(g_upnp_keep.u);
        if (!ok && !failed)
            dt_warnx("upnp", "the router did not renew the forward of UDP %u: from the internet this\n"
                             "device may soon be unreachable (IPv4).  Trying again every %d minutes.",
                     g_upnp_keep.u->ext_port, (int)(g_upnp_keep.retry / 60));
        else if (ok && failed) printf("  The router forwards UDP %u again.\n", g_upnp_keep.u->ext_port);
        failed = !ok;
        wait = ok ? g_upnp_keep.every : g_upnp_keep.retry;
    }
    return NULL;
}

static void dt3_upnp_keep_start(dt3_upnp_t *u)
{
    if (!u || !u->ours || u->lease == 0 || g_upnp_keep.running) return;
    g_upnp_keep.u = u;
    if (!g_upnp_keep.every) {
        g_upnp_keep.every = u->lease / 2;
        g_upnp_keep.retry = 300;
    }
    atomic_store(&g_upnp_keep.stop, false);
    g_upnp_keep.running = pthread_create(&g_upnp_keep.th, NULL, dt3_upnp_keeper, NULL) == 0;
}

static void dt3_upnp_keep_stop(void)
{
    if (!g_upnp_keep.running) return;
    atomic_store(&g_upnp_keep.stop, true);
    pthread_join(g_upnp_keep.th, NULL);
    g_upnp_keep.running = false;
}

/* Ask the router (UPnP-IGD) to forward UDP `port` to this machine. */
static int dt3_upnp_map(uint16_t port, bool permanent_ok, dt3_upnp_t *u)
{
    memset(u, 0, sizeof(*u));
    u->rec = -1;
    u->permanent_ok = permanent_ok;
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    g_cause.rc = MPCP_OK;
    if (sock < 0) return DT3_SYS(MPCP_ERR_NAT, "open a UDP socket");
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
        (void)DT3_SYS(MPCP_ERR_NAT, "search for a router");
        dt3_sock_close(sock);
        return MPCP_ERR_NAT;
    }
    /* first answer from a LAN device whose description it serves itself */
    char resp[4096], path[512];
    bool found = false;
    const uint64_t until = mpcp_now_ns() + 2500000000ULL;
    while (!found) {
        uint64_t now = mpcp_now_ns();
        struct pollfd p = { .fd = sock, .events = POLLIN, .revents = 0 };
        if (now >= until || poll(&p, 1, (int)((until - now) / 1000000ULL) + 1) <= 0) break;
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(sock, resp, sizeof(resp) - 1, 0, (struct sockaddr *)&from, &fl);
        if (n <= 0 || from.sin_family != AF_INET) continue;
        resp[n] = '\0';
        found = dt3_ssdp_location(resp, &from.sin_addr, u->host, &u->port, path, sizeof(path));
    }
    dt3_sock_close(sock);
    if (!found) return DT3_ERR(MPCP_ERR_NAT, "no router with UPnP answered within 2.5 s");
    static char xml[32768];
    char req[700];
    int rl = snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: %s:%u\r\nConnection: close\r\n\r\n", path,
                      u->host, u->port);
    if (rl < 0 || (size_t)rl >= sizeof(req) || upnp_http(u->host, u->port, req, (size_t)rl, xml, sizeof(xml)) <= 0 ||
        !upnp_http_ok(xml))
        return DT3_ERR(MPCP_ERR_NAT, "the router %s does not serve its own UPnP description", u->host);
    if (!dt3_igd_parse(xml, u->host, u->port, u->svc, sizeof(u->svc), u->ctrl, sizeof(u->ctrl), &u->port))
        return DT3_ERR(MPCP_ERR_NAT, "the router %s offers no port forwarding", u->host);
    /* our LAN address as seen on the route to the router */
    {
        int s2 = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in r;
        memset(&r, 0, sizeof(r));
        r.sin_family = AF_INET;
        r.sin_port = htons(u->port);
        if (s2 < 0 || inet_pton(AF_INET, u->host, &r.sin_addr) != 1 ||
            connect(s2, (struct sockaddr *)&r, sizeof(r)) != 0) {
            (void)DT3_SYS(MPCP_ERR_NAT, "find the route to the router %s", u->host);
            if (s2 >= 0) dt3_sock_close(s2);
            return MPCP_ERR_NAT;
        }
        struct sockaddr_in me;
        socklen_t ml = sizeof(me);
        getsockname(s2, (struct sockaddr *)&me, &ml);
        dt3_sock_close(s2);
        inet_ntop(AF_INET, &me.sin_addr, u->lan_ip, sizeof(u->lan_ip));
    }
    if (dt3_upnp_open(u, port) != 0) return -1;
    char soap_resp[4096];
    struct in_addr ext;
    if (dt3_upnp_soap(u, "GetExternalIPAddress", "", soap_resp, sizeof(soap_resp)) == 0 &&
        (xml_extract(soap_resp, "NewExternalIPAddress", u->ext_ip, sizeof(u->ext_ip)) != 0 ||
         inet_pton(AF_INET, u->ext_ip, &ext) != 1))
        u->ext_ip[0] = '\0'; /* shown to the user: only a real address */
    return 0;
}

/* Remove the mapping, if it is ours and still points here. */
static void dt3_upnp_unmap(dt3_upnp_t *u)
{
    if (!u->mapped) return;
    u->mapped = false;
    if (!u->ours) return;
    u->ours = false;
    char nm[32];
    dt3_upnp_entry_t e = dt3_upnp_query(u, u->ext_port);
    if (e == UPNP_UNKNOWN || (e == UPNP_HERE && dt3_upnp_delete(u, u->ext_port) != 0)) {
        dt_warnx("upnp", "could not remove the forward of UDP %u from the router%s", u->ext_port,
                 u->lease ? ": it expires within two hours" : " - the next session tries again");
        if (u->rec >= 0) close(u->rec);
        u->rec = -1;
        return;
    }
    dt3_rec_drop(dt3_upnp_rec(u->ext_port, nm), &u->rec);
}

/* One of this device's addresses.  port 0: s has one already. */
static void dt3_print_addr(const char *kind, uint16_t port, const char *s, const char *how)
{
    char at[120];
    if (port) snprintf(at, sizeof(at), "%s:%u", s, port);
    else snprintf(at, sizeof(at), "%s", s);
    printf("    %-9s %s  (%s)\n", kind, at, how);
    dt_event("address", "s:kind", kind[0] == 'L' ? "lan" : "internet", "s:address", at, "s:how", how, NULL);
}

#ifdef _WIN32
/* This host's addresses of one family on interfaces that are up: IPv4
 * without loopback and link-local, IPv6 global and unique-local ones that
 * are in use (not deprecated or tentative).  Returns true if a global
 * (internet) IPv6 address was printed. */
static bool dt3_print_family(int fam, uint16_t port)
{
    ULONG len = 16384;
    IP_ADAPTER_ADDRESSES *aa = NULL;
    ULONG r = ERROR_BUFFER_OVERFLOW;
    for (int tries = 0; tries < 3 && r == ERROR_BUFFER_OVERFLOW; tries++) {
        free(aa);
        if (!(aa = malloc(len))) return false;
        r = GetAdaptersAddresses((ULONG)fam, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                 NULL, aa, &len);
    }
    bool global = false;
    for (IP_ADAPTER_ADDRESSES *a = r == NO_ERROR ? aa : NULL; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        char ifn[128];
        if (!WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName, -1, ifn, sizeof(ifn), NULL, NULL))
            snprintf(ifn, sizeof(ifn), "%s", a->AdapterName);
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            const struct sockaddr *sa = u->Address.lpSockaddr;
            if (!sa || sa->sa_family != fam || u->DadState != IpDadStatePreferred) continue;
            char str[96];
            if (fam == AF_INET) {
                const struct sockaddr_in *v4 = (const struct sockaddr_in *)sa;
                uint32_t ip = ntohl(v4->sin_addr.s_addr);
                if ((ip >> 24) == 127 || (ip >> 16) == 0xA9FE) continue;
                inet_ntop(AF_INET, &v4->sin_addr, str, sizeof(str));
                dt3_print_addr("LAN", port, str, ifn);
                continue;
            }
            dt3_addr_t v6;
            memset(&v6, 0, sizeof(v6));
            v6.sin6_family = AF_INET6;
            v6.sin6_port = htons(port);
            v6.sin6_addr = ((const struct sockaddr_in6 *)sa)->sin6_addr;
            const uint8_t *b = v6.sin6_addr.s6_addr;
            bool ula = (b[0] & 0xFEu) == 0xFCu;
            if (!ula && (b[0] & 0xE0u) != 0x20u) continue; /* link-local, loopback, mapped */
            dt3_addr_str(&v6, true, str, sizeof(str));
            char how[160];
            snprintf(how, sizeof(how), "%s, IPv6%s", ifn, ula ? "" : " - no NAT");
            dt3_print_addr(ula ? "LAN" : "INTERNET", 0, str, how);
            global |= !ula;
        }
    }
    free(aa);
    return global;
}

static void dt3_print_v4(uint16_t port)
{
    (void)dt3_print_family(AF_INET, port);
}

static bool dt3_print_v6(uint16_t port)
{
    return dt3_print_family(AF_INET6, port);
}
#else
/* This host's IPv4 addresses, without loopback and link-local ones. */
static void dt3_print_v4(uint16_t port)
{
    struct ifaddrs *ifap, *ifa;
    if (getifaddrs(&ifap) != 0) return;
    for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *sa = (struct sockaddr_in *)ifa->ifa_addr;
        uint32_t ip = ntohl(sa->sin_addr.s_addr);
        if ((ip >> 24) == 127 || (ip >> 16) == 0xA9FE) continue;
        char s[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &sa->sin_addr, s, sizeof(s));
        dt3_print_addr("LAN", port, s, ifa->ifa_name);
    }
    freeifaddrs(ifap);
}

/* This host's IPv6 addresses (/proc/net/if_inet6): global and unique-local,
 * without temporary (privacy), deprecated, tentative or failed ones. */
static bool dt3_print_v6(uint16_t port)
{
    FILE *f = fopen("/proc/net/if_inet6", "r");
    if (!f) return false;
    char hex[40], ifn[IF_NAMESIZE + 1];
    unsigned idx, plen, scope, flags;
    bool global = false;
    while (fscanf(f, "%32s %x %x %x %x %16s", hex, &idx, &plen, &scope, &flags, ifn) == 6) {
        if (scope != 0x00 || strlen(hex) != 32) continue;
        if (flags & (0x01u | 0x08u | 0x20u | 0x40u)) continue;
        dt3_addr_t a;
        memset(&a, 0, sizeof(a));
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(port);
        for (int i = 0; i < 16; i++) {
            unsigned v;
            if (sscanf(hex + 2 * i, "%2x", &v) != 1) v = 0;
            a.sin6_addr.s6_addr[i] = (uint8_t)v;
        }
        bool ula = (a.sin6_addr.s6_addr[0] & 0xFEu) == 0xFCu;
        char str[96];
        dt3_addr_str(&a, true, str, sizeof(str));
        char how[60];
        snprintf(how, sizeof(how), "%s, IPv6%s", ifn, ula ? "" : " - no NAT");
        dt3_print_addr(ula ? "LAN" : "INTERNET", 0, str, how);
        global |= !ula;
    }
    fclose(f);
    return global;
}
#endif

/* RFC 1918 or carrier-grade NAT (RFC 6598) IPv4 address: not reachable
 * from the internet. */
static bool dt3_ipv4_private(const char *s)
{
    struct in_addr in;
    if (inet_pton(AF_INET, s, &in) != 1) return false;
    uint32_t ip = ntohl(in.s_addr);
    return (ip >> 24) == 10 || (ip >> 20) == 0xAC1 || (ip >> 16) == 0xC0A8 ||
           (ip >> 22) == (100u << 2 | 1u);
}

static void dt3_print_addresses(dt3_link_t *L, dt3_upnp_t *upnp)
{
    printf("  Your addresses (give the right one to your peer):\n");
    dt3_print_v4(L->local_port);
    if (L->fam == AF_INET6 && dt3_print_v6(L->local_port))
        printf("    (IPv6 needs no port forward. If a router firewall blocks it, both enter\n"
               "     each other's address, or allow UDP %u to this host in the router.)\n",
               L->local_port);
    memset(upnp, 0, sizeof(*upnp));
    upnp->rec = -1;
    if (L->cfg->nat_mode == MPCP_NAT_DIRECT) {
        printf("    (internet discovery off: nat_mode = direct)\n");
        return;
    }
    printf(L->cfg->stun ? "  Probing router (UPnP) and public address (STUN)...\n"
                        : "  Probing router (UPnP)...\n");
    fflush(stdout);
    bool double_nat = false;
    if (dt3_upnp_map(L->local_port, L->cfg->upnp_permanent, upnp) == 0) {
        double_nat = dt3_ipv4_private(upnp->ext_ip);
        char how[200];
        snprintf(how, sizeof(how), "UPnP port mapping on router %s", upnp->host);
        dt3_print_addr("INTERNET", upnp->ext_port, upnp->ext_ip[0] ? upnp->ext_ip : "?", how);
        if (double_nat)
            dt_warnx("network", "the router's own internet address is private: there is a second NAT above it\n"
                                "(carrier-grade NAT or two routers), so this mapping is not reachable from the\n"
                                "internet.  Use IPv6, or let the other side be the one that is reachable.");
    } else if (g_cause.rc == MPCP_ERR_NAT) {
        char why[600];
        printf("    UPnP      %s\n", dt3_why(MPCP_ERR_NAT, why, sizeof(why)));
    }
    if (!L->cfg->stun) {
        if (!upnp->mapped)
            printf("    INTERNET  IPv4 address unknown (no UPnP router; STUN off)\n");
        return;
    }
    dt3_stun_t st;
    dt3_stun_probe(L, &st);
    if (st.ok) {
        char s[64];
        dt3_addr_str(&st.mapped, true, s, sizeof(s));
        dt3_print_addr("INTERNET", 0, s, "seen by STUN");
        char sip[64];
        dt3_addr_str(&st.mapped, false, sip, sizeof(sip));
        if (upnp->mapped && upnp->ext_ip[0] && strcmp(sip, upnp->ext_ip) != 0 && !double_nat)
            dt_warnx("network", "STUN and the router disagree on your internet address:\n"
                                "probably a second NAT above the router (UPnP mapping unusable).");
        if (st.symmetric)
            dt_warnx("network", "your NAT is symmetric (port changes per destination).  Hole punching only works\n"
                                "if the peer is reachable directly (public IP, UPnP, or forwarded port %u).", L->local_port);
    } else if (!upnp->mapped) {
        printf("    INTERNET  unknown (no UPnP router / STUN unreachable)\n");
    }
}

/* ---------------------------------------------------------------------
 * Progress line
 * --------------------------------------------------------------------- */
typedef struct {
    uint64_t start_ns, last_ns;
    uint64_t base; /* bytes already there at the first update (resume) */
    bool tty, based;
} dt3_progress_t;

/* The desktop app takes every progress update here instead of the line;
 * rate is in bytes per second over this run (resumed bytes excluded). */
static void (*g_dt3_progress_hook)(bool sending, uint64_t done, uint64_t total, double rate, bool final);

static void dt3_progress(dt3_progress_t *p, const char *verb, uint64_t done,
                         uint64_t total, bool final)
{
    uint64_t now = mpcp_now_ns();
    if (g_dt3_ctl >= 0) { /* the program shows it; ten times a second will do */
        if (p->based && !final && now - p->last_ns < 100000000ULL) return;
        dt3_msg_t m = { .type = DT3_M_PROGRESS, .flag = verb[0] == 'S', .a = done, .b = total };
        m.mark = (uint8_t)((p->based ? 0u : 1u) | (final ? 2u : 0u));
        p->based = true;
        p->last_ns = now;
        dt3_report(&m, m.mark != 0);
        return;
    }
    if (!p->based) {
        p->based = true;
        p->base = done;
        p->start_ns = now;
    }
    double secs = (double)(now - p->start_ns) / 1e9;
    double rate = secs > 0.05 && done > p->base ? (double)(done - p->base) / secs : 0.0;
    if (g_dt3_progress_hook) {
        g_dt3_progress_hook(verb[0] == 'S', done, total, rate, final);
        return;
    }
    if (!final && now - p->last_ns < (p->tty ? 250000000ULL : g_dt_json ? 1000000000ULL : 5000000000ULL)) return;
    p->last_ns = now;
    if (g_dt_json) {
        dt_event("progress", "s:doing", verb[0] == 'S' ? "send" : "recv", "u:done", done, "u:total", total,
                 "u:bytes_per_second", (uint64_t)rate, NULL);
        return;
    }
    double mbps = rate / 1048576.0;
    double pct = total ? 100.0 * (double)done / (double)total : 100.0;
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
    atomic_store(&g_ui_bar, p->tty && !final);
    fflush(stdout);
}

/* ---------------------------------------------------------------------
 * Hashing helper
 * --------------------------------------------------------------------- */
static int dt3_hash_prefix(int fd, uint64_t len, crypto_generichash_state *hs)
{
    uint8_t *buf = malloc(1u << 20);
    if (!buf) return DT3_SYS(MPCP_ERR_ALLOC, "allocate 1 MB");
    uint64_t off = 0;
    while (off < len) {
        size_t want = (len - off) < (1u << 20) ? (size_t)(len - off) : (1u << 20);
        ssize_t n = pread(fd, buf, want, (off_t)off);
        if (n <= 0) {
            if (n < 0) (void)DT3_SYS(MPCP_ERR_IO, "read the partial file");
            else (void)DT3_ERR(MPCP_ERR_IO, "the partial file ends early");
            free(buf);
            return MPCP_ERR_IO;
        }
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
        if (w < 0) {
            if (errno == EINTR) continue;
            return DT3_SYS(MPCP_ERR_IO, "write");
        }
        p += w;
        n -= (size_t)w;
    }
    return MPCP_OK;
}

/* ---------------------------------------------------------------------
 * Send source: a regular file, or a folder streamed as a tar archive
 * (ustar + GNU long names, regular files and folders only, no exec bits).
 * The archive is generated from an index, so any offset can be re-read:
 * resume, hashing and the compressibility probe work as for a file.
 * --------------------------------------------------------------------- */
typedef struct {
    char *rel; /* path inside the archive ("dir/sub/file")   */
    char *abs; /* path on disk (NULL for folders)             */
    uint64_t size;
    uint64_t mtime;
    bool dir, bad; /* bad: could not be read, and that was said */
    uint64_t off; /* archive offset of the entry's first header */
    uint32_t hdr; /* header bytes: 512, or long-name record + 512 */
} dt3_tent_t;

typedef struct {
    bool tar;
    int fd; /* plain file */
    uint64_t size;
    uint64_t mtime;
    dt3_tent_t *e;
    size_t n, cap;
    int cur_fd; /* tar: data file currently open */
    size_t cur_i;
    const char *path; /* as given, for messages */
    uint32_t skipped; /* symlinks / devices / unreadable: not sent */
} dt3_in_t;

static uint64_t dt3_r512(uint64_t v) { return (v + 511u) & ~(uint64_t)511u; }

static int dt3_cmpstr(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int dt3_tar_add(dt3_in_t *in, const char *rel, const char *abs, bool dir,
                       uint64_t size, uint64_t mtime)
{
    if (in->n == in->cap) {
        size_t nc = in->cap ? in->cap * 2 : 64;
        dt3_tent_t *ne = realloc(in->e, nc * sizeof(*ne));
        if (!ne) return DT3_SYS(MPCP_ERR_ALLOC, "list %zu entries", nc);
        in->e = ne;
        in->cap = nc;
    }
    dt3_tent_t *t = &in->e[in->n];
    memset(t, 0, sizeof(*t));
    size_t rl = strlen(rel);
    t->rel = malloc(rl + 2);
    if (!t->rel) return DT3_SYS(MPCP_ERR_ALLOC, "list %s", rel);
    memcpy(t->rel, rel, rl + 1);
    if (dir) {
        t->rel[rl] = '/';
        t->rel[rl + 1] = '\0';
        rl++;
    }
    t->abs = abs ? strdup(abs) : NULL;
    if (abs && !t->abs) {
        (void)DT3_SYS(MPCP_ERR_ALLOC, "list %s", rel);
        free(t->rel);
        return MPCP_ERR_ALLOC;
    }
    t->dir = dir;
    t->size = dir ? 0 : size;
    t->mtime = mtime;
    t->hdr = rl <= 100 ? 512u : (uint32_t)(512u + dt3_r512(rl + 1) + 512u);
    in->n++;
    return MPCP_OK;
}

/* Something in the folder is not sent: say what, and why.  The first ones;
 * the total is said later. */
#define DT3_SAY_MAX 10u
static void dt3_tar_skip(dt3_in_t *in, const char *path, const char *why)
{
    if (in->skipped++ < DT3_SAY_MAX) dt_warnx("send", "%s: %s - left out", path, why);
}

static int dt3_tar_walk(dt3_in_t *in, const char *abs, const char *rel, int depth)
{
    if (depth > 64) {
        dt3_tar_skip(in, abs, "more than 64 folders deep");
        return MPCP_OK;
    }
    DIR *d = opendir(abs);
    if (!d) {
        dt3_tar_skip(in, abs, dt_strerror(errno));
        return MPCP_OK;
    }
    char **names = NULL;
    size_t nn = 0, nc = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (nn == nc) {
            nc = nc ? nc * 2 : 32;
            char **x = realloc(names, nc * sizeof(*x));
            if (!x) break;
            names = x;
        }
        if (!(names[nn] = strdup(de->d_name))) break;
        nn++;
    }
    int rc = de ? DT3_SYS(MPCP_ERR_ALLOC, "list %s", abs) : MPCP_OK;
    closedir(d);
    if (nn) qsort(names, nn, sizeof(*names), dt3_cmpstr); /* stable order = stable resume */
    for (size_t i = 0; i < nn; i++) {
        char a[4096], r[4096];
        int la = snprintf(a, sizeof(a), "%s/%s", abs, names[i]);
        int lr = snprintf(r, sizeof(r), "%s/%s", rel, names[i]);
        struct stat st;
        if (rc != MPCP_OK) { /* only the names are left to free */
        } else if (la >= (int)sizeof(a) || lr >= (int)sizeof(r) - 2) {
            dt3_tar_skip(in, a, "path too long");
        } else if (lstat(a, &st) != 0) {
            dt3_tar_skip(in, a, dt_strerror(errno));
        } else if (S_ISLNK(st.st_mode) || dt3_is_reparse(a)) {
            dt3_tar_skip(in, a, "a link");
        } else if (S_ISDIR(st.st_mode)) {
            rc = dt3_tar_add(in, r, NULL, true, 0, (uint64_t)st.st_mtime);
            if (rc == MPCP_OK) rc = dt3_tar_walk(in, a, r, depth + 1);
        } else if (!S_ISREG(st.st_mode)) {
            dt3_tar_skip(in, a, "not a file or folder");
        } else if (access(a, R_OK) != 0) {
            dt3_tar_skip(in, a, dt_strerror(errno));
        } else {
            rc = dt3_tar_add(in, r, a, false, (uint64_t)st.st_size, (uint64_t)st.st_mtime);
        }
        free(names[i]);
    }
    free(names);
    return rc;
}

static void dt3_in_close(dt3_in_t *in)
{
    if (in->fd >= 0) close(in->fd);
    if (in->cur_fd >= 0) close(in->cur_fd);
    for (size_t i = 0; i < in->n; i++) {
        free(in->e[i].rel);
        free(in->e[i].abs);
    }
    free(in->e);
    memset(in, 0, sizeof(*in));
    in->fd = in->cur_fd = -1;
}

/* Open a file or a folder for sending.  *name gets the announced name. */
static int dt3_in_open(dt3_in_t *in, const char *path, char *name, size_t name_cap)
{
    memset(in, 0, sizeof(*in));
    in->fd = in->cur_fd = -1;
    char clean[4096];
    snprintf(clean, sizeof(clean), "%s", path);
#ifdef _WIN32
    dt_slashes(clean);
#endif
    size_t cl = strlen(clean);
    while (cl > dt3_path_root(clean) + 1 && clean[cl - 1] == '/') clean[--cl] = '\0';
    const char *base = strrchr(clean, '/');
    base = base ? base + 1 : clean;
    struct stat st;
    in->path = path;
    if (stat(clean, &st) != 0) return DT3_SYS(MPCP_ERR_IO, "%s", path);
    if (S_ISREG(st.st_mode)) {
        in->fd = open(clean, O_RDONLY | O_CLOEXEC);
        if (in->fd < 0) return DT3_SYS(MPCP_ERR_IO, "open %s", path);
        in->size = (uint64_t)st.st_size;
        in->mtime = (uint64_t)st.st_mtime;
        snprintf(name, name_cap, "%s", base);
        return MPCP_OK;
    }
    if (!S_ISDIR(st.st_mode))
        return dt3_as(DT_EX_NOINPUT, DT3_ERR(MPCP_ERR_IO, "%s: neither a file nor a folder", path));
    const char *top = (base[0] && strcmp(base, ".") && strcmp(base, "..")) ? base : "folder";
    in->tar = true;
    int rc = dt3_tar_add(in, top, NULL, true, 0, (uint64_t)st.st_mtime);
    if (rc == MPCP_OK) rc = dt3_tar_walk(in, clean, top, 0);
    if (rc != MPCP_OK) {
        dt3_in_close(in);
        return rc;
    }
    uint64_t off = 0;
    for (size_t i = 0; i < in->n; i++) {
        in->e[i].off = off;
        off += in->e[i].hdr + dt3_r512(in->e[i].size);
    }
    if (in->skipped > DT3_SAY_MAX) dt_warnx("send", "%s: %u entries left out in all", path, in->skipped);
    in->size = off + 1024u; /* two zero blocks end the archive */
    in->mtime = (uint64_t)st.st_mtime;
    snprintf(name, name_cap, "%s.tar", top);
    return MPCP_OK;
}

static void dt3_octal(uint8_t *f, size_t w, uint64_t v)
{
    char tmp[24];
    snprintf(tmp, sizeof(tmp), "%0*" PRIo64, (int)(w - 1), v);
    memcpy(f, tmp, w - 1);
    f[w - 1] = '\0';
}

static void dt3_tar_block(uint8_t h[512], const char *name, size_t nlen, uint64_t size,
                          uint64_t mtime, char type, unsigned mode)
{
    memset(h, 0, 512);
    memcpy(h, name, nlen < 100 ? nlen : 100);
    dt3_octal(h + 100, 8, mode);
    dt3_octal(h + 108, 8, 0);
    dt3_octal(h + 116, 8, 0);
    if (size < 077777777777ULL) dt3_octal(h + 124, 12, size);
    else {
        h[124] = 0x80;
        for (int i = 0; i < 8; i++) h[135 - i] = (uint8_t)(size >> (8 * i));
    }
    dt3_octal(h + 136, 12, mtime);
    memset(h + 148, ' ', 8);
    h[156] = (uint8_t)type;
    memcpy(h + 257, "ustar", 6);
    memcpy(h + 263, "00", 2);
    unsigned sum = 0;
    for (int i = 0; i < 512; i++) sum += h[i];
    char ck[8];
    snprintf(ck, sizeof(ck), "%06o", sum & 0777777u);
    memcpy(h + 148, ck, 6);
    h[154] = '\0';
    h[155] = ' ';
}

/* Header bytes [from, from+len) of entry t into out. */
static void dt3_tar_hdr_bytes(const dt3_tent_t *t, uint64_t from, uint8_t *out, size_t len)
{
    uint8_t buf[512 + 4608 + 512];
    size_t nl = strlen(t->rel);
    uint8_t *p = buf;
    if (t->hdr > 512u) { /* GNU long name: 'L' record, then the name */
        dt3_tar_block(p, "././@LongLink", 13, nl + 1, 0, 'L', 0644);
        p += 512;
        memset(p, 0, t->hdr - 1024u);
        memcpy(p, t->rel, nl);
        p += t->hdr - 1024u;
    }
    dt3_tar_block(p, t->rel, nl, t->size, t->mtime, t->dir ? '5' : '0', t->dir ? 0755 : 0644);
    memcpy(out, buf + from, len);
}

static ssize_t dt3_in_pread(dt3_in_t *in, uint8_t *buf, size_t len, uint64_t off)
{
    if (!in->tar) {
        size_t got = 0;
        while (got < len) {
            ssize_t r = pread(in->fd, buf + got, len - got, (off_t)(off + got));
            if (r < 0) {
                if (errno == EINTR) continue;
                (void)DT3_SYS(MPCP_ERR_IO, "read %s", in->path);
                return -1;
            }
            if (r == 0) break;
            got += (size_t)r;
        }
        return (ssize_t)got;
    }
    if (off >= in->size) return 0;
    if (len > in->size - off) len = (size_t)(in->size - off);
    size_t got = 0;
    uint64_t trailer = in->size - 1024u;
    while (got < len) {
        uint64_t o = off + got;
        size_t want = len - got;
        if (o >= trailer) {
            memset(buf + got, 0, want);
            got += want;
            break;
        }
        size_t lo = 0, hi = in->n; /* last entry with e.off <= o */
        while (hi - lo > 1) {
            size_t mid = (lo + hi) / 2;
            if (in->e[mid].off <= o) lo = mid;
            else hi = mid;
        }
        dt3_tent_t *t = &in->e[lo];
        uint64_t rel = o - t->off;
        uint64_t end = t->hdr + dt3_r512(t->size);
        if (want > end - rel) want = (size_t)(end - rel);
        if (rel < t->hdr) {
            if (want > t->hdr - rel) want = (size_t)(t->hdr - rel);
            dt3_tar_hdr_bytes(t, rel, buf + got, want);
        } else {
            uint64_t d = rel - t->hdr;
            if (d >= t->size) {
                memset(buf + got, 0, want); /* block padding */
            } else {
                if (want > t->size - d) want = (size_t)(t->size - d);
                if (in->cur_fd < 0 || in->cur_i != lo) {
                    if (in->cur_fd >= 0) close(in->cur_fd);
                    in->cur_fd = open(t->abs, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
                    in->cur_i = lo;
                }
                ssize_t r = in->cur_fd >= 0 ? pread(in->cur_fd, buf + got, want, (off_t)d) : -1;
                if (r < (ssize_t)want && !t->bad) {
                    t->bad = true;
                    if (r < 0) dt_warn("send", "%s: sent as zeros", t->abs);
                    else dt_warnx("send", "%s: got shorter while it was sent - the rest is sent as zeros", t->abs);
                }
                if (r < 0) r = 0;
                /* a file that shrank since indexing is zero-filled: the
                 * archive keeps its announced size and stays consistent */
                if ((size_t)r < want) memset(buf + got + r, 0, want - (size_t)r);
            }
        }
        got += want;
    }
    return (ssize_t)got;
}

static int dt3_in_fingerprint(dt3_in_t *in, uint8_t fp[32])
{
    crypto_generichash_state hs;
    crypto_generichash_init(&hs, (const uint8_t *)"dt3-fp", 6, 32);
    uint8_t meta[17];
    dt3_put64(meta, in->size);
    dt3_put64(meta + 8, in->mtime);
    meta[16] = in->tar ? 1u : 0u;
    crypto_generichash_update(&hs, meta, sizeof(meta));
    if (in->tar) {
        for (size_t i = 0; i < in->n; i++) {
            uint8_t m[16];
            dt3_put64(m, in->e[i].size);
            dt3_put64(m + 8, in->e[i].mtime);
            crypto_generichash_update(&hs, (const uint8_t *)in->e[i].rel, strlen(in->e[i].rel) + 1);
            crypto_generichash_update(&hs, m, sizeof(m));
        }
    } else {
        uint8_t buf[65536];
        uint64_t offs[2] = { 0, in->size > 65536 ? in->size - 65536 : 0 };
        for (int i = 0; i < 2; i++) {
            ssize_t n = dt3_in_pread(in, buf, sizeof(buf), offs[i]);
            if (n < 0) return MPCP_ERR_IO;
            crypto_generichash_update(&hs, buf, (size_t)n);
        }
    }
    crypto_generichash_final(&hs, fp, 32);
    return MPCP_OK;
}

static int dt3_in_hash_prefix(dt3_in_t *in, uint64_t len, crypto_generichash_state *hs)
{
    uint8_t *buf = malloc(1u << 20);
    if (!buf) return DT3_SYS(MPCP_ERR_ALLOC, "allocate 1 MB");
    uint64_t off = 0;
    while (off < len) {
        size_t want = (len - off) < (1u << 20) ? (size_t)(len - off) : (1u << 20);
        ssize_t n = dt3_in_pread(in, buf, want, off);
        if (n <= 0) {
            free(buf);
            return n < 0 ? MPCP_ERR_IO : DT3_ERR(MPCP_ERR_IO, "%s: got shorter while it was sent", in->path);
        }
        crypto_generichash_update(hs, buf, (size_t)n);
        off += (uint64_t)n;
    }
    free(buf);
    return MPCP_OK;
}

/* ---------------------------------------------------------------------
 * Safe tar extraction (folders received outside quarantine, and release
 * from quarantine).  Only regular files and folders are created, inside a
 * brand-new folder, via openat/mkdirat with O_NOFOLLOW: absolute paths,
 * "..", links and device entries are refused.  No exec bits are set.
 * --------------------------------------------------------------------- */
/* More entries than any folder worth sending: a 1 GiB archive could
 * otherwise make about two million empty files. */
#define DT3_TAR_MAX_ENTRIES 500000L
/* Folders inside folders: what the sender's own walk (64 levels) makes. */
#define DT3_TAR_MAX_DEPTH 66

/* A number field.  Negative or over 64 bits: UINT64_MAX, which no size
 * or checksum passes. */
static uint64_t dt3_tar_num(const uint8_t *f, size_t w)
{
    uint64_t v = 0;
    if (f[0] & 0x80) { /* GNU base-256, two's complement */
        if (f[0] & 0x40) return UINT64_MAX;
        v = f[0] & 0x3Fu;
        for (size_t i = 1; i < w; i++) {
            if (v >> 56) return UINT64_MAX;
            v = (v << 8) | f[i];
        }
        return v;
    }
    for (size_t i = 0; i < w && f[i]; i++) {
        if (f[i] == ' ') continue;
        if (f[i] < '0' || f[i] > '7') break;
        v = (v << 3) | (uint64_t)(f[i] - '0');
    }
    return v;
}

static void dt3_clean_utf8(const uint8_t *in, size_t n, char *out, size_t cap);

/* rel with every component cleaned like a received name, '/' kept. */
static void dt3_clean_rel(const char *rel, char *out, size_t cap)
{
    size_t j = 0;
    out[0] = '\0';
    for (const char *p = rel; j + 1 < cap;) {
        const char *q = strchr(p, '/');
        size_t l = q ? (size_t)(q - p) : strlen(p);
        dt3_clean_utf8((const uint8_t *)p, l, out + j, cap - j);
        j += strlen(out + j);
        if (!q || j + 2 > cap) break;
        out[j++] = '/';
        out[j] = '\0';
        p = q + 1;
    }
}

/* Split rel into components; reject anything that could leave the root. */
static bool dt3_safe_rel(const char *rel)
{
    if (!rel[0] || rel[0] == '/') return false;
    const char *p = rel;
    while (*p) {
        const char *q = strchr(p, '/');
        size_t l = q ? (size_t)(q - p) : strlen(p);
        if (l == 0 && q) {
            p = q + 1;
            continue;
        }
        if ((l == 1 && p[0] == '.') || (l == 2 && p[0] == '.' && p[1] == '.')) return false;
        for (size_t i = 0; i < l; i++)
            if ((unsigned char)p[i] < 0x20 || p[i] == '\\') return false;
#ifdef _WIN32
        if (dt3_win_bad_name(p, l)) return false;
#endif
        if (!q) break;
        p = q + 1;
    }
    return true;
}

/* A folder being extracted into.  POSIX holds it open (openat with
 * O_NOFOLLOW: a link planted mid-extraction cannot redirect writes).
 * Windows has no openat and holds the path: dest is new, and an archive
 * can only make plain files and folders, never links, "..", drive or
 * stream names (dt3_safe_rel), so a joined path cannot leave it. */
/* What an open file is, whatever name it goes by. */
typedef struct {
    uint64_t dev, ino, size;
    bool plain; /* a regular file with exactly one name */
} dt3_fid_t;

#ifdef _WIN32
typedef char *dt3_dir_t;
#define DT3_DIR_NONE NULL
#define DT3_DIR_CWD  NULL

static dt3_dir_t dt3_dir_root(const char *dest)
{
    return strdup(dest);
}

static char *dt3_dir_join(dt3_dir_t d, const char *name)
{
    size_t l = strlen(d) + strlen(name) + 2;
    char *p = malloc(l);
    if (p) snprintf(p, l, "%s/%s", d, name);
    return p;
}

static int dt3_dir_mkdir(dt3_dir_t d, const char *name)
{
    char *p = dt3_dir_join(d, name);
    int r = p ? mkdir(p, 0700) : -1;
    free(p);
    return r;
}

static dt3_dir_t dt3_dir_sub(dt3_dir_t d, const char *name)
{
    char *p = dt3_dir_join(d, name);
    DWORD a = p ? GetFileAttributesA(p) : INVALID_FILE_ATTRIBUTES;
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) || (a & FILE_ATTRIBUTE_REPARSE_POINT)) {
        free(p);
        return NULL;
    }
    return p;
}

static int dt3_dir_create(dt3_dir_t d, const char *name)
{
    char *p = dt3_dir_join(d, name);
    int fd = p ? open(p, O_WRONLY | O_CREAT | O_EXCL | O_BINARY | O_NOINHERIT, 0644) : -1;
    if (fd >= 0) dt_mark_of_web(p);
    free(p);
    return fd;
}

static dt3_dir_t dt3_dir_dup(dt3_dir_t d)
{
    return strdup(d);
}

/* The folder to receive into: chosen by the user, so links are followed. */
static dt3_dir_t dt3_dir_open(const char *path)
{
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) ? strdup(path) : NULL;
}

/* A new file (fresh), or an existing one, to receive into. */
static int dt3_dir_rw(dt3_dir_t d, const char *name, bool fresh)
{
    char *p = dt3_dir_join(d, name);
    int fd = -1;
    if (p && (fresh || !dt3_is_reparse(p)))
        fd = open(p, O_RDWR | (fresh ? O_CREAT | O_EXCL : 0) | O_BINARY | O_NOINHERIT, 0600);
    free(p);
    return fd;
}

static int dt3_dir_unlink(dt3_dir_t d, const char *name)
{
    char *p = dt3_dir_join(d, name);
    int r = p ? unlink(p) : -1;
    free(p);
    return r;
}

static bool dt3_file_id(int fd, dt3_fid_t *id)
{
    BY_HANDLE_FILE_INFORMATION bi;
    memset(id, 0, sizeof(*id));
    if (!GetFileInformationByHandle((HANDLE)_get_osfhandle(fd), &bi)) return false;
    id->dev = bi.dwVolumeSerialNumber;
    id->ino = ((uint64_t)bi.nFileIndexHigh << 32) | bi.nFileIndexLow;
    id->size = ((uint64_t)bi.nFileSizeHigh << 32) | bi.nFileSizeLow;
    id->plain = bi.nNumberOfLinks == 1 &&
                !(bi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
    return true;
}

/* Rename a/from to b/to unless that name exists (errno EEXIST). */
static int dt3_rename_new(dt3_dir_t a, const char *from, dt3_dir_t b, const char *to)
{
    char *f = a ? dt3_dir_join(a, from) : strdup(from), *t = b ? dt3_dir_join(b, to) : strdup(to);
    int r = -1;
    errno = ENOMEM;
    if (f && t) {
        r = MoveFileExA(f, t, MOVEFILE_COPY_ALLOWED) ? 0 : -1;
        DWORD e = GetLastError();
        if (r != 0) errno = e == ERROR_ALREADY_EXISTS || e == ERROR_FILE_EXISTS ? EEXIST : EACCES;
    }
    free(f);
    free(t);
    return r;
}

static void dt3_dir_close(dt3_dir_t d)
{
    free(d);
}

static int dt3_dir_rmdir(dt3_dir_t d, const char *name)
{
    char *p = dt3_dir_join(d, name);
    int r = p ? _rmdir(p) : -1;
    free(p);
    return r;
}

static DIR *dt3_dir_list(dt3_dir_t d)
{
    return opendir(d);
}
#else
typedef int dt3_dir_t;
#define DT3_DIR_NONE (-1)
#define DT3_DIR_CWD  AT_FDCWD

static dt3_dir_t dt3_dir_root(const char *dest)
{
    return open(dest, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static int dt3_dir_mkdir(dt3_dir_t d, const char *name)
{
    return mkdirat(d, name, 0700);
}

static dt3_dir_t dt3_dir_sub(dt3_dir_t d, const char *name)
{
    return openat(d, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static int dt3_dir_create(dt3_dir_t d, const char *name)
{
    return openat(d, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
}

static dt3_dir_t dt3_dir_dup(dt3_dir_t d)
{
    return dup(d);
}

/* The folder to receive into: chosen by the user, so links are followed. */
static dt3_dir_t dt3_dir_open(const char *path)
{
    return open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}

/* A new file (fresh), or an existing one, to receive into. */
static int dt3_dir_rw(dt3_dir_t d, const char *name, bool fresh)
{
    return openat(d, name, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | (fresh ? O_CREAT | O_EXCL : 0), 0600);
}

static int dt3_dir_unlink(dt3_dir_t d, const char *name)
{
    return unlinkat(d, name, 0);
}

static bool dt3_file_id(int fd, dt3_fid_t *id)
{
    struct stat st;
    memset(id, 0, sizeof(*id));
    if (fstat(fd, &st) != 0) return false;
    id->dev = (uint64_t)st.st_dev;
    id->ino = (uint64_t)st.st_ino;
    id->size = (uint64_t)st.st_size;
    id->plain = S_ISREG(st.st_mode) && st.st_nlink == 1;
    return true;
}

#ifndef __NR_renameat2
#define __NR_renameat2 SYS_renameat2
#endif
static bool g_dt3_no_renameat2 = false; /* tests: take the fallback */

/* Rename a/from to b/to unless that name exists (errno EEXIST). */
static int dt3_rename_new(dt3_dir_t a, const char *from, dt3_dir_t b, const char *to)
{
    if (!g_dt3_no_renameat2) {
        if (syscall(__NR_renameat2, a, from, b, to, 1u /* RENAME_NOREPLACE */) == 0) return 0;
        if (errno != ENOSYS && errno != EINVAL) return -1;
    }
    /* Not on this filesystem.  A second hard link never replaces anything;
     * where there are none (FAT), or for a folder, claim the name with
     * something new and empty and rename over that. */
    struct stat st;
    if (fstatat(a, from, &st, AT_SYMLINK_NOFOLLOW) != 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        if (mkdirat(b, to, 0700) != 0) return -1;
        if (renameat(a, from, b, to) == 0) return 0; /* fails on a folder no longer empty */
        int e = errno;
        (void)unlinkat(b, to, AT_REMOVEDIR);
        errno = e;
        return -1;
    }
    if (linkat(a, from, b, to, 0) == 0) return unlinkat(a, from, 0);
    if (errno != EPERM && errno != EOPNOTSUPP && errno != ENOSYS && errno != EMLINK) return -1;
    int fd = openat(b, to, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    close(fd);
    if (renameat(a, from, b, to) == 0) return 0;
    int e = errno;
    (void)unlinkat(b, to, 0);
    errno = e;
    return -1;
}

static void dt3_dir_close(dt3_dir_t d)
{
    if (d >= 0) close(d);
}

static int dt3_dir_rmdir(dt3_dir_t d, const char *name)
{
    return unlinkat(d, name, AT_REMOVEDIR);
}

static DIR *dt3_dir_list(dt3_dir_t d)
{
    int fd = openat(d, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *l = fd >= 0 ? fdopendir(fd) : NULL;
    if (!l && fd >= 0) close(fd);
    return l;
}
#endif

/* Open (creating) the parent folder of rel below root; *leaf = last part. */
static dt3_dir_t dt3_open_parent(dt3_dir_t root, char *rel, char **leaf)
{
    dt3_dir_t d = dt3_dir_dup(root);
    char *p = rel;
    for (;;) {
        if (d == DT3_DIR_NONE) return DT3_DIR_NONE;
        while (*p == '/') p++;
        char *q = strchr(p, '/');
        if (!q || q[1] == '\0') {
            if (q) *q = '\0';
            *leaf = p;
            return d;
        }
        *q = '\0';
        if (dt3_dir_mkdir(d, p) != 0 && errno != EEXIST) {
            dt3_dir_close(d);
            return DT3_DIR_NONE;
        }
        dt3_dir_t nd = dt3_dir_sub(d, p);
        dt3_dir_close(d);
        d = nd;
        p = q + 1;
    }
}

/* Empty a folder that a failed extraction made.  Links are removed, never
 * followed. */
static void dt3_dir_wipe(dt3_dir_t d, int depth)
{
    DIR *l = dt3_dir_list(d);
    if (!l) return;
    struct dirent *de;
    while ((de = readdir(l)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        dt3_dir_t sub = dt3_dir_sub(d, de->d_name);
        if (sub == DT3_DIR_NONE) {
            (void)dt3_dir_unlink(d, de->d_name);
            continue;
        }
        if (depth <= DT3_TAR_MAX_DEPTH) dt3_dir_wipe(sub, depth + 1);
        dt3_dir_close(sub);
        (void)dt3_dir_rmdir(d, de->d_name);
    }
    closedir(l);
}

static int dt3_rel_depth(const char *rel)
{
    int n = 0;
    for (const char *p = rel; *p; p++) n += *p == '/' && p[1] && p[1] != '/';
    return n + 1;
}

/* Extract the archive open as tfd (closed here) into the new folder dest
 * (must not exist).  Strips the archive's top-level folder name.  Returns
 * files extracted, or <0: then dest is removed again, whatever it held. */
static long dt3_tar_extract_fd(int tfd, const char *dest, uint32_t *refused)
{
    struct stat ts;
    if (fstat(tfd, &ts) != 0 || !S_ISREG(ts.st_mode) || mkdir(dest, 0700) != 0) {
        (void)DT3_SYS(MPCP_ERR_IO, "mkdir %s", dest);
        close(tfd);
        return MPCP_ERR_IO;
    }
    dt3_dir_t root = dt3_dir_root(dest);
    if (root == DT3_DIR_NONE) {
        (void)DT3_SYS(MPCP_ERR_IO, "open %s", dest);
        close(tfd);
        return MPCP_ERR_IO;
    }
    uint64_t left_in = (uint64_t)ts.st_size; /* archive bytes not read yet */
    long entries = 0;
    long files = 0;
    uint32_t bad = 0;
    char longname[4097] = { 0 };
    bool have_long = false;
    uint8_t h[512];
    uint8_t *buf = malloc(1u << 16);
    int rc = buf ? MPCP_OK : DT3_SYS(MPCP_ERR_ALLOC, "unpack");
    while (rc == MPCP_OK && left_in >= 512) {
        if (g_dt3_interrupted) {
            rc = dt3_stopped();
            break;
        }
        if (read(tfd, h, 512) != 512) {
            rc = DT3_SYS(MPCP_ERR_IO, "read the archive");
            break;
        }
        left_in -= 512;
        bool zero = true;
        for (int i = 0; i < 512 && zero; i++) zero = h[i] == 0;
        if (zero) break;
        unsigned sum = 0;
        for (int i = 0; i < 512; i++) sum += (i >= 148 && i < 156) ? ' ' : h[i];
        uint64_t size = dt3_tar_num(h + 124, 12);
        /* compared before rounding up: that would wrap around */
        if (sum != dt3_tar_num(h + 148, 8) || size > left_in || dt3_r512(size) > left_in ||
            ++entries > DT3_TAR_MAX_ENTRIES) {
            rc = entries > DT3_TAR_MAX_ENTRIES
                     ? DT3_ERR(MPCP_ERR_PROTO, "the archive has more than %ld entries", (long)DT3_TAR_MAX_ENTRIES)
                     : DT3_ERR(MPCP_ERR_PROTO, "the archive is damaged at entry %ld", entries + 1);
            break;
        }
        left_in -= dt3_r512(size); /* every path below reads or skips it all */
        char type = (char)h[156];
        char name[4097];
        if (have_long) {
            snprintf(name, sizeof(name), "%s", longname);
            have_long = false;
        } else {
            char pre[156] = { 0 }, nm[101] = { 0 };
            memcpy(nm, h, 100);
            if (!memcmp(h + 257, "ustar", 5)) memcpy(pre, h + 345, 155);
            if (pre[0]) snprintf(name, sizeof(name), "%s/%s", pre, nm);
            else snprintf(name, sizeof(name), "%s", nm);
        }
        if (type == 'L') {
            if (size > 4096) {
                rc = DT3_ERR(MPCP_ERR_PROTO, "a name in the archive is %" PRIu64 " bytes long", size);
                break;
            }
            size_t r = (size_t)dt3_r512(size);
            uint8_t *ln = malloc(r);
            if (!ln || read(tfd, ln, r) != (ssize_t)r) {
                free(ln);
                rc = DT3_ERR(MPCP_ERR_PROTO, "the archive ends in the middle of a name");
                break;
            }
            memcpy(longname, ln, (size_t)size);
            longname[size] = '\0';
            free(ln);
            have_long = true;
            continue;
        }
        /* strip the top-level folder; names shown and created are clean */
        char *top = strchr(name, '/'), rel[4097];
        dt3_clean_rel(top ? top + 1 : name + strlen(name), rel, sizeof(rel));
        bool is_file = (type == '0' || type == '\0' || type == '7');
        bool is_dir = (type == '5');
        bool ok = (is_file || is_dir) && dt3_safe_rel(rel) && dt3_rel_depth(rel) <= DT3_TAR_MAX_DEPTH;
        if (!ok && *rel && bad++ < DT3_SAY_MAX)
            dt_warnx("unpack", "refused %.200s: %s", rel, is_file || is_dir ? "unsafe path" : "a link or special file");
        if (ok && *rel) {
            char relbuf[4097];
            snprintf(relbuf, sizeof(relbuf), "%s", rel);
            char *leaf = NULL;
            dt3_dir_t pd = dt3_open_parent(root, relbuf, &leaf);
            if (pd == DT3_DIR_NONE) {
                rc = DT3_SYS(MPCP_ERR_IO, "open the folder of %s/%s", dest, rel);
                break;
            }
            if (is_dir) {
                if (*leaf && dt3_dir_mkdir(pd, leaf) != 0 && errno != EEXIST)
                    rc = DT3_SYS(MPCP_ERR_IO, "mkdir %s/%s", dest, rel);
            } else {
                int ofd = dt3_dir_create(pd, leaf);
                if (ofd < 0) {
                    if (bad++ < DT3_SAY_MAX) dt_warn("unpack", "create %s/%s", dest, rel);
                    is_file = false;
                }
                uint64_t left = size;
                while (rc == MPCP_OK && left > 0) {
                    if (g_dt3_interrupted) {
                        rc = dt3_stopped();
                        break;
                    }
                    size_t k = left < (1u << 16) ? (size_t)left : (1u << 16);
                    if (read(tfd, buf, k) != (ssize_t)k) {
                        rc = DT3_ERR(MPCP_ERR_PROTO, "the archive ends in the middle of %s", rel);
                        break;
                    }
                    if (ofd >= 0 && dt3_write_all(ofd, buf, k) != MPCP_OK)
                        rc = DT3_SYS(MPCP_ERR_IO, "write %s/%s", dest, rel);
                    left -= k;
                }
                if (ofd >= 0) {
                    close(ofd);
                    files++;
                }
                size = dt3_r512(size) - size; /* only the padding is left */
                if (rc == MPCP_OK && size && lseek(tfd, (off_t)size, SEEK_CUR) < 0)
                    rc = DT3_SYS(MPCP_ERR_IO, "read the archive");
                dt3_dir_close(pd);
                continue;
            }
            dt3_dir_close(pd);
        }
        if (rc == MPCP_OK && lseek(tfd, (off_t)dt3_r512(size), SEEK_CUR) < 0)
            rc = DT3_SYS(MPCP_ERR_IO, "read the archive");
    }
    free(buf);
    if (rc != MPCP_OK) dt3_dir_wipe(root, 0);
    dt3_dir_close(root);
    if (rc != MPCP_OK) (void)rmdir(dest);
    close(tfd);
    if (refused) *refused = bad;
    return rc == MPCP_OK ? files : rc;
}

static long dt3_tar_extract(const char *tar_path, const char *dest, uint32_t *refused)
{
    int tfd = open(tar_path, O_RDONLY | O_CLOEXEC);
    return tfd < 0 ? DT3_SYS(MPCP_ERR_IO, "open %s", tar_path) : dt3_tar_extract_fd(tfd, dest, refused);
}

/* ---------------------------------------------------------------------
 * Sender
 * --------------------------------------------------------------------- */
typedef struct {
    dt3_in_t *in;
    uint64_t pos;
    bool compress;
    ZSTD_CCtx *cctx;
    uint8_t *ibuf, *obuf;
    size_t icap, ocap, ipos, ilen, opos, olen;
    bool in_eof, zdone, done;
    uint64_t in_bytes;
    crypto_generichash_state hs;
} dt3_src_t;

static int dt3_src_fill(dt3_src_t *s)
{
    s->opos = s->olen = 0;
    if (!s->compress) {
        ssize_t r = dt3_in_pread(s->in, s->obuf, s->ocap, s->pos);
        if (r < 0) return MPCP_ERR_IO;
        s->pos += (uint64_t)r;
        if (r == 0) {
            s->done = true;
            return MPCP_OK;
        }
        crypto_generichash_update(&s->hs, s->obuf, (size_t)r);
        s->in_bytes += (uint64_t)r;
        s->olen = (size_t)r;
        return MPCP_OK;
    }
    if (s->zdone) {
        s->done = true;
        return MPCP_OK;
    }
    while (s->olen == 0 && !s->zdone) {
        if (!s->in_eof && s->ipos == s->ilen) {
            ssize_t r = dt3_in_pread(s->in, s->ibuf, s->icap, s->pos);
            if (r < 0) return MPCP_ERR_IO;
            s->pos += (uint64_t)r;
            s->ipos = 0;
            s->ilen = (size_t)r;
            if (r == 0) s->in_eof = true;
            else {
                crypto_generichash_update(&s->hs, s->ibuf, (size_t)r);
                s->in_bytes += (uint64_t)r;
            }
        }
        ZSTD_inBuffer in = { s->ibuf, s->ilen, s->ipos };
        ZSTD_outBuffer ob = { s->obuf, s->ocap, 0 };
        size_t rem = ZSTD_compressStream2(s->cctx, &ob, &in,
                                          s->in_eof ? ZSTD_e_end : ZSTD_e_continue);
        if (ZSTD_isError(rem)) return DT3_ERR(MPCP_ERR_IO, "compress %s: %s", s->in->path, ZSTD_getErrorName(rem));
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
    uint8_t state; /* 0 free, 1 in flight, 2 lost, 3 acked */
    uint8_t retx;
    uint64_t sent_ns;
    uint64_t del_at_send; /* delivery-rate sampling (BBR style) */
    uint64_t del_ns_at_send;
    uint64_t first_sent_at_send;
    uint8_t data[DT3_BODY];
} dt3_txslot_t;

typedef struct {
    uint64_t seq, sent_ns;
} dt3_txrec_t;

enum { TX_FREE = 0,
       TX_FLIGHT = 1,
       TX_LOST = 2,
       TX_ACKED = 3 };

typedef struct {
    dt3_txslot_t *slot;
    dt3_txrec_t *txq;
    uint32_t txq_head, txq_len;
    uint64_t *lostq;
    uint32_t lost_head, lost_len;
    uint64_t base, next, total; /* total = UINT64_MAX until stream ends */
    /* Congestion control: BBR-style model.  Random (non-congestion) loss
     * is common on Wi-Fi/internet paths; loss-driven AIMD collapses there
     * (1 % loss at 100 ms RTT caps Reno near 150 KB/s).  Instead estimate
     * bottleneck bandwidth + min RTT, pace at that rate and keep ~2 BDP
     * in flight; a >20 % per-round loss rate still backs off (policers). */
    double cwnd; /* packets                       */
    uint32_t inflight;
    uint64_t delivered, delivered_ns, first_sent_ns;
    uint64_t next_round_del;
    double round_max_bw; /* packets/s this round          */
    double bw_ring[10];
    uint32_t bw_idx;
    double btlbw; /* packets/s                     */
    uint64_t min_rtt, min_rtt_ns, min_rtt_cand;
    int mode;
    double full_bw;
    uint32_t full_cnt, cycle;
    double pacing_gain, cwnd_gain;
    uint32_t round_acked, round_lost;
    /* policer detection: goodput over >= 50 ms intervals with > 20 % loss */
    uint64_t iv_start_ns, iv_start_del;
    uint32_t iv_acked, iv_lost;
    double policed_bw;
    uint64_t policed_until_ns;
    uint64_t srtt, rttvar, rto; /* ns */
    bool have_rtt;
    uint64_t latest_acked_sent;
    double tokens;
    uint64_t token_ns;
    double cap_pps;
    uint32_t ghost_ppm;
    uint64_t sent_pkts, retx_pkts, ghost_pkts;
    /* tripwire RTT tracking */
    uint64_t tw_base_min, tw_win_min;
    uint32_t tw_samples, tw_strikes;
} dt3_tx_t;

static void dt3_txq_push(dt3_tx_t *T, uint64_t seq, uint64_t sent_ns)
{
    if (T->txq_len == DT3_TXQ) {
        T->txq_head = (T->txq_head + 1) % DT3_TXQ;
        T->txq_len--;
    }
    T->txq[(T->txq_head + T->txq_len) % DT3_TXQ] = (dt3_txrec_t){ seq, sent_ns };
    T->txq_len++;
}

static uint64_t dt3_rto_for(const dt3_tx_t *T, uint8_t retx)
{
    uint64_t r = T->rto << (retx < 5 ? retx : 5);
    return r > 8000000000ULL ? 8000000000ULL : r;
}

enum { BBR_STARTUP = 0,
       BBR_DRAIN,
       BBR_PROBE };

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
    if (T->btlbw <= 0.0) {
        T->cwnd = 32.0;
        return;
    }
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
    for (int i = 0; i < 10; i++)
        if (T->bw_ring[i] > m) m = T->bw_ring[i];
    T->btlbw = m;
    /* Token-bucket policers let short bursts through, so instantaneous
     * delivery samples overestimate the rate.  Sustained heavy loss means
     * the real limit is the long-term goodput: cap at it for a while. */
    if (!T->iv_start_ns) {
        T->iv_start_ns = now;
        T->iv_start_del = T->delivered;
    }
    T->iv_acked += T->round_acked;
    T->iv_lost += T->round_lost;
    if (now - T->iv_start_ns >= 50000000ULL && T->iv_acked + T->iv_lost >= 40u) {
        double gp = (double)(T->delivered - T->iv_start_del) * 1e9 / (double)(now - T->iv_start_ns);
        if (T->iv_lost * 5u > T->iv_acked + T->iv_lost && gp > 0.0) {
            T->policed_bw = (T->policed_until_ns > now && T->policed_bw > 0.0 && T->policed_bw < gp)
                                ? T->policed_bw
                                : gp;
            T->policed_until_ns = now + 4000000000ULL;
        }
        T->iv_start_ns = now;
        T->iv_start_del = T->delivered;
        T->iv_acked = T->iv_lost = 0;
    }
    if (T->policed_until_ns > now && T->policed_bw > 0.0 && T->btlbw > T->policed_bw)
        T->btlbw = T->policed_bw;
    uint32_t tot = T->round_acked + T->round_lost;
    if (tot >= 20u && T->round_lost * 5u > tot) { /* > 20 % lost */
        for (int i = 0; i < 10; i++) T->bw_ring[i] *= 0.85;
        T->btlbw *= 0.85;
        if (T->mode == BBR_STARTUP) T->mode = BBR_DRAIN;
    }
    T->round_acked = T->round_lost = 0;
    static const double probe_gain[8] = { 1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0 };
    switch (T->mode) {
    case BBR_STARTUP:
        if (T->btlbw >= T->full_bw * 1.25) {
            T->full_bw = T->btlbw;
            T->full_cnt = 0;
        } else if (++T->full_cnt >= 3u) T->mode = BBR_DRAIN;
        break;
    case BBR_PROBE:
        T->cycle = (T->cycle + 1u) % 8u;
        break;
    default:
        break;
    }
    if (T->mode == BBR_STARTUP) {
        T->pacing_gain = 2.885;
        T->cwnd_gain = 2.885;
    } else if (T->mode == BBR_DRAIN) {
        T->pacing_gain = 1.0 / 2.885;
        T->cwnd_gain = 2.885;
    } else {
        T->pacing_gain = probe_gain[T->cycle];
        T->cwnd_gain = 2.0;
    }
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
        uint64_t ack_iv = now - s->del_ns_at_send;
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
    uint64_t cum = dt3_get64(pk->body);
    uint64_t echo_ts = dt3_get64(pk->body + 8);
    uint32_t delay = dt3_get32(pk->body + 16);
    uint64_t start = dt3_get64(pk->body + 24);
    uint16_t nbytes = dt3_get16(pk->body + 32);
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

static void dt3_send_ghost(dt3_link_t *L)
{
    uint8_t junk[DT3_BODY];
    uint16_t gl = (uint16_t)randombytes_uniform(DT3_BODY + 1u);
    randombytes_buf(junk, gl);
    uint64_t gseq;
    randombytes_buf(&gseq, sizeof(gseq));
    (void)dt3_send(L, DT3_T_GHOST, 0, gseq, junk, gl);
}

static int dt3_tx_slot(dt3_link_t *L, dt3_tx_t *T, uint64_t seq, uint64_t now)
{
    dt3_txslot_t *s = &T->slot[seq % DT3_WIN];
    if (T->inflight == 0) { /* pipe was idle: restart rate clock */
        T->delivered_ns = now;
        T->first_sent_ns = now;
    }
    s->del_at_send = T->delivered;
    s->del_ns_at_send = T->delivered_ns ? T->delivered_ns : now;
    s->first_sent_at_send = T->first_sent_ns ? T->first_sent_ns : now;
    (void)dt3_send(L, DT3_T_DATA, 0, seq, s->data, s->len);
    s->state = TX_FLIGHT;
    s->sent_ns = now;
    T->inflight++;
    dt3_txq_push(T, seq, now);
    T->sent_pkts++;
    if (T->ghost_ppm && randombytes_uniform(1000000u) < T->ghost_ppm) {
        dt3_send_ghost(L);
        T->ghost_pkts++;
    }
    return MPCP_OK;
}

/* Padme (Nikitin et al., PETS 2019): round n up so that only O(log log n)
 * bits of it remain visible; overhead <= 12 %, ~3 % for large files. */
static uint64_t dt3_padme(uint64_t n)
{
    if (n < 2) return n;
    unsigned e = 63u - (unsigned)__builtin_clzll(n);
    unsigned sbits = 32u - (unsigned)__builtin_clz(e);
    unsigned z = e > sbits ? e - sbits : 0;
    uint64_t mask = (1ULL << z) - 1u;
    return (n + mask) & ~mask;
}

/* One finished item in the server's inbox. */
typedef struct {
    char path[1200];
    char alias[ALIAS_LEN];
    char name[256];
    uint64_t size;
    time_t when;
} dt3_qitem_t;

/* What a sender/receiver reports back about one transfer (for the log). */
typedef struct {
    char name[256];  /* announced name (sanitized on receive)   */
    char path[1024]; /* receive: where it landed                */
    uint64_t size;
    uint64_t resumed; /* receive: bytes already there           */
    uint8_t hash[32];
    bool tar, nothing, quarantined;
    bool partial; /* receive: interrupted, can resume */
} dt3_xfer_t;

/* META flags */
#define DT3_META_ZSTD    0x01u
#define DT3_META_TAR     0x02u
#define DT3_META_NOTHING 0x04u /* server: nothing queued for this peer */

/* META until META_ACK.  Returns the receiver's resume offset via *offset. */
/* A server must not be kept busy by a contact that sends only decoys, or
 * next to nothing: so many new packets have to arrive in this time (2.6
 * KB/s; Delta-T never sends slower than ten times that by choice). */
#define DT3_STALL_PKTS 256u
static uint64_t g_dt3_stall_ns = 120000000000ULL;

typedef struct {
    uint64_t t0, mark_ns, mark;
} dt3_stall_t;

/* n: packets that count so far.  padded: the peer may append size padding,
 * at most an eighth of the packets, which looks like silence here.  Only
 * the end can be padding: data after a long silence means it was none. */
static bool dt3_stalled(dt3_stall_t *w, uint64_t n, uint64_t now, bool padded)
{
    if (!w->t0) w->t0 = w->mark_ns = now;
    uint64_t quiet = now - w->mark_ns;
    if (n - w->mark >= DT3_STALL_PKTS && quiet <= g_dt3_stall_ns) {
        w->mark = n;
        w->mark_ns = now;
        return false;
    }
    if (quiet <= g_dt3_stall_ns) return false;
    return !padded || n - w->mark >= DT3_STALL_PKTS || quiet > g_dt3_stall_ns + (w->mark_ns - w->t0) / 4;
}

static void dt3_stall_end(dt3_link_t *L)
{
    (void)DT3_ERR(MPCP_ERR_TIMEOUT, "the contact keeps the server busy without a transfer going on: ended");
    L->stalled = true;
    (void)dt3_send(L, DT3_T_ABORT, 0, 0, NULL, 0);
}

static int dt3_meta_exchange(dt3_link_t *L, const uint8_t *meta, size_t mlen, uint64_t *offset)
{
    uint64_t last = 0, t0 = mpcp_now_ns();
    L->locked = true;
    for (;;) {
        uint64_t now = mpcp_now_ns();
        if (g_dt3_interrupted) return dt3_stopped();
        if (now - t0 > 30000000000ULL) {
            L->stalled = true;
            return DT3_ERR(MPCP_ERR_TIMEOUT, "the receiver did not answer the file announcement within 30 s");
        }
        if (now - last > 300000000ULL) {
            (void)dt3_send(L, DT3_T_META, 0, 0, meta, mlen);
            last = now;
        }
        dt3_pkt_t pk;
        int r = dt3_rx(L, 50000000ULL, &pk);
        if (r < 0) return r;
        if (r == 1 && pk.type == DT3_T_META_ACK && pk.blen >= 9) {
            if (pk.body[8] == 2) return DT3_ERR(MPCP_ERR_NOSPACE, "the receiver has no room for it");
            if (pk.body[8] != 1)
                return DT3_ERR(MPCP_ERR_IO, "the receiver refused the file (its own messages say why)");
            *offset = dt3_get64(pk.body);
            return MPCP_OK;
        }
        if (r == 1 && pk.type == DT3_T_ABORT)
            return DT3_ERR(MPCP_ERR_ABORTED, "the receiver ended the session before the transfer began");
    }
}

/* Server with an empty outbox: tell the fetching peer, then end cleanly. */
static int dt3_send_nothing(dt3_link_t *L)
{
    uint8_t meta[50];
    memset(meta, 0, sizeof(meta));
    meta[8] = DT3_META_NOTHING;
    uint64_t off = 0;
    return dt3_meta_exchange(L, meta, sizeof(meta), &off);
}

/* The other side went quiet in the middle of a transfer. */
static int dt3_silent(const dt3_link_t *L, const char *who)
{
    char ips[96];
    dt3_addr_str(&L->peer, true, ips, sizeof(ips));
    return DT3_ERR(MPCP_ERR_TIMEOUT, "the %s (%s) has been silent for %u s", who, ips, (unsigned)(DT3_IDLE_NS / 1000000000ULL));
}

static int dt3_send_file(dt3_link_t *L, const char *path, dt3_xfer_t *info)
{
    const mpcp_config_t *cfg = L->cfg;
    dt3_in_t IN;
    char name[256];
    int rc = dt3_in_open(&IN, path, name, sizeof(name));
    if (rc != MPCP_OK) return rc;
    uint64_t fsize = IN.size;
    if (IN.tar)
        printf("  Folder: %zu entries, %.1f MB as %s%s\n", IN.n, (double)fsize / 1048576.0, name,
               IN.skipped ? " (some left out)" : "");
    if (info) {
        memset(info, 0, sizeof(*info));
        snprintf(info->name, sizeof(info->name), "%s", name);
        info->size = fsize;
        info->tar = IN.tar;
    }

    /* compressibility probe: first 1 MB */
    bool compress = false;
    {
        size_t pn = fsize < (1u << 20) ? (size_t)fsize : (1u << 20);
        if (pn > 0) {
            uint8_t *raw = malloc(pn), *tmp = malloc(ZSTD_compressBound(pn));
            if (raw && tmp && dt3_in_pread(&IN, raw, pn, 0) == (ssize_t)pn) {
                size_t c = ZSTD_compress(tmp, ZSTD_compressBound(pn), raw, pn, cfg->zstd_level);
                compress = !ZSTD_isError(c) && (double)c / (double)pn <= 0.95;
            }
            free(raw);
            free(tmp);
        }
    }
    uint8_t fp[32];
    if (dt3_in_fingerprint(&IN, fp) != MPCP_OK) {
        dt3_in_close(&IN);
        return MPCP_ERR_IO;
    }

    /* META until META_ACK (carries the receiver's resume offset) */
    uint8_t meta[DT3_BODY];
    memset(meta, 0, sizeof(meta));
    dt3_put64(meta, fsize);
    meta[8] = (uint8_t)((compress ? DT3_META_ZSTD : 0u) | (IN.tar ? DT3_META_TAR : 0u));
    memcpy(meta + 16, fp, 32);
    size_t nl = strlen(name);
    dt3_put16(meta + 48, (uint16_t)nl);
    memcpy(meta + 50, name, nl);
    uint64_t offset = 0;
    {
        int mr = dt3_meta_exchange(L, meta, 50 + nl, &offset);
        if (mr != MPCP_OK) {
            dt3_in_close(&IN);
            return mr;
        }
    }
    if (offset > fsize) offset = 0;
    if (offset > 0)
        printf("  Resuming: receiver already has %.1f MB\n", (double)offset / 1048576.0);
    printf("  Compression: %s\n", compress ? "zstd" : "off (incompressible data)");

    dt3_src_t S;
    memset(&S, 0, sizeof(S));
    S.in = &IN;
    S.pos = offset;
    S.compress = compress;
    crypto_generichash_init(&S.hs, NULL, 0, 32);
    if (offset > 0) rc = dt3_in_hash_prefix(&IN, offset, &S.hs);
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
    T.slot = calloc(DT3_WIN, sizeof(dt3_txslot_t));
    T.txq = calloc(DT3_TXQ, sizeof(dt3_txrec_t));
    T.lostq = calloc(DT3_WIN * 2u, sizeof(uint64_t));
    if (rc == MPCP_OK && (!S.ibuf || !S.obuf || (compress && !S.cctx) || !T.slot || !T.txq || !T.lostq))
        rc = DT3_SYS(MPCP_ERR_ALLOC, "allocate the send window");
    T.total = UINT64_MAX;
    T.cwnd = 32.0;
    T.mode = BBR_STARTUP;
    T.pacing_gain = 2.885;
    T.cwnd_gain = 2.885;
    T.rto = 1000000000ULL;
    T.token_ns = mpcp_now_ns();
    T.tokens = 8.0;
    if (cfg->rate_limit_kbps > 0)
        T.cap_pps = (double)cfg->rate_limit_kbps * 1024.0 / (double)DT3_WIRE;
    if (cfg->ghost_chunks_enabled) {
        uint32_t lo = cfg->ghost_chunk_min, hi = cfg->ghost_chunk_max;
        if (hi < lo) hi = lo;
        T.ghost_ppm = (lo + randombytes_uniform(hi - lo + 1u)) * 1000u; /* per-mille -> ppm */
    }

    dt3_progress_t prog = { .start_ns = mpcp_now_ns(), .last_ns = 0, .tty = isatty(STDOUT_FILENO) };
    uint64_t last_progress_bytes = 0;
    bool padding = false;
    uint64_t pad_left = 0;
    dt3_stall_t stall = { 0, 0, 0 };
    while (rc == MPCP_OK) {
        uint64_t now = mpcp_now_ns();
        if (g_dt3_interrupted) {
            (void)dt3_send(L, DT3_T_ABORT, 0, 0, NULL, 0);
            rc = dt3_stopped();
            break;
        }
        dt3_pkt_t pk;
        int r;
        while ((r = dt3_rx(L, 0, &pk)) == 1) {
            if (pk.type == DT3_T_ACK) dt3_on_ack(L, &T, &pk, mpcp_now_ns());
            else if (pk.type == DT3_T_ABORT) {
                r = DT3_ERR(MPCP_ERR_ABORTED, "the receiver stopped the transfer");
                break;
            }
        }
        if (r < 0) {
            rc = r;
            break;
        }
        if (L->tripped) {
            rc = MPCP_ERR_TRIPWIRE;
            break;
        }
        now = mpcp_now_ns();
        dt3_detect_losses(&T, now);
        if (T.total != UINT64_MAX && T.base >= T.total) { /* all data acknowledged */
            /* Size padding: top the packet count up to its Padme bucket with
             * ghosts, so the total on the wire says little about the size. */
            if (!padding && cfg->pad_traffic) {
                uint64_t n = T.sent_pkts + T.ghost_pkts;
                pad_left = dt3_padme(n) - n;
                padding = true;
            }
            if (pad_left == 0) break;
        }
        if (L->srv && !padding && dt3_stalled(&stall, T.base, now, false)) {
            dt3_stall_end(L);
            rc = MPCP_ERR_TIMEOUT;
            break;
        }
        if (now - L->last_rx_ns > DT3_IDLE_NS) {
            rc = dt3_silent(L, "receiver");
            break;
        }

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
#ifdef _WIN32
        if (!cfg->slow_mode && pps * 0.002 > burst) burst = pps * 0.002; /* waits are whole milliseconds */
#endif
        if (T.tokens > burst) T.tokens = burst;

        bool want = false;
        while (T.tokens >= 1.0 && rc == MPCP_OK) {
            if (T.lost_len > 0 && (double)T.inflight < T.cwnd) {
                uint64_t seq = T.lostq[T.lost_head];
                T.lost_head = (T.lost_head + 1) % (DT3_WIN * 2u);
                T.lost_len--;
                dt3_txslot_t *s = &T.slot[seq % DT3_WIN];
                if (seq < T.base || s->state != TX_LOST) continue;
                if (++s->retx > DT3_MAX_RETX) {
                    rc = DT3_ERR(MPCP_ERR_TIMEOUT, "packet %" PRIu64 " was lost %u times: the path does not carry them", seq,
                                 (unsigned)DT3_MAX_RETX);
                    break;
                }
                dt3_tx_slot(L, &T, seq, now);
                T.retx_pkts++;
            } else if (padding && pad_left > 0) {
                dt3_send_ghost(L);
                T.ghost_pkts++;
                pad_left--;
            } else if (T.total == UINT64_MAX && (double)T.inflight < T.cwnd &&
                       T.next - T.base < DT3_WIN) {
                dt3_txslot_t *s = &T.slot[T.next % DT3_WIN];
                rc = dt3_src_next(&S, s->data, &s->len);
                if (rc != MPCP_OK) break;
                if (s->len == 0) {
                    T.total = T.next;
                    break;
                }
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
        want = ((T.lost_len > 0 || T.total == UINT64_MAX) && (double)T.inflight < T.cwnd) ||
               (padding && pad_left > 0);

        if (getenv("DELTA_T_DEBUG")) {
            static uint64_t dbg_last;
            if (now - dbg_last > 1000000000ULL) {
                dbg_last = now;
                fprintf(stderr,
                        "[cc] mode=%d cwnd=%.1f btlbw=%.0f minrtt=%.1fms infl=%u srtt=%.1fms rto=%.0fms "
                        "base=%" PRIu64 " next=%" PRIu64 " lost=%u retx=%" PRIu64 " pps=%.0f\n",
                        T.mode, T.cwnd, T.btlbw, (double)T.min_rtt / 1e6, T.inflight, (double)T.srtt / 1e6,
                        (double)T.rto / 1e6, T.base, T.next, T.lost_len, T.retx_pkts, pps);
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
            else if (pk.type == DT3_T_ABORT) rc = DT3_ERR(MPCP_ERR_ABORTED, "the receiver stopped the transfer");
        } else if (r < 0) {
            rc = r;
        }
    }

    uint8_t hash[32];
    crypto_generichash_final(&S.hs, hash, 32);
    if (info) memcpy(info->hash, hash, 32);
    if (rc == MPCP_OK) {
        dt3_progress(&prog, "Sending  ", fsize, fsize, true);
        /* FIN until FIN_ACK */
        uint8_t fin[48];
        dt3_put64(fin, T.total);
        dt3_put64(fin + 8, fsize);
        memcpy(fin + 16, hash, 32);
        uint64_t last = 0, t0 = mpcp_now_ns();
        rc = DT3_ERR(MPCP_ERR_TIMEOUT, "all data was sent, but the receiver did not confirm the file within 30 s");
        while (mpcp_now_ns() - t0 < 30000000000ULL && !g_dt3_interrupted) {
            uint64_t now = mpcp_now_ns();
            if (now - last > 250000000ULL) {
                (void)dt3_send(L, DT3_T_FIN, 0, T.total, fin, sizeof(fin));
                last = now;
            }
            dt3_pkt_t pk;
            int r = dt3_rx(L, 50000000ULL, &pk);
            if (r < 0) {
                rc = r;
                break;
            }
            if (r == 1 && pk.type == DT3_T_FIN_ACK && pk.blen >= 1) {
                if (pk.body[0] == DT3_FIN_OK) rc = MPCP_OK;
                else if (pk.body[0] == DT3_FIN_HASH)
                    rc = DT3_ERR(MPCP_ERR_IO, "the receiver reports a file hash MISMATCH (corrupt, or a stale partial file)");
                else rc = DT3_ERR(MPCP_ERR_IO, "the receiver reports a write error on its side");
                break;
            }
            if (r == 1 && pk.type == DT3_T_ABORT) {
                rc = DT3_ERR(MPCP_ERR_ABORTED, "the receiver stopped before it confirmed the file");
                break;
            }
        }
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
    dt3_in_close(&IN);
    return rc;
}

/* ---------------------------------------------------------------------
 * Receiver
 * --------------------------------------------------------------------- */
typedef struct {
    int fd;
    bool compressed;
    ZSTD_DCtx *dctx;
    uint8_t *obuf;
    size_t ocap;
    uint64_t written, limit;
    bool frame_done;
    crypto_generichash_state hs;
} dt3_sink_t;

static int dt3_sink_bad(const char *zstd)
{
    if (zstd) return DT3_ERR(MPCP_ERR_PROTO, "the sender's data does not decompress: %s", zstd);
    return DT3_ERR(MPCP_ERR_PROTO, "the sender sends more data than it announced");
}

static int dt3_sink_push(dt3_sink_t *k, const uint8_t *data, size_t len)
{
    if (!k->compressed) {
        if (len > k->limit - k->written) return dt3_sink_bad(NULL);
        if (dt3_write_all(k->fd, data, len) != MPCP_OK) return MPCP_ERR_IO;
        crypto_generichash_update(&k->hs, data, len);
        k->written += len;
        return MPCP_OK;
    }
    ZSTD_inBuffer in = { data, len, 0 };
    while (in.pos < in.size) {
        ZSTD_outBuffer ob = { k->obuf, k->ocap, 0 };
        size_t r = ZSTD_decompressStream(k->dctx, &ob, &in);
        if (ZSTD_isError(r) || ob.pos > k->limit - k->written) return dt3_sink_bad(ZSTD_isError(r) ? ZSTD_getErrorName(r) : NULL);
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
        ZSTD_inBuffer none = { NULL, 0, 0 };
        size_t r = ZSTD_decompressStream(k->dctx, &ob, &none);
        if (ZSTD_isError(r) || ob.pos > k->limit - k->written) return dt3_sink_bad(ZSTD_isError(r) ? ZSTD_getErrorName(r) : NULL);
        if (ob.pos == 0) break;
        if (dt3_write_all(k->fd, k->obuf, ob.pos) != MPCP_OK) return MPCP_ERR_IO;
        crypto_generichash_update(&k->hs, k->obuf, ob.pos);
        k->written += ob.pos;
        if (r == 0) {
            k->frame_done = true;
            break;
        }
    }
    return MPCP_OK;
}

/* One code point of strict UTF-8 (no overlong forms, surrogates or values
 * past U+10FFFF).  Returns its length in bytes, 0 for an invalid byte. */
static size_t dt3_utf8_next(const uint8_t *p, size_t n, uint32_t *cp)
{
    if (n == 0) return 0;
    uint8_t c = p[0];
    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    size_t len;
    uint32_t v, min;
    if ((c & 0xE0u) == 0xC0u) len = 2, v = c & 0x1Fu, min = 0x80;
    else if ((c & 0xF0u) == 0xE0u) len = 3, v = c & 0x0Fu, min = 0x800;
    else if ((c & 0xF8u) == 0xF0u) len = 4, v = c & 0x07u, min = 0x10000;
    else return 0;
    if (n < len) return 0;
    for (size_t i = 1; i < len; i++) {
        if ((p[i] & 0xC0u) != 0x80u) return 0;
        v = (v << 6) | (p[i] & 0x3Fu);
    }
    if (v < min || v > 0x10FFFFu || (v >= 0xD800u && v <= 0xDFFFu)) return 0;
    *cp = v;
    return len;
}

/* Characters that drive terminals (C0 and C1 controls: \u009b is an
 * escape sequence on most terminals), or are invisible, or reorder text:
 * "invoice\u202Etxt.exe" shows as "invoiceexe.txt". */
static bool dt3_cp_unsafe(uint32_t c)
{
    return c < 0x20u || (c >= 0x7Fu && c <= 0x9Fu) || c == 0x061Cu || c == 0x115Fu || c == 0x1160u ||
           c == 0x180Eu || c == 0x200Bu || c == 0x200Eu || c == 0x200Fu || (c >= 0x2028u && c <= 0x202Eu) ||
           (c >= 0x2060u && c <= 0x206Fu) || c == 0x3164u || c == 0xFEFFu || c == 0xFFA0u ||
           (c >= 0xFFF9u && c <= 0xFFFBu) || c == 0xFFFEu || c == 0xFFFFu || (c >= 0xE0000u && c <= 0xE007Fu);
}

/* in[0..n) as valid UTF-8 without unsafe characters or path separators
 * (each replaced by '_'), cut at a character boundary to fit cap. */
static void dt3_clean_utf8(const uint8_t *in, size_t n, char *out, size_t cap)
{
    size_t j = 0;
    for (size_t i = 0; i < n;) {
        uint32_t cp = 0;
        size_t l = dt3_utf8_next(in + i, n - i, &cp);
        bool bad = l == 0 || dt3_cp_unsafe(cp) || cp == '/' || cp == '\\';
        size_t w = bad ? 1 : l;
        if (j + w + 1 > cap) break;
        if (bad) out[j++] = '_';
        else memcpy(out + j, in + i, l), j += l;
        i += l ? l : 1;
    }
    out[j] = '\0';
}

/* Length of s cut to at most max bytes without splitting a character. */
static size_t dt3_utf8_cut(const char *s, size_t max)
{
    size_t l = strlen(s);
    if (l <= max) return l;
    while (max > 0 && ((uint8_t)s[max] & 0xC0u) == 0x80u) max--;
    return max;
}

/* A name announced by the peer, made safe to create and to show. */
static void dt3_sanitize_name(const uint8_t *in, size_t n, char *out, size_t cap)
{
    dt3_clean_utf8(in, n, out, cap);
    while (out[0] == '.') memmove(out, out + 1, strlen(out));
#ifdef _WIN32
    for (char *c = out; *c; c++)
        if (strchr("<>:\"|?*", *c)) *c = '_';
    for (size_t l = strlen(out); l > 0 && (out[l - 1] == '.' || out[l - 1] == ' '); l--) out[l - 1] = '\0';
    if (out[0] && dt3_win_bad_name(out, strlen(out)) && strlen(out) + 2 <= cap) {
        memmove(out + 1, out, strlen(out) + 1);
        out[0] = '_'; /* CON, NUL, COM1 ... are devices, not files */
    }
#endif
    if (out[0] == '\0') snprintf(out, cap, "received.bin");
}

/* A META from the peer: what it is about to send. */
typedef struct {
    uint64_t size;
    uint8_t flags;
    uint8_t fp[32];
    char name[256]; /* clean (dt3_sanitize_name); folders end in .tar */
} dt3_meta_t;

static int dt3_meta_parse(const uint8_t *b, size_t blen, dt3_meta_t *m)
{
    memset(m, 0, sizeof(*m));
    if (blen < 50 || blen > DT3_BODY) return DT3_ERR(MPCP_ERR_PROTO, "a file announcement of %zu bytes", blen);
    m->size = dt3_get64(b);
    m->flags = b[8];
    if (m->size > (uint64_t)INT64_MAX) return DT3_ERR(MPCP_ERR_PROTO, "the announced file size is not one");
    memcpy(m->fp, b + 16, 32);
    size_t nl = dt3_get16(b + 48);
    if (nl > blen - 50) nl = blen - 50;
    dt3_sanitize_name(b + 50, nl, m->name, sizeof(m->name));
    if (m->flags & DT3_META_TAR) { /* folder archives always end in .tar */
        size_t l = strlen(m->name);
        if (l < 4 || strcmp(m->name + l - 4, ".tar") != 0) {
            l = dt3_utf8_cut(m->name, sizeof(m->name) - 5);
            memcpy(m->name + l, ".tar", 5);
        }
    }
    return MPCP_OK;
}

/* Free bytes an ordinary user may write on the disk holding dir, and its
 * size.  false: unknown. */
static bool dt3_disk_space(const char *dir, uint64_t *avail, uint64_t *total)
{
#ifdef _WIN32
    ULARGE_INTEGER a, t, f;
    if (!GetDiskFreeSpaceExA(dir, &a, &t, &f)) return false;
    *avail = a.QuadPart;
    *total = t.QuadPart;
#else
    struct statvfs v;
    if (statvfs(dir, &v) != 0) return false;
    *avail = (uint64_t)v.f_bavail * v.f_frsize;
    *total = (uint64_t)v.f_blocks * v.f_frsize;
#endif
    return true;
}

/* Room for need more bytes in dir while keeping min(1 GiB, 5 %) of the
 * disk free: whatever a peer sends, it never fills the disk. */
static bool dt3_room_for(const char *dir, uint64_t need, uint64_t *avail, uint64_t *reserve)
{
    uint64_t total = 0;
    *avail = *reserve = 0;
    if (!dt3_disk_space(dir, avail, &total)) return true; /* cannot tell: let the writes fail if they must */
    *reserve = total / 20u < (1ULL << 30) ? total / 20u : (1ULL << 30);
    return *avail >= *reserve && *avail - *reserve >= need;
}

typedef struct {
    const char *out; /* file path, or folder when out_is_dir        */
    bool out_is_dir;
    bool quarantine; /* server inbox: ".quarantine", mode 000, kept packed */
} dt3_rxopt_t;

/* The k-th name tried for a received file: "name", "name (2).ext", ... */
#define DT3_NAME_TRIES 999
#define DT3_NAME_BYTES 255u /* longest file name on the usual filesystems */
static bool dt3_name_try(const char *name, const char *suffix, int k, char *out, size_t cap)
{
    const char *dot = strrchr(name, '.');
    if (!dot || dot == name || strlen(dot) > 32) dot = name + strlen(name);
    char no[16] = { 0 };
    if (k > 1) snprintf(no, sizeof(no), " (%d)", k);
    size_t stem = (size_t)(dot - name), rest = strlen(no) + strlen(dot) + strlen(suffix);
    if (stem + rest > DT3_NAME_BYTES) { /* cut between characters, not off the end */
        stem = DT3_NAME_BYTES - rest;
        while (stem > 0 && ((uint8_t)name[stem] & 0xC0u) == 0x80u) stem--;
        while (stem > 1 && (name[stem - 1] == ' ' || name[stem - 1] == '.')) stem--; /* Windows drops these */
    }
    int n = snprintf(out, cap, "%.*s%s%s%s", (int)stem, name, no, dot, suffix);
    return n > 0 && (size_t)n < cap;
}

/* The first free name for name + suffix in dir.  false: none is free. */
static bool dt3_pick_path(const char *dir, const char *name, const char *suffix, char *path, size_t cap)
{
    for (int k = 1; k <= DT3_NAME_TRIES; k++) {
        char nm[300];
        struct stat st;
        if (!dt3_name_try(name, suffix, k, nm, sizeof(nm)) ||
            (size_t)snprintf(path, cap, "%s/%s", dir, nm) >= cap)
            return false;
        if (lstat(path, &st) == 0) continue;
        return errno == ENOENT;
    }
    return false;
}

/* Move a/from to the first free name in the folder d (path dir).  Never
 * replaces anything, also when another program takes a name meanwhile. */
static int dt3_place(dt3_dir_t a, const char *from, dt3_dir_t d, const char *dir, const char *name,
                     const char *suffix, char *path, size_t cap)
{
    for (int k = 1; k <= DT3_NAME_TRIES; k++) {
        char nm[300];
        if (!dt3_name_try(name, suffix, k, nm, sizeof(nm)) ||
            (size_t)snprintf(path, cap, "%s/%s", dir, nm) >= cap)
            return DT3_ERR(MPCP_ERR_IO, "%s/%s: path too long", dir, name);
        if (dt3_rename_new(a, from, d, nm) == 0) return MPCP_OK;
        if (errno != EEXIST) return DT3_SYS(MPCP_ERR_IO, "rename %s to %s", from, path);
    }
    return DT3_ERR(MPCP_ERR_IO, "%s/%s: %d files of that name are there already", dir, name, DT3_NAME_TRIES);
}

/* dt3_place for a path. */
static int dt3_move_new(const char *from, const char *dir, const char *name, char *path, size_t cap)
{
    dt3_dir_t d = dt3_dir_open(dir);
    if (d == DT3_DIR_NONE) return DT3_SYS(MPCP_ERR_IO, "open %s", dir);
    int rc = dt3_place(DT3_DIR_CWD, from, d, dir, name, "", path, cap);
    dt3_dir_close(d);
    return rc;
}

/* ---------------------------------------------------------------------
 * Resume state.  A partial file is named by chance ("<name>.<16 hex>.dtpart")
 * and spoken of only in a private folder, ~/.config/mpcp/resume (0700):
 * one small file per interrupted transfer, named by a hash of where it
 * goes, what it is and who sends it, holding the partial file's name and
 * identity on disk.  Nothing a peer sends can create or name either.
 * --------------------------------------------------------------------- */
#define DT3_PART_EXTRA 24u /* ".<16 hex>.dtpart" */

typedef struct {
    char path[700]; /* its state file; "" = no resume */
    char part[256]; /* the partial file's name        */
} dt3_resume_t;

static bool dt3_resume_dir(char *out, size_t cap)
{
    if (!dt3_own_path("resume", out, cap)) return false;
    if (mkdir(out, 0700) != 0 && errno != EEXIST) return false;
#ifndef _WIN32
    struct stat st;
    if (lstat(out, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) return false;
    if ((st.st_mode & 0777) != 0700 && chmod(out, 0700) != 0) return false;
#endif
    return true;
}

/* target: the name in dir the transfer is for; fixed: chosen by the user. */
static void dt3_resume_key(dt3_resume_t *r, const char *dir, const char *target, bool fixed,
                           const dt3_meta_t *M, const dt3_link_t *L)
{
    memset(r, 0, sizeof(*r));
    char real[PATH_MAX], own[600], hex[33];
    uint8_t h[16], n[9];
    if (!realpath(dir, real) || !dt3_resume_dir(own, sizeof(own))) return;
    crypto_generichash_state st;
    crypto_generichash_init(&st, (const uint8_t *)"dt3 resume v1", 13, sizeof(h));
    crypto_generichash_update(&st, (const uint8_t *)real, strlen(real) + 1);
    crypto_generichash_update(&st, (const uint8_t *)target, strlen(target) + 1);
    crypto_generichash_update(&st, M->fp, 32);
    dt3_put64(n, M->size);
    n[8] = (uint8_t)((fixed ? 1u : 0u) | (L->ed_auth ? 2u : 0u));
    crypto_generichash_update(&st, n, sizeof(n));
    if (L->ed_auth) crypto_generichash_update(&st, L->ed_peer_pk, 32); /* one-time codes: anyone's */
    crypto_generichash_final(&st, h, sizeof(h));
    sodium_bin2hex(hex, sizeof(hex), h, sizeof(h));
    if ((size_t)snprintf(r->path, sizeof(r->path), "%s/%s", own, hex) >= sizeof(r->path)) r->path[0] = '\0';
}

/* Open the partial file r speaks of: the very same file, with no other
 * name, no longer than the whole.  -1: nothing to resume. */
static int dt3_resume_open(dt3_resume_t *r, dt3_dir_t d, uint64_t max, uint64_t *offset)
{
    if (!r->path[0]) return -1;
    int sfd = open(r->path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (sfd < 0) return -1;
    char line[400] = { 0 };
    ssize_t n = read(sfd, line, sizeof(line) - 1);
    close(sfd);
    uint64_t dev, ino;
    int at = 0;
    if (n <= 0 || sscanf(line, "DTPART1 %" SCNx64 " %" SCNx64 " %n", &dev, &ino, &at) != 2 || !at) return -1;
    line[strcspn(line, "\n")] = '\0';
    if (!line[at] || strchr(line + at, '/') || strlen(line + at) >= sizeof(r->part)) return -1;
    int fd = dt3_dir_rw(d, line + at, false);
    if (fd < 0) return -1;
    dt3_fid_t id;
    if (!dt3_file_id(fd, &id) || !id.plain || id.dev != dev || id.ino != ino || id.size > max) {
        close(fd);
        return -1;
    }
    snprintf(r->part, sizeof(r->part), "%s", line + at);
    *offset = id.size;
    return fd;
}

/* Remember the partial file open as fd. */
static bool dt3_resume_save(const dt3_resume_t *r, int fd)
{
    dt3_fid_t id;
    char tmp[720], line[400];
    if (!r->path[0] || !dt3_file_id(fd, &id) || !id.plain) return false;
    int n = snprintf(line, sizeof(line), "DTPART1 %" PRIx64 " %" PRIx64 " %s\n", id.dev, id.ino, r->part);
    snprintf(tmp, sizeof(tmp), "%s.tmp", r->path);
    (void)unlink(tmp);
    int sfd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (sfd < 0) {
        (void)DT3_SYS(MPCP_ERR_IO, "create %s", tmp);
        return false;
    }
    bool ok = dt3_write_all(sfd, (const uint8_t *)line, (size_t)n) == MPCP_OK;
    if (close(sfd) != 0) ok = false;
    if (ok && rename(tmp, r->path) == 0) return true;
    (void)DT3_SYS(MPCP_ERR_IO, "write %s", r->path);
    (void)unlink(tmp);
    return false;
}

static void dt3_resume_drop(const dt3_resume_t *r)
{
    if (r->path[0]) (void)unlink(r->path);
}

/* A new partial file for name in d; its name goes to r->part. */
static int dt3_part_new(dt3_resume_t *r, dt3_dir_t d, const char *name)
{
    int fd = -1;
    for (int i = 0; i < 8 && fd < 0; i++) {
        uint8_t rnd[8];
        char hex[17];
        randombytes_buf(rnd, sizeof(rnd));
        sodium_bin2hex(hex, sizeof(hex), rnd, sizeof(rnd));
        snprintf(r->part, sizeof(r->part), "%.*s.%s.dtpart", (int)dt3_utf8_cut(name, DT3_NAME_BYTES - DT3_PART_EXTRA), name,
                 hex);
        fd = dt3_dir_rw(d, r->part, true);
        if (fd < 0 && errno != EEXIST) break;
    }
    return fd;
}

/* Unpack a verified folder archive next to it, then drop the archive. */
static int dt3_unpack_folder(const char *tar_path, char *out, size_t cap)
{
    char dir[1024], base[1024];
    snprintf(dir, sizeof(dir), "%s", tar_path);
    char *sl = strrchr(dir, '/');
    snprintf(base, sizeof(base), "%s", sl ? sl + 1 : dir);
    if (sl) *sl = '\0';
    else snprintf(dir, sizeof(dir), ".");
    size_t bl = strlen(base);
    if (bl > 4 && !strcmp(base + bl - 4, ".tar")) base[bl - 4] = '\0';
    uint32_t refused = 0;
    long n = dt3_pick_path(dir, base, "", out, cap) ? dt3_tar_extract(tar_path, out, &refused)
                                                    : DT3_ERR(MPCP_ERR_IO, "%s/%s: no free name", dir, base);
    if (n < 0) {
        dt_warn_rc("unpack", (int)n);
        dt_warnx("unpack", "the folder is not unpacked: the archive is kept at %s", tar_path);
        return (int)n;
    }
    printf("  Unpacked %ld file(s) into %s%s\n", n, out,
           refused ? " (unsafe entries refused)" : "");
    if (unlink(tar_path) != 0) dt_warn("unpack", "remove %s", tar_path);
    return MPCP_OK;
}

/* Answer a META with a refusal.  why: 0 = refused, 2 = no room. */
static void dt3_refuse(dt3_link_t *L, uint8_t why)
{
    uint8_t nack[9] = { 0 };
    nack[8] = why;
    for (int i = 0; i < 3; i++) (void)dt3_send(L, DT3_T_META_ACK, 0, 0, nack, sizeof(nack));
}

static int dt3_recv_file(dt3_link_t *L, const dt3_rxopt_t *o, dt3_xfer_t *info)
{
    dt3_xfer_t dummy;
    if (!info) info = &dummy;
    memset(info, 0, sizeof(*info));
    L->locked = true;
    /* wait for META */
    dt3_pkt_t pk;
    uint64_t t0 = mpcp_now_ns();
    bool have_meta = false;
    uint64_t hello_last = 0;
    while (!have_meta) {
        if (g_dt3_interrupted) return dt3_stopped();
        uint64_t now = mpcp_now_ns();
        if (now - t0 > 30000000000ULL) {
            L->stalled = true;
            return DT3_ERR(MPCP_ERR_TIMEOUT, "the sender announced no file within 30 s");
        }
        if (!L->confirmed && now - hello_last > 200000000ULL) {
            dt3_send_hello(L);
            hello_last = now;
        }
        int r = dt3_rx(L, 100000000ULL, &pk);
        if (r < 0) return r;
        if (r == 1 && pk.type == DT3_T_META && pk.blen >= 50) have_meta = true;
        if (r == 1 && pk.type == DT3_T_ABORT)
            return DT3_ERR(MPCP_ERR_ABORTED, "the sender ended the session before the transfer began");
    }
    dt3_meta_t M;
    if (dt3_meta_parse(pk.body, pk.blen, &M) != MPCP_OK) {
        dt3_refuse(L, 0);
        return MPCP_ERR_PROTO;
    }
    uint64_t fsize = M.size;
    uint8_t flags = M.flags;
    bool compressed = (flags & DT3_META_ZSTD) != 0;
    bool is_tar = (flags & DT3_META_TAR) != 0;
    if (flags & DT3_META_NOTHING) {
        uint8_t ack[9] = { 0 };
        ack[8] = 1;
        for (int i = 0; i < 3; i++) (void)dt3_send(L, DT3_T_META_ACK, 0, 0, ack, sizeof(ack));
        info->nothing = true;
        printf("  The peer has no files queued for you.\n");
        return MPCP_OK;
    }
    const char *name = M.name;
    snprintf(info->name, sizeof(info->name), "%s", name);
    info->size = fsize;
    info->tar = is_tar;

    /* where it goes: a folder and a name in it (o->out may be a file) */
    char dir[1024], path[1024];
    snprintf(dir, sizeof(dir), "%s", o->out);
    char *sl = o->out_is_dir ? NULL : strrchr(dir, '/');
    const char *target = o->out_is_dir ? name : sl ? o->out + (sl - dir) + 1 : o->out;
    if (sl) sl[sl == dir ? 1 : 0] = '\0';
    else if (!o->out_is_dir) snprintf(dir, sizeof(dir), ".");
    const char *suffix = o->quarantine ? ".quarantine" : "";
    bool named = strlen(o->out) < sizeof(dir);
    if (o->out_is_dir) named = named && dt3_pick_path(dir, name, suffix, path, sizeof(path));
    else snprintf(path, sizeof(path), "%s", o->out);
    snprintf(info->path, sizeof(info->path), "%s", path);
    if (!named) {
        dt3_refuse(L, 0);
        return DT3_ERR(MPCP_ERR_IO, "no free name for %s in %s", name, dir);
    }
    dt3_dir_t D = dt3_dir_open(dir);
    if (D == DT3_DIR_NONE) {
        int rc = DT3_SYS(MPCP_ERR_IO, "open %s", dir);
        dt3_refuse(L, 0);
        return rc;
    }
    dt3_resume_t P;
    dt3_resume_key(&P, dir, target, !o->out_is_dir, &M, L);
    uint64_t offset = 0;
    int fd = dt3_resume_open(&P, D, fsize, &offset);
    info->resumed = offset;
    printf("  Incoming: %s (%.1f MB)%s\n", name, (double)fsize / 1048576.0,
           offset ? " - resuming partial file" : "");
    /* a folder is unpacked next to its archive: room for both */
    uint64_t need = fsize - offset + (is_tar && !o->quarantine ? fsize : 0), avail, reserve;
    if (!dt3_room_for(dir, need, &avail, &reserve)) {
        dt3_refuse(L, 2); /* no room */
        if (fd >= 0) close(fd);
        dt3_dir_close(D);
        return DT3_ERR(MPCP_ERR_NOSPACE, "refused %s: it needs %.1f MB in %s, %.1f MB are free and %.1f MB always stay free",
                       name, (double)need / 1048576.0, dir, (double)avail / 1048576.0, (double)reserve / 1048576.0);
    }
    if (fd < 0) {
        if (o->out_is_dir) {
            fd = dt3_part_new(&P, D, name);
        } else { /* --out FILE: that file, replaced if it exists */
            snprintf(P.part, sizeof(P.part), "%s", target);
            fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        }
    }
    if (fd < 0) {
        (void)DT3_SYS(MPCP_ERR_IO, "create %s", path);
        dt3_refuse(L, 0);
        dt3_dir_close(D);
        return MPCP_ERR_IO;
    }
    dt3_sink_t K;
    memset(&K, 0, sizeof(K));
    K.compressed = compressed;
    crypto_generichash_init(&K.hs, NULL, 0, 32);
    int rc = MPCP_OK;
    if (offset > 0 && dt3_hash_prefix(fd, offset, &K.hs) != MPCP_OK) offset = 0;
    if (offset == 0) crypto_generichash_init(&K.hs, NULL, 0, 32);
    if (ftruncate(fd, (off_t)offset) != 0 || lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        (void)DT3_SYS(MPCP_ERR_IO, "truncate %s", path);
        dt3_refuse(L, 0);
        close(fd);
        dt3_dir_close(D);
        return MPCP_ERR_IO;
    }
    K.fd = fd;
    K.written = offset;
    K.limit = fsize; /* never more than announced: no decompression bomb, no disk fill */
    g_cause.rc = MPCP_OK;
    bool saved = dt3_resume_save(&P, fd);
    if (!saved)
        dt_warnx("receive", "cannot save the resume state%s%s - if this is interrupted it starts over",
                 g_cause.rc ? ": " : "", g_cause.rc ? dt3_why(g_cause.rc, (char[600]){ 0 }, 600) : "");
    if (compressed) {
        K.dctx = ZSTD_createDCtx();
        K.ocap = ZSTD_DStreamOutSize();
        K.obuf = malloc(K.ocap);
        if (!K.dctx || !K.obuf) rc = DT3_SYS(MPCP_ERR_ALLOC, "allocate the decompressor");
    }
    uint8_t meta_ack[9];
    dt3_put64(meta_ack, offset);
    meta_ack[8] = 1;
    (void)dt3_send(L, DT3_T_META_ACK, 0, 0, meta_ack, sizeof(meta_ack));

    typedef struct {
        uint16_t len;
        uint8_t data[DT3_BODY];
    } rslot_t;

    rslot_t *ring = calloc(DT3_WIN, sizeof(rslot_t));
    uint8_t *bits = calloc(DT3_WIN / 8u, 1);
    if (!ring || !bits) rc = DT3_SYS(MPCP_ERR_ALLOC, "allocate the receive window");

    uint64_t cum = 0, highest = 0;
    uint32_t pending = 0;
    bool need_ack = false;
    uint64_t first_pending_ns = 0, echo_ts = 0, echo_rx_ns = 0;
    uint64_t total = UINT64_MAX;
    uint8_t fin_status = 0;
    uint64_t linger_until = 0;
    uint8_t want_hash[32];
    uint32_t ghost_rx = 0;
    dt3_stall_t stall = { 0, 0, 0 };
    dt3_progress_t prog = { .start_ns = mpcp_now_ns(), .last_ns = 0, .tty = isatty(STDOUT_FILENO) };

    while (rc == MPCP_OK) {
        uint64_t now = mpcp_now_ns();
        if (fin_status && (now > linger_until || g_dt3_interrupted)) break; /* file complete */
        if (g_dt3_interrupted) {
            (void)dt3_send(L, DT3_T_ABORT, 0, 0, NULL, 0);
            rc = dt3_stopped();
            break;
        }
        if (!fin_status && now - L->last_rx_ns > DT3_IDLE_NS) {
            rc = dt3_silent(L, "sender");
            break;
        }
        if (L->srv && !fin_status && dt3_stalled(&stall, cum, now, true)) {
            dt3_stall_end(L);
            rc = MPCP_ERR_TIMEOUT;
            break;
        }
        uint64_t wait = 100000000ULL;
        if (pending) {
            uint64_t due = first_pending_ns + 5000000ULL;
            wait = due > now ? due - now : 0;
            if (wait < 20000ULL) wait = 20000ULL;
        }
        int r = dt3_rx(L, wait, &pk);
        if (r < 0) {
            rc = r;
            break;
        }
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
                if (seq < cum) {
                    need_ack = true;
                    break;
                }
                if (seq >= cum + DT3_WIN || seq >= total) break;
                uint32_t idx = (uint32_t)(seq % DT3_WIN);
                if (!(bits[idx >> 3] & (1u << (idx & 7u)))) {
                    bits[idx >> 3] |= (uint8_t)(1u << (idx & 7u));
                    ring[idx].len = pk.blen;
                    memcpy(ring[idx].data, pk.body, pk.blen);
                }
                if (seq + 1 > highest) highest = seq + 1;
                if (seq != cum) need_ack = true; /* gap -> report quickly */
                for (;;) {
                    uint32_t ci = (uint32_t)(cum % DT3_WIN);
                    if (!(bits[ci >> 3] & (1u << (ci & 7u)))) break;
                    rc = dt3_sink_push(&K, ring[ci].data, ring[ci].len);
                    if (rc != MPCP_OK) break;
                    bits[ci >> 3] &= (uint8_t) ~(1u << (ci & 7u));
                    cum++;
                }
                if (rc == MPCP_ERR_IO) (void)DT3_SYS(rc, "write %s/%s", dir, P.part);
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
                    if (compressed && !K.frame_done) {
                        fin_status = DT3_FIN_IO;
                        (void)DT3_ERR(MPCP_ERR_IO, "%s: the compressed data ends early", name);
                    } else if (K.written != fsize ||
                             sodium_memcmp(got_hash, want_hash, 32) != 0) fin_status = DT3_FIN_HASH;
                    else fin_status = DT3_FIN_OK;
                    if (fin_status == DT3_FIN_OK && fsync(fd) != 0) {
                        fin_status = DT3_FIN_IO;
                        (void)DT3_SYS(MPCP_ERR_IO, "write %s/%s", dir, P.part);
                    }
                    if (fin_status == DT3_FIN_OK) {
                        /* locked and named before the sender is told the file arrived */
#ifdef _WIN32
                        char pp[1300]; /* from another computer: Windows warns before running it */
                        snprintf(pp, sizeof(pp), "%s/%s", dir, P.part);
                        dt_mark_of_web(pp);
#endif
                        if (o->quarantine && fchmod(fd, 0) != 0) {
                            fin_status = DT3_FIN_IO;
                            (void)DT3_SYS(MPCP_ERR_IO, "chmod 000 %s/%s", dir, P.part);
                        }
                        close(fd); /* Windows cannot rename an open file */
                        fd = -1;
                        if (fin_status == DT3_FIN_OK && o->out_is_dir &&
                            dt3_place(D, P.part, D, dir, name, suffix, path, sizeof(path)) != MPCP_OK) {
                            fin_status = DT3_FIN_IO;
                            char part[1300]; /* unlocked again: the next try finds it whole */
                            snprintf(part, sizeof(part), "%s/%s", dir, P.part);
                            (void)chmod(part, 0600);
                        }
                        if (fin_status == DT3_FIN_OK) dt3_resume_drop(&P); /* complete: never resumed */
                        snprintf(info->path, sizeof(info->path), "%s", path);
                    }
                    memcpy(info->hash, got_hash, 32);
                    sodium_memzero(got_hash, 32);
                    dt3_progress(&prog, "Receiving", K.written, fsize, true);
                }
                if (fin_status) {
                    uint8_t fa[9];
                    fa[0] = fin_status;
                    dt3_put64(fa + 1, K.written);
                    (void)dt3_send(L, DT3_T_FIN_ACK, 0, 0, fa, sizeof(fa));
                    linger_until = now + 1500000000ULL; /* re-ack lost FIN_ACKs */
                } else {
                    need_ack = true;
                }
                break;
            case DT3_T_ABORT: rc = DT3_ERR(MPCP_ERR_ABORTED, "the sender stopped the transfer"); break;
            case DT3_T_GHOST:
                /* answer some decoys so the reverse direction looks the same
                 * whether data or padding is flowing */
                if ((++ghost_rx & 15u) == 0) dt3_send_ghost(L);
                break;
            default:
                break; /* ghosts and unknown types are dropped silently */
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
    if (rc == MPCP_OK && fin_status == DT3_FIN_HASH) {
        rc = DT3_ERR(MPCP_ERR_CRYPTO, "file hash MISMATCH: %s is not what was sent, and was deleted", name);
        dt3_hint("transfer it again");
    } else if (rc == MPCP_OK && fin_status != DT3_FIN_OK) rc = MPCP_ERR_IO; /* noted where it happened */
    if (rc == MPCP_OK) {
        printf("  Verified: BLAKE2b-256 matches the sender's file.\n");
        info->quarantined = o->quarantine; /* mode 000 until released */
    }
    info->partial = rc != MPCP_OK && fin_status != DT3_FIN_HASH && saved && K.written > 0;
    if (ring) sodium_memzero(ring, DT3_WIN * sizeof(rslot_t));
    free(ring);
    free(bits);
    free(K.obuf);
    if (K.dctx) ZSTD_freeDCtx(K.dctx);
    if (fd >= 0) close(fd);
    if (rc != MPCP_OK && (fin_status == DT3_FIN_HASH || (!info->partial && o->out_is_dir))) {
        (void)dt3_dir_unlink(D, P.part); /* corrupt, or nothing to resume: leave nothing behind */
        dt3_resume_drop(&P);
    }
    dt3_dir_close(D);
    if (rc == MPCP_OK && is_tar && !o->quarantine) {
        char dest[1024];
        if (dt3_unpack_folder(path, dest, sizeof(dest)) == MPCP_OK)
            snprintf(info->path, sizeof(info->path), "%s", dest);
    }
    return rc;
}

/* ---------------------------------------------------------------------
 * Address parsing, Ctrl-C handling
 * --------------------------------------------------------------------- */
/* Ctrl-C, kill and a closed terminal all end the session the same orderly
 * way, so keys are wiped and UPnP / firewall openings are undone. */
#ifdef _WIN32
typedef int dt3_sigsave_t;

static BOOL WINAPI dt3_on_console(DWORD ev)
{
    g_dt3_interrupted = 1;
    /* closing the window ends the process when this returns: give the
     * session a moment to wipe keys and remove the UPnP mapping */
    if (ev == CTRL_CLOSE_EVENT || ev == CTRL_LOGOFF_EVENT || ev == CTRL_SHUTDOWN_EVENT) Sleep(3000);
    return TRUE;
}

static void dt3_sigint_install(dt3_sigsave_t *old)
{
    *old = 0;
    g_dt3_interrupted = 0;
    SetConsoleCtrlHandler(dt3_on_console, TRUE);
}

static void dt3_sigint_restore(const dt3_sigsave_t *old)
{
    (void)old;
    SetConsoleCtrlHandler(dt3_on_console, FALSE);
}
#else
typedef struct sigaction dt3_sigsave_t;
static struct sigaction g_dt3_old_term, g_dt3_old_hup;

static void dt3_sigint_install(struct sigaction *old)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = dt3_on_sigint;
    sigemptyset(&sa.sa_mask);
    g_dt3_interrupted = 0;
    sigaction(SIGINT, &sa, old);
    sigaction(SIGTERM, &sa, &g_dt3_old_term);
    sigaction(SIGHUP, &sa, &g_dt3_old_hup);
}

static void dt3_sigint_restore(const struct sigaction *old)
{
    sigaction(SIGINT, old, NULL);
    sigaction(SIGTERM, &g_dt3_old_term, NULL);
    sigaction(SIGHUP, &g_dt3_old_hup, NULL);
}
#endif

/* Short human-checkable fingerprint of an identity key: "1a2b 3c4d 5e6f 7a8b". */
static void dt3_id_fp(const uint8_t pk[32], char out[20])
{
    uint8_t h[8];
    crypto_generichash(h, sizeof(h), pk, 32, NULL, 0);
    snprintf(out, 20, "%02x%02x %02x%02x %02x%02x %02x%02x",
             h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
}

/* ---------------------------------------------------------------------
 * Transaction log: one line per transfer / pairing / rejected attempt.
 * Each line ends in chain=<BLAKE2b of the previous chain value + this
 * line>, so editing or deleting a line breaks every chain value after it.
 * --------------------------------------------------------------------- */
static void dt3_log_chain(const char *prev, const char *line, char out[33])
{
    uint8_t h[16];
    crypto_generichash_state st;
    crypto_generichash_init(&st, NULL, 0, sizeof(h));
    crypto_generichash_update(&st, (const uint8_t *)prev, strlen(prev));
    crypto_generichash_update(&st, (const uint8_t *)"\n", 1);
    crypto_generichash_update(&st, (const uint8_t *)line, strlen(line));
    crypto_generichash_final(&st, h, sizeof(h));
    sodium_bin2hex(out, 33, h, sizeof(h));
}

static void dt3_log_clean(const char *in, char *out, size_t cap)
{
    size_t j = 0;
    for (size_t i = 0; in[i] && j + 1 < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        out[j++] = (c < 0x20 || c == '"' || c == '\\' || c == 0x7F) ? '_' : (char)c;
    }
    out[j] = '\0';
}

/* what: SEND RECV PAIR REJECT ...; peer alias or "-"; addr may be NULL. */
static void dt3_log(const mpcp_config_t *cfg, const char *what, const char *peer,
                    const dt3_addr_t *addr, const uint8_t *peer_pk,
                    const dt3_xfer_t *x, int rc, const char *note)
{
    if (g_dt3_ctl >= 0) { /* the program knows peer by its key */
        dt3_msg_t m = { .type = DT3_M_LOG, .has_id = peer_pk != NULL, .rc = rc };
        snprintf(m.what, sizeof(m.what), "%s", what);
        if (peer_pk) memcpy(m.id, peer_pk, 32);
        if (addr) m.addr = *addr;
        if (x) {
            snprintf(m.name, sizeof(m.name), "%s", x->name);
            m.a = x->size;
            memcpy(m.hash, x->hash, 32);
        }
        if (note) snprintf(m.text, sizeof(m.text), "%s", note);
        dt3_report(&m, true);
        return;
    }
    if (g_dt_json) {
        char kind[16], from[96] = "", id[20] = "", sum[65] = "";
        size_t k = 0;
        for (; what[k] && k + 1 < sizeof(kind); k++) kind[k] = (char)tolower((unsigned char)what[k]);
        kind[k] = '\0';
        if (addr) dt3_addr_str(addr, addr->sin6_port != 0, from, sizeof(from));
        if (peer_pk) dt3_id_fp(peer_pk, id);
        if (x && !sodium_is_zero(x->hash, 32)) sodium_bin2hex(sum, sizeof(sum), x->hash, 32);
        dt_event(kind, "b:ok", rc == MPCP_OK, "s:peer", peer && strcmp(peer, "-") != 0 ? peer : NULL, "s:address", from[0] ? from : NULL, "s:identity", id[0] ? id : NULL,
                 "s:name", x && x->name[0] ? x->name : NULL, "u:size", x ? x->size : (uint64_t)0, "s:blake2b", sum[0] ? sum : NULL,
                 "s:code", mpcp_errname(rc), "s:note", note, NULL);
    }
    if (!cfg->log_file[0]) return;
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", cfg->log_file);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        (void)mkdir_p(dir);
    }
    int fd = open(cfg->log_file, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        dt_warn("log", "this %s is not in the log: open %s", what, cfg->log_file);
        return;
    }
    (void)flock(fd, LOCK_EX);
    /* previous chain value = last line's */
    char prev[33];
    memset(prev, '0', 32);
    prev[32] = '\0';
    off_t end = lseek(fd, 0, SEEK_END);
    if (end > 0) {
        char tail[4096];
        off_t from = end > (off_t)sizeof(tail) - 1 ? end - (off_t)sizeof(tail) + 1 : 0;
        ssize_t n = pread(fd, tail, (size_t)(end - from), from);
        if (n > 0) {
            tail[n] = '\0';
            char *c = NULL, *p = tail;
            while ((p = strstr(p, " chain=")) != NULL) {
                c = p + 7;
                p += 7;
            }
            if (c && strspn(c, "0123456789abcdef") >= 32) {
                memcpy(prev, c, 32);
                prev[32] = '\0';
            }
        }
    }
    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", gmtime_r(&now, &tmv));
    char ad[96] = "-";
    if (addr) dt3_addr_str(addr, addr->sin6_port != 0, ad, sizeof(ad));
    char id[20] = "-";
    if (peer_pk) {
        dt3_id_fp(peer_pk, id);
        for (char *q = id; *q; q++)
            if (*q == ' ') *q = '-';
    }
    char pa[ALIAS_LEN * 2], nm[300] = "", nt[300] = "";
    dt3_log_clean(peer ? peer : "-", pa, sizeof(pa));
    if (x && x->name[0]) dt3_log_clean(x->name, nm, sizeof(nm));
    if (note) dt3_log_clean(note, nt, sizeof(nt));
    char hx[65] = "-";
    bool have_hash = false;
    if (x)
        for (int i = 0; i < 32; i++) have_hash |= x->hash[i] != 0;
    if (have_hash) sodium_bin2hex(hx, sizeof(hx), x->hash, 32);
    char line[1400];
    snprintf(line, sizeof(line),
             "%s %s peer=%s addr=%s id=%s name=\"%s\" size=%" PRIu64 " blake2b=%s status=%s%s%s note=\"%s\"",
             ts, what, pa, ad, id, nm, x ? x->size : 0, hx,
             rc == MPCP_OK ? "OK" : "FAIL", rc == MPCP_OK ? "" : ":",
             rc == MPCP_OK ? "" : mpcp_strerror((mpcp_err_t)rc), nt);
    char ch[33];
    dt3_log_chain(prev, line, ch);
    char rec[1500];
    int rl = snprintf(rec, sizeof(rec), "%s chain=%s\n", line, ch);
    if (rl > 0 && (size_t)rl < sizeof(rec) &&
        (dt3_write_all(fd, (const uint8_t *)rec, (size_t)rl) != MPCP_OK || fsync(fd) != 0))
        dt_warn("log", "this %s may not be in the log: write %s", what, cfg->log_file);
    (void)flock(fd, LOCK_UN);
    close(fd);
}

/* Someone sent forged or replayed packets during the session: they were
 * all dropped, but the user should know, and the log keeps a record.  A
 * few are ordinary: late packets of the previous session reaching a port
 * that was just reopened, or a datagram the network duplicated. */
#define DT3_TAMPER_MIN 32u
static void dt3_report_tamper(const mpcp_config_t *cfg, const dt3_link_t *L, const char *who,
                              const uint8_t *peer_pk)
{
    if (L->auth_fail + L->replays < DT3_TAMPER_MIN) return;
    char note[160];
    snprintf(note, sizeof(note), "dropped %u forged and %u replayed packet(s) - someone on the path is meddling",
             L->auth_fail, L->replays);
    dt_warnx("session", "%s.\nNothing of theirs was accepted.", note);
    dt3_log(cfg, "TAMPER", who, L->peer_known ? &L->peer : NULL, peer_pk, NULL, MPCP_ERR_PROTO, note);
}

/* Returns lines checked; *bad = first broken line number (0 = intact). */
static long dt3_log_verify(const char *path, long *bad)
{
    *bad = 0;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char prev[33];
    memset(prev, '0', 32);
    prev[32] = '\0';
    char line[2048];
    long n = 0;
    while (fgets(line, sizeof(line), f)) {
        n++;
        line[strcspn(line, "\n")] = '\0';
        char *c = strstr(line, " chain="), *p = c;
        while (p && (p = strstr(p + 1, " chain=")) != NULL) c = p;
        if (!c) {
            if (!*bad) *bad = n;
            continue;
        }
        *c = '\0';
        char want[33];
        dt3_log_chain(prev, line, want);
        if (strncmp(c + 7, want, 32) != 0 && !*bad) *bad = n;
        snprintf(prev, sizeof(prev), "%.32s", c + 7);
    }
    fclose(f);
    return n;
}

/* ---------------------------------------------------------------------
 * Loopback self-test / benchmark (two sockets, two threads)
 * --------------------------------------------------------------------- */
typedef struct {
    mpcp_config_t cfg;
    bool is_sender;
    const char *path;
    dt3_rxopt_t rxo;
    mpcp_contact_t *contact; /* contact session instead of PSK      */
    bool flex;               /* receiver as server (any role)       */
    uint16_t port;           /* receiver: bound port (0 = ephemeral) */
    dt3_addr_t peer;         /* sender: receiver address            */
    uint32_t loss_ppm;
    int rc;
    dt3_xfer_t x;
    pthread_mutex_t *mu;
    pthread_cond_t *cv;
    uint16_t *ready_port;
} dt3_lb_arg_t;

static bool g_lb_v6 = false;    /* self-test: loop back over ::1 */
static bool g_lb_quar = false;  /* self-test: receive into quarantine */
static uint64_t g_lb_stop_at = 0; /* self-test: interrupt both ends after this many bytes */

static void dt3_lb_stop_hook(bool sending, uint64_t done, uint64_t total, double rate, bool final)
{
    (void)total;
    (void)rate;
    (void)final;
    if (!sending && g_lb_stop_at && done >= g_lb_stop_at) g_dt3_interrupted = 1;
}

static void dt3_lo_addr(dt3_addr_t *a, uint16_t port, bool v6)
{
    struct in_addr lo;
    lo.s_addr = htonl(INADDR_LOOPBACK);
    dt3_addr_v4(a, lo, htons(port));
    if (v6) {
        memset(&a->sin6_addr, 0, 16);
        a->sin6_addr.s6_addr[15] = 1;
    }
}

static void *dt3_lb_thread(void *arg)
{
    dt3_lb_arg_t *a = arg;
    dt3_link_t L;
    uint16_t port = a->is_sender ? 0 : a->port;
    a->rc = a->contact ? dt3_link_socket(&L, &a->cfg, a->is_sender, port)
                       : dt3_link_open(&L, &a->cfg, a->is_sender, port);
    if (a->rc == MPCP_OK && a->contact) {
        mpcp_contact_t *one[1] = { a->contact };
        a->rc = dt3_link_use_contacts(&L, one, 1, a->flex, false);
    }
    if (!a->is_sender) {
        pthread_mutex_lock(a->mu);
        *a->ready_port = (a->rc == MPCP_OK) ? L.local_port : 1;
        pthread_cond_broadcast(a->cv);
        pthread_mutex_unlock(a->mu);
    }
    if (a->rc != MPCP_OK) {
        if (L.sec) dt3_link_close(&L);
        return NULL;
    }
    L.loss_ppm = a->loss_ppm;
    if (a->is_sender) {
        L.peer = a->peer;
        L.peer_known = true;
    }
    a->rc = dt3_handshake(&L, 8);
    if (a->rc == MPCP_OK) {
        bool send = a->flex ? L.is_sender : a->is_sender;
        a->rc = send ? dt3_send_file(&L, a->path, &a->x) : dt3_recv_file(&L, &a->rxo, &a->x);
    }
    dt3_link_close(&L);
    return NULL;
}

/* src: file or folder.  dst: file path, or folder when dst_dir. */
static int dt3_loopback_ex(const char *src, const char *dst, bool dst_dir,
                           const char *psk_s, const char *psk_r,
                           mpcp_contact_t *cs, mpcp_contact_t *cr,
                           const char *keydir_s, const char *keydir_r,
                           uint32_t loss_ppm, double *secs, dt3_xfer_t *rx)
{
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    uint16_t ready = 0;
    dt3_lb_arg_t s, r;
    memset(&s, 0, sizeof(s));
    memset(&r, 0, sizeof(r));
    mpcp_config_defaults(&s.cfg);
    mpcp_profile_default(&s.cfg);
    s.cfg.nat_mode = MPCP_NAT_DIRECT;
    s.cfg.tripwire = false;
    s.cfg.log_file[0] = '\0';
    r.cfg = s.cfg;
    if (cs) {
        snprintf(s.cfg.auth_keydir, sizeof(s.cfg.auth_keydir), "%s", keydir_s);
        snprintf(r.cfg.auth_keydir, sizeof(r.cfg.auth_keydir), "%s", keydir_r);
        s.contact = cs;
        r.contact = cr;
        r.flex = true;
    } else {
        snprintf(s.cfg.psk, sizeof(s.cfg.psk), "%s", psk_s);
        s.cfg.psk_len = strlen(s.cfg.psk);
        snprintf(r.cfg.psk, sizeof(r.cfg.psk), "%s", psk_r);
        r.cfg.psk_len = strlen(r.cfg.psk);
    }
    s.is_sender = true;
    s.path = src;
    s.loss_ppm = loss_ppm;
    r.is_sender = false;
    r.loss_ppm = loss_ppm;
    r.rxo.out = dst;
    r.rxo.out_is_dir = dst_dir;
    r.rxo.quarantine = g_lb_quar;
    r.mu = &mu;
    r.cv = &cv;
    r.ready_port = &ready;
    uint64_t t0 = mpcp_now_ns();
    pthread_t tr, ts;
    pthread_create(&tr, NULL, dt3_lb_thread, &r);
    pthread_mutex_lock(&mu);
    while (ready == 0) pthread_cond_wait(&cv, &mu);
    pthread_mutex_unlock(&mu);
    dt3_lo_addr(&s.peer, ready, g_lb_v6);
    pthread_create(&ts, NULL, dt3_lb_thread, &s);
    pthread_join(ts, NULL);
    pthread_join(tr, NULL);
    if (secs) *secs = (double)(mpcp_now_ns() - t0) / 1e9;
    if (rx) *rx = r.x;
    sodium_memzero(s.cfg.psk, sizeof(s.cfg.psk));
    sodium_memzero(r.cfg.psk, sizeof(r.cfg.psk));
    if (s.rc != MPCP_OK || r.rc != MPCP_OK) return s.rc != MPCP_OK ? s.rc : r.rc;
    return MPCP_OK;
}

static int dt3_loopback(const char *src, const char *dst, const char *psk_s,
                        const char *psk_r, uint32_t loss_ppm, double *secs)
{
    return dt3_loopback_ex(src, dst, false, psk_s, psk_r, NULL, NULL, NULL, NULL,
                           loss_ppm, secs, NULL);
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
    for (size_t done = 0; done < size;) {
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

/* Test scratch folder below $TMPDIR (default /tmp), unique per run. */
static int dt3_tmpdir(char *out, size_t cap, const char *tag)
{
    const char *t = getenv("TMPDIR");
    snprintf(out, cap, "%s/delta_t_%s_XXXXXX", t && *t ? t : "/tmp", tag);
    return mkdtemp(out) ? 0 : -1;
}

static void dt3_rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                char sub[4096];
                snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
                dt3_rm_rf(sub);
            }
            closedir(d);
        }
        rmdir(path);
    } else {
        (void)chmod(path, 0600);
        unlink(path);
    }
}

/* What fd (1, 2) gets goes to path; returns what to give ut_shown. */
static int ut_capture(int fd, const char *path)
{
    fflush(stdout);
    fflush(stderr);
    int keep = dup(fd), f = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    dup2(f, fd);
    close(f);
    return keep;
}

/* fd is itself again.  Did it get what? */
static bool ut_shown(int fd, int keep, const char *path, const char *what)
{
    fflush(stdout);
    fflush(stderr);
    dup2(keep, fd);
    close(keep);
    char b[4096] = { 0 };
    FILE *f = fopen(path, "r");
    if (f) (void)!fread(b, 1, sizeof(b) - 1, f), fclose(f);
    return strstr(b, what) != NULL;
}

/* Two identities + a shared pair secret, as pairing would leave them. */
/* A config asking for a 0-bit minimum still gets the 60-bit floor. */
static bool ut_weak_psk_refused(void)
{
    mpcp_config_t c;
    mpcp_config_defaults(&c);
    c.psk_min_entropy = 0;
    snprintf(c.psk, sizeof(c.psk), "alpha-bravo-charlie-delta");
    c.psk_len = strlen(c.psk);
    int saved = dup(STDERR_FILENO), nul = open("/dev/null", O_WRONLY);
    if (nul >= 0) dup2(nul, STDERR_FILENO);
    int rc = mpcp_config_check_psk(&c);
    if (saved >= 0) dup2(saved, STDERR_FILENO), close(saved);
    if (nul >= 0) close(nul);
    return rc == MPCP_ERR_ENTROPY;
}

static int dt3_test_pair(const char *root, char *kd_a, char *kd_b, size_t cap,
                         mpcp_contact_t *a_sees_b, mpcp_contact_t *b_sees_a)
{
    snprintf(kd_a, cap, "%s/keys_a", root);
    snprintf(kd_b, cap, "%s/keys_b", root);
    if (mpcp_ed25519_keygen(kd_a) != MPCP_OK || mpcp_ed25519_keygen(kd_b) != MPCP_OK) return -1;
    uint8_t pa[32], pb[32];
    if (mpcp_ed25519_load_pk(kd_a, pa) != MPCP_OK || mpcp_ed25519_load_pk(kd_b, pb) != MPCP_OK) return -1;
    memset(a_sees_b, 0, sizeof(*a_sees_b));
    memset(b_sees_a, 0, sizeof(*b_sees_a));
    snprintf(a_sees_b->alias, ALIAS_LEN, "bob");
    snprintf(b_sees_a->alias, ALIAS_LEN, "alice");
    snprintf(a_sees_b->host, sizeof(a_sees_b->host), "127.0.0.1");
    snprintf(b_sees_a->host, sizeof(b_sees_a->host), "127.0.0.1");
    a_sees_b->port = b_sees_a->port = 10000;
    a_sees_b->paired = b_sees_a->paired = true;
    memcpy(a_sees_b->pk, pb, 32);
    memcpy(b_sees_a->pk, pa, 32);
    randombytes_buf(a_sees_b->secret, 32);
    memcpy(b_sees_a->secret, a_sees_b->secret, 32);
    return 0;
}

static int run_bench(void)
{
    banner("Benchmark");
    char dir[512], src[600], dst[600];
    if (dt3_tmpdir(dir, sizeof(dir), "bench") != 0) return 1;
    snprintf(src, sizeof(src), "%s/src.bin", dir);
    snprintf(dst, sizeof(dst), "%s/dst.bin", dir);
    size_t sz = 64u * 1024u * 1024u;
    printf("  Loopback, 64 MB random data, full crypto + ARQ path\n");
    if (dt3_make_file(src, sz, false) != 0) {
        fprintf(stderr, "  cannot create %s\n", src);
        return 1;
    }
    double secs = 0;
    int rc = dt3_loopback(src, dst, "bench-coral-tandem-velvet-orbit-atlas-drum-ember-falcon",
                          "bench-coral-tandem-velvet-orbit-atlas-drum-ember-falcon", 0, &secs);
    bool ok = rc == MPCP_OK && dt3_files_equal(src, dst);
    printf("\n  Transfer time : %.2f s (incl. Argon2id + handshake)\n", secs);
    printf("  Throughput    : %.1f MB/s\n", (double)sz / 1048576.0 / secs);
    printf("  Integrity     : %s\n\n", ok ? "PASS" : "FAIL");
    dt3_rm_rf(dir);
    return ok ? 0 : 1;
}

/* Compare two folder trees (regular files only, byte-exact). */
static bool dt3_trees_equal(const char *a, const char *b)
{
    DIR *d = opendir(a);
    if (!d) return false;
    bool ok = true;
    struct dirent *de;
    while (ok && (de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char pa[4096], pb[4096];
        snprintf(pa, sizeof(pa), "%s/%s", a, de->d_name);
        snprintf(pb, sizeof(pb), "%s/%s", b, de->d_name);
        struct stat sa, sb;
        if (lstat(pa, &sa) != 0) {
            ok = false;
            break;
        }
        if (S_ISLNK(sa.st_mode)) {
            ok = lstat(pb, &sb) != 0;
            continue;
        } /* links are not sent */
        if (lstat(pb, &sb) != 0) {
            ok = false;
            break;
        }
        if (S_ISDIR(sa.st_mode)) ok = S_ISDIR(sb.st_mode) && dt3_trees_equal(pa, pb);
        else ok = S_ISREG(sb.st_mode) && !(sb.st_mode & 0111) && dt3_files_equal(pa, pb);
    }
    closedir(d);
    return ok;
}

static int dt3_make_tree(const char *root)
{
    char p[1024];
    if (mkdir(root, 0755) != 0) return -1;
    snprintf(p, sizeof(p), "%s/a.txt", root);
    dt3_make_file(p, 5000, true);
    snprintf(p, sizeof(p), "%s/empty", root);
    dt3_make_file(p, 0, false);
    snprintf(p, sizeof(p), "%s/sub", root);
    mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/sub/b.bin", root);
    dt3_make_file(p, 700000, false);
    snprintf(p, sizeof(p), "%s/sub/run.sh", root);
    dt3_make_file(p, 100, true);
    chmod(p, 0755);
    snprintf(p, sizeof(p), "%s/sub/deeper", root);
    mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/sub/deeper/this-file-name-is-deliberately-much-longer-than-one-hundred-characters-to-need-a-gnu-long-name-record.dat", root);
    dt3_make_file(p, 1234, false);
#ifndef _WIN32 /* Windows: making links needs admin rights or developer mode */
    snprintf(p, sizeof(p), "%s/link", root);
    if (symlink("/etc/passwd", p) != 0) return -1;
#endif
    return 0;
}

/* Tests never touch the user's own ~/.config/mpcp. */
static void dt3_test_home(const char *home)
{
    static char saved[PATH_MAX];
    const char *h = getenv("HOME");
    if (home) snprintf(saved, sizeof(saved), "%s", h ? h : "");
#ifdef _WIN32
    _putenv_s("HOME", home ? home : saved);
#else
    setenv("HOME", home ? home : saved, 1);
#endif
}

static int dt3_put_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    fputs(text, f);
    return fclose(f);
}

static bool dt3_has_text(const char *path, const char *want)
{
    char got[1024] = { 0 };
    FILE *f = fopen(path, "rb");
    size_t n = f ? fread(got, 1, sizeof(got) - 1, f) : 0;
    if (f) fclose(f);
    return f && n == strlen(want) && memcmp(got, want, n) == 0;
}

/* Files in dir whose name contains part; the last one's path in out. */
static int dt3_count_names(const char *dir, const char *part, char *out, size_t cap)
{
    DIR *d = opendir(dir);
    int n = 0;
    struct dirent *de;
    while (d && (de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' || !strstr(de->d_name, part)) continue;
        if (out) snprintf(out, cap, "%s/%s", dir, de->d_name);
        n++;
    }
    if (d) closedir(d);
    return n;
}

#define ST(name, expr)                                          \
    do {                                                        \
        bool st_ok = (expr);                                    \
        printf("  [%s] %s\n", st_ok ? "PASS" : "FAIL", name); \
        if (!st_ok) fails++;                                    \
    } while (0)

static int st_send(const char *src, const char *dst, bool dir, dt3_xfer_t *x)
{
    const char *psk = "selftest-coral-velvet-sunrise-atlas-drum-ember-falcon";
    return dt3_loopback_ex(src, dst, dir, psk, psk, NULL, NULL, NULL, NULL, 0, NULL, x);
}

/* Interrupt a transfer into dst once at bytes arrived. */
static void st_send_cut(const char *src, const char *dst, uint64_t at)
{
    g_lb_stop_at = at;
    g_dt3_progress_hook = dt3_lb_stop_hook;
    (void)st_send(src, dst, true, NULL);
    g_dt3_progress_hook = NULL;
    g_lb_stop_at = 0;
    g_dt3_interrupted = 0;
}

static int dt3_release(const mpcp_config_t *cfg, const dt3_qitem_t *q, const char *dest_dir, char *saved, size_t cap);
static int dt3_inbox_scan(const mpcp_config_t *cfg, dt3_qitem_t *items, int cap);

/* A server folder with one finished item from alice. */
static void st_inbox_item(const char *srv, const char *name, const char *text, dt3_qitem_t *q)
{
    memset(q, 0, sizeof(*q));
    snprintf(q->alias, sizeof(q->alias), "alice");
    snprintf(q->name, sizeof(q->name), "%s", name);
    snprintf(q->path, sizeof(q->path), "%s/inbox/alice/%s.quarantine", srv, name);
    char d[800];
    snprintf(d, sizeof(d), "%s/inbox/alice", srv);
    (void)mkdir_p(d);
    dt3_put_text(q->path, text);
    q->size = strlen(text);
    (void)chmod(q->path, 0);
}

/* What a peer sends never changes a file that is already there. */
static int st_overwrite(const char *root)
{
    int fails = 0;
    char dir[600], in[700], rel[700], src[700], p[1024], q[1024], line[200];
    snprintf(dir, sizeof(dir), "%s/ow", root);
    snprintf(in, sizeof(in), "%s/in", dir);
    snprintf(rel, sizeof(rel), "%s/rel", dir);
    snprintf(src, sizeof(src), "%s/src", dir);
    (void)mkdir_p(in);
    (void)mkdir_p(rel);
    (void)mkdir_p(src);
    mpcp_config_t cfg;
    mpcp_config_defaults(&cfg);
    cfg.log_file[0] = '\0';
    snprintf(cfg.server_dir, sizeof(cfg.server_dir), "%.500s/srv", dir);

    /* 1. a resume marker sent as a file, then the file it speaks of */
    const char *mine = "the user's own report: much longer than what the peer announces, and precious";
    dt3_in_t IN;
    char nm[256], hex[65];
    uint8_t fp[32] = { 0 };
    snprintf(p, sizeof(p), "%s/report.txt", src);
    dt3_put_text(p, "evil");
    if (dt3_in_open(&IN, p, nm, sizeof(nm)) == MPCP_OK) {
        (void)dt3_in_fingerprint(&IN, fp);
        dt3_in_close(&IN);
    }
    sodium_bin2hex(hex, sizeof(hex), fp, 32);
    snprintf(line, sizeof(line), "DTRESUME3 %s 4\n", hex);
    snprintf(q, sizeof(q), "%s/report.txt.dtpart", src);
    dt3_put_text(q, line);
    char own[900];
    snprintf(own, sizeof(own), "%s/report.txt", in);
    dt3_put_text(own, mine);
    dt3_xfer_t x;
    bool ok = st_send(q, in, true, NULL) == MPCP_OK;
    snprintf(q, sizeof(q), "%s/report.txt.dtpart", in);
    ST("a file really named *.dtpart arrives as an ordinary file", ok && dt3_has_text(q, line));
    ok = st_send(p, in, true, &x) == MPCP_OK;
    ST("forged resume marker: the existing file is untouched, the new one lands beside it",
       ok && dt3_has_text(own, mine) && strcmp(x.path, own) != 0 && dt3_has_text(x.path, "evil"));

    /* 2. the same on release */
    dt3_qitem_t it;
    snprintf(own, sizeof(own), "%s/report.txt", rel);
    dt3_put_text(own, mine);
    st_inbox_item(cfg.server_dir, "report.txt.dtpart", "\x01", &it);
    (void)dt3_release(&cfg, &it, rel, NULL, 0);
    st_inbox_item(cfg.server_dir, "report.txt", "evil", &it);
    int rc = dt3_release(&cfg, &it, rel, NULL, 0);
    snprintf(q, sizeof(q), "%s/report (2).txt", rel);
    ST("forged marker on release: the existing file is untouched",
       rc == MPCP_OK && dt3_has_text(own, mine) && dt3_has_text(q, "evil"));

    /* 3. every name taken */
    char full[700];
    snprintf(full, sizeof(full), "%s/full", dir);
    (void)mkdir_p(full);
    for (int k = 1; k < 1000; k++) {
        if (k == 1) snprintf(q, sizeof(q), "%s/report.txt", full);
        else snprintf(q, sizeof(q), "%s/report (%d).txt", full, k);
        dt3_put_text(q, mine);
    }
    rc = st_send(p, full, true, NULL);
    ok = rc != MPCP_OK;
    st_inbox_item(cfg.server_dir, "report.txt", "evil", &it);
    rc = dt3_release(&cfg, &it, full, NULL, 0);
    bool kept = access(it.path, F_OK) == 0;
    int same = 0;
    for (int k = 1; k < 1000; k++) {
        if (k == 1) snprintf(q, sizeof(q), "%s/report.txt", full);
        else snprintf(q, sizeof(q), "%s/report (%d).txt", full, k);
        same += dt3_has_text(q, mine);
    }
    ST("999 names taken: receive and release both refuse, every file unchanged",
       ok && rc != MPCP_OK && kept && same == 999 && dt3_count_names(full, "report", NULL, 0) == 999);

    /* 4. an interrupted transfer resumes, and only from its own partial file */
    char big[800];
    snprintf(big, sizeof(big), "%s/big.bin", src);
    dt3_make_file(big, 24u << 20, false);
    for (int quar = 0; quar < 2; quar++) {
        g_lb_quar = quar != 0;
        char d[700];
        snprintf(d, sizeof(d), "%s/res%d", dir, quar);
        (void)mkdir_p(d);
        st_send_cut(big, d, 2u << 20);
        struct stat st;
        memset(&st, 0, sizeof(st));
        int parts = dt3_count_names(d, "big.bin", NULL, 0);
        rc = st_send(big, d, true, &x);
        (void)chmod(x.path, 0600);
        ST(quar ? "interrupted transfer resumes in quarantine" : "interrupted transfer resumes",
           parts >= 1 && rc == MPCP_OK && x.resumed > 0 && dt3_files_equal(big, x.path) &&
               dt3_count_names(d, "big.bin", NULL, 0) == 1);
#ifndef _WIN32 /* Windows: making links needs admin rights or developer mode */
        /* the partial file swapped for a link to something else */
        for (int sym = 0; sym < 2; sym++) {
            char vic[800], part[1024];
            snprintf(d, sizeof(d), "%s/lnk%d%d", dir, quar, sym);
            snprintf(vic, sizeof(vic), "%s/victim%d%d", dir, quar, sym);
            (void)mkdir_p(d);
            dt3_put_text(vic, mine);
            st_send_cut(big, d, 2u << 20);
            ok = dt3_count_names(d, ".dtpart", part, sizeof(part)) == 1 && unlink(part) == 0 &&
                 (sym ? symlink(vic, part) : link(vic, part)) == 0;
            rc = st_send(big, d, true, &x);
            (void)chmod(x.path, 0600);
            ST(sym ? "symlink planted at the partial file is never written through"
                   : "hard link planted at the partial file is never written through",
               ok && rc == MPCP_OK && x.resumed == 0 && dt3_has_text(vic, mine) && dt3_files_equal(big, x.path));
        }
#endif
    }
    g_lb_quar = false;
#ifndef _WIN32
    /* links at the name itself */
    char vic[800], lnk[700];
    snprintf(vic, sizeof(vic), "%s/victim", dir);
    snprintf(lnk, sizeof(lnk), "%s/names", dir);
    (void)mkdir_p(lnk);
    dt3_put_text(vic, mine);
    snprintf(q, sizeof(q), "%s/report.txt", lnk);
    ok = symlink(vic, q) == 0;
    snprintf(q, sizeof(q), "%s/report (2).txt", lnk);
    ok = ok && link(vic, q) == 0;
    ok = ok && st_send(p, lnk, true, NULL) == MPCP_OK;
    st_inbox_item(cfg.server_dir, "report.txt", "evil", &it);
    ok = ok && dt3_release(&cfg, &it, lnk, NULL, 0) == MPCP_OK;
    ST("links planted at the names themselves are never written through", ok && dt3_has_text(vic, mine));
#endif
    return fails;
}

/* Only whole, verified files are ever shown as such. */
static int st_verified(const char *root)
{
    int fails = 0;
    char dir[600], box[700], got[700], src[1024], part[1024];
    snprintf(dir, sizeof(dir), "%s/vf", root);
    snprintf(box, sizeof(box), "%s/srv/inbox/alice", dir);
    snprintf(got, sizeof(got), "%s/got", dir);
    (void)mkdir_p(box);
    (void)mkdir_p(got);
    mpcp_config_t cfg;
    mpcp_config_defaults(&cfg);
    cfg.log_file[0] = '\0';
    snprintf(cfg.server_dir, sizeof(cfg.server_dir), "%.500s/srv", dir);
    dt3_qitem_t q[4];
    dt3_xfer_t x;
    struct stat st;

    /* a corrupt prefix: the resumed file's hash cannot match */
    snprintf(src, sizeof(src), "%s/big.bin", dir);
    dt3_make_file(src, 24u << 20, false);
    for (int quar = 0; quar < 2; quar++) {
        g_lb_quar = quar != 0;
        const char *d = quar ? box : got;
        st_send_cut(src, d, 2u << 20);
        bool ok = dt3_count_names(d, ".dtpart", part, sizeof(part)) == 1;
#ifndef _WIN32
        ok = ok && stat(part, &st) == 0 && (st.st_mode & 0777) == 0600;
#endif
        int fd = open(part, O_WRONLY);
        ok = ok && fd >= 0 && write(fd, "corrupt", 7) == 7;
        if (fd >= 0) close(fd);
        int rc = st_send(src, d, true, &x);
        ST(quar ? "hash mismatch in quarantine: deleted, never listed" : "hash mismatch: the corrupt file is deleted",
           ok && rc != MPCP_OK && x.resumed > 0 && dt3_count_names(d, "", NULL, 0) == 0 &&
               dt3_inbox_scan(&cfg, q, 4) == 0);
    }

    /* a name so long that every suffix has to be made room for */
    size_t rl = strlen(dir);
    snprintf(src, sizeof(src), "%s/", dir);
    for (int i = 0; i < 118; i++) memcpy(src + rl + 1 + 2 * i, "\xC3\xA9", 3); /* e with acute: 2 bytes */
    memcpy(src + rl + 1 + 236, ".bin", 5);
    dt3_make_file(src, 24u << 20, false);
    st_send_cut(src, box, 2u << 20);
    int listed = dt3_inbox_scan(&cfg, q, 4);
    int rc = st_send(src, box, true, &x);
    int n = dt3_inbox_scan(&cfg, q, 4);
    ST("240-byte name: nothing listed while unfinished, resumes, then listed and locked",
       listed == 0 && rc == MPCP_OK && x.resumed > 0 && n == 1 && q[0].size == 24u << 20 &&
           lstat(q[0].path, &st) == 0 && !(st.st_mode & 0200));
    rc = st_send(src, box, true, &x);
    n = dt3_inbox_scan(&cfg, q, 4);
    ST("240-byte name: a second copy gets its own name, extension kept",
       rc == MPCP_OK && n == 2 && strstr(q[0].name, ".bin") && strstr(q[1].name, ".bin"));
    g_lb_quar = false;

    /* anything not locked never got through the check */
    snprintf(part, sizeof(part), "%s/half.bin.quarantine", box);
    dt3_put_text(part, "half");
    memset(&q[0], 0, sizeof(q[0]));
    snprintf(q[0].path, sizeof(q[0].path), "%s", part);
    snprintf(q[0].name, sizeof(q[0].name), "half.bin");
    rc = dt3_release(&cfg, &q[0], got, NULL, 0);
    ST("an unlocked file in the inbox is neither listed nor released",
       dt3_inbox_scan(&cfg, q, 4) == 2 && rc != MPCP_OK && dt3_has_text(part, "half"));
    return fails;
}

static int run_selftest(void)
{
    printf("\nDelta-T link self-test (loopback)\n");
    printf("=================================\n");
    char dir[512], src[600], dst[600];
    if (dt3_tmpdir(dir, sizeof(dir), "selftest") != 0) {
        fprintf(stderr, "  cannot create temp dir\n");
        return 1;
    }
    dt3_test_home(dir);
    snprintf(src, sizeof(src), "%s/src.bin", dir);
    snprintf(dst, sizeof(dst), "%s/dst.bin", dir);
    const char *psk = "selftest-coral-velvet-sunrise-atlas-drum-ember-falcon";
    int fails = 0;

    struct {
        const char *name;
        size_t size;
        bool comp;
        uint32_t loss;
    } cases[] = {
        { "6 MB compressible, clean link", 6u << 20, true, 0 },
        { "6 MB random, clean link", 6u << 20, false, 0 },
        { "6 MB random, 5% packet loss each way", 6u << 20, false, 50000 },
        { "1 byte file", 1u, false, 0 },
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
        int rc = dt3_loopback(src, dst, psk, "wrong-coral-velvet-sunrise-atlas-drum-ember-falcon", 0, NULL);
        bool ok = rc == MPCP_ERR_TIMEOUT;
        printf("  [%s] wrong PSK is rejected (no session)\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
    }
    { /* folder: tar stream out, safe unpack in; links skipped, no exec bits */
        char tree[700], out[700];
        snprintf(tree, sizeof(tree), "%s/tree", dir);
        snprintf(out, sizeof(out), "%s/out", dir);
        mkdir(out, 0700);
        dt3_xfer_t x;
        bool ok = dt3_make_tree(tree) == 0 &&
                  dt3_loopback_ex(tree, out, true, psk, psk, NULL, NULL, NULL, NULL, 20000, NULL, &x) == MPCP_OK &&
                  x.tar && dt3_trees_equal(tree, x.path);
        printf("  [%s] folder with sub-folders, long name, symlink, 2%% loss\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
    }
    { /* paired contacts, receiver in server (any-role) mode */
        char kda[700], kdb[700];
        mpcp_contact_t ab, ba;
        dt3_make_file(src, 2u << 20, false);
        bool ok = dt3_test_pair(dir, kda, kdb, sizeof(kda), &ab, &ba) == 0 &&
                  dt3_loopback_ex(src, dst, false, NULL, NULL, &ab, &ba, kda, kdb, 0, NULL, NULL) == MPCP_OK &&
                  dt3_files_equal(src, dst);
        printf("  [%s] paired contacts (identity keys + pair secret, no PSK)\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
        ba.secret[0] ^= 1; /* receiver holds a different pair secret */
        int rc = dt3_loopback_ex(src, dst, false, NULL, NULL, &ab, &ba, kda, kdb, 0, NULL, NULL);
        ok = rc == MPCP_ERR_TIMEOUT;
        printf("  [%s] wrong pair secret is rejected\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
        sodium_memzero(&ab, sizeof(ab));
        sodium_memzero(&ba, sizeof(ba));
    }
    { /* IPv6: dual-stack socket over ::1 */
        int t = dt3_have_v6() ? socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0) : -1;
        struct sockaddr_in6 l6;
        memset(&l6, 0, sizeof(l6));
        l6.sin6_family = AF_INET6;
        l6.sin6_addr = in6addr_loopback;
        bool v6 = t >= 0 && bind(t, (struct sockaddr *)&l6, sizeof(l6)) == 0;
        if (t >= 0) dt3_sock_close(t);
        if (!v6) {
            printf("  [SKIP] IPv6 loopback (no IPv6 on this machine)\n");
        } else {
            dt3_make_file(src, 3u << 20, false);
            g_lb_v6 = true;
            int rc = dt3_loopback(src, dst, psk, psk, 10000, NULL);
            g_lb_v6 = false;
            bool ok = rc == MPCP_OK && dt3_files_equal(src, dst);
            printf("  [%s] IPv6 loopback (::1), 1%% loss\n", ok ? "PASS" : "FAIL");
            if (!ok) fails++;
        }
    }
    fails += st_overwrite(dir);
    fails += st_verified(dir);
    dt3_test_home(NULL);
    dt3_rm_rf(dir);
    printf("  Selftest %s\n\n", fails ? "FAILED" : "PASSED");
    return fails ? 1 : 0;
}

/* ---------------------------------------------------------------------
 * Unit tests (--test)
 * --------------------------------------------------------------------- */
static int ut_run = 0, ut_fail = 0;
#define UT(name, expr)                                  \
    do {                                                \
        ut_run++;                                       \
        if (expr) printf("  [PASS] %s\n", name);        \
        else {                                          \
            ut_fail++;                                  \
            printf("  [FAIL] %s  (%s)\n", name, #expr); \
        }                                               \
    } while (0)

static void ut_cfg(mpcp_config_t *c, const char *psk)
{
    mpcp_config_defaults(c);
    mpcp_profile_default(c);
    c->nat_mode = MPCP_NAT_DIRECT;
    c->log_file[0] = '\0';
    snprintf(c->psk, sizeof(c->psk), "%s", psk);
    c->psk_len = strlen(c->psk);
}

static void ut_psk(void)
{
    mpcp_config_t c;
    mpcp_config_defaults(&c);

    const struct {
        const char *psk;
        int want;
        const char *name;
    } v[] = {
        { "hello", MPCP_ERR_ENTROPY, "PSK: rejects 'hello'" },
        { "coral-tandem-velvet-orbit", MPCP_ERR_ENTROPY, "PSK: rejects 4 list words (32 bits)" },
        { "coral-tandem-velvet-orbit-atlas-drum-ember", MPCP_ERR_ENTROPY, "PSK: rejects 7 list words (56 bits)" },
        { "coral-tandem-velvet-orbit-atlas-drum-ember-falcon", MPCP_OK, "PSK: accepts 8 list words (64 bits)" },
        { "Correct-Horse-Battery-Staple-Xylophone", MPCP_OK, "PSK: accepts 5 uncommon words" },
    };

    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        snprintf(c.psk, sizeof(c.psk), "%s", v[i].psk);
        c.psk_len = strlen(c.psk);
        UT(v[i].name, mpcp_config_check_psk(&c) == v[i].want);
    }
    char g[256];
    UT("PSK: generator works", mpcp_generate_psk(g, sizeof(g)) == MPCP_OK);
    UT("PSK: generated = exactly 64 bits", fabs(mpcp_psk_entropy(g, strlen(g)) - 64.0) < 0.01);
    UT("PSK: repeated words count once; the 60-bit floor cannot be lowered",
       mpcp_psk_entropy("acid-acid-acid-acid-acid-acid-acid-acid", 39) < 13.0 &&
           mpcp_psk_entropy("zz-yy-zz-yy-zz-yy-zz-yy-zz-yy-zz-yy", 35) < 26.0 && ut_weak_psk_refused());
    snprintf(c.psk, sizeof(c.psk), "%s", g);
    c.psk_len = strlen(c.psk);
    UT("PSK: generated PSK accepted", mpcp_config_check_psk(&c) == MPCP_OK);
    bool distinct = true;
    for (size_t i = 0; i < psk_word_count && distinct; i++)
        for (size_t j = i + 1; j < psk_word_count; j++)
            if (!strcmp(psk_words[i], psk_words[j])) {
                distinct = false;
                break;
            }
    UT("PSK: word list has 256 distinct words", psk_word_count == 256 && distinct);
}

static void ut_profiles(void)
{
    mpcp_config_t c;
    mpcp_config_defaults(&c);
    mpcp_profile_default(&c);
    UT("profile default: PSK auth, no rate cap, size padding",
       c.auth_mode == MPCP_AUTH_PSK && c.rate_limit_kbps == 0 && c.pad_traffic);
    mpcp_config_defaults(&c);
    mpcp_profile_stealth(&c);
    UT("profile stealth: contacts only + jittered rate cap",
       c.auth_mode == MPCP_AUTH_ED25519 && c.slow_mode && c.rate_limit_kbps > 0);
    UT("profile stealth: more ghosts", c.ghost_chunks_enabled && c.ghost_chunk_min >= 10);
    mpcp_config_defaults(&c);
    mpcp_profile_lan(&c);
    UT("profile lan: no internet discovery", c.nat_mode == MPCP_NAT_DIRECT);
    mpcp_config_defaults(&c);
    mpcp_profile_stealth(&c);
    UT("profile stealth: no STUN (no third-party lookups)", !c.stun && c.nat_mode == MPCP_NAT_AUTO);
    mpcp_config_defaults(&c);
    mpcp_profile_fast(&c);
    UT("profile fast: fewer ghosts, no padding", c.ghost_chunk_max <= 5 && !c.pad_traffic);
}

static void ut_helpers(void)
{
    dt3_addr_t a[DT3_MAX_ADDR];
    char str[96], h[128];
    uint16_t port = 0;
    UT("peer: IP uses default port",
       dt3_resolve("192.0.2.7", 10000, a, DT3_MAX_ADDR) == 1 && ntohs(a[0].sin6_port) == 10000 &&
           dt3_addr_is_v4(&a[0]));
    UT("peer: IP:port", dt3_resolve("192.0.2.7:4242", 10000, a, DT3_MAX_ADDR) == 1 && ntohs(a[0].sin6_port) == 4242);
    UT("peer: bad port rejected", dt3_resolve("192.0.2.7:99999", 10000, a, DT3_MAX_ADDR) == 0);
    dt3_addr_str(&a[0], true, str, sizeof(str));
    UT("addr: IPv4 printed plainly (not ::ffff:)",
       dt3_resolve("192.0.2.7:4242", 1, a, 1) == 1 &&
           (dt3_addr_str(&a[0], true, str, sizeof(str)), strcmp(str, "192.0.2.7:4242") == 0));
    UT("addr: [v6]:port splits", dt3_split_hostport("[2001:db8::7]:4242", h, sizeof(h), &port, 1) == 0 &&
                                     strcmp(h, "2001:db8::7") == 0 && port == 4242);
    UT("addr: bare v6 keeps the default port", dt3_split_hostport("2001:db8::7", h, sizeof(h), &port, 10000) == 0 &&
                                                   strcmp(h, "2001:db8::7") == 0 && port == 10000);
    UT("addr: host:port splits", dt3_split_hostport("peer.example:99", h, sizeof(h), &port, 1) == 0 &&
                                     strcmp(h, "peer.example") == 0 && port == 99);
    UT("addr: unclosed bracket rejected", dt3_split_hostport("[2001:db8::7:5", h, sizeof(h), &port, 1) != 0);
    dt3_addr_t x6, y6, z6;
    memset(&x6, 0, sizeof(x6));
    x6.sin6_family = AF_INET6;
    inet_pton(AF_INET6, "2001:db8:1:2::10", &x6.sin6_addr);
    y6 = x6;
    inet_pton(AF_INET6, "2001:db8:1:2:aaaa:bbbb:cccc:dddd", &y6.sin6_addr);
    z6 = x6;
    inet_pton(AF_INET6, "2001:db8:1:3::10", &z6.sin6_addr);
    x6.sin6_port = htons(10000);
    dt3_addr_str(&x6, true, str, sizeof(str));
    UT("addr: IPv6 printed as [addr]:port", strcmp(str, "[2001:db8:1:2::10]:10000") == 0);
    UT("addr: contact check matches the same IPv6 /64, not another",
       dt3_addr_net_eq(&x6, &y6) && !dt3_addr_net_eq(&x6, &z6) && !dt3_addr_net_eq(&a[0], &x6));
    UT("addr: multicast / unspecified are not unicast", (inet_pton(AF_INET6, "ff02::1", &z6.sin6_addr),
                                                         !dt3_addr_unicast(&z6)) &&
                                                            dt3_addr_unicast(&x6) && dt3_addr_unicast(&a[0]));
    mpcp_contact_t ct;
    memset(&ct, 0, sizeof(ct));
    dt3_hostport("2001:db8::7", 10000, str, sizeof(str));
    UT("contact: IPv6 address stored and shown with brackets",
       dt3_contact_set_addr(&ct, "[2001:db8::7]:12000", 10000) && strcmp(ct.host, "2001:db8::7") == 0 &&
           ct.port == 12000 && strcmp(str, "[2001:db8::7]:10000") == 0);
    char n[64];
    dt3_sanitize_name((const uint8_t *)"../../etc/passwd", 16, n, sizeof(n));
    UT("name: no path traversal", strchr(n, '/') == NULL && n[0] != '.');
    dt3_sanitize_name((const uint8_t *)"..", 2, n, sizeof(n));
    UT("name: '..' becomes safe default", strcmp(n, "received.bin") == 0);
    char m[64];
    dt3_sanitize_name((const uint8_t *)"invoice\xE2\x80\xAEtxt.exe", 17, m, sizeof(m));
    UT("name: right-to-left override (spoofed extension) replaced", !strcmp(m, "invoice_txt.exe"));
    dt3_sanitize_name((const uint8_t *)"a\xC2\x9B" "31mb\x1B[0m\x07", 12, m, sizeof(m));
    UT("name: C0 and C1 controls (terminal escapes) replaced", !strcmp(m, "a_31mb_[0m_"));
    dt3_sanitize_name((const uint8_t *)"x\xC0\xAFy\xED\xA0\x80z\xFF", 9, m, sizeof(m));
    UT("name: overlong, surrogate and stray bytes replaced: always valid UTF-8", !strcmp(m, "x__y___z_"));
    dt3_sanitize_name((const uint8_t *)"\xD8\xB3\xD9\x84\xD8\xA7\xD9\x85.txt", 12, m, sizeof(m));
    UT("name: ordinary non-Latin text kept", !strcmp(m, "\xD8\xB3\xD9\x84\xD8\xA7\xD9\x85.txt"));
    char sm[8];
    dt3_sanitize_name((const uint8_t *)"ab\xE2\x82\xAC" "cd", 7, sm, 5);
    UT("name: cut at a character boundary", !strcmp(sm, "ab"));
    {
        struct in_addr lan, wan;
        inet_pton(AF_INET, "192.168.1.1", &lan);
        inet_pton(AF_INET, "203.0.113.9", &wan);
        char h[INET_ADDRSTRLEN], pa[512], sv[128], ct[512];
        uint16_t po = 0, cp = 0;
        bool good = dt3_ssdp_location("HTTP/1.1 200 OK\r\nlocation:  http://192.168.1.1:5000/rootDesc.xml\r\n\r\n",
                                      &lan, h, &po, pa, sizeof(pa)) &&
                    !strcmp(h, "192.168.1.1") && po == 5000 && !strcmp(pa, "/rootDesc.xml");
        bool elsewhere = dt3_ssdp_location("LOCATION: http://10.0.0.5:80/x.xml\r\n", &lan, h, &po, pa, sizeof(pa)) ||
                         dt3_ssdp_location("LOCATION: http://evil.example/x.xml\r\n", &lan, h, &po, pa, sizeof(pa)) ||
                         dt3_ssdp_location("LOCATION: http://203.0.113.9/x\r\n", &wan, h, &po, pa, sizeof(pa)) ||
                         dt3_ssdp_location("LOCATION: http://192.168.1.1:99999/x\r\n", &lan, h, &po, pa, sizeof(pa)) ||
                         dt3_ssdp_location("LOCATION: http://192.168.1.1/a\x01b\r\n", &lan, h, &po, pa, sizeof(pa));
        UT("upnp: description only from the LAN device that answered", good && !elsewhere);
        const char *d1 = "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
                         "<controlURL>ctl/IPConn</controlURL>";
        const char *d2 = "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
                         "<controlURL>http://192.168.1.66:80/ctl</controlURL>";
        const char *d3 = "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
                         "<controlURL>/ctl\r\nX-Injected: 1</controlURL>";
        const char *d4 = "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1\"><x/></serviceType>"
                         "<controlURL> http://192.168.1.1:5555/c </controlURL>";
        bool p1 = dt3_igd_parse(d1, "192.168.1.1", 5000, sv, sizeof(sv), ct, sizeof(ct), &cp) && !strcmp(ct, "/ctl/IPConn") &&
                  cp == 5000 && !strcmp(sv, "urn:schemas-upnp-org:service:WANIPConnection:1");
        bool p4 = dt3_igd_parse(d4, "192.168.1.1", 5000, sv, sizeof(sv), ct, sizeof(ct), &cp) && !strcmp(ct, "/c") &&
                  cp == 5555 && !strchr(sv, '"');
        UT("upnp: control URL stays on that device, no header injection",
           p1 && p4 && !dt3_igd_parse(d2, "192.168.1.1", 5000, sv, sizeof(sv), ct, sizeof(ct), &cp) &&
               !dt3_igd_parse(d3, "192.168.1.1", 5000, sv, sizeof(sv), ct, sizeof(ct), &cp));
        uint8_t st[32] = { 0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xA4, 0x42 }, tx[12];
        randombytes_buf(tx, sizeof(tx));
        memcpy(st + 8, tx, 12);
        const uint8_t xa[12] = { 0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0x11 ^ 0x21, 0x22 ^ 0x12,
                                 203 ^ 0x21, 0 ^ 0x12, 113 ^ 0xA4, 7 ^ 0x42 };
        memcpy(st + 20, xa, sizeof(xa));
        dt3_addr_t ma;
        char ms[64] = "";
        bool sp = dt3_stun_parse(st, sizeof(st), tx, &ma);
        if (sp) dt3_addr_str(&ma, true, ms, sizeof(ms));
        tx[0] ^= 1;
        UT("stun: mapped address decoded; an answer to another request ignored",
           sp && !strcmp(ms, "203.0.113.7:4386") && !dt3_stun_parse(st, sizeof(st), tx, &ma) &&
               !dt3_stun_parse(st, 19, tx, &ma));
        UT("upnp: short or odd status lines are not success",
           upnp_http_ok("HTTP/1.1 200 OK\r\n") && !upnp_http_ok("HTTP/1.1") && !upnp_http_ok("HTTP/1.1 500 200"));
    }
    uint8_t mb[DT3_BODY];
    memset(mb, 0, sizeof(mb));
    dt3_put64(mb, 10);
    mb[8] = DT3_META_TAR;
    dt3_put16(mb + 48, 3000); /* longer than the packet */
    memset(mb + 50, 'q', sizeof(mb) - 50);
    dt3_meta_t M;
    bool mp = dt3_meta_parse(mb, sizeof(mb), &M) == MPCP_OK && strlen(M.name) < sizeof(M.name) &&
              !strcmp(M.name + strlen(M.name) - 4, ".tar");
    dt3_put64(mb, UINT64_MAX);
    UT("meta: oversized name clamped, folder ends in .tar; impossible size refused",
       mp && dt3_meta_parse(mb, sizeof(mb), &M) == MPCP_ERR_PROTO && dt3_meta_parse(mb, 49, &M) == MPCP_ERR_PROTO);
    uint64_t av = 0, rs = 0;
    bool room_small = dt3_room_for(".", 1, &av, &rs), room_huge = dt3_room_for(".", UINT64_MAX / 2, &av, &rs);
    UT("disk: room check keeps a reserve free and refuses what cannot fit",
       room_small && !room_huge && rs > 0 && rs <= (1ULL << 30));
    uint8_t b[8];
    dt3_put64(b, 0x0123456789ABCDEFULL);
    UT("le64 round-trip", dt3_get64(b) == 0x0123456789ABCDEFULL);
    bool pad_ok = true;
    for (uint64_t x = 1; x < 2000000 && pad_ok; x = x * 3 + 1) {
        uint64_t p = dt3_padme(x);
        pad_ok = p >= x && (double)(p - x) <= 0.12 * (double)x + 1.0 && dt3_padme(p) == p;
    }
    UT("padme: never shrinks, <= 12 % overhead, idempotent", pad_ok);
    UT("padme: nearby sizes share a bucket", dt3_padme(100000) == dt3_padme(99000));
    UT("alias: rejects path characters", !contact_alias_ok("../x") && !contact_alias_ok("a b") &&
                                             contact_alias_ok("alice-2"));
}

/* zstd stream: source -> packets -> sink, byte-exact and hash-equal */
static void ut_stream(bool compress)
{
    char dir[512], src[600], dst[600];
    if (dt3_tmpdir(dir, sizeof(dir), "ut") != 0) {
        UT("stream: temp dir", false);
        return;
    }
    snprintf(src, sizeof(src), "%s/src.bin", dir);
    snprintf(dst, sizeof(dst), "%s/dst.bin", dir);
    dt3_make_file(src, 3u * 1024u * 1024u + 77u, compress);
    dt3_in_t IN;
    char name[256];
    bool ok = dt3_in_open(&IN, src, name, sizeof(name)) == MPCP_OK;
    dt3_src_t S;
    memset(&S, 0, sizeof(S));
    S.in = &IN;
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
    K.limit = IN.size;
    K.compressed = compress;
    if (compress) {
        K.dctx = ZSTD_createDCtx();
        K.ocap = ZSTD_DStreamOutSize();
        K.obuf = malloc(K.ocap);
    }
    crypto_generichash_init(&K.hs, NULL, 0, 32);
    uint8_t pkt[DT3_BODY];
    uint16_t len;
    uint64_t packets = 0;
    ok = ok && K.fd >= 0;
    while (ok && dt3_src_next(&S, pkt, &len) == MPCP_OK && len > 0) {
        ok = dt3_sink_push(&K, pkt, len) == MPCP_OK;
        packets++;
    }
    uint8_t h1[32], h2[32];
    crypto_generichash_final(&S.hs, h1, 32);
    crypto_generichash_final(&K.hs, h2, 32);
    close(K.fd);
    dt3_in_close(&IN);
    ok = ok && dt3_files_equal(src, dst) && memcmp(h1, h2, 32) == 0;
    if (compress) ok = ok && K.frame_done && packets < 3u * 1024u * 1024u / DT3_BODY;
    UT(compress ? "stream: zstd source->sink exact, hashes match, compressed"
                : "stream: raw source->sink exact, hashes match",
       ok);
    if (compress) { /* 64 MB of zeros in a few KB: refused past the announced 1 MB */
        size_t big = 64u << 20, cb = ZSTD_compressBound(big);
        uint8_t *z = calloc(1, big), *c = malloc(cb);
        size_t cl = z && c ? ZSTD_compress(c, cb, z, big, 3) : 0;
        dt3_sink_t B;
        memset(&B, 0, sizeof(B));
        B.fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        B.compressed = true;
        B.limit = 1u << 20;
        B.dctx = ZSTD_createDCtx();
        B.ocap = ZSTD_DStreamOutSize();
        B.obuf = malloc(B.ocap);
        crypto_generichash_init(&B.hs, NULL, 0, 32);
        int br = MPCP_OK;
        for (size_t o = 0; o < cl && br == MPCP_OK && !ZSTD_isError(cl); o += DT3_BODY)
            br = dt3_sink_push(&B, c + o, cl - o < DT3_BODY ? cl - o : DT3_BODY);
        struct stat bs;
        UT("stream: decompression bomb stopped at the announced size",
           cl > 0 && cl < 65536 && br == MPCP_ERR_PROTO && fstat(B.fd, &bs) == 0 && (uint64_t)bs.st_size <= B.limit);
        close(B.fd);
        free(B.obuf);
        ZSTD_freeDCtx(B.dctx);
        free(z);
        free(c);
    }
    free(S.ibuf);
    free(S.obuf);
    free(K.obuf);
    if (S.cctx) ZSTD_freeCCtx(S.cctx);
    if (K.dctx) ZSTD_freeDCtx(K.dctx);
    dt3_rm_rf(dir);
}

/* Folder archive: generated stream is a valid tar that unpacks exactly;
 * hostile archives cannot escape the destination. */
/* Header h with a raw 12-byte size field and its checksum made right. */
static void ut_tar_size(uint8_t h[512], const uint8_t f[12])
{
    memcpy(h + 124, f, 12);
    unsigned sum = 0;
    for (int i = 0; i < 512; i++) sum += (i >= 148 && i < 156) ? ' ' : h[i];
    char ck[8];
    snprintf(ck, sizeof(ck), "%06o", sum & 0777777u);
    memcpy(h + 148, ck, 7);
}

/* One entry "top/a" of this type and size field, len bytes of data, end. */
static long ut_tar_one(const char *tarp, const char *out, char type, const uint8_t f[12], size_t len)
{
    uint8_t h[512], z[1024] = { 0 };
    int fd = open(tarp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    dt3_tar_block(h, "top/a", 5, 0, 0, type, 0644);
    ut_tar_size(h, f);
    (void)!write(fd, h, 512);
    (void)!write(fd, z, len);
    (void)!write(fd, z, 1024);
    close(fd);
    return dt3_tar_extract(tarp, out, NULL);
}

static void *ut_interrupt_soon(void *arg)
{
    ui_sleep_ms(50);
    g_dt3_interrupted = 1;
    return arg;
}

/* Sizes that lie, archives without end, Ctrl-C. */
static void ut_tar_hostile(const char *dir)
{
    char tarp[700], out[700];
    snprintf(tarp, sizeof(tarp), "%s/size.tar", dir);
    snprintf(out, sizeof(out), "%s/size.out", dir);
    static const struct {
        uint8_t f[12];
        const char *name;
    } v[] = {
        { { 0x80, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x00 }, "2^64-512" },
        { { 0x80, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, "2^64-1" },
        { { 0x80, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0 }, "2^63" },
        { { 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0 }, "2^64 (overflow)" },
        { { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x00 }, "-512" },
        { "00000003000", "one block past the end" },
    };
    struct stat st;
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        bool ok = true;
        for (const char *t = "052L"; *t; t++) {
            bool r = ut_tar_one(tarp, out, *t, v[i].f, 0) < 0 && lstat(out, &st) != 0;
            ok = ok && r;
            dt3_rm_rf(out);
        }
        char nm[100];
        snprintf(nm, sizeof(nm), "tar: size %s refused for file, folder, link and long name", v[i].name);
        UT(nm, ok);
    }
    static const uint8_t f512[12] = "00000001000";
    UT("tar: a file that ends with the archive is still accepted", ut_tar_one(tarp, out, '0', f512, 512) == 1);
    dt3_rm_rf(out);

    /* a folder nested deeper than any sender makes */
    char deep[2 * 200 + 8] = "top";
    for (int i = 0; i < 200; i++) memcpy(deep + 3 + 2 * i, "/d", 3);
    uint8_t h[512], ln[512] = { 0 };
    int fd = open(tarp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    dt3_tar_block(h, "././@LongLink", 13, strlen(deep) + 1, 0, 'L', 0644);
    (void)!write(fd, h, 512);
    memcpy(ln, deep, strlen(deep));
    (void)!write(fd, ln, 512);
    dt3_tar_block(h, "top/x", 5, 0, 0, '5', 0755);
    (void)!write(fd, h, 512);
    close(fd);
    uint32_t refused = 0;
    long n = dt3_tar_extract(tarp, out, &refused);
    UT("tar: over-deep nesting refused", n == 0 && refused == 1);
    dt3_rm_rf(out);

    /* 2 GiB of holes: takes seconds unless Ctrl-C works */
    dt3_tar_block(h, "top/big", 7, 2ull << 30, 0, '0', 0644);
    fd = open(tarp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    (void)!write(fd, h, 512);
    bool ok = ftruncate(fd, (off_t)((2ull << 30) + 1536)) == 0;
    close(fd);
    pthread_t th;
    g_dt3_interrupted = 0;
    pthread_create(&th, NULL, ut_interrupt_soon, NULL);
    n = dt3_tar_extract(tarp, out, NULL);
    pthread_join(th, NULL);
    g_dt3_interrupted = 0;
    UT("tar: Ctrl-C stops a long extraction and removes what it made", ok && n < 0 && lstat(out, &st) != 0);
    dt3_rm_rf(out);
    unlink(tarp);
}

static void ut_tar(void)
{
    char dir[512], tree[700], tarp[700], out[700];
    if (dt3_tmpdir(dir, sizeof(dir), "uttar") != 0) {
        UT("tar: temp dir", false);
        return;
    }
    snprintf(tree, sizeof(tree), "%s/tree", dir);
    snprintf(tarp, sizeof(tarp), "%s/tree.tar", dir);
    snprintf(out, sizeof(out), "%s/out", dir);
    dt3_in_t IN;
    char name[256];
    bool ok = dt3_make_tree(tree) == 0 && dt3_in_open(&IN, tree, name, sizeof(name)) == MPCP_OK;
#ifdef _WIN32
    const uint32_t links = 0;
#else
    const uint32_t links = 1;
#endif
    UT("tar: folder indexed, symlink skipped", ok && IN.tar && IN.skipped == links && !strcmp(name, "tree.tar"));
    /* read the archive in odd-sized pieces, as resume/compression would */
    int fd = ok ? open(tarp, O_WRONLY | O_CREAT | O_TRUNC, 0600) : -1;
    uint64_t off = 0;
    uint8_t buf[7777];
    while (ok && fd >= 0 && off < IN.size) {
        size_t want = 1 + randombytes_uniform(sizeof(buf));
        ssize_t r = dt3_in_pread(&IN, buf, want, off);
        if (r <= 0) {
            ok = false;
            break;
        }
        ok = dt3_write_all(fd, buf, (size_t)r) == MPCP_OK;
        off += (uint64_t)r;
    }
    if (fd >= 0) close(fd);
    ok = ok && off == IN.size && (IN.size % 512) == 0;
    UT("tar: random-offset reads produce the whole archive", ok);
    char tarexe[1024];
    if (dt3_which("tar", tarexe, sizeof(tarexe))) {
        const char *const tv[] = { "tar", "-tf", tarp, NULL };
        UT("tar: system tar accepts the archive", dt3_spawn(tv, NULL, 0) == 0);
    }
    uint32_t refused = 9;
    long n = ok ? dt3_tar_extract(tarp, out, &refused) : -1;
    UT("tar: safe extract reproduces the tree, no exec bits", n == 5 && refused == 0 && dt3_trees_equal(tree, out));
    dt3_in_close(&IN);

    /* hostile archive: traversal, absolute path, symlink entry */
    char evil[700], eout[700], escaped[700];
    snprintf(evil, sizeof(evil), "%s/evil.tar", dir);
    snprintf(eout, sizeof(eout), "%s/eout", dir);
    snprintf(escaped, sizeof(escaped), "%s/escaped", dir);
    fd = open(evil, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    uint8_t h[512], data[512];
    memset(data, 'X', sizeof(data));

    const struct {
        const char *n;
        char t;
    } ent[] = {
        { "top/../escaped", '0' },
        { "top//etc/passwd", '0' },
        { "top/../../escaped", '0' },
        { "top/lnk", '2' },
        { "top/ok.txt", '0' },
        { "top/a\x1b[2Jb\xe2\x80\xaetxt.exe", '0' },
    };

    for (size_t i = 0; i < sizeof(ent) / sizeof(ent[0]); i++) {
        dt3_tar_block(h, ent[i].n, strlen(ent[i].n), ent[i].t == '0' ? 5 : 0, 0, ent[i].t, 0644);
        (void)!write(fd, h, 512);
        if (ent[i].t == '0') (void)!write(fd, data, 512);
    }
    memset(h, 0, sizeof(h));
    (void)!write(fd, h, 512);
    (void)!write(fd, h, 512);
    close(fd);
    n = dt3_tar_extract(evil, eout, &refused);
    struct stat st;
    char okp[800], etcp[800], spoofp[800];
    snprintf(okp, sizeof(okp), "%s/ok.txt", eout);
    snprintf(etcp, sizeof(etcp), "%s/etc/passwd", eout);
    snprintf(spoofp, sizeof(spoofp), "%s/a_[2Jb_txt.exe", eout);
    UT("tar: '..', absolute paths, links refused; nothing escapes; safe entry kept",
       lstat(escaped, &st) != 0 && refused == 4 && lstat(okp, &st) == 0 && n == 2 &&
           lstat(etcp, &st) != 0);
    UT("tar: entry names cleaned of escapes and direction overrides", lstat(spoofp, &st) == 0);
    ut_tar_hostile(dir);
    dt3_rm_rf(dir);
}

static void ut_log(void)
{
    char dir[512];
    if (dt3_tmpdir(dir, sizeof(dir), "utlog") != 0) {
        UT("log: temp dir", false);
        return;
    }
    mpcp_config_t c;
    ut_cfg(&c, "x");
    snprintf(c.log_file, sizeof(c.log_file), "%.400s/t.log", dir);
    dt3_xfer_t x;
    memset(&x, 0, sizeof(x));
    snprintf(x.name, sizeof(x.name), "a \"quoted\"\nname.txt");
    x.size = 42;
    randombytes_buf(x.hash, 32);
    for (int i = 0; i < 3; i++) dt3_log(&c, "RECV", "alice", NULL, NULL, &x, MPCP_OK, "test");
    long bad = 0;
    long n = dt3_log_verify(c.log_file, &bad);
    UT("log: 3 entries, chain intact", n == 3 && bad == 0);
#ifndef _WIN32
    struct stat st;
    UT("log: file is private (0600)", stat(c.log_file, &st) == 0 && (st.st_mode & 0777) == 0600);
#endif
    FILE *f = fopen(c.log_file, "r+");
    char line[2048];
    long pos = 0;
    if (f && fgets(line, sizeof(line), f)) { /* edit line 2: size=42 -> size=43 */
        pos = ftell(f);
        if (fgets(line, sizeof(line), f)) {
            char *sz = strstr(line, "size=42");
            if (sz) {
                fseek(f, pos + (sz - line) + 6, SEEK_SET);
                fputc('3', f);
            }
        }
    }
    if (f) fclose(f);
    n = dt3_log_verify(c.log_file, &bad);
    UT("log: an edited line is detected", n == 3 && bad == 2);
    dt3_rm_rf(dir);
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
    ut_cfg(&cs, "unit-coral-velvet-sunrise-atlas-drum-ember-falcon");
    ut_cfg(&cr, "unit-coral-velvet-sunrise-atlas-drum-ember-falcon");
    cs.tripwire = cr.tripwire = true;
    dt3_link_t S, R;
    if (dt3_link_open(&S, &cs, true, 0) != MPCP_OK || dt3_link_open(&R, &cr, false, 0) != MPCP_OK) {
        UT("link: open", false);
        return;
    }
    UT("link: boot keys are per-direction (S.tx == R.rx, S.tx != S.rx)",
       memcmp(S.sec->boot_tx, R.sec->boot_rx, 32) == 0 &&
           memcmp(S.sec->boot_tx, S.sec->boot_rx, 32) != 0);
    dt3_addr_t lo;
    dt3_lo_addr(&lo, 0, false);
    S.peer = lo;
    S.peer.sin6_port = htons(R.local_port);
    S.peer_known = true;

    dt3_pkt_t pk;
    dt3_send_hello(&S);
    (void)dt3_rx(&R, 500000000ULL, &pk);
    UT("handshake: receiver derived keys and learned peer", R.have_keys && R.peer_known);
    (void)dt3_rx(&S, 500000000ULL, &pk);
    UT("handshake: sender derived keys, confirmed", S.have_keys && S.confirmed);
    UT("handshake: session keys match crosswise",
       memcmp(S.sec->sess_tx, R.sec->sess_rx, 32) == 0 &&
           memcmp(S.sec->sess_rx, R.sec->sess_tx, 32) == 0 &&
           memcmp(S.sec->sess_tx, S.sec->sess_rx, 32) != 0);
    UT("handshake: session keys differ from boot keys",
       memcmp(S.sec->sess_tx, S.sec->boot_tx, 32) != 0);

    int spy = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sb;
    memset(&sb, 0, sizeof(sb));
    sb.sin_family = AF_INET;
    sb.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(spy, (struct sockaddr *)&sb, sizeof(sb));
    dt3_addr_t keep = S.peer;
    S.peer.sin6_port = htons(ut_port(spy));
    const char marker[] = "PLAINTEXT-MARKER-0123456789";
    uint8_t w[2048];
    bool sizes_ok = true, leak = false;
    uint8_t types[] = { DT3_T_DATA, DT3_T_GHOST, DT3_T_ACK, DT3_T_FIN, DT3_T_PAIR_COMMIT, DT3_T_PAIR_REVEAL };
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
    UT("wire: data/ghost/ack/fin/pair/hello/empty all exactly 1280 bytes", sizes_ok);
    UT("wire: no plaintext on the wire", !leak);
    S.peer = keep;

    for (int i = 0; i < 4; i++) (void)dt3_rx(&R, 50000000ULL, &pk); /* drain queued HELLOs */
    dt3_send(&S, DT3_T_DATA, 0, 42, marker, sizeof(marker));
    int r = dt3_rx(&R, 500000000ULL, &pk);
    UT("wire: genuine packet decrypts with seq + body intact",
       r == 1 && pk.type == DT3_T_DATA && pk.seq == 42 && memcmp(pk.body, marker, sizeof(marker)) == 0);

    /* key ratchet: force a new epoch on every send */
    S.rekey_ns = 0;
    uint8_t old_rx[32];
    memcpy(old_rx, R.sec->sess_rx, 32);
    int got = 0;
    for (int i = 0; i < 5; i++) {
        dt3_send(&S, DT3_T_DATA, 0, 100 + (uint64_t)i, marker, sizeof(marker));
        if (dt3_rx(&R, 500000000ULL, &pk) == 1 && pk.seq == 100 + (uint64_t)i) got++;
    }
    UT("ratchet: 5 epochs, every packet decrypts, keys moved on",
       got == 5 && S.tx_epochs == 5 && R.rx_epochs == 5 && memcmp(old_rx, R.sec->sess_rx, 32) != 0);
    S.rekey_ns = DT3_REKEY_NS;

    S.peer.sin6_port = htons(ut_port(spy));
    dt3_send(&S, DT3_T_DATA, 0, 43, marker, sizeof(marker));
    ssize_t n = ut_raw_recv(spy, w, sizeof(w), 500);
    S.peer = keep;
    struct sockaddr_in to_r = sb, to_s = sb; /* from the IPv4 spy socket */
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

    /* replay protection: capture genuine packets, play them back */
    uint8_t c1[DT3_WIRE], c2w[DT3_WIRE];
    S.peer.sin6_port = htons(ut_port(spy));
    dt3_send(&S, DT3_T_DATA, 0, 77, marker, sizeof(marker));
    bool cap1 = ut_raw_recv(spy, c1, sizeof(c1), 500) == (ssize_t)DT3_WIRE;
    dt3_send(&S, DT3_T_DATA, 0, 78, marker, sizeof(marker));
    bool cap2 = ut_raw_recv(spy, c2w, sizeof(c2w), 500) == (ssize_t)DT3_WIRE;
    S.peer = keep;
    sendto(spy, c2w, sizeof(c2w), 0, (struct sockaddr *)&to_r, sizeof(to_r));
    int a2 = dt3_rx(&R, 500000000ULL, &pk) == 1 && pk.seq == 78;
    sendto(spy, c1, sizeof(c1), 0, (struct sockaddr *)&to_r, sizeof(to_r));
    int a1 = dt3_rx(&R, 500000000ULL, &pk) == 1 && pk.seq == 77;
    UT("replay: packets out of order are each accepted once", cap1 && cap2 && a1 && a2);
    uint32_t rp0 = R.replays;
    sendto(spy, c1, sizeof(c1), 0, (struct sockaddr *)&to_r, sizeof(to_r));
    int b1 = dt3_rx(&R, 500000000ULL, &pk);
    sendto(spy, c2w, sizeof(c2w), 0, (struct sockaddr *)&to_r, sizeof(to_r));
    int b2 = dt3_rx(&R, 500000000ULL, &pk);
    UT("replay: a captured packet played back is dropped", b1 == 0 && b2 == 0 && R.replays == rp0 + 2);
    R.peer = keep;
    R.peer.sin6_port = htons(S.local_port);
    uint64_t top = R.rx_top;
    UT("replay: counters too far behind the window are refused, the window slides",
       !dt3_replay_ok(&R, top > DT3_REPLAY ? top - DT3_REPLAY - 1 : UINT64_MAX) && dt3_replay_ok(&R, top + 9000) &&
           !dt3_replay_ok(&R, top + 9000) && !dt3_replay_ok(&R, top) && dt3_replay_ok(&R, top + 9000 - 100));

    R.locked = true;
    dt3_lo_addr(&R.peer, S.local_port, false);
    dt3_addr_t r_addr;
    dt3_lo_addr(&r_addr, R.local_port, false);
    uint8_t junk[DT3_WIRE];
    int tr = 0;
    for (int i = 0; i < 80 && tr == 0; i++) {
        randombytes_buf(junk, sizeof(junk));
        (void)dt3_sendto(S.fd, S.fam, junk, sizeof(junk), &r_addr);
        tr = dt3_rx(&R, 500000000ULL, &pk);
        if (tr > 0) tr = 0;
    }
    UT("forged-packet flood: every one dropped and counted, the session goes on (no outsider kill switch)",
       tr == 0 && !R.tripped && R.have_keys && R.auth_fail == 80);
    S.tx_ctr = R.rx_top + 100; /* the counter skipped by the replay test above */
    dt3_send(&S, DT3_T_DATA, 0, 44, marker, sizeof(marker));
    r = dt3_rx(&R, 500000000ULL, &pk);
    UT("forged-packet flood: genuine packets still get through", r == 1 && pk.seq == 44);
    dt3_sock_close(spy);
    dt3_link_close(&S);
    dt3_link_close(&R);

    mpcp_config_t c2;
    ut_cfg(&c2, "unit-coral-velvet-sunrise-atlas-drum-ember-falcon");
    dt3_link_t A, B;
    dt3_link_open(&A, &c2, true, 0);
    dt3_link_open(&B, &c2, true, 0);
    A.peer = lo;
    A.peer.sin6_port = htons(B.local_port);
    A.peer_known = true;
    dt3_send_hello(&A);
    (void)dt3_rx(&B, 500000000ULL, &pk);
    UT("handshake: same role on both ends is refused", !B.have_keys);
    dt3_link_close(&A);
    dt3_link_close(&B);

    /* A peer with several addresses (IPv6 + IPv4, ...): HELLOs go to all of
     * them and the address that answers is adopted. */
    dt3_link_t D, E;
    dt3_link_open(&D, &c2, true, 0);
    dt3_link_open(&E, &c2, false, 0);
    int dead = socket(AF_INET, SOCK_DGRAM, 0);
    bind(dead, (struct sockaddr *)&sb, sizeof(sb));
    dt3_peer_t two = { .n = 2 };
    dt3_lo_addr(&two.a[0], ut_port(dead), false); /* nobody answers here */
    dt3_lo_addr(&two.a[1], E.local_port, false);
    dt3_link_dial(&D, &two);
    dt3_send_hello(&D);
    bool tried_first = ut_raw_recv(dead, w, sizeof(w), 500) == (ssize_t)DT3_WIRE;
    (void)dt3_rx(&E, 500000000ULL, &pk);
    (void)dt3_rx(&D, 500000000ULL, &pk);
    UT("dial: every address tried, the answering one adopted",
       tried_first && D.have_keys && D.confirmed && ntohs(D.peer.sin6_port) == E.local_port);
    dt3_sock_close(dead);
    dt3_link_close(&D);
    dt3_link_close(&E);

    /* A HELLO recorded earlier and played back to a receiver that has since
     * seen a newer one from that key: refused, keys untouched. */
    dt3_link_t F, G, H;
    dt3_link_open(&F, &c2, true, 0);
    int rec = socket(AF_INET, SOCK_DGRAM, 0);
    bind(rec, (struct sockaddr *)&sb, sizeof(sb));
    dt3_lo_addr(&F.peer, ut_port(rec), false);
    F.peer_known = true;
    dt3_send_hello(&F);
    uint8_t old_hello[DT3_WIRE];
    bool got_old = ut_raw_recv(rec, old_hello, sizeof(old_hello), 500) == (ssize_t)DT3_WIRE;
    dt3_link_close(&F);
    dt3_link_open(&G, &c2, true, 0);
    dt3_link_open(&H, &c2, false, 0);
    dt3_lo_addr(&G.peer, H.local_port, false);
    G.peer_known = true;
    dt3_send_hello(&G);
    (void)dt3_rx(&H, 500000000ULL, &pk);
    (void)dt3_rx(&G, 500000000ULL, &pk);
    uint8_t keys0[32];
    memcpy(keys0, H.sec->sess_rx, 32);
    struct sockaddr_in to_h = sb;
    to_h.sin_port = htons(H.local_port);
    sendto(rec, old_hello, sizeof(old_hello), 0, (struct sockaddr *)&to_h, sizeof(to_h));
    for (int i = 0; i < 3 && !H.stale_hello; i++) (void)dt3_rx(&H, 200000000ULL, &pk); /* G's echo HELLO first */
    UT("replay: an old HELLO cannot restart a newer handshake",
       got_old && G.confirmed && H.stale_hello && memcmp(keys0, H.sec->sess_rx, 32) == 0);
    /* a HELLO of the running session, played back from elsewhere after a
     * newer one arrived, does not redirect the session */
    dt3_addr_t g_addr = G.peer;
    dt3_lo_addr(&G.peer, ut_port(rec), false);
    dt3_send_hello(&G);
    uint8_t cur[DT3_WIRE];
    bool got_cur = ut_raw_recv(rec, cur, sizeof(cur), 500) == (ssize_t)DT3_WIRE;
    G.peer = g_addr;
    sendto(rec, cur, sizeof(cur), 0, (struct sockaddr *)&to_h, sizeof(to_h));
    (void)dt3_rx(&H, 500000000ULL, &pk); /* first sight: a NAT rebinding, followed */
    bool moved = ntohs(H.peer.sin6_port) == ut_port(rec);
    dt3_send_hello(&G);
    (void)dt3_rx(&H, 500000000ULL, &pk); /* newer, from G itself: back */
    (void)dt3_rx(&G, 100000000ULL, &pk);
    bool back = ntohs(H.peer.sin6_port) == G.local_port;
    sendto(rec, cur, sizeof(cur), 0, (struct sockaddr *)&to_h, sizeof(to_h));
    (void)dt3_rx(&H, 500000000ULL, &pk);
    UT("replay: a played-back HELLO of the running session moves nothing",
       got_cur && moved && back && ntohs(H.peer.sin6_port) == G.local_port);
    dt3_sock_close(rec);
    dt3_link_close(&G);
    dt3_link_close(&H);
}

/* Contact sessions: the server picks the right contact by key, enforces
 * the stored address, and rejects strangers / wrong secrets. */
static void ut_contacts(void)
{
    char dir[512], kda[700], kdb[700];
    if (dt3_tmpdir(dir, sizeof(dir), "utc") != 0) {
        UT("contacts: temp dir", false);
        return;
    }
    mpcp_contact_t ab, ba, decoy;
    if (dt3_test_pair(dir, kda, kdb, sizeof(kda), &ab, &ba) != 0) {
        UT("contacts: keys", false);
        dt3_rm_rf(dir);
        return;
    }
    decoy = ba;
    snprintf(decoy.alias, ALIAS_LEN, "mallory");
    snprintf(decoy.host, sizeof(decoy.host), "192.0.2.98");
    randombytes_buf(decoy.secret, 32);
    randombytes_buf(decoy.pk, 32);
    mpcp_config_t ca, cb;
    ut_cfg(&ca, "");
    ut_cfg(&cb, "");
    snprintf(ca.auth_keydir, sizeof(ca.auth_keydir), "%.500s", kda);
    snprintf(cb.auth_keydir, sizeof(cb.auth_keydir), "%.500s", kdb);
    dt3_addr_t lo;
    dt3_lo_addr(&lo, 0, false);

    for (int round = 0; round < 3; round++) {
        /* round 0: genuine.  1: server stores a different IP for alice.
         * 2: alice holds the wrong pair secret. */
        mpcp_contact_t srv_alice = ba, cli_bob = ab;
        if (round == 1) snprintf(srv_alice.host, sizeof(srv_alice.host), "192.0.2.99");
        if (round == 2) cli_bob.secret[5] ^= 0x40;
        dt3_link_t C, Sv;
        dt3_link_socket(&C, &ca, false, 0);  /* alice fetches (receiver) */
        dt3_link_socket(&Sv, &cb, false, 0); /* server, role decided by peer */
        mpcp_contact_t *cl[1] = { &cli_bob };
        mpcp_contact_t *sl[2] = { &decoy, &srv_alice };
        int r1 = dt3_link_use_contacts(&C, cl, 1, false, false);
        int r2 = dt3_link_use_contacts(&Sv, sl, 2, true, true);
        C.peer = lo;
        C.peer.sin6_port = htons(Sv.local_port);
        C.peer_known = true;
        dt3_pkt_t pk;
        for (int i = 0; i < 6; i++) {
            if (!C.confirmed) dt3_send_hello(&C);
            (void)dt3_rx(&Sv, 100000000ULL, &pk);
            (void)dt3_rx(&C, 100000000ULL, &pk);
        }
        bool up = C.have_keys && C.confirmed && Sv.have_keys;
        if (round == 0) {
            UT("contacts: setup", r1 == MPCP_OK && r2 == MPCP_OK);
            UT("contacts: server selects alice (not the decoy) by key", up && Sv.sel >= 0 && Sv.cand_src[Sv.sel] == 1);
            UT("contacts: server takes the sender role for a fetching peer", Sv.is_sender && !C.is_sender);
            UT("contacts: session keys match",
               memcmp(C.sec->sess_rx, Sv.sec->sess_tx, 32) == 0 && memcmp(C.sec->sess_tx, Sv.sec->sess_rx, 32) == 0);
            UT("contacts: pair secret is mixed into the session key",
               memcmp(C.sec->k_link, ab.secret, 32) == 0 && memcmp(C.sec->sess_tx, C.sec->k_link, 32) != 0);
        } else if (round == 1) {
            UT("contacts: wrong source address -> dropped before any key is tried",
               !Sv.have_keys && Sv.sel < 0 && Sv.ip_rejects > 0);
        } else {
            UT("contacts: wrong pair secret -> no session", !Sv.have_keys && Sv.sel < 0 && !C.confirmed);
        }
        dt3_link_close(&C);
        dt3_link_close(&Sv);
    }

    /* A server held by a contact's lone replayed HELLO lets another
     * contact in after a second, not after the 15 s half-open timeout. */
    char kdc[800];
    snprintf(kdc, sizeof(kdc), "%s/keys_c", dir);
    uint8_t pc[32];
    if (mpcp_ed25519_keygen(kdc) == MPCP_OK && mpcp_ed25519_load_pk(kdc, pc) == MPCP_OK) {
        mpcp_contact_t carol_sees_bob = ab, srv_carol = ba;
        snprintf(srv_carol.alias, ALIAS_LEN, "carol");
        memcpy(srv_carol.pk, pc, 32);
        randombytes_buf(srv_carol.secret, 32);
        memcpy(carol_sees_bob.secret, srv_carol.secret, 32);
        mpcp_config_t cc;
        ut_cfg(&cc, "");
        snprintf(cc.auth_keydir, sizeof(cc.auth_keydir), "%.500s", kdc);
        dt3_link_t A, Cr, Sv;
        dt3_link_socket(&A, &ca, true, 0);
        dt3_link_socket(&Cr, &cc, true, 0);
        dt3_link_socket(&Sv, &cb, false, 0);
        mpcp_contact_t *al[1] = { &ab }, *crl[1] = { &carol_sees_bob };
        mpcp_contact_t srv_alice = ba;
        mpcp_contact_t *svl[2] = { &srv_alice, &srv_carol };
        dt3_link_use_contacts(&A, al, 1, false, false);
        dt3_link_use_contacts(&Cr, crl, 1, false, false);
        dt3_link_use_contacts(&Sv, svl, 2, true, true);
        int rec = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in sb;
        memset(&sb, 0, sizeof(sb));
        sb.sin_family = AF_INET;
        sb.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(rec, (struct sockaddr *)&sb, sizeof(sb));
        dt3_lo_addr(&A.peer, ut_port(rec), false);
        A.peer_known = true;
        dt3_send_hello(&A); /* recorded; alice never runs again */
        uint8_t w[DT3_WIRE];
        bool got = ut_raw_recv(rec, w, sizeof(w), 500) == (ssize_t)DT3_WIRE;
        pthread_mutex_lock(&g_dt3_seen_mu); /* as on a server that just started */
        g_dt3_nseen = 0;
        pthread_mutex_unlock(&g_dt3_seen_mu);
        struct sockaddr_in to_sv = sb;
        to_sv.sin_port = htons(Sv.local_port);
        sendto(rec, w, sizeof(w), 0, (struct sockaddr *)&to_sv, sizeof(to_sv));
        dt3_pkt_t pk;
        (void)dt3_rx(&Sv, 500000000ULL, &pk);
        bool held = Sv.sel == 0;
        dt3_lo_addr(&Cr.peer, Sv.local_port, false);
        Cr.peer_known = true;
        uint64_t t0 = mpcp_now_ns();
        while (!(Cr.confirmed && Sv.confirmed) && mpcp_now_ns() - t0 < 4000000000ULL) {
            if (!Cr.confirmed) dt3_send_hello(&Cr);
            (void)dt3_rx(&Sv, 100000000ULL, &pk);
            (void)dt3_rx(&Cr, 20000000ULL, &pk);
            if (Cr.have_keys && Sv.have_keys && Sv.sel == 1) {
                dt3_send(&Cr, DT3_T_DATA, 0, 1, "x", 1); /* first session packet confirms */
                (void)dt3_rx(&Sv, 100000000ULL, &pk);
            }
        }
        double took = (double)(mpcp_now_ns() - t0) / 1e9;
        UT("contacts: a replayed HELLO holds the server for about 1 s, then the next contact gets in",
           got && held && Cr.confirmed && Sv.sel == 1 && took < 2.5);
        dt3_sock_close(rec);
        dt3_link_close(&A);
        dt3_link_close(&Cr);
        dt3_link_close(&Sv);
        sodium_memzero(&carol_sees_bob, sizeof(carol_sees_bob));
        sodium_memzero(&srv_carol, sizeof(srv_carol));
    } else {
        UT("contacts: third identity", false);
    }
    sodium_memzero(&ab, sizeof(ab));
    sodium_memzero(&ba, sizeof(ba));
    dt3_rm_rf(dir);
}

/* The confinement does what it claims, checked against the kernel. */
static void ut_sandbox(void)
{
#ifdef __linux__
    int abi = dt3_ll_abi();
    if (abi < 2) {
        printf("  [SKIP] sandbox (this kernel has no Landlock, or it is switched off)\n");
        return;
    }
    char dir[512], in[700], src[700], oth[700];
    if (dt3_tmpdir(dir, sizeof(dir), "utsb") != 0) {
        UT("sandbox: temp dir", false);
        return;
    }
    snprintf(in, sizeof(in), "%s/in", dir);
    snprintf(src, sizeof(src), "%s/src", dir);
    snprintf(oth, sizeof(oth), "%s/other", dir);
    mkdir(in, 0700);
    mkdir(src, 0700);
    mkdir(oth, 0700);
    char in_new[800], src_f[800], src_new[800], oth_f[800], oth_new[800], moved[800];
    snprintf(in_new, sizeof(in_new), "%s/new.bin", in);
    snprintf(src_f, sizeof(src_f), "%s/f.txt", src);
    snprintf(src_new, sizeof(src_new), "%s/new.bin", src);
    snprintf(oth_f, sizeof(oth_f), "%s/secret.txt", oth);
    snprintf(oth_new, sizeof(oth_new), "%s/new.bin", oth);
    snprintf(moved, sizeof(moved), "%s/moved.bin", src);
    for (int i = 0; i < 2; i++) {
        int fd = open(i ? oth_f : src_f, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) (void)!write(fd, "x", 1), close(fd);
    }
    dt3_reach_t R;
    memset(&R, 0, sizeof(R));
    R.rw[0] = in;
    R.ro[0] = src;
    char why[256];
    int rs = dt3_ll_ruleset(&R, why, sizeof(why)), pfd[2] = { -1, -1 };
    if (rs < 0 || pipe(pfd) != 0) {
        UT("sandbox: ruleset", false);
        if (rs >= 0) close(rs);
        dt3_rm_rf(dir);
        return;
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) { /* only system calls here: this may be a threaded process */
        int bits = 0, fd;
        if (dt3_ll_enter(rs) == 0) {
            if ((fd = open(in_new, O_WRONLY | O_CREAT | O_TRUNC, 0600)) >= 0) bits |= 1, close(fd);
            if ((fd = open(src_f, O_RDONLY)) >= 0) bits |= 2, close(fd);
            if ((fd = open(src_new, O_WRONLY | O_CREAT, 0600)) < 0 && errno == EACCES) bits |= 4;
            if ((fd = open(oth_f, O_RDONLY)) < 0 && errno == EACCES) bits |= 8;
            if ((fd = open(oth_new, O_WRONLY | O_CREAT, 0600)) < 0 && errno == EACCES) bits |= 16;
            char *const av[] = { (char *)"/bin/true", NULL };
            if (execv(av[0], av) != 0 && errno == EACCES) bits |= 32;
            if ((fd = open("/etc/passwd", O_RDONLY)) < 0 && errno == EACCES) bits |= 64;
            int t = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in a;
            memset(&a, 0, sizeof(a));
            a.sin_family = AF_INET;
            a.sin_port = htons(9);
            a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (t >= 0 && connect(t, (struct sockaddr *)&a, sizeof(a)) != 0 && errno == EACCES) bits |= 128;
            if (rename(in_new, moved) != 0) bits |= 256;
        }
        (void)!write(pfd[1], &bits, sizeof(bits));
        _exit(0);
    }
    close(rs);
    close(pfd[1]);
    int bits = 0;
    if (pid < 0 || read(pfd[0], &bits, sizeof(bits)) != (ssize_t)sizeof(bits)) bits = 0;
    close(pfd[0]);
    if (pid > 0) waitpid(pid, NULL, 0);
    UT("sandbox: a session saves only into its folder and reads only what it sends",
       (bits & 1) && (bits & 2) && (bits & 4) && (bits & 16) && (bits & 256));
    UT("sandbox: the rest of home is unreadable", bits & 8);
    UT("sandbox: so are the system's files", bits & 64);
    UT("sandbox: no program can be started", bits & 32);
    UT("sandbox: no TCP (sessions are UDP)", abi < 4 || (bits & 128));
    int fd = open(oth_new, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    UT("sandbox: only the session is confined, not the program", fd >= 0);
    if (fd >= 0) close(fd);
    dt3_rm_rf(dir);
#endif
}

static void ut_paths(void)
{
    char dir[512], p[1200], f1[800];
    if (dt3_tmpdir(dir, sizeof(dir), "utp") != 0) {
        UT("paths: temp dir", false);
        return;
    }
    bool a = dt3_pick_path(dir, "doc.pdf", ".quarantine", p, sizeof(p));
    snprintf(f1, sizeof(f1), "%s/doc.pdf.quarantine", dir);
    a = a && strcmp(p, f1) == 0;
    dt3_make_file(f1, 10, false);
    a = a && dt3_pick_path(dir, "doc.pdf", ".quarantine", p, sizeof(p));
    snprintf(f1, sizeof(f1), "%s/doc (2).pdf.quarantine", dir);
    UT("inbox: names never overwrite an existing file", a && strcmp(p, f1) == 0);
    /* the no-replace rename, and its fallback for filesystems without it */
    char f2[800], sub[700], in[1300];
    snprintf(sub, sizeof(sub), "%s/sub", dir);
    (void)mkdir(sub, 0700);
    for (int fb = 0; fb < 2; fb++) {
#ifndef _WIN32
        g_dt3_no_renameat2 = fb != 0;
#endif
        snprintf(f1, sizeof(f1), "%s/a%d", dir, fb);
        snprintf(f2, sizeof(f2), "%s/b%d", dir, fb);
        dt3_put_text(f1, "one");
        dt3_put_text(f2, "two");
        dt3_dir_t d = dt3_dir_open(dir);
        snprintf(in, sizeof(in), "b%d", fb);
        bool held = dt3_rename_new(DT3_DIR_CWD, f1, d, in) != 0 && errno == EEXIST && dt3_has_text(f1, "one") &&
                    dt3_has_text(f2, "two");
        dt3_dir_close(d);
        bool file = dt3_move_new(f1, sub, "f.txt", p, sizeof(p)) == MPCP_OK && dt3_has_text(p, "one") &&
                    access(f1, F_OK) != 0;
        snprintf(f1, sizeof(f1), "%s/dir%d", dir, fb);
        (void)mkdir(f1, 0700);
        snprintf(in, sizeof(in), "%s/x", f1);
        dt3_put_text(in, "in");
        bool folder = dt3_move_new(f1, sub, "d", p, sizeof(p)) == MPCP_OK;
        snprintf(in, sizeof(in), "%s/x", p);
        folder = folder && dt3_has_text(in, "in") && access(f1, F_OK) != 0;
        UT(fb ? "rename: the fallback never replaces a file or folder" : "rename: never replaces a file or folder",
           held && file && folder);
    }
#ifndef _WIN32
    g_dt3_no_renameat2 = false;
#endif
    char lng[256], nm[300];
    for (int i = 0; i < 125; i++) memcpy(lng + 2 * i, "\xC3\xA9", 2); /* 250 bytes, then an extension */
    memcpy(lng + 250, ".tar", 5);
    bool fit = true;
    for (int k = 1; k <= DT3_NAME_TRIES; k += 499) {
        size_t cut = 0;
        fit = fit && dt3_name_try(lng, ".quarantine", k, nm, sizeof(nm)) && strlen(nm) <= 255 &&
              strcmp(nm + strlen(nm) - 15, ".tar.quarantine") == 0;
        while (nm[cut] && nm[cut] != ' ' && nm[cut] != '.') cut++;
        fit = fit && cut % 2 == 0;
    }
    UT("name: too long for its suffixes: shortened between characters, extension kept", fit);
    dt3_rm_rf(dir);
}

static bool ut_file_is(const char *path, const char *want)
{
    char got[1024] = { 0 };
    FILE *f = fopen(path, "r");
    size_t n = f ? fread(got, 1, sizeof(got) - 1, f) : 0;
    if (f) fclose(f);
    got[n] = '\0';
    return strcmp(got, want) == 0;
}

static void ut_config(void)
{
    char dir[512], conf[600];
    if (dt3_tmpdir(dir, sizeof(dir), "utc") != 0) {
        UT("config: temp dir", false);
        return;
    }
    snprintf(conf, sizeof(conf), "%s/mpcp.conf", dir);
    FILE *f = fopen(conf, "w");
    if (f) {
        fputs("# mine\nport_base = 1\nstun=false\nport_base = 2\ntripwire = true", f);
        fclose(f);
    }
    bool ok = mpcp_config_set_in(conf, "port_base", "12345") == MPCP_OK &&
              mpcp_config_set_in(conf, "stun", NULL) == MPCP_OK &&
              mpcp_config_set_in(conf, "profile", "lan") == MPCP_OK;
    UT("config: set replaces, removes, appends; comments kept",
       ok && ut_file_is(conf, "# mine\nport_base = 12345\ntripwire = true\nprofile = lan\n"));
#ifndef _WIN32
    struct stat st;
    UT("config: written private (0600)", stat(conf, &st) == 0 && (st.st_mode & 0777) == 0600);
#endif
    UT("config: rejects a value with a newline", mpcp_config_set_in(conf, "x", "a\nb") == MPCP_ERR_PARAM);

    mpcp_config_t c;
    mpcp_config_defaults(&c);
    (void)mpcp_config_load_file(&c, conf);
    UT("config: profile applied before the other keys",
       !strcmp(c.profile, "lan") && c.nat_mode == MPCP_NAT_DIRECT && c.port_base == 12345);
    mpcp_config_defaults(&c);
    (void)mpcp_profile_apply(&c, "stealth");
    c.profile_locked = true;
    (void)mpcp_config_load_file(&c, conf);
    UT("config: --profile overrides the file's profile",
       !strcmp(c.profile, "stealth") && c.auth_mode == MPCP_AUTH_ED25519 && c.port_base == 12345);
    mpcp_config_defaults(&c);
    UT("config: unknown profile refused", mpcp_profile_apply(&c, "turbo") != 0 && !strcmp(c.profile, "default"));
    const char *home = getenv("HOME");
    char want[2][600];
    snprintf(want[0], sizeof(want[0]), "%s/Delta-T/received", home ? home : "~");
    snprintf(want[1], sizeof(want[1]), "%s/Downloads", home ? home : "~");
    rmdir(want[1]);
    mpcp_config_defaults(&c);
    ok = !strcmp(c.download_dir, want[0]);
    mkdir(want[1], 0700);
    mpcp_config_defaults(&c);
    UT("config: files go to Downloads, or a folder of their own - never all of home", ok && !strcmp(c.download_dir, want[1]));
    rmdir(want[1]);
    dt3_rm_rf(dir);
}

#ifndef _WIN32
/* Stand-ins for the firewall tools: a rule file each, behaving like the
 * real ones (exit 0 on "already there", allow replacing deny). */
static const char ut_fw_ufw[] =
    "#!/bin/sh\nr=${0%/*}/ufw.rules\necho \"$*\" >>${0%/*}/calls\n"
    "case \"$1 $2\" in\n"
    "'show added') echo 'Regles (voir ufw status) :'; cat $r;;\n"
    "'delete allow') grep -vx \"ufw allow $3\" $r >$r.n; mv $r.n $r;;\n"
    "allow*) if grep -qx \"ufw allow $2\" $r; then echo Skip; else\n"
    " grep -v \"^ufw [a-z]* $2\" $r >$r.n; echo \"ufw allow $2\" >>$r.n; mv $r.n $r; fi;;\n"
    "*) exit 1;;\nesac\nexit 0\n";
static const char ut_fw_firewalld[] =
    "#!/bin/sh\nr=${0%/*}/fwd.rules\necho \"$*\" >>${0%/*}/calls\n"
    "case \"$1\" in\n"
    "--query-port=*) grep -qx \"${1#*=}\" $r;;\n"
    "--permanent) exit 1;;\n"
    "--add-port=*) grep -qx \"${1#*=}\" $r || echo \"${1#*=}\" >>$r; exit 0;;\n"
    "--remove-port=*) grep -vx \"${1#*=}\" $r >$r.n; mv $r.n $r; exit 0;;\n"
    "*) exit 2;;\nesac\n";
static const char ut_fw_iptables[] =
    "#!/bin/sh\nr=$0.rules\necho \"${0##*/} $*\" >>${0%/*}/calls\n"
    "[ -e $0.broken ] && exit 4\n"
    "op=$1; shift; [ $op = -I ] && [ $2 = 1 ] && { c=$1; shift 2; set -- $c \"$@\"; }\n"
    "case $op in\n"
    "-C) grep -qxF -- \"$*\" $r;;\n"
    "-I) echo \"$*\" >>$r;;\n"
    "-D) grep -qxF -- \"$*\" $r || exit 1; grep -vxF -- \"$*\" $r >$r.n; mv $r.n $r; exit 0;;\n"
    "esac\n";

static void ut_firewall(void)
{
    char dir[512], p[700], up[700], fp[700], ip4[700], ip6[700], calls[700];
    if (dt3_tmpdir(dir, sizeof(dir), "utfw") != 0) {
        UT("firewall: temp dir", false);
        return;
    }
    const struct {
        const char *n, *t;
    } tool[] = { { "ufw", ut_fw_ufw }, { "firewall-cmd", ut_fw_firewalld }, { "iptables", ut_fw_iptables },
                 { "ip6tables", ut_fw_iptables } };
    for (size_t i = 0; i < sizeof(tool) / sizeof(tool[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", dir, tool[i].n);
        dt3_put_text(p, tool[i].t);
        (void)chmod(p, 0700);
    }
    snprintf(up, sizeof(up), "%s/ufw.rules", dir);
    snprintf(fp, sizeof(fp), "%s/fwd.rules", dir);
    snprintf(ip4, sizeof(ip4), "%s/iptables.rules", dir);
    snprintf(ip6, sizeof(ip6), "%s/ip6tables.rules", dir);
    snprintf(calls, sizeof(calls), "%s/calls", dir);
    g_dt3_fake_sys = dir;
    bool quiet = g_noninteractive;
    g_noninteractive = true; /* no questions */
    const char *const v4 = "INPUT -p udp --dport 10000 -j ACCEPT\n";

    /* the user's own rule, in each tool */
    bool ok = true;
    static const char *const mine[] = { "ufw allow 10000/udp\n", "ufw allow 10000/udp comment 'mine'\n",
                                        "ufw allow 10000\n", "ufw allow log 10000/udp\n" };
    for (size_t i = 0; i < 4; i++) {
        dt3_put_text(up, mine[i]);
        ok = ok && fw_open_port(FW_UFW, 10000);
        fw_cleanup();
        ok = ok && dt3_has_text(up, mine[i]);
    }
    UT("firewall: ufw: a rule that was there survives the session", ok);
    ok = true;
    static const char *const no[] = { "ufw deny 10000/udp\n", "ufw limit 10000/udp comment 'x'\n", "ufw reject 10000\n" };
    for (size_t i = 0; i < 3; i++) {
        dt3_put_text(up, no[i]);
        ok = ok && !fw_open_port(FW_UFW, 10000);
        fw_cleanup();
        ok = ok && dt3_has_text(up, no[i]);
    }
    UT("firewall: ufw: a deny or limit rule is not replaced", ok);
    dt3_put_text(fp, "10000/udp\n");
    ok = fw_open_port(FW_FIREWALLD, 10000);
    fw_cleanup();
    UT("firewall: firewalld: a port that was open stays open", ok && dt3_has_text(fp, "10000/udp\n"));
    dt3_put_text(ip4, v4);
    dt3_put_text(ip6, "");
    ok = fw_open_port(FW_IPTABLES, 10000) && dt3_has_text(ip6, v4);
    fw_cleanup();
    UT("firewall: iptables: only the rule that was added is removed", ok && dt3_has_text(ip4, v4) && dt3_has_text(ip6, ""));

    /* nothing there: opened, then closed, other rules kept */
    dt3_put_text(up, "ufw allow 22/tcp\nufw allow 100001/udp\n");
    ok = fw_open_port(FW_UFW, 10000) &&
         dt3_has_text(up, "ufw allow 22/tcp\nufw allow 100001/udp\nufw allow 10000/udp\n");
    fw_cleanup();
    ok = ok && dt3_has_text(up, "ufw allow 22/tcp\nufw allow 100001/udp\n");
    dt3_put_text(fp, "");
    ok = ok && fw_open_port(FW_FIREWALLD, 10000) && dt3_has_text(fp, "10000/udp\n");
    fw_cleanup();
    UT("firewall: a port Delta-T opened is closed again", ok && dt3_has_text(fp, ""));

    /* ip6tables fails: reported, the IPv4 rule still added and removed */
    dt3_put_text(ip4, "");
    snprintf(p, sizeof(p), "%s/ip6tables.broken", dir);
    dt3_put_text(p, "");
    fflush(stdout);
    int keep = ut_capture(STDERR_FILENO, calls);
    ok = fw_open_port(FW_IPTABLES, 10000);
    bool told = ut_shown(STDERR_FILENO, keep, calls, "ip6tables refused");
    ok = ok && dt3_has_text(ip4, v4);
    fw_cleanup();
    UT("firewall: an ip6tables failure is reported", ok && dt3_has_text(ip4, "") && told);
    unlink(p);

    /* a crash: the record stays, unlocked */
    dt3_put_text(ip4, "");
    dt3_put_text(ip6, "");
    dt3_put_text(up, "");
    char rec[700];
    (void)dt3_own_path("firewall-10000", rec, sizeof(rec));
    ok = fw_open_port(FW_UFW, 10000) && access(rec, F_OK) == 0;
    int held = g_fw_rec.fd; /* that session still runs: another start must not touch it */
    g_fw_rec.fd = -1;
    g_fw_rec.fw = FW_NONE;
    g_cli_open_fw = true;
    fw_recover(10001);
    UT("firewall: the rule of a running instance is left alone", ok && dt3_has_text(up, "ufw allow 10000/udp\n"));
    close(held); /* now it crashed */
    fw_recover(10001);
    UT("firewall: the next start removes a rule left by a crash", dt3_has_text(up, "") && access(rec, F_OK) != 0);
    (void)fw_open_port(FW_UFW, 10000);
    close(g_fw_rec.fd);
    g_fw_rec.fd = -1;
    g_fw_rec.fw = FW_NONE;
    ok = fw_open_port(FW_UFW, 10000); /* same port again: known to be ours */
    fw_cleanup();
    UT("firewall: a leftover rule on the same port is taken over and closed", ok && dt3_has_text(up, ""));
    dt3_put_text(rec, "DTFW1 3 3 00000000-0000-0000-0000-000000000000\n");
    dt3_put_text(ip4, v4);
    fw_recover(10001);
    UT("firewall: after a restart, iptables rules are the user's", dt3_has_text(ip4, v4) && access(rec, F_OK) != 0);
    g_cli_open_fw = false;
    g_noninteractive = quiet;
    g_dt3_fake_sys = NULL;
    dt3_rm_rf(dir);
}
#endif

#ifndef _WIN32
/* A router: one UDP port mapping, and the ways real ones misbehave. */
static struct {
    int fd;
    atomic_bool stop;
    pthread_mutex_t mu;
    bool set;            /* the mapping: to client:port, lease         */
    char client[32];
    int port, lease;
    bool only_forever;   /* error 725 for a lease                      */
    int add_error;       /* any other AddPortMapping error             */
    bool no_query;       /* GetSpecificPortMappingEntry not offered    */
    int adds, dels, adds0; /* requests seen; adds0: with lease 0       */
} g_rt = { .mu = PTHREAD_MUTEX_INITIALIZER };

static void *ut_router(void *arg)
{
    while (!atomic_load(&g_rt.stop)) {
        struct pollfd p = { .fd = g_rt.fd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 50) <= 0) continue;
        int c = accept(g_rt.fd, NULL, NULL);
        if (c < 0) continue;
        char q[4096] = { 0 }, body[1024] = { 0 }, out[2048], v[64];
        size_t n = 0;
        while (n < sizeof(q) - 1 && !strstr(q, "</s:Envelope>")) {
            ssize_t r = read(c, q + n, sizeof(q) - 1 - n);
            if (r <= 0) break;
            n += (size_t)r;
        }
        int err = 0;
        pthread_mutex_lock(&g_rt.mu);
        if (strstr(q, "#GetSpecificPortMappingEntry\"")) {
            if (g_rt.no_query) err = 401;
            else if (!g_rt.set) err = 714;
            else
                snprintf(body, sizeof(body),
                         "<NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient>"
                         "<NewEnabled>1</NewEnabled><NewLeaseDuration>%d</NewLeaseDuration>",
                         g_rt.port, g_rt.client, g_rt.lease);
        } else if (strstr(q, "#AddPortMapping\"")) {
            int lease = xml_extract(q, "NewLeaseDuration", v, sizeof(v)) == 0 ? atoi(v) : -1;
            g_rt.adds++;
            if (lease == 0) g_rt.adds0++;
            if (g_rt.add_error) err = g_rt.add_error;
            else if (g_rt.only_forever && lease != 0) err = 725;
            else {
                g_rt.set = true;
                g_rt.lease = lease;
                (void)xml_extract(q, "NewInternalClient", g_rt.client, sizeof(g_rt.client));
                if (xml_extract(q, "NewInternalPort", v, sizeof(v)) == 0) g_rt.port = atoi(v);
            }
        } else if (strstr(q, "#DeletePortMapping\"")) {
            g_rt.dels++;
            if (!g_rt.set) err = 714;
            g_rt.set = false;
        } else err = 401;
        pthread_mutex_unlock(&g_rt.mu);
        if (err) snprintf(body, sizeof(body), "<UPnPError><errorCode>%d</errorCode></UPnPError>", err);
        int l = snprintf(out, sizeof(out), "HTTP/1.0 %s\r\n\r\n<x>%s</x>", err ? "500 Internal Server Error" : "200 OK", body);
        (void)!write(c, out, (size_t)l);
        close(c);
    }
    return arg;
}

static void ut_router_reset(dt3_upnp_t *u, uint16_t port, bool forever_ok)
{
    pthread_mutex_lock(&g_rt.mu);
    g_rt.set = g_rt.only_forever = g_rt.no_query = false;
    g_rt.add_error = g_rt.adds = g_rt.dels = g_rt.adds0 = 0;
    pthread_mutex_unlock(&g_rt.mu);
    memset(u, 0, sizeof(*u));
    u->permanent_ok = forever_ok;
    snprintf(u->host, sizeof(u->host), "127.0.0.1");
    u->port = port;
    snprintf(u->ctrl, sizeof(u->ctrl), "/ctl");
    snprintf(u->svc, sizeof(u->svc), "urn:schemas-upnp-org:service:WANIPConnection:1");
    snprintf(u->lan_ip, sizeof(u->lan_ip), "192.168.1.5");
}

static void ut_router_has(const char *client, int port)
{
    pthread_mutex_lock(&g_rt.mu);
    g_rt.set = true;
    snprintf(g_rt.client, sizeof(g_rt.client), "%s", client);
    g_rt.port = port;
    g_rt.lease = 0;
    pthread_mutex_unlock(&g_rt.mu);
}

static void ut_upnp(void)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_rt.fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (g_rt.fd < 0 || bind(g_rt.fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(g_rt.fd, 8) != 0) {
        UT("upnp: mock router", false);
        return;
    }
    uint16_t port = ut_port(g_rt.fd);
    pthread_t th;
    pthread_create(&th, NULL, ut_router, NULL);
    dt3_upnp_t u;
    char rec[700];
    (void)dt3_own_path("upnp-10000", rec, sizeof(rec));

    ut_router_reset(&u, port, false);
    bool ok = dt3_upnp_open(&u, 10000) == 0 && u.mapped && u.ours && g_rt.set && g_rt.lease == 7200 &&
              access(rec, F_OK) == 0;
    dt3_upnp_unmap(&u);
    UT("upnp: mapped with a lease, removed at the end", ok && !g_rt.set && g_rt.dels == 1 && access(rec, F_OK) != 0);

    ut_router_reset(&u, port, false);
    g_rt.only_forever = true;
    ok = dt3_upnp_open(&u, 10000) != 0 && !u.mapped && !g_rt.set && g_rt.adds0 == 0;
    UT("upnp: router with permanent forwards only: no mapping by default", ok);
    ut_router_reset(&u, port, true);
    g_rt.only_forever = true;
    ok = dt3_upnp_open(&u, 10000) == 0 && g_rt.set && g_rt.lease == 0 && u.lease == 0;
    dt3_upnp_unmap(&u);
    UT("upnp: ... with upnp_permanent: mapped, removed at the end", ok && !g_rt.set);

    ut_router_reset(&u, port, true);
    g_rt.add_error = 501;
    ok = dt3_upnp_open(&u, 10000) != 0 && !u.mapped && g_rt.adds == 1 && g_rt.adds0 == 0;
    UT("upnp: any other error is final, never retried without a lease", ok);

    ut_router_reset(&u, port, false);
    ut_router_has("192.168.1.5", 10000);
    ok = dt3_upnp_open(&u, 10000) == 0 && u.mapped && !u.ours && g_rt.adds == 0;
    dt3_upnp_unmap(&u);
    UT("upnp: the user's own forward is used and survives", ok && g_rt.set && g_rt.dels == 0 && g_rt.lease == 0);
    ut_router_reset(&u, port, false);
    ut_router_has("192.168.1.77", 10000);
    ok = dt3_upnp_open(&u, 10000) != 0 && !u.mapped;
    dt3_upnp_unmap(&u);
    UT("upnp: a forward to another device is not replaced",
       ok && g_rt.adds == 0 && g_rt.dels == 0 && !strcmp(g_rt.client, "192.168.1.77"));
    ut_router_reset(&u, port, false);
    g_rt.no_query = true;
    ok = dt3_upnp_open(&u, 10000) != 0 && g_rt.adds == 0;
    UT("upnp: a router that cannot be asked first is not changed", ok);

    /* renewal, also after the router forgot; a failure is not fatal */
    ut_router_reset(&u, port, false);
    ok = dt3_upnp_open(&u, 10000) == 0;
    g_upnp_keep.every = g_upnp_keep.retry = 1;
    dt3_upnp_keep_start(&u);
    for (int i = 0; i < 25; i++) ui_sleep_ms(100);
    pthread_mutex_lock(&g_rt.mu);
    ok = ok && g_rt.adds >= 2;
    g_rt.set = false; /* restarted */
    pthread_mutex_unlock(&g_rt.mu);
    for (int i = 0; i < 25; i++) ui_sleep_ms(100);
    pthread_mutex_lock(&g_rt.mu);
    ok = ok && g_rt.set;
    g_rt.add_error = 501;
    int adds = g_rt.adds;
    pthread_mutex_unlock(&g_rt.mu);
    for (int i = 0; i < 25; i++) ui_sleep_ms(100);
    dt3_upnp_keep_stop();
    ok = ok && g_rt.adds > adds && g_rt.adds0 == 0;
    dt3_upnp_unmap(&u);
    g_upnp_keep.every = 0;
    UT("upnp: the lease is renewed while the session runs", ok && !g_rt.set);

    /* a crash: unlocked record, mapping still there */
    ut_router_reset(&u, port, false);
    ok = dt3_upnp_open(&u, 10000) == 0;
    close(u.rec);
    dt3_upnp_t v = u;
    dt3_upnp_recover(&v, 10001);
    UT("upnp: the next start removes a mapping left by a crash", ok && !g_rt.set && access(rec, F_OK) != 0);
    ut_router_has("192.168.1.77", 10000); /* recorded, but the port was given to another device since */
    dt3_put_text(rec, "DTNAT1 192.168.1.5 127.0.0.1 0 1000\n");
    dt3_upnp_recover(&v, 10001);
    ok = g_rt.set;
    ut_router_has("192.168.1.5", 10000); /* recorded, but that lease ran out long ago */
    dt3_put_text(rec, "DTNAT1 192.168.1.5 127.0.0.1 7200 1000\n");
    dt3_upnp_recover(&v, 10001);
    ok = ok && g_rt.set;
    dt3_upnp_recover(&v, 10001); /* not recorded at all */
    UT("upnp: only recorded mappings to this device are cleaned up", ok && g_rt.set);

    atomic_store(&g_rt.stop, true);
    pthread_join(th, NULL);
    close(g_rt.fd);
}
#endif

static void ut_picker(void); /* after the picker, further down */
static void ut_pairing(void); /* after the pairing */
static void ut_cli(void);     /* after the console */
#ifndef _WIN32
static void ut_server(void); /* after the server loop */
#endif
#ifdef __linux__
static void ut_worker(void); /* after the session process */
#endif

static int dt3_resolve_peer(const char *in, dt3_peer_t *out, mpcp_contact_t **contact);

static bool ut_said(int rc, const char *out, const char *want)
{
    int keep = ut_capture(STDERR_FILENO, out);
    mpcp_perror("send", rc);
    return ut_shown(STDERR_FILENO, keep, out, want);
}

static int ut_status(int err)
{
    errno = err;
    return dt_exit_status(DT3_SYS(MPCP_ERR_IO, "x"));
}

static void ut_errors(void)
{
    char dir[512], out[700], want[900], p[700];
    if (dt3_tmpdir(dir, sizeof(dir), "ute") != 0) {
        UT("errors: temp dir", false);
        return;
    }
    snprintf(out, sizeof(out), "%s/out", dir);
    bool ok = MPCP_NERRS == 1 - MPCP_ERR_MIDDLE;
    for (size_t i = 0; i < MPCP_NERRS; i++)
        ok = ok && (int)mpcp_errs[i].rc == -(int)i && dt_exname((int)mpcp_errs[i].ex)[0] == 'E';
    UT("errors: every code has a name, a text and an exit status", ok);
    UT("errors: errno by name, the same words everywhere",
       !strcmp(dt_errname(EACCES), "EACCES") && !strcmp(dt_strerror(EADDRINUSE), "Address already in use"));

    errno = EACCES;
    int rc = DT3_SYS(MPCP_ERR_IO, "open %s", "/srv/in"), line = __LINE__;
    snprintf(want, sizeof(want), "delta-t: send: open /srv/in: Permission denied\n"
                                 "         errno 13 (EACCES), MPCP_ERR_IO (-5), Delta-T.c:%d\n", line);
    UT("errors: what, on what and why, then errno, code and source line", rc == MPCP_ERR_IO && ut_said(rc, out, want));
    rc = DT3_ERR(MPCP_ERR_TIMEOUT, "no answer from %s", "a\033[31mb\nc");
    dt3_hint("one\ntwo");
    snprintf(want, sizeof(want), "delta-t: send: no answer from a_[31mb c\n         MPCP_ERR_TIMEOUT (-6), Delta-T.c:%d\n"
                                 "         hint: one\n         two\n", __LINE__ - 3);
    UT("errors: nothing in them drives the terminal", ut_said(rc, out, want));
    UT("errors: a note for another failure is not shown with this one",
       ut_said(MPCP_ERR_NAT, out, "delta-t: send: NAT traversal failed\n         MPCP_ERR_NAT (-10)\n"));
    UT("errors: the exit status says what kind it was",
       ut_status(ENOENT) == DT_EX_NOINPUT && ut_status(EACCES) == DT_EX_NOPERM && ut_status(ENOSPC) == DT_EX_CANTCREAT &&
           ut_status(EADDRINUSE) == DT_EX_UNAVAILABLE && ut_status(EIO) == DT_EX_IOERR &&
           dt_exit_status(DT3_ERR(MPCP_ERR_CRYPTO, "x")) == DT_EX_TAMPER &&
           dt_exit_status(dt3_as(DT_EX_NOHOST, DT3_ERR(MPCP_ERR_PARAM, "x"))) == DT_EX_NOHOST);
    g_dt3_interrupted = 1;
    ok = dt_exit_status(MPCP_ERR_IO) == DT_EX_INTR;
    g_dt3_interrupted = 0;
    UT("errors: Ctrl-C has a status of its own", ok);

    dt3_in_t IN;
    char name[256];
    snprintf(p, sizeof(p), "%s/nothing", dir);
    ok = dt3_in_open(&IN, p, name, sizeof(name)) == MPCP_ERR_IO && g_cause.err == ENOENT && strstr(g_cause.text, p);
    UT("errors: a file that is not there is named", ok);
    dt3_addr_t a[DT3_MAX_ADDR];
    dt3_peer_t peer;
    mpcp_contact_t *ct;
    ok = dt3_resolve("[::1", 1, a, DT3_MAX_ADDR) == 0 && g_cause.ex == DT_EX_USAGE;
    UT("errors: an address that is none is told from one that does not resolve",
       ok && dt3_resolve_peer("255.255.255.255", &peer, &ct) == -1 && g_cause.ex == DT_EX_NOHOST);

    /* a contacts file that cannot be read is not replaced by a new one */
    contacts_path(p, sizeof(p));
    snprintf(want, sizeof(want), "%s", p);
    *strrchr(want, '/') = '\0';
    (void)mkdir_p(want);
    (void)mkdir(p, 0700); /* a folder: neither root nor anybody can read it as a file */
    rc = contacts_load();
    ok = rc == MPCP_ERR_IO && dt_exit_status(rc) == DT_EX_CONFIG;
    struct stat st;
    UT("errors: contacts that cannot be read are never overwritten",
       ok && contacts_save() == MPCP_ERR_IO && stat(p, &st) == 0 && S_ISDIR(st.st_mode));
    (void)rmdir(p);
    UT("errors: no contacts file is no error", contacts_load() == MPCP_OK && contact_count == 0);
    dt3_rm_rf(dir);
}

static int main_test(void)
{
    printf("\nDelta-T unit tests\n==================\n");
    ut_run = ut_fail = 0;
    char home[512];
    if (dt3_tmpdir(home, sizeof(home), "uthome") != 0) return 1;
    dt3_test_home(home);
    ut_errors();
    ut_psk();
    ut_profiles();
    ut_helpers();
    ut_stream(true);
    ut_stream(false);
    ut_tar();
    ut_log();
    ut_link();
    ut_contacts();
    ut_paths();
    ut_config();
    ut_picker();
    ut_pairing();
    ut_cli();
    ut_sandbox();
#ifndef _WIN32
    ut_firewall();
    ut_upnp();
    ut_server();
#endif
#ifdef __linux__
    ut_worker();
#endif
    dt3_test_home(NULL);
    dt3_rm_rf(home);
    printf("\nResults: %d/%d passed%s\n", ut_run - ut_fail, ut_run, ut_fail ? "  <-- FAILURES" : "");
    return ut_fail ? 1 : 0;
}

/* ---------------------------------------------------------------------
 * Sessions of the console and the command line
 * --------------------------------------------------------------------- */
typedef struct {
    bool is_sender;
    const char *path; /* send: file/folder; receive: output  */
    bool path_is_dir;
    mpcp_contact_t *contact; /* a paired contact (key auth)         */
    bool any_contact;        /* receive from any paired contact     */
    const char *peer_label;  /* PSK session: alias / address shown  */
    dt3_peer_t peer;         /* n = 0: wait for the peer           */
    uint32_t timeout_s;      /* handshake, 0 = wait until Ctrl-C    */
    bool nothing;            /* out: a server had nothing queued    */
    char saved[1024];        /* out: received and verified; or ""   */
    int ncands;
    mpcp_contact_t *cands[MAX_CONTACTS];
} dt3_sess_t;

static int dt3_paired_list(mpcp_contact_t **out, bool need_host)
{
    int n = 0;
    for (int i = 0; i < contact_count; i++)
        if (contacts[i].paired && (!need_host || contacts[i].host[0])) out[n++] = &contacts[i];
    return n;
}

/* Socket + keys: PSK, one contact, or any paired contact. */
static int dt3_sess_link(const mpcp_config_t *cfg, dt3_sess_t *s, dt3_link_t *L)
{
    int rc = dt3_link_socket(L, cfg, s->is_sender, cfg->port_base);
    if (rc != MPCP_OK) return rc;
    if (s->contact) {
        s->cands[0] = s->contact;
        s->ncands = 1;
        rc = dt3_link_use_contacts(L, s->cands, 1, false, false);
    } else if (s->any_contact) {
        int n = s->ncands = dt3_paired_list(s->cands, false);
        rc = dt3_link_use_contacts(L, s->cands, n, false, false);
    } else {
        rc = dt3_link_use_psk(L);
    }
    if (rc != MPCP_OK) dt3_link_close(L);
    return rc;
}

static mpcp_contact_t *dt3_sess_peer(const dt3_sess_t *s, const dt3_link_t *L)
{
    return (L->ncand > 0 && L->sel >= 0) ? s->cands[L->cand_src[L->sel]] : NULL;
}

static void dt3_print_channel(const dt3_link_t *L, const char *who)
{
    char ips[96];
    dt3_addr_str(&L->peer, true, ips, sizeof(ips));
    const char *how = L->ncand ? "X25519 + contact keys + Ed25519" : "X25519 + PSK";
    if (g_ui_colour)
        printf("  %sSecure channel with %s (%s)%s  [%s]\n", C_GREEN, who, ips, C_RESET, how);
    else
        printf("  Secure channel with %s (%s)  [%s]\n", who, ips, how);
}

/* Handshake, transfer, report, log. */
static int dt3_sess_transfer(const mpcp_config_t *cfg, dt3_sess_t *s, dt3_link_t *L)
{
    dt3_link_dial(L, &s->peer);
    banner("Connecting");
    if (L->peer_known)
        printf("  Punching through to the peer (HELLO every 200 ms) - Ctrl-C to stop...\n");
    else
        printf("  Waiting for the peer to reach this port - Ctrl-C to stop...\n");
    fflush(stdout);
    int rc = dt3_handshake(L, s->timeout_s);
    mpcp_contact_t *pc = dt3_sess_peer(s, L);
    const char *who = pc ? pc->alias : (s->peer_label ? s->peer_label : "-");
    const char *shown = strcmp(who, "-") ? who : s->is_sender ? "the receiver"
                                                              : "the sender";
    dt3_xfer_t x;
    memset(&x, 0, sizeof(x));
    if (rc == MPCP_OK) {
        dt3_print_channel(L, shown);
        banner(s->is_sender ? "Sending" : "Receiving");
        if (s->is_sender) {
            rc = dt3_send_file(L, s->path, &x);
        } else {
            dt3_rxopt_t o = { s->path, s->path_is_dir, false };
            rc = dt3_recv_file(L, &o, &x);
        }
    }
    s->nothing = rc == MPCP_OK && x.nothing;
    if (rc == MPCP_OK && !s->is_sender) snprintf(s->saved, sizeof(s->saved), "%s", x.path);
    if (rc == MPCP_OK && !x.nothing) {
        if (g_ui_colour) printf("  %s%s%s", C_GREEN, s->is_sender ? "Transfer complete." : "Saved to: ", C_RESET);
        else printf("  %s", s->is_sender ? "Transfer complete." : "Saved to: ");
        printf("%s\n", s->is_sender ? "" : x.path);
    } else if (rc != MPCP_OK) {
        if (g_dt3_interrupted) printf("\n  Stopped.\n");
        else mpcp_perror(s->is_sender ? "send" : "receive", rc);
        if (x.partial)
            printf("  Partial data kept - run the same transfer again to resume.\n");
    }
    char note[700], why[600] = "";
    if (rc != MPCP_OK) dt3_why(rc, why, sizeof(why));
    snprintf(note, sizeof(note), "%s%s%s%s%s%s", L->ncand ? "contact" : "psk", x.tar ? ", folder" : "",
             x.nothing ? ", nothing queued" : "", L->have_keys ? "" : ", no session", why[0] ? ": " : "", why);
    dt3_log(cfg, s->is_sender ? "SEND" : "RECV", who, L->peer_known ? &L->peer : NULL,
            pc ? pc->pk : NULL, &x, rc, note);
    dt3_report_tamper(cfg, L, who, pc ? pc->pk : NULL);
    return rc;
}

static void dt3_list_contacts(void)
{
    if (contact_count == 0) {
        printf("  (no contacts yet)\n");
        return;
    }
    printf("  %2s  %-16s  %-28s  %s\n", "#", "Name", "Address", "Identity");
    for (int i = 0; i < contact_count; i++) {
        char addr[160] = "-", fp[20] = "-  (address only)";
        if (contacts[i].host[0]) dt3_hostport(contacts[i].host, contacts[i].port, addr, sizeof(addr));
        if (contacts[i].paired) dt3_id_fp(contacts[i].pk, fp);
        printf("  %2d  %-16s  %-28s  %s\n", i + 1, contacts[i].alias, addr, fp);
    }
}

/* Contact alias or address.  Returns 1 = set, -1 = invalid (why is noted). */
static int dt3_resolve_peer(const char *in, dt3_peer_t *out, mpcp_contact_t **contact)
{
    *contact = contact_find(in);
    char spec[300];
    if (*contact) dt3_hostport((*contact)->host, (*contact)->port, spec, sizeof(spec));
    else snprintf(spec, sizeof(spec), "%s", in);
    dt3_addr_t all[DT3_MAX_ADDR];
    if (*contact && !(*contact)->host[0]) {
        (void)dt3_as(DT_EX_NOHOST, DT3_ERR(MPCP_ERR_PARAM, "contact %s has no address stored", in));
        return -1;
    }
    int n = dt3_resolve(spec, 10000, all, DT3_MAX_ADDR);
    out->n = 0;
    for (int i = 0; i < n; i++)
        if (dt3_addr_unicast(&all[i])) out->a[out->n++] = all[i];
    if (n > 0 && out->n == 0)
        (void)dt3_as(DT_EX_NOHOST, DT3_ERR(MPCP_ERR_PARAM, "%s is not the address of one device (it is multicast, broadcast or unspecified)", spec));
    if (out->n == 0 && strchr(spec, ':') != strrchr(spec, ':') && !dt3_have_v6()) dt3_hint("this machine has no IPv6");
    else if (out->n == 0 && !*contact && !strpbrk(in, ".:")) dt3_hint("there is no contact '%s' either: delta-t contact/list", in);
    return out->n ? 1 : -1;
}

/* ---------------------------------------------------------------------
 * Questions, lists and the file picker
 * --------------------------------------------------------------------- */
static void ui_size(uint64_t bytes, char *out, size_t cap)
{
    static const char *const unit[] = { "B", "KB", "MB", "GB", "TB" };
    double v = (double)bytes;
    int i = 0;
    while (v >= 1024.0 && i < 4) {
        v /= 1024.0;
        i++;
    }
    snprintf(out, cap, i ? "%.1f %s" : "%.0f %s", v, unit[i]);
}

static void ui_term_size(int *rows, int *cols)
{
    *rows = 24;
    *cols = 80;
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO bi;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &bi)) {
        int r = bi.srWindow.Bottom - bi.srWindow.Top + 1, c = bi.srWindow.Right - bi.srWindow.Left + 1;
        if (r >= 10 && c >= 40) {
            *rows = r;
            *cols = c;
        }
    }
#else
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row >= 10 && ws.ws_col >= 40) {
        *rows = ws.ws_row;
        *cols = ws.ws_col;
    }
#endif
}

/* A pasted or dragged-in path: 'quoted', "quoted", back\ slashed, or a
 * file:// URI with %20 escapes.  Cleaned in place. */
static char *ui_unquote(char *s)
{
    s = strip(s);
    size_t l = strlen(s);
    if (l >= 2 && (s[0] == '\'' || s[0] == '"') && s[l - 1] == s[0]) {
        s[l - 1] = '\0';
        return s + 1;
    }
    bool uri = !strncmp(s, "file://", 7);
    if (uri) s += 7;
#ifdef _WIN32
    if (uri && s[0] == '/' && dt3_path_root(s + 1) == 3) s++; /* file:///C:/x */
#endif
    char *w = s;
    for (const char *r = s; *r; r++) {
        if (uri && r[0] == '%' && isxdigit((unsigned char)r[1]) && isxdigit((unsigned char)r[2])) {
            char hx[3] = { r[1], r[2], 0 };
            *w++ = (char)strtol(hx, NULL, 16);
            r += 2;
#ifndef _WIN32 /* on Windows '\\' separates folders */
        } else if (!uri && r[0] == '\\' && r[1]) {
            *w++ = *++r;
#endif
        } else {
            *w++ = *r;
        }
    }
    *w = '\0';
    return s;
}

/* One-time code, framed so it stands out. */
static void ui_show_code(const char *label, const char *code)
{
    size_t w = strlen(label) + strlen(code) + 6;
    printf("\n  +");
    for (size_t i = 0; i < w; i++) putchar('-');
    printf("+\n  |  %s: %s%s%s  |\n  +", label, g_ui_colour ? C_YELLOW C_BOLD : "", code,
           g_ui_colour ? C_RESET : "");
    for (size_t i = 0; i < w; i++) putchar('-');
    dt_event("code", "s:code", code, NULL);
    printf("+\n  Give it to the other person face to face or over a secure messenger\n"
           "  (not plain e-mail or SMS). It works once.\n\n");
    fflush(stdout);
}

/* ---------------------------------------------------------------------
 * File picker.  With a desktop session it opens the system's own file
 * chooser window (zenity, kdialog, yad or qarma, whichever is installed);
 * otherwise a built-in terminal browser.  Helper programs are started
 * directly, never through a shell.
 * --------------------------------------------------------------------- */
typedef enum { PICK_FILE,
               PICK_DIR,
               PICK_ANY } ui_pick_t;

/* Returns 1 = picked, 0 = cancelled, -2 = no picker window could be shown. */
#ifdef _WIN32
/* The standard Windows Open dialog (IFileOpenDialog). */
static int ui_pick_window(ui_pick_t mode, const char *title, const char *start, char *out, size_t cap)
{
    if (!isatty(STDIN_FILENO)) return -2; /* scripted: never pop up windows */
    HRESULT init = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    IFileOpenDialog *dlg = NULL;
    int rc = -2;
    if (SUCCEEDED(CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog,
                                   (void **)&dlg))) {
        DWORD opts = 0;
        IFileOpenDialog_GetOptions(dlg, &opts);
        opts |= FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR | FOS_PATHMUSTEXIST | FOS_FILEMUSTEXIST;
        if (mode == PICK_DIR) opts |= FOS_PICKFOLDERS;
        IFileOpenDialog_SetOptions(dlg, opts);
        wchar_t w[PATH_MAX];
        if (MultiByteToWideChar(CP_UTF8, 0, title, -1, w, PATH_MAX)) IFileOpenDialog_SetTitle(dlg, w);
        char st[PATH_MAX];
        snprintf(st, sizeof(st), "%s", start);
        for (char *c = st; *c; c++)
            if (*c == '/') *c = '\\';
        IShellItem *folder = NULL;
        if (MultiByteToWideChar(CP_UTF8, 0, st, -1, w, PATH_MAX) &&
            SUCCEEDED(SHCreateItemFromParsingName(w, NULL, &IID_IShellItem, (void **)&folder))) {
            IFileOpenDialog_SetFolder(dlg, folder);
            IShellItem_Release(folder);
        }
        printf("  Opening the file picker window...\n");
        fflush(stdout);
        HRESULT hr = IFileOpenDialog_Show(dlg, GetConsoleWindow());
        IShellItem *item = NULL;
        rc = 0; /* closed or cancelled */
        if (SUCCEEDED(hr) && SUCCEEDED(IFileOpenDialog_GetResult(dlg, &item))) {
            PWSTR path = NULL;
            if (SUCCEEDED(IShellItem_GetDisplayName(item, SIGDN_FILESYSPATH, &path))) {
                if (WideCharToMultiByte(CP_UTF8, 0, path, -1, out, (int)cap, NULL, NULL)) {
                    dt_slashes(out);
                    rc = 1;
                }
                CoTaskMemFree(path);
            }
            IShellItem_Release(item);
        }
        IFileOpenDialog_Release(dlg);
    }
    if (SUCCEEDED(init)) CoUninitialize();
    return rc;
}
#else
static int ui_pick_window(ui_pick_t mode, const char *title, const char *start, char *out, size_t cap)
{
    const char *x = getenv("DISPLAY"), *w = getenv("WAYLAND_DISPLAY");
    if ((!x || !*x) && (!w || !*w)) return -2;
    if (!isatty(STDIN_FILENO)) return -2; /* scripted: never pop up windows */
    const char *desk = getenv("XDG_CURRENT_DESKTOP");
    bool kde = desk && strstr(desk, "KDE");
    const char *tools[] = { kde ? "kdialog" : "zenity", kde ? "zenity" : "kdialog", "yad", "qarma" };
    char ttl[200], fname[PATH_MAX + 16], exe[1024];
    snprintf(ttl, sizeof(ttl), "--title=%s", title);
    snprintf(fname, sizeof(fname), "--filename=%s/", start);
    bool shown = false;
    for (size_t t = 0; t < sizeof(tools) / sizeof(tools[0]); t++) {
        const char *argv[8];
        int n = 0;
        argv[n++] = tools[t];
        if (!strcmp(tools[t], "kdialog")) {
            argv[n++] = "--title";
            argv[n++] = title;
            argv[n++] = mode == PICK_DIR ? "--getexistingdirectory" : "--getopenfilename";
            argv[n++] = start;
        } else {
            argv[n++] = strcmp(tools[t], "yad") ? "--file-selection" : "--file";
            argv[n++] = ttl;
            argv[n++] = fname;
            if (mode == PICK_DIR) argv[n++] = "--directory";
        }
        argv[n] = NULL;
        if (!dt3_which(tools[t], exe, sizeof(exe))) continue;
        if (!shown) printf("  Opening the file picker window...\n");
        shown = true;
        fflush(stdout);
        out[0] = '\0';
        uint64_t t0 = mpcp_now_ns();
        int st = dt3_spawn(argv, out, cap);
        bool quick = mpcp_now_ns() - t0 < 700000000ULL;
        out[strcspn(out, "\r\n")] = '\0';
        size_t l = strlen(out);
        if (l > 1 && out[l - 1] == '|') out[l - 1] = '\0'; /* yad separator */
        if (st == 0 && out[0] == '/') return 1;
        if (st == 1 && !quick) return 0; /* shown, then closed */
        /* exited at once: it could not open a window - try the next one */
    }
    return -2;
}
#endif

typedef struct {
    char *name;
    bool dir;
    uint64_t size;
} ui_ent_t;

static int ui_ent_cmp(const void *a, const void *b)
{
    const ui_ent_t *x = a, *y = b;
    if (x->dir != y->dir) return x->dir ? -1 : 1;
    return strcasecmp(x->name, y->name);
}

static void ui_ents_free(ui_ent_t *e, size_t n)
{
    for (size_t i = 0; i < n; i++) free(e[i].name);
    free(e);
}

/* Folders first, then files; case-insensitive.  Links are followed;
 * broken links, devices and sockets are left out. */
static ui_ent_t *ui_list_dir(const char *dir, bool hidden, size_t *count)
{
    *count = 0;
    DIR *d = opendir(dir);
    if (!d) return NULL;
    ui_ent_t *e = NULL;
    size_t n = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (de->d_name[0] == '.' && !hidden) continue;
        struct stat st;
#ifdef _WIN32
        char full[PATH_MAX];
        if ((size_t)snprintf(full, sizeof(full), "%s/%s", dir, de->d_name) >= sizeof(full) ||
            stat(full, &st) != 0)
            continue;
#else
        if (fstatat(dirfd(d), de->d_name, &st, 0) != 0) continue;
#endif
        if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode)) continue;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 64;
            ui_ent_t *ne = realloc(e, nc * sizeof(*e));
            if (!ne) break;
            e = ne;
            cap = nc;
        }
        if (!(e[n].name = strdup(de->d_name))) break;
        e[n].dir = S_ISDIR(st.st_mode);
        e[n].size = (uint64_t)st.st_size;
        n++;
    }
    closedir(d);
    if (n) qsort(e, n, sizeof(*e), ui_ent_cmp);
    *count = n;
    return e;
}

static bool ui_join(const char *dir, const char *name, char *out, size_t cap)
{
    size_t l = strlen(dir);
    int n = snprintf(out, cap, "%s%s%s", dir, l && dir[l - 1] == '/' ? "" : "/", name);
    return n > 0 && (size_t)n < cap;
}

/* Returns 1 = picked, 0 = cancelled, -1 = end of input. */
static int ui_pick_terminal(ui_pick_t mode, const char *title, const char *start, char *out, size_t cap)
{
    char cwd[PATH_MAX];
    if (!realpath(start, cwd)) snprintf(cwd, sizeof(cwd), "/");
    bool hidden = false, reload = true, denied = false;
    ui_ent_t *e = NULL;
    size_t n = 0, page = 0;
    int rc;
    for (;;) {
        if (reload) {
            ui_ents_free(e, n);
            errno = 0;
            e = ui_list_dir(cwd, hidden, &n);
            denied = !e && errno == EACCES;
            page = 0;
            reload = false;
        }
        int rows, cols;
        ui_term_size(&rows, &cols);
        size_t per = rows > 16 ? (size_t)rows - 11 : 5;
        size_t pages = n ? (n + per - 1) / per : 1;
        if (page >= pages) page = pages - 1;
        int namew = cols - 24;
        banner(title);
        printf("  %s%s%s\n", g_ui_colour ? C_BOLD : "", cwd, g_ui_colour ? C_RESET : "");
        for (size_t i = page * per; i < n && i < (page + 1) * per; i++) {
            if (e[i].dir) {
                printf("  %4zu  %s%.*s/%s\n", i + 1, g_ui_colour ? C_CYAN : "", namew, e[i].name,
                       g_ui_colour ? C_RESET : "");
            } else {
                char sz[32];
                ui_size(e[i].size, sz, sizeof(sz));
                printf("  %4zu  %-*.*s %10s\n", i + 1, namew, namew, e[i].name, sz);
            }
        }
        if (n == 0) printf("        (%s)\n", denied ? "no permission to read this folder" : "empty");
        if (pages > 1) printf("  -- page %zu of %zu: Enter/n = next page, p = previous --\n", page + 1, pages);
        printf("  %s\n  0 = up   ~ = home   h = %s hidden   or type a path   q = cancel\n",
               mode == PICK_FILE  ? "Number = open a folder or choose a file."
               : mode == PICK_DIR ? "Number = open a folder.   . = choose the folder shown above."
                                  : "Number = open a folder or choose a file.   . = send this whole folder.",
               hidden ? "hide" : "show");
        char in[PATH_MAX];
        if (read_line("Pick: ", in, sizeof(in)) != 0) {
            rc = -1;
            break;
        }
        char *c = ui_unquote(in);
        if (!*c || !strcmp(c, "n")) {
            page = (page + 1) % pages;
            continue;
        }
        if (!strcmp(c, "p")) {
            page = page ? page - 1 : pages - 1;
            continue;
        }
        if (!strcmp(c, "q")) {
            rc = 0;
            break;
        }
        if (!strcmp(c, "h")) {
            hidden = !hidden;
            reload = true;
            continue;
        }
        if (!strcmp(c, "0") || !strcmp(c, "..")) {
            char *sl = strrchr(cwd, '/');
            if (sl) sl[(size_t)(sl - cwd) < dt3_path_root(cwd) ? 1 : 0] = '\0'; /* never above "/" or "C:/" */
            reload = true;
            continue;
        }
        if (!strcmp(c, ".")) {
            if (mode == PICK_FILE) {
                printf("  Choose a file: type its number.\n");
                continue;
            }
            snprintf(out, cap, "%s", cwd);
            rc = 1;
            break;
        }
        char target[PATH_MAX], ex[PATH_MAX];
        char *end;
        unsigned long k = strtoul(c, &end, 10);
        bool ok;
        if (isdigit((unsigned char)c[0]) && *end == '\0') {
            if (k < 1 || k > n) {
                printf("  There is no number %lu here.\n", k);
                continue;
            }
            ok = ui_join(cwd, e[k - 1].name, target, sizeof(target));
        } else {
            expand_tilde(c, ex, sizeof(ex));
            ok = dt3_path_root(ex) ? (size_t)snprintf(target, sizeof(target), "%s", ex) < sizeof(target)
                                   : ui_join(cwd, ex, target, sizeof(target));
        }
        struct stat st;
        char real[PATH_MAX];
        if (!ok || stat(target, &st) != 0) {
            printf("  Not found: %s\n", c);
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (realpath(target, real)) {
                snprintf(cwd, sizeof(cwd), "%s", real);
                reload = true;
            }
            continue;
        }
        if (!S_ISREG(st.st_mode)) {
            printf("  Not a regular file.\n");
            continue;
        }
        if (mode == PICK_DIR) {
            printf("  That is a file: open a folder, then type . to choose it.\n");
            continue;
        }
        snprintf(out, cap, "%s", target);
        rc = 1;
        break;
    }
    ui_ents_free(e, n);
    return rc;
}

/* Pick a file or folder starting in `start`.  Returns 1 = picked (out
 * holds the path), 0 = cancelled, -1 = end of input. */
static int ui_pick(const mpcp_config_t *cfg, ui_pick_t mode, const char *title, const char *start,
                   char *out, size_t cap)
{
    char dir[PATH_MAX];
    struct stat st;
    expand_tilde(start && *start ? start : "~", dir, sizeof(dir));
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) expand_tilde("~", dir, sizeof(dir));
    if (cfg->gui_picker) {
        int r = ui_pick_window(mode == PICK_ANY ? PICK_FILE : mode, title, dir, out, cap);
        if (r != -2) return r;
    }
    return ui_pick_terminal(mode, title, dir, out, cap);
}

/* ---------------------------------------------------------------------
 * Send and receive
 * --------------------------------------------------------------------- */
/* ---------------------------------------------------------------------
 * Jobs for the session process (see "The session process" below).
 * --------------------------------------------------------------------- */
typedef enum { DT3_JOB_SESSION, DT3_JOB_PAIR, DT3_JOB_SERVER } dt3_jobkind_t;

/* Tests: a kernel without Landlock, one that refuses to confine, a worker
 * that tries forbidden files, one that ignores Ctrl-C. */
enum { DT3_FAULT_NO_LANDLOCK = 1, DT3_FAULT_ENTER, DT3_FAULT_PROBE, DT3_FAULT_DEAF };
static int g_dt3_fault;
#ifdef __linux__
static uint64_t g_dt3_probe; /* what the worker of DT3_FAULT_PROBE could do */
#endif

typedef struct { /* what pairing agrees on */
    uint8_t pk[32];
    uint8_t secret[32];
    uint16_t port; /* the peer's Delta-T port */
    char code[16];
} dt3_pairing_t;

typedef struct {
    uint32_t size; /* of this struct: both ends are the same program */
    dt3_jobkind_t kind;
    int fault;
    bool colour;
    mpcp_config_t cfg; /* without the one-time code */
    char rw[3][PATH_MAX], ro[PATH_MAX]; /* folders it may change, item it may read; "" = unused */
    dt3_sess_t s; /* transfer; pairing uses only timeout_s */
    char path[PATH_MAX], label[160];
    dt3_link_t link; /* transfer, pairing: the socket's state ... */
    dt3_secrets_t sec; /* ... and keys; server: only this device's identity */
    int n;
    mpcp_contact_t list[MAX_CONTACTS]; /* who may connect; secrets only for a server */
    uint8_t my_pk[32];
    dt3_seen_t seen[DT3_SEEN_MAX];
    int nseen;
} dt3_job_t;

typedef struct {
    int rc;
    bool nothing;
    bool said; /* why it failed was shown already */
    char saved[1024];
    dt3_addr_t peer;
    dt3_pairing_t pair;
} dt3_out_t;

static dt3_job_t *dt3_job_new(const mpcp_config_t *cfg, dt3_jobkind_t kind);
static void dt3_job_run(dt3_job_t *J, dt3_link_t *L, const dt3_side_t *side, dt3_out_t *O);

/* A contact removed or paired anew while the server runs is let go at
 * once: this side reads the contacts file, the session side is told. */
typedef struct {
    mpcp_contact_t *const *list;
    int n;
    atomic_uchar *revoked;
    pthread_t th;
    bool running;
    atomic_bool stop;
} dt3_watch_t;

static void dt3_watch_check(const dt3_watch_t *w)
{
    char path[512], line[512];
    bool there[MAX_CONTACTS] = { false };
    contacts_path(path, sizeof(path));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    FILE *f = fd >= 0 ? fdopen(fd, "r") : NULL;
    if (!f) {
        if (fd >= 0) close(fd);
        if (fd >= 0 || errno != ENOENT) return; /* not now; a file that is gone holds nobody */
    }
    mpcp_contact_t c;
    while (f && fgets(line, sizeof(line), f)) {
        if (!contact_parse(line, &c) || !c.paired) continue;
        for (int i = 0; i < w->n; i++)
            if (memcmp(c.pk, w->list[i]->pk, 32) == 0 && sodium_memcmp(c.secret, w->list[i]->secret, 32) == 0)
                there[i] = true;
    }
    bool whole = !f || !ferror(f);
    if (f) fclose(f);
    sodium_memzero(line, sizeof(line));
    sodium_memzero(&c, sizeof(c));
    for (int i = 0; whole && i < w->n; i++)
        if (!there[i] && !atomic_exchange(&w->revoked[i], 1))
            printf("  %s is no longer a paired contact: refused from now on.\n", w->list[i]->alias);
    fflush(stdout);
}

static void *dt3_watch_thread(void *arg)
{
    dt3_watch_t *w = arg;
    for (unsigned t = 0; !atomic_load(&w->stop); t++) {
        if (t % 10 == 0) dt3_watch_check(w);
        ui_sleep_ms(100);
    }
    return NULL;
}

/* What goes on beside a session, outside its confinement. */
struct dt3_side_s {
    dt3_upnp_t *upnp;
    dt3_watch_t *watch;
};

static void dt3_side_start(const dt3_side_t *side)
{
    if (!side) return;
    dt3_upnp_keep_start(side->upnp);
    dt3_watch_t *w = side->watch;
    if (!w || w->running) return;
    atomic_store(&w->stop, false);
    w->running = pthread_create(&w->th, NULL, dt3_watch_thread, w) == 0;
}

static void dt3_side_stop(const dt3_side_t *side)
{
    if (!side) return;
    dt3_upnp_keep_stop();
    dt3_watch_t *w = side->watch;
    if (!w || !w->running) return;
    atomic_store(&w->stop, true);
    pthread_join(w->th, NULL);
    w->running = false;
}

/* Socket, addresses, firewall, transfer. */
static int ui_run_session(const mpcp_config_t *cfg, dt3_sess_t *s)
{
    dt3_sigsave_t old_sa;
    dt3_sigint_install(&old_sa);
    banner("Network");
    dt3_link_t L;
    dt3_cause_t why = { 0 };
    int rc = dt3_sess_link(cfg, s, &L);
    if (rc == MPCP_OK) {
        dt3_upnp_t upnp;
        printf("  Local UDP port: %u\n", L.local_port);
        dt3_print_addresses(&L, &upnp);
        fw_maybe_open(L.local_port);
        dt3_job_t *J = dt3_job_new(cfg, DT3_JOB_SESSION);
        rc = J ? MPCP_OK : DT3_ERR(MPCP_ERR_ALLOC, "no locked memory for the session");
        if (J) {
            J->s = *s;
            J->n = s->ncands;
            for (int i = 0; i < J->n; i++) {
                J->list[i] = *s->cands[i];
                sodium_memzero(J->list[i].secret, 32); /* the link has the key */
            }
            snprintf(J->path, sizeof(J->path), "%s", s->path);
            if (s->peer_label) snprintf(J->label, sizeof(J->label), "%s", s->peer_label);
            /* what the session may reach: what it sends, or where it saves */
            char *dir = J->rw[0], *sl;
            if (s->is_sender) {
                snprintf(J->ro, sizeof(J->ro), "%s", s->path);
            } else {
                snprintf(dir, sizeof(J->rw[0]), "%s", s->path);
                sl = strrchr(dir, '/');
                if (s->path_is_dir) {
                    if (mkdir_p(dir) != MPCP_OK) dt_warn_rc("receive", MPCP_ERR_IO);
                } else if (sl && sl > dir) *sl = '\0';
                else snprintf(dir, sizeof(J->rw[0]), "%s", sl ? "/" : ".");
                if (!dt3_resume_dir(J->rw[1], sizeof(J->rw[1]))) J->rw[1][0] = '\0';
            }
            dt3_side_t side = { &upnp, NULL };
            dt3_out_t O;
            dt3_job_run(J, &L, &side, &O);
            rc = O.rc;
            why = g_cause;
            s->nothing = O.nothing;
            snprintf(s->saved, sizeof(s->saved), "%s", O.saved);
            sodium_free(J);
        } else {
            why = g_cause;
            mpcp_perror(s->is_sender ? "send" : "receive", rc);
        }
        dt3_link_close(&L);
        dt3_upnp_unmap(&upnp);
    } else {
        why = g_cause;
        mpcp_perror(s->is_sender ? "send" : "receive", rc);
    }
    fw_cleanup();
    dt3_sigint_restore(&old_sa);
    g_cause = why; /* cleaning up may have failed, too */
    return rc;
}

/* ---------------------------------------------------------------------
 * Settings: saved to ~/.config/mpcp/mpcp.conf as they are changed
 * --------------------------------------------------------------------- */
static const char *ui_profile_info(const char *p)
{
    if (!strcmp(p, "fast")) return "fewer decoy packets, no size padding";
    if (!strcmp(p, "stealth")) return "paired contacts only, slow jittered pacing, more decoys, no STUN";
    if (!strcmp(p, "lan")) return "local network only, no internet discovery traffic";
    return "LAN or internet: UPnP + STUN discovery, hole punching";
}

/* Keys a profile sets: cleared when the profile changes so it takes full effect. */
static const char *const ui_profile_keys[] = {
    "slow_mode", "ghost_chunks_enabled", "ghost_chunk_min", "ghost_chunk_max", "auth_mode",
    "nat_mode", "rate_limit_kbps", "pad_traffic", "stun", NULL
};

static void ut_picker(void)
{
    char a[] = "  '/tmp/my file.txt' ", u[] = "file:///tmp/my%20file.txt";
    UT("picker: quoted and file:// paths cleaned",
       !strcmp(ui_unquote(a), "/tmp/my file.txt") && !strcmp(ui_unquote(u), "/tmp/my file.txt"));
#ifdef _WIN32
    char b[] = "C:\\Users\\me\\my file.txt", w[] = "file:///C:/my%20file.txt", x[64];
    UT("picker: Windows paths kept, '\\' turned into '/'",
       !strcmp(expand_tilde(ui_unquote(b), x, sizeof(x)), "C:/Users/me/my file.txt") &&
           !strcmp(ui_unquote(w), "C:/my file.txt") && dt3_path_root(x) == 3 && dt3_path_root("me/x") == 0);
    char n1[64], n2[64];
    dt3_sanitize_name((const uint8_t *)"con.txt", 7, n1, sizeof(n1));
    dt3_sanitize_name((const uint8_t *)"a:b?.txt. ", 10, n2, sizeof(n2));
    UT("names: Windows device names and reserved characters made safe",
       !strcmp(n1, "_con.txt") && !strcmp(n2, "a_b_.txt") && !dt3_safe_rel("dir/aux") && !dt3_safe_rel("c:/x") &&
           dt3_safe_rel("dir/console.txt"));
#else
    char b[] = "/tmp/my\\ file.txt";
    UT("picker: back\\ slashed paths cleaned", !strcmp(ui_unquote(b), "/tmp/my file.txt"));
#endif
    char dir[512], p[800];
    if (dt3_tmpdir(dir, sizeof(dir), "utk") != 0) {
        UT("picker: temp dir", false);
        return;
    }
    const char *files[] = { "beta.txt", "Alpha.txt", ".secret" };
    for (int i = 0; i < 3; i++) {
        snprintf(p, sizeof(p), "%s/%s", dir, files[i]);
        dt3_make_file(p, 10, false);
    }
    snprintf(p, sizeof(p), "%s/zdir", dir);
    (void)mkdir(p, 0700);
    size_t n = 0, nh = 0;
    ui_ent_t *e = ui_list_dir(dir, false, &n);
    bool order = n == 3 && e[0].dir && !strcmp(e[0].name, "zdir") && !strcmp(e[1].name, "Alpha.txt") &&
                 !strcmp(e[2].name, "beta.txt") && e[1].size == 10;
    ui_ents_free(e, n);
    e = ui_list_dir(dir, true, &nh);
    ui_ents_free(e, nh);
    UT("picker: folders first, names A-Z ignoring case, hidden on request", order && nh == 4);
#ifndef _WIN32 /* Windows uses its own Open dialog, no helper programs */
    char exe[1024];
    UT("picker: helper programs found on PATH without a shell", dt3_which("ls", exe, sizeof(exe)) &&
                                                                    !dt3_which("no-such-program-dt", exe, sizeof(exe)));
#endif
    dt3_rm_rf(dir);
}

/* ---------------------------------------------------------------------
 * Pairing: once, over a one-time PSK session, both sides exchange their
 * identity keys and agree a 256-bit pair secret.  A 12-digit safety code
 * derived from the session lets both people confirm nobody sat between.
 *
 * Someone in between who knows the one-time code must not get to see both
 * sides' values before choosing its own: it could search for ones that
 * make the two safety codes equal.  So each side first sends a commitment
 * to its values, and the values only once it holds the other side's
 * commitment.  That leaves one blind guess, 1 in 10^12.  Values that do
 * not fit their commitment end the pairing.
 * --------------------------------------------------------------------- */
#define DT3_PAIR_VALUES 66u /* identity key | random | port */

/* The commitment of the side in this role, good for this session only. */
static void dt3_pair_commit(uint8_t out[32], const dt3_link_t *L, uint8_t role, const uint8_t v[DT3_PAIR_VALUES])
{
    uint8_t ctx[1 + DT3_PAIR_VALUES];
    ctx[0] = role;
    memcpy(ctx + 1, v, DT3_PAIR_VALUES);
    dt3_kdf(out, L->sec->exporter, "dt3 pair commit v1", ctx, sizeof(ctx));
    sodium_memzero(ctx, sizeof(ctx));
}

static int dt3_pair_exchange(dt3_link_t *L, const uint8_t my_pk[32], uint16_t my_port,
                             dt3_pairing_t *out)
{
    uint8_t mine[DT3_PAIR_VALUES + 1], theirs[DT3_PAIR_VALUES] = { 0 }; /* mine: and "I have yours" */
    uint8_t my_commit[32], peer_commit[32] = { 0 }, check[32];
    const uint8_t my_role = L->is_sender ? DT3_ROLE_SENDER : DT3_ROLE_RECEIVER;
    const uint8_t peer_role = L->is_sender ? DT3_ROLE_RECEIVER : DT3_ROLE_SENDER;
    memcpy(mine, my_pk, 32);
    randombytes_buf(mine + 32, 32);
    dt3_put16(mine + 64, my_port);
    dt3_pair_commit(my_commit, L, my_role, mine);
    bool committed = false, have = false, peer_has = false, done = false;
    int linger = -1, rc = MPCP_OK;
    uint64_t t0 = mpcp_now_ns(), last = 0;
    L->locked = true;
    while (rc == MPCP_OK && !done) {
        uint64_t now = mpcp_now_ns();
        if (g_dt3_interrupted) rc = dt3_stopped();
        else if (now - t0 > 30000000000ULL)
            rc = DT3_ERR(MPCP_ERR_TIMEOUT, "the other device did not finish the key exchange within 30 s");
        if (rc != MPCP_OK) break;
        if (now - last > (linger > 0 ? 40000000ULL : 200000000ULL)) {
            /* the other side shows its values only once it has our commitment */
            if (!have) (void)dt3_send(L, DT3_T_PAIR_COMMIT, 0, 0, my_commit, sizeof(my_commit));
            mine[DT3_PAIR_VALUES] = have ? 1u : 0u;
            if (committed) (void)dt3_send(L, DT3_T_PAIR_REVEAL, 0, 0, mine, sizeof(mine));
            last = now;
            done = linger > 0 && --linger == 0;
        }
        dt3_pkt_t pk;
        int r = done ? 0 : dt3_rx(L, 50000000ULL, &pk);
        if (r < 0) rc = r;
        if (r != 1) continue;
        if (pk.type == DT3_T_PAIR_COMMIT && pk.blen >= sizeof(peer_commit)) {
            if (!committed) {
                memcpy(peer_commit, pk.body, sizeof(peer_commit));
                committed = true;
                last = 0;
            } else if (sodium_memcmp(peer_commit, pk.body, sizeof(peer_commit)) != 0) {
                rc = DT3_ERR(MPCP_ERR_MIDDLE, "%s", mpcp_strerror(MPCP_ERR_MIDDLE));
            }
        } else if (pk.type == DT3_T_PAIR_REVEAL && pk.blen >= sizeof(mine) && committed) {
            /* one that overtook its commitment is dropped: it comes again */
            dt3_pair_commit(check, L, peer_role, pk.body);
            if (sodium_memcmp(check, peer_commit, sizeof(check)) != 0)
                rc = DT3_ERR(MPCP_ERR_MIDDLE, "%s", mpcp_strerror(MPCP_ERR_MIDDLE));
            if (!have) last = 0;
            memcpy(theirs, pk.body, sizeof(theirs));
            have = true;
            if (pk.body[DT3_PAIR_VALUES] & 1u) peer_has = true;
        } else if (pk.type == DT3_T_ABORT) {
            rc = DT3_ERR(MPCP_ERR_ABORTED, "the other device ended the pairing");
        }
        sodium_memzero(&pk, sizeof(pk));
        if (have && peer_has && linger < 0) linger = 10; /* let the peer finish too */
    }
    if (rc == MPCP_OK && sodium_memcmp(theirs, my_pk, 32) == 0)
        rc = DT3_ERR(MPCP_ERR_PROTO, "the other device has the same identity key as this one: it is a copy of this one");
    if (rc == MPCP_OK) {
        const uint8_t *snd = L->is_sender ? mine : theirs, *rcv = L->is_sender ? theirs : mine;
        uint8_t ctx[128], code[32];
        memcpy(ctx, snd, 32);
        memcpy(ctx + 32, rcv, 32);
        memcpy(ctx + 64, snd + 32, 32);
        memcpy(ctx + 96, rcv + 32, 32);
        dt3_kdf(out->secret, L->sec->exporter, "dt3 pair secret v1", ctx, sizeof(ctx));
        dt3_kdf(code, L->sec->exporter, "dt3 pair code v1", ctx, sizeof(ctx));
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | code[i];
        v %= 1000000000000ULL;
        snprintf(out->code, sizeof(out->code), "%04u %04u %04u", (unsigned)(v / 100000000ULL),
                 (unsigned)(v / 10000ULL % 10000ULL), (unsigned)(v % 10000ULL));
        memcpy(out->pk, theirs, 32);
        out->port = dt3_get16(theirs + 64);
        if (!out->port) out->port = 10000;
        sodium_memzero(ctx, sizeof(ctx));
        sodium_memzero(code, sizeof(code));
    }
    sodium_memzero(mine, sizeof(mine));
    sodium_memzero(theirs, sizeof(theirs));
    return rc;
}

/* Handshake and exchange with the other device.  Its version is that of
 * pairing: a device from before the commitments is refused at once. */
static int dt3_pair_session(dt3_link_t *L, uint32_t timeout_s, const uint8_t my_pk[32], uint16_t my_port,
                            dt3_pairing_t *out)
{
    L->pairing = true;
    int rc = dt3_handshake(L, timeout_s);
    return rc == MPCP_OK ? dt3_pair_exchange(L, my_pk, my_port, out) : rc;
}

/* The network half of pairing: a session on the one-time code in cfg->psk
 * (wiped here), then the key exchange.  The inviter waits for the other
 * device (or punches through to peer, if given); the joiner dials peer.
 * timeout_s: 0 = no limit.  *seen = the other device's address as it was seen. */
static int dt3_pair_connect(mpcp_config_t *cfg, bool inviter, const dt3_peer_t *peer, const uint8_t my_pk[32],
                            uint32_t timeout_s, dt3_pairing_t *P, dt3_addr_t *seen)
{
    memset(P, 0, sizeof(*P));
    memset(seen, 0, sizeof(*seen));
    cfg->psk_len = strlen(cfg->psk);
    if (mpcp_config_check_psk(cfg) != MPCP_OK) {
        mpcp_perror("pair", MPCP_ERR_ENTROPY);
        sodium_memzero(cfg->psk, sizeof(cfg->psk));
        return MPCP_ERR_ENTROPY;
    }
    dt3_sigsave_t old_sa;
    dt3_sigint_install(&old_sa);
    dt3_link_t L;
    int rc = dt3_link_open(&L, cfg, !inviter, cfg->port_base);
    sodium_memzero(cfg->psk, sizeof(cfg->psk));
    cfg->psk_len = 0;
    if (rc != MPCP_OK) {
        dt3_sigint_restore(&old_sa);
        mpcp_perror("pair", rc);
        return rc;
    }
    dt3_upnp_t upnp;
    banner("Network");
    printf("  Local UDP port: %u\n", L.local_port);
    dt3_print_addresses(&L, &upnp);
    fw_maybe_open(L.local_port);
    dt3_link_dial(&L, peer);
    banner("Connecting");
    printf(L.peer_known ? "  Connecting (HELLO every 200 ms) - Ctrl-C to stop...\n"
                        : "  Waiting for the other device - Ctrl-C to stop...\n");
    fflush(stdout);
    *seen = L.peer;
    dt3_job_t *J = dt3_job_new(cfg, DT3_JOB_PAIR);
    bool said = false;
    rc = J ? MPCP_OK : DT3_ERR(MPCP_ERR_ALLOC, "no locked memory for the session");
    if (J) {
        J->s.timeout_s = timeout_s;
        memcpy(J->my_pk, my_pk, 32);
        dt3_side_t side = { &upnp, NULL };
        dt3_out_t O;
        dt3_job_run(J, &L, &side, &O);
        rc = O.rc;
        said = O.said;
        *P = O.pair;
        if (O.peer.sin6_family) *seen = O.peer;
        sodium_memzero(&O, sizeof(O));
        sodium_free(J);
    }
    const dt3_cause_t cause = g_cause;
    dt3_link_close(&L);
    dt3_upnp_unmap(&upnp);
    fw_cleanup();
    dt3_sigint_restore(&old_sa);
    g_cause = cause;
    if (rc != MPCP_OK) {
        if (g_dt3_interrupted) printf("\n  Stopped.\n");
        else if (!said) mpcp_perror("pair", rc);
        char note[700], why[600];
        snprintf(note, sizeof(note), "pairing failed: %s", dt3_why(rc, why, sizeof(why)));
        dt3_log(cfg, "PAIR", "-", seen, NULL, NULL, rc, note);
        g_cause = cause;
    }
    return rc;
}

/* Where the other device will be reached: the address it came from, on
 * its Delta-T port. */
static void dt3_pair_default_addr(const dt3_pairing_t *P, const dt3_addr_t *seen, char *out, size_t cap)
{
    char ip[96];
    dt3_addr_str(seen, false, ip, sizeof(ip));
    dt3_hostport(ip, P->port, out, cap);
}

static int dt3_alias_bad(const char *alias)
{
    return DT3_ERR(MPCP_ERR_PARAM, "'%s' is not a contact name: letters, digits, - _ . and at most %d of them", alias,
                   ALIAS_LEN - 1);
}

static int dt3_contacts_full(void)
{
    return DT3_ERR(MPCP_ERR_PARAM, "the contact list is full (%d)", MAX_CONTACTS);
}

/* Save a confirmed pairing as contact alias (replacing one of that name). */
static int dt3_pair_store(const mpcp_config_t *cfg, const char *alias, const char *addr, const dt3_pairing_t *P,
                          const dt3_addr_t *seen, bool inviter)
{
    mpcp_contact_t nc;
    memset(&nc, 0, sizeof(nc));
    if (!contact_alias_ok(alias)) return dt3_alias_bad(alias);
    if (!dt3_contact_set_addr(&nc, addr, P->port))
        return DT3_ERR(MPCP_ERR_PARAM, "'%s' is not an address: use HOST, HOST:PORT or [IPv6]:PORT", addr);
    snprintf(nc.alias, ALIAS_LEN, "%s", alias);
    memcpy(nc.pk, P->pk, 32);
    memcpy(nc.secret, P->secret, 32);
    nc.paired = true;
    int rc = contacts_load();
    mpcp_contact_t *c = contact_find(alias);
    if (rc != MPCP_OK || (!c && contact_count >= MAX_CONTACTS)) {
        sodium_memzero(&nc, sizeof(nc));
        return rc != MPCP_OK ? rc : dt3_contacts_full();
    }
    if (!c) {
        c = &contacts[contact_count++];
    }
    *c = nc;
    sodium_memzero(&nc, sizeof(nc));
    rc = contacts_save();
    dt3_xfer_t x;
    memset(&x, 0, sizeof(x));
    dt3_log(cfg, "PAIR", alias, seen, P->pk, &x, rc, inviter ? "invited" : "joined");
    return rc;
}

static int dt3_no_input(const char *what)
{
    return DT3_ERR(MPCP_ERR_PARAM, "the input ended before %s was given", what);
}

/* ---------------------------------------------------------------------
 * Server mode: always-on, paired contacts only, from their stored address.
 * A contact that SENDS lands in inbox/<alias>/ as "<name>.quarantine",
 * mode 000 (unreadable, not executable, folders stay packed) until
 * released (server/release).  A contact that RECEIVES gets the oldest
 * item from outbox/<alias>/, which then moves to outbox/<alias>/sent/.
 * Every session, and every refused attempt, is logged.
 * --------------------------------------------------------------------- */
static bool dt3_outbox_item(const char *dir, const char *name, char *path, size_t cap, struct stat *st)
{
    const size_t l = strlen(name);
    if (name[0] == '.' || !strcmp(name, "sent") || (l > 7 && !strcmp(name + l - 7, ".dtpart"))) return false;
    if ((size_t)snprintf(path, cap, "%s/%s", dir, name) >= cap) return false;
    return lstat(path, st) == 0 && (S_ISREG(st->st_mode) || S_ISDIR(st->st_mode));
}

static bool dt3_outbox_next(const char *dir, char *out, size_t cap)
{
    DIR *d = opendir(dir);
    if (!d) return false;
    struct dirent *de;
    bool found = false;
    time_t best = 0;
    char bestname[300] = { 0 }; /* longer than any name */
    while ((de = readdir(d)) != NULL) {
        char p[1200];
        struct stat st;
        if (!dt3_outbox_item(dir, de->d_name, p, sizeof(p), &st)) continue;
        if (!found || st.st_mtime < best ||
            (st.st_mtime == best && strcmp(de->d_name, bestname) < 0)) {
            found = true;
            best = st.st_mtime;
            snprintf(bestname, sizeof(bestname), "%s", de->d_name);
        }
    }
    closedir(d);
    return found && (size_t)snprintf(out, cap, "%s/%s", dir, bestname) < cap;
}

static void dt3_server_dirs(const mpcp_config_t *cfg, const char *alias, const char *box,
                            char *out, size_t cap)
{
    if ((size_t)snprintf(out, cap, "%s/%s/%s", cfg->server_dir, box, alias) >= cap)
        dt_warnx("server", "the server folder path is too long: %s", cfg->server_dir);
    if (mkdir_p(out) != MPCP_OK) dt_warn_rc("server", MPCP_ERR_IO);
}

typedef struct {
    const mpcp_config_t *cfg;
    mpcp_contact_t **list;
    int n;
    atomic_uchar *revoked; /* n of them */
    dt3_names_t *names;    /* NULL: look them up here */
} dt3_server_t;

static int run_server(mpcp_config_t *cfg)
{
    int rc0 = contacts_load();
    if (rc0 != MPCP_OK) {
        mpcp_perror("server", rc0);
        return rc0;
    }
    mpcp_contact_t *list[MAX_CONTACTS];
    int n = dt3_paired_list(list, true);
    banner("Server mode");
    if (n == 0) {
        rc0 = dt3_as(DT_EX_NOUSER, DT3_ERR(MPCP_ERR_PARAM, "no paired contact with a stored address: pair with someone first"));
        mpcp_perror("server", rc0);
        return rc0;
    }
    char d[1200];
    printf("  Accepting only these paired contacts, only from their stored address:\n");
    for (int i = 0; i < n; i++) {
        char fp[20];
        dt3_id_fp(list[i]->pk, fp);
        char hp[160];
        dt3_hostport(list[i]->host, list[i]->port, hp, sizeof(hp));
        printf("    %-16s %s  (%s)\n", list[i]->alias, hp, fp);
        dt3_server_dirs(cfg, list[i]->alias, "inbox", d, sizeof(d));
        dt3_server_dirs(cfg, list[i]->alias, "outbox", d, sizeof(d));
    }
    printf("  Incoming files : %s/inbox/<alias>/  (quarantined, mode 000)\n", cfg->server_dir);
    printf("  To offer files : put them in %s/outbox/<alias>/\n", cfg->server_dir);
    printf("  Log            : %s\n", cfg->log_file);
    dt3_sigsave_t old_sa;
    dt3_sigint_install(&old_sa);
    dt3_upnp_t upnp;
    memset(&upnp, 0, sizeof(upnp));
    dt3_link_t L0;
    rc0 = dt3_link_socket(&L0, cfg, false, cfg->port_base);
    if (rc0 != MPCP_OK) {
        mpcp_perror("server", rc0);
        dt3_sigint_restore(&old_sa);
        return rc0;
    }
    banner("Network");
    printf("  Local UDP port: %u\n", L0.local_port);
    dt3_print_addresses(&L0, &upnp);
    fw_maybe_open(L0.local_port);
    dt3_link_close(&L0);
    /* every session from here on, in one worker: inbox and outbox, nothing else */
    dt3_job_t *J = dt3_job_new(cfg, DT3_JOB_SERVER);
    dt3_out_t O = { .rc = J ? MPCP_OK : DT3_ERR(MPCP_ERR_ALLOC, "no locked memory for the session") };
    uint8_t my_pk[32];
    if (J && (O.rc = dt3_identity(cfg, J->sec.ed_sk, my_pk)) == MPCP_OK) {
        (void)snprintf(J->rw[0], sizeof(J->rw[0]), "%s/inbox", cfg->server_dir);
        (void)snprintf(J->rw[1], sizeof(J->rw[1]), "%s/outbox", cfg->server_dir);
        if (!dt3_resume_dir(J->rw[2], sizeof(J->rw[2]))) J->rw[2][0] = '\0';
        static atomic_uchar revoked[MAX_CONTACTS];
        J->n = n;
        for (int i = 0; i < n; i++) { /* a copy: the desktop app loads contacts[] again while the server runs */
            J->list[i] = *list[i];
            list[i] = &J->list[i];
            atomic_store(&revoked[i], 0);
        }
        dt3_watch_t watch = { .list = list, .n = n, .revoked = revoked };
        dt3_side_t side = { &upnp, &watch };
        dt3_job_run(J, NULL, &side, &O);
    } else mpcp_perror("server", O.rc);
    const dt3_cause_t why = g_cause;
    if (J) sodium_free(J);
    dt3_upnp_unmap(&upnp);
    fw_cleanup();
    dt3_sigint_restore(&old_sa);
    g_cause = why;
    return g_dt3_interrupted ? MPCP_OK : O.rc;
}

/* Refused packets: one log line right away, then at most one in ten
 * minutes for all that came since. */
static uint64_t g_dt3_report_ns = 600000000000ULL;

static void dt3_srv_report(dt3_srv_t *v, bool last)
{
    uint64_t now = mpcp_now_ns();
    if (!v->refused && !v->garbage && !v->limited) return;
    if (!last && v->reported_ns && now - v->reported_ns < g_dt3_report_ns) return;
    char note[200], ra[96] = "-";
    size_t at = 0;
    if (v->refused)
        at = (size_t)snprintf(note, sizeof(note), "dropped %u datagram(s) from a non-contact address", v->refused);
    if (v->garbage)
        at += (size_t)snprintf(note + at, sizeof(note) - at, "%s%u that no contact's key opens",
                               at ? ", " : "dropped ", v->garbage);
    if (v->limited)
        snprintf(note + at, sizeof(note) - at, "%s%u over the limit", at ? ", " : "dropped ", v->limited);
    bool known = v->refused || v->limited;
    if (known) dt3_addr_str(&v->last, false, ra, sizeof(ra));
    printf("  [refused] %s (last %s)\n", note, ra);
    fflush(stdout);
    dt3_log(v->cfg, "REJECT", "-", known ? &v->last : NULL, NULL, NULL, MPCP_ERR_PROTO, note);
    v->refused = v->garbage = v->limited = 0;
    v->reported_ns = now;
}

/* Runs while the server waits for a contact.  false: none is left. */
static bool dt3_srv_tick(dt3_link_t *L)
{
    dt3_srv_t *v = L->srv;
    dt3_names_apply(L);
    if (L->ip_rejects || L->limited) v->last = L->last_reject;
    v->refused += L->ip_rejects;
    v->garbage += L->noise;
    v->limited += L->limited;
    L->ip_rejects = L->noise = L->limited = 0;
    dt3_srv_report(v, false);
    for (int i = 0; i < L->ncand; i++)
        if (!atomic_load(&v->revoked[L->cand_src[i]])) return true;
    return false;
}

static int dt3_server_loop(const dt3_server_t *sv)
{
    const mpcp_config_t *cfg = sv->cfg;
    mpcp_contact_t *const *list = sv->list;
    int n = sv->n, sessions = 0, end = MPCP_OK;
    char d[1200];
    dt3_srv_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.cfg = cfg;
    srv.revoked = sv->revoked;
    srv.names = sv->names ? sv->names : dt3_names_new(list, n, true);
    if (!srv.names) {
        end = DT3_ERR(MPCP_ERR_ALLOC, "no memory for the contacts' addresses");
        mpcp_perror("server", end);
        return end;
    }
    while (!g_dt3_interrupted) {
        int left = 0;
        for (int i = 0; i < n; i++) left += !atomic_load(&srv.revoked[i]);
        if (!left) {
            printf("  No paired contacts are left.\n");
            break;
        }
        dt3_link_t L;
        int rc = dt3_link_socket(&L, cfg, false, cfg->port_base);
        if (rc == MPCP_OK) {
            L.srv = &srv;
            rc = dt3_link_use_contacts(&L, (mpcp_contact_t **)list, n, true, true);
            if (rc != MPCP_OK) dt3_link_close(&L);
        }
        if (rc != MPCP_OK) {
            mpcp_perror("server", rc);
            end = rc;
            break;
        }
        banner("Waiting");
        printf("  Waiting for a contact - Ctrl-C to stop...\n");
        fflush(stdout);
        rc = dt3_handshake(&L, 0);
        (void)dt3_srv_tick(&L);
        if (rc != MPCP_OK) {
            dt3_link_close(&L);
            continue;
        }
        mpcp_contact_t *c = list[L.cand_src[L.sel]];
        dt3_print_channel(&L, c->alias);
        dt3_xfer_t x;
        memset(&x, 0, sizeof(x));
        const char *note = "";
        char why[600];
        if (!L.is_sender) {
            banner("Receiving (quarantine)");
            dt3_server_dirs(cfg, c->alias, "inbox", d, sizeof(d));
            dt3_rxopt_t o = { d, true, true };
            rc = dt3_recv_file(&L, &o, &x);
            note = "quarantined";
            if (rc == MPCP_OK) printf("  Quarantined: %s (locked until released from the Inbox)\n", x.path);
        } else {
            banner("Sending (fetch)");
            dt3_server_dirs(cfg, c->alias, "outbox", d, sizeof(d));
            char item[1200];
            if (!dt3_outbox_next(d, item, sizeof(item))) {
                rc = dt3_send_nothing(&L);
                x.nothing = true;
                note = "nothing queued";
                printf("  Outbox for %s is empty.\n", c->alias);
            } else {
                rc = dt3_send_file(&L, item, &x);
                if (rc == MPCP_OK) {
                    char sent[1300], dest[1500];
                    snprintf(sent, sizeof(sent), "%s/sent", d);
                    const char *b = strrchr(item, '/');
                    if (mkdir_p(sent) == MPCP_OK &&
                        dt3_move_new(item, sent, b ? b + 1 : item, dest, sizeof(dest)) == MPCP_OK)
                        note = "moved to outbox/sent";
                    else {
                        note = "sent, but still in the outbox";
                        dt_warn_rc("server", MPCP_ERR_IO);
                        dt_warnx("server", "%s stays in the outbox: the next collection sends it again", x.name);
                    }
                }
            }
        }
        if (rc != MPCP_OK && atomic_load(&srv.revoked[L.cand_src[L.sel]])) {
            printf("\n  Ended: %s is no longer a paired contact.\n", c->alias);
            note = "contact removed";
        } else if (rc != MPCP_OK) {
            mpcp_perror(L.is_sender ? "send" : "receive", rc);
            note = dt3_why(rc, why, sizeof(why));
        }
        if (L.stalled && n > 1) /* the others first */
            srv.hold_until[L.cand_src[L.sel]] = mpcp_now_ns() + g_dt3_stall_ns / 2;
        dt3_log(cfg, L.is_sender ? "SEND" : "RECV", c->alias, &L.peer, c->pk, &x, rc, note);
        dt3_report_tamper(cfg, &L, c->alias, c->pk);
        dt3_link_close(&L);
        sessions++;
    }
    dt3_srv_report(&srv, true);
    if (!sv->names) dt3_names_put(srv.names);
    printf("\n  Server stopped after %d session(s).\n", sessions);
    fflush(stdout);
    return end;
}

/* ---------------------------------------------------------------------
 * The session process.
 *
 * What handles a peer's packets runs in a process of its own: this same
 * program started anew ("--worker"), confined before it looks at the
 * network.  Over a private socket pair it gets the settings, this session's
 * socket and keys, and the contacts that may connect.  The program itself
 * keeps what the session has no business with: the key, contact and log
 * files, the firewall, the router, name lookups and the terminal.  Nothing
 * the worker says is trusted: its messages are checked, its text cleaned.
 * --------------------------------------------------------------------- */
static dt3_job_t *dt3_job_new(const mpcp_config_t *cfg, dt3_jobkind_t kind)
{
    dt3_job_t *J = sodium_malloc(sizeof(*J));
    if (!J) return NULL;
    sodium_memzero(J, sizeof(*J));
    J->size = sizeof(*J);
    J->kind = kind;
    J->fault = g_dt3_fault;
    J->colour = g_ui_colour || g_ui_err_colour;
    J->cfg = *cfg;
    sodium_memzero(J->cfg.psk, sizeof(J->cfg.psk)); /* the session has the key made from it */
    J->cfg.psk_len = 0;
    pthread_mutex_lock(&g_dt3_seen_mu);
    memcpy(J->seen, g_dt3_seen, sizeof(J->seen));
    J->nseen = g_dt3_nseen;
    pthread_mutex_unlock(&g_dt3_seen_mu);
    return J;
}

/* The pointers of J, in whichever process it is. */
static void dt3_job_fix(dt3_job_t *J)
{
    J->s.path = J->path;
    J->s.peer_label = J->label[0] ? J->label : NULL;
    J->s.contact = NULL;
    for (int i = 0; i < MAX_CONTACTS; i++) J->s.cands[i] = i < J->n ? &J->list[i] : NULL;
}

static void dt3_job_do(dt3_job_t *J, dt3_link_t *L, const dt3_server_t *sv, dt3_out_t *O)
{
    switch (J->kind) {
    case DT3_JOB_SESSION:
        O->rc = dt3_sess_transfer(&J->cfg, &J->s, L);
        O->nothing = J->s.nothing;
        snprintf(O->saved, sizeof(O->saved), "%s", J->s.saved);
        break;
    case DT3_JOB_PAIR:
        O->rc = dt3_pair_session(L, J->s.timeout_s, J->my_pk, J->cfg.port_base, &O->pair);
        break;
    case DT3_JOB_SERVER: O->rc = dt3_server_loop(sv); break;
    }
    if (J->kind != DT3_JOB_SERVER) O->peer = L->peer;
}

/* Before each line of the worker's in what the desktop app captures: it
 * takes addresses and file names only from the program's own lines. */
#define DT3_TEXT_MARK '\001'

/* The desktop app shows these where they are seen. */
static void (*g_dt3_warn_hook)(const char *text);

/* The session can reach files of the user it should not: say so. */
static void dt3_warn_open(const char *why)
{
    char t[400];
    snprintf(t, sizeof(t), "this session is not sandboxed: %s.", why);
    if (g_dt3_warn_hook) g_dt3_warn_hook(t);
    dt_warnx("session", "%s\nIt works the same, but a flaw in Delta-T could reach all your files.", t);
}

#ifdef __linux__
#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#define DT3_FD_CTL 3 /* what the worker finds open besides 0, 1 and 2 */
#define DT3_FD_NET 4

typedef struct { /* to the worker of a server: news about contact i */
    uint8_t revoked, i, nip;
    dt3_addr_t ip[DT3_MAX_ADDR];
} dt3_tell_t;

/* --- in the program --- */
typedef struct {
    const dt3_job_t *J;
    dt3_out_t *O;
    int ctl, text;
    dt3_progress_t bar;
    char line[1024]; /* what it prints, a line at a time */
    size_t len;
    bool err; /* that line belongs on stderr */
    bool line_start;
    dt3_bucket_t logs;
    uint8_t ids[2 * MAX_CONTACTS][16]; /* DT3_M_SEEN may be about these */
    int nids;
    dt3_names_t *names;
    uint32_t gen;
    bool told[MAX_CONTACTS];
    bool ready, refused, done;
} dt3_host_t;

static atomic_int g_dt3_worker_pid;                /* 0 = none */
static uint64_t g_dt3_worker_grace = 5000000000ULL; /* to end by itself after Ctrl-C */

/* Start the worker with one end of the socket pair, the UDP socket (net,
 * or -1) and a pipe for what it prints, and no other open file.  Between
 * fork and exec only system calls: the desktop app has other threads. */
static pid_t dt3_worker_start(int net, int *ctl, int *text)
{
    int sp[2] = { -1, -1 }, pp[2] = { -1, -1 }, nul = open("/dev/null", O_RDWR | O_CLOEXEC);
    pid_t pid = -1, me = getpid();
    struct rlimit rl = { 0, 0 };
    (void)getrlimit(RLIMIT_NOFILE, &rl);
    const int top = rl.rlim_cur < 65536 ? (int)rl.rlim_cur : 65536;
    if (nul >= 0 && socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) == 0 && pipe2(pp, O_CLOEXEC) == 0) {
        fflush(stdout);
        fflush(stderr);
        pid = fork();
    }
    if (pid == 0) {
        static char *const av[] = { (char *)"delta-t", (char *)"--worker", NULL };
        sigset_t all;
        sigfillset(&all);
        sigprocmask(SIG_SETMASK, &all, NULL); /* until it has its handlers */
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        if (getppid() != me) _exit(127);
        const int in = fcntl(nul, F_DUPFD, 16), out = fcntl(pp[1], F_DUPFD, 16), c = fcntl(sp[1], F_DUPFD, 16);
        const int u = net >= 0 ? fcntl(net, F_DUPFD, 16) : -1;
        if (in < 0 || out < 0 || c < 0 || (net >= 0 && u < 0)) _exit(127);
        if (dup2(in, 0) < 0 || dup2(out, 1) < 0 || dup2(out, 2) < 0 || dup2(c, DT3_FD_CTL) < 0) _exit(127);
        if (u >= 0 && dup2(u, DT3_FD_NET) < 0) _exit(127);
        const int from = u >= 0 ? DT3_FD_NET + 1 : DT3_FD_NET;
        if (syscall(__NR_close_range, from, ~0U, 0) != 0)
            for (int fd = from; fd < top; fd++) close(fd);
        execv("/proc/self/exe", av);
        _exit(127);
    }
    if (nul >= 0) close(nul);
    if (sp[1] >= 0) close(sp[1]);
    if (pp[1] >= 0) close(pp[1]);
    if (pid < 0) {
        if (sp[0] >= 0) close(sp[0]);
        if (pp[0] >= 0) close(pp[0]);
        return -1;
    }
    (void)fcntl(pp[0], F_SETFL, O_NONBLOCK);
    *ctl = sp[0];
    *text = pp[0];
    return pid;
}

#define DT3_CTL_PART 16384u /* a job is larger than one message may be */

static bool dt3_job_send(int ctl, const dt3_job_t *J)
{
    const uint8_t *p = (const uint8_t *)J;
    for (size_t at = 0; at < sizeof(*J);) {
        size_t n = sizeof(*J) - at < DT3_CTL_PART ? sizeof(*J) - at : DT3_CTL_PART;
        ssize_t r = send(ctl, p + at, n, MSG_NOSIGNAL);
        if (r < 0 && errno == EINTR) continue;
        if (r != (ssize_t)n) return false;
        at += n;
    }
    return true;
}

/* A line of the worker's, as far as it is harmless: readable characters
 * and Delta-T's own colours.  Errors go to stderr, as when it was one
 * process; the lines indented under one go with it. */
static void dt3_text_line(dt3_host_t *H, bool end)
{
    static const char *const colour[] = { C_BOLD, C_UNDER, C_GREY, C_RED, C_GREEN, C_YELLOW, C_BLUE, C_CYAN, C_RESET };
    static const char *const err[] = { "delta-t:", "warning:" };
    const char *p = H->line;
    size_t n = H->len, in = strspn(p, " ");
    char plain[sizeof(H->line)];
    size_t j = 0;
    for (size_t i = in; i < n; i++) { /* without colours, to tell what it is */
        if (p[i] == '\033') i += strcspn(p + i, "m");
        else plain[j++] = p[i];
    }
    plain[j] = '\0';
    bool is_err = H->err && in >= 9;
    for (size_t i = 0; i < sizeof(err) / sizeof(err[0]); i++)
        is_err |= strncmp(plain, err[i], strlen(err[i])) == 0;
    H->err = is_err;
    const char *say = in == 0 && H->line_start && !strncmp(plain, "delta-t: ", 9) ? strstr(plain, ": warning: ") : NULL;
    if (g_dt_json && say) {
        char where[40];
        snprintf(where, sizeof(where), "%.*s", (int)(say - plain - 9 < 39 ? say - plain - 9 : 39), plain + 9);
        dt_event("warning", "s:where", where, "s:message", say + 11, NULL);
    }
    FILE *f = is_err ? stderr : stdout;
    const bool colours = is_err ? g_ui_err_colour : g_ui_colour;
    if (H->line_start && atomic_exchange(&g_ui_bar, false)) putchar('\n');
    H->line_start = end;
    if (is_err) fflush(stdout);
    if (g_dt3_gui) putc(DT3_TEXT_MARK, f);
    for (size_t i = 0; i < n;) {
        size_t k = 0, l = 0;
        const size_t nk = sizeof(colour) / sizeof(colour[0]);
        if (p[i] == '\033') {
            for (; k < nk; k++)
                if ((l = strlen(colour[k])) <= n - i && memcmp(p + i, colour[k], l) == 0) break;
            if (k < nk && colours) fwrite(p + i, 1, l, f);
            i += k < nk ? l : 1;
            continue;
        }
        uint32_t cp = 0;
        l = dt3_utf8_next((const uint8_t *)p + i, n - i, &cp);
        if (l == 0 || dt3_cp_unsafe(cp)) putc('_', f);
        else fwrite(p + i, 1, l, f);
        i += l ? l : 1;
    }
    if (end) putc('\n', f);
    fflush(f);
    H->len = 0;
}

static void dt3_text_take(dt3_host_t *H, const char *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (H->len + 1 == sizeof(H->line)) dt3_text_line(H, false);
        if (p[i] != '\n') H->line[H->len++] = p[i] ? p[i] : ' ';
        H->line[H->len] = '\0';
        if (p[i] == '\n') dt3_text_line(H, true);
    }
}

static void dt3_text_read(dt3_host_t *H)
{
    char b[4096];
    for (int i = 0; i < 64 && H->text >= 0; i++) {
        ssize_t n = read(H->text, b, sizeof(b));
        if (n > 0) dt3_text_take(H, b, (size_t)n);
        else if (n == 0) close(H->text), H->text = -1;
        else if (errno != EINTR) return;
    }
}

/* Is path something directly inside the folder the session saves into? */
static bool dt3_saved_ok(const dt3_job_t *J, const char *path)
{
    const char *base = strrchr(path, '/'), *dir = J->rw[0];
    size_t dl = strlen(dir), pl = base ? (size_t)(base - path) : 0;
    while (dl > 0 && dir[dl - 1] == '/') dl--;
    while (pl > 0 && path[pl - 1] == '/') pl--;
    if (J->s.is_sender || !dir[0]) return false;
    if (base ? pl != dl || memcmp(path, dir, dl) != 0 : strcmp(dir, ".") != 0) return false;
    base = base ? base + 1 : path;
    char clean[1024];
    dt3_clean_utf8((const uint8_t *)base, strlen(base), clean, sizeof(clean));
    return base[0] && !strcmp(clean, base) && strcmp(base, ".") != 0 && strcmp(base, "..") != 0;
}

static bool dt3_pair_ok(const dt3_job_t *J, const dt3_msg_t *m)
{
    for (int i = 0; i < 15; i++)
        if (i == 4 || i == 9 ? m->what[i] != ' ' : i == 14 ? m->what[i] != '\0' : !isdigit((unsigned char)m->what[i]))
            return false;
    return m->port != 0 && !sodium_is_zero(m->id, 32) && !sodium_is_zero(m->secret, 32) &&
           memcmp(m->id, J->my_pk, 32) != 0;
}

/* One message from the worker.  false: not one a worker sends, so it is no
 * longer Delta-T that is talking. */
static bool dt3_host_msg(dt3_host_t *H, const dt3_msg_t *msg, size_t size)
{
    const dt3_job_t *J = H->J;
    dt3_msg_t m;
    if (size != sizeof(m)) return false;
    m = *msg;
    m.what[sizeof(m.what) - 1] = m.name[sizeof(m.name) - 1] = '\0';
    m.text[sizeof(m.text) - 1] = m.path[sizeof(m.path) - 1] = '\0';
    if ((m.type == DT3_M_READY) == H->ready || H->done) return false; /* once, and first */
    if (m.rc > 0 || m.rc < MPCP_ERR_MIDDLE) return false;
    if (m.addr.sin6_family != AF_INET6 && m.addr.sin6_family != 0) return false;
    const dt3_addr_t *addr = m.addr.sin6_family ? &m.addr : NULL;
    char text[sizeof(m.text)];
    dt3_log_clean(m.text, text, sizeof(text));
    const mpcp_contact_t *who = NULL;
    for (int i = 0; m.has_id && i < J->n; i++)
        if (memcmp(m.id, J->list[i].pk, 32) == 0) who = &J->list[i];
    switch (m.type) {
    case DT3_M_READY:
        H->ready = true;
        H->refused = m.rc != MPCP_OK;
        if (H->refused) (void)DT3_ERR(m.rc, "the session could not be sandboxed, so it was not started: %s", text);
        else if (!m.flag) dt3_warn_open(text);
        return true;
    case DT3_M_PROGRESS:
        if (m.mark & 1) H->bar = (dt3_progress_t){ .start_ns = mpcp_now_ns(), .tty = H->bar.tty };
        dt3_progress(&H->bar, m.flag ? "Sending" : "Receiving", m.a > m.b ? m.b : m.a, m.b, (m.mark & 2) != 0);
        return true;
    case DT3_M_LOG: {
        static const char *const known[] = { "SEND", "RECV", "TAMPER", "REJECT" };
        size_t k = 0;
        while (k < 4 && strcmp(m.what, known[k]) != 0) k++;
        if (k == 4 || (m.has_id && !who)) return false;
        dt3_xfer_t x;
        memset(&x, 0, sizeof(x));
        snprintf(x.name, sizeof(x.name), "%s", m.name);
        x.size = m.a;
        memcpy(x.hash, m.hash, 32);
        const char *peer = who ? who->alias : k < 3 && J->label[0] ? J->label : "-";
        if (dt3_bucket_take(&H->logs, 20, mpcp_now_ns())) /* no session has that many */
            dt3_log(&J->cfg, known[k], peer, addr, who ? who->pk : NULL, &x, m.rc, text);
        return true;
    }
    case DT3_M_CANARY:
        if (dt3_bucket_take(&H->logs, 20, mpcp_now_ns())) dt3_canary(&J->cfg, text);
        return true;
    case DT3_M_SEEN:
        for (int i = 0; i < H->nids; i++)
            if (memcmp(m.id, H->ids[i], 16) == 0) {
                (void)dt3_seen_newer(m.id, m.a, true);
                return true;
            }
        return false;
    case DT3_M_DONE:
        if (J->kind == DT3_JOB_PAIR && m.rc == MPCP_OK && !dt3_pair_ok(J, &m)) return false;
        H->done = true;
        H->O->rc = m.rc;
        if (m.rc != MPCP_OK) { /* its reason, for the log and the exit status here */
            memset(&g_cause, 0, sizeof(g_cause));
            snprintf(g_cause.text, sizeof(g_cause.text), "%s", m.text);
            snprintf(g_cause.hint, sizeof(g_cause.hint), "%.399s", m.path);
            dt_printable(g_cause.text, false);
            dt_printable(g_cause.hint, true);
            g_cause.rc = m.rc;
            g_cause.err = m.a < 4096 ? (int)m.a : 0;
            g_cause.line = m.b < 1000000 ? (int)m.b : 0;
            g_cause.ex = m.mark;
        }
        H->O->nothing = m.flag != 0;
        if (addr) H->O->peer = m.addr;
        if (J->kind == DT3_JOB_SESSION && m.rc == MPCP_OK && dt3_saved_ok(J, m.path))
            snprintf(H->O->saved, sizeof(H->O->saved), "%s", m.path);
        if (J->kind == DT3_JOB_PAIR && m.rc == MPCP_OK) {
            memcpy(H->O->pair.pk, m.id, 32);
            memcpy(H->O->pair.secret, m.secret, 32);
            memcpy(H->O->pair.code, m.what, sizeof(H->O->pair.code));
            H->O->pair.port = m.port;
        }
        if (J->fault == DT3_FAULT_PROBE) g_dt3_probe = m.a;
        sodium_memzero(&m, sizeof(m));
        return true;
    default: return false;
    }
}

/* Everything the worker sent up to now, in its order. */
static bool dt3_host_read(dt3_host_t *H)
{
    dt3_msg_t m;
    bool ok = true;
    dt3_text_read(H);
    for (int i = 0; ok && i < 256 && H->ctl >= 0; i++) {
        ssize_t n = recv(H->ctl, &m, sizeof(m), MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) break;
        if (n <= 0) {
            close(H->ctl);
            H->ctl = -1;
            break;
        }
        dt3_text_read(H);
        ok = dt3_host_msg(H, &m, (size_t)n);
    }
    sodium_memzero(&m, sizeof(m));
    return ok;
}

/* A server's worker does not look up names or read the contacts file: it
 * is told.  What does not fit now is sent next time. */
static void dt3_host_tell(dt3_host_t *H, const dt3_side_t *side)
{
    dt3_names_t *N = H->names;
    if (!N || H->ctl < 0) return;
    dt3_tell_t t[MAX_CONTACTS];
    memset(t, 0, sizeof(t));
    pthread_mutex_lock(&N->mu);
    uint32_t gen = N->gen;
    for (int i = 0; i < N->n; i++) {
        t[i].i = (uint8_t)i;
        t[i].nip = (uint8_t)N->e[i].nip;
        memcpy(t[i].ip, N->e[i].ip, sizeof(t[i].ip));
    }
    pthread_mutex_unlock(&N->mu);
    bool ok = true;
    if (gen != H->gen) {
        for (int i = 0; i < H->J->n; i++)
            ok = ok && send(H->ctl, &t[i], sizeof(t[i]), MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)sizeof(t[i]);
        if (ok) H->gen = gen;
    }
    for (int i = 0; ok && side && side->watch && i < H->J->n; i++) {
        if (H->told[i] || !atomic_load(&side->watch->revoked[i])) continue;
        t[i].revoked = 1;
        ok = send(H->ctl, &t[i], sizeof(t[i]), MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)sizeof(t[i]);
        H->told[i] = ok;
    }
}

/* Run J in a worker, and serve it until it ends.  Whatever becomes of it,
 * this returns: the caller then closes the firewall and the router. */
static void dt3_host_run(dt3_job_t *J, dt3_link_t *L, const dt3_side_t *side, dt3_out_t *O)
{
    dt3_host_t *H = calloc(1, sizeof(*H));
    O->rc = DT3_SYS(MPCP_ERR_ALLOC, "start the session process");
    if (!H) return;
    H->J = J;
    H->O = O;
    H->ctl = H->text = -1;
    H->line_start = true;
    H->bar.tty = isatty(STDOUT_FILENO);
    J->s.path = J->s.peer_label = NULL; /* the worker sets its own; ours are none of its business */
    J->s.contact = NULL;
    memset(J->s.cands, 0, sizeof(J->s.cands));
    if (J->kind == DT3_JOB_SERVER) {
        mpcp_contact_t *list[MAX_CONTACTS];
        for (int i = 0; i < J->n; i++) list[i] = &J->list[i];
        if (!(H->names = dt3_names_new(list, J->n, true))) {
            free(H);
            return;
        }
    } else {
        J->link = *L;
        J->link.cfg = NULL;
        J->link.sec = NULL;
        J->sec = *L->sec;
    }
    for (int role = DT3_ROLE_SENDER; role <= DT3_ROLE_RECEIVER; role++) {
        if (J->kind == DT3_JOB_SERVER)
            for (int i = 0; i < J->n; i++) dt3_seen_id(J->list[i].secret, (uint8_t)role, H->ids[H->nids++]);
        else if (L->ncand)
            for (int i = 0; i < L->ncand; i++) dt3_seen_id(L->sec->cand_k[i], (uint8_t)role, H->ids[H->nids++]);
        else dt3_seen_id(L->sec->k_link, (uint8_t)role, H->ids[H->nids++]);
    }
    O->rc = MPCP_ERR_CONFINE;
    pid_t pid = dt3_worker_start(L ? L->fd : -1, &H->ctl, &H->text);
    int st = 0, why = errno;
    bool bad = false, killed = false;
    if (pid > 0) {
        atomic_store(&g_dt3_worker_pid, (int)pid);
        if (dt3_job_send(H->ctl, J)) dt3_host_tell(H, side);
        if (L) sodium_memzero(L->sec, sizeof(*L->sec)); /* the worker's alone from here on */
        sodium_memzero(&J->sec, sizeof(J->sec));
        dt3_side_start(side);
    }
    uint64_t asked = 0, over = 0; /* when it was told to stop, when it was finished */
    for (bool gone = pid <= 0; !gone;) {
        struct pollfd p[2] = { { .fd = H->text, .events = POLLIN }, { .fd = H->ctl, .events = POLLIN } };
        (void)poll(p, 2, over ? 5 : 100);
        pid_t w = waitpid(pid, &st, WNOHANG);
        gone = w == pid || (w < 0 && errno == ECHILD && H->ctl < 0);
        bad = bad || !dt3_host_read(H);
        dt3_host_tell(H, side);
        uint64_t now = mpcp_now_ns();
        if (!over && (H->done || H->refused || H->ctl < 0)) over = now;
        if (gone) break;
        if (g_dt3_interrupted && !asked) { /* the terminal's Ctrl-C reached it too; a kill or the app's Cancel did not */
            kill(pid, SIGINT);
            asked = now;
        }
        if (!killed && (bad || (over && now - over > 2000000000ULL) || (asked && now - asked > g_dt3_worker_grace))) {
            kill(pid, SIGKILL);
            killed = true;
        }
    }
    atomic_store(&g_dt3_worker_pid, 0);
    if (pid > 0) dt3_side_stop(side);
    if (H->len) dt3_text_line(H, true);
    if (g_ui_colour) fputs(C_RESET, stdout);
    if (H->ctl >= 0) close(H->ctl);
    if (H->text >= 0) close(H->text);
    if (H->names) dt3_names_put(H->names);
    if (bad) {
        O->rc = dt3_as(DT_EX_TAMPER, DT3_ERR(MPCP_ERR_PROTO, "the session process sent something Delta-T never sends, and was stopped"));
        dt3_hint("do not trust what it saved, and please report this");
        O->said = true;
    } else if (!H->ready) {
        errno = pid < 0 ? why : 0;
        O->rc = DT3_SYS(MPCP_ERR_CONFINE, "the session process could not be started, so nothing was read from the network");
        O->said = !g_dt3_interrupted;
    } else if (H->refused) {
        O->said = true;
    } else if (!H->done) {
        O->said = !g_dt3_interrupted;
        if (WIFSIGNALED(st) && !g_dt3_interrupted)
            O->rc = dt3_as(DT_EX_SOFTWARE, DT3_ERR(MPCP_ERR_IO, "the session process was killed by signal %d", WTERMSIG(st)));
        else if (!g_dt3_interrupted)
            O->rc = dt3_as(DT_EX_SOFTWARE, DT3_ERR(MPCP_ERR_IO, "the session process ended unexpectedly, status %d", WEXITSTATUS(st)));
        else O->rc = dt3_stopped();
        if (g_dt3_interrupted) printf(J->kind == DT3_JOB_PAIR ? "" : "\n  Stopped.\n"); /* pairing says it itself */
    }
    if (O->said) mpcp_perror("session", O->rc);
    fflush(stdout);
    free(H);
}

/* --- in the worker --- */
typedef struct {
    dt3_names_t *names; /* server: NULL otherwise */
    atomic_uchar revoked[MAX_CONTACTS];
} dt3_ear_t;

static bool dt3_worker_hear(dt3_ear_t *E)
{
    dt3_tell_t t;
    ssize_t n;
    while ((n = recv(g_dt3_ctl, &t, sizeof(t), 0)) < 0 && errno == EINTR) {}
    if (n != (ssize_t)sizeof(t) || !E->names || t.i >= E->names->n || t.nip > DT3_MAX_ADDR) return false;
    if (t.revoked) {
        atomic_store(&E->revoked[t.i], 1);
        return true;
    }
    pthread_mutex_lock(&E->names->mu);
    memcpy(E->names->e[t.i].ip, t.ip, sizeof(t.ip));
    E->names->e[t.i].nip = t.nip;
    E->names->gen++;
    pthread_mutex_unlock(&E->names->mu);
    return true;
}

static void *dt3_worker_ear(void *arg)
{
    while (dt3_worker_hear(arg)) {}
    _exit(1); /* the program is gone */
}

/* Tests: what can this process still open?  Bits 1, 2, 4: read contacts,
 * identity key, settings.  8, 16, 32: change them.  64, 128: write the log,
 * read system files.  256: create a file where it saves. */
static uint64_t dt3_worker_probe(const dt3_job_t *J)
{
    char p[5][PATH_MAX + 8];
    contacts_path(p[0], sizeof(p[0]));
    snprintf(p[1], sizeof(p[1]), "%s/mpcp_ed25519.sk", J->cfg.auth_keydir);
    mpcp_config_path(p[2], sizeof(p[2]));
    snprintf(p[3], sizeof(p[3]), "%s", J->cfg.log_file);
    snprintf(p[4], sizeof(p[4]), "%s/probe", J->rw[0]);
    uint64_t bits = 0;
    for (int i = 0; i < 9; i++) {
        const char *f = i < 6 ? p[i % 3] : i == 6 ? p[3] : i == 7 ? "/etc/passwd" : p[4];
        int fd = open(f, (i < 3 || i == 7 ? O_RDONLY : O_WRONLY) | (i == 8 ? O_CREAT : 0) | O_CLOEXEC, 0600);
        if (fd >= 0) bits |= 1u << i, close(fd);
    }
    (void)unlink(p[4]);
    return bits;
}

static int dt3_worker_main(void)
{
    int type = 0;
    socklen_t tl = sizeof(type);
    if (getsockopt(DT3_FD_CTL, SOL_SOCKET, SO_TYPE, &type, &tl) != 0 || type != SOCK_SEQPACKET) {
        dt_say("--worker", false, "this is how Delta-T starts itself");
        return DT_EX_USAGE;
    }
    dt3_sigsave_t old;
    sigset_t none;
    dt3_sigint_install(&old);
    (void)signal(SIGPIPE, SIG_IGN);
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
    setvbuf(stdout, NULL, _IOLBF, 0);
    g_noninteractive = true;
    dt3_job_t *J = sodium_malloc(sizeof(*J));
    if (!J) return 1;
    for (size_t at = 0; at < sizeof(*J);) {
        size_t n = sizeof(*J) - at < DT3_CTL_PART ? sizeof(*J) - at : DT3_CTL_PART;
        ssize_t r = recv(DT3_FD_CTL, (uint8_t *)J + at, n, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r != (ssize_t)n) return 1;
        at += n;
    }
    if (J->size != sizeof(*J) || J->n < 0 || J->n > MAX_CONTACTS) return 1;
    dt3_job_fix(J);
    g_ui_colour = g_ui_err_colour = J->colour;
    g_dt3_ctl = DT3_FD_CTL;

    dt3_reach_t R;
    memset(&R, 0, sizeof(R));
    for (size_t i = 0; i < sizeof(J->rw) / sizeof(J->rw[0]); i++) R.rw[i] = J->rw[i];
    R.ro[0] = J->ro;
    dt3_msg_t m = { .type = DT3_M_READY };
    int c = dt3_confine(&R, J->fault == DT3_FAULT_NO_LANDLOCK, J->fault == DT3_FAULT_ENTER, m.text, sizeof(m.text));
    m.flag = c > 0;
    m.rc = c < 0 ? MPCP_ERR_CONFINE : MPCP_OK;
    dt3_report(&m, true);
    if (c < 0) _exit(1);

    pthread_mutex_lock(&g_dt3_seen_mu);
    memcpy(g_dt3_seen, J->seen, sizeof(J->seen));
    g_dt3_nseen = J->nseen;
    pthread_mutex_unlock(&g_dt3_seen_mu);
    static dt3_ear_t ear;
    mpcp_contact_t *list[MAX_CONTACTS];
    for (int i = 0; i < J->n; i++) list[i] = &J->list[i];
    dt3_link_t L;
    memset(&L, 0, sizeof(L));
    L.fd = -1;
    dt3_out_t O;
    memset(&O, 0, sizeof(O));
    O.rc = DT3_ERR(MPCP_ERR_ALLOC, "no memory for the session");
    bool ok;
    if (J->kind == DT3_JOB_SERVER) {
        g_dt3_own_sk = J->sec.ed_sk;
        ear.names = dt3_names_new(list, J->n, false);
        ok = ear.names != NULL;
        for (int i = 0; ok && i < J->n; i++) ok = dt3_worker_hear(&ear); /* where they are now */
    } else {
        L = J->link;
        L.fd = DT3_FD_NET;
        L.cfg = &J->cfg;
        ok = (L.sec = sodium_malloc(sizeof(*L.sec))) != NULL;
        if (ok) *L.sec = J->sec;
        sodium_memzero(&J->sec, sizeof(J->sec));
    }
    pthread_t th;
    ok = ok && pthread_create(&th, NULL, dt3_worker_ear, &ear) == 0;
    if (J->fault == DT3_FAULT_DEAF) {
        sigaddset(&none, SIGINT);
        pthread_sigmask(SIG_BLOCK, &none, NULL);
        for (;;) pause();
    }
    m = (dt3_msg_t){ .type = DT3_M_DONE };
    if (ok && J->fault == DT3_FAULT_PROBE) {
        m.a = dt3_worker_probe(J);
        O.rc = MPCP_OK;
    } else if (ok) {
        dt3_server_t sv = { &J->cfg, list, J->n, ear.revoked, ear.names };
        dt3_job_do(J, &L, &sv, &O);
    }
    dt3_link_close(&L);
    m.rc = O.rc;
    m.flag = O.nothing;
    if (O.rc != MPCP_OK) {
        const dt3_cause_t c = dt3_cause(O.rc);
        snprintf(m.text, sizeof(m.text), "%.255s", c.text);
        m.a = (uint64_t)c.err;
        m.b = (uint64_t)c.line;
        m.mark = (uint8_t)c.ex;
    }
    if (O.peer.sin6_family == AF_INET6) m.addr = O.peer;
    snprintf(m.path, sizeof(m.path), "%s", O.rc != MPCP_OK ? dt3_cause(O.rc).hint : O.saved);
    memcpy(m.id, O.pair.pk, 32);
    memcpy(m.secret, O.pair.secret, 32);
    memcpy(m.what, O.pair.code, sizeof(O.pair.code));
    m.port = O.pair.port;
    dt3_report(&m, true);
    sodium_memzero(&m, sizeof(m));
    sodium_memzero(&O, sizeof(O));
    sodium_free(J);
    fflush(stdout);
    _exit(0);
}

/* A folder that holds Delta-T's own files leaves them, and whatever else
 * is in it, within the session's reach. */
static void dt3_reach_check(const dt3_job_t *J)
{
    char own[2][PATH_MAX] = { { 0 } }, home[PATH_MAX] = { 0 }, dir[PATH_MAX], p[600];
    contacts_path(p, sizeof(p));
    *strrchr(p, '/') = '\0';
    if (!realpath(p, own[0])) own[0][0] = '\0';
    if (!realpath(J->cfg.auth_keydir, own[1])) own[1][0] = '\0';
    const char *h = getenv("HOME");
    if (!h || !realpath(h, home)) home[0] = '\0';
    for (size_t i = 0; i <= sizeof(J->rw) / sizeof(J->rw[0]); i++) {
        const char *want = i ? J->rw[i - 1] : J->ro;
        if (!want[0] || !realpath(want, dir)) continue;
        size_t l = strlen(dir);
        if (l == 1) l = 0; /* "/" */
        bool in = false;
        for (int k = 0; k < 2; k++) in |= own[k][0] && strncmp(own[k], dir, l) == 0 && (own[k][l] == '/' || !own[k][l]);
        if (!in) continue;
        bool all = !strcmp(dir, home);
        char t[PATH_MAX + 100];
        snprintf(t, sizeof(t), "the sandbox covers %s%s, with Delta-T's own keys and contacts in it.",
                 all ? "your whole home folder" : "all of ", all ? "" : dir);
        if (g_dt3_warn_hook) g_dt3_warn_hook(t);
        dt_warnx("session", "%s\n%s", t,
                 i ? "Receive into a folder of its own to keep them out of the session's reach."
                   : "They are part of what you send.");
    }
}
#endif

/* Run J: L is its link (a server makes its own), side what goes on beside
 * it.  Linux: in a worker.  Elsewhere here, as there is no sandbox. */
static void dt3_job_run(dt3_job_t *J, dt3_link_t *L, const dt3_side_t *side, dt3_out_t *O)
{
    memset(O, 0, sizeof(*O));
    dt_event("ready", "d:port", (int)(L ? L->local_port : J->cfg.port_base), NULL);
#ifdef __linux__
    dt3_reach_check(J);
    dt3_host_run(J, L, side, O);
#else
    dt3_warn_open("this system has no Landlock (Linux 5.19 and later have it)");
    dt3_job_fix(J);
    mpcp_contact_t *list[MAX_CONTACTS];
    for (int i = 0; i < J->n; i++) list[i] = &J->list[i];
    dt3_server_t sv = { &J->cfg, list, J->n, side && side->watch ? side->watch->revoked : NULL, NULL };
    dt3_side_start(side);
    dt3_job_do(J, L, &sv, O);
    dt3_side_stop(side);
#endif
}

/* Pairing on loopback, with another device or with someone in between. */
typedef struct {
    dt3_link_t L;
    uint8_t pk[32];
    dt3_pairing_t P;
    int rc;
    double took;
} ut_pair_t;

static void *ut_pair_thread(void *arg)
{
    ut_pair_t *u = arg;
    uint64_t t0 = mpcp_now_ns();
    u->rc = dt3_pair_session(&u->L, 10, u->pk, 10000, &u->P);
    u->took = (double)(mpcp_now_ns() - t0) / 1e9;
    return NULL;
}

/* A device that waits, and a link that dials it. */
static bool ut_pair_open(const mpcp_config_t *cfg, ut_pair_t *u, dt3_link_t *M)
{
    memset(u, 0, sizeof(*u));
    randombytes_buf(u->pk, 32);
    if (dt3_link_open(&u->L, cfg, false, 0) != MPCP_OK) return false;
    if (dt3_link_open(M, cfg, true, 0) != MPCP_OK) {
        dt3_link_close(&u->L);
        return false;
    }
    dt3_lo_addr(&M->peer, u->L.local_port, false);
    M->peer_known = true;
    M->pairing = true;
    return true;
}

/* What the device sends within ms: 1 = its commitment, 2 = its values. */
static int ut_pair_hear(dt3_link_t *M, uint32_t ms)
{
    int got = 0;
    for (uint64_t t0 = mpcp_now_ns(); mpcp_now_ns() - t0 < ms * 1000000ULL;) {
        dt3_pkt_t pk;
        if (dt3_rx(M, 20000000ULL, &pk) != 1) continue;
        got |= pk.type == DT3_T_PAIR_COMMIT ? 1 : pk.type == DT3_T_PAIR_REVEAL ? 2 : 0;
    }
    return got;
}

static void ut_pairing(void)
{
    mpcp_config_t cfg;
    mpcp_config_defaults(&cfg);
    snprintf(cfg.psk, sizeof(cfg.psk), "pairing-coral-tandem-velvet-orbit-atlas-drum-ember");
    cfg.psk_len = strlen(cfg.psk);
    static ut_pair_t a, b;
    static dt3_link_t M;
    pthread_t ta, tb;
    char last[sizeof(a.P.code)] = "";
    for (int lossy = 0; lossy < 2; lossy++) {
        if (!ut_pair_open(&cfg, &a, &b.L)) {
            UT("pairing: links", false);
            return;
        }
        randombytes_buf(b.pk, 32);
        a.L.loss_ppm = b.L.loss_ppm = lossy ? 200000u : 0u;
        pthread_create(&ta, NULL, ut_pair_thread, &a);
        pthread_create(&tb, NULL, ut_pair_thread, &b);
        pthread_join(ta, NULL);
        pthread_join(tb, NULL);
        dt3_link_close(&a.L);
        dt3_link_close(&b.L);
        bool ok = a.rc == MPCP_OK && b.rc == MPCP_OK && !strcmp(a.P.code, b.P.code) && strcmp(a.P.code, last) != 0 &&
                  memcmp(a.P.secret, b.P.secret, 32) == 0 && memcmp(a.P.pk, b.pk, 32) == 0 &&
                  memcmp(b.P.pk, a.pk, 32) == 0;
        UT(lossy ? "pairing: works with a fifth of the packets lost" : "pairing: both sides get the same code and secret",
           ok);
        snprintf(last, sizeof(last), "%s", a.P.code);
    }

    /* someone in between: 0 = other values than committed to, 1 = a second
     * commitment, 2 = values before the commitment, then by the rules */
    for (int how = 0; how < 3; how++) {
        if (!ut_pair_open(&cfg, &a, &M)) {
            UT("pairing: links", false);
            return;
        }
        uint8_t v[DT3_PAIR_VALUES + 1], c[32];
        randombytes_buf(v, sizeof(v));
        v[DT3_PAIR_VALUES] = 1;
        pthread_create(&ta, NULL, ut_pair_thread, &a);
        bool ok = dt3_handshake(&M, 10) == MPCP_OK;
        M.locked = true;
        dt3_pair_commit(c, &M, DT3_ROLE_SENDER, v);
        if (how == 0) {
            int early = ut_pair_hear(&M, 600);
            (void)dt3_send(&M, DT3_T_PAIR_COMMIT, 0, 0, c, sizeof(c));
            int late = ut_pair_hear(&M, 300);
            UT("pairing: shows its values only to a side that has committed", ok && early == 1 && (late & 2));
            v[32] ^= 1u;
            (void)dt3_send(&M, DT3_T_PAIR_REVEAL, 0, 0, v, sizeof(v));
        } else if (how == 1) {
            (void)dt3_send(&M, DT3_T_PAIR_COMMIT, 0, 0, c, sizeof(c));
            c[0] ^= 1u;
            (void)dt3_send(&M, DT3_T_PAIR_COMMIT, 0, 0, c, sizeof(c));
        } else {
            (void)dt3_send(&M, DT3_T_PAIR_REVEAL, 0, 0, v, sizeof(v));
            (void)ut_pair_hear(&M, 100);
            (void)dt3_send(&M, DT3_T_PAIR_COMMIT, 0, 0, c, sizeof(c));
            (void)dt3_send(&M, DT3_T_PAIR_REVEAL, 0, 0, v, sizeof(v));
        }
        pthread_join(ta, NULL);
        if (how < 2) {
            UT(how ? "pairing: a second commitment ends it" : "pairing: values other than those committed to end it",
               ok && a.rc == MPCP_ERR_MIDDLE && !a.P.code[0] && a.took < 5.0);
        } else UT("pairing: values that overtake their commitment are waited for", ok && a.rc == MPCP_OK);
        dt3_link_close(&a.L);
        dt3_link_close(&M);
    }

    /* a device from before: its HELLO carries the version of transfers */
    for (int waits = 0; waits < 2; waits++) {
        if (!ut_pair_open(&cfg, &a, &M)) {
            UT("pairing: links", false);
            return;
        }
        M.pairing = false;
        if (waits) {
            dt3_lo_addr(&a.L.peer, M.local_port, false);
            a.L.peer_known = true;
            M.peer_known = false;
        }
        pthread_create(&ta, NULL, ut_pair_thread, &a);
        if (!waits) dt3_send_hello(&M);
        dt3_pkt_t pk;
        for (int i = 0; i < 60; i++) (void)dt3_rx(&M, 50000000ULL, &pk);
        pthread_join(ta, NULL);
        UT(waits ? "pairing: an older version that only waits is noticed" : "pairing: an older version is refused at once, and told",
           a.rc == MPCP_ERR_VERSION && a.took < 3.0 && M.ver_clash && !M.confirmed);
        dt3_link_close(&a.L);
        dt3_link_close(&M);
    }
}

#ifndef _WIN32
/* A server on loopback, and contacts that behave well or badly. */
static atomic_int g_ut_dns; /* what the fake name server answers: 127.0.0.<n>, 0 = nothing */

static int ut_lookup(const char *host, uint16_t port, dt3_addr_t *out, int max)
{
    (void)host;
    int v = atomic_load(&g_ut_dns);
    if (v == 0 || max < 1) return 0;
    struct in_addr a;
    a.s_addr = htonl(0x7F000000u + (uint32_t)v);
    dt3_addr_v4(out, a, htons(port));
    return 1;
}

static void *ut_server_thread(void *arg)
{
    (void)dt3_server_loop(arg);
    return NULL;
}

typedef enum { UT_PUSH, UT_DECOYS, UT_HELLO_ONLY } ut_how_t;
typedef struct {
    const mpcp_config_t *cfg;
    mpcp_contact_t *to;
    const char *file;
    uint16_t port;
    ut_how_t how;
    uint32_t secs;
    double took;
    int rc;
} ut_client_t;

static void *ut_client(void *arg)
{
    ut_client_t *u = arg;
    dt3_link_t C;
    dt3_pkt_t pk;
    uint64_t t0 = mpcp_now_ns();
    if ((u->rc = dt3_link_socket(&C, u->cfg, true, 0)) != MPCP_OK) return NULL;
    u->rc = dt3_link_use_contacts(&C, &u->to, 1, false, false);
    dt3_lo_addr(&C.peer, u->port, false);
    C.peer_known = true;
    if (u->how == UT_HELLO_ONLY) { /* never shows that it saw an answer */
        while (mpcp_now_ns() - t0 < (uint64_t)u->secs * 1000000000ULL) {
            dt3_send_hello(&C);
            ui_sleep_ms(50);
        }
    } else if (u->rc == MPCP_OK) u->rc = dt3_handshake(&C, u->secs);
    if (u->rc == MPCP_OK && u->how == UT_PUSH) u->rc = dt3_send_file(&C, u->file, NULL);
    if (u->rc == MPCP_OK && u->how == UT_DECOYS) { /* announces a file, then sends only decoys */
        uint8_t meta[51] = { 0 };
        uint64_t off;
        dt3_put64(meta, 1000000);
        dt3_put16(meta + 48, 1);
        meta[50] = 'x';
        u->rc = dt3_meta_exchange(&C, meta, sizeof(meta), &off);
        while (u->rc == MPCP_OK && mpcp_now_ns() - t0 < (uint64_t)u->secs * 1000000000ULL) {
            dt3_send_ghost(&C);
            if (dt3_rx(&C, 20000000ULL, &pk) == 1 && pk.type == DT3_T_ABORT) u->rc = MPCP_ERR_ABORTED;
        }
    }
    dt3_link_close(&C);
    u->took = (double)(mpcp_now_ns() - t0) / 1e9;
    return NULL;
}

static int ut_push(ut_client_t u, uint32_t secs)
{
    u.how = UT_PUSH;
    u.secs = secs;
    (void)ut_client(&u);
    return u.rc;
}

/* Lines with word in the log. */
static int ut_log_count(const char *path, const char *word)
{
    char line[1024];
    int n = 0;
    FILE *f = fopen(path, "r");
    while (f && fgets(line, sizeof(line), f)) n += strstr(line, word) != NULL;
    if (f) fclose(f);
    return n;
}

static void ut_wait(int ms)
{
    for (; ms > 0; ms -= 100) ui_sleep_ms(100);
}

static void ut_server(void)
{
    char dir[512], kda[800], kdb[800], kdc[800], file[700];
    mpcp_contact_t ab, ba, cb, bc;
    uint8_t pc[32];
    if (dt3_tmpdir(dir, sizeof(dir), "utsv") != 0) {
        UT("server: temp dir", false);
        return;
    }
    snprintf(kdc, sizeof(kdc), "%s/keys_c", dir);
    if (dt3_test_pair(dir, kda, kdb, sizeof(kda), &ab, &ba) != 0 || mpcp_ed25519_keygen(kdc) != MPCP_OK ||
        mpcp_ed25519_load_pk(kdc, pc) != MPCP_OK) {
        UT("server: keys", false);
        return;
    }
    cb = ab; /* carol's view of the server, and the other way round */
    bc = ba;
    randombytes_buf(cb.secret, 32);
    memcpy(bc.secret, cb.secret, 32);
    memcpy(bc.pk, pc, 32);
    snprintf(bc.alias, sizeof(bc.alias), "carol");
    snprintf(file, sizeof(file), "%s/hello.txt", dir);
    dt3_put_text(file, "hello\n");
    mpcp_config_t ca, cc, cs;
    ut_cfg(&ca, "");
    ut_cfg(&cs, "");
    cc = ca;
    snprintf(ca.auth_keydir, sizeof(ca.auth_keydir), "%.500s", kda);
    snprintf(cs.auth_keydir, sizeof(cs.auth_keydir), "%.500s", kdb);
    snprintf(cc.auth_keydir, sizeof(cc.auth_keydir), "%.500s", kdc);
    snprintf(cs.server_dir, sizeof(cs.server_dir), "%.480s/srv", dir);
    snprintf(cs.log_file, sizeof(cs.log_file), "%.480s/log", dir);
    dt3_link_t probe;
    if (dt3_link_socket(&probe, &cs, false, 0) != MPCP_OK) {
        UT("server: port", false);
        return;
    }
    uint16_t port = cs.port_base = probe.local_port;
    dt3_link_close(&probe);
    ut_client_t alice = { .cfg = &ca, .to = &ab, .file = file, .port = port };
    ut_client_t carol = { .cfg = &cc, .to = &cb, .file = file, .port = port };
    ut_client_t bad;
    mpcp_contact_t *list[2] = { &ba, &bc };
    static atomic_uchar revoked[2];
    dt3_server_t sv = { &cs, list, 2, revoked, NULL };
    const uint64_t every = g_dt3_names_every, retry = g_dt3_names_retry, half = g_dt3_halfopen_ns;
    const uint64_t stall_ns = g_dt3_stall_ns;
    pthread_t th, tb;

    /* names: none resolves, later one does, then it changes, then fails */
    g_dt3_lookup = ut_lookup;
    g_dt3_names_every = g_dt3_names_retry = 200000000ULL;
    atomic_store(&g_ut_dns, 0);
    snprintf(ba.host, sizeof(ba.host), "alice.example");
    snprintf(bc.host, sizeof(bc.host), "carol.example");
    pthread_create(&th, NULL, ut_server_thread, &sv);
    ut_wait(300);
    bool ok = ut_push(alice, 1) != MPCP_OK; /* also: refused while waiting */
    int lines = ut_log_count(cs.log_file, "REJECT");
    UT("server: refused packets are logged while it waits, in one line", lines == 1);
    atomic_store(&g_ut_dns, 1);
    ut_wait(500);
    UT("server: goes on waiting when no name resolves, and serves once one does", ok && ut_push(alice, 3) == MPCP_OK);
    atomic_store(&g_ut_dns, 77);
    ut_wait(500);
    ok = ut_push(alice, 1) != MPCP_OK;
    atomic_store(&g_ut_dns, 1);
    ut_wait(500);
    UT("server: a contact's new address is picked up while waiting", ok && ut_push(alice, 3) == MPCP_OK);
    atomic_store(&g_ut_dns, 0);
    ut_wait(500);
    UT("server: the last good address is kept when DNS fails", ut_push(alice, 3) == MPCP_OK);

    /* a contact that only keeps the server busy */
    g_dt3_stall_ns = 1000000000ULL;
    bad = alice;
    bad.how = UT_DECOYS;
    bad.secs = 8;
    (void)ut_client(&bad);
    UT("server: decoys without data do not hold it", bad.rc == MPCP_ERR_ABORTED && bad.took < 5.0);
    UT("server: the next contact is served", ut_push(carol, 5) == MPCP_OK);
    g_dt3_stall_ns = stall_ns;
    g_dt3_halfopen_ns = 600000000ULL;
    bad.how = UT_HELLO_ONLY;
    bad.secs = 5;
    pthread_create(&tb, NULL, ut_client, &bad);
    ut_wait(200);
    ok = ut_push(carol, 4) == MPCP_OK;
    pthread_join(tb, NULL);
    g_dt3_halfopen_ns = half;
    UT("server: a contact that never completes the handshake does not hold it", ok);

    /* removed while the server runs */
    int had = contact_count;
    mpcp_contact_t keep[2] = { contacts[0], contacts[1] };
    contacts[0] = ba;
    contacts[1] = bc;
    contact_count = 2;
    dt3_watch_t watch = { .list = list, .n = 2, .revoked = revoked };
    dt3_side_t side = { NULL, &watch };
    ok = contacts_save() == MPCP_OK;
    dt3_side_start(&side);
    ut_wait(300);
    ok = ok && ut_push(alice, 3) == MPCP_OK;
    contacts[0] = bc;
    contact_count = 1;
    (void)contacts_save();
    ut_wait(1300);
    ok = ok && ut_push(alice, 1) != MPCP_OK && ut_push(carol, 3) == MPCP_OK;
    UT("server: a contact removed meanwhile is refused, the others are not", ok);
    contact_count = 0;
    bad = carol; /* in the middle of a session */
    bad.how = UT_DECOYS;
    bad.secs = 6;
    pthread_create(&tb, NULL, ut_client, &bad);
    ut_wait(500);
    (void)contacts_save();
    pthread_join(th, NULL); /* ends by itself: nobody is left */
    UT("server: removal also ends a session under way", atomic_load(&revoked[1]) == 1);
    dt3_side_stop(&side);
    pthread_join(tb, NULL);
    contacts[0] = keep[0];
    contacts[1] = keep[1];
    contact_count = had;
    g_dt3_names_every = every;
    g_dt3_names_retry = retry;
    g_dt3_lookup = dt3_resolve;

    /* a flood from an accepted address costs little, and leaves no trace */
    dt3_link_t S;
    dt3_pkt_t pk;
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    to.sin_port = htons(port);
    uint8_t junk[DT3_WIRE];
    randombytes_buf(junk, sizeof(junk));
    snprintf(ba.host, sizeof(ba.host), "127.0.0.1");
    snprintf(bc.host, sizeof(bc.host), "127.0.0.1");
    (void)dt3_link_socket(&S, &cs, false, port);
    (void)dt3_link_use_contacts(&S, list, 2, true, true);
    for (int i = 0; i < 20000; i++) {
        (void)sendto(s, junk, sizeof(junk), 0, (struct sockaddr *)&to, sizeof(to));
        (void)dt3_rx(&S, 0, &pk);
    }
    while (dt3_rx(&S, 0, &pk) != 0) {}
    UT("server: a flood is dropped before decryption", S.noise >= 100 && S.noise < 2000 && S.limited > 15000);
    dt3_link_close(&S);
    close(s);
    dt3_limit_t m;
    memset(&m, 0, sizeof(m));
    dt3_addr_t from;
    int through = 0, one = 0;
    for (uint32_t i = 0; i < 100000; i++) { /* a new source each time: the total still holds */
        struct in_addr a = { .s_addr = htonl(0x0A000000u + i) };
        dt3_addr_v4(&from, a, 1);
        through += dt3_limit_ok(&m, &from, 1000000000ULL);
    }
    struct in_addr a = { .s_addr = htonl(0x0A000001u) };
    dt3_addr_v4(&from, a, 1);
    for (int i = 0; i < 100; i++) one += dt3_limit_ok(&m, &from, 3000000000ULL + (uint64_t)i * 50000000ULL);
    UT("server: the limit holds over many sources, and lets a peer in after a flood",
       through == (int)(2 * DT3_LIM_ALL) && one == 100);
    atomic_store(&revoked[0], 0);
    atomic_store(&revoked[1], 0);
    pthread_create(&th, NULL, ut_server_thread, &sv);
    s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    for (int i = 0; i < 20000; i++) (void)sendto(s, junk, sizeof(junk), 0, (struct sockaddr *)&to, sizeof(to));
    close(s);
    UT("server: a contact connects once a flood has stopped", ut_push(alice, 5) == MPCP_OK);
    atomic_store(&revoked[0], 1);
    ut_wait(1500);
    ok = pthread_kill(th, 0) == 0; /* one is left */
    atomic_store(&revoked[1], 1);
    uint64_t t0 = mpcp_now_ns();
    pthread_join(th, NULL);
    UT("server: ends by itself while it waits, once no contact is left", ok && mpcp_now_ns() - t0 < 5000000000ULL);

    /* what counts as progress, by a made-up clock */
    const uint64_t sec = 1000000000ULL;
    dt3_stall_t w = { 0, 0, 0 };
    bool slow = false, pad = false, more, tail;
    uint64_t t = sec, n = 0;
    for (; t < 10000 * sec; t += sec) slow |= dt3_stalled(&w, n += 5, t, true); /* 6 KB/s for hours */
    uint64_t end = t;
    for (; t < end + 1250 * sec; t += sec) pad |= dt3_stalled(&w, n, t, true); /* an eighth as padding */
    dt3_stall_t w2 = w;
    more = dt3_stalled(&w2, n + 1000, t, true); /* data again: that was no padding */
    tail = dt3_stalled(&w, n, end + 3000 * sec, true);
    UT("server: slow transfers and size padding are no stall", !slow && !pad);
    UT("server: silence longer than any padding, or data after it, is", more && tail);
    w = (dt3_stall_t){ 0, 0, 0 };
    slow = false;
    for (t = sec, n = 0; t < 300 * sec; t += sec) slow |= dt3_stalled(&w, n += 1, t, true); /* a trickle */
    UT("server: a trickle is a stall", slow);
    sodium_memzero(&ab, sizeof(ab));
    sodium_memzero(&ba, sizeof(ba));
    sodium_memzero(&cb, sizeof(cb));
    sodium_memzero(&bc, sizeof(bc));
    dt3_rm_rf(dir);
}
#endif

#ifdef __linux__
/* The session process: what it can reach, that it does not start half
 * confined, and that the program cleans up whatever becomes of it. */
typedef struct {
    mpcp_config_t *cfg;
    dt3_sess_t s;
    int rc;
    double took;
} ut_sess_t;

static void *ut_sess(void *arg)
{
    ut_sess_t *u = arg;
    uint64_t t0 = mpcp_now_ns();
    u->rc = ui_run_session(u->cfg, &u->s);
    u->took = (double)(mpcp_now_ns() - t0) / 1e9;
    return NULL;
}

/* The other side, in this process: receives into dir/back, or pairs. */
typedef struct {
    mpcp_config_t *cfg;
    mpcp_contact_t *ca;
    char dir[512];
    uint16_t port;
    bool pair, inviter;
    dt3_pairing_t P;
    int rc;
} ut_peer_t;

static void *ut_peer(void *arg)
{
    ut_peer_t *u = arg;
    dt3_link_t L;
    u->rc = dt3_link_socket(&L, u->cfg, u->pair && !u->inviter, u->pair && u->inviter ? u->cfg->port_base : 0);
    if (u->rc != MPCP_OK) return NULL;
    u->rc = u->pair ? dt3_link_use_psk(&L) : dt3_link_use_contacts(&L, &u->ca, 1, false, false);
    if (u->port) {
        dt3_lo_addr(&L.peer, u->port, false);
        L.peer_known = true;
    }
    if (u->rc == MPCP_OK && !u->pair) u->rc = dt3_handshake(&L, 10);
    if (u->rc == MPCP_OK && u->pair) {
        uint8_t pk[32], sk[64];
        (void)dt3_identity(u->cfg, sk, pk);
        u->rc = dt3_pair_session(&L, 10, pk, 10000, &u->P);
    } else if (u->rc == MPCP_OK) {
        char to[600];
        snprintf(to, sizeof(to), "%s/back", u->dir);
        dt3_rxopt_t o = { to, true, false };
        dt3_xfer_t x;
        u->rc = dt3_recv_file(&L, &o, &x);
    }
    dt3_link_close(&L);
    return NULL;
}

static void *ut_run_server(void *arg)
{
    ut_sess_t *u = arg;
    u->rc = run_server(u->cfg);
    return NULL;
}

/* Run a receive session for a second with a datagram already waiting.
 * unread: it still is. */
static int ut_confine(const mpcp_config_t *cfg, mpcp_contact_t *c, int fault, const char *ro, bool *unread)
{
    dt3_link_t L;
    dt3_sess_t s;
    memset(&s, 0, sizeof(s));
    s.contact = c;
    s.timeout_s = 1;
    s.path_is_dir = true;
    int rc = dt3_sess_link(cfg, &s, &L);
    if (rc != MPCP_OK) return rc;
    uint8_t junk[DT3_WIRE];
    randombytes_buf(junk, sizeof(junk));
    dt3_addr_t to;
    dt3_lo_addr(&to, L.local_port, false);
    dt3_sendto(L.fd, L.fam, junk, sizeof(junk), &to);
    g_dt3_fault = fault;
    dt3_job_t *J = dt3_job_new(cfg, DT3_JOB_SESSION);
    g_dt3_fault = 0;
    J->s = s;
    J->n = 1;
    J->list[0] = *c;
    snprintf(J->path, sizeof(J->path), "%s", ".");
    snprintf(J->ro, sizeof(J->ro), "%s", ro);
    dt3_out_t O;
    dt3_job_run(J, &L, NULL, &O);
    *unread = recv(L.fd, junk, sizeof(junk), MSG_DONTWAIT) == (ssize_t)DT3_WIRE;
    sodium_free(J);
    dt3_link_close(&L);
    return O.rc;
}

/* What the program makes of message m from a worker that has started. */
static bool ut_msg(const dt3_job_t *J, const dt3_msg_t *m, size_t size, dt3_out_t *O)
{
    static dt3_host_t H;
    memset(&H, 0, sizeof(H));
    memset(O, 0, sizeof(*O));
    H.J = J;
    H.O = O;
    H.ready = true;
    return dt3_host_msg(&H, m, size);
}


static void ut_worker(void)
{
    char dir[512], in[700], bin[700], p[800], kda[800], kdb[800], file[700], out[700], rules[800];
    mpcp_contact_t ab, ba;
    if (dt3_tmpdir(dir, sizeof(dir), "utwk") != 0 || dt3_test_pair(dir, kda, kdb, sizeof(kda), &ab, &ba) != 0) {
        UT("worker: temp dir", false);
        return;
    }
    snprintf(in, sizeof(in), "%s/in", dir);
    snprintf(bin, sizeof(bin), "%s/bin", dir);
    snprintf(out, sizeof(out), "%s/out", dir);
    snprintf(file, sizeof(file), "%s/hello.txt", dir);
    snprintf(rules, sizeof(rules), "%s/iptables.rules", bin);
    mkdir(in, 0700);
    mkdir(bin, 0700);
    dt3_put_text(file, "hello\n");
    for (int i = 0; i < 2; i++) {
        snprintf(p, sizeof(p), "%s/%s", bin, i ? "ip6tables" : "iptables");
        dt3_put_text(p, ut_fw_iptables);
        (void)chmod(p, 0700);
    }
    snprintf(p, sizeof(p), "%s/calls", bin);
    mpcp_config_t ca, cs;
    ut_cfg(&ca, "");
    ut_cfg(&cs, "");
    snprintf(ca.auth_keydir, sizeof(ca.auth_keydir), "%.500s", kda);
    snprintf(cs.auth_keydir, sizeof(cs.auth_keydir), "%.500s", kdb);
    snprintf(cs.log_file, sizeof(cs.log_file), "%.480s/log", dir);
    snprintf(cs.server_dir, sizeof(cs.server_dir), "%.480s/srv", dir);
    dt3_link_t probe[2];
    if (dt3_link_socket(&probe[0], &cs, false, 0) != MPCP_OK || dt3_link_socket(&probe[1], &ca, false, 0) != MPCP_OK) {
        UT("worker: ports", false);
        return;
    }
    cs.port_base = probe[0].local_port;
    ca.port_base = probe[1].local_port;
    dt3_link_close(&probe[0]);
    dt3_link_close(&probe[1]);
    const int had = contact_count;
    const mpcp_contact_t keep0 = contacts[0];
    contacts[0] = ba; /* the user's own files: there, and not for the worker */
    contact_count = 1;
    (void)contacts_save();
    (void)mpcp_config_set("port_base", "10000");
    dt3_log(&cs, "PAIR", "-", NULL, NULL, NULL, MPCP_OK, "");
    const bool quiet = g_noninteractive, gui = g_dt3_gui, ll = dt3_ll_abi() >= 2;
    const uint64_t grace = g_dt3_worker_grace;
    g_noninteractive = g_cli_open_fw = true; /* every session opens a firewall port */
    g_dt3_gui = false;
    g_dt3_fake_sys = bin;
    ut_sess_t u;
    memset(&u, 0, sizeof(u));
    u.cfg = &cs;
    u.s.contact = &ba;
    u.s.path = in;
    u.s.path_is_dir = true;
    pthread_t th;
    bool ok, unread;

    if (!ll) printf("  [SKIP] worker: confinement (this kernel has no Landlock, or it is switched off)\n");
    if (ll) {
        g_dt3_fault = DT3_FAULT_PROBE;
        for (int app = 0; app < 2; app++) {
            g_dt3_gui = app;
            g_dt3_probe = 0;
            const int before = ut_log_count(p, "iptables -I INPUT");
            (void)ut_sess(&u);
            g_dt3_gui = false;
            ok = u.rc == MPCP_OK && g_dt3_probe == 256 && ut_log_count(p, "iptables -I INPUT") > before;
            UT(app ? "worker: the desktop app's, too"
                   : "worker: with a firewall rule open, it can save, but not reach keys, contacts, settings, log or system",
               ok);
        }
        g_dt3_fault = 0;
        ok = ut_confine(&cs, &ba, DT3_FAULT_ENTER, "", &unread) == MPCP_ERR_CONFINE;
        UT("worker: a sandbox that cannot be entered ends the session before it reads the network", ok && unread);
        ok = ut_confine(&cs, &ba, 0, "/nonexistent/x", &unread) == MPCP_ERR_CONFINE;
        UT("worker: so does a rule that cannot be added", ok && unread);
    }
    ok = ut_confine(&cs, &ba, 0, "", &unread) == MPCP_ERR_TIMEOUT;
    UT("worker: otherwise the session runs", ok && !unread);
    UT("worker: why it failed reaches the program: text, source line, hint",
       g_cause.rc == MPCP_ERR_TIMEOUT && !strncmp(g_cause.text, "no session with ", 16) && g_cause.line > 1000 &&
           strstr(g_cause.hint, "failed authentication") && dt_exit_status(MPCP_ERR_TIMEOUT) == DT_EX_TEMPFAIL);
    int keep = ut_capture(STDERR_FILENO, out);
    ok = ut_confine(&cs, &ba, DT3_FAULT_NO_LANDLOCK, "", &unread) == MPCP_ERR_TIMEOUT;
    UT("worker: without Landlock it runs too, and says so",
       ut_shown(STDERR_FILENO, keep, out, "delta-t: session: warning: this session is not sandboxed: this kernel has no Landlock") && ok && !unread);

    /* killed, or deaf to Ctrl-C */
    for (int app = 0; app < 2; app++) {
        g_dt3_gui = app;
        pthread_create(&th, NULL, ut_sess, &u);
        for (int i = 0; i < 100 && !atomic_load(&g_dt3_worker_pid); i++) ui_sleep_ms(20);
        ut_wait(300);
        ok = !dt3_has_text(rules, "") && atomic_load(&g_dt3_worker_pid) > 0;
        if (ok) kill(atomic_load(&g_dt3_worker_pid), SIGKILL);
        else g_dt3_interrupted = 1;
        pthread_join(th, NULL);
        g_dt3_gui = false;
        ok = ok && u.rc == MPCP_ERR_IO && u.took < 5.0 && dt3_has_text(rules, "");
        UT(app ? "worker: killed, the desktop app cleans up as well"
               : "worker: killed, its firewall rule is removed all the same", ok);
    }
    g_dt3_worker_grace = 300000000ULL;
    g_dt3_fault = DT3_FAULT_DEAF;
    pthread_create(&th, NULL, ut_sess, &u);
    ut_wait(500);
    g_dt3_interrupted = 1;
    pthread_join(th, NULL);
    g_dt3_fault = 0;
    g_dt3_worker_grace = grace;
    UT("worker: one that ignores a cancel is stopped", u.rc == MPCP_ERR_IO && u.took < 3.0 && dt3_has_text(rules, ""));
    pthread_create(&th, NULL, ut_sess, &u);
    ut_wait(500);
    g_dt3_interrupted = 1;
    pthread_join(th, NULL);
    UT("worker: a cancel ends it at once", u.rc != MPCP_OK && u.took < 3.0);

    /* a real transfer */
    ut_client_t alice = { .cfg = &ca, .to = &ab, .file = file, .port = cs.port_base };
    uint8_t id[16];
    dt3_seen_id(ba.secret, DT3_ROLE_SENDER, id);
    const bool fresh = dt3_seen_newer(id, 1, false);
    pthread_create(&th, NULL, ut_sess, &u);
    ut_wait(300);
    ok = ut_push(alice, 5) == MPCP_OK;
    pthread_join(th, NULL);
    snprintf(p, sizeof(p), "%s/hello.txt", in);
    UT("worker: receives a file and reports where it is",
       ok && u.rc == MPCP_OK && !strcmp(u.s.saved, p) && dt3_has_text(p, "hello\n"));
    UT("worker: the program writes the log", ut_log_count(cs.log_file, "RECV peer=alice") > 0 &&
                                                 ut_log_count(cs.log_file, "name=\"hello.txt\" size=6") == 1);
    UT("worker: a handshake it accepted cannot be replayed to the next one", fresh && !dt3_seen_newer(id, 1, false));
    ut_peer_t peer = { .cfg = &ca, .ca = &ab, .port = cs.port_base };
    snprintf(peer.dir, sizeof(peer.dir), "%s", dir);
    memset(&u.s, 0, sizeof(u.s));
    u.s.contact = &ba;
    u.s.is_sender = true;
    u.s.path = file;
    u.s.timeout_s = 10;
    snprintf(p, sizeof(p), "%s/back", dir);
    mkdir(p, 0700);
    pthread_create(&th, NULL, ut_sess, &u);
    ut_wait(300);
    (void)ut_peer(&peer);
    pthread_join(th, NULL);
    snprintf(p, sizeof(p), "%s/back/hello.txt", dir);
    UT("worker: sends a file", peer.rc == MPCP_OK && u.rc == MPCP_OK && !u.s.saved[0] && dt3_has_text(p, "hello\n"));
    const char *const code = "worker-coral-tandem-velvet-orbit-atlas-drum-ember";
    for (int inviter = 1; inviter >= 0; inviter--) {
        mpcp_config_t c = cs;
        uint8_t my_pk[32], sk[64];
        dt3_pairing_t P;
        dt3_addr_t seen;
        dt3_peer_t to = { .n = 0 };
        if (!inviter) dt3_lo_addr(&to.a[to.n++], ca.port_base, false);
        (void)dt3_identity(&c, sk, my_pk);
        snprintf(c.psk, sizeof(c.psk), "%s", code);
        snprintf(ca.psk, sizeof(ca.psk), "%s", code);
        ca.psk_len = strlen(code);
        peer.pair = true;
        peer.inviter = !inviter;
        peer.port = inviter ? c.port_base : 0;
        if (!inviter) c.port_base = 0;
        pthread_create(&th, NULL, ut_peer, &peer);
        if (!inviter) ut_wait(500);
        ok = dt3_pair_connect(&c, inviter, &to, my_pk, inviter ? 0 : 180, &P, &seen) == MPCP_OK;
        pthread_join(th, NULL);
        ok = ok && peer.rc == MPCP_OK && memcmp(P.secret, peer.P.secret, 32) == 0 && !strcmp(P.code, peer.P.code) &&
             memcmp(P.pk, ab.pk, 32) != 0 && memcmp(P.pk, ba.pk, 32) == 0 && dt3_addr_is_v4(&seen);
        UT(inviter ? "worker: pairs, showing the code" : "worker: pairs, entering the code", ok);
    }

    /* a server: addresses and removals reach it from outside */
    const uint64_t every = g_dt3_names_every;
    g_dt3_lookup = ut_lookup;
    g_dt3_names_every = 200000000ULL;
    atomic_store(&g_ut_dns, 77);
    snprintf(contacts[0].host, sizeof(contacts[0].host), "alice.example");
    (void)contacts_save();
    pthread_create(&th, NULL, ut_run_server, &u);
    ut_wait(500);
    ok = ut_push(alice, 1) != MPCP_OK;
    atomic_store(&g_ut_dns, 1);
    ut_wait(700);
    ok = ok && ut_push(alice, 5) == MPCP_OK;
    UT("worker: a server learns a contact's new address", ok);
    contact_count = 0;
    (void)contacts_save();
    pthread_join(th, NULL); /* ends by itself */
    UT("worker: a server learns that a contact was removed", u.rc == 0 && dt3_has_text(rules, ""));
    g_dt3_names_every = every;
    g_dt3_lookup = dt3_resolve;

    /* a worker that was taken over */
    dt3_job_t *J = dt3_job_new(&cs, DT3_JOB_SESSION);
    dt3_out_t O;
    J->n = 1;
    J->list[0] = ba;
    snprintf(J->rw[0], sizeof(J->rw[0]), "%s", in);
    dt3_job_fix(J);
    dt3_msg_t m = { .type = DT3_M_DONE };
    ok = ut_msg(J, &m, sizeof(m), &O) && !ut_msg(J, &m, sizeof(m) - 1, &O);
    const dt3_msg_t bad[] = {
        { .type = DT3_M_READY },
        { .type = 99 },
        { .type = DT3_M_DONE, .rc = 1 },
        { .type = DT3_M_DONE, .rc = MPCP_ERR_MIDDLE - 1 },
        { .type = DT3_M_DONE, .addr = { .sin6_family = AF_INET } },
        { .type = DT3_M_LOG, .what = "PAIR" },
        { .type = DT3_M_LOG, .what = "RECV", .has_id = 1 },
        { .type = DT3_M_SEEN, .a = UINT64_MAX },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) ok = ok && !ut_msg(J, &bad[i], sizeof(m), &O);
    J->kind = DT3_JOB_PAIR;
    memset(m.id, 1, sizeof(m.id));
    memset(m.secret, 1, sizeof(m.secret));
    m.port = 1;
    snprintf(m.what, sizeof(m.what), "1234 5678 9012");
    ok = ok && ut_msg(J, &m, sizeof(m), &O) && !strcmp(O.pair.code, m.what);
    m.what[3] = '\033';
    ok = ok && !ut_msg(J, &m, sizeof(m), &O);
    J->kind = DT3_JOB_SESSION;
    UT("worker: messages that make no sense are refused", ok);
    static const char *const where[] = { "x", "", ".", "..", "../x", "a/b", "a\nb", "\302\233x" };
    ok = true;
    for (size_t i = 0; i < sizeof(where) / sizeof(where[0]); i++) {
        m = (dt3_msg_t){ .type = DT3_M_DONE };
        (void)snprintf(m.path, sizeof(m.path), "%s/%s", in, where[i]);
        ok = ok && ut_msg(J, &m, sizeof(m), &O) && (O.saved[0] != '\0') == (i == 0);
    }
    snprintf(m.path, sizeof(m.path), "/etc/passwd");
    ok = ok && ut_msg(J, &m, sizeof(m), &O) && !O.saved[0];
    memset(m.path, 'a', sizeof(m.path)); /* no end */
    ok = ok && ut_msg(J, &m, sizeof(m), &O) && !O.saved[0];
    UT("worker: only a file in the receive folder counts as saved", ok);
    m = (dt3_msg_t){ .type = DT3_M_LOG, .what = "RECV", .has_id = 1 };
    memcpy(m.id, ba.pk, 32);
    snprintf(m.text, sizeof(m.text), "a\"\n2026 forged");
    int lines = ut_log_count(cs.log_file, "");
    ok = ut_msg(J, &m, sizeof(m), &O) && ut_log_count(cs.log_file, "") == lines + 1;
    UT("worker: it cannot add a line of its own to the log", ok && ut_log_count(cs.log_file, "note=\"a__2026 forged\"") == 1);
    static dt3_host_t H;
    static const char evil[] = "\033]0;x\007a\033[2Jb\302\233c\xff\n";
    keep = ut_capture(STDOUT_FILENO, out);
    dt3_text_take(&H, evil, sizeof(evil) - 1);
    UT("worker: what it prints cannot drive the terminal",
       ut_shown(STDOUT_FILENO, keep, out, "") && dt3_has_text(out, "]0;x_a[2Jb_c_\n"));
    g_dt3_gui = true;
    keep = ut_capture(STDOUT_FILENO, out);
    dt3_text_take(&H, "\001LAN 1.2.3.4\n", 13);
    g_dt3_gui = gui;
    UT("worker: the desktop app can tell its lines from the program's",
       ut_shown(STDOUT_FILENO, keep, out, "") && dt3_has_text(out, "\001_LAN 1.2.3.4\n"));

    sodium_free(J);
    contacts[0] = keep0;
    contact_count = had;
    g_dt3_fake_sys = NULL;
    g_cli_open_fw = false;
    g_noninteractive = quiet;
    dt3_rm_rf(dir);
}
#endif

/* ---------------------------------------------------------------------
 * Inbox: list, release or delete quarantined files; view / verify the log
 * --------------------------------------------------------------------- */
/* Whole and verified: an item is locked (mode 000; read-only on Windows)
 * only once its hash matched, and gets its ".quarantine" name after that. */
static bool dt3_q_verified(const char *path, struct stat *st)
{
    if (lstat(path, st) != 0 || !S_ISREG(st->st_mode) || dt3_is_reparse(path)) return false;
#ifdef _WIN32
    return !(st->st_mode & 0200);
#else
    return (st->st_mode & 0777) == 0;
#endif
}

static int dt3_inbox_scan(const mpcp_config_t *cfg, dt3_qitem_t *items, int cap)
{
    char root[700];
    snprintf(root, sizeof(root), "%s/inbox", cfg->server_dir);
    DIR *d = opendir(root);
    if (!d) {
        if (errno != ENOENT) dt_warn("inbox", "open %s", root);
        return 0;
    }
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && n < cap) {
        if (!contact_alias_ok(de->d_name)) continue;
        char sub[1000];
        snprintf(sub, sizeof(sub), "%s/%s", root, de->d_name);
        DIR *s = opendir(sub);
        if (!s) {
            if (errno != ENOTDIR) dt_warn("inbox", "open %s", sub);
            continue;
        }
        struct dirent *fe;
        while ((fe = readdir(s)) != NULL && n < cap) {
            size_t l = strlen(fe->d_name);
            if (l <= 11 || strcmp(fe->d_name + l - 11, ".quarantine") != 0) continue;
            dt3_qitem_t *q = &items[n];
            if ((size_t)snprintf(q->path, sizeof(q->path), "%s/%s", sub, fe->d_name) >= sizeof(q->path)) continue;
            struct stat st;
            if (!dt3_q_verified(q->path, &st)) continue;
            snprintf(q->alias, sizeof(q->alias), "%.63s", de->d_name);
            snprintf(q->name, sizeof(q->name), "%.*s", (int)(l - 11), fe->d_name);
            q->size = (uint64_t)st.st_size;
            q->when = st.st_mtime;
            n++;
        }
        closedir(s);
    }
    closedir(d);
    return n;
}

static void dt3_box_print(const dt3_qitem_t *q, int n, bool in)
{
    if (n == 0) {
        printf("  (%s empty)\n", in ? "inbox" : "outbox");
        return;
    }
    printf("  %-3s  %-14s  %-34s  %10s  %s\n", "#", in ? "From" : "For", "Name", "Size", in ? "Received (UTC)" : "Since (UTC)");
    for (int i = 0; i < n; i++) {
        char ts[32], sz[32];
        struct tm tmv;
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M", gmtime_r(&q[i].when, &tmv));
        ui_size(q[i].size, sz, sizeof(sz));
        if (q[i].name[strlen(q[i].name) - 1] == '/') snprintf(sz, sizeof(sz), "folder");
        printf("  %-3d  %-14s  %-34.34s  %10s  %s\n", i + 1, q[i].alias, q[i].name, sz, ts);
    }
}

/* saved (may be NULL): what it is called there. */
static int dt3_release(const mpcp_config_t *cfg, const dt3_qitem_t *q, const char *dest_dir, char *saved, size_t cap)
{
    struct stat vst;
    if (!dt3_q_verified(q->path, &vst)) {
        int bad = dt3_as(DT_EX_NOINPUT, DT3_ERR(MPCP_ERR_PARAM, "%s is not a complete, verified item: not released", q->path));
        mpcp_perror("release", bad);
        return bad;
    }
    int rc = mkdir_p(dest_dir);
    if (rc != MPCP_OK) {
        mpcp_perror("release", rc);
        return rc;
    }
    size_t l = strlen(q->name);
    bool tar = l > 4 && !strcmp(q->name + l - 4, ".tar");
    dt3_xfer_t x;
    memset(&x, 0, sizeof(x));
    snprintf(x.name, sizeof(x.name), "%s", q->name);
    x.size = q->size;
    char out[1200] = { 0 };
    if (tar) {
        char base[256];
        snprintf(base, sizeof(base), "%.*s", (int)(l - 4), q->name);
        bool named = dt3_pick_path(dest_dir, base, "", out, sizeof(out));
        (void)chmod(q->path, 0400);
        int tfd = named ? open(q->path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW) : -1;
        if (!named) rc = DT3_ERR(MPCP_ERR_IO, "%s/%s: no free name", dest_dir, base);
        else if (tfd < 0) rc = DT3_SYS(MPCP_ERR_IO, "open %s", q->path);
        (void)chmod(q->path, 0); /* stays locked however this ends */
        uint32_t refused = 0;
        dt3_sigsave_t old_sa;
        if (!g_dt3_gui) dt3_sigint_install(&old_sa);
        long files = tfd >= 0 ? dt3_tar_extract_fd(tfd, out, &refused) : rc;
        if (!g_dt3_gui) dt3_sigint_restore(&old_sa);
        if (files < 0) {
            rc = (int)files;
        } else {
            printf("  Unpacked %ld file(s) into %s%s\n", files, out, refused ? " (unsafe entries refused)" : "");
            if (unlink(q->path) != 0) dt_warn("release", "remove %s", q->path);
        }
    } else {
        rc = dt3_move_new(q->path, dest_dir, q->name, out, sizeof(out));
        if (rc == MPCP_OK && chmod(out, 0600) != 0) /* readable, never executable */
            rc = DT3_SYS(MPCP_ERR_IO, "chmod 600 %s", out);
        if (rc == MPCP_OK) printf("  Released to %s\n", out);
    }
    char why[600];
    if (rc != MPCP_OK) {
        if (!g_cause.hint[0]) dt3_hint("%s stays in quarantine", q->name);
        mpcp_perror("release", rc);
    } else printf("  It is no longer locked: scan it before opening anything inside.\n");
    if (rc == MPCP_OK && saved) snprintf(saved, cap, "%s", out);
    const dt3_cause_t cause = g_cause;
    dt3_log(cfg, "RELEASE", q->alias, NULL, NULL, &x, rc, rc == MPCP_OK ? out : dt3_why(rc, why, sizeof(why)));
    g_cause = cause;
    return rc;
}

/* A line of the log as an event: "TIME WHAT key=value ...", in this order. */
static void dt3_log_event(char *line)
{
    static const char *const key[] = { "peer", "addr", "id", "name", "size", "blake2b", "status", "note", "chain" };
    enum { NKEY = sizeof(key) / sizeof(key[0]) };
    char *val[NKEY + 1] = { NULL }, *p = line;
    for (int i = 0; i < NKEY; i++) {
        char want[16];
        snprintf(want, sizeof(want), " %s=", key[i]);
        char *at = strstr(p, want);
        if (!at) return;
        *at = '\0';
        val[i] = p = at + strlen(want);
    }
    for (int i = 0; i < NKEY; i++) {
        size_t l = strlen(val[i]);
        if (l >= 2 && val[i][0] == '"' && val[i][l - 1] == '"') val[i][l - 1] = '\0', val[i]++;
    }
    char *what = strchr(line, ' ');
    if (what) *what++ = '\0';
    dt_event("log", "s:when", line, "s:what", what, "s:peer", val[0], "s:address", val[1], "s:identity", val[2], "s:name", val[3],
             "u:size", (uint64_t)strtoull(val[4], NULL, 10), "s:blake2b", val[5], "s:status", val[6], "s:note", val[7],
             "s:chain", val[8], NULL);
}

static int dt3_log_tail(const char *path, int lines)
{
    enum { LEN = 1500 };
    FILE *f = fopen(path, "r");
    if (!f && errno != ENOENT) return DT3_SYS(MPCP_ERR_IO, "open %s", path);
    if (!f) {
        printf("  (no log yet)\n");
        return MPCP_OK;
    }
    if (lines > 100000) lines = 100000;
    char(*ring)[LEN] = calloc((size_t)lines, sizeof(*ring)), line[LEN];
    int n = 0, rc = ring ? MPCP_OK : DT3_SYS(MPCP_ERR_ALLOC, "show %s", path);
    while (ring && fgets(line, sizeof(line), f)) snprintf(ring[n++ % lines], LEN, "%s", line);
    if (ring && ferror(f)) rc = DT3_SYS(MPCP_ERR_IO, "read %s", path);
    for (int i = n > lines ? n - lines : 0; i < n; i++) {
        printf("  %s", ring[i % lines]);
        ring[i % lines][strcspn(ring[i % lines], "\n")] = '\0';
        if (g_dt_json) dt3_log_event(ring[i % lines]);
    }
    free(ring);
    fclose(f);
    return rc;
}

/* ---------------------------------------------------------------------
 * Modules: what Delta-T can do, sorted into folders.  This one table is
 * the command line, its help, and the console.
 * --------------------------------------------------------------------- */
typedef enum { DTK_TEXT, DTK_NUMBER, DTK_FLAG, DTK_FILE, DTK_DIR, DTK_PEER, DTK_CONTACT, DTK_ITEM, DTK_KEY } dt_kind_t;

typedef struct {
    const char *name; /* --psk-file; PSK_FILE in the console */
    const char *arg;  /* what its value is called; NULL = it has none (DTK_FLAG) */
    dt_kind_t kind;
    bool need;
    const char *dflt; /* what happens without it */
    const char *help;
} dt_opt_t;

enum { DT_MAX_OPT = 5, DT_NNET = 4 };
enum {
    DT_NET = 1,  /* uses the network: the options in dt_net apply */
    DT_TALK = 2, /* what it prints is chatter: --quiet can do without */
};

typedef struct dt_run dt_run_t;

typedef struct {
    const char *dir, *name, *help;
    int (*run)(dt_run_t *r); /* an MPCP code, its cause noted */
    int npos;                /* the first npos options may come without their name */
    unsigned flags;
    dt_opt_t opt[DT_MAX_OPT];
    const char *more;
} dt_mod_t;

typedef enum { DT_SCRIPT, DT_SHELL, DT_CONSOLE } dt_from_t; /* nobody to ask; perhaps; someone */

struct dt_run {
    const dt_mod_t *m;
    char path[64];
    const char *val[DT_MAX_OPT + DT_NNET];
    dt_from_t from;
    bool json, quiet, help;
    bool ask;  /* questions are possible */
    bool said; /* why it failed was shown already */
    mpcp_config_t *cfg;
    char saved[1200]; /* the file or folder this made */
};

static const dt_opt_t dt_net[DT_NNET] = {
    { "port", "N", DTK_NUMBER, false, "port_base in the settings", "UDP port of this device" },
    { "profile", "NAME", DTK_TEXT, false, "profile in the settings", "default, fast, stealth or lan" },
    { "no-stun", NULL, DTK_FLAG, false, "stun in the settings", "never ask public STUN servers (UPnP only)" },
    { "open-firewall", NULL, DTK_FLAG, false, "no", "open the port meanwhile (ufw, firewalld, iptables)" },
};

static int dt_own(const dt_mod_t *m)
{
    int n = 0;
    while (n < DT_MAX_OPT && m->opt[n].name) n++;
    return n;
}

static int dt_nopt(const dt_mod_t *m)
{
    return dt_own(m) + (m->flags & DT_NET ? (int)DT_NNET : 0);
}

static const dt_opt_t *dt_opt(const dt_mod_t *m, int i)
{
    const int own = dt_own(m);
    return i < own ? &m->opt[i] : &dt_net[i - own];
}

/* The option called name: --psk-file, psk_file and PSK_FILE are one. */
static int dt_opt_find(const dt_mod_t *m, const char *name)
{
    for (int i = 0; i < dt_nopt(m); i++) {
        const char *a = dt_opt(m, i)->name, *b = name;
        while (*a && (*a == tolower((unsigned char)*b) || (*a == '-' && *b == '_'))) a++, b++;
        if (!*a && !*b) return i;
    }
    return -1;
}

static const char *dt_val(const dt_run_t *r, const char *name)
{
    int i = dt_opt_find(r->m, name);
    return i < 0 ? NULL : r->val[i];
}

static bool dt_digits(const char *s)
{
    return *s && strlen(s) <= 9 && strspn(s, "0123456789") == strlen(s);
}

/* Is val possible for o?  *flag = what a DTK_FLAG says. */
static int dt_val_check(const dt_mod_t *m, const dt_opt_t *o, const char *val, bool *flag)
{
    if (o->kind == DTK_FLAG && !parse_bool(val, flag))
        return DT3_ERR(MPCP_ERR_PARAM, "%s: %s is yes or no, not '%s'", m->name, o->name, val);
    if (o->kind == DTK_NUMBER && !dt_digits(val))
        return DT3_ERR(MPCP_ERR_PARAM, "%s: %s must be a number, not '%s'", m->name, o->name, val);
    if (!strcmp(o->name, "port") && (atoi(val) < 1 || atoi(val) > 65535))
        return DT3_ERR(MPCP_ERR_PARAM, "%s: port must be 1-65535, not %s", m->name, val);
    if (!*val) return DT3_ERR(MPCP_ERR_PARAM, "%s: %s is empty", m->name, o->name);
    return MPCP_OK;
}

static const char *dt_reach(const dt_run_t *r) /* what to say when a question is not possible */
{
    return r->json ? "--json" : r->quiet ? "--quiet" : "a script";
}

/* --- transfer/ --- */

/* The one-time code, into cfg->psk. */
static int dt_get_code(dt_run_t *r)
{
    mpcp_config_t *cfg = r->cfg;
    const char *file = dt_val(r, "psk-file");
    const bool pair = !strcmp(r->m->dir, "contact");
    if (!pair && cfg->auth_mode == MPCP_AUTH_ED25519)
        return DT3_ERR(MPCP_ERR_PARAM, "the stealth profile only talks to paired contacts (no one-time codes)");
    if (file) {
        /* read straight into the key buffer: no stdio copy left behind */
        const bool in = !strcmp(file, "-");
        char path[PATH_MAX];
        expand_tilde(file, path, sizeof(path));
        int fd = in ? STDIN_FILENO : open(path, O_RDONLY | O_CLOEXEC);
        ssize_t n = fd >= 0 ? read(fd, cfg->psk, sizeof(cfg->psk) - 1) : -1;
        if (n < 0) (void)DT3_SYS(MPCP_ERR_IO, "%s %s", fd < 0 ? "open" : "read", in ? "stdin" : path);
        if (fd >= 0 && !in) close(fd);
        if (n < 0) return MPCP_ERR_IO;
        cfg->psk[n] = '\0';
        cfg->psk[strcspn(cfg->psk, "\r\n")] = '\0';
        if (!cfg->psk[0]) return DT3_ERR(MPCP_ERR_ENTROPY, "%s has no code on its first line", in ? "stdin" : path);
        sodium_memzero(cfg->psk + strlen(cfg->psk), sizeof(cfg->psk) - strlen(cfg->psk));
    } else if (!r->ask) {
        int rc = DT3_ERR(MPCP_ERR_PARAM, "a code is needed, and %s cannot be asked for it", dt_reach(r));
        dt3_hint(pair ? "--psk-file FILE has the code" : "--psk-file FILE has the code; paired contacts need none");
        return rc;
    } else {
        if (read_secret(pair ? "  Pairing code (hidden): " : "One-time code (hidden; Enter alone = make one): ",
                        cfg->psk, sizeof(cfg->psk)) != 0)
            return dt3_no_input("the code");
        if (!cfg->psk[0] && !pair) {
            int rc = mpcp_generate_psk(cfg->psk, sizeof(cfg->psk));
            if (rc != MPCP_OK) return rc;
            ui_show_code("One-time code", cfg->psk);
        }
    }
    cfg->psk_len = strlen(cfg->psk);
    return mpcp_config_check_psk(cfg);
}

static int dt_do_transfer(dt_run_t *r)
{
    mpcp_config_t *cfg = r->cfg;
    dt3_sess_t s;
    memset(&s, 0, sizeof(s));
    s.is_sender = !strcmp(r->m->name, "send");
    const char *peer = dt_val(r, s.is_sender ? "to" : "from"), *limit = dt_val(r, "timeout");
    s.timeout_s = limit ? (uint32_t)atoi(limit) : s.is_sender ? 180u : 0u;
    char path[PATH_MAX], label[160] = { 0 };
    bool need_code = dt_val(r, "psk-file") != NULL;
    int rc = contacts_load();
    if (rc != MPCP_OK) return rc;
    if (peer && strcmp(peer, "any") != 0) {
        mpcp_contact_t *c = NULL;
        if (dt3_resolve_peer(peer, &s.peer, &c) != 1) return MPCP_ERR_PARAM;
        if (c && c->paired && !need_code) s.contact = c;
        else {
            need_code = true;
            snprintf(label, sizeof(label), "%s", c ? c->alias : peer);
            s.peer_label = label;
        }
    } else if (!need_code) {
        mpcp_contact_t *tmp[MAX_CONTACTS];
        if (dt3_paired_list(tmp, false) == 0) need_code = true;
        else s.any_contact = true;
    }
    struct stat st;
    if (s.is_sender) {
        const char *what = dt_val(r, "path");
        if (what) expand_tilde(what, path, sizeof(path));
        else if (!r->ask || !isatty(STDIN_FILENO)) return DT3_ERR(MPCP_ERR_PARAM, "no file given (delta-t send PATH --to PEER)");
        else if (ui_pick(cfg, PICK_ANY, "Pick a file to send", "~", path, sizeof(path)) != 1)
            return DT3_ERR(MPCP_ERR_PARAM, "nothing picked");
        else printf("  -> %s\n", path);
        if (stat(path, &st) != 0) return DT3_SYS(MPCP_ERR_IO, "%s", path);
    } else {
        const char *o = dt_val(r, "out");
        if (o) expand_tilde(o, path, sizeof(path));
        else snprintf(path, sizeof(path), "%s", cfg->download_dir);
        if (!o && (rc = mkdir_p(path)) != MPCP_OK) return rc;
        s.path_is_dir = stat(path, &st) == 0 && S_ISDIR(st.st_mode);
        char up[PATH_MAX]; /* a file name to save as: its folder has to be there */
        snprintf(up, sizeof(up), "%s", path);
        char *sl = strrchr(up, '/');
        if (sl) sl[sl == up] = '\0';
        if (!s.path_is_dir && sl && stat(up, &st) != 0) return DT3_SYS(MPCP_ERR_IO, "%s", up);
    }
    s.path = path;
    if (need_code && (rc = dt_get_code(r)) != MPCP_OK) return rc;
    rc = ui_run_session(cfg, &s);
    r->said = true;
    if (rc == MPCP_OK && s.saved[0]) {
        snprintf(r->saved, sizeof(r->saved), "%s", s.saved);
        dt_event("saved", "s:path", s.saved, NULL);
    } else if (rc == MPCP_OK && s.nothing) dt_event("nothing", NULL);
    return rc;
}

static int dt_do_code(dt_run_t *r)
{
    int rc = mpcp_generate_psk(r->cfg->psk, sizeof(r->cfg->psk));
    if (rc != MPCP_OK) return rc;
    printf("%s\n", r->cfg->psk);
    dt_event("code", "s:code", r->cfg->psk, NULL);
    return rc;
}

/* --- contact/ --- */
static void dt_contact_event(const mpcp_contact_t *c)
{
    char addr[160] = "", fp[20] = "";
    if (c->host[0]) dt3_hostport(c->host, c->port, addr, sizeof(addr));
    if (c->paired) dt3_id_fp(c->pk, fp);
    dt_event("contact", "s:name", c->alias, "s:address", addr[0] ? addr : NULL, "b:paired", c->paired,
             "s:identity", fp[0] ? fp : NULL, NULL);
}

static int dt_do_contacts(dt_run_t *r)
{
    (void)r;
    int rc = contacts_load();
    if (rc != MPCP_OK) return rc;
    dt3_list_contacts();
    for (int i = 0; i < contact_count; i++) dt_contact_event(&contacts[i]);
    return rc;
}

static bool dt_sure(const dt_run_t *r, const char *question)
{
    if (dt_val(r, "yes") || !r->ask || !isatty(STDIN_FILENO)) return true;
    return ask_yn(question, false);
}

static int dt_no_contact(const char *name)
{
    int rc = dt3_as(DT_EX_NOUSER, DT3_ERR(MPCP_ERR_PARAM, "there is no contact called '%s'", name));
    dt3_hint("delta-t contact/list shows them");
    return rc;
}

/* contact/add and contact/address */
static int dt_do_contact_set(dt_run_t *r)
{
    const char *name = dt_val(r, "name"), *addr = dt_val(r, "address");
    const bool add = !strcmp(r->m->name, "add");
    int rc = contacts_load();
    if (rc != MPCP_OK) return rc;
    if (!contact_alias_ok(name)) return dt3_alias_bad(name);
    mpcp_contact_t *c = contact_find(name);
    if (!add && !c) return dt_no_contact(name);
    if (add && c) {
        rc = DT3_ERR(MPCP_ERR_PARAM, "there is a contact called '%s' already", name);
        dt3_hint("delta-t contact/address changes its address");
        return rc;
    }
    if (add && contact_count >= MAX_CONTACTS) return dt3_contacts_full();
    mpcp_contact_t nc;
    memset(&nc, 0, sizeof(nc));
    if (c) nc = *c;
    else snprintf(nc.alias, sizeof(nc.alias), "%s", name);
    if (!dt3_contact_set_addr(&nc, addr, 10000))
        rc = DT3_ERR(MPCP_ERR_PARAM, "'%s' is not an address: use HOST, HOST:PORT or [IPv6]:PORT", addr);
    if (rc == MPCP_OK) {
        if (!c) c = &contacts[contact_count++];
        *c = nc;
        rc = contacts_save();
    }
    sodium_memzero(&nc, sizeof(nc));
    if (rc != MPCP_OK) return rc;
    char hp[160];
    dt3_hostport(c->host, c->port, hp, sizeof(hp));
    printf("  -> %s = %s%s\n", c->alias, hp, c->paired ? "" : "  (not paired: needs a one-time code each time)");
    dt_contact_event(c);
    return rc;
}

static int dt_do_contact_remove(dt_run_t *r)
{
    const char *name = dt_val(r, "name");
    int rc = contacts_load();
    if (rc != MPCP_OK) return rc;
    mpcp_contact_t *c = contact_find(name);
    if (!c) return dt_no_contact(name);
    char q[160];
    snprintf(q, sizeof(q), "  Delete %s%s?", c->alias, c->paired ? " and its pairing" : "");
    if (!dt_sure(r, q)) return DT3_ERR(MPCP_ERR_PARAM, "%s was not deleted", c->alias);
    contacts[c - contacts] = contacts[--contact_count];
    sodium_memzero(&contacts[contact_count], sizeof(contacts[0]));
    if ((rc = contacts_save()) == MPCP_OK) printf("  -> deleted '%s'\n", name);
    return rc;
}

static bool dt_same_code(const char *typed, const char *code)
{
    for (;; typed++, code++) {
        while (*typed == ' ' || *typed == '-') typed++;
        while (*code == ' ') code++;
        if (*typed != *code) return false;
        if (!*code) return true;
    }
}

/* The other device proved nothing yet: only the person (or the script that
 * asked the other device) can tell that both show the same safety code. */
static int dt_pair_confirm(const dt_run_t *r, const char *code)
{
    char in[64] = { 0 };
    bool got = r->ask ? read_line("  Does the other screen show the same safety code? [y/N, or type it] ", in, sizeof(in)) == 0
                      : read_input(in, sizeof(in)) != NULL;
    char *t = strip(in);
    if (got && (dt_same_code(t, code) || (r->ask && (t[0] == 'y' || t[0] == 'Y')))) return MPCP_OK;
    if (!got && !r->ask) return dt3_no_input("the other device's safety code");
    int rc = DT3_ERR(MPCP_ERR_MIDDLE, "the safety codes were not confirmed to be the same: not saved");
    dt3_hint("pair again, and only over a channel you trust");
    return rc;
}

/* contact/invite shows a code, contact/join takes it. */
static int dt_do_pair(dt_run_t *r)
{
    mpcp_config_t *cfg = r->cfg;
    const bool inviter = !strcmp(r->m->name, "invite");
    const char *addr = dt_val(r, "address"), *want = dt_val(r, "name"), *limit = dt_val(r, "timeout");
    int rc = contacts_load();
    if (rc != MPCP_OK) return rc;
    if (want && !contact_alias_ok(want)) return dt3_alias_bad(want);
    if (want && !contact_find(want) && contact_count >= MAX_CONTACTS) return dt3_contacts_full();
    if (!want && !r->ask) return DT3_ERR(MPCP_ERR_PARAM, "--name is needed: what to call the other device");
    if (want && contact_find(want) && !dt_val(r, "replace") && !r->ask)
        return DT3_ERR(MPCP_ERR_PARAM, "there is a contact called '%s' already (--replace pairs it anew)", want);
    banner("Pair with a contact");
    printf("  Pairing links two devices once. Afterwards transfers between you need\n"
           "  no PSK, and server mode accepts only paired contacts.\n");
    uint8_t my_sk[64], my_pk[32];
    if ((rc = dt3_identity(cfg, my_sk, my_pk)) != MPCP_OK) return rc;
    sodium_memzero(my_sk, sizeof(my_sk));
    char fp[20], in[256] = { 0 };
    dt3_id_fp(my_pk, fp);
    printf("  This device's identity: %s\n", fp);
    dt3_peer_t peer = { .n = 0 };
    mpcp_contact_t *c = NULL;
    if (inviter && !dt_val(r, "psk-file")) {
        if ((rc = mpcp_generate_psk(cfg->psk, sizeof(cfg->psk))) != MPCP_OK) return rc;
        ui_show_code("Pairing code", cfg->psk);
    } else if ((rc = dt_get_code(r)) != MPCP_OK) return rc;
    if (addr) snprintf(in, sizeof(in), "%s", addr);
    else if (inviter && r->ask)
        (void)read_line("  Their address, only if you are both behind NAT [Enter = just listen]: ", in, sizeof(in));
    if (in[0] && dt3_resolve_peer(in, &peer, &c) != 1) return MPCP_ERR_PARAM;
    dt3_pairing_t P;
    dt3_addr_t seen;
    r->said = true;
    rc = dt3_pair_connect(cfg, inviter, &peer, my_pk, limit ? (uint32_t)atoi(limit) : inviter ? 0u : 180u, &P, &seen);
    if (rc != MPCP_OK) return rc;
    r->said = false;
    dt3_id_fp(P.pk, fp);
    banner("Confirm");
    printf("  Other device's identity : %s\n", fp);
    printf("  Safety code             : %s\n", P.code);
    dt_event("safety", "s:code", P.code, "s:identity", fp, NULL);
    rc = dt_pair_confirm(r, P.code);
    char alias[ALIAS_LEN] = { 0 };
    if (rc == MPCP_OK) rc = contacts_load();
    for (bool ok = false; rc == MPCP_OK && !ok;) {
        if (want) snprintf(alias, sizeof(alias), "%s", want);
        else if (read_line("  Name for this contact (letters, digits, - _ .): ", alias, sizeof(alias)) != 0)
            rc = dt3_no_input("a name");
        if (rc != MPCP_OK) break;
        ok = contact_alias_ok(alias);
        if (!ok) printf("  Invalid name.\n");
        else if (contact_find(alias) && r->ask && !dt_val(r, "replace")) ok = ask_yn("  That name exists. Replace it?", false);
        if (!ok) want = NULL;
    }
    char defaddr[128];
    dt3_pair_default_addr(&P, &seen, defaddr, sizeof(defaddr));
    if (rc == MPCP_OK) printf("  Address stored for %s. Server mode only accepts it from this address\n"
                              "  (IPv6: from its /64 network); a dynamic-DNS hostname also works if it changes.\n", alias);
    while (rc == MPCP_OK) {
        char prompt[200];
        snprintf(prompt, sizeof(prompt), "  Address [%s]: ", defaddr);
        in[0] = '\0';
        if (!want) (void)read_line(prompt, in, sizeof(in));
        rc = dt3_pair_store(cfg, alias, in[0] ? in : defaddr, &P, &seen, inviter);
        if (rc != MPCP_ERR_PARAM || !in[0]) break;
        printf("  Cannot parse that address (IPv6: [2001:db8::1]:10000).\n");
        rc = MPCP_OK;
    }
    sodium_memzero(&P, sizeof(P));
    if (rc != MPCP_OK || !(c = contact_find(alias))) return rc;
    char hp[160];
    dt3_hostport(c->host, c->port, hp, sizeof(hp));
    printf("  -> paired with %s (%s)\n", alias, hp);
    dt_contact_event(c);
    return rc;
}

/* --- server/ --- */
static int dt_do_server(dt_run_t *r)
{
    r->said = true;
    return run_server(r->cfg);
}

enum { DT_MAX_ITEMS = 1024 };

/* What waits in the outboxes, oldest (sent first) first. */
static int dt_outbox_scan(const mpcp_config_t *cfg, dt3_qitem_t *q, int cap)
{
    int n = 0;
    for (int i = 0; i < contact_count; i++) {
        char dir[1000];
        if (!contacts[i].paired) continue;
        snprintf(dir, sizeof(dir), "%s/outbox/%.63s", cfg->server_dir, contacts[i].alias);
        DIR *d = opendir(dir);
        if (!d && errno != ENOENT) dt_warn("server/outbox", "open %s", dir);
        const int first = n;
        for (struct dirent *de; d && (de = readdir(d)) != NULL && n < cap;) {
            struct stat st;
            if (!dt3_outbox_item(dir, de->d_name, q[n].path, sizeof(q[n].path), &st)) continue;
            snprintf(q[n].alias, sizeof(q[n].alias), "%.63s", contacts[i].alias);
            (void)snprintf(q[n].name, sizeof(q[n].name), "%.*s%s", (int)sizeof(q[n].name) - 2, de->d_name, S_ISDIR(st.st_mode) ? "/" : "");
            q[n].size = S_ISDIR(st.st_mode) ? 0 : (uint64_t)st.st_size;
            q[n].when = st.st_mtime;
            int at = n++;
            const dt3_qitem_t it = q[at];
            for (; at > first && (q[at - 1].when > it.when ||
                                  (q[at - 1].when == it.when && strcmp(q[at - 1].path, it.path) > 0)); at--)
                q[at] = q[at - 1];
            q[at] = it;
        }
        if (d) closedir(d);
    }
    return n;
}

static void dt_item_events(const dt3_qitem_t *q, int n)
{
    for (int i = 0; i < n; i++) {
        char ts[32];
        struct tm tmv;
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", gmtime_r(&q[i].when, &tmv));
        dt_event("item", "d:number", i + 1, "s:peer", q[i].alias, "s:name", q[i].name, "u:size", q[i].size,
                 "s:when", ts, "s:path", q[i].path, NULL);
    }
}

/* server/inbox and server/outbox */
static int dt_do_box(dt_run_t *r)
{
    const bool in = !strcmp(r->m->name, "inbox");
    int rc = contacts_load();
    if (rc != MPCP_OK) return rc;
    dt3_qitem_t *q = calloc(DT_MAX_ITEMS, sizeof(*q));
    if (!q) return DT3_SYS(MPCP_ERR_ALLOC, "list the %s", r->m->name);
    int n = in ? dt3_inbox_scan(r->cfg, q, DT_MAX_ITEMS) : dt_outbox_scan(r->cfg, q, DT_MAX_ITEMS);
    dt3_box_print(q, n, in);
    dt_item_events(q, n);
    free(q);
    return MPCP_OK;
}

/* server/release and server/delete: ITEM is a number, or ALIAS/NAME */
static int dt_do_item(dt_run_t *r)
{
    const mpcp_config_t *cfg = r->cfg;
    const char *item = dt_val(r, "item"), *into = dt_val(r, "into");
    dt3_qitem_t *q = calloc(DT_MAX_ITEMS, sizeof(*q));
    if (!q) return DT3_SYS(MPCP_ERR_ALLOC, "list the inbox");
    int n = dt3_inbox_scan(cfg, q, DT_MAX_ITEMS), rc = MPCP_OK;
    const dt3_qitem_t *it = dt_digits(item) && atoi(item) >= 1 && atoi(item) <= n ? &q[atoi(item) - 1] : NULL;
    for (int i = 0; i < n && !it; i++) {
        size_t l = strlen(q[i].alias);
        if (!strncmp(item, q[i].alias, l) && item[l] == '/' && !strcmp(item + l + 1, q[i].name)) it = &q[i];
    }
    char def[900], dest[PATH_MAX], ask[400];
    if (!it) {
        rc = dt3_as(DT_EX_NOINPUT, DT3_ERR(MPCP_ERR_PARAM, "there is no item '%s' in the inbox (a number, or CONTACT/NAME)", item));
        dt3_hint("delta-t server/inbox lists %d item(s)", n);
    } else if (!strcmp(r->m->name, "release")) {
        snprintf(def, sizeof(def), "%s/released/%s", cfg->server_dir, it->alias);
        expand_tilde(into ? into : def, dest, sizeof(dest));
        rc = dt3_release(cfg, it, dest, r->saved, sizeof(r->saved));
        r->said = true;
        if (rc == MPCP_OK) dt_event("saved", "s:path", r->saved, NULL);
    } else {
        snprintf(ask, sizeof(ask), "  Delete %s from %s for good?", it->name, it->alias);
        if (!dt_sure(r, ask)) rc = DT3_ERR(MPCP_ERR_PARAM, "%s was not deleted", it->name);
        else {
            dt3_xfer_t x;
            memset(&x, 0, sizeof(x));
            snprintf(x.name, sizeof(x.name), "%s", it->name);
            x.size = it->size;
            if (unlink(it->path) != 0) rc = DT3_SYS(MPCP_ERR_IO, "remove %s", it->path);
            const dt3_cause_t why = g_cause;
            dt3_log(cfg, "DELETE", it->alias, NULL, NULL, &x, rc, "deleted from quarantine");
            g_cause = why;
            if (rc == MPCP_OK) printf("Deleted %s\n", it->name);
        }
    }
    free(q);
    return rc;
}

/* src, a file or a folder, to dst, which is not there yet.  Links and
 * special files inside it are left out, as when sending. */
static int dt_copy(const char *src, const char *dst, int depth)
{
    struct stat st;
    if ((depth ? lstat(src, &st) : stat(src, &st)) != 0) return DT3_SYS(MPCP_ERR_IO, "%s", src);
    if (depth && (S_ISLNK(st.st_mode) || dt3_is_reparse(src) || !(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)))) {
        dt_warnx("server/offer", "%s: a link or special file - left out", src);
        return MPCP_OK;
    }
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return DT3_ERR(MPCP_ERR_PARAM, "%s is neither a file nor a folder", src);
    if (S_ISDIR(st.st_mode)) {
        if (depth > 64) return DT3_ERR(MPCP_ERR_PARAM, "%s: folders nested too deep", src);
        if (mkdir(dst, 0700) != 0) return DT3_SYS(MPCP_ERR_IO, "mkdir %s", dst);
        DIR *d = opendir(src);
        if (!d) return DT3_SYS(MPCP_ERR_IO, "open %s", src);
        int rc = MPCP_OK;
        for (struct dirent *de; rc == MPCP_OK && (de = readdir(d)) != NULL;) {
            char a[PATH_MAX], b[PATH_MAX];
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            if (!ui_join(src, de->d_name, a, sizeof(a)) || !ui_join(dst, de->d_name, b, sizeof(b)))
                rc = DT3_ERR(MPCP_ERR_PARAM, "%s/%s: path too long", src, de->d_name);
            else rc = dt_copy(a, b, depth + 1);
        }
        closedir(d);
        return rc;
    }
    int in = open(src, O_RDONLY | O_CLOEXEC | (depth ? O_NOFOLLOW : 0));
    if (in < 0) return DT3_SYS(MPCP_ERR_IO, "open %s", src);
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600), rc = MPCP_OK;
    if (out < 0) rc = DT3_SYS(MPCP_ERR_IO, "create %s", dst);
    enum { PART = 1 << 18 };
    uint8_t *b = malloc(PART);
    if (!b && rc == MPCP_OK) rc = DT3_SYS(MPCP_ERR_ALLOC, "copy %s", src);
    while (rc == MPCP_OK) {
        ssize_t n = read(in, b, PART);
        if (n < 0 && errno == EINTR && !g_dt3_interrupted) continue;
        if (g_dt3_interrupted) rc = dt3_stopped();
        else if (n < 0) rc = DT3_SYS(MPCP_ERR_IO, "read %s", src);
        else if (n == 0) break;
        else if (dt3_write_all(out, b, (size_t)n) != MPCP_OK) rc = DT3_SYS(MPCP_ERR_IO, "write %s", dst);
    }
    free(b);
    close(in);
    if (out >= 0 && close(out) != 0 && rc == MPCP_OK) rc = DT3_SYS(MPCP_ERR_IO, "write %s", dst);
    return rc;
}

/* A copy into the outbox: complete under a name the server skips, then renamed. */
static int dt_do_offer(dt_run_t *r)
{
    const char *to = dt_val(r, "to");
    char src[PATH_MAX], real[PATH_MAX], dir[900], tmp[1000], out[1200];
    int rc = contacts_load();
    if (rc != MPCP_OK) return rc;
    const mpcp_contact_t *c = contact_find(to);
    if (!c) return dt_no_contact(to);
    if (!c->paired) return dt3_as(DT_EX_NOUSER, DT3_ERR(MPCP_ERR_PARAM, "%s is not paired: a server only deals with paired contacts", to));
    expand_tilde(dt_val(r, "path"), src, sizeof(src));
    if (!realpath(src, real)) return DT3_SYS(MPCP_ERR_IO, "%s", src);
    const char *name = strrchr(real, '/');
    name = name ? name + 1 : real;
    if (!*name) return DT3_ERR(MPCP_ERR_PARAM, "%s has no name to offer it under", src);
    snprintf(dir, sizeof(dir), "%s/outbox/%s", r->cfg->server_dir, c->alias);
    if ((rc = mkdir_p(dir)) != MPCP_OK) return rc;
    const size_t l = strlen(real);
    if (!realpath(dir, src)) return DT3_SYS(MPCP_ERR_IO, "%s", dir);
    if (!strncmp(src, real, l) && (src[l] == '/' || !src[l])) /* the copy would copy itself */
        return DT3_ERR(MPCP_ERR_PARAM, "%s has the outbox in it", real);
    snprintf(tmp, sizeof(tmp), "%s/.offer-%08x", dir, (unsigned)randombytes_random());
    dt3_sigsave_t old_sa;
    dt3_sigint_install(&old_sa);
    rc = dt_copy(real, tmp, 0);
    if (rc == MPCP_OK && !dt3_pick_path(dir, name[0] == '.' ? name + strspn(name, ".") : name, "", out, sizeof(out)))
        rc = DT3_ERR(MPCP_ERR_IO, "%s/%s: no free name", dir, name);
    if (rc == MPCP_OK && rename(tmp, out) != 0) rc = DT3_SYS(MPCP_ERR_IO, "rename %s to %s", tmp, out);
    if (rc != MPCP_OK) dt3_rm_rf(tmp);
    dt3_sigint_restore(&old_sa);
    if (rc != MPCP_OK) return rc;
    printf("  -> %s gets %s from the server (delta-t server/start)\n", c->alias, strrchr(out, '/') + 1);
    snprintf(r->saved, sizeof(r->saved), "%s", out);
    dt_event("saved", "s:path", out, NULL);
    return rc;
}

/* --- log/ --- */
static int dt_do_log(dt_run_t *r)
{
    const char *n = dt_val(r, "tail");
    return dt3_log_tail(r->cfg->log_file, n && atoi(n) > 0 ? atoi(n) : 20);
}

static int dt_do_log_verify(dt_run_t *r)
{
    const char *path = r->cfg->log_file;
    long bad = 0, n = dt3_log_verify(path, &bad);
    if (n < 0) return DT3_SYS(MPCP_ERR_IO, "open %s", path);
    if (bad) return DT3_ERR(MPCP_ERR_CRYPTO, "%s:%ld: TAMPERED: the hash chain breaks here (%ld lines)", path, bad, n);
    printf("intact: %ld entries, hash chain verified\n", n);
    return MPCP_OK;
}

/* --- config/ --- */
static const struct {
    const char *key;
    dt_kind_t kind;
    const char *help;
} dt_keys[] = {
    { "profile", DTK_TEXT, "default, fast, stealth or lan: sets several others" },
    { "download_dir", DTK_DIR, "where received files go" },
    { "server_dir", DTK_DIR, "inbox, outbox and released files of server mode" },
    { "port_base", DTK_NUMBER, "UDP port of this device" },
    { "nat_mode", DTK_TEXT, "auto = find a way through the router, direct = LAN only" },
    { "stun", DTK_FLAG, "ask public STUN servers for the internet address" },
    { "upnp_permanent", DTK_FLAG, "accept router port forwards that never expire" },
    { "rate_limit_kbps", DTK_NUMBER, "speed limit in KB/s, 0 = none" },
    { "pad_traffic", DTK_FLAG, "pad packets, so that sizes tell nothing" },
    { "ghost_chunks_enabled", DTK_FLAG, "send decoy packets" },
    { "ghost_chunk_min", DTK_NUMBER, "decoys per batch, at least" },
    { "ghost_chunk_max", DTK_NUMBER, "decoys per batch, at most" },
    { "slow_mode", DTK_FLAG, "slow, irregular pace" },
    { "tripwire", DTK_FLAG, "end the session on signs of interception" },
    { "canary_log", DTK_FILE, "where the tripwire writes what it saw" },
    { "log_file", DTK_FILE, "the transaction log" },
    { "file_picker", DTK_TEXT, "window or terminal" },
    { "zstd_level", DTK_NUMBER, "compression level" },
    { "auth_mode", DTK_TEXT, "psk = codes allowed, ed25519 = paired contacts only" },
    { "auth_keydir", DTK_DIR, "where this device's identity key is" },
    { "psk_min_entropy", DTK_NUMBER, "how strong a code must be, in bits" },
};
enum { DT_NKEYS = sizeof(dt_keys) / sizeof(dt_keys[0]) };

/* What key is set to, as it would be written in the file. */
static const char *dt_key_get(const mpcp_config_t *c, const char *key, char *out, size_t cap)
{
    const struct { const char *key, *s; } text[] = {
        { "profile", c->profile }, { "download_dir", c->download_dir }, { "server_dir", c->server_dir },
        { "nat_mode", c->nat_mode == MPCP_NAT_DIRECT ? "direct" : "auto" }, { "canary_log", c->canary_log },
        { "log_file", c->log_file }, { "file_picker", c->gui_picker ? "window" : "terminal" },
        { "auth_mode", c->auth_mode == MPCP_AUTH_ED25519 ? "ed25519" : "psk" }, { "auth_keydir", c->auth_keydir },
        { "stun", c->stun ? "true" : "false" }, { "upnp_permanent", c->upnp_permanent ? "true" : "false" },
        { "pad_traffic", c->pad_traffic ? "true" : "false" }, { "slow_mode", c->slow_mode ? "true" : "false" },
        { "ghost_chunks_enabled", c->ghost_chunks_enabled ? "true" : "false" }, { "tripwire", c->tripwire ? "true" : "false" },
    };
    const struct { const char *key; long v; } num[] = {
        { "port_base", c->port_base }, { "rate_limit_kbps", (long)c->rate_limit_kbps }, { "zstd_level", c->zstd_level },
        { "ghost_chunk_min", (long)c->ghost_chunk_min }, { "ghost_chunk_max", (long)c->ghost_chunk_max },
        { "psk_min_entropy", (long)c->psk_min_entropy },
    };
    for (size_t i = 0; i < sizeof(text) / sizeof(text[0]); i++)
        if (!strcmp(key, text[i].key)) snprintf(out, cap, "%s", text[i].s);
    for (size_t i = 0; i < sizeof(num) / sizeof(num[0]); i++)
        if (!strcmp(key, num[i].key)) snprintf(out, cap, "%ld", num[i].v);
    return out;
}

static int dt_do_config(dt_run_t *r)
{
    const char *only = dt_val(r, "key");
    char v[600], path[512];
    const char *home = getenv("HOME");
    const size_t hl = home ? strlen(home) : 0;
    bool any = false;
    if (!only) printf("  %-21s %-37s %s\n  %-21s %-37s %s\n", "Name", "Current Setting", "Description", "----", "---------------", "-----------");
    for (int i = 0; i < DT_NKEYS; i++) {
        if (only && strcasecmp(only, dt_keys[i].key) != 0) continue;
        any = true;
        dt_key_get(r->cfg, dt_keys[i].key, v, sizeof(v));
        if (only) printf("%s\n", v);
        else {
            const bool in = hl > 1 && !strncmp(v, home, hl) && v[hl] == '/'; /* ~/... is easier to read */
            char shown[610];
            snprintf(shown, sizeof(shown), "%s%s", in ? "~" : "", in ? v + hl : v);
            printf("  %-21s %-37s %s\n", dt_keys[i].key, shown, dt_keys[i].help);
        }
        dt_event("setting", "s:key", dt_keys[i].key, "s:value", v, NULL);
    }
    if (!any) return DT3_ERR(MPCP_ERR_PARAM, "there is no setting called '%s'", only);
    mpcp_config_path(path, sizeof(path));
    if (!only) printf("\n  Saved in %s\n", path);
    return MPCP_OK;
}

/* config/set and config/unset: checked before anything is written */
static int dt_do_config_set(dt_run_t *r)
{
    const char *key = dt_val(r, "key"), *val = dt_val(r, "value");
    char v[PATH_MAX], back[600];
    int k = 0, rc;
    while (k < DT_NKEYS && strcasecmp(key, dt_keys[k].key) != 0) k++;
    if (k == DT_NKEYS) {
        rc = DT3_ERR(MPCP_ERR_PARAM, "there is no setting called '%s'", key);
        dt3_hint("delta-t config/show lists them");
        return rc;
    }
    key = dt_keys[k].key;
    const dt_kind_t kind = dt_keys[k].kind;
    back[0] = '\0';
    if (val) {
        const bool place = kind == DTK_DIR || kind == DTK_FILE;
        if (place) {
            expand_tilde(val, v, sizeof(v));
            if (!dt3_path_root(v)) return DT3_ERR(MPCP_ERR_PARAM, "%s: '%s' is not a full path", key, val);
            if (kind == DTK_DIR && (rc = mkdir_p(v)) != MPCP_OK) return rc;
        } else snprintf(v, sizeof(v), "%s", val);
        static mpcp_config_t t; /* not on the stack: holds a code's buffer */
        bool b = false;
        mpcp_config_defaults(&t);
        bool ok = !strcmp(key, "profile") ? mpcp_profile_apply(&t, v) == 0 : apply_kv(&t, key, v) == 0;
        dt_key_get(&t, key, back, sizeof(back));
        if (kind == DTK_FLAG) ok = ok && parse_bool(v, &b);
        else if (kind == DTK_NUMBER) ok = ok && dt_digits(v) && atol(back) == atol(v);
        else if (!place) ok = ok && !strcasecmp(back, v);
        else ok = ok && !strcmp(back, v); /* not cut short */
        if (!ok) return DT3_ERR(MPCP_ERR_PARAM, "'%s' is not a value for %s (%s)", val, key, dt_keys[k].help);
    }
    if (!strcmp(key, "profile")) /* it sets these: they would win over it */
        for (int i = 0; ui_profile_keys[i]; i++)
            if ((rc = mpcp_config_set(ui_profile_keys[i], NULL)) != MPCP_OK) return rc;
    if ((rc = mpcp_config_set(key, val ? back : NULL)) != MPCP_OK) return rc;
    mpcp_config_defaults(r->cfg);
    if ((rc = mpcp_config_load_default(r->cfg)) != MPCP_OK) return rc;
    dt_key_get(r->cfg, key, back, sizeof(back));
    printf("  %s = %s\n", key, back);
    dt_event("setting", "s:key", key, "s:value", back, NULL);
    return rc;
}

/* --- system/ --- */
static int dt_do_id(dt_run_t *r)
{
    uint8_t sk[64], pk[32];
    int rc = dt3_identity(r->cfg, sk, pk);
    sodium_memzero(sk, sizeof(sk));
    if (rc != MPCP_OK) return rc;
    char fp[20];
    dt3_id_fp(pk, fp);
    printf("%s\n", fp);
    dt_event("id", "s:identity", fp, NULL);
    return rc;
}

static int dt_do_version(dt_run_t *r)
{
    (void)r;
    printf("delta-t %s, protocol %u, pairing %u\n", DT_VERSION, DT3_VERSION, DT3_PAIR_VERSION);
    dt_event("version", "s:version", DT_VERSION, "d:protocol", (int)DT3_VERSION, "d:pairing", (int)DT3_PAIR_VERSION, NULL);
    return MPCP_OK;
}

static int dt_do_test(dt_run_t *r)
{
    int a = main_test(), b = dt_val(r, "full") ? run_selftest() : 0;
    return a || b ? dt3_as(DT_EX_SOFTWARE, DT3_ERR(MPCP_ERR_UNSUPPORTED, "a test failed: see [FAIL] above")) : MPCP_OK;
}

static int dt_do_bench(dt_run_t *r)
{
    (void)r;
    return run_bench() ? dt3_as(DT_EX_SOFTWARE, DT3_ERR(MPCP_ERR_UNSUPPORTED, "the benchmark failed")) : MPCP_OK;
}

/* Every exit status and error code; or only the one asked for. */
static int dt_do_errors(dt_run_t *r)
{
    const char *only = dt_val(r, "code");
    char num[16];
    bool any = false;
    for (int part = 0; part < 3; part++) {
        const size_t n = part == 0 ? DT_NEXITS : part == 1 ? MPCP_NERRS : DT_NERRNOS;
        if (!only) printf("%s%s\n", part ? "\n" : "", part == 0 ? "Exit status" : part == 1 ? "Delta-T codes" : "System errors (errno)");
        for (size_t i = 0; i < n; i++) {
            const int v = part == 0 ? (int)dt_exits[i].ex : part == 1 ? (int)mpcp_errs[i].rc : dt_errnos[i].e;
            const char *name = part == 0 ? dt_exits[i].name : part == 1 ? mpcp_errs[i].name : dt_errnos[i].name;
            const char *text = part == 0 ? dt_exits[i].text : part == 1 ? mpcp_errs[i].text : dt_errnos[i].text;
            snprintf(num, sizeof(num), "%d", v);
            if (only && strcasecmp(only, name) != 0 && strcmp(only, num) != 0) continue;
            any = true;
            printf("  %4d  %-21s %s\n", v, name, text);
            dt_event("meaning", "s:kind", part == 0 ? "exit" : part == 1 ? "code" : "errno", "d:number", v, "s:name", name,
                     "s:text", text, NULL);
        }
    }
    return any ? MPCP_OK : DT3_ERR(MPCP_ERR_PARAM, "no exit status, code or errno is called '%s'", only);
}

#define DT_TIMEOUT(d) { "timeout", "SECONDS", DTK_NUMBER, false, d, "give up after this long, 0 = never" }
#define DT_CODE_FILE(d) { "psk-file", "FILE", DTK_FILE, false, d, "file with the one-time code, - = stdin" }
#define DT_YES { "yes", NULL, DTK_FLAG, false, "asks, on a terminal", "do not ask" }

static const dt_mod_t dt_mods[] = {
    { "transfer", "send", "send a file or folder", dt_do_transfer, 1, DT_NET | DT_TALK,
      { { "path", "PATH", DTK_FILE, false, "pick one", "file or folder to send" },
        { "to", "PEER", DTK_PEER, true, NULL, "a contact's name, or ADDRESS[:PORT]" },
        DT_CODE_FILE("asks, if one is needed"),
        DT_TIMEOUT("180") },
      "A paired contact needs no code. Anyone else needs the same one-time code on both\n"
      "sides: transfer/code makes one, or leave the question for it empty." },
    { "transfer", "recv", "receive a file or folder", dt_do_transfer, 1, DT_NET | DT_TALK,
      { { "out", "PATH", DTK_DIR, false, "download_dir in the settings", "folder, or file name to save as" },
        { "from", "PEER", DTK_PEER, false, "any paired contact", "only this contact, or ADDRESS[:PORT]" },
        DT_CODE_FILE("asks, if one is needed"),
        DT_TIMEOUT("0") },
      "With --from NAME of a contact that runs a server, this collects the oldest item that\n"
      "waits in its outbox for you." },
    { "transfer", "code", "make a one-time code", dt_do_code, 0, 0, { { 0 } },
      "Goes to stdout alone. Keep it in a file only you can read, and use it once." },

    { "contact", "list", "contacts and how they are reached", dt_do_contacts, 0, 0, { { 0 } }, NULL },
    { "contact", "invite", "pair: show a code for the other device", dt_do_pair, 1, DT_NET,
      { { "address", "ADDRESS", DTK_PEER, false, "waits for them", "the other device, if you are both behind NAT" },
        { "name", "NAME", DTK_TEXT, false, "asks", "what to call the other device" },
        DT_CODE_FILE("makes one"),
        DT_TIMEOUT("0"),
        { "replace", NULL, DTK_FLAG, false, "asks", "a contact of that name may be replaced" } },
      "Pairing links two devices once: no codes after that. Both show a safety code, which\n"
      "must be the same. With --json it is read from stdin: the one the other device shows." },
    { "contact", "join", "pair: enter the code of the other device", dt_do_pair, 1, DT_NET,
      { { "address", "ADDRESS", DTK_PEER, true, NULL, "the device that shows the code" },
        { "name", "NAME", DTK_TEXT, false, "asks", "what to call the other device" },
        DT_CODE_FILE("asks"),
        DT_TIMEOUT("180"),
        { "replace", NULL, DTK_FLAG, false, "asks", "a contact of that name may be replaced" } },
      "Pairing links two devices once: no codes after that. Both show a safety code, which\n"
      "must be the same. With --json it is read from stdin: the one the other device shows." },
    { "contact", "add", "a contact without pairing: an address with a name", dt_do_contact_set, 2, DT_TALK,
      { { "name", "NAME", DTK_TEXT, true, NULL, "letters, digits, - _ ." },
        { "address", "ADDRESS", DTK_TEXT, true, NULL, "HOST, HOST:PORT or [IPv6]:PORT" } }, NULL },
    { "contact", "address", "change a contact's address", dt_do_contact_set, 2, DT_TALK,
      { { "name", "NAME", DTK_CONTACT, true, NULL, "the contact" },
        { "address", "ADDRESS", DTK_TEXT, true, NULL, "HOST, HOST:PORT or [IPv6]:PORT" } }, NULL },
    { "contact", "remove", "delete a contact and its pairing", dt_do_contact_remove, 1, DT_TALK,
      { { "name", "NAME", DTK_CONTACT, true, NULL, "the contact" }, DT_YES }, NULL },

    { "server", "start", "always on: paired contacts send and collect", dt_do_server, 0, DT_NET | DT_TALK, { { 0 } },
      "Runs until Ctrl-C (or SIGTERM). What arrives is locked in the inbox until released." },
    { "server", "inbox", "what arrived, still locked", dt_do_box, 0, 0, { { 0 } }, NULL },
    { "server", "release", "unlock an item of the inbox", dt_do_item, 1, DT_TALK,
      { { "item", "ITEM", DTK_ITEM, true, NULL, "its number, or CONTACT/NAME" },
        { "into", "FOLDER", DTK_DIR, false, "server_dir/released/CONTACT", "where to put it" } }, NULL },
    { "server", "delete", "delete an item of the inbox", dt_do_item, 1, DT_TALK,
      { { "item", "ITEM", DTK_ITEM, true, NULL, "its number, or CONTACT/NAME" }, DT_YES }, NULL },
    { "server", "offer", "put a copy in a contact's outbox", dt_do_offer, 1, DT_TALK,
      { { "path", "PATH", DTK_FILE, true, NULL, "file or folder" },
        { "to", "NAME", DTK_CONTACT, true, NULL, "the paired contact that may collect it" } }, NULL },
    { "server", "outbox", "what waits to be collected", dt_do_box, 0, 0, { { 0 } }, NULL },

    { "log", "show", "the transaction log", dt_do_log, 0, 0,
      { { "tail", "N", DTK_NUMBER, false, "20", "how many lines, from the end" } }, NULL },
    { "log", "verify", "was a line changed or removed?", dt_do_log_verify, 0, DT_TALK, { { 0 } }, NULL },

    { "config", "show", "settings", dt_do_config, 1, 0,
      { { "key", "KEY", DTK_KEY, false, "all of them", "only this one" } }, NULL },
    { "config", "set", "change a setting", dt_do_config_set, 2, DT_TALK,
      { { "key", "KEY", DTK_KEY, true, NULL, "the setting" }, { "value", "VALUE", DTK_TEXT, true, NULL, "what to set it to" } }, NULL },
    { "config", "unset", "a setting back to its default", dt_do_config_set, 1, DT_TALK,
      { { "key", "KEY", DTK_KEY, true, NULL, "the setting" } }, NULL },

    { "system", "id", "this device's identity", dt_do_id, 0, 0, { { 0 } }, NULL },
    { "system", "version", "version of the program and its protocols", dt_do_version, 0, 0, { { 0 } }, NULL },
    { "system", "errors", "what exit statuses and error codes mean", dt_do_errors, 1, 0,
      { { "code", "CODE", DTK_TEXT, false, "all of them", "only this number or name" } }, NULL },
    { "system", "test", "does everything work here?", dt_do_test, 0, DT_TALK,
      { { "full", NULL, DTK_FLAG, false, "no", "with real transfers over loopback (about a minute)" } }, NULL },
    { "system", "bench", "speed of encryption and transfer", dt_do_bench, 0, DT_TALK, { { 0 } }, NULL },
};
enum { DT_NMODS = sizeof(dt_mods) / sizeof(dt_mods[0]) };

/* Short names, and the command line of earlier versions: cmd, with flag
 * among its arguments, means mod; the flag's value is that of option as. */
static const struct {
    const char *cmd, *flag, *mod, *as;
} dt_short[] = {
    { "send", NULL, "transfer/send", NULL },
    { "recv", NULL, "transfer/recv", NULL },
    { "receive", NULL, "transfer/recv", NULL },
    { "code", NULL, "transfer/code", NULL },
    { "contacts", NULL, "contact/list", NULL },
    { "pair", "--invite", "contact/invite", NULL },
    { "pair", "--join", "contact/join", "address" },
    { "invite", NULL, "contact/invite", NULL },
    { "join", NULL, "contact/join", NULL },
    { "serve", NULL, "server/start", NULL },
    { "inbox", "--release", "server/release", "item" },
    { "inbox", "--delete", "server/delete", "item" },
    { "inbox", NULL, "server/inbox", NULL },
    { "outbox", NULL, "server/outbox", NULL },
    { "offer", NULL, "server/offer", NULL },
    { "release", NULL, "server/release", NULL },
    { "log", "--verify", "log/verify", NULL },
    { "log", NULL, "log/show", NULL },
    { "id", NULL, "system/id", NULL },
    { "errors", NULL, "system/errors", NULL },
    { "version", NULL, "system/version", NULL },
    { "--version", NULL, "system/version", NULL },
    { "test", NULL, "system/test", NULL },
    { "bench", NULL, "system/bench", NULL },
    { "--test", NULL, "system/test", NULL },
    { "--selftest", NULL, "system/test", "full" },
    { "--bench", NULL, "system/bench", NULL },
};
enum { DT_NSHORT = sizeof(dt_short) / sizeof(dt_short[0]) };

static const dt_mod_t *dt_mod(const char *path)
{
    for (int i = 0; i < DT_NMODS; i++) {
        size_t l = strlen(dt_mods[i].dir);
        if (!strncmp(path, dt_mods[i].dir, l) && path[l] == '/' && !strcmp(path + l + 1, dt_mods[i].name)) return &dt_mods[i];
    }
    return NULL;
}

/* The folder called name ("server" or "server/"); NULL = none. */
static const char *dt_dir(const char *name)
{
    for (int i = 0; i < DT_NMODS; i++) {
        size_t l = strlen(dt_mods[i].dir);
        if (!strncmp(name, dt_mods[i].dir, l) && (!name[l] || !strcmp(name + l, "/"))) return dt_mods[i].dir;
    }
    return NULL;
}

/* The module argv names, by the first *used words of it. */
static const dt_mod_t *dt_lookup(int argc, char *const *argv, int *used, const char **flag, const char **as)
{
    char path[80];
    const dt_mod_t *m;
    *used = 1;
    *flag = *as = NULL;
    if (argc < 1) return NULL;
    if ((m = dt_mod(argv[0])) != NULL) return m;
    if (argc > 1) {
        (void)snprintf(path, sizeof(path), "%.30s/%.30s", argv[0], argv[1]);
        if ((m = dt_mod(path)) != NULL) {
            *used = 2;
            return m;
        }
    }
    for (int i = 0; i < DT_NSHORT; i++) {
        if (strcmp(argv[0], dt_short[i].cmd) != 0) continue;
        const char *f = dt_short[i].flag;
        bool has = !f;
        for (int k = 1; f && k < argc; k++) {
            size_t l = strlen(f);
            has |= !strncmp(argv[k], f, l) && (!argv[k][l] || argv[k][l] == '=');
        }
        if (!has) continue;
        *flag = f;
        *as = dt_short[i].as;
        return dt_mod(dt_short[i].mod);
    }
    return NULL;
}

/* argv (without the program's name) into r.  r->m stays NULL for no
 * module at all: help, or a folder. */
static int dt_parse(int argc, char *const *argv, dt_run_t *r)
{
    static const char *const everywhere[] = { "--json", "--quiet", "-q", "--help", "-h" };
    int i = 0, used, pos = 0;
    for (int k = 0; k < argc && strcmp(argv[k], "--") != 0; k++) { /* first: errors depend on them */
        r->json |= !strcmp(argv[k], "--json");
        r->quiet |= !strcmp(argv[k], "--quiet") || !strcmp(argv[k], "-q");
        r->help |= !strcmp(argv[k], "--help") || !strcmp(argv[k], "-h");
    }
    bool skip = true;
    while (i < argc && skip) {
        skip = false;
        for (size_t k = 0; k < sizeof(everywhere) / sizeof(everywhere[0]); k++) skip |= !strcmp(argv[i], everywhere[k]);
        i += skip;
    }
    if (i < argc && !strcmp(argv[i], "help")) r->help = true, i++;
    if (i == argc) return r->help ? MPCP_OK : DT3_ERR(MPCP_ERR_PARAM, "nothing to do: no module given (see delta-t help)");
    const char *flag, *as;
    r->m = dt_lookup(argc - i, argv + i, &used, &flag, &as);
    if (!r->m) {
        const char *d = dt_dir(argv[i]);
        snprintf(r->path, sizeof(r->path), "%s", d ? d : "");
        if (d && (i + 1 == argc || r->help)) return MPCP_OK;
        if (d) return DT3_ERR(MPCP_ERR_PARAM, "%s/ has no module '%s' (see delta-t help %s)", d, argv[i + 1], d);
        if (!strcmp(argv[i], "pair")) return DT3_ERR(MPCP_ERR_PARAM, "which side? pair --invite shows a code, pair --join ADDRESS takes it");
        return DT3_ERR(MPCP_ERR_PARAM, "there is no command or module '%s' (see delta-t help)", argv[i]);
    }
    const dt_mod_t *m = r->m;
    snprintf(r->path, sizeof(r->path), "%s/%s", m->dir, m->name);
    if (as && !flag) r->val[dt_opt_find(m, as)] = "yes";
    bool names = true;
    for (i += used; i < argc; i++) {
        const char *k = argv[i];
        skip = false;
        if (names && !strcmp(k, "--")) {
            names = false;
            continue;
        }
        for (size_t e = 0; names && e < sizeof(everywhere) / sizeof(everywhere[0]); e++) skip |= !strcmp(k, everywhere[e]);
        if (skip) continue;
        int o = -1;
        const char *v = NULL;
        if (!names || k[0] != '-' || !k[1]) { /* a value without a name */
            while (pos < m->npos && r->val[pos]) pos++;
            if (pos >= m->npos) return DT3_ERR(MPCP_ERR_PARAM, "unexpected argument '%s'", k);
            o = pos;
            v = k;
        } else {
            char name[40];
            const char *eq = strchr(k, '=');
            size_t l = eq ? (size_t)(eq - k) : strlen(k);
            snprintf(name, sizeof(name), "%.*s", (int)(l < 39 ? l : 39), k);
            v = eq ? eq + 1 : NULL;
            if (flag && !strcmp(name, flag)) {
                if (!as) continue;
                snprintf(name, sizeof(name), "--%s", as);
            }
            if (!strcmp(name, "--from") && !strcmp(m->name, "invite")) snprintf(name, sizeof(name), "--address");
            o = strncmp(name, "--", 2) ? -1 : dt_opt_find(m, name + 2);
            if (o < 0) return DT3_ERR(MPCP_ERR_PARAM, "unknown option %s (see delta-t help %s)", name, r->path);
            if (!v && dt_opt(m, o)->kind == DTK_FLAG) v = "yes";
            if (!v && i + 1 == argc) return DT3_ERR(MPCP_ERR_PARAM, "option %s needs a value: %s", name, dt_opt(m, o)->help);
            if (!v) v = argv[++i];
        }
        bool on = true;
        int rc = dt_val_check(m, dt_opt(m, o), v, &on);
        if (rc != MPCP_OK) return rc;
        r->val[o] = on ? v : NULL;
    }
    return MPCP_OK;
}

static int dt_missing(const dt_run_t *r)
{
    for (int i = 0; i < dt_nopt(r->m); i++) {
        const dt_opt_t *o = dt_opt(r->m, i);
        if (!o->need || r->val[i]) continue;
        int rc = DT3_ERR(MPCP_ERR_PARAM, "%s%s is needed: %s", i < r->m->npos ? "" : "--", i < r->m->npos ? o->arg : o->name, o->help);
        dt3_hint("delta-t help %s", r->path);
        return rc;
    }
    return MPCP_OK;
}

/* --- help --- */
/* text, with its further lines under its start (column at). */
static void dt_wrap(const char *text, int at)
{
    int rows, cols;
    ui_term_size(&rows, &cols);
    const int room = !isatty(STDOUT_FILENO) ? 1000 : cols - at - 1 > 20 ? cols - at - 1 : 20;
    while ((int)strlen(text) > room) {
        int n = room;
        while (n > 0 && text[n] != ' ') n--;
        if (n == 0) break;
        printf("%.*s\n%*s", n, text, at, "");
        text += n + 1;
    }
    printf("%s\n", text);
}

static void dt_list(const char *dir)
{
    const char *last = "";
    const char *b = g_ui_colour ? C_BOLD : "", *z = g_ui_colour ? C_RESET : "";
    for (int i = 0; i < DT_NMODS; i++) {
        if (dir && *dir && strcmp(dir, dt_mods[i].dir) != 0) continue;
        if (strcmp(last, dt_mods[i].dir) != 0) printf("%s  %s%s/%s\n", *last ? "\n" : "", b, dt_mods[i].dir, z);
        last = dt_mods[i].dir;
        printf("    %-10s %s\n", dt_mods[i].name, dt_mods[i].help);
        dt_event("module", "s:path", last, "s:name", dt_mods[i].name, "s:help", dt_mods[i].help, NULL);
    }
}

static void dt_usage(void)
{
    printf("usage: delta-t MODULE [ARGUMENTS] [--json | --quiet]\n"
           "       delta-t help MODULE\n"
           "       delta-t                  the console\n"
           "       delta-t console FILE     console commands from a file\n\n");
    dt_list(NULL);
    printf("\n  A module is written transfer/send or transfer send. Short names work too: send, recv,\n"
           "  serve, contacts, inbox, outbox, offer, release, log, id, code, pair --invite, pair --join ADDR.\n\n"
           "  --json   one JSON object a line on stdout, all text on stderr, and no questions\n"
           "  --quiet  only results and errors, and no questions\n\n"
           "  Addresses: 203.0.113.7, 203.0.113.7:10000, host.example, [2001:db8::7]:10000\n"
           "  Exit status: 0 = done; what the others mean: delta-t errors\n");
}

static void dt_help_opt(const dt_opt_t *o, bool pos)
{
    char left[48];
    if (pos) snprintf(left, sizeof(left), "%s", o->arg);
    else snprintf(left, sizeof(left), "--%s%s%s", o->name, o->arg ? " " : "", o->arg ? o->arg : "");
    char text[200];
    snprintf(text, sizeof(text), "%s%s", o->help, o->need ? " (needed)" : "");
    printf("  %-19s ", left);
    dt_wrap(text, 22);
    if (o->dflt) printf("  %-19s default: %s\n", "", o->dflt);
}

static void dt_help(const dt_mod_t *m)
{
    const int own = dt_own(m);
    printf("%s/%s - %s\n\nusage: delta-t %s/%s", m->dir, m->name, m->help, m->dir, m->name);
    for (int i = 0; i < own; i++) {
        const dt_opt_t *o = &m->opt[i];
        const bool pos = i < m->npos;
        printf(o->need ? " " : " [");
        if (!pos) printf("--%s", o->name);
        if (o->arg) printf("%s%s", pos ? "" : " ", o->arg);
        if (!o->need) printf("]");
    }
    printf("%s\n", m->flags & DT_NET ? " [NETWORK OPTIONS]" : "");
    if (m->more) {
        printf("\n  ");
        for (const char *p = m->more; *p; p++) {
            putchar(*p);
            if (*p == '\n') printf("  ");
        }
        printf("\n");
    }
    if (own) printf("\n");
    for (int i = 0; i < own; i++) dt_help_opt(&m->opt[i], i < m->npos);
    if (m->flags & DT_NET) {
        printf("\nNetwork options\n");
        for (int i = 0; i < DT_NNET; i++) dt_help_opt(&dt_net[i], false);
    }
    for (int i = 0, n = 0; i < DT_NSHORT; i++)
        if (dt_mod(dt_short[i].mod) == m)
            printf("%s%s%s%s", n++ ? ", " : "\nAlso: delta-t ", dt_short[i].cmd, dt_short[i].flag ? " " : "",
                   dt_short[i].flag ? dt_short[i].flag : "");
    printf("\n");
}

/* --- running one --- */

/* What the program's own stdout is meanwhile: stderr, so that a script
 * finds nothing but events on it (--json), or nothing (--quiet). */
static FILE *dt_divert(bool json)
{
#ifdef _WIN32
    int keep = dup(STDOUT_FILENO), to = json ? dup(STDERR_FILENO) : open("NUL", O_WRONLY);
#else
    int keep = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3), to = json ? dup(STDERR_FILENO) : open("/dev/null", O_WRONLY | O_CLOEXEC);
#endif
    fflush(stdout);
    FILE *f = keep >= 0 ? fdopen(keep, "w") : NULL;
    if (!f || to < 0 || dup2(to, STDOUT_FILENO) < 0) {
        (void)DT3_SYS(MPCP_ERR_IO, "redirect stdout");
        if (f) fclose(f);
        else if (keep >= 0) close(keep);
        f = NULL;
    }
    if (to >= 0) close(to);
    return f;
}

static void dt_end_event(const char *where, int rc, int ex)
{
    const dt3_cause_t c = dt3_cause(rc);
    char why[600], line[40];
    if (rc == MPCP_OK) {
        dt_event("end", "b:ok", 1, "d:exit", ex, NULL);
        return;
    }
    snprintf(line, sizeof(line), "Delta-T.c:%d", c.line);
    dt_event("end", "b:ok", 0, "d:exit", ex, "s:status", dt_exname(ex), "s:where", where, "s:message", dt3_why(rc, why, sizeof(why)),
             "s:code", mpcp_errname(rc), "d:errno", c.err, "s:errno_name", c.err ? dt_errname(c.err) : NULL,
             "s:source", c.line ? line : NULL, "s:hint", c.hint[0] ? c.hint : NULL, NULL);
}

static int dt_run_module(dt_run_t *r)
{
    const dt_mod_t *m = r->m;
    mpcp_config_t *cfg = r->cfg;
    const char *profile = dt_val(r, "profile"), *port = dt_val(r, "port");
    int rc = dt_missing(r);
    if (rc != MPCP_OK) return rc;
    if (r->quiet && !(m->flags & DT_TALK))
        return DT3_ERR(MPCP_ERR_PARAM, "no --quiet here: all it prints is what was asked for");
    mpcp_config_defaults(cfg);
    if (profile) {
        if (mpcp_profile_apply(cfg, profile) != 0)
            return DT3_ERR(MPCP_ERR_PARAM, "unknown profile '%s' (default, fast, stealth, lan)", profile);
        cfg->profile_locked = true;
    }
    if ((rc = mpcp_config_load_default(cfg)) != MPCP_OK) return rc;
    if (port) cfg->port_base = (uint16_t)atoi(port);
    if (dt_val(r, "no-stun")) cfg->stun = false;
    g_cli_open_fw = dt_val(r, "open-firewall") != NULL;
    /* a transfer started by hand but not from the console runs on its own */
    g_noninteractive = !r->ask || (r->from == DT_SHELL && (m->flags & DT_NET) && strcmp(m->dir, "contact") != 0);
    rc = m->run(r);
    g_noninteractive = g_cli_open_fw = false;
    return rc;
}

/* One command line, without the program's name.  Returns the exit status. */
static int dt_command(int argc, char *const *argv, dt_from_t from)
{
    static mpcp_config_t cfg;
    static bool locked;
    dt_run_t r;
    memset(&r, 0, sizeof(r));
    if (!locked) locked = sodium_mlock(&cfg, sizeof(cfg)) == 0;
    r.cfg = &cfg;
    r.from = from;
    g_dt3_interrupted = 0;
    memset(&g_cause, 0, sizeof(g_cause));
    int rc = dt_parse(argc, argv, &r);
    if (rc == MPCP_OK && r.json && r.quiet) rc = DT3_ERR(MPCP_ERR_PARAM, "--json or --quiet, not both");
    r.ask = from != DT_SCRIPT && !r.json && !r.quiet;
    FILE *out = NULL, *was = g_dt_json;
    const bool divert = r.json || (r.quiet && rc == MPCP_OK && r.m && !r.help);
    if (divert && !(out = dt_divert(r.json)) && rc == MPCP_OK) rc = MPCP_ERR_IO;
    g_dt_json = r.json ? out : NULL;
    ui_colour_init();
    if (rc != MPCP_OK) {
    } else if (r.help && r.m) dt_help(r.m);
    else if (r.help && !r.path[0]) dt_usage();
    else if (!r.m) dt_list(r.path);
    else rc = dt_run_module(&r);
    if (rc != MPCP_OK && !r.said) mpcp_perror(r.path, rc);
    const int ex = dt_exit_status(rc);
    dt_end_event(r.path[0] ? r.path : NULL, rc, ex);
    g_dt_json = was;
    sodium_memzero(&cfg, sizeof(cfg));
    if (out) {
        if (r.quiet && rc == MPCP_OK && r.saved[0]) fprintf(out, "%s\n", r.saved);
        fflush(stdout);
        fflush(out);
        (void)dup2(fileno(out), STDOUT_FILENO);
        fclose(out);
        ui_colour_init();
    }
    return ex;
}

/* ---------------------------------------------------------------------
 * The console: the same modules, one folder at a time.  "use" takes one,
 * "set" fills in its options, "run" runs it - as the command line it also
 * prints, so that what works here can go into a script as it is.
 * --------------------------------------------------------------------- */
typedef struct {
    bool tty;            /* someone is there: header, questions, colours */
    const char *dir;     /* the folder we are in; "" = the top */
    const dt_mod_t *m;   /* the module in use */
    char *val[DT_NMODS][DT_MAX_OPT + DT_NNET]; /* what was set, for each of them */
    const dt_mod_t *seen[DT_NMODS]; /* what the numbers of the last list stand for */
    int nseen;
    bool quit;
} dt_con_t;
static dt_con_t g_con = { .dir = "" };

static int dt_con_help(int argc, char **argv);
static int dt_con_ls(int argc, char **argv);
static int dt_con_cd(int argc, char **argv);
static int dt_con_use(int argc, char **argv);
static int dt_con_back(int argc, char **argv);
static int dt_con_info(int argc, char **argv);
static int dt_con_options(int argc, char **argv);
static int dt_con_set(int argc, char **argv);
static int dt_con_unset(int argc, char **argv);
static int dt_con_run(int argc, char **argv);
static int dt_con_search(int argc, char **argv);
static int dt_con_banner(int argc, char **argv);
static int dt_con_exit(int argc, char **argv);

static const struct {
    const char *name, *args, *help;
    int (*run)(int argc, char **argv);
} dt_cmds[] = {
    { "help", "[COMMAND | MODULE]", "this list, or more about one", dt_con_help },
    { "ls", "[FOLDER]", "what is in a folder (also: show modules)", dt_con_ls },
    { "cd", "FOLDER | .. | /", "go there; its name alone does too", dt_con_cd },
    { "search", "WORD", "find a module", dt_con_search },
    { "use", "MODULE | NUMBER", "take a module; the number is from the last list", dt_con_use },
    { "info", "[MODULE]", "what it does, and its options", dt_con_info },
    { "options", "", "what is set (also: show options)", dt_con_options },
    { "set", "OPTION [VALUE]", "without a value: pick or type it", dt_con_set },
    { "unset", "OPTION | all", "back to the default", dt_con_unset },
    { "run", "[--json | --quiet]", "run the module in use", dt_con_run },
    { "back", "", "leave the module, then the folder", dt_con_back },
    { "banner", "", "the header again", dt_con_banner },
    { "exit", "", "leave (also: quit, Ctrl-D)", dt_con_exit },
};
enum { DT_NCMDS = sizeof(dt_cmds) / sizeof(dt_cmds[0]) };

static void dt_mark(char kind, const char *fmt, ...) DT_PRINTF(2, 3);
static void dt_mark(char kind, const char *fmt, ...)
{
    const char *c = kind == '+' ? C_GREEN : kind == '!' ? C_YELLOW : C_BLUE;
    va_list ap;
    va_start(ap, fmt);
    printf("%s[%c]%s ", g_ui_colour ? c : "", kind, g_ui_colour ? C_RESET : "");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
}

/* Upper case, _ for -: how the console writes an option. */
static const char *dt_upper(const char *name, char *out, size_t cap)
{
    size_t i = 0;
    for (; name[i] && i + 1 < cap; i++) out[i] = name[i] == '-' ? '_' : (char)toupper((unsigned char)name[i]);
    out[i] = '\0';
    return out;
}

/* Split a line into words, in place: 'as is', "with spaces", back\ slash
 * (not on Windows, where it separates folders), # and what follows. */
static int dt_split(char *s, char **argv, int max)
{
    int n = 0;
    for (;;) {
        while (*s == ' ' || *s == '\t') s++;
        if (!*s || *s == '#') return n;
        if (n == max) return DT3_ERR(MPCP_ERR_PARAM, "more than %d words in one line", max);
        char *w = argv[n++] = s, q = 0;
        for (; *s && (q || (*s != ' ' && *s != '\t')); s++) {
            if (q ? *s == q : *s == '\'' || *s == '"') q = q ? 0 : *s;
#ifndef _WIN32
            else if (*s == '\\' && q != '\'' && s[1]) *w++ = *++s;
#endif
            else *w++ = *s;
        }
        if (q) return DT3_ERR(MPCP_ERR_PARAM, "a %c without its other half", q);
        const bool end = !*s;
        *w = '\0';
        if (end) return n;
        s++;
    }
}

/* A module as it can be called from where we are. */
static const dt_mod_t *dt_con_mod(const char *name)
{
    char path[80];
    const char *flag, *as;
    int used;
    if (dt_digits(name)) return atoi(name) >= 1 && atoi(name) <= g_con.nseen ? g_con.seen[atoi(name) - 1] : NULL;
    if (name[0] == '/') return dt_mod(name + 1);
    (void)snprintf(path, sizeof(path), "%s/%.40s", g_con.dir, name);
    const dt_mod_t *m = dt_mod(path);
    char *w = path;
    if (m) return m;
    snprintf(path, sizeof(path), "%.70s", name);
    return dt_lookup(1, &w, &used, &flag, &as);
}

static int dt_con_nothing(const char *what)
{
    int rc = DT3_ERR(MPCP_ERR_PARAM, "there is no module or command '%s'", what);
    dt3_hint("ls, search WORD, help");
    return rc;
}

static int dt_con_no_dir(const char *what)
{
    int rc = DT3_ERR(MPCP_ERR_PARAM, "there is no folder '%s'", what);
    dt3_hint("ls / lists them");
    return rc;
}

static int dt_con_unused(void)
{
    int rc = DT3_ERR(MPCP_ERR_PARAM, "no module is in use");
    dt3_hint("use MODULE takes one; ls lists them");
    return rc;
}

static void dt_con_table(const char *dir, const char *word)
{
    int w = 4;
    char path[64];
    g_con.nseen = 0;
    for (int i = 0; i < DT_NMODS; i++) {
        const dt_mod_t *m = &dt_mods[i];
        if (*dir && strcmp(dir, m->dir) != 0) continue;
        int l = snprintf(path, sizeof(path), "%s/%s", m->dir, m->name);
        if (word && !strcasestr(path, word) && !strcasestr(m->help, word) && !(m->more && strcasestr(m->more, word))) continue;
        if (l > w) w = l;
        g_con.seen[g_con.nseen++] = m;
    }
    printf("\n  #   %-*s  Description\n  -   %-*s  -----------\n", w, "Name", w, "----");
    for (int i = 0; i < g_con.nseen; i++) {
        snprintf(path, sizeof(path), "%s/%s", g_con.seen[i]->dir, g_con.seen[i]->name);
        printf("  %-3d %-*s  %s\n", i + 1, w, path, g_con.seen[i]->help);
    }
    printf("\n");
}

static int dt_con_ls(int argc, char **argv)
{
    static const char *const about[][2] = {
        { "transfer", "send and receive files" }, { "contact", "people you trade files with, and pairing" },
        { "server", "always on: inbox, outbox" }, { "log", "what was sent, received, refused" },
        { "config", "settings" }, { "system", "identity, tests, error codes" },
    };
    const char *where = argc > 1 ? argv[1] : g_con.dir;
    if (*where == '/') where++;
    if (*where && !(where = dt_dir(where))) return dt_con_no_dir(argv[1]);
    if (*where) {
        dt_con_table(where, NULL);
        return MPCP_OK;
    }
    printf("\n  Folder      Modules  Description\n  ------      -------  -----------\n");
    for (size_t k = 0; k < sizeof(about) / sizeof(about[0]); k++) {
        int n = 0;
        for (int i = 0; i < DT_NMODS; i++) n += !strcmp(dt_mods[i].dir, about[k][0]);
        printf("  %-10s  %7d  %s\n", about[k][0], n, about[k][1]);
    }
    printf("\n");
    return MPCP_OK;
}

static int dt_con_cd(int argc, char **argv)
{
    const char *to = argc > 1 ? argv[1] : "/";
    while (!strncmp(to, "../", 3)) to += 3;
    if (*to == '/') to++;
    const char *d = !*to || !strcmp(to, "..") ? "" : dt_dir(to);
    if (!d) return dt_con_no_dir(argv[1]);
    g_con.dir = d;
    g_con.m = NULL;
    return MPCP_OK;
}

static int dt_con_back(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    if (!g_con.m) g_con.dir = "";
    g_con.m = NULL;
    return MPCP_OK;
}

static int dt_con_search(int argc, char **argv)
{
    if (argc < 2) return DT3_ERR(MPCP_ERR_PARAM, "search for what?");
    dt_con_table("", argv[1]);
    if (!g_con.nseen) dt_mark('!', "nothing about '%s'", argv[1]);
    return MPCP_OK;
}

/* What o is while nobody sets it: the value, or in words. */
static const char *dt_con_default(const mpcp_config_t *cfg, const dt_opt_t *o, char *out, size_t cap)
{
    if (!strcmp(o->name, "port")) snprintf(out, cap, "%u", cfg->port_base);
    else if (!strcmp(o->name, "profile")) snprintf(out, cap, "%s", cfg->profile);
    else if (!strcmp(o->name, "no-stun")) snprintf(out, cap, "%s", cfg->stun ? "no" : "yes");
    else if (o->dflt && (o->kind == DTK_NUMBER || !strcmp(o->dflt, "no"))) snprintf(out, cap, "%s", o->dflt);
    else snprintf(out, cap, "%s%s%s", o->dflt ? "(" : "", o->dflt ? o->dflt : "", o->dflt ? ")" : "");
    return out;
}

static int dt_con_options(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    const dt_mod_t *m = g_con.m;
    if (!m) return dt_con_unused();
    static mpcp_config_t cfg;
    mpcp_config_defaults(&cfg);
    int rc = mpcp_config_load_default(&cfg);
    if (rc != MPCP_OK) return rc;
    char name[40], now[DT_MAX_OPT + DT_NNET][256];
    int w = 15;
    char *const *val = g_con.val[m - dt_mods];
    for (int i = 0; i < dt_nopt(m); i++) {
        if (val[i]) snprintf(now[i], sizeof(now[i]), "%s", val[i]);
        else dt_con_default(&cfg, dt_opt(m, i), now[i], sizeof(now[i]));
        const int l = (int)strlen(now[i]);
        if (l > w) w = l < 40 ? l : 40;
    }
    for (int part = 0; part < 2; part++) {
        const int from = part ? dt_own(m) : 0, to = part ? dt_nopt(m) : dt_own(m);
        if (from == to) {
            if (!part) printf("\n  %s/%s has no options of its own.\n", m->dir, m->name);
            continue;
        }
        if (part) printf("\nNetwork options:\n\n");
        else printf("\nModule options (%s/%s):\n\n", m->dir, m->name);
        printf("   %-13s  %-*s  Required  Description\n   %-13s  %-*s  --------  -----------\n", "Name", w, "Current Setting", "----", w,
               "---------------");
        for (int i = from; i < to; i++) {
            const dt_opt_t *o = dt_opt(m, i);
            const bool dim = g_ui_colour && !val[i];
            printf("   %-13s  %s%-*s%s  %-8s  ", dt_upper(o->name, name, sizeof(name)), dim ? C_GREY : "", w, now[i], dim ? C_RESET : "",
                   o->need ? "yes" : "no");
            dt_wrap(o->help, 3 + 13 + 2 + w + 2 + 8 + 2);
        }
    }
    printf("\n");
    return MPCP_OK;
}

static int dt_con_use(int argc, char **argv)
{
    if (argc < 2) return DT3_ERR(MPCP_ERR_PARAM, "use which module? (ls lists them)");
    const dt_mod_t *m = dt_con_mod(argv[1]);
    if (!m) return dt_con_nothing(argv[1]);
    g_con.m = m;
    g_con.dir = m->dir;
    return MPCP_OK;
}

static int dt_con_info(int argc, char **argv)
{
    const dt_mod_t *m = argc > 1 ? dt_con_mod(argv[1]) : g_con.m;
    if (!m) return argc > 1 ? dt_con_nothing(argv[1]) : dt_con_unused();
    printf("\n");
    dt_help(m);
    printf("\n");
    return MPCP_OK;
}

static int dt_con_help(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 0; i < DT_NCMDS; i++) {
            if (strcmp(argv[1], dt_cmds[i].name) != 0) continue;
            printf("  %s %s\n    %s\n", dt_cmds[i].name, dt_cmds[i].args, dt_cmds[i].help);
            return MPCP_OK;
        }
        return dt_dir(argv[1]) ? dt_con_ls(argc, argv) : dt_con_info(argc, argv);
    }
    printf("\n  Command                    Description\n  -------                    -----------\n");
    for (int i = 0; i < DT_NCMDS; i++) {
        char left[60];
        snprintf(left, sizeof(left), "%s %s", dt_cmds[i].name, dt_cmds[i].args);
        printf("  %-26s ", left);
        dt_wrap(dt_cmds[i].help, 29);
    }
    printf("\n  A command line works here too:  send ./photos --to alice\n  Ctrl-C stops what is running.%s\n\n",
           g_con.tty ? " Tab completes; arrow up: earlier lines." : "");
    return MPCP_OK;
}

static int dt_con_store(const dt_mod_t *m, int i, const char *val)
{
    bool on = true;
    int rc = dt_val_check(m, dt_opt(m, i), val, &on);
    if (rc != MPCP_OK) return rc;
    char **at = &g_con.val[m - dt_mods][i], *copy = on ? strdup(dt_opt(m, i)->kind == DTK_FLAG ? "yes" : val) : NULL;
    if (on && !copy) return DT3_SYS(MPCP_ERR_ALLOC, "remember %s", dt_opt(m, i)->name);
    free(*at);
    *at = copy;
    return rc;
}

/* The person picks, or types, a value for option i. */
static int dt_con_ask(const dt_mod_t *m, int i)
{
    const dt_opt_t *o = dt_opt(m, i);
    char in[PATH_MAX] = { 0 }, prompt[200], name[40];
    dt_upper(o->name, name, sizeof(name));
    if (!g_con.tty) return DT3_ERR(MPCP_ERR_PARAM, "%s needs a value: %s", name, o->help);
    static mpcp_config_t cfg;
    mpcp_config_defaults(&cfg);
    int rc = mpcp_config_load_default(&cfg), n = 0;
    if (rc != MPCP_OK) return rc;
    if (o->kind == DTK_FILE || o->kind == DTK_DIR) {
        const bool psk = !strcmp(o->name, "psk-file");
        int r = ui_pick(&cfg, o->kind == DTK_DIR ? PICK_DIR : psk ? PICK_FILE : PICK_ANY, o->help,
                        o->kind == DTK_DIR ? cfg.download_dir : "~", in, sizeof(in));
        if (r != 1) return DT3_ERR(MPCP_ERR_PARAM, "nothing picked for %s", name);
    } else {
        dt3_qitem_t *q = NULL;
        if (o->kind == DTK_PEER || o->kind == DTK_CONTACT) {
            if ((rc = contacts_load()) != MPCP_OK) return rc;
            dt3_list_contacts();
            n = contact_count;
        } else if (o->kind == DTK_ITEM && (q = calloc(DT_MAX_ITEMS, sizeof(*q))) != NULL) {
            dt3_box_print(q, dt3_inbox_scan(&cfg, q, DT_MAX_ITEMS), true);
            free(q);
        } else if (o->kind == DTK_KEY) {
            for (int k = 0; k < DT_NKEYS; k++) printf("  %-21s %s\n", dt_keys[k].key, dt_keys[k].help);
        }
        for (int k = 0; !strcmp(o->name, "profile") && mpcp_profiles[k]; k++)
            printf("  %-8s %s\n", mpcp_profiles[k], ui_profile_info(mpcp_profiles[k]));
        snprintf(prompt, sizeof(prompt), "%s (%s%s): ", name, n ? "number, or " : "", o->help);
        if (read_line(prompt, in, sizeof(in)) != 0) return dt3_no_input(name);
        char *t = strip(in);
        if (!*t) return DT3_ERR(MPCP_ERR_PARAM, "%s was left empty", name);
        memmove(in, t, strlen(t) + 1);
        if (n && dt_digits(in) && atoi(in) >= 1 && atoi(in) <= n) snprintf(in, sizeof(in), "%s", contacts[atoi(in) - 1].alias);
    }
    if ((rc = dt_con_store(m, i, in)) == MPCP_OK) printf("%s => %s\n", name, g_con.val[m - dt_mods][i] ? g_con.val[m - dt_mods][i] : "no");
    return rc;
}

static int dt_con_opt(const char *name, int *i)
{
    if (!g_con.m) return dt_con_unused();
    *i = dt_opt_find(g_con.m, name);
    if (*i >= 0) return MPCP_OK;
    int rc = DT3_ERR(MPCP_ERR_PARAM, "%s/%s has no option %s", g_con.m->dir, g_con.m->name, name);
    dt3_hint("options lists them");
    return rc;
}

static int dt_con_set(int argc, char **argv)
{
    int i = 0;
    char name[40], val[PATH_MAX] = "";
    if (argc < 2) return dt_con_options(argc, argv);
    int rc = dt_con_opt(argv[1], &i);
    if (rc != MPCP_OK) return rc;
    const bool flag = dt_opt(g_con.m, i)->kind == DTK_FLAG;
    if (argc == 2 && !flag) return dt_con_ask(g_con.m, i);
    for (int k = 2; k < argc; k++) { /* set PATH /home/me/my file: spaces need no quotes here */
        size_t l = strlen(val);
        (void)snprintf(val + l, sizeof(val) - l, "%s%s", k > 2 ? " " : "", argv[k]);
    }
    if ((rc = dt_con_store(g_con.m, i, argc == 2 ? "yes" : val)) != MPCP_OK) return rc;
    const char *now = g_con.val[g_con.m - dt_mods][i];
    printf("%s => %s\n", dt_upper(dt_opt(g_con.m, i)->name, name, sizeof(name)), now ? now : "no");
    return rc;
}

static int dt_con_unset(int argc, char **argv)
{
    int i = 0;
    if (argc < 2) return DT3_ERR(MPCP_ERR_PARAM, "unset what? (an option, or all)");
    const bool all = !strcasecmp(argv[1], "all");
    int rc = all && g_con.m ? MPCP_OK : dt_con_opt(argv[1], &i);
    for (int k = 0; rc == MPCP_OK && k < dt_nopt(g_con.m); k++) {
        if (!all && k != i) continue;
        char **at = &g_con.val[g_con.m - dt_mods][k];
        free(*at);
        *at = NULL;
    }
    return rc;
}

/* s as a shell takes it back in one piece. */
static void dt_print_quoted(FILE *f, const char *s)
{
    if (*s && strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:@%+=,~") == strlen(s)) {
        fprintf(f, "%s", s);
        return;
    }
#ifdef _WIN32
    fprintf(f, "\"%s\"", s); /* no name has a " in it there */
#else
    fputc('\'', f);
    for (; *s; s++) {
        if (*s == '\'') fprintf(f, "'\\''");
        else fputc(*s, f);
    }
    fputc('\'', f);
#endif
}

static int g_dt_status; /* exit status of the last thing the console did */

static int dt_con_run(int argc, char **argv)
{
    const dt_mod_t *m = g_con.m;
    if (!m) return dt_con_unused();
    char path[64], name[DT_MAX_OPT + DT_NNET][PATH_MAX + 48], *av[3 + 2 * (DT_MAX_OPT + DT_NNET) + 8];
    char *const *val = g_con.val[m - dt_mods];
    bool plain = true, names = false;
    int n = 0;
    for (int i = 1; i < argc; i++) plain = plain && strcmp(argv[i], "--json") != 0 && strcmp(argv[i], "--quiet") != 0 && strcmp(argv[i], "-q") != 0;
    for (int i = 0; g_con.tty && plain && i < dt_nopt(m); i++) {
        if (!dt_opt(m, i)->need || val[i]) continue;
        int rc = dt_con_ask(m, i);
        if (rc != MPCP_OK) return rc;
    }
    snprintf(path, sizeof(path), "%s/%s", m->dir, m->name);
    av[n++] = path;
    for (int i = 0; i < dt_nopt(m); i++) {
        if (!val[i]) {
            names = true; /* the next ones cannot go without their names */
            continue;
        }
        names |= i >= m->npos || (val[i][0] == '-' && val[i][1]);
        const dt_opt_t *o = dt_opt(m, i);
        if (!names) av[n++] = val[i];
        else {
            (void)snprintf(name[i], sizeof(name[i]), "--%s%s%s", o->name, o->kind == DTK_FLAG ? "" : "=", o->kind == DTK_FLAG ? "" : val[i]);
            av[n++] = name[i];
        }
    }
    for (int i = 1; i < argc && i < 5; i++) av[n++] = argv[i];
    FILE *f = plain ? stdout : stderr;
    const bool colour = plain ? g_ui_colour : g_ui_err_colour;
    fprintf(f, "%s[*]%s delta-t", colour ? C_BLUE : "", colour ? C_RESET : "");
    for (int i = 0; i < n; i++) fputc(' ', f), dt_print_quoted(f, av[i]);
    fprintf(f, "\n");
    fflush(f);
    g_dt_status = dt_command(n, av, g_con.tty ? DT_CONSOLE : DT_SCRIPT);
    return MPCP_OK;
}

static int dt_con_exit(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    g_con.quit = true;
    return MPCP_OK;
}

static int dt_con_banner(int argc, char **argv)
{
    static const char *const big[] = {
        "        /\\",
        "       /  \\",
        "      / /\\ \\      ######b.  #######  ##       ########   .###.        ########",
        "     / /  \\ \\     ##   `##b ##       ##          ##     ##' `##          ##",
        "    / / /\\ \\ \\    ##    ##  #####    ##          ##    ##     ##  ###    ##",
        "   / / /__\\ \\ \\   ##    ##  ##       ##          ##    #########         ##",
        "  / /________\\ \\  ##   ,##P ##       ##          ##    ##     ##         ##",
        " /______________\\ ######P'  #######  #######     ##    ##     ##         ##",
    };
    static const char *const small[] = {
        "     /\\",
        "    /  \\      D E L T A - T",
        "   / /\\ \\",
        "  /______\\    peer to peer, encrypted",
    };
    /* light from above: brushed metal */
    static const char *const shine[] = { C_BOLD, C_BOLD, C_BOLD, "", "", "", C_GREY, C_BOLD };
    (void)argc;
    (void)argv;
    int rows, cols;
    ui_term_size(&rows, &cols);
    const bool wide = cols >= 79;
    printf("\n");
    for (int i = 0; i < (wide ? 8 : 4); i++)
        printf("%s%s%s\n", g_ui_colour ? shine[wide ? i : 2 * i] : "", wide ? big[i] : small[i], g_ui_colour ? C_RESET : "");
    static mpcp_config_t cfg;
    mpcp_config_defaults(&cfg);
    int rc = mpcp_config_load_default(&cfg);
    if (rc == MPCP_OK) rc = contacts_load();
    mpcp_contact_t *tmp[MAX_CONTACTS];
    char line[4][80];
    int folders = 0;
    for (int i = 0; i < DT_NMODS; i++) folders += i == 0 || strcmp(dt_mods[i].dir, dt_mods[i - 1].dir) != 0;
    snprintf(line[0], sizeof(line[0]), "delta-t v%s - direct, encrypted, nobody in between", DT_VERSION);
    snprintf(line[1], sizeof(line[1]), "%d modules in %d folders", (int)DT_NMODS, folders);
    snprintf(line[2], sizeof(line[2]), "%d contact(s), %d paired", contact_count, dt3_paired_list(tmp, false));
    snprintf(line[3], sizeof(line[3]), "profile %s, UDP port %u", cfg.profile, cfg.port_base);
    printf("\n");
    for (int i = 0; i < 4; i++) {
        if (wide) printf("%s%-55s]\n", i ? "+ -- --=[ " : "       =[ ", line[i]);
        else printf("  %s\n", line[i]);
    }
    printf("\n");
    return rc;
}

static void dt_prompt(char *out, size_t cap, bool colour)
{
    const char *u = colour ? C_UNDER : "", *b = colour ? C_BOLD C_RED : "", *z = colour ? C_RESET : "";
    if (g_con.m) snprintf(out, cap, "%sdelta-t%s %s(%s%s%s) > ", u, z, g_con.m->dir, b, g_con.m->name, z);
    else snprintf(out, cap, "%sdelta-t%s %s%s> ", u, z, g_con.dir, *g_con.dir ? "/ " : "");
}

/* Do one line.  Errors are shown; returns the exit status. */
static int dt_con_line(char *line)
{
    char *argv[64];
    g_dt_status = DT_EX_OK;
    memset(&g_cause, 0, sizeof(g_cause));
    int argc = dt_split(line, argv, 64), rc = argc < 0 ? argc : MPCP_OK;
    const char *c = argc > 0 ? argv[0] : "";
    const dt_mod_t *m;
    int cmd = 0;
    if (!strcmp(c, "?")) c = "help";
    if (!strcmp(c, "quit")) c = "exit";
    if (!strcmp(c, "show") && argc > 1 && (!strcmp(argv[1], "options") || !strcmp(argv[1], "modules")))
        c = argv[1][0] == 'o' ? "options" : "ls", argc = 1;
    while (cmd < DT_NCMDS && strcmp(c, dt_cmds[cmd].name) != 0) cmd++;
    if (argc <= 0) {
    } else if (cmd < DT_NCMDS) rc = dt_cmds[cmd].run(argc, argv);
    else if (argc == 1 && (dt_dir(c) || !strcmp(c, "..") || !strcmp(c, "/"))) {
        char *to[] = { argv[0], argv[0] };
        rc = dt_con_cd(2, to);
    } else if (g_con.tty && argc == 1 && !dt_digits(c) && (m = dt_con_mod(c)) != NULL && dt_own(m) && m->opt[0].name && strncmp(c, "--", 2) != 0) {
        char *to[] = { argv[0], argv[0] }; /* it has things to set: take it, do not run it */
        rc = dt_con_use(2, to);
    } else if (dt_con_mod(c) && !dt_digits(c)) { /* a module of this folder, by its name alone */
        char path[64];
        m = dt_con_mod(c);
        const char *flag, *as;
        int used;
        if (!dt_lookup(argc, argv, &used, &flag, &as) || dt_lookup(argc, argv, &used, &flag, &as) != m) {
            snprintf(path, sizeof(path), "%s/%s", m->dir, m->name);
            argv[0] = path;
        }
        g_dt_status = dt_command(argc, argv, g_con.tty ? DT_CONSOLE : DT_SCRIPT);
    } else g_dt_status = dt_command(argc, argv, g_con.tty ? DT_CONSOLE : DT_SCRIPT);
    if (rc != MPCP_OK) {
        mpcp_perror("console", rc);
        g_dt_status = dt_exit_status(rc);
    }
    return g_dt_status;
}

/* --- editing a line --- */
#ifndef _WIN32
enum { DT_HIST = 100 };
static struct {
    char *line[DT_HIST];
    int n;
} g_dt_hist;

static void dt_hist_add(const char *s)
{
    if (!*s || (g_dt_hist.n && !strcmp(g_dt_hist.line[g_dt_hist.n - 1], s))) return;
    char *copy = strdup(s);
    if (!copy) return;
    if (g_dt_hist.n == DT_HIST) {
        free(g_dt_hist.line[0]);
        memmove(g_dt_hist.line, g_dt_hist.line + 1, (DT_HIST - 1) * sizeof(char *));
        g_dt_hist.n--;
    }
    g_dt_hist.line[g_dt_hist.n++] = copy;
}

static bool dt_cont(char c) /* inside a character of several bytes */
{
    return ((unsigned char)c & 0xC0u) == 0x80u;
}

/* The line as it is now: as much around the cursor as fits. */
static void dt_edit_show(const char *prompt, int plen, const char *s, size_t len, size_t at)
{
    int rows, cols, room, before = 0;
    ui_term_size(&rows, &cols);
    room = cols - plen - 1 > 10 ? cols - plen - 1 : 10;
    size_t from = at, to = at;
    while (from > 0 && before < room) {
        do from--;
        while (from > 0 && dt_cont(s[from]));
        before++;
    }
    for (int n = before; to < len && n < room; n++) {
        do to++;
        while (to < len && dt_cont(s[to]));
    }
    printf("\r%s%.*s\033[K\r\033[%dC", prompt, (int)(to - from), s + from, plen + before);
    fflush(stdout);
}

typedef struct {
    char item[64][256];
    int n;
} dt_cand_t;

static void dt_cand(dt_cand_t *C, const char *word, const char *s, const char *end)
{
    const size_t l = strlen(word);
    if (C->n == 64 || strncasecmp(s, word, l) != 0 || strlen(s) + 2 > sizeof(C->item[0])) return;
    for (const char *p = s; *p; p++)
        if ((unsigned char)*p < 32 || *p == 127) return; /* a file's name must not reach the terminal's controls */
    for (int i = 0; i < C->n; i++)
        if (!strncmp(C->item[i], s, strlen(s)) && !strcmp(C->item[i] + strlen(s), end)) return;
    snprintf(C->item[C->n++], sizeof(C->item[0]), "%s%s", s, end);
}

static void dt_cand_mods(dt_cand_t *C, const char *word, bool folders)
{
    char path[64];
    for (int i = 0; i < DT_NMODS; i++) {
        if (folders) dt_cand(C, word, dt_mods[i].dir, "/");
        if (folders && !strchr(word, '/')) continue;
        if (!strcmp(dt_mods[i].dir, g_con.dir)) dt_cand(C, word, dt_mods[i].name, " ");
        snprintf(path, sizeof(path), "%s/%s", dt_mods[i].dir, dt_mods[i].name);
        dt_cand(C, word, path, " ");
    }
}

static void dt_cand_path(dt_cand_t *C, const char *word, bool dirs)
{
    char dir[PATH_MAX], full[PATH_MAX], shown[PATH_MAX];
    const char *sl = strrchr(word, '/');
    const int head = sl ? (int)(sl - word) + 1 : 0;
    snprintf(dir, sizeof(dir), "%.*s", head, word);
    expand_tilde(head ? dir : ".", full, sizeof(full));
    size_t n = 0;
    ui_ent_t *e = ui_list_dir(full, sl ? sl[1] == '.' : word[0] == '.', &n);
    for (size_t i = 0; i < n; i++) {
        if (dirs && !e[i].dir) continue;
        if ((size_t)snprintf(shown, sizeof(shown), "%.*s%s", head, word, e[i].name) < sizeof(shown)) dt_cand(C, word, shown, e[i].dir ? "/" : " ");
    }
    ui_ents_free(e, n);
}

static void dt_cand_val(dt_cand_t *C, const char *word, dt_kind_t kind)
{
    if (kind == DTK_FILE || kind == DTK_DIR) dt_cand_path(C, word, kind == DTK_DIR);
    if (kind == DTK_PEER || kind == DTK_CONTACT)
        for (int i = 0; i < contact_count; i++) dt_cand(C, word, contacts[i].alias, " ");
    for (int i = 0; kind == DTK_KEY && i < DT_NKEYS; i++) dt_cand(C, word, dt_keys[i].key, " ");
    if (kind == DTK_FLAG) dt_cand(C, word, "yes", " "), dt_cand(C, word, "no", " ");
}

/* What the last word of s may become. */
static void dt_complete(const char *s, dt_cand_t *C, char *word, size_t cap)
{
    char copy[2048], *argv[64], name[42];
    C->n = 0;
    word[0] = '\0';
    size_t l = (size_t)snprintf(copy, sizeof(copy), "%s", s);
    if (l >= sizeof(copy)) return;
    const bool fresh = l == 0 || ((s[l - 1] == ' ' || s[l - 1] == '\t') && !(l > 1 && s[l - 2] == '\\'));
    int n = dt_split(copy, argv, 63);
    if (n < 0) return;
    if (fresh) argv[n++] = copy + l; /* "" */
    snprintf(word, cap, "%s", argv[n - 1]);
    const char *c = argv[0];
    if (n == 1) {
        for (int i = 0; i < DT_NCMDS; i++) dt_cand(C, word, dt_cmds[i].name, " ");
        for (int i = 0; i < DT_NSHORT; i++)
            if (dt_short[i].cmd[0] != '-') dt_cand(C, word, dt_short[i].cmd, " ");
        dt_cand_mods(C, word, true);
        if (*g_con.dir) dt_cand_mods(C, word, false);
        return;
    }
    if (!strcmp(c, "cd") || !strcmp(c, "ls")) {
        for (int i = 0; i < DT_NMODS; i++) dt_cand(C, word, dt_mods[i].dir, " ");
        return;
    }
    if (!strcmp(c, "use") || !strcmp(c, "info") || !strcmp(c, "help")) {
        dt_cand_mods(C, word, false);
        return;
    }
    if (!strcmp(c, "set") || !strcmp(c, "unset")) {
        const dt_mod_t *m = g_con.m;
        int o = m && n > 2 ? dt_opt_find(m, argv[1]) : -1;
        for (int i = 0; m && n == 2 && i < dt_nopt(m); i++) dt_cand(C, word, dt_upper(dt_opt(m, i)->name, name, sizeof(name)), " ");
        if (o >= 0) dt_cand_val(C, word, dt_opt(m, o)->kind);
        return;
    }
    const char *flag, *as;
    int used, o = -1;
    const dt_mod_t *m = dt_lookup(n - 1, argv, &used, &flag, &as);
    if (!m) m = dt_con_mod(c);
    if (m && n > 2 && !strncmp(argv[n - 2], "--", 2)) o = dt_opt_find(m, argv[n - 2] + 2);
    if (o >= 0 && dt_opt(m, o)->kind != DTK_FLAG) dt_cand_val(C, word, dt_opt(m, o)->kind);
    else if (m && word[0] == '-') {
        for (int i = 0; i < dt_nopt(m); i++) {
            snprintf(name, sizeof(name), "--%s", dt_opt(m, i)->name);
            dt_cand(C, word, name, " ");
        }
    } else if (m && m->npos) dt_cand_val(C, word, m->opt[0].kind);
}

/* Tab: put in what all candidates have in common; if that is nothing new, list them. */
static void dt_edit_tab(char *s, size_t cap, size_t *len, size_t *at)
{
    static dt_cand_t C; /* 16 KB */
    char head[2048], word[1024];
    if (*at >= sizeof(head)) return;
    snprintf(head, sizeof(head), "%.*s", (int)*at, s);
    dt_complete(head, &C, word, sizeof(word));
    if (!C.n) return;
    size_t same = strlen(C.item[0]), w = strlen(word);
    for (int i = 1; i < C.n; i++) {
        size_t k = 0;
        while (k < same && C.item[i][k] == C.item[0][k]) k++;
        same = k;
    }
    if (same <= w && C.n > 1) {
        printf("\r\n");
        for (int i = 0; i < C.n; i++) printf("  %s%s", C.item[i], (i + 1) % 4 && i + 1 < C.n ? "" : "\r\n");
        return;
    }
    char add[600];
    size_t j = 0;
    for (size_t k = w; k < same && j + 2 < sizeof(add); k++) {
        const char c = C.item[0][k];
        if (strchr(" \t\\'\"#", c) && !(c == ' ' && k + 1 == strlen(C.item[0]))) add[j++] = '\\';
        add[j++] = c;
    }
    if (*len + j + 1 > cap) return;
    if (*at >= w && same >= w && !strncmp(s + *at - w, word, w)) memcpy(s + *at - w, C.item[0], w); /* its upper case */
    memmove(s + *at + j, s + *at, *len - *at + 1);
    memcpy(s + *at, add, j);
    *len += j;
    *at += j;
}

/* One byte; -1 = end, or a signal asked us to stop. */
static int dt_key(int wait_ms)
{
    struct pollfd p = { .fd = STDIN_FILENO, .events = POLLIN };
    unsigned char c;
    if (wait_ms >= 0 && poll(&p, 1, wait_ms) <= 0) return -1;
    for (;;) {
        ssize_t n = read(STDIN_FILENO, &c, 1);
        if (n == 1) return c;
        if (n < 0 && errno == EINTR && !g_dt3_interrupted) continue;
        return -1;
    }
}

/* Read a line at a terminal.  1 = there is one, 0 = Ctrl-C, -1 = end. */
static int dt_edit(char *s, size_t cap)
{
    struct termios old, raw;
    char prompt[200], plain[120], kept[2048] = "";
    if (tcgetattr(STDIN_FILENO, &old) != 0) return -1;
    raw = old;
    raw.c_lflag &= (tcflag_t) ~(ICANON | ECHO | ISIG | IEXTEN);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    dt_prompt(prompt, sizeof(prompt), g_ui_colour);
    dt_prompt(plain, sizeof(plain), false);
    const int plen = (int)strlen(plain);
    size_t len = 0, at = 0;
    int hist = g_dt_hist.n, ret = 2;
    s[0] = '\0';
    tcsetattr(STDIN_FILENO, TCSADRAIN, &raw);
    while (ret == 2) {
        dt_edit_show(prompt, plen, s, len, at);
        int c = dt_key(-1), arrow = 0;
        if (c == 27) {
            int a = dt_key(50), b = a == '[' || a == 'O' ? dt_key(50) : -1;
            if (b >= '0' && b <= '9') {
                int e = dt_key(50);
                arrow = e != '~' ? 0 : b == '1' || b == '7' ? 'H' : b == '4' || b == '8' ? 'F' : b == '3' ? 'X' : 0;
                while (e != '~' && e != -1 && !isalpha(e)) e = dt_key(50);
            } else arrow = b;
            c = 0;
        }
        if (c == -1) ret = -1;
        else if (c == '\r' || c == '\n') ret = 1;
        else if (c == 3) ret = 0;
        else if (c == 4 && len == 0) ret = -1;
        else if (c == '\t') dt_edit_tab(s, cap, &len, &at);
        else if (c == 1 || arrow == 'H') at = 0;
        else if (c == 5 || arrow == 'F') at = len;
        else if (c == 11) s[len = at] = '\0';
        else if (c == 21) memmove(s, s + at, len - at + 1), len -= at, at = 0;
        else if (c == 12) printf("\033[H\033[2J");
        else if ((c == 2 || arrow == 'D') && at > 0) {
            do at--;
            while (at > 0 && dt_cont(s[at]));
        } else if ((c == 6 || arrow == 'C') && at < len) {
            do at++;
            while (at < len && dt_cont(s[at]));
        } else if (((c == 127 || c == 8 || c == 23) && at > 0) || ((c == 4 || arrow == 'X') && at < len)) {
            size_t a = at, b = at;
            if (c == 23) {
                while (a > 0 && s[a - 1] == ' ') a--;
                while (a > 0 && s[a - 1] != ' ') a--;
            } else if (c == 127 || c == 8) {
                do a--;
                while (a > 0 && dt_cont(s[a]));
            } else {
                do b++;
                while (b < len && dt_cont(s[b]));
            }
            memmove(s + a, s + b, len - b + 1);
            len -= b - a;
            at = a;
        } else if ((c == 16 || arrow == 'A') ? hist > 0 : (c == 14 || arrow == 'B') && hist < g_dt_hist.n) {
            if (hist == g_dt_hist.n) snprintf(kept, sizeof(kept), "%s", s);
            hist += c == 16 || arrow == 'A' ? -1 : 1;
            snprintf(s, cap, "%s", hist == g_dt_hist.n ? kept : g_dt_hist.line[hist]);
            at = len = strlen(s);
        } else if (c >= 32 && c != 127 && len + 2 < cap) {
            memmove(s + at + 1, s + at, len - at + 1);
            s[at++] = (char)c;
            len++;
        }
    }
    dt_edit_show(prompt, plen, s, len, len);
    printf(ret == 0 ? "^C\n" : "\n");
    fflush(stdout);
    tcsetattr(STDIN_FILENO, TCSADRAIN, &old);
    if (ret == 1) dt_hist_add(s);
    return ret;
}
#endif

static void dt_con_forget(void)
{
    for (int i = 0; i < DT_NMODS; i++)
        for (int k = 0; k < DT_MAX_OPT + DT_NNET; k++) free(g_con.val[i][k]);
    memset(&g_con, 0, sizeof(g_con));
    g_con.dir = "";
}

/* Read and do lines: from a terminal, or a script (f), which stops at the
 * first thing that goes wrong, with its exit status. */
static int dt_console(FILE *f, const char *name)
{
    char line[2048], prompt[200];
    int ex = DT_EX_OK, no = 0;
    g_con.tty = f == stdin && isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
    ui_colour_init();
    dt3_sigsave_t old_sa;
    dt3_sigint_install(&old_sa); /* Ctrl-C ends what is running, not the console */
    if (g_con.tty) {
        int rc = dt_con_banner(0, NULL);
        if (rc != MPCP_OK) mpcp_perror("console", rc);
        printf("  help lists the commands, ls the folders. Or:  send ./photos --to alice\n\n");
    }
    while (!g_con.quit) {
        g_dt3_interrupted = 0;
#ifndef _WIN32
        const char *term = getenv("TERM");
        if (g_con.tty && term && strcmp(term, "dumb") != 0) {
            int r = dt_edit(line, sizeof(line));
            if (r < 0) break;
            if (r > 0) (void)dt_con_line(line);
            clearerr(stdin);
            continue;
        }
#endif
        if (g_con.tty) {
            dt_prompt(prompt, sizeof(prompt), g_ui_colour);
            printf("%s", prompt);
            fflush(stdout);
        }
        if (!fgets(line, sizeof(line), f)) {
            if (g_con.tty && g_dt3_interrupted) {
                clearerr(stdin);
                printf("\n");
                continue;
            }
            break;
        }
        no++;
        const size_t l = strcspn(line, "\r\n");
        if (!line[l] && l + 1 == sizeof(line)) {
            for (int c = 0; c != '\n' && c != EOF;) c = fgetc(f);
            mpcp_perror("console", DT3_ERR(MPCP_ERR_PARAM, "a line of more than %zu characters", l - 1));
            ex = DT_EX_USAGE;
        } else {
            line[l] = '\0';
            ex = dt_con_line(line);
        }
        if (!g_con.tty && ex != DT_EX_OK) {
            dt_warnx("console", "%s:%d: stopped here, status %d (%s)", name, no, ex, dt_exname(ex));
            break;
        }
    }
    dt3_sigint_restore(&old_sa);
    const bool tty = g_con.tty;
    dt_con_forget();
    return tty ? DT_EX_OK : ex;
}

/* --- tests of the command line and the console --- */
static int ut_parse(const char *line, dt_run_t *r)
{
    static char s[4][500]; /* r points into them */
    static int at;
    char *argv[64], *b = s[at++ % 4];
    memset(r, 0, sizeof(*r));
    snprintf(b, sizeof(s[0]), "%s", line);
    int n = dt_split(b, argv, 64), rc = n < 0 ? n : dt_parse(n, argv, r);
    return rc == MPCP_OK && r->m && !r->help ? dt_missing(r) : rc;
}

/* line means module path, with option opt set to val (NULL: not set). */
static bool ut_means(const char *line, const char *path, const char *opt, const char *val)
{
    dt_run_t r;
    if (ut_parse(line, &r) != MPCP_OK || !r.m || strcmp(r.path, path) != 0) return false;
    const char *v = opt ? dt_val(&r, opt) : NULL;
    return val ? v && !strcmp(v, val) : !v;
}

static bool ut_wrong(const char *line, const char *why)
{
    dt_run_t r;
    int rc = ut_parse(line, &r);
    return rc != MPCP_OK && dt_exit_status(rc) == DT_EX_USAGE && strstr(g_cause.text, why) != NULL;
}

/* Do line; what it writes to stdout goes to out.  Returns the exit status. */
static int ut_cmd(const char *line, const char *out, bool console)
{
    char s[2200], *argv[64];
    snprintf(s, sizeof(s), "%s", line);
    int keep = ut_capture(STDOUT_FILENO, out), ex;
    if (console) ex = dt_con_line(s);
    else {
        int n = dt_split(s, argv, 64);
        ex = dt_command(n, argv, DT_SCRIPT);
    }
    (void)ut_shown(STDOUT_FILENO, keep, out, "");
    return ex;
}

static bool ut_has(const char *path, const char *what)
{
    static char b[60000];
    FILE *f = fopen(path, "r");
    size_t n = f ? fread(b, 1, sizeof(b) - 1, f) : 0;
    if (f) fclose(f);
    b[n] = '\0';
    return strstr(b, what) != NULL;
}

#ifdef _WIN32
#define UT_Q "\""
#else
#define UT_Q "'"
#endif

static void ut_cli(void)
{
    char dir[512], out[700], p[1200], s[2200];
    if (dt3_tmpdir(dir, sizeof(dir), "utc") != 0) {
        UT("cli: temp dir", false);
        return;
    }
    snprintf(out, sizeof(out), "%s/out", dir);

    bool ok = true;
    for (int i = 0; i < DT_NMODS; i++) {
        const dt_mod_t *m = &dt_mods[i];
        snprintf(p, sizeof(p), "%s/%s", m->dir, m->name);
        ok = ok && dt_mod(p) == m && dt_dir(m->dir) && m->run && m->npos <= dt_own(m);
        for (int k = 0; k < dt_nopt(m); k++) {
            const dt_opt_t *o = dt_opt(m, k);
            ok = ok && dt_opt_find(m, o->name) == k && o->need == !o->dflt && !o->arg == (o->kind == DTK_FLAG);
        }
    }
    for (int i = 0; i < DT_NSHORT; i++) {
        const dt_mod_t *m = dt_mod(dt_short[i].mod);
        ok = ok && m && (!dt_short[i].as || dt_opt_find(m, dt_short[i].as) >= 0);
    }
    UT("cli: the table of modules is sound", ok);

    UT("cli: DIR/NAME, DIR NAME and short names; --name value and --name=value",
       ut_means("send './a b' --to bob", "transfer/send", "path", "./a b") &&
           ut_means("transfer send --to=bob x", "transfer/send", "to", "bob") &&
           ut_means("transfer/send --to bob --json -- -x", "transfer/send", "path", "-x") &&
           ut_means("--quiet recv --no-stun", "transfer/recv", "no-stun", "yes") &&
           ut_means("recv --no-stun=no", "transfer/recv", "no-stun", NULL));
    UT("cli: the command line of earlier versions still means the same",
       ut_means("recv /in --from any", "transfer/recv", "out", "/in") && ut_means("serve --port 7", "server/start", "port", "7") &&
           ut_means("pair --invite --from 10.0.0.1", "contact/invite", "address", "10.0.0.1") &&
           ut_means("pair --join 10.0.0.1", "contact/join", "address", "10.0.0.1") &&
           ut_means("inbox --release 3 --into /x", "server/release", "item", "3") &&
           ut_means("inbox --delete 2", "server/delete", "item", "2") && ut_means("inbox", "server/inbox", NULL, NULL) &&
           ut_means("log --verify", "log/verify", NULL, NULL) && ut_means("log --tail 5", "log/show", "tail", "5") &&
           ut_means("--selftest", "system/test", "full", "yes") && ut_means("--test", "system/test", "full", NULL));
    UT("cli: what is wrong is said, never guessed",
       ut_wrong("frob", "'frob'") && ut_wrong("server frob", "'frob'") && ut_wrong("send a b --to c", "'b'") &&
           ut_wrong("send a", "--to") && ut_wrong("send a --to", "--to") && ut_wrong("send a --tp x", "--tp") &&
           ut_wrong("send a -x", "-x") && ut_wrong("recv --port 70000", "65535") && ut_wrong("recv --timeout soon", "'soon'") &&
           ut_wrong("contact/add bob", "ADDRESS") && ut_wrong("pair", "--invite") && ut_wrong("recv --no-stun=x", "yes or no") &&
           ut_wrong("send 'a", "other half"));

    char *w[8];
    snprintf(s, sizeof(s), "set  path \"/a b/c\" 'd\\e' f\\ g h'i'j # k");
    int n = dt_split(s, w, 8);
#ifdef _WIN32
    ok = n == 7 && !strcmp(w[4], "f\\");
#else
    ok = n == 6 && !strcmp(w[4], "f g") && !strcmp(w[5], "hij");
#endif
    UT("console: words, quotes, comments", ok && !strcmp(w[2], "/a b/c") && !strcmp(w[3], "d\\e"));

    /* events: one line each, whatever a peer called its file */
    FILE *f = fopen(out, "w"), *was = g_dt_json;
    g_dt_json = f;
    dt_event("x", "s:a", "q\"\\\n\033\xff\xe2\x80\xae\xc3\xa9", "s:b", NULL, "u:c", UINT64_MAX, "d:d", -1, "b:e", 5, NULL);
    snprintf(s, sizeof(s), "2026-01-02T03:04:05Z RECV peer=bob addr=1.2.3.4:5 id=- name=\"a =b\" size=7 blake2b=- "
                           "status=FAIL:protocol violation note=\"n\" chain=00");
    dt3_log_event(s);
    g_dt_json = was;
    if (f) fclose(f);
    UT("cli: JSON strings are escaped, nothing in them ends a line",
       ut_has(out, "\"event\":\"x\",\"a\":\"q\\\"\\\\\\u000a\\u001b\\ufffd\\u202e\xc3\xa9\",\"b\":null,\"c\":18446744073709551615,\"d\":-1,\"e\":true}\n"));
    UT("cli: a line of the log as an event",
       ut_has(out, "\"when\":\"2026-01-02T03:04:05Z\",\"what\":\"RECV\",\"peer\":\"bob\",\"address\":\"1.2.3.4:5\",\"identity\":\"-\","
                   "\"name\":\"a =b\",\"size\":7,\"blake2b\":\"-\",\"status\":\"FAIL:protocol violation\",\"note\":\"n\",\"chain\":\"00\"}"));

    char err[700];
    snprintf(err, sizeof(err), "%s/err", dir);
    int keep = ut_capture(STDERR_FILENO, err);
    ok = ut_cmd("--json send /nonexistent/x --to 127.0.0.1", out, false) == DT_EX_NOINPUT &&
         ut_has(out, "{\"time\":") && ut_has(out, "\"event\":\"end\",\"ok\":false,\"exit\":66,\"status\":\"EX_NOINPUT\",\"where\":\"transfer/send\"") &&
         ut_has(out, "\"message\":\"/nonexistent/x: No such file or directory\"") && ut_has(out, "\"errno_name\":\"ENOENT\"");
    UT("cli: --json ends with one object that has the whole error", ok && !ut_has(out, "delta-t:"));
    UT("cli: with --json or --quiet nobody is asked for a code",
       ut_cmd("--json recv --from 127.0.0.1", out, false) == DT_EX_USAGE && ut_cmd("-q recv --from 127.0.0.1", out, false) == DT_EX_USAGE &&
           ut_cmd("contact/list -q", out, false) == DT_EX_USAGE);

    /* contacts and settings */
    ok = ut_cmd("contact/add bob 10.0.0.2", out, false) == 0 && ut_cmd("contact/add bob 10.0.0.3", out, false) == DT_EX_USAGE &&
         ut_cmd("contact/add 'b/b' 10.0.0.3", out, false) == DT_EX_USAGE && ut_cmd("contact/address bob [::1]:9", out, false) == 0 &&
         ut_cmd("contact/address eve ::1", out, false) == DT_EX_NOUSER && ut_cmd("contact/list --json", out, false) == 0 &&
         ut_has(out, "\"event\":\"contact\",\"name\":\"bob\",\"address\":\"[::1]:9\",\"paired\":false,\"identity\":null}");
    UT("cli: contacts are added, changed and listed", ok);
    ok = ut_cmd("send /x --to eve.invalid -q", out, false) == DT_EX_NOHOST && ut_cmd("send /x --to eve -q", out, false) == DT_EX_NOHOST;
    UT("cli: a mistyped contact is not only an unknown host", ok && ut_has(err, "hint: there is no contact 'eve' either"));
    ok = ut_cmd("contact/remove eve", out, false) == DT_EX_NOUSER && ut_cmd("contact/remove bob", out, false) == 0 &&
         contacts_load() == MPCP_OK && contact_count == 0;
    UT("cli: ... and removed", ok);
    ok = ut_cmd("config/set rate_limit_kbps 12", out, false) == 0 && ut_cmd("config/set rate_limit_kbps 1x", out, false) == DT_EX_USAGE &&
         ut_cmd("config/set nat_mode sideways", out, false) == DT_EX_USAGE && ut_cmd("config/set stun maybe", out, false) == DT_EX_USAGE &&
         ut_cmd("config/set download_dir rel/dir", out, false) == DT_EX_USAGE && ut_cmd("config/set no_such 1", out, false) == DT_EX_USAGE &&
         ut_cmd("config/show rate_limit_kbps", out, false) == 0 && dt3_has_text(out, "12\n");
    UT("cli: a setting is checked before it is saved", ok);
    ok = ut_cmd("config/set stun off -q", out, false) == 0 && ut_cmd("config/set profile stealth", out, false) == 0 &&
         ut_cmd("config/unset profile", out, false) == 0 && ut_cmd("config/show stun", out, false) == 0 && dt3_has_text(out, "true\n") &&
         ut_cmd("config/unset rate_limit_kbps", out, false) == 0;
    UT("cli: a profile takes the place of what it sets", ok);

    /* the outbox */
    mpcp_config_t cfg;
    mpcp_config_defaults(&cfg);
    snprintf(cfg.server_dir, sizeof(cfg.server_dir), "%.400s/srv", dir);
    dt_run_t r;
    memset(&r, 0, sizeof(r));
    contact_count = 1;
    memset(&contacts[0], 0, sizeof(contacts[0]));
    snprintf(contacts[0].alias, ALIAS_LEN, "bob");
    (void)dt3_contact_set_addr(&contacts[0], "127.0.0.1", 10000);
    contacts[0].paired = true;
    contacts[0].pk[0] = contacts[0].secret[0] = 1;
    ok = contacts_save() == MPCP_OK;
    snprintf(p, sizeof(p), "%s/tree/sub", dir);
    ok = ok && mkdir_p(p) == MPCP_OK;
    snprintf(p, sizeof(p), "%s/tree/sub/f", dir);
    dt3_put_text(p, "hello");
#ifndef _WIN32
    snprintf(p, sizeof(p), "%s/tree/link", dir);
    ok = ok && symlink("/etc/passwd", p) == 0;
#endif
    snprintf(p, sizeof(p), "%s/tree", dir);
    r.m = dt_mod("server/offer");
    r.cfg = &cfg;
    r.val[0] = p;
    r.val[1] = "bob";
    int quiet = ut_capture(STDOUT_FILENO, out);
    ok = ok && dt_do_offer(&r) == MPCP_OK && dt_do_offer(&r) == MPCP_OK;
    (void)ut_shown(STDOUT_FILENO, quiet, out, "");
    char box[700], next[1200];
    snprintf(box, sizeof(box), "%s/srv/outbox/bob", dir);
    size_t left = 0;
    ui_ent_t *ents = ui_list_dir(box, true, &left);
    ui_ents_free(ents, left);
    ok = ok && left == 2 && dt3_outbox_next(box, next, sizeof(next));
    snprintf(s, sizeof(s), "%s/sub/f", next);
    ok = ok && dt3_has_text(s, "hello");
    struct stat st;
    snprintf(s, sizeof(s), "%s/link", next);
    UT("cli: an offer is a copy without links, complete before the server sees it", ok && lstat(s, &st) != 0);
    snprintf(p, sizeof(p), "%s/none", dir);
    ok = dt_do_offer(&r) == MPCP_ERR_IO && dt_exit_status(MPCP_ERR_IO) == DT_EX_NOINPUT;
    UT("cli: an offer that fails leaves nothing behind", ok && dt3_outbox_next(box, next, sizeof(next)));
    snprintf(p, sizeof(p), "%s", dir); /* holds the outbox */
    ok = dt_do_offer(&r) == MPCP_ERR_PARAM;
#ifndef _WIN32
    snprintf(p, sizeof(p), "%s/fifo", dir);
    ok = mkfifo(p, 0600) == 0 && dt_do_offer(&r) == MPCP_ERR_PARAM && ok;
#endif
    UT("cli: neither a folder with the outbox in it nor a device can be offered", ok);
    dt3_qitem_t *q = calloc(8, sizeof(*q));
    UT("cli: the outbox lists what waits, first out first", q && dt_outbox_scan(&cfg, q, 8) == 2 && !strcmp(q[0].alias, "bob") && !strcmp(q[0].name, "tree/"));
    free(q);
    contact_count = 0;
    contacts_path(p, sizeof(p));
    unlink(p);

    /* the console */
    dt_con_forget();
    ok = ut_cmd("ls server", out, true) == 0 && ut_has(out, "server/offer") && ut_cmd("use 1", out, true) == 0 &&
         g_con.m == dt_mod("server/start") && ut_cmd("back", out, true) == 0 && !g_con.m && !strcmp(g_con.dir, "server") &&
         ut_cmd("inbox", out, true) == 0 && ut_has(out, "inbox empty") && ut_cmd("cd ..", out, true) == 0 && !*g_con.dir;
    UT("console: folders, numbers, a module by its name", ok);
    ok = ut_cmd("run", out, true) == DT_EX_USAGE && ut_cmd("use send", out, true) == 0 && ut_cmd("run", out, true) == DT_EX_USAGE &&
         ut_cmd("set to 127.0.0.1", out, true) == 0 && ut_cmd("set PATH /nonexistent/a b", out, true) == 0 &&
         ut_cmd("set no_stun", out, true) == 0 && ut_cmd("set frob 1", out, true) == DT_EX_USAGE && ut_cmd("run", out, true) == DT_EX_NOINPUT &&
         ut_has(out, "[*] delta-t transfer/send " UT_Q "/nonexistent/a b" UT_Q " --to=127.0.0.1 --no-stun\n");
    UT("console: set and run are the command line it prints, with its exit status", ok);
    ok = ut_cmd("unset all", out, true) == 0 && ut_cmd("run", out, true) == DT_EX_USAGE && ut_cmd("frob", out, true) == DT_EX_USAGE &&
         ut_cmd("contact/list", out, true) == 0 && ut_cmd("# nothing", out, true) == 0;
    UT("console: any command line works in it", ok);
    ok = ut_cmd("use log/show", out, true) == 0 && ut_cmd("run --json", out, true) == 0 && ut_has(out, "{\"time\":") && !ut_has(out, "[*]");
    UT("console: run --json puts nothing but events on stdout", ok);
    snprintf(p, sizeof(p), "%s/script", dir);
    f = fopen(p, "w");
    for (int i = 0; f && i < 3000; i++) fputc(i < 2047 ? ' ' : '#', f);
    if (f) fputs("\n", f), fclose(f);
    f = fopen(p, "r");
    ok = f && dt_console(f, p) == DT_EX_USAGE;
    if (f) fclose(f);
    UT("console: a line too long is refused, not cut in two", ok);
#ifndef _WIN32
    static dt_cand_t C;
    char word[300];
    (void)ut_cmd("use send", out, true);
    dt_complete("us", &C, word, sizeof(word));
    ok = C.n == 1 && !strcmp(C.item[0], "use ");
    dt_complete("use transfer/s", &C, word, sizeof(word));
    ok = ok && C.n == 1 && !strcmp(C.item[0], "transfer/send ");
    dt_complete("set ps", &C, word, sizeof(word));
    ok = ok && C.n == 1 && !strcmp(C.item[0], "PSK_FILE ");
    snprintf(s, sizeof(s), "send %s/tr", dir);
    dt_complete(s, &C, word, sizeof(word));
    snprintf(p, sizeof(p), "%s/tree/", dir);
    ok = ok && C.n == 1 && !strcmp(C.item[0], p);
    dt_complete("recv --pro", &C, word, sizeof(word));
    ok = ok && C.n == 1 && !strcmp(C.item[0], "--profile ");
    char ed[64] = "set tim 5";
    size_t len = strlen(ed), at = 7;
    dt_edit_tab(ed, sizeof(ed), &len, &at);
    UT("console: Tab completes commands, modules, options and paths", ok && !strcmp(ed, "set TIMEOUT  5") && at == 12 && len == strlen(ed));
#endif
    dt_con_forget();
    (void)ut_shown(STDERR_FILENO, keep, err, "");
    dt3_rm_rf(dir);
}

/* Process set-up shared by the terminal program and the desktop app. */
static int dt3_process_init(void)
{
#ifdef _WIN32
#ifdef DELTA_T_NO_MAIN
    dt_platform_init(false);
#else
    dt_platform_init(true);
#endif
#else
    /* Keys and plaintext never reach a core file or a ptrace-attached
     * process running as the same user. */
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    struct rlimit no_core = { 0, 0 };
    (void)setrlimit(RLIMIT_CORE, &no_core);
    /* everything Delta-T creates (received files, logs, keys) is the
     * user's alone unless they share it on purpose */
    umask(077);
#endif
    if (mpcp_crypto_init() != MPCP_OK) {
        mpcp_perror("start", MPCP_ERR_CRYPTO);
        return -1;
    }
    return 0;
}

#ifndef DELTA_T_NO_MAIN /* the desktop app (gui/) brings its own main() */
int main(int argc, char **argv)
{
    if (dt3_process_init() != 0) return DT_EX_SOFTWARE;
#ifdef __linux__
    if (argc == 2 && !strcmp(argv[1], "--worker")) return dt3_worker_main();
#endif
    ui_colour_init();
    const bool console = argc > 1 && !strcmp(argv[1], "console");
    if (argc > 1 && !(console && argc <= 3)) return dt_command(argc - 1, argv + 1, DT_SHELL);
    if (argc < 3 || !strcmp(argv[2], "-")) return dt_console(stdin, "stdin");
    FILE *f = fopen(argv[2], "r");
    if (!f) {
        int rc = DT3_SYS(MPCP_ERR_IO, "open %s", argv[2]);
        mpcp_perror("console", rc);
        return dt_exit_status(rc);
    }
    int ex = dt_console(f, argv[2]);
    fclose(f);
    return ex;
}
#endif
