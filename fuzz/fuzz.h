/* Shared by the fuzz harnesses (make fuzz): the whole engine compiled in,
 * without its main(), and checks that abort so the fuzzer reports them.
 * Each harness feeds random bytes to one parser of what a peer or the
 * network can send, and checks what that parser promises. */
#ifndef DT_FUZZ_H
#define DT_FUZZ_H

#define DELTA_T_NO_MAIN
#include "../Delta-T.c"

#define FZ_CHECK(c)                                                                     \
    do {                                                                                \
        if (!(c)) {                                                                     \
            fprintf(stderr, "fuzz check failed: %s (%s:%d)\n", #c, __FILE__, __LINE__); \
            abort();                                                                    \
        }                                                                               \
    } while (0)

/* Strict UTF-8 by the engine's own decoder. */
static bool fz_utf8_valid(const char *s)
{
    size_t n = strlen(s);
    for (size_t i = 0; i < n;) {
        uint32_t cp = 0;
        size_t l = dt3_utf8_next((const uint8_t *)s + i, n - i, &cp);
        if (!l) return false;
        i += l;
    }
    return true;
}

/* No character that drives a terminal, hides, or reorders text. */
static bool fz_utf8_safe(const char *s)
{
    size_t n = strlen(s);
    for (size_t i = 0; i < n;) {
        uint32_t cp = 0;
        size_t l = dt3_utf8_next((const uint8_t *)s + i, n - i, &cp);
        if (!l || dt3_cp_unsafe(cp)) return false;
        i += l;
    }
    return true;
}

/* Once per process: libsodium, no prompts, engine chatter to /dev/null. */
static void fz_init(void)
{
    static bool done;
    if (done) return;
    done = true;
    if (sodium_init() < 0) abort();
    g_noninteractive = true;
    if (!freopen("/dev/null", "w", stdout)) abort();
}

/* Run f with stderr silenced (warnings about the random input). */
#define FZ_QUIET(stmt)                                       \
    do {                                                     \
        fflush(stderr);                                      \
        int fz_saved = dup(STDERR_FILENO);                   \
        int fz_nul = open("/dev/null", O_WRONLY | O_CLOEXEC); \
        if (fz_nul >= 0) dup2(fz_nul, STDERR_FILENO);        \
        stmt;                                                \
        fflush(stderr);                                      \
        if (fz_saved >= 0) dup2(fz_saved, STDERR_FILENO);    \
        if (fz_saved >= 0) close(fz_saved);                  \
        if (fz_nul >= 0) close(fz_nul);                      \
    } while (0)

/* Replace path's contents with data[0..n). */
static void fz_write_file(const char *path, const uint8_t *data, size_t n)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) abort();
    if (n && dt3_write_all(fd, data, n) != MPCP_OK) abort();
    close(fd);
}

#endif
