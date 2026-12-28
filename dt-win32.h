/* dt-win32.h - the POSIX pieces Delta-T uses, on Windows (MinGW-w64).
 *
 * Included by Delta-T.c instead of the POSIX headers when _WIN32 is set.
 * Sockets get errno-style errors, files are binary and 64-bit, and the
 * few calls Windows lacks (pread, flock, realpath, mkdtemp ...) are
 * provided here.  Paths inside Delta-T use '/' on every platform. */
#ifndef DT_WIN32_H
#define DT_WIN32_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <timeapi.h>
#include <mstcpip.h>
#include <mswsock.h>
#define COBJMACROS
#include <shobjidl.h>
#include <direct.h>
#include <io.h>
#include <fcntl.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* SAL annotation macros from the Windows headers; Delta-T uses these names */
#undef IN
#undef OUT

/* MinGW's PATH_MAX is the old 260-character MAX_PATH; the manifest makes
 * the program long-path aware, so leave room as on Linux. */
#include <limits.h>
#undef PATH_MAX
#define PATH_MAX 4096

/* ---- sockets ---------------------------------------------------------- */
#define SOCK_NONBLOCK 0x40000
#define SOCK_CLOEXEC  0x80000

static inline int dt_wsa_errno(void)
{
    switch (WSAGetLastError()) {
    case WSAEWOULDBLOCK: return EWOULDBLOCK;
    case WSAEINTR: return EINTR;
    case WSAEADDRINUSE: return EADDRINUSE;
    case WSAEACCES: return EACCES;
    case WSAECONNREFUSED: return ECONNREFUSED;
    case WSAECONNRESET: return ECONNRESET;
    case WSAEHOSTUNREACH: return EHOSTUNREACH;
    case WSAENETUNREACH: return ENETUNREACH;
    case WSAENOBUFS: return ENOBUFS;
    case WSAEMSGSIZE: return EMSGSIZE;
    case WSAEAFNOSUPPORT: return EAFNOSUPPORT;
    case WSAEADDRNOTAVAIL: return EADDRNOTAVAIL;
    case WSAETIMEDOUT: return ETIMEDOUT;
    default: return EIO;
    }
}

static inline int dt_socket(int af, int type, int proto)
{
    bool nonblock = (type & SOCK_NONBLOCK) != 0;
    type &= ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
    SOCKET s = socket(af, type, proto);
    if (s == INVALID_SOCKET) {
        errno = dt_wsa_errno();
        return -1;
    }
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    if (nonblock) {
        u_long one = 1;
        ioctlsocket(s, FIONBIO, &one);
    }
    if (type == SOCK_DGRAM) {
        /* An ICMP "port unreachable" must not make the next receive fail. */
        BOOL off = FALSE;
        DWORD got = 0;
        WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof(off), NULL, 0, &got, NULL, NULL);
    }
    return (int)s;
}

static inline int dt_sock_rc(int r)
{
    if (r == SOCKET_ERROR) errno = dt_wsa_errno();
    return r;
}

#define socket(a, t, p)                dt_socket(a, t, p)
#define dt3_sock_close(s)              closesocket((SOCKET)(s))
#define setsockopt(s, l, o, v, n)      setsockopt((SOCKET)(s), l, o, (const char *)(v), (int)(n))
#define getsockname(s, a, l)           dt_sock_rc(getsockname((SOCKET)(s), a, l))
#define bind(s, a, l)                  dt_sock_rc(bind((SOCKET)(s), a, (int)(l)))
#define connect(s, a, l)               dt_sock_rc(connect((SOCKET)(s), a, (int)(l)))
#define send(s, b, n, f)               dt_sock_rc(send((SOCKET)(s), (const char *)(b), (int)(n), f))
#define recv(s, b, n, f)               dt_sock_rc(recv((SOCKET)(s), (char *)(b), (int)(n), f))
#define sendto(s, b, n, f, a, l)       dt_sock_rc(sendto((SOCKET)(s), (const char *)(b), (int)(n), f, a, (int)(l)))
#define recvfrom(s, b, n, f, a, l)     dt_sock_rc(recvfrom((SOCKET)(s), (char *)(b), (int)(n), f, a, l))
#define poll(p, n, t)                  dt_sock_rc(WSAPoll(p, (ULONG)(n), t))

/* Millisecond waits only: rounded up, so a short wait is never a busy spin. */
static inline int dt_ppoll(struct pollfd *p, unsigned long n, const struct timespec *ts, const void *mask)
{
    (void)mask;
    int ms = ts ? (int)(ts->tv_sec * 1000 + (ts->tv_nsec + 999999) / 1000000) : -1;
    return poll(p, n, ms);
}
#define ppoll(p, n, ts, m) dt_ppoll(p, n, ts, m)

/* ---- files ------------------------------------------------------------ */
#ifndef O_CLOEXEC
#define O_CLOEXEC O_NOINHERIT
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef S_ISLNK
#define S_ISLNK(m) 0
#endif
#define lstat           stat

/* Symbolic links and junctions: never followed into (stat would). */
static inline bool dt3_is_reparse(const char *p)
{
    DWORD a = GetFileAttributesA(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT);
}
#define mkdir(p, m)     _mkdir(p)
#define fsync(fd)       _commit(fd)

/* Windows has one permission bit: read-only.  Quarantine = read-only plus
 * the Mark of the Web (dt_mark_of_web). */
static inline int dt_fchmod(int fd, unsigned mode)
{
    FILE_BASIC_INFO bi;
    HANDLE h = (HANDLE)_get_osfhandle(fd);
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof(bi))) return -1;
    if (mode & 0200) bi.FileAttributes &= ~(DWORD)FILE_ATTRIBUTE_READONLY;
    else bi.FileAttributes |= FILE_ATTRIBUTE_READONLY;
    if (bi.FileAttributes == 0) bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    return SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof(bi)) ? 0 : -1;
}
#define fchmod(fd, m) dt_fchmod(fd, (unsigned)(m))

static inline void *dt_memmem(const void *h, size_t hl, const void *n, size_t nl)
{
    if (nl == 0) return (void *)h;
    for (const char *p = h; hl >= nl; p++, hl--)
        if (*p == *(const char *)n && memcmp(p, n, nl) == 0) return (void *)p;
    return NULL;
}
#define memmem(h, hl, n, nl) dt_memmem(h, hl, n, nl)

static inline ssize_t dt_pread(int fd, void *buf, size_t n, int64_t off)
{
    HANDLE h = (HANDLE)_get_osfhandle(fd);
    OVERLAPPED o;
    memset(&o, 0, sizeof(o));
    o.Offset = (DWORD)off;
    o.OffsetHigh = (DWORD)((uint64_t)off >> 32);
    DWORD got = 0;
    if (n > 0x40000000u) n = 0x40000000u;
    if (!ReadFile(h, buf, (DWORD)n, &got, &o)) {
        if (GetLastError() == ERROR_HANDLE_EOF) return 0;
        errno = EIO;
        return -1;
    }
    return (ssize_t)got;
}
#define pread(fd, b, n, o) dt_pread(fd, b, n, (int64_t)(o))

#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8
static inline int dt_flock(int fd, int op)
{
    HANDLE h = (HANDLE)_get_osfhandle(fd);
    OVERLAPPED o;
    memset(&o, 0, sizeof(o));
    BOOL ok = op == LOCK_UN ? UnlockFileEx(h, 0, MAXDWORD, MAXDWORD, &o)
                            : LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | (op & LOCK_NB ? LOCKFILE_FAIL_IMMEDIATELY : 0), 0, MAXDWORD, MAXDWORD, &o);
    return ok ? 0 : -1;
}
#define flock(fd, op) dt_flock(fd, op)

static inline void dt_slashes(char *p)
{
    for (; *p; p++)
        if (*p == '\\') *p = '/';
}

/* Absolute path of an existing file, with '/' separators. */
static inline char *dt_realpath(const char *p, char *out)
{
    if (!_fullpath(out, p, PATH_MAX)) return NULL;
    if (GetFileAttributesA(out) == INVALID_FILE_ATTRIBUTES) {
        errno = ENOENT;
        return NULL;
    }
    dt_slashes(out);
    size_t l = strlen(out);
    if (l > 3 && out[l - 1] == '/') out[l - 1] = '\0';
    return out;
}
#define realpath(p, o) dt_realpath(p, o)

/* Replace an existing target too (rename() on Windows refuses to). */
static inline int dt_rename(const char *from, const char *to)
{
    if (MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) return 0;
    errno = EACCES;
    return -1;
}
#define rename(a, b) dt_rename(a, b)

/* Read-only files (quarantine) must still be deletable. */
static inline int dt_unlink(const char *p)
{
    (void)_chmod(p, _S_IREAD | _S_IWRITE);
    return _unlink(p);
}
#define unlink(p) dt_unlink(p)

static inline char *dt_mkdtemp(char *tmpl)
{
    size_t l = strlen(tmpl);
    for (int tries = 0; tries < 100; tries++) {
        static const char cs[] = "abcdefghijklmnopqrstuvwxyz0123456789";
        for (size_t i = l - 6; i < l; i++) tmpl[i] = cs[rand() % 36];
        if (_mkdir(tmpl) == 0) return tmpl;
        if (errno != EEXIST) return NULL;
    }
    return NULL;
}
#define mkdtemp(t) dt_mkdtemp(t)

static inline char *dt_strcasestr(const char *h, const char *n)
{
    size_t l = strlen(n);
    for (; *h; h++)
        if (_strnicmp(h, n, l) == 0) return (char *)h;
    return NULL;
}
#define strcasestr(h, n) dt_strcasestr(h, n)

#ifndef gmtime_r
static inline struct tm *dt_gmtime_r(const time_t *t, struct tm *out)
{
    return gmtime_s(out, t) == 0 ? out : NULL;
}
#define gmtime_r(t, o) dt_gmtime_r(t, o)
#endif

/* A path component Windows would not store under that name: device names
 * (CON, NUL, COM1 ...), drive and stream separators, wildcard characters,
 * or a trailing dot or space (silently dropped). */
static inline bool dt3_win_bad_name(const char *p, size_t l)
{
    if (l == 0) return false;
    if (p[l - 1] == '.' || p[l - 1] == ' ') return true;
    for (size_t i = 0; i < l; i++)
        if (strchr("<>:\"|?*", p[i])) return true;
    size_t b = 0;
    while (b < l && p[b] != '.') b++;
    while (b > 0 && p[b - 1] == ' ') b--; /* "CON .txt" is still CON */
    static const char *dev[] = { "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$" };
    for (size_t i = 0; i < sizeof(dev) / sizeof(dev[0]); i++)
        if (b == strlen(dev[i]) && _strnicmp(p, dev[i], b) == 0) return true;
    if (b < 4 || (_strnicmp(p, "COM", 3) != 0 && _strnicmp(p, "LPT", 3) != 0)) return false;
    if (b == 4) return p[3] >= '0' && p[3] <= '9';
    /* COM1-3 and LPT1-3 written with superscript digits: devices too */
    return b == 5 && (unsigned char)p[3] == 0xC2 &&
           ((unsigned char)p[4] == 0xB9 || (unsigned char)p[4] == 0xB2 || (unsigned char)p[4] == 0xB3);
}

/* Mark a received file as coming from another computer (like a browser
 * download), so Windows SmartScreen and Office treat it with care. */
static inline void dt_mark_of_web(const char *path)
{
    char ads[PATH_MAX + 32];
    snprintf(ads, sizeof(ads), "%s:Zone.Identifier", path);
    FILE *f = fopen(ads, "wb");
    if (!f) return;
    fputs("[ZoneTransfer]\r\nZoneId=3\r\n", f);
    fclose(f);
}

/* ---- process ---------------------------------------------------------- */
#ifndef LOAD_LIBRARY_SEARCH_APPLICATION_DIR
#define LOAD_LIBRARY_SEARCH_APPLICATION_DIR 0x00000200
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

/* Called first thing in main(): DLL search and heap hardening, sockets,
 * UTF-8 console, binary files, HOME and TMPDIR with '/' separators so the
 * rest of the code is shared.  strict_dlls: DLLs only from System32 and
 * the program's own folder (the static terminal program); the desktop app
 * keeps PATH for GTK's loaders but, like it, never the current folder. */
static inline void dt_platform_init(bool strict_dlls)
{
    SetDllDirectoryW(L""); /* a planted DLL in the working folder is never loaded */
    if (strict_dlls) {
        typedef BOOL(WINAPI * set_dirs_t)(DWORD);
        set_dirs_t set_dirs =
            (set_dirs_t)(void (*)(void))GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetDefaultDllDirectories");
        if (set_dirs) set_dirs(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0); /* corrupt heap: stop, never continue */
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    _fmode = _O_BINARY;
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    timeBeginPeriod(1); /* 1 ms timer: packet pacing waits are short */
    srand((unsigned)GetTickCount() ^ (unsigned)GetCurrentProcessId());
    char buf[PATH_MAX];
    const char *home = getenv("HOME");
    if (!home || !*home) home = getenv("USERPROFILE");
    if (home && *home) {
        snprintf(buf, sizeof(buf), "%s", home);
        dt_slashes(buf);
        _putenv_s("HOME", buf);
    }
    const char *tmp = getenv("TEMP");
    if (!tmp || !*tmp) tmp = getenv("TMP");
    if (tmp && *tmp) {
        snprintf(buf, sizeof(buf), "%s", tmp);
        dt_slashes(buf);
        _putenv_s("TMPDIR", buf);
    }
}

_Static_assert(sizeof(off_t) == 8, "files over 2 GB need 64-bit offsets (_FILE_OFFSET_BITS 64)");

#endif /* DT_WIN32_H */
