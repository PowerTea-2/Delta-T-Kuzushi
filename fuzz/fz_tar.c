/* A received folder archive, unpacked: nothing may land outside the
 * destination, and nothing inside may be a link, executable, or carry a
 * name that is not clean UTF-8. */
#include "fuzz.h"

static char root[512], tarp[700], outp[700];

static void check_tree(const char *dir, int depth)
{
    FZ_CHECK(depth <= DT3_TAR_MAX_DEPTH);
    DIR *d = opendir(dir);
    FZ_CHECK(d != NULL);
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        FZ_CHECK(fz_utf8_valid(e->d_name) && fz_utf8_safe(e->d_name));
        char p[4600];
        snprintf(p, sizeof(p), "%s/%s", dir, e->d_name);
        struct stat st;
        FZ_CHECK(lstat(p, &st) == 0);
        FZ_CHECK(S_ISDIR(st.st_mode) || S_ISREG(st.st_mode));
        FZ_CHECK(!(st.st_mode & 0111) || S_ISDIR(st.st_mode));
        if (S_ISDIR(st.st_mode)) check_tree(p, depth + 1);
    }
    closedir(d);
}

/* Every whole header along the way gets a right checksum, so the fuzzer
 * tests what comes after that check instead of guessing sums. */
static void fix_sums(uint8_t *t, size_t n)
{
    size_t at = 0;
    while (at + 512 <= n) {
        uint8_t *h = t + at;
        unsigned sum = 0;
        for (int i = 0; i < 512; i++) sum += (i >= 148 && i < 156) ? ' ' : h[i];
        if (sum == 8u * ' ') return; /* the zero block at the end */
        char ck[8];
        snprintf(ck, sizeof(ck), "%06o", sum & 0777777u);
        memcpy(h + 148, ck, 7);
        h[155] = ' ';
        uint64_t size = dt3_tar_num(h + 124, 12);
        at += 512;
        if (size > n - at) return;
        at += (size_t)dt3_r512(size);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_init();
    if (!root[0]) {
        if (dt3_tmpdir(root, sizeof(root), "fztar") != 0) abort();
        snprintf(tarp, sizeof(tarp), "%s/in.tar", root);
        snprintf(outp, sizeof(outp), "%s/out", root);
    }
    if (size > 0 && (data[size - 1] & 7u) == 7u) { /* now and then: as it came */
        fz_write_file(tarp, data, size);
    } else {
        uint8_t *fixed = malloc(size ? size : 1);
        if (!fixed) abort();
        if (size) memcpy(fixed, data, size);
        fix_sums(fixed, size);
        fz_write_file(tarp, fixed, size);
        free(fixed);
    }
    uint32_t refused = 0;
    long n;
    FZ_QUIET(n = dt3_tar_extract(tarp, outp, &refused));
    struct stat os;
    FZ_CHECK(n >= 0 || lstat(outp, &os) != 0); /* a failure leaves nothing */
    /* the root holds the archive and the destination, nothing else */
    DIR *d = opendir(root);
    FZ_CHECK(d != NULL);
    struct dirent *e;
    while ((e = readdir(d)) != NULL)
        FZ_CHECK(!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") || !strcmp(e->d_name, "in.tar") ||
                 !strcmp(e->d_name, "out"));
    closedir(d);
    struct stat st;
    if (lstat(outp, &st) == 0) {
        FZ_CHECK(S_ISDIR(st.st_mode));
        check_tree(outp, 0);
        dt3_rm_rf(outp);
    }
    return 0;
}
