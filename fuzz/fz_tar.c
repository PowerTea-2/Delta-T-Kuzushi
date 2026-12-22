/* A received folder archive, unpacked: nothing may land outside the
 * destination, and nothing inside may be a link, executable, or carry a
 * name that is not clean UTF-8. */
#include "fuzz.h"

static char root[512], tarp[700], outp[700];

static void check_tree(const char *dir, int depth)
{
    FZ_CHECK(depth < 64);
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_init();
    if (!root[0]) {
        if (dt3_tmpdir(root, sizeof(root), "fztar") != 0) abort();
        snprintf(tarp, sizeof(tarp), "%s/in.tar", root);
        snprintf(outp, sizeof(outp), "%s/out", root);
    }
    fz_write_file(tarp, data, size);
    uint32_t refused = 0;
    long n = dt3_tar_extract(tarp, outp, &refused);
    (void)n;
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
