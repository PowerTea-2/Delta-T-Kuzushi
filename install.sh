#!/usr/bin/env bash
# Delta-T installer for Linux.
#
#   ./install.sh               build deps + desktop app + terminal program, into ~/.local
#   ./install.sh --system      install into /usr/local for every user (asks for sudo)
#   ./install.sh --cli         terminal program only (no GTK)
#   ./install.sh --no-deps     skip the package manager step
#   ./install.sh --prefix DIR  install somewhere else
#   ./install.sh --uninstall   remove what an earlier run installed (same --system/--prefix)
#
# Uses only bash and the system's own package manager.

set -euo pipefail

cd "$(dirname "$0")"

prefix="$HOME/.local"
cli=0
deps=1
uninstall=0

usage() {
    sed -n '2,10s/^# \{0,1\}//p' "$0"
    exit "${1:-0}"
}

while [ $# -gt 0 ]; do
    case "$1" in
    --system) prefix=/usr/local ;;
    --cli) cli=1 ;;
    --no-deps) deps=0 ;;
    --prefix)
        [ $# -ge 2 ] || usage 1
        prefix="$2"
        shift
        ;;
    --prefix=*) prefix="${1#*=}" ;;
    --uninstall) uninstall=1 ;;
    -h | --help) usage 0 ;;
    *)
        echo "unknown option: $1" >&2
        usage 1
        ;;
    esac
    shift
done

if [ -t 1 ]; then G=$'\033[1;32m' R=$'\033[1;31m' N=$'\033[0m'; else G="" R="" N=""; fi
say() { printf '\n%s==>%s %s\n' "$G" "$N" "$*"; }
die() {
    printf '\n%serror:%s %s\n' "$R" "$N" "$*" >&2
    exit 1
}

# Run as root: directly, or through sudo / doas.
as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    elif command -v doas >/dev/null 2>&1; then
        doas "$@"
    else
        die "need root for: $* (install sudo, or run this as root)"
    fi
}

# Install into the prefix: as root only when the prefix is not ours.
inst() {
    local probe="$prefix"
    while [ ! -e "$probe" ]; do probe="$(dirname "$probe")"; done
    if [ -w "$probe" ]; then "$@"; else as_root "$@"; fi
}

# The Makefile needs GNU make.  Another "make" (BSD, POSIX, BusyBox...) can be
# first on PATH, so look for GNU make by name and in the usual places.
gnu_make() {
    local m p v
    for m in gmake make /usr/bin/gmake /usr/bin/make /bin/make /usr/local/bin/gmake; do
        p="$(command -v "$m" 2>/dev/null)" || continue
        # Run from / (no Makefile there) so an unknown make cannot act on anything.
        v="$(cd / && "$p" --version </dev/null 2>/dev/null || true)"
        case "$v" in
        "GNU Make"*)
            echo "$p"
            return 0
            ;;
        esac
    done
    return 1
}

if [ "$uninstall" -eq 1 ]; then
    MAKE="$(gnu_make)" || die "GNU make not found (it is the \"make\" package of your distribution)"
    say "Removing Delta-T from $prefix"
    inst "$MAKE" --no-print-directory uninstall PREFIX="$prefix"
    say "Removed. Settings, contacts and keys in ~/.config/mpcp were kept."
    exit 0
fi

install_deps() {
    local gtk=$((1 - cli))
    local id="" like=""
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        read -r id like < <(. /etc/os-release && echo "${ID:-} ${ID_LIKE:-}") || true
    fi
    local pkgs
    if command -v apt-get >/dev/null 2>&1; then
        pkgs="build-essential pkg-config libsodium-dev libzstd-dev"
        [ "$gtk" -eq 1 ] && pkgs="$pkgs libgtk-3-dev"
        say "Installing build dependencies (apt): $pkgs"
        as_root apt-get update -q
        # shellcheck disable=SC2086
        as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q $pkgs
    elif command -v dnf >/dev/null 2>&1; then
        pkgs="gcc make pkgconf-pkg-config libsodium-devel libzstd-devel"
        [ "$gtk" -eq 1 ] && pkgs="$pkgs gtk3-devel"
        case " $id $like " in
        *" rhel "* | *" centos "* | *" rocky "* | *" almalinux "*)
            say "Enabling EPEL (libsodium lives there on $id)"
            as_root dnf install -y epel-release || true
            ;;
        esac
        say "Installing build dependencies (dnf): $pkgs"
        # shellcheck disable=SC2086
        as_root dnf install -y $pkgs
    elif command -v pacman >/dev/null 2>&1; then
        pkgs="base-devel pkgconf libsodium zstd"
        [ "$gtk" -eq 1 ] && pkgs="$pkgs gtk3"
        say "Installing build dependencies (pacman): $pkgs"
        # shellcheck disable=SC2086
        as_root pacman -S --needed --noconfirm $pkgs
    elif command -v zypper >/dev/null 2>&1; then
        pkgs="gcc make pkg-config libsodium-devel libzstd-devel"
        [ "$gtk" -eq 1 ] && pkgs="$pkgs gtk3-devel"
        say "Installing build dependencies (zypper): $pkgs"
        # shellcheck disable=SC2086
        as_root zypper --non-interactive install $pkgs
    elif command -v apk >/dev/null 2>&1; then
        pkgs="build-base pkgconf libsodium-dev zstd-dev"
        [ "$gtk" -eq 1 ] && pkgs="$pkgs gtk+3.0-dev"
        say "Installing build dependencies (apk): $pkgs"
        # shellcheck disable=SC2086
        as_root apk add $pkgs
    elif command -v xbps-install >/dev/null 2>&1; then
        pkgs="base-devel pkg-config libsodium-devel libzstd-devel"
        [ "$gtk" -eq 1 ] && pkgs="$pkgs gtk+3-devel"
        say "Installing build dependencies (xbps): $pkgs"
        # shellcheck disable=SC2086
        as_root xbps-install -Sy $pkgs
    elif command -v emerge >/dev/null 2>&1; then
        pkgs="dev-libs/libsodium app-arch/zstd"
        [ "$gtk" -eq 1 ] && pkgs="$pkgs x11-libs/gtk+:3"
        say "Installing build dependencies (emerge): $pkgs"
        # shellcheck disable=SC2086
        as_root emerge --noreplace $pkgs
    else
        die "no known package manager. Install by hand: a C compiler, make, pkg-config,
       libsodium, zstd$([ "$gtk" -eq 1 ] && echo ", GTK 3") (development packages), then run: $0 --no-deps"
    fi
}

[ "$deps" -eq 1 ] && install_deps

if ! MAKE="$(gnu_make)"; then
    other="$(command -v make 2>/dev/null || true)"
    die "GNU make not found${other:+ (\"$other\" is another make)}. Install your distribution's
       \"make\" package (GNU make), or run without --no-deps"
fi
other="$(command -v make 2>/dev/null || true)"
if [ -n "$other" ] && [ "$other" != "$MAKE" ]; then
    echo "    Using GNU make at $MAKE (\"$other\", first on your PATH, is another make)"
fi

for lib in libsodium libzstd; do
    pkg-config --exists "$lib" 2>/dev/null || die "$lib development files not found (run without --no-deps)"
done
if [ "$cli" -eq 0 ] && ! pkg-config --exists gtk+-3.0 2>/dev/null; then
    die "GTK 3 development files not found (run without --no-deps, or use --cli)"
fi

jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
if [ "$cli" -eq 1 ]; then
    say "Building the terminal program"
    "$MAKE" --no-print-directory -j"$jobs" cli
    say "Installing into $prefix/bin"
    inst install -d "$prefix/bin"
    inst install -m 755 delta-t "$prefix/bin/"
else
    say "Building the desktop app and the terminal program"
    "$MAKE" --no-print-directory -j"$jobs" all
    say "Installing into $prefix"
    inst "$MAKE" --no-print-directory install PREFIX="$prefix"
fi

say "Done."
if [ "$cli" -eq 0 ]; then
    echo "    Delta-T is in your app launcher (it may take a moment to appear),"
    echo "    or start it with: $prefix/bin/delta-t-gui"
fi
echo "    Terminal program: $prefix/bin/delta-t"
case ":$PATH:" in
*":$prefix/bin:"*) ;;
*) echo "    Note: $prefix/bin is not on your PATH; add it to use 'delta-t' by name." ;;
esac
