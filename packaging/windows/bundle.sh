#!/usr/bin/env bash
# Make a self-contained Delta-T folder for Windows: the desktop app with the
# DLLs it loads and the bits GTK needs at run time (image loaders, icon
# theme, settings schemas) in bin\, and the terminal program (one static
# .exe, safe to put on PATH) in cli\.  Run in an MSYS2 UCRT64 (or MINGW64)
# shell from the source folder, after "make":
#
#   packaging/windows/bundle.sh DEST
#
# DEST then runs on any Windows 10/11 machine without MSYS2.

set -euo pipefail

dest="${1:?usage: bundle.sh DEST}"
mp="${MINGW_PREFIX:?run this in an MSYS2 UCRT64 or MINGW64 shell}"
cd "$(dirname "$0")/../.."

for f in delta-t.exe delta-t-gui.exe; do
    [ -f "$f" ] || { echo "bundle.sh: $f not built (run make first)" >&2; exit 1; }
done

mkdir -p "$dest/bin" "$dest/cli" "$dest/lib" "$dest/share/glib-2.0/schemas" "$dest/share/icons" "$dest/etc/gtk-3.0"
cp -f delta-t-gui.exe "$dest/bin/"
cp -f delta-t.exe "$dest/cli/"

# Image loaders (PNG, SVG for symbolic icons, ...), cache rebuilt on install.
pixbuf=lib/gdk-pixbuf-2.0
rm -rf "${dest:?}/$pixbuf"
cp -R "$mp/$pixbuf" "$dest/lib/"
rm -f "$dest/$pixbuf"/2.10.0/loaders/*.a "$dest/$pixbuf"/2.10.0/loaders.cache
cp -f "$mp/bin/gdk-pixbuf-query-loaders.exe" "$dest/bin/"

# GLib helpers: process spawning, and the settings schemas GTK reads.
cp -f "$mp"/bin/gspawn-win64-helper*.exe "$dest/bin/" 2>/dev/null || true
cp -f "$mp/share/glib-2.0/schemas/gschemas.compiled" "$dest/share/glib-2.0/schemas/"

# Icon themes: Adwaita (window buttons, arrows) and hicolor (fallback).
for t in Adwaita hicolor; do
    rm -rf "${dest:?}/share/icons/$t"
    [ -d "$mp/share/icons/$t" ] && cp -R "$mp/share/icons/$t" "$dest/share/icons/"
done

# Every DLL any of the programs or loaders needs, found by walking imports
# until nothing new turns up.  System DLLs (in C:\Windows) are left out.
dlls() {
    ldd "$@" 2>/dev/null | awk -v p="$mp/bin/" 'index($3, p) == 1 { print $3 }' | sort -u
}
todo=("$dest"/bin/*.exe "$dest/$pixbuf"/2.10.0/loaders/*.dll)
seen=""
while [ ${#todo[@]} -gt 0 ]; do
    next=()
    while IFS= read -r d; do
        case " $seen " in *" $d "*) continue ;; esac
        seen="$seen $d"
        cp -f "$d" "$dest/bin/"
        next+=("$d")
    done < <(dlls "${todo[@]}")
    todo=("${next[@]+"${next[@]}"}")
done
# The terminal program is linked statically; should anything slip through,
# keep it runnable anyway.
dlls "$dest/cli/delta-t.exe" | while IFS= read -r d; do cp -f "$d" "$dest/cli/"; done

# GTK reads this at start: keep it quiet and native-looking.
cat >"$dest/etc/gtk-3.0/settings.ini" <<'EOF'
[Settings]
gtk-application-prefer-dark-theme=true
gtk-enable-animations=true
gtk-dialogs-use-header=true
EOF

cp -f LICENSE NOTICE "$dest/" 2>/dev/null || true
cp -f packaging/icons/delta-t.ico "$dest/"

# Loader cache with this folder's paths (install.ps1 reruns it in place).
(cd "$dest" && ./bin/gdk-pixbuf-query-loaders.exe --update-cache)

n=$(find "$dest/bin" -name '*.dll' | wc -l)
size=$(du -sh "$dest" | cut -f1)
echo "bundle.sh: $dest ready ($n DLLs, $size)"
