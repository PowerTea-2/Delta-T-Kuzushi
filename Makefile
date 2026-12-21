# Delta-T build.  Linux and Windows (MSYS2 UCRT64 / MINGW64).
#
#   make            terminal program + desktop app
#   make cli        terminal program only (no GTK needed)
#   make gui        desktop app only
#   make test       unit tests + loopback self-test
#   make install    PREFIX=~/.local (default) or PREFIX=/usr/local (sudo)
#   make uninstall
#
# Needs: a C compiler, pkg-config, libsodium, libzstd; GTK 3 for the app.

CC      ?= cc
PKG     ?= pkg-config
CFLAGS  ?= -O2
PREFIX  ?= $(HOME)/.local
WARN     = -std=c11 -Wall -Wextra
DEPS_CF := $(shell $(PKG) --cflags libsodium libzstd)
DEPS_LD := $(shell $(PKG) --libs libsodium libzstd)

ifeq ($(OS),Windows_NT)
  EXE      = .exe
  DEFS     =
  SYSLIBS  = -lws2_32 -liphlpapi -lole32 -luuid -lshell32 -lwinmm
  GUI_LD   = -mwindows
  CLI_LD   = -static
  RES      = build/delta-t.res.o
else
  EXE      =
  DEFS     = -D_GNU_SOURCE
  SYSLIBS  = -lm -lpthread
  GUI_LD   =
  CLI_LD   =
  RES      =
endif

CLI   = delta-t$(EXE)
GUI   = delta-t-gui$(EXE)
SHARE = $(DESTDIR)$(PREFIX)/share
ICONS = $(SHARE)/icons/hicolor
APPID = io.github.powertea2.DeltaT

.PHONY: all cli gui test install uninstall clean

all: cli gui
cli: $(CLI)
gui: $(GUI)

$(CLI): Delta-T.c dt-win32.h $(RES)
	$(CC) $(WARN) $(DEFS) $(CFLAGS) $(DEPS_CF) Delta-T.c $(RES) -o $@ $(LDFLAGS) $(CLI_LD) $(DEPS_LD) $(SYSLIBS)

$(GUI): gui/delta-t-gui.c Delta-T.c dt-win32.h $(RES)
	$(CC) $(WARN) $(DEFS) $(CFLAGS) $(DEPS_CF) $$($(PKG) --cflags gtk+-3.0) gui/delta-t-gui.c $(RES) -o $@ \
	    $(LDFLAGS) $(GUI_LD) $$($(PKG) --libs gtk+-3.0) $(DEPS_LD) $(SYSLIBS)

build/delta-t.res.o: packaging/windows/delta-t.rc packaging/windows/delta-t.manifest packaging/icons/delta-t.ico
	mkdir -p build
	cd packaging/windows && windres delta-t.rc -O coff -o ../../$@

test: $(CLI)
	./$(CLI) --selftest

install: all
	install -d $(DESTDIR)$(PREFIX)/bin $(SHARE)/applications $(ICONS)/scalable/apps
	install -m 755 $(CLI) $(GUI) $(DESTDIR)$(PREFIX)/bin/
	sed -e 's|^Exec=delta-t-gui|Exec=$(PREFIX)/bin/delta-t-gui|' \
	    packaging/linux/$(APPID).desktop > $(SHARE)/applications/$(APPID).desktop
	for s in 16 24 32 48 64 128 256 512; do \
	    install -d $(ICONS)/$${s}x$${s}/apps && \
	    install -m 644 packaging/icons/delta-t-$$s.png $(ICONS)/$${s}x$${s}/apps/delta-t.png || exit 1; \
	done
	install -m 644 packaging/icons/delta-t.svg $(ICONS)/scalable/apps/delta-t.svg
	@if [ -f $(ICONS)/index.theme ] && command -v gtk-update-icon-cache >/dev/null; then \
	    gtk-update-icon-cache -q $(ICONS) || true; fi
	@if command -v update-desktop-database >/dev/null; then \
	    update-desktop-database -q $(SHARE)/applications || true; fi

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(CLI) $(DESTDIR)$(PREFIX)/bin/$(GUI) $(SHARE)/applications/$(APPID).desktop
	rm -f $(ICONS)/*/apps/delta-t.png $(ICONS)/scalable/apps/delta-t.svg
	@if [ -f $(ICONS)/index.theme ] && command -v gtk-update-icon-cache >/dev/null; then \
	    gtk-update-icon-cache -q $(ICONS) || true; fi
	@if command -v update-desktop-database >/dev/null; then \
	    update-desktop-database -q $(SHARE)/applications || true; fi

clean:
	rm -f $(CLI) $(GUI) build/delta-t.res.o
