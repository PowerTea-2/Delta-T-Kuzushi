# Delta-T build.  Linux and Windows (MSYS2 UCRT64 / MINGW64).
#
#   make            terminal program + desktop app
#   make cli        terminal program only (no GTK needed)
#   make gui        desktop app only
#   make test       unit tests + loopback self-test
#   make fuzz       fuzz the parsers of peer input (clang, libFuzzer)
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

# Hardening, kept apart from CFLAGS so a custom CFLAGS keeps it: stack
# canaries and clash checks, checked string/memory calls, zeroed stack
# variables, position-independent code, read-only relocations bound at
# start, no executable stack; control-flow protection on x86.  Each flag
# only if the compiler takes it.  HARDEN= turns it off (debugging).
cc_has   = $(shell $(CC) $(1) -Werror -x c -c /dev/null -o /dev/null 2>/dev/null && echo $(1))
HARDEN  ?= $(call cc_has,-fstack-protector-strong) $(call cc_has,-ftrivial-auto-var-init=zero)

ifeq ($(OS),Windows_NT)
  EXE      = .exe
  DEFS     =
  SYSLIBS  = -lws2_32 -liphlpapi -lole32 -luuid -lshell32 -lwinmm
  GUI_LD   = -mwindows
  CLI_LD   = -static
  RES      = build/delta-t.res.o
  # ASLR (64-bit), DEP
  HARDEN_LD ?= -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va
else
  EXE      =
  DEFS     = -D_GNU_SOURCE
  SYSLIBS  = -lm -lpthread
  GUI_LD   =
  CLI_LD   =
  RES      =
  HARDEN   += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fPIE $(call cc_has,-fstack-clash-protection) \
              $(call cc_has,-fcf-protection=full)
  HARDEN_LD ?= -pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
endif

CLI   = delta-t$(EXE)
GUI   = delta-t-gui$(EXE)
SHARE = $(DESTDIR)$(PREFIX)/share
ICONS = $(SHARE)/icons/hicolor
APPID = io.github.powertea2.DeltaT

.PHONY: all cli gui test fuzz install uninstall clean

all: cli gui
cli: $(CLI)
gui: $(GUI)

$(CLI): Delta-T.c dt-win32.h $(RES)
	$(CC) $(WARN) $(DEFS) $(HARDEN) $(CFLAGS) $(DEPS_CF) Delta-T.c $(RES) -o $@ \
	    $(LDFLAGS) $(HARDEN_LD) $(CLI_LD) $(DEPS_LD) $(SYSLIBS)

$(GUI): gui/delta-t-gui.c gui/metal.h Delta-T.c dt-win32.h $(RES)
	$(CC) $(WARN) $(DEFS) $(HARDEN) $(CFLAGS) $(DEPS_CF) $$($(PKG) --cflags gtk+-3.0) gui/delta-t-gui.c $(RES) -o $@ \
	    $(LDFLAGS) $(HARDEN_LD) $(GUI_LD) $$($(PKG) --libs gtk+-3.0) $(DEPS_LD) $(SYSLIBS)

build/delta-t.res.o: packaging/windows/delta-t.rc packaging/windows/delta-t.manifest packaging/icons/delta-t.ico
	mkdir -p build
	cd packaging/windows && windres delta-t.rc -O coff -o ../../$@

test: $(CLI)
	./$(CLI) --selftest

# Each harness in fuzz/ feeds random input to one parser of what a peer or
# the network sends, for FUZZ_TIME seconds (default 60), starting from the
# examples in fuzz/seeds/.  A crash is saved in build/ to replay.
FUZZ_TIME ?= 60
FUZZERS    = $(patsubst fuzz/%.c,build/fuzz-%,$(wildcard fuzz/fz_*.c))
fuzz: $(FUZZERS)
	@for f in $(FUZZERS); do \
	    n=$${f#build/fuzz-}; mkdir -p build/corpus-$$n && echo "== $$n" && \
	    $$f -max_total_time=$(FUZZ_TIME) -timeout=10 -rss_limit_mb=2048 -artifact_prefix=build/$$n- \
	        build/corpus-$$n $$( [ -d fuzz/seeds/$$n ] && echo fuzz/seeds/$$n ) || exit 1; \
	done
build/fuzz-%: fuzz/%.c fuzz/fuzz.h Delta-T.c
	mkdir -p build
	clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined $(WARN) -Wno-unused-function $(DEFS) \
	    $(DEPS_CF) $< -o $@ $(DEPS_LD) $(SYSLIBS)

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
	rm -f $(CLI) $(GUI) build/delta-t.res.o build/fuzz-*
