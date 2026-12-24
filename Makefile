CC ?= cc
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
CPPFLAGS ?= -Isrc
WARN_CFLAGS ?= -Wall -Wextra -Wpedantic -Wformat=2 -Wconversion -Wsign-conversion -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wcast-qual -Wwrite-strings -Werror
HARDEN_CFLAGS ?= -fstack-protector-strong -fPIE -D_FORTIFY_SOURCE=2
CFLAGS ?= -std=c11 -O2 $(WARN_CFLAGS) $(HARDEN_CFLAGS)
LDFLAGS ?= -pie -Wl,-z,relro,-z,now,-z,noexecstack

.PHONY: all test clean sanitize install uninstall
all: build/process-inspector

build:
	mkdir -p build

build/process-inspector: src/main.c src/inspector.c src/inspector.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) src/main.c src/inspector.c $(LDFLAGS) -o $@

build/test-inspector: tests/test_inspector.c src/inspector.c src/inspector.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/test_inspector.c src/inspector.c $(LDFLAGS) -o $@

test: all build/test-inspector
	./build/test-inspector
	python3 -W error::ResourceWarning tests/test_cli.py

sanitize:
	$(MAKE) clean
	$(MAKE) test CFLAGS='-std=c11 -O1 -g $(WARN_CFLAGS) -fno-omit-frame-pointer -fsanitize=address,undefined' LDFLAGS='-fsanitize=address,undefined'

install: all
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 755 build/process-inspector "$(DESTDIR)$(BINDIR)/process-inspector"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/process-inspector"

clean:
	rm -rf build
