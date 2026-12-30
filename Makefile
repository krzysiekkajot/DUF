CC ?= cc
MAX_SESSIONS ?= 1024
MAX_SERVERS ?= 8
FUZZ_SECONDS ?= 60
PREFIX ?= /usr/local

UNAME := $(shell uname -s)
WARN := -std=c11 -Wall -Wextra -Wconversion -Werror
CPPFLAGS += -Isrc -DMAX_SESSIONS=$(MAX_SESSIONS) -DMAX_SERVERS=$(MAX_SERVERS)
HARDEN := -O2 -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fPIE
SANITIZE := -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
ifeq ($(UNAME),Linux)
CPPFLAGS += -D_DEFAULT_SOURCE
LDHARDEN := -pie -Wl,-z,relro,-z,now
endif

LIB := src/blake2s.c src/aead.c src/core.c src/state.c src/config.c
HDR := $(wildcard src/*.h)
OBJ := $(patsubst src/%.c,build/%.o,$(LIB) src/main.c)
BANNED := malloc|calloc|realloc|free|alloca|fopen|fdopen|printf|puts|getaddrinfo|syslog|strdup

.PHONY: all test test-unit test-asan test-release check-symbols fuzz install clean
all: build/duf

build:
	mkdir -p build

build/%.o: src/%.c $(HDR) Makefile | build
	$(CC) $(WARN) $(HARDEN) $(CPPFLAGS) $(CFLAGS) -Wvla -c $< -o $@

build/duf: $(OBJ)
	$(CC) $(LDHARDEN) $(LDFLAGS) $^ -o $@

build/duf-asan: $(LIB) src/main.c $(HDR) Makefile | build
	$(CC) $(WARN) $(SANITIZE) $(CPPFLAGS) $(LIB) src/main.c -o $@

build/test_duf: tests/test_duf.c tests/challenge.h $(LIB) $(HDR) Makefile | build
	$(CC) $(WARN) $(SANITIZE) $(CPPFLAGS) $(LIB) tests/test_duf.c -o $@

# A small table, so that fuzzing also covers a full one.
build/fuzz: tests/fuzz.c tests/challenge.h $(LIB) $(HDR) Makefile | build
	$(CC) $(WARN) $(SANITIZE) -O2 $(CPPFLAGS) -UMAX_SESSIONS -DMAX_SESSIONS=16 $(LIB) tests/fuzz.c -o $@

check-symbols: $(OBJ)
	@if nm -u $(OBJ) | grep -E '^ *(U )? *_*($(BANNED))(_chk)?(@.*)?$$'; then \
		echo "banned function used"; exit 1; else echo "symbols ok"; fi

# The parts are independent: "make -j3 test" runs them at the same time.
test: check-symbols test-unit test-asan test-release

test-unit: build/test_duf
	build/test_duf

test-asan: build/duf-asan
	python3 tests/integration.py build/duf-asan

test-release: build/duf
	python3 tests/integration.py build/duf

fuzz: build/fuzz
	build/fuzz packet $(FUZZ_SECONDS)
	build/fuzz state $(FUZZ_SECONDS)
	build/fuzz config $(FUZZ_SECONDS)

install: build/duf
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 build/duf $(DESTDIR)$(PREFIX)/bin/duf

clean:
	rm -rf build
