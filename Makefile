# nginx-ja-fingerprint
# https://github.com/disisto/nginx-ja-fingerprint
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Roberto Di Sisto

# Unit tests and fuzzing for the nginx-independent core.
# The nginx module itself is built through nginx's configure (see README).

CC        ?= cc
OPENSSL_CFLAGS ?= $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS   ?= $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)

WARN      = -Wall -Wextra -Werror -Wshadow -Wpointer-arith -Wcast-align \
            -Wstrict-prototypes -Wmissing-prototypes -Wconversion \
            -Wno-sign-conversion
CFLAGS    ?= -O1 -g
CFLAGS    += -std=c11 -D_DEFAULT_SOURCE $(WARN) $(OPENSSL_CFLAGS) -Isrc
SAN       ?= -fsanitize=address,undefined -fno-omit-frame-pointer \
             -fno-sanitize-recover=all

CORE      = src/ja_fp.c src/ja_ssl.c
BUILD     = build

# Committed vectors (own test clients) plus, if generated, the FoxIO pcap
# vectors (`make vectors-foxio`; the pcaps are not redistributed here).
VECTORS   = tests/vectors/own-clients.tsv $(wildcard $(BUILD)/foxio-pcaps.tsv)
FOXIO_REPO   ?= https://github.com/FoxIO-LLC/ja4
FOXIO_COMMIT ?= c6469a7b0dbf8fe963810162429fbfd9d1acc4d5
FOXIO_COUNT  ?= 126

.PHONY: all test test-asan lint fuzz clean vectors-foxio

all: test

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/test_ja: $(CORE) src/ja_fp.h src/ja_ssl.h tests/unit/test_ja.c | $(BUILD)
	$(CC) $(CFLAGS) -Wno-missing-prototypes -o $@ $(CORE) tests/unit/test_ja.c $(OPENSSL_LIBS)

$(BUILD)/test_ja_asan: $(CORE) src/ja_fp.h src/ja_ssl.h tests/unit/test_ja.c | $(BUILD)
	$(CC) $(CFLAGS) $(SAN) -Wno-missing-prototypes -o $@ $(CORE) tests/unit/test_ja.c $(OPENSSL_LIBS)

test: $(BUILD)/test_ja
	@test -f $(BUILD)/foxio-pcaps.tsv || echo "note: FoxIO vectors not generated (make vectors-foxio)"
	$(BUILD)/test_ja $(VECTORS)

test-asan: $(BUILD)/test_ja_asan
	$(BUILD)/test_ja_asan $(VECTORS)

# Fetch FoxIO's pcaps at a pinned commit and derive vectors + fuzz seeds.
# Needs git and tshark 4.6.x.
vectors-foxio: | $(BUILD)
	@if [ ! -d $(BUILD)/foxio-ja4 ]; then git clone -q $(FOXIO_REPO) $(BUILD)/foxio-ja4; fi
	git -C $(BUILD)/foxio-ja4 checkout -q $(FOXIO_COMMIT)
	test "$$(git -C $(BUILD)/foxio-ja4 rev-parse HEAD)" = "$(FOXIO_COMMIT)"
	python3 -I tests/vectors/make_vectors.py foxio $(BUILD)/foxio-ja4 > $(BUILD)/foxio-pcaps.tsv.tmp
	test "$$(grep -vc '^#' $(BUILD)/foxio-pcaps.tsv.tmp)" = "$(FOXIO_COUNT)"
	mv $(BUILD)/foxio-pcaps.tsv.tmp $(BUILD)/foxio-pcaps.tsv
	python3 -I tests/vectors/make_vectors.py seeds $(BUILD)/foxio-pcaps.tsv $(BUILD)/seeds-foxio

# Compile the core alone with every warning; cppcheck if available.
lint: | $(BUILD)
	$(CC) $(CFLAGS) -fsyntax-only $(CORE)
	@if command -v cppcheck >/dev/null; then \
	  cppcheck --error-exitcode=1 --enable=warning,portability,performance \
	    --inline-suppr --quiet -Isrc \
	    -DOPENSSL_VERSION_NUMBER=0x30509000L -DSSL_CLIENT_HELLO_SUCCESS=1 $(CORE); \
	else echo "cppcheck not installed, skipped"; fi
	python3 -I -m py_compile tests/vectors/make_vectors.py

# libFuzzer (clang); FUZZ_SECONDS bounds the run.
FUZZ_SECONDS ?= 60
$(BUILD)/fuzz_hello: $(CORE) tests/fuzz/fuzz_hello.c | $(BUILD)
	clang $(CFLAGS) -fsanitize=fuzzer,address,undefined -Wno-missing-prototypes \
	  -o $@ $(CORE) tests/fuzz/fuzz_hello.c $(OPENSSL_LIBS)

fuzz: $(BUILD)/fuzz_hello
	mkdir -p $(BUILD)/corpus
	LSAN_OPTIONS=suppressions=tests/fuzz/lsan.supp $(BUILD)/fuzz_hello -max_total_time=$(FUZZ_SECONDS) -max_len=70000 $(BUILD)/corpus tests/fuzz/seeds $(wildcard $(BUILD)/seeds-foxio)

clean:
	rm -rf $(BUILD)
