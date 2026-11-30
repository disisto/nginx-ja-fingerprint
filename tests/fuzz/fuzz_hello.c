/*
 * nginx-ja-fingerprint
 * https://github.com/disisto/nginx-ja-fingerprint
 *
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Roberto Di Sisto
 *
 * libFuzzer harness. Input = one ClientHello handshake message.
 *  1. ja_fp_parse_ext_types() directly,
 *  2. the full path: TLS records → OpenSSL server → msg callback +
 *     client-hello callback → ja_fp_build(),
 *  3. output invariants: only valid fingerprint characters.
 */

#include "ja_fp.h"
#include "ja_ssl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>


static SSL_CTX  *ctx;


static int
hello_cb(SSL *ssl, int *al, void *arg)
{
    (void) al;
    (void) ja_ssl_client_hello(ssl, *(const int *) arg, NULL);

    return SSL_CLIENT_HELLO_SUCCESS;
}


static void
fail(const char *what, const char *value)
{
    fprintf(stderr, "invariant violated: %s: \"%s\"\n", what, value);
    abort();
}


static void
check_chars(const char *what, const char *s, const char *allowed)
{
    const char  *p;

    for (p = s; *p; p++) {
        if (strchr(allowed, *p) == NULL) {
            fail(what, s);
        }
    }
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int             quic;
    uint16_t              *types;
    size_t                 n, off, chunk;
    SSL                   *ssl;
    BIO                   *rb, *wb;
    uint8_t                hdr[5];
    const ja_fp_result_t  *fp;

    if (ctx == NULL) {
        if (ja_ssl_init() != 0) {
            abort();
        }
        ctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_set_msg_callback(ctx, ja_ssl_msg_cb);
        SSL_CTX_set_client_hello_cb(ctx, hello_cb, &quic);
    }

    if (ja_fp_parse_ext_types(data, size, &types, &n) == 0) {
        if ((n == 0) != (types == NULL)) {
            fail("parse_ext_types", "count/pointer mismatch");
        }
    }
    free(types);

    quic = size > 0 && (data[size - 1] & 1);

    ssl = SSL_new(ctx);
    rb = BIO_new(BIO_s_mem());
    wb = BIO_new(BIO_s_mem());

    for (off = 0; off < size; off += chunk) {
        chunk = size - off > 16384 ? 16384 : size - off;
        hdr[0] = 0x16;
        hdr[1] = 0x03;
        hdr[2] = 0x01;
        hdr[3] = (uint8_t) (chunk >> 8);
        hdr[4] = (uint8_t) (chunk & 0xff);
        BIO_write(rb, hdr, 5);
        BIO_write(rb, data + off, (int) chunk);
    }

    SSL_set_bio(ssl, rb, wb);
    SSL_set_accept_state(ssl);
    (void) SSL_do_handshake(ssl);
    ERR_clear_error();

    fp = ja_ssl_get(ssl);
    if (fp) {
        if (fp->ja3) {
            check_chars("ja3", fp->ja3, "0123456789,-");
            if (strlen(fp->ja3) != fp->ja3_len
                || fp->ja3_len > JA_FP_MAX_JA3_LEN)
            {
                fail("ja3 length", fp->ja3);
            }
        }
        check_chars("ja3_hash", fp->ja3_hash, "0123456789abcdef");
        /* ALPN characters may be any ASCII alphanumeric (JA4.md) */
        check_chars("ja4", fp->ja4, "0123456789abcdefghijklmnopqrstuvwxyz"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ_");
        if (fp->ja4[0] && strlen(fp->ja4) != JA_FP_JA4_LEN) {
            fail("ja4 length", fp->ja4);
        }
    }

    SSL_free(ssl);

    return 0;
}
