/*
 * nginx-ja-fingerprint
 * https://github.com/disisto/nginx-ja-fingerprint
 *
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Roberto Di Sisto
 *
 * Unit tests. ClientHellos are fed into a real OpenSSL server SSL object
 * through memory BIOs, so the same msg-callback + client-hello-callback path
 * as in nginx is exercised (src/ja_ssl.c).
 *
 * Usage: test_ja [vectors.tsv ...]
 */

#include "ja_fp.h"
#include "ja_ssl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>


static int  failures;
static int  checks;
static int  g_quic;


#define CHECK(cond, ...)                                                    \
    do {                                                                    \
        checks++;                                                           \
        if (!(cond)) {                                                      \
            failures++;                                                     \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);            \
            fprintf(stderr, __VA_ARGS__);                                   \
            fprintf(stderr, "\n");                                          \
        }                                                                   \
    } while (0)


/* ------------------------------------------------------------------ */
/* Server side: feed raw bytes, collect the fingerprint                 */

typedef struct {
    ja_ssl_rc_t  rc;
    char         ja3[JA_FP_MAX_JA3_LEN + 1];
    char         ja3_hash[JA_FP_MD5_HEX_LEN + 1];
    char         ja4[JA_FP_JA4_LEN + 1];
    int          greased;
    int          have;
} result_t;


static int
srv_hello_cb(SSL *ssl, int *al, void *arg)
{
    result_t  *r = arg;

    (void) al;
    r->rc = ja_ssl_client_hello(ssl, g_quic, NULL);

    return SSL_CLIENT_HELLO_SUCCESS;
}


static void
copy_result(SSL *ssl, result_t *r)
{
    const ja_fp_result_t  *fp;

    fp = ja_ssl_get(ssl);
    r->have = fp != NULL;
    r->ja3[0] = r->ja3_hash[0] = r->ja4[0] = '\0';
    r->greased = -1;

    if (fp == NULL) {
        return;
    }

    if (fp->ja3) {
        snprintf(r->ja3, sizeof(r->ja3), "%s", fp->ja3);
    }
    snprintf(r->ja3_hash, sizeof(r->ja3_hash), "%s", fp->ja3_hash);
    snprintf(r->ja4, sizeof(r->ja4), "%s", fp->ja4);
    r->greased = fp->greased;
}


static SSL_CTX *
srv_ctx(result_t *r)
{
    SSL_CTX  *ctx;

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) {
        fprintf(stderr, "SSL_CTX_new failed\n");
        exit(2);
    }

    SSL_CTX_set_msg_callback(ctx, ja_ssl_msg_cb);
    SSL_CTX_set_client_hello_cb(ctx, srv_hello_cb, r);

    return ctx;
}


/* Wrap a handshake message into TLS records and run the server on it. */
static void
run_raw(const uint8_t *msg, size_t len, int quic, result_t *r)
{
    SSL_CTX  *ctx;
    SSL      *ssl;
    BIO      *rb, *wb;
    size_t    off, chunk;
    uint8_t   hdr[5];

    memset(r, 0, sizeof(*r));
    r->rc = JA_SSL_NO_RAW_HELLO;
    g_quic = quic;

    ctx = srv_ctx(r);
    ssl = SSL_new(ctx);
    rb = BIO_new(BIO_s_mem());
    wb = BIO_new(BIO_s_mem());

    for (off = 0; off < len; off += chunk) {
        chunk = len - off > 16384 ? 16384 : len - off;
        hdr[0] = 0x16;
        hdr[1] = 0x03;
        hdr[2] = 0x01;
        hdr[3] = (uint8_t) (chunk >> 8);
        hdr[4] = (uint8_t) (chunk & 0xff);
        BIO_write(rb, hdr, 5);
        BIO_write(rb, msg + off, (int) chunk);
    }

    SSL_set_bio(ssl, rb, wb);
    SSL_set_accept_state(ssl);
    (void) SSL_do_handshake(ssl);   /* fails later (no cert); irrelevant */
    ERR_clear_error();

    copy_result(ssl, r);

    SSL_free(ssl);                  /* exercises the ex_data free callback */
    SSL_CTX_free(ctx);
}


/* ------------------------------------------------------------------ */
/* ClientHello builder for synthetic cases                              */

typedef struct {
    uint8_t  *b;
    size_t    len, cap;
} buf_t;


static void
put(buf_t *x, const void *p, size_t n)
{
    if (x->len + n > x->cap) {
        x->cap = (x->len + n) * 2 + 64;
        x->b = realloc(x->b, x->cap);
        if (x->b == NULL) {
            exit(2);
        }
    }
    memcpy(x->b + x->len, p, n);
    x->len += n;
}


static void
put8(buf_t *x, unsigned v)
{
    uint8_t  c = (uint8_t) v;

    put(x, &c, 1);
}


static void
put16(buf_t *x, unsigned v)
{
    put8(x, v >> 8);
    put8(x, v & 0xff);
}


typedef struct {
    unsigned        type;
    const uint8_t  *data;
    size_t          len;
} ext_t;


static buf_t
build_hello(unsigned version, const unsigned *ciphers, size_t nc,
    const ext_t *exts, size_t ne, int with_ext_block)
{
    buf_t   body = { 0 }, ext = { 0 }, msg = { 0 };
    size_t  i;
    uint8_t rnd[32] = { 0 };

    put16(&body, version);
    put(&body, rnd, 32);
    put8(&body, 0);                     /* session id */
    put16(&body, (unsigned) (2 * nc));
    for (i = 0; i < nc; i++) {
        put16(&body, ciphers[i]);
    }
    put8(&body, 1);
    put8(&body, 0);                     /* null compression */

    for (i = 0; i < ne; i++) {
        put16(&ext, exts[i].type);
        put16(&ext, (unsigned) exts[i].len);
        if (exts[i].len) {
            put(&ext, exts[i].data, exts[i].len);
        }
    }

    if (with_ext_block) {
        put16(&body, (unsigned) ext.len);
        if (ext.len) {
            put(&body, ext.b, ext.len);
        }
    }

    put8(&msg, 1);
    put8(&msg, (unsigned) (body.len >> 16));
    put8(&msg, (unsigned) ((body.len >> 8) & 0xff));
    put8(&msg, (unsigned) (body.len & 0xff));
    put(&msg, body.b, body.len);

    free(body.b);
    free(ext.b);

    return msg;
}


/* ------------------------------------------------------------------ */
/* 1. Salesforce JA3 README examples                                    */

static void
test_salesforce_readme(void)
{
    /* 769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0
     *   --> ada70206e40642a3e4461f35503241d5 */
    static const unsigned c1[] = { 47, 53, 5, 10, 49161, 49162, 49171,
                                   49172, 50, 56, 19, 4 };
    static const uint8_t sni[] = { 0x00, 0x0e, 0x00, 0x00, 0x0b, 'e', 'x',
                                   'a', 'm', 'p', 'l', 'e', '.', 'c', 'o',
                                   'm' };
    static const uint8_t groups[] = { 0x00, 0x06, 0x00, 23, 0x00, 24, 0x00,
                                      25 };
    static const uint8_t ecpf[] = { 0x01, 0x00 };
    ext_t e1[] = {
        { 0, sni, sizeof(sni) },
        { 10, groups, sizeof(groups) },
        { 11, ecpf, sizeof(ecpf) },
    };

    /* 769,4-5-10-9-100-98-3-6-19-18-99,,, --> de350869b8c85de67a350c8d186f11e6 */
    static const unsigned c2[] = { 4, 5, 10, 9, 100, 98, 3, 6, 19, 18, 99 };

    buf_t     m;
    result_t  r;

    m = build_hello(769, c1, 12, e1, 3, 1);
    run_raw(m.b, m.len, 0, &r);
    CHECK(r.have, "readme-1: no fingerprint (rc %d)", r.rc);
    CHECK(strcmp(r.ja3, "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,"
                 "0-10-11,23-24-25,0") == 0, "readme-1 ja3 %s", r.ja3);
    CHECK(strcmp(r.ja3_hash, "ada70206e40642a3e4461f35503241d5") == 0,
          "readme-1 hash %s", r.ja3_hash);
    free(m.b);

    m = build_hello(769, c2, 11, NULL, 0, 0);
    run_raw(m.b, m.len, 0, &r);
    CHECK(r.have, "readme-2: no fingerprint (rc %d)", r.rc);
    CHECK(strcmp(r.ja3, "769,4-5-10-9-100-98-3-6-19-18-99,,,") == 0,
          "readme-2 ja3 %s", r.ja3);
    CHECK(strcmp(r.ja3_hash, "de350869b8c85de67a350c8d186f11e6") == 0,
          "readme-2 hash %s", r.ja3_hash);
    free(m.b);
}


/* ------------------------------------------------------------------ */
/* 2. FoxIO JA4.md worked examples (spec text)                          */

static void
put_list16(buf_t *x, const unsigned *v, size_t n)
{
    size_t  i;

    put16(x, (unsigned) (2 * n));
    for (i = 0; i < n; i++) {
        put16(x, v[i]);
    }
}


static buf_t
spec_example_hello(int with_sigalgs, const uint8_t *alpn, size_t alpn_len,
    int grease)
{
    /* ciphers and extension order from JA4.md "Cipher hash" /
     * "Extension hash" */
    static const unsigned ciphers[] = { 0x1301, 0x1302, 0x1303, 0xc02b,
        0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
        0x009d, 0x002f, 0x0035 };
    static const unsigned order[] = { 0x001b, 0x0000, 0x0033, 0x0010,
        0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b,
        0xff01, 0x000b, 0x000a, 0x0015 };
    static const unsigned sigalgs[] = { 0x0403, 0x0804, 0x0401, 0x0503,
        0x0805, 0x0501, 0x0806, 0x0601 };
    static const unsigned sv[] = { 0x0304, 0x0303 };
    static const unsigned groups[] = { 0x001d, 0x0017, 0x0018 };
    static const uint8_t sni[] = { 0x00, 0x0e, 0x00, 0x00, 0x0b, 'e', 'x',
                                   'a', 'm', 'p', 'l', 'e', '.', 'c', 'o',
                                   'm' };
    static const uint8_t ks[] = { 0x00, 0x00 };   /* empty key_share list */
    static const uint8_t pskm[] = { 0x01, 0x01 };
    static const uint8_t ecpf[] = { 0x01, 0x00 };
    static const uint8_t ccomp[] = { 0x02, 0x00, 0x02 };
    static const uint8_t status[] = { 0x01, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t reneg[] = { 0x00 };
    static const uint8_t alps[] = { 0x00, 0x03, 0x02, 'h', '2' };

    ext_t     exts[20];
    buf_t     tmp[6] = { { 0 } };
    unsigned  cs[17];
    size_t    i, ne = 0, nc = 0;
    buf_t     m;

    if (grease) {
        cs[nc++] = 0x8a8a;
    }
    for (i = 0; i < 15; i++) {
        cs[nc++] = ciphers[i];
    }

    put_list16(&tmp[0], sigalgs, 8);
    put8(&tmp[1], 4);
    put16(&tmp[1], sv[0]);
    put16(&tmp[1], sv[1]);
    put_list16(&tmp[2], groups, 3);

    if (grease) {
        exts[ne].type = 0x2a2a;
        exts[ne].data = NULL;
        exts[ne++].len = 0;
    }

    for (i = 0; i < 16; i++) {
        exts[ne].type = order[i];
        exts[ne].data = NULL;
        exts[ne].len = 0;

        switch (order[i]) {
        case 0x0000: exts[ne].data = sni; exts[ne].len = sizeof(sni); break;
        case 0x0010:
            if (alpn == NULL) {
                continue;
            }
            exts[ne].data = alpn; exts[ne].len = alpn_len; break;
        case 0x000d:
            if (!with_sigalgs) {
                continue;
            }
            exts[ne].data = tmp[0].b; exts[ne].len = tmp[0].len; break;
        case 0x002b: exts[ne].data = tmp[1].b; exts[ne].len = tmp[1].len;
            break;
        case 0x000a: exts[ne].data = tmp[2].b; exts[ne].len = tmp[2].len;
            break;
        case 0x0033: exts[ne].data = ks; exts[ne].len = sizeof(ks); break;
        case 0x002d: exts[ne].data = pskm; exts[ne].len = sizeof(pskm); break;
        case 0x000b: exts[ne].data = ecpf; exts[ne].len = sizeof(ecpf); break;
        case 0x001b: exts[ne].data = ccomp; exts[ne].len = sizeof(ccomp);
            break;
        case 0x0005: exts[ne].data = status; exts[ne].len = sizeof(status);
            break;
        case 0xff01: exts[ne].data = reneg; exts[ne].len = sizeof(reneg);
            break;
        case 0x4469: exts[ne].data = alps; exts[ne].len = sizeof(alps); break;
        default: break;   /* 0017, 0023, 0012, 0015: empty is valid */
        }
        ne++;
    }

    m = build_hello(0x0303, cs, nc, exts, ne, 1);

    for (i = 0; i < 6; i++) {
        free(tmp[i].b);
    }

    return m;
}


static void
test_foxio_spec_examples(void)
{
    static const uint8_t h2[] = { 0x00, 0x03, 0x02, 'h', '2' };
    buf_t     m;
    result_t  r;

    /* JA4.md "Example": t13d1516h2_8daaf6152771_e5627efa2ab1 */
    m = spec_example_hello(1, h2, sizeof(h2), 0);
    run_raw(m.b, m.len, 0, &r);
    CHECK(strcmp(r.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1") == 0,
          "spec example ja4 %s (rc %d)", r.ja4, r.rc);
    CHECK(r.greased == 0, "spec example greased %d", r.greased);
    free(m.b);

    /* same with GREASE cipher + extension: identical JA4, greased=1 */
    m = spec_example_hello(1, h2, sizeof(h2), 1);
    run_raw(m.b, m.len, 0, &r);
    CHECK(strcmp(r.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1") == 0,
          "spec example+grease ja4 %s", r.ja4);
    CHECK(r.greased == 1, "spec example+grease greased %d", r.greased);
    free(m.b);

    /* QUIC prefix */
    m = spec_example_hello(1, h2, sizeof(h2), 0);
    run_raw(m.b, m.len, 1, &r);
    CHECK(strcmp(r.ja4, "q13d1516h2_8daaf6152771_e5627efa2ab1") == 0,
          "spec example quic ja4 %s", r.ja4);
    free(m.b);
}


/* Direct builder tests: string → hash examples from JA4.md */
static void
test_foxio_no_sigalgs(void)
{
    /* "If there are no signature algorithms ...":
     * 0005,...,ff01 = 6d807ffa2a79. Extension 000d is listed in the
     * sorted list of the example, so it is in ext_types, but no payload. */
    static const uint16_t order[] = { 0x001b, 0x0000, 0x0033, 0x0010,
        0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b,
        0xff01, 0x000b, 0x000a, 0x0015 };
    static const uint8_t ciphers[] = { 0x13, 0x01 };
    ja_fp_hello_t   h;
    ja_fp_result_t  res;
    ja_fp_rc_t      rc;

    memset(&h, 0, sizeof(h));
    h.legacy_version = 0x0303;
    h.ciphers = ciphers;
    h.ciphers_len = 2;
    h.ext_types = order;
    h.n_ext_types = 16;

    rc = ja_fp_build(&h, &res);
    CHECK(rc == JA_FP_OK, "no-sigalgs rc %d", rc);
    CHECK(strlen(res.ja4) == 36
          && strcmp(res.ja4 + 24, "6d807ffa2a79") == 0,
          "no-sigalgs ja4 %s", res.ja4);
    ja_fp_result_free(&res);
}


/* ALPN first/last character rules (JA4.md "ALPN Extension Value") */
static void
test_alpn_rules(void)
{
    static const struct {
        const char  *value;   /* bytes of the first ALPN value */
        size_t       len;
        const char  *expect;
    } cases[] = {
        { "h2", 2, "h2" },
        { "http/1.1", 8, "h1" },
        { "h", 1, "hh" },
        { "\xab", 1, "ab" },
        { "\x20", 1, "20" },
        { "\xab\xcd", 2, "ad" },
        { "\x20\x61", 2, "21" },
        { "\x30\xab", 2, "3b" },
        { "\x61\x20", 2, "60" },
        { "\x30\x31\xab\xcd", 4, "3d" },
        { "\x30\xab\xcd\x31", 4, "01" },
    };

    static const uint8_t ciphers[] = { 0x13, 0x01 };
    static const uint16_t order[] = { 0x0010 };
    uint8_t         alpn[64];
    ja_fp_hello_t   h;
    ja_fp_result_t  res;
    size_t          i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        alpn[0] = 0;
        alpn[1] = (uint8_t) (cases[i].len + 1);
        alpn[2] = (uint8_t) cases[i].len;
        memcpy(alpn + 3, cases[i].value, cases[i].len);

        memset(&h, 0, sizeof(h));
        h.legacy_version = 0x0303;
        h.ciphers = ciphers;
        h.ciphers_len = 2;
        h.ext_types = order;
        h.n_ext_types = 1;
        h.alpn = alpn;
        h.alpn_len = cases[i].len + 3;

        CHECK(ja_fp_build(&h, &res) == JA_FP_OK, "alpn case %zu", i);
        CHECK(strncmp(res.ja4 + 8, cases[i].expect, 2) == 0,
              "alpn case %zu: got %.2s want %s", i, res.ja4 + 8,
              cases[i].expect);
        ja_fp_result_free(&res);
    }

    /* no ALPN extension → "00" */
    memset(&h, 0, sizeof(h));
    h.legacy_version = 0x0303;
    h.ciphers = ciphers;
    h.ciphers_len = 2;
    CHECK(ja_fp_build(&h, &res) == JA_FP_OK, "no alpn");
    CHECK(strncmp(res.ja4, "t12i010000_", 11) == 0, "no alpn ja4 %s", res.ja4);
    /* no extensions → JA4_c = 000000000000 */
    CHECK(strcmp(res.ja4 + 24, "000000000000") == 0, "no ext ja4 %s",
          res.ja4);
    ja_fp_result_free(&res);
}


static void
test_edge_cases(void)
{
    ja_fp_hello_t   h;
    ja_fp_result_t  res;
    ja_fp_rc_t      rc;
    uint8_t        *ciphers;
    size_t          i, n;
    static const uint8_t bad_groups[] = { 0x00, 0x04, 0x00, 0x1d };
    static const uint8_t odd_groups[] = { 0x00, 0x03, 0x00, 0x1d, 0x00 };
    static const uint8_t bad_alpn[] = { 0x00, 0x03, 0x05, 'h', '2' };

    /* no ciphers → JA4_b zeros, counts 00 */
    memset(&h, 0, sizeof(h));
    h.legacy_version = 0x0301;
    rc = ja_fp_build(&h, &res);
    CHECK(rc == JA_FP_OK, "empty rc %d", rc);
    CHECK(strcmp(res.ja4, "t10i000000_000000000000_000000000000") == 0,
          "empty ja4 %s", res.ja4);
    CHECK(strcmp(res.ja3, "769,,,,") == 0, "empty ja3 %s", res.ja3);
    ja_fp_result_free(&res);

    /* > 99 ciphers → "99"; JA3 too long → JA3 empty, JA4 still valid */
    n = 32767;
    ciphers = malloc(2 * n);
    for (i = 0; i < n; i++) {
        ciphers[2 * i] = (uint8_t) (((i + 0x100) >> 8) & 0xff);
        ciphers[2 * i + 1] = (uint8_t) ((i + 0x100) & 0xff);
    }
    memset(&h, 0, sizeof(h));
    h.legacy_version = 0x0303;
    h.ciphers = ciphers;
    h.ciphers_len = 2 * n;
    rc = ja_fp_build(&h, &res);
    CHECK(rc == JA_FP_JA3_TOO_LONG, "huge rc %d", rc);
    CHECK(res.ja3 == NULL && res.ja3_hash[0] == '\0', "huge ja3 not empty");
    CHECK(strncmp(res.ja4, "t12i9900", 8) == 0, "huge ja4 %s", res.ja4);
    ja_fp_result_free(&res);
    free(ciphers);

    /* malformed extension payloads → nothing */
    memset(&h, 0, sizeof(h));
    h.legacy_version = 0x0303;
    h.supported_groups = bad_groups;
    h.supported_groups_len = sizeof(bad_groups);
    CHECK(ja_fp_build(&h, &res) == JA_FP_MALFORMED, "bad groups");
    CHECK(res.ja4[0] == '\0' && res.ja3 == NULL, "bad groups not empty");
    h.supported_groups = odd_groups;
    h.supported_groups_len = sizeof(odd_groups);
    CHECK(ja_fp_build(&h, &res) == JA_FP_MALFORMED, "odd groups");
    h.supported_groups = NULL;
    h.supported_groups_len = 0;
    h.alpn = bad_alpn;
    h.alpn_len = sizeof(bad_alpn);
    CHECK(ja_fp_build(&h, &res) == JA_FP_MALFORMED, "bad alpn");
    h.alpn = NULL;
    h.alpn_len = 0;
    h.ciphers = bad_alpn;
    h.ciphers_len = 3;
    CHECK(ja_fp_build(&h, &res) == JA_FP_MALFORMED, "odd ciphers");

    /* GREASE helper */
    CHECK(ja_fp_is_grease(0x0a0a) && ja_fp_is_grease(0xfafa)
          && !ja_fp_is_grease(0x0a1a) && !ja_fp_is_grease(0x1301),
          "grease helper");
}


/* Raw parser: every truncation and one trailing byte must be rejected. */
static void
test_raw_parser(void)
{
    static const uint8_t h2[] = { 0x00, 0x03, 0x02, 'h', '2' };
    buf_t      m;
    uint16_t  *t;
    size_t     n, cut;
    uint8_t   *x;
    int        ok;

    m = spec_example_hello(1, h2, sizeof(h2), 1);

    CHECK(ja_fp_parse_ext_types(m.b, m.len, &t, &n) == 0 && n == 17
          && t[0] == 0x2a2a && t[1] == 0x001b && t[16] == 0x0015,
          "raw parse full (n=%zu)", n);
    free(t);

    for (cut = 0; cut < m.len; cut++) {
        x = malloc(cut ? cut : 1);
        memcpy(x, m.b, cut);
        if (cut >= 4) {
            /* keep the header length consistent so the body is parsed */
            x[1] = (uint8_t) (((cut - 4) >> 16) & 0xff);
            x[2] = (uint8_t) (((cut - 4) >> 8) & 0xff);
            x[3] = (uint8_t) ((cut - 4) & 0xff);
        }
        ok = ja_fp_parse_ext_types(x, cut, &t, &n);
        /* a cut exactly after compression methods is a valid hello */
        if (ok == 0) {
            CHECK(n == 0 && t == NULL, "truncated at %zu parsed n=%zu", cut,
                  n);
        }
        free(t);
        free(x);
    }

    x = malloc(m.len + 1);
    memcpy(x, m.b, m.len);
    x[m.len] = 0;
    x[3] = (uint8_t) (x[3] + 1);
    CHECK(ja_fp_parse_ext_types(x, m.len + 1, &t, &n) != 0,
          "trailing byte accepted");
    free(x);
    free(m.b);
}


/* ------------------------------------------------------------------ */
/* 3. FoxIO pcap vectors                                                */

static size_t
hex_decode(const char *s, uint8_t **out)
{
    size_t   n = strlen(s) / 2, i;
    uint8_t *b = malloc(n ? n : 1);
    unsigned v;

    for (i = 0; i < n; i++) {
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            free(b);
            *out = NULL;
            return 0;
        }
        b[i] = (uint8_t) v;
    }

    *out = b;
    return n;
}


static void
test_vector_file(const char *path)
{
    FILE      *f;
    char      *line = NULL, *cols[9], *p;
    size_t     cap = 0, n, len;
    int        i, count = 0;
    uint8_t   *msg;
    result_t   r;

    f = fopen(path, "r");
    if (f == NULL) {
        perror(path);
        failures++;
        return;
    }

    while (getline(&line, &cap, f) > 0) {
        if (line[0] == '#' || line[0] == '\n') {
            continue;
        }
        line[strcspn(line, "\r\n")] = '\0';

        p = line;
        for (i = 0; i < 9; i++) {
            cols[i] = p;
            p = strchr(p, '\t');
            if (p == NULL && i < 8) {
                break;
            }
            if (p) {
                *p++ = '\0';
            }
        }
        if (i < 9) {
            CHECK(0, "bad vector line");
            continue;
        }

        len = hex_decode(cols[8], &msg);
        n = len;
        run_raw(msg, n, cols[3][0] == 'q', &r);
        free(msg);
        count++;

        CHECK(r.have, "%s (%s #%s): no fingerprint, rc %d", cols[0], cols[1],
              cols[2], r.rc);
        CHECK(strcmp(r.ja3, cols[4]) == 0, "%s (%s #%s) ja3\n  got  %s\n  "
              "want %s", cols[0], cols[1], cols[2], r.ja3, cols[4]);
        CHECK(strcmp(r.ja3_hash, cols[5]) == 0, "%s ja3_hash got %s want %s",
              cols[0], r.ja3_hash, cols[5]);
        CHECK(strcmp(r.ja4, cols[6]) == 0, "%s (%s #%s) ja4 got %s want %s "
              "[%s]", cols[0], cols[1], cols[2], r.ja4, cols[6], cols[7]);
    }

    free(line);
    fclose(f);

    printf("vectors: %d ClientHellos from %s\n", count, path);
    CHECK(count > 0, "no vectors read");
}


/* ------------------------------------------------------------------ */
/* 4. Real in-memory handshakes: HRR, resumption                        */

static EVP_PKEY  *g_key;
static X509      *g_cert;


static void
make_cert(void)
{
    X509_NAME  *name;

    g_key = EVP_EC_gen("P-256");
    g_cert = X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(g_cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(g_cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(g_cert), 3600);
    X509_set_pubkey(g_cert, g_key);
    name = X509_get_subject_name(g_cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *) "test", -1, -1, 0);
    X509_set_issuer_name(g_cert, name);
    if (X509_sign(g_cert, g_key, EVP_sha256()) == 0) {
        fprintf(stderr, "cert failed\n");
        exit(2);
    }
}


typedef struct {
    buf_t  first_hello;   /* first ClientHello the client wrote */
    int    hellos;
} client_cap_t;


static void
cli_msg_cb(int write_p, int version, int content_type, const void *buf,
    size_t len, SSL *ssl, void *arg)
{
    client_cap_t   *cc = arg;
    const uint8_t  *b = buf;

    (void) version;
    (void) ssl;

    if (write_p && content_type == SSL3_RT_HANDSHAKE && len > 4 && b[0] == 1) {
        if (cc->hellos++ == 0) {
            put(&cc->first_hello, buf, len);
        }
    }
}


/* Pump bytes between two memory-BIO SSLs until both are done. */
static int
pump(SSL *cli, SSL *srv)
{
    int  i, rc, rs, done_c = 0, done_s = 0;

    for (i = 0; i < 200 && !(done_c && done_s); i++) {
        if (!done_c) {
            rc = SSL_do_handshake(cli);
            done_c = rc == 1;
            if (rc <= 0 && SSL_get_error(cli, rc) != SSL_ERROR_WANT_READ) {
                return -1;
            }
        }
        if (!done_s) {
            rs = SSL_do_handshake(srv);
            done_s = rs == 1;
            if (rs <= 0 && SSL_get_error(srv, rs) != SSL_ERROR_WANT_READ) {
                return -1;
            }
        }
    }

    return (done_c && done_s) ? 0 : -1;
}


static void
pair(SSL_CTX *cctx, SSL_CTX *sctx, SSL **cli, SSL **srv)
{
    BIO  *c2s, *s2c;

    c2s = BIO_new(BIO_s_mem());
    s2c = BIO_new(BIO_s_mem());
    BIO_up_ref(c2s);
    BIO_up_ref(s2c);

    *cli = SSL_new(cctx);
    *srv = SSL_new(sctx);
    SSL_set_bio(*cli, s2c, c2s);   /* client reads s2c, writes c2s */
    SSL_set_bio(*srv, c2s, s2c);
    SSL_set_connect_state(*cli);
    SSL_set_accept_state(*srv);
    SSL_set_tlsext_host_name(*cli, "example.com");
}


static void
test_real_handshakes(void)
{
    SSL_CTX       *cctx, *sctx;
    SSL           *cli, *srv;
    SSL_SESSION   *sess;
    client_cap_t   cc;
    result_t       live, ref;
    unsigned char  buf[256];
    int            n;

    make_cert();

    sctx = srv_ctx(&live);
    SSL_CTX_use_certificate(sctx, g_cert);
    SSL_CTX_use_PrivateKey(sctx, g_key);
    /* server only accepts P-256, client sends an X25519 key share first:
     * forces a HelloRetryRequest and a second ClientHello */
    SSL_CTX_set1_groups_list(sctx, "P-256");

    cctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set1_groups_list(cctx, "X25519:P-256");
    SSL_CTX_set_msg_callback(cctx, cli_msg_cb);

    /* --- HRR --- */
    memset(&cc, 0, sizeof(cc));
    SSL_CTX_set_msg_callback_arg(cctx, &cc);
    pair(cctx, sctx, &cli, &srv);
    g_quic = 0;
    CHECK(pump(cli, srv) == 0, "HRR handshake failed");
    CHECK(cc.hellos == 2, "expected HRR (2 ClientHellos), got %d",
          cc.hellos);
    copy_result(srv, &live);

    run_raw(cc.first_hello.b, cc.first_hello.len, 0, &ref);
    CHECK(live.have && ref.have, "HRR: missing fingerprint");
    CHECK(strcmp(live.ja3, ref.ja3) == 0 && strcmp(live.ja4, ref.ja4) == 0,
          "HRR: live %s / %s != first hello %s / %s", live.ja3, live.ja4,
          ref.ja3, ref.ja4);

    /* read the session ticket so the session becomes resumable */
    SSL_write(srv, "x", 1);
    n = SSL_read(cli, buf, sizeof(buf));
    CHECK(n == 1, "app data after HRR");
    sess = SSL_get1_session(cli);
    /* without a clean shutdown OpenSSL marks the session not resumable */
    SSL_shutdown(cli);
    SSL_shutdown(srv);
    SSL_free(cli);
    SSL_free(srv);
    free(cc.first_hello.b);

    /* --- resumption (PSK): still one ClientHello, fingerprint present --- */
    memset(&cc, 0, sizeof(cc));
    SSL_CTX_set1_groups_list(cctx, "P-256");
    pair(cctx, sctx, &cli, &srv);
    SSL_set_session(cli, sess);
    CHECK(pump(cli, srv) == 0, "resumption handshake failed");
    CHECK(SSL_session_reused(srv) == 1, "session not resumed");
    copy_result(srv, &live);
    run_raw(cc.first_hello.b, cc.first_hello.len, 0, &ref);
    CHECK(live.have && strcmp(live.ja4, ref.ja4) == 0
          && strcmp(live.ja3_hash, ref.ja3_hash) == 0,
          "resumption: live %s != raw %s", live.ja4, ref.ja4);
    CHECK(strstr(live.ja3, "-41") != NULL, "resumption: psk (41) missing in "
          "ja3 %s", live.ja3);

    SSL_free(cli);
    SSL_free(srv);
    SSL_SESSION_free(sess);
    free(cc.first_hello.b);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    X509_free(g_cert);
    EVP_PKEY_free(g_key);
}


int
main(int argc, char **argv)
{
    int  i;

    if (ja_ssl_init() != 0 || ja_ssl_init() != 0) {
        fprintf(stderr, "ja_ssl_init failed\n");
        return 2;
    }

    test_salesforce_readme();
    test_foxio_spec_examples();
    test_foxio_no_sigalgs();
    test_alpn_rules();
    test_edge_cases();
    test_raw_parser();
    test_real_handshakes();

    for (i = 1; i < argc; i++) {
        test_vector_file(argv[i]);
    }

    printf("%d checks, %d failures\n", checks, failures);

    return failures ? 1 : 0;
}
