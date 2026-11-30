/*
 * nginx-ja-fingerprint
 * https://github.com/disisto/nginx-ja-fingerprint
 *
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Roberto Di Sisto
 */

#include "ja_ssl.h"

#include <stdlib.h>
#include <string.h>


#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "nginx-ja-fingerprint requires OpenSSL >= 3.5"
#endif

#ifndef SSL_CLIENT_HELLO_SUCCESS
#error "nginx-ja-fingerprint requires the OpenSSL client-hello callback API"
#endif


typedef enum {
    JA_ST_RAW_SEEN = 1,      /* msg callback captured the first ClientHello */
    JA_ST_DONE               /* fingerprints computed (or given up) */
} ja_ssl_stage_t;


typedef struct {
    ja_ssl_stage_t   stage;
    int              raw_ok;
    uint16_t        *ext_types;
    size_t           n_ext_types;
    ja_fp_result_t   res;
    int              have_res;
} ja_ssl_state_t;


static int  ja_ssl_index = -1;


static void
ja_ssl_state_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx,
    long argl, void *argp)
{
    ja_ssl_state_t  *st = ptr;

    (void) parent;
    (void) ad;
    (void) idx;
    (void) argl;
    (void) argp;

    if (st == NULL) {
        return;
    }

    free(st->ext_types);
    ja_fp_result_free(&st->res);
    free(st);
}


int
ja_ssl_init(void)
{
    if (ja_fp_init() != 0) {
        return -1;
    }

    if (ja_ssl_index == -1) {
        ja_ssl_index = SSL_get_ex_new_index(0, NULL, NULL, NULL,
                                            ja_ssl_state_free);
    }

    return ja_ssl_index == -1 ? -1 : 0;
}


int
ja_ssl_ex_index(void)
{
    return ja_ssl_index;
}


static ja_ssl_state_t *
ja_ssl_state(const SSL *ssl)
{
    if (ja_ssl_index == -1) {
        return NULL;
    }

    return SSL_get_ex_data(ssl, ja_ssl_index);
}


static ja_ssl_state_t *
ja_ssl_state_new(SSL *ssl)
{
    ja_ssl_state_t  *st;

    st = calloc(1, sizeof(ja_ssl_state_t));
    if (st == NULL) {
        return NULL;
    }

    st->res.greased = -1;

    if (SSL_set_ex_data(ssl, ja_ssl_index, st) != 1) {
        free(st);
        return NULL;
    }

    return st;
}


void
ja_ssl_msg_cb(int write_p, int version, int content_type, const void *buf,
    size_t len, SSL *ssl, void *arg)
{
    ja_ssl_state_t  *st;
    const uint8_t   *msg = buf;

    (void) version;
    (void) arg;

    if (write_p || content_type != SSL3_RT_HANDSHAKE || len < 4
        || msg[0] != SSL3_MT_CLIENT_HELLO || ja_ssl_index == -1
        || !SSL_is_server(ssl))
    {
        return;
    }

    if (ja_ssl_state(ssl) != NULL) {
        return;                 /* only the first ClientHello counts */
    }

    st = ja_ssl_state_new(ssl);
    if (st == NULL) {
        return;
    }

    st->stage = JA_ST_RAW_SEEN;
    st->raw_ok = ja_fp_parse_ext_types(msg, len, &st->ext_types,
                                       &st->n_ext_types) == 0;
}


static int
ja_ssl_ext(SSL *ssl, unsigned int type, const uint8_t **p, size_t *len)
{
    const unsigned char  *out;
    size_t                outlen;

    if (SSL_client_hello_get0_ext(ssl, type, &out, &outlen) != 1) {
        *p = NULL;
        *len = 0;
        return 0;
    }

    *p = out;
    *len = outlen;

    return 1;
}


ja_ssl_rc_t
ja_ssl_client_hello(SSL *ssl, int quic, ja_fp_rc_t *build_rc)
{
    ja_ssl_state_t       *st;
    ja_fp_hello_t         h;
    const unsigned char  *ciphers;
    ja_fp_rc_t            rc;

    if (build_rc) {
        *build_rc = JA_FP_OK;
    }

    st = ja_ssl_state(ssl);

    if (st == NULL) {
        if (ja_ssl_index == -1) {
            return JA_SSL_NO_RAW_HELLO;
        }

        /* remember the miss so a later ClientHello can't fill it in */
        st = ja_ssl_state_new(ssl);
        if (st == NULL) {
            return JA_SSL_NOMEM;
        }
        st->stage = JA_ST_DONE;
        return JA_SSL_NO_RAW_HELLO;
    }

    if (st->stage == JA_ST_DONE) {
        return JA_SSL_ALREADY_DONE;
    }

    st->stage = JA_ST_DONE;

    if (!st->raw_ok) {
        return JA_SSL_BAD_RAW_HELLO;
    }

    memset(&h, 0, sizeof(h));

    h.legacy_version = SSL_client_hello_get0_legacy_version(ssl);
    h.ciphers_len = SSL_client_hello_get0_ciphers(ssl, &ciphers);
    h.ciphers = ciphers;
    h.ext_types = st->ext_types;
    h.n_ext_types = st->n_ext_types;
    h.quic = quic;

    (void) ja_ssl_ext(ssl, 0x000a, &h.supported_groups,
                      &h.supported_groups_len);
    (void) ja_ssl_ext(ssl, 0x000b, &h.ec_point_formats,
                      &h.ec_point_formats_len);
    (void) ja_ssl_ext(ssl, 0x002b, &h.supported_versions,
                      &h.supported_versions_len);
    (void) ja_ssl_ext(ssl, 0x000d, &h.signature_algorithms,
                      &h.signature_algorithms_len);
    (void) ja_ssl_ext(ssl, 0x0010, &h.alpn, &h.alpn_len);

    rc = ja_fp_build(&h, &st->res);

    free(st->ext_types);
    st->ext_types = NULL;
    st->n_ext_types = 0;

    if (build_rc) {
        *build_rc = rc;
    }

    if (rc != JA_FP_OK && rc != JA_FP_JA3_TOO_LONG) {
        return JA_SSL_BUILD_FAILED;
    }

    st->have_res = 1;

    return rc == JA_FP_OK ? JA_SSL_COMPUTED : JA_SSL_BUILD_FAILED;
}


const ja_fp_result_t *
ja_ssl_get(const SSL *ssl)
{
    ja_ssl_state_t  *st;

    st = ja_ssl_state(ssl);

    if (st == NULL || st->stage != JA_ST_DONE || !st->have_res) {
        return NULL;
    }

    return &st->res;
}
