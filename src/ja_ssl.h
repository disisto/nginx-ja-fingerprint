/*
 * nginx-ja-fingerprint
 * https://github.com/disisto/nginx-ja-fingerprint
 *
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Roberto Di Sisto
 *
 * OpenSSL glue: capture the ClientHello, compute fingerprints once per
 * SSL object, keep them in SSL ex_data until SSL_free(). No nginx code.
 */

#ifndef JA_SSL_H
#define JA_SSL_H

#include <openssl/ssl.h>

#include "ja_fp.h"

typedef enum {
    JA_SSL_COMPUTED = 0,
    JA_SSL_ALREADY_DONE,     /* e.g. second ClientHello after HRR */
    JA_SSL_NO_RAW_HELLO,     /* msg callback did not see the ClientHello */
    JA_SSL_BAD_RAW_HELLO,    /* raw ClientHello failed to parse */
    JA_SSL_BUILD_FAILED,     /* details in *build_rc */
    JA_SSL_NOMEM
} ja_ssl_rc_t;

/* Once per process: ex_data index and digests. Returns 0 on success. */
int ja_ssl_init(void);

/* The SSL ex_data index in use (-1 before ja_ssl_init()). */
int ja_ssl_ex_index(void);

/* For SSL_CTX_set_msg_callback(). */
void ja_ssl_msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg);

/* Call from inside the client-hello callback. */
ja_ssl_rc_t ja_ssl_client_hello(SSL *ssl, int quic, ja_fp_rc_t *build_rc);

/* Computed fingerprints, or NULL. Read-only; owned by the SSL object. */
const ja_fp_result_t *ja_ssl_get(const SSL *ssl);

#endif /* JA_SSL_H */
