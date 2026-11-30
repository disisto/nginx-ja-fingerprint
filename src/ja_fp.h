/*
 * nginx-ja-fingerprint
 * https://github.com/disisto/nginx-ja-fingerprint
 *
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Roberto Di Sisto
 *
 * JA3 / JA4 (TLS client) fingerprint builder. No nginx dependencies.
 *
 * JA3: https://github.com/salesforce/ja3 (README, "How it works")
 * JA4: https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
 */

#ifndef JA_FP_H
#define JA_FP_H

#include <stddef.h>
#include <stdint.h>

/* A JA3 string longer than this is treated as "no JA3" (empty). */
#define JA_FP_MAX_JA3_LEN  16384

/* "t13d1516h2_8daaf6152771_e5627efa2ab1" */
#define JA_FP_JA4_LEN      36
#define JA_FP_MD5_HEX_LEN  32

/*
 * Extension payloads are the raw extension_data as received (including
 * their inner length prefixes); NULL/0 means "extension absent".
 */
typedef struct {
    unsigned int     legacy_version;

    const uint8_t   *ciphers;          /* cipher_suites, 2 bytes each */
    size_t           ciphers_len;

    const uint16_t  *ext_types;        /* extension types, wire order */
    size_t           n_ext_types;

    const uint8_t   *supported_groups; /* 0x000a */
    size_t           supported_groups_len;
    const uint8_t   *ec_point_formats; /* 0x000b */
    size_t           ec_point_formats_len;
    const uint8_t   *supported_versions; /* 0x002b */
    size_t           supported_versions_len;
    const uint8_t   *signature_algorithms; /* 0x000d */
    size_t           signature_algorithms_len;
    const uint8_t   *alpn;             /* 0x0010 */
    size_t           alpn_len;

    int              quic;
} ja_fp_hello_t;

typedef enum {
    JA_FP_OK = 0,
    JA_FP_MALFORMED,       /* a length field did not match its data */
    JA_FP_JA3_TOO_LONG,    /* JA3 left empty, JA4 still valid */
    JA_FP_NOMEM,
    JA_FP_CRYPTO           /* digest unavailable */
} ja_fp_rc_t;

typedef struct {
    char    *ja3;                       /* malloc'd, NUL-terminated, or NULL */
    size_t   ja3_len;
    char     ja3_hash[JA_FP_MD5_HEX_LEN + 1]; /* "" if none */
    char     ja4[JA_FP_JA4_LEN + 1];          /* "" if none */
    int      greased;                   /* -1 unknown, 0, 1 */
} ja_fp_result_t;

/* Fetch digests once per process. Returns 0 on success. */
int ja_fp_init(void);

/*
 * Parse a raw ClientHello handshake message (4-byte handshake header
 * included) and return its extension types in wire order.
 * *types is malloc'd (NULL if there are no extensions). Returns 0 on
 * success, -1 if the message is malformed or allocation fails.
 */
int ja_fp_parse_ext_types(const uint8_t *msg, size_t len,
    uint16_t **types, size_t *n);

/* Build all fingerprints. On error the result is fully empty except where
 * the return code says otherwise. Free with ja_fp_result_free(). */
ja_fp_rc_t ja_fp_build(const ja_fp_hello_t *h, ja_fp_result_t *res);

void ja_fp_result_free(ja_fp_result_t *res);

int ja_fp_is_grease(unsigned int v);

#endif /* JA_FP_H */
