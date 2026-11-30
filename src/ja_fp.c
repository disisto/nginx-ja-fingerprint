/*
 * nginx-ja-fingerprint
 * https://github.com/disisto/nginx-ja-fingerprint
 *
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Roberto Di Sisto
 *
 * JA3 / JA4 (TLS client) fingerprint builder, written from:
 *   JA3: https://github.com/salesforce/ja3 README ("How it works")
 *   JA4: FoxIO technical_details/JA4.md (BSD-3-Clause part)
 *
 * All multi-byte values are read byte-wise (no unaligned casts) and every
 * length is checked against the data it describes.
 */

#include "ja_fp.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>


static EVP_MD  *ja_md5;
static EVP_MD  *ja_sha256;

static const char  ja_hex[] = "0123456789abcdef";


int
ja_fp_init(void)
{
    if (ja_md5 == NULL) {
        ja_md5 = EVP_MD_fetch(NULL, "MD5", NULL);
    }

    if (ja_sha256 == NULL) {
        ja_sha256 = EVP_MD_fetch(NULL, "SHA256", NULL);
    }

    return (ja_md5 != NULL && ja_sha256 != NULL) ? 0 : -1;
}


int
ja_fp_is_grease(unsigned int v)
{
    /* RFC 8701: 0x0a0a, 0x1a1a, ..., 0xfafa */
    return (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff);
}


static unsigned int
ja_get16(const uint8_t *p)
{
    return ((unsigned int) p[0] << 8) | p[1];
}


/* ------------------------------------------------------------------ */
/* Raw ClientHello: extension type list                                */

int
ja_fp_parse_ext_types(const uint8_t *msg, size_t len, uint16_t **types,
    size_t *n)
{
    size_t          body, l, count, i;
    const uint8_t  *p, *end, *ext;
    uint16_t       *out;

    *types = NULL;
    *n = 0;

    if (msg == NULL || len < 4 || msg[0] != 1 /* client_hello */) {
        return -1;
    }

    body = ((size_t) msg[1] << 16) | ((size_t) msg[2] << 8) | msg[3];
    if (body != len - 4) {
        return -1;
    }

    p = msg + 4;
    end = msg + len;

    /* legacy_version + random */
    if ((size_t) (end - p) < 2 + 32) {
        return -1;
    }
    p += 2 + 32;

    /* legacy_session_id <0..32> */
    if (end - p < 1) {
        return -1;
    }
    l = p[0];
    if (l > 32 || (size_t) (end - p - 1) < l) {
        return -1;
    }
    p += 1 + l;

    /* cipher_suites <2..2^16-2> */
    if (end - p < 2) {
        return -1;
    }
    l = ja_get16(p);
    if ((size_t) (end - p - 2) < l) {
        return -1;
    }
    p += 2 + l;

    /* legacy_compression_methods <1..2^8-1> */
    if (end - p < 1) {
        return -1;
    }
    l = p[0];
    if ((size_t) (end - p - 1) < l) {
        return -1;
    }
    p += 1 + l;

    if (p == end) {
        return 0;               /* no extensions block */
    }

    if (end - p < 2) {
        return -1;
    }
    l = ja_get16(p);
    p += 2;
    if ((size_t) (end - p) != l) {
        return -1;              /* trailing or missing bytes */
    }

    count = 0;
    for (ext = p; ext < end; ) {
        if (end - ext < 4) {
            return -1;
        }
        l = ja_get16(ext + 2);
        if ((size_t) (end - ext - 4) < l) {
            return -1;
        }
        ext += 4 + l;
        count++;
    }

    if (count == 0) {
        return 0;
    }

    out = malloc(count * sizeof(uint16_t));
    if (out == NULL) {
        return -1;
    }

    for (ext = p, i = 0; i < count; i++) {
        out[i] = (uint16_t) ja_get16(ext);
        ext += 4 + ja_get16(ext + 2);
    }

    *types = out;
    *n = count;

    return 0;
}


/* ------------------------------------------------------------------ */
/* Extension payload decoding                                          */

typedef struct {
    const uint8_t  *p;      /* list items */
    size_t          n;      /* item count */
    size_t          width;  /* 1 or 2 bytes per item */
} ja_list_t;


static unsigned int
ja_list_get(const ja_list_t *l, size_t i)
{
    return l->width == 2 ? ja_get16(l->p + 2 * i) : l->p[i];
}


/*
 * Decode a vector with a length prefix of prefix bytes (1 or 2) holding
 * items of width bytes. Absent data → empty list. Returns -1 if malformed.
 */
static int
ja_list_decode(const uint8_t *data, size_t len, size_t prefix, size_t width,
    ja_list_t *l)
{
    size_t  vlen;

    l->p = NULL;
    l->n = 0;
    l->width = width;

    if (data == NULL) {
        return 0;
    }

    if (len < prefix) {
        return -1;
    }

    vlen = (prefix == 2) ? ja_get16(data) : data[0];

    if (vlen != len - prefix || vlen % width != 0) {
        return -1;
    }

    l->p = data + prefix;
    l->n = vlen / width;

    return 0;
}


static int
ja_list_has_grease(const ja_list_t *l)
{
    size_t  i;

    if (l->width != 2) {
        return 0;
    }

    for (i = 0; i < l->n; i++) {
        if (ja_fp_is_grease(ja_list_get(l, i))) {
            return 1;
        }
    }

    return 0;
}


/* ------------------------------------------------------------------ */
/* Bounded string writer; with buf == NULL it only counts.             */

typedef struct {
    char    *buf;
    size_t   len;
} ja_wr_t;


static void
ja_wr_char(ja_wr_t *w, char c)
{
    if (w->buf) {
        w->buf[w->len] = c;
    }
    w->len++;
}


static void
ja_wr_dec(ja_wr_t *w, unsigned int v)
{
    char    tmp[10];
    size_t  n = 0;

    do {
        tmp[n++] = (char) ('0' + v % 10);
        v /= 10;
    } while (v && n < sizeof(tmp));

    while (n) {
        ja_wr_char(w, tmp[--n]);
    }
}


static void
ja_wr_hex4(ja_wr_t *w, unsigned int v)
{
    ja_wr_char(w, ja_hex[(v >> 12) & 0xf]);
    ja_wr_char(w, ja_hex[(v >> 8) & 0xf]);
    ja_wr_char(w, ja_hex[(v >> 4) & 0xf]);
    ja_wr_char(w, ja_hex[v & 0xf]);
}


/* JA3 field: decimal values, '-' separated, GREASE dropped (2-byte lists) */
static void
ja_wr_ja3_list(ja_wr_t *w, const ja_list_t *l)
{
    size_t        i;
    int           first = 1;
    unsigned int  v;

    for (i = 0; i < l->n; i++) {
        v = ja_list_get(l, i);
        if (l->width == 2 && ja_fp_is_grease(v)) {
            continue;
        }
        if (!first) {
            ja_wr_char(w, '-');
        }
        ja_wr_dec(w, v);
        first = 0;
    }
}


static void
ja_wr_ja3(ja_wr_t *w, unsigned int version, const ja_list_t *ciphers,
    const ja_list_t *exts, const ja_list_t *groups, const ja_list_t *ecpf)
{
    ja_wr_dec(w, version);
    ja_wr_char(w, ',');
    ja_wr_ja3_list(w, ciphers);
    ja_wr_char(w, ',');
    ja_wr_ja3_list(w, exts);
    ja_wr_char(w, ',');
    ja_wr_ja3_list(w, groups);
    ja_wr_char(w, ',');
    ja_wr_ja3_list(w, ecpf);
}


/* ------------------------------------------------------------------ */
/* Digests                                                             */

static int
ja_digest_hex(const EVP_MD *md, const char *data, size_t len, char *out,
    size_t out_chars)
{
    unsigned char  dg[EVP_MAX_MD_SIZE];
    unsigned int   dlen = 0;
    size_t         i;

    if (md == NULL || EVP_Digest(data, len, dg, &dlen, md, NULL) != 1
        || (size_t) dlen * 2 < out_chars)
    {
        return -1;
    }

    for (i = 0; i < out_chars; i++) {
        out[i] = ja_hex[(dg[i / 2] >> ((i % 2) ? 0 : 4)) & 0xf];
    }
    out[out_chars] = '\0';

    return 0;
}


/* ------------------------------------------------------------------ */
/* JA4                                                                 */

static int
ja_cmp_u16(const void *a, const void *b)
{
    unsigned int  x = *(const uint16_t *) a, y = *(const uint16_t *) b;

    return (x > y) - (x < y);
}


static void
ja_version_code(unsigned int v, char out[2])
{
    switch (v) {
    case 0x0304: out[0] = '1'; out[1] = '3'; break;
    case 0x0303: out[0] = '1'; out[1] = '2'; break;
    case 0x0302: out[0] = '1'; out[1] = '1'; break;
    case 0x0301: out[0] = '1'; out[1] = '0'; break;
    case 0x0300: out[0] = 's'; out[1] = '3'; break;
    case 0x0002: out[0] = 's'; out[1] = '2'; break;
    case 0xfeff: out[0] = 'd'; out[1] = '1'; break;
    case 0xfefd: out[0] = 'd'; out[1] = '2'; break;
    case 0xfefc: out[0] = 'd'; out[1] = '3'; break;
    default:     out[0] = '0'; out[1] = '0'; break;
    }
}


static int
ja_is_alnum(uint8_t c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
           || (c >= 'a' && c <= 'z');
}


/* First/last character of the first ALPN value; -1 if malformed. */
static int
ja_alpn_chars(const uint8_t *data, size_t len, char out[2])
{
    size_t   list;
    size_t   plen;
    uint8_t  a, b;

    out[0] = '0';
    out[1] = '0';

    if (data == NULL) {
        return 0;
    }

    if (len < 2) {
        return -1;
    }

    list = ja_get16(data);
    if (list != len - 2) {
        return -1;
    }

    if (list == 0) {
        return 0;
    }

    plen = data[2];
    if (plen > list - 1) {
        return -1;
    }

    if (plen == 0) {
        return 0;
    }

    a = data[3];
    b = data[3 + plen - 1];

    if (ja_is_alnum(a) && ja_is_alnum(b)) {
        out[0] = (char) a;
        out[1] = (char) b;

    } else {
        /* first and last character of the hex representation */
        out[0] = ja_hex[a >> 4];
        out[1] = ja_hex[b & 0xf];
    }

    return 0;
}


/*
 * Sorted (if sort) non-GREASE 2-byte values as 4-char hex, comma separated,
 * skipping values in skip[]. Returns the number of items written.
 */
static size_t
ja_wr_hex_list(ja_wr_t *w, uint16_t *vals, size_t n, int sort,
    const unsigned int *skip, size_t nskip)
{
    size_t  i, k, written = 0;
    int     drop;

    if (sort && n > 1) {
        qsort(vals, n, sizeof(uint16_t), ja_cmp_u16);
    }

    for (i = 0; i < n; i++) {
        if (ja_fp_is_grease(vals[i])) {
            continue;
        }

        drop = 0;
        for (k = 0; k < nskip; k++) {
            if (vals[i] == skip[k]) {
                drop = 1;
            }
        }
        if (drop) {
            continue;
        }

        if (written) {
            ja_wr_char(w, ',');
        }
        ja_wr_hex4(w, vals[i]);
        written++;
    }

    return written;
}


static uint16_t *
ja_list_copy(const ja_list_t *l)
{
    uint16_t  *v;
    size_t     i;

    v = malloc((l->n ? l->n : 1) * sizeof(uint16_t));
    if (v == NULL) {
        return NULL;
    }

    for (i = 0; i < l->n; i++) {
        v[i] = (uint16_t) ja_list_get(l, i);
    }

    return v;
}


static size_t
ja_count_non_grease(const ja_list_t *l)
{
    size_t  i, c = 0;

    for (i = 0; i < l->n; i++) {
        if (!ja_fp_is_grease(ja_list_get(l, i))) {
            c++;
        }
    }

    return c;
}


static ja_fp_rc_t
ja_build_ja4(const ja_fp_hello_t *h, const ja_list_t *ciphers,
    const ja_list_t *exts, const ja_list_t *versions,
    const ja_list_t *sigalgs, char *out)
{
    static const unsigned int  skip[] = { 0x0000, 0x0010 };

    char          *p, alpn[2], ver[2];
    size_t         i, nc, ne, cap;
    unsigned int   v, best;
    int            sni;
    uint16_t      *cv = NULL, *ev = NULL, *sv = NULL;
    char          *s = NULL;
    ja_wr_t        w;
    ja_fp_rc_t     rc = JA_FP_NOMEM;

    if (ja_alpn_chars(h->alpn, h->alpn_len, alpn) != 0) {
        return JA_FP_MALFORMED;
    }

    best = 0;
    for (i = 0; i < versions->n; i++) {
        v = ja_list_get(versions, i);
        if (!ja_fp_is_grease(v) && v > best) {
            best = v;
        }
    }
    ja_version_code(best ? best : h->legacy_version, ver);

    sni = 0;
    for (i = 0; i < exts->n; i++) {
        if (ja_list_get(exts, i) == 0x0000) {
            sni = 1;
        }
    }

    nc = ja_count_non_grease(ciphers);
    ne = ja_count_non_grease(exts);
    if (nc > 99) {
        nc = 99;
    }
    if (ne > 99) {
        ne = 99;
    }

    cv = ja_list_copy(ciphers);
    ev = ja_list_copy(exts);
    sv = ja_list_copy(sigalgs);

    /* 5 chars per item covers every hex list plus separators */
    cap = 5 * (ciphers->n + exts->n + sigalgs->n) + 2;
    s = malloc(cap);

    if (cv == NULL || ev == NULL || sv == NULL || s == NULL) {
        goto done;
    }

    p = out;
    *p++ = h->quic ? 'q' : 't';
    *p++ = ver[0];
    *p++ = ver[1];
    *p++ = sni ? 'd' : 'i';
    *p++ = (char) ('0' + nc / 10);
    *p++ = (char) ('0' + nc % 10);
    *p++ = (char) ('0' + ne / 10);
    *p++ = (char) ('0' + ne % 10);
    *p++ = alpn[0];
    *p++ = alpn[1];
    *p++ = '_';

    /* JA4_b */
    w.buf = s;
    w.len = 0;
    if (ja_wr_hex_list(&w, cv, ciphers->n, 1, NULL, 0) == 0) {
        memset(p, '0', 12);
    } else if (ja_digest_hex(ja_sha256, s, w.len, p, 12) != 0) {
        rc = JA_FP_CRYPTO;
        goto done;
    }
    p += 12;
    *p++ = '_';

    /* JA4_c */
    w.len = 0;
    if (ja_wr_hex_list(&w, ev, exts->n, 1, skip, 2) == 0) {
        memset(p, '0', 12);

    } else {
        if (ja_count_non_grease(sigalgs)) {
            ja_wr_char(&w, '_');
            (void) ja_wr_hex_list(&w, sv, sigalgs->n, 0, NULL, 0);
        }
        if (ja_digest_hex(ja_sha256, s, w.len, p, 12) != 0) {
            rc = JA_FP_CRYPTO;
            goto done;
        }
    }
    p += 12;
    *p = '\0';

    rc = JA_FP_OK;

done:

    if (rc != JA_FP_OK) {
        out[0] = '\0';
    }

    free(cv);
    free(ev);
    free(sv);
    free(s);

    return rc;
}


/* ------------------------------------------------------------------ */

ja_fp_rc_t
ja_fp_build(const ja_fp_hello_t *h, ja_fp_result_t *res)
{
    ja_list_t   ciphers, exts, groups, ecpf, versions, sigalgs;
    ja_wr_t     w;
    ja_fp_rc_t  rc;

    memset(res, 0, sizeof(*res));
    res->greased = -1;

    /* cipher_suites arrive without a length prefix */
    if (h->ciphers_len % 2 != 0) {
        return JA_FP_MALFORMED;
    }
    ciphers.p = h->ciphers;
    ciphers.n = h->ciphers ? h->ciphers_len / 2 : 0;
    ciphers.width = 2;

    /* extension types: read through a temporary byte view */
    exts.width = 2;
    exts.n = 0;
    exts.p = NULL;

    if (ja_list_decode(h->supported_groups, h->supported_groups_len, 2, 2,
                       &groups) != 0
        || ja_list_decode(h->ec_point_formats, h->ec_point_formats_len, 1, 1,
                          &ecpf) != 0
        || ja_list_decode(h->supported_versions, h->supported_versions_len,
                          1, 2, &versions) != 0
        || ja_list_decode(h->signature_algorithms,
                          h->signature_algorithms_len, 2, 2, &sigalgs) != 0)
    {
        return JA_FP_MALFORMED;
    }

    {
        /* serialize ext types big-endian so ja_list_t can read them */
        uint8_t  *eb = NULL;
        size_t    i;

        if (h->n_ext_types) {
            eb = malloc(2 * h->n_ext_types);
            if (eb == NULL) {
                return JA_FP_NOMEM;
            }
            for (i = 0; i < h->n_ext_types; i++) {
                eb[2 * i] = (uint8_t) (h->ext_types[i] >> 8);
                eb[2 * i + 1] = (uint8_t) (h->ext_types[i] & 0xff);
            }
        }
        exts.p = eb;
        exts.n = h->n_ext_types;

        res->greased = ja_list_has_grease(&ciphers)
                       || ja_list_has_grease(&exts)
                       || ja_list_has_grease(&groups)
                       || ja_list_has_grease(&versions)
                       || ja_list_has_grease(&sigalgs);

        /* JA4 */
        rc = ja_build_ja4(h, &ciphers, &exts, &versions, &sigalgs, res->ja4);
        if (rc != JA_FP_OK) {
            free(eb);
            ja_fp_result_free(res);
            return rc;
        }

        /* JA3: count, check the cap, then write */
        w.buf = NULL;
        w.len = 0;
        ja_wr_ja3(&w, h->legacy_version, &ciphers, &exts, &groups, &ecpf);

        if (w.len > JA_FP_MAX_JA3_LEN) {
            free(eb);
            return JA_FP_JA3_TOO_LONG;   /* JA4 stays valid */
        }

        res->ja3 = malloc(w.len + 1);
        if (res->ja3 == NULL) {
            free(eb);
            ja_fp_result_free(res);
            return JA_FP_NOMEM;
        }

        w.buf = res->ja3;
        w.len = 0;
        ja_wr_ja3(&w, h->legacy_version, &ciphers, &exts, &groups, &ecpf);
        res->ja3[w.len] = '\0';
        res->ja3_len = w.len;

        free(eb);
    }

    if (ja_digest_hex(ja_md5, res->ja3, res->ja3_len, res->ja3_hash,
                      JA_FP_MD5_HEX_LEN) != 0)
    {
        ja_fp_result_free(res);
        return JA_FP_CRYPTO;
    }

    return JA_FP_OK;
}


void
ja_fp_result_free(ja_fp_result_t *res)
{
    free(res->ja3);
    res->ja3 = NULL;
    res->ja3_len = 0;
    res->ja3_hash[0] = '\0';
    res->ja4[0] = '\0';
    res->greased = -1;
}
