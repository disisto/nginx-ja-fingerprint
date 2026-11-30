/*
 * nginx-ja-fingerprint
 * https://github.com/disisto/nginx-ja-fingerprint
 *
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Roberto Di Sisto
 *
 * nginx glue: variables $tls_ja3_hash, $tls_ja3, $tls_ja4, $tls_greased.
 *
 * After configuration, every http server SSL_CTX gets
 *  - SSL_CTX_set_msg_callback(): captures the raw first ClientHello
 *    (extension type list in wire order),
 *  - our client-hello callback, which computes the fingerprints and then
 *    calls nginx's ngx_ssl_client_hello_callback() unchanged. nginx installs
 *    that callback with arg NULL and reads its state from
 *    c->ssl->session_ctx ex_data (ngx_event_openssl.c), so calling it from
 *    here is equivalent.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include "ja_ssl.h"


#if !(NGX_HTTP_SSL)
#error "ngx_http_tls_ja_module requires --with-http_ssl_module"
#endif

#if (NGX_QUIC_OPENSSL_COMPAT)
#error "ngx_http_tls_ja_module: nginx's QUIC OpenSSL compat layer sets its own msg_callback; build against OpenSSL >= 3.5"
#endif


typedef enum {
    NGX_TLS_JA_JA3_HASH = 0,
    NGX_TLS_JA_JA3,
    NGX_TLS_JA_JA4,
    NGX_TLS_JA_GREASED
} ngx_http_tls_ja_var_e;


static ngx_int_t ngx_http_tls_ja_add_variables(ngx_conf_t *cf);
static ngx_int_t ngx_http_tls_ja_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_tls_ja_init_module(ngx_cycle_t *cycle);
static ngx_int_t ngx_http_tls_ja_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static int ngx_http_tls_ja_client_hello(ngx_ssl_conn_t *ssl_conn, int *ad,
    void *arg);


static ngx_http_module_t  ngx_http_tls_ja_module_ctx = {
    ngx_http_tls_ja_add_variables,         /* preconfiguration */
    ngx_http_tls_ja_init,                  /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


ngx_module_t  ngx_http_tls_ja_module = {
    NGX_MODULE_V1,
    &ngx_http_tls_ja_module_ctx,           /* module context */
    NULL,                                  /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    ngx_http_tls_ja_init_module,           /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_http_variable_t  ngx_http_tls_ja_vars[] = {

    { ngx_string("tls_ja3_hash"), NULL, ngx_http_tls_ja_variable,
      NGX_TLS_JA_JA3_HASH, 0, 0 },

    { ngx_string("tls_ja3"), NULL, ngx_http_tls_ja_variable,
      NGX_TLS_JA_JA3, 0, 0 },

    { ngx_string("tls_ja4"), NULL, ngx_http_tls_ja_variable,
      NGX_TLS_JA_JA4, 0, 0 },

    { ngx_string("tls_greased"), NULL, ngx_http_tls_ja_variable,
      NGX_TLS_JA_GREASED, 0, 0 },

      ngx_http_null_variable
};


static ngx_int_t
ngx_http_tls_ja_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var, *v;

    for (v = ngx_http_tls_ja_vars; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}


/*
 * Runs after all server configurations are merged, i.e. after
 * ngx_http_ssl_merge_srv_conf() created each SSL_CTX and installed nginx's
 * client-hello callback. Covers default servers (first ClientHello) and
 * SNI-selected servers (OpenSSL calls the callback of the *current* ctx,
 * which SSL_set_SSL_CTX() changes, e.g. for a second ClientHello after HRR).
 */
static ngx_int_t
ngx_http_tls_ja_init(ngx_conf_t *cf)
{
    ngx_uint_t                   s, wrapped;
    ngx_http_ssl_srv_conf_t     *sscf;
    ngx_http_core_srv_conf_t   **cscfp;
    ngx_http_core_main_conf_t   *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cscfp = cmcf->servers.elts;
    wrapped = 0;

    for (s = 0; s < cmcf->servers.nelts; s++) {

        sscf = cscfp[s]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

        if (sscf == NULL || sscf->ssl.ctx == NULL) {
            continue;
        }

        /*
         * OpenSSL has no getter for the installed callback; nginx's own
         * ex_data marks that ngx_ssl_set_client_hello_callback() ran.
         */
        if (SSL_CTX_get_ex_data(sscf->ssl.ctx, ngx_ssl_client_hello_arg_index)
            == NULL)
        {
            ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                          "tls_ja: nginx did not install its client-hello "
                          "callback for server \"%V\" in %s:%ui, "
                          "no fingerprints there",
                          &cscfp[s]->server_name, cscfp[s]->file_name,
                          cscfp[s]->line);
            continue;
        }

        SSL_CTX_set_client_hello_cb(sscf->ssl.ctx,
                                    ngx_http_tls_ja_client_hello, NULL);
        SSL_CTX_set_msg_callback(sscf->ssl.ctx, ja_ssl_msg_cb);

        wrapped++;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, cf->log, 0,
                   "tls_ja: wrapped %ui SSL contexts", wrapped);

    return NGX_OK;
}


/* Once per process; repeated cycles (reload) reuse the same ex_data index. */
static ngx_int_t
ngx_http_tls_ja_init_module(ngx_cycle_t *cycle)
{
    if (ja_ssl_init() != 0) {
        ngx_ssl_error(NGX_LOG_EMERG, cycle->log, 0,
                      "tls_ja: initialization failed (ex_data index, MD5 or "
                      "SHA-256 unavailable)");
        return NGX_ERROR;
    }

    ngx_log_error(NGX_LOG_INFO, cycle->log, 0,
                  "tls_ja: initialized, SSL ex_data index %d",
                  ja_ssl_ex_index());

    return NGX_OK;
}


static int
ngx_http_tls_ja_client_hello(ngx_ssl_conn_t *ssl_conn, int *ad, void *arg)
{
    int                quic;
    ja_ssl_rc_t        rc;
    ja_fp_rc_t         brc;
    ngx_connection_t  *c;

    c = ngx_ssl_get_connection(ssl_conn);
    quic = 0;

#if (NGX_QUIC)
    /* the QUIC main connection (c->quic is only set on streams) */
    if (c != NULL && c->listening != NULL && c->listening->quic) {
        quic = 1;
    }
#endif

    rc = ja_ssl_client_hello(ssl_conn, quic, &brc);

    if (c != NULL && rc != JA_SSL_COMPUTED && rc != JA_SSL_ALREADY_DONE) {
        ngx_log_debug2(NGX_LOG_DEBUG_EVENT, c->log, 0,
                       "tls_ja: no fingerprint, reason %d, build %d",
                       (int) rc, (int) brc);
    }

    return ngx_ssl_client_hello_callback(ssl_conn, ad, arg);
}


static ngx_int_t
ngx_http_tls_ja_variable(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    const char             *s;
    size_t                  len;
    ngx_connection_t       *c;
    const ja_fp_result_t   *fp;

    s = "";
    len = 0;
    fp = NULL;

    c = r->connection;

#if (NGX_QUIC)
    if (c->quic) {
        c = c->quic->parent;
    }
#endif

    if (c->ssl != NULL && c->ssl->connection != NULL) {
        fp = ja_ssl_get(c->ssl->connection);
    }

    if (fp != NULL) {
        switch ((ngx_http_tls_ja_var_e) data) {

        case NGX_TLS_JA_JA3_HASH:
            s = fp->ja3_hash;
            len = ngx_strlen(fp->ja3_hash);
            break;

        case NGX_TLS_JA_JA3:
            if (fp->ja3 != NULL) {
                s = fp->ja3;
                len = fp->ja3_len;
            }
            break;

        case NGX_TLS_JA_JA4:
            s = fp->ja4;
            len = ngx_strlen(fp->ja4);
            break;

        case NGX_TLS_JA_GREASED:
            if (fp->greased >= 0) {
                s = fp->greased ? "1" : "0";
                len = 1;
            }
            break;
        }
    }

    v->data = (u_char *) s;
    v->len = len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;

    return NGX_OK;
}
