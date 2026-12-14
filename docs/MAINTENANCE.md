# Maintenance: nginx and OpenSSL updates

## Assumptions about nginx internals
The module relies on the following points. They were checked against nginx 1.30.6, and again against 1.30.8 (2026-11-30) and 1.30.9 (2026-12-15), unchanged. Re-check them on every nginx update.

1. **How nginx sets its client-hello callback.** For http, nginx sets it only in `ngx_http_ssl_merge_srv_conf`, through `ngx_ssl_set_client_hello_callback()`:
   - it passes `arg = NULL`;
   - it keeps its own state in the ctx ex_data at `ngx_ssl_client_hello_arg_index`;
   - its callback reads that state from `c->ssl->session_ctx`.

   Check: `grep -rn client_hello src/`. The module depends on the exported names `ngx_ssl_client_hello_callback` and `ngx_ssl_client_hello_arg_index`.
2. **msg_callback.** Apart from the QUIC compat layer (`ngx_event_quic_openssl_compat.c`), nginx does not call `SSL_CTX_set_msg_callback` or `SSL_set_msg_callback`. Check: `grep -rn msg_callback src/`.
3. **QUIC.**
   - The QUIC main connection has `c->listening->quic` set, while `c->quic` is NULL there.
   - Streams share `c->ssl` with their parent (`sc->ssl = c->ssl` in `ngx_event_quic_streams.c`).
   - `c->quic->parent` points to the main connection.
4. **No compat layer.** `NGX_QUIC_OPENSSL_COMPAT` is defined only for OpenSSL without the 3.5 QUIC API (`ngx_event_quic.h`).

If one of these breaks, the integration and diff tests fail because the fingerprints come out empty or wrong.

## nginx update
1. In `tests/docker/Dockerfile.integration`, set `NGINX_VERSION` and `NGINX_SHA256`.
   - Verify the tarball's checksum against nginx.org's PGP signature (`.asc`, keys from nginx.org/keys).
2. Check the four assumptions above in the new source.
3. Run the unit tests, the integration tests (release and ASan) and the diff test (see README).
4. Update the CHANGELOG and tag the release.
   - If you vendor the module into another build, pin the commit and check the files against their SHA-256 sums.

The dynamic module must always be rebuilt against the exact nginx version that runs it.

## OpenSSL update
- **3.5.x patch releases:** the ABI is stable, so the module doesn't need a rebuild. Updating Alpine's `libssl3` is enough. Run the tests anyway, and pin the new apk versions in the test Dockerfiles.
- **New minor version (3.6+):** rebuild and run all tests. Check that:
  - `msg_callback` still delivers the raw ClientHello before the client-hello callback (`tls_get_message_body` → `msg_callback`, then `tls_early_post_process_client_hello` → `client_hello_cb`);
  - the `SSL_client_hello_*` API hasn't changed;
  - nginx still uses the OpenSSL QUIC API path.
- **ECH (server-side):** if it ever gets enabled, decide which ClientHello is fingerprinted, the outer or the inner one. Not covered by the tests today.

## Other platforms
- Nothing in the module is specific to Alpine.
- Tested so far: Alpine 3.24 with musl (unit, integration and diff tests) and macOS (unit tests).
- Before using it elsewhere (glibc distributions, nginx.org packages, static `--with-openssl=`), run the integration tests on that base.
