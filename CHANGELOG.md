# Changelog

## Unreleased
- Tests and docs: integration tests on nginx 1.30.9 (security release) and Alpine's OpenSSL 3.5.10. Module code unchanged; the nginx internals listed in docs/MAINTENANCE.md are unchanged in 1.30.9. The diff report states the nginx version it ran with.
- Tests and docs: integration tests on nginx 1.30.8 (security release). Module code unchanged; the nginx internals listed in docs/MAINTENANCE.md are unchanged between 1.30.6 and 1.30.8.

## v0.1.0 (2026-11-30)
First release.

- Dynamic nginx module `ngx_http_tls_ja_module` (http{} only):
  - variables `$tls_ja3_hash`, `$tls_ja3`, `$tls_ja4`, `$tls_greased`;
  - it wraps nginx's client-hello callback on every server SSL_CTX, including SNI targets;
  - build gates: OpenSSL ≥ 3.5, and nginx must not use its QUIC compat layer.
- JA3 (Salesforce) and JA4 (FoxIO, TLS client) builder (`src/ja_fp.c`).
- OpenSSL glue (`src/ja_ssl.c`):
  - the extension type list comes from the raw ClientHello (`SSL_CTX_set_msg_callback`); everything else comes from the `SSL_client_hello_*` API;
  - fingerprints are computed once per SSL object, from the first ClientHello, and stored in SSL ex_data with a free callback.
- JA4_c differs from phuslu/nginx-ssl-fingerprint (which sorts signature_algorithms); this module follows JA4.md.
- Tests:
  - unit tests with the Salesforce README and FoxIO JA4.md examples, ClientHellos from the project's own test clients and (fetched at test time) from FoxIO's pcaps, real in-memory handshakes for HelloRetryRequest and resumption, and every truncation of a raw ClientHello;
  - a libFuzzer harness for the raw parser and the full OpenSSL path;
  - integration tests with release and debug+ASan nginx 1.30.6: curl h1/h2, `openssl s_client` variants, aioquic h3 (20×30), a Wireshark comparison for every connection, reload, and `nginx -t` without the module;
  - a differential test against phuslu e72f932 (`tests/diff/`), with the report in `docs/diff/`.
- GitLab CI: lint, unit, ASan, a fuzz smoke run, integration, and diff (manual).
