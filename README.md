# nginx-ja-fingerprint

A dynamic nginx module that provides **JA3** and **JA4** TLS client fingerprints as nginx variables, for HTTP/1.1, HTTP/2 and HTTP/3 (QUIC).

- **No patches:** it builds against stock nginx and a stock OpenSSL ≥ 3.5.
- **Standard values:** JA3 as defined by [Salesforce](https://github.com/salesforce/ja3), JA4 as defined by [FoxIO](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md). Every value is checked against Wireshark in the tests.
- **Safe on HTTP/3:** fingerprints are computed once per TLS connection and live exactly as long as it does.

## Differences from phuslu/nginx-ssl-fingerprint
[phuslu/nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint) made JA3/JA4 in nginx practical in the first place, and this module builds on the experience of running it. It takes a different approach in a few places (compared with phuslu's commit e72f932, 2026-09):

- **No patches.** phuslu patches OpenSSL and the nginx core. This module uses OpenSSL's public ClientHello API and a message callback instead, so it works with the distribution's OpenSSL package and its security updates, and doesn't need to track patch compatibility across versions.
- **Extension list.** It is taken from the raw ClientHello, so extensions that OpenSSL itself doesn't know are included as well, such as current Chrome's ALPS (17613) and ECH (0xfe0d) (see phuslu [#84](https://github.com/phuslu/nginx-ssl-fingerprint/issues/84), [#92](https://github.com/phuslu/nginx-ssl-fingerprint/issues/92)).
- **Per-connection storage.** Fingerprints are stored with the TLS connection, which all HTTP/3 streams share, rather than with a single request or stream (see phuslu [#87](https://github.com/phuslu/nginx-ssl-fingerprint/issues/87)).
- **JA4 signature algorithms.** They are hashed in wire order, as JA4.md specifies (see phuslu [#76](https://github.com/phuslu/nginx-ssl-fingerprint/issues/76)).

JA3 values are the same for clients whose extensions OpenSSL knows. A side-by-side run of both modules with the same clients is documented in [docs/diff/2026-11-08-phuslu-e72f932.md](docs/diff/2026-11-08-phuslu-e72f932.md).

## Variables (http{} only)

| Variable | Value |
|---|---|
| `$tls_ja3_hash` | JA3 MD5, 32 lowercase hex characters, or empty |
| `$tls_ja3` | JA3 string (`771,4865-4866-…,0-23-…,29-23-24,0`), or empty |
| `$tls_ja4` | JA4 (`t13d1516h2_8daaf6152771_e5627efa2ab1`, prefix `q` on QUIC), or empty |
| `$tls_greased` | `1` if the ClientHello contained GREASE, `0` if not, empty if there is no fingerprint |

An empty value means "no fingerprint", for example on a plain-HTTP connection. A value never contains anything other than valid fingerprint characters.

The names are deliberately not `$http_*`. Without the module, nginx would silently resolve such a name to a client-controlled request header (`$http_ssl_ja3_hash` → `Ssl-Ja3-Hash`). A config that uses `$tls_*` without `load_module` fails at `nginx -t` instead.

## Requirements
- **nginx 1.30.x** (tested: 1.30.6, 1.30.8 and 1.30.9), built with `--with-compat` and `--with-http_ssl_module`. For HTTP/3 also `--with-http_v3_module`.
- **OpenSSL ≥ 3.5.** A stock build or the distribution's package works; no patches are needed.
- **Build gates.** The build fails on OpenSSL < 3.5 (the extension list needs `msg_callback`, which nginx's QUIC compat layer for older OpenSSL takes over) and when nginx uses that compat layer. BoringSSL, LibreSSL and AWS-LC are not supported.

## Build
The module must be built against the same nginx version and configure options (`--with-compat`) as the nginx that loads it.

```sh
cd nginx-1.30.9
./configure --with-compat --with-http_ssl_module --with-http_v2_module \
    --with-http_v3_module --add-dynamic-module=/path/to/nginx-ja-fingerprint
make modules
# objs/ngx_http_tls_ja_module.so
```

## Example

```nginx
load_module modules/ngx_http_tls_ja_module.so;

http {
    log_format ja '$remote_addr "$request" ja3=$tls_ja3_hash ja4=$tls_ja4 '
                  'greased=$tls_greased';

    server {
        listen 443 ssl;
        listen 443 quic reuseport;
        http2 on;
        server_name example.com;

        ssl_certificate     /etc/nginx/ssl/example.com.crt;
        ssl_certificate_key /etc/nginx/ssl/example.com.key;

        access_log /var/log/nginx/access.log ja;

        location / {
            proxy_set_header X-JA3-Hash $tls_ja3_hash;
            proxy_set_header X-JA4      $tls_ja4;
            proxy_pass http://backend;
        }
    }
}
```

A JA3 hash can be fed into a `map` (for example one built from [trisulnsm/ja3prints](https://github.com/trisulnsm/ja3prints)). Note that Chrome has permuted its extension order on every connection since version 110, so its JA3 is not stable. JA4 sorts the extensions and stays stable.

## How it works
- **Wrapping nginx's callback.** At the end of configuration, the module replaces nginx's client-hello callback with its own on every TLS server context, including the ones SNI selects. Its callback captures the ClientHello and then calls `ngx_ssl_client_hello_callback` unchanged. That works because nginx's callback ignores its argument and reads its state from `c->ssl->session_ctx`.
- **Where the data comes from.**
  - The extension type list, in wire order, comes from the raw ClientHello that `SSL_CTX_set_msg_callback` delivers. OpenSSL's ClientHello API only reports extensions it knows, and would lose ALPS, ECH, record_size_limit and GREASE.
  - Everything else comes from the `SSL_client_hello_*` API.
- **When it is computed.** Once per TLS connection, from the first ClientHello. A second ClientHello after a HelloRetryRequest is ignored.
- **Storage.** The result lives in SSL ex_data and is freed together with the SSL object. HTTP/3 streams share the SSL object of their QUIC connection, so no request or stream pool is involved.

## Tests

```sh
make vectors-foxio   # optional: fetch FoxIO's pcaps (pinned commit) → 107 more vectors
make test            # unit tests + vectors (needs OpenSSL 3.5 headers)
make test-asan       # the same under ASan/UBSan/LSan
make lint
make fuzz FUZZ_SECONDS=600   # libFuzzer (clang)

# the same in a defined environment (Alpine 3.24, stock OpenSSL 3.5.10):
docker build -f tests/docker/Dockerfile.unit -t tmp-ja-unit .
docker run --rm --name tmp-ja-unit-run tmp-ja-unit sh -c 'make vectors-foxio lint test test-asan'
docker rmi tmp-ja-unit
```

What the unit tests cover:
- **Spec examples:** the JA3 examples from Salesforce's README, the worked JA4 example from FoxIO's JA4.md, its no-signature-algorithms hash and all eight ALPN hex cases.
- **Vectors:** ClientHellos from this project's own test clients (`tests/vectors/own-clients.tsv`) and, with `make vectors-foxio`, 107 ClientHellos from FoxIO's pcaps.
- **Handshakes:** HelloRetryRequest and session resumption, with real in-memory handshakes.
- **Parser:** every truncation of a raw ClientHello.

Integration tests (stock nginx 1.30.9 with the module, Alpine 3.24 and OpenSSL 3.5.10; a release build and a debug+ASan build):

```sh
docker build -f tests/docker/Dockerfile.integration -t tmp-ja-integ .
docker run --rm --name tmp-ja-integ-run tmp-ja-integ
docker rmi tmp-ja-integ
```

What the integration suite covers (`tests/integration/run.py`):
- **Clients:**
  - curl over HTTP/1.1 and HTTP/2;
  - `openssl s_client` with TLS 1.2 and 1.3, different ciphers, groups, ALPN and signature algorithms, no SNI, an SNI-selected server, HelloRetryRequest, resumption and 0-RTT;
  - aioquic over HTTP/3: 20 connections × 30 requests with padded headers, run concurrently.
- **Reference values:** every connection is compared with Wireshark's JA3/JA4 for that connection's ClientHello, taken from a tcpdump capture.
- **Reload:** five reloads with alternating configs. New connections still get fingerprints, and the ex_data index stays the same.
- **`nginx -t`** must fail when the config uses `$tls_*` without `load_module`.
- **Logs:** no `exited on signal` or alert entries, no ASan report, and no UBSan or LeakSanitizer report in module code. Negative controls (an injected leak and a heap overflow in module code) are caught.

Differential test against phuslu's module (e72f932 plus a fix for its #87, with patched OpenSSL/nginx), with the same client set against both:

```sh
docker build -f tests/docker/Dockerfile.integration -t tmp-ja-integ .
docker build -f tests/docker/Dockerfile.diff --build-arg BASE=tmp-ja-integ -t tmp-ja-diff .
mkdir -p build/diff
docker run --rm --name tmp-ja-diff-run -v "$PWD/build/diff:/out" tmp-ja-diff
# optional: -v <map file>:/map:ro adds JA3 map lookups to the report
docker rmi tmp-ja-diff tmp-ja-integ
```

The test vectors and their sources are listed in [tests/vectors/SOURCES.md](tests/vectors/SOURCES.md).

## Maintenance
What to check on nginx and OpenSSL updates, and which nginx internals the module relies on: [docs/MAINTENANCE.md](docs/MAINTENANCE.md).

## Known issues
- **JA4 ALPN with non-alphanumeric bytes.**
  - JA4.md (FoxIO, commit 820ec30) specifies the first and last hex character in that case, for example `bd`. The module does this, and so does Wireshark 4.6.
  - FoxIO's own Python and Rust tools print `99` instead (pcap `tls-non-ascii-alpn.pcapng` in FoxIO-LLC/ja4 c6469a7).
  - Effect: different JA4 values for clients with unusual ALPN values. Browsers send `h2`, `http/1.1` and `h3`, which are not affected.
  - Todo: report the inconsistency upstream at FoxIO-LLC/ja4 (no issue link yet).
- **nginx 1.30.x with clang 22 on musl (test builds only).**
  - `src/event/ngx_event_udp.c:143` fails with `-Wsign-compare -Werror`. The debug+ASan build therefore uses `-Wno-sign-compare`.
  - The release build uses gcc and stays fully `-Werror`.
  - Todo: check for an existing nginx issue, or report it (no link yet).
- **UBSan reports in nginx core (test builds only).**
  - `ngx_output_chain.c:70`: a call through a function pointer of another type.
  - `ngx_http_huff_encode.c:227`: an unaligned load.
  - Both are by design in nginx. In the debug+ASan build, UBSan therefore only logs, and the test fails only on reports at module source locations. The module code itself runs under fatal UBSan in the unit tests.
  - Todo: check whether nginx tracks these (no link yet).
- **ASan ODR report for every nginx dynamic module (test builds only).**
  - Each dynamic module defines its own `ngx_modules[]`, which nginx looks up with `dlsym()`. The integration tests therefore set `detect_odr_violation=0`.

## Not included
- **JA4+** (JA4S, JA4H, JA4X, JA4T, JA4SSH and the rest) is not implemented. Those methods are under the FoxIO License 1.1, which restricts commercial use. Only JA4 (TLS client) is implemented, from the BSD-3-Clause part of FoxIO's specification.
- `stream{}`, an HTTP/2 fingerprint, and JA4's raw forms (`_r`/`_o`).

## License
BSD-2-Clause, see [LICENSE](LICENSE). Third-party material and its licenses: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
