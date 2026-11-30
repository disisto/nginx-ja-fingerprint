# Test vector sources

All vectors are generated with [make_vectors.py](make_vectors.py) (tshark 4.6.x). Each line holds one raw ClientHello handshake message (hex) and its expected JA3 string, JA3 hash and JA4.

Columns: `id`, `pcap`, `frame`, `transport` (`t`/`q`), `ja3`, `ja3_hash`, `ja4`, `ja4_source`, `hello_hex`.

## own-clients.tsv (committed)

13 ClientHellos from this project's own integration clients (curl, `openssl s_client`, aioquic), taken from a capture of `tests/integration/run.py`. One vector per distinct (transport, JA3, JA4). Expected JA3 and JA4 come from Wireshark 4.6.

```
docker run --rm --name tmp-ja-integ-run -e JA_CAPTURE_OUT=/out -v "$PWD/build/capture:/out" tmp-ja-integ
python3 -I tests/vectors/make_vectors.py capture build/capture/integration-release.pcap > tests/vectors/own-clients.tsv
```

These clients send no GREASE in signature_algorithms, so Wireshark's JA4 is the spec value. The SNI names are the test hosts `default.test`, `sni.test` and `hrr.test`.

## build/foxio-pcaps.tsv (generated, not committed)

126 unique ClientHellos from the packet captures in [FoxIO-LLC/ja4](https://github.com/FoxIO-LLC/ja4) `pcap/` at commit `c6469a7b0dbf8fe963810162429fbfd9d1acc4d5` (2026-10-06). They include browser hellos with ALPS 17513 and 29 QUIC hellos.

```
make vectors-foxio
```

The pcaps and the data derived from them are not redistributed with this repository; see [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md).

### Where the expected values come from
**`ja3`, `ja3_hash`:** Wireshark 4.6 (`tls.handshake.ja3_full`, `tls.handshake.ja3`). That is an independent implementation of the Salesforce JA3 definition.

**`ja4`:** the `ja4_source` column records where each value comes from.

| ja4_source | Count | Meaning |
|---|---|---|
| `foxio+wireshark` | 119 | Wireshark's JA4 also appears in FoxIO's snapshot for that pcap (`rust/ja4/src/snapshots/ja4__insta@<pcap>.snap`). |
| `foxio(wireshark-keeps-grease-sigalgs)` | 1 | `sigalg-grease.pcapng`. Wireshark keeps GREASE values in signature_algorithms. JA4.md says to ignore GREASE everywhere, so the FoxIO value is used. |
| `spec-text+wireshark(foxio-tools-99)` | 1 | `tls-non-ascii-alpn.pcapng`. JA4.md specifies hex characters for a non-alphanumeric ALPN; FoxIO's Python and Rust tools print `99`. This follows the spec text (see README "Known issues"). |
| `wireshark` | 5 | `tls-handshake.pcapng`, frames 125–160. FoxIO's snapshot has no entry for these streams. |

## Spec examples in tests/unit/test_ja.c
- **Salesforce JA3 README** (https://github.com/salesforce/ja3, commit `502cc6395811c54743b0561419d61900a6df3ff7`, section "How it works"): both example strings and their MD5 hashes. The test rebuilds them as ClientHellos.
- **FoxIO JA4.md** (commit `820ec301a930ae3d92a80afd8fc4d3f1abb73b9d`):
  - the worked example `t13d1516h2_8daaf6152771_e5627efa2ab1`, with its cipher order, extension order and signature algorithms;
  - the hash `6d807ffa2a79` for the no-signature-algorithms case;
  - all eight ALPN hex examples.

## Fuzz seeds
`tests/fuzz/seeds/client-*.bin`: one ClientHello per distinct JA4 from `own-clients.tsv`. `make vectors-foxio` adds `build/seeds-foxio/`, which `make fuzz` picks up when present.
