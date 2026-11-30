#!/usr/bin/env python3
# nginx-ja-fingerprint
# https://github.com/disisto/nginx-ja-fingerprint
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Roberto Di Sisto
"""Build ClientHello test vectors from packet captures, using tshark.

  make_vectors.py foxio   <FoxIO-LLC/ja4 checkout>  > build/foxio-pcaps.tsv
  make_vectors.py capture <pcap> [<pcap> ...]        > own-clients.tsv
  make_vectors.py seeds   <vectors.tsv> <dir>       (fuzz seeds, one per JA4)

Each output line holds the raw ClientHello handshake message (hex) and the
expected JA3 / JA3 hash / JA4, deduplicated by message bytes.

  foxio:   JA3 from Wireshark; JA4 from FoxIO's own snapshots
           (rust/ja4/src/snapshots), see tests/vectors/SOURCES.md for the
           documented cases where Wireshark and FoxIO disagree.
  capture: JA3 and JA4 from Wireshark. Use only for clients that send no
           GREASE in signature_algorithms (Wireshark keeps those in JA4).

The FoxIO pcaps are not redistributed with this repository; `make
vectors-foxio` fetches them at a pinned commit. Requires tshark 4.6.x.
Run with python3 -I.
"""
import glob
import json
import os
import re
import subprocess
import sys

# Cases where the sources disagree (FoxIO mode); see SOURCES.md.
#  sigalg-grease: Wireshark keeps GREASE in signature_algorithms; JA4.md says
#                 ignore GREASE everywhere -> FoxIO's value.
FOXIO_OVERRIDE = {"sigalg-grease.pcapng"}
#  tls-non-ascii-alpn: JA4.md text (hex characters) -> Wireshark's value;
#                      FoxIO's tools print "99".
SPEC_TEXT_OVER_FOXIO = {"tls-non-ascii-alpn.pcapng"}

HEADER = ("# id\tpcap\tframe\ttransport\tja3\tja3_hash\tja4\tja4_source\t"
          "hello_hex")


def snapshots(repo):
    snap = {}
    for f in glob.glob(os.path.join(repo, "rust/ja4/src/snapshots/*.snap")):
        name = f.split("@", 1)[1][:-len(".snap")]
        with open(f) as fh:
            snap[name] = set(re.findall(r"^\s+ja4: (\S+)$", fh.read(), re.M))
    return snap


class Pairs(list):
    """A JSON object as its list of (key, value) pairs: tshark repeats keys
    (several TLS records or QUIC packets in one frame), which a dict would
    collapse to the last one."""


def walk(o, raws, fields):
    if isinstance(o, Pairs):
        for k, v in o:
            if k == "tls.handshake_raw":
                raws.append(v)
            elif k in ("tls.handshake.ja3_full", "tls.handshake.ja3",
                       "tls.handshake.ja4"):
                fields[k] = v
            walk(v, raws, fields)
    elif isinstance(o, list):
        for v in o:
            walk(v, raws, fields)


def get(pairs, key):
    for k, v in pairs:
        if k == key:
            return v
    return None


def hellos(pcap):
    out = subprocess.run(
        ["tshark", "-r", pcap, "-Y", "tls.handshake.type==1", "-T", "json",
         "-x"], capture_output=True, text=True, check=False).stdout
    for p in json.loads(out or "[]", object_pairs_hook=Pairs):
        layers = get(get(p, "_source"), "layers")
        raws, fields = [], {}
        walk(layers, raws, fields)
        quic = any(k == "quic" for k, _ in layers)
        for r in raws:
            hexs = r[0] if isinstance(r[0], str) else r[0][0]
            b = bytes.fromhex(hexs)
            if b[0] != 1 or int.from_bytes(b[1:4], "big") + 4 != len(b):
                continue
            yield (get(get(layers, "frame"), "frame.number"),
                   "q" if quic else "t", fields, hexs)


def emit(prefix, pcaps, ja4_for, by_fingerprint=False):
    """Deduplicate by message bytes, or (capture mode: every hello has its
    own random and key share) by (transport, JA3 string, JA4)."""
    seen = set()
    n = 0
    print(HEADER)
    for pcap in pcaps:
        name = os.path.basename(pcap)
        for frame, tr, f, hexs in hellos(pcap):
            key = ((tr, f.get("tls.handshake.ja3_full", ""),
                    f.get("tls.handshake.ja4", "")) if by_fingerprint
                   else hexs)
            if key in seen:
                continue
            seen.add(key)
            ws4 = f.get("tls.handshake.ja4", "")
            ja4, src = ja4_for(name, frame, ws4)
            n += 1
            print("\t".join(["%s-%03d" % (prefix, n), name, frame, tr,
                             f.get("tls.handshake.ja3_full", ""),
                             f.get("tls.handshake.ja3", ""), ja4, src, hexs]))


def seeds(tsv, outdir):
    os.makedirs(outdir, exist_ok=True)
    seen = set()
    for line in open(tsv):
        if line.startswith("#"):
            continue
        c = line.rstrip("\n").split("\t")
        if c[6] in seen:
            continue
        seen.add(c[6])
        with open(os.path.join(outdir, c[0] + ".bin"), "wb") as fh:
            fh.write(bytes.fromhex(c[8]))
    print("%d seeds in %s" % (len(seen), outdir), file=sys.stderr)


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("foxio", "capture", "seeds"):
        sys.exit(__doc__)

    if sys.argv[1] == "seeds":
        seeds(sys.argv[2], sys.argv[3])
        return

    if sys.argv[1] == "capture":
        emit("client", sys.argv[2:], lambda n, fr, ws4: (ws4, "wireshark"),
             by_fingerprint=True)
        return

    repo = sys.argv[2]
    snap = snapshots(repo)

    def ja4_for(name, frame, ws4):
        fox = snap.get(name, set())
        if ws4 in fox:
            return ws4, "foxio+wireshark"
        if name in FOXIO_OVERRIDE:
            cand = [x for x in fox if x[:23] == ws4[:23]]
            if len(cand) != 1:
                sys.exit("no unique FoxIO value for %s/%s" % (name, frame))
            return cand[0], "foxio(wireshark-keeps-grease-sigalgs)"
        if name in SPEC_TEXT_OVER_FOXIO:
            return ws4, "spec-text+wireshark(foxio-tools-99)"
        return ws4, "wireshark"

    emit("foxio", sorted(glob.glob(os.path.join(repo, "pcap/*.pcap*"))),
         ja4_for)


if __name__ == "__main__":
    main()
