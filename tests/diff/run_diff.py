#!/usr/bin/env python3
# nginx-ja-fingerprint
# https://github.com/disisto/nginx-ja-fingerprint
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Roberto Di Sisto
"""Differential test: this module ("new", /opt/rel) against the module it
replaces ("old": phuslu/nginx-ssl-fingerprint e72f932 + the quic-pool patch
in tests/diff/, /opt/ref). Runs inside tmp-ja-diff
(tests/docker/Dockerfile.diff).

Every client configuration connects to both servers. Per client the report
shows JA3/JA4 old vs new, which side Wireshark's JA3 agrees with, and, if a
JA3 map file is mounted at /map, whether the old/new JA3 hash is in it.

Writes /out/diff-report.md and /out/diff.json. Exit code 1 only if the test
itself could not run (no responses); differences are reported, not failed.
"""
import asyncio
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, "/module/tests/integration")
import run as integ  # noqa: E402

import aioquic.tls as atls  # noqa: E402

OUT = "/out"
NGINX_VERSION = __import__("glob").glob("/build/nginx-1.*")[0].rsplit("-", 1)[1]
MAP = "/map"

SERVERS = {
    "new": {"prefix": "/opt/rel", "port": 8443, "hrr": 8444, "var": "tls",
            "load": "load_module modules/ngx_http_tls_ja_module.so;"},
    "old": {"prefix": "/opt/ref", "port": 9443, "hrr": 9444,
            "var": "http_ssl", "load": ""},
}


def body(var):
    return ('"$ja_marker|$%s_ja3_hash|$%s_ja4|$%s_greased|$server_protocol|'
            '$remote_port|$connection|$%s_ja3\\n"' % (var, var, var, var))


def conf(work, s):
    b = body(s["var"])
    return """%s
worker_processes 2;
error_log %s/error.log info;
pid %s/nginx.pid;
events { worker_connections 1024; }
http {
    access_log off;
    ssl_certificate     %s/a.crt;
    ssl_certificate_key %s/a.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:S:1m;
    ssl_early_data on;
    http2 on;
    large_client_header_buffers 4 16k;
    server {
        listen %d ssl default_server;
        listen %d quic reuseport default_server;
        server_name default.test;
        set $ja_marker default;
        location / { return 200 %s; }
    }
    server {
        listen %d ssl;
        listen %d quic;
        server_name sni.test;
        ssl_certificate     %s/b.crt;
        ssl_certificate_key %s/b.key;
        set $ja_marker sni;
        location / { return 200 %s; }
    }
    server {
        listen %d ssl default_server;
        server_name hrr.test;
        ssl_ecdh_curve prime256v1;
        set $ja_marker hrr;
        location / { return 200 %s; }
    }
}
""" % (s["load"], work, work, work, work, s["port"], s["port"], b,
       s["port"], s["port"], work, work, b, s["hrr"], b)


# --------------------------------------------------------------------------
# GREASE-sending QUIC client (no OpenSSL client sends GREASE)

GREASE_ON = False
_push_client_hello = atls.push_client_hello


def _grease_push(buf, hello):
    if GREASE_ON:
        hello.cipher_suites = [0x0a0a] + list(hello.cipher_suites)
        hello.supported_groups = [0x1a1a] + list(hello.supported_groups)
        hello.supported_versions = [0x2a2a] + list(hello.supported_versions)
        hello.signature_algorithms = ([0x3a3a]
                                      + list(hello.signature_algorithms))
        hello.other_extensions = [(0x4a4a, b"")] + list(
            hello.other_extensions)
    return _push_client_hello(buf, hello)


atls.push_client_hello = _grease_push


# --------------------------------------------------------------------------
# clients: each returns a list of connections (list of response dicts)

REQ = "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"


def c_curl(args, n=3, host="default.test"):
    def f(s, work):
        integ.PORT = s["port"]
        url = "https://%s:%d/" % (host, s["port"])
        return [integ.curl("curl", args, [url] * n)]
    return f


def c_sclient(args, host="default.test", hrr=False):
    def f(s, work):
        return [integ.s_client("s_client", args + ["-servername", host]
                               if host else args,
                               port=s["hrr"] if hrr else s["port"],
                               data=REQ % (host or "default.test"))]
    return f


def c_resume(early):
    def f(s, work):
        sess = "%s/sess-%s.pem" % (work, "early" if early else "plain")
        integ.s_client("prep", ["-servername", "default.test"],
                       port=s["port"], sess_out=sess)
        if early:
            ef = work + "/early.txt"
            with open(ef, "w") as fh:
                fh.write(REQ % "default.test")
            return [integ.s_client("0rtt", ["-servername", "default.test"],
                                   port=s["port"], sess_in=sess, early=ef)]
        return [integ.s_client("resume", ["-servername", "default.test"],
                               port=s["port"], sess_in=sess)]
    return f


def c_h3(n_conn, n_req, host="default.test", grease=False):
    def f(s, work):
        global GREASE_ON
        integ.PORT = s["port"]
        GREASE_ON = grease
        try:
            res = asyncio.run(integ.h3_batch(n_conn, n_req, host))
        finally:
            GREASE_ON = False
        out = []
        for r in res:
            out.append([] if isinstance(r, Exception) else r)
        return out
    return f


CLIENTS = [
    ("curl h1.1", c_curl(["--http1.1"])),
    ("curl h2", c_curl(["--http2"], 5)),
    ("curl h2 TLS1.2 ECDHE-ECDSA-AES128-GCM", c_curl(
        ["--http2", "--tlsv1.2", "--tls-max", "1.2", "--ciphers",
         "ECDHE-ECDSA-AES128-GCM-SHA256"])),
    ("curl h2 SNI server", c_curl(["--http2"], 3, "sni.test")),
    ("s_client TLS1.3 default", c_sclient([])),
    ("s_client TLS1.2 AES256-GCM no ticket", c_sclient(
        ["-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384",
         "-no_ticket"])),
    ("s_client TLS1.3 CHACHA20 P-384:P-256", c_sclient(
        ["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256",
         "-groups", "P-384:P-256"])),
    ("s_client ALPN foo,http/1.1", c_sclient(["-alpn", "foo,http/1.1"])),
    ("s_client sigalgs ECDSA+SHA256:RSA-PSS+SHA256", c_sclient(
        ["-sigalgs", "ECDSA+SHA256:RSA-PSS+SHA256"])),
    ("s_client TLS1.2 only, all ciphers", c_sclient(
        ["-tls1_2", "-cipher", "ALL"])),
    ("s_client no SNI", c_sclient(["-noservername"], host=None)),
    ("s_client SNI server", c_sclient([], host="sni.test")),
    ("s_client HelloRetryRequest", c_sclient(
        ["-groups", "X25519:P-256"], host="hrr.test", hrr=True)),
    ("s_client resumption (PSK)", c_resume(False)),
    ("s_client 0-RTT", c_resume(True)),
    ("aioquic h3 (3 conns x 10 req)", c_h3(3, 10)),
    ("aioquic h3 SNI server", c_h3(1, 5, "sni.test")),
    ("aioquic h3 with GREASE", c_h3(2, 5, grease=True)),
]


# --------------------------------------------------------------------------

def load_map(path):
    m = {}
    if not os.path.exists(path):
        return None
    for line in open(path):
        mm = re.match(r"\s*([0-9a-f]{32})\s+(\w+);\s*(?:#\s*(.*))?", line)
        if mm:
            m[mm.group(1)] = (mm.group(2), (mm.group(3) or "").strip())
    return m


def map_cell(m, h):
    if m is None:
        return "(no map)"
    if not h:
        return "-"
    if h in m:
        t, d = m[h]
        return "%s (%s)" % (t, d) if d else t
    return "not in map"


def summarize(conns):
    """First values and stability within each connection."""
    firsts, stable, ok = [], True, True
    for responses in conns:
        if not responses:
            ok = False
            continue
        f = responses[0]
        for r in responses[1:]:
            if any(r[k] != f[k] for k in integ.FP_KEYS):
                stable = False
        firsts.append(f)
    return firsts, stable, ok


def main():
    work = "/tmp/ja-diff"
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    os.chmod(work, 0o1777)
    integ.make_certs(work)

    for name, s in SERVERS.items():
        d = "%s/%s" % (work, name)
        os.makedirs(d)
        os.chmod(d, 0o1777)
        for f in ("a.crt", "a.key", "b.crt", "b.key"):
            shutil.copy(work + "/" + f, d)
        with open(d + "/nginx.conf", "w") as fh:
            fh.write(conf(d, s))
        r = integ.run([s["prefix"] + "/sbin/nginx", "-p", s["prefix"], "-c",
                       d + "/nginx.conf"])
        if r.returncode or not integ.wait_port(s["port"]):
            sys.exit("%s nginx did not start: %s" % (name, r.stderr))
        s["dir"] = d

    ports = " or ".join("port %d" % p for s in SERVERS.values()
                        for p in (s["port"], s["hrr"]))
    cap = subprocess.Popen(["tcpdump", "-q", "-i", "lo", "-s", "0", "-U",
                            "-w", work + "/cap.pcap", ports],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    time.sleep(1.5)

    rows = []
    for cname, fn in CLIENTS:
        row = {"client": cname}
        for side in ("old", "new"):
            conns = fn(SERVERS[side], SERVERS[side]["dir"])
            firsts, stable, ok = summarize(conns)
            row[side] = {"firsts": firsts, "stable": stable, "ok": ok}
        rows.append(row)
        print("done:", cname, flush=True)

    time.sleep(1)
    cap.terminate()
    cap.wait(10)
    for s in SERVERS.values():
        integ.run([s["prefix"] + "/sbin/nginx", "-p", s["prefix"], "-c",
                   s["dir"] + "/nginx.conf", "-s", "quit"])
    time.sleep(1)

    ws = integ.wireshark_hellos(work + "/cap.pcap")
    m = load_map(MAP)

    # ---- assemble
    crashes = {}
    for name, s in SERVERS.items():
        log = open(s["dir"] + "/error.log").read()
        crashes[name] = [l for l in log.splitlines()
                         if "exited on signal" in l]

    report = []
    data = []
    n_ja3_diff = n_ja4_diff = 0
    for row in rows:
        o = row["old"]["firsts"][0] if row["old"]["firsts"] else None
        n = row["new"]["firsts"][0] if row["new"]["firsts"] else None
        wso = ws.get((o["transport"], o["port"])) if o else None
        wsn = ws.get((n["transport"], n["port"])) if n else None
        # all connections of one client config should agree, per side
        consistent = {side: len({(f["ja3_hash"], f["ja4"])
                                 for f in row[side]["firsts"]}) <= 1
                      for side in ("old", "new")}
        entry = {
            "client": row["client"],
            "old": o, "new": n,
            "old_stable": row["old"]["stable"],
            "new_stable": row["new"]["stable"],
            "old_ok": row["old"]["ok"], "new_ok": row["new"]["ok"],
            "consistent": consistent,
            "wireshark_old_conn": wso, "wireshark_new_conn": wsn,
        }
        ja3_same = o and n and o["ja3_hash"] == n["ja3_hash"]
        ja4_same = o and n and o["ja4"] == n["ja4"]
        if not ja3_same:
            n_ja3_diff += 1
        if not ja4_same:
            n_ja4_diff += 1
        agree = "-"
        if not ja3_same and o and n:
            wsh = (wsn or wso or ("", "", ""))[1]
            agree = ("new" if wsh == n["ja3_hash"] else
                     "old" if wsh == o["ja3_hash"] else "neither")
        entry.update({"ja3_same": bool(ja3_same), "ja4_same": bool(ja4_same),
                      "wireshark_agrees_with": agree,
                      "map_old": map_cell(m, o["ja3_hash"] if o else ""),
                      "map_new": map_cell(m, n["ja3_hash"] if n else "")})
        data.append(entry)

    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    report.append("# Diff report: nginx-ja-fingerprint vs phuslu e72f932 (+ quic-pool patch)\n")
    report.append("Generated %s by `tests/diff/run_diff.py`. Both servers ran nginx %s in the same container and saw the same client configurations.\n" % (now, NGINX_VERSION))
    report.append("- **old:** phuslu/nginx-ssl-fingerprint e72f932, plus the quic-pool patch from `tests/diff/` (fix for phuslu#87), with patched OpenSSL 3.5.9 and patched nginx.")
    report.append("- **new:** ngx_http_tls_ja_module (this repo), stock nginx, stock Alpine OpenSSL 3.5.10.")
    report.append("- **Wireshark:** 4.6.9, from a tcpdump capture of the same connections.")
    report.append("- **Map:** JA3 map file at /map (%s entries)\n"
                  % (len(m) if m is not None else "not mounted"))
    report.append("## Summary\n")
    report.append("- Client configurations: %d" % len(data))
    report.append("- JA3 differences: %d" % n_ja3_diff)
    report.append("- JA4 differences: %d" % n_ja4_diff)
    report.append("- Worker crashes (`exited on signal`): old %d, new %d"
                  % (len(crashes["old"]), len(crashes["new"])))
    report.append("- Values unstable within a connection: old %d, new %d\n"
                  % (sum(not d["old_stable"] for d in data),
                     sum(not d["new_stable"] for d in data)))
    report.append("## Per client\n")
    report.append("| Client | JA3 hash old | JA3 hash new | JA3 same | Wireshark agrees | Map old | Map new | JA4 old | JA4 new | JA4 same | greased old/new |")
    report.append("|---|---|---|---|---|---|---|---|---|---|---|")
    for d in data:
        o, n = d["old"] or {}, d["new"] or {}
        report.append("| %s | `%s` | `%s` | %s | %s | %s | %s | `%s` | `%s` | %s | %s/%s |" % (
            d["client"], o.get("ja3_hash", "-") or "(empty)",
            n.get("ja3_hash", "-") or "(empty)",
            "yes" if d["ja3_same"] else "**no**", d["wireshark_agrees_with"],
            d["map_old"], d["map_new"], o.get("ja4", "-") or "(empty)",
            n.get("ja4", "-") or "(empty)",
            "yes" if d["ja4_same"] else "**no**",
            o.get("greased", "-"), n.get("greased", "-")))
    report.append("")
    report.append("## Full JA3 strings\n")
    for d in data:
        o, n = d["old"] or {}, d["new"] or {}
        ws_ = d["wireshark_new_conn"] or d["wireshark_old_conn"]
        report.append("**%s**%s\n" % (d["client"], "" if d["ja3_same"] else " (JA3 differs)"))
        report.append("```")
        report.append("old:       %s" % o.get("ja3", ""))
        report.append("new:       %s" % n.get("ja3", ""))
        report.append("wireshark: %s" % (ws_[0] if ws_ else "(no capture)"))
        report.append("```")
        report.append("JA4: old `%s` · new `%s` · Wireshark `%s`\n"
                      % (o.get("ja4", ""), n.get("ja4", ""),
                         ws_[2] if ws_ else ""))
    report.append("## Stability and consistency\n")
    for d in data:
        flags = []
        if not d["old_ok"] or not d["new_ok"]:
            flags.append("connection failed (old ok=%s, new ok=%s)"
                         % (d["old_ok"], d["new_ok"]))
        if not d["old_stable"]:
            flags.append("old values change within a connection")
        if not d["new_stable"]:
            flags.append("new values change within a connection")
        if not all(d["consistent"].values()):
            flags.append("connections of the same client differ: %r"
                         % d["consistent"])
        report.append("- %s: %s" % (d["client"], "; ".join(flags) or "ok"))
    if crashes["old"] or crashes["new"]:
        report.append("\n## Crashes\n")
        for side in ("old", "new"):
            for l in crashes[side]:
                report.append("- %s: `%s`" % (side, l))

    os.makedirs(OUT, exist_ok=True)
    with open(OUT + "/diff-report.md", "w") as fh:
        fh.write("\n".join(report) + "\n")
    with open(OUT + "/diff.json", "w") as fh:
        json.dump(data, fh, indent=1)
    print("\n".join(report[:12]))

    if not all(d["old_ok"] and d["new_ok"] for d in data):
        sys.exit(1)


if __name__ == "__main__":
    main()
