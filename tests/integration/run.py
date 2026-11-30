#!/usr/bin/env python3
# nginx-ja-fingerprint
# https://github.com/disisto/nginx-ja-fingerprint
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Roberto Di Sisto
"""Integration tests for ngx_http_tls_ja_module (run inside tmp-ja-integ).

For each nginx build (release, debug+ASan):
  1. nginx -t must fail when the config uses $tls_* without load_module.
  2. Start nginx (ssl + quic), capture loopback traffic with dumpcap.
  3. Clients: curl h1/h2, openssl s_client variants (TLS 1.2/1.3, ciphers,
     groups, ALPN, no SNI, SNI-selected server, HelloRetryRequest,
     resumption, 0-RTT), aioquic h3 (20 connections x 30 requests with
     padded headers, concurrent), plain HTTP with spoofing headers.
  4. Every connection: all requests return identical values; values match
     Wireshark's JA3/JA4 of that connection's (first) ClientHello.
  5. nginx -s reload x5 (alternating configs): new connections still get
     fingerprints, the ex_data index never changes.
  6. Logs: no "exited on signal", no alert/emerg, no ASan/UBSan reports,
     no LeakSanitizer report that involves module code.
"""
import asyncio
import glob
import os
import re
import shutil
import ssl
import subprocess
import sys
import time

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

BUILDS = [("release", "/opt/rel"), ("asan", "/opt/asan")]
HOST = "127.0.0.1"
PORT = 8443          # ssl + quic, default server + sni.test
HRR_PORT = 8444      # ssl, server accepts only P-256 → HRR for X25519-first
PLAIN = 8080

BODY = ('"$ja_marker|$tls_ja3_hash|$tls_ja4|$tls_greased|$server_protocol|'
        '$remote_port|$connection|$tls_ja3\\n"')

FAILS = []


def fail(msg):
    FAILS.append(msg)
    print("FAIL:", msg, flush=True)


def check(cond, msg):
    if not cond:
        fail(msg)
    return cond


# --------------------------------------------------------------------------
# nginx setup

def conf(work, with_module=True, variant=0):
    extra = ""
    if variant:
        extra = """
    server {
        listen %d ssl;
        server_name reload%d.test;
        set $ja_marker reload;
        location / { return 200 %s; }
    }""" % (PORT, variant, BODY)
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
    server {
        listen %d default_server;
        set $ja_marker plain;
        location / { return 200 %s; }
    }%s
}
""" % ("load_module modules/ngx_http_tls_ja_module.so;" if with_module else "",
       work, work, work, work,
       PORT, PORT, BODY,
       PORT, PORT, work, work, BODY,
       HRR_PORT, BODY,
       PLAIN, BODY, extra)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def make_certs(work):
    for name, cn in (("a", "default.test"), ("b", "sni.test")):
        r = run(["openssl", "req", "-x509", "-newkey", "ec",
                 "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-keyout", "%s/%s.key" % (work, name),
                 "-out", "%s/%s.crt" % (work, name),
                 "-days", "1", "-subj", "/CN=" + cn])
        if r.returncode:
            sys.exit("openssl req failed: " + r.stderr)


def wait_port(port, timeout=20):
    import socket
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((HOST, port), 0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


# --------------------------------------------------------------------------
# result parsing

def parse(text, transport):
    """Lines of BODY → list of dicts."""
    out = []
    for line in text.splitlines():
        p = line.split("|", 7)
        if len(p) != 8:
            continue
        out.append({"marker": p[0], "ja3_hash": p[1], "ja4": p[2],
                    "greased": p[3], "proto": p[4], "port": int(p[5]),
                    "conn": p[6], "ja3": p[7], "transport": transport})
    return out


FP_KEYS = ("ja3_hash", "ja4", "greased", "ja3")


def check_connection(name, results, expect_n=None, marker=None):
    """All requests of one connection carry identical values."""
    if not check(results, "%s: no responses" % name):
        return None
    if expect_n is not None:
        check(len(results) == expect_n, "%s: %d responses, expected %d"
              % (name, len(results), expect_n))
    first = results[0]
    for i, r in enumerate(results[1:], 2):
        # on HTTP/3 every stream is its own ngx_connection_t ($connection)
        keys = FP_KEYS + (("port",) if r["transport"] == "q" else
                          ("port", "conn"))
        for k in keys:
            if r[k] != first[k]:
                fail("%s: request %d %s=%r differs from first %r"
                     % (name, i, k, r[k], first[k]))
    check(re.fullmatch(r"[0-9a-f]{32}", first["ja3_hash"]) is not None,
          "%s: bad ja3_hash %r" % (name, first["ja3_hash"]))
    check(re.fullmatch(r"[tq][0-9a-z]{2}[di][0-9]{4}[0-9A-Za-z]{2}_"
                       r"[0-9a-f]{12}_[0-9a-f]{12}", first["ja4"]) is not None,
          "%s: bad ja4 %r" % (name, first["ja4"]))
    check(re.fullmatch(r"[0-9,\-]+", first["ja3"]) is not None,
          "%s: bad ja3 %r" % (name, first["ja3"]))
    check(first["greased"] in ("0", "1"), "%s: bad greased %r"
          % (name, first["greased"]))
    if marker:
        check(first["marker"] == marker, "%s: served by %r, expected %r"
              % (name, first["marker"], marker))
    first["name"] = name
    return first


# --------------------------------------------------------------------------
# clients

def curl(name, args, urls, transport="t"):
    r = run(["curl", "-sk", "--connect-to", "::%s:%d" % (HOST, PORT)] + args
            + urls, timeout=30)
    check(r.returncode == 0, "%s: curl rc %d %s" % (name, r.returncode,
                                                     r.stderr.strip()))
    return parse(r.stdout, transport)


def s_client(name, args, port=PORT, data=None, sess_out=None, sess_in=None,
             early=None):
    req = data or ("GET / HTTP/1.1\r\nHost: default.test\r\n"
                   "Connection: close\r\n\r\n")
    cmd = ["openssl", "s_client", "-connect", "%s:%d" % (HOST, port),
           "-quiet", "-ign_eof"] + args
    if sess_out:
        cmd += ["-sess_out", sess_out]
    if sess_in:
        cmd += ["-sess_in", sess_in]
    if early:
        cmd += ["-early_data", early]
        req = ""
    r = run(cmd, input=req, timeout=30)
    res = parse(r.stdout, "t")
    check(res, "%s: no response (rc %d) %s" % (name, r.returncode,
                                                r.stderr.strip()[-300:]))
    return res


class H3Client(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.h3 = H3Connection(self._quic)
        self.waiters = {}
        self.bufs = {}

    def quic_event_received(self, event):
        for ev in self.h3.handle_event(event):
            if isinstance(ev, DataReceived):
                self.bufs[ev.stream_id] += ev.data
            if isinstance(ev, (DataReceived, HeadersReceived)) \
                    and ev.stream_ended:
                fut = self.waiters.pop(ev.stream_id, None)
                if fut and not fut.done():
                    fut.set_result(bytes(self.bufs.pop(ev.stream_id)))

    async def get(self, authority, pad):
        sid = self._quic.get_next_available_stream_id()
        headers = [(b":method", b"GET"), (b":scheme", b"https"),
                   (b":authority", authority.encode()), (b":path", b"/"),
                   (b"x-pad", b"p" * pad),
                   (b"tls-ja3-hash", b"0" * 32)]          # spoof attempt
        self.waiters[sid] = self._loop.create_future()
        self.bufs[sid] = bytearray()
        self.h3.send_headers(sid, headers, end_stream=True)
        self.transmit()
        return await asyncio.wait_for(self.waiters[sid], 15)


async def h3_connection(idx, n_req, authority):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                            verify_mode=ssl.CERT_NONE,
                            server_name=authority)
    out = []
    async with connect(HOST, PORT, configuration=cfg,
                       create_protocol=H3Client) as client:
        for i in range(n_req):
            body = await client.get(authority, (idx * 131 + i * 977) % 1900)
            out += parse(body.decode(), "q")
    return out


async def h3_batch(n_conn, n_req, authority="default.test"):
    return await asyncio.gather(*[h3_connection(i, n_req, authority)
                                  for i in range(n_conn)],
                                return_exceptions=True)


# --------------------------------------------------------------------------
# Wireshark reference

def wireshark_hellos(pcap):
    """(transport, client port) → (ja3_full, ja3, ja4) of the first hello."""
    r = run(["tshark", "-r", pcap, "-Y", "tls.handshake.type==1", "-T",
             "fields", "-E", "separator=|", "-E", "occurrence=f", "-e", "tcp.srcport", "-e",
             "udp.srcport", "-e", "tls.handshake.ja3_full", "-e",
             "tls.handshake.ja3", "-e", "tls.handshake.ja4"])
    ref = {}
    for line in r.stdout.splitlines():
        tp, up, ja3, ja3h, ja4 = (line.split("|") + [""] * 5)[:5]
        key = ("t", int(tp)) if tp else ("q", int(up)) if up else None
        if key and key not in ref:     # first ClientHello (HRR: 2 per port)
            ref[key] = (ja3, ja3h, ja4)
    return ref


def compare_with_wireshark(conns, ref):
    matched = 0
    for c in conns:
        if c is None:
            continue
        key = (c["transport"], c["port"])
        if not check(key in ref, "%s: no ClientHello in capture for %s"
                     % (c["name"], key)):
            continue
        ja3, ja3h, ja4 = ref[key]
        check(c["ja3"] == ja3, "%s: ja3 %s != wireshark %s"
              % (c["name"], c["ja3"], ja3))
        check(c["ja3_hash"] == ja3h, "%s: ja3_hash %s != wireshark %s"
              % (c["name"], c["ja3_hash"], ja3h))
        check(c["ja4"] == ja4, "%s: ja4 %s != wireshark %s"
              % (c["name"], c["ja4"], ja4))
        matched += 1
    return matched


# --------------------------------------------------------------------------

def suite(build, prefix):
    print("=== %s (%s)" % (build, prefix), flush=True)
    work = "/tmp/ja-" + build
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    os.chmod(work, 0o1777)     # workers (nobody) write sanitizer logs here
    make_certs(work)
    nginx = prefix + "/sbin/nginx"
    env = dict(os.environ)
    if build == "asan":
        # detect_odr_violation=0: every nginx dynamic module defines its own
        # ngx_modules[] (objs/<module>_modules.c) that nginx looks up with
        # dlsym(); ASan reports that duplicate symbol for any dynamic module.
        env["ASAN_OPTIONS"] = ("log_path=%s/asan:detect_leaks=1:"
                               "abort_on_error=0:detect_odr_violation=0"
                               % work)
        env["UBSAN_OPTIONS"] = ("log_path=%s/ubsan:print_stacktrace=1:"
                                "external_symbolizer_path=%s"
                                % (work, os.environ.get(
                                    "ASAN_SYMBOLIZER_PATH", "")))
    # short-lived control commands (-t, -s): nginx does not free its config
    # before exit, so LeakSanitizer would only change their exit code
    cenv = dict(env)
    if build == "asan":
        cenv["ASAN_OPTIONS"] = env["ASAN_OPTIONS"].replace("detect_leaks=1",
                                                           "detect_leaks=0")

    # 1. without load_module, $tls_* must make nginx -t fail
    with open(work + "/nomod.conf", "w") as f:
        f.write(conf(work, with_module=False))
    r = run([nginx, "-p", prefix, "-t", "-c", work + "/nomod.conf"], env=cenv)
    check(r.returncode != 0 and 'unknown "tls_' in r.stderr,
          "nginx -t without load_module did not fail on $tls_*: %s"
          % r.stderr.strip())

    with open(work + "/nginx.conf", "w") as f:
        f.write(conf(work))
    r = run([nginx, "-p", prefix, "-t", "-c", work + "/nginx.conf"], env=cenv)
    if not check(r.returncode == 0, "nginx -t failed: " + r.stderr):
        return

    # dumpcap needs file capabilities outside Docker's default set
    cap = subprocess.Popen(["tcpdump", "-q", "-i", "lo", "-s", "0", "-U",
                            "-w", work + "/cap.pcap",
                            "port %d or port %d or port %d"
                            % (PORT, HRR_PORT, PLAIN)],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    time.sleep(1.5)

    r = run([nginx, "-p", prefix, "-c", work + "/nginx.conf"], env=env)
    if not check(r.returncode == 0 and wait_port(PORT),
                 "nginx did not start: " + r.stderr):
        cap.terminate()
        return

    conns = []
    url = "https://default.test:%d/" % PORT
    sni_url = "https://sni.test:%d/" % PORT

    # curl h1: 3 requests on one connection; h2: 10 on one connection
    conns.append(check_connection("curl-h1", curl(
        "curl-h1", ["--http1.1"], [url] * 3), 3, "default"))
    conns.append(check_connection("curl-h2", curl(
        "curl-h2", ["--http2"], [url] * 10), 10, "default"))
    conns.append(check_connection("curl-h2-tls12", curl(
        "curl-h2-tls12", ["--http2", "--tlsv1.2", "--tls-max", "1.2",
                          "--ciphers", "ECDHE-ECDSA-AES128-GCM-SHA256"],
        [url] * 2), 2, "default"))
    conns.append(check_connection("curl-sni", curl(
        "curl-sni", ["--http2"], [sni_url] * 4), 4, "sni"))

    # s_client variants
    variants = [
        ("sc-tls13", ["-servername", "default.test"]),
        ("sc-tls12-cipher", ["-tls1_2", "-cipher",
                             "ECDHE-ECDSA-AES256-GCM-SHA384", "-no_ticket",
                             "-servername", "default.test"]),
        ("sc-tls13-chacha", ["-tls1_3", "-ciphersuites",
                             "TLS_CHACHA20_POLY1305_SHA256", "-groups",
                             "P-384:P-256", "-servername", "default.test"]),
        ("sc-alpn", ["-alpn", "foo,http/1.1", "-servername",
                     "default.test"]),
        ("sc-sigalgs", ["-sigalgs", "ECDSA+SHA256:RSA-PSS+SHA256",
                        "-servername", "default.test"]),
        ("sc-nosni", ["-noservername"]),
    ]
    for name, args in variants:
        conns.append(check_connection(name, s_client(name, args), 1,
                                      "default"))
    c = check_connection("sc-sni", s_client(
        "sc-sni", ["-servername", "sni.test"],
        data="GET / HTTP/1.1\r\nHost: sni.test\r\nConnection: close\r\n\r\n"),
        1, "sni")
    conns.append(c)
    nosni = [x for x in conns if x and x["name"] == "sc-nosni"]
    if nosni:
        check(nosni[0]["ja4"][3] == "i", "sc-nosni: ja4 without 'i'")

    # HelloRetryRequest: client key share X25519 first, server only P-256
    c = check_connection("sc-hrr", s_client(
        "sc-hrr", ["-groups", "X25519:P-256", "-servername", "hrr.test"],
        port=HRR_PORT), 1, "hrr")
    conns.append(c)

    # resumption and 0-RTT
    sess = work + "/sess.pem"
    conns.append(check_connection("sc-resume-1", s_client(
        "sc-resume-1", ["-servername", "default.test"], sess_out=sess), 1))
    conns.append(check_connection("sc-resume-2", s_client(
        "sc-resume-2", ["-servername", "default.test"], sess_in=sess), 1))
    early = work + "/early.txt"
    with open(early, "w") as f:
        f.write("GET / HTTP/1.1\r\nHost: default.test\r\n"
                "Connection: close\r\n\r\n")
    sess2 = work + "/sess2.pem"
    s_client("sc-0rtt-prep", ["-servername", "default.test"], sess_out=sess2)
    conns.append(check_connection("sc-0rtt", s_client(
        "sc-0rtt", ["-servername", "default.test"], sess_in=sess2,
        early=early), 1))

    # plain HTTP + spoofing headers: all empty
    r = run(["curl", "-s", "-H", "Tls-Ja3-Hash: " + "0" * 32, "-H",
             "Ssl-Ja3-Hash: " + "1" * 32, "http://%s:%d/" % (HOST, PLAIN)])
    p = parse(r.stdout, "t")
    check(p and all(p[0][k] == "" for k in FP_KEYS),
          "plain http: values not empty: %r" % p)

    # h3: 20 connections x 30 requests, concurrent, padded headers
    batch = asyncio.run(h3_batch(20, 30))
    for i, res in enumerate(batch):
        if isinstance(res, Exception):
            fail("h3-%02d: %r" % (i, res))
            continue
        conns.append(check_connection("h3-%02d" % i, res, 30, "default"))
    h3 = [c for c in conns if c and c["name"].startswith("h3-")]
    check(all(c["ja4"].startswith("q") for c in h3), "h3: ja4 without 'q'")
    check(len({c["ja4"] for c in h3}) == 1, "h3: different ja4 across "
          "connections of the same client: %r" % {c["ja4"] for c in h3})
    sni_h3 = asyncio.run(h3_batch(2, 5, "sni.test"))
    for i, res in enumerate(sni_h3):
        if isinstance(res, Exception):
            fail("h3-sni-%d: %r" % (i, res))
            continue
        conns.append(check_connection("h3-sni-%d" % i, res, 5, "sni"))

    # same client over h1/h2/h3: JA3 equal for curl h1/h2
    named = {c["name"]: c for c in conns if c}
    if "curl-h1" in named and "curl-h2" in named:
        check(named["curl-h1"]["ja3_hash"] == named["curl-h2"]["ja3_hash"],
              "curl h1/h2 ja3 differ")

    # reloads: alternate configs, new connections keep working
    for n in range(1, 6):
        with open(work + "/nginx.conf", "w") as f:
            f.write(conf(work, variant=n % 2))
        r = run([nginx, "-p", prefix, "-c", work + "/nginx.conf", "-s",
                 "reload"], env=cenv)
        check(r.returncode == 0, "reload %d failed: %s" % (n, r.stderr))
        time.sleep(1.5)
        conns.append(check_connection("reload%d-h2" % n, curl(
            "reload%d-h2" % n, ["--http2"], [url] * 3), 3, "default"))
        res = asyncio.run(h3_batch(2, 3))
        for i, x in enumerate(res):
            if isinstance(x, Exception):
                fail("reload%d-h3-%d: %r" % (n, i, x))
            else:
                conns.append(check_connection("reload%d-h3-%d" % (n, i), x,
                                              3, "default"))

    run([nginx, "-p", prefix, "-c", work + "/nginx.conf", "-s", "quit"],
        env=cenv)
    for _ in range(100):
        if not os.path.exists(work + "/nginx.pid"):
            break
        time.sleep(0.1)
    time.sleep(1)
    cap.terminate()
    cap.wait(10)

    # optional: keep the capture (tests/vectors/own-clients.tsv is made
    # from it with tests/vectors/make_vectors.py capture)
    if os.environ.get("JA_CAPTURE_OUT"):
        shutil.copy(work + "/cap.pcap", os.path.join(
            os.environ["JA_CAPTURE_OUT"], "integration-%s.pcap" % build))

    # Wireshark cross-check of every connection
    ref = wireshark_hellos(work + "/cap.pcap")
    matched = compare_with_wireshark(conns, ref)
    print("%s: %d connections checked against Wireshark" % (build, matched))
    total = len([c for c in conns if c])
    check(total >= 50 and matched == total,
          "matched %d of %d connections" % (matched, total))

    # logs
    log = open(work + "/error.log").read()
    check("exited on signal" not in log, "worker crashed:\n" + "\n".join(
        l for l in log.splitlines() if "exited on signal" in l))
    bad = [l for l in log.splitlines() if "[alert]" in l or "[emerg]" in l
           or "[crit]" in l]
    check(not bad, "alert/emerg/crit in error log:\n" + "\n".join(bad[:10]))
    idx = re.findall(r"tls_ja: initialized, SSL ex_data index (-?\d+)", log)
    check(len(idx) >= 6 and len(set(idx)) == 1,
          "ex_data index across reloads: %r" % idx)

    if build == "asan":
        files = glob.glob(work + "/asan*") + glob.glob(work + "/ubsan*")
        ours = re.compile(r"/module/src/|\bja_(fp|ssl)_\w+|ngx_http_tls_ja_")
        nginx_ub = 0
        for f in files:
            text = open(f).read()
            # stacks must be symbolized, or the module filter below is blind
            if "#0 0x" in text and " in " not in text:
                fail("unsymbolized sanitizer stack in %s" % f)
            if "ERROR: AddressSanitizer" in text:
                fail("ASan report %s:\n%s" % (f, text[:3000]))
            for block in re.split(r"\n(?=\S+:\d+:\d+: runtime error)", text):
                if "runtime error" not in block:
                    continue
                # a report ends at its SUMMARY line; LSan output may follow
                block = block.split("SUMMARY: UndefinedBehaviorSanitizer")[0]
                if ours.search(block):
                    fail("UBSan report in module code %s:\n%s"
                         % (f, block[:3000]))
                else:
                    nginx_ub += 1
            if "LeakSanitizer" in text:
                leaks = [b for b in text.split("\n\n")
                         if ("leak of" in b) and ours.search(b)]
                if leaks:
                    fail("leak in module code %s:\n%s"
                         % (f, "\n\n".join(leaks)[:3000]))
        print("asan: %d sanitizer log files inspected, %d UBSan reports in "
              "nginx core (not module) ignored" % (len(files), nginx_ub))

    print("%s: %d connections" % (build, len([c for c in conns if c])))


def main():
    builds = sys.argv[1:] or [b for b, _ in BUILDS]
    for build, prefix in BUILDS:
        if build in builds:
            suite(build, prefix)
    if FAILS:
        print("\n%d failure(s)" % len(FAILS))
        sys.exit(1)
    print("\nall integration checks passed")


if __name__ == "__main__":
    main()
