#!/usr/bin/env python3
"""
decrumb — follow a load-balancer persistence cookie back to the internal backend.

Decodes the persistence cookies set by Citrix NetScaler (ADC) and F5 BIG-IP into
the internal pool-member / service IP and port they leak. Both products, by
default (no cookie encryption), encode the chosen backend in a trivially
reversible way, which makes these cookies a reliable internal-topology
disclosure during an assessment.

Supported cookies
-----------------
* Citrix NetScaler   NSC_<encoded-vserver>=<hex>
      vserver name : per-letter Caesar shift of -1   ("IUUQ" -> "HTTP")
      IP   block   : 4 bytes XOR 0x03 08 1e 11        -> dotted quad
      PORT block   : trailing 2 bytes XOR 0x3630      -> integer

* F5 BIG-IP          BIGipServer<pool>=<value>, where <value> is one of:
      ipv4-decimal : "<int>.<int>.0000"            (classic)
                       ip   = little-endian of int1
                       port = byte-swapped int2
      ipv4-rd-hex  : "rd<N>o...ffff<hexip>o<port>"  (route-domain / 11.5+)
                       ip   = hexip (big-endian), port = decimal
      ipv6         : "vi<32 hex>.<int>"             (best effort)

Encrypted cookies (a passphrase/cookie-encryption is configured) are not
decodable and are reported as such.

The cookie is only inserted when the request is actually load-balanced to a
backend. `--auto` requests freshly-randomised, cache-missing paths until any
supported cookie appears (works for both NetScaler and F5).

No third-party dependencies (Python 3.8+, standard library only).
Legal: use only against systems you are authorized to test.
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import socket
import ssl
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request

__version__ = "2.0.0"

# --- NetScaler constants -----------------------------------------------------
NS_IP_KEY_DEFAULT = "03081e11"   # 4-byte XOR key for the service-IP block
NS_PORT_KEY_DEFAULT = 0x3630     # 2-byte XOR key for the service-port block

# --- cookie detection --------------------------------------------------------
# Captures NetScaler (NSC_*) and F5 (BIGipServer*) cookies from a Set-Cookie blob.
COOKIE_RE = re.compile(r"(NSC_[^=;,\s]+|BIGipServer[^=;,\s]*)=([^;,\s]+)")

# Dynamic extensions route to the app backend (forcing an LB decision); a
# never-before-seen random name guarantees a cache miss.
PROBE_EXTS = ["aspx", "asp", "jsp", "php", "do", "html", ""]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def is_rfc1918(ip: str) -> bool:
    try:
        o = [int(x) for x in ip.split(".")]
    except ValueError:
        return False
    return (len(o) == 4 and (
        o[0] == 10
        or (o[0] == 172 and 16 <= o[1] <= 31)
        or (o[0] == 192 and o[1] == 168)))


def vendor_of(name: str) -> str | None:
    if name.startswith("NSC_"):
        return "netscaler"
    if name.startswith("BIGipServer"):
        return "f5"
    return None


def safe(s) -> str:
    """Escape non-printable/control bytes so server-controlled strings (cookie
    names, pool names) can't inject terminal escape sequences when printed."""
    return "".join(c if c.isprintable() else "\\x%02x" % ord(c) for c in str(s))


# ---------------------------------------------------------------------------
# NetScaler
# ---------------------------------------------------------------------------
def caesar_down(name: str) -> str:
    out = []
    for c in name:
        if "A" <= c <= "Z":
            out.append(chr((ord(c) - 65 - 1) % 26 + 65))
        elif "a" <= c <= "z":
            out.append(chr((ord(c) - 97 - 1) % 26 + 97))
        else:
            out.append(c)
    return "".join(out)


def decode_netscaler(value: str, ip_key: bytes, port_key: int):
    v = value.strip().lower()
    if not re.fullmatch(r"[0-9a-f]+", v or ""):
        raise ValueError("value is not pure hex (encrypted cookie?)")
    ip_block = v[8:16] if len(v) >= 20 else v[0:8]   # optional 8-hex pad prefix
    port_block = v[-4:]
    if len(ip_block) < 8 or len(port_block) < 4:
        raise ValueError(f"value too short to carry IP+port: {v!r}")
    ip = ".".join(str(b ^ k) for b, k in zip(bytes.fromhex(ip_block), ip_key))
    port = int(port_block, 16) ^ port_key
    return ip, port, "hex-xor"


# ---------------------------------------------------------------------------
# F5 BIG-IP
# ---------------------------------------------------------------------------
def decode_f5(value: str):
    v = value.strip()
    # Format 1: classic IPv4  "<int>.<int>[.0000]"
    m = re.fullmatch(r"(\d+)\.(\d+)(?:\.0+)?", v)
    if m:
        enc_ip, enc_port = int(m.group(1)), int(m.group(2))
        if enc_ip > 0xFFFFFFFF or enc_port > 0xFFFF:
            raise ValueError("decimal fields out of range")
        ip = socket.inet_ntoa(struct.pack("<I", enc_ip))            # little-endian
        port = struct.unpack("<H", struct.pack(">H", enc_port))[0]  # byte-swapped
        return ip, port, "ipv4-decimal"
    # Format 2: route-domain / hex  "rd<N>o...ffff<hexip>o<port>"
    m = re.fullmatch(r"rd\d+o[0-9a-fA-F]*?ffff([0-9a-fA-F]{8})o(\d+)", v)
    if m:
        ip = socket.inet_ntoa(bytes.fromhex(m.group(1)))            # big-endian hex
        return ip, int(m.group(2)), "ipv4-rd-hex"
    # Format 2b: bare hex  "<hexip>o<port>"  (no route domain)
    m = re.fullmatch(r"([0-9a-fA-F]{8})o(\d+)", v)
    if m:
        ip = socket.inet_ntoa(bytes.fromhex(m.group(1)))
        return ip, int(m.group(2)), "ipv4-hex"
    # Format 3: IPv6  "vi<32 hex>.<int>"  (best effort)
    m = re.fullmatch(r"vi([0-9a-fA-F]{32})\.(\d+)", v)
    if m:
        ip = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(m.group(1)))
        port = struct.unpack("<H", struct.pack(">H", int(m.group(2)) & 0xFFFF))[0]
        return ip, port, "ipv6"
    raise ValueError("unrecognized/encrypted F5 cookie value")


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------
def decode_cookie(name, value, ip_key, port_key, vendor_hint="auto"):
    vendor = vendor_hint if vendor_hint != "auto" else vendor_of(name)
    entry = {"vendor": vendor, "cookie": name, "value": value,
             "ip": None, "port": None, "format": None, "rfc1918": False, "error": None}
    try:
        if vendor == "netscaler":
            entry["backend_name"] = caesar_down(name[4:])
            ip, port, fmt = decode_netscaler(value, ip_key, port_key)
        elif vendor == "f5":
            entry["backend_name"] = name[len("BIGipServer"):] or None
            ip, port, fmt = decode_f5(value)
        else:
            raise ValueError("unknown cookie vendor (not NSC_/BIGipServer)")
        entry.update(ip=ip, port=port, format=fmt, rfc1918=is_rfc1918(ip))
    except ValueError as e:
        entry["error"] = str(e)
    return entry


def extract_pairs(blobs):
    pairs, seen = [], set()
    for blob in blobs:
        for name, val in COOKIE_RE.findall(blob):
            if (name, val) not in seen:
                seen.add((name, val))
                pairs.append((name, val))
    return pairs


# ---------------------------------------------------------------------------
# HTTP + auto-probe
# ---------------------------------------------------------------------------
def _ctx(insecure):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_get(url, insecure, timeout, extra=None):
    headers = {"User-Agent": "Mozilla/5.0"}
    if extra:
        headers.update(extra)
    req = urllib.request.Request(url, headers=headers)
    try:
        resp = urllib.request.urlopen(req, context=_ctx(insecure), timeout=timeout)
        h, status = resp.headers, resp.status
    except urllib.error.HTTPError as e:
        h, status = e.headers, e.code
    return status, (h.get_all("Set-Cookie") or []), h


def is_cache_hit(headers):
    if headers.get("Age") is not None:
        return True
    return "NS-CACHE" in (headers.get("Via") or "").upper()


def candidate_urls(base, attempts):
    u = urllib.parse.urlsplit(base)
    root = f"{u.scheme}://{u.netloc}"
    emitted = 0
    for ext in PROBE_EXTS:
        if emitted >= attempts:
            return
        tok = secrets.token_hex(5)
        yield root + (f"/{tok}.{ext}" if ext else f"/{tok}")
        emitted += 1
    if u.path and u.path != "/" and emitted < attempts:
        yield f"{root}{u.path}?dcb={secrets.token_hex(4)}"
        emitted += 1
    while emitted < attempts:
        yield f"{root}/{secrets.token_hex(6)}.aspx?dcb={secrets.token_hex(4)}"
        emitted += 1


def auto_probe(base, insecure, timeout, attempts, verbose):
    no_cache = {"Cache-Control": "no-cache", "Pragma": "no-cache"}
    trail = []
    for url in candidate_urls(base, attempts):
        try:
            status, cookies, headers = http_get(url, insecure, timeout, no_cache)
        except urllib.error.URLError as e:
            trail.append({"url": url, "error": str(e)})
            if verbose:
                print(f"    [probe] {url} -> ERROR {e}", file=sys.stderr)
            continue
        cached = is_cache_hit(headers)
        hit = bool(COOKIE_RE.search(" ".join(cookies)))
        trail.append({"url": url, "status": status, "cached": cached, "cookie": hit})
        if verbose:
            flag = "COOKIE!" if hit else ("cache-hit" if cached else "no-cookie")
            print(f"    [probe] {status} {url}  -> {flag}", file=sys.stderr)
        if hit:
            return cookies, url, trail
    return [], None, trail


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        prog="decrumb",
        description="Decode Citrix NetScaler & F5 BIG-IP persistence cookies into backend IP:port.",
        epilog="Examples:\n"
        "  decrumb --auto https://target/              # auto-find a backend-routed path\n"
        "  decrumb https://target/x.aspx\n"
        "  decrumb --cookie 'NSC_abcd=ffffffff...'\n"
        "  decrumb --cookie 'BIGipServerpool=1677787402.20480.0000'\n"
        "  curl -sD - -o /dev/null https://target/ | decrumb -\n"
        "  decrumb --auto https://target/ --json | jq -r '.[] | \"\\(.ip):\\(.port)\"'",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?",
                   help="URL to fetch, or '-' to read raw headers/cookies from stdin")
    p.add_argument("--cookie", help="decode a captured cookie string directly")
    p.add_argument("--vendor", choices=["auto", "netscaler", "f5"], default="auto",
                   help="force vendor for --cookie when the name is non-standard")
    p.add_argument("--auto", action="store_true",
                   help="probe randomised, cache-missing paths until a cookie appears")
    p.add_argument("--attempts", type=int, default=16,
                   help="max probe requests in --auto mode (default 16)")
    p.add_argument("-k", "--insecure", action="store_true",
                   help="skip TLS certificate verification (off by default)")
    p.add_argument("--timeout", type=int, default=10, help="HTTP timeout seconds (default 10)")
    p.add_argument("--ip-key", default=NS_IP_KEY_DEFAULT,
                   help=f"NetScaler hex IP XOR key (default {NS_IP_KEY_DEFAULT})")
    p.add_argument("--port-key", default=hex(NS_PORT_KEY_DEFAULT),
                   help=f"NetScaler hex port XOR key (default {hex(NS_PORT_KEY_DEFAULT)})")
    p.add_argument("--json", action="store_true", help="emit JSON (for pipelines/flows)")
    p.add_argument("-v", "--verbose", action="store_true", help="print each probe attempt (stderr)")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ip_key = bytes.fromhex(args.ip_key)
        port_key = int(args.port_key, 16)
    except ValueError:
        print("[-] invalid --ip-key/--port-key (expect hex)", file=sys.stderr)
        return 2
    if len(ip_key) != 4:
        print("[-] --ip-key must be 4 bytes (8 hex chars)", file=sys.stderr)
        return 2

    endpoint = None
    if args.cookie:
        blobs = [args.cookie]
    elif args.target == "-":
        blobs = [sys.stdin.read()]
    elif args.target and args.auto:
        try:
            blobs, endpoint, trail = auto_probe(
                args.target, args.insecure, args.timeout, args.attempts, args.verbose)
        except urllib.error.URLError as e:
            print(f"[-] fetch failed: {e}", file=sys.stderr)
            return 3
        if not blobs:
            cached = sum(1 for t in trail if t.get("cached"))
            print(f"[-] No persistence cookie after {len(trail)} probes "
                  f"({cached} cache hits).", file=sys.stderr)
            print("    The vserver/pool likely isn't using cookie persistence "
                  "(SOURCEIP/none),", file=sys.stderr)
            print("    or the cookie is encrypted. Not a reachability problem.", file=sys.stderr)
            return 4
    elif args.target:
        try:
            _, blobs, _ = http_get(args.target, args.insecure, args.timeout)
        except urllib.error.URLError as e:
            print(f"[-] fetch failed: {e}", file=sys.stderr)
            return 3
    else:
        build_parser().print_help(sys.stderr)
        return 2

    # If --cookie with a forced vendor and a bare value (no name=), synthesise a name.
    if args.cookie and args.vendor != "auto" and "=" not in args.cookie:
        prefix = "NSC_forced=" if args.vendor == "netscaler" else "BIGipServerforced="
        blobs = [prefix + args.cookie.strip()]

    pairs = extract_pairs(blobs)
    if not pairs:
        print("[-] No NSC_*/BIGipServer* persistence cookie found.", file=sys.stderr)
        print("    Hit a backend-routed/cache-missing path (try --auto).", file=sys.stderr)
        return 4

    results = []
    for name, val in pairs:
        entry = decode_cookie(name, val, ip_key, port_key, args.vendor)
        if endpoint:
            entry["endpoint"] = endpoint
        results.append(entry)

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        if endpoint:
            print(f"[*] cookie set by: {endpoint}")
        for r in results:
            print(f"[+] cookie   : {safe(r['cookie'])}  ({r['vendor']})")
            if r.get("backend_name"):
                label = "vserver " if r["vendor"] == "netscaler" else "pool    "
                print(f"    {label} : {safe(r['backend_name'])}")
            if r["error"]:
                print(f"    backend  : <undecodable> ({safe(r['error'])})")
            else:
                tag = " (RFC1918)" if r["rfc1918"] else ""
                print(f"    backend  : {r['ip']}:{r['port']}{tag}  [{r['format']}]")

    return 0 if any(r["error"] is None for r in results) else 5


if __name__ == "__main__":
    raise SystemExit(main())
