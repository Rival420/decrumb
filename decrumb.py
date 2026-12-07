#!/usr/bin/env python3
"""
decrumb — follow a load-balancer persistence cookie back to the internal backend.

Decodes load-balancer / ADC persistence cookies into the internal backend
IP:port (or backend identity) they leak, fingerprints opaque LB/WAF cookies,
and discovers internal addressing via non-cookie HTTP disclosure techniques.

Decodable vendors (cookie value -> backend)
-------------------------------------------
* Citrix NetScaler  NSC_<vserver>=<hex>              -> backend IP:port  (auto)
* F5 BIG-IP         BIGipServer<pool>=<value>        -> backend IP:port  (auto)
* A10 Thunder/AX    sto-id[-...]=<A-P chars>         -> backend IP:port  (auto)
* HAProxy           <name>=<server>[~sessid]         -> backend label    (auto via '~', or --vendor)
* Tomcat/Java       JSESSIONID=<id>.<jvmRoute>       -> backend node     (auto)
* Radware Alteon    <name>=<hex|base64>              -> VIP / IP / port  (--vendor alteon; firmware-dependent)

Modes
-----
  (decode)        decode persistence cookies from a URL / --cookie / stdin
  --auto          probe randomised, cache-missing paths until a cookie appears
  --fingerprint   identify the fronting LB/WAF from cookie names (incl. opaque ones)
  --disclose      non-cookie internal-IP disclosure (header harvest, IIS no-Host, PROPFIND)

Server-controlled strings are escaped before printing (no terminal-escape injection).
No third-party dependencies (Python 3.8+, standard library only).
Legal: use only against systems you are authorized to test.
"""
from __future__ import annotations

import argparse
import base64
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

__version__ = "3.0.0"

# --- NetScaler constants -----------------------------------------------------
NS_IP_KEY_DEFAULT = "03081e11"
NS_PORT_KEY_DEFAULT = 0x3630

# Standard cookie attributes to ignore when scanning Set-Cookie blobs.
COOKIE_ATTRS = {"expires", "max-age", "domain", "path", "secure", "httponly",
                "samesite", "version", "comment", "priority", "partitioned"}

PROBE_EXTS = ["aspx", "asp", "jsp", "php", "do", "html", ""]
PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3})\b")

# --- opaque / fingerprint-only cookie names ---------------------------------
# (compiled regex, technology, decodable-by-decrumb)
FINGERPRINTS = [
    (r"^NSC_(AAAC|AAAS|TMAS|TMAA|TASS|EPAC)$|^citrix_ns_id|^pwcount", "Citrix NetScaler (AAA/Gateway)", False),
    (r"^NSC_", "Citrix NetScaler (LB persistence)", True),
    (r"^BIGipServer", "F5 BIG-IP (LB persistence)", True),
    (r"^TS[0-9a-fA-F]{6,}", "F5 BIG-IP ASM (TS cookie)", False),
    (r"^sto-id", "A10 Thunder/AX (persistence)", True),
    (r"^AWSALB", "AWS Application Load Balancer (encrypted)", False),
    (r"^AWSELB", "AWS Classic ELB (opaque)", False),
    (r"^ApplicationGatewayAffinity", "Azure Application Gateway (opaque)", False),
    (r"^GCLB|^__Secure-GCLB", "Google Cloud Load Balancer (opaque)", False),
    (r"^ak_bmsc$|^bm_sz$|^_abck$|^ak_", "Akamai (Bot Manager / edge, opaque)", False),
    (r"^incap_ses|^visid_incap|^nlbi_", "Imperva / Incapsula (opaque)", False),
    (r"^__cf_bm$|^cf_clearance$|^__cflb$|^__cfduid$", "Cloudflare (opaque)", False),
    (r"^barracuda_|^BNI_", "Barracuda (opaque)", False),
    (r"^X-Mapping-", "Stickiness cookie (various LBs)", False),
    (r"^SERVERID$", "HAProxy (cookie insert; backend label)", True),
    (r"^JSESSIONID$", "Java / Tomcat (jvmRoute if suffixed)", True),
]
FINGERPRINTS = [(re.compile(p, re.IGNORECASE), t, d) for p, t, d in FINGERPRINTS]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def safe(s) -> str:
    """Escape non-printable bytes so server-controlled strings can't inject
    terminal escape sequences when printed."""
    return "".join(c if c.isprintable() else "\\x%02x" % ord(c) for c in str(s))


def is_rfc1918(ip) -> bool:
    if not ip:
        return False
    try:
        o = [int(x) for x in str(ip).split(".")]
    except ValueError:
        return False
    return (len(o) == 4 and (
        o[0] == 10
        or (o[0] == 172 and 16 <= o[1] <= 31)
        or (o[0] == 192 and o[1] == 168)
        or (o[0] == 169 and o[1] == 254)))


# ---------------------------------------------------------------------------
# vendor decoders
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
    ip_block = v[8:16] if len(v) >= 20 else v[0:8]
    port_block = v[-4:]
    if len(ip_block) < 8 or len(port_block) < 4:
        raise ValueError(f"value too short to carry IP+port: {v!r}")
    ip = ".".join(str(b ^ k) for b, k in zip(bytes.fromhex(ip_block), ip_key))
    port = int(port_block, 16) ^ port_key
    return {"ip": ip, "port": port, "format": "ns-hex-xor"}


def decode_f5(value: str):
    v = value.strip()
    m = re.fullmatch(r"(\d+)\.(\d+)(?:\.0+)?", v)
    if m:
        enc_ip, enc_port = int(m.group(1)), int(m.group(2))
        if enc_ip > 0xFFFFFFFF or enc_port > 0xFFFF:
            raise ValueError("decimal fields out of range")
        ip = socket.inet_ntoa(struct.pack("<I", enc_ip))
        port = struct.unpack("<H", struct.pack(">H", enc_port))[0]
        return {"ip": ip, "port": port, "format": "f5-ipv4-decimal"}
    m = re.fullmatch(r"rd\d+o[0-9a-fA-F]*?ffff([0-9a-fA-F]{8})o(\d+)", v)
    if m:
        return {"ip": socket.inet_ntoa(bytes.fromhex(m.group(1))),
                "port": int(m.group(2)), "format": "f5-ipv4-rd-hex"}
    m = re.fullmatch(r"([0-9a-fA-F]{8})o(\d+)", v)
    if m:
        return {"ip": socket.inet_ntoa(bytes.fromhex(m.group(1))),
                "port": int(m.group(2)), "format": "f5-ipv4-hex"}
    m = re.fullmatch(r"vi([0-9a-fA-F]{32})\.(\d+)", v)
    if m:
        ip = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(m.group(1)))
        port = struct.unpack("<H", struct.pack(">H", int(m.group(2)) & 0xFFFF))[0]
        return {"ip": ip, "port": port, "format": "f5-ipv6"}
    raise ValueError("unrecognized/encrypted F5 cookie value")


def decode_a10(value: str):
    """A10 'sto-id' persistence cookie. Alphabet A-P (each char = nibble + 65).
    8 chars = IP only; 12 chars = IP + port. Octets stored reversed; port chars
    are reordered [#3,#4,#1,#2]. Verified: ABMIGEAKNNGD -> 10.100.200.1:25565."""
    v = value.strip()
    if not re.fullmatch(r"[A-P]+", v) or len(v) not in (8, 12):
        raise ValueError("not an A10 sto-id value (expect 8 or 12 chars, A-P)")
    nib = [ord(c) - 65 for c in v]
    octets = [nib[i] * 16 + nib[i + 1] for i in range(0, 8, 2)]
    ip = ".".join(str(o) for o in reversed(octets))
    port = None
    if len(v) == 12:
        v0, v1, v2, v3 = nib[8], nib[9], nib[10], nib[11]
        port = v2 * 4096 + v3 * 256 + v0 * 16 + v1
    return {"ip": ip, "port": port, "format": "a10-sto-id"}


def decode_haproxy(value: str):
    """HAProxy cookie-insert: value is the configured server label (plaintext).
    In 'prefix' mode the value is '<server>~<original-session-id>'."""
    v = value.strip()
    label = v.split("~", 1)[0] if "~" in v else v
    if not label:
        raise ValueError("empty HAProxy server label")
    return {"label": label, "format": "haproxy-prefix" if "~" in v else "haproxy-insert"}


def decode_jvmroute(value: str):
    """Tomcat/Java: JSESSIONID=<id>.<jvmRoute>. The suffix after the last '.'
    is the backend worker/node name."""
    v = value.strip()
    if "." not in v:
        raise ValueError("no .jvmRoute suffix present")
    node = v.rsplit(".", 1)[1]
    if not node:
        raise ValueError("empty jvmRoute suffix")
    return {"label": node, "format": "tomcat-jvmroute"}


def _hex_to_ip(h: str) -> str:
    return socket.inet_ntoa(bytes.fromhex(h))


def decode_alteon(value: str):
    """Radware Alteon persistence cookie (best effort; firmware-dependent).

    Known forms:
      * passive hex IP  : 8 hex chars = real-server IP   (C0804F0E -> 192.128.79.14)
      * insert (28 char): VIP(8) + CIP(8) + RPORT(4) + random(8), each an
        ASCII-hex field; newer firmware base64-encodes the whole 28-char string.
    """
    v = value.strip()
    decoded = v
    # newer firmware base64-encodes the 28-char insert payload
    if not re.fullmatch(r"[0-9A-Fa-f]+", v):
        try:
            cand = base64.b64decode(v + "=" * (-len(v) % 4)).decode("ascii", "ignore")
            if re.fullmatch(r"[0-9A-Fa-f]{20,}", cand):
                decoded = cand
        except Exception:
            pass
    if re.fullmatch(r"[0-9A-Fa-f]{8}", decoded):
        return {"ip": _hex_to_ip(decoded), "port": None, "format": "alteon-hex-ip"}
    if re.fullmatch(r"[0-9A-Fa-f]{20,}", decoded):
        vip, cip, rport = decoded[0:8], decoded[8:16], decoded[16:20]
        return {"ip": _hex_to_ip(vip), "port": int(rport, 16),
                "format": "alteon-insert",
                "extra": {"vip": _hex_to_ip(vip), "client_ip": _hex_to_ip(cip),
                          "real_port": int(rport, 16)}}
    raise ValueError("unrecognized Alteon cookie value")


# ---------------------------------------------------------------------------
# detection + dispatch
# ---------------------------------------------------------------------------
# Reserved Citrix NSC_ cookies that are auth/session/system — NOT LB persistence,
# so they must not be decoded as a backend IP:port (they yield garbage).
NS_RESERVED = {"NSC_AAAC", "NSC_AAAS", "NSC_TMAS", "NSC_TMAA", "NSC_TASS", "NSC_EPAC"}


def detect_vendor(name: str, value: str) -> str | None:
    if name.upper() in NS_RESERVED:
        return None  # Gateway/AAA cookie — see --fingerprint, not decodable
    if name.startswith("NSC_"):
        return "netscaler"
    if name.startswith("BIGipServer"):
        return "f5"
    if re.match(r"sto-id", name, re.IGNORECASE):
        return "a10"
    if name.upper() == "JSESSIONID" and re.fullmatch(r"[A-Za-z0-9]+\.[\w.-]+", value or ""):
        return "jvmroute"
    # HAProxy prefix-mode has a recognisable <label>~<sessionid> value
    if re.fullmatch(r"[A-Za-z0-9._-]+~[A-Za-z0-9]{12,}", value or ""):
        return "haproxy"
    return None


def decode_cookie(name, value, ip_key, port_key, vendor_hint="auto"):
    vendor = vendor_hint if vendor_hint != "auto" else detect_vendor(name, value)
    entry = {"vendor": vendor, "cookie": name, "value": value,
             "backend_name": None, "ip": None, "port": None, "label": None,
             "format": None, "rfc1918": False, "error": None}
    try:
        if vendor == "netscaler":
            entry["backend_name"] = caesar_down(name[4:])
            entry.update(decode_netscaler(value, ip_key, port_key))
        elif vendor == "f5":
            entry["backend_name"] = name[len("BIGipServer"):] or None
            entry.update(decode_f5(value))
        elif vendor == "a10":
            entry.update(decode_a10(value))
        elif vendor == "haproxy":
            entry.update(decode_haproxy(value))
        elif vendor == "jvmroute":
            entry.update(decode_jvmroute(value))
        elif vendor == "alteon":
            entry.update(decode_alteon(value))
        else:
            raise ValueError("unknown/undetected cookie vendor")
        entry["rfc1918"] = is_rfc1918(entry.get("ip"))
    except ValueError as e:
        entry["error"] = str(e)
    return entry


def all_cookie_pairs(blobs):
    """Every cookie name=value in the blobs, excluding standard cookie attributes."""
    pairs, seen = [], set()
    for blob in blobs:
        for name, val in re.findall(r"([A-Za-z0-9!#$%&'*+.^_`|~-]+)=([^;,\s]*)", blob):
            if name.lower() in COOKIE_ATTRS:
                continue
            key = (name, val)
            if key not in seen:
                seen.add(key)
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


def http_get(url, insecure, timeout, extra=None, method="GET"):
    headers = {"User-Agent": "Mozilla/5.0"}
    if extra:
        headers.update(extra)
    req = urllib.request.Request(url, headers=headers, method=method)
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
                print(f"    [probe] {safe(url)} -> ERROR {safe(e)}", file=sys.stderr)
            continue
        cached = is_cache_hit(headers)
        hit = any(detect_vendor(n, v) for n, v in all_cookie_pairs(cookies))
        trail.append({"url": url, "status": status, "cached": cached, "cookie": hit})
        if verbose:
            flag = "COOKIE!" if hit else ("cache-hit" if cached else "no-cookie")
            print(f"    [probe] {status} {safe(url)}  -> {flag}", file=sys.stderr)
        if hit:
            return cookies, url, trail
    return [], None, trail


# ---------------------------------------------------------------------------
# --disclose : non-cookie internal-IP disclosure
# ---------------------------------------------------------------------------
INTERNAL_HEADERS = ("via", "x-served-by", "x-backend-server", "x-backend",
                    "x-cache", "x-host", "x-real-ip", "x-forwarded-for",
                    "x-forwarded-host", "content-location", "location",
                    "server", "x-powered-by", "x-aspnet-version")


def _raw_http(host, port, path, use_tls, insecure, timeout):
    """Send a bare HTTP/1.0 request with NO Host header (classic IIS internal-IP
    disclosure) and return the raw response text."""
    data = b""
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        if use_tls:
            s = _ctx(insecure).wrap_socket(s, server_hostname=host)
        s.sendall(f"GET {path} HTTP/1.0\r\n\r\n".encode())
        s.settimeout(timeout)
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 65536:
                break
    finally:
        try:
            s.close()
        except Exception:
            pass
    return data.decode("latin-1", "replace")


def disclose(base, insecure, timeout, verbose):
    u = urllib.parse.urlsplit(base)
    host = u.hostname
    use_tls = u.scheme == "https"
    port = u.port or (443 if use_tls else 80)
    ips, hosts, trail = {}, {}, []

    def note_ip(ip, src):
        ips.setdefault(ip, set()).add(src)

    def scan_text(text, src):
        for ip in PRIVATE_IP_RE.findall(text):
            note_ip(ip, src)

    # 1) header harvest from a normal GET
    try:
        _, _, headers = http_get(base, insecure, timeout)
        for k in headers.keys():
            v = headers.get(k, "")
            if k.lower() in INTERNAL_HEADERS and v:
                hosts.setdefault(f"{k}: {safe(v)}", set()).add("response-header")
            scan_text(v, f"header {k}")
        if verbose:
            print("    [disclose] harvested response headers", file=sys.stderr)
    except urllib.error.URLError as e:
        trail.append(f"GET failed: {e}")

    # 2) IIS HTTP/1.0 no-Host probe (internal IP in Location/Content-Location)
    for path in ("/", f"/{secrets.token_hex(3)}"):
        try:
            raw = _raw_http(host, port, path, use_tls, insecure, timeout)
            head = raw.split("\r\n\r\n", 1)[0]
            for line in head.splitlines():
                if re.match(r"(?i)^(location|content-location):", line):
                    scan_text(line, "no-Host redirect")
                    for ip in PRIVATE_IP_RE.findall(line):
                        note_ip(ip, "no-Host redirect")
            if verbose:
                print(f"    [disclose] no-Host GET {path} -> {safe(head.splitlines()[0] if head else '?')}",
                      file=sys.stderr)
        except (OSError, ssl.SSLError) as e:
            trail.append(f"no-Host {path}: {e}")

    # 3) WebDAV PROPFIND (internal href / IP)
    try:
        _, _, h = http_get(base, insecure, timeout,
                           extra={"Depth": "0"}, method="PROPFIND")
        for k in h.keys():
            scan_text(h.get(k, ""), f"PROPFIND header {k}")
    except urllib.error.URLError as e:
        trail.append(f"PROPFIND: {e}")

    return ips, hosts, trail


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        prog="decrumb",
        description="Decode LB/ADC persistence cookies, fingerprint LB/WAF cookies, "
                    "and disclose internal IPs.",
        epilog="Examples:\n"
        "  decrumb --auto https://target/                 # find+decode a persistence cookie\n"
        "  decrumb --fingerprint https://target/          # identify the fronting LB/WAF\n"
        "  decrumb --disclose https://target/             # non-cookie internal-IP disclosure\n"
        "  decrumb --cookie 'sto-id=ABMIGEAKNNGD'         # A10\n"
        "  decrumb --cookie 'BIGipServerp=1677787402.20480.0000'\n"
        "  decrumb --vendor alteon --cookie 'myLB=C0804F0E'\n"
        "  curl -sD - -o /dev/null https://target/ | decrumb -",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?",
                   help="URL to fetch, or '-' to read raw headers/cookies from stdin")
    p.add_argument("--cookie", help="decode a captured cookie string directly")
    p.add_argument("--vendor",
                   choices=["auto", "netscaler", "f5", "a10", "haproxy", "jvmroute", "alteon"],
                   default="auto", help="force vendor for --cookie / decoding")
    p.add_argument("--auto", action="store_true",
                   help="probe randomised, cache-missing paths until a cookie appears")
    p.add_argument("--fingerprint", action="store_true",
                   help="identify the fronting LB/WAF from cookie names (incl. opaque)")
    p.add_argument("--disclose", action="store_true",
                   help="non-cookie internal-IP disclosure (headers, IIS no-Host, PROPFIND)")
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
    p.add_argument("-v", "--verbose", action="store_true", help="print each probe/step (stderr)")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _render_decode(results, endpoint, as_json):
    if as_json:
        print(json.dumps(results, indent=2))
        return 0 if any(r["error"] is None for r in results) else 5
    if endpoint:
        print(f"[*] cookie set by: {safe(endpoint)}")
    for r in results:
        print(f"[+] cookie   : {safe(r['cookie'])}  ({r['vendor']})")
        if r.get("backend_name"):
            lbl = "vserver " if r["vendor"] == "netscaler" else "pool    "
            print(f"    {lbl} : {safe(r['backend_name'])}")
        if r["error"]:
            print(f"    backend  : <undecodable> ({safe(r['error'])})")
        elif r.get("label") is not None:
            kind = "node" if r["vendor"] == "jvmroute" else "server"
            print(f"    backend  : {kind}={safe(r['label'])}  [{r['format']}]")
        else:
            tag = " (RFC1918)" if r["rfc1918"] else ""
            porttxt = f":{r['port']}" if r.get("port") is not None else ""
            print(f"    backend  : {safe(r['ip'])}{porttxt}{tag}  [{r['format']}]")
            if r.get("extra"):
                print(f"    extra    : {safe(json.dumps(r['extra']))}")
    return 0 if any(r["error"] is None for r in results) else 5


def _run_fingerprint(blobs, as_json):
    found = []
    for name, _ in all_cookie_pairs(blobs):
        for rx, tech, decodable in FINGERPRINTS:
            if rx.search(name):
                found.append({"cookie": name, "tech": tech, "decodable": decodable})
                break
    if as_json:
        print(json.dumps(found, indent=2))
    elif not found:
        print("[-] No recognised LB/WAF cookies.", file=sys.stderr)
    else:
        for f in found:
            hint = "decode with decrumb" if f["decodable"] else "opaque (fingerprint only)"
            print(f"[+] {safe(f['cookie'])}  ->  {f['tech']}  ({hint})")
    return 0 if found else 4


def _run_disclose(ips, hosts, trail, as_json):
    if as_json:
        print(json.dumps({
            "internal_ips": {ip: sorted(src) for ip, src in ips.items()},
            "disclosure_headers": {h: sorted(src) for h, src in hosts.items()},
            "errors": trail}, indent=2))
        return 0 if ips or hosts else 4
    if ips:
        print("[+] Internal IPs disclosed:")
        for ip, src in ips.items():
            print(f"    {safe(ip)}  (via {', '.join(sorted(src))})")
    if hosts:
        print("[+] Disclosure-relevant headers:")
        for h in hosts:
            print(f"    {h}")
    if not ips and not hosts:
        print("[-] No internal addressing disclosed.", file=sys.stderr)
    return 0 if ips or hosts else 4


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

    # --- disclose mode (needs a URL) ---
    if args.disclose:
        if not args.target or args.target == "-":
            print("[-] --disclose needs a URL target", file=sys.stderr)
            return 2
        ips, hosts, trail = disclose(args.target, args.insecure, args.timeout, args.verbose)
        return _run_disclose(ips, hosts, trail, args.json)

    # --- gather cookie blobs ---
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
            print(f"[-] fetch failed: {safe(e)}", file=sys.stderr)
            return 3
        if not blobs:
            cached = sum(1 for t in trail if t.get("cached"))
            print(f"[-] No persistence cookie after {len(trail)} probes "
                  f"({cached} cache hits).", file=sys.stderr)
            print("    Vserver/pool likely isn't using cookie persistence, or it's "
                  "encrypted. Not a reachability problem.", file=sys.stderr)
            return 4
    elif args.target:
        try:
            _, blobs, _ = http_get(args.target, args.insecure, args.timeout)
        except urllib.error.URLError as e:
            print(f"[-] fetch failed: {safe(e)}", file=sys.stderr)
            return 3
    else:
        build_parser().print_help(sys.stderr)
        return 2

    # --- fingerprint mode ---
    if args.fingerprint:
        return _run_fingerprint(blobs, args.json)

    # --- forced vendor with a bare (name-less) --cookie value ---
    if args.cookie and args.vendor != "auto" and "=" not in args.cookie:
        prefixes = {"netscaler": "NSC_forced=", "f5": "BIGipServerforced=",
                    "a10": "sto-id=", "haproxy": "SERVERID=",
                    "jvmroute": "JSESSIONID=", "alteon": "ALTEONforced="}
        blobs = [prefixes[args.vendor] + args.cookie.strip()]

    # In auto mode keep only cookies we can attribute to a vendor; with an
    # explicit --vendor, decode every candidate cookie as that vendor.
    if args.vendor == "auto":
        pairs = [(n, v) for n, v in all_cookie_pairs(blobs) if detect_vendor(n, v)]
    else:
        pairs = all_cookie_pairs(blobs)

    if not pairs:
        print("[-] No decodable persistence cookie found.", file=sys.stderr)
        print("    Try --auto, --fingerprint, or --disclose.", file=sys.stderr)
        return 4

    results = []
    for name, val in pairs:
        entry = decode_cookie(name, val, ip_key, port_key, args.vendor)
        if endpoint:
            entry["endpoint"] = endpoint
        results.append(entry)

    if not results:
        print("[-] No decodable persistence cookie found.", file=sys.stderr)
        return 4
    return _render_decode(results, endpoint, args.json)


if __name__ == "__main__":
    raise SystemExit(main())
