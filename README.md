# decrumb

Follow a load-balancer **persistence cookie** back to the internal backend.

`decrumb` decodes the persistence cookies set by **Citrix NetScaler (ADC)** and
**F5 BIG-IP** into the internal pool-member / service **IP and port** they leak.
Both products, by default (no cookie encryption), encode the chosen backend in a
trivially reversible way — a reliable internal-topology disclosure during an
assessment.

> Single-file, **no dependencies** (Python 3.8+, standard library only).
> Use only against systems you are authorized to test.

## Supported cookies

### Citrix NetScaler — `NSC_<encoded-vserver>=<hex>`
```
vserver name : per-letter Caesar shift of -1     "IUUQ" -> "HTTP"
IP   block   : 4 bytes XOR 0x03 08 1e 11          -> dotted quad
PORT block   : trailing 2 bytes XOR 0x3630        -> integer
```
XOR keys are the standard constants for the default unencrypted scheme; override
with `--ip-key` / `--port-key` for odd builds.

### F5 BIG-IP — `BIGipServer<pool>=<value>`
| Format | Example value | Decoding |
|---|---|---|
| `ipv4-decimal` | `1677787402.20480.0000` | IP = little-endian of int1; port = byte-swapped int2 |
| `ipv4-rd-hex` | `rd5o00000000000000000000ffffc0a80064o80` | IP = hex (big-endian); port = decimal |
| `ipv4-hex` | `c0a80064o443` | IP = hex; port = decimal |
| `ipv6` | `vi2001...0001.0000` | IPv6 (best effort) |

Encrypted cookies (a cookie passphrase / encryption is configured) are not
decodable and are reported as such.

## Install

```bash
git clone https://github.com/Rival/decrumb.git
cd decrumb
chmod +x decrumb.py
```

No `pip install` required.

## Usage

```bash
# Auto mode: just give the host — it finds a backend-routed path for you
./decrumb.py --auto https://target.example/

# Fetch a specific URL and decode any persistence cookie it sets
./decrumb.py https://target.example/x.aspx

# Decode a captured cookie, fully offline (NetScaler or F5 — auto-detected)
./decrumb.py --cookie 'NSC_MC_WT_BQQ_IUUQ=ffffffff091c003900003660'
./decrumb.py --cookie 'BIGipServerpool_http=1677787402.20480.0000'

# Pipe raw response headers in from curl (note '-')
curl -sk -D - -o /dev/null https://target.example/ | ./decrumb.py -

# JSON output for pipelines / automation flows
./decrumb.py --auto https://target.example/ --json | jq -r '.[] | "\(.ip):\(.port)"'

# Skip TLS verification (self-signed LB certs are common)
./decrumb.py -k https://target.example/x.aspx

# See every probe attempt (auto mode)
./decrumb.py --auto -k -v https://target.example/
```

### Auto mode (`--auto`) — works for both NetScaler and F5

The cookie is only inserted when a request is actually **load-balanced to a
backend**. A cache *hit* (e.g. NetScaler integrated cache — response carries
`Age:` / `Via: NS-CACHE`) makes no LB decision and sets no cookie, so pointing
the tool at a cached home page often yields nothing.

`--auto` requests a sequence of **freshly-randomised, cache-missing paths**
(e.g. `/<random>.aspx`) with `Cache-Control: no-cache`. A never-before-seen
random name can't be cached and a dynamic extension routes to the app backend,
so the LB decision fires and the cookie appears — usually on the first probe. It
stops at the first `NSC_`/`BIGipServer` cookie and reports which endpoint
produced it (`[*] cookie set by: …`, or the `endpoint` field in `--json`).

```
$ ./decrumb.py --auto -k -v https://target.example/
    [probe] 404 https://target.example/c9c0d00af1.aspx  -> COOKIE!
[*] cookie set by: https://target.example/c9c0d00af1.aspx
[+] cookie   : NSC_MC_WT_BQQ_IUUQ  (netscaler)
    vserver  : LB_VS_APP_HTTP
    backend  : 10.20.30.40:80 (RFC1918)  [hex-xor]
```

Tune the probe budget with `--attempts N` (default 16). A clean negative ("No
persistence cookie after N probes") means the vserver/pool isn't using cookie
persistence (SOURCEIP/none) or the cookie is encrypted — not a reachability issue.

### Example output

```
$ ./decrumb.py --cookie 'BIGipServerpool_http=1677787402.20480.0000'
[+] cookie   : BIGipServerpool_http  (f5)
    pool     : pool_http
    backend  : 10.1.1.100:80 (RFC1918)  [ipv4-decimal]
```

### JSON schema (per cookie)

```json
{
  "vendor": "netscaler",
  "cookie": "NSC_...",
  "backend_name": "LB_VS_...",
  "value": "ffffffff...",
  "ip": "10.20.30.40",
  "port": 80,
  "format": "hex-xor",
  "rfc1918": true,
  "error": null,
  "endpoint": "https://target/....aspx"
}
```
(`backend_name` is the NetScaler vserver name or the F5 pool name; `endpoint`
is present only in `--auto` mode.)

## Notes & gotchas

- **Trigger the cookie on a backend-routed path** — use `--auto`, or request a
  dynamic/cache-missing path yourself. A cache hit (`Age:` header) sets no cookie.
- The cookie is also set on `4xx`/`5xx` responses — the tool reads those too.
- Non-standard cookie names: force decoding of a raw value with
  `--vendor netscaler|f5` alongside `--cookie`.
- NetScaler keys can vary on unusual builds; if a result looks implausible
  (non-RFC1918), try alternate `--ip-key` / `--port-key`.

## Exit codes

| code | meaning                               |
|------|---------------------------------------|
| 0    | at least one cookie decoded           |
| 2    | bad arguments                         |
| 3    | fetch failed                          |
| 4    | no supported persistence cookie found |
| 5    | cookie(s) found but none decodable    |

## Defensive remediation

- **NetScaler:** enable cookie encryption (configure a cookie passphrase /
  `COOKIE_ENCRYPT`) or use a non-cookie persistence type. See Citrix CTX220162.
- **F5 BIG-IP:** set the persistence profile cookie method to **encrypt** (or
  **hash**) instead of **insert**, so the member IP/port aren't recoverable.

## References

- SRA — *Finding and Decoding BIG-IP and NetScaler Cookies with Burp Suite*
- Citrix — *HTTP cookie persistence* (NetScaler ADC docs); CTX220162 — *securing the persistent cookie*
- F5 — *K6917: Overview of BIG-IP persistence cookie encoding*

## License

MIT — see [LICENSE](LICENSE).
