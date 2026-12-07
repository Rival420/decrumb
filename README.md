# decrumb

Follow a load-balancer **persistence cookie** back to the internal backend — and
more. `decrumb` decodes LB/ADC persistence cookies into the internal
**IP:port / backend identity** they leak, **fingerprints** opaque LB/WAF
cookies, and **discloses** internal addressing via non-cookie HTTP techniques.

> Single-file, **no dependencies** (Python 3.8+, standard library only).
> Use only against systems you are authorized to test.

## Supported vendors

| Vendor | Cookie | Leaks | Auto-detect |
|---|---|---|---|
| **Citrix NetScaler** | `NSC_<vserver>=<hex>` | backend **IP:port** + vserver name | ✓ |
| **F5 BIG-IP** | `BIGipServer<pool>=<value>` | backend **IP:port** + pool name | ✓ |
| **A10 Thunder/AX** | `sto-id[-…]=<A–P chars>` | backend **IP:port** | ✓ |
| **HAProxy** | `<name>=<server>[~sessid]` | backend **server label** | ✓ (prefix mode) / `--vendor haproxy` |
| **Tomcat / Java** | `JSESSIONID=<id>.<jvmRoute>` | backend **node name** | ✓ |
| **Radware Alteon** | `<name>=<hex\|base64>` | **VIP / real-server IP / port** | `--vendor alteon` (firmware-dependent) |

### Encoding notes
- **NetScaler** — vserver name = Caesar −1 (`IUUQ`→`HTTP`); IP = 4 bytes XOR `0x03081e11`; port = 2 bytes XOR `0x3630`. Override keys with `--ip-key`/`--port-key`.
- **F5** — `ipv4-decimal` (`1677787402.20480.0000`), `ipv4-rd-hex` (`rd5o…ffff<hexip>o<port>`), `ipv4-hex`, best-effort `ipv6`.
- **A10** — `sto-id` value over the `A`–`P` alphabet (each char = nibble+65); 8 chars = IP, 12 = IP+port; octets reversed, port chars reordered.
- **Alteon** — best-effort/firmware-dependent: `hex-ip` (`C0804F0E`→`192.128.79.14`) and the 28-char insert layout (`VIP|CIP|RPORT|rand`, optionally base64-wrapped). Gated behind `--vendor alteon` so it never false-positives in auto mode.

Encrypted cookies (cookie passphrase / encryption enabled) aren't decodable and are reported as such.

## Install

```bash
git clone https://github.com/Rival420/decrumb.git
cd decrumb
chmod +x decrumb.py            # run directly, or:
pipx install .                 # installs a `decrumb` command (no runtime deps)
```

## Usage

```bash
# Decode — auto-find a backend-routed path, then decode whatever cookie appears
./decrumb.py --auto https://target.example/

# Decode a specific URL or a captured cookie (vendor auto-detected)
./decrumb.py https://target.example/x.aspx
./decrumb.py --cookie 'sto-id=ABMIGEAKNNGD'                 # A10
./decrumb.py --cookie 'BIGipServerpool=1677787402.20480.0000'
./decrumb.py --vendor alteon --cookie 'myLB=C0804F0E'       # force a vendor

# Fingerprint — identify the fronting LB/WAF from cookie names (incl. opaque ones)
./decrumb.py --fingerprint https://target.example/
curl -sD - -o /dev/null https://target.example/ | ./decrumb.py --fingerprint -

# Disclose — non-cookie internal-IP disclosure (header harvest, IIS no-Host, PROPFIND)
./decrumb.py --disclose https://target.example/

# Pipelines / flows
./decrumb.py --auto https://target.example/ --json | jq -r '.[] | "\(.ip):\(.port)"'
```

### `--auto` (NetScaler · F5 · A10 · HAProxy · Tomcat)

The cookie is only inserted when a request is actually **load-balanced to a
backend**; a cache hit (e.g. `Age:`/`Via: NS-CACHE`) sets no cookie. `--auto`
requests freshly-randomised, cache-missing paths (`/<random>.aspx`, with
`Cache-Control: no-cache`) until any supported cookie appears, then decodes it
and reports the endpoint that produced it. Tune with `--attempts N` (default 16).

```
$ ./decrumb.py --auto -k -v https://target.example/
    [probe] 404 https://target.example/c9c0d00af1.aspx  -> COOKIE!
[*] cookie set by: https://target.example/c9c0d00af1.aspx
[+] cookie   : NSC_MC_WT_BQQ_IUUQ  (netscaler)
    vserver  : LB_VS_APP_HTTP
    backend  : 10.20.30.40:80 (RFC1918)  [ns-hex-xor]
```

### `--fingerprint`

Maps cookie names to the fronting technology even when the value is encrypted
(AWS ALB/ELB, Azure App Gateway, GCLB, Akamai, Imperva/Incapsula, Cloudflare,
F5 ASM, Barracuda, …), and flags which are decodable by decrumb.

```
$ ./decrumb.py --fingerprint https://target.example/
[+] AWSALB  ->  AWS Application Load Balancer (encrypted)  (opaque (fingerprint only))
[+] NSC_abc ->  Citrix NetScaler (LB persistence)  (decode with decrumb)
```

### `--disclose`

Non-cookie internal-IP disclosure: harvests disclosure-relevant response
headers (`Via`, `X-Served-By`, `X-Backend-Server`, `Content-Location`, internal
`Server` names…), runs the classic **IIS HTTP/1.0 no-`Host`** redirect probe,
and a WebDAV `PROPFIND` — then reports any RFC1918 / link-local addresses found
and where they leaked from.

### Example decode output
```
$ ./decrumb.py --cookie 'BIGipServerpool_http=1677787402.20480.0000'
[+] cookie   : BIGipServerpool_http  (f5)
    pool     : pool_http
    backend  : 10.1.1.100:80 (RFC1918)  [f5-ipv4-decimal]
```

### JSON schema (per cookie)
```json
{
  "vendor": "a10", "cookie": "sto-id", "value": "ABMIGEAKNNGD",
  "backend_name": null, "ip": "10.100.200.1", "port": 25565,
  "label": null, "format": "a10-sto-id", "rfc1918": false,
  "error": null, "endpoint": "https://target/....aspx"
}
```
`label` is set instead of `ip` for backend-identity vendors (HAProxy `server`,
Tomcat `node`); `endpoint` appears only in `--auto`.

## Finding targets with Shodan

These load balancers are *everywhere* on the public internet, and many leak the
persistence cookie in their banner — so you can confirm decrumb works against
real data. Observed Shodan exposure (persistence-cookie banners):
**NetScaler ≈ 170k · HAProxy ≈ 98k · F5 BIG-IP ≈ 11.5k · A10 ≈ 130**.

| Vendor | Shodan query | decrumb |
|---|---|---|
| F5 BIG-IP | `"Set-Cookie: BIGipServer"` · `http.favicon.hash:-335242539` | decodes → backend IP:port |
| A10 Thunder/AX | `"Set-Cookie: sto-id"` · `product:"A10"` | decodes → backend IP:port |
| HAProxy | `"Set-Cookie: SERVERID"` · `"Server: HAProxy"` | decodes → backend label (`--vendor haproxy`) |
| Citrix NetScaler (LB) | `"Set-Cookie: NSC_"` `-"NSC_AAAC"` · `http.component:"Citrix"` | decodes → backend IP:port |
| Citrix NetScaler (Gateway) | `"Set-Cookie: NSC_AAAC"` · `product:"Citrix NetScaler Gateway"` | `--fingerprint` (opaque auth cookie) |
| F5 ASM / Imperva / AWS ALB | `"Set-Cookie: TS01"` · `"Set-Cookie: incap_ses"` · `"Set-Cookie: AWSALB"` | `--fingerprint` (opaque) |

Scope the query with `country:XX`, `org:"..."`, `hostname:"example.com"`, or
`net:"a.b.c.0/24"`.

The decode itself is **passive** — the cookie is already in Shodan's stored
banner, so you can recover the backend without touching the host:

```bash
# pull the Set-Cookie straight out of a Shodan banner and decode it offline
shodan host 1.2.3.4 | grep -i 'Set-Cookie' | decrumb -
```

> Discovery via Shodan is passive OSINT. Running `decrumb --auto`/`--disclose`
> *live* against a discovered host is active and requires authorization for that
> target. Shodan results are candidates, not permission.

## Security

Server-controlled strings (cookie names, pool names, labels) are escaped before
printing, so a hostile target can't inject terminal escape sequences into your
console. JSON output is safe via `json.dumps`.

## Tests

```bash
pip install pytest && pytest          # 19 regression vectors across all decoders
```

## Exit codes

| code | meaning |
|------|---------|
| 0 | at least one cookie decoded / fingerprint hit / IP disclosed |
| 2 | bad arguments |
| 3 | fetch failed |
| 4 | nothing found |
| 5 | cookie(s) found but none decodable |

## Defensive remediation

- **NetScaler** — enable cookie encryption (cookie passphrase / `COOKIE_ENCRYPT`) or a non-cookie persistence type. (Citrix CTX220162)
- **F5 BIG-IP** — set the persistence-profile cookie method to **encrypt** (or **hash**) instead of **insert**. (K6917)
- **A10** — use an encrypted persistence cookie; the default `sto-id` obfuscation is trivially reversible.
- **HAProxy/Tomcat** — avoid leaking real server names in `cookie`/`jvmRoute` values; use opaque identifiers.

## References

- SRA — *Finding and Decoding BIG-IP and NetScaler Cookies with Burp Suite*
- Citrix — *HTTP cookie persistence*; CTX220162 — *securing the persistent cookie*
- F5 — *K6917: Overview of BIG-IP persistence cookie encoding*
- MovingPackets — *A10 Networks ACOS Critical Insecure Cookie Vulnerability* (parts 1 & 2)
- Radware Alteon — *Application Guide: cookie-based persistence*

## License

MIT — see [LICENSE](LICENSE).
