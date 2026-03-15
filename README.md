# DomainRecon — Domain Reconnaissance Tool

A Python CLI tool for domain reconnaissance that combines SSL certificate inspection, subdomain enumeration, DNS brute forcing, and reverse DNS lookups into a single interactive script. Zero heavy dependencies — uses only Python's built-in `ssl`, `socket`, and `http.client` modules.

Created by **Krainium**.

---

## Aim

To provide a lightweight, all-in-one domain reconnaissance tool for security researchers, penetration testers, and network administrators. Instead of installing multiple separate tools (`knockpy`, `sublist3r`, `nmap`, etc.), DomainRecon combines the most useful recon techniques into a single Python script that runs anywhere Python is installed. The goal is to quickly map a target domain's attack surface by discovering subdomains, inspecting SSL certificates, and identifying related infrastructure — all from one interactive menu.

---

## Features

- **SSL/SNI inspection** — read SSL certificates and extract all DNS names (Subject Alternative Names)
- **Subdomain enumeration via crt.sh** — query Certificate Transparency logs to find every subdomain that has ever had a certificate issued
- **DNS brute force** — test 100+ common subdomain names against DNS with multi-threaded resolution
- **Reverse DNS lookup** — find hostnames behind any IP address using PTR records and rapiddns.io
- **Full recon mode** — run all scans in sequence, deduplicate results, and resolve every finding to its IP
- **Auto-save results** — save findings to timestamped files in a `recon-results/` folder
- **Styled output** — pyfiglet ASCII banner with color-coded results
- **Zero heavy dependencies** — only `pyfiglet` needed, all networking uses Python built-ins
- **Works on Windows, macOS, and Linux**

---

## Preview

```
    ____                        _       ____                      
   / __ \____  ____ ___  ____ _(_)___  / __ \___  _________  ____ 
  / / / / __ \/ __ `__ \/ __ `/ / __ \/ /_/ / _ \/ ___/ __ \/ __ \
 / /_/ / /_/ / / / / / / /_/ / / / / / _, _/  __/ /__/ /_/ / / / /
/_____/\____/_/ /_/ /_/\__,_/_/_/ /_/_/ |_|\___/\___/\____/_/ /_/ 

  Domain Reconnaissance Tool
  SSL info, subdomain enumeration,
  reverse DNS, and more.

  ─────────────────────────────────────────────

  ---- Menu ----
    1) SSL/SNI Info
    2) Subdomain Finder (crt.sh)
    3) Subdomain Brute Force (DNS)
    4) Reverse DNS Lookup
    5) Full Recon (all scans)
    6) Quit
```

---

## Requirements

- **Python 3.7+** — [Download here](https://www.python.org/downloads/)
- One pip package:

```bash
pip install pyfiglet
```

No other dependencies. All SSL, DNS, and HTTP operations use Python's built-in modules (`ssl`, `socket`, `http.client`).

---

## Quick Start

```bash
pip install pyfiglet
python domain-recon.py
```

---

## Usage

### 1) SSL/SNI Info

Connects to the domain on port 443, reads the SSL certificate, and extracts all information:

```
  Enter domain (e.g. google.com): google.com

  [SSL/SNI Info: google.com]

  [*] Common Name:  *.google.com
  [*] Issuer:       Google Trust Services
  [*] Valid From:   Feb  2 08:36:38 2026 GMT
  [*] Valid Until:  Apr 27 08:36:37 2026 GMT
  [*] Serial:       B24FF93A9975FA670A45A4784F3ACC65

  [+] Found 137 DNS name(s) in certificate:
    *.android.com
    *.cloud.google.com
    *.google.com
    *.youtube.com
    ...

  Save results? [y/N]:
```

**What it shows:**
- Common Name (CN)
- Certificate issuer (e.g. Let's Encrypt, Google Trust Services)
- Validity period
- Serial number
- All Subject Alternative Names (SAN) — these are all the domains covered by the certificate

**Use case:** Discover related domains and services that share the same SSL certificate. Large organizations often put dozens of services on a single wildcard cert.

### 2) Subdomain Finder (crt.sh)

Queries Certificate Transparency (CT) logs via crt.sh to find every subdomain that has ever had an SSL certificate issued:

```
  Enter domain (e.g. example.com): example.com

  [Certificate Transparency (crt.sh): example.com]

  [*] Querying crt.sh for issued certificates...
  [+] Found 12 unique subdomain(s):
    api.example.com
    dev.example.com
    mail.example.com
    staging.example.com
    www.example.com
    ...
```

**How it works:** Certificate Transparency is a public log of all SSL certificates issued by certificate authorities. When a company gets an SSL cert for `staging.example.com`, that subdomain is permanently recorded in CT logs — even if the cert later expires. This makes crt.sh one of the most comprehensive passive subdomain discovery methods.

**Use case:** Find subdomains without sending any traffic to the target. CT logs often reveal internal, staging, and development subdomains that aren't publicly linked.

### 3) Subdomain Brute Force (DNS)

Tests 100+ common subdomain names against DNS to see which ones resolve:

```
  Enter domain (e.g. example.com): example.com

  [DNS Subdomain Brute Force: example.com]

  [*] Testing 100 common subdomains...

  [+] www.example.com                          -> 93.184.216.34
  [+] mail.example.com                         -> 93.184.216.34
  [+] api.example.com                          -> 93.184.216.34
  [20/100] 20% complete
  [+] dev.example.com                          -> 10.0.0.5
  [40/100] 40% complete
  ...
```

**Wordlist includes:** www, mail, ftp, api, app, dev, staging, admin, portal, blog, shop, cdn, vpn, db, git, ci, auth, sso, status, monitor, grafana, kibana, and 80+ more common subdomain names.

**Multi-threaded:** Runs 20 concurrent DNS lookups for speed.

**Use case:** Actively discover subdomains that may not appear in CT logs (e.g. internal services that use self-signed certs or no SSL at all).

### 4) Reverse DNS Lookup

Finds hostnames associated with an IP address:

```
  Enter IP address (e.g. 8.8.8.8): 8.8.8.8

  [Reverse DNS Lookup: 8.8.8.8]

  [+] PTR Record: dns.google
  [*] Querying rapiddns.io for associated domains...
  [+] Found 3 domain(s) associated with 8.8.8.8:
    dns.google
    google-public-dns-a.google.com
    ns1.google.com
```

**Two methods combined:**
- **PTR record lookup** — checks the IP's reverse DNS record via Python's `socket` module
- **rapiddns.io** — queries rapiddns.io to find all domains that have pointed to this IP

**Use case:** Identify what services are hosted on a specific IP. Useful for finding virtual hosts, shared hosting neighbors, or confirming infrastructure ownership.

### 5) Full Recon (all scans)

Runs every scan in sequence on a single domain:

1. SSL/SNI certificate inspection
2. crt.sh Certificate Transparency lookup
3. DNS subdomain brute force
4. Reverse DNS on the domain's IP

Then deduplicates all findings and presents a summary:

```
  [Full Recon Summary]

  [+] Total unique subdomains/domains found: 47

    api.example.com                                93.184.216.34
    blog.example.com                               93.184.216.34
    cdn.example.com                                104.18.22.73
    dev.example.com                                (no DNS)
    mail.example.com                               93.184.216.34
    staging.example.com                            10.0.0.5
    www.example.com                                93.184.216.34
    ...

  [+] Results saved to recon-results/example_com_full-recon_20260315_163000.txt
```

**Use case:** Get a complete picture of a domain's infrastructure in one run.

### 6) Quit

Exit the program.

---

## Output

### Saving Results

After each scan, you're prompted to save the results. If you choose yes (or use Full Recon, which saves automatically), findings are stored in the `recon-results/` folder:

```
recon-results/
  example_com_ssl-sni_20260315_160000.txt
  example_com_crtsh_20260315_160500.txt
  example_com_bruteforce_20260315_161000.txt
  8_8_8_8_reverse-dns_20260315_161500.txt
  example_com_full-recon_20260315_163000.txt
```

### File Format

Each result file contains one entry per line:

```
api.example.com
blog.example.com
cdn.example.com
dev.example.com
mail.example.com
www.example.com
```

### Filename Convention

`{domain}_{scan-type}_{timestamp}.txt`

- Dots in domains are replaced with underscores
- Timestamps use `YYYYMMDD_HHMMSS` format
- Each scan type has its own suffix: `ssl-sni`, `crtsh`, `bruteforce`, `reverse-dns`, `full-recon`

---

## Domain Input

The script automatically cleans up your input:

| You type | Parsed as |
|----------|-----------|
| `google.com` | `google.com` |
| `https://google.com` | `google.com` |
| `http://google.com/path` | `google.com` |
| `google.com:8080` | `google.com` |
| `  google.com  ` | `google.com` |

---

## Scan Comparison

| Scan | Method | Traffic to target | Speed | Coverage |
|------|--------|-------------------|-------|----------|
| SSL/SNI | Direct HTTPS connection | Yes (single request) | Instant | Only domains on the same cert |
| crt.sh | Third-party API query | No | Fast | All historically issued certs |
| DNS Brute Force | DNS resolution | Yes (100+ queries) | Moderate | Limited to wordlist |
| Reverse DNS | PTR + third-party API | Minimal | Fast | IPs only |
| Full Recon | All of the above | Yes | Moderate | Best combined coverage |

---

## Troubleshooting

### "Missing required package: pyfiglet"

```bash
pip install pyfiglet
```

If you have both Python 2 and 3:
```bash
pip3 install pyfiglet
```

### SSL connection timed out

- The domain may not have HTTPS enabled on port 443
- Your network may be blocking outbound HTTPS connections
- Try a different domain to confirm your connectivity

### crt.sh returning no results

- crt.sh may be temporarily overloaded (it's a free service)
- Very new domains may not have CT log entries yet
- Try again in a few minutes

### DNS brute force finds nothing

- The domain may not use common subdomain names
- Try the crt.sh scan instead — it finds subdomains regardless of naming conventions

### Reverse DNS shows no results

- Not all IPs have PTR records configured
- rapiddns.io may not have indexed that IP
- Try a well-known IP like `8.8.8.8` to verify the tool works

### Permission errors on Windows

If you get errors creating the `recon-results` folder, run the command prompt as Administrator or use a directory you have write access to.

---

## Dependencies

| Package | Purpose |
|---------|---------|
| [pyfiglet](https://pypi.org/project/pyfiglet/) | ASCII art banner |

All SSL, DNS, and HTTP networking uses Python's built-in modules:
- `ssl` — SSL/TLS certificate inspection
- `socket` — DNS resolution, reverse lookups, port connections
- `http.client` — HTTPS requests to crt.sh and rapiddns.io
- `threading` — concurrent DNS brute force
