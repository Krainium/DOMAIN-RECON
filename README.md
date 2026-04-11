# DomainRecon — Domain Reconnaissance Tool

Python CLI tool for domain reconnaissance that combines SSL certificate inspection, subdomain enumeration, DNS brute forcing, and reverse DNS lookups into a single interactive script. Zero heavy dependencies — uses only Python's built-in `ssl`, `socket`, and `http.client` modules.

---

## What It Does

Lightweight, all-in-one domain recon for security researchers, penetration testers, and network administrators. Instead of installing multiple separate tools, DomainRecon combines the most useful recon techniques into a single Python script that runs anywhere Python is installed. Quickly maps a target domain's attack surface by discovering subdomains, inspecting SSL certificates, and identifying related infrastructure — all from one interactive menu.

---

## Features

- SSL/SNI inspection — reads SSL certificates and extracts all DNS names (Subject Alternative Names)
- Subdomain enumeration via crt.sh — queries Certificate Transparency logs to find every subdomain that has ever had a certificate issued
- DNS brute force — tests 100+ common subdomain names with multi-threaded resolution
- Reverse DNS lookup — finds hostnames behind any IP using PTR records and rapiddns.io
- Full recon mode — runs all scans in sequence, deduplicates results, resolves every finding to its IP
- Auto-save results to timestamped files in a `recon-results/` folder
- Zero heavy dependencies — only `pyfiglet` needed, all networking uses Python built-ins
- Windows, macOS, Linux

---

## Requirements

- Python 3.7+
- One pip package:

```bash
pip install pyfiglet
```

---

## Quick Start

```bash
pip install pyfiglet
python domain-recon.py
```

---

## Menu

```
  ---- Menu ----
    1) SSL/SNI Info
    2) Subdomain Finder (crt.sh)
    3) Subdomain Brute Force (DNS)
    4) Reverse DNS Lookup
    5) Full Recon (all scans)
    6) Quit
```

---

## Usage

### 1) SSL/SNI Info

Connects to the domain on port 443, reads the SSL certificate, and extracts all information including every Subject Alternative Name:

```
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
```

Useful for discovering related domains and services sharing the same SSL certificate. Large organizations often put dozens of services on a single wildcard cert.

### 2) Subdomain Finder (crt.sh)

Queries Certificate Transparency logs via crt.sh to find every subdomain that has ever had an SSL certificate issued — including expired certs and historical entries:

```
  [Certificate Transparency: example.com]

  [*] Querying crt.sh...
  [+] Found 12 unique subdomain(s):
    api.example.com
    dev.example.com
    mail.example.com
    staging.example.com
    www.example.com
```

Passive — sends no traffic to the target. CT logs often reveal internal, staging, and development subdomains that aren't publicly linked anywhere.

### 3) Subdomain Brute Force (DNS)

Tests 100+ common subdomain names against DNS to see which ones resolve. Runs 20 concurrent threads for speed:

```
  [DNS Brute Force: example.com]

  [+] www.example.com       -> 93.184.216.34
  [+] mail.example.com      -> 93.184.216.34
  [+] api.example.com       -> 93.184.216.34
  [+] dev.example.com       -> 10.0.0.5
```

Wordlist includes: www, mail, ftp, api, app, dev, staging, admin, portal, blog, shop, cdn, vpn, db, git, ci, auth, sso, status, monitor, grafana, kibana, and 80+ more.

Finds subdomains that may not appear in CT logs — e.g. internal services using self-signed certs or no SSL.

### 4) Reverse DNS Lookup

Finds hostnames associated with an IP address using two methods:

```
  [Reverse DNS: 8.8.8.8]

  [+] PTR Record: dns.google
  [*] Querying rapiddns.io...
  [+] Found 3 domain(s):
    dns.google
    google-public-dns-a.google.com
    ns1.google.com
```

PTR record lookup via `socket` plus rapiddns.io query for all domains that have ever pointed to the IP.

### 5) Full Recon

Runs all scans in sequence, deduplicates all findings, resolves every subdomain to its IP, then saves a combined report:

```
  [Full Recon Summary]

  [+] Total unique subdomains/domains found: 47

    api.example.com         93.184.216.34
    cdn.example.com         104.18.22.73
    dev.example.com         (no DNS)
    staging.example.com     10.0.0.5
    www.example.com         93.184.216.34

  [+] Saved to recon-results/example_com_full-recon_20260315_163000.txt
```

---

## Scan Comparison

| Scan | Method | Traffic to Target | Speed | Coverage |
|------|--------|-------------------|-------|----------|
| SSL/SNI | Direct HTTPS connection | Single request | Instant | Domains on the same cert |
| crt.sh | Third-party API | None | Fast | All historically issued certs |
| DNS Brute Force | DNS resolution | 100+ queries | Moderate | Limited to wordlist |
| Reverse DNS | PTR + third-party API | Minimal | Fast | IPs only |
| Full Recon | All of the above | Yes | Moderate | Best combined coverage |

---

## Output

Each scan creates a timestamped file in `recon-results/`:

```
recon-results/
  example_com_ssl-sni_20260315_160000.txt
  example_com_crtsh_20260315_160500.txt
  example_com_bruteforce_20260315_161000.txt
  8_8_8_8_reverse-dns_20260315_161500.txt
  example_com_full-recon_20260315_163000.txt
```

Files contain one entry per line. Full Recon saves automatically — other scans prompt you to save.

---

## Domain Input

The script cleans up input automatically:

| Input | Parsed As |
|-------|-----------|
| `google.com` | `google.com` |
| `https://google.com` | `google.com` |
| `http://google.com/path` | `google.com` |
| `google.com:8080` | `google.com` |
| `  google.com  ` | `google.com` |

---

## Troubleshooting

| Issue | Cause | Fix |
|-------|-------|-----|
| Missing pyfiglet | Not installed | `pip install pyfiglet` |
| SSL connection timeout | Domain has no port 443 or network blocking | Check connectivity |
| crt.sh returns nothing | Service temporarily overloaded or very new domain | Retry in a few minutes |
| DNS brute force finds nothing | Domain doesn't use common subdomain names | Try crt.sh scan instead |
| Reverse DNS no results | IP has no PTR record or not indexed by rapiddns | Expected for many IPs |
| Permission errors on Windows | No write access to directory | Run as Administrator |

---

## Dependencies

| Package | Purpose |
|---------|---------|
| `pyfiglet` | ASCII art banner |

Built-in modules used: `ssl` (certificate inspection), `socket` (DNS resolution, reverse lookups), `http.client` (HTTPS requests to crt.sh and rapiddns.io), `threading` (concurrent DNS brute force).
