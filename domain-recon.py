#!/usr/bin/env python3

import ssl
import socket
import os
import sys
import json
import threading
import http.client
import urllib.parse
from datetime import datetime

try:
    import pyfiglet
except ImportError:
    print("Missing required package: pyfiglet")
    print("Install it with: pip install pyfiglet")
    sys.exit(1)

lock = threading.Lock()


def print_banner():
    banner = pyfiglet.figlet_format("DomainRecon", font="slant")
    print("\033[96m" + banner + "\033[0m")
    print("\033[93m  Domain Reconnaissance Tool\033[0m")
    print("\033[90m  SSL info, subdomain enumeration,\033[0m")
    print("\033[90m  reverse DNS, and more.\033[0m")
    print()
    print("\033[90m  ─────────────────────────────────────────────\033[0m")
    print()


def print_success(msg):
    print(f"\033[92m  [+] {msg}\033[0m")


def print_info(msg):
    print(f"\033[94m  [*] {msg}\033[0m")


def print_warn(msg):
    print(f"\033[93m  [!] {msg}\033[0m")


def print_error(msg):
    print(f"\033[91m  [-] {msg}\033[0m")


def print_header(msg):
    print(f"\n\033[96m  [{msg}]\033[0m")


def print_divider():
    print("\033[90m  ─────────────────────────────────────────────\033[0m")


def clean_domain(domain):
    domain = domain.strip()
    domain = domain.replace("https://", "").replace("http://", "")
    domain = domain.split("/")[0]
    domain = domain.split(":")[0]
    return domain


def https_get(host, path, timeout=15):
    try:
        conn = http.client.HTTPSConnection(host, timeout=timeout)
        conn.request("GET", path, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "application/json, text/html, */*",
        })
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        conn.close()
        return resp.status, data
    except Exception as e:
        return None, str(e)


def ssl_sni_lookup(domain):
    print_header(f"SSL/SNI Info: {domain}")
    print()

    try:
        context = ssl.create_default_context()
        with context.wrap_socket(socket.socket(), server_hostname=domain) as sock:
            sock.settimeout(10)
            sock.connect((domain, 443))
            cert = sock.getpeercert()

        issuer_parts = cert.get("issuer", ())
        issuer = ""
        for part in issuer_parts:
            for key, value in part:
                if key == "organizationName":
                    issuer = value
                elif key == "commonName" and not issuer:
                    issuer = value

        subject_parts = cert.get("subject", ())
        common_name = ""
        for part in subject_parts:
            for key, value in part:
                if key == "commonName":
                    common_name = value

        not_before = cert.get("notBefore", "N/A")
        not_after = cert.get("notAfter", "N/A")
        serial = cert.get("serialNumber", "N/A")

        print_info(f"Common Name:  {common_name}")
        print_info(f"Issuer:       {issuer}")
        print_info(f"Valid From:   {not_before}")
        print_info(f"Valid Until:  {not_after}")
        print_info(f"Serial:       {serial}")

        san_entries = cert.get("subjectAltName", ())
        dns_names = [entry[1] for entry in san_entries if entry[0] == "DNS"]

        if dns_names:
            print()
            print_success(f"Found {len(dns_names)} DNS name(s) in certificate:")
            for name in sorted(dns_names):
                print(f"\033[92m    {name}\033[0m")
            return dns_names
        else:
            print()
            print_warn("No Subject Alternative Names found in certificate.")
            return []

    except ssl.SSLCertVerificationError as e:
        print_error(f"SSL verification failed: {e}")
        return []
    except socket.timeout:
        print_error(f"Connection timed out connecting to {domain}:443")
        return []
    except ConnectionRefusedError:
        print_error(f"Connection refused by {domain}:443")
        return []
    except socket.gaierror:
        print_error(f"Could not resolve hostname: {domain}")
        return []
    except Exception as e:
        print_error(f"SSL error: {e}")
        return []


def crtsh_lookup(domain):
    print_header(f"Certificate Transparency (crt.sh): {domain}")
    print()
    print_info("Querying crt.sh for issued certificates...")

    encoded = urllib.parse.quote(f"%.{domain}")
    status, data = https_get("crt.sh", f"/?q={encoded}&output=json")

    if status != 200:
        print_error(f"crt.sh returned HTTP {status}")
        return []

    try:
        entries = json.loads(data)
    except json.JSONDecodeError:
        print_error("Failed to parse crt.sh response.")
        return []

    subdomains = set()
    for entry in entries:
        name_value = entry.get("name_value", "")
        for name in name_value.split("\n"):
            name = name.strip().lower()
            if name and "*" not in name and name.endswith(domain.lower()):
                subdomains.add(name)

    sorted_subs = sorted(subdomains)
    if sorted_subs:
        print_success(f"Found {len(sorted_subs)} unique subdomain(s):")
        for sub in sorted_subs:
            print(f"\033[92m    {sub}\033[0m")
    else:
        print_warn("No subdomains found via crt.sh.")

    return sorted_subs


def reverse_dns_lookup(ip_address):
    print_header(f"Reverse DNS Lookup: {ip_address}")
    print()

    try:
        hostname, aliases, _ = socket.gethostbyaddr(ip_address)
        print_success(f"PTR Record: {hostname}")
        if aliases:
            print_info(f"Aliases:    {', '.join(aliases)}")
    except socket.herror:
        print_warn(f"No PTR record found for {ip_address}")
    except socket.gaierror:
        print_error(f"Invalid IP address: {ip_address}")

    print()
    print_info("Querying rapiddns.io for associated domains...")

    status, data = https_get("rapiddns.io", f"/s/{ip_address}?full=1")

    domains_found = set()
    if status == 200:
        import re
        pattern = r'<td>([a-zA-Z0-9][\w.-]*\.[a-zA-Z]{2,})</td>'
        matches = re.findall(pattern, data)
        for match in matches:
            domains_found.add(match.lower())

    if domains_found:
        sorted_domains = sorted(domains_found)
        print_success(f"Found {len(sorted_domains)} domain(s) associated with {ip_address}:")
        for d in sorted_domains:
            print(f"\033[92m    {d}\033[0m")
        return sorted_domains
    else:
        print_warn("No additional domains found via rapiddns.io.")
        return []


def dns_bruteforce(domain):
    print_header(f"DNS Subdomain Brute Force: {domain}")
    print()

    wordlist = [
        "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "mx",
        "ns1", "ns2", "ns3", "dns", "dns1", "dns2",
        "api", "app", "dev", "staging", "stage", "test", "beta", "demo",
        "admin", "panel", "portal", "dashboard", "cpanel", "whm",
        "blog", "forum", "shop", "store", "support", "help", "docs",
        "cdn", "media", "static", "assets", "img", "images", "files",
        "vpn", "remote", "gateway", "proxy", "firewall",
        "db", "database", "sql", "mysql", "mongo", "redis", "cache",
        "git", "svn", "repo", "ci", "jenkins", "build",
        "m", "mobile", "wap",
        "old", "new", "v2", "v3", "legacy", "backup", "bak",
        "auth", "login", "sso", "oauth", "id", "accounts",
        "calendar", "chat", "meet", "video", "conference",
        "status", "monitor", "grafana", "kibana", "prometheus",
        "cloud", "aws", "s3", "storage", "bucket",
        "internal", "intranet", "extranet", "private",
        "autodiscover", "autoconfig", "exchange", "owa",
        "web", "www2", "www3", "web1", "web2",
        "mx1", "mx2", "mail2", "smtp2",
        "relay", "outbound", "inbound",
        "pay", "payment", "billing", "checkout",
        "search", "analytics", "tracking", "log", "logs",
        "sandbox", "lab", "labs", "preview",
    ]

    print_info(f"Testing {len(wordlist)} common subdomains...")
    print()

    found = []
    total = len(wordlist)
    checked = [0]

    def check_subdomain(subdomain):
        if found_event.is_set():
            pass
        full = f"{subdomain}.{domain}"
        try:
            ip = socket.gethostbyname(full)
            with lock:
                found.append((full, ip))
                print_success(f"{full:<40} -> {ip}")
        except socket.gaierror:
            pass
        finally:
            with lock:
                checked[0] += 1
                progress = checked[0]
                if progress % 20 == 0 or progress == total:
                    pct = int(progress / total * 100)
                    print(f"\033[90m  [{progress}/{total}] {pct}% complete\033[0m")

    found_event = threading.Event()
    threads = []
    for word in wordlist:
        t = threading.Thread(target=check_subdomain, args=(word,))
        threads.append(t)
        t.start()
        if len([t for t in threads if t.is_alive()]) >= 20:
            for t in threads:
                t.join(timeout=5)
            threads = [t for t in threads if t.is_alive()]

    for t in threads:
        t.join(timeout=10)

    return [f for f, _ in found]


def full_recon(domain):
    print_header(f"Full Recon: {domain}")
    print_info("Running all scans...")

    all_subdomains = set()

    ssl_results = ssl_sni_lookup(domain)
    for s in ssl_results:
        if not s.startswith("*"):
            all_subdomains.add(s)

    print()
    print_divider()

    crt_results = crtsh_lookup(domain)
    all_subdomains.update(crt_results)

    print()
    print_divider()

    brute_results = dns_bruteforce(domain)
    all_subdomains.update(brute_results)

    print()
    print_divider()

    try:
        ip = socket.gethostbyname(domain)
        print()
        print_info(f"Main domain {domain} resolves to {ip}")
        reverse_dns_lookup(ip)
    except socket.gaierror:
        print_warn(f"Could not resolve {domain} to an IP for reverse lookup.")

    print()
    print_divider()
    print_header("Full Recon Summary")
    print()

    sorted_all = sorted(all_subdomains)
    print_success(f"Total unique subdomains/domains found: {len(sorted_all)}")
    print()
    for s in sorted_all:
        try:
            ip = socket.gethostbyname(s)
            print(f"\033[92m    {s:<45} {ip}\033[0m")
        except socket.gaierror:
            print(f"\033[90m    {s:<45} (no DNS)\033[0m")

    if sorted_all:
        save_results(domain, sorted_all, "full-recon")

    return sorted_all


def save_results(domain, results, scan_type):
    output_dir = "recon-results"
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    safe_domain = domain.replace(".", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(output_dir, f"{safe_domain}_{scan_type}_{timestamp}.txt")

    with open(filename, "w") as f:
        for item in sorted(results):
            f.write(item + "\n")

    print()
    print_success(f"Results saved to {filename}")


def main():
    print_banner()

    while True:
        print("\033[97m  ---- Menu ----\033[0m")
        print("    1) SSL/SNI Info")
        print("    2) Subdomain Finder (crt.sh)")
        print("    3) Subdomain Brute Force (DNS)")
        print("    4) Reverse DNS Lookup")
        print("    5) Full Recon (all scans)")
        print("    6) Quit")
        print()

        choice = input("\033[97m  Choose an option [1-6]: \033[0m").strip()

        if choice == "1":
            domain = input("\n\033[97m  Enter domain (e.g. google.com): \033[0m").strip()
            domain = clean_domain(domain)
            if not domain:
                print_error("No domain entered.")
            else:
                results = ssl_sni_lookup(domain)
                if results:
                    save_q = input("\n\033[97m  Save results? [y/N]: \033[0m").strip().lower()
                    if save_q == "y":
                        save_results(domain, results, "ssl-sni")
            print()

        elif choice == "2":
            domain = input("\n\033[97m  Enter domain (e.g. example.com): \033[0m").strip()
            domain = clean_domain(domain)
            if not domain:
                print_error("No domain entered.")
            else:
                results = crtsh_lookup(domain)
                if results:
                    save_q = input("\n\033[97m  Save results? [y/N]: \033[0m").strip().lower()
                    if save_q == "y":
                        save_results(domain, results, "crtsh")
            print()

        elif choice == "3":
            domain = input("\n\033[97m  Enter domain (e.g. example.com): \033[0m").strip()
            domain = clean_domain(domain)
            if not domain:
                print_error("No domain entered.")
            else:
                results = dns_bruteforce(domain)
                if results:
                    save_q = input("\n\033[97m  Save results? [y/N]: \033[0m").strip().lower()
                    if save_q == "y":
                        save_results(domain, results, "bruteforce")
            print()

        elif choice == "4":
            ip = input("\n\033[97m  Enter IP address (e.g. 8.8.8.8): \033[0m").strip()
            if not ip:
                print_error("No IP entered.")
            else:
                results = reverse_dns_lookup(ip)
                if results:
                    save_q = input("\n\033[97m  Save results? [y/N]: \033[0m").strip().lower()
                    if save_q == "y":
                        save_results(ip, results, "reverse-dns")
            print()

        elif choice == "5":
            domain = input("\n\033[97m  Enter domain (e.g. example.com): \033[0m").strip()
            domain = clean_domain(domain)
            if not domain:
                print_error("No domain entered.")
            else:
                full_recon(domain)
            print()

        elif choice in ("6", "q", "quit", "exit"):
            print()
            print_info("Goodbye!")
            print()
            break

        else:
            print_error("Invalid choice. Please enter 1-6.")
            print()


if __name__ == "__main__":
    main()
