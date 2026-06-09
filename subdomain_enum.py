#!/usr/bin/env python3
"""
Subdomain Enumerator
Resolves subdomains via DNS brute-force, probes alive ones over HTTP/S,
and detects potential subdomain takeover vulnerabilities.
"""

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from colorama import Fore, Style, init

from config import DEFAULT_WORDLIST, HTTP_PROBE
from core.prober import ProbeResult, probe
from core.resolver import DNSResult, resolve_all

init(autoreset=True)

BANNER = f"""{Fore.CYAN}
╔══════════════════════════════════════════════════╗
║   Subdomain Enumerator                           ║
║   DNS brute-force + HTTP probe + takeover detect ║
║   github.com/XDibox/subdomain-enum               ║
╚══════════════════════════════════════════════════╝
{Style.RESET_ALL}"""


def _parse_args():
    p = argparse.ArgumentParser(description='Subdomain Enumerator')
    p.add_argument('domain',       help='Target domain (e.g. example.com)')
    p.add_argument('-w', '--wordlist', default=DEFAULT_WORDLIST)
    p.add_argument('--no-probe',   action='store_true', help='Skip HTTP probing')
    p.add_argument('-o', '--output', default=None, help='Export results to JSON')
    return p.parse_args()


def _load_wordlist(path: str) -> list[str]:
    try:
        with open(path, encoding='utf-8') as f:
            return [l.strip() for l in f if l.strip() and not l.startswith('#')]
    except FileNotFoundError:
        print(f"{Fore.RED}[!] Wordlist not found: {path}{Style.RESET_ALL}")
        sys.exit(1)


def main():
    args   = _parse_args()
    domain = args.domain.lstrip('*.').strip()
    print(BANNER)

    wordlist = _load_wordlist(args.wordlist)
    print(f"{Fore.CYAN}[*] Target   : {domain}")
    print(f"[*] Wordlist : {len(wordlist)} entries")
    print(f"[*] Probing  : {'yes' if not args.no_probe else 'no'}")
    print(f"\n[*] Resolving...{Style.RESET_ALL}\n")

    dns_results: list[DNSResult] = []

    def on_found(r: DNSResult):
        ips = ', '.join(r.ips[:3])
        print(f"  {Fore.GREEN}✔{Style.RESET_ALL}  {r.fqdn:<40}  {ips}")
        dns_results.append(r)

    resolve_all(domain, wordlist, on_found=on_found)

    probe_results: dict[str, ProbeResult] = {}

    if not args.no_probe and dns_results:
        print(f"\n{Fore.CYAN}[*] Probing {len(dns_results)} resolved subdomains...{Style.RESET_ALL}\n")
        with ThreadPoolExecutor(max_workers=20) as pool:
            futures = {pool.submit(probe, r.fqdn): r for r in dns_results}
            for future in as_completed(futures):
                pr = future.result()
                if pr:
                    probe_results[pr.fqdn] = pr
                    takeover_flag = f"  {Fore.RED}⚠ TAKEOVER? ({pr.takeover}){Style.RESET_ALL}" if pr.takeover else ''
                    title = f'  [{pr.title[:40]}]' if pr.title else ''
                    print(f"  {Fore.YELLOW}{pr.status}{Style.RESET_ALL}  {pr.url:<45}{title}{takeover_flag}")

    # ── Summary ────────────────────────────────────────────────────────
    takeovers = [pr for pr in probe_results.values() if pr.takeover]

    print(f"\n{Fore.CYAN}{'═' * 64}")
    print(f"  RESULTS  |  {domain}")
    print(f"  Resolved : {len(dns_results)}   Alive : {len(probe_results)}   Takeover risk : {len(takeovers)}")
    print(f"{'═' * 64}{Style.RESET_ALL}")

    if takeovers:
        print(f"\n{Fore.RED}  ⚠ POTENTIAL SUBDOMAIN TAKEOVERS:{Style.RESET_ALL}")
        for pr in takeovers:
            print(f"  {Fore.RED}▸{Style.RESET_ALL} {pr.fqdn}  →  {pr.takeover}")

    print(f"\n{Fore.GREEN}  RESOLVED SUBDOMAINS:{Style.RESET_ALL}")
    for r in sorted(dns_results, key=lambda x: x.subdomain):
        pr   = probe_results.get(r.fqdn)
        http = f"  HTTP {pr.status}" if pr else ''
        ips  = ', '.join(r.ips[:2])
        print(f"  {r.fqdn:<40}  {ips}{http}")

    print()

    if args.output:
        report = {
            'domain':    domain,
            'timestamp': datetime.now().isoformat(),
            'resolved':  [
                {
                    'subdomain': r.subdomain,
                    'fqdn':      r.fqdn,
                    'ips':       r.ips,
                    'http':      {
                        'status':   probe_results[r.fqdn].status,
                        'url':      probe_results[r.fqdn].url,
                        'title':    probe_results[r.fqdn].title,
                        'takeover': probe_results[r.fqdn].takeover,
                        'server':   probe_results[r.fqdn].server,
                    } if r.fqdn in probe_results else None,
                }
                for r in dns_results
            ],
        }
        with open(args.output, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"{Fore.GREEN}[+] Saved to: {args.output}{Style.RESET_ALL}")


if __name__ == '__main__':
    main()
