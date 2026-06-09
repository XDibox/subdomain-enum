import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from config import MAX_WORKERS, REQUEST_TIMEOUT


@dataclass
class DNSResult:
    subdomain: str
    fqdn:      str
    ips:       list[str] = field(default_factory=list)
    cname:     str       = ''
    resolved:  bool      = False


def _resolve(fqdn: str, subdomain: str) -> DNSResult:
    result = DNSResult(subdomain=subdomain, fqdn=fqdn)
    try:
        socket.setdefaulttimeout(REQUEST_TIMEOUT)
        infos = socket.getaddrinfo(fqdn, None)
        ips = list({i[4][0] for i in infos})
        result.ips      = ips
        result.resolved = True
    except (socket.gaierror, socket.timeout):
        pass
    return result


def resolve_all(domain: str, wordlist: list[str],
                on_found=None) -> list[DNSResult]:
    found = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = {
            pool.submit(_resolve, f'{sub}.{domain}', sub): sub
            for sub in wordlist
        }
        for future in as_completed(futures):
            result = future.result()
            if result.resolved:
                found.append(result)
                if on_found:
                    on_found(result)

    found.sort(key=lambda r: r.subdomain)
    return found
