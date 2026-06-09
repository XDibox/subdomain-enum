import urllib.error
import urllib.request
from dataclasses import dataclass

from config import HTTP_TIMEOUT, TAKEOVER_FINGERPRINTS

_UA = 'Mozilla/5.0 (compatible; subdomain-enum/1.0)'


@dataclass
class ProbeResult:
    fqdn:       str
    url:        str
    status:     int
    title:      str       = ''
    takeover:   str       = ''    # service name if vulnerable
    server:     str       = ''


def _extract_title(body: str) -> str:
    import re
    m = re.search(r'<title[^>]*>([^<]{1,80})</title>', body, re.IGNORECASE)
    return m.group(1).strip() if m else ''


def _check_takeover(body: str, cname: str) -> str:
    for service, (cname_hint, body_hint) in TAKEOVER_FINGERPRINTS.items():
        if cname_hint in cname or body_hint.lower() in body.lower():
            return service
    return ''


def probe(fqdn: str) -> ProbeResult | None:
    for scheme in ('https', 'http'):
        url = f'{scheme}://{fqdn}'
        try:
            req = urllib.request.Request(url, headers={'User-Agent': _UA})
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                body   = resp.read(8192).decode('utf-8', errors='replace')
                status = resp.status
                server = resp.headers.get('Server', '')
                title  = _extract_title(body)
                takeover = _check_takeover(body, fqdn)
                return ProbeResult(fqdn=fqdn, url=url, status=status,
                                   title=title, takeover=takeover, server=server)
        except urllib.error.HTTPError as e:
            return ProbeResult(fqdn=fqdn, url=url, status=e.code)
        except Exception:
            continue
    return None
