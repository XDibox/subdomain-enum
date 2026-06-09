# Subdomain Enumerator

A fast subdomain brute-forcer with concurrent DNS resolution, HTTP/S probing, and automatic subdomain takeover detection. Zero external dependencies beyond `colorama`.

Built as a cybersecurity portfolio project demonstrating reconnaissance methodology and network enumeration techniques.

---

## Features

- **Concurrent DNS resolution** — 50 threads by default, resolves hundreds of subdomains in seconds
- **HTTP/S probing** — checks each resolved subdomain for live web services, extracts title and server header
- **Subdomain takeover detection** — identifies CNAMEs pointing to unclaimed services (GitHub Pages, Heroku, Netlify, AWS S3, Azure, Shopify, and more)
- **JSON export** — structured output for use in pentest reports or pipeline integration
- **Custom wordlists** — drop-in replacement for any wordlist format

---

## Architecture

```
subdomain-enum/
├── enum.py            # Entry point & orchestration
├── config.py          # DNS servers, timeouts, takeover fingerprints
├── core/
│   ├── resolver.py    # Concurrent DNS resolution via socket
│   └── prober.py      # HTTP/S probing + takeover fingerprint matching
└── wordlists/
    └── subdomains.txt # 120 common subdomain names
```

---

## Installation

```bash
git clone https://github.com/XDibox/subdomain-enum.git
cd subdomain-enum

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## Usage

```bash
# Basic scan (DNS + HTTP probe)
python3 subdomain_enum.py example.com

# DNS only, skip HTTP probing
python3 subdomain_enum.py example.com --no-probe

# Custom wordlist (compatible with SecLists format)
python3 subdomain_enum.py example.com -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt

# Export to JSON
python3 subdomain_enum.py example.com -o results.json
```

---

## Sample Output

```
[*] Target   : example.com
[*] Wordlist : 120 entries
[*] Probing  : yes

[*] Resolving...

  ✔  www.example.com                          93.184.216.34
  ✔  mail.example.com                         93.184.216.34
  ✔  dev.example.com                          192.0.2.1
  ✔  staging.example.com                      192.0.2.2

[*] Probing 4 resolved subdomains...

  200  https://www.example.com              [Example Domain]
  200  https://dev.example.com              [Dev — Login]
  404  https://staging.example.com            ⚠ TAKEOVER? (GitHub Pages)

════════════════════════════════════════════════════════════════
  RESULTS  |  example.com
  Resolved : 4   Alive : 3   Takeover risk : 1

  ⚠ POTENTIAL SUBDOMAIN TAKEOVERS:
  ▸ staging.example.com  →  GitHub Pages
```

---

## Subdomain Takeover Detection

The tool checks HTTP responses against known fingerprints for 12 services:

| Service | Detection |
|---------|-----------|
| GitHub Pages | CNAME `github.io` + body fingerprint |
| Heroku | CNAME `herokudns.com` + "No such app" |
| Netlify | CNAME `netlify.com` + "Not found" |
| AWS S3 | CNAME `s3.amazonaws.com` + "NoSuchBucket" |
| Azure | CNAME `azurewebsites.net` |
| Shopify, Fastly, Tumblr, Zendesk, Surge.sh, Cargo, Pantheon | Body fingerprints |

---

## License

MIT License — see [LICENSE](LICENSE) for details.
