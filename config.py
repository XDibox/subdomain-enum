import os

DNS_SERVERS    = ['8.8.8.8', '1.1.1.1', '9.9.9.9']
REQUEST_TIMEOUT = 3      # seconds per DNS query
MAX_WORKERS    = 50      # concurrent resolution threads
HTTP_TIMEOUT   = 5       # seconds per HTTP probe
HTTP_PROBE     = True    # probe alive subdomains over HTTP/S

DEFAULT_WORDLIST = os.path.join(os.path.dirname(__file__), 'wordlists', 'subdomains.txt')

# CNAME values that indicate a potential subdomain takeover
# Service name → fingerprint string in CNAME or HTTP body
TAKEOVER_FINGERPRINTS = {
    'GitHub Pages':    ['github.io', "There isn't a GitHub Pages site here"],
    'Heroku':          ['herokudns.com', 'herokussl.com', 'No such app'],
    'Netlify':         ['netlify.com', 'netlify.app', 'Not found'],
    'Shopify':         ['myshopify.com', "Sorry, this shop is currently unavailable"],
    'AWS S3':          ['s3.amazonaws.com', 'NoSuchBucket'],
    'Azure':           ['azurewebsites.net', 'azure-api.net'],
    'Fastly':          ['fastly.net', 'Fastly error'],
    'Pantheon':        ['pantheonsite.io', "The gods are wise"],
    'Cargo':           ['cargocollective.com', '404 Not Found'],
    'Tumblr':          ['domains.tumblr.com', "Whatever you were looking for doesn't live here"],
    'Zendesk':         ['zendesk.com', "Help Center Closed"],
    'Surge.sh':        ['surge.sh', "project not found"],
}
