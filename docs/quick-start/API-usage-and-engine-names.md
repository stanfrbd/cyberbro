## Cyberbro API

* The API is available at `/api/` (or your custom prefix if you have changed it using the advanced options) and can be accessed via the GUI or command-line.

**There are currently 3 endpoints:**

* `/api/analyze` - Analyze a text and return analysis ID (JSON).
* `/api/is_analysis_complete/<analysis_id>` - Check if the analysis is complete (JSON).
* `/api/results/<analysis_id>` - Retrieve the results of a previous analysis (JSON).

---

### 1. Analyze Endpoint

Submit an observable (e.g., domain, IP, URL, hash) for analysis using one or more engines.

=== "cURL"

    ```bash title="Request"
    curl -X POST "http://localhost:5000/api/analyze" \
      -H "Content-Type: application/json" \
      -d '{
      "text": "cyberbro.net",
      "engines": ["reverse_dns", "rdap_whois"]
      }'
    ```

=== "Python"

    ```python title="Request"
    import requests
    import json

    url = "http://localhost:5000/api/analyze"
    headers = {"Content-Type": "application/json"}
    data = {
      "text": "cyberbro.net",
      "engines": ["reverse_dns", "rdap_whois"]
    }
    response = requests.post(url, headers=headers, data=json.dumps(data))
    print(response.json())
    ```

=== "JavaScript"

    ```javascript title="Request"
    fetch("http://localhost:5000/api/analyze", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        text: "cyberbro.net",
        engines: ["reverse_dns", "rdap_whois"]
      })
    })
    .then(response => response.json())
    .then(data => console.log(data));
    ```

=== "HTTP"

    ```http title="Request"
    POST /api/analyze HTTP/1.1
    Host: localhost:5000
    Content-Type: application/json

    {
      "text": "cyberbro.net",
      "engines": ["reverse_dns", "rdap_whois"]
    }
    ```

```json title="Example Response"
{
  "analysis_id": "e88de647-b153-4904-91e5-8f5c79174854",
  "link": "/results/e88de647-b153-4904-91e5-8f5c79174854"
}
```

---

### 2. Check Analysis Status Endpoint

Check if the analysis is complete by querying the status endpoint with the returned `analysis_id`.

=== "cURL"

    ```bash title="Request"
    curl "http://localhost:5000/api/is_analysis_complete/e88de647-b153-4904-91e5-8f5c79174854"
    ```

=== "Python"

    ```python title="Request"
    import requests

    url = "http://localhost:5000/api/is_analysis_complete/e88de647-b153-4904-91e5-8f5c79174854"
    response = requests.get(url)
    print(response.json())
    ```

=== "JavaScript"

    ```javascript title="Request"
    fetch("http://localhost:5000/api/is_analysis_complete/e88de647-b153-4904-91e5-8f5c79174854")
    .then(response => response.json())
    .then(data => console.log(data));
    ```

=== "HTTP"

    ```http title="Request"
    GET /api/is_analysis_complete/e88de647-b153-4904-91e5-8f5c79174854 HTTP/1.1
    Host: localhost:5000
    ```

```json title="Example Response"
{
  "complete": true
}
```

---

### 3. Retrieve Analysis Results Endpoint

Once the analysis is complete, retrieve the results using the `analysis_id`.

=== "cURL"

    ```bash title="Request"
    curl "http://localhost:5000/api/results/e88de647-b153-4904-91e5-8f5c79174854"
    ```

=== "Python"

    ```python title="Request"
    import requests

    url = "http://localhost:5000/api/results/e88de647-b153-4904-91e5-8f5c79174854"
    response = requests.get(url)
    print(response.json())
    ```

=== "JavaScript"

    ```javascript title="Request"
    fetch("http://localhost:5000/api/results/e88de647-b153-4904-91e5-8f5c79174854")
    .then(response => response.json())
    .then(data => console.log(data));
    ```

=== "HTTP"

    ```http title="Request"
    GET /api/results/e88de647-b153-4904-91e5-8f5c79174854 HTTP/1.1
    Host: localhost:5000
    ```

```json title="Example Response"
[
  {
  "observable": "cyberbro.net",
  "rdap_whois": {
    "abuse_contact": "registrar-abuse@cloudflare.com",
    "creation_date": "2024-12-20",
    "data_source": "rdap",
    "emails": [
      "registrar-abuse@cloudflare.com"
    ],
    "expiration_date": "2026-12-20",
    "link": "https://rdap.verisign.com/net/v1/domain/CYBERBRO.NET",
    "name_servers": [
      "anderson.ns.cloudflare.com",
      "lisa.ns.cloudflare.com"
    ],
    "organization": null,
    "registrant": null,
    "registrant_country": null,
    "registrant_email": null,
    "registrar": "Cloudflare, Inc.",
    "update_date": "2025-11-20"
  },
  "reverse_dns": {
    "reverse_dns": [
      "172.67.197.226",
      "104.21.42.7"
    ]
  },
  "reversed_success": true,
  "type": "FQDN"
  }
]
```

---

!!! tip  
    Always check the analysis status before retrieving results to ensure the analysis is complete.
    For more advanced usage, such as bypassing cache or customizing engine selection, refer to the sections below.


## Note about caching and ignoring cache
* The API results are cached for 24 hours by default. You can change this with the `API_CACHE_TIMEOUT` environment variable. Refer to this document for more details: [advanced options](https://docs.cyberbro.net/quick-start/Advanced-options-for-deployment).

* You can bypass caching for a specific request by including `"ignore_cache": true` in the data section of your request. Ignoring the cache will force the system to perform the analysis again. For example:


=== "cURL"

    ```bash title="Request with Cache Ignored"
    curl -X POST "http://localhost:5000/api/analyze" \
      -H "Content-Type: application/json" \
      -d '{
        "text": "cyberbro.net",
        "engines": ["reverse_dns", "rdap_whois"],
        "ignore_cache": true
      }'
    ```

=== "Python"

    ```python title="Request with Cache Ignored"
    import requests
    import json
    url = "http://localhost:5000/api/analyze"
    headers = {"Content-Type": "application/json"}
    data = {
        "text": "cyberbro.net",
        "engines": ["reverse_dns", "rdap_whois"],
        "ignore_cache": True
    }
    response = requests.post(url, headers=headers, data=json.dumps(data))
    print(response.json())
    ```

=== "JavaScript"

    ```javascript title="Request with Cache Ignored"
    fetch("http://localhost:5000/api/analyze", {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            text: "cyberbro.net",
            engines: ["reverse_dns", "rdap_whois"],
            ignore_cache: true
        })
    })
    .then(response => response.json())
    .then(data => console.log(data));
    ```

=== "HTTP"

    ```http title="Request with Cache Ignored"
    POST /api/analyze HTTP/1.1
    Host: localhost:5000
    Content-Type: application/json

    {
        "text": "cyberbro.net",
        "engines": ["reverse_dns", "rdap_whois"],
        "ignore_cache": true
    }
    ```

## List of usable engines and their description (just like in the HTML page)

!!! tip
    Use the property `name` for the API.

### Abusix
**Name**: `abusix`  
**Supports**: abuse, free_no_key  
**Explaination**: Checks abuse contact with Abusix for IP, reversed obtained IP for a given domain/URL, free, no API key

### Alienvault
**Name**: `alienvault`  
**Supports**: IP, free API key required  
**Explaination**: Checks Alienvault for IP, domain, URL, hash, free API key required

### AbuseIPDB
**Name**: `abuseipdb`  
**Supports**: IP, free API key required  
**Explaination**: Checks AbuseIPDB for IP, reversed obtained IP for a given domain/URL, free API key required

### Bad ASN Check
**Name**: `bad_asn`  
**Supports**: IP, risk, free_no_key  
**Explaination**: Malicious ASN detection (free, no API key). Checks if IP's ASN is listed in Spamhaus ASNDROP, Brianhama Bad ASN databases, or LETHAL-FORENSICS ASN Blacklist (VPN/anonymization services). Requires ipapi, ipinfo, or ipquery engine for ASN data

### CrowdStrike
**Name**: `crowdstrike`  
**Supports**: hash, IP, domain, URL  
**Explaination**: Checks CrowdStrike for IP, domain, URL, hash, paid API key required with Flacon XDR and Falcon Intelligence licence

### CriminalIP
**Name**: `criminalip`  
**Supports**: IP, free or paid API key required  
**Explaination**: Checks CriminalIP for IP, reversed obtained IP for a given domain / URL, free or paid API key required

### crt.sh
**Name**: `crtsh`  
**Supports**: domain, URL, free_no_key  
**Explaination**: Checks crt.sh for known subdomain names based on TLS certificates for a given domain / URL, free, no API key

### DFIR-IRIS  
**Name**: `dfir_iris`  
**Supports** : domain,URL,IP,hash, free API key required  
**Explanation**: Searches DFIR-IRIS globally across all cases for indicators, free, API key required.  

### Github  
**Name**: `github`  
**Supports**: domain, URL, IP, hash, free_no_key, scraping  
**Explaination**: Get Github grep.app API search results for all types of observable, free, no API key  

### Google
**Name**: `google`  
**Supports**: domain, URL, IP, hash  
**Explaination**: Checks Google Custom Search Engine (CSE) API results for all types of observable, free API required

### Google DNS (common records)
**Name**: `google_dns`  
**Supports**: IP, domain, URL  
**Explaination**: Checks Google common DNS records (A, AAAA, CNAME, NS, MX, TXT - including SPF and DMARC, PTR) for IP, domain, URL, free, no API key

### Google Safe Browsing
**Name**: `google_safe_browsing`  
**Supports**: risk, domain, IP  
**Explaination**: Checks Google Safe Browsing, free API key required

### Hudson Rock
**Name**: `hudsonrock`  
**Supports**: domain, URL, email, free_no_key  
**Explaination**: Searches Hudson Rocks results for domains, URL, Email, free, no API key

### Ioc.One (HTML)
**Name**: `ioc_one_html`  
**Supports**: domain, URL, IP, hash, scraping  
**Explaination**: Scraps (can be long) Ioc.One HTML search results for all types of observable, free, no API key

### Ioc.One (PDF)
**Name**: `ioc_one_pdf`  
**Supports**: domain, URL, IP, hash, scraping  
**Explaination**: Scraps (can be long) Ioc.One PDF search results for all types of observable, free, no API key

### IPapi
**Name**: `ipapi`  
**Supports**: default, IP, risk, VPN, proxy, free API key required  
**Explaination**: Checks IPapi for IP, reversed obtained IP for a given domain/URL, free API key required

### IPinfo
**Name**: `ipinfo`  
**Supports**: IP  
**Explaination**: Checks IPinfo for IP, reversed obtained IP for a given domain/URL, free API key required

### IPquery
**Name**: `ipquery`  
**Supports**: IP, risk, VPN, proxy, free_no_key  
**Explaination**: Checks IPquery for IP, reversed obtained IP for a given domain/URL, free, no API key

### Microsoft Defender for Endpoint
**Name**: `mde`  
**Supports**: hash, IP, domain, URL  
**Explaination**: Checks Microsoft Defender for Endpoint, paid API info on Azure required

### Microsoft Tenant Check
**Name**: `ms_tenant_check`  
**Supports**: domain, email, free_no_key  
**Explanation**: Checks if a domain or email address is linked to a Microsoft Entra ID (Azure AD) tenant by querying the OpenID configuration endpoint. Also checks MX records via Google DNS to detect Office 365 email, free, no API key

### MISP
**Name**: `misp`  
**Supports**: IP, domain, URL, hash  
**Explaination**: Checks MISP for IP, domain, URL, hash, free API key required

### MISP-Feedback
**Name**: `misp_feedback`  
**Supports**: hash, IP, domain, free_no_key  
**Explaination**: Checks MISP-Feedback warninglists for IP, domain, hashes to identify false positives, free, no API key required

### NetAPI
**Name**: `netapi`  
**Supports**: risk, IP, domain, URL, free_no_key  
**Explaination**: Checks the NetAPI compromised lists for IP, domains, URL, free, no API key. An IP is checked against the addresses that attacked the NetAPI honeypot sensors in the last 48 hours, a domain against the live list of malware domains on sinkhole name servers, domains related to confirmed phishing and the CERT Polska list (a hostname also matches a listed parent domain). Without a key the API allows 30 requests a minute and 1,000 a day per IP; the engine spaces its requests to stay under the per-minute limit.

### Nogon

- **Name** `nogon`
- **Supports** IP addresses, domains, URLs, email addresses, browser extensions, and hashes
- **Configuration** Set the base URL and token for your self-hosted index. See the [Nogon API key guide](../api-keys/Get-Nogon-API-key.md).

### OpenCTI
**Name**: `opencti` 
**Supports**: domain, URL, IP, hash  
**Explaination**: Matches exact observable values, names, aliases and simple STIX patterns, and includes linked indicators. URL lookups use the host. API key required. See [matching behavior](../api-keys/Get-OpenCTI-API-key.md#matching-behavior).

### Phishtank
**Name**: `phishtank`  
**Supports**: risk, domain, URL, free_no_key  
**Explaination**: Checks Phishtank for domains, URL, free, no API key

### RDAP / Whois
**Name**: `rdap_whois`
**Supports**: default, abuse, domain, free_no_key
**Explaination**: Checks RDAP / Whois record for domain, URL, no API key required (uses RDAP with WHOIS fallback)

### Reverse DNS
**Name**: `reverse_dns`  
**Supports**: default, domain, IP, abuse, free_no_key  
**Explaination**: Performs a reverse DNS lookup for IP, domain, URL (on the Cyberbro machine)

### Reversing Labs Spectra Analyze
**Name**: `rl_analyze`  
**Supports**: domain, URL, IP, hash, paid API key required  
**Explanation**: Looks up observables in the Reversing Labs Spectra Analyze service, paid API key required

### Rösti
**Name**: `rosti`  
**Supports**: IP, domain, URL, email  
**Explaination**: Searches Rösti threat intelligence IOC data for observed values, API key required (see https://rosti.bin.re/api)

### Ransomware.Live
**Name**: `ransomware_live`  
**Supports**: domain, URL  
**Explanation**: Checks the Ransomware.Live Pro API to determine whether a domain has appeared as a ransomware victim on a data leak site (DLS), paid API key required (see https://www.ransomware.live/api)

### Shodan
**Name**: `shodan`  
**Supports**: ports, IP  
**Explaination**: Checks Shodan, reversed obtained IP for a given domain/URL, free API key required

### Spur.us
**Name**: `spur`  
**Supports**: VPN, proxy, paid API key required  
**Explaination**: Checks Spur.us for IP, reversed obtained IP for a given domain/URL, paid API key required

### ScanMalware
**Name**: `scanmalware`  
**Supports**: domain, URL, IP, free_no_key  
**Explaination**: Checks the ScanMalware archive of sandboxed URL scans for IP, domains, URL, free, no API key. A verdict is only reported for an address that was itself scanned, never one that a scan merely redirected to.

### ThreatFox
**Name**: `threatfox`  
**Supports**: IP, domain, URL, free  
**Explaination**: Checks ThreatFox by Abuse.ch for IP, domains, URL, free API key required

### URLscan
**Name**: `urlscan`  
**Supports**: domain, URL, IP, hash, free_no_key  
**Explaination**: Checks URLscan for all types of observable, free, no API key

### VirusTotal
**Name**: `virustotal`  
**Supports**: hash, risk, IP, domain, URL  
**Explaination**: Checks VirusTotal for IP, domain, URL, hash, free API key required

### VPNDetection
**Name**: `vpndetection`  
**Supports**: IP, VPN, free_no_key  
**Explaination**: Checks VPNDetection for IP, reversed obtained IP for a given domain / URL: VPN, Tor, privacy relay (such as iCloud Private Relay), country and ASN, free, no API key

### WebScout
**Name**: `webscout`  
**Supports**: IP, free or paid API key required  
**Explaination**: Checks WebScout for IP, reversed obtained IP for a given domain / URL, free or paid API key required
