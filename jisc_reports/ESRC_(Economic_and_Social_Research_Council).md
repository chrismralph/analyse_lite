# GTI Analysis Report
Generated on: 2026-07-31 13:04:41


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of UK Academic Domain Assets

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Source Data:** VirusTotal / GTI Aggregated Telemetry  

---

## I. Executive Summary

This report delivers an in-depth threat intelligence evaluation of three target primary domains within the United Kingdom academic infrastructure domain space (`.ac.uk`): [devolution.ac.uk](https://www.virustotal.com/gui/domain/devolution.ac.uk), [genomicsnetwork.ac.uk](https://www.virustotal.com/gui/domain/genomicsnetwork.ac.uk), and [understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/understandingsociety.ac.uk). 

Across all evaluated targets, **0 out of 91 security vendors** flagged the primary domains or associated subdomains as malicious. The overall assessment verdict across all target domains is **UNDETECTED** with a **NONE** severity rating. Historical IP resolution telemetry reveals standard enterprise hosting patterns, including transitions toward major Content Delivery Networks (CDNs) such as Cloudflare, alongside legacy hosting infrastructure (e.g., DigitalOcean and independent academic hosters).

While no immediate active compromise, malicious payload delivery, or malicious infrastructure command-and-control (C2) activity was observed in the current telemetry batch, academic sub-domains and associated PDF repository assets require ongoing passive monitoring due to the frequent target profile academic institutions present for credential phishing and watering-hole attacks.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or active Cyber Campaigns** were identified or directly linked to the evaluated domains:
* [devolution.ac.uk](https://www.virustotal.com/gui/domain/devolution.ac.uk)
* [genomicsnetwork.ac.uk](https://www.virustotal.com/gui/domain/genomicsnetwork.ac.uk)
* [understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/understandingsociety.ac.uk)

### Threat Landscape Context
Academic research domains are historically vulnerable to spear-phishing campaigns (e.g., APT28, Cobalt Alley, or threat groups targeting IP/research data). However, no historical or current telemetry in this dataset indicates these specific domains have been hijacked for malicious C2 hosting, redirect chains, or malware staging.

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Actions

1. **Maintain Standard Infrastructure Monitoring:** Continue routine DNS and SSL/TLS monitoring for changes in domain registration, unexpected subdomain creation, or sudden shifts in IP hosting providers.
2. **CDN Proxy Awareness:** Note that [understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/understandingsociety.ac.uk) routes traffic through Cloudflare edge infrastructure ([104.18.42.4](https://www.virustotal.com/gui/ip-address/104.18.42.4), [172.64.145.252](https://www.virustotal.com/gui/ip-address/172.64.145.252)). Defensive rules must account for shared CDN IP addresses to avoid false-positive blocking.
3. **URL Sanitization & Parsing Rules:** The URL [https://www.understandingsociety.ac.uk/;](https://www.virustotal.com/gui/url/d046ab548d00cac456258fd9e7f308d33440297a0c721459be2698dcea787ec6) contains trailing syntax artifacts (`;`). Ensure Web Application Firewalls (WAF) properly handle trailing URI parameters to prevent parameter pollution bypasses.

---

### YARA Detection Rules

While no malicious files were extracted, academic domains frequently host PDF briefings (such as [http://devolution.ac.uk/pdfdata/Briefing%2024%20-%20Hussain-Miller.pdf](https://www.virustotal.com/gui/url/2e1d8ee2a07e7bec17c5a2549d73b68760d32378f4bc04424967e452076237a0)). The following baseline hunting YARA rule is provided to detect weaponized PDF elements (e.g., embedded JavaScript or automatic execution triggers) commonly disguised as academic documents:

```yara
rule Hunt_Suspicious_Academic_PDF_Elements {
    meta:
        description = "Detects PDF files containing suspicious embedded objects or execution vectors frequently exploited in academic lures"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $pdf_header = "%PDF-"
        $js_obj = "/JS"
        $javascript = "/JavaScript"
        $openaction = "/OpenAction"
        $launch = "/Launch"
    condition:
        $pdf_header at 0 and (2 of ($js_obj, $javascript, $openaction, $launch))
}
```

---

### Network Blocklist Candidates

> **Note:** **No malicious IPs or domains were identified.** The infrastructure listed below represents benign academic hosting and CDN network locations. Blocking these items outright is **NOT recommended**, as doing so would cause operational disruption to legitimate academic resources. They are documented here solely for infrastructure visibility.

#### Observed Associated Domains & Subdomains (Benign / Allowlist Candidates):
* [devolution.ac.uk](https://www.virustotal.com/gui/domain/devolution.ac.uk)
* [www.devolution.ac.uk](https://www.virustotal.com/gui/domain/www.devolution.ac.uk)
* [genomicsnetwork.ac.uk](https://www.virustotal.com/gui/domain/genomicsnetwork.ac.uk)
* [www.genomicsnetwork.ac.uk](https://www.virustotal.com/gui/domain/www.genomicsnetwork.ac.uk)
* [understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/understandingsociety.ac.uk)
* [www.understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/www.understandingsociety.ac.uk)

#### Resolved Infrastructure IP Addresses (Observe Only):
* [172.64.145.252](https://www.virustotal.com/gui/ip-address/172.64.145.252) (Cloudflare CDN)
* [104.18.42.4](https://www.virustotal.com/gui/ip-address/104.18.42.4) (Cloudflare CDN)
* [104.18.11.236](https://www.virustotal.com/gui/ip-address/104.18.11.236) (Cloudflare CDN)
* [104.18.10.236](https://www.virustotal.com/gui/ip-address/104.18.10.236) (Cloudflare CDN)
* [185.151.44.159](https://www.virustotal.com/gui/ip-address/185.151.44.159) (Historical Hosting)
* [141.0.165.36](https://www.virustotal.com/gui/ip-address/141.0.165.36) (Historical Hosting)
* [155.245.93.238](https://www.virustotal.com/gui/ip-address/155.245.93.238) (Historical Academic Hosting)
* [167.71.223.55](https://www.virustotal.com/gui/ip-address/167.71.223.55) (DigitalOcean Infrastructure)
* [91.197.228.236](https://www.virustotal.com/gui/ip-address/91.197.228.236) (Historical Hosting)
* [69.59.150.146](https://www.virustotal.com/gui/ip-address/69.59.150.146) (Historical Hosting)

---

## IV. Key Threats Identified

Threat analysis indicates no active malicious payloads, binary execution, or severity-rated vulnerabilities in the provided dataset. Findings are categorized accordingly:

### High Severity
* *None Identified.*

### Medium Severity
* *None Identified.*

### Low Severity
* *None Identified.*

### Informational / Low Risk
* **Malformed URL Query Strings:** Telemetry recorded [https://www.understandingsociety.ac.uk/;](https://www.virustotal.com/gui/url/d046ab548d00cac456258fd9e7f308d33440297a0c721459be2698dcea787ec6). Malformed URLs carrying trailing punctuation are typically caused by web crawler parsing errors or user copy-paste errors, but present no inherent danger unless processed insecurely by backend application routers.

---

## V. Undetected / Benign Observations

A detailed granular analysis of all three target infrastructure profiles confirms benign status across security vendors:

### Target 1: [devolution.ac.uk](https://www.virustotal.com/gui/domain/devolution.ac.uk)
* **Verdict:** 0/91 Vendors (UNDETECTED | Severity: NONE)
* **Associated URLs Analysed:**
  * [https://devolution.ac.uk/](https://www.virustotal.com/gui/url/be4dabfc22d7e8e4ca0a841bed0854eb6d77cad3df2e466b743f7297b209e0a4) (0/93 vendors)
  * [http://devolution.ac.uk/](https://www.virustotal.com/gui/url/cbd71631f0f332c031007f31b9e7e7ebd32be59ad60167447655d0f01523e7ff) (0/93 vendors)
  * [http://devolution.ac.uk/pdfdata/Briefing%2024%20-%20Hussain-Miller.pdf](https://www.virustotal.com/gui/url/2e1d8ee2a07e7bec17c5a2549d73b68760d32378f4bc04424967e452076237a0) (0/98 vendors)
* **Subdomain Map:**
  * [devolution.ac.uk](https://www.virustotal.com/gui/domain/devolution.ac.uk)
  * [www.devolution.ac.uk](https://www.virustotal.com/gui/domain/www.devolution.ac.uk)
* **Assessment:** Serves public policy research documents and academic briefings. Host infrastructure demonstrates clean reputation scores.

---

### Target 2: [genomicsnetwork.ac.uk](https://www.virustotal.com/gui/domain/genomicsnetwork.ac.uk)
* **Verdict:** 0/91 Vendors (UNDETECTED | Severity: NONE)
* **Associated URLs Analysed:**
  * [http://genomicsnetwork.ac.uk/](https://www.virustotal.com/gui/url/b4a46a113da2dcc84740ea82f7269256c0c86b45e3f4a12fa2bf281ab11bb7e5) (0/92 vendors)
  * [https://genomicsnetwork.ac.uk/](https://www.virustotal.com/gui/url/2c0998528ceef786c87fa6c0c09f9b18e202390bf10c8f5d4c93cb297f42c30c) (0/92 vendors)
* **IP Resolutions Profile:**
  * [167.71.223.55](https://www.virustotal.com/gui/ip-address/167.71.223.55) *(Resolved: May 11, 2024)*
  * [91.197.228.236](https://www.virustotal.com/gui/ip-address/91.197.228.236) *(Resolved: Dec 12, 2019)*
  * [69.59.150.146](https://www.virustotal.com/gui/ip-address/69.59.150.146) *(Resolved: Mar 07, 2014)*
* **Subdomain Map:**
  * [genomicsnetwork.ac.uk](https://www.virustotal.com/gui/domain/genomicsnetwork.ac.uk)
  * [www.genomicsnetwork.ac.uk](https://www.virustotal.com/gui/domain/www.genomicsnetwork.ac.uk)
* **Assessment:** Domain maps to legitimate research network resources. Historical resolutions show standard hosting migrations without suspicious IP hopping.

---

### Target 3: [understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/understandingsociety.ac.uk)
* **Verdict:** 0/91 Vendors (UNDETECTED | Severity: NONE)
* **Associated URLs Analysed:**
  * [https://understandingsociety.ac.uk/](https://www.virustotal.com/gui/url/a4be55d33921c77436068d4cef9baf570d2f3ef1f8f39e39d6b7ebefdd77d7cf) (0/92 vendors)
  * [http://understandingsociety.ac.uk/](https://www.virustotal.com/gui/url/84afa27af155497da55da5fdf544f1bd60e96141f93bd39031249a2f4968e018) (0/92 vendors)
  * [https://www.understandingsociety.ac.uk/](https://www.virustotal.com/gui/url/52c0cc38f55305cf3cb48775e5e71da86ae54c07a9e59bc3ebd77a14ec4bc42b) (0/92 vendors)
  * [http://www.understandingsociety.ac.uk/](https://www.virustotal.com/gui/url/8733e4cc79cacbd9cd59bf18d83e146b8b2fd39fa9c201b9dbc5a8f228fc0dc5) (0/92 vendors)
  * [https://www.understandingsociety.ac.uk/;](https://www.virustotal.com/gui/url/d046ab548d00cac456258fd9e7f308d33440297a0c721459be2698dcea787ec6) (0/94 vendors)
* **IP Resolutions Profile:**
  * [172.64.145.252](https://www.virustotal.com/gui/ip-address/172.64.145.252) *(Resolved: May 29, 2026)*
  * [104.18.42.4](https://www.virustotal.com/gui/ip-address/104.18.42.4) *(Resolved: May 29, 2026)*
  * [104.18.11.236](https://www.virustotal.com/gui/ip-address/104.18.11.236) *(Resolved: May 28, 2026)*
  * [104.18.10.236](https://www.virustotal.com/gui/ip-address/104.18.10.236) *(Resolved: May 28, 2026)*
  * [185.151.44.159](https://www.virustotal.com/gui/ip-address/185.151.44.159) *(Resolved: Mar 26, 2024)*
  * [141.0.165.36](https://www.virustotal.com/gui/ip-address/141.0.165.36) *(Resolved: Aug 22, 2019)*
  * [155.245.93.238](https://www.virustotal.com/gui/ip-address/155.245.93.238) *(Resolved: Jun 09, 2015)*
* **Subdomain Map:**
  * [understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/understandingsociety.ac.uk)
  * [www.understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/www.understandingsociety.ac.uk)
* **Assessment:** Reflects active infrastructure hosted securely behind Cloudflare reverse proxies, providing modern DDoS protection and edge security capabilities.

---

## Target (DOMAIN): [devolution.ac.uk](https://www.virustotal.com/gui/domain/devolution.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://devolution.ac.uk/](https://www.virustotal.com/gui/url/be4dabfc22d7e8e4ca0a841bed0854eb6d77cad3df2e466b743f7297b209e0a4) *(Verdict: 0/93 malicious)*
  - [http://devolution.ac.uk/](https://www.virustotal.com/gui/url/cbd71631f0f332c031007f31b9e7e7ebd32be59ad60167447655d0f01523e7ff) *(Verdict: 0/93 malicious)*
  - [http://devolution.ac.uk/pdfdata/Briefing%2024%20-%20Hussain-Miller.pdf](https://www.virustotal.com/gui/url/2e1d8ee2a07e7bec17c5a2549d73b68760d32378f4bc04424967e452076237a0) *(Verdict: 0/98 malicious)*
- **Subdomains**:
  - [devolution.ac.uk](https://www.virustotal.com/gui/domain/devolution.ac.uk)
  - [www.devolution.ac.uk](https://www.virustotal.com/gui/domain/www.devolution.ac.uk)
---
## Target (DOMAIN): [genomicsnetwork.ac.uk](https://www.virustotal.com/gui/domain/genomicsnetwork.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://genomicsnetwork.ac.uk/](https://www.virustotal.com/gui/url/b4a46a113da2dcc84740ea82f7269256c0c86b45e3f4a12fa2bf281ab11bb7e5) *(Verdict: 0/92 malicious)*
  - [https://genomicsnetwork.ac.uk/](https://www.virustotal.com/gui/url/2c0998528ceef786c87fa6c0c09f9b18e202390bf10c8f5d4c93cb297f42c30c) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [167.71.223.55](https://www.virustotal.com/gui/ip-address/167.71.223.55) *(Date: 2024-05-11)*
  - [91.197.228.236](https://www.virustotal.com/gui/ip-address/91.197.228.236) *(Date: 2019-12-12)*
  - [69.59.150.146](https://www.virustotal.com/gui/ip-address/69.59.150.146) *(Date: 2014-03-07)*
- **Subdomains**:
  - [genomicsnetwork.ac.uk](https://www.virustotal.com/gui/domain/genomicsnetwork.ac.uk)
  - [www.genomicsnetwork.ac.uk](https://www.virustotal.com/gui/domain/www.genomicsnetwork.ac.uk)
---
## Target (DOMAIN): [understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/understandingsociety.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://understandingsociety.ac.uk/](https://www.virustotal.com/gui/url/a4be55d33921c77436068d4cef9baf570d2f3ef1f8f39e39d6b7ebefdd77d7cf) *(Verdict: 0/92 malicious)*
  - [http://understandingsociety.ac.uk/](https://www.virustotal.com/gui/url/84afa27af155497da55da5fdf544f1bd60e96141f93bd39031249a2f4968e018) *(Verdict: 0/92 malicious)*
  - [https://www.understandingsociety.ac.uk/](https://www.virustotal.com/gui/url/52c0cc38f55305cf3cb48775e5e71da86ae54c07a9e59bc3ebd77a14ec4bc42b) *(Verdict: 0/92 malicious)*
  - [http://www.understandingsociety.ac.uk/](https://www.virustotal.com/gui/url/8733e4cc79cacbd9cd59bf18d83e146b8b2fd39fa9c201b9dbc5a8f228fc0dc5) *(Verdict: 0/92 malicious)*
  - [https://www.understandingsociety.ac.uk/;](https://www.virustotal.com/gui/url/d046ab548d00cac456258fd9e7f308d33440297a0c721459be2698dcea787ec6) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [172.64.145.252](https://www.virustotal.com/gui/ip-address/172.64.145.252) *(Date: 2026-05-29)*
  - [104.18.42.4](https://www.virustotal.com/gui/ip-address/104.18.42.4) *(Date: 2026-05-29)*
  - [104.18.11.236](https://www.virustotal.com/gui/ip-address/104.18.11.236) *(Date: 2026-05-28)*
  - [104.18.10.236](https://www.virustotal.com/gui/ip-address/104.18.10.236) *(Date: 2026-05-28)*
  - [185.151.44.159](https://www.virustotal.com/gui/ip-address/185.151.44.159) *(Date: 2024-03-26)*
  - [141.0.165.36](https://www.virustotal.com/gui/ip-address/141.0.165.36) *(Date: 2019-08-22)*
  - [155.245.93.238](https://www.virustotal.com/gui/ip-address/155.245.93.238) *(Date: 2015-06-09)*
- **Subdomains**:
  - [understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/understandingsociety.ac.uk)
  - [www.understandingsociety.ac.uk](https://www.virustotal.com/gui/domain/www.understandingsociety.ac.uk)
---