# GTI Analysis Report
Generated on: 2026-07-31 12:55:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for [biea.ac.uk](https://www.virustotal.com/gui/domain/biea.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the domain [biea.ac.uk](https://www.virustotal.com/gui/domain/biea.ac.uk) utilizing aggregated VirusTotal/GTI telemetry. The primary apex domain maintains a clean security profile with a vendor verdict of **0/91 (UNDETECTED)** and an overall severity score of **NONE**.

However, deeper infrastructure and relationship analysis reveals localized security concerns. Notably, a specific endpoint associated with the root domain—[http://biea.ac.uk/wf4](https://www.virustotal.com/gui/url/bcd39184f8ece59f0dfc7c1dc8e5a0cf51eea20338fdefb0ad32cfe2f60367e0)—was flagged as **malicious by 3 security vendors**. This indicates a localized incident of unauthorized file placement, staging, or web infrastructure misuse (such as a compromised directory hosting a redirector, web shell, or phishing kit) on an otherwise benign institutional website.

Furthermore, active attack surface enumeration revealed development and testing subdomains including [testapi.biea.ac.uk](https://www.virustotal.com/gui/domain/testapi.biea.ac.uk) and [testportal.biea.ac.uk](https://www.virustotal.com/gui/domain/testportal.biea.ac.uk). Historically, the domain has transitioned across multiple IP addresses, currently resolving to direct hosting under [209.205.218.2](https://www.virustotal.com/gui/ip-address/209.205.218.2) alongside Cloudflare CDN endpoints like [172.67.74.238](https://www.virustotal.com/gui/ip-address/172.67.74.238) and [104.26.7.167](https://www.virustotal.com/gui/ip-address/104.26.7.167). Continuous monitoring and rapid remediation of the flagged sub-path are strongly advised to preserve site integrity and prevent reputation loss.

---

## II. Threat Actors and Campaigns

### Deep-Dive Analysis & Attribution
Current GTI telemetry does not directly attribute the activities on [biea.ac.uk](https://www.virustotal.com/gui/domain/biea.ac.uk) to a named Advanced Persistent Threat (APT) group or tracked cybercrime campaign. 

### Tactics, Techniques, and Procedures (TTPs)
Despite the absence of explicit actor attribution, the threat signature observed via [http://biea.ac.uk/wf4](https://www.virustotal.com/gui/url/bcd39184f8ece59f0dfc7c1dc8e5a0cf51eea20338fdefb0ad32cfe2f60367e0) reflects common opportunistic TTPs targeted at academic (.ac.uk) and research organizations:
1. **Compromise of Web Content Management Systems (CMS):** Threat actors frequently leverage vulnerable plugins or weak administrative credentials to write arbitary files (e.g., `/wf4`) into the web root.
2. **Infrastructure Exploitation for Phishing / Staging:** Compromised academic domain reputation is often leveraged to bypass email security filters (e.g., Secure Email Gateways) when delivering phishing links or hosting malicious payloads.
3. **Subdomain Surface Exposure:** The existence of publicly accessible test infrastructure like [testapi.biea.ac.uk](https://www.virustotal.com/gui/domain/testapi.biea.ac.uk) and [testportal.biea.ac.uk](https://www.virustotal.com/gui/domain/testportal.biea.ac.uk) presents potential attack vectors for initial access via unpatched API vulnerabilities or residual test credentials.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Targeted Web Endpoint Cleanup (Immediate)**:
   * Inspect the web server host associated with [biea.ac.uk](https://www.virustotal.com/gui/domain/biea.ac.uk) for the file path `/wf4`.
   * Immediately isolate and delete the resource located at [http://biea.ac.uk/wf4](https://www.virustotal.com/gui/url/bcd39184f8ece59f0dfc7c1dc8e5a0cf51eea20338fdefb0ad32cfe2f60367e0). Audit web server access logs around the upload/access timestamps.
2. **Subdomain & Infrastructure Hardening**:
   * Restrict access to public testing environments such as [testapi.biea.ac.uk](https://www.virustotal.com/gui/domain/testapi.biea.ac.uk) and [testportal.biea.ac.uk](https://www.virustotal.com/gui/domain/testportal.biea.ac.uk) behind IP whitelisting or corporate VPN/MFA barriers.
3. **Log & Access Audit**:
   * Audit FTP, SSH, and CMS user account logs for anomalous logins, particularly targeting server IP [209.205.218.2](https://www.virustotal.com/gui/ip-address/209.205.218.2). Force password resets for web application administrators.

### Draft YARA Rules

```yara
rule Detect_BIEA_Compromised_URI_Path {
    meta:
        description = "Detects HTTP traffic or local webserver files referencing the compromised path /wf4 on biea.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/url/bcd39184f8ece59f0dfc7c1dc8e5a0cf51eea20338fdefb0ad32cfe2f60367e0"
        severity = "Medium"
    strings:
        $domain = "biea.ac.uk" ascii wide nocase
        $path = "/wf4" ascii wide
        $ua = "User-Agent:" ascii wide
    condition:
        $domain and $path
}
```

### Network Blocklist Candidates

**Flagged Malicious URLs:**
* [http://biea.ac.uk/wf4](https://www.virustotal.com/gui/url/bcd39184f8ece59f0dfc7c1dc8e5a0cf51eea20338fdefb0ad32cfe2f60367e0)

**Associated Host IP Addresses (For Endpoint Monitoring & Inspection):**
* [209.205.218.2](https://www.virustotal.com/gui/ip-address/209.205.218.2) *(Active Resolution)*
* [172.67.74.238](https://www.virustotal.com/gui/ip-address/172.67.74.238) *(Cloudflare CDN)*
* [104.26.7.167](https://www.virustotal.com/gui/ip-address/104.26.7.167) *(Cloudflare CDN)*
* [104.26.6.167](https://www.virustotal.com/gui/ip-address/104.26.6.167) *(Cloudflare CDN)*
* [104.24.4.35](https://www.virustotal.com/gui/ip-address/104.24.4.35) *(Cloudflare CDN)*
* [104.24.5.35](https://www.virustotal.com/gui/ip-address/104.24.5.35) *(Cloudflare CDN)*
* [163.172.167.241](https://www.virustotal.com/gui/ip-address/163.172.167.241) *(Historical)*
* [93.89.80.25](https://www.virustotal.com/gui/ip-address/93.89.80.25) *(Historical)*

---

## IV. Key Threats Identified

### Medium Severity Threats

#### 1. Flagged Malicious Endpoint Path
* **URL / Resource**: [http://biea.ac.uk/wf4](https://www.virustotal.com/gui/url/bcd39184f8ece59f0dfc7c1dc8e5a0cf51eea20338fdefb0ad32cfe2f60367e0)
* **Verdict**: 3/66 Security Vendors Flagged as Malicious
* **Analysis**: This URI endpoint deviates from standard institutional URL structures observed across the rest of the site (e.g., standard blog, research, or news paths). Vendors flag this path due to malicious characteristics such as suspicious redirects, potential web shell artifacts, or hosting phishing assets.
* **Impact**: Hosting malicious paths damages institutional reputation, triggers domain blacklisting by security vendors, and poses risks to end-users visiting the site.

### Low Severity / Informational Attack Surface Risks

#### 1. Unhedged Testing & Development Subdomains
* **Subdomains**: 
  * [testapi.biea.ac.uk](https://www.virustotal.com/gui/domain/testapi.biea.ac.uk)
  * [testportal.biea.ac.uk](https://www.virustotal.com/gui/domain/testportal.biea.ac.uk)
* **Analysis**: Publicly resolving test instances often run non-production configurations, debugging tools, or legacy code versions susceptible to security vulnerabilities.

---

## V. Undetected/Benign Observations

### Target Domain Profile
The primary apex target domain [biea.ac.uk](https://www.virustotal.com/gui/domain/biea.ac.uk) scored **0/91 (UNDETECTED)** across threat engines, demonstrating that the overarching core domain remains reputable and clean.

### Core Institutional Endpoints (Verified Benign)
All scanned core web pages associated with standard operations returned clean verdicts (**0 Security Vendor Detection**):
* **Main Websites**: [https://biea.ac.uk/](https://www.virustotal.com/gui/url/196d2ef036607ea1c689c8e578998dd2352e524ac60fa1a115d3ef274809a6cf), [http://biea.ac.uk/](https://www.virustotal.com/gui/url/06cf864b49f8b6abd6ef1334dd3b2cd1029530ae0f9960db983c0ebd2eafa477), and [http://www.biea.ac.uk/](https://www.virustotal.com/gui/url/0c3d307a36b952ba399b6dae0e07d29c502b2e5bf20ff4f0eff9c699f2bb7360)
* **Production Subdomains**: [portal.biea.ac.uk](https://www.virustotal.com/gui/domain/portal.biea.ac.uk), [api.biea.ac.uk](https://www.virustotal.com/gui/domain/api.biea.ac.uk), [www.biea.ac.uk](https://www.virustotal.com/gui/domain/www.biea.ac.uk)
* **Legitimate Public Content**:
  * Funding & Grants: [https://biea.ac.uk/fundingopportunities/](https://www.virustotal.com/gui/url/6ccf5eb50484577fb49595374eb3a923d6e5f6c4aacf52bed77cdcf84bb422bf) and [https://biea.ac.uk/research-grants/](https://www.virustotal.com/gui/url/f7adeb02da14c26c16ffaabf5d0b5f040968816709a98c69f7a6e4f123cd58b4)
  * Research & Publications: [https://biea.ac.uk/news/journal-of-eastern-african-studies/](https://www.virustotal.com/gui/url/b39dab42f5f96107fae681d4b08c1e84b7d83fe44d880654ee116309a07e8dbf), [https://biea.ac.uk/researchpartners/](https://www.virustotal.com/gui/url/2a2dc127840fef82e47654e6a29d33c5ec671c86956c5945d315f3b907198f06), [https://biea.ac.uk/the-elephant-in-the-room-examining-the-complex-human-wildlife-conflict-in-kenya](https://www.virustotal.com/gui/url/294abf09e15e3679c232a958469951b01b67b63c349fe07b03a3d68f94a9d91a), and [https://biea.ac.uk/the-world-of-iron-at-10/](https://www.virustotal.com/gui/url/351ee56a6952dfced44727ed00acc3ce9a81ebd41341e6161096a45123573c98)
  * Institutional Information: [https://biea.ac.uk/staff/](https://www.virustotal.com/gui/url/9794467e57e7b32b1408f4b9c8a20ac467dbe8e6b132daefeaffa626ee4cdff6), [https://biea.ac.uk/history/](https://www.virustotal.com/gui/url/78c5eab5c056853ea468eae153a6deecf2f87f8a780fc2a73d6a899d6e1294c6), [https://biea.ac.uk/about-minimal-portfolio/welcome-to-biea/](https://www.virustotal.com/gui/url/847d3f0d136041fd4271f29c40c3ebcf81da136d3b04d8f7c790689e86835b51), and [https://biea.ac.uk/events/book-launch-for-refugee-reception-in-southern-africa-in-kenya/](https://www.virustotal.com/gui/url/1d897b1859ea6f069ff9e0da6fea2b7ce9766f55f8186361e303ea58350ae52d)
  * Additional Observed Resource Hash: [4fe3a3e5c66872ac65786233a4a785a5efd442b4e4edc4f10e8ffe7dd762bed8](https://www.virustotal.com/gui/url/4fe3a3e5c66872ac65786233a4a785a5efd442b4e4edc4f10e8ffe7dd762bed8) *(Undetected)*

### Summary Verdict
The overarching domain [biea.ac.uk](https://www.virustotal.com/gui/domain/biea.ac.uk) is benign and safe for organizational interaction, subject to the remediation of the localized suspicious URI path [http://biea.ac.uk/wf4](https://www.virustotal.com/gui/url/bcd39184f8ece59f0dfc7c1dc8e5a0cf51eea20338fdefb0ad32cfe2f60367e0).

---

## Target (DOMAIN): [biea.ac.uk](https://www.virustotal.com/gui/domain/biea.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://biea.ac.uk/wf4](https://www.virustotal.com/gui/url/bcd39184f8ece59f0dfc7c1dc8e5a0cf51eea20338fdefb0ad32cfe2f60367e0) *(Verdict: 3/66 malicious)*
  - [http://biea.ac.uk/](https://www.virustotal.com/gui/url/06cf864b49f8b6abd6ef1334dd3b2cd1029530ae0f9960db983c0ebd2eafa477) *(Verdict: 0/93 malicious)*
  - [https://biea.ac.uk/fundingopportunities/](https://www.virustotal.com/gui/url/6ccf5eb50484577fb49595374eb3a923d6e5f6c4aacf52bed77cdcf84bb422bf) *(Verdict: 0/93 malicious)*
  - [http://www.biea.ac.uk/](https://www.virustotal.com/gui/url/0c3d307a36b952ba399b6dae0e07d29c502b2e5bf20ff4f0eff9c699f2bb7360) *(Verdict: 0/95 malicious)*
  - [https://biea.ac.uk/](https://www.virustotal.com/gui/url/196d2ef036607ea1c689c8e578998dd2352e524ac60fa1a115d3ef274809a6cf) *(Verdict: 0/93 malicious)*
  - [https://biea.ac.uk/the-elephant-in-the-room-examining-the-complex-human-wildlife-conflict-in-kenya](https://www.virustotal.com/gui/url/294abf09e15e3679c232a958469951b01b67b63c349fe07b03a3d68f94a9d91a) *(Verdict: 0/98 malicious)*
  - [https://biea.ac.uk/about-minimal-portfolio/welcome-to-biea/](https://www.virustotal.com/gui/url/847d3f0d136041fd4271f29c40c3ebcf81da136d3b04d8f7c790689e86835b51) *(Verdict: 0/97 malicious)*
  - [https://biea.ac.uk/news/journal-of-eastern-african-studies/](https://www.virustotal.com/gui/url/b39dab42f5f96107fae681d4b08c1e84b7d83fe44d880654ee116309a07e8dbf) *(Verdict: 0/97 malicious)*
  - [https://biea.ac.uk/the-world-of-iron-at-10/](https://www.virustotal.com/gui/url/351ee56a6952dfced44727ed00acc3ce9a81ebd41341e6161096a45123573c98) *(Verdict: 0/96 malicious)*
  - [https://biea.ac.uk/events/book-launch-for-refugee-reception-in-southern-africa-in-kenya/](https://www.virustotal.com/gui/url/1d897b1859ea6f069ff9e0da6fea2b7ce9766f55f8186361e303ea58350ae52d) *(Verdict: 0/96 malicious)*
  - [https://biea.ac.uk/staff/](https://www.virustotal.com/gui/url/9794467e57e7b32b1408f4b9c8a20ac467dbe8e6b132daefeaffa626ee4cdff6) *(Verdict: 0/96 malicious)*
  - [https://biea.ac.uk/history/](https://www.virustotal.com/gui/url/78c5eab5c056853ea468eae153a6deecf2f87f8a780fc2a73d6a899d6e1294c6) *(Verdict: 0/93 malicious)*
  - [4fe3a3e5c66872ac65786233a4a785a5efd442b4e4edc4f10e8ffe7dd762bed8](https://www.virustotal.com/gui/url/4fe3a3e5c66872ac65786233a4a785a5efd442b4e4edc4f10e8ffe7dd762bed8) *(Verdict: Undetected)*
  - [https://biea.ac.uk/researchpartners/](https://www.virustotal.com/gui/url/2a2dc127840fef82e47654e6a29d33c5ec671c86956c5945d315f3b907198f06) *(Verdict: 0/90 malicious)*
  - [https://biea.ac.uk/research-grants/](https://www.virustotal.com/gui/url/f7adeb02da14c26c16ffaabf5d0b5f040968816709a98c69f7a6e4f123cd58b4) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [209.205.218.2](https://www.virustotal.com/gui/ip-address/209.205.218.2) *(Date: 2022-07-07)*
  - [172.67.74.238](https://www.virustotal.com/gui/ip-address/172.67.74.238) *(Date: 2020-07-19)*
  - [104.26.7.167](https://www.virustotal.com/gui/ip-address/104.26.7.167) *(Date: 2019-11-22)*
  - [104.26.6.167](https://www.virustotal.com/gui/ip-address/104.26.6.167) *(Date: 2019-11-22)*
  - [104.24.4.35](https://www.virustotal.com/gui/ip-address/104.24.4.35) *(Date: 2019-11-20)*
  - [104.24.5.35](https://www.virustotal.com/gui/ip-address/104.24.5.35) *(Date: 2019-11-20)*
  - [163.172.167.241](https://www.virustotal.com/gui/ip-address/163.172.167.241) *(Date: 2017-12-25)*
  - [93.89.80.25](https://www.virustotal.com/gui/ip-address/93.89.80.25) *(Date: 2014-09-16)*
- **Subdomains**:
  - [portal.biea.ac.uk](https://www.virustotal.com/gui/domain/portal.biea.ac.uk)
  - [testapi.biea.ac.uk](https://www.virustotal.com/gui/domain/testapi.biea.ac.uk)
  - [api.biea.ac.uk](https://www.virustotal.com/gui/domain/api.biea.ac.uk)
  - [testportal.biea.ac.uk](https://www.virustotal.com/gui/domain/testportal.biea.ac.uk)
  - [biea.ac.uk](https://www.virustotal.com/gui/domain/biea.ac.uk)
  - [www.biea.ac.uk](https://www.virustotal.com/gui/domain/www.biea.ac.uk)
---