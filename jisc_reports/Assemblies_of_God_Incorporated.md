# GTI Analysis Report
Generated on: 2026-07-31 12:45:57


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This report provides an in-depth Cyber Threat Intelligence (CTI) evaluation of the infrastructure and domain assets associated with **Missio Dei** educational entities, specifically targeting the primary domain assets [missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk) and [missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/missiodeicollege.ac.uk). 

Based on aggregated threat intelligence data from VirusTotal / Google Threat Intelligence (GTI) as of July 31, 2026, **no malicious detections or vendor flags (0/91 and 0/92 vendor coverage)** were recorded across any of the assessed domains, subdomains, associated URLs, or IP address resolutions. Both domains carry an overall assessment verdict of **UNDETECTED** with a **NONE** severity rating.

### Key Infrastructure Trends:
1. **Cloud Migration & Proxying**: Telemetry indicates a resolution shift for [missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk) toward Cloudflare reverse-proxy infrastructure ([172.67.184.28](https://www.virustotal.com/gui/ip-address/172.67.184.28) and [104.21.72.122](https://www.virustotal.com/gui/ip-address/104.21.72.122)), enhancing DDoS mitigation and SSL termination.
2. **Shared Legacy Hosting Infrastructure**: Both domains historically shared underlying hosting on IP address [85.92.92.50](https://www.virustotal.com/gui/ip-address/85.92.92.50) (recorded in May 2021). [missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/missiodeicollege.ac.uk) also holds historical telemetry pointing to IP [91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49).
3. **Standard Administrative Endpoint Footprint**: The infrastructure exposes typical cPanel management and mail endpoints (e.g., [cpanel.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpanel.missiodei.ac.uk), [webmail.missiodei.ac.uk](https://www.virustotal.com/gui/domain/webmail.missiodei.ac.uk)). While clean, exposed webmail/cPanel endpoints represent frequent targets for brute-force and phishing campaigns aimed at UK academic (.ac.uk) institutions.

---

## II. Threat Actors and Campaigns

Currently, **no active Threat Actors or explicit Adversary Campaigns** are directly linked to [missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk) or [missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/missiodeicollege.ac.uk) within the analyzed dataset.

### Threat Landscape Context:
* **Targeting of Academic Sector (.ac.uk)**: Although no specific Advanced Persistent Threat (APT) or cybercrime group is currently correlated with these assets, educational institutions routinely face targeting from threat actors focused on credential harvesting, business email compromise (BEC), and initial access brokerage (IAB) via cPanel/Webmail exploitation.
* **Exposed Administrative Attack Surface**: The existence of public subdomains such as [cpanel.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpanel.missiodei.ac.uk) and [webdisk.missiodei.ac.uk](https://www.virustotal.com/gui/domain/webdisk.missiodei.ac.uk) increases potential exposure to automated vulnerability scanners used by opportunistic threat actors (e.g., initial access brokers searching for vulnerable administrative portals).

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps:

1. **Enforce Multi-Factor Authentication (MFA)**:
   * Mandate MFA on all webmail and administrative interfaces, specifically [webmail.missiodei.ac.uk](https://www.virustotal.com/gui/domain/webmail.missiodei.ac.uk) and [cpanel.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpanel.missiodei.ac.uk).
2. **Restrict Access to Administrative Subdomains**:
   * Restrict access to administrative controls ([cpanel.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpanel.missiodei.ac.uk) and [webdisk.missiodei.ac.uk](https://www.virustotal.com/gui/domain/webdisk.missiodei.ac.uk)) via IP allowlisting, VPN enforcement, or Cloudflare Zero Trust Access controls.
3. **Email Security Posture Enforcement**:
   * Verify robust SPF, DKIM, and DMARC (`p=reject`) policies on both [missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk) and [missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/missiodeicollege.ac.uk) to prevent spoofing and domain abuse in email campaigns.

### YARA Detection Rule Syntax
To proactively detect potential web shell deployments or unauthorized authentication capture forms targeting cPanel/Webmail environments on educational web servers, the following YARA rule is drafted:

```yara
rule Hunt_Educational_cPanel_Phish_Or_Webshell {
    meta:
        description = "Detects generic web shells and fake authentication portals targeting educational cPanel webmail environments"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $cpanel1 = "cPanel, Inc." ascii wide nocase
        $cpanel2 = "cpanel_login" ascii wide nocase
        $phish1 = "type=\"password\"" ascii wide nocase
        $phish2 = "name=\"login\"" ascii wide nocase
        $shell1 = "system($_GET[" ascii wide
        $shell2 = "eval(base64_decode(" ascii wide
        $shell3 = "passthru(" ascii wide
    condition:
        (any of ($cpanel*) and all of ($phish*)) or (any of ($shell*))
}
```

### Network Monitoring & Watchlist Candidates
Although these infrastructure components are clean, security operations centers (SOC) should monitor traffic involving legacy or proxy IPs for anomalous activity:

* **Domains/Subdomains to Monitor**:
  * [missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk)
  * [missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/missiodeicollege.ac.uk)
  * [cpanel.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpanel.missiodei.ac.uk)
  * [webmail.missiodei.ac.uk](https://www.virustotal.com/gui/domain/webmail.missiodei.ac.uk)
  * [mail.missiodei.ac.uk](https://www.virustotal.com/gui/domain/mail.missiodei.ac.uk)
  * [mail.missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/mail.missiodeicollege.ac.uk)
* **IP Addresses for Telemetry Watchlists**:
  * [172.67.184.28](https://www.virustotal.com/gui/ip-address/172.67.184.28) *(Cloudflare edge)*
  * [104.21.72.122](https://www.virustotal.com/gui/ip-address/104.21.72.122) *(Cloudflare edge)*
  * [85.92.92.50](https://www.virustotal.com/gui/ip-address/85.92.92.50) *(Historical hosting endpoint)*
  * [91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49) *(Historical hosting endpoint)*

---

## IV. Key Threats Identified

A breakdown of potential threat vectors based on severity evaluation across the telemetry is provided below:

### 1. Critical & High Severity Threats
* **None Identified**: No malicious payloads, binary executables, web shells, or compromised file hashes were flagged in the dataset for either domain.

### 2. Medium Severity Concerns (Attack Surface Exposure)
* **Exposed Administrative Portals**:
  * **Endpoints**: [cpanel.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpanel.missiodei.ac.uk), [webdisk.missiodei.ac.uk](https://www.virustotal.com/gui/domain/webdisk.missiodei.ac.uk), [cpcalendars.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.missiodei.ac.uk).
  * **Risk Assessment**: Standard hosting endpoints created by cPanel setups. If left exposed to the public internet without rate-limiting or MFA, these endpoints are vulnerable to automated dictionary attacks and password spraying campaigns.

### 3. Low Severity / Informational Observations
* **Historical Infrastructure Linkage**:
  * Shared historical IP resolution on [85.92.92.50](https://www.virustotal.com/gui/ip-address/85.92.92.50) links both [missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk) and [missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/missiodeicollege.ac.uk). This indicates a shared domain ownership or hosting migration path.

---

## V. Undetected/Benign Observations

All infrastructure components analyzed within this dataset currently maintain a benign/clean status. Below is a detailed breakdown of the validated assets and their infrastructure roles:

### Evaluated Domains & Verdict Analysis
* **[missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk)**:
  * **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED)
  * **Role**: Primary domain asset.
* **[missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/missiodeicollege.ac.uk)**:
  * **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED)
  * **Role**: Secondary domain asset / organizational alias.

### Associated Web Resources & HTTP Endpoints
* [https://www.missiodei.ac.uk/](https://www.virustotal.com/gui/url/a05670964f08ff9bc07346831b7cf36fdaaae3a9ee561a670a3e51e6c9916358) *(Verdict: 0/91 malicious)* - Secure HTTPS web endpoint.
* [http://missiodei.ac.uk/](https://www.virustotal.com/gui/url/fd57318482bbe8f0a7296ae6c7f587f1fc0deb9bf1d2f3a85f6a676cc179e787) *(Verdict: 0/91 malicious)* - HTTP apex entry point.
* [http://www.missiodei.ac.uk/](https://www.virustotal.com/gui/url/52d8c28f0e8debb649a1707873f844bcd0552763d0d108a414c6d9f89e585afb) *(Verdict: 0/92 malicious)* - Standard web redirect/landing endpoint.

### Resolving Infrastructure IPs
* **[172.67.184.28](https://www.virustotal.com/gui/ip-address/172.67.184.28)** & **[104.21.72.122](https://www.virustotal.com/gui/ip-address/104.21.72.122)** (Active as of 2026-04-01):
  * Cloudflare Content Delivery Network (CDN) / Reverse Proxy IP addresses associated with [missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk).
* **[85.92.92.50](https://www.virustotal.com/gui/ip-address/85.92.92.50)** (Active as of 2021-05-14):
  * Legacy web hosting IP supporting both [missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk) and [missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/missiodeicollege.ac.uk).
* **[91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49)** (Active as of 2021-04-03):
  * Legacy resolution IP specific to [missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/missiodeicollege.ac.uk).

### Discovered Subdomains Analysis
The following subdomains represent benign infrastructure sub-services:
* **[www.missiodei.ac.uk](https://www.virustotal.com/gui/domain/www.missiodei.ac.uk)** & **[www.missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/www.missiodeicollege.ac.uk)**: Standard web front-ends.
* **[mail.missiodei.ac.uk](https://www.virustotal.com/gui/domain/mail.missiodei.ac.uk)** & **[mail.missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/mail.missiodeicollege.ac.uk)**: Dedicated mail exchange hostnames.
* **[webmail.missiodei.ac.uk](https://www.virustotal.com/gui/domain/webmail.missiodei.ac.uk)**: Web-based email client entry portal.
* **[cpanel.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpanel.missiodei.ac.uk)**: Web hosting control panel login portal.
* **[webdisk.missiodei.ac.uk](https://www.virustotal.com/gui/domain/webdisk.missiodei.ac.uk)**: WebDAV / file management service interface.
* **[cpcalendars.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.missiodei.ac.uk)**: cPanel calendar sync service interface.

---

## Target (DOMAIN): [missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.missiodei.ac.uk/](https://www.virustotal.com/gui/url/a05670964f08ff9bc07346831b7cf36fdaaae3a9ee561a670a3e51e6c9916358) *(Verdict: 0/91 malicious)*
  - [http://missiodei.ac.uk/](https://www.virustotal.com/gui/url/fd57318482bbe8f0a7296ae6c7f587f1fc0deb9bf1d2f3a85f6a676cc179e787) *(Verdict: 0/91 malicious)*
  - [http://www.missiodei.ac.uk/](https://www.virustotal.com/gui/url/52d8c28f0e8debb649a1707873f844bcd0552763d0d108a414c6d9f89e585afb) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.184.28](https://www.virustotal.com/gui/ip-address/172.67.184.28) *(Date: 2026-04-01)*
  - [104.21.72.122](https://www.virustotal.com/gui/ip-address/104.21.72.122) *(Date: 2026-04-01)*
  - [85.92.92.50](https://www.virustotal.com/gui/ip-address/85.92.92.50) *(Date: 2021-05-14)*
- **Subdomains**:
  - [missiodei.ac.uk](https://www.virustotal.com/gui/domain/missiodei.ac.uk)
  - [webdisk.missiodei.ac.uk](https://www.virustotal.com/gui/domain/webdisk.missiodei.ac.uk)
  - [webmail.missiodei.ac.uk](https://www.virustotal.com/gui/domain/webmail.missiodei.ac.uk)
  - [mail.missiodei.ac.uk](https://www.virustotal.com/gui/domain/mail.missiodei.ac.uk)
  - [cpcalendars.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.missiodei.ac.uk)
  - [cpanel.missiodei.ac.uk](https://www.virustotal.com/gui/domain/cpanel.missiodei.ac.uk)
  - [www.missiodei.ac.uk](https://www.virustotal.com/gui/domain/www.missiodei.ac.uk)
---
## Target (DOMAIN): [missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/missiodeicollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [85.92.92.50](https://www.virustotal.com/gui/ip-address/85.92.92.50) *(Date: 2021-05-14)*
  - [91.197.228.49](https://www.virustotal.com/gui/ip-address/91.197.228.49) *(Date: 2021-04-03)*
- **Subdomains**:
  - [www.missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/www.missiodeicollege.ac.uk)
  - [mail.missiodeicollege.ac.uk](https://www.virustotal.com/gui/domain/mail.missiodeicollege.ac.uk)
---