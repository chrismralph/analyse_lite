# GTI Analysis Report
Generated on: 2026-07-31 13:14:13


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

An assessment of the domain target [vaughan.ac.uk](https://www.virustotal.com/gui/domain/vaughan.ac.uk) was conducted using aggregated intelligence telemetry from VirusTotal/GTI. As of the evaluation date, the target domain maintains a clean security posture with an overall vendor detection ratio of **0/91** (**UNDETECTED**, Severity: **NONE**).

Analysis of historical host telemetry indicates an infrastructure migration path transitioning across multiple hosting providers over time:
1. **SiteGround Web Hosting**: Observed around December 2019 via IP [77.104.129.74](https://www.virustotal.com/gui/ip-address/77.104.129.74).
2. **Google Cloud Platform (GCP)**: Observed around February 2020 via IP [35.246.65.89](https://www.virustotal.com/gui/ip-address/35.246.65.89).
3. **GitHub Pages / Fastly Content Delivery Infrastructure**: Observed actively in January 2026 via IP [185.199.220.112](https://www.virustotal.com/gui/ip-address/185.199.220.112).

Subdomain enumeration revealed standard administrative, management, and web-service interfaces, including [cpanel.vaughan.ac.uk](https://www.virustotal.com/gui/domain/cpanel.vaughan.ac.uk) and [webmail.vaughan.ac.uk](https://www.virustotal.com/gui/domain/webmail.vaughan.ac.uk). While no active malicious activities or malicious file associations were identified in the telemetry, operational risks persist regarding potential credential harvesting targeting these exposed management endpoints and potential subdomain takeover vectors on legacy host records.

---

## II. Threat Actors and Campaigns

Based on current telemetry and attribution datasets:
* **Identified Threat Actors**: **None**. There are no direct associations between [vaughan.ac.uk](https://www.virustotal.com/gui/domain/vaughan.ac.uk) and known Advanced Persistent Threat (APT) groups or cybercrime threat actors.
* **Identified Campaigns**: **None**. No active phishing campaigns, malware delivery operations, or C2 infrastructure operations were linked to [vaughan.ac.uk](https://www.virustotal.com/gui/domain/vaughan.ac.uk) or its subdomains.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Subdomain Hygiene and Takeover Prevention**:
   * Inspect and decommission legacy or development subdomains such as [temp.vaughan.ac.uk](https://www.virustotal.com/gui/domain/temp.vaughan.ac.uk) if they are no longer in active use to eliminate DNS pointing vulnerabilities.
2. **Administrative Access Protection**:
   * Enforce Multi-Factor Authentication (MFA) and implement strict IP rate limiting/geofencing on public-facing control interfaces, specifically [cpanel.vaughan.ac.uk](https://www.virustotal.com/gui/domain/cpanel.vaughan.ac.uk) and [webmail.vaughan.ac.uk](https://www.virustotal.com/gui/domain/webmail.vaughan.ac.uk).
3. **DNS and Infrastructure Audit**:
   * Verify that historical DNS A-records referencing legacy hosting IPs ([35.246.65.89](https://www.virustotal.com/gui/ip-address/35.246.65.89) and [77.104.129.74](https://www.virustotal.com/gui/ip-address/77.104.129.74)) are fully removed to prevent IP reuse exploitation by external actors.

### Proactive Detection YARA Syntax

The following YARA rule is drafted to detect potential credential harvesting phishing kits or unauthorized web shell artifacts that target or impersonate the academic institution's infrastructure:

```yara
rule ThreatIntel_Academic_Phishing_Kit_Detection {
    meta:
        description = "Detects phishing templates or web artifacts targeting academic subdomains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "vaughan.ac.uk"
    strings:
        $domain = "vaughan.ac.uk" ascii wide nocase
        $ep_webmail = "webmail.vaughan.ac.uk" ascii wide nocase
        $ep_cpanel = "cpanel.vaughan.ac.uk" ascii wide nocase
        
        $phish_kw1 = "login_pass" ascii wide nocase
        $phish_kw2 = "passwd" ascii wide nocase
        $phish_kw3 = "redirect_to" ascii wide nocase
    condition:
        $domain and (1 of ($ep_*)) and (1 of ($phish_kw*))
}
```

### Network Monitoring & Watchlist Candidates

While no entities are currently classified as malicious blocklist targets, the following domain and IP entities should be added to organizational Threat Intelligence Platform (TIP) watchlists for security monitoring:

* **Target Domains**:
  * [vaughan.ac.uk](https://www.virustotal.com/gui/domain/vaughan.ac.uk)
  * [www.vaughan.ac.uk](https://www.virustotal.com/gui/domain/www.vaughan.ac.uk)
  * [cpanel.vaughan.ac.uk](https://www.virustotal.com/gui/domain/cpanel.vaughan.ac.uk)
  * [webmail.vaughan.ac.uk](https://www.virustotal.com/gui/domain/webmail.vaughan.ac.uk)
  * [cpcontacts.vaughan.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.vaughan.ac.uk)
  * [temp.vaughan.ac.uk](https://www.virustotal.com/gui/domain/temp.vaughan.ac.uk)
* **Associated Infrastructure (Resolution Watchlist)**:
  * [185.199.220.112](https://www.virustotal.com/gui/ip-address/185.199.220.112) (Active CDN / GitHub Pages resolution)
  * [35.246.65.89](https://www.virustotal.com/gui/ip-address/35.246.65.89) (Historical Google Cloud)
  * [77.104.129.74](https://www.virustotal.com/gui/ip-address/77.104.129.74) (Historical SiteGround)

---

## IV. Key Threats Identified

No malicious executable files, malware samples, or malicious scripts were observed directly attached to [vaughan.ac.uk](https://www.virustotal.com/gui/domain/vaughan.ac.uk) in the telemetry provided. Categorization by threat level is detailed below:

* **CRITICAL SEVERITY THREATS**: None identified.
* **HIGH SEVERITY THREATS**: None identified.
* **MEDIUM SEVERITY THREATS**: None identified.
* **LOW / INFORMATIONAL RISKS**: 
  * Exposure of administrative services ([cpanel.vaughan.ac.uk](https://www.virustotal.com/gui/domain/cpanel.vaughan.ac.uk), [webmail.vaughan.ac.uk](https://www.virustotal.com/gui/domain/webmail.vaughan.ac.uk)) represents an operational attack surface vector susceptible to brute-force or credential stuffing attacks if unmonitored.
  * Temporary subdomains ([temp.vaughan.ac.uk](https://www.virustotal.com/gui/domain/temp.vaughan.ac.uk)) represent potential attack surface sprawl.

---

## V. Undetected / Benign Observations

The core assessment confirms that [vaughan.ac.uk](https://www.virustotal.com/gui/domain/vaughan.ac.uk) is currently **Undetected (0/91 flags)** and benign across major security vendors.

### Infrastructure & Resolution Breakdown
* **[185.199.220.112](https://www.virustotal.com/gui/ip-address/185.199.220.112)**: Latest resolved IP address (January 2026). Part of GitHub Pages / Fastly infrastructure, commonly utilized for static site hosting.
* **[35.246.65.89](https://www.virustotal.com/gui/ip-address/35.246.65.89)**: Historical resolution (February 2020). Associated with Google Cloud Platform (`europe-west2` region).
* **[77.104.129.74](https://www.virustotal.com/gui/ip-address/77.104.129.74)**: Historical resolution (December 2019). Shared web hosting environment hosted via SiteGround.

### Enumerated Subdomain Analysis
* **[www.vaughan.ac.uk](https://www.virustotal.com/gui/domain/www.vaughan.ac.uk)**: Primary web application endpoint.
* **[cpanel.vaughan.ac.uk](https://www.virustotal.com/gui/domain/cpanel.vaughan.ac.uk)**: Standard cPanel host management login portal interface.
* **[webmail.vaughan.ac.uk](https://www.virustotal.com/gui/domain/webmail.vaughan.ac.uk)**: Standard webmail login gateway for institutional email access.
* **[cpcontacts.vaughan.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.vaughan.ac.uk)**: Service interface for cPanel Address Book sync.
* **[temp.vaughan.ac.uk](https://www.virustotal.com/gui/domain/temp.vaughan.ac.uk)**: Staging or legacy subdomain; candidate for periodic infrastructure pruning.

---

## Target (DOMAIN): [vaughan.ac.uk](https://www.virustotal.com/gui/domain/vaughan.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.199.220.112](https://www.virustotal.com/gui/ip-address/185.199.220.112) *(Date: 2026-01-20)*
  - [35.246.65.89](https://www.virustotal.com/gui/ip-address/35.246.65.89) *(Date: 2020-02-10)*
  - [77.104.129.74](https://www.virustotal.com/gui/ip-address/77.104.129.74) *(Date: 2019-12-13)*
- **Subdomains**:
  - [cpanel.vaughan.ac.uk](https://www.virustotal.com/gui/domain/cpanel.vaughan.ac.uk)
  - [webmail.vaughan.ac.uk](https://www.virustotal.com/gui/domain/webmail.vaughan.ac.uk)
  - [cpcontacts.vaughan.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.vaughan.ac.uk)
  - [temp.vaughan.ac.uk](https://www.virustotal.com/gui/domain/temp.vaughan.ac.uk)
  - [www.vaughan.ac.uk](https://www.virustotal.com/gui/domain/www.vaughan.ac.uk)
---