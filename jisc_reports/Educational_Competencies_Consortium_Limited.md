# GTI Analysis Report
Generated on: 2026-07-31 13:03:32


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on two target academic domains belonging to the UK higher and further education sector (`.ac.uk` TLD): **[ecc.ac.uk](https://www.virustotal.com/gui/domain/ecc.ac.uk)** and **[hera.ac.uk](https://www.virustotal.com/gui/domain/hera.ac.uk)**. Aggregated security telemetry from VirusTotal/GTI indicates a benign baseline security posture, with zero out of ninety-one (0/91) security vendors reporting malicious activity across primary domains, subdomains, communicating URLs, and IP resolution histories.

Despite the clean vendor verdicts (**UNDETECTED / SEVERITY: NONE**), an analysis of the target attack surface reveals critical exposure trends common to academic organizations:
1. **Exposed Staging & Development Environments**: Subdomains such as **[admin-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/admin-stage.ecc.ac.uk)**, **[app-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/app-stage.ecc.ac.uk)**, **[staging.ecc.ac.uk](https://www.virustotal.com/gui/domain/staging.ecc.ac.uk)**, and **[dev.hera.ac.uk](https://www.virustotal.com/gui/domain/dev.hera.ac.uk)** present potential entry points if not secured behind zero-trust access controls or IP whitelisting.
2. **Exposed Administrative & Management Portals**: Services including **[cpanel.ecc.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ecc.ac.uk)**, **[webdisk.ecc.ac.uk](https://www.virustotal.com/gui/domain/webdisk.ecc.ac.uk)**, **[webmail.ecc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ecc.ac.uk)**, and **[mail.hera.ac.uk](https://www.virustotal.com/gui/domain/mail.hera.ac.uk)** increase the overall attack surface for potential brute-force, credential harvesting, or password-spraying attacks.
3. **Infrastructure Dynamic Mobility**: Both target domains have historical resolution across multiple hosting providers and IP ranges (e.g., **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)**, **[188.240.58.49](https://www.virustotal.com/gui/ip-address/188.240.58.49)**), requiring ongoing passive DNS (pDNS) monitoring to detect unexpected infrastructure shifts or domain hijacking attempts.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no active Threat Actors** or persistent adversary groups are explicitly linked to **[ecc.ac.uk](https://www.virustotal.com/gui/domain/ecc.ac.uk)** or **[hera.ac.uk](https://www.virustotal.com/gui/domain/hera.ac.uk)** within the telemetry data. However, based on the identified sector profile (Academic/Higher Education), relevant threat actor archetypes targeting these operational environments include:

*   **Cybercrime & Ransomware Affiliates**: Financially motivated threat actors frequently target educational institutions to deploy ransomware (e.g., LockBit, BlackCat/ALPHV variants). Common initial access vectors include compromised cPanel/Webmail endpoints or exposed staging instances containing hardcoded legacy credentials.
*   **Credential Harvesters & Phishing Operators**: Opportunistic adversaries routinely target academic webmail instances (**[webmail.ecc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ecc.ac.uk)** and **[mail.hera.ac.uk](https://www.virustotal.com/gui/domain/mail.hera.ac.uk)**) to hijack trusted `.ac.uk` email accounts for launching secondary spam or BEC (Business Email Compromise) campaigns.
*   **APT / State-Sponsored Reconnaissance**: Nation-state actors periodically perform passive scanning on academic infrastructure to gain access to proprietary research networks or gain pivot points into affiliated government bodies.

### Campaign Analysis
There are **no active threat campaigns** registered against these assets in the current VirusTotal dataset. Operational posture remains baseline, but continuous threat hunting is recommended for subdomains handling administrative traffic (**[admin.ecc.ac.uk](https://www.virustotal.com/gui/domain/admin.ecc.ac.uk)**) and remote file access (**[ftp.ecc.ac.uk](https://www.virustotal.com/gui/domain/ftp.ecc.ac.uk)** and **[ftp.hera.ac.uk](https://www.virustotal.com/gui/domain/ftp.hera.ac.uk)**).

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Staging & Development Environment Isolation**:
   * Restrict public access to **[admin-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/admin-stage.ecc.ac.uk)**, **[app-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/app-stage.ecc.ac.uk)**, **[staging.ecc.ac.uk](https://www.virustotal.com/gui/domain/staging.ecc.ac.uk)**, and **[dev.hera.ac.uk](https://www.virustotal.com/gui/domain/dev.hera.ac.uk)** via strict IP access control lists (ACLs) or behind a VPN/Zero Trust Network Access (ZTNA) solution.
   * Ensure non-production sites do not expose sensitive environment configurations (`.env` files, debug logs, or exposed Git repositories).

2. **Administrative Access Control & Authentication Security**:
   * Enforce Multi-Factor Authentication (MFA) across all email and administrative portals, specifically targeting users accessing **[cpanel.ecc.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ecc.ac.uk)**, **[webmail.ecc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ecc.ac.uk)**, and **[webdisk.ecc.ac.uk](https://www.virustotal.com/gui/domain/webdisk.ecc.ac.uk)**.
   * Implement brute-force protection (e.g., fail2ban, rate limiting, CAPTCHA) on remote access endpoints (**[ftp.ecc.ac.uk](https://www.virustotal.com/gui/domain/ftp.ecc.ac.uk)** and **[ftp.hera.ac.uk](https://www.virustotal.com/gui/domain/ftp.hera.ac.uk)**).

3. **DNS & Infrastructure Hygiene**:
   * Continuously monitor pDNS record changes across historic IP resolutions (**[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)**, **[188.240.58.49](https://www.virustotal.com/gui/ip-address/188.240.58.49)**, **[89.34.99.79](https://www.virustotal.com/gui/ip-address/89.34.99.79)**, etc.) to detect unauthorized DNS modifications or sub-domain takeover vulnerability window.

### YARA Rules Syntax

The following threat hunting YARA rule is designed to detect prospective credential harvesting pages or phishing artifacts mimicking educational cPanel, Webmail, or administrative portals:

```yara
rule Hunt_Academic_Credential_Harvesting_Artifacts {
    meta:
        description = "Proactive threat hunting rule to detect phishing or credential harvesting pages targeting educational portal interfaces"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI Attack Surface Mitigation"
    strings:
        $p1 = "cPanel Login" ascii wide nocase
        $p2 = "Webmail Login" ascii wide nocase
        $p3 = "cPanel, L.L.C." ascii wide nocase
        $s1 = "type=\"password\"" ascii wide nocase
        $s2 = "name=\"login\"" ascii wide nocase
        $s3 = "action=\"login.php\"" ascii wide nocase
        $html_head = "<!DOCTYPE html>" ascii wide nocase
    condition:
        $html_head and 1 of ($p*) and 2 of ($s*)
}
```

### Network Monitoring & Watchlist Candidates

While vendor detections stand at 0/91 for all listed infrastructure components, the following domains and historical IPs should be ingested into Security Information and Event Management (SIEM) watchlists for anomalous egress/ingress patterns:

#### High-Priority Surface Subdomains (Monitoring Candidates)
*   **[admin-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/admin-stage.ecc.ac.uk)**
*   **[app-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/app-stage.ecc.ac.uk)**
*   **[staging.ecc.ac.uk](https://www.virustotal.com/gui/domain/staging.ecc.ac.uk)**
*   **[dev.hera.ac.uk](https://www.virustotal.com/gui/domain/dev.hera.ac.uk)**
*   **[cpanel.ecc.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ecc.ac.uk)**
*   **[webdisk.ecc.ac.uk](https://www.virustotal.com/gui/domain/webdisk.ecc.ac.uk)**

#### Resolving IP Watchlist
*   **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)** (Latest resolution for **[ecc.ac.uk](https://www.virustotal.com/gui/domain/ecc.ac.uk)**)
*   **[188.240.58.49](https://www.virustotal.com/gui/ip-address/188.240.58.49)** (Latest resolution for **[hera.ac.uk](https://www.virustotal.com/gui/domain/hera.ac.uk)**)
*   **[89.34.99.79](https://www.virustotal.com/gui/ip-address/89.34.99.79)**
*   **[89.234.35.153](https://www.virustotal.com/gui/ip-address/89.234.35.153)**
*   **[185.53.59.69](https://www.virustotal.com/gui/ip-address/185.53.59.69)**
*   **[162.13.75.71](https://www.virustotal.com/gui/ip-address/162.13.75.71)**
*   **[217.72.171.73](https://www.virustotal.com/gui/ip-address/217.72.171.73)**
*   **[69.172.201.100](https://www.virustotal.com/gui/ip-address/69.172.201.100)**

---

## IV. Key Threats Identified

### Malicious File Analysis
*   **Critical Severity Malware**: **None Identified** (0 file hashes reported in telemetry).
*   **High Severity Malware**: **None Identified** (0 file hashes reported in telemetry).
*   **Medium Severity Malware**: **None Identified** (0 file hashes reported in telemetry).

### Risk & Vulnerability Analysis (Attack Surface Exposures)

| Severity Level | Threat Vector / Exposure | Affected Infrastructure | Description & Security Impact |
| :--- | :--- | :--- | :--- |
| **INFORMATIONAL / LOW** | Exposed Staging/Dev Subdomains | **[admin-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/admin-stage.ecc.ac.uk)**<br>**[app-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/app-stage.ecc.ac.uk)**<br>**[staging.ecc.ac.uk](https://www.virustotal.com/gui/domain/staging.ecc.ac.uk)**<br>**[dev.hera.ac.uk](https://www.virustotal.com/gui/domain/dev.hera.ac.uk)** | Development and staging environments publicly accessible via DNS resolution. Risk of unpatched software components, leaked API keys, or pre-release code exposure. |
| **INFORMATIONAL / LOW** | Remote Management & Administrative Interfaces | **[cpanel.ecc.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ecc.ac.uk)**<br>**[webdisk.ecc.ac.uk](https://www.virustotal.com/gui/domain/webdisk.ecc.ac.uk)**<br>**[admin.ecc.ac.uk](https://www.virustotal.com/gui/domain/admin.ecc.ac.uk)** | Publicly facing administrative panels increase brute-force exposure and target discovery for credential harvesting operations. |
| **INFORMATIONAL / LOW** | Mail & Data Transfer Endpoints | **[webmail.ecc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ecc.ac.uk)**<br>**[mail.ecc.ac.uk](https://www.virustotal.com/gui/domain/mail.ecc.ac.uk)**<br>**[mail.hera.ac.uk](https://www.virustotal.com/gui/domain/mail.hera.ac.uk)**<br>**[ftp.ecc.ac.uk](https://www.virustotal.com/gui/domain/ftp.ecc.ac.uk)**<br>**[ftp.hera.ac.uk](https://www.virustotal.com/gui/domain/ftp.hera.ac.uk)** | Traditional email and FTP access endpoints. Highly visible targets for email account compromise and data exfiltration pathways. |

---

## V. Undetected/Benign Observations

All endpoints, domain names, URLs, and historical IP resolutions associated with **[ecc.ac.uk](https://www.virustotal.com/gui/domain/ecc.ac.uk)** and **[hera.ac.uk](https://www.virustotal.com/gui/domain/hera.ac.uk)** returned clean verdicts (0 flags across security vendors).

### Analysis of Target Infrastructure & Subdomains

#### Target 1: [ecc.ac.uk](https://www.virustotal.com/gui/domain/ecc.ac.uk)
*   **Vendor Assessment**: 0/91 Malicious Flags (Undetected).
*   **Communicating URLs**:
    *   **[http://app.ecc.ac.uk/](https://www.virustotal.com/gui/url/185eac5b5a080292598c7f4ff7ab93ed7ea6817957958464a1b0f28a526a6e5f)** (0/91 malicious) — Operational application root endpoint.
    *   **[http://ecc.ac.uk/](https://www.virustotal.com/gui/url/45534bce7b95e102a47550e91455fd48cf71f579cf04d04e61bab854c8ddd140)** (0/91 malicious) — Standard HTTP landing redirect endpoint.
    *   **[http://www.ecc.ac.uk/](https://www.virustotal.com/gui/url/38b920e68cec5e4cac286333f7f4ef2ef5657a0e18f8ec76ab87e1887dca8788)** (0/95 malicious) — Standard primary web server address over HTTP.
    *   **[https://www.ecc.ac.uk/](https://www.virustotal.com/gui/url/3cfaf193f85534d9ef3c6b6384f9ec690e6064f22e85f6048deab6ed86c2d441)** (0/97 malicious) — Secure primary web portal over TLS/HTTPS.
*   **Historical IP Resolutions**:
    *   **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)** (Resolved on 2024-06-05) — Active operational web server hosting.
    *   **[89.234.35.153](https://www.virustotal.com/gui/ip-address/89.234.35.153)** (Resolved on 2019-11-30) — Historic hosting infrastructure.
    *   **[162.13.75.71](https://www.virustotal.com/gui/ip-address/162.13.75.71)** (Resolved on 2018-09-13) — Historic hosting infrastructure.
    *   **[69.172.201.100](https://www.virustotal.com/gui/ip-address/69.172.201.100)** (Resolved on 2015-08-07) — Legacy IP allocation.
*   **Subdomain Architecture Analysis**:
    *   Core institutional web interfaces: **[www.ecc.ac.uk](https://www.virustotal.com/gui/domain/www.ecc.ac.uk)**, **[ecc.ac.uk](https://www.virustotal.com/gui/domain/ecc.ac.uk)**, **[e.ecc.ac.uk](https://www.virustotal.com/gui/domain/e.ecc.ac.uk)**.
    *   Application & Administration interfaces: **[app.ecc.ac.uk](https://www.virustotal.com/gui/domain/app.ecc.ac.uk)**, **[admin.ecc.ac.uk](https://www.virustotal.com/gui/domain/admin.ecc.ac.uk)**, **[cpanel.ecc.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ecc.ac.uk)**.
    *   Staging & Pre-production environments: **[admin-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/admin-stage.ecc.ac.uk)**, **[app-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/app-stage.ecc.ac.uk)**, **[staging.ecc.ac.uk](https://www.virustotal.com/gui/domain/staging.ecc.ac.uk)**.
    *   Mail & Protocol Services: **[mail.ecc.ac.uk](https://www.virustotal.com/gui/domain/mail.ecc.ac.uk)**, **[webmail.ecc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ecc.ac.uk)**, **[cpcalendars.ecc.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.ecc.ac.uk)**, **[cpcontacts.ecc.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.ecc.ac.uk)**, **[webdisk.ecc.ac.uk](https://www.virustotal.com/gui/domain/webdisk.ecc.ac.uk)**, **[ftp.ecc.ac.uk](https://www.virustotal.com/gui/domain/ftp.ecc.ac.uk)**.

#### Target 2: [hera.ac.uk](https://www.virustotal.com/gui/domain/hera.ac.uk)
*   **Vendor Assessment**: 0/91 Malicious Flags (Undetected).
*   **Historical IP Resolutions**:
    *   **[188.240.58.49](https://www.virustotal.com/gui/ip-address/188.240.58.49)** (Resolved on 2026-07-28) — Recent primary web host.
    *   **[89.34.99.79](https://www.virustotal.com/gui/ip-address/89.34.99.79)** (Resolved on 2025-06-22) — Previous hosting provider resolution.
    *   **[185.53.59.69](https://www.virustotal.com/gui/ip-address/185.53.59.69)** (Resolved on 2019-08-24) — Historic hosting infrastructure.
    *   **[217.72.171.73](https://www.virustotal.com/gui/ip-address/217.72.171.73)** (Resolved on 2015-08-07) — Legacy IP allocation.
*   **Subdomain Architecture Analysis**:
    *   Core institutional web presence: **[hera.ac.uk](https://www.virustotal.com/gui/domain/hera.ac.uk)**, **[www.hera.ac.uk](https://www.virustotal.com/gui/domain/www.hera.ac.uk)**.
    *   Development & File Transfer: **[dev.hera.ac.uk](https://www.virustotal.com/gui/domain/dev.hera.ac.uk)**, **[ftp.hera.ac.uk](https://www.virustotal.com/gui/domain/ftp.hera.ac.uk)**.
    *   Mail infrastructure: **[mail.hera.ac.uk](https://www.virustotal.com/gui/domain/mail.hera.ac.uk)**.

### Conclusion & Operational Recommendation
While current global threat intelligence databases evaluate **[ecc.ac.uk](https://www.virustotal.com/gui/domain/ecc.ac.uk)** and **[hera.ac.uk](https://www.virustotal.com/gui/domain/hera.ac.uk)** as fully benign, defense teams should implement the surface reduction recommendations in Section III to prevent future exploitation of non-production subdomains and administrative web panels.

---

## Target (DOMAIN): [ecc.ac.uk](https://www.virustotal.com/gui/domain/ecc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://app.ecc.ac.uk/](https://www.virustotal.com/gui/url/185eac5b5a080292598c7f4ff7ab93ed7ea6817957958464a1b0f28a526a6e5f) *(Verdict: 0/91 malicious)*
  - [http://ecc.ac.uk/](https://www.virustotal.com/gui/url/45534bce7b95e102a47550e91455fd48cf71f579cf04d04e61bab854c8ddd140) *(Verdict: 0/91 malicious)*
  - [http://www.ecc.ac.uk/](https://www.virustotal.com/gui/url/38b920e68cec5e4cac286333f7f4ef2ef5657a0e18f8ec76ab87e1887dca8788) *(Verdict: 0/95 malicious)*
  - [https://www.ecc.ac.uk/](https://www.virustotal.com/gui/url/3cfaf193f85534d9ef3c6b6384f9ec690e6064f22e85f6048deab6ed86c2d441) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2024-06-05)*
  - [89.234.35.153](https://www.virustotal.com/gui/ip-address/89.234.35.153) *(Date: 2019-11-30)*
  - [162.13.75.71](https://www.virustotal.com/gui/ip-address/162.13.75.71) *(Date: 2018-09-13)*
  - [69.172.201.100](https://www.virustotal.com/gui/ip-address/69.172.201.100) *(Date: 2015-08-07)*
- **Subdomains**:
  - [ecc.ac.uk](https://www.virustotal.com/gui/domain/ecc.ac.uk)
  - [admin-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/admin-stage.ecc.ac.uk)
  - [app-stage.ecc.ac.uk](https://www.virustotal.com/gui/domain/app-stage.ecc.ac.uk)
  - [e.ecc.ac.uk](https://www.virustotal.com/gui/domain/e.ecc.ac.uk)
  - [staging.ecc.ac.uk](https://www.virustotal.com/gui/domain/staging.ecc.ac.uk)
  - [ftp.ecc.ac.uk](https://www.virustotal.com/gui/domain/ftp.ecc.ac.uk)
  - [cpcalendars.ecc.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.ecc.ac.uk)
  - [mail.ecc.ac.uk](https://www.virustotal.com/gui/domain/mail.ecc.ac.uk)
  - [webmail.ecc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ecc.ac.uk)
  - [app.ecc.ac.uk](https://www.virustotal.com/gui/domain/app.ecc.ac.uk)
  - [cpanel.ecc.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ecc.ac.uk)
  - [admin.ecc.ac.uk](https://www.virustotal.com/gui/domain/admin.ecc.ac.uk)
  - [cpcontacts.ecc.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.ecc.ac.uk)
  - [webdisk.ecc.ac.uk](https://www.virustotal.com/gui/domain/webdisk.ecc.ac.uk)
  - [www.ecc.ac.uk](https://www.virustotal.com/gui/domain/www.ecc.ac.uk)
---
## Target (DOMAIN): [hera.ac.uk](https://www.virustotal.com/gui/domain/hera.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [188.240.58.49](https://www.virustotal.com/gui/ip-address/188.240.58.49) *(Date: 2026-07-28)*
  - [89.34.99.79](https://www.virustotal.com/gui/ip-address/89.34.99.79) *(Date: 2025-06-22)*
  - [185.53.59.69](https://www.virustotal.com/gui/ip-address/185.53.59.69) *(Date: 2019-08-24)*
  - [217.72.171.73](https://www.virustotal.com/gui/ip-address/217.72.171.73) *(Date: 2015-08-07)*
- **Subdomains**:
  - [ftp.hera.ac.uk](https://www.virustotal.com/gui/domain/ftp.hera.ac.uk)
  - [dev.hera.ac.uk](https://www.virustotal.com/gui/domain/dev.hera.ac.uk)
  - [www.hera.ac.uk](https://www.virustotal.com/gui/domain/www.hera.ac.uk)
  - [mail.hera.ac.uk](https://www.virustotal.com/gui/domain/mail.hera.ac.uk)
---