# GTI Analysis Report
Generated on: 2026-07-31 13:39:49


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Domain Threat Intelligence Analysis

**Target Domain:** [ust.ac.uk](https://www.virustotal.com/gui/domain/ust.ac.uk)  
**Date of Analysis:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Overall Verdict:** UNDETECTED (0/91 Security Vendors Flagged)  
**Overall Risk Severity:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the academic domain [ust.ac.uk](https://www.virustotal.com/gui/domain/ust.ac.uk). Evaluation across 91 enterprise security vendors and global threat intelligence repositories indicates no active malicious indicators, malicious files, or historical threat associations linked to the domain. Both HTTP and HTTPS endpoints—specifically [http://ust.ac.uk/](https://www.virustotal.com/gui/url/93bb452cefcb7e234cb29838398aa60af81a77da596ef23ca7821f1174572b74) and [https://ust.ac.uk/](https://www.virustotal.com/gui/url/f59386e040950025b64863e1efd1aa8b6c4da216edd9096d0ed4cb804c068586)—yielded a 0/92 clean verdict.

The domain's resolution telemetry reveals hosting under modern Content Delivery Network (CDN) / managed infrastructure (Squarespace IP range), alongside historical resolutions dating back to 2016. Furthermore, passive DNS tracking identified 14 subdomains detailing standard institutional digital architecture (mail servers, cloud services, and research portals). While no immediate security compromise is detected, exposure of core operational subdomains presents a standard attack surface that requires routine perimeter monitoring and credential protection.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal/GTI telemetry, **no explicit Threat Actors or active Threat Campaigns** are linked to [ust.ac.uk](https://www.virustotal.com/gui/domain/ust.ac.uk) or its resolved IP infrastructure.

### Strategic Threat Context (Academic Sector)
Although no direct targeting was observed in this dataset, higher education (.ac.uk) domains are historically targeted by advanced persistent threat (APT) groups and cybercrime syndicates for the following objectives:
*   **Credential Harvesting:** Targeting mail infrastructure such as [exchange.ust.ac.uk](https://www.virustotal.com/gui/domain/exchange.ust.ac.uk), [mail.ust.ac.uk](https://www.virustotal.com/gui/domain/mail.ust.ac.uk), and [mailserver.ust.ac.uk](https://www.virustotal.com/gui/domain/mailserver.ust.ac.uk) via phishing pages to gain unauthorized access to institutional networks.
*   **Intellectual Property Theft:** Seeking access to academic and research networks such as [research.ust.ac.uk](https://www.virustotal.com/gui/domain/research.ust.ac.uk).
*   **Infrastructure Hijacking:** Exploiting exposed web infrastructure (e.g., [server.ust.ac.uk](https://www.virustotal.com/gui/domain/server.ust.ac.uk) or [cloud.ust.ac.uk](https://www.virustotal.com/gui/domain/cloud.ust.ac.uk)) for malicious hosting or outbound spam relaying via [smtp.ust.ac.uk](https://www.virustotal.com/gui/domain/smtp.ust.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1.  **Attack Surface Management (ASM):** Enforce strict access control lists (ACLs) and Multi-Factor Authentication (MFA) across exposed portal subdomains, particularly [exchange.ust.ac.uk](https://www.virustotal.com/gui/domain/exchange.ust.ac.uk), [cloud.ust.ac.uk](https://www.virustotal.com/gui/domain/cloud.ust.ac.uk), and [server.ust.ac.uk](https://www.virustotal.com/gui/domain/server.ust.ac.uk).
2.  **Email Security Posture:** Validate SPF, DKIM, and DMARC enforcement policies across mail handling endpoints ([smtp.ust.ac.uk](https://www.virustotal.com/gui/domain/smtp.ust.ac.uk), [mail.ust.ac.uk](https://www.virustotal.com/gui/domain/mail.ust.ac.uk), and [mailserver.ust.ac.uk](https://www.virustotal.com/gui/domain/mailserver.ust.ac.uk)) to prevent domain spoofing.
3.  **Continuous Telemetry Monitoring:** Monitor DNS query volumes for newly created subdomains to prevent shadow IT exposure or unauthorized subdomain takeover.

### Defensive YARA Rule Syntax
Below is a proactive threat hunting YARA rule designed to detect generic web shell / credential harvester templates targeting academic Outlook Web App (OWA) / Exchange interfaces associated with institutional portals.

```yara
rule ThreatHunt_Academic_OWA_Phish_Indicator {
    meta:
        description = "Detects phishing templates and suspicious web shells targeting academic mail services"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "ust.ac.uk"
    strings:
        $phish1 = "Outlook Web App" ascii wide nocase
        $phish2 = "Sign in to your account" ascii wide nocase
        $phish3 = "Academic Single Sign-On" ascii wide nocase
        $susp_form = "<form action=\"http" ascii wide nocase
        $post_req = "POST" ascii
    condition:
        uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0x68746D6C and
        (2 of ($phish*) and $susp_form and $post_req)
}
```

### Network Blocklist & Watchlist Candidates
*Note: Because no active malicious activity was detected (0/91 verdict), these IPs and domains are listed for perimeter monitoring and policy enforcement, rather than outright blocking.*

*   **Primary Watchlist Domains:**
    *   [ust.ac.uk](https://www.virustotal.com/gui/domain/ust.ac.uk)
    *   [exchange.ust.ac.uk](https://www.virustotal.com/gui/domain/exchange.ust.ac.uk)
    *   [cloud.ust.ac.uk](https://www.virustotal.com/gui/domain/cloud.ust.ac.uk)
    *   [server.ust.ac.uk](https://www.virustotal.com/gui/domain/server.ust.ac.uk)
*   **Associated Hosting IP Infrastructure (Active & Historical):**
    *   [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) (Active - CDN/Managed)
    *   [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) (Active - CDN/Managed)
    *   [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) (Active - CDN/Managed)
    *   [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) (Active - CDN/Managed)
    *   [109.228.49.227](https://www.virustotal.com/gui/ip-address/109.228.49.227) (Historical resolution: 2019-11-30)
    *   [77.68.64.1](https://www.virustotal.com/gui/ip-address/77.68.64.1) (Historical resolution: 2016-06-03)

---

## IV. Key Threats Identified

Threat analysis was conducted across Critical, High, Medium, and Low severity tiers.

### 🔴 Critical Severity Threats
*   *None Identified.*

### 🟠 High Severity Threats
*   *None Identified.*

### 🟡 Medium Severity Vulnerabilities / Exposure Points
*   **Exposed Exchange & Core Mail Endpoints:**
    *   **Identified Subdomains:** [exchange.ust.ac.uk](https://www.virustotal.com/gui/domain/exchange.ust.ac.uk), [mail.ust.ac.uk](https://www.virustotal.com/gui/domain/mail.ust.ac.uk), [mailserver.ust.ac.uk](https://www.virustotal.com/gui/domain/mailserver.ust.ac.uk), [smtp.ust.ac.uk](https://www.virustotal.com/gui/domain/smtp.ust.ac.uk).
    *   **Risk Analysis:** Directly exposed email infrastructure often serves as a primary vector for password spraying, brute-force authentication attempts, and CVE exploitation against Microsoft Exchange services.

### 🔵 Low / Informational Exposure
*   **Extensive Subdomain Surface Area:**
    *   **Identified Subdomains:** [cloud.ust.ac.uk](https://www.virustotal.com/gui/domain/cloud.ust.ac.uk), [server.ust.ac.uk](https://www.virustotal.com/gui/domain/server.ust.ac.uk), [research.ust.ac.uk](https://www.virustotal.com/gui/domain/research.ust.ac.uk), [print.ust.ac.uk](https://www.virustotal.com/gui/domain/print.ust.ac.uk).
    *   **Risk Analysis:** A wide DNS footprint expands the organizational attack surface, increasing the potential risk of unpatched services, legacy web apps, or misconfigured cloud storage buckets.

---

## V. Undetected/Benign Observations

Analysis confirms that all evaluated endpoints associated with [ust.ac.uk](https://www.virustotal.com/gui/domain/ust.ac.uk) are clean and uncompromised based on available threat intelligence.

### URL & Web Gateway Analysis
*   [http://ust.ac.uk/](https://www.virustotal.com/gui/url/93bb452cefcb7e234cb29838398aa60af81a77da596ef23ca7821f1174572b74) — Flagged 0/92 (Clean)
*   [https://ust.ac.uk/](https://www.virustotal.com/gui/url/f59386e040950025b64863e1efd1aa8b6c4da216edd9096d0ed4cb804c068586) — Flagged 0/92 (Clean)

### Infrastructure & Passive DNS Breakdown
The target domain resolves across valid infrastructure providers. Current resolutions point toward standard hosted web server IP pools:
*   [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) (Resolved 2020-12-14)
*   [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) (Resolved 2020-12-14)
*   [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) (Resolved 2020-12-14)
*   [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) (Resolved 2020-12-14)

Historical infrastructure transitions indicate legitimate hosting migration from legacy IP addresses [109.228.49.227](https://www.virustotal.com/gui/ip-address/109.228.49.227) (2019) and [77.68.64.1](https://www.virustotal.com/gui/ip-address/77.68.64.1) (2016).

### Institutional Subdomain Footprint
The enumerated subdomains reflect typical academic operations and institutional services:
*   **Web & Content Portals:** [www.ust.ac.uk](https://www.virustotal.com/gui/domain/www.ust.ac.uk), [newtonhouse.ust.ac.uk](https://www.virustotal.com/gui/domain/newtonhouse.ust.ac.uk), [heritage.ust.ac.uk](https://www.virustotal.com/gui/domain/heritage.ust.ac.uk)
*   **Academic & Academic Support Systems:** [research.ust.ac.uk](https://www.virustotal.com/gui/domain/research.ust.ac.uk), [training.ust.ac.uk](https://www.virustotal.com/gui/domain/training.ust.ac.uk), [librarytutorial.ust.ac.uk](https://www.virustotal.com/gui/domain/librarytutorial.ust.ac.uk)
*   **Internal Utility & Printing:** [print.ust.ac.uk](https://www.virustotal.com/gui/domain/print.ust.ac.uk)

### Conclusion
No active threats or malicious indicators are currently associated with [ust.ac.uk](https://www.virustotal.com/gui/domain/ust.ac.uk). Security posture maintenance should focus on standard attack surface reduction, credential security, and proactive monitoring of public-facing endpoints.

---

## Target (DOMAIN): [ust.ac.uk](https://www.virustotal.com/gui/domain/ust.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ust.ac.uk/](https://www.virustotal.com/gui/url/93bb452cefcb7e234cb29838398aa60af81a77da596ef23ca7821f1174572b74) *(Verdict: 0/92 malicious)*
  - [https://ust.ac.uk/](https://www.virustotal.com/gui/url/f59386e040950025b64863e1efd1aa8b6c4da216edd9096d0ed4cb804c068586) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2020-12-14)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2020-12-14)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2020-12-14)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2020-12-14)*
  - [109.228.49.227](https://www.virustotal.com/gui/ip-address/109.228.49.227) *(Date: 2019-11-30)*
  - [77.68.64.1](https://www.virustotal.com/gui/ip-address/77.68.64.1) *(Date: 2016-06-03)*
- **Subdomains**:
  - [ust.ac.uk](https://www.virustotal.com/gui/domain/ust.ac.uk)
  - [newtonhouse.ust.ac.uk](https://www.virustotal.com/gui/domain/newtonhouse.ust.ac.uk)
  - [smtp.ust.ac.uk](https://www.virustotal.com/gui/domain/smtp.ust.ac.uk)
  - [print.ust.ac.uk](https://www.virustotal.com/gui/domain/print.ust.ac.uk)
  - [librarytutorial.ust.ac.uk](https://www.virustotal.com/gui/domain/librarytutorial.ust.ac.uk)
  - [exchange.ust.ac.uk](https://www.virustotal.com/gui/domain/exchange.ust.ac.uk)
  - [training.ust.ac.uk](https://www.virustotal.com/gui/domain/training.ust.ac.uk)
  - [mail.ust.ac.uk](https://www.virustotal.com/gui/domain/mail.ust.ac.uk)
  - [cloud.ust.ac.uk](https://www.virustotal.com/gui/domain/cloud.ust.ac.uk)
  - [heritage.ust.ac.uk](https://www.virustotal.com/gui/domain/heritage.ust.ac.uk)
  - [mailserver.ust.ac.uk](https://www.virustotal.com/gui/domain/mailserver.ust.ac.uk)
  - [research.ust.ac.uk](https://www.virustotal.com/gui/domain/research.ust.ac.uk)
  - [www.ust.ac.uk](https://www.virustotal.com/gui/domain/www.ust.ac.uk)
  - [server.ust.ac.uk](https://www.virustotal.com/gui/domain/server.ust.ac.uk)
---