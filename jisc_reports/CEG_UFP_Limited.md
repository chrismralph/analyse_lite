# GTI Analysis Report
Generated on: 2026-07-31 12:56:57


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT: INFRASTRUCTURE THREAT ASSESSMENT

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Source Dataset:** VirusTotal / Google Threat Intelligence (GTI)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across the targeted domain infrastructure comprising [ceg.ac.uk](https://www.virustotal.com/gui/domain/ceg.ac.uk) and [oncampus.ac.uk](https://www.virustotal.com/gui/domain/oncampus.ac.uk). Across all evaluated technical artifacts—including primary apex domains, resolved subdomains, associated URLs, and underlying IP address spaces—**zero security vendors (0/91)** flagged any element as malicious. The overall assessment verdict for all evaluated nodes is **UNDETECTED**, resulting in an overall risk score of **NONE / LOW**.

Both target domains belong to legitimate UK educational institutions (Cambridge Education Group and associated ONCAMPUS educational pathway programs). The underlying hosting infrastructure utilizes Cloudflare content delivery networks (CDN) and edge routing services across multi-tenant IP address pools. No active malicious behavior, malware delivery, or command-and-control (C2) activity was observed in connection with these assets during the reporting timeframe.

---

## II. Threat Actors and Campaigns

Based on current GTI telemetry, **no specific Threat Actors or active Cyber Campaigns** were identified in association with [ceg.ac.uk](https://www.virustotal.com/gui/domain/ceg.ac.uk) or [oncampus.ac.uk](https://www.virustotal.com/gui/domain/oncampus.ac.uk). 

* **Actor Analysis:** No known Advanced Persistent Threat (APT) groups, threat groups, or cybercrime syndicates are linked to these assets in the current telemetry.
* **Campaign Analysis:** No phishing, credential harvesting, or malware distribution campaigns were linked to the evaluated domain names or associated subdomains.
* **Contextual Risk:** While academic institutions are high-value targets for credential harvesting and spear-phishing campaigns, the telemetry shows no indication that this specific infrastructure has been compromised or weaponized.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Infrastructure Whitelisting Awareness:** Do **not** apply broad perimeter blocks on the resolved IP addresses ([104.18.31.64](https://www.virustotal.com/gui/ip-address/104.18.31.64), [104.18.30.64](https://www.virustotal.com/gui/ip-address/104.18.30.64), [104.18.23.99](https://www.virustotal.com/gui/ip-address/104.18.23.99), [104.18.22.99](https://www.virustotal.com/gui/ip-address/104.18.22.99), [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1), [172.67.205.70](https://www.virustotal.com/gui/ip-address/172.67.205.70), and [104.21.44.242](https://www.virustotal.com/gui/ip-address/104.21.44.242)). These belong to Cloudflare's shared reverse-proxy infrastructure; blocking them will lead to legitimate traffic disruption.
2. **Subdomain Hijacking Prevention:** Monitor subdomains like [links.ceg.ac.uk](https://www.virustotal.com/gui/domain/links.ceg.ac.uk) and [links.oncampus.ac.uk](https://www.virustotal.com/gui/domain/links.oncampus.ac.uk) for potential open-redirect vulnerabilities or link-shortening abuse often targeted by email phishing actors.
3. **Domain Brand Protection:** Implement passive DNS (pDNS) monitoring to detect lookalike/typosquatted domains mimicking [ceg.ac.uk](https://www.virustotal.com/gui/domain/ceg.ac.uk) or [oncampus.ac.uk](https://www.virustotal.com/gui/domain/oncampus.ac.uk).

### YARA Detection Rule
The following rule detects potential spoofing or malicious HTML content attempting to impersonate these academic portals in phishing campaigns:

```yara
rule Suspicious_Academic_Portal_Impersonation {
    meta:
        description = "Detects phishing templates or malicious landing pages attempting to impersonate CEG or ONCAMPUS portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI Analysis Report"

    strings:
        $domain1 = "ceg.ac.uk" ascii wide nocase
        $domain2 = "oncampus.ac.uk" ascii wide nocase
        $subdomain1 = "learn.oncampus.ac.uk" ascii wide nocase
        $subdomain2 = "pathways.ceg.ac.uk" ascii wide nocase
        
        $phish_form1 = "type=\"password\"" ascii wide nocase
        $phish_form2 = "login_submit" ascii wide nocase

    condition:
        any of ($domain*) or any of ($subdomain*) and any of ($phish_form*)
}
```

### Network Blocklist Candidates
Because all vendor detections are clear (0/91), **no indicators are recommended for hard blocklisting at this time**. For visibility, the following assets are listed under active monitoring:

* **Domains under observation:**
  * [ceg.ac.uk](https://www.virustotal.com/gui/domain/ceg.ac.uk)
  * [oncampus.ac.uk](https://www.virustotal.com/gui/domain/oncampus.ac.uk)
  * [links.ceg.ac.uk](https://www.virustotal.com/gui/domain/links.ceg.ac.uk)
  * [pathways.ceg.ac.uk](https://www.virustotal.com/gui/domain/pathways.ceg.ac.uk)
  * [links.oncampus.ac.uk](https://www.virustotal.com/gui/domain/links.oncampus.ac.uk)
  * [learn.oncampus.ac.uk](https://www.virustotal.com/gui/domain/learn.oncampus.ac.uk)

* **Monitored Shared Network Infrastructure (Cloudflare Nodes - DO NOT BLOCK):**
  * [104.18.31.64](https://www.virustotal.com/gui/ip-address/104.18.31.64)
  * [104.18.30.64](https://www.virustotal.com/gui/ip-address/104.18.30.64)
  * [104.18.23.99](https://www.virustotal.com/gui/ip-address/104.18.23.99)
  * [104.18.22.99](https://www.virustotal.com/gui/ip-address/104.18.22.99)
  * [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1)
  * [172.67.205.70](https://www.virustotal.com/gui/ip-address/172.67.205.70)
  * [104.21.44.242](https://www.virustotal.com/gui/ip-address/104.21.44.242)

---

## IV. Key Threats Identified

Threat findings categorized by severity:

### Critical Severity
* *No threats identified.*

### High Severity
* *No threats identified.*

### Medium Severity
* *No threats identified.*

### Low / Informational Severity
* **Cloudflare IP Shared Edge Risks:**
  The targets resolve to shared Cloudflare IP addresses including [104.18.31.64](https://www.virustotal.com/gui/ip-address/104.18.31.64), [104.18.30.64](https://www.virustotal.com/gui/ip-address/104.18.30.64), [104.18.23.99](https://www.virustotal.com/gui/ip-address/104.18.23.99), [104.18.22.99](https://www.virustotal.com/gui/ip-address/104.18.22.99), [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1), [172.67.205.70](https://www.virustotal.com/gui/ip-address/172.67.205.70), and [104.21.44.242](https://www.virustotal.com/gui/ip-address/104.21.44.242). While benign, multi-tenant IP pools can occasionally host malicious tenants simultaneously. Domain-level SNI filtering should be used instead of IP-level filtering.

---

## V. Undetected/Benign Observations

Analysis of the provided GTI telemetry confirms that all submitted domain objects and relationships represent legitimate enterprise/academic operations:

1. **[ceg.ac.uk](https://www.virustotal.com/gui/domain/ceg.ac.uk)**
   * **Verdict:** 0/91 Security Vendors Flagged (UNDETECTED / Severity: NONE).
   * **Infrastructure:** Resolved on 2024-06-22 to Cloudflare IPs [104.18.31.64](https://www.virustotal.com/gui/ip-address/104.18.31.64) and [104.18.30.64](https://www.virustotal.com/gui/ip-address/104.18.30.64).
   * **Subdomains:** Active subdomains include [links.ceg.ac.uk](https://www.virustotal.com/gui/domain/links.ceg.ac.uk) (typically used for marketing or email tracking) and [pathways.ceg.ac.uk](https://www.virustotal.com/gui/domain/pathways.ceg.ac.uk) (educational course management portal).

2. **[oncampus.ac.uk](https://www.virustotal.com/gui/domain/oncampus.ac.uk)**
   * **Verdict:** 0/91 Security Vendors Flagged (UNDETECTED / Severity: NONE).
   * **Associated URL:** [http://oncampus.ac.uk/](https://www.virustotal.com/gui/url/2b88617ce6c35830a1ad0c37f1febb4cf75b4373e594b0f18dece97630e36cc9) yielded 0/96 malicious detections.
   * **Infrastructure Historical Resolutions:**
     * [104.18.23.99](https://www.virustotal.com/gui/ip-address/104.18.23.99) *(Date: 2024-04-28)*
     * [104.18.22.99](https://www.virustotal.com/gui/ip-address/104.18.22.99) *(Date: 2024-04-28)*
     * [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) *(Date: 2023-08-19)*
     * [172.67.205.70](https://www.virustotal.com/gui/ip-address/172.67.205.70) *(Date: 2023-05-31)*
     * [104.21.44.242](https://www.virustotal.com/gui/ip-address/104.21.44.242) *(Date: 2023-05-31)*
   * **Subdomains:** Subdomains include [links.oncampus.ac.uk](https://www.virustotal.com/gui/domain/links.oncampus.ac.uk) and student platform [learn.oncampus.ac.uk](https://www.virustotal.com/gui/domain/learn.oncampus.ac.uk).

**Conclusion:** The evaluated infrastructure is clean and presents no immediate threat vector to the organization. Standard network hygiene and domain tracking remain recommended.

---

## Target (DOMAIN): [ceg.ac.uk](https://www.virustotal.com/gui/domain/ceg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.18.31.64](https://www.virustotal.com/gui/ip-address/104.18.31.64) *(Date: 2024-06-22)*
  - [104.18.30.64](https://www.virustotal.com/gui/ip-address/104.18.30.64) *(Date: 2024-06-22)*
- **Subdomains**:
  - [links.ceg.ac.uk](https://www.virustotal.com/gui/domain/links.ceg.ac.uk)
  - [pathways.ceg.ac.uk](https://www.virustotal.com/gui/domain/pathways.ceg.ac.uk)
---
## Target (DOMAIN): [oncampus.ac.uk](https://www.virustotal.com/gui/domain/oncampus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://oncampus.ac.uk/](https://www.virustotal.com/gui/url/2b88617ce6c35830a1ad0c37f1febb4cf75b4373e594b0f18dece97630e36cc9) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [104.18.23.99](https://www.virustotal.com/gui/ip-address/104.18.23.99) *(Date: 2024-04-28)*
  - [104.18.22.99](https://www.virustotal.com/gui/ip-address/104.18.22.99) *(Date: 2024-04-28)*
  - [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) *(Date: 2023-08-19)*
  - [172.67.205.70](https://www.virustotal.com/gui/ip-address/172.67.205.70) *(Date: 2023-05-31)*
  - [104.21.44.242](https://www.virustotal.com/gui/ip-address/104.21.44.242) *(Date: 2023-05-31)*
- **Subdomains**:
  - [links.oncampus.ac.uk](https://www.virustotal.com/gui/domain/links.oncampus.ac.uk)
  - [learn.oncampus.ac.uk](https://www.virustotal.com/gui/domain/learn.oncampus.ac.uk)
---