# GTI Analysis Report
Generated on: 2026-07-31 13:20:01


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `moredun.ac.uk`

**Date of Analysis:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Assessed:** [moredun.ac.uk](https://www.virustotal.com/gui/domain/moredun.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain asset [moredun.ac.uk](https://www.virustotal.com/gui/domain/moredun.ac.uk). Overall, the primary domain maintains a **CLEAN / UNDETECTED** security posture, returning a verdict of **0/91** security vendor detections and an overall risk assessment severity of **NONE**. 

A single anomaly was identified within the associated web endpoints: the HTTPS URL [https://moredun.ac.uk/](https://www.virustotal.com/gui/url/4ef7114ad7529e02f90a6afa98abd297036f460be6870ef1b1f864888ca04249) was flagged as malicious by **1 out of 88** security engines. Given that the plain HTTP equivalent [http://moredun.ac.uk/](https://www.virustotal.com/gui/url/463cd29083f4da2fc4953729b27c26f327bb5e0b265f5276d8b73ee552803a2e) received a **0/98** clean detection rating, this single detection represents a low-confidence detection or potential false positive, rather than an active high-severity breach.

Analysis of infrastructure relationships reveals that [moredun.ac.uk](https://www.virustotal.com/gui/domain/moredun.ac.uk) leverages Cloudflare infrastructure for web traffic proxying and DDoS mitigation, alongside dedicated hosting IPs. The external attack surface exposes twelve subdomains supporting essential enterprise functions, including web hosting, mail routing, remote gateways, and service desk portals.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no specific Threat Actors** are directly linked or attributed to [moredun.ac.uk](https://www.virustotal.com/gui/domain/moredun.ac.uk) within the provided intelligence dataset. 

### Campaign Analysis
There are **no active targeted malicious campaigns** registered against or originating from this infrastructure.

### Strategic Sector Risk Context
Although no direct threat actor involvement is recorded in the immediate data, as an academic/research institution domain (`.ac.uk`), [moredun.ac.uk](https://www.virustotal.com/gui/domain/moredun.ac.uk) belongs to a sector frequently targeted by Advanced Persistent Threat (APT) groups and cybercrime syndicates for:
* **Intellectual Property Theft:** Targeting biological, scientific, and veterinary research data.
* **Credential Harvesting:** Leveraging exposed authentication interfaces such as [servicedesk.moredun.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.moredun.ac.uk), [autodiscover.moredun.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.moredun.ac.uk), and [gateway.moredun.ac.uk](https://www.virustotal.com/gui/domain/gateway.moredun.ac.uk) via spear-phishing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Mitigation Steps

1. **Investigate URL Detection Anomaly:** Audit [https://moredun.ac.uk/](https://www.virustotal.com/gui/url/4ef7114ad7529e02f90a6afa98abd297036f460be6870ef1b1f864888ca04249) to ensure no malicious scripts, unauthorized redirects, or injected third-party libraries exist that triggered the 1/88 vendor flag. Request vendor recategorization if verified as a false positive.
2. **Harden Edge Authentication Portals:** Enforce multi-factor authentication (MFA) and strict rate-limiting on sensitive subdomains including [gateway.moredun.ac.uk](https://www.virustotal.com/gui/domain/gateway.moredun.ac.uk), [servicedesk.moredun.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.moredun.ac.uk), and [micollab.moredun.ac.uk](https://www.virustotal.com/gui/domain/micollab.moredun.ac.uk).
3. **Mail Gateway Protection:** Verify SPF, DKIM, and DMARC enforcement across primary email infrastructure endpoints: [mailgw1.moredun.ac.uk](https://www.virustotal.com/gui/domain/mailgw1.moredun.ac.uk), [mailgw2.moredun.ac.uk](https://www.virustotal.com/gui/domain/mailgw2.moredun.ac.uk), and [mail.moredun.ac.uk](https://www.virustotal.com/gui/domain/mail.moredun.ac.uk).
4. **FTP Infrastructure Securing:** Conduct access control reviews on legacy service endpoints like [ftp.moredun.ac.uk](https://www.virustotal.com/gui/domain/ftp.moredun.ac.uk) to prevent unauthorized data exposure or anonymous write permissions.

### YARA Rule (Infrastructure and Domain Monitoring)

The following YARA rule is provided to detect references to domain assets and infrastructure within memory dumps, network packets, or suspicious staged files:

```yara
rule ThreatIntel_Moredun_Domain_Assets {
    meta:
        description = "Detects strings related to Moredun domain infrastructure assets for threat hunting"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "moredun.ac.uk assessment"
    strings:
        $domain_root = "moredun.ac.uk" ascii wide nocase
        $sub_gateway = "gateway.moredun.ac.uk" ascii wide nocase
        $sub_service = "servicedesk.moredun.ac.uk" ascii wide nocase
        $sub_collab  = "micollab.moredun.ac.uk" ascii wide nocase
        $sub_mail1   = "mailgw1.moredun.ac.uk" ascii wide nocase
        $sub_mail2   = "mailgw2.moredun.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist / Indicator of Compromise (IOC) Summary

*Note: Due to the overwhelmingly benign nature of this domain, the following infrastructure indicators should be monitored rather than blindly blocked to avoid operational disruption.*

| Indicator Type | Indicator / URL / IP | Detection Verdict | Status / Action |
| :--- | :--- | :--- | :--- |
| **URL (Low Risk)** | [https://moredun.ac.uk/](https://www.virustotal.com/gui/url/4ef7114ad7529e02f90a6afa98abd297036f460be6870ef1b1f864888ca04249) | 1/88 Malicious | Audit / False Positive Review |
| **IP Address** | [104.21.64.248](https://www.virustotal.com/gui/ip-address/104.21.64.248) | Clean (Cloudflare) | Shared CDN / Monitor |
| **IP Address** | [172.67.188.55](https://www.virustotal.com/gui/ip-address/172.67.188.55) | Clean (Cloudflare) | Shared CDN / Monitor |
| **IP Address** | [104.24.114.150](https://www.virustotal.com/gui/ip-address/104.24.114.150) | Clean (Cloudflare) | Historical Resolution |
| **IP Address** | [104.24.115.150](https://www.virustotal.com/gui/ip-address/104.24.115.150) | Clean (Cloudflare) | Historical Resolution |
| **IP Address** | [213.246.109.109](https://www.virustotal.com/gui/ip-address/213.246.109.109) | Clean (Dedicated) | Origin Server / Internal Infra |

---

## IV. Key Threats Identified

### Low / Suspicious Severity Threats

#### Endpoint Anomaly: [https://moredun.ac.uk/](https://www.virustotal.com/gui/url/4ef7114ad7529e02f90a6afa98abd297036f460be6870ef1b1f864888ca04249)
* **Verdict:** 1/88 Security Vendors Flagged.
* **Assessment:** Low Risk / Potential False Positive.
* **Technical Details:** The HTTPS entry point for [moredun.ac.uk](https://www.virustotal.com/gui/domain/moredun.ac.uk) triggered a single security engine. Single-engine detections on primary organizational websites are typically attributed to heuristic flagging, outdated site-reputation engines, or automated web scrapers misidentifying dynamic JavaScript objects. 

### Critical & High Severity Threats
* **None Identified:** No high-severity malware files, C2 frameworks, active exploits, or ransomware strains were detected in association with [moredun.ac.uk](https://www.virustotal.com/gui/domain/moredun.ac.uk) in the assessed dataset.

---

## V. Undetected/Benign Observations

### Primary Infrastructure
* **Domain:** [moredun.ac.uk](https://www.virustotal.com/gui/domain/moredun.ac.uk) — Flagged **0/91** (Clean).
* **HTTP Endpoint:** [http://moredun.ac.uk/](https://www.virustotal.com/gui/url/463cd29083f4da2fc4953729b27c26f327bb5e0b265f5276d8b73ee552803a2e) — Flagged **0/98** (Clean).

### Infrastructure Resolutions
The target domain resolves across Cloudflare's Content Delivery Network (CDN) and direct infrastructure:
* [104.21.64.248](https://www.virustotal.com/gui/ip-address/104.21.64.248) (Resolved 2021-01-26)
* [172.67.188.55](https://www.virustotal.com/gui/ip-address/172.67.188.55) (Resolved 2020-05-29)
* [104.24.114.150](https://www.virustotal.com/gui/ip-address/104.24.114.150) (Resolved 2019-11-05)
* [104.24.115.150](https://www.virustotal.com/gui/ip-address/104.24.115.150) (Resolved 2019-11-05)
* [213.246.109.109](https://www.virustotal.com/gui/ip-address/213.246.109.109) (Resolved 2018-12-05)

### Subdomain Surface Mapping
The identified subdomains represent legitimate institutional operations. Security posture for these assets is clear of recorded threat indicators:

* **Web Presence & General Services:**
  * [www.moredun.ac.uk](https://www.virustotal.com/gui/domain/www.moredun.ac.uk) — Primary public web application.
  * [servicedesk.moredun.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.moredun.ac.uk) — Internal IT Service Management interface.
* **Email & Communications:**
  * [mail.moredun.ac.uk](https://www.virustotal.com/gui/domain/mail.moredun.ac.uk) — Mail server portal.
  * [mailgw1.moredun.ac.uk](https://www.virustotal.com/gui/domain/mailgw1.moredun.ac.uk) & [mailgw2.moredun.ac.uk](https://www.virustotal.com/gui/domain/mailgw2.moredun.ac.uk) — Inbound/Outbound Mail Gateways.
  * [autodiscover.moredun.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.moredun.ac.uk) — Exchange auto-configuration protocol.
* **Remote Gateway & Collaboration Infrastructure:**
  * [gateway.moredun.ac.uk](https://www.virustotal.com/gui/domain/gateway.moredun.ac.uk) — Secure network gateway / VPN entry point.
  * [micollab.moredun.ac.uk](https://www.virustotal.com/gui/domain/micollab.moredun.ac.uk) & [mricol01.moredun.ac.uk](https://www.virustotal.com/gui/domain/mricol01.moredun.ac.uk) — Enterprise collaboration systems.
  * [mbg1.moredun.ac.uk](https://www.virustotal.com/gui/domain/mbg1.moredun.ac.uk) & [mbg2.moredun.ac.uk](https://www.virustotal.com/gui/domain/mbg2.moredun.ac.uk) — Boundary or media gateway servers.
* **File Transfer:**
  * [ftp.moredun.ac.uk](https://www.virustotal.com/gui/domain/ftp.moredun.ac.uk) — File Transfer Protocol node.

---

## Target (DOMAIN): [moredun.ac.uk](https://www.virustotal.com/gui/domain/moredun.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://moredun.ac.uk/](https://www.virustotal.com/gui/url/4ef7114ad7529e02f90a6afa98abd297036f460be6870ef1b1f864888ca04249) *(Verdict: 1/88 malicious)*
  - [http://moredun.ac.uk/](https://www.virustotal.com/gui/url/463cd29083f4da2fc4953729b27c26f327bb5e0b265f5276d8b73ee552803a2e) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.64.248](https://www.virustotal.com/gui/ip-address/104.21.64.248) *(Date: 2021-01-26)*
  - [172.67.188.55](https://www.virustotal.com/gui/ip-address/172.67.188.55) *(Date: 2020-05-29)*
  - [104.24.114.150](https://www.virustotal.com/gui/ip-address/104.24.114.150) *(Date: 2019-11-05)*
  - [104.24.115.150](https://www.virustotal.com/gui/ip-address/104.24.115.150) *(Date: 2019-11-05)*
  - [213.246.109.109](https://www.virustotal.com/gui/ip-address/213.246.109.109) *(Date: 2018-12-05)*
- **Subdomains**:
  - [mbg1.moredun.ac.uk](https://www.virustotal.com/gui/domain/mbg1.moredun.ac.uk)
  - [servicedesk.moredun.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.moredun.ac.uk)
  - [mbg2.moredun.ac.uk](https://www.virustotal.com/gui/domain/mbg2.moredun.ac.uk)
  - [micollab.moredun.ac.uk](https://www.virustotal.com/gui/domain/micollab.moredun.ac.uk)
  - [autodiscover.moredun.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.moredun.ac.uk)
  - [mail.moredun.ac.uk](https://www.virustotal.com/gui/domain/mail.moredun.ac.uk)
  - [mricol01.moredun.ac.uk](https://www.virustotal.com/gui/domain/mricol01.moredun.ac.uk)
  - [ftp.moredun.ac.uk](https://www.virustotal.com/gui/domain/ftp.moredun.ac.uk)
  - [mailgw1.moredun.ac.uk](https://www.virustotal.com/gui/domain/mailgw1.moredun.ac.uk)
  - [mailgw2.moredun.ac.uk](https://www.virustotal.com/gui/domain/mailgw2.moredun.ac.uk)
  - [www.moredun.ac.uk](https://www.virustotal.com/gui/domain/www.moredun.ac.uk)
  - [gateway.moredun.ac.uk](https://www.virustotal.com/gui/domain/gateway.moredun.ac.uk)
---