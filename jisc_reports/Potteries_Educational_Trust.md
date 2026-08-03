# GTI Analysis Report
Generated on: 2026-07-31 13:28:10


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Assessment & Threat Intelligence Analysis

**Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence Analyst  
**Focus Targets**: Academic and Institutional Web Infrastructure ([potteries.ac.uk](https://www.virustotal.com/gui/domain/potteries.ac.uk), [potterieseducationaltrust.ac.uk](https://www.virustotal.com/gui/domain/potterieseducationaltrust.ac.uk), [sot6fc.ac.uk](https://www.virustotal.com/gui/domain/sot6fc.ac.uk), [stokesfc.ac.uk](https://www.virustotal.com/gui/domain/stokesfc.ac.uk))

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across four primary target domain assets associated with the Potteries Educational Trust and Stoke-on-Trent Sixth Form College network. Aggregated diagnostic telemetry from VirusTotal and Google Threat Intelligence (GTI) indicates a **CLEAN / UNDETECTED** security posture across all evaluated endpoints, with 0 out of 91+ security vendors flagging any domain as malicious.

### Key Trends & Operational Findings
1. **Zero Active Malware Detections**: None of the root domains, associated subdomains, or hosted static/dynamic endpoints currently exhibit malicious signatures, vendor flags, or active threat indicators.
2. **Exposed Operational Surface**: Subdomain telemetry reveals significant exposed internal and external services, including remote access endpoints ([vpn.potteries.ac.uk](https://www.virustotal.com/gui/domain/vpn.potteries.ac.uk)), mail transfer agents ([authsmtp.potteries.ac.uk](https://www.virustotal.com/gui/domain/authsmtp.potteries.ac.uk), [smtps.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/smtps.stokesfc.ac.uk)), enterprise webmail/exchange servers ([sfc-exchange.potteries.ac.uk](https://www.virustotal.com/gui/domain/sfc-exchange.potteries.ac.uk), [exchange.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/exchange.stokesfc.ac.uk)), and student/parent authentication portals ([apply.potteries.ac.uk](https://www.virustotal.com/gui/domain/apply.potteries.ac.uk), [parentportal.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.stokesfc.ac.uk)).
3. **Internal IP Disclosure**: Historical DNS resolution records disclose an RFC 1918 private IPv4 address ([172.17.1.100](https://www.virustotal.com/gui/ip-address/172.17.1.100)) mapped to public domain records, pointing to potential DNS misconfiguration or internal network leakage.

---

## II. Threat Actors and Campaigns

Based on current dataset telemetry, **no specific Threat Actors or active Cyber Crime / APT Campaigns** are directly linked to these assets. 

### Adversary Threat Modeling & Attack Vectors
Although no active campaign is identified, educational institutions of this profile are consistently targeted by opportunistic threat actors (e.g., initial access brokers, ransomware affiliates, and credential harvesters). Potential threat vectors inherent to the discovered subdomains include:

* **Credential Harvesting via Portals**: Exposed authentication interfaces such as [mysfc-hub.potteries.ac.uk](https://www.virustotal.com/gui/domain/mysfc-hub.potteries.ac.uk) and [parentportal.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.stokesfc.ac.uk) present attractive targets for targeted spear-phishing and adversary-in-the-middle (AiTM) phishing kits.
* **Exploitation of Web Plugins**: The reliance on Content Management System (CMS) plugins, as observed in [http://stokesfc.ac.uk/wp-content/plugins/wpcf7-redirect/build/js/wpcf7-redirect-frontend-script.js](https://www.virustotal.com/gui/url/807e93dd66a523971363f942f51319558b27ec07d49c72389d1a0e6e699f6655) (Contact Form 7 Redirect plugin), requires rigorous patch management to prevent remote code execution (RCE) or cross-site scripting (XSS) attacks.
* **VPN & Exchange Exploitation**: Legacy edge vulnerabilities on gateways like [vpn.potteries.ac.uk](https://www.virustotal.com/gui/domain/vpn.potteries.ac.uk) and [exchange.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/exchange.stokesfc.ac.uk) are primary targets for unauthenticated remote access.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Audit External DNS Records**: Review public DNS zone files to remove internal IP exposure ([172.17.1.100](https://www.virustotal.com/gui/ip-address/172.17.1.100)) to reduce topology disclosure.
2. **Harden & Enforce MFA on Remote Access Services**: Mandate phishing-resistant Multi-Factor Authentication (MFA) across all remote access nodes, specifically [vpn.potteries.ac.uk](https://www.virustotal.com/gui/domain/vpn.potteries.ac.uk), [sfc-exchange.potteries.ac.uk](https://www.virustotal.com/gui/domain/sfc-exchange.potteries.ac.uk), and [exchange.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/exchange.stokesfc.ac.uk).
3. **Third-Party Web Application Auditing**: Conduct regular vulnerability assessments on exposed WordPress scripts and web dependencies (e.g., [http://stokesfc.ac.uk/wp-content/plugins/wpcf7-redirect/build/js/wpcf7-redirect-frontend-script.js](https://www.virustotal.com/gui/url/807e93dd66a523971363f942f51319558b27ec07d49c72389d1a0e6e699f6655)).

### Draft YARA Detection Rules
The following YARA rule is drafted to identify potential brand spoofing, typosquatting, or unauthorized domain impersonation targeting the organization's core domains:

```yara
rule Brand_Protection_Potteries_Educational_Trust {
    meta:
        description = "Detects references to Potteries Educational Trust infrastructure in suspicious files or phishing templates"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $d1 = "potteries.ac.uk" ascii wide nocase
        $d2 = "potterieseducationaltrust.ac.uk" ascii wide nocase
        $d3 = "stokesfc.ac.uk" ascii wide nocase
        $d4 = "sot6fc.ac.uk" ascii wide nocase
        $s1 = "mysfc-hub" ascii wide nocase
        $s2 = "sfc-exchange" ascii wide nocase
    condition:
        any of ($d*) or any of ($s*)
}
```

### Network Monitoring & Infrastructure Candidates
While no active threat blocklists apply due to zero malware verdicts, the following IP resolutions associated with the target domain infrastructure should be placed on internal SOC monitoring lists for abnormal traffic spikes or anomalous outbound connections:

* [151.236.222.200](https://www.virustotal.com/gui/ip-address/151.236.222.200) (Primary Web Host)
* [213.52.130.119](https://www.virustotal.com/gui/ip-address/213.52.130.119) (Infrastructure Host)
* [193.39.255.51](https://www.virustotal.com/gui/ip-address/193.39.255.51) (Legacy Web Host)
* [213.171.205.17](https://www.virustotal.com/gui/ip-address/213.171.205.17) (Shared Infrastructure)
* [89.145.80.11](https://www.virustotal.com/gui/ip-address/89.145.80.11) (Shared Infrastructure)
* [172.17.1.100](https://www.virustotal.com/gui/ip-address/172.17.1.100) (Internal Non-Routable IP — Review DNS Config)

---

## IV. Key Threats Identified

### Malicious File Analysis
* **Critical / High / Medium Severity Files**: **0 File Indicators Identified.**  
  No malicious files, payloads, or binary artifacts were submitted or linked within the scope of this intelligence dataset.

### Technical Severity Categorization of Infrastructure Assets

| Risk Severity | Asset / Vulnerability Description | Mitigation Objective |
| :--- | :--- | :--- |
| **Low / Informational** | **Private IP Leakage**: [172.17.1.100](https://www.virustotal.com/gui/ip-address/172.17.1.100) listed in historical domain resolutions for [potteries.ac.uk](https://www.virustotal.com/gui/domain/potteries.ac.uk). | Clean up public DNS record maps to obscure internal network routing structure. |
| **Low / Informational** | **Exposed Exchange Infrastructure**: [sfc-exchange.potteries.ac.uk](https://www.virustotal.com/gui/domain/sfc-exchange.potteries.ac.uk) and [exchange.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/exchange.stokesfc.ac.uk). | Enforce continuous patching, perimeter access control filters, and MFA. |
| **Low / Informational** | **Exposed Access Portal**: [vpn.potteries.ac.uk](https://www.virustotal.com/gui/domain/vpn.potteries.ac.uk). | Mandate zero-trust network access (ZTNA) or strict multi-factor authentication. |

---

## V. Undetected/Benign Observations

All targeted web properties and associated subdomains show complete benign/undetected verdicts from security vendors. The following telemetry details the verified safe infrastructure assets evaluated during this assessment:

### Core Domains
* [potteries.ac.uk](https://www.virustotal.com/gui/domain/potteries.ac.uk) — Verdict: **UNDETECTED** (0/91 vendors flagged)
* [potterieseducationaltrust.ac.uk](https://www.virustotal.com/gui/domain/potterieseducationaltrust.ac.uk) — Verdict: **UNDETECTED** (0/91 vendors flagged)
* [sot6fc.ac.uk](https://www.virustotal.com/gui/domain/sot6fc.ac.uk) — Verdict: **UNDETECTED** (0/91 vendors flagged)
* [stokesfc.ac.uk](https://www.virustotal.com/gui/domain/stokesfc.ac.uk) — Verdict: **UNDETECTED** (0/91 vendors flagged)

### Discovered Subdomains & Operational Roles
* **Administration & Portals**: [lettings.potteries.ac.uk](https://www.virustotal.com/gui/domain/lettings.potteries.ac.uk), [mysfc-hub.potteries.ac.uk](https://www.virustotal.com/gui/domain/mysfc-hub.potteries.ac.uk), [apply.potteries.ac.uk](https://www.virustotal.com/gui/domain/apply.potteries.ac.uk), [sfc-pms.potteries.ac.uk](https://www.virustotal.com/gui/domain/sfc-pms.potteries.ac.uk), [apply.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/apply.stokesfc.ac.uk), [parentportal.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.stokesfc.ac.uk), [cedar.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/cedar.stokesfc.ac.uk), [cedartest.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/cedartest.stokesfc.ac.uk), [homelink.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/homelink.stokesfc.ac.uk), [vtour.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/vtour.stokesfc.ac.uk), [www.potterieseducationaltrust.ac.uk](https://www.virustotal.com/gui/domain/www.potterieseducationaltrust.ac.uk)
* **Mail & Communications Infrastructure**: [authsmtp.potteries.ac.uk](https://www.virustotal.com/gui/domain/authsmtp.potteries.ac.uk), [mailer.potteries.ac.uk](https://www.virustotal.com/gui/domain/mailer.potteries.ac.uk), [outmail.potteries.ac.uk](https://www.virustotal.com/gui/domain/outmail.potteries.ac.uk), [zmail.potteries.ac.uk](https://www.virustotal.com/gui/domain/zmail.potteries.ac.uk), [mx0.potteries.ac.uk](https://www.virustotal.com/gui/domain/mx0.potteries.ac.uk), [sfc-exchange.potteries.ac.uk](https://www.virustotal.com/gui/domain/sfc-exchange.potteries.ac.uk), [exchange.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/exchange.stokesfc.ac.uk), [studentemail.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/studentemail.stokesfc.ac.uk), [studentmail.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/studentmail.stokesfc.ac.uk), [smtps.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/smtps.stokesfc.ac.uk), [cpcalendars.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.stokesfc.ac.uk)
* **Core Network & Servers**: [vpn.potteries.ac.uk](https://www.virustotal.com/gui/domain/vpn.potteries.ac.uk), [server.potteries.ac.uk](https://www.virustotal.com/gui/domain/server.potteries.ac.uk), [vps.potteries.ac.uk](https://www.virustotal.com/gui/domain/vps.potteries.ac.uk), [ms1.potteries.ac.uk](https://www.virustotal.com/gui/domain/ms1.potteries.ac.uk), [sfc-dns-01.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/sfc-dns-01.stokesfc.ac.uk), [smoothwall01.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/smoothwall01.stokesfc.ac.uk), [internet.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/internet.stokesfc.ac.uk)

### Verified Benign URLs
* [https://www.potteries.ac.uk/](https://www.virustotal.com/gui/url/7f542456c3b1157eb862b894898dcf2ec1bd777eed1fcedc49cb4031c12a8c91) — Verdict: 0/92 malicious
* [http://potteries.ac.uk/](https://www.virustotal.com/gui/url/3f13d9c5a47fee1854ba72995607dcce0614811e1a8c514694b2f67d44860bbf) — Verdict: 0/95 malicious
* [http://potterieseducationaltrust.ac.uk/](https://www.virustotal.com/gui/url/a95cc2138f82a1a07240457d66bda75788d618dd9aa2a3e8482675390627476c) — Verdict: 0/71 malicious
* [http://stokesfc.ac.uk/](https://www.virustotal.com/gui/url/ffe68eae2fabb7370acaa0e6e0202133fc47bd91695a54b4f8947b76477b8056) — Verdict: 0/93 malicious
* [https://stokesfc.ac.uk/](https://www.virustotal.com/gui/url/cbe838ce64f0d50b5e762781eb1a11dedefbb3942928734bd092519980dadda7) — Verdict: 0/93 malicious
* [https://www.stokesfc.ac.uk/](https://www.virustotal.com/gui/url/28cafa7c7ab124ea199fee1372cb89dc9e648b6f817e33ac20dfd53ad244bc60) — Verdict: 0/94 malicious
* [https://vtour.stokesfc.ac.uk/](https://www.virustotal.com/gui/url/2694c51b85a623fdc963d3bdb5f7f3eeaeb7377cebc5a18689e9164c63a67a44) — Verdict: 0/97 malicious
* [http://cedar.stokesfc.ac.uk/](https://www.virustotal.com/gui/url/ac36c8b28e3dc1326627d07bdbe6263b4b7b2555f35e1a717441b12d17585408) — Verdict: 0/97 malicious
* [http://stokesfc.ac.uk/wp-content/plugins/wpcf7-redirect/build/js/wpcf7-redirect-frontend-script.js](https://www.virustotal.com/gui/url/807e93dd66a523971363f942f51319558b27ec07d49c72389d1a0e6e699f6655) — Verdict: 0/93 malicious
* [https://stokesfc.ac.uk/attachments/9wowhphmv6/](https://www.virustotal.com/gui/url/be89a32e1c9c161d82a0a6d6a12115233b83434816ab243cfbe100a81eea3cd3) — Verdict: 0/79 malicious

---

## Target (DOMAIN): [potteries.ac.uk](https://www.virustotal.com/gui/domain/potteries.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.potteries.ac.uk/](https://www.virustotal.com/gui/url/7f542456c3b1157eb862b894898dcf2ec1bd777eed1fcedc49cb4031c12a8c91) *(Verdict: 0/92 malicious)*
  - [http://potteries.ac.uk/](https://www.virustotal.com/gui/url/3f13d9c5a47fee1854ba72995607dcce0614811e1a8c514694b2f67d44860bbf) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [151.236.222.200](https://www.virustotal.com/gui/ip-address/151.236.222.200) *(Date: 2025-12-10)*
  - [213.52.130.119](https://www.virustotal.com/gui/ip-address/213.52.130.119) *(Date: 2025-07-22)*
  - [172.17.1.100](https://www.virustotal.com/gui/ip-address/172.17.1.100) *(Date: 2022-06-21)*
  - [193.39.255.51](https://www.virustotal.com/gui/ip-address/193.39.255.51) *(Date: 2019-11-13)*
- **Subdomains**:
  - [potteries.ac.uk](https://www.virustotal.com/gui/domain/potteries.ac.uk)
  - [lettings.potteries.ac.uk](https://www.virustotal.com/gui/domain/lettings.potteries.ac.uk)
  - [mysfc-hub.potteries.ac.uk](https://www.virustotal.com/gui/domain/mysfc-hub.potteries.ac.uk)
  - [apply.potteries.ac.uk](https://www.virustotal.com/gui/domain/apply.potteries.ac.uk)
  - [sfc-pms.potteries.ac.uk](https://www.virustotal.com/gui/domain/sfc-pms.potteries.ac.uk)
  - [ms1.potteries.ac.uk](https://www.virustotal.com/gui/domain/ms1.potteries.ac.uk)
  - [sfc-exchange.potteries.ac.uk](https://www.virustotal.com/gui/domain/sfc-exchange.potteries.ac.uk)
  - [authsmtp.potteries.ac.uk](https://www.virustotal.com/gui/domain/authsmtp.potteries.ac.uk)
  - [mailer.potteries.ac.uk](https://www.virustotal.com/gui/domain/mailer.potteries.ac.uk)
  - [outmail.potteries.ac.uk](https://www.virustotal.com/gui/domain/outmail.potteries.ac.uk)
  - [zmail.potteries.ac.uk](https://www.virustotal.com/gui/domain/zmail.potteries.ac.uk)
  - [mx0.potteries.ac.uk](https://www.virustotal.com/gui/domain/mx0.potteries.ac.uk)
  - [vpn.potteries.ac.uk](https://www.virustotal.com/gui/domain/vpn.potteries.ac.uk)
  - [server.potteries.ac.uk](https://www.virustotal.com/gui/domain/server.potteries.ac.uk)
  - [vps.potteries.ac.uk](https://www.virustotal.com/gui/domain/vps.potteries.ac.uk)
---
## Target (DOMAIN): [potterieseducationaltrust.ac.uk](https://www.virustotal.com/gui/domain/potterieseducationaltrust.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://potterieseducationaltrust.ac.uk/](https://www.virustotal.com/gui/url/a95cc2138f82a1a07240457d66bda75788d618dd9aa2a3e8482675390627476c) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.potterieseducationaltrust.ac.uk](https://www.virustotal.com/gui/domain/www.potterieseducationaltrust.ac.uk)
---
## Target (DOMAIN): [sot6fc.ac.uk](https://www.virustotal.com/gui/domain/sot6fc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [stokesfc.ac.uk](https://www.virustotal.com/gui/domain/stokesfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://stokesfc.ac.uk/](https://www.virustotal.com/gui/url/ffe68eae2fabb7370acaa0e6e0202133fc47bd91695a54b4f8947b76477b8056) *(Verdict: 0/93 malicious)*
  - [https://stokesfc.ac.uk/](https://www.virustotal.com/gui/url/cbe838ce64f0d50b5e762781eb1a11dedefbb3942928734bd092519980dadda7) *(Verdict: 0/93 malicious)*
  - [https://www.stokesfc.ac.uk/](https://www.virustotal.com/gui/url/28cafa7c7ab124ea199fee1372cb89dc9e648b6f817e33ac20dfd53ad244bc60) *(Verdict: 0/94 malicious)*
  - [https://vtour.stokesfc.ac.uk/](https://www.virustotal.com/gui/url/2694c51b85a623fdc963d3bdb5f7f3eeaeb7377cebc5a18689e9164c63a67a44) *(Verdict: 0/97 malicious)*
  - [http://cedar.stokesfc.ac.uk/](https://www.virustotal.com/gui/url/ac36c8b28e3dc1326627d07bdbe6263b4b7b2555f35e1a717441b12d17585408) *(Verdict: 0/97 malicious)*
  - [http://stokesfc.ac.uk/wp-content/plugins/wpcf7-redirect/build/js/wpcf7-redirect-frontend-script.js](https://www.virustotal.com/gui/url/807e93dd66a523971363f942f51319558b27ec07d49c72389d1a0e6e699f6655) *(Verdict: 0/93 malicious)*
  - [https://stokesfc.ac.uk/attachments/9wowhphmv6/](https://www.virustotal.com/gui/url/be89a32e1c9c161d82a0a6d6a12115233b83434816ab243cfbe100a81eea3cd3) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [151.236.222.200](https://www.virustotal.com/gui/ip-address/151.236.222.200) *(Date: 2025-05-20)*
  - [193.39.255.51](https://www.virustotal.com/gui/ip-address/193.39.255.51) *(Date: 2020-10-12)*
  - [213.171.205.17](https://www.virustotal.com/gui/ip-address/213.171.205.17) *(Date: 2019-08-09)*
  - [89.145.80.11](https://www.virustotal.com/gui/ip-address/89.145.80.11) *(Date: 2019-08-09)*
- **Subdomains**:
  - [stokesfc.ac.uk](https://www.virustotal.com/gui/domain/stokesfc.ac.uk)
  - [sfc-dns-01.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/sfc-dns-01.stokesfc.ac.uk)
  - [smoothwall01.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/smoothwall01.stokesfc.ac.uk)
  - [cedartest.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/cedartest.stokesfc.ac.uk)
  - [vtour.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/vtour.stokesfc.ac.uk)
  - [apply.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/apply.stokesfc.ac.uk)
  - [exchange.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/exchange.stokesfc.ac.uk)
  - [homelink.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/homelink.stokesfc.ac.uk)
  - [internet.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/internet.stokesfc.ac.uk)
  - [parentportal.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.stokesfc.ac.uk)
  - [studentemail.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/studentemail.stokesfc.ac.uk)
  - [studentmail.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/studentmail.stokesfc.ac.uk)
  - [cpcalendars.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.stokesfc.ac.uk)
  - [cedar.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/cedar.stokesfc.ac.uk)
  - [smtps.stokesfc.ac.uk](https://www.virustotal.com/gui/domain/smtps.stokesfc.ac.uk)
---