# GTI Analysis Report
Generated on: 2026-07-31 13:30:57


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Date of Analysis:** July 31, 2026  
**Data Source:** VirusTotal / Google Threat Intelligence (GTI)  
**Analyst:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on two key domain infrastructure nodes associated with United Kingdom surgical education and medical standards: [iscp.ac.uk](https://www.virustotal.com/gui/domain/iscp.ac.uk) (Intercollegiate Surgical Curriculum Programme) and [rcseng.ac.uk](https://www.virustotal.com/gui/domain/rcseng.ac.uk) (Royal College of Surgeons of England). 

Across all evaluated communication vectors, associated URLs, domain resolutions, and subdomains, security vendor consensus across 90+ threat engines yielded a **0/91 (UNDETECTED)** detection rate. The current threat severity for both primary target domains is classified as **NONE**.

Key findings and architectural observations include:
* **Infrastructure Co-location & Shared Hosting:** Both target domains exhibit tightly integrated hosting infrastructure. Historical and recent DNS resolutions confirm shared hosting on Azure-based UK cloud infrastructure, specifically [51.132.177.181](https://www.virustotal.com/gui/ip-address/51.132.177.181) and [51.11.145.161](https://www.virustotal.com/gui/ip-address/51.11.145.161), as well as legacy co-located IP space ([46.28.251.183](https://www.virustotal.com/gui/ip-address/46.28.251.183), [46.28.251.179](https://www.virustotal.com/gui/ip-address/46.28.251.179), and [46.28.251.178](https://www.virustotal.com/gui/ip-address/46.28.251.178)).
* **Clean Reputation:** None of the 15+ associated URLs—including user authentication, exam portals, and publishing hubs—demonstrate malicious activity or malware delivery behavior.
* **Attack Surface Exposure:** While clean, the exposed subdomains reveal potential high-value administrative interfaces including remote access portals ([citrix.rcseng.ac.uk](https://www.virustotal.com/gui/domain/citrix.rcseng.ac.uk)), authentication services ([auth.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth.rcseng.ac.uk), [auth-uat.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth-uat.rcseng.ac.uk)), clinical research databases ([redcap.rcseng.ac.uk](https://www.virustotal.com/gui/domain/redcap.rcseng.ac.uk)), and VoIP/telecom services ([sip.rcseng.ac.uk](https://www.virustotal.com/gui/domain/sip.rcseng.ac.uk), [lyncdiscover.rcseng.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.rcseng.ac.uk)).

---

## II. Threat Actors and Campaigns

### Threat Intelligence Analysis
Based on GTI cross-correlations and multi-engine telemetry, **no specific Threat Actors or active Threat Campaigns** are directly tied to [iscp.ac.uk](https://www.virustotal.com/gui/domain/iscp.ac.uk) or [rcseng.ac.uk](https://www.virustotal.com/gui/domain/rcseng.ac.uk). Neither domain has been observed serving as Command and Control (C2) servers, payload delivery points, or landing sites for known Advanced Persistent Threat (APT) groups.

### Strategic Threat Landscape & Risks
While no active campaigns were identified in the telemetry, organizations operating in the UK academic and healthcare domains (`.ac.uk`) are frequently targeted by threat actors for specific tactical outcomes:
1. **Credential Harvesting:** High-value authentication subdomains like [auth.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth.rcseng.ac.uk) and surgical exam portals like [http://Surgicalexams@rcseng.ac.uk/](https://www.virustotal.com/gui/url/407fbd2743d2b1d938d4a86896c03de42a77b3ebcd938349f9f461ccef587788) are attractive targets for adversary-in-the-middle (AiTM) phishing kits.
2. **Edge Gateway Exploitation:** Remote access gateways like [citrix.rcseng.ac.uk](https://www.virustotal.com/gui/domain/citrix.rcseng.ac.uk) represent high-priority targets for initial access brokers (IABs) scanning for unpatched remote code execution (RCE) vulnerabilities.
3. **Medical Research Data Theft:** Systems like [redcap.rcseng.ac.uk](https://www.virustotal.com/gui/domain/redcap.rcseng.ac.uk) (REDCap clinical research platform) hold sensitive data that cybercrime syndicates or state-sponsored espionage groups prioritize.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Implement Continuous Attack Surface Management (ASM):**
   * Monitor external-facing subdomains, specifically lower-environment or testing subdomains such as [auth-uat.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth-uat.rcseng.ac.uk), [v10beta.iscp.ac.uk](https://www.virustotal.com/gui/domain/v10beta.iscp.ac.uk), and [cutover.rcseng.ac.uk](https://www.virustotal.com/gui/domain/cutover.rcseng.ac.uk). Ensure non-production environments do not contain live user data or weak access controls.

2. **Secure Key Infrastructure Interfaces:**
   * Enforce Phishing-Resistant Multi-Factor Authentication (MFA) across [auth.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth.rcseng.ac.uk) and [citrix.rcseng.ac.uk](https://www.virustotal.com/gui/domain/citrix.rcseng.ac.uk).
   * Restrict access to [redcap.rcseng.ac.uk](https://www.virustotal.com/gui/domain/redcap.rcseng.ac.uk) via IP allowlisting or mandatory VPN connectivity where applicable.

3. **Mail Gateway & Phishing Safeguards:**
   * Audit email subdomains like [email.iscp.ac.uk](https://www.virustotal.com/gui/domain/email.iscp.ac.uk) to ensure strict compliance with SPF, DKIM, and DMARC enforcement policies (`p=reject`) to prevent spoofing of surgical administrative contacts (e.g., [http://president@rcseng.ac.uk/](https://www.virustotal.com/gui/url/8221d2ad2e1a266e8c961afa75057a47cb6e328e5b85452ce7fed7d22dd3c4d1)).

---

### Proactive Detection Engineering (YARA Rule)

Although no malicious files were observed in the GTI dataset, analysts should deploy proactive detection rules to identify potential credential harvesting or phishing kits impersonating surgical board portals:

```yara
rule Hunt_UK_Surgical_Portal_Phishing
{
    meta:
        description = "Detects phishing templates or malicious landing pages impersonating UK surgical academic platforms"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        target_domains = "iscp.ac.uk, rcseng.ac.uk"

    strings:
        $brand1 = "Intercollegiate Surgical Curriculum Programme" ascii wide
        $brand2 = "Royal College of Surgeons of England" ascii wide
        $brand3 = "ISCP Login" ascii wide
        
        $login_field1 = "type=\"password\"" ascii wide
        $login_field2 = "name=\"pass\"" ascii wide
        
        $susp_script1 = "eval(function(p,a,c,k,e,d)" ascii wide
        $susp_script2 = "unescape(" ascii wide

    condition:
        any of ($brand*) and any of ($login_field*) and any of ($susp_script*)
}
```

---

### Network Blocklist Candidates

> **CRITICAL ADVISORY:** Do **NOT** block these IP addresses or domain names at your perimeter firewalls or DNS resolvers. All items listed below represent legitimate, fully undetected academic and medical infrastructure. Blocking them will cause operational disruption to legitimate surgical training and certification activities.

#### Monitored IP Addresses (Do Not Block):
* [51.132.177.181](https://www.virustotal.com/gui/ip-address/51.132.177.181) (Active hosting for both targets)
* [51.11.145.161](https://www.virustotal.com/gui/ip-address/51.11.145.161) (Active hosting for both targets)
* [46.28.251.183](https://www.virustotal.com/gui/ip-address/46.28.251.183)
* [46.28.251.179](https://www.virustotal.com/gui/ip-address/46.28.251.179)
* [46.28.251.178](https://www.virustotal.com/gui/ip-address/46.28.251.178)
* [185.19.14.136](https://www.virustotal.com/gui/ip-address/185.19.14.136)
* [185.19.14.96](https://www.virustotal.com/gui/ip-address/185.19.14.96)
* [185.19.14.130](https://www.virustotal.com/gui/ip-address/185.19.14.130)
* [85.133.52.177](https://www.virustotal.com/gui/ip-address/85.133.52.177)

#### Target Domains (Allowlist Candidates):
* [iscp.ac.uk](https://www.virustotal.com/gui/domain/iscp.ac.uk)
* [rcseng.ac.uk](https://www.virustotal.com/gui/domain/rcseng.ac.uk)

---

## IV. Key Threats Identified

A breakdown of potential vulnerabilities and operational risks based on the analyzed dataset:

```
+-----------------------------------------------------------------------+
|                         SEVERITY MATRIX                               |
+-----------------------------------------------------------------------+
| Critical Severity | 0 Malicious Payloads / 0 Active Threats           |
| High Severity     | 0 Malicious Payloads / 0 Active Threats           |
| Medium Severity   | Exposed Critical Remote/Auth Attack Surface       |
| Low / Info        | Public Subdomains & Beta Environment Exposure    |
+-----------------------------------------------------------------------+
```

### Critical & High Severity Threats
* **None Detected.** Zero malicious files, trojans, ransomware payloads, or malicious scripts were found associated with [iscp.ac.uk](https://www.virustotal.com/gui/domain/iscp.ac.uk) or [rcseng.ac.uk](https://www.virustotal.com/gui/domain/rcseng.ac.uk).

### Medium Severity (Attack Surface Exposure Risks)
* **Remote Access Gateway Exposure:** The presence of [citrix.rcseng.ac.uk](https://www.virustotal.com/gui/domain/citrix.rcseng.ac.uk) poses an ongoing operational risk if Citrix Virtual Apps and Desktops systems are not regularly patched against zero-day and N-day vulnerabilities.
* **Authentication Endpoint Exposure:** Public accessibility of central identity management interfaces like [auth.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth.rcseng.ac.uk) and clinical databases like [redcap.rcseng.ac.uk](https://www.virustotal.com/gui/domain/redcap.rcseng.ac.uk) exposes these systems to automated brute-force, password-spraying, and credential-stuffing attacks.

### Low / Informational Severity (Development & Administrative Footprint)
* **Staging and Beta Environment Exposure:** Subdomains such as [auth-uat.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth-uat.rcseng.ac.uk), [v10beta.iscp.ac.uk](https://www.virustotal.com/gui/domain/v10beta.iscp.ac.uk), and [cutover.rcseng.ac.uk](https://www.virustotal.com/gui/domain/cutover.rcseng.ac.uk) increase the organization's passive footprint and may reveal internal testing frameworks or legacy codebases to external reconnaissance tools.

---

## V. Undetected/Benign Observations

All assets identified in the threat intelligence dataset were classified as **UNDETECTED** by security vendors. Below is an inventory and functional breakdown of these benign assets:

### 1. Target Domain: [iscp.ac.uk](https://www.virustotal.com/gui/domain/iscp.ac.uk)
* **Verdict:** 0/91 Malicious (Undetected)
* **Primary Role:** Intercollegiate Surgical Curriculum Programme platform.

#### Associated Benign URLs:
* [https://iscp.ac.uk/](https://www.virustotal.com/gui/url/a588e315c1a85178d6def38df145a260427bc21549dea7db8295ec84b54e0515) *(0/92)*
* [https://www.iscp.ac.uk/](https://www.virustotal.com/gui/url/1973529196968fc062fcf856a11abe305561a239a21cd497465b82933c429d06) *(0/98)*
* [http://iscp.ac.uk/](https://www.virustotal.com/gui/url/7efd061d087ccf727c371371c87e7cb1447bef80e09838b9305060d82d54e3a3) *(0/92)*
* [http://www.iscp.ac.uk/](https://www.virustotal.com/gui/url/357a8b3456773291025f9919cd8d6ba945f71247865335802703f4229ca37326) *(0/97)*

#### Subdomain Topology:
* [www.iscp.ac.uk](https://www.virustotal.com/gui/domain/www.iscp.ac.uk) and [www1.iscp.ac.uk](https://www.virustotal.com/gui/domain/www1.iscp.ac.uk) (Primary Web Interfaces)
* [email.iscp.ac.uk](https://www.virustotal.com/gui/domain/email.iscp.ac.uk) (Email Services)
* [rcsx-web-1h.iscp.ac.uk](https://www.virustotal.com/gui/domain/rcsx-web-1h.iscp.ac.uk), [rcs-host-web.iscp.ac.uk](https://www.virustotal.com/gui/domain/rcs-host-web.iscp.ac.uk), and [rcs-iscp-web1.iscp.ac.uk](https://www.virustotal.com/gui/domain/rcs-iscp-web1.iscp.ac.uk) (Web Application Servers)
* [v10beta.iscp.ac.uk](https://www.virustotal.com/gui/domain/v10beta.iscp.ac.uk) (Beta Staging Environment)

---

### 2. Target Domain: [rcseng.ac.uk](https://www.virustotal.com/gui/domain/rcseng.ac.uk)
* **Verdict:** 0/91 Malicious (Undetected)
* **Primary Role:** Main institutional platform for the Royal College of Surgeons of England.

#### Associated Benign URLs:
* [https://rcseng.ac.uk/](https://www.virustotal.com/gui/url/02e11ace020192893c023d7b514a4bbd308a935ad366694b88dbc8638ec12267) *(0/92)*
* [https://www.rcseng.ac.uk/](https://www.virustotal.com/gui/url/1e26a3ee460db50415725632b8296227290ea475412dfb5d7f9fda7cc980f5f9) *(0/92)*
* [http://rcseng.ac.uk/](https://www.virustotal.com/gui/url/76231af1a70f9f4fc14c47d4e28d154b320fd6becf06ec63138dff3e84d6f9d0) *(0/92)*
* [http://www.rcseng.ac.uk/](https://www.virustotal.com/gui/url/17a24dfe30d7d3e9ae731d8cfe534e1907ba075ef2f2984dd3b32a792a066e06) *(0/91)*
* [https://publishing.rcseng.ac.uk/](https://www.virustotal.com/gui/url/5cc46140578618ef506190135d9a3490011e5f9d503d31c7d7dd1f2efffdfbed) *(0/92)*
* [http://publishing.rcseng.ac.uk/](https://www.virustotal.com/gui/url/7d549ca7cf681fd6a14f9ad98a8c29f652366da5dbae77e6777ac9e8919be50e) *(0/92)*
* [https://otlogbook.rcseng.ac.uk/](https://www.virustotal.com/gui/url/6c3b16464893799a60262fe76b1fd3a0d2e6941fee6031746a69fc8a4628a878) *(0/92)* (Operation Theatre Logbook)
* [http://futureofsurgery.rcseng.ac.uk/](https://www.virustotal.com/gui/url/daad269f664f508e44f9c858f4ea2fa5e4924edc8119cf63cd635864a499e6bc) *(0/92)*
* [http://scp.rcseng.ac.uk/](https://www.virustotal.com/gui/url/d26249e9d2814a0a514ebf83c69bb318ad32d3f56ee4375d0f04ece79f3c0d8c) *(0/92)*
* [http://rcseng.ac.uk/education-and-exams/courses/postgraduate-certificate-in-surgery](https://www.virustotal.com/gui/url/55d48d3ca860bb2d25c806e1d95c7ccd41bc335637e41c213cf0fef921f2da88) *(0/91)*
* [https://livesonline.rcseng.ac.uk/](https://www.virustotal.com/gui/url/a2733ec352c2b296d06c4a1ef654e24ccf69c3e2f6a5552f8aa8eaff85805b55) *(0/95)*
* [http://livesonline.rcseng.ac.uk/](https://www.virustotal.com/gui/url/ba9017a0cb7864c47a210ce18a0c8e376fb543f5b1c957f8502afc01b84974c1) *(0/97)*
* [https://heritage.rcseng.ac.uk/](https://www.virustotal.com/gui/url/ffaaf97982656cc2fd1328db5f0461020e9de9c9e717a1ecfc81c7ed5f531e0d) *(0/98)*
* [http://Surgicalexams@rcseng.ac.uk/](https://www.virustotal.com/gui/url/407fbd2743d2b1d938d4a86896c03de42a77b3ebcd938349f9f461ccef587788) *(0/95)*
* [http://president@rcseng.ac.uk/](https://www.virustotal.com/gui/url/8221d2ad2e1a266e8c961afa75057a47cb6e328e5b85452ce7fed7d22dd3c4d1) *(0/98)*

#### Subdomain Infrastructure Breakdown:
* **Authentication & Identity:** [auth.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth.rcseng.ac.uk), [auth-uat.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth-uat.rcseng.ac.uk)
* **Remote Workspace & Enterprise Access:** [citrix.rcseng.ac.uk](https://www.virustotal.com/gui/domain/citrix.rcseng.ac.uk)
* **Clinical & Operational Applications:** [redcap.rcseng.ac.uk](https://www.virustotal.com/gui/domain/redcap.rcseng.ac.uk), [faculty-portal.rcseng.ac.uk](https://www.virustotal.com/gui/domain/faculty-portal.rcseng.ac.uk), [pdf.rcseng.ac.uk](https://www.virustotal.com/gui/domain/pdf.rcseng.ac.uk)
* **Telecom & Unified Communications:** [sip.rcseng.ac.uk](https://www.virustotal.com/gui/domain/sip.rcseng.ac.uk), [lyncdiscover.rcseng.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.rcseng.ac.uk)
* **Core Web Assets & Media:** [static.rcseng.ac.uk](https://www.virustotal.com/gui/domain/static.rcseng.ac.uk), [services.rcseng.ac.uk](https://www.virustotal.com/gui/domain/services.rcseng.ac.uk), [heritage.rcseng.ac.uk](https://www.virustotal.com/gui/domain/heritage.rcseng.ac.uk), [diversity.rcseng.ac.uk](https://www.virustotal.com/gui/domain/diversity.rcseng.ac.uk), [eagle.rcseng.ac.uk](https://www.virustotal.com/gui/domain/eagle.rcseng.ac.uk)
* **Operational Maintenance / Migration Subdomains:** [cutover.rcseng.ac.uk](https://www.virustotal.com/gui/domain/cutover.rcseng.ac.uk), [offline.rcseng.ac.uk](https://www.virustotal.com/gui/domain/offline.rcseng.ac.uk)

### Infrastructure Shared Hosting Correlation
The resolution history indicates that both [iscp.ac.uk](https://www.virustotal.com/gui/domain/iscp.ac.uk) and [rcseng.ac.uk](https://www.virustotal.com/gui/domain/rcseng.ac.uk) rely on identical cloud hosting providers over time, moving jointly from legacy dedicated IP addresses ([46.28.251.183](https://www.virustotal.com/gui/ip-address/46.28.251.183), [46.28.251.179](https://www.virustotal.com/gui/ip-address/46.28.251.179), [46.28.251.178](https://www.virustotal.com/gui/ip-address/46.28.251.178)) to modern Microsoft Azure cloud IP ranges ([51.11.145.161](https://www.virustotal.com/gui/ip-address/51.11.145.161) in 2022 and [51.132.177.181](https://www.virustotal.com/gui/ip-address/51.132.177.181) in 2026). This shared infrastructure demonstrates centralized network administration and clean hosting hygiene.

---

## Target (DOMAIN): [iscp.ac.uk](https://www.virustotal.com/gui/domain/iscp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://iscp.ac.uk/](https://www.virustotal.com/gui/url/a588e315c1a85178d6def38df145a260427bc21549dea7db8295ec84b54e0515) *(Verdict: 0/92 malicious)*
  - [https://www.iscp.ac.uk/](https://www.virustotal.com/gui/url/1973529196968fc062fcf856a11abe305561a239a21cd497465b82933c429d06) *(Verdict: 0/98 malicious)*
  - [http://iscp.ac.uk/](https://www.virustotal.com/gui/url/7efd061d087ccf727c371371c87e7cb1447bef80e09838b9305060d82d54e3a3) *(Verdict: 0/92 malicious)*
  - [http://www.iscp.ac.uk/](https://www.virustotal.com/gui/url/357a8b3456773291025f9919cd8d6ba945f71247865335802703f4229ca37326) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [51.132.177.181](https://www.virustotal.com/gui/ip-address/51.132.177.181) *(Date: 2026-04-18)*
  - [51.11.145.161](https://www.virustotal.com/gui/ip-address/51.11.145.161) *(Date: 2022-10-25)*
  - [46.28.251.183](https://www.virustotal.com/gui/ip-address/46.28.251.183) *(Date: 2019-08-04)*
  - [46.28.251.179](https://www.virustotal.com/gui/ip-address/46.28.251.179) *(Date: 2018-05-25)*
  - [185.19.14.136](https://www.virustotal.com/gui/ip-address/185.19.14.136) *(Date: 2016-05-31)*
  - [185.19.14.96](https://www.virustotal.com/gui/ip-address/185.19.14.96) *(Date: 2015-02-12)*
- **Subdomains**:
  - [www1.iscp.ac.uk](https://www.virustotal.com/gui/domain/www1.iscp.ac.uk)
  - [rcsx-web-1h.iscp.ac.uk](https://www.virustotal.com/gui/domain/rcsx-web-1h.iscp.ac.uk)
  - [email.iscp.ac.uk](https://www.virustotal.com/gui/domain/email.iscp.ac.uk)
  - [rcs-host-web.iscp.ac.uk](https://www.virustotal.com/gui/domain/rcs-host-web.iscp.ac.uk)
  - [rcs-iscp-web1.iscp.ac.uk](https://www.virustotal.com/gui/domain/rcs-iscp-web1.iscp.ac.uk)
  - [v10beta.iscp.ac.uk](https://www.virustotal.com/gui/domain/v10beta.iscp.ac.uk)
  - [iscp.ac.uk](https://www.virustotal.com/gui/domain/iscp.ac.uk)
  - [www.iscp.ac.uk](https://www.virustotal.com/gui/domain/www.iscp.ac.uk)
---
## Target (DOMAIN): [rcseng.ac.uk](https://www.virustotal.com/gui/domain/rcseng.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://publishing.rcseng.ac.uk/](https://www.virustotal.com/gui/url/5cc46140578618ef506190135d9a3490011e5f9d503d31c7d7dd1f2efffdfbed) *(Verdict: 0/92 malicious)*
  - [https://rcseng.ac.uk/](https://www.virustotal.com/gui/url/02e11ace020192893c023d7b514a4bbd308a935ad366694b88dbc8638ec12267) *(Verdict: 0/92 malicious)*
  - [https://otlogbook.rcseng.ac.uk/](https://www.virustotal.com/gui/url/6c3b16464893799a60262fe76b1fd3a0d2e6941fee6031746a69fc8a4628a878) *(Verdict: 0/92 malicious)*
  - [http://rcseng.ac.uk/](https://www.virustotal.com/gui/url/76231af1a70f9f4fc14c47d4e28d154b320fd6becf06ec63138dff3e84d6f9d0) *(Verdict: 0/92 malicious)*
  - [https://www.rcseng.ac.uk/](https://www.virustotal.com/gui/url/1e26a3ee460db50415725632b8296227290ea475412dfb5d7f9fda7cc980f5f9) *(Verdict: 0/92 malicious)*
  - [http://publishing.rcseng.ac.uk/](https://www.virustotal.com/gui/url/7d549ca7cf681fd6a14f9ad98a8c29f652366da5dbae77e6777ac9e8919be50e) *(Verdict: 0/92 malicious)*
  - [http://futureofsurgery.rcseng.ac.uk/](https://www.virustotal.com/gui/url/daad269f664f508e44f9c858f4ea2fa5e4924edc8119cf63cd635864a499e6bc) *(Verdict: 0/92 malicious)*
  - [http://scp.rcseng.ac.uk/](https://www.virustotal.com/gui/url/d26249e9d2814a0a514ebf83c69bb318ad32d3f56ee4375d0f04ece79f3c0d8c) *(Verdict: 0/92 malicious)*
  - [http://www.rcseng.ac.uk/](https://www.virustotal.com/gui/url/17a24dfe30d7d3e9ae731d8cfe534e1907ba075ef2f2984dd3b32a792a066e06) *(Verdict: 0/91 malicious)*
  - [http://rcseng.ac.uk/education-and-exams/courses/postgraduate-certificate-in-surgery](https://www.virustotal.com/gui/url/55d48d3ca860bb2d25c806e1d95c7ccd41bc335637e41c213cf0fef921f2da88) *(Verdict: 0/91 malicious)*
  - [https://livesonline.rcseng.ac.uk/](https://www.virustotal.com/gui/url/a2733ec352c2b296d06c4a1ef654e24ccf69c3e2f6a5552f8aa8eaff85805b55) *(Verdict: 0/95 malicious)*
  - [http://Surgicalexams@rcseng.ac.uk/](https://www.virustotal.com/gui/url/407fbd2743d2b1d938d4a86896c03de42a77b3ebcd938349f9f461ccef587788) *(Verdict: 0/95 malicious)*
  - [http://president@rcseng.ac.uk/](https://www.virustotal.com/gui/url/8221d2ad2e1a266e8c961afa75057a47cb6e328e5b85452ce7fed7d22dd3c4d1) *(Verdict: 0/98 malicious)*
  - [http://livesonline.rcseng.ac.uk/](https://www.virustotal.com/gui/url/ba9017a0cb7864c47a210ce18a0c8e376fb543f5b1c957f8502afc01b84974c1) *(Verdict: 0/97 malicious)*
  - [https://heritage.rcseng.ac.uk/](https://www.virustotal.com/gui/url/ffaaf97982656cc2fd1328db5f0461020e9de9c9e717a1ecfc81c7ed5f531e0d) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [51.132.177.181](https://www.virustotal.com/gui/ip-address/51.132.177.181) *(Date: 2026-05-01)*
  - [51.11.145.161](https://www.virustotal.com/gui/ip-address/51.11.145.161) *(Date: 2022-01-26)*
  - [46.28.251.178](https://www.virustotal.com/gui/ip-address/46.28.251.178) *(Date: 2019-08-15)*
  - [185.19.14.130](https://www.virustotal.com/gui/ip-address/185.19.14.130) *(Date: 2016-09-26)*
  - [85.133.52.177](https://www.virustotal.com/gui/ip-address/85.133.52.177) *(Date: 2015-02-06)*
- **Subdomains**:
  - [auth-uat.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth-uat.rcseng.ac.uk)
  - [pdf.rcseng.ac.uk](https://www.virustotal.com/gui/domain/pdf.rcseng.ac.uk)
  - [auth.rcseng.ac.uk](https://www.virustotal.com/gui/domain/auth.rcseng.ac.uk)
  - [cutover.rcseng.ac.uk](https://www.virustotal.com/gui/domain/cutover.rcseng.ac.uk)
  - [faculty-portal.rcseng.ac.uk](https://www.virustotal.com/gui/domain/faculty-portal.rcseng.ac.uk)
  - [heritage.rcseng.ac.uk](https://www.virustotal.com/gui/domain/heritage.rcseng.ac.uk)
  - [offline.rcseng.ac.uk](https://www.virustotal.com/gui/domain/offline.rcseng.ac.uk)
  - [diversity.rcseng.ac.uk](https://www.virustotal.com/gui/domain/diversity.rcseng.ac.uk)
  - [citrix.rcseng.ac.uk](https://www.virustotal.com/gui/domain/citrix.rcseng.ac.uk)
  - [redcap.rcseng.ac.uk](https://www.virustotal.com/gui/domain/redcap.rcseng.ac.uk)
  - [eagle.rcseng.ac.uk](https://www.virustotal.com/gui/domain/eagle.rcseng.ac.uk)
  - [lyncdiscover.rcseng.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.rcseng.ac.uk)
  - [sip.rcseng.ac.uk](https://www.virustotal.com/gui/domain/sip.rcseng.ac.uk)
  - [static.rcseng.ac.uk](https://www.virustotal.com/gui/domain/static.rcseng.ac.uk)
  - [services.rcseng.ac.uk](https://www.virustotal.com/gui/domain/services.rcseng.ac.uk)
---