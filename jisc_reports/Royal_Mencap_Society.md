# GTI Analysis Report
Generated on: 2026-07-31 13:31:25


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Sector Infrastructure Threat Assessment

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation based on GTI telemetry targeting key higher education/further education domain assets within the United Kingdom (`.ac.uk` TLDs). 

Across all four primary organizational domains evaluated—[dilstoncollege.ac.uk](https://www.virustotal.com/gui/domain/dilstoncollege.ac.uk), [luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/luftoncollege.ac.uk), [mnc.ac.uk](https://www.virustotal.com/gui/domain/mnc.ac.uk), and [pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/pengwerncollege.ac.uk)—zero out of 91 security vendors reported malicious activity (**Verdict: UNDETECTED**, **Severity: NONE**). 

While the current telemetry shows a clean posture with no active malware hostings, malicious redirects, or domain flags, educational infrastructure remains a high-value target for threat actors specializing in Business Email Compromise (BEC), credential harvesting, and ransomware access brokering. This analysis breaks down the observed asset subdomains, historical IP resolutions, and proactive defensive measures required to maintain this posture.

---

## II. Threat Actors and Campaigns

### Threat Actor and Campaign Analysis
No explicit Threat Actors or active cyber espionage/cybercrime Campaigns were identified directly within the provided GTI threat telemetry for these assets. 

### Contextual Sector Threat Profile
Although no attribution to specific threat actors (e.g., APT groups or ransomware operators) is linked directly to these specific indicators at this time, the educational sector (`.ac.uk`) routinely faces threats from:
*   **Credential Harvesting / Phishing Campaigns**: Leveraging mail infrastructure (e.g., [mail.dilstoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.dilstoncollege.ac.uk), [mail.luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.luftoncollege.ac.uk), [mail.mnc.ac.uk](https://www.virustotal.com/gui/domain/mail.mnc.ac.uk)) for targeted spear-phishing or leveraging institutional trust to pass email authentication checks.
*   **Initial Access Brokers (IABs)**: Exploiting legacy remote access endpoints or misconfigured web portals (e.g., [m.pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/m.pengwerncollege.ac.uk)) to gain footholds for secondary ransomware deployments.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Email Authentication & SPF/DKIM/DMARC Enforcement**: Strictly enforce `p=reject` DMARC policies across mail servers ([mail.dilstoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.dilstoncollege.ac.uk), [mail.luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.luftoncollege.ac.uk), and [mail.mnc.ac.uk](https://www.virustotal.com/gui/domain/mail.mnc.ac.uk)) to prevent domain spoofing in BEC campaigns.
2. **Infrastructure Monitoring**: Audit historical IP allocations such as [149.255.59.193](https://www.virustotal.com/gui/ip-address/149.255.59.193) and [216.185.152.157](https://www.virustotal.com/gui/ip-address/216.185.152.157) to ensure no residual legacy routing or unauthorized open ports remain exposed.
3. **Multi-Factor Authentication (MFA)**: Mandate phishing-resistant MFA (e.g., FIDO2 / WebAuthn) for all mobile web endpoints, including [m.pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/m.pengwerncollege.ac.uk).

### Proactive Threat Detection Rule
Because no malicious file binaries were present in the target data, the following rule provides a proactive threat hunting capability to detect suspicious PDF phishing lures targeting academic credential portals across endpoint telemetry:

```yara
rule Proactive_Academic_Phishing_Lure_PDF {
    meta:
        description = "Detects generic PDF documents containing suspicious credential harvesting lures targeting academic portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_magic = { 25 50 44 46 }
        $str_login = "login" ascii nocase
        $str_portal = "portal" ascii nocase
        $str_verify = "verify your account" ascii nocase
        $str_edu = ".ac.uk" ascii nocase
        $url_http = "http" ascii nocase
    condition:
        $pdf_magic at 0 and
        2 of ($str_*) and
        $url_http
}
```

### Network Blocklist Candidates
* **Active Malicious Candidates**: *None identified in current GTI data.*
* **Infrastructure Resolution Watchlist** (Monitored Internal/Hosting IPs & Domains):
  * [149.255.59.193](https://www.virustotal.com/gui/ip-address/149.255.59.193) (Historical resolution for [luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/luftoncollege.ac.uk))
  * [216.185.152.157](https://www.virustotal.com/gui/ip-address/216.185.152.157) (Historical resolution for [pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/pengwerncollege.ac.uk))
  * Subdomain infrastructure: [mail.dilstoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.dilstoncollege.ac.uk), [mail.luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.luftoncollege.ac.uk), [mail.mnc.ac.uk](https://www.virustotal.com/gui/domain/mail.mnc.ac.uk), [m.pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/m.pengwerncollege.ac.uk)

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

| Severity Level | Threat Name / Hash | Target Assets Affected | Vendor Detection | Key Characteristics |
| :--- | :--- | :--- | :--- | :--- |
| **Critical Severity** | *None* | *None* | N/A | No critical files identified. |
| **High Severity** | *None* | *None* | N/A | No high-risk files identified. |
| **Medium Severity** | *None* | *None* | N/A | No medium-risk files identified. |
| **Low Severity** | *None* | *None* | N/A | No low-risk files identified. |

*Summary*: Zero malicious files were identified across the submitted threat intelligence datasets.

---

## V. Undetected/Benign Observations

All target domains and associated subdomains evaluated in this cycle returned an **UNDETECTED** verdict from security engines (0/91 positive flags). Below is the breakdown of the legitimate educational network infrastructure:

1. **[dilstoncollege.ac.uk](https://www.virustotal.com/gui/domain/dilstoncollege.ac.uk)**
   * **Verdict**: Clean (0/91 Vendors | Severity: NONE)
   * **Communicating Subdomains**:
     * [mail.dilstoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.dilstoncollege.ac.uk) – Primary mail gateway node.
     * [www.dilstoncollege.ac.uk](https://www.virustotal.com/gui/domain/www.dilstoncollege.ac.uk) – Primary web application server.

2. **[luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/luftoncollege.ac.uk)**
   * **Verdict**: Clean (0/91 Vendors | Severity: NONE)
   * **Infrastructure Mapping**: Associated with IP address [149.255.59.193](https://www.virustotal.com/gui/ip-address/149.255.59.193) (Resolution date: 2019-05-27).
   * **Communicating Subdomains**:
     * [mail.luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.luftoncollege.ac.uk) – Dedicated mail server infrastructure.
     * [www.luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/www.luftoncollege.ac.uk) – Core public web portal.

3. **[mnc.ac.uk](https://www.virustotal.com/gui/domain/mnc.ac.uk)**
   * **Verdict**: Clean (0/91 Vendors | Severity: NONE)
   * **Communicating Subdomains**:
     * [www.mnc.ac.uk](https://www.virustotal.com/gui/domain/www.mnc.ac.uk) – Web portal endpoint.
     * [mail.mnc.ac.uk](https://www.virustotal.com/gui/domain/mail.mnc.ac.uk) – Dedicated mail transfer agent.

4. **[pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/pengwerncollege.ac.uk)**
   * **Verdict**: Clean (0/91 Vendors | Severity: NONE)
   * **Infrastructure Mapping**: Associated with IP address [216.185.152.157](https://www.virustotal.com/gui/ip-address/216.185.152.157) (Resolution date: 2019-09-11).
   * **Communicating Subdomains**:
     * [m.pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/m.pengwerncollege.ac.uk) – Mobile services / web interface.
     * [www.pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/www.pengwerncollege.ac.uk) – Core public website interface.

### Conclusion & Operational Outlook
The assets currently pose zero immediate technical risk to the network environment. Routine monitoring and continuous DNS hygiene assessments should be maintained to ensure these legitimate academic web and email channels remain uncompromised.

---

## Target (DOMAIN): [dilstoncollege.ac.uk](https://www.virustotal.com/gui/domain/dilstoncollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mail.dilstoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.dilstoncollege.ac.uk)
  - [www.dilstoncollege.ac.uk](https://www.virustotal.com/gui/domain/www.dilstoncollege.ac.uk)
---
## Target (DOMAIN): [luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/luftoncollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [149.255.59.193](https://www.virustotal.com/gui/ip-address/149.255.59.193) *(Date: 2019-05-27)*
- **Subdomains**:
  - [mail.luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.luftoncollege.ac.uk)
  - [www.luftoncollege.ac.uk](https://www.virustotal.com/gui/domain/www.luftoncollege.ac.uk)
---
## Target (DOMAIN): [mnc.ac.uk](https://www.virustotal.com/gui/domain/mnc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.mnc.ac.uk](https://www.virustotal.com/gui/domain/www.mnc.ac.uk)
  - [mail.mnc.ac.uk](https://www.virustotal.com/gui/domain/mail.mnc.ac.uk)
---
## Target (DOMAIN): [pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/pengwerncollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [216.185.152.157](https://www.virustotal.com/gui/ip-address/216.185.152.157) *(Date: 2019-09-11)*
- **Subdomains**:
  - [m.pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/m.pengwerncollege.ac.uk)
  - [www.pengwerncollege.ac.uk](https://www.virustotal.com/gui/domain/www.pengwerncollege.ac.uk)
---