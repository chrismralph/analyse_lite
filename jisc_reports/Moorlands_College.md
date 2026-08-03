# GTI Analysis Report
Generated on: 2026-07-31 13:20:01


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `moorlands.ac.uk`

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Domain:** [moorlands.ac.uk](https://www.virustotal.com/gui/domain/moorlands.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [moorlands.ac.uk](https://www.virustotal.com/gui/domain/moorlands.ac.uk) using aggregated Global Threat Intelligence (GTI) and VirusTotal telemetry. 

### Key Findings & Security Posture
* **Overall Verdict:** **UNDETECTED** (0 out of 91 security vendors flagged the domain as malicious).
* **Assessed Severity:** **NONE** (No active malicious indicators or malicious host associations detected).
* **Infrastructure Footprint:** Analysis mapped **15 active/historical subdomains**, **4 primary URLs**, and **5 historical IP resolution mappings** spanning from 2015 to 2021.
* **Trend Analysis:** The primary infrastructure associated with [moorlands.ac.uk](https://www.virustotal.com/gui/domain/moorlands.ac.uk) demonstrates a clean security reputation across major vendor detection engines. However, the external attack surface includes administrative services, legacy database naming structures, and virtual learning environment (VLE) endpoints that require ongoing attack surface management (ASM) to prevent credential phishing, unauthorized exposure, and web-application vulnerabilities.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no specific Threat Actors** have been attributed to activities directly targeting or utilizing [moorlands.ac.uk](https://www.virustotal.com/gui/domain/moorlands.ac.uk) in the provided telemetry. 

### Active Threat Campaigns
There are **no documented active malicious campaigns** (e.g., malware distribution, command-and-control infrastructure, or spear-phishing redirections) leveraging [moorlands.ac.uk](https://www.virustotal.com/gui/domain/moorlands.ac.uk) or its subdomains.

### Potential Threat Exposure & Risk Vectors
While no APT or cybercrime group is currently linked to this domain, higher education domains (.ac.uk) are prime targets for:
1. **Initial Access Brokers (IABs) & Phishing:** Subdomains such as [vle.moorlands.ac.uk](https://www.virustotal.com/gui/domain/vle.moorlands.ac.uk), [portal.moorlands.ac.uk](https://www.virustotal.com/gui/domain/portal.moorlands.ac.uk), and [webmail.moorlands.ac.uk](https://www.virustotal.com/gui/domain/webmail.moorlands.ac.uk) serve as high-value targets for credential harvesting campaigns seeking to compromise student and staff SSO credentials.
2. **Database Exposure Risks:** Subdomains like [testdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/testdb.moorlands.ac.uk) and [altdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/altdb.moorlands.ac.uk) present potential exposure risks if non-production environments are left publicly accessible without proper authentication controls.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Attack Surface Reduction & Subdomain Auditing:**
   * Decommission or restrict public DNS resolution for non-production database subdomains, specifically [testdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/testdb.moorlands.ac.uk) and [altdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/altdb.moorlands.ac.uk).
   * Verify access controls and authentication protocols on cPanel and management interfaces: [webdisk.moorlands.ac.uk](https://www.virustotal.com/gui/domain/webdisk.moorlands.ac.uk), [cpcontacts.moorlands.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.moorlands.ac.uk), and [ftp.moorlands.ac.uk](https://www.virustotal.com/gui/domain/ftp.moorlands.ac.uk).

2. **Identity & Access Management (IAM):**
   * Enforce Multi-Factor Authentication (MFA) across all user-facing login portals including [portal.moorlands.ac.uk](https://www.virustotal.com/gui/domain/portal.moorlands.ac.uk), [vle.moorlands.ac.uk](https://www.virustotal.com/gui/domain/vle.moorlands.ac.uk), and [webmail.moorlands.ac.uk](https://www.virustotal.com/gui/domain/webmail.moorlands.ac.uk).

3. **Legacy Service Review:**
   * Review legacy infrastructure pointers such as [lyncdiscover.moorlands.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.moorlands.ac.uk) to ensure unused records are removed to prevent subdomain takeover vectors.

---

### Detection Artifacts: YARA Rule Draft

The following YARA rule is designed to detect localized phishing templates or malicious HTML pages attempting to spoof the institution's portal or learning management services.

```yara
rule Academic_Portal_Phishing_Detection {
    meta:
        description = "Detects phishing templates or malicious HTML pages spoofing Moorlands College login endpoints."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "moorlands.ac.uk"
    strings:
        $domain1 = "moorlands.ac.uk" ascii wide nocase
        $domain2 = "vle.moorlands.ac.uk" ascii wide nocase
        $domain3 = "portal.moorlands.ac.uk" ascii wide nocase
        
        $form1 = "type=\"password\"" ascii wide nocase
        $form2 = "<form" ascii wide nocase
        
        $phish1 = "login" ascii wide nocase
        $phish2 = "sign in" ascii wide nocase
    condition:
        (uint16(0) == 0x213c or uint16(0) == 0x3c21 or uint16(0) == 0x3c21) // <! or <!DOC or <html
        and any of ($domain*)
        and all of ($form*)
        and any of ($phish*)
}
```

---

### Network Blocklist & Infrastructure Tracking Candidates

*Note: The IPs listed below represent historical resolutions associated with the target domain. They should be added to monitoring telemetry rather than hard blocks, unless actively hosting malicious content.*

#### Historical Infrastructure IP Candidates
* [151.101.194.159](https://www.virustotal.com/gui/ip-address/151.101.194.159) *(Fastly CDN - Resolved 2021-03-09)*
* [185.181.124.255](https://www.virustotal.com/gui/ip-address/185.181.124.255) *(Resolved 2020-04-11)*
* [77.68.90.147](https://www.virustotal.com/gui/ip-address/77.68.90.147) *(Resolved 2019-12-01)*
* [134.213.158.82](https://www.virustotal.com/gui/ip-address/134.213.158.82) *(Resolved 2017-02-28)*
* [46.32.242.130](https://www.virustotal.com/gui/ip-address/46.32.242.130) *(Resolved 2015-06-29)*

#### Tracked Domains & Subdomains
* Primary Domain: [moorlands.ac.uk](https://www.virustotal.com/gui/domain/moorlands.ac.uk)
* Subdomains:
  * [folio.moorlands.ac.uk](https://www.virustotal.com/gui/domain/folio.moorlands.ac.uk)
  * [portal.moorlands.ac.uk](https://www.virustotal.com/gui/domain/portal.moorlands.ac.uk)
  * [docs.moorlands.ac.uk](https://www.virustotal.com/gui/domain/docs.moorlands.ac.uk)
  * [altdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/altdb.moorlands.ac.uk)
  * [media.moorlands.ac.uk](https://www.virustotal.com/gui/domain/media.moorlands.ac.uk)
  * [testdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/testdb.moorlands.ac.uk)
  * [cpcontacts.moorlands.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.moorlands.ac.uk)
  * [lyncdiscover.moorlands.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.moorlands.ac.uk)
  * [ftp.moorlands.ac.uk](https://www.virustotal.com/gui/domain/ftp.moorlands.ac.uk)
  * [enterpriseenrollment.moorlands.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.moorlands.ac.uk)
  * [alumni.moorlands.ac.uk](https://www.virustotal.com/gui/domain/alumni.moorlands.ac.uk)
  * [vle.moorlands.ac.uk](https://www.virustotal.com/gui/domain/vle.moorlands.ac.uk)
  * [webdisk.moorlands.ac.uk](https://www.virustotal.com/gui/domain/webdisk.moorlands.ac.uk)
  * [webmail.moorlands.ac.uk](https://www.virustotal.com/gui/domain/webmail.moorlands.ac.uk)

---

## IV. Key Threats Identified

### Malicious File Analysis

No malicious files were identified or directly linked to [moorlands.ac.uk](https://www.virustotal.com/gui/domain/moorlands.ac.uk) within the provided threat intelligence dataset.

| Severity Level | Threat Count | Description / Impact |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | None identified in current dataset. |
| **HIGH** | 0 | None identified in current dataset. |
| **MEDIUM** | 0 | None identified in current dataset. |
| **LOW** | 0 | None identified in current dataset. |

### Technical Attack Surface Assessment (Informational Findings)

While no malicious files were detected, the public endpoint discovery highlights infrastructure elements that present operational risks if misconfigured:

1. **Database Identifiers (Low Risk Exposure):**
   * [testdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/testdb.moorlands.ac.uk) and [altdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/altdb.moorlands.ac.uk) suggest non-production or secondary databases. Staging or test environments often lack full security controls and must not be publicly accessible.
2. **Administrative Access Services (Low/Medium Risk Exposure):**
   * [ftp.moorlands.ac.uk](https://www.virustotal.com/gui/domain/ftp.moorlands.ac.uk), [webdisk.moorlands.ac.uk](https://www.virustotal.com/gui/domain/webdisk.moorlands.ac.uk), and [cpcontacts.moorlands.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.moorlands.ac.uk) provide remote file management and cPanel functionality, presenting targets for automated brute-force attacks.

---

## V. Undetected/Benign Observations

All assets evaluated in the GTI platform returned a clean status, confirming zero vendor detections across all evaluated URLs and domain records.

### 1. Primary Target Domain & URLs
* **Domain:** [moorlands.ac.uk](https://www.virustotal.com/gui/domain/moorlands.ac.uk) — **0/91** Security Vendors Flagged. Main institutional domain for Moorlands College.
* **Associated Clean URLs:**
  * [https://moorlands.ac.uk/](https://www.virustotal.com/gui/url/000e7e041afeaf8ed261b189c1036802091a483b3d20e99af19b2c05f54e1b87) *(Verdict: 0/92 malicious)* — Primary HTTPS root page.
  * [http://www.moorlands.ac.uk/](https://www.virustotal.com/gui/url/8231c28b39686b927f49f495b9871b33afda4f8c03aabddaace9f99a0bff8ee5) *(Verdict: 0/93 malicious)* — Standard HTTP WWW host endpoint.
  * [http://moorlands.ac.uk/](https://www.virustotal.com/gui/url/3c45be1cd9bb55b3e3b64b2fa5c05660109f8b5655c2d9f33ced599278d9faee) *(Verdict: 0/92 malicious)* — Standard HTTP root redirect.
  * [http://vle.moorlands.ac.uk/](https://www.virustotal.com/gui/url/8af512f2369347e4a9077a4814ac2e8f2634ed3a993e2789dd20a75dff42fa1e) *(Verdict: 0/98 malicious)* — Public virtual learning environment endpoint.

### 2. Subdomain Breakdown & Operational Purpose
The telemetry revealed 15 subdomains categorized by functional purpose:

* **Academic & Student Services:**
  * [vle.moorlands.ac.uk](https://www.virustotal.com/gui/domain/vle.moorlands.ac.uk) — Virtual Learning Environment platform (e.g., Moodle/Canvas).
  * [portal.moorlands.ac.uk](https://www.virustotal.com/gui/domain/portal.moorlands.ac.uk) — Internal user/student portal.
  * [folio.moorlands.ac.uk](https://www.virustotal.com/gui/domain/folio.moorlands.ac.uk) — Student e-portfolio system.
  * [alumni.moorlands.ac.uk](https://www.virustotal.com/gui/domain/alumni.moorlands.ac.uk) — Alumni network host.
  * [docs.moorlands.ac.uk](https://www.virustotal.com/gui/domain/docs.moorlands.ac.uk) — Institutional documentation repository.
  * [media.moorlands.ac.uk](https://www.virustotal.com/gui/domain/media.moorlands.ac.uk) — Streaming or static media content host.

* **Enterprise & Administrative Infrastructure:**
  * [webmail.moorlands.ac.uk](https://www.virustotal.com/gui/domain/webmail.moorlands.ac.uk) — Webmail service endpoint.
  * [enterpriseenrollment.moorlands.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.moorlands.ac.uk) — MDM / Windows Autopilot enrollment endpoint.
  * [lyncdiscover.moorlands.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.moorlands.ac.uk) — Microsoft Lync / Skype for Business auto-discovery record.
  * [ftp.moorlands.ac.uk](https://www.virustotal.com/gui/domain/ftp.moorlands.ac.uk) — File Transfer Protocol server.
  * [webdisk.moorlands.ac.uk](https://www.virustotal.com/gui/domain/webdisk.moorlands.ac.uk) — WebDAV / cPanel file storage host.
  * [cpcontacts.moorlands.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.moorlands.ac.uk) — cPanel contact synchronisation endpoint.

* **Database Infrastructure:**
  * [altdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/altdb.moorlands.ac.uk) — Alternate database instance pointer.
  * [testdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/testdb.moorlands.ac.uk) — Test database instance pointer.

### 3. Historical IP Resolutions
Historical DNS mapping reveals transitions across hosting and Content Delivery Network (CDN) providers:
* [151.101.194.159](https://www.virustotal.com/gui/ip-address/151.101.194.159) — Fastly CDN edge node (Last seen: 2021-03-09).
* [185.181.124.255](https://www.virustotal.com/gui/ip-address/185.181.124.255) — Hosting provider IP (Last seen: 2020-04-11).
* [77.68.90.147](https://www.virustotal.com/gui/ip-address/77.68.90.147) — Hosting provider IP (Last seen: 2019-12-01).
* [134.213.158.82](https://www.virustotal.com/gui/ip-address/134.213.158.82) — Cloud infrastructure IP (Last seen: 2017-02-28).
* [46.32.242.130](https://www.virustotal.com/gui/ip-address/46.32.242.130) — Hosting provider IP (Last seen: 2015-06-29).

---

## Target (DOMAIN): [moorlands.ac.uk](https://www.virustotal.com/gui/domain/moorlands.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://moorlands.ac.uk/](https://www.virustotal.com/gui/url/000e7e041afeaf8ed261b189c1036802091a483b3d20e99af19b2c05f54e1b87) *(Verdict: 0/92 malicious)*
  - [http://www.moorlands.ac.uk/](https://www.virustotal.com/gui/url/8231c28b39686b927f49f495b9871b33afda4f8c03aabddaace9f99a0bff8ee5) *(Verdict: 0/93 malicious)*
  - [http://moorlands.ac.uk/](https://www.virustotal.com/gui/url/3c45be1cd9bb55b3e3b64b2fa5c05660109f8b5655c2d9f33ced599278d9faee) *(Verdict: 0/92 malicious)*
  - [http://vle.moorlands.ac.uk/](https://www.virustotal.com/gui/url/8af512f2369347e4a9077a4814ac2e8f2634ed3a993e2789dd20a75dff42fa1e) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [151.101.194.159](https://www.virustotal.com/gui/ip-address/151.101.194.159) *(Date: 2021-03-09)*
  - [185.181.124.255](https://www.virustotal.com/gui/ip-address/185.181.124.255) *(Date: 2020-04-11)*
  - [77.68.90.147](https://www.virustotal.com/gui/ip-address/77.68.90.147) *(Date: 2019-12-01)*
  - [134.213.158.82](https://www.virustotal.com/gui/ip-address/134.213.158.82) *(Date: 2017-02-28)*
  - [46.32.242.130](https://www.virustotal.com/gui/ip-address/46.32.242.130) *(Date: 2015-06-29)*
- **Subdomains**:
  - [folio.moorlands.ac.uk](https://www.virustotal.com/gui/domain/folio.moorlands.ac.uk)
  - [portal.moorlands.ac.uk](https://www.virustotal.com/gui/domain/portal.moorlands.ac.uk)
  - [docs.moorlands.ac.uk](https://www.virustotal.com/gui/domain/docs.moorlands.ac.uk)
  - [moorlands.ac.uk](https://www.virustotal.com/gui/domain/moorlands.ac.uk)
  - [altdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/altdb.moorlands.ac.uk)
  - [media.moorlands.ac.uk](https://www.virustotal.com/gui/domain/media.moorlands.ac.uk)
  - [testdb.moorlands.ac.uk](https://www.virustotal.com/gui/domain/testdb.moorlands.ac.uk)
  - [cpcontacts.moorlands.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.moorlands.ac.uk)
  - [lyncdiscover.moorlands.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.moorlands.ac.uk)
  - [ftp.moorlands.ac.uk](https://www.virustotal.com/gui/domain/ftp.moorlands.ac.uk)
  - [enterpriseenrollment.moorlands.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.moorlands.ac.uk)
  - [alumni.moorlands.ac.uk](https://www.virustotal.com/gui/domain/alumni.moorlands.ac.uk)
  - [vle.moorlands.ac.uk](https://www.virustotal.com/gui/domain/vle.moorlands.ac.uk)
  - [webdisk.moorlands.ac.uk](https://www.virustotal.com/gui/domain/webdisk.moorlands.ac.uk)
  - [webmail.moorlands.ac.uk](https://www.virustotal.com/gui/domain/webmail.moorlands.ac.uk)
---