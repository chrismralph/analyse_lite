# GTI Analysis Report
Generated on: 2026-07-31 13:05:28


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis for `fircroft.ac.uk`

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk). Based on multi-vendor security analytics and global threat intelligence telemetry from VirusTotal/GTI, the domain currently maintains an **UNDETECTED** verdict with a overall **NONE / CLEAN** severity score (**0/91** security vendors flagging malicious activity).

Key observations from the intelligence evaluation include:
* **Clean Reputation across Web Infrastructure**: All primary web entry points—including [http://fircroft.ac.uk/](https://www.virustotal.com/gui/url/f70225da89809ac3f0a5cb24e7dbb848a573f1ce0182142c3bc0b4cf4bacec97), [https://fircroft.ac.uk/](https://www.virustotal.com/gui/url/29d1aa57431a623f952070937497796d82565672df34ba5c92f1e6b1c7e348e0), [http://www.fircroft.ac.uk/](https://www.virustotal.com/gui/url/4be758fc3e470b6ee4cf53a2dece2797c91417d77f5ff69a3bd2674a7d416b14), [https://www.fircroft.ac.uk/](https://www.virustotal.com/gui/url/c9143c68e8a1b07ee8f09feee9fd9fc9819c8e92c745848d10853ae52fbf6ad4), and application portals like [https://apply.fircroft.ac.uk/](https://www.virustotal.com/gui/url/860ab0ad35f39138add4a13bc40c92e0cd6fa1253c96e9761c08183e8a311f0b)—have returned zero malicious security flags.
* **Attack Surface Visibility**: A total of 11 distinct subdomains were mapped, revealing critical enterprise remote access and identity services, including Outlook Web Access ([owa.fircroft.ac.uk](https://www.virustotal.com/gui/domain/owa.fircroft.ac.uk)), Virtual Private Network gateways ([vpn.fircroft.ac.uk](https://www.virustotal.com/gui/domain/vpn.fircroft.ac.uk)), Identity Provider portals ([idp.fircroft.ac.uk](https://www.virustotal.com/gui/domain/idp.fircroft.ac.uk)), and Remote Desktop Services ([rds.fircroft.ac.uk](https://www.virustotal.com/gui/domain/rds.fircroft.ac.uk)).
* **Infrastructure Transitions**: Historical DNS resolution records demonstrate standard cloud/hosting infrastructure migrations over time, currently resolving to [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10).

While no immediate malicious indicators (IOCs) are linked to the domain, higher education domains (.ac.uk) represent high-value targets for credential harvesting, initial access brokers, and phishing attacks. Preventive hardening guidelines and proactive threat-hunting detections are detailed below.

---

## II. Threat Actors and Campaigns

### Explicit Analysis
Currently, **no active Threat Actors or malicious Campaigns** have been explicitly associated with [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk) in the provided telemetry dataset. 

### Contextual Threat Landscape
Academic and educational institutions (.ac.uk domains) remain primary targets for threat actors seeking credential access or institutional data. While no threat group is directly tied to [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk) at this time, the presence of subdomains such as [owa.fircroft.ac.uk](https://www.virustotal.com/gui/domain/owa.fircroft.ac.uk), [vpn.fircroft.ac.uk](https://www.virustotal.com/gui/domain/vpn.fircroft.ac.uk), [rds.fircroft.ac.uk](https://www.virustotal.com/gui/domain/rds.fircroft.ac.uk), and [idp.fircroft.ac.uk](https://www.virustotal.com/gui/domain/idp.fircroft.ac.uk) elevates the domain's risk profile to potential adversary tactics:

1. **Credential Spraying and Brute Force Attacks**: Threat actors frequently target exposed Identity Provider ([idp.fircroft.ac.uk](https://www.virustotal.com/gui/domain/idp.fircroft.ac.uk)) and Outlook Web Access ([owa.fircroft.ac.uk](https://www.virustotal.com/gui/domain/owa.fircroft.ac.uk)) infrastructure to breach user accounts.
2. **Initial Access via Exposed Remote Services**: Endpoints like [rds.fircroft.ac.uk](https://www.virustotal.com/gui/domain/rds.fircroft.ac.uk) and [remote.fircroft.ac.uk](https://www.virustotal.com/gui/domain/remote.fircroft.ac.uk) are routinely scanned by automated reconnaissance bots for unpatched Remote Code Execution (RCE) vulnerabilities or default credentials.
3. **Phishing & Brand Impersonation Campaigns**: Attackers often clone institutional login pages (e.g., targeting student/staff recruitment portals like [careers.fircroft.ac.uk](https://www.virustotal.com/gui/domain/careers.fircroft.ac.uk) or [remsportal.fircroft.ac.uk](https://www.virustotal.com/gui/domain/remsportal.fircroft.ac.uk)) on external lookalike infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce Multi-Factor Authentication (MFA)**: Ensure strict, phishing-resistant MFA (e.g., FIDO2/WebAuthn) is enforced across all remote access entry points, specifically [vpn.fircroft.ac.uk](https://www.virustotal.com/gui/domain/vpn.fircroft.ac.uk), [idp.fircroft.ac.uk](https://www.virustotal.com/gui/domain/idp.fircroft.ac.uk), [owa.fircroft.ac.uk](https://www.virustotal.com/gui/domain/owa.fircroft.ac.uk), and [rds.fircroft.ac.uk](https://www.virustotal.com/gui/domain/rds.fircroft.ac.uk).
2. **Restrict Access to Administrative Endpoints**: Place Remote Desktop Services ([rds.fircroft.ac.uk](https://www.virustotal.com/gui/domain/rds.fircroft.ac.uk)) and management portals ([remote.fircroft.ac.uk](https://www.virustotal.com/gui/domain/remote.fircroft.ac.uk)) behind a Network Level Authentication (NLA) layer or IP-restricted VPN tunnel rather than direct internet exposure.
3. **Continuous Typosquatting & Phishing Detection**: Monitor brand domain registration logs for lookalike domains targeting [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk).

### Proactive Threat Hunting YARA Rule Syntax
To assist detection engineering teams in identifying potential phishing kits, rogue login templates, or malicious web shells designed to target [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk) assets, the following YARA rule is provided:

```yara
rule Hunt_Suspicious_Fircroft_Phishing_Page {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects potential brand impersonation, credential harvesters, or phishing templates targeting Fircroft College portals"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Threat Intel Infrastructure Audit - fircroft.ac.uk"

    strings:
        $domain = "fircroft.ac.uk" ascii wide nocase
        $sub1 = "remsportal.fircroft.ac.uk" ascii wide nocase
        $sub2 = "idp.fircroft.ac.uk" ascii wide nocase
        $sub3 = "owa.fircroft.ac.uk" ascii wide nocase
        
        $form_input1 = "type=\"password\"" ascii wide nocase
        $form_input2 = "name=\"passwd\"" ascii wide nocase
        $form_input3 = "name=\"login\"" ascii wide nocase

        $phish_pattern1 = "action=\"http" ascii wide nocase
        $phish_pattern2 = "document.location" ascii wide nocase

    condition:
        uint16(0) != 0x5A4D and
        (
            ($domain and any of ($form_input*)) or
            (any of ($sub*) and any of ($phish_pattern*))
        )
}
```

### Network Monitoring & Blocklist Candidates
While the infrastructure associated with [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk) is currently assessed as legitimate, security operations center (SOC) teams should monitor or whitelist the following core assets while flagging unauthorized off-network resolution anomalies:

#### Monitored IP Resolutions
* [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Current primary resolution, active since 2024-09-13)*
* [195.194.74.22](https://www.virustotal.com/gui/ip-address/195.194.74.22) *(Historical resolution, 2019-12-06)*
* [89.145.79.199](https://www.virustotal.com/gui/ip-address/89.145.79.199) *(Historical resolution, 2015-05-28)*
* [83.223.124.19](https://www.virustotal.com/gui/ip-address/83.223.124.19) *(Historical resolution, 2014-08-18)*

#### Monitored Institutional Domains
* [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk)
* [www.fircroft.ac.uk](https://www.virustotal.com/gui/domain/www.fircroft.ac.uk)
* [apply.fircroft.ac.uk](https://www.virustotal.com/gui/domain/apply.fircroft.ac.uk)
* [autodiscover.fircroft.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.fircroft.ac.uk)
* [careers.fircroft.ac.uk](https://www.virustotal.com/gui/domain/careers.fircroft.ac.uk)
* [idp.fircroft.ac.uk](https://www.virustotal.com/gui/domain/idp.fircroft.ac.uk)
* [owa.fircroft.ac.uk](https://www.virustotal.com/gui/domain/owa.fircroft.ac.uk)
* [rds.fircroft.ac.uk](https://www.virustotal.com/gui/domain/rds.fircroft.ac.uk)
* [remote.fircroft.ac.uk](https://www.virustotal.com/gui/domain/remote.fircroft.ac.uk)
* [remsportal.fircroft.ac.uk](https://www.virustotal.com/gui/domain/remsportal.fircroft.ac.uk)
* [vpn.fircroft.ac.uk](https://www.virustotal.com/gui/domain/vpn.fircroft.ac.uk)

---

## IV. Key Threats Identified

A rigorous categorization of malicious files and threats associated with [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk) yields zero current malicious file hashes or malicious binary associations in the dataset.

### Severity Breakdown Assessment

| Severity Category | Threat Assessment Summary |
| :--- | :--- |
| **Critical Severity** | **None Identified.** No malicious files, malware distributions, ransomware payloads, or actively compromised hosts linked to [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk). |
| **High Severity** | **None Identified.** Zero vendor detections across all domain URLs and IP addresses. |
| **Medium / Attack Surface Risk** | **Administrative Exposure Risk.** Exposed sensitive portals ([vpn.fircroft.ac.uk](https://www.virustotal.com/gui/domain/vpn.fircroft.ac.uk), [rds.fircroft.ac.uk](https://www.virustotal.com/gui/domain/rds.fircroft.ac.uk), [owa.fircroft.ac.uk](https://www.virustotal.com/gui/domain/owa.fircroft.ac.uk), [idp.fircroft.ac.uk](https://www.virustotal.com/gui/domain/idp.fircroft.ac.uk)) present a target surface for credential spraying, brute-force access, and zero-day exploitation. |
| **Low / Clean** | **Verified Web Endpoints.** All public-facing URLs evaluated (e.g., [https://www.fircroft.ac.uk/](https://www.virustotal.com/gui/url/c9143c68e8a1b07ee8f09feee9fd9fc9819c8e92c745848d10853ae52fbf6ad4)) return 100% clean scanning vendor scores. |

---

## V. Undetected/Benign Observations

### Analysis of Benign Infrastructure & URLs
The sampled URL endpoints associated with [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk) show clean vendor reputation across security scanners. Each evaluated URL represents legitimate educational institution operations:

* [http://fircroft.ac.uk/](https://www.virustotal.com/gui/url/f70225da89809ac3f0a5cb24e7dbb848a573f1ce0182142c3bc0b4cf4bacec97) *(0/92 Malicious flags)*: Base HTTP landing page redirection endpoint.
* [https://fircroft.ac.uk/](https://www.virustotal.com/gui/url/29d1aa57431a623f952070937497796d82565672df34ba5c92f1e6b1c7e348e0) *(0/92 Malicious flags)*: Secure direct domain endpoint.
* [http://www.fircroft.ac.uk/](https://www.virustotal.com/gui/url/4be758fc3e470b6ee4cf53a2dece2797c91417d77f5ff69a3bd2674a7d416b14) *(0/95 Malicious flags)*: HTTP World Wide Web sub-route.
* [https://www.fircroft.ac.uk/](https://www.virustotal.com/gui/url/c9143c68e8a1b07ee8f09feee9fd9fc9819c8e92c745848d10853ae52fbf6ad4) *(0/95 Malicious flags)*: Primary production SSL web host.
* [https://apply.fircroft.ac.uk/](https://www.virustotal.com/gui/url/860ab0ad35f39138add4a13bc40c92e0cd6fa1253c96e9761c08183e8a311f0b) *(0/92 Malicious flags)*: Dedicated institutional portal for student course and admission applications.

### Subdomain Mapping & Architectural Analysis
An analysis of the subdomains associated with [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk) indicates standard enterprise IT infrastructure supporting an academic organization:
* **Identity & Authentication Infrastructure**: [idp.fircroft.ac.uk](https://www.virustotal.com/gui/domain/idp.fircroft.ac.uk) handles Single Sign-On (SSO) or identity access management.
* **Remote Access & Gateway Telemetry**: [vpn.fircroft.ac.uk](https://www.virustotal.com/gui/domain/vpn.fircroft.ac.uk), [rds.fircroft.ac.uk](https://www.virustotal.com/gui/domain/rds.fircroft.ac.uk), and [remote.fircroft.ac.uk](https://www.virustotal.com/gui/domain/remote.fircroft.ac.uk) host secure remote connectivity platforms for faculty and staff.
* **Email Communication Stack**: [owa.fircroft.ac.uk](https://www.virustotal.com/gui/domain/owa.fircroft.ac.uk) and [autodiscover.fircroft.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.fircroft.ac.uk) host Exchange web services and client autodiscover features.
* **Student/HR Web Portals**: [careers.fircroft.ac.uk](https://www.virustotal.com/gui/domain/careers.fircroft.ac.uk), [apply.fircroft.ac.uk](https://www.virustotal.com/gui/domain/apply.fircroft.ac.uk), and [remsportal.fircroft.ac.uk](https://www.virustotal.com/gui/domain/remsportal.fircroft.ac.uk) manage student records and staff employment services.

### IP Resolution History
The domain's resolution history points to managed enterprise infrastructure transition:
1. Current Active Resolution: [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) (Recorded 2024-09-13).
2. Legacy Historical Nodes: [195.194.74.22](https://www.virustotal.com/gui/ip-address/195.194.74.22) (2019-12-06), [89.145.79.199](https://www.virustotal.com/gui/ip-address/89.145.79.199) (2015-05-28), and [83.223.124.19](https://www.virustotal.com/gui/ip-address/83.223.124.19) (2014-08-18). None of these IP addresses exhibit active malicious flags, indicating standard maintenance of network infrastructure over time.

---

## Target (DOMAIN): [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://fircroft.ac.uk/](https://www.virustotal.com/gui/url/f70225da89809ac3f0a5cb24e7dbb848a573f1ce0182142c3bc0b4cf4bacec97) *(Verdict: 0/92 malicious)*
  - [https://apply.fircroft.ac.uk/](https://www.virustotal.com/gui/url/860ab0ad35f39138add4a13bc40c92e0cd6fa1253c96e9761c08183e8a311f0b) *(Verdict: 0/92 malicious)*
  - [https://www.fircroft.ac.uk/](https://www.virustotal.com/gui/url/c9143c68e8a1b07ee8f09feee9fd9fc9819c8e92c745848d10853ae52fbf6ad4) *(Verdict: 0/95 malicious)*
  - [https://fircroft.ac.uk/](https://www.virustotal.com/gui/url/29d1aa57431a623f952070937497796d82565672df34ba5c92f1e6b1c7e348e0) *(Verdict: 0/92 malicious)*
  - [http://www.fircroft.ac.uk/](https://www.virustotal.com/gui/url/4be758fc3e470b6ee4cf53a2dece2797c91417d77f5ff69a3bd2674a7d416b14) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2024-09-13)*
  - [195.194.74.22](https://www.virustotal.com/gui/ip-address/195.194.74.22) *(Date: 2019-12-06)*
  - [89.145.79.199](https://www.virustotal.com/gui/ip-address/89.145.79.199) *(Date: 2015-05-28)*
  - [83.223.124.19](https://www.virustotal.com/gui/ip-address/83.223.124.19) *(Date: 2014-08-18)*
- **Subdomains**:
  - [careers.fircroft.ac.uk](https://www.virustotal.com/gui/domain/careers.fircroft.ac.uk)
  - [idp.fircroft.ac.uk](https://www.virustotal.com/gui/domain/idp.fircroft.ac.uk)
  - [vpn.fircroft.ac.uk](https://www.virustotal.com/gui/domain/vpn.fircroft.ac.uk)
  - [apply.fircroft.ac.uk](https://www.virustotal.com/gui/domain/apply.fircroft.ac.uk)
  - [autodiscover.fircroft.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.fircroft.ac.uk)
  - [owa.fircroft.ac.uk](https://www.virustotal.com/gui/domain/owa.fircroft.ac.uk)
  - [rds.fircroft.ac.uk](https://www.virustotal.com/gui/domain/rds.fircroft.ac.uk)
  - [remote.fircroft.ac.uk](https://www.virustotal.com/gui/domain/remote.fircroft.ac.uk)
  - [www.fircroft.ac.uk](https://www.virustotal.com/gui/domain/www.fircroft.ac.uk)
  - [remsportal.fircroft.ac.uk](https://www.virustotal.com/gui/domain/remsportal.fircroft.ac.uk)
  - [fircroft.ac.uk](https://www.virustotal.com/gui/domain/fircroft.ac.uk)
---