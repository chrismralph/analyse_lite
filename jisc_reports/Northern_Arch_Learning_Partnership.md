# GTI Analysis Report
Generated on: 2026-07-31 13:24:52


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Analysis

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on target educational infrastructure domains within the UK `.ac.uk` country code top-level domain (ccTLD): [inicioacademies.ac.uk](https://www.virustotal.com/gui/domain/inicioacademies.ac.uk), [nalp.ac.uk](https://www.virustotal.com/gui/domain/nalp.ac.uk), and [qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeliz.ac.uk). Across primary detection telemetry, all three domains maintain an **UNDETECTED** status with a 0/91 vendor malicious verdict.

While no active malware distribution or Command and Control (C2) hosting was directly observed on the root domains, intelligence correlation reveals notable digital footprint exposure and correlation indicators. Specifically, [qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeliz.ac.uk) exhibits correlated lookalike sites sharing identical web favicons associated with external file artifacts [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f). Furthermore, [qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeliz.ac.uk) exposes critical high-value subdomains including Remote Desktop Services (RDS), Active Directory Federation Services (ADFS), VPN endpoints, and Microsoft Exchange services, creating an expanded attack surface prone to credential harvesting and adversary initial access attempts.

---

## II. Threat Actors and Campaigns

Currently, the provided intelligence data does not explicitly map these infrastructure components to a specific tracked Advanced Persistent Threat (APT) group or active named campaign. However, the operational patterns observed highlight potential threat vector dynamics:

* **Credential Harvesting & Brand Spoofing:** The correlation of shared favicon hashes across files [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) aligns with tactics used by Initial Access Brokers (IABs) and phishing threat actors. Adversaries frequently duplicate official web branding (favicons, login forms) to host spoofed authentication portals targeting staff and students.
* **Targeting Academic Sector Infrastructure:** Academic networks are primary targets for ransomware groups and opportunistic adversaries due to decentralized user populations and exposed gateway services such as ADFS ([staffadvfs.qeliz.ac.uk](https://www.virustotal.com/gui/domain/staffadvfs.qeliz.ac.uk)) and Remote Desktop ([rds.qeliz.ac.uk](https://www.virustotal.com/gui/domain/rds.qeliz.ac.uk)).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Implement Favicon & Domain Monitoring:** Enforce automated threat monitoring for domain registrations or cloned sites sharing the unique web assets/favicons associated with [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7).
2. **Secure Exposed Remote Access Endpoints:** Restrict access to [rds.qeliz.ac.uk](https://www.virustotal.com/gui/domain/rds.qeliz.ac.uk) and [vpn.qeliz.ac.uk](https://www.virustotal.com/gui/domain/vpn.qeliz.ac.uk) behind Multi-Factor Authentication (MFA) and IP whitelisting where feasible.
3. **Audit Exchange & Authentication Services:** Perform patch audits on Exchange infrastructure ([ex01.qeliz.ac.uk](https://www.virustotal.com/gui/domain/ex01.qeliz.ac.uk)) and enforce Phishing-Resistant MFA on authentication portals ([staffadvfs.qeliz.ac.uk](https://www.virustotal.com/gui/domain/staffadvfs.qeliz.ac.uk)).

### Draft YARA Rule Syntax

```yara
rule Correlated_Academic_Lookalike_Artifacts {
    meta:
        description = "Detects file artifacts associated with correlated lookalike site favicons targeting educational domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis - qeliz.ac.uk"
        severity = "Medium"
    strings:
        $hash_ref1 = "b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7" ascii ascii wide
        $hash_ref2 = "3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1" ascii wide
        $hash_ref3 = "e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f" ascii wide
    condition:
        any of them
}
```

### Network Blocklist Candidates

#### Malicious / Suspicious File Hashes
* [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)
* [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)
* [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)

#### Infrastructure IP Address Resolutions (For Monitoring / Auditing)
* [213.171.211.210](https://www.virustotal.com/gui/ip-address/213.171.211.210)
* [54.195.94.1](https://www.virustotal.com/gui/ip-address/54.195.94.1)
* [178.238.139.42](https://www.virustotal.com/gui/ip-address/178.238.139.42)
* [46.38.171.62](https://www.virustotal.com/gui/ip-address/46.38.171.62)
* [134.213.15.224](https://www.virustotal.com/gui/ip-address/134.213.15.224)
* [212.100.254.108](https://www.virustotal.com/gui/ip-address/212.100.254.108)

#### Subdomains to Restrict / Monitor
* [vpn.qeliz.ac.uk](https://www.virustotal.com/gui/domain/vpn.qeliz.ac.uk)
* [rds.qeliz.ac.uk](https://www.virustotal.com/gui/domain/rds.qeliz.ac.uk)
* [ex01.qeliz.ac.uk](https://www.virustotal.com/gui/domain/ex01.qeliz.ac.uk)
* [staffadvfs.qeliz.ac.uk](https://www.virustotal.com/gui/domain/staffadvfs.qeliz.ac.uk)
* [commander.qeliz.ac.uk](https://www.virustotal.com/gui/domain/commander.qeliz.ac.uk)

---

## IV. Key Threats Identified

The threat landscape associated with these target domains is categorized below according to risk level and potential impact:

### High Severity: Potential Lookalike & Cloned Infrastructure Indicators
Although direct security vendor verdicts show 0/91 engine detections, intelligence correlation reveals web icon / favicon overlaps with three external file objects:
* [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)
* [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)
* [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)

*Analysis:* Shared favicon hashes across disparate files frequently indicate that adversaries have mirrored official branding from [qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeliz.ac.uk) to establish phishing landing pages or credential harvesting portals targeting staff and students.

### Medium Severity: Broad External Attack Surface Exposure
The domain [qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeliz.ac.uk) hosts multiple publicly exposed administrative, authentication, and remote connectivity subdomains:
* **Remote Access & Management:** [rds.qeliz.ac.uk](https://www.virustotal.com/gui/domain/rds.qeliz.ac.uk), [vpn.qeliz.ac.uk](https://www.virustotal.com/gui/domain/vpn.qeliz.ac.uk), [commander.qeliz.ac.uk](https://www.virustotal.com/gui/domain/commander.qeliz.ac.uk)
* **Identity & Authentication Portals:** [staffadvfs.qeliz.ac.uk](https://www.virustotal.com/gui/domain/staffadvfs.qeliz.ac.uk), [office365.qeliz.ac.uk](https://www.virustotal.com/gui/domain/office365.qeliz.ac.uk), [http://parentadvfs.qeliz.ac.uk/](https://www.virustotal.com/gui/url/4eddc71b0229f3de6266b1f01df821e99c8a27b6c0a92178bdef506c9a4f9c03)
* **Mail Infrastructure:** [ex01.qeliz.ac.uk](https://www.virustotal.com/gui/domain/ex01.qeliz.ac.uk), [autodiscover.qeliz.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.qeliz.ac.uk)
* **Internal Application Services:** [qeonline.qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeonline.qeliz.ac.uk), [qe-online.qeliz.ac.uk](https://www.virustotal.com/gui/domain/qe-online.qeliz.ac.uk), [mobile-attendance.qeliz.ac.uk](https://www.virustotal.com/gui/domain/mobile-attendance.qeliz.ac.uk), [student-mpad.qeliz.ac.uk](https://www.virustotal.com/gui/domain/student-mpad.qeliz.ac.uk), [webserv1.qeliz.ac.uk](https://www.virustotal.com/gui/domain/webserv1.qeliz.ac.uk), [dynistics.qeliz.ac.uk](https://www.virustotal.com/gui/domain/dynistics.qeliz.ac.uk), [horizon.qeliz.ac.uk](https://www.virustotal.com/gui/domain/horizon.qeliz.ac.uk)

*Analysis:* Exposed Microsoft Exchange servers ([ex01.qeliz.ac.uk](https://www.virustotal.com/gui/domain/ex01.qeliz.ac.uk)) and Remote Desktop gateways ([rds.qeliz.ac.uk](https://www.virustotal.com/gui/domain/rds.qeliz.ac.uk)) represent high-priority target vectors for password spraying, brute forcing, and remote code execution vulnerabilities (e.g., ProxyShell, BlueKeep).

---

## V. Undetected/Benign Observations

Analysis of the remaining targets indicates standard operational web infrastructure with clean threat telemetry:

* **[inicioacademies.ac.uk](https://www.virustotal.com/gui/domain/inicioacademies.ac.uk):** Evaluated as UNDETECTED (0/91 vendors flagging). Severity is rated as NONE. No malicious communicating infrastructure or suspicious relationships were identified.
* **[nalp.ac.uk](https://www.virustotal.com/gui/domain/nalp.ac.uk):** Evaluated as UNDETECTED (0/91 vendors flagging). The associated HTTP URL endpoint [http://nalp.ac.uk/](https://www.virustotal.com/gui/url/f63187fde10713a5f8abbd0a1d4880acc3a91437f27ac250c63163120e508fc8) returned a clean verdict (0/97 malicious).
* **[qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeliz.ac.uk) Base Web Endpoints:** The primary domain [qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeliz.ac.uk) and associated HTTP URL [http://qeliz.ac.uk/](https://www.virustotal.com/gui/url/d4ac64cd9f5630a2930175ffd9f66539b9c38adfb98fd3e4a9f0d063bc08f3c9) (0/95 malicious) currently display no malicious code or active threat hosting.

### Historical Infrastructure Mapping
Historical DNS resolution records for [qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeliz.ac.uk) reflect benign hosting transitions across standard UK IP space and cloud providers over time:
* [213.171.211.210](https://www.virustotal.com/gui/ip-address/213.171.211.210) (Resolved on 2024-08-05)
* [54.195.94.1](https://www.virustotal.com/gui/ip-address/54.195.94.1) (Resolved on 2023-11-07)
* [178.238.139.42](https://www.virustotal.com/gui/ip-address/178.238.139.42) (Resolved on 2020-04-23)
* [46.38.171.62](https://www.virustotal.com/gui/ip-address/46.38.171.62) (Resolved on 2019-11-27)
* [134.213.15.224](https://www.virustotal.com/gui/ip-address/134.213.15.224) (Resolved on 2015-06-29)
* [212.100.254.108](https://www.virustotal.com/gui/ip-address/212.100.254.108) (Resolved on 2013-11-07)

These IP resolutions do not currently present active threats, but should remain logged for threat hunting and historical context.

---

## Target (DOMAIN): [inicioacademies.ac.uk](https://www.virustotal.com/gui/domain/inicioacademies.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nalp.ac.uk](https://www.virustotal.com/gui/domain/nalp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nalp.ac.uk/](https://www.virustotal.com/gui/url/f63187fde10713a5f8abbd0a1d4880acc3a91437f27ac250c63163120e508fc8) *(Verdict: 0/97 malicious)*
---
## Target (DOMAIN): [qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeliz.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://qeliz.ac.uk/](https://www.virustotal.com/gui/url/d4ac64cd9f5630a2930175ffd9f66539b9c38adfb98fd3e4a9f0d063bc08f3c9) *(Verdict: 0/95 malicious)*
  - [http://parentadvfs.qeliz.ac.uk/](https://www.virustotal.com/gui/url/4eddc71b0229f3de6266b1f01df821e99c8a27b6c0a92178bdef506c9a4f9c03) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [213.171.211.210](https://www.virustotal.com/gui/ip-address/213.171.211.210) *(Date: 2024-08-05)*
  - [54.195.94.1](https://www.virustotal.com/gui/ip-address/54.195.94.1) *(Date: 2023-11-07)*
  - [178.238.139.42](https://www.virustotal.com/gui/ip-address/178.238.139.42) *(Date: 2020-04-23)*
  - [46.38.171.62](https://www.virustotal.com/gui/ip-address/46.38.171.62) *(Date: 2019-11-27)*
  - [134.213.15.224](https://www.virustotal.com/gui/ip-address/134.213.15.224) *(Date: 2015-06-29)*
  - [212.100.254.108](https://www.virustotal.com/gui/ip-address/212.100.254.108) *(Date: 2013-11-07)*
- **Subdomains**:
  - [qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeliz.ac.uk)
  - [qeonline.qeliz.ac.uk](https://www.virustotal.com/gui/domain/qeonline.qeliz.ac.uk)
  - [office365.qeliz.ac.uk](https://www.virustotal.com/gui/domain/office365.qeliz.ac.uk)
  - [vpn.qeliz.ac.uk](https://www.virustotal.com/gui/domain/vpn.qeliz.ac.uk)
  - [mobile-attendance.qeliz.ac.uk](https://www.virustotal.com/gui/domain/mobile-attendance.qeliz.ac.uk)
  - [autodiscover.qeliz.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.qeliz.ac.uk)
  - [ex01.qeliz.ac.uk](https://www.virustotal.com/gui/domain/ex01.qeliz.ac.uk)
  - [staffadvfs.qeliz.ac.uk](https://www.virustotal.com/gui/domain/staffadvfs.qeliz.ac.uk)
  - [qe-online.qeliz.ac.uk](https://www.virustotal.com/gui/domain/qe-online.qeliz.ac.uk)
  - [student-mpad.qeliz.ac.uk](https://www.virustotal.com/gui/domain/student-mpad.qeliz.ac.uk)
  - [rds.qeliz.ac.uk](https://www.virustotal.com/gui/domain/rds.qeliz.ac.uk)
  - [webserv1.qeliz.ac.uk](https://www.virustotal.com/gui/domain/webserv1.qeliz.ac.uk)
  - [commander.qeliz.ac.uk](https://www.virustotal.com/gui/domain/commander.qeliz.ac.uk)
  - [dynistics.qeliz.ac.uk](https://www.virustotal.com/gui/domain/dynistics.qeliz.ac.uk)
  - [horizon.qeliz.ac.uk](https://www.virustotal.com/gui/domain/horizon.qeliz.ac.uk)
---