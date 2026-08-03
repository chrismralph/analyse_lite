# GTI Analysis Report
Generated on: 2026-07-31 13:23:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat analysis based on aggregated VirusTotal/GTI intelligence data evaluated on **July 31, 2026**. The scope of investigation targeted two principal domain assets belonging to a UK higher education institution (Newbattle Abbey College): **[nac.ac.uk](https://www.virustotal.com/gui/domain/nac.ac.uk)** and **[newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/newbattleabbeycollege.ac.uk)**.

The security evaluation across both primary domains returned an overall verdict of **UNDETECTED** with a **NONE** severity rating. Out of 91 security vendor engines queried for each domain, zero vendor detections flagged these assets as malicious, phishing, or suspicious. Historical DNS resolution patterns reveal infrastructure migration and sharing over time, notably linking both domains via historical hosting on IP **[67.209.116.37](https://www.virustotal.com/gui/ip-address/67.209.116.37)**. No active malicious payloads, binary artifacts, command-and-control (C2) activity, or phishing campaigns were detected associated with these domains or their infrastructure.

---

## II. Threat Actors and Campaigns

Based on the provided threat data:
- **Identified Threat Actors**: **None**. No threat actor groups, advanced persistent threat (APT) activity, or cybercrime syndicates are associated with the evaluated assets.
- **Active Campaigns**: **None**. There is no evidence of active malicious campaigns leveraging or targeting these domains in the analyzed dataset.

---

## III. Actionable Summary

### Priority Remediation & Security Posture Recommendations

1. **Brand & Domain Impersonation Monitoring**: Establish continuous domain monitoring for brand-spoofing variants (typosquatting) of **[nac.ac.uk](https://www.virustotal.com/gui/domain/nac.ac.uk)** and **[newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/newbattleabbeycollege.ac.uk)** to prevent potential credential-harvesting phishing campaigns aimed at students or staff.
2. **Email Authentication (SPF/DKIM/DMARC)**: Ensure rigorous enforcement of email authentication policies on **[mail.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/mail.newbattleabbeycollege.ac.uk)** and **[autodiscover.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.newbattleabbeycollege.ac.uk)** to prevent email spoofing attacks.
3. **Infrastructure Baseline Maintenance**: Maintain periodic reviews of legacy public IP resolutions such as **[159.100.181.191](https://www.virustotal.com/gui/ip-address/159.100.181.191)**, **[199.231.76.125](https://www.virustotal.com/gui/ip-address/199.231.76.125)**, **[69.48.185.17](https://www.virustotal.com/gui/ip-address/69.48.185.17)**, **[192.250.229.144](https://www.virustotal.com/gui/ip-address/192.250.229.144)**, and **[172.237.96.72](https://www.virustotal.com/gui/ip-address/172.237.96.72)** to clean up unused records and minimize exposure surface area.

### Draft YARA Rule Syntax

Since no malicious binaries were present in the analysis dataset, the following detection rule is designed for threat hunting across endpoint memory or network traffic streams to detect unauthorized references or potential credential-harvesting kits targeting the institutional domain assets:

```yara
rule Hunt_Academic_Domain_Impersonation {
    meta:
        description = "Detects plain-text or unicode strings referencing target academic domain assets in memory or payload buffers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain1 = "nac.ac.uk" ascii wide nocase
        $domain2 = "newbattleabbeycollege.ac.uk" ascii wide nocase
        $sub1 = "online.nac.ac.uk" ascii wide nocase
        $sub2 = "autodiscover.newbattleabbeycollege.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist Candidates

> **Note**: None of the IP addresses or domains analyzed show active malicious behavior in the current telemetry. The following list is provided for **baseline auditing and infrastructure monitoring** rather than immediate perimeter blocking.

*   **Primary Domains**:
    *   **[nac.ac.uk](https://www.virustotal.com/gui/domain/nac.ac.uk)** (Benign / Target Domain)
    *   **[newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/newbattleabbeycollege.ac.uk)** (Benign / Target Domain)
*   **Resolved IP Infrastructure**:
    *   **[172.237.96.72](https://www.virustotal.com/gui/ip-address/172.237.96.72)** (2026 Resolution)
    *   **[192.250.229.144](https://www.virustotal.com/gui/ip-address/192.250.229.144)** (2026 Resolution)
    *   **[69.48.185.17](https://www.virustotal.com/gui/ip-address/69.48.185.17)** (2024 Resolution)
    *   **[67.209.116.37](https://www.virustotal.com/gui/ip-address/67.209.116.37)** (2019–2023 Shared Resolution)
    *   **[199.231.76.125](https://www.virustotal.com/gui/ip-address/199.231.76.125)** (2017 Resolution)
    *   **[159.100.181.191](https://www.virustotal.com/gui/ip-address/159.100.181.191)** (2014 Resolution)

---

## IV. Key Threats Identified

A thorough evaluation of threat severity classifications across the analyzed intelligence dataset yielded zero active threats:

| Severity Level | Threat Level Assessment | Description / Findings |
| :--- | :--- | :--- |
| **Critical Severity** | **0 Items Found** | No active exploits, remote code execution (RCE) vectors, or ransomware activity detected. |
| **High Severity** | **0 Items Found** | No malicious executables, dangerous file hashes, or malicious payloads associated with the domains. |
| **Medium Severity** | **0 Items Found** | No suspicious suspicious scripts, redirectors, or blacklisted domains flagged. |
| **Low Severity** | **0 Items Found** | No low-risk adware, PUPs, or minor threat indicators identified. |

---

## V. Undetected / Benign Observations

All assets in the dataset are benign legitimate educational web infrastructure:

### 1. Domain Asset: [nac.ac.uk](https://www.virustotal.com/gui/domain/nac.ac.uk)
- **Status**: **UNDETECTED (0/91 Security Vendors)**
- **Role**: Primary condensed domain alias for the institution.
- **Contacted URLs**:
  - **[https://www.nac.ac.uk/](https://www.virustotal.com/gui/url/4dc73c88d47c96285b79f708971105060dd1c8a68d3e795468299bb382554b13)** (0/92 vendor detections)
  - **[http://nac.ac.uk/](https://www.virustotal.com/gui/url/ed35613b5695d9507a753c162484729b82c7ae6831adaaf95f179f234ae18faa)** (0/96 vendor detections)
  - **[https://nac.ac.uk/](https://www.virustotal.com/gui/url/3ce94528b64a15a0face3d0040d6055d3df229e3667ac01bfde19238a45cfc50)** (0/96 vendor detections)
- **Subdomains**:
  - **[online.nac.ac.uk](https://www.virustotal.com/gui/domain/online.nac.ac.uk)** (Online learning portal endpoint)
  - **[www.nac.ac.uk](https://www.virustotal.com/gui/domain/www.nac.ac.uk)** (Web web portal)
- **IP Resolution History**:
  - **[172.237.96.72](https://www.virustotal.com/gui/ip-address/172.237.96.72)** (Recorded 2026-07-11)
  - **[192.250.229.144](https://www.virustotal.com/gui/ip-address/192.250.229.144)** (Recorded 2026-03-09)
  - **[69.48.185.17](https://www.virustotal.com/gui/ip-address/69.48.185.17)** (Recorded 2024-04-22)
  - **[67.209.116.37](https://www.virustotal.com/gui/ip-address/67.209.116.37)** (Recorded 2023-06-07)

### 2. Domain Asset: [newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/newbattleabbeycollege.ac.uk)
- **Status**: **UNDETECTED (0/91 Security Vendors)**
- **Role**: Full corporate/academic domain name for Newbattle Abbey College.
- **Contacted URLs**:
  - **[https://newbattleabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/a27726721dc32ff36d9f0fe85d018f842066f9d2c0af73dc195ee32919872d15)** (0/92 vendor detections)
  - **[http://newbattleabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/537a0cb176f8260bdec155629465bc9c2e32e5d2450edb6e54745216ddc47ead)** (0/92 vendor detections)
  - **[https://newbattleabbeycollege.ac.uk/news/](https://www.virustotal.com/gui/url/609f78adb005c42fe76fbd38c78c4e056e752badde857ac9dfddfa7510999a2b)** (0/98 vendor detections)
- **Subdomains**:
  - **[www.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/www.newbattleabbeycollege.ac.uk)**
  - **[newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/newbattleabbeycollege.ac.uk)**
  - **[mail.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/mail.newbattleabbeycollege.ac.uk)** (Mail server infrastructure)
  - **[autodiscover.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.newbattleabbeycollege.ac.uk)** (Exchange AutoDiscover endpoint)
  - **[fs.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/fs.newbattleabbeycollege.ac.uk)** (File services / Federation services)
  - **[server1.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/server1.newbattleabbeycollege.ac.uk)** (Internal server naming scheme)
  - **[sip.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/sip.newbattleabbeycollege.ac.uk)** (VoIP/SIP infrastructure)
  - **[ftp.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.newbattleabbeycollege.ac.uk)** (FTP transfer service)
- **IP Resolution History**:
  - **[67.209.116.37](https://www.virustotal.com/gui/ip-address/67.209.116.37)** (Recorded 2019-11-17)
  - **[199.231.76.125](https://www.virustotal.com/gui/ip-address/199.231.76.125)** (Recorded 2017-11-12)
  - **[159.100.181.191](https://www.virustotal.com/gui/ip-address/159.100.181.191)** (Recorded 2014-11-22)

**Conclusion**: Both domains represent standard educational web assets with clear operational continuity across standard administrative services (mail, sip, ftp, online portals). No malicious activity or threat actor engagement is present.

---

## Target (DOMAIN): [nac.ac.uk](https://www.virustotal.com/gui/domain/nac.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.nac.ac.uk/](https://www.virustotal.com/gui/url/4dc73c88d47c96285b79f708971105060dd1c8a68d3e795468299bb382554b13) *(Verdict: 0/92 malicious)*
  - [http://nac.ac.uk/](https://www.virustotal.com/gui/url/ed35613b5695d9507a753c162484729b82c7ae6831adaaf95f179f234ae18faa) *(Verdict: 0/96 malicious)*
  - [https://nac.ac.uk/](https://www.virustotal.com/gui/url/3ce94528b64a15a0face3d0040d6055d3df229e3667ac01bfde19238a45cfc50) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [172.237.96.72](https://www.virustotal.com/gui/ip-address/172.237.96.72) *(Date: 2026-07-11)*
  - [192.250.229.144](https://www.virustotal.com/gui/ip-address/192.250.229.144) *(Date: 2026-03-09)*
  - [69.48.185.17](https://www.virustotal.com/gui/ip-address/69.48.185.17) *(Date: 2024-04-22)*
  - [67.209.116.37](https://www.virustotal.com/gui/ip-address/67.209.116.37) *(Date: 2023-06-07)*
- **Subdomains**:
  - [online.nac.ac.uk](https://www.virustotal.com/gui/domain/online.nac.ac.uk)
  - [www.nac.ac.uk](https://www.virustotal.com/gui/domain/www.nac.ac.uk)
---
## Target (DOMAIN): [newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/newbattleabbeycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://newbattleabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/a27726721dc32ff36d9f0fe85d018f842066f9d2c0af73dc195ee32919872d15) *(Verdict: 0/92 malicious)*
  - [http://newbattleabbeycollege.ac.uk/](https://www.virustotal.com/gui/url/537a0cb176f8260bdec155629465bc9c2e32e5d2450edb6e54745216ddc47ead) *(Verdict: 0/92 malicious)*
  - [https://newbattleabbeycollege.ac.uk/news/](https://www.virustotal.com/gui/url/609f78adb005c42fe76fbd38c78c4e056e752badde857ac9dfddfa7510999a2b) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [67.209.116.37](https://www.virustotal.com/gui/ip-address/67.209.116.37) *(Date: 2019-11-17)*
  - [199.231.76.125](https://www.virustotal.com/gui/ip-address/199.231.76.125) *(Date: 2017-11-12)*
  - [159.100.181.191](https://www.virustotal.com/gui/ip-address/159.100.181.191) *(Date: 2014-11-22)*
- **Subdomains**:
  - [newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/newbattleabbeycollege.ac.uk)
  - [ftp.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.newbattleabbeycollege.ac.uk)
  - [server1.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/server1.newbattleabbeycollege.ac.uk)
  - [sip.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/sip.newbattleabbeycollege.ac.uk)
  - [autodiscover.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.newbattleabbeycollege.ac.uk)
  - [mail.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/mail.newbattleabbeycollege.ac.uk)
  - [fs.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/fs.newbattleabbeycollege.ac.uk)
  - [www.newbattleabbeycollege.ac.uk](https://www.virustotal.com/gui/domain/www.newbattleabbeycollege.ac.uk)
---