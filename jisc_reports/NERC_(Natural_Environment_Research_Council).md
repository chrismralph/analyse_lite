# GTI Analysis Report
Generated on: 2026-07-31 13:22:18


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Date of Analysis:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Data Source:** VirusTotal / Google Threat Intelligence (GTI) Aggregated Telemetry  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted across five target infrastructure domains within the UK Higher Education and Research sector (`.ac.uk` TLD): [biopole.ac.uk](https://www.virustotal.com/gui/domain/biopole.ac.uk), [defiant.ac.uk](https://www.virustotal.com/gui/domain/defiant.ac.uk), [eds.ac.uk](https://www.virustotal.com/gui/domain/eds.ac.uk), [polomints.ac.uk](https://www.virustotal.com/gui/domain/polomints.ac.uk), and [surfeit.ac.uk](https://www.virustotal.com/gui/domain/surfeit.ac.uk).

Across all target assets evaluated, **0 out of 91 security vendors** flagged any domain or sub-element as malicious, resulting in an overall assessment verdict of **UNDETECTED** and an immediate security risk rating of **NONE**. 

Key observations from current dynamic telemetry include:
* **Zero Active Malicious Indicators:** No malicious file hashes, Command-and-Control (C2) servers, phishing landing pages, or malware distribution mechanisms were identified.
* **Shared Dynamic IP Infrastructure:** The domains exhibit high IP resolution rotation across shared hosting/content distribution subnets (`195.35.60.x`, `212.1.212.x`, `191.96.144.x`, and `191.101.104.x`). This is typical for modern managed hosting platforms, reverse-proxy architectures, or centralized academic network deployments.
* **Content Profiling:** Endpoint analysis indicates standard institutional web content, such as WordPress deployments (e.g., team bio pages, factsheets, and research project summaries) operating without detected compromise.

---

## II. Threat Actors and Campaigns

Based strictly on available GTI telemetry, **no specific Threat Actors or active Cyberattack Campaigns** are currently linked to or exploiting these domains. 

### Contextual Threat Intelligence & Sector Vulnerabilities
Although no threat group (such as nation-state APTs or cybercrime syndicates) was identified operating within this dataset, academic and research infrastructure (`.ac.uk`) remains a frequent target for:
1. **Credential Harvesting & Phishing:** Leveraging trusted institutional domain reputations to bypass email gateway filters.
2. **CMS Vulnerability Exploitation:** CMS platforms (e.g., WordPress instances identified on [biopole.ac.uk](https://www.virustotal.com/gui/domain/biopole.ac.uk)) are routinely targeted for arbitrary file uploads, web shell deployment, and SEO poisoning if plugins remain unpatched.
3. **Infrastructure Abuse:** Dynamic host ranges (`191.96.144.x` / `212.1.212.x`) must be monitored to ensure threat actors do not abuse shared IP environments for SNI spoofing or proxying malicious traffic.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Continuous Domain & Certificate Monitoring:** Implement passive DNS monitoring and Certificate Transparency log alerts for [biopole.ac.uk](https://www.virustotal.com/gui/domain/biopole.ac.uk), [defiant.ac.uk](https://www.virustotal.com/gui/domain/defiant.ac.uk), [eds.ac.uk](https://www.virustotal.com/gui/domain/eds.ac.uk), [polomints.ac.uk](https://www.virustotal.com/gui/domain/polomints.ac.uk), and [surfeit.ac.uk](https://www.virustotal.com/gui/domain/surfeit.ac.uk) to detect unauthorized subdomains or rogue SSL certificates immediately.
2. **CMS Hardening:** Perform vulnerability scanning and plugin audit on WordPress installations (specifically monitoring paths such as [https://biopole.ac.uk/about/wp1-nutrient-inputs-and-freshwater-processes/](https://www.virustotal.com/gui/url/fb014481db8922b4b122e4b40299991571bc5557c660d4a90032976394924da7)) to prevent web shell injection.
3. **Log Correlation:** Cross-reference egress perimeter logs with the IP resolution history listed below to confirm no internal hosts are communicating with rogue endpoints sharing these IP spaces.

### Proactive YARA Detection Rule
While no malicious binaries were present in the target data, the following proactive YARA rule is provided to detect generic web shell backdoors commonly deployed against compromised academic web servers:

```yara
rule Generic_Academic_Webshell_Detection {
    meta:
        description = "Detects generic PHP web shells and backdoors on academic web servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"

    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(base64_decode(" ascii
        $system = "system($_POST[" ascii
        $passthru = "passthru($_REQUEST[" ascii
        $shell_exec = "shell_exec(" ascii

    condition:
        $php_tag and (1 of ($eval, $system, $passthru, $shell_exec))
}
```

### Network Blocklist Candidates
* **Malicious IPs & Domains:** None. All targets returned **0/91 benign/undetected verdicts**.
* **Infrastructure Telemetry Candidates (For Monitoring / Allow-listing):**
  * **Primary Domains:**
    * [biopole.ac.uk](https://www.virustotal.com/gui/domain/biopole.ac.uk)
    * [defiant.ac.uk](https://www.virustotal.com/gui/domain/defiant.ac.uk)
    * [eds.ac.uk](https://www.virustotal.com/gui/domain/eds.ac.uk)
    * [polomints.ac.uk](https://www.virustotal.com/gui/domain/polomints.ac.uk)
    * [surfeit.ac.uk](https://www.virustotal.com/gui/domain/surfeit.ac.uk)
  * **Subdomains:**
    * [www.biopole.ac.uk](https://www.virustotal.com/gui/domain/www.biopole.ac.uk)
    * [www.defiant.ac.uk](https://www.virustotal.com/gui/domain/www.defiant.ac.uk)
    * [polstcam.polomints.ac.uk](https://www.virustotal.com/gui/domain/polstcam.polomints.ac.uk)
    * [www.polomints.ac.uk](https://www.virustotal.com/gui/domain/www.polomints.ac.uk)
    * [www.surfeit.ac.uk](https://www.virustotal.com/gui/domain/www.surfeit.ac.uk)

---

## IV. Key Threats Identified

A thorough breakdown of identified files categorized by severity reveals no malicious artifacts.

| Severity Level | Detection Count | Findings & Malware Families |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | None identified |
| **HIGH** | 0 | None identified |
| **MEDIUM** | 0 | None identified |
| **LOW / NONE** | 5 Domains | All analyzed target assets classified as clean/benign |

---

## V. Undetected/Benign Observations

All assets analyzed in this telemetry cycle were classified as **UNDETECTED (0/91 vendors)** with **NONE** severity rating. Below is a detailed technical analysis of each evaluated domain, its infrastructure, and associated web URIs.

### 1. Target Domain: [biopole.ac.uk](https://www.virustotal.com/gui/domain/biopole.ac.uk)
* **Assessment Verdict:** UNDETECTED (0/91 vendors) | Severity: NONE
* **Subdomains:** [biopole.ac.uk](https://www.virustotal.com/gui/domain/biopole.ac.uk), [www.biopole.ac.uk](https://www.virustotal.com/gui/domain/www.biopole.ac.uk)
* **Associated Clean URLs:**
  * [https://biopole.ac.uk/](https://www.virustotal.com/gui/url/121ab02b5ae254a397c7fb71df39cdb14e446e92e2f8bacc2ea7a707a48d44a9) (0/92 malicious)
  * [https://biopole.ac.uk/2024/05/01/meet-the-team-7/](https://www.virustotal.com/gui/url/cde8fd21cb3c352168a277b37494e117018ea71feb5a091ab0b9b0f76170b1ff) (0/96 malicious)
  * [https://biopole.ac.uk/publications/biopole-factsheet/](https://www.virustotal.com/gui/url/72683f4c919e5df72903da9840c05c30c5f4aeec7c48fbea9333eec910108095) (0/94 malicious)
  * [https://biopole.ac.uk/about/wp1-nutrient-inputs-and-freshwater-processes/](https://www.virustotal.com/gui/url/fb014481db8922b4b122e4b40299991571bc5557c660d4a90032976394924da7) (0/90 malicious)
  * [http://biopole.ac.uk/](https://www.virustotal.com/gui/url/4097e19c2edfcc2e5b6a85e0818526bad8287ab555094fd650a66ec295ecc1f2) (0/90 malicious)
* **Historical IP Resolutions:**
  * [195.35.60.174](https://www.virustotal.com/gui/ip-address/195.35.60.174) (2026-07-30)
  * [212.1.212.204](https://www.virustotal.com/gui/ip-address/212.1.212.204) (2026-07-30)
  * [212.1.212.166](https://www.virustotal.com/gui/ip-address/212.1.212.166) (2026-07-28)
  * [191.96.144.38](https://www.virustotal.com/gui/ip-address/191.96.144.38) (2026-07-28)
  * [195.35.60.140](https://www.virustotal.com/gui/ip-address/195.35.60.140) (2026-07-25)
  * [191.96.144.148](https://www.virustotal.com/gui/ip-address/191.96.144.148) (2026-07-25)
  * [191.96.144.137](https://www.virustotal.com/gui/ip-address/191.96.144.137) (2026-07-23)
  * [191.96.144.222](https://www.virustotal.com/gui/ip-address/191.96.144.222) (2026-07-23)
  * [191.101.104.235](https://www.virustotal.com/gui/ip-address/191.101.104.235) (2026-07-23)
  * [212.1.212.91](https://www.virustotal.com/gui/ip-address/212.1.212.91) (2026-07-23)
  * [212.1.212.1](https://www.virustotal.com/gui/ip-address/212.1.212.1) (2026-07-21)
  * [195.35.60.49](https://www.virustotal.com/gui/ip-address/195.35.60.49) (2026-07-21)
  * [191.101.104.22](https://www.virustotal.com/gui/ip-address/191.101.104.22) (2026-07-19)
  * [195.35.60.9](https://www.virustotal.com/gui/ip-address/195.35.60.9) (2026-07-19)
  * [212.1.212.242](https://www.virustotal.com/gui/ip-address/212.1.212.242) (2026-07-19)

### 2. Target Domain: [defiant.ac.uk](https://www.virustotal.com/gui/domain/defiant.ac.uk)
* **Assessment Verdict:** UNDETECTED (0/91 vendors) | Severity: NONE
* **Subdomains:** [www.defiant.ac.uk](https://www.virustotal.com/gui/domain/www.defiant.ac.uk)
* **Associated Clean URLs:**
  * [https://defiant.ac.uk/](https://www.virustotal.com/gui/url/8e8b352546554ccb0724a0d3209c43c0af8826c7e2b412e2be84acb495cbb44d) (0/93 malicious)
* **Historical IP Resolutions:**
  * [191.101.104.167](https://www.virustotal.com/gui/ip-address/191.101.104.167) (2026-07-30)
  * [212.1.212.11](https://www.virustotal.com/gui/ip-address/212.1.212.11) (2026-07-30)
  * [191.101.104.227](https://www.virustotal.com/gui/ip-address/191.101.104.227) (2026-07-28)
  * [195.35.60.127](https://www.virustotal.com/gui/ip-address/195.35.60.127) (2026-07-26)
  * [212.1.212.74](https://www.virustotal.com/gui/ip-address/212.1.212.74) (2026-07-25)
  * [195.35.60.3](https://www.virustotal.com/gui/ip-address/195.35.60.3) (2026-07-25)
  * [195.35.60.119](https://www.virustotal.com/gui/ip-address/195.35.60.119) (2026-07-23)
  * [191.101.104.249](https://www.virustotal.com/gui/ip-address/191.101.104.249) (2026-07-23)
  * [191.101.104.194](https://www.virustotal.com/gui/ip-address/191.101.104.194) (2026-07-21)
  * [191.96.144.24](https://www.virustotal.com/gui/ip-address/191.96.144.24) (2026-07-20)
  * [191.101.104.245](https://www.virustotal.com/gui/ip-address/191.101.104.245) (2026-07-19)
  * [191.96.144.215](https://www.virustotal.com/gui/ip-address/191.96.144.215) (2026-07-19)
  * [195.35.60.52](https://www.virustotal.com/gui/ip-address/195.35.60.52) (2026-07-17)
  * [191.101.104.53](https://www.virustotal.com/gui/ip-address/191.101.104.53) (2026-07-17)
  * [191.96.144.214](https://www.virustotal.com/gui/ip-address/191.96.144.214) (2026-07-15)

### 3. Target Domain: [eds.ac.uk](https://www.virustotal.com/gui/domain/eds.ac.uk)
* **Assessment Verdict:** UNDETECTED (0/91 vendors) | Severity: NONE
* **Observations:** Clean academic domain record with zero flagged communicative relationships or active malicious telemetry.

### 4. Target Domain: [polomints.ac.uk](https://www.virustotal.com/gui/domain/polomints.ac.uk)
* **Assessment Verdict:** UNDETECTED (0/91 vendors) | Severity: NONE
* **Subdomains:** [polstcam.polomints.ac.uk](https://www.virustotal.com/gui/domain/polstcam.polomints.ac.uk), [www.polomints.ac.uk](https://www.virustotal.com/gui/domain/www.polomints.ac.uk)
* **Associated Clean URLs:**
  * [https://polomints.ac.uk/](https://www.virustotal.com/gui/url/1c27cd2efd961d457973700d8a5d853e62da38630b73dc2757397e964ad6f5b5) (0/98 malicious)
  * [http://polomints.ac.uk/](https://www.virustotal.com/gui/url/b3929d10ee57fe53ccbbca8312b2af2f05e78a2aade42801fc98f345b9cdf36b) (0/96 malicious)
* **Historical IP Resolutions:**
  * [191.96.144.255](https://www.virustotal.com/gui/ip-address/191.96.144.255) (2026-07-30)
  * [195.35.60.78](https://www.virustotal.com/gui/ip-address/195.35.60.78) (2026-07-30)
  * [191.101.104.34](https://www.virustotal.com/gui/ip-address/191.101.104.34) (2026-07-28)
  * [212.1.212.221](https://www.virustotal.com/gui/ip-address/212.1.212.221) (2026-07-25)
  * [212.1.212.226](https://www.virustotal.com/gui/ip-address/212.1.212.226) (2026-07-23)
  * [191.96.144.152](https://www.virustotal.com/gui/ip-address/191.96.144.152) (2026-07-23)
  * [195.35.60.186](https://www.virustotal.com/gui/ip-address/195.35.60.186) (2026-07-21)
  * [191.101.104.140](https://www.virustotal.com/gui/ip-address/191.101.104.140) (2026-07-19)
  * [191.96.144.132](https://www.virustotal.com/gui/ip-address/191.96.144.132) (2026-07-19)
  * [212.1.212.86](https://www.virustotal.com/gui/ip-address/212.1.212.86) (2026-07-18)
  * [195.35.60.184](https://www.virustotal.com/gui/ip-address/195.35.60.184) (2026-07-16)
  * [191.101.104.209](https://www.virustotal.com/gui/ip-address/191.101.104.209) (2026-07-15)
  * [191.96.144.121](https://www.virustotal.com/gui/ip-address/191.96.144.121) (2026-07-15)
  * [191.96.144.192](https://www.virustotal.com/gui/ip-address/191.96.144.192) (2026-07-15)
  * [212.1.212.219](https://www.virustotal.com/gui/ip-address/212.1.212.219) (2026-07-15)

### 5. Target Domain: [surfeit.ac.uk](https://www.virustotal.com/gui/domain/surfeit.ac.uk)
* **Assessment Verdict:** UNDETECTED (0/91 vendors) | Severity: NONE
* **Subdomains:** [www.surfeit.ac.uk](https://www.virustotal.com/gui/domain/www.surfeit.ac.uk)
* **Associated Clean URLs:**
  * [https://surfeit.ac.uk/](https://www.virustotal.com/gui/url/79952eae5615f5c5b1fef194881a07a8abf19f9ab91115df3b03ffebd008b4d2) (0/90 malicious)
* **Historical IP Resolutions:**
  * [191.101.104.0](https://www.virustotal.com/gui/ip-address/191.101.104.0) (2026-07-30)
  * [212.1.212.87](https://www.virustotal.com/gui/ip-address/212.1.212.87) (2026-07-30)
  * [191.101.104.237](https://www.virustotal.com/gui/ip-address/191.101.104.237) (2026-07-23)
  * [191.96.144.224](https://www.virustotal.com/gui/ip-address/191.96.144.224) (2026-07-21)
  * [212.1.212.153](https://www.virustotal.com/gui/ip-address/212.1.212.153) (2026-07-19)
  * [212.1.212.142](https://www.virustotal.com/gui/ip-address/212.1.212.142) (2026-07-17)
  * [191.101.104.130](https://www.virustotal.com/gui/ip-address/191.101.104.130) (2026-07-17)
  * [212.1.212.105](https://www.virustotal.com/gui/ip-address/212.1.212.105) (2026-07-15)
  * [191.96.144.207](https://www.virustotal.com/gui/ip-address/191.96.144.207) (2026-07-14)
  * [212.1.212.190](https://www.virustotal.com/gui/ip-address/212.1.212.190) (2026-07-14)
  * [191.101.104.174](https://www.virustotal.com/gui/ip-address/191.101.104.174) (2026-07-14)
  * [212.1.212.36](https://www.virustotal.com/gui/ip-address/212.1.212.36) (2026-07-14)
  * [191.101.104.56](https://www.virustotal.com/gui/ip-address/191.101.104.56) (2026-07-13)
  * [212.1.212.195](https://www.virustotal.com/gui/ip-address/212.1.212.195) (2026-07-12)
  * [191.101.104.235](https://www.virustotal.com/gui/ip-address/191.101.104.235) (2026-07-12)

---

## Target (DOMAIN): [biopole.ac.uk](https://www.virustotal.com/gui/domain/biopole.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://biopole.ac.uk/](https://www.virustotal.com/gui/url/121ab02b5ae254a397c7fb71df39cdb14e446e92e2f8bacc2ea7a707a48d44a9) *(Verdict: 0/92 malicious)*
  - [https://biopole.ac.uk/2024/05/01/meet-the-team-7/](https://www.virustotal.com/gui/url/cde8fd21cb3c352168a277b37494e117018ea71feb5a091ab0b9b0f76170b1ff) *(Verdict: 0/96 malicious)*
  - [https://biopole.ac.uk/publications/biopole-factsheet/](https://www.virustotal.com/gui/url/72683f4c919e5df72903da9840c05c30c5f4aeec7c48fbea9333eec910108095) *(Verdict: 0/94 malicious)*
  - [https://biopole.ac.uk/about/wp1-nutrient-inputs-and-freshwater-processes/](https://www.virustotal.com/gui/url/fb014481db8922b4b122e4b40299991571bc5557c660d4a90032976394924da7) *(Verdict: 0/90 malicious)*
  - [http://biopole.ac.uk/](https://www.virustotal.com/gui/url/4097e19c2edfcc2e5b6a85e0818526bad8287ab555094fd650a66ec295ecc1f2) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [195.35.60.174](https://www.virustotal.com/gui/ip-address/195.35.60.174) *(Date: 2026-07-30)*
  - [212.1.212.204](https://www.virustotal.com/gui/ip-address/212.1.212.204) *(Date: 2026-07-30)*
  - [212.1.212.166](https://www.virustotal.com/gui/ip-address/212.1.212.166) *(Date: 2026-07-28)*
  - [191.96.144.38](https://www.virustotal.com/gui/ip-address/191.96.144.38) *(Date: 2026-07-28)*
  - [195.35.60.140](https://www.virustotal.com/gui/ip-address/195.35.60.140) *(Date: 2026-07-25)*
  - [191.96.144.148](https://www.virustotal.com/gui/ip-address/191.96.144.148) *(Date: 2026-07-25)*
  - [191.96.144.137](https://www.virustotal.com/gui/ip-address/191.96.144.137) *(Date: 2026-07-23)*
  - [191.96.144.222](https://www.virustotal.com/gui/ip-address/191.96.144.222) *(Date: 2026-07-23)*
  - [191.101.104.235](https://www.virustotal.com/gui/ip-address/191.101.104.235) *(Date: 2026-07-23)*
  - [212.1.212.91](https://www.virustotal.com/gui/ip-address/212.1.212.91) *(Date: 2026-07-23)*
  - [212.1.212.1](https://www.virustotal.com/gui/ip-address/212.1.212.1) *(Date: 2026-07-21)*
  - [195.35.60.49](https://www.virustotal.com/gui/ip-address/195.35.60.49) *(Date: 2026-07-21)*
  - [191.101.104.22](https://www.virustotal.com/gui/ip-address/191.101.104.22) *(Date: 2026-07-19)*
  - [195.35.60.9](https://www.virustotal.com/gui/ip-address/195.35.60.9) *(Date: 2026-07-19)*
  - [212.1.212.242](https://www.virustotal.com/gui/ip-address/212.1.212.242) *(Date: 2026-07-19)*
- **Subdomains**:
  - [biopole.ac.uk](https://www.virustotal.com/gui/domain/biopole.ac.uk)
  - [www.biopole.ac.uk](https://www.virustotal.com/gui/domain/www.biopole.ac.uk)
---
## Target (DOMAIN): [defiant.ac.uk](https://www.virustotal.com/gui/domain/defiant.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://defiant.ac.uk/](https://www.virustotal.com/gui/url/8e8b352546554ccb0724a0d3209c43c0af8826c7e2b412e2be84acb495cbb44d) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [191.101.104.167](https://www.virustotal.com/gui/ip-address/191.101.104.167) *(Date: 2026-07-30)*
  - [212.1.212.11](https://www.virustotal.com/gui/ip-address/212.1.212.11) *(Date: 2026-07-30)*
  - [191.101.104.227](https://www.virustotal.com/gui/ip-address/191.101.104.227) *(Date: 2026-07-28)*
  - [195.35.60.127](https://www.virustotal.com/gui/ip-address/195.35.60.127) *(Date: 2026-07-26)*
  - [212.1.212.74](https://www.virustotal.com/gui/ip-address/212.1.212.74) *(Date: 2026-07-25)*
  - [195.35.60.3](https://www.virustotal.com/gui/ip-address/195.35.60.3) *(Date: 2026-07-25)*
  - [195.35.60.119](https://www.virustotal.com/gui/ip-address/195.35.60.119) *(Date: 2026-07-23)*
  - [191.101.104.249](https://www.virustotal.com/gui/ip-address/191.101.104.249) *(Date: 2026-07-23)*
  - [191.101.104.194](https://www.virustotal.com/gui/ip-address/191.101.104.194) *(Date: 2026-07-21)*
  - [191.96.144.24](https://www.virustotal.com/gui/ip-address/191.96.144.24) *(Date: 2026-07-20)*
  - [191.101.104.245](https://www.virustotal.com/gui/ip-address/191.101.104.245) *(Date: 2026-07-19)*
  - [191.96.144.215](https://www.virustotal.com/gui/ip-address/191.96.144.215) *(Date: 2026-07-19)*
  - [195.35.60.52](https://www.virustotal.com/gui/ip-address/195.35.60.52) *(Date: 2026-07-17)*
  - [191.101.104.53](https://www.virustotal.com/gui/ip-address/191.101.104.53) *(Date: 2026-07-17)*
  - [191.96.144.214](https://www.virustotal.com/gui/ip-address/191.96.144.214) *(Date: 2026-07-15)*
- **Subdomains**:
  - [www.defiant.ac.uk](https://www.virustotal.com/gui/domain/www.defiant.ac.uk)
---
## Target (DOMAIN): [eds.ac.uk](https://www.virustotal.com/gui/domain/eds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [polomints.ac.uk](https://www.virustotal.com/gui/domain/polomints.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://polomints.ac.uk/](https://www.virustotal.com/gui/url/1c27cd2efd961d457973700d8a5d853e62da38630b73dc2757397e964ad6f5b5) *(Verdict: 0/98 malicious)*
  - [http://polomints.ac.uk/](https://www.virustotal.com/gui/url/b3929d10ee57fe53ccbbca8312b2af2f05e78a2aade42801fc98f345b9cdf36b) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [191.96.144.255](https://www.virustotal.com/gui/ip-address/191.96.144.255) *(Date: 2026-07-30)*
  - [195.35.60.78](https://www.virustotal.com/gui/ip-address/195.35.60.78) *(Date: 2026-07-30)*
  - [191.101.104.34](https://www.virustotal.com/gui/ip-address/191.101.104.34) *(Date: 2026-07-28)*
  - [212.1.212.221](https://www.virustotal.com/gui/ip-address/212.1.212.221) *(Date: 2026-07-25)*
  - [212.1.212.226](https://www.virustotal.com/gui/ip-address/212.1.212.226) *(Date: 2026-07-23)*
  - [191.96.144.152](https://www.virustotal.com/gui/ip-address/191.96.144.152) *(Date: 2026-07-23)*
  - [195.35.60.186](https://www.virustotal.com/gui/ip-address/195.35.60.186) *(Date: 2026-07-21)*
  - [191.101.104.140](https://www.virustotal.com/gui/ip-address/191.101.104.140) *(Date: 2026-07-19)*
  - [191.96.144.132](https://www.virustotal.com/gui/ip-address/191.96.144.132) *(Date: 2026-07-19)*
  - [212.1.212.86](https://www.virustotal.com/gui/ip-address/212.1.212.86) *(Date: 2026-07-18)*
  - [195.35.60.184](https://www.virustotal.com/gui/ip-address/195.35.60.184) *(Date: 2026-07-16)*
  - [191.101.104.209](https://www.virustotal.com/gui/ip-address/191.101.104.209) *(Date: 2026-07-15)*
  - [191.96.144.121](https://www.virustotal.com/gui/ip-address/191.96.144.121) *(Date: 2026-07-15)*
  - [191.96.144.192](https://www.virustotal.com/gui/ip-address/191.96.144.192) *(Date: 2026-07-15)*
  - [212.1.212.219](https://www.virustotal.com/gui/ip-address/212.1.212.219) *(Date: 2026-07-15)*
- **Subdomains**:
  - [polstcam.polomints.ac.uk](https://www.virustotal.com/gui/domain/polstcam.polomints.ac.uk)
  - [www.polomints.ac.uk](https://www.virustotal.com/gui/domain/www.polomints.ac.uk)
---
## Target (DOMAIN): [surfeit.ac.uk](https://www.virustotal.com/gui/domain/surfeit.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://surfeit.ac.uk/](https://www.virustotal.com/gui/url/79952eae5615f5c5b1fef194881a07a8abf19f9ab91115df3b03ffebd008b4d2) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [191.101.104.0](https://www.virustotal.com/gui/ip-address/191.101.104.0) *(Date: 2026-07-30)*
  - [212.1.212.87](https://www.virustotal.com/gui/ip-address/212.1.212.87) *(Date: 2026-07-30)*
  - [191.101.104.237](https://www.virustotal.com/gui/ip-address/191.101.104.237) *(Date: 2026-07-23)*
  - [191.96.144.224](https://www.virustotal.com/gui/ip-address/191.96.144.224) *(Date: 2026-07-21)*
  - [212.1.212.153](https://www.virustotal.com/gui/ip-address/212.1.212.153) *(Date: 2026-07-19)*
  - [212.1.212.142](https://www.virustotal.com/gui/ip-address/212.1.212.142) *(Date: 2026-07-17)*
  - [191.101.104.130](https://www.virustotal.com/gui/ip-address/191.101.104.130) *(Date: 2026-07-17)*
  - [212.1.212.105](https://www.virustotal.com/gui/ip-address/212.1.212.105) *(Date: 2026-07-15)*
  - [191.96.144.207](https://www.virustotal.com/gui/ip-address/191.96.144.207) *(Date: 2026-07-14)*
  - [212.1.212.190](https://www.virustotal.com/gui/ip-address/212.1.212.190) *(Date: 2026-07-14)*
  - [191.101.104.174](https://www.virustotal.com/gui/ip-address/191.101.104.174) *(Date: 2026-07-14)*
  - [212.1.212.36](https://www.virustotal.com/gui/ip-address/212.1.212.36) *(Date: 2026-07-14)*
  - [191.101.104.56](https://www.virustotal.com/gui/ip-address/191.101.104.56) *(Date: 2026-07-13)*
  - [212.1.212.195](https://www.virustotal.com/gui/ip-address/212.1.212.195) *(Date: 2026-07-12)*
  - [191.101.104.235](https://www.virustotal.com/gui/ip-address/191.101.104.235) *(Date: 2026-07-12)*
- **Subdomains**:
  - [www.surfeit.ac.uk](https://www.virustotal.com/gui/domain/www.surfeit.ac.uk)
---