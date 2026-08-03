# GTI Analysis Report
Generated on: 2026-07-31 13:36:54


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT: INFRASTRUCTURE & THREAT ANALYSIS

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed across target academic assets within the `.ac.uk` domain space: [saes.ac.uk](https://www.virustotal.com/gui/domain/saes.ac.uk), [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk), and [stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk). 

### Key Findings
* **Zero Malicious Detections**: Across 91 security vendors evaluated in Global Threat Intelligence (GTI) consensus engines, **0%** of vendors flagged any evaluated domain or associated URL as malicious.
* **Overall Assessment**: **UNDETECTED / CLEAN**. The evaluated assets present a **NONE** severity rating at this time.
* **Infrastructure Overlap**: Passive DNS resolution history highlights shared hosting patterns between [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk) and [stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk), specifically resolving to IP address [31.121.66.173](https://www.virustotal.com/gui/ip-address/31.121.66.173) in 2022.

While no active malintent or compromise was identified, educational domains remain prime targets for domain spoofing, typosquatting, and credential harvesting campaigns due to trust levels associated with academic institutions.

---

## II. Threat Actors and Campaigns

### Analysis of Threat Actor & Campaign Activity
* **Attribution**: Based on current GTI telemetry, no known Threat Actors or Advanced Persistent Threat (APT) groups have been associated with [saes.ac.uk](https://www.virustotal.com/gui/domain/saes.ac.uk), [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk), or [stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk).
* **Campaign Mapping**: No tracked cyber espionage, ransomware, or widespread phishing campaigns were observed referencing or abusing these specific domains.
* **Risk Assessment Context**: Educational institutions and municipal learning platforms frequently face risks of impersonation. Although no malicious campaign is currently associated with these specific targets, monitoring domain registrations for lookalike variants (e.g., typosquatting targeting `stocktonlearning` or `slss`) remains a recommended proactive defense.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **DNS & Email Security Enforcement**: Implement and strictly enforce DMARC (`p=reject`), SPF, and DKIM policies for [saes.ac.uk](https://www.virustotal.com/gui/domain/saes.ac.uk), [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk), and [stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk) to prevent malicious actors from spoofing academic communications.
2. **Infrastructure Auditing**: Audit historical hosting infrastructure—specifically IP addresses [212.47.86.200](https://www.virustotal.com/gui/ip-address/212.47.86.200), [31.121.66.200](https://www.virustotal.com/gui/ip-address/31.121.66.200), [31.121.66.173](https://www.virustotal.com/gui/ip-address/31.121.66.173), [86.12.191.45](https://www.virustotal.com/gui/ip-address/86.12.191.45), [213.106.232.47](https://www.virustotal.com/gui/ip-address/213.106.232.47), [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9), and [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)—to ensure decommissioned servers do not expose legacy systems or subdomains to domain hijacking (subdomain takeovers).
3. **Continuous Monitoring**: Establish automated DNS monitoring to detect subdomains or secondary registrations mimicking [www.slss.ac.uk](https://www.virustotal.com/gui/domain/www.slss.ac.uk) or [www.stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/www.stocktonlearningandskillsservice.ac.uk).

### YARA Detection Rule

The following YARA rule is drafted to detect credential phishing kits or malicious HTML files designed to impersonate Stockton Learning and Skills Service or related academic portals:

```yara
rule Hunt_Academic_Phishing_Impersonation
{
    meta:
        description = "Detects web artifacts or phishing landing pages attempting to impersonate Stockton Learning & Skills Service academic portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Assessment"

    strings:
        $domain_slss = "slss.ac.uk" ascii wide lower
        $domain_stockton = "stocktonlearningandskillsservice.ac.uk" ascii wide lower
        $domain_saes = "saes.ac.uk" ascii wide lower
        
        $phish_pattern1 = "type=\"password\"" ascii wide nocase
        $phish_pattern2 = "action=\"http" ascii wide nocase
        $phish_pattern3 = "login_submit" ascii wide nocase

    condition:
        uint16(0) != 0x5A4D and
        any of ($domain_*) and
        2 of ($phish_pattern*)
}
```

### Network Monitoring & Blocklist Evaluation Candidates

*(Note: The following infrastructure nodes are associated with the evaluated assets. While currently clean/undetected, they should be included in network telemetry baseline monitoring.)*

#### Candidate Infrastructure List
* **Domains**:
  * [saes.ac.uk](https://www.virustotal.com/gui/domain/saes.ac.uk) *(Monitor)*
  * [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk) *(Monitor)*
  * [stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk) *(Monitor)*
  * [www.slss.ac.uk](https://www.virustotal.com/gui/domain/www.slss.ac.uk) *(Monitor)*
  * [www.stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/www.stocktonlearningandskillsservice.ac.uk) *(Monitor)*
* **IP Address Resolutions**:
  * [212.47.86.200](https://www.virustotal.com/gui/ip-address/212.47.86.200) (Resolved by [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk) on 2024-10-12)
  * [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) (Resolved by [stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk) on 2023-09-15)
  * [31.121.66.200](https://www.virustotal.com/gui/ip-address/31.121.66.200) (Resolved by [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk) on 2023-01-24)
  * [31.121.66.173](https://www.virustotal.com/gui/ip-address/31.121.66.173) (Shared resolution: [stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk) on 2022-08-27; [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk) on 2022-03-14)
  * [86.12.191.45](https://www.virustotal.com/gui/ip-address/86.12.191.45) (Resolved by [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk) on 2020-10-25)
  * [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) (Resolved by [stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk) on 2019-09-23)
  * [213.106.232.47](https://www.virustotal.com/gui/ip-address/213.106.232.47) (Resolved by [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk) on 2019-09-17)

---

## IV. Key Threats Identified

### Categorized Threat Severity Assessment

#### 🔴 Critical Severity Threats
* *None Identified*: Zero targets or associated hashes were flagged by threat intelligence security vendors.

#### 🟠 High Severity Threats
* *None Identified*: No high-risk executable files, malicious URL redirections, or active command-and-control (C2) nodes were identified in connection with these assets.

#### 🟡 Medium Severity Threats
* *None Identified*: No suspicious files, unauthorized administrative utilities, or flagged scripts were detected.

#### 🔵 Low / Informational Severity Considerations
* **Legacy & Shared Hosting Overlap**:
  * Analysis indicates that [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk) and [stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk) both historically pointed to IP address [31.121.66.173](https://www.virustotal.com/gui/ip-address/31.121.66.173) in 2022. Shared hosting environments present minimal operational risks if adjacent sites hosted on the same IP become compromised, though no current malice is associated with this host.

---

## V. Undetected/Benign Observations

### Assets Analysis & Purpose

All primary targets examined in this intelligence cycle were determined to be legitimate academic/educational assets operating under the official `.ac.uk` country code top-level domain (ccTLD) reserved for higher education and research institutions in the United Kingdom.

1. **[saes.ac.uk](https://www.virustotal.com/gui/domain/saes.ac.uk)**
   * **Verdict**: 0/91 Security Vendors Flagged.
   * **Assessment**: UNDETECTED. Clean reputation.

2. **[slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk)**
   * **Verdict**: 0/91 Security Vendors Flagged.
   * **Associated URL**: [https://www.slss.ac.uk/](https://www.virustotal.com/gui/url/317c6c60d3e59998f820e13a87695b148a79203a5b2914c66c7722307e787efc) (0/92 malicious verdict).
   * **Subdomains**: [www.slss.ac.uk](https://www.virustotal.com/gui/domain/www.slss.ac.uk).
   * **Historical Resolutions**: Demonstrates multi-year migration patterns across hosting providers ([213.106.232.47](https://www.virustotal.com/gui/ip-address/213.106.232.47) -> [86.12.191.45](https://www.virustotal.com/gui/ip-address/86.12.191.45) -> [31.121.66.173](https://www.virustotal.com/gui/ip-address/31.121.66.173) -> [31.121.66.200](https://www.virustotal.com/gui/ip-address/31.121.66.200) -> [212.47.86.200](https://www.virustotal.com/gui/ip-address/212.47.86.200)).
   * **Assessment**: UNDETECTED. Standard academic web portal infrastructure.

3. **[stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk)**
   * **Verdict**: 0/91 Security Vendors Flagged.
   * **Subdomains**: [www.stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/www.stocktonlearningandskillsservice.ac.uk).
   * **Historical Resolutions**: Resolved to [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) (2019), [31.121.66.173](https://www.virustotal.com/gui/ip-address/31.121.66.173) (2022), and [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) (2023).
   * **Assessment**: UNDETECTED. Functions as an explicit domain alias or long-form domain for the Stockton Learning and Skills Service.

### Conclusion
The target domains currently pose **no direct operational risk**. Organizations should maintain standard security baselines, ensuring DNS records and SSL/TLS certificates remain managed to prevent domain expiry or takeover risks.

---

## Target (DOMAIN): [saes.ac.uk](https://www.virustotal.com/gui/domain/saes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [slss.ac.uk](https://www.virustotal.com/gui/domain/slss.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.slss.ac.uk/](https://www.virustotal.com/gui/url/317c6c60d3e59998f820e13a87695b148a79203a5b2914c66c7722307e787efc) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [212.47.86.200](https://www.virustotal.com/gui/ip-address/212.47.86.200) *(Date: 2024-10-12)*
  - [31.121.66.200](https://www.virustotal.com/gui/ip-address/31.121.66.200) *(Date: 2023-01-24)*
  - [31.121.66.173](https://www.virustotal.com/gui/ip-address/31.121.66.173) *(Date: 2022-03-14)*
  - [86.12.191.45](https://www.virustotal.com/gui/ip-address/86.12.191.45) *(Date: 2020-10-25)*
  - [213.106.232.47](https://www.virustotal.com/gui/ip-address/213.106.232.47) *(Date: 2019-09-17)*
- **Subdomains**:
  - [www.slss.ac.uk](https://www.virustotal.com/gui/domain/www.slss.ac.uk)
---
## Target (DOMAIN): [stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/stocktonlearningandskillsservice.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2023-09-15)*
  - [31.121.66.173](https://www.virustotal.com/gui/ip-address/31.121.66.173) *(Date: 2022-08-27)*
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2019-09-23)*
- **Subdomains**:
  - [www.stocktonlearningandskillsservice.ac.uk](https://www.virustotal.com/gui/domain/www.stocktonlearningandskillsservice.ac.uk)
---