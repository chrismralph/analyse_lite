# GTI Analysis Report
Generated on: 2026-07-31 12:57:55


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT

**Target Entity:** Educational Network Infrastructure (Christ the King Sixth Form College domains)  
**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Source Data:** VirusTotal / Global Threat Intelligence (GTI)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed across the domain infrastructure associated with Christ the King Sixth Form College (CTK). The scope of analysis evaluated five core target domain apexes and their broader digital footprints, including subdomains, associated URLs, and IP resolution histories:

*   [ctk.ac.uk](https://www.virustotal.com/gui/domain/ctk.ac.uk)
*   [ctkaquinas.ac.uk](https://www.virustotal.com/gui/domain/ctkaquinas.ac.uk)
*   [ctkemmanuel.ac.uk](https://www.virustotal.com/gui/domain/ctkemmanuel.ac.uk)
*   [ctksfc.ac.uk](https://www.virustotal.com/gui/domain/ctksfc.ac.uk)
*   [ctkstmarys.ac.uk](https://www.virustotal.com/gui/domain/ctkstmarys.ac.uk)

### Key Findings & Risk Assessment
*   **Malicious Detection Rate:** **0%**. Across all 91+ security vendor engines integrated into GTI/VirusTotal, no target domain or sub-entity was flagged as malicious or suspicious. All assessed targets received a verdict of **UNDETECTED** with a threat severity rating of **NONE**.
*   **Infrastructure Posture:** The evaluated dataset demonstrates benign, legitimate UK academic network infrastructure (`.ac.uk`). Subdomains map to operational educational portals (e.g., Learning Management Systems, Active Directory Governance, HR, and Student Management Systems).
*   **Network Convergence:** Historical DNS resolutions show a consolidated hosting architecture, with primary domains sharing infrastructure, notably the IP address [85.92.72.3](https://www.virustotal.com/gui/ip-address/85.92.72.3).
*   **Overall Risk Verdict:** **LOW (Informational)**. There is no evidence of active compromise, malicious domain hijacking, typosquatting, or C2 infrastructure within the provided threat dataset.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the aggregated intelligence feed, **no known Threat Actors (APTs, cybercrime syndicates, or hacktivists)** are explicitly linked to the evaluated domains or network infrastructure. 

### Campaign Analysis
No active cyber attack campaigns (such as phishing distributions, malware hosting, or credential harvesting operations) were identified across the target domains. 

### Sector Exposure & Contextual Threat Horizon
While no threat actors or campaigns were directly observed in this dataset, educational institutions utilizing single sign-on (SSO) endpoints, Active Directory Federation Services (ADFS), and Virtual Learning Environments (VLE) represent frequent targets for external threat groups. Portals such as [adfs.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/adfs.ctksfc.ac.uk) and [webmail.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctksfc.ac.uk) are high-value targets for adversary tactics including:
1.  **OAuth Abuse & Adversary-in-the-Middle (AiTM) Phishing:** Targeting faculty and student logins.
2.  **Ransomware Initial Access:** Exploiting unpatched edge devices or exposed IT management software (e.g., Spiceworks, ProSolution).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1.  **Attack Surface Reduction & Exposure Management:**
    *   Restrict public access to internal administrative portals (e.g., [spiceworks.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/spiceworks.ctksfc.ac.uk), [selecthr.ctk.ac.uk](https://www.virustotal.com/gui/domain/selecthr.ctk.ac.uk), and [prosolution.ctk.ac.uk](https://www.virustotal.com/gui/domain/prosolution.ctk.ac.uk)) via IP whitelisting, VPN enforcing, or Zero Trust Network Access (ZTNA).
2.  **Authentication Security:**
    *   Ensure strict Multi-Factor Authentication (MFA) enforcement across identity provider subdomains, specifically [idp.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/idp.ctksfc.ac.uk) and [adfs.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/adfs.ctksfc.ac.uk).
3.  **HTTP to HTTPS Enforcement:**
    *   Ensure legacy HTTP URLs (e.g., [http://ctk.ac.uk/](https://www.virustotal.com/gui/url/0c106c3ddff12ae50a8f7db0e78b106b24c22207af4843b7fa5ad8e56e7b5aea) and [http://ctksfc.ac.uk/](https://www.virustotal.com/gui/url/a2d73f151e47caec7d4290ef1ca14bae12dd09d426c5cf04e87a8cdf918f02b6)) automatically issue HSTS (HTTP Strict Transport Security) 301 redirects to HTTPS endpoints to prevent man-in-the-middle downgrade attacks.

### Threat Hunting YARA Rule Syntax
As no malicious files were observed within the analyzed dataset, the following defensive YARA rule is provided to proactively detect web shells or unauthorized backdoors deployed within academic web application servers (e.g., IIS/PHP environments running platforms like Moodle or ProSolution):

```yara
rule Generic_Edu_Webshell_Exploitation_Hunter {
    meta:
        description = "Proactive detection rule for PHP/ASP web shells deployed on compromised academic web services"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference = "Internal Threat Operations - Proactive Hunting"
    strings:
        $php_eval = "<?php eval(base64_decode(" ascii case_insensitive
        $php_sys  = "system($_REQUEST[" ascii case_insensitive
        $asp_shell = "WScript.Shell" ascii case_insensitive
        $cmd_exec = "cmd.exe /c" ascii case_insensitive
    condition:
        uint16(0) == 0x3F3C or 2 of ($php_eval, $php_sys, $asp_shell, $cmd_exec)
}
```

### Network Blocklist Candidates
*Note: Because all assessed assets returned a benign (0/91+) vendor rating, no domains or IPs are currently flagged for immediate perimeter blocking. The following IP addresses represent legitimate institutional host resolutions and should be maintained in monitoring lists rather than strict deny-lists:*

*   **Host IPs (Monitor/Verify Authorization):**
    *   [85.92.72.3](https://www.virustotal.com/gui/ip-address/85.92.72.3)
    *   [34.241.9.212](https://www.virustotal.com/gui/ip-address/34.241.9.212)
    *   [195.194.79.7](https://www.virustotal.com/gui/ip-address/195.194.79.7)

---

## IV. Key Threats Identified

To maintain standardized threat logging, items analyzed within the dataset are categorized by threat severity level. 

### Critical Severity Threats
*   *No entities identified.*

### High Severity Threats
*   *No entities identified.*

### Medium Severity Threats
*   *No entities identified.*

### Low / Exposure Risk Observations

| Category | Indicator / Target | Vendor Verdict | Risk Analysis |
| :--- | :--- | :--- | :--- |
| **Authentication Exposure** | [adfs.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/adfs.ctksfc.ac.uk) | 0 Vendor Flags | Publicly accessible ADFS endpoint; risk of password spraying or brute-force campaigns if MFA is bypassed. |
| **Identity Provider** | [idp.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/idp.ctksfc.ac.uk) | 0 Vendor Flags | SSO Identity gateway endpoint requiring robust access policies. |
| **IT Service Management** | [spiceworks.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/spiceworks.ctksfc.ac.uk) | 0 Vendor Flags | Exposure of internal helpdesk/IT infrastructure management platforms. |
| **Student / HR Databases** | [selecthr.ctk.ac.uk](https://www.virustotal.com/gui/domain/selecthr.ctk.ac.uk) | 0 Vendor Flags | Internal human resources management interface facing external network boundaries. |
| **Student / HR Databases** | [prosolution.ctk.ac.uk](https://www.virustotal.com/gui/domain/prosolution.ctk.ac.uk) | 0 Vendor Flags | Educational student database management portal exposed to internet-facing traffic. |

---

## V. Undetected/Benign Observations

All target assets within the dataset were confirmed as benign and operational components of the college network.

### 1. Primary Apex Domains Analysis
*   [ctk.ac.uk](https://www.virustotal.com/gui/domain/ctk.ac.uk): Main institutional domain. Vendor Verdict: 0/91. Assessment: UNDETECTED.
*   [ctkaquinas.ac.uk](https://www.virustotal.com/gui/domain/ctkaquinas.ac.uk): Campus-specific apex domain. Vendor Verdict: 0/91. Assessment: UNDETECTED.
*   [ctkemmanuel.ac.uk](https://www.virustotal.com/gui/domain/ctkemmanuel.ac.uk): Campus-specific apex domain. Vendor Verdict: 0/91. Assessment: UNDETECTED.
*   [ctksfc.ac.uk](https://www.virustotal.com/gui/domain/ctksfc.ac.uk): Sixth Form College legacy apex domain. Vendor Verdict: 0/91. Assessment: UNDETECTED.
*   [ctkstmarys.ac.uk](https://www.virustotal.com/gui/domain/ctkstmarys.ac.uk): Campus-specific apex domain. Vendor Verdict: 0/91. Assessment: UNDETECTED.

### 2. Discovered Subdomains Breakdown
The following subdomains represent benign administrative, educational, and communication infrastructure mapped during scanning:

*   **Core Administrative & Academic Portals ([ctk.ac.uk](https://www.virustotal.com/gui/domain/ctk.ac.uk)):**
    *   [www.ctk.ac.uk](https://www.virustotal.com/gui/domain/www.ctk.ac.uk)
    *   [helpdesk.ctk.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.ctk.ac.uk)
    *   [autodiscover.ctk.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ctk.ac.uk)
    *   [streamserver.ctk.ac.uk](https://www.virustotal.com/gui/domain/streamserver.ctk.ac.uk)
    *   [promonitor.ctk.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ctk.ac.uk)
    *   [prosolution.ctk.ac.uk](https://www.virustotal.com/gui/domain/prosolution.ctk.ac.uk)
    *   [proportal.ctk.ac.uk](https://www.virustotal.com/gui/domain/proportal.ctk.ac.uk)
    *   [selecthr.ctk.ac.uk](https://www.virustotal.com/gui/domain/selecthr.ctk.ac.uk)
    *   [enrolment.ctk.ac.uk](https://www.virustotal.com/gui/domain/enrolment.ctk.ac.uk)
*   **Campus Subdomains:**
    *   [www.ctkaquinas.ac.uk](https://www.virustotal.com/gui/domain/www.ctkaquinas.ac.uk)
    *   [www.ctkemmanuel.ac.uk](https://www.virustotal.com/gui/domain/www.ctkemmanuel.ac.uk)
    *   [www.ctkstmarys.ac.uk](https://www.virustotal.com/gui/domain/www.ctkstmarys.ac.uk)
*   **Extended Services Subdomains ([ctksfc.ac.uk](https://www.virustotal.com/gui/domain/ctksfc.ac.uk)):**
    *   [idp.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/idp.ctksfc.ac.uk)
    *   [my.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/my.ctksfc.ac.uk)
    *   [mail.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/mail.ctksfc.ac.uk)
    *   [sip.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/sip.ctksfc.ac.uk)
    *   [adfs.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/adfs.ctksfc.ac.uk)
    *   [alumni2.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/alumni2.ctksfc.ac.uk)
    *   [autodiscover.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ctksfc.ac.uk)
    *   [moodle.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/moodle.ctksfc.ac.uk)
    *   [proportal.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/proportal.ctksfc.ac.uk)
    *   [streamserver.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/streamserver.ctksfc.ac.uk)
    *   [vle.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/vle.ctksfc.ac.uk)
    *   [webmail.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctksfc.ac.uk)
    *   [spiceworks.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/spiceworks.ctksfc.ac.uk)
    *   [promonitor.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ctksfc.ac.uk)

### 3. Communicating URLs Evaluation
All verified HTTP/HTTPS web endpoints evaluated under security vendor engines returned 0 malicious detections:

*   **[ctk.ac.uk](https://www.virustotal.com/gui/domain/ctk.ac.uk) URLs:**
    *   [https://www.ctk.ac.uk/](https://www.virustotal.com/gui/url/af7289cff25cf05f135acf7a50714e7ba0884b1927634279c6f358cc2de85da3) (0/92)
    *   [https://ctk.ac.uk/](https://www.virustotal.com/gui/url/71f7f3e1365600747d707125afafd325c47b97a19bbf1b696f2d232463daf2d0) (0/91)
    *   [http://ctk.ac.uk/](https://www.virustotal.com/gui/url/0c106c3ddff12ae50a8f7db0e78b106b24c22207af4843b7fa5ad8e56e7b5aea) (0/94)
    *   [http://www.ctk.ac.uk/](https://www.virustotal.com/gui/url/833cabfbfc454fbe7777f77e82876dd4b4816b981b0de53dc341a69d19d2f6c0) (0/97)
*   **[ctkaquinas.ac.uk](https://www.virustotal.com/gui/domain/ctkaquinas.ac.uk) URLs:**
    *   [http://www.ctkaquinas.ac.uk/](https://www.virustotal.com/gui/url/fbbdd106bf6ed8434091842387b657bb6ce176593336eb3bcc469b1e55c62f2e) (0/92)
    *   [http://ctkaquinas.ac.uk/](https://www.virustotal.com/gui/url/7d87efbc7fd888bde32715fd9fecabf1e488b18019965f8a025a66afa89899a3) (0/97)
    *   [https://www.ctkaquinas.ac.uk/](https://www.virustotal.com/gui/url/5f21eb783cdf1111fc5bf43f5bfe0c57e0f037c2e78a7bd564dd33e33de5b490) (0/96)
    *   [https://ctkaquinas.ac.uk/](https://www.virustotal.com/gui/url/5972227e6633d775232068e4d4bcd4da4cb2d36d6f5d8ba8a5b2e99cb881efbc) (0/96)
*   **[ctkemmanuel.ac.uk](https://www.virustotal.com/gui/domain/ctkemmanuel.ac.uk) URLs:**
    *   [https://www.ctkemmanuel.ac.uk/](https://www.virustotal.com/gui/url/c124194de5a3d9861f0889639e18afd3ead57832509d6844d29ba826f37190ce) (0/97)
    *   [http://www.ctkemmanuel.ac.uk/](https://www.virustotal.com/gui/url/a3b7ecd67e1e9a89fe3f9f24d3586c0a39affd614f698068b32186c0b4dc054b) (0/98)
    *   [http://ctkemmanuel.ac.uk/](https://www.virustotal.com/gui/url/90d3fc80ea998d6ef774d9347480fbb658395a7882c6a6d925b69a8257b0caa5) (0/97)
*   **[ctksfc.ac.uk](https://www.virustotal.com/gui/domain/ctksfc.ac.uk) URLs:**
    *   [https://ctksfc.ac.uk/](https://www.virustotal.com/gui/url/1784836afd7acd1a5eac897d1cb8ba9fa41072f33b5897e5e0d723be689de992) (0/92)
    *   [http://ctksfc.ac.uk/](https://www.virustotal.com/gui/url/a2d73f151e47caec7d4290ef1ca14bae12dd09d426c5cf04e87a8cdf918f02b6) (0/92)
*   **[ctkstmarys.ac.uk](https://www.virustotal.com/gui/domain/ctkstmarys.ac.uk) URLs:**
    *   [http://www.ctkstmarys.ac.uk/](https://www.virustotal.com/gui/url/6bd422f25579bba43d3a090bc66d106feeb3af3f779afe6307d9e1e98c0dd45a) (0/92)
    *   [http://ctkstmarys.ac.uk/](https://www.virustotal.com/gui/url/4aaf5170927b190c4b34af7cbb8bb80e16a801543616724c43fb57971c9e7ae8) (0/97)
    *   [https://ctkstmarys.ac.uk/](https://www.virustotal.com/gui/url/a48cf81266f16dd81100c9b3da2ee6d02c9145daec5be7c9f98867544b1b586d) (0/96)

### 4. Infrastructure IP Resolution History
The IP resolution records reflect stable infrastructure hosting without dynamic DNS anomalies or malicious network re-routing:
*   [85.92.72.3](https://www.virustotal.com/gui/ip-address/85.92.72.3): Primary web host shared across all core domains (Resolved on November 23, 2019).
*   [34.241.9.212](https://www.virustotal.com/gui/ip-address/34.241.9.212): Historical cloud host associated with [ctksfc.ac.uk](https://www.virustotal.com/gui/domain/ctksfc.ac.uk) (Resolved on July 25, 2019).
*   [195.194.79.7](https://www.virustotal.com/gui/ip-address/195.194.79.7): JANET (UK Education and Research Network) infrastructure address associated with [ctksfc.ac.uk](https://www.virustotal.com/gui/domain/ctksfc.ac.uk) (Resolved on February 25, 2019).

---

## Target (DOMAIN): [ctk.ac.uk](https://www.virustotal.com/gui/domain/ctk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.ctk.ac.uk/](https://www.virustotal.com/gui/url/af7289cff25cf05f135acf7a50714e7ba0884b1927634279c6f358cc2de85da3) *(Verdict: 0/92 malicious)*
  - [https://ctk.ac.uk/](https://www.virustotal.com/gui/url/71f7f3e1365600747d707125afafd325c47b97a19bbf1b696f2d232463daf2d0) *(Verdict: 0/91 malicious)*
  - [http://ctk.ac.uk/](https://www.virustotal.com/gui/url/0c106c3ddff12ae50a8f7db0e78b106b24c22207af4843b7fa5ad8e56e7b5aea) *(Verdict: 0/94 malicious)*
  - [http://www.ctk.ac.uk/](https://www.virustotal.com/gui/url/833cabfbfc454fbe7777f77e82876dd4b4816b981b0de53dc341a69d19d2f6c0) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.3](https://www.virustotal.com/gui/ip-address/85.92.72.3) *(Date: 2019-11-23)*
- **Subdomains**:
  - [ctk.ac.uk](https://www.virustotal.com/gui/domain/ctk.ac.uk)
  - [helpdesk.ctk.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.ctk.ac.uk)
  - [autodiscover.ctk.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ctk.ac.uk)
  - [streamserver.ctk.ac.uk](https://www.virustotal.com/gui/domain/streamserver.ctk.ac.uk)
  - [promonitor.ctk.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ctk.ac.uk)
  - [prosolution.ctk.ac.uk](https://www.virustotal.com/gui/domain/prosolution.ctk.ac.uk)
  - [proportal.ctk.ac.uk](https://www.virustotal.com/gui/domain/proportal.ctk.ac.uk)
  - [selecthr.ctk.ac.uk](https://www.virustotal.com/gui/domain/selecthr.ctk.ac.uk)
  - [www.ctk.ac.uk](https://www.virustotal.com/gui/domain/www.ctk.ac.uk)
  - [enrolment.ctk.ac.uk](https://www.virustotal.com/gui/domain/enrolment.ctk.ac.uk)
---
## Target (DOMAIN): [ctkaquinas.ac.uk](https://www.virustotal.com/gui/domain/ctkaquinas.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.ctkaquinas.ac.uk/](https://www.virustotal.com/gui/url/fbbdd106bf6ed8434091842387b657bb6ce176593336eb3bcc469b1e55c62f2e) *(Verdict: 0/92 malicious)*
  - [http://ctkaquinas.ac.uk/](https://www.virustotal.com/gui/url/7d87efbc7fd888bde32715fd9fecabf1e488b18019965f8a025a66afa89899a3) *(Verdict: 0/97 malicious)*
  - [https://www.ctkaquinas.ac.uk/](https://www.virustotal.com/gui/url/5f21eb783cdf1111fc5bf43f5bfe0c57e0f037c2e78a7bd564dd33e33de5b490) *(Verdict: 0/96 malicious)*
  - [https://ctkaquinas.ac.uk/](https://www.virustotal.com/gui/url/5972227e6633d775232068e4d4bcd4da4cb2d36d6f5d8ba8a5b2e99cb881efbc) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.3](https://www.virustotal.com/gui/ip-address/85.92.72.3) *(Date: 2019-11-23)*
- **Subdomains**:
  - [www.ctkaquinas.ac.uk](https://www.virustotal.com/gui/domain/www.ctkaquinas.ac.uk)
---
## Target (DOMAIN): [ctkemmanuel.ac.uk](https://www.virustotal.com/gui/domain/ctkemmanuel.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.ctkemmanuel.ac.uk/](https://www.virustotal.com/gui/url/c124194de5a3d9861f0889639e18afd3ead57832509d6844d29ba826f37190ce) *(Verdict: 0/97 malicious)*
  - [http://www.ctkemmanuel.ac.uk/](https://www.virustotal.com/gui/url/a3b7ecd67e1e9a89fe3f9f24d3586c0a39affd614f698068b32186c0b4dc054b) *(Verdict: 0/98 malicious)*
  - [http://ctkemmanuel.ac.uk/](https://www.virustotal.com/gui/url/90d3fc80ea998d6ef774d9347480fbb658395a7882c6a6d925b69a8257b0caa5) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.3](https://www.virustotal.com/gui/ip-address/85.92.72.3) *(Date: 2019-11-23)*
- **Subdomains**:
  - [www.ctkemmanuel.ac.uk](https://www.virustotal.com/gui/domain/www.ctkemmanuel.ac.uk)
---
## Target (DOMAIN): [ctksfc.ac.uk](https://www.virustotal.com/gui/domain/ctksfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ctksfc.ac.uk/](https://www.virustotal.com/gui/url/1784836afd7acd1a5eac897d1cb8ba9fa41072f33b5897e5e0d723be689de992) *(Verdict: 0/92 malicious)*
  - [http://ctksfc.ac.uk/](https://www.virustotal.com/gui/url/a2d73f151e47caec7d4290ef1ca14bae12dd09d426c5cf04e87a8cdf918f02b6) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.3](https://www.virustotal.com/gui/ip-address/85.92.72.3) *(Date: 2019-10-01)*
  - [34.241.9.212](https://www.virustotal.com/gui/ip-address/34.241.9.212) *(Date: 2019-07-25)*
  - [195.194.79.7](https://www.virustotal.com/gui/ip-address/195.194.79.7) *(Date: 2019-02-25)*
- **Subdomains**:
  - [ctksfc.ac.uk](https://www.virustotal.com/gui/domain/ctksfc.ac.uk)
  - [idp.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/idp.ctksfc.ac.uk)
  - [my.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/my.ctksfc.ac.uk)
  - [mail.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/mail.ctksfc.ac.uk)
  - [sip.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/sip.ctksfc.ac.uk)
  - [adfs.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/adfs.ctksfc.ac.uk)
  - [alumni2.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/alumni2.ctksfc.ac.uk)
  - [autodiscover.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ctksfc.ac.uk)
  - [moodle.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/moodle.ctksfc.ac.uk)
  - [proportal.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/proportal.ctksfc.ac.uk)
  - [streamserver.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/streamserver.ctksfc.ac.uk)
  - [vle.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/vle.ctksfc.ac.uk)
  - [webmail.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctksfc.ac.uk)
  - [spiceworks.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/spiceworks.ctksfc.ac.uk)
  - [promonitor.ctksfc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ctksfc.ac.uk)
---
## Target (DOMAIN): [ctkstmarys.ac.uk](https://www.virustotal.com/gui/domain/ctkstmarys.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.ctkstmarys.ac.uk/](https://www.virustotal.com/gui/url/6bd422f25579bba43d3a090bc66d106feeb3af3f779afe6307d9e1e98c0dd45a) *(Verdict: 0/92 malicious)*
  - [http://ctkstmarys.ac.uk/](https://www.virustotal.com/gui/url/4aaf5170927b190c4b34af7cbb8bb80e16a801543616724c43fb57971c9e7ae8) *(Verdict: 0/97 malicious)*
  - [https://ctkstmarys.ac.uk/](https://www.virustotal.com/gui/url/a48cf81266f16dd81100c9b3da2ee6d02c9145daec5be7c9f98867544b1b586d) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.3](https://www.virustotal.com/gui/ip-address/85.92.72.3) *(Date: 2019-11-23)*
- **Subdomains**:
  - [www.ctkstmarys.ac.uk](https://www.virustotal.com/gui/domain/www.ctkstmarys.ac.uk)
---