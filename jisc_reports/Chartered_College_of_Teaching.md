# GTI Analysis Report
Generated on: 2026-07-31 12:57:31


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Infrastructure

**Report Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence (CTI) Analyst  
**Data Source**: VirusTotal / Google Threat Intelligence (GTI) Aggregated Analysis

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across four primary domain assets associated with UK educational and professional teaching bodies: [charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/charteredcollegeofteaching.ac.uk), [collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/collegeofteachers.ac.uk), [collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/collegeofteaching.ac.uk), and [cot.ac.uk](https://www.virustotal.com/gui/domain/cot.ac.uk). 

### Key Findings & Assessment
- **Overall Threat Level**: **LOW / NONE**. All evaluated root domains, associated subdomains, and communicating web URLs yielded a **0/91** or **0/93** vendor detection verdict across security engines. 
- **Infrastructure Consolidation**: All four primary domains resolve to a shared IP hosting block, specifically [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48), indicating centralized web hosting management (likely cPanel-managed web hosting).
- **Historical IP Footprint**: The domains demonstrate historical resolution pivots to IP addresses including [78.31.109.124](https://www.virustotal.com/gui/ip-address/78.31.109.124), [192.185.93.5](https://www.virustotal.com/gui/ip-address/192.185.93.5), [192.185.93.68](https://www.virustotal.com/gui/ip-address/192.185.93.68), and [192.185.14.211](https://www.virustotal.com/gui/ip-address/192.185.14.211).
- **Attack Surface Exposure**: Standard webmail and management subdomains (e.g., `cpanel.*`, `webmail.*`, `webdisk.*`, `autodiscover.*`) are present across all domains. While currently non-malicious, these default endpoints represent potential operational surface areas for credential harvesting and brute-force attacks if unmonitored.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the current telemetry provided by VirusTotal/GTI, **no specific Advanced Persistent Threat (APT) groups, known threat actors, or active cybercrime syndicates** have been linked to these targets or their supporting network infrastructure. 

### Campaign Analysis
- **Active Campaigns**: **None Detected**. The telemetry indicates no ongoing malware distribution, command-and-control (C2) operations, or phishing campaigns leveraging these specific domains or IP endpoints.
- **Contextual Risk Analysis**: Educational (`.ac.uk`) institutions are historically targeted for domain spoofing, typosquatting, and credential harvesting campaigns targeting academic staff. Because these domains host standardized cPanel/webmail services, monitoring for external brand impersonation or domain hijacking campaigns remains a proactive necessity.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Reduce External Attack Surface**: Disable public access to unnecessary default administrative subdomains such as `cpanel.*`, `webdisk.*`, and `cpcontacts.*` if not actively required, or restrict access via IP whitelisting and Multi-Factor Authentication (MFA).
2. **Implement DMARC / SPF / DKIM**: Ensure strict SPF records and DMARC enforcement policies (`p=reject`) are configured across all four domains ([charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/charteredcollegeofteaching.ac.uk), [collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/collegeofteachers.ac.uk), [collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/collegeofteaching.ac.uk), and [cot.ac.uk](https://www.virustotal.com/gui/domain/cot.ac.uk)) to prevent email spoofing campaigns.
3. **Continuous Domain and Infrastructure Monitoring**: Monitor DNS resolution changes away from known host IPs like [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48) to detect unauthorized DNS hijacking or unauthorized hosting shifts.

### Network Monitoring & Blocklist Candidates
Although these infrastructure components are currently clean, security operations centers (SOC) should track these IP addresses and domain assets within SIEM environment monitoring lists:

*   **Host IP Addresses for Telemetry Tracking**:
    *   [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48)
    *   [78.31.109.124](https://www.virustotal.com/gui/ip-address/78.31.109.124)
    *   [192.185.93.5](https://www.virustotal.com/gui/ip-address/192.185.93.5)
    *   [192.185.93.68](https://www.virustotal.com/gui/ip-address/192.185.93.68)
    *   [192.185.14.211](https://www.virustotal.com/gui/ip-address/192.185.14.211)

*   **Monitored Core Domain Assets**:
    *   [charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/charteredcollegeofteaching.ac.uk)
    *   [collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/collegeofteachers.ac.uk)
    *   [collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/collegeofteaching.ac.uk)
    *   [cot.ac.uk](https://www.virustotal.com/gui/domain/cot.ac.uk)

### Proactive Detection Rules (YARA)

To proactively detect phishing pages, domain impersonation artifacts, or unauthorized site scraping targeting these academic organizations, deploy the following YARA rules:

```yara
rule ThreatIntel_Educational_Phishing_Impersonation {
    meta:
        description = "Detects phishing templates and credential harvesters targeting Chartered College of Teaching domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI-Analysis-2026-07-31"
    strings:
        $domain1 = "charteredcollegeofteaching.ac.uk" ascii wide nocase
        $domain2 = "collegeofteachers.ac.uk" ascii wide nocase
        $domain3 = "collegeofteaching.ac.uk" ascii wide nocase
        $domain4 = "cot.ac.uk" ascii wide nocase

        $login_kw1 = "type=\"password\"" ascii wide nocase
        $login_kw2 = "cpanel_login" ascii wide nocase
        $login_kw3 = "webmail login" ascii wide nocase
    condition:
        any of ($domain*) and 1 of ($login_kw*)
}
```

```yara
rule ThreatIntel_Suspicious_Academic_Webmail_Form {
    meta:
        description = "Detects generic cPanel or webmail login harvesting forms referencing target academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $path1 = "/webmail/" ascii wide nocase
        $path2 = "/cpanel/" ascii wide nocase
        $path3 = "autodiscover.xml" ascii wide nocase

        $target_brand1 = "Chartered College of Teaching" ascii wide nocase
        $target_brand2 = "College of Teachers" ascii wide nocase
    condition:
        1 of ($path*) and 1 of ($target_brand*)
}
```

---

## IV. Key Threats Identified

The threat intelligence dataset was parsed for malicious indicators across Critical, High, Medium, and Low severity tiers.

| Severity Tier | Identified Threats | Assessment & Findings |
| :--- | :--- | :--- |
| **CRITICAL** | None Identified | Zero active malicious payloads, ransomware, or C2 operational components detected. |
| **HIGH** | None Identified | Zero active phishing links or flagged threat actor infrastructures identified across 90+ security engines. |
| **MEDIUM** | None Identified | No malicious redirects or drive-by download vectors detected. |
| **LOW / INFORMATIONAL** | Exposed Administrative Subdomains | Presence of public-facing `cpanel.*`, `webmail.*`, `webdisk.*`, and `ftp.*` endpoints across all four domains. While benign, these represent potential surface areas for password-spraying attacks. |

---

## V. Undetected/Benign Observations

All assets analyzed in this telemetry cycle were confirmed as **UNDETECTED** and non-malicious by VirusTotal/GTI vendor consensus. Below is the detailed inventory of verified domain targets, URLs, subdomains, and associated IP infrastructure:

### 1. [charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/charteredcollegeofteaching.ac.uk)
- **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
- **IP Resolutions**: [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48) *(Historical: 2019-11-20)*
- **Associated Subdomains**:
  - [cpcalendars.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.charteredcollegeofteaching.ac.uk)
  - [cpanel.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/cpanel.charteredcollegeofteaching.ac.uk)
  - [mail.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/mail.charteredcollegeofteaching.ac.uk)
  - [webmail.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/webmail.charteredcollegeofteaching.ac.uk)
  - [www.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/www.charteredcollegeofteaching.ac.uk)
  - [webdisk.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/webdisk.charteredcollegeofteaching.ac.uk)

### 2. [collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/collegeofteachers.ac.uk)
- **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
- **Associated URLs**:
  - [https://collegeofteachers.ac.uk/](https://www.virustotal.com/gui/url/db309e60483025286947a1c74ceb6ec9a203d61f855b314c8fdb91e3264a2649) *(0/93 Malicious)*
  - [http://collegeofteachers.ac.uk/](https://www.virustotal.com/gui/url/deda8f07d6f51613d193d49ef55541acb27b8b2a0ffaffb33b76b18f31df8b00) *(0/93 Malicious)*
- **IP Resolutions**:
  - [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48) *(Historical: 2023-10-11)*
  - [78.31.109.124](https://www.virustotal.com/gui/ip-address/78.31.109.124) *(Historical: 2019-11-20)*
- **Associated Subdomains**:
  - [collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/collegeofteachers.ac.uk)
  - [ftp.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/ftp.collegeofteachers.ac.uk)
  - [cpcontacts.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.collegeofteachers.ac.uk)
  - [cpcalendars.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.collegeofteachers.ac.uk)
  - [webdisk.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/webdisk.collegeofteachers.ac.uk)
  - [webmail.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/webmail.collegeofteachers.ac.uk)
  - [mail.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/mail.collegeofteachers.ac.uk)
  - [autodiscover.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.collegeofteachers.ac.uk)
  - [cpanel.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegeofteachers.ac.uk)
  - [www.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/www.collegeofteachers.ac.uk)

### 3. [collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/collegeofteaching.ac.uk)
- **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
- **IP Resolutions**:
  - [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48) *(Historical: 2023-07-11)*
  - [192.185.93.5](https://www.virustotal.com/gui/ip-address/192.185.93.5) *(Historical: 2019-11-20)*
- **Associated Subdomains**:
  - [cpcalendars.collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.collegeofteaching.ac.uk)
  - [webdisk.collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/webdisk.collegeofteaching.ac.uk)
  - [cpanel.collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegeofteaching.ac.uk)
  - [www.collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/www.collegeofteaching.ac.uk)
  - [webmail.collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/webmail.collegeofteaching.ac.uk)

### 4. [cot.ac.uk](https://www.virustotal.com/gui/domain/cot.ac.uk)
- **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED | Severity: NONE)
- **Associated URLs**:
  - [https://www.cot.ac.uk/](https://www.virustotal.com/gui/url/ccdd8b892f88db469b7eb1c10a398f3069214c66bca30b4e4387da6aa4646f73) *(0/93 Malicious)*
- **IP Resolutions**:
  - [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48) *(Historical: 2023-07-11)*
  - [192.185.93.68](https://www.virustotal.com/gui/ip-address/192.185.93.68) *(Historical: 2019-12-05)*
  - [192.185.14.211](https://www.virustotal.com/gui/ip-address/192.185.14.211) *(Historical: 2015-08-07)*
- **Associated Subdomains**:
  - [ftp.cot.ac.uk](https://www.virustotal.com/gui/domain/ftp.cot.ac.uk)
  - [cpcalendars.cot.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.cot.ac.uk)
  - [cpcontacts.cot.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.cot.ac.uk)
  - [www.cot.ac.uk](https://www.virustotal.com/gui/domain/www.cot.ac.uk)
  - [mail.cot.ac.uk](https://www.virustotal.com/gui/domain/mail.cot.ac.uk)
  - [webmail.cot.ac.uk](https://www.virustotal.com/gui/domain/webmail.cot.ac.uk)
  - [cpanel.cot.ac.uk](https://www.virustotal.com/gui/domain/cpanel.cot.ac.uk)
  - [autodiscover.cot.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cot.ac.uk)
  - [webdisk.cot.ac.uk](https://www.virustotal.com/gui/domain/webdisk.cot.ac.uk)

---

## Target (DOMAIN): [charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/charteredcollegeofteaching.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48) *(Date: 2019-11-20)*
- **Subdomains**:
  - [cpcalendars.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.charteredcollegeofteaching.ac.uk)
  - [cpanel.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/cpanel.charteredcollegeofteaching.ac.uk)
  - [mail.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/mail.charteredcollegeofteaching.ac.uk)
  - [webmail.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/webmail.charteredcollegeofteaching.ac.uk)
  - [www.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/www.charteredcollegeofteaching.ac.uk)
  - [webdisk.charteredcollegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/webdisk.charteredcollegeofteaching.ac.uk)
---
## Target (DOMAIN): [collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/collegeofteachers.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://collegeofteachers.ac.uk/](https://www.virustotal.com/gui/url/db309e60483025286947a1c74ceb6ec9a203d61f855b314c8fdb91e3264a2649) *(Verdict: 0/93 malicious)*
  - [http://collegeofteachers.ac.uk/](https://www.virustotal.com/gui/url/deda8f07d6f51613d193d49ef55541acb27b8b2a0ffaffb33b76b18f31df8b00) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48) *(Date: 2023-10-11)*
  - [78.31.109.124](https://www.virustotal.com/gui/ip-address/78.31.109.124) *(Date: 2019-11-20)*
- **Subdomains**:
  - [collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/collegeofteachers.ac.uk)
  - [ftp.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/ftp.collegeofteachers.ac.uk)
  - [cpcontacts.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.collegeofteachers.ac.uk)
  - [cpcalendars.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.collegeofteachers.ac.uk)
  - [webdisk.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/webdisk.collegeofteachers.ac.uk)
  - [webmail.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/webmail.collegeofteachers.ac.uk)
  - [mail.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/mail.collegeofteachers.ac.uk)
  - [autodiscover.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.collegeofteachers.ac.uk)
  - [cpanel.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegeofteachers.ac.uk)
  - [www.collegeofteachers.ac.uk](https://www.virustotal.com/gui/domain/www.collegeofteachers.ac.uk)
---
## Target (DOMAIN): [collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/collegeofteaching.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48) *(Date: 2023-07-11)*
  - [192.185.93.5](https://www.virustotal.com/gui/ip-address/192.185.93.5) *(Date: 2019-11-20)*
- **Subdomains**:
  - [cpcalendars.collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.collegeofteaching.ac.uk)
  - [webdisk.collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/webdisk.collegeofteaching.ac.uk)
  - [cpanel.collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegeofteaching.ac.uk)
  - [www.collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/www.collegeofteaching.ac.uk)
  - [webmail.collegeofteaching.ac.uk](https://www.virustotal.com/gui/domain/webmail.collegeofteaching.ac.uk)
---
## Target (DOMAIN): [cot.ac.uk](https://www.virustotal.com/gui/domain/cot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.cot.ac.uk/](https://www.virustotal.com/gui/url/ccdd8b892f88db469b7eb1c10a398f3069214c66bca30b4e4387da6aa4646f73) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [192.185.93.48](https://www.virustotal.com/gui/ip-address/192.185.93.48) *(Date: 2023-07-11)*
  - [192.185.93.68](https://www.virustotal.com/gui/ip-address/192.185.93.68) *(Date: 2019-12-05)*
  - [192.185.14.211](https://www.virustotal.com/gui/ip-address/192.185.14.211) *(Date: 2015-08-07)*
- **Subdomains**:
  - [ftp.cot.ac.uk](https://www.virustotal.com/gui/domain/ftp.cot.ac.uk)
  - [cpcalendars.cot.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.cot.ac.uk)
  - [cpcontacts.cot.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.cot.ac.uk)
  - [www.cot.ac.uk](https://www.virustotal.com/gui/domain/www.cot.ac.uk)
  - [mail.cot.ac.uk](https://www.virustotal.com/gui/domain/mail.cot.ac.uk)
  - [webmail.cot.ac.uk](https://www.virustotal.com/gui/domain/webmail.cot.ac.uk)
  - [cpanel.cot.ac.uk](https://www.virustotal.com/gui/domain/cpanel.cot.ac.uk)
  - [autodiscover.cot.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cot.ac.uk)
  - [webdisk.cot.ac.uk](https://www.virustotal.com/gui/domain/webdisk.cot.ac.uk)
---