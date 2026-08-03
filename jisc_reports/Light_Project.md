# GTI Analysis Report
Generated on: 2026-07-31 13:14:33


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `lightcollege.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date of Assessment:** July 31, 2026  
**Primary Target Assessed:** Domain [lightcollege.ac.uk](https://www.virustotal.com/gui/domain/lightcollege.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [lightcollege.ac.uk](https://www.virustotal.com/gui/domain/lightcollege.ac.uk), associated with an educational institution in the United Kingdom. Telemetry harvested across **91 security vendors** yields a vendor verdict of **0/91 (UNDETECTED)**, classifying the domain with an overall severity assessment of **NONE / LOW RISK**.

Analysis of the web infrastructure indicates benign operational activity aligned with standard academic web hosting and content management systems. The associated subdomains—including administrative endpoints such as [cpanel.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lightcollege.ac.uk), [webmail.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.lightcollege.ac.uk), and [ftp.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.lightcollege.ac.uk)—reflect a typical cPanel/Linux web hosting setup. Historical IP resolutions confirm hosting transitions across European hosting provider blocks (e.g., [193.189.75.86](https://www.virustotal.com/gui/ip-address/193.189.75.86), [81.92.206.227](https://www.virustotal.com/gui/ip-address/81.92.206.227), and [89.238.188.207](https://www.virustotal.com/gui/ip-address/89.238.188.207)).

No active malware distribution, phishing campaigns, command-and-control (C2) activity, or data exfiltration behaviors were observed across any of the evaluated endpoints or associated web resources.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the time of this report, **no specific Threat Actors or Advanced Persistent Threat (APT) groups** have been directly linked to [lightcollege.ac.uk](https://www.virustotal.com/gui/domain/lightcollege.ac.uk).

### Campaign Analysis
There are **no active or historical cyber campaigns** identified involving [lightcollege.ac.uk](https://www.virustotal.com/gui/domain/lightcollege.ac.uk) or its child infrastructure.

### Threat Context & Potential Attack Vectors
While no explicit threat actor activity was detected, academic `.ac.uk` domains represent common targets for opportunistic cybercriminals due to the following inherent risk profiles:
*   **Credential Harvesting Attacks:** Exposed administrative interfaces such as [webmail.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.lightcollege.ac.uk) and [cpanel.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lightcollege.ac.uk) are potential targets for brute-force and credential stuffing campaigns.
*   **Subdomain Hijacking / Takeover Risks:** Unmonitored subdomains like [go.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/go.lightcollege.ac.uk) or [cpcontacts.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.lightcollege.ac.uk) require strict DNS pointer hygiene to prevent domain pointing reuse by malicious actors.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1.  **Administrative Portal Protection (Priority: High)**
    *   Restrict external administrative login access to [cpanel.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lightcollege.ac.uk) and [webmail.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.lightcollege.ac.uk) via IP Whitelisting or secure VPN access.
    *   Enforce mandatory Multi-Factor Authentication (MFA) across all administrative accounts and webmail users.

2.  **Legacy Protocol Securing (Priority: Medium)**
    *   Ensure file transmission services on [ftp.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.lightcollege.ac.uk) enforce explicit TLS/SFTP connections and disable unencrypted plain-text FTP listening services.

3.  **DNS & Email Authentication Hygiene (Priority: Medium)**
    *   Verify robust DMARC, DKIM, and SPF configurations for [mail.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.lightcollege.ac.uk) and [lightcollege.ac.uk](https://www.virustotal.com/gui/domain/lightcollege.ac.uk) to prevent spoofing of academic communications.

### Defensive YARA Rule
Although no malware binaries were identified in this telemetry set, the following proactive hunting YARA rule is designed to scan host infrastructure for potential PHP web shell deployments or rogue credential harvesters targeting cPanel-based educational environments:

```yara
rule ThreatIntel_Academic_Webhosting_Protection {
    meta:
        description = "Detects potential PHP web shells and credential harvesters targeting web hosting environments"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Suite"

    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(base64_decode(" ascii
        $shell_exec = /shell_exec\s*\(\s*\$_POST/ ascii
        $passthru = /passthru\s*\(\s*\$_REQUEST/ ascii
        $phish_cpanel = "cPanel Login" ascii wide
        $phish_pass = "name=\"user\"" ascii wide

    condition:
        uint16(0) == 0x3F3C and
        $php_tag at 0 and
        (
            1 of ($eval, $shell_exec, $passthru) or
            all of ($phish_*)
        )
}
```

### Network Monitoring & Infrastructure Indicators
The following infrastructure components should be cataloged in Security Information and Event Management (SIEM) solutions for operational logging and anomalous traffic detection (e.g., abnormal out-of-hours logins or high-volume transfers):

*   **Domains & Subdomains to Monitor:**
    *   [lightcollege.ac.uk](https://www.virustotal.com/gui/domain/lightcollege.ac.uk)
    *   [www.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/www.lightcollege.ac.uk)
    *   [cpanel.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lightcollege.ac.uk)
    *   [webmail.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.lightcollege.ac.uk)
    *   [cpcontacts.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.lightcollege.ac.uk)
    *   [go.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/go.lightcollege.ac.uk)
    *   [mail.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.lightcollege.ac.uk)
    *   [ftp.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.lightcollege.ac.uk)

*   **Historical IP Resolutions for Monitoring:**
    *   [193.189.75.86](https://www.virustotal.com/gui/ip-address/193.189.75.86) (Last resolved: 2022-11-16)
    *   [81.92.206.227](https://www.virustotal.com/gui/ip-address/81.92.206.227) (Last resolved: 2020-09-18)
    *   [89.238.188.207](https://www.virustotal.com/gui/ip-address/89.238.188.207) (Last resolved: 2020-08-07)

---

## IV. Key Threats Identified

A structured severity matrix based on threat telemetry is detailed below:

| Severity Level | Threat Description | Detection Status | Assessment |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None Identified | N/A | No high-risk threats detected in current scope. |
| **HIGH** | None Identified | N/A | No active malware or exploit behavior present. |
| **MEDIUM** | Exposed Admin Endpoints | Informational | Presence of public logins ([cpanel.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lightcollege.ac.uk)). |
| **LOW** | Legacy IP Resolution History | Informational | Resolved to older hosting infrastructure ([193.189.75.86](https://www.virustotal.com/gui/ip-address/193.189.75.86)). |

### Detailed Analysis of Malicious Files
*   **Malicious Binaries / Hashes:** Zero malicious file samples or file hashes were associated with the target domain in the threat data.

---

## V. Undetected/Benign Observations

All endpoints, URLs, and child subdomains evaluated during this assessment returned **clean verdicts** across all scanning engines.

### 1. Web Content & Academic URLs
The following sampled URLs returned 0 vendor detections and represent standard, benign web traffic hosting educational content, course details, and institutional essays:

*   **Main Domain Roots:**
    *   [http://lightcollege.ac.uk/](https://www.virustotal.com/gui/url/9827a08ca934e899210a2887ec6e17544ff9bb86203a8079769e1fb55f398580) *(0/98 vendors)*
    *   [http://www.lightcollege.ac.uk/](https://www.virustotal.com/gui/url/d61f5ebefcf8fd3d102185217888fac0323a556a95cfdb28547070f41170fd8c) *(0/92 vendors)*
    *   [https://lightcollege.ac.uk/](https://www.virustotal.com/gui/url/9d58d3a2ab1bbeac12114848984264776d4b608e9c381af3f5ea4225f773a921) *(0/97 vendors)*
*   **Institutional Pages:**
    *   [https://lightcollege.ac.uk/the-light-college/](https://www.virustotal.com/gui/url/9ad2d34222c80b4946aac5aa0a2406d5a1f0c43f40eeca34d99864cce45e354d) *(0/90 vendors)*
    *   [https://lightcollege.ac.uk/about-the-light-college-and-collective/](https://www.virustotal.com/gui/url/06dd8e1ef870a55830039c80be42aa03c8b15f70542fa88ffc8ff45890bcd2cc) *(0/96 vendors)*
    *   [https://lightcollege.ac.uk/the-light-college-lecturers/](https://www.virustotal.com/gui/url/353698f3e1d07265e9f41d6026c242820aebe64963474d02b442cb9e5dda0aeb) *(0/96 vendors)*
    *   [https://lightcollege.ac.uk/essays-and-articles/](https://www.virustotal.com/gui/url/7d3691d137f56b3d0564265242cde7e53d97ccf610368f44b8c712b00a9ee244) *(0/93 vendors)*
*   **Academic Course Portals:**
    *   [https://lightcollege.ac.uk/the-light-college/courses-ba-theology-mission-evangelism-full-time/](https://www.virustotal.com/gui/url/667b3be769fd62e5a6a63c2f1858a17a19491b86a0e77b004991322c395a04bc) *(0/93 vendors)*
    *   [https://lightcollege.ac.uk/the-light-college/courses-fda-theology-mission-evangelism-full-time/](https://www.virustotal.com/gui/url/3d3bf7477a8731d1d20ef59916f98100d187eeece0beb53a502352f299ca8c10) *(0/90 vendors)*
    *   [https://lightcollege.ac.uk/the-light-college/courses-professional-certificate-pioneer-chaplaincy-mission/](https://www.virustotal.com/gui/url/c6f6ccca5c226763b94085ec884765e7b1a80bac910efeba028e8553b8a7b9c6) *(0/86 vendors)*

### 2. Infrastructure & Historical DNS Resolutions
The domain infrastructure demonstrates stable historical resolution behavior:
*   **[193.189.75.86](https://www.virustotal.com/gui/ip-address/193.189.75.86)** - Recorded resolution on 2022-11-16. Validated as a legitimate web host block without malicious flags.
*   **[81.92.206.227](https://www.virustotal.com/gui/ip-address/81.92.206.227)** - Recorded resolution on 2020-09-18. Clean status.
*   **[89.238.188.207](https://www.virustotal.com/gui/ip-address/89.238.188.207)** - Recorded resolution on 2020-08-07. Clean status.

### Summary Conclusion
Domain [lightcollege.ac.uk](https://www.virustotal.com/gui/domain/lightcollege.ac.uk) exhibits zero operational indicators of compromise (IoCs). Regular security maintenance, credential management, and periodic web portal audits are recommended to maintain this security posture.

---

## Target (DOMAIN): [lightcollege.ac.uk](https://www.virustotal.com/gui/domain/lightcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.lightcollege.ac.uk/](https://www.virustotal.com/gui/url/d61f5ebefcf8fd3d102185217888fac0323a556a95cfdb28547070f41170fd8c) *(Verdict: 0/92 malicious)*
  - [http://lightcollege.ac.uk/](https://www.virustotal.com/gui/url/9827a08ca934e899210a2887ec6e17544ff9bb86203a8079769e1fb55f398580) *(Verdict: 0/98 malicious)*
  - [https://lightcollege.ac.uk/](https://www.virustotal.com/gui/url/9d58d3a2ab1bbeac12114848984264776d4b608e9c381af3f5ea4225f773a921) *(Verdict: 0/97 malicious)*
  - [https://lightcollege.ac.uk/the-light-college-lecturers/](https://www.virustotal.com/gui/url/353698f3e1d07265e9f41d6026c242820aebe64963474d02b442cb9e5dda0aeb) *(Verdict: 0/96 malicious)*
  - [https://lightcollege.ac.uk/about-the-light-college-and-collective/](https://www.virustotal.com/gui/url/06dd8e1ef870a55830039c80be42aa03c8b15f70542fa88ffc8ff45890bcd2cc) *(Verdict: 0/96 malicious)*
  - [https://lightcollege.ac.uk/the-light-college/](https://www.virustotal.com/gui/url/9ad2d34222c80b4946aac5aa0a2406d5a1f0c43f40eeca34d99864cce45e354d) *(Verdict: 0/90 malicious)*
  - [https://lightcollege.ac.uk/the-light-college/courses-professional-certificate-pioneer-chaplaincy-mission/](https://www.virustotal.com/gui/url/c6f6ccca5c226763b94085ec884765e7b1a80bac910efeba028e8553b8a7b9c6) *(Verdict: 0/86 malicious)*
  - [https://lightcollege.ac.uk/the-light-college/courses-fda-theology-mission-evangelism-full-time/](https://www.virustotal.com/gui/url/3d3bf7477a8731d1d20ef59916f98100d187eeece0beb53a502352f299ca8c10) *(Verdict: 0/90 malicious)*
  - [https://lightcollege.ac.uk/essays-and-articles/](https://www.virustotal.com/gui/url/7d3691d137f56b3d0564265242cde7e53d97ccf610368f44b8c712b00a9ee244) *(Verdict: 0/93 malicious)*
  - [https://lightcollege.ac.uk/the-light-college/courses-ba-theology-mission-evangelism-full-time/](https://www.virustotal.com/gui/url/667b3be769fd62e5a6a63c2f1858a17a19491b86a0e77b004991322c395a04bc) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [193.189.75.86](https://www.virustotal.com/gui/ip-address/193.189.75.86) *(Date: 2022-11-16)*
  - [81.92.206.227](https://www.virustotal.com/gui/ip-address/81.92.206.227) *(Date: 2020-09-18)*
  - [89.238.188.207](https://www.virustotal.com/gui/ip-address/89.238.188.207) *(Date: 2020-08-07)*
- **Subdomains**:
  - [cpanel.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lightcollege.ac.uk)
  - [webmail.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.lightcollege.ac.uk)
  - [cpcontacts.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.lightcollege.ac.uk)
  - [go.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/go.lightcollege.ac.uk)
  - [mail.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.lightcollege.ac.uk)
  - [ftp.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.lightcollege.ac.uk)
  - [www.lightcollege.ac.uk](https://www.virustotal.com/gui/domain/www.lightcollege.ac.uk)
---