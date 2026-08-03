# GTI Analysis Report
Generated on: 2026-07-31 12:55:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `bsmb.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Entity:** [bsmb.ac.uk](https://www.virustotal.com/gui/domain/bsmb.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the domain **[bsmb.ac.uk](https://www.virustotal.com/gui/domain/bsmb.ac.uk)**, associated with the British Society for Matrix Biology (a UK academic/learned society). The analysis evaluated associated infrastructure, hostnames, subdomains, IP resolution history, and hosted web resources using VirusTotal/GTI threat telemetry.

### Key Findings
* **Overall Assessment Verdict:** **UNDETECTED**
* **Aggregate Severity Level:** **NONE** (0/91 security vendors flagged the target domain as malicious).
* **Infrastructure Health:** All evaluated subdomains, web pages, and uploaded documents (including legitimate academic PDFs and media uploads) returned zero malicious detections across 80+ security vendor engines per resource.
* **Risk Context:** The domain presents no direct indicators of compromise (IOCs) or active malicious activity. However, operational exposure points—specifically publicly exposed webmail and cPanel administrative interfaces—require standard defense-in-depth controls to prevent credential harvesting or administrative unauthorized access.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal and GTI telemetry analysis:

* **Attributed Threat Actors:** No known Advanced Persistent Threat (APT) groups, threat actor syndicates, or financially motivated groups are currently linked to **[bsmb.ac.uk](https://www.virustotal.com/gui/domain/bsmb.ac.uk)** or its infrastructure.
* **Active Campaigns:** No active cyber espionage, malware distribution, phishing, or ransomware campaigns were identified utilizing this domain or its subdomains.
* **Exposure Vulnerability Analysis:** Although no active threat campaigns are recorded, administrative infrastructure endpoints such as **[cpanel.bsmb.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bsmb.ac.uk)** and mail services like **[mail.bsmb.ac.uk](https://www.virustotal.com/gui/domain/mail.bsmb.ac.uk)** represent high-value targets for opportunistic threat actors conducting automated brute-force attacks or credential stuffing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Access Control & Administrative Interface Protection (Priority: Medium)**
   * Restrict public access to cPanel management endpoints (**[cpanel.bsmb.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bsmb.ac.uk)**) using IP whitelisting or placing management consoles behind an enterprise Virtual Private Network (VPN).
   * Enforce Multi-Factor Authentication (MFA) across all email authentication portals (**[mail.bsmb.ac.uk](https://www.virustotal.com/gui/domain/mail.bsmb.ac.uk)**, **[autodiscover.bsmb.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bsmb.ac.uk)**).

2. **Continuous Monitoring & Infrastructure Security (Priority: Low)**
   * Audit legacy IP resolution associations—such as **[91.238.165.154](https://www.virustotal.com/gui/ip-address/91.238.165.154)**, **[212.67.221.8](https://www.virustotal.com/gui/ip-address/212.67.221.8)**, **[91.238.161.174](https://www.virustotal.com/gui/ip-address/91.238.161.174)**, **[79.170.44.110](https://www.virustotal.com/gui/ip-address/79.170.44.110)**, and **[109.123.97.195](https://www.virustotal.com/gui/ip-address/109.123.97.195)**—to ensure outdated hosting infrastructure records are removed from external DNS zone files.
   * Implement standard Web Application Firewall (WAF) rules to monitor upload directories (e.g., `/media/uploads/`) against unauthorized executable uploads.

### Draft Threat Hunting YARA Rule

Because no malicious binaries were present in the dataset, the following proactive YARA rule is provided to detect potential web shell uploads within public web server media directories:

```yara
rule Hunt_Suspicious_Webshell_PHP {
    meta:
        description = "Proactive threat hunting rule to detect generic web shell artifacts on web servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
    strings:
        $php_tag = "<?php" ascii
        $func_eval = "eval(base64_decode(" ascii
        $func_system = "system($_POST" ascii
        $func_passthru = "passthru(" ascii
        $func_exec = "shell_exec(" ascii
    condition:
        $php_tag at 0 and 1 of ($func_eval, $func_system, $func_passthru, $func_exec)
}
```

### Network Blocklist Candidates

* **Malicious Domains / IPs:** **None.** No domains or IP addresses in this dataset exhibit malicious behavior warranting automated firewall blocklisting.
* **Monitoring Candidates (Log Auditing Only):**
  * Target Domain: [bsmb.ac.uk](https://www.virustotal.com/gui/domain/bsmb.ac.uk)
  * Historical IPs for network log correlation:
    * [91.238.165.154](https://www.virustotal.com/gui/ip-address/91.238.165.154)
    * [212.67.221.8](https://www.virustotal.com/gui/ip-address/212.67.221.8)
    * [91.238.161.174](https://www.virustotal.com/gui/ip-address/91.238.161.174)
    * [79.170.44.110](https://www.virustotal.com/gui/ip-address/79.170.44.110)
    * [109.123.97.195](https://www.virustotal.com/gui/ip-address/109.123.97.195)

---

## IV. Key Threats Identified

A thorough breakdown of threats by severity category:

### Critical & High Severity Threats
* **None Identified.** No malicious file hashes, command-and-control (C2) servers, or exploit payloads were detected.

### Medium & Low Severity Threats
* **None Identified.** No unwanted applications, riskware, or suspicious redirectors were linked to the target infrastructure.

---

## V. Undetected / Benign Observations

The telemetry indicates that [bsmb.ac.uk](https://www.virustotal.com/gui/domain/bsmb.ac.uk) is an active academic website hosting legitimate content. All analyzed resources returned benign security verdicts across all reporting vendor engines.

### 1. Hostnames & Subdomains
The domain structure contains standard web hosting, mail management, and webmail services:
* Core Domain: [bsmb.ac.uk](https://www.virustotal.com/gui/domain/bsmb.ac.uk) *(Verdict: 0/91 malicious)*
* Web Server Alias: [www.bsmb.ac.uk](https://www.virustotal.com/gui/domain/www.bsmb.ac.uk)
* Administrative Console: [cpanel.bsmb.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bsmb.ac.uk)
* Mail Server Endpoint: [mail.bsmb.ac.uk](https://www.virustotal.com/gui/domain/mail.bsmb.ac.uk)
* Mail Autodiscovery Endpoint: [autodiscover.bsmb.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bsmb.ac.uk)
* Webmail/Calendar Sync Services: [cpcontacts.bsmb.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.bsmb.ac.uk) and [cpcalendars.bsmb.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.bsmb.ac.uk)

### 2. Evaluated URLs & Web Resources
All evaluated web paths reflect typical educational and organizational content:
* Main Landing Page: [https://bsmb.ac.uk/](https://www.virustotal.com/gui/url/8d0d6b5d11f06b0392fbe6f096dec9dc8e7818016d0e7f283fd113364bd708ff) *(Verdict: 0/97 malicious)*
* About Section: [https://bsmb.ac.uk/page/about-bsmb/](https://www.virustotal.com/gui/url/290c99974a09fc53ea69cde8b9e94a1b94ca62eeffcc6b43c62e8526b77302d0) *(Verdict: 0/96 malicious)*
* Academic Meetings Page: [https://bsmb.ac.uk/meetings/](https://www.virustotal.com/gui/url/ad2416d975c727d179c1b89583ea173b8285ae98ff08bce392b760f9efb05aed) *(Verdict: 0/95 malicious)*
* Articles & Reports Section: [https://bsmb.ac.uk/articles-reports/matrix-images/](https://www.virustotal.com/gui/url/b6f0b78ea77870143c1df81f9fd098cd554ebaf4180439ae323547605073b159) *(Verdict: 0/92 malicious)*
* Research Network Post: [https://bsmb.ac.uk/posts/2022/03/23/ecmage-interdisciplinary-research-network-interest-membership/](https://www.virustotal.com/gui/url/184205e9987d90a2f5cf185d28456c76f562f22492457571ea7e4ff02c6b0d03) *(Verdict: 0/89 malicious)*
* Grants & Bursaries Information: [https://bsmb.ac.uk/page/bursaries/](https://www.virustotal.com/gui/url/0f7db111209881340d5d1f1b5cb60cb526d4504cb21f065211d544e5c880d49d) *(Verdict: 0/88 malicious)*
* Academic Document (PDF): [https://bsmb.ac.uk/media/uploads/2018/09/26/dame-honor-b-fell-frs.pdf](https://www.virustotal.com/gui/url/2ea4dff36b678d65e5f1eba36f6d27302963ebc39cc37d87ade316066f1baf34) *(Verdict: 0/83 malicious)*
* URL Identifier Reference: [60b7ad9fca8339cfda8dcb1a1437c7d93e873455254474529cac045d77dca0d8](https://www.virustotal.com/gui/url/60b7ad9fca8339cfda8dcb1a1437c7d93e873455254474529cac045d77dca0d8) *(Verdict: Undetected)*

### Conclusion & Recommendation
The analyzed target domain [bsmb.ac.uk](https://www.virustotal.com/gui/domain/bsmb.ac.uk) poses no threat to enterprise environments at this time. Standard web monitoring and identity management controls remain sufficient to maintain security integrity.

---

## Target (DOMAIN): [bsmb.ac.uk](https://www.virustotal.com/gui/domain/bsmb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bsmb.ac.uk/](https://www.virustotal.com/gui/url/8d0d6b5d11f06b0392fbe6f096dec9dc8e7818016d0e7f283fd113364bd708ff) *(Verdict: 0/97 malicious)*
  - [https://bsmb.ac.uk/page/about-bsmb/](https://www.virustotal.com/gui/url/290c99974a09fc53ea69cde8b9e94a1b94ca62eeffcc6b43c62e8526b77302d0) *(Verdict: 0/96 malicious)*
  - [https://bsmb.ac.uk/meetings/](https://www.virustotal.com/gui/url/ad2416d975c727d179c1b89583ea173b8285ae98ff08bce392b760f9efb05aed) *(Verdict: 0/95 malicious)*
  - [https://bsmb.ac.uk/posts/2022/03/23/ecmage-interdisciplinary-research-network-interest-membership/](https://www.virustotal.com/gui/url/184205e9987d90a2f5cf185d28456c76f562f22492457571ea7e4ff02c6b0d03) *(Verdict: 0/89 malicious)*
  - [https://bsmb.ac.uk/page/bursaries/](https://www.virustotal.com/gui/url/0f7db111209881340d5d1f1b5cb60cb526d4504cb21f065211d544e5c880d49d) *(Verdict: 0/88 malicious)*
  - [60b7ad9fca8339cfda8dcb1a1437c7d93e873455254474529cac045d77dca0d8](https://www.virustotal.com/gui/url/60b7ad9fca8339cfda8dcb1a1437c7d93e873455254474529cac045d77dca0d8) *(Verdict: Undetected)*
  - [https://bsmb.ac.uk/articles-reports/matrix-images/](https://www.virustotal.com/gui/url/b6f0b78ea77870143c1df81f9fd098cd554ebaf4180439ae323547605073b159) *(Verdict: 0/92 malicious)*
  - [https://bsmb.ac.uk/media/uploads/2018/09/26/dame-honor-b-fell-frs.pdf](https://www.virustotal.com/gui/url/2ea4dff36b678d65e5f1eba36f6d27302963ebc39cc37d87ade316066f1baf34) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [91.238.165.154](https://www.virustotal.com/gui/ip-address/91.238.165.154) *(Date: 2019-12-04)*
  - [212.67.221.8](https://www.virustotal.com/gui/ip-address/212.67.221.8) *(Date: 2018-11-14)*
  - [91.238.161.174](https://www.virustotal.com/gui/ip-address/91.238.161.174) *(Date: 2018-10-28)*
  - [79.170.44.110](https://www.virustotal.com/gui/ip-address/79.170.44.110) *(Date: 2018-09-07)*
  - [109.123.97.195](https://www.virustotal.com/gui/ip-address/109.123.97.195) *(Date: 2015-08-07)*
- **Subdomains**:
  - [bsmb.ac.uk](https://www.virustotal.com/gui/domain/bsmb.ac.uk)
  - [cpcontacts.bsmb.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.bsmb.ac.uk)
  - [autodiscover.bsmb.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bsmb.ac.uk)
  - [cpanel.bsmb.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bsmb.ac.uk)
  - [mail.bsmb.ac.uk](https://www.virustotal.com/gui/domain/mail.bsmb.ac.uk)
  - [cpcalendars.bsmb.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.bsmb.ac.uk)
  - [www.bsmb.ac.uk](https://www.virustotal.com/gui/domain/www.bsmb.ac.uk)
---