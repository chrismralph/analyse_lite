# GTI Analysis Report
Generated on: 2026-07-31 13:34:09


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `sapc.ac.uk`

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Subject:** [sapc.ac.uk](https://www.virustotal.com/gui/domain/sapc.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the domain [sapc.ac.uk](https://www.virustotal.com/gui/domain/sapc.ac.uk) using aggregated Global Threat Intelligence (GTI) and VirusTotal telemetry. [sapc.ac.uk](https://www.virustotal.com/gui/domain/sapc.ac.uk) serves as the primary portal for the Society for Academic Primary Care, hosting academic profiles, primary care research data, and annual conference proceedings.

**Key Assessment Verdict:** **UNDETECTED**  
**Overall Threat Severity:** **NONE**  
**Security Vendor Consensus:** **0/91 Security Vendors** flagged the target domain as malicious.

The analysis evaluated associated web endpoints, historic domain-to-IP resolutions, and subdomains. Out of 15 evaluated associated URL resource paths, zero security engines detected malicious content or malicious redirect behavior. Although no immediate malicious activity or compromise indicators were uncovered, exposure analysis highlights typical infrastructure hygiene risks associated with publicly discoverable development and administrative control subdomains (e.g., cPanel, Webmail, Staging, and Dev instances). 

---

## II. Threat Actors and Campaigns

Based on current dataset telemetry, **no active Threat Actors or structured Campaigns** are associated with [sapc.ac.uk](https://www.virustotal.com/gui/domain/sapc.ac.uk) or its resolved IP assets.

### Analytical Breakdown:
* **Attribution:** No overlapping Indicators of Compromise (IoCs), command-and-control (C2) infrastructure patterns, or specific Threat Group TTPs (Tactics, Techniques, and Procedures) were observed.
* **Targeting Context:** Academic and primary care research institutions are historically targeted by opportunistic phishing attacks, credential harvesting, and web application exploitation. However, there is currently no evidence indicating targeting by advanced persistent threats (APTs) or ransomware syndicates against this specific domain footprint.

---

## III. Actionable Summary

To maintain a robust security posture and prevent future operational risks on [sapc.ac.uk](https://www.virustotal.com/gui/domain/sapc.ac.uk), security administrators should implement the following prioritized remediation and proactive defensive measures.

### Prioritized Remediation & Attack Surface Hardening

1. **Restrict & Obfuscate Administrative Interfaces:**
   * Restrict public internet access to administrative subdomains like [cpanel.sapc.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sapc.ac.uk), [webmail.sapc.ac.uk](https://www.virustotal.com/gui/domain/webmail.sapc.ac.uk), [cpcalendars.sapc.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sapc.ac.uk), and [cpcontacts.sapc.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.sapc.ac.uk). Access should be limited via IP Whitelisting or an enterprise VPN.
2. **Decommission/Isolate Non-Production Subdomains:**
   * Subdomains such as [dev.sapc.ac.uk](https://www.virustotal.com/gui/domain/dev.sapc.ac.uk) and [staging.sapc.ac.uk](https://www.virustotal.com/gui/domain/staging.sapc.ac.uk) must be isolated behind strict HTTP Basic Authentication or internal-only networks to prevent pre-production code exposure or indexing by search engines.
3. **Secure File Transfer Protocols:**
   * Enforce secure authentication, enforce SFTP over legacy FTP on [ftp.sapc.ac.uk](https://www.virustotal.com/gui/domain/ftp.sapc.ac.uk), and restrict [webdisk.sapc.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sapc.ac.uk) endpoints.
4. **Implement Robust Email Security Policies:**
   * Ensure SPF, DKIM, and strict DMARC (`p=reject`) policies are enforced for domains associated with mail traffic such as [mail.sapc.ac.uk](https://www.virustotal.com/gui/domain/mail.sapc.ac.uk) and [autodiscover.sapc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sapc.ac.uk).

---

### Proactive Threat Hunting YARA Rule Syntax

Since no active malicious files were observed within this dataset, the following generic threat-hunting YARA rule is designed for proactive deployment on hosts under [production.sapc.ac.uk](https://www.virustotal.com/gui/domain/production.sapc.ac.uk) to detect webshells or unauthenticated remote code execution (RCE) attempts often targeting web-facing cPanel host infrastructures.

```yara
rule WebShell_Generic_PHP_Execution {
    meta:
        description = "Proactive detection for common PHP webshell backdoors on web server infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        target_domain = "sapc.ac.uk"
    strings:
        $php_tag = "<?php" ascii wide
        $eval1 = "eval(base64_decode(" ascii wide
        $eval2 = "eval(gzinflate(" ascii wide
        $exec1 = "system($_POST[" ascii wide
        $exec2 = "passthru($_GET[" ascii wide
        $exec3 = "shell_exec(" ascii wide
        $exec4 = "proc_open(" ascii wide
    condition:
        $php_tag at 0 and any of ($eval*) or 2 of ($exec*)
}
```

---

### Network Blocklist Candidates

Because all telemetry indicates benign activity, **no immediate IP or domain blocklisting is recommended** against legitimate organizational endpoints. Blocking these assets could cause service disruption for legitimate users. However, security teams should continuously monitor these infrastructure IP addresses in outbound firewall/proxy logs:

* `85.118.233.239` (Current active resolution for [85.118.233.239](https://www.virustotal.com/gui/ip-address/85.118.233.239))
* `85.118.233.228` (Historical resolution [85.118.233.228](https://www.virustotal.com/gui/ip-address/85.118.233.228))
* `85.118.237.117` (Historical resolution [85.118.237.117](https://www.virustotal.com/gui/ip-address/85.118.237.117))

---

## IV. Key Threats Identified

Threat evaluation of all assets reveals zero critical or high-severity threat vectors. Assets are categorized below according to risk level:

### Critical / High Severity
* *No threats identified in this category.*

### Medium / Low Severity (Attack Surface Exposure)
* **Administrative Interfaces:**
  * Subdomains [cpanel.sapc.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sapc.ac.uk) and [webmail.sapc.ac.uk](https://www.virustotal.com/gui/domain/webmail.sapc.ac.uk) present an opportunistic target for brute-force attacks and credential stuffing.
* **Development & Staging Exposure:**
  * Exposed staging environments [dev.sapc.ac.uk](https://www.virustotal.com/gui/domain/dev.sapc.ac.uk) and [staging.sapc.ac.uk](https://www.virustotal.com/gui/domain/staging.sapc.ac.uk) often contain unpatched web scripts, debug logs, or exposed database credentials.
* **Legacy Management Endpoints:**
  * Endpoints like [ftp.sapc.ac.uk](https://www.virustotal.com/gui/domain/ftp.sapc.ac.uk) and [webdisk.sapc.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sapc.ac.uk) expose standard network services that must be monitored for unauthorized access.

### Informational (Legitimate Business Infrastructure)
* Primary production subdomains: [www.sapc.ac.uk](https://www.virustotal.com/gui/domain/www.sapc.ac.uk) and [production.sapc.ac.uk](https://www.virustotal.com/gui/domain/production.sapc.ac.uk).
* Mail exchange services: [mail.sapc.ac.uk](https://www.virustotal.com/gui/domain/mail.sapc.ac.uk) and [autodiscover.sapc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sapc.ac.uk).

---

## V. Undetected / Benign Observations

A total of 15 associated URLs and 3 IP addresses were evaluated. All yielded zero detections from major security vendors, confirming that the domain structure is currently clean and hosting standard organizational content.

### Evaluated Web Resources & Academic Content
The following URLs were evaluated and confirmed to be benign academic resources:

* **Main Application URLs:**
  * [http://sapc.ac.uk/](https://www.virustotal.com/gui/url/059998ce52388cf3f72a2c35631888e4b1ac8abbdd93199fbf535e949006c982) *(Detection: 0/93)*
  * [https://sapc.ac.uk/](https://www.virustotal.com/gui/url/b3dd69971f1a532ef73ccc04a934e67a8fd6fce653466e881ec9936da3c9a0a7) *(Detection: 0/93)*
* **Conference & Abstract Pages:**
  * [https://sapc.ac.uk/sapc-asm-2026-st-andrews](https://www.virustotal.com/gui/url/459596a10e42565e8d129107fc3ae8caaa175e3de9e76ccb002b85ea218044bb) *(Detection: 0/94)*
  * [https://sapc.ac.uk/conference/2022](https://www.virustotal.com/gui/url/0bc08bdd8573a5c9aec3f1b1262825bd0f67afa028aab6f223a70ec43b0032e7) *(Detection: 0/87)*
  * [https://sapc.ac.uk/conference/2016/abstract/approaches-and-experiences-when-recruiting-infectious-disease-trials](https://www.virustotal.com/gui/url/e00b7eaacf93263b18d223de19cac6e106130d2858f8e814e037231e5e154f30) *(Detection: 0/92)*
  * [https://sapc.ac.uk/conference/2021/abstract/gp-registrars-experiences-of-participating-gp-surgery-community-of-practice](https://www.virustotal.com/gui/url/4a73311cf18e96070411d7dc8409b9e2b74da6493b2180f164ed7b09affc7614) *(Detection: 0/88)*
  * [https://sapc.ac.uk/conference/2019/abstract/patient-direct-access-musculoskeletal-physiotherapy-primary-care](https://www.virustotal.com/gui/url/1bfb024a97b8d40895186b979d90b225fbbd5325c076474e73c7808f605cdf96) *(Detection: 0/87)*
  * [https://sapc.ac.uk/conference/2018/abstract/creative-enquiry-tribute-familiar-strangers-life-love-and-loss_1b-3](https://www.virustotal.com/gui/url/38fc9b5cc47a1ce63add4ef33c4bb0ddb72399d58c88ee65d7d7dac2b19fdda2) *(Detection: 0/85)*
* **Profiles and Institutional Pages:**
  * [https://sapc.ac.uk/profile/prof-sandra-eldridge](https://www.virustotal.com/gui/url/15ea81d469456ea24901d0dcb58c5172606ece9cda6544869b13e4e2340401b3) *(Detection: 0/93)*
  * [https://sapc.ac.uk/profile/professor-sir-sam-everington](https://www.virustotal.com/gui/url/51bbc76f3755648952fe49719bca790ef063b6bd039fdd3022038e23585f85bc) *(Detection: 0/85)*
  * [https://sapc.ac.uk/profile/prof-rodger-c-charlton](https://www.virustotal.com/gui/url/079897cdf209d4c4ccd049f7722f7cd6e4bf711ee482e24ed1c783e19c439a63) *(Detection: 0/79)*
  * [https://sapc.ac.uk/institution/newcastle-institute-ageing](https://www.virustotal.com/gui/url/49cb88149028db560011a50b1e915f4519bfadf0025b14dc8aee1c2bbe4eb0d3) *(Detection: 0/87)*
* **Undetected File/URL Identifiers:**
  * [5be1db68c1b28e8634233e9bdc91ea9e7bf936a49845024ba6d039c5a0c4e727](https://www.virustotal.com/gui/url/5be1db68c1b28e8634233e9bdc91ea9e7bf936a49845024ba6d039c5a0c4e727) *(Verdict: Undetected)*
  * [d5b431af477a03296b346fa25c3183424fa0fcb31d1ae791592dcbe50a7c546a](https://www.virustotal.com/gui/url/d5b431af477a03296b346fa25c3183424fa0fcb31d1ae791592dcbe50a7c546a) *(Verdict: Undetected)*
  * [7eb55475a4bb35f4724dc33f71755fda598503307daf946c93a07ba40a6bab72](https://www.virustotal.com/gui/url/7eb55475a4bb35f4724dc33f71755fda598503307daf946c93a07ba40a6bab72) *(Verdict: Undetected)*

### Infrastructure Resolutions
The domain shows stable IP hosting history, with the most recent resolution active as of late 2025:
* [85.118.233.239](https://www.virustotal.com/gui/ip-address/85.118.233.239) *(Active Resolution: 2025-12-02)*
* [85.118.233.228](https://www.virustotal.com/gui/ip-address/85.118.233.228) *(Historical Resolution: 2019-11-19)*
* [85.118.237.117](https://www.virustotal.com/gui/ip-address/85.118.237.117) *(Historical Resolution: 2015-11-10)*

**Conclusion:** The infrastructure supporting [sapc.ac.uk](https://www.virustotal.com/gui/domain/sapc.ac.uk) exhibits a clean operational history with no active threats. Routine attack surface management and administrative sub-domain protection remain the primary preventative priorities.

---

## Target (DOMAIN): [sapc.ac.uk](https://www.virustotal.com/gui/domain/sapc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sapc.ac.uk/](https://www.virustotal.com/gui/url/059998ce52388cf3f72a2c35631888e4b1ac8abbdd93199fbf535e949006c982) *(Verdict: 0/93 malicious)*
  - [https://sapc.ac.uk/sapc-asm-2026-st-andrews](https://www.virustotal.com/gui/url/459596a10e42565e8d129107fc3ae8caaa175e3de9e76ccb002b85ea218044bb) *(Verdict: 0/94 malicious)*
  - [https://sapc.ac.uk/](https://www.virustotal.com/gui/url/b3dd69971f1a532ef73ccc04a934e67a8fd6fce653466e881ec9936da3c9a0a7) *(Verdict: 0/93 malicious)*
  - [5be1db68c1b28e8634233e9bdc91ea9e7bf936a49845024ba6d039c5a0c4e727](https://www.virustotal.com/gui/url/5be1db68c1b28e8634233e9bdc91ea9e7bf936a49845024ba6d039c5a0c4e727) *(Verdict: Undetected)*
  - [https://sapc.ac.uk/conference/2022](https://www.virustotal.com/gui/url/0bc08bdd8573a5c9aec3f1b1262825bd0f67afa028aab6f223a70ec43b0032e7) *(Verdict: 0/87 malicious)*
  - [d5b431af477a03296b346fa25c3183424fa0fcb31d1ae791592dcbe50a7c546a](https://www.virustotal.com/gui/url/d5b431af477a03296b346fa25c3183424fa0fcb31d1ae791592dcbe50a7c546a) *(Verdict: Undetected)*
  - [7eb55475a4bb35f4724dc33f71755fda598503307daf946c93a07ba40a6bab72](https://www.virustotal.com/gui/url/7eb55475a4bb35f4724dc33f71755fda598503307daf946c93a07ba40a6bab72) *(Verdict: Undetected)*
  - [https://sapc.ac.uk/profile/prof-sandra-eldridge](https://www.virustotal.com/gui/url/15ea81d469456ea24901d0dcb58c5172606ece9cda6544869b13e4e2340401b3) *(Verdict: 0/93 malicious)*
  - [https://sapc.ac.uk/conference/2016/abstract/approaches-and-experiences-when-recruiting-infectious-disease-trials](https://www.virustotal.com/gui/url/e00b7eaacf93263b18d223de19cac6e106130d2858f8e814e037231e5e154f30) *(Verdict: 0/92 malicious)*
  - [https://sapc.ac.uk/conference/2021/abstract/gp-registrars-experiences-of-participating-gp-surgery-community-of-practice](https://www.virustotal.com/gui/url/4a73311cf18e96070411d7dc8409b9e2b74da6493b2180f164ed7b09affc7614) *(Verdict: 0/88 malicious)*
  - [https://sapc.ac.uk/conference/2019/abstract/patient-direct-access-musculoskeletal-physiotherapy-primary-care](https://www.virustotal.com/gui/url/1bfb024a97b8d40895186b979d90b225fbbd5325c076474e73c7808f605cdf96) *(Verdict: 0/87 malicious)*
  - [https://sapc.ac.uk/institution/newcastle-institute-ageing](https://www.virustotal.com/gui/url/49cb88149028db560011a50b1e915f4519bfadf0025b14dc8aee1c2bbe4eb0d3) *(Verdict: 0/87 malicious)*
  - [https://sapc.ac.uk/conference/2018/abstract/creative-enquiry-tribute-familiar-strangers-life-love-and-loss_1b-3](https://www.virustotal.com/gui/url/38fc9b5cc47a1ce63add4ef33c4bb0ddb72399d58c88ee65d7d7dac2b19fdda2) *(Verdict: 0/85 malicious)*
  - [https://sapc.ac.uk/profile/professor-sir-sam-everington](https://www.virustotal.com/gui/url/51bbc76f3755648952fe49719bca790ef063b6bd039fdd3022038e23585f85bc) *(Verdict: 0/85 malicious)*
  - [https://sapc.ac.uk/profile/prof-rodger-c-charlton](https://www.virustotal.com/gui/url/079897cdf209d4c4ccd049f7722f7cd6e4bf711ee482e24ed1c783e19c439a63) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [85.118.233.239](https://www.virustotal.com/gui/ip-address/85.118.233.239) *(Date: 2025-12-02)*
  - [85.118.233.228](https://www.virustotal.com/gui/ip-address/85.118.233.228) *(Date: 2019-11-19)*
  - [85.118.237.117](https://www.virustotal.com/gui/ip-address/85.118.237.117) *(Date: 2015-11-10)*
- **Subdomains**:
  - [production.sapc.ac.uk](https://www.virustotal.com/gui/domain/production.sapc.ac.uk)
  - [dev.sapc.ac.uk](https://www.virustotal.com/gui/domain/dev.sapc.ac.uk)
  - [staging.sapc.ac.uk](https://www.virustotal.com/gui/domain/staging.sapc.ac.uk)
  - [sapc.ac.uk](https://www.virustotal.com/gui/domain/sapc.ac.uk)
  - [ftp.sapc.ac.uk](https://www.virustotal.com/gui/domain/ftp.sapc.ac.uk)
  - [cpcalendars.sapc.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sapc.ac.uk)
  - [autodiscover.sapc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sapc.ac.uk)
  - [cpanel.sapc.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sapc.ac.uk)
  - [webmail.sapc.ac.uk](https://www.virustotal.com/gui/domain/webmail.sapc.ac.uk)
  - [www.sapc.ac.uk](https://www.virustotal.com/gui/domain/www.sapc.ac.uk)
  - [cpcontacts.sapc.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.sapc.ac.uk)
  - [mail.sapc.ac.uk](https://www.virustotal.com/gui/domain/mail.sapc.ac.uk)
  - [webdisk.sapc.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sapc.ac.uk)
---