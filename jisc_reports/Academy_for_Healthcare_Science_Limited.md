# GTI Analysis Report
Generated on: 2026-07-31 12:08:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/academyforhealthcarescience.ac.uk) & [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the web infrastructure and associated endpoints belonging to the UK healthcare science sector, specifically evaluating [academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/academyforhealthcarescience.ac.uk) and [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk).

### Key Intelligence Findings:
* **Overall Assessment:** **UNDETECTED / BENIGN** (Severity: **NONE**). Across all target domains, subdomains, and associated URL endpoints evaluated by over 90 security vendors on VirusTotal/GTI, zero security vendors flagged any malicious activity or active threats.
* **Malicious Files:** Zero malicious binaries, scripts, or file hashes were identified within the target ecosystem dataset.
* **Infrastructure Landscape:** Analysis reveals standard administrative and operational infrastructure, including academic portals, registration areas, and document servers. Historical IP resolutions span cloud hosting and infrastructure providers (e.g., DigitalOcean).
* **Risk Outlook:** Low risk of active infrastructure compromise based on current telemetry. However, legacy endpoints and staging subdomains (e.g., [staging2.ahcs.ac.uk](https://www.virustotal.com/gui/domain/staging2.ahcs.ac.uk), [old-website.ahcs.ac.uk](https://www.virustotal.com/gui/domain/old-website.ahcs.ac.uk)) present potential attack surface exposure that warrants routine hygiene and perimeter monitoring.

---

## II. Threat Actors and Campaigns

Based on the aggregated telemetry and threat intelligence data provided:

* **Threat Actors:** **None Identified.** No specific threat groups, Advanced Persistent Threat (APT) actors, or cybercrime syndicates are associated with [academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/academyforhealthcarescience.ac.uk) or [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk).
* **Campaigns:** **None Identified.** No active or historical cyber campaigns, phishing operations, or malware distribution campaigns were uncovered targeting or utilizing this infrastructure in the evaluated dataset.

The target infrastructure appears to be purely legitimate operational domain space supporting the Academy for Healthcare Science and its constituent professional registers.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Attack Surface Management & Subdomain Decommissioning:**
   * Audit legacy and testing subdomains such as [old-website.ahcs.ac.uk](https://www.virustotal.com/gui/domain/old-website.ahcs.ac.uk) and [staging2.ahcs.ac.uk](https://www.virustotal.com/gui/domain/staging2.ahcs.ac.uk). Ensure these environments do not expose legacy vulnerabilities, unpatched CMS installations, or sensitive staging databases.
   * Verify DNS records to ensure decommissioned subdomains do not point to unclaimed cloud IP resources (mitigating subdomain takeover risks).

2. **Web Application Security & Access Control:**
   * Strengthen access controls and enforce multi-factor authentication (MFA) on sensitive portal login endpoints, such as [https://app.ahcs.ac.uk/](https://www.virustotal.com/gui/url/262dcae4de5c1c9d0d77db66ce2221fbac7a6cd7ee2edcf738b72d9bd5bd7597) and [https://ahcs.ac.uk/registrants-area/](https://www.virustotal.com/gui/url/51f4fc4d7cebc8aa4b9f418cab62988b1c78b6e201d65ca00fece958ed01973c).

3. **Email Security Posture:**
   * Maintain robust Email Authentication protocols (SPF, DKIM, and DMARC with strict `p=reject` policies) across both primary domains ([academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/academyforhealthcarescience.ac.uk) and [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk)) to prevent domain spoofing in credential harvesting operations.

---

### Proactive YARA Detection Rule

Although no malicious files were detected in the dataset, the following YARA rule is provided to detect potential web shell deployments or credential harvesting pages attempting to spoof or exploit login endpoints associated with these registrants' portals.

```yara
rule Proactive_Academic_Portal_Spoof_Or_Webshell {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Proactive rule hunting for unauthorized forms or web shells attempting to spoof AHCS login and registration portals."
        date = "2026-07-31"
        severity = "Low"
    strings:
        $s1 = "registrants-area" ascii wide
        $s2 = "ahcs.ac.uk" ascii wide
        $html_form = "<form" ascii wide nocase
        $pass_field = "type=\"password\"" ascii wide nocase
        $phish_pattern = "login_submit" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D or ($html_form and $pass_field and all of ($s*))
}
```

---

### Network Blocklist Candidates

> **Note:** The following domains and IP addresses evaluated in this dataset currently exhibit **0 detections (Clean)**. They are cataloged below strictly for asset inventory tracking, threat hunting baselines, or baseline zero-trust network monitoring.

#### Domain Candidates:
* [academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/academyforhealthcarescience.ac.uk)
* [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk)
* [mail.academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/mail.academyforhealthcarescience.ac.uk)
* [echo.ahcs.ac.uk](https://www.virustotal.com/gui/domain/echo.ahcs.ac.uk)
* [staging2.ahcs.ac.uk](https://www.virustotal.com/gui/domain/staging2.ahcs.ac.uk)
* [crpgw.ahcs.ac.uk](https://www.virustotal.com/gui/domain/crpgw.ahcs.ac.uk)
* [coi.ahcs.ac.uk](https://www.virustotal.com/gui/domain/coi.ahcs.ac.uk)
* [audiology.ahcs.ac.uk](https://www.virustotal.com/gui/domain/audiology.ahcs.ac.uk)
* [old-website.ahcs.ac.uk](https://www.virustotal.com/gui/domain/old-website.ahcs.ac.uk)
* [hsassoc.ahcs.ac.uk](https://www.virustotal.com/gui/domain/hsassoc.ahcs.ac.uk)
* [deconmem.ahcs.ac.uk](https://www.virustotal.com/gui/domain/deconmem.ahcs.ac.uk)
* [hsassis.ahcs.ac.uk](https://www.virustotal.com/gui/domain/hsassis.ahcs.ac.uk)
* [documents.ahcs.ac.uk](https://www.virustotal.com/gui/domain/documents.ahcs.ac.uk)
* [url1410.ahcs.ac.uk](https://www.virustotal.com/gui/domain/url1410.ahcs.ac.uk)

#### IP Address Infrastructure:
* [84.18.198.179](https://www.virustotal.com/gui/ip-address/84.18.198.179)
* [199.16.173.234](https://www.virustotal.com/gui/ip-address/199.16.173.234)
* [199.16.172.249](https://www.virustotal.com/gui/ip-address/199.16.172.249)
* [165.232.105.243](https://www.virustotal.com/gui/ip-address/165.232.105.243)
* [68.183.252.124](https://www.virustotal.com/gui/ip-address/68.183.252.124)
* [178.62.0.76](https://www.virustotal.com/gui/ip-address/178.62.0.76)
* [37.128.188.153](https://www.virustotal.com/gui/ip-address/37.128.188.153)
* [37.128.188.133](https://www.virustotal.com/gui/ip-address/37.128.188.133)

---

## IV. Key Threats Identified

### Malicious Analysis Breakdown

* **Critical Severity:** None
* **High Severity:** None
* **Medium Severity:** None
* **Low Severity:** None

*Data Evaluation:* The current GTI dataset contains no malicious file samples, executable binaries, malicious scripts, or malicious network telemetry associated with [academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/academyforhealthcarescience.ac.uk) or [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk). No active malicious indicators were flagged.

---

## V. Undetected/Benign Observations

### Detailed Target Asset & Infrastructure Analysis

#### 1. Domain: [academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/academyforhealthcarescience.ac.uk)
* **Vendor Detection Verdict:** 0/91 Security Vendors (Clean / Undetected)
* **Severity Level:** NONE
* **Infrastructure Analysis:** 
  * Associated Mail Subdomain: [mail.academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/mail.academyforhealthcarescience.ac.uk)
  * Historical IP Address Resolution: [84.18.198.179](https://www.virustotal.com/gui/ip-address/84.18.198.179) (Recorded: 2019-09-15)

#### 2. Domain: [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk)
* **Vendor Detection Verdict:** 0/91 Security Vendors (Clean / Undetected)
* **Severity Level:** NONE
* **Evaluated URL Endpoints:**
  All evaluated web paths demonstrate standard organizational functionality with 0 vendor detections:
  * [http://ahcs.ac.uk/](https://www.virustotal.com/gui/url/32afd75e2628fa8911802fb6ff0ef36eff5eb0211c1e5460278246d36f47d03e) (0/92 malicious)
  * [http://www.ahcs.ac.uk/](https://www.virustotal.com/gui/url/ae99ea0561087a730124b6f9f90d4f865731e0df4c845c5bc61b2c7ec5c55211) (0/95 malicious)
  * [https://ahcs.ac.uk/registrants-area/](https://www.virustotal.com/gui/url/51f4fc4d7cebc8aa4b9f418cab62988b1c78b6e201d65ca00fece958ed01973c) (0/95 malicious)
  * [https://www.ahcs.ac.uk/](https://www.virustotal.com/gui/url/9a38fcc8bb544c661328b0e8cc9603c804fc21e29bdad45f65e467ee1bcfb31d) (0/95 malicious)
  * [https://app.ahcs.ac.uk/](https://www.virustotal.com/gui/url/262dcae4de5c1c9d0d77db66ce2221fbac7a6cd7ee2edcf738b72d9bd5bd7597) (0/94 malicious)
  * [https://ahcs.ac.uk/](https://www.virustotal.com/gui/url/78164e91d6ac9053fc7d1c05ce86d93af6b09defca92cbfd13d322cb49bb46b0) (0/92 malicious)
  * [https://www.url1410.ahcs.ac.uk/](https://www.virustotal.com/gui/url/5a8519c08cdfc12fc1c102eea1c544adf2b0c76a5f8dd2bdfe5824644560873b) (0/97 malicious)
  * [https://audiology.ahcs.ac.uk/](https://www.virustotal.com/gui/url/49664fcec286e79bb84c0f6a43f95172ff00b000e3103512cc76b3edf8ab7741) (0/97 malicious)
  * [https://crp.ahcs.ac.uk/](https://www.virustotal.com/gui/url/3b5b3e03961728e80b195029ff40b1ec6e9e8199148b04701de95af9dda1023e) (0/97 malicious)
  * [https://crpregister.ahcs.ac.uk/](https://www.virustotal.com/gui/url/9e1e267bc5329ed762ce1689655410bf1265cba6ba701afa06515df0b361323e) (0/97 malicious)
  * [https://nihr.ahcs.ac.uk/](https://www.virustotal.com/gui/url/23f456862182bd6931038e30ff6fc964dfba274a0b974a45cb9e80bb2e4992be) (0/97 malicious)
  * [https://ahcs.ac.uk/403.shtml](https://www.virustotal.com/gui/url/c4ee8f918690ececf4a63e6156c6d33878d921a9a1b1d1245fb86b8d104f4321) (0/92 malicious)
  * [http://noreply@ahcs.ac.uk/](https://www.virustotal.com/gui/url/da49ae1c3070c67a31353adad7ff6c8877f8e436d06ac9e33415fd2f9ed73adb) (0/91 malicious)

* **Historical IP Address Resolution Context:**
  * [199.16.173.234](https://www.virustotal.com/gui/ip-address/199.16.173.234) (2026-03-11)
  * [199.16.172.249](https://www.virustotal.com/gui/ip-address/199.16.172.249) (2026-03-11)
  * [165.232.105.243](https://www.virustotal.com/gui/ip-address/165.232.105.243) (2025-05-30)
  * [68.183.252.124](https://www.virustotal.com/gui/ip-address/68.183.252.124) (2022-11-08)
  * [178.62.0.76](https://www.virustotal.com/gui/ip-address/178.62.0.76) (2019-11-13)
  * [37.128.188.153](https://www.virustotal.com/gui/ip-address/37.128.188.153) (2017-01-11)
  * [37.128.188.133](https://www.virustotal.com/gui/ip-address/37.128.188.133) (2014-10-09)

* **Associated Domain Subdomains:**
  The following active and legacy subdomains were mapped under [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk):
  * Primary / Domain alias: [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk)
  * Server / Application: [echo.ahcs.ac.uk](https://www.virustotal.com/gui/domain/echo.ahcs.ac.uk), [coi.ahcs.ac.uk](https://www.virustotal.com/gui/domain/coi.ahcs.ac.uk), [crpgw.ahcs.ac.uk](https://www.virustotal.com/gui/domain/crpgw.ahcs.ac.uk)
  * Portal & Specialized Services: [audiology.ahcs.ac.uk](https://www.virustotal.com/gui/domain/audiology.ahcs.ac.uk), [hsassoc.ahcs.ac.uk](https://www.virustotal.com/gui/domain/hsassoc.ahcs.ac.uk), [deconmem.ahcs.ac.uk](https://www.virustotal.com/gui/domain/deconmem.ahcs.ac.uk), [hsassis.ahcs.ac.uk](https://www.virustotal.com/gui/domain/hsassis.ahcs.ac.uk), [documents.ahcs.ac.uk](https://www.virustotal.com/gui/domain/documents.ahcs.ac.uk)
  * Testing & Staging: [staging2.ahcs.ac.uk](https://www.virustotal.com/gui/domain/staging2.ahcs.ac.uk), [old-website.ahcs.ac.uk](https://www.virustotal.com/gui/domain/old-website.ahcs.ac.uk)
  * System-Generated / Obfuscated Subdomains: 
    * [7abb427769054a69b4b6678bcb69a53a.ahcs.ac.uk](https://www.virustotal.com/gui/domain/7abb427769054a69b4b6678bcb69a53a.ahcs.ac.uk)
    * [1450f704e3e149139b93b29940e35f52.ahcs.ac.uk](https://www.virustotal.com/gui/domain/1450f704e3e149139b93b29940e35f52.ahcs.ac.uk)
    * [4164372291415569545.ahcs.ac.uk](https://www.virustotal.com/gui/domain/4164372291415569545.ahcs.ac.uk)
    * [url1410.ahcs.ac.uk](https://www.virustotal.com/gui/domain/url1410.ahcs.ac.uk)

### Technical Conclusion
The evaluated infrastructure shows no indication of active compromise, malicious hosting, or rogue threat actor interference. Continued operational security posture, routine vulnerability scanning on web portals, and proper handling of staging environments are recommended to maintain this benign security baseline.

---

## Target (DOMAIN): [academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/academyforhealthcarescience.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [84.18.198.179](https://www.virustotal.com/gui/ip-address/84.18.198.179) *(Date: 2019-09-15)*
- **Subdomains**:
  - [mail.academyforhealthcarescience.ac.uk](https://www.virustotal.com/gui/domain/mail.academyforhealthcarescience.ac.uk)
---
## Target (DOMAIN): [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ahcs.ac.uk/](https://www.virustotal.com/gui/url/32afd75e2628fa8911802fb6ff0ef36eff5eb0211c1e5460278246d36f47d03e) *(Verdict: 0/92 malicious)*
  - [http://www.ahcs.ac.uk/](https://www.virustotal.com/gui/url/ae99ea0561087a730124b6f9f90d4f865731e0df4c845c5bc61b2c7ec5c55211) *(Verdict: 0/95 malicious)*
  - [https://ahcs.ac.uk/registrants-area/](https://www.virustotal.com/gui/url/51f4fc4d7cebc8aa4b9f418cab62988b1c78b6e201d65ca00fece958ed01973c) *(Verdict: 0/95 malicious)*
  - [https://www.ahcs.ac.uk/](https://www.virustotal.com/gui/url/9a38fcc8bb544c661328b0e8cc9603c804fc21e29bdad45f65e467ee1bcfb31d) *(Verdict: 0/95 malicious)*
  - [https://app.ahcs.ac.uk/](https://www.virustotal.com/gui/url/262dcae4de5c1c9d0d77db66ce2221fbac7a6cd7ee2edcf738b72d9bd5bd7597) *(Verdict: 0/94 malicious)*
  - [https://ahcs.ac.uk/](https://www.virustotal.com/gui/url/78164e91d6ac9053fc7d1c05ce86d93af6b09defca92cbfd13d322cb49bb46b0) *(Verdict: 0/92 malicious)*
  - [https://www.url1410.ahcs.ac.uk/](https://www.virustotal.com/gui/url/5a8519c08cdfc12fc1c102eea1c544adf2b0c76a5f8dd2bdfe5824644560873b) *(Verdict: 0/97 malicious)*
  - [https://audiology.ahcs.ac.uk/](https://www.virustotal.com/gui/url/49664fcec286e79bb84c0f6a43f95172ff00b000e3103512cc76b3edf8ab7741) *(Verdict: 0/97 malicious)*
  - [https://crp.ahcs.ac.uk/](https://www.virustotal.com/gui/url/3b5b3e03961728e80b195029ff40b1ec6e9e8199148b04701de95af9dda1023e) *(Verdict: 0/97 malicious)*
  - [https://crpregister.ahcs.ac.uk/](https://www.virustotal.com/gui/url/9e1e267bc5329ed762ce1689655410bf1265cba6ba701afa06515df0b361323e) *(Verdict: 0/97 malicious)*
  - [https://nihr.ahcs.ac.uk/](https://www.virustotal.com/gui/url/23f456862182bd6931038e30ff6fc964dfba274a0b974a45cb9e80bb2e4992be) *(Verdict: 0/97 malicious)*
  - [https://ahcs.ac.uk/403.shtml](https://www.virustotal.com/gui/url/c4ee8f918690ececf4a63e6156c6d33878d921a9a1b1d1245fb86b8d104f4321) *(Verdict: 0/92 malicious)*
  - [http://noreply@ahcs.ac.uk/](https://www.virustotal.com/gui/url/da49ae1c3070c67a31353adad7ff6c8877f8e436d06ac9e33415fd2f9ed73adb) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [199.16.173.234](https://www.virustotal.com/gui/ip-address/199.16.173.234) *(Date: 2026-03-11)*
  - [199.16.172.249](https://www.virustotal.com/gui/ip-address/199.16.172.249) *(Date: 2026-03-11)*
  - [165.232.105.243](https://www.virustotal.com/gui/ip-address/165.232.105.243) *(Date: 2025-05-30)*
  - [68.183.252.124](https://www.virustotal.com/gui/ip-address/68.183.252.124) *(Date: 2022-11-08)*
  - [178.62.0.76](https://www.virustotal.com/gui/ip-address/178.62.0.76) *(Date: 2019-11-13)*
  - [37.128.188.153](https://www.virustotal.com/gui/ip-address/37.128.188.153) *(Date: 2017-01-11)*
  - [37.128.188.133](https://www.virustotal.com/gui/ip-address/37.128.188.133) *(Date: 2014-10-09)*
- **Subdomains**:
  - [echo.ahcs.ac.uk](https://www.virustotal.com/gui/domain/echo.ahcs.ac.uk)
  - [ahcs.ac.uk](https://www.virustotal.com/gui/domain/ahcs.ac.uk)
  - [staging2.ahcs.ac.uk](https://www.virustotal.com/gui/domain/staging2.ahcs.ac.uk)
  - [crpgw.ahcs.ac.uk](https://www.virustotal.com/gui/domain/crpgw.ahcs.ac.uk)
  - [coi.ahcs.ac.uk](https://www.virustotal.com/gui/domain/coi.ahcs.ac.uk)
  - [audiology.ahcs.ac.uk](https://www.virustotal.com/gui/domain/audiology.ahcs.ac.uk)
  - [old-website.ahcs.ac.uk](https://www.virustotal.com/gui/domain/old-website.ahcs.ac.uk)
  - [hsassoc.ahcs.ac.uk](https://www.virustotal.com/gui/domain/hsassoc.ahcs.ac.uk)
  - [deconmem.ahcs.ac.uk](https://www.virustotal.com/gui/domain/deconmem.ahcs.ac.uk)
  - [hsassis.ahcs.ac.uk](https://www.virustotal.com/gui/domain/hsassis.ahcs.ac.uk)
  - [documents.ahcs.ac.uk](https://www.virustotal.com/gui/domain/documents.ahcs.ac.uk)
  - [7abb427769054a69b4b6678bcb69a53a.ahcs.ac.uk](https://www.virustotal.com/gui/domain/7abb427769054a69b4b6678bcb69a53a.ahcs.ac.uk)
  - [1450f704e3e149139b93b29940e35f52.ahcs.ac.uk](https://www.virustotal.com/gui/domain/1450f704e3e149139b93b29940e35f52.ahcs.ac.uk)
  - [4164372291415569545.ahcs.ac.uk](https://www.virustotal.com/gui/domain/4164372291415569545.ahcs.ac.uk)
  - [url1410.ahcs.ac.uk](https://www.virustotal.com/gui/domain/url1410.ahcs.ac.uk)
---