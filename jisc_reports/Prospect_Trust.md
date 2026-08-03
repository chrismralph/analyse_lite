# GTI Analysis Report
Generated on: 2026-07-31 13:28:33


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Domains:** Educational Infrastructure ([f-boro-sfc.ac.uk](https://www.virustotal.com/gui/domain/f-boro-sfc.ac.uk), [farnborough.ac.uk](https://www.virustotal.com/gui/domain/farnborough.ac.uk), [farnboroughsfc.ac.uk](https://www.virustotal.com/gui/domain/farnboroughsfc.ac.uk), [farnboroughsfc2.ac.uk](https://www.virustotal.com/gui/domain/farnboroughsfc2.ac.uk))

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across primary and auxiliary domain assets associated with Farnborough Sixth Form College. The evaluated infrastructure encompasses [f-boro-sfc.ac.uk](https://www.virustotal.com/gui/domain/f-boro-sfc.ac.uk), [farnborough.ac.uk](https://www.virustotal.com/gui/domain/farnborough.ac.uk), [farnboroughsfc.ac.uk](https://www.virustotal.com/gui/domain/farnboroughsfc.ac.uk), and [farnboroughsfc2.ac.uk](https://www.virustotal.com/gui/domain/farnboroughsfc2.ac.uk).

Based on multi-engine telemetry from VirusTotal and Google Threat Intelligence (GTI), all target domains maintain an **UNDETECTED** assessment verdict with **0/91 security vendor flags** and a severity rating of **NONE**. Historical IP resolutions tie the infrastructure back to standard UK academic network providers (JANET), specifically IPs [212.219.190.162](https://www.virustotal.com/gui/ip-address/212.219.190.162), [212.219.191.136](https://www.virustotal.com/gui/ip-address/212.219.191.136), and [212.219.191.140](https://www.virustotal.com/gui/ip-address/212.219.191.140).

While no direct malware distribution, active command-and-control (C2) activity, or ongoing adversary campaigns were identified in the current telemetry, the organization presents an extensive public-facing attack surface. This includes exposed administrative, authentication, and remote access subdomains (e.g., [vpn1.farnborough.ac.uk](https://www.virustotal.com/gui/domain/vpn1.farnborough.ac.uk), [idp.farnborough.ac.uk](https://www.virustotal.com/gui/domain/idp.farnborough.ac.uk), [payslips.farnborough.ac.uk](https://www.virustotal.com/gui/domain/payslips.farnborough.ac.uk)). Continuous exposure monitoring and TLS enforcement are recommended to maintain this overall clean risk posture.

---

## II. Threat Actors and Campaigns

**Active Threat Actors Identified:** None  
**Active Campaigns Identified:** None  

### Strategic Threat Analysis
Although no active adversary attribution or targeted campaigns are tied to these specific assets in the provided dataset, educational institutions remain frequent targets for cyber espionage, ransomware operations, and credential harvesting. 

Public identity portals like [idp.farnborough.ac.uk](https://www.virustotal.com/gui/domain/idp.farnborough.ac.uk) and remote entry points like [vpn1.farnborough.ac.uk](https://www.virustotal.com/gui/domain/vpn1.farnborough.ac.uk) and [vpn2.farnborough.ac.uk](https://www.virustotal.com/gui/domain/vpn2.farnborough.ac.uk) are primary targets for credential stuffing and spear-phishing attacks. Attackers routinely register lookalike domains (typosquatting) impersonating primary domains such as [farnborough.ac.uk](https://www.virustotal.com/gui/domain/farnborough.ac.uk) to capture staff and student credentials.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Enforce HTTPS Across All Endpoints**: Ensure unencrypted endpoints like [http://apply.farnborough.ac.uk/](https://www.virustotal.com/gui/url/afa2ed4a8cf53e86ba13355deb124c78f0bcff7335280b0cb859fc03e6583e00), [http://www.farnborough.ac.uk/](https://www.virustotal.com/gui/url/96ab407c26effbb84f42c84b1db4bb47b43b7dd15e050b24edb34af777cf8168), and [http://portal.farnborough.ac.uk/](https://www.virustotal.com/gui/url/f52605ebb75610368a9cc47157fdb30e91ebb32d02c304f744c9a628399279a0) issue strict 301 redirects to their secure HTTPS equivalents to prevent man-in-the-middle (MitM) credential interception.
2. **Restrict Internal Subdomains**: Verify that high-value subdomains such as [payslips.farnborough.ac.uk](https://www.virustotal.com/gui/domain/payslips.farnborough.ac.uk), [printing.farnborough.ac.uk](https://www.virustotal.com/gui/domain/printing.farnborough.ac.uk), and [moodlearchive.farnborough.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive.farnborough.ac.uk) are protected behind Multi-Factor Authentication (MFA) or restricted to authorized IP ranges / internal VPN access.
3. **Monitor Infrastructure Resolutions**: Maintain continuous DNS telemetry monitoring on historical IP addresses [212.219.190.162](https://www.virustotal.com/gui/ip-address/212.219.190.162), [212.219.191.136](https://www.virustotal.com/gui/ip-address/212.219.191.136), and [212.219.191.140](https://www.virustotal.com/gui/ip-address/212.219.191.140) to detect malicious co-hosting or hijacking.

### Proactive Detection YARA Syntax
While no malicious binary files were observed in this dataset, the following proactive YARA rule is drafted for threat hunting teams to detect potential credential phishing landing pages or web shells targeting the identity infrastructure of [farnborough.ac.uk](https://www.virustotal.com/gui/domain/farnborough.ac.uk):

```yara
rule Hunt_Academic_Credential_Phishing_Page
{
    meta:
        description = "Detects suspicious HTML/JS artifacts masquerading as academic portal logins"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $target_dom1 = "farnborough.ac.uk" ascii wide nocase
        $target_dom2 = "farnboroughsfc.ac.uk" ascii wide nocase
        $login_field1 = "type=\"password\"" ascii wide nocase
        $login_field2 = "name=\"passwd\"" ascii wide nocase
        $login_field3 = "name=\"password\"" ascii wide nocase
        $phish_pattern = "action=\"http" ascii wide nocase

    condition:
        any of ($target_dom*) and 1 of ($login_field*) and $phish_pattern
}
```

### Network Blocklist Candidates
*Note: The following infrastructure is benign corporate/academic infrastructure associated with the targets. No active blocking is recommended; these IPs are listed for logging and telemetry context only.*

* **IP Addresses (Monitoring Only)**:
  * [212.219.190.162](https://www.virustotal.com/gui/ip-address/212.219.190.162)
  * [212.219.191.136](https://www.virustotal.com/gui/ip-address/212.219.191.136)
  * [212.219.191.140](https://www.virustotal.com/gui/ip-address/212.219.191.140)
* **Domains**: No malicious domain blocklist candidates were identified.

---

## IV. Key Threats Identified

The dataset was categorized across standard threat severity tiers based on multi-vendor security detections and threat intelligence evaluation:

### Critical Severity Threats
*No malicious files or endpoints identified.*

### High Severity Threats
*No malicious files or endpoints identified.*

### Medium / Operational Risk Thresholds
While no malware payloads were identified, operational hygiene risks were observed across the exposed attack surface:

* **Unencrypted HTTP Protocol Usage**: Endpoints such as [http://farnborough.ac.uk/](https://www.virustotal.com/gui/url/22b76a59f40946db0770e40958911509e8976dc6f7a9c9a590117d6cd73a1e1d) and [http://farnboroughsfc.ac.uk/](https://www.virustotal.com/gui/url/82ad465a9cad0690395e27fa1e820d70b6ae12d904fdd3623334deed4629edb2) remain accessible over cleartext HTTP, introducing vulnerability to inline traffic inspection or eavesdropping.
* **Exposed High-Value Infrastructure Subdomains**:
  * Identity Provider: [idp.farnborough.ac.uk](https://www.virustotal.com/gui/domain/idp.farnborough.ac.uk)
  * Remote Access Solutions: [vpn1.farnborough.ac.uk](https://www.virustotal.com/gui/domain/vpn1.farnborough.ac.uk), [vpn2.farnborough.ac.uk](https://www.virustotal.com/gui/domain/vpn2.farnborough.ac.uk), [ssl2.farnborough.ac.uk](https://www.virustotal.com/gui/domain/ssl2.farnborough.ac.uk)
  * Sensitive Financial/HR Services: [payslips.farnborough.ac.uk](https://www.virustotal.com/gui/domain/payslips.farnborough.ac.uk), [payments.farnborough.ac.uk](https://www.virustotal.com/gui/domain/payments.farnborough.ac.uk)

---

## V. Undetected/Benign Observations

All target domains and associated communications analyzed in the report returned 0 malicious detections across security providers. Below is a detailed breakdown of the legitimate infrastructure components:

### Primary Domain Assessments

1. **[f-boro-sfc.ac.uk](https://www.virustotal.com/gui/domain/f-boro-sfc.ac.uk)**
   * **Verdict**: UNDETECTED (0/91 vendors)
   * **Role**: Primary or secondary domain alias. No active communicating URLs or subdomains returned in the dataset.

2. **[farnborough.ac.uk](https://www.virustotal.com/gui/domain/farnborough.ac.uk)**
   * **Verdict**: UNDETECTED (0/91 vendors)
   * **Role**: Primary web domain for the institution.
   * **Associated Valid Endpoints**:
     * Portal access: [https://portal.farnborough.ac.uk/](https://www.virustotal.com/gui/url/99c049cc45c767dad5ab95b5598613ed2ebddf1ffee2356b3ffec6e7bf0b6339) (0/92) and [http://portal.farnborough.ac.uk/](https://www.virustotal.com/gui/url/f52605ebb75610368a9cc47157fdb30e91ebb32d02c304f744c9a628399279a0) (0/92)
     * Web application portals: [http://apply.farnborough.ac.uk/](https://www.virustotal.com/gui/url/afa2ed4a8cf53e86ba13355deb124c78f0bcff7335280b0cb859fc03e6583e00) (0/92) and [https://farnborough.ac.uk/CristalWeb_](https://www.virustotal.com/gui/url/6d9996fe0c6729914c6695ca5ecab5c32e920484bf8f2e70ad329d176b1d9700) (0/92)
     * Main Site & Pages: [https://www.farnborough.ac.uk/](https://www.virustotal.com/gui/url/0fd6d90e10f36403ec8c160450708e0abdbdec40af65f83011d21d9ea161058e) (0/98), [https://farnborough.ac.uk/](https://www.virustotal.com/gui/url/0a73a8d11b2227c33a1e22887a1215b3d9e74e819c980dd6dfc8eaf1cba7dbf5) (0/93), [http://www.farnborough.ac.uk/](https://www.virustotal.com/gui/url/96ab407c26effbb84f42c84b1db4bb47b43b7dd15e050b24edb34af777cf8168) (0/92), and [http://farnborough.ac.uk/](https://www.virustotal.com/gui/url/22b76a59f40946db0770e40958911509e8976dc6f7a9c9a590117d6cd73a1e1d) (0/93)
     * Academic/Course Resources: [https://farnborough.ac.uk/course/alevel_biology](https://www.virustotal.com/gui/url/833ee48088e926032520c1b78760e91ee2e6d49204cdb1a058f83fc0c165494a) (0/95), [https://prepwork.farnborough.ac.uk/](https://www.virustotal.com/gui/url/43bfc5c10a9e70545da9e56d0d04fd50cae7f15bd111772c68231f971b378745) (0/95), [https://prospectus.farnborough.ac.uk/](https://www.virustotal.com/gui/url/e58864b4abb41232d7ef9c51f61ee8c6656785b0838fdf528fef96163656022c) (0/94), [https://setup.farnborough.ac.uk/](https://www.virustotal.com/gui/url/922ff99949bc0c0371c034da7033e98017c4bb03abb032c2f4500634f9352a24) (0/98), [https://gettingready.farnborough.ac.uk/](https://www.virustotal.com/gui/url/82e23b6e186027c447f5472ccaf8bb3306730c06eff08d52797cef5dc963075a) (0/97), [https://farnborough.ac.uk/about-linktutors](https://www.virustotal.com/gui/url/ce005edbb55d1d70eb586a6f59ddf62d418d283ea6559979552b2249635a029b) (0/97), and [https://farnborough.ac.uk/course/alevel_mathematicsandfurthermathematics](https://www.virustotal.com/gui/url/e80644619d2bccc1f0d03bdedb126d577a3178ef2de1c530928f5aa70fa3e139) (0/96)
   * **Discovered Institutional Subdomains**:
     * Setup & Onboarding: [setup.farnborough.ac.uk](https://www.virustotal.com/gui/domain/setup.farnborough.ac.uk)
     * Prospectus: [prospectus.farnborough.ac.uk](https://www.virustotal.com/gui/domain/prospectus.farnborough.ac.uk)
     * Sports Department: [sport.farnborough.ac.uk](https://www.virustotal.com/gui/domain/sport.farnborough.ac.uk)
     * Identity Provider / Single Sign-On: [idp.farnborough.ac.uk](https://www.virustotal.com/gui/domain/idp.farnborough.ac.uk)
     * Virtual Private Networks: [vpn1.farnborough.ac.uk](https://www.virustotal.com/gui/domain/vpn1.farnborough.ac.uk), [vpn2.farnborough.ac.uk](https://www.virustotal.com/gui/domain/vpn2.farnborough.ac.uk)
     * Storage Services: [drive.farnborough.ac.uk](https://www.virustotal.com/gui/domain/drive.farnborough.ac.uk)
     * Payment Gateway: [payments.farnborough.ac.uk](https://www.virustotal.com/gui/domain/payments.farnborough.ac.uk)
     * Mail Infrastructure: [mail.farnborough.ac.uk](https://www.virustotal.com/gui/domain/mail.farnborough.ac.uk), [mailrelay.farnborough.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.farnborough.ac.uk)
     * Archival LMS: [moodlearchive.farnborough.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive.farnborough.ac.uk)
     * Internal SSL / Portal Services: [ssl2.farnborough.ac.uk](https://www.virustotal.com/gui/domain/ssl2.farnborough.ac.uk)
     * HR / Payroll: [payslips.farnborough.ac.uk](https://www.virustotal.com/gui/domain/payslips.farnborough.ac.uk)
     * Local Management & Media: [printing.farnborough.ac.uk](https://www.virustotal.com/gui/domain/printing.farnborough.ac.uk), [video.farnborough.ac.uk](https://www.virustotal.com/gui/domain/video.farnborough.ac.uk)

3. **[farnboroughsfc.ac.uk](https://www.virustotal.com/gui/domain/farnboroughsfc.ac.uk)**
   * **Verdict**: UNDETECTED (0/91 vendors)
   * **Associated URL**: [http://farnboroughsfc.ac.uk/](https://www.virustotal.com/gui/url/82ad465a9cad0690395e27fa1e820d70b6ae12d904fdd3623334deed4629edb2) (0/88 malicious)
   * **Subdomains**: [farnboroughsfc.ac.uk](https://www.virustotal.com/gui/domain/farnboroughsfc.ac.uk), [www.farnboroughsfc.ac.uk](https://www.virustotal.com/gui/domain/www.farnboroughsfc.ac.uk)

4. **[farnboroughsfc2.ac.uk](https://www.virustotal.com/gui/domain/farnboroughsfc2.ac.uk)**
   * **Verdict**: UNDETECTED (0/91 vendors)
   * **Subdomains**: [dns1.farnboroughsfc2.ac.uk](https://www.virustotal.com/gui/domain/dns1.farnboroughsfc2.ac.uk), [dns2.farnboroughsfc2.ac.uk](https://www.virustotal.com/gui/domain/dns2.farnboroughsfc2.ac.uk)
   * **Role**: Secondary DNS name resolution infrastructure.

---

## Target (DOMAIN): [f-boro-sfc.ac.uk](https://www.virustotal.com/gui/domain/f-boro-sfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [farnborough.ac.uk](https://www.virustotal.com/gui/domain/farnborough.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://apply.farnborough.ac.uk/](https://www.virustotal.com/gui/url/afa2ed4a8cf53e86ba13355deb124c78f0bcff7335280b0cb859fc03e6583e00) *(Verdict: 0/92 malicious)*
  - [https://farnborough.ac.uk/CristalWeb_](https://www.virustotal.com/gui/url/6d9996fe0c6729914c6695ca5ecab5c32e920484bf8f2e70ad329d176b1d9700) *(Verdict: 0/92 malicious)*
  - [http://www.farnborough.ac.uk/](https://www.virustotal.com/gui/url/96ab407c26effbb84f42c84b1db4bb47b43b7dd15e050b24edb34af777cf8168) *(Verdict: 0/92 malicious)*
  - [http://portal.farnborough.ac.uk/](https://www.virustotal.com/gui/url/f52605ebb75610368a9cc47157fdb30e91ebb32d02c304f744c9a628399279a0) *(Verdict: 0/92 malicious)*
  - [http://farnborough.ac.uk/](https://www.virustotal.com/gui/url/22b76a59f40946db0770e40958911509e8976dc6f7a9c9a590117d6cd73a1e1d) *(Verdict: 0/93 malicious)*
  - [https://farnborough.ac.uk/](https://www.virustotal.com/gui/url/0a73a8d11b2227c33a1e22887a1215b3d9e74e819c980dd6dfc8eaf1cba7dbf5) *(Verdict: 0/93 malicious)*
  - [https://portal.farnborough.ac.uk/](https://www.virustotal.com/gui/url/99c049cc45c767dad5ab95b5598613ed2ebddf1ffee2356b3ffec6e7bf0b6339) *(Verdict: 0/92 malicious)*
  - [https://farnborough.ac.uk/course/alevel_biology](https://www.virustotal.com/gui/url/833ee48088e926032520c1b78760e91ee2e6d49204cdb1a058f83fc0c165494a) *(Verdict: 0/95 malicious)*
  - [https://prepwork.farnborough.ac.uk/](https://www.virustotal.com/gui/url/43bfc5c10a9e70545da9e56d0d04fd50cae7f15bd111772c68231f971b378745) *(Verdict: 0/95 malicious)*
  - [https://prospectus.farnborough.ac.uk/](https://www.virustotal.com/gui/url/e58864b4abb41232d7ef9c51f61ee8c6656785b0838fdf528fef96163656022c) *(Verdict: 0/94 malicious)*
  - [https://www.farnborough.ac.uk/](https://www.virustotal.com/gui/url/0fd6d90e10f36403ec8c160450708e0abdbdec40af65f83011d21d9ea161058e) *(Verdict: 0/98 malicious)*
  - [https://setup.farnborough.ac.uk/](https://www.virustotal.com/gui/url/922ff99949bc0c0371c034da7033e98017c4bb03abb032c2f4500634f9352a24) *(Verdict: 0/98 malicious)*
  - [https://gettingready.farnborough.ac.uk/](https://www.virustotal.com/gui/url/82e23b6e186027c447f5472ccaf8bb3306730c06eff08d52797cef5dc963075a) *(Verdict: 0/97 malicious)*
  - [https://farnborough.ac.uk/about-linktutors](https://www.virustotal.com/gui/url/ce005edbb55d1d70eb586a6f59ddf62d418d283ea6559979552b2249635a029b) *(Verdict: 0/97 malicious)*
  - [https://farnborough.ac.uk/course/alevel_mathematicsandfurthermathematics](https://www.virustotal.com/gui/url/e80644619d2bccc1f0d03bdedb126d577a3178ef2de1c530928f5aa70fa3e139) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.190.162](https://www.virustotal.com/gui/ip-address/212.219.190.162) *(Date: 2019-11-17)*
  - [212.219.191.136](https://www.virustotal.com/gui/ip-address/212.219.191.136) *(Date: 2015-07-04)*
  - [212.219.191.140](https://www.virustotal.com/gui/ip-address/212.219.191.140) *(Date: 2015-04-21)*
- **Subdomains**:
  - [setup.farnborough.ac.uk](https://www.virustotal.com/gui/domain/setup.farnborough.ac.uk)
  - [prospectus.farnborough.ac.uk](https://www.virustotal.com/gui/domain/prospectus.farnborough.ac.uk)
  - [sport.farnborough.ac.uk](https://www.virustotal.com/gui/domain/sport.farnborough.ac.uk)
  - [idp.farnborough.ac.uk](https://www.virustotal.com/gui/domain/idp.farnborough.ac.uk)
  - [vpn2.farnborough.ac.uk](https://www.virustotal.com/gui/domain/vpn2.farnborough.ac.uk)
  - [vpn1.farnborough.ac.uk](https://www.virustotal.com/gui/domain/vpn1.farnborough.ac.uk)
  - [drive.farnborough.ac.uk](https://www.virustotal.com/gui/domain/drive.farnborough.ac.uk)
  - [payments.farnborough.ac.uk](https://www.virustotal.com/gui/domain/payments.farnborough.ac.uk)
  - [mail.farnborough.ac.uk](https://www.virustotal.com/gui/domain/mail.farnborough.ac.uk)
  - [moodlearchive.farnborough.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive.farnborough.ac.uk)
  - [mailrelay.farnborough.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.farnborough.ac.uk)
  - [ssl2.farnborough.ac.uk](https://www.virustotal.com/gui/domain/ssl2.farnborough.ac.uk)
  - [payslips.farnborough.ac.uk](https://www.virustotal.com/gui/domain/payslips.farnborough.ac.uk)
  - [printing.farnborough.ac.uk](https://www.virustotal.com/gui/domain/printing.farnborough.ac.uk)
  - [video.farnborough.ac.uk](https://www.virustotal.com/gui/domain/video.farnborough.ac.uk)
---
## Target (DOMAIN): [farnboroughsfc.ac.uk](https://www.virustotal.com/gui/domain/farnboroughsfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://farnboroughsfc.ac.uk/](https://www.virustotal.com/gui/url/82ad465a9cad0690395e27fa1e820d70b6ae12d904fdd3623334deed4629edb2) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.190.162](https://www.virustotal.com/gui/ip-address/212.219.190.162) *(Date: 2019-11-05)*
  - [212.219.191.136](https://www.virustotal.com/gui/ip-address/212.219.191.136) *(Date: 2015-08-06)*
- **Subdomains**:
  - [farnboroughsfc.ac.uk](https://www.virustotal.com/gui/domain/farnboroughsfc.ac.uk)
  - [www.farnboroughsfc.ac.uk](https://www.virustotal.com/gui/domain/www.farnboroughsfc.ac.uk)
---
## Target (DOMAIN): [farnboroughsfc2.ac.uk](https://www.virustotal.com/gui/domain/farnboroughsfc2.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.191.140](https://www.virustotal.com/gui/ip-address/212.219.191.140) *(Date: 2015-06-29)*
- **Subdomains**:
  - [dns1.farnboroughsfc2.ac.uk](https://www.virustotal.com/gui/domain/dns1.farnboroughsfc2.ac.uk)
  - [dns2.farnboroughsfc2.ac.uk](https://www.virustotal.com/gui/domain/dns2.farnboroughsfc2.ac.uk)
---