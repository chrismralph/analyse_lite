# GTI Analysis Report
Generated on: 2026-07-31 13:09:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for holycross.ac.uk

**Generated On:** July 31, 2026  
**Target Domain:** [holycross.ac.uk](https://www.virustotal.com/gui/domain/holycross.ac.uk)  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure associated with [holycross.ac.uk](https://www.virustotal.com/gui/domain/holycross.ac.uk), a domain belonging to Holy Cross College (a sixth-form college in the United Kingdom). The analysis evaluated global threat intelligence data aggregated from VirusTotal and Google Threat Intelligence (GTI) engines, including domain evaluation, associated subdomains, historic IP resolutions, communicating URLs, and potential malware samples.

The overarching assessment verdict for [holycross.ac.uk](https://www.virustotal.com/gui/domain/holycross.ac.uk) is **UNDETECTED** with a **NONE** overall severity rating. Zero out of 91 security vendors flagged the primary domain as malicious or suspicious. Similarly, all communicating URLs evaluated returned clean verdicts across up to 95 security vendors. 

While no active malware, malicious campaigns, or direct threat actor infrastructure are associated with this domain dataset, the analysis reveals a notable digital attack surface consisting of 15 identified subdomains—including legacy administrative portals, webmail interfaces, and active development environments. Organizations associated with this domain should focus on routine attack surface management (ASM) and digital identity hygiene rather than threat remediation.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the current threat intelligence dataset, **no Threat Actors** have been attributed to or observed leveraging [holycross.ac.uk](https://www.virustotal.com/gui/domain/holycross.ac.uk) or its associated infrastructure.

### Campaign Analysis
There are **no active or historical Cyber Campaigns** linked to the target infrastructure within the provided data. 

*Intelligence Context:* While no specific campaigns target this infrastructure in the current telemetry, academic institutions (`.ac.uk`) are frequently targeted in general threat landscapes by credential harvesting campaigns, business email compromise (BEC), and phishing campaigns aimed at exploiting single sign-on (SSO) and webmail endpoints (such as Outlook Web App interfaces).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface & Subdomain Management:**
   * Review and restrict access to development subdomains such as [connectdev.holycross.ac.uk](https://www.virustotal.com/gui/domain/connectdev.holycross.ac.uk) and [myviewdev.holycross.ac.uk](https://www.virustotal.com/gui/domain/myviewdev.holycross.ac.uk). Development assets exposed to the public internet increase potential exposure to software vulnerabilities.
2. **Webmail & Access Endpoint Security:**
   * Ensure robust Multi-Factor Authentication (MFA) is strictly enforced on high-value login endpoints including [owa.holycross.ac.uk](https://www.virustotal.com/gui/domain/owa.holycross.ac.uk), [mail.holycross.ac.uk](https://www.virustotal.com/gui/domain/mail.holycross.ac.uk), and [extranet.holycross.ac.uk](https://www.virustotal.com/gui/domain/extranet.holycross.ac.uk).
3. **Infrastructure Auditing:**
   * Audit historical host IP infrastructure (e.g., [34.252.223.54](https://www.virustotal.com/gui/ip-address/34.252.223.54) and [62.182.20.210](https://www.virustotal.com/gui/ip-address/62.182.20.210)) to verify DNS hygiene and remove stale records.

### Threat Detection Rules (YARA)
Because no malicious payload files were identified in the telemetry for this domain, a proactive threat-hunting rule is provided below. This rule detects suspicious external HTML login pages spoofing legitimate organizational portals for credential harvesting.

```yara
rule Detect_Academic_Credential_Harvesting_Page {
    meta:
        description = "Proactive threat hunting rule to detect spoofed login interfaces targeting academic domains"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $p1 = "<form" ascii nocase
        $p2 = "type=\"password\"" ascii nocase
        $s1 = "Holy Cross" ascii nocase
        $s2 = "holycross.ac.uk" ascii nocase
        $tok = "OAuth" ascii nocase
    condition:
        uint32(0) == 0x6d74683c // "<htm"
        and all of ($p*)
        and any of ($s*)
}
```

### Network Blocklist Candidates
*Note: None of the following infrastructure items exhibit malicious behavior or vendor detections. They are cataloged for operational monitoring and baseline identification.*

* **Domains/Subdomains for Monitoring Baseline:**
  * [holycross.ac.uk](https://www.virustotal.com/gui/domain/holycross.ac.uk)
  * [connectdev.holycross.ac.uk](https://www.virustotal.com/gui/domain/connectdev.holycross.ac.uk)
  * [myviewdev.holycross.ac.uk](https://www.virustotal.com/gui/domain/myviewdev.holycross.ac.uk)
  * [owa.holycross.ac.uk](https://www.virustotal.com/gui/domain/owa.holycross.ac.uk)
* **Associated IP Addresses for DNS Hygiene Auditing:**
  * [34.252.223.54](https://www.virustotal.com/gui/ip-address/34.252.223.54) (AWS Ireland / Cloud Infrastructure)
  * [62.182.20.210](https://www.virustotal.com/gui/ip-address/62.182.20.210) (UK Academic/Telecom Infrastructure)
  * [83.223.98.200](https://www.virustotal.com/gui/ip-address/83.223.98.200) (Historical Resolution)
  * [194.154.8.0](https://www.virustotal.com/gui/ip-address/194.154.8.0) (Historical Resolution)

---

## IV. Key Threats Identified

### Malicious File Analysis
* **Critical / High / Medium Severity Files:** **None.**
* No malicious file samples, executable binaries, or infected documents were detected or submitted in connection with [holycross.ac.uk](https://www.virustotal.com/gui/domain/holycross.ac.uk) during this observation period.

### Attack Surface Risk Analysis

| Asset / Endpoint | Exposure Type | Severity / Risk Assessment |
| :--- | :--- | :--- |
| [connectdev.holycross.ac.uk](https://www.virustotal.com/gui/domain/connectdev.holycross.ac.uk) | Development Environment | **Low** - Public exposure of staging code / debug logs |
| [myviewdev.holycross.ac.uk](https://www.virustotal.com/gui/domain/myviewdev.holycross.ac.uk) | HR/Payroll Dev Portal | **Low** - Risk of pre-production software vulnerability exposure |
| [owa.holycross.ac.uk](https://www.virustotal.com/gui/domain/owa.holycross.ac.uk) | Outlook Web App | **Informational** - Target for password spraying / brute force |
| [extranet.holycross.ac.uk](https://www.virustotal.com/gui/domain/extranet.holycross.ac.uk) | External Network Access | **Informational** - Authentication portal target |

---

## V. Undetected/Benign Observations

All assets evaluated within this intelligence pass were verified as **Benign** or **Undetected**. Below is an overview of the verified benign URLs, historic resolution profiles, and subdomains analyzed.

### 1. Evaluated Web Endpoints (URLs)
All queried URLs showed standard HTTP/HTTPS operations with 0 vendor detections:
* [http://holycross.ac.uk/](https://www.virustotal.com/gui/url/5e8fdfbbfaaf1a7e483803e8b899f38ba7bccad6d726bab969696d4a5174604e) *(Verdict: 0/92 malicious)*
* [https://holycross.ac.uk/](https://www.virustotal.com/gui/url/33c86d385a2304b58850312d20b031bc3ae145c7cd8e7b931a3ded1dc762b068) *(Verdict: 0/92 malicious)*
* [https://www.holycross.ac.uk/](https://www.virustotal.com/gui/url/2ec327d3e08d3b38c76719a02bed067f96142a09b81eed7241a700d6e6ac0376) *(Verdict: 0/92 malicious)*
* [http://www.holycross.ac.uk/](https://www.virustotal.com/gui/url/8a8a6e28d7fb8419a900509ed6f2b5c47b0bf0139f916ba2d58f85c8225a7f45) *(Verdict: 0/91 malicious)*
* [http://myview.holycross.ac.uk/](https://www.virustotal.com/gui/url/3dbabb4479dfde5a90ef16e0acfd6c3e7e3cc78c057cde88bb30ff180e2c08ff) *(Verdict: 0/93 malicious)*
* [https://myview.holycross.ac.uk/](https://www.virustotal.com/gui/url/441ffb4d64469604ca66034dac84bb33c0cdc1d7ddc7748cc23c880c36499542) *(Verdict: 0/94 malicious)*
* [https://connect.holycross.ac.uk/](https://www.virustotal.com/gui/url/e2a21f5a82bd2ad8bce023c53bd0c1cff5772ac74bec9a6d21bf374dff17f032) *(Verdict: 0/95 malicious)*
* [https://prospectus.holycross.ac.uk/](https://www.virustotal.com/gui/url/678481190163168868719650dc9e2ec6b1e934e18ebfb543623c326a2d81079c) *(Verdict: 0/94 malicious)*

### 2. Historical IP Resolution Timeline
The domain [holycross.ac.uk](https://www.virustotal.com/gui/domain/holycross.ac.uk) shows normal hosting infrastructure progression over time without suspicious IP migration patterns:
* **July 25, 2023:** [34.252.223.54](https://www.virustotal.com/gui/ip-address/34.252.223.54) (AWS Cloud Hosting)
* **December 18, 2021:** [62.182.20.210](https://www.virustotal.com/gui/ip-address/62.182.20.210)
* **December 2, 2019:** [83.223.98.200](https://www.virustotal.com/gui/ip-address/83.223.98.200)
* **February 1, 2015:** [194.154.8.0](https://www.virustotal.com/gui/ip-address/194.154.8.0)

### 3. Subdomain Taxonomy
The identified subdomains align with standard operational functions of an educational institution:
* **Academic & Student Portals:** [my.holycross.ac.uk](https://www.virustotal.com/gui/domain/my.holycross.ac.uk), [prospectus.holycross.ac.uk](https://www.virustotal.com/gui/domain/prospectus.holycross.ac.uk), [hip.holycross.ac.uk](https://www.virustotal.com/gui/domain/hip.holycross.ac.uk)
* **HR & Business Applications:** [myview.holycross.ac.uk](https://www.virustotal.com/gui/domain/myview.holycross.ac.uk)
* **Development Services:** [connectdev.holycross.ac.uk](https://www.virustotal.com/gui/domain/connectdev.holycross.ac.uk), [myviewdev.holycross.ac.uk](https://www.virustotal.com/gui/domain/myviewdev.holycross.ac.uk)
* **Mail & Infrastructure Services:** [mail.holycross.ac.uk](https://www.virustotal.com/gui/domain/mail.holycross.ac.uk), [owa.holycross.ac.uk](https://www.virustotal.com/gui/domain/owa.holycross.ac.uk), [autodiscover.holycross.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.holycross.ac.uk), [extranet.holycross.ac.uk](https://www.virustotal.com/gui/domain/extranet.holycross.ac.uk)
* **Internal Naming / Legacy Servers:** [verdi.holycross.ac.uk](https://www.virustotal.com/gui/domain/verdi.holycross.ac.uk), [plato.holycross.ac.uk](https://www.virustotal.com/gui/domain/plato.holycross.ac.uk), [barcelona.holycross.ac.uk](https://www.virustotal.com/gui/domain/barcelona.holycross.ac.uk), [wap.holycross.ac.uk](https://www.virustotal.com/gui/domain/wap.holycross.ac.uk)

**Conclusion:** The infrastructure evaluated for [holycross.ac.uk](https://www.virustotal.com/gui/domain/holycross.ac.uk) exhibits a clean security posture with no indications of compromise or active threat involvement. Ongoing perimeter visibility and access governance remain recommended best practices.

---

## Target (DOMAIN): [holycross.ac.uk](https://www.virustotal.com/gui/domain/holycross.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://holycross.ac.uk/](https://www.virustotal.com/gui/url/5e8fdfbbfaaf1a7e483803e8b899f38ba7bccad6d726bab969696d4a5174604e) *(Verdict: 0/92 malicious)*
  - [https://holycross.ac.uk/](https://www.virustotal.com/gui/url/33c86d385a2304b58850312d20b031bc3ae145c7cd8e7b931a3ded1dc762b068) *(Verdict: 0/92 malicious)*
  - [https://www.holycross.ac.uk/](https://www.virustotal.com/gui/url/2ec327d3e08d3b38c76719a02bed067f96142a09b81eed7241a700d6e6ac0376) *(Verdict: 0/92 malicious)*
  - [http://www.holycross.ac.uk/](https://www.virustotal.com/gui/url/8a8a6e28d7fb8419a900509ed6f2b5c47b0bf0139f916ba2d58f85c8225a7f45) *(Verdict: 0/91 malicious)*
  - [http://myview.holycross.ac.uk/](https://www.virustotal.com/gui/url/3dbabb4479dfde5a90ef16e0acfd6c3e7e3cc78c057cde88bb30ff180e2c08ff) *(Verdict: 0/93 malicious)*
  - [https://connect.holycross.ac.uk/](https://www.virustotal.com/gui/url/e2a21f5a82bd2ad8bce023c53bd0c1cff5772ac74bec9a6d21bf374dff17f032) *(Verdict: 0/95 malicious)*
  - [https://prospectus.holycross.ac.uk/](https://www.virustotal.com/gui/url/678481190163168868719650dc9e2ec6b1e934e18ebfb543623c326a2d81079c) *(Verdict: 0/94 malicious)*
  - [https://myview.holycross.ac.uk/](https://www.virustotal.com/gui/url/441ffb4d64469604ca66034dac84bb33c0cdc1d7ddc7748cc23c880c36499542) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [34.252.223.54](https://www.virustotal.com/gui/ip-address/34.252.223.54) *(Date: 2023-07-25)*
  - [62.182.20.210](https://www.virustotal.com/gui/ip-address/62.182.20.210) *(Date: 2021-12-18)*
  - [83.223.98.200](https://www.virustotal.com/gui/ip-address/83.223.98.200) *(Date: 2019-12-02)*
  - [194.154.8.0](https://www.virustotal.com/gui/ip-address/194.154.8.0) *(Date: 2015-02-01)*
- **Subdomains**:
  - [connectdev.holycross.ac.uk](https://www.virustotal.com/gui/domain/connectdev.holycross.ac.uk)
  - [myviewdev.holycross.ac.uk](https://www.virustotal.com/gui/domain/myviewdev.holycross.ac.uk)
  - [holycross.ac.uk](https://www.virustotal.com/gui/domain/holycross.ac.uk)
  - [prospectus.holycross.ac.uk](https://www.virustotal.com/gui/domain/prospectus.holycross.ac.uk)
  - [wap.holycross.ac.uk](https://www.virustotal.com/gui/domain/wap.holycross.ac.uk)
  - [my.holycross.ac.uk](https://www.virustotal.com/gui/domain/my.holycross.ac.uk)
  - [verdi.holycross.ac.uk](https://www.virustotal.com/gui/domain/verdi.holycross.ac.uk)
  - [hip.holycross.ac.uk](https://www.virustotal.com/gui/domain/hip.holycross.ac.uk)
  - [plato.holycross.ac.uk](https://www.virustotal.com/gui/domain/plato.holycross.ac.uk)
  - [autodiscover.holycross.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.holycross.ac.uk)
  - [barcelona.holycross.ac.uk](https://www.virustotal.com/gui/domain/barcelona.holycross.ac.uk)
  - [extranet.holycross.ac.uk](https://www.virustotal.com/gui/domain/extranet.holycross.ac.uk)
  - [mail.holycross.ac.uk](https://www.virustotal.com/gui/domain/mail.holycross.ac.uk)
  - [myview.holycross.ac.uk](https://www.virustotal.com/gui/domain/myview.holycross.ac.uk)
  - [owa.holycross.ac.uk](https://www.virustotal.com/gui/domain/owa.holycross.ac.uk)
---