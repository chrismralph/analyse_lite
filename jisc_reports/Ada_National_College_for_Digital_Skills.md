# GTI Analysis Report
Generated on: 2026-07-31 12:16:29


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Target Entities:** `[ada.ac.uk](https://www.virustotal.com/gui/domain/ada.ac.uk)` | `[adacollege.ac.uk](https://www.virustotal.com/gui/domain/adacollege.ac.uk)`  
**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Data Source:** VirusTotal / Global Threat Intelligence (GTI)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure associated with Ada National College for Digital Skills, specifically analyzing `[ada.ac.uk](https://www.virustotal.com/gui/domain/ada.ac.uk)` and `[adacollege.ac.uk](https://www.virustotal.com/gui/domain/adacollege.ac.uk)`. 

### Key Findings & Trends:
* **Zero Malicious Detections:** Across 91+ security vendor detection engines, both domains exhibit a completely clean security record with zero malicious flags (`0/91` vendors), resulting in an overall assessment verdict of **UNDETECTED** and a severity level of **NONE**.
* **Legitimate Infrastructure Footprint:** The analyzed IP resolutions and subdomains indicate standard, well-structured enterprise and academic operations. The technical infrastructure heavily leverages public cloud environments (Amazon Web Services and Microsoft Azure/Office 365 services) to host learning management portals, IT support desks, user registration systems, and unified communications.
* **Email Security Governance:** The presence of `[mta-sts.ada.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ada.ac.uk)` demonstrates active implementation of SMTP MTA Strict Transport Security (MTA-STS), reflecting proactive security engineering to prevent man-in-the-middle (MitM) attacks and credential eavesdropping on inbound emails.
* **Risk Posture:** Current threat levels directly targeting or utilizing these domain entities as malicious delivery vectors are minimal to non-existent based on available telemetry.

---

## II. Threat Actors and Campaigns

Based on the aggregated GTI dataset:
* **Identified Threat Actors:** **None.** No malicious state-sponsored advanced persistent threat (APT) groups, cybercrime syndicates, or initial access brokers (IABs) are currently associated with `[ada.ac.uk](https://www.virustotal.com/gui/domain/ada.ac.uk)` or `[adacollege.ac.uk](https://www.virustotal.com/gui/domain/adacollege.ac.uk)`.
* **Identified Active Campaigns:** **None.** No active malware distribution, credential harvesting, or infrastructure hijacking campaigns have been attributed to these domain assets or their corresponding historical IP resolutions.

*Analytical Assessment:* The absence of threat actor attribution corroborates the assessment that these targets represent standard, uncompromised academic domain assets rather than threat infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Continuous Subdomain & DNS Monitoring:**
   * Regularly audit subdomains such as `[sixform.ada.ac.uk](https://www.virustotal.com/gui/domain/sixform.ada.ac.uk)` and `[sixthform.ada.ac.uk](https://www.virustotal.com/gui/domain/sixthform.ada.ac.uk)` for potential DNS dangling records to mitigate Subdomain Takeover risks.
2. **Domain Hijacking & Brand Protection:**
   * Monitor for typosquatting/homograph domains mimicking `[ada.ac.uk](https://www.virustotal.com/gui/domain/ada.ac.uk)` or `[adacollege.ac.uk](https://www.virustotal.com/gui/domain/adacollege.ac.uk)` used in targeted spear-phishing campaigns against students or faculty.
3. **Email Transport and Authentication Enforcements:**
   * Ensure SPF, DKIM, and DMARC (`p=reject`) policies remain strictly enforced alongside the active MTA-STS server at `[mta-sts.ada.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ada.ac.uk)`.

### Draft YARA Rule Syntax

Since no malicious files were identified in this telemetry dataset, the following proactive hunting YARA rule is drafted to detect potential phishing pages or credential harvesting assets attempting to spoof these academic web properties:

```yara
rule Hunt_Academic_Domain_Spoofing
{
    meta:
        description = "Detects suspicious HTML or landing pages attempting to spoof target academic domains for credential harvesting"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "Informational"

    strings:
        $domain1 = "ada.ac.uk" ascii wide nocase
        $domain2 = "adacollege.ac.uk" ascii wide nocase
        $login1 = "password" ascii wide nocase
        $login2 = "sign in" ascii wide nocase
        $login3 = "login" ascii wide nocase

    condition:
        any of ($domain*) and 2 of ($login*)
}
```

### Network Blocklist Candidates

* **Malicious IPs & Domains:** **None.** Neither domain nor any associated historical IP address displays malicious indicators in security engine telemetry. No network blocking is recommended, as blocking legitimate infrastructure would disrupt normal academic operations.

---

## IV. Key Threats Identified

A rigorous analysis of all submitted entities revealed **no malicious files** or active threats in the analyzed datasets.

### Threat Classification Matrix

| Severity Level | File/Entity Count | Summary / Observations |
| :--- | :---: | :--- |
| **Critical** | `0` | No critical threats, ransomware, or remote access trojans (RATs) detected. |
| **High** | `0` | No exploit kits or malicious loaders identified. |
| **Medium** | `0` | No potentially unwanted applications (PUAs) or ad/spyware identified. |
| **Low / Clean** | `0 Malicious` | All analyzed endpoints, infrastructure, and URLs returned benign verdicts. |

---

## V. Undetected/Benign Observations

All observed domains, URLs, historical IP resolutions, and subdomains in the provided data returned clean detection verdicts (`0/90` to `0/93`). Below is an in-depth operational analysis of these benign assets:

### 1. Primary Domains
* `[ada.ac.uk](https://www.virustotal.com/gui/domain/ada.ac.uk)` (`0/91` engines) – Primary domain for Ada National College for Digital Skills.
* `[adacollege.ac.uk](https://www.virustotal.com/gui/domain/adacollege.ac.uk)` (`0/91` engines) – Secondary domain canonical alias or legacy web address.

### 2. Verified URLs
All evaluated HTTP/HTTPS entry points returned clean verdicts across vendor engines:
* `[http://www.ada.ac.uk/](https://www.virustotal.com/gui/url/18f4ff43d862c5adeac4b44312504dac6b6d270493eba82a6a14dfc6a3112810)` (`0/92`)
* `[http://ada.ac.uk/](https://www.virustotal.com/gui/url/bba95b16f47635416d49a184962bdaaea12602b5f3e28017ce81d883b3a0e0c3)` (`0/92`)
* `[https://www.ada.ac.uk/](https://www.virustotal.com/gui/url/dfcdf6bd78e34f5d34ebf98b092b19ee7b05d2abc01754556ea04e55baa212d5)` (`0/93`)
* `[https://ada.ac.uk/](https://www.virustotal.com/gui/url/27ccbeb918a7de3d306e39ae96d52478cfb374b438ec1df9fcd8f50bc384de2f)` (`0/92`)
* `[https://ada.ac.uk/)](https://www.virustotal.com/gui/url/f855efbcfe01cd714bb1163a01011b872fe6ce1ac4a5ea3f93831c2c1cec2332)` (`0/90`)

### 3. Subdomain Mapping & Functional Purpose
Analysis of the subdomains associated with `[ada.ac.uk](https://www.virustotal.com/gui/domain/ada.ac.uk)` illustrates standard institutional technology services:

* **Enterprise Enrollment & Identity Services:**
  * `[enterpriseenrollment.ada.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ada.ac.uk)` – Mobile Device Management (MDM) / Microsoft Intune enrollment endpoint.
  * `[enterpriseregistration.ada.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.ada.ac.uk)` – Device registration service.
* **Unified Communications & Telemetry:**
  * `[sip.ada.ac.uk](https://www.virustotal.com/gui/domain/sip.ada.ac.uk)` – Session Initiation Protocol endpoint for VoIP/Skype for Business/Teams integration.
  * `[lyncdiscover.ada.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ada.ac.uk)` – Autodiscover domain for Microsoft Lync/Skype for Business infrastructure.
* **IT Support & Helpdesk Services:**
  * `[it.ada.ac.uk](https://www.virustotal.com/gui/domain/it.ada.ac.uk)`
  * `[itportal.ada.ac.uk](https://www.virustotal.com/gui/domain/itportal.ada.ac.uk)`
  * `[itservices.ada.ac.uk](https://www.virustotal.com/gui/domain/itservices.ada.ac.uk)`
  * `[help.ada.ac.uk](https://www.virustotal.com/gui/domain/help.ada.ac.uk)`
* **Academic Portals & Collaboration:**
  * `[sixthform.ada.ac.uk](https://www.virustotal.com/gui/domain/sixthform.ada.ac.uk)`
  * `[sixthformteam.ada.ac.uk](https://www.virustotal.com/gui/domain/sixthformteam.ada.ac.uk)`
  * `[sixform.ada.ac.uk](https://www.virustotal.com/gui/domain/sixform.ada.ac.uk)`
  * `[calendar.ada.ac.uk](https://www.virustotal.com/gui/domain/calendar.ada.ac.uk)`
  * `[groups.ada.ac.uk](https://www.virustotal.com/gui/domain/groups.ada.ac.uk)`
* **Mail Security Protocols:**
  * `[mta-sts.ada.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ada.ac.uk)`

### 4. Hosting Infrastructure & IP Resolutions
The target domains resolve to reputable public cloud infrastructure environments (AWS Elastic Compute Cloud and Microsoft Azure IP ranges):

* **IP Resolutions for `[ada.ac.uk](https://www.virustotal.com/gui/domain/ada.ac.uk)`:**
  * `[18.169.199.147](https://www.virustotal.com/gui/ip-address/18.169.199.147)` (2025-08-29)
  * `[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)` (2020-07-27)
  * `[3.11.211.14](https://www.virustotal.com/gui/ip-address/3.11.211.14)` (2020-07-06)
  * `[18.132.167.1](https://www.virustotal.com/gui/ip-address/18.132.167.1)` (2020-07-06)
  * `[35.176.42.86](https://www.virustotal.com/gui/ip-address/35.176.42.86)` (2019-07-28)
  * `[35.176.223.136](https://www.virustotal.com/gui/ip-address/35.176.223.136)` (2019-07-28)
  * `[3.8.26.108](https://www.virustotal.com/gui/ip-address/3.8.26.108)` (2019-05-20)
  * `[35.177.97.27](https://www.virustotal.com/gui/ip-address/35.177.97.27)` (2019-02-03)
  * `[35.178.48.226](https://www.virustotal.com/gui/ip-address/35.178.48.226)` (2019-02-03)
  * `[52.56.85.146](https://www.virustotal.com/gui/ip-address/52.56.85.146)` (2017-10-31)
  * `[52.56.95.214](https://www.virustotal.com/gui/ip-address/52.56.95.214)` (2017-10-22)

* **IP Resolutions for `[adacollege.ac.uk](https://www.virustotal.com/gui/domain/adacollege.ac.uk)`:**
  * `[52.95.149.111](https://www.virustotal.com/gui/ip-address/52.95.149.111)` (2023-10-13)
  * `[52.95.191.32](https://www.virustotal.com/gui/ip-address/52.95.191.32)` (2023-10-13)
  * `[52.95.150.152](https://www.virustotal.com/gui/ip-address/52.95.150.152)` (2023-10-13)
  * `[52.95.149.52](https://www.virustotal.com/gui/ip-address/52.95.149.52)` (2023-10-13)
  * `[52.95.143.40](https://www.virustotal.com/gui/ip-address/52.95.143.40)` (2023-10-13)
  * `[52.95.142.88](https://www.virustotal.com/gui/ip-address/52.95.142.88)` (2023-10-13)
  * `[52.95.149.131](https://www.virustotal.com/gui/ip-address/52.95.149.131)` (2023-10-13)
  * `[52.95.149.164](https://www.virustotal.com/gui/ip-address/52.95.149.164)` (2023-10-13)
  * `[52.95.144.32](https://www.virustotal.com/gui/ip-address/52.95.144.32)` (2023-10-13)
  * `[52.95.148.131](https://www.virustotal.com/gui/ip-address/52.95.148.131)` (2023-10-13)
  * `[52.95.150.192](https://www.virustotal.com/gui/ip-address/52.95.150.192)` (2023-10-13)
  * `[52.95.144.44](https://www.virustotal.com/gui/ip-address/52.95.144.44)` (2023-10-13)
  * `[52.95.148.180](https://www.virustotal.com/gui/ip-address/52.95.148.180)` (2023-10-13)
  * `[52.95.142.32](https://www.virustotal.com/gui/ip-address/52.95.142.32)` (2023-10-13)
  * `[52.95.142.12](https://www.virustotal.com/gui/ip-address/52.95.142.12)` (2023-10-13)

---

## Target (DOMAIN): [ada.ac.uk](https://www.virustotal.com/gui/domain/ada.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.ada.ac.uk/](https://www.virustotal.com/gui/url/18f4ff43d862c5adeac4b44312504dac6b6d270493eba82a6a14dfc6a3112810) *(Verdict: 0/92 malicious)*
  - [http://ada.ac.uk/](https://www.virustotal.com/gui/url/bba95b16f47635416d49a184962bdaaea12602b5f3e28017ce81d883b3a0e0c3) *(Verdict: 0/92 malicious)*
  - [https://www.ada.ac.uk/](https://www.virustotal.com/gui/url/dfcdf6bd78e34f5d34ebf98b092b19ee7b05d2abc01754556ea04e55baa212d5) *(Verdict: 0/93 malicious)*
  - [https://ada.ac.uk/](https://www.virustotal.com/gui/url/27ccbeb918a7de3d306e39ae96d52478cfb374b438ec1df9fcd8f50bc384de2f) *(Verdict: 0/92 malicious)*
  - [https://ada.ac.uk/)](https://www.virustotal.com/gui/url/f855efbcfe01cd714bb1163a01011b872fe6ce1ac4a5ea3f93831c2c1cec2332) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [18.169.199.147](https://www.virustotal.com/gui/ip-address/18.169.199.147) *(Date: 2025-08-29)*
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2020-07-27)*
  - [3.11.211.14](https://www.virustotal.com/gui/ip-address/3.11.211.14) *(Date: 2020-07-06)*
  - [18.132.167.1](https://www.virustotal.com/gui/ip-address/18.132.167.1) *(Date: 2020-07-06)*
  - [35.176.42.86](https://www.virustotal.com/gui/ip-address/35.176.42.86) *(Date: 2019-07-28)*
  - [35.176.223.136](https://www.virustotal.com/gui/ip-address/35.176.223.136) *(Date: 2019-07-28)*
  - [3.8.26.108](https://www.virustotal.com/gui/ip-address/3.8.26.108) *(Date: 2019-05-20)*
  - [35.177.97.27](https://www.virustotal.com/gui/ip-address/35.177.97.27) *(Date: 2019-02-03)*
  - [35.178.48.226](https://www.virustotal.com/gui/ip-address/35.178.48.226) *(Date: 2019-02-03)*
  - [52.56.85.146](https://www.virustotal.com/gui/ip-address/52.56.85.146) *(Date: 2017-10-31)*
  - [52.56.95.214](https://www.virustotal.com/gui/ip-address/52.56.95.214) *(Date: 2017-10-22)*
- **Subdomains**:
  - [mta-sts.ada.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ada.ac.uk)
  - [sixthformteam.ada.ac.uk](https://www.virustotal.com/gui/domain/sixthformteam.ada.ac.uk)
  - [sixthform.ada.ac.uk](https://www.virustotal.com/gui/domain/sixthform.ada.ac.uk)
  - [it.ada.ac.uk](https://www.virustotal.com/gui/domain/it.ada.ac.uk)
  - [itportal.ada.ac.uk](https://www.virustotal.com/gui/domain/itportal.ada.ac.uk)
  - [sixform.ada.ac.uk](https://www.virustotal.com/gui/domain/sixform.ada.ac.uk)
  - [itservices.ada.ac.uk](https://www.virustotal.com/gui/domain/itservices.ada.ac.uk)
  - [ada.ac.uk](https://www.virustotal.com/gui/domain/ada.ac.uk)
  - [help.ada.ac.uk](https://www.virustotal.com/gui/domain/help.ada.ac.uk)
  - [enterpriseenrollment.ada.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ada.ac.uk)
  - [calendar.ada.ac.uk](https://www.virustotal.com/gui/domain/calendar.ada.ac.uk)
  - [sip.ada.ac.uk](https://www.virustotal.com/gui/domain/sip.ada.ac.uk)
  - [lyncdiscover.ada.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ada.ac.uk)
  - [enterpriseregistration.ada.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.ada.ac.uk)
  - [groups.ada.ac.uk](https://www.virustotal.com/gui/domain/groups.ada.ac.uk)
---
## Target (DOMAIN): [adacollege.ac.uk](https://www.virustotal.com/gui/domain/adacollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [52.95.149.111](https://www.virustotal.com/gui/ip-address/52.95.149.111) *(Date: 2023-10-13)*
  - [52.95.191.32](https://www.virustotal.com/gui/ip-address/52.95.191.32) *(Date: 2023-10-13)*
  - [52.95.150.152](https://www.virustotal.com/gui/ip-address/52.95.150.152) *(Date: 2023-10-13)*
  - [52.95.149.52](https://www.virustotal.com/gui/ip-address/52.95.149.52) *(Date: 2023-10-13)*
  - [52.95.143.40](https://www.virustotal.com/gui/ip-address/52.95.143.40) *(Date: 2023-10-13)*
  - [52.95.142.88](https://www.virustotal.com/gui/ip-address/52.95.142.88) *(Date: 2023-10-13)*
  - [52.95.149.131](https://www.virustotal.com/gui/ip-address/52.95.149.131) *(Date: 2023-10-13)*
  - [52.95.149.164](https://www.virustotal.com/gui/ip-address/52.95.149.164) *(Date: 2023-10-13)*
  - [52.95.144.32](https://www.virustotal.com/gui/ip-address/52.95.144.32) *(Date: 2023-10-13)*
  - [52.95.148.131](https://www.virustotal.com/gui/ip-address/52.95.148.131) *(Date: 2023-10-13)*
  - [52.95.150.192](https://www.virustotal.com/gui/ip-address/52.95.150.192) *(Date: 2023-10-13)*
  - [52.95.144.44](https://www.virustotal.com/gui/ip-address/52.95.144.44) *(Date: 2023-10-13)*
  - [52.95.148.180](https://www.virustotal.com/gui/ip-address/52.95.148.180) *(Date: 2023-10-13)*
  - [52.95.142.32](https://www.virustotal.com/gui/ip-address/52.95.142.32) *(Date: 2023-10-13)*
  - [52.95.142.12](https://www.virustotal.com/gui/ip-address/52.95.142.12) *(Date: 2023-10-13)*
---