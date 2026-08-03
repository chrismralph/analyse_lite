# GTI Analysis Report
Generated on: 2026-07-31 13:09:57


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence & Risk Report

**Target Domain:** [hopwood.ac.uk](https://www.virustotal.com/gui/domain/hopwood.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Threat Severity:** NONE / LOW  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the target domain [hopwood.ac.uk](https://www.virustotal.com/gui/domain/hopwood.ac.uk), representing an educational institution (Hopwood Hall College). VirusTotal and Global Threat Intelligence (GTI) aggregated data currently shows **0 out of 91 security vendors** flagging the target domain as malicious, yielding an overall assessment verdict of **UNDETECTED** with a **NONE** threat severity classification.

Analysis of communicating infrastructure reveals active web portals, administrative services, and mail endpoints associated with the academic network. Associated endpoints, including primary web addresses and subdomains such as [https://www.hopwood.ac.uk/](https://www.virustotal.com/gui/url/b3f69de99bb662abf246ecad78c2d8ff93e25a62a1a8ad9851eceaa70a6f0f54) and [https://prospect.hopwood.ac.uk/](https://www.virustotal.com/gui/url/801b31fba48c36cb41ff6f0e57866a4d450682d84d39975e2a9bcf65a9ae1c52), demonstrate consistent clean verdicts across security scanners. Furthermore, communicating files observed in relation to this domain, specifically [9aa8ea649fea (9aa8ea649fea...)](https://www.virustotal.com/gui/file/9aa8ea649feade76956dec9d46e2fab668952cb4fdedade8d3f7c3b4faf53d61) and [ad5f252c1f8b (ad5f252c1f8b...)](https://www.virustotal.com/gui/file/ad5f252c1f8b968e807819347ebf48688242639254b351ae29c84a14bc624862), maintain 0/72 vendor detection scores. 

While no active compromise or malicious activity was observed during this analysis, educational infrastructure often experiences targeted phishing attempts, credential harvest attempts targeting services like Outlook Web App ([owa.hopwood.ac.uk](https://www.virustotal.com/gui/domain/owa.hopwood.ac.uk)), and external surface exposure. Proactive attack surface management and continuous monitoring are recommended to maintain network hygiene.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis
Currently, there is **no explicit attribution to known Threat Actors or active Cyber Crime Campaigns** associated with [hopwood.ac.uk](https://www.virustotal.com/gui/domain/hopwood.ac.uk) within the analyzed telemetry. 

* **Contextual Threat Landscape:** Higher education institutions are historically targeted by opportunistic threat actors (e.g., Initial Access Brokers, Ransomware-as-a-Service affiliates) and credential harvesting campaigns utilizing compromised web applications or open mail portals.
* **Surface Exposure Analysis:** Subdomains such as [owa.hopwood.ac.uk](https://www.virustotal.com/gui/domain/owa.hopwood.ac.uk), [mail2.hopwood.ac.uk](https://www.virustotal.com/gui/domain/mail2.hopwood.ac.uk), and database portal endpoints such as [ebs4portal-sqllive.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ebs4portal-sqllive.hopwood.ac.uk) represent critical services that threat actors typically target during recon phases. Additionally, URLs containing explicit user ID parameters, such as [https://293771@student.hopwood.ac.uk/](https://www.virustotal.com/gui/url/68e73c5a5c042d3c554438f5b1d62a71cf7eb78f59099928386a332a0ce1a0f4), are typical markers examined during phishing campaign telemetry.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Management:** Decommission or restrict internet access to legacy or sensitive internal subdomains, such as [localhost.hopwood.ac.uk](https://www.virustotal.com/gui/domain/localhost.hopwood.ac.uk), [tmg.hopwood.ac.uk](https://www.virustotal.com/gui/domain/tmg.hopwood.ac.uk), and raw database interfaces like [ebs4portal-sqllive.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ebs4portal-sqllive.hopwood.ac.uk).
2. **Authentication Hardening:** Ensure Multi-Factor Authentication (MFA) is strictly enforced across all webmail gateways including [owa.hopwood.ac.uk](https://www.virustotal.com/gui/domain/owa.hopwood.ac.uk) and [mymail.hopwood.ac.uk](https://www.virustotal.com/gui/domain/mymail.hopwood.ac.uk).
3. **Legacy Infrastructure Auditing:** Audit historical IP resolutions, specifically [85.92.72.27](https://www.virustotal.com/gui/ip-address/85.92.72.27), [88.80.189.216](https://www.virustotal.com/gui/ip-address/88.80.189.216), and [46.20.226.181](https://www.virustotal.com/gui/ip-address/46.20.226.181), to verify that no orphaned DNS records point to unmanaged external IP space.

### YARA Rule Signature

```yara
rule Suspicious_Academic_Credential_Phishing_Pattern {
    meta:
        description = "Detects embedded user credential patterns or suspicious strings pointing to sensitive target infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain_target = "hopwood.ac.uk" ascii wide nocase
        $mail_portal1  = "owa.hopwood.ac.uk" ascii wide nocase
        $mail_portal2  = "mymail.hopwood.ac.uk" ascii wide nocase
        $user_uri      = "student.hopwood.ac.uk" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and any of ($domain_target, $mail_portal1, $mail_portal2, $user_uri)
}
```

### Network Monitoring & Infrastructure Candidates
While no domains or IPs in this dataset are actively flagged as malicious by AV engines, the following infrastructure components are recommended for proactive security log monitoring:

* **Associated Resolution IPs:**
  * [85.92.72.27](https://www.virustotal.com/gui/ip-address/85.92.72.27) (Historical Resolution: 2023-07-17)
  * [88.80.189.216](https://www.virustotal.com/gui/ip-address/88.80.189.216) (Historical Resolution: 2019-12-04)
  * [46.20.226.181](https://www.virustotal.com/gui/ip-address/46.20.226.181) (Historical Resolution: 2016-09-06)
* **High-Value Subdomain Monitoring:**
  * [owa.hopwood.ac.uk](https://www.virustotal.com/gui/domain/owa.hopwood.ac.uk)
  * [ebs4portal-sqllive.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ebs4portal-sqllive.hopwood.ac.uk)
  * [ftp.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ftp.hopwood.ac.uk)
  * [ebsrestwebservices-ebsmaytaslink.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices-ebsmaytaslink.hopwood.ac.uk)

---

## IV. Key Threats Identified

Detailed threat analysis by severity level based on VirusTotal vendor detections and security risk assessment:

### Critical Severity Threats
* *No threats identified in this category.*

### High Severity Threats
* *No threats identified in this category.*

### Medium / Low / Informational Severity Threats
* **Communicating File Assessment:**
  * **File Hash:** [9aa8ea649fea (9aa8ea649fea...)](https://www.virustotal.com/gui/file/9aa8ea649feade76956dec9d46e2fab668952cb4fdedade8d3f7c3b4faf53d61)  
    * **Detection Ratio:** 0/72  
    * **Analysis:** The file has registered communications with the target infrastructure. Given its clean detection record, it currently presents no confirmed threat, though endpoints executing this sample should be observed for legitimate software alignment.
  * **File Hash:** [ad5f252c1f8b (ad5f252c1f8b...)](https://www.virustotal.com/gui/file/ad5f252c1f8b968e807819347ebf48688242639254b351ae29c84a14bc624862)  
    * **Detection Ratio:** 0/72  
    * **Analysis:** Similar to the item above, this file maintains an undetected status across all engines and is evaluated as benign operational traffic.
* **Credential-Embedded URL Observation:**
  * **URL:** [https://293771@student.hopwood.ac.uk/](https://www.virustotal.com/gui/url/68e73c5a5c042d3c554438f5b1d62a71cf7eb78f59099928386a332a0ce1a0f4)  
    * **Detection Ratio:** 0/97  
    * **Analysis:** The URL contains an explicit user identifier prefixed to the hostname (`293771@`). While flagged 0/97 malicious, inline credential syntax can occasionally indicate URL obfuscation techniques or automated user-session redirection scripts.

---

## V. Undetected / Benign Observations

All observed primary web endpoints, subdomains, and communicating URLs for [hopwood.ac.uk](https://www.virustotal.com/gui/domain/hopwood.ac.uk) were confirmed **UNDETECTED** by security vendors. Below is the detailed breakdown of benign observations:

### Verified Clean URLs
* [http://www.hopwood.ac.uk/](https://www.virustotal.com/gui/url/297eafad9a77279a2e63c5bce7893a92103b98a7be66ccdfe40ad734fd9a2e0d) (0/92 malicious)
* [https://www.hopwood.ac.uk/](https://www.virustotal.com/gui/url/b3f69de99bb662abf246ecad78c2d8ff93e25a62a1a8ad9851eceaa70a6f0f54) (0/92 malicious)
* [https://hopwood.ac.uk/](https://www.virustotal.com/gui/url/cc441499ae08d118d2a48b3a74b7dfd5c034b1816e583af649e0fc3c9e4976ab) (0/93 malicious)
* [http://student.hopwood.ac.uk/](https://www.virustotal.com/gui/url/b6cc83f6e83820e4d76ea06edd25e928e48839dfdb3fcdd96958de9811f9a71a) (0/95 malicious)
* [https://prospect.hopwood.ac.uk/](https://www.virustotal.com/gui/url/801b31fba48c36cb41ff6f0e57866a4d450682d84d39975e2a9bcf65a9ae1c52) (0/98 malicious)
* [http://hopwood.ac.uk/](https://www.virustotal.com/gui/url/ace5eb201330f5b3f148b47dd570f5cf40941ea3efefeb645848f1a1608d0dc7) (0/93 malicious)
* [https://ontrackwbl.hopwood.ac.uk/](https://www.virustotal.com/gui/url/57bb0ffa5124999211c4a0b0c611a0014074394df9d88170ed420203ab5de6f9) (0/97 malicious)

### Identified Active Subdomains
The target domain manages several subdomains categorized into specific administrative, technical, and student services:
* **Mail & Authentication Services:** [mymail.hopwood.ac.uk](https://www.virustotal.com/gui/domain/mymail.hopwood.ac.uk), [mail2.hopwood.ac.uk](https://www.virustotal.com/gui/domain/mail2.hopwood.ac.uk), [owa.hopwood.ac.uk](https://www.virustotal.com/gui/domain/owa.hopwood.ac.uk)
* **API & Database Interfaces:** [ebsrestwebservices-ebsmaytaslink.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices-ebsmaytaslink.hopwood.ac.uk), [ebs4portal-sqllive.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ebs4portal-sqllive.hopwood.ac.uk)
* **Student & Learning Portals:** [ontrackwbl.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ontrackwbl.hopwood.ac.uk), [elc.hopwood.ac.uk](https://www.virustotal.com/gui/domain/elc.hopwood.ac.uk), [middautolib1.hopwood.ac.uk](https://www.virustotal.com/gui/domain/middautolib1.hopwood.ac.uk)
* **Commercial & Public Interfaces:** [shop.hopwood.ac.uk](https://www.virustotal.com/gui/domain/shop.hopwood.ac.uk), [splash.hopwood.ac.uk](https://www.virustotal.com/gui/domain/splash.hopwood.ac.uk)
* **Network & Infrastructure Routing:** [ftp.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ftp.hopwood.ac.uk), [sip.hopwood.ac.uk](https://www.virustotal.com/gui/domain/sip.hopwood.ac.uk), [tmg.hopwood.ac.uk](https://www.virustotal.com/gui/domain/tmg.hopwood.ac.uk), [localhost.hopwood.ac.uk](https://www.virustotal.com/gui/domain/localhost.hopwood.ac.uk)

### Historical IP Resolutions
The domain [hopwood.ac.uk](https://www.virustotal.com/gui/domain/hopwood.ac.uk) has historically resolved to the following IP addresses:
* [85.92.72.27](https://www.virustotal.com/gui/ip-address/85.92.72.27) *(Recorded: July 17, 2023)*
* [88.80.189.216](https://www.virustotal.com/gui/ip-address/88.80.189.216) *(Recorded: December 04, 2019)*
* [46.20.226.181](https://www.virustotal.com/gui/ip-address/46.20.226.181) *(Recorded: September 06, 2016)*

---

## Target (DOMAIN): [hopwood.ac.uk](https://www.virustotal.com/gui/domain/hopwood.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.hopwood.ac.uk/](https://www.virustotal.com/gui/url/297eafad9a77279a2e63c5bce7893a92103b98a7be66ccdfe40ad734fd9a2e0d) *(Verdict: 0/92 malicious)*
  - [https://www.hopwood.ac.uk/](https://www.virustotal.com/gui/url/b3f69de99bb662abf246ecad78c2d8ff93e25a62a1a8ad9851eceaa70a6f0f54) *(Verdict: 0/92 malicious)*
  - [https://hopwood.ac.uk/](https://www.virustotal.com/gui/url/cc441499ae08d118d2a48b3a74b7dfd5c034b1816e583af649e0fc3c9e4976ab) *(Verdict: 0/93 malicious)*
  - [http://student.hopwood.ac.uk/](https://www.virustotal.com/gui/url/b6cc83f6e83820e4d76ea06edd25e928e48839dfdb3fcdd96958de9811f9a71a) *(Verdict: 0/95 malicious)*
  - [https://293771@student.hopwood.ac.uk/](https://www.virustotal.com/gui/url/68e73c5a5c042d3c554438f5b1d62a71cf7eb78f59099928386a332a0ce1a0f4) *(Verdict: 0/97 malicious)*
  - [https://prospect.hopwood.ac.uk/](https://www.virustotal.com/gui/url/801b31fba48c36cb41ff6f0e57866a4d450682d84d39975e2a9bcf65a9ae1c52) *(Verdict: 0/98 malicious)*
  - [http://hopwood.ac.uk/](https://www.virustotal.com/gui/url/ace5eb201330f5b3f148b47dd570f5cf40941ea3efefeb645848f1a1608d0dc7) *(Verdict: 0/93 malicious)*
  - [https://ontrackwbl.hopwood.ac.uk/](https://www.virustotal.com/gui/url/57bb0ffa5124999211c4a0b0c611a0014074394df9d88170ed420203ab5de6f9) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [9aa8ea649fea (9aa8ea649fea...)](https://www.virustotal.com/gui/file/9aa8ea649feade76956dec9d46e2fab668952cb4fdedade8d3f7c3b4faf53d61) *(Verdict: 0/72 malicious)*
  - [ad5f252c1f8b (ad5f252c1f8b...)](https://www.virustotal.com/gui/file/ad5f252c1f8b968e807819347ebf48688242639254b351ae29c84a14bc624862) *(Verdict: 0/72 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.27](https://www.virustotal.com/gui/ip-address/85.92.72.27) *(Date: 2023-07-17)*
  - [88.80.189.216](https://www.virustotal.com/gui/ip-address/88.80.189.216) *(Date: 2019-12-04)*
  - [46.20.226.181](https://www.virustotal.com/gui/ip-address/46.20.226.181) *(Date: 2016-09-06)*
- **Subdomains**:
  - [ebsrestwebservices-ebsmaytaslink.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices-ebsmaytaslink.hopwood.ac.uk)
  - [ontrackwbl.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ontrackwbl.hopwood.ac.uk)
  - [mymail.hopwood.ac.uk](https://www.virustotal.com/gui/domain/mymail.hopwood.ac.uk)
  - [shop.hopwood.ac.uk](https://www.virustotal.com/gui/domain/shop.hopwood.ac.uk)
  - [hopwood.ac.uk](https://www.virustotal.com/gui/domain/hopwood.ac.uk)
  - [middautolib1.hopwood.ac.uk](https://www.virustotal.com/gui/domain/middautolib1.hopwood.ac.uk)
  - [mail2.hopwood.ac.uk](https://www.virustotal.com/gui/domain/mail2.hopwood.ac.uk)
  - [elc.hopwood.ac.uk](https://www.virustotal.com/gui/domain/elc.hopwood.ac.uk)
  - [ftp.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ftp.hopwood.ac.uk)
  - [sip.hopwood.ac.uk](https://www.virustotal.com/gui/domain/sip.hopwood.ac.uk)
  - [localhost.hopwood.ac.uk](https://www.virustotal.com/gui/domain/localhost.hopwood.ac.uk)
  - [tmg.hopwood.ac.uk](https://www.virustotal.com/gui/domain/tmg.hopwood.ac.uk)
  - [ebs4portal-sqllive.hopwood.ac.uk](https://www.virustotal.com/gui/domain/ebs4portal-sqllive.hopwood.ac.uk)
  - [owa.hopwood.ac.uk](https://www.virustotal.com/gui/domain/owa.hopwood.ac.uk)
  - [splash.hopwood.ac.uk](https://www.virustotal.com/gui/domain/splash.hopwood.ac.uk)
---