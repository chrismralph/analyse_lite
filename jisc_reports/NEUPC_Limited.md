# GTI Analysis Report
Generated on: 2026-07-31 13:22:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `neupc.ac.uk`

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Subject:** [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk) (North Eastern Universities Purchasing Consortium), an educational sector infrastructure asset. As of July 31, 2026, global security vendor telemetry yields a verdict of **0/91 (UNDETECTED)** with a overall **NONE** severity rating. 

Despite the primary domain returning benign scores across all participating detection engines, secondary infrastructure relationships and artifact correlations warrant proactive monitoring. Specifically, telemetry reveals a high degree of correlation between the main web asset and 14 distinct file artifacts sharing an identical web favicon hash. Additionally, operational telemetry recorded a purchase order document—[PO_82_2301442_0_US.pdf (d5c94d24b3a2...)](https://www.virustotal.com/gui/file/d5c94d24b3a2071f72dafb716094d4746a03f07a954076b661ca448ce5a8cf47)—communicating with the target infrastructure. While this PDF currently maintains a **0/74** benign detection ratio, procurement-themed communications are high-value vectors for spear-phishing, business email compromise (BEC), and supply chain fraud.

The domain's resolution history reflects standard modern web architecture transitioning from regional hosting providers (`91.208.99.12`, `178.32.53.147`) to Cloudflare reverse-proxy infrastructure (`104.21.25.2`, `172.67.221.131`, `104.31.93.9`, `104.31.92.9`). Subdomain analysis reveals extensive integration with Microsoft Unified Communications (Skype for Business / Teams PSTN endpoints).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the present time, **no specific Advanced Persistent Threat (APT) group or known financially motivated threat actor** is directly linked to [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk) within this dataset. 

### Campaign Analysis
No named malicious campaigns were identified in direct association with [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk). However, threat intelligence highlights two critical potential operational risk vectors:

1. **Brand Impersonation & Favicon Correlation:** A cluster of 14 file artifacts share the exact favicon fingerprint of [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk). In threat hunting methodologies, shared favicon hashes (MMH3 / SHA-256) across disparate hosted files frequently indicate lookalike sites, phishing kits, or cloned portal assets deployed by adversary infrastructure to harvest credentials from higher education purchasing personnel.
2. **Procurement Lure Vectors:** The presence of outbound communications associated with procurement documents such as [PO_82_2301442_0_US.pdf (d5c94d24b3a2...)](https://www.virustotal.com/gui/file/d5c94d24b3a2071f72dafb716094d4746a03f07a954076b661ca448ce5a8cf47) fits established patterns of procurement-themed social engineering. Higher education consortiums process high volumes of financial transactions, making their brand highly attractive for adversary-controlled BEC and invoice manipulation campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Favicon Correlation Audit:** Investigate all 14 correlated lookalike file hashes to verify whether external domains are hosting cloned versions of the NEUPC web portal for phishing purposes.
2. **Subdomain Security Enforcement:** Secure all exposed unified communication subdomains (e.g., [sip.neupc.ac.uk](https://www.virustotal.com/gui/domain/sip.neupc.ac.uk), [lyncdiscover.neupc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.neupc.ac.uk)) with robust SIP/VoIP authentication and multi-factor authentication (MFA) to prevent telephony interception or abuse.
3. **Email Security Controls:** Ensure strict SPF, DKIM, and DMARC (`p=reject`) policies are enforced for [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk) to prevent domain spoofing in fake purchase order emails.
4. **Network Perimeter Monitoring:** Filter or inspect traffic attempting to reach legacy IP resolutions that fall outside CDN protections.

### YARA Detection Rules
The following YARA rule is designed to detect procurement-themed PDF lures that embed references to the target consortium domain or emulate purchase order document structures:

```yara
rule Suspicious_Procurement_PDF_Lure {
    meta:
        description = "Detects PDF procurement lures referencing educational consortium infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis - neupc.ac.uk"
        severity = "Medium"
    strings:
        $pdf_magic = { 25 50 44 46 2D }
        $str_po = "PO_" ascii wide
        $str_domain = "neupc.ac.uk" ascii wide nocase
        $str_uri = "/URI" ascii
        $str_openaction = "/OpenAction" ascii
    condition:
        $pdf_magic at 0 and ($str_po or $str_domain) and ($str_uri or $str_openaction)
}
```

### Network Blocklist Candidates
*Note: Cloudflare IPs represent shared CDN infrastructure; blocking should occur at the URL/HTTP host level rather than network-wide IP blocks to prevent collateral impact.*

#### Malicious / Suspicious Infrastructure Candidates
* **Domains & Subdomains:**
  * [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk) *(Monitor for anomalous subdomains)*
  * [forum.neupc.ac.uk](https://www.virustotal.com/gui/domain/forum.neupc.ac.uk) *(Inspect web forum application layer for vulnerability exploitation)*
* **Legacy & Dedicated Historical IP Addresses:**
  * [178.32.53.147](https://www.virustotal.com/gui/ip-address/178.32.53.147) (OVH Hosting - Historical)
  * [91.208.99.12](https://www.virustotal.com/gui/ip-address/91.208.99.12) (UK Dedicated Hosting - Historical)
* **CDN Infrastructure (Shared - Domain Level Inspection Required):**
  * [104.21.25.2](https://www.virustotal.com/gui/ip-address/104.21.25.2)
  * [172.67.221.131](https://www.virustotal.com/gui/ip-address/172.67.221.131)
  * [104.31.93.9](https://www.virustotal.com/gui/ip-address/104.31.93.9)
  * [104.31.92.9](https://www.virustotal.com/gui/ip-address/104.31.92.9)

---

## IV. Key Threats Identified

### Severity: Critical / High
*No confirmed Critical or High severity malicious threats were identified in this telemetry dataset.*

### Severity: Medium (Correlated Lookalike & Icon Hash Analysis)
A total of 14 file artifacts were detected sharing the exact web favicon of [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk). Favicon matching is a primary telemetry metric used to identify rogue brand assets or shared web templates:

* [f33becb49dcb7b952a4eb1b1379966aaf1668c096b15319e90ca92143e025aea](https://www.virustotal.com/gui/file/f33becb49dcb7b952a4eb1b1379966aaf1668c096b15319e90ca92143e025aea)
* [9ec8b2cff7d132fdfed3944b482f747c2167b262110415546879c24a4a4112f4](https://www.virustotal.com/gui/file/9ec8b2cff7d132fdfed3944b482f747c2167b262110415546879c24a4a4112f4)
* [45102b3b30412f2ee07d52aac573b7c24fed82c3b7a54409ef2f197acfa8d7c6](https://www.virustotal.com/gui/file/45102b3b30412f2ee07d52aac573b7c24fed82c3b7a54409ef2f197acfa8d7c6)
* [cdde34b07fd2082499435e2601a3f95e2ed4fe63ca92d4aa8715a6b0a75759f7](https://www.virustotal.com/gui/file/cdde34b07fd2082499435e2601a3f95e2ed4fe63ca92d4aa8715a6b0a75759f7)
* [90e2545c6a337d94a2aad44ccd62787da8796bbd4a0c23600bf6f5b0d054e155](https://www.virustotal.com/gui/file/90e2545c6a337d94a2aad44ccd62787da8796bbd4a0c23600bf6f5b0d054e155)
* [7b955c7544331ef5cbe9033164f2ad74e4af28d0c15f2b2b697c30745ea04c6e](https://www.virustotal.com/gui/file/7b955c7544331ef5cbe9033164f2ad74e4af28d0c15f2b2b697c30745ea04c6e)
* [248d3e3152dad82ad0954fc9c5c57e3b26898f519c8607d2cfe900bbe9fdb77b](https://www.virustotal.com/gui/file/248d3e3152dad82ad0954fc9c5c57e3b26898f519c8607d2cfe900bbe9fdb77b)
* [53381b1826c5f3cca871e383cdf4d22978583834f8c7a0f4f0a7e1fb33fafbcc](https://www.virustotal.com/gui/file/53381b1826c5f3cca871e383cdf4d22978583834f8c7a0f4f0a7e1fb33fafbcc)
* [3950b23d5be0278f9a97355fddd2a17ec9391551c352a3871bc7618c378880c8](https://www.virustotal.com/gui/file/3950b23d5be0278f9a97355fddd2a17ec9391551c352a3871bc7618c378880c8)
* [e849615d87767fd96b6394adb1cd41aa2a75d3796c556cf318a2b98c66fa751c](https://www.virustotal.com/gui/file/e849615d87767fd96b6394adb1cd41aa2a75d3796c556cf318a2b98c66fa751c)
* [206cef80f7568cac6f8da3436c0d398a7bb21ccf5012e5b67515ae5b412016a1](https://www.virustotal.com/gui/file/206cef80f7568cac6f8da3436c0d398a7bb21ccf5012e5b67515ae5b412016a1)
* [a81e57d8fac488957307c18e5c282f2b34d445a2c0f3207b579b160374bbffdf](https://www.virustotal.com/gui/file/a81e57d8fac488957307c18e5c282f2b34d445a2c0f3207b579b160374bbffdf)
* [49ab19e1ab45240ec2f5f9ad667a6a7c6a7e7716e351eedb3af4d117c2ec1996](https://www.virustotal.com/gui/file/49ab19e1ab45240ec2f5f9ad667a6a7c6a7e7716e351eedb3af4d117c2ec1996)
* [0dd0554404f811b878382503fc121e40eabb08a8ed7bed592724f0d798cf888c](https://www.virustotal.com/gui/file/0dd0554404f811b878382503fc121e40eabb08a8ed7bed592724f0d798cf888c)

### Severity: Low / Informational
* **Communicating Document File:** [PO_82_2301442_0_US.pdf (d5c94d24b3a2...)](https://www.virustotal.com/gui/file/d5c94d24b3a2071f72dafb716094d4746a03f07a954076b661ca448ce5a8cf47) (Verdict: 0/74 malicious). This document directly communicates with the domain structure and represents a standard business operation, but should remain subject to document analysis controls.

---

## V. Undetected/Benign Observations

### Verified Benign Infrastructure & Web Endpoints
All evaluated root web URLs and legitimate organizational pages maintain a clean detection profile across security engines:
* [https://neupc.ac.uk/](https://www.virustotal.com/gui/url/b00abdd891bf6006e0595732d954b9087921cb690d2c08737b458cdd438328fd) *(0/94 malicious)*
* [https://www.neupc.ac.uk/](https://www.virustotal.com/gui/url/b33b18eea628fd13895421d469ee6bf5c3c8d4a48306411720a034688300d2cc) *(0/98 malicious)*
* [https://neupc.ac.uk/news/newcastle-university-times-higher-education-award-2021-for-outstanding-estates-team](https://www.virustotal.com/gui/url/8fc30f4f4041ca23174f0a2c1ffab6e4725dbbaca680d2f69d0d527a0fd2c4f9) *(0/90 malicious)*
* [https://neupc.ac.uk/agreements](https://www.virustotal.com/gui/url/bcf29d9f05bb955106756fd70f353ad3f54c7952769e972e30fd640973a58baf) *(0/93 malicious)*
* [http://neupc.ac.uk/](https://www.virustotal.com/gui/url/ae5efd6b8aec258a575e82c2ae8740498a1a5d7b4de500c7ff609e11326a29a1) *(0/89 malicious)*

### Subdomain Architecture Analysis
Analysis of registered subdomains confirms standardized organizational operations, primarily focused on web collaboration tools and Microsoft Lync/Skype for Business/Teams PSTN routing:
* [forum.neupc.ac.uk](https://www.virustotal.com/gui/domain/forum.neupc.ac.uk) – Internal or public discussion platform.
* [lyncdiscover.neupc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.neupc.ac.uk) – Auto-discovery endpoint for Microsoft Lync/Skype for Business clients.
* [sip.neupc.ac.uk](https://www.virustotal.com/gui/domain/sip.neupc.ac.uk) – Session Initiation Protocol (SIP) endpoint for VoIP communications.
* Telephony Infrastructure: [teamspstn1.neupc.ac.uk](https://www.virustotal.com/gui/domain/teamspstn1.neupc.ac.uk), [teamspstn2.neupc.ac.uk](https://www.virustotal.com/gui/domain/teamspstn2.neupc.ac.uk), [skypepstn.neupc.ac.uk](https://www.virustotal.com/gui/domain/skypepstn.neupc.ac.uk), [skypepstn1.neupc.ac.uk](https://www.virustotal.com/gui/domain/skypepstn1.neupc.ac.uk), [skypepstn2.neupc.ac.uk](https://www.virustotal.com/gui/domain/skypepstn2.neupc.ac.uk), and [www.neupc.ac.uk](https://www.virustotal.com/gui/domain/www.neupc.ac.uk).

**Conclusion:** The subject asset [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk) displays no direct indicators of compromise. Defense teams should focus on routine monitoring of shared favicon hashes to detect potential external phishing clones targeting higher education procurement networks.

---

## Target (DOMAIN): [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [f33becb49dcb7b952a4eb1b1379966aaf1668c096b15319e90ca92143e025aea](https://www.virustotal.com/gui/file/f33becb49dcb7b952a4eb1b1379966aaf1668c096b15319e90ca92143e025aea) (Type: FILE)
  - [9ec8b2cff7d132fdfed3944b482f747c2167b262110415546879c24a4a4112f4](https://www.virustotal.com/gui/file/9ec8b2cff7d132fdfed3944b482f747c2167b262110415546879c24a4a4112f4) (Type: FILE)
  - [45102b3b30412f2ee07d52aac573b7c24fed82c3b7a54409ef2f197acfa8d7c6](https://www.virustotal.com/gui/file/45102b3b30412f2ee07d52aac573b7c24fed82c3b7a54409ef2f197acfa8d7c6) (Type: FILE)
  - [cdde34b07fd2082499435e2601a3f95e2ed4fe63ca92d4aa8715a6b0a75759f7](https://www.virustotal.com/gui/file/cdde34b07fd2082499435e2601a3f95e2ed4fe63ca92d4aa8715a6b0a75759f7) (Type: FILE)
  - [90e2545c6a337d94a2aad44ccd62787da8796bbd4a0c23600bf6f5b0d054e155](https://www.virustotal.com/gui/file/90e2545c6a337d94a2aad44ccd62787da8796bbd4a0c23600bf6f5b0d054e155) (Type: FILE)
  - [7b955c7544331ef5cbe9033164f2ad74e4af28d0c15f2b2b697c30745ea04c6e](https://www.virustotal.com/gui/file/7b955c7544331ef5cbe9033164f2ad74e4af28d0c15f2b2b697c30745ea04c6e) (Type: FILE)
  - [248d3e3152dad82ad0954fc9c5c57e3b26898f519c8607d2cfe900bbe9fdb77b](https://www.virustotal.com/gui/file/248d3e3152dad82ad0954fc9c5c57e3b26898f519c8607d2cfe900bbe9fdb77b) (Type: FILE)
  - [53381b1826c5f3cca871e383cdf4d22978583834f8c7a0f4f0a7e1fb33fafbcc](https://www.virustotal.com/gui/file/53381b1826c5f3cca871e383cdf4d22978583834f8c7a0f4f0a7e1fb33fafbcc) (Type: FILE)
  - [3950b23d5be0278f9a97355fddd2a17ec9391551c352a3871bc7618c378880c8](https://www.virustotal.com/gui/file/3950b23d5be0278f9a97355fddd2a17ec9391551c352a3871bc7618c378880c8) (Type: FILE)
  - [e849615d87767fd96b6394adb1cd41aa2a75d3796c556cf318a2b98c66fa751c](https://www.virustotal.com/gui/file/e849615d87767fd96b6394adb1cd41aa2a75d3796c556cf318a2b98c66fa751c) (Type: FILE)
  - [206cef80f7568cac6f8da3436c0d398a7bb21ccf5012e5b67515ae5b412016a1](https://www.virustotal.com/gui/file/206cef80f7568cac6f8da3436c0d398a7bb21ccf5012e5b67515ae5b412016a1) (Type: FILE)
  - [a81e57d8fac488957307c18e5c282f2b34d445a2c0f3207b579b160374bbffdf](https://www.virustotal.com/gui/file/a81e57d8fac488957307c18e5c282f2b34d445a2c0f3207b579b160374bbffdf) (Type: FILE)
  - [49ab19e1ab45240ec2f5f9ad667a6a7c6a7e7716e351eedb3af4d117c2ec1996](https://www.virustotal.com/gui/file/49ab19e1ab45240ec2f5f9ad667a6a7c6a7e7716e351eedb3af4d117c2ec1996) (Type: FILE)
  - [0dd0554404f811b878382503fc121e40eabb08a8ed7bed592724f0d798cf888c](https://www.virustotal.com/gui/file/0dd0554404f811b878382503fc121e40eabb08a8ed7bed592724f0d798cf888c) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://neupc.ac.uk/](https://www.virustotal.com/gui/url/b00abdd891bf6006e0595732d954b9087921cb690d2c08737b458cdd438328fd) *(Verdict: 0/94 malicious)*
  - [https://www.neupc.ac.uk/](https://www.virustotal.com/gui/url/b33b18eea628fd13895421d469ee6bf5c3c8d4a48306411720a034688300d2cc) *(Verdict: 0/98 malicious)*
  - [https://neupc.ac.uk/news/newcastle-university-times-higher-education-award-2021-for-outstanding-estates-team](https://www.virustotal.com/gui/url/8fc30f4f4041ca23174f0a2c1ffab6e4725dbbaca680d2f69d0d527a0fd2c4f9) *(Verdict: 0/90 malicious)*
  - [https://neupc.ac.uk/agreements](https://www.virustotal.com/gui/url/bcf29d9f05bb955106756fd70f353ad3f54c7952769e972e30fd640973a58baf) *(Verdict: 0/93 malicious)*
  - [http://neupc.ac.uk/](https://www.virustotal.com/gui/url/ae5efd6b8aec258a575e82c2ae8740498a1a5d7b4de500c7ff609e11326a29a1) *(Verdict: 0/89 malicious)*
- **Communicating Malicious Files**:
  - [PO_82_2301442_0_US.pdf (d5c94d24b3a2...)](https://www.virustotal.com/gui/file/d5c94d24b3a2071f72dafb716094d4746a03f07a954076b661ca448ce5a8cf47) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.25.2](https://www.virustotal.com/gui/ip-address/104.21.25.2) *(Date: 2021-02-15)*
  - [172.67.221.131](https://www.virustotal.com/gui/ip-address/172.67.221.131) *(Date: 2020-06-02)*
  - [104.31.93.9](https://www.virustotal.com/gui/ip-address/104.31.93.9) *(Date: 2019-08-22)*
  - [104.31.92.9](https://www.virustotal.com/gui/ip-address/104.31.92.9) *(Date: 2019-08-22)*
  - [178.32.53.147](https://www.virustotal.com/gui/ip-address/178.32.53.147) *(Date: 2018-09-19)*
  - [91.208.99.12](https://www.virustotal.com/gui/ip-address/91.208.99.12) *(Date: 2015-10-05)*
- **Subdomains**:
  - [forum.neupc.ac.uk](https://www.virustotal.com/gui/domain/forum.neupc.ac.uk)
  - [lyncdiscover.neupc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.neupc.ac.uk)
  - [teamspstn2.neupc.ac.uk](https://www.virustotal.com/gui/domain/teamspstn2.neupc.ac.uk)
  - [teamspstn1.neupc.ac.uk](https://www.virustotal.com/gui/domain/teamspstn1.neupc.ac.uk)
  - [www.neupc.ac.uk](https://www.virustotal.com/gui/domain/www.neupc.ac.uk)
  - [skypepstn.neupc.ac.uk](https://www.virustotal.com/gui/domain/skypepstn.neupc.ac.uk)
  - [skypepstn1.neupc.ac.uk](https://www.virustotal.com/gui/domain/skypepstn1.neupc.ac.uk)
  - [skypepstn2.neupc.ac.uk](https://www.virustotal.com/gui/domain/skypepstn2.neupc.ac.uk)
  - [sip.neupc.ac.uk](https://www.virustotal.com/gui/domain/sip.neupc.ac.uk)
  - [neupc.ac.uk](https://www.virustotal.com/gui/domain/neupc.ac.uk)
---