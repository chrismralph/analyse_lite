# GTI Analysis Report
Generated on: 2026-07-31 13:05:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Assessment of Fairfield School of Business

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Source Telemetry:** VirusTotal / GTI Data Analysis  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the web infrastructure belonging to the Fairfield School of Business, focusing on its primary domain assets [fairfieldschoolofbusiness.ac.uk](https://www.virustotal.com/gui/domain/fairfieldschoolofbusiness.ac.uk) and [fsb.ac.uk](https://www.virustotal.com/gui/domain/fsb.ac.uk). The telemetry encompasses associated URLs, IP resolutions, and subdomains analyzed across 91+ security engines.

### Key Findings & Trends:
* **Clean Reputation Profile:** Both primary domain targets—[fairfieldschoolofbusiness.ac.uk](https://www.virustotal.com/gui/domain/fairfieldschoolofbusiness.ac.uk) and [fsb.ac.uk](https://www.virustotal.com/gui/domain/fsb.ac.uk)—maintain a benign reputation with **0/91 security vendor detections**, yielding an overall assessment verdict of **UNDETECTED / CLEAN (Severity: NONE)**.
* **Infrastructure Footprint:** Telemetry records reveal historical IP resolution shifts from legacy hosting services (e.g., [160.153.162.136](https://www.virustotal.com/gui/ip-address/160.153.162.136) in 2019 and [92.205.0.58](https://www.virustotal.com/gui/ip-address/92.205.0.58) in 2022) to cloud-hosted assets including [52.48.157.84](https://www.virustotal.com/gui/ip-address/52.48.157.84) and [45.77.56.63](https://www.virustotal.com/gui/ip-address/45.77.56.63) in 2025.
* **Attack Surface Overview:** Subdomains such as [webmail.fsb.ac.uk](https://www.virustotal.com/gui/domain/webmail.fsb.ac.uk) represent critical functional endpoints (e.g., student/staff authentication portals) that are frequently targeted by threat actors in credential-harvesting campaigns, despite showing no current active compromise.

---

## II. Threat Actors and Campaigns

Based on the dataset provided:

* **Explicit Threat Actors Identified:** **None.** The provided telemetry shows no active malicious indicators or direct linkages to known Advanced Persistent Threat (APT) groups or cybercrime threat actors.
* **Explicit Campaigns Identified:** **None.** No active malware distributions, command-and-control (C2) operations, or phishing campaigns were detected interacting with these assets at the time of telemetry generation.

### Strategic Risk Assessment:
Although no threat actor activity is directly observed in this snapshot, higher education institutions like Fairfield School of Business are high-value targets for credential harvesting, spear-phishing, and Business Email Compromise (BEC). Services such as webmail portals ([webmail.fsb.ac.uk](https://www.virustotal.com/gui/domain/webmail.fsb.ac.uk)) and learning management systems ([https://fsb.ac.uk/wp-content/uploads/2021/06/Virtual-Learning-Environment-Policy.pdf](https://www.virustotal.com/gui/url/9f50781c403adcedfd6bb46e3cac86c96176c86371adcfe12248ac6a52bdfc3a)) require continuous surveillance against typosquatting and impersonation attacks.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Implement Continuous Attack Surface Management (ASM):**
   * Monitor subdomains like [webmail.fsb.ac.uk](https://www.virustotal.com/gui/domain/webmail.fsb.ac.uk) and [lcc.fsb.ac.uk](https://www.virustotal.com/gui/domain/lcc.fsb.ac.uk) for unauthorized alterations or unexpected DNS changes.
   * Verify SSL/TLS configurations on endpoints hosting public-facing forms.

2. **Enhance Email & Authentication Protections:**
   * Enforce Multi-Factor Authentication (MFA) across all authentication services hosted under [fsb.ac.uk](https://www.virustotal.com/gui/domain/fsb.ac.uk).
   * Ensure strict DMARC, DKIM, and SPF enforcement to prevent domain spoofing.

3. **Proactive Threat Hunting Rule Deployment:**
   Deploy threat hunting rules to detect fake phishing kits or spoofed landing pages targeting the institution's Virtual Learning Environment or Webmail service.

### Draft YARA Rule Syntax

The following YARA rule is designed for threat-hunting engines to identify credential-harvesting templates attempting to spoof the institution's web interface:

```yara
rule Hunt_Spoofed_FSB_Credential_Harvester {
    meta:
        description = "Detects potential phishing pages or credential harvesters impersonating Fairfield School of Business portals"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Proactive Threat Assessment"
    strings:
        $brand1 = "Fairfield School of Business" ascii wide nocase
        $brand2 = "Virtual Learning Environment" ascii wide nocase
        $domain = "fsb.ac.uk" ascii wide nocase
        
        $form1 = "type=\"password\"" ascii wide nocase
        $form2 = "action=" ascii wide nocase
        $phish_kit = "login_submit" ascii wide nocase
    condition:
        all of ($brand*) and any of ($form*) and $phish_kit
}
```

### Network Monitoring & Indicator Candidates

#### Baseline Infrastructure Candidates (For Monitoring / Allowlisting):
* **Domains to Baseline:**
  * [fairfieldschoolofbusiness.ac.uk](https://www.virustotal.com/gui/domain/fairfieldschoolofbusiness.ac.uk)
  * [fsb.ac.uk](https://www.virustotal.com/gui/domain/fsb.ac.uk)
  * [www.fsb.ac.uk](https://www.virustotal.com/gui/domain/www.fsb.ac.uk)
  * [webmail.fsb.ac.uk](https://www.virustotal.com/gui/domain/webmail.fsb.ac.uk)
  * [lcc.fsb.ac.uk](https://www.virustotal.com/gui/domain/lcc.fsb.ac.uk)

* **Current & Historical IP Addresses to Baseline:**
  * [45.77.56.63](https://www.virustotal.com/gui/ip-address/45.77.56.63) (Domain Resolution: 2025-03-18)
  * [52.48.157.84](https://www.virustotal.com/gui/ip-address/52.48.157.84) (Domain Resolution: 2025-04-03)
  * [192.124.249.187](https://www.virustotal.com/gui/ip-address/192.124.249.187) (Domain Resolution: 2025-03-07)
  * [192.124.249.119](https://www.virustotal.com/gui/ip-address/192.124.249.119) (Domain Resolution: 2023-06-02)
  * [92.205.0.58](https://www.virustotal.com/gui/ip-address/92.205.0.58) (Domain Resolution: 2022-03-30)
  * [160.153.162.136](https://www.virustotal.com/gui/ip-address/160.153.162.136) (Domain Resolution: 2019-09-24)

---

## IV. Key Threats Identified

A thorough evaluation of the GTI dataset yielded **zero malicious files, malicious payload connections, or malicious URLs** associated with the target domain infrastructure.

| Threat Category | Severity Level | Detections | Status / Remarks |
| :--- | :--- | :--- | :--- |
| Malicious Executables / Payloads | **NONE** | 0 / 91 Vendors | No malicious files present in telemetry. |
| Malicious C2 / Command Infrastructure | **NONE** | 0 / 91 Vendors | No active command-and-control servers identified. |
| Compromised Landing Pages | **NONE** | 0 / 98 Vendors | All evaluated URLs verified clean. |

---

## V. Undetected / Benign Observations

All 16 analyzed web assets and associated infrastructure elements were verified as benign across security vendor database scans.

### 1. Primary & Subdomain Assets
* **[fairfieldschoolofbusiness.ac.uk](https://www.virustotal.com/gui/domain/fairfieldschoolofbusiness.ac.uk):** Functioning target domain, fully clean (0/91 vendors). Associated URL [http://fairfieldschoolofbusiness.ac.uk/](https://www.virustotal.com/gui/url/91d557b0827d856f33ad37c8306b1f545b53700ba8c135e86bb4eae9f7827f30) returned 0/98 vendor detections.
* **[fsb.ac.uk](https://www.virustotal.com/gui/domain/fsb.ac.uk):** Primary functional domain, fully clean (0/91 vendors). Host to subdomains including:
  * [webmail.fsb.ac.uk](https://www.virustotal.com/gui/domain/webmail.fsb.ac.uk)
  * [lcc.fsb.ac.uk](https://www.virustotal.com/gui/domain/lcc.fsb.ac.uk)
  * [www.fsb.ac.uk](https://www.virustotal.com/gui/domain/www.fsb.ac.uk)

### 2. Verified Benign Web Endpoints & Resources
The following institutional web endpoints were inspected and confirmed non-malicious:
* **Root & Navigation Pages:**
  * [https://www.fsb.ac.uk/](https://www.virustotal.com/gui/url/6a51ee2c0e587b372f359ab756d38a44e459ae1015653419be0430710fc218dc) (0/92)
  * [https://fsb.ac.uk/](https://www.virustotal.com/gui/url/d0559b8759e4f76007d94501b9fe32a0ba185b7d2ff18452ba2809aac34af71b) (0/91)
  * [http://fsb.ac.uk/](https://www.virustotal.com/gui/url/9da427dd0e8f709a346671cb65fef7c2b18455e639edb9ebb4f82dd8a173b7f7) (0/95)
* **Academic & Institutional Sections:**
  * [https://fsb.ac.uk/courses/](https://www.virustotal.com/gui/url/12693952e28e3d77e69bcd8fa8897e3c523753353baadbea03d7ce695fede03c) (0/92)
  * [https://fsb.ac.uk/courses](https://www.virustotal.com/gui/url/f0e617ddbf784f949b5262745b91258c032fd864f6471669c714df69a54823d7) (0/98)
  * [https://fsb.ac.uk/locations/fsb-london-croydon/](https://www.virustotal.com/gui/url/3cb2f2fef57eff3f570ff744fa12147137c0d16f7fa441343676030263336c7d) (0/92)
  * [https://fsb.ac.uk/introduction-to-the-english-legal-system-a-guide-for-criminology-students/](https://www.virustotal.com/gui/url/791718b2cd3cd67d2f33963ab36b508d035c93b20e923d84ad03a9423581a20b) (0/92)
  * [https://fsb.ac.uk/careers/](https://www.virustotal.com/gui/url/be1c2539d4779017eb32850e15b07469a6c05f0a7e163133f4a1dd47fe8813da) (0/90)
  * [https://fsb.ac.uk/united_nations_covid-19](https://www.virustotal.com/gui/url/e9948f004b3d4e0e19e74717e5ff83e53d0437fc377eb2dce94289e0530d1de0) (0/90)
  * [https://fsb.ac.uk/contact-us](https://www.virustotal.com/gui/url/f2ec1a778973ab24a356a6e82b20e85653e961f680a3084de03b6c76105be598) (0/95)
  * [https://fsb.ac.uk/learning-and-teaching](https://www.virustotal.com/gui/url/9173014e63b57406f90b74124a40af0f7d1604408b551380a8bf83fe3e7b466d) (0/92)
  * [https://fsb.ac.uk/meet-the-team](https://www.virustotal.com/gui/url/184c7bc3b0932275c1d0034266a230dbd93de72808afe8c5fcfa326b54009fd9) (0/93)
  * [https://fsb.ac.uk/governance/](https://www.virustotal.com/gui/url/9f78d4ab65e9bfaae9bea9f5aafd253db11c54301e139970085b1b2f05fa5eb9) (0/88)
* **Hosted PDF Policy Documents:**
  * [https://fsb.ac.uk/wp-content/uploads/2021/06/Virtual-Learning-Environment-Policy.pdf](https://www.virustotal.com/gui/url/9f50781c403adcedfd6bb46e3cac86c96176c86371adcfe12248ac6a52bdfc3a) (0/90)
  * [https://fsb.ac.uk/wp-content/uploads/2021/01/Anti-Bullying-and-Harassment-Policy.pdf](https://www.virustotal.com/gui/url/d312c7a08ae7197ad7ecba1d8d07ac285728a5d5223eb7ab191c02b124dd8112) (0/83)

### Summary Conclusion
The analyzed telemetry indicates a healthy web posture free from active threat actor interference or malicious content. Continued security controls should focus on preventative web application firewalls (WAF) and proactive monitoring of institutional subdomains.

---

## Target (DOMAIN): [fairfieldschoolofbusiness.ac.uk](https://www.virustotal.com/gui/domain/fairfieldschoolofbusiness.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://fairfieldschoolofbusiness.ac.uk/](https://www.virustotal.com/gui/url/91d557b0827d856f33ad37c8306b1f545b53700ba8c135e86bb4eae9f7827f30) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [45.77.56.63](https://www.virustotal.com/gui/ip-address/45.77.56.63) *(Date: 2025-03-18)*
---
## Target (DOMAIN): [fsb.ac.uk](https://www.virustotal.com/gui/domain/fsb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.fsb.ac.uk/](https://www.virustotal.com/gui/url/6a51ee2c0e587b372f359ab756d38a44e459ae1015653419be0430710fc218dc) *(Verdict: 0/92 malicious)*
  - [https://fsb.ac.uk/courses/](https://www.virustotal.com/gui/url/12693952e28e3d77e69bcd8fa8897e3c523753353baadbea03d7ce695fede03c) *(Verdict: 0/92 malicious)*
  - [https://fsb.ac.uk/locations/fsb-london-croydon/](https://www.virustotal.com/gui/url/3cb2f2fef57eff3f570ff744fa12147137c0d16f7fa441343676030263336c7d) *(Verdict: 0/92 malicious)*
  - [https://fsb.ac.uk/introduction-to-the-english-legal-system-a-guide-for-criminology-students/](https://www.virustotal.com/gui/url/791718b2cd3cd67d2f33963ab36b508d035c93b20e923d84ad03a9423581a20b) *(Verdict: 0/92 malicious)*
  - [https://fsb.ac.uk/](https://www.virustotal.com/gui/url/d0559b8759e4f76007d94501b9fe32a0ba185b7d2ff18452ba2809aac34af71b) *(Verdict: 0/91 malicious)*
  - [http://fsb.ac.uk/](https://www.virustotal.com/gui/url/9da427dd0e8f709a346671cb65fef7c2b18455e639edb9ebb4f82dd8a173b7f7) *(Verdict: 0/95 malicious)*
  - [https://fsb.ac.uk/courses](https://www.virustotal.com/gui/url/f0e617ddbf784f949b5262745b91258c032fd864f6471669c714df69a54823d7) *(Verdict: 0/98 malicious)*
  - [https://fsb.ac.uk/careers/](https://www.virustotal.com/gui/url/be1c2539d4779017eb32850e15b07469a6c05f0a7e163133f4a1dd47fe8813da) *(Verdict: 0/90 malicious)*
  - [https://fsb.ac.uk/wp-content/uploads/2021/06/Virtual-Learning-Environment-Policy.pdf](https://www.virustotal.com/gui/url/9f50781c403adcedfd6bb46e3cac86c96176c86371adcfe12248ac6a52bdfc3a) *(Verdict: 0/90 malicious)*
  - [https://fsb.ac.uk/united_nations_covid-19](https://www.virustotal.com/gui/url/e9948f004b3d4e0e19e74717e5ff83e53d0437fc377eb2dce94289e0530d1de0) *(Verdict: 0/90 malicious)*
  - [https://fsb.ac.uk/contact-us](https://www.virustotal.com/gui/url/f2ec1a778973ab24a356a6e82b20e85653e961f680a3084de03b6c76105be598) *(Verdict: 0/95 malicious)*
  - [https://fsb.ac.uk/learning-and-teaching](https://www.virustotal.com/gui/url/9173014e63b57406f90b74124a40af0f7d1604408b551380a8bf83fe3e7b466d) *(Verdict: 0/92 malicious)*
  - [https://fsb.ac.uk/meet-the-team](https://www.virustotal.com/gui/url/184c7bc3b0932275c1d0034266a230dbd93de72808afe8c5fcfa326b54009fd9) *(Verdict: 0/93 malicious)*
  - [https://fsb.ac.uk/governance/](https://www.virustotal.com/gui/url/9f78d4ab65e9bfaae9bea9f5aafd253db11c54301e139970085b1b2f05fa5eb9) *(Verdict: 0/88 malicious)*
  - [https://fsb.ac.uk/wp-content/uploads/2021/01/Anti-Bullying-and-Harassment-Policy.pdf](https://www.virustotal.com/gui/url/d312c7a08ae7197ad7ecba1d8d07ac285728a5d5223eb7ab191c02b124dd8112) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [52.48.157.84](https://www.virustotal.com/gui/ip-address/52.48.157.84) *(Date: 2025-04-03)*
  - [192.124.249.187](https://www.virustotal.com/gui/ip-address/192.124.249.187) *(Date: 2025-03-07)*
  - [192.124.249.119](https://www.virustotal.com/gui/ip-address/192.124.249.119) *(Date: 2023-06-02)*
  - [92.205.0.58](https://www.virustotal.com/gui/ip-address/92.205.0.58) *(Date: 2022-03-30)*
  - [160.153.162.136](https://www.virustotal.com/gui/ip-address/160.153.162.136) *(Date: 2019-09-24)*
- **Subdomains**:
  - [webmail.fsb.ac.uk](https://www.virustotal.com/gui/domain/webmail.fsb.ac.uk)
  - [lcc.fsb.ac.uk](https://www.virustotal.com/gui/domain/lcc.fsb.ac.uk)
  - [fsb.ac.uk](https://www.virustotal.com/gui/domain/fsb.ac.uk)
  - [www.fsb.ac.uk](https://www.virustotal.com/gui/domain/www.fsb.ac.uk)
---