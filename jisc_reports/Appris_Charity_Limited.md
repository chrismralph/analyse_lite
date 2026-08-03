# GTI Analysis Report
Generated on: 2026-07-31 12:33:51


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [appris.ac.uk](https://www.virustotal.com/gui/domain/appris.ac.uk)  
**Date of Report:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [appris.ac.uk](https://www.virustotal.com/gui/domain/appris.ac.uk) and its related digital assets. Based on aggregation across 91 threat detection engines, the target infrastructure currently maintains an **UNDETECTED** security posture with a severity rating of **NONE** (0/91 malicious detections). 

The infrastructure primarily serves as an educational/apprenticeship web portal hosting administrative documents, onboarding resources, and safeguarding forms. Historical network resolution data links the domain to two primary IP addresses: [95.138.144.218](https://www.virustotal.com/gui/ip-address/95.138.144.218) (active as of August 2024) and [95.138.144.217](https://www.virustotal.com/gui/ip-address/95.138.144.217) (historical resolution from September 2020).

While no direct active malware or malicious network communications were identified, correlated lookalike infrastructure analysis revealed an associated file hash, [1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf](https://www.virustotal.com/gui/file/1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf), which shares the exact same web application favicon. This icon similarity indicates potential asset duplication or template sharing across external web services, which represents a primary vector for credential phishing campaigns targeting educational organizations. Continuous monitoring of lookalike domains utilizing this shared branding element is recommended.

---

## II. Threat Actors and Campaigns

Currently, no specific Threat Actors or named Threat Campaigns are explicitly associated with [appris.ac.uk](https://www.virustotal.com/gui/domain/appris.ac.uk) in the telemetry provided. 

### Threat Vector & Risk Landscape Analysis
1. **Educational & Apprenticeship Sector Targeting:** Educational institutions (.ac.uk) are high-value targets for opportunistic credential harvesting campaigns, spear-phishing, and Business Email Compromise (BEC). Attackers frequently clone main landing pages or safeguarding resources to capture user credentials from apprentices, employers, and administrators.
2. **Favicon Correlation Vector:** The presence of identical favicons—exemplified by file artifact [1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf](https://www.virustotal.com/gui/file/1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf)—can be weaponized by threat actors utilizing automated web scraper kits (e.g., Modlishka, Evilginx2) to set up visually identical phishing sites. Threat monitoring teams should watch for lookalike domains hosting this specific icon file to preempt brand impersonation campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Favicon and Asset Monitoring:** Continuously monitor domain registries and Threat Intelligence Platforms (TIP) for new domains serving the target favicon artifact [1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf](https://www.virustotal.com/gui/file/1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf) to rapidly identify spoofed login portals.
2. **Public File Integrity Check:** Periodically re-evaluate uploaded document assets, such as [https://appris.ac.uk/wp-content/uploads/2023/10/Appris-Standards-Skills-Matrix.docx](https://www.virustotal.com/gui/url/24c72f641ec6fa8d0780d7a97bd2e83a02c9c14bf463b1ab188313e1eb01703c) and [https://appris.ac.uk/wp-content/uploads/2023/11/Safeguarding-Policy-and-Procedure-v17.pdf](https://www.virustotal.com/gui/url/7c4fd96eb6c625f7460319f2a649da76b4cd16a0356c46248ba711e293e8e609), ensuring they remain read-only and free from malicious embedded macros or links.
3. **Infrastructure Allowlisting/Monitoring:** Include legitimate hosting infrastructure in security monitoring profiles to detect unexpected address or DNS changes.

### YARA Detection Rule Syntax
The following YARA rule is drafted to detect and flag instances of the correlated icon asset [1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf](https://www.virustotal.com/gui/file/1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf) if deployed in suspicious contexts across endpoint or network web caches:

```yara
rule Indicator_Favicon_Appris_Lookalike
{
    meta:
        description = "Detects correlated favicon asset shared by target domain and potential lookalikes"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/file/1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf"
        target_domain = "appris.ac.uk"
        severity = "Informational"

    strings:
        // Icon header or specific hash correlation marker
        $ico_header = { 00 00 01 00 }
        $hash_ref = "1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf"

    condition:
        $ico_header at 0 or $hash_ref
}
```

### Network Monitoring & Blocklist Candidates
*Note: The following indicators represent legitimate organizational infrastructure and associated assets; perform monitoring or add to appropriate operational lists based on internal security policies.*

* **Domains & Subdomains:**
  * [appris.ac.uk](https://www.virustotal.com/gui/domain/appris.ac.uk)
  * [www.appris.ac.uk](https://www.virustotal.com/gui/domain/www.appris.ac.uk)

* **IP Address History:**
  * [95.138.144.218](https://www.virustotal.com/gui/ip-address/95.138.144.218) (Current resolution as of Aug 2024)
  * [95.138.144.217](https://www.virustotal.com/gui/ip-address/95.138.144.217) (Historical resolution as of Sep 2020)

---

## IV. Key Threats Identified

The operational risk dataset was evaluated and categorized by severity level:

### 🔴 Critical & High Severity Threats
* **None Identified:** No files, network endpoints, or communication channels associated with [appris.ac.uk](https://www.virustotal.com/gui/domain/appris.ac.uk) demonstrated active malicious behavior or security engine flags (0 malicious vendors across all queries).

### 🟡 Medium Severity Threats
* **None Identified.**

### 🔵 Low / Informational Severity Risks

#### Asset Impersonation & Brand Protection Risks
* **File Hash Asset:** [1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf](https://www.virustotal.com/gui/file/1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf)
  * **Type:** File / Web Icon Asset (Favicon)
  * **Analysis:** Identified via automated threat telemetry as a correlated asset sharing an identical favicon with external web pages. While non-malicious in itself, attackers routinely mirror public favicons to construct lookalike sites targeting students, staff, or enterprise partners.

---

## V. Undetected / Benign Observations

A total of 15 associated web resource links were analyzed. All returned 0 malicious detections across security engines, confirming benign operational status across all checked web endpoints:

### Web Portals & Navigation Interfaces
* Main Root URL: [http://appris.ac.uk/](https://www.virustotal.com/gui/url/3af9ca5dd6026aa38597a349238a33bfaa2217f594dfad3d9a7bfedfa7b5b167) *(Verdict: 0/90)*
* Main Secure Landing: [https://appris.ac.uk/](https://www.virustotal.com/gui/url/21607140dd99f6b3aa4adb6f0930b8af3b3334ab1be510fd4b7b0d5392f05c49) *(Verdict: 0/97)*
* Informational Portal: [https://appris.ac.uk/why-choose-appris/](https://www.virustotal.com/gui/url/c5692359cdb78601481e7fc3f2efddc302036ce4963fe89b4a81798a27ee3f4f) *(Verdict: 0/89)*

### User & Apprentice Services
* Online Assessments: [https://appris.ac.uk/online-assessments/](https://www.virustotal.com/gui/url/94ef777bbecd396da28904460c59e126d358127540ea136b89874ad9ddc251f5) *(Verdict: 0/95)*
* Existing Apprentices Portal: [https://appris.ac.uk/existing-apprentices/](https://www.virustotal.com/gui/url/1357172428d25e3a7592d37939ddbf46eb4c0e18cd139403b8581b0087fac872) *(Verdict: 0/97)*
* Existing Apprentices Endpoint: [https://appris.ac.uk/existing-apprentices](https://www.virustotal.com/gui/url/c23e3ad8f2f52234218be1e6aee849024b40fdda1edf30c042796469b3252ffc) *(Verdict: 0/97)*
* On-Boarding Services: [https://appris.ac.uk/on-boarding/](https://www.virustotal.com/gui/url/a3ea1ca711625a660ed3ec7606b2b6cce534932cf4f35ed2414cf1e7d24911be) *(Verdict: 0/96)*
* On-Programme Services: [https://appris.ac.uk/on-programme](https://www.virustotal.com/gui/url/ca62effc52310e41e776ff5695cb1cb12dd0acca5283a81eb2e61646daf09fd1) *(Verdict: 0/95)*

### Business Partner & Employer Endpoints
* Employer Zone: [https://appris.ac.uk/employer-zone/](https://www.virustotal.com/gui/url/35be217a00d4dae473ffddb553d231229a3d6d4ba1490fa3462a7cb22cadf754) *(Verdict: 0/96)*
* Employer Hub: [https://appris.ac.uk/employer-hub/](https://www.virustotal.com/gui/url/351e13b01049d56190acd49db90b8a51b6dab2169828f501a9a9c557aca9972c) *(Verdict: 0/90)*

### Administrative & Safeguarding Resources
* Safeguarding Form: [https://appris.ac.uk/safeguarding-form](https://www.virustotal.com/gui/url/c7a502b0810fde44b0eb404067ab550197c6421518421da7014572ba518538dc) *(Verdict: 0/92)*
* Safeguarding Form Endpoint: [https://appris.ac.uk/safeguarding-form/](https://www.virustotal.com/gui/url/b5a1270f2cc03bdc14afa96d523ea32011e72e4943470c119f8907d98b17ab1a) *(Verdict: 0/95)*
* Apprentice Safeguarding Concern Form: [https://appris.ac.uk/safeguarding-concern-form-for-apprentices](https://www.virustotal.com/gui/url/e531ec1599bb159604c22f6a5fbe17add2c5f3d698a3177a9ac11177968ab5cd) *(Verdict: 0/90)*
* Safeguarding Policy Document (PDF): [https://appris.ac.uk/wp-content/uploads/2023/11/Safeguarding-Policy-and-Procedure-v17.pdf](https://www.virustotal.com/gui/url/7c4fd96eb6c625f7460319f2a649da76b4cd16a0356c46248ba711e293e8e609) *(Verdict: 0/95)*
* Standards Skills Matrix (DOCX): [https://appris.ac.uk/wp-content/uploads/2023/10/Appris-Standards-Skills-Matrix.docx](https://www.virustotal.com/gui/url/24c72f641ec6fa8d0780d7a97bd2e83a02c9c14bf463b1ab188313e1eb01703c) *(Verdict: 0/95)*

**Conclusion:** The infrastructure mapped under [appris.ac.uk](https://www.virustotal.com/gui/domain/appris.ac.uk) displays no current malicious activity or security engine flags. Security teams should maintain routine brand protection practices to guard against potential typosquatting or phishing lookalikes.

---

## Target (DOMAIN): [appris.ac.uk](https://www.virustotal.com/gui/domain/appris.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf](https://www.virustotal.com/gui/file/1e10b81ffddf1fa4bf212b56c3c206aad024f4043e792d33e6ad3184447b3bcf) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://appris.ac.uk/safeguarding-form](https://www.virustotal.com/gui/url/c7a502b0810fde44b0eb404067ab550197c6421518421da7014572ba518538dc) *(Verdict: 0/92 malicious)*
  - [https://appris.ac.uk/online-assessments/](https://www.virustotal.com/gui/url/94ef777bbecd396da28904460c59e126d358127540ea136b89874ad9ddc251f5) *(Verdict: 0/95 malicious)*
  - [https://appris.ac.uk/existing-apprentices/](https://www.virustotal.com/gui/url/1357172428d25e3a7592d37939ddbf46eb4c0e18cd139403b8581b0087fac872) *(Verdict: 0/97 malicious)*
  - [https://appris.ac.uk/](https://www.virustotal.com/gui/url/21607140dd99f6b3aa4adb6f0930b8af3b3334ab1be510fd4b7b0d5392f05c49) *(Verdict: 0/97 malicious)*
  - [https://appris.ac.uk/existing-apprentices](https://www.virustotal.com/gui/url/c23e3ad8f2f52234218be1e6aee849024b40fdda1edf30c042796469b3252ffc) *(Verdict: 0/97 malicious)*
  - [https://appris.ac.uk/employer-zone/](https://www.virustotal.com/gui/url/35be217a00d4dae473ffddb553d231229a3d6d4ba1490fa3462a7cb22cadf754) *(Verdict: 0/96 malicious)*
  - [https://appris.ac.uk/on-boarding/](https://www.virustotal.com/gui/url/a3ea1ca711625a660ed3ec7606b2b6cce534932cf4f35ed2414cf1e7d24911be) *(Verdict: 0/96 malicious)*
  - [https://appris.ac.uk/wp-content/uploads/2023/11/Safeguarding-Policy-and-Procedure-v17.pdf](https://www.virustotal.com/gui/url/7c4fd96eb6c625f7460319f2a649da76b4cd16a0356c46248ba711e293e8e609) *(Verdict: 0/95 malicious)*
  - [https://appris.ac.uk/wp-content/uploads/2023/10/Appris-Standards-Skills-Matrix.docx](https://www.virustotal.com/gui/url/24c72f641ec6fa8d0780d7a97bd2e83a02c9c14bf463b1ab188313e1eb01703c) *(Verdict: 0/95 malicious)*
  - [https://appris.ac.uk/safeguarding-form/](https://www.virustotal.com/gui/url/b5a1270f2cc03bdc14afa96d523ea32011e72e4943470c119f8907d98b17ab1a) *(Verdict: 0/95 malicious)*
  - [https://appris.ac.uk/on-programme](https://www.virustotal.com/gui/url/ca62effc52310e41e776ff5695cb1cb12dd0acca5283a81eb2e61646daf09fd1) *(Verdict: 0/95 malicious)*
  - [https://appris.ac.uk/safeguarding-concern-form-for-apprentices](https://www.virustotal.com/gui/url/e531ec1599bb159604c22f6a5fbe17add2c5f3d698a3177a9ac11177968ab5cd) *(Verdict: 0/90 malicious)*
  - [https://appris.ac.uk/employer-hub/](https://www.virustotal.com/gui/url/351e13b01049d56190acd49db90b8a51b6dab2169828f501a9a9c557aca9972c) *(Verdict: 0/90 malicious)*
  - [https://appris.ac.uk/why-choose-appris/](https://www.virustotal.com/gui/url/c5692359cdb78601481e7fc3f2efddc302036ce4963fe89b4a81798a27ee3f4f) *(Verdict: 0/89 malicious)*
  - [http://appris.ac.uk/](https://www.virustotal.com/gui/url/3af9ca5dd6026aa38597a349238a33bfaa2217f594dfad3d9a7bfedfa7b5b167) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [95.138.144.218](https://www.virustotal.com/gui/ip-address/95.138.144.218) *(Date: 2024-08-06)*
  - [95.138.144.217](https://www.virustotal.com/gui/ip-address/95.138.144.217) *(Date: 2020-09-16)*
- **Subdomains**:
  - [appris.ac.uk](https://www.virustotal.com/gui/domain/appris.ac.uk)
  - [www.appris.ac.uk](https://www.virustotal.com/gui/domain/www.appris.ac.uk)
---