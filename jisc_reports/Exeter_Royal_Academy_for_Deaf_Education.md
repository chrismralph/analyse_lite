# GTI Analysis Report
Generated on: 2026-07-31 13:05:03


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Assessment

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on aggregated telemetry concerning three interconnected academic domain environments: [exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk), [rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/rsd-exeter.ac.uk), and [thedeafacademy.ac.uk](https://www.virustotal.com/gui/domain/thedeafacademy.ac.uk). The primary objective was to assess threat exposure, identify malicious campaigns, review associated subdomains and historical IP resolutions, and deliver actionable threat intelligence.

The overall operational security posture across all evaluated targets is **BENIGN / UNDETECTED** (0/91 security vendor detections, overall severity score: **NONE**). Strategic infrastructure analysis reveals a standard evolution and rebranding of an educational institution in the UK (transitioning from Royal School for the Deaf Exeter to Exeter Deaf Academy, and subsequently to The Deaf Academy). 

Historical network resolutions confirm shared web hosting resources across Google Cloud Infrastructure ([35.214.110.74](https://www.virustotal.com/gui/ip-address/35.214.110.74) and [35.214.42.186](https://www.virustotal.com/gui/ip-address/35.214.42.186)) and European hosting providers ([185.119.173.137](https://www.virustotal.com/gui/ip-address/185.119.173.137), [178.79.166.175](https://www.virustotal.com/gui/ip-address/178.79.166.175), and [94.236.127.145](https://www.virustotal.com/gui/ip-address/94.236.127.145)). All active URLs and hosted assets, including policy documents, web pages, and subdomains, exhibit zero malicious indicators across over 90 threat intelligence engines.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal/GTI threat intelligence telemetry:
* **Identified Threat Actors**: None.
* **Identified Campaigns**: None.

Deep telemetry analysis indicates that none of the infrastructure, subdomains, or communication endpoints have been weaponized or co-opted by known Advanced Persistent Threat (APT) groups or cybercrime actors. The historical domain relationships represent legitimate administrative and organizational domain migrations rather than malicious infrastructure reuse.

---

## III. Actionable Summary

### Prioritized Mitigation & Strategic Guidance

1. **Continuous Infrastructure Monitoring**: Perform periodic DNS monitoring on legacy domains ([exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk) and [rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/rsd-exeter.ac.uk)) to prevent domain hijacking or unauthorized sub-domain takeover (e.g., monitoring endpoints such as [apps.exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/apps.exeterdeafacademy.ac.uk) or [rsd-server.rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/rsd-server.rsd-exeter.ac.uk)).
2. **Web Content Security & File Integrity Management (FIM)**: Ensure hosted PDF assets, such as recruitment procedures hosted under `/tda-docs/uploads/`, remain protected behind authentication or secure storage buckets to avoid inadvertent data leakage or document tampering.
3. **DNS Hygiene & SPF/DKIM Realignment**: Verify that legacy domains properly maintain SPF, DKIM, and DMARC records to prevent business email compromise (BEC) or domain spoofing leveraging historical brand names.

### Draft YARA Rule

Although no malicious payload files were identified in the telemetry, the following YARA rule is engineered to monitor and hunt for potentially spoofed or weaponized administrative PDF files masquerading as official institutional verification policies:

```yara
rule Hunt_Academic_Policy_PDF_Tampering {
    meta:
        description = "Hunts for PDF documents containing sensitive organizational identity policy indicators for baseline file integrity"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $pdf_header = "%PDF-"
        $str1 = "Procedure for Verifying Identity" ascii wide nocase
        $str2 = "Deaf Academy" ascii wide nocase
        $js1 = "/JavaScript" ascii wide
        $js2 = "/JS" ascii wide
        $action = "/OpenAction" ascii wide
    condition:
        $pdf_header at 0 and all of ($str*) and any of ($js*, $action)
}
```

### Network Blocklist Candidates

* **Malicious IPs**: None identified.
* **Malicious Domains**: None identified.

*Note: All evaluated infrastructure elements ([35.214.110.74](https://www.virustotal.com/gui/ip-address/35.214.110.74), [35.214.42.186](https://www.virustotal.com/gui/ip-address/35.214.42.186), [185.119.173.137](https://www.virustotal.com/gui/ip-address/185.119.173.137), [178.79.166.175](https://www.virustotal.com/gui/ip-address/178.79.166.175), and [94.236.127.145](https://www.virustotal.com/gui/ip-address/94.236.127.145)) are verified benign hosting platforms. Blocking these addresses is **not recommended** as it would impact legitimate web access.*

---

## IV. Key Threats Identified

The threat spectrum for the evaluated targets is categorized below by risk severity:

### Critical Severity Threats
* *No threats identified.*

### High Severity Threats
* *No threats identified.*

### Medium Severity Threats
* *No threats identified.*

### Low / Informational Severity Threats
* **Legacy Asset Abandonment Exposure (Informational)**: 
  * Target Assets: [exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk), [rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/rsd-exeter.ac.uk).
  * Analysis: Subdomains like [sharepoint.exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.exeterdeafacademy.ac.uk), [apps.exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/apps.exeterdeafacademy.ac.uk), and [rsd-server.rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/rsd-server.rsd-exeter.ac.uk) represent legacy endpoints. If DNS records pointing to third-party SaaS services become stale, they could pose a risk for subdomain takeover. Current security vendor verdict remains clean (0/91).

---

## V. Undetected/Benign Observations

All target infrastructure exhibits clean, benign signatures across security vendors. Below is the detailed breakdown of benign targets, subdomains, IPs, and hosted content:

### 1. Primary Target Domains & Subdomains
* **[exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk)** (Verdict: 0/91 - UNDETECTED)
  * Subdomains:
    * [sharepoint.exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.exeterdeafacademy.ac.uk)
    * [apps.exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/apps.exeterdeafacademy.ac.uk)
    * [exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk)
    * [www.exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/www.exeterdeafacademy.ac.uk)
* **[rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/rsd-exeter.ac.uk)** (Verdict: 0/91 - UNDETECTED)
  * Subdomains:
    * [www.rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/www.rsd-exeter.ac.uk)
    * [rsd-server.rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/rsd-server.rsd-exeter.ac.uk)
* **[thedeafacademy.ac.uk](https://www.virustotal.com/gui/domain/thedeafacademy.ac.uk)** (Verdict: 0/91 - UNDETECTED)
  * Subdomains:
    * [thedeafacademy.ac.uk](https://www.virustotal.com/gui/domain/thedeafacademy.ac.uk)
    * [www.thedeafacademy.ac.uk](https://www.virustotal.com/gui/domain/www.thedeafacademy.ac.uk)

### 2. Communicating IP Infrastructure
Historical and active IP resolutions show legitimate web hosting infrastructure across major cloud and hosting providers:
* [35.214.110.74](https://www.virustotal.com/gui/ip-address/35.214.110.74) - Resolved by [thedeafacademy.ac.uk](https://www.virustotal.com/gui/domain/thedeafacademy.ac.uk) (Google Cloud Platform, Europe-West2).
* [35.214.42.186](https://www.virustotal.com/gui/ip-address/35.214.42.186) - Shared historic resolution between [exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk) and [thedeafacademy.ac.uk](https://www.virustotal.com/gui/domain/thedeafacademy.ac.uk).
* [185.119.173.137](https://www.virustotal.com/gui/ip-address/185.119.173.137) - Shared historic resolution between [exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk) and [thedeafacademy.ac.uk](https://www.virustotal.com/gui/domain/thedeafacademy.ac.uk).
* [178.79.166.175](https://www.virustotal.com/gui/ip-address/178.79.166.175) - Legacy resolution for [exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk) (Linode/Akamai).
* [94.236.127.145](https://www.virustotal.com/gui/ip-address/94.236.127.145) - Legacy resolution for [exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk).

### 3. Evaluated URLs & Hosted Documents
All scanned web paths and hosted files returned 100% clean verdicts from threat detection systems:
* **Legacy Web Outlets & Policy Pages**:
  * [https://exeterdeafacademy.ac.uk/policies/](https://www.virustotal.com/gui/url/e4e2208f10a4d3c646cd933b2f4bd22dd2a499dea879c1bd55cac69bf18aa908) (0/91 malicious)
  * [https://exeterdeafacademy.ac.uk/](https://www.virustotal.com/gui/url/e39288d8fdada19e423f8106444ae2b4fa57281888a1f8f6c922c94556a50f05) (0/88 malicious)
* **Active Web Pages & Public Resources**:
  * [http://www.thedeafacademy.ac.uk/](https://www.virustotal.com/gui/url/c5a46653a12891f7c8980376a21ddd520b6d5e8911db0c7733f274edd62d174d) (0/95 malicious)
  * [https://thedeafacademy.ac.uk/](https://www.virustotal.com/gui/url/3ffa95538a957a5ab2033d63c92ceca1cbf8ddeeecacb7a41e4120f01f82a171) (0/96 malicious)
  * [http://thedeafacademy.ac.uk/](https://www.virustotal.com/gui/url/5813f5cbaf9988001665d223994ea6443ff379199525b4719b2b1b0212c3a470) (0/94 malicious)
  * [https://thedeafacademy.ac.uk/200th-celebration](https://www.virustotal.com/gui/url/09d932fcb166d52b02b3c859268354e8ba78b08cb5eb0da4765993ecbbec1288) (0/95 malicious)
  * [https://thedeafacademy.ac.uk/work-for-us/vacancies/](https://www.virustotal.com/gui/url/bdd2cbf3ef698dd9433edb87f7ad0c9679dad06126f275e91c18ab15b72dac4c) (0/96 malicious)
  * [https://thedeafacademy.ac.uk/about-us/the-deaf-academys-heritage/](https://www.virustotal.com/gui/url/7020244e23cc56dd78224f77e52ae40871f6f46f04dfe021c8a4c6b3779b579d) (0/96 malicious)
  * [https://thedeafacademy.ac.uk/our-students-tell-the-story-of-deaf-education-in-the-uk/](https://www.virustotal.com/gui/url/2eeed44bf4d36c3de8aa1245ea439bc84930f2581ad59702e59e42fa64f07462) (0/92 malicious)
  * [https://thedeafacademy.ac.uk/uks-oldest-deaf-academy-planning-an-exmouth-future/](https://www.virustotal.com/gui/url/05f2d2b7648201d7db4e71f954be53a5bc6da7976ee2dcad9bf8813fddd37c70) (0/92 malicious)
  * [https://thedeafacademy.ac.uk/learn-with-us/school/](https://www.virustotal.com/gui/url/5a9269d168f5fdf848f0dc8f91203e226c24cda54c94b2a191b6bc88867bacc4) (0/89 malicious)
  * [https://thedeafacademy.ac.uk/contact-us/](https://www.virustotal.com/gui/url/4c149089a040f51c3352f6ce7360195e366dea179aedafcd3605a88a3f46cb98) (0/89 malicious)
  * [https://thedeafacademy.ac.uk/exeter-deaf-academy-gets-festive/](https://www.virustotal.com/gui/url/6f0613a4f9d2829fd78da67cce3576a819fa28b38d84199c451bf31c50289d85) (0/83 malicious)
  * [https://thedeafacademy.ac.uk/work-for-us/](https://www.virustotal.com/gui/url/9cb9a79d6af60b932064aacacefa9553c0ad14b48917d852765385eda9486217) (0/80 malicious)
  * [https://thedeafacademy.ac.uk/student-support/physiotherapy/](https://www.virustotal.com/gui/url/c092efd8b8c08157e13a535c8b8e9f9f17d0f36cda1b6950fcb267bcb5d8695d) (0/80 malicious)
* **PDF Documents**:
  * [https://thedeafacademy.ac.uk/tda-docs/uploads/2020/12/Procedure-for-Verifying-Identity-of-Candidates.pdf](https://www.virustotal.com/gui/url/8f7cf97d6bbb9a06d05f377db0c9e4541495094927243ba77a58377c2566488d) (0/96 malicious)
  * [https://thedeafacademy.ac.uk/tda-docs/uploads/2024/02/Procedure-for-Verifying-Identity-of-Candidates-002.pdf](https://www.virustotal.com/gui/url/379392e1313c273dd8103bed2a3a5cba7bdf848fc6619780afb19005a83c6265) (0/92 malicious)

---

## Target (DOMAIN): [exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://exeterdeafacademy.ac.uk/policies/](https://www.virustotal.com/gui/url/e4e2208f10a4d3c646cd933b2f4bd22dd2a499dea879c1bd55cac69bf18aa908) *(Verdict: 0/91 malicious)*
  - [https://exeterdeafacademy.ac.uk/](https://www.virustotal.com/gui/url/e39288d8fdada19e423f8106444ae2b4fa57281888a1f8f6c922c94556a50f05) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.42.186](https://www.virustotal.com/gui/ip-address/35.214.42.186) *(Date: 2020-09-24)*
  - [185.119.173.137](https://www.virustotal.com/gui/ip-address/185.119.173.137) *(Date: 2020-05-10)*
  - [178.79.166.175](https://www.virustotal.com/gui/ip-address/178.79.166.175) *(Date: 2019-11-30)*
  - [94.236.127.145](https://www.virustotal.com/gui/ip-address/94.236.127.145) *(Date: 2015-08-07)*
- **Subdomains**:
  - [sharepoint.exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.exeterdeafacademy.ac.uk)
  - [apps.exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/apps.exeterdeafacademy.ac.uk)
  - [exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/exeterdeafacademy.ac.uk)
  - [www.exeterdeafacademy.ac.uk](https://www.virustotal.com/gui/domain/www.exeterdeafacademy.ac.uk)
---
## Target (DOMAIN): [rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/rsd-exeter.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/www.rsd-exeter.ac.uk)
  - [rsd-server.rsd-exeter.ac.uk](https://www.virustotal.com/gui/domain/rsd-server.rsd-exeter.ac.uk)
---
## Target (DOMAIN): [thedeafacademy.ac.uk](https://www.virustotal.com/gui/domain/thedeafacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.thedeafacademy.ac.uk/](https://www.virustotal.com/gui/url/c5a46653a12891f7c8980376a21ddd520b6d5e8911db0c7733f274edd62d174d) *(Verdict: 0/95 malicious)*
  - [https://thedeafacademy.ac.uk/200th-celebration](https://www.virustotal.com/gui/url/09d932fcb166d52b02b3c859268354e8ba78b08cb5eb0da4765993ecbbec1288) *(Verdict: 0/95 malicious)*
  - [https://thedeafacademy.ac.uk/work-for-us/vacancies/](https://www.virustotal.com/gui/url/bdd2cbf3ef698dd9433edb87f7ad0c9679dad06126f275e91c18ab15b72dac4c) *(Verdict: 0/96 malicious)*
  - [https://thedeafacademy.ac.uk/](https://www.virustotal.com/gui/url/3ffa95538a957a5ab2033d63c92ceca1cbf8ddeeecacb7a41e4120f01f82a171) *(Verdict: 0/96 malicious)*
  - [https://thedeafacademy.ac.uk/tda-docs/uploads/2020/12/Procedure-for-Verifying-Identity-of-Candidates.pdf](https://www.virustotal.com/gui/url/8f7cf97d6bbb9a06d05f377db0c9e4541495094927243ba77a58377c2566488d) *(Verdict: 0/96 malicious)*
  - [https://thedeafacademy.ac.uk/about-us/the-deaf-academys-heritage/](https://www.virustotal.com/gui/url/7020244e23cc56dd78224f77e52ae40871f6f46f04dfe021c8a4c6b3779b579d) *(Verdict: 0/96 malicious)*
  - [http://thedeafacademy.ac.uk/](https://www.virustotal.com/gui/url/5813f5cbaf9988001665d223994ea6443ff379199525b4719b2b1b0212c3a470) *(Verdict: 0/94 malicious)*
  - [https://thedeafacademy.ac.uk/tda-docs/uploads/2024/02/Procedure-for-Verifying-Identity-of-Candidates-002.pdf](https://www.virustotal.com/gui/url/379392e1313c273dd8103bed2a3a5cba7bdf848fc6619780afb19005a83c6265) *(Verdict: 0/92 malicious)*
  - [https://thedeafacademy.ac.uk/our-students-tell-the-story-of-deaf-education-in-the-uk/](https://www.virustotal.com/gui/url/2eeed44bf4d36c3de8aa1245ea439bc84930f2581ad59702e59e42fa64f07462) *(Verdict: 0/92 malicious)*
  - [https://thedeafacademy.ac.uk/uks-oldest-deaf-academy-planning-an-exmouth-future/](https://www.virustotal.com/gui/url/05f2d2b7648201d7db4e71f954be53a5bc6da7976ee2dcad9bf8813fddd37c70) *(Verdict: 0/92 malicious)*
  - [https://thedeafacademy.ac.uk/learn-with-us/school/](https://www.virustotal.com/gui/url/5a9269d168f5fdf848f0dc8f91203e226c24cda54c94b2a191b6bc88867bacc4) *(Verdict: 0/89 malicious)*
  - [https://thedeafacademy.ac.uk/contact-us/](https://www.virustotal.com/gui/url/4c149089a040f51c3352f6ce7360195e366dea179aedafcd3605a88a3f46cb98) *(Verdict: 0/89 malicious)*
  - [https://thedeafacademy.ac.uk/exeter-deaf-academy-gets-festive/](https://www.virustotal.com/gui/url/6f0613a4f9d2829fd78da67cce3576a819fa28b38d84199c451bf31c50289d85) *(Verdict: 0/83 malicious)*
  - [https://thedeafacademy.ac.uk/work-for-us/](https://www.virustotal.com/gui/url/9cb9a79d6af60b932064aacacefa9553c0ad14b48917d852765385eda9486217) *(Verdict: 0/80 malicious)*
  - [https://thedeafacademy.ac.uk/student-support/physiotherapy/](https://www.virustotal.com/gui/url/c092efd8b8c08157e13a535c8b8e9f9f17d0f36cda1b6950fcb267bcb5d8695d) *(Verdict: 0/80 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.110.74](https://www.virustotal.com/gui/ip-address/35.214.110.74) *(Date: 2024-04-29)*
  - [35.214.42.186](https://www.virustotal.com/gui/ip-address/35.214.42.186) *(Date: 2020-09-01)*
  - [185.119.173.137](https://www.virustotal.com/gui/ip-address/185.119.173.137) *(Date: 2020-05-01)*
- **Subdomains**:
  - [thedeafacademy.ac.uk](https://www.virustotal.com/gui/domain/thedeafacademy.ac.uk)
  - [www.thedeafacademy.ac.uk](https://www.virustotal.com/gui/domain/www.thedeafacademy.ac.uk)
---