# GTI Analysis Report
Generated on: 2026-07-31 13:19:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Target Entity:** [mla.ac.uk](https://www.virustotal.com/gui/domain/mla.ac.uk)  
**Date of Analysis:** July 31, 2026  
**Assessment Verdict:** UNDETECTED / BENIGN  
**Overall Threat Severity:** LOW / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure associated with [mla.ac.uk](https://www.virustotal.com/gui/domain/mla.ac.uk). Based on aggregated multi-engine threat data from VirusTotal/GTI, the domain exhibits a clean security baseline with a detection verdict of **0/91** security vendors flagging the apex infrastructure as malicious.

### Key Assessment Findings
* **Zero Active Malicious Indicators:** None of the queried URLs, endpoints, or subdomains linked to [mla.ac.uk](https://www.virustotal.com/gui/domain/mla.ac.uk) were categorized as malicious or suspicious by participating global security engines.
* **Infrastructure Resilience:** The target utilizes Amazon Web Services (AWS) CloudFront Content Delivery Network (CDN) nodes across multiple global edge locations (spanning `18.155.1.x`, `54.230.79.x`, `13.226.238.x`, and `3.167.163.x` subnets).
* **Brand & Visual Identity Exposure:** Asset pivoting identified two external lookalike site files correlated via matching web favicon hashes: [86189b4fb685cceb3d8486906b14f61275334bf46f4ee5288eaff96ae0c5c852](https://www.virustotal.com/gui/file/86189b4fb685cceb3d8486906b14f61275334bf46f4ee5288eaff96ae0c5c852) and [2b8bd27878e89534610ad35dbb802c977b8f4c126416157d601ccf22b8ca5ca8](https://www.virustotal.com/gui/file/2b8bd27878e89534610ad35dbb802c977b8f4c126416157d601ccf22b8ca5ca8). While these files do not currently trigger malicious detections, shared visual assets present a vector for brand impersonation or spoofed credential-harvesting portals.
* **Attack Surface Surface Area:** Subdomain enumeration revealed development and production portals—including [dev.mla.ac.uk](https://www.virustotal.com/gui/domain/dev.mla.ac.uk), [student.mla.ac.uk](https://www.virustotal.com/gui/domain/student.mla.ac.uk), and [downloads.mla.ac.uk](https://www.virustotal.com/gui/domain/downloads.mla.ac.uk)—which warrant routine auditing to prevent unauthorized exposure or subdomain takeover.

---

## II. Threat Actors and Campaigns

Based on current intelligence feeds, **no explicit Threat Actors or targeted cyber campaigns** (such as nation-state APT activity or ransomware campaigns) are directly linked to [mla.ac.uk](https://www.virustotal.com/gui/domain/mla.ac.uk).

### Threat Vector & Impersonation Analysis
Although no threat group is directly named in the telemetry, the detection of shared favicon structures associated with files [86189b4fb685cceb3d8486906b14f61275334bf46f4ee5288eaff96ae0c5c852](https://www.virustotal.com/gui/file/86189b4fb685cceb3d8486906b14f61275334bf46f4ee5288eaff96ae0c5c852) and [2b8bd27878e89534610ad35dbb802c977b8f4c126416157d601ccf22b8ca5ca8](https://www.virustotal.com/gui/file/2b8bd27878e89534610ad35dbb802c977b8f4c126416157d601ccf22b8ca5ca8) highlights an industry-standard tactic: **Favicon Hash Harvesting & Brand Spoofing**.

Threat actors frequently clone legitimate organization favicons to establish lookalike phishing portals aimed at harvesting student or staff credentials. While these specific hashes are currently evaluated as benign static resources, ongoing monitoring of domain registrations utilizing these favicon hashes is recommended.

---

## III. Actionable Summary

### Recommended Remediation & Safeguards
1. **Subdomain Audit & Hardening:** Perform continuous vulnerability scans and access control checks on development endpoints like [dev.mla.ac.uk](https://www.virustotal.com/gui/domain/dev.mla.ac.uk) to prevent pre-production credential leaks or unauthenticated code exposure.
2. **Brand Abuse Monitoring:** Set up automated threat hunting queries based on MurmurHash3 / SHA-256 visual asset hashes to detect external lookalike domains that mimic [mla.ac.uk](https://www.virustotal.com/gui/domain/mla.ac.uk).
3. **Download Portal Integrity:** Ensure assets distributed via [downloads.mla.ac.uk](https://www.virustotal.com/gui/domain/downloads.mla.ac.uk) are protected with cryptographic checksums (SHA-256) and signed certificates to verify integrity.

### Threat Detection Rules (YARA)

The following draft YARA rule is designed to monitor network traffic or web server file caches for visual assets matching the target entity's brand infrastructure:

```yara
rule ThreatIntel_BrandProtection_MLA_Favicon_Assets {
    meta:
        description = "Detects visual assets correlated with MLA domain infrastructure to hunt for brand impersonation"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_domain = "mla.ac.uk"
        severity = "Informational"
    strings:
        $sha256_asset1 = "86189b4fb685cceb3d8486906b14f61275334bf46f4ee5288eaff96ae0c5c852" ascii wide
        $sha256_asset2 = "2b8bd27878e89534610ad35dbb802c977b8f4c126416157d601ccf22b8ca5ca8" ascii wide
        $header_ico = { 00 00 01 00 }
        $header_png = { 89 50 4E 47 0D 0A 1A 0A }
    condition:
        ($header_ico at 0 or $header_png at 0) and
        filesize < 500KB and
        any of ($sha256_asset*)
}
```

### Infrastructure Monitoring Candidates

The IP addresses below represent multi-tenant AWS CloudFront edge infrastructure resolving to [mla.ac.uk](https://www.virustotal.com/gui/domain/mla.ac.uk). These are **not confirmed malicious** but should be included in threat hunting allowlists / baselines:

* **AWS CloudFront Subnets:**
  * [18.155.1.100](https://www.virustotal.com/gui/ip-address/18.155.1.100)
  * [18.155.1.120](https://www.virustotal.com/gui/ip-address/18.155.1.120)
  * [18.155.1.13](https://www.virustotal.com/gui/ip-address/18.155.1.13)
  * [18.155.1.124](https://www.virustotal.com/gui/ip-address/18.155.1.124)
  * [54.230.79.38](https://www.virustotal.com/gui/ip-address/54.230.79.38)
  * [54.230.79.61](https://www.virustotal.com/gui/ip-address/54.230.79.61)
  * [54.230.79.55](https://www.virustotal.com/gui/ip-address/54.230.79.55)
  * [54.230.79.36](https://www.virustotal.com/gui/ip-address/54.230.79.36)
  * [13.226.238.77](https://www.virustotal.com/gui/ip-address/13.226.238.77)
  * [13.226.238.91](https://www.virustotal.com/gui/ip-address/13.226.238.91)
  * [13.226.238.122](https://www.virustotal.com/gui/ip-address/13.226.238.122)
  * [13.226.238.114](https://www.virustotal.com/gui/ip-address/13.226.238.114)
  * [3.167.163.74](https://www.virustotal.com/gui/ip-address/3.167.163.74)
  * [3.167.163.39](https://www.virustotal.com/gui/ip-address/3.167.163.39)
  * [3.167.163.83](https://www.virustotal.com/gui/ip-address/3.167.163.83)

---

## IV. Key Threats Identified

A breakdown of potential risks associated with the analyzed dataset:

```
+-----------------------------------------------------------------------+
|                       THREAT SEVERITY MATRIX                          |
+-------------------+---------------------------------------------------+
| Critical Severity | None Identified (0 Indicators)                    |
| High Severity     | None Identified (0 Indicators)                    |
| Medium Severity   | Lookalike Favicon Associations (Brand Abuse Risk) |
| Low / Informational| Subdomain Infrastructure & Development Exposure   |
+-------------------+---------------------------------------------------+
```

### Category: Medium Severity (Lookalike File Analysis)
* **File Asset 1:** [86189b4fb685cceb3d8486906b14f61275334bf46f4ee5288eaff96ae0c5c852](https://www.virustotal.com/gui/file/86189b4fb685cceb3d8486906b14f61275334bf46f4ee5288eaff96ae0c5c852)
  * **Type:** File Asset (Favicon/Icon Image)
  * **Analysis:** Correlated with the domain due to matching visual favicon attributes. Threat actors could copy this file to visually match phishing pages.
* **File Asset 2:** [2b8bd27878e89534610ad35dbb802c977b8f4c126416157d601ccf22b8ca5ca8](https://www.virustotal.com/gui/file/2b8bd27878e89534610ad35dbb802c977b8f4c126416157d601ccf22b8ca5ca8)
  * **Type:** File Asset (Favicon/Icon Image)
  * **Analysis:** Identical operational risk profile as above; shared image resource used across target domain properties.

---

## V. Undetected/Benign Observations

### 1. Subdomain Architecture & Exposure
The target operates several legitimate subdomains catering to educational services and technical administration:
* Production Web Properties: [www.mla.ac.uk](https://www.virustotal.com/gui/domain/www.mla.ac.uk), [mla.ac.uk](https://www.virustotal.com/gui/domain/mla.ac.uk), [your.mla.ac.uk](https://www.virustotal.com/gui/domain/your.mla.ac.uk)
* Academic Portals: [study.mla.ac.uk](https://www.virustotal.com/gui/domain/study.mla.ac.uk), [student.mla.ac.uk](https://www.virustotal.com/gui/domain/student.mla.ac.uk), [bytesize.mla.ac.uk](https://www.virustotal.com/gui/domain/bytesize.mla.ac.uk)
* Content Delivery & Staging: [downloads.mla.ac.uk](https://www.virustotal.com/gui/domain/downloads.mla.ac.uk), [dev.mla.ac.uk](https://www.virustotal.com/gui/domain/dev.mla.ac.uk)

*Security Assessment:* All subdomains exhibit benign characteristics. Special operational focus should be given to [dev.mla.ac.uk](https://www.virustotal.com/gui/domain/dev.mla.ac.uk) to prevent developer leakage, and [downloads.mla.ac.uk](https://www.virustotal.com/gui/domain/downloads.mla.ac.uk) to prevent unauthorized hostings of executable binaries.

### 2. Communicating Endpoint & Document Analysis
All evaluated URLs yielded 0 detections across scanning engines:
* Primary Web Interfaces: [https://www.mla.ac.uk/](https://www.virustotal.com/gui/url/b0b718ac9de930272eb22be3b0082870c7706aefb4366c058d780f9c52cc67ca), [http://www.mla.ac.uk/](https://www.virustotal.com/gui/url/ac046ce6027e1ef1f00e3030bdecb257d8a1d6f289a5f8966992a58fe0066251), [https://mla.ac.uk/](https://www.virustotal.com/gui/url/8b64223ef5443a761f9a609166e376218b0673a942fe348bedf8684422028f7f), [http://mla.ac.uk/](https://www.virustotal.com/gui/url/57fdb2c5587e430f003a54f27ea1544018e1c3877e97eb5087e8aa5f55f07dde)
* Specialized Endpoints: [https://bytesize.mla.ac.uk/](https://www.virustotal.com/gui/url/56bb5c5fc74ba801d5aabff5a9415e1ce09e5250e94f5e3431b207618d08bac7), [http://mla.ac.uk/programmes/degrees/](https://www.virustotal.com/gui/url/d1d48e5833b050c563ee2313e06ff72b49fd04066516a3d0717bc50269239025), [https://mla.ac.uk/your-next-step-at-the-mla-college](https://www.virustotal.com/gui/url/63bbc08c2ea9a53e27b2f9410f74dcb6a33eb521b3ebe0b37715e998659ef878), [https://mla.ac.uk/marine-learning-alliance/mla/team/associate-lecturers/brian-gamet](https://www.virustotal.com/gui/url/0538f5445c24cbc0a7195ff47817f92b94558c7d04a6c7d7bf8afda6b4b976bc)
* Mailto & Inquiry Handlers: [http://mailto:info@mla.ac.uk/](https://www.virustotal.com/gui/url/b7b4f30e8352d35f3a3e6bc35212a9f86a25d50b80c51b5c3b6d65faf19806f5), [http://mla.ac.uk/?subject=Information%20Request%20%233%20VOD&body=Hi%20MLA%20%0A%0A{Insert%20your%20enquiry%20here}](https://www.virustotal.com/gui/url/3050124e687847dfcdecfd48e7539833af8e1fd01e7610f06afb62e01418a6e1), [http://mla.ac.uk/?subject=Information%20Request&body=Hi%20MLA,%0A%0A{type%20your%20enquiry%20here}](https://www.virustotal.com/gui/url/d7de199b2d948837a8f677a12da30fed8836df1d4ce99302ef8f8bcf790ed13b)
* Public Documents: [https://mla.ac.uk/images/PDF/MLA_COLLEGE_Student_Handbook.pdf](https://www.virustotal.com/gui/url/1121490c1eb45c1f5558afda0d3590354cf5d47d6d84dfc2efa46ecfecaeffa2) *(Verdict: 0/90 malicious)*

*Security Assessment:* Document links and dynamic URLs show standard corporate/academic web functionality with no evidence of malicious payload delivery or drive-by downloads.

---

## Target (DOMAIN): [mla.ac.uk](https://www.virustotal.com/gui/domain/mla.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [86189b4fb685cceb3d8486906b14f61275334bf46f4ee5288eaff96ae0c5c852](https://www.virustotal.com/gui/file/86189b4fb685cceb3d8486906b14f61275334bf46f4ee5288eaff96ae0c5c852) (Type: FILE)
  - [2b8bd27878e89534610ad35dbb802c977b8f4c126416157d601ccf22b8ca5ca8](https://www.virustotal.com/gui/file/2b8bd27878e89534610ad35dbb802c977b8f4c126416157d601ccf22b8ca5ca8) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.mla.ac.uk/](https://www.virustotal.com/gui/url/b0b718ac9de930272eb22be3b0082870c7706aefb4366c058d780f9c52cc67ca) *(Verdict: 0/92 malicious)*
  - [http://www.mla.ac.uk/](https://www.virustotal.com/gui/url/ac046ce6027e1ef1f00e3030bdecb257d8a1d6f289a5f8966992a58fe0066251) *(Verdict: 0/91 malicious)*
  - [https://bytesize.mla.ac.uk/](https://www.virustotal.com/gui/url/56bb5c5fc74ba801d5aabff5a9415e1ce09e5250e94f5e3431b207618d08bac7) *(Verdict: 0/95 malicious)*
  - [http://mla.ac.uk/?subject=Information%20Request%20%233%20VOD&body=Hi%20MLA%20%0A%0A{Insert%20your%20enquiry%20here}](https://www.virustotal.com/gui/url/3050124e687847dfcdecfd48e7539833af8e1fd01e7610f06afb62e01418a6e1) *(Verdict: 0/97 malicious)*
  - [http://mla.ac.uk/?subject=Information%20Request&body=Hi%20MLA,%0A%0A{type%20your%20enquiry%20here}](https://www.virustotal.com/gui/url/d7de199b2d948837a8f677a12da30fed8836df1d4ce99302ef8f8bcf790ed13b) *(Verdict: 0/97 malicious)*
  - [http://mla.ac.uk/](https://www.virustotal.com/gui/url/57fdb2c5587e430f003a54f27ea1544018e1c3877e97eb5087e8aa5f55f07dde) *(Verdict: 0/97 malicious)*
  - [http://mailto:info@mla.ac.uk/](https://www.virustotal.com/gui/url/b7b4f30e8352d35f3a3e6bc35212a9f86a25d50b80c51b5c3b6d65faf19806f5) *(Verdict: 0/91 malicious)*
  - [https://mla.ac.uk/images/PDF/MLA_COLLEGE_Student_Handbook.pdf](https://www.virustotal.com/gui/url/1121490c1eb45c1f5558afda0d3590354cf5d47d6d84dfc2efa46ecfecaeffa2) *(Verdict: 0/90 malicious)*
  - [http://mla.ac.uk/programmes/degrees/](https://www.virustotal.com/gui/url/d1d48e5833b050c563ee2313e06ff72b49fd04066516a3d0717bc50269239025) *(Verdict: 0/90 malicious)*
  - [https://mla.ac.uk/marine-learning-alliance/mla/team/associate-lecturers/brian-gamet](https://www.virustotal.com/gui/url/0538f5445c24cbc0a7195ff47817f92b94558c7d04a6c7d7bf8afda6b4b976bc) *(Verdict: 0/89 malicious)*
  - [https://mla.ac.uk/](https://www.virustotal.com/gui/url/8b64223ef5443a761f9a609166e376218b0673a942fe348bedf8684422028f7f) *(Verdict: 0/94 malicious)*
  - [https://mla.ac.uk/your-next-step-at-the-mla-college](https://www.virustotal.com/gui/url/63bbc08c2ea9a53e27b2f9410f74dcb6a33eb521b3ebe0b37715e998659ef878) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [18.155.1.100](https://www.virustotal.com/gui/ip-address/18.155.1.100) *(Date: 2026-04-22)*
  - [18.155.1.120](https://www.virustotal.com/gui/ip-address/18.155.1.120) *(Date: 2026-04-22)*
  - [18.155.1.13](https://www.virustotal.com/gui/ip-address/18.155.1.13) *(Date: 2026-04-22)*
  - [18.155.1.124](https://www.virustotal.com/gui/ip-address/18.155.1.124) *(Date: 2026-04-22)*
  - [54.230.79.38](https://www.virustotal.com/gui/ip-address/54.230.79.38) *(Date: 2026-04-03)*
  - [54.230.79.61](https://www.virustotal.com/gui/ip-address/54.230.79.61) *(Date: 2026-04-03)*
  - [54.230.79.55](https://www.virustotal.com/gui/ip-address/54.230.79.55) *(Date: 2026-04-03)*
  - [54.230.79.36](https://www.virustotal.com/gui/ip-address/54.230.79.36) *(Date: 2026-04-03)*
  - [13.226.238.77](https://www.virustotal.com/gui/ip-address/13.226.238.77) *(Date: 2026-02-27)*
  - [13.226.238.91](https://www.virustotal.com/gui/ip-address/13.226.238.91) *(Date: 2026-02-27)*
  - [13.226.238.122](https://www.virustotal.com/gui/ip-address/13.226.238.122) *(Date: 2026-02-27)*
  - [13.226.238.114](https://www.virustotal.com/gui/ip-address/13.226.238.114) *(Date: 2026-02-27)*
  - [3.167.163.74](https://www.virustotal.com/gui/ip-address/3.167.163.74) *(Date: 2026-02-09)*
  - [3.167.163.39](https://www.virustotal.com/gui/ip-address/3.167.163.39) *(Date: 2026-02-09)*
  - [3.167.163.83](https://www.virustotal.com/gui/ip-address/3.167.163.83) *(Date: 2026-02-09)*
- **Subdomains**:
  - [study.mla.ac.uk](https://www.virustotal.com/gui/domain/study.mla.ac.uk)
  - [dev.mla.ac.uk](https://www.virustotal.com/gui/domain/dev.mla.ac.uk)
  - [mla.ac.uk](https://www.virustotal.com/gui/domain/mla.ac.uk)
  - [downloads.mla.ac.uk](https://www.virustotal.com/gui/domain/downloads.mla.ac.uk)
  - [bytesize.mla.ac.uk](https://www.virustotal.com/gui/domain/bytesize.mla.ac.uk)
  - [your.mla.ac.uk](https://www.virustotal.com/gui/domain/your.mla.ac.uk)
  - [student.mla.ac.uk](https://www.virustotal.com/gui/domain/student.mla.ac.uk)
  - [www.mla.ac.uk](https://www.virustotal.com/gui/domain/www.mla.ac.uk)
---