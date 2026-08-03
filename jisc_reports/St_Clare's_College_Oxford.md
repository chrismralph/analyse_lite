# GTI Analysis Report
Generated on: 2026-07-31 13:36:12


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Target Domain:** [stclares.ac.uk](https://www.virustotal.com/gui/domain/stclares.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted for the domain [stclares.ac.uk](https://www.virustotal.com/gui/domain/stclares.ac.uk), an educational institution network footprint. Based on aggregate multi-engine scanning and telemetry data, the domain maintains an overall threat verdict of **UNDETECTED** with a severity rating of **NONE** (0 out of 91 security vendors flagged the domain as malicious). 

Analysis of associated communicating infrastructure reveals 15 evaluated URLs, 6 historical IP domain resolutions, and 15 distinct subdomains. Across all evaluated endpoints, downloadable media assets (such as PDF prospectus files and job descriptions), and administrative services, zero security vendors identified malicious activity or Indicators of Compromise (IOCs). 

While no active malware, command-and-control (C2) activity, or malicious campaigns are directly linked to [stclares.ac.uk](https://www.virustotal.com/gui/domain/stclares.ac.uk), the domain hosts high-value operational subdomains—including remote access portals ([vpn.stclares.ac.uk](https://www.virustotal.com/gui/domain/vpn.stclares.ac.uk)), credential management systems ([password.stclares.ac.uk](https://www.virustotal.com/gui/domain/password.stclares.ac.uk)), and management information systems ([mis.stclares.ac.uk](https://www.virustotal.com/gui/domain/mis.stclares.ac.uk))—which present a typical target profile for initial access brokers (IABs) and educational sector phishing campaigns.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no specific Threat Actors** are explicitly linked or attributed to [stclares.ac.uk](https://www.virustotal.com/gui/domain/stclares.ac.uk) in the evaluated dataset. No APT signatures, targeted cyber-espionage markers, or ransomware extortion communications were detected across the institution's primary domain or subdomains.

### Campaign Analysis
There are **no active malicious campaigns** identified in the telemetry. 

*Sectorial Threat Context:* Although no threat campaigns were observed, institutions operating within the academic sector (`.ac.uk`) are frequently targeted by threat campaigns focusing on:
1. **Credential Harvesting:** Leveraging subdomains like [password.stclares.ac.uk](https://www.virustotal.com/gui/domain/password.stclares.ac.uk) and [autodiscover.stclares.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stclares.ac.uk) via lookalike spear-phishing templates.
2. **Document-Based Phishing Lures:** Mimicking standard academic PDF uploads (e.g., term fee schedules and application forms) to distribute malicious macros or embedded executable links.

---

## III. Actionable Summary

### 1. Priority Remediation & Security Hardening
* **Implement Strict MFA:** Ensure Multi-Factor Authentication (MFA) is strictly enforced on all external administrative endpoints, specifically [vpn.stclares.ac.uk](https://www.virustotal.com/gui/domain/vpn.stclares.ac.uk), [ols.stclares.ac.uk](https://www.virustotal.com/gui/domain/ols.stclares.ac.uk), and [mis.stclares.ac.uk](https://www.virustotal.com/gui/domain/mis.stclares.ac.uk).
* **Document Integrity Monitoring:** Maintain file integrity monitoring and sanitization (Content Disarm and Reconstruction - CDR) for uploaded public PDF assets residing under web paths like `/app/uploads/` to prevent weaponized file replacement.
* **DNS and SSL/TLS Auditing:** Periodically audit historic IP hostings such as [109.224.228.19](https://www.virustotal.com/gui/ip-address/109.224.228.19) to ensure subdomains do not suffer from dangling DNS vulnerabilities (subdomain takeover risks).

### 2. YARA Detection Rules
Because no malicious binaries were detected in the dataset, the following preventative YARA rule is drafted to detect weaponized PDF lures that impersonate academic prospectuses or document downloads hosted on academic servers:

```yara
rule Detect_Weaponized_Academic_PDF_Lure {
    meta:
        description = "Detects malicious PDF documents attempting to hide executable actions, JavaScript, or suspicious launch triggers in educational document contexts."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_magic = { 25 50 44 46 2D } // %PDF-
        
        // Suspicious elements inside malicious PDFs
        $js1 = "/JavaScript" ascii wide nocase
        $js2 = "/JS" ascii wide nocase
        $open_action = "/OpenAction" ascii wide nocase
        $launch = "/Launch" ascii wide nocase
        $embedded = "/EmbeddedFile" ascii wide nocase
    condition:
        $pdf_magic at 0 and
        (
            ($js1 or $js2) and 
            ($open_action or $launch or $embedded)
        )
}
```

### 3. Network Blocklist & Infrastructure Monitoring Candidates

#### Malicious Blocklist Candidates
* **None**: Zero malicious IPs or domains were identified in this telemetry dataset.

#### Infrastructure Monitoring List (Allowlist & Drift Detection)
The following IP addresses represent active and historical hostings for [stclares.ac.uk](https://www.virustotal.com/gui/domain/stclares.ac.uk). Threat hunters should monitor these addresses for unauthorized IP changes or hosting shifts:
* [109.224.228.19](https://www.virustotal.com/gui/ip-address/109.224.228.19) *(Most Recent Resolution: 2026-06-02)*
* [178.62.47.27](https://www.virustotal.com/gui/ip-address/178.62.47.27) *(Historical: 2019-12-07)*
* [185.134.23.95](https://www.virustotal.com/gui/ip-address/185.134.23.95) *(Historical: 2019-07-03)*
* [185.134.22.221](https://www.virustotal.com/gui/ip-address/185.134.22.221) *(Historical: 2018-10-10)*
* [23.92.223.234](https://www.virustotal.com/gui/ip-address/23.92.223.234) *(Historical: 2018-06-18)*
* [69.172.201.157](https://www.virustotal.com/gui/ip-address/69.172.201.157) *(Historical: 2015-06-30)*

---

## IV. Key Threats Identified

The dataset was thoroughly categorized by threat level:

* **CRITICAL SEVERITY THREATS:** None identified.
* **HIGH SEVERITY THREATS:** None identified.
* **MEDIUM SEVERITY THREATS:** None identified.
* **LOW SEVERITY / ATTACK SURFACE EXPOSURE:**
  * **Exposed Gateway & Portal Subdomains:** Subdomains such as [vpn.stclares.ac.uk](https://www.virustotal.com/gui/domain/vpn.stclares.ac.uk), [password.stclares.ac.uk](https://www.virustotal.com/gui/domain/password.stclares.ac.uk), [mis.stclares.ac.uk](https://www.virustotal.com/gui/domain/mis.stclares.ac.uk), and [enterpriseenrollment.stclares.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.stclares.ac.uk) represent critical administrative login interfaces. While cleanly rated (0 vendor detections), public exposure increases susceptibility to password spraying, brute-force credential attacks, and vulnerability exploitation.

---

## V. Undetected/Benign Observations

All observed infrastructure, hosted PDF files, and subdomains demonstrate clean vendor assessments and legitimate academic operational purposes.

### Evaluated Benign URLs & Assets
* **Core Web Portal Endpoints:**
  * [https://stclares.ac.uk/](https://www.virustotal.com/gui/url/8e9a2d193964f57a31d7f6c2c318d94fd8541411dcebe9db6ad616697fc3c8c2) *(0/92 malicious)*
  * [http://stclares.ac.uk/](https://www.virustotal.com/gui/url/a894b5d5f418b7973f7c27f1763bcd5e01eb7206e1b00bdd1fcf5721394e8f58) *(0/92 malicious)*
  * [http://www.stclares.ac.uk/](https://www.virustotal.com/gui/url/217b7879f7b02e742abafad95734606958264632f17bdfccbfa63efa0f2c0265) *(0/93 malicious)*
  * [https://info.stclares.ac.uk/](https://www.virustotal.com/gui/url/82e8087a664c5def017ec9f46bef1437d987cfa244d75db825f4336c725de8d5) *(0/97 malicious)*
  * [http://info.stclares.ac.uk/](https://www.virustotal.com/gui/url/88fa423b453cb51508ff3f42a5011010a02cfb477eb5cc408c01520b8341e2d7) *(0/97 malicious)*

* **Educational Program & Recruitment Web Pages:**
  * [https://stclares.ac.uk/our-courses/summer-courses/summer-teenagers/merrist-wood/](https://www.virustotal.com/gui/url/1aab0b9ce653e47488a7dfc2451e83e6964a4da6bd2ba50d02acd8948a71e2b1) *(0/92 malicious)*
  * [https://stclares.ac.uk/our-courses/international-baccalaureate/scholarships/](https://www.virustotal.com/gui/url/e25e281a04b335adbdda32036e16f6c003ebaf5bd1f1af11a202f8cc94df5c22) *(0/97 malicious)*
  * [https://stclares.ac.uk/contact-us/recruitment-and-careers/](https://www.virustotal.com/gui/url/0ba920c31ebd5890f269978f2c2429db001c354ae2cd459a7359457ada46eb48) *(0/96 malicious)*
  * [https://stclares.ac.uk/our-courses/internationalcollege/english-plus-academic-subjects/](https://www.virustotal.com/gui/url/5336be2327b7e94825b82e2c531daa735f5c1a6486cb4b3fef67bd2a7ef45111) *(0/96 malicious)*
  * [https://stclares.ac.uk/our-courses/internationalcollege/undergraduate-programme/](https://www.virustotal.com/gui/url/70901d69d70b6860ea32cd1272434a0158abdfed020e8afd397b690d5e5378b4) *(0/96 malicious)*
  * [https://stclares.ac.uk/our-courses/internationalcollege/](https://www.virustotal.com/gui/url/ea8b1a3e5e00b3e120d12b7dfd3717d5da76aad4c0039a047cbc2ae858a50c07) *(0/96 malicious)*

* **Public Document Assets (PDFs):**
  * [https://stclares.ac.uk/app/uploads/St-Clares-IB-brochure-rebrand-SUBJECTS-ONLY-BROCHURES-SPREADS.pdf](https://www.virustotal.com/gui/url/d3477a0774d6d6d07fa204a83a3a7243a81e87e10711942849c82a13b29e10e4) *(0/95 malicious)*
  * [https://stclares.ac.uk/app/uploads/J075840-St-Clares-Prospectus-Build_IB-no-QR-codes-2025-26-WEB.pdf](https://www.virustotal.com/gui/url/4a2acd7cb174eb08a454bcf4c55c352746350b5e951b431946c625cc0c2c75fe) *(0/95 malicious)*
  * [https://stclares.ac.uk/app/uploads/JD-Housekeeping-Assistant-June-24-final.pdf](https://www.virustotal.com/gui/url/a1dd7dd4f74fa1589c3775f78e359b07b2de0309919d09e6106dfe19132974a8) *(0/97 malicious)*
  * [https://stclares.ac.uk/app/uploads/IB-term-dates-and-fees-2024-25.pdf](https://www.virustotal.com/gui/url/a690ae61b07688044dab619280c80d2b360ac67bf79d711c02f8b0ebdcca04b5) *(0/96 malicious)*

### Identified Institutional Subdomains
All observed subdomains are mapped to standard institutional functions and present no security flags:
* Institutional Portals: [giving.stclares.ac.uk](https://www.virustotal.com/gui/domain/giving.stclares.ac.uk), [student.stclares.ac.uk](https://www.virustotal.com/gui/domain/student.stclares.ac.uk), [parent.stclares.ac.uk](https://www.virustotal.com/gui/domain/parent.stclares.ac.uk), [library.stclares.ac.uk](https://www.virustotal.com/gui/domain/library.stclares.ac.uk)
* Administrative & System Subdomains: [info.stclares.ac.uk](https://www.virustotal.com/gui/domain/info.stclares.ac.uk), [mis.stclares.ac.uk](https://www.virustotal.com/gui/domain/mis.stclares.ac.uk), [ols.stclares.ac.uk](https://www.virustotal.com/gui/domain/ols.stclares.ac.uk), [unitedev.stclares.ac.uk](https://www.virustotal.com/gui/domain/unitedev.stclares.ac.uk), [advsf.stclares.ac.uk](https://www.virustotal.com/gui/domain/advsf.stclares.ac.uk)
* Access & Communications Infrastructure: [vpn.stclares.ac.uk](https://www.virustotal.com/gui/domain/vpn.stclares.ac.uk), [password.stclares.ac.uk](https://www.virustotal.com/gui/domain/password.stclares.ac.uk), [enterpriseenrollment.stclares.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.stclares.ac.uk), [autodiscover.stclares.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stclares.ac.uk), [sip.stclares.ac.uk](https://www.virustotal.com/gui/domain/sip.stclares.ac.uk), [img.stclares.ac.uk](https://www.virustotal.com/gui/domain/img.stclares.ac.uk)

---

## Target (DOMAIN): [stclares.ac.uk](https://www.virustotal.com/gui/domain/stclares.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://stclares.ac.uk/](https://www.virustotal.com/gui/url/8e9a2d193964f57a31d7f6c2c318d94fd8541411dcebe9db6ad616697fc3c8c2) *(Verdict: 0/92 malicious)*
  - [https://stclares.ac.uk/our-courses/summer-courses/summer-teenagers/merrist-wood/](https://www.virustotal.com/gui/url/1aab0b9ce653e47488a7dfc2451e83e6964a4da6bd2ba50d02acd8948a71e2b1) *(Verdict: 0/92 malicious)*
  - [http://stclares.ac.uk/](https://www.virustotal.com/gui/url/a894b5d5f418b7973f7c27f1763bcd5e01eb7206e1b00bdd1fcf5721394e8f58) *(Verdict: 0/92 malicious)*
  - [http://www.stclares.ac.uk/](https://www.virustotal.com/gui/url/217b7879f7b02e742abafad95734606958264632f17bdfccbfa63efa0f2c0265) *(Verdict: 0/93 malicious)*
  - [https://stclares.ac.uk/app/uploads/St-Clares-IB-brochure-rebrand-SUBJECTS-ONLY-BROCHURES-SPREADS.pdf](https://www.virustotal.com/gui/url/d3477a0774d6d6d07fa204a83a3a7243a81e87e10711942849c82a13b29e10e4) *(Verdict: 0/95 malicious)*
  - [https://stclares.ac.uk/app/uploads/J075840-St-Clares-Prospectus-Build_IB-no-QR-codes-2025-26-WEB.pdf](https://www.virustotal.com/gui/url/4a2acd7cb174eb08a454bcf4c55c352746350b5e951b431946c625cc0c2c75fe) *(Verdict: 0/95 malicious)*
  - [https://stclares.ac.uk/app/uploads/JD-Housekeeping-Assistant-June-24-final.pdf](https://www.virustotal.com/gui/url/a1dd7dd4f74fa1589c3775f78e359b07b2de0309919d09e6106dfe19132974a8) *(Verdict: 0/97 malicious)*
  - [https://stclares.ac.uk/our-courses/international-baccalaureate/scholarships/](https://www.virustotal.com/gui/url/e25e281a04b335adbdda32036e16f6c003ebaf5bd1f1af11a202f8cc94df5c22) *(Verdict: 0/97 malicious)*
  - [https://info.stclares.ac.uk/](https://www.virustotal.com/gui/url/82e8087a664c5def017ec9f46bef1437d987cfa244d75db825f4336c725de8d5) *(Verdict: 0/97 malicious)*
  - [http://info.stclares.ac.uk/](https://www.virustotal.com/gui/url/88fa423b453cb51508ff3f42a5011010a02cfb477eb5cc408c01520b8341e2d7) *(Verdict: 0/97 malicious)*
  - [https://stclares.ac.uk/contact-us/recruitment-and-careers/](https://www.virustotal.com/gui/url/0ba920c31ebd5890f269978f2c2429db001c354ae2cd459a7359457ada46eb48) *(Verdict: 0/96 malicious)*
  - [https://stclares.ac.uk/our-courses/internationalcollege/english-plus-academic-subjects/](https://www.virustotal.com/gui/url/5336be2327b7e94825b82e2c531daa735f5c1a6486cb4b3fef67bd2a7ef45111) *(Verdict: 0/96 malicious)*
  - [https://stclares.ac.uk/app/uploads/IB-term-dates-and-fees-2024-25.pdf](https://www.virustotal.com/gui/url/a690ae61b07688044dab619280c80d2b360ac67bf79d711c02f8b0ebdcca04b5) *(Verdict: 0/96 malicious)*
  - [https://stclares.ac.uk/our-courses/internationalcollege/undergraduate-programme/](https://www.virustotal.com/gui/url/70901d69d70b6860ea32cd1272434a0158abdfed020e8afd397b690d5e5378b4) *(Verdict: 0/96 malicious)*
  - [https://stclares.ac.uk/our-courses/internationalcollege/](https://www.virustotal.com/gui/url/ea8b1a3e5e00b3e120d12b7dfd3717d5da76aad4c0039a047cbc2ae858a50c07) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [109.224.228.19](https://www.virustotal.com/gui/ip-address/109.224.228.19) *(Date: 2026-06-02)*
  - [178.62.47.27](https://www.virustotal.com/gui/ip-address/178.62.47.27) *(Date: 2019-12-07)*
  - [185.134.23.95](https://www.virustotal.com/gui/ip-address/185.134.23.95) *(Date: 2019-07-03)*
  - [185.134.22.221](https://www.virustotal.com/gui/ip-address/185.134.22.221) *(Date: 2018-10-10)*
  - [23.92.223.234](https://www.virustotal.com/gui/ip-address/23.92.223.234) *(Date: 2018-06-18)*
  - [69.172.201.157](https://www.virustotal.com/gui/ip-address/69.172.201.157) *(Date: 2015-06-30)*
- **Subdomains**:
  - [giving.stclares.ac.uk](https://www.virustotal.com/gui/domain/giving.stclares.ac.uk)
  - [unitedev.stclares.ac.uk](https://www.virustotal.com/gui/domain/unitedev.stclares.ac.uk)
  - [ols.stclares.ac.uk](https://www.virustotal.com/gui/domain/ols.stclares.ac.uk)
  - [info.stclares.ac.uk](https://www.virustotal.com/gui/domain/info.stclares.ac.uk)
  - [mis.stclares.ac.uk](https://www.virustotal.com/gui/domain/mis.stclares.ac.uk)
  - [password.stclares.ac.uk](https://www.virustotal.com/gui/domain/password.stclares.ac.uk)
  - [enterpriseenrollment.stclares.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.stclares.ac.uk)
  - [vpn.stclares.ac.uk](https://www.virustotal.com/gui/domain/vpn.stclares.ac.uk)
  - [img.stclares.ac.uk](https://www.virustotal.com/gui/domain/img.stclares.ac.uk)
  - [sip.stclares.ac.uk](https://www.virustotal.com/gui/domain/sip.stclares.ac.uk)
  - [library.stclares.ac.uk](https://www.virustotal.com/gui/domain/library.stclares.ac.uk)
  - [student.stclares.ac.uk](https://www.virustotal.com/gui/domain/student.stclares.ac.uk)
  - [advsf.stclares.ac.uk](https://www.virustotal.com/gui/domain/advsf.stclares.ac.uk)
  - [parent.stclares.ac.uk](https://www.virustotal.com/gui/domain/parent.stclares.ac.uk)
  - [autodiscover.stclares.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stclares.ac.uk)
---