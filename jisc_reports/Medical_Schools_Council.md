# GTI Analysis Report
Generated on: 2026-07-31 13:18:47


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT

**Generated:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Scope:** Academic & Healthcare Infrastructure Domain Analysis  

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of targeted domain infrastructure associated with UK higher education and medical education entities: [catch.ac.uk](https://www.virustotal.com/gui/domain/catch.ac.uk), [medschools.ac.uk](https://www.virustotal.com/gui/domain/medschools.ac.uk), [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk), and [ukmed.ac.uk](https://www.virustotal.com/gui/domain/ukmed.ac.uk). 

An aggregate analysis across VirusTotal and Global Threat Intelligence (GTI) engines indicates a **CLEAN / BENIGN** security posture (0/91 security vendor detections across all targets) with an overall assessment verdict of **UNDETECTED** and a severity level of **NONE**. 

Key Findings and Strategic Observations:
* **Infrastructure Integrity:** None of the domains, associated subdomains, resolved IP addresses, or associated resource URLs exhibit malicious activity, host command-and-control (C2) infrastructure, or serve malicious binaries.
* **Content Profiling:** Analyzed resources primarily consist of benign informational web pages, educational course entry requirements, and legitimate PDF documents (e.g., hosted on [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk)).
* **Network Infrastructure:** Network resolutions point to well-known CDN and hosting providers (including Cloudflare networks such as [104.21.0.167](https://www.virustotal.com/gui/ip-address/104.21.0.167) and [172.67.128.31](https://www.virustotal.com/gui/ip-address/172.67.128.31), alongside UK academic/regional network ranges).
* **Risk Context:** Although currently benign, educational domains are high-value targets for credential harvesting, brand impersonation, and watering-hole attacks due to their trusted `.ac.uk` top-level domain status.

---

## II. Threat Actors and Campaigns

Based on the provided telemetry and threat intelligence feeds, **no active Threat Actors or malicious Campaigns** were identified in association with [catch.ac.uk](https://www.virustotal.com/gui/domain/catch.ac.uk), [medschools.ac.uk](https://www.virustotal.com/gui/domain/medschools.ac.uk), [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk), or [ukmed.ac.uk](https://www.virustotal.com/gui/domain/ukmed.ac.uk).

### Adversarial Context & Risk Evaluation
* **Watering Hole Risk:** Academic platforms hosting public guidance and downloadable PDFs (such as the content located on [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk)) are occasionally targeted by cybercriminals attempting to replace benign files with weaponized payloads or leverage content management system (CMS) vulnerabilities (e.g., WordPress upload directories).
* **Brand Abuse & Typosquatting:** Highly trusted academic domains can be leveraged by phishing campaigns. Security operations should maintain continuous monitoring for domain lookalikes or rogue subdomains (e.g., monitoring staging hostnames like [new.ukmed.ac.uk](https://www.virustotal.com/gui/domain/new.ukmed.ac.uk)).

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Steps
1. **CMS Security Auditing:** Enforce strict access control and file integrity monitoring (FIM) over upload directories (e.g., `/wp-content/uploads/` observed under [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk)) to prevent unauthorized placement of executable code or webshells.
2. **Subdomain Lifecycle Management:** Audit non-standard or legacy subdomains, such as [new.ukmed.ac.uk](https://www.virustotal.com/gui/domain/new.ukmed.ac.uk), to ensure unused environments are decommissioned and do not present orphaned DNS/subdomain takeover opportunities.
3. **HTTP Strict Transport Security (HSTS):** Enforce HTTPS across all HTTP requests across [http://catch.ac.uk/](https://www.virustotal.com/gui/url/43fe6d0f4797b81c04a966a9248d14998d4dea66bde56a0cbdc5834a314ef38d), [http://medschools.ac.uk/](https://www.virustotal.com/gui/url/083fd01579f72ff9be4ae65b292b0a822007411eeadf806d43410fd8a8e177b2), [http://studyinghealthcare.ac.uk/](https://www.virustotal.com/gui/url/9d438e117ee49b50b78c5c0791e3093bd98667952942fe07480f34617c3f486e), and [http://ukmed.ac.uk/](https://www.virustotal.com/gui/url/2b260bcb7c6aff3d1c8ed961f0e863b9f663c38400e1796efbeda977d9e89f92) to eliminate cleartext communication vectors.

### Defensive YARA Rule Syntax
Because no malicious binaries or hashes were observed in the current intelligence sample, the following proactive hunting YARA rule is provided to detect potential weaponization attempts (e.g., PDF documents containing automatic execution vectors or JavaScript embedded within public document repositories):

```yara
rule Hunt_Suspicious_Academic_PDF_Objects {
    meta:
        description = "Detects PDF files with embedded JavaScript or automatic execution triggers within academic document uploads"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Threat Analysis Report"
        severity = "INFORMATIONAL"
    strings:
        $pdf_magic = { 25 50 44 46 }
        $js = "/JavaScript" ascii wide
        $js_short = "/JS" ascii wide
        $open_action = "/OpenAction" ascii wide
        $launch = "/Launch" ascii wide
    condition:
        $pdf_magic at 0 and ($js or $js_short) and ($open_action or $launch)
}
```

### Network Blocklist / Telemetry Candidates
*Note: The IPs and domains below are clean infrastructure components supporting legitimate organizations. Blocklisting is **not recommended** for outbound firewall policies unless active compromised behavior is detected. They are documented here for passive SIEM/DNS logging context.*

* **Infrastructure Domains:**
  * [catch.ac.uk](https://www.virustotal.com/gui/domain/catch.ac.uk)
  * [medschools.ac.uk](https://www.virustotal.com/gui/domain/medschools.ac.uk)
  * [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk)
  * [ukmed.ac.uk](https://www.virustotal.com/gui/domain/ukmed.ac.uk)
* **Associated IP Addresses:**
  * [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1)
  * [84.19.96.73](https://www.virustotal.com/gui/ip-address/84.19.96.73)
  * [104.21.0.167](https://www.virustotal.com/gui/ip-address/104.21.0.167)
  * [172.67.128.31](https://www.virustotal.com/gui/ip-address/172.67.128.31)
  * [84.19.96.18](https://www.virustotal.com/gui/ip-address/84.19.96.18)
  * [91.204.209.212](https://www.virustotal.com/gui/ip-address/91.204.209.212)
  * [185.151.30.170](https://www.virustotal.com/gui/ip-address/185.151.30.170)
  * [143.167.249.145](https://www.virustotal.com/gui/ip-address/143.167.249.145)

---

## IV. Key Threats Identified

The telemetry analysis across all vendors revealed **zero malicious indicators**. Findings are categorized below by threat severity:

### Critical Severity
* *No findings reported.*

### High Severity
* *No findings reported.*

### Medium Severity
* *No findings reported.*

### Low / Info Severity
* **Cleartext Web Services Enabled:** Multiple target domains allow unencrypted HTTP connections (e.g., [http://catch.ac.uk/](https://www.virustotal.com/gui/url/43fe6d0f4797b81c04a966a9248d14998d4dea66bde56a0cbdc5834a314ef38d), [http://medschools.ac.uk/](https://www.virustotal.com/gui/url/083fd01579f72ff9be4ae65b292b0a822007411eeadf806d43410fd8a8e177b2), [http://studyinghealthcare.ac.uk/](https://www.virustotal.com/gui/url/9d438e117ee49b50b78c5c0791e3093bd98667952942fe07480f34617c3f486e), and [http://ukmed.ac.uk/](https://www.virustotal.com/gui/url/2b260bcb7c6aff3d1c8ed961f0e863b9f663c38400e1796efbeda977d9e89f92)).
* **CMS Public Directories:** Exposure of standard CMS paths (e.g., `/wp-content/uploads/` on [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk)) requires strict permission management.

---

## V. Undetected/Benign Observations

Detailed analysis of the underlying domains, subdomains, network resolutions, and associated URLs confirms that all evaluated assets are legitimate educational/healthcare resources.

### 1. Target Domain: [catch.ac.uk](https://www.virustotal.com/gui/domain/catch.ac.uk)
* **Detection Verdict:** 0/91 vendors (UNDETECTED | Severity: NONE)
* **Associated Subdomains:**
  * [catch.ac.uk](https://www.virustotal.com/gui/domain/catch.ac.uk)
  * [www.catch.ac.uk](https://www.virustotal.com/gui/domain/www.catch.ac.uk)
* **Associated Endpoint URLs:**
  * [http://catch.ac.uk/](https://www.virustotal.com/gui/url/43fe6d0f4797b81c04a966a9248d14998d4dea66bde56a0cbdc5834a314ef38d) (0/94 malicious)
  * [https://www.catch.ac.uk/](https://www.virustotal.com/gui/url/abffb35189db5a9830d854809405cfc1c60f062a900bd0704a4a27715836ffaa) (0/94 malicious)
* **IP Address Resolutions:**
  * [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1)
  * [84.19.96.73](https://www.virustotal.com/gui/ip-address/84.19.96.73)

### 2. Target Domain: [medschools.ac.uk](https://www.virustotal.com/gui/domain/medschools.ac.uk)
* **Detection Verdict:** 0/91 vendors (UNDETECTED | Severity: NONE)
* **Associated Subdomains:**
  * [medschools.ac.uk](https://www.virustotal.com/gui/domain/medschools.ac.uk)
  * [www.medschools.ac.uk](https://www.virustotal.com/gui/domain/www.medschools.ac.uk)
* **Associated Endpoint URLs:**
  * [https://medschools.ac.uk/](https://www.virustotal.com/gui/url/b9a139d3d6768e37411bcdb74dfb66c7d4a06790065a6a987ad61de84227455b) (0/92 malicious)
  * [https://www.medschools.ac.uk/](https://www.virustotal.com/gui/url/3efe7f41b43b78fbd45820645e0111ac41ff409413407f9900d87578fd31e9a8) (0/93 malicious)
  * [http://medschools.ac.uk/](https://www.virustotal.com/gui/url/083fd01579f72ff9be4ae65b292b0a822007411eeadf806d43410fd8a8e177b2) (0/92 malicious)
* **IP Address Resolutions:**
  * [104.21.0.167](https://www.virustotal.com/gui/ip-address/104.21.0.167)
  * [172.67.128.31](https://www.virustotal.com/gui/ip-address/172.67.128.31)
  * [84.19.96.18](https://www.virustotal.com/gui/ip-address/84.19.96.18)

### 3. Target Domain: [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk)
* **Detection Verdict:** 0/91 vendors (UNDETECTED | Severity: NONE)
* **Associated Subdomains:**
  * [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk)
  * [www.studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/www.studyinghealthcare.ac.uk)
* **Associated Endpoint URLs & Benign Documents:**
  * [https://studyinghealthcare.ac.uk/wp-content/uploads/2021/04/Professionalism-for-applicants-to-medicine-1.pdf](https://www.virustotal.com/gui/url/cce864bd4a12d0b64fc8626592197beadb74f6a81c656554cdd8c3bc299cc56b) (0/98 malicious)
  * [https://studyinghealthcare.ac.uk/wp-content/uploads/2024/04/DSC_Entry-Requirements-entry-2024.pdf](https://www.virustotal.com/gui/url/85946ad84ee01e70217ae7018c3823ea19fe4b11f78e9d9cc181ab89369f83d8) (0/97 malicious)
  * [http://studyinghealthcare.ac.uk/](https://www.virustotal.com/gui/url/9d438e117ee49b50b78c5c0791e3093bd98667952942fe07480f34617c3f486e) (0/97 malicious)
  * [https://studyinghealthcare.ac.uk/](https://www.virustotal.com/gui/url/5bd1c8b3ab204e529998484f62656438e78e309dcaf86214b1caed70afc6bd56) (0/96 malicious)
  * [https://studyinghealthcare.ac.uk/resource/entry-requirements-for-uk-dental-schools-2025-entry/](https://www.virustotal.com/gui/url/d16e31927a8ca07b892511ac67dd9fb5620df692c1ffbea690373bfe849c89a2) (0/96 malicious)
  * [https://studyinghealthcare.ac.uk/applications/pharmacy/careers-in-pharmacy/](https://www.virustotal.com/gui/url/75d46dc75faa76b43bff6be2aa916d52d89795b633cd902430ca7f3ab049238a) (0/96 malicious)
  * [https://studyinghealthcare.ac.uk/why-dentistry/](https://www.virustotal.com/gui/url/06258daef34ace4564ba6eaa8fb8e910fe3119112312ad519ee578f06f37bd30) (0/96 malicious)
  * [https://studyinghealthcare.ac.uk/interviews/pharmacy-interview-preparation/](https://www.virustotal.com/gui/url/56205d1a1a93992cf94330398ec17bbe085b9e4a2afe79f0526210c2ec0e3996) (0/93 malicious)
  * [https://studyinghealthcare.ac.uk/resource/brighton-and-sussex-medical-school-virtual-work-experience/](https://www.virustotal.com/gui/url/02935c28843f466e1bb3c278e10ac8465dc54293728c464e5a97322e2f96cb60) (0/90 malicious)
  * [https://studyinghealthcare.ac.uk/applications/dentistry/entry-requirements-dentistry/](https://www.virustotal.com/gui/url/81ef13a18870bfc30f027fddb4f6db5f7f68ad6b574e4bb9d4acf22a826f3cf8) (0/90 malicious)
  * [https://studyinghealthcare.ac.uk/applications/pharmacy/why-pharmacy/](https://www.virustotal.com/gui/url/69d6e84a171be45db44b7706d4c1b2401464a897d4beb6fd3989c54ee4c99a8f) (0/90 malicious)
  * [https://studyinghealthcare.ac.uk/applications/dentistry/why-dentistry/](https://www.virustotal.com/gui/url/6005e8764ce76d0c2402975e25e8bf6d0399c1b2d1a0cb6525254f1b62d098f8) (0/88 malicious)
  * [https://studyinghealthcare.ac.uk/applications/dentistry/the-ucas-application-dentistry/](https://www.virustotal.com/gui/url/e9fabfc9c087fb4b7fddf9f79c03e688c3a434f3e2fa49fc3faa9073daa7c0d0) (0/92 malicious)
  * [https://studyinghealthcare.ac.uk/applications/medicine/the-ucas-application-medicine/](https://www.virustotal.com/gui/url/99164ce72cd811aaa1f42a24fbb04d68e9a176ad8661f476b65b5c017af4dc61) (0/92 malicious)
  * [https://studyinghealthcare.ac.uk/applications/pharmacy/entry-requirements-pharmacy/](https://www.virustotal.com/gui/url/434811c32ad2c8cc97c44460d283f85f1b862f138b0120d83e601194d406b163) (0/89 malicious)
* **IP Address Resolutions:**
  * [91.204.209.212](https://www.virustotal.com/gui/ip-address/91.204.209.212)
  * [185.151.30.170](https://www.virustotal.com/gui/ip-address/185.151.30.170)

### 4. Target Domain: [ukmed.ac.uk](https://www.virustotal.com/gui/domain/ukmed.ac.uk)
* **Detection Verdict:** 0/91 vendors (UNDETECTED | Severity: NONE)
* **Associated Subdomains:**
  * [ukmed.ac.uk](https://www.virustotal.com/gui/domain/ukmed.ac.uk)
  * [new.ukmed.ac.uk](https://www.virustotal.com/gui/domain/new.ukmed.ac.uk)
  * [www.ukmed.ac.uk](https://www.virustotal.com/gui/domain/www.ukmed.ac.uk)
* **Associated Endpoint URLs:**
  * [http://ukmed.ac.uk/](https://www.virustotal.com/gui/url/2b260bcb7c6aff3d1c8ed961f0e863b9f663c38400e1796efbeda977d9e89f92) (0/92 malicious)
  * [https://www.ukmed.ac.uk/](https://www.virustotal.com/gui/url/21d64903193c729faf45ee9af83ea7813514c30046933890a371fd9d7013d88e) (0/95 malicious)
  * [https://ukmed.ac.uk/](https://www.virustotal.com/gui/url/0827a5eed269bb23281974ced52f13dd4c66b1c2d11385da8d7df5590cda8332) (0/92 malicious)
* **IP Address Resolutions:**
  * [143.167.249.145](https://www.virustotal.com/gui/ip-address/143.167.249.145)

---

## Target (DOMAIN): [catch.ac.uk](https://www.virustotal.com/gui/domain/catch.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://catch.ac.uk/](https://www.virustotal.com/gui/url/43fe6d0f4797b81c04a966a9248d14998d4dea66bde56a0cbdc5834a314ef38d) *(Verdict: 0/94 malicious)*
  - [https://www.catch.ac.uk/](https://www.virustotal.com/gui/url/abffb35189db5a9830d854809405cfc1c60f062a900bd0704a4a27715836ffaa) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1) *(Date: 2026-02-09)*
  - [84.19.96.73](https://www.virustotal.com/gui/ip-address/84.19.96.73) *(Date: 2021-06-15)*
- **Subdomains**:
  - [catch.ac.uk](https://www.virustotal.com/gui/domain/catch.ac.uk)
  - [www.catch.ac.uk](https://www.virustotal.com/gui/domain/www.catch.ac.uk)
---
## Target (DOMAIN): [medschools.ac.uk](https://www.virustotal.com/gui/domain/medschools.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://medschools.ac.uk/](https://www.virustotal.com/gui/url/b9a139d3d6768e37411bcdb74dfb66c7d4a06790065a6a987ad61de84227455b) *(Verdict: 0/92 malicious)*
  - [https://www.medschools.ac.uk/](https://www.virustotal.com/gui/url/3efe7f41b43b78fbd45820645e0111ac41ff409413407f9900d87578fd31e9a8) *(Verdict: 0/93 malicious)*
  - [http://medschools.ac.uk/](https://www.virustotal.com/gui/url/083fd01579f72ff9be4ae65b292b0a822007411eeadf806d43410fd8a8e177b2) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.0.167](https://www.virustotal.com/gui/ip-address/104.21.0.167) *(Date: 2025-07-16)*
  - [172.67.128.31](https://www.virustotal.com/gui/ip-address/172.67.128.31) *(Date: 2025-07-16)*
  - [84.19.96.18](https://www.virustotal.com/gui/ip-address/84.19.96.18) *(Date: 2019-09-03)*
- **Subdomains**:
  - [medschools.ac.uk](https://www.virustotal.com/gui/domain/medschools.ac.uk)
  - [www.medschools.ac.uk](https://www.virustotal.com/gui/domain/www.medschools.ac.uk)
---
## Target (DOMAIN): [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://studyinghealthcare.ac.uk/wp-content/uploads/2021/04/Professionalism-for-applicants-to-medicine-1.pdf](https://www.virustotal.com/gui/url/cce864bd4a12d0b64fc8626592197beadb74f6a81c656554cdd8c3bc299cc56b) *(Verdict: 0/98 malicious)*
  - [https://studyinghealthcare.ac.uk/wp-content/uploads/2024/04/DSC_Entry-Requirements-entry-2024.pdf](https://www.virustotal.com/gui/url/85946ad84ee01e70217ae7018c3823ea19fe4b11f78e9d9cc181ab89369f83d8) *(Verdict: 0/97 malicious)*
  - [http://studyinghealthcare.ac.uk/](https://www.virustotal.com/gui/url/9d438e117ee49b50b78c5c0791e3093bd98667952942fe07480f34617c3f486e) *(Verdict: 0/97 malicious)*
  - [https://studyinghealthcare.ac.uk/](https://www.virustotal.com/gui/url/5bd1c8b3ab204e529998484f62656438e78e309dcaf86214b1caed70afc6bd56) *(Verdict: 0/96 malicious)*
  - [https://studyinghealthcare.ac.uk/resource/entry-requirements-for-uk-dental-schools-2025-entry/](https://www.virustotal.com/gui/url/d16e31927a8ca07b892511ac67dd9fb5620df692c1ffbea690373bfe849c89a2) *(Verdict: 0/96 malicious)*
  - [https://studyinghealthcare.ac.uk/applications/pharmacy/careers-in-pharmacy/](https://www.virustotal.com/gui/url/75d46dc75faa76b43bff6be2aa916d52d89795b633cd902430ca7f3ab049238a) *(Verdict: 0/96 malicious)*
  - [https://studyinghealthcare.ac.uk/why-dentistry/](https://www.virustotal.com/gui/url/06258daef34ace4564ba6eaa8fb8e910fe3119112312ad519ee578f06f37bd30) *(Verdict: 0/96 malicious)*
  - [https://studyinghealthcare.ac.uk/interviews/pharmacy-interview-preparation/](https://www.virustotal.com/gui/url/56205d1a1a93992cf94330398ec17bbe085b9e4a2afe79f0526210c2ec0e3996) *(Verdict: 0/93 malicious)*
  - [https://studyinghealthcare.ac.uk/resource/brighton-and-sussex-medical-school-virtual-work-experience/](https://www.virustotal.com/gui/url/02935c28843f466e1bb3c278e10ac8465dc54293728c464e5a97322e2f96cb60) *(Verdict: 0/90 malicious)*
  - [https://studyinghealthcare.ac.uk/applications/dentistry/entry-requirements-dentistry/](https://www.virustotal.com/gui/url/81ef13a18870bfc30f027fddb4f6db5f7f68ad6b574e4bb9d4acf22a826f3cf8) *(Verdict: 0/90 malicious)*
  - [https://studyinghealthcare.ac.uk/applications/pharmacy/why-pharmacy/](https://www.virustotal.com/gui/url/69d6e84a171be45db44b7706d4c1b2401464a897d4beb6fd3989c54ee4c99a8f) *(Verdict: 0/90 malicious)*
  - [https://studyinghealthcare.ac.uk/applications/dentistry/why-dentistry/](https://www.virustotal.com/gui/url/6005e8764ce76d0c2402975e25e8bf6d0399c1b2d1a0cb6525254f1b62d098f8) *(Verdict: 0/88 malicious)*
  - [https://studyinghealthcare.ac.uk/applications/dentistry/the-ucas-application-dentistry/](https://www.virustotal.com/gui/url/e9fabfc9c087fb4b7fddf9f79c03e688c3a434f3e2fa49fc3faa9073daa7c0d0) *(Verdict: 0/92 malicious)*
  - [https://studyinghealthcare.ac.uk/applications/medicine/the-ucas-application-medicine/](https://www.virustotal.com/gui/url/99164ce72cd811aaa1f42a24fbb04d68e9a176ad8661f476b65b5c017af4dc61) *(Verdict: 0/92 malicious)*
  - [https://studyinghealthcare.ac.uk/applications/pharmacy/entry-requirements-pharmacy/](https://www.virustotal.com/gui/url/434811c32ad2c8cc97c44460d283f85f1b862f138b0120d83e601194d406b163) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [91.204.209.212](https://www.virustotal.com/gui/ip-address/91.204.209.212) *(Date: 2025-07-04)*
  - [185.151.30.170](https://www.virustotal.com/gui/ip-address/185.151.30.170) *(Date: 2021-02-03)*
- **Subdomains**:
  - [www.studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/www.studyinghealthcare.ac.uk)
  - [studyinghealthcare.ac.uk](https://www.virustotal.com/gui/domain/studyinghealthcare.ac.uk)
---
## Target (DOMAIN): [ukmed.ac.uk](https://www.virustotal.com/gui/domain/ukmed.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ukmed.ac.uk/](https://www.virustotal.com/gui/url/2b260bcb7c6aff3d1c8ed961f0e863b9f663c38400e1796efbeda977d9e89f92) *(Verdict: 0/92 malicious)*
  - [https://www.ukmed.ac.uk/](https://www.virustotal.com/gui/url/21d64903193c729faf45ee9af83ea7813514c30046933890a371fd9d7013d88e) *(Verdict: 0/95 malicious)*
  - [https://ukmed.ac.uk/](https://www.virustotal.com/gui/url/0827a5eed269bb23281974ced52f13dd4c66b1c2d11385da8d7df5590cda8332) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [143.167.249.145](https://www.virustotal.com/gui/ip-address/143.167.249.145) *(Date: 2019-11-27)*
- **Subdomains**:
  - [ukmed.ac.uk](https://www.virustotal.com/gui/domain/ukmed.ac.uk)
  - [new.ukmed.ac.uk](https://www.virustotal.com/gui/domain/new.ukmed.ac.uk)
  - [www.ukmed.ac.uk](https://www.virustotal.com/gui/domain/www.ukmed.ac.uk)
---