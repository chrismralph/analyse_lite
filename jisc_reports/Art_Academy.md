# GTI Analysis Report
Generated on: 2026-07-31 12:42:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `artacademy.ac.uk`

**Date of Analysis:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Domain:** [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the domain [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk) based on telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI). 

### Key Findings
* **Overall Assessment Verdict**: **UNDETECTED / CLEAN**
* **Security Vendor Consensus**: **0/91** vendors flagged the domain as malicious.
* **Risk Severity**: **NONE**
* **Infrastructure Profile**: The domain currently resolves across dynamic hosting provider IP addresses, including Cloudflare proxy infrastructure ([104.21.70.206](https://www.virustotal.com/gui/ip-address/104.21.70.206), [172.67.139.75](https://www.virustotal.com/gui/ip-address/172.67.139.75)) and DigitalOcean hosting nodes ([157.245.47.37](https://www.virustotal.com/gui/ip-address/157.245.47.37), [139.59.200.36](https://www.virustotal.com/gui/ip-address/139.59.200.36)).
* **Subdomain Hierarchy**: Evaluated subdomains support standard operational services, including an educational learning management system ([moodle.artacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.artacademy.ac.uk)), online portals ([online.artacademy.ac.uk](https://www.virustotal.com/gui/domain/online.artacademy.ac.uk)), and external links ([link.artacademy.ac.uk](https://www.virustotal.com/gui/domain/link.artacademy.ac.uk)).

Based on current telemetry, [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk) poses no immediate threat to corporate networks. However, educational institutions hosting public Learning Management Systems (LMS) and Content Management Systems (CMS) remain attractive targets for credential phishing and weaponized file hosting. Defensive monitoring recommendations are detailed below.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
* **Identified Groups**: None
* **Attribution Confidence**: N/A

Currently, there is no evidence in VirusTotal or GTI datasets linking [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk) or any of its associated subdomains to known Advanced Persistent Threat (APT) groups or cybercriminal syndicates.

### Active Campaigns
* **Campaign Identification**: None detected.
* **Context Analysis**: While no malicious campaigns were identified operating through [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk), educational institutions using platforms like Moodle ([moodle.artacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.artacademy.ac.uk)) are commonly targeted in watering hole campaigns, spear-phishing campaigns targeting faculty/students, or compromised to host unauthorized SEO spam and malware staging directories (e.g., via vulnerable WordPress directories like `/wp-content/uploads/`).

---

## III. Actionable Summary

### Recommended Defensive Actions

1. **Continuous Domain and Subdomain Telemetry Monitoring**:
   * Monitor external-facing subdomains like [moodle.artacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.artacademy.ac.uk) and [online.artacademy.ac.uk](https://www.virustotal.com/gui/domain/online.artacademy.ac.uk) for unpatched vulnerability exploitation.
   * Track DNS mapping changes for associated IP assets like [157.245.47.37](https://www.virustotal.com/gui/ip-address/157.245.47.37) and [139.59.200.36](https://www.virustotal.com/gui/ip-address/139.59.200.36) to detect DNS hijacking or unauthorized cloud infrastructure changes.

2. **Web Application & Upload Security**:
   * Enforce strict file upload security on WordPress paths (e.g., restricting executable extensions under `/wp-content/uploads/` where files like [https://artacademy.ac.uk/wp-content/uploads/2025/03/Quality-Coordinator-Job-Description-March-2025.pdf](https://www.virustotal.com/gui/url/fa908d82dffb185c4de47740b8f396dac263352ba47f0ad6b55402126bf728d2) reside).

3. **YARA Detection Strategy**:
   * Deploy proactive YARA scanning across perimeter attachment gateways to flag weaponized PDF documents masquerading as legitimate academic job listings or course documents.

### Proactive Detection Rules (YARA)

```yara
rule Suspicious_Academic_PDF_Lure {
    meta:
        description = "Detects potentially malicious PDF files containing embedded executable actions or scripts often disguised as academic/job documents."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
        target_domain = "artacademy.ac.uk"

    strings:
        $pdf_header = "%PDF-"
        $js1 = "/JavaScript" ascii wide nocase
        $js2 = "/JS" ascii wide nocase
        $action = "/OpenAction" ascii wide nocase
        $launch = "/Launch" ascii wide nocase
        $embedded = "/EmbeddedFile" ascii wide nocase

    condition:
        $pdf_header at 0 and
        filesize < 10MB and
        (any of ($js1, $js2) or ($action and any of ($launch, $embedded)))
}
```

### Network Monitoring & Logging Candidates

> *Note: None of the following network indicators currently display malicious behavior. They are categorized for baseline inventory logging or contextual allowlisting.*

* **Domains**:
  * [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk)
  * [www.artacademy.ac.uk](https://www.virustotal.com/gui/domain/www.artacademy.ac.uk)
  * [moodle.artacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.artacademy.ac.uk)
  * [online.artacademy.ac.uk](https://www.virustotal.com/gui/domain/online.artacademy.ac.uk)
  * [link.artacademy.ac.uk](https://www.virustotal.com/gui/domain/link.artacademy.ac.uk)

* **IP Resolutions**:
  * [157.245.47.37](https://www.virustotal.com/gui/ip-address/157.245.47.37) (DigitalOcean)
  * [139.59.200.36](https://www.virustotal.com/gui/ip-address/139.59.200.36) (DigitalOcean)
  * [104.21.70.206](https://www.virustotal.com/gui/ip-address/104.21.70.206) (Cloudflare)
  * [172.67.139.75](https://www.virustotal.com/gui/ip-address/172.67.139.75) (Cloudflare)

---

## IV. Key Threats Identified

### Malicious File Analysis
A thorough review of all file hashes and associated storage repositories linked to [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk) yielded **0** identified malicious payloads. 

| Severity Level | Threat Count | Status / Notes |
| :--- | :--- | :--- |
| **Critical Severity** | 0 | No active Ransomware, C2 Implant, or Remote Access Trojans (RATs) observed. |
| **High Severity** | 0 | No InfoStealers, Droppers, or Weaponized Exploits identified. |
| **Medium Severity** | 0 | No suspicious potentially unwanted applications (PUAs) detected. |
| **Low Severity** | 0 | No minor policy risks detected. |

---

## V. Undetected/Benign Observations

### Analyzed Endpoints and URLs
All analyzed HTTP/HTTPS endpoints hosted on [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk) returned completely benign engine verdicts across 90+ security vendors. These URLs correspond to legitimate academic landing pages, course catalogs, newsletters, staff bio pages, and job descriptions:

* **Document Endpoints**:
  * [https://artacademy.ac.uk/wp-content/uploads/2025/03/Quality-Coordinator-Job-Description-March-2025.pdf](https://www.virustotal.com/gui/url/fa908d82dffb185c4de47740b8f396dac263352ba47f0ad6b55402126bf728d2) *(Verdict: 0/94 clean)*

* **Core & Navigational Web Pages**:
  * [https://artacademy.ac.uk/](https://www.virustotal.com/gui/url/dc12bcdf361ee10bf1e16d45c36a6f03733bde86f4faf6657c56b6e3a727263b) *(Verdict: 0/91 clean)*
  * [http://artacademy.ac.uk/](https://www.virustotal.com/gui/url/dc5f67a153b08afb5da3780867bb959e0843c3652efc37aefaffc43b6db0d591) *(Verdict: 0/94 clean)*
  * [https://artacademy.ac.uk/digital-art-courses/](https://www.virustotal.com/gui/url/46d9f28fc32c1e08c83cc023ea11f9f8447c84e38e50489f1d7b4898916598dc) *(Verdict: 0/92 clean)*
  * [https://artacademy.ac.uk/join-our-newsletter/](https://www.virustotal.com/gui/url/ac0efbd2a2504bcb14e591ddb3731e51224bc2916c977ab86f782029b2066099) *(Verdict: 0/95 clean)*
  * [https://artacademy.ac.uk/easter-summer-school/](https://www.virustotal.com/gui/url/dfbbeb8afedee2911b98b2f4ab41bb1e2df116c540fc91cf82e60c3d5030e9e3) *(Verdict: 0/96 clean)*
  * [https://artacademy.ac.uk/course/christmas-2025-gift-card/](https://www.virustotal.com/gui/url/33490b5fde3702151598523cc0c7a7a313155b15b2cd3029d75024a8573f03f5) *(Verdict: 0/98 clean)*
  * [https://artacademy.ac.uk/evening/](https://www.virustotal.com/gui/url/4f4781ae87386f729254f914a4a106e904c31ced21e1f411d91dd016c9ad5233) *(Verdict: 0/97 clean)*
  * [https://artacademy.ac.uk/page/adebanji-alade/](https://www.virustotal.com/gui/url/03c3aaf6ce9a9873322e0ae3391b47bf6680a62df45a10372304ae545018709d) *(Verdict: 0/90 clean)*
  * [https://artacademy.ac.uk/page/clare-wilson/](https://www.virustotal.com/gui/url/36d9559e03662e7a72a815b4eeee3a2b1feac41c227dd0a6acc8970454e0ef57) *(Verdict: 0/90 clean)*
  * [https://artacademy.ac.uk/weekend-courses/sculpture/](https://www.virustotal.com/gui/url/845715065d403658a907221bf89675cbe88c38057c96ddc9b31bf7fa34d61527) *(Verdict: 0/90 clean)*
  * [https://artacademy.ac.uk/summer-school/](https://www.virustotal.com/gui/url/ede189a510062ff7e26152c1ba3acb213db6eb3d3cfe4dcbb222aeec19dba7df) *(Verdict: 0/90 clean)*
  * [https://artacademy.ac.uk/weekend-courses/painting/](https://www.virustotal.com/gui/url/cb59d5b836af7bc0a9d086d782bb7948e4216ec65bb73555e20d8d447adb794f) *(Verdict: 0/90 clean)*
  * [https://artacademy.ac.uk/evening-classes/](https://www.virustotal.com/gui/url/7dd4a2ed206ca35478bc1a61145ac73cee6a90a449ccf206632fe6577512d568) *(Verdict: 0/90 clean)*
  * [https://artacademy.ac.uk/page/temsuyanger-longkumer/](https://www.virustotal.com/gui/url/57c84d565a19b2b12b884f66684d2ef9300ca07268e57655ec5689c111c3e13a) *(Verdict: 0/90 clean)*

### Evaluated Subdomains
The following operational subdomains under [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk) were identified and show standard functional web structures without signs of malicious redirection or C2 communication:
* [link.artacademy.ac.uk](https://www.virustotal.com/gui/domain/link.artacademy.ac.uk)
* [moodle.artacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.artacademy.ac.uk)
* [online.artacademy.ac.uk](https://www.virustotal.com/gui/domain/online.artacademy.ac.uk)
* [www.artacademy.ac.uk](https://www.virustotal.com/gui/domain/www.artacademy.ac.uk)

### Conclusion
The target domain [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk) exhibits a clean security posture with no indicator of active compromise. Security operations teams should maintain routine monitoring without imposing network block actions.

---

## Target (DOMAIN): [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://artacademy.ac.uk/digital-art-courses/](https://www.virustotal.com/gui/url/46d9f28fc32c1e08c83cc023ea11f9f8447c84e38e50489f1d7b4898916598dc) *(Verdict: 0/92 malicious)*
  - [https://artacademy.ac.uk/](https://www.virustotal.com/gui/url/dc12bcdf361ee10bf1e16d45c36a6f03733bde86f4faf6657c56b6e3a727263b) *(Verdict: 0/91 malicious)*
  - [https://artacademy.ac.uk/wp-content/uploads/2025/03/Quality-Coordinator-Job-Description-March-2025.pdf](https://www.virustotal.com/gui/url/fa908d82dffb185c4de47740b8f396dac263352ba47f0ad6b55402126bf728d2) *(Verdict: 0/94 malicious)*
  - [http://artacademy.ac.uk/](https://www.virustotal.com/gui/url/dc5f67a153b08afb5da3780867bb959e0843c3652efc37aefaffc43b6db0d591) *(Verdict: 0/94 malicious)*
  - [https://artacademy.ac.uk/join-our-newsletter/](https://www.virustotal.com/gui/url/ac0efbd2a2504bcb14e591ddb3731e51224bc2916c977ab86f782029b2066099) *(Verdict: 0/95 malicious)*
  - [https://artacademy.ac.uk/easter-summer-school/](https://www.virustotal.com/gui/url/dfbbeb8afedee2911b98b2f4ab41bb1e2df116c540fc91cf82e60c3d5030e9e3) *(Verdict: 0/96 malicious)*
  - [https://artacademy.ac.uk/course/christmas-2025-gift-card/](https://www.virustotal.com/gui/url/33490b5fde3702151598523cc0c7a7a313155b15b2cd3029d75024a8573f03f5) *(Verdict: 0/98 malicious)*
  - [https://artacademy.ac.uk/evening/](https://www.virustotal.com/gui/url/4f4781ae87386f729254f914a4a106e904c31ced21e1f411d91dd016c9ad5233) *(Verdict: 0/97 malicious)*
  - [https://artacademy.ac.uk/page/adebanji-alade/](https://www.virustotal.com/gui/url/03c3aaf6ce9a9873322e0ae3391b47bf6680a62df45a10372304ae545018709d) *(Verdict: 0/90 malicious)*
  - [https://artacademy.ac.uk/page/clare-wilson/](https://www.virustotal.com/gui/url/36d9559e03662e7a72a815b4eeee3a2b1feac41c227dd0a6acc8970454e0ef57) *(Verdict: 0/90 malicious)*
  - [https://artacademy.ac.uk/weekend-courses/sculpture/](https://www.virustotal.com/gui/url/845715065d403658a907221bf89675cbe88c38057c96ddc9b31bf7fa34d61527) *(Verdict: 0/90 malicious)*
  - [https://artacademy.ac.uk/summer-school/](https://www.virustotal.com/gui/url/ede189a510062ff7e26152c1ba3acb213db6eb3d3cfe4dcbb222aeec19dba7df) *(Verdict: 0/90 malicious)*
  - [https://artacademy.ac.uk/weekend-courses/painting/](https://www.virustotal.com/gui/url/cb59d5b836af7bc0a9d086d782bb7948e4216ec65bb73555e20d8d447adb794f) *(Verdict: 0/90 malicious)*
  - [https://artacademy.ac.uk/evening-classes/](https://www.virustotal.com/gui/url/7dd4a2ed206ca35478bc1a61145ac73cee6a90a449ccf206632fe6577512d568) *(Verdict: 0/90 malicious)*
  - [https://artacademy.ac.uk/page/temsuyanger-longkumer/](https://www.virustotal.com/gui/url/57c84d565a19b2b12b884f66684d2ef9300ca07268e57655ec5689c111c3e13a) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [157.245.47.37](https://www.virustotal.com/gui/ip-address/157.245.47.37) *(Date: 2025-04-02)*
  - [104.21.70.206](https://www.virustotal.com/gui/ip-address/104.21.70.206) *(Date: 2024-05-09)*
  - [172.67.139.75](https://www.virustotal.com/gui/ip-address/172.67.139.75) *(Date: 2024-04-25)*
  - [139.59.200.36](https://www.virustotal.com/gui/ip-address/139.59.200.36) *(Date: 2023-07-19)*
- **Subdomains**:
  - [link.artacademy.ac.uk](https://www.virustotal.com/gui/domain/link.artacademy.ac.uk)
  - [moodle.artacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.artacademy.ac.uk)
  - [online.artacademy.ac.uk](https://www.virustotal.com/gui/domain/online.artacademy.ac.uk)
  - [artacademy.ac.uk](https://www.virustotal.com/gui/domain/artacademy.ac.uk)
  - [www.artacademy.ac.uk](https://www.virustotal.com/gui/domain/www.artacademy.ac.uk)
---