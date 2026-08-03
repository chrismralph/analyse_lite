# GTI Analysis Report
Generated on: 2026-07-31 12:48:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `bcam.ac.uk`

**Date of Analysis:** July 31, 2026  
**Target Domain:** [bcam.ac.uk](https://www.virustotal.com/gui/domain/bcam.ac.uk)  
**Overall Verdict:** UNDETECTED (0/91 Vendors Flagged)  
**Assessed Risk Level:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation of the target domain [bcam.ac.uk](https://www.virustotal.com/gui/domain/bcam.ac.uk) was conducted using telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI). The overall threat evaluation yields a verdict of **UNDETECTED**, with **0 out of 91** security vendors marking the domain as malicious or suspicious. 

The domain belongs to the British College of Aesthetic Medicine (an academic and professional body in the medical aesthetics sector). Telemetry across historical IP resolutions, associated subdomains, web pages, dynamic ASPX endpoints, and downloadable PDF assets demonstrates a benign operational posture. No indications of domain hijacking, active command-and-control (C2) infrastructure, drive-by download staging, or web application compromises were identified.

While current indicators show zero malicious activity, the extensive sub-infrastructure dedicated to mail exchange (e.g., [smtp1.bcam.ac.uk](https://www.virustotal.com/gui/domain/smtp1.bcam.ac.uk), [mailgate.bcam.ac.uk](https://www.virustotal.com/gui/domain/mailgate.bcam.ac.uk)) and web administration ([webdisk.bcam.ac.uk](https://www.virustotal.com/gui/domain/webdisk.bcam.ac.uk)) represents a sizable attack surface that requires ongoing routine hygiene to prevent future impersonation or credential harvesting campaigns.

---

## II. Threat Actors and Campaigns

### Analysis of Threat Actor and Campaign Telemetry
An analysis of the intelligence corpus reveals **no explicit threat actor attribution or active malicious campaigns** associated with [bcam.ac.uk](https://www.virustotal.com/gui/domain/bcam.ac.uk). 

* **State-Sponsored / APT Activity:** No overlaps with Advanced Persistent Threat (APT) infrastructure, custom malware implants, or targeted espionage campaigns targeting higher education / medical associations were observed.
* **Cybercrime / Financially Motivated Campaigns:** No links to known phishing campaigns, ransomware staging infrastructure, or malware distribution networks (such as QakBot, Emotet, or initial access broker activity) were detected across the analyzed assets.

### Potential Attack Surface Considerations
Although no active threat campaigns currently leverage [bcam.ac.uk](https://www.virustotal.com/gui/domain/bcam.ac.uk), academic (`.ac.uk`) and medical institution domains are frequently targeted by cybercrime groups for:
1. **Phishing & Brand Impersonation:** Leveraging trust in medical/academic institutions to deliver spear-phishing lures.
2. **Web Shell Staging:** Exploiting legacy ASP.NET/ASPX applications to host unauthorized webshells or redirect gateways.

---

## III. Actionable Summary

### Prioritized Remediation & Hygiene Steps

1. **Email Security Posture Enforcement:** Given the high number of mail-related subdomains (e.g., [mx.bcam.ac.uk](https://www.virustotal.com/gui/domain/mx.bcam.ac.uk), [outmail.bcam.ac.uk](https://www.virustotal.com/gui/domain/outmail.bcam.ac.uk)), enforce strict SPF (Sender Policy Framework), DKIM (DomainKeys Identified Mail), and DMARC (Domain-based Message Authentication, Reporting, and Conformance) policies with a `p=reject` directive to prevent spoofing.
2. **Subdomain Hygiene & Attack Surface Reduction:** Perform a audit of exposed administrative subdomains such as [webdisk.bcam.ac.uk](https://www.virustotal.com/gui/domain/webdisk.bcam.ac.uk) and [server2.bcam.ac.uk](https://www.virustotal.com/gui/domain/server2.bcam.ac.uk). Restrict management access behind IP allowlisting or a Zero Trust Network Access (ZTNA) solution.
3. **Web Application Security:** Ensure that dynamic ASP.NET application paths (e.g., [https://bcam.ac.uk/patients/vet_it_before_you_get_it.aspx](https://www.virustotal.com/gui/url/31ba7bc3ffe1f2c4235711a2df74428c60569267de9087d6615b9706cb82765f)) are patched against standard web vulnerabilities (SQLi, XSS, and arbitrary file uploads).

### Proactive Threat Hunting YARA Rule
Although no malicious files were identified in the data, the following rule serves as a proactive hunting detection rule designed to monitor IIS web servers hosting `.aspx` pages (like those observed on [bcam.ac.uk](https://www.virustotal.com/gui/domain/bcam.ac.uk)) for potential malicious webshell injection or unauthorized process execution.

```yara
rule Threat_Hunting_ASPX_WebShell_Generic {
    meta:
        description = "Detects potential ASPX webshell execution artifacts on IIS servers hosting web applications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_entity = "bcam.ac.uk infrastructure"
    strings:
        $aspx_page = "<%@ Page" ascii casing sensitive
        $csharp_code = "Language=\"C#\"" ascii wide
        $proc_start = "System.Diagnostics.Process" ascii wide
        $cmd_shell = "cmd.exe" ascii wide
        $ps_shell = "powershell.exe" ascii wide
        $enc_payload = "Convert.FromBase64String" ascii wide
    condition:
        $aspx_page at 0 and $csharp_code and (
            $proc_start or 
            $cmd_shell or 
            $ps_shell or 
            $enc_payload
        )
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified in current telemetry.
* **Malicious Domains:** None identified in current telemetry.
* **Historical Infrastructure Context (Monitoring Only - Do Not Block):**
  * [52.151.118.99](https://www.virustotal.com/gui/ip-address/52.151.118.99) (Microsoft Azure hosting infrastructure, last recorded resolution: 2021-07-05)
  * [46.37.190.58](https://www.virustotal.com/gui/ip-address/46.37.190.58) (Hosting infrastructure, last recorded resolution: 2019-11-30)
  * [198.154.228.45](https://www.virustotal.com/gui/ip-address/198.154.228.45) (Legacy resolution, last recorded: 2015-07-03)

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

| Severity Level | Count | Context / Findings |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | No critical malicious payloads identified. |
| **HIGH** | 0 | No high-risk threats, backdoors, or ransomware observed. |
| **MEDIUM** | 0 | No suspicious utilities, adware, or riskware flags detected. |
| **LOW / INFORMATIONAL** | 0 | No malware detections. All associated files and endpoints analyzed are benign. |

### Technical Analysis
All endpoints, including document downloads such as [https://bcam.ac.uk/_userfiles/pages/files/bcam_navigating_latest_trends_in_the_uk_medical_aesthetics_market_2.pdf](https://www.virustotal.com/gui/url/77cf4ed8a7a0c7a02f29fc12bcdf2a16a768073f2b0c7dbf4b7223c2f6f49b68), were scanned across multi-engine security panels and returned **0 positive detections**. Analysis confirms that files hosted on the infrastructure consist strictly of legitimate PDF documents, site assets, and standard web application responses.

---

## V. Undetected/Benign Observations

A total of 15 web endpoints, 15 subdomains, and 3 IP resolutions were reviewed within the telemetry dataset. All analyzed assets returned standard benign characteristics.

### Analyzed Benign Web Endpoints & URLs

1. **Root Domain & HTTPS Protocol Endpoints:**
   * [https://bcam.ac.uk/](https://www.virustotal.com/gui/url/00c7732482adde44fa3d8e918dd19c9c29a9755e31354558390ac00d03062a01) *(Verdict: 0/92)* – Core website root landing page.
   * [http://bcam.ac.uk/](https://www.virustotal.com/gui/url/b1a44dcc4a55939177108193a8972d6d9e3c66c0d306589a6f4b6f5f14d7f134) *(Verdict: 0/92)* – HTTP redirect endpoint.

2. **Published Medical & Market Reports (PDFs):**
   * [https://bcam.ac.uk/_userfiles/pages/files/bcam_navigating_latest_trends_in_the_uk_medical_aesthetics_market_2.pdf](https://www.virustotal.com/gui/url/77cf4ed8a7a0c7a02f29fc12bcdf2a16a768073f2b0c7dbf4b7223c2f6f49b68) *(Verdict: 0/92)* – Legitimate market analysis document.
   * [https://bcam.ac.uk/_userfiles/pages/files/bcam_navigating_latest_trends_in_the_uk_medical_aesthetics_market_2.pdf?utm_source=chatgpt.com](https://www.virustotal.com/gui/url/e5988132cd81e772e7ede57a72a21f04662a865bfea8ce31737df817bf7e44c0) *(Verdict: 0/97)* – Legitimate PDF request containing outbound referral tracking strings.

3. **Patient Education & Clinical Dynamic Endpoints (ASP.NET):**
   * [https://bcam.ac.uk/patients/vet_it_before_you_get_it.aspx](https://www.virustotal.com/gui/url/31ba7bc3ffe1f2c4235711a2df74428c60569267de9087d6615b9706cb82765f) *(Verdict: 0/93)*
   * [https://bcam.ac.uk/events/126/bcam_conference_2026](https://www.virustotal.com/gui/url/970c15bda007080b90a0be5889a87aea7481a2271caeb8b40f7f0770efb0d611) *(Verdict: 0/95)*
   * [https://bcam.ac.uk/media/news/37/bcam_2023_annual_clinical_review](https://www.virustotal.com/gui/url/c1b1c88a5c65607031b6c50372b6eaacf4d0c1d7a5fef73985a06d8c481edbf9) *(Verdict: 0/95)*
   * [https://bcam.ac.uk/patients/treatments/laser_lipolysis.aspx](https://www.virustotal.com/gui/url/942ff8f2d6160f5f7119a42bc65a17b103e217840199dc2fca117a680ff43cd3) *(Verdict: 0/97)*
   * [https://bcam.ac.uk/find-a-doctor](https://www.virustotal.com/gui/url/ac3a0dbb74399088f34b67bab4186ad94f26f68389343ac98589a3fd74aa0f1c) *(Verdict: 0/97)*
   * [https://bcam.ac.uk/patients/treatments/fat_dissolving.aspx](https://www.virustotal.com/gui/url/d6adc88632fe26e4e8ba0e629b568af0a447ca5095e906c651a44385d116cee2) *(Verdict: 0/94)*
   * [https://bcam.ac.uk/patients/treatments/microneedling.aspx](https://www.virustotal.com/gui/url/b5da5a644ef1bb1b551fb0aff8c24b7c7c2b118b4e55511ae1e9e22c42130794) *(Verdict: 0/95)*
   * [https://bcam.ac.uk/patients/treatments/consultation_patient_journey.aspx](https://www.virustotal.com/gui/url/e75da11e738feb85c8518d458f9d2efffe3810f129fc02e37785e10ba6e62eb2) *(Verdict: 0/93)*

4. **Clinician Database & Identification Query Strings:**
   * [https://bcam.ac.uk/patients/clinicians/df059bbb-9438-4e27-b7b0-02b8bc7878bc](https://www.virustotal.com/gui/url/f5be949804a3f3b406ab6f4578929722d76ce05fef3b9ea5ec6330cb63670562) *(Verdict: 0/96)*
   * [https://bcam.ac.uk/patients/clinicians/f434d3eb-4764-4e05-9ccb-51a462583326](https://www.virustotal.com/gui/url/b0358da2c86587237fffc0db47191e730ef5a773334fe5468f26662eb1c0f5dd) *(Verdict: 0/90)*
   * [https://bcam.ac.uk/patients/clinicians/4b7a83d1-5157-46e5-8ee0-43179339588a](https://www.virustotal.com/gui/url/290145583b1d8aeb85259f2e4dbf84cfd7611f3a036286e2cfa0f0604fed8242) *(Verdict: 0/90)*

### Subdomain Infrastructure Categorization
The subdomains discovered under [bcam.ac.uk](https://www.virustotal.com/gui/domain/bcam.ac.uk) illustrate standard enterprise mail routed and server infrastructure:

* **Mail & Routing Infrastructure:**
  * [smtp1.bcam.ac.uk](https://www.virustotal.com/gui/domain/smtp1.bcam.ac.uk)
  * [mail4.bcam.ac.uk](https://www.virustotal.com/gui/domain/mail4.bcam.ac.uk)
  * [mailbox.bcam.ac.uk](https://www.virustotal.com/gui/domain/mailbox.bcam.ac.uk)
  * [mx.bcam.ac.uk](https://www.virustotal.com/gui/domain/mx.bcam.ac.uk)
  * [correo.bcam.ac.uk](https://www.virustotal.com/gui/domain/correo.bcam.ac.uk)
  * [post.bcam.ac.uk](https://www.virustotal.com/gui/domain/post.bcam.ac.uk)
  * [box.bcam.ac.uk](https://www.virustotal.com/gui/domain/box.bcam.ac.uk)
  * [mx5.bcam.ac.uk](https://www.virustotal.com/gui/domain/mx5.bcam.ac.uk)
  * [outmail.bcam.ac.uk](https://www.virustotal.com/gui/domain/outmail.bcam.ac.uk)
  * [mailin.bcam.ac.uk](https://www.virustotal.com/gui/domain/mailin.bcam.ac.uk)
  * [mailgate.bcam.ac.uk](https://www.virustotal.com/gui/domain/mailgate.bcam.ac.uk)
  * [m.bcam.ac.uk](https://www.virustotal.com/gui/domain/m.bcam.ac.uk)
* **Administrative & Application Gateways:**
  * [webdisk.bcam.ac.uk](https://www.virustotal.com/gui/domain/webdisk.bcam.ac.uk)
  * [server2.bcam.ac.uk](https://www.virustotal.com/gui/domain/server2.bcam.ac.uk)
  * [ws.bcam.ac.uk](https://www.virustotal.com/gui/domain/ws.bcam.ac.uk)

### Historical Resolution Analysis
The target domain has historically resolved to standard cloud and hosting provider IP ranges:
* [52.151.118.99](https://www.virustotal.com/gui/ip-address/52.151.118.99) – Microsoft Azure Infrastructure.
* [46.37.190.58](https://www.virustotal.com/gui/ip-address/46.37.190.58) – Commercial Web Hosting Infrastructure.
* [198.154.228.45](https://www.virustotal.com/gui/ip-address/198.154.228.45) – Legacy Hosting Infrastructure.

None of these IP addresses present malicious risk flags in historical or current security vendor intelligence.

---

## Target (DOMAIN): [bcam.ac.uk](https://www.virustotal.com/gui/domain/bcam.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bcam.ac.uk/](https://www.virustotal.com/gui/url/00c7732482adde44fa3d8e918dd19c9c29a9755e31354558390ac00d03062a01) *(Verdict: 0/92 malicious)*
  - [https://bcam.ac.uk/patients/vet_it_before_you_get_it.aspx](https://www.virustotal.com/gui/url/31ba7bc3ffe1f2c4235711a2df74428c60569267de9087d6615b9706cb82765f) *(Verdict: 0/93 malicious)*
  - [https://bcam.ac.uk/events/126/bcam_conference_2026](https://www.virustotal.com/gui/url/970c15bda007080b90a0be5889a87aea7481a2271caeb8b40f7f0770efb0d611) *(Verdict: 0/95 malicious)*
  - [https://bcam.ac.uk/media/news/37/bcam_2023_annual_clinical_review](https://www.virustotal.com/gui/url/c1b1c88a5c65607031b6c50372b6eaacf4d0c1d7a5fef73985a06d8c481edbf9) *(Verdict: 0/95 malicious)*
  - [http://bcam.ac.uk/](https://www.virustotal.com/gui/url/b1a44dcc4a55939177108193a8972d6d9e3c66c0d306589a6f4b6f5f14d7f134) *(Verdict: 0/92 malicious)*
  - [https://bcam.ac.uk/patients/treatments/laser_lipolysis.aspx](https://www.virustotal.com/gui/url/942ff8f2d6160f5f7119a42bc65a17b103e217840199dc2fca117a680ff43cd3) *(Verdict: 0/97 malicious)*
  - [https://bcam.ac.uk/_userfiles/pages/files/bcam_navigating_latest_trends_in_the_uk_medical_aesthetics_market_2.pdf?utm_source=chatgpt.com](https://www.virustotal.com/gui/url/e5988132cd81e772e7ede57a72a21f04662a865bfea8ce31737df817bf7e44c0) *(Verdict: 0/97 malicious)*
  - [https://bcam.ac.uk/find-a-doctor](https://www.virustotal.com/gui/url/ac3a0dbb74399088f34b67bab4186ad94f26f68389343ac98589a3fd74aa0f1c) *(Verdict: 0/97 malicious)*
  - [https://bcam.ac.uk/patients/clinicians/df059bbb-9438-4e27-b7b0-02b8bc7878bc](https://www.virustotal.com/gui/url/f5be949804a3f3b406ab6f4578929722d76ce05fef3b9ea5ec6330cb63670562) *(Verdict: 0/96 malicious)*
  - [https://bcam.ac.uk/patients/treatments/fat_dissolving.aspx](https://www.virustotal.com/gui/url/d6adc88632fe26e4e8ba0e629b568af0a447ca5095e906c651a44385d116cee2) *(Verdict: 0/94 malicious)*
  - [https://bcam.ac.uk/patients/treatments/microneedling.aspx](https://www.virustotal.com/gui/url/b5da5a644ef1bb1b551fb0aff8c24b7c7c2b118b4e55511ae1e9e22c42130794) *(Verdict: 0/95 malicious)*
  - [https://bcam.ac.uk/_userfiles/pages/files/bcam_navigating_latest_trends_in_the_uk_medical_aesthetics_market_2.pdf](https://www.virustotal.com/gui/url/77cf4ed8a7a0c7a02f29fc12bcdf2a16a768073f2b0c7dbf4b7223c2f6f49b68) *(Verdict: 0/92 malicious)*
  - [https://bcam.ac.uk/patients/treatments/consultation_patient_journey.aspx](https://www.virustotal.com/gui/url/e75da11e738feb85c8518d458f9d2efffe3810f129fc02e37785e10ba6e62eb2) *(Verdict: 0/93 malicious)*
  - [https://bcam.ac.uk/patients/clinicians/f434d3eb-4764-4e05-9ccb-51a462583326](https://www.virustotal.com/gui/url/b0358da2c86587237fffc0db47191e730ef5a773334fe5468f26662eb1c0f5dd) *(Verdict: 0/90 malicious)*
  - [https://bcam.ac.uk/patients/clinicians/4b7a83d1-5157-46e5-8ee0-43179339588a](https://www.virustotal.com/gui/url/290145583b1d8aeb85259f2e4dbf84cfd7611f3a036286e2cfa0f0604fed8242) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [52.151.118.99](https://www.virustotal.com/gui/ip-address/52.151.118.99) *(Date: 2021-07-05)*
  - [46.37.190.58](https://www.virustotal.com/gui/ip-address/46.37.190.58) *(Date: 2019-11-30)*
  - [198.154.228.45](https://www.virustotal.com/gui/ip-address/198.154.228.45) *(Date: 2015-07-03)*
- **Subdomains**:
  - [webdisk.bcam.ac.uk](https://www.virustotal.com/gui/domain/webdisk.bcam.ac.uk)
  - [smtp1.bcam.ac.uk](https://www.virustotal.com/gui/domain/smtp1.bcam.ac.uk)
  - [mail4.bcam.ac.uk](https://www.virustotal.com/gui/domain/mail4.bcam.ac.uk)
  - [mailbox.bcam.ac.uk](https://www.virustotal.com/gui/domain/mailbox.bcam.ac.uk)
  - [mx.bcam.ac.uk](https://www.virustotal.com/gui/domain/mx.bcam.ac.uk)
  - [correo.bcam.ac.uk](https://www.virustotal.com/gui/domain/correo.bcam.ac.uk)
  - [server2.bcam.ac.uk](https://www.virustotal.com/gui/domain/server2.bcam.ac.uk)
  - [post.bcam.ac.uk](https://www.virustotal.com/gui/domain/post.bcam.ac.uk)
  - [box.bcam.ac.uk](https://www.virustotal.com/gui/domain/box.bcam.ac.uk)
  - [mx5.bcam.ac.uk](https://www.virustotal.com/gui/domain/mx5.bcam.ac.uk)
  - [outmail.bcam.ac.uk](https://www.virustotal.com/gui/domain/outmail.bcam.ac.uk)
  - [mailin.bcam.ac.uk](https://www.virustotal.com/gui/domain/mailin.bcam.ac.uk)
  - [mailgate.bcam.ac.uk](https://www.virustotal.com/gui/domain/mailgate.bcam.ac.uk)
  - [ws.bcam.ac.uk](https://www.virustotal.com/gui/domain/ws.bcam.ac.uk)
  - [m.bcam.ac.uk](https://www.virustotal.com/gui/domain/m.bcam.ac.uk)
---