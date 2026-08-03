# GTI Analysis Report
Generated on: 2026-07-31 13:19:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Analyzed:** [minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/minhajcollege.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Risk Verdict:** UNDETECTED (0/91 Security Vendors)  
**Threat Severity:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the educational infrastructure associated with [minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/minhajcollege.ac.uk) utilizing aggregated global threat telemetry from VirusTotal and Google Threat Intelligence (GTI).

Out of 91 security vendor engines evaluated, zero (0) engines flagged the core domain as malicious or suspicious. Analysis of associated web endpoints, passive DNS resolutions, and administrative subdomains indicates that the infrastructure belongs to a legitimate academic institution operating normal educational services without active indicators of compromise (IoCs), command-and-control (C2) activity, or malicious distribution campaigns.

Historical IP resolution data demonstrates routine infrastructure migration from legacy web hosts to current hosting ranges. While no active threats are present, educational institution domains inherently face persistent targeting for credential harvesting, spear-phishing, and web application exploitation. Ongoing monitoring and proactive defense hygiene remain recommended.

---

## II. Threat Actors and Campaigns

Based on current threat telemetry and multi-engine analysis, **no known Threat Actors or targeted cyberattack Campaigns** are currently linked to [minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/minhajcollege.ac.uk) or its child subdomains.

* **Campaign Analysis:** None detected. Telemetry across historical URL requests, domain resolutions, and file relationships shows no involvement in active malware deployment, botnet activity, or watering-hole operations.
* **Actor Attribution:** No Advanced Persistent Threat (APT) groups or cybercrime threat syndicates (e.g., ransomware affiliates, initial access brokers) have been observed interacting with or abusing this infrastructure.

---

## III. Actionable Summary

### Priority Remediation & Security Recommendations
1. **Enforce HTTPS Enforcement & Redirects:** Ensure legacy HTTP traffic requesting [http://minhajcollege.ac.uk/](https://www.virustotal.com/gui/url/7455a6819f7eaf889196335cc248706f1d6aafb6fb719598e26f73f68dfe2ef5) is automatically redirected via HTTP Strict Transport Security (HSTS) to the secure endpoint [https://minhajcollege.ac.uk/](https://www.virustotal.com/gui/url/37bbe6606ee2c6e5334b381b1064c5a49d9924c036e9735bd27de948d308df1a).
2. **Access Control & Exposure Management:** Audit exposed public services such as [intranet.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.minhajcollege.ac.uk), [webmail.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.minhajcollege.ac.uk), and [ftp.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.minhajcollege.ac.uk). Mandate Multi-Factor Authentication (MFA) across all academic and administrative portals.
3. **Email Domain Protection:** Verify robust SPF, DKIM, and DMARC (`p=reject`) policies on mail-handling domains such as [mail.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.minhajcollege.ac.uk) to prevent domain spoofing in phishing campaigns targeting students and faculty.

### Threat Detection Rules (YARA)
The following proactive YARA hunting rule can be deployed within EDR/SIEM solutions to detect potential credential harvesting phishing kits or spoofed HTML artifacts referencing the target institution's registration endpoints:

```yara
rule Hunt_MinhajCollege_Phishing_Spoof {
    meta:
        description = "Detects potential spoofed registration pages targeting Minhaj College assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "minhajcollege.ac.uk" ascii wide nocase
        $uri_reg = "/register-2/" ascii wide
        $form_user = "username" ascii wide nocase
        $form_pass = "password" ascii wide nocase
    condition:
        uint16(0) == 0x213C or uint16(0) == 0x3C21 // Starts with standard HTML markup
        and $domain
        and $uri_reg
        and all of ($form_*)
}
```

### Network Watchlist Candidates
Because no elements were flagged as malicious, these indicators are designated for **SIEM Telemetry Watchlists** rather than active blocklists:

* **Domain Candidates:**
  * [minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/minhajcollege.ac.uk)
* **IP Candidates (Current & Historical Hosts):**
  * [149.255.58.98](https://www.virustotal.com/gui/ip-address/149.255.58.98) *(Active)*
  * [149.255.58.97](https://www.virustotal.com/gui/ip-address/149.255.58.97) *(Active)*
  * [217.160.165.72](https://www.virustotal.com/gui/ip-address/217.160.165.72) *(Historical)*
  * [212.83.137.253](https://www.virustotal.com/gui/ip-address/212.83.137.253) *(Historical)*
  * [82.165.128.120](https://www.virustotal.com/gui/ip-address/82.165.128.120) *(Historical)*

---

## IV. Key Threats Identified

A granular review of telemetry reveals zero malicious files associated with the domain.

* **Critical Severity:** None identified.
* **High Severity:** None identified.
* **Medium Severity:** None identified.
* **Low / Informational Risk:** Unencrypted web transport detected via [http://minhajcollege.ac.uk/](https://www.virustotal.com/gui/url/7455a6819f7eaf889196335cc248706f1d6aafb6fb719598e26f73f68dfe2ef5) (0/79 vendor flags). Operating unencrypted HTTP channels presents minor risk for adversary-in-the-middle (MitM) inspection or session tampering if users access public networks.

---

## V. Undetected/Benign Observations

All sampled network resources, URLs, and subdomains yielded clean assessments across security vendor engines.

### 1. Evaluated Web Endpoints
* [https://minhajcollege.ac.uk/](https://www.virustotal.com/gui/url/37bbe6606ee2c6e5334b381b1064c5a49d9924c036e9735bd27de948d308df1a) *(0/97 malicious)* – Main institutional website portal.
* [https://minhajcollege.ac.uk/test-email/](https://www.virustotal.com/gui/url/2d6a6936ace3b0adc05e3da9c54571ab480af4e883734923c4428bb1468b28ca) *(0/88 malicious)* – Web form endpoint used for email functionality testing.
* [https://minhajcollege.ac.uk/register-2/](https://www.virustotal.com/gui/url/9fb73a77b81445b6ed8b3b1d53ca69c9188a83da534242006f5fdc96868a32cd) *(0/85 malicious)* – User and student account registration page.
* [https://minhajcollege.ac.uk/elements/pages/faq/](https://www.virustotal.com/gui/url/5437ef8765a2503906d5f5539bc8f124d27cf29aea5db448ef4865b34d7c3cd5) *(0/85 malicious)* – Informational FAQ content page.
* [http://minhajcollege.ac.uk/](https://www.virustotal.com/gui/url/7455a6819f7eaf889196335cc248706f1d6aafb6fb719598e26f73f68dfe2ef5) *(0/79 malicious)* – Standard unencrypted HTTP portal route.

### 2. Infrastructure Subdomains
Analysis of subdomains reflects a typical campus IT architecture:
* **Academic Platforms:** [vle.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/vle.minhajcollege.ac.uk) and [learn.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/learn.minhajcollege.ac.uk) host Virtual Learning Environment (VLE) platforms for course delivery.
* **Internal Portals:** [intranet.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.minhajcollege.ac.uk) serves staff and internal communications.
* **Communications & Administration:** [mail.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.minhajcollege.ac.uk), [webmail.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.minhajcollege.ac.uk), and [sip.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.minhajcollege.ac.uk) handle email transmission, browser-based mail access, and VoIP communications.
* **Device Management:** [enterpriseenrollment.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.minhajcollege.ac.uk) facilitates device enrollment for institutional IT systems.
* **Core Web & Support Services:** [www.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/www.minhajcollege.ac.uk), [ftp.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.minhajcollege.ac.uk), [mimt.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/mimt.minhajcollege.ac.uk), and [bip.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/bip.minhajcollege.ac.uk).

### 3. IP Resolution History
The domain's resolution history displays standard infrastructure maintenance over time:
* [149.255.58.98](https://www.virustotal.com/gui/ip-address/149.255.58.98) *(Mapped May 2026)* and [149.255.58.97](https://www.virustotal.com/gui/ip-address/149.255.58.97) *(Mapped June 2025)* represent the primary current hosting provider space.
* Older mappings—[217.160.165.72](https://www.virustotal.com/gui/ip-address/217.160.165.72) *(Feb 2021)*, [212.83.137.253](https://www.virustotal.com/gui/ip-address/212.83.137.253) *(Dec 2019)*, and [82.165.128.120](https://www.virustotal.com/gui/ip-address/82.165.128.120) *(Nov 2017)*—reflect benign web server migrations. None of these IP addresses present adverse security vendor flags.

---

## Target (DOMAIN): [minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/minhajcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://minhajcollege.ac.uk/](https://www.virustotal.com/gui/url/37bbe6606ee2c6e5334b381b1064c5a49d9924c036e9735bd27de948d308df1a) *(Verdict: 0/97 malicious)*
  - [https://minhajcollege.ac.uk/test-email/](https://www.virustotal.com/gui/url/2d6a6936ace3b0adc05e3da9c54571ab480af4e883734923c4428bb1468b28ca) *(Verdict: 0/88 malicious)*
  - [https://minhajcollege.ac.uk/register-2/](https://www.virustotal.com/gui/url/9fb73a77b81445b6ed8b3b1d53ca69c9188a83da534242006f5fdc96868a32cd) *(Verdict: 0/85 malicious)*
  - [https://minhajcollege.ac.uk/elements/pages/faq/](https://www.virustotal.com/gui/url/5437ef8765a2503906d5f5539bc8f124d27cf29aea5db448ef4865b34d7c3cd5) *(Verdict: 0/85 malicious)*
  - [http://minhajcollege.ac.uk/](https://www.virustotal.com/gui/url/7455a6819f7eaf889196335cc248706f1d6aafb6fb719598e26f73f68dfe2ef5) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [149.255.58.98](https://www.virustotal.com/gui/ip-address/149.255.58.98) *(Date: 2026-05-06)*
  - [149.255.58.97](https://www.virustotal.com/gui/ip-address/149.255.58.97) *(Date: 2025-06-15)*
  - [217.160.165.72](https://www.virustotal.com/gui/ip-address/217.160.165.72) *(Date: 2021-02-12)*
  - [212.83.137.253](https://www.virustotal.com/gui/ip-address/212.83.137.253) *(Date: 2019-12-12)*
  - [82.165.128.120](https://www.virustotal.com/gui/ip-address/82.165.128.120) *(Date: 2017-11-20)*
- **Subdomains**:
  - [mimt.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/mimt.minhajcollege.ac.uk)
  - [mail.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.minhajcollege.ac.uk)
  - [enterpriseenrollment.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.minhajcollege.ac.uk)
  - [ftp.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.minhajcollege.ac.uk)
  - [sip.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.minhajcollege.ac.uk)
  - [webmail.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.minhajcollege.ac.uk)
  - [bip.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/bip.minhajcollege.ac.uk)
  - [learn.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/learn.minhajcollege.ac.uk)
  - [vle.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/vle.minhajcollege.ac.uk)
  - [www.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/www.minhajcollege.ac.uk)
  - [intranet.minhajcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.minhajcollege.ac.uk)
---