# GTI Analysis Report
Generated on: 2026-07-31 13:10:54


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Analyzed:** [instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/instituteforequity.ac.uk)  
**Report Date:** 2026-07-31  
**Overall Threat Severity:** NONE / LOW  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the domain [instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/instituteforequity.ac.uk) using threat telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI). The primary objective of this investigation was to identify potential malicious indicators, active campaigns, command-and-control (C2) infrastructure, or associated malware artifacts connected to this organizational entity.

Based on multi-engine vendor analysis, [instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/instituteforequity.ac.uk) returned an overall assessment verdict of **UNDETECTED**, receiving **0/91 security vendor detections**. Supplemental URL scanning across 11 associated endpoints—including academic literature, program information, and downloadable media—revealed zero malicious detections across up to 95 vendor engines. 

Historically, the domain has resolved to IP addresses associated with standard web hosting and Content Delivery Networks (CDNs), specifically [5.134.14.110](https://www.virustotal.com/gui/ip-address/5.134.14.110) (most recent resolution on 2025-12-24) and Automattic/WordPress infrastructure IPs [192.0.78.196](https://www.virustotal.com/gui/ip-address/192.0.78.196), [192.0.78.161](https://www.virustotal.com/gui/ip-address/192.0.78.161), [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25), and [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24). 

No active malicious exploitation, malware staging, or malicious C2 communications were observed. Current risk is minimal, primarily limited to general administrative attack surface exposure standard for cPanel and webmail infrastructure.

---

## II. Threat Actors and Campaigns

A rigorous analysis of current GTI threat actor mappings and campaign indices indicates **no active Threat Actors or Campaigns** linked to [instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/instituteforequity.ac.uk). 

* **Advanced Persistent Threats (APTs):** No attribution vectors, threat actor aliases, or nation-state groups have targeted or leveraged this domain for staging infrastructure.
* **Cybercrime Campaigns:** No active phishing campaigns, credential harvesting operations, or drive-by download vectors were linked to any subdomains or URLs under this domain umbrella.

*Operational Note:* While no active threat campaigns exist, academic and research domains (`.ac.uk`) are high-value targets for credential harvesting and spear-phishing campaigns designed to compromise institutional credentials. Security monitoring should focus on domain monitoring to detect typosquatting or unauthorized domain registration.

---

## III. Actionable Summary

### Recommended Remediation & Defensive Actions
1. **Maintain Continuous Infrastructure Monitoring:** Monitor subdomain additions and DNS records for [instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/instituteforequity.ac.uk) to rapidly detect potential sub-domain takeover or unauthorized DNS modifications.
2. **Harden Management Endpoints:** Restrict or apply Multi-Factor Authentication (MFA) to administrative subdomains such as [cpanel.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.instituteforequity.ac.uk) and webmail endpoints like [webmail.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/webmail.instituteforequity.ac.uk).
3. **Email Authentication Alignment:** Ensure strong SPF, DKIM, and DMARC enforcement policies are active across primary mail services connected to [mail.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/mail.instituteforequity.ac.uk) to eliminate domain spoofing threats.

### Draft YARA Rules
Because no malicious payload binaries were identified in the telemetry, the following proactive threat hunting YARA rule is provided to detect potential malicious PDF lures masquerading as academic documents associated with the institution:

```yara
rule Hunt_Academic_PDF_Lure_Template {
    meta:
        description = "Detects academic PDF document lures attempting to mimic institutional call-for-papers collateral"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
        target_domain = "instituteforequity.ac.uk"
    strings:
        $pdf_header = "%PDF-"
        $str_call = "Call For Papers" ascii wide nocase
        $str_equity = "Equity in Education" ascii wide nocase
        $suspicious_js = "/JavaScript" ascii wide
        $suspicious_action = "/OpenAction" ascii wide
    condition:
        $pdf_header at 0 
        and all of ($str_*) 
        and any of ($suspicious_*)
}
```

### Network Indicators & Monitoring List
Although no active blocking is recommended at this time, the following domains and IP addresses should be integrated into security monitoring logs for context:

#### Resolving Infrastructure (Allowlist / Monitoring Candidates)
* [5.134.14.110](https://www.virustotal.com/gui/ip-address/5.134.14.110)
* [192.0.78.196](https://www.virustotal.com/gui/ip-address/192.0.78.196)
* [192.0.78.161](https://www.virustotal.com/gui/ip-address/192.0.78.161)
* [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25)
* [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24)

#### Monitored Domains & Subdomains
* [instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/instituteforequity.ac.uk)
* [www.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/www.instituteforequity.ac.uk)
* [mail.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/mail.instituteforequity.ac.uk)
* [cpanel.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.instituteforequity.ac.uk)
* [webmail.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/webmail.instituteforequity.ac.uk)

---

## IV. Key Threats Identified

A breakdown of potential threat vectors assessed during this intelligence analysis categorized by severity level:

### Critical Severity
* *None identified.*

### High Severity
* *None identified.*

### Medium Severity
* *None identified.*

### Low / Informational Severity
* **Exposed Management Subdomains:**
  * Subdomains like [cpanel.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.instituteforequity.ac.uk), [webmail.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/webmail.instituteforequity.ac.uk), and [webdisk.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/webdisk.instituteforequity.ac.uk) expose web management portals. While typical for standard cPanel hosting deployments, unmonitored login portals introduce brute-force and credential stuffing exposure.
* **Auto-Configuration Protocol Services:**
  * Subdomains [autodiscover.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.instituteforequity.ac.uk) and [autoconfig.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.instituteforequity.ac.uk) reveal mail client auto-configuration services. Ensure these configurations force encrypted transport protocols (TLS/SSL).

---

## V. Undetected/Benign Observations

All endpoints, files, and subdomains evaluated returned completely clean vendor verdicts across intelligence platforms.

### Associated Benign URLs Analyzed
The following web resources were analyzed and confirmed to be non-malicious (0 detection count):

* Root domain & web pages:
  * [https://instituteforequity.ac.uk/](https://www.virustotal.com/gui/url/ad63be2a99c06c3ba3739d82e1ea381e0002fbab3b7e3bf92e172b0c8e5105d6) *(0/92 malicious)*
  * [http://instituteforequity.ac.uk/](https://www.virustotal.com/gui/url/482e991db99b38c1bad9ce3518d77955fbdfbd0ffd56d14846abfc889118699f) *(0/95 malicious)*
  * [https://instituteforequity.ac.uk/about/](https://www.virustotal.com/gui/url/cfe064c1ad5ee67ba8276696a20111d71138921bc74102a53cfe4e6ae9f60709) *(0/95 malicious)*
  * [https://instituteforequity.ac.uk/programmes/](https://www.virustotal.com/gui/url/d8a02b9b50dfc617693f40f58674f30f9c09770240d1ed1c29e921a69dddbf6b) *(0/95 malicious)*
* Content & Publications:
  * [https://instituteforequity.ac.uk/journal/](https://www.virustotal.com/gui/url/354243f52b01e549eda178b6b9b3b4e4a9aa99db248feb8309f4ea9501f85163) *(0/92 malicious)*
  * [https://instituteforequity.ac.uk/edi-fellowship/](https://www.virustotal.com/gui/url/d26427ece8e9f3cc9bf69f9a7c393f89f07636bebc234305907ef997c6edca65) *(0/94 malicious)*
  * [https://instituteforequity.ac.uk/white-silence-a-theory-of-inaction-and-complicity/](https://www.virustotal.com/gui/url/7adf37c3b7bafec4d610eab74f2c125a3c91b141036e1ebc0911b0bdf2c575df) *(0/92 malicious)*
  * [https://instituteforequity.ac.uk/institutional-support/?utm_source=ProfICFI&utm_medium=ProfICFI&utm_campaign=ProfICFI&utm_id=ProfICFI](https://www.virustotal.com/gui/url/4937877d9d1f03d518215ad79e813da104decd7ab426d2a9711aa4ed6e2f331e) *(0/92 malicious)*
  * [https://instituteforequity.ac.uk/mba-leadership-equity-organisational-development/?utm_source=Website&utm_medium=Website&utm_campaign=PM](https://www.virustotal.com/gui/url/3153b5c9f464d9865667cbac289a100d23ed35164be935bce3c6c15c8a6354a9) *(0/92 malicious)*
* Web Artifacts & Documents:
  * [https://instituteforequity.ac.uk/wp-content/uploads/2024/02/Equity-in-Education-conference-Call-For-Papers-2024-Scotland-Feb-2024.pdf](https://www.virustotal.com/gui/url/18e46b59c2494b708fbc5291f2278dabb1b94e458a4b8fd7015f093041978529) *(0/93 malicious)* — Verified legitimate PDF document resource.
* Mail Services:
  * [http://mail.instituteforequity.ac.uk/](https://www.virustotal.com/gui/url/036c3cedfb2a84077c3be9402930a749d60b16327bd48c6341338c3a04499c65) *(0/95 malicious)*

### Benign Subdomain Hierarchy
The following full list of subdomains represents default operational infrastructure and exhibits zero threat indicators:
* [autoconfig.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.instituteforequity.ac.uk)
* [autodiscover.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.instituteforequity.ac.uk)
* [cpcalendars.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.instituteforequity.ac.uk)
* [cpcontacts.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.instituteforequity.ac.uk)
* [cpanel.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.instituteforequity.ac.uk)
* [mail.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/mail.instituteforequity.ac.uk)
* [members.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/members.instituteforequity.ac.uk)
* [webdisk.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/webdisk.instituteforequity.ac.uk)
* [webmail.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/webmail.instituteforequity.ac.uk)
* [www.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/www.instituteforequity.ac.uk)

---

## Target (DOMAIN): [instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/instituteforequity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://instituteforequity.ac.uk/white-silence-a-theory-of-inaction-and-complicity/](https://www.virustotal.com/gui/url/7adf37c3b7bafec4d610eab74f2c125a3c91b141036e1ebc0911b0bdf2c575df) *(Verdict: 0/92 malicious)*
  - [https://instituteforequity.ac.uk/institutional-support/?utm_source=ProfICFI&utm_medium=ProfICFI&utm_campaign=ProfICFI&utm_id=ProfICFI](https://www.virustotal.com/gui/url/4937877d9d1f03d518215ad79e813da104decd7ab426d2a9711aa4ed6e2f331e) *(Verdict: 0/92 malicious)*
  - [https://instituteforequity.ac.uk/mba-leadership-equity-organisational-development/?utm_source=Website&utm_medium=Website&utm_campaign=PM](https://www.virustotal.com/gui/url/3153b5c9f464d9865667cbac289a100d23ed35164be935bce3c6c15c8a6354a9) *(Verdict: 0/92 malicious)*
  - [https://instituteforequity.ac.uk/programmes/](https://www.virustotal.com/gui/url/d8a02b9b50dfc617693f40f58674f30f9c09770240d1ed1c29e921a69dddbf6b) *(Verdict: 0/95 malicious)*
  - [https://instituteforequity.ac.uk/](https://www.virustotal.com/gui/url/ad63be2a99c06c3ba3739d82e1ea381e0002fbab3b7e3bf92e172b0c8e5105d6) *(Verdict: 0/92 malicious)*
  - [http://mail.instituteforequity.ac.uk/](https://www.virustotal.com/gui/url/036c3cedfb2a84077c3be9402930a749d60b16327bd48c6341338c3a04499c65) *(Verdict: 0/95 malicious)*
  - [http://instituteforequity.ac.uk/](https://www.virustotal.com/gui/url/482e991db99b38c1bad9ce3518d77955fbdfbd0ffd56d14846abfc889118699f) *(Verdict: 0/95 malicious)*
  - [https://instituteforequity.ac.uk/edi-fellowship/](https://www.virustotal.com/gui/url/d26427ece8e9f3cc9bf69f9a7c393f89f07636bebc234305907ef997c6edca65) *(Verdict: 0/94 malicious)*
  - [https://instituteforequity.ac.uk/journal/](https://www.virustotal.com/gui/url/354243f52b01e549eda178b6b9b3b4e4a9aa99db248feb8309f4ea9501f85163) *(Verdict: 0/92 malicious)*
  - [https://instituteforequity.ac.uk/about/](https://www.virustotal.com/gui/url/cfe064c1ad5ee67ba8276696a20111d71138921bc74102a53cfe4e6ae9f60709) *(Verdict: 0/95 malicious)*
  - [https://instituteforequity.ac.uk/wp-content/uploads/2024/02/Equity-in-Education-conference-Call-For-Papers-2024-Scotland-Feb-2024.pdf](https://www.virustotal.com/gui/url/18e46b59c2494b708fbc5291f2278dabb1b94e458a4b8fd7015f093041978529) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [5.134.14.110](https://www.virustotal.com/gui/ip-address/5.134.14.110) *(Date: 2025-12-24)*
  - [192.0.78.196](https://www.virustotal.com/gui/ip-address/192.0.78.196) *(Date: 2023-07-25)*
  - [192.0.78.161](https://www.virustotal.com/gui/ip-address/192.0.78.161) *(Date: 2023-07-25)*
  - [192.0.78.25](https://www.virustotal.com/gui/ip-address/192.0.78.25) *(Date: 2022-05-13)*
  - [192.0.78.24](https://www.virustotal.com/gui/ip-address/192.0.78.24) *(Date: 2022-05-13)*
- **Subdomains**:
  - [autoconfig.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.instituteforequity.ac.uk)
  - [cpcalendars.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.instituteforequity.ac.uk)
  - [instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/instituteforequity.ac.uk)
  - [webdisk.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/webdisk.instituteforequity.ac.uk)
  - [webmail.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/webmail.instituteforequity.ac.uk)
  - [autodiscover.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.instituteforequity.ac.uk)
  - [cpanel.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.instituteforequity.ac.uk)
  - [cpcontacts.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.instituteforequity.ac.uk)
  - [mail.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/mail.instituteforequity.ac.uk)
  - [members.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/members.instituteforequity.ac.uk)
  - [www.instituteforequity.ac.uk](https://www.virustotal.com/gui/domain/www.instituteforequity.ac.uk)
---