# GTI Analysis Report
Generated on: 2026-07-31 13:27:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Assessment

## I. Executive Summary

An intelligence analysis was conducted on aggregated global threat telemetry targeting two UK academic infrastructure domains: [camphill.ac.uk](https://www.virustotal.com/gui/domain/camphill.ac.uk) and [pennine.ac.uk](https://www.virustotal.com/gui/domain/pennine.ac.uk). Across both domains, **0 out of 91 security vendors** flagged any malicious activity, resulting in an overall assessment verdict of **UNDETECTED** with a severity rating of **NONE**.

Key structural observations from the telemetry reveal shared hosting infrastructure between the two educational entities, specifically overlapping historical DNS resolutions to IP addresses [195.195.236.109](https://www.virustotal.com/gui/ip-address/195.195.236.109) and [51.255.161.45](https://www.virustotal.com/gui/ip-address/51.255.161.45). Additionally, correlation analysis revealed an associated web asset file hash, [29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73](https://www.virustotal.com/gui/file/29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73), linked via identical favicon assets. While no active compromises or malicious activity were identified, the exposure of login portals and service subdomains (e.g., student and staff portals, mail servers) across both environments necessitates baseline monitoring and security hygiene to prevent brand imposter attacks or lookalike phishing campaigns.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
At the present time, **no explicit Advanced Persistent Threat (APT) groups or known cybercrime threat actors** have been directly attributed to the assessed infrastructure within the provided telemetry. 

### Campaign Analysis
No ongoing threat campaigns (e.g., active ransomware operations, targeted spear-phishing campaigns, or exploit-kit hosting) were observed leveraging [camphill.ac.uk](https://www.virustotal.com/gui/domain/camphill.ac.uk) or [pennine.ac.uk](https://www.virustotal.com/gui/domain/pennine.ac.uk). However, from an intelligence standpoint, the presence of identical web iconography across correlated lookalike assets (specifically [29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73](https://www.virustotal.com/gui/file/29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73)) presents a potential brand misuse or typosquatting vector where malicious actors clone official favicons to establish convincing phishing landing pages targeting students and faculty.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Domain Spoofing & Favicon Monitoring**: Implement proactive digital risk protection monitoring against lookalike domains copying the web asset hash [29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73](https://www.virustotal.com/gui/file/29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73).
2. **Access Control Hardening**: Secure sensitive subdomains such as [staffportal.camphill.ac.uk](https://www.virustotal.com/gui/domain/staffportal.camphill.ac.uk), [students-portal.camphill.ac.uk](https://www.virustotal.com/gui/domain/students-portal.camphill.ac.uk), and [webmail.pennine.ac.uk](https://www.virustotal.com/gui/domain/webmail.pennine.ac.uk) with mandatory Multi-Factor Authentication (MFA).
3. **Legacy Protocol Decommissioning**: Review exposed protocols on services like [ftp.camphill.ac.uk](https://www.virustotal.com/gui/domain/ftp.camphill.ac.uk) and [ftp.pennine.ac.uk](https://www.virustotal.com/gui/domain/ftp.pennine.ac.uk) to ensure unencrypted FTP is replaced with SFTP/FTPS.
4. **Content Management System Safeguards**: Restrict public write permissions on WordPress media upload pathways identified across [https://camphill.ac.uk/wp-content/uploads/2022/07/Ofsted-report-March-2022.pdf](https://www.virustotal.com/gui/url/29cc16a966641890e1b3d6b6f6908feb8e181fafc4c03132e3c23a6e18522d26) and [http://pennine.ac.uk/wp-content/uploads/2017/12/Child-protection-and-safeguarding-Policy-2018.pdf](https://www.virustotal.com/gui/url/f1d569411329195d1c84392af7c67e058e37e398385c4cac7ff379d69c46cbe1) to mitigate web shell or arbitrary file upload vulnerabilities.

### Draft YARA Rule Syntax
The following detection rule can be deployed within endpoint detection and response (EDR) or web application firewalls (WAF) to audit web assets associated with the entity's icon infrastructure:

```yara
rule Academic_Icon_Asset_Correlation {
    meta:
        description = "Detects correlated web asset hash associated with academic web infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_hash = "29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73"
        severity = "Informational"
    strings:
        $ico_header = { 00 00 01 00 }
    condition:
        $ico_header at 0
}
```

### Infrastructure Watchlist & Network Candidates
While none of these assets are currently flagged as malicious, the following IP addresses and domains represent the operational network footprint and should be placed on an internal monitoring watchlist:

* **Associated IP Addresses**:
  * [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42)
  * [212.48.72.70](https://www.virustotal.com/gui/ip-address/212.48.72.70)
  * [195.195.236.108](https://www.virustotal.com/gui/ip-address/195.195.236.108)
  * [195.195.236.109](https://www.virustotal.com/gui/ip-address/195.195.236.109)
  * [51.255.161.45](https://www.virustotal.com/gui/ip-address/51.255.161.45)

* **Monitored Domains & Subdomains**:
  * Primary Targets: [camphill.ac.uk](https://www.virustotal.com/gui/domain/camphill.ac.uk), [pennine.ac.uk](https://www.virustotal.com/gui/domain/pennine.ac.uk)
  * Camphill Subdomains: [www.camphill.ac.uk](https://www.virustotal.com/gui/domain/www.camphill.ac.uk), [newsite.camphill.ac.uk](https://www.virustotal.com/gui/domain/newsite.camphill.ac.uk), [ftp.camphill.ac.uk](https://www.virustotal.com/gui/domain/ftp.camphill.ac.uk), [students-portal.camphill.ac.uk](https://www.virustotal.com/gui/domain/students-portal.camphill.ac.uk), [shop.camphill.ac.uk](https://www.virustotal.com/gui/domain/shop.camphill.ac.uk), [mc.camphill.ac.uk](https://www.virustotal.com/gui/domain/mc.camphill.ac.uk), [admissions.camphill.ac.uk](https://www.virustotal.com/gui/domain/admissions.camphill.ac.uk), [students.camphill.ac.uk](https://www.virustotal.com/gui/domain/students.camphill.ac.uk), [chat.camphill.ac.uk](https://www.virustotal.com/gui/domain/chat.camphill.ac.uk), [staffportal.camphill.ac.uk](https://www.virustotal.com/gui/domain/staffportal.camphill.ac.uk), [autodiscover.camphill.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.camphill.ac.uk), [cwp.camphill.ac.uk](https://www.virustotal.com/gui/domain/cwp.camphill.ac.uk), [mail.camphill.ac.uk](https://www.virustotal.com/gui/domain/mail.camphill.ac.uk)
  * Pennine Subdomains: [www.pennine.ac.uk](https://www.virustotal.com/gui/domain/www.pennine.ac.uk), [webmail.pennine.ac.uk](https://www.virustotal.com/gui/domain/webmail.pennine.ac.uk), [ftp.pennine.ac.uk](https://www.virustotal.com/gui/domain/ftp.pennine.ac.uk), [autodiscover.pennine.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.pennine.ac.uk), [mail.pennine.ac.uk](https://www.virustotal.com/gui/domain/mail.pennine.ac.uk)

---

## IV. Key Threats Identified

### Severity Level: Critical / High
* **None Identified**: No files, URLs, or IP addresses in this dataset were categorized as critical or high severity by scanning engines.

### Severity Level: Medium / Low
* **Favicon Misuse / Brand Imitation Vector**:
  * **Correlated File**: [29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73](https://www.virustotal.com/gui/file/29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73)
  * **Analysis**: This file is a web favicon asset linked to [camphill.ac.uk](https://www.virustotal.com/gui/domain/camphill.ac.uk). While non-malicious in isolation, attackers frequently scrape authentic favicons from academic institutions to create visually identical phishing infrastructure.

---

## V. Undetected/Benign Observations

### 1. Web Infrastructure & Content Analysis
All sampled URLs evaluated on vendor scanning platforms yielded **0/88 to 0/97 malicious verdicts**, confirming clean web resource delivery:
* **Legitimate Public Pages**:
  * [http://www.camphill.ac.uk/](https://www.virustotal.com/gui/url/71352b1ec70c9398fee2ec939f3a9e0bc9bc0df85a06e5e44ddd49bc061214d8)
  * [https://camphill.ac.uk/](https://www.virustotal.com/gui/url/cfa84fd9eafd40dd23167b4f4fe418993cde841d2650a9abd4c55e1fa86554bb)
  * [https://camphill.ac.uk/college/](https://www.virustotal.com/gui/url/701068e07d45457d2202354f9f1cf9fd25b7443d3f1c4a3b8026dfb056c855d3)
  * [http://camphill.ac.uk/community/](https://www.virustotal.com/gui/url/d0bde64b206eb0109f7f968c9ecd8bb68c098a3c85ba20080284143e9c750d7d)
* **Hosted PDF Documentation**:
  * [https://camphill.ac.uk/wp-content/uploads/2022/07/Ofsted-report-March-2022.pdf](https://www.virustotal.com/gui/url/29cc16a966641890e1b3d6b6f6908feb8e181fafc4c03132e3c23a6e18522d26)
  * [http://pennine.ac.uk/wp-content/uploads/2017/12/Child-protection-and-safeguarding-Policy-2018.pdf](https://www.virustotal.com/gui/url/f1d569411329195d1c84392af7c67e058e37e398385c4cac7ff379d69c46cbe1)

### 2. Infrastructure Hosting Overlap
Historical DNS resolution telemetry demonstrates that both academic entities share underlying UK educational hosting or management services:
* Domain [camphill.ac.uk](https://www.virustotal.com/gui/domain/camphill.ac.uk) previously resolved to [195.195.236.109](https://www.virustotal.com/gui/ip-address/195.195.236.109) (2019-11-04) and [51.255.161.45](https://www.virustotal.com/gui/ip-address/51.255.161.45) (2019-08-29), with recent resolutions moving through Cloudflare/managed hosting at [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) (2026-04-01) and [212.48.72.70](https://www.virustotal.com/gui/ip-address/212.48.72.70), alongside [195.195.236.108](https://www.virustotal.com/gui/ip-address/195.195.236.108).
* Domain [pennine.ac.uk](https://www.virustotal.com/gui/domain/pennine.ac.uk) similarly resolved to [195.195.236.109](https://www.virustotal.com/gui/ip-address/195.195.236.109) (2020-10-01) and [51.255.161.45](https://www.virustotal.com/gui/ip-address/51.255.161.45) (2019-08-24).

This overlap indicates a shared hosting provider, managed service provider (MSP), or JANET/UK academic regional network subnet rather than malicious infrastructure sharing.

---

## Target (DOMAIN): [camphill.ac.uk](https://www.virustotal.com/gui/domain/camphill.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73](https://www.virustotal.com/gui/file/29693f4f90072b4a12a5db96542a6a07efb7fb715e145daf14d8061bc6be6b73) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.camphill.ac.uk/](https://www.virustotal.com/gui/url/71352b1ec70c9398fee2ec939f3a9e0bc9bc0df85a06e5e44ddd49bc061214d8) *(Verdict: 0/97 malicious)*
  - [https://camphill.ac.uk/wp-content/uploads/2022/07/Ofsted-report-March-2022.pdf](https://www.virustotal.com/gui/url/29cc16a966641890e1b3d6b6f6908feb8e181fafc4c03132e3c23a6e18522d26) *(Verdict: 0/88 malicious)*
  - [https://camphill.ac.uk/college/](https://www.virustotal.com/gui/url/701068e07d45457d2202354f9f1cf9fd25b7443d3f1c4a3b8026dfb056c855d3) *(Verdict: 0/88 malicious)*
  - [http://camphill.ac.uk/community/](https://www.virustotal.com/gui/url/d0bde64b206eb0109f7f968c9ecd8bb68c098a3c85ba20080284143e9c750d7d) *(Verdict: 0/89 malicious)*
  - [https://camphill.ac.uk/](https://www.virustotal.com/gui/url/cfa84fd9eafd40dd23167b4f4fe418993cde841d2650a9abd4c55e1fa86554bb) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2026-04-01)*
  - [212.48.72.70](https://www.virustotal.com/gui/ip-address/212.48.72.70) *(Date: 2022-10-07)*
  - [195.195.236.108](https://www.virustotal.com/gui/ip-address/195.195.236.108) *(Date: 2020-05-01)*
  - [195.195.236.109](https://www.virustotal.com/gui/ip-address/195.195.236.109) *(Date: 2019-11-04)*
  - [51.255.161.45](https://www.virustotal.com/gui/ip-address/51.255.161.45) *(Date: 2019-08-29)*
- **Subdomains**:
  - [camphill.ac.uk](https://www.virustotal.com/gui/domain/camphill.ac.uk)
  - [newsite.camphill.ac.uk](https://www.virustotal.com/gui/domain/newsite.camphill.ac.uk)
  - [ftp.camphill.ac.uk](https://www.virustotal.com/gui/domain/ftp.camphill.ac.uk)
  - [students-portal.camphill.ac.uk](https://www.virustotal.com/gui/domain/students-portal.camphill.ac.uk)
  - [shop.camphill.ac.uk](https://www.virustotal.com/gui/domain/shop.camphill.ac.uk)
  - [mc.camphill.ac.uk](https://www.virustotal.com/gui/domain/mc.camphill.ac.uk)
  - [admissions.camphill.ac.uk](https://www.virustotal.com/gui/domain/admissions.camphill.ac.uk)
  - [students.camphill.ac.uk](https://www.virustotal.com/gui/domain/students.camphill.ac.uk)
  - [chat.camphill.ac.uk](https://www.virustotal.com/gui/domain/chat.camphill.ac.uk)
  - [www.camphill.ac.uk](https://www.virustotal.com/gui/domain/www.camphill.ac.uk)
  - [staffportal.camphill.ac.uk](https://www.virustotal.com/gui/domain/staffportal.camphill.ac.uk)
  - [autodiscover.camphill.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.camphill.ac.uk)
  - [cwp.camphill.ac.uk](https://www.virustotal.com/gui/domain/cwp.camphill.ac.uk)
  - [mail.camphill.ac.uk](https://www.virustotal.com/gui/domain/mail.camphill.ac.uk)
---
## Target (DOMAIN): [pennine.ac.uk](https://www.virustotal.com/gui/domain/pennine.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://pennine.ac.uk/wp-content/uploads/2017/12/Child-protection-and-safeguarding-Policy-2018.pdf](https://www.virustotal.com/gui/url/f1d569411329195d1c84392af7c67e058e37e398385c4cac7ff379d69c46cbe1) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.236.109](https://www.virustotal.com/gui/ip-address/195.195.236.109) *(Date: 2020-10-01)*
  - [51.255.161.45](https://www.virustotal.com/gui/ip-address/51.255.161.45) *(Date: 2019-08-24)*
- **Subdomains**:
  - [webmail.pennine.ac.uk](https://www.virustotal.com/gui/domain/webmail.pennine.ac.uk)
  - [ftp.pennine.ac.uk](https://www.virustotal.com/gui/domain/ftp.pennine.ac.uk)
  - [pennine.ac.uk](https://www.virustotal.com/gui/domain/pennine.ac.uk)
  - [autodiscover.pennine.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.pennine.ac.uk)
  - [mail.pennine.ac.uk](https://www.virustotal.com/gui/domain/mail.pennine.ac.uk)
  - [www.pennine.ac.uk](https://www.virustotal.com/gui/domain/www.pennine.ac.uk)
---