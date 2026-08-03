# GTI Analysis Report
Generated on: 2026-07-31 13:34:49


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation of the domain infrastructure associated with the academic entity Society of Legal Scholars. The evaluation analyzed primary target domains [legalscholars.ac.uk](https://www.virustotal.com/gui/domain/legalscholars.ac.uk) and [societyoflegalscholars.ac.uk](https://www.virustotal.com/gui/domain/societyoflegalscholars.ac.uk), including their subdomains, historical IP resolutions, and referenced resource URLs.

Key findings indicate an overall assessment verdict of **UNDETECTED** with a threat severity rating of **NONE**. Across multi-engine vendor scanning (0/91 malicious verdicts on both primary domains), no malicious payloads, active phishing schemes, command-and-control (C2) channels, or malicious communication endpoints were identified. The primary infrastructure reflects typical web hosting, email server autodiscovery, administrative portals (cPanel/Webmail), and academic resource storage. While the current security posture is clean, exposure of administrative portals and legacy document uploads requires ongoing attack-surface management to prevent potential initial access vector exploitation.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry provided in the data set:

* **Threat Actors**: No specific threat actors or Advanced Persistent Threat (APT) groups have been observed, attributed, or associated with [legalscholars.ac.uk](https://www.virustotal.com/gui/domain/legalscholars.ac.uk) or [societyoflegalscholars.ac.uk](https://www.virustotal.com/gui/domain/societyoflegalscholars.ac.uk).
* **Campaigns**: No malicious cyber campaigns (e.g., credential harvesting, malware distribution, waterhole attacks) were identified leveraging these domains or their associated subdomains.

The telemetry indicates that the evaluated assets are strictly legitimate organizational infrastructure and do not currently exhibit signs of infrastructure compromise or threat actor registration hijacking.

---

## III. Actionable Summary

### Prioritized Remediation and Hardening Steps
1. **Administrative Surface Hardening**: Restrict external access or enforce Multi-Factor Authentication (MFA) on public-facing administrative endpoints such as [cpanel.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/cpanel.legalscholars.ac.uk), [webdisk.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/webdisk.legalscholars.ac.uk), and [webmail.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/webmail.legalscholars.ac.uk).
2. **Legacy Content Auditing**: Audit hosted web server files (e.g., WordPress upload paths like [http://legalscholars.ac.uk/wp-content/uploads/2016/10/oxford-medical-law.doc](https://www.virustotal.com/gui/url/6a64ed13ae0d8f6bf4d0f3c66c9f042ea001539738ec051888181ffd385cc058)) to ensure legacy documents do not contain outdated macros or vulnerable embedded objects.
3. **Subdomain Hygiene**: Decommission or restrict access to staging/development subdomains such as [beta.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/beta.legalscholars.ac.uk) and [test.societyoflegalscholars.ac.uk](https://www.virustotal.com/gui/domain/test.societyoflegalscholars.ac.uk) if they are no longer in active development.

### Threat Hunting YARA Rule Syntax
Because zero malicious payloads or binaries were identified in the telemetry, the rule below is provided as a proactive hunting rule designed to detect legacy OLE structured storage files (`.doc` binary files) hosted across WordPress upload repositories.

```yara
rule Hunt_Legacy_OLE_Doc_Uploads {
    meta:
        description = "Proactive threat hunting for legacy Microsoft Word OLE documents in web directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
    strings:
        // OLE Compound File Header Magic Bytes
        $ole_magic = { D0 CF 11 E0 A1 B1 1A E1 }
        // Common WordDocument stream indicator
        $word_stream = "WordDocument" ascii wide
    condition:
        $ole_magic at 0 and $word_stream
}
```

### Network Blocklist Candidates
* **Malicious IPs / Domains**: **None**. All evaluated assets returned 0/91 vendor detections. Blocklisting is **not recommended** as it would disrupt legitimate operations for these organizations.
* **Infrastructure Monitoring Watchlist**:
  * [legalscholars.ac.uk](https://www.virustotal.com/gui/domain/legalscholars.ac.uk)
  * [societyoflegalscholars.ac.uk](https://www.virustotal.com/gui/domain/societyoflegalscholars.ac.uk)
  * Associated IPs: [91.204.209.5](https://www.virustotal.com/gui/ip-address/91.204.209.5), [109.70.148.35](https://www.virustotal.com/gui/ip-address/109.70.148.35), [217.194.213.187](https://www.virustotal.com/gui/ip-address/217.194.213.187), [20.26.236.223](https://www.virustotal.com/gui/ip-address/20.26.236.223), [5.10.25.171](https://www.virustotal.com/gui/ip-address/5.10.25.171), [217.194.210.81](https://www.virustotal.com/gui/ip-address/217.194.210.81)

---

## IV. Key Threats Identified

The dataset was analyzed for malicious software, maldoc distribution, and hostile infrastructure. Findings are categorized below by severity level:

### Critical Severity
* *None identified.*

### High Severity
* *None identified.*

### Medium Severity
* *None identified.*

### Low / Informational Severity
* **Exposed Management Interfaces & Subdomains**:
  * Infrastructure elements such as [cpanel.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/cpanel.legalscholars.ac.uk), [webdisk.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/webdisk.legalscholars.ac.uk), and [webmail.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/webmail.legalscholars.ac.uk) represent standard web hosting administration features. While uncompromised, publicly accessible management portals increase susceptibility to credential stuffing or brute-force attacks.
* **Unencrypted HTTP Resource Referencing**:
  * Historical links such as [http://legalscholars.ac.uk/](https://www.virustotal.com/gui/url/a6d00d741ec5ced849b629cec4d86630c9dbda7be2a7e3c0a782c4ffaee0b5ec) and [http://legalscholars.ac.uk/wp-content/uploads/2016/10/oxford-medical-law.doc](https://www.virustotal.com/gui/url/6a64ed13ae0d8f6bf4d0f3c66c9f042ea001539738ec051888181ffd385cc058) utilize unencrypted HTTP protocols, which could allow path tampering or inline inspection if HTTP-to-HTTPS redirects are not strictly enforced across all web servers.

---

## V. Undetected/Benign Observations

All entities evaluated within the dataset cleared security scanning with zero vendor detections. Below is a detailed breakdown of the legitimate infrastructure components:

### 1. Target Domain Analysis

#### **[legalscholars.ac.uk](https://www.virustotal.com/gui/domain/legalscholars.ac.uk)**
* **Vendor Verdict**: 0/91 (UNDETECTED)
* **Severity**: NONE
* **IP Resolutions**:
  * [91.204.209.5](https://www.virustotal.com/gui/ip-address/91.204.209.5) (Resolved 2024-10-23)
  * [109.70.148.35](https://www.virustotal.com/gui/ip-address/109.70.148.35) (Resolved 2021-10-29)
  * [217.194.213.187](https://www.virustotal.com/gui/ip-address/217.194.213.187) (Resolved 2019-09-14)
* **Associated Subdomains**:
  * [legalscholars.ac.uk](https://www.virustotal.com/gui/domain/legalscholars.ac.uk)
  * [webmail.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/webmail.legalscholars.ac.uk)
  * [cpcalendars.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.legalscholars.ac.uk)
  * [cpanel.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/cpanel.legalscholars.ac.uk)
  * [webdisk.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/webdisk.legalscholars.ac.uk)
  * [autodiscover.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.legalscholars.ac.uk)
  * [mail.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/mail.legalscholars.ac.uk)
  * [cpcontacts.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.legalscholars.ac.uk)
  * [www2.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/www2.legalscholars.ac.uk)
  * [info.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/info.legalscholars.ac.uk)
  * [beta.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/beta.legalscholars.ac.uk)
  * [www.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/www.legalscholars.ac.uk)
  * [www1.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/www1.legalscholars.ac.uk)
  * [conference.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/conference.legalscholars.ac.uk)
  * [resources.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/resources.legalscholars.ac.uk)

#### **[societyoflegalscholars.ac.uk](https://www.virustotal.com/gui/domain/societyoflegalscholars.ac.uk)**
* **Vendor Verdict**: 0/91 (UNDETECTED)
* **Severity**: NONE
* **IP Resolutions**:
  * [20.26.236.223](https://www.virustotal.com/gui/ip-address/20.26.236.223) (Resolved 2025-11-03)
  * [5.10.25.171](https://www.virustotal.com/gui/ip-address/5.10.25.171) (Resolved 2021-12-19)
  * [217.194.210.81](https://www.virustotal.com/gui/ip-address/217.194.210.81) (Resolved 2020-12-01)
* **Associated Subdomains**:
  * [test.societyoflegalscholars.ac.uk](https://www.virustotal.com/gui/domain/test.societyoflegalscholars.ac.uk)
  * [www.societyoflegalscholars.ac.uk](https://www.virustotal.com/gui/domain/www.societyoflegalscholars.ac.uk)

---

### 2. Evaluated URLs & Web Resources

All associated URLs checked against security engines returned standard benign verdicts:

* [http://legalscholars.ac.uk/](https://www.virustotal.com/gui/url/a6d00d741ec5ced849b629cec4d86630c9dbda7be2a7e3c0a782c4ffaee0b5ec) (Verdict: 0/92) — Root website landing page.
* [https://legalscholars.ac.uk/](https://www.virustotal.com/gui/url/b622b726491d50587a62d54f40ac435c3d0e7bb15c876d3aed10a391f81e573b) (Verdict: 0/92) — Secure root website portal.
* [http://legalscholars.ac.uk/legalstudies/](https://www.virustotal.com/gui/url/e4ee4305cbb100dbf7911a333a1c82ec70dda5594fc6c31bd1cd3fb423cdc0c9) (Verdict: 0/89) — Academic publication/studies sub-path.
* [http://legalscholars.ac.uk/calls-for-papers/paper.cfm?no=116](https://www.virustotal.com/gui/url/a53adfdfb41bdc8f23655f195fa4b47662d176a2cca5c466613de034cf2a2bd2) (Verdict: 0/87) — Academic paper submission/call system URL.
* [http://legalscholars.ac.uk/wp-content/uploads/2016/10/oxford-medical-law.doc](https://www.virustotal.com/gui/url/6a64ed13ae0d8f6bf4d0f3c66c9f042ea001539738ec051888181ffd385cc058) (Verdict: 0/91) — Static WordPress document attachment containing academic content.

---

## Target (DOMAIN): [legalscholars.ac.uk](https://www.virustotal.com/gui/domain/legalscholars.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://legalscholars.ac.uk/](https://www.virustotal.com/gui/url/a6d00d741ec5ced849b629cec4d86630c9dbda7be2a7e3c0a782c4ffaee0b5ec) *(Verdict: 0/92 malicious)*
  - [http://legalscholars.ac.uk/wp-content/uploads/2016/10/oxford-medical-law.doc](https://www.virustotal.com/gui/url/6a64ed13ae0d8f6bf4d0f3c66c9f042ea001539738ec051888181ffd385cc058) *(Verdict: 0/91 malicious)*
  - [https://legalscholars.ac.uk/](https://www.virustotal.com/gui/url/b622b726491d50587a62d54f40ac435c3d0e7bb15c876d3aed10a391f81e573b) *(Verdict: 0/92 malicious)*
  - [http://legalscholars.ac.uk/legalstudies/](https://www.virustotal.com/gui/url/e4ee4305cbb100dbf7911a333a1c82ec70dda5594fc6c31bd1cd3fb423cdc0c9) *(Verdict: 0/89 malicious)*
  - [http://legalscholars.ac.uk/calls-for-papers/paper.cfm?no=116](https://www.virustotal.com/gui/url/a53adfdfb41bdc8f23655f195fa4b47662d176a2cca5c466613de034cf2a2bd2) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [91.204.209.5](https://www.virustotal.com/gui/ip-address/91.204.209.5) *(Date: 2024-10-23)*
  - [109.70.148.35](https://www.virustotal.com/gui/ip-address/109.70.148.35) *(Date: 2021-10-29)*
  - [217.194.213.187](https://www.virustotal.com/gui/ip-address/217.194.213.187) *(Date: 2019-09-14)*
- **Subdomains**:
  - [legalscholars.ac.uk](https://www.virustotal.com/gui/domain/legalscholars.ac.uk)
  - [webmail.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/webmail.legalscholars.ac.uk)
  - [cpcalendars.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.legalscholars.ac.uk)
  - [cpanel.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/cpanel.legalscholars.ac.uk)
  - [webdisk.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/webdisk.legalscholars.ac.uk)
  - [autodiscover.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.legalscholars.ac.uk)
  - [mail.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/mail.legalscholars.ac.uk)
  - [cpcontacts.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.legalscholars.ac.uk)
  - [www2.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/www2.legalscholars.ac.uk)
  - [info.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/info.legalscholars.ac.uk)
  - [beta.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/beta.legalscholars.ac.uk)
  - [www.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/www.legalscholars.ac.uk)
  - [www1.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/www1.legalscholars.ac.uk)
  - [conference.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/conference.legalscholars.ac.uk)
  - [resources.legalscholars.ac.uk](https://www.virustotal.com/gui/domain/resources.legalscholars.ac.uk)
---
## Target (DOMAIN): [societyoflegalscholars.ac.uk](https://www.virustotal.com/gui/domain/societyoflegalscholars.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [20.26.236.223](https://www.virustotal.com/gui/ip-address/20.26.236.223) *(Date: 2025-11-03)*
  - [5.10.25.171](https://www.virustotal.com/gui/ip-address/5.10.25.171) *(Date: 2021-12-19)*
  - [217.194.210.81](https://www.virustotal.com/gui/ip-address/217.194.210.81) *(Date: 2020-12-01)*
- **Subdomains**:
  - [test.societyoflegalscholars.ac.uk](https://www.virustotal.com/gui/domain/test.societyoflegalscholars.ac.uk)
  - [www.societyoflegalscholars.ac.uk](https://www.virustotal.com/gui/domain/www.societyoflegalscholars.ac.uk)
---