# GTI Analysis Report
Generated on: 2026-07-31 13:37:11


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `sclondon.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Assessed:** [sclondon.ac.uk](https://www.virustotal.com/gui/domain/sclondon.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [sclondon.ac.uk](https://www.virustotal.com/gui/domain/sclondon.ac.uk). Current aggregated intelligence from VirusTotal and Google Threat Intelligence (GTI) yields a verdict of **UNDETECTED** with a **NONE** overall threat severity level, based on zero detections out of 91 security vendor scans.

[sclondon.ac.uk](https://www.virustotal.com/gui/domain/sclondon.ac.uk) serves as an educational web platform associated with South College London. The domain resolves across hosting infrastructure provided historically by multiple IP addresses including [185.229.21.114](https://www.virustotal.com/gui/ip-address/185.229.21.114), [185.229.22.179](https://www.virustotal.com/gui/ip-address/185.229.22.179), and [81.27.85.15](https://www.virustotal.com/gui/ip-address/81.27.85.15).

While the primary domain and associated subdomains show no active malicious activity or direct malware delivery, threat telemetry identified three file hashes correlated via shared favicon digital fingerprints: [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f). Favicon overlap often signals shared web hosting templates, CMS installations, or potential brand spoofing/phishing kit reuse. Consequently, defensive posture recommendations focus on monitoring lookalike domains and brand protection.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no specific Advanced Persistent Threat (APT) groups or cybercrime threat actors** have been directly linked to [sclondon.ac.uk](https://www.virustotal.com/gui/domain/sclondon.ac.uk) in public intelligence databases.

### Campaign Analysis
There are no active malware campaigns attributed to the target infrastructure. However, the presence of public-facing web management services—such as [cpanel.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sclondon.ac.uk), [webmail.sclondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.sclondon.ac.uk), and [webdisk.sclondon.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sclondon.ac.uk)—makes the infrastructure a typical target for automated credential harvesting, brute-force campaigns, or web application exploitation targeting cPanel systems.

Threat actors frequently scrape favicons to build lookalike phishing sites targeting academic institutions. Security teams should monitor for unauthorized domain registrations attempting to mirror the visual identity tied to files like [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Brand Protection & Favicon Monitoring:** Implement external digital risk protection services (DRPS) to scan for newly registered domains hosting the favicon linked to [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f).
2. **Access Control Hardening:** Restrict administrative access to subdomains such as [cpanel.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sclondon.ac.uk) and [webdisk.sclondon.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sclondon.ac.uk) via IP whitelisting or Multi-Factor Authentication (MFA).
3. **Infrastructure Monitoring:** Monitor network connections to historical resolving IPs [185.229.21.114](https://www.virustotal.com/gui/ip-address/185.229.21.114), [185.229.22.179](https://www.virustotal.com/gui/ip-address/185.229.22.179), and [81.27.85.15](https://www.virustotal.com/gui/ip-address/81.27.85.15) for anomalous outbound data transfers or suspicious hosting tenant neighbors.

### Draft YARA Rules

```yara
rule Hunt_SCLondon_Favicon_Lookalike {
    meta:
        description = "Detects file artifacts and web assets sharing favicon hash correlation with sclondon.ac.uk assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/domain/sclondon.ac.uk"
        severity = "Informational"
    strings:
        $hash_ref_1 = "b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7" ascii ascii wide lower upper
        $hash_ref_2 = "3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1" ascii ascii wide lower upper
        $hash_ref_3 = "e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f" ascii ascii wide lower upper
        $domain_ref = "sclondon.ac.uk" ascii wide nocase
    condition:
        any of ($hash_ref_*) or $domain_ref
}
```

### Network Blocklist Candidates
The following network indicators have been associated with [sclondon.ac.uk](https://www.virustotal.com/gui/domain/sclondon.ac.uk). While currently undetected, they should be logged and monitored within SOC/SIEM platforms:

* **Domains / Hostnames:**
  * [sclondon.ac.uk](https://www.virustotal.com/gui/domain/sclondon.ac.uk)
  * [www.sclondon.ac.uk](https://www.virustotal.com/gui/domain/www.sclondon.ac.uk)
  * [mail.sclondon.ac.uk](https://www.virustotal.com/gui/domain/mail.sclondon.ac.uk)
  * [cpanel.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sclondon.ac.uk)
  * [webmail.sclondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.sclondon.ac.uk)
  * [webdisk.sclondon.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sclondon.ac.uk)
  * [ftp.sclondon.ac.uk](https://www.virustotal.com/gui/domain/ftp.sclondon.ac.uk)
  * [autodiscover.sclondon.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sclondon.ac.uk)
  * [cpcalendars.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sclondon.ac.uk)
  * [cpcontacts.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.sclondon.ac.uk)

* **IP Address Resolutions:**
  * [185.229.21.114](https://www.virustotal.com/gui/ip-address/185.229.21.114) (Observed: 2023-07-06)
  * [185.229.22.179](https://www.virustotal.com/gui/ip-address/185.229.22.179) (Observed: 2021-08-30)
  * [81.27.85.15](https://www.virustotal.com/gui/ip-address/81.27.85.15) (Observed: 2019-11-15)

---

## IV. Key Threats Identified

### Low to Medium Severity: Favicon Hash Correlations
While no active malicious payloads were identified directly on the server, VirusTotal highlights three distinct file objects matching the site's favicon fingerprint:

1. **Favicon Correlated File 1:** [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)
2. **Favicon Correlated File 2:** [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)
3. **Favicon Correlated File 3:** [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)

**Threat Intelligence Assessment:**  
Shared favicons are a double-edged sword in CTI analysis. They often represent legitimate resources (such as standard icon files used by shared WordPress templates or web hosts). However, attackers frequently copy favicon files verbatim when staging phishing landing pages designed to mimic legitimate institutions like [sclondon.ac.uk](https://www.virustotal.com/gui/domain/sclondon.ac.uk). Continued surveillance of web pages using these specific favicon hashes is advised.

---

## V. Undetected/Benign Observations

Analysis of all associated URLs and infrastructure confirms standard operations consistent with a legitimate academic institution running WordPress on a cPanel environment.

### Analyzed Legitimate URLs (0 Detections across Security Vendors)
* [https://sclondon.ac.uk/](https://www.virustotal.com/gui/url/d46d5026a1dd024ca7a89ddc08cafca863dd11437be0e30ae97c15cd2212c030) - Main institutional homepage (Verdict: 0/90).
* [https://sclondon.ac.uk/wp-content/uploads/2021/03/PREVENT-POLICY-2020.pdf](https://www.virustotal.com/gui/url/00c4134f5d863c0e29369a08dabc96165f4ed9f8be57dcfb46c8dd3166b743c8) - Institutional compliance policy document (Verdict: 0/90).
* [https://sclondon.ac.uk/diploma-in-education-training-det-level-5/](https://www.virustotal.com/gui/url/7a63e452cdc98ea5d00b471e0e5cc755c3f29a4cc17cc2b72b9dcccc76ae3c36) - Academic course page (Verdict: 0/90).
* [https://sclondon.ac.uk/hnd-hospitality-management/](https://www.virustotal.com/gui/url/0715505e1da42484065b8bfc5f2d08353ea95e95fa4b1a3748a587857621356e) - Course informational page (Verdict: 0/82).
* [https://sclondon.ac.uk/about-scl/](https://www.virustotal.com/gui/url/79bbb24f312a06be4e4902e3956f264bc26f8b4e272eab581e2d94f5ca749eaf) - Institution overview page (Verdict: 0/83).
* [https://sclondon.ac.uk/useful-information/](https://www.virustotal.com/gui/url/c7932c8655f8cfe6d1d0a10617ba634d93f386e04a9d4d6e4e26fa6e1b382e69) - Student resource portal (Verdict: 0/92).
* [https://sclondon.ac.uk/contact-us/](https://www.virustotal.com/gui/url/5fddef3aa52d15dfc65cb0770ac1c0cedace0c18f07e9f16b867fbd48f19cebb) - Contact details page (Verdict: 0/88).

### Subdomain Infrastructure Analysis
The evaluated subdomains represent standard service endpoints typical of a standard web hosting setup:
* Operational endpoints: [www.sclondon.ac.uk](https://www.virustotal.com/gui/domain/www.sclondon.ac.uk), [mail.sclondon.ac.uk](https://www.virustotal.com/gui/domain/mail.sclondon.ac.uk), [autodiscover.sclondon.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sclondon.ac.uk).
* Management & Administrative interfaces: [cpanel.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sclondon.ac.uk), [webmail.sclondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.sclondon.ac.uk), [webdisk.sclondon.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sclondon.ac.uk), [ftp.sclondon.ac.uk](https://www.virustotal.com/gui/domain/ftp.sclondon.ac.uk).
* Service helper subdomains: [cpcalendars.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sclondon.ac.uk), [cpcontacts.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.sclondon.ac.uk).

**Conclusion:**  
There is no indication of active compromise or malicious activity associated with [sclondon.ac.uk](https://www.virustotal.com/gui/domain/sclondon.ac.uk) at this time. Standard web security hygiene and web application monitoring remain recommended.

---

## Target (DOMAIN): [sclondon.ac.uk](https://www.virustotal.com/gui/domain/sclondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sclondon.ac.uk/wp-content/uploads/2021/03/PREVENT-POLICY-2020.pdf](https://www.virustotal.com/gui/url/00c4134f5d863c0e29369a08dabc96165f4ed9f8be57dcfb46c8dd3166b743c8) *(Verdict: 0/90 malicious)*
  - [https://sclondon.ac.uk/](https://www.virustotal.com/gui/url/d46d5026a1dd024ca7a89ddc08cafca863dd11437be0e30ae97c15cd2212c030) *(Verdict: 0/90 malicious)*
  - [https://sclondon.ac.uk/diploma-in-education-training-det-level-5/](https://www.virustotal.com/gui/url/7a63e452cdc98ea5d00b471e0e5cc755c3f29a4cc17cc2b72b9dcccc76ae3c36) *(Verdict: 0/90 malicious)*
  - [https://sclondon.ac.uk/contact-us/](https://www.virustotal.com/gui/url/5fddef3aa52d15dfc65cb0770ac1c0cedace0c18f07e9f16b867fbd48f19cebb) *(Verdict: 0/88 malicious)*
  - [https://sclondon.ac.uk/useful-information/](https://www.virustotal.com/gui/url/c7932c8655f8cfe6d1d0a10617ba634d93f386e04a9d4d6e4e26fa6e1b382e69) *(Verdict: 0/92 malicious)*
  - [https://sclondon.ac.uk/about-scl/](https://www.virustotal.com/gui/url/79bbb24f312a06be4e4902e3956f264bc26f8b4e272eab581e2d94f5ca749eaf) *(Verdict: 0/83 malicious)*
  - [https://sclondon.ac.uk/hnd-hospitality-management/](https://www.virustotal.com/gui/url/0715505e1da42484065b8bfc5f2d08353ea95e95fa4b1a3748a587857621356e) *(Verdict: 0/82 malicious)*
- **IP / Domain Resolutions**:
  - [185.229.21.114](https://www.virustotal.com/gui/ip-address/185.229.21.114) *(Date: 2023-07-06)*
  - [185.229.22.179](https://www.virustotal.com/gui/ip-address/185.229.22.179) *(Date: 2021-08-30)*
  - [81.27.85.15](https://www.virustotal.com/gui/ip-address/81.27.85.15) *(Date: 2019-11-15)*
- **Subdomains**:
  - [sclondon.ac.uk](https://www.virustotal.com/gui/domain/sclondon.ac.uk)
  - [cpcalendars.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sclondon.ac.uk)
  - [ftp.sclondon.ac.uk](https://www.virustotal.com/gui/domain/ftp.sclondon.ac.uk)
  - [autodiscover.sclondon.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sclondon.ac.uk)
  - [cpanel.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sclondon.ac.uk)
  - [cpcontacts.sclondon.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.sclondon.ac.uk)
  - [mail.sclondon.ac.uk](https://www.virustotal.com/gui/domain/mail.sclondon.ac.uk)
  - [webdisk.sclondon.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sclondon.ac.uk)
  - [webmail.sclondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.sclondon.ac.uk)
  - [www.sclondon.ac.uk](https://www.virustotal.com/gui/domain/www.sclondon.ac.uk)
---