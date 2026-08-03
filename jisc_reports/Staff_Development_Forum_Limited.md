# GTI Analysis Report
Generated on: 2026-07-31 13:36:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `sdf.ac.uk`

**Date of Analysis:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** [sdf.ac.uk](https://www.virustotal.com/gui/domain/sdf.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [sdf.ac.uk](https://www.virustotal.com/gui/domain/sdf.ac.uk) using telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI). The primary domain represents an official UK higher education staff development portal (`.ac.uk`).

### Key Findings & Assessment Verdict
* **Verdict:** **UNDETECTED** (0 out of 91 security vendors flagged the domain as malicious).
* **Overall Risk Rating:** **LOW / INFORMATIONAL**
* **Infrastructure Health:** The primary web presence and associated subdomains show no evidence of active compromise, malicious payload hosting, or Command and Control (C2) operations.
* **Attack Surface Observations:** Telemetry identifies typical cPanel-managed web hosting infrastructure with exposed service management endpoints (e.g., [cpanel.sdf.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sdf.ac.uk), [webmail.sdf.ac.uk](https://www.virustotal.com/gui/domain/webmail.sdf.ac.uk), and [ftp.sdf.ac.uk](https://www.virustotal.com/gui/domain/ftp.sdf.ac.uk)). Historical IP resolutions confirm hosting on shared/dedicated web infrastructure via IPs [67.225.161.185](https://www.virustotal.com/gui/ip-address/67.225.161.185) and [67.227.248.226](https://www.virustotal.com/gui/ip-address/67.227.248.226).

Although no active threats are associated with the infrastructure, benign administrative artifacts and legacy file upload paths (WordPress CMS paths) warrant routine attack surface management to prevent future exploitation.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on current global threat intelligence databases and VirusTotal correlation engines, **no advanced persistent threat (APT) groups or known cybercriminal threat actors** are associated with [sdf.ac.uk](https://www.virustotal.com/gui/domain/sdf.ac.uk).

### Campaign Correlation
No active or historical adversary campaigns have been identified leveraging this domain as infrastructure for phishing, malware distribution, or C2 node communications. 

**Contextual Risk Analysis:** Academic and professional development platforms (`.ac.uk`) are frequently targeted by opportunistic threat actors for credential harvesting (via social engineering targeting subdomains like [webmail.sdf.ac.uk](https://www.virustotal.com/gui/domain/webmail.sdf.ac.uk)) or for SEO poisoning/WordPress CMS exploitation. However, there is zero current evidence indicating that [sdf.ac.uk](https://www.virustotal.com/gui/domain/sdf.ac.uk) has been weaponized in such campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Management Subdomain Access Control:** Restrict or apply Multi-Factor Authentication (MFA) to exposed administrative endpoints including [cpanel.sdf.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sdf.ac.uk), [webmail.sdf.ac.uk](https://www.virustotal.com/gui/domain/webmail.sdf.ac.uk), and [webdisk.sdf.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sdf.ac.uk).
2. **WordPress Hardening:** Audit installed plugins (such as the observed path `add-to-any`) on the CMS backend and strictly filter user parameter inputs to mitigate potential XSS testing (e.g., parameters ending in `&XSS=3`).
3. **Decommission Unused Subdomains:** Remove or secure staging/testing subdomains such as [demo.sdf.ac.uk](https://www.virustotal.com/gui/domain/demo.sdf.ac.uk).

### Threat Detection Rules (YARA)

The following detection rule is drafted to hunt for OpenXML documents (DOCX) that embed anomalous or weaponized URL query strings (e.g., cross-site scripting parameters) within internal document relationships or embedded web links:

```yara
rule Hunt_OpenXML_Suspicious_Query_Strings {
    meta:
        description = "Detects Microsoft Word OpenXML documents containing suspicious query parameters or potential XSS fragments in web endpoints."
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $zip_header = { 50 4B 03 04 }
        $word_rel = "word/_rels/document.xml.rels" ascii wide
        $param_xss = "XSS=" ascii wide nocase
        $param_attach = "attachment=" ascii wide nocase
    condition:
        $zip_header at 0 and $word_rel and ($param_xss or $param_attach)
}
```

### Network Monitoring & Blocklist Candidates

While the following assets are **not currently classified as malicious**, security teams should monitor traffic to historical IP mappings and management subdomains for unusual egress volume or authentication anomalies:

* **IP Address Candidates for Monitoring:**
  * [67.225.161.185](https://www.virustotal.com/gui/ip-address/67.225.161.185) *(Resolved: 2019-11-30)*
  * [67.227.248.226](https://www.virustotal.com/gui/ip-address/67.227.248.226) *(Resolved: 2014-11-26)*
* **Subdomains for External Surface Audit:**
  * [demo.sdf.ac.uk](https://www.virustotal.com/gui/domain/demo.sdf.ac.uk)
  * [ftp.sdf.ac.uk](https://www.virustotal.com/gui/domain/ftp.sdf.ac.uk)
  * [cpanel.sdf.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sdf.ac.uk)
  * [mail.sdf.ac.uk](https://www.virustotal.com/gui/domain/mail.sdf.ac.uk)
  * [webdisk.sdf.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sdf.ac.uk)
  * [webmail.sdf.ac.uk](https://www.virustotal.com/gui/domain/webmail.sdf.ac.uk)

---

## IV. Key Threats Identified

The dataset was evaluated for threat severity across all communicated files and infrastructure associations.

```
+-----------------------------------------------------------------------+
|                       THREAT SEVERITY MATRIX                          |
+-------------------+---------------------------------------------------+
| Critical Severity | None Identified                                   |
| High Severity     | None Identified                                   |
| Medium Severity   | None Identified                                   |
| Low / Info        | [vnd.openxmlformats-officedocument...](https://www.virustotal.com/gui/file/d237855bf444f4a279865f0d586da77c951ef789fd16e754592ce0cfaf257998) |
+-------------------+---------------------------------------------------+
```

### Detailed File Threat Analysis

* **Critical / High / Medium Threats:**  
  * *None.* Zero files communicated with [sdf.ac.uk](https://www.virustotal.com/gui/domain/sdf.ac.uk) were flagged as malicious by security vendors.

* **Low / Informational Risk Findings:**
  * **File Asset:** [vnd.openxmlformats-officedocument.wordprocessingml.document;%20name="Agenda%20for%20Wednesday%205th%20December%202018%20Birmingham.docx"&N=Agenda%20for%20Wednesday%205th%20December%202018%20Birmingham.docx&attachment=q&XSS=3 (d237855bf444...)](https://www.virustotal.com/gui/file/d237855bf444f4a279865f0d586da77c951ef789fd16e754592ce0cfaf257998)
  * **Vendor Verdict:** 0/76 malicious (Undetected).
  * **Analysis:** This artifact represents a standard Word document (`Agenda for Wednesday 5th December 2018 Birmingham.docx`) communicated over HTTP/HTTPS. The URI parameter strings associated with the request (`attachment=q&XSS=3`) indicate historical vulnerability testing or dynamic web application scanner probing rather than active execution of malicious code.

---

## V. Undetected/Benign Observations

Analysis of associated URLs, files, and subdomains reveals legitimate academic content publishing and typical web maintenance operations for [sdf.ac.uk](https://www.virustotal.com/gui/domain/sdf.ac.uk).

### Core & Institutional Endpoint URLs
All assessed core endpoints returned benign status across security engines:
* **Root Domain / Home:** Both [http://sdf.ac.uk/](https://www.virustotal.com/gui/url/a5cd42f9ad0c631c2376837c850cf5ce23cfa5c0d4dad4b5da1b2483d1c660bd) (0/92) and [https://sdf.ac.uk/](https://www.virustotal.com/gui/url/d46133500f4c905c308f6bcd07d9280e7f633f7c81b68619b365623f0d4aaf77) (0/96) are clean.
* **Partner / Higher Ed Initiatives:** The link [https://sdf.ac.uk/advancehe-connect](https://www.virustotal.com/gui/url/bcb5dd0357b43cd67fb8beb3d5dec8fe3e70bdd55e68ce44cfc69b1460ff8e36) (0/97) correlates with standard Advance HE integration.

### Educational Content & Document Repositories
The following legitimate PDF resources hosted on the site’s Content Management System (CMS) were checked and confirmed safe:
* [https://sdf.ac.uk/cms/wp-content/uploads/2017/07/Transactional-Analysis.pdf](https://www.virustotal.com/gui/url/b711d2ef7d685d638a8e743b9f51090055397764dac72be7d279817f97584c2d) *(0/96 malicious)*
* [https://sdf.ac.uk/cms/wp-content/uploads/2016/07/theme2strategicleadershipcapability.pdf](https://www.virustotal.com/gui/url/b3091454d53fc53001ad392b9f22e01ba257dc6531c50197cc6324fb5d30e4eb) *(0/90 malicious)*
* [http://sdf.ac.uk/cms/wp-content/uploads/2018/12/workshop-11.pdf](https://www.virustotal.com/gui/url/29002795908cff19c4eb5a952b5a48b7747ce07bb2d9839f193c4b429ede9ec5) *(0/87 malicious)*

### Articles, Guides, and Technical Plug-ins
Multiple institutional blog posts and guidance documents maintain a clean baseline:
* [https://sdf.ac.uk/1608/how-to-use-the-sdf-jiscmail](https://www.virustotal.com/gui/url/829ccd37977c5d7d297aa3019642adcfc06c5ac7b07b050b050636be0a0e804b) *(0/95 malicious)*
* [https://sdf.ac.uk/12624/expanding-the-sdf-executive-committee](https://www.virustotal.com/gui/url/d2c916ed4c6bc0b2281837f5774a2ab1a6a9be99788a8293465116ba582b6fa0) *(0/95 malicious)*
* [https://sdf.ac.uk/7471/chris-lever-bio](https://www.virustotal.com/gui/url/d06d043dcd4dee93dd69c7d1c1fc69df5a92cace7a4f50ec61af9b981654151f) *(0/92 malicious)*
* [https://sdf.ac.uk/6452/five-ways-to-grow-your-clients-confidence](https://www.virustotal.com/gui/url/2329c177951d9aec240f24e5c908efc8b1b5090f885dc1aac80edf4008525881) *(0/90 malicious)*
* [https://sdf.ac.uk/9991/exploring-neurodiversity-and-race-in-higher-education](https://www.virustotal.com/gui/url/85274db34a88f54eacccfa0166a54ce0865d563b8ec1c582c240fd6154be1a31) *(0/90 malicious)*
* [https://sdf.ac.uk/7296/dialogic-feedback-what-we-know-and-what-remains-to-be-known](https://www.virustotal.com/gui/url/ade57c854893acd22debdcb7efdeaba84b5ff09c7952f0dafd945cc2eb3f891b) *(0/87 malicious)*
* CMS Assets: [http://sdf.ac.uk/cms/wp-content/plugins/add-to-any/addtoany.min.css?ver=1.16](https://www.virustotal.com/gui/url/691643dfd42823f56c87f6927b8f33fb86fa9b533937a7a7bbd51c0bc1c88696) *(0/90 malicious)*

### Uncategorized / Undetected Telemetry Hashes
Two specific URL hashes were logged as undetected:
* [e08a08eab50b21c8976f307004c72dc922759b68d4a30bdf2dc2a0d058d3a7e8](https://www.virustotal.com/gui/url/e08a08eab50b21c8976f307004c72dc922759b68d4a30bdf2dc2a0d058d3a7e8) *(Verdict: Undetected)*
* [6c55c2500ac5a5db1354b19ec101c195b534c159070ccb8dd26b4e617272812a](https://www.virustotal.com/gui/url/6c55c2500ac5a5db1354b19ec101c195b534c159070ccb8dd26b4e617272812a) *(Verdict: Undetected)*

**Conclusion:** The infrastructure supporting [sdf.ac.uk](https://www.virustotal.com/gui/domain/sdf.ac.uk) is currently non-malicious and poses minimal operational threat to enterprise environments. Routine web application maintenance and access control audits are sufficient to maintain this risk posture.

---

## Target (DOMAIN): [sdf.ac.uk](https://www.virustotal.com/gui/domain/sdf.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sdf.ac.uk/](https://www.virustotal.com/gui/url/a5cd42f9ad0c631c2376837c850cf5ce23cfa5c0d4dad4b5da1b2483d1c660bd) *(Verdict: 0/92 malicious)*
  - [https://sdf.ac.uk/advancehe-connect](https://www.virustotal.com/gui/url/bcb5dd0357b43cd67fb8beb3d5dec8fe3e70bdd55e68ce44cfc69b1460ff8e36) *(Verdict: 0/97 malicious)*
  - [https://sdf.ac.uk/](https://www.virustotal.com/gui/url/d46133500f4c905c308f6bcd07d9280e7f633f7c81b68619b365623f0d4aaf77) *(Verdict: 0/96 malicious)*
  - [https://sdf.ac.uk/cms/wp-content/uploads/2017/07/Transactional-Analysis.pdf](https://www.virustotal.com/gui/url/b711d2ef7d685d638a8e743b9f51090055397764dac72be7d279817f97584c2d) *(Verdict: 0/96 malicious)*
  - [https://sdf.ac.uk/1608/how-to-use-the-sdf-jiscmail](https://www.virustotal.com/gui/url/829ccd37977c5d7d297aa3019642adcfc06c5ac7b07b050b050636be0a0e804b) *(Verdict: 0/95 malicious)*
  - [https://sdf.ac.uk/12624/expanding-the-sdf-executive-committee](https://www.virustotal.com/gui/url/d2c916ed4c6bc0b2281837f5774a2ab1a6a9be99788a8293465116ba582b6fa0) *(Verdict: 0/95 malicious)*
  - [https://sdf.ac.uk/7471/chris-lever-bio](https://www.virustotal.com/gui/url/d06d043dcd4dee93dd69c7d1c1fc69df5a92cace7a4f50ec61af9b981654151f) *(Verdict: 0/92 malicious)*
  - [https://sdf.ac.uk/6452/five-ways-to-grow-your-clients-confidence](https://www.virustotal.com/gui/url/2329c177951d9aec240f24e5c908efc8b1b5090f885dc1aac80edf4008525881) *(Verdict: 0/90 malicious)*
  - [http://sdf.ac.uk/cms/wp-content/plugins/add-to-any/addtoany.min.css?ver=1.16](https://www.virustotal.com/gui/url/691643dfd42823f56c87f6927b8f33fb86fa9b533937a7a7bbd51c0bc1c88696) *(Verdict: 0/90 malicious)*
  - [https://sdf.ac.uk/cms/wp-content/uploads/2016/07/theme2strategicleadershipcapability.pdf](https://www.virustotal.com/gui/url/b3091454d53fc53001ad392b9f22e01ba257dc6531c50197cc6324fb5d30e4eb) *(Verdict: 0/90 malicious)*
  - [https://sdf.ac.uk/9991/exploring-neurodiversity-and-race-in-higher-education](https://www.virustotal.com/gui/url/85274db34a88f54eacccfa0166a54ce0865d563b8ec1c582c240fd6154be1a31) *(Verdict: 0/90 malicious)*
  - [e08a08eab50b21c8976f307004c72dc922759b68d4a30bdf2dc2a0d058d3a7e8](https://www.virustotal.com/gui/url/e08a08eab50b21c8976f307004c72dc922759b68d4a30bdf2dc2a0d058d3a7e8) *(Verdict: Undetected)*
  - [https://sdf.ac.uk/7296/dialogic-feedback-what-we-know-and-what-remains-to-be-known](https://www.virustotal.com/gui/url/ade57c854893acd22debdcb7efdeaba84b5ff09c7952f0dafd945cc2eb3f891b) *(Verdict: 0/87 malicious)*
  - [6c55c2500ac5a5db1354b19ec101c195b534c159070ccb8dd26b4e617272812a](https://www.virustotal.com/gui/url/6c55c2500ac5a5db1354b19ec101c195b534c159070ccb8dd26b4e617272812a) *(Verdict: Undetected)*
  - [http://sdf.ac.uk/cms/wp-content/uploads/2018/12/workshop-11.pdf](https://www.virustotal.com/gui/url/29002795908cff19c4eb5a952b5a48b7747ce07bb2d9839f193c4b429ede9ec5) *(Verdict: 0/87 malicious)*
- **Communicating Malicious Files**:
  - [vnd.openxmlformats-officedocument.wordprocessingml.document;%20name="Agenda%20for%20Wednesday%205th%20December%202018%20Birmingham.docx"&N=Agenda%20for%20Wednesday%205th%20December%202018%20Birmingham.docx&attachment=q&XSS=3 (d237855bf444...)](https://www.virustotal.com/gui/file/d237855bf444f4a279865f0d586da77c951ef789fd16e754592ce0cfaf257998) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [67.225.161.185](https://www.virustotal.com/gui/ip-address/67.225.161.185) *(Date: 2019-11-30)*
  - [67.227.248.226](https://www.virustotal.com/gui/ip-address/67.227.248.226) *(Date: 2014-11-26)*
- **Subdomains**:
  - [demo.sdf.ac.uk](https://www.virustotal.com/gui/domain/demo.sdf.ac.uk)
  - [ftp.sdf.ac.uk](https://www.virustotal.com/gui/domain/ftp.sdf.ac.uk)
  - [cpanel.sdf.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sdf.ac.uk)
  - [mail.sdf.ac.uk](https://www.virustotal.com/gui/domain/mail.sdf.ac.uk)
  - [webdisk.sdf.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sdf.ac.uk)
  - [webmail.sdf.ac.uk](https://www.virustotal.com/gui/domain/webmail.sdf.ac.uk)
  - [www.sdf.ac.uk](https://www.virustotal.com/gui/domain/www.sdf.ac.uk)
  - [sdf.ac.uk](https://www.virustotal.com/gui/domain/sdf.ac.uk)
---