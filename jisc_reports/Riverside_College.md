# GTI Analysis Report
Generated on: 2026-07-31 13:29:37


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on eight primary domains associated with educational institutions in the United Kingdom: [cronton.ac.uk](https://www.virustotal.com/gui/domain/cronton.ac.uk), [crontonsixthform.ac.uk](https://www.virustotal.com/gui/domain/crontonsixthform.ac.uk), [crontonsixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/crontonsixthformcollege.ac.uk), [haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/haltoncollege.ac.uk), [riverside.ac.uk](https://www.virustotal.com/gui/domain/riverside.ac.uk), [riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/riversidecollege.ac.uk), [riversidecollegehalton.ac.uk](https://www.virustotal.com/gui/domain/riversidecollegehalton.ac.uk), and [widnesruncorn.ac.uk](https://www.virustotal.com/gui/domain/widnesruncorn.ac.uk).

### Key Findings & Threat Trends:
* **Overall Assessment Verdict**: **UNDETECTED** across all evaluated infrastructure targets.
* **Security Vendor Detection Rate**: 0/91 vendors flagged any of the primary domains or subdomains as malicious.
* **Overall Risk Severity**: **NONE** (Low Risk Profile).
* **Associated Data**: Analysis of communicating files, including [Distance Learning courses.pdf (01f8beb916fc...)](https://www.virustotal.com/gui/file/01f8beb916fcb2d4218d7e47430b53457ba027808a5e02af6084aabe02013ca8), returned a 0/75 clean score across security vendors.
* **Infrastructure Trends**: The infrastructure consists of standard academic portals, e-learning environments, staff webmail, and public-facing informational sites hosted across UK academic network allocations (JANET) and standard cloud infrastructure services.

Currently, there are no indicators of compromise (IOCs), active exploitation campaigns, or malicious threat actor operations targeting or leveraging these assets.

---

## II. Threat Actors and Campaigns

Based on the aggregated threat intelligence data from VirusTotal and Google Threat Intelligence (GTI):

* **Identified Threat Actors**: **None**
* **Identified Campaigns**: **None**

### Threat Intelligence Analysis:
No known Advanced Persistent Threat (APT) groups, cybercrime syndicates, or active threat campaigns were identified in connection with the target domains, IP resolutions, or associated files. The infrastructure exhibits standard operational characteristics typical of legitimate educational institutions without indicators of compromised web servers, web shells, or C2 hosting.

---

## III. Actionable Summary

Although the overall risk assessment is benign, routine threat hunting and preventative defense measures are recommended to maintain perimeter hygiene.

### Prioritized Remediation & Defense Steps:
1. **Maintain Continuous DNS Monitoring**: Periodically audit registered subdomains (e.g., `webmail.haltoncollege.ac.uk`, `owa.riversidecollege.ac.uk`, `staffroom.riverside.ac.uk`) to prevent subdomain takeover or unauthorized infrastructure changes.
2. **Mail Server Safeguards**: Ensure email servers (e.g., `mail.haltoncollege.ac.uk`, `mail.widnesruncorn.ac.uk`) enforce strict SPF, DKIM, and DMARC policies (`p=reject`) to mitigate domain spoofing risks.
3. **HTTP to HTTPS Redirection**: Standardize SSL/TLS enforcement across web properties including HTTP endpoint variants such as [http://cronton.ac.uk/](https://www.virustotal.com/gui/url/386b93f4ae73ef6f22d070e13da7f560729c11f403d295247f4e49c01e29f81e) and [http://www.riversidecollege.ac.uk/](https://www.virustotal.com/gui/url/f5a14f86a5a55c54116381f527f1677740b92df368dd1715bdb5dc3495cd9c1b).

---

### YARA Detection Syntax Draft

Below is a draft YARA hunting rule derived to monitor for baseline structural integrity of academic PDF documents distributed via institution channels, such as [Distance Learning courses.pdf (01f8beb916fc...)](https://www.virustotal.com/gui/file/01f8beb916fcb2d4218d7e47430b53457ba027808a5e02af6084aabe02013ca8):

```yara
rule Academic_PDF_Document_Baseline {
    meta:
        description = "Baseline hunting rule for legitimate educational institution PDF materials"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_hash = "01f8beb916fcb2d4218d7e47430b53457ba027808a5e02af6084aabe02013ca8"
        severity = "Informational"
    strings:
        $pdf_header = "%PDF-"
        $keyword1 = "Distance Learning" ascii wide nocase
        $keyword2 = "Riverside College" ascii wide nocase
    condition:
        $pdf_header at 0 and any of ($keyword*)
}
```

---

### Network Blocklist Candidates

> **Note**: No IP addresses or domains in the dataset were determined to be malicious. The following table records the infrastructure IP resolutions for tracking and operational situational awareness **only** (blocking is **NOT** recommended at this time).

| Address / Host | Category | Assessment Status | Recommended Action |
| :--- | :--- | :--- | :--- |
| [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) | Hosting IP | Clean / Benign | Monitor |
| [35.246.40.152](https://www.virustotal.com/gui/ip-address/35.246.40.152) | Google Cloud IP | Clean / Benign | Monitor |
| [35.197.196.187](https://www.virustotal.com/gui/ip-address/35.197.196.187) | Google Cloud IP | Clean / Benign | Monitor |
| [195.195.210.3](https://www.virustotal.com/gui/ip-address/195.195.210.3) | Academic Infrastructure IP | Clean / Benign | Monitor |
| [195.195.210.15](https://www.virustotal.com/gui/ip-address/195.195.210.15) | Academic Infrastructure IP | Clean / Benign | Monitor |
| [195.195.210.16](https://www.virustotal.com/gui/ip-address/195.195.210.16) | Academic Infrastructure IP | Clean / Benign | Monitor |
| [195.195.210.19](https://www.virustotal.com/gui/ip-address/195.195.210.19) | Academic Infrastructure IP | Clean / Benign | Monitor |
| [195.195.210.29](https://www.virustotal.com/gui/ip-address/195.195.210.29) | Academic Infrastructure IP | Clean / Benign | Monitor |

---

## IV. Key Threats Identified

A strict severity analysis of all provided artifacts yields zero active threats:

### Critical Severity Threats
* *None identified.*

### High Severity Threats
* *None identified.*

### Medium Severity Threats
* *None identified.*

### Low Severity Threats
* *None identified.*

---

## V. Undetected/Benign Observations

Analysis confirms that all targets, associated URLs, network resolutions, and communicating files represent legitimate academic infrastructure and benign content.

### 1. Evaluated Domains & Associated Subdomains
All target domains were assessed with a **0/91 vendor verdict**:
* **[cronton.ac.uk](https://www.virustotal.com/gui/domain/cronton.ac.uk)**: Legitimate institutional domain. Subdomains include `external.cronton.ac.uk`, `www2.cronton.ac.uk`, `courses.cronton.ac.uk`, and `www.cronton.ac.uk`.
* **[crontonsixthform.ac.uk](https://www.virustotal.com/gui/domain/crontonsixthform.ac.uk)** & **[crontonsixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/crontonsixthformcollege.ac.uk)**: Institutional web portals for college services.
* **[haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/haltoncollege.ac.uk)**: Academic network domain hosting key services including `elearning.haltoncollege.ac.uk`, `blackboard.haltoncollege.ac.uk`, `library.haltoncollege.ac.uk`, and mail infrastructure (`mail.haltoncollege.ac.uk`, `webmail.haltoncollege.ac.uk`).
* **[riverside.ac.uk](https://www.virustotal.com/gui/domain/riverside.ac.uk)**: Primary domain hosting staff and student tools (`staffroom.riverside.ac.uk`, `student.riverside.ac.uk`, `elearning.riverside.ac.uk`, `documents.riverside.ac.uk`).
* **[riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/riversidecollege.ac.uk)**: Serves course search engines, ILP portals (`ilp.riversidecollege.ac.uk`), registration services (`register.riversidecollege.ac.uk`), and webmail access (`owa.riversidecollege.ac.uk`).
* **[riversidecollegehalton.ac.uk](https://www.virustotal.com/gui/domain/riversidecollegehalton.ac.uk)** & **[widnesruncorn.ac.uk](https://www.virustotal.com/gui/domain/widnesruncorn.ac.uk)**: Secondary regional educational domains.

### 2. Communicating Files
* **[Distance Learning courses.pdf (01f8beb916fc...)](https://www.virustotal.com/gui/file/01f8beb916fcb2d4218d7e47430b53457ba027808a5e02af6084aabe02013ca8)**:
  * **Verdict**: 0/75 Security Vendors (UNDETECTED / BENIGN).
  * **Associated Domain**: [riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/riversidecollege.ac.uk).
  * **Purpose**: Standard prospective student document containing course catalog and enrollment information for distance learning programs.

### 3. Contacted / Associated Web Resources
The following URLs associated with these domains were evaluated and confirmed clean across security engines:
* [https://www.cronton.ac.uk/](https://www.virustotal.com/gui/url/a5f85f457b456c7aa5fad9718c0dba68c2898959dbef5b19111242d223e6aeff) (0/92)
* [http://cronton.ac.uk/](https://www.virustotal.com/gui/url/386b93f4ae73ef6f22d070e13da7f560729c11f403d295247f4e49c01e29f81e) (0/93)
* [http://www.cronton.ac.uk/](https://www.virustotal.com/gui/url/5dff561a38502f49ca0f8e69a11ae16a4ca4fe2e15943bdcbc4d50bfb507b33a) (0/91)
* [https://cronton.ac.uk/](https://www.virustotal.com/gui/url/93118f7ecc616ca8c86aed7cbfb649a4a4e835823611f33494f768beadcec0ad) (0/93)
* [http://crontonsixthform.ac.uk/](https://www.virustotal.com/gui/url/0fd96fe369477cb78091b9aa0ff170a4c026f1e756342d903d74c7a2e48cde53) (0/71)
* [https://external.riverside.ac.uk/](https://www.virustotal.com/gui/url/4d1f9fbcc3afa05cb9a3040a2f31ad8962456d658cfc4ebaa1623b58b3f3ffee) (0/92)
* [https://documents.riverside.ac.uk/](https://www.virustotal.com/gui/url/e989ea89be36c564cff64bd6e5047e1413d8d468b21857a6064d4445afa9ed1d) (0/95)
* [https://solar.riverside.ac.uk/](https://www.virustotal.com/gui/url/3664f9c7192b4d2bd056e822c5905f2ace5d35b086aa0a404fceb4a2eaab9a0a) (0/95)
* [https://riverside.ac.uk/courses/](https://www.virustotal.com/gui/url/09832c4801db34538eab2fe8a87d0db2ffdf540124c7a76a2b0a7d05a879087e) (0/95)
* [https://riverside.ac.uk/about/](https://www.virustotal.com/gui/url/d6227538470a1b3deb30189a17509ca785ec65e16f57c245e4c13ccaf617fb5f) (0/92)
* [https://www.riversidecollege.ac.uk/](https://www.virustotal.com/gui/url/c428687388db93de16eb0b45fed68493568205807538d508671a1ac464390f6a) (0/92)
* [http://www.riversidecollege.ac.uk/](https://www.virustotal.com/gui/url/f5a14f86a5a55c54116381f527f1677740b92df368dd1715bdb5dc3495cd9c1b) (0/91)

### Analyst Conclusion:
The target environment exhibits a **healthy, threat-free posture**. Standard security monitoring and baseline DNS audit practices are sufficient to maintain this posture.

---

## Target (DOMAIN): [cronton.ac.uk](https://www.virustotal.com/gui/domain/cronton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.cronton.ac.uk/](https://www.virustotal.com/gui/url/a5f85f457b456c7aa5fad9718c0dba68c2898959dbef5b19111242d223e6aeff) *(Verdict: 0/92 malicious)*
  - [http://cronton.ac.uk/](https://www.virustotal.com/gui/url/386b93f4ae73ef6f22d070e13da7f560729c11f403d295247f4e49c01e29f81e) *(Verdict: 0/93 malicious)*
  - [http://www.cronton.ac.uk/](https://www.virustotal.com/gui/url/5dff561a38502f49ca0f8e69a11ae16a4ca4fe2e15943bdcbc4d50bfb507b33a) *(Verdict: 0/91 malicious)*
  - [https://cronton.ac.uk/](https://www.virustotal.com/gui/url/93118f7ecc616ca8c86aed7cbfb649a4a4e835823611f33494f768beadcec0ad) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2022-12-13)*
  - [35.246.40.152](https://www.virustotal.com/gui/ip-address/35.246.40.152) *(Date: 2021-11-05)*
  - [35.197.196.187](https://www.virustotal.com/gui/ip-address/35.197.196.187) *(Date: 2021-11-04)*
  - [195.195.210.3](https://www.virustotal.com/gui/ip-address/195.195.210.3) *(Date: 2019-12-01)*
  - [195.195.210.19](https://www.virustotal.com/gui/ip-address/195.195.210.19) *(Date: 2018-05-22)*
  - [195.195.210.15](https://www.virustotal.com/gui/ip-address/195.195.210.15) *(Date: 2015-09-19)*
- **Subdomains**:
  - [cronton.ac.uk](https://www.virustotal.com/gui/domain/cronton.ac.uk)
  - [external.cronton.ac.uk](https://www.virustotal.com/gui/domain/external.cronton.ac.uk)
  - [www2.cronton.ac.uk](https://www.virustotal.com/gui/domain/www2.cronton.ac.uk)
  - [courses.cronton.ac.uk](https://www.virustotal.com/gui/domain/courses.cronton.ac.uk)
  - [www.cronton.ac.uk](https://www.virustotal.com/gui/domain/www.cronton.ac.uk)
---
## Target (DOMAIN): [crontonsixthform.ac.uk](https://www.virustotal.com/gui/domain/crontonsixthform.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://crontonsixthform.ac.uk/](https://www.virustotal.com/gui/url/0fd96fe369477cb78091b9aa0ff170a4c026f1e756342d903d74c7a2e48cde53) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.crontonsixthform.ac.uk](https://www.virustotal.com/gui/domain/www.crontonsixthform.ac.uk)
---
## Target (DOMAIN): [crontonsixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/crontonsixthformcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.crontonsixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/www.crontonsixthformcollege.ac.uk)
---
## Target (DOMAIN): [haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/haltoncollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [195.195.210.16](https://www.virustotal.com/gui/ip-address/195.195.210.16) *(Date: 2019-11-29)*
- **Subdomains**:
  - [nat1.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/nat1.haltoncollege.ac.uk)
  - [ns2.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/ns2.haltoncollege.ac.uk)
  - [elearning.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.haltoncollege.ac.uk)
  - [blackboard.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/blackboard.haltoncollege.ac.uk)
  - [ns1.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.haltoncollege.ac.uk)
  - [fw1.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/fw1.haltoncollege.ac.uk)
  - [library.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/library.haltoncollege.ac.uk)
  - [secure.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/secure.haltoncollege.ac.uk)
  - [webmail.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.haltoncollege.ac.uk)
  - [mail.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.haltoncollege.ac.uk)
  - [www.haltoncollege.ac.uk](https://www.virustotal.com/gui/domain/www.haltoncollege.ac.uk)
---
## Target (DOMAIN): [riverside.ac.uk](https://www.virustotal.com/gui/domain/riverside.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://external.riverside.ac.uk/](https://www.virustotal.com/gui/url/4d1f9fbcc3afa05cb9a3040a2f31ad8962456d658cfc4ebaa1623b58b3f3ffee) *(Verdict: 0/92 malicious)*
  - [https://documents.riverside.ac.uk/](https://www.virustotal.com/gui/url/e989ea89be36c564cff64bd6e5047e1413d8d468b21857a6064d4445afa9ed1d) *(Verdict: 0/95 malicious)*
  - [https://solar.riverside.ac.uk/](https://www.virustotal.com/gui/url/3664f9c7192b4d2bd056e822c5905f2ace5d35b086aa0a404fceb4a2eaab9a0a) *(Verdict: 0/95 malicious)*
  - [https://riverside.ac.uk/courses/](https://www.virustotal.com/gui/url/09832c4801db34538eab2fe8a87d0db2ffdf540124c7a76a2b0a7d05a879087e) *(Verdict: 0/95 malicious)*
  - [https://riverside.ac.uk/about/](https://www.virustotal.com/gui/url/d6227538470a1b3deb30189a17509ca785ec65e16f57c245e4c13ccaf617fb5f) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2022-11-28)*
  - [35.197.196.187](https://www.virustotal.com/gui/ip-address/35.197.196.187) *(Date: 2021-02-08)*
  - [195.195.210.3](https://www.virustotal.com/gui/ip-address/195.195.210.3) *(Date: 2019-11-27)*
  - [195.195.210.19](https://www.virustotal.com/gui/ip-address/195.195.210.19) *(Date: 2016-05-20)*
  - [195.195.210.29](https://www.virustotal.com/gui/ip-address/195.195.210.29) *(Date: 2016-01-06)*
  - [195.195.210.15](https://www.virustotal.com/gui/ip-address/195.195.210.15) *(Date: 2015-08-08)*
- **Subdomains**:
  - [unite.riverside.ac.uk](https://www.virustotal.com/gui/domain/unite.riverside.ac.uk)
  - [external.riverside.ac.uk](https://www.virustotal.com/gui/domain/external.riverside.ac.uk)
  - [courses.riverside.ac.uk](https://www.virustotal.com/gui/domain/courses.riverside.ac.uk)
  - [elearning.riverside.ac.uk](https://www.virustotal.com/gui/domain/elearning.riverside.ac.uk)
  - [learningat.riverside.ac.uk](https://www.virustotal.com/gui/domain/learningat.riverside.ac.uk)
  - [staffroom.riverside.ac.uk](https://www.virustotal.com/gui/domain/staffroom.riverside.ac.uk)
  - [student.riverside.ac.uk](https://www.virustotal.com/gui/domain/student.riverside.ac.uk)
  - [solar.riverside.ac.uk](https://www.virustotal.com/gui/domain/solar.riverside.ac.uk)
  - [www.riverside.ac.uk](https://www.virustotal.com/gui/domain/www.riverside.ac.uk)
  - [vacancies.riverside.ac.uk](https://www.virustotal.com/gui/domain/vacancies.riverside.ac.uk)
  - [documents.riverside.ac.uk](https://www.virustotal.com/gui/domain/documents.riverside.ac.uk)
  - [learner.riverside.ac.uk](https://www.virustotal.com/gui/domain/learner.riverside.ac.uk)
---
## Target (DOMAIN): [riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/riversidecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.riversidecollege.ac.uk/](https://www.virustotal.com/gui/url/c428687388db93de16eb0b45fed68493568205807538d508671a1ac464390f6a) *(Verdict: 0/92 malicious)*
  - [http://www.riversidecollege.ac.uk/](https://www.virustotal.com/gui/url/f5a14f86a5a55c54116381f527f1677740b92df368dd1715bdb5dc3495cd9c1b) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [Distance Learning courses.pdf (01f8beb916fc...)](https://www.virustotal.com/gui/file/01f8beb916fcb2d4218d7e47430b53457ba027808a5e02af6084aabe02013ca8) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2023-01-04)*
  - [35.246.40.152](https://www.virustotal.com/gui/ip-address/35.246.40.152) *(Date: 2021-07-27)*
  - [35.197.196.187](https://www.virustotal.com/gui/ip-address/35.197.196.187) *(Date: 2020-11-26)*
  - [195.195.210.3](https://www.virustotal.com/gui/ip-address/195.195.210.3) *(Date: 2019-09-26)*
  - [195.195.210.19](https://www.virustotal.com/gui/ip-address/195.195.210.19) *(Date: 2016-08-11)*
  - [195.195.210.15](https://www.virustotal.com/gui/ip-address/195.195.210.15) *(Date: 2015-08-07)*
- **Subdomains**:
  - [www3.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/www3.riversidecollege.ac.uk)
  - [test.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/test.riversidecollege.ac.uk)
  - [riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/riversidecollege.ac.uk)
  - [localhost.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/localhost.riversidecollege.ac.uk)
  - [survey.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/survey.riversidecollege.ac.uk)
  - [search.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/search.riversidecollege.ac.uk)
  - [ilp.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/ilp.riversidecollege.ac.uk)
  - [library.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/library.riversidecollege.ac.uk)
  - [create.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/create.riversidecollege.ac.uk)
  - [mbg-1.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/mbg-1.riversidecollege.ac.uk)
  - [legacy.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/legacy.riversidecollege.ac.uk)
  - [owa.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/owa.riversidecollege.ac.uk)
  - [autodiscover.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.riversidecollege.ac.uk)
  - [csu.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/csu.riversidecollege.ac.uk)
  - [register.riversidecollege.ac.uk](https://www.virustotal.com/gui/domain/register.riversidecollege.ac.uk)
---
## Target (DOMAIN): [riversidecollegehalton.ac.uk](https://www.virustotal.com/gui/domain/riversidecollegehalton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.riversidecollegehalton.ac.uk](https://www.virustotal.com/gui/domain/www.riversidecollegehalton.ac.uk)
---
## Target (DOMAIN): [widnesruncorn.ac.uk](https://www.virustotal.com/gui/domain/widnesruncorn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mail.widnesruncorn.ac.uk](https://www.virustotal.com/gui/domain/mail.widnesruncorn.ac.uk)
---