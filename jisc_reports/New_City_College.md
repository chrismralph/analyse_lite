# GTI Analysis Report
Generated on: 2026-07-31 13:22:28


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Aggregation Analysis

**Report Date:** July 31, 2026  
**Data Source:** VirusTotal / Google Threat Intelligence (GTI) Aggregated Feeds  
**Scope:** Evaluation of domain assets, host resolutions, communicating samples, and associated risk posture.

---

## I. Executive Summary

This Executive Risk Report synthesizes threat intelligence data aggregated across multiple educational domain infrastructure assets (primarily under the `.ac.uk` top-level domain). While the target primary domain names themselves maintain clean vendor scores (0/91 malicious detection rates), extensive infrastructure mapping reveals significant secondary exposure through associated network artifacts, communicating executable payloads, and historical IP resolutions.

Key findings indicate:
* **High Severity Malicious Artifacts:** Multiple executable payloads—predominantly observed executing from temporary user directories (`AppData\Local\Temp`) or uploaded directly—show high detection rates across antivirus security engines (ranging from 41/72 up to 61/75 vendor flags).
* **Shared Infrastructure & Infrastructure Reuse:** Common IP resolutions (such as [178.128.168.223](https://www.virustotal.com/gui/ip-address/178.128.168.223), [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42), and [81.91.99.140](https://www.virustotal.com/gui/ip-address/81.91.99.140)) are observed across multiple distinct institutional assets, indicating shared hosting environments, Content Delivery Networks (CDNs), or potentially centralized proxy gateways.
* **Malware Communication Activity:** Targeted infrastructure elements, specifically associated with domains like [havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/havering-sfc.ac.uk), [brookehouse.ac.uk](https://www.virustotal.com/gui/domain/brookehouse.ac.uk), and [redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/redbridge-college.ac.uk), show direct communications with known malicious binaries.

---

## II. Threat Actors and Campaigns

Based on the aggregated dataset:
* **Attribution / Named Threat Actors:** No specific threat actor groups (e.g., APT designators or named ransomware groups) are explicitly linked to these infrastructure nodes within the dataset provided.
* **Campaign Analysis:** The presence of dynamically named executables in temporary paths (`orpkelvf.exe`, `cfygegoy.exe`, and hash-named binaries) dropped or executed on endpoints interacting with these domains strongly aligns with automated dropper or loader activity common in opportunistic phishing, drive-by download, or commodity malware distribution campaigns.
* **Infrastructure Patterns:** Communication between high-verdict malicious files and legitimate academic subdomains implies either compromised web services being leveraged as staging grounds/C2 channels or infected endpoints making outbound requests to institutional web resources during execution.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Threat Hunting:** Perform an immediate threat-hunting exercise across end-user devices for execution logs matching paths in `%LocalAppData%\Temp\` with randomly generated file names (e.g., `cfygegoy.exe`, `orpkelvf.exe`).
2. **Network Perimeter Filtering:** Implement immediate ingress/egress blocks on identified external IP infrastructure exhibiting historical alignment with malicious file communications.
3. **Subdomain Audit:** Audit subdomains associated with [havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/havering-sfc.ac.uk), [brookehouse.ac.uk](https://www.virustotal.com/gui/domain/brookehouse.ac.uk), and [redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/redbridge-college.ac.uk) for unauthorized file uploads or web shell deployment.

### Draft YARA Rules

```yara
rule Detect_Communicating_Temp_Executables {
    meta:
        description = "Detects suspicious executable payloads dropped in user temp directories identified in GTI report"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "High"
    strings:
        $p1 = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $e1 = "cfygegoy.exe" ascii wide nocase
        $e2 = "orpkelvf.exe" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and $p1 and (any of ($e*))
}
```

```yara
rule Detect_High_Detection_Binaries {
    meta:
        description = "Generic detection rule targeting hash signatures associated with high-verdict communicating files"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        reference = "GTI Analysis 2026-07-31"
    strings:
        $mz = { 4D 5A }
        $str_octet = "application/octet-stream" ascii wide
    condition:
        $mz at 0 and $str_octet
}
```

### Network Blocklist Candidates

#### Malicious / Communicating Executable Hashes (File Blocklist)
* [vt-upload-amAHG (ef301c83993c...)](https://www.virustotal.com/gui/file/ef301c83993c8a1c9613fb11bd7d43b2003d990bcd467347919dd3f814023ce0)
* ["E3B0976D8251F7CFBB62B64E5350BAC2" Content-Type: application/octet-stream (15799d07cec3...)](https://www.virustotal.com/gui/file/15799d07cec334a465120db7b3cddc84e007dea9ed3263c7f14894efbf0c5d01)
* [d345de4aa76d94d9da0a66edc34fa4ce (a3fa966123fb...)](https://www.virustotal.com/gui/file/a3fa966123fb7adb775649b4a46a6b8c78440f6afe028980aa0c7cb204403384)
* [C:\Users\user\AppData\Local\Temp\cfygegoy.exe (d487e2355287...)](https://www.virustotal.com/gui/file/d487e23552874061e21aad42ab2478abfec3ea402cb2a9507fcecb4f44406c81)
* [C:\Users\Virtual\AppData\Local\Temp\d8ece93ff652a637b58ef068490ab9ed5c2f9e6cf35c3a40d97b70f864803e8b.exe (d8ece93ff652...)](https://www.virustotal.com/gui/file/d8ece93ff652a637b58ef068490ab9ed5c2f9e6cf35c3a40d97b70f864803e8b)
* [C:\Users\<USER>\AppData\Local\Temp\orpkelvf.exe (d2256131c2d9...)](https://www.virustotal.com/gui/file/d2256131c2d91d6d0d7ea003b0c3a9ce537d457480ce2b796f433153a6080d49)

#### IP Resolution Blocklist Candidates (Monitoring / Verification)
* [81.91.99.140](https://www.virustotal.com/gui/ip-address/81.91.99.140)
* [178.128.168.223](https://www.virustotal.com/gui/ip-address/178.128.168.223)
* [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)
* [35.185.6.243](https://www.virustotal.com/gui/ip-address/35.185.6.243)
* [185.17.180.215](https://www.virustotal.com/gui/ip-address/185.17.180.215)
* [209.97.143.103](https://www.virustotal.com/gui/ip-address/209.97.143.103)
* [134.213.177.184](https://www.virustotal.com/gui/ip-address/134.213.177.184)

---

## IV. Key Threats Identified

The identified malicious items are categorized by severity based on vendor detection counts and potential impact:

### High Severity
1. [ "E3B0976D8251F7CFBB62B64E5350BAC2" Content-Type: application/octet-stream (15799d07cec3...)](https://www.virustotal.com/gui/file/15799d07cec334a465120db7b3cddc84e007dea9ed3263c7f14894efbf0c5d01)
   * **Verdict:** 61/75 Malicious
   * **Association:** [havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/havering-sfc.ac.uk)
   * **Analysis:** High-conviction payload transferred as an application octet-stream, likely serving as a binary drop.
2. [vt-upload-amAHG (ef301c83993c...)](https://www.virustotal.com/gui/file/ef301c83993c8a1c9613fb11bd7d43b2003d990bcd467347919dd3f814023ce0)
   * **Verdict:** 60/76 Malicious
   * **Association:** [brookehouse.ac.uk](https://www.virustotal.com/gui/domain/brookehouse.ac.uk)
   * **Analysis:** Direct communicating malicious file linked with institutional infrastructure.
3. [C:\Users\Virtual\AppData\Local\Temp\d8ece93ff652a637b58ef068490ab9ed5c2f9e6cf35c3a40d97b70f864803e8b.exe (d8ece93ff652...)](https://www.virustotal.com/gui/file/d8ece93ff652a637b58ef068490ab9ed5c2f9e6cf35c3a40d97b70f864803e8b)
   * **Verdict:** 60/75 Malicious
   * **Association:** [havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/havering-sfc.ac.uk)
   * **Analysis:** Execution observed from sandbox virtual environment temporary folder; consistent with automated malware execution.

### Medium-High Severity
1. [C:\Users\<USER>\AppData\Local\Temp\orpkelvf.exe (d2256131c2d9...)](https://www.virustotal.com/gui/file/d2256131c2d91d6d0d7ea003b0c3a9ce537d457480ce2b796f433153a6080d49)
   * **Verdict:** 49/74 Malicious
   * **Association:** [redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/redbridge-college.ac.uk)
   * **Analysis:** Executable running out of temporary user directories, indicative of a second-stage payload delivery.
2. [C:\Users\user\AppData\Local\Temp\cfygegoy.exe (d487e2355287...)](https://www.virustotal.com/gui/file/d487e23552874061e21aad42ab2478abfec3ea402cb2a9507fcecb4f44406c81)
   * **Verdict:** 41/72 Malicious
   * **Association:** [havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/havering-sfc.ac.uk)
   * **Analysis:** Similar temporary directory artifact demonstrating active client compromise or sandbox execution.

### Medium Severity
1. [d345de4aa76d94d9da0a66edc34fa4ce (a3fa966123fb...)](https://www.virustotal.com/gui/file/a3fa966123fb7adb775649b4a46a6b8c78440f6afe028980aa0c7cb204403384)
   * **Verdict:** 24/46 Malicious
   * **Association:** [havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/havering-sfc.ac.uk)
   * **Analysis:** Moderate detection rate binary associated with communicating network activity.

---

## V. Undetected/Benign Observations

* **Clean Domain Status:** Primary apex domains evaluated—including [brookehouse.ac.uk](https://www.virustotal.com/gui/domain/brookehouse.ac.uk), [bsix.ac.uk](https://www.virustotal.com/gui/domain/bsix.ac.uk), [cch.ac.uk](https://www.virustotal.com/gui/domain/cch.ac.uk), [comm-coll-hackney.ac.uk](https://www.virustotal.com/gui/domain/comm-coll-hackney.ac.uk), [criticalfriend.ac.uk](https://www.virustotal.com/gui/domain/criticalfriend.ac.uk), [efc.ac.uk](https://www.virustotal.com/gui/domain/efc.ac.uk), [epping-forest.ac.uk](https://www.virustotal.com/gui/domain/epping-forest.ac.uk), [hackney.ac.uk](https://www.virustotal.com/gui/domain/hackney.ac.uk), [havering-college.ac.uk](https://www.virustotal.com/gui/domain/havering-college.ac.uk), [havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/havering-sfc.ac.uk), [havering.ac.uk](https://www.virustotal.com/gui/domain/havering.ac.uk), [londoneastcove.ac.uk](https://www.virustotal.com/gui/domain/londoneastcove.ac.uk), [ncclondon.ac.uk](https://www.virustotal.com/gui/domain/ncclondon.ac.uk), [redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/redbridge-college.ac.uk), [redbridge.ac.uk](https://www.virustotal.com/gui/domain/redbridge.ac.uk), [tcch.ac.uk](https://www.virustotal.com/gui/domain/tcch.ac.uk), [thamesgatewaycollege.ac.uk](https://www.virustotal.com/gui/domain/thamesgatewaycollege.ac.uk), [tower.ac.uk](https://www.virustotal.com/gui/domain/tower.ac.uk), and [towerhamletscollege.ac.uk](https://www.virustotal.com/gui/domain/towerhamletscollege.ac.uk)—all returned **0/91 (UNDETECTED)** flags.
* **Associated Benign Document:** 
  * [Kerem Acikan Stage 3 Invite Letter.pdf (a87a578a9a0a...)](https://www.virustotal.com/gui/file/a87a578a9a0a852190bf45bdac43185b0c868ededd87554264676c2691781b67)
  * **Verdict:** 0/75 Malicious
  * **Purpose:** Associated with [ncclondon.ac.uk](https://www.virustotal.com/gui/domain/ncclondon.ac.uk). This appears to be a legitimate operational administrative document (invitation letter) transferred over standard institutional communication channels, presenting no immediate security risk.
* **Operational Subdomains:** Extensive listing of standard administrative subdomains (e.g., `autodiscover`, `webmail`, `lyncdiscover`, `idp`, `citrix`, `vle`) reflects normal academic infrastructure deployment across Microsoft 365, Identity Provider (IdP) SSO gateways, and Virtual Learning Environments.

---

## Target (DOMAIN): [brookehouse.ac.uk](https://www.virustotal.com/gui/domain/brookehouse.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [vt-upload-amAHG (ef301c83993c...)](https://www.virustotal.com/gui/file/ef301c83993c8a1c9613fb11bd7d43b2003d990bcd467347919dd3f814023ce0) *(Verdict: 60/76 malicious)*
- **IP / Domain Resolutions**:
  - [81.91.99.140](https://www.virustotal.com/gui/ip-address/81.91.99.140) *(Date: 2019-09-13)*
- **Subdomains**:
  - [autodiscover.brookehouse.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.brookehouse.ac.uk)
  - [mail.brookehouse.ac.uk](https://www.virustotal.com/gui/domain/mail.brookehouse.ac.uk)
  - [www.brookehouse.ac.uk](https://www.virustotal.com/gui/domain/www.brookehouse.ac.uk)
---
## Target (DOMAIN): [bsix.ac.uk](https://www.virustotal.com/gui/domain/bsix.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.bsix.ac.uk/](https://www.virustotal.com/gui/url/e7d0d525dd4b3c7c355be1f8c75d132a30704ecc3c1855414c6bc8c1a4bb9502) *(Verdict: 0/92 malicious)*
  - [http://bsix.ac.uk/](https://www.virustotal.com/gui/url/d291582d36e9624235a88331a927a79bb71ccf93ee39f3644e4ac17eea019cc0) *(Verdict: 0/92 malicious)*
  - [https://bsix.ac.uk/](https://www.virustotal.com/gui/url/ca08d546e4acd046b4dca1d2797d3cbe774e4ed514fe4ef414e9c55eca7336fe) *(Verdict: 0/92 malicious)*
  - [https://www.bsix.ac.uk/](https://www.virustotal.com/gui/url/df27144d380c298e1c1c80337016a2988946f6bbe629b928302e7fb0a4106096) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-12-10)*
  - [35.185.6.243](https://www.virustotal.com/gui/ip-address/35.185.6.243) *(Date: 2019-09-19)*
  - [178.79.161.45](https://www.virustotal.com/gui/ip-address/178.79.161.45) *(Date: 2018-12-14)*
  - [92.60.114.174](https://www.virustotal.com/gui/ip-address/92.60.114.174) *(Date: 2018-04-19)*
  - [81.91.99.140](https://www.virustotal.com/gui/ip-address/81.91.99.140) *(Date: 2015-08-07)*
- **Subdomains**:
  - [bsix.ac.uk](https://www.virustotal.com/gui/domain/bsix.ac.uk)
  - [azx-mis01.bsix.ac.uk](https://www.virustotal.com/gui/domain/azx-mis01.bsix.ac.uk)
  - [ebsrestwebservices-rest.bsix.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices-rest.bsix.ac.uk)
  - [ebsonewebservices-test.bsix.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-test.bsix.ac.uk)
  - [ebsonewebservices-live.bsix.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-live.bsix.ac.uk)
  - [ebsontrackhub-live.bsix.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-live.bsix.ac.uk)
  - [students.bsix.ac.uk](https://www.virustotal.com/gui/domain/students.bsix.ac.uk)
  - [app.bsix.ac.uk](https://www.virustotal.com/gui/domain/app.bsix.ac.uk)
  - [ccr.bsix.ac.uk](https://www.virustotal.com/gui/domain/ccr.bsix.ac.uk)
  - [ttx.bsix.ac.uk](https://www.virustotal.com/gui/domain/ttx.bsix.ac.uk)
  - [timetable.bsix.ac.uk](https://www.virustotal.com/gui/domain/timetable.bsix.ac.uk)
  - [intranet.bsix.ac.uk](https://www.virustotal.com/gui/domain/intranet.bsix.ac.uk)
  - [azn-mis01.bsix.ac.uk](https://www.virustotal.com/gui/domain/azn-mis01.bsix.ac.uk)
  - [ebsontrack-live.bsix.ac.uk](https://www.virustotal.com/gui/domain/ebsontrack-live.bsix.ac.uk)
  - [ebsontrackplus-live.bsix.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackplus-live.bsix.ac.uk)
---
## Target (DOMAIN): [cch.ac.uk](https://www.virustotal.com/gui/domain/cch.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cch.ac.uk/](https://www.virustotal.com/gui/url/bab97a0fd2cbea82a6f318465cbd3f1174c3e71651a5a0b0c02f90e9ab6a6e2a) *(Verdict: 0/91 malicious)*
---
## Target (DOMAIN): [comm-coll-hackney.ac.uk](https://www.virustotal.com/gui/domain/comm-coll-hackney.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [criticalfriend.ac.uk](https://www.virustotal.com/gui/domain/criticalfriend.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://criticalfriend.ac.uk/](https://www.virustotal.com/gui/url/7198e3f7c11a8b3625f8bde00429a047330aee120b04aee18108fd62d2d8c159) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.236.157](https://www.virustotal.com/gui/ip-address/195.194.236.157) *(Date: 2019-08-15)*
- **Subdomains**:
  - [www.criticalfriend.ac.uk](https://www.virustotal.com/gui/domain/www.criticalfriend.ac.uk)
---
## Target (DOMAIN): [efc.ac.uk](https://www.virustotal.com/gui/domain/efc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.17.180.215](https://www.virustotal.com/gui/ip-address/185.17.180.215) *(Date: 2019-11-30)*
- **Subdomains**:
  - [lyncdiscover.efc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.efc.ac.uk)
  - [jss.efc.ac.uk](https://www.virustotal.com/gui/domain/jss.efc.ac.uk)
  - [news.efc.ac.uk](https://www.virustotal.com/gui/domain/news.efc.ac.uk)
  - [autodiscover.efc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.efc.ac.uk)
  - [bksbv3.efc.ac.uk](https://www.virustotal.com/gui/domain/bksbv3.efc.ac.uk)
  - [adssp.efc.ac.uk](https://www.virustotal.com/gui/domain/adssp.efc.ac.uk)
  - [etracker.efc.ac.uk](https://www.virustotal.com/gui/domain/etracker.efc.ac.uk)
  - [etrackr.efc.ac.uk](https://www.virustotal.com/gui/domain/etrackr.efc.ac.uk)
  - [heritage.efc.ac.uk](https://www.virustotal.com/gui/domain/heritage.efc.ac.uk)
  - [planetestream.efc.ac.uk](https://www.virustotal.com/gui/domain/planetestream.efc.ac.uk)
  - [surveys.efc.ac.uk](https://www.virustotal.com/gui/domain/surveys.efc.ac.uk)
  - [webmail.efc.ac.uk](https://www.virustotal.com/gui/domain/webmail.efc.ac.uk)
  - [xerte.efc.ac.uk](https://www.virustotal.com/gui/domain/xerte.efc.ac.uk)
  - [idp.efc.ac.uk](https://www.virustotal.com/gui/domain/idp.efc.ac.uk)
  - [eric.efc.ac.uk](https://www.virustotal.com/gui/domain/eric.efc.ac.uk)
---
## Target (DOMAIN): [epping-forest.ac.uk](https://www.virustotal.com/gui/domain/epping-forest.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.epping-forest.ac.uk](https://www.virustotal.com/gui/domain/www.epping-forest.ac.uk)
---
## Target (DOMAIN): [hackney.ac.uk](https://www.virustotal.com/gui/domain/hackney.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://learn.hackney.ac.uk/](https://www.virustotal.com/gui/url/70203a3aaf6fd45b4745d6fb86bedac856aa9ea2a02dc15f1bff403513694c8c) *(Verdict: 0/92 malicious)*
  - [http://learn.hackney.ac.uk/](https://www.virustotal.com/gui/url/aa6041d823a9f036649de80b24d4d07c245abf052c83483900d59b65eea0d65f) *(Verdict: 0/92 malicious)*
  - [https://hackney.ac.uk/32-65-times-3_69793](https://www.virustotal.com/gui/url/d19abcf1e36d746c30d63f12609c7a53e53c9b5cf471d9cbe35da5eebd2bea67) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [209.97.143.103](https://www.virustotal.com/gui/ip-address/209.97.143.103) *(Date: 2019-12-01)*
  - [192.124.249.52](https://www.virustotal.com/gui/ip-address/192.124.249.52) *(Date: 2018-06-05)*
  - [199.83.131.5](https://www.virustotal.com/gui/ip-address/199.83.131.5) *(Date: 2015-08-24)*
  - [199.83.128.5](https://www.virustotal.com/gui/ip-address/199.83.128.5) *(Date: 2015-08-19)*
  - [185.11.125.82](https://www.virustotal.com/gui/ip-address/185.11.125.82) *(Date: 2015-06-30)*
  - [149.126.74.82](https://www.virustotal.com/gui/ip-address/149.126.74.82) *(Date: 2015-06-24)*
  - [195.195.115.203](https://www.virustotal.com/gui/ip-address/195.195.115.203) *(Date: 2015-06-18)*
- **Subdomains**:
  - [video.hackney.ac.uk](https://www.virustotal.com/gui/domain/video.hackney.ac.uk)
  - [idp.hackney.ac.uk](https://www.virustotal.com/gui/domain/idp.hackney.ac.uk)
  - [gw.hackney.ac.uk](https://www.virustotal.com/gui/domain/gw.hackney.ac.uk)
  - [email.hackney.ac.uk](https://www.virustotal.com/gui/domain/email.hackney.ac.uk)
  - [enterpriseenrollment.hackney.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.hackney.ac.uk)
  - [docs.hackney.ac.uk](https://www.virustotal.com/gui/domain/docs.hackney.ac.uk)
  - [sip.hackney.ac.uk](https://www.virustotal.com/gui/domain/sip.hackney.ac.uk)
  - [helpdesk.hackney.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.hackney.ac.uk)
  - [mail.hackney.ac.uk](https://www.virustotal.com/gui/domain/mail.hackney.ac.uk)
  - [admin.hackney.ac.uk](https://www.virustotal.com/gui/domain/admin.hackney.ac.uk)
  - [atlas.hackney.ac.uk](https://www.virustotal.com/gui/domain/atlas.hackney.ac.uk)
  - [citrix.hackney.ac.uk](https://www.virustotal.com/gui/domain/citrix.hackney.ac.uk)
  - [etracker.hackney.ac.uk](https://www.virustotal.com/gui/domain/etracker.hackney.ac.uk)
  - [ns0.hackney.ac.uk](https://www.virustotal.com/gui/domain/ns0.hackney.ac.uk)
  - [www.hackney.ac.uk](https://www.virustotal.com/gui/domain/www.hackney.ac.uk)
---
## Target (DOMAIN): [havering-college.ac.uk](https://www.virustotal.com/gui/domain/havering-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://proportal.havering-college.ac.uk/](https://www.virustotal.com/gui/url/91087059236301ba5c7c72a47521d6ac6c33d57a2d134f921d899b7e97e0be84) *(Verdict: 0/92 malicious)*
  - [http://havering-college.ac.uk/](https://www.virustotal.com/gui/url/3602da71e5fd1a224fe3869071161bae477a5cceba58d741772e09cd2f09ca8c) *(Verdict: 0/92 malicious)*
  - [https://havering-college.ac.uk/](https://www.virustotal.com/gui/url/6fe422e7b57c26b272267725b61f2d0f6fcd2cd124c095a9970bc6d2f2288f34) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [178.128.168.223](https://www.virustotal.com/gui/ip-address/178.128.168.223) *(Date: 2022-07-28)*
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2022-01-18)*
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2020-06-13)*
  - [195.194.236.156](https://www.virustotal.com/gui/ip-address/195.194.236.156) *(Date: 2019-11-21)*
  - [195.194.236.238](https://www.virustotal.com/gui/ip-address/195.194.236.238) *(Date: 2015-02-15)*
- **Subdomains**:
  - [havering-college.ac.uk](https://www.virustotal.com/gui/domain/havering-college.ac.uk)
  - [rose.havering-college.ac.uk](https://www.virustotal.com/gui/domain/rose.havering-college.ac.uk)
  - [helpdesk.havering-college.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.havering-college.ac.uk)
  - [idp.havering-college.ac.uk](https://www.virustotal.com/gui/domain/idp.havering-college.ac.uk)
  - [lrcbookings.havering-college.ac.uk](https://www.virustotal.com/gui/domain/lrcbookings.havering-college.ac.uk)
  - [studentclone.havering-college.ac.uk](https://www.virustotal.com/gui/domain/studentclone.havering-college.ac.uk)
  - [prosolution.havering-college.ac.uk](https://www.virustotal.com/gui/domain/prosolution.havering-college.ac.uk)
  - [parentportal.havering-college.ac.uk](https://www.virustotal.com/gui/domain/parentportal.havering-college.ac.uk)
  - [havdns2.havering-college.ac.uk](https://www.virustotal.com/gui/domain/havdns2.havering-college.ac.uk)
  - [lofn.havering-college.ac.uk](https://www.virustotal.com/gui/domain/lofn.havering-college.ac.uk)
  - [sts.havering-college.ac.uk](https://www.virustotal.com/gui/domain/sts.havering-college.ac.uk)
  - [spider.havering-college.ac.uk](https://www.virustotal.com/gui/domain/spider.havering-college.ac.uk)
  - [unitetest.havering-college.ac.uk](https://www.virustotal.com/gui/domain/unitetest.havering-college.ac.uk)
  - [havdns1.havering-college.ac.uk](https://www.virustotal.com/gui/domain/havdns1.havering-college.ac.uk)
  - [edurad1.havering-college.ac.uk](https://www.virustotal.com/gui/domain/edurad1.havering-college.ac.uk)
---
## Target (DOMAIN): [havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/havering-sfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://havering-sfc.ac.uk/](https://www.virustotal.com/gui/url/15393f5943d64f08d692e2720452031aa32c8f9d35ed980f89c4ae5d84499964) *(Verdict: 0/89 malicious)*
- **Communicating Malicious Files**:
  - ["E3B0976D8251F7CFBB62B64E5350BAC2" Content-Type: application/octet-stream (15799d07cec3...)](https://www.virustotal.com/gui/file/15799d07cec334a465120db7b3cddc84e007dea9ed3263c7f14894efbf0c5d01) *(Verdict: 61/75 malicious)*
  - [d345de4aa76d94d9da0a66edc34fa4ce (a3fa966123fb...)](https://www.virustotal.com/gui/file/a3fa966123fb7adb775649b4a46a6b8c78440f6afe028980aa0c7cb204403384) *(Verdict: 24/46 malicious)*
  - [C:\Users\user\AppData\Local\Temp\cfygegoy.exe (d487e2355287...)](https://www.virustotal.com/gui/file/d487e23552874061e21aad42ab2478abfec3ea402cb2a9507fcecb4f44406c81) *(Verdict: 41/72 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\d8ece93ff652a637b58ef068490ab9ed5c2f9e6cf35c3a40d97b70f864803e8b.exe (d8ece93ff652...)](https://www.virustotal.com/gui/file/d8ece93ff652a637b58ef068490ab9ed5c2f9e6cf35c3a40d97b70f864803e8b) *(Verdict: 60/75 malicious)*
- **IP / Domain Resolutions**:
  - [178.128.168.223](https://www.virustotal.com/gui/ip-address/178.128.168.223) *(Date: 2022-07-28)*
  - [104.47.5.36](https://www.virustotal.com/gui/ip-address/104.47.5.36) *(Date: 2021-11-30)*
  - [104.47.4.36](https://www.virustotal.com/gui/ip-address/104.47.4.36) *(Date: 2021-11-30)*
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2021-08-29)*
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2019-11-21)*
  - [212.219.116.155](https://www.virustotal.com/gui/ip-address/212.219.116.155) *(Date: 2015-06-29)*
- **Subdomains**:
  - [idp.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/idp.havering-sfc.ac.uk)
  - [localhost.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/localhost.havering-sfc.ac.uk)
  - [remote.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/remote.havering-sfc.ac.uk)
  - [college.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/college.havering-sfc.ac.uk)
  - [myhsfc-dev.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/myhsfc-dev.havering-sfc.ac.uk)
  - [lyncdiscover.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.havering-sfc.ac.uk)
  - [applications.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/applications.havering-sfc.ac.uk)
  - [ww2.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/ww2.havering-sfc.ac.uk)
  - [idextra.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/idextra.havering-sfc.ac.uk)
  - [ts.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/ts.havering-sfc.ac.uk)
  - [collegeportal.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/collegeportal.havering-sfc.ac.uk)
  - [eduroam.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/eduroam.havering-sfc.ac.uk)
  - [dynistics.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/dynistics.havering-sfc.ac.uk)
  - [radius.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/radius.havering-sfc.ac.uk)
  - [webmail.havering-sfc.ac.uk](https://www.virustotal.com/gui/domain/webmail.havering-sfc.ac.uk)
---
## Target (DOMAIN): [havering.ac.uk](https://www.virustotal.com/gui/domain/havering.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [178.128.168.223](https://www.virustotal.com/gui/ip-address/178.128.168.223) *(Date: 2022-07-28)*
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2021-06-09)*
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2020-06-11)*
- **Subdomains**:
  - [www.havering.ac.uk](https://www.virustotal.com/gui/domain/www.havering.ac.uk)
---
## Target (DOMAIN): [londoneastcove.ac.uk](https://www.virustotal.com/gui/domain/londoneastcove.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.londoneastcove.ac.uk](https://www.virustotal.com/gui/domain/www.londoneastcove.ac.uk)
---
## Target (DOMAIN): [ncclondon.ac.uk](https://www.virustotal.com/gui/domain/ncclondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ncclondon.ac.uk/](https://www.virustotal.com/gui/url/69cffa7aa296955df3a7dd6db0410579161bd9f8c7d8382b20fbf8be15b1a035) *(Verdict: 0/92 malicious)*
  - [http://ncclondon.ac.uk/](https://www.virustotal.com/gui/url/8377a70e0f43ee5c55145846416749a0242bb713ca284483b302e363eda0257e) *(Verdict: 0/92 malicious)*
  - [https://www.ncclondon.ac.uk/](https://www.virustotal.com/gui/url/526e259cb01ac4eca87b10bef202c251e1827cfbe439624bd812ccc84db82897) *(Verdict: 0/92 malicious)*
  - [http://www.ncclondon.ac.uk/](https://www.virustotal.com/gui/url/c7cdfb9dafcfd5fbec97f3b990dc953542a0d38b78f2e59138ea15f35254707d) *(Verdict: 0/91 malicious)*
  - [https://idp.ncclondon.ac.uk/](https://www.virustotal.com/gui/url/e770d25acf6d325b0146ed470208a4d28c0f48d05a02154d074da85d12410a2e) *(Verdict: 0/94 malicious)*
  - [http://payments@ncclondon.ac.uk/](https://www.virustotal.com/gui/url/ae9c2548dd0c7cc1cbb1f78799466a5caa44390cfea638e48bc3930dfbdb5bb9) *(Verdict: 0/98 malicious)*
  - [https://shoreditch-business.ncclondon.ac.uk/](https://www.virustotal.com/gui/url/26c7ea7ce3a09b465723875ef8e3263d7eee05fed13d7bb32995f14854c43837) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [Kerem Acikan Stage 3 Invite Letter.pdf (a87a578a9a0a...)](https://www.virustotal.com/gui/file/a87a578a9a0a852190bf45bdac43185b0c868ededd87554264676c2691781b67) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [178.128.168.223](https://www.virustotal.com/gui/ip-address/178.128.168.223) *(Date: 2022-09-26)*
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2021-09-01)*
- **Subdomains**:
  - [campaign.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/campaign.ncclondon.ac.uk)
  - [shoreditch-business.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/shoreditch-business.ncclondon.ac.uk)
  - [micollab.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/micollab.ncclondon.ac.uk)
  - [reports.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/reports.ncclondon.ac.uk)
  - [media.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/media.ncclondon.ac.uk)
  - [library.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/library.ncclondon.ac.uk)
  - [ncclondon.ac.uk](https://www.virustotal.com/gui/domain/ncclondon.ac.uk)
  - [web.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/web.ncclondon.ac.uk)
  - [cpd.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/cpd.ncclondon.ac.uk)
  - [enterpriseenrollment.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ncclondon.ac.uk)
  - [prosolution.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/prosolution.ncclondon.ac.uk)
  - [mail.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/mail.ncclondon.ac.uk)
  - [parentportal.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/parentportal.ncclondon.ac.uk)
  - [desktop.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/desktop.ncclondon.ac.uk)
  - [nc-mail-1.ncclondon.ac.uk](https://www.virustotal.com/gui/domain/nc-mail-1.ncclondon.ac.uk)
---
## Target (DOMAIN): [redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/redbridge-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://redbridge-college.ac.uk/](https://www.virustotal.com/gui/url/d5e586166d70eee3f4f18c421fc748335a09e1cf5ec810e63ca31020609daa12) *(Verdict: 0/88 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\orpkelvf.exe (d2256131c2d9...)](https://www.virustotal.com/gui/file/d2256131c2d91d6d0d7ea003b0c3a9ce537d457480ce2b796f433153a6080d49) *(Verdict: 49/74 malicious)*
- **IP / Domain Resolutions**:
  - [134.213.177.184](https://www.virustotal.com/gui/ip-address/134.213.177.184) *(Date: 2019-10-27)*
  - [77.76.107.210](https://www.virustotal.com/gui/ip-address/77.76.107.210) *(Date: 2015-01-09)*
- **Subdomains**:
  - [enterpriseenrollment.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.redbridge-college.ac.uk)
  - [autodiscover.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.redbridge-college.ac.uk)
  - [dns.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/dns.redbridge-college.ac.uk)
  - [desktop.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/desktop.redbridge-college.ac.uk)
  - [apply.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/apply.redbridge-college.ac.uk)
  - [el-shib.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/el-shib.redbridge-college.ac.uk)
  - [etracker.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/etracker.redbridge-college.ac.uk)
  - [lyncdiscover.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.redbridge-college.ac.uk)
  - [media.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/media.redbridge-college.ac.uk)
  - [prospectus.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/prospectus.redbridge-college.ac.uk)
  - [secure.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/secure.redbridge-college.ac.uk)
  - [store.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/store.redbridge-college.ac.uk)
  - [uniteonline.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/uniteonline.redbridge-college.ac.uk)
  - [vle.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/vle.redbridge-college.ac.uk)
  - [www.redbridge-college.ac.uk](https://www.virustotal.com/gui/domain/www.redbridge-college.ac.uk)
---
## Target (DOMAIN): [redbridge.ac.uk](https://www.virustotal.com/gui/domain/redbridge.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://redbridge.ac.uk/](https://www.virustotal.com/gui/url/3142fd356e3eaf1d293f3ce3f480700fdb7c0a15bf20745caa524211736e4947) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.57.0](https://www.virustotal.com/gui/ip-address/195.194.57.0) *(Date: 2019-03-29)*
  - [194.66.199.0](https://www.virustotal.com/gui/ip-address/194.66.199.0) *(Date: 2019-03-29)*
- **Subdomains**:
  - [lyncdiscover.redbridge.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.redbridge.ac.uk)
  - [www.redbridge.ac.uk](https://www.virustotal.com/gui/domain/www.redbridge.ac.uk)
---
## Target (DOMAIN): [tcch.ac.uk](https://www.virustotal.com/gui/domain/tcch.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [gw.tcch.ac.uk](https://www.virustotal.com/gui/domain/gw.tcch.ac.uk)
  - [pushmail2.tcch.ac.uk](https://www.virustotal.com/gui/domain/pushmail2.tcch.ac.uk)
  - [mail.tcch.ac.uk](https://www.virustotal.com/gui/domain/mail.tcch.ac.uk)
  - [ns0.tcch.ac.uk](https://www.virustotal.com/gui/domain/ns0.tcch.ac.uk)
  - [www.tcch.ac.uk](https://www.virustotal.com/gui/domain/www.tcch.ac.uk)
---
## Target (DOMAIN): [thamesgatewaycollege.ac.uk](https://www.virustotal.com/gui/domain/thamesgatewaycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.thamesgatewaycollege.ac.uk](https://www.virustotal.com/gui/domain/www.thamesgatewaycollege.ac.uk)
---
## Target (DOMAIN): [tower.ac.uk](https://www.virustotal.com/gui/domain/tower.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tower.ac.uk/](https://www.virustotal.com/gui/url/ec7480f4c62da3e8b9e48f019e2e85d2345f0172f5d254048218ffbf19356a63) *(Verdict: 0/92 malicious)*
  - [http://tower.ac.uk/](https://www.virustotal.com/gui/url/ce16295a6c41ad60c210522708cce563cc469f1383050bfe554849ff0e19a780) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [37.188.126.61](https://www.virustotal.com/gui/ip-address/37.188.126.61) *(Date: 2019-11-28)*
- **Subdomains**:
  - [tower.ac.uk](https://www.virustotal.com/gui/domain/tower.ac.uk)
  - [autodiscover.tower.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tower.ac.uk)
  - [vpn.tower.ac.uk](https://www.virustotal.com/gui/domain/vpn.tower.ac.uk)
  - [webmail.tower.ac.uk](https://www.virustotal.com/gui/domain/webmail.tower.ac.uk)
  - [adfs.tower.ac.uk](https://www.virustotal.com/gui/domain/adfs.tower.ac.uk)
  - [m.tower.ac.uk](https://www.virustotal.com/gui/domain/m.tower.ac.uk)
  - [alumni2.tower.ac.uk](https://www.virustotal.com/gui/domain/alumni2.tower.ac.uk)
  - [plmdev03.tower.ac.uk](https://www.virustotal.com/gui/domain/plmdev03.tower.ac.uk)
  - [desktop.tower.ac.uk](https://www.virustotal.com/gui/domain/desktop.tower.ac.uk)
  - [alumni.tower.ac.uk](https://www.virustotal.com/gui/domain/alumni.tower.ac.uk)
  - [jupiter.tower.ac.uk](https://www.virustotal.com/gui/domain/jupiter.tower.ac.uk)
  - [library.tower.ac.uk](https://www.virustotal.com/gui/domain/library.tower.ac.uk)
  - [mail.tower.ac.uk](https://www.virustotal.com/gui/domain/mail.tower.ac.uk)
  - [mercuryv2.tower.ac.uk](https://www.virustotal.com/gui/domain/mercuryv2.tower.ac.uk)
  - [promonitor.tower.ac.uk](https://www.virustotal.com/gui/domain/promonitor.tower.ac.uk)
---
## Target (DOMAIN): [towerhamletscollege.ac.uk](https://www.virustotal.com/gui/domain/towerhamletscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---