# GTI Analysis Report
Generated on: 2026-07-31 13:31:39


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date:** July 31, 2026  
**Scope:** Infrastructure & Asset Evaluation for Domain Targets [rncm.ac.uk](https://www.virustotal.com/gui/domain/rncm.ac.uk) and [ukclt.ac.uk](https://www.virustotal.com/gui/domain/ukclt.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on two UK academic domain infrastructures: [rncm.ac.uk](https://www.virustotal.com/gui/domain/rncm.ac.uk) (Royal Northern College of Music) and [ukclt.ac.uk](https://www.virustotal.com/gui/domain/ukclt.ac.uk). Aggregate telemetry from VirusTotal and Global Threat Intelligence (GTI) sources indicates that both root domain targets present a overall verdict of **UNDETECTED** with a severity rating of **NONE** (0/91 security vendors flagging the primary domains).

However, granular inspection of communicating infrastructure, subdomains, and historical IP resolutions reveals notable exposure vectors. Specifically:
1. A peripheral URL endpoint, [http://studentportal.rncm.ac.uk/](https://www.virustotal.com/gui/url/52e9d8719c98d030ef68d8cdad29aadb0d50d8cd8c1e8859632564afef641a81), triggered a suspicious/malicious vendor alert (1/91 security vendors).
2. Multiple unencrypted HTTP endpoints exist across the [rncm.ac.uk](https://www.virustotal.com/gui/domain/rncm.ac.uk) ecosystem (e.g., [http://intranet.rncm.ac.uk/](https://www.virustotal.com/gui/url/d7d65add45c224a02e4248f517034cf38b05cbdcf750fa156db92ff7530503c1)), exposing credential authentication flows to potential man-in-the-middle (MitM) or eavesdropping attacks.
3. Exposed subdomains including development and staging assets—such as [staging.rncm.ac.uk](https://www.virustotal.com/gui/domain/staging.rncm.ac.uk), [webapiadmissionslive.rncm.ac.uk](https://www.virustotal.com/gui/domain/webapiadmissionslive.rncm.ac.uk), and [print-external.rncm.ac.uk](https://www.virustotal.com/gui/domain/print-external.rncm.ac.uk)—expand the organization's attack surface.

The organizational risk posture remains **LOW to MODERATE**, driven primarily by sub-optimal protocol configuration and potential low-level flag noise rather than active, high-severity malware compromises.

---

## II. Threat Actors and Campaigns

Based on current GTI telemetry, **no specific Advanced Persistent Threat (APT) groups, threat actor entities, or named malicious campaigns** have been directly linked to [rncm.ac.uk](https://www.virustotal.com/gui/domain/rncm.ac.uk) or [ukclt.ac.uk](https://www.virustotal.com/gui/domain/ukclt.ac.uk).

### Contextual Threat Analysis
Although explicit threat actor attribution is absent in the available dataset, higher education environments remain high-value targets for generic threat vectors, including:
* **Credential Harvesting Campaigns:** Adversaries frequently target student and staff identity provider portals (e.g., [idp.rncm.ac.uk](https://www.virustotal.com/gui/domain/idp.rncm.ac.uk), [myportal.rncm.ac.uk](https://www.virustotal.com/gui/domain/myportal.rncm.ac.uk), and [studentportal.rncm.ac.uk](https://www.virustotal.com/gui/domain/studentportal.rncm.ac.uk)) via spear-phishing to gain initial access to academic networks.
* **Unencrypted Session Hijacking:** The exposure of unencrypted endpoints like [http://studentportal.rncm.ac.uk/](https://www.virustotal.com/gui/url/52e9d8719c98d030ef68d8cdad29aadb0d50d8cd8c1e8859632564afef641a81) allows opportunistic adversaries operating on local networks to intercept session tokens or plain-text credentials.
* **Staging Server Exploitation:** Pre-production infrastructure such as [staging.rncm.ac.uk](https://www.virustotal.com/gui/domain/staging.rncm.ac.uk) often lacks the robust monitoring and patching applied to main production assets, making it an attractive target for initial access brokers.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Mandatory HTTPS Enforcement & HSTS:** Enforce strict HTTP Strict Transport Security (HSTS) across all endpoints. Instantly redirect unencrypted traffic from [http://studentportal.rncm.ac.uk/](https://www.virustotal.com/gui/url/52e9d8719c98d030ef68d8cdad29aadb0d50d8cd8c1e8859632564afef641a81) and [http://intranet.rncm.ac.uk/](https://www.virustotal.com/gui/url/d7d65add45c224a02e4248f517034cf38b05cbdcf750fa156db92ff7530503c1) to their respective secure HTTPS versions.
2. **Subdomain Hardening & Attack Surface Reduction:** Decommission or restrict IP access to sensitive non-public subdomains such as [staging.rncm.ac.uk](https://www.virustotal.com/gui/domain/staging.rncm.ac.uk), [print-external.rncm.ac.uk](https://www.virustotal.com/gui/domain/print-external.rncm.ac.uk), and internal management gateways like [managementadv.rncm.ac.uk](https://www.virustotal.com/gui/domain/managementadv.rncm.ac.uk).
3. **Identity & Authentication Protection:** Ensure Multi-Factor Authentication (MFA) is strictly mandated across authentication portals [idp.rncm.ac.uk](https://www.virustotal.com/gui/domain/idp.rncm.ac.uk), [applicants.rncm.ac.uk](https://www.virustotal.com/gui/domain/applicants.rncm.ac.uk), and [myportal.rncm.ac.uk](https://www.virustotal.com/gui/domain/myportal.rncm.ac.uk).

### Draft YARA Rule
The following YARA rule is designed to inspect web server logs or network stream captures for unencrypted login requests targeting the identified portal infrastructure.

```yara
rule Suspicious_Unencrypted_Academic_Portal_Traffic {
    meta:
        description = "Detects unencrypted HTTP login requests or credential submissions to student portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low-Medium"
    strings:
        $host = "studentportal.rncm.ac.uk" ascii wide
        $http_proto = "HTTP/1." ascii wide
        $field1 = "POST" ascii wide
        $field2 = "user" ascii wide nocase
        $field3 = "pass" ascii wide nocase
    condition:
        $host and $http_proto and $field1 and ($field2 or $field3)
}
```

### Network Blocklist / Monitoring Candidates
The following network indicators should be added to Security Information and Event Management (SIEM) surveillance or edge inspection rules:

* **Flagged / Low-Trust Endpoint:**
  * [http://studentportal.rncm.ac.uk/](https://www.virustotal.com/gui/url/52e9d8719c98d030ef68d8cdad29aadb0d50d8cd8c1e8859632564afef641a81) (URL Hash: 52e9d8719c98d030ef68d8cdad29aadb0d50d8cd8c1e8859632564afef641a81)
* **Associated Historical Infrastructure IPs for Auditing:**
  * [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21)
  * [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20)
  * [178.238.133.88](https://www.virustotal.com/gui/ip-address/178.238.133.88)
  * [159.253.214.143](https://www.virustotal.com/gui/ip-address/159.253.214.143)
  * [31.193.2.110](https://www.virustotal.com/gui/ip-address/31.193.2.110)
  * [194.154.20.5](https://www.virustotal.com/gui/ip-address/194.154.20.5)
  * [193.63.96.75](https://www.virustotal.com/gui/ip-address/193.63.96.75)

---

## IV. Key Threats Identified

### Categorization by Severity

#### 1. High / Critical Severity
* *None Identified.* Telemetry contains zero flagged executable payloads, active command-and-control (C2) domains, or ransomware signatures associated with the analyzed targets.

#### 2. Medium Severity
* *None Identified.*

#### 3. Low / Suspicious Severity
* **Flagged Endpoint:** [http://studentportal.rncm.ac.uk/](https://www.virustotal.com/gui/url/52e9d8719c98d030ef68d8cdad29aadb0d50d8cd8c1e8859632564afef641a81)
  * **Verdict:** 1/91 security vendors flagged this URL as malicious.
  * **Analysis:** This detection likely represents either a low-confidence heuristic flag (false positive) triggered by obsolete legacy portal code or an alert related to unencrypted submission forms. Regardless, relying on unencrypted HTTP (`http://`) for a student portal poses risks of credential leakage and session tampering.

---

## V. Undetected / Benign Observations

The overwhelming majority of evaluated URLs, subdomains, and infrastructure components demonstrate clean engine evaluations across 90+ threat intelligence vendors.

### Primary Domain Targets
* [rncm.ac.uk](https://www.virustotal.com/gui/domain/rncm.ac.uk) (Verdict: 0/91 security vendors flagged, Assessment Verdict: **UNDETECTED**, Severity: **NONE**)
* [ukclt.ac.uk](https://www.virustotal.com/gui/domain/ukclt.ac.uk) (Verdict: 0/91 security vendors flagged, Assessment Verdict: **UNDETECTED**, Severity: **NONE**)

### Verified Clean URLs
The following resources were confirmed clean across all scanning engines:
* Main institutional portals: [http://rncm.ac.uk/](https://www.virustotal.com/gui/url/caf75ea9050cb17a71e529bee86d576789f747ab8cee060466d3acd7d933d8a6), [https://rncm.ac.uk/](https://www.virustotal.com/gui/url/d58787dca0f0a840824fd10e3771201ae8bc8eb1b152d91a9a93ab74b3e7a0c7), [http://www.rncm.ac.uk/](https://www.virustotal.com/gui/url/3d04eaced43e0493c5e83d6827cec563bee91b5b71180f56926550c0d85432ed), and [https://www.rncm.ac.uk/](https://www.virustotal.com/gui/url/612ccaef3e5b3ca3a654570d84debdc4c1a874c2c25a8a517a229842606423c8) (all 0/92).
* Educational services & learning systems: [https://moodle.rncm.ac.uk/](https://www.virustotal.com/gui/url/6047194f3dc3e8a4125189143bcd2610a244dcb3caa6930a4de330632428d200) (0/96), [https://repository.rncm.ac.uk/](https://www.virustotal.com/gui/url/1491ca276f0fb2a34dc5cfdabbef8d663fc98f304cce3dae13bf8437376eb5c4) (0/96), and regional portal [https://cn.rncm.ac.uk/](https://www.virustotal.com/gui/url/c1ce45d5f22b4835d0fb3f52b4fc6070f0cd18f72b0af7bef76128d8dc34a272) (0/97).
* Internal resources: [http://intranet.rncm.ac.uk/](https://www.virustotal.com/gui/url/d7d65add45c224a02e4248f517034cf38b05cbdcf750fa156db92ff7530503c1) (0/97) and image host [http://rncm.ac.uk/images/canteen.jpg](https://www.virustotal.com/gui/url/e25eb0fa8c7f0d3aafe0fcc875273ea5adfa2ae8ff35555dd3a70ff1fc1e0f80) (0/98).
* Specific query items: [http://andy.stott@rncm.ac.uk/](https://www.virustotal.com/gui/url/1b6273ad0916d4c73bb1a9e3cf24da372a9a8236537c47eb062ff00e6c0fb0eb) (0/90) and unclassified resource identifier [5238468b399c21784cb584adfef4979eed8506fa288392cbc3ec5e558c5fc333](https://www.virustotal.com/gui/url/5238468b399c21784cb584adfef4979eed8506fa288392cbc3ec5e558c5fc333) (Undetected).

### Evaluated Subdomains & Resolutions
The subdomains mapped to [rncm.ac.uk](https://www.virustotal.com/gui/domain/rncm.ac.uk) reflect active academic operational infrastructure, including [research.rncm.ac.uk](https://www.virustotal.com/gui/domain/research.rncm.ac.uk), [juniorportal.rncm.ac.uk](https://www.virustotal.com/gui/domain/juniorportal.rncm.ac.uk), [idp.rncm.ac.uk](https://www.virustotal.com/gui/domain/idp.rncm.ac.uk), [applicants.rncm.ac.uk](https://www.virustotal.com/gui/domain/applicants.rncm.ac.uk), [sip.rncm.ac.uk](https://www.virustotal.com/gui/domain/sip.rncm.ac.uk), [files.rncm.ac.uk](https://www.virustotal.com/gui/domain/files.rncm.ac.uk), [autodiscover.rncm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rncm.ac.uk), [myportal.rncm.ac.uk](https://www.virustotal.com/gui/domain/myportal.rncm.ac.uk), [studentportal.rncm.ac.uk](https://www.virustotal.com/gui/domain/studentportal.rncm.ac.uk), and [cn.rncm.ac.uk](https://www.virustotal.com/gui/domain/cn.rncm.ac.uk).

Historical IP resolution logs indicate standard hosting transitions over time:
* **[rncm.ac.uk](https://www.virustotal.com/gui/domain/rncm.ac.uk) resolutions:** Recent hosting via [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) and [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) (2022); historical hosting via [178.238.133.88](https://www.virustotal.com/gui/ip-address/178.238.133.88), [159.253.214.143](https://www.virustotal.com/gui/ip-address/159.253.214.143), [31.193.2.110](https://www.virustotal.com/gui/ip-address/31.193.2.110) (2019), and [194.154.20.5](https://www.virustotal.com/gui/ip-address/194.154.20.5) (2014).
* **[ukclt.ac.uk](https://www.virustotal.com/gui/domain/ukclt.ac.uk) resolutions:** Active resolution to [193.63.96.75](https://www.virustotal.com/gui/ip-address/193.63.96.75) (2025).

None of these IP resources are currently flagged for malicious behavior in GTI data. Institutional posture remains benign overall, pending basic web security optimizations.

---

## Target (DOMAIN): [rncm.ac.uk](https://www.virustotal.com/gui/domain/rncm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://studentportal.rncm.ac.uk/](https://www.virustotal.com/gui/url/52e9d8719c98d030ef68d8cdad29aadb0d50d8cd8c1e8859632564afef641a81) *(Verdict: 1/91 malicious)*
  - [http://rncm.ac.uk/](https://www.virustotal.com/gui/url/caf75ea9050cb17a71e529bee86d576789f747ab8cee060466d3acd7d933d8a6) *(Verdict: 0/92 malicious)*
  - [https://rncm.ac.uk/](https://www.virustotal.com/gui/url/d58787dca0f0a840824fd10e3771201ae8bc8eb1b152d91a9a93ab74b3e7a0c7) *(Verdict: 0/92 malicious)*
  - [http://www.rncm.ac.uk/](https://www.virustotal.com/gui/url/3d04eaced43e0493c5e83d6827cec563bee91b5b71180f56926550c0d85432ed) *(Verdict: 0/92 malicious)*
  - [https://www.rncm.ac.uk/](https://www.virustotal.com/gui/url/612ccaef3e5b3ca3a654570d84debdc4c1a874c2c25a8a517a229842606423c8) *(Verdict: 0/92 malicious)*
  - [http://rncm.ac.uk/images/canteen.jpg](https://www.virustotal.com/gui/url/e25eb0fa8c7f0d3aafe0fcc875273ea5adfa2ae8ff35555dd3a70ff1fc1e0f80) *(Verdict: 0/98 malicious)*
  - [https://cn.rncm.ac.uk/](https://www.virustotal.com/gui/url/c1ce45d5f22b4835d0fb3f52b4fc6070f0cd18f72b0af7bef76128d8dc34a272) *(Verdict: 0/97 malicious)*
  - [http://intranet.rncm.ac.uk/](https://www.virustotal.com/gui/url/d7d65add45c224a02e4248f517034cf38b05cbdcf750fa156db92ff7530503c1) *(Verdict: 0/97 malicious)*
  - [https://repository.rncm.ac.uk/](https://www.virustotal.com/gui/url/1491ca276f0fb2a34dc5cfdabbef8d663fc98f304cce3dae13bf8437376eb5c4) *(Verdict: 0/96 malicious)*
  - [https://moodle.rncm.ac.uk/](https://www.virustotal.com/gui/url/6047194f3dc3e8a4125189143bcd2610a244dcb3caa6930a4de330632428d200) *(Verdict: 0/96 malicious)*
  - [5238468b399c21784cb584adfef4979eed8506fa288392cbc3ec5e558c5fc333](https://www.virustotal.com/gui/url/5238468b399c21784cb584adfef4979eed8506fa288392cbc3ec5e558c5fc333) *(Verdict: Undetected)*
  - [http://andy.stott@rncm.ac.uk/](https://www.virustotal.com/gui/url/1b6273ad0916d4c73bb1a9e3cf24da372a9a8236537c47eb062ff00e6c0fb0eb) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2022-06-13)*
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2022-06-13)*
  - [178.238.133.88](https://www.virustotal.com/gui/ip-address/178.238.133.88) *(Date: 2019-10-16)*
  - [159.253.214.143](https://www.virustotal.com/gui/ip-address/159.253.214.143) *(Date: 2019-07-14)*
  - [31.193.2.110](https://www.virustotal.com/gui/ip-address/31.193.2.110) *(Date: 2019-06-06)*
  - [194.154.20.5](https://www.virustotal.com/gui/ip-address/194.154.20.5) *(Date: 2014-08-28)*
- **Subdomains**:
  - [research.rncm.ac.uk](https://www.virustotal.com/gui/domain/research.rncm.ac.uk)
  - [print-external.rncm.ac.uk](https://www.virustotal.com/gui/domain/print-external.rncm.ac.uk)
  - [webapiadmissionslive.rncm.ac.uk](https://www.virustotal.com/gui/domain/webapiadmissionslive.rncm.ac.uk)
  - [staging.rncm.ac.uk](https://www.virustotal.com/gui/domain/staging.rncm.ac.uk)
  - [cn.rncm.ac.uk](https://www.virustotal.com/gui/domain/cn.rncm.ac.uk)
  - [studentportal.rncm.ac.uk](https://www.virustotal.com/gui/domain/studentportal.rncm.ac.uk)
  - [rncm.ac.uk](https://www.virustotal.com/gui/domain/rncm.ac.uk)
  - [juniorportal.rncm.ac.uk](https://www.virustotal.com/gui/domain/juniorportal.rncm.ac.uk)
  - [managementadv.rncm.ac.uk](https://www.virustotal.com/gui/domain/managementadv.rncm.ac.uk)
  - [idp.rncm.ac.uk](https://www.virustotal.com/gui/domain/idp.rncm.ac.uk)
  - [applicants.rncm.ac.uk](https://www.virustotal.com/gui/domain/applicants.rncm.ac.uk)
  - [sip.rncm.ac.uk](https://www.virustotal.com/gui/domain/sip.rncm.ac.uk)
  - [files.rncm.ac.uk](https://www.virustotal.com/gui/domain/files.rncm.ac.uk)
  - [autodiscover.rncm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rncm.ac.uk)
  - [myportal.rncm.ac.uk](https://www.virustotal.com/gui/domain/myportal.rncm.ac.uk)
---
## Target (DOMAIN): [ukclt.ac.uk](https://www.virustotal.com/gui/domain/ukclt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [193.63.96.75](https://www.virustotal.com/gui/ip-address/193.63.96.75) *(Date: 2025-03-18)*
---