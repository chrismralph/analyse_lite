# GTI Analysis Report
Generated on: 2026-07-31 13:03:56


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence & Risk Report

**Date of Analysis:** July 31, 2026  
**Source Data:** Aggregated VirusTotal / Google Threat Intelligence (GTI) Feeds  
**Focus Scope:** East Kent College (EKC) Group Educational Web Infrastructure and Associated Entities  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across 17 web domains associated with the EKC Group educational ecosystem (including Canterbury College, Ashford College, Broadstairs College, Dover Technical College, Folkestone College, Sheppey College, and related training/digital platforms). 

### Key Findings:
* **Overall Threat Status:** **LOW / NONE DETECTED**. Zero security vendors across all queries (0/91 engine flags) identified malicious activity associated with any of the primary domains or subdomains in the provided dataset.
* **Infrastructure Consolidation:** The analyzed educational network exhibits centralized IP resolution patterns. Primary web services resolve to shared cloud infrastructure including Cloudflare ([162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)) and Amazon Web Services EU-West infrastructure (e.g., [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) and [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193)).
* **Mobile Application Baseline:** Three Android Application Package (APK) binaries associated with Canterbury College mobile services ([com.canterbury.cc-1.apk (0995f7dce43d...)](https://www.virustotal.com/gui/file/0995f7dce43ddec970112d1ec50b2ace4acd03d47ea2cfde12df833ce607b776), [com.canterbury.cc.apk (57b20eafc5cc...)](https://www.virustotal.com/gui/file/57b20eafc5cced3c73c3fc6689db3cb6208ad64975db36af8778a083751f8acb), and [com.canterbury.cc.apk (e52e8b441b3d...)](https://www.virustotal.com/gui/file/e52e8b441b3d97222fc5a6042be7f04891ba802ef62c700fdaddc7c4cd563c57)) were identified. All three binaries were assessed as **UNDETECTED / BENIGN** by all antivirus vendors (0/71 to 0/75 detection ratio).
* **Attack Surface Observations:** Multiple legacy and development subdomains exist (e.g., [dev.cant-col.ac.uk](https://www.virustotal.com/gui/domain/dev.cant-col.ac.uk), [legacy.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/legacy.canterburycollege.ac.uk), [online-dev.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/online-dev.ekcgroup.ac.uk)). While currently benign, these staging/testing environments represent potential entry points if left unmonitored or unpatched.

---

## II. Threat Actors and Campaigns

Based on the provided telemetry, **no active Threat Actors or targeted Advanced Persistent Threat (APT) campaigns** were detected against the evaluated domain infrastructure. 

* **Attribution Analysis:** Zero indicators of compromise (IOCs), known command-and-control (C2) signatures, or threat actor TTPs (Tactics, Techniques, and Procedures) were associated with the domain resolutions or binary files provided.
* **Risk Context:** Educational institutions remain frequent targets for opportunistic ransomware groups and credential harvesting campaigns due to distributed user bases. However, current GTI telemetry indicates no evidence of compromise or active malicious targeting across these specific assets.

---

## III. Actionable Summary

### Recommended Remediation & Defensive Steps:
1. **Subdomain Hygiene & Attack Surface Management (ASM):** Review legacy and development subdomains such as [remote.cant-col.ac.uk](https://www.virustotal.com/gui/domain/remote.cant-col.ac.uk), [moodledev.cant-col.ac.uk](https://www.virustotal.com/gui/domain/moodledev.cant-col.ac.uk), and [businessplanner2526original.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/businessplanner2526original.ekcgroup.ac.uk) to ensure non-essential exposure is decommissioned or protected behind Web Application Firewalls (WAF) and multi-factor authentication (MFA).
2. **Mobile App Integrity Validation:** Verify that legitimate Android APK builds ([com.canterbury.cc.apk (e52e8b441b3d...)](https://www.virustotal.com/gui/file/e52e8b441b3d97222fc5a6042be7f04891ba802ef62c700fdaddc7c4cd563c57)) distributed to students/staff are cryptographically signed with official organization keys to prevent third-party re-packaging or impersonation.

### Defensive Signature Rules (YARA)
To ensure proactive detection against potential malicious tampering or impersonation of legitimate institutional applications, the following baseline YARA signatures are drafted:

```yara
rule Detection_EKC_Canterbury_APK_Baseline {
    meta:
        description = "Detects sample metadata signatures matching legitimate or modified Canterbury College APK assets"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "Informational"
        reference = "GTI Analysis Report"

    strings:
        $pkg_name = "com.canterbury.cc" ascii wide
        $apk_magic = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii wide

    condition:
        $apk_magic at 0 and $pkg_name and $manifest
}
```

```yara
rule Detection_EKC_Academic_Domain_Impersonation_Strings {
    meta:
        description = "Flags binaries containing internal domain references associated with East Kent College infrastructure"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "Low"

    strings:
        $dom1 = "canterburycollege.ac.uk" ascii wide nocase
        $dom2 = "ekcgroup.ac.uk" ascii wide nocase
        $dom3 = "cant-col.ac.uk" ascii wide nocase

    condition:
        any of ($dom*)
}
```

### Network Blocklist Candidates
* **Active Malicious Infrastructure:** None identified. No IPs or domains in the provided dataset scored positive vendor detections. Blocklisting is **not recommended** for active infrastructure such as [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) or [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3), as doing so would cause self-inflicted service disruption to legitimate cloud-hosted operational sites.

---

## IV. Key Threats Identified

Files and infrastructure evaluated within the GTI dataset are organized by severity below:

### High / Critical Severity Threats
* *No High or Critical severity threats identified.*

### Medium Severity Threats
* *No Medium severity threats identified.*

### Low Severity / Informational Findings
* **Exposed Admin & Telephony Endpoint Infrastructure:**
  * Subdomains such as [vpn.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.canterburycollege.ac.uk), [vpn.eastkent.ac.uk](https://www.virustotal.com/gui/domain/vpn.eastkent.ac.uk), [sip.ashford.ac.uk](https://www.virustotal.com/gui/domain/sip.ashford.ac.uk), and [sip.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/sip.canterburycollege.ac.uk) represent perimeter gateways. While uncompromised (0/91), they present potential scanning targets for remote access exploitation or brute-force attempts.

---

## V. Undetected / Benign Observations

All target domains and associated communicating binaries evaluated in this dataset returned clean assessment verdicts across vendor engines:

### 1. Target Web Domains
* [ashford.ac.uk](https://www.virustotal.com/gui/domain/ashford.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [ashfordcollege.ac.uk](https://www.virustotal.com/gui/domain/ashfordcollege.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [broadstairscollege.ac.uk](https://www.virustotal.com/gui/domain/broadstairscollege.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [cant-col.ac.uk](https://www.virustotal.com/gui/domain/cant-col.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/canterburycollege.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [dovercollege.ac.uk](https://www.virustotal.com/gui/domain/dovercollege.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [dovertechnicalcollege.ac.uk](https://www.virustotal.com/gui/domain/dovertechnicalcollege.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [eastkent.ac.uk](https://www.virustotal.com/gui/domain/eastkent.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [eastkentcollege.ac.uk](https://www.virustotal.com/gui/domain/eastkentcollege.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [ekcdigitallearn.ac.uk](https://www.virustotal.com/gui/domain/ekcdigitallearn.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/ekcgroup.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [ekcsixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/ekcsixthformcollege.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [ekctraining.ac.uk](https://www.virustotal.com/gui/domain/ekctraining.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [folkestonecollege.ac.uk](https://www.virustotal.com/gui/domain/folkestonecollege.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [sheppeycollege.ac.uk](https://www.virustotal.com/gui/domain/sheppeycollege.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [thanet.ac.uk](https://www.virustotal.com/gui/domain/thanet.ac.uk) (0/91 Vendors - **UNDETECTED**)
* [thanetcollege.ac.uk](https://www.virustotal.com/gui/domain/thanetcollege.ac.uk) (0/91 Vendors - **UNDETECTED**)

### 2. Evaluated Mobile Applications (APKs)
* [com.canterbury.cc-1.apk (0995f7dce43d...)](https://www.virustotal.com/gui/file/0995f7dce43ddec970112d1ec50b2ace4acd03d47ea2cfde12df833ce607b776) – Clean operational mobile application binary for Canterbury College.
* [com.canterbury.cc.apk (57b20eafc5cc...)](https://www.virustotal.com/gui/file/57b20eafc5cced3c73c3fc6689db3cb6208ad64975db36af8778a083751f8acb) – Clean operational mobile application binary for Canterbury College.
* [com.canterbury.cc.apk (e52e8b441b3d...)](https://www.virustotal.com/gui/file/e52e8b441b3d97222fc5a6042be7f04891ba802ef62c700fdaddc7c4cd563c57) – Clean operational mobile application binary communicating with [canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/canterburycollege.ac.uk) and [ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/ekcgroup.ac.uk).

### Conclusion
The target domain infrastructure presents a overall healthy security posture with no active malicious indicators. Continued routine scanning, application signing verification, and maintenance of public-facing subdomains remain the key defensive recommendations.

---

## Target (DOMAIN): [ashford.ac.uk](https://www.virustotal.com/gui/domain/ashford.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ashford.ac.uk/](https://www.virustotal.com/gui/url/cd6882f5160a78bc4f44d5a90fff32f096a6d6754fa5621feb2e570303a74598) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2020-10-23)*
  - [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193) *(Date: 2020-04-01)*
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-09-30)*
  - [217.199.165.169](https://www.virustotal.com/gui/ip-address/217.199.165.169) *(Date: 2015-01-19)*
- **Subdomains**:
  - [autodiscover.ashford.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ashford.ac.uk)
  - [lyncdiscover.ashford.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ashford.ac.uk)
  - [onlineservices.ashford.ac.uk](https://www.virustotal.com/gui/domain/onlineservices.ashford.ac.uk)
  - [sip.ashford.ac.uk](https://www.virustotal.com/gui/domain/sip.ashford.ac.uk)
  - [webmail.ashford.ac.uk](https://www.virustotal.com/gui/domain/webmail.ashford.ac.uk)
  - [www.ashford.ac.uk](https://www.virustotal.com/gui/domain/www.ashford.ac.uk)
  - [ashford.ac.uk](https://www.virustotal.com/gui/domain/ashford.ac.uk)
---
## Target (DOMAIN): [ashfordcollege.ac.uk](https://www.virustotal.com/gui/domain/ashfordcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.ashfordcollege.ac.uk/](https://www.virustotal.com/gui/url/0583700e36394abd95809aaa9992df527284d76e93fd99ffcc4ee8522bf1acd9) *(Verdict: 0/95 malicious)*
  - [http://ashfordcollege.ac.uk/](https://www.virustotal.com/gui/url/2e29f11697b54738c54a70900d6e7c9399d37038073cb93af8e9b8e24ed4a0f6) *(Verdict: 0/97 malicious)*
  - [https://ashfordcollege.ac.uk/](https://www.virustotal.com/gui/url/be2f2bc061b8cf1321f802ca54ebbaa0a5672ad1bfc863f261f0a3d380f2f750) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-06-14)*
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2021-11-22)*
- **Subdomains**:
  - [www.ashfordcollege.ac.uk](https://www.virustotal.com/gui/domain/www.ashfordcollege.ac.uk)
---
## Target (DOMAIN): [broadstairscollege.ac.uk](https://www.virustotal.com/gui/domain/broadstairscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://broadstairscollege.ac.uk/](https://www.virustotal.com/gui/url/2c90b4da5fe9377f862c883e95fcfcc6c01b2bb2ec0f97491fcddb7321ea8eec) *(Verdict: 0/92 malicious)*
  - [https://www.broadstairscollege.ac.uk/](https://www.virustotal.com/gui/url/042c99b4bbc69db6cf93a6215c62de86c8a5ee66659d89c784f6a765d7ff9a00) *(Verdict: 0/92 malicious)*
  - [http://www.broadstairscollege.ac.uk/](https://www.virustotal.com/gui/url/ce1554b563d362bdc822a623e51618b5f7134d0d255be9c5421e60c1e1204ff8) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-05-03)*
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2020-09-29)*
  - [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193) *(Date: 2019-11-22)*
- **Subdomains**:
  - [broadstairscollege.ac.uk](https://www.virustotal.com/gui/domain/broadstairscollege.ac.uk)
  - [www.broadstairscollege.ac.uk](https://www.virustotal.com/gui/domain/www.broadstairscollege.ac.uk)
---
## Target (DOMAIN): [cant-col.ac.uk](https://www.virustotal.com/gui/domain/cant-col.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cant-col.ac.uk/](https://www.virustotal.com/gui/url/e7730b4335c0c3ba33b24c7dfe750d8a5180672d537ada2f7f88ba95bdb29c00) *(Verdict: 0/93 malicious)*
  - [https://cant-col.ac.uk/](https://www.virustotal.com/gui/url/e575380d38e1e6528da199762ea5f0e6fd7ae8b137c563eea36f0572e013ff1e) *(Verdict: 0/93 malicious)*
  - [http://cant-col.ac.uk/studying-with-us/Courses/all-courses/veterinary-nursing-nvq-3-apprenticeship?searchterm=veterinary+](https://www.virustotal.com/gui/url/2c71b66e792837c995fb65e248558c08ba37eb98ed968473ff3e268dec9ae12b) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2020-10-20)*
  - [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193) *(Date: 2019-10-27)*
  - [54.154.77.68](https://www.virustotal.com/gui/ip-address/54.154.77.68) *(Date: 2018-09-16)*
  - [194.82.168.0](https://www.virustotal.com/gui/ip-address/194.82.168.0) *(Date: 2014-08-02)*
- **Subdomains**:
  - [cant-col.ac.uk](https://www.virustotal.com/gui/domain/cant-col.ac.uk)
  - [recruit.cant-col.ac.uk](https://www.virustotal.com/gui/domain/recruit.cant-col.ac.uk)
  - [viewpoint.cant-col.ac.uk](https://www.virustotal.com/gui/domain/viewpoint.cant-col.ac.uk)
  - [exmail.cant-col.ac.uk](https://www.virustotal.com/gui/domain/exmail.cant-col.ac.uk)
  - [moodledev.cant-col.ac.uk](https://www.virustotal.com/gui/domain/moodledev.cant-col.ac.uk)
  - [connect.cant-col.ac.uk](https://www.virustotal.com/gui/domain/connect.cant-col.ac.uk)
  - [dmz-webapp.cant-col.ac.uk](https://www.virustotal.com/gui/domain/dmz-webapp.cant-col.ac.uk)
  - [v-shibboleth.cant-col.ac.uk](https://www.virustotal.com/gui/domain/v-shibboleth.cant-col.ac.uk)
  - [webapp.cant-col.ac.uk](https://www.virustotal.com/gui/domain/webapp.cant-col.ac.uk)
  - [dev.cant-col.ac.uk](https://www.virustotal.com/gui/domain/dev.cant-col.ac.uk)
  - [m.cant-col.ac.uk](https://www.virustotal.com/gui/domain/m.cant-col.ac.uk)
  - [employability.cant-col.ac.uk](https://www.virustotal.com/gui/domain/employability.cant-col.ac.uk)
  - [autodiscover.cant-col.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cant-col.ac.uk)
  - [remote.cant-col.ac.uk](https://www.virustotal.com/gui/domain/remote.cant-col.ac.uk)
  - [xerte.cant-col.ac.uk](https://www.virustotal.com/gui/domain/xerte.cant-col.ac.uk)
---
## Target (DOMAIN): [canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/canterburycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.canterburycollege.ac.uk/](https://www.virustotal.com/gui/url/880cdee8bad625cc04068c402959f107257347fb27b6012810f285ab5cabdfc3) *(Verdict: 0/92 malicious)*
  - [https://canterburycollege.ac.uk/](https://www.virustotal.com/gui/url/e7c1b77e74e00e7159d8121f78d54d62b6b7d6cea66adac22a50f1977822a1e3) *(Verdict: 0/92 malicious)*
  - [https://www.canterburycollege.ac.uk/](https://www.virustotal.com/gui/url/681b9692c1faf4ce61574e458ca48051f7f5bfa70d5f7d2ccc381d2393003495) *(Verdict: 0/91 malicious)*
  - [http://canterburycollege.ac.uk/](https://www.virustotal.com/gui/url/652a7b7cb576ef0675b26c3f38b996df5b8369f264b86b662bcf58919cbbd179) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [com.canterbury.cc-1.apk (0995f7dce43d...)](https://www.virustotal.com/gui/file/0995f7dce43ddec970112d1ec50b2ace4acd03d47ea2cfde12df833ce607b776) *(Verdict: 0/73 malicious)*
  - [com.canterbury.cc.apk (57b20eafc5cc...)](https://www.virustotal.com/gui/file/57b20eafc5cced3c73c3fc6689db3cb6208ad64975db36af8778a083751f8acb) *(Verdict: 0/71 malicious)*
  - [com.canterbury.cc.apk (e52e8b441b3d...)](https://www.virustotal.com/gui/file/e52e8b441b3d97222fc5a6042be7f04891ba802ef62c700fdaddc7c4cd563c57) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-12-01)*
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2020-09-29)*
  - [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193) *(Date: 2019-11-22)*
  - [54.154.77.68](https://www.virustotal.com/gui/ip-address/54.154.77.68) *(Date: 2018-10-02)*
- **Subdomains**:
  - [canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/canterburycollege.ac.uk)
  - [enterpriseenrollment.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.canterburycollege.ac.uk)
  - [sip.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/sip.canterburycollege.ac.uk)
  - [connect.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/connect.canterburycollege.ac.uk)
  - [remote.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/remote.canterburycollege.ac.uk)
  - [ccradius1.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/ccradius1.canterburycollege.ac.uk)
  - [legacy.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/legacy.canterburycollege.ac.uk)
  - [mail.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/mail.canterburycollege.ac.uk)
  - [sem08-88.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/sem08-88.canterburycollege.ac.uk)
  - [exmail.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/exmail.canterburycollege.ac.uk)
  - [vpn.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.canterburycollege.ac.uk)
  - [ntp.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/ntp.canterburycollege.ac.uk)
  - [autodiscover.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.canterburycollege.ac.uk)
  - [sem09-90.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/sem09-90.canterburycollege.ac.uk)
  - [ilt.canterburycollege.ac.uk](https://www.virustotal.com/gui/domain/ilt.canterburycollege.ac.uk)
---
## Target (DOMAIN): [dovercollege.ac.uk](https://www.virustotal.com/gui/domain/dovercollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.dovercollege.ac.uk/](https://www.virustotal.com/gui/url/6bcb74e2e7dd05b9422b7ab20644447752d7004dea142bf77a77966a57b9d8c1) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-09-08)*
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2020-09-29)*
  - [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193) *(Date: 2019-11-22)*
- **Subdomains**:
  - [www.dovercollege.ac.uk](https://www.virustotal.com/gui/domain/www.dovercollege.ac.uk)
---
## Target (DOMAIN): [dovertechnicalcollege.ac.uk](https://www.virustotal.com/gui/domain/dovertechnicalcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2026-04-10)*
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2020-09-29)*
  - [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193) *(Date: 2019-11-22)*
- **Subdomains**:
  - [www.dovertechnicalcollege.ac.uk](https://www.virustotal.com/gui/domain/www.dovertechnicalcollege.ac.uk)
---
## Target (DOMAIN): [eastkent.ac.uk](https://www.virustotal.com/gui/domain/eastkent.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://eastkent.ac.uk/](https://www.virustotal.com/gui/url/bdb405010daa5075931dba5a374a482e57f49ef92ea2d0de609c1a0b80cf18ec) *(Verdict: 0/92 malicious)*
  - [http://eastkent.ac.uk/](https://www.virustotal.com/gui/url/dd627e3b53561389dee04cd462111e224e8201ec38033d522cebf2f0b9b6fc62) *(Verdict: 0/92 malicious)*
  - [https://eastkent.ac.uk/news/changes-gcse-grading](https://www.virustotal.com/gui/url/1f04513d7bec992dc00f29ab7d7b2e6e030a75676736e735197508d59bcd9c76) *(Verdict: 0/89 malicious)*
  - [http://eastkent.ac.uk/news/changes-gcse-grading](https://www.virustotal.com/gui/url/528264bd2126ee0c35d6ee7c710062356098ecc2dd3d3bb574f04250b9904a53) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-01-12)*
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2020-10-23)*
  - [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193) *(Date: 2019-11-22)*
  - [195.194.248.25](https://www.virustotal.com/gui/ip-address/195.194.248.25) *(Date: 2018-09-30)*
- **Subdomains**:
  - [eastkent.ac.uk](https://www.virustotal.com/gui/domain/eastkent.ac.uk)
  - [v1.eastkent.ac.uk](https://www.virustotal.com/gui/domain/v1.eastkent.ac.uk)
  - [tools.eastkent.ac.uk](https://www.virustotal.com/gui/domain/tools.eastkent.ac.uk)
  - [ebis.eastkent.ac.uk](https://www.virustotal.com/gui/domain/ebis.eastkent.ac.uk)
  - [proweb.eastkent.ac.uk](https://www.virustotal.com/gui/domain/proweb.eastkent.ac.uk)
  - [vpn.eastkent.ac.uk](https://www.virustotal.com/gui/domain/vpn.eastkent.ac.uk)
  - [studentweb.eastkent.ac.uk](https://www.virustotal.com/gui/domain/studentweb.eastkent.ac.uk)
  - [video.eastkent.ac.uk](https://www.virustotal.com/gui/domain/video.eastkent.ac.uk)
  - [moodle1415.eastkent.ac.uk](https://www.virustotal.com/gui/domain/moodle1415.eastkent.ac.uk)
  - [webpay.eastkent.ac.uk](https://www.virustotal.com/gui/domain/webpay.eastkent.ac.uk)
  - [summertest.eastkent.ac.uk](https://www.virustotal.com/gui/domain/summertest.eastkent.ac.uk)
  - [mailout.eastkent.ac.uk](https://www.virustotal.com/gui/domain/mailout.eastkent.ac.uk)
  - [studentmail.eastkent.ac.uk](https://www.virustotal.com/gui/domain/studentmail.eastkent.ac.uk)
  - [employer.eastkent.ac.uk](https://www.virustotal.com/gui/domain/employer.eastkent.ac.uk)
  - [thelearningcurve.eastkent.ac.uk](https://www.virustotal.com/gui/domain/thelearningcurve.eastkent.ac.uk)
---
## Target (DOMAIN): [eastkentcollege.ac.uk](https://www.virustotal.com/gui/domain/eastkentcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [autodiscover.eastkentcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.eastkentcollege.ac.uk)
  - [www.eastkentcollege.ac.uk](https://www.virustotal.com/gui/domain/www.eastkentcollege.ac.uk)
---
## Target (DOMAIN): [ekcdigitallearn.ac.uk](https://www.virustotal.com/gui/domain/ekcdigitallearn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2022-04-14)*
- **Subdomains**:
  - [www.ekcdigitallearn.ac.uk](https://www.virustotal.com/gui/domain/www.ekcdigitallearn.ac.uk)
---
## Target (DOMAIN): [ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/ekcgroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ekcgroup.ac.uk/](https://www.virustotal.com/gui/url/34dfe079e494579778ad6c2acd4a39cb2b7c517a6fbdc667f106ddd414b3a9ef) *(Verdict: 0/92 malicious)*
  - [http://online.ekcgroup.ac.uk/](https://www.virustotal.com/gui/url/ec788b157a8f4e44936136e796e16d8b97f6b1ee26ef1fe17a518f3425c172dd) *(Verdict: 0/92 malicious)*
  - [https://jobs.ekcgroup.ac.uk/](https://www.virustotal.com/gui/url/e1f800d4d8b7dd46f858ade7a150ece201d0c6208d52bc2ff77938d94cf0f12a) *(Verdict: 0/92 malicious)*
  - [https://www.ekcgroup.ac.uk/](https://www.virustotal.com/gui/url/313b7b9f8eaea4ec911c832fd0b317e640b938c97497253ccc59491b8c1ecc6e) *(Verdict: 0/92 malicious)*
  - [http://www.ekcgroup.ac.uk/](https://www.virustotal.com/gui/url/1cbb05b1803c87c4b4ab64e221f20f5f399076e757baad2768f29cfbe61b79f6) *(Verdict: 0/92 malicious)*
  - [https://online.ekcgroup.ac.uk/](https://www.virustotal.com/gui/url/cfa4acdb21796a16ce7eb24cdc1844ee55b30cb9dd051fc21d259b2ea97ae230) *(Verdict: 0/94 malicious)*
  - [https://ekcgroup.ac.uk/](https://www.virustotal.com/gui/url/9f7e1b5fd433d41e2a0b1b5b0d3cf20d14b27615faf425fc02a755f2f54643a0) *(Verdict: 0/92 malicious)*
  - [https://onlinelearning.ekcgroup.ac.uk/](https://www.virustotal.com/gui/url/728b86ae11a9623dd0dc10f496533bedb56dc90dab6354dbfd3a500b6eccc5ef) *(Verdict: 0/97 malicious)*
  - [https://su.ekcgroup.ac.uk/](https://www.virustotal.com/gui/url/7f1f451cebf5e321cf02e3e42df2590c83c68c6083af1235269ea5c43e1a4104) *(Verdict: 0/96 malicious)*
  - [https://ekcgroup.ac.uk/business-units/ekc-training](https://www.virustotal.com/gui/url/6d8d32d79a40ba530a18a8343a33dd0bc20e3100c5ee75eaf3e717221f1986ff) *(Verdict: 0/90 malicious)*
  - [https://ekcgroup.ac.uk/node/2704](https://www.virustotal.com/gui/url/6f35f292c4d8a9d992f01b3fde5a03feec0a19a3ade8537b9a1906c93c9c32e6) *(Verdict: 0/90 malicious)*
  - [4919df71e9b7192aa32adbe45e4dedcf5bbcfdcf5a297a13240825d75c99623b](https://www.virustotal.com/gui/url/4919df71e9b7192aa32adbe45e4dedcf5bbcfdcf5a297a13240825d75c99623b) *(Verdict: Undetected)*
  - [https://ekcgroup.ac.uk/node/4297](https://www.virustotal.com/gui/url/8554db97f55d9513918ef7f9d3f3c7615519f0dcc7f78862bdf1d9831af24503) *(Verdict: 0/90 malicious)*
  - [https://ekcgroup.ac.uk/sites/default/files/EKC-Group-Structure-May-2022.pdf](https://www.virustotal.com/gui/url/5ffad03597574ca1a1661c34baa055956ac823bd2edeb6e763c840fc72abe81a) *(Verdict: 0/88 malicious)*
  - [https://ekcgroup.ac.uk/canterbury-college/computing/computer-science-level-2](https://www.virustotal.com/gui/url/04bdb164f67db7d823eb04c60dce5150954c4ae66910455d307e57b8a06e5069) *(Verdict: 0/87 malicious)*
- **Communicating Malicious Files**:
  - [com.canterbury.cc.apk (e52e8b441b3d...)](https://www.virustotal.com/gui/file/e52e8b441b3d97222fc5a6042be7f04891ba802ef62c700fdaddc7c4cd563c57) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-02-20)*
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2020-09-12)*
  - [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193) *(Date: 2019-11-26)*
- **Subdomains**:
  - [hrreserveemail.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/hrreserveemail.ekcgroup.ac.uk)
  - [mobilityprint.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/mobilityprint.ekcgroup.ac.uk)
  - [businessplannerdevekcst.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/businessplannerdevekcst.ekcgroup.ac.uk)
  - [eventsregister-dev.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/eventsregister-dev.ekcgroup.ac.uk)
  - [examaccounts-dev.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/examaccounts-dev.ekcgroup.ac.uk)
  - [startersleavers.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/startersleavers.ekcgroup.ac.uk)
  - [online-dev.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/online-dev.ekcgroup.ac.uk)
  - [mif-web.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/mif-web.ekcgroup.ac.uk)
  - [knowledgeflow.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.ekcgroup.ac.uk)
  - [examaccounts.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/examaccounts.ekcgroup.ac.uk)
  - [businessplanner.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/businessplanner.ekcgroup.ac.uk)
  - [studentpasswordreset.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/studentpasswordreset.ekcgroup.ac.uk)
  - [myprogress.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/myprogress.ekcgroup.ac.uk)
  - [myprogress-dev.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/myprogress-dev.ekcgroup.ac.uk)
  - [businessplanner2526original.ekcgroup.ac.uk](https://www.virustotal.com/gui/domain/businessplanner2526original.ekcgroup.ac.uk)
---
## Target (DOMAIN): [ekcsixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/ekcsixthformcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.ekcsixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/www.ekcsixthformcollege.ac.uk)
---
## Target (DOMAIN): [ekctraining.ac.uk](https://www.virustotal.com/gui/domain/ekctraining.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ekctraining.ac.uk/](https://www.virustotal.com/gui/url/773d0e76b2e4f66d2a10ad0a519a25ffe014c890d968a343c655195391d50af5) *(Verdict: 0/95 malicious)*
  - [http://www.ekctraining.ac.uk/](https://www.virustotal.com/gui/url/3f9bd0394727b2b39615a6bbcf02aeda70cfe9865162b7df9e21854b23af7f10) *(Verdict: 0/98 malicious)*
  - [https://www.ekctraining.ac.uk/](https://www.virustotal.com/gui/url/5eba491186b1aa7893ef78804704e35e47a6dec9144c99ceda9e311863a827bb) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-12-25)*
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2023-06-11)*
- **Subdomains**:
  - [ekctraining.ac.uk](https://www.virustotal.com/gui/domain/ekctraining.ac.uk)
  - [www.ekctraining.ac.uk](https://www.virustotal.com/gui/domain/www.ekctraining.ac.uk)
---
## Target (DOMAIN): [folkestonecollege.ac.uk](https://www.virustotal.com/gui/domain/folkestonecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.folkestonecollege.ac.uk/](https://www.virustotal.com/gui/url/452a392ac3dca00a5cb2a458ddc25cc0c226f5c86cd6d82289005784b1219fcf) *(Verdict: 0/92 malicious)*
  - [http://www.folkestonecollege.ac.uk/](https://www.virustotal.com/gui/url/8f982ec4a6cfe83bce6432aaa9a220c99282f4e439a969a33cc539656e758aa9) *(Verdict: 0/98 malicious)*
  - [http://folkestonecollege.ac.uk/](https://www.virustotal.com/gui/url/8a3b56f809f747c7bf0239811ccfa2efb4e93564eca1e95575436a4b50e59cc9) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-11-22)*
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2020-09-29)*
  - [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193) *(Date: 2019-11-22)*
- **Subdomains**:
  - [www.folkestonecollege.ac.uk](https://www.virustotal.com/gui/domain/www.folkestonecollege.ac.uk)
---
## Target (DOMAIN): [sheppeycollege.ac.uk](https://www.virustotal.com/gui/domain/sheppeycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.sheppeycollege.ac.uk/](https://www.virustotal.com/gui/url/525be0923a8464b0511fd4157bb141db25fc0d70d5923f2ca331639628a1abef) *(Verdict: 0/92 malicious)*
  - [http://sheppeycollege.ac.uk/](https://www.virustotal.com/gui/url/43d9625ff028de1088b09ce93c76590de5a7b21b5b5a87b2e35334a5087fab27) *(Verdict: 0/98 malicious)*
  - [https://sheppeycollege.ac.uk/](https://www.virustotal.com/gui/url/1bedc013486bffe06662d85de61024ed92dff093b22f6e9003abcd4748ccf7f1) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-12-09)*
  - [52.49.62.3](https://www.virustotal.com/gui/ip-address/52.49.62.3) *(Date: 2020-09-29)*
  - [34.243.134.193](https://www.virustotal.com/gui/ip-address/34.243.134.193) *(Date: 2019-11-22)*
- **Subdomains**:
  - [www.sheppeycollege.ac.uk](https://www.virustotal.com/gui/domain/www.sheppeycollege.ac.uk)
---
## Target (DOMAIN): [thanet.ac.uk](https://www.virustotal.com/gui/domain/thanet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [meet.thanet.ac.uk](https://www.virustotal.com/gui/domain/meet.thanet.ac.uk)
  - [lyncdiscover.thanet.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.thanet.ac.uk)
  - [mahara.thanet.ac.uk](https://www.virustotal.com/gui/domain/mahara.thanet.ac.uk)
  - [ci1.thanet.ac.uk](https://www.virustotal.com/gui/domain/ci1.thanet.ac.uk)
  - [sip.thanet.ac.uk](https://www.virustotal.com/gui/domain/sip.thanet.ac.uk)
  - [lync.thanet.ac.uk](https://www.virustotal.com/gui/domain/lync.thanet.ac.uk)
  - [ftp.thanet.ac.uk](https://www.virustotal.com/gui/domain/ftp.thanet.ac.uk)
  - [enterpriseenrollment.thanet.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.thanet.ac.uk)
  - [xerte.thanet.ac.uk](https://www.virustotal.com/gui/domain/xerte.thanet.ac.uk)
  - [owa1.thanet.ac.uk](https://www.virustotal.com/gui/domain/owa1.thanet.ac.uk)
  - [autodiscover.thanet.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.thanet.ac.uk)
  - [webopac.thanet.ac.uk](https://www.virustotal.com/gui/domain/webopac.thanet.ac.uk)
  - [fas1.thanet.ac.uk](https://www.virustotal.com/gui/domain/fas1.thanet.ac.uk)
  - [exmail-old.thanet.ac.uk](https://www.virustotal.com/gui/domain/exmail-old.thanet.ac.uk)
  - [act.thanet.ac.uk](https://www.virustotal.com/gui/domain/act.thanet.ac.uk)
---
## Target (DOMAIN): [thanetcollege.ac.uk](https://www.virustotal.com/gui/domain/thanetcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mail.thanetcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.thanetcollege.ac.uk)
  - [autodiscover.thanetcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.thanetcollege.ac.uk)
  - [www.thanetcollege.ac.uk](https://www.virustotal.com/gui/domain/www.thanetcollege.ac.uk)
---