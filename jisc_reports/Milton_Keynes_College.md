# GTI Analysis Report
Generated on: 2026-07-31 13:19:30


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Scope:** Telemetry and Risk Assessment for Academic Infrastructure Target Domains: [mkcollege.ac.uk](https://www.virustotal.com/gui/domain/mkcollege.ac.uk) and [southcentraliot.ac.uk](https://www.virustotal.com/gui/domain/southcentraliot.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted across aggregated VirusTotal/GTI telemetry for two primary higher-education domain assets: [mkcollege.ac.uk](https://www.virustotal.com/gui/domain/mkcollege.ac.uk) and its partner initiative domain [southcentraliot.ac.uk](https://www.virustotal.com/gui/domain/southcentraliot.ac.uk). 

### Key Findings & Threat Posture
* **Overall Assessment Verdict**: **UNDETECTED / CLEAN** across both targeted domain ecosystems.
* **Vendor Detections**: Both [mkcollege.ac.uk](https://www.virustotal.com/gui/domain/mkcollege.ac.uk) (0/91 security vendors) and [southcentraliot.ac.uk](https://www.virustotal.com/gui/domain/southcentraliot.ac.uk) (0/91 security vendors) demonstrate a benign security posture with zero security vendor flags across evaluated HTTP endpoints, hosted pages, and subdomains.
* **Malicious Executables**: No active high-severity malicious payloads, ransomware, or C2 agents were detected in direct association with these domain assets. A single communicating file sample, [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514), was observed contacting [mkcollege.ac.uk](https://www.virustotal.com/gui/domain/mkcollege.ac.uk), but currently remains **Undetected** across security engines.
* **Infrastructure Trends**: Passive DNS telemetry reveals historical infrastructure migrations spanning major cloud providers (DigitalOcean, Google Cloud Platform, and local hosting infrastructure). Subdomain mapping indicates typical academic service architectures, including learning management systems ([https://moodle.mkcollege.ac.uk/](https://www.virustotal.com/gui/url/e751460ca1d81ac1046d9f5e419556dfb0791787ae03e64239b771b6c349f099)), enterprise authentication ([msoid.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/msoid.mkcollege.ac.uk)), network roaming ([eduroam.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/eduroam.mkcollege.ac.uk)), and development assets ([databridgedev.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/databridgedev.mkcollege.ac.uk)).

---

## II. Threat Actors and Campaigns

Based on current telemetry, **no specific Advanced Persistent Threat (APT) groups, cybercrime syndicates, or active malicious campaigns** have been directly linked to [mkcollege.ac.uk](https://www.virustotal.com/gui/domain/mkcollege.ac.uk) or [southcentraliot.ac.uk](https://www.virustotal.com/gui/domain/southcentraliot.ac.uk). 

### Strategic Threat Context
Although no active threat campaigns were identified in this snapshot:
1. **Academic Sector Targeting**: Higher Education institutions remain primary targets for threat actors seeking credential harvesting, student/staff PII, research IP theft, and entry points for ransomware distribution.
2. **Exposed Attack Surfaces**: Subdomains dedicated to internal IT management, development testing, and remote learning—such as [databridgedev.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/databridgedev.mkcollege.ac.uk) and [misservicedesk.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/misservicedesk.mkcollege.ac.uk)—represent classic vectors for initial access via credential stuffing or unpatched web vulnerabilities if left misconfigured or publicly accessible without MFA.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Audit Exposed Subdomain Architecture**: Conduct an Attack Surface Management (ASM) audit on sensitive subdomains, specifically restricting development endpoints such as [databridgedev.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/databridgedev.mkcollege.ac.uk) and internal services like [intranet.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.mkcollege.ac.uk) behind zero-trust network access (ZTNA) or VPN boundaries.
2. **Endpoint Behavior & File Analysis**: Isolate and perform dynamic sandbox analysis on endpoints communicating with sample [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) to confirm its origin, purpose, and integrity.
3. **Historical IP Boundary Controls**: Ensure firewalls and SIEM systems monitor traffic routing to historically associated resolution IPs (e.g., DigitalOcean hosting blocks), preventing unauthorized outbound proxy usage or shadow IT assets.

### Draft YARA Rule
The following rule detects suspicious binaries or memory artifacts containing domain references and structural attributes associated with the analyzed targets for threat hunting purposes:

```yara
rule ThreatHunt_Academic_Domain_References {
    meta:
        description = "Detects file artifacts embedded with target domain strings and potential network beaconing indicators."
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "Informational"
        sample_hash = "018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514"
    strings:
        $d1 = "mkcollege.ac.uk" ascii wide nocase
        $d2 = "southcentraliot.ac.uk" ascii wide nocase
        $sub1 = "databridgedev.mkcollege.ac.uk" ascii wide nocase
        $sub2 = "misservicedesk.mkcollege.ac.uk" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and any of ($d1, $d2, $sub1, $sub2)
}
```

### Network Monitoring & Resolution Candidates
While no active malicious C2 infrastructure is verified, the following historically resolved IP addresses should be integrated into threat-hunting baselines to monitor for anomalous server traffic or legacy assets:

* **[mkcollege.ac.uk](https://www.virustotal.com/gui/domain/mkcollege.ac.uk) Historical Resolutions**:
  * [62.100.205.17](https://www.virustotal.com/gui/ip-address/62.100.205.17)
  * [92.205.105.8](https://www.virustotal.com/gui/ip-address/92.205.105.8)
  * [46.101.37.59](https://www.virustotal.com/gui/ip-address/46.101.37.59)
  * [167.71.133.145](https://www.virustotal.com/gui/ip-address/167.71.133.145)
  * [35.234.152.223](https://www.virustotal.com/gui/ip-address/35.234.152.223)
  * [192.124.249.152](https://www.virustotal.com/gui/ip-address/192.124.249.152)
  * [5.10.29.137](https://www.virustotal.com/gui/ip-address/5.10.29.137)
  * [80.95.192.245](https://www.virustotal.com/gui/ip-address/80.95.192.245)
  * [80.95.192.225](https://www.virustotal.com/gui/ip-address/80.95.192.225)
  * [217.199.187.59](https://www.virustotal.com/gui/ip-address/217.199.187.59)
* **[southcentraliot.ac.uk](https://www.virustotal.com/gui/domain/southcentraliot.ac.uk) Historical Resolutions**:
  * [64.227.47.157](https://www.virustotal.com/gui/ip-address/64.227.47.157)
  * [134.209.16.32](https://www.virustotal.com/gui/ip-address/134.209.16.32)
  * [75.2.60.5](https://www.virustotal.com/gui/ip-address/75.2.60.5)
  * [77.68.23.215](https://www.virustotal.com/gui/ip-address/77.68.23.215)

---

## IV. Key Threats Identified

The risk analysis of files associated with the target domain infrastructure yields no confirmed Critical, High, or Medium severity threats at this time.

```
+-----------------------------------------------------------------------+
|                       SEVERITY BREAKDOWN TABLE                        |
+----------------------+------------------------------------------------+
| Severity Level       | Count & File Identifiers                       |
+----------------------+------------------------------------------------+
| Critical Severity    | 0 Identified                                   |
| High Severity        | 0 Identified                                   |
| Medium Severity      | 0 Identified                                   |
| Informational / Low  | 1 File: [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) |
+----------------------+------------------------------------------------+
```

### Categorized Analysis

#### 1. Critical Severity
* *No threats identified.*

#### 2. High Severity
* *No threats identified.*

#### 3. Medium Severity
* *No threats identified.*

#### 4. Low / Informational Severity
* **File Identifier**: [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514)
  * **Detection Verdict**: Undetected (0 Security Vendor Detections).
  * **Context**: This file was observed establishing communications with [mkcollege.ac.uk](https://www.virustotal.com/gui/domain/mkcollege.ac.uk). Given the overall clean status of the destination infrastructure, this object likely represents a standard client application binary, a administrative installer, or a localized update script. However, because it initiates active domain network connections, ongoing behavioral sandbox monitoring is advised to rule out benign utility abuse or DLL side-loading.

---

## V. Undetected/Benign Observations

Analysis of all associated domain URLs, subdomains, and network endpoints confirms that the infrastructure currently operates within normal, benign parameters.

### 1. Main Domains & Web Endpoints
Both target domains and associated public web pages return clean verdicts across all AV engines:
* Main educational sites: [https://mkcollege.ac.uk/](https://www.virustotal.com/gui/url/3b0c2d6a14a211a3e576da295837b3c1bab9e1aa69f830cf28ff675da2bbd43d) (0/92) and [https://southcentraliot.ac.uk/](https://www.virustotal.com/gui/url/aa553f34f22cb2cab09cbc6ae63fa539865bb82994d727fd58b50d0914141e8c) (0/96).
* HTTP fallbacks: [http://mkcollege.ac.uk/](https://www.virustotal.com/gui/url/87dd2cad0621e121f8945c030494cfe228acc408c00e8bf58796cb91e8681f2e) (0/92) and [http://southcentraliot.ac.uk/](https://www.virustotal.com/gui/url/c9b149dc5f5bec49eb101a3d97bcf11e2f227ef4303fe009c8cd68f0aae8a214) (0/96).
* Academic & Portal pages:
  * Learning Portals: [https://moodle.mkcollege.ac.uk/](https://www.virustotal.com/gui/url/e751460ca1d81ac1046d9f5e419556dfb0791787ae03e64239b771b6c349f099) (0/93) and [http://prolearn.mkcollege.ac.uk/](https://www.virustotal.com/gui/url/2acef46c9f36f333ddcf0b1244c32b7296387f01d54c3290f8bb3abb9abd1bd9) (0/92).
  * Information and Career Portals: [https://info.mkcollege.ac.uk/](https://www.virustotal.com/gui/url/246a90343a02e8ebf55d55407955f3c194fd964712817feba9148ef52c6361a3) (0/95), [http://info.mkcollege.ac.uk/](https://www.virustotal.com/gui/url/c8c2b510f86f6289eb4d82b018cdd2a8256b90f948746d04753674d3e05fe857) (0/97), [https://mkcollege.ac.uk/working-for-us/vacancies/](https://www.virustotal.com/gui/url/0fb9a8e36ee26d23b5d375ecd8380dec92cdb3bb01af46c723f96c41621f370b) (0/94), and [https://mkcollege.ac.uk/about-us/policies-and-procedures/](https://www.virustotal.com/gui/url/14de5829eb225221dd4bdb77be4c97cc3f8f7c64f84231ecaa231f9594fd70ed) (0/96).
  * IoT & Technical Course Pages: [https://southcentraliot.ac.uk/logins/](https://www.virustotal.com/gui/url/3ca6d5d2ee76607ceb5324e762be058b4ccf7a1e80038cd111f5840d13272640) (0/96), [https://southcentraliot.ac.uk/course/hnc-digital-technologies/](https://www.virustotal.com/gui/url/51344a82ef4abd5f3ba1f58bbc5e694858cff2d448270b25e805deae8da2d35a) (0/92), and [https://southcentraliot.ac.uk/what-we-offer/microsoft-accredited-pathways/](https://www.virustotal.com/gui/url/99effb571f0f0ead197c7e407fddfac2c8ad062af30f37929f3fcfcb439a36e5) (0/93).

### 2. Subdomain Mapping & Architectural Hygiene
The observed subdomains align with functional institutional operations:
* **Identity & Authentication Access**: [msoid.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/msoid.mkcollege.ac.uk) (Microsoft Office 365 Identity), [enterpriseenrollment.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.mkcollege.ac.uk) (Device Management/MDM), and network roamers [eduroam.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/eduroam.mkcollege.ac.uk) / [eduroam2.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/eduroam2.mkcollege.ac.uk).
* **Administrative Infrastructure**: [misservicedesk.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/misservicedesk.mkcollege.ac.uk), [applications.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/applications.mkcollege.ac.uk), [data.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/data.mkcollege.ac.uk), and [intranet.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.mkcollege.ac.uk).
* **Development Assets**: [databridgedev.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/databridgedev.mkcollege.ac.uk) (Requires routine oversight to prevent accidental data leaks or unauthorized external access).
* **Secondary Partner Subdomains**: [www.southcentraliot.ac.uk](https://www.virustotal.com/gui/domain/www.southcentraliot.ac.uk) operates strictly under expected web hosting profiles.

### Conclusion
The target assets present no active operational threat. Periodic re-scanning of development subdomains and sandbox evaluation of internal administrative tools are recommended to maintain standard security hygiene.

---

## Target (DOMAIN): [mkcollege.ac.uk](https://www.virustotal.com/gui/domain/mkcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mkcollege.ac.uk/](https://www.virustotal.com/gui/url/3b0c2d6a14a211a3e576da295837b3c1bab9e1aa69f830cf28ff675da2bbd43d) *(Verdict: 0/92 malicious)*
  - [http://mkcollege.ac.uk/](https://www.virustotal.com/gui/url/87dd2cad0621e121f8945c030494cfe228acc408c00e8bf58796cb91e8681f2e) *(Verdict: 0/92 malicious)*
  - [http://prolearn.mkcollege.ac.uk/](https://www.virustotal.com/gui/url/2acef46c9f36f333ddcf0b1244c32b7296387f01d54c3290f8bb3abb9abd1bd9) *(Verdict: 0/92 malicious)*
  - [https://moodle.mkcollege.ac.uk/](https://www.virustotal.com/gui/url/e751460ca1d81ac1046d9f5e419556dfb0791787ae03e64239b771b6c349f099) *(Verdict: 0/93 malicious)*
  - [http://www.mkcollege.ac.uk/](https://www.virustotal.com/gui/url/683d369ac41b40cacb49f90726500b2f0c777eaa909d38a742fe3c80ea96697f) *(Verdict: 0/93 malicious)*
  - [https://info.mkcollege.ac.uk/](https://www.virustotal.com/gui/url/246a90343a02e8ebf55d55407955f3c194fd964712817feba9148ef52c6361a3) *(Verdict: 0/95 malicious)*
  - [https://mkcollege.ac.uk/working-for-us/vacancies/](https://www.virustotal.com/gui/url/0fb9a8e36ee26d23b5d375ecd8380dec92cdb3bb01af46c723f96c41621f370b) *(Verdict: 0/94 malicious)*
  - [https://mkcollege.ac.uk/apprenticeships/](https://www.virustotal.com/gui/url/d0d63de66736ea5ac76bb43c32aa0049c80d371562719f16658e389cdc2cf214) *(Verdict: 0/94 malicious)*
  - [https://mkcollege.ac.uk/events/open-events/](https://www.virustotal.com/gui/url/1c1a28676d55772d0265d3d5182b796c7a99dbd69a91ee420e49c37f4170db89) *(Verdict: 0/97 malicious)*
  - [https://mkcollege.ac.uk/blog/t-levels-vs-a-levels-which-path-is-right-for-you/](https://www.virustotal.com/gui/url/312e4d6443ce2480a6ec336aa2e7eca99287dd55cbc98fa49ff83f3c561e352d) *(Verdict: 0/98 malicious)*
  - [https://mkcollege.ac.uk/course-areas/online-learning-english-maths/](https://www.virustotal.com/gui/url/f223c0df1358065d6a860808b96aef35cc693545c668a054a5f87251ada2a84e) *(Verdict: 0/98 malicious)*
  - [https://mkcollege.ac.uk/courses/care-professions/level-2-certificate-in-understanding-children-and-young-peoples-mental-health/](https://www.virustotal.com/gui/url/efef88fe3bf9fe8a17225f72dde15a9d2adea82cf16e2ec8a8e70254fe347cef) *(Verdict: 0/98 malicious)*
  - [http://info.mkcollege.ac.uk/](https://www.virustotal.com/gui/url/c8c2b510f86f6289eb4d82b018cdd2a8256b90f948746d04753674d3e05fe857) *(Verdict: 0/97 malicious)*
  - [https://mkcollege.ac.uk/about-us/policies-and-procedures/](https://www.virustotal.com/gui/url/14de5829eb225221dd4bdb77be4c97cc3f8f7c64f84231ecaa231f9594fd70ed) *(Verdict: 0/96 malicious)*
  - [https://mkcollege.ac.uk/blog/why-teach-in-further-education/](https://www.virustotal.com/gui/url/25ca209787acde4f0fdd4d92b0912be5b6a1246a989897d89717062d91e62080) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
- **IP / Domain Resolutions**:
  - [62.100.205.17](https://www.virustotal.com/gui/ip-address/62.100.205.17) *(Date: 2025-03-07)*
  - [92.205.105.8](https://www.virustotal.com/gui/ip-address/92.205.105.8) *(Date: 2022-12-01)*
  - [46.101.37.59](https://www.virustotal.com/gui/ip-address/46.101.37.59) *(Date: 2021-05-25)*
  - [167.71.133.145](https://www.virustotal.com/gui/ip-address/167.71.133.145) *(Date: 2019-09-05)*
  - [35.234.152.223](https://www.virustotal.com/gui/ip-address/35.234.152.223) *(Date: 2019-08-14)*
  - [192.124.249.152](https://www.virustotal.com/gui/ip-address/192.124.249.152) *(Date: 2019-01-31)*
  - [5.10.29.137](https://www.virustotal.com/gui/ip-address/5.10.29.137) *(Date: 2019-01-29)*
  - [80.95.192.245](https://www.virustotal.com/gui/ip-address/80.95.192.245) *(Date: 2018-02-26)*
  - [80.95.192.225](https://www.virustotal.com/gui/ip-address/80.95.192.225) *(Date: 2015-04-23)*
  - [217.199.187.59](https://www.virustotal.com/gui/ip-address/217.199.187.59) *(Date: 2015-02-19)*
- **Subdomains**:
  - [misservicedesk.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/misservicedesk.mkcollege.ac.uk)
  - [databridgedev.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/databridgedev.mkcollege.ac.uk)
  - [pcut.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/pcut.mkcollege.ac.uk)
  - [eduroam2.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/eduroam2.mkcollege.ac.uk)
  - [eduroam.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/eduroam.mkcollege.ac.uk)
  - [mkcollege.ac.uk](https://www.virustotal.com/gui/domain/mkcollege.ac.uk)
  - [applications.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/applications.mkcollege.ac.uk)
  - [data.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/data.mkcollege.ac.uk)
  - [localhost.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/localhost.mkcollege.ac.uk)
  - [msoid.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/msoid.mkcollege.ac.uk)
  - [enterpriseenrollment.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.mkcollege.ac.uk)
  - [video.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/video.mkcollege.ac.uk)
  - [intranet.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.mkcollege.ac.uk)
  - [start.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/start.mkcollege.ac.uk)
  - [groups.mkcollege.ac.uk](https://www.virustotal.com/gui/domain/groups.mkcollege.ac.uk)
---
## Target (DOMAIN): [southcentraliot.ac.uk](https://www.virustotal.com/gui/domain/southcentraliot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://southcentraliot.ac.uk/logins/](https://www.virustotal.com/gui/url/3ca6d5d2ee76607ceb5324e762be058b4ccf7a1e80038cd111f5840d13272640) *(Verdict: 0/96 malicious)*
  - [https://southcentraliot.ac.uk/](https://www.virustotal.com/gui/url/aa553f34f22cb2cab09cbc6ae63fa539865bb82994d727fd58b50d0914141e8c) *(Verdict: 0/96 malicious)*
  - [http://southcentraliot.ac.uk/](https://www.virustotal.com/gui/url/c9b149dc5f5bec49eb101a3d97bcf11e2f227ef4303fe009c8cd68f0aae8a214) *(Verdict: 0/96 malicious)*
  - [https://southcentraliot.ac.uk/learner-information/how-to-apply-bletchley/](https://www.virustotal.com/gui/url/3f64eb6caee8119b3b03ec3f67358dfdc814dfdadbdcef365118cf58602b70f9) *(Verdict: 0/96 malicious)*
  - [https://southcentraliot.ac.uk/about-us/about-the-south-central-iot/](https://www.virustotal.com/gui/url/d8cbcc915f59c2eaae74054d35e09d6e2cb2b5a1af1efc676d9dee1471dec077) *(Verdict: 0/92 malicious)*
  - [https://southcentraliot.ac.uk/course/hnc-digital-technologies/](https://www.virustotal.com/gui/url/51344a82ef4abd5f3ba1f58bbc5e694858cff2d448270b25e805deae8da2d35a) *(Verdict: 0/92 malicious)*
  - [https://southcentraliot.ac.uk/locations-and-travel/](https://www.virustotal.com/gui/url/06746615b7c10b33b9bcf97e811553eb80a7be483ec885c3471179fe286dbb16) *(Verdict: 0/90 malicious)*
  - [https://southcentraliot.ac.uk/course/digital-technologies-hnd/](https://www.virustotal.com/gui/url/24304f373d882c5cea8fbaf242391a809b6f2dea116c6ce00b745ff2fa1bec3f) *(Verdict: 0/89 malicious)*
  - [https://southcentraliot.ac.uk/what-we-offer/microsoft-accredited-pathways/](https://www.virustotal.com/gui/url/99effb571f0f0ead197c7e407fddfac2c8ad062af30f37929f3fcfcb439a36e5) *(Verdict: 0/93 malicious)*
  - [https://southcentraliot.ac.uk/category/data/](https://www.virustotal.com/gui/url/4dd378ce4f256457c18e85761c58e2cb34f93146b27cd71926bc7a1a6e8f2f73) *(Verdict: 0/93 malicious)*
  - [https://southcentraliot.ac.uk/category/iot/](https://www.virustotal.com/gui/url/7a91a35bf611171845c9f8e62d2725600a0c127c1cd1af1edbfb05d5a015aae6) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [64.227.47.157](https://www.virustotal.com/gui/ip-address/64.227.47.157) *(Date: 2022-11-14)*
  - [134.209.16.32](https://www.virustotal.com/gui/ip-address/134.209.16.32) *(Date: 2021-11-04)*
  - [75.2.60.5](https://www.virustotal.com/gui/ip-address/75.2.60.5) *(Date: 2021-06-15)*
  - [77.68.23.215](https://www.virustotal.com/gui/ip-address/77.68.23.215) *(Date: 2021-04-29)*
- **Subdomains**:
  - [southcentraliot.ac.uk](https://www.virustotal.com/gui/domain/southcentraliot.ac.uk)
  - [www.southcentraliot.ac.uk](https://www.virustotal.com/gui/domain/www.southcentraliot.ac.uk)
---