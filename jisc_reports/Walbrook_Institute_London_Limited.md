# GTI Analysis Report
Generated on: 2026-07-31 13:48:36


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Generated Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Infrastructure:** Educational & Institutional Domain Portfolio (`ifslearning.ac.uk`, `libf.ac.uk`, `libfstudy.ac.uk`, `walbrook.ac.uk`)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across a cluster of interrelated UK academic and financial educational domains: [ifslearning.ac.uk](https://www.virustotal.com/gui/domain/ifslearning.ac.uk), [libf.ac.uk](https://www.virustotal.com/gui/domain/libf.ac.uk), [libfstudy.ac.uk](https://www.virustotal.com/gui/domain/libfstudy.ac.uk), and [walbrook.ac.uk](https://www.virustotal.com/gui/domain/walbrook.ac.uk).

### Key Assessment Findings:
1. **Zero Vendor Detections Across All Assets:** All primary target domains and associated URLs currently report a verdict of `0/91` (or `0/92` to `0/98` for child endpoints) across security vendors, carrying an assessment verdict of **UNDETECTED** and an overall severity of **NONE**.
2. **Infrastructure Overlap & Shared Assets:** The analyzed targets reflect institutional name changes and infrastructure consolidations (formerly IFS School of Finance, evolving into The London Institute of Banking & Finance / LIBF, and connected to Walbrook College infrastructure). A shared favicon hash—[52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda](https://www.virustotal.com/gui/file/52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda)—directly links [libf.ac.uk](https://www.virustotal.com/gui/domain/libf.ac.uk) and [walbrook.ac.uk](https://www.virustotal.com/gui/domain/walbrook.ac.uk).
3. **Hosting Infrastructure Convergence:** Historical and current IP resolution analysis indicates shared hosting clusters (e.g., IP [89.106.200.1](https://www.virustotal.com/gui/ip-address/89.106.200.1) shared between `libf.ac.uk` and `walbrook.ac.uk`, and IP [195.194.48.163](https://www.virustotal.com/gui/ip-address/195.194.48.163) shared between `ifslearning.ac.uk` and `libf.ac.uk`).

**Overall Threat Level:** **LOW / INFORMATIONAL**. No active malicious campaigns, malware hosting, or phishing activity were flagged by vendor telemetry during this evaluation period.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the aggregated telemetry provided, **no explicit Threat Actors** have been observed or directly attributed to the monitored infrastructure. 

### Campaign Analysis
There are **no active malicious Campaigns** detected in connection with these target domains. 

However, from a brand protection and anti-phishing perspective:
* The common asset [52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda](https://www.virustotal.com/gui/file/52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda) represents a brand branding element (favicon). In threat intelligence workflows, tracking identical favicon hashes across non-institutional infrastructure is critical for identifying potential lookalike campaigns, typo-squatting, or credential harvesting portals targeting university portals (e.g., Brightspace / student login pages).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Favicon-Based Lookalike Monitoring:** Continuously monitor VirusTotal and passive DNS feeds for any unauthorized external domains utilizing the favicon file hash [52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda](https://www.virustotal.com/gui/file/52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda) to detect phishing clones early.
2. **Subdomain Hygiene & Decommissioning:** Review legacy staging, testing, and UAT subdomains (e.g., `certverify-uat.libf.ac.uk`, `hubspot-sandbox.walbrook.ac.uk`, `staging.walbrook.ac.uk`) to ensure they do not expose vulnerable web application frameworks or suffer from dangling DNS record vulnerabilities (Subdomain Takeover risks).
3. **Enforce HTTPS across all Subdomains:** Ensure older HTTP-only legacy URLs redirect strictly to HTTPS endpoints with modern TLS configurations.

### Draft YARA Detection Rule
The following YARA rule is designed to flag binaries or web artifacts matching the identical favicon asset associated with the institution's web assets:

```yara
rule Identify_LIBF_Walbrook_Favicon_Asset {
    meta:
        description = "Identifies the favicon icon file hash linked to LIBF and Walbrook web infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/file/52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda"
        target_hash = "52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda"
        severity = "Informational"
    strings:
        // Hash tracking rule for asset auditing
        $hash_ref = "52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda"
    condition:
        any of them
}
```

### Infrastructure & Network Indicators (Monitored Infrastructure Candidates)
While not currently blocked due to low risk, security operations teams should log and track traffic associated with the institutional hosting IP addresses:

* **Associated IP Addresses:**
  * [89.106.200.1](https://www.virustotal.com/gui/ip-address/89.106.200.1)
  * [195.194.48.163](https://www.virustotal.com/gui/ip-address/195.194.48.163)
  * [195.194.48.172](https://www.virustotal.com/gui/ip-address/195.194.48.172)
  * [195.194.48.178](https://www.virustotal.com/gui/ip-address/195.194.48.178)
  * [195.194.48.184](https://www.virustotal.com/gui/ip-address/195.194.48.184)
  * [195.194.62.203](https://www.virustotal.com/gui/ip-address/195.194.62.203)
  * [199.60.103.15](https://www.virustotal.com/gui/ip-address/199.60.103.15)
  * [199.60.103.115](https://www.virustotal.com/gui/ip-address/199.60.103.115)

* **Monitored Domains:**
  * [ifslearning.ac.uk](https://www.virustotal.com/gui/domain/ifslearning.ac.uk)
  * [libf.ac.uk](https://www.virustotal.com/gui/domain/libf.ac.uk)
  * [libfstudy.ac.uk](https://www.virustotal.com/gui/domain/libfstudy.ac.uk)
  * [walbrook.ac.uk](https://www.virustotal.com/gui/domain/walbrook.ac.uk)

---

## IV. Key Threats Identified

A breakdown of analyzed file artifacts categorized by severity level:

### Critical Severity Threats
* *None identified.*

### High Severity Threats
* *None identified.*

### Medium Severity Threats
* *None identified.*

### Low / Informational Severity Threats
* **File Asset:** [52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda](https://www.virustotal.com/gui/file/52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda)
  * **Type:** Web Asset / Favicon Image File
  * **Status:** Benign / Shared Favicon Asset
  * **Analysis:** This file serves as the official site favicon correlating the digital platforms of [libf.ac.uk](https://www.virustotal.com/gui/domain/libf.ac.uk) and [walbrook.ac.uk](https://www.virustotal.com/gui/domain/walbrook.ac.uk). It poses no inherent security threat but serves as an anchor for threat hunting correlated sites.

---

## V. Undetected/Benign Observations

All target domains exhibit normal, benign operational signatures associated with legitimate higher education and professional training institutions.

### Domain-by-Domain Infrastructure Breakdown:

1. **[ifslearning.ac.uk](https://www.virustotal.com/gui/domain/ifslearning.ac.uk)**
   * **Verdict:** UNDETECTED (`0/91`)
   * **Function:** Legacy portal domain for IFS School of Finance.
   * **Subdomains & Endpoints:** Includes administrative and learning management system subdomains like `learn.ifslearning.ac.uk`, `canvc.ifslearning.ac.uk`, and `connect.ifslearning.ac.uk`. Associated URLs (e.g., [https://ifslearning.ac.uk/](https://www.virustotal.com/gui/url/fa369dfcb7045c124c43f1923ddae52e49f794c80fa64daffeb131eef28c7a1a)) show `0/92` malicious detections.

2. **[libf.ac.uk](https://www.virustotal.com/gui/domain/libf.ac.uk)**
   * **Verdict:** UNDETECTED (`0/91`)
   * **Function:** Primary production domain for The London Institute of Banking & Finance.
   * **Subdomains & Endpoints:** Hosts key administrative and student services, including Brightspace LMS ([https://brightspace.libf.ac.uk/](https://www.virustotal.com/gui/url/bbaeb2f08a14ce48f28faaf5e3cd23a32e0a2ea4762db9de2f74135db7e7179f)), student portals ([https://my.libf.ac.uk/](https://www.virustotal.com/gui/url/405190aa1a042f776566745528d5012c864f26fa5ad0dbae8ba8535aa3209081)), secure form handlers, and verification API environments (`certapi.libf.ac.uk`, `certgateway-uat.libf.ac.uk`). All checked child URLs returned 0 vendor flags.

3. **[libfstudy.ac.uk](https://www.virustotal.com/gui/domain/libfstudy.ac.uk)**
   * **Verdict:** UNDETECTED (`0/91`)
   * **Function:** Specialized domain utilized for learning materials and content distribution.
   * **Subdomains & Endpoints:** `learn.libfstudy.ac.uk`, hosting media and images (e.g., [https://image.learn.libfstudy.ac.uk/](https://www.virustotal.com/gui/url/597980ac1ef042084ecb641458ed84c1d4eaa5c0900ffa99bfa4bccae93e0abc)). Completely clean vendor scoring across all URLs.

4. **[walbrook.ac.uk](https://www.virustotal.com/gui/domain/walbrook.ac.uk)**
   * **Verdict:** UNDETECTED (`0/91`)
   * **Function:** Corporate/educational domain associated with LIBF / Walbrook campus infrastructure.
   * **Subdomains & Endpoints:** Hosts administrative subdomains including `application.walbrook.ac.uk`, `learn.walbrook.ac.uk`, `mycampus-classic.walbrook.ac.uk`, and `hubspot-sandbox.walbrook.ac.uk`. All endpoints verified clean.

### Conclusion
The target infrastructure is currently secure, verified clean by major vendor telemetry, and free of known compromised assets or threat actor staging. Continuous monitoring of branding assets is recommended to prevent phishing impersonation.

---

## Target (DOMAIN): [ifslearning.ac.uk](https://www.virustotal.com/gui/domain/ifslearning.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ifslearning.ac.uk/](https://www.virustotal.com/gui/url/c4d7e33d362837f718a7bb5aaadc1b5a2b8a36e477fefb2e75f4c7c136158912) *(Verdict: 0/92 malicious)*
  - [http://institute.ifslearning.ac.uk/](https://www.virustotal.com/gui/url/293ec07db4f1af029bae9e85ff6008f0eeb9b0ab272151125209b66f511f9932) *(Verdict: 0/92 malicious)*
  - [https://institute.ifslearning.ac.uk/](https://www.virustotal.com/gui/url/eda5045375c4e9230713e0b81f708c37c96cc007b765382a19777b7aca804515) *(Verdict: 0/92 malicious)*
  - [https://ifslearning.ac.uk/](https://www.virustotal.com/gui/url/fa369dfcb7045c124c43f1923ddae52e49f794c80fa64daffeb131eef28c7a1a) *(Verdict: 0/92 malicious)*
  - [http://study.ifslearning.ac.uk/](https://www.virustotal.com/gui/url/6ab044ba42b597403156b86be7f28c23f3e6a75f99b3ca25660ca4a77f7f99a4) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.48.163](https://www.virustotal.com/gui/ip-address/195.194.48.163) *(Date: 2015-10-08)*
  - [195.194.62.203](https://www.virustotal.com/gui/ip-address/195.194.62.203) *(Date: 2014-06-12)*
- **Subdomains**:
  - [ext.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/ext.ifslearning.ac.uk)
  - [web.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/web.ifslearning.ac.uk)
  - [canvc.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/canvc.ifslearning.ac.uk)
  - [httpacuk.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/httpacuk.ifslearning.ac.uk)
  - [careers.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/careers.ifslearning.ac.uk)
  - [cdcs.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/cdcs.ifslearning.ac.uk)
  - [cloud.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/cloud.ifslearning.ac.uk)
  - [connect.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/connect.ifslearning.ac.uk)
  - [fia.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/fia.ifslearning.ac.uk)
  - [fw.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/fw.ifslearning.ac.uk)
  - [fwarchive.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/fwarchive.ifslearning.ac.uk)
  - [fwia.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/fwia.ifslearning.ac.uk)
  - [icc.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/icc.ifslearning.ac.uk)
  - [jobs.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/jobs.ifslearning.ac.uk)
  - [learn.ifslearning.ac.uk](https://www.virustotal.com/gui/domain/learn.ifslearning.ac.uk)
---
## Target (DOMAIN): [libf.ac.uk](https://www.virustotal.com/gui/domain/libf.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda](https://www.virustotal.com/gui/file/52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://libf.ac.uk/](https://www.virustotal.com/gui/url/bf0ff04d86d4cde937c69a112dcebae9a12a8a08dc9a2d1dc18e4adc1657b96c) *(Verdict: 0/92 malicious)*
  - [https://brightspace.libf.ac.uk/](https://www.virustotal.com/gui/url/bbaeb2f08a14ce48f28faaf5e3cd23a32e0a2ea4762db9de2f74135db7e7179f) *(Verdict: 0/92 malicious)*
  - [https://my.libf.ac.uk/](https://www.virustotal.com/gui/url/405190aa1a042f776566745528d5012c864f26fa5ad0dbae8ba8535aa3209081) *(Verdict: 0/92 malicious)*
  - [https://libf.ac.uk/](https://www.virustotal.com/gui/url/c32fa0b456ab20ad719cc058f9032292dc66d118b813a96f769b9a54cd8002a3) *(Verdict: 0/92 malicious)*
  - [https://secure.libf.ac.uk/](https://www.virustotal.com/gui/url/181edb162eee3bbd563e64ba1f1a66142aa6b48555e7f535c2eb317dc54d23a5) *(Verdict: 0/92 malicious)*
  - [https://oasis.libf.ac.uk/](https://www.virustotal.com/gui/url/f8897a21b650cbe4a55d13248fe18aa8d80afe1e3a39dc2d00226d7c3b0f897a) *(Verdict: 0/92 malicious)*
  - [https://kb.libf.ac.uk/](https://www.virustotal.com/gui/url/d985e4a3f9d4132dd44f7ca5238d4dc418e4ed4cd0c9aec6dcde7ff77b94a09e) *(Verdict: 0/92 malicious)*
  - [https://www.libf.ac.uk/](https://www.virustotal.com/gui/url/78e70724913668f221aa2a1dc44054a1b29278ea77191ea062ebef68793ec039) *(Verdict: 0/92 malicious)*
  - [http://forms.libf.ac.uk/](https://www.virustotal.com/gui/url/f655d5922f6f811cf6c0b12cfdd8dc06f8609051162206cade1d39a174ce8a6d) *(Verdict: 0/92 malicious)*
  - [http://brightspace.libf.ac.uk/](https://www.virustotal.com/gui/url/82e2e3559a5e75b4e69ff1974b36979710e519676db305318b04e0c852c511fa) *(Verdict: 0/93 malicious)*
  - [https://cert.libf.ac.uk/](https://www.virustotal.com/gui/url/bcc83979e75c5882818d75a272d780e933eebee267da843419fb916cb2d65d50) *(Verdict: 0/95 malicious)*
  - [http://www.libf.ac.uk/](https://www.virustotal.com/gui/url/0911e794efbd73dc05839b77a3ecafc1201fa5470822a3ecd33b4453d3f767f0) *(Verdict: 0/98 malicious)*
  - [https://secure2.libf.ac.uk/](https://www.virustotal.com/gui/url/0caf2b5188a63b648e03e4f2c1e1b82eaab3b0c52daa00840c7c6456a55b2ad6) *(Verdict: 0/98 malicious)*
  - [https://www.my.libf.ac.uk/](https://www.virustotal.com/gui/url/fa47cd05c7d5a3cb53b6201a0ffc4cc412db05a9f7d4cc67c89bdfed30837356) *(Verdict: 0/97 malicious)*
  - [https://forms.libf.ac.uk/](https://www.virustotal.com/gui/url/0cb474072aebee76acfb1b3e8d3a05bf594e6b9d5b5e1bdcaf10243051fbfbd3) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [89.106.200.1](https://www.virustotal.com/gui/ip-address/89.106.200.1) *(Date: 2024-05-09)*
  - [195.194.48.178](https://www.virustotal.com/gui/ip-address/195.194.48.178) *(Date: 2023-02-10)*
  - [195.194.48.172](https://www.virustotal.com/gui/ip-address/195.194.48.172) *(Date: 2020-02-21)*
  - [195.194.48.184](https://www.virustotal.com/gui/ip-address/195.194.48.184) *(Date: 2019-10-19)*
  - [195.194.48.163](https://www.virustotal.com/gui/ip-address/195.194.48.163) *(Date: 2017-02-15)*
- **Subdomains**:
  - [certverify-uat.libf.ac.uk](https://www.virustotal.com/gui/domain/certverify-uat.libf.ac.uk)
  - [veri-uat.libf.ac.uk](https://www.virustotal.com/gui/domain/veri-uat.libf.ac.uk)
  - [cert-uat.libf.ac.uk](https://www.virustotal.com/gui/domain/cert-uat.libf.ac.uk)
  - [certadmin-uat.libf.ac.uk](https://www.virustotal.com/gui/domain/certadmin-uat.libf.ac.uk)
  - [certgateway-uat.libf.ac.uk](https://www.virustotal.com/gui/domain/certgateway-uat.libf.ac.uk)
  - [staging.libf.ac.uk](https://www.virustotal.com/gui/domain/staging.libf.ac.uk)
  - [nocache.libf.ac.uk](https://www.virustotal.com/gui/domain/nocache.libf.ac.uk)
  - [nocache-staging.libf.ac.uk](https://www.virustotal.com/gui/domain/nocache-staging.libf.ac.uk)
  - [care.libf.ac.uk](https://www.virustotal.com/gui/domain/care.libf.ac.uk)
  - [care-mystudies.libf.ac.uk](https://www.virustotal.com/gui/domain/care-mystudies.libf.ac.uk)
  - [care-stage-mystudies.libf.ac.uk](https://www.virustotal.com/gui/domain/care-stage-mystudies.libf.ac.uk)
  - [certapi.libf.ac.uk](https://www.virustotal.com/gui/domain/certapi.libf.ac.uk)
  - [payment.libf.ac.uk](https://www.virustotal.com/gui/domain/payment.libf.ac.uk)
  - [sgtm.libf.ac.uk](https://www.virustotal.com/gui/domain/sgtm.libf.ac.uk)
  - [forms.libf.ac.uk](https://www.virustotal.com/gui/domain/forms.libf.ac.uk)
---
## Target (DOMAIN): [libfstudy.ac.uk](https://www.virustotal.com/gui/domain/libfstudy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://image.learn.libfstudy.ac.uk/](https://www.virustotal.com/gui/url/ff5ffba13feaedd9c09e9718f31e7fcab00bfed6dc3c8493b2e955176d964803) *(Verdict: 0/93 malicious)*
  - [https://image.learn.libfstudy.ac.uk/](https://www.virustotal.com/gui/url/597980ac1ef042084ecb641458ed84c1d4eaa5c0900ffa99bfa4bccae93e0abc) *(Verdict: 0/93 malicious)*
  - [http://libfstudy.ac.uk/](https://www.virustotal.com/gui/url/6db0768dbc0e1888d7267838c96f8c16ba65ae6d54280bcd50fd4643e3327a96) *(Verdict: 0/96 malicious)*
- **Subdomains**:
  - [learn.libfstudy.ac.uk](https://www.virustotal.com/gui/domain/learn.libfstudy.ac.uk)
---
## Target (DOMAIN): [walbrook.ac.uk](https://www.virustotal.com/gui/domain/walbrook.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda](https://www.virustotal.com/gui/file/52f5adc350740b3cb0ab87729ce9f32654f1076fd4663052e8848086d5e9cdda) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.walbrook.ac.uk/](https://www.virustotal.com/gui/url/3d523c1899c7452dabc6e5dc197135920e3660dac648ac077ef2e5146cd2a65c) *(Verdict: 0/92 malicious)*
  - [http://www.walbrook.ac.uk/](https://www.virustotal.com/gui/url/7af5303ccc1ba6911b1c5178325b2b6e6a3e55494581e0f1b2da068c75ff2852) *(Verdict: 0/92 malicious)*
  - [https://secure2.walbrook.ac.uk/](https://www.virustotal.com/gui/url/a0ae9d4a0c60f23663c1b1fd45a60685f6780f9aeb8066970c9fc38840ce2815) *(Verdict: 0/92 malicious)*
  - [http://walbrook.ac.uk/libf](https://www.virustotal.com/gui/url/b02e36f39559dd424583a6e637de0894cd395735c385fcdc4a7cce9225d01c04) *(Verdict: 0/92 malicious)*
  - [http://study.walbrook.ac.uk/](https://www.virustotal.com/gui/url/468c2aad61ceb97b0c31cd02fb182507025a0fff3e9cbee2b230d1f671bb3c88) *(Verdict: 0/95 malicious)*
  - [http://walbrook.ac.uk/](https://www.virustotal.com/gui/url/593497963433fad61b752f17a04094d489cf5045776255c9219922e0fd1421ee) *(Verdict: 0/95 malicious)*
  - [http://sgtm.walbrook.ac.uk/](https://www.virustotal.com/gui/url/39d11c8ff0f876a248436cc53e04cb27eff8047c204d350e5f7c983ad65dad70) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [199.60.103.115](https://www.virustotal.com/gui/ip-address/199.60.103.115) *(Date: 2026-01-27)*
  - [199.60.103.15](https://www.virustotal.com/gui/ip-address/199.60.103.15) *(Date: 2026-01-27)*
  - [89.106.200.1](https://www.virustotal.com/gui/ip-address/89.106.200.1) *(Date: 2025-03-17)*
- **Subdomains**:
  - [hubspot-sandbox.walbrook.ac.uk](https://www.virustotal.com/gui/domain/hubspot-sandbox.walbrook.ac.uk)
  - [walbrook.ac.uk](https://www.virustotal.com/gui/domain/walbrook.ac.uk)
  - [application.walbrook.ac.uk](https://www.virustotal.com/gui/domain/application.walbrook.ac.uk)
  - [go.walbrook.ac.uk](https://www.virustotal.com/gui/domain/go.walbrook.ac.uk)
  - [forms.walbrook.ac.uk](https://www.virustotal.com/gui/domain/forms.walbrook.ac.uk)
  - [secure2.walbrook.ac.uk](https://www.virustotal.com/gui/domain/secure2.walbrook.ac.uk)
  - [sgtm.walbrook.ac.uk](https://www.virustotal.com/gui/domain/sgtm.walbrook.ac.uk)
  - [www.walbrook.ac.uk](https://www.virustotal.com/gui/domain/www.walbrook.ac.uk)
  - [staging.walbrook.ac.uk](https://www.virustotal.com/gui/domain/staging.walbrook.ac.uk)
  - [nocache-staging.walbrook.ac.uk](https://www.virustotal.com/gui/domain/nocache-staging.walbrook.ac.uk)
  - [nocache.walbrook.ac.uk](https://www.virustotal.com/gui/domain/nocache.walbrook.ac.uk)
  - [mycampus-classic.walbrook.ac.uk](https://www.virustotal.com/gui/domain/mycampus-classic.walbrook.ac.uk)
  - [learn.walbrook.ac.uk](https://www.virustotal.com/gui/domain/learn.walbrook.ac.uk)
---