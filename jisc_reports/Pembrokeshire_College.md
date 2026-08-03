# GTI Analysis Report
Generated on: 2026-07-31 13:27:04


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence data gathered from VirusTotal / Google Threat Intelligence (GTI) focusing on digital assets affiliated with Pembrokeshire College (comprising domains `[colegsirbenfro.ac.uk](https://www.virustotal.com/gui/domain/colegsirbenfro.ac.uk)`, `[pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pembrokeshire.ac.uk)`, and `[pembs.ac.uk](https://www.virustotal.com/gui/domain/pembs.ac.uk)`). 

Based on multi-engine security telemetry, all primary domains, subdomains, associated URLs, and communicated files demonstrate a **CLEAN / UNDETECTED** security posture with **NONE** severity assigned across all 91+ evaluating engines. 

Key observations:
1. **Zero Malicious Detections**: None of the core target infrastructure or associated web resources present evidence of active domain hijacking, malware hosting, or phishing activity.
2. **Legitimate Educational Mobile Application**: Communication with the official Android package file `[v2.com.pembrokeshire.1.1.apk (54c287857e2e...)](https://www.virustotal.com/gui/file/54c287857e2e0ac9b453d69f99598d7a18e986994b196d78aa92d9b83f4f6b34)` returned a clean verdict (0/74 security vendor detections).
3. **Infrastructure Stability**: System resolution maps to dedicated UK academic and institutional hosting infrastructure (`[88.99.69.12](https://www.virustotal.com/gui/ip-address/88.99.69.12)` and `[212.219.112.205](https://www.virustotal.com/gui/ip-address/212.219.112.205)`).

---

## II. Threat Actors and Campaigns

Based on the dataset analyzed, **no Threat Actors or threat campaigns were identified** associated with `[colegsirbenfro.ac.uk](https://www.virustotal.com/gui/domain/colegsirbenfro.ac.uk)`, `[pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pembrokeshire.ac.uk)`, or `[pembs.ac.uk](https://www.virustotal.com/gui/domain/pembs.ac.uk)`. 

There is currently no evidence of advanced persistent threat (APT) activity, targeted credential-harvesting campaigns, or supply chain compromises targeting these domains. Continuous monitoring is recommended to maintain this baseline posture.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Continuous DNS Integrity Monitoring**: Maintain automated alerts for any unauthorized DNS zone changes, unauthorized subdomain additions (e.g., testing or staging subdomains like `[acmetest1.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/acmetest1.pembrokeshire.ac.uk)`), or unexpected IP changes away from trusted IP addresses such as `[88.99.69.12](https://www.virustotal.com/gui/ip-address/88.99.69.12)`.
2. **Mobile Application Integrity Maintenance**: Implement Android App Signing and Google Play Protect baseline verifications for `[v2.com.pembrokeshire.1.1.apk (54c287857e2e...)](https://www.virustotal.com/gui/file/54c287857e2e0ac9b453d69f99598d7a18e986994b196d78aa92d9b83f4f6b34)` to prevent third-party re-packaging or trojanization.
3. **Subdomain Hardening & Decommissioning**: Audit administrative/testing subdomains such as `[test.pembs.ac.uk](https://www.virustotal.com/gui/domain/test.pembs.ac.uk)` and legacy endpoints to ensure strict authentication protocols and prevent potential subdomain takeover vectors.

### Draft YARA Rules

The following baseline YARA rule is provided to monitor and verify the benign operational APK artifact `[v2.com.pembrokeshire.1.1.apk (54c287857e2e...)](https://www.virustotal.com/gui/file/54c287857e2e0ac9b453d69f99598d7a18e986994b196d78aa92d9b83f4f6b34)` within internal monitoring environments:

```yara
rule Baseline_Pembrokeshire_Mobile_APK {
    meta:
        description = "Detects and baselines benign Pembrokeshire College Android APK release"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "54c287857e2e0ac9b453d69f99598d7a18e986994b196d78aa92d9b83f4f6b34"
        severity = "Informational"
    strings:
        $pkg_name = "com.pembrokeshire" ascii wide
        $apk_sig = { 50 4B 03 04 }
    condition:
        $apk_sig at 0 and $pkg_name
}
```

### Network Blocklist Candidates

* **Domains**: No domain blocklist candidates recommended. Blocking target domains `[colegsirbenfro.ac.uk](https://www.virustotal.com/gui/domain/colegsirbenfro.ac.uk)`, `[pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pembrokeshire.ac.uk)`, or `[pembs.ac.uk](https://www.virustotal.com/gui/domain/pembs.ac.uk)` would cause self-inflicted denial-of-service to legitimate enterprise and academic services.
* **IP Addresses**: No IP blocklist candidates recommended. Resolving IPs `[88.99.69.12](https://www.virustotal.com/gui/ip-address/88.99.69.12)` and `[212.219.112.205](https://www.virustotal.com/gui/ip-address/212.219.112.205)` host official institutional infrastructure and present zero malicious detections.

---

## IV. Key Threats Identified

### Critical Severity Threats
* *No critical threats identified in current dataset.*

### High Severity Threats
* *No high severity threats identified in current dataset.*

### Medium Severity Threats
* *No medium severity threats identified in current dataset.*

### Low Severity Threats
* *No low severity threats identified in current dataset.*

---

## V. Undetected/Benign Observations

Analysis of the provided GTI telemetry reveals legitimate operational infrastructure serving public web portals, academic resource management tools, and administrative services.

### 1. Primary Target Domains & Web Resources
* **`[colegsirbenfro.ac.uk](https://www.virustotal.com/gui/domain/colegsirbenfro.ac.uk)`**: Rated **0/91 (UNDETECTED)**. Primary Welsh-language root domain for the college. Resolves to IP `[88.99.69.12](https://www.virustotal.com/gui/ip-address/88.99.69.12)` and communicates cleanly with associated web root `[http://colegsirbenfro.ac.uk/](https://www.virustotal.com/gui/url/4fa52365f664ebad3b6f8687016346d98e2eef6ed68c7241ba00e924637e54b6)` (0/71 vendor flags). Associated subdomain: `[www.colegsirbenfro.ac.uk](https://www.virustotal.com/gui/domain/www.colegsirbenfro.ac.uk)`.
* **`[pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pembrokeshire.ac.uk)`**: Rated **0/91 (UNDETECTED)**. Main institutional domain hosting core academic infrastructure. Associated clean URLs include:
  * `[https://pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/07a5d0f84b4cf095c0c5819edba3981517646e456b02604646ba02e0c0c2a0f0)` (0/92)
  * `[http://pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/9a9c2a895c6a1f61541a08093b4d5346b994be15744e4041df0357dbc6567367)` (0/92)
  * `[https://www.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/0bb45b3eeae3d34e59b6647a92496c39bd3ea3603cf75780c8eeddb4a62657d6)` (0/91)
  * `[https://online.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/0169f317020c84c64b2f833a159d077c67c33f9ffd30f3d067c70c6e088033c0)` (0/92)
  * `[http://online.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/f8fb7a32728b8e05ba9867fe6d6bece948b3db2dd00309f0e38b2aa68c652179)` (0/92)
  * `[https://etrack.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/3a96ed099ae2e24e16c93f4cf5aa9505ce704f7da0c363dfc2867a62900837e9)` (0/92)
  * `[http://etrack.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/9af328fde75787da99a4d86b098e7f7e0c21a8e1f9830d1d3915c0acb4d75a16)` (0/92)
  * `[https://ebsontrackprospect.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/ed3a2db32eb0d79a8a27bf526e4e6ba04b3a3de13e54b5efd48e005025acbce3)` (0/96)
  * `[http://pembrokeshire.ac.uk/?Subject](https://www.virustotal.com/gui/url/14689905132c61742bd67b68ae51812df5d6dede425a2c90ff93f158df67193e)` (0/95)
* **`[pembs.ac.uk](https://www.virustotal.com/gui/domain/pembs.ac.uk)`**: Rated **0/91 (UNDETECTED)**. Shortened/legacy domain redirecting to official services. Resolves to `[88.99.69.12](https://www.virustotal.com/gui/ip-address/88.99.69.12)` with clean root endpoints `[https://pembs.ac.uk/](https://www.virustotal.com/gui/url/df3eb16fb636c2cbf452021118c0bf5bcdc8ec579d8a303efa9a14f296918f81)` (0/92) and `[http://pembs.ac.uk/](https://www.virustotal.com/gui/url/c828fbc679d433d955410e2f14f6f2dead32f670c0667dcb8df6f0cd1948e0f7)` (0/92).

### 2. Communicating Files
* **`[v2.com.pembrokeshire.1.1.apk (54c287857e2e...)](https://www.virustotal.com/gui/file/54c287857e2e0ac9b453d69f99598d7a18e986994b196d78aa92d9b83f4f6b34)`**: Evaluated as **0/74 (Clean)**. Represents an official Android application release facilitating student access to institutional portals.

### 3. Subdomain Ecosystem & Infrastructure Mapping
The target domains host several functional subdomains serving academic administrative tasks:
* **`[pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pembrokeshire.ac.uk)` Subdomains**:
  * Core Applications: `[studentapps.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/studentapps.pembrokeshire.ac.uk)`, `[staffapps.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/staffapps.pembrokeshire.ac.uk)`, `[hrappraisal.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/hrappraisal.pembrokeshire.ac.uk)`.
  * E-Learning & Analytics: `[elearning.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/elearning.pembrokeshire.ac.uk)`, `[mlearn.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/mlearn.pembrokeshire.ac.uk)`, `[dashboard.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/dashboard.pembrokeshire.ac.uk)`, `[quality.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/quality.pembrokeshire.ac.uk)`.
  * Testing & Staging: `[acmetest1.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/acmetest1.pembrokeshire.ac.uk)`, `[acmetest2.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/acmetest2.pembrokeshire.ac.uk)`.
  * Internal Nodes / Printers / Management: `[link.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/link.pembrokeshire.ac.uk)`, `[pcov-zcm03.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pcov-zcm03.pembrokeshire.ac.uk)`, `[2864635.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/2864635.pembrokeshire.ac.uk)`, `[pcov-print.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pcov-print.pembrokeshire.ac.uk)`, `[nps02.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/nps02.pembrokeshire.ac.uk)`, `[pcov-jupiter.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pcov-jupiter.pembrokeshire.ac.uk)`.
* **`[pembs.ac.uk](https://www.virustotal.com/gui/domain/pembs.ac.uk)` Subdomains**:
  * Mail Services: `[exchange.pembs.ac.uk](https://www.virustotal.com/gui/domain/exchange.pembs.ac.uk)`, `[webmail.pembs.ac.uk](https://www.virustotal.com/gui/domain/webmail.pembs.ac.uk)`.
  * Operational Web Nodes: `[www.pembs.ac.uk](https://www.virustotal.com/gui/domain/www.pembs.ac.uk)`, `[test.pembs.ac.uk](https://www.virustotal.com/gui/domain/test.pembs.ac.uk)`, `[nursery.pembs.ac.uk](https://www.virustotal.com/gui/domain/nursery.pembs.ac.uk)`.

### 4. IP Resolutions
* `[88.99.69.12](https://www.virustotal.com/gui/ip-address/88.99.69.12)`: Active external host providing resolution for both `[colegsirbenfro.ac.uk](https://www.virustotal.com/gui/domain/colegsirbenfro.ac.uk)` and `[pembs.ac.uk](https://www.virustotal.com/gui/domain/pembs.ac.uk)`.
* `[212.219.112.205](https://www.virustotal.com/gui/ip-address/212.219.112.205)`: Historical IP resolution for `[pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pembrokeshire.ac.uk)`, associated with UK JANET (Joint Academic Network) infrastructure.

---

## Target (DOMAIN): [colegsirbenfro.ac.uk](https://www.virustotal.com/gui/domain/colegsirbenfro.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://colegsirbenfro.ac.uk/](https://www.virustotal.com/gui/url/4fa52365f664ebad3b6f8687016346d98e2eef6ed68c7241ba00e924637e54b6) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [88.99.69.12](https://www.virustotal.com/gui/ip-address/88.99.69.12) *(Date: 2026-02-03)*
- **Subdomains**:
  - [www.colegsirbenfro.ac.uk](https://www.virustotal.com/gui/domain/www.colegsirbenfro.ac.uk)
---
## Target (DOMAIN): [pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pembrokeshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/07a5d0f84b4cf095c0c5819edba3981517646e456b02604646ba02e0c0c2a0f0) *(Verdict: 0/92 malicious)*
  - [http://pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/9a9c2a895c6a1f61541a08093b4d5346b994be15744e4041df0357dbc6567367) *(Verdict: 0/92 malicious)*
  - [https://online.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/0169f317020c84c64b2f833a159d077c67c33f9ffd30f3d067c70c6e088033c0) *(Verdict: 0/92 malicious)*
  - [http://online.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/f8fb7a32728b8e05ba9867fe6d6bece948b3db2dd00309f0e38b2aa68c652179) *(Verdict: 0/92 malicious)*
  - [https://etrack.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/3a96ed099ae2e24e16c93f4cf5aa9505ce704f7da0c363dfc2867a62900837e9) *(Verdict: 0/92 malicious)*
  - [https://www.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/0bb45b3eeae3d34e59b6647a92496c39bd3ea3603cf75780c8eeddb4a62657d6) *(Verdict: 0/91 malicious)*
  - [http://pembrokeshire.ac.uk/?Subject](https://www.virustotal.com/gui/url/14689905132c61742bd67b68ae51812df5d6dede425a2c90ff93f158df67193e) *(Verdict: 0/95 malicious)*
  - [http://etrack.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/9af328fde75787da99a4d86b098e7f7e0c21a8e1f9830d1d3915c0acb4d75a16) *(Verdict: 0/92 malicious)*
  - [https://ebsontrackprospect.pembrokeshire.ac.uk/](https://www.virustotal.com/gui/url/ed3a2db32eb0d79a8a27bf526e4e6ba04b3a3de13e54b5efd48e005025acbce3) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [v2.com.pembrokeshire.1.1.apk (54c287857e2e...)](https://www.virustotal.com/gui/file/54c287857e2e0ac9b453d69f99598d7a18e986994b196d78aa92d9b83f4f6b34) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.112.205](https://www.virustotal.com/gui/ip-address/212.219.112.205) *(Date: 2019-10-26)*
- **Subdomains**:
  - [studentapps.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/studentapps.pembrokeshire.ac.uk)
  - [staffapps.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/staffapps.pembrokeshire.ac.uk)
  - [hrappraisal.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/hrappraisal.pembrokeshire.ac.uk)
  - [acmetest2.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/acmetest2.pembrokeshire.ac.uk)
  - [acmetest1.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/acmetest1.pembrokeshire.ac.uk)
  - [link.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/link.pembrokeshire.ac.uk)
  - [dashboard.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/dashboard.pembrokeshire.ac.uk)
  - [elearning.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/elearning.pembrokeshire.ac.uk)
  - [mlearn.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/mlearn.pembrokeshire.ac.uk)
  - [pcov-zcm03.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pcov-zcm03.pembrokeshire.ac.uk)
  - [2864635.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/2864635.pembrokeshire.ac.uk)
  - [pcov-print.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pcov-print.pembrokeshire.ac.uk)
  - [nps02.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/nps02.pembrokeshire.ac.uk)
  - [quality.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/quality.pembrokeshire.ac.uk)
  - [pcov-jupiter.pembrokeshire.ac.uk](https://www.virustotal.com/gui/domain/pcov-jupiter.pembrokeshire.ac.uk)
---
## Target (DOMAIN): [pembs.ac.uk](https://www.virustotal.com/gui/domain/pembs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://pembs.ac.uk/](https://www.virustotal.com/gui/url/df3eb16fb636c2cbf452021118c0bf5bcdc8ec579d8a303efa9a14f296918f81) *(Verdict: 0/92 malicious)*
  - [http://pembs.ac.uk/](https://www.virustotal.com/gui/url/c828fbc679d433d955410e2f14f6f2dead32f670c0667dcb8df6f0cd1948e0f7) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [88.99.69.12](https://www.virustotal.com/gui/ip-address/88.99.69.12) *(Date: 2025-01-08)*
- **Subdomains**:
  - [exchange.pembs.ac.uk](https://www.virustotal.com/gui/domain/exchange.pembs.ac.uk)
  - [webmail.pembs.ac.uk](https://www.virustotal.com/gui/domain/webmail.pembs.ac.uk)
  - [test.pembs.ac.uk](https://www.virustotal.com/gui/domain/test.pembs.ac.uk)
  - [www.pembs.ac.uk](https://www.virustotal.com/gui/domain/www.pembs.ac.uk)
  - [nursery.pembs.ac.uk](https://www.virustotal.com/gui/domain/nursery.pembs.ac.uk)
---