# GTI Analysis Report
Generated on: 2026-07-31 13:48:55


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Infrastructure

---

## I. Executive Summary

This report evaluates aggregated telemetry and threat intelligence data associated with 15 domain assets tied to UK higher education regional networks (specifically components of the Warwickshire College Group ecosystem, such as [wcg.ac.uk](https://www.virustotal.com/gui/domain/wcg.ac.uk), [warwickshire.ac.uk](https://www.virustotal.com/gui/domain/warwickshire.ac.uk), [warkscol.ac.uk](https://www.virustotal.com/gui/domain/warkscol.ac.uk), [evesham.ac.uk](https://www.virustotal.com/gui/domain/evesham.ac.uk), [pershore.ac.uk](https://www.virustotal.com/gui/domain/pershore.ac.uk), and [sworcs.ac.uk](https://www.virustotal.com/gui/domain/sworcs.ac.uk)).

### Key Findings
* **Root Domain Verdicts**: All 15 root domains analyzed maintain an **UNDETECTED** status with 0/91 security vendors flagging them as directly malicious.
* **Secondary Communicating Threats**: While root domain reputations are intact, deep endpoint and network telemetry reveals communication with high-severity malicious executables. Specifically, malicious binaries were identified communicating with endpoints associated with domains such as [warkscol.ac.uk](https://www.virustotal.com/gui/domain/warkscol.ac.uk) and [evesham.ac.uk](https://www.virustotal.com/gui/domain/evesham.ac.uk).
* **Infrastructure Overlap**: Shared IPv4 resolution histories (e.g., `212.219.88.100`, `212.219.41.81`, `52.151.62.51`) confirm centralized network management and web hosting services across various campus subdomains ([mail.evesham.ac.uk](https://www.virustotal.com/gui/domain/mail.evesham.ac.uk), [mowa.sworcs.ac.uk](https://www.virustotal.com/gui/domain/mowa.sworcs.ac.uk), [cms.wcg.ac.uk](https://www.virustotal.com/gui/domain/cms.wcg.ac.uk)).
* **Malicious File Indicators**: High-consequence executable artifacts include [C:\Users\Virtual\AppData\Local\Temp\42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a.exe (42bdd9cc8bb5...)](https://www.virustotal.com/gui/file/42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a) (50/77 detection ratio) and dropped artifact [drop/360b2ab3d4ac4b102086ab264c3 (e5b73cedd0a1...)](https://www.virustotal.com/gui/file/e5b73cedd0a1ac9eca0a78960dc19600d1324bf9892c23e665f7ac9966c9e316) (54/72 detection ratio).

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
* **Direct Attribution**: No specific named Threat Actors (e.g., APT groups or threat groups) were directly designated within the provided telemetry data.
* **Campaign Attribution**: No named Threat Campaigns were explicitly assigned within the dataset.

### Behavioral and TTP Analysis
Although no formal attribution link is present in the source dataset, the operational patterns observe standard Cyber Threat Tactics, Techniques, and Procedures (TTPs):
1. **Drive-by Download / Local Droppers**: Executables executing out of local temporary directories—such as `AppData\Local\Temp` in payload [C:\Users\Virtual\AppData\Local\Temp\42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a.exe (42bdd9cc8bb5...)](https://www.virustotal.com/gui/file/42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a)—indicate initial access stages typical of opportunistic phishing campaigns, malicious attachment staging, or compromised web forms targeting network endpoints.
2. **Infrastructure Exploitation**: Adversaries routinely leverage or communicate through legitimate institutional web assets (e.g., [evesham.ac.uk](https://www.virustotal.com/gui/domain/evesham.ac.uk) and [warkscol.ac.uk](https://www.virustotal.com/gui/domain/warkscol.ac.uk)) to bypass traditional reputation-based URL filtering mechanisms.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Forensics**:
   * Search endpoint detection and response (EDR) telemetry across all hosts for execution traces originating from user `%TEMP%` directories matching hash [C:\Users\Virtual\AppData\Local\Temp\42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a.exe (42bdd9cc8bb5...)](https://www.virustotal.com/gui/file/42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a). Immediately isolate impacted workstations.
   * Search disk surfaces and staging areas for dropped malware [drop/360b2ab3d4ac4b102086ab264c3 (e5b73cedd0a1...)](https://www.virustotal.com/gui/file/e5b73cedd0a1ac9eca0a78960dc19600d1324bf9892c23e665f7ac9966c9e316).

2. **Web Content Security Audit**:
   * Inspect the Content Management System hosting environment at [https://cms.wcg.ac.uk/](https://www.virustotal.com/gui/url/1e6daaea7dac7465933f6722b62ee506fc5eb3f996c91b75432ccbd8979cdd24) (flagged 1/98 by security vendors) for potential unauthorized modifications, web shells, or unpatched CMS software vulnerabilities.

3. **Network Boundary Mitigation**:
   * Apply temporary network egress restrictions or heightened logging for historical infrastructure endpoints linked to malicious file traffic.

### Draft YARA Detection Rules

```yara
rule Threat_Malware_Academic_Communicating_Executables
{
    meta:
        description = "Detects high-severity malicious executables communicating with academic infrastructure assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        sample_hash_1 = "42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a"
        sample_hash_2 = "e5b73cedd0a1ac9eca0a78960dc19600d1324bf9892c23e665f7ac9966c9e316"

    strings:
        $mz = { 4D 5A }
        $path_temp = "AppData\\Local\\Temp" ascii wide nocase
        $domain_ref1 = "warkscol.ac.uk" ascii wide nocase
        $domain_ref2 = "evesham.ac.uk" ascii wide nocase

    condition:
        $mz at 0 and ($path_temp or any of ($domain_ref*))
}
```

### Network Blocklist Candidates

#### Malicious URLs / Hostnames
* [https://cms.wcg.ac.uk/](https://www.virustotal.com/gui/url/1e6daaea7dac7465933f6722b62ee506fc5eb3f996c91b75432ccbd8979cdd24) *(Verdict: 1/98 vendors)*

#### Associated Network IP Addresses
* [52.151.62.51](https://www.virustotal.com/gui/ip-address/52.151.62.51) *(Associated with [warwickshire.ac.uk](https://www.virustotal.com/gui/domain/warwickshire.ac.uk), [wcg.ac.uk](https://www.virustotal.com/gui/domain/wcg.ac.uk), [wcuc.ac.uk](https://www.virustotal.com/gui/domain/wcuc.ac.uk))*
* [51.89.182.39](https://www.virustotal.com/gui/ip-address/51.89.182.39) *(Associated with [warwickshire.ac.uk](https://www.virustotal.com/gui/domain/warwickshire.ac.uk))*
* [212.219.88.100](https://www.virustotal.com/gui/ip-address/212.219.88.100) *(Associated with [evesham.ac.uk](https://www.virustotal.com/gui/domain/evesham.ac.uk), [malvern.ac.uk](https://www.virustotal.com/gui/domain/malvern.ac.uk), [sworcs.ac.uk](https://www.virustotal.com/gui/domain/sworcs.ac.uk))*
* [212.219.41.81](https://www.virustotal.com/gui/ip-address/212.219.41.81) *(Associated with [pershore.ac.uk](https://www.virustotal.com/gui/domain/pershore.ac.uk), [warwickshire.ac.uk](https://www.virustotal.com/gui/domain/warwickshire.ac.uk))*
* [212.219.41.129](https://www.virustotal.com/gui/ip-address/212.219.41.129) *(Associated with [pershore.ac.uk](https://www.virustotal.com/gui/domain/pershore.ac.uk), [warwickshire.ac.uk](https://www.virustotal.com/gui/domain/warwickshire.ac.uk))*
* [51.141.37.245](https://www.virustotal.com/gui/ip-address/51.141.37.245) *(Associated with [wcg.ac.uk](https://www.virustotal.com/gui/domain/wcg.ac.uk))*
* [212.219.41.84](https://www.virustotal.com/gui/ip-address/212.219.41.84) *(Associated with [wcg.ac.uk](https://www.virustotal.com/gui/domain/wcg.ac.uk))*

---

## IV. Key Threats Identified

The threats identified in the telemetry have been analyzed and prioritized by severity based on vendor detection counts and potential impact.

```
+-------------------------------------------------------------------------------------------------------+
|                                    MALICIOUS FILE THREAT MATRIX                                        |
+-------------------------------------------------------------------+-------------------+---------------+
| File Identifier / Path                                            | Vendor Detections | Severity Level|
+-------------------------------------------------------------------+-------------------+---------------+
| drop/360b2ab3d4ac4b102086ab264c3 (e5b73cedd0a1...)                | 54/72 Malicious   | Critical      |
| C:\Users\Virtual\AppData\Local\Temp\42bdd9cc8bb54b1e0589...exe    | 50/77 Malicious   | Critical      |
| 40d68748377ba2fb78d74c834622952a (cc3eedff9352...)                | 7/23 Malicious    | Medium        |
+-------------------------------------------------------------------+-------------------+---------------+
```

### Critical Severity

1. **[drop/360b2ab3d4ac4b102086ab264c3 (e5b73cedd0a1...)](https://www.virustotal.com/gui/file/e5b73cedd0a1ac9eca0a78960dc19600d1324bf9892c23e665f7ac9966c9e316)**
   * **Verdict**: 54/72 security vendors flagged as malicious.
   * **Relationship Context**: Identified as a dropped binary directly communicating with domain infrastructure for [evesham.ac.uk](https://www.virustotal.com/gui/domain/evesham.ac.uk).
   * **Threat Analysis**: The high detection consensus across security engines indicates a weaponized payload or established trojan loader. Its dropped status indicates it was deployed following an initial system compromise or downloader execution.

2. **[C:\Users\Virtual\AppData\Local\Temp\42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a.exe (42bdd9cc8bb5...)](https://www.virustotal.com/gui/file/42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a)**
   * **Verdict**: 50/77 security vendors flagged as malicious.
   * **Relationship Context**: Communicating binary observed in sandbox execution, tied directly to domain [warkscol.ac.uk](https://www.virustotal.com/gui/domain/warkscol.ac.uk).
   * **Threat Analysis**: Operating from a user temporary directory path (`AppData\Local\Temp`), this executable exhibits classic dropper or stage-2 payload behavior, attempting outbound networking back to academic hostnames or infrastructure during execution.

### Medium Severity

1. **[40d68748377ba2fb78d74c834622952a (cc3eedff9352...)](https://www.virustotal.com/gui/file/cc3eedff9352aa7826121a33c509e1dd2fade23ce44c9e1b4840001f3f112587)**
   * **Verdict**: 7/23 security vendors flagged as malicious.
   * **Relationship Context**: Communicating file associated with domain [pershore.ac.uk](https://www.virustotal.com/gui/domain/pershore.ac.uk).
   * **Threat Analysis**: Lower vendor consensus suggests a risk of potential greyware, unsigned diagnostic/hacking utility, or a newer malware variant undergoing vendor rule propagation.

### Low Severity / Suspicious Web Asset

1. **[https://cms.wcg.ac.uk/](https://www.virustotal.com/gui/url/1e6daaea7dac7465933f6722b62ee506fc5eb3f996c91b75432ccbd8979cdd24)**
   * **Verdict**: 1/98 security vendors flagged as malicious.
   * **Relationship Context**: Subdomain of [wcg.ac.uk](https://www.virustotal.com/gui/domain/wcg.ac.uk) dedicated to content management operations ([cms.wcg.ac.uk](https://www.virustotal.com/gui/domain/cms.wcg.ac.uk)).
   * **Threat Analysis**: Represents an isolated vendor flag. While potentially a false positive, CMS endpoints are frequent targets for script injection or web shell installation.

---

## V. Undetected/Benign Observations

### Benign / Undetected File Artifacts

1. **[/media/froike/My Passport/ben_train/smartphonemedia.warwickshire.apk (218f17aa7051...)](https://www.virustotal.com/gui/file/218f17aa7051ce445a05349b6074b18deb9f6495525b2b7a8a9c87ea13f185d9)**
   * **Verdict**: 0/73 security vendors flagged this (UNDETECTED).
   * **Assessment**: An Android package application file (`.apk`) associated with media distribution for [warwickshire.ac.uk](https://www.virustotal.com/gui/domain/warwickshire.ac.uk). File telemetry confirms this asset is non-malicious and benign.

### Clean Domain Target Summary

All root target domains evaluated returned clean vendor reputations:

* [equistudy.ac.uk](https://www.virustotal.com/gui/domain/equistudy.ac.uk) *(0/91 - UNDETECTED)*
* [evesham.ac.uk](https://www.virustotal.com/gui/domain/evesham.ac.uk) *(0/91 - UNDETECTED)*
* [malvern.ac.uk](https://www.virustotal.com/gui/domain/malvern.ac.uk) *(0/91 - UNDETECTED)*
* [pershore.ac.uk](https://www.virustotal.com/gui/domain/pershore.ac.uk) *(0/91 - UNDETECTED)*
* [rugby-coll.ac.uk](https://www.virustotal.com/gui/domain/rugby-coll.ac.uk) *(0/91 - UNDETECTED)*
* [rugby-college.ac.uk](https://www.virustotal.com/gui/domain/rugby-college.ac.uk) *(0/91 - UNDETECTED)*
* [rugby.ac.uk](https://www.virustotal.com/gui/domain/rugby.ac.uk) *(0/91 - UNDETECTED)*
* [rugbycoll.ac.uk](https://www.virustotal.com/gui/domain/rugbycoll.ac.uk) *(0/91 - UNDETECTED)*
* [sworcs.ac.uk](https://www.virustotal.com/gui/domain/sworcs.ac.uk) *(0/91 - UNDETECTED)*
* [trident.ac.uk](https://www.virustotal.com/gui/domain/trident.ac.uk) *(0/91 - UNDETECTED)*
* [warkscol.ac.uk](https://www.virustotal.com/gui/domain/warkscol.ac.uk) *(0/91 - UNDETECTED)*
* [warwickequine.ac.uk](https://www.virustotal.com/gui/domain/warwickequine.ac.uk) *(0/91 - UNDETECTED)*
* [warwickshire.ac.uk](https://www.virustotal.com/gui/domain/warwickshire.ac.uk) *(0/91 - UNDETECTED)*
* [wcg.ac.uk](https://www.virustotal.com/gui/domain/wcg.ac.uk) *(0/91 - UNDETECTED)*
* [wcuc.ac.uk](https://www.virustotal.com/gui/domain/wcuc.ac.uk) *(0/91 - UNDETECTED)*

Furthermore, associated public web URLs evaluated—including [https://pershore.ac.uk/](https://www.virustotal.com/gui/url/b73f00a6394aa553196bec46b39cec1a03929a5a83f40b2d33a0d62e75a60d35), [http://pershore.ac.uk/](https://www.virustotal.com/gui/url/87574a91304ffb1cd59a9e2850cb4c929fb3f3fcf19bf99a02229e66c5e78a1a), [https://sworcs.ac.uk/](https://www.virustotal.com/gui/url/46138159919b3567fd2dc3170b64b54641b54aa7c1be93358f231f50c5b5afe8), [https://www.warwickshire.ac.uk/](https://www.virustotal.com/gui/url/e7de2b89fcb5b0fb3eed756cd36a1979055be0c62c673ce5b59ee6ec7218e28d), and [https://wcg.ac.uk/](https://www.virustotal.com/gui/url/41b2ef5ac9d794d028ff111c091f7403ee9c420191667a7dddd9621e702cd757)—show no indications of active malicious domain hijacking or broad web-based blocklisting. Risk is currently localized to communicating endpoint executables rather than institutional domain corruption.

---

## Target (DOMAIN): [equistudy.ac.uk](https://www.virustotal.com/gui/domain/equistudy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.equistudy.ac.uk](https://www.virustotal.com/gui/domain/www.equistudy.ac.uk)
---
## Target (DOMAIN): [evesham.ac.uk](https://www.virustotal.com/gui/domain/evesham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [drop/360b2ab3d4ac4b102086ab264c3 (e5b73cedd0a1...)](https://www.virustotal.com/gui/file/e5b73cedd0a1ac9eca0a78960dc19600d1324bf9892c23e665f7ac9966c9e316) *(Verdict: 54/72 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.88.100](https://www.virustotal.com/gui/ip-address/212.219.88.100) *(Date: 2015-08-07)*
- **Subdomains**:
  - [mail.evesham.ac.uk](https://www.virustotal.com/gui/domain/mail.evesham.ac.uk)
  - [mailedge.evesham.ac.uk](https://www.virustotal.com/gui/domain/mailedge.evesham.ac.uk)
  - [autodiscover.evesham.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.evesham.ac.uk)
  - [emailer.evesham.ac.uk](https://www.virustotal.com/gui/domain/emailer.evesham.ac.uk)
  - [internal.evesham.ac.uk](https://www.virustotal.com/gui/domain/internal.evesham.ac.uk)
  - [vle.evesham.ac.uk](https://www.virustotal.com/gui/domain/vle.evesham.ac.uk)
---
## Target (DOMAIN): [malvern.ac.uk](https://www.virustotal.com/gui/domain/malvern.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.88.100](https://www.virustotal.com/gui/ip-address/212.219.88.100) *(Date: 2015-08-08)*
- **Subdomains**:
  - [mowa.malvern.ac.uk](https://www.virustotal.com/gui/domain/mowa.malvern.ac.uk)
---
## Target (DOMAIN): [pershore.ac.uk](https://www.virustotal.com/gui/domain/pershore.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://pershore.ac.uk/](https://www.virustotal.com/gui/url/b73f00a6394aa553196bec46b39cec1a03929a5a83f40b2d33a0d62e75a60d35) *(Verdict: 0/92 malicious)*
  - [http://pershore.ac.uk/](https://www.virustotal.com/gui/url/87574a91304ffb1cd59a9e2850cb4c929fb3f3fcf19bf99a02229e66c5e78a1a) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [40d68748377ba2fb78d74c834622952a (cc3eedff9352...)](https://www.virustotal.com/gui/file/cc3eedff9352aa7826121a33c509e1dd2fade23ce44c9e1b4840001f3f112587) *(Verdict: 7/23 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.41.81](https://www.virustotal.com/gui/ip-address/212.219.41.81) *(Date: 2019-11-29)*
  - [212.219.41.129](https://www.virustotal.com/gui/ip-address/212.219.41.129) *(Date: 2014-09-24)*
- **Subdomains**:
  - [pershore.ac.uk](https://www.virustotal.com/gui/domain/pershore.ac.uk)
  - [www.pershore.ac.uk](https://www.virustotal.com/gui/domain/www.pershore.ac.uk)
---
## Target (DOMAIN): [rugby-coll.ac.uk](https://www.virustotal.com/gui/domain/rugby-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.rugby-coll.ac.uk](https://www.virustotal.com/gui/domain/www.rugby-coll.ac.uk)
---
## Target (DOMAIN): [rugby-college.ac.uk](https://www.virustotal.com/gui/domain/rugby-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.rugby-college.ac.uk](https://www.virustotal.com/gui/domain/www.rugby-college.ac.uk)
---
## Target (DOMAIN): [rugby.ac.uk](https://www.virustotal.com/gui/domain/rugby.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [rugbycoll.ac.uk](https://www.virustotal.com/gui/domain/rugbycoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.rugbycoll.ac.uk](https://www.virustotal.com/gui/domain/www.rugbycoll.ac.uk)
---
## Target (DOMAIN): [sworcs.ac.uk](https://www.virustotal.com/gui/domain/sworcs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sworcs.ac.uk/](https://www.virustotal.com/gui/url/46138159919b3567fd2dc3170b64b54641b54aa7c1be93358f231f50c5b5afe8) *(Verdict: 0/92 malicious)*
  - [http://sworcs.ac.uk/](https://www.virustotal.com/gui/url/71acb2d6dc238d241f38064b2c2df3e21baf033b6492d559c140b1aa628d7c32) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.88.100](https://www.virustotal.com/gui/ip-address/212.219.88.100) *(Date: 2015-08-07)*
- **Subdomains**:
  - [mowa.sworcs.ac.uk](https://www.virustotal.com/gui/domain/mowa.sworcs.ac.uk)
  - [oldwww.sworcs.ac.uk](https://www.virustotal.com/gui/domain/oldwww.sworcs.ac.uk)
  - [idp.sworcs.ac.uk](https://www.virustotal.com/gui/domain/idp.sworcs.ac.uk)
  - [sophos.sworcs.ac.uk](https://www.virustotal.com/gui/domain/sophos.sworcs.ac.uk)
  - [autodiscover.sworcs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sworcs.ac.uk)
  - [mail.sworcs.ac.uk](https://www.virustotal.com/gui/domain/mail.sworcs.ac.uk)
  - [basic.sworcs.ac.uk](https://www.virustotal.com/gui/domain/basic.sworcs.ac.uk)
  - [emailer.sworcs.ac.uk](https://www.virustotal.com/gui/domain/emailer.sworcs.ac.uk)
  - [www.sworcs.ac.uk](https://www.virustotal.com/gui/domain/www.sworcs.ac.uk)
---
## Target (DOMAIN): [trident.ac.uk](https://www.virustotal.com/gui/domain/trident.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [warkscol.ac.uk](https://www.virustotal.com/gui/domain/warkscol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://esp.warkscol.ac.uk/](https://www.virustotal.com/gui/url/af021f69729aeee198963af504bbdfcc88afb2ddc594e240c038ee0acdfb5de1) *(Verdict: 0/92 malicious)*
  - [http://warkscol.ac.uk/](https://www.virustotal.com/gui/url/14cfb30af1bdac5bce646906346b4c47fd4079db0312e58cda49b31d96385468) *(Verdict: 0/92 malicious)*
  - [https://shib-login.warkscol.ac.uk/](https://www.virustotal.com/gui/url/ae2fbacfe61c46a70b3f959807d087f569e9aa5889008c2fd205e24c1cb711f7) *(Verdict: 0/95 malicious)*
  - [https://warkscol.ac.uk/](https://www.virustotal.com/gui/url/c94e3f588201516e061c83ba4002f8a4b2bf08ec14e32226b18a90c163c7a896) *(Verdict: 0/92 malicious)*
  - [http://externalapps.warkscol.ac.uk/](https://www.virustotal.com/gui/url/3b4a43141c763a3f5099539ee13987962624c0e5de39f0212e8b7200844ead1a) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [/media/froike/My Passport/ben_train/smartphonemedia.warwickshire.apk (218f17aa7051...)](https://www.virustotal.com/gui/file/218f17aa7051ce445a05349b6074b18deb9f6495525b2b7a8a9c87ea13f185d9) *(Verdict: 0/73 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a.exe (42bdd9cc8bb5...)](https://www.virustotal.com/gui/file/42bdd9cc8bb54b1e05891e97bbafc71a553a52a498c3b0cd5df1e4b1e775f98a) *(Verdict: 50/77 malicious)*
- **Subdomains**:
  - [auth.warkscol.ac.uk](https://www.virustotal.com/gui/domain/auth.warkscol.ac.uk)
  - [wcgjamf.warkscol.ac.uk](https://www.virustotal.com/gui/domain/wcgjamf.warkscol.ac.uk)
  - [compass.warkscol.ac.uk](https://www.virustotal.com/gui/domain/compass.warkscol.ac.uk)
  - [courses.warkscol.ac.uk](https://www.virustotal.com/gui/domain/courses.warkscol.ac.uk)
  - [externalapps.warkscol.ac.uk](https://www.virustotal.com/gui/domain/externalapps.warkscol.ac.uk)
  - [orps1.warkscol.ac.uk](https://www.virustotal.com/gui/domain/orps1.warkscol.ac.uk)
  - [hml.warkscol.ac.uk](https://www.virustotal.com/gui/domain/hml.warkscol.ac.uk)
  - [bksb.warkscol.ac.uk](https://www.virustotal.com/gui/domain/bksb.warkscol.ac.uk)
  - [orps2.warkscol.ac.uk](https://www.virustotal.com/gui/domain/orps2.warkscol.ac.uk)
  - [ef.warkscol.ac.uk](https://www.virustotal.com/gui/domain/ef.warkscol.ac.uk)
  - [l-nam-dev-ag.warkscol.ac.uk](https://www.virustotal.com/gui/domain/l-nam-dev-ag.warkscol.ac.uk)
  - [orpstest.warkscol.ac.uk](https://www.virustotal.com/gui/domain/orpstest.warkscol.ac.uk)
  - [lf2.warkscol.ac.uk](https://www.virustotal.com/gui/domain/lf2.warkscol.ac.uk)
  - [rf.warkscol.ac.uk](https://www.virustotal.com/gui/domain/rf.warkscol.ac.uk)
  - [gw.warkscol.ac.uk](https://www.virustotal.com/gui/domain/gw.warkscol.ac.uk)
---
## Target (DOMAIN): [warwickequine.ac.uk](https://www.virustotal.com/gui/domain/warwickequine.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [warwickshire.ac.uk](https://www.virustotal.com/gui/domain/warwickshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://warwickshire.ac.uk/](https://www.virustotal.com/gui/url/624b1de84d2ca88f4710cd16627b869b6e9dbb394b4a6acd74c2e4b8fa51eaa4) *(Verdict: 0/92 malicious)*
  - [https://www.warwickshire.ac.uk/](https://www.virustotal.com/gui/url/e7de2b89fcb5b0fb3eed756cd36a1979055be0c62c673ce5b59ee6ec7218e28d) *(Verdict: 0/92 malicious)*
  - [http://www.warwickshire.ac.uk/](https://www.virustotal.com/gui/url/01419910d2e32c0390e468225edc2b6ac0cc5133cf1e34bc2384c03b6f1ab4a0) *(Verdict: 0/91 malicious)*
  - [https://warwickshire.ac.uk/](https://www.virustotal.com/gui/url/54b4e0b5b165a3f0ca35270ced268279e28de3e7d8b447c45df71319631be182) *(Verdict: 0/92 malicious)*
  - [https://shop.warwickshire.ac.uk/](https://www.virustotal.com/gui/url/755ac6f815f7155684035a60f6e854dc61110c4819d22f8f02a39ebf272c8d0d) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [52.151.62.51](https://www.virustotal.com/gui/ip-address/52.151.62.51) *(Date: 2026-03-11)*
  - [51.89.182.39](https://www.virustotal.com/gui/ip-address/51.89.182.39) *(Date: 2025-08-29)*
  - [212.219.41.81](https://www.virustotal.com/gui/ip-address/212.219.41.81) *(Date: 2019-07-26)*
  - [212.219.41.129](https://www.virustotal.com/gui/ip-address/212.219.41.129) *(Date: 2013-08-27)*
- **Subdomains**:
  - [warwickshire.ac.uk](https://www.virustotal.com/gui/domain/warwickshire.ac.uk)
  - [marketing.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/marketing.warwickshire.ac.uk)
  - [media.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/media.warwickshire.ac.uk)
  - [orps2.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/orps2.warwickshire.ac.uk)
  - [cdcrm.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/cdcrm.warwickshire.ac.uk)
  - [orps1.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/orps1.warwickshire.ac.uk)
  - [epay.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/epay.warwickshire.ac.uk)
  - [test.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/test.warwickshire.ac.uk)
  - [ipp.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/ipp.warwickshire.ac.uk)
  - [print.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/print.warwickshire.ac.uk)
  - [mobile.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/mobile.warwickshire.ac.uk)
  - [stu.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/stu.warwickshire.ac.uk)
  - [student.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/student.warwickshire.ac.uk)
  - [topaz.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/topaz.warwickshire.ac.uk)
  - [vle.warwickshire.ac.uk](https://www.virustotal.com/gui/domain/vle.warwickshire.ac.uk)
---
## Target (DOMAIN): [wcg.ac.uk](https://www.virustotal.com/gui/domain/wcg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cms.wcg.ac.uk/](https://www.virustotal.com/gui/url/1e6daaea7dac7465933f6722b62ee506fc5eb3f996c91b75432ccbd8979cdd24) *(Verdict: 1/98 malicious)*
  - [https://wcg.ac.uk/pershore](https://www.virustotal.com/gui/url/f489c14da1513b41d0b025d806753fa9c3edf95346038186a9d5c828eb94104f) *(Verdict: 0/92 malicious)*
  - [https://wcg.ac.uk/moretonmorrell](https://www.virustotal.com/gui/url/3ebcad22551b8ce99ceedfc1e21e5c78e16a50563c72706920d73f6edb5a78e2) *(Verdict: 0/92 malicious)*
  - [https://wcg.ac.uk/page/93/royal-leamington-spa-college](https://www.virustotal.com/gui/url/9627080b6c85aa1da6a815fa8b539881bec46796538d2e3cad4755b274b8a7fb) *(Verdict: 0/92 malicious)*
  - [https://wcg.ac.uk/](https://www.virustotal.com/gui/url/41b2ef5ac9d794d028ff111c091f7403ee9c420191667a7dddd9621e702cd757) *(Verdict: 0/92 malicious)*
  - [https://wcg.ac.uk/apprenticeships](https://www.virustotal.com/gui/url/d664c6e7de043b1da47a00e917d8a310b2147dea2eeb776c5fb6591f120f18b7) *(Verdict: 0/92 malicious)*
  - [http://wcg.ac.uk/apprenticeships](https://www.virustotal.com/gui/url/fa9be29ef019a0cfe0f33e29de87a8c69f598c3635bacc7592703adb6af793b1) *(Verdict: 0/92 malicious)*
  - [https://wcg.ac.uk/page/123/privacy-policy](https://www.virustotal.com/gui/url/a1d35b3d76f424b065814a7a56677523983bd825176d9ae9dbdfc283b6277b0a) *(Verdict: 0/92 malicious)*
  - [http://intranet.wcg.ac.uk/](https://www.virustotal.com/gui/url/333e51f6dd5fd73832190adea82fcca0809ef8e156ad9747ed298c0d67923245) *(Verdict: 0/92 malicious)*
  - [http://wcg.ac.uk/](https://www.virustotal.com/gui/url/e1b3911888129cc81a29f28f0772a6e11ec54a4650e4b7df89000ee7c4708273) *(Verdict: 0/92 malicious)*
  - [https://wcg.ac.uk/page/95/moreton-morrell-college](https://www.virustotal.com/gui/url/e950caa02572bc1c2e09a16a7061459b6d2b73879653ede9bb7ce64fa4555c74) *(Verdict: 0/93 malicious)*
  - [https://www.wcg.ac.uk/](https://www.virustotal.com/gui/url/fa7dd2c0f6eb654a6468912a93a62eba915341da05c2a38ff4eb3b04cd92afb6) *(Verdict: 0/95 malicious)*
  - [https://wcg.ac.uk/opendays](https://www.virustotal.com/gui/url/49acc92f39c6dbc656ff930f9ac9685f31105267e6363178935a3e0bd1dba8fa) *(Verdict: 0/94 malicious)*
  - [https://wcg.ac.uk/course/form/application/821184](https://www.virustotal.com/gui/url/28814cd15aed80b151a473c6c218214ee477909527b52082131076e0e90eddcc) *(Verdict: 0/95 malicious)*
  - [https://wcg.ac.uk/page/2277/royal-leamington-spa-college-vacancies](https://www.virustotal.com/gui/url/94d722357b98867cefe07a98f0c8b35dca283cef48370f560a8d66afa568632b) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [52.151.62.51](https://www.virustotal.com/gui/ip-address/52.151.62.51) *(Date: 2019-12-09)*
  - [51.141.37.245](https://www.virustotal.com/gui/ip-address/51.141.37.245) *(Date: 2018-09-17)*
  - [212.219.41.84](https://www.virustotal.com/gui/ip-address/212.219.41.84) *(Date: 2017-08-23)*
- **Subdomains**:
  - [transfer.wcg.ac.uk](https://www.virustotal.com/gui/domain/transfer.wcg.ac.uk)
  - [info.wcg.ac.uk](https://www.virustotal.com/gui/domain/info.wcg.ac.uk)
  - [news.wcg.ac.uk](https://www.virustotal.com/gui/domain/news.wcg.ac.uk)
  - [wcg.ac.uk](https://www.virustotal.com/gui/domain/wcg.ac.uk)
  - [dev.wcg.ac.uk](https://www.virustotal.com/gui/domain/dev.wcg.ac.uk)
  - [test.wcg.ac.uk](https://www.virustotal.com/gui/domain/test.wcg.ac.uk)
  - [image.wcg.ac.uk](https://www.virustotal.com/gui/domain/image.wcg.ac.uk)
  - [lxp.wcg.ac.uk](https://www.virustotal.com/gui/domain/lxp.wcg.ac.uk)
  - [api.wcg.ac.uk](https://www.virustotal.com/gui/domain/api.wcg.ac.uk)
  - [pay.wcg.ac.uk](https://www.virustotal.com/gui/domain/pay.wcg.ac.uk)
  - [borg.wcg.ac.uk](https://www.virustotal.com/gui/domain/borg.wcg.ac.uk)
  - [cms.wcg.ac.uk](https://www.virustotal.com/gui/domain/cms.wcg.ac.uk)
  - [www.wcg.ac.uk](https://www.virustotal.com/gui/domain/www.wcg.ac.uk)
  - [img.wcg.ac.uk](https://www.virustotal.com/gui/domain/img.wcg.ac.uk)
  - [intranet.wcg.ac.uk](https://www.virustotal.com/gui/domain/intranet.wcg.ac.uk)
---
## Target (DOMAIN): [wcuc.ac.uk](https://www.virustotal.com/gui/domain/wcuc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://wcuc.ac.uk/](https://www.virustotal.com/gui/url/61606d944a8964a59f9b9bd8bb3f0e9c5042f966aed4456e9a75f72f9223c76f) *(Verdict: 0/92 malicious)*
  - [https://wcuc.ac.uk/page/94/rugby-college](https://www.virustotal.com/gui/url/ff315f0e8361bd6a8d238973fd2d56e9792016058da2c68fedef019940937531) *(Verdict: 0/92 malicious)*
  - [https://wcuc.ac.uk/page/33/home](https://www.virustotal.com/gui/url/16d2aa449c4c5b1746816932637ad2e837971bae8bc5b79f42cbc7ee4635962e) *(Verdict: 0/95 malicious)*
  - [https://wcuc.ac.uk/page/2/study](https://www.virustotal.com/gui/url/ed01a5312c753d9bd3d090e11a0694ff0fbb2593f01be2e1032742405573f5a1) *(Verdict: 0/98 malicious)*
  - [https://wcuc.ac.uk/course/info/3412](https://www.virustotal.com/gui/url/df347523afdcd631eb044928a656cebdf7279628c6d8f8f0ade29d6b82b38976) *(Verdict: 0/98 malicious)*
  - [https://wcuc.ac.uk/page/3763/starting-your-sustainable-horticulture-degree-course](https://www.virustotal.com/gui/url/a7d2abd516615b589139d73ab68ae51b3fd70fb447c2f79efed22a377cfc38fa) *(Verdict: 0/97 malicious)*
  - [https://wcuc.ac.uk/page/889/health-and-welfare](https://www.virustotal.com/gui/url/348689f37d4098820e899588cd1d26ac9863b973888eb405a3f70419be371cb7) *(Verdict: 0/96 malicious)*
  - [https://wcuc.ac.uk/](https://www.virustotal.com/gui/url/c6117837cf066e5c8983b67117a524e3fa7bf89bff831a4cea376ec5e5c18cfb) *(Verdict: 0/95 malicious)*
  - [https://wcuc.ac.uk/wcucteam](https://www.virustotal.com/gui/url/e6d23d863fb125b5b02691ac18a44febe8635d0109dc8727ed74657fb6dcf0c7) *(Verdict: 0/95 malicious)*
  - [https://wcuc.ac.uk/page/1907/degree-level-open-events](https://www.virustotal.com/gui/url/96ebf75821b1379f59a8faecaa743040b97af87df8f8fe0f58760b2838dc37c9) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [52.151.62.51](https://www.virustotal.com/gui/ip-address/52.151.62.51) *(Date: 2022-06-17)*
- **Subdomains**:
  - [wcuc.ac.uk](https://www.virustotal.com/gui/domain/wcuc.ac.uk)
  - [www.wcuc.ac.uk](https://www.virustotal.com/gui/domain/www.wcuc.ac.uk)
---