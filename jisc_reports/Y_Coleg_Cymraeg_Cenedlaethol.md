# GTI Analysis Report
Generated on: 2026-07-31 13:50:56


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis of Welsh Academic Infrastructure

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation based on aggregated data collected on **July 31, 2026**. The dataset encompasses seven primary academic domain targets under the UK higher education `.ac.uk` top-level domain associated with Welsh higher education initiatives and the Coleg Cymraeg Cenedlaethol:

1. [aucyfrwngcymraeg.ac.uk](https://www.virustotal.com/gui/domain/aucyfrwngcymraeg.ac.uk)
2. [colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/colegcymraeg.ac.uk)
3. [edwardllwyd.ac.uk](https://www.virustotal.com/gui/domain/edwardllwyd.ac.uk)
4. [mantais.ac.uk](https://www.virustotal.com/gui/domain/mantais.ac.uk)
5. [porth.ac.uk](https://www.virustotal.com/gui/domain/porth.ac.uk)
6. [welshmediumhe.ac.uk](https://www.virustotal.com/gui/domain/welshmediumhe.ac.uk)
7. [yporth.ac.uk](https://www.virustotal.com/gui/domain/yporth.ac.uk)

### Key Findings & Security Posture Overview
* **Consensus Detection Rate**: Across all **91 security engines** evaluated, **0% (0/91)** flagged any of the primary domains as malicious or suspicious.
* **Infrastructure Interconnectivity**: Analysis of IP resolution history reveals shared hosting patterns and infrastructure consolidation. Specifically, [137.44.27.38](https://www.virustotal.com/gui/ip-address/137.44.27.38) serves as a shared host for multiple domains ([aucyfrwngcymraeg.ac.uk](https://www.virustotal.com/gui/domain/aucyfrwngcymraeg.ac.uk), [edwardllwyd.ac.uk](https://www.virustotal.com/gui/domain/edwardllwyd.ac.uk), [mantais.ac.uk](https://www.virustotal.com/gui/domain/mantais.ac.uk), and [welshmediumhe.ac.uk](https://www.virustotal.com/gui/domain/welshmediumhe.ac.uk)). Similarly, [87.237.68.249](https://www.virustotal.com/gui/ip-address/87.237.68.249) is shared between [colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/colegcymraeg.ac.uk) and [porth.ac.uk](https://www.virustotal.com/gui/domain/porth.ac.uk).
* **Associated Artefacts**: One communicating Android application package, [com.colegcymraeg.chwilotydd.apk (861a5e4e9d97...)](https://www.virustotal.com/gui/file/861a5e4e9d97fe39c70ff9cefcaddd7b8567f59499a4245c4a82f0595a59117f), was identified in relationship with [porth.ac.uk](https://www.virustotal.com/gui/domain/porth.ac.uk). The binary is verified clean (**0/71 malicious engines**).
* **Overall Assessment**: **INFORMATIONAL / NONE (BENIGN)**. The evaluated assets represent legitimate, benign educational web services and mobile software infrastructure. No compromised endpoints, malicious communications, or operational risks were observed.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the current threat intelligence dataset, **no known Threat Actors** (APTs, cybercrime groups, or hacktivists) have been attributed to or associated with these assets.

### Campaign Analysis
No active or historical cyber campaigns (e.g., credential harvesting, malware distribution, waterhole attacks) were detected involving the infrastructure under review. The evaluated network resources and subdomains serve operational, administrative, and educational functions for Welsh-medium higher education bodies.

---

## III. Actionable Summary

Although no malicious indicators were detected, proactive defense practices dictate standard operational hygiene, monitoring, and verification routines.

### Prioritized Remediation & Safeguard Steps

1. **Maintain Allowlisting and Monitoring**: Ensure security tools (SIEM/EDR/DNS filters) do not block traffic to these legitimate academic domains. Monitor subdomains such as [myaccount.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/myaccount.colegcymraeg.ac.uk) and [mewngofnodi.porth.ac.uk](https://www.virustotal.com/gui/domain/mewngofnodi.porth.ac.uk) for unusual authentication volume.
2. **Proactive Brand Protection / Typo-Squatting Detection**: Set up domain monitoring for lookalike domains targeting [colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/colegcymraeg.ac.uk) and [porth.ac.uk](https://www.virustotal.com/gui/domain/porth.ac.uk) to prevent potential future phishing campaigns.
3. **Mobile Application Integrity**: Implement application signing verification for official Android releases such as [com.colegcymraeg.chwilotydd.apk (861a5e4e9d97...)](https://www.virustotal.com/gui/file/861a5e4e9d97fe39c70ff9cefcaddd7b8567f59499a4245c4a82f0595a59117f) to detect third-party tampering or illegitimate repackaging.

---

### Proactive YARA Hunting Rule Syntax

The following YARA rule is created as a proactive hunting mechanism to monitor and verify Android applications associated with official Coleg Cymraeg software assets, ensuring binary integrity against potential mobile malware masquerading as legitimate tools.

```yara
rule Hunt_ColegCymraeg_Mobile_App {
    meta:
        description = "Proactive detection rule for official and related Coleg Cymraeg Android software packages"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_hash = "861a5e4e9d97fe39c70ff9cefcaddd7b8567f59499a4245c4a82f0595a59117f"
        reference = "https://www.virustotal.com/gui/file/861a5e4e9d97fe39c70ff9cefcaddd7b8567f59499a4245c4a82f0595a59117f"
        severity = "INFORMATIONAL"
    strings:
        $zip_header = { 50 4B 03 04 }
        $package_id = "com.colegcymraeg.chwilotydd"
        $cert_path = "META-INF/"
    condition:
        $zip_header at 0 and $package_id and $cert_path
}
```

---

### Network Infrastructure Candidates (Allowlist / Monitoring Candidates)

Since **no malicious IPs or domains were identified**, the following infrastructure IOCs are categorized as **Allowlist / Baseline Monitoring Candidates** to prevent false-positive blocks in enterprise networks:

#### Infrastructure IP Addresses
* [137.44.27.38](https://www.virustotal.com/gui/ip-address/137.44.27.38) (Shared Academic Web Server)
* [87.237.68.249](https://www.virustotal.com/gui/ip-address/87.237.68.249) (Host for Coleg Cymraeg & Porth)
* [51.140.117.239](https://www.virustotal.com/gui/ip-address/51.140.117.239) (Cloud/Azure Hosted Asset for Coleg Cymraeg)
* [144.76.62.250](https://www.virustotal.com/gui/ip-address/144.76.62.250) (Porth Infrastructure)
* [137.44.30.52](https://www.virustotal.com/gui/ip-address/137.44.30.52) (Legacy/Academic Infrastructure)
* [137.44.27.30](https://www.virustotal.com/gui/ip-address/137.44.27.30) (Y Porth Server)

#### Core Academic Domains
* [aucyfrwngcymraeg.ac.uk](https://www.virustotal.com/gui/domain/aucyfrwngcymraeg.ac.uk)
* [colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/colegcymraeg.ac.uk)
* [edwardllwyd.ac.uk](https://www.virustotal.com/gui/domain/edwardllwyd.ac.uk)
* [mantais.ac.uk](https://www.virustotal.com/gui/domain/mantais.ac.uk)
* [porth.ac.uk](https://www.virustotal.com/gui/domain/porth.ac.uk)
* [welshmediumhe.ac.uk](https://www.virustotal.com/gui/domain/welshmediumhe.ac.uk)
* [yporth.ac.uk](https://www.virustotal.com/gui/domain/yporth.ac.uk)

---

## IV. Key Threats Identified

The target assets were thoroughly evaluated across engine analysis databases, sandbox execution reports, and threat reputation feeds. Threat findings are categorized below by severity level:

### 🔴 Critical Severity Threats
* **None Detected.** No command-and-control (C2) servers, ransomware, exploit kits, or zero-day threats were found in the dataset.

### 🟠 High Severity Threats
* **None Detected.** No malicious executables, trojans, credential thieves, or active phishing mechanisms were identified.

### 🟡 Medium & Low Severity Threats
* **None Detected.** No adware, riskware, suspicious network calls, or policy-violating applications were identified.

---

## V. Undetected / Benign Observations

A total of 7 domains, 24 individual URLs, 6 IP addresses, and 1 mobile application binary were analyzed. All evaluated targets exhibit **100% benign verdicts**.

### Domain & Network Asset Breakdown

#### 1. [aucyfrwngcymraeg.ac.uk](https://www.virustotal.com/gui/domain/aucyfrwngcymraeg.ac.uk)
* **Verdict**: UNDETECTED (0/91 Engines)
* **Resolved IP**: [137.44.27.38](https://www.virustotal.com/gui/ip-address/137.44.27.38)
* **Associated Web Resources**: [http://aucyfrwngcymraeg.ac.uk/](https://www.virustotal.com/gui/url/23d0477ad34711219e50c436a2e34cbab0539acedfbf10b1863d7276591b536e) (0/97 malicious engines).
* **Subdomains**: [aucyfrwngcymraeg.ac.uk](https://www.virustotal.com/gui/domain/aucyfrwngcymraeg.ac.uk), [www.aucyfrwngcymraeg.ac.uk](https://www.virustotal.com/gui/domain/www.aucyfrwngcymraeg.ac.uk).

#### 2. [colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/colegcymraeg.ac.uk)
* **Verdict**: UNDETECTED (0/91 Engines)
* **Resolved IPs**: [51.140.117.239](https://www.virustotal.com/gui/ip-address/51.140.117.239), [87.237.68.249](https://www.virustotal.com/gui/ip-address/87.237.68.249)
* **Associated Web Resources**:
  * [http://colegcymraeg.ac.uk/](https://www.virustotal.com/gui/url/1d0fb5bfdf3c044bc41022965414a23d53a31665ad2fa15e69e15f33b84f7af6) (0/92)
  * [https://colegcymraeg.ac.uk/](https://www.virustotal.com/gui/url/2b78a2729e623a051e05bb7a9bb9d24bddc13d481e1d0e22b094c6235336c090) (0/92)
  * [https://colegcymraeg.ac.uk/en/pages-a-z-content/awards/](https://www.virustotal.com/gui/url/1ac504f30c1e9dd2c769a6509aab7f56d1c0bb6d287fb6cf7b11170ad97ecccd) (0/92)
  * [https://colegcymraeg.ac.uk/tudalennau-a-y-cynnwys/gwobrau/](https://www.virustotal.com/gui/url/d1a37629d65628a70549745196b6b8679df1011e1c7fe661f7ef537551dca4d5) (0/92)
  * [https://colegcymraeg.ac.uk/myfyrwyr/prifysgol/tystysgrif-sgiliau-iaith/](https://www.virustotal.com/gui/url/92a56758df3dc613729d47385a55b2de11f1e93e744142a550c1dbdfdd7b6f14) (0/93)
  * [https://colegcymraeg.ac.uk/newyddion/newyddion/penodi-llysgenhadon-ol-radd-newydd-i-r-coleg-cymraeg/](https://www.virustotal.com/gui/url/658690ab7938c466fe11023e118c0db8c773650068d2e58432792e208e32cee7) (0/97)
  * [http://www.colegcymraeg.ac.uk/](https://www.virustotal.com/gui/url/9260445cc26f02c87c27fb85da4384a14f91ead478c83e7e61227c9d7a16c98c) (0/97)
  * [https://www.colegcymraeg.ac.uk/](https://www.virustotal.com/gui/url/b027998b96f04afbe2251694a5634703af9f2c214029d6ad080c19a43a14e848) (0/96)
  * [https://colegcymraeg.ac.uk/media/yhlnlwwv/towardscymraeg2050.pdf](https://www.virustotal.com/gui/url/dcb942590f99f824c145d7f069599f78739bed500cf4705d3159c1fa12195587) (0/96)
  * [https://colegcymraeg.ac.uk/tudalennau-a-y-cynnwys/swyddi-a-chyfleoedd-eraill/](https://www.virustotal.com/gui/url/368f4f30ffa7ec03611524defc0b6b4375a20ce631812574822b0a66e3a5edb9) (0/96)
  * [https://colegcymraeg.ac.uk/dolenni-a-i-y/strategaeth-ol-16/](https://www.virustotal.com/gui/url/6fecb3aa042041437dbc64f1e9325db71af821eadb07e70134247397e9da00d9) (0/96)
  * [https://colegcymraeg.ac.uk/en/students/](https://www.virustotal.com/gui/url/2e6dc0787914f264da0f1802c7acb39c684d5079557baec9ff310b42122bdeee) (0/96)
  * [https://colegcymraeg.ac.uk/en/pages-a-z-content/jobs/](https://www.virustotal.com/gui/url/1143e949cbe98cdb8b1db5d6ca93cd3859282870c34948440d7aca8a2ed2740a) (0/96)
  * [https://colegcymraeg.ac.uk/en/pages-a-z-content/honorary-fellows/](https://www.virustotal.com/gui/url/029f2259d891ce3525d22812abfc7b186c538826c8c70bdfe01e8a580a980233) (0/93)
  * [https://colegcymraeg.ac.uk/en/other/about-us/](https://www.virustotal.com/gui/url/6ca1c5bdd04f3c97e3052e8b0d2711aa0f9e73c1b9c1c25e7b425a90b4abf0f7) (0/93)
* **Subdomains Enumerate Standard Academic Portal Services**:
  [tsconnect.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/tsconnect.colegcymraeg.ac.uk), [morrisiaid.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/morrisiaid.colegcymraeg.ac.uk), [myaccount-uat.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/myaccount-uat.colegcymraeg.ac.uk), [fynghyfrif.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/fynghyfrif.colegcymraeg.ac.uk), [myaccount.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/myaccount.colegcymraeg.ac.uk), [web.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/web.colegcymraeg.ac.uk), [hr.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/hr.colegcymraeg.ac.uk), [crm.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/crm.colegcymraeg.ac.uk), [crm1.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/crm1.colegcymraeg.ac.uk), [email.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/email.colegcymraeg.ac.uk), [colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/colegcymraeg.ac.uk), [mewnrwyd.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/mewnrwyd.colegcymraeg.ac.uk), [data.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/data.colegcymraeg.ac.uk), [ciphr.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/ciphr.colegcymraeg.ac.uk), [eduroam.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/eduroam.colegcymraeg.ac.uk).

#### 3. [edwardllwyd.ac.uk](https://www.virustotal.com/gui/domain/edwardllwyd.ac.uk)
* **Verdict**: UNDETECTED (0/91 Engines)
* **Resolved IP**: [137.44.27.38](https://www.virustotal.com/gui/ip-address/137.44.27.38)
* **Subdomains**: [www.edwardllwyd.ac.uk](https://www.virustotal.com/gui/domain/www.edwardllwyd.ac.uk)

#### 4. [mantais.ac.uk](https://www.virustotal.com/gui/domain/mantais.ac.uk)
* **Verdict**: UNDETECTED (0/91 Engines)
* **Resolved IP**: [137.44.27.38](https://www.virustotal.com/gui/ip-address/137.44.27.38)
* **Subdomains**: [www.mantais.ac.uk](https://www.virustotal.com/gui/domain/www.mantais.ac.uk)

#### 5. [porth.ac.uk](https://www.virustotal.com/gui/domain/porth.ac.uk)
* **Verdict**: UNDETECTED (0/91 Engines)
* **Resolved IPs**: [144.76.62.250](https://www.virustotal.com/gui/ip-address/144.76.62.250), [87.237.68.249](https://www.virustotal.com/gui/ip-address/87.237.68.249), [137.44.30.52](https://www.virustotal.com/gui/ip-address/137.44.30.52)
* **Associated Web Resources**:
  * [http://porth.ac.uk/](https://www.virustotal.com/gui/url/1b5301cfc74f30bba4303195e172c2ab53d4083c2bed4e9394742b2d7a5bb04d) (0/92)
  * [https://porth.ac.uk/](https://www.virustotal.com/gui/url/f58b14b3d2816c4cf9177968df11b9dd8b1f513d114dba7de8686b98286081ca) (0/92)
  * [https://llyfrgell.porth.ac.uk/](https://www.virustotal.com/gui/url/34c5474ae32b585bd2cab0afdbf278d1e5d614ac17d42fc9bee889205d07285e) (0/92)
  * [https://www.porth.ac.uk/](https://www.virustotal.com/gui/url/1fec3802894bd41e2838f96e7f1b7939b2f8c1887aa30d59e4ddfc0e632d2c9d) (0/95)
  * [https://xerte.porth.ac.uk/](https://www.virustotal.com/gui/url/65ad71ab8e864adc6b3d1d46a2e3e96fce11b675f599226a71dec526a0538191) (0/98)
  * [http://www.porth.ac.uk/](https://www.virustotal.com/gui/url/893f12b961cf9c31265b678c0d2d429f75e400b6236e8b3122f66dbcfd9daa7b) (0/98)
* **Communicating File**: [com.colegcymraeg.chwilotydd.apk (861a5e4e9d97...)](https://www.virustotal.com/gui/file/861a5e4e9d97fe39c70ff9cefcaddd7b8567f59499a4245c4a82f0595a59117f) (0/71 malicious engines - Verified Benign Mobile Package).
* **Subdomains Enumerate Educational Tools**:
  [porth.ac.uk](https://www.virustotal.com/gui/domain/porth.ac.uk), [blackboard.porth.ac.uk](https://www.virustotal.com/gui/domain/blackboard.porth.ac.uk), [cofrestru.porth.ac.uk](https://www.virustotal.com/gui/domain/cofrestru.porth.ac.uk), [cyfrinair.porth.ac.uk](https://www.virustotal.com/gui/domain/cyfrinair.porth.ac.uk), [mewngofnodi.porth.ac.uk](https://www.virustotal.com/gui/domain/mewngofnodi.porth.ac.uk), [data.porth.ac.uk](https://www.virustotal.com/gui/domain/data.porth.ac.uk), [xerte.porth.ac.uk](https://www.virustotal.com/gui/domain/xerte.porth.ac.uk), [www.porth.ac.uk](https://www.virustotal.com/gui/domain/www.porth.ac.uk), [llyfrgell.porth.ac.uk](https://www.virustotal.com/gui/domain/llyfrgell.porth.ac.uk), [prawf.porth.ac.uk](https://www.virustotal.com/gui/domain/prawf.porth.ac.uk), [wici.porth.ac.uk](https://www.virustotal.com/gui/domain/wici.porth.ac.uk), [adnoddau.porth.ac.uk](https://www.virustotal.com/gui/domain/adnoddau.porth.ac.uk), [api.porth.ac.uk](https://www.virustotal.com/gui/domain/api.porth.ac.uk).

#### 6. [welshmediumhe.ac.uk](https://www.virustotal.com/gui/domain/welshmediumhe.ac.uk)
* **Verdict**: UNDETECTED (0/91 Engines)
* **Resolved IP**: [137.44.27.38](https://www.virustotal.com/gui/ip-address/137.44.27.38)
* **Subdomains**: [www.welshmediumhe.ac.uk](https://www.virustotal.com/gui/domain/www.welshmediumhe.ac.uk)

#### 7. [yporth.ac.uk](https://www.virustotal.com/gui/domain/yporth.ac.uk)
* **Verdict**: UNDETECTED (0/91 Engines)
* **Resolved IP**: [137.44.27.30](https://www.virustotal.com/gui/ip-address/137.44.27.30)

---

## Target (DOMAIN): [aucyfrwngcymraeg.ac.uk](https://www.virustotal.com/gui/domain/aucyfrwngcymraeg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://aucyfrwngcymraeg.ac.uk/](https://www.virustotal.com/gui/url/23d0477ad34711219e50c436a2e34cbab0539acedfbf10b1863d7276591b536e) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [137.44.27.38](https://www.virustotal.com/gui/ip-address/137.44.27.38) *(Date: 2019-12-04)*
- **Subdomains**:
  - [aucyfrwngcymraeg.ac.uk](https://www.virustotal.com/gui/domain/aucyfrwngcymraeg.ac.uk)
  - [www.aucyfrwngcymraeg.ac.uk](https://www.virustotal.com/gui/domain/www.aucyfrwngcymraeg.ac.uk)
---
## Target (DOMAIN): [colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/colegcymraeg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://colegcymraeg.ac.uk/](https://www.virustotal.com/gui/url/1d0fb5bfdf3c044bc41022965414a23d53a31665ad2fa15e69e15f33b84f7af6) *(Verdict: 0/92 malicious)*
  - [https://colegcymraeg.ac.uk/](https://www.virustotal.com/gui/url/2b78a2729e623a051e05bb7a9bb9d24bddc13d481e1d0e22b094c6235336c090) *(Verdict: 0/92 malicious)*
  - [https://colegcymraeg.ac.uk/en/pages-a-z-content/awards/](https://www.virustotal.com/gui/url/1ac504f30c1e9dd2c769a6509aab7f56d1c0bb6d287fb6cf7b11170ad97ecccd) *(Verdict: 0/92 malicious)*
  - [https://colegcymraeg.ac.uk/tudalennau-a-y-cynnwys/gwobrau/](https://www.virustotal.com/gui/url/d1a37629d65628a70549745196b6b8679df1011e1c7fe661f7ef537551dca4d5) *(Verdict: 0/92 malicious)*
  - [https://colegcymraeg.ac.uk/myfyrwyr/prifysgol/tystysgrif-sgiliau-iaith/](https://www.virustotal.com/gui/url/92a56758df3dc613729d47385a55b2de11f1e93e744142a550c1dbdfdd7b6f14) *(Verdict: 0/93 malicious)*
  - [https://colegcymraeg.ac.uk/newyddion/newyddion/penodi-llysgenhadon-ol-radd-newydd-i-r-coleg-cymraeg/](https://www.virustotal.com/gui/url/658690ab7938c466fe11023e118c0db8c773650068d2e58432792e208e32cee7) *(Verdict: 0/97 malicious)*
  - [http://www.colegcymraeg.ac.uk/](https://www.virustotal.com/gui/url/9260445cc26f02c87c27fb85da4384a14f91ead478c83e7e61227c9d7a16c98c) *(Verdict: 0/97 malicious)*
  - [https://www.colegcymraeg.ac.uk/](https://www.virustotal.com/gui/url/b027998b96f04afbe2251694a5634703af9f2c214029d6ad080c19a43a14e848) *(Verdict: 0/96 malicious)*
  - [https://colegcymraeg.ac.uk/media/yhlnlwwv/towardscymraeg2050.pdf](https://www.virustotal.com/gui/url/dcb942590f99f824c145d7f069599f78739bed500cf4705d3159c1fa12195587) *(Verdict: 0/96 malicious)*
  - [https://colegcymraeg.ac.uk/tudalennau-a-y-cynnwys/swyddi-a-chyfleoedd-eraill/](https://www.virustotal.com/gui/url/368f4f30ffa7ec03611524defc0b6b4375a20ce631812574822b0a66e3a5edb9) *(Verdict: 0/96 malicious)*
  - [https://colegcymraeg.ac.uk/dolenni-a-i-y/strategaeth-ol-16/](https://www.virustotal.com/gui/url/6fecb3aa042041437dbc64f1e9325db71af821eadb07e70134247397e9da00d9) *(Verdict: 0/96 malicious)*
  - [https://colegcymraeg.ac.uk/en/students/](https://www.virustotal.com/gui/url/2e6dc0787914f264da0f1802c7acb39c684d5079557baec9ff310b42122bdeee) *(Verdict: 0/96 malicious)*
  - [https://colegcymraeg.ac.uk/en/pages-a-z-content/jobs/](https://www.virustotal.com/gui/url/1143e949cbe98cdb8b1db5d6ca93cd3859282870c34948440d7aca8a2ed2740a) *(Verdict: 0/96 malicious)*
  - [https://colegcymraeg.ac.uk/en/pages-a-z-content/honorary-fellows/](https://www.virustotal.com/gui/url/029f2259d891ce3525d22812abfc7b186c538826c8c70bdfe01e8a580a980233) *(Verdict: 0/93 malicious)*
  - [https://colegcymraeg.ac.uk/en/other/about-us/](https://www.virustotal.com/gui/url/6ca1c5bdd04f3c97e3052e8b0d2711aa0f9e73c1b9c1c25e7b425a90b4abf0f7) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.117.239](https://www.virustotal.com/gui/ip-address/51.140.117.239) *(Date: 2023-05-21)*
  - [87.237.68.249](https://www.virustotal.com/gui/ip-address/87.237.68.249) *(Date: 2019-09-06)*
- **Subdomains**:
  - [tsconnect.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/tsconnect.colegcymraeg.ac.uk)
  - [morrisiaid.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/morrisiaid.colegcymraeg.ac.uk)
  - [myaccount-uat.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/myaccount-uat.colegcymraeg.ac.uk)
  - [fynghyfrif.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/fynghyfrif.colegcymraeg.ac.uk)
  - [myaccount.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/myaccount.colegcymraeg.ac.uk)
  - [web.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/web.colegcymraeg.ac.uk)
  - [hr.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/hr.colegcymraeg.ac.uk)
  - [crm.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/crm.colegcymraeg.ac.uk)
  - [crm1.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/crm1.colegcymraeg.ac.uk)
  - [email.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/email.colegcymraeg.ac.uk)
  - [colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/colegcymraeg.ac.uk)
  - [mewnrwyd.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/mewnrwyd.colegcymraeg.ac.uk)
  - [data.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/data.colegcymraeg.ac.uk)
  - [ciphr.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/ciphr.colegcymraeg.ac.uk)
  - [eduroam.colegcymraeg.ac.uk](https://www.virustotal.com/gui/domain/eduroam.colegcymraeg.ac.uk)
---
## Target (DOMAIN): [edwardllwyd.ac.uk](https://www.virustotal.com/gui/domain/edwardllwyd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [137.44.27.38](https://www.virustotal.com/gui/ip-address/137.44.27.38) *(Date: 2019-12-04)*
- **Subdomains**:
  - [www.edwardllwyd.ac.uk](https://www.virustotal.com/gui/domain/www.edwardllwyd.ac.uk)
---
## Target (DOMAIN): [mantais.ac.uk](https://www.virustotal.com/gui/domain/mantais.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [137.44.27.38](https://www.virustotal.com/gui/ip-address/137.44.27.38) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.mantais.ac.uk](https://www.virustotal.com/gui/domain/www.mantais.ac.uk)
---
## Target (DOMAIN): [porth.ac.uk](https://www.virustotal.com/gui/domain/porth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://porth.ac.uk/](https://www.virustotal.com/gui/url/1b5301cfc74f30bba4303195e172c2ab53d4083c2bed4e9394742b2d7a5bb04d) *(Verdict: 0/92 malicious)*
  - [https://porth.ac.uk/](https://www.virustotal.com/gui/url/f58b14b3d2816c4cf9177968df11b9dd8b1f513d114dba7de8686b98286081ca) *(Verdict: 0/92 malicious)*
  - [https://llyfrgell.porth.ac.uk/](https://www.virustotal.com/gui/url/34c5474ae32b585bd2cab0afdbf278d1e5d614ac17d42fc9bee889205d07285e) *(Verdict: 0/92 malicious)*
  - [https://www.porth.ac.uk/](https://www.virustotal.com/gui/url/1fec3802894bd41e2838f96e7f1b7939b2f8c1887aa30d59e4ddfc0e632d2c9d) *(Verdict: 0/95 malicious)*
  - [https://xerte.porth.ac.uk/](https://www.virustotal.com/gui/url/65ad71ab8e864adc6b3d1d46a2e3e96fce11b675f599226a71dec526a0538191) *(Verdict: 0/98 malicious)*
  - [http://www.porth.ac.uk/](https://www.virustotal.com/gui/url/893f12b961cf9c31265b678c0d2d429f75e400b6236e8b3122f66dbcfd9daa7b) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [com.colegcymraeg.chwilotydd.apk (861a5e4e9d97...)](https://www.virustotal.com/gui/file/861a5e4e9d97fe39c70ff9cefcaddd7b8567f59499a4245c4a82f0595a59117f) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [144.76.62.250](https://www.virustotal.com/gui/ip-address/144.76.62.250) *(Date: 2020-04-23)*
  - [87.237.68.249](https://www.virustotal.com/gui/ip-address/87.237.68.249) *(Date: 2019-09-06)*
  - [137.44.30.52](https://www.virustotal.com/gui/ip-address/137.44.30.52) *(Date: 2015-08-07)*
- **Subdomains**:
  - [porth.ac.uk](https://www.virustotal.com/gui/domain/porth.ac.uk)
  - [blackboard.porth.ac.uk](https://www.virustotal.com/gui/domain/blackboard.porth.ac.uk)
  - [cofrestru.porth.ac.uk](https://www.virustotal.com/gui/domain/cofrestru.porth.ac.uk)
  - [cyfrinair.porth.ac.uk](https://www.virustotal.com/gui/domain/cyfrinair.porth.ac.uk)
  - [mewngofnodi.porth.ac.uk](https://www.virustotal.com/gui/domain/mewngofnodi.porth.ac.uk)
  - [data.porth.ac.uk](https://www.virustotal.com/gui/domain/data.porth.ac.uk)
  - [xerte.porth.ac.uk](https://www.virustotal.com/gui/domain/xerte.porth.ac.uk)
  - [www.porth.ac.uk](https://www.virustotal.com/gui/domain/www.porth.ac.uk)
  - [llyfrgell.porth.ac.uk](https://www.virustotal.com/gui/domain/llyfrgell.porth.ac.uk)
  - [prawf.porth.ac.uk](https://www.virustotal.com/gui/domain/prawf.porth.ac.uk)
  - [wici.porth.ac.uk](https://www.virustotal.com/gui/domain/wici.porth.ac.uk)
  - [adnoddau.porth.ac.uk](https://www.virustotal.com/gui/domain/adnoddau.porth.ac.uk)
  - [api.porth.ac.uk](https://www.virustotal.com/gui/domain/api.porth.ac.uk)
---
## Target (DOMAIN): [welshmediumhe.ac.uk](https://www.virustotal.com/gui/domain/welshmediumhe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [137.44.27.38](https://www.virustotal.com/gui/ip-address/137.44.27.38) *(Date: 2018-06-02)*
- **Subdomains**:
  - [www.welshmediumhe.ac.uk](https://www.virustotal.com/gui/domain/www.welshmediumhe.ac.uk)
---
## Target (DOMAIN): [yporth.ac.uk](https://www.virustotal.com/gui/domain/yporth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [137.44.27.30](https://www.virustotal.com/gui/ip-address/137.44.27.30) *(Date: 2019-08-31)*
---