# GTI Analysis Report
Generated on: 2026-07-31 13:29:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted using VirusTotal/Google Threat Intelligence (GTI) telemetry on the target domain infrastructure belonging to Reaseheath College and University Centre Reaseheath: **[reaseheath.ac.uk](https://www.virustotal.com/gui/domain/reaseheath.ac.uk)** and **[ucreaseheath.ac.uk](https://www.virustotal.com/gui/domain/ucreaseheath.ac.uk)**. 

### Key Findings & Trends:
* **Clean Reputation & Zero Detections**: Across 91 independent security vendor engines, both primary domains—**[reaseheath.ac.uk](https://www.virustotal.com/gui/domain/reaseheath.ac.uk)** and **[ucreaseheath.ac.uk](https://www.virustotal.com/gui/domain/ucreaseheath.ac.uk)**—have a vendor verdict of **0/91 malicious** (**UNDETECTED**, Severity: **NONE**). All evaluated sub-URLs and communication endpoints similarly yielded 0 malicious detections across security engines.
* **Attack Surface & External Exposure**: Although zero malicious indicators (IOCs) or compromised assets were observed, the external infrastructure exposes high-value operational entry points. Notable public subdomains include identity provider systems (**[idp.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/idp.reaseheath.ac.uk)**), remote access services (**[remote.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/remote.reaseheath.ac.uk)**), file transport services (**[ftd.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/ftd.reaseheath.ac.uk)**), and application portals (**[appsproportal.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/appsproportal.reaseheath.ac.uk)**).
* **Infrastructure Footprint**: Historical IP resolutions link the primary domain endpoints to host IPs **[77.68.2.224](https://www.virustotal.com/gui/ip-address/77.68.2.224)**, **[87.106.243.79](https://www.virustotal.com/gui/ip-address/87.106.243.79)**, **[87.106.92.42](https://www.virustotal.com/gui/ip-address/87.106.92.42)**, and **[87.106.243.210](https://www.virustotal.com/gui/ip-address/87.106.243.210)**.

Overall, the analyzed footprint presents a clean security posture with no active malware, command-and-control (C2) activity, or phishing campaigns linked directly to the queried infrastructure.

---

## II. Threat Actors and Campaigns

Based on current GTI telemetry:
* **Attributed Threat Actors**: **None Identified**. No advanced persistent threat (APT) groups or financially motivated threat groups are currently linked to **[reaseheath.ac.uk](https://www.virustotal.com/gui/domain/reaseheath.ac.uk)** or **[ucreaseheath.ac.uk](https://www.virustotal.com/gui/domain/ucreaseheath.ac.uk)**.
* **Active Campaigns**: **None Identified**. There is no evidence of domain spoofing, typosquatting subversions, or compromised host hosting malicious campaigns originating from these domains.

*Risk Assessment Note*: Educational institutions remain frequent targets for credential harvesting, ransomware, and identity-impersonation campaigns. While telemetry confirms zero current malicious involvement, defensive monitoring around authentication endpoints (e.g., **[idp.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/idp.reaseheath.ac.uk)**) should remain active to prevent future exploitation.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps:
1. **Multi-Factor Authentication (MFA) Enforcement**: Secure exposed identity and access portals such as **[idp.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/idp.reaseheath.ac.uk)** and **[remote.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/remote.reaseheath.ac.uk)** with strict phishing-resistant MFA (FIDO2/WebAuthn).
2. **Attack Surface & Subdomain Management**: Conduct routine exposure auditing on non-production or testing subdomains such as **[kxtest.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/kxtest.reaseheath.ac.uk)** to prevent accidental exposure of sensitive databases or staging applications.
3. **Mail Infrastructure Security**: Verify strict enforcement of SPF, DKIM, and DMARC (`p=reject`) on **[mx-wan1.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/mx-wan1.reaseheath.ac.uk)** and **[mx-wan2.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/mx-wan2.reaseheath.ac.uk)** to prevent email spoofing attacks.

### Detection Rule: YARA Draft Policy Rule
Given the absence of malicious binaries in this dataset, the following detection signature is drafted to monitor for potential credential-harvesting artifacts or phishing HTML lures attempting to visually impersonate the identity infrastructure of **[reaseheath.ac.uk](https://www.virustotal.com/gui/domain/reaseheath.ac.uk)**:

```yara
rule Suspicious_Academic_Phishing_Lure {
    meta:
        description = "Detects potential credential harvesting lures targeting academic login infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain = "reaseheath.ac.uk" ascii wide nocase
        $login1 = "type=\"password\"" ascii wide nocase
        $login2 = "Single Sign-On" ascii wide nocase
        $phish_pattern = "submit" ascii wide nocase
    condition:
        uint32(0) != 0x5A4D and $domain and ($login1 or $login2) and $phish_pattern
}
```

### Network Blocklist Candidates
*Note: The following IP resolutions and domains derived from GTI telemetry are currently **BENIGN/CLEAN** (0 detections). They are documented below for perimeter monitoring, traffic baseline validation, and tracking:*

* **Monitored Domains**:
  * **[reaseheath.ac.uk](https://www.virustotal.com/gui/domain/reaseheath.ac.uk)**
  * **[ucreaseheath.ac.uk](https://www.virustotal.com/gui/domain/ucreaseheath.ac.uk)**
* **Monitored Infrastructure IPs**:
  * **[77.68.2.224](https://www.virustotal.com/gui/ip-address/77.68.2.224)**
  * **[87.106.243.79](https://www.virustotal.com/gui/ip-address/87.106.243.79)**
  * **[87.106.92.42](https://www.virustotal.com/gui/ip-address/87.106.92.42)**
  * **[87.106.243.210](https://www.virustotal.com/gui/ip-address/87.106.243.210)**

---

## IV. Key Threats Identified

### Malicious File Analysis:
* **Critical / High / Medium / Low Severity**: **None (0 Threat Indicators)**. 
  No malicious binaries, malware samples, or exploits were identified in connection with the target domains.

### Attack Surface Exposure Analysis (Informational Risk):
While no active malicious threats exist, security analysis of the domain topology reveals several key infrastructure surfaces that require continuous security controls:

| Asset Subdomain | Functional Role | Risk Focus |
| :--- | :--- | :--- |
| **[idp.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/idp.reaseheath.ac.uk)** | Identity Provider Service | SSO / Authentication compromise targets |
| **[remote.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/remote.reaseheath.ac.uk)** | Remote Access Gateway | External access point vulnerability exploitation |
| **[payments.reaseheath.ac.uk](https://www.virustotal.com/gui/url/d1a380183bb4c62af79379ca475410558a6d1cad83056db30498cf2f7f6af7ce)** | Payment Portal | Financial transaction processing & PCI compliance |
| **[ftd.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/ftd.reaseheath.ac.uk)** | File Transport Directory | Potential data ingress/egress risks |
| **[kxtest.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/kxtest.reaseheath.ac.uk)** | Staging / Test Domain | Unpatched development software risks |

---

## V. Undetected/Benign Observations

All 24 queried web URLs and 17 subdomains returned explicit benign/undetected ratings from security vendors.

### Evaluated Benign Content & Purpose:
1. **Primary Institutional Websites**:
   * **[https://reaseheath.ac.uk/](https://www.virustotal.com/gui/url/60a3e4c0bb2bab789018620ae77475520fad7b3d18f5ffa25b6a518ee0d6155d)** (0/92 malicious)
   * **[https://www.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/bd1960896ba4e484a22af18b337c80fa9fdc54fc010500db561b9dd560e79c9d)** (0/95 malicious)
   * **[http://reaseheath.ac.uk/](https://www.virustotal.com/gui/url/19e98fcfda87e8f554bde8a525a5e8a039793651182c6b7878ac4c9bf2f42365)** (0/92 malicious)
   * **[http://www.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/cd99187a13c18f08f3bbc5cb32f4a5a8021546bef6dcca1409c59da60288f611)** (0/98 malicious)
   * **[https://ucreaseheath.ac.uk/](https://www.virustotal.com/gui/url/c17e605dc9a493dde2f2db2419ea51bbdb95561f29f3c26ec1d572282e6cfac0)** (0/98 malicious)
   * **[http://ucreaseheath.ac.uk/](https://www.virustotal.com/gui/url/f0190380f0da6a1f7bf4607cdd788cbdda006c62c15cb56b1d44e29a27d521fd)** (0/96 malicious)

2. **Educational Portals, E-Store & Administrative Subdomains**:
   * **[https://store.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/6a5b180af0349d123873f6d6e29bbb196b3f8a192b565956dafecd8f73ca656a)** & **[http://store.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/03d90dd3d7bc41064ebbc7fe2de954994191ee97e72c398ddfada871ede7320e)** (0/98 malicious)
   * **[https://igo.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/500e7c59d3c0967bb318da875ae905f8a788091541d79e60d401aaec8c355182)** (0/98 malicious)
   * **[https://observer.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/bd3f2326c23a3731915742ea416fa09ce859560f47ebe4a7b274aacaa7ba8fce)** (0/92 malicious)
   * Additional registered subdomains: **[accommodation.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/accommodation.reaseheath.ac.uk)**, **[learn.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/learn.reaseheath.ac.uk)**, **[onegrade.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/onegrade.reaseheath.ac.uk)**, **[onegradeplus.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/onegradeplus.reaseheath.ac.uk)**, **[nps-01.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/nps-01.reaseheath.ac.uk)**, **[nps-02.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/nps-02.reaseheath.ac.uk)**, and **[www.ucreaseheath.ac.uk](https://www.virustotal.com/gui/domain/www.ucreaseheath.ac.uk)**.

3. **Academic Content & Document Resources**:
   * **[https://ucreaseheath.ac.uk/wp-content/uploads/2025/12/UCR-Personal-Statement-Guide-December-2025-v2.pdf](https://www.virustotal.com/gui/url/903c99dc2dc4e32e7d18bc1724c82d9ba5a5ed86fdf60fcba41c5db997ba204e)** (0/98 malicious) - Standard academic PDF guidance document.
   * Course information & Application pages (e.g., **[https://ucreaseheath.ac.uk/how-to-apply/](https://www.virustotal.com/gui/url/07ed8584bf4de5d5088c33b65e4be0de3d97480ed8642d1d0de90b7511b26a85)**, **[https://ucreaseheath.ac.uk/ucr-courses/bsc-hons-veterinary-nursing/](https://www.virustotal.com/gui/url/8fbcfe42d8936a0fc0c880534948e2bc5b85fd45d2c057576be5fbea6715b454)**, **[https://ucreaseheath.ac.uk/ucr-blogs/top-tips-for-completing-your-ucas-application](https://www.virustotal.com/gui/url/c4bc5bd52cb8ec14988cd2c4dd76d7b9a9952447014d56fa8e1c481fa7db1fd0)**, **[https://ucreaseheath.ac.uk/undergraduate-study/international-students/](https://www.virustotal.com/gui/url/aab8e60f1aecef3847a4aef4492887011d48d7d970a9b312cab9e0482d6d3970)**, **[https://ucreaseheath.ac.uk/why-ucr/](https://www.virustotal.com/gui/url/3edae570636d0c5f570b6515d5eb7e0eb4388b4f3bfd64f3e46003361184af62)**, **[https://ucreaseheath.ac.uk/ucr-courses/bsc-canine-clinical-behaviour-top-up/](https://www.virustotal.com/gui/url/dd2e18335a3a60564c31be8191958ea00072eb37af7c86642b4b234552df52a1)**, **[https://ucreaseheath.ac.uk/explore-ucr/canine-behaviour/](https://www.virustotal.com/gui/url/71dc90f1085a13ba5159361f19bd39db34664bd2cf89db7bcc946aa3cd81f251)**, **[https://ucreaseheath.ac.uk/student-life/](https://www.virustotal.com/gui/url/7ccc7db7f57c5f466f7ef7e0bed4a5d544cd1622c7944928b53d1f16ad432d8c)**, **[https://ucreaseheath.ac.uk/ucr-profiles/abi-donaldson-and-georgina-nixon/](https://www.virustotal.com/gui/url/92ce5b7ed2b0f86c369e3937924b26fad1e2889d9cdf2a1ea7fa6a641a39b59c)**, **[https://ucreaseheath.ac.uk/ucr-courses/foundation-degree-in-dairy-technology-project-eden/](https://www.virustotal.com/gui/url/96c35ea0090895e19a5c2bc06c27067478422851616b0699fc52ae892209df9b)**, **[https://ucreaseheath.ac.uk/ucr-courses/foundation-degree-in-animal-management-behaviour-and-welfare/](https://www.virustotal.com/gui/url/6db22871aa3caa51092c62683b01df512f711602b88b014d956b9e606df0826a)**, and **[https://ucreaseheath.ac.uk/animal-science](https://www.virustotal.com/gui/url/1a970f4af963f861f902efeeb74f3ceaaecd9b18925252f918d6a629de58c754)**) all tested 100% benign.

### Conclusion:
The organization maintains a clean external threat intelligence profile. Ongoing defensive maintenance should focus on asset management and access controls for exposed remote infrastructure.

---

## Target (DOMAIN): [reaseheath.ac.uk](https://www.virustotal.com/gui/domain/reaseheath.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://reaseheath.ac.uk/](https://www.virustotal.com/gui/url/60a3e4c0bb2bab789018620ae77475520fad7b3d18f5ffa25b6a518ee0d6155d) *(Verdict: 0/92 malicious)*
  - [https://observer.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/bd3f2326c23a3731915742ea416fa09ce859560f47ebe4a7b274aacaa7ba8fce) *(Verdict: 0/92 malicious)*
  - [https://www.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/bd1960896ba4e484a22af18b337c80fa9fdc54fc010500db561b9dd560e79c9d) *(Verdict: 0/95 malicious)*
  - [http://reaseheath.ac.uk/](https://www.virustotal.com/gui/url/19e98fcfda87e8f554bde8a525a5e8a039793651182c6b7878ac4c9bf2f42365) *(Verdict: 0/92 malicious)*
  - [https://igo.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/500e7c59d3c0967bb318da875ae905f8a788091541d79e60d401aaec8c355182) *(Verdict: 0/98 malicious)*
  - [https://store.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/6a5b180af0349d123873f6d6e29bbb196b3f8a192b565956dafecd8f73ca656a) *(Verdict: 0/98 malicious)*
  - [http://www.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/cd99187a13c18f08f3bbc5cb32f4a5a8021546bef6dcca1409c59da60288f611) *(Verdict: 0/98 malicious)*
  - [https://payments.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/d1a380183bb4c62af79379ca475410558a6d1cad83056db30498cf2f7f6af7ce) *(Verdict: 0/98 malicious)*
  - [http://store.reaseheath.ac.uk/](https://www.virustotal.com/gui/url/03d90dd3d7bc41064ebbc7fe2de954994191ee97e72c398ddfada871ede7320e) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.2.224](https://www.virustotal.com/gui/ip-address/77.68.2.224) *(Date: 2020-01-30)*
  - [87.106.243.79](https://www.virustotal.com/gui/ip-address/87.106.243.79) *(Date: 2019-12-09)*
  - [87.106.92.42](https://www.virustotal.com/gui/ip-address/87.106.92.42) *(Date: 2014-09-18)*
- **Subdomains**:
  - [accommodation.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/accommodation.reaseheath.ac.uk)
  - [kxtest.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/kxtest.reaseheath.ac.uk)
  - [idp.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/idp.reaseheath.ac.uk)
  - [reaseheath.ac.uk](https://www.virustotal.com/gui/domain/reaseheath.ac.uk)
  - [nps-02.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/nps-02.reaseheath.ac.uk)
  - [observer.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/observer.reaseheath.ac.uk)
  - [onegradeplus.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/onegradeplus.reaseheath.ac.uk)
  - [learn.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/learn.reaseheath.ac.uk)
  - [remote.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/remote.reaseheath.ac.uk)
  - [ftd.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/ftd.reaseheath.ac.uk)
  - [appsproportal.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/appsproportal.reaseheath.ac.uk)
  - [onegrade.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/onegrade.reaseheath.ac.uk)
  - [nps-01.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/nps-01.reaseheath.ac.uk)
  - [mx-wan2.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/mx-wan2.reaseheath.ac.uk)
  - [mx-wan1.reaseheath.ac.uk](https://www.virustotal.com/gui/domain/mx-wan1.reaseheath.ac.uk)
---
## Target (DOMAIN): [ucreaseheath.ac.uk](https://www.virustotal.com/gui/domain/ucreaseheath.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ucreaseheath.ac.uk/ucr-blogs/top-tips-for-completing-your-ucas-application](https://www.virustotal.com/gui/url/c4bc5bd52cb8ec14988cd2c4dd76d7b9a9952447014d56fa8e1c481fa7db1fd0) *(Verdict: 0/93 malicious)*
  - [https://ucreaseheath.ac.uk/ucr-courses/foundation-degree-in-animal-management-behaviour-and-welfare/](https://www.virustotal.com/gui/url/6db22871aa3caa51092c62683b01df512f711602b88b014d956b9e606df0826a) *(Verdict: 0/94 malicious)*
  - [https://ucreaseheath.ac.uk/wp-content/uploads/2025/12/UCR-Personal-Statement-Guide-December-2025-v2.pdf](https://www.virustotal.com/gui/url/903c99dc2dc4e32e7d18bc1724c82d9ba5a5ed86fdf60fcba41c5db997ba204e) *(Verdict: 0/98 malicious)*
  - [https://ucreaseheath.ac.uk/](https://www.virustotal.com/gui/url/c17e605dc9a493dde2f2db2419ea51bbdb95561f29f3c26ec1d572282e6cfac0) *(Verdict: 0/98 malicious)*
  - [https://ucreaseheath.ac.uk/how-to-apply/](https://www.virustotal.com/gui/url/07ed8584bf4de5d5088c33b65e4be0de3d97480ed8642d1d0de90b7511b26a85) *(Verdict: 0/97 malicious)*
  - [https://ucreaseheath.ac.uk/undergraduate-study/international-students/](https://www.virustotal.com/gui/url/aab8e60f1aecef3847a4aef4492887011d48d7d970a9b312cab9e0482d6d3970) *(Verdict: 0/96 malicious)*
  - [http://ucreaseheath.ac.uk/](https://www.virustotal.com/gui/url/f0190380f0da6a1f7bf4607cdd788cbdda006c62c15cb56b1d44e29a27d521fd) *(Verdict: 0/96 malicious)*
  - [https://ucreaseheath.ac.uk/ucr-courses/bsc-hons-veterinary-nursing/](https://www.virustotal.com/gui/url/8fbcfe42d8936a0fc0c880534948e2bc5b85fd45d2c057576be5fbea6715b454) *(Verdict: 0/95 malicious)*
  - [https://ucreaseheath.ac.uk/why-ucr/](https://www.virustotal.com/gui/url/3edae570636d0c5f570b6515d5eb7e0eb4388b4f3bfd64f3e46003361184af62) *(Verdict: 0/94 malicious)*
  - [https://ucreaseheath.ac.uk/ucr-courses/bsc-canine-clinical-behaviour-top-up/](https://www.virustotal.com/gui/url/dd2e18335a3a60564c31be8191958ea00072eb37af7c86642b4b234552df52a1) *(Verdict: 0/91 malicious)*
  - [https://ucreaseheath.ac.uk/explore-ucr/canine-behaviour/](https://www.virustotal.com/gui/url/71dc90f1085a13ba5159361f19bd39db34664bd2cf89db7bcc946aa3cd81f251) *(Verdict: 0/90 malicious)*
  - [https://ucreaseheath.ac.uk/student-life/](https://www.virustotal.com/gui/url/7ccc7db7f57c5f466f7ef7e0bed4a5d544cd1622c7944928b53d1f16ad432d8c) *(Verdict: 0/90 malicious)*
  - [https://ucreaseheath.ac.uk/ucr-profiles/abi-donaldson-and-georgina-nixon/](https://www.virustotal.com/gui/url/92ce5b7ed2b0f86c369e3937924b26fad1e2889d9cdf2a1ea7fa6a641a39b59c) *(Verdict: 0/90 malicious)*
  - [https://ucreaseheath.ac.uk/ucr-courses/foundation-degree-in-dairy-technology-project-eden/](https://www.virustotal.com/gui/url/96c35ea0090895e19a5c2bc06c27067478422851616b0699fc52ae892209df9b) *(Verdict: 0/92 malicious)*
  - [https://ucreaseheath.ac.uk/animal-science](https://www.virustotal.com/gui/url/1a970f4af963f861f902efeeb74f3ceaaecd9b18925252f918d6a629de58c754) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.2.224](https://www.virustotal.com/gui/ip-address/77.68.2.224) *(Date: 2020-03-17)*
  - [87.106.243.210](https://www.virustotal.com/gui/ip-address/87.106.243.210) *(Date: 2019-11-18)*
- **Subdomains**:
  - [ucreaseheath.ac.uk](https://www.virustotal.com/gui/domain/ucreaseheath.ac.uk)
  - [www.ucreaseheath.ac.uk](https://www.virustotal.com/gui/domain/www.ucreaseheath.ac.uk)
---