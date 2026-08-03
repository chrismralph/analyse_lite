# GTI Analysis Report
Generated on: 2026-07-31 13:06:45


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain target **[globalbanking.ac.uk](https://www.virustotal.com/gui/domain/globalbanking.ac.uk)** utilizing aggregated VirusTotal and Google Threat Intelligence (GTI) data.

* **Target Assessment**: The primary domain **[globalbanking.ac.uk](https://www.virustotal.com/gui/domain/globalbanking.ac.uk)** returned a verdict of **UNDETECTED** with **0/91 security vendors** flagging the domain as malicious. The overall threat severity is assessed as **NONE**.
* **Associated Infrastructure & Content**: Across 15 evaluated web URLs and endpoints associated with the domain, security vendor consensus is unanimously clean (0 malicious detections across vendor pools ranging from 92 to 98 engine scans).
* **Network Infrastructure**: The target domain is hosted on Microsoft enterprise cloud infrastructure, resolving most recently to IP addresses **[13.107.246.48](https://www.virustotal.com/gui/ip-address/13.107.246.48)** (as of 2025-01-23) and **[20.68.163.206](https://www.virustotal.com/gui/ip-address/20.68.163.206)** (as of 2023-12-22). Historical IP resolutions reflect legacy hosting configurations on IPs including **[92.205.19.159](https://www.virustotal.com/gui/ip-address/92.205.19.159)**, **[160.153.138.53](https://www.virustotal.com/gui/ip-address/160.153.138.53)**, **[160.153.137.210](https://www.virustotal.com/gui/ip-address/160.153.137.210)**, and **[188.121.41.117](https://www.virustotal.com/gui/ip-address/188.121.41.117)**.
* **Attack Surface Overview**: Telemetry mapped 15 active subdomains supporting educational platforms (**[moodle.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/moodle.globalbanking.ac.uk)**), administrative portals (**[career.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/career.globalbanking.ac.uk)**), development/staging environments (**[staging.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/staging.globalbanking.ac.uk)**, **[ereserve-staging.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/ereserve-staging.globalbanking.ac.uk)**), and voice/communications systems (**[voice.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/voice.globalbanking.ac.uk)**).

**Conclusion**: **[globalbanking.ac.uk](https://www.virustotal.com/gui/domain/globalbanking.ac.uk)** operates as legitimate higher education digital infrastructure belonging to Global Banking School (UK). No active compromise, malicious file hosting, or malicious C2 activity was detected in the evaluated dataset.

---

## II. Threat Actors and Campaigns

Based on the aggregated telemetry provided for **[globalbanking.ac.uk](https://www.virustotal.com/gui/domain/globalbanking.ac.uk)**, **no known Threat Actors or active malicious Campaigns** were identified or linked to this infrastructure.

### Threat Landscape Context
While no threat actor attribution exists in the current telemetry, educational domains in the `.ac.uk` space often present high-value targets for external threat actors due to the following attack vectors:
1. **Credential Harvesting / Brand Spoofing**: Adversaries frequently clone public educational portals such as Learning Management Systems like **[moodle.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/moodle.globalbanking.ac.uk)** or career management portals like **[career.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/career.globalbanking.ac.uk)** to capture student and staff credentials via spear-phishing campaigns.
2. **Subdomain Hijacking / Staging Exposure**: Non-production subdomains such as **[staging.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/staging.globalbanking.ac.uk)** and **[qa.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/qa.globalbanking.ac.uk)** present risk vectors if left improperly secured or pointing to unallocated cloud resources.

Continuous hunting and detection strategies should be maintained to protect against potential domain impersonation.

---

## III. Actionable Summary

### 1. Recommended Remediation & Security Posture Actions
* **Protect Staging and Development Subdomains**: Ensure public access to **[staging.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/staging.globalbanking.ac.uk)**, **[ereserve-staging.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/ereserve-staging.globalbanking.ac.uk)**, and **[qa.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/qa.globalbanking.ac.uk)** is restricted using IP access control lists (ACLs) or Single Sign-On (SSO) authentication to prevent exposed source code or database leaks.
* **Email Security & Brand Spoofing Safeguards**: Maintain Mail Transfer Agent Strict Transport Security via **[mta-sts.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.globalbanking.ac.uk)**. Verify strict SPF, DKIM, and DMARC (`p=reject`) policies to mitigate phishing threats that mimic institutional addresses (e.g., handles like **[http://HRcontracts@globalbanking.ac.uk/](https://www.virustotal.com/gui/url/b7e1d9f689e48b2e63018cbf8a744611e6e9a56eaef802e02c1476fcbc22d1fb)**).
* **Telephony Infrastructure Hardening**: Enforce strict session border controller (SBC) rules and administrative authentication for voice analytics portals mapped under **[voice.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/voice.globalbanking.ac.uk)**, **[voice-bc.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/voice-bc.globalbanking.ac.uk)**, and **[voice-analytics.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/voice-analytics.globalbanking.ac.uk)**.

### 2. Proactive YARA Detection Rules
The following draft YARA rule is designed for threat hunting across enterprise web proxies and file storage to identify potential external phishing kits or malicious documents attempting to spoof institutional assets associated with **[globalbanking.ac.uk](https://www.virustotal.com/gui/domain/globalbanking.ac.uk)**.

```yara
rule Hunt_GlobalBanking_Brand_Impersonation {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects phishing kits or malicious documents attempting to spoof globalbanking.ac.uk assets"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain = "globalbanking.ac.uk" ascii wide nocase
        $pdf_asset = "student-complaints-policy-and-procedure" ascii wide nocase
        $hr_contact = "HRcontracts@globalbanking.ac.uk" ascii wide nocase
        $telemetry_path = "/g/collect?v=2" ascii wide nocase
    condition:
        $domain and (1 of ($pdf_asset, $hr_contact, $telemetry_path))
}
```

### 3. Network Blocklist Candidates
* **Active IP Infrastructure**:
  * **[13.107.246.48](https://www.virustotal.com/gui/ip-address/13.107.246.48)** (Microsoft Azure Cloud / Enterprise Front Door)
  * **[20.68.163.206](https://www.virustotal.com/gui/ip-address/20.68.163.206)** (Microsoft Azure Hosting)
* **Historical IP Infrastructure**:
  * **[92.205.19.159](https://www.virustotal.com/gui/ip-address/92.205.19.159)**
  * **[160.153.138.53](https://www.virustotal.com/gui/ip-address/160.153.138.53)**
  * **[160.153.137.210](https://www.virustotal.com/gui/ip-address/160.153.137.210)**
  * **[188.121.41.117](https://www.virustotal.com/gui/ip-address/188.121.41.117)**

> **BLOCKLIST RECOMMENDATION**: **DO NOT BLOCK**. The above IP addresses and domains represent legitimate academic hosting infrastructure and cloud services associated with **[globalbanking.ac.uk](https://www.virustotal.com/gui/domain/globalbanking.ac.uk)**. Applying blocks to these indicators will result in disruption of legitimate business operations.

---

## IV. Key Threats Identified

No malicious files or malicious payloads were present in the dataset. The threat analysis below prioritizes potential attack surface exposures identified within the telemetry:

### Severity Level Breakdown

#### 1. Critical Severity Threats
* **None Identified**. Zero malicious payloads or command-and-control servers detected.

#### 2. High Severity Threats
* **None Identified**.

#### 3. Medium Severity: Attack Surface Risks
* **Exposed Non-Production Environments**: Subdomains **[staging.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/staging.globalbanking.ac.uk)**, **[ereserve-staging.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/ereserve-staging.globalbanking.ac.uk)**, and **[qa.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/qa.globalbanking.ac.uk)** host staging and quality assurance platforms. If public access is unmitigated, these portals can expose pre-production features, unpatched software, or sensitive debug output to threat reconnaissance.
* **Unified Telephony Attack Surface**: Unified communications endpoints including **[voice.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/voice.globalbanking.ac.uk)**, **[voice-bc.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/voice-bc.globalbanking.ac.uk)**, and **[voice-analytics.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/voice-analytics.globalbanking.ac.uk)** expand the external perimeter and require ongoing monitoring against vishing, SIP enumeration, or web portal brute-force attempts.

#### 4. Low Severity: Information Exposure
* **Embedded Account Identifiers in Request Telemetry**: URLs such as **[http://HRcontracts@globalbanking.ac.uk/](https://www.virustotal.com/gui/url/b7e1d9f689e48b2e63018cbf8a744611e6e9a56eaef802e02c1476fcbc22d1fb)** and **[http://G239875@globalbanking.ac.uk/](https://www.virustotal.com/gui/url/5c83001fc7f1bdf98c7c52facd197a8c1265c52af147c0397b8d994a4e2511e3)** contain embedded user accounts / student IDs in query strings. While benign (0 vendor flags), exposing user identity syntax in web traffic provides OSINT material for threat actors designing spear-phishing lures.

---

## V. Undetected/Benign Observations

All 15 subdomains and 15 URLs evaluated in the dataset returned **0 malicious detections**, confirming their benign operational status:

### 1. Primary Landing Pages & Redirects
* **[https://globalbanking.ac.uk/](https://www.virustotal.com/gui/url/60622ec69ab312319f2302d98f34828b8a4bd41ac8b762075b7f220c33b2f966)** *(0/92 malicious engines)* - Primary HTTPS landing page.
* **[http://globalbanking.ac.uk/](https://www.virustotal.com/gui/url/23563c744e56d1dcb5405fb1cd7d67f8526032a258606b7e6ba4ef9aca238baf)** *(0/92 malicious engines)* - Standard HTTP web entry point.
* **[http://www.globalbanking.ac.uk/](https://www.virustotal.com/gui/url/0051d133bb081759dcb9c143b35292dc3fe95fc40ec8449e7b255b9e30aa8ce9)** *(0/92 malicious engines)* - Subdomain HTTP redirect endpoint.
* **[https://www.globalbanking.ac.uk/](https://www.virustotal.com/gui/url/75f5bedef231c31eebb75749a91eac0e16f54b1c1afdfe27b1fbbece4e93918f)** *(0/92 malicious engines)* - Primary WWW portal HTTPS page.

### 2. Educational & Administrative Content Endpoints
* **[https://globalbanking.ac.uk/courses/bsc-hons-project-management-with-foundation-year](https://www.virustotal.com/gui/url/5c71b2523e6931dcc3689d754cfe6e72865f17a9291fb2be6c2c00685dde1fc5)** *(0/98 malicious engines)* - Legitimate course catalog page for Project Management.
* **[https://globalbanking.ac.uk/courses/bsc-hons-construction-management-with-foundation-year](https://www.virustotal.com/gui/url/e59b1f7eddc5c74a72a7edc90ad9ca0be2db5fc475848bb9b55616efa888991a)** *(0/98 malicious engines)* - Legitimate course catalog page for Construction Management.
* **[https://globalbanking.ac.uk/knowledge-centre/campus-tours](https://www.virustotal.com/gui/url/3659ad789df4aa2f17db4c1435455a4c37b87fdb232e494bd28fb0ddb57a0102)** *(0/92 malicious engines)* - Information portal for campus tours.
* **[https://globalbanking.ac.uk/campuses/gedu-house-stratford-london](https://www.virustotal.com/gui/url/79192c6a45f09463d34f0a50046c9b52fa7926c930f858f9c9fbfa80b294d36f)** *(0/98 malicious engines)* - Campus facility information page for Stratford, London.
* **[https://globalbanking.ac.uk/media/nfzf1kmg/student-complaints-policy-and-procedure-v54-january-2026.pdf](https://www.virustotal.com/gui/url/f4e16e29820a1fd3395e4104897fdde063405056c3450c2856f1f61fde18e51e)** *(0/95 malicious engines)* - Benign PDF document containing institutional student complaint policies.
* **[https://globalbanking.ac.uk/media/y0sf5sdy/hero-image-1-3.webp](https://www.virustotal.com/gui/url/fb9f4b37b456efc96a0809baab4fb0588cee0c696b39f10e952ec8b3ec75c1cd)** *(0/98 malicious engines)* - Legitimate web image media asset.
* **[https://globalbanking.ac.uk/g/collect?v=2](https://www.virustotal.com/gui/url/4cae0c5d42fcacd23cdd6b291fe8bea7a704e6c4abc3a2abfc209c49cf99cd87)** *(0/95 malicious engines)* - Standard website web analytics endpoint.
* **[https://careers.globalbanking.ac.uk/](https://www.virustotal.com/gui/url/abf6e9bd53891e48531e0fb8df342b2bb5251a830404fe2fadc3a472180b48af)** *(0/98 malicious engines)* and **[https://voice.globalbanking.ac.uk/](https://www.virustotal.com/gui/url/ebf2960d1eaac12f3e454dbe4b45601f7b017a964b40627bc147a04828d6704c)** *(0/98 malicious engines)* - Benign operational sub-resource portals.

### 3. Operational Subdomains
* **Academic & Student Systems**: **[moodle.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/moodle.globalbanking.ac.uk)** (Learning Management System), **[courses.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/courses.globalbanking.ac.uk)**, **[research.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/research.globalbanking.ac.uk)**, **[photocapture.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/photocapture.globalbanking.ac.uk)** (Student ID portal), and **[wifi.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/wifi.globalbanking.ac.uk)**.
* **Services & Career Portals**: **[career.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/career.globalbanking.ac.uk)** and **[ereserve.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/ereserve.globalbanking.ac.uk)**.
* **Technical Infrastructure & Security**: **[meta.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/meta.globalbanking.ac.uk)** and **[mta-sts.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.globalbanking.ac.uk)** (Mail Transfer Agent Strict Transport Security).

---

## Target (DOMAIN): [globalbanking.ac.uk](https://www.virustotal.com/gui/domain/globalbanking.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://globalbanking.ac.uk/](https://www.virustotal.com/gui/url/60622ec69ab312319f2302d98f34828b8a4bd41ac8b762075b7f220c33b2f966) *(Verdict: 0/92 malicious)*
  - [http://globalbanking.ac.uk/](https://www.virustotal.com/gui/url/23563c744e56d1dcb5405fb1cd7d67f8526032a258606b7e6ba4ef9aca238baf) *(Verdict: 0/92 malicious)*
  - [http://www.globalbanking.ac.uk/](https://www.virustotal.com/gui/url/0051d133bb081759dcb9c143b35292dc3fe95fc40ec8449e7b255b9e30aa8ce9) *(Verdict: 0/92 malicious)*
  - [https://globalbanking.ac.uk/knowledge-centre/campus-tours](https://www.virustotal.com/gui/url/3659ad789df4aa2f17db4c1435455a4c37b87fdb232e494bd28fb0ddb57a0102) *(Verdict: 0/92 malicious)*
  - [https://globalbanking.ac.uk/media/nfzf1kmg/student-complaints-policy-and-procedure-v54-january-2026.pdf](https://www.virustotal.com/gui/url/f4e16e29820a1fd3395e4104897fdde063405056c3450c2856f1f61fde18e51e) *(Verdict: 0/95 malicious)*
  - [http://HRcontracts@globalbanking.ac.uk/](https://www.virustotal.com/gui/url/b7e1d9f689e48b2e63018cbf8a744611e6e9a56eaef802e02c1476fcbc22d1fb) *(Verdict: 0/95 malicious)*
  - [https://globalbanking.ac.uk/g/collect?v=2](https://www.virustotal.com/gui/url/4cae0c5d42fcacd23cdd6b291fe8bea7a704e6c4abc3a2abfc209c49cf99cd87) *(Verdict: 0/95 malicious)*
  - [https://www.globalbanking.ac.uk/](https://www.virustotal.com/gui/url/75f5bedef231c31eebb75749a91eac0e16f54b1c1afdfe27b1fbbece4e93918f) *(Verdict: 0/92 malicious)*
  - [https://globalbanking.ac.uk/media/y0sf5sdy/hero-image-1-3.webp](https://www.virustotal.com/gui/url/fb9f4b37b456efc96a0809baab4fb0588cee0c696b39f10e952ec8b3ec75c1cd) *(Verdict: 0/98 malicious)*
  - [http://G239875@globalbanking.ac.uk/](https://www.virustotal.com/gui/url/5c83001fc7f1bdf98c7c52facd197a8c1265c52af147c0397b8d994a4e2511e3) *(Verdict: 0/98 malicious)*
  - [https://globalbanking.ac.uk/courses/bsc-hons-project-management-with-foundation-year](https://www.virustotal.com/gui/url/5c71b2523e6931dcc3689d754cfe6e72865f17a9291fb2be6c2c00685dde1fc5) *(Verdict: 0/98 malicious)*
  - [https://globalbanking.ac.uk/courses/bsc-hons-construction-management-with-foundation-year](https://www.virustotal.com/gui/url/e59b1f7eddc5c74a72a7edc90ad9ca0be2db5fc475848bb9b55616efa888991a) *(Verdict: 0/98 malicious)*
  - [https://voice.globalbanking.ac.uk/](https://www.virustotal.com/gui/url/ebf2960d1eaac12f3e454dbe4b45601f7b017a964b40627bc147a04828d6704c) *(Verdict: 0/98 malicious)*
  - [https://globalbanking.ac.uk/campuses/gedu-house-stratford-london](https://www.virustotal.com/gui/url/79192c6a45f09463d34f0a50046c9b52fa7926c930f858f9c9fbfa80b294d36f) *(Verdict: 0/98 malicious)*
  - [https://careers.globalbanking.ac.uk/](https://www.virustotal.com/gui/url/abf6e9bd53891e48531e0fb8df342b2bb5251a830404fe2fadc3a472180b48af) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [13.107.246.48](https://www.virustotal.com/gui/ip-address/13.107.246.48) *(Date: 2025-01-23)*
  - [20.68.163.206](https://www.virustotal.com/gui/ip-address/20.68.163.206) *(Date: 2023-12-22)*
  - [92.205.19.159](https://www.virustotal.com/gui/ip-address/92.205.19.159) *(Date: 2021-12-01)*
  - [160.153.138.53](https://www.virustotal.com/gui/ip-address/160.153.138.53) *(Date: 2021-08-18)*
  - [160.153.137.210](https://www.virustotal.com/gui/ip-address/160.153.137.210) *(Date: 2019-01-11)*
  - [188.121.41.117](https://www.virustotal.com/gui/ip-address/188.121.41.117) *(Date: 2018-05-15)*
- **Subdomains**:
  - [career.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/career.globalbanking.ac.uk)
  - [ereserve.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/ereserve.globalbanking.ac.uk)
  - [ereserve-staging.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/ereserve-staging.globalbanking.ac.uk)
  - [staging.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/staging.globalbanking.ac.uk)
  - [meta.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/meta.globalbanking.ac.uk)
  - [voice-bc.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/voice-bc.globalbanking.ac.uk)
  - [voice-analytics.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/voice-analytics.globalbanking.ac.uk)
  - [voice.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/voice.globalbanking.ac.uk)
  - [qa.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/qa.globalbanking.ac.uk)
  - [mta-sts.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.globalbanking.ac.uk)
  - [wifi.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/wifi.globalbanking.ac.uk)
  - [research.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/research.globalbanking.ac.uk)
  - [photocapture.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/photocapture.globalbanking.ac.uk)
  - [moodle.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/moodle.globalbanking.ac.uk)
  - [courses.globalbanking.ac.uk](https://www.virustotal.com/gui/domain/courses.globalbanking.ac.uk)
---