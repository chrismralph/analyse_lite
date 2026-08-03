# GTI Analysis Report
Generated on: 2026-07-31 13:30:37


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Generated:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [rcpsg.ac.uk](https://www.virustotal.com/gui/domain/rcpsg.ac.uk) & [rcpsglasg.ac.uk](https://www.virustotal.com/gui/domain/rcpsglasg.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the web infrastructure and domain relationships associated with the Royal College of Physicians and Surgeons of Glasgow, specifically targeting [rcpsg.ac.uk](https://www.virustotal.com/gui/domain/rcpsg.ac.uk) and [rcpsglasg.ac.uk](https://www.virustotal.com/gui/domain/rcpsglasg.ac.uk). 

Both primary root domains exhibit a clean health baseline, returning an assessment verdict of **UNDETECTED** (0/91 security vendor flags) with a severity score of **NONE**. All associated official web URLs, administrative subdomains, and authentication portals (such as Single Sign-On and Active Directory Federation Services) are currently benign and show zero security vendor detection.

However, threat telemetry reveals significant residual risk stemming from **three malicious executable files** observed actively initiating network communication with [rcpsg.ac.uk](https://www.virustotal.com/gui/domain/rcpsg.ac.uk). These samples demonstrate high vendor detection rates (up to 49/75 security engines marking them as malicious). This behavior typically indicates that adversary payloads running on compromised host endpoints are leveraging legitimate academic/medical infrastructure for connectivity verification, network egress testing, or hiding Command-and-Control (C2) traffic behind high-reputation domain names. 

Additionally, historical domain resolution mapping highlights six distinct IPv4 addresses spanning infrastructure changes from 2014 through late 2024. Active monitoring and endpoint detection and response (EDR) hunting are recommended to isolate infected endpoints contacting these assets.

---

## II. Threat Actors and Campaigns

While no explicit, named Advanced Persistent Threat (APT) group or specific public campaign identifier (e.g., APT29, TA505) was tagged directly within the raw telemetry data, the execution profiles and network artifacts of the malicious files indicate organized, opportunistic, or access-broker malware activity.

### Campaign & Threat Profile Analysis
1. **Infrastructure Abuse & Living-off-Trusted-Sites (LotS):** Threat actors operating generic trojans, infostealers, or loaders frequently code malware to ping high-reputation educational `.ac.uk` or healthcare domains such as [rcpsg.ac.uk](https://www.virustotal.com/gui/domain/rcpsg.ac.uk). This technique bypasses basic sandbox detection and outbound firewall rule sets by ensuring the compromised machine has functional internet connectivity through a trusted endpoint.
2. **Credential Harvesting / Phishing Risk:** Subdomains such as [sso.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/sso.rcpsg.ac.uk) and [adfs.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/adfs.rcpsg.ac.uk) represent critical identity infrastructure. Adversaries conducting spear-phishing or credential-harvesting campaigns against healthcare and academic staff regularly target SSO gateways.
3. **Execution Context:** The presence of temporary directory artifacts like [C:\Users\user\AppData\Local\Temp\lggzkume.exe (f171b71638f5...)](https://www.virustotal.com/gui/file/f171b71638f57c88f2a48276ecb706475a16d20c155cdf6062c8330c156db7fa) is characteristic of second-stage droppers or automated payload delivery mechanisms executed following initial access via web download or email attachment.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & EDR Hunting:** Immediately deploy threat hunting queries across enterprise EDR/SIEM tools for the malicious file hashes identified below, with special emphasis on processes executing out of `%LOCALAPPDATA%\Temp\` or calling out to [rcpsg.ac.uk](https://www.virustotal.com/gui/domain/rcpsg.ac.uk).
2. **Deploy YARA Detection:** Implement the custom YARA rule provided below across endpoint security suites and file-scanning gateways to detect variant binaries.
3. **Block Network Indicators:** Add historical and foreign IP resolutions associated with suspicious traffic to network gateway monitoring lists.
4. **Enforce SSO/ADFS Safeguards:** Implement strict Conditional Access policies, mandatory Multi-Factor Authentication (MFA), and rate-limiting on [sso.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/sso.rcpsg.ac.uk) and [adfs.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/adfs.rcpsg.ac.uk).

### Draft YARA Rule Syntax

```yara
rule Detect_Malicious_RCPSG_Communicating_Binaries {
    meta:
        description = "Detects malicious executables exhibiting communication or path indicators linked to rcpsg.ac.uk ecosystem"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        hash1 = "2d698a731a0f9d2e137fc7edfb0edac86c62d91f8f371a132aeaa4cb4f3b41fb"
        hash2 = "8e416b55be06b6213ae7bf8788f1777884a24aeac70762e501465b25d1386161"
        hash3 = "f171b71638f57c88f2a48276ecb706475a16d20c155cdf6062c8330c156db7fa"

    strings:
        $mz = { 4D 5A }
        $str_domain = "rcpsg.ac.uk" ascii wide nocase
        $str_temp_path = "AppData\\Local\\Temp\\" ascii wide nocase
        $str_susp_exec = "lggzkume.exe" ascii wide nocase

    condition:
        $mz at 0 and (
            $str_domain or 
            ($str_temp_path and $str_susp_exec)
        )
}
```

### Network Blocklist / Monitoring Candidates

#### Malicious File Hashes (File Blocklist)
- [2d698a731a0f (2d698a731a0f...)](https://www.virustotal.com/gui/file/2d698a731a0f9d2e137fc7edfb0edac86c62d91f8f371a132aeaa4cb4f3b41fb)
- [8e416b55be06 (8e416b55be06...)](https://www.virustotal.com/gui/file/8e416b55be06b6213ae7bf8788f1777884a24aeac70762e501465b25d1386161)
- [C:\Users\user\AppData\Local\Temp\lggzkume.exe (f171b71638f5...)](https://www.virustotal.com/gui/file/f171b71638f57c88f2a48276ecb706475a16d20c155cdf6062c8330c156db7fa)

#### IP Resolution Candidates (Inspect / Monitor Egress)
- [18.133.132.66](https://www.virustotal.com/gui/ip-address/18.133.132.66) *(Active Resolution: 2024-10-10)*
- [83.244.214.93](https://www.virustotal.com/gui/ip-address/83.244.214.93) *(Historical Resolution)*
- [213.131.112.148](https://www.virustotal.com/gui/ip-address/213.131.112.148) *(Historical Resolution)*
- [83.244.214.85](https://www.virustotal.com/gui/ip-address/83.244.214.85) *(Historical Resolution)*
- [62.128.204.164](https://www.virustotal.com/gui/ip-address/62.128.204.164) *(Historical Resolution)*
- [62.128.204.6](https://www.virustotal.com/gui/ip-address/62.128.204.6) *(Historical Resolution)*

---

## IV. Key Threats Identified

The primary threat vector identified during analysis consists of malicious executables observed attempting communication with [rcpsg.ac.uk](https://www.virustotal.com/gui/domain/rcpsg.ac.uk).

```
+---------------------------------------------------------------------------------------------------+
|                                  KEY MALICIOUS FILE TELEMETRY                                     |
+-------------------------------------------------------------+-------------------+-----------------+
| File Identifier / Path                                      | Detection Ratio   | Severity Level  |
+-------------------------------------------------------------+-------------------+-----------------+
| 2d698a731a0f...                                             | 49/75 Malicious   | HIGH / CRITICAL |
| C:\Users\user\AppData\Local\Temp\lggzkume.exe              | 49/74 Malicious   | HIGH / CRITICAL |
| 8e416b55be06...                                             | 30/77 Malicious   | HIGH            |
+-------------------------------------------------------------+-------------------+-----------------+
```

### Categorized Analysis of Malicious Binaries

#### 1. High/Critical Severity Threats

* **File Sample:** [2d698a731a0f (2d698a731a0f...)](https://www.virustotal.com/gui/file/2d698a731a0f9d2e137fc7edfb0edac86c62d91f8f371a132aeaa4cb4f3b41fb)
  * **Vendor Detection Score:** 49/75 Vendors Flagged
  * **Severity:** **HIGH / CRITICAL**
  * **Analysis:** This binary exhibits malicious behavior, recognized by almost two-thirds of security engines. The file communicates directly with [rcpsg.ac.uk](https://www.virustotal.com/gui/domain/rcpsg.ac.uk), likely utilizing the host domain as a connectivity probe, payload fetch location, or exfiltration disguise. Immediate host isolation is required if found running on any internal endpoint.

* **File Sample:** [C:\Users\user\AppData\Local\Temp\lggzkume.exe (f171b71638f5...)](https://www.virustotal.com/gui/file/f171b71638f57c88f2a48276ecb706475a16d20c155cdf6062c8330c156db7fa)
  * **Vendor Detection Score:** 49/74 Vendors Flagged
  * **Severity:** **HIGH / CRITICAL**
  * **Analysis:** Dropped and executed from the temporary user profile directory (`C:\Users\user\AppData\Local\Temp\lggzkume.exe`), this payload is typical of secondary staging activity. The randomized filename (`lggzkume.exe`) indicates automated generation by a primary loader or dropper designed to evade simple static filename detection.

#### 2. High Severity Threat

* **File Sample:** [8e416b55be06 (8e416b55be06...)](https://www.virustotal.com/gui/file/8e416b55be06b6213ae7bf8788f1777884a24aeac70762e501465b25d1386161)
  * **Vendor Detection Score:** 30/77 Vendors Flagged
  * **Severity:** **HIGH**
  * **Analysis:** This sample demonstrates confirmed malicious indicators across 30 AV solutions. While possessing a slightly lower vendor detection footprint than the previous two files, it poses a direct risk to network integrity via outbound communications directed at [rcpsg.ac.uk](https://www.virustotal.com/gui/domain/rcpsg.ac.uk).

---

## V. Undetected/Benign Observations

Analysis of the main domains, subdomains, and associated web URLs demonstrates that the infrastructure itself has not been blacklisted or directly compromised at the DNS registration level.

### Legitimate Target Infrastructure
* **Root Domains:**
  * [rcpsg.ac.uk](https://www.virustotal.com/gui/domain/rcpsg.ac.uk) — Verdict: **UNDETECTED (0/91)**
  * [rcpsglasg.ac.uk](https://www.virustotal.com/gui/domain/rcpsglasg.ac.uk) — Verdict: **UNDETECTED (0/91)**

* **Associated Benign URLs:**
  All associated landing pages and web paths evaluated clean (0/92 to 0/98 vendor detections), including standard informational, news, and heritage portals:
  * Base Web Services: [https://rcpsg.ac.uk/](https://www.virustotal.com/gui/url/161ab775694382caaae9ee24cea20e9fe7d2b7ec1414204b97ab33cf2149587a), [http://rcpsg.ac.uk/](https://www.virustotal.com/gui/url/b0e28c68adc02e5d9bef036099a33dee434e6e0c83610aaba7e5304e24899f0b), [http://rcpsglasg.ac.uk/](https://www.virustotal.com/gui/url/65c1a37c73b5768484449eb0aed770e317ac8a6f2aff7de1773715e94504331b)
  * Organizational Services: [https://heritage.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/10aefa047800110771b2cb3b5b7a9496e6bbebab17245f5ead3ee7eea2f3437f), [http://heritage.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/39ac9d5ef795815ec76a33b072d4cfc2135ea48b8aa9291092c41543aa27ffe6), [https://rcpsg.ac.uk/news](https://www.virustotal.com/gui/url/be561b1cf65e8b6995ebe3d4a74a29353e66780cef013392255e90a6e9867515), [https://rcpsg.ac.uk/college/about-us/history](https://www.virustotal.com/gui/url/5fa04ed360030a65e68ddb2b1e31ed6ae0732e0b88e6e79d95496d321e826151), [https://rcpsg.ac.uk/college/about-us/history?utm_campaign=425&utm_source=Outlook&utm_medium=Signature](https://www.virustotal.com/gui/url/3110cfbe4cf83481abd9d0b32cf26cfe2f0570238e5e4d3365002e8cdfef94bf)
  * Educational & Training Portals: [https://rcpsg.ac.uk/medical-training-initiative](https://www.virustotal.com/gui/url/1771524fd872557a4a5ab247008627391fe2bd3dd281edc5b69b7b289edb66e0), [https://rcpsg.ac.uk/professions/travel-medicine/membership](https://www.virustotal.com/gui/url/35c4a3d16d7d922e12ab95d182acfd16372260b21ff37082d292d4f4d345df2c), [https://rcpsg.ac.uk/travel-medicine/qualifications-in-travel-medicine/professional-development-certificate-in-travel-medicine](https://www.virustotal.com/gui/url/d19a581cc5031c17cf657024a244aeb707c06076dcc9f3a8d876707ac1fe585e), [https://hope.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/14cf71b8212f83a77a0e5e359c655bb9d36b3af5cad6bf613becdf74d1977b80)
  * Media & Authentication Portals: [https://media.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/67fe3ad4d674163dfd581ea0fc1216cb180486dd93ee5c437f8ce87b5bfde23e), [https://sso.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/9e7738207b5136ac406ea5e72f8ae72b62f2ac31ec6a4eca8f5f2dab8b9490b7), [http://sso.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/867fc3157a2a61a7a8fe1c1c739ba153870c702899d8d390fdcd1e567abeaf94), [https://email.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/460059d957baf40627c9cca65f19ff5ff9127315e920505d8596d156c6aea6b0)

* **Verified Subdomains:**
  The subdomains observed support routine educational, administrative, and mail operations:
  * Identity & Access: [sso.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/sso.rcpsg.ac.uk), [adfs.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/adfs.rcpsg.ac.uk), [cerberus-a.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/cerberus-a.rcpsg.ac.uk), [cerberus-b.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/cerberus-b.rcpsg.ac.uk)
  * Communication & Mail: [email.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/email.rcpsg.ac.uk), [newmail.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/newmail.rcpsg.ac.uk), [autodiscover.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rcpsg.ac.uk)
  * Academic Services & Community: [media.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/media.rcpsg.ac.uk), [community.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/community.rcpsg.ac.uk), [medicine24.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/medicine24.rcpsg.ac.uk), [api.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/api.rcpsg.ac.uk), [apply.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/apply.rcpsg.ac.uk), [bookings-learning.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/bookings-learning.rcpsg.ac.uk), [educationblog.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/educationblog.rcpsg.ac.uk), [events.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/events.rcpsg.ac.uk), [www.rcpsglasg.ac.uk](https://www.virustotal.com/gui/domain/www.rcpsglasg.ac.uk)

**Analytical Note:** Although these subdomains are currently clean, endpoints infected with malware samples such as [2d698a731a0f (2d698a731a0f...)](https://www.virustotal.com/gui/file/2d698a731a0f9d2e137fc7edfb0edac86c62d91f8f371a132aeaa4cb4f3b41fb) or [C:\Users\user\AppData\Local\Temp\lggzkume.exe (f171b71638f5...)](https://www.virustotal.com/gui/file/f171b71638f57c88f2a48276ecb706475a16d20c155cdf6062c8330c156db7fa) may attempt to initiate contact with these benign subdomains to blend network traffic into normal organizational activity. Continued oversight of outbound telemetry remains vital.

---

## Target (DOMAIN): [rcpsg.ac.uk](https://www.virustotal.com/gui/domain/rcpsg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rcpsg.ac.uk/](https://www.virustotal.com/gui/url/161ab775694382caaae9ee24cea20e9fe7d2b7ec1414204b97ab33cf2149587a) *(Verdict: 0/92 malicious)*
  - [https://heritage.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/10aefa047800110771b2cb3b5b7a9496e6bbebab17245f5ead3ee7eea2f3437f) *(Verdict: 0/92 malicious)*
  - [https://rcpsg.ac.uk/college/about-us/history?utm_campaign=425&utm_source=Outlook&utm_medium=Signature](https://www.virustotal.com/gui/url/3110cfbe4cf83481abd9d0b32cf26cfe2f0570238e5e4d3365002e8cdfef94bf) *(Verdict: 0/92 malicious)*
  - [http://rcpsg.ac.uk/](https://www.virustotal.com/gui/url/b0e28c68adc02e5d9bef036099a33dee434e6e0c83610aaba7e5304e24899f0b) *(Verdict: 0/92 malicious)*
  - [https://sso.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/9e7738207b5136ac406ea5e72f8ae72b62f2ac31ec6a4eca8f5f2dab8b9490b7) *(Verdict: 0/92 malicious)*
  - [https://media.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/67fe3ad4d674163dfd581ea0fc1216cb180486dd93ee5c437f8ce87b5bfde23e) *(Verdict: 0/92 malicious)*
  - [https://rcpsg.ac.uk/news](https://www.virustotal.com/gui/url/be561b1cf65e8b6995ebe3d4a74a29353e66780cef013392255e90a6e9867515) *(Verdict: 0/92 malicious)*
  - [http://heritage.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/39ac9d5ef795815ec76a33b072d4cfc2135ea48b8aa9291092c41543aa27ffe6) *(Verdict: 0/92 malicious)*
  - [https://rcpsg.ac.uk/college/about-us/history](https://www.virustotal.com/gui/url/5fa04ed360030a65e68ddb2b1e31ed6ae0732e0b88e6e79d95496d321e826151) *(Verdict: 0/93 malicious)*
  - [https://rcpsg.ac.uk/medical-training-initiative](https://www.virustotal.com/gui/url/1771524fd872557a4a5ab247008627391fe2bd3dd281edc5b69b7b289edb66e0) *(Verdict: 0/95 malicious)*
  - [http://sso.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/867fc3157a2a61a7a8fe1c1c739ba153870c702899d8d390fdcd1e567abeaf94) *(Verdict: 0/94 malicious)*
  - [https://rcpsg.ac.uk/professions/travel-medicine/membership](https://www.virustotal.com/gui/url/35c4a3d16d7d922e12ab95d182acfd16372260b21ff37082d292d4f4d345df2c) *(Verdict: 0/94 malicious)*
  - [https://email.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/460059d957baf40627c9cca65f19ff5ff9127315e920505d8596d156c6aea6b0) *(Verdict: 0/94 malicious)*
  - [https://rcpsg.ac.uk/travel-medicine/qualifications-in-travel-medicine/professional-development-certificate-in-travel-medicine](https://www.virustotal.com/gui/url/d19a581cc5031c17cf657024a244aeb707c06076dcc9f3a8d876707ac1fe585e) *(Verdict: 0/97 malicious)*
  - [https://hope.rcpsg.ac.uk/](https://www.virustotal.com/gui/url/14cf71b8212f83a77a0e5e359c655bb9d36b3af5cad6bf613becdf74d1977b80) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [2d698a731a0f (2d698a731a0f...)](https://www.virustotal.com/gui/file/2d698a731a0f9d2e137fc7edfb0edac86c62d91f8f371a132aeaa4cb4f3b41fb) *(Verdict: 49/75 malicious)*
  - [8e416b55be06 (8e416b55be06...)](https://www.virustotal.com/gui/file/8e416b55be06b6213ae7bf8788f1777884a24aeac70762e501465b25d1386161) *(Verdict: 30/77 malicious)*
  - [C:\Users\user\AppData\Local\Temp\lggzkume.exe (f171b71638f5...)](https://www.virustotal.com/gui/file/f171b71638f57c88f2a48276ecb706475a16d20c155cdf6062c8330c156db7fa) *(Verdict: 49/74 malicious)*
- **IP / Domain Resolutions**:
  - [18.133.132.66](https://www.virustotal.com/gui/ip-address/18.133.132.66) *(Date: 2024-10-10)*
  - [83.244.214.93](https://www.virustotal.com/gui/ip-address/83.244.214.93) *(Date: 2022-08-28)*
  - [213.131.112.148](https://www.virustotal.com/gui/ip-address/213.131.112.148) *(Date: 2022-08-28)*
  - [83.244.214.85](https://www.virustotal.com/gui/ip-address/83.244.214.85) *(Date: 2020-07-17)*
  - [62.128.204.164](https://www.virustotal.com/gui/ip-address/62.128.204.164) *(Date: 2019-11-28)*
  - [62.128.204.6](https://www.virustotal.com/gui/ip-address/62.128.204.6) *(Date: 2014-12-11)*
- **Subdomains**:
  - [media.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/media.rcpsg.ac.uk)
  - [sso.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/sso.rcpsg.ac.uk)
  - [adfs.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/adfs.rcpsg.ac.uk)
  - [cerberus-b.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/cerberus-b.rcpsg.ac.uk)
  - [newmail.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/newmail.rcpsg.ac.uk)
  - [autodiscover.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rcpsg.ac.uk)
  - [community.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/community.rcpsg.ac.uk)
  - [medicine24.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/medicine24.rcpsg.ac.uk)
  - [email.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/email.rcpsg.ac.uk)
  - [api.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/api.rcpsg.ac.uk)
  - [apply.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/apply.rcpsg.ac.uk)
  - [bookings-learning.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/bookings-learning.rcpsg.ac.uk)
  - [cerberus-a.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/cerberus-a.rcpsg.ac.uk)
  - [educationblog.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/educationblog.rcpsg.ac.uk)
  - [events.rcpsg.ac.uk](https://www.virustotal.com/gui/domain/events.rcpsg.ac.uk)
---
## Target (DOMAIN): [rcpsglasg.ac.uk](https://www.virustotal.com/gui/domain/rcpsglasg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://rcpsglasg.ac.uk/](https://www.virustotal.com/gui/url/65c1a37c73b5768484449eb0aed770e317ac8a6f2aff7de1773715e94504331b) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.rcpsglasg.ac.uk](https://www.virustotal.com/gui/domain/www.rcpsglasg.ac.uk)
---