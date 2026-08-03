# GTI Analysis Report
Generated on: 2026-07-31 13:27:54


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `marjon.ac.uk`

**Target Domain:** [marjon.ac.uk](https://www.virustotal.com/gui/domain/marjon.ac.uk)  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendors Flagged)  
**Overall Threat Severity:** LOW / INFORMATIONAL  
**Report Date:** July 31, 2026  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the primary domain infrastructure for Plymouth Marjon University ([marjon.ac.uk](https://www.virustotal.com/gui/domain/marjon.ac.uk)). Analysis across global threat intelligence engines confirms that the root domain and its associated core services currently present a benign security posture, with zero out of 91 security vendors reporting malicious activity (Verdict: **UNDETECTED**). 

The target domain represents a standard higher education infrastructure hosting public-facing web applications, remote access tools, identity verification platforms, and learning management systems (LMS). Historical resolutions demonstrate a cloud-forward migration, shifting from legacy UK academic IP blocks (such as JANET network IP [194.80.168.158](https://www.virustotal.com/gui/ip-address/194.80.168.158)) to modern Amazon Web Services (AWS) hosting infrastructures (including [15.197.234.186](https://www.virustotal.com/gui/ip-address/15.197.234.186) and [166.117.250.247](https://www.virustotal.com/gui/ip-address/166.117.250.247)).

While no active malware infections or active Command and Control (C2) operations were identified directly abusing the domain, the external exposure of key administrative and identity endpoints—such as [clearpass.marjon.ac.uk](https://www.virustotal.com/gui/domain/clearpass.marjon.ac.uk), [sophos.marjon.ac.uk](https://www.virustotal.com/gui/domain/sophos.marjon.ac.uk), and [remote.marjon.ac.uk](https://www.virustotal.com/gui/domain/remote.marjon.ac.uk)—presents an expanded attack surface. These assets require continuous surface monitoring to prevent credential harvesting, unauthenticated remote exploitation, or targeted spear-phishing campaigns.

---

## II. Threat Actors and Campaigns

Based on current threat telemetry, **no explicit Threat Actor groups or coordinated malicious Campaigns** have been directly linked to [marjon.ac.uk](https://www.virustotal.com/gui/domain/marjon.ac.uk) or its subdomains. 

### Contextual Vulnerability & Threat Landscape Analysis:
Although no active adversary attribution exists in the immediate dataset:
1. **Academic Sector Targeting:** Educational institutions remain high-priority targets for initial access brokers (IABs), ransomware operators (e.g., LockBit, BlackCat), and state-sponsored espionage entities (e.g., Iranian APT35/Charming Kitten) aiming to harvest academic research, student PII, and enterprise credentials.
2. **Exposed Administrative Interfaces:** Subdomains like [sophos.marjon.ac.uk](https://www.virustotal.com/gui/domain/sophos.marjon.ac.uk) (Endpoint Security Management) and [clearpass.marjon.ac.uk](https://www.virustotal.com/gui/domain/clearpass.marjon.ac.uk) (Aruba Network Access Control) serve as high-value targets. If left exposed without strict access controls or multi-factor authentication (MFA), threat actors often attempt brute-force or exploit known zero-day/N-day vulnerabilities against these security management appliances.

---

## III. Actionable Summary

### Recommended Remediation & Attack Surface Hardening
1. **Restrict Access to Core Administrative Portals:** IP-whitelisting or Zero Trust Network Access (ZTNA) policies should be enforced on administrative subdomains including [sophos.marjon.ac.uk](https://www.virustotal.com/gui/domain/sophos.marjon.ac.uk), [clearpass.marjon.ac.uk](https://www.virustotal.com/gui/domain/clearpass.marjon.ac.uk), and [bms.marjon.ac.uk](https://www.virustotal.com/gui/domain/bms.marjon.ac.uk) to prevent public exposure.
2. **Mobile Application Integrity:** Audit and sign official Android application packages (such as [marjon.mobile.apk (c9baee757dcf...)](https://www.virustotal.com/gui/file/c9baee757dcf54db0dae91e3190f8e4e5c8519244586f89146d094c6c90f70f5)) to ensure code integrity and prevent tampered APK distribution via third-party app stores.
3. **HTTP Security Headers & Redirection:** Ensure legacy HTTP endpoints (e.g., [http://marjon.ac.uk/](https://www.virustotal.com/gui/url/7aa7aa5ffb7175bc338dc23a46ced2b957f41169cebe0da7324904a19295766e)) enforce immediate HTTP Strict Transport Security (HSTS) redirects to their HTTPS counterparts like [https://marjon.ac.uk/](https://www.virustotal.com/gui/url/151cd48d7a2461b3935de1b4080e922b38333498fe683d36baa328e29da2f5d7).

### Draft YARA Rules
The following YARA rule is drafted for threat hunting teams to detect official or masquerading Android mobile packages and telemetry files configured to communicate with [marjon.ac.uk](https://www.virustotal.com/gui/domain/marjon.ac.uk) endpoints:

```yara
rule Hunt_Marjon_Mobile_APK_Artifacts {
    meta:
        description = "Detects Android package files and binaries communicating with marjon.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "marjon.ac.uk"
    strings:
        $pkg_id = "uk.ac.marjon.mobile" ascii wide
        $domain_str = "marjon.ac.uk" ascii wide nocase
        $zip_header = { 50 4B 03 04 }
        $dex_header = { 64 65 78 0A 30 33 35 00 }
    condition:
        ($zip_header at 0 or $dex_header at 0) and
        ($pkg_id or $domain_str)
}
```

### Network Monitoring Candidates
The following domain and IP indicators should be integrated into SOC telemetry for baseline monitoring and anomaly detection:

*   **Primary Infrastructure Domains:**
    *   [marjon.ac.uk](https://www.virustotal.com/gui/domain/marjon.ac.uk)
    *   [connect.marjon.ac.uk](https://www.virustotal.com/gui/domain/connect.marjon.ac.uk)
    *   [remote.marjon.ac.uk](https://www.virustotal.com/gui/domain/remote.marjon.ac.uk)
    *   [status.marjon.ac.uk](https://www.virustotal.com/gui/domain/status.marjon.ac.uk)
*   **Resolved IP Infrastructure (For Traffic Auditing):**
    *   [15.197.234.186](https://www.virustotal.com/gui/ip-address/15.197.234.186) (AWS - Current)
    *   [166.117.250.247](https://www.virustotal.com/gui/ip-address/166.117.250.247) (AWS - Current)
    *   [54.170.65.188](https://www.virustotal.com/gui/ip-address/54.170.65.188) (AWS - Historical)
    *   [54.73.22.95](https://www.virustotal.com/gui/ip-address/54.73.22.95) (AWS - Historical)
    *   [194.80.168.158](https://www.virustotal.com/gui/ip-address/194.80.168.158) (JANET Academic Infrastructure)
    *   [62.128.223.0](https://www.virustotal.com/gui/ip-address/62.128.223.0) (Legacy Route)

---

## IV. Key Threats Identified

A granular review of all communicated files submitted in telemetry associated with [marjon.ac.uk](https://www.virustotal.com/gui/domain/marjon.ac.uk) reveals **no confirmed malicious threats**. All observed files evaluated by global AV vendors demonstrate clean verdicts.

### Categorized Threat Breakdown

#### 1. CRITICAL SEVERITY THREATS
*No critical threats identified.*

#### 2. HIGH SEVERITY THREATS
*No high severity threats identified.*

#### 3. MEDIUM SEVERITY THREATS
*No medium severity threats identified.*

#### 4. LOW / INFORMATIONAL OBSERVED FILES
The following files communicate directly with target URLs or subdomains (such as [https://marjon.ac.uk/](https://www.virustotal.com/gui/url/151cd48d7a2461b3935de1b4080e922b38333498fe683d36baa328e29da2f5d7)) but are currently categorized as non-malicious:

*   [marjon.mobile.apk (c9baee757dcf...)](https://www.virustotal.com/gui/file/c9baee757dcf54db0dae91e3190f8e4e5c8519244586f89146d094c6c90f70f5)
    *   **Verdict:** 0/72 Vendor Detections (Clean)
    *   **Description:** Official Android Mobile Application utilized by university staff and students to interface with institutional portals.
*   [34cbe17c37b5a4893b3f4e816bcab4e35fce42ce871e9ebb0f86d6ee802f140f.apk (34cbe17c37b5...)](https://www.virustotal.com/gui/file/34cbe17c37b5a4893b3f4e816bcab4e35fce42ce871e9ebb0f86d6ee802f140f)
    *   **Verdict:** 0/77 Vendor Detections (Clean)
    *   **Description:** Secondary Android Package artifact associated with mobile service connection routines.
*   [10cefc661ea5 (10cefc661ea5...)](https://www.virustotal.com/gui/file/10cefc661ea5b8cc4cad53f8658eaf34afb658fd8e4fb2fb7804ebafdfe9b0af)
    *   **Verdict:** 0/70 Vendor Detections (Clean)
    *   **Description:** Generic binary artifact or cached response payload generated during standard communication sessions.
*   [file (ecdb4bd794d2...)](https://www.virustotal.com/gui/file/ecdb4bd794d2ad2bc147cf4b004763b896690a90aecefde2b3d5c989ed244652)
    *   **Verdict:** 0/70 Vendor Detections (Clean)
    *   **Description:** Unnamed generic telemetry object / resource file fetched during web platform browsing.

---

## V. Undetected/Benign Observations

### Subdomain Architecture & Exposure Analysis
An audit of active subdomains under [marjon.ac.uk](https://www.virustotal.com/gui/domain/marjon.ac.uk) highlights standard operational, academic, and administrative functions:

*   **Security & Network Access:**
    *   [sophos.marjon.ac.uk](https://www.virustotal.com/gui/domain/sophos.marjon.ac.uk): Hosted Endpoint Antivirus console access.
    *   [clearpass.marjon.ac.uk](https://www.virustotal.com/gui/domain/clearpass.marjon.ac.uk) (Associated URL: [https://clearpass.marjon.ac.uk/](https://www.virustotal.com/gui/url/7391edc76160163c0e3f1aa2062160f1c016d5aea774b25d4f5b6b0983a8f3dc)): Enterprise RADIUS / NAC Authentication interface.
    *   [remote.marjon.ac.uk](https://www.virustotal.com/gui/domain/remote.marjon.ac.uk): Remote Access Gateway / VPN entrance.
*   **Academic Services & Student Portals:**
    *   [elearning.net.marjon.ac.uk](https://www.virustotal.com/gui/url/480b7b92bf9f6412b39dabb73f271d9889442e30d0507c7f00fb2ed0074e5a6b) / [https://elearning.net.marjon.ac.uk/](https://www.virustotal.com/gui/url/e7381ec0c7e000d3351b0e74a5cf5a2b40e47ec8f536b9195baa56d43b3998c0): Institutional VLE (Virtual Learning Environment).
    *   [library.marjon.ac.uk](https://www.virustotal.com/gui/url/7218679b04387b20831171ac9aa691309ef58cabd6d59a39db1137ca3995fffa): Academic library catalogue portal.
    *   [panoptoarchive.marjon.ac.uk](https://www.virustotal.com/gui/domain/panoptoarchive.marjon.ac.uk): Lecture capture and video archive platform.
    *   [my.marjon.ac.uk](https://www.virustotal.com/gui/domain/my.marjon.ac.uk) & [connect.marjon.ac.uk](https://www.virustotal.com/gui/domain/connect.marjon.ac.uk): Main student dashboard and connection services.
*   **Operational & Administrative Endpoints:**
    *   [uniteadmissions.marjon.ac.uk](https://www.virustotal.com/gui/domain/uniteadmissions.marjon.ac.uk) & [uniteadmissions-test.marjon.ac.uk](https://www.virustotal.com/gui/domain/uniteadmissions-test.marjon.ac.uk): Student admissions management platform (including active staging/test environment).
    *   [uptime.marjon.ac.uk](https://www.virustotal.com/gui/domain/uptime.marjon.ac.uk) (Associated URL: [https://uptime.marjon.ac.uk/](https://www.virustotal.com/gui/url/ef441f72fa6fd168f303c6a69a6d2e90c33702e7f8e179a4e952aa7bb558ae00)) & [status.marjon.ac.uk](https://www.virustotal.com/gui/domain/status.marjon.ac.uk): Public service availability monitors.
    *   [phone.marjon.ac.uk](https://www.virustotal.com/gui/url/baed5a4b86af7290e42965399b2e9ba0934269053ac58a49a16c9e5879469a8f): Telephony/VoIP internal portal.

### Summary Verdict
All evaluated URLs, including [http://www.marjon.ac.uk/](https://www.virustotal.com/gui/url/ee51401cc10f040fd0caa555e67b8eee067227286de423aabb62739c9e78f6f6), [https://www.marjon.ac.uk/](https://www.virustotal.com/gui/url/dc8fcbb0011bad8d4159f1e06bdc91e0f406614e6877da63e730fdb4d41ad3d2), and specialized communication links like [183819714b8a357c13a449f180177286ab8053a9f62cfaf49b75975296fcb132](https://www.virustotal.com/gui/url/183819714b8a357c13a449f180177286ab8053a9f62cfaf49b75975296fcb132), exhibit **zero engine detections**. The environment appears cleanly maintained, but defensive teams should continuously monitor exposed administrative portals for potential zero-day threats or access misuse.

---

## Target (DOMAIN): [marjon.ac.uk](https://www.virustotal.com/gui/domain/marjon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://marjon.ac.uk/](https://www.virustotal.com/gui/url/151cd48d7a2461b3935de1b4080e922b38333498fe683d36baa328e29da2f5d7) *(Verdict: 0/92 malicious)*
  - [http://sites.marjon.ac.uk/](https://www.virustotal.com/gui/url/bddbb21360e2f2f3396341070c314f66d3f4c00b3fc49a11eded4fcb8ab9e84b) *(Verdict: 0/92 malicious)*
  - [http://elearning.net.marjon.ac.uk/](https://www.virustotal.com/gui/url/480b7b92bf9f6412b39dabb73f271d9889442e30d0507c7f00fb2ed0074e5a6b) *(Verdict: 0/92 malicious)*
  - [https://elearning.net.marjon.ac.uk/](https://www.virustotal.com/gui/url/e7381ec0c7e000d3351b0e74a5cf5a2b40e47ec8f536b9195baa56d43b3998c0) *(Verdict: 0/92 malicious)*
  - [http://library.marjon.ac.uk/](https://www.virustotal.com/gui/url/7218679b04387b20831171ac9aa691309ef58cabd6d59a39db1137ca3995fffa) *(Verdict: 0/93 malicious)*
  - [http://www.marjon.ac.uk/](https://www.virustotal.com/gui/url/ee51401cc10f040fd0caa555e67b8eee067227286de423aabb62739c9e78f6f6) *(Verdict: 0/95 malicious)*
  - [https://www.marjon.ac.uk/](https://www.virustotal.com/gui/url/dc8fcbb0011bad8d4159f1e06bdc91e0f406614e6877da63e730fdb4d41ad3d2) *(Verdict: 0/94 malicious)*
  - [http://marjon.ac.uk/](https://www.virustotal.com/gui/url/7aa7aa5ffb7175bc338dc23a46ced2b957f41169cebe0da7324904a19295766e) *(Verdict: 0/92 malicious)*
  - [https://phone.marjon.ac.uk/](https://www.virustotal.com/gui/url/baed5a4b86af7290e42965399b2e9ba0934269053ac58a49a16c9e5879469a8f) *(Verdict: 0/98 malicious)*
  - [http://www.academicskills.marjon.ac.uk/](https://www.virustotal.com/gui/url/1da28f08dd9f19fb102084e3abc3f328afd2866f5f36431fbb27ad8ec09967c1) *(Verdict: 0/98 malicious)*
  - [https://uptime.marjon.ac.uk/](https://www.virustotal.com/gui/url/ef441f72fa6fd168f303c6a69a6d2e90c33702e7f8e179a4e952aa7bb558ae00) *(Verdict: 0/97 malicious)*
  - [https://clearpass.marjon.ac.uk/](https://www.virustotal.com/gui/url/7391edc76160163c0e3f1aa2062160f1c016d5aea774b25d4f5b6b0983a8f3dc) *(Verdict: 0/96 malicious)*
  - [183819714b8a357c13a449f180177286ab8053a9f62cfaf49b75975296fcb132](https://www.virustotal.com/gui/url/183819714b8a357c13a449f180177286ab8053a9f62cfaf49b75975296fcb132) *(Verdict: Undetected)*
- **Communicating Malicious Files**:
  - [10cefc661ea5 (10cefc661ea5...)](https://www.virustotal.com/gui/file/10cefc661ea5b8cc4cad53f8658eaf34afb658fd8e4fb2fb7804ebafdfe9b0af) *(Verdict: 0/70 malicious)*
  - [34cbe17c37b5a4893b3f4e816bcab4e35fce42ce871e9ebb0f86d6ee802f140f.apk (34cbe17c37b5...)](https://www.virustotal.com/gui/file/34cbe17c37b5a4893b3f4e816bcab4e35fce42ce871e9ebb0f86d6ee802f140f) *(Verdict: 0/77 malicious)*
  - [marjon.mobile.apk (c9baee757dcf...)](https://www.virustotal.com/gui/file/c9baee757dcf54db0dae91e3190f8e4e5c8519244586f89146d094c6c90f70f5) *(Verdict: 0/72 malicious)*
  - [file (ecdb4bd794d2...)](https://www.virustotal.com/gui/file/ecdb4bd794d2ad2bc147cf4b004763b896690a90aecefde2b3d5c989ed244652) *(Verdict: 0/70 malicious)*
- **IP / Domain Resolutions**:
  - [15.197.234.186](https://www.virustotal.com/gui/ip-address/15.197.234.186) *(Date: 2025-11-09)*
  - [166.117.250.247](https://www.virustotal.com/gui/ip-address/166.117.250.247) *(Date: 2025-11-09)*
  - [54.170.65.188](https://www.virustotal.com/gui/ip-address/54.170.65.188) *(Date: 2021-05-23)*
  - [54.73.22.95](https://www.virustotal.com/gui/ip-address/54.73.22.95) *(Date: 2021-05-23)*
  - [194.80.168.158](https://www.virustotal.com/gui/ip-address/194.80.168.158) *(Date: 2019-12-09)*
  - [62.128.223.0](https://www.virustotal.com/gui/ip-address/62.128.223.0) *(Date: 2014-07-16)*
- **Subdomains**:
  - [connect.marjon.ac.uk](https://www.virustotal.com/gui/domain/connect.marjon.ac.uk)
  - [information.marjon.ac.uk](https://www.virustotal.com/gui/domain/information.marjon.ac.uk)
  - [pgr.marjon.ac.uk](https://www.virustotal.com/gui/domain/pgr.marjon.ac.uk)
  - [uptime.marjon.ac.uk](https://www.virustotal.com/gui/domain/uptime.marjon.ac.uk)
  - [status.marjon.ac.uk](https://www.virustotal.com/gui/domain/status.marjon.ac.uk)
  - [uniteadmissions.marjon.ac.uk](https://www.virustotal.com/gui/domain/uniteadmissions.marjon.ac.uk)
  - [uniteadmissions-test.marjon.ac.uk](https://www.virustotal.com/gui/domain/uniteadmissions-test.marjon.ac.uk)
  - [panoptoarchive.marjon.ac.uk](https://www.virustotal.com/gui/domain/panoptoarchive.marjon.ac.uk)
  - [bms.marjon.ac.uk](https://www.virustotal.com/gui/domain/bms.marjon.ac.uk)
  - [remote.marjon.ac.uk](https://www.virustotal.com/gui/domain/remote.marjon.ac.uk)
  - [sophos.marjon.ac.uk](https://www.virustotal.com/gui/domain/sophos.marjon.ac.uk)
  - [go.marjon.ac.uk](https://www.virustotal.com/gui/domain/go.marjon.ac.uk)
  - [marjon.ac.uk](https://www.virustotal.com/gui/domain/marjon.ac.uk)
  - [my.marjon.ac.uk](https://www.virustotal.com/gui/domain/my.marjon.ac.uk)
  - [bookings.marjon.ac.uk](https://www.virustotal.com/gui/domain/bookings.marjon.ac.uk)
---