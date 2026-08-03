# GTI Analysis Report
Generated on: 2026-07-31 13:27:10


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Area:** Assessment of Target Infrastructure and Domain Telemetry  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on GTI/VirusTotal telemetry data collected on July 31, 2026. The dataset encompasses network indicators and infrastructure relationships for four primary academic domains: [caxton.ac.uk](https://www.virustotal.com/gui/domain/caxton.ac.uk), [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk), [symonds.ac.uk](https://www.virustotal.com/gui/domain/symonds.ac.uk), and [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk).

### Key Findings
* **Overall Threat Severity:** **NONE / UNDETECTED**. Across all evaluated target domains, subdomains, historical IP resolutions, and associated URLs, 0 out of 91+ security vendor engines flagged any assets as malicious or suspicious.
* **Infrastructure Overlap:** Shared IP ranges within the UK academic network infrastructure (JANET subnet `194.80.180.0/24`) were identified across multiple targets. Specifically, [caxton.ac.uk](https://www.virustotal.com/gui/domain/caxton.ac.uk) and [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk) both resolved historically to [194.80.180.234](https://www.virustotal.com/gui/ip-address/194.80.180.234), while [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk) utilized [194.80.180.245](https://www.virustotal.com/gui/ip-address/194.80.180.245).
* **Attack Surface Overview:** While no malicious activity was detected, the infrastructure reveals significant public exposure of key educational management systems, authentication identity provider endpoints (e.g., [idp.psc.ac.uk](https://www.virustotal.com/gui/domain/idp.psc.ac.uk), [aauth.psc.ac.uk](https://www.virustotal.com/gui/domain/aauth.psc.ac.uk)), staff webmail portals, and internal management interfaces, which represent high-value targets for credential harvesting and social engineering campaigns.

---

## II. Threat Actors and Campaigns

### Telemetry Threat Attribution
Based on the current VirusTotal GTI dataset, **no specific Threat Actors or active Threat Campaigns** are linked to [caxton.ac.uk](https://www.virustotal.com/gui/domain/caxton.ac.uk), [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk), [symonds.ac.uk](https://www.virustotal.com/gui/domain/symonds.ac.uk), or [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk). 

### Sector Threat Landscape Analysis
Although no active adversary infrastructure was observed, higher education institutions (`.ac.uk` domains) remain high-priority targets for specific threat actor profiles:
1. **Credential Harvesting & Adversary-in-the-Middle (AiTM) Phishing:** Threat groups regularly spoof academic identity authentication endpoints like [https://psc.ac.uk/ahed/signin](https://www.virustotal.com/gui/url/ec1f113f1d667ed630f90f861e79f18468d4357abc4d3fbcbf8ec37644ed45e1) and [https://webmail.psc.ac.uk/](https://www.virustotal.com/gui/url/d92f3eb8de2a232adc525432622376f478205f44a490c95b490e1c8f50742305) to steal academic credentials, gain access to research data, or compromise institutional email accounts.
2. **Ransomware & Initial Access Brokers (IABs):** Exposed management portals such as [mis.psc.ac.uk](https://www.virustotal.com/gui/domain/mis.psc.ac.uk) and remote synchronization hosts such as [datasync1.psc.ac.uk](https://www.virustotal.com/gui/domain/datasync1.psc.ac.uk) and [datasync2.psc.ac.uk](https://www.virustotal.com/gui/domain/datasync2.psc.ac.uk) present potential ingress points if vulnerable services are left unpatched.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Identity & Access Management (IAM) Hardening:**
   * Enforce Multi-Factor Authentication (MFA), preferably FIDO2/WebAuthn, on all user-facing login portals including [https://psc.ac.uk/ahed/signin](https://www.virustotal.com/gui/url/ec1f113f1d667ed630f90f861e79f18468d4357abc4d3fbcbf8ec37644ed45e1), [https://mail.psc.ac.uk/](https://www.virustotal.com/gui/url/679e89f0edc30509424bdcb5c9832cdcea93e30a2586a8c7a60985a15631afb1), and [https://staff.psc.ac.uk/](https://www.virustotal.com/gui/url/ab71d2cef9a8f772c9724d4415764653b8e26dba6ebd454c8f1e89fde67e397c).
2. **Attack Surface Reduction:**
   * Restrict external access to internal administrative subdomains like [mis.psc.ac.uk](https://www.virustotal.com/gui/domain/mis.psc.ac.uk), [personnel.psc.ac.uk](https://www.virustotal.com/gui/domain/personnel.psc.ac.uk), and [datasync1.psc.ac.uk](https://www.virustotal.com/gui/domain/datasync1.psc.ac.uk) via IP whitelisting or behind an authenticated Zero Trust Network Access (ZTNA) gateway.
3. **Continuous Domain Monitoring & Brand Protection:**
   * Implement typosquatting and domain spoofing detection to proactively detect lookalike domains targeting [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk) or [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk).

### Threat Hunting YARA Rule
Although no malicious binaries were present in the target telemetry, the following draft YARA rule is engineered to detect generic credential-harvesting artifacts and phishing templates targeting educational authentication portals.

```yara
rule Academic_Portal_Phishing_Hunter {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects suspicious HTML/JS credential harvesting pages targeting educational authentication portals"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $p1 = "<form" ascii nocase
        $p2 = "type=\"password\"" ascii nocase
        $a1 = "webmail" ascii nocase
        $a2 = "intranet" ascii nocase
        $a3 = "signin" ascii nocase
        $a4 = "auth" ascii nocase
        $phish1 = "Sign in to your account" ascii nocase
        $phish2 = "Session Expired" ascii nocase
    condition:
        uint16(0) == 0x213C or uint16(0) == 0x3C21 or uint16(0) == 0x683C // <! or <! or <h
        and all of ($p*)
        and 2 of ($a*)
        and 1 of ($phish*)
}
```

### Network Blocklist Candidates
*Note: None of the following IP addresses or domains currently exhibit malicious behavior (Verdict: 0 Security Vendor Flagged). They should NOT be actively blocked in automated perimeter firewalls to avoid disruption of legitimate UK academic services, but they are cataloged here for infrastructure tracking.*

#### Resolved IP Addresses (For Telemetry Monitoring & Baseline Whitelisting)
* [194.80.180.234](https://www.virustotal.com/gui/ip-address/194.80.180.234) (Associated with [caxton.ac.uk](https://www.virustotal.com/gui/domain/caxton.ac.uk) and [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk))
* [194.80.180.218](https://www.virustotal.com/gui/ip-address/194.80.180.218) (Associated with [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk))
* [194.80.180.211](https://www.virustotal.com/gui/ip-address/194.80.180.211) (Associated with [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk))
* [194.80.180.245](https://www.virustotal.com/gui/ip-address/194.80.180.245) (Associated with [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk))
* [77.68.127.111](https://www.virustotal.com/gui/ip-address/77.68.127.111) (Associated with [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk))
* [88.208.203.78](https://www.virustotal.com/gui/ip-address/88.208.203.78) (Associated with [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk))

---

## IV. Key Threats Identified

The dataset was analyzed for malicious binaries, exploits, and bad infrastructure endpoints. Categorization by threat severity is as follows:

### Critical & High Severity Threats
* **None Identified:** No malicious payloads, executable binaries, web shells, or C2 nodes were detected within the analyzed datasets.

### Medium Severity Threats
* **None Identified:** No active phishing campaigns or malware distribution URLs were detected.

### Low Severity / Informational Exposure Surface
While zero files or domains were classified as malicious, public telemetry exposes several infrastructure endpoints that require monitoring:
* **Authentication & Identity Infrastructure:**
  * Endpoint [http://auth.psc.ac.uk/](https://www.virustotal.com/gui/url/744f0400039302460c51219cda5b7ae3c6a457d975d14c1619b06dde67b29607) and subdomains [idp.psc.ac.uk](https://www.virustotal.com/gui/domain/idp.psc.ac.uk) / [aauth.psc.ac.uk](https://www.virustotal.com/gui/domain/aauth.psc.ac.uk) process sensitive student and staff authentication transactions.
* **Internal Portal Exposure:**
  * External access endpoints like [http://intranet.psc.ac.uk/](https://www.virustotal.com/gui/url/112004ee4d68fbf6dc6bc77750ab354fe4015ae4a6abd50e79c07bb77f13c8ac), [https://intranet.psc.ac.uk/](https://www.virustotal.com/gui/url/466059c2545684a777af82054289f329479d84390851845de9d00474479b7a21), and subdomains [mis.psc.ac.uk](https://www.virustotal.com/gui/domain/mis.psc.ac.uk), [personnel.psc.ac.uk](https://www.virustotal.com/gui/domain/personnel.psc.ac.uk), [datasync1.psc.ac.uk](https://www.virustotal.com/gui/domain/datasync1.psc.ac.uk), and [datasync2.psc.ac.uk](https://www.virustotal.com/gui/domain/datasync2.psc.ac.uk) increase the risk of credential misuse if staff credentials are leaked.

---

## V. Undetected/Benign Observations

All target domains and associated infrastructure components evaluated in this assessment demonstrated a clean security posture. Below is a detailed breakdown of the benign observations across all target profiles:

### 1. Target Domain: [caxton.ac.uk](https://www.virustotal.com/gui/domain/caxton.ac.uk)
* **Verdict:** 0/91 Security Vendor Flags (UNDETECTED)
* **Severity:** NONE
* **Infrastructure Findings:**
  * **IP Resolutions:** Resolved to [194.80.180.234](https://www.virustotal.com/gui/ip-address/194.80.180.234).
  * **Subdomains:** [www.caxton.ac.uk](https://www.virustotal.com/gui/domain/www.caxton.ac.uk).
* **Assessment:** Purely benign educational web infrastructure with clean vendor reputation scores.

### 2. Target Domain: [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk)
* **Verdict:** 0/91 Security Vendor Flags (UNDETECTED)
* **Severity:** NONE
* **Infrastructure Findings:**
  * **Resolved IPs:**
    * [194.80.180.218](https://www.virustotal.com/gui/ip-address/194.80.180.218)
    * [194.80.180.211](https://www.virustotal.com/gui/ip-address/194.80.180.211)
    * [194.80.180.234](https://www.virustotal.com/gui/ip-address/194.80.180.234)
  * **Evaluated Contacted/Associated URLs (All 0 Vendor Flags):**
    * Root & Portal URLs: [https://psc.ac.uk/](https://www.virustotal.com/gui/url/fb567318f8a6ab54e1bfd619a2ce3be9778652c50eb6d6b09a3d9cd59ec4f4b1), [http://psc.ac.uk/](https://www.virustotal.com/gui/url/d73cd342d7047b61b96770227d22cac2e3d226baa7a31aca90c4d7dff2b53cc6)
    * Intranet & Staff: [http://intranet.psc.ac.uk/](https://www.virustotal.com/gui/url/112004ee4d68fbf6dc6bc77750ab354fe4015ae4a6abd50e79c07bb77f13c8ac), [https://intranet.psc.ac.uk/](https://www.virustotal.com/gui/url/466059c2545684a777af82054289f329479d84390851845de9d00474479b7a21), [https://staff.psc.ac.uk/](https://www.virustotal.com/gui/url/ab71d2cef9a8f772c9724d4415764653b8e26dba6ebd454c8f1e89fde67e397c), [http://staff.psc.ac.uk/](https://www.virustotal.com/gui/url/582a4e94f6f75da03ad6a0983ed670cff06a213e04411deac2fd671d8ad7d6e7)
    * Authentication & Email: [http://auth.psc.ac.uk/](https://www.virustotal.com/gui/url/744f0400039302460c51219cda5b7ae3c6a457d975d14c1619b06dde67b29607), [https://mail.psc.ac.uk/](https://www.virustotal.com/gui/url/679e89f0edc30509424bdcb5c9832cdcea93e30a2586a8c7a60985a15631afb1), [https://webmail.psc.ac.uk/](https://www.virustotal.com/gui/url/d92f3eb8de2a232adc525432622376f478205f44a490c95b490e1c8f50742305), [https://ahed.psc.ac.uk/](https://www.virustotal.com/gui/url/1b26dc2cce2cb0d05067c1368044d7382aadbbc1007738a3595f5dcf332a9c1a), [https://psc.ac.uk/ahed/signin](https://www.virustotal.com/gui/url/ec1f113f1d667ed630f90f861e79f18468d4357abc4d3fbcbf8ec37644ed45e1)
    * Media & Proxy Services: [http://gms-24-1.psc.ac.uk/](https://www.virustotal.com/gui/url/d5282f7310945ea724cebd730fc7367e4a877119a3bd46ef1b0f3228544f34f2), [http://video.psc.ac.uk/](https://www.virustotal.com/gui/url/9b85115a586ea1b7e64b2d9574e0b240ebe0186f2d808e352f5fbc7c6924e3d7), [https://wwwproxy.psc.ac.uk/](https://www.virustotal.com/gui/url/1fbfe3c19b3b20f089c746dafca19de563fb27ee2a0f648fbadf3615e06fa9d6), [https://parents.psc.ac.uk/](https://www.virustotal.com/gui/url/663844a354e88ac79ec9da71944a0f81b978eca210aa9d18089f15f34fb6136c)
  * **Identified Subdomains:**
    * [wwwproxy.psc.ac.uk](https://www.virustotal.com/gui/domain/wwwproxy.psc.ac.uk), [gms-24-1.psc.ac.uk](https://www.virustotal.com/gui/domain/gms-24-1.psc.ac.uk), [mis.psc.ac.uk](https://www.virustotal.com/gui/domain/mis.psc.ac.uk), [aauth.psc.ac.uk](https://www.virustotal.com/gui/domain/aauth.psc.ac.uk), [webmail.psc.ac.uk](https://www.virustotal.com/gui/domain/webmail.psc.ac.uk), [idp.psc.ac.uk](https://www.virustotal.com/gui/domain/idp.psc.ac.uk), [openevening.psc.ac.uk](https://www.virustotal.com/gui/domain/openevening.psc.ac.uk), [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk), [personnel.psc.ac.uk](https://www.virustotal.com/gui/domain/personnel.psc.ac.uk), [7radio.psc.ac.uk](https://www.virustotal.com/gui/domain/7radio.psc.ac.uk), [ace.psc.ac.uk](https://www.virustotal.com/gui/domain/ace.psc.ac.uk), [blenny.psc.ac.uk](https://www.virustotal.com/gui/domain/blenny.psc.ac.uk), [data.psc.ac.uk](https://www.virustotal.com/gui/domain/data.psc.ac.uk), [datasync1.psc.ac.uk](https://www.virustotal.com/gui/domain/datasync1.psc.ac.uk), [datasync2.psc.ac.uk](https://www.virustotal.com/gui/domain/datasync2.psc.ac.uk)

### 3. Target Domain: [symonds.ac.uk](https://www.virustotal.com/gui/domain/symonds.ac.uk)
* **Verdict:** 0/91 Security Vendor Flags (UNDETECTED)
* **Severity:** NONE
* **Assessment:** Benign domain record with zero security detections.

### 4. Target Domain: [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk)
* **Verdict:** 0/91 Security Vendor Flags (UNDETECTED)
* **Severity:** NONE
* **Infrastructure Findings:**
  * **Resolved IPs:**
    * [77.68.127.111](https://www.virustotal.com/gui/ip-address/77.68.127.111)
    * [88.208.203.78](https://www.virustotal.com/gui/ip-address/88.208.203.78)
    * [194.80.180.245](https://www.virustotal.com/gui/ip-address/194.80.180.245)
  * **Evaluated Contacted/Associated URLs (All 0 Vendor Flags):**
    * [http://wessexsfc.ac.uk/](https://www.virustotal.com/gui/url/053d631618b0d96118ef13d1e8627136c9bfde0a08be58d3845b204327b37478)
    * [https://wessexsfc.ac.uk/](https://www.virustotal.com/gui/url/6ff764b2e89c169ad65c540a53f148a8c3d700562148e89b9510aac4684bb7f6)
    * [https://wessexsfc.ac.uk/courses/](https://www.virustotal.com/gui/url/125236660db579d2a4df619e396f11c98a1924e10d8b34f1d2f561892e215491)
    * [https://wessexsfc.ac.uk/recruitment-and-vacancies](https://www.virustotal.com/gui/url/a64a6ce8620663f66d9184dbe5ddcf175b64760bb5f06a1b49ca8acbf45467ff)
    * Document Links: [https://wessexsfc.ac.uk/courses/files/166/Brochure2021.pdf](https://www.virustotal.com/gui/url/ac6e5a60df1c8459e250ddb2fb7f6df6ea560bfe1a55105fd9c51445b1cdf354), [https://wessexsfc.ac.uk/courses/files/169/Brochure2021.pdf](https://www.virustotal.com/gui/url/e55915880496f88813dcf6a146417e4b99ea826f7c995d105cc7950c904404d8), [https://wessexsfc.ac.uk/downloads/Presentation%20to%20Hants%20NQTsNickAllen.pdf](https://www.virustotal.com/gui/url/c55fbe6e65b43b1eb0261edee8b57d39e7a3db2c1fc9aa19eff7dcf54c4c8713)
    * Event Links: [https://wessexsfc.ac.uk/courses/event/detail/169](https://www.virustotal.com/gui/url/9617d08d67f6121a44335f54a7da0f40f4951c0c680956afff8fb339ce25c3cc), [https://wessexsfc.ac.uk/courses/event/detail/194](https://www.virustotal.com/gui/url/c645565b265524eb45a15d1575114fc139d091beb0164f1ef8ca8310e81d1604), [https://wessexsfc.ac.uk/courses/event/detail/86](https://www.virustotal.com/gui/url/0e5c92d2b0ac361c1b3eafe8a960d5c7a83e861e5721d10ef5f149a199f433c6), [https://wessexsfc.ac.uk/colleges](https://www.virustotal.com/gui/url/b485ceaba3b9df4f8fd78714cf8bd4c1cce303a732ce49cb72cce676dffd9bbf)
  * **Identified Subdomains:**
    * [www.wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/www.wessexsfc.ac.uk)
    * [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk)

### Conclusion
The current telemetry analysis demonstrates a **clean security profile** across all evaluated academic domain networks. No immediate threat remediation or IP blacklisting is required. Continued passive logging and adherence to identity security best practices remain the primary recommended controls.

---

## Target (DOMAIN): [caxton.ac.uk](https://www.virustotal.com/gui/domain/caxton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.80.180.234](https://www.virustotal.com/gui/ip-address/194.80.180.234) *(Date: 2018-09-07)*
- **Subdomains**:
  - [www.caxton.ac.uk](https://www.virustotal.com/gui/domain/www.caxton.ac.uk)
---
## Target (DOMAIN): [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://psc.ac.uk/](https://www.virustotal.com/gui/url/fb567318f8a6ab54e1bfd619a2ce3be9778652c50eb6d6b09a3d9cd59ec4f4b1) *(Verdict: 0/92 malicious)*
  - [http://intranet.psc.ac.uk/](https://www.virustotal.com/gui/url/112004ee4d68fbf6dc6bc77750ab354fe4015ae4a6abd50e79c07bb77f13c8ac) *(Verdict: 0/92 malicious)*
  - [https://staff.psc.ac.uk/](https://www.virustotal.com/gui/url/ab71d2cef9a8f772c9724d4415764653b8e26dba6ebd454c8f1e89fde67e397c) *(Verdict: 0/92 malicious)*
  - [http://psc.ac.uk/](https://www.virustotal.com/gui/url/d73cd342d7047b61b96770227d22cac2e3d226baa7a31aca90c4d7dff2b53cc6) *(Verdict: 0/92 malicious)*
  - [http://staff.psc.ac.uk/](https://www.virustotal.com/gui/url/582a4e94f6f75da03ad6a0983ed670cff06a213e04411deac2fd671d8ad7d6e7) *(Verdict: 0/92 malicious)*
  - [http://gms-24-1.psc.ac.uk/](https://www.virustotal.com/gui/url/d5282f7310945ea724cebd730fc7367e4a877119a3bd46ef1b0f3228544f34f2) *(Verdict: 0/92 malicious)*
  - [http://auth.psc.ac.uk/](https://www.virustotal.com/gui/url/744f0400039302460c51219cda5b7ae3c6a457d975d14c1619b06dde67b29607) *(Verdict: 0/93 malicious)*
  - [http://video.psc.ac.uk/](https://www.virustotal.com/gui/url/9b85115a586ea1b7e64b2d9574e0b240ebe0186f2d808e352f5fbc7c6924e3d7) *(Verdict: 0/93 malicious)*
  - [https://wwwproxy.psc.ac.uk/](https://www.virustotal.com/gui/url/1fbfe3c19b3b20f089c746dafca19de563fb27ee2a0f648fbadf3615e06fa9d6) *(Verdict: 0/94 malicious)*
  - [https://intranet.psc.ac.uk/](https://www.virustotal.com/gui/url/466059c2545684a777af82054289f329479d84390851845de9d00474479b7a21) *(Verdict: 0/92 malicious)*
  - [https://mail.psc.ac.uk/](https://www.virustotal.com/gui/url/679e89f0edc30509424bdcb5c9832cdcea93e30a2586a8c7a60985a15631afb1) *(Verdict: 0/98 malicious)*
  - [https://webmail.psc.ac.uk/](https://www.virustotal.com/gui/url/d92f3eb8de2a232adc525432622376f478205f44a490c95b490e1c8f50742305) *(Verdict: 0/97 malicious)*
  - [https://parents.psc.ac.uk/](https://www.virustotal.com/gui/url/663844a354e88ac79ec9da71944a0f81b978eca210aa9d18089f15f34fb6136c) *(Verdict: 0/97 malicious)*
  - [https://ahed.psc.ac.uk/](https://www.virustotal.com/gui/url/1b26dc2cce2cb0d05067c1368044d7382aadbbc1007738a3595f5dcf332a9c1a) *(Verdict: 0/97 malicious)*
  - [https://psc.ac.uk/ahed/signin](https://www.virustotal.com/gui/url/ec1f113f1d667ed630f90f861e79f18468d4357abc4d3fbcbf8ec37644ed45e1) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [194.80.180.218](https://www.virustotal.com/gui/ip-address/194.80.180.218) *(Date: 2022-04-04)*
  - [194.80.180.211](https://www.virustotal.com/gui/ip-address/194.80.180.211) *(Date: 2019-10-25)*
  - [194.80.180.234](https://www.virustotal.com/gui/ip-address/194.80.180.234) *(Date: 2018-06-17)*
- **Subdomains**:
  - [wwwproxy.psc.ac.uk](https://www.virustotal.com/gui/domain/wwwproxy.psc.ac.uk)
  - [gms-24-1.psc.ac.uk](https://www.virustotal.com/gui/domain/gms-24-1.psc.ac.uk)
  - [mis.psc.ac.uk](https://www.virustotal.com/gui/domain/mis.psc.ac.uk)
  - [aauth.psc.ac.uk](https://www.virustotal.com/gui/domain/aauth.psc.ac.uk)
  - [webmail.psc.ac.uk](https://www.virustotal.com/gui/domain/webmail.psc.ac.uk)
  - [idp.psc.ac.uk](https://www.virustotal.com/gui/domain/idp.psc.ac.uk)
  - [openevening.psc.ac.uk](https://www.virustotal.com/gui/domain/openevening.psc.ac.uk)
  - [psc.ac.uk](https://www.virustotal.com/gui/domain/psc.ac.uk)
  - [personnel.psc.ac.uk](https://www.virustotal.com/gui/domain/personnel.psc.ac.uk)
  - [7radio.psc.ac.uk](https://www.virustotal.com/gui/domain/7radio.psc.ac.uk)
  - [ace.psc.ac.uk](https://www.virustotal.com/gui/domain/ace.psc.ac.uk)
  - [blenny.psc.ac.uk](https://www.virustotal.com/gui/domain/blenny.psc.ac.uk)
  - [data.psc.ac.uk](https://www.virustotal.com/gui/domain/data.psc.ac.uk)
  - [datasync1.psc.ac.uk](https://www.virustotal.com/gui/domain/datasync1.psc.ac.uk)
  - [datasync2.psc.ac.uk](https://www.virustotal.com/gui/domain/datasync2.psc.ac.uk)
---
## Target (DOMAIN): [symonds.ac.uk](https://www.virustotal.com/gui/domain/symonds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://wessexsfc.ac.uk/](https://www.virustotal.com/gui/url/053d631618b0d96118ef13d1e8627136c9bfde0a08be58d3845b204327b37478) *(Verdict: 0/93 malicious)*
  - [https://wessexsfc.ac.uk/courses/](https://www.virustotal.com/gui/url/125236660db579d2a4df619e396f11c98a1924e10d8b34f1d2f561892e215491) *(Verdict: 0/97 malicious)*
  - [https://wessexsfc.ac.uk/](https://www.virustotal.com/gui/url/6ff764b2e89c169ad65c540a53f148a8c3d700562148e89b9510aac4684bb7f6) *(Verdict: 0/97 malicious)*
  - [https://wessexsfc.ac.uk/recruitment-and-vacancies](https://www.virustotal.com/gui/url/a64a6ce8620663f66d9184dbe5ddcf175b64760bb5f06a1b49ca8acbf45467ff) *(Verdict: 0/96 malicious)*
  - [https://wessexsfc.ac.uk/courses/files/166/Brochure2021.pdf](https://www.virustotal.com/gui/url/ac6e5a60df1c8459e250ddb2fb7f6df6ea560bfe1a55105fd9c51445b1cdf354) *(Verdict: 0/92 malicious)*
  - [https://wessexsfc.ac.uk/courses/files/169/Brochure2021.pdf](https://www.virustotal.com/gui/url/e55915880496f88813dcf6a146417e4b99ea826f7c995d105cc7950c904404d8) *(Verdict: 0/90 malicious)*
  - [https://wessexsfc.ac.uk/downloads/Presentation%20to%20Hants%20NQTsNickAllen.pdf](https://www.virustotal.com/gui/url/c55fbe6e65b43b1eb0261edee8b57d39e7a3db2c1fc9aa19eff7dcf54c4c8713) *(Verdict: 0/90 malicious)*
  - [https://wessexsfc.ac.uk/courses/event/detail/169](https://www.virustotal.com/gui/url/9617d08d67f6121a44335f54a7da0f40f4951c0c680956afff8fb339ce25c3cc) *(Verdict: 0/89 malicious)*
  - [https://wessexsfc.ac.uk/courses/event/detail/194](https://www.virustotal.com/gui/url/c645565b265524eb45a15d1575114fc139d091beb0164f1ef8ca8310e81d1604) *(Verdict: 0/87 malicious)*
  - [https://wessexsfc.ac.uk/courses/event/detail/86](https://www.virustotal.com/gui/url/0e5c92d2b0ac361c1b3eafe8a960d5c7a83e861e5721d10ef5f149a199f433c6) *(Verdict: 0/83 malicious)*
  - [https://wessexsfc.ac.uk/colleges](https://www.virustotal.com/gui/url/b485ceaba3b9df4f8fd78714cf8bd4c1cce303a732ce49cb72cce676dffd9bbf) *(Verdict: 0/80 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.127.111](https://www.virustotal.com/gui/ip-address/77.68.127.111) *(Date: 2021-10-02)*
  - [88.208.203.78](https://www.virustotal.com/gui/ip-address/88.208.203.78) *(Date: 2020-09-06)*
  - [194.80.180.245](https://www.virustotal.com/gui/ip-address/194.80.180.245) *(Date: 2019-09-12)*
- **Subdomains**:
  - [www.wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/www.wessexsfc.ac.uk)
  - [wessexsfc.ac.uk](https://www.virustotal.com/gui/domain/wessexsfc.ac.uk)
---