# GTI Analysis Report
Generated on: 2026-07-31 13:37:21


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Strode College Web Infrastructure & Threat Analysis

**Date of Analysis:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [strode-coll.ac.uk](https://www.virustotal.com/gui/domain/strode-coll.ac.uk), [strode-college.ac.uk](https://www.virustotal.com/gui/domain/strode-college.ac.uk), [strode.ac.uk](https://www.virustotal.com/gui/domain/strode.ac.uk), [strodecollege.ac.uk](https://www.virustotal.com/gui/domain/strodecollege.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain umbrella associated with Strode College, encompassing primary, secondary, and legacy domains. The security assessment evaluated technical indicators across security vendor detection engines, communicating artifacts, network resolutions, and active subdomains.

### Key Assessment Findings:
* **Zero Active Malicious Detections:** All analyzed core domains—[strode-coll.ac.uk](https://www.virustotal.com/gui/domain/strode-coll.ac.uk), [strode-college.ac.uk](https://www.virustotal.com/gui/domain/strode-college.ac.uk), [strode.ac.uk](https://www.virustotal.com/gui/domain/strode.ac.uk), and [strodecollege.ac.uk](https://www.virustotal.com/gui/domain/strodecollege.ac.uk)—maintain clean reputation scores across up to 97 security vendors (`0/91` to `0/97` malicious detections).
* **Communicating Mobile File Activity:** An Android package file, [com.scotty65-29.apk (d1414ce41c28...)](https://www.virustotal.com/gui/file/d1414ce41c286f3cc11b9da4a23e9b791cbf2fa404998326de3842c20b282d5f), was observed communicating with [strode-college.ac.uk](https://www.virustotal.com/gui/domain/strode-college.ac.uk). Although currently undetected by security vendors (`0/74`), the non-standard naming convention (`com.scotty65-29`) and mobile execution context require continued monitoring to prevent unapproved telemetry or covert channel communication.
* **Attack Surface and Exposure:** A significant internal and operational sub-domain structure exists under [strode-college.ac.uk](https://www.virustotal.com/gui/domain/strode-college.ac.uk), including critical access portals such as [vpn.strode-college.ac.uk](https://www.virustotal.com/gui/domain/vpn.strode-college.ac.uk), [outlook.strode-college.ac.uk](https://www.virustotal.com/gui/domain/outlook.strode-college.ac.uk), [cas.strode-college.ac.uk](https://www.virustotal.com/gui/domain/cas.strode-college.ac.uk), [portal.strode-college.ac.uk](https://www.virustotal.com/gui/domain/portal.strode-college.ac.uk), and [sharepoint.strode-college.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.strode-college.ac.uk).
* **Infrastructure Modernization:** Target web traffic relies heavily on Cloudflare CDN protection ([104.21.36.176](https://www.virustotal.com/gui/ip-address/104.21.36.176), [172.67.197.237](https://www.virustotal.com/gui/ip-address/172.67.197.237), [104.21.76.105](https://www.virustotal.com/gui/ip-address/104.21.76.105), [172.67.193.15](https://www.virustotal.com/gui/ip-address/172.67.193.15)), alongside legacy resolution records ([212.159.8.91](https://www.virustotal.com/gui/ip-address/212.159.8.91), [212.219.116.0](https://www.virustotal.com/gui/ip-address/212.219.116.0), [192.124.249.61](https://www.virustotal.com/gui/ip-address/192.124.249.61)).

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
* **Direct Attribution:** Currently, **no specific Advanced Persistent Threat (APT) groups or cybercrime syndicates** have been linked to the subject domains or files within vendor intelligence feeds.
* **Targeting Context:** Educational entities within the academic domain (`.ac.uk`) are systematically targeted by opportunistic actors for credential harvesting, social engineering, and ransomware access brokering.

### Campaign Analysis
* **Observed Campaign Signatures:** No active malware distribution or phishing campaigns are directly referencing these targets in current threat feeds.
* **Potential Attack Vectors:** Exposed administrative login portals (e.g., [vpn.strode-college.ac.uk](https://www.virustotal.com/gui/domain/vpn.strode-college.ac.uk) and [cas.strode-college.ac.uk](https://www.virustotal.com/gui/domain/cas.strode-college.ac.uk)) present attractive targets for credential stuffing, brute-forcing, and vulnerability exploitation campaigns.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Enforce Multi-Factor Authentication (MFA):** Ensure strict, phishing-resistant MFA is enforced across all external access points, specifically [vpn.strode-college.ac.uk](https://www.virustotal.com/gui/domain/vpn.strode-college.ac.uk), [outlook.strode-college.ac.uk](https://www.virustotal.com/gui/domain/outlook.strode-college.ac.uk), and [cas.strode-college.ac.uk](https://www.virustotal.com/gui/domain/cas.strode-college.ac.uk).
2. **Mobile Application Auditing:** Perform binary analysis and sandbox inspection on the communicating application [com.scotty65-29.apk (d1414ce41c28...)](https://www.virustotal.com/gui/file/d1414ce41c286f3cc11b9da4a23e9b791cbf2fa404998326de3842c20b282d5f) to ensure it is not an unauthorized or compromised application generating internal traffic.
3. **Subdomain Hardening & Decommissioning:** Review exposure for legacy or development subdomains such as [beta.strode-college.ac.uk](https://www.virustotal.com/gui/domain/beta.strode-college.ac.uk) and [v1.strode-college.ac.uk](https://www.virustotal.com/gui/domain/v1.strode-college.ac.uk). Deprecate unused records to prevent subdomain hijacking.
4. **Cloudflare WAF Configuration:** Verify that Cloudflare web application firewall (WAF) rules cover all active subdomains routing through [104.21.36.176](https://www.virustotal.com/gui/ip-address/104.21.36.176) and [172.67.197.237](https://www.virustotal.com/gui/ip-address/172.67.197.237).

### Draft YARA Rule Syntax
The following YARA rule is designed to detect suspicious Android package artifacts referencing institutional domains or matching identified communicating package structures.

```yara
rule Suspicious_Android_Package_StrodeComm {
    meta:
        description = "Detects Android package files associated with communications to Strode infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference_hash = "d1414ce41c286f3cc11b9da4a23e9b791cbf2fa404998326de3842c20b282d5f"
    strings:
        $zip_header = { 50 4B 03 04 }
        $pkg_name = "com.scotty65-29" ascii wide
        $domain_ref = "strode-college.ac.uk" ascii wide
    condition:
        $zip_header at 0 and ($pkg_name or $domain_ref)
}
```

### Network Monitoring & Blocklist Candidates
*Note: The following infrastructure indicators represent key network assets associated with target operations. Monitoring is recommended rather than immediate blocking for legitimate operational assets.*

* **Domains:**
  * [strode-coll.ac.uk](https://www.virustotal.com/gui/domain/strode-coll.ac.uk)
  * [strode-college.ac.uk](https://www.virustotal.com/gui/domain/strode-college.ac.uk)
  * [strode.ac.uk](https://www.virustotal.com/gui/domain/strode.ac.uk)
  * [strodecollege.ac.uk](https://www.virustotal.com/gui/domain/strodecollege.ac.uk)
* **Active Routing IP Addresses (Cloudflare CDN):**
  * [104.21.36.176](https://www.virustotal.com/gui/ip-address/104.21.36.176)
  * [172.67.197.237](https://www.virustotal.com/gui/ip-address/172.67.197.237)
  * [104.21.76.105](https://www.virustotal.com/gui/ip-address/104.21.76.105)
  * [172.67.193.15](https://www.virustotal.com/gui/ip-address/172.67.193.15)
* **Historical / Direct Resolving IPs:**
  * [212.159.8.91](https://www.virustotal.com/gui/ip-address/212.159.8.91)
  * [212.159.9.91](https://www.virustotal.com/gui/ip-address/212.159.9.91)
  * [192.124.249.61](https://www.virustotal.com/gui/ip-address/192.124.249.61)
  * [212.113.145.155](https://www.virustotal.com/gui/ip-address/212.113.145.155)
  * [81.17.66.190](https://www.virustotal.com/gui/ip-address/81.17.66.190)
  * [212.219.116.0](https://www.virustotal.com/gui/ip-address/212.219.116.0)

---

## IV. Key Threats Identified

### Categorized Analysis by Risk Severity

#### 1. CRITICAL SEVERITY
* **None Identified:** No items within the provided dataset trigger critical risk flags or confirmed malware alerts.

#### 2. HIGH SEVERITY
* **None Identified:** No confirmed exploits, active command-and-control (C2) servers, or malicious payloads were detected.

#### 3. MEDIUM SEVERITY (Attack Surface Exposure)
* **Exposed Administrative & Authentication Endpoints:**  
  The subdomains listed under [strode-college.ac.uk](https://www.virustotal.com/gui/domain/strode-college.ac.uk) represent high-value targets for operational disruption and credential theft:
  * **VPN Gateway:** [vpn.strode-college.ac.uk](https://www.virustotal.com/gui/domain/vpn.strode-college.ac.uk)
  * **Central Authentication:** [cas.strode-college.ac.uk](https://www.virustotal.com/gui/domain/cas.strode-college.ac.uk)
  * **Webmail:** [outlook.strode-college.ac.uk](https://www.virustotal.com/gui/domain/outlook.strode-college.ac.uk)
  * **Collaborative Platforms:** [sharepoint.strode-college.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.strode-college.ac.uk) and [portal.strode-college.ac.uk](https://www.virustotal.com/gui/domain/portal.strode-college.ac.uk)
  * **Administrative Management:** [ebis.strode-college.ac.uk](https://www.virustotal.com/gui/domain/ebis.strode-college.ac.uk), [promonitor.strode-college.ac.uk](https://www.virustotal.com/gui/domain/promonitor.strode-college.ac.uk), and [bksb.strode-college.ac.uk](https://www.virustotal.com/gui/domain/bksb.strode-college.ac.uk)

#### 4. LOW / INFORMATIONAL SEVERITY
* **Communicating File Flag:**
  * File Hash / Identification: [com.scotty65-29.apk (d1414ce41c28...)](https://www.virustotal.com/gui/file/d1414ce41c286f3cc11b9da4a23e9b791cbf2fa404998326de3842c20b282d5f)
  * Detection Status: `0/74` vendors flagged as malicious.
  * Context: An Android application communicating directly with [strode-college.ac.uk](https://www.virustotal.com/gui/domain/strode-college.ac.uk). While unflagged, mobile packages with custom non-market naming conventions should be validated to ensure they are not custom side-loaded utilities or unauthorized tracking tools.

---

## V. Undetected/Benign Observations

All key targets and associated communications have been evaluated as undetected/benign by security engines. Below is a breakdown of the verified clean infrastructure elements:

### 1. Primary Target Domains
* **[strode-coll.ac.uk](https://www.virustotal.com/gui/domain/strode-coll.ac.uk):** Detection verdict `0/91`. Serves legacy or secondary routing. Subdomains include [ftp.strode-coll.ac.uk](https://www.virustotal.com/gui/domain/ftp.strode-coll.ac.uk) and [mail.strode-coll.ac.uk](https://www.virustotal.com/gui/domain/mail.strode-coll.ac.uk). Historic IP resolutions include [212.159.8.91](https://www.virustotal.com/gui/ip-address/212.159.8.91) and [212.159.9.91](https://www.virustotal.com/gui/ip-address/212.159.9.91).
* **[strode-college.ac.uk](https://www.virustotal.com/gui/domain/strode-college.ac.uk):** Detection verdict `0/91`. Primary functional domain housing student and operational services. Subdomains include [parentsandcarers.strode-college.ac.uk](https://www.virustotal.com/gui/domain/parentsandcarers.strode-college.ac.uk), [beta.strode-college.ac.uk](https://www.virustotal.com/gui/domain/beta.strode-college.ac.uk), [da.strode-college.ac.uk](https://www.virustotal.com/gui/domain/da.strode-college.ac.uk), [v1.strode-college.ac.uk](https://www.virustotal.com/gui/domain/v1.strode-college.ac.uk), [autodiscover.strode-college.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.strode-college.ac.uk), and [elib.strode-college.ac.uk](https://www.virustotal.com/gui/domain/elib.strode-college.ac.uk).
* **[strode.ac.uk](https://www.virustotal.com/gui/domain/strode.ac.uk):** Detection verdict `0/91`. Unflagged domain asset.
* **[strodecollege.ac.uk](https://www.virustotal.com/gui/domain/strodecollege.ac.uk):** Detection verdict `0/91`. Alternative web domain resolving to Cloudflare edge nodes [104.21.76.105](https://www.virustotal.com/gui/ip-address/104.21.76.105) and [172.67.193.15](https://www.virustotal.com/gui/ip-address/172.67.193.15), with active subdomain [www.strodecollege.ac.uk](https://www.virustotal.com/gui/domain/www.strodecollege.ac.uk).

### 2. Verified Clean URLs
The following associated web endpoints were scanned and confirmed clean:
* [https://strode-coll.ac.uk/](https://www.virustotal.com/gui/url/9f72dda51dfdc8ac60a7dc7104a6ebaf252a12f6d9c4113930bee9bcd3f71e3e) (`0/91`)
* [http://strode-coll.ac.uk/](https://www.virustotal.com/gui/url/8591e40a881cfbd32e214f834fc5f46e792ffefd077e43c12cde94c148f16972) (`0/71`)
* [http://strode-college.ac.uk/](https://www.virustotal.com/gui/url/610a202c6531b9027b1a7b9739f7bf65067922a4621eac90bbba25cd681626b0) (`0/92`)
* [https://strode-college.ac.uk/](https://www.virustotal.com/gui/url/cd032164fb1241e12f513aeb3eba5960850a2bb6cb40cb224d04ea5f674de66d) (`0/92`)
* [http://www.strode-college.ac.uk/](https://www.virustotal.com/gui/url/59b2dc2bdc87b77d7dc0c8cb1d7e0fc386ebc907fd8b92c6cc44608e5548f33f) (`0/93`)
* [https://www.strode-college.ac.uk/](https://www.virustotal.com/gui/url/b58fc9a72bc5f937899ac631838a189e4f36775a176140cf3b18dcc8f766a73b) (`0/97`)
* [https://www.strodecollege.ac.uk/](https://www.virustotal.com/gui/url/8941928148318a6353ad6cca02c6875fd5e61aa677e0dc1b56538b681eb45c7f) (`0/94`)
* [http://strodecollege.ac.uk/](https://www.virustotal.com/gui/url/238324c4b4fb53a5924343b5a7599191760967e50b7cef42ae43ac6d33f06cf0) (`0/97`)

### Summary Outlook
The institutional assets exhibit a clean posture with no active malware or command-and-control infrastructure detected. Security posture management should focus on attack surface hygiene, validating mobile client telemetry, and protecting external identity boundaries against potential credential attacks.

---

## Target (DOMAIN): [strode-coll.ac.uk](https://www.virustotal.com/gui/domain/strode-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://strode-coll.ac.uk/](https://www.virustotal.com/gui/url/9f72dda51dfdc8ac60a7dc7104a6ebaf252a12f6d9c4113930bee9bcd3f71e3e) *(Verdict: 0/91 malicious)*
  - [http://strode-coll.ac.uk/](https://www.virustotal.com/gui/url/8591e40a881cfbd32e214f834fc5f46e792ffefd077e43c12cde94c148f16972) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [212.159.8.91](https://www.virustotal.com/gui/ip-address/212.159.8.91) *(Date: 2019-08-31)*
  - [212.159.9.91](https://www.virustotal.com/gui/ip-address/212.159.9.91) *(Date: 2019-08-31)*
- **Subdomains**:
  - [ftp.strode-coll.ac.uk](https://www.virustotal.com/gui/domain/ftp.strode-coll.ac.uk)
  - [mail.strode-coll.ac.uk](https://www.virustotal.com/gui/domain/mail.strode-coll.ac.uk)
  - [strode-coll.ac.uk](https://www.virustotal.com/gui/domain/strode-coll.ac.uk)
---
## Target (DOMAIN): [strode-college.ac.uk](https://www.virustotal.com/gui/domain/strode-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://strode-college.ac.uk/](https://www.virustotal.com/gui/url/610a202c6531b9027b1a7b9739f7bf65067922a4621eac90bbba25cd681626b0) *(Verdict: 0/92 malicious)*
  - [https://strode-college.ac.uk/](https://www.virustotal.com/gui/url/cd032164fb1241e12f513aeb3eba5960850a2bb6cb40cb224d04ea5f674de66d) *(Verdict: 0/92 malicious)*
  - [http://www.strode-college.ac.uk/](https://www.virustotal.com/gui/url/59b2dc2bdc87b77d7dc0c8cb1d7e0fc386ebc907fd8b92c6cc44608e5548f33f) *(Verdict: 0/93 malicious)*
  - [https://www.strode-college.ac.uk/](https://www.virustotal.com/gui/url/b58fc9a72bc5f937899ac631838a189e4f36775a176140cf3b18dcc8f766a73b) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [com.scotty65-29.apk (d1414ce41c28...)](https://www.virustotal.com/gui/file/d1414ce41c286f3cc11b9da4a23e9b791cbf2fa404998326de3842c20b282d5f) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.36.176](https://www.virustotal.com/gui/ip-address/104.21.36.176) *(Date: 2026-01-26)*
  - [172.67.197.237](https://www.virustotal.com/gui/ip-address/172.67.197.237) *(Date: 2026-01-26)*
  - [192.124.249.61](https://www.virustotal.com/gui/ip-address/192.124.249.61) *(Date: 2019-11-12)*
  - [212.113.145.155](https://www.virustotal.com/gui/ip-address/212.113.145.155) *(Date: 2016-08-14)*
  - [81.17.66.190](https://www.virustotal.com/gui/ip-address/81.17.66.190) *(Date: 2015-08-06)*
  - [212.219.116.0](https://www.virustotal.com/gui/ip-address/212.219.116.0) *(Date: 2014-10-12)*
- **Subdomains**:
  - [parentsandcarers.strode-college.ac.uk](https://www.virustotal.com/gui/domain/parentsandcarers.strode-college.ac.uk)
  - [strode-college.ac.uk](https://www.virustotal.com/gui/domain/strode-college.ac.uk)
  - [beta.strode-college.ac.uk](https://www.virustotal.com/gui/domain/beta.strode-college.ac.uk)
  - [da.strode-college.ac.uk](https://www.virustotal.com/gui/domain/da.strode-college.ac.uk)
  - [bksb.strode-college.ac.uk](https://www.virustotal.com/gui/domain/bksb.strode-college.ac.uk)
  - [ebis.strode-college.ac.uk](https://www.virustotal.com/gui/domain/ebis.strode-college.ac.uk)
  - [v1.strode-college.ac.uk](https://www.virustotal.com/gui/domain/v1.strode-college.ac.uk)
  - [autodiscover.strode-college.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.strode-college.ac.uk)
  - [vpn.strode-college.ac.uk](https://www.virustotal.com/gui/domain/vpn.strode-college.ac.uk)
  - [outlook.strode-college.ac.uk](https://www.virustotal.com/gui/domain/outlook.strode-college.ac.uk)
  - [promonitor.strode-college.ac.uk](https://www.virustotal.com/gui/domain/promonitor.strode-college.ac.uk)
  - [cas.strode-college.ac.uk](https://www.virustotal.com/gui/domain/cas.strode-college.ac.uk)
  - [elib.strode-college.ac.uk](https://www.virustotal.com/gui/domain/elib.strode-college.ac.uk)
  - [portal.strode-college.ac.uk](https://www.virustotal.com/gui/domain/portal.strode-college.ac.uk)
  - [sharepoint.strode-college.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.strode-college.ac.uk)
---
## Target (DOMAIN): [strode.ac.uk](https://www.virustotal.com/gui/domain/strode.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [strodecollege.ac.uk](https://www.virustotal.com/gui/domain/strodecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.strodecollege.ac.uk/](https://www.virustotal.com/gui/url/8941928148318a6353ad6cca02c6875fd5e61aa677e0dc1b56538b681eb45c7f) *(Verdict: 0/94 malicious)*
  - [http://strodecollege.ac.uk/](https://www.virustotal.com/gui/url/238324c4b4fb53a5924343b5a7599191760967e50b7cef42ae43ac6d33f06cf0) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.76.105](https://www.virustotal.com/gui/ip-address/104.21.76.105) *(Date: 2026-02-24)*
  - [172.67.193.15](https://www.virustotal.com/gui/ip-address/172.67.193.15) *(Date: 2026-02-24)*
- **Subdomains**:
  - [www.strodecollege.ac.uk](https://www.virustotal.com/gui/domain/www.strodecollege.ac.uk)
---