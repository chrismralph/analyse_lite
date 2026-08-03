# GTI Analysis Report
Generated on: 2026-07-31 13:13:19


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Infrastructure Analysis

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Entities:** UK Higher Education & Specialized Training Infrastructure (Lakes College, National College for Nuclear, Skills Hub Cumbria, West Cumbria College)

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of nine targeted academic domain assets and associated subdomains, web endpoints, and historical network resolutions. The analyzed infrastructure belongs to higher education institutions, specifically Lakes College and associated specialized entities like the National College for Nuclear.

### Core Findings
1. **Low Threat Prevalence Across Core Infrastructure:** The global vendor verdict across all primary domains—[lakescollege.ac.uk](https://www.virustotal.com/gui/domain/lakescollege.ac.uk), [lakescollegewestcumbria.ac.uk](https://www.virustotal.com/gui/domain/lakescollegewestcumbria.ac.uk), [lcwc.ac.uk](https://www.virustotal.com/gui/domain/lcwc.ac.uk), [nationalcollegefornuclear.ac.uk](https://www.virustotal.com/gui/domain/nationalcollegefornuclear.ac.uk), [ncfn.ac.uk](https://www.virustotal.com/gui/domain/ncfn.ac.uk), [nuclearcollege.ac.uk](https://www.virustotal.com/gui/domain/nuclearcollege.ac.uk), [skillshubcumbria.ac.uk](https://www.virustotal.com/gui/domain/skillshubcumbria.ac.uk), [wcc.ac.uk](https://www.virustotal.com/gui/domain/wcc.ac.uk), and [westcumbcoll.ac.uk](https://www.virustotal.com/gui/domain/westcumbcoll.ac.uk)—is **UNDETECTED (0/91 security vendors)**.
2. **Isolated Web Endpoint Anomaly:** A single URL endpoint, [http://www.lakescollege.ac.uk/](https://www.virustotal.com/gui/url/0ffcd18c0cdfac177b87cc168ec35226e52f5e1e907d318b78849e4d31c03780), triggered a low-level alert (**1/95 security vendors flagged as malicious**). This indicator warrants active inspection due to the lack of transport-layer encryption (HTTP) and potential localized web application vulnerabilities.
3. **Attack Surface & Operational Exposure:** While active threat activity is minimal, enumeration reveals significant operational attack surface across infrastructure subdomains, including exposed administrative portals ([staffportal.lcwc.ac.uk](https://www.virustotal.com/gui/domain/staffportal.lcwc.ac.uk), [portal.lcwc.ac.uk](https://www.virustotal.com/gui/domain/portal.lcwc.ac.uk)), single sign-on authentication endpoints ([idp.lcwc.ac.uk](https://www.virustotal.com/gui/domain/idp.lcwc.ac.uk)), development/staging environments ([staging.lcwc.ac.uk](https://www.virustotal.com/gui/domain/staging.lcwc.ac.uk), [dev.lcwc.ac.uk](https://www.virustotal.com/gui/domain/dev.lcwc.ac.uk)), and telecommunication services ([sip.lcwc.ac.uk](https://www.virustotal.com/gui/domain/sip.lcwc.ac.uk)).
4. **Shared Hosting Dependency:** Several nuclear education domains ([nationalcollegefornuclear.ac.uk](https://www.virustotal.com/gui/domain/nationalcollegefornuclear.ac.uk), [ncfn.ac.uk](https://www.virustotal.com/gui/domain/ncfn.ac.uk), and [nuclearcollege.ac.uk](https://www.virustotal.com/gui/domain/nuclearcollege.ac.uk)) resolve to identical underlying IP infrastructure ([95.142.158.128](https://www.virustotal.com/gui/ip-address/95.142.158.128)). Shared infrastructure risks require stringent tenant isolation and continuous network monitoring.

---

## II. Threat Actors and Campaigns

### Strategic Threat Actor Context
No explicit Advanced Persistent Threat (APT) group signatures or active malware campaigns were directly mapped in the current data feed. However, threat intelligence context dictates that academic institutions—especially those tied to energy and nuclear sectors—face specific adversary profiles:

1. **Nation-State Espionage (Strategic Value):** Institutions like the National College for Nuclear ([nationalcollegefornuclear.ac.uk](https://www.virustotal.com/gui/domain/nationalcollegefornuclear.ac.uk), [ncfn.ac.uk](https://www.virustotal.com/gui/domain/ncfn.ac.uk)) represent high-value targets for foreign intelligence services seeking access to nuclear engineering curriculum, research partnerships, and talent pipelines.
2. **Credential Harvesting & Initial Access Brokers (IABs):** Exposed identity providers such as [idp.lcwc.ac.uk](https://www.virustotal.com/gui/domain/idp.lcwc.ac.uk) and staff portals like [staffportal.lcwc.ac.uk](https://www.virustotal.com/gui/domain/staffportal.lcwc.ac.uk) are primary targets for phishing and brute-force campaigns aimed at selling valid staff/student credentials on dark web forums.
3. **Opportunistic Ransomware Groups:** Academic sector infrastructure is frequently targeted by Big Game Hunting (BGH) ransomware operators due to operational downtime constraints and legacy infrastructure exposures.

### Low-Fidelity URL Flag Analysis
The single positive engine flag on [http://www.lakescollege.ac.uk/](https://www.virustotal.com/gui/url/0ffcd18c0cdfac177b87cc168ec35226e52f5e1e907d318b78849e4d31c03780) (1/95) is currently evaluated as a **Low-Severity Anomaly**. This flag typically originates from automated heuristic engines scanning unencrypted HTTP redirects, obsolete web scripts, or transient third-party domain hosting artifacts rather than a confirmed APT command-and-control (C2) campaign.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Enforce Mandatory HTTPS/TLS Redirection:**
   - Immediately force HTTP-to-HTTPS redirection across all unencrypted entry points, including [http://www.lakescollege.ac.uk/](https://www.virustotal.com/gui/url/0ffcd18c0cdfac177b87cc168ec35226e52f5e1e907d318b78849e4d31c03780), [http://lcwc.ac.uk/](https://www.virustotal.com/gui/url/6528f655bf6b76c0ecad4c9f5c325d7c522bf75668536cc02165e943e3a841f4), [http://ncfn.ac.uk/](https://www.virustotal.com/gui/url/05bbd0219b3a2105f5758205dd0e790240234ac03e97f573ed6609a49e140044), [http://nuclearcollege.ac.uk/](https://www.virustotal.com/gui/url/f750d4eb7551898df3989c64e769be2dac74eda7071d749738cad5b608da8ec8), and [http://skillshubcumbria.ac.uk/](https://www.virustotal.com/gui/url/96ecd6b297c1721f0fb41031e3dc10458b53ee1fe40e7947e80aff82ae93b5c1). Implement HTTP Strict Transport Security (HSTS).

2. **Restrict Access to Non-Production Subdomains:**
   - Restrict public DNS resolution and network access to development and staging platforms, such as [staging.lcwc.ac.uk](https://www.virustotal.com/gui/domain/staging.lcwc.ac.uk) and [dev.lcwc.ac.uk](https://www.virustotal.com/gui/domain/dev.lcwc.ac.uk). Require IP whitelisting or VPN-backed authentication.

3. **Harden Identity Provider (IdP) & Staff Portals:**
   - Enforce multi-factor authentication (MFA) on [idp.lcwc.ac.uk](https://www.virustotal.com/gui/domain/idp.lcwc.ac.uk) and [staffportal.lcwc.ac.uk](https://www.virustotal.com/gui/domain/staffportal.lcwc.ac.uk) to prevent credential stuffing attacks.

4. **Audit SIP and Eduroam Infrastructure:**
   - Review security configurations on telecom end-point [sip.lcwc.ac.uk](https://www.virustotal.com/gui/domain/sip.lcwc.ac.uk) and wireless authentication subdomains [eduroam.lcwc.ac.uk](https://www.virustotal.com/gui/domain/eduroam.lcwc.ac.uk) to mitigate telephony fraud and rogue RADIUS authentication risks.

---

### Threat Hunting Detection Rules (YARA)

The following YARA rule is designed to hunt within local endpoint artifacts, web server root directories, and memory dumps for rogue web shells or phishing kits mimicking administrative portals across these academic institutions.

```yara
rule Academic_Portal_Phish_Or_Webshell_Hunter {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects web shell artifacts or phishing templates targeting Lakes College and National College for Nuclear authentication endpoints."
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $brand1 = "Lakes College" nocase
        $brand2 = "National College for Nuclear" nocase
        $brand3 = "lcwc.ac.uk" nocase
        $brand4 = "ncfn.ac.uk" nocase

        $login1 = "type=\"password\"" nocase
        $login2 = "name=\"passwd\"" nocase
        $login3 = "id=\"staff_login\"" nocase

        $php_shell1 = "eval(base64_decode(" nocase
        $php_shell2 = "system($_POST[" nocase
        $php_shell3 = "passthru($_REQUEST[" nocase
    condition:
        (any of ($brand*)) and (any of ($login*) or any of ($php_shell*))
}
```

---

### Network Blocklist & Watchlist Candidates

While no active high-severity malicious IPs were identified in this run, the following host IP addresses and endpoints should be placed on an internal threat monitoring watchlist due to historical routing, infrastructure sharing, and unencrypted web traffic flags:

#### Infrastructure Watchlist IPs
- [192.124.249.177](https://www.virustotal.com/gui/ip-address/192.124.249.177) (Resolved from [lcwc.ac.uk](https://www.virustotal.com/gui/domain/lcwc.ac.uk) on 2026-01-29)
- [188.65.39.16](https://www.virustotal.com/gui/ip-address/188.65.39.16) (Historical IP for [lcwc.ac.uk](https://www.virustotal.com/gui/domain/lcwc.ac.uk))
- [188.65.39.15](https://www.virustotal.com/gui/ip-address/188.65.39.15) (Historical IP for [lcwc.ac.uk](https://www.virustotal.com/gui/domain/lcwc.ac.uk))
- [212.219.63.137](https://www.virustotal.com/gui/ip-address/212.219.63.137) (Historical JANET academic IP for [lcwc.ac.uk](https://www.virustotal.com/gui/domain/lcwc.ac.uk))
- [95.142.158.128](https://www.virustotal.com/gui/ip-address/95.142.158.128) (Shared host for [nationalcollegefornuclear.ac.uk](https://www.virustotal.com/gui/domain/nationalcollegefornuclear.ac.uk), [ncfn.ac.uk](https://www.virustotal.com/gui/domain/ncfn.ac.uk), and [nuclearcollege.ac.uk](https://www.virustotal.com/gui/domain/nuclearcollege.ac.uk))
- [185.151.30.212](https://www.virustotal.com/gui/ip-address/185.151.30.212) (Resolved from [ncfn.ac.uk](https://www.virustotal.com/gui/domain/ncfn.ac.uk) on 2024-09-11)
- [31.193.12.166](https://www.virustotal.com/gui/ip-address/31.193.12.166) (Historical IP for [ncfn.ac.uk](https://www.virustotal.com/gui/domain/ncfn.ac.uk))
- [185.20.51.32](https://www.virustotal.com/gui/ip-address/185.20.51.32) (Historical IP for [ncfn.ac.uk](https://www.virustotal.com/gui/domain/ncfn.ac.uk))
- [5.134.9.33](https://www.virustotal.com/gui/ip-address/5.134.9.33) (Resolved from [skillshubcumbria.ac.uk](https://www.virustotal.com/gui/domain/skillshubcumbria.ac.uk))

#### High-Priority URLs for Active Inspection
- [http://www.lakescollege.ac.uk/](https://www.virustotal.com/gui/url/0ffcd18c0cdfac177b87cc168ec35226e52f5e1e907d318b78849e4d31c03780) (Flagged 1/95)

---

## IV. Key Threats Identified

The operational telemetry indicates zero high- or medium-severity file malicious binaries associated directly with the analyzed domains. Threats are limited to web infrastructure configuration flags and low-confidence URL detection.

```
+--------------------------------------------------------------------------------------------------------+
| SEVERITY LEVEL | ASSET / TARGET                                             | ENGINE VERDICT          |
+----------------+------------------------------------------------------------+-------------------------+
| CRITICAL       | None Detected                                              | 0/91 Malicious          |
| HIGH           | None Detected                                              | 0/91 Malicious          |
| MEDIUM         | None Detected                                              | 0/91 Malicious          |
| LOW            | http://www.lakescollege.ac.uk/                             | 1/95 Malicious          |
+----------------+------------------------------------------------------------+-------------------------+
```

### Detailed Threat Analysis

#### 1. Low Severity Threat: [http://www.lakescollege.ac.uk/](https://www.virustotal.com/gui/url/0ffcd18c0cdfac177b87cc168ec35226e52f5e1e907d318b78849e4d31c03780)
- **Detection Verdict:** 1/95 Vendors Flagged.
- **Analysis:** This HTTP URL endpoint represents the primary web server access point over unencrypted transport for [lakescollege.ac.uk](https://www.virustotal.com/gui/domain/lakescollege.ac.uk). Single-engine vendor flags on main domain URLs usually correlate to localized web resources loading legacy script libraries, malformed HTTP header redirects, or low-reputation third-party scripts.
- **Mitigation:** Inspect web server logs hosting [http://www.lakescollege.ac.uk/](https://www.virustotal.com/gui/url/0ffcd18c0cdfac177b87cc168ec35226e52f5e1e907d318b78849e4d31c03780) for unauthorized `.htaccess` modifications, inject javascript tags, or unpatched Content Management System (CMS) plugins.

---

## V. Undetected/Benign Observations

A thorough investigation of benign assets reveals critical insights regarding organizational structure, domain redundancies, and technical attack surface exposure.

### Primary Domain Assessments

1. **[lakescollege.ac.uk](https://www.virustotal.com/gui/domain/lakescollege.ac.uk)**
   - **Verdict:** UNDETECTED (0/91)
   - **Purpose:** Primary domain representing Lakes College.

2. **[lakescollegewestcumbria.ac.uk](https://www.virustotal.com/gui/domain/lakescollegewestcumbria.ac.uk)**
   - **Verdict:** UNDETECTED (0/91)
   - **Purpose:** Legacy/full-name alias domain, maintained for brand protection and redirect traffic.

3. **[lcwc.ac.uk](https://www.virustotal.com/gui/domain/lcwc.ac.uk)**
   - **Verdict:** UNDETECTED (0/91)
   - **Purpose:** Shortened core operational domain host for staff, student, and infrastructure services.
   - **Subdomain Exposure Analysis:**
     - Operational Portals: [portal.lcwc.ac.uk](https://www.virustotal.com/gui/domain/portal.lcwc.ac.uk), [staffportal.lcwc.ac.uk](https://www.virustotal.com/gui/domain/staffportal.lcwc.ac.uk), and [servicedesk.lcwc.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.lcwc.ac.uk).
     - Authentication Infrastructure: [idp.lcwc.ac.uk](https://www.virustotal.com/gui/domain/idp.lcwc.ac.uk) (SAML/OAuth Identity Provider) and [eduroam.lcwc.ac.uk](https://www.virustotal.com/gui/domain/eduroam.lcwc.ac.uk).
     - Non-Production Systems: [staging.lcwc.ac.uk](https://www.virustotal.com/gui/domain/staging.lcwc.ac.uk) and [dev.lcwc.ac.uk](https://www.virustotal.com/gui/domain/dev.lcwc.ac.uk).
     - Specialized Learning Services: [stepup.lcwc.ac.uk](https://www.virustotal.com/gui/domain/stepup.lcwc.ac.uk), [stepupcumbria.lcwc.ac.uk](https://www.virustotal.com/gui/domain/stepupcumbria.lcwc.ac.uk), [library.lcwc.ac.uk](https://www.virustotal.com/gui/domain/library.lcwc.ac.uk), BigBlueButton conferencing servers ([bbb06.lcwc.ac.uk](https://www.virustotal.com/gui/domain/bbb06.lcwc.ac.uk), [bbb07.lcwc.ac.uk](https://www.virustotal.com/gui/domain/bbb07.lcwc.ac.uk), [bbb08.lcwc.ac.uk](https://www.virustotal.com/gui/domain/bbb08.lcwc.ac.uk)), and VoIP endpoints ([sip.lcwc.ac.uk](https://www.virustotal.com/gui/domain/sip.lcwc.ac.uk)).
   - **Associated Clean Endpoints:** [https://www.lcwc.ac.uk/](https://www.virustotal.com/gui/url/ec9e174a1cf8bf9e993e4754111c0d201b924e1f736eead7cf3b4d4049cb5901) (0/92), [http://lcwc.ac.uk/](https://www.virustotal.com/gui/url/6528f655bf6b76c0ecad4c9f5c325d7c522bf75668536cc02165e943e3a841f4) (0/93), and [https://apply.lcwc.ac.uk/](https://www.virustotal.com/gui/url/b061518b937a899e803d0c0e3c77d856721ff652d1049a77acdfa7cd92507588) (0/97).

4. **[nationalcollegefornuclear.ac.uk](https://www.virustotal.com/gui/domain/nationalcollegefornuclear.ac.uk)**
   - **Verdict:** UNDETECTED (0/91)
   - **Purpose:** Official domain for the National College for Nuclear.
   - **Hosting Resolution:** Historical resolution to IP [95.142.158.128](https://www.virustotal.com/gui/ip-address/95.142.158.128).

5. **[ncfn.ac.uk](https://www.virustotal.com/gui/domain/ncfn.ac.uk)**
   - **Verdict:** UNDETECTED (0/91)
   - **Purpose:** Shortened domain alias for the National College for Nuclear.
   - **Subdomains:** [www.ncfn.ac.uk](https://www.virustotal.com/gui/domain/www.ncfn.ac.uk) and [autodiscover.ncfn.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ncfn.ac.uk) (Microsoft Exchange mail configuration point).
   - **Associated Clean Endpoints:** [http://ncfn.ac.uk/](https://www.virustotal.com/gui/url/05bbd0219b3a2105f5758205dd0e790240234ac03e97f573ed6609a49e140044) (0/92) and [https://ncfn.ac.uk/](https://www.virustotal.com/gui/url/0926517fe284163a34824c842d1c64a7130b91407aa98caf626cc4f6c6f444cb) (0/92).

6. **[nuclearcollege.ac.uk](https://www.virustotal.com/gui/domain/nuclearcollege.ac.uk)**
   - **Verdict:** UNDETECTED (0/91)
   - **Purpose:** Alternative domain redirect for nuclear educational services. Associated URL: [http://nuclearcollege.ac.uk/](https://www.virustotal.com/gui/url/f750d4eb7551898df3989c64e769be2dac74eda7071d749738cad5b608da8ec8) (0/93). Shares hosting IP [95.142.158.128](https://www.virustotal.com/gui/ip-address/95.142.158.128).

7. **[skillshubcumbria.ac.uk](https://www.virustotal.com/gui/domain/skillshubcumbria.ac.uk)**
   - **Verdict:** UNDETECTED (0/91)
   - **Purpose:** Regional workforce skills portal. Associated URL: [http://skillshubcumbria.ac.uk/](https://www.virustotal.com/gui/url/96ecd6b297c1721f0fb41031e3dc10458b53ee1fe40e7947e80aff82ae93b5c1) (0/92) resolving to [5.134.9.33](https://www.virustotal.com/gui/ip-address/5.134.9.33). Subdomain: [www.skillshubcumbria.ac.uk](https://www.virustotal.com/gui/domain/www.skillshubcumbria.ac.uk).

8. **[wcc.ac.uk](https://www.virustotal.com/gui/domain/wcc.ac.uk)** & **[westcumbcoll.ac.uk](https://www.virustotal.com/gui/domain/westcumbcoll.ac.uk)**
   - **Verdict:** UNDETECTED (0/91)
   - **Purpose:** Abbreviated and historical institution domains registered to prevent domain squatting and maintain identity consistency.

### Architectural Exposure Findings
The analysis demonstrates that while technical malware contamination is negligible, attack surface exposure is moderately high due to publicly resolvable development environments ([dev.lcwc.ac.uk](https://www.virustotal.com/gui/domain/dev.lcwc.ac.uk), [staging.lcwc.ac.uk](https://www.virustotal.com/gui/domain/staging.lcwc.ac.uk)) and authentication management portals ([idp.lcwc.ac.uk](https://www.virustotal.com/gui/domain/idp.lcwc.ac.uk), [autodiscover.ncfn.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ncfn.ac.uk)). Enforcing proper access control controls across these endpoints will minimize vulnerability windows.

---

## Target (DOMAIN): [lakescollege.ac.uk](https://www.virustotal.com/gui/domain/lakescollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.lakescollege.ac.uk/](https://www.virustotal.com/gui/url/0ffcd18c0cdfac177b87cc168ec35226e52f5e1e907d318b78849e4d31c03780) *(Verdict: 1/95 malicious)*
---
## Target (DOMAIN): [lakescollegewestcumbria.ac.uk](https://www.virustotal.com/gui/domain/lakescollegewestcumbria.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [lcwc.ac.uk](https://www.virustotal.com/gui/domain/lcwc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.lcwc.ac.uk/](https://www.virustotal.com/gui/url/ec9e174a1cf8bf9e993e4754111c0d201b924e1f736eead7cf3b4d4049cb5901) *(Verdict: 0/92 malicious)*
  - [http://lcwc.ac.uk/](https://www.virustotal.com/gui/url/6528f655bf6b76c0ecad4c9f5c325d7c522bf75668536cc02165e943e3a841f4) *(Verdict: 0/93 malicious)*
  - [https://apply.lcwc.ac.uk/](https://www.virustotal.com/gui/url/b061518b937a899e803d0c0e3c77d856721ff652d1049a77acdfa7cd92507588) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.177](https://www.virustotal.com/gui/ip-address/192.124.249.177) *(Date: 2026-01-29)*
  - [188.65.39.16](https://www.virustotal.com/gui/ip-address/188.65.39.16) *(Date: 2025-05-08)*
  - [188.65.39.15](https://www.virustotal.com/gui/ip-address/188.65.39.15) *(Date: 2021-12-15)*
  - [212.219.63.137](https://www.virustotal.com/gui/ip-address/212.219.63.137) *(Date: 2019-12-04)*
- **Subdomains**:
  - [lcwc.ac.uk](https://www.virustotal.com/gui/domain/lcwc.ac.uk)
  - [eduroam.lcwc.ac.uk](https://www.virustotal.com/gui/domain/eduroam.lcwc.ac.uk)
  - [staging.lcwc.ac.uk](https://www.virustotal.com/gui/domain/staging.lcwc.ac.uk)
  - [portal.lcwc.ac.uk](https://www.virustotal.com/gui/domain/portal.lcwc.ac.uk)
  - [staffportal.lcwc.ac.uk](https://www.virustotal.com/gui/domain/staffportal.lcwc.ac.uk)
  - [servicedesk.lcwc.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.lcwc.ac.uk)
  - [bbb08.lcwc.ac.uk](https://www.virustotal.com/gui/domain/bbb08.lcwc.ac.uk)
  - [dev.lcwc.ac.uk](https://www.virustotal.com/gui/domain/dev.lcwc.ac.uk)
  - [stepupcumbria.lcwc.ac.uk](https://www.virustotal.com/gui/domain/stepupcumbria.lcwc.ac.uk)
  - [library.lcwc.ac.uk](https://www.virustotal.com/gui/domain/library.lcwc.ac.uk)
  - [stepup.lcwc.ac.uk](https://www.virustotal.com/gui/domain/stepup.lcwc.ac.uk)
  - [sip.lcwc.ac.uk](https://www.virustotal.com/gui/domain/sip.lcwc.ac.uk)
  - [bbb07.lcwc.ac.uk](https://www.virustotal.com/gui/domain/bbb07.lcwc.ac.uk)
  - [bbb06.lcwc.ac.uk](https://www.virustotal.com/gui/domain/bbb06.lcwc.ac.uk)
  - [idp.lcwc.ac.uk](https://www.virustotal.com/gui/domain/idp.lcwc.ac.uk)
---
## Target (DOMAIN): [nationalcollegefornuclear.ac.uk](https://www.virustotal.com/gui/domain/nationalcollegefornuclear.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [95.142.158.128](https://www.virustotal.com/gui/ip-address/95.142.158.128) *(Date: 2018-10-23)*
---
## Target (DOMAIN): [ncfn.ac.uk](https://www.virustotal.com/gui/domain/ncfn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ncfn.ac.uk/](https://www.virustotal.com/gui/url/05bbd0219b3a2105f5758205dd0e790240234ac03e97f573ed6609a49e140044) *(Verdict: 0/92 malicious)*
  - [https://ncfn.ac.uk/](https://www.virustotal.com/gui/url/0926517fe284163a34824c842d1c64a7130b91407aa98caf626cc4f6c6f444cb) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.212](https://www.virustotal.com/gui/ip-address/185.151.30.212) *(Date: 2024-09-11)*
  - [31.193.12.166](https://www.virustotal.com/gui/ip-address/31.193.12.166) *(Date: 2021-03-30)*
  - [185.20.51.32](https://www.virustotal.com/gui/ip-address/185.20.51.32) *(Date: 2019-09-29)*
  - [95.142.158.128](https://www.virustotal.com/gui/ip-address/95.142.158.128) *(Date: 2018-05-09)*
- **Subdomains**:
  - [ncfn.ac.uk](https://www.virustotal.com/gui/domain/ncfn.ac.uk)
  - [autodiscover.ncfn.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ncfn.ac.uk)
  - [www.ncfn.ac.uk](https://www.virustotal.com/gui/domain/www.ncfn.ac.uk)
---
## Target (DOMAIN): [nuclearcollege.ac.uk](https://www.virustotal.com/gui/domain/nuclearcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nuclearcollege.ac.uk/](https://www.virustotal.com/gui/url/f750d4eb7551898df3989c64e769be2dac74eda7071d749738cad5b608da8ec8) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [95.142.158.128](https://www.virustotal.com/gui/ip-address/95.142.158.128) *(Date: 2018-10-23)*
---
## Target (DOMAIN): [skillshubcumbria.ac.uk](https://www.virustotal.com/gui/domain/skillshubcumbria.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://skillshubcumbria.ac.uk/](https://www.virustotal.com/gui/url/96ecd6b297c1721f0fb41031e3dc10458b53ee1fe40e7947e80aff82ae93b5c1) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [5.134.9.33](https://www.virustotal.com/gui/ip-address/5.134.9.33) *(Date: 2022-04-11)*
- **Subdomains**:
  - [www.skillshubcumbria.ac.uk](https://www.virustotal.com/gui/domain/www.skillshubcumbria.ac.uk)
---
## Target (DOMAIN): [wcc.ac.uk](https://www.virustotal.com/gui/domain/wcc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [westcumbcoll.ac.uk](https://www.virustotal.com/gui/domain/westcumbcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---