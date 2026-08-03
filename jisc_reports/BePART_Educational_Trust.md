# GTI Analysis Report
Generated on: 2026-07-31 12:50:13


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Report Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Data Source:** VirusTotal / Google Threat Intelligence (GTI)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on key domain infrastructure associated with UK academic sector operations, specifically targeting [b6fc.ac.uk](https://www.virustotal.com/gui/domain/b6fc.ac.uk) and [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk). The aggregated analysis incorporates security telemetry spanning domain health, historic IP resolutions, associated web endpoints, and subdomain structures.

**Key Findings:**
* **Overall Risk Assessment:** **NONE / LOW**. Neither target domain exhibits indications of current malicious activity, malware distribution, command-and-control (C2) communication, or active phishing campaigns.
* **Detection Ratios:** Both primary targets, [b6fc.ac.uk](https://www.virustotal.com/gui/domain/b6fc.ac.uk) (0/91 security vendors) and [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk) (0/91 security vendors), hold clean vendor reputation scores.
* **Infrastructure Footprint:** Telemetry mapped 15 subdomains and 7 public URLs associated with educational administrative services, single sign-on (SSO) portals, learning management systems (LMS), and legacy mail environments. All evaluated endpoints registered 0 vendor detections.
* **Strategic Risk Evaluation:** While current telemetry confirms benign status, sensitive endpoints such as legacy email systems ([exchange2013.bsfc.ac.uk](https://www.virustotal.com/gui/domain/exchange2013.bsfc.ac.uk)) and authentication infrastructure ([sso.bsfc.ac.uk](https://www.virustotal.com/gui/domain/sso.bsfc.ac.uk), [shibidp.bsfc.ac.uk](https://www.virustotal.com/gui/domain/shibidp.bsfc.ac.uk)) represent high-value targets for external credential harvesting and exploitation if left unmonitored.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based on available threat intelligence telemetry for [b6fc.ac.uk](https://www.virustotal.com/gui/domain/b6fc.ac.uk) and [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk), **no specific Threat Actors** have been attributed to these assets. 

### Active Campaigns
There are **no active malicious campaigns** linked to the evaluated domain assets, subdomains, or associated IP infrastructure.

### Threat Landscape Context & Sector Exposure
Although no direct campaign activity was detected:
1. **Academic Sector Targeting:** Academic institutions are frequently targeted by opportunistic threat groups (e.g., initial access brokers, ransomware operators, and credential harvesters) seeking access to institutional user accounts and intellectual property.
2. **Credential Harvesting Vectors:** Infrastructure components such as Shibboleth identity provider services ([shibidp.bsfc.ac.uk](https://www.virustotal.com/gui/domain/shibidp.bsfc.ac.uk)) and general single sign-on portals ([sso.bsfc.ac.uk](https://www.virustotal.com/gui/domain/sso.bsfc.ac.uk)) are prime candidates for Adversary-in-the-Middle (AiTM) phishing campaigns designed to bypass multi-factor authentication (MFA).
3. **Legacy Infrastructure Exposure:** Hostnames referencing legacy server builds, such as [exchange2013.bsfc.ac.uk](https://www.virustotal.com/gui/domain/exchange2013.bsfc.ac.uk), require strict patch management auditing to mitigate known remote code execution (RCE) vulnerabilities.

---

## III. Actionable Summary

### Prioritized Remediation & Risk Mitigation Steps

1. **Audit Exposed Authentication & Email Gateways:**
   * Enforce robust Multi-Factor Authentication (MFA) across [sso.bsfc.ac.uk](https://www.virustotal.com/gui/domain/sso.bsfc.ac.uk) and [shibidp.bsfc.ac.uk](https://www.virustotal.com/gui/domain/shibidp.bsfc.ac.uk) using FIDO2/WebAuthn standard keys to prevent AiTM phishing attacks.
   * Verify patch levels on mail systems, specifically [exchange2013.bsfc.ac.uk](https://www.virustotal.com/gui/domain/exchange2013.bsfc.ac.uk) and [mailhost.bsfc.ac.uk](https://www.virustotal.com/gui/domain/mailhost.bsfc.ac.uk), ensuring protection against legacy Exchange vulnerabilities (e.g., ProxyShell/ProxyNotShell).

2. **Subdomain Infrastructure Hardening:**
   * Review access permissions on remote connectivity endpoints, including [remotefiles.bsfc.ac.uk](https://www.virustotal.com/gui/domain/remotefiles.bsfc.ac.uk) and internal web applications like [webapp1.bsfc.ac.uk](https://www.virustotal.com/gui/domain/webapp1.bsfc.ac.uk), ensuring zero-trust network access (ZTNA) policies are enforced.

3. **Domain Name System (DNS) & Redirection Alignment:**
   * Confirm proper canonical redirection policies between alias domains such as [b6fc.ac.uk](https://www.virustotal.com/gui/domain/b6fc.ac.uk) / [www.b6fc.ac.uk](https://www.virustotal.com/gui/domain/www.b6fc.ac.uk) and the primary institutional domain [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk) to prevent domain spoofing.

### Rule Syntax (Proactive Phishing & Impersonation Detection)

To proactively detect potential credential harvesting pages impersonating institutional Shibboleth / SSO authentication interfaces across endpoints, deploy the following YARA rule:

```yara
rule Academic_SSO_Credential_Harvesting_Phish {
    meta:
        description = "Detects web artifacts and credential harvesting templates impersonating institutional Shibboleth and SSO authentication portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Baseline"
    strings:
        $s1 = "Shibboleth Identity Provider" ascii wide case_insensitive
        $s2 = "Single Sign-On" ascii wide case_insensitive
        $s3 = "ebsregisters" ascii wide case_insensitive
        $p1 = "<input type=\"password\"" ascii wide case_insensitive
        $p2 = "name=\"j_username\"" ascii wide case_insensitive
        $p3 = "name=\"j_password\"" ascii wide case_insensitive
    condition:
        2 of ($s*) and 2 of ($p*)
}
```

### Network Blocklist Candidates

Currently, **no malicious domains or IPs require blocking** based on GTI engine analysis. However, legacy historic IP resolutions should be monitored for unusual outbound traffic if retained in historical network logs:

* **Monitored Historical IP Resolutions (Passive Audit Only):**
  * [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) *(Historically linked to [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk) on 2019-11-12)*
  * [87.117.239.136](https://www.virustotal.com/gui/ip-address/87.117.239.136) *(Historically linked to [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk) on 2015-08-06)*
* **Domain Watchlist Candidates:**
  * [b6fc.ac.uk](https://www.virustotal.com/gui/domain/b6fc.ac.uk)
  * [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk)

---

## IV. Key Threats Identified

A structured categorization of potential operational threats based on target infrastructure analysis:

| Severity Level | Threat Description / Indicator | Risk Evaluation | Status |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | *None Identified* | 0 malicious files or payloads detected. | **CLEAN** |
| **HIGH** | *None Identified* | 0 vendor alerts across all domains and URLs. | **CLEAN** |
| **MEDIUM** | Potential Legacy Exchange Vulnerabilities ([exchange2013.bsfc.ac.uk](https://www.virustotal.com/gui/domain/exchange2013.bsfc.ac.uk)) | Legacy naming convention suggests potential exposure to unpatched Exchange services if not properly decommissioned or updated. | **MONITOR** |
| **LOW** | Unencrypted HTTP Endpoints ([http://www.bsfc.ac.uk/](https://www.virustotal.com/gui/url/9c5b61053ee422bdaa5dace6dc779add22ce30812a447fb94a2c235fd7f35ad8), [http://bsfc.ac.uk/](https://www.virustotal.com/gui/url/a820bac336c650901f854ddf9d68c7ccd531051a188dd60699d775fc9005c9a3)) | Cleartext HTTP traffic exposes users to potential eavesdropping/man-in-the-middle manipulation prior to SSL redirection. | **INFORMATIONAL** |

---

## V. Undetected/Benign Observations

Detailed breakdown of all benign infrastructure, endpoints, subdomains, and historical records evaluated in this intelligence sweep:

### 1. Primary Target Domains
* [b6fc.ac.uk](https://www.virustotal.com/gui/domain/b6fc.ac.uk) – **Verdict:** Undetected (0/91 vendors). Acts as an secondary domain alias.
  * Subdomain: [www.b6fc.ac.uk](https://www.virustotal.com/gui/domain/www.b6fc.ac.uk)
* [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk) – **Verdict:** Undetected (0/91 vendors). Main domain for Birkenhead Sixth Form College.

### 2. Communicating & Contacted URLs
All analyzed URLs returned zero security detections across VirusTotal scanning engines:
* [http://www.bsfc.ac.uk/](https://www.virustotal.com/gui/url/9c5b61053ee422bdaa5dace6dc779add22ce30812a447fb94a2c235fd7f35ad8) *(Verdict: 0/92 malicious)*
* [http://bsfc.ac.uk/](https://www.virustotal.com/gui/url/a820bac336c650901f854ddf9d68c7ccd531051a188dd60699d775fc9005c9a3) *(Verdict: 0/93 malicious)*
* [https://bsfc.ac.uk/](https://www.virustotal.com/gui/url/4f2dba0f35ae32f88fb36c63911b4626593b6c896905674000a6caabecfdfe82) *(Verdict: 0/93 malicious)*
* [https://learn.bsfc.ac.uk/](https://www.virustotal.com/gui/url/5e16adba6dcdeeec88a34d2ee385067832e58bfca14f2ccdd71f1b4699150ccc) *(Verdict: 0/94 malicious)*
* [https://bsfc.ac.uk/aboutbirkenheadsixthformcollege](https://www.virustotal.com/gui/url/012f00cdb1aae7ab2a69f17887d1051cfe5f6815bef16b080600479b3f0ccfab) *(Verdict: 0/96 malicious)*
* [https://bsfc.ac.uk/bepart-educational-trust](https://www.virustotal.com/gui/url/d42aa845bd57fd373eba014e8851dd85956727c4bc94a208960538d87f91dc0e) *(Verdict: 0/92 malicious)*
* [https://bsfc.ac.uk/dofe](https://www.virustotal.com/gui/url/1ae49819f216215803543507bced50a73a24872106819761a65bd3e46a30d898) *(Verdict: 0/90 malicious)*

### 3. Institutional Subdomain Mapping
The following active subdomains were verified and categorized as benign functional operational assets:
* **Core & Educational Portals:** [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk), [moodle.bsfc.ac.uk](https://www.virustotal.com/gui/domain/moodle.bsfc.ac.uk), [dashboard.bsfc.ac.uk](https://www.virustotal.com/gui/domain/dashboard.bsfc.ac.uk), [video.bsfc.ac.uk](https://www.virustotal.com/gui/domain/video.bsfc.ac.uk).
* **Authentication & Identity Services:** [sso.bsfc.ac.uk](https://www.virustotal.com/gui/domain/sso.bsfc.ac.uk), [shibidp.bsfc.ac.uk](https://www.virustotal.com/gui/domain/shibidp.bsfc.ac.uk).
* **Communication & Mail Infrastructure:** [mailhost.bsfc.ac.uk](https://www.virustotal.com/gui/domain/mailhost.bsfc.ac.uk), [exchange2013.bsfc.ac.uk](https://www.virustotal.com/gui/domain/exchange2013.bsfc.ac.uk), [sip.bsfc.ac.uk](https://www.virustotal.com/gui/domain/sip.bsfc.ac.uk).
* **Administrative & Remote Access Systems:** [remotefiles.bsfc.ac.uk](https://www.virustotal.com/gui/domain/remotefiles.bsfc.ac.uk), [ebsregisters.bsfc.ac.uk](https://www.virustotal.com/gui/domain/ebsregisters.bsfc.ac.uk), [webapp1.bsfc.ac.uk](https://www.virustotal.com/gui/domain/webapp1.bsfc.ac.uk), [tsa.bsfc.ac.uk](https://www.virustotal.com/gui/domain/tsa.bsfc.ac.uk), [orps.bsfc.ac.uk](https://www.virustotal.com/gui/domain/orps.bsfc.ac.uk), [orps2.bsfc.ac.uk](https://www.virustotal.com/gui/domain/orps2.bsfc.ac.uk).

### 4. Historical IP Resolutions
* [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) *(Recorded: 2019-11-12)* – Legacy hosting IP address.
* [87.117.239.136](https://www.virustotal.com/gui/ip-address/87.117.239.136) *(Recorded: 2015-08-06)* – Historical network node assignment.

---

## Target (DOMAIN): [b6fc.ac.uk](https://www.virustotal.com/gui/domain/b6fc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.b6fc.ac.uk](https://www.virustotal.com/gui/domain/www.b6fc.ac.uk)
---
## Target (DOMAIN): [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.bsfc.ac.uk/](https://www.virustotal.com/gui/url/9c5b61053ee422bdaa5dace6dc779add22ce30812a447fb94a2c235fd7f35ad8) *(Verdict: 0/92 malicious)*
  - [http://bsfc.ac.uk/](https://www.virustotal.com/gui/url/a820bac336c650901f854ddf9d68c7ccd531051a188dd60699d775fc9005c9a3) *(Verdict: 0/93 malicious)*
  - [https://bsfc.ac.uk/](https://www.virustotal.com/gui/url/4f2dba0f35ae32f88fb36c63911b4626593b6c896905674000a6caabecfdfe82) *(Verdict: 0/93 malicious)*
  - [https://learn.bsfc.ac.uk/](https://www.virustotal.com/gui/url/5e16adba6dcdeeec88a34d2ee385067832e58bfca14f2ccdd71f1b4699150ccc) *(Verdict: 0/94 malicious)*
  - [https://bsfc.ac.uk/aboutbirkenheadsixthformcollege](https://www.virustotal.com/gui/url/012f00cdb1aae7ab2a69f17887d1051cfe5f6815bef16b080600479b3f0ccfab) *(Verdict: 0/96 malicious)*
  - [https://bsfc.ac.uk/bepart-educational-trust](https://www.virustotal.com/gui/url/d42aa845bd57fd373eba014e8851dd85956727c4bc94a208960538d87f91dc0e) *(Verdict: 0/92 malicious)*
  - [https://bsfc.ac.uk/dofe](https://www.virustotal.com/gui/url/1ae49819f216215803543507bced50a73a24872106819761a65bd3e46a30d898) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) *(Date: 2019-11-12)*
  - [87.117.239.136](https://www.virustotal.com/gui/ip-address/87.117.239.136) *(Date: 2015-08-06)*
- **Subdomains**:
  - [bsfc.ac.uk](https://www.virustotal.com/gui/domain/bsfc.ac.uk)
  - [dashboard.bsfc.ac.uk](https://www.virustotal.com/gui/domain/dashboard.bsfc.ac.uk)
  - [video.bsfc.ac.uk](https://www.virustotal.com/gui/domain/video.bsfc.ac.uk)
  - [tsa.bsfc.ac.uk](https://www.virustotal.com/gui/domain/tsa.bsfc.ac.uk)
  - [orps2.bsfc.ac.uk](https://www.virustotal.com/gui/domain/orps2.bsfc.ac.uk)
  - [webapp1.bsfc.ac.uk](https://www.virustotal.com/gui/domain/webapp1.bsfc.ac.uk)
  - [ebsregisters.bsfc.ac.uk](https://www.virustotal.com/gui/domain/ebsregisters.bsfc.ac.uk)
  - [mailhost.bsfc.ac.uk](https://www.virustotal.com/gui/domain/mailhost.bsfc.ac.uk)
  - [exchange2013.bsfc.ac.uk](https://www.virustotal.com/gui/domain/exchange2013.bsfc.ac.uk)
  - [sip.bsfc.ac.uk](https://www.virustotal.com/gui/domain/sip.bsfc.ac.uk)
  - [orps.bsfc.ac.uk](https://www.virustotal.com/gui/domain/orps.bsfc.ac.uk)
  - [sso.bsfc.ac.uk](https://www.virustotal.com/gui/domain/sso.bsfc.ac.uk)
  - [remotefiles.bsfc.ac.uk](https://www.virustotal.com/gui/domain/remotefiles.bsfc.ac.uk)
  - [moodle.bsfc.ac.uk](https://www.virustotal.com/gui/domain/moodle.bsfc.ac.uk)
  - [shibidp.bsfc.ac.uk](https://www.virustotal.com/gui/domain/shibidp.bsfc.ac.uk)
---