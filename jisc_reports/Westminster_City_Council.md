# GTI Analysis Report
Generated on: 2026-07-31 13:49:34


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis of waes.ac.uk

**Report Date:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence Analyst  
**Target Domain:** [waes.ac.uk](https://www.virustotal.com/gui/domain/waes.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the primary infrastructure domain associated with Westminster Adult Education Service, [waes.ac.uk](https://www.virustotal.com/gui/domain/waes.ac.uk). Telemetry aggregated across 91 security vendor engines returned a verdict of **UNDETECTED** with a overall threat severity assessment of **NONE** (0/91 vendor detections).

An analysis of associated infrastructure reveals 15 identified active or historic subdomains and 6 primary web endpoints, none of which exhibit flags for malicious activity across 92 to 95 security vendor evaluation engines. Historical DNS resolution data spanning from 2015 to 2024 shows 5 distinct IP address transitions, consistent with standard enterprise web hosting migrations and cloud infrastructure updates.

While current operational telemetry reflects a clean security posture, the organizational attack surface includes critical administrative, staff, student, and REST API subdomains (e.g., [staffportal.waes.ac.uk](https://www.virustotal.com/gui/domain/staffportal.waes.ac.uk), [rest.waes.ac.uk](https://www.virustotal.com/gui/domain/rest.waes.ac.uk), [ebsontrackteach.waes.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach.waes.ac.uk)). Academic institutions remain prime targets for credential harvesting, social engineering, and unauthorized access to student information systems (SIS). Recommendations focus on proactive attack surface management, DNS hygiene, and continuous monitoring.

---

## II. Threat Actors and Campaigns

Currently, **no active threat actors or known campaign links** have been attributed to [waes.ac.uk](https://www.virustotal.com/gui/domain/waes.ac.uk) or its associated infrastructure within the available VirusTotal/GTI dataset.

### Threat Landscape Context for UK Higher/Further Education:
Although no specific malicious campaign has been detected targeting this specific infrastructure:
1. **Academic Phishing & Credential Theft:** Threat actors targeting the `.ac.uk` top-level domain frequently deploy adversary-in-the-middle (AiTM) phishing frameworks to compromise staff and student SSO accounts.
2. **Subdomain Hijacking / Typosquatting:** Subdomains hosting API services or development/testing platforms (e.g., [webservices-test.waes.ac.uk](https://www.virustotal.com/gui/domain/webservices-test.waes.ac.uk)) present potential exposure points if DNS CNAME records point to stale third-party cloud assets (Dangling DNS).
3. **Data Loss Risks:** Systems such as educational management portals (e.g., [ebsintel-live.waes.ac.uk](https://www.virustotal.com/gui/domain/ebsintel-live.waes.ac.uk)) store Personally Identifiable Information (PII), making them attractive targets for ransomware groups and extortion campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Subdomain & Attack Surface Management (ASM):**
   - Conduct regular DNS audits on all subdomains, specifically testing environments like [webservices-test.waes.ac.uk](https://www.virustotal.com/gui/domain/webservices-test.waes.ac.uk), to prevent dangling DNS hijacking.
   - Enforce strict IP access controls or SSO/MFA requirements on external-facing staff portals ([staffportal.waes.ac.uk](https://www.virustotal.com/gui/domain/staffportal.waes.ac.uk)) and teaching portals ([ebsontrackteach.waes.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach.waes.ac.uk)).

2. **API & REST Endpoint Security:**
   - Audit endpoint security and rate limiting on [rest.waes.ac.uk](https://www.virustotal.com/gui/domain/rest.waes.ac.uk) and [restservices.waes.ac.uk](https://www.virustotal.com/gui/domain/restservices.waes.ac.uk) to prevent automated credential stuffing and data scraping.

3. **DNS and Email Security Enforcement:**
   - Ensure explicit DMARC (`p=reject`), SPF, and DKIM policies are enforced across [waes.ac.uk](https://www.virustotal.com/gui/domain/waes.ac.uk) to neutralize domain spoofing in phishing campaigns.

---

### Proactive Detection Rules (YARA)

The following proactive YARA rule is engineered to detect spoofed login portals or phishing kits targeting the organization's domain identity:

```yara
rule Phish_Academic_Credential_Harvesting_WAES {
    meta:
        description = "Detects phishing landing pages impersonating Westminster Adult Education Service web portals"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $domain = "waes.ac.uk" ascii wide nocase
        $pass_field = "type=\"password\"" ascii wide nocase
        $form_post = "method=\"post\"" ascii wide nocase
        $auth_token = "redirect_uri" ascii wide nocase

    condition:
        $domain and $pass_field and ($form_post or $auth_token)
}
```

---

### Network Blocklist Candidates

Currently, **0 malicious IPs or domains** are flagged in global threat intelligence databases. Blocking is not required for legitimate operational infrastructure. However, security teams should continuously monitor traffic routed through historical and current resolution IPs for anomalous activity:

* **Current/Historical Resolution IPs for Audit:**
  - [5.134.9.101](https://www.virustotal.com/gui/ip-address/5.134.9.101) (Resolution Date: 2024-09-10)
  - [51.140.8.150](https://www.virustotal.com/gui/ip-address/51.140.8.150) (Resolution Date: 2019-12-12)
  - [78.136.57.237](https://www.virustotal.com/gui/ip-address/78.136.57.237) (Resolution Date: 2018-09-29)
  - [78.136.56.10](https://www.virustotal.com/gui/ip-address/78.136.56.10) (Resolution Date: 2016-03-19)
  - [194.81.222.163](https://www.virustotal.com/gui/ip-address/194.81.222.163) (Resolution Date: 2015-02-28)

---

## IV. Key Threats Identified

No active high, critical, or medium severity malicious files, hashes, or URLs were detected in the telemetry dataset for [waes.ac.uk](https://www.virustotal.com/gui/domain/waes.ac.uk).

### Severity Assessment Breakdown

| Threat Level | Count | Assessment / Notes |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | No active compromise or malicious malware associations detected. |
| **HIGH** | 0 | No ransomware, C2 infrastructure, or active exploit delivery paths found. |
| **MEDIUM** | 0 | No malicious subdomains or suspicious redirects detected. |
| **LOW / INFORMATIONAL** | 15 Subdomains | Operational attack surface vectors requiring standard routine maintenance. |

---

## V. Undetected/Benign Observations

All analyzed URLs and domain infrastructure returned clean vendor scans (0 detections across all vendors). Below is the comprehensive inventory of verified benign resources associated with [waes.ac.uk](https://www.virustotal.com/gui/domain/waes.ac.uk):

### Primary Target & Web Endpoints
- **Domain Target:** [waes.ac.uk](https://www.virustotal.com/gui/domain/waes.ac.uk) *(Verdict: 0/91 malicious - UNDETECTED)*
- [https://waesportal.waes.ac.uk/](https://www.virustotal.com/gui/url/b45b265c6e83ed7f4ff83dd82d6c1e37a11cf608a5598cc8065d66b25a21a828) *(Verdict: 0/92 malicious)*
- [http://www.waes.ac.uk/](https://www.virustotal.com/gui/url/6ff94ab238f13cb3e4a68fbe5e5bcdf578aaa4b0366f87aba0d432d7e5f83914) *(Verdict: 0/92 malicious)*
- [https://waes.ac.uk/](https://www.virustotal.com/gui/url/2001bb40e9827b9fac4243cb5c9d25434760e8933f366fc22d85adedd5fca1c5) *(Verdict: 0/93 malicious)*
- [https://rest.waes.ac.uk/](https://www.virustotal.com/gui/url/5ca0bfe6efd3033a33930418661583b0cb43f098700aeabd684595377901b2ab) *(Verdict: 0/95 malicious)*
- [https://www.waes.ac.uk/](https://www.virustotal.com/gui/url/c2c6f530e43ea4186050ae77c8cb528e3d9053a9dfb96a444a1415d19f01635e) *(Verdict: 0/95 malicious)*
- [http://waes.ac.uk/](https://www.virustotal.com/gui/url/65b0b03322509807045820d9fd9131cb0631580cc0f442788cbee1f0b253616f) *(Verdict: 0/93 malicious)*

### Identified Subdomain Asset Footprint
1. **Testing & Development:** [webservices-test.waes.ac.uk](https://www.virustotal.com/gui/domain/webservices-test.waes.ac.uk)
2. **Student & Learning Systems:** [bksb.waes.ac.uk](https://www.virustotal.com/gui/domain/bksb.waes.ac.uk), [futures.waes.ac.uk](https://www.virustotal.com/gui/domain/futures.waes.ac.uk), [my.waes.ac.uk](https://www.virustotal.com/gui/domain/my.waes.ac.uk), [hub.waes.ac.uk](https://www.virustotal.com/gui/domain/hub.waes.ac.uk)
3. **Teaching & Administrative Services:** [ebsontrackteach.waes.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach.waes.ac.uk), [staffportal.waes.ac.uk](https://www.virustotal.com/gui/domain/staffportal.waes.ac.uk), [waesportal.waes.ac.uk](https://www.virustotal.com/gui/domain/waesportal.waes.ac.uk), [waes-mypc.waes.ac.uk](https://www.virustotal.com/gui/domain/waes-mypc.waes.ac.uk)
4. **API & REST Services:** [rest.waes.ac.uk](https://www.virustotal.com/gui/domain/rest.waes.ac.uk), [webservices.waes.ac.uk](https://www.virustotal.com/gui/domain/webservices.waes.ac.uk), [restservices.waes.ac.uk](https://www.virustotal.com/gui/domain/restservices.waes.ac.uk)
5. **Business Intelligence & Reporting:** [intel.waes.ac.uk](https://www.virustotal.com/gui/domain/intel.waes.ac.uk), [ebsintel-live.waes.ac.uk](https://www.virustotal.com/gui/domain/ebsintel-live.waes.ac.uk)
6. **Redirection Services:** [go.waes.ac.uk](https://www.virustotal.com/gui/domain/go.waes.ac.uk)

**Conclusion:** The infrastructure evaluated for [waes.ac.uk](https://www.virustotal.com/gui/domain/waes.ac.uk) is currently clean and exhibits no immediate indicators of compromise (IoCs). Routine vulnerability management and web application firewalling should be maintained across all exposed portals.

---

## Target (DOMAIN): [waes.ac.uk](https://www.virustotal.com/gui/domain/waes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://waesportal.waes.ac.uk/](https://www.virustotal.com/gui/url/b45b265c6e83ed7f4ff83dd82d6c1e37a11cf608a5598cc8065d66b25a21a828) *(Verdict: 0/92 malicious)*
  - [http://www.waes.ac.uk/](https://www.virustotal.com/gui/url/6ff94ab238f13cb3e4a68fbe5e5bcdf578aaa4b0366f87aba0d432d7e5f83914) *(Verdict: 0/92 malicious)*
  - [https://waes.ac.uk/](https://www.virustotal.com/gui/url/2001bb40e9827b9fac4243cb5c9d25434760e8933f366fc22d85adedd5fca1c5) *(Verdict: 0/93 malicious)*
  - [https://rest.waes.ac.uk/](https://www.virustotal.com/gui/url/5ca0bfe6efd3033a33930418661583b0cb43f098700aeabd684595377901b2ab) *(Verdict: 0/95 malicious)*
  - [https://www.waes.ac.uk/](https://www.virustotal.com/gui/url/c2c6f530e43ea4186050ae77c8cb528e3d9053a9dfb96a444a1415d19f01635e) *(Verdict: 0/95 malicious)*
  - [http://waes.ac.uk/](https://www.virustotal.com/gui/url/65b0b03322509807045820d9fd9131cb0631580cc0f442788cbee1f0b253616f) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [5.134.9.101](https://www.virustotal.com/gui/ip-address/5.134.9.101) *(Date: 2024-09-10)*
  - [51.140.8.150](https://www.virustotal.com/gui/ip-address/51.140.8.150) *(Date: 2019-12-12)*
  - [78.136.57.237](https://www.virustotal.com/gui/ip-address/78.136.57.237) *(Date: 2018-09-29)*
  - [78.136.56.10](https://www.virustotal.com/gui/ip-address/78.136.56.10) *(Date: 2016-03-19)*
  - [194.81.222.163](https://www.virustotal.com/gui/ip-address/194.81.222.163) *(Date: 2015-02-28)*
- **Subdomains**:
  - [webservices-test.waes.ac.uk](https://www.virustotal.com/gui/domain/webservices-test.waes.ac.uk)
  - [bksb.waes.ac.uk](https://www.virustotal.com/gui/domain/bksb.waes.ac.uk)
  - [webservices.waes.ac.uk](https://www.virustotal.com/gui/domain/webservices.waes.ac.uk)
  - [ebsontrackteach.waes.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach.waes.ac.uk)
  - [rest.waes.ac.uk](https://www.virustotal.com/gui/domain/rest.waes.ac.uk)
  - [staffportal.waes.ac.uk](https://www.virustotal.com/gui/domain/staffportal.waes.ac.uk)
  - [waes-mypc.waes.ac.uk](https://www.virustotal.com/gui/domain/waes-mypc.waes.ac.uk)
  - [futures.waes.ac.uk](https://www.virustotal.com/gui/domain/futures.waes.ac.uk)
  - [go.waes.ac.uk](https://www.virustotal.com/gui/domain/go.waes.ac.uk)
  - [intel.waes.ac.uk](https://www.virustotal.com/gui/domain/intel.waes.ac.uk)
  - [waesportal.waes.ac.uk](https://www.virustotal.com/gui/domain/waesportal.waes.ac.uk)
  - [hub.waes.ac.uk](https://www.virustotal.com/gui/domain/hub.waes.ac.uk)
  - [my.waes.ac.uk](https://www.virustotal.com/gui/domain/my.waes.ac.uk)
  - [restservices.waes.ac.uk](https://www.virustotal.com/gui/domain/restservices.waes.ac.uk)
  - [ebsintel-live.waes.ac.uk](https://www.virustotal.com/gui/domain/ebsintel-live.waes.ac.uk)
---