# GTI Analysis Report
Generated on: 2026-07-31 13:36:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This report delivers a threat intelligence assessment focusing on academic web infrastructure associated with St. Charles College, specifically evaluating the domains [stcharles.ac.uk](https://www.virustotal.com/gui/domain/stcharles.ac.uk) and [stcharles-mail.ac.uk](https://www.virustotal.com/gui/domain/stcharles-mail.ac.uk). 

An analysis of security vendor telemetry indicates that both primary root domains maintain a clean status (**0/91 security vendors** flagging them as malicious, corresponding to an **UNDETECTED** verdict). However, deeper relational analysis reveals operational risk:

1. **Malicious Artifact Association**: The main domain [stcharles.ac.uk](https://www.virustotal.com/gui/domain/stcharles.ac.uk) is actively linked to a high-severity malicious executable file ([vt-upload-gYSvH (60836804fa21...)](https://www.virustotal.com/gui/file/60836804fa21090f4a892c484e24d9ba3023fcdb30001d9ba58f97b6846a4185)), which exhibits a **60/77 malicious detection rating**.
2. **Credential Harvesting Indicators**: Suspicious URL construction patterns targeting student accounts (e.g., `http://48790@student.stcharles.ac.uk/`) indicate potential phishing or user account abuse.
3. **Infrastructure Exposure**: Extensive exposed administrative and authentication subdomains—including Single Sign-On (SSO) and learning management platforms—increase the organization's attack surface.

Organizations interacting with this network infrastructure should exercise elevated endpoint and network vigilance to prevent potential lateral movement or phishing exposure.

---

## II. Threat Actors and Campaigns

While telemetry does not directly bind these indicators to a specifically named Advanced Persistent Threat (APT) group or known threat actor alias, the observed behavior aligns with patterns commonly seen in **opportunistic credential harvesting and malware distribution campaigns** targeting the UK Higher and Further Education sector.

* **Campaign Mechanics**: The presence of credential-embedded URLs like [http://48790@student.stcharles.ac.uk/](https://www.virustotal.com/gui/url/31b8bd5d584864cd0bf7d6ebff62b8917413d31a13112afafdd50dc8a4842740) suggests social engineering tactics designed to bypass HTTP basic authentication prompts or impersonate student portal login endpoints.
* **Malware Delivery Channel**: The malicious payload [vt-upload-gYSvH (60836804fa21...)](https://www.virustotal.com/gui/file/60836804fa21090f4a892c484e24d9ba3023fcdb30001d9ba58f97b6846a4185) establishes outbound network communications back to [stcharles.ac.uk](https://www.virustotal.com/gui/domain/stcharles.ac.uk). Threat actors frequently compromise legitimate educational domains to serve as secondary Command and Control (C2) proxies, staging servers, or trusted exfiltration endpoints to bypass traditional network egress controls.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Block & Isolate Malicious Hash**: Instantly deploy file hash bans across all EDR/AV solutions for sample [vt-upload-gYSvH (60836804fa21...)](https://www.virustotal.com/gui/file/60836804fa21090f4a892c484e24d9ba3023fcdb30001d9ba58f97b6846a4185).
2. **Enforce Identity Controls**: Audit authentication logs on public-facing identity provider endpoints, specifically [idp.stcharles.ac.uk](https://www.virustotal.com/gui/domain/idp.stcharles.ac.uk) and [adfs.stcharles.ac.uk](https://www.virustotal.com/gui/domain/adfs.stcharles.ac.uk), for anomalous login attempts or password-spraying activity.
3. **Inspect HTTP Traffic**: Search perimeter proxy logs for traffic containing user-info prefixed URLs targeting educational domains (e.g., standard basic-auth abuse format `user@domain`).
4. **Deploy YARA Detection Rules**: Ingest detection rules across endpoint scanning tools to identify related binaries locally.

### YARA Rule

```yara
rule Threat_Detection_StCharles_Communicating_Binary {
    meta:
        description = "Detects malicious binaries communicating with or referencing stcharles.ac.uk domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Threat Analysis Report"
        hash = "60836804fa21090f4a892c484e24d9ba3023fcdb30001d9ba58f97b6846a4185"
        severity = "High"
    strings:
        $domain = "stcharles.ac.uk" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and $domain
}
```

### Network Blocklist & IoC Candidates

#### Malicious File
* [vt-upload-gYSvH (60836804fa21...)](https://www.virustotal.com/gui/file/60836804fa21090f4a892c484e24d9ba3023fcdb30001d9ba58f97b6846a4185) (`60836804fa21090f4a892c484e24d9ba3023fcdb30001d9ba58f97b6846a4185`)

#### Historical/Associated IP Address Candidates
* [34.241.9.212](https://www.virustotal.com/gui/ip-address/34.241.9.212)
* [194.83.71.154](https://www.virustotal.com/gui/ip-address/194.83.71.154)
* [194.83.71.157](https://www.virustotal.com/gui/ip-address/194.83.71.157)
* [104.16.206.86](https://www.virustotal.com/gui/ip-address/104.16.206.86)
* [104.16.207.86](https://www.virustotal.com/gui/ip-address/104.16.207.86)
* [104.16.208.86](https://www.virustotal.com/gui/ip-address/104.16.208.86)
* [104.16.209.86](https://www.virustotal.com/gui/ip-address/104.16.209.86)
* [104.16.210.86](https://www.virustotal.com/gui/ip-address/104.16.210.86)

---

## IV. Key Threats Identified

### High Severity Threats

* **File**: [vt-upload-gYSvH (60836804fa21...)](https://www.virustotal.com/gui/file/60836804fa21090f4a892c484e24d9ba3023fcdb30001d9ba58f97b6846a4185)
  * **Detection Ratio**: 60/77 Security Vendors
  * **Threat Assessment**: This binary represents a significant security risk. It has been confirmed to establish active network communication with the domain [stcharles.ac.uk](https://www.virustotal.com/gui/domain/stcharles.ac.uk). High engine detection counts across major antivirus vendors mark this file as a malicious agent—typically acting as a Trojan downloader, info-stealer, or C2 beacon.
  * **Impact**: Execution on host systems allows potential remote access, credential harvesting, internal network reconnaissance, and payload drops.

---

## V. Undetected/Benign Observations

### Domain Infrastructure Evaluation
* [stcharles.ac.uk](https://www.virustotal.com/gui/domain/stcharles.ac.uk): Verdict **0/91**. The root domain itself is clean and belongs to a legitimate UK academic institution.
* [stcharles-mail.ac.uk](https://www.virustotal.com/gui/domain/stcharles-mail.ac.uk): Verdict **0/91**. Mail routing domain operating on Cloudflare edge infrastructure ([104.16.206.86](https://www.virustotal.com/gui/ip-address/104.16.206.86), [104.16.207.86](https://www.virustotal.com/gui/ip-address/104.16.207.86), [104.16.208.86](https://www.virustotal.com/gui/ip-address/104.16.208.86), [104.16.209.86](https://www.virustotal.com/gui/ip-address/104.16.209.86), [104.16.210.86](https://www.virustotal.com/gui/ip-address/104.16.210.86)).

### Verified Benign Web Endpoints
The following web endpoints returned **0 Malicious** flags across 92 to 98 vendor engines:
* [https://stcharles.ac.uk/](https://www.virustotal.com/gui/url/3f1b2719003ee00d94985fd15ce4a355a68efc4bfdfb79dc1037024f17ca4210)
* [http://stcharles.ac.uk/](https://www.virustotal.com/gui/url/76715913766bbf4d9545e92952707dccb54575ed3c68adb8bef302c916ef53d5)
* [http://www.stcharles.ac.uk/](https://www.virustotal.com/gui/url/83d393df8f9499879693b39b7f32e70e99f0a7f38ccb145a053884c08e752d85)
* [https://www.stcharles.ac.uk/](https://www.virustotal.com/gui/url/1fe6ee8c1b18a5e0c651fd63ec97593d1b9c8666990bbf48c2af8780918c349f)
* [http://48790@student.stcharles.ac.uk/](https://www.virustotal.com/gui/url/31b8bd5d584864cd0bf7d6ebff62b8917413d31a13112afafdd50dc8a4842740) *(Note: While unflagged by automated URL scanners, this URL format warrants administrative caution due to basic-auth syntax abuse potential)*.

### Subdomain Architecture
The following subdomains represent legitimate institutional infrastructure deployed for educational operations, single sign-on, library services, and administrative portals:
* [www.stcharles.ac.uk](https://www.virustotal.com/gui/domain/www.stcharles.ac.uk) - Main institutional website.
* [idp.stcharles.ac.uk](https://www.virustotal.com/gui/domain/idp.stcharles.ac.uk) & [adfs.stcharles.ac.uk](https://www.virustotal.com/gui/domain/adfs.stcharles.ac.uk) - Identity Provider / Active Directory Federation Services endpoints.
* [moodle.stcharles.ac.uk](https://www.virustotal.com/gui/domain/moodle.stcharles.ac.uk) & [online.stcharles.ac.uk](https://www.virustotal.com/gui/domain/online.stcharles.ac.uk) - Learning Management Systems (LMS).
* [portal.stcharles.ac.uk](https://www.virustotal.com/gui/domain/portal.stcharles.ac.uk), [parentportal.stcharles.ac.uk](https://www.virustotal.com/gui/domain/parentportal.stcharles.ac.uk), & [enrol.stcharles.ac.uk](https://www.virustotal.com/gui/domain/enrol.stcharles.ac.uk) - Administrative student/parent management portals.
* [email.stcharles.ac.uk](https://www.virustotal.com/gui/domain/email.stcharles.ac.uk) & [autodiscover.stcharles.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stcharles.ac.uk) - Exchange/Email services infrastructure.
* [libcat.stcharles.ac.uk](https://www.virustotal.com/gui/domain/libcat.stcharles.ac.uk), [services.stcharles.ac.uk](https://www.virustotal.com/gui/domain/services.stcharles.ac.uk), [est.stcharles.ac.uk](https://www.virustotal.com/gui/domain/est.stcharles.ac.uk), & [dns.stcharles.ac.uk](https://www.virustotal.com/gui/domain/dns.stcharles.ac.uk) - Auxiliary web, catalog, and core network services.

---

## Target (DOMAIN): [stcharles-mail.ac.uk](https://www.virustotal.com/gui/domain/stcharles-mail.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.16.206.86](https://www.virustotal.com/gui/ip-address/104.16.206.86) *(Date: 2019-09-15)*
  - [104.16.209.86](https://www.virustotal.com/gui/ip-address/104.16.209.86) *(Date: 2019-09-15)*
  - [104.16.207.86](https://www.virustotal.com/gui/ip-address/104.16.207.86) *(Date: 2019-09-15)*
  - [104.16.210.86](https://www.virustotal.com/gui/ip-address/104.16.210.86) *(Date: 2019-09-15)*
  - [104.16.208.86](https://www.virustotal.com/gui/ip-address/104.16.208.86) *(Date: 2019-09-15)*
---
## Target (DOMAIN): [stcharles.ac.uk](https://www.virustotal.com/gui/domain/stcharles.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://stcharles.ac.uk/](https://www.virustotal.com/gui/url/3f1b2719003ee00d94985fd15ce4a355a68efc4bfdfb79dc1037024f17ca4210) *(Verdict: 0/92 malicious)*
  - [http://stcharles.ac.uk/](https://www.virustotal.com/gui/url/76715913766bbf4d9545e92952707dccb54575ed3c68adb8bef302c916ef53d5) *(Verdict: 0/92 malicious)*
  - [http://www.stcharles.ac.uk/](https://www.virustotal.com/gui/url/83d393df8f9499879693b39b7f32e70e99f0a7f38ccb145a053884c08e752d85) *(Verdict: 0/94 malicious)*
  - [http://48790@student.stcharles.ac.uk/](https://www.virustotal.com/gui/url/31b8bd5d584864cd0bf7d6ebff62b8917413d31a13112afafdd50dc8a4842740) *(Verdict: 0/97 malicious)*
  - [https://www.stcharles.ac.uk/](https://www.virustotal.com/gui/url/1fe6ee8c1b18a5e0c651fd63ec97593d1b9c8666990bbf48c2af8780918c349f) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [vt-upload-gYSvH (60836804fa21...)](https://www.virustotal.com/gui/file/60836804fa21090f4a892c484e24d9ba3023fcdb30001d9ba58f97b6846a4185) *(Verdict: 60/77 malicious)*
- **IP / Domain Resolutions**:
  - [34.241.9.212](https://www.virustotal.com/gui/ip-address/34.241.9.212) *(Date: 2019-11-05)*
  - [194.83.71.154](https://www.virustotal.com/gui/ip-address/194.83.71.154) *(Date: 2019-04-11)*
  - [194.83.71.157](https://www.virustotal.com/gui/ip-address/194.83.71.157) *(Date: 2015-06-15)*
- **Subdomains**:
  - [stcharles.ac.uk](https://www.virustotal.com/gui/domain/stcharles.ac.uk)
  - [parentportal.stcharles.ac.uk](https://www.virustotal.com/gui/domain/parentportal.stcharles.ac.uk)
  - [idp.stcharles.ac.uk](https://www.virustotal.com/gui/domain/idp.stcharles.ac.uk)
  - [autodiscover.stcharles.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stcharles.ac.uk)
  - [libcat.stcharles.ac.uk](https://www.virustotal.com/gui/domain/libcat.stcharles.ac.uk)
  - [enrol.stcharles.ac.uk](https://www.virustotal.com/gui/domain/enrol.stcharles.ac.uk)
  - [adfs.stcharles.ac.uk](https://www.virustotal.com/gui/domain/adfs.stcharles.ac.uk)
  - [est.stcharles.ac.uk](https://www.virustotal.com/gui/domain/est.stcharles.ac.uk)
  - [portal.stcharles.ac.uk](https://www.virustotal.com/gui/domain/portal.stcharles.ac.uk)
  - [services.stcharles.ac.uk](https://www.virustotal.com/gui/domain/services.stcharles.ac.uk)
  - [online.stcharles.ac.uk](https://www.virustotal.com/gui/domain/online.stcharles.ac.uk)
  - [email.stcharles.ac.uk](https://www.virustotal.com/gui/domain/email.stcharles.ac.uk)
  - [moodle.stcharles.ac.uk](https://www.virustotal.com/gui/domain/moodle.stcharles.ac.uk)
  - [dns.stcharles.ac.uk](https://www.virustotal.com/gui/domain/dns.stcharles.ac.uk)
  - [www.stcharles.ac.uk](https://www.virustotal.com/gui/domain/www.stcharles.ac.uk)
---