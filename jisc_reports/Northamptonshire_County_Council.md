# GTI Analysis Report
Generated on: 2026-07-31 13:24:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This Executive Risk Report provides a threat intelligence evaluation of two target educational infrastructure domains: [nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/nccadultlearning.ac.uk) and [northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/northantsadultlearning.ac.uk). Based on the aggregated telemetry generated on July 31, 2026, both domains have been assessed with a **Verdict of UNDETECTED** and an overall **Severity of NONE**. Zero out of 91 security vendors flagged either domain as malicious.

Key structural insights reveal shared historical hosting infrastructure, specifically the IP address [94.46.187.136](https://www.virustotal.com/gui/ip-address/94.46.187.136), which both domains resolved to on April 30, 2021. No active malicious payloads, malicious URLs, or hostile threat campaigns were detected across the analyzed infrastructure assets within the dataset.

---

## II. Threat Actors and Campaigns

Based strictly on the provided telemetry, **no Threat Actors or threat campaigns are currently associated** with [nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/nccadultlearning.ac.uk) or [northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/northantsadultlearning.ac.uk). 

Neither domain exhibits indicators of compromise (IOCs) or structural links to known Advanced Persistent Threat (APT) groups or cybercrime actors in the provided dataset.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Infrastructure Hygiene & Monitoring**: Maintain continuous DNS and IP resolution monitoring on historical shared assets such as [94.46.187.136](https://www.virustotal.com/gui/ip-address/94.46.187.136) and [82.145.43.13](https://www.virustotal.com/gui/ip-address/82.145.43.13) to detect any unexpected IP changes or hijacking attempts.
2. **Subdomain Audit**: Regularly audit active subdomains across both target organizational domains to ensure administrative interfaces (e.g., cPanel/Webdisk or webmail services) enforce strong multi-factor authentication (MFA).

### Draft YARA Rule
*Note: The dataset contained zero malicious files. The following template demonstrates the required syntax structure for hunting references to the target domains within local file environments.*

```yara
rule Detect_Target_Domain_References {
    meta:
        description = "Identifies baseline string references to target educational domains in telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "LOW"
    strings:
        $domain1 = "nccadultlearning.ac.uk" ascii wide nocase
        $domain2 = "northantsadultlearning.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Monitoring & Indicator Candidates

#### Domains & Subdomains for Monitoring List
* [nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/nccadultlearning.ac.uk)
* [webdisk.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/webdisk.nccadultlearning.ac.uk)
* [cpcontacts.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.nccadultlearning.ac.uk)
* [getgoing.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/getgoing.nccadultlearning.ac.uk)
* [mail.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/mail.nccadultlearning.ac.uk)
* [www.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/www.nccadultlearning.ac.uk)
* [tutors.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/tutors.nccadultlearning.ac.uk)
* [northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/northantsadultlearning.ac.uk)
* [tutors.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/tutors.northantsadultlearning.ac.uk)
* [learners.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/learners.northantsadultlearning.ac.uk)
* [mail.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/mail.northantsadultlearning.ac.uk)
* [www.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/www.northantsadultlearning.ac.uk)

#### IP Address Candidates
* [94.46.187.136](https://www.virustotal.com/gui/ip-address/94.46.187.136)
* [82.145.43.13](https://www.virustotal.com/gui/ip-address/82.145.43.13)

#### Associated URLs
* [http://www.northantsadultlearning.ac.uk/](https://www.virustotal.com/gui/url/662622cd24335280e389eb81cf730e93c5c8de33f78db91ecc004ac6351f3d3e)

---

## IV. Key Threats Identified

A thorough analysis of the provided dataset reveals **no malicious files or high/medium/low severity malware threats**. 

* **Critical Severity**: 0 Threats
* **High Severity**: 0 Threats
* **Medium Severity**: 0 Threats
* **Low Severity**: 0 Threats

All security vendors evaluated against the target domains and associated URLs yielded zero malicious vendor flags.

---

## V. Undetected/Benign Observations

Detailed breakdown of the benign telemetry across both infrastructure targets:

### 1. Target Domain: [nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/nccadultlearning.ac.uk)
* **Vendor Verdict**: 0/91 (UNDETECTED)
* **Severity**: NONE
* **Historical IP Resolutions**:
  * [94.46.187.136](https://www.virustotal.com/gui/ip-address/94.46.187.136) *(Resolved on 2021-04-30)*
  * [82.145.43.13](https://www.virustotal.com/gui/ip-address/82.145.43.13) *(Resolved on 2019-10-20)*
* **Associated Subdomains**:
  * [webdisk.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/webdisk.nccadultlearning.ac.uk)
  * [cpcontacts.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.nccadultlearning.ac.uk)
  * [getgoing.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/getgoing.nccadultlearning.ac.uk)
  * [mail.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/mail.nccadultlearning.ac.uk)
  * [www.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/www.nccadultlearning.ac.uk)
  * [tutors.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/tutors.nccadultlearning.ac.uk)

### 2. Target Domain: [northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/northantsadultlearning.ac.uk)
* **Vendor Verdict**: 0/91 (UNDETECTED)
* **Severity**: NONE
* **Associated URL**: [http://www.northantsadultlearning.ac.uk/](https://www.virustotal.com/gui/url/662622cd24335280e389eb81cf730e93c5c8de33f78db91ecc004ac6351f3d3e) *(Verdict: 0/92 malicious)*
* **Historical IP Resolutions**:
  * [94.46.187.136](https://www.virustotal.com/gui/ip-address/94.46.187.136) *(Resolved on 2021-04-30)*
* **Associated Subdomains**:
  * [tutors.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/tutors.northantsadultlearning.ac.uk)
  * [learners.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/learners.northantsadultlearning.ac.uk)
  * [mail.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/mail.northantsadultlearning.ac.uk)
  * [www.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/www.northantsadultlearning.ac.uk)

### Infrastructural Overlap
Both target domains share historical server infrastructure, resolving to the exact same IP address [94.46.187.136](https://www.virustotal.com/gui/ip-address/94.46.187.136) on April 30, 2021. Both domains host expected legitimate subdomains standard for UK adult education services (e.g., mail, portal, tutor, and web disk services).

---

## Target (DOMAIN): [nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/nccadultlearning.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [94.46.187.136](https://www.virustotal.com/gui/ip-address/94.46.187.136) *(Date: 2021-04-30)*
  - [82.145.43.13](https://www.virustotal.com/gui/ip-address/82.145.43.13) *(Date: 2019-10-20)*
- **Subdomains**:
  - [webdisk.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/webdisk.nccadultlearning.ac.uk)
  - [cpcontacts.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.nccadultlearning.ac.uk)
  - [getgoing.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/getgoing.nccadultlearning.ac.uk)
  - [mail.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/mail.nccadultlearning.ac.uk)
  - [www.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/www.nccadultlearning.ac.uk)
  - [tutors.nccadultlearning.ac.uk](https://www.virustotal.com/gui/domain/tutors.nccadultlearning.ac.uk)
---
## Target (DOMAIN): [northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/northantsadultlearning.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.northantsadultlearning.ac.uk/](https://www.virustotal.com/gui/url/662622cd24335280e389eb81cf730e93c5c8de33f78db91ecc004ac6351f3d3e) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [94.46.187.136](https://www.virustotal.com/gui/ip-address/94.46.187.136) *(Date: 2021-04-30)*
- **Subdomains**:
  - [tutors.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/tutors.northantsadultlearning.ac.uk)
  - [learners.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/learners.northantsadultlearning.ac.uk)
  - [mail.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/mail.northantsadultlearning.ac.uk)
  - [www.northantsadultlearning.ac.uk](https://www.virustotal.com/gui/domain/www.northantsadultlearning.ac.uk)
---