# GTI Analysis Report
Generated on: 2026-07-31 13:05:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This report provides a comprehensive threat intelligence evaluation of the primary and legacy domain infrastructure associated with UK academic institutions—specifically Forth Valley College and its historical constituent entities. The targets analyzed include [clackmannan-college.ac.uk](https://www.virustotal.com/gui/domain/clackmannan-college.ac.uk), [falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/falkirkcollege.ac.uk), and [forthvalley.ac.uk](https://www.virustotal.com/gui/domain/forthvalley.ac.uk).

Based on multi-vendor security telemetry, **no malicious activity, malware attachments, or compromised endpoints** were identified across any of the target assets. All domains, associated subdomains, communications URLs, and IP resolutions returned a verdict of **UNDETECTED** with a **NONE** severity rating from 91+ vendor engines. 

Key infrastructure identified during enumeration includes critical institutional portals such as Outlook Web Access ([owa.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/owa.falkirkcollege.ac.uk)), identity providers ([idp.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/idp.forthvalley.ac.uk)), and active hosting IP infrastructure ([51.140.210.102](https://www.virustotal.com/gui/ip-address/51.140.210.102)). While currently posture-clean, public-facing identity and email gateways present an ongoing surface for credential phishing and spoofing campaigns targeting educational institutions.

---

## II. Threat Actors and Campaigns

Based on current intelligence data, **no specific Threat Actors or malicious Campaigns** have been observed targeting or exploiting the analyzed infrastructure. 

* **Attribution**: None.
* **Campaign Associations**: None identified in telemetry.
* **Assessment**: The assets show no current signs of active intrusion, abuse as Command and Control (C2) infrastructure, or staging sites for adversary groups. 

Continuous monitoring is recommended, as legitimate academic domain infrastructure (particularly legacy domains like [clackmannan-college.ac.uk](https://www.virustotal.com/gui/domain/clackmannan-college.ac.uk) and [falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/falkirkcollege.ac.uk)) can become attractive targets for domain squatting, sub-domain takeover, or credential harvesting campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Identity Gateways & Remote Access Protection**: Enforce multi-factor authentication (MFA) and strict conditional access policies on key login services, including [owa.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/owa.falkirkcollege.ac.uk) and [idp.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/idp.forthvalley.ac.uk).
2. **Subdomain Hygiene & Legacy Domain Management**: Audit legacy subdomains across [falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/falkirkcollege.ac.uk) and [forthvalley.ac.uk](https://www.virustotal.com/gui/domain/forthvalley.ac.uk) (e.g., [onlinedev.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/onlinedev.forthvalley.ac.uk), [skypea.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/skypea.forthvalley.ac.uk)) to deprecate unused endpoints and prevent potential subdomain takeover vulnerabilities.
3. **Email Security Enforcement**: Maintain robust SPF, DKIM, and DMARC enforcement policies across all domains to prevent threat actors from spoofing internal institutional addresses (e.g., [procurement@forthvalley.ac.uk](https://www.virustotal.com/gui/url/406d60d9a76aba7bdc888918cd38348eb90b0d865f1881e4f2441c5fc4afe5fe)).

### Proactive YARA Detection Rule

Since no malicious payloads were identified in the telemetry, the following draft YARA rule provides proactive hunting capabilities against unauthorized web-page mirroring or phishing templates targeting these specific academic identity portals.

```yara
rule Hunt_Academic_Phishing_Templates {
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Detects potential credential phishing templates harvesting credentials for target UK academic portals"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain1 = "forthvalley.ac.uk" ascii wide nocase
        $domain2 = "falkirkcollege.ac.uk" ascii wide nocase
        $domain3 = "clackmannan-college.ac.uk" ascii wide nocase
        $login_str1 = "Outlook Web App" ascii wide nocase
        $login_str2 = "Sign in with your organizational account" ascii wide nocase
        $login_str3 = "Identity Provider" ascii wide nocase
    condition:
        any of ($domain*) and any of ($login_str*)
}
```

### Network Blocklist Candidates

* **Malicious IPs**: None identified.
* **Malicious Domains**: None identified.
* **Monitored/Evaluated Infrastructure Baseline**:
  * IP Address: [51.140.210.102](https://www.virustotal.com/gui/ip-address/51.140.210.102) (Clean / Benign)
  * Target Domains: [clackmannan-college.ac.uk](https://www.virustotal.com/gui/domain/clackmannan-college.ac.uk), [falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/falkirkcollege.ac.uk), [forthvalley.ac.uk](https://www.virustotal.com/gui/domain/forthvalley.ac.uk)

---

## IV. Key Threats Identified

No malicious files, payloads, or malicious file hashes were detected within the analyzed dataset.

| Severity Level | Threat Description | Associated Hashes / IOCs | Status |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None Identified | N/A | Clear |
| **HIGH** | None Identified | N/A | Clear |
| **MEDIUM** | None Identified | N/A | Clear |
| **LOW** | None Identified | N/A | Clear |

---

## V. Undetected/Benign Observations

All target domains, URLs, subdomains, and resolved infrastructure returned 0/91+ negative vendor verdicts. Below is the detailed breakdown of the benign/undetected observations:

### Primary Domains
* [clackmannan-college.ac.uk](https://www.virustotal.com/gui/domain/clackmannan-college.ac.uk) — Verdict: 0/91 malicious (UNDETECTED, Severity: NONE)
* [falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/falkirkcollege.ac.uk) — Verdict: 0/91 malicious (UNDETECTED, Severity: NONE)
* [forthvalley.ac.uk](https://www.virustotal.com/gui/domain/forthvalley.ac.uk) — Verdict: 0/91 malicious (UNDETECTED, Severity: NONE)

### Evaluated Infrastructure & IP Resolutions
* Active IP Resolution: [51.140.210.102](https://www.virustotal.com/gui/ip-address/51.140.210.102) (Resolution logged on 2026-07-29)

### Associated Web Endpoints & URLs
* [https://business.forthvalley.ac.uk/](https://www.virustotal.com/gui/url/610937a5f6482f366bbc38e8a522f3a661016bbb9532c3d30e4b5c6d988eafcb) (0/92 malicious)
* [http://business.forthvalley.ac.uk/](https://www.virustotal.com/gui/url/fc479d8e08924a3f1f5f6475604be3c93aa8af12a112f1d149e7e2b60d0a7811) (0/92 malicious)
* [http://forthvalley.ac.uk/](https://www.virustotal.com/gui/url/82294712da05225469e45788f71861f29b1ed7ffac5edb8086d2c906762d472a) (0/92 malicious)
* [https://forthvalley.ac.uk/](https://www.virustotal.com/gui/url/8a92ac5a8b722a6cd3a87e25829c31739bbb3f35a371c89ac59b42c3f5612bbe) (0/92 malicious)
* [https://www.forthvalley.ac.uk/](https://www.virustotal.com/gui/url/7257f4ca2ab2e28b98e554928e1a720777bd28b61dad1c813f505652697e6f3a) (0/97 malicious)
* [http://portal.forthvalley.ac.uk/](https://www.virustotal.com/gui/url/5be4ab248c3c7bc22c944779ec6daaba313f2f8ee3eb61fa9c1dfbbb43aabfcd) (0/96 malicious)
* [http://procurement@forthvalley.ac.uk/](https://www.virustotal.com/gui/url/406d60d9a76aba7bdc888918cd38348eb90b0d865f1881e4f2441c5fc4afe5fe) (0/96 malicious)

### Discovered Subdomains
* **Falkirk College Domain Structure**:
  * [swani.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/swani.falkirkcollege.ac.uk)
  * [owa.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/owa.falkirkcollege.ac.uk)
  * [college.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/college.falkirkcollege.ac.uk)
  * [www.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/www.falkirkcollege.ac.uk)
  * [student.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/student.falkirkcollege.ac.uk)
* **Forth Valley College Domain Structure**:
  * [updates.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/updates.forthvalley.ac.uk)
  * [teams.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/teams.forthvalley.ac.uk)
  * [tonks3.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/tonks3.forthvalley.ac.uk)
  * [onlinedev.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/onlinedev.forthvalley.ac.uk)
  * [diagon2web.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/diagon2web.forthvalley.ac.uk)
  * [acs2.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/acs2.forthvalley.ac.uk)
  * [onlinecapita.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/onlinecapita.forthvalley.ac.uk)
  * [onlinelive.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/onlinelive.forthvalley.ac.uk)
  * [skypea.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/skypea.forthvalley.ac.uk)
  * [mercury3.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/mercury3.forthvalley.ac.uk)
  * [acs1.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/acs1.forthvalley.ac.uk)
  * [itandcomputing.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/itandcomputing.forthvalley.ac.uk)
  * [idp.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/idp.forthvalley.ac.uk)
  * [ns0.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/ns0.forthvalley.ac.uk)
  * [robert.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/robert.forthvalley.ac.uk)

---

## Target (DOMAIN): [clackmannan-college.ac.uk](https://www.virustotal.com/gui/domain/clackmannan-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/falkirkcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [swani.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/swani.falkirkcollege.ac.uk)
  - [owa.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/owa.falkirkcollege.ac.uk)
  - [college.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/college.falkirkcollege.ac.uk)
  - [www.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/www.falkirkcollege.ac.uk)
  - [student.falkirkcollege.ac.uk](https://www.virustotal.com/gui/domain/student.falkirkcollege.ac.uk)
---
## Target (DOMAIN): [forthvalley.ac.uk](https://www.virustotal.com/gui/domain/forthvalley.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://business.forthvalley.ac.uk/](https://www.virustotal.com/gui/url/610937a5f6482f366bbc38e8a522f3a661016bbb9532c3d30e4b5c6d988eafcb) *(Verdict: 0/92 malicious)*
  - [http://business.forthvalley.ac.uk/](https://www.virustotal.com/gui/url/fc479d8e08924a3f1f5f6475604be3c93aa8af12a112f1d149e7e2b60d0a7811) *(Verdict: 0/92 malicious)*
  - [http://forthvalley.ac.uk/](https://www.virustotal.com/gui/url/82294712da05225469e45788f71861f29b1ed7ffac5edb8086d2c906762d472a) *(Verdict: 0/92 malicious)*
  - [https://forthvalley.ac.uk/](https://www.virustotal.com/gui/url/8a92ac5a8b722a6cd3a87e25829c31739bbb3f35a371c89ac59b42c3f5612bbe) *(Verdict: 0/92 malicious)*
  - [https://www.forthvalley.ac.uk/](https://www.virustotal.com/gui/url/7257f4ca2ab2e28b98e554928e1a720777bd28b61dad1c813f505652697e6f3a) *(Verdict: 0/97 malicious)*
  - [http://portal.forthvalley.ac.uk/](https://www.virustotal.com/gui/url/5be4ab248c3c7bc22c944779ec6daaba313f2f8ee3eb61fa9c1dfbbb43aabfcd) *(Verdict: 0/96 malicious)*
  - [http://procurement@forthvalley.ac.uk/](https://www.virustotal.com/gui/url/406d60d9a76aba7bdc888918cd38348eb90b0d865f1881e4f2441c5fc4afe5fe) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.210.102](https://www.virustotal.com/gui/ip-address/51.140.210.102) *(Date: 2026-07-29)*
- **Subdomains**:
  - [updates.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/updates.forthvalley.ac.uk)
  - [teams.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/teams.forthvalley.ac.uk)
  - [tonks3.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/tonks3.forthvalley.ac.uk)
  - [onlinedev.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/onlinedev.forthvalley.ac.uk)
  - [diagon2web.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/diagon2web.forthvalley.ac.uk)
  - [acs2.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/acs2.forthvalley.ac.uk)
  - [onlinecapita.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/onlinecapita.forthvalley.ac.uk)
  - [onlinelive.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/onlinelive.forthvalley.ac.uk)
  - [skypea.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/skypea.forthvalley.ac.uk)
  - [mercury3.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/mercury3.forthvalley.ac.uk)
  - [acs1.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/acs1.forthvalley.ac.uk)
  - [itandcomputing.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/itandcomputing.forthvalley.ac.uk)
  - [idp.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/idp.forthvalley.ac.uk)
  - [ns0.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/ns0.forthvalley.ac.uk)
  - [robert.forthvalley.ac.uk](https://www.virustotal.com/gui/domain/robert.forthvalley.ac.uk)
---