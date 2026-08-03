# GTI Analysis Report
Generated on: 2026-07-31 13:06:31


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Domain & Infrastructure Threat Analysis

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/glasgowkelvin.ac.uk) & [northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/northglasgowcollege.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the web infrastructure and domain footprint associated with Glasgow Kelvin College, primarily focusing on the active primary domain [glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/glasgowkelvin.ac.uk) and the legacy institution domain [northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/northglasgowcollege.ac.uk). Aggregate telemetry sourced from VirusTotal and Google Threat Intelligence (GTI) indicates a **clean security posture** across all evaluated endpoints, subdomains, and associated IP infrastructure.

### Summary of Key Findings
* **Root Domain Verdicts:** Both [glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/glasgowkelvin.ac.uk) (0/91 vendor detections) and [northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/northglasgowcollege.ac.uk) (0/91 vendor detections) are classified as **UNDETECTED / BENIGN** with a overall threat severity rating of **NONE**.
* **URL & Web Asset Integrity:** Associated HTTP/HTTPS endpoints—including core public sites like [https://www.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/fad9d38c84ad95d296d4ba4212ea84418041213bc4709a7883e010c522e2831f) and critical educational portals like [https://learning.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/6d647c5021357dafce2f73522a006082a08bd7a9b02ca5eaf266e3bdd45e7c65)—show zero malicious activity across up to 98 security vendor engines.
* **Attack Surface Footprint:** A total of 18 subdomains across both primary and legacy domains were identified. While currently clean, extended subdomains related to staging ([acmetest.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/acmetest.glasgowkelvin.ac.uk)), operational management ([curriculum-rollover.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/curriculum-rollover.glasgowkelvin.ac.uk)), and legacy platforms ([courses.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/courses.northglasgowcollege.ac.uk)) represent expanded attack surfaces that require strict DNS governance to mitigate subdomain takeover risks.

---

## II. Threat Actors and Campaigns

### Threat Intelligence Analysis
Based on the aggregated telemetry dataset provided:
* **Direct Attribution:** No specific threat actors or active malware campaigns are directly associated with [glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/glasgowkelvin.ac.uk) or [northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/northglasgowcollege.ac.uk).
* **Malicious Artifacts:** No malicious file payloads, command-and-control (C2) communications, or malicious URL redirection chains were detected in the telemetry.

### Strategic Threat Context (Higher Education Sector)
Although no active adversary presence is observed in this dataset, educational institutions remain high-value targets for threat actors including Initial Access Brokers (IABs), ransomware groups, and phishing operators. Primary risks facing platforms such as [digitalid.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/digitalid.glasgowkelvin.ac.uk) and [learning.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/url/6d647c5021357dafce2f73522a006082a08bd7a9b02ca5eaf266e3bdd45e7c65) include:
1. **Credential Harvesting:** Adversaries deploying spoofed login portals mimicking official college Single Sign-On (SSO) or digital ID services.
2. **Subdomain Hijacking:** Unmonitored testing subdomains (e.g., [acmetest.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/acmetest.glasgowkelvin.ac.uk)) or decommissioned legacy records pointing to unallocated cloud resources (e.g., Azure hosting at [51.140.210.101](https://www.virustotal.com/gui/ip-address/51.140.210.101)) could be leveraged for dangling DNS exploitation.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Subdomain Governance & Lifecycle Management (High Priority):**
   * Perform a DNS audit of testing and operational subdomains like [acmetest.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/acmetest.glasgowkelvin.ac.uk), [curriculum-rollover.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/curriculum-rollover.glasgowkelvin.ac.uk), and [mistbridge.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/mistbridge.glasgowkelvin.ac.uk). Ensure stale CNAME/A records pointing to decommissioned third-party cloud assets are removed immediately to prevent dangling DNS / subdomain takeover.

2. **Legacy Domain Redirection & Security (Medium Priority):**
   * For legacy domain assets including [northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/northglasgowcollege.ac.uk), [courses.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/courses.northglasgowcollege.ac.uk), and [www.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/www.northglasgowcollege.ac.uk), enforce permanent 301 redirects to the main domain [https://www.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/fad9d38c84ad95d296d4ba4212ea84418041213bc4709a7883e010c522e2831f). Maintain registration renewal to block domain squatting.

3. **Authentication & Identity Enforcement (High Priority):**
   * Enforce multi-factor authentication (MFA) and FIDO2-compliant keys on portals accessed via [digitalid.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/digitalid.glasgowkelvin.ac.uk) and student management systems like [sms.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/sms.glasgowkelvin.ac.uk).

---

### Proactive Threat Hunting YARA Rule
While no malicious binaries were present in the provided dataset, threat hunting teams should deploy proactive detection rules to identify phishing templates and credential harvesters impersonating Glasgow Kelvin College assets on external platforms:

```yara
rule Phish_GlasgowKelvinCollege_Impersonation {
    meta:
        description = "Detects phishing landing pages and HTML artifacts impersonating Glasgow Kelvin College branding"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Proactive Defense / Domain Threat Analysis"
    strings:
        $str1 = "Glasgow Kelvin College" ascii wide nocase
        $str2 = "glasgowkelvin.ac.uk" ascii wide nocase
        $phish_login1 = "type=\"password\"" ascii wide nocase
        $phish_login2 = "name=\"passwd\"" ascii wide nocase
        $phish_login3 = "Sign in to your account" ascii wide nocase
    condition:
        all of ($str*) and 1 of ($phish_login*)
}
```

---

### Network Indicators & Infrastructure Watchlist
Because all evaluated network nodes have clean vendor verdicts, **no emergency IP or domain blocklisting is recommended** at this time (blocking these could disrupt legitimate institutional communications and student services). Instead, the following resolved IP infrastructure should be added to security telemetry monitoring watchlists:

| Indicator Type | Address / Entity | Status / Context | Action Required |
| :--- | :--- | :--- | :--- |
| **IP Address** | [51.140.210.101](https://www.virustotal.com/gui/ip-address/51.140.210.101) | Microsoft Azure Cloud Host (UK South Region) | Monitor web traffic for anomalous access patterns |
| **IP Address** | [212.219.107.7](https://www.virustotal.com/gui/ip-address/212.219.107.7) | JANET Academic Network Infrastructure (Historical) | Retain in DNS logging telemetry |
| **Domain Asset** | [glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/glasgowkelvin.ac.uk) | Primary Institutional Domain | Monitor SSL/TLS certificates and DNS changes |
| **Domain Asset** | [northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/northglasgowcollege.ac.uk) | Legacy Institutional Domain | Continuous redirection & registration tracking |

---

## IV. Key Threats Identified

Threat findings across the analyzed assets are categorized by severity below based on vendor analysis and intelligence risk modeling:

### 🔴 Critical Severity Threats
* *No Critical severity threats or malicious file samples identified.*

### 🟠 High Severity Threats
* *No High severity threats or active exploit vectors identified.*

### 🟡 Medium Severity Threats
* *No Medium severity malicious indicators or active C2 channels identified.*

### 🔵 Low / Informational Severity Risks

#### 1. Attack Surface & Subdomain Exposure Risk
* **Description:** The target environment encompasses 18 distinct subdomains, including administrative, staging, and educational portals. Extended attack surfaces increase the operational burden of certificate management and patch governance.
* **Affected Subdomains:**
  * Testing/Dev: [acmetest.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/acmetest.glasgowkelvin.ac.uk)
  * System Administration: [curriculum-rollover.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/curriculum-rollover.glasgowkelvin.ac.uk), [mistbridge.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/mistbridge.glasgowkelvin.ac.uk)
  * Student Services: [enroljwln.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/enroljwln.glasgowkelvin.ac.uk), [sms.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/sms.glasgowkelvin.ac.uk), [digitalid.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/digitalid.glasgowkelvin.ac.uk)
* **Mitigation:** Ensure public access is restricted on non-public management portals via IP whitelisting or VPN access.

#### 2. Legacy Infrastructure Retention Risk
* **Description:** Retaining legacy domain assets like [northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/northglasgowcollege.ac.uk) alongside subdomains like [ns1.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.northglasgowcollege.ac.uk) and [courses.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/courses.northglasgowcollege.ac.uk) introduces risk if DNS records or backend servers become unmonitored.
* **Mitigation:** Audit legacy NS records and ensure centralized DNS administration.

---

## V. Undetected/Benign Observations

A total of 26 URLs, domains, subdomains, and IP addresses were explicitly detailed in the security telemetry. All returned **0 vendor detections**, indicating benign operation and absence of threat indicators.

### Evaluated Web Endpoints & URLs
The following institutional endpoints were scanned across security engines and returned zero malicious verdicts:
* [http://glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/8ce16691aae33508b5e0d2c1954137bc1a32c2e6fac405985c8e480a13e65ec8) (0/92 vendor engines)
* [https://glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/9f3f40352a5d5575fdbfe13f7c09760d5c1762aef961c56df77ed9daeccb7896) (0/92 vendor engines)
* [https://www.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/fad9d38c84ad95d296d4ba4212ea84418041213bc4709a7883e010c522e2831f) (0/95 vendor engines)
* [http://ilp.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/afc9e687627bd8a8dd02b2ab3f77f8176738423f66df59ef8d3e31547cd2422e) (0/92 vendor engines) – *Individual Learning Plan Portal*
* [https://learning.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/6d647c5021357dafce2f73522a006082a08bd7a9b02ca5eaf266e3bdd45e7c65) (0/95 vendor engines) – *Virtual Learning Environment*
* [https://digitallearning.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/6d8772d21283eae5fd5c699bb57bb9cd9b53498c0a4c9ac8bcf71eee53a9a8b8) (0/98 vendor engines) – *Digital Learning Infrastructure*

### Active Subdomains ([glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/glasgowkelvin.ac.uk))
* **Identity & Student Platforms:** [digitalid.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/digitalid.glasgowkelvin.ac.uk), [enroljwln.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/enroljwln.glasgowkelvin.ac.uk), [sms.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/sms.glasgowkelvin.ac.uk), [attendance.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/attendance.glasgowkelvin.ac.uk), [timetables.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/timetables.glasgowkelvin.ac.uk)
* **Administrative & Testing Services:** [mishd.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/mishd.glasgowkelvin.ac.uk), [popquiz.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/popquiz.glasgowkelvin.ac.uk), [seap.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/seap.glasgowkelvin.ac.uk), [popquizteams.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/popquizteams.glasgowkelvin.ac.uk), [mistbridge.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/mistbridge.glasgowkelvin.ac.uk), [gkcvacancies.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/gkcvacancies.glasgowkelvin.ac.uk), [acmetest.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/acmetest.glasgowkelvin.ac.uk), [curriculum-rollover.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/curriculum-rollover.glasgowkelvin.ac.uk)
* **Wireless Network Infrastructure:** [eduroam3.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/eduroam3.glasgowkelvin.ac.uk), [eduroam4.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/eduroam4.glasgowkelvin.ac.uk)

### Legacy Subdomains ([northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/northglasgowcollege.ac.uk))
* **DNS & Legacy Web Nodes:** [ns1.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.northglasgowcollege.ac.uk), [courses.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/courses.northglasgowcollege.ac.uk), [www.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/www.northglasgowcollege.ac.uk)

### Network Infrastructure Resolutions
* **[51.140.210.101](https://www.virustotal.com/gui/ip-address/51.140.210.101):** Active IP resolution associated with [glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/glasgowkelvin.ac.uk) (recorded May 24, 2023). Hosted on Microsoft Azure cloud infrastructure in the United Kingdom. Evaluated as benign.
* **[212.219.107.7](https://www.virustotal.com/gui/ip-address/212.219.107.7):** Historical IP resolution for [northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/northglasgowcollege.ac.uk) (recorded Feb 10, 2019). Associated with the UK Joint Academic Network (JANET). Evaluated as benign.

---

## Target (DOMAIN): [glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/glasgowkelvin.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/8ce16691aae33508b5e0d2c1954137bc1a32c2e6fac405985c8e480a13e65ec8) *(Verdict: 0/92 malicious)*
  - [https://glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/9f3f40352a5d5575fdbfe13f7c09760d5c1762aef961c56df77ed9daeccb7896) *(Verdict: 0/92 malicious)*
  - [http://ilp.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/afc9e687627bd8a8dd02b2ab3f77f8176738423f66df59ef8d3e31547cd2422e) *(Verdict: 0/92 malicious)*
  - [https://www.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/fad9d38c84ad95d296d4ba4212ea84418041213bc4709a7883e010c522e2831f) *(Verdict: 0/95 malicious)*
  - [https://learning.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/6d647c5021357dafce2f73522a006082a08bd7a9b02ca5eaf266e3bdd45e7c65) *(Verdict: 0/95 malicious)*
  - [https://digitallearning.glasgowkelvin.ac.uk/](https://www.virustotal.com/gui/url/6d8772d21283eae5fd5c699bb57bb9cd9b53498c0a4c9ac8bcf71eee53a9a8b8) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.210.101](https://www.virustotal.com/gui/ip-address/51.140.210.101) *(Date: 2023-05-24)*
- **Subdomains**:
  - [mishd.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/mishd.glasgowkelvin.ac.uk)
  - [popquiz.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/popquiz.glasgowkelvin.ac.uk)
  - [seap.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/seap.glasgowkelvin.ac.uk)
  - [enroljwln.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/enroljwln.glasgowkelvin.ac.uk)
  - [sms.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/sms.glasgowkelvin.ac.uk)
  - [popquizteams.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/popquizteams.glasgowkelvin.ac.uk)
  - [mistbridge.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/mistbridge.glasgowkelvin.ac.uk)
  - [timetables.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/timetables.glasgowkelvin.ac.uk)
  - [gkcvacancies.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/gkcvacancies.glasgowkelvin.ac.uk)
  - [attendance.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/attendance.glasgowkelvin.ac.uk)
  - [eduroam3.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/eduroam3.glasgowkelvin.ac.uk)
  - [eduroam4.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/eduroam4.glasgowkelvin.ac.uk)
  - [acmetest.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/acmetest.glasgowkelvin.ac.uk)
  - [curriculum-rollover.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/curriculum-rollover.glasgowkelvin.ac.uk)
  - [digitalid.glasgowkelvin.ac.uk](https://www.virustotal.com/gui/domain/digitalid.glasgowkelvin.ac.uk)
---
## Target (DOMAIN): [northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/northglasgowcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.107.7](https://www.virustotal.com/gui/ip-address/212.219.107.7) *(Date: 2019-02-10)*
- **Subdomains**:
  - [ns1.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.northglasgowcollege.ac.uk)
  - [courses.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/courses.northglasgowcollege.ac.uk)
  - [www.northglasgowcollege.ac.uk](https://www.virustotal.com/gui/domain/www.northglasgowcollege.ac.uk)
---