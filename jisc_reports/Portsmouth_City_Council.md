# GTI Analysis Report
Generated on: 2026-07-31 13:28:05


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report

**Target Domain:** [learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/learnportsmouth.ac.uk)  
**Report Date:** July 31, 2026  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendors)  
**Overall Risk Severity:** LOW / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the educational infrastructure domain **[learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/learnportsmouth.ac.uk)** utilizing aggregated global threat intelligence (GTI) telemetry. The primary domain, along with its associated web endpoints and subdomains, currently exhibits a benign security posture with zero security vendor detections across 91 scanning engines.

Key findings from the assessment include:
* **Clean Reputation Profile:** Neither the base domain **[learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/learnportsmouth.ac.uk)** nor its primary HTTP service **[https://www.learnportsmouth.ac.uk/](https://www.virustotal.com/gui/url/1276af5e93cc269a8d6ed4d183650f703c3fe56af3ff00476085a742c37f64e1)** present active malicious indicators or positive detections.
* **Infrastructure Evolution:** Historical IP resolution mapping reveals a migration pattern across multiple hosting providers dating back to 2015 (`91.103.217.16`), progressing through `91.103.218.98`, `185.123.96.85`, and `35.214.104.145` (Google Cloud Platform), to its most recent active resolution **[152.42.177.30](https://www.virustotal.com/gui/ip-address/152.42.177.30)** on May 31, 2026.
* **Attack Surface Considerations:** The presence of critical academic infrastructure, specifically the Learning Management System (LMS) hosted at **[moodle.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/moodle.learnportsmouth.ac.uk)**, presents an ongoing high-value target for credential harvesting, spear-phishing, and web application exploitation typical of threat vectors targeting the academic sector.

---

## II. Threat Actors and Campaigns

Currently, there are no direct IOC matches or telemetry links associating **[learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/learnportsmouth.ac.uk)** with active Advanced Persistent Threat (APT) groups or ongoing cybercrime campaigns in VirusTotal/GTI databases. 

### Sector-Specific Threat Intelligence Analysis

While no active adversary campaign is currently attached to this specific target:
1. **Academic Target Profile:** Educational portals hosting LMS deployments such as **[moodle.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/moodle.learnportsmouth.ac.uk)** are frequently targeted by threat actors specializing in initial access brokerage and credential harvesting.
2. **Subdomain Security Risks:** Legacy or auxiliary subdomains like **[tempat.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/tempat.learnportsmouth.ac.uk)** must be monitored closely to prevent DNS hijacking, sub-domain takeover, or forgotten dev/staging environment vulnerabilities that adversaries could leverage to bypass corporate firewalls.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Continuous Attack Surface & Subdomain Auditing:** Audit inactive or auxiliary subdomains such as **[tempat.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/tempat.learnportsmouth.ac.uk)** to ensure pointing CNAME records are secure and no dangling DNS records exist that could facilitate subdomain takeovers.
2. **Access Security on LMS Platforms:** Enforce Multi-Factor Authentication (MFA) and strict rate-limiting policies on **[moodle.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/moodle.learnportsmouth.ac.uk)** to neutralize brute-force login attempts and automated credential stuffing.
3. **Infrastructure Monitoring:** Implement proactive DNS telemetry tracking for changes on the core domain **[learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/learnportsmouth.ac.uk)** to detect rogue A-record modifications or dynamic DNS manipulation.

### YARA Detection Rule

The following YARA rule is drafted to detect credential-harvesting landing pages targeting academic Moodle installations:

```yara
rule Detect_Academic_Moodle_Phishing_LandingPage {
    meta:
        description = "Detects suspicious HTML/JS artifacts mimicking Moodle LMS authentication portals for academic target spoofing"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $moodle_title = "<title>Moodle" ascii nocase
        $form_login = "action=\"login/index.php\"" ascii nocase
        $phish_pattern1 = "password" ascii nocase
        $phish_pattern2 = "username" ascii nocase
        $eval_stealer = "eval(function(p,a,c,k,e,r)" ascii nocase
    condition:
        uint16(0) == 0x213C and (all of ($moodle_title, $form_login) and ($phish_pattern1 and $phish_pattern2)) or ($eval_stealer and $moodle_title)
}
```

### Network Monitoring & Blocklist Candidates

Below is the list of domain endpoints and historical IP infrastructure associated with **[learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/learnportsmouth.ac.uk)** for threat hunting and telemetry correlation:

#### Domains & Subdomains
* **[learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/learnportsmouth.ac.uk)**
* **[www.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/www.learnportsmouth.ac.uk)**
* **[moodle.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/moodle.learnportsmouth.ac.uk)**
* **[tempat.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/tempat.learnportsmouth.ac.uk)**

#### Infrastructure IP Resolutions (Historical & Current)
* **[152.42.177.30](https://www.virustotal.com/gui/ip-address/152.42.177.30)** *(Active Resolution: 2026-05-31)*
* **[35.214.104.145](https://www.virustotal.com/gui/ip-address/35.214.104.145)** *(Historical: 2020-06-22)*
* **[185.123.96.85](https://www.virustotal.com/gui/ip-address/185.123.96.85)** *(Historical: 2019-10-26)*
* **[91.103.218.98](https://www.virustotal.com/gui/ip-address/91.103.218.98)** *(Historical: 2019-03-11)*
* **[91.103.217.16](https://www.virustotal.com/gui/ip-address/91.103.217.16)** *(Historical: 2015-08-07)*

---

## IV. Key Threats Identified

### Malicious Files Analysis
* **High Severity:** No active malicious file samples or binary hashes were identified in direct association with **[learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/learnportsmouth.ac.uk)**.
* **Medium Severity:** Potential exposure to web application vulnerabilities (e.g., outdated plugin dependencies on **[moodle.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/moodle.learnportsmouth.ac.uk)**).
* **Low Severity / Risk Exposure:** Historical IP rotation indicates migration across multiple network hosting tiers; stale DNS configurations for subdomains like **[tempat.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/tempat.learnportsmouth.ac.uk)** should be routinely validated to prevent external misuse.

---

## V. Undetected/Benign Observations

Analysis of the provided GTI telemetry confirms benign scoring for the target environment:

* **Target Domain Evaluation:** The primary domain **[learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/learnportsmouth.ac.uk)** was evaluated by 91 antivirus and web reputation security vendors, yielding a **0/91 (Undetected)** verdict and a severity rating of **NONE**.
* **Associated Web Portal:** The underlying standard HTTP/HTTPS endpoint **[https://www.learnportsmouth.ac.uk/](https://www.virustotal.com/gui/url/1276af5e93cc269a8d6ed4d183650f703c3fe56af3ff00476085a742c37f64e1)** recorded **0/92 malicious flags**, reinforcing the absence of active web-based payload delivery or drive-by downloads.
* **Subdomain Breakdown:**
  * **[www.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/www.learnportsmouth.ac.uk)**: Functioning as the main public web application entry point.
  * **[moodle.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/moodle.learnportsmouth.ac.uk)**: Legitimate institutional learning management infrastructure.
  * **[tempat.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/tempat.learnportsmouth.ac.uk)**: Auxiliary or legacy subdomain entry.
* **IP Infrastructure Analysis:** The latest IP resolution on May 31, 2026 to **[152.42.177.30](https://www.virustotal.com/gui/ip-address/152.42.177.30)** represents an operational network migration from past cloud infrastructure including **[35.214.104.145](https://www.virustotal.com/gui/ip-address/35.214.104.145)** and legacy hosting blocks **[185.123.96.85](https://www.virustotal.com/gui/ip-address/185.123.96.85)**, **[91.103.218.98](https://www.virustotal.com/gui/ip-address/91.103.218.98)**, and **[91.103.217.16](https://www.virustotal.com/gui/ip-address/91.103.217.16)**. No malicious host reputation is currently linked to these resolutions in connection with the target domain.

---

## Target (DOMAIN): [learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/learnportsmouth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.learnportsmouth.ac.uk/](https://www.virustotal.com/gui/url/1276af5e93cc269a8d6ed4d183650f703c3fe56af3ff00476085a742c37f64e1) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [152.42.177.30](https://www.virustotal.com/gui/ip-address/152.42.177.30) *(Date: 2026-05-31)*
  - [35.214.104.145](https://www.virustotal.com/gui/ip-address/35.214.104.145) *(Date: 2020-06-22)*
  - [185.123.96.85](https://www.virustotal.com/gui/ip-address/185.123.96.85) *(Date: 2019-10-26)*
  - [91.103.218.98](https://www.virustotal.com/gui/ip-address/91.103.218.98) *(Date: 2019-03-11)*
  - [91.103.217.16](https://www.virustotal.com/gui/ip-address/91.103.217.16) *(Date: 2015-08-07)*
- **Subdomains**:
  - [tempat.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/tempat.learnportsmouth.ac.uk)
  - [moodle.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/moodle.learnportsmouth.ac.uk)
  - [www.learnportsmouth.ac.uk](https://www.virustotal.com/gui/domain/www.learnportsmouth.ac.uk)
---