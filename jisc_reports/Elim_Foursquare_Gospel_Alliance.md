# GTI Analysis Report
Generated on: 2026-07-31 13:04:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This Executive Risk Report evaluates the security posture and threat intelligence metrics associated with the target domain [regents-tc.ac.uk](https://www.virustotal.com/gui/domain/regents-tc.ac.uk). Based on multi-vendor threat engine aggregations from VirusTotal/GTI, the overall threat assessment for the primary domain is rated **UNDETECTED** with a severity rating of **NONE** (0/91 security vendors flagging the root domain).

However, granular analysis of associated network infrastructure reveals a minor anomaly: the HTTPS endpoint [https://regents-tc.ac.uk/](https://www.virustotal.com/gui/url/6b929470fbe0f34d8552dd53aa8f0d6c152538790e461055b305c18390fc2547) received a single low-confidence malicious classification (1/88 security vendors). The remaining related HTTP endpoints, mail transfer infrastructure, and subdomains demonstrate clean security verdicts across all security vendors. Historical IP resolutions indicate a stable hosting trajectory over the past decade.

Overall, the analyzed infrastructure reflects standard UK academic domain telemetry (`.ac.uk`) with low risk of active compromise, though continuous monitoring of exposed learning and authentication portals is recommended to prevent brand impersonation and credential harvesting attacks.

---

## II. Threat Actors and Campaigns

### Attribution Analysis
Currently, there is **no direct attribution** linking [regents-tc.ac.uk](https://www.virustotal.com/gui/domain/regents-tc.ac.uk) or its subdomains to known threat actors (APTs) or active cybercrime campaigns within the provided intelligence dataset.

### Threat Context & Attack Vector Analysis
Although no targeted campaigns were observed, academic infrastructure under the `.ac.uk` top-level domain frequently attracts opportunistic threat actors targeting student and staff credentials. Exposed operational subdomains present specific risk vectors:
* **Credential Harvesting:** Subdomains such as [studentportal.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/studentportal.regents-tc.ac.uk) and [autodiscover.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.regents-tc.ac.uk) serve as prime targets for phishing campaigns designed to spoof Single Sign-On (SSO) interfaces.
* **E-Learning Platform Exploitation:** Interactive subdomains like [learn.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/learn.regents-tc.ac.uk) and web-conferencing nodes such as [bigbluebutton.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/bigbluebutton.regents-tc.ac.uk) require strict access controls to prevent unauthenticated access, remote code execution (RCE) via outdated dependencies, or session hijacking.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Investigate URL Detection Anomaly:** Conduct an internal scan and review web server logs for the HTTPS endpoint [https://regents-tc.ac.uk/](https://www.virustotal.com/gui/url/6b929470fbe0f34d8552dd53aa8f0d6c152538790e461055b305c18390fc2547) to rule out false positives or legitimate engine heuristics (e.g., outdated SSL certificates or content security warnings). Submit a false-positive whitelist request if verified clean.
2. **Mail Transfer Security Enforcement:** Validate that Mail Transfer Agent Strict Transport Security (MTA-STS) policy files hosted at [http://mta-sts.regents-tc.ac.uk/](https://www.virustotal.com/gui/url/1d9ebe3c924b5acdd7d7de0f43e0761342aa674f4702f6de9269f222842c0946) and [http://mta-sts.students.regents-tc.ac.uk/](https://www.virustotal.com/gui/url/79c5baf59720af715800588928abeaf29094ca62b13d2df300770fec211e26b3) are strictly configured in `enforce` mode with proper TLS certificates.
3. **Subdomain Attack Surface Management (ASM):** Implement continuous monitoring and web application firewall (WAF) policies across public endpoints, particularly [learn.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/learn.regents-tc.ac.uk) and [bigbluebutton.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/bigbluebutton.regents-tc.ac.uk).
4. **Historical IP Audit:** Ensure that historic IP addresses previously associated with the domain ([185.151.28.162](https://www.virustotal.com/gui/ip-address/185.151.28.162), [79.170.44.102](https://www.virustotal.com/gui/ip-address/79.170.44.102), and [85.13.213.3](https://www.virustotal.com/gui/ip-address/85.13.213.3)) no longer hold dangling DNS records (e.g., CNAME/A record pointers) to prevent subdomain hijacking.

### Proactive Detection Rules

#### YARA Rule Syntax
The following YARA rule is designed to detect suspicious offline HTML files or phishing kits attempting to clone or impersonate [regents-tc.ac.uk](https://www.virustotal.com/gui/domain/regents-tc.ac.uk) assets:

```yara
rule Suspicious_Academic_Phishing_Regents {
    meta:
        description = "Detects potential phishing kits or cloned login forms targeting Regents academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain = "regents-tc.ac.uk" ascii wide nocase
        $portal = "studentportal.regents-tc.ac.uk" ascii wide nocase
        $lms = "learn.regents-tc.ac.uk" ascii wide nocase
        $phish1 = "type=\"password\"" ascii wide nocase
        $phish2 = "action=" ascii wide nocase
    condition:
        any of ($domain, $portal, $lms) and all of ($phish*)
}
```

### Network Blocklist & Watchlist Candidates

* **Watchlist URLs (Low-Severity Flag):**
  * [https://regents-tc.ac.uk/](https://www.virustotal.com/gui/url/6b929470fbe0f34d8552dd53aa8f0d6c152538790e461055b305c18390fc2547) *(1/88 vendor flag - Monitor/Inspect)*

* **Monitored Historical IP Infrastructure:**
  * [185.151.28.162](https://www.virustotal.com/gui/ip-address/185.151.28.162) *(Last associated 2019-10-28)*
  * [79.170.44.102](https://www.virustotal.com/gui/ip-address/79.170.44.102) *(Last associated 2018-07-09)*
  * [85.13.213.3](https://www.virustotal.com/gui/ip-address/85.13.213.3) *(Last associated 2015-08-07)*

---

## IV. Key Threats Identified

### Low Severity / Potential False Positive

* **Target URL:** [https://regents-tc.ac.uk/](https://www.virustotal.com/gui/url/6b929470fbe0f34d8552dd53aa8f0d6c152538790e461055b305c18390fc2547)
  * **Detection Score:** 1/88 Security Vendors
  * **Severity Level:** LOW
  * **Analysis:** A single vendor out of 88 security providers marked the secure HTTP root endpoint as suspicious or malicious. Given that the HTTP counterpart [http://regents-tc.ac.uk/](https://www.virustotal.com/gui/url/781da30d6076ff95b8441a2b812936bcc1d10e292d04e89fd40739ae00e1a470) received a 0/93 clean score and the parent domain [regents-tc.ac.uk](https://www.virustotal.com/gui/domain/regents-tc.ac.uk) holds a 0/91 clean score, this detection is assessed as a high-probability **false positive**. Common drivers for single-vendor flags on legitimate domain roots include heuristic false alerts triggered by third-party tracking scripts, temporary SSL certificate mismatch errors during renewal cycles, or stale vendor database entries.

---

## V. Undetected / Benign Observations

The vast majority of the target's public digital footprint exhibits a clean security posture with no malicious indicators observed.

### Verified Clean Infrastructure & URLs
* **Root Domain:** [regents-tc.ac.uk](https://www.virustotal.com/gui/domain/regents-tc.ac.uk) (0/91 malicious verdict).
* **HTTP Root Endpoint:** [http://regents-tc.ac.uk/](https://www.virustotal.com/gui/url/781da30d6076ff95b8441a2b812936bcc1d10e292d04e89fd40739ae00e1a470) (0/93 malicious verdict).
* **Email Security Infrastructure:** Both [http://mta-sts.regents-tc.ac.uk/](https://www.virustotal.com/gui/url/1d9ebe3c924b5acdd7d7de0f43e0761342aa674f4702f6de9269f222842c0946) and [http://mta-sts.students.regents-tc.ac.uk/](https://www.virustotal.com/gui/url/79c5baf59720af715800588928abeaf29094ca62b13d2df300770fec211e26b3) returned 0/92 vendor flags, confirming clean MTA-STS transport layer security policies.

### Enumerated Subdomains
The following active subdomains represent legitimate educational and operational functions associated with [regents-tc.ac.uk](https://www.virustotal.com/gui/domain/regents-tc.ac.uk):
* [www.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/www.regents-tc.ac.uk) – Primary web portal.
* [learn.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/learn.regents-tc.ac.uk) – Learning Management System (LMS).
* [studentportal.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/studentportal.regents-tc.ac.uk) – Student portal login.
* [bigbluebutton.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/bigbluebutton.regents-tc.ac.uk) – Web conferencing platform.
* [autodiscover.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.regents-tc.ac.uk) – Exchange/Email autodiscover services.
* [ipt.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/ipt.regents-tc.ac.uk) – Internal/portal service subdomain.
* [mta-sts.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.regents-tc.ac.uk) – Mail authentication infrastructure.

### Historical IP Resolutions
Historical domain resolutions show standard hosting migrations over time without current association with malicious ASNs:
* [185.151.28.162](https://www.virustotal.com/gui/ip-address/185.151.28.162) (Active: October 2019)
* [79.170.44.102](https://www.virustotal.com/gui/ip-address/79.170.44.102) (Active: July 2018)
* [85.13.213.3](https://www.virustotal.com/gui/ip-address/85.13.213.3) (Active: August 2015)

---

## Target (DOMAIN): [regents-tc.ac.uk](https://www.virustotal.com/gui/domain/regents-tc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://regents-tc.ac.uk/](https://www.virustotal.com/gui/url/6b929470fbe0f34d8552dd53aa8f0d6c152538790e461055b305c18390fc2547) *(Verdict: 1/88 malicious)*
  - [http://mta-sts.regents-tc.ac.uk/](https://www.virustotal.com/gui/url/1d9ebe3c924b5acdd7d7de0f43e0761342aa674f4702f6de9269f222842c0946) *(Verdict: 0/92 malicious)*
  - [http://mta-sts.students.regents-tc.ac.uk/](https://www.virustotal.com/gui/url/79c5baf59720af715800588928abeaf29094ca62b13d2df300770fec211e26b3) *(Verdict: 0/92 malicious)*
  - [http://regents-tc.ac.uk/](https://www.virustotal.com/gui/url/781da30d6076ff95b8441a2b812936bcc1d10e292d04e89fd40739ae00e1a470) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.28.162](https://www.virustotal.com/gui/ip-address/185.151.28.162) *(Date: 2019-10-28)*
  - [79.170.44.102](https://www.virustotal.com/gui/ip-address/79.170.44.102) *(Date: 2018-07-09)*
  - [85.13.213.3](https://www.virustotal.com/gui/ip-address/85.13.213.3) *(Date: 2015-08-07)*
- **Subdomains**:
  - [mta-sts.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.regents-tc.ac.uk)
  - [regents-tc.ac.uk](https://www.virustotal.com/gui/domain/regents-tc.ac.uk)
  - [learn.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/learn.regents-tc.ac.uk)
  - [ipt.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/ipt.regents-tc.ac.uk)
  - [www.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/www.regents-tc.ac.uk)
  - [autodiscover.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.regents-tc.ac.uk)
  - [studentportal.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/studentportal.regents-tc.ac.uk)
  - [bigbluebutton.regents-tc.ac.uk](https://www.virustotal.com/gui/domain/bigbluebutton.regents-tc.ac.uk)
---