# GTI Analysis Report
Generated on: 2026-07-31 13:19:36


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target Domain:** [mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/mknccglobal.ac.uk)  
**Date of Assessment:** July 31, 2026  
**Overall Verdict:** Clean / Undetected (0/91 Security Vendors Flagged)  
**Assessed Risk Level:** Low / Informational  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the domain [mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/mknccglobal.ac.uk) and its associated infrastructure using telemetry aggregated from VirusTotal and Global Threat Intelligence (GTI). The subject is an academic institutional domain associated with higher education course delivery (e.g., public health, sustainability, and management degrees).

Out of 91 security vendors evaluated, **0 vendors flagged the primary domain as malicious**, yielding a baseline verdict of **UNDETECTED** and a severity rating of **NONE**. The associated infrastructure includes historical and active IP resolutions ([217.160.0.78](https://www.virustotal.com/gui/ip-address/217.160.0.78) and [77.68.64.3](https://www.virustotal.com/gui/ip-address/77.68.64.3)) alongside standard academic subdomains, including a learning management portal ([learn.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/learn.mknccglobal.ac.uk)) and a staging environment ([dev.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/dev.mknccglobal.ac.uk)).

No active exploitation, malicious payloads, dynamic DNS abuse, or command-and-control (C2) activity were observed connected to this environment. Primary security posture recommendations center on routine attack surface management, restricting development exposure, and continuous DNS monitoring.

---

## II. Threat Actors and Campaigns

Based on current threat telemetry, **no threat actors or tracked cyber campaigns** (e.g., APT groups, cybercrime syndicates, or active phishing operations) have been linked to [mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/mknccglobal.ac.uk) or its subdomains ([dev.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/dev.mknccglobal.ac.uk), [www.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/www.mknccglobal.ac.uk), and [learn.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/learn.mknccglobal.ac.uk)).

### Exposure Context & Threat Landscape Analysis
Although no active adversary campaigns were identified during this assessment, higher education platforms (.ac.uk domains) remain high-value targets for specific categories of threat actors:
1. **Credential Harvesting & Student Account Takeover:** Platforms like [learn.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/learn.mknccglobal.ac.uk) are potential targets for credential stuffing and OAuth consent-grant abuse aimed at obtaining institutional access.
2. **Subdomain Takeover & Staging Abuse:** Exposed development subdomains such as [dev.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/dev.mknccglobal.ac.uk) can present risks if orphaned CNAME records or unauthenticated testing portals are accessible to external actors.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps
1. **Secure Development Subdomain:** Audit [dev.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/dev.mknccglobal.ac.uk) to ensure access control lists (ACLs), IP whitelisting, or basic authentication are enforced to prevent opportunistic intelligence gathering by adversaries.
2. **Enforce Strong Authentication on Learning Portals:** Apply Multi-Factor Authentication (MFA) to user and administrative accounts on [learn.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/learn.mknccglobal.ac.uk).
3. **Infrastructure Monitoring:** Establish telemetry logging for connections to IP addresses historically associated with the domain: [217.160.0.78](https://www.virustotal.com/gui/ip-address/217.160.0.78) and [77.68.64.3](https://www.virustotal.com/gui/ip-address/77.68.64.3).

### Proactive YARA Detection Rules
To proactively identify potential typosquatting or phishing landing pages attempting to clone or reference this academic domain, the following YARA rule can be deployed to endpoint or threat-hunting platforms:

```yara
rule Hunt_Academic_Domain_Impersonation {
    meta:
        description = "Detects files or web artifacts referencing MKNCC Global infrastructure or branding"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain1 = "mknccglobal.ac.uk" ascii wide nocase
        $domain2 = "learn.mknccglobal.ac.uk" ascii wide nocase
        $domain3 = "dev.mknccglobal.ac.uk" ascii wide nocase
        $uri1 = "/courses/master-of-research-mres-in-public-health/" ascii wide
        $uri2 = "/courses/master-of-research-mres-in-sustainability-and-management/" ascii wide
    condition:
        any of ($domain*) or any of ($uri*)
}
```

### Infrastructure Watchlist / Network Candidates
The following indicators are currently assessed as **benign/clean**, but are documented here for continuous logging, monitoring, and network perimeter baselining:

* **Domains:**
  * [mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/mknccglobal.ac.uk)
  * [dev.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/dev.mknccglobal.ac.uk)
  * [www.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/www.mknccglobal.ac.uk)
  * [learn.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/learn.mknccglobal.ac.uk)
* **IP Resolutions:**
  * [217.160.0.78](https://www.virustotal.com/gui/ip-address/217.160.0.78) (Resolved on 2024-11-10)
  * [77.68.64.3](https://www.virustotal.com/gui/ip-address/77.68.64.3) (Resolved on 2020-06-07)

---

## IV. Key Threats Identified

A thorough breakdown of threats categorized by severity based on vendor consensus and static/dynamic telemetry:

### 🔴 Critical Severity Threats
* *None identified in current dataset.*

### 🟠 High Severity Threats
* *None identified in current dataset.*

### 🟡 Medium Severity Threats
* *None identified in current dataset.*

### 🔵 Low / Informational Severity Considerations
* **Exposed Staging/Development Environment:**  
  * **Resource:** [dev.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/dev.mknccglobal.ac.uk)
  * **Risk:** Staging servers often contain debug logs, unpatched web application code, or database dumps. While no malware was detected on this domain, publicly accessible development subdomains increase overall attack surface exposure.

---

## V. Undetected/Benign Observations

All assets in the provided intelligence sample returned benign evaluation scores across all scanning engines. A detailed breakdown of these benign observations is provided below:

### Analyzed Domains & Subdomains
1. **[mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/mknccglobal.ac.uk):**  
   * **Vendor Detections:** 0/91  
   * **Role:** Primary Apex Domain. Host for academic program details.
2. **[www.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/www.mknccglobal.ac.uk):**  
   * **Verdict:** Clean. Standard web portal prefix.
3. **[learn.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/learn.mknccglobal.ac.uk):**  
   * **Verdict:** Clean. Institutional Learning Management System (LMS) portal host.
4. **[dev.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/dev.mknccglobal.ac.uk):**  
   * **Verdict:** Clean. Development/testing web server endpoint.

### Contacted & Associated URLs
* [http://mknccglobal.ac.uk/](https://www.virustotal.com/gui/url/0a71ac34253f04b0d084b57530f4d177d2c6dd26e8f9f10e9d247627515525fe) *(Verdict: 0/93 malicious)* — Root HTTP URL endpoint.
* [https://mknccglobal.ac.uk/courses/](https://www.virustotal.com/gui/url/088bfb7f097d2c3f4d704b5c003e139b77f690a3244d2406fd15800fa923e6db) *(Verdict: 0/93 malicious)* — Educational program catalog directory.
* [https://mknccglobal.ac.uk/courses/master-of-research-mres-in-public-health/](https://www.virustotal.com/gui/url/4d1574f9587dba9a5ab242714383ca98463b530c53bcd3802b4143c2499e3cb1) *(Verdict: 0/97 malicious)* — Legitimate post-graduate course information page.
* [https://mknccglobal.ac.uk/courses/master-of-research-mres-in-sustainability-and-management/](https://www.virustotal.com/gui/url/204138aee5980716206935f490944fcdae8c8e3b214b02504935f7d335329c6c) *(Verdict: 0/96 malicious)* — Legitimate post-graduate course information page.

### Resolving IP Infrastructure
* **[217.160.0.78](https://www.virustotal.com/gui/ip-address/217.160.0.78):** Host IP recorded on 2024-11-10. Hosting provider space typically assigned to European hosting operations (IONOS/1&1). Clean reputation.
* **[77.68.64.3](https://www.virustotal.com/gui/ip-address/77.68.64.3):** Historical Host IP recorded on 2020-06-07. Associated with standard UK web hosting services (Fasthosts/1&1 infrastructure). Clean reputation.

---

## Target (DOMAIN): [mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/mknccglobal.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://mknccglobal.ac.uk/](https://www.virustotal.com/gui/url/0a71ac34253f04b0d084b57530f4d177d2c6dd26e8f9f10e9d247627515525fe) *(Verdict: 0/93 malicious)*
  - [https://mknccglobal.ac.uk/courses/](https://www.virustotal.com/gui/url/088bfb7f097d2c3f4d704b5c003e139b77f690a3244d2406fd15800fa923e6db) *(Verdict: 0/93 malicious)*
  - [https://mknccglobal.ac.uk/courses/master-of-research-mres-in-public-health/](https://www.virustotal.com/gui/url/4d1574f9587dba9a5ab242714383ca98463b530c53bcd3802b4143c2499e3cb1) *(Verdict: 0/97 malicious)*
  - [https://mknccglobal.ac.uk/courses/master-of-research-mres-in-sustainability-and-management/](https://www.virustotal.com/gui/url/204138aee5980716206935f490944fcdae8c8e3b214b02504935f7d335329c6c) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [217.160.0.78](https://www.virustotal.com/gui/ip-address/217.160.0.78) *(Date: 2024-11-10)*
  - [77.68.64.3](https://www.virustotal.com/gui/ip-address/77.68.64.3) *(Date: 2020-06-07)*
- **Subdomains**:
  - [mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/mknccglobal.ac.uk)
  - [dev.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/dev.mknccglobal.ac.uk)
  - [www.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/www.mknccglobal.ac.uk)
  - [learn.mknccglobal.ac.uk](https://www.virustotal.com/gui/domain/learn.mknccglobal.ac.uk)
---