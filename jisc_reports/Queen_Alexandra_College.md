# GTI Analysis Report
Generated on: 2026-07-31 13:28:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date of Analysis:** July 31, 2026  
**Data Sources:** VirusTotal / Google Threat Intelligence (GTI) Telemetry  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain infrastructure associated with Queen Alexandra College, specifically focusing on primary target domains **[qac.ac.uk](https://www.virustotal.com/gui/domain/qac.ac.uk)** and **[qacollege.ac.uk](https://www.virustotal.com/gui/domain/qacollege.ac.uk)**. 

### Key Findings & Trends:
* **Zero Active Detections:** Across all evaluated infrastructure—encompassing 2 apex domains, 11 subdomains, 6 associated URLs, and 1 host IP address—**0 out of 91 to 96 security vendors** flagged any malicious activity. The overall severity across all targets is rated as **NONE** / **UNDETECTED**.
* **Attack Surface Overview:** The telemetry reveals public-facing service endpoints common to higher education institutions, including Learning Management Systems (LMS/Moodle), remote access gateways, mail services, and database management subdomains.
* **Infrastructure Resolution:** The primary domain **[qac.ac.uk](https://www.virustotal.com/gui/domain/qac.ac.uk)** resolved to IP address **[46.17.94.72](https://www.virustotal.com/gui/ip-address/46.17.94.72)** (recorded on September 18, 2024).
* **Strategic Risk Assessment:** While no active compromises, malicious binaries, or malware hosting were identified, public exposure of administrative endpoints (e.g., remote access, email, database infrastructure) represents a baseline operational surface that requires strict access controls to mitigate future credential harvesting or unauthorized access attempts.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the current threat intelligence telemetry provided by VirusTotal and GTI:
* **No Tracked Threat Actors Identified:** There is currently no evidence connecting the domains **[qac.ac.uk](https://www.virustotal.com/gui/domain/qac.ac.uk)** or **[qacollege.ac.uk](https://www.virustotal.com/gui/domain/qacollege.ac.uk)** to known Advanced Persistent Threat (APT) groups or cybercriminal syndicates.

### Campaign Analysis
* **No Active Campaigns Detected:** Telemetry shows no active malicious campaigns (e.g., spear-phishing distribution, watering-hole attacks, or command-and-control infrastructure hosting) utilizing these domains or associated URLs.
* **Sector Threat Landscape Context:** Although no active campaigns target or utilize this specific infrastructure, the UK academic sector is frequently targeted by opportunistic threat actors for credential theft, unauthorized database access, and Moodle/LMS exploitation. Continuous monitoring is recommended despite the current clean vendor standing.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Restrict Database & Administrative Subdomain Exposure:** Ensure subdomains such as **[db.qac.ac.uk](https://www.virustotal.com/gui/domain/db.qac.ac.uk)**, **[dbs.qac.ac.uk](https://www.virustotal.com/gui/domain/dbs.qac.ac.uk)**, and **[db.qacollege.ac.uk](https://www.virustotal.com/gui/domain/db.qacollege.ac.uk)** are protected behind strict Firewall Access Control Lists (ACLs) or a VPN, preventing direct internet exposure of backend databases.
2. **Secure Remote Access & Webmail Gateways:** Implement Multi-Factor Authentication (MFA) and zero-trust conditional access policies across **[remote.qac.ac.uk](https://www.virustotal.com/gui/domain/remote.qac.ac.uk)**, **[mail.qac.ac.uk](https://www.virustotal.com/gui/domain/mail.qac.ac.uk)**, and **[mail.qacollege.ac.uk](https://www.virustotal.com/gui/domain/mail.qacollege.ac.uk)**.
3. **Audit LMS Deployments:** Perform vulnerability scans on Moodle instances hosted at **[moodle.qacollege.ac.uk](https://www.virustotal.com/gui/domain/moodle.qacollege.ac.uk)** and **[moodle2.qacollege.ac.uk](https://www.virustotal.com/gui/domain/moodle2.qacollege.ac.uk)** to protect against remote code execution (RCE) and SQL injection vulnerabilities.

### Threat Detection Syntax (YARA)

The following proactive YARA rule is designed to detect localized phishing templates or malicious landing pages attempting to impersonate the target institution's web assets.

```yara
rule Detection_Academic_Phishing_Impersonation {
    meta:
        description = "Detects potential phishing content or credential harvesters targeting QA College academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI Monitoring Telemetry"

    strings:
        $target_domain1 = "qac.ac.uk" ascii wide nocase
        $target_domain2 = "qacollege.ac.uk" ascii wide nocase
        
        $login_kw1 = "login" ascii wide nocase
        $login_kw2 = "password" ascii wide nocase
        $login_kw3 = "moodle" ascii wide nocase
        $login_kw4 = "webmail" ascii wide nocase

        $form_post = "method=\"post\"" ascii wide nocase

    condition:
        uint16(0) == 0x3C21 or uint16(0) == 0x3C68 // Starts with "<!" or "<h" (HTML)
        and any of ($target_domain*)
        and 2 of ($login_kw*)
        and $form_post
}
```

### Network Monitoring Candidates

*Note: The following infrastructure is currently categorized as **benign/undetected**. These assets should be included in threat-hunting baseline allowlists or internal SIEM monitoring, rather than blocked at perimeter firewalls.*

* **Monitored IP Address:**
  * **[46.17.94.72](https://www.virustotal.com/gui/ip-address/46.17.94.72)** (Historical resolution for **[qac.ac.uk](https://www.virustotal.com/gui/domain/qac.ac.uk)**)
* **Monitored Domain Names:**
  * **[qac.ac.uk](https://www.virustotal.com/gui/domain/qac.ac.uk)**
  * **[qacollege.ac.uk](https://www.virustotal.com/gui/domain/qacollege.ac.uk)**

---

## IV. Key Threats Identified

A thorough analysis of all submitted URLs and domain assets confirmed **zero malicious file samples or hosting endpoints** present in the telemetry. 

Below is an attack surface categorization based on potential threat exposure levels:

### Severity Level: High
* *No items identified.* (0 malicious files, payloads, or active C2 channels present).

### Severity Level: Medium (Theoretical Attack Surface Exposure)
* **Remote Gateway Access:** Endpoint **[remote.qac.ac.uk](https://www.virustotal.com/gui/domain/remote.qac.ac.uk)** provides remote connection capabilities. If left unmonitored or unpatched, remote access services are prime targets for initial access brokers.
* **Database Endpoints:** Subdomains **[db.qac.ac.uk](https://www.virustotal.com/gui/domain/db.qac.ac.uk)**, **[dbs.qac.ac.uk](https://www.virustotal.com/gui/domain/dbs.qac.ac.uk)**, and **[db.qacollege.ac.uk](https://www.virustotal.com/gui/domain/db.qacollege.ac.uk)** reference database systems. Direct web routing to database systems increases risk exposure to SQL injections or unauthorized administrative access.

### Severity Level: Low / Informational
* **Mail Infrastructure:** **[mail.qac.ac.uk](https://www.virustotal.com/gui/domain/mail.qac.ac.uk)** and **[mail.qacollege.ac.uk](https://www.virustotal.com/gui/domain/mail.qacollege.ac.uk)** represent standard corporate/academic email infrastructure.
* **Learning Portals:** **[moodle.qacollege.ac.uk](https://www.virustotal.com/gui/domain/moodle.qacollege.ac.uk)** and **[moodle2.qacollege.ac.uk](https://www.virustotal.com/gui/domain/moodle2.qacollege.ac.uk)** host educational portals subject to general web application risks.

---

## V. Undetected/Benign Observations

All evaluated infrastructure components returned clean verdicts from vendor scanning engines. The specific break-down of confirmed undetected web resources is provided below:

### Evaluated Web Resources & Detection Rates
* **[http://qac.ac.uk/](https://www.virustotal.com/gui/url/22f93ad87f521600c041b48431f4fa38f14c58fca40cd23250ba6d24ad03fabd)** — **0/92 Malicious** (Verdict: Undetected)
* **[https://qac.ac.uk/](https://www.virustotal.com/gui/url/d34de8ebcd88f4a76d8f79f13f2ae7d85f6d05a39fdb62a80d3fb676a7463477)** — **0/92 Malicious** (Verdict: Undetected)
* **[http://www.qac.ac.uk/](https://www.virustotal.com/gui/url/c624444c4c8212cdde6fdbd46289b59272e285fde10ec716a501c3a66ce25a1d)** — **0/92 Malicious** (Verdict: Undetected)
* **[https://www.qac.ac.uk/](https://www.virustotal.com/gui/url/9ed9bb697e55346634d2b1c4f6731e9a8a1d971cf98aa27020a82dab9676a020)** — **0/93 Malicious** (Verdict: Undetected)
* **[https://virtualtour.qac.ac.uk/](https://www.virustotal.com/gui/url/8ecf039a3c74ab8e19546d792dc4a0226d12a537d39d686136b390d5e5a54b94)** — **0/92 Malicious** (Verdict: Undetected)
* **[https://dbs.qac.ac.uk/](https://www.virustotal.com/gui/url/a92c6e2198d4eaf68de91a2b01bbd66cfa9134067463756975dc9aae0581767e)** — **0/96 Malicious** (Verdict: Undetected)

### Domain & Subdomain Structure
* **Domain Target 1:** **[qac.ac.uk](https://www.virustotal.com/gui/domain/qac.ac.uk)** (0/91 Vendors)
  * **[www.qac.ac.uk](https://www.virustotal.com/gui/domain/www.qac.ac.uk)** — Primary public web server.
  * **[virtualtour.qac.ac.uk](https://www.virustotal.com/gui/domain/virtualtour.qac.ac.uk)** — Public web utility/interactive application.
  * **[remote.qac.ac.uk](https://www.virustotal.com/gui/domain/remote.qac.ac.uk)** — Remote access portal.
  * **[mail.qac.ac.uk](https://www.virustotal.com/gui/domain/mail.qac.ac.uk)** — Enterprise messaging server.
  * **[dbs.qac.ac.uk](https://www.virustotal.com/gui/domain/dbs.qac.ac.uk)** — Disclosure and Barring Service or internal database portal.
  * **[db.qac.ac.uk](https://www.virustotal.com/gui/domain/db.qac.ac.uk)** — Institutional database service endpoint.

* **Domain Target 2:** **[qacollege.ac.uk](https://www.virustotal.com/gui/domain/qacollege.ac.uk)** (0/91 Vendors)
  * **[moodle.qacollege.ac.uk](https://www.virustotal.com/gui/domain/moodle.qacollege.ac.uk)** — Primary learning portal.
  * **[moodle2.qacollege.ac.uk](https://www.virustotal.com/gui/domain/moodle2.qacollege.ac.uk)** — Secondary/backup learning portal.
  * **[mail.qacollege.ac.uk](https://www.virustotal.com/gui/domain/mail.qacollege.ac.uk)** — Secondary mail system gateway.
  * **[db.qacollege.ac.uk](https://www.virustotal.com/gui/domain/db.qacollege.ac.uk)** — Institutional database service endpoint.

**Analyst Summary Conclusion:** The assets analyzed represent standard, benign academic infrastructure. No defensive perimeter blocks or active threat containment actions are required at this time. Standard security maintenance and web app patching schedules should continue as normal.

---

## Target (DOMAIN): [qac.ac.uk](https://www.virustotal.com/gui/domain/qac.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://qac.ac.uk/](https://www.virustotal.com/gui/url/22f93ad87f521600c041b48431f4fa38f14c58fca40cd23250ba6d24ad03fabd) *(Verdict: 0/92 malicious)*
  - [https://qac.ac.uk/](https://www.virustotal.com/gui/url/d34de8ebcd88f4a76d8f79f13f2ae7d85f6d05a39fdb62a80d3fb676a7463477) *(Verdict: 0/92 malicious)*
  - [https://virtualtour.qac.ac.uk/](https://www.virustotal.com/gui/url/8ecf039a3c74ab8e19546d792dc4a0226d12a537d39d686136b390d5e5a54b94) *(Verdict: 0/92 malicious)*
  - [http://www.qac.ac.uk/](https://www.virustotal.com/gui/url/c624444c4c8212cdde6fdbd46289b59272e285fde10ec716a501c3a66ce25a1d) *(Verdict: 0/92 malicious)*
  - [https://www.qac.ac.uk/](https://www.virustotal.com/gui/url/9ed9bb697e55346634d2b1c4f6731e9a8a1d971cf98aa27020a82dab9676a020) *(Verdict: 0/93 malicious)*
  - [https://dbs.qac.ac.uk/](https://www.virustotal.com/gui/url/a92c6e2198d4eaf68de91a2b01bbd66cfa9134067463756975dc9aae0581767e) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [46.17.94.72](https://www.virustotal.com/gui/ip-address/46.17.94.72) *(Date: 2024-09-18)*
- **Subdomains**:
  - [remote.qac.ac.uk](https://www.virustotal.com/gui/domain/remote.qac.ac.uk)
  - [dbs.qac.ac.uk](https://www.virustotal.com/gui/domain/dbs.qac.ac.uk)
  - [virtualtour.qac.ac.uk](https://www.virustotal.com/gui/domain/virtualtour.qac.ac.uk)
  - [qac.ac.uk](https://www.virustotal.com/gui/domain/qac.ac.uk)
  - [mail.qac.ac.uk](https://www.virustotal.com/gui/domain/mail.qac.ac.uk)
  - [db.qac.ac.uk](https://www.virustotal.com/gui/domain/db.qac.ac.uk)
  - [www.qac.ac.uk](https://www.virustotal.com/gui/domain/www.qac.ac.uk)
---
## Target (DOMAIN): [qacollege.ac.uk](https://www.virustotal.com/gui/domain/qacollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [moodle2.qacollege.ac.uk](https://www.virustotal.com/gui/domain/moodle2.qacollege.ac.uk)
  - [mail.qacollege.ac.uk](https://www.virustotal.com/gui/domain/mail.qacollege.ac.uk)
  - [db.qacollege.ac.uk](https://www.virustotal.com/gui/domain/db.qacollege.ac.uk)
  - [moodle.qacollege.ac.uk](https://www.virustotal.com/gui/domain/moodle.qacollege.ac.uk)
---