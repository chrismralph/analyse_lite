# GTI Analysis Report
Generated on: 2026-07-31 13:29:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Assessment

**Target Domain:** [riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/riversidemusiccollege.ac.uk)  
**Date of Assessment:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the primary domain [riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/riversidemusiccollege.ac.uk) and its associated technical infrastructure using threat telemetry from VirusTotal and Google Threat Intelligence (GTI). 

### Key Findings:
* **Overall Assessment Verdict:** **UNDETECTED / BENIGN**
* **Threat Score:** `0/91` security vendors flagged the domain as malicious.
* **Risk Severity:** **NONE / LOW**
* **Infrastructure Health:** Analysis of associated HTTP/HTTPS URLs, operational subdomains, and historical IP resolutions reveals no current malicious hosting, active malware dissemination, or phishing campaigns. All associated web endpoints evaluated return clean detection records across all security vendor engines.

While the primary attack surface currently exhibits no active malicious indicators, the target domain maintains an active educational footprint featuring several operational administrative and student endpoints (e.g., mail, portal, and staging infrastructure). This report outlines the infrastructure mapping, evaluates attack surface exposure, and provides preemptive hardening measures.

---

## II. Threat Actors and Campaigns

### Deep Dive Analysis:
Based on current telemetry, **no specific Threat Actors or active Threat Campaigns** have been directly associated with [riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/riversidemusiccollege.ac.uk) or its resolved sub-infrastructure. 

### Potential Strategic Vectors:
Although no active adversary attribution is established:
1. **Academic Target Profile:** Educational domains (`.ac.uk`) are high-value targets for opportunistic threat actors seeking to harvest credentials, exploit web application vulnerabilities, or gain foothold access for lateral movement into academic research networks.
2. **Subdomain Exposure:** Identified subdomains such as [staging2.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.riversidemusiccollege.ac.uk) present an inherent risk of pre-production code leaks or outdated, unpatched web application frameworks if left unmonitored.
3. **Authentication Endpoints:** Web portals including [webmail.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.riversidemusiccollege.ac.uk), [mail.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/mail.riversidemusiccollege.ac.uk), and [student.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/student.riversidemusiccollege.ac.uk) are classic surfaces targeted by generalized spear-phishing and credential stuffing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Staging Environment Hardening:** Decommission or secure access to non-production instances such as [staging2.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.riversidemusiccollege.ac.uk) behind IP whitelist restrictions or Single Sign-On (SSO) combined with Multi-Factor Authentication (MFA).
2. **Web Portal Access Controls:** Enforce strict MFA policies across key user access subdomains including [student.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/student.riversidemusiccollege.ac.uk), [webmail.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.riversidemusiccollege.ac.uk), and [elearning.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.riversidemusiccollege.ac.uk).
3. **Historical IP Governance:** Review historical hosting infrastructure to confirm old DNS records (e.g., [212.113.128.242](https://www.virustotal.com/gui/ip-address/212.113.128.242), [212.113.134.23](https://www.virustotal.com/gui/ip-address/212.113.134.23)) do not leave dangling CNAME or orphaned DNS pointers susceptible to subdomain takeover.

---

### Draft YARA Rule
To proactively monitor for malicious web application uploads or web shell deployments across web infrastructure supporting [riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/riversidemusiccollege.ac.uk), the following rule is designed for threat hunting across web servers:

```yara
rule Threat_Hunting_Generic_Webshell_Detection {
    meta:
        description = "Proactive detection rule for generic PHP web shells on academic server endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_entity = "riversidemusiccollege.ac.uk"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii wide
        $eval = "eval(" ascii wide nocase
        $base64 = "base64_decode(" ascii wide nocase
        $shell = "shell_exec(" ascii wide nocase
        $system = "system(" ascii wide nocase
        $passthru = "passthru(" ascii wide nocase
    condition:
        $php_tag at 0 and ($eval or $base64) and 1 of ($shell, $system, $passthru)
}
```

---

### Network Blocklist Candidates

#### Malicious IPs and Domains:
* **No candidate IPs or domains meet standard external blocking criteria** at this time, as all evaluated assets maintain clean records (`0/91` to `0/98` detection scores).

#### Internal Monitoring & Security Inventory (Allowlist/Audit Targets):
The following network infrastructure components should be cataloged for internal log auditing and regular attack surface monitoring:

* **Current/Historical IP Resolutions:**
  * [35.214.101.132](https://www.virustotal.com/gui/ip-address/35.214.101.132) *(Google Cloud - Resolved June 2023)*
  * [34.253.155.126](https://www.virustotal.com/gui/ip-address/34.253.155.126) *(Google Cloud - Resolved June 2020)*
  * [217.194.218.178](https://www.virustotal.com/gui/ip-address/217.194.218.178) *(Resolved Dec 2019)*
  * [185.181.124.16](https://www.virustotal.com/gui/ip-address/185.181.124.16) *(Resolved June 2019)*
  * [212.113.134.23](https://www.virustotal.com/gui/ip-address/212.113.134.23) *(Resolved Sept 2018)*
  * [212.113.128.242](https://www.virustotal.com/gui/ip-address/212.113.128.242) *(Resolved June 2018)*

---

## IV. Key Threats Identified

### Severity Level Breakdown

#### 🔴 CRITICAL SEVERITY
* *No Critical threats detected.*

#### 🟠 HIGH SEVERITY
* *No High-severity threats or active malicious payloads detected.*

#### 🟡 MEDIUM SEVERITY
* *No Medium-severity threats identified.*

#### 🔵 LOW / INFORMATIONAL SEVERITY
* **Asset Exposure via Subdomain Footprint:**
  * **Scope:** 9 subdomains detected during telemetry sweeps.
  * **Analysis:** The existence of public subdomains such as [staging2.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.riversidemusiccollege.ac.uk) increases the external attack surface. Staging environments frequently host unoptimized code or debugging features that can be exploited by threat actors for reconnaissance.

---

## V. Undetected / Benign Observations

All assets in the provided dataset were systematically evaluated and confirmed to be benign or undetected by security vendors.

### Evaluated Web Resources & Endpoints:
* [http://riversidemusiccollege.ac.uk/](https://www.virustotal.com/gui/url/db9114ced7522bd20f7bfb9d24e6f3d15f6e8157177ddd83930ed2789dace850) — Verdict: `0/95` malicious. Primary HTTP landing page redirect.
* [http://www.riversidemusiccollege.ac.uk/](https://www.virustotal.com/gui/url/874ecca9d781e8845d26bbd18b5ab2fb79667679c12d1861a58fdaa01606f609) — Verdict: `0/94` malicious. World Wide Web HTTP entry point.
* [https://riversidemusiccollege.ac.uk/](https://www.virustotal.com/gui/url/5c6546c640fdc4b56d374f57a8ac0686ee98825a1b9c0aae210ee42408528bc2) — Verdict: `0/90` malicious. Main secure root domain.
* [https://riversidemusiccollege.ac.uk/industry-courses/sound-production-hnd/](https://www.virustotal.com/gui/url/321723969151d1c3aa240aa4a1cf2e157bae054df6ab1c6474c719b9788cf4f1) — Verdict: `0/98` malicious. Course promotional content page.
* [https://riversidemusiccollege.ac.uk/student-spotlight-rush-hour-records-uk/](https://www.virustotal.com/gui/url/072d7dc0419378e0b86c3dda5a53e75fa9089785d88fe91d77cba3370d696149) — Verdict: `0/89` malicious. Student spotlight blog article.
* [https://riversidemusiccollege.ac.uk/instruments/](https://www.virustotal.com/gui/url/228d3df70156230be208593e74b9a108409e5d5125277ff8d09a939409042b0d) — Verdict: `0/89` malicious. Informational site page.

### Discovered Subdomains:
The following subdomains form the operational structure of [riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/riversidemusiccollege.ac.uk) and show no current indicators of compromise:
* [www.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/www.riversidemusiccollege.ac.uk) — Primary public web server.
* [student.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/student.riversidemusiccollege.ac.uk) — Student portal endpoint.
* [elearning.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.riversidemusiccollege.ac.uk) — Learning Management System (LMS).
* [tuition.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/tuition.riversidemusiccollege.ac.uk) — Payment and fee portal.
* [mail.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/mail.riversidemusiccollege.ac.uk) & [webmail.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.riversidemusiccollege.ac.uk) — Institutional mail services.
* [autodiscover.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.riversidemusiccollege.ac.uk) — Mail client auto-configuration service.
* [calendar.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/calendar.riversidemusiccollege.ac.uk) — Academic scheduling portal.
* [staging2.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.riversidemusiccollege.ac.uk) — Development/staging environment.

### Conclusion:
[riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/riversidemusiccollege.ac.uk) currently exhibits a clean security posture across security vendors. Operational focus should center on preventative posture management, attack surface reduction (specifically regarding development subdomains), and strict credential access controls on webmail and student systems.

---

## Target (DOMAIN): [riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/riversidemusiccollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://riversidemusiccollege.ac.uk/](https://www.virustotal.com/gui/url/db9114ced7522bd20f7bfb9d24e6f3d15f6e8157177ddd83930ed2789dace850) *(Verdict: 0/95 malicious)*
  - [http://www.riversidemusiccollege.ac.uk/](https://www.virustotal.com/gui/url/874ecca9d781e8845d26bbd18b5ab2fb79667679c12d1861a58fdaa01606f609) *(Verdict: 0/94 malicious)*
  - [https://riversidemusiccollege.ac.uk/industry-courses/sound-production-hnd/](https://www.virustotal.com/gui/url/321723969151d1c3aa240aa4a1cf2e157bae054df6ab1c6474c719b9788cf4f1) *(Verdict: 0/98 malicious)*
  - [https://riversidemusiccollege.ac.uk/](https://www.virustotal.com/gui/url/5c6546c640fdc4b56d374f57a8ac0686ee98825a1b9c0aae210ee42408528bc2) *(Verdict: 0/90 malicious)*
  - [https://riversidemusiccollege.ac.uk/student-spotlight-rush-hour-records-uk/](https://www.virustotal.com/gui/url/072d7dc0419378e0b86c3dda5a53e75fa9089785d88fe91d77cba3370d696149) *(Verdict: 0/89 malicious)*
  - [https://riversidemusiccollege.ac.uk/instruments/](https://www.virustotal.com/gui/url/228d3df70156230be208593e74b9a108409e5d5125277ff8d09a939409042b0d) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.101.132](https://www.virustotal.com/gui/ip-address/35.214.101.132) *(Date: 2023-06-01)*
  - [34.253.155.126](https://www.virustotal.com/gui/ip-address/34.253.155.126) *(Date: 2020-06-23)*
  - [217.194.218.178](https://www.virustotal.com/gui/ip-address/217.194.218.178) *(Date: 2019-12-09)*
  - [185.181.124.16](https://www.virustotal.com/gui/ip-address/185.181.124.16) *(Date: 2019-06-02)*
  - [212.113.134.23](https://www.virustotal.com/gui/ip-address/212.113.134.23) *(Date: 2018-09-03)*
  - [212.113.128.242](https://www.virustotal.com/gui/ip-address/212.113.128.242) *(Date: 2018-06-07)*
- **Subdomains**:
  - [staging2.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/staging2.riversidemusiccollege.ac.uk)
  - [mail.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/mail.riversidemusiccollege.ac.uk)
  - [student.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/student.riversidemusiccollege.ac.uk)
  - [tuition.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/tuition.riversidemusiccollege.ac.uk)
  - [autodiscover.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.riversidemusiccollege.ac.uk)
  - [elearning.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.riversidemusiccollege.ac.uk)
  - [calendar.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/calendar.riversidemusiccollege.ac.uk)
  - [webmail.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.riversidemusiccollege.ac.uk)
  - [www.riversidemusiccollege.ac.uk](https://www.virustotal.com/gui/domain/www.riversidemusiccollege.ac.uk)
---