# GTI Analysis Report
Generated on: 2026-07-31 13:17:35


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/lutonsfc.ac.uk)  
**Date of Assessment:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence Analyst  
**Overall Verdict:** UNDETECTED (0/91 Vendors) | **Severity:** NONE / INFORMATIONAL

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the domain **[lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/lutonsfc.ac.uk)**, representing Luton Sixth Form College (a UK higher education institution). Analysis across 91 security vendors yielded **zero malicious detections**, giving the primary domain an overall verdict of **UNDETECTED** and an assigned severity rating of **NONE**.

The broader infrastructure analysis evaluated 15 distinct subdomains, 3 historical IP address resolutions, and 9 high-traffic or functional web resource endpoints. All associated endpoints tested negative for known malicious activity, malware delivery, or active phishing campaigns.

While no active threats or compromises were detected in the dataset, the exposure of specific infrastructure subdomains—such as project management ([jira.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/jira.lutonsfc.ac.uk)), directory services ([ldaps.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/ldaps.lutonsfc.ac.uk)), and remote connectivity gateways ([directaccess.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/directaccess.lutonsfc.ac.uk))—presents a passive attack surface expansion that requires continuous monitoring and strict access controls.

---

## II. Threat Actors and Campaigns

Based on the aggregated VirusTotal/GTI threat intelligence dataset, **no Threat Actors or active Cyber Campaigns** were identified in connection with [lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/lutonsfc.ac.uk).

### Campaign & Threat Actor Analysis
* **Identified APT Groups / Threat Actors:** None.
* **Identified Cyber Campaigns:** None.
* **Sector Risk Profile:** Although no threat actor infrastructure was observed during this analysis window, educational institutions (`.ac.uk` domains) remain high-value targets for threat groups specializing in credential harvesting, ransomware attacks, and Initial Access Brokerage (IAB). Prior exposure of directory and remote access subdomains ([ldaps.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/ldaps.lutonsfc.ac.uk), [directaccess.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/directaccess.lutonsfc.ac.uk)) makes maintaining zero-trust architecture essential to prevent prospective actor targeting.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Attack Surface & Subdomain Management:**
   * Restrict public access to administrative and internal services such as [jira.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/jira.lutonsfc.ac.uk), [ldaps.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/ldaps.lutonsfc.ac.uk), and [directaccess.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/directaccess.lutonsfc.ac.uk) behind a VPN, Web Application Firewall (WAF), or Zero Trust Network Access (ZTNA) gateway.
2. **URL Endpoint Auditing:**
   * Audit legacy and testing routes such as [http://MAR@lutonsfc.ac.uk/](https://www.virustotal.com/gui/url/0d35b6070e65d9a2f89be5bdab1b2f851beed2c3c475efa541f14a3fc0933f8e) to prevent potential abuse in URL-parser confusion or credential phishing campaigns.
3. **Continuous Infrastructure Monitoring:**
   * Monitor historical resolution IPs ([88.208.230.52](https://www.virustotal.com/gui/ip-address/88.208.230.52), [52.169.237.200](https://www.virustotal.com/gui/ip-address/52.169.237.200), and [194.82.157.43](https://www.virustotal.com/gui/ip-address/194.82.157.43)) for rogue DNS re-pointing or malicious co-hosting.

### Proactive Detection Rules (YARA)

Because no malicious files were observed, the following draft YARA rule is designed defensively to hunt for generic web shell behavior on web servers hosting academic or management portal applications (such as IIS / ASPX web environments):

```yara
rule Proactive_Webshell_Academic_Portal_Hunter {
    meta:
        description = "Detects common ASPX and PHP webshell execution artifacts on academic portal servers"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference = "Infrastructure Audit for lutonsfc.ac.uk"
    strings:
        $aspx_cmd = "ProcessStartInfo" ascii wide nocase
        $aspx_shell = "cmd.exe" ascii wide nocase
        $php_eval = "eval(base64_decode(" ascii wide nocase
        $php_sys = "system($_GET[" ascii wide nocase
        $portal_ctx = "proportal" ascii wide nocase
    condition:
        (uint16(0) == 0x5A4D or uint16(0) == 0x3F3C) and
        (($aspx_cmd and $aspx_shell) or ($php_eval or $php_sys))
}
```

### Network Watchlist Candidates

The following historical IP resolutions are flagged for network telemetry logging and monitoring (no active block required at this time due to clean vendor scores):

* [88.208.230.52](https://www.virustotal.com/gui/ip-address/88.208.230.52) (Historical Resolution: 2022-09-29)
* [52.169.237.200](https://www.virustotal.com/gui/ip-address/52.169.237.200) (Historical Resolution: 2019-11-21)
* [194.82.157.43](https://www.virustotal.com/gui/ip-address/194.82.157.43) (Historical Resolution: 2014-10-25)

---

## IV. Key Threats Identified

Threat analysis of [lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/lutonsfc.ac.uk) yielded **no Critical, High, or Medium severity file or domain threats**. The breakdown below details the findings categorized by severity.

### Critical Risk
* *None identified.*

### High Risk
* *None identified.*

### Medium Risk
* *None identified.*

### Low / Informational Risk (Exposed Attack Surface Subdomains)

The following 15 subdomains were mapped. While non-malicious, they represent accessible operational infrastructure:

| Subdomain Category | Subdomain | Analysis / Risk Notes |
| :--- | :--- | :--- |
| **Authentication & Access** | [ldaps.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/ldaps.lutonsfc.ac.uk) | LDAP over SSL service endpoint; potential brute-force target if publicly accessible. |
| **Remote Access Gateways** | [directaccess.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/directaccess.lutonsfc.ac.uk) | Microsoft DirectAccess portal; primary vector for perimeter ingress testing. |
| **Internal Management** | [jira.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/jira.lutonsfc.ac.uk) | Issue tracking software; target for CVE exploits (e.g., Atlassian vulnerabilities). |
| **Student / Parent Portals** | [proportal.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/proportal.lutonsfc.ac.uk)<br>[proportalparent.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/proportalparent.lutonsfc.ac.uk)<br>[promonitor.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.lutonsfc.ac.uk)<br>[prolog.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/prolog.lutonsfc.ac.uk) | Advanced Progress student management platforms. |
| **IT Support Portals** | [itsupport.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/itsupport.lutonsfc.ac.uk)<br>[sitesupport.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/sitesupport.lutonsfc.ac.uk)<br>[missupport.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/missupport.lutonsfc.ac.uk) | Internal IT and MIS helpdesk platforms. |
| **Enrollment & Mobile Management** | [apply.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/apply.lutonsfc.ac.uk)<br>[enterpriseenrollment.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.lutonsfc.ac.uk) | Student registration & enterprise device management endpoints. |
| **Voice & Communications** | [localsip.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/localsip.lutonsfc.ac.uk) | Internal Session Initiation Protocol (SIP) endpoint. |
| **Development / Web Services** | [site.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/site.lutonsfc.ac.uk)<br>[new.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/new.lutonsfc.ac.uk) | Staging and alternative web hostnames. |

---

## V. Undetected/Benign Observations

All 9 evaluated URLs associated with [lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/lutonsfc.ac.uk) returned completely benign scores across vendor databases.

### Evaluated Web Endpoints

1. **[https://www.lutonsfc.ac.uk/](https://www.virustotal.com/gui/url/f93d2634b4b25780e955d19415c21b61a06098de6d8cf975954a36e071a99ed4)**
   * **Verdict:** 0/92 Malicious | Primary secure HTTPS landing page.
2. **[https://lutonsfc.ac.uk/](https://www.virustotal.com/gui/url/a2ce20dd42a55e7ed28dc3083256c1db2ac11c65449bf7b0a1f57dc31e4799ce)**
   * **Verdict:** 0/93 Malicious | Apex domain HTTPS endpoint.
3. **[http://lutonsfc.ac.uk/](https://www.virustotal.com/gui/url/6618bb47b1dc55fe270e9d09eb978b89724069b774853feb996e059532e92eed)**
   * **Verdict:** 0/93 Malicious | HTTP unencrypted redirect entry point.
4. **[https://lutonsfc.ac.uk/Vacancies/](https://www.virustotal.com/gui/url/93641f0202c3f986ce92d4952ecaa1d822dbd90086d0869e1db310e710b9adbd)**
   * **Verdict:** 0/97 Malicious | Institutional recruitment page.
5. **[https://lutonsfc.ac.uk/Apply/Your-Journey-to-LSFC/](https://www.virustotal.com/gui/url/f18e4708acdaecfbe23950d39b5b64c6555aeffd0a2f87ef3cb5ac4b102ff5b5)**
   * **Verdict:** 0/92 Malicious | Student onboarding page.
6. **[https://lutonsfc.ac.uk/Apply/](https://www.virustotal.com/gui/url/f4f3976be23eab01849937e3df9b3439186842cfc1eee3c6e92cc2b4ce91b6af)**
   * **Verdict:** 0/90 Malicious | Admission portal page.
7. **[https://lutonsfc.ac.uk/Key-Information/Term-Dates/](https://www.virustotal.com/gui/url/160b055bf6d12b6823f2a4c0fed73b96767c7600b0f09ac5fac4050806b4957d)**
   * **Verdict:** 0/91 Malicious | Academic calendar informational route.
8. **[https://lutonsfc.ac.uk/Health-and-Social-Care-Level-3-Extended-Certificat/](https://www.virustotal.com/gui/url/dbd588e754b4f9f6c65615b18f4f1247662d8a742cd831d86e9efc13487a47d2)**
   * **Verdict:** 0/90 Malicious | Specific course syllabus listing.
9. **[http://MAR@lutonsfc.ac.uk/](https://www.virustotal.com/gui/url/0d35b6070e65d9a2f89be5bdab1b2f851beed2c3c475efa541f14a3fc0933f8e)**
   * **Verdict:** 0/93 Malicious | URL formatted with explicit user-info basic authentication prefix (`MAR@`). Confirmed clean, but flagged for monitoring as basic authentication syntax in URLs is commonly leveraged in phishing spoofing techniques.

### Conclusion
The target domain **[lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/lutonsfc.ac.uk)** currently poses **no direct threat** to internal systems or external visitors. Continued adherence to robust identity management and external surface reduction will ensure the domain remains secure against opportunistic threat actors.

---

## Target (DOMAIN): [lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/lutonsfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.lutonsfc.ac.uk/](https://www.virustotal.com/gui/url/f93d2634b4b25780e955d19415c21b61a06098de6d8cf975954a36e071a99ed4) *(Verdict: 0/92 malicious)*
  - [https://lutonsfc.ac.uk/](https://www.virustotal.com/gui/url/a2ce20dd42a55e7ed28dc3083256c1db2ac11c65449bf7b0a1f57dc31e4799ce) *(Verdict: 0/93 malicious)*
  - [http://lutonsfc.ac.uk/](https://www.virustotal.com/gui/url/6618bb47b1dc55fe270e9d09eb978b89724069b774853feb996e059532e92eed) *(Verdict: 0/93 malicious)*
  - [https://lutonsfc.ac.uk/Vacancies/](https://www.virustotal.com/gui/url/93641f0202c3f986ce92d4952ecaa1d822dbd90086d0869e1db310e710b9adbd) *(Verdict: 0/97 malicious)*
  - [https://lutonsfc.ac.uk/Apply/Your-Journey-to-LSFC/](https://www.virustotal.com/gui/url/f18e4708acdaecfbe23950d39b5b64c6555aeffd0a2f87ef3cb5ac4b102ff5b5) *(Verdict: 0/92 malicious)*
  - [https://lutonsfc.ac.uk/Apply/](https://www.virustotal.com/gui/url/f4f3976be23eab01849937e3df9b3439186842cfc1eee3c6e92cc2b4ce91b6af) *(Verdict: 0/90 malicious)*
  - [https://lutonsfc.ac.uk/Key-Information/Term-Dates/](https://www.virustotal.com/gui/url/160b055bf6d12b6823f2a4c0fed73b96767c7600b0f09ac5fac4050806b4957d) *(Verdict: 0/91 malicious)*
  - [https://lutonsfc.ac.uk/Health-and-Social-Care-Level-3-Extended-Certificat/](https://www.virustotal.com/gui/url/dbd588e754b4f9f6c65615b18f4f1247662d8a742cd831d86e9efc13487a47d2) *(Verdict: 0/90 malicious)*
  - [http://MAR@lutonsfc.ac.uk/](https://www.virustotal.com/gui/url/0d35b6070e65d9a2f89be5bdab1b2f851beed2c3c475efa541f14a3fc0933f8e) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [88.208.230.52](https://www.virustotal.com/gui/ip-address/88.208.230.52) *(Date: 2022-09-29)*
  - [52.169.237.200](https://www.virustotal.com/gui/ip-address/52.169.237.200) *(Date: 2019-11-21)*
  - [194.82.157.43](https://www.virustotal.com/gui/ip-address/194.82.157.43) *(Date: 2014-10-25)*
- **Subdomains**:
  - [proportalparent.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/proportalparent.lutonsfc.ac.uk)
  - [proportal.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/proportal.lutonsfc.ac.uk)
  - [site.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/site.lutonsfc.ac.uk)
  - [sitesupport.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/sitesupport.lutonsfc.ac.uk)
  - [missupport.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/missupport.lutonsfc.ac.uk)
  - [ldaps.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/ldaps.lutonsfc.ac.uk)
  - [itsupport.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/itsupport.lutonsfc.ac.uk)
  - [promonitor.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.lutonsfc.ac.uk)
  - [localsip.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/localsip.lutonsfc.ac.uk)
  - [new.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/new.lutonsfc.ac.uk)
  - [directaccess.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/directaccess.lutonsfc.ac.uk)
  - [apply.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/apply.lutonsfc.ac.uk)
  - [enterpriseenrollment.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.lutonsfc.ac.uk)
  - [jira.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/jira.lutonsfc.ac.uk)
  - [prolog.lutonsfc.ac.uk](https://www.virustotal.com/gui/domain/prolog.lutonsfc.ac.uk)
---