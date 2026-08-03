# GTI Analysis Report
Generated on: 2026-07-31 13:25:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of target domain `sirm.ac.uk`

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Entity:** [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain target [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk) leveraging VirusTotal and Google Threat Intelligence (GTI) data repositories. The domain currently presents an **UNDETECTED** security verdict with **0 out of 91** security vendors flagging the primary domain as malicious, yielding an overall assessment severity of **NONE**.

Key findings from the structural and historical infrastructure analysis reveal:
1. **Infrastructure Evolution:** The domain has undergone multiple IP resolution changes over time, shifting from legacy hosting at [198.54.115.253](https://www.virustotal.com/gui/ip-address/198.54.115.253) (Sept 2018) and [192.64.117.83](https://www.virustotal.com/gui/ip-address/192.64.117.83) (Aug 2019) to [109.70.148.31](https://www.virustotal.com/gui/ip-address/109.70.148.31) (June 2023), and most recently resolving to [91.204.209.2](https://www.virustotal.com/gui/ip-address/91.204.209.2) as of March 2025.
2. **Broad Attack Surface:** The domain maintains an extensive network of exposed subdomains, including administrative portals ([admin.sirm.ac.uk](https://www.virustotal.com/gui/domain/admin.sirm.ac.uk), [adminportal.sirm.ac.uk](https://www.virustotal.com/gui/domain/adminportal.sirm.ac.uk)), web management dashboards ([cpanel.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sirm.ac.uk), [webdisk.sirm.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sirm.ac.uk)), and learning platform infrastructure ([moodle.sirm.ac.uk](https://www.virustotal.com/gui/domain/moodle.sirm.ac.uk)).
3. **Clean Telemetry:** Associated URLs such as [https://incubation.sirm.ac.uk/](https://www.virustotal.com/gui/url/aa7f32b9cff7b7ac4752f45cab0e3020b6e5fcf75ce5b8f26239ba3b9773c368) (0/92 vendors) and [http://sirm.ac.uk/](https://www.virustotal.com/gui/url/0e9f3c962392ee3f29db0fa18b678f1898af97a1eff2bf7565bc113574bdcbb0) (0/94 vendors) exhibit zero malicious vendor flags.

Although no active malware campaigns or malicious activities were flagged directly against [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk), exposed management subdomains represent potential attack vectors for credential harvesting or initial access targeting higher education resources.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
At the present time, **no threat actor groups** (e.g., APT groups, ransomware affiliates, or credential brokers) have been explicitly linked to [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk) or its resolved IP infrastructure based on the available threat intelligence payload.

### Active Campaign Analysis
* **Direct Campaign Links:** **None Identified.** There are no active malicious campaigns currently utilizing [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk) as command-and-control (C2) infrastructure, phishing distribution points, or payload drops.
* **Contextual Risk Assessment:** Academic domains (`.ac.uk`) carrying publicly exposed administrative panels like [cpanel.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sirm.ac.uk) and webmail setups like [webmail.sirm.ac.uk](https://www.virustotal.com/gui/domain/webmail.sirm.ac.uk) are routinely targeted by threat actors (such as academic credential harvesters and access brokers). Continuous monitoring is advised to prevent prospective domain compromise or subdomain hijacking.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Restrict Public Access to Management Panels:** Implement strict access control lists (ACLs) or VPN requirements for administrative portals, specifically [cpanel.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sirm.ac.uk), [admin.sirm.ac.uk](https://www.virustotal.com/gui/domain/admin.sirm.ac.uk), [adminportal.sirm.ac.uk](https://www.virustotal.com/gui/domain/adminportal.sirm.ac.uk), and [webdisk.sirm.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sirm.ac.uk).
2. **Enforce Multi-Factor Authentication (MFA):** Mandate MFA across all student and staff login interfaces including [moodle.sirm.ac.uk](https://www.virustotal.com/gui/domain/moodle.sirm.ac.uk), [my.sirm.ac.uk](https://www.virustotal.com/gui/domain/my.sirm.ac.uk), and [webmail.sirm.ac.uk](https://www.virustotal.com/gui/domain/webmail.sirm.ac.uk).
3. **Audit Historical IP Infrastructure:** Perform security audits on systems formerly hosted at [91.204.209.2](https://www.virustotal.com/gui/ip-address/91.204.209.2), [109.70.148.31](https://www.virustotal.com/gui/ip-address/109.70.148.31), [192.64.117.83](https://www.virustotal.com/gui/ip-address/192.64.117.83), and [198.54.115.253](https://www.virustotal.com/gui/ip-address/198.54.115.253) to ensure no lingering administrative credentials or legacy assets remain exposed.

### Draft YARA Rule Syntax
The following YARA rule is drafted to proactively detect phishing kits, malicious landing pages, or unauthorized harvesting scripts referencing target subdomains and educational administrative interfaces:

```yara
rule Hunt_Academic_Phishing_Spoof_SIRM {
    meta:
        description = "Detects phishing artifacts or spoofed login pages targeting SIRM subdomains"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "sirm.ac.uk"

    strings:
        $domain = "sirm.ac.uk" ascii wide nocase
        $sub1 = "cpanel.sirm.ac.uk" ascii wide nocase
        $sub2 = "adminportal.sirm.ac.uk" ascii wide nocase
        $sub3 = "moodle.sirm.ac.uk" ascii wide nocase
        $sub4 = "webmail.sirm.ac.uk" ascii wide nocase
        
        $form_login = "type=\"password\"" ascii wide nocase
        $form_post = "method=\"POST\"" ascii wide nocase

    condition:
        $domain and 1 of ($sub*) and ($form_login or $form_post)
}
```

### Network Blocklist / Monitoring Candidates
The following network infrastructure components should be monitored within Security Information and Event Management (SIEM) systems and EDR solutions:

* **Domains & Subdomains to Monitor:**
  * [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk)
  * [adminportal.sirm.ac.uk](https://www.virustotal.com/gui/domain/adminportal.sirm.ac.uk)
  * [admin.sirm.ac.uk](https://www.virustotal.com/gui/domain/admin.sirm.ac.uk)
  * [cpanel.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sirm.ac.uk)
  * [webdisk.sirm.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sirm.ac.uk)
  * [webmail.sirm.ac.uk](https://www.virustotal.com/gui/domain/webmail.sirm.ac.uk)
  * [mail.sirm.ac.uk](https://www.virustotal.com/gui/domain/mail.sirm.ac.uk)
  * [incubation.sirm.ac.uk](https://www.virustotal.com/gui/domain/incubation.sirm.ac.uk)
  * [moodle.sirm.ac.uk](https://www.virustotal.com/gui/domain/moodle.sirm.ac.uk)
  * [my.sirm.ac.uk](https://www.virustotal.com/gui/domain/my.sirm.ac.uk)
  * [admissions.sirm.ac.uk](https://www.virustotal.com/gui/domain/admissions.sirm.ac.uk)
  * [cpcontacts.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.sirm.ac.uk)
  * [autodiscover.sirm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sirm.ac.uk)
  * [cpcalendars.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sirm.ac.uk)
  * [student.sirm.ac.uk](https://www.virustotal.com/gui/domain/student.sirm.ac.uk)

* **Associated Network Infrastructure (Current & Historical IPs):**
  * [91.204.209.2](https://www.virustotal.com/gui/ip-address/91.204.209.2) *(Active Resolution - 2025-03-02)*
  * [109.70.148.31](https://www.virustotal.com/gui/ip-address/109.70.148.31) *(Historical Resolution - 2023-06-15)*
  * [192.64.117.83](https://www.virustotal.com/gui/ip-address/192.64.117.83) *(Historical Resolution - 2019-08-23)*
  * [198.54.115.253](https://www.virustotal.com/gui/ip-address/198.54.115.253) *(Historical Resolution - 2018-09-17)*

* **Monitored Endpoint URLs:**
  * [https://incubation.sirm.ac.uk/](https://www.virustotal.com/gui/url/aa7f32b9cff7b7ac4752f45cab0e3020b6e5fcf75ce5b8f26239ba3b9773c368)
  * [http://sirm.ac.uk/](https://www.virustotal.com/gui/url/0e9f3c962392ee3f29db0fa18b678f1898af97a1eff2bf7565bc113574bdcbb0)

---

## IV. Key Threats Identified

### Critical / High Severity Malicious Files
* **No Critical or High Severity Files Identified:** Zero malicious binaries or file payloads directly associated with [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk) were present in the intelligence dataset.

### Medium Severity Threats: Surface Exposure & Configuration Risks
While no active malicious code was detected, operational risk remains present due to exposed high-value infrastructure interfaces:

1. **Administrative Portal Exposure:**
   * **Targets:** [cpanel.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sirm.ac.uk), [admin.sirm.ac.uk](https://www.virustotal.com/gui/domain/admin.sirm.ac.uk), and [adminportal.sirm.ac.uk](https://www.virustotal.com/gui/domain/adminportal.sirm.ac.uk).
   * **Risk Level:** **Medium**
   * **Impact:** Public exposure of cPanel and administration portals enables brute-force attacks, credential stuffing, and vulnerability exploitation targeting server management protocols.

2. **WebDisk and File Sharing Exposure:**
   * **Targets:** [webdisk.sirm.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sirm.ac.uk).
   * **Risk Level:** **Medium**
   * **Impact:** Exposing WebDisk protocols creates a potential risk for unauthenticated file indexing or direct directory listing vulnerabilities if WebDAV configurations are misconfigured.

### Low Severity Threats: External Information Disclosure
1. **Automated Services Discovery:**
   * **Targets:** [autodiscover.sirm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sirm.ac.uk), [cpcalendars.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sirm.ac.uk), and [cpcontacts.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.sirm.ac.uk).
   * **Risk Level:** **Low**
   * **Impact:** Standard cPanel automatic mail discovery services reveal administrative naming conventions and internal software stack details to external reconnaissance scans.

---

## V. Undetected/Benign Observations

### Evaluation of Undetected Domain & URLs
The core primary domain [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk) maintains a clean record (0/91 vendor detections). Associated web endpoints monitored by scanners show similar non-malicious status:
* [https://incubation.sirm.ac.uk/](https://www.virustotal.com/gui/url/aa7f32b9cff7b7ac4752f45cab0e3020b6e5fcf75ce5b8f26239ba3b9773c368) returned **0/92 vendor detections** (UNDETECTED).
* [http://sirm.ac.uk/](https://www.virustotal.com/gui/url/0e9f3c962392ee3f29db0fa18b678f1898af97a1eff2bf7565bc113574bdcbb0) returned **0/94 vendor detections** (UNDETECTED).

### Operational Function of Identified Subdomains
Analysis of the subdomain architecture indicates standard academic and operational functions:
* **Learning & Student Services:** [moodle.sirm.ac.uk](https://www.virustotal.com/gui/domain/moodle.sirm.ac.uk), [student.sirm.ac.uk](https://www.virustotal.com/gui/domain/student.sirm.ac.uk), [my.sirm.ac.uk](https://www.virustotal.com/gui/domain/my.sirm.ac.uk), and [admissions.sirm.ac.uk](https://www.virustotal.com/gui/domain/admissions.sirm.ac.uk) represent standard educational infrastructure providing student portal services and LMS hosting.
* **Incubation Infrastructure:** [incubation.sirm.ac.uk](https://www.virustotal.com/gui/domain/incubation.sirm.ac.uk) serves business incubation or academic project initiatives.
* **Mail Infrastructure:** [mail.sirm.ac.uk](https://www.virustotal.com/gui/domain/mail.sirm.ac.uk) and [webmail.sirm.ac.uk](https://www.virustotal.com/gui/domain/webmail.sirm.ac.uk) support legitimate educational email services.

**Conclusion:** The target [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk) exhibits a benign posture with no malicious indicators observed in current telemetry. Adherence to the recommended attack surface reduction strategies will maintain this security posture against evolving threat vectors.

---

## Target (DOMAIN): [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://incubation.sirm.ac.uk/](https://www.virustotal.com/gui/url/aa7f32b9cff7b7ac4752f45cab0e3020b6e5fcf75ce5b8f26239ba3b9773c368) *(Verdict: 0/92 malicious)*
  - [http://sirm.ac.uk/](https://www.virustotal.com/gui/url/0e9f3c962392ee3f29db0fa18b678f1898af97a1eff2bf7565bc113574bdcbb0) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [91.204.209.2](https://www.virustotal.com/gui/ip-address/91.204.209.2) *(Date: 2025-03-02)*
  - [109.70.148.31](https://www.virustotal.com/gui/ip-address/109.70.148.31) *(Date: 2023-06-15)*
  - [192.64.117.83](https://www.virustotal.com/gui/ip-address/192.64.117.83) *(Date: 2019-08-23)*
  - [198.54.115.253](https://www.virustotal.com/gui/ip-address/198.54.115.253) *(Date: 2018-09-17)*
- **Subdomains**:
  - [adminportal.sirm.ac.uk](https://www.virustotal.com/gui/domain/adminportal.sirm.ac.uk)
  - [admin.sirm.ac.uk](https://www.virustotal.com/gui/domain/admin.sirm.ac.uk)
  - [incubation.sirm.ac.uk](https://www.virustotal.com/gui/domain/incubation.sirm.ac.uk)
  - [sirm.ac.uk](https://www.virustotal.com/gui/domain/sirm.ac.uk)
  - [moodle.sirm.ac.uk](https://www.virustotal.com/gui/domain/moodle.sirm.ac.uk)
  - [my.sirm.ac.uk](https://www.virustotal.com/gui/domain/my.sirm.ac.uk)
  - [admissions.sirm.ac.uk](https://www.virustotal.com/gui/domain/admissions.sirm.ac.uk)
  - [cpanel.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sirm.ac.uk)
  - [mail.sirm.ac.uk](https://www.virustotal.com/gui/domain/mail.sirm.ac.uk)
  - [webmail.sirm.ac.uk](https://www.virustotal.com/gui/domain/webmail.sirm.ac.uk)
  - [cpcontacts.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.sirm.ac.uk)
  - [autodiscover.sirm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sirm.ac.uk)
  - [cpcalendars.sirm.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sirm.ac.uk)
  - [webdisk.sirm.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sirm.ac.uk)
  - [student.sirm.ac.uk](https://www.virustotal.com/gui/domain/student.sirm.ac.uk)
---