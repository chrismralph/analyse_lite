# GTI Analysis Report
Generated on: 2026-07-31 13:00:55


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure & Domain Threat Evaluation

**Date of Analysis:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Source Telemetry:** VirusTotal / Global Threat Intelligence (GTI) Aggregated Data  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across four primary domain assets associated with UK educational infrastructure: **[covcollege.ac.uk](https://www.virustotal.com/gui/domain/covcollege.ac.uk)**, **[coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/coventrycollege.ac.uk)**, **[henley-cov.ac.uk](https://www.virustotal.com/gui/domain/henley-cov.ac.uk)**, and **[tilehill.ac.uk](https://www.virustotal.com/gui/domain/tilehill.ac.uk)**. 

Based on multi-vendor security engine telemetry (0/91 to 0/97 security vendor detections across all evaluated domains and URLs), the overall assessment verdict for the entire domain cluster is **UNDETECTED** with a **NONE** threat severity classification. No active malicious payloads, host-based malware infections, command-and-control (C2) communication loops, or blacklisted domain indicators were identified within the target dataset.

Despite the absence of active malicious indicators, intelligence analysis of the underlying infrastructure reveals several administrative, authentication, and testing subdomains that expand the organization’s attack surface. Notable exposures include identity management portals (**[adfs.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/adfs.coventrycollege.ac.uk)**, **[adfs.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/adfs.henley-cov.ac.uk)**, **[shibboleth.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.coventrycollege.ac.uk)**), directory synchronization servers (**[cccdirsync.covcollege.ac.uk](https://www.virustotal.com/gui/domain/cccdirsync.covcollege.ac.uk)**), legacy learning platforms (**[oldmoodle.covcollege.ac.uk](https://www.virustotal.com/gui/domain/oldmoodle.covcollege.ac.uk)**), and an active phishing assessment endpoint (**[gophish.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/gophish.coventrycollege.ac.uk)**). Strategic recommendations focus on attack surface reduction, access control enforcement, and routine monitoring.

---

## II. Threat Actors and Campaigns

Currently, **no explicit Threat Actor groups or targeted Advanced Persistent Threat (APT) campaigns** have been directly correlated with the evaluated infrastructure in the provided dataset. 

### Strategic Risk Assessment & Exposure Profile
While no active attribution to threat groups (e.g., APT29, TA505, or ransomware syndicates) is linked to these domains, academic institutions remain high-priority targets for credential harvesting, social engineering, and initial access brokerage.

1. **Phishing Framework Infrastructure:** The subdomains **[gophish.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/gophish.coventrycollege.ac.uk)** and associated URL **[https://gophish.coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/c334b3b30b9d55a329aaad1c628e8af6d820a6ec2ae3a43f26f8ce4865de486a)** indicate the deployment of GoPhish, an open-source phishing framework. If this instance is utilized internally for Red Team or security awareness training, it must be restricted to prevent unauthorized external access or potential misuse by threat actors seeking to hijack institutional branding for credential harvesting.
2. **Identity & Directory Targets:** Enterprise Single Sign-On (SSO) endpoints such as **[adfs.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/adfs.coventrycollege.ac.uk)**, **[adfs.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/adfs.henley-cov.ac.uk)**, and directory services like **[cccdirsync.covcollege.ac.uk](https://www.virustotal.com/gui/domain/cccdirsync.covcollege.ac.uk)** represent high-value targets for password spraying and authentication bypass campaigns.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Secure Administrative & Identity Endpoints:** Implement strict Network Access Control Lists (NACLs) or IP whitelisting on public-facing authentication services (**[adfs.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/adfs.coventrycollege.ac.uk)**, **[adfs.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/adfs.henley-cov.ac.uk)**, **[cccdirsync.covcollege.ac.uk](https://www.virustotal.com/gui/domain/cccdirsync.covcollege.ac.uk)**).
2. **Decommission/Isolate Legacy Services:** Retire or enforce VPN-only access for legacy endpoints such as **[oldmoodle.covcollege.ac.uk](https://www.virustotal.com/gui/domain/oldmoodle.covcollege.ac.uk)** and staging portals like **[moodletest.covcollege.ac.uk](https://www.virustotal.com/gui/domain/moodletest.covcollege.ac.uk)**.
3. **Restrict Phishing Simulation Servers:** Ensure that **[gophish.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/gophish.coventrycollege.ac.uk)** admin interfaces are bound to internal management subnets and not exposed publicly to prevent unauthorized campaign orchestration.
4. **Implement Multi-Factor Authentication (MFA):** Enforce phishing-resistant MFA across all SSO and webmail endpoints including **[mail.covcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.covcollege.ac.uk)** and **[mail.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/mail.henley-cov.ac.uk)**.

### YARA Detection Rule Syntax
The following YARA rule is drafted to identify unauthorized or exposed GoPhish administrative pages and generic credential harvesting templates targeting institutional infrastructure.

```yara
rule Suspicious_GoPhish_Admin_Exposure {
    meta:
        description = "Detects exposed GoPhish admin framework instances or credential harvesting indicators"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $gophish_admin1 = "gophish" ascii wide lower
        $gophish_admin2 = "gophish-csrf" ascii wide
        $gophish_admin3 = "gophish_template" ascii wide
        $academic_sso1   = "adfs/ls" ascii wide lower
        $academic_sso2   = "shibboleth" ascii wide lower
    condition:
        uint32(0) == 0x47455420 or uint32(0) == 0x504F5354 // GET or POST HTTP methods
        or 2 of ($gophish_admin*)
        or (1 of ($gophish_admin*) and 1 of ($academic_sso*))
}
```

### Network Monitoring Candidates
While no IPs are currently confirmed malicious, the following resolved IP infrastructure should be continuously monitored in SIEM/NTA platforms:

* **[162.159.136.54](https://www.virustotal.com/gui/ip-address/162.159.136.54)** (Associated with **[coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/coventrycollege.ac.uk)**)
* **[162.159.137.54](https://www.virustotal.com/gui/ip-address/162.159.137.54)** (Associated with **[coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/coventrycollege.ac.uk)**)
* **[178.128.38.49](https://www.virustotal.com/gui/ip-address/178.128.38.49)** (Associated with **[coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/coventrycollege.ac.uk)**)
* **[194.83.3.50](https://www.virustotal.com/gui/ip-address/194.83.3.50)** (Associated with **[covcollege.ac.uk](https://www.virustotal.com/gui/domain/covcollege.ac.uk)**)
* **[194.83.3.36](https://www.virustotal.com/gui/ip-address/194.83.3.36)** (Associated with **[covcollege.ac.uk](https://www.virustotal.com/gui/domain/covcollege.ac.uk)**)

---

## IV. Key Threats Identified

The dataset was analyzed for malicious software binaries, execution behavior, and domain blacklisting. The results are categorized below by severity level:

### 🔴 Critical Severity Threats
* **File Hashes:** None identified in dataset.
* **Malicious Infrastructure:** None identified.
* **Analysis:** No high-impact ransomware, remote access trojans (RATs), or active exploits were detected across the target network spaces.

### 🟠 High Severity Threats
* **File Hashes:** None identified in dataset.
* **Analysis:** Zero security vendors flagged any of the submitted URLs or domains as malicious.

### 🟡 Medium Severity Threats
* **Exposure Risk - Phishing Framework Exposure:** 
  * Target: **[gophish.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/gophish.coventrycollege.ac.uk)** / **[https://gophish.coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/c334b3b30b9d55a329aaad1c628e8af6d820a6ec2ae3a43f26f8ce4865de486a)**
  * Assessment: The domain hosts GoPhish telemetry. Although clean (0/97 vendor detections), public exposure of phishing simulation tools presents an potential attack vector if unpatched or misconfigured.

### 🔵 Low / Informational Severity Exposure
* **Legacy Systems Exposure:** 
  * Target: **[oldmoodle.covcollege.ac.uk](https://www.virustotal.com/gui/domain/oldmoodle.covcollege.ac.uk)**
  * Assessment: Outdated Learning Management Systems (LMS) often contain unpatched web vulnerabilities (e.g., SQLi, XSS, RCE) that can serve as an initial entry point.
* **Authentication Infrastructure Exposure:** 
  * Targets: **[adfs.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/adfs.coventrycollege.ac.uk)**, **[adfs.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/adfs.henley-cov.ac.uk)**, **[shibboleth.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.coventrycollege.ac.uk)**, **[cccdirsync.covcollege.ac.uk](https://www.virustotal.com/gui/domain/cccdirsync.covcollege.ac.uk)**
  * Assessment: Publicly discoverable SSO and directory sync services increase susceptibility to targeted brute-force and password-spraying campaigns.

---

## V. Undetected/Benign Observations

All reviewed domains, subdomains, and associated URLs show clean security records across all vendor scans. Below is a breakdown of the functional infrastructure observed:

### 1. Domain Target: [covcollege.ac.uk](https://www.virustotal.com/gui/domain/covcollege.ac.uk)
* **Verdict:** 0/91 Security Vendors Flagged (UNDETECTED, Severity: NONE)
* **Contacted URLs:**
  * **[http://covcollege.ac.uk/](https://www.virustotal.com/gui/url/da4accef9e356f8e44203f6cfe62f398f91f2fabaeff5569d061928198fa9682)** (0/93 malicious)
  * **[https://covcollege.ac.uk/](https://www.virustotal.com/gui/url/ca2018af639e455f06d8cdd99f7b02d7fba5f028732992682808f9861b9532dc)** (0/93 malicious)
* **Historical IP Resolutions:** **[194.83.3.50](https://www.virustotal.com/gui/ip-address/194.83.3.50)**, **[194.83.3.36](https://www.virustotal.com/gui/ip-address/194.83.3.36)** (UK Academic JANET Network space)
* **Subdomain Map:**
  * Internal/Operational: **[intranet.covcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.covcollege.ac.uk)**, **[lsf.covcollege.ac.uk](https://www.virustotal.com/gui/domain/lsf.covcollege.ac.uk)**, **[cccdirsync.covcollege.ac.uk](https://www.virustotal.com/gui/domain/cccdirsync.covcollege.ac.uk)**
  * Gateways & Mail: **[gw.covcollege.ac.uk](https://www.virustotal.com/gui/domain/gw.covcollege.ac.uk)**, **[gateway.covcollege.ac.uk](https://www.virustotal.com/gui/domain/gateway.covcollege.ac.uk)**, **[mail.covcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.covcollege.ac.uk)**, **[autodiscover.covcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.covcollege.ac.uk)**
  * Portals & LMS: **[payments.covcollege.ac.uk](https://www.virustotal.com/gui/domain/payments.covcollege.ac.uk)**, **[feedback.covcollege.ac.uk](https://www.virustotal.com/gui/domain/feedback.covcollege.ac.uk)**, **[oldmoodle.covcollege.ac.uk](https://www.virustotal.com/gui/domain/oldmoodle.covcollege.ac.uk)**, **[moodletest.covcollege.ac.uk](https://www.virustotal.com/gui/domain/moodletest.covcollege.ac.uk)**
  * Institutional Hosts: **[nymphs.covcollege.ac.uk](https://www.virustotal.com/gui/domain/nymphs.covcollege.ac.uk)**, **[rhea.covcollege.ac.uk](https://www.virustotal.com/gui/domain/rhea.covcollege.ac.uk)**, **[external.covcollege.ac.uk](https://www.virustotal.com/gui/domain/external.covcollege.ac.uk)**, **[www2.covcollege.ac.uk](https://www.virustotal.com/gui/domain/www2.covcollege.ac.uk)**

### 2. Domain Target: [coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/coventrycollege.ac.uk)
* **Verdict:** 0/91 Security Vendors Flagged (UNDETECTED, Severity: NONE)
* **Contacted URLs:**
  * **[https://www.coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/846a50a106ae3081d7bee82effe13b92b9ebdc37344a7a747bfbe7c9432399ba)** (0/92 malicious)
  * **[http://www.coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/8513af2ffc967932711ccbcb9bb35dc5c64a667aba1f7d7ac68a4fd09ac81563)** (0/93 malicious)
  * **[https://coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/6fb64c80ed82cf7cafa4a43fa4906e1eb08e0b416b3d5d1eb2b85ef18eacc955)** (0/93 malicious)
  * **[http://coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/7a02fc84325e9fa1eb8a6da4f1f154b686ca4a5838f582de1dabc50be4e54ba2)** (0/93 malicious)
  * **[https://gophish.coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/c334b3b30b9d55a329aaad1c628e8af6d820a6ec2ae3a43f26f8ce4865de486a)** (0/97 malicious)
  * **[http://moodle.coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/5923e8c041fbd3e52dc8a3e0adea14d8165cd5cf74334879dd019c27c4b31c47)** (0/97 malicious)
* **IP Resolutions:** **[162.159.136.54](https://www.virustotal.com/gui/ip-address/162.159.136.54)**, **[162.159.137.54](https://www.virustotal.com/gui/ip-address/162.159.137.54)**, **[178.128.38.49](https://www.virustotal.com/gui/ip-address/178.128.38.49)**
* **Subdomain Map:**
  * Authentication/SSO: **[adfs.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/adfs.coventrycollege.ac.uk)**, **[shibboleth.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.coventrycollege.ac.uk)**
  * Business & Educational Portals: **[crm.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/crm.coventrycollege.ac.uk)**, **[elearning.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.coventrycollege.ac.uk)**, **[proportal.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/proportal.coventrycollege.ac.uk)**, **[openevents.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/openevents.coventrycollege.ac.uk)**, **[enterpriseenrollment.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.coventrycollege.ac.uk)**
  * System Infrastructure: **[coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/coventrycollege.ac.uk)**, **[localhost.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/localhost.coventrycollege.ac.uk)**, **[sip.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/sip.coventrycollege.ac.uk)**, **[autodiscover.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.coventrycollege.ac.uk)**, **[webconfig.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/webconfig.coventrycollege.ac.uk)**, **[ccprosolution.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/ccprosolution.coventrycollege.ac.uk)**, **[lsf.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/lsf.coventrycollege.ac.uk)**

### 3. Domain Target: [henley-cov.ac.uk](https://www.virustotal.com/gui/domain/henley-cov.ac.uk)
* **Verdict:** 0/91 Security Vendors Flagged (UNDETECTED, Severity: NONE)
* **Subdomain Map:**
  * **[adfs.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/adfs.henley-cov.ac.uk)**, **[bruce.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/bruce.henley-cov.ac.uk)**, **[edns01.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/edns01.henley-cov.ac.uk)**, **[edns02.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/edns02.henley-cov.ac.uk)**, **[icritical.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/icritical.henley-cov.ac.uk)**, **[mail.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/mail.henley-cov.ac.uk)**, **[mccall.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/mccall.henley-cov.ac.uk)**, **[moodle.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/moodle.henley-cov.ac.uk)**, **[proportal.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/proportal.henley-cov.ac.uk)**, **[www.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/www.henley-cov.ac.uk)**

### 4. Domain Target: [tilehill.ac.uk](https://www.virustotal.com/gui/domain/tilehill.ac.uk)
* **Verdict:** 0/91 Security Vendors Flagged (UNDETECTED, Severity: NONE)
* **Assessment:** Apex domain evaluated with zero malicious infrastructure associations recorded.

---

## Target (DOMAIN): [covcollege.ac.uk](https://www.virustotal.com/gui/domain/covcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://covcollege.ac.uk/](https://www.virustotal.com/gui/url/da4accef9e356f8e44203f6cfe62f398f91f2fabaeff5569d061928198fa9682) *(Verdict: 0/93 malicious)*
  - [https://covcollege.ac.uk/](https://www.virustotal.com/gui/url/ca2018af639e455f06d8cdd99f7b02d7fba5f028732992682808f9861b9532dc) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.3.50](https://www.virustotal.com/gui/ip-address/194.83.3.50) *(Date: 2019-10-26)*
  - [194.83.3.36](https://www.virustotal.com/gui/ip-address/194.83.3.36) *(Date: 2015-03-14)*
- **Subdomains**:
  - [intranet.covcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.covcollege.ac.uk)
  - [lsf.covcollege.ac.uk](https://www.virustotal.com/gui/domain/lsf.covcollege.ac.uk)
  - [nymphs.covcollege.ac.uk](https://www.virustotal.com/gui/domain/nymphs.covcollege.ac.uk)
  - [autodiscover.covcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.covcollege.ac.uk)
  - [payments.covcollege.ac.uk](https://www.virustotal.com/gui/domain/payments.covcollege.ac.uk)
  - [cccdirsync.covcollege.ac.uk](https://www.virustotal.com/gui/domain/cccdirsync.covcollege.ac.uk)
  - [gw.covcollege.ac.uk](https://www.virustotal.com/gui/domain/gw.covcollege.ac.uk)
  - [rhea.covcollege.ac.uk](https://www.virustotal.com/gui/domain/rhea.covcollege.ac.uk)
  - [oldmoodle.covcollege.ac.uk](https://www.virustotal.com/gui/domain/oldmoodle.covcollege.ac.uk)
  - [feedback.covcollege.ac.uk](https://www.virustotal.com/gui/domain/feedback.covcollege.ac.uk)
  - [moodletest.covcollege.ac.uk](https://www.virustotal.com/gui/domain/moodletest.covcollege.ac.uk)
  - [gateway.covcollege.ac.uk](https://www.virustotal.com/gui/domain/gateway.covcollege.ac.uk)
  - [external.covcollege.ac.uk](https://www.virustotal.com/gui/domain/external.covcollege.ac.uk)
  - [mail.covcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.covcollege.ac.uk)
  - [www2.covcollege.ac.uk](https://www.virustotal.com/gui/domain/www2.covcollege.ac.uk)
---
## Target (DOMAIN): [coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/coventrycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/846a50a106ae3081d7bee82effe13b92b9ebdc37344a7a747bfbe7c9432399ba) *(Verdict: 0/92 malicious)*
  - [http://www.coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/8513af2ffc967932711ccbcb9bb35dc5c64a667aba1f7d7ac68a4fd09ac81563) *(Verdict: 0/93 malicious)*
  - [https://coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/6fb64c80ed82cf7cafa4a43fa4906e1eb08e0b416b3d5d1eb2b85ef18eacc955) *(Verdict: 0/93 malicious)*
  - [http://coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/7a02fc84325e9fa1eb8a6da4f1f154b686ca4a5838f582de1dabc50be4e54ba2) *(Verdict: 0/93 malicious)*
  - [https://gophish.coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/c334b3b30b9d55a329aaad1c628e8af6d820a6ec2ae3a43f26f8ce4865de486a) *(Verdict: 0/97 malicious)*
  - [http://moodle.coventrycollege.ac.uk/](https://www.virustotal.com/gui/url/5923e8c041fbd3e52dc8a3e0adea14d8165cd5cf74334879dd019c27c4b31c47) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.136.54](https://www.virustotal.com/gui/ip-address/162.159.136.54) *(Date: 2022-06-23)*
  - [162.159.137.54](https://www.virustotal.com/gui/ip-address/162.159.137.54) *(Date: 2022-06-23)*
  - [178.128.38.49](https://www.virustotal.com/gui/ip-address/178.128.38.49) *(Date: 2022-02-16)*
- **Subdomains**:
  - [coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/coventrycollege.ac.uk)
  - [localhost.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/localhost.coventrycollege.ac.uk)
  - [gophish.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/gophish.coventrycollege.ac.uk)
  - [sip.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/sip.coventrycollege.ac.uk)
  - [crm.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/crm.coventrycollege.ac.uk)
  - [enterpriseenrollment.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.coventrycollege.ac.uk)
  - [autodiscover.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.coventrycollege.ac.uk)
  - [webconfig.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/webconfig.coventrycollege.ac.uk)
  - [adfs.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/adfs.coventrycollege.ac.uk)
  - [ccprosolution.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/ccprosolution.coventrycollege.ac.uk)
  - [lsf.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/lsf.coventrycollege.ac.uk)
  - [openevents.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/openevents.coventrycollege.ac.uk)
  - [shibboleth.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.coventrycollege.ac.uk)
  - [proportal.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/proportal.coventrycollege.ac.uk)
  - [elearning.coventrycollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.coventrycollege.ac.uk)
---
## Target (DOMAIN): [henley-cov.ac.uk](https://www.virustotal.com/gui/domain/henley-cov.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [adfs.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/adfs.henley-cov.ac.uk)
  - [bruce.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/bruce.henley-cov.ac.uk)
  - [edns01.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/edns01.henley-cov.ac.uk)
  - [edns02.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/edns02.henley-cov.ac.uk)
  - [icritical.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/icritical.henley-cov.ac.uk)
  - [mail.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/mail.henley-cov.ac.uk)
  - [mccall.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/mccall.henley-cov.ac.uk)
  - [moodle.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/moodle.henley-cov.ac.uk)
  - [proportal.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/proportal.henley-cov.ac.uk)
  - [www.henley-cov.ac.uk](https://www.virustotal.com/gui/domain/www.henley-cov.ac.uk)
---
## Target (DOMAIN): [tilehill.ac.uk](https://www.virustotal.com/gui/domain/tilehill.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---