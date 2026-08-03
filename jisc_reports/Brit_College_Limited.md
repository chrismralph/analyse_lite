# GTI Analysis Report
Generated on: 2026-07-31 12:52:31


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of the domain **[britcollege.ac.uk](https://www.virustotal.com/gui/domain/britcollege.ac.uk)** and its associated digital infrastructure based on aggregated VirusTotal and Google Threat Intelligence (GTI) telemetry collected on July 31, 2026.

The overall assessment verdict for **[britcollege.ac.uk](https://www.virustotal.com/gui/domain/britcollege.ac.uk)** is **UNDETECTED**, with **0 out of 91** security vendors flagging the root domain as malicious, yielding a risk score of **NONE**. Furthermore, key web endpoints such as **[https://britcollege.ac.uk/](https://www.virustotal.com/gui/url/889641c8ed5219aeca64e5e78da53e5808df388cff3e881c6fb1c1fe8d1542b6)** (0/90 vendor detections) and **[https://crms.britcollege.ac.uk/](https://www.virustotal.com/gui/url/dcf60a77809b27378460a324712597730d9bf6b7c6c0454d52c89298b9b6c12c)** (0/97 vendor detections) demonstrate a clean security posture across static anti-virus engines and threat feed intelligence.

Despite the absence of active malicious flags or known malicious payloads associated directly with these assets, the domain belongs to a higher education institution. Academic organizations remain prime targets for threat actors seeking initial access via credential harvesting, phishing, and exposure of remote management services (e.g., cPanel endpoints and custom student/CRM portals). Continued monitoring of resolving assets, such as **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)**, and underlying subdomains is strongly recommended to maintain defensive readiness.

---

## II. Threat Actors and Campaigns

### Explicit Identification
No specific Threat Actors or structured cyberattack Campaigns were explicitly linked to **[britcollege.ac.uk](https://www.virustotal.com/gui/domain/britcollege.ac.uk)** within the immediate telemetry provided.

### Targeted Threat Horizon & Sector Context
While no active attribution exists in the current dataset, academic infrastructure of this architecture routinely interfaces with sector-specific threat landscapes. Threat actors operating in this space generally fall into three categories:

1. **Credential Harvesting & Phishing Operations**: Subdomains including **[myportal.britcollege.ac.uk](https://www.virustotal.com/gui/domain/myportal.britcollege.ac.uk)**, **[mail.britcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.britcollege.ac.uk)**, and **[crms.britcollege.ac.uk](https://www.virustotal.com/gui/domain/crms.britcollege.ac.uk)** represent high-value administrative and student authentication portals. Adversaries frequently mirror these interfaces in Adversary-in-the-Middle (AiTM) phishing campaigns to steal session tokens and single sign-on (SSO) credentials.
2. **Initial Access Brokers (IABs)**: Exposed management and webmail interfaces are often targeted via brute-force attacks or exploit attempts against unpatched cPanel/mail configurations (evidenced by active cPanel subdomains like **[cpcalendars.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.britcollege.ac.uk)** and **[cpcontacts.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.britcollege.ac.uk)**).
3. **Opportunistic Ransomware Affiliates**: Stolen credentials or compromise of subdomains like **[crms.britcollege.ac.uk](https://www.virustotal.com/gui/domain/crms.britcollege.ac.uk)** (Customer Relationship/Records Management Systems) provide vectors for data exfiltration and subsequent extortion attempts.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Multi-Factor Authentication (MFA) Enforcement**: Enforce phishing-resistant MFA (e.g., FIDO2 / WebAuthn) across all user-facing login portals connected to **[myportal.britcollege.ac.uk](https://www.virustotal.com/gui/domain/myportal.britcollege.ac.uk)** and **[mail.britcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.britcollege.ac.uk)**.
2. **cPanel Interface Hardening**: Restrict external public access to administrative subdomains like **[cpcalendars.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.britcollege.ac.uk)** and **[cpcontacts.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.britcollege.ac.uk)** using Web Application Firewalls (WAF), IP whitelisting, or VPN requirements.
3. **Infrastructure Monitoring**: Establish continuous continuous threat monitoring on historical and current hosting infrastructures, specifically tracking infrastructure changes on **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)**.

### Proactive Threat Detection Rules (YARA)

The following YARA rule is designed to detect localized phishing assets, HTML artifacts, or spoofed login templates attempting to impersonate the target domain infrastructure.

```yara
rule Phish_Detection_BritCollege_Impersonation {
    meta:
        description = "Detects phishing templates and spoofed landing pages targeting Brit College infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI Analysis - britcollege.ac.uk"
    strings:
        $domain = "britcollege.ac.uk" ascii wide nocase
        $sub1 = "myportal.britcollege.ac.uk" ascii wide nocase
        $sub2 = "crms.britcollege.ac.uk" ascii wide nocase
        $sub3 = "mail.britcollege.ac.uk" ascii wide nocase
        
        $form1 = "<form" ascii wide nocase
        $form2 = "type=\"password\"" ascii wide nocase
        $form3 = "type='password'" ascii wide nocase
        $input1 = "name=\"username\"" ascii wide nocase
        $input2 = "name=\"login\"" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and
        $domain and
        (1 of ($sub*)) and
        ($form1 and ($form2 or $form3) and (1 of ($input*)))
}
```

### Network Blocklist Candidates & Infrastructure Watchlist
Security Operations Center (SOC) and SIEM teams should include the following infrastructure elements in proactive threat hunting and monitoring policies:

* **Target Root Domain**: **[britcollege.ac.uk](https://www.virustotal.com/gui/domain/britcollege.ac.uk)**
* **Active Subdomains**:
  * **[www.britcollege.ac.uk](https://www.virustotal.com/gui/domain/www.britcollege.ac.uk)**
  * **[crms.britcollege.ac.uk](https://www.virustotal.com/gui/domain/crms.britcollege.ac.uk)**
  * **[myportal.britcollege.ac.uk](https://www.virustotal.com/gui/domain/myportal.britcollege.ac.uk)**
  * **[mail.britcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.britcollege.ac.uk)**
  * **[cpcalendars.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.britcollege.ac.uk)**
  * **[cpcontacts.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.britcollege.ac.uk)**
* **Target URLs**:
  * **[https://britcollege.ac.uk/](https://www.virustotal.com/gui/url/889641c8ed5219aeca64e5e78da53e5808df388cff3e881c6fb1c1fe8d1542b6)**
  * **[https://crms.britcollege.ac.uk/](https://www.virustotal.com/gui/url/dcf60a77809b27378460a324712597730d9bf6b7c6c0454d52c89298b9b6c12c)**
* **Associated IP Addresses**:
  * **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)**

---

## IV. Key Threats Identified

A granular categorization of identified threats based on vendor analysis and severity scoring reveals zero active malicious binaries or direct threats.

### Critical / High Severity
* *No threats identified within this category.*

### Medium Severity
* *No threats identified within this category.*

### Low / Informational Severity

| Asset / Component | Type | Analysis & Risk Assessment |
| :--- | :--- | :--- |
| **[cpcalendars.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.britcollege.ac.uk)** | Subdomain | **Exposed Management Endpoint**: cPanel webmail calendar auto-configuration endpoint. Potential risk for webmail account discovery. |
| **[cpcontacts.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.britcollege.ac.uk)** | Subdomain | **Exposed Management Endpoint**: cPanel webmail contacts auto-configuration endpoint. Minor exposure risk. |
| **[crms.britcollege.ac.uk](https://www.virustotal.com/gui/domain/crms.britcollege.ac.uk)** | Subdomain | **Internal System Entry Point**: Hosting Customer Relationship Management portal. High-value target for authentication attacks. |
| **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)** | IP Address | **Historical Infrastructure Resolution**: Public AWS IP (eu-west-1). Associated with the domain resolution recorded on 2019-10-28. |

---

## V. Undetected/Benign Observations

Analysis of benign components demonstrates that the domain **[britcollege.ac.uk](https://www.virustotal.com/gui/domain/britcollege.ac.uk)** operates an established web and administrative infrastructure without current indications of compromise.

### Evaluated Web Resources
* **[https://britcollege.ac.uk/](https://www.virustotal.com/gui/url/889641c8ed5219aeca64e5e78da53e5808df388cff3e881c6fb1c1fe8d1542b6)**: Verified as clean by **90/90** security vendors. Serves as the primary public web gateway for the institution.
* **[https://crms.britcollege.ac.uk/](https://www.virustotal.com/gui/url/dcf60a77809b27378460a324712597730d9bf6b7c6c0454d52c89298b9b6c12c)**: Evaluated clean by **97/97** vendor engines. Functions as the web interface for the institution's management systems.

### Subdomain Taxonomy & Functionality
The subdomains enumerated in the telemetry represent standard corporate and academic infrastructure deployment patterns:
* **[www.britcollege.ac.uk](https://www.virustotal.com/gui/domain/www.britcollege.ac.uk)**: Primary World Wide Web server hosting institution content.
* **[mail.britcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.britcollege.ac.uk)**: Dedicated mail server endpoint handling SMTP/IMAP traffic and webmail login capabilities.
* **[myportal.britcollege.ac.uk](https://www.virustotal.com/gui/domain/myportal.britcollege.ac.uk)**: Student and staff intranet portal used for accessing educational software and personal records.
* **[cpcalendars.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.britcollege.ac.uk)** & **[cpcontacts.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.britcollege.ac.uk)**: Automated service discovery subdomains generated by cPanel hosting environments for CalDAV/CardDAV protocol synchronization.

**Conclusion**: At this time, no active malware, command-and-control (C2) activity, or phishing hosting is detected across **[britcollege.ac.uk](https://www.virustotal.com/gui/domain/britcollege.ac.uk)** or its active sub-resources. Defensive posture should focus on routine security maintenance and monitoring access to student/CRM portals.

---

## Target (DOMAIN): [britcollege.ac.uk](https://www.virustotal.com/gui/domain/britcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://crms.britcollege.ac.uk/](https://www.virustotal.com/gui/url/dcf60a77809b27378460a324712597730d9bf6b7c6c0454d52c89298b9b6c12c) *(Verdict: 0/97 malicious)*
  - [https://britcollege.ac.uk/](https://www.virustotal.com/gui/url/889641c8ed5219aeca64e5e78da53e5808df388cff3e881c6fb1c1fe8d1542b6) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2019-10-28)*
- **Subdomains**:
  - [cpcalendars.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.britcollege.ac.uk)
  - [cpcontacts.britcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.britcollege.ac.uk)
  - [myportal.britcollege.ac.uk](https://www.virustotal.com/gui/domain/myportal.britcollege.ac.uk)
  - [crms.britcollege.ac.uk](https://www.virustotal.com/gui/domain/crms.britcollege.ac.uk)
  - [mail.britcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.britcollege.ac.uk)
  - [www.britcollege.ac.uk](https://www.virustotal.com/gui/domain/www.britcollege.ac.uk)
---