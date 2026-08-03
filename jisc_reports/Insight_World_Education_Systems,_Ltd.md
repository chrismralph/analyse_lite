# GTI Analysis Report
Generated on: 2026-07-31 13:10:41


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Evaluated:** [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk)  
**Date of Assessment:** July 31, 2026  
**Overall Threat Level:** LOW / UNDETECTED  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk), associated with the European School of Economics London. Analysis across aggregated security vendor telemetry via VirusTotal/GTI indicates that the domain carries an overall verdict of **UNDETECTED** with **0/91 vendor detections** and an assessed severity level of **NONE**.

Key highlights from the analysis include:
* **Clean Reputation:** Core web resources, including root HTTP/HTTPS entry points [http://eselondon.ac.uk/](https://www.virustotal.com/gui/url/236ad3dbcf38c08290b464e88e8ee180a4fbb4c9db94228b8bf83a4986d951c6), [https://eselondon.ac.uk/](https://www.virustotal.com/gui/url/1f5620f7ce6dbb574c713e2b6e6bd42c6fd8b99eb10eb73c75adaa4dbd088fb7), and internal sub-pages like [https://eselondon.ac.uk/about-ese/faculty](https://www.virustotal.com/gui/url/c8af86bf361ae94ab9681cc6dd60d086a4ed0da973b33a8ae651f649c33da431), showed zero security vendor flags across all security scanners.
* **Infrastructure Footprint:** Historical IP address resolutions map to three distinct IP hosts: [62.182.18.75](https://www.virustotal.com/gui/ip-address/62.182.18.75) (last seen 2022-11-16), [77.72.201.10](https://www.virustotal.com/gui/ip-address/77.72.201.10) (last seen 2019-12-01), and [94.236.19.113](https://www.virustotal.com/gui/ip-address/94.236.19.113) (last seen 2019-02-13).
* **Attack Surface:** Ten subdomains were identified, including services exposing administrative and user access controls such as [webmail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.eselondon.ac.uk), [ftp.eselondon.ac.uk](https://www.virustotal.com/gui/domain/ftp.eselondon.ac.uk), [crm.eselondon.ac.uk](https://www.virustotal.com/gui/domain/crm.eselondon.ac.uk), and [files.eselondon.ac.uk](https://www.virustotal.com/gui/domain/files.eselondon.ac.uk). While no malicious activity is currently observed, these endpoints present standard attack surface exposure requiring ongoing access monitoring.

---

## II. Threat Actors and Campaigns

Based on current global threat intelligence telemetry, **no active threat actors or malicious campaigns** are attributed to [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk) or its resolved IP infrastructure. 

### Contextual Threat Risk Analysis
While no Advanced Persistent Threat (APT) groups or cybercrime actors have been directly linked to [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk) in this dataset, academic and higher-education domains remain common targets for:
1. **Credential Harvesting Campaigns:** Adversaries frequently target educational portals such as [webmail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.eselondon.ac.uk) or [apply.eselondon.ac.uk](https://www.virustotal.com/gui/domain/apply.eselondon.ac.uk) using spear-phishing tactics to steal academic user credentials.
2. **Infrastructure Abuse:** High-reputation academic subdomains like [files.eselondon.ac.uk](https://www.virustotal.com/gui/domain/files.eselondon.ac.uk) or [ftp.eselondon.ac.uk](https://www.virustotal.com/gui/domain/ftp.eselondon.ac.uk) can become targets for unauthorized file hosting if access management controls are compromised.

Continuous monitoring is recommended to ensure that benign assets do not become hijacked for malicious hosting or phishing operations.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Subdomain Hardening & Access Control:** Restrict or require Multi-Factor Authentication (MFA) on exposed login subdomains, specifically [webmail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.eselondon.ac.uk), [crm.eselondon.ac.uk](https://www.virustotal.com/gui/domain/crm.eselondon.ac.uk), and [files.eselondon.ac.uk](https://www.virustotal.com/gui/domain/files.eselondon.ac.uk).
2. **FTP Protocols Evaluation:** Review public accessibility of [ftp.eselondon.ac.uk](https://www.virustotal.com/gui/domain/ftp.eselondon.ac.uk) to ensure unencrypted access is disabled in favor of Secure FTP (SFTP/FTPS).
3. **Email Authentication Frameworks:** Enforce strict SPF, DKIM, and DMARC policies (`p=reject`) for [mail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/mail.eselondon.ac.uk) and [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk) to prevent domain spoofing in phishing campaigns.
4. **Historical Infrastructure Audit:** Verify that retired hosting IP addresses—[62.182.18.75](https://www.virustotal.com/gui/ip-address/62.182.18.75), [77.72.201.10](https://www.virustotal.com/gui/ip-address/77.72.201.10), and [94.236.19.113](https://www.virustotal.com/gui/ip-address/94.236.19.113)—no longer possess lingering DNS pointer records or orphaned access privileges.

### Proactive Threat Hunting YARA Rule
While no malicious binaries were present in the analysis payload, the following proactive rule is provided to detect potential credential-harvesting phishing kits or unauthorized web shells impersonating academic subdomains.

```yara
rule Academic_Domain_Phishing_Hunter {
    meta:
        description = "Detects potential credential harvesting scripts targeting academic domains"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain = "eselondon.ac.uk" ascii wide
        $p1 = "password" ascii wide nocase
        $p2 = "login" ascii wide nocase
        $p3 = "credential" ascii wide nocase
        $form = "<form" ascii wide nocase
    condition:
        $domain and $form and 2 of ($p*)
}
```

### Network Monitoring Candidates
*(Note: Current telemetry lists these indicators as benign/undetected; they are categorized for routing validation and network threat hunting rather than immediate blocklisting).*

* **Domains / Hostnames:**
  * [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk)
  * [webmail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.eselondon.ac.uk)
  * [ftp.eselondon.ac.uk](https://www.virustotal.com/gui/domain/ftp.eselondon.ac.uk)
  * [apply.eselondon.ac.uk](https://www.virustotal.com/gui/domain/apply.eselondon.ac.uk)
  * [crm.eselondon.ac.uk](https://www.virustotal.com/gui/domain/crm.eselondon.ac.uk)
  * [files.eselondon.ac.uk](https://www.virustotal.com/gui/domain/files.eselondon.ac.uk)
  * [mail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/mail.eselondon.ac.uk)
* **IP Resolutions:**
  * [62.182.18.75](https://www.virustotal.com/gui/ip-address/62.182.18.75)
  * [77.72.201.10](https://www.virustotal.com/gui/ip-address/77.72.201.10)
  * [94.236.19.113](https://www.virustotal.com/gui/ip-address/94.236.19.113)

---

## IV. Key Threats Identified

A breakdown of potential threat vectors categorized by severity level:

### Critical Severity Threats
* *None Identified.* Zero files, payloads, or endpoints associated with [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk) were flagged as malicious by security engines.

### High Severity Threats
* *None Identified.*

### Medium Severity Threats
* *None Identified.*

### Low / Informational Vulnerability Exposure
* **Exposed Administrative & Infrastructure Services:**
  * **File Repositories:** [files.eselondon.ac.uk](https://www.virustotal.com/gui/domain/files.eselondon.ac.uk) and [ftp.eselondon.ac.uk](https://www.virustotal.com/gui/domain/ftp.eselondon.ac.uk) represent attack surfaces prone to misconfiguration or anonymous file uploading if not restricted.
  * **Identity Portals:** [webmail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.eselondon.ac.uk) and [crm.eselondon.ac.uk](https://www.virustotal.com/gui/domain/crm.eselondon.ac.uk) present elevated targets for credential brute-forcing attacks.

---

## V. Undetected/Benign Observations

All assets reviewed in the telemetry data reflect benign, operational state indicators with clean reputation scores across vendors:

### Verified Benign Domain Infrastructure
* **Primary Target Domain:** [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk) (0/91 vendors flagged malicious; Verdict: UNDETECTED).

### Verified URLs
* [http://eselondon.ac.uk/](https://www.virustotal.com/gui/url/236ad3dbcf38c08290b464e88e8ee180a4fbb4c9db94228b8bf83a4986d951c6) — 0/92 vendor detections.
* [https://eselondon.ac.uk/](https://www.virustotal.com/gui/url/1f5620f7ce6dbb574c713e2b6e6bd42c6fd8b99eb10eb73c75adaa4dbd088fb7) — 0/92 vendor detections.
* [https://eselondon.ac.uk/about-ese/faculty](https://www.virustotal.com/gui/url/c8af86bf361ae94ab9681cc6dd60d086a4ed0da973b33a8ae651f649c33da431) — 0/88 vendor detections.

### Verified Subdomains
The following subdomains are associated with regular organizational operations and currently display no malicious activity:
* [www.eselondon.ac.uk](https://www.virustotal.com/gui/domain/www.eselondon.ac.uk) — Web Portal
* [apply.eselondon.ac.uk](https://www.virustotal.com/gui/domain/apply.eselondon.ac.uk) — Admissions Application Portal
* [magazine.eselondon.ac.uk](https://www.virustotal.com/gui/domain/magazine.eselondon.ac.uk) — Content/Media Subdomain
* [sfg.eselondon.ac.uk](https://www.virustotal.com/gui/domain/sfg.eselondon.ac.uk) — Organizational Subdomain
* [mail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/mail.eselondon.ac.uk) — Email Gateway Infrastructure
* [webmail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.eselondon.ac.uk) — Webmail Gateway
* [ftp.eselondon.ac.uk](https://www.virustotal.com/gui/domain/ftp.eselondon.ac.uk) — File Transfer Server
* [crm.eselondon.ac.uk](https://www.virustotal.com/gui/domain/crm.eselondon.ac.uk) — Customer Relationship Management Server
* [files.eselondon.ac.uk](https://www.virustotal.com/gui/domain/files.eselondon.ac.uk) — Internal/External File Share

### IP Resolution History
The following IP addresses have historical domain mapping to [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk) without flagged malicious activity:
* [62.182.18.75](https://www.virustotal.com/gui/ip-address/62.182.18.75) (Last observed: 2022-11-16)
* [77.72.201.10](https://www.virustotal.com/gui/ip-address/77.72.201.10) (Last observed: 2019-12-01)
* [94.236.19.113](https://www.virustotal.com/gui/ip-address/94.236.19.113) (Last observed: 2019-02-13)

---

## Target (DOMAIN): [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://eselondon.ac.uk/](https://www.virustotal.com/gui/url/236ad3dbcf38c08290b464e88e8ee180a4fbb4c9db94228b8bf83a4986d951c6) *(Verdict: 0/92 malicious)*
  - [https://eselondon.ac.uk/](https://www.virustotal.com/gui/url/1f5620f7ce6dbb574c713e2b6e6bd42c6fd8b99eb10eb73c75adaa4dbd088fb7) *(Verdict: 0/92 malicious)*
  - [https://eselondon.ac.uk/about-ese/faculty](https://www.virustotal.com/gui/url/c8af86bf361ae94ab9681cc6dd60d086a4ed0da973b33a8ae651f649c33da431) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [62.182.18.75](https://www.virustotal.com/gui/ip-address/62.182.18.75) *(Date: 2022-11-16)*
  - [77.72.201.10](https://www.virustotal.com/gui/ip-address/77.72.201.10) *(Date: 2019-12-01)*
  - [94.236.19.113](https://www.virustotal.com/gui/ip-address/94.236.19.113) *(Date: 2019-02-13)*
- **Subdomains**:
  - [eselondon.ac.uk](https://www.virustotal.com/gui/domain/eselondon.ac.uk)
  - [webmail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/webmail.eselondon.ac.uk)
  - [ftp.eselondon.ac.uk](https://www.virustotal.com/gui/domain/ftp.eselondon.ac.uk)
  - [apply.eselondon.ac.uk](https://www.virustotal.com/gui/domain/apply.eselondon.ac.uk)
  - [crm.eselondon.ac.uk](https://www.virustotal.com/gui/domain/crm.eselondon.ac.uk)
  - [magazine.eselondon.ac.uk](https://www.virustotal.com/gui/domain/magazine.eselondon.ac.uk)
  - [sfg.eselondon.ac.uk](https://www.virustotal.com/gui/domain/sfg.eselondon.ac.uk)
  - [mail.eselondon.ac.uk](https://www.virustotal.com/gui/domain/mail.eselondon.ac.uk)
  - [www.eselondon.ac.uk](https://www.virustotal.com/gui/domain/www.eselondon.ac.uk)
  - [files.eselondon.ac.uk](https://www.virustotal.com/gui/domain/files.eselondon.ac.uk)
---