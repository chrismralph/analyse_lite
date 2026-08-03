# GTI Analysis Report
Generated on: 2026-07-31 13:26:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/oaa-anaes.ac.uk)  
**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Source Telemetry:** VirusTotal / Google Threat Intelligence (GTI)  

---

## I. Executive Summary

A comprehensive threat intelligence review was performed on the domain [oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/oaa-anaes.ac.uk), an academic/medical infrastructure asset associated with the UK Obstetric Anaesthetists' Association. As of July 31, 2026, the global threat ecosystem assessment indicates an overall verdict of **UNDETECTED** with a **NONE** severity level. Out of 91 evaluating security vendors, zero vendors flagged the domain as malicious or suspicious. Similarly, public web entry points associated with the domain—including [http://oaa-anaes.ac.uk/](https://www.virustotal.com/gui/url/77d7c9244811f4f07573ce641f8e6fa9d4dcaca650cfc540b129161a1ef3d702), [https://oaa-anaes.ac.uk/](https://www.virustotal.com/gui/url/1505a7488ae8237bc79b26a58bca2bb58fdbc9f8dffa27651016f75b62292543), and [https://www.oaa-anaes.ac.uk/](https://www.virustotal.com/gui/url/a154312c507010f2a1b4b0d9270a88fc7a675ca4f344c8d9617dee49a3c14d65)—yielded a 0/92 vendor detection count.

Analysis of historical IP resolution trends indicates an evolution in infrastructure topology. The domain previously resolved to dedicated or shared host IPs, including [109.69.237.182](https://www.virustotal.com/gui/ip-address/109.69.237.182) (November 2019), [83.142.230.20](https://www.virustotal.com/gui/ip-address/83.142.230.20) (July 2023), and [88.150.230.44](https://www.virustotal.com/gui/ip-address/88.150.230.44) (December 2023). As of July 16, 2026, the primary domain is fronted by Cloudflare content delivery network (CDN) reverse proxies at [104.21.64.242](https://www.virustotal.com/gui/ip-address/104.21.64.242) and [172.67.138.45](https://www.virustotal.com/gui/ip-address/172.67.138.45). While current telemetry displays no active malicious indicators or payloads, subdomains exposed in telemetry reveal operational attack surface vectors related to webmail, cPanel administration, and Exchange email handling.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal and GTI telemetry datasets, **no threat actors or organized cyber campaigns** have been directly associated with or attributed to [oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/oaa-anaes.ac.uk).

### Strategic Intelligence Context
Although no threat group activity is linked to this specific domain, academic and healthcare infrastructure utilizing `.ac.uk` country-code top-level domains remain frequent targets of credential harvesting, phishing, and Business Email Compromise (BEC) campaigns. Attackers frequently monitor subdomains associated with remote access or administration portals (such as webdisk, Exchange, and cPanel services) to identify misconfigured endpoints for initial access.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Access Control Hardening on Exposed Management Portals**:
   * Implement strict Access Control Lists (ACLs) or IP whitelist controls on cPanel and WebDisk services hosted at [cpanel.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/cpanel.oaa-anaes.ac.uk) and [webdisk.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/webdisk.oaa-anaes.ac.uk).
   * Enforce mandatory Multi-Factor Authentication (MFA) across all administrative accounts and Exchange portals ([exchange.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/exchange.oaa-anaes.ac.uk)).

2. **Email Security Alignment**:
   * Audit SPF, DKIM, and DMARC enforcement policies across mail handling subdomains, specifically [mail1.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mail1.oaa-anaes.ac.uk), [mailin.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mailin.oaa-anaes.ac.uk), [mbox.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mbox.oaa-anaes.ac.uk), and [mx20.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mx20.oaa-anaes.ac.uk), to prevent spoofing.
   * Verify filtering rules on spam security mechanisms associated with [antispam.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/antispam.oaa-anaes.ac.uk) and [spam.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/spam.oaa-anaes.ac.uk).

3. **Subdomain Surface Monitoring**:
   * Continuously monitor DNS zone files and newly resolved subdomains to detect typosquatting or unauthorized subdomain creation.

### Draft YARA Syntax

The following YARA rule is designed for threat hunting across enterprise network captures, web server logs, or email payloads to identify potential credential harvesting or spoofing attempts referencing target infrastructure components:

```yara
rule Hunt_OAA_Anaes_Infrastructure_Spoofing {
    meta:
        description = "Detects web artifacts or credential phishing pages targeting OAA domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "oaa-anaes.ac.uk"
    strings:
        $domain = "oaa-anaes.ac.uk" ascii wide nocase
        $sub1 = "cpanel.oaa-anaes.ac.uk" ascii wide nocase
        $sub2 = "exchange.oaa-anaes.ac.uk" ascii wide nocase
        $sub3 = "webdisk.oaa-anaes.ac.uk" ascii wide nocase
        $phish_kw1 = "login" ascii wide nocase
        $phish_kw2 = "password" ascii wide nocase
        $phish_kw3 = "webmail" ascii wide nocase
    condition:
        $domain and (1 of ($sub*)) and (1 of ($phish_kw*))
}
```

### Network Blocklist Candidates

> **Note**: No IP addresses or domains in the dataset are currently flagged as malicious (0/91 detection count). The IPs below are listed for **monitoring and logging context only** and should **not** be globally blocked, as [104.21.64.242](https://www.virustotal.com/gui/ip-address/104.21.64.242) and [172.67.138.45](https://www.virustotal.com/gui/ip-address/172.67.138.45) host shared Cloudflare reverse proxy services.

* **Current Proxy IP Addresses (Monitor Only)**:
  * [104.21.64.242](https://www.virustotal.com/gui/ip-address/104.21.64.242)
  * [172.67.138.45](https://www.virustotal.com/gui/ip-address/172.67.138.45)
* **Historical Infrastructure IPs (SIEM Historical Query Candidates)**:
  * [88.150.230.44](https://www.virustotal.com/gui/ip-address/88.150.230.44) (Last active: Dec 2023)
  * [83.142.230.20](https://www.virustotal.com/gui/ip-address/83.142.230.20) (Last active: Jul 2023)
  * [109.69.237.182](https://www.virustotal.com/gui/ip-address/109.69.237.182) (Last active: Nov 2019)

---

## IV. Key Threats Identified

There are **zero high-, medium-, or low-severity malicious files or file hashes** associated with [oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/oaa-anaes.ac.uk) within the analyzed data. 

### Attack Surface Risk Analysis (Infrastructure-Based Exposure)

While no direct file-based threats exist in the report, structural analysis of the subdomains highlights specific administrative and operational points that require security management:

* **Administrative Endpoints**: Subdomains such as [cpanel.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/cpanel.oaa-anaes.ac.uk) and [webdisk.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/webdisk.oaa-anaes.ac.uk) expose server management services. If left exposed to the public internet without brute-force protection or MFA, these endpoints pose initial access risks.
* **Mail Infrastructure Surface**: Subdomains including [exchange.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/exchange.oaa-anaes.ac.uk), [mail1.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mail1.oaa-anaes.ac.uk), [mailin.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mailin.oaa-anaes.ac.uk), [mbox.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mbox.oaa-anaes.ac.uk), and [mx20.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mx20.oaa-anaes.ac.uk) establish a significant email handling topology, demanding rigorous patch management to defend against Microsoft Exchange or mail transfer agent (MTA) vulnerabilities.

---

## V. Undetected/Benign Observations

All observed domains, URLs, IP addresses, and subdomains in the provided intelligence dataset returned clean vendor assessments (0/91 or 0/92 detection ratios).

### Analyzed Benign Targets & Endpoints

1. **Primary Domain & URLs**:
   * Target Domain: [oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/oaa-anaes.ac.uk) — Verdict: Undetected (0/91 vendors)
   * Web Endpoint: [http://oaa-anaes.ac.uk/](https://www.virustotal.com/gui/url/77d7c9244811f4f07573ce641f8e6fa9d4dcaca650cfc540b129161a1ef3d702) — Verdict: Clean (0/92 vendors)
   * Secure Web Endpoint: [https://oaa-anaes.ac.uk/](https://www.virustotal.com/gui/url/1505a7488ae8237bc79b26a58bca2bb58fdbc9f8dffa27651016f75b62292543) — Verdict: Clean (0/92 vendors)
   * Canonical Web Endpoint: [https://www.oaa-anaes.ac.uk/](https://www.virustotal.com/gui/url/a154312c507010f2a1b4b0d9270a88fc7a675ca4f344c8d9617dee49a3c14d65) — Verdict: Clean (0/92 vendors)

2. **IP Resolution History**:
   * Current Cloudflare Anycast IPs: [104.21.64.242](https://www.virustotal.com/gui/ip-address/104.21.64.242) and [172.67.138.45](https://www.virustotal.com/gui/ip-address/172.67.138.45) (Observed: 2026-07-16)
   * Legacy Hosting IPs: [88.150.230.44](https://www.virustotal.com/gui/ip-address/88.150.230.44) (2023-12-22), [83.142.230.20](https://www.virustotal.com/gui/ip-address/83.142.230.20) (2023-07-18), and [109.69.237.182](https://www.virustotal.com/gui/ip-address/109.69.237.182) (2019-11-28)

3. **Subdomain Infrastructure Profile**:
   * **Control Panel & Management**: [cpanel.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/cpanel.oaa-anaes.ac.uk), [webdisk.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/webdisk.oaa-anaes.ac.uk)
   * **Calendaring & Contacts Services**: [cpcalendars.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.oaa-anaes.ac.uk), [cpcontacts.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.oaa-anaes.ac.uk)
   * **Spam & Security Mail Gateway Services**: [antispam.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/antispam.oaa-anaes.ac.uk), [spam.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/spam.oaa-anaes.ac.uk)
   * **Mail Exchange & Transmission Subdomains**: [exchange.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/exchange.oaa-anaes.ac.uk), [mail1.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mail1.oaa-anaes.ac.uk), [mailin.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mailin.oaa-anaes.ac.uk), [mbox.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mbox.oaa-anaes.ac.uk), [mx20.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mx20.oaa-anaes.ac.uk)
   * **Auxiliary & Secure Services**: [secure.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/secure.oaa-anaes.ac.uk), [l.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/l.oaa-anaes.ac.uk), [ms.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/ms.oaa-anaes.ac.uk)

**Conclusion**: The domain [oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/oaa-anaes.ac.uk) currently presents a benign security posture with robust CDN fronting. Standard security hygiene focusing on subdomain access controls and email authentication protocols is recommended to maintain this security baseline.

---

## Target (DOMAIN): [oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/oaa-anaes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://oaa-anaes.ac.uk/](https://www.virustotal.com/gui/url/77d7c9244811f4f07573ce641f8e6fa9d4dcaca650cfc540b129161a1ef3d702) *(Verdict: 0/92 malicious)*
  - [https://oaa-anaes.ac.uk/](https://www.virustotal.com/gui/url/1505a7488ae8237bc79b26a58bca2bb58fdbc9f8dffa27651016f75b62292543) *(Verdict: 0/92 malicious)*
  - [https://www.oaa-anaes.ac.uk/](https://www.virustotal.com/gui/url/a154312c507010f2a1b4b0d9270a88fc7a675ca4f344c8d9617dee49a3c14d65) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.64.242](https://www.virustotal.com/gui/ip-address/104.21.64.242) *(Date: 2026-07-16)*
  - [172.67.138.45](https://www.virustotal.com/gui/ip-address/172.67.138.45) *(Date: 2026-07-16)*
  - [88.150.230.44](https://www.virustotal.com/gui/ip-address/88.150.230.44) *(Date: 2023-12-22)*
  - [83.142.230.20](https://www.virustotal.com/gui/ip-address/83.142.230.20) *(Date: 2023-07-18)*
  - [109.69.237.182](https://www.virustotal.com/gui/ip-address/109.69.237.182) *(Date: 2019-11-28)*
- **Subdomains**:
  - [oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/oaa-anaes.ac.uk)
  - [cpcalendars.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.oaa-anaes.ac.uk)
  - [cpanel.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/cpanel.oaa-anaes.ac.uk)
  - [webdisk.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/webdisk.oaa-anaes.ac.uk)
  - [cpcontacts.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.oaa-anaes.ac.uk)
  - [antispam.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/antispam.oaa-anaes.ac.uk)
  - [spam.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/spam.oaa-anaes.ac.uk)
  - [exchange.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/exchange.oaa-anaes.ac.uk)
  - [secure.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/secure.oaa-anaes.ac.uk)
  - [mail1.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mail1.oaa-anaes.ac.uk)
  - [l.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/l.oaa-anaes.ac.uk)
  - [mailin.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mailin.oaa-anaes.ac.uk)
  - [ms.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/ms.oaa-anaes.ac.uk)
  - [mbox.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mbox.oaa-anaes.ac.uk)
  - [mx20.oaa-anaes.ac.uk](https://www.virustotal.com/gui/domain/mx20.oaa-anaes.ac.uk)
---