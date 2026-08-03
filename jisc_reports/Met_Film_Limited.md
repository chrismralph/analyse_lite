# GTI Analysis Report
Generated on: 2026-07-31 13:19:11


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Source Telemetry:** Google Threat Intelligence (GTI) / VirusTotal Aggregated Dataset  

---

## I. Executive Summary

This report delivers a threat intelligence assessment analyzing three primary educational and web domain infrastructures: [metfilm.ac.uk](https://www.virustotal.com/gui/domain/metfilm.ac.uk), [metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/metfilmschool.ac.uk), and [screenspace.ac.uk](https://www.virustotal.com/gui/domain/screenspace.ac.uk). The investigation evaluated global threat telemetry, associated IP resolutions, contacting URLs, subdomains, and historical security vendor assessments.

### Key Findings:
1. **Clean Threat Assessment**: Across all three target domain ecosystems, **0 out of 91 to 97 security vendors** flagged any associated domain or URL as malicious. All primary domains maintain an assessment verdict of **UNDETECTED** with a severity rating of **NONE**.
2. **Infrastructure Distribution**: The primary domains resolve to major Cloudflare content delivery network (CDN) nodes (e.g., [172.67.180.67](https://www.virustotal.com/gui/ip-address/172.67.180.67), [104.21.90.36](https://www.virustotal.com/gui/ip-address/104.21.90.36), [172.67.220.190](https://www.virustotal.com/gui/ip-address/172.67.220.190)), along with cloud infrastructure hosted across Amazon Web Services (AWS), Google Cloud Platform (GCP), and Linode.
3. **Subdomain Surface Exposure**: Analysis revealed extensive active subdomains related to mail exchange (MX), webmail, internal building systems, staging servers, CRM applications, and learning management systems (e.g., [moodle.screenspace.ac.uk](https://www.virustotal.com/gui/domain/moodle.screenspace.ac.uk)). While clean, these entry points represent the broader attack surface of the target institutions.

---

## II. Threat Actors and Campaigns

### Direct Intelligence Mapping
Based on the current threat telemetry dataset provided:
* **Identified Threat Actors**: **None** were observed directly referencing or communicating with the analyzed infrastructure.
* **Identified Active Campaigns**: **None**. No active malicious campaigns, phishing lures, or command-and-control (C2) operations were associated with the targets.

### Contextual Sector Analysis
Although no threat actor activity is directly attributed in the telemetry, educational `.ac.uk` domains represent high-value targets for specific threat actor profiles:
* **Credential Harvesting & Phishing**: Advanced Persistent Threat (APT) groups (such as Silent Librarian / TA422) historically target academic infrastructure to harvest student and faculty credentials, gaining access to library databases, intellectual property, and internal SaaS platforms.
* **Initial Access Brokers (IABs)**: Educational portals like [moodle.screenspace.ac.uk](https://www.virustotal.com/gui/domain/moodle.screenspace.ac.uk) and pre-production assets such as [staging.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/staging.metfilmschool.ac.uk) are frequently scanned by IABs looking for unpatched web application vulnerabilities to sell initial network access.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Subdomain Surface & Staging Hardening**:
   * Audit public access to pre-production environments such as [staging.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/staging.metfilmschool.ac.uk) and [build.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/build.metfilmschool.ac.uk). Ensure these are restricted via IP whitelisting or strong identity-aware proxy authentication to prevent accidental data leaks.
2. **Mail Infrastructure Security (SPF/DKIM/DMARC)**:
   * Secure all mail relay and authentication subdomains—including [authsmtp.metfilm.ac.uk](https://www.virustotal.com/gui/domain/authsmtp.metfilm.ac.uk), [outmail.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/outmail.metfilmschool.ac.uk), [smtpseguro.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.metfilmschool.ac.uk), and [smtpauth.screenspace.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.screenspace.ac.uk)—by enforcing strict `p=reject` DMARC policies to mitigate email spoofing.
3. **Identity and Access Management (IAM)**:
   * Enforce mandatory Multi-Factor Authentication (MFA) across all webmail and administrative interfaces, including [webmail.metfilm.ac.uk](https://www.virustotal.com/gui/domain/webmail.metfilm.ac.uk), [crm.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/crm.metfilmschool.ac.uk), and [moodle.screenspace.ac.uk](https://www.virustotal.com/gui/domain/moodle.screenspace.ac.uk).

### YARA Detection Rules
Because no malicious payload files were present in the current dataset, the following YARA rule is provided as a proactive threat-hunting rule designed to detect generic webshell implants or unauthorized phishing kits that may attempt to target or impersonate these academic institutions.

```yara
rule Hunt_Academic_Webshell_And_Phishing_Indicators {
    meta:
        description = "Proactive detection for webshell injection artifacts and phishing templates targeting academic portals"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        reference = "GTI-Analysis-2026-07-31"
    strings:
        $brand1 = "metfilmschool" ascii wide nocase
        $brand2 = "screenspace" ascii wide nocase
        $brand3 = "metfilm" ascii wide nocase

        $p1 = "eval(base64_decode" ascii wide
        $p2 = "passthru(" ascii wide
        $p3 = "shell_exec(" ascii wide
        $p4 = "system($_GET[" ascii wide
        $p5 = "<?php @include" ascii wide
    condition:
        any of ($brand*) and any of ($p*)
}
```

### Network Blocklist Candidates

> **Note**: Zero domains or IP addresses in this dataset are currently flagged as malicious. The following lists are provided for monitoring, SIEM baseline ingestion, and traffic auditing, **not** for immediate blocking, as blocking Cloudflare shared IPs will disrupt benign traffic.

* **Monitored Domains**:
  * [metfilm.ac.uk](https://www.virustotal.com/gui/domain/metfilm.ac.uk)
  * [metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/metfilmschool.ac.uk)
  * [screenspace.ac.uk](https://www.virustotal.com/gui/domain/screenspace.ac.uk)
* **Monitored IP Addresses**:
  * Cloudflare Infrastructure: [172.67.180.67](https://www.virustotal.com/gui/ip-address/172.67.180.67), [104.21.18.38](https://www.virustotal.com/gui/ip-address/104.21.18.38), [104.21.90.36](https://www.virustotal.com/gui/ip-address/104.21.90.36), [172.67.194.138](https://www.virustotal.com/gui/ip-address/172.67.194.138), [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1), [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1), [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1), [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1), [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1), [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1), [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1), [172.67.220.190](https://www.virustotal.com/gui/ip-address/172.67.220.190), [104.21.45.241](https://www.virustotal.com/gui/ip-address/104.21.45.241)
  * AWS / GCP / Third-Party Hosting: [18.134.64.22](https://www.virustotal.com/gui/ip-address/18.134.64.22), [35.246.118.96](https://www.virustotal.com/gui/ip-address/35.246.118.96), [35.189.66.14](https://www.virustotal.com/gui/ip-address/35.189.66.14), [192.124.249.184](https://www.virustotal.com/gui/ip-address/192.124.249.184), [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10), [134.213.217.189](https://www.virustotal.com/gui/ip-address/134.213.217.189), [45.33.22.29](https://www.virustotal.com/gui/ip-address/45.33.22.29), [62.233.121.5](https://www.virustotal.com/gui/ip-address/62.233.121.5)

---

## IV. Key Threats Identified

### Severity Categorization

#### 🔴 CRITICAL SEVERITY THREATS
* **Zero (0) threats identified.** No critical malware, ransomware, or active C2 endpoints were discovered.

#### 🟠 HIGH SEVERITY THREATS
* **Zero (0) threats identified.** No high-severity exploits or malicious files were detected.

#### 🟡 MEDIUM SEVERITY THREATS
* **Zero (0) threats identified.**

#### 🔵 LOW / INFORMATIONAL OBSERVATIONS (Attack Surface Exposure)
* **Pre-Production Asset Exposure**: Domain [metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/metfilmschool.ac.uk) exposes development subdomains including [staging.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/staging.metfilmschool.ac.uk) and [build.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/build.metfilmschool.ac.uk). Development environments are frequent entry targets if left unauthenticated.
* **Non-Standard Subdomain Naming**: The presence of [1876595676473027618.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/1876595676473027618.metfilmschool.ac.uk) suggests auto-generated or third-party SaaS integration records. Ensure stale DNS records are routinely pruned to eliminate subdomain takeover vectors.

---

## V. Undetected/Benign Observations

A total of three root domains and their associated subdomains, IP resolutions, and web URLs were comprehensively reviewed. All entities returned clean vendor assessments.

### 1. Domain Assessment: [metfilm.ac.uk](https://www.virustotal.com/gui/domain/metfilm.ac.uk)
* **Verdict**: 0/91 Security Vendors (UNDETECTED | Severity: NONE)
* **IP Resolutions**:
  * [172.67.180.67](https://www.virustotal.com/gui/ip-address/172.67.180.67) *(Cloudflare)*
  * [104.21.18.38](https://www.virustotal.com/gui/ip-address/104.21.18.38) *(Cloudflare)*
  * [62.233.121.5](https://www.virustotal.com/gui/ip-address/62.233.121.5) *(Historical hosting)*
* **Mapped Subdomains**:
  * [www.metfilm.ac.uk](https://www.virustotal.com/gui/domain/www.metfilm.ac.uk)
  * [links.metfilm.ac.uk](https://www.virustotal.com/gui/domain/links.metfilm.ac.uk)
  * [dns.metfilm.ac.uk](https://www.virustotal.com/gui/domain/dns.metfilm.ac.uk)
  * [mail12.metfilm.ac.uk](https://www.virustotal.com/gui/domain/mail12.metfilm.ac.uk)
  * [authsmtp.metfilm.ac.uk](https://www.virustotal.com/gui/domain/authsmtp.metfilm.ac.uk)
  * [webmail.metfilm.ac.uk](https://www.virustotal.com/gui/domain/webmail.metfilm.ac.uk)
  * [mailhost.metfilm.ac.uk](https://www.virustotal.com/gui/domain/mailhost.metfilm.ac.uk)
  * [mx4.metfilm.ac.uk](https://www.virustotal.com/gui/domain/mx4.metfilm.ac.uk)
  * [relay2.metfilm.ac.uk](https://www.virustotal.com/gui/domain/relay2.metfilm.ac.uk)
  * [box.metfilm.ac.uk](https://www.virustotal.com/gui/domain/box.metfilm.ac.uk)

### 2. Domain Assessment: [metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/metfilmschool.ac.uk)
* **Verdict**: 0/91 Security Vendors (UNDETECTED | Severity: NONE)
* **Contacted URLs**:
  * [https://www.metfilmschool.ac.uk/](https://www.virustotal.com/gui/url/9c185737f4b89c7d20bc3f3448b28964b46f4a203c23da5340e5ae16fe4b3c40) *(0/92 malicious)*
  * [http://metfilmschool.ac.uk/](https://www.virustotal.com/gui/url/ae6ced8fd11793e65f138cd6dabcf1d78266d0ca61b27a156f7b6c76c010be92) *(0/92 malicious)*
  * [http://autodiscover.metfilmschool.ac.uk/](https://www.virustotal.com/gui/url/bb7878727a4b405fcbf5bc44596f231beff7c0dc2bf6e57c731934200fb654cc) *(0/95 malicious)*
  * [https://metfilmschool.ac.uk/](https://www.virustotal.com/gui/url/6411684476882a5d89e6d08410f7589707824a7f10cc00400e4a5c9a2b623d70) *(0/92 malicious)*
  * [http://www.metfilmschool.ac.uk/](https://www.virustotal.com/gui/url/34f660c1223d50ab8970a0a7aba86f1ff3d62ea1b15df68022bb34cd3d4c2002) *(0/97 malicious)*
* **IP Resolutions**:
  * [104.21.90.36](https://www.virustotal.com/gui/ip-address/104.21.90.36), [172.67.194.138](https://www.virustotal.com/gui/ip-address/172.67.194.138), [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1), [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1), [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1), [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1), [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1), [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1), [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Cloudflare infrastructure)*
  * [18.134.64.22](https://www.virustotal.com/gui/ip-address/18.134.64.22) *(AWS)*, [192.124.249.184](https://www.virustotal.com/gui/ip-address/192.124.249.184) *(Sucuri)*, [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Pantheon/Cloud)*, [35.189.66.14](https://www.virustotal.com/gui/ip-address/35.189.66.14) *(GCP)*, [134.213.217.189](https://www.virustotal.com/gui/ip-address/134.213.217.189), [45.33.22.29](https://www.virustotal.com/gui/ip-address/45.33.22.29) *(Linode)*
* **Mapped Subdomains**:
  * [metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/metfilmschool.ac.uk)
  * [links.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/links.metfilmschool.ac.uk)
  * [build.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/build.metfilmschool.ac.uk)
  * [archive.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/archive.metfilmschool.ac.uk)
  * [staging.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/staging.metfilmschool.ac.uk)
  * [crm.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/crm.metfilmschool.ac.uk)
  * [1876595676473027618.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/1876595676473027618.metfilmschool.ac.uk)
  * [outmail.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/outmail.metfilmschool.ac.uk)
  * [mx5.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/mx5.metfilmschool.ac.uk)
  * [postmaster.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/postmaster.metfilmschool.ac.uk)
  * [mail12.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/mail12.metfilmschool.ac.uk)
  * [server.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/server.metfilmschool.ac.uk)
  * [mail4.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/mail4.metfilmschool.ac.uk)
  * [mailserver.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/mailserver.metfilmschool.ac.uk)
  * [smtpseguro.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.metfilmschool.ac.uk)

### 3. Domain Assessment: [screenspace.ac.uk](https://www.virustotal.com/gui/domain/screenspace.ac.uk)
* **Verdict**: 0/91 Security Vendors (UNDETECTED | Severity: NONE)
* **Contacted URLs**:
  * [http://screenspace.ac.uk/](https://www.virustotal.com/gui/url/2bb99e715309331cb0036250487d7347ca8cf06b4e44207ed03cbed6357d0141) *(0/92 malicious)*
  * [https://screenspace.ac.uk/](https://www.virustotal.com/gui/url/c633102e64060e3becff5c4c919af825694a0a2df38d59302af76307541dee3f) *(0/92 malicious)*
* **IP Resolutions**:
  * [172.67.220.190](https://www.virustotal.com/gui/ip-address/172.67.220.190), [104.21.45.241](https://www.virustotal.com/gui/ip-address/104.21.45.241) *(Cloudflare)*
  * [18.134.64.22](https://www.virustotal.com/gui/ip-address/18.134.64.22) *(AWS)*, [35.246.118.96](https://www.virustotal.com/gui/ip-address/35.246.118.96) *(GCP)*, [35.189.66.14](https://www.virustotal.com/gui/ip-address/35.189.66.14) *(GCP)*
* **Mapped Subdomains**:
  * [screenspace.ac.uk](https://www.virustotal.com/gui/domain/screenspace.ac.uk)
  * [moodle.screenspace.ac.uk](https://www.virustotal.com/gui/domain/moodle.screenspace.ac.uk)
  * [ssserv.screenspace.ac.uk](https://www.virustotal.com/gui/domain/ssserv.screenspace.ac.uk)
  * [mailgate.screenspace.ac.uk](https://www.virustotal.com/gui/domain/mailgate.screenspace.ac.uk)
  * [mailer.screenspace.ac.uk](https://www.virustotal.com/gui/domain/mailer.screenspace.ac.uk)
  * [po.screenspace.ac.uk](https://www.virustotal.com/gui/domain/po.screenspace.ac.uk)
  * [mail8.screenspace.ac.uk](https://www.virustotal.com/gui/domain/mail8.screenspace.ac.uk)
  * [relay1.screenspace.ac.uk](https://www.virustotal.com/gui/domain/relay1.screenspace.ac.uk)
  * [mailx.screenspace.ac.uk](https://www.virustotal.com/gui/domain/mailx.screenspace.ac.uk)
  * [gateway.screenspace.ac.uk](https://www.virustotal.com/gui/domain/gateway.screenspace.ac.uk)
  * [m.screenspace.ac.uk](https://www.virustotal.com/gui/domain/m.screenspace.ac.uk)
  * [mx2.screenspace.ac.uk](https://www.virustotal.com/gui/domain/mx2.screenspace.ac.uk)
  * [gw.screenspace.ac.uk](https://www.virustotal.com/gui/domain/gw.screenspace.ac.uk)
  * [pop3.screenspace.ac.uk](https://www.virustotal.com/gui/domain/pop3.screenspace.ac.uk)
  * [smtpauth.screenspace.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.screenspace.ac.uk)

---

## Target (DOMAIN): [metfilm.ac.uk](https://www.virustotal.com/gui/domain/metfilm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [172.67.180.67](https://www.virustotal.com/gui/ip-address/172.67.180.67) *(Date: 2024-11-26)*
  - [104.21.18.38](https://www.virustotal.com/gui/ip-address/104.21.18.38) *(Date: 2024-11-26)*
  - [62.233.121.5](https://www.virustotal.com/gui/ip-address/62.233.121.5) *(Date: 2019-12-04)*
- **Subdomains**:
  - [links.metfilm.ac.uk](https://www.virustotal.com/gui/domain/links.metfilm.ac.uk)
  - [dns.metfilm.ac.uk](https://www.virustotal.com/gui/domain/dns.metfilm.ac.uk)
  - [mail12.metfilm.ac.uk](https://www.virustotal.com/gui/domain/mail12.metfilm.ac.uk)
  - [authsmtp.metfilm.ac.uk](https://www.virustotal.com/gui/domain/authsmtp.metfilm.ac.uk)
  - [webmail.metfilm.ac.uk](https://www.virustotal.com/gui/domain/webmail.metfilm.ac.uk)
  - [mailhost.metfilm.ac.uk](https://www.virustotal.com/gui/domain/mailhost.metfilm.ac.uk)
  - [mx4.metfilm.ac.uk](https://www.virustotal.com/gui/domain/mx4.metfilm.ac.uk)
  - [relay2.metfilm.ac.uk](https://www.virustotal.com/gui/domain/relay2.metfilm.ac.uk)
  - [box.metfilm.ac.uk](https://www.virustotal.com/gui/domain/box.metfilm.ac.uk)
  - [www.metfilm.ac.uk](https://www.virustotal.com/gui/domain/www.metfilm.ac.uk)
---
## Target (DOMAIN): [metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/metfilmschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.metfilmschool.ac.uk/](https://www.virustotal.com/gui/url/9c185737f4b89c7d20bc3f3448b28964b46f4a203c23da5340e5ae16fe4b3c40) *(Verdict: 0/92 malicious)*
  - [http://metfilmschool.ac.uk/](https://www.virustotal.com/gui/url/ae6ced8fd11793e65f138cd6dabcf1d78266d0ca61b27a156f7b6c76c010be92) *(Verdict: 0/92 malicious)*
  - [http://autodiscover.metfilmschool.ac.uk/](https://www.virustotal.com/gui/url/bb7878727a4b405fcbf5bc44596f231beff7c0dc2bf6e57c731934200fb654cc) *(Verdict: 0/95 malicious)*
  - [https://metfilmschool.ac.uk/](https://www.virustotal.com/gui/url/6411684476882a5d89e6d08410f7589707824a7f10cc00400e4a5c9a2b623d70) *(Verdict: 0/92 malicious)*
  - [http://www.metfilmschool.ac.uk/](https://www.virustotal.com/gui/url/34f660c1223d50ab8970a0a7aba86f1ff3d62ea1b15df68022bb34cd3d4c2002) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.90.36](https://www.virustotal.com/gui/ip-address/104.21.90.36) *(Date: 2025-09-24)*
  - [172.67.194.138](https://www.virustotal.com/gui/ip-address/172.67.194.138) *(Date: 2025-09-24)*
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-06-02)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2025-06-01)*
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2025-05-31)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-05-29)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-05-28)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-05-27)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-02-27)*
  - [18.134.64.22](https://www.virustotal.com/gui/ip-address/18.134.64.22) *(Date: 2024-09-11)*
  - [192.124.249.184](https://www.virustotal.com/gui/ip-address/192.124.249.184) *(Date: 2022-09-14)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2022-02-25)*
  - [35.189.66.14](https://www.virustotal.com/gui/ip-address/35.189.66.14) *(Date: 2019-11-27)*
  - [134.213.217.189](https://www.virustotal.com/gui/ip-address/134.213.217.189) *(Date: 2016-06-30)*
  - [45.33.22.29](https://www.virustotal.com/gui/ip-address/45.33.22.29) *(Date: 2016-06-29)*
- **Subdomains**:
  - [links.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/links.metfilmschool.ac.uk)
  - [build.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/build.metfilmschool.ac.uk)
  - [archive.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/archive.metfilmschool.ac.uk)
  - [staging.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/staging.metfilmschool.ac.uk)
  - [metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/metfilmschool.ac.uk)
  - [crm.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/crm.metfilmschool.ac.uk)
  - [1876595676473027618.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/1876595676473027618.metfilmschool.ac.uk)
  - [outmail.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/outmail.metfilmschool.ac.uk)
  - [mx5.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/mx5.metfilmschool.ac.uk)
  - [postmaster.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/postmaster.metfilmschool.ac.uk)
  - [mail12.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/mail12.metfilmschool.ac.uk)
  - [server.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/server.metfilmschool.ac.uk)
  - [mail4.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/mail4.metfilmschool.ac.uk)
  - [mailserver.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/mailserver.metfilmschool.ac.uk)
  - [smtpseguro.metfilmschool.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.metfilmschool.ac.uk)
---
## Target (DOMAIN): [screenspace.ac.uk](https://www.virustotal.com/gui/domain/screenspace.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://screenspace.ac.uk/](https://www.virustotal.com/gui/url/2bb99e715309331cb0036250487d7347ca8cf06b4e44207ed03cbed6357d0141) *(Verdict: 0/92 malicious)*
  - [https://screenspace.ac.uk/](https://www.virustotal.com/gui/url/c633102e64060e3becff5c4c919af825694a0a2df38d59302af76307541dee3f) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.220.190](https://www.virustotal.com/gui/ip-address/172.67.220.190) *(Date: 2025-03-31)*
  - [104.21.45.241](https://www.virustotal.com/gui/ip-address/104.21.45.241) *(Date: 2025-03-31)*
  - [18.134.64.22](https://www.virustotal.com/gui/ip-address/18.134.64.22) *(Date: 2022-09-14)*
  - [35.246.118.96](https://www.virustotal.com/gui/ip-address/35.246.118.96) *(Date: 2022-02-25)*
  - [35.189.66.14](https://www.virustotal.com/gui/ip-address/35.189.66.14) *(Date: 2019-11-24)*
- **Subdomains**:
  - [screenspace.ac.uk](https://www.virustotal.com/gui/domain/screenspace.ac.uk)
  - [moodle.screenspace.ac.uk](https://www.virustotal.com/gui/domain/moodle.screenspace.ac.uk)
  - [ssserv.screenspace.ac.uk](https://www.virustotal.com/gui/domain/ssserv.screenspace.ac.uk)
  - [mailgate.screenspace.ac.uk](https://www.virustotal.com/gui/domain/mailgate.screenspace.ac.uk)
  - [mailer.screenspace.ac.uk](https://www.virustotal.com/gui/domain/mailer.screenspace.ac.uk)
  - [po.screenspace.ac.uk](https://www.virustotal.com/gui/domain/po.screenspace.ac.uk)
  - [mail8.screenspace.ac.uk](https://www.virustotal.com/gui/domain/mail8.screenspace.ac.uk)
  - [relay1.screenspace.ac.uk](https://www.virustotal.com/gui/domain/relay1.screenspace.ac.uk)
  - [mailx.screenspace.ac.uk](https://www.virustotal.com/gui/domain/mailx.screenspace.ac.uk)
  - [gateway.screenspace.ac.uk](https://www.virustotal.com/gui/domain/gateway.screenspace.ac.uk)
  - [m.screenspace.ac.uk](https://www.virustotal.com/gui/domain/m.screenspace.ac.uk)
  - [mx2.screenspace.ac.uk](https://www.virustotal.com/gui/domain/mx2.screenspace.ac.uk)
  - [gw.screenspace.ac.uk](https://www.virustotal.com/gui/domain/gw.screenspace.ac.uk)
  - [pop3.screenspace.ac.uk](https://www.virustotal.com/gui/domain/pop3.screenspace.ac.uk)
  - [smtpauth.screenspace.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.screenspace.ac.uk)
---