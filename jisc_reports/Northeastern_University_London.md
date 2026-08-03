# GTI Analysis Report
Generated on: 2026-07-31 13:24:48


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Scope:** Domain and Infrastructure Analysis for Academic Entities ([nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk) and [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk))

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence assessment of the web infrastructure associated with Northeastern University London (formerly New College of the Humanities), operating under the primary domains [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk) and [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk). 

Based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI), both domains present an **UNDETECTED** security verdict with **0/91 security vendors flagging malicious activity**, corresponding to an overall **Severity Rating of NONE**. All associated subdomains, identity endpoints, and web resources assessed across both assets demonstrate clean reputation metrics.

### Key Telemetry Highlights:
* **Target Domain 1:** [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk) — Verdict: `0/91` (Undetected). Historical IP resolutions reveal migrations across AWS cloud services, DigitalOcean, and Fastly CDNs.
* **Target Domain 2:** [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk) — Verdict: `0/91` (Undetected). Primary infrastructure actively routes through modern cloud hosting platforms including Fastly ([151.101.130.159](https://www.virustotal.com/gui/ip-address/151.101.130.159)) and Cloudflare/AWS hosting ([141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10), [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)).
* **Cross-Domain Infrastructure Sharing:** The legacy domain [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk) and the current domain [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk) share common edge delivery infrastructure, specifically IP address [151.101.130.159](https://www.virustotal.com/gui/ip-address/151.101.130.159).

While zero active malware infections, command-and-control (C2) nodes, or malicious URL deployments were identified in this sample set, the presence of critical enterprise endpoints—such as Remote Access VPN ([vpn.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/vpn.nchlondon.ac.uk)), Identity Provider services ([idp.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/idp.nchlondon.ac.uk)), and credential validation tools ([credentials.nulondon.ac.uk](https://www.virustotal.com/gui/domain/credentials.nulondon.ac.uk))—represents an expanded external attack surface typical of higher education institutions.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based strictly on the submitted dataset, **no known APT (Advanced Persistent Threat) groups or cybercrime threat actors** (e.g., Cobalt Group, TA505, APT28) are currently attributed to or observed leveraging the infrastructure of [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk) or [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk). 

### Campaign Attribution
No active malicious campaigns (such as spear-phishing drives, credential harvesting operations, or drive-by download vectors) were detected across the analyzed URLs. All scanned endpoints—including HTTP and HTTPS variations of main portals and subdomains—were vetted by up to 97 security vendors with zero detections.

### Strategic Academic Sector Risk Context
Although no active threat campaigns are flagged in this dataset, higher education environments remain high-value targets for threat actors seeking:
1. **Credential Harvesting:** Targeting SSO and Shibboleth authentication portals such as [idp.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/idp.nchlondon.ac.uk) and [http://idp.nulondon.ac.uk/](https://www.virustotal.com/gui/url/4a186a60aa92d58a001d75ed02571d6f3fce2fcbcfe7ac5f14a01c3ddc568f09).
2. **Initial Access via Remote Services:** Attempting brute-force or exploit payloads against SSL-VPN or remote access endpoints like [vpn.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/vpn.nchlondon.ac.uk) and [remote.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/remote.nchlondon.ac.uk).
3. **Domain Brand Abuse / Typosquatting:** Exploiting the institutional transition from [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk) to [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk) for spear-phishing operations targeting staff and students.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Enforce Multi-Factor Authentication (MFA) & FIDO2/WebAuthn:**
   Ensure robust MFA is strictly enforced across sensitive authentication gateways including [idp.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/idp.nchlondon.ac.uk), [credentials.nulondon.ac.uk](https://www.virustotal.com/gui/domain/credentials.nulondon.ac.uk), and [vpn.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/vpn.nchlondon.ac.uk) to mitigate credential theft.

2. **Secure Legacy & Redirect Infrastructure:**
   Ensure legacy subdomains associated with [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk) (e.g., [mail.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/mail.nchlondon.ac.uk), [remote.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/remote.nchlondon.ac.uk)) are regularly audited for sub-domain takeover risks, outdated software versions, and orphaned DNS records.

3. **HTTP-to-HTTPS Redirection & HSTS Enforcement:**
   Ensure unencrypted HTTP requests (such as [http://nchlondon.ac.uk/](https://www.virustotal.com/gui/url/7f8fe60967f377b5f4538107bcec084209e62e3a0d711240f6a2a3e352497ca6) and [http://idp.nulondon.ac.uk/](https://www.virustotal.com/gui/url/4a186a60aa92d58a001d75ed02571d6f3fce2fcbcfe7ac5f14a01c3ddc568f09)) immediately resolve via HTTP Strict Transport Security (HSTS) to force encrypted communication.

### Proactive Threat Hunting YARA Rules

To defend against prospective credential harvesting attacks or webshell deployments targeting institutional web assets, deploy the following YARA rules within your Endpoint Detection and Response (EDR) and Web Application Firewall (WAF) environments:

```yara
rule Academic_Credential_Harvesting_Phish_Indicator {
    meta:
        description = "Detects phishing templates harvesting academic SSO and Identity Provider credentials"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Threat Hunting Baseline"
    strings:
        $s1 = "Identity Provider" ascii wide nocase
        $s2 = "Shibboleth Authentication" ascii wide nocase
        $s3 = "Single Sign-On" ascii wide nocase
        $p1 = "type=\"password\"" ascii wide nocase
        $p2 = "action=\"http" ascii wide nocase
        $phish_k1 = "login_submit" ascii wide nocase
        $phish_k2 = "user_session" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0x3C21444F or uint32(0) == 0x3C68746D
        and (2 of ($s*) and all of ($p*) and 1 of ($phish_k*))
}

rule Generic_PHP_Webshell_Academic_Targeting {
    meta:
        description = "Detects generic PHP webshell artifacts on web application hosts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii
        $func1 = "eval(base64_decode(" ascii wide
        $func2 = "system($_POST[" ascii wide
        $func3 = "shell_exec($_GET[" ascii wide
        $func4 = "passthru(" ascii wide
    condition:
        $php_tag at 0 and 1 of ($func*)
}
```

### Network Blocklist Candidates

> **Note:** Because all analyzed domain assets and IP resolutions currently evaluate as clean (`0/91` vendors), **no immediate blocking is recommended** for these institutional endpoints, as doing so would cause operational disruption to legitimate academic workflows. However, these assets should be maintained on a **Network Monitoring / SIEM Watchlist**.

#### Infrastructure Watchlist IPs (For Perimeter SIEM Monitoring):
* [3.131.150.69](https://www.virustotal.com/gui/ip-address/3.131.150.69) (AWS Cloud Hosting - Active Resolution)
* [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) (AWS / WAF Edge)
* [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) (AWS / WAF Edge)
* [151.101.130.159](https://www.virustotal.com/gui/ip-address/151.101.130.159) (Fastly CDN Infrastructure)
* [188.166.159.108](https://www.virustotal.com/gui/ip-address/188.166.159.108) (DigitalOcean Hosting - Historical)
* [188.166.203.69](https://www.virustotal.com/gui/ip-address/188.166.203.69) (DigitalOcean Hosting - Historical)
* [206.189.243.229](https://www.virustotal.com/gui/ip-address/206.189.243.229) (DigitalOcean Hosting - Historical)
* [167.99.17.74](https://www.virustotal.com/gui/ip-address/167.99.17.74) (DigitalOcean Hosting - Historical)
* [3.13.31.214](https://www.virustotal.com/gui/ip-address/3.13.31.214) (AWS - Historical)
* [50.31.225.93](https://www.virustotal.com/gui/ip-address/50.31.225.93) (SendGrid Mail Hosting - Historical)

---

## IV. Key Threats Identified

The assessed target data yielded zero malicious files or malicious IP/Domain verdicts. Below is the severity categorization matrix evaluating the exposed attack surface derived from the provided telemetry.

```
+--------------------------------------------------------------------------+
|                        SEVERITY BREAKDOWN MATRIX                         |
+-------------------+----------------------------------+-------------------+
| Severity Level    | Evaluated Assets / Categories    | Threat Count      |
+-------------------+----------------------------------+-------------------+
| CRITICAL          | Malicious File Hashes / Exploits | 0                 |
| HIGH              | Known Malicious URLs / C2 Nodes  | 0                 |
| MEDIUM            | Vulnerable Exposed Administrative| 0 (Monitored)     |
| LOW               | Public Authentication Gateways   | 0 (Informational) |
| NONE              | Clean Domains & Subdomains       | 28 Assets Clean   |
+-------------------+----------------------------------+-------------------+
```

### Detailed Attack Surface Analysis (Categorized by Risk Exposure)

#### 1. Critical Severity Threats
* **Findings:** None. Zero malicious binaries or payloads associated with [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk) or [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk).

#### 2. High Severity Threats
* **Findings:** None. Zero active C2 infrastructure, phishing hosts, or malware drop zones detected.

#### 3. Medium Severity Threats (Surface Vulnerability Potential)
* **Identity & Authentication Access Nodes:**
  * Endpoint: [idp.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/idp.nchlondon.ac.uk)
  * Endpoint: [http://idp.nulondon.ac.uk/](https://www.virustotal.com/gui/url/4a186a60aa92d58a001d75ed02571d6f3fce2fcbcfe7ac5f14a01c3ddc568f09)
  * Endpoint: [credentials.nulondon.ac.uk](https://www.virustotal.com/gui/domain/credentials.nulondon.ac.uk)
  * *Assessment:* Single Sign-On (SSO) and Identity Provider endpoints represent high-value targets for password spraying and Adversary-in-the-Middle (AiTM) phishing frameworks (e.g., Evilginx2). Although benign (`0/97` vendors flagging [http://idp.nulondon.ac.uk/](https://www.virustotal.com/gui/url/4a186a60aa92d58a001d75ed02571d6f3fce2fcbcfe7ac5f14a01c3ddc568f09)), these hosts must maintain strict rate limiting and conditional access policies.

* **Remote Network Access Services:**
  * Endpoint: [vpn.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/vpn.nchlondon.ac.uk)
  * Endpoint: [remote.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/remote.nchlondon.ac.uk)
  * *Assessment:* VPN gateways are persistent targets for CVE exploitation (e.g., Ivanti, Fortinet, Palo Alto vulnerabilities). Continuous patch management is required.

#### 4. Low / Informational Observations
* **Unencrypted HTTP URLs:**
  * [http://nchlondon.ac.uk/](https://www.virustotal.com/gui/url/7f8fe60967f377b5f4538107bcec084209e62e3a0d711240f6a2a3e352497ca6) (`0/92` vendor flags)
  * [http://canvas.nchlondon.ac.uk/](https://www.virustotal.com/gui/url/c4af7065ed48c765e0d5852fc3793c179232f2881b33c1885e9c17cde97b0b5f) (`0/97` vendor flags)
  * [http://academicsupport.nulondon.ac.uk/](https://www.virustotal.com/gui/url/97672425f8beaf416e8d462df90cf170394b090f5e5f8196f385d538f762d211) (`0/92` vendor flags)
  * [http://www.nulondon.ac.uk/](https://www.virustotal.com/gui/url/65cb861640a887ca57b09d30a58e056163d15246d23294f9b0691a286dbf227d) (`0/92` vendor flags)
  * [http://nulondon.ac.uk/](https://www.virustotal.com/gui/url/1989c16ef75cd50b7a495c11604154c1bd80665aeb12c826d31a01ff5ed2712a) (`0/92` vendor flags)
  * [http://reportandsupport.nulondon.ac.uk/](https://www.virustotal.com/gui/url/493a0f153906a430cb7e4f953d61ea313561cef297270e65ba81253f9a46347a) (`0/91` vendor flags)
  * [http://nulondon.ac.uk/masters](https://www.virustotal.com/gui/url/d8f7d76ea5d24a41fdcbd83499d244aef7513dac8042a8ef5fdb1887fa010f29) (`0/96` vendor flags)
  * *Assessment:* All unencrypted endpoints returned benign scores, but should enforce automated HTTPS upgrades.

---

## V. Undetected/Benign Observations

### Domain Architecture & Subdomain Inventory Analysis

Both [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk) and [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk) represent legitimized academic operations, featuring well-structured subdomains serving educational, administrative, and technological functions.

#### Analyzed Subdomains & Services for [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk):
1. [www.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/www.nchlondon.ac.uk) / [https://www.nchlondon.ac.uk/](https://www.virustotal.com/gui/url/f7df6f24ef7dd10b1147cc20a7debdac5e5102a768f4c7fc47978f69223be336) — Primary Public Web Portal (`0/92` vendors).
2. [canvas.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/canvas.nchlondon.ac.uk) / [https://canvas.nchlondon.ac.uk/](https://www.virustotal.com/gui/url/c5603a0d316c7a93961f72b79562e19bb4a7000b46aa7beb61f994f4caeb06ec) — Canvas Learning Management System (`0/97` vendors).
3. [elearning.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/elearning.nchlondon.ac.uk) — E-Learning Academic Portal.
4. [studentsupport.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/studentsupport.nchlondon.ac.uk) — Student Support Services.
5. [remote.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/remote.nchlondon.ac.uk) — Remote User Access Gateway.
6. [vpn.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/vpn.nchlondon.ac.uk) — SSL VPN Perimeter Access.
7. [mail.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/mail.nchlondon.ac.uk) — Corporate Mail Exchange Gateway.
8. [digitaltransformation.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/digitaltransformation.nchlondon.ac.uk) — Institutional Strategy & IT Resource Node.
9. [selfservice.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/selfservice.nchlondon.ac.uk) — User Self-Service Portal.
10. [idp.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/idp.nchlondon.ac.uk) — Identity Provider Authentication Host.
11. [info.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/info.nchlondon.ac.uk) — Public Information Endpoint.
12. [print.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/print.nchlondon.ac.uk) — Network Printing Infrastructure Gateway.

#### Analyzed Subdomains & Services for [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk):
1. [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk) / [https://nulondon.ac.uk/](https://www.virustotal.com/gui/url/080cca3e2b3e5ba6d3e4990717225f0dd2c029a742a7ea98b71e98bea5680fec) — Primary Domain Apex (`0/92` vendors).
2. [https://www.nulondon.ac.uk/](https://www.virustotal.com/gui/url/3285b1e6c4f8be6e6600821f64ce8b94ad4867a25fa0e7ebc9c5cccc4aec5fa3) — Primary Public Web Interface (`0/92` vendors).
3. [academicsupport.nulondon.ac.uk](https://www.virustotal.com/gui/domain/academicsupport.nulondon.ac.uk) — Academic Advising Node (`0/92` vendors).
4. [studentsupport.nulondon.ac.uk](https://www.virustotal.com/gui/domain/studentsupport.nulondon.ac.uk) — Student Services Portal.
5. [credentials.nulondon.ac.uk](https://www.virustotal.com/gui/domain/credentials.nulondon.ac.uk) — Credential Management & Password Reset Gateway.
6. [autodiscover.nulondon.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nulondon.ac.uk) — Microsoft Exchange / Office 365 Auto-Configuration Endpoint.
7. [visacompliance.nulondon.ac.uk](https://www.virustotal.com/gui/domain/visacompliance.nulondon.ac.uk) — International Student Visa & Compliance Portal.
8. [print.nulondon.ac.uk](https://www.virustotal.com/gui/domain/print.nulondon.ac.uk) — Managed Print System.
9. [reportandsupport.nulondon.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.nulondon.ac.uk) — Safeguarding & Incident Reporting Node (`0/91` vendors).
10. [info.nulondon.ac.uk](https://www.virustotal.com/gui/domain/info.nulondon.ac.uk) — Public Institutional Endpoint.
11. [catalogue.nulondon.ac.uk](https://www.virustotal.com/gui/domain/catalogue.nulondon.ac.uk) — Course & Library Catalogue Endpoint.
12. [housing.nulondon.ac.uk](https://www.virustotal.com/gui/domain/housing.nulondon.ac.uk) — Accommodation & Residence Management.
13. [track.nulondon.ac.uk](https://www.virustotal.com/gui/domain/track.nulondon.ac.uk) — Application Tracking Gateway.
14. [celcat.nulondon.ac.uk](https://www.virustotal.com/gui/domain/celcat.nulondon.ac.uk) — CELCAT Timetabling & Scheduling Portal.
15. [elearning.nulondon.ac.uk](https://www.virustotal.com/gui/domain/elearning.nulondon.ac.uk) — Online Learning Portal.
16. [residenceservices.nulondon.ac.uk](https://www.virustotal.com/gui/domain/residenceservices.nulondon.ac.uk) — Student Residence Management Interface.
17. [https://nulondon.ac.uk/student-life/life-in-london/student-support/contact-us/](https://www.virustotal.com/gui/url/b99fb7036fc37f082de6f8bf4c3f4609d5b79a9e7de04bbd1485c12cf32a4f3d) — Support Contact Page (`0/97` vendors).

### Infrastructure Resolutions Analysis

Historical and current IP mapping demonstrates a standard migration from dedicated VPS hosters (e.g., DigitalOcean) to high-availability Enterprise Cloud Infrastructure and Content Delivery Networks (AWS and Fastly).

```
+-------------------+---------------------+--------------------+-------------------------------+
| RESOLVED IP       | TARGET ASSOC.       | HISTORICAL DATE    | PROVIDER / INFRASTRUCTURE     |
+-------------------+---------------------+--------------------+-------------------------------+
| 3.131.150.69      | nchlondon.ac.uk     | 2026-03-10         | Amazon Web Services (AWS)     |
| 141.193.213.11    | nulondon.ac.uk      | 2025-04-04         | AWS / Cloudflare Edge         |
| 141.193.213.10    | nulondon.ac.uk      | 2025-04-04         | AWS / Cloudflare Edge         |
| 151.101.130.159   | nchlondon / nulondon| 2022-09-10/10-25   | Fastly CDN (Shared Edge)      |
| 188.166.159.108   | nchlondon.ac.uk     | 2019-11-25         | DigitalOcean                  |
| 3.13.31.214       | nchlondon.ac.uk     | 2019-07-10         | Amazon Web Services (AWS)     |
| 188.166.203.69    | nchlondon.ac.uk     | 2019-06-06         | DigitalOcean                  |
| 206.189.243.229   | nchlondon.ac.uk     | 2019-03-30         | DigitalOcean                  |
| 167.99.17.74      | nchlondon.ac.uk     | 2018-09-13         | DigitalOcean                  |
| 50.31.225.93      | nchlondon.ac.uk     | 2016-02-23         | SendGrid (Email Relay)        |
+-------------------+---------------------+--------------------+-------------------------------+
```

### Strategic Conclusion
Both target domains maintain a **clean threat profile** across global threat intelligence engines. No reactive containment actions (such as domain sinkholing or perimeter IP blocking) are required. Cyber Security Operations Center (CSOC) teams should focus on proactive attack surface management, ensuring secure TLS/SSL implementations across all subdomains and strict access governance on all authentication portals.

---

## Target (DOMAIN): [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.nchlondon.ac.uk/](https://www.virustotal.com/gui/url/f7df6f24ef7dd10b1147cc20a7debdac5e5102a768f4c7fc47978f69223be336) *(Verdict: 0/92 malicious)*
  - [http://nchlondon.ac.uk/](https://www.virustotal.com/gui/url/7f8fe60967f377b5f4538107bcec084209e62e3a0d711240f6a2a3e352497ca6) *(Verdict: 0/92 malicious)*
  - [https://nchlondon.ac.uk/](https://www.virustotal.com/gui/url/918c8cd3f87abd46c7015e3042621f7039513fbbd167cc1d21d943fbd30c2260) *(Verdict: 0/92 malicious)*
  - [https://canvas.nchlondon.ac.uk/](https://www.virustotal.com/gui/url/c5603a0d316c7a93961f72b79562e19bb4a7000b46aa7beb61f994f4caeb06ec) *(Verdict: 0/97 malicious)*
  - [http://canvas.nchlondon.ac.uk/](https://www.virustotal.com/gui/url/c4af7065ed48c765e0d5852fc3793c179232f2881b33c1885e9c17cde97b0b5f) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [3.131.150.69](https://www.virustotal.com/gui/ip-address/3.131.150.69) *(Date: 2026-03-10)*
  - [151.101.130.159](https://www.virustotal.com/gui/ip-address/151.101.130.159) *(Date: 2022-09-10)*
  - [188.166.159.108](https://www.virustotal.com/gui/ip-address/188.166.159.108) *(Date: 2019-11-25)*
  - [3.13.31.214](https://www.virustotal.com/gui/ip-address/3.13.31.214) *(Date: 2019-07-10)*
  - [188.166.203.69](https://www.virustotal.com/gui/ip-address/188.166.203.69) *(Date: 2019-06-06)*
  - [206.189.243.229](https://www.virustotal.com/gui/ip-address/206.189.243.229) *(Date: 2019-03-30)*
  - [167.99.17.74](https://www.virustotal.com/gui/ip-address/167.99.17.74) *(Date: 2018-09-13)*
  - [50.31.225.93](https://www.virustotal.com/gui/ip-address/50.31.225.93) *(Date: 2016-02-23)*
- **Subdomains**:
  - [canvas.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/canvas.nchlondon.ac.uk)
  - [studentsupport.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/studentsupport.nchlondon.ac.uk)
  - [elearning.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/elearning.nchlondon.ac.uk)
  - [remote.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/remote.nchlondon.ac.uk)
  - [vpn.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/vpn.nchlondon.ac.uk)
  - [mail.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/mail.nchlondon.ac.uk)
  - [digitaltransformation.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/digitaltransformation.nchlondon.ac.uk)
  - [selfservice.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/selfservice.nchlondon.ac.uk)
  - [nchlondon.ac.uk](https://www.virustotal.com/gui/domain/nchlondon.ac.uk)
  - [idp.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/idp.nchlondon.ac.uk)
  - [info.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/info.nchlondon.ac.uk)
  - [print.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/print.nchlondon.ac.uk)
  - [www.nchlondon.ac.uk](https://www.virustotal.com/gui/domain/www.nchlondon.ac.uk)
---
## Target (DOMAIN): [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://academicsupport.nulondon.ac.uk/](https://www.virustotal.com/gui/url/97672425f8beaf416e8d462df90cf170394b090f5e5f8196f385d538f762d211) *(Verdict: 0/92 malicious)*
  - [https://www.nulondon.ac.uk/](https://www.virustotal.com/gui/url/3285b1e6c4f8be6e6600821f64ce8b94ad4867a25fa0e7ebc9c5cccc4aec5fa3) *(Verdict: 0/92 malicious)*
  - [https://nulondon.ac.uk/](https://www.virustotal.com/gui/url/080cca3e2b3e5ba6d3e4990717225f0dd2c029a742a7ea98b71e98bea5680fec) *(Verdict: 0/92 malicious)*
  - [http://www.nulondon.ac.uk/](https://www.virustotal.com/gui/url/65cb861640a887ca57b09d30a58e056163d15246d23294f9b0691a286dbf227d) *(Verdict: 0/92 malicious)*
  - [http://idp.nulondon.ac.uk/](https://www.virustotal.com/gui/url/4a186a60aa92d58a001d75ed02571d6f3fce2fcbcfe7ac5f14a01c3ddc568f09) *(Verdict: 0/97 malicious)*
  - [http://nulondon.ac.uk/](https://www.virustotal.com/gui/url/1989c16ef75cd50b7a495c11604154c1bd80665aeb12c826d31a01ff5ed2712a) *(Verdict: 0/92 malicious)*
  - [https://nulondon.ac.uk/student-life/life-in-london/student-support/contact-us/](https://www.virustotal.com/gui/url/b99fb7036fc37f082de6f8bf4c3f4609d5b79a9e7de04bbd1485c12cf32a4f3d) *(Verdict: 0/97 malicious)*
  - [http://reportandsupport.nulondon.ac.uk/](https://www.virustotal.com/gui/url/493a0f153906a430cb7e4f953d61ea313561cef297270e65ba81253f9a46347a) *(Verdict: 0/91 malicious)*
  - [http://nulondon.ac.uk/masters](https://www.virustotal.com/gui/url/d8f7d76ea5d24a41fdcbd83499d244aef7513dac8042a8ef5fdb1887fa010f29) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2025-04-04)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2025-04-04)*
  - [151.101.130.159](https://www.virustotal.com/gui/ip-address/151.101.130.159) *(Date: 2022-10-25)*
- **Subdomains**:
  - [credentials.nulondon.ac.uk](https://www.virustotal.com/gui/domain/credentials.nulondon.ac.uk)
  - [autodiscover.nulondon.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nulondon.ac.uk)
  - [visacompliance.nulondon.ac.uk](https://www.virustotal.com/gui/domain/visacompliance.nulondon.ac.uk)
  - [print.nulondon.ac.uk](https://www.virustotal.com/gui/domain/print.nulondon.ac.uk)
  - [reportandsupport.nulondon.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.nulondon.ac.uk)
  - [info.nulondon.ac.uk](https://www.virustotal.com/gui/domain/info.nulondon.ac.uk)
  - [catalogue.nulondon.ac.uk](https://www.virustotal.com/gui/domain/catalogue.nulondon.ac.uk)
  - [nulondon.ac.uk](https://www.virustotal.com/gui/domain/nulondon.ac.uk)
  - [housing.nulondon.ac.uk](https://www.virustotal.com/gui/domain/housing.nulondon.ac.uk)
  - [track.nulondon.ac.uk](https://www.virustotal.com/gui/domain/track.nulondon.ac.uk)
  - [celcat.nulondon.ac.uk](https://www.virustotal.com/gui/domain/celcat.nulondon.ac.uk)
  - [elearning.nulondon.ac.uk](https://www.virustotal.com/gui/domain/elearning.nulondon.ac.uk)
  - [residenceservices.nulondon.ac.uk](https://www.virustotal.com/gui/domain/residenceservices.nulondon.ac.uk)
  - [academicsupport.nulondon.ac.uk](https://www.virustotal.com/gui/domain/academicsupport.nulondon.ac.uk)
  - [studentsupport.nulondon.ac.uk](https://www.virustotal.com/gui/domain/studentsupport.nulondon.ac.uk)
---