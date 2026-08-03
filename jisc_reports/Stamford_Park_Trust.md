# GTI Analysis Report
Generated on: 2026-07-31 13:36:49


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT: GLOBAL THREAT INTELLIGENCE EVALUATION

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Evaluation:** July 31, 2026  
**Scope of Assessment:** Domain Infrastructure Analysis for Stamford Park Trust and Associated Educational Entities

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted against three primary domain targets representing UK educational sector infrastructure: **[asfc.ac.uk](https://www.virustotal.com/gui/domain/asfc.ac.uk)** (Ashton Sixth Form College), **[spt.ac.uk](https://www.virustotal.com/gui/domain/spt.ac.uk)** (Stamford Park Trust core domain), and **[stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/stamfordparktrust.ac.uk)** (Stamford Park Trust web portal). 

Based on aggregated global security vendor telemetry from VirusTotal and Google Threat Intelligence (GTI), all three targeted domain assets yielded an assessment verdict of **UNDETECTED** with **0 out of 91** security vendor detections and an overall risk severity of **NONE**. A total of 23 associated URLs, 8 historic/active IP resolutions, and 21 subdomains were analyzed across the target environment.

While zero malicious indicators or compromised artifacts were identified within the evaluated dataset, the structural attack surface includes critical infrastructure endpoints—such as Remote Desktop Services (RDS), Virtual Private Network (VPN) gateways, Single Sign-On (SSO) Shibboleth authenticators, and Exchange server interfaces. The overall operational posture of these assets is clean, but continuous perimeter monitoring and identity governance are recommended to mitigate inherent risk vectors associated with public-facing educational infrastructure.

---

## II. Threat Actors and Campaigns

Based strictly on current threat intelligence telemetry, **no active Threat Actors or specific malicious Campaigns** were identified or linked to [asfc.ac.uk](https://www.virustotal.com/gui/domain/asfc.ac.uk), [spt.ac.uk](https://www.virustotal.com/gui/domain/spt.ac.uk), or [stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/stamfordparktrust.ac.uk).

### Attack Surface & Sector-Specific Vulnerability Context
Although no specific threat actors (e.g., APT groups or ransomware affiliates) have targeted these domains in the evaluated dataset, the exposed infrastructure features high-value targets commonly prioritized by cyber threat actors operating within the academic sector:

1. **Remote Access & Identity Endpoints:**
   - VPN Gateways: Subdomains [alwaysonvpn-spt.spt.ac.uk](https://www.virustotal.com/gui/domain/alwaysonvpn-spt.spt.ac.uk) and [alwaysonvpn.stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/alwaysonvpn.stamfordparktrust.ac.uk) represent primary remote connectivity interfaces. Threat actors targeting academic institutions routinely perform credential-stuffing and initial-access operations against such endpoints.
   - Remote Desktop Services: Endpoints [lhsrds.spt.ac.uk](https://www.virustotal.com/gui/domain/lhsrds.spt.ac.uk), [rshsrds.spt.ac.uk](https://www.virustotal.com/gui/domain/rshsrds.spt.ac.uk), [remoteaccess.asfc.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.asfc.ac.uk), and [remote.asfc.ac.uk](https://www.virustotal.com/gui/domain/remote.asfc.ac.uk) expose remote desktop infrastructure, which requires stringent brute-force mitigation and multi-factor authentication.

2. **Enterprise Communications & Collaboration Portals:**
   - Microsoft Exchange and O365 integration points, including [exchange.asfc.ac.uk](https://www.virustotal.com/gui/domain/exchange.asfc.ac.uk), [autodiscover.asfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.asfc.ac.uk), [msoid.asfc.ac.uk](https://www.virustotal.com/gui/domain/msoid.asfc.ac.uk), and [sharepoint.asfc.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.asfc.ac.uk), present potential vectors for Business Email Compromise (BEC) or OAuth token abuse if unprotected.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Harden Exposed Remote Gateways:** Enforce strict Multi-Factor Authentication (MFA) and conditional access policies across all identified remote gateways, specifically [alwaysonvpn-spt.spt.ac.uk](https://www.virustotal.com/gui/domain/alwaysonvpn-spt.spt.ac.uk), [alwaysonvpn.stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/alwaysonvpn.stamfordparktrust.ac.uk), [remote.asfc.ac.uk](https://www.virustotal.com/gui/domain/remote.asfc.ac.uk), and [remoteaccess.asfc.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.asfc.ac.uk).
2. **Restrict Remote Desktop Protocol (RDP) Access:** Ensure that RDS subdomains such as [lhsrds.spt.ac.uk](https://www.virustotal.com/gui/domain/lhsrds.spt.ac.uk) and [rshsrds.spt.ac.uk](https://www.virustotal.com/gui/domain/rshsrds.spt.ac.uk) are placed behind network access control lists (ACLs) or web application firewalls (WAFs) to prevent unauthorized direct RDP connections.
3. **Audit Legacy/Test Environments:** Decommission or secure non-production subdomains such as [cedartest2.asfc.ac.uk](https://www.virustotal.com/gui/domain/cedartest2.asfc.ac.uk) and internal aliases such as [localhost.asfc.ac.uk](https://www.virustotal.com/gui/domain/localhost.asfc.ac.uk) to minimize unnecessary internet exposure.
4. **Log & Audit Network Infrastructure:** Implement SIEM logging and behavior monitoring for network traffic resolving to underlying host IPs ([185.230.220.81](https://www.virustotal.com/gui/ip-address/185.230.220.81), [185.230.220.80](https://www.virustotal.com/gui/ip-address/185.230.220.80), [83.223.105.160](https://www.virustotal.com/gui/ip-address/83.223.105.160), [83.223.105.161](https://www.virustotal.com/gui/ip-address/83.223.105.161), [45.157.40.246](https://www.virustotal.com/gui/ip-address/45.157.40.246), [45.157.41.64](https://www.virustotal.com/gui/ip-address/45.157.41.64), [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54), and [212.219.47.200](https://www.virustotal.com/gui/ip-address/212.219.47.200)).

### Proactive Detection Rules (YARA)

To proactively defend server environments hosting educational web applications against web shell intrusions and unauthorized file modifications, deploy the following YARA detection syntax:

```yara
rule Generic_Academic_WebShell_Hunting {
    meta:
        description = "Detects generic web shell payloads targeting ASPX/PHP server infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "High"
        reference = "Internal Threat Intelligence Baseline"
    strings:
        $php_shell = "<?php system($_REQUEST[" ascii wide
        $aspx_shell = "<%@ Page Language=\"C#\" %>" ascii wide
        $cmd_exec = "ProcessStartInfo" ascii wide
        $eval_base64 = "eval(base64_decode(" ascii wide
        $passthru = "passthru(" ascii wide
    condition:
        uint16(0) == 0x3F3C or uint16(0) == 0x253C or 2 of ($*)
}
```

```yara
rule Suspicious_Remote_Access_Artifact {
    meta:
        description = "Detects suspicious execution artifacts associated with remote access session hijacking"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $rdp_clip = "rdpclip.exe" ascii wide nocase
        $mstsc_cmd = "mstsc.exe /v:" ascii wide nocase
        $vpn_tunnel = "AlwaysOnVPN" ascii wide nocase
    condition:
        any of ($*)
}
```

### Network Blocklist & Monitoring Candidates

*Note: As 0 vendors flagged the infrastructure as malicious, direct perimeter blocking is not immediately required. However, the following IPs and domains should be placed on a **High-Priority SIEM Telemetry & Audit Watchlist** for anomalies:*

* **Domain Infrastructure Watchlist:**
  * [asfc.ac.uk](https://www.virustotal.com/gui/domain/asfc.ac.uk)
  * [spt.ac.uk](https://www.virustotal.com/gui/domain/spt.ac.uk)
  * [stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/stamfordparktrust.ac.uk)
* **IP Address Resolution Watchlist:**
  * [185.230.220.81](https://www.virustotal.com/gui/ip-address/185.230.220.81) (Wix / Web Hosting)
  * [185.230.220.80](https://www.virustotal.com/gui/ip-address/185.230.220.80) (Wix / Web Hosting)
  * [83.223.105.160](https://www.virustotal.com/gui/ip-address/83.223.105.160) (Web Hosting)
  * [83.223.105.161](https://www.virustotal.com/gui/ip-address/83.223.105.161) (Web Hosting)
  * [45.157.40.246](https://www.virustotal.com/gui/ip-address/45.157.40.246)
  * [45.157.41.64](https://www.virustotal.com/gui/ip-address/45.157.41.64)
  * [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) (OVH Hosting)
  * [212.219.47.200](https://www.virustotal.com/gui/ip-address/212.219.47.200) (JANET / UK Academic Network)

---

## IV. Key Threats Identified

A breakdown of identified threat severity based on aggregated GTI vendor telemetry:

### Critical Severity Threats
*No critical severity files, malware samples, or operational threats were detected in the telemetry.*

### High Severity Threats
*No high severity files, malware samples, or operational threats were detected in the telemetry.*

### Medium / Low Severity Threats
*No malicious files or URLs were detected.*

### Structural Attack Surface Risk Assessment
While no software vulnerabilities or active malintent were detected by security vendors, operational structural risks exist due to public exposure of key subdomains:

| Risk Category | Asset / Subdomain | Assessment & Impact |
| :--- | :--- | :--- |
| **Identity & Authentication** | [http://srvshibboleth.asfc.ac.uk/](https://www.virustotal.com/gui/url/1c3de76059cce2102f903209e1252cad34bce9353f0fdaed0372fcad8c306abf)<br>[sip.asfc.ac.uk](https://www.virustotal.com/gui/domain/sip.asfc.ac.uk)<br>[msoid.asfc.ac.uk](https://www.virustotal.com/gui/domain/msoid.asfc.ac.uk) | Exposes authentication infrastructure (Shibboleth SSO, SIP, and Microsoft Identity Federation). Vulnerable to password spraying and authentication bypass if not enforcing MFA. |
| **Remote Access & Gateway** | [alwaysonvpn-spt.spt.ac.uk](https://www.virustotal.com/gui/domain/alwaysonvpn-spt.spt.ac.uk)<br>[alwaysonvpn.stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/alwaysonvpn.stamfordparktrust.ac.uk)<br>[lhsrds.spt.ac.uk](https://www.virustotal.com/gui/domain/lhsrds.spt.ac.uk)<br>[rshsrds.spt.ac.uk](https://www.virustotal.com/gui/domain/rshsrds.spt.ac.uk)<br>[remoteaccess.asfc.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.asfc.ac.uk)<br>[remote.asfc.ac.uk](https://www.virustotal.com/gui/domain/remote.asfc.ac.uk) | VPN endpoints and Remote Desktop Services host direct remote connectivity into internal networks. High-value targets for initial access brokers. |
| **Enterprise Management & Apps** | [proportal.asfc.ac.uk](https://www.virustotal.com/gui/domain/proportal.asfc.ac.uk)<br>[reports.asfc.ac.uk](https://www.virustotal.com/gui/domain/reports.asfc.ac.uk)<br>[cedartest2.asfc.ac.uk](https://www.virustotal.com/gui/domain/cedartest2.asfc.ac.uk)<br>[exchange.asfc.ac.uk](https://www.virustotal.com/gui/domain/exchange.asfc.ac.uk) | Internal management tools, reporting dashboards, test environments, and mail servers exposed to the open web. |

---

## V. Undetected/Benign Observations

All 23 evaluated URLs and associated domain services returned completely clean verdicts across security vendors. Below is the detailed inventory and operational context of these benign resources.

### 1. Ashton Sixth Form College ([asfc.ac.uk](https://www.virustotal.com/gui/domain/asfc.ac.uk))
- **Domain Status:** 0/91 Malicious Detections.
- **Active & Historical IP Resolutions:**
  - [185.230.220.81](https://www.virustotal.com/gui/ip-address/185.230.220.81) (Resolved on 2026-02-19)
  - [83.223.105.160](https://www.virustotal.com/gui/ip-address/83.223.105.160) (Resolved on 2025-02-24)
  - [45.157.40.246](https://www.virustotal.com/gui/ip-address/45.157.40.246) (Resolved on 2024-10-22)
  - [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) (Resolved on 2019-11-30)
- **Verified Benign Web URLs:**
  - Web roots and SSL endpoints: [http://www.asfc.ac.uk/](https://www.virustotal.com/gui/url/1d8fb5d5aa4b950d6f63b9ba8a902c6b13f10a938bb74824f1944b576810b955) (0/92), [http://asfc.ac.uk/](https://www.virustotal.com/gui/url/184b4c7447a350eaef4f7c2a03c9f2f5a09315f5ad583d69310a1afb9019ad60) (0/92), [https://www.asfc.ac.uk/](https://www.virustotal.com/gui/url/c85d5a8c446fb7438bda142e45f3b3171594e760a34e0601a40a444373565e5e) (0/95), and [https://asfc.ac.uk/](https://www.virustotal.com/gui/url/441634d29523010fd768e632d1a2eb312c333be44664975cf1cf9233657e4c6e) (0/92).
  - Internal application portals: [http://srvshibboleth.asfc.ac.uk/](https://www.virustotal.com/gui/url/1c3de76059cce2102f903209e1252cad34bce9353f0fdaed0372fcad8c306abf) (0/93), [https://estream.asfc.ac.uk/](https://www.virustotal.com/gui/url/87ba2fc713c3c718567986a59638dcb1b98c0d22963b8c1b71448bcc003e7eb8) (0/98), and [https://cedar.asfc.ac.uk/](https://www.virustotal.com/gui/url/0e6dc6d79e89f789b37d77382020c2822544451dd45b2467935baee5cd97d46e) (0/96).
  - Public academic pages: [https://asfc.ac.uk/apply/entry-requirements](https://www.virustotal.com/gui/url/5e979bc87f91c40eb2c424f1398bcf9e9cc654dd8b66229c8dd77bb8020c518d) (0/92), [https://asfc.ac.uk/student-life/realising-aspirations](https://www.virustotal.com/gui/url/161be87b95870c417101ad562cae6f22d4f9ccad8f5abc0962f4b4da0e99e95e) (0/90), [https://asfc.ac.uk/initial-assignments](https://www.virustotal.com/gui/url/7eef4783dce56b7506cc5be883dc66f457bf03c128a89dd38a28246ec8810418) (0/90), [https://asfc.ac.uk/about-us/parents-and-carers](https://www.virustotal.com/gui/url/7a38b7ba322c06eb209cdbc1b6bf5b0d557f66a8fd84f7e58873694cfc61842f) (0/90), [https://asfc.ac.uk/courses/full-time-vocational-level-3/forensic-science](https://www.virustotal.com/gui/url/9df3893ae6c63b7bbeb552b9d8debaf27a1e191c8ce0dc7307675e797c3eaa00) (0/83), and [https://asfc.ac.uk/courses/vocational-a-level-equivalent/applied-science](https://www.virustotal.com/gui/url/0c608fad6991f83cad1c2b1c68e999ba0f0c27c00eabccac0da44f592ea7d2eb) (0/79).
- **Subdomain Inventory:**
  - Test & Staging: [cedartest2.asfc.ac.uk](https://www.virustotal.com/gui/domain/cedartest2.asfc.ac.uk), [localhost.asfc.ac.uk](https://www.virustotal.com/gui/domain/localhost.asfc.ac.uk).
  - Enterprise/O365 & Comms: [enterpriseregistration.asfc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.asfc.ac.uk), [msoid.asfc.ac.uk](https://www.virustotal.com/gui/domain/msoid.asfc.ac.uk), [lyncdiscover.asfc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.asfc.ac.uk), [enterpriseenrollment.asfc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.asfc.ac.uk), [sip.asfc.ac.uk](https://www.virustotal.com/gui/domain/sip.asfc.ac.uk), [exchange.asfc.ac.uk](https://www.virustotal.com/gui/domain/exchange.asfc.ac.uk), [autodiscover.asfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.asfc.ac.uk), [sharepoint.asfc.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.asfc.ac.uk).
  - Internal Systems: [reports.asfc.ac.uk](https://www.virustotal.com/gui/domain/reports.asfc.ac.uk), [proportal.asfc.ac.uk](https://www.virustotal.com/gui/domain/proportal.asfc.ac.uk), [remoteaccess.asfc.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.asfc.ac.uk), [remote.asfc.ac.uk](https://www.virustotal.com/gui/domain/remote.asfc.ac.uk), [asfc.ac.uk](https://www.virustotal.com/gui/domain/asfc.ac.uk).

### 2. Stamford Park Trust Core Domain ([spt.ac.uk](https://www.virustotal.com/gui/domain/spt.ac.uk))
- **Domain Status:** 0/91 Malicious Detections.
- **Active & Historical IP Resolutions:**
  - [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) (Resolved on 2022-09-13)
  - [212.219.47.200](https://www.virustotal.com/gui/ip-address/212.219.47.200) (Resolved on 2021-03-04)
- **Verified Benign Web URLs:**
  - Target URL [https://spt.ac.uk/](https://www.virustotal.com/gui/url/a23c2e3321916e7a90efdc74e5af5fc6d9f6bb977578e1f61fed47114c418469) (0/95 malicious).
- **Subdomain Inventory:**
  - [alwaysonvpn-spt.spt.ac.uk](https://www.virustotal.com/gui/domain/alwaysonvpn-spt.spt.ac.uk)
  - [lhsrds.spt.ac.uk](https://www.virustotal.com/gui/domain/lhsrds.spt.ac.uk)
  - [rshsrds.spt.ac.uk](https://www.virustotal.com/gui/domain/rshsrds.spt.ac.uk)
  - [www.spt.ac.uk](https://www.virustotal.com/gui/domain/www.spt.ac.uk)

### 3. Stamford Park Trust Web Portal ([stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/stamfordparktrust.ac.uk))
- **Domain Status:** 0/91 Malicious Detections.
- **Active & Historical IP Resolutions:**
  - [185.230.220.80](https://www.virustotal.com/gui/ip-address/185.230.220.80) (Resolved on 2026-02-11)
  - [83.223.105.161](https://www.virustotal.com/gui/ip-address/83.223.105.161) (Resolved on 2025-01-20)
  - [45.157.41.64](https://www.virustotal.com/gui/ip-address/45.157.41.64) (Resolved on 2024-05-22)
  - [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) (Resolved on 2021-09-29)
  - [212.219.47.200](https://www.virustotal.com/gui/ip-address/212.219.47.200) (Resolved on 2020-04-23)
- **Verified Benign Web URLs:**
  - Web roots and SSL endpoints: [https://www.stamfordparktrust.ac.uk/](https://www.virustotal.com/gui/url/5e0d9b4277637a5019d1cac06c2306934cd929a712e6a9f23bed03d157430df3) (0/93), [http://www.stamfordparktrust.ac.uk/](https://www.virustotal.com/gui/url/7d8c2fc6cf77a826f7507c8fb13ebaa7d0d80c862ef72b962da93948bf508c31) (0/94), [http://stamfordparktrust.ac.uk/](https://www.virustotal.com/gui/url/8cd40ecc5d4680f0f688839a6f50c8a81fe1b6b60535619868fe8047f7d12635) (0/96), and [https://stamfordparktrust.ac.uk/](https://www.virustotal.com/gui/url/07ab1ebe519ad983453079267f4441c14e9d58d0843df01f899bea9e894070a5) (0/93).
  - Operational & administrative pages: [http://stamfordparktrust.ac.uk/about/welcome](https://www.virustotal.com/gui/url/96adb42f4d805d44179aa994d76629bf22d69b108cd6afd53d18f7a6c163e76e) (0/90), [https://stamfordparktrust.ac.uk/recruitment](https://www.virustotal.com/gui/url/808236d68b3b1703a135e94c2883e6900c9e11839fc882bf747ae85f4c29668f) (0/88), [https://stamfordparktrust.ac.uk/contact](https://www.virustotal.com/gui/url/0e7bb9f13fe10b28b1ce7439b6e06109b799b8793615bad8bfb0daa411c2ef03) (0/92), [https://stamfordparktrust.ac.uk/our-academies/ashton](https://www.virustotal.com/gui/url/1ece5b5fe59783bb8fae70ea58ea75da8c8f4a1b97d384b6c91d064896b59a81) (0/92), and news article [http://stamfordparktrust.ac.uk/news/2021-09-14-triumph-after-a-tumultuous-year](https://www.virustotal.com/gui/url/63116c0f40eaed2a28e7d06a70374f1e2a37f7e1a435528458e882780afe116f) (0/91).
- **Subdomain Inventory:**
  - [alwaysonvpn.stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/alwaysonvpn.stamfordparktrust.ac.uk)
  - [www.stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/www.stamfordparktrust.ac.uk)

### Infrastructure Hosting Summary
The historical IP resolution timeline demonstrates migration over time across standard web hosting providers (e.g., Wix hosting range `185.230.220.x`, UK academic network `212.219.47.200` maintained by JANET, and OVH infrastructure `94.23.155.54`). All underlying routing and hosting nodes are confirmed clean with no current malicious indicators.

---

## Target (DOMAIN): [asfc.ac.uk](https://www.virustotal.com/gui/domain/asfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.asfc.ac.uk/](https://www.virustotal.com/gui/url/1d8fb5d5aa4b950d6f63b9ba8a902c6b13f10a938bb74824f1944b576810b955) *(Verdict: 0/92 malicious)*
  - [http://asfc.ac.uk/](https://www.virustotal.com/gui/url/184b4c7447a350eaef4f7c2a03c9f2f5a09315f5ad583d69310a1afb9019ad60) *(Verdict: 0/92 malicious)*
  - [http://srvshibboleth.asfc.ac.uk/](https://www.virustotal.com/gui/url/1c3de76059cce2102f903209e1252cad34bce9353f0fdaed0372fcad8c306abf) *(Verdict: 0/93 malicious)*
  - [https://www.asfc.ac.uk/](https://www.virustotal.com/gui/url/c85d5a8c446fb7438bda142e45f3b3171594e760a34e0601a40a444373565e5e) *(Verdict: 0/95 malicious)*
  - [https://asfc.ac.uk/](https://www.virustotal.com/gui/url/441634d29523010fd768e632d1a2eb312c333be44664975cf1cf9233657e4c6e) *(Verdict: 0/92 malicious)*
  - [https://estream.asfc.ac.uk/](https://www.virustotal.com/gui/url/87ba2fc713c3c718567986a59638dcb1b98c0d22963b8c1b71448bcc003e7eb8) *(Verdict: 0/98 malicious)*
  - [https://cedar.asfc.ac.uk/](https://www.virustotal.com/gui/url/0e6dc6d79e89f789b37d77382020c2822544451dd45b2467935baee5cd97d46e) *(Verdict: 0/96 malicious)*
  - [https://asfc.ac.uk/apply/entry-requirements](https://www.virustotal.com/gui/url/5e979bc87f91c40eb2c424f1398bcf9e9cc654dd8b66229c8dd77bb8020c518d) *(Verdict: 0/92 malicious)*
  - [https://asfc.ac.uk/student-life/realising-aspirations](https://www.virustotal.com/gui/url/161be87b95870c417101ad562cae6f22d4f9ccad8f5abc0962f4b4da0e99e95e) *(Verdict: 0/90 malicious)*
  - [https://asfc.ac.uk/initial-assignments](https://www.virustotal.com/gui/url/7eef4783dce56b7506cc5be883dc66f457bf03c128a89dd38a28246ec8810418) *(Verdict: 0/90 malicious)*
  - [https://asfc.ac.uk/about-us/parents-and-carers](https://www.virustotal.com/gui/url/7a38b7ba322c06eb209cdbc1b6bf5b0d557f66a8fd84f7e58873694cfc61842f) *(Verdict: 0/90 malicious)*
  - [https://asfc.ac.uk/courses/full-time-vocational-level-3/forensic-science](https://www.virustotal.com/gui/url/9df3893ae6c63b7bbeb552b9d8debaf27a1e191c8ce0dc7307675e797c3eaa00) *(Verdict: 0/83 malicious)*
  - [https://asfc.ac.uk/courses/vocational-a-level-equivalent/applied-science](https://www.virustotal.com/gui/url/0c608fad6991f83cad1c2b1c68e999ba0f0c27c00eabccac0da44f592ea7d2eb) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.220.81](https://www.virustotal.com/gui/ip-address/185.230.220.81) *(Date: 2026-02-19)*
  - [83.223.105.160](https://www.virustotal.com/gui/ip-address/83.223.105.160) *(Date: 2025-02-24)*
  - [45.157.40.246](https://www.virustotal.com/gui/ip-address/45.157.40.246) *(Date: 2024-10-22)*
  - [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) *(Date: 2019-11-30)*
- **Subdomains**:
  - [cedartest2.asfc.ac.uk](https://www.virustotal.com/gui/domain/cedartest2.asfc.ac.uk)
  - [asfc.ac.uk](https://www.virustotal.com/gui/domain/asfc.ac.uk)
  - [enterpriseregistration.asfc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.asfc.ac.uk)
  - [msoid.asfc.ac.uk](https://www.virustotal.com/gui/domain/msoid.asfc.ac.uk)
  - [lyncdiscover.asfc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.asfc.ac.uk)
  - [enterpriseenrollment.asfc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.asfc.ac.uk)
  - [localhost.asfc.ac.uk](https://www.virustotal.com/gui/domain/localhost.asfc.ac.uk)
  - [reports.asfc.ac.uk](https://www.virustotal.com/gui/domain/reports.asfc.ac.uk)
  - [sip.asfc.ac.uk](https://www.virustotal.com/gui/domain/sip.asfc.ac.uk)
  - [proportal.asfc.ac.uk](https://www.virustotal.com/gui/domain/proportal.asfc.ac.uk)
  - [exchange.asfc.ac.uk](https://www.virustotal.com/gui/domain/exchange.asfc.ac.uk)
  - [remoteaccess.asfc.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.asfc.ac.uk)
  - [remote.asfc.ac.uk](https://www.virustotal.com/gui/domain/remote.asfc.ac.uk)
  - [autodiscover.asfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.asfc.ac.uk)
  - [sharepoint.asfc.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.asfc.ac.uk)
---
## Target (DOMAIN): [spt.ac.uk](https://www.virustotal.com/gui/domain/spt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://spt.ac.uk/](https://www.virustotal.com/gui/url/a23c2e3321916e7a90efdc74e5af5fc6d9f6bb977578e1f61fed47114c418469) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) *(Date: 2022-09-13)*
  - [212.219.47.200](https://www.virustotal.com/gui/ip-address/212.219.47.200) *(Date: 2021-03-04)*
- **Subdomains**:
  - [alwaysonvpn-spt.spt.ac.uk](https://www.virustotal.com/gui/domain/alwaysonvpn-spt.spt.ac.uk)
  - [lhsrds.spt.ac.uk](https://www.virustotal.com/gui/domain/lhsrds.spt.ac.uk)
  - [rshsrds.spt.ac.uk](https://www.virustotal.com/gui/domain/rshsrds.spt.ac.uk)
  - [www.spt.ac.uk](https://www.virustotal.com/gui/domain/www.spt.ac.uk)
---
## Target (DOMAIN): [stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/stamfordparktrust.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.stamfordparktrust.ac.uk/](https://www.virustotal.com/gui/url/5e0d9b4277637a5019d1cac06c2306934cd929a712e6a9f23bed03d157430df3) *(Verdict: 0/93 malicious)*
  - [http://www.stamfordparktrust.ac.uk/](https://www.virustotal.com/gui/url/7d8c2fc6cf77a826f7507c8fb13ebaa7d0d80c862ef72b962da93948bf508c31) *(Verdict: 0/94 malicious)*
  - [http://stamfordparktrust.ac.uk/](https://www.virustotal.com/gui/url/8cd40ecc5d4680f0f688839a6f50c8a81fe1b6b60535619868fe8047f7d12635) *(Verdict: 0/96 malicious)*
  - [http://stamfordparktrust.ac.uk/about/welcome](https://www.virustotal.com/gui/url/96adb42f4d805d44179aa994d76629bf22d69b108cd6afd53d18f7a6c163e76e) *(Verdict: 0/90 malicious)*
  - [https://stamfordparktrust.ac.uk/recruitment](https://www.virustotal.com/gui/url/808236d68b3b1703a135e94c2883e6900c9e11839fc882bf747ae85f4c29668f) *(Verdict: 0/88 malicious)*
  - [https://stamfordparktrust.ac.uk/contact](https://www.virustotal.com/gui/url/0e7bb9f13fe10b28b1ce7439b6e06109b799b8793615bad8bfb0daa411c2ef03) *(Verdict: 0/92 malicious)*
  - [https://stamfordparktrust.ac.uk/our-academies/ashton](https://www.virustotal.com/gui/url/1ece5b5fe59783bb8fae70ea58ea75da8c8f4a1b97d384b6c91d064896b59a81) *(Verdict: 0/92 malicious)*
  - [https://stamfordparktrust.ac.uk/](https://www.virustotal.com/gui/url/07ab1ebe519ad983453079267f4441c14e9d58d0843df01f899bea9e894070a5) *(Verdict: 0/93 malicious)*
  - [http://stamfordparktrust.ac.uk/news/2021-09-14-triumph-after-a-tumultuous-year](https://www.virustotal.com/gui/url/63116c0f40eaed2a28e7d06a70374f1e2a37f7e1a435528458e882780afe116f) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.220.80](https://www.virustotal.com/gui/ip-address/185.230.220.80) *(Date: 2026-02-11)*
  - [83.223.105.161](https://www.virustotal.com/gui/ip-address/83.223.105.161) *(Date: 2025-01-20)*
  - [45.157.41.64](https://www.virustotal.com/gui/ip-address/45.157.41.64) *(Date: 2024-05-22)*
  - [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) *(Date: 2021-09-29)*
  - [212.219.47.200](https://www.virustotal.com/gui/ip-address/212.219.47.200) *(Date: 2020-04-23)*
- **Subdomains**:
  - [alwaysonvpn.stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/alwaysonvpn.stamfordparktrust.ac.uk)
  - [www.stamfordparktrust.ac.uk](https://www.virustotal.com/gui/domain/www.stamfordparktrust.ac.uk)
---