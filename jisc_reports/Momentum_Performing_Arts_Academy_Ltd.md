# GTI Analysis Report
Generated on: 2026-07-31 13:19:54


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Date of Analysis:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Primary Target Domain:** [mpaa.ac.uk](https://www.virustotal.com/gui/domain/mpaa.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the domain [mpaa.ac.uk](https://www.virustotal.com/gui/domain/mpaa.ac.uk), an academic domain associated with performing arts education in the United Kingdom. As of July 31, 2026, threat telemetry gathered across 91 security engines yields a verdict of **UNDETECTED** with an overall threat severity score of **NONE**.

A holistic review of connected web endpoints, historical IP resolution logs, and active subdomains demonstrates no active indicators of compromise (IoCs), malware distribution, or malicious redirect chains. The domain currently resolves to Cloudflare content delivery network infrastructure ([104.21.6.222](https://www.virustotal.com/gui/ip-address/104.21.6.222) and [172.67.155.45](https://www.virustotal.com/gui/ip-address/172.67.155.45)), migrating away from legacy web hosts. While no malicious activity is currently observed, operational hygiene risks remain due to exposed administrative and system subdomains (e.g., control panels and backup endpoints), which could represent high-value targets for initial access brokers if left unmonitored or unauthenticated.

---

## II. Threat Actors and Campaigns

Based on current threat telemetry and multi-vendor scanning, **no specific Threat Actors or active Cyber Campaigns** are currently linked to [mpaa.ac.uk](https://www.virustotal.com/gui/domain/mpaa.ac.uk) or its associated infrastructure.

### Threat Landscape & Vulnerability Vectors:
* **Opportunistic Exploitation Risk:** Although no active campaigns target this domain directly, the presence of operational subdomains such as [plesk.mpaa.ac.uk](https://www.virustotal.com/gui/domain/plesk.mpaa.ac.uk) and [backup.mpaa.ac.uk](https://www.virustotal.com/gui/domain/backup.mpaa.ac.uk) creates potential entry points for opportunistic threat actors. Control panel interfaces like Plesk are frequently targeted via credential stuffing, brute-force attacks, or known CVE vulnerabilities to establish persistence or execute web shell payloads.
* **Infrastructure Reuse Assessment:** Historical hosting analysis reveals previous hosting on shared provider environments ([192.185.52.102](https://www.virustotal.com/gui/ip-address/192.185.52.102) and [199.34.228.77](https://www.virustotal.com/gui/ip-address/199.34.228.77)). Threat actors frequently audit legacy infrastructure for lingering DNS CNAME records (subdomain takeover opportunities).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Restrict Control Panel Exposure:** Ensure access to management consoles such as [plesk.mpaa.ac.uk](https://www.virustotal.com/gui/domain/plesk.mpaa.ac.uk) is restricted via IP whitelisting, strict Multi-Factor Authentication (MFA), or placing the management portal behind an authenticated VPN/Zero Trust Network Access (ZTNA) portal.
2. **Harden Backup Subdomains:** Verify that [backup.mpaa.ac.uk](https://www.virustotal.com/gui/domain/backup.mpaa.ac.uk) does not expose directory listing, unencrypted archives, or publicly accessible database dumps.
3. **Audit Historical DNS Records:** Audit legacy DNS infrastructure related to [192.185.52.102](https://www.virustotal.com/gui/ip-address/192.185.52.102) and [199.34.228.77](https://www.virustotal.com/gui/ip-address/199.34.228.77) to prevent dangling DNS records or unauthorized subdomain hijacking.
4. **Cloudflare WAF Implementation:** Enforce strict Web Application Firewall (WAF) rules across Cloudflare endpoints ([104.21.6.222](https://www.virustotal.com/gui/ip-address/104.21.6.222) and [172.67.155.45](https://www.virustotal.com/gui/ip-address/172.67.155.45)) to mitigate automated application scanning and brute-force attempts.

### Draft YARA Rule

The following draft YARA rule is engineered to detect unauthorized exposure of server administrative login panels and sensitive file listings associated with the domain infrastructure:

```yara
rule Detect_Exposed_Admin_Panel_Or_Backup {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        description = "Detects potential web control panel logins or publicly exposed web backups"
        severity = "Medium"
    strings:
        $s1 = "Plesk Control Panel" ascii wide nocase
        $s2 = "Index of /backup" ascii wide nocase
        $s3 = "mpaa.ac.uk" ascii wide nocase
        $html_login = "<form method=\"post\" action=\"login" ascii wide nocase
    condition:
        ($s3 and ($s1 or $s2)) or ($s3 and $html_login)
}
```

### Network Monitoring & Conditional Blocklist Candidates

While none of these network assets are currently classified as malicious by security vendors, they should be monitored within Network Security Control platforms for anomalous inbound or outbound traffic spikes:

| Network Asset | Type | Current Status | Context / Role |
| :--- | :--- | :--- | :--- |
| [mpaa.ac.uk](https://www.virustotal.com/gui/domain/mpaa.ac.uk) | Domain | Clean (0/91) | Primary Institutional Domain |
| [www.mpaa.ac.uk](https://www.virustotal.com/gui/domain/www.mpaa.ac.uk) | Subdomain | Clean | Primary Web Surface |
| [plesk.mpaa.ac.uk](https://www.virustotal.com/gui/domain/plesk.mpaa.ac.uk) | Subdomain | Clean | Web Hosting Administration Interface |
| [backup.mpaa.ac.uk](https://www.virustotal.com/gui/domain/backup.mpaa.ac.uk) | Subdomain | Clean | System Backup Endpoint |
| [showcase.mpaa.ac.uk](https://www.virustotal.com/gui/domain/showcase.mpaa.ac.uk) | Subdomain | Clean | Portfolio / Performance Content Endpoint |
| [104.21.6.222](https://www.virustotal.com/gui/ip-address/104.21.6.222) | IP Address | Clean | Cloudflare CDN Endpoint |
| [172.67.155.45](https://www.virustotal.com/gui/ip-address/172.67.155.45) | IP Address | Clean | Cloudflare CDN Endpoint |
| [192.185.52.102](https://www.virustotal.com/gui/ip-address/192.185.52.102) | IP Address | Clean | Historical Host (HostGator/Unified Layer) |
| [199.34.228.77](https://www.virustotal.com/gui/ip-address/199.34.228.77) | IP Address | Clean | Historical Host (Weebly/Square) |

---

## IV. Key Threats Identified

### File Analysis by Severity

* **CRITICAL SEVERITY:** None identified.
* **HIGH SEVERITY:** None identified.
* **MEDIUM SEVERITY:** None identified.
* **LOW SEVERITY:** None identified.

### Technical Threat Evaluation

No malicious binaries, scripts, or compromised files were detected across the analyzed environment. Automated sandbox analyses and static inspections revealed zero malicious signatures associated with [mpaa.ac.uk](https://www.virustotal.com/gui/domain/mpaa.ac.uk).

---

## V. Undetected/Benign Observations

### 1. Web Page & Contacted URL Audits

All evaluated web paths hosted on [mpaa.ac.uk](https://www.virustotal.com/gui/domain/mpaa.ac.uk) returned standard benign verdicts across all security vendors:

* **[https://mpaa.ac.uk/](https://www.virustotal.com/gui/url/f786815f6bc843283307f9b6cac270ca1450181486f3a9982459d4c505b14225):** 0/94 vendor detections. Represents the main portal page.
* **[https://mpaa.ac.uk/john-hodgson/](https://www.virustotal.com/gui/url/273f2b80cde56f239e85dbffcc0ad944de4ca413eb87679df04ecf232a95832c):** 0/98 vendor detections. Benign faculty biography page.
* **[https://mpaa.ac.uk/annemariespeed/](https://www.virustotal.com/gui/url/c8a85341a8dce4410df9147d3ab999c98e3d99a52acb8e24b7afe7d81ebbab07):** 0/96 vendor detections. Benign faculty profile page.
* **[https://mpaa.ac.uk/zheng-xi-yong/](https://www.virustotal.com/gui/url/07af5117de14f61d4a5643297f350cb6020894fd34aae1b8dfa59ebf7df2b7b7):** 0/90 vendor detections. Benign staff biography endpoint.
* **[https://mpaa.ac.uk/audition/](https://www.virustotal.com/gui/url/43ecdf6a3b544f493200fa81eaea9ef9cc8835ba0ec25279575768c78d7e0620):** 0/90 vendor detections. Informational page regarding application procedures.
* **[https://mpaa.ac.uk/ruthie-henshall/](https://www.virustotal.com/gui/url/bd22a50f81fa98b06c88df8b00ec5ca2a98d344f3d254db3debb2921cfe7293f):** 0/91 vendor detections. Faculty biographical page.
* **[https://mpaa.ac.uk/philipjoel/](https://www.virustotal.com/gui/url/4f900863bfa00676f9aaf38c4f2affd5b4538ac07f75c0572c1282546af1b59b):** 0/88 vendor detections. Benign web profile page.
* **[https://mpaa.ac.uk/musicaltheatreperformancecourse/](https://www.virustotal.com/gui/url/1a0e61ef341d8cf95a3c0986a848a0a6d9859a5f2965822bbb380a80bbb3b07b):** 0/93 vendor detections. Academic program information page.

### 2. Infrastructure & Resolution History

The resolution timeline of [mpaa.ac.uk](https://www.virustotal.com/gui/domain/mpaa.ac.uk) shows routine infrastructure maintenance and cloud migration:

* **Cloudflare Anycast Architecture:** Current IP resolutions to [104.21.6.222](https://www.virustotal.com/gui/ip-address/104.21.6.222) and [172.67.155.45](https://www.virustotal.com/gui/ip-address/172.67.155.45) (active since January 2022) provide robust DDoS protection and traffic filtering.
* **Legacy Hosting Environment:** Prior historical resolutions demonstrate transitions from website builder platforms (Weebly at [199.34.228.77](https://www.virustotal.com/gui/ip-address/199.34.228.77) in Jan 2021) and shared web hosting services (HostGator/Unified Layer at [192.185.52.102](https://www.virustotal.com/gui/ip-address/192.185.52.102) in Jan 2022).

### 3. Subdomain Structural Overview

Subdomain enumeration indicates standard administrative structure:
* **[showcase.mpaa.ac.uk](https://www.virustotal.com/gui/domain/showcase.mpaa.ac.uk):** Used for student showcases and media content display.
* **[plesk.mpaa.ac.uk](https://www.virustotal.com/gui/domain/plesk.mpaa.ac.uk):** Hosting administration endpoint running Plesk software.
* **[backup.mpaa.ac.uk](https://www.virustotal.com/gui/domain/backup.mpaa.ac.uk):** Administrative subdomain designated for system backups.

All subdomains currently test negative for malicious activity. Operational security teams should continue routine vulnerability scans on administrative hostnames to ensure they remain secure against newly disclosed software vulnerabilities.

---

## Target (DOMAIN): [mpaa.ac.uk](https://www.virustotal.com/gui/domain/mpaa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mpaa.ac.uk/](https://www.virustotal.com/gui/url/f786815f6bc843283307f9b6cac270ca1450181486f3a9982459d4c505b14225) *(Verdict: 0/94 malicious)*
  - [https://mpaa.ac.uk/john-hodgson/](https://www.virustotal.com/gui/url/273f2b80cde56f239e85dbffcc0ad944de4ca413eb87679df04ecf232a95832c) *(Verdict: 0/98 malicious)*
  - [https://mpaa.ac.uk/annemariespeed/](https://www.virustotal.com/gui/url/c8a85341a8dce4410df9147d3ab999c98e3d99a52acb8e24b7afe7d81ebbab07) *(Verdict: 0/96 malicious)*
  - [https://mpaa.ac.uk/zheng-xi-yong/](https://www.virustotal.com/gui/url/07af5117de14f61d4a5643297f350cb6020894fd34aae1b8dfa59ebf7df2b7b7) *(Verdict: 0/90 malicious)*
  - [https://mpaa.ac.uk/audition/](https://www.virustotal.com/gui/url/43ecdf6a3b544f493200fa81eaea9ef9cc8835ba0ec25279575768c78d7e0620) *(Verdict: 0/90 malicious)*
  - [https://mpaa.ac.uk/ruthie-henshall/](https://www.virustotal.com/gui/url/bd22a50f81fa98b06c88df8b00ec5ca2a98d344f3d254db3debb2921cfe7293f) *(Verdict: 0/91 malicious)*
  - [https://mpaa.ac.uk/philipjoel/](https://www.virustotal.com/gui/url/4f900863bfa00676f9aaf38c4f2affd5b4538ac07f75c0572c1282546af1b59b) *(Verdict: 0/88 malicious)*
  - [https://mpaa.ac.uk/musicaltheatreperformancecourse/](https://www.virustotal.com/gui/url/1a0e61ef341d8cf95a3c0986a848a0a6d9859a5f2965822bbb380a80bbb3b07b) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.6.222](https://www.virustotal.com/gui/ip-address/104.21.6.222) *(Date: 2022-01-25)*
  - [172.67.155.45](https://www.virustotal.com/gui/ip-address/172.67.155.45) *(Date: 2022-01-25)*
  - [192.185.52.102](https://www.virustotal.com/gui/ip-address/192.185.52.102) *(Date: 2022-01-17)*
  - [199.34.228.77](https://www.virustotal.com/gui/ip-address/199.34.228.77) *(Date: 2021-01-29)*
- **Subdomains**:
  - [showcase.mpaa.ac.uk](https://www.virustotal.com/gui/domain/showcase.mpaa.ac.uk)
  - [mpaa.ac.uk](https://www.virustotal.com/gui/domain/mpaa.ac.uk)
  - [plesk.mpaa.ac.uk](https://www.virustotal.com/gui/domain/plesk.mpaa.ac.uk)
  - [backup.mpaa.ac.uk](https://www.virustotal.com/gui/domain/backup.mpaa.ac.uk)
  - [www.mpaa.ac.uk](https://www.virustotal.com/gui/domain/www.mpaa.ac.uk)
---