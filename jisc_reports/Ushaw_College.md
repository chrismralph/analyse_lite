# GTI Analysis Report
Generated on: 2026-07-31 13:47:55


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Infrastructure & Domain Analysis

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the targeted domain [ushaw.ac.uk](https://www.virustotal.com/gui/domain/ushaw.ac.uk). As of the report generation date, the overall risk profile associated with the primary domain is **LOW / UNDETECTED**. The target domain returned a verdict of **0/91** security vendor flags, indicating no malicious categorization across primary threat engine databases. 

Analysis of associated URLs revealed a single minor anomaly: [https://ushaw.ac.uk/](https://www.virustotal.com/gui/url/3c99a4e5b188dfa67ae0dbf15ed0a5dc7a8300acf27a80f1db4c499032281774) carries a detection score of **1/88**, representing a low-confidence heuristic flag or false positive, while the unencrypted variant [http://ushaw.ac.uk/](https://www.virustotal.com/gui/url/74f8cbfea66cb182172e7ac14e0b6e57bbda4a65e6feccc4d96c25b8b60fa2f3) stands cleanly at **0/93**. 

Passive DNS and infrastructure enumeration identified historical IP resolution to [159.122.201.237](https://www.virustotal.com/gui/ip-address/159.122.201.237) alongside 13 identified subdomains that define the organization's public-facing attack surface (including remote access endpoints, webmail, and core DNS infrastructure). No active active exploitation or malicious payload delivery was linked to this domain cluster at this time.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no explicit Advanced Persistent Threat (APT) groups or active threat campaigns** are directly attributed to [ushaw.ac.uk](https://www.virustotal.com/gui/domain/ushaw.ac.uk) or its linked infrastructure.

### Strategic Risk Assessment
While no campaign attribution exists in the dataset, the structure of the exposed subdomains represents a classic academic attack surface. Educational institutions frequently face opportunistic campaigns targeting centralized identity endpoints:
* **Credential Harvesting Risk**: Exposed endpoints such as [webmail.ushaw.ac.uk](https://www.virustotal.com/gui/domain/webmail.ushaw.ac.uk), [exchange.ushaw.ac.uk](https://www.virustotal.com/gui/domain/exchange.ushaw.ac.uk), and [vpn.ushaw.ac.uk](https://www.virustotal.com/gui/domain/vpn.ushaw.ac.uk) present attractive targets for brute-force attacks, password spraying, and spear-phishing campaigns designed to gain initial access to organizational networks.
* **Internal Network Exposure**: Subdomains such as [intranet.ushaw.ac.uk](https://www.virustotal.com/gui/domain/intranet.ushaw.ac.uk) and [itservice.ushaw.ac.uk](https://www.virustotal.com/gui/domain/itservice.ushaw.ac.uk) highlight internal services that must be properly gated behind Multi-Factor Authentication (MFA) and Zero Trust Network Access (ZTNA) solutions to mitigate unauthorized access.

---

## III. Actionable Summary

### Priority Remediation & Mitigation Steps
1. **Audit Low-Detection Endpoint**: Review web content and redirects hosted at [https://ushaw.ac.uk/](https://www.virustotal.com/gui/url/3c99a4e5b188dfa67ae0dbf15ed0a5dc7a8300acf27a80f1db4c499032281774) to confirm whether the 1/88 detection is a vendor false positive or caused by outdated web artifacts/scripts.
2. **Harden Public Remote Access**: Enforce strict Multi-Factor Authentication (MFA) across critical authentication subdomains including [vpn.ushaw.ac.uk](https://www.virustotal.com/gui/domain/vpn.ushaw.ac.uk), [exchange.ushaw.ac.uk](https://www.virustotal.com/gui/domain/exchange.ushaw.ac.uk), and [webmail.ushaw.ac.uk](https://www.virustotal.com/gui/domain/webmail.ushaw.ac.uk).
3. **Verify IP Routing**: Confirm that historical IP address [159.122.201.237](https://www.virustotal.com/gui/ip-address/159.122.201.237) is either securely assigned, properly firewalled, or decommissioned if no longer required.

### Draft YARA Rule
The following rule detects references to the domain infrastructure within memory dumps or suspicious binary artifacts:

```yara
rule Network_Indicator_Ushaw_Domain {
    meta:
        description = "Detects embedded strings and HTTP references related to ushaw.ac.uk domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "ushaw.ac.uk" ascii wide nocase
        $url_https = "https://ushaw.ac.uk/" ascii wide nocase
        $url_http = "http://ushaw.ac.uk/" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist Candidates
* **URLs under Review**:
  * [https://ushaw.ac.uk/](https://www.virustotal.com/gui/url/3c99a4e5b188dfa67ae0dbf15ed0a5dc7a8300acf27a80f1db4c499032281774) *(Flagged 1/88 — Monitor/Audit)*
* **Infrastructure / IP Resolution**:
  * [159.122.201.237](https://www.virustotal.com/gui/ip-address/159.122.201.237) *(Historical IP resolution — Inspect traffic)*

---

## IV. Key Threats Identified

### Low Severity / Suspicious Telemetry

* **URL Identifier**: [https://ushaw.ac.uk/](https://www.virustotal.com/gui/url/3c99a4e5b188dfa67ae0dbf15ed0a5dc7a8300acf27a80f1db4c499032281774)
  * **Verdict**: 1/88 Security Vendors Flagged
  * **Severity**: LOW / SUSPICIOUS
  * **Analysis**: The secure HTTPS landing page was flagged by a single security vendor. This isolated detection typically signifies a benign false positive, an unverified domain reputation rating, or an old cached signature triggered by third-party tracking scripts. However, defensive teams should verify SSL/TLS certificate integrity and scan hosted web scripts for potential cross-site scripting (XSS) or injected code snippets.

---

## V. Undetected/Benign Observations

The majority of the infrastructure linked to [ushaw.ac.uk](https://www.virustotal.com/gui/domain/ushaw.ac.uk) is currently clean and undetected across threat intelligence platforms.

### Primary Domain & Unencrypted URL
* [ushaw.ac.uk](https://www.virustotal.com/gui/domain/ushaw.ac.uk) (Verdict: **0/91** - Undetected)
* [http://ushaw.ac.uk/](https://www.virustotal.com/gui/url/74f8cbfea66cb182172e7ac14e0b6e57bbda4a65e6feccc4d96c25b8b60fa2f3) (Verdict: **0/93** - Undetected)

### Domain Resolutions
* [159.122.201.237](https://www.virustotal.com/gui/ip-address/159.122.201.237): Historical IP address mapped on 2019-09-11. No malicious indicator alerts are active for this IP block.

### Subdomain Attack Surface Mapping
The following subdomains represent benign administrative, operational, and network routing nodes:

* **Web and Portal Infrastructure**:
  * [www.ushaw.ac.uk](https://www.virustotal.com/gui/domain/www.ushaw.ac.uk) — Primary public web server.
  * [learn.ushaw.ac.uk](https://www.virustotal.com/gui/domain/learn.ushaw.ac.uk) — Learning management system (LMS).
  * [intranet.ushaw.ac.uk](https://www.virustotal.com/gui/domain/intranet.ushaw.ac.uk) — Internal portal.
  * [itservice.ushaw.ac.uk](https://www.virustotal.com/gui/domain/itservice.ushaw.ac.uk) — IT service desk portal.
  * [paradise.ushaw.ac.uk](https://www.virustotal.com/gui/domain/paradise.ushaw.ac.uk) — Internal/named server asset.

* **Mail & Remote Access Endpoints**:
  * [mail.ushaw.ac.uk](https://www.virustotal.com/gui/domain/mail.ushaw.ac.uk) — Mail server gateway.
  * [webmail.ushaw.ac.uk](https://www.virustotal.com/gui/domain/webmail.ushaw.ac.uk) — Web-based mail interface.
  * [exchange.ushaw.ac.uk](https://www.virustotal.com/gui/domain/exchange.ushaw.ac.uk) — Microsoft Exchange server interface.
  * [vpn.ushaw.ac.uk](https://www.virustotal.com/gui/domain/vpn.ushaw.ac.uk) — Remote access VPN concentrator.

* **DNS & Core Network Services**:
  * [dns1.ushaw.ac.uk](https://www.virustotal.com/gui/domain/dns1.ushaw.ac.uk) — Primary DNS server.
  * [dns2.ushaw.ac.uk](https://www.virustotal.com/gui/domain/dns2.ushaw.ac.uk) — Secondary DNS server.
  * [dnsforward.ushaw.ac.uk](https://www.virustotal.com/gui/domain/dnsforward.ushaw.ac.uk) — DNS forwarding service.
  * [natpool2.ushaw.ac.uk](https://www.virustotal.com/gui/domain/natpool2.ushaw.ac.uk) — Network Address Translation (NAT) pool interface.

---

## Target (DOMAIN): [ushaw.ac.uk](https://www.virustotal.com/gui/domain/ushaw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ushaw.ac.uk/](https://www.virustotal.com/gui/url/3c99a4e5b188dfa67ae0dbf15ed0a5dc7a8300acf27a80f1db4c499032281774) *(Verdict: 1/88 malicious)*
  - [http://ushaw.ac.uk/](https://www.virustotal.com/gui/url/74f8cbfea66cb182172e7ac14e0b6e57bbda4a65e6feccc4d96c25b8b60fa2f3) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [159.122.201.237](https://www.virustotal.com/gui/ip-address/159.122.201.237) *(Date: 2019-09-11)*
- **Subdomains**:
  - [learn.ushaw.ac.uk](https://www.virustotal.com/gui/domain/learn.ushaw.ac.uk)
  - [dns1.ushaw.ac.uk](https://www.virustotal.com/gui/domain/dns1.ushaw.ac.uk)
  - [itservice.ushaw.ac.uk](https://www.virustotal.com/gui/domain/itservice.ushaw.ac.uk)
  - [intranet.ushaw.ac.uk](https://www.virustotal.com/gui/domain/intranet.ushaw.ac.uk)
  - [paradise.ushaw.ac.uk](https://www.virustotal.com/gui/domain/paradise.ushaw.ac.uk)
  - [natpool2.ushaw.ac.uk](https://www.virustotal.com/gui/domain/natpool2.ushaw.ac.uk)
  - [vpn.ushaw.ac.uk](https://www.virustotal.com/gui/domain/vpn.ushaw.ac.uk)
  - [exchange.ushaw.ac.uk](https://www.virustotal.com/gui/domain/exchange.ushaw.ac.uk)
  - [dnsforward.ushaw.ac.uk](https://www.virustotal.com/gui/domain/dnsforward.ushaw.ac.uk)
  - [webmail.ushaw.ac.uk](https://www.virustotal.com/gui/domain/webmail.ushaw.ac.uk)
  - [dns2.ushaw.ac.uk](https://www.virustotal.com/gui/domain/dns2.ushaw.ac.uk)
  - [mail.ushaw.ac.uk](https://www.virustotal.com/gui/domain/mail.ushaw.ac.uk)
  - [www.ushaw.ac.uk](https://www.virustotal.com/gui/domain/www.ushaw.ac.uk)
---