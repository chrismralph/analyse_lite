# GTI Analysis Report
Generated on: 2026-07-31 12:52:41


## Executive AI Risk Report (Gemini)
# Executive Risk Report: GTI Infrastructure & Threat Assessment

## I. Executive Summary

This Executive Risk Report provides an in-depth threat intelligence analysis of the academic digital infrastructure targets [baj.ac.uk](https://www.virustotal.com/gui/domain/baj.ac.uk) and [holts.ac.uk](https://www.virustotal.com/gui/domain/holts.ac.uk). Based on aggregated Google Threat Intelligence (GTI) and VirusTotal telemetry, both primary domains currently maintain a clean overall baseline, receiving a vendor verdict of **0/91 (UNDETECTED)** with a overall severity rating of **NONE**.

However, detailed behavioral and relationship analysis indicates subtle telemetry anomalies. Specifically, a related URL resource—[http://holts.ac.uk/](https://www.virustotal.com/gui/url/2c654149d3cd54e63e49b77d95ed1dbae76c96385b2890cc7229f660b84fe28a)—has been flagged by **1/96 security vendors** as malicious. Conversely, extensive analysis of [baj.ac.uk](https://www.virustotal.com/gui/domain/baj.ac.uk) across 15 distinct web endpoints, 5 subdomains, and historical IP resolutions reveals no current indication of active compromise, payload hosting, or malicious command-and-control (C2) activity.

While the primary risk posture remains minimal, educational domains frequently serve as high-value targets for domain hijacking, credential harvesting, and legacy redirection exploitation. Continued surveillance and infrastructure hygiene are recommended to maintain perimeter integrity.

---

## II. Threat Actors and Campaigns

Based on the provided telemetry, there are **no explicitly attributed Threat Actors or organized Advanced Persistent Threat (APT) Campaigns** directly associated with [baj.ac.uk](https://www.virustotal.com/gui/domain/baj.ac.uk) or [holts.ac.uk](https://www.virustotal.com/gui/domain/holts.ac.uk). 

### Threat Context & Threat Model Analysis:
* **Opportunistic Infrastructure Targeting**: While no active threat group (e.g., APT28, Scattered Spider) is linked to these domains in current dataset feeds, educational institutions (`.ac.uk`) are continuously scanned by threat actors for unpatched Content Management System (CMS) vulnerabilities (e.g., WordPress exploits).
* **Domain Spoofing & Legacy Redirections**: The single detection on [http://holts.ac.uk/](https://www.virustotal.com/gui/url/2c654149d3cd54e63e49b77d95ed1dbae76c96385b2890cc7229f660b84fe28a) likely stems from automated engine detection of unencrypted HTTP communication, domain redirection chains, or legacy portal hosting (e.g., Holts Academy transitioning to British Academy of Jewellery / BAJ).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps:
1. **Enforce HTTPS Traffic**: Enforce Strict Transport Security (HSTS) on [http://holts.ac.uk/](https://www.virustotal.com/gui/url/2c654149d3cd54e63e49b77d95ed1dbae76c96385b2890cc7229f660b84fe28a) and [http://baj.ac.uk/](https://www.virustotal.com/gui/url/c42c1c4bdff452d37df905aabfe63bcd52a66c6283c1a5ee23c1e9ae82fe5780) to eliminate cleartext transport flags and mitigate man-in-the-middle (MitM) risks.
2. **Subdomain Infrastructure Audit**: Conduct a comprehensive DNS cleanup on operational subdomains such as [autodiscover.baj.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.baj.ac.uk) and [pop3.baj.ac.uk](https://www.virustotal.com/gui/domain/pop3.baj.ac.uk) to prevent dangling DNS takeovers.
3. **Historical IP Monitoring**: Monitor endpoints communicating with historical resolution IPs to ensure stale host associations are purged from internal network routing tables.

### Draft YARA Detection Rule
The following YARA rule is designed for threat hunting across web gateway logs, memory dumps, or network buffer captures to flag unencrypted access or potential abuse associated with these specific educational domain assets:

```yara
rule Detect_Academic_Infrastructure_Telemetry {
    meta:
        description = "Detects web traffic and artifacts referencing monitored academic domains and endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain_baj = "baj.ac.uk" ascii wide nocase
        $domain_holts = "holts.ac.uk" ascii wide nocase
        $suspicious_url = "http://holts.ac.uk/" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist & Watchlist Candidates
* **Domains & URLs for Watchlist Monitoring**:
  * [http://holts.ac.uk/](https://www.virustotal.com/gui/url/2c654149d3cd54e63e49b77d95ed1dbae76c96385b2890cc7229f660b84fe28a) *(Priority: Low/Watchlist - 1/96 Vendor Flag)*
  * [holts.ac.uk](https://www.virustotal.com/gui/domain/holts.ac.uk)

* **Associated IP Infrastructure (Auditing Recommended)**:
  * [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Active Resolution as of 2024-12-05)*
  * [35.197.193.176](https://www.virustotal.com/gui/ip-address/35.197.193.176) *(Historical Resolution - 2022-04-02)*
  * [35.246.94.104](https://www.virustotal.com/gui/ip-address/35.246.94.104) *(Historical Resolution - 2021-02-21)*
  * [35.197.228.225](https://www.virustotal.com/gui/ip-address/35.197.228.225) *(Historical Resolution - 2019-10-28)*
  * [178.79.188.168](https://www.virustotal.com/gui/ip-address/178.79.188.168) *(Historical Resolution - 2017-03-09)*

---

## IV. Key Threats Identified

The assessed target dataset reveals no active high-severity file payloads or ransomware components. Identified threats are classified strictly by vendor detection severity.

### High / Critical Severity Threats
* *None Identified.*

### Medium Severity Threats
* *None Identified.*

### Low / Informational Severity Threats
* **Target Endpoint**: [http://holts.ac.uk/](https://www.virustotal.com/gui/url/2c654149d3cd54e63e49b77d95ed1dbae76c96385b2890cc7229f660b84fe28a)
  * **Detection Ratio**: 1/96 Security Vendors Flagged.
  * **Risk Assessment**: Low Threat / Potential False Positive. The single engine flag is typical for automated heuristics targeting non-SSL (`http://`) URL entry points or domains undergoing HTTP 301/302 redirects to consolidated domains like [baj.ac.uk](https://www.virustotal.com/gui/domain/baj.ac.uk).

---

## V. Undetected / Benign Observations

The vast majority of the infrastructure analyzed exhibits legitimate educational and corporate web characteristics with zero security vendor flags across all engines.

### 1. Primary Target Domain: [baj.ac.uk](https://www.virustotal.com/gui/domain/baj.ac.uk)
* **Verdict**: 0/91 Vendors (UNDETECTED)
* **Associated Clean Endpoints (0/90+ Malicious Verdicts)**:
  * Main & HTTP URLs: [http://baj.ac.uk/](https://www.virustotal.com/gui/url/c42c1c4bdff452d37df905aabfe63bcd52a66c6283c1a5ee23c1e9ae82fe5780) and [https://baj.ac.uk/](https://www.virustotal.com/gui/url/c67370f0074813abe97467732b83278f52fa113ec79173b75fe68006c2ea38e8)
  * Educational Documents: [https://baj.ac.uk/wp-content/uploads/2026/04/Hand-out_A4-Foundation-Diploma-in-Art-Design-Portfolio-Guidelines_2026-04-14.pdf](https://www.virustotal.com/gui/url/90bfc43977e8566fb6a7b1a5f692322b3a87ca356090f5bb8c4c737a24ac9354)
  * Course & Policy Pages:
    * [https://baj.ac.uk/foundation-diploma-in-art-design](https://www.virustotal.com/gui/url/490f497b69aa53c7c86036269da98167d7a647e4b077b93471d44539e17f97a7)
    * [https://baj.ac.uk/baj-insight-is-blackamoor-jewellery-racist/](https://www.virustotal.com/gui/url/fe3ad5e92f360ee2addb5c8fcd8502ff8350417a69feaf0b1e4e273cee96b00e)
    * [https://baj.ac.uk/academic-support/](https://www.virustotal.com/gui/url/09404732ef6d9f671bd6abfcb110d3df0e7c31cdbc9f66596f9b764cf922b4bf)
    * [https://baj.ac.uk/fe-examinations-invigilation-policy-2024-25/](https://www.virustotal.com/gui/url/a32a695ab1258c8fbc93c061d4e3dee539ebef22d9558b905442c7a9301d77f4)
    * [https://baj.ac.uk/orthographic-drawing-guide-jewellers/](https://www.virustotal.com/gui/url/7516073e70a67e4fe1c85a8ccc8a61ea5dfb5f60a860b8677988d1438d95b636)
    * [https://baj.ac.uk/higher-education/](https://www.virustotal.com/gui/url/283f5d5ee3ddcf7b013c51c9bb44c03c102c12e8c9c08cef9f087d29df322757)
    * [https://baj.ac.uk/sheffield-campus/](https://www.virustotal.com/gui/url/ca628c6183c62be10008eda6e1f02d7fb3a45262f8039b008246746f336f3939)
    * [https://baj.ac.uk/business-creative-industries/](https://www.virustotal.com/gui/url/5298a456ba318e9572611ce04bc58a607552ff0c71ac34d91d1b4861353847bb)
    * [https://baj.ac.uk/jewellery-courses/https:/baj.ac.uk/product/jewellery-bench-skills-chain-making/](https://www.virustotal.com/gui/url/4e0429282ed6a9a7052b24e43167bd9ba4794eea20a575b3964e5838a84f91f1)
    * [https://baj.ac.uk/product/jewellery-bench-skills-chain-making/](https://www.virustotal.com/gui/url/a7e377b60e8414f80307dbac08f9092120bb06449bfa9edcab1bdf3cc8b6626c)
    * [https://baj.ac.uk/teachers/](https://www.virustotal.com/gui/url/7f3769469fc7b70d618f94ac7003eb3aed9973028697b123788c955adb38e9d2)
    * [https://baj.ac.uk/our-campuses/](https://www.virustotal.com/gui/url/c0da89c792a644d78cbdb23c9eaa9367ae1488664d1a6e7386aee038adc13b0c)

### 2. Active Subdomains
The following subdomains associated with [baj.ac.uk](https://www.virustotal.com/gui/domain/baj.ac.uk) represent standard mail, web, and portal services:
* [baj.ac.uk](https://www.virustotal.com/gui/domain/baj.ac.uk)
* [business.baj.ac.uk](https://www.virustotal.com/gui/domain/business.baj.ac.uk)
* [pop3.baj.ac.uk](https://www.virustotal.com/gui/domain/pop3.baj.ac.uk)
* [www.baj.ac.uk](https://www.virustotal.com/gui/domain/www.baj.ac.uk)
* [autodiscover.baj.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.baj.ac.uk)

### 3. IP Resolution Evolution
Historical IP tracking indicates a standard infrastructure evolution over time, migrating from cloud and web hosting environments (such as Google Cloud IPs `35.x.x.x`) to the current active host:
* [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) (Most recent resolution: December 5, 2024)
* [35.197.193.176](https://www.virustotal.com/gui/ip-address/35.197.193.176) (Resolved April 2, 2022)
* [35.246.94.104](https://www.virustotal.com/gui/ip-address/35.246.94.104) (Resolved February 21, 2021)
* [35.197.228.225](https://www.virustotal.com/gui/ip-address/35.197.228.225) (Resolved October 28, 2019)
* [178.79.188.168](https://www.virustotal.com/gui/ip-address/178.79.188.168) (Resolved March 9, 2017)

### 4. Secondary Domain: [holts.ac.uk](https://www.virustotal.com/gui/domain/holts.ac.uk)
* **Verdict**: 0/91 Vendors (UNDETECTED). While the domain apex itself is clean, its HTTP entry point carries the minor low-severity flag noted in Section IV.

---

## Target (DOMAIN): [baj.ac.uk](https://www.virustotal.com/gui/domain/baj.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://baj.ac.uk/](https://www.virustotal.com/gui/url/c42c1c4bdff452d37df905aabfe63bcd52a66c6283c1a5ee23c1e9ae82fe5780) *(Verdict: 0/92 malicious)*
  - [https://baj.ac.uk/wp-content/uploads/2026/04/Hand-out_A4-Foundation-Diploma-in-Art-Design-Portfolio-Guidelines_2026-04-14.pdf](https://www.virustotal.com/gui/url/90bfc43977e8566fb6a7b1a5f692322b3a87ca356090f5bb8c4c737a24ac9354) *(Verdict: 0/93 malicious)*
  - [https://baj.ac.uk/foundation-diploma-in-art-design](https://www.virustotal.com/gui/url/490f497b69aa53c7c86036269da98167d7a647e4b077b93471d44539e17f97a7) *(Verdict: 0/92 malicious)*
  - [https://baj.ac.uk/](https://www.virustotal.com/gui/url/c67370f0074813abe97467732b83278f52fa113ec79173b75fe68006c2ea38e8) *(Verdict: 0/91 malicious)*
  - [https://baj.ac.uk/baj-insight-is-blackamoor-jewellery-racist/](https://www.virustotal.com/gui/url/fe3ad5e92f360ee2addb5c8fcd8502ff8350417a69feaf0b1e4e273cee96b00e) *(Verdict: 0/98 malicious)*
  - [https://baj.ac.uk/academic-support/](https://www.virustotal.com/gui/url/09404732ef6d9f671bd6abfcb110d3df0e7c31cdbc9f66596f9b764cf922b4bf) *(Verdict: 0/97 malicious)*
  - [https://baj.ac.uk/fe-examinations-invigilation-policy-2024-25/](https://www.virustotal.com/gui/url/a32a695ab1258c8fbc93c061d4e3dee539ebef22d9558b905442c7a9301d77f4) *(Verdict: 0/97 malicious)*
  - [https://baj.ac.uk/orthographic-drawing-guide-jewellers/](https://www.virustotal.com/gui/url/7516073e70a67e4fe1c85a8ccc8a61ea5dfb5f60a860b8677988d1438d95b636) *(Verdict: 0/96 malicious)*
  - [https://baj.ac.uk/higher-education/](https://www.virustotal.com/gui/url/283f5d5ee3ddcf7b013c51c9bb44c03c102c12e8c9c08cef9f087d29df322757) *(Verdict: 0/96 malicious)*
  - [https://baj.ac.uk/sheffield-campus/](https://www.virustotal.com/gui/url/ca628c6183c62be10008eda6e1f02d7fb3a45262f8039b008246746f336f3939) *(Verdict: 0/92 malicious)*
  - [https://baj.ac.uk/business-creative-industries/](https://www.virustotal.com/gui/url/5298a456ba318e9572611ce04bc58a607552ff0c71ac34d91d1b4861353847bb) *(Verdict: 0/91 malicious)*
  - [https://baj.ac.uk/jewellery-courses/https:/baj.ac.uk/product/jewellery-bench-skills-chain-making/](https://www.virustotal.com/gui/url/4e0429282ed6a9a7052b24e43167bd9ba4794eea20a575b3964e5838a84f91f1) *(Verdict: 0/91 malicious)*
  - [https://baj.ac.uk/product/jewellery-bench-skills-chain-making/](https://www.virustotal.com/gui/url/a7e377b60e8414f80307dbac08f9092120bb06449bfa9edcab1bdf3cc8b6626c) *(Verdict: 0/91 malicious)*
  - [https://baj.ac.uk/teachers/](https://www.virustotal.com/gui/url/7f3769469fc7b70d618f94ac7003eb3aed9973028697b123788c955adb38e9d2) *(Verdict: 0/90 malicious)*
  - [https://baj.ac.uk/our-campuses/](https://www.virustotal.com/gui/url/c0da89c792a644d78cbdb23c9eaa9367ae1488664d1a6e7386aee038adc13b0c) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2024-12-05)*
  - [35.197.193.176](https://www.virustotal.com/gui/ip-address/35.197.193.176) *(Date: 2022-04-02)*
  - [35.246.94.104](https://www.virustotal.com/gui/ip-address/35.246.94.104) *(Date: 2021-02-21)*
  - [35.197.228.225](https://www.virustotal.com/gui/ip-address/35.197.228.225) *(Date: 2019-10-28)*
  - [178.79.188.168](https://www.virustotal.com/gui/ip-address/178.79.188.168) *(Date: 2017-03-09)*
- **Subdomains**:
  - [baj.ac.uk](https://www.virustotal.com/gui/domain/baj.ac.uk)
  - [business.baj.ac.uk](https://www.virustotal.com/gui/domain/business.baj.ac.uk)
  - [pop3.baj.ac.uk](https://www.virustotal.com/gui/domain/pop3.baj.ac.uk)
  - [www.baj.ac.uk](https://www.virustotal.com/gui/domain/www.baj.ac.uk)
  - [autodiscover.baj.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.baj.ac.uk)
---
## Target (DOMAIN): [holts.ac.uk](https://www.virustotal.com/gui/domain/holts.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://holts.ac.uk/](https://www.virustotal.com/gui/url/2c654149d3cd54e63e49b77d95ed1dbae76c96385b2890cc7229f660b84fe28a) *(Verdict: 1/96 malicious)*
---