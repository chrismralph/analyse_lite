# GTI Analysis Report
Generated on: 2026-07-31 13:31:53


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Domain & Infrastructure Assessment

**Generated:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Source Assessment Data:** VirusTotal / Google Threat Intelligence (GTI) Aggregated Analysis

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across a set of domain infrastructure targets associated with UK higher/further education and institutional project domains: [ccf-project.ac.uk](https://www.virustotal.com/gui/domain/ccf-project.ac.uk), [runshaw.ac.uk](https://www.virustotal.com/gui/domain/runshaw.ac.uk), and [runshawcollege.ac.uk](https://www.virustotal.com/gui/domain/runshawcollege.ac.uk).

### Key Findings & Trends
1. **Zero Security Vendor Detections:** Across all evaluated domains, subdomains, and associated web endpoints, **0/91 (or up to 0/98 on specific URL engines)** security vendors flagged any target as malicious. All evaluated targets maintain an assessment verdict of **UNDETECTED** with a threat severity level of **NONE**.
2. **Infrastructure Posture:** The evaluated domain names represent legitimate educational web infrastructure in the United Kingdom (`.ac.uk` TLD). The target [runshaw.ac.uk](https://www.virustotal.com/gui/domain/runshaw.ac.uk) hosts extensive academic, administrative, and student portals (e.g., electronic learning systems, API endpoints, print gateway servers, and application forms).
3. **Historical Resolution Tracking:** IP resolution histories spanning from 2015 to 2025 demonstrate standard infrastructure migration patterns across commercial hosting providers (e.g., OVH, cloud/hosting providers) and educational network blocks.
4. **Overall Risk Rating:** **LOW / BENIGN**. No active threat campaigns, malicious file hashes, command-and-control (C2) activity, or phishing operations were identified in connection with these assets.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the aggregated threat intelligence dataset, **no Threat Actors** (APT groups, financially motivated cybercrime collectives, or hacktivists) are linked to [ccf-project.ac.uk](https://www.virustotal.com/gui/domain/ccf-project.ac.uk), [runshaw.ac.uk](https://www.virustotal.com/gui/domain/runshaw.ac.uk), or [runshawcollege.ac.uk](https://www.virustotal.com/gui/domain/runshawcollege.ac.uk). 

### Campaign Analysis
No malicious campaigns (such as credential harvesting, targeted spear-phishing, or malware distribution drives) were discovered within the target data. 

#### Exposure & Attack Surface Assessment
While no malicious activity was detected, academic infrastructure frequently represents an attractive target for threat actors seeking initial access through perimeter services. External endpoints identified during analysis include:
* Administrative portals: [ebis.runshaw.ac.uk](https://www.virustotal.com/gui/domain/ebis.runshaw.ac.uk), [qmist.runshaw.ac.uk](https://www.virustotal.com/gui/domain/qmist.runshaw.ac.uk), and [api.runshaw.ac.uk](https://www.virustotal.com/gui/domain/api.runshaw.ac.uk).
* Perimeter appliances / Gateways: [canon-gw.runshaw.ac.uk](https://www.virustotal.com/gui/domain/canon-gw.runshaw.ac.uk) and [mypc.runshaw.ac.uk](https://www.virustotal.com/gui/domain/mypc.runshaw.ac.uk).

Security teams should maintain rigorous vulnerability management and access control policies on these publicly exposed infrastructure nodes to prevent opportunistic exploitation.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Enforce HTTPS Redirects and Modern TLS Configurations:** Ensure legacy unencrypted HTTP endpoints (such as [http://www.runshaw.ac.uk/](https://www.virustotal.com/gui/url/f83a69505857d9ef36133e8c96cca20db900997925de475d7968f7bf12f034c1), [http://openday.runshaw.ac.uk/](https://www.virustotal.com/gui/url/ca60899c9ea9333f22bca720075ce65754ad4fe382d46c6037f1e0c7b7c72ee4), [http://aspire.runshaw.ac.uk/](https://www.virustotal.com/gui/url/7582c6ef23be13989ddb47294ad5a52c155092170a7d7026fabc14177c9c9af7), [http://yourfuture.runshaw.ac.uk/](https://www.virustotal.com/gui/url/9268f1c63894e4a3f2f164b7d48fc40986c1ab43221c514c8656d9f4bd1840b0), and [http://runshaw.ac.uk/](https://www.virustotal.com/gui/url/190fb8341f0941563808f08793c8b167e78016af98f99817c83ac2be750520cd)) strictly force redirection to HTTPS with HSTS enabled.
2. **Subdomain and Endpoint Hardening:** Audit peripheral subdomains such as [canon-gw.runshaw.ac.uk](https://www.virustotal.com/gui/domain/canon-gw.runshaw.ac.uk), [ebis.runshaw.ac.uk](https://www.virustotal.com/gui/domain/ebis.runshaw.ac.uk), and [api.runshaw.ac.uk](https://www.virustotal.com/gui/domain/api.runshaw.ac.uk) to ensure multi-factor authentication (MFA) is enforced and legacy administrative protocols are disabled.
3. **Continuous Domain Brand Monitoring:** Continuously monitor lookalike domains registered outside the official `.ac.uk` registry designed to typosquat or spoof institutional assets.

### Draft YARA Rule
Because no malicious files or payload binaries were present in the analysis dataset, the following detection rule is drafted for proactively hunting external threat artifacts or phishing lures that spoof or illegally reference these academic domains.

```yara
rule Hunt_Academic_Domain_Brand_Spoofing {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects instances of target institutional domains embedded within external scripts, suspicious documents, or credential lures"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain1 = "ccf-project.ac.uk" ascii wide nocase
        $domain2 = "runshaw.ac.uk" ascii wide nocase
        $domain3 = "runshawcollege.ac.uk" ascii wide nocase
    condition:
        any of ($domain*)
}
```

### Network Blocklist / Watchlist Candidates
*Note: None of the following IP addresses or domains currently exhibit malicious behavior. They are listed below for organizational network perimeter asset tracking and baseline observability.*

#### Monitored Infrastructure IP Addresses
* Current/Recent IPv4 Resolution Nodes:
  * [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) (Resolved 2025-01-17)
  * [185.206.180.114](https://www.virustotal.com/gui/ip-address/185.206.180.114) (Resolved 2021-03-03)
* Historical Resolution IPs (Audit/Telemetry Baseline):
  * [193.39.254.117](https://www.virustotal.com/gui/ip-address/193.39.254.117)
  * [193.39.254.116](https://www.virustotal.com/gui/ip-address/193.39.254.116)
  * [89.145.77.230](https://www.virustotal.com/gui/ip-address/89.145.77.230)
  * [178.32.152.214](https://www.virustotal.com/gui/ip-address/178.32.152.214)
  * [5.254.113.102](https://www.virustotal.com/gui/ip-address/5.254.113.102)
  * [5.254.113.29](https://www.virustotal.com/gui/ip-address/5.254.113.29)
  * [46.166.184.104](https://www.virustotal.com/gui/ip-address/46.166.184.104)
  * [185.206.180.124](https://www.virustotal.com/gui/ip-address/185.206.180.124)
  * [149.56.147.39](https://www.virustotal.com/gui/ip-address/149.56.147.39)

---

## IV. Key Threats Identified

The dataset was analyzed and categorized by threat severity level based on VirusTotal security vendor scores and threat engine classifications.

### 🔴 Critical Severity Threats
*No items identified in this category.*

### 🟠 High Severity Threats
*No items identified in this category.*

### 🟡 Medium Severity Threats
*No items identified in this category.*

### 🔵 Low Severity / Informational Findings
*No items identified in this category.*

### ⚪ Severity: NONE (Fully Undetected / Clean Assets)
All primary domain targets evaluated were verified as clean:
* [ccf-project.ac.uk](https://www.virustotal.com/gui/domain/ccf-project.ac.uk) — Verdict: 0/91 Vendors (UNDETECTED)
* [runshaw.ac.uk](https://www.virustotal.com/gui/domain/runshaw.ac.uk) — Verdict: 0/91 Vendors (UNDETECTED)
* [runshawcollege.ac.uk](https://www.virustotal.com/gui/domain/runshawcollege.ac.uk) — Verdict: 0/91 Vendors (UNDETECTED)

---

## V. Undetected/Benign Observations

Detailed breakdown of benign subdomains, endpoints, and associated institutional web infrastructure evaluated during this assessment:

### 1. Target Domain: [ccf-project.ac.uk](https://www.virustotal.com/gui/domain/ccf-project.ac.uk)
* **Assessment**: UNDETECTED (0/91 security vendors flagged)
* **Associated Infrastructure / Subdomains**:
  * [missedlearning.ccf-project.ac.uk](https://www.virustotal.com/gui/domain/missedlearning.ccf-project.ac.uk) — Subdomain designated for academic project tracking/learning resources.

### 2. Target Domain: [runshaw.ac.uk](https://www.virustotal.com/gui/domain/runshaw.ac.uk)
* **Assessment**: UNDETECTED (0/91 security vendors flagged)
* **Associated URLs Evaluated**:
  * [https://yourfuture.runshaw.ac.uk/](https://www.virustotal.com/gui/url/3eea79cd5724f9267d082987fd04886344a1359d737253c3b7914aba462e6bc4) (0/92 malicious)
  * [https://elearn.runshaw.ac.uk/](https://www.virustotal.com/gui/url/35db1c1aae42820c8b53fd113546b1ae35b058bcc968322c7f8ea702e89085a5) (0/92 malicious)
  * [http://www.runshaw.ac.uk/](https://www.virustotal.com/gui/url/f83a69505857d9ef36133e8c96cca20db900997925de475d7968f7bf12f034c1) (0/92 malicious)
  * [http://openday.runshaw.ac.uk/](https://www.virustotal.com/gui/url/ca60899c9ea9333f22bca720075ce65754ad4fe382d46c6037f1e0c7b7c72ee4) (0/92 malicious)
  * [http://aspire.runshaw.ac.uk/](https://www.virustotal.com/gui/url/7582c6ef23be13989ddb47294ad5a52c155092170a7d7026fabc14177c9c9af7) (0/92 malicious)
  * [https://www.runshaw.ac.uk/](https://www.virustotal.com/gui/url/d6063c23034b17d16c529d56bbfd12a02d1a01af3d46151d24c379c75e05d762) (0/92 malicious)
  * [https://runshaw.ac.uk/](https://www.virustotal.com/gui/url/fa88f4bd81deab9dd725f8c670a757a40b07fd1fd2b0e0bcf270881073df1c3b) (0/91 malicious)
  * [http://yourfuture.runshaw.ac.uk/](https://www.virustotal.com/gui/url/9268f1c63894e4a3f2f164b7d48fc40986c1ab43221c514c8656d9f4bd1840b0) (0/93 malicious)
  * [https://openday.runshaw.ac.uk/](https://www.virustotal.com/gui/url/68625b2b1ae3e752349447e2d06ee943dd059962d560b4001e7e8e87cc3aa852) (0/93 malicious)
  * [https://runshaw.ac.uk/study-at-runshaw/adultcollege/showcase-events/](https://www.virustotal.com/gui/url/c7709f8339c039494d0923928eb90dd7a458cbe7b3dbeb46ac98f176c41bbb7a) (0/95 malicious)
  * [http://runshaw.ac.uk/](https://www.virustotal.com/gui/url/190fb8341f0941563808f08793c8b167e78016af98f99817c83ac2be750520cd) (0/92 malicious)
  * [https://apply.runshaw.ac.uk/](https://www.virustotal.com/gui/url/febe7b574af611d7bea9babb8e25f63c5fce41fda60be0024860828df810a96c) (0/94 malicious)
  * [https://runshaw.ac.uk/apprenticeships-vacancies](https://www.virustotal.com/gui/url/316d9b1e6ec4a2266562f7b06066482f1f694b6915e4476bdd9db29472fc617a) (0/98 malicious)
  * [https://runshaw.ac.uk/study-at-runshaw/experience-runshaw/](https://www.virustotal.com/gui/url/6ac6a97122e860628eeab431544146871132fa73468baa9d39bffdca6a9e2fb6) (0/98 malicious)
  * [https://streaming.runshaw.ac.uk/](https://www.virustotal.com/gui/url/74712aa223e91e39255ef4f86e833fd20adc21f3a3eff60c066f0cee1e22706a) (0/98 malicious)
* **Subdomains Discovered**:
  * [prospectus.runshaw.ac.uk](https://www.virustotal.com/gui/domain/prospectus.runshaw.ac.uk)
  * [runshaw.ac.uk](https://www.virustotal.com/gui/domain/runshaw.ac.uk)
  * [qmist.runshaw.ac.uk](https://www.virustotal.com/gui/domain/qmist.runshaw.ac.uk)
  * [rise.runshaw.ac.uk](https://www.virustotal.com/gui/domain/rise.runshaw.ac.uk)
  * [digital.runshaw.ac.uk](https://www.virustotal.com/gui/domain/digital.runshaw.ac.uk)
  * [aspire.runshaw.ac.uk](https://www.virustotal.com/gui/domain/aspire.runshaw.ac.uk)
  * [xtra.runshaw.ac.uk](https://www.virustotal.com/gui/domain/xtra.runshaw.ac.uk)
  * [futureready.runshaw.ac.uk](https://www.virustotal.com/gui/domain/futureready.runshaw.ac.uk)
  * [studentbulletin.runshaw.ac.uk](https://www.virustotal.com/gui/domain/studentbulletin.runshaw.ac.uk)
  * [create.runshaw.ac.uk](https://www.virustotal.com/gui/domain/create.runshaw.ac.uk)
  * [mypc.runshaw.ac.uk](https://www.virustotal.com/gui/domain/mypc.runshaw.ac.uk)
  * [api.runshaw.ac.uk](https://www.virustotal.com/gui/domain/api.runshaw.ac.uk)
  * [yourfuture.runshaw.ac.uk](https://www.virustotal.com/gui/domain/yourfuture.runshaw.ac.uk)
  * [ebis.runshaw.ac.uk](https://www.virustotal.com/gui/domain/ebis.runshaw.ac.uk)
  * [canon-gw.runshaw.ac.uk](https://www.virustotal.com/gui/domain/canon-gw.runshaw.ac.uk)

### 3. Target Domain: [runshawcollege.ac.uk](https://www.virustotal.com/gui/domain/runshawcollege.ac.uk)
* **Assessment**: UNDETECTED (0/91 security vendors flagged)
* **Subdomain**:
  * [www.runshawcollege.ac.uk](https://www.virustotal.com/gui/domain/www.runshawcollege.ac.uk)

### Conclusion
All submitted domains and child resources demonstrate a clean security posture in security engine scans. No proactive blocking or remediation is required for these assets, though standard perimeter defense and attack surface monitoring remain recommended.

---

## Target (DOMAIN): [ccf-project.ac.uk](https://www.virustotal.com/gui/domain/ccf-project.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [missedlearning.ccf-project.ac.uk](https://www.virustotal.com/gui/domain/missedlearning.ccf-project.ac.uk)
---
## Target (DOMAIN): [runshaw.ac.uk](https://www.virustotal.com/gui/domain/runshaw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://yourfuture.runshaw.ac.uk/](https://www.virustotal.com/gui/url/3eea79cd5724f9267d082987fd04886344a1359d737253c3b7914aba462e6bc4) *(Verdict: 0/92 malicious)*
  - [https://elearn.runshaw.ac.uk/](https://www.virustotal.com/gui/url/35db1c1aae42820c8b53fd113546b1ae35b058bcc968322c7f8ea702e89085a5) *(Verdict: 0/92 malicious)*
  - [http://www.runshaw.ac.uk/](https://www.virustotal.com/gui/url/f83a69505857d9ef36133e8c96cca20db900997925de475d7968f7bf12f034c1) *(Verdict: 0/92 malicious)*
  - [http://openday.runshaw.ac.uk/](https://www.virustotal.com/gui/url/ca60899c9ea9333f22bca720075ce65754ad4fe382d46c6037f1e0c7b7c72ee4) *(Verdict: 0/92 malicious)*
  - [http://aspire.runshaw.ac.uk/](https://www.virustotal.com/gui/url/7582c6ef23be13989ddb47294ad5a52c155092170a7d7026fabc14177c9c9af7) *(Verdict: 0/92 malicious)*
  - [https://www.runshaw.ac.uk/](https://www.virustotal.com/gui/url/d6063c23034b17d16c529d56bbfd12a02d1a01af3d46151d24c379c75e05d762) *(Verdict: 0/92 malicious)*
  - [https://runshaw.ac.uk/](https://www.virustotal.com/gui/url/fa88f4bd81deab9dd725f8c670a757a40b07fd1fd2b0e0bcf270881073df1c3b) *(Verdict: 0/91 malicious)*
  - [http://yourfuture.runshaw.ac.uk/](https://www.virustotal.com/gui/url/9268f1c63894e4a3f2f164b7d48fc40986c1ab43221c514c8656d9f4bd1840b0) *(Verdict: 0/93 malicious)*
  - [https://openday.runshaw.ac.uk/](https://www.virustotal.com/gui/url/68625b2b1ae3e752349447e2d06ee943dd059962d560b4001e7e8e87cc3aa852) *(Verdict: 0/93 malicious)*
  - [https://runshaw.ac.uk/study-at-runshaw/adultcollege/showcase-events/](https://www.virustotal.com/gui/url/c7709f8339c039494d0923928eb90dd7a458cbe7b3dbeb46ac98f176c41bbb7a) *(Verdict: 0/95 malicious)*
  - [http://runshaw.ac.uk/](https://www.virustotal.com/gui/url/190fb8341f0941563808f08793c8b167e78016af98f99817c83ac2be750520cd) *(Verdict: 0/92 malicious)*
  - [https://apply.runshaw.ac.uk/](https://www.virustotal.com/gui/url/febe7b574af611d7bea9babb8e25f63c5fce41fda60be0024860828df810a96c) *(Verdict: 0/94 malicious)*
  - [https://runshaw.ac.uk/apprenticeships-vacancies](https://www.virustotal.com/gui/url/316d9b1e6ec4a2266562f7b06066482f1f694b6915e4476bdd9db29472fc617a) *(Verdict: 0/98 malicious)*
  - [https://runshaw.ac.uk/study-at-runshaw/experience-runshaw/](https://www.virustotal.com/gui/url/6ac6a97122e860628eeab431544146871132fa73468baa9d39bffdca6a9e2fb6) *(Verdict: 0/98 malicious)*
  - [https://streaming.runshaw.ac.uk/](https://www.virustotal.com/gui/url/74712aa223e91e39255ef4f86e833fd20adc21f3a3eff60c066f0cee1e22706a) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2025-01-17)*
  - [193.39.254.117](https://www.virustotal.com/gui/ip-address/193.39.254.117) *(Date: 2022-01-06)*
  - [193.39.254.116](https://www.virustotal.com/gui/ip-address/193.39.254.116) *(Date: 2019-09-15)*
  - [89.145.77.230](https://www.virustotal.com/gui/ip-address/89.145.77.230) *(Date: 2018-10-13)*
  - [178.32.152.214](https://www.virustotal.com/gui/ip-address/178.32.152.214) *(Date: 2015-11-20)*
  - [5.254.113.102](https://www.virustotal.com/gui/ip-address/5.254.113.102) *(Date: 2015-11-03)*
  - [5.254.113.29](https://www.virustotal.com/gui/ip-address/5.254.113.29) *(Date: 2015-08-07)*
- **Subdomains**:
  - [prospectus.runshaw.ac.uk](https://www.virustotal.com/gui/domain/prospectus.runshaw.ac.uk)
  - [runshaw.ac.uk](https://www.virustotal.com/gui/domain/runshaw.ac.uk)
  - [qmist.runshaw.ac.uk](https://www.virustotal.com/gui/domain/qmist.runshaw.ac.uk)
  - [rise.runshaw.ac.uk](https://www.virustotal.com/gui/domain/rise.runshaw.ac.uk)
  - [digital.runshaw.ac.uk](https://www.virustotal.com/gui/domain/digital.runshaw.ac.uk)
  - [aspire.runshaw.ac.uk](https://www.virustotal.com/gui/domain/aspire.runshaw.ac.uk)
  - [xtra.runshaw.ac.uk](https://www.virustotal.com/gui/domain/xtra.runshaw.ac.uk)
  - [futureready.runshaw.ac.uk](https://www.virustotal.com/gui/domain/futureready.runshaw.ac.uk)
  - [studentbulletin.runshaw.ac.uk](https://www.virustotal.com/gui/domain/studentbulletin.runshaw.ac.uk)
  - [create.runshaw.ac.uk](https://www.virustotal.com/gui/domain/create.runshaw.ac.uk)
  - [mypc.runshaw.ac.uk](https://www.virustotal.com/gui/domain/mypc.runshaw.ac.uk)
  - [api.runshaw.ac.uk](https://www.virustotal.com/gui/domain/api.runshaw.ac.uk)
  - [yourfuture.runshaw.ac.uk](https://www.virustotal.com/gui/domain/yourfuture.runshaw.ac.uk)
  - [ebis.runshaw.ac.uk](https://www.virustotal.com/gui/domain/ebis.runshaw.ac.uk)
  - [canon-gw.runshaw.ac.uk](https://www.virustotal.com/gui/domain/canon-gw.runshaw.ac.uk)
---
## Target (DOMAIN): [runshawcollege.ac.uk](https://www.virustotal.com/gui/domain/runshawcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.206.180.114](https://www.virustotal.com/gui/ip-address/185.206.180.114) *(Date: 2021-03-03)*
  - [46.166.184.104](https://www.virustotal.com/gui/ip-address/46.166.184.104) *(Date: 2019-11-28)*
  - [185.206.180.124](https://www.virustotal.com/gui/ip-address/185.206.180.124) *(Date: 2019-11-28)*
  - [149.56.147.39](https://www.virustotal.com/gui/ip-address/149.56.147.39) *(Date: 2017-05-19)*
- **Subdomains**:
  - [www.runshawcollege.ac.uk](https://www.virustotal.com/gui/domain/www.runshawcollege.ac.uk)
---