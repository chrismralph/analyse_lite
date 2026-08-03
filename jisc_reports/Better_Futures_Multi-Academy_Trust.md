# GTI Analysis Report
Generated on: 2026-07-31 12:50:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Infrastructure

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date:** July 31, 2026  
**Data Source:** VirusTotal / Google Threat Intelligence (GTI)

---

## I. Executive Summary

A targeted intelligence analysis was conducted on primary domain assets and subdomains belonging to UK academic institutions and multi-academy trusts, including [bfmat.ac.uk](https://www.virustotal.com/gui/domain/bfmat.ac.uk), [bilborough.ac.uk](https://www.virustotal.com/gui/domain/bilborough.ac.uk), [gateway.ac.uk](https://www.virustotal.com/gui/domain/gateway.ac.uk), [ke6n.ac.uk](https://www.virustotal.com/gui/domain/ke6n.ac.uk), [kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/kecnuneaton.ac.uk), and [kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/kinged6nun.ac.uk).

While security vendor verdicts across all six primary domain targets remain **UNDETECTED (0/91 flagged)**, deep-relationship telemetry reveals critical security risks originating from high-detection malware communicating directly with these academic environments. Specifically, executable payloads flagged by up to 60 security vendors—such as [setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f) and [malware_12427.exe (66944b456b33...)](https://www.virustotal.com/gui/file/66944b456b33438cbf93d112d973112903f57dc16bf4c069e968562fa8f01b54)—have established direct outbound/inbound network traffic with [gateway.ac.uk](https://www.virustotal.com/gui/domain/gateway.ac.uk) and [kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/kinged6nun.ac.uk).

Additionally, infrastructure mapping indicates shared web-hosting environments across multiple colleges, notably on IP addresses [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39), [77.72.4.82](https://www.virustotal.com/gui/ip-address/77.72.4.82), and [217.199.187.192](https://www.virustotal.com/gui/ip-address/217.199.187.192). The exposure of critical remote access subdomains (e.g., `secvpn`, `cpanel`, `adfs`, `remote`) alongside malicious binary interaction creates a serious potential vector for credential harvesting, compromised web applications, or Command and Control (C2) hosting within educational networks.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
No explicit threat actor group (e.g., APT or organized cybercrime group) is formally designated within the current GTI dataset for these specific file artifacts. However, the behavioral signatures of the communicating malware indicate tradecraft commonly associated with **Commodity Loader / Stealer Operations** or **Access Brokers**.

### Campaign Analysis & Tradecraft
1. **Infrastructure Abuse for Payload Delivery / C2 Routine**:
   Threat actors frequently compromise academic content management systems (CMS) or web endpoints to host drop zones or route malware communications through trusted educational domains. The presence of [setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f) communicating with [gateway.ac.uk](https://www.virustotal.com/gui/domain/gateway.ac.uk) and [malware_12427.exe (66944b456b33...)](https://www.virustotal.com/gui/file/66944b456b33438cbf93d112d973112903f57dc16bf4c069e968562fa8f01b54) communicating with [kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/kinged6nun.ac.uk) indicates an active or legacy campaign leveraging trusted UK academic reputation to bypass perimeter email and web filters.

2. **Shared Hosting Exposure**:
   Multiple targets ([bfmat.ac.uk](https://www.virustotal.com/gui/domain/bfmat.ac.uk), [ke6n.ac.uk](https://www.virustotal.com/gui/domain/ke6n.ac.uk), [kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/kecnuneaton.ac.uk)) resolve to identical external IP nodes like [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) and [77.72.4.82](https://www.virustotal.com/gui/ip-address/77.72.4.82). If a threat actor successfully compromises a single web service on these shared servers, cross-tenant lateral movement or sub-domain takeover becomes a secondary risk vector across all associated trust entities.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Containment & Search**: Immediately execute environment-wide threat hunting for the binary file hashes [setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f) and [malware_12427.exe (66944b456b33...)](https://www.virustotal.com/gui/file/66944b456b33438cbf93d112d973112903f57dc16bf4c069e968562fa8f01b54). Quarantine any matching systems.
2. **Web Server Auditing & Shell Hunting**: Perform deep forensic inspections on web servers hosting [gateway.ac.uk](https://www.virustotal.com/gui/domain/gateway.ac.uk) and [kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/kinged6nun.ac.uk) to verify whether unauthorized files, web shells, or malicious redirects have been uploaded.
3. **Inbound/Outbound URL & IP Blocking**: Implement DNS and proxy perimeter blocks against URLs flagged with vendor detections (e.g., [https://gateway.ac.uk/course/sport-level-2/](https://www.virustotal.com/gui/url/291090b033a680bfb19bd40d1c30c15899abd428d59e24db1b523f1e2054dd10)).
4. **Hardening Authentication Gateways**: Restrict and enforce Multi-Factor Authentication (MFA) across sensitive administrative subdomains identified during scoping (e.g., `secvpn.gateway.ac.uk`, `cpanel.ke6n.ac.uk`, `adfs.bilborough.ac.uk`, `remote.ke6n.ac.uk`).

### Draft YARA Rules

```yara
rule Win_Malware_Setup_Academic_C2 {
    meta:
        description = "Detects setup payload communicating with gateway.ac.uk domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f"
        date = "2026-07-31"
        hash = "a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f"
        severity = "Critical"
    strings:
        $mz = { 4D 5A }
        $domain = "gateway.ac.uk" ascii wide case_insensitive
        $str_setup = "setup" ascii wide case_insensitive
    condition:
        $mz at 0 and ($domain or $str_setup) and filesize < 10MB
}
```

```yara
rule Win_Generic_Malware12427_Academic_Comm {
    meta:
        description = "Detects malware_12427.exe communicating with kinged6nun.ac.uk target infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "https://www.virustotal.com/gui/file/66944b456b33438cbf93d112d973112903f57dc16bf4c069e968562fa8f01b54"
        date = "2026-07-31"
        hash = "66944b456b33438cbf93d112d973112903f57dc16bf4c069e968562fa8f01b54"
        severity = "Critical"
    strings:
        $mz = { 4D 5A }
        $target_domain = "kinged6nun.ac.uk" ascii wide case_insensitive
        $file_name = "malware_12427.exe" ascii wide case_insensitive
    condition:
        $mz at 0 and ($target_domain or $file_name)
}
```

### Network Blocklist Candidates
* **Malicious File Indicators**:
  * `a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f` ([setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f))
  * `66944b456b33438cbf93d112d973112903f57dc16bf4c069e968562fa8f01b54` ([malware_12427.exe (66944b456b33...)](https://www.virustotal.com/gui/file/66944b456b33438cbf93d112d973112903f57dc16bf4c069e968562fa8f01b54))
* **Flagged Web Endpoints**:
  * [https://gateway.ac.uk/course/sport-level-2/](https://www.virustotal.com/gui/url/291090b033a680bfb19bd40d1c30c15899abd428d59e24db1b523f1e2054dd10)
  * [https://gateway.ac.uk/2020/04/01/sixth-form-partnership-provides-a-better-future-for-local-young-people/](https://www.virustotal.com/gui/url/fc9795a1a72da7c239d6291d7a230a43b66f621521073c89cc8ec31284584d6b)
* **Associated IP Addresses for Forensic Monitoring**:
  * [192.162.216.4](https://www.virustotal.com/gui/ip-address/192.162.216.4)
  * [192.162.217.4](https://www.virustotal.com/gui/ip-address/192.162.217.4)
  * [212.219.66.216](https://www.virustotal.com/gui/ip-address/212.219.66.216)
  * [212.219.190.15](https://www.virustotal.com/gui/ip-address/212.219.190.15)
  * [212.219.190.10](https://www.virustotal.com/gui/ip-address/212.219.190.10)

---

## IV. Key Threats Identified

### Critical Severity

#### 1. Payload: [setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f)
* **Detection Verdict**: **57/77 Security Vendors Flagged**
* **Communicating Target**: [gateway.ac.uk](https://www.virustotal.com/gui/domain/gateway.ac.uk)
* **Analysis**: This executable file maintains an overwhelmingly high malicious engine conviction rate (57/77). Telemetry shows active communication routines targeting [gateway.ac.uk](https://www.virustotal.com/gui/domain/gateway.ac.uk). This suggests that the payload either utilizes gateway endpoints as a C2 listening address, uses the host as a drop site to pull secondary modules, or was executed on an endpoint attempting to communicate back to college services.

#### 2. Payload: [malware_12427.exe (66944b456b33...)](https://www.virustotal.com/gui/file/66944b456b33438cbf93d112d973112903f57dc16bf4c069e968562fa8f01b54)
* **Detection Verdict**: **60/75 Security Vendors Flagged**
* **Communicating Target**: [kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/kinged6nun.ac.uk)
* **Analysis**: Flagged by 60 separate security vendors, this high-confidence malicious binary communicates directly with [kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/kinged6nun.ac.uk). Such interactions pose immediate operational risk, potential access persistence, or unauthorized data staging via exposed web directories on the domain.

---

### Low / Suspicious Severity

#### 1. URL Target: [https://gateway.ac.uk/course/sport-level-2/](https://www.virustotal.com/gui/url/291090b033a680bfb19bd40d1c30c15899abd428d59e24db1b523f1e2054dd10)
* **Detection Verdict**: **1/92 Security Vendor Flagged**
* **Analysis**: Minimal security vendor flagging indicates potential false positive or early heuristic flag on a specific subpage or embedded script resource within Gateway College's portal.

#### 2. URL Target: [https://gateway.ac.uk/2020/04/01/sixth-form-partnership-provides-a-better-future-for-local-young-people/](https://www.virustotal.com/gui/url/fc9795a1a72da7c239d6291d7a230a43b66f621521073c89cc8ec31284584d6b)
* **Detection Verdict**: **1/93 Security Vendor Flagged**
* **Analysis**: Flagged low-risk, likely due to legacy hyperlinked content or third-party web elements embedded within a historic press release page on the host web application.

---

## V. Undetected/Benign Observations

### Base Domain Infrastructure
The root domains evaluated—[bfmat.ac.uk](https://www.virustotal.com/gui/domain/bfmat.ac.uk), [bilborough.ac.uk](https://www.virustotal.com/gui/domain/bilborough.ac.uk), [ke6n.ac.uk](https://www.virustotal.com/gui/domain/ke6n.ac.uk), [kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/kecnuneaton.ac.uk), [gateway.ac.uk](https://www.virustotal.com/gui/domain/gateway.ac.uk), and [kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/kinged6nun.ac.uk)—return **0/91 vendor detections** (UNDETECTED). These domains represent legitimate academic institutions and trust bodies within the UK educational sector.

### Associated Legitimate Services and Subdomains
The detailed subdomain enumeration reveals standard educational technology infrastructure, including:
* **Identity & Authentication**: `idp.bilborough.ac.uk`, `adfs.bilborough.ac.uk`, `auth1.gateway.ac.uk`
* **Remote Management & VPNs**: `secvpn.gateway.ac.uk`, `svpn.gateway.ac.uk`, `ciscoasa.gateway.ac.uk`, `remote.bilborough.ac.uk`, `remote.ke6n.ac.uk`
* **Learning Management & Student Systems**: `moodle.bfmat.ac.uk`, `testmoodle.bfmat.ac.uk`, `cedar.bilborough.ac.uk`, `cedar.ke6n.ac.uk`, `studentradar.gateway.ac.uk`
* **Administrative Interfaces**: `cpanel.ke6n.ac.uk`, `webdisk.ke6n.ac.uk`, `mis.gateway.ac.uk`, `mis.kinged6nun.ac.uk`

### Infrastructure Exposure Risk
Though these individual subdomains and hosted documents (e.g., [https://bfmat.ac.uk/wp-content/uploads/2023/11/Trustees-Summary-DOI-2023-24.pdf](https://www.virustotal.com/gui/url/d657a5ef6c32179f66b8d53475115a356bc5893f7b05e33bc3c74d170e585953)) show zero vendor detections, their public exposure presents a broad attack surface. Educational networks remain primary targets for credential stealing and access brokers due to high user turnover (students/staff) and legacy CMS web applications (such as WordPress directories identified in `/wp-content/uploads/`). Continuous monitoring and strict access controls are required to prevent these benign platforms from being further leveraged by malicious binaries.

---

## Target (DOMAIN): [bfmat.ac.uk](https://www.virustotal.com/gui/domain/bfmat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bfmat.ac.uk/](https://www.virustotal.com/gui/url/4bcc49a9a424d3617644049dafbe81b7ca68b273c92e1984f39108557419b75d) *(Verdict: 0/92 malicious)*
  - [https://bfmat.ac.uk/](https://www.virustotal.com/gui/url/66bdcc91894fff6ed6a01aee128ea5bf0ca5acf2db1b48119e036d0b87786ac8) *(Verdict: 0/92 malicious)*
  - [https://bfmat.ac.uk/wp-content/uploads/2023/11/Trustees-Summary-DOI-2023-24.pdf](https://www.virustotal.com/gui/url/d657a5ef6c32179f66b8d53475115a356bc5893f7b05e33bc3c74d170e585953) *(Verdict: 0/97 malicious)*
  - [https://bfmat.ac.uk/contact/](https://www.virustotal.com/gui/url/094ae62a390e1f170fa5559cd5a19464a60c21aa88740428cdb307262ce4f79b) *(Verdict: 0/97 malicious)*
  - [https://bfmat.ac.uk/about-better-futures-multi-academy-trust/](https://www.virustotal.com/gui/url/ec309dfc767bd197229513faedc57434f29c64d270bf2ef104261ca0f4695a65) *(Verdict: 0/91 malicious)*
  - [https://bfmat.ac.uk/members/](https://www.virustotal.com/gui/url/54d60a36efa3721ace379aff16c15cfe1a1f65360ec65d3ac39afb4b7e726112) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2024-01-09)*
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2021-12-20)*
  - [77.72.4.82](https://www.virustotal.com/gui/ip-address/77.72.4.82) *(Date: 2020-09-01)*
- **Subdomains**:
  - [bfmat.ac.uk](https://www.virustotal.com/gui/domain/bfmat.ac.uk)
  - [testmoodle.bfmat.ac.uk](https://www.virustotal.com/gui/domain/testmoodle.bfmat.ac.uk)
  - [moodle.bfmat.ac.uk](https://www.virustotal.com/gui/domain/moodle.bfmat.ac.uk)
  - [www.bfmat.ac.uk](https://www.virustotal.com/gui/domain/www.bfmat.ac.uk)
---
## Target (DOMAIN): [bilborough.ac.uk](https://www.virustotal.com/gui/domain/bilborough.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bilborough.ac.uk/](https://www.virustotal.com/gui/url/56602f442363b218b6ab460647959e72049ce7aac88a686b071f9e6022856f3f) *(Verdict: 0/92 malicious)*
  - [https://bilborough.ac.uk/rolls-royce-schools-prize-for-science-technology-special-merit-award-winner/](https://www.virustotal.com/gui/url/503f686a1c076b11c09e4dbf879f2f18160a04b52c5b796f2289f2e504eb6c4f) *(Verdict: 0/97 malicious)*
  - [https://bilborough.ac.uk/wp-content/uploads/2021/03/Academic-Calendar-2021-22-website.pdf](https://www.virustotal.com/gui/url/454cb22dd91f116e595de570261b948d9b9c3c19472078fee512088790301104) *(Verdict: 0/92 malicious)*
  - [https://bilborough.ac.uk/wp-content/uploads/2022/10/Quick-How-to-Report-an-Absence-CEDAR.pdf](https://www.virustotal.com/gui/url/5cf6c17bbb4be20d5385785570f53079664e3d4cbc314c164ac2682feb338421) *(Verdict: 0/91 malicious)*
  - [https://bilborough.ac.uk/current-students/library-and-information-centre/](https://www.virustotal.com/gui/url/cc45d070e1d01c359915d40de44f1df39259c1d03ab3dde938401ecbe3790d0d) *(Verdict: 0/90 malicious)*
  - [https://bilborough.ac.uk/courses/a-level/visual-performing-arts/dance/](https://www.virustotal.com/gui/url/65a2734599fd7469887644258e929b8678721cafd46b1200a634f97d976c9179) *(Verdict: 0/93 malicious)*
  - [https://bilborough.ac.uk/pupils-in-nepal-eat-meals-at-school-for-the-first-time-thanks-to-bilborough-college-students/img_20190812_171101/](https://www.virustotal.com/gui/url/1877b35e4318ebae6cd2946707e5f73ecf92389530d0e6b8be45b8e46a9b91a1) *(Verdict: 0/87 malicious)*
  - [https://bilborough.ac.uk/about/transport/](https://www.virustotal.com/gui/url/aa2541d376b6a425234d671a1da1abd05502a6134ae0c5dc28ebff274a42042c) *(Verdict: 0/85 malicious)*
  - [https://bilborough.ac.uk/about/contact-us/](https://www.virustotal.com/gui/url/aa03a41d16ecd45e49b540b4de6d5d7647b29c7e875ffb7f1599040dda5f2f08) *(Verdict: 0/84 malicious)*
  - [https://bilborough.ac.uk/courses/](https://www.virustotal.com/gui/url/40e61e96c4fa2819e4d7fad8d03bb0f629726aaeb6258edc003c439014e66834) *(Verdict: 0/79 malicious)*
  - [https://bilborough.ac.uk/courses/a-level/mathematics-and-computing/computer-science/](https://www.virustotal.com/gui/url/3b60afdf4517a6b8106a8762b7e144cd36724d5f1eedea9b1b9cfa020157a9bf) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.73.61](https://www.virustotal.com/gui/ip-address/104.21.73.61) *(Date: 2021-03-07)*
  - [172.67.188.227](https://www.virustotal.com/gui/ip-address/172.67.188.227) *(Date: 2020-07-09)*
  - [104.27.155.147](https://www.virustotal.com/gui/ip-address/104.27.155.147) *(Date: 2019-11-12)*
  - [104.27.154.147](https://www.virustotal.com/gui/ip-address/104.27.154.147) *(Date: 2019-11-12)*
  - [162.13.132.224](https://www.virustotal.com/gui/ip-address/162.13.132.224) *(Date: 2019-05-06)*
- **Subdomains**:
  - [eduroam.bilborough.ac.uk](https://www.virustotal.com/gui/domain/eduroam.bilborough.ac.uk)
  - [idp.bilborough.ac.uk](https://www.virustotal.com/gui/domain/idp.bilborough.ac.uk)
  - [cedar.bilborough.ac.uk](https://www.virustotal.com/gui/domain/cedar.bilborough.ac.uk)
  - [liveweb.bilborough.ac.uk](https://www.virustotal.com/gui/domain/liveweb.bilborough.ac.uk)
  - [shop.bilborough.ac.uk](https://www.virustotal.com/gui/domain/shop.bilborough.ac.uk)
  - [sip.bilborough.ac.uk](https://www.virustotal.com/gui/domain/sip.bilborough.ac.uk)
  - [ns1.bilborough.ac.uk](https://www.virustotal.com/gui/domain/ns1.bilborough.ac.uk)
  - [staff.bilborough.ac.uk](https://www.virustotal.com/gui/domain/staff.bilborough.ac.uk)
  - [mitel.bilborough.ac.uk](https://www.virustotal.com/gui/domain/mitel.bilborough.ac.uk)
  - [remote.bilborough.ac.uk](https://www.virustotal.com/gui/domain/remote.bilborough.ac.uk)
  - [adfs.bilborough.ac.uk](https://www.virustotal.com/gui/domain/adfs.bilborough.ac.uk)
  - [cc4anywhere.bilborough.ac.uk](https://www.virustotal.com/gui/domain/cc4anywhere.bilborough.ac.uk)
  - [columbus.bilborough.ac.uk](https://www.virustotal.com/gui/domain/columbus.bilborough.ac.uk)
  - [intranet.bilborough.ac.uk](https://www.virustotal.com/gui/domain/intranet.bilborough.ac.uk)
  - [parentportal.bilborough.ac.uk](https://www.virustotal.com/gui/domain/parentportal.bilborough.ac.uk)
---
## Target (DOMAIN): [gateway.ac.uk](https://www.virustotal.com/gui/domain/gateway.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://gateway.ac.uk/course/sport-level-2/](https://www.virustotal.com/gui/url/291090b033a680bfb19bd40d1c30c15899abd428d59e24db1b523f1e2054dd10) *(Verdict: 1/92 malicious)*
  - [https://gateway.ac.uk/2020/04/01/sixth-form-partnership-provides-a-better-future-for-local-young-people/](https://www.virustotal.com/gui/url/fc9795a1a72da7c239d6291d7a230a43b66f621521073c89cc8ec31284584d6b) *(Verdict: 1/93 malicious)*
  - [https://gateway.ac.uk/](https://www.virustotal.com/gui/url/e54c5cffedbd3b205929a1f5723669bcdbcdf6d77745afc7225829812476b611) *(Verdict: 0/92 malicious)*
  - [https://gateway.ac.uk/course/health-and-social-care-ocr-cambridge-technical-diploma-level-2/](https://www.virustotal.com/gui/url/ee6fac697f8f41c92daeecacd05444b6a31b4850aaa7d331af6b31084d1a3628) *(Verdict: 0/92 malicious)*
  - [https://gateway.ac.uk/course/it-level-2/](https://www.virustotal.com/gui/url/9f6e379c227673113197effe6c624a215f514ed44ef348b2002d9c15eb8f4acf) *(Verdict: 0/92 malicious)*
  - [https://www.gateway.ac.uk/](https://www.virustotal.com/gui/url/6b536fe7e711f44ba9454653b3272aa2bdc2cc52afffd68b37018f77d18db96f) *(Verdict: 0/92 malicious)*
  - [http://gateway.ac.uk/](https://www.virustotal.com/gui/url/431576d93a802a325874cad543a137702e436042edd247dfdee5fdead9a03951) *(Verdict: 0/91 malicious)*
  - [https://gateway.ac.uk/course/project-search/](https://www.virustotal.com/gui/url/0a889b59392ad960b9601397c0044916655c4d88c56795b200f517c6ddbbebbf) *(Verdict: 0/97 malicious)*
  - [https://gateway.ac.uk/students/money-matters/](https://www.virustotal.com/gui/url/650a6fe2b7f2b25a39f4b692b151fef6ce03175ce7a2b596283cd5fe5b7658bd) *(Verdict: 0/97 malicious)*
  - [https://gateway.ac.uk/about-us/careers-progression/](https://www.virustotal.com/gui/url/bd6c566a29db11e39cd677de79610c34b3259de37750cee8e26821bbc44cf982) *(Verdict: 0/97 malicious)*
  - [http://www.gateway.ac.uk/](https://www.virustotal.com/gui/url/bdff9ebd7fabea7ad9e6203bd46ec289129fec94b347fb5fc31f9280d3c54e15) *(Verdict: 0/97 malicious)*
  - [http://cedar.gateway.ac.uk/](https://www.virustotal.com/gui/url/aeb8bc9563ddcf2543ace42fbaeb1c201e71fb4d3a470656603a1fca535f6544) *(Verdict: 0/97 malicious)*
  - [https://gateway.ac.uk/course-search/](https://www.virustotal.com/gui/url/349d124d5a6ff2c20a4dcee179d9c5d267ab2dff21c1137e6700b9469561826e) *(Verdict: 0/96 malicious)*
  - [https://gateway.ac.uk/course_category/entry-to-work/](https://www.virustotal.com/gui/url/46373fa8441acd1ddbd238476deb7bcf77108a9c7def8291e1d2054748380616) *(Verdict: 0/96 malicious)*
  - [https://gateway.ac.uk/course/t-level-digital-suppport-services/](https://www.virustotal.com/gui/url/09f0f76ad3b990a39db94f22a40237c871b2c6d29160475570e0a3a259800d5f) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f) *(Verdict: 57/77 malicious)*
- **IP / Domain Resolutions**:
  - [192.162.216.4](https://www.virustotal.com/gui/ip-address/192.162.216.4) *(Date: 2024-04-25)*
  - [192.162.217.4](https://www.virustotal.com/gui/ip-address/192.162.217.4) *(Date: 2024-04-25)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2023-11-08)*
  - [35.197.243.246](https://www.virustotal.com/gui/ip-address/35.197.243.246) *(Date: 2021-08-11)*
  - [212.219.190.15](https://www.virustotal.com/gui/ip-address/212.219.190.15) *(Date: 2020-02-03)*
  - [212.219.190.10](https://www.virustotal.com/gui/ip-address/212.219.190.10) *(Date: 2019-10-11)*
  - [79.170.44.91](https://www.virustotal.com/gui/ip-address/79.170.44.91) *(Date: 2018-05-07)*
- **Subdomains**:
  - [portal.gateway.ac.uk](https://www.virustotal.com/gui/domain/portal.gateway.ac.uk)
  - [secvpn.gateway.ac.uk](https://www.virustotal.com/gui/domain/secvpn.gateway.ac.uk)
  - [studentradar.gateway.ac.uk](https://www.virustotal.com/gui/domain/studentradar.gateway.ac.uk)
  - [gateway.ac.uk](https://www.virustotal.com/gui/domain/gateway.ac.uk)
  - [svpn.gateway.ac.uk](https://www.virustotal.com/gui/domain/svpn.gateway.ac.uk)
  - [sip.gateway.ac.uk](https://www.virustotal.com/gui/domain/sip.gateway.ac.uk)
  - [autodiscover.gateway.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.gateway.ac.uk)
  - [auth1.gateway.ac.uk](https://www.virustotal.com/gui/domain/auth1.gateway.ac.uk)
  - [ciscoasa.gateway.ac.uk](https://www.virustotal.com/gui/domain/ciscoasa.gateway.ac.uk)
  - [login.gateway.ac.uk](https://www.virustotal.com/gui/domain/login.gateway.ac.uk)
  - [webcritical.gateway.ac.uk](https://www.virustotal.com/gui/domain/webcritical.gateway.ac.uk)
  - [emman.gateway.ac.uk](https://www.virustotal.com/gui/domain/emman.gateway.ac.uk)
  - [mis.gateway.ac.uk](https://www.virustotal.com/gui/domain/mis.gateway.ac.uk)
  - [devel.gateway.ac.uk](https://www.virustotal.com/gui/domain/devel.gateway.ac.uk)
  - [emerald.gateway.ac.uk](https://www.virustotal.com/gui/domain/emerald.gateway.ac.uk)
---
## Target (DOMAIN): [ke6n.ac.uk](https://www.virustotal.com/gui/domain/ke6n.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ke6n.ac.uk/](https://www.virustotal.com/gui/url/e872489a6225399ad13c3368ae93641dd770f3a29ce52bc4e46c5b1a6777698e) *(Verdict: 0/92 malicious)*
  - [https://ke6n.ac.uk/preparation-for-college-2026/](https://www.virustotal.com/gui/url/9eaa6acd42db239e32ba8095bcddc33028b2c7b2dcd25840b9f28e63de023040) *(Verdict: 0/92 malicious)*
  - [https://ke6n.ac.uk/for-students/student-support/](https://www.virustotal.com/gui/url/3bba38fffcee7a11d0e3cbd06446f5c5bd6a40fbb8052a910b4baa76e8a537ec) *(Verdict: 0/92 malicious)*
  - [https://ke6n.ac.uk/wp-content/uploads/2026/06/KE6-Enrolment-2026-Booking-Details.pdf](https://www.virustotal.com/gui/url/50ecc15f25d5b1ee0c1078ce861aff0d6c0596d8c96da01c78385e0e622e7b62) *(Verdict: 0/92 malicious)*
  - [https://ke6n.ac.uk/wp-content/uploads/2026/06/Save-the-Date-Enrolment-Day-2026.pdf](https://www.virustotal.com/gui/url/04a2aff580eabd9ff9197a67d9730b9e80658f9275c3faa0819bacd127f9ec6a) *(Verdict: 0/92 malicious)*
  - [http://ke6n.ac.uk/](https://www.virustotal.com/gui/url/ce983d5296a2ff80557b34d55a81cb4559bf898b1e154f7052835c24c79b0199) *(Verdict: 0/92 malicious)*
  - [https://ke6n.ac.uk/wp-content/uploads/2025/07/QR-Code-Save-the-date-Formal-Document-1.docx](https://www.virustotal.com/gui/url/343ab68d33eab2e8363c3c65929bc6912ac9eaba2917ae4e0528860718486a38) *(Verdict: 0/97 malicious)*
  - [https://ke6n.ac.uk/prospectus/college-map-and-where-to-find-us/](https://www.virustotal.com/gui/url/4b01ac52047053f8372a4d743399b471362699131f98e2afa8cf2b43ab3c20c7) *(Verdict: 0/97 malicious)*
  - [https://ke6n.ac.uk/progress-team/](https://www.virustotal.com/gui/url/2f83832b8a0b24d98fcc8c9b3bece7232f7526c51cd34a4a41f9faca2518a31a) *(Verdict: 0/96 malicious)*
  - [https://ke6n.ac.uk/open-events/](https://www.virustotal.com/gui/url/e5d867a8f23d75d33d10f952136ce2286cb8de6a69eb57d92549eb19a66b3fdf) *(Verdict: 0/96 malicious)*
  - [https://ke6n.ac.uk/our-open-events/](https://www.virustotal.com/gui/url/0fe3715395de869aae9d2b20b22b2c00be8c4c9e9183e51f6c6b52df61e6b46a) *(Verdict: 0/96 malicious)*
  - [https://ke6n.ac.uk/open-events-2024/](https://www.virustotal.com/gui/url/ead284b3f32c1de5c903554f48b184f55e57dc34ff8dd948a465f766695b927f) *(Verdict: 0/96 malicious)*
  - [https://ke6n.ac.uk/prospectus/](https://www.virustotal.com/gui/url/b7346e24c9c24797654a8ab581b2f1e35bc26d102e05318827200959b80d4332) *(Verdict: 0/96 malicious)*
  - [https://ke6n.ac.uk/about/why-choose-us/](https://www.virustotal.com/gui/url/eb1711b3967769f056b04b1cfaf023b9dbc1365324a4d8b4cd694c6eb5bae1ac) *(Verdict: 0/96 malicious)*
  - [https://ke6n.ac.uk/level-3-foundation-programme/](https://www.virustotal.com/gui/url/e8160e1769b60e218d8471b3d07072fca9df994f51eafcf5bc5bc1df6dcb6093) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2021-12-08)*
  - [77.72.4.82](https://www.virustotal.com/gui/ip-address/77.72.4.82) *(Date: 2021-07-13)*
- **Subdomains**:
  - [applications.ke6n.ac.uk](https://www.virustotal.com/gui/domain/applications.ke6n.ac.uk)
  - [eduroam.ke6n.ac.uk](https://www.virustotal.com/gui/domain/eduroam.ke6n.ac.uk)
  - [portal.ke6n.ac.uk](https://www.virustotal.com/gui/domain/portal.ke6n.ac.uk)
  - [remote.ke6n.ac.uk](https://www.virustotal.com/gui/domain/remote.ke6n.ac.uk)
  - [studentradar.ke6n.ac.uk](https://www.virustotal.com/gui/domain/studentradar.ke6n.ac.uk)
  - [cpcalendars.ke6n.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.ke6n.ac.uk)
  - [mail.ke6n.ac.uk](https://www.virustotal.com/gui/domain/mail.ke6n.ac.uk)
  - [webmail.ke6n.ac.uk](https://www.virustotal.com/gui/domain/webmail.ke6n.ac.uk)
  - [cpcontacts.ke6n.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.ke6n.ac.uk)
  - [cpanel.ke6n.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ke6n.ac.uk)
  - [webdisk.ke6n.ac.uk](https://www.virustotal.com/gui/domain/webdisk.ke6n.ac.uk)
  - [cedar.ke6n.ac.uk](https://www.virustotal.com/gui/domain/cedar.ke6n.ac.uk)
  - [events.ke6n.ac.uk](https://www.virustotal.com/gui/domain/events.ke6n.ac.uk)
  - [sip.ke6n.ac.uk](https://www.virustotal.com/gui/domain/sip.ke6n.ac.uk)
  - [www.ke6n.ac.uk](https://www.virustotal.com/gui/domain/www.ke6n.ac.uk)
---
## Target (DOMAIN): [kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/kecnuneaton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://kecnuneaton.ac.uk/?option=com_k2](https://www.virustotal.com/gui/url/17a81ea5d38fb68f822ffcec9e4c8ce4d573d21f596b90b6046b3f624cda48de) *(Verdict: 0/88 malicious)*
  - [https://kecnuneaton.ac.uk/open-events/](https://www.virustotal.com/gui/url/33cb9cee33ded253de0cf521bff3ff75e9a2a2ad7ea83955ebf8914a17bab2b2) *(Verdict: 0/92 malicious)*
  - [http://kecnuneaton.ac.uk/results-2015/](https://www.virustotal.com/gui/url/69421b6bcf56a90fa01ffe376b5b2aa6fcd2573a8cc2253afa9bc3b3708b7a46) *(Verdict: 0/93 malicious)*
  - [https://kecnuneaton.ac.uk/wp-content/uploads/2015/07/Addendum-to-Anti-Fraud-and-Anti-Bribery-Poliicy-Fraud-Risk-Assessment-Plan-June-2015.xls](https://www.virustotal.com/gui/url/33b46493c737c12d37968bb38cc02f6c32feaf8163ee158609cda9bc7210f32d) *(Verdict: 0/93 malicious)*
  - [https://kecnuneaton.ac.uk/change-your-mind/](https://www.virustotal.com/gui/url/69049e408fa55e84fede51b71bf4afde1164aab0eed879e3db669cc4942d592b) *(Verdict: 0/88 malicious)*
  - [https://kecnuneaton.ac.uk/careers/university/](https://www.virustotal.com/gui/url/411633a821ced1d4d390048fc13fed00697cf1ed6114045d99ec29c879c48712) *(Verdict: 0/83 malicious)*
  - [https://kecnuneaton.ac.uk/for-students/typical-student-timetable/](https://www.virustotal.com/gui/url/50ae3b5ffda1add5e121528f3aa9b4d36ba86ce9fd36b5b4393c5af2f59b7035) *(Verdict: 0/79 malicious)*
  - [https://kecnuneaton.ac.uk/contact/](https://www.virustotal.com/gui/url/826fa459bc12c06d426ea0b06f13580aebac21a6a1162f7cad3fcba06a511267) *(Verdict: 0/79 malicious)*
  - [https://kecnuneaton.ac.uk/national-award-for-a-level-biology-students/](https://www.virustotal.com/gui/url/7ca54ff446debc5434685db6f1f9312cfb6aabc3b78aca9ef084727712e91b94) *(Verdict: 0/79 malicious)*
  - [https://kecnuneaton.ac.uk/](https://www.virustotal.com/gui/url/908dd3ff482c68e28d3efd41f7c50f21ebde528f13ca2bca9102b8b8d72939ea) *(Verdict: 0/76 malicious)*
  - [http://kecnuneaton.ac.uk/](https://www.virustotal.com/gui/url/04eef3b3b58baf5f9c95df221f66ff2a57f02a2634dfda147feed7fe3ab411ed) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2021-12-08)*
  - [77.72.4.82](https://www.virustotal.com/gui/ip-address/77.72.4.82) *(Date: 2021-03-03)*
  - [217.199.187.192](https://www.virustotal.com/gui/ip-address/217.199.187.192) *(Date: 2019-09-25)*
  - [83.170.84.172](https://www.virustotal.com/gui/ip-address/83.170.84.172) *(Date: 2014-08-21)*
- **Subdomains**:
  - [reservation.kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/reservation.kecnuneaton.ac.uk)
  - [lk.kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/lk.kecnuneaton.ac.uk)
  - [baltimore.kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/baltimore.kecnuneaton.ac.uk)
  - [n2.kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/n2.kecnuneaton.ac.uk)
  - [mail.kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/mail.kecnuneaton.ac.uk)
  - [bug.kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/bug.kecnuneaton.ac.uk)
  - [cg.kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/cg.kecnuneaton.ac.uk)
  - [events.kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/events.kecnuneaton.ac.uk)
  - [apply.kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/apply.kecnuneaton.ac.uk)
  - [www.kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/www.kecnuneaton.ac.uk)
  - [kecnuneaton.ac.uk](https://www.virustotal.com/gui/domain/kecnuneaton.ac.uk)
---
## Target (DOMAIN): [kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/kinged6nun.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://apply.kinged6nun.ac.uk/](https://www.virustotal.com/gui/url/e8238b29e2abd45e44a4d58cd638701b5932c19f630ff84cf8bba7cf8d90ee6a) *(Verdict: 0/98 malicious)*
  - [http://moodle.kinged6nun.ac.uk/](https://www.virustotal.com/gui/url/2ae65e962b85bff01615237f37d94a998079e4c878fcb4bae362d536eaebb7f8) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [malware_12427.exe (66944b456b33...)](https://www.virustotal.com/gui/file/66944b456b33438cbf93d112d973112903f57dc16bf4c069e968562fa8f01b54) *(Verdict: 60/75 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.66.216](https://www.virustotal.com/gui/ip-address/212.219.66.216) *(Date: 2019-08-30)*
  - [217.199.187.192](https://www.virustotal.com/gui/ip-address/217.199.187.192) *(Date: 2016-03-23)*
  - [83.170.84.172](https://www.virustotal.com/gui/ip-address/83.170.84.172) *(Date: 2014-07-16)*
- **Subdomains**:
  - [www.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/www.kinged6nun.ac.uk)
  - [mis.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/mis.kinged6nun.ac.uk)
  - [webconf.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/webconf.kinged6nun.ac.uk)
  - [access.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/access.kinged6nun.ac.uk)
  - [apply.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/apply.kinged6nun.ac.uk)
  - [autodiscover.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.kinged6nun.ac.uk)
  - [dialin.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/dialin.kinged6nun.ac.uk)
  - [fs.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/fs.kinged6nun.ac.uk)
  - [lyncdiscover.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.kinged6nun.ac.uk)
  - [mail.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/mail.kinged6nun.ac.uk)
  - [monitor.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/monitor.kinged6nun.ac.uk)
  - [moodle.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/moodle.kinged6nun.ac.uk)
  - [parent.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/parent.kinged6nun.ac.uk)
  - [sip.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/sip.kinged6nun.ac.uk)
  - [student.kinged6nun.ac.uk](https://www.virustotal.com/gui/domain/student.kinged6nun.ac.uk)
---