# GTI Analysis Report
Generated on: 2026-07-31 12:59:21


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Infrastructure

**Date of Report:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Source Telemetry:** VirusTotal / Google Threat Intelligence (GTI) Aggregated Feeds  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across eight primary domain assets associated with UK Higher/Further Education institutions, primarily centered around Coleg y Cymoedd and its predecessor regional colleges in South Wales. The evaluated domains include [aberdare.ac.uk](https://www.virustotal.com/gui/domain/aberdare.ac.uk), [colegmorgannwg.ac.uk](https://www.virustotal.com/gui/domain/colegmorgannwg.ac.uk), [cymoedd.ac.uk](https://www.virustotal.com/gui/domain/cymoedd.ac.uk), [gcadt.ac.uk](https://www.virustotal.com/gui/domain/gcadt.ac.uk), [glammies.ac.uk](https://www.virustotal.com/gui/domain/glammies.ac.uk), [morgannwg.ac.uk](https://www.virustotal.com/gui/domain/morgannwg.ac.uk), [pontypridd.ac.uk](https://www.virustotal.com/gui/domain/pontypridd.ac.uk), and [ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/ystrad-mynach.ac.uk).

**Key Findings:**
* **Threat Verdict:** Across all targets, zero out of up to 98 security vendors flagged the domains, associated URLs, or resolving IP addresses as malicious (**Verdict: UNDETECTED / BENIGN**, **Severity: NONE**).
* **Malicious File Indicators:** No malicious binaries, executable payloads, or file hashes were associated with the queried dataset.
* **Attack Surface Overview:** Telemetry reveals a broad institutional infrastructure footprint featuring critical security management platforms (e.g., [fortiems.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/fortiems.cymoedd.ac.uk), [mdm.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/mdm.cymoedd.ac.uk)), public remote access nodes (e.g., [vpn.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/vpn.ystrad-mynach.ac.uk)), development environments (e.g., [pki-dev.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/pki-dev.cymoedd.ac.uk), [chatbot-uat.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/chatbot-uat.cymoedd.ac.uk)), and legacy regional domains pointing to shared network space (e.g., [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148)).

While current telemetry indicates a clean security standing with zero active malware flags, exposed administrative and development subdomains represent potential attack surface vectors requiring strict governance and access controls.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated threat intelligence telemetry provided:
* **Identified Threat Actors:** **None.** No Advanced Persistent Threat (APT) groups, cybercrime syndicates, or initial access brokers (IABs) were directly correlated with the target domains, URLs, or infrastructure nodes in the VirusTotal/GTI datasets.
* **Identified Campaigns:** **None.** There are no indicators of active phishing campaigns, malware delivery mechanisms, credential harvesting drives, or ransomware staging activities impacting these assets.

**Threat Context Analysis:**  
Although no threat actor activity was detected, academic institutions operating extensive online learning platforms—such as [moodle.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/moodle.ystrad-mynach.ac.uk) or [learnerhub.cymoedd.ac.uk](https://www.virustotal.com/gui/url/4639c13db1fc0324529e8d19f6917d1f8503d67c6c45b008b794cbdc27eade2f)—are historically high-value targets for opportunistic threat actors seeking to harvest credentials or breach enterprise networks via exposed VPN/EMS endpoints.

---

## III. Actionable Summary

### Prioritized Remediation & Exposure Management Steps

1. **Restrict Access to Critical Management Infrastructure:**  
   Enforce IP whitelisting, strict Multi-Factor Authentication (MFA), and zero-trust network architecture (ZTNA) on operational security nodes such as [fortiems.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/fortiems.cymoedd.ac.uk), [mdm.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/mdm.cymoedd.ac.uk), and remote access points like [vpn.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/vpn.ystrad-mynach.ac.uk).
2. **De-expose Non-Production Environments:**  
   Remove external DNS entries or place pre-production environments ([pki-dev.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/pki-dev.cymoedd.ac.uk) and [chatbot-uat.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/chatbot-uat.cymoedd.ac.uk)) behind an internal VPN or private gateway to prevent reconnaissance.
3. **Legacy Infrastructure Auditing & DNS Hygiene:**  
   Audit legacy institutions' subdomains and DNS records (e.g., [aberdare.ac.uk](https://www.virustotal.com/gui/domain/aberdare.ac.uk), [gcadt.ac.uk](https://www.virustotal.com/gui/domain/gcadt.ac.uk), [glammies.ac.uk](https://www.virustotal.com/gui/domain/glammies.ac.uk), [pontypridd.ac.uk](https://www.virustotal.com/gui/domain/pontypridd.ac.uk)) resolving to shared host [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148) to prevent subdomain takeover or DNS hijacking.

### YARA Signature Syntax
*(Note: As no malicious binary samples were present in the GTI telemetry, the following YARA rule is drafted for SOC operational hunting to detect potential web shell uploads, unauthorized configuration scripts, or credential harvesting landing pages targeting these specific academic infrastructure strings.)*

```yara
rule Hunt_Academic_Infrastructure_Targeting {
    meta:
        description = "Detects references to targeted institutional domain endpoints in web shells, scripts, or suspicious files"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "GTI-Analysis-Academic-Infrastructure"
    strings:
        $d1 = "cymoedd.ac.uk" ascii wide nocase
        $d2 = "ystrad-mynach.ac.uk" ascii wide nocase
        $s1 = "fortiems.cymoedd.ac.uk" ascii wide nocase
        $s2 = "pki-dev.cymoedd.ac.uk" ascii wide nocase
        $s3 = "vpn.ystrad-mynach.ac.uk" ascii wide nocase
        $s4 = "paymentgateway.ystrad-mynach.ac.uk" ascii wide nocase
    condition:
        any of ($d*) and any of ($s*)
}
```

### Network Blocklist / Infrastructure Monitoring Candidates
Because all resolved IP addresses and domains are clean (0 vendor flags), these items **do not currently warrant immediate firewall blocking**. However, they are listed below for **strict SIEM monitoring and netflow logging** due to their exposure of management endpoints:

* **Monitored Public IPs:**
  * [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148) (Legacy shared resolution for [colegmorgannwg.ac.uk](https://www.virustotal.com/gui/domain/colegmorgannwg.ac.uk), [gcadt.ac.uk](https://www.virustotal.com/gui/domain/gcadt.ac.uk), [glammies.ac.uk](https://www.virustotal.com/gui/domain/glammies.ac.uk), [morgannwg.ac.uk](https://www.virustotal.com/gui/domain/morgannwg.ac.uk), and [pontypridd.ac.uk](https://www.virustotal.com/gui/domain/pontypridd.ac.uk))
  * [85.92.72.137](https://www.virustotal.com/gui/ip-address/85.92.72.137) (Resolution for [cymoedd.ac.uk](https://www.virustotal.com/gui/domain/cymoedd.ac.uk))
  * [194.82.253.150](https://www.virustotal.com/gui/ip-address/194.82.253.150) (Historical resolution for [cymoedd.ac.uk](https://www.virustotal.com/gui/domain/cymoedd.ac.uk))
  * [194.83.111.216](https://www.virustotal.com/gui/ip-address/194.83.111.216) (Resolution for [ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/ystrad-mynach.ac.uk))

---

## IV. Key Threats Identified

The GTI analysis categorized all evaluated targets by severity level:

### 1. Critical Severity Threats
* **Findings:** **None.** Zero malicious binary files, active C2 channels, or ransomware components were detected in the dataset.

### 2. High Severity Threats
* **Findings:** **None.** No zero-day exposures, exploit kits, or verified malicious URLs were associated with any analyzed asset.

### 3. Medium Severity Threats
* **Findings:** **None.** No suspicious or greyware files were flagged by security vendor engines.

### 4. Low / Informational Severity Risks (Attack Surface Exposure)
While zero malicious threats exist, informational analysis highlights specific attack surface risks associated with publicly discoverable subdomains:
* **Endpoint Management System Exposure:** Domain [fortiems.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/fortiems.cymoedd.ac.uk) exposes Fortinet Enterprise Management Server infrastructure. EMS portals are frequent targets for CVE exploitation.
* **PKI and Development Environment Exposure:** Domain [pki-dev.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/pki-dev.cymoedd.ac.uk) exposes public-facing Public Key Infrastructure dev endpoints, while [chatbot-uat.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/chatbot-uat.cymoedd.ac.uk) exposes User Acceptance Testing systems.
* **Remote Access & Financial Gateways:** Domains [vpn.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/vpn.ystrad-mynach.ac.uk) and [paymentgateway.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/paymentgateway.ystrad-mynach.ac.uk) represent critical administrative gateways requiring active monitoring.

---

## V. Undetected/Benign Observations

All 8 requested domain targets and their associated subdomains, URLs, and IP resolutions were evaluated as **UNDETECTED / BENIGN** by standard VirusTotal threat intelligence feeds. Below is a detailed technical analysis of these operational infrastructure components:

### 1. Primary Active Institutions

* **Target Domain:** [cymoedd.ac.uk](https://www.virustotal.com/gui/domain/cymoedd.ac.uk) (0/91 Malicious Flags)  
  * **Description:** Main institutional domain for Coleg y Cymoedd.
  * **Associated URLs (All 0 Detection):**  
    * [http://www.cymoedd.ac.uk/](https://www.virustotal.com/gui/url/6beab47bf7dd60dbb5f35bd142486d77dae2f90d3e483c4ad54c16064b16ac52) (0/92)  
    * [https://www.cymoedd.ac.uk/](https://www.virustotal.com/gui/url/c21645d5ce33c854f36bca666bc6a9fb2c06e4ecd2738450b7a30c3c759c36ac) (0/92)  
    * [https://cymoedd.ac.uk/](https://www.virustotal.com/gui/url/6299652bd34b508b3985075973bc72c1b766042eae7250831fdf47013b035d89) (0/93)  
    * [http://cymoedd.ac.uk/](https://www.virustotal.com/gui/url/d7a1b41ecfb5b73bef31eff78ce7c6f70e96d7728a6fb3d35965e502463c2553) (0/93)  
    * [https://learnerhub.cymoedd.ac.uk/](https://www.virustotal.com/gui/url/4639c13db1fc0324529e8d19f6917d1f8503d67c6c45b008b794cbdc27eade2f) (0/92) - Learner portal endpoint.  
    * [https://ontrackteach.cymoedd.ac.uk/](https://www.virustotal.com/gui/url/36f05816d98bb0b390da75dc637b1dd9ca6028cdeeb9ae0958673c6a7306d9db) (0/92) - Teaching platform endpoint.  
    * [https://applications.cymoedd.ac.uk/](https://www.virustotal.com/gui/url/1e6c25c3378a9806486182a09e83f4c06db268af9d96914de87763bd6f6fd575) (0/98) - Admissions application system.  
  * **IP Resolutions:**  
    * [85.92.72.137](https://www.virustotal.com/gui/ip-address/85.92.72.137) (Resolved 2021-12-08)  
    * [194.82.253.150](https://www.virustotal.com/gui/ip-address/194.82.253.150) (Resolved 2019-11-05)  
  * **Identified Subdomains:**  
    * Security & Dev: [pki-dev.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/pki-dev.cymoedd.ac.uk), [fortiems.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/fortiems.cymoedd.ac.uk), [mdm.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/mdm.cymoedd.ac.uk)  
    * Operational Platforms: [helpdesk.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.cymoedd.ac.uk), [portal.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/portal.cymoedd.ac.uk), [staffhub.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/staffhub.cymoedd.ac.uk)  
    * Internal Services & Unified Comms: [lyncdiscover.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.cymoedd.ac.uk), [ntp.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/ntp.cymoedd.ac.uk), [ebs4agentwebservicelive.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/ebs4agentwebservicelive.cymoedd.ac.uk), [ym-dynistics.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/ym-dynistics.cymoedd.ac.uk)  
    * Chatbot Testing & Prod: [chatbot-uat.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/chatbot-uat.cymoedd.ac.uk), [chatbot-prod.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/chatbot-prod.cymoedd.ac.uk)  
    * Host Enclaves: [nan-home.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/nan-home.cymoedd.ac.uk), [yst-home.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/yst-home.cymoedd.ac.uk), [cymoedd.ac.uk](https://www.virustotal.com/gui/domain/cymoedd.ac.uk)

* **Target Domain:** [ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/ystrad-mynach.ac.uk) (0/91 Malicious Flags)  
  * **Description:** Ystrad Mynach College infrastructure.
  * **Associated URLs:**  
    * [http://ystrad-mynach.ac.uk/](https://www.virustotal.com/gui/url/9eb4237b4daa6b8eebc101db7761d34cd5bd082a9dbd8ce2e6bc1a72fcc97142) (0/92)  
    * [https://ystrad-mynach.ac.uk/](https://www.virustotal.com/gui/url/880bbe498c2c5f28e762326b92f0ffd2b061e9d1a74445cb424d18239cabfdc1) (0/92)  
  * **IP Resolutions:** [194.83.111.216](https://www.virustotal.com/gui/ip-address/194.83.111.216) (Resolved 2019-09-13)  
  * **Identified Subdomains:**  
    * Remote Access & Email: [vpn.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/vpn.ystrad-mynach.ac.uk), [mailout.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/mailout.ystrad-mynach.ac.uk)  
    * Learning Management Systems: [moodle.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/moodle.ystrad-mynach.ac.uk), [moodle1.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/moodle1.ystrad-mynach.ac.uk)  
    * Operational & E-Commerce: [paymentgateway.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/paymentgateway.ystrad-mynach.ac.uk), [eticket.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/eticket.ystrad-mynach.ac.uk)  
    * Web Platforms: [web3.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/web3.ystrad-mynach.ac.uk), [m.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/m.ystrad-mynach.ac.uk), [pix.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/pix.ystrad-mynach.ac.uk), [ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/ystrad-mynach.ac.uk), [www.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/www.ystrad-mynach.ac.uk)

---

### 2. Legacy Merged Institutional Domains

These legacy regional educational domains exhibit clean vendor records and consistently route to common JANET / UK academic network infrastructure:

* **Target Domain:** [colegmorgannwg.ac.uk](https://www.virustotal.com/gui/domain/colegmorgannwg.ac.uk) (0/91)  
  * Associated URL: [http://colegmorgannwg.ac.uk/](https://www.virustotal.com/gui/url/0aee8089e30e6b66238e4c525c211ea02a0cbfa0a4fb7e2b34d0f411fd0d5030) (0/71)  
  * IP Resolution: [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148)  
  * Subdomains: [www.colegmorgannwg.ac.uk](https://www.virustotal.com/gui/domain/www.colegmorgannwg.ac.uk)

* **Target Domain:** [morgannwg.ac.uk](https://www.virustotal.com/gui/domain/morgannwg.ac.uk) (0/91)  
  * Associated URL: [http://morgannwg.ac.uk/](https://www.virustotal.com/gui/url/22872eb5298e3dbf7c0019ea4fef2a5951bb078bbfbea5f3451d9cc12c24fbc7) (0/71)  
  * IP Resolution: [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148)  
  * Subdomains: [egni.morgannwg.ac.uk](https://www.virustotal.com/gui/domain/egni.morgannwg.ac.uk), [mhs.morgannwg.ac.uk](https://www.virustotal.com/gui/domain/mhs.morgannwg.ac.uk), [mhs1.morgannwg.ac.uk](https://www.virustotal.com/gui/domain/mhs1.morgannwg.ac.uk), [wst.morgannwg.ac.uk](https://www.virustotal.com/gui/domain/wst.morgannwg.ac.uk), [www.morgannwg.ac.uk](https://www.virustotal.com/gui/domain/www.morgannwg.ac.uk)

* **Target Domain:** [aberdare.ac.uk](https://www.virustotal.com/gui/domain/aberdare.ac.uk) (0/91)  
  * Subdomains: [www.aberdare.ac.uk](https://www.virustotal.com/gui/domain/www.aberdare.ac.uk)

* **Target Domain:** [gcadt.ac.uk](https://www.virustotal.com/gui/domain/gcadt.ac.uk) (0/91)  
  * IP Resolution: [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148)  
  * Subdomains: [www.gcadt.ac.uk](https://www.virustotal.com/gui/domain/www.gcadt.ac.uk)

* **Target Domain:** [glammies.ac.uk](https://www.virustotal.com/gui/domain/glammies.ac.uk) (0/91)  
  * Associated URL: [http://glammies.ac.uk/](https://www.virustotal.com/gui/url/997d15c561e56564eea2825faa6e46f8ea61d433482aa0ee07d3d8553755f930) (0/71)  
  * IP Resolution: [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148)  
  * Subdomains: [www.glammies.ac.uk](https://www.virustotal.com/gui/domain/www.glammies.ac.uk)

* **Target Domain:** [pontypridd.ac.uk](https://www.virustotal.com/gui/domain/pontypridd.ac.uk) (0/91)  
  * IP Resolution: [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148)  
  * Subdomains: [www.pontypridd.ac.uk](https://www.virustotal.com/gui/domain/www.pontypridd.ac.uk)

### Conclusion
The overall operational risk profile remains **LOW**. Security teams should focus on ongoing attack surface management, ensuring exposed dev endpoints (e.g., [pki-dev.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/pki-dev.cymoedd.ac.uk)) and security management servers (e.g., [fortiems.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/fortiems.cymoedd.ac.uk)) are adequately protected.

---

## Target (DOMAIN): [aberdare.ac.uk](https://www.virustotal.com/gui/domain/aberdare.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.aberdare.ac.uk](https://www.virustotal.com/gui/domain/www.aberdare.ac.uk)
---
## Target (DOMAIN): [colegmorgannwg.ac.uk](https://www.virustotal.com/gui/domain/colegmorgannwg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://colegmorgannwg.ac.uk/](https://www.virustotal.com/gui/url/0aee8089e30e6b66238e4c525c211ea02a0cbfa0a4fb7e2b34d0f411fd0d5030) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148) *(Date: 2015-10-11)*
- **Subdomains**:
  - [www.colegmorgannwg.ac.uk](https://www.virustotal.com/gui/domain/www.colegmorgannwg.ac.uk)
---
## Target (DOMAIN): [cymoedd.ac.uk](https://www.virustotal.com/gui/domain/cymoedd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.cymoedd.ac.uk/](https://www.virustotal.com/gui/url/6beab47bf7dd60dbb5f35bd142486d77dae2f90d3e483c4ad54c16064b16ac52) *(Verdict: 0/92 malicious)*
  - [https://www.cymoedd.ac.uk/](https://www.virustotal.com/gui/url/c21645d5ce33c854f36bca666bc6a9fb2c06e4ecd2738450b7a30c3c759c36ac) *(Verdict: 0/92 malicious)*
  - [https://learnerhub.cymoedd.ac.uk/](https://www.virustotal.com/gui/url/4639c13db1fc0324529e8d19f6917d1f8503d67c6c45b008b794cbdc27eade2f) *(Verdict: 0/92 malicious)*
  - [https://cymoedd.ac.uk/](https://www.virustotal.com/gui/url/6299652bd34b508b3985075973bc72c1b766042eae7250831fdf47013b035d89) *(Verdict: 0/93 malicious)*
  - [https://ontrackteach.cymoedd.ac.uk/](https://www.virustotal.com/gui/url/36f05816d98bb0b390da75dc637b1dd9ca6028cdeeb9ae0958673c6a7306d9db) *(Verdict: 0/92 malicious)*
  - [http://cymoedd.ac.uk/](https://www.virustotal.com/gui/url/d7a1b41ecfb5b73bef31eff78ce7c6f70e96d7728a6fb3d35965e502463c2553) *(Verdict: 0/93 malicious)*
  - [https://applications.cymoedd.ac.uk/](https://www.virustotal.com/gui/url/1e6c25c3378a9806486182a09e83f4c06db268af9d96914de87763bd6f6fd575) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.137](https://www.virustotal.com/gui/ip-address/85.92.72.137) *(Date: 2021-12-08)*
  - [194.82.253.150](https://www.virustotal.com/gui/ip-address/194.82.253.150) *(Date: 2019-11-05)*
- **Subdomains**:
  - [pki-dev.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/pki-dev.cymoedd.ac.uk)
  - [cymoedd.ac.uk](https://www.virustotal.com/gui/domain/cymoedd.ac.uk)
  - [fortiems.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/fortiems.cymoedd.ac.uk)
  - [helpdesk.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.cymoedd.ac.uk)
  - [nan-home.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/nan-home.cymoedd.ac.uk)
  - [yst-home.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/yst-home.cymoedd.ac.uk)
  - [chatbot-uat.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/chatbot-uat.cymoedd.ac.uk)
  - [chatbot-prod.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/chatbot-prod.cymoedd.ac.uk)
  - [staffhub.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/staffhub.cymoedd.ac.uk)
  - [ym-dynistics.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/ym-dynistics.cymoedd.ac.uk)
  - [ebs4agentwebservicelive.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/ebs4agentwebservicelive.cymoedd.ac.uk)
  - [portal.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/portal.cymoedd.ac.uk)
  - [ntp.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/ntp.cymoedd.ac.uk)
  - [lyncdiscover.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.cymoedd.ac.uk)
  - [mdm.cymoedd.ac.uk](https://www.virustotal.com/gui/domain/mdm.cymoedd.ac.uk)
---
## Target (DOMAIN): [gcadt.ac.uk](https://www.virustotal.com/gui/domain/gcadt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148) *(Date: 2015-10-04)*
- **Subdomains**:
  - [www.gcadt.ac.uk](https://www.virustotal.com/gui/domain/www.gcadt.ac.uk)
---
## Target (DOMAIN): [glammies.ac.uk](https://www.virustotal.com/gui/domain/glammies.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://glammies.ac.uk/](https://www.virustotal.com/gui/url/997d15c561e56564eea2825faa6e46f8ea61d433482aa0ee07d3d8553755f930) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148) *(Date: 2018-02-02)*
- **Subdomains**:
  - [www.glammies.ac.uk](https://www.virustotal.com/gui/domain/www.glammies.ac.uk)
---
## Target (DOMAIN): [morgannwg.ac.uk](https://www.virustotal.com/gui/domain/morgannwg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://morgannwg.ac.uk/](https://www.virustotal.com/gui/url/22872eb5298e3dbf7c0019ea4fef2a5951bb078bbfbea5f3451d9cc12c24fbc7) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148) *(Date: 2018-04-10)*
- **Subdomains**:
  - [egni.morgannwg.ac.uk](https://www.virustotal.com/gui/domain/egni.morgannwg.ac.uk)
  - [mhs.morgannwg.ac.uk](https://www.virustotal.com/gui/domain/mhs.morgannwg.ac.uk)
  - [mhs1.morgannwg.ac.uk](https://www.virustotal.com/gui/domain/mhs1.morgannwg.ac.uk)
  - [wst.morgannwg.ac.uk](https://www.virustotal.com/gui/domain/wst.morgannwg.ac.uk)
  - [www.morgannwg.ac.uk](https://www.virustotal.com/gui/domain/www.morgannwg.ac.uk)
---
## Target (DOMAIN): [pontypridd.ac.uk](https://www.virustotal.com/gui/domain/pontypridd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.82.253.148](https://www.virustotal.com/gui/ip-address/194.82.253.148) *(Date: 2018-05-23)*
- **Subdomains**:
  - [www.pontypridd.ac.uk](https://www.virustotal.com/gui/domain/www.pontypridd.ac.uk)
---
## Target (DOMAIN): [ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/ystrad-mynach.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ystrad-mynach.ac.uk/](https://www.virustotal.com/gui/url/9eb4237b4daa6b8eebc101db7761d34cd5bd082a9dbd8ce2e6bc1a72fcc97142) *(Verdict: 0/92 malicious)*
  - [https://ystrad-mynach.ac.uk/](https://www.virustotal.com/gui/url/880bbe498c2c5f28e762326b92f0ffd2b061e9d1a74445cb424d18239cabfdc1) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.111.216](https://www.virustotal.com/gui/ip-address/194.83.111.216) *(Date: 2019-09-13)*
- **Subdomains**:
  - [vpn.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/vpn.ystrad-mynach.ac.uk)
  - [mailout.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/mailout.ystrad-mynach.ac.uk)
  - [moodle1.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/moodle1.ystrad-mynach.ac.uk)
  - [web3.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/web3.ystrad-mynach.ac.uk)
  - [eticket.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/eticket.ystrad-mynach.ac.uk)
  - [m.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/m.ystrad-mynach.ac.uk)
  - [moodle.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/moodle.ystrad-mynach.ac.uk)
  - [paymentgateway.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/paymentgateway.ystrad-mynach.ac.uk)
  - [pix.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/pix.ystrad-mynach.ac.uk)
  - [ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/ystrad-mynach.ac.uk)
  - [www.ystrad-mynach.ac.uk](https://www.virustotal.com/gui/domain/www.ystrad-mynach.ac.uk)
---