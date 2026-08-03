# GTI Analysis Report
Generated on: 2026-07-31 13:37:31


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Domain & Infrastructure Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report presents a Threat Intelligence assessment of two primary domains associated with Solihull Sixth Form College: **[solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/solihullsfc.ac.uk)** and **[solsfc.ac.uk](https://www.virustotal.com/gui/domain/solsfc.ac.uk)**. 

### Key Findings & Global Assessment
* **Overall Threat Verdict**: **UNDETECTED / CLEAN** (Severity: **NONE**).
* **Vendor Detection Rates**: Both targeted domains scored **0/91** across security vendor engines on VirusTotal/GTI platform scans. Associated web endpoints—including **[http://solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/7689431a60718869f8e09c85fe6a6124cdb242bc5c8502b4a5d741a8ae2a494c)**, **[https://solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/943a215a5863dccfe6e5429495941a566ec29130f2c6076035233973097ba350)**, **[https://www.solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/603cd4a99a84ce38385cacf24d14a2ce9926f25a9a5fe55603512f8e413387c2)**, and **[http://www.solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/d608415b99d1e894f043b8a065b09df9e96ed92120f04a43a46ad5f6790718a3)**—showed **0 malicious** detections across up to 97 vendor engines.
* **Infrastructure Trends**: The DNS resolution data reveals a structural migration over time. Historical records show hosting on standard UK academic networks (e.g., JANET IP **[195.194.86.168](https://www.virustotal.com/gui/ip-address/195.194.86.168)** in 2019) and cloud hosts like Rackspace (**[134.213.202.152](https://www.virustotal.com/gui/ip-address/134.213.202.152)**) and AWS (**[18.130.172.143](https://www.virustotal.com/gui/ip-address/18.130.172.143)**). Recent resolutions (2023–2024) demonstrate transition to Cloudflare infrastructure (e.g., **[104.26.7.86](https://www.virustotal.com/gui/ip-address/104.26.7.86)** and **[104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1)**), providing Web Application Firewall (WAF) protection and DDoS mitigation.
* **Attack Surface Analysis**: Subdomain enumeration identified operational infrastructure components including remote desktop portals (**[rds.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/rds.solihullsfc.ac.uk)**, **[gateway.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/gateway.solihullsfc.ac.uk)**), authentication services (**[autodiscover.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.solihullsfc.ac.uk)**), and application staging environments (**[staging.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/staging.solihullsfc.ac.uk)**). While benign, these exposed endpoints represent high-value targets for potential initial access campaigns against educational infrastructure.

---

## II. Threat Actors and Campaigns

### Deep-Dive Campaign & Actor Analysis
Based on current VirusTotal/GTI telemetry:
* **Identified Threat Actors**: **None**.
* **Identified Malicious Campaigns**: **None**.

### Threat Context & Risk Analysis
No known Advanced Persistent Threat (APT) groups or cybercrime syndicates are actively linked to **[solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/solihullsfc.ac.uk)** or **[solsfc.ac.uk](https://www.virustotal.com/gui/domain/solsfc.ac.uk)** in the evaluated data. The target domain telemetry shows no active hosting of malware payloads, phishing forms, or command-and-control (C2) callback infrastructure.

However, from an intelligence perspective, higher education sectors are heavily targeted by Initial Access Brokers (IABs) and Ransomware-as-a-Service (RaaS) affiliates. Infrastructure components exposed in the subdomains—specifically Remote Desktop Services via **[rds.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/rds.solihullsfc.ac.uk)**, **[remote.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/remote.solihullsfc.ac.uk)**, and **[gateway.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/gateway.solihullsfc.ac.uk)**—are typical vector vectors utilized in password spraying and remote access vulnerability exploitation campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce Multi-Factor Authentication (MFA)**: Ensure strict MFA policies are applied to all external-facing remote access subdomains, particularly **[remote.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/remote.solihullsfc.ac.uk)**, **[rds.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/rds.solihullsfc.ac.uk)**, and **[gateway.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/gateway.solihullsfc.ac.uk)**.
2. **Decommission/Restrict Staging Environments**: Verify that **[staging.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/staging.solihullsfc.ac.uk)** and internal naming endpoints like **[svr02.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/svr02.solihullsfc.ac.uk)** are protected behind zero-trust network access (ZTNA) or IP whitelisting rather than being publicly resolveable.
3. **Enforce HTTPS Redirects**: Enforce strict HTTP Strict Transport Security (HSTS) so that plain HTTP traffic to **[http://solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/7689431a60718869f8e09c85fe6a6124cdb242bc5c8502b4a5d741a8ae2a494c)** and **[http://www.solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/d608415b99d1e894f043b8a065b09df9e96ed92120f04a43a46ad5f6790718a3)** is automatically upgraded to encrypted sessions (**[https://solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/943a215a5863dccfe6e5429495941a566ec29130f2c6076035233973097ba350)**).
4. **Proactive Brand Protection / Phishing Monitoring**: Implement continuous threat hunting for lookalike domains targeting **[solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/solihullsfc.ac.uk)** or **[solsfc.ac.uk](https://www.virustotal.com/gui/domain/solsfc.ac.uk)**.

### Proactive Threat Hunting YARA Rule Syntax
The following YARA rule is designed for threat hunting across internal endpoints, network proxies, or email gateways to identify suspicious files or phishing lures referencing the institution's key domains and remote portals:

```yara
rule ThreatHunt_SolihullSFC_Spoofing_And_Lures {
    meta:
        description = "Detects references to Solihull Sixth Form College domain structure in suspicious files or web artifacts"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "GTI Threat Analysis Report"
    strings:
        $d1 = "solihullsfc.ac.uk" ascii wide nocase
        $d2 = "solsfc.ac.uk" ascii wide nocase
        $sub1 = "rds.solihullsfc.ac.uk" ascii wide nocase
        $sub2 = "gateway.solihullsfc.ac.uk" ascii wide nocase
        $sub3 = "remote.solihullsfc.ac.uk" ascii wide nocase
    condition:
        any of ($d*) or any of ($sub*)
}
```

### Network Blocklist Candidates
* **Immediate Blocklist Recommendation**: **None**. All evaluated infrastructure endpoints (**[solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/solihullsfc.ac.uk)**, **[solsfc.ac.uk](https://www.virustotal.com/gui/domain/solsfc.ac.uk)**, and associated IPs) are classified as legitimate institutional assets or shared CDN/WAF infrastructure.
* **Monitoring List**: Legitimate Cloudflare reverse proxy endpoints (**[104.26.7.86](https://www.virustotal.com/gui/ip-address/104.26.7.86)**, **[104.26.6.86](https://www.virustotal.com/gui/ip-address/104.26.6.86)**, **[172.67.74.7](https://www.virustotal.com/gui/ip-address/172.67.74.7)**, **[104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1)**, **[104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1)**, **[104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1)**, **[104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1)**, **[104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1)**, **[104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1)**, **[104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1)**, **[172.66.0.102](https://www.virustotal.com/gui/ip-address/172.66.0.102)**, **[172.66.0.158](https://www.virustotal.com/gui/ip-address/172.66.0.158)**, **[162.159.140.160](https://www.virustotal.com/gui/ip-address/162.159.140.160)**, **[162.159.140.104](https://www.virustotal.com/gui/ip-address/162.159.140.104)**) should **not** be blocked globally to avoid disrupting valid access to Cloudflare-hosted services.

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

#### 1. Critical Severity Threats
* **Findings**: None identified. No high-risk malware payloads, ransomware binaries, or secondary droppers were linked to **[solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/solihullsfc.ac.uk)** or **[solsfc.ac.uk](https://www.virustotal.com/gui/domain/solsfc.ac.uk)** in the GTI dataset.

#### 2. High Severity Threats
* **Findings**: None identified.

#### 3. Medium Severity Vulnerability / Surface Exposure
* **Exposed Remote Gateway Infrastructure**: The public exposure of subdomains **[rds.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/rds.solihullsfc.ac.uk)**, **[gateway.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/gateway.solihullsfc.ac.uk)**, and **[remote.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/remote.solihullsfc.ac.uk)** represents an inherent operational attack vector. Remote Desktop Protocol (RDP) gateways are heavily scanned by malicious automated actors seeking unpatched CVEs (e.g., BlueKeep or terminal server vulnerabilities) or brute-forcing user credentials.

#### 4. Low / Informational Severity Exposure
* **Unencrypted HTTP Protocol URLs**: Endpoints **[http://solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/7689431a60718869f8e09c85fe6a6124cdb242bc5c8502b4a5d741a8ae2a494c)** and **[http://www.solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/d608415b99d1e894f043b8a065b09df9e96ed92120f04a43a46ad5f6790718a3)** allow cleartext HTTP requests. While currently benign (0 detections across 93+ vendors), HTTP endpoints carry man-in-the-middle (MitM) risk if SSL/TLS redirection is not strictly enforced.

---

## V. Undetected/Benign Observations

### Analysis of Benign Domains, Subdomains, & Network Infrastructure

#### Primary Target Domains
1. **[solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/solihullsfc.ac.uk)**: Primary operational domain. Rated **0/91 (UNDETECTED)**.
2. **[solsfc.ac.uk](https://www.virustotal.com/gui/domain/solsfc.ac.uk)**: Secondary/shorthand domain redirect or alias. Rated **0/91 (UNDETECTED)**.

#### Evaluated Web Endpoints
* **[http://solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/7689431a60718869f8e09c85fe6a6124cdb242bc5c8502b4a5d741a8ae2a494c)**: Clean (0/93).
* **[https://solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/943a215a5863dccfe6e5429495941a566ec29130f2c6076035233973097ba350)**: Clean (0/93).
* **[https://www.solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/603cd4a99a84ce38385cacf24d14a2ce9926f25a9a5fe55603512f8e413387c2)**: Clean (0/94).
* **[http://www.solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/d608415b99d1e894f043b8a065b09df9e96ed92120f04a43a46ad5f6790718a3)**: Clean (0/97).

#### Subdomain Architecture Breakdown
An analysis of the 15 identified subdomains illustrates standard institutional infrastructure design:
* **Email & Communications**: **[autodiscover.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.solihullsfc.ac.uk)** (Exchange email setup) and **[hermes.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/hermes.solihullsfc.ac.uk)** (Mail delivery system).
* **Remote Access & Virtualization**: **[rds.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/rds.solihullsfc.ac.uk)**, **[gateway.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/gateway.solihullsfc.ac.uk)**, **[remote.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/remote.solihullsfc.ac.uk)**, **[mypc.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/mypc.solihullsfc.ac.uk)**, and **[noaccess.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/noaccess.solihullsfc.ac.uk)**.
* **Internal Applications & Web Services**: **[apps.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/apps.solihullsfc.ac.uk)**, **[tools.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/tools.solihullsfc.ac.uk)**, **[apply.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/apply.solihullsfc.ac.uk)** (Admissions/Application portal), and **[cardprinting.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/cardprinting.solihullsfc.ac.uk)** (ID card management).
* **Voice over IP (VoIP)**: **[sip.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/sip.solihullsfc.ac.uk)**.
* **Development & Internal Naming**: **[staging.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/staging.solihullsfc.ac.uk)** and **[svr02.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/svr02.solihullsfc.ac.uk)**.

#### Historical IP Resolution Mapping
* **Current Cloudflare Edge CDN Network**:
  * For **[solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/solihullsfc.ac.uk)**: **[104.26.7.86](https://www.virustotal.com/gui/ip-address/104.26.7.86)**, **[104.26.6.86](https://www.virustotal.com/gui/ip-address/104.26.6.86)**, and **[172.67.74.7](https://www.virustotal.com/gui/ip-address/172.67.74.7)**.
  * For **[solsfc.ac.uk](https://www.virustotal.com/gui/domain/solsfc.ac.uk)**: **[104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1)**, **[104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1)**, **[104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1)**, **[104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1)**, **[104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1)**, **[104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1)**, **[104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1)**, **[172.66.0.102](https://www.virustotal.com/gui/ip-address/172.66.0.102)**, **[172.66.0.158](https://www.virustotal.com/gui/ip-address/172.66.0.158)**, **[162.159.140.160](https://www.virustotal.com/gui/ip-address/162.159.140.160)**, and **[162.159.140.104](https://www.virustotal.com/gui/ip-address/162.159.140.104)**.
* **Historical Infrastructure**:
  * **[83.223.113.246](https://www.virustotal.com/gui/ip-address/83.223.113.246)** (Rackspace Limited, 2020)
  * **[18.130.172.143](https://www.virustotal.com/gui/ip-address/18.130.172.143)** (AWS Europe/London, 2019)
  * **[195.194.86.168](https://www.virustotal.com/gui/ip-address/195.194.86.168)** (JANET Academic Network UK, 2019)
  * **[134.213.202.152](https://www.virustotal.com/gui/ip-address/134.213.202.152)** (Rackspace, 2019)

---
*Report compiled by Senior Cyber Threat Intelligence Analyst.*

---

## Target (DOMAIN): [solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/solihullsfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/7689431a60718869f8e09c85fe6a6124cdb242bc5c8502b4a5d741a8ae2a494c) *(Verdict: 0/93 malicious)*
  - [https://solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/943a215a5863dccfe6e5429495941a566ec29130f2c6076035233973097ba350) *(Verdict: 0/93 malicious)*
  - [https://www.solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/603cd4a99a84ce38385cacf24d14a2ce9926f25a9a5fe55603512f8e413387c2) *(Verdict: 0/94 malicious)*
  - [http://www.solihullsfc.ac.uk/](https://www.virustotal.com/gui/url/d608415b99d1e894f043b8a065b09df9e96ed92120f04a43a46ad5f6790718a3) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.7.86](https://www.virustotal.com/gui/ip-address/104.26.7.86) *(Date: 2023-12-13)*
  - [104.26.6.86](https://www.virustotal.com/gui/ip-address/104.26.6.86) *(Date: 2023-12-13)*
  - [172.67.74.7](https://www.virustotal.com/gui/ip-address/172.67.74.7) *(Date: 2023-12-13)*
  - [83.223.113.246](https://www.virustotal.com/gui/ip-address/83.223.113.246) *(Date: 2020-08-08)*
  - [18.130.172.143](https://www.virustotal.com/gui/ip-address/18.130.172.143) *(Date: 2019-12-03)*
  - [195.194.86.168](https://www.virustotal.com/gui/ip-address/195.194.86.168) *(Date: 2019-06-14)*
  - [134.213.202.152](https://www.virustotal.com/gui/ip-address/134.213.202.152) *(Date: 2019-03-25)*
- **Subdomains**:
  - [solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/solihullsfc.ac.uk)
  - [cardprinting.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/cardprinting.solihullsfc.ac.uk)
  - [svr02.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/svr02.solihullsfc.ac.uk)
  - [staging.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/staging.solihullsfc.ac.uk)
  - [noaccess.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/noaccess.solihullsfc.ac.uk)
  - [apps.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/apps.solihullsfc.ac.uk)
  - [sip.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/sip.solihullsfc.ac.uk)
  - [rds.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/rds.solihullsfc.ac.uk)
  - [remote.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/remote.solihullsfc.ac.uk)
  - [mypc.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/mypc.solihullsfc.ac.uk)
  - [autodiscover.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.solihullsfc.ac.uk)
  - [tools.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/tools.solihullsfc.ac.uk)
  - [apply.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/apply.solihullsfc.ac.uk)
  - [gateway.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/gateway.solihullsfc.ac.uk)
  - [hermes.solihullsfc.ac.uk](https://www.virustotal.com/gui/domain/hermes.solihullsfc.ac.uk)
---
## Target (DOMAIN): [solsfc.ac.uk](https://www.virustotal.com/gui/domain/solsfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2024-12-11)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2024-12-11)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2024-12-11)*
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2024-12-11)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2024-12-11)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2024-12-11)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2024-12-11)*
  - [172.66.0.102](https://www.virustotal.com/gui/ip-address/172.66.0.102) *(Date: 2024-12-01)*
  - [172.66.0.158](https://www.virustotal.com/gui/ip-address/172.66.0.158) *(Date: 2024-12-01)*
  - [162.159.140.160](https://www.virustotal.com/gui/ip-address/162.159.140.160) *(Date: 2024-12-01)*
  - [162.159.140.104](https://www.virustotal.com/gui/ip-address/162.159.140.104) *(Date: 2024-12-01)*
  - [195.194.86.168](https://www.virustotal.com/gui/ip-address/195.194.86.168) *(Date: 2019-12-01)*
---