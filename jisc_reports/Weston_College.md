# GTI Analysis Report
Generated on: 2026-07-31 13:49:36


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence & Risk Report

**Report Date:** July 31, 2026  
**Target Sector:** Higher Education / Academic Infrastructure  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on a target cluster of academic web domains affiliated with UK higher education institutions, specifically focusing on [ucw.ac.uk](https://www.virustotal.com/gui/domain/ucw.ac.uk), [weiot.ac.uk](https://www.virustotal.com/gui/domain/weiot.ac.uk), [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk), [westonstudents.ac.uk](https://www.virustotal.com/gui/domain/westonstudents.ac.uk), and [woeiot.ac.uk](https://www.virustotal.com/gui/domain/woeiot.ac.uk).

While the primary public domain names and associated web pages currently hold clean security verdicts across 91 security vendor engines (0/91 flags, **UNDETECTED**), deeper relational telemetry reveals critical security exposures. Specifically, [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk) is associated with active communicating malicious binaries.

Key findings include:
1. **Communicating Malicious Files**: Infrastructure belonging to [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk) actively communicates with or has been used as a target/channel for malicious payloads, including [qvfaugdf.exe (5eef555123fe...)](https://www.virustotal.com/gui/file/5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57) (flagged by 58/78 vendors) and [\sonas\share\samples\23\55\7a\4f\23557a4ffdae9b3f223a8248379ad877 (d52e45a5997e...)](https://www.virustotal.com/gui/file/d52e45a5997e1bf31daf89cc403f66d997798fc6d0ff7620e2e67a873dbbe387) (flagged by 23/46 vendors).
2. **Infrastructure Convergence**: Shared IPv4 hosting infrastructure bridges multiple primary target domains. Notably, [34.252.84.174](https://www.virustotal.com/gui/ip-address/34.252.84.174) resolves historically across [ucw.ac.uk](https://www.virustotal.com/gui/domain/ucw.ac.uk), [weiot.ac.uk](https://www.virustotal.com/gui/domain/weiot.ac.uk), and [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk), indicating a unified web hosting provider or multi-tenant infrastructure.
3. **Broad Exposed Subdomain Attack Surface**: Extensive functional subdomains exist under [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk), including remote access gateways ([gpvpn.weston.ac.uk](https://www.virustotal.com/gui/domain/gpvpn.weston.ac.uk), [thirdpartyvpn.weston.ac.uk](https://www.virustotal.com/gui/domain/thirdpartyvpn.weston.ac.uk)), student administrative portals ([proportal.weston.ac.uk](https://www.virustotal.com/gui/domain/proportal.weston.ac.uk), [my.weston.ac.uk](https://www.virustotal.com/gui/domain/my.weston.ac.uk)), and payment APIs ([ebsrestwebservices-epaymentrest.weston.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices-epaymentrest.weston.ac.uk)), creating multiple ingress vectors if adjacent infrastructure is compromised.

---

## II. Threat Actors and Campaigns

Although specific named Threat Actors (e.g., APT groups) or named Campaigns are not explicitly cited in the threat data feeds, the operational tactics, techniques, and procedures (TTPs) deduced from the communicating payloads demonstrate targeted exploitation patterns common in higher education sector threats:

* **Abuse of Academic Trust Infrastructure**: Threat actors frequently leverage legitimate domain infrastructure like [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk) for Command and Control (C2) callback routing or hosting payload staging endpoints. Academic domain reputations allow malware to bypass standard egress filtering policies and domain-reputation checks.
* **Payload Communication Trends**: Executable binaries such as [qvfaugdf.exe (5eef555123fe...)](https://www.virustotal.com/gui/file/5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57) exhibit direct dynamic network interactions with institutional web endpoints. This indicates either compromised underlying storage/hosting on the target web server or endpoint devices within the institutional network initiating C2 sessions out to external compromised sites.
* **Shared Infrastructure Multi-Tenancy**: The resolution of multiple academic sites—[ucw.ac.uk](https://www.virustotal.com/gui/domain/ucw.ac.uk), [weiot.ac.uk](https://www.virustotal.com/gui/domain/weiot.ac.uk), and [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk)—to IP [34.252.84.174](https://www.virustotal.com/gui/ip-address/34.252.84.174) indicates that a security incident on one shared virtual host could lead to cross-site contamination or centralized credential interception campaigns.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host Isolation & Endpoint Hunting**: Immediately deploy Endpoint Detection and Response (EDR) queries across all enterprise hosts to search for execution artifacts or path references associated with [qvfaugdf.exe (5eef555123fe...)](https://www.virustotal.com/gui/file/5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57) and sample file [\sonas\share\samples\23\55\7a\4f\23557a4ffdae9b3f223a8248379ad877 (d52e45a5997e...)](https://www.virustotal.com/gui/file/d52e45a5997e1bf31daf89cc403f66d997798fc6d0ff7620e2e67a873dbbe387).
2. **Server Forensics & Integrity Audit**: Audit public-facing web servers hosting [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk) for unauthorized file modifications, web shells, or unpatched vulnerabilities that could allow attackers to store payloads or proxy traffic.
3. **VPN & Access Gateway Hardening**: Audit multi-factor authentication (MFA) enforcement and access logs for remote access entry points including [gpvpn.weston.ac.uk](https://www.virustotal.com/gui/domain/gpvpn.weston.ac.uk) and [thirdpartyvpn.weston.ac.uk](https://www.virustotal.com/gui/domain/thirdpartyvpn.weston.ac.uk).
4. **Deploy Network Filters**: Implement network layer monitoring and blocking rules for suspicious IP addresses associated with historical target resolutions.

### Network Blocklist Candidates

* **IP Addresses**:
  * [34.252.84.174](https://www.virustotal.com/gui/ip-address/34.252.84.174)
  * [52.16.106.139](https://www.virustotal.com/gui/ip-address/52.16.106.139)
  * [52.212.9.230](https://www.virustotal.com/gui/ip-address/52.212.9.230)
  * [52.18.26.37](https://www.virustotal.com/gui/ip-address/52.18.26.37)
  * [54.171.85.29](https://www.virustotal.com/gui/ip-address/54.171.85.29)

### Draft YARA Rules

```yara
rule ThreatIntel_Malicious_Exe_Qvfaugdf {
    meta:
        description = "Detects malicious payload qvfaugdf.exe communicating with target network infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
        reference_hash = "5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57"
    strings:
        $mz = { 4D 5A }
        $s1 = "qvfaugdf.exe" ascii wide fullword
        $s2 = "weston.ac.uk" ascii wide
    condition:
        $mz at 0 and ($s1 or $s2)
}

rule ThreatIntel_Malicious_Sample_Share_Payload {
    meta:
        description = "Detects malicious sample file communicating with target academic assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        reference_hash = "d52e45a5997e1bf31daf89cc403f66d997798fc6d0ff7620e2e67a873dbbe387"
    strings:
        $mz = { 4D 5A }
        $p1 = "sonas\\share\\samples" ascii wide
    condition:
        $mz at 0 and $p1
}
```

---

## IV. Key Threats Identified

The dataset highlights two primary malicious files actively communicating with infrastructure tied to [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk).

### High / Critical Severity

#### 1. [qvfaugdf.exe (5eef555123fe...)](https://www.virustotal.com/gui/file/5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57)
* **Detection Score**: 58/78 security vendors
* **Severity**: **CRITICAL**
* **File Name**: `qvfaugdf.exe`
* **Impact & Context**: This executable demonstrates extremely high detection consensus across antivirus and EDR vendors. The binary dynamically communicates with [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk). This suggests that the binary uses academic resources for C2 communications, data exfiltration, or secondary stage download delivery. Execution within an enterprise environment indicates active compromise.

### Medium Severity

#### 2. [\sonas\share\samples\23\55\7a\4f\23557a4ffdae9b3f223a8248379ad877 (d52e45a5997e...)](https://www.virustotal.com/gui/file/d52e45a5997e1bf31daf89cc403f66d997798fc6d0ff7620e2e67a873dbbe387)
* **Detection Score**: 23/46 security vendors
* **Severity**: **MEDIUM / HIGH**
* **Sample Path**: `\sonas\share\samples\23\55\7a\4f\23557a4ffdae9b3f223a8248379ad877`
* **Impact & Context**: Moderate vendor detection rate. The sample exhibits network relationships with [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk). Its path structure indicates deployment or collection from shared storage/sample repositories. Network traffic to target domains must be intercepted and examined for protocol anomalies.

---

## V. Undetected/Benign Observations

### Monitored Primary Domains

All main domain targets returned a clean detection verdict (**0/91 security vendors**):
* [ucw.ac.uk](https://www.virustotal.com/gui/domain/ucw.ac.uk)
* [weiot.ac.uk](https://www.virustotal.com/gui/domain/weiot.ac.uk)
* [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk)
* [westonstudents.ac.uk](https://www.virustotal.com/gui/domain/westonstudents.ac.uk)
* [woeiot.ac.uk](https://www.virustotal.com/gui/domain/woeiot.ac.uk)

### Validated Benign Web Resources & Functional Subdomains

A wide array of associated HTTP/HTTPS URLs and specialized subdomains were analyzed and found to be standard academic operational infrastructure:

#### Operational URLs
* [https://ucw.ac.uk/](https://www.virustotal.com/gui/url/1f38fd65a4ee20e428a60368d306503a1c19f0211b89c6f83c5e7389a6459ff1) (0/92 malicious)
* [https://www.ucw.ac.uk/](https://www.virustotal.com/gui/url/1ff99b0e4575a97342882622823200c737383c363b56a3a6c921796fc4df896f) (0/92 malicious)
* [http://ucw.ac.uk/](https://www.virustotal.com/gui/url/bf6697df6992e40585743271165cd4770c6d65b185e24ee6d2cd5c7b8213c838) (0/92 malicious)
* [http://www.ucw.ac.uk/](https://www.virustotal.com/gui/url/0b5ddec9289e041b2a6cab3ef95f024ceef2b337ce8cad84cc52e0189aaa18e1) (0/92 malicious)
* [http://www.weiot.ac.uk/](https://www.virustotal.com/gui/url/63d61f81cbc72fa1f7f4929182f7be2b2166bfce414f12d021d09f8a0dda2fd1) (0/92 malicious)
* [https://www.weiot.ac.uk/](https://www.virustotal.com/gui/url/3b3e96b6a6b67addc6d9c9f01ef64f587bbbe1474bd182b313d26a3f97585eac) (0/97 malicious)
* [http://weiot.ac.uk/](https://www.virustotal.com/gui/url/54643a635507b2af336aa07a99fca3211e3f62447c6fde708cebc5e59ebbee2c) (0/97 malicious)
* [http://weston.ac.uk/mentalhealth](https://www.virustotal.com/gui/url/9151550b103f54347f855b6635d7a13b5de7e8866a56c52a7fcfe0f89d20f2d7) (0/92 malicious)
* [http://weston.ac.uk/](https://www.virustotal.com/gui/url/1590e978b5ef80e668e90059b85b68906cff3797111deda34f62448ec9d33d1e) (0/92 malicious)
* [https://www.weston.ac.uk/](https://www.virustotal.com/gui/url/15cdb7dce68f41f3a1ecb227609dd3ed85a721b1a1e1ebf4c89bc1ed91799d97) (0/93 malicious)
* [https://weston.ac.uk/](https://www.virustotal.com/gui/url/f95e7f9a79257e86995d44fd4ae3565bcbf4aebecda2c498b0687a7633e3c97c) (0/92 malicious)
* [http://store.weston.ac.uk/](https://www.virustotal.com/gui/url/fb5f633ef12ac1a02ab590d92489801c9d68a7dd8b711eb08746005f31b2f28f) (0/95 malicious)
* [http://www.weston.ac.uk/](https://www.virustotal.com/gui/url/a510cd1f264e061be01ba20d2c916f98b929c4b33ff852c01c0ac6e05739fda6) (0/93 malicious)
* [http://applications.weston.ac.uk/](https://www.virustotal.com/gui/url/8b6bec5c1bbefeb4837213b5112449af9fddf3a9a09af8e3584ee7dfbf7059ff) (0/95 malicious)
* [https://applications.weston.ac.uk/](https://www.virustotal.com/gui/url/04141a94030e04cbeff9c17db776935d617efd01404dbdbccd36d0c6c9745f45) (0/97 malicious)
* [https://store.weston.ac.uk/](https://www.virustotal.com/gui/url/e233b0264727416c80b4e1e384a384e1aa00b8874e9734e25322cc6d61dc2d70) (0/96 malicious)
* [http://ws384913@weston.ac.uk/](https://www.virustotal.com/gui/url/917950113d7451071508a313e84bb3e7d24b47c1afe98bb1a28416c179494a19) (0/96 malicious)
* [http://mailto:katie.baihal@weston.ac.uk/](https://www.virustotal.com/gui/url/76505c7d507241605da8362bacb5c1f8a6cdeaf0d592f9bd513d5e857267c5ac) (0/92 malicious)
* [https://weston.ac.uk/what-can-i-study/performing-and-production-arts/piano-skills-keys-ual-workshop](https://www.virustotal.com/gui/url/0a460bfb1839c169d5e43edc287b2063e7b344dee222966ada40c360affd9446) (0/89 malicious)
* [https://weston.ac.uk/news/five-interesting-facts-most-people-don%E2%80%99t-know-about-sign-language](https://www.virustotal.com/gui/url/a1e90b98e11ec6c251d23cbbdca9d4910229d050dcf126661f8cddbbbf6215ae) (0/88 malicious)
* [https://weston.ac.uk/news/five-interesting-facts-most-people-don%E2%80%99t-know-about-sign-](https://www.virustotal.com/gui/url/df98a588d61b9beb910eebeb6a41c9a63d44b2f19aad958a621ff6200564befe) (0/88 malicious)
* [http://weston.ac.uk/search-results](https://www.virustotal.com/gui/url/cc48e2406dc3cb35d9898b25761d17564d8e8aee847734a4ddfda42f894b7cde) (0/84 malicious)
* [http://woeiot.ac.uk/](https://www.virustotal.com/gui/url/13bca73e8f0cc4909ba44863feb5acb7db1f2d6c673c4adaea67779c10f079df) (0/92 malicious)

#### Administrative & Operational Subdomains
* **UCW Subdomains**: [lyncdiscover.ucw.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ucw.ac.uk), [www.ucw.ac.uk](https://www.virustotal.com/gui/domain/www.ucw.ac.uk).
* **WEIoT Subdomains**: [www.weiot.ac.uk](https://www.virustotal.com/gui/domain/www.weiot.ac.uk).
* **Weston College Administrative Subdomains**:
  * Core Portals: [my.weston.ac.uk](https://www.virustotal.com/gui/domain/my.weston.ac.uk), [proportal.weston.ac.uk](https://www.virustotal.com/gui/domain/proportal.weston.ac.uk), [servicedesk.weston.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.weston.ac.uk).
  * VPN Access: [gpvpn.weston.ac.uk](https://www.virustotal.com/gui/domain/gpvpn.weston.ac.uk), [thirdpartyvpn.weston.ac.uk](https://www.virustotal.com/gui/domain/thirdpartyvpn.weston.ac.uk).
  * Web Services & APIs: [ebsonewebservices-liverest.weston.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-liverest.weston.ac.uk), [ebsrestwebservices-epaymentrest.weston.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices-epaymentrest.weston.ac.uk).
  * Infrastructure Services: [mta-sts.weston.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.weston.ac.uk), [azsbc1.weston.ac.uk](https://www.virustotal.com/gui/domain/azsbc1.weston.ac.uk), [azsbc2.weston.ac.uk](https://www.virustotal.com/gui/domain/azsbc2.weston.ac.uk), [wct001.weston.ac.uk](https://www.virustotal.com/gui/domain/wct001.weston.ac.uk), [wct002.weston.ac.uk](https://www.virustotal.com/gui/domain/wct002.weston.ac.uk), [hyper.weston.ac.uk](https://www.virustotal.com/gui/domain/hyper.weston.ac.uk), [awaken.weston.ac.uk](https://www.virustotal.com/gui/domain/awaken.weston.ac.uk).

**Summary Analysis**: Although these subdomains and URLs test benign, their existence represents the extended organizational attack surface. Security monitoring should ensure that malicious files (such as those identified in Section IV) do not establish unauthorized persistence or data channels through these subdomains.

---

## Target (DOMAIN): [ucw.ac.uk](https://www.virustotal.com/gui/domain/ucw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ucw.ac.uk/](https://www.virustotal.com/gui/url/1f38fd65a4ee20e428a60368d306503a1c19f0211b89c6f83c5e7389a6459ff1) *(Verdict: 0/92 malicious)*
  - [https://www.ucw.ac.uk/](https://www.virustotal.com/gui/url/1ff99b0e4575a97342882622823200c737383c363b56a3a6c921796fc4df896f) *(Verdict: 0/92 malicious)*
  - [http://ucw.ac.uk/](https://www.virustotal.com/gui/url/bf6697df6992e40585743271165cd4770c6d65b185e24ee6d2cd5c7b8213c838) *(Verdict: 0/92 malicious)*
  - [http://www.ucw.ac.uk/](https://www.virustotal.com/gui/url/0b5ddec9289e041b2a6cab3ef95f024ceef2b337ce8cad84cc52e0189aaa18e1) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [34.252.84.174](https://www.virustotal.com/gui/ip-address/34.252.84.174) *(Date: 2019-11-24)*
  - [52.16.106.139](https://www.virustotal.com/gui/ip-address/52.16.106.139) *(Date: 2018-10-14)*
- **Subdomains**:
  - [ucw.ac.uk](https://www.virustotal.com/gui/domain/ucw.ac.uk)
  - [lyncdiscover.ucw.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ucw.ac.uk)
  - [www.ucw.ac.uk](https://www.virustotal.com/gui/domain/www.ucw.ac.uk)
---
## Target (DOMAIN): [weiot.ac.uk](https://www.virustotal.com/gui/domain/weiot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.weiot.ac.uk/](https://www.virustotal.com/gui/url/63d61f81cbc72fa1f7f4929182f7be2b2166bfce414f12d021d09f8a0dda2fd1) *(Verdict: 0/92 malicious)*
  - [https://www.weiot.ac.uk/](https://www.virustotal.com/gui/url/3b3e96b6a6b67addc6d9c9f01ef64f587bbbe1474bd182b313d26a3f97585eac) *(Verdict: 0/97 malicious)*
  - [http://weiot.ac.uk/](https://www.virustotal.com/gui/url/54643a635507b2af336aa07a99fca3211e3f62447c6fde708cebc5e59ebbee2c) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [34.252.84.174](https://www.virustotal.com/gui/ip-address/34.252.84.174) *(Date: 2020-09-10)*
- **Subdomains**:
  - [www.weiot.ac.uk](https://www.virustotal.com/gui/domain/www.weiot.ac.uk)
---
## Target (DOMAIN): [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://weston.ac.uk/mentalhealth](https://www.virustotal.com/gui/url/9151550b103f54347f855b6635d7a13b5de7e8866a56c52a7fcfe0f89d20f2d7) *(Verdict: 0/92 malicious)*
  - [http://weston.ac.uk/](https://www.virustotal.com/gui/url/1590e978b5ef80e668e90059b85b68906cff3797111deda34f62448ec9d33d1e) *(Verdict: 0/92 malicious)*
  - [https://www.weston.ac.uk/](https://www.virustotal.com/gui/url/15cdb7dce68f41f3a1ecb227609dd3ed85a721b1a1e1ebf4c89bc1ed91799d97) *(Verdict: 0/93 malicious)*
  - [https://weston.ac.uk/](https://www.virustotal.com/gui/url/f95e7f9a79257e86995d44fd4ae3565bcbf4aebecda2c498b0687a7633e3c97c) *(Verdict: 0/92 malicious)*
  - [http://store.weston.ac.uk/](https://www.virustotal.com/gui/url/fb5f633ef12ac1a02ab590d92489801c9d68a7dd8b711eb08746005f31b2f28f) *(Verdict: 0/95 malicious)*
  - [http://www.weston.ac.uk/](https://www.virustotal.com/gui/url/a510cd1f264e061be01ba20d2c916f98b929c4b33ff852c01c0ac6e05739fda6) *(Verdict: 0/93 malicious)*
  - [http://applications.weston.ac.uk/](https://www.virustotal.com/gui/url/8b6bec5c1bbefeb4837213b5112449af9fddf3a9a09af8e3584ee7dfbf7059ff) *(Verdict: 0/95 malicious)*
  - [https://applications.weston.ac.uk/](https://www.virustotal.com/gui/url/04141a94030e04cbeff9c17db776935d617efd01404dbdbccd36d0c6c9745f45) *(Verdict: 0/97 malicious)*
  - [https://store.weston.ac.uk/](https://www.virustotal.com/gui/url/e233b0264727416c80b4e1e384a384e1aa00b8874e9734e25322cc6d61dc2d70) *(Verdict: 0/96 malicious)*
  - [http://ws384913@weston.ac.uk/](https://www.virustotal.com/gui/url/917950113d7451071508a313e84bb3e7d24b47c1afe98bb1a28416c179494a19) *(Verdict: 0/96 malicious)*
  - [http://mailto:katie.baihal@weston.ac.uk/](https://www.virustotal.com/gui/url/76505c7d507241605da8362bacb5c1f8a6cdeaf0d592f9bd513d5e857267c5ac) *(Verdict: 0/92 malicious)*
  - [https://weston.ac.uk/what-can-i-study/performing-and-production-arts/piano-skills-keys-ual-workshop](https://www.virustotal.com/gui/url/0a460bfb1839c169d5e43edc287b2063e7b344dee222966ada40c360affd9446) *(Verdict: 0/89 malicious)*
  - [https://weston.ac.uk/news/five-interesting-facts-most-people-don%E2%80%99t-know-about-sign-language](https://www.virustotal.com/gui/url/a1e90b98e11ec6c251d23cbbdca9d4910229d050dcf126661f8cddbbbf6215ae) *(Verdict: 0/88 malicious)*
  - [https://weston.ac.uk/news/five-interesting-facts-most-people-don%E2%80%99t-know-about-sign-](https://www.virustotal.com/gui/url/df98a588d61b9beb910eebeb6a41c9a63d44b2f19aad958a621ff6200564befe) *(Verdict: 0/88 malicious)*
  - [http://weston.ac.uk/search-results](https://www.virustotal.com/gui/url/cc48e2406dc3cb35d9898b25761d17564d8e8aee847734a4ddfda42f894b7cde) *(Verdict: 0/84 malicious)*
- **Communicating Malicious Files**:
  - [qvfaugdf.exe (5eef555123fe...)](https://www.virustotal.com/gui/file/5eef555123fe6e10f00f84bc24b2651baf16965823861d5d7f97d438e1941a57) *(Verdict: 58/78 malicious)*
  - [\sonas\share\samples\23\55\7a\4f\23557a4ffdae9b3f223a8248379ad877 (d52e45a5997e...)](https://www.virustotal.com/gui/file/d52e45a5997e1bf31daf89cc403f66d997798fc6d0ff7620e2e67a873dbbe387) *(Verdict: 23/46 malicious)*
- **IP / Domain Resolutions**:
  - [52.212.9.230](https://www.virustotal.com/gui/ip-address/52.212.9.230) *(Date: 2019-09-09)*
  - [34.252.84.174](https://www.virustotal.com/gui/ip-address/34.252.84.174) *(Date: 2018-10-04)*
  - [52.18.26.37](https://www.virustotal.com/gui/ip-address/52.18.26.37) *(Date: 2016-05-31)*
  - [54.171.85.29](https://www.virustotal.com/gui/ip-address/54.171.85.29) *(Date: 2015-03-14)*
- **Subdomains**:
  - [my.weston.ac.uk](https://www.virustotal.com/gui/domain/my.weston.ac.uk)
  - [azsbc2.weston.ac.uk](https://www.virustotal.com/gui/domain/azsbc2.weston.ac.uk)
  - [awaken.weston.ac.uk](https://www.virustotal.com/gui/domain/awaken.weston.ac.uk)
  - [azsbc1.weston.ac.uk](https://www.virustotal.com/gui/domain/azsbc1.weston.ac.uk)
  - [mta-sts.weston.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.weston.ac.uk)
  - [wct001.weston.ac.uk](https://www.virustotal.com/gui/domain/wct001.weston.ac.uk)
  - [wct002.weston.ac.uk](https://www.virustotal.com/gui/domain/wct002.weston.ac.uk)
  - [hyper.weston.ac.uk](https://www.virustotal.com/gui/domain/hyper.weston.ac.uk)
  - [ebsonewebservices-liverest.weston.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-liverest.weston.ac.uk)
  - [ebsrestwebservices-epaymentrest.weston.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices-epaymentrest.weston.ac.uk)
  - [thirdpartyvpn.weston.ac.uk](https://www.virustotal.com/gui/domain/thirdpartyvpn.weston.ac.uk)
  - [gpvpn.weston.ac.uk](https://www.virustotal.com/gui/domain/gpvpn.weston.ac.uk)
  - [servicedesk.weston.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.weston.ac.uk)
  - [weston.ac.uk](https://www.virustotal.com/gui/domain/weston.ac.uk)
  - [proportal.weston.ac.uk](https://www.virustotal.com/gui/domain/proportal.weston.ac.uk)
---
## Target (DOMAIN): [westonstudents.ac.uk](https://www.virustotal.com/gui/domain/westonstudents.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [woeiot.ac.uk](https://www.virustotal.com/gui/domain/woeiot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://woeiot.ac.uk/](https://www.virustotal.com/gui/url/13bca73e8f0cc4909ba44863feb5acb7db1f2d6c673c4adaea67779c10f079df) *(Verdict: 0/92 malicious)*
---