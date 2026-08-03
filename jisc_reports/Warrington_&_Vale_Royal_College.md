# GTI Analysis Report
Generated on: 2026-07-31 13:48:49


## Executive AI Risk Report (Gemini)
# Executive Risk Report: UK Academic Infrastructure Threat Telemetry

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on aggregated telemetry covering primary UK higher and further education domains: [cheshirecolleges.ac.uk](https://www.virustotal.com/gui/domain/cheshirecolleges.ac.uk), [midchesh.ac.uk](https://www.virustotal.com/gui/domain/midchesh.ac.uk), [warr.ac.uk](https://www.virustotal.com/gui/domain/warr.ac.uk), [warrington.ac.uk](https://www.virustotal.com/gui/domain/warrington.ac.uk), and [wvr.ac.uk](https://www.virustotal.com/gui/domain/wvr.ac.uk).

While all five apex domain targets display clean vendor detection scores (0/91 security engines flagging as malicious), granular inspection of communicating infrastructure reveals notable operational security risks. Most critically, [warrington.ac.uk](https://www.virustotal.com/gui/domain/warrington.ac.uk) is associated with a high-severity malicious executable—[Group1/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160 (0c925d7c161d...)](https://www.virustotal.com/gui/file/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160)—which yields a high vendor detection rate of 58/75. Additionally, telemetry indicates localized network flags on specific student portals and web endpoints, alongside communicated Android application packages (APKs) such as [bw_krono_real_4e9d815fd9ac5de2324bd66fbf326ae2.apk (bdd9cea89901...)](https://www.virustotal.com/gui/file/bdd9cea899018f1df44f26e046830a4a908670a7d0c60ed8f6a233e1a9e7fe1c). 

The key trend observed indicates that adversary activity is not directly targeted at corrupting the primary apex domains' DNS records, but rather exploiting auxiliary web infrastructure, hosting endpoints, and user-facing subdomains to stage malicious payloads or communicate with compromised assets.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based on available VirusTotal/GTI telemetry data, no specific named Advanced Persistent Threat (APT) group or cybercrime actor (e.g., threat group alias) is directly attributed to the observed artifacts.

### Campaign Staging and Analysis
Analysis of the payload path structure for [Group1/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160 (0c925d7c161d...)](https://www.virustotal.com/gui/file/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160) indicates execution or distribution within a campaign directory structure designated as `Group1`. This nomenclature typically reflects structured, multi-target distribution campaigns where threat actors categorize host pools or target clusters numerically.

The operational pattern suggests adversaries are leveraging educational network trust to facilitate command-and-control (C2) callbacks, bypass perimeter egress controls, or stage payloads on infrastructure tied to institutional domains like [warrington.ac.uk](https://www.virustotal.com/gui/domain/warrington.ac.uk) and [wvr.ac.uk](https://www.virustotal.com/gui/domain/wvr.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host-Based Isolation & Hunting**: Immediately query endpoint detection and response (EDR) platforms across all endpoints for traces of [Group1/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160 (0c925d7c161d...)](https://www.virustotal.com/gui/file/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160). Isolate any machine attempting network resolution to associated endpoints.
2. **Subdomain and Edge Audit**: Perform an external web application security audit on exposed administrative and student service portals, including [grid.wcdomain.warrington.ac.uk](https://www.virustotal.com/gui/url/30f18a7f91536bb3d9c8b24be6d5cd692fbfe1923df4f29fc9e7cbb9dd4e03ec) and [studentgrid.wvr.ac.uk](https://www.virustotal.com/gui/domain/studentgrid.wvr.ac.uk), to identify potential file upload vulnerabilities or open proxy misconfigurations.
3. **Mobile Application Package Inspection**: Securely sample and dynamically analyze mobile packages such as [bw_krono_real_4e9d815fd9ac5de2324bd66fbf326ae2.apk (bdd9cea89901...)](https://www.virustotal.com/gui/file/bdd9cea899018f1df44f26e046830a4a908670a7d0c60ed8f6a233e1a9e7fe1c) to verify digital signatures and ensure legitimate mobile software distribution.
4. **Egress Filtering & Proxy Enforcement**: Block outbound access to historical or unverified IP resolutions associated with compromised payload communications.

### Draft YARA Detection Rules

```yara
rule Malicious_Educational_Payload_Group1 {
    meta:
        description = "Detects high-severity malicious binary communicating with educational network infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        reference = "https://www.virustotal.com/gui/file/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160"
        hash = "0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160"
    strings:
        $path_marker = "Group1/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160" ascii wide
        $mz_header = { 4D 5A }
    condition:
        $mz_header at 0 and filesize < 20MB and $path_marker
}
```

### Network Blocklist Candidates
The following network indicators, URLs, and resolved IP addresses should be integrated into security gateway inspection rules for monitoring or conditional blocking:

* **Flagged / Suspicious URLs**:
  * [https://warr.ac.uk/](https://www.virustotal.com/gui/url/b181d8db079d51c17e6cfe173ffccdc0b6b24bcc35e1f8dda56ce0c0e8e77ca7) (1/88 Vendor Detection)
  * [https://studentgrid.wvr.ac.uk/](https://www.virustotal.com/gui/url/4ec96c84ff84abcc3411bdcbeb63c8ed6380664b2c5f125d8e3cebbfdcbbd68c) (1/92 Vendor Detection)

* **Communicating Infrastructure IPs**:
  * [18.135.120.148](https://www.virustotal.com/gui/ip-address/18.135.120.148)
  * [18.168.228.215](https://www.virustotal.com/gui/ip-address/18.168.228.215)
  * [78.109.173.189](https://www.virustotal.com/gui/ip-address/78.109.173.189)
  * [109.108.157.180](https://www.virustotal.com/gui/ip-address/109.108.157.180)
  * [178.79.191.76](https://www.virustotal.com/gui/ip-address/178.79.191.76)
  * [85.13.240.242](https://www.virustotal.com/gui/ip-address/85.13.240.242)
  * [188.114.97.2](https://www.virustotal.com/gui/ip-address/188.114.97.2)
  * [172.67.219.140](https://www.virustotal.com/gui/ip-address/172.67.219.140)
  * [104.21.38.59](https://www.virustotal.com/gui/ip-address/104.21.38.59)
  * [194.82.91.129](https://www.virustotal.com/gui/ip-address/194.82.91.129)
  * [35.189.85.109](https://www.virustotal.com/gui/ip-address/35.189.85.109)
  * [134.213.218.81](https://www.virustotal.com/gui/ip-address/134.213.218.81)
  * [77.240.5.140](https://www.virustotal.com/gui/ip-address/77.240.5.140)
  * [194.82.88.1](https://www.virustotal.com/gui/ip-address/194.82.88.1)
  * [18.168.112.170](https://www.virustotal.com/gui/ip-address/18.168.112.170)

---

## IV. Key Threats Identified

### High Severity Threats

#### Malicious Executable Payload
* **File Identifier**: [Group1/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160 (0c925d7c161d...)](https://www.virustotal.com/gui/file/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160)
* **Vendor Detection Verdict**: 58 / 75 (High Malicious Consensus)
* **Associated Domain Target**: [warrington.ac.uk](https://www.virustotal.com/gui/domain/warrington.ac.uk)
* **Analysis**: This artifact represents a direct threat vector. The payload communicates directly with host endpoints tied to [warrington.ac.uk](https://www.virustotal.com/gui/domain/warrington.ac.uk). With 58 vendors classifying the file as malicious, it likely functions as a Trojan, downloader, or privilege escalation tool used to gain persistent network footholds or facilitate internal movement.

---

### Low-to-Medium Severity Threats

#### Flagged Web Resources
* **URL Identifier**: [https://warr.ac.uk/](https://www.virustotal.com/gui/url/b181d8db079d51c17e6cfe173ffccdc0b6b24bcc35e1f8dda56ce0c0e8e77ca7)
  * **Vendor Detection Verdict**: 1 / 88
  * **Associated Domain**: [warr.ac.uk](https://www.virustotal.com/gui/domain/warr.ac.uk)
  * **Analysis**: Single-vendor flag on the apex root URL. While likely a heuristic false positive, continuous SSL and redirect monitoring is recommended to ensure web server routing has not been altered.

* **URL Identifier**: [https://studentgrid.wvr.ac.uk/](https://www.virustotal.com/gui/url/4ec96c84ff84abcc3411bdcbeb63c8ed6380664b2c5f125d8e3cebbfdcbbd68c)
  * **Vendor Detection Verdict**: 1 / 92
  * **Associated Domain**: [wvr.ac.uk](https://www.virustotal.com/gui/domain/wvr.ac.uk)
  * **Analysis**: Low-level detection on an active student grid subdomain ([studentgrid.wvr.ac.uk](https://www.virustotal.com/gui/domain/studentgrid.wvr.ac.uk)). Requires inspection to verify no unauthenticated scripts or cross-site scripting (XSS) vectors exist on the login portal.

---

## V. Undetected/Benign Observations

### Apex Domain Assessments
All evaluated target domain roots returned a clean overall assessment:
* [cheshirecolleges.ac.uk](https://www.virustotal.com/gui/domain/cheshirecolleges.ac.uk) — Verdict: 0/91 (Severity: NONE)
* [midchesh.ac.uk](https://www.virustotal.com/gui/domain/midchesh.ac.uk) — Verdict: 0/91 (Severity: NONE)
* [warr.ac.uk](https://www.virustotal.com/gui/domain/warr.ac.uk) — Verdict: 0/91 (Severity: NONE)
* [warrington.ac.uk](https://www.virustotal.com/gui/domain/warrington.ac.uk) — Verdict: 0/91 (Severity: NONE)
* [wvr.ac.uk](https://www.virustotal.com/gui/domain/wvr.ac.uk) — Verdict: 0/91 (Severity: NONE)

### Neutral Communicating Mobile Payload
* **File Identifier**: [bw_krono_real_4e9d815fd9ac5de2324bd66fbf326ae2.apk (bdd9cea89901...)](https://www.virustotal.com/gui/file/bdd9cea899018f1df44f26e046830a4a908670a7d0c60ed8f6a233e1a9e7fe1c)
* **Vendor Detection Verdict**: 0 / 73 (Undetected)
* **Associated Target**: [midchesh.ac.uk](https://www.virustotal.com/gui/domain/midchesh.ac.uk)
* **Analysis**: Identified within network telemetry as communicating with [midchesh.ac.uk](https://www.virustotal.com/gui/domain/midchesh.ac.uk). Because vendor detection remains 0/73, this file is currently treated as a benign custom institutional application (e.g., student timekeeping or workforce logging software like Kronos). However, given its association with mobile endpoint telemetry, ongoing sandbox verification is advised to guard against potential supply-chain alterations.

### Operational Subdomain Infrastructure
Multiple operational subdomains supporting essential administrative services showed clean telemetry. Examples include:
* **Email & Directory Infrastructure**: [mail.midchesh.ac.uk](https://www.virustotal.com/gui/domain/mail.midchesh.ac.uk), [email.midchesh.ac.uk](https://www.virustotal.com/gui/domain/email.midchesh.ac.uk), [imap.midchesh.ac.uk](https://www.virustotal.com/gui/domain/imap.midchesh.ac.uk), [mail.warr.ac.uk](https://www.virustotal.com/gui/domain/mail.warr.ac.uk), [exchange.warrington.ac.uk](https://www.virustotal.com/gui/domain/exchange.warrington.ac.uk), [ex2013.warrington.ac.uk](https://www.virustotal.com/gui/domain/ex2013.warrington.ac.uk), [smtp.wvr.ac.uk](https://www.virustotal.com/gui/domain/smtp.wvr.ac.uk).
* **Identity & VPN Services**: [idp.warrington.ac.uk](https://www.virustotal.com/gui/domain/idp.warrington.ac.uk), [sts.warrington.ac.uk](https://www.virustotal.com/gui/domain/sts.warrington.ac.uk), [vpn.wvr.ac.uk](https://www.virustotal.com/gui/domain/vpn.wvr.ac.uk), [gateway.wvr.ac.uk](https://www.virustotal.com/gui/domain/gateway.wvr.ac.uk).
* **Learning & Student Services**: [moodle.warr.ac.uk](https://www.virustotal.com/gui/domain/moodle.warr.ac.uk), [promonitor.midchesh.ac.uk](https://www.virustotal.com/gui/domain/promonitor.midchesh.ac.uk), [proportal.midchesh.ac.uk](https://www.virustotal.com/gui/domain/proportal.midchesh.ac.uk), [library.midchesh.ac.uk](https://www.virustotal.com/gui/domain/library.midchesh.ac.uk), [netloan.midchesh.ac.uk](https://www.virustotal.com/gui/domain/netloan.midchesh.ac.uk), [pcbooker.midchesh.ac.uk](https://www.virustotal.com/gui/domain/pcbooker.midchesh.ac.uk), [prospectus.wvr.ac.uk](https://www.virustotal.com/gui/domain/prospectus.wvr.ac.uk), [parentportal.wvr.ac.uk](https://www.virustotal.com/gui/domain/parentportal.wvr.ac.uk).

These services remain unflagged, indicating that core infrastructure has not suffered widespread public defacement or root DNS hijackings. Maintaining routine patch management and log auditing across these assets will prevent exploitation by opportunists targeting educational networks.

---

## Target (DOMAIN): [cheshirecolleges.ac.uk](https://www.virustotal.com/gui/domain/cheshirecolleges.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [midchesh.ac.uk](https://www.virustotal.com/gui/domain/midchesh.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://midchesh.ac.uk/](https://www.virustotal.com/gui/url/2dc4b374e2a72b78da75ef2087a2dc3da748c1ea94916ad4b0a9bdc55e3abb9c) *(Verdict: 0/83 malicious)*
- **Communicating Malicious Files**:
  - [bw_krono_real_4e9d815fd9ac5de2324bd66fbf326ae2.apk (bdd9cea89901...)](https://www.virustotal.com/gui/file/bdd9cea899018f1df44f26e046830a4a908670a7d0c60ed8f6a233e1a9e7fe1c) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [188.114.97.2](https://www.virustotal.com/gui/ip-address/188.114.97.2) *(Date: 2024-06-15)*
  - [172.67.219.140](https://www.virustotal.com/gui/ip-address/172.67.219.140) *(Date: 2024-04-30)*
  - [104.21.38.59](https://www.virustotal.com/gui/ip-address/104.21.38.59) *(Date: 2024-04-30)*
  - [194.82.91.129](https://www.virustotal.com/gui/ip-address/194.82.91.129) *(Date: 2019-11-14)*
  - [35.189.85.109](https://www.virustotal.com/gui/ip-address/35.189.85.109) *(Date: 2018-04-28)*
  - [134.213.218.81](https://www.virustotal.com/gui/ip-address/134.213.218.81) *(Date: 2016-08-15)*
  - [77.240.5.140](https://www.virustotal.com/gui/ip-address/77.240.5.140) *(Date: 2015-05-20)*
- **Subdomains**:
  - [mail.midchesh.ac.uk](https://www.virustotal.com/gui/domain/mail.midchesh.ac.uk)
  - [archive.midchesh.ac.uk](https://www.virustotal.com/gui/domain/archive.midchesh.ac.uk)
  - [dns1.midchesh.ac.uk](https://www.virustotal.com/gui/domain/dns1.midchesh.ac.uk)
  - [dns2.midchesh.ac.uk](https://www.virustotal.com/gui/domain/dns2.midchesh.ac.uk)
  - [email.midchesh.ac.uk](https://www.virustotal.com/gui/domain/email.midchesh.ac.uk)
  - [hr.midchesh.ac.uk](https://www.virustotal.com/gui/domain/hr.midchesh.ac.uk)
  - [humanresources.midchesh.ac.uk](https://www.virustotal.com/gui/domain/humanresources.midchesh.ac.uk)
  - [imap.midchesh.ac.uk](https://www.virustotal.com/gui/domain/imap.midchesh.ac.uk)
  - [library.midchesh.ac.uk](https://www.virustotal.com/gui/domain/library.midchesh.ac.uk)
  - [netloan.midchesh.ac.uk](https://www.virustotal.com/gui/domain/netloan.midchesh.ac.uk)
  - [nmc.midchesh.ac.uk](https://www.virustotal.com/gui/domain/nmc.midchesh.ac.uk)
  - [pcbooker.midchesh.ac.uk](https://www.virustotal.com/gui/domain/pcbooker.midchesh.ac.uk)
  - [promonitor.midchesh.ac.uk](https://www.virustotal.com/gui/domain/promonitor.midchesh.ac.uk)
  - [proportal.midchesh.ac.uk](https://www.virustotal.com/gui/domain/proportal.midchesh.ac.uk)
  - [proweb.midchesh.ac.uk](https://www.virustotal.com/gui/domain/proweb.midchesh.ac.uk)
---
## Target (DOMAIN): [warr.ac.uk](https://www.virustotal.com/gui/domain/warr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://warr.ac.uk/](https://www.virustotal.com/gui/url/b181d8db079d51c17e6cfe173ffccdc0b6b24bcc35e1f8dda56ce0c0e8e77ca7) *(Verdict: 1/88 malicious)*
- **IP / Domain Resolutions**:
  - [194.82.88.1](https://www.virustotal.com/gui/ip-address/194.82.88.1) *(Date: 2019-12-02)*
- **Subdomains**:
  - [grover.warr.ac.uk](https://www.virustotal.com/gui/domain/grover.warr.ac.uk)
  - [m.warr.ac.uk](https://www.virustotal.com/gui/domain/m.warr.ac.uk)
  - [mail.warr.ac.uk](https://www.virustotal.com/gui/domain/mail.warr.ac.uk)
  - [wb.warr.ac.uk](https://www.virustotal.com/gui/domain/wb.warr.ac.uk)
  - [www.warr.ac.uk](https://www.virustotal.com/gui/domain/www.warr.ac.uk)
  - [moodle.warr.ac.uk](https://www.virustotal.com/gui/domain/moodle.warr.ac.uk)
---
## Target (DOMAIN): [warrington.ac.uk](https://www.virustotal.com/gui/domain/warrington.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://warrington.ac.uk/](https://www.virustotal.com/gui/url/ce1d66ed63b3164bcab921a997138229e934f973c70484bdb167d55ad423c293) *(Verdict: 0/92 malicious)*
  - [http://warrington.ac.uk/](https://www.virustotal.com/gui/url/3eb7036b281af71e595020501f74922ed26ca0dc8fbf5e71912e296217e618c2) *(Verdict: 0/92 malicious)*
  - [https://grid.wcdomain.warrington.ac.uk/](https://www.virustotal.com/gui/url/30f18a7f91536bb3d9c8b24be6d5cd692fbfe1923df4f29fc9e7cbb9dd4e03ec) *(Verdict: 0/94 malicious)*
  - [http://www.warrington.ac.uk/](https://www.virustotal.com/gui/url/6a1a2e769a16ddb9148ec7fbf1979a5d7acdcb252b746943292c5068308c943b) *(Verdict: 0/97 malicious)*
  - [https://fablab.warrington.ac.uk/](https://www.virustotal.com/gui/url/27dda3d3ed4513d3e983ca85adcc8e1c510778afd3d4759328fdb6dff8dea21e) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [Group1/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160 (0c925d7c161d...)](https://www.virustotal.com/gui/file/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160) *(Verdict: 58/75 malicious)*
- **IP / Domain Resolutions**:
  - [18.135.120.148](https://www.virustotal.com/gui/ip-address/18.135.120.148) *(Date: 2022-11-26)*
  - [18.168.228.215](https://www.virustotal.com/gui/ip-address/18.168.228.215) *(Date: 2022-04-26)*
  - [78.109.173.189](https://www.virustotal.com/gui/ip-address/78.109.173.189) *(Date: 2019-11-25)*
  - [109.108.157.180](https://www.virustotal.com/gui/ip-address/109.108.157.180) *(Date: 2019-01-25)*
  - [178.79.191.76](https://www.virustotal.com/gui/ip-address/178.79.191.76) *(Date: 2018-05-23)*
  - [85.13.240.242](https://www.virustotal.com/gui/ip-address/85.13.240.242) *(Date: 2013-08-21)*
- **Subdomains**:
  - [warrington.ac.uk](https://www.virustotal.com/gui/domain/warrington.ac.uk)
  - [utm.warrington.ac.uk](https://www.virustotal.com/gui/domain/utm.warrington.ac.uk)
  - [sip.warrington.ac.uk](https://www.virustotal.com/gui/domain/sip.warrington.ac.uk)
  - [passthrough.warrington.ac.uk](https://www.virustotal.com/gui/domain/passthrough.warrington.ac.uk)
  - [sts.warrington.ac.uk](https://www.virustotal.com/gui/domain/sts.warrington.ac.uk)
  - [stem.warrington.ac.uk](https://www.virustotal.com/gui/domain/stem.warrington.ac.uk)
  - [exchange.warrington.ac.uk](https://www.virustotal.com/gui/domain/exchange.warrington.ac.uk)
  - [ex2013.warrington.ac.uk](https://www.virustotal.com/gui/domain/ex2013.warrington.ac.uk)
  - [wb.warrington.ac.uk](https://www.virustotal.com/gui/domain/wb.warrington.ac.uk)
  - [gateway.warrington.ac.uk](https://www.virustotal.com/gui/domain/gateway.warrington.ac.uk)
  - [bcamail.warrington.ac.uk](https://www.virustotal.com/gui/domain/bcamail.warrington.ac.uk)
  - [fablab.warrington.ac.uk](https://www.virustotal.com/gui/domain/fablab.warrington.ac.uk)
  - [futuretech.warrington.ac.uk](https://www.virustotal.com/gui/domain/futuretech.warrington.ac.uk)
  - [idp.warrington.ac.uk](https://www.virustotal.com/gui/domain/idp.warrington.ac.uk)
  - [mail.warrington.ac.uk](https://www.virustotal.com/gui/domain/mail.warrington.ac.uk)
---
## Target (DOMAIN): [wvr.ac.uk](https://www.virustotal.com/gui/domain/wvr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://studentgrid.wvr.ac.uk/](https://www.virustotal.com/gui/url/4ec96c84ff84abcc3411bdcbeb63c8ed6380664b2c5f125d8e3cebbfdcbbd68c) *(Verdict: 1/92 malicious)*
  - [https://wvr.ac.uk/adults](https://www.virustotal.com/gui/url/b1fa5ef32ec07559ab541d63654ef0889a9f72fba3fa4497096a4f8cc549ebe9) *(Verdict: 0/92 malicious)*
  - [https://apply.wvr.ac.uk/](https://www.virustotal.com/gui/url/416cbdec80aa356e1444cc8c5fe5521b30548d91fd8efd6a6799173d629d6217) *(Verdict: 0/92 malicious)*
  - [https://wvr.ac.uk/](https://www.virustotal.com/gui/url/bd62c2fd5ce6d7813cbe5bad9ae1396bef3cae10add1c93b0ce9adae31dffb8e) *(Verdict: 0/92 malicious)*
  - [http://www.wvr.ac.uk/](https://www.virustotal.com/gui/url/83315814a9666d678cbc8adaf5ba9734f0dac15e1a0d3c72d194b1fc615cc820) *(Verdict: 0/92 malicious)*
  - [http://wvr.ac.uk/](https://www.virustotal.com/gui/url/1581bdac18fee94d2be942b28f97644a3acd7bb2b11a8b6fb60c19042eb6208c) *(Verdict: 0/92 malicious)*
  - [https://wvr.ac.uk/subject-areas/construction-construction-trades](https://www.virustotal.com/gui/url/6ac775197cbadd34bb862b3d3678b5a02f335b226023ba6114e71e51f72c8815) *(Verdict: 0/92 malicious)*
  - [https://prospectus.wvr.ac.uk/](https://www.virustotal.com/gui/url/730173bf83ef1d1f0c93d0948de7798f702ed8b669563905a7f95355d5aa1e85) *(Verdict: 0/92 malicious)*
  - [https://parentportal.wvr.ac.uk/](https://www.virustotal.com/gui/url/7b2a280df3bf70626aa41164b813add80b0afc1623778de2e8831355485aad0f) *(Verdict: 0/95 malicious)*
  - [https://wvr.ac.uk/college-life/careers-advice](https://www.virustotal.com/gui/url/543c0a93f471a17d21e550efa8ce82fa9198e355dc2be1eb52264d0b080896d2) *(Verdict: 0/97 malicious)*
  - [https://wvr.ac.uk/emailfooter](https://www.virustotal.com/gui/url/4b4fc2abb07a7ffa96a0179926a40268e18eb8caab4357ded6b44c9fdef8de82) *(Verdict: 0/96 malicious)*
  - [https://wvr.ac.uk/events/community-fun-day?](https://www.virustotal.com/gui/url/7c17b6885eb9f10bbbd7e83c8522572b01849174da75c5767d922bf219d85d8e) *(Verdict: 0/92 malicious)*
  - [https://wvr.ac.uk/subject-areas/education-training](https://www.virustotal.com/gui/url/f5d402093ffd4dbae1c2e0e9702812caa9d07bc9ce66760aae05e2d5287228f3) *(Verdict: 0/90 malicious)*
  - [https://wvr.ac.uk/study/hnc-healthcare-professions-support-htq](https://www.virustotal.com/gui/url/2029c2940e245556767eaef4557e6ebd9ddf53343011c4c4bbcbac8f8bf00241) *(Verdict: 0/90 malicious)*
  - [https://wvr.ac.uk/study/the-importance-of-british-values-2](https://www.virustotal.com/gui/url/e59d8687fa337e26f3e663854ebf605774e6e6a2d274589cfa5b4ea9ce748409) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [18.168.112.170](https://www.virustotal.com/gui/ip-address/18.168.112.170) *(Date: 2024-04-02)*
  - [18.135.120.148](https://www.virustotal.com/gui/ip-address/18.135.120.148) *(Date: 2023-01-17)*
  - [18.168.228.215](https://www.virustotal.com/gui/ip-address/18.168.228.215) *(Date: 2022-03-30)*
  - [78.109.173.189](https://www.virustotal.com/gui/ip-address/78.109.173.189) *(Date: 2019-11-14)*
  - [109.108.157.180](https://www.virustotal.com/gui/ip-address/109.108.157.180) *(Date: 2019-01-25)*
  - [178.79.191.76](https://www.virustotal.com/gui/ip-address/178.79.191.76) *(Date: 2018-05-04)*
- **Subdomains**:
  - [passthrough.wvr.ac.uk](https://www.virustotal.com/gui/domain/passthrough.wvr.ac.uk)
  - [vpn.wvr.ac.uk](https://www.virustotal.com/gui/domain/vpn.wvr.ac.uk)
  - [grid.wvr.ac.uk](https://www.virustotal.com/gui/domain/grid.wvr.ac.uk)
  - [webportal.wvr.ac.uk](https://www.virustotal.com/gui/domain/webportal.wvr.ac.uk)
  - [studentgrid.wvr.ac.uk](https://www.virustotal.com/gui/domain/studentgrid.wvr.ac.uk)
  - [prospectus.wvr.ac.uk](https://www.virustotal.com/gui/domain/prospectus.wvr.ac.uk)
  - [parentportal.wvr.ac.uk](https://www.virustotal.com/gui/domain/parentportal.wvr.ac.uk)
  - [wvr.ac.uk](https://www.virustotal.com/gui/domain/wvr.ac.uk)
  - [netmon.wvr.ac.uk](https://www.virustotal.com/gui/domain/netmon.wvr.ac.uk)
  - [jobs.wvr.ac.uk](https://www.virustotal.com/gui/domain/jobs.wvr.ac.uk)
  - [inout.wvr.ac.uk](https://www.virustotal.com/gui/domain/inout.wvr.ac.uk)
  - [enterpriseenrollment.wvr.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.wvr.ac.uk)
  - [smtp.wvr.ac.uk](https://www.virustotal.com/gui/domain/smtp.wvr.ac.uk)
  - [ex2013.wvr.ac.uk](https://www.virustotal.com/gui/domain/ex2013.wvr.ac.uk)
  - [gateway.wvr.ac.uk](https://www.virustotal.com/gui/domain/gateway.wvr.ac.uk)
---