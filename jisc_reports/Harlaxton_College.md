# GTI Analysis Report
Generated on: 2026-07-31 13:07:56


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

This Threat Intelligence Report provides an analysis of the digital assets, infrastructure, and security posture for the target domain **[harlaxton.ac.uk](https://www.virustotal.com/gui/domain/harlaxton.ac.uk)**. The analysis evaluates security vendor detections, associated web URLs, IP resolution history, and public subdomains.

Currently, **[harlaxton.ac.uk](https://www.virustotal.com/gui/domain/harlaxton.ac.uk)** holds an overall assessment verdict of **UNDETECTED** with a **NONE** severity rating, as 0 out of 91 security vendors flagged the primary domain as malicious. Similarly, tested web endpoints—including **[https://harlaxton.ac.uk/](https://www.virustotal.com/gui/url/b4ab363f59595f41f44e552bf58f078cc85e2787b35a5a56ddcc258071f983bb)** (0/93 detections) and **[https://harlaxton.ac.uk/news/article-detail.cfm?articleId=1899](https://www.virustotal.com/gui/url/4f4b18d96cbcb461779f128eb345698acf82c6deab92d049a6c275775c3d5c50)** (0/90 detections)—show no active malicious activity.

Despite the benign status, threat intelligence reveals potential attack surface exposure points within the organization's infrastructure. Subdomains such as **[3cx.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/3cx.harlaxton.ac.uk)** (associated with 3CX Voice-over-IP PBX software) and **[sip.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/sip.harlaxton.ac.uk)** expose critical communication infrastructure. Historical hosting migrations show transitions across multiple infrastructure providers, ranging from early hosts like **[192.195.225.111](https://www.virustotal.com/gui/ip-address/192.195.225.111)** to modern cloud content platforms like Vercel on **[76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21)**. 

---

## II. Threat Actors and Campaigns

Currently, no specific Threat Actors or active cyber espionage/crime Campaigns are explicitly linked to **[harlaxton.ac.uk](https://www.virustotal.com/gui/domain/harlaxton.ac.uk)** within the provided dataset. 

However, contextual intelligence regarding academic (`.ac.uk`) targets warrants explicit monitoring:
* **Academic Sector Threat Profile**: Higher Education institutions regularly face targeted campaigns by advanced persistent threat (APT) groups (e.g., Iranian-aligned credential harvesting groups like Silent Librarian/Cobalt Dickens) and financially motivated ransomware groups seeking research IP, staff access, or student database information.
* **ColdFusion Infrastructure Risk**: The presence of legacy web components like Adobe ColdFusion (`.cfm` endpoints) observed at **[https://harlaxton.ac.uk/news/article-detail.cfm?articleId=1899](https://www.virustotal.com/gui/url/4f4b18d96cbcb461779f128eb345698acf82c6deab92d049a6c275775c3d5c50)** introduces attack vectors. Unpatched ColdFusion applications are frequently targeted by threat actors using arbitrary code execution and web shell injection campaigns.
* **Telephony Systems Targeting**: Subdomain **[3cx.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/3cx.harlaxton.ac.uk)** references 3CX Phone System deployment. Given historical supply chain compromises affecting 3CX infrastructure (e.g., Operation SmoothOperator), this endpoint represents a strategic target for adversary initial access vectors.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps
1. **PBX and VoIP Hardening**: Secure **[3cx.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/3cx.harlaxton.ac.uk)** and **[sip.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/sip.harlaxton.ac.uk)** behind VPN/Zero Trust Architecture (ZTA) solutions and strictly enforce IP whitelisting to prevent unauthorized SIP brute-forcing or web portal access.
2. **ColdFusion Web Application Audit**: Perform code reviews and patch audits on ColdFusion components accessible at **[https://harlaxton.ac.uk/news/article-detail.cfm?articleId=1899](https://www.virustotal.com/gui/url/4f4b18d96cbcb461779f128eb345698acf82c6deab92d049a6c275775c3d5c50)** to mitigate Remote Code Execution (RCE) and deserialization vulnerabilities.
3. **Attack Surface Management (ASM)**: Monitor active and legacy subdomains such as **[blogs.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/blogs.harlaxton.ac.uk)**, **[web.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/web.harlaxton.ac.uk)**, **[lib.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/lib.harlaxton.ac.uk)**, **[www2.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/www2.harlaxton.ac.uk)**, and **[www.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/www.harlaxton.ac.uk)** for sub-domain takeover risks or web applications running unsupported software versions.

### Threat Hunting YARA Rule
To proactively hunt for malicious web shell uploads targeting Adobe ColdFusion web environments across organizational web servers, the following YARA rule is recommended:

```yara
rule ThreatHunting_ColdFusion_Webshell_Exploitation {
    meta:
        description = "Detects potential web shell creation or malicious code execution within ColdFusion (.cfm) web application environments."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $cf1 = "<cfcomponent" ascii case_insensitive
        $cf2 = "<cffunction" ascii case_insensitive
        $exec1 = "cfexecute" ascii case_insensitive
        $exec2 = "CreateObject(\"java\", \"java.lang.Runtime\")" ascii case_insensitive
        $exec3 = "GetRuntime().exec" ascii case_insensitive
        $cmd1 = "cmd.exe" ascii case_insensitive
        $cmd2 = "/bin/sh" ascii case_insensitive
        $cmd3 = "/bin/bash" ascii case_insensitive
    condition:
        uint32(0) != 0x464C457F and
        any of ($cf*) and
        (any of ($exec*) or any of ($cmd*))
}
```

### Network Blocklist / Monitoring Candidates
Although currently marked clean by vendors, historical and associated domain infrastructure should be logged and continuously monitored within SIEM/DNS security tools:

* **Domains/Subdomains for Monitoring**:
  * **[harlaxton.ac.uk](https://www.virustotal.com/gui/domain/harlaxton.ac.uk)**
  * **[3cx.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/3cx.harlaxton.ac.uk)**
  * **[sip.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/sip.harlaxton.ac.uk)**
  * **[blogs.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/blogs.harlaxton.ac.uk)**
  * **[web.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/web.harlaxton.ac.uk)**
  * **[lib.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/lib.harlaxton.ac.uk)**
  * **[www2.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/www2.harlaxton.ac.uk)**
  * **[www.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/www.harlaxton.ac.uk)**

* **IP Resolutions to Audit/Monitor**:
  * **[76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21)** (Vercel Infrastructure, Resolved: 2023-10-01)
  * **[216.198.212.62](https://www.virustotal.com/gui/ip-address/216.198.212.62)** (Resolved: 2019-11-29)
  * **[104.193.74.77](https://www.virustotal.com/gui/ip-address/104.193.74.77)** (Resolved: 2018-06-01)
  * **[192.195.225.111](https://www.virustotal.com/gui/ip-address/192.195.225.111)** (Resolved: 2015-08-06)

---

## IV. Key Threats Identified

A comprehensive analysis of the target data indicates no active malicious files, binary payloads, or compromised hosts directly associated with **[harlaxton.ac.uk](https://www.virustotal.com/gui/domain/harlaxton.ac.uk)**.

| Risk Category | Asset / Endpoint | Severity | Vendor Verdict | Threat Analysis |
| :--- | :--- | :--- | :--- | :--- |
| **Critical Threats** | *None Identified* | N/A | N/A | No malicious files or active infections reported. |
| **High Severity** | *None Identified* | N/A | N/A | No malicious binaries or malware links reported. |
| **Medium Severity (Operational Exposure)** | **[3cx.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/3cx.harlaxton.ac.uk)** | Medium | Undetected | Publicly exposed VoIP PBX software interface; subject to targeted exploitation. |
| **Medium Severity (Operational Exposure)** | **[https://harlaxton.ac.uk/news/article-detail.cfm?articleId=1899](https://www.virustotal.com/gui/url/4f4b18d96cbcb461779f128eb345698acf82c6deab92d049a6c275775c3d5c50)** | Low-Medium | 0/90 Malicious | Exposure of dynamic ColdFusion scripting parameters (`.cfm`). |

---

## V. Undetected/Benign Observations

All assets in the dataset evaluate to benign or undetected. Below is a detailed breakdown of these observations:

### 1. Web Infrastructure and URLs
* **[https://harlaxton.ac.uk/](https://www.virustotal.com/gui/url/b4ab363f59595f41f44e552bf58f078cc85e2787b35a5a56ddcc258071f983bb)**
  * **Verdict**: 0/93 security vendors flagged this URL as malicious.
  * **Purpose**: Root HTTP/HTTPS landing endpoint for Harlaxton College. Confirmed benign.
* **[https://harlaxton.ac.uk/news/article-detail.cfm?articleId=1899](https://www.virustotal.com/gui/url/4f4b18d96cbcb461779f128eb345698acf82c6deab92d049a6c275775c3d5c50)**
  * **Verdict**: 0/90 security vendors flagged this URL as malicious.
  * **Purpose**: Dynamic news publication page using ColdFusion engine technology.

### 2. IP Resolution History
* **[76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21)** (Active as of 2023-10-01): Shared hosting node operated by Vercel Inc. Used for hosting front-end web applications safely.
* **[216.198.212.62](https://www.virustotal.com/gui/ip-address/216.198.212.62)** (Resolved: 2019-11-29): Legacy hosting node.
* **[104.193.74.77](https://www.virustotal.com/gui/ip-address/104.193.74.77)** (Resolved: 2018-06-01): Historical web server resolution.
* **[192.195.225.111](https://www.virustotal.com/gui/ip-address/192.195.225.111)** (Resolved: 2015-08-06): Historical network infrastructure node.

### 3. Subdomain Map Analysis
The discovered subdomains represent typical academic infrastructure services:
* **[sip.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/sip.harlaxton.ac.uk)** & **[3cx.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/3cx.harlaxton.ac.uk)**: Session Initiation Protocol and phone system portals.
* **[blogs.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/blogs.harlaxton.ac.uk)**: Content management system for community blogging.
* **[lib.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/lib.harlaxton.ac.uk)**: Digital library system portal.
* **[web.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/web.harlaxton.ac.uk)**, **[www2.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/www2.harlaxton.ac.uk)**, and **[www.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/www.harlaxton.ac.uk)**: Web servers for internal or auxiliary site distribution.

---

## Target (DOMAIN): [harlaxton.ac.uk](https://www.virustotal.com/gui/domain/harlaxton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://harlaxton.ac.uk/](https://www.virustotal.com/gui/url/b4ab363f59595f41f44e552bf58f078cc85e2787b35a5a56ddcc258071f983bb) *(Verdict: 0/93 malicious)*
  - [https://harlaxton.ac.uk/news/article-detail.cfm?articleId=1899](https://www.virustotal.com/gui/url/4f4b18d96cbcb461779f128eb345698acf82c6deab92d049a6c275775c3d5c50) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Date: 2023-10-01)*
  - [216.198.212.62](https://www.virustotal.com/gui/ip-address/216.198.212.62) *(Date: 2019-11-29)*
  - [104.193.74.77](https://www.virustotal.com/gui/ip-address/104.193.74.77) *(Date: 2018-06-01)*
  - [192.195.225.111](https://www.virustotal.com/gui/ip-address/192.195.225.111) *(Date: 2015-08-06)*
- **Subdomains**:
  - [harlaxton.ac.uk](https://www.virustotal.com/gui/domain/harlaxton.ac.uk)
  - [sip.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/sip.harlaxton.ac.uk)
  - [blogs.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/blogs.harlaxton.ac.uk)
  - [web.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/web.harlaxton.ac.uk)
  - [3cx.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/3cx.harlaxton.ac.uk)
  - [lib.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/lib.harlaxton.ac.uk)
  - [www2.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/www2.harlaxton.ac.uk)
  - [www.harlaxton.ac.uk](https://www.virustotal.com/gui/domain/www.harlaxton.ac.uk)
---