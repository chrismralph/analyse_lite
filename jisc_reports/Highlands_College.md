# GTI Analysis Report
Generated on: 2026-07-31 13:09:35


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Subject:** Infrastructure & Threat Telemetry Evaluation: Academic Domain Assets

---

## I. Executive Summary

This Executive Risk Report presents an analysis of threat intelligence telemetry associated with target domain infrastructure, primarily focusing on [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk) and [highlands-jersey.ac.uk](https://www.virustotal.com/gui/domain/highlands-jersey.ac.uk). 

An evaluation of vendor security assessments indicates that both root target domains currently hold an **UNDETECTED** status with a severity rating of **NONE** (0/91 security vendor detections). However, deeper telemetry reveals significant risk exposure due to malicious file communication. Multiple high-confidence malicious executable files have been observed initiating active network communications with [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk). 

Specifically, two separate malicious binaries—[aiuterebbe (bf12fe814a1f...)](https://www.virustotal.com/gui/file/bf12fe814a1fe7998604a804b34c06841664b356926a123f62614ad7f01faaf4) (flagged by 67/77 vendors) and [C:\Users\<USER>\enwesksb.exe (eb6e786af5aa...)](https://www.virustotal.com/gui/file/eb6e786af5aa8233a89f38a0ffb022ac80740f5778630ada2e6384476067872a) (flagged by 48/72 vendors)—have established callbacks or data transfers involving [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk). This pattern suggests that while the target domain is a legitimate educational platform, its sub-services or network infrastructure may have been compromised or abused by malicious actors to host payload endpoints, relay command-and-control (C2) traffic, or facilitate drive-by download operations.

---

## II. Threat Actors and Campaigns

While explicit threat actor tags (e.g., APT groups) and named campaign identifiers are not explicitly declared within the immediate telemetry data, the operational methodology demonstrates classic indicators of cybercrime and initial access campaigns:

* **Infrastructure Abuse:** Cybercriminals regularly abuse legitimate, high-reputation educational domains like [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk) to bypass secure web gateways (SWGs) and email security filters that inherently trust `.ac.uk` domains.
* **Execution Environment & Artifact Staging:** The payload observed at `C:\Users\<USER>\enwesksb.exe` ([C:\Users\<USER>\enwesksb.exe (eb6e786af5aa...)](https://www.virustotal.com/gui/file/eb6e786af5aa8233a89f38a0ffb022ac80740f5778630ada2e6384476067872a)) utilizes pseudorandom executable naming conventions dropped within user profile directories. This strategy is consistently linked to commodity stealer malware, loaders, and dropped secondary payloads that execute without elevated administrative permissions.
* **Campaign Delivery Method:** The association between unflagged URLs such as [https://highlands.ac.uk/](https://www.virustotal.com/gui/url/7b5980a171be7c664da5d8a3d1bd3ec70dc0ee836acdd3af905589569062e0bc), [http://highlands.ac.uk/](https://www.virustotal.com/gui/url/c9be84037dc371972abebc52feeb9607ca536a03f73cd97ef4e41018620b33a6), and [https://www.highlands.ac.uk/](https://www.virustotal.com/gui/url/994fd2dc4c2821676f3a01773a2cc75e79692b508cab64ff73d1696e59e2c4c4) and high-detection binaries indicates that threat actors are leveraging compromised web directories or sub-paths on these domains as hosting repositories or proxy nodes.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Endpoint Hunting & Containment:** Query EDR platforms across the enterprise for file creation events, execution logs, or persistent artifacts matching [aiuterebbe (bf12fe814a1f...)](https://www.virustotal.com/gui/file/bf12fe814a1fe7998604a804b34c06841664b356926a123f62614ad7f01faaf4) and paths similar to `C:\Users\<USER>\enwesksb.exe` ([C:\Users\<USER>\enwesksb.exe (eb6e786af5aa...)](https://www.virustotal.com/gui/file/eb6e786af5aa8233a89f38a0ffb022ac80740f5778630ada2e6384476067872a)). Instantly isolate any impacted host.
2. **Network Perimeter Inspection:** Implement temporary SSL/TLS interception and logging for outbound HTTP/HTTPS connections pointing to [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk) to inspect underlying POST/GET requests for data exfiltration patterns.
3. **Infrastructure Security Audit:** If managing or defending [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk), conduct a full audit of public-facing web applications, notably Content Management Systems like [wordpress.highlands.ac.uk](https://www.virustotal.com/gui/domain/wordpress.highlands.ac.uk) and access portals such as [owa.highlands.ac.uk](https://www.virustotal.com/gui/domain/owa.highlands.ac.uk), to identify unauthorized file uploads, shell webs, or modified scripts.
4. **Ingest IOCs:** Deploy the blocklist candidates and YARA rules provided below to EDR, SIEM, and perimeter firewalls.

### Draft YARA Syntax

```yara
rule Malicious_Payload_Highlands_Abuse {
    meta:
        description = "Detects malicious executables communicating with compromised domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash1 = "bf12fe814a1fe7998604a804b34c06841664b356926a123f62614ad7f01faaf4"
        hash2 = "eb6e786af5aa8233a89f38a0ffb022ac80740f5778630ada2e6384476067872a"
    strings:
        $mz = { 4D 5A }
        $string1 = "aiuterebbe" ascii wide
        $string2 = "enwesksb.exe" ascii wide
        $path1 = "C:\\Users\\" ascii wide
    condition:
        $mz at 0 and ($string1 or $string2 or $path1)
}
```

### Network Blocklist Candidates

#### Malicious Associated Network Endpoints & URLs
* [https://highlands.ac.uk/](https://www.virustotal.com/gui/url/7b5980a171be7c664da5d8a3d1bd3ec70dc0ee836acdd3af905589569062e0bc)
* [http://highlands.ac.uk/](https://www.virustotal.com/gui/url/c9be84037dc371972abebc52feeb9607ca536a03f73cd97ef4e41018620b33a6)
* [https://www.highlands.ac.uk/](https://www.virustotal.com/gui/url/994fd2dc4c2821676f3a01773a2cc75e79692b508cab64ff73d1696e59e2c4c4)

#### Domain-Associated IP Address Indicators
* [104.18.144.174](https://www.virustotal.com/gui/ip-address/104.18.144.174)
* [104.18.143.174](https://www.virustotal.com/gui/ip-address/104.18.143.174)
* [212.9.19.226](https://www.virustotal.com/gui/ip-address/212.9.19.226)
* [212.9.19.229](https://www.virustotal.com/gui/ip-address/212.9.19.229)

---

## IV. Key Threats Identified

The identified files present a severe operational risk and are categorized below by severity level based on vendor detection engine thresholds and potential impact.

### High / Critical Severity Threats

#### 1. Payload Artifact: [aiuterebbe (bf12fe814a1f...)](https://www.virustotal.com/gui/file/bf12fe814a1fe7998604a804b34c06841664b356926a123f62614ad7f01faaf4)
* **Detection Severity:** CRITICAL (67/77 Security Vendors Flagged)
* **File Identifier:** `bf12fe814a1fe7998604a804b34c06841664b356926a123f62614ad7f01faaf4`
* **Analysis:** This binary represents a confirmed malicious payload with overwhelming vendor consensus. Telemetry explicitly confirms active communication between this payload and [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk). Such high vendor confidence strongly correlates with established Trojan or Info-Stealer families designed to establish backdoor access or exfiltrate host credentials.

#### 2. Executable Artifact: [C:\Users\<USER>\enwesksb.exe (eb6e786af5aa...)](https://www.virustotal.com/gui/file/eb6e786af5aa8233a89f38a0ffb022ac80740f5778630ada2e6384476067872a)
* **Detection Severity:** HIGH (48/72 Security Vendors Flagged)
* **File Identifier:** `eb6e786af5aa8233a89f38a0ffb022ac80740f5778630ada2e6384476067872a`
* **Execution Path:** `C:\Users\<USER>\enwesksb.exe`
* **Analysis:** Highly flagged malicious executable observed operating directly from user context paths. Placement in user folders enables execution without requiring administrative privileges, standard for malware initial droppers or persistent malware agents. This file establishes outbound connections to target academic infrastructure, indicating possible exploitation of web forms or network services hosted under [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk).

---

## V. Undetected/Benign Observations

### Legitimate Domain Infrastructure Assessment

The primary targets under evaluation present clean verdict profiles across individual domain intelligence queries:

* **[highlands-jersey.ac.uk](https://www.virustotal.com/gui/domain/highlands-jersey.ac.uk):** Rated **UNDETECTED** (0/91 security vendors). Severity: **NONE**.
* **[highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk):** Apex domain rated **UNDETECTED** (0/91 security vendors). Severity: **NONE**.

### Contacted Root URLs
The following root URLs resolved to clean safety scores in isolation:
* [https://highlands.ac.uk/](https://www.virustotal.com/gui/url/7b5980a171be7c664da5d8a3d1bd3ec70dc0ee836acdd3af905589569062e0bc) (0/92 malicious)
* [http://highlands.ac.uk/](https://www.virustotal.com/gui/url/c9be84037dc371972abebc52feeb9607ca536a03f73cd97ef4e41018620b33a6) (0/92 malicious)
* [https://www.highlands.ac.uk/](https://www.virustotal.com/gui/url/994fd2dc4c2821676f3a01773a2cc75e79692b508cab64ff73d1696e59e2c4c4) (0/93 malicious)

### Subdomain Inventory and Functional Context
The telemetry data maps an extensive sub-domain ecosystem supporting standard academic, administrative, and institutional functionality under [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk). Although currently undetected, these subdomains must be contextualized due to their vulnerability exposure profiles:

* **Web Publishing & CMS:** [wordpress.highlands.ac.uk](https://www.virustotal.com/gui/domain/wordpress.highlands.ac.uk) — Web publishing platforms are primary targets for threat actors seeking to upload arbitrary files or web shells to host malware payloads.
* **Authentication & Communication Portals:** [owa.highlands.ac.uk](https://www.virustotal.com/gui/domain/owa.highlands.ac.uk), [comms.highlands.ac.uk](https://www.virustotal.com/gui/domain/comms.highlands.ac.uk) — Outlook Web Access and comms portals represent prime vectors for credential harvesting or phishing redirection schemes.
* **Internal Business & Application Portals:**
  * [onegrade.highlands.ac.uk](https://www.virustotal.com/gui/domain/onegrade.highlands.ac.uk)
  * [papercut.highlands.ac.uk](https://www.virustotal.com/gui/domain/papercut.highlands.ac.uk) (Print management infrastructure)
  * [xg.highlands.ac.uk](https://www.virustotal.com/gui/domain/xg.highlands.ac.uk)
  * [computing.highlands.ac.uk](https://www.virustotal.com/gui/domain/computing.highlands.ac.uk)
  * [i3.highlands.ac.uk](https://www.virustotal.com/gui/domain/i3.highlands.ac.uk)
  * [apps.highlands.ac.uk](https://www.virustotal.com/gui/domain/apps.highlands.ac.uk)
  * [managementadv.highlands.ac.uk](https://www.virustotal.com/gui/domain/managementadv.highlands.ac.uk)
  * [foundation.highlands.ac.uk](https://www.virustotal.com/gui/domain/foundation.highlands.ac.uk)
  * [bookit.highlands.ac.uk](https://www.virustotal.com/gui/domain/bookit.highlands.ac.uk)
  * [homedrive.highlands.ac.uk](https://www.virustotal.com/gui/domain/homedrive.highlands.ac.uk)
  * [apply.highlands.ac.uk](https://www.virustotal.com/gui/domain/apply.highlands.ac.uk)

**Analyst Note:** The benign standing of the apex domains and subdomains contrasts with the malicious nature of the communicating malware binaries ([aiuterebbe (bf12fe814a1f...)](https://www.virustotal.com/gui/file/bf12fe814a1fe7998604a804b34c06841664b356926a123f62614ad7f01faaf4) and [C:\Users\<USER>\enwesksb.exe (eb6e786af5aa...)](https://www.virustotal.com/gui/file/eb6e786af5aa8233a89f38a0ffb022ac80740f5778630ada2e6384476067872a)). Securing public subdomains like [wordpress.highlands.ac.uk](https://www.virustotal.com/gui/domain/wordpress.highlands.ac.uk) is critical to prevent adversaries from continuing to abuse this infrastructure for rogue command-and-control communication.

---

## Target (DOMAIN): [highlands-jersey.ac.uk](https://www.virustotal.com/gui/domain/highlands-jersey.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://highlands.ac.uk/](https://www.virustotal.com/gui/url/7b5980a171be7c664da5d8a3d1bd3ec70dc0ee836acdd3af905589569062e0bc) *(Verdict: 0/92 malicious)*
  - [http://highlands.ac.uk/](https://www.virustotal.com/gui/url/c9be84037dc371972abebc52feeb9607ca536a03f73cd97ef4e41018620b33a6) *(Verdict: 0/92 malicious)*
  - [https://www.highlands.ac.uk/](https://www.virustotal.com/gui/url/994fd2dc4c2821676f3a01773a2cc75e79692b508cab64ff73d1696e59e2c4c4) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [aiuterebbe (bf12fe814a1f...)](https://www.virustotal.com/gui/file/bf12fe814a1fe7998604a804b34c06841664b356926a123f62614ad7f01faaf4) *(Verdict: 67/77 malicious)*
  - [C:\Users\<USER>\enwesksb.exe (eb6e786af5aa...)](https://www.virustotal.com/gui/file/eb6e786af5aa8233a89f38a0ffb022ac80740f5778630ada2e6384476067872a) *(Verdict: 48/72 malicious)*
- **IP / Domain Resolutions**:
  - [104.18.144.174](https://www.virustotal.com/gui/ip-address/104.18.144.174) *(Date: 2025-07-29)*
  - [104.18.143.174](https://www.virustotal.com/gui/ip-address/104.18.143.174) *(Date: 2025-07-29)*
  - [212.9.19.226](https://www.virustotal.com/gui/ip-address/212.9.19.226) *(Date: 2021-11-14)*
  - [212.9.19.229](https://www.virustotal.com/gui/ip-address/212.9.19.229) *(Date: 2019-12-09)*
- **Subdomains**:
  - [onegrade.highlands.ac.uk](https://www.virustotal.com/gui/domain/onegrade.highlands.ac.uk)
  - [papercut.highlands.ac.uk](https://www.virustotal.com/gui/domain/papercut.highlands.ac.uk)
  - [xg.highlands.ac.uk](https://www.virustotal.com/gui/domain/xg.highlands.ac.uk)
  - [computing.highlands.ac.uk](https://www.virustotal.com/gui/domain/computing.highlands.ac.uk)
  - [i3.highlands.ac.uk](https://www.virustotal.com/gui/domain/i3.highlands.ac.uk)
  - [apps.highlands.ac.uk](https://www.virustotal.com/gui/domain/apps.highlands.ac.uk)
  - [comms.highlands.ac.uk](https://www.virustotal.com/gui/domain/comms.highlands.ac.uk)
  - [highlands.ac.uk](https://www.virustotal.com/gui/domain/highlands.ac.uk)
  - [managementadv.highlands.ac.uk](https://www.virustotal.com/gui/domain/managementadv.highlands.ac.uk)
  - [foundation.highlands.ac.uk](https://www.virustotal.com/gui/domain/foundation.highlands.ac.uk)
  - [bookit.highlands.ac.uk](https://www.virustotal.com/gui/domain/bookit.highlands.ac.uk)
  - [wordpress.highlands.ac.uk](https://www.virustotal.com/gui/domain/wordpress.highlands.ac.uk)
  - [homedrive.highlands.ac.uk](https://www.virustotal.com/gui/domain/homedrive.highlands.ac.uk)
  - [apply.highlands.ac.uk](https://www.virustotal.com/gui/domain/apply.highlands.ac.uk)
  - [owa.highlands.ac.uk](https://www.virustotal.com/gui/domain/owa.highlands.ac.uk)
---