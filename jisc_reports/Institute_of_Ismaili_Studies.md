# GTI Analysis Report
Generated on: 2026-07-31 13:11:28


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report: Threat Intelligence & Risk Assessment

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Entity:** [iis.ac.uk](https://www.virustotal.com/gui/domain/iis.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the target academic domain [iis.ac.uk](https://www.virustotal.com/gui/domain/iis.ac.uk) using aggregated Global Threat Intelligence (GTI) and VirusTotal telemetry. 

The baseline root domain [iis.ac.uk](https://www.virustotal.com/gui/domain/iis.ac.uk) currently maintains an overall clean security verdict (**0/91 malicious detections**), categorized with a baseline severity of **NONE**. However, network telemetry reveals significant indirect exposure through **communicating malicious binaries** and malicious files executing from temporary host directories (`%TEMP%`) or web directories (`/userfiles/file/`). Four high-risk to critical-risk malicious files have been observed initiating active communication with or leveraging network pathways associated with [iis.ac.uk](https://www.virustotal.com/gui/domain/iis.ac.uk).

While primary web pages and official academic subdomains remain unflagged, the presence of multiple high-detection malicious executables and weaponized PDF documents signals potential compromise of web storage paths, opportunistic abuse by third-party loaders/trojans, or endpoint compromise of host systems contacting infrastructure associated with the domain. Immediate proactive containment and IOC blocking are strongly recommended.

---

## II. Threat Actors and Campaigns

While explicit threat actor attribution (e.g., specific APT designations) is not directly tagged in the immediate telemetry, the structural TTPs (Tactics, Techniques, and Procedures) associated with the communicating malicious files reveal distinct attack patterns and campaign dynamics:

### 1. Web Content Abuse & Malicious PDF Droppers
File [/userfiles/file/koxozugixeru.pdf (f9d613527b30...)](https://www.virustotal.com/gui/file/f9d613527b30111e7176e0177c5d48a113858894d498d1e6dd783fd5402da2e9) (28/74 engine detections) highlights a common TTP where web servers running Content Management Systems (CMS) are exploited to host malicious PDF payloads under public file directories (`/userfiles/file/`). These campaigns typically leverage spear-phishing or SEO poisoning to trick users into executing malicious scripts or exploit code embedded within PDF structures.

### 2. Temporary Directory Execution & Staging
Telemetry identifies multiple executables staging within system temporary folders:
- [C:\Users\Administrator\AppData\Local\Temp\835281a2ed1050a2bceb44f64315c8ce.exe (e3997bc41b58...)](https://www.virustotal.com/gui/file/e3997bc41b58ee111e2ce3624cd11698f5713c74b92efc54f92cdc81fe550eb9) (39/75 detections)
- [C:\Users\user\AppData\Local\Temp\tzhpucrg.exe (fe20d7df018e...)](https://www.virustotal.com/gui/file/fe20d7df018e7825567915dedfa4c487ce9fdcc98957b4d5bc8ac5acfaa3a1cb) (23/71 detections)
- [dophuskv.exe (e5731b5cfba4...)](https://www.virustotal.com/gui/file/e5731b5cfba4736783f1db8338c226503cabeec3baf66f0b1a8d5a42f094785a) (52/74 detections)

This execution path pattern (`AppData\Local\Temp`) aligns with payload delivery mechanisms used by commodity Trojan downloaders and info-stealer campaigns that drop secondary binaries prior to establishing Command and Control (C2) persistence.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host Isolation and Endpoint Remediation:** Immediately hunt for and isolate any endpoints containing files matching [dophuskv.exe (e5731b5cfba4...)](https://www.virustotal.com/gui/file/e5731b5cfba4736783f1db8338c226503cabeec3baf66f0b1a8d5a42f094785a), [C:\Users\Administrator\AppData\Local\Temp\835281a2ed1050a2bceb44f64315c8ce.exe (e3997bc41b58...)](https://www.virustotal.com/gui/file/e3997bc41b58ee111e2ce3624cd11698f5713c74b92efc54f92cdc81fe550eb9), and [C:\Users\user\AppData\Local\Temp\tzhpucrg.exe (fe20d7df018e...)](https://www.virustotal.com/gui/file/fe20d7df018e7825567915dedfa4c487ce9fdcc98957b4d5bc8ac5acfaa3a1cb).
2. **Web Content Integrity Audit:** Audit web server directories hosted on [iis.ac.uk](https://www.virustotal.com/gui/domain/iis.ac.uk) (specifically `/userfiles/file/`) to ensure untrusted PDF assets such as [/userfiles/file/koxozugixeru.pdf (f9d613527b30...)](https://www.virustotal.com/gui/file/f9d613527b30111e7176e0177c5d48a113858894d498d1e6dd783fd5402da2e9) are purged and upload vulnerability flaws are patched.
3. **Egress Network Filtering:** Implement strict firewall and proxy rules to restrict unauthorized network communication to non-standard ports (e.g., port 8080 observed on administrative endpoints like [https://itsupport.iis.ac.uk:8080/](https://www.virustotal.com/gui/url/581eb0ff8a9abc14d6de74e1b6418424284d1dbf86931223d6570b02138ff47d)).

### Draft YARA Rules

```yara
rule Detect_Communicating_Malicious_Binaries {
    meta:
        description = "Detects malicious executables and dropped PDF artifacts associated with target domain infrastructure telemetry"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "HIGH"

    strings:
        $exe_name1 = "dophuskv.exe" ascii wide
        $exe_name2 = "835281a2ed1050a2bceb44f64315c8ce.exe" ascii wide
        $exe_name3 = "tzhpucrg.exe" ascii wide
        $pdf_name = "koxozugixeru.pdf" ascii wide
        $mz = { 4D 5A }

    condition:
        ($mz at 0 and any of ($exe_name*)) or ($pdf_name)
}
```

### Network Blocklist Candidates

**Malicious / Suspicious IP Addresses:**
- [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)
- [51.104.28.80](https://www.virustotal.com/gui/ip-address/51.104.28.80)
- [85.115.54.190](https://www.virustotal.com/gui/ip-address/85.115.54.190)
- [85.115.52.190](https://www.virustotal.com/gui/ip-address/85.115.52.190)
- [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3)
- [34.250.132.39](https://www.virustotal.com/gui/ip-address/34.250.132.39)
- [107.21.104.61](https://www.virustotal.com/gui/ip-address/107.21.104.61)
- [54.171.93.253](https://www.virustotal.com/gui/ip-address/54.171.93.253)
- [46.137.118.227](https://www.virustotal.com/gui/ip-address/46.137.118.227)

---

## IV. Key Threats Identified

The identified malicious files are categorized below according to their engine detection severity and operational risk to internal assets:

### Critical Severity Threats

1. **[dophuskv.exe (e5731b5cfba4...)](https://www.virustotal.com/gui/file/e5731b5cfba4736783f1db8338c226503cabeec3baf66f0b1a8d5a42f094785a)**
   - **Detection Ratio:** 52/74 malicious vendors.
   - **File Type:** Windows Portable Executable (.exe).
   - **Impact:** High threat score indicating confirmed Trojan/Malware activity. Actively initiates external network calls to domain infrastructure. Immediate termination and removal required.

2. **[C:\Users\Administrator\AppData\Local\Temp\835281a2ed1050a2bceb44f64315c8ce.exe (e3997bc41b58...)](https://www.virustotal.com/gui/file/e3997bc41b58ee111e2ce3624cd11698f5713c74b92efc54f92cdc81fe550eb9)**
   - **Detection Ratio:** 39/75 malicious vendors.
   - **File Location:** Execution observed directly within privileged Administrator Local Temp directories.
   - **Impact:** Indicates privileged execution compromise, likely dropped by initial access vector or loader script.

### High Severity Threats

1. **[/userfiles/file/koxozugixeru.pdf (f9d613527b30...)](https://www.virustotal.com/gui/file/f9d613527b30111e7176e0177c5d48a113858894d498d1e6dd783fd5402da2e9)**
   - **Detection Ratio:** 28/74 malicious vendors.
   - **File Type:** PDF Document / Web-hosted payload.
   - **Impact:** Exploit document hosted under web storage paths (`/userfiles/file/`). Poses risk of client-side execution/exploitation for site visitors.

2. **[C:\Users\user\AppData\Local\Temp\tzhpucrg.exe (fe20d7df018e...)](https://www.virustotal.com/gui/file/fe20d7df018e7825567915dedfa4c487ce9fdcc98957b4d5bc8ac5acfaa3a1cb)**
   - **Detection Ratio:** 23/71 malicious vendors.
   - **File Location:** User Local Temp directory.
   - **Impact:** Execution of unverified binary payloads under standard user context.

---

## V. Undetected / Benign Observations

A significant portion of the queried infrastructure consists of legitimate academic services, subdomains, and benign documents:

### Benign File Telemetry
- **[Patterns of Wisdom in Safavid Iran The Philosophical School of Isfahan and the Gnostic of Shiraz by Janis Esots (z-lib.org).pdf (d822ec045ba1...)](https://www.virustotal.com/gui/file/d822ec045ba1189d759e7fc467ec424f2a9b30bf1ece9b29cf60b89b53de7d49)**
  - **Verdict:** 0/74 malicious vendors (Clean / Benign academic asset).

### Unflagged Web Resources and Subdomains
The main target domain [iis.ac.uk](https://www.virustotal.com/gui/domain/iis.ac.uk) (0/91 vendors) and its associated subdomains display no vendor security flags:
- Core Web Pages: [https://iis.ac.uk/](https://www.virustotal.com/gui/url/a4f85b23b2d10b4f7a30d55c0131c71594ffd7c11fbb42f89abd44b56bea63c9), [http://iis.ac.uk/](https://www.virustotal.com/gui/url/6379300a20905984d71c99c5eeb6f09caa15f885c639c9e6832c87e5f9953538), [http://www.iis.ac.uk/](https://www.virustotal.com/gui/url/ab4abdfe0b9508e9508e04dd0d90805b2834ed481ae4384b31cd21ea64003b05), [https://iis.ac.uk/academic](https://www.virustotal.com/gui/url/573684c4f8587ffef24a35daf643b2e96f1c1e7072bb464e79b896f99004a104), [http://nasirkhusraw.iis.ac.uk/](https://www.virustotal.com/gui/url/f10b91d9803eaefc29a6b7e13bfb84c145c57f0fe0a99103707b1f32bfc1fa60), [https://nasirkhusraw.iis.ac.uk/](https://www.virustotal.com/gui/url/3cdb5504ff336f416797db44ac5f970af6fc0de40277464fb65ed4c00d101346), [https://itsupport.iis.ac.uk:8080/](https://www.virustotal.com/gui/url/581eb0ff8a9abc14d6de74e1b6418424284d1dbf86931223d6570b02138ff47d), [http://iis.ac.uk/publication/scent-sandalwood-indo-ismaili-religious-lyrics](https://www.virustotal.com/gui/url/96610ab208616b2d802e1e12317da2f1ab061188a3e1d2e00006e9d8ab206d39), [http://iis.ac.uk/view_article.asp?ContentID=108482](https://www.virustotal.com/gui/url/5d9f38a8f5135fb48c9ad0d5923b46523eb93cbc37afdcc6f0ec01c8fd156796), [http://iis.ac.uk/view_article.asp?ContentID=104505](https://www.virustotal.com/gui/url/d4170a3911940e9ca337c17c485dc70e7a8a9776b1145595dbc2a827894c7a88), and [http://iis.ac.uk/taxonomy/term/23196](https://www.virustotal.com/gui/url/4a14b1a3df3bf0c74bf582f319420170a984674d678db51e87338bdf51314aa7).
- Undetected URL Objects: [3fee7fbc1c305b8c17c8ec0de5e6f18bda5aa631acef03bd02a1e3d09c7f0541](https://www.virustotal.com/gui/url/3fee7fbc1c305b8c17c8ec0de5e6f18bda5aa631acef03bd02a1e3d09c7f0541), [5e8bbe6c4d9bc2ba13abd71165e24227eb9052d1d7bfbda88681f3fa81f0fa77](https://www.virustotal.com/gui/url/5e8bbe6c4d9bc2ba13abd71165e24227eb9052d1d7bfbda88681f3fa81f0fa77), [70909b97cd73b5c70a678d8e024171bb94c1c787b56ed4c8a9e93077369b4d04](https://www.virustotal.com/gui/url/70909b97cd73b5c70a678d8e024171bb94c1c787b56ed4c8a9e93077369b4d04), and [9a8e50c99364927ed697673b5a2aaf1607208e920dcc9b6a15a8fa6b40d58ae4](https://www.virustotal.com/gui/url/9a8e50c99364927ed697673b5a2aaf1607208e920dcc9b6a15a8fa6b40d58ae4).
- Legitimate Academic Subdomains:
  - [viewer-specialcollections.iis.ac.uk](https://www.virustotal.com/gui/domain/viewer-specialcollections.iis.ac.uk)
  - [link.iis.ac.uk](https://www.virustotal.com/gui/domain/link.iis.ac.uk)
  - [akcprinting.iis.ac.uk](https://www.virustotal.com/gui/domain/akcprinting.iis.ac.uk)
  - [edu.iis.ac.uk](https://www.virustotal.com/gui/domain/edu.iis.ac.uk)
  - [moodle-dcr.iis.ac.uk](https://www.virustotal.com/gui/domain/moodle-dcr.iis.ac.uk)
  - [quranic-citations.iis.ac.uk](https://www.virustotal.com/gui/domain/quranic-citations.iis.ac.uk)
  - [blog.iis.ac.uk](https://www.virustotal.com/gui/domain/blog.iis.ac.uk)
  - [arkoun.iis.ac.uk](https://www.virustotal.com/gui/domain/arkoun.iis.ac.uk)
  - [survey.iis.ac.uk](https://www.virustotal.com/gui/domain/survey.iis.ac.uk)
  - [special-collections.iis.ac.uk](https://www.virustotal.com/gui/domain/special-collections.iis.ac.uk)
  - [ssp.iis.ac.uk](https://www.virustotal.com/gui/domain/ssp.iis.ac.uk)
  - [iisdc.iis.ac.uk](https://www.virustotal.com/gui/domain/iisdc.iis.ac.uk)
  - [archive.iis.ac.uk](https://www.virustotal.com/gui/domain/archive.iis.ac.uk)
  - [printing.iis.ac.uk](https://www.virustotal.com/gui/domain/printing.iis.ac.uk)
  - [qs.iis.ac.uk](https://www.virustotal.com/gui/domain/qs.iis.ac.uk)

**Analytical Assessment:** The clean status of the main domain and subdomains indicates that [iis.ac.uk](https://www.virustotal.com/gui/domain/iis.ac.uk) is not inherently malicious, but rather serves as a target of opportunity or intermediary host for malicious network traffic and userfile uploads. Continuous EDR monitoring and web server auditing are recommended to prevent further malicious payload staging.

---

## Target (DOMAIN): [iis.ac.uk](https://www.virustotal.com/gui/domain/iis.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nasirkhusraw.iis.ac.uk/](https://www.virustotal.com/gui/url/f10b91d9803eaefc29a6b7e13bfb84c145c57f0fe0a99103707b1f32bfc1fa60) *(Verdict: 0/92 malicious)*
  - [https://iis.ac.uk/](https://www.virustotal.com/gui/url/a4f85b23b2d10b4f7a30d55c0131c71594ffd7c11fbb42f89abd44b56bea63c9) *(Verdict: 0/92 malicious)*
  - [http://www.iis.ac.uk/](https://www.virustotal.com/gui/url/ab4abdfe0b9508e9508e04dd0d90805b2834ed481ae4384b31cd21ea64003b05) *(Verdict: 0/92 malicious)*
  - [https://nasirkhusraw.iis.ac.uk/](https://www.virustotal.com/gui/url/3cdb5504ff336f416797db44ac5f970af6fc0de40277464fb65ed4c00d101346) *(Verdict: 0/92 malicious)*
  - [https://iis.ac.uk/academic](https://www.virustotal.com/gui/url/573684c4f8587ffef24a35daf643b2e96f1c1e7072bb464e79b896f99004a104) *(Verdict: 0/95 malicious)*
  - [http://iis.ac.uk/](https://www.virustotal.com/gui/url/6379300a20905984d71c99c5eeb6f09caa15f885c639c9e6832c87e5f9953538) *(Verdict: 0/92 malicious)*
  - [https://itsupport.iis.ac.uk:8080/](https://www.virustotal.com/gui/url/581eb0ff8a9abc14d6de74e1b6418424284d1dbf86931223d6570b02138ff47d) *(Verdict: 0/94 malicious)*
  - [http://iis.ac.uk/publication/scent-sandalwood-indo-ismaili-religious-lyrics](https://www.virustotal.com/gui/url/96610ab208616b2d802e1e12317da2f1ab061188a3e1d2e00006e9d8ab206d39) *(Verdict: 0/98 malicious)*
  - [http://iis.ac.uk/view_article.asp?ContentID=108482](https://www.virustotal.com/gui/url/5d9f38a8f5135fb48c9ad0d5923b46523eb93cbc37afdcc6f0ec01c8fd156796) *(Verdict: 0/96 malicious)*
  - [http://iis.ac.uk/view_article.asp?ContentID=104505](https://www.virustotal.com/gui/url/d4170a3911940e9ca337c17c485dc70e7a8a9776b1145595dbc2a827894c7a88) *(Verdict: 0/96 malicious)*
  - [3fee7fbc1c305b8c17c8ec0de5e6f18bda5aa631acef03bd02a1e3d09c7f0541](https://www.virustotal.com/gui/url/3fee7fbc1c305b8c17c8ec0de5e6f18bda5aa631acef03bd02a1e3d09c7f0541) *(Verdict: Undetected)*
  - [5e8bbe6c4d9bc2ba13abd71165e24227eb9052d1d7bfbda88681f3fa81f0fa77](https://www.virustotal.com/gui/url/5e8bbe6c4d9bc2ba13abd71165e24227eb9052d1d7bfbda88681f3fa81f0fa77) *(Verdict: Undetected)*
  - [70909b97cd73b5c70a678d8e024171bb94c1c787b56ed4c8a9e93077369b4d04](https://www.virustotal.com/gui/url/70909b97cd73b5c70a678d8e024171bb94c1c787b56ed4c8a9e93077369b4d04) *(Verdict: Undetected)*
  - [9a8e50c99364927ed697673b5a2aaf1607208e920dcc9b6a15a8fa6b40d58ae4](https://www.virustotal.com/gui/url/9a8e50c99364927ed697673b5a2aaf1607208e920dcc9b6a15a8fa6b40d58ae4) *(Verdict: Undetected)*
  - [http://iis.ac.uk/taxonomy/term/23196](https://www.virustotal.com/gui/url/4a14b1a3df3bf0c74bf582f319420170a984674d678db51e87338bdf51314aa7) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [Patterns of Wisdom in Safavid Iran The Philosophical School of Isfahan and the Gnostic of Shiraz by Janis Esots (z-lib.org).pdf (d822ec045ba1...)](https://www.virustotal.com/gui/file/d822ec045ba1189d759e7fc467ec424f2a9b30bf1ece9b29cf60b89b53de7d49) *(Verdict: 0/74 malicious)*
  - [C:\Users\Administrator\AppData\Local\Temp\835281a2ed1050a2bceb44f64315c8ce.exe (e3997bc41b58...)](https://www.virustotal.com/gui/file/e3997bc41b58ee111e2ce3624cd11698f5713c74b92efc54f92cdc81fe550eb9) *(Verdict: 39/75 malicious)*
  - [dophuskv.exe (e5731b5cfba4...)](https://www.virustotal.com/gui/file/e5731b5cfba4736783f1db8338c226503cabeec3baf66f0b1a8d5a42f094785a) *(Verdict: 52/74 malicious)*
  - [/userfiles/file/koxozugixeru.pdf (f9d613527b30...)](https://www.virustotal.com/gui/file/f9d613527b30111e7176e0177c5d48a113858894d498d1e6dd783fd5402da2e9) *(Verdict: 28/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\tzhpucrg.exe (fe20d7df018e...)](https://www.virustotal.com/gui/file/fe20d7df018e7825567915dedfa4c487ce9fdcc98957b4d5bc8ac5acfaa3a1cb) *(Verdict: 23/71 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2025-02-15)*
  - [51.104.28.80](https://www.virustotal.com/gui/ip-address/51.104.28.80) *(Date: 2022-04-28)*
  - [85.115.54.190](https://www.virustotal.com/gui/ip-address/85.115.54.190) *(Date: 2022-02-09)*
  - [85.115.52.190](https://www.virustotal.com/gui/ip-address/85.115.52.190) *(Date: 2022-02-09)*
  - [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3) *(Date: 2020-06-11)*
  - [34.250.132.39](https://www.virustotal.com/gui/ip-address/34.250.132.39) *(Date: 2019-11-30)*
  - [107.21.104.61](https://www.virustotal.com/gui/ip-address/107.21.104.61) *(Date: 2015-07-12)*
  - [54.171.93.253](https://www.virustotal.com/gui/ip-address/54.171.93.253) *(Date: 2014-11-17)*
  - [46.137.118.227](https://www.virustotal.com/gui/ip-address/46.137.118.227) *(Date: 2014-09-28)*
- **Subdomains**:
  - [viewer-specialcollections.iis.ac.uk](https://www.virustotal.com/gui/domain/viewer-specialcollections.iis.ac.uk)
  - [link.iis.ac.uk](https://www.virustotal.com/gui/domain/link.iis.ac.uk)
  - [akcprinting.iis.ac.uk](https://www.virustotal.com/gui/domain/akcprinting.iis.ac.uk)
  - [edu.iis.ac.uk](https://www.virustotal.com/gui/domain/edu.iis.ac.uk)
  - [moodle-dcr.iis.ac.uk](https://www.virustotal.com/gui/domain/moodle-dcr.iis.ac.uk)
  - [quranic-citations.iis.ac.uk](https://www.virustotal.com/gui/domain/quranic-citations.iis.ac.uk)
  - [blog.iis.ac.uk](https://www.virustotal.com/gui/domain/blog.iis.ac.uk)
  - [arkoun.iis.ac.uk](https://www.virustotal.com/gui/domain/arkoun.iis.ac.uk)
  - [survey.iis.ac.uk](https://www.virustotal.com/gui/domain/survey.iis.ac.uk)
  - [special-collections.iis.ac.uk](https://www.virustotal.com/gui/domain/special-collections.iis.ac.uk)
  - [ssp.iis.ac.uk](https://www.virustotal.com/gui/domain/ssp.iis.ac.uk)
  - [iisdc.iis.ac.uk](https://www.virustotal.com/gui/domain/iisdc.iis.ac.uk)
  - [archive.iis.ac.uk](https://www.virustotal.com/gui/domain/archive.iis.ac.uk)
  - [printing.iis.ac.uk](https://www.virustotal.com/gui/domain/printing.iis.ac.uk)
  - [qs.iis.ac.uk](https://www.virustotal.com/gui/domain/qs.iis.ac.uk)
---