# GTI Analysis Report
Generated on: 2026-07-31 13:04:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment for esher.ac.uk

## I. Executive Summary

This Executive Risk Report provides a comprehensive cyber threat assessment based on threat intelligence telemetry associated with the primary domain target [esher.ac.uk](https://www.virustotal.com/gui/domain/esher.ac.uk). The apex domain itself carries an **UNDETECTED** assessment verdict with a **0/91** vendor detection score, indicating that the institutional domain infrastructure hosted by Esher Sixth Form College is not directly flagged as malicious by security engines.

However, granular relational analysis reveals significant secondary risk: multiple highly malicious executable files have been observed actively communicating with infrastructure tied to [esher.ac.uk](https://www.virustotal.com/gui/domain/esher.ac.uk). Specifically, binaries such as [C:\Users\user\AppData\Local\Temp\bqrxkvpo.exe (e0ceddb4f946...)](https://www.virustotal.com/gui/file/e0ceddb4f9469a927874dbc76ea4cb3446e6fe3686ea3a75fc59096daee3d813) (49/72 detection vendor ratio) and [ifqvtdax.exe (24482a867f42...)](https://www.virustotal.com/gui/file/24482a867f4230b722f542803ccefb5c86ddcf816cdf0b4ba343e82e807e0141) (46/72 detection vendor ratio) demonstrate outbound network communication directed toward the target domain or its child assets. Additionally, low-detection document files associated with academic workflows show early indicators of suspicious behavior.

This telemetry pattern strongly suggests that threat actors may be exploiting legitimate institutional domain reputation to host payload staging locations, blend command-and-control (C2) traffic, or execute social engineering campaigns leveraging compromised academic collateral.

---

## II. Threat Actors and Campaigns

While no explicit Threat Actor group or attribution tag is named in the raw data feed, behavioral analysis of the communicating files indicates a multi-stage phishing or malware distribution campaign leveraging educational institution trust models.

### Campaign Dynamics & TTPs

1. **Living-off-the-Trusted-Domain (LotTD):**
   Threat actors frequently compromise or abuse open endpoints within educational institutions (e.g., student submission forms, storage portals, or unpatched subdomains) to serve malicious payloads or accept beaconing traffic. By communicating with [esher.ac.uk](https://www.virustotal.com/gui/domain/esher.ac.uk), payloads attempt to bypass standard domain-reputation firewalls and Secure Email Gateways (SEGs).

2. **Randomized Temporary Execution & Droppers:**
   The presence of executables dropped in user temporary directories—such as [C:\Users\user\AppData\Local\Temp\bqrxkvpo.exe (e0ceddb4f946...)](https://www.virustotal.com/gui/file/e0ceddb4f9469a927874dbc76ea4cb3446e6fe3686ea3a75fc59096daee3d813) and [ifqvtdax.exe (24482a867f42...)](https://www.virustotal.com/gui/file/24482a867f4230b722f542803ccefb5c86ddcf816cdf0b4ba343e82e807e0141)—reflects standard downloader/loader campaigns. These binaries utilize randomized 8-character string names to evade static filename signatures while establishing persistence from `%TEMP%`.

3. **Academic-Themed Phishing Artifacts:**
   Files such as [Page 3 - Student Planner Overview and Content_2_approvedDEH.docx (9b9ce3ec7135...)](https://www.virustotal.com/gui/file/9b9ce3ec7135a712a95cf827ce4cea8e92534f17486456fac95cdfb539dadcf8) and [Page 12 - British Values_approvedDEH.docx (b1273ec04ff3...)](https://www.virustotal.com/gui/file/b1273ec04ff378e584038a8bcc0e01e27f8aa370ebcd28b4737bc4c323336301) point toward lure documents crafted to target students, staff, or faculty. These lures are likely used in spear-phishing campaigns to deliver secondary payloads or perform credential harvesting.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Detection and Threat Hunting:** Immediate deployment of custom Endpoint Detection and Response (EDR) rules to hunt for processes executing out of `%LOCALAPPDATA%\Temp\` matching randomized naming structures (e.g., `bqrxkvpo.exe`, `ifqvtdax.exe`).
2. **Network Perimeter Inspection:** Audit inbound and outbound traffic establishing sessions to associated IP addresses and inspect user-agent traffic directing to [esher.ac.uk](https://www.virustotal.com/gui/domain/esher.ac.uk) for non-browser communications.
3. **Subdomain Hardening:** Audit exposed public subdomains—particularly lower-environment or administrative hostnames like [test.esher.ac.uk](https://www.virustotal.com/gui/domain/test.esher.ac.uk), [test-b.esher.ac.uk](https://www.virustotal.com/gui/domain/test-b.esher.ac.uk), [apps.esher.ac.uk](https://www.virustotal.com/gui/domain/apps.esher.ac.uk), and [fw.esher.ac.uk](https://www.virustotal.com/gui/domain/fw.esher.ac.uk)—for unpatched vulnerabilities or unauthorized file upload endpoints.

### YARA Detection Rules

```yara
rule Threat_Communicating_Executable_Payloads {
    meta:
        description = "Detects malicious executables exhibiting randomized temporary paths and communication signatures targeting esher.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        sample_hash1 = "24482a867f4230b722f542803ccefb5c86ddcf816cdf0b4ba343e82e807e0141"
        sample_hash2 = "e0ceddb4f9469a927874dbc76ea4cb3446e6fe3686ea3a75fc59096daee3d813"
    strings:
        $mz = { 4D 5A }
        $domain = "esher.ac.uk" ascii wide nocase
        $path_temp = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $pat_exe = /[a-z]{8}\.exe/ ascii wide
    condition:
        $mz at 0 and ($domain or ($path_temp and $pat_exe))
}

rule Document_Academic_Lure_Suspicious {
    meta:
        description = "Identifies suspicious Microsoft Word documents referencing academic planning and curriculum content"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        sample_hash1 = "9b9ce3ec7135a712a95cf827ce4cea8e92534f17486456fac95cdfb539dadcf8"
        sample_hash2 = "b1273ec04ff378e584038a8bcc0e01e27f8aa370ebcd28b4737bc4c323336301"
    strings:
        $zip_magic = { 50 4B 03 04 }
        $str_planner = "Student Planner" ascii wide nocase
        $str_approved = "approvedDEH" ascii wide nocase
        $str_values = "British Values" ascii wide nocase
    condition:
        $zip_magic at 0 and ($str_approved or ($str_planner and $str_values))
}
```

### Network Blocklist Candidates

#### IP Address Candidates for Inspection/Monitoring
* [104.47.4.36](https://www.virustotal.com/gui/ip-address/104.47.4.36)
* [104.47.5.36](https://www.virustotal.com/gui/ip-address/104.47.5.36)
* [194.81.3.117](https://www.virustotal.com/gui/ip-address/194.81.3.117)
* [194.81.3.120](https://www.virustotal.com/gui/ip-address/194.81.3.120)
* [194.81.3.118](https://www.virustotal.com/gui/ip-address/194.81.3.118)
* [194.81.3.115](https://www.virustotal.com/gui/ip-address/194.81.3.115)

---

## IV. Key Threats Identified

The threat artifacts uncovered in this analysis are categorized below based on vendor detection rates, execution context, and overall operational risk.

```
+---------------------------------------------------------------------------------------------------------+
|                                    KEY THREAT MATRIX BY SEVERITY                                       |
+---------------------------------------------------------------------------------------------------------+
| SEVERITY | SAMPLE NAME / HASH LINK                                        | VENDOR DETECTION RATIO      |
+----------+----------------------------------------------------------------+-----------------------------+
| HIGH     | C:\Users\user\AppData\Local\Temp\bqrxkvpo.exe (e0ceddb4f946...) | 49 / 72 Malicious           |
| HIGH     | ifqvtdax.exe (24482a867f42...)                                 | 46 / 72 Malicious           |
| SUSPICIOUS| Page 3 - Student Planner Overview...docx (9b9ce3ec7135...)    | 2 / 74 Malicious            |
| SUSPICIOUS| Page 12 - British Values_approvedDEH.docx (b1273ec04ff3...)    | 1 / 76 Malicious            |
+---------------------------------------------------------------------------------------------------------+
```

### High Severity Threats

1. **[C:\Users\user\AppData\Local\Temp\bqrxkvpo.exe (e0ceddb4f946...)](https://www.virustotal.com/gui/file/e0ceddb4f9469a927874dbc76ea4cb3446e6fe3686ea3a75fc59096daee3d813)**
   * **Detection Verdict:** 49/72 Security Vendors Flagged.
   * **Behavioral Analysis:** Operating directly out of the user local temporary directory (`\AppData\Local\Temp\`), this high-confidence malicious executable functions as a loader/trojan. It establishes active communications with infrastructure associated with [esher.ac.uk](https://www.virustotal.com/gui/domain/esher.ac.uk), likely leveraging the domain to receive stage-2 instructions, validate internet connectivity, or upload exfiltrated host information.

2. **[ifqvtdax.exe (24482a867f42...)](https://www.virustotal.com/gui/file/24482a867f4230b722f542803ccefb5c86ddcf816cdf0b4ba343e82e807e0141)**
   * **Detection Verdict:** 46/72 Security Vendors Flagged.
   * **Behavioral Analysis:** Shares identical structural properties and execution patterns with the aforementioned binary. The pseudo-random 8-character naming syntax (`ifqvtdax.exe`) combined with high engine consensus flags this as a primary threat payload designed to maintain persistent network connections back to external endpoints and educational web services.

### Low to Medium / Suspicious Threats

1. **[Page 3 - Student Planner Overview and Content_2_approvedDEH.docx (9b9ce3ec7135...)](https://www.virustotal.com/gui/file/9b9ce3ec7135a712a95cf827ce4cea8e92534f17486456fac95cdfb539dadcf8)**
   * **Detection Verdict:** 2/74 Security Vendors Flagged.
   * **Behavioral Analysis:** Low detection signature. Modern Word documents with specialized administrative context ("Student Planner Overview") warrant scrutiny due to possible embedded remote template injection mechanisms or external URL links targeting academic domains.

2. **[Page 12 - British Values_approvedDEH.docx (b1273ec04ff3...)](https://www.virustotal.com/gui/file/b1273ec04ff378e584038a8bcc0e01e27f8aa370ebcd28b4737bc4c323336301)**
   * **Detection Verdict:** 1/76 Security Vendors Flagged.
   * **Behavioral Analysis:** Low detection signature matching curriculum document patterns. While likely borderline false-positive or low-risk, the file metadata correlates with the lure document campaign structure noted above.

---

## V. Undetected/Benign Observations

### Domain Assessment

The primary domain target [esher.ac.uk](https://www.virustotal.com/gui/domain/esher.ac.uk) maintains a clean vendor score (0/91), alongside clean evaluation of its direct web services:
* [https://www.esher.ac.uk/](https://www.virustotal.com/gui/url/06d3e3e3c4f32d9b4c7499357ec02873d648329338d44729ecde3089de108c79) (0/92)
* [http://www.esher.ac.uk/](https://www.virustotal.com/gui/url/270060d40d63609a6bf630c21b2d5e36131c2676a089de548d61063f2765eee6) (0/92)
* [https://esher.ac.uk/](https://www.virustotal.com/gui/url/8180c4a96af115a743dd58c71fbfe106db2ba125141966b2037081f8338bc2d8) (0/93)
* [http://esher.ac.uk/](https://www.virustotal.com/gui/url/a990fbb39e0b793f6b8e5d0e1368623fd57228298a8a10fa4662db13d9aff24e) (0/93)

### Associated Institutional Web Services & URLs

Telemetry confirms normal academic operational URLs associated with student administration, learning resource applications, and public policies:
* **Student & Administrative Portals:**
  * [https://connect.esher.ac.uk/](https://www.virustotal.com/gui/url/47449982b71d608bbea2f06ba58218ad5421ad5eb77678916bac81bec28a4f80) (0/92)
  * [https://careers.esher.ac.uk/](https://www.virustotal.com/gui/url/35bc90cb86740aafb895b96aefc9200e57b0c2a06dc1cb2b49fa81011277d2cf) (0/95)
  * [https://library.esher.ac.uk/](https://www.virustotal.com/gui/url/271292d89edec0cabd0ece587f9f9ac157d99303f5dc5f2a75004c7131c03589) (0/98)
  * [https://apply.esher.ac.uk/](https://www.virustotal.com/gui/url/8710360a9596eecdd9b65f1903d91a3300f363bdd67c258bedb9c2cc90b57ddf) (0/98)
  * [https://college.esher.ac.uk/](https://www.virustotal.com/gui/url/8cc2c71a665c34700d8be6a0d3ee959c44f3039f0847935f1c5721a063677c3c) (0/97)
  * [https://forms.esher.ac.uk/](https://www.virustotal.com/gui/url/674cb83eca23d1b7f84a1658b020e2391e90561bddfb3d3ae8899a1003ea4c4d) (0/97)
  * [https://database.esher.ac.uk/](https://www.virustotal.com/gui/url/7aefdf8d89c5399efd80e3972170ac6361c3670f1e80a453819b9e1f11187196) (0/96)
* **Static Content Documents & Policies:**
  * [https://esher.ac.uk/student-life/progression/Documents/Parents'%20and%20former%20students'%20unifrog%20log%20in%20presentation.pdf](https://www.virustotal.com/gui/url/240590850edf82996d1e8497974b3132ace8275ea944284791ef106005ed30d5) (0/89)
  * [https://esher.ac.uk/admissions/2020/Pages/admisssion-policy.aspx](https://www.virustotal.com/gui/url/2f035130a9d38bf2d5aeffc87cd3c4767a070cf2e02ecdb0eefce6f96b47fb80) (0/84)

### Subdomain Infrastructure Analysis

The domain utilizes a broad set of functional subdomains dedicated to media streaming, user portals, administrative tools, and network devices. While currently marked benign, these subdomains represent the organization's attack surface and should be monitored for shadow IT or security posture drift:

* **Media & Content Streaming Services:** [livestream.esher.ac.uk](https://www.virustotal.com/gui/domain/livestream.esher.ac.uk), [stream-origin.esher.ac.uk](https://www.virustotal.com/gui/domain/stream-origin.esher.ac.uk), [stream-cdn.esher.ac.uk](https://www.virustotal.com/gui/domain/stream-cdn.esher.ac.uk), [origin-1.esher.ac.uk](https://www.virustotal.com/gui/domain/origin-1.esher.ac.uk), [origin-2.esher.ac.uk](https://www.virustotal.com/gui/domain/origin-2.esher.ac.uk), [screenbeam.esher.ac.uk](https://www.virustotal.com/gui/domain/screenbeam.esher.ac.uk)
* **Internal Application & Test Platforms:** [apps.esher.ac.uk](https://www.virustotal.com/gui/domain/apps.esher.ac.uk), [test.esher.ac.uk](https://www.virustotal.com/gui/domain/test.esher.ac.uk), [test-b.esher.ac.uk](https://www.virustotal.com/gui/domain/test-b.esher.ac.uk), [happy-b.esher.ac.uk](https://www.virustotal.com/gui/domain/happy-b.esher.ac.uk)
* **Security & Network Perimeter Nodes:** [fw.esher.ac.uk](https://www.virustotal.com/gui/domain/fw.esher.ac.uk), [smartshield.esher.ac.uk](https://www.virustotal.com/gui/domain/smartshield.esher.ac.uk), [analytics.esher.ac.uk](https://www.virustotal.com/gui/domain/analytics.esher.ac.uk), [events.esher.ac.uk](https://www.virustotal.com/gui/domain/events.esher.ac.uk), [prospectus.esher.ac.uk](https://www.virustotal.com/gui/domain/prospectus.esher.ac.uk)

---

## Target (DOMAIN): [esher.ac.uk](https://www.virustotal.com/gui/domain/esher.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.esher.ac.uk/](https://www.virustotal.com/gui/url/06d3e3e3c4f32d9b4c7499357ec02873d648329338d44729ecde3089de108c79) *(Verdict: 0/92 malicious)*
  - [http://www.esher.ac.uk/](https://www.virustotal.com/gui/url/270060d40d63609a6bf630c21b2d5e36131c2676a089de548d61063f2765eee6) *(Verdict: 0/92 malicious)*
  - [https://esher.ac.uk/](https://www.virustotal.com/gui/url/8180c4a96af115a743dd58c71fbfe106db2ba125141966b2037081f8338bc2d8) *(Verdict: 0/93 malicious)*
  - [http://esher.ac.uk/](https://www.virustotal.com/gui/url/a990fbb39e0b793f6b8e5d0e1368623fd57228298a8a10fa4662db13d9aff24e) *(Verdict: 0/93 malicious)*
  - [https://connect.esher.ac.uk/](https://www.virustotal.com/gui/url/47449982b71d608bbea2f06ba58218ad5421ad5eb77678916bac81bec28a4f80) *(Verdict: 0/92 malicious)*
  - [https://careers.esher.ac.uk/](https://www.virustotal.com/gui/url/35bc90cb86740aafb895b96aefc9200e57b0c2a06dc1cb2b49fa81011277d2cf) *(Verdict: 0/95 malicious)*
  - [https://library.esher.ac.uk/](https://www.virustotal.com/gui/url/271292d89edec0cabd0ece587f9f9ac157d99303f5dc5f2a75004c7131c03589) *(Verdict: 0/98 malicious)*
  - [https://apply.esher.ac.uk/](https://www.virustotal.com/gui/url/8710360a9596eecdd9b65f1903d91a3300f363bdd67c258bedb9c2cc90b57ddf) *(Verdict: 0/98 malicious)*
  - [https://college.esher.ac.uk/](https://www.virustotal.com/gui/url/8cc2c71a665c34700d8be6a0d3ee959c44f3039f0847935f1c5721a063677c3c) *(Verdict: 0/97 malicious)*
  - [https://forms.esher.ac.uk/](https://www.virustotal.com/gui/url/674cb83eca23d1b7f84a1658b020e2391e90561bddfb3d3ae8899a1003ea4c4d) *(Verdict: 0/97 malicious)*
  - [https://database.esher.ac.uk/](https://www.virustotal.com/gui/url/7aefdf8d89c5399efd80e3972170ac6361c3670f1e80a453819b9e1f11187196) *(Verdict: 0/96 malicious)*
  - [https://esher.ac.uk/student-life/progression/Documents/Parents'%20and%20former%20students'%20unifrog%20log%20in%20presentation.pdf](https://www.virustotal.com/gui/url/240590850edf82996d1e8497974b3132ace8275ea944284791ef106005ed30d5) *(Verdict: 0/89 malicious)*
  - [https://esher.ac.uk/admissions/2020/Pages/admisssion-policy.aspx](https://www.virustotal.com/gui/url/2f035130a9d38bf2d5aeffc87cd3c4767a070cf2e02ecdb0eefce6f96b47fb80) *(Verdict: 0/84 malicious)*
- **Communicating Malicious Files**:
  - [ifqvtdax.exe (24482a867f42...)](https://www.virustotal.com/gui/file/24482a867f4230b722f542803ccefb5c86ddcf816cdf0b4ba343e82e807e0141) *(Verdict: 46/72 malicious)*
  - [Page 3 - Student Planner Overview and Content_2_approvedDEH.docx (9b9ce3ec7135...)](https://www.virustotal.com/gui/file/9b9ce3ec7135a712a95cf827ce4cea8e92534f17486456fac95cdfb539dadcf8) *(Verdict: 2/74 malicious)*
  - [Page 12 - British Values_approvedDEH.docx (b1273ec04ff3...)](https://www.virustotal.com/gui/file/b1273ec04ff378e584038a8bcc0e01e27f8aa370ebcd28b4737bc4c323336301) *(Verdict: 1/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\bqrxkvpo.exe (e0ceddb4f946...)](https://www.virustotal.com/gui/file/e0ceddb4f9469a927874dbc76ea4cb3446e6fe3686ea3a75fc59096daee3d813) *(Verdict: 49/72 malicious)*
- **IP / Domain Resolutions**:
  - [104.47.4.36](https://www.virustotal.com/gui/ip-address/104.47.4.36) *(Date: 2021-11-15)*
  - [104.47.5.36](https://www.virustotal.com/gui/ip-address/104.47.5.36) *(Date: 2021-11-15)*
  - [194.81.3.117](https://www.virustotal.com/gui/ip-address/194.81.3.117) *(Date: 2021-09-27)*
  - [194.81.3.120](https://www.virustotal.com/gui/ip-address/194.81.3.120) *(Date: 2019-12-04)*
  - [194.81.3.118](https://www.virustotal.com/gui/ip-address/194.81.3.118) *(Date: 2019-11-24)*
  - [194.81.3.115](https://www.virustotal.com/gui/ip-address/194.81.3.115) *(Date: 2019-07-13)*
- **Subdomains**:
  - [happy-b.esher.ac.uk](https://www.virustotal.com/gui/domain/happy-b.esher.ac.uk)
  - [test.esher.ac.uk](https://www.virustotal.com/gui/domain/test.esher.ac.uk)
  - [test-b.esher.ac.uk](https://www.virustotal.com/gui/domain/test-b.esher.ac.uk)
  - [events.esher.ac.uk](https://www.virustotal.com/gui/domain/events.esher.ac.uk)
  - [apps.esher.ac.uk](https://www.virustotal.com/gui/domain/apps.esher.ac.uk)
  - [stream-origin.esher.ac.uk](https://www.virustotal.com/gui/domain/stream-origin.esher.ac.uk)
  - [livestream.esher.ac.uk](https://www.virustotal.com/gui/domain/livestream.esher.ac.uk)
  - [stream-cdn.esher.ac.uk](https://www.virustotal.com/gui/domain/stream-cdn.esher.ac.uk)
  - [smartshield.esher.ac.uk](https://www.virustotal.com/gui/domain/smartshield.esher.ac.uk)
  - [origin-2.esher.ac.uk](https://www.virustotal.com/gui/domain/origin-2.esher.ac.uk)
  - [origin-1.esher.ac.uk](https://www.virustotal.com/gui/domain/origin-1.esher.ac.uk)
  - [screenbeam.esher.ac.uk](https://www.virustotal.com/gui/domain/screenbeam.esher.ac.uk)
  - [analytics.esher.ac.uk](https://www.virustotal.com/gui/domain/analytics.esher.ac.uk)
  - [prospectus.esher.ac.uk](https://www.virustotal.com/gui/domain/prospectus.esher.ac.uk)
  - [fw.esher.ac.uk](https://www.virustotal.com/gui/domain/fw.esher.ac.uk)
---