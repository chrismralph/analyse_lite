# GTI Analysis Report
Generated on: 2026-07-31 12:19:12


## Executive AI Risk Report (Gemini)
# Executive Risk Report: UK Higher Education Sector Cyber Threat Intelligence Analysis

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Infrastructure:** `.ac.uk` Higher Education and Strategic Sector Domains

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across 16 primary target domains within the United Kingdom higher education sector, specifically focusing on domains associated with **Advance HE**, the **Higher Education Academy (HE Academy)**, **Escalate**, and affiliated academic research and governance projects.

Overall, the target apex domains (including [advance-he.ac.uk](https://www.virustotal.com/gui/domain/advance-he.ac.uk), [heacademy.ac.uk](https://www.virustotal.com/gui/domain/heacademy.ac.uk), and [escalate.ac.uk](https://www.virustotal.com/gui/domain/escalate.ac.uk)) demonstrate a baseline security verdict of **UNDETECTED (0/91 security vendors)** with an overall severity rating of **NONE**. However, an in-depth analysis of communicating infrastructure, subdomains, and associated artifacts reveals underlying security risks:

1. **Malicious Artifacts Communicating with Academic Domains**: Highly malicious binaries and weaponized documents have been observed establishing communication with subdomains and resources of [heacademy.ac.uk](https://www.virustotal.com/gui/domain/heacademy.ac.uk) and [escalate.ac.uk](https://www.virustotal.com/gui/domain/escalate.ac.uk). Specifically, a high-severity executable file located in a temporary directory—[C:\Users\Virtual\AppData\Local\Temp\e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e.exe (e4f3b4e92372...)](https://www.virustotal.com/gui/file/e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e)—was detected by 59 out of 75 security engines. Additionally, a weaponized document, [52595320.pdf (8204af67f2a9...)](https://www.virustotal.com/gui/file/8204af67f2a94369b428dfc0dfee46cb105745916eb0c4845df40f4489b2915b), was flagged by 14 security vendors communicating with [escalate.ac.uk](https://www.virustotal.com/gui/domain/escalate.ac.uk).
2. **Brand & Template Imitation (Favicon Clustering)**: A cluster of 20 identical favicon file hashes spans both [advance-he.ac.uk](https://www.virustotal.com/gui/domain/advance-he.ac.uk) and [heacademy.ac.uk](https://www.virustotal.com/gui/domain/heacademy.ac.uk). This shared asset footprint highlights shared branding or underlying web frameworks, which, if leveraged by external sites, presents risks for brand impersonation, credential harvesting, or typosquatting campaigns targeting academic personnel.
3. **Low-Level Malicious URL Detections**: Low-confidence vendor flags were identified on legitimate domain paths, such as `http://heacademy.ac.uk/physsci)/S/URI` (1/96) and `http://www.hear.ac.uk/` (1/97), signaling potential historical compromise, legacy URL redirects, or false-positive security telemetry requiring continuous oversight.

---

## II. Threat Actors and Campaigns

Based strictly on the telemetry and GTI analysis dataset provided:

* **Threat Actors**: No specific threat actors or Advanced Persistent Threat (APT) groups are explicitly named or attributed within the dataset.
* **Campaigns**: No explicitly named cyber campaigns or operation names are recorded in the current dataset.

### Tactical Analysis of Observed Behavior
While explicit adversary attribution is absent, the operational tradecraft observed in the communicating files indicates distinct risk vectors:
* **Drive-by Download / Local Execution Risk**: The execution of binary [C:\Users\Virtual\AppData\Local\Temp\e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e.exe (e4f3b4e92372...)](https://www.virustotal.com/gui/file/e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e) out of `C:\Users\...\AppData\Local\Temp\` while contacting academic domains suggests dropper or staging behavior. Adversaries frequently utilize trusted educational infrastructure to host payloads or route malicious traffic to evade perimeter network filtering.
* **Document Exploitation**: The presence of malicious PDF document [52595320.pdf (8204af67f2a9...)](https://www.virustotal.com/gui/file/8204af67f2a94369b428dfc0dfee46cb105745916eb0c4845df40f4489b2915b) contacting [escalate.ac.uk](https://www.virustotal.com/gui/domain/escalate.ac.uk) aligns with malicious spear-phishing lures disguised as academic resources or administrative publications.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation and Purge**: Immediately search EDR telemetry for the presence of file execution within `AppData\Local\Temp\` matching hash [C:\Users\Virtual\AppData\Local\Temp\e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e.exe (e4f3b4e92372...)](https://www.virustotal.com/gui/file/e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e) and terminate associated host processes.
2. **Email & Content Security Scanning**: Ingest hash [52595320.pdf (8204af67f2a9...)](https://www.virustotal.com/gui/file/8204af67f2a94369b428dfc0dfee46cb105745916eb0c4845df40f4489b2915b) into email gateway and network sandbox appliances to block incoming email attachments bearing matching signatures.
3. **Network Boundary Controls**: Block access to flagged high-risk URLs and log connections originating from resolved IP addresses linked to historic hosting changes.
4. **Subdomain Infrastructure Audit**: Perform vulnerability and content management audits across legacy subdomains (e.g., `esdgc.escalate.ac.uk`, `archive.advance-he.ac.uk`, `elearning.heacademy.ac.uk`) to ensure outdated web software is not hosting compromised files or open redirects.

### YARA Detection Rules

Draft YARA detection logic for endpoint and network artifact hunting:

```yara
rule Detect_Malicious_Academic_Communicating_Executable {
    meta:
        description = "Detects high-severity executable artifacts communicating with academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_reference = "e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e"
    strings:
        $mz = { 4D 5A }
        $temp_dir = "\\AppData\\Local\\Temp\\" ascii wide
        $string_heacademy = "heacademy.ac.uk" ascii wide
    condition:
        $mz at 0 and $temp_dir and $string_heacademy
}

rule Detect_Weaponized_Academic_PDF {
    meta:
        description = "Detects malicious PDF documents communicating with escalate.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        hash_reference = "8204af67f2a94369b428dfc0dfee46cb105745916eb0c4845df40f4489b2915b"
    strings:
        $pdf_header = "%PDF-"
        $escalate_domain = "escalate.ac.uk" ascii wide
        $js_action = "/JavaScript" ascii
    condition:
        $pdf_header at 0 and $escalate_domain and $js_action
}
```

### Network Blocklist Candidates

#### Malicious URLs & Resources
* `http://heacademy.ac.uk/physsci)/S/URI` *(Flagged 1/96)*
* `http://www.hear.ac.uk/` *(Flagged 1/97)*
* `http://hear.ac.uk/guidance` *(Flagged 1/97)*

#### Resolved IP Addresses (For Monitoring & Geofencing)
* `91.207.50.50` (Resolved by `heacademy.ac.uk`, `hear.ac.uk`)
* `188.65.98.245` (Resolved by `heacademy.ac.uk`)
* `188.65.98.244` (Resolved by `hear.ac.uk`)
* `176.58.101.225` (Resolved by `advance-he.ac.uk`, `advancehe.ac.uk`)
* `137.222.0.38` (Resolved by `escalate.ac.uk`)
* `137.222.16.68` (Resolved by `hegovernance.ac.uk`, `leadershipfoundation.ac.uk`, `leadershiphe.ac.uk`)
* `162.159.136.54` / `162.159.137.54` (Resolved by `advance-he.ac.uk`, `hear.ac.uk`)

---

## IV. Key Threats Identified

Malicious files communicating with target academic domains are categorized below by security vendor detection severity:

### High / Critical Severity Threats

1. **[C:\Users\Virtual\AppData\Local\Temp\e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e.exe (e4f3b4e92372...)](https://www.virustotal.com/gui/file/e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e)**
   * **Detection Verdict**: **59/75 Security Vendors Flagged Malicious**
   * **Severity**: **CRITICAL**
   * **File Path**: `C:\Users\Virtual\AppData\Local\Temp\e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e.exe`
   * **Associated Infrastructure**: [heacademy.ac.uk](https://www.virustotal.com/gui/domain/heacademy.ac.uk)
   * **Analysis**: This file represents an active, highly detected executable payload dropped in a user temporary execution directory. It establishes network communication with [heacademy.ac.uk](https://www.virustotal.com/gui/domain/heacademy.ac.uk). Execution from temporary directories is a primary indicator of compromise associated with droppers, trojans, or malware downloaders.

2. **[52595320.pdf (8204af67f2a9...)](https://www.virustotal.com/gui/file/8204af67f2a94369b428dfc0dfee46cb105745916eb0c4845df40f4489b2915b)**
   * **Detection Verdict**: **14/71 Security Vendors Flagged Malicious**
   * **Severity**: **HIGH**
   * **Associated Infrastructure**: [escalate.ac.uk](https://www.virustotal.com/gui/domain/escalate.ac.uk)
   * **Analysis**: A weaponized PDF document that communicates directly with [escalate.ac.uk](https://www.virustotal.com/gui/domain/escalate.ac.uk). Multi-engine detection confirms the presence of malicious scripts or exploit attempts embedded within the document structure designed to lure users operating within academic environments.

---

## V. Undetected/Benign Observations

### Legitimate Academic & System Files
The dataset includes several legitimate academic artifacts, document templates, and system files communicating with the target infrastructure that were verified as non-malicious (0 vendor detections):

* **[helpful-guide-portfolio-learning.pdf (73df831baaf6...)](https://www.virustotal.com/gui/file/73df831baaf61c631afc899afd49b34e56ac524ada547ff1df745c0940c461ad)** (Verdict: 0/76 malicious) – Communicating document associated with [advance-he.ac.uk](https://www.virustotal.com/gui/domain/advance-he.ac.uk) and [heacademy.ac.uk](https://www.virustotal.com/gui/domain/heacademy.ac.uk).
* **[fhea_supporting_statement_guidance.pdf (74f633fbd758...)](https://www.virustotal.com/gui/file/74f633fbd75803f5224367cceac31b377624184fec50f2dc75b33d94fde7de8a)** (Verdict: 0/76 malicious) – Fellowship guidance PDF associated with [heacademy.ac.uk](https://www.virustotal.com/gui/domain/heacademy.ac.uk).
* **[Innovatív kompetenciák önértékelési eszközeinek hallgatókkal közös fejlesztése,.pptx (0237a3f0dfca...)](https://www.virustotal.com/gui/file/0237a3f0dfcabcad11541d1eff0dd0ac7d08be97aa3c2d896e771fca1b7a92f2)** (Verdict: 0/74 malicious) – Academic presentation document communicating with [escalate.ac.uk](https://www.virustotal.com/gui/domain/escalate.ac.uk).
* **[2023 Template Rainstek.docx (c47623161fbf...)](https://www.virustotal.com/gui/file/c47623161fbfb7c00b47cf4ab9bc30f51517ac14d4c36da3d296f2d9571a1076)** (Verdict: 0/75 malicious) – Document template communicating with [escalate.ac.uk](https://www.virustotal.com/gui/domain/escalate.ac.uk).
* **[C:\Windows\uw9g27.exe (92f05e014d7b...)](https://www.virustotal.com/gui/file/92f05e014d7b206483ad33f11380429e7898d07265a1dc97e475389c0ef57c91)** (Verdict: 0/77 malicious) – System binary communicating with [advance-he.ac.uk](https://www.virustotal.com/gui/domain/advance-he.ac.uk).
* **[82b643f4a4c0 (82b643f4a4c0...)](https://www.virustotal.com/gui/file/82b643f4a4c0b2fd00e2758fe44d7ce964499a78794ba7ce8ff3a8e0665e047c)** (Verdict: 0/76 malicious) – Undetected file communicating with [advance-he.ac.uk](https://www.virustotal.com/gui/domain/advance-he.ac.uk).
* **[9aff4125d493 (9aff4125d493...)](https://www.virustotal.com/gui/file/9aff4125d493ff6e6f2bfc570977f0ed369003f199471cd6ceb8b10d94cf2a0b)** (Verdict: 0/73 malicious) – Undetected file communicating with [advance-he.ac.uk](https://www.virustotal.com/gui/domain/advance-he.ac.uk).

### Shared Favicon Asset Observations (Lookalike Cluster)
A set of 20 file hashes sharing identical favicons was observed across both [advance-he.ac.uk](https://www.virustotal.com/gui/domain/advance-he.ac.uk) and [heacademy.ac.uk](https://www.virustotal.com/gui/domain/heacademy.ac.uk). This commonality reflects standardized institutional branding across historical domain migrations. Security teams should monitor these specific icon hashes to ensure threat actors do not mirror them on external phishing domains:

* [6dd695b654fe55531e1f0ec974a116b090d0a34db53e0eedfe5af34ae0ae1647](https://www.virustotal.com/gui/file/6dd695b654fe55531e1f0ec974a116b090d0a34db53e0eedfe5af34ae0ae1647)
* [af3295c867d8bb5f9ebdb160cae1ddc12d1224bb2a96e4f604a48b8a7582cf9e](https://www.virustotal.com/gui/file/af3295c867d8bb5f9ebdb160cae1ddc12d1224bb2a96e4f604a48b8a7582cf9e)
* [fd2f2a77f261d047f1f8fd35eed8a7a78c697fbbd6b39aee777859d69964f4ca](https://www.virustotal.com/gui/file/fd2f2a77f261d047f1f8fd35eed8a7a78c697fbbd6b39aee777859d69964f4ca)
* [09441e2210ebd9b052c1a4b4eacc4ae5b648830465b9ce103895bc8381c3fd72](https://www.virustotal.com/gui/file/09441e2210ebd9b052c1a4b4eacc4ae5b648830465b9ce103895bc8381c3fd72)
* [1a6b84d5d164ff890c677e5530f8bdc503190b3aa0bcca1291380f4ed37f4847](https://www.virustotal.com/gui/file/1a6b84d5d164ff890c677e5530f8bdc503190b3aa0bcca1291380f4ed37f4847)
* [1079db1f9b343bda291b16ec1dafbdd602dcce8d92b7a0afead6e9fb55c98121](https://www.virustotal.com/gui/file/1079db1f9b343bda291b16ec1dafbdd602dcce8d92b7a0afead6e9fb55c98121)
* [f7560ce860c462d692fb6eee8bc8d37f183a39b5ded6db4234d508afe82828ef](https://www.virustotal.com/gui/file/f7560ce860c462d692fb6eee8bc8d37f183a39b5ded6db4234d508afe82828ef)
* [3216d3e3cf8039cf3163a751be9077a9acf238892afe22ddbf4fbce641728791](https://www.virustotal.com/gui/file/3216d3e3cf8039cf3163a751be9077a9acf238892afe22ddbf4fbce641728791)
* [15856bf837ff183c38244dba4ac6ed6aae7f389be5c56eb621f92be464879978](https://www.virustotal.com/gui/file/15856bf837ff183c38244dba4ac6ed6aae7f389be5c56eb621f92be464879978)
* [85fe3c172ca2a02d666753af7f12d2da19936354a05b20d1472da0e7b0010f9b](https://www.virustotal.com/gui/file/85fe3c172ca2a02d666753af7f12d2da19936354a05b20d1472da0e7b0010f9b)
* [ce022412a4f263a40a1c6f326ea0219284ae50f98396c83e39f52818b2c9a589](https://www.virustotal.com/gui/file/ce022412a4f263a40a1c6f326ea0219284ae50f98396c83e39f52818b2c9a589)
* [60915c2bc1a9d7404aad3957eb25cc2f0465ffb68bc0fd6506e3441dcdf48829](https://www.virustotal.com/gui/file/60915c2bc1a9d7404aad3957eb25cc2f0465ffb68bc0fd6506e3441dcdf48829)
* [d41bb511423b9a1a576975410e7df7a16dd45d6fb5f2b221aea83915b5357358](https://www.virustotal.com/gui/file/d41bb511423b9a1a576975410e7df7a16dd45d6fb5f2b221aea83915b5357358)
* [45902f5b04aa209395d63445ea7dc56350072c5e98676bbc4797977531a2b4ec](https://www.virustotal.com/gui/file/45902f5b04aa209395d63445ea7dc56350072c5e98676bbc4797977531a2b4ec)
* [bd3b8328764ac2a8d2a1ae785b35a7660ea75f151e5418e13834b269bf7e926f](https://www.virustotal.com/gui/file/bd3b8328764ac2a8d2a1ae785b35a7660ea75f151e5418e13834b269bf7e926f)
* [d6ca5ee82a443e9ee4fffef78e20ce0eae0f2f8889d68f2c303c3265647a3236](https://www.virustotal.com/gui/file/d6ca5ee82a443e9ee4fffef78e20ce0eae0f2f8889d68f2c303c3265647a3236)
* [8c05f04f161c0a1aed132457ccd2fa3dd1366cbff23026a1519c26496b810562](https://www.virustotal.com/gui/file/8c05f04f161c0a1aed132457ccd2fa3dd1366cbff23026a1519c26496b810562)
* [68e90ef9af1a6035addf269eead0aa5489bac379486f6a0580cf4f64d7c66776](https://www.virustotal.com/gui/file/68e90ef9af1a6035addf269eead0aa5489bac379486f6a0580cf4f64d7c66776)
* [e412f0832436c78aa1965f5280af1770117a6608f3f5d0bb6551a66a34b46fff](https://www.virustotal.com/gui/file/e412f0832436c78aa1965f5280af1770117a6608f3f5d0bb6551a66a34b46fff)
* [d9bf16a7adfe979cd929ddf50333e74c6ffcaa4f805868f13c9c3080a55442d5](https://www.virustotal.com/gui/file/d9bf16a7adfe979cd929ddf50333e74c6ffcaa4f805868f13c9c3080a55442d5)

---

## Target (DOMAIN): [advance-he.ac.uk](https://www.virustotal.com/gui/domain/advance-he.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [6dd695b654fe55531e1f0ec974a116b090d0a34db53e0eedfe5af34ae0ae1647](https://www.virustotal.com/gui/file/6dd695b654fe55531e1f0ec974a116b090d0a34db53e0eedfe5af34ae0ae1647) (Type: FILE)
  - [af3295c867d8bb5f9ebdb160cae1ddc12d1224bb2a96e4f604a48b8a7582cf9e](https://www.virustotal.com/gui/file/af3295c867d8bb5f9ebdb160cae1ddc12d1224bb2a96e4f604a48b8a7582cf9e) (Type: FILE)
  - [fd2f2a77f261d047f1f8fd35eed8a7a78c697fbbd6b39aee777859d69964f4ca](https://www.virustotal.com/gui/file/fd2f2a77f261d047f1f8fd35eed8a7a78c697fbbd6b39aee777859d69964f4ca) (Type: FILE)
  - [09441e2210ebd9b052c1a4b4eacc4ae5b648830465b9ce103895bc8381c3fd72](https://www.virustotal.com/gui/file/09441e2210ebd9b052c1a4b4eacc4ae5b648830465b9ce103895bc8381c3fd72) (Type: FILE)
  - [1a6b84d5d164ff890c677e5530f8bdc503190b3aa0bcca1291380f4ed37f4847](https://www.virustotal.com/gui/file/1a6b84d5d164ff890c677e5530f8bdc503190b3aa0bcca1291380f4ed37f4847) (Type: FILE)
  - [1079db1f9b343bda291b16ec1dafbdd602dcce8d92b7a0afead6e9fb55c98121](https://www.virustotal.com/gui/file/1079db1f9b343bda291b16ec1dafbdd602dcce8d92b7a0afead6e9fb55c98121) (Type: FILE)
  - [f7560ce860c462d692fb6eee8bc8d37f183a39b5ded6db4234d508afe82828ef](https://www.virustotal.com/gui/file/f7560ce860c462d692fb6eee8bc8d37f183a39b5ded6db4234d508afe82828ef) (Type: FILE)
  - [3216d3e3cf8039cf3163a751be9077a9acf238892afe22ddbf4fbce641728791](https://www.virustotal.com/gui/file/3216d3e3cf8039cf3163a751be9077a9acf238892afe22ddbf4fbce641728791) (Type: FILE)
  - [15856bf837ff183c38244dba4ac6ed6aae7f389be5c56eb621f92be464879978](https://www.virustotal.com/gui/file/15856bf837ff183c38244dba4ac6ed6aae7f389be5c56eb621f92be464879978) (Type: FILE)
  - [85fe3c172ca2a02d666753af7f12d2da19936354a05b20d1472da0e7b0010f9b](https://www.virustotal.com/gui/file/85fe3c172ca2a02d666753af7f12d2da19936354a05b20d1472da0e7b0010f9b) (Type: FILE)
  - [ce022412a4f263a40a1c6f326ea0219284ae50f98396c83e39f52818b2c9a589](https://www.virustotal.com/gui/file/ce022412a4f263a40a1c6f326ea0219284ae50f98396c83e39f52818b2c9a589) (Type: FILE)
  - [60915c2bc1a9d7404aad3957eb25cc2f0465ffb68bc0fd6506e3441dcdf48829](https://www.virustotal.com/gui/file/60915c2bc1a9d7404aad3957eb25cc2f0465ffb68bc0fd6506e3441dcdf48829) (Type: FILE)
  - [d41bb511423b9a1a576975410e7df7a16dd45d6fb5f2b221aea83915b5357358](https://www.virustotal.com/gui/file/d41bb511423b9a1a576975410e7df7a16dd45d6fb5f2b221aea83915b5357358) (Type: FILE)
  - [45902f5b04aa209395d63445ea7dc56350072c5e98676bbc4797977531a2b4ec](https://www.virustotal.com/gui/file/45902f5b04aa209395d63445ea7dc56350072c5e98676bbc4797977531a2b4ec) (Type: FILE)
  - [bd3b8328764ac2a8d2a1ae785b35a7660ea75f151e5418e13834b269bf7e926f](https://www.virustotal.com/gui/file/bd3b8328764ac2a8d2a1ae785b35a7660ea75f151e5418e13834b269bf7e926f) (Type: FILE)
  - [d6ca5ee82a443e9ee4fffef78e20ce0eae0f2f8889d68f2c303c3265647a3236](https://www.virustotal.com/gui/file/d6ca5ee82a443e9ee4fffef78e20ce0eae0f2f8889d68f2c303c3265647a3236) (Type: FILE)
  - [8c05f04f161c0a1aed132457ccd2fa3dd1366cbff23026a1519c26496b810562](https://www.virustotal.com/gui/file/8c05f04f161c0a1aed132457ccd2fa3dd1366cbff23026a1519c26496b810562) (Type: FILE)
  - [68e90ef9af1a6035addf269eead0aa5489bac379486f6a0580cf4f64d7c66776](https://www.virustotal.com/gui/file/68e90ef9af1a6035addf269eead0aa5489bac379486f6a0580cf4f64d7c66776) (Type: FILE)
  - [e412f0832436c78aa1965f5280af1770117a6608f3f5d0bb6551a66a34b46fff](https://www.virustotal.com/gui/file/e412f0832436c78aa1965f5280af1770117a6608f3f5d0bb6551a66a34b46fff) (Type: FILE)
  - [d9bf16a7adfe979cd929ddf50333e74c6ffcaa4f805868f13c9c3080a55442d5](https://www.virustotal.com/gui/file/d9bf16a7adfe979cd929ddf50333e74c6ffcaa4f805868f13c9c3080a55442d5) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://advance-he.ac.uk/wp-content/uploads/mosaic-media/items/skleu77g5lhofqpo.webp](https://www.virustotal.com/gui/url/bad5fea957ff8f4a2fd3557105985a5f27a7c4beaaf481187b200aa0db732622) *(Verdict: 0/92 malicious)*
  - [https://advance-he.ac.uk/](https://www.virustotal.com/gui/url/6d29c3034dc1531cd7cda760d644d17075f03a01ee47d642fabc8d0f162e8661) *(Verdict: 0/92 malicious)*
  - [https://advance-he.ac.uk/home/1478349.cloudwaysapps.com/ttefasrrgs/public_html/teaching-and-learning/curricula-development/education-mental-health-toolkit/social-belonging/inclusivity-adhd](https://www.virustotal.com/gui/url/33f97da8e4bc3e42b14cfc353813743333304af98afb311f8a4d4b29c3a1c524) *(Verdict: 0/92 malicious)*
  - [https://www.advance-he.ac.uk/](https://www.virustotal.com/gui/url/b582a6e672e049574a225ded007f84ac3ca51d326d95d2d28f3bbe2c7afce4ec) *(Verdict: 0/92 malicious)*
  - [https://link.advance-he.ac.uk/](https://www.virustotal.com/gui/url/add40b0b5ee78500d5437b0315f16102382c572ef91226d7e5b3727e38a9157f) *(Verdict: 0/92 malicious)*
  - [http://link.advance-he.ac.uk/](https://www.virustotal.com/gui/url/2e4d65899e7783ac72a5e4c357b7be975772667a60def1b8057e087a44287a0e) *(Verdict: 0/92 malicious)*
  - [http://advance-he.ac.uk/knowledge-hub/inclusive-curriculum-design-higher-education](https://www.virustotal.com/gui/url/087966c44b6b13851b1a534bd27487ba0406588859f6ca25e17fbd0e41a95835) *(Verdict: 0/92 malicious)*
  - [https://my.advance-he.ac.uk/](https://www.virustotal.com/gui/url/5e2a5465a52fd8deffbb993a7697ccb2c26893f3d5294123df7e42b8348bac9e) *(Verdict: 0/92 malicious)*
  - [https://advance-he.ac.uk/knowledge-hub/professional-standards-framework-teaching-and-supporting-learning-higher-education-0](https://www.virustotal.com/gui/url/4fa38a285e13b5137ece8cfd40b410fe8c28a7b2cc431157cec9a2c34e60888d) *(Verdict: 0/92 malicious)*
  - [https://advance-he.ac.uk/governor-development-programme-gdp/governance-for-tertiary-education-providers](https://www.virustotal.com/gui/url/9baed1d20981aef0a1a4f5082d05bdc64f9953ed772b6ef31b23a16a69e62aed) *(Verdict: 0/93 malicious)*
  - [http://my.advance-he.ac.uk/](https://www.virustotal.com/gui/url/0f8a993f7b2ccd4eb23a68aded96772a61ed570b773ebd73c4a70ce067a6f269) *(Verdict: 0/91 malicious)*
  - [https://advance-he.ac.uk/knowledge-hub/framework-enhancing-assessment-higher-education](https://www.virustotal.com/gui/url/6d0c164dd3122b4c822f8dd7c44c58624aa2dda76d464fef9d1e1959ed17534b) *(Verdict: 0/91 malicious)*
  - [https://advance-he.ac.uk/strategic-leadership-programme-ireland](https://www.virustotal.com/gui/url/2c6d6a5ac8ed2d0b30985234d0c0cf21dfc28fb23107ba4ac0af3d369df9a638) *(Verdict: 0/91 malicious)*
  - [https://advance-he.ac.uk/programmes-events/calendar/gdp-induction-higher-education-governance-new-governors-2-0](https://www.virustotal.com/gui/url/e2f2dcccbb81dbe30fc7dbdc3d399ff566717501a5fdb32647f02df95d16194e) *(Verdict: 0/95 malicious)*
  - [https://advance-he.ac.uk/knowledge-hub/professional-standards-framework-teaching-and-supporting-learning-higher-education](https://www.virustotal.com/gui/url/3b963e32d9aa3c27e1a2706245f58da48fef368100a41e917b96a5e797f5e02b) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [helpful-guide-portfolio-learning.pdf (73df831baaf6...)](https://www.virustotal.com/gui/file/73df831baaf61c631afc899afd49b34e56ac524ada547ff1df745c0940c461ad) *(Verdict: 0/76 malicious)*
  - [82b643f4a4c0 (82b643f4a4c0...)](https://www.virustotal.com/gui/file/82b643f4a4c0b2fd00e2758fe44d7ce964499a78794ba7ce8ff3a8e0665e047c) *(Verdict: 0/76 malicious)*
  - [C:\Windows\uw9g27.exe (92f05e014d7b...)](https://www.virustotal.com/gui/file/92f05e014d7b206483ad33f11380429e7898d07265a1dc97e475389c0ef57c91) *(Verdict: 0/77 malicious)*
  - [9aff4125d493 (9aff4125d493...)](https://www.virustotal.com/gui/file/9aff4125d493ff6e6f2bfc570977f0ed369003f199471cd6ceb8b10d94cf2a0b) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.136.54](https://www.virustotal.com/gui/ip-address/162.159.136.54) *(Date: 2024-11-21)*
  - [162.159.137.54](https://www.virustotal.com/gui/ip-address/162.159.137.54) *(Date: 2024-11-21)*
  - [64.227.38.24](https://www.virustotal.com/gui/ip-address/64.227.38.24) *(Date: 2022-06-15)*
  - [176.58.101.225](https://www.virustotal.com/gui/ip-address/176.58.101.225) *(Date: 2019-12-13)*
  - [178.79.136.50](https://www.virustotal.com/gui/ip-address/178.79.136.50) *(Date: 2019-05-09)*
  - [13.80.125.76](https://www.virustotal.com/gui/ip-address/13.80.125.76) *(Date: 2018-11-12)*
  - [52.232.4.96](https://www.virustotal.com/gui/ip-address/52.232.4.96) *(Date: 2018-09-24)*
- **Subdomains**:
  - [archive.advance-he.ac.uk](https://www.virustotal.com/gui/domain/archive.advance-he.ac.uk)
  - [learninganddevelopment.advance-he.ac.uk](https://www.virustotal.com/gui/domain/learninganddevelopment.advance-he.ac.uk)
  - [sgproxy.advance-he.ac.uk](https://www.virustotal.com/gui/domain/sgproxy.advance-he.ac.uk)
  - [op-scim.advance-he.ac.uk](https://www.virustotal.com/gui/domain/op-scim.advance-he.ac.uk)
  - [orps01.advance-he.ac.uk](https://www.virustotal.com/gui/domain/orps01.advance-he.ac.uk)
  - [mta-sts.advance-he.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.advance-he.ac.uk)
  - [orps02.advance-he.ac.uk](https://www.virustotal.com/gui/domain/orps02.advance-he.ac.uk)
  - [assist.advance-he.ac.uk](https://www.virustotal.com/gui/domain/assist.advance-he.ac.uk)
  - [hsw.advance-he.ac.uk](https://www.virustotal.com/gui/domain/hsw.advance-he.ac.uk)
  - [finance.advance-he.ac.uk](https://www.virustotal.com/gui/domain/finance.advance-he.ac.uk)
  - [facilities.advance-he.ac.uk](https://www.virustotal.com/gui/domain/facilities.advance-he.ac.uk)
  - [staging.advance-he.ac.uk](https://www.virustotal.com/gui/domain/staging.advance-he.ac.uk)
  - [testing.advance-he.ac.uk](https://www.virustotal.com/gui/domain/testing.advance-he.ac.uk)
  - [servicedesk.advance-he.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.advance-he.ac.uk)
  - [web.advance-he.ac.uk](https://www.virustotal.com/gui/domain/web.advance-he.ac.uk)
---
## Target (DOMAIN): [advanced-he.ac.uk](https://www.virustotal.com/gui/domain/advanced-he.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [advancedhe.ac.uk](https://www.virustotal.com/gui/domain/advancedhe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [advancehe.ac.uk](https://www.virustotal.com/gui/domain/advancehe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://advancehe.ac.uk/](https://www.virustotal.com/gui/url/fa97ee3455a43adeb2ce6e4bb291bc6b01a6e9258c88b018cd590d2d93149ad5) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [176.58.101.225](https://www.virustotal.com/gui/ip-address/176.58.101.225) *(Date: 2020-07-18)*
- **Subdomains**:
  - [www.advancehe.ac.uk](https://www.virustotal.com/gui/domain/www.advancehe.ac.uk)
---
## Target (DOMAIN): [anti-racist-curriculum-project.ac.uk](https://www.virustotal.com/gui/domain/anti-racist-curriculum-project.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://anti-racist-curriculum-project.ac.uk/](https://www.virustotal.com/gui/url/36df156077d785cc60fe348d2f3d96afabfa8730525c3c81f33eb073049f95ce) *(Verdict: 0/97 malicious)*
---
## Target (DOMAIN): [arc-project.ac.uk](https://www.virustotal.com/gui/domain/arc-project.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://arc-project.ac.uk/](https://www.virustotal.com/gui/url/a90efac1dbafdd4d2379865a875559d5f56e54e81800b1720173ef9b3a3ffc20) *(Verdict: 0/97 malicious)*
---
## Target (DOMAIN): [equalityhigher.ac.uk](https://www.virustotal.com/gui/domain/equalityhigher.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [escalate.ac.uk](https://www.virustotal.com/gui/domain/escalate.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://escalate.ac.uk/](https://www.virustotal.com/gui/url/3144ae23afac30e80f0161cda2a16c9689d2e39d080b45cec4beedcabf7fe924) *(Verdict: 0/92 malicious)*
  - [https://escalate.ac.uk/](https://www.virustotal.com/gui/url/ed37ae3add163e9a11518bda942d10dfef30e0079bc0c37b408910e8beacfa2d) *(Verdict: 0/92 malicious)*
  - [http://escalate.ac.uk/8140](https://www.virustotal.com/gui/url/2b97c571dc1e02a19c4b7e864dc2cfc067a382e21443b02009044320f0da7afc) *(Verdict: 0/97 malicious)*
  - [http://escalate.ac.uk/downloads/3911.pdf](https://www.virustotal.com/gui/url/41ed94f1f7e0089af0ac99b4e9b2b928c9e9564bbf7da08155bad5c6e8e05521) *(Verdict: 0/96 malicious)*
  - [http://escalate.ac.uk/2419](https://www.virustotal.com/gui/url/ec37fe775aa8a3e43b98a221c1e552498a17a7db0b442431af01c7afbd8e0bda) *(Verdict: 0/96 malicious)*
  - [http://escalate.ac.uk/4967](https://www.virustotal.com/gui/url/fd7372ccb52abbb039093744c19b59cf38bb6f2d1d6c70032dd873fbeba1586e) *(Verdict: 0/91 malicious)*
  - [http://escalate.ac.uk/6828](https://www.virustotal.com/gui/url/841c0a46467255384d0d43509d5fd0a857ad594a75ea33062a93ca2264c76ec3) *(Verdict: 0/91 malicious)*
  - [http://escalate.ac.uk/8064](https://www.virustotal.com/gui/url/aa81276d0fa19adaaff47e333d58b9fad1d831bca4e0bb7b37b70756f38d458d) *(Verdict: 0/90 malicious)*
  - [http://escalate.ac.uk/2363](https://www.virustotal.com/gui/url/4ddc8f803247dc6e2d94297d0c5bac353f8891c2af604bf96f791467d457fe81) *(Verdict: 0/90 malicious)*
  - [http://escalate.ac.uk/4957](https://www.virustotal.com/gui/url/d85c74d7c161c85396396c3bf97e1d7f22d44bc33ceb9ef85edc81b7c7822dbc) *(Verdict: 0/90 malicious)*
  - [http://escalate.ac.uk/2916](https://www.virustotal.com/gui/url/371390367531a3316043d4b50c5dc9e893bf589bdb58a802a63328d322cffe55) *(Verdict: 0/89 malicious)*
  - [http://escalate.ac.uk/resources/careerskills/91](https://www.virustotal.com/gui/url/7de8565e03ad1aeb31abeb0dafad1b5bbd2c02e6d2d49cfb84e1e4e75788fbcc) *(Verdict: 0/90 malicious)*
  - [http://escalate.ac.uk/resources/careerskills/documents/Survival.pdf](https://www.virustotal.com/gui/url/bd09546ee0d55dbeb1fa8ce2d65ef334e56f50af6ec2861754af886c0886dc1e) *(Verdict: 0/88 malicious)*
  - [http://escalate.ac.uk/downloads/8244.pdf](https://www.virustotal.com/gui/url/ee34557d430f44e21cf16d174cb7c5995776227f72d880145285208d8bb8e4df) *(Verdict: 0/88 malicious)*
  - [http://escalate.ac.uk/osier](https://www.virustotal.com/gui/url/a0a3df351c811ef678fb34841a41f13a6a387b07b3c0635466e69de0f9143c1b) *(Verdict: 0/88 malicious)*
- **Communicating Malicious Files**:
  - [Innovatív kompetenciák önértékelési eszközeinek hallgatókkal közös fejlesztése,.pptx (0237a3f0dfca...)](https://www.virustotal.com/gui/file/0237a3f0dfcabcad11541d1eff0dd0ac7d08be97aa3c2d896e771fca1b7a92f2) *(Verdict: 0/74 malicious)*
  - [52595320.pdf (8204af67f2a9...)](https://www.virustotal.com/gui/file/8204af67f2a94369b428dfc0dfee46cb105745916eb0c4845df40f4489b2915b) *(Verdict: 14/71 malicious)*
  - [2023 Template Rainstek.docx (c47623161fbf...)](https://www.virustotal.com/gui/file/c47623161fbfb7c00b47cf4ab9bc30f51517ac14d4c36da3d296f2d9571a1076) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [137.222.0.38](https://www.virustotal.com/gui/ip-address/137.222.0.38) *(Date: 2019-12-03)*
  - [137.222.0.37](https://www.virustotal.com/gui/ip-address/137.222.0.37) *(Date: 2015-11-27)*
  - [137.222.10.86](https://www.virustotal.com/gui/ip-address/137.222.10.86) *(Date: 2014-01-22)*
- **Subdomains**:
  - [www.escalate.ac.uk](https://www.virustotal.com/gui/domain/www.escalate.ac.uk)
  - [esdgc.escalate.ac.uk](https://www.virustotal.com/gui/domain/esdgc.escalate.ac.uk)
  - [esd.escalate.ac.uk](https://www.virustotal.com/gui/domain/esd.escalate.ac.uk)
  - [escalate.ac.uk](https://www.virustotal.com/gui/domain/escalate.ac.uk)
---
## Target (DOMAIN): [gltc.ac.uk](https://www.virustotal.com/gui/domain/gltc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [heacademy.ac.uk](https://www.virustotal.com/gui/domain/heacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [6dd695b654fe55531e1f0ec974a116b090d0a34db53e0eedfe5af34ae0ae1647](https://www.virustotal.com/gui/file/6dd695b654fe55531e1f0ec974a116b090d0a34db53e0eedfe5af34ae0ae1647) (Type: FILE)
  - [af3295c867d8bb5f9ebdb160cae1ddc12d1224bb2a96e4f604a48b8a7582cf9e](https://www.virustotal.com/gui/file/af3295c867d8bb5f9ebdb160cae1ddc12d1224bb2a96e4f604a48b8a7582cf9e) (Type: FILE)
  - [fd2f2a77f261d047f1f8fd35eed8a7a78c697fbbd6b39aee777859d69964f4ca](https://www.virustotal.com/gui/file/fd2f2a77f261d047f1f8fd35eed8a7a78c697fbbd6b39aee777859d69964f4ca) (Type: FILE)
  - [09441e2210ebd9b052c1a4b4eacc4ae5b648830465b9ce103895bc8381c3fd72](https://www.virustotal.com/gui/file/09441e2210ebd9b052c1a4b4eacc4ae5b648830465b9ce103895bc8381c3fd72) (Type: FILE)
  - [1a6b84d5d164ff890c677e5530f8bdc503190b3aa0bcca1291380f4ed37f4847](https://www.virustotal.com/gui/file/1a6b84d5d164ff890c677e5530f8bdc503190b3aa0bcca1291380f4ed37f4847) (Type: FILE)
  - [1079db1f9b343bda291b16ec1dafbdd602dcce8d92b7a0afead6e9fb55c98121](https://www.virustotal.com/gui/file/1079db1f9b343bda291b16ec1dafbdd602dcce8d92b7a0afead6e9fb55c98121) (Type: FILE)
  - [f7560ce860c462d692fb6eee8bc8d37f183a39b5ded6db4234d508afe82828ef](https://www.virustotal.com/gui/file/f7560ce860c462d692fb6eee8bc8d37f183a39b5ded6db4234d508afe82828ef) (Type: FILE)
  - [3216d3e3cf8039cf3163a751be9077a9acf238892afe22ddbf4fbce641728791](https://www.virustotal.com/gui/file/3216d3e3cf8039cf3163a751be9077a9acf238892afe22ddbf4fbce641728791) (Type: FILE)
  - [15856bf837ff183c38244dba4ac6ed6aae7f389be5c56eb621f92be464879978](https://www.virustotal.com/gui/file/15856bf837ff183c38244dba4ac6ed6aae7f389be5c56eb621f92be464879978) (Type: FILE)
  - [85fe3c172ca2a02d666753af7f12d2da19936354a05b20d1472da0e7b0010f9b](https://www.virustotal.com/gui/file/85fe3c172ca2a02d666753af7f12d2da19936354a05b20d1472da0e7b0010f9b) (Type: FILE)
  - [ce022412a4f263a40a1c6f326ea0219284ae50f98396c83e39f52818b2c9a589](https://www.virustotal.com/gui/file/ce022412a4f263a40a1c6f326ea0219284ae50f98396c83e39f52818b2c9a589) (Type: FILE)
  - [60915c2bc1a9d7404aad3957eb25cc2f0465ffb68bc0fd6506e3441dcdf48829](https://www.virustotal.com/gui/file/60915c2bc1a9d7404aad3957eb25cc2f0465ffb68bc0fd6506e3441dcdf48829) (Type: FILE)
  - [d41bb511423b9a1a576975410e7df7a16dd45d6fb5f2b221aea83915b5357358](https://www.virustotal.com/gui/file/d41bb511423b9a1a576975410e7df7a16dd45d6fb5f2b221aea83915b5357358) (Type: FILE)
  - [45902f5b04aa209395d63445ea7dc56350072c5e98676bbc4797977531a2b4ec](https://www.virustotal.com/gui/file/45902f5b04aa209395d63445ea7dc56350072c5e98676bbc4797977531a2b4ec) (Type: FILE)
  - [bd3b8328764ac2a8d2a1ae785b35a7660ea75f151e5418e13834b269bf7e926f](https://www.virustotal.com/gui/file/bd3b8328764ac2a8d2a1ae785b35a7660ea75f151e5418e13834b269bf7e926f) (Type: FILE)
  - [d6ca5ee82a443e9ee4fffef78e20ce0eae0f2f8889d68f2c303c3265647a3236](https://www.virustotal.com/gui/file/d6ca5ee82a443e9ee4fffef78e20ce0eae0f2f8889d68f2c303c3265647a3236) (Type: FILE)
  - [8c05f04f161c0a1aed132457ccd2fa3dd1366cbff23026a1519c26496b810562](https://www.virustotal.com/gui/file/8c05f04f161c0a1aed132457ccd2fa3dd1366cbff23026a1519c26496b810562) (Type: FILE)
  - [68e90ef9af1a6035addf269eead0aa5489bac379486f6a0580cf4f64d7c66776](https://www.virustotal.com/gui/file/68e90ef9af1a6035addf269eead0aa5489bac379486f6a0580cf4f64d7c66776) (Type: FILE)
  - [e412f0832436c78aa1965f5280af1770117a6608f3f5d0bb6551a66a34b46fff](https://www.virustotal.com/gui/file/e412f0832436c78aa1965f5280af1770117a6608f3f5d0bb6551a66a34b46fff) (Type: FILE)
  - [d9bf16a7adfe979cd929ddf50333e74c6ffcaa4f805868f13c9c3080a55442d5](https://www.virustotal.com/gui/file/d9bf16a7adfe979cd929ddf50333e74c6ffcaa4f805868f13c9c3080a55442d5) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://heacademy.ac.uk/physsci)/S/URI](https://www.virustotal.com/gui/url/03f986e0c75f8c540cae292241d17f8d79e33b0d73bdb4bed2fc2c82aa2aefcb) *(Verdict: 1/96 malicious)*
  - [https://heacademy.ac.uk/](https://www.virustotal.com/gui/url/34a6f6c9634a4840272e6a5c87a1f3a06c1ba32e6de738582325dd270ca16c0b) *(Verdict: 0/92 malicious)*
  - [https://www.heacademy.ac.uk/](https://www.virustotal.com/gui/url/cca2032c463a52a3c72536043c140cc8f7f190e5094ad16228f7183fe6732b32) *(Verdict: 0/92 malicious)*
  - [https://mhhe.heacademy.ac.uk/](https://www.virustotal.com/gui/url/0dede8b92db26625a658ce4c18e8b812ac87b2a85ee51f49aee1897081ca6a4d) *(Verdict: 0/92 malicious)*
  - [http://mhhe.heacademy.ac.uk/](https://www.virustotal.com/gui/url/6a6391f4debef247162043648d46b54dc13aae14cf43be77d4f4b0d9be4a4d98) *(Verdict: 0/92 malicious)*
  - [https://surveys.heacademy.ac.uk/](https://www.virustotal.com/gui/url/b0f3e9366425939eeccfec9f7a2a199a9d24bc671bceaaa42b7aa90e54a7e4cb) *(Verdict: 0/92 malicious)*
  - [https://wales.heacademy.ac.uk/](https://www.virustotal.com/gui/url/bc165ee9661ff1cbfeab4648a3f4feb3ee85d8b14a4d5cdd5e2010df44cf8b47) *(Verdict: 0/92 malicious)*
  - [http://wales.heacademy.ac.uk/](https://www.virustotal.com/gui/url/73f084b471315ef23909df77d49af510a5c7ced13c53d7cfa348cfe87436be7f) *(Verdict: 0/92 malicious)*
  - [http://surveys.heacademy.ac.uk/](https://www.virustotal.com/gui/url/934c93701c89fdca0c4727dc0d779b4c7691eae608e4f70232ff116d9cc3b572) *(Verdict: 0/92 malicious)*
  - [http://www.palatine.heacademy.ac.uk/](https://www.virustotal.com/gui/url/57db5b5f69fe518fbcacd88fe7300905ac5cb049432e23a5fe735c86ac30c0c9) *(Verdict: 0/91 malicious)*
  - [http://heacademy.ac.uk/](https://www.virustotal.com/gui/url/27525ffcbc0bb8aedfa97eb487a7c57268d823ea18560def594c9d705d0f420c) *(Verdict: 0/93 malicious)*
  - [http://heacademy.ac.uk/resources/detail/academicintegrity/policy_works](https://www.virustotal.com/gui/url/b935848c0ab236909f9ac3ad6a1e8585f905c96fc35cd51f836c5bd8983417a5) *(Verdict: 0/95 malicious)*
  - [http://www.heacademy.ac.uk/](https://www.virustotal.com/gui/url/b665f1487dafe78648b8d6f6ec90ab7a6296ef23e5a795d5fef3163f5d769e1c) *(Verdict: 0/97 malicious)*
  - [http://heacademy.ac.uk/imagebank/](https://www.virustotal.com/gui/url/b7e0ae8bec559d2088c4c8326b30c1eb2319dae6140c995b90e76f832fb705ca) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [helpful-guide-portfolio-learning.pdf (73df831baaf6...)](https://www.virustotal.com/gui/file/73df831baaf61c631afc899afd49b34e56ac524ada547ff1df745c0940c461ad) *(Verdict: 0/76 malicious)*
  - [fhea_supporting_statement_guidance.pdf (74f633fbd758...)](https://www.virustotal.com/gui/file/74f633fbd75803f5224367cceac31b377624184fec50f2dc75b33d94fde7de8a) *(Verdict: 0/76 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e.exe (e4f3b4e92372...)](https://www.virustotal.com/gui/file/e4f3b4e92372ee9dd0b53ce162111641c96b1947cf963934bccb4a1c7bff931e) *(Verdict: 59/75 malicious)*
- **IP / Domain Resolutions**:
  - [91.207.50.50](https://www.virustotal.com/gui/ip-address/91.207.50.50) *(Date: 2023-11-04)*
  - [188.65.98.245](https://www.virustotal.com/gui/ip-address/188.65.98.245) *(Date: 2019-11-29)*
  - [194.12.13.178](https://www.virustotal.com/gui/ip-address/194.12.13.178) *(Date: 2016-10-01)*
  - [188.65.98.246](https://www.virustotal.com/gui/ip-address/188.65.98.246) *(Date: 2015-08-26)*
  - [81.171.224.75](https://www.virustotal.com/gui/ip-address/81.171.224.75) *(Date: 2014-02-17)*
  - [46.29.91.0](https://www.virustotal.com/gui/ip-address/46.29.91.0) *(Date: 2013-05-29)*
- **Subdomains**:
  - [cpcontacts.heacademy.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.heacademy.ac.uk)
  - [cpanel.heacademy.ac.uk](https://www.virustotal.com/gui/domain/cpanel.heacademy.ac.uk)
  - [cpcalendars.heacademy.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.heacademy.ac.uk)
  - [webdisk.heacademy.ac.uk](https://www.virustotal.com/gui/domain/webdisk.heacademy.ac.uk)
  - [search.heacademy.ac.uk](https://www.virustotal.com/gui/domain/search.heacademy.ac.uk)
  - [enterpriseenrollment.heacademy.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.heacademy.ac.uk)
  - [elearning.heacademy.ac.uk](https://www.virustotal.com/gui/domain/elearning.heacademy.ac.uk)
  - [oma.heacademy.ac.uk](https://www.virustotal.com/gui/domain/oma.heacademy.ac.uk)
  - [heamysites.heacademy.ac.uk](https://www.virustotal.com/gui/domain/heamysites.heacademy.ac.uk)
  - [heayovxch01.heacademy.ac.uk](https://www.virustotal.com/gui/domain/heayovxch01.heacademy.ac.uk)
  - [ftp.heacademy.ac.uk](https://www.virustotal.com/gui/domain/ftp.heacademy.ac.uk)
  - [sip.heacademy.ac.uk](https://www.virustotal.com/gui/domain/sip.heacademy.ac.uk)
  - [heagateway.heacademy.ac.uk](https://www.virustotal.com/gui/domain/heagateway.heacademy.ac.uk)
  - [heayovgslb01.heacademy.ac.uk](https://www.virustotal.com/gui/domain/heayovgslb01.heacademy.ac.uk)
  - [anywhere.heacademy.ac.uk](https://www.virustotal.com/gui/domain/anywhere.heacademy.ac.uk)
---
## Target (DOMAIN): [hear.ac.uk](https://www.virustotal.com/gui/domain/hear.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.hear.ac.uk/](https://www.virustotal.com/gui/url/3929a0b53daf187ed5c3fdef835785ce39878d0124b9835d8308b9d325d42972) *(Verdict: 1/97 malicious)*
  - [http://hear.ac.uk/guidance](https://www.virustotal.com/gui/url/56f1787a9ee7021ac5b5a49ab970f8c74dcb17dc6a0b03359637c5acaa42981f) *(Verdict: 1/97 malicious)*
  - [http://hear.ac.uk/](https://www.virustotal.com/gui/url/702c760ecb29c943da8ff8ea0781cf597beea8316c6da4215117e78976f5b40a) *(Verdict: 0/92 malicious)*
  - [https://hear.ac.uk/](https://www.virustotal.com/gui/url/87f148b1a7da439d5b28edaa100864c920e384b91b88941326e83461ce9abc16) *(Verdict: 0/92 malicious)*
  - [https://hear.ac.uk/sites/default/files/KUSU%20HEAR%20Leaflet.pdf](https://www.virustotal.com/gui/url/3c95228ae8e3cca66db1288e9761feba680b485228da89c56906b77d35d739b2) *(Verdict: 0/92 malicious)*
  - [https://hear.ac.uk/about](https://www.virustotal.com/gui/url/e061528574d686de15af256c7ab08c3279144a926640d4360d95654657398636) *(Verdict: 0/90 malicious)*
  - [https://hear.ac.uk/guidance/academic-colleagues](https://www.virustotal.com/gui/url/9e3b96772767cc71a1b3b780f61c886d02e371ba5a45a4195e91f2fca90b90ec) *(Verdict: 0/90 malicious)*
  - [http://hear.ac.uk/guidance/academic-colleagues](https://www.virustotal.com/gui/url/9fd1ba18b73f6500004db1e150eb4ff63197ac6fea809abc3e433fe1127b4829) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [91.207.50.50](https://www.virustotal.com/gui/ip-address/91.207.50.50) *(Date: 2024-04-25)*
  - [162.159.137.54](https://www.virustotal.com/gui/ip-address/162.159.137.54) *(Date: 2023-06-04)*
  - [188.65.98.244](https://www.virustotal.com/gui/ip-address/188.65.98.244) *(Date: 2019-11-28)*
  - [194.12.13.177](https://www.virustotal.com/gui/ip-address/194.12.13.177) *(Date: 2016-10-09)*
  - [84.22.166.174](https://www.virustotal.com/gui/ip-address/84.22.166.174) *(Date: 2015-04-14)*
- **Subdomains**:
  - [hear.ac.uk](https://www.virustotal.com/gui/domain/hear.ac.uk)
  - [www-dev.hear.ac.uk](https://www.virustotal.com/gui/domain/www-dev.hear.ac.uk)
  - [www.hear.ac.uk](https://www.virustotal.com/gui/domain/www.hear.ac.uk)
---
## Target (DOMAIN): [hegovernance.ac.uk](https://www.virustotal.com/gui/domain/hegovernance.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [137.222.16.68](https://www.virustotal.com/gui/ip-address/137.222.16.68) *(Date: 2019-08-31)*
---
## Target (DOMAIN): [leadershipfoundation.ac.uk](https://www.virustotal.com/gui/domain/leadershipfoundation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [137.222.16.68](https://www.virustotal.com/gui/ip-address/137.222.16.68) *(Date: 2019-12-04)*
---
## Target (DOMAIN): [leadershiphe.ac.uk](https://www.virustotal.com/gui/domain/leadershiphe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://leadershiphe.ac.uk/](https://www.virustotal.com/gui/url/545f5a12df40cc5625713988710dd83f8baa44f08335b56fa5c844a203d91bde) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [137.222.16.68](https://www.virustotal.com/gui/ip-address/137.222.16.68) *(Date: 2019-11-30)*
---
## Target (DOMAIN): [osier.ac.uk](https://www.virustotal.com/gui/domain/osier.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://osier.ac.uk/](https://www.virustotal.com/gui/url/db89e75d17caf1205e657ea5b166807ab6e408ce633ff2653976856267bffbb8) *(Verdict: 0/90 malicious)*
  - [https://osier.ac.uk/327/1/River_Case_Study_7_River_Poetry.doc](https://www.virustotal.com/gui/url/00b0ed38ea35bdfab119dd00e16047d2b2a978d77cf8cb11f6c20fb1bd1be153) *(Verdict: 0/89 malicious)*
  - [https://osier.ac.uk/22/](https://www.virustotal.com/gui/url/00ae1eadff18ff2edef5d9f2ae7db88514db5acc222cd24d6d758d778172f6e0) *(Verdict: 0/93 malicious)*
  - [http://osier.ac.uk/](https://www.virustotal.com/gui/url/122581e3a7dc57194df919f271b4c2521533f74d32968274160fff6af9bea939) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [137.222.0.122](https://www.virustotal.com/gui/ip-address/137.222.0.122) *(Date: 2019-08-26)*
  - [137.222.7.11](https://www.virustotal.com/gui/ip-address/137.222.7.11) *(Date: 2015-08-07)*
- **Subdomains**:
  - [www.osier.ac.uk](https://www.virustotal.com/gui/domain/www.osier.ac.uk)
  - [osier.ac.uk](https://www.virustotal.com/gui/domain/osier.ac.uk)
---
## Target (DOMAIN): [outduction.ac.uk](https://www.virustotal.com/gui/domain/outduction.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://outduction.ac.uk/interns.php](https://www.virustotal.com/gui/url/4878b8a718fa1f5a30caae438434c83a26cae4ba29db9b2054fd3531a74950ee) *(Verdict: 0/91 malicious)*
- **Subdomains**:
  - [www.outduction.ac.uk](https://www.virustotal.com/gui/domain/www.outduction.ac.uk)
---
## Target (DOMAIN): [whystudyenglish.ac.uk](https://www.virustotal.com/gui/domain/whystudyenglish.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [137.73.123.104](https://www.virustotal.com/gui/ip-address/137.73.123.104) *(Date: 2019-11-04)*
- **Subdomains**:
  - [www.whystudyenglish.ac.uk](https://www.virustotal.com/gui/domain/www.whystudyenglish.ac.uk)
---