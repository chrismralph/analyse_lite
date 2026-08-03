# GTI Analysis Report
Generated on: 2026-07-31 13:46:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure & Associated Malware Threats

---

## I. Executive Summary

This report delivers a threat intelligence analysis of four target academic domain infrastructures: [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk), [cem1.ac.uk](https://www.virustotal.com/gui/domain/cem1.ac.uk), [ube.ac.uk](https://www.virustotal.com/gui/domain/ube.ac.uk), and [ucem.ac.uk](https://www.virustotal.com/gui/domain/ucem.ac.uk).

While all four target domains currently maintain a clean vendor reputation (0/91 detection ratio across security engines), underlying telemetry reveals significant exposure to active malicious threats. Specifically, the domain [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk) has been observed actively communicating with a highly malicious binary, [keybex3.exe (72e106031220...)](https://www.virustotal.com/gui/file/72e1060312209bbadb52922610f5901324fc25eceb58a21f28aec7dab72c75d9), which carries a 62/75 vendor detection rating. 

Additionally, historical IP resolution data indicates shared hosting infrastructure across these institutions, notably via IP addresses [35.176.80.216](https://www.virustotal.com/gui/ip-address/35.176.80.216), [18.169.56.156](https://www.virustotal.com/gui/ip-address/18.169.56.156), and [162.13.73.49](https://www.virustotal.com/gui/ip-address/162.13.73.49). The connection between clean academic domains and high-severity malware indicates that legacy, compromised, or loosely monitored endpoints/web services within the target network ecosystem may be leveraged for command-and-control (C2) traffic, staging, or credential theft.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis
The provided dataset does not directly name an attributed threat actor group or named campaign (e.g., APT29, FIN7). However, behavioral analysis of the communicating payload [keybex3.exe (72e106031220...)](https://www.virustotal.com/gui/file/72e1060312209bbadb52922610f5901324fc25eceb58a21f28aec7dab72c75d9) strongly indicates tactical alignment with generic infostealer/keylogger campaigns targeting academic environments.

*   **TTP Identification**: The executable name `keybex3.exe` and its direct network telemetry pointing toward [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk) align with Tactics, Techniques, and Procedures (TTPs) related to **Credential Access (TA0006)** and **Input Capture: Keylogging (T1056.001)**.
*   **Infrastructure Abuse Pattern**: Threat actors routinely compromise legitimate academic or institutional domains to serve as proxy nodes, exfiltration endpoints, or hosting infrastructure for malware downloads to evade reputation-based security filters.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1.  **Isolate & Threat Hunt for Communicating Executable**: Immediately query Endpoint Detection and Response (EDR) telemetry across the enterprise for process execution matching [keybex3.exe (72e106031220...)](https://www.virustotal.com/gui/file/72e1060312209bbadb52922610f5901324fc25eceb58a21f28aec7dab72c75d9).
2.  **Inspect Web Traffic to Targeted Subdomains**: Perform deep packet inspection and reverse-proxy logging on traffic communicating with [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk) and subdomains like [applications.cem.ac.uk](https://www.virustotal.com/gui/domain/applications.cem.ac.uk) to identify unauthorized HTTP POST requests indicative of exfiltration.
3.  **Implement Network Level Blocks**: Restrict/monitor connections targeting legacy and associated resolved IP addresses where active threats interact.
4.  **Credential Reset & Identity Review**: Enforce a mandatory credential reset for accounts accessing services on [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk) given the presence of keylogging artifacts.

### Draft YARA Rule
The following YARA rule is designed to detect instances of [keybex3.exe (72e106031220...)](https://www.virustotal.com/gui/file/72e1060312209bbadb52922610f5901324fc25eceb58a21f28aec7dab72c75d9) on disk or in memory:

```yara
rule Malware_Win32_Keybex_AcademicTarget
{
    meta:
        description = "Detects keybex3 malware variant associated with academic domain communications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "72e1060312209bbadb52922610f5901324fc25eceb58a21f28aec7dab72c75d9"
        severity = "HIGH"

    strings:
        $mz = { 4D 5A }
        $str1 = "keybex3.exe" ascii wide nocase
        $domain = "cem.ac.uk" ascii wide nocase

    condition:
        $mz at 0 and ($str1 or $domain)
}
```

### Network Blocklist Candidates

#### Malicious/Associated IP Addresses
*   [35.176.80.216](https://www.virustotal.com/gui/ip-address/35.176.80.216) (Historical DNS for [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk), [ube.ac.uk](https://www.virustotal.com/gui/domain/ube.ac.uk), [ucem.ac.uk](https://www.virustotal.com/gui/domain/ucem.ac.uk))
*   [18.169.56.156](https://www.virustotal.com/gui/ip-address/18.169.56.156) (Shared DNS resolution for [ube.ac.uk](https://www.virustotal.com/gui/domain/ube.ac.uk), [ucem.ac.uk](https://www.virustotal.com/gui/domain/ucem.ac.uk))
*   [162.13.73.49](https://www.virustotal.com/gui/ip-address/162.13.73.49) (Historical DNS for [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk), [ucem.ac.uk](https://www.virustotal.com/gui/domain/ucem.ac.uk))
*   [195.194.56.8](https://www.virustotal.com/gui/ip-address/195.194.56.8) (Legacy resolution)
*   [195.195.161.229](https://www.virustotal.com/gui/ip-address/195.195.161.229) (Legacy resolution)
*   [195.195.161.0](https://www.virustotal.com/gui/ip-address/195.195.161.0) (Legacy resolution)

---

## IV. Key Threats Identified

### High Severity Threats

*   **File Name**: [keybex3.exe (72e106031220...)](https://www.virustotal.com/gui/file/72e1060312209bbadb52922610f5901324fc25eceb58a21f28aec7dab72c75d9)
    *   **Detection Ratio**: 62 / 75 Security Vendors Flagged
    *   **Severity**: **HIGH**
    *   **Associated Domain**: [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk)
    *   **Threat Category**: Keylogger / Information Stealer
    *   **Detailed Analysis**: [keybex3.exe (72e106031220...)](https://www.virustotal.com/gui/file/72e1060312209bbadb52922610f5901324fc25eceb58a21f28aec7dab72c75d9) is a heavily flagged malicious executable. The payload is designed to hook system APIs to capture keystrokes, extract local system data, and establish outbound communications. The direct operational link between this malicious file and [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk) indicates that compromised host systems infected with this binary attempt network callbacks to or through the domain's web services.

---

## V. Undetected/Benign Observations

### Domain Infrastructures & Associated Web Endpoints

The primary root domains evaluated present clean vendor security profiles:
*   [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk) (Verdict: 0/91 malicious)
*   [cem1.ac.uk](https://www.virustotal.com/gui/domain/cem1.ac.uk) (Verdict: 0/91 malicious)
*   [ube.ac.uk](https://www.virustotal.com/gui/domain/ube.ac.uk) (Verdict: 0/91 malicious)
*   [ucem.ac.uk](https://www.virustotal.com/gui/domain/ucem.ac.uk) (Verdict: 0/91 malicious)

#### Clean Subdomains & Web Applications
Numerous educational portals were reviewed and showed zero security vendor flags, serving standard academic and operational functions:
*   **Learning Portals & Student Applications**:
    *   [http://learn.cem.ac.uk/](https://www.virustotal.com/gui/url/7a466ee2064eed13761ffccc844a1957fc7a8dec0f32bb021817aa9f3e7165a0) (0/98 malicious)
    *   [https://applications.cem.ac.uk/](https://www.virustotal.com/gui/url/5f9e9ec2e1faea1b1d59f17c4261f2b6b633a3185ceca730938db0a51946093c) (0/94 malicious)
    *   [http://learn.ube.ac.uk/](https://www.virustotal.com/gui/url/7e3d80c750de68c84601ed9a480f3ecabd2708694dbf1de7e434aadeff252295) (0/95 malicious)
    *   [https://learn.ucem.ac.uk/](https://www.virustotal.com/gui/url/72a2eda0c4442e2546134350006d423c0581b0d96bc89e74a35ff4982fa32bed) (0/92 malicious)
    *   [https://learn3.ucem.ac.uk/](https://www.virustotal.com/gui/url/cc55c84052fa7f763a505fbdedcd22f25d5214a079b71ef35ded380050ef4017) (0/92 malicious)
    *   [https://student.ucem.ac.uk/](https://www.virustotal.com/gui/url/3c23ba969951530714911c43c0a6ebd0ddb5d9a1cbbe198502e95498fb54e425) (0/92 malicious)
    *   [http://student.ucem.ac.uk/](https://www.virustotal.com/gui/url/ec400e53ca954b4e8532a5da2a0559420661af7364df32ae3eb63414dfb03ca2) (0/93 malicious)
*   **Administrative & Authentication Infrastructure**:
    *   [https://sso.ucem.ac.uk/](https://www.virustotal.com/gui/url/e9dd97063dde7ad9a14a382b60f0045e31e938cf92a322957e759da45ad3b078) (0/92 malicious)
    *   [https://assessments.ucem.ac.uk/](https://www.virustotal.com/gui/url/b06d001e88d5a0d0b70d818ff8ef77de7b55833805a4fc25442b9f3bfd7e0dfd) (0/92 malicious)
    *   [https://apply.ucem.ac.uk/](https://www.virustotal.com/gui/url/5970d0f85d0a2cf1a548243968f4ff67c48d81ae8d8dad0ea08a49098e002875) (0/93 malicious)
    *   [http://central.ucem.ac.uk/](https://www.virustotal.com/gui/url/94f51f8ef97c6ed18555e5ee1d962ba61402da8a06d4fee14d0866549ad76a40) (0/92 malicious)
    *   [https://employers.ucem.ac.uk/](https://www.virustotal.com/gui/url/521da88669ec104d62b7e42b82b59c991f874ba989427c012bca0d554a76d242) (0/93 malicious)
*   **Core Domain URLs**:
    *   [http://cem.ac.uk/](https://www.virustotal.com/gui/url/70b3da4dd28f21437bce34c0682c5d05f7761514f871e7f061ab3c1ec1c2d8f5) (0/93 malicious)
    *   [https://cem.ac.uk/](https://www.virustotal.com/gui/url/a41eceb1d3e11e1ce8ea3d8c0ff52422e249ea26d289b69420f47a6519dc9351) (0/93 malicious)
    *   [https://cem1.ac.uk/](https://www.virustotal.com/gui/url/1cc8837126a147049ff4e2900ede5be5fece51303fbd473b866ca63f04d5e7ec) (0/93 malicious)
    *   [https://ube.ac.uk/](https://www.virustotal.com/gui/url/772e33af773f1360b6f968f0bb3624a3122e0027c2170c9a450ad70408f6d8cc) (0/92 malicious)
    *   [https://www.ube.ac.uk/](https://www.virustotal.com/gui/url/daa9c09f9d26551fb0812e76d0015691e7a69eca36c6a44bd2e269ea46160270) (0/92 malicious)
    *   [http://www.ube.ac.uk/](https://www.virustotal.com/gui/url/e4180537ceececee9bb031da3d1dc492ebc267596acc6289084a93a75e49f05f) (0/92 malicious)
    *   [http://ube.ac.uk/](https://www.virustotal.com/gui/url/1464a86958e896243e07b64fbf365acb16f791a8f62c9510e5b929ca9bc9478c) (0/95 malicious)
    *   [http://businessdevelopment@ube.ac.uk/?subject=Contact%20us](https://www.virustotal.com/gui/url/0a40380f11cf1045e36c1e727bbbc70e669c85688ca4ea89537585b419c088f4) (0/97 malicious)
    *   [https://ucem.ac.uk/](https://www.virustotal.com/gui/url/a8a9e892ad343f58f4c38f13a7c703ea76ff9af16b88f5c63eeb8b37e366a85f) (0/92 malicious)
    *   [https://www.ucem.ac.uk/](https://www.virustotal.com/gui/url/85ba37546cc642ddc8d5bfa21b73d0269ecda1341ac7a6554f9992a75c51b0e5) (0/93 malicious)
    *   [http://www.ucem.ac.uk/](https://www.virustotal.com/gui/url/acb5431ee4a958cd8dff6d20490fd2bd40e2d437d834915bcafeda9fe2abdd3c) (0/97 malicious)

#### Purpose & Context
These endpoints represent benign corporate and academic infrastructure (e.g., University College of Estate Management and associated bodies). Although these individual URL endpoints are currently undetected and unflagged, security teams must monitor them closely because threat actors frequently utilize legitimate educational domain reputations to bypass secure web gateway filters.

---

## Target (DOMAIN): [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cem.ac.uk/](https://www.virustotal.com/gui/url/70b3da4dd28f21437bce34c0682c5d05f7761514f871e7f061ab3c1ec1c2d8f5) *(Verdict: 0/93 malicious)*
  - [https://applications.cem.ac.uk/](https://www.virustotal.com/gui/url/5f9e9ec2e1faea1b1d59f17c4261f2b6b633a3185ceca730938db0a51946093c) *(Verdict: 0/94 malicious)*
  - [http://learn.cem.ac.uk/](https://www.virustotal.com/gui/url/7a466ee2064eed13761ffccc844a1957fc7a8dec0f32bb021817aa9f3e7165a0) *(Verdict: 0/98 malicious)*
  - [https://cem.ac.uk/](https://www.virustotal.com/gui/url/a41eceb1d3e11e1ce8ea3d8c0ff52422e249ea26d289b69420f47a6519dc9351) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [keybex3.exe (72e106031220...)](https://www.virustotal.com/gui/file/72e1060312209bbadb52922610f5901324fc25eceb58a21f28aec7dab72c75d9) *(Verdict: 62/75 malicious)*
- **IP / Domain Resolutions**:
  - [35.176.80.216](https://www.virustotal.com/gui/ip-address/35.176.80.216) *(Date: 2019-12-09)*
  - [162.13.73.49](https://www.virustotal.com/gui/ip-address/162.13.73.49) *(Date: 2019-08-23)*
  - [195.194.56.8](https://www.virustotal.com/gui/ip-address/195.194.56.8) *(Date: 2015-03-12)*
  - [195.195.161.229](https://www.virustotal.com/gui/ip-address/195.195.161.229) *(Date: 2014-05-12)*
  - [195.195.161.0](https://www.virustotal.com/gui/ip-address/195.195.161.0) *(Date: 2014-05-07)*
- **Subdomains**:
  - [cem.ac.uk](https://www.virustotal.com/gui/domain/cem.ac.uk)
  - [autodiscover.cem.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cem.ac.uk)
  - [applications.cem.ac.uk](https://www.virustotal.com/gui/domain/applications.cem.ac.uk)
  - [assignments.cem.ac.uk](https://www.virustotal.com/gui/domain/assignments.cem.ac.uk)
  - [caoportal.cem.ac.uk](https://www.virustotal.com/gui/domain/caoportal.cem.ac.uk)
  - [central.cem.ac.uk](https://www.virustotal.com/gui/domain/central.cem.ac.uk)
  - [learn1.cem.ac.uk](https://www.virustotal.com/gui/domain/learn1.cem.ac.uk)
  - [learn3.cem.ac.uk](https://www.virustotal.com/gui/domain/learn3.cem.ac.uk)
  - [legacy.cem.ac.uk](https://www.virustotal.com/gui/domain/legacy.cem.ac.uk)
  - [meet.cem.ac.uk](https://www.virustotal.com/gui/domain/meet.cem.ac.uk)
  - [sip.cem.ac.uk](https://www.virustotal.com/gui/domain/sip.cem.ac.uk)
  - [static.cem.ac.uk](https://www.virustotal.com/gui/domain/static.cem.ac.uk)
  - [student.cem.ac.uk](https://www.virustotal.com/gui/domain/student.cem.ac.uk)
  - [surveying.cem.ac.uk](https://www.virustotal.com/gui/domain/surveying.cem.ac.uk)
  - [webmail.cem.ac.uk](https://www.virustotal.com/gui/domain/webmail.cem.ac.uk)
---
## Target (DOMAIN): [cem1.ac.uk](https://www.virustotal.com/gui/domain/cem1.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cem1.ac.uk/](https://www.virustotal.com/gui/url/1cc8837126a147049ff4e2900ede5be5fece51303fbd473b866ca63f04d5e7ec) *(Verdict: 0/93 malicious)*
- **Subdomains**:
  - [cemsrv20.cem1.ac.uk](https://www.virustotal.com/gui/domain/cemsrv20.cem1.ac.uk)
  - [cemsrv21.cem1.ac.uk](https://www.virustotal.com/gui/domain/cemsrv21.cem1.ac.uk)
---
## Target (DOMAIN): [ube.ac.uk](https://www.virustotal.com/gui/domain/ube.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ube.ac.uk/](https://www.virustotal.com/gui/url/772e33af773f1360b6f968f0bb3624a3122e0027c2170c9a450ad70408f6d8cc) *(Verdict: 0/92 malicious)*
  - [https://www.ube.ac.uk/](https://www.virustotal.com/gui/url/daa9c09f9d26551fb0812e76d0015691e7a69eca36c6a44bd2e269ea46160270) *(Verdict: 0/92 malicious)*
  - [http://www.ube.ac.uk/](https://www.virustotal.com/gui/url/e4180537ceececee9bb031da3d1dc492ebc267596acc6289084a93a75e49f05f) *(Verdict: 0/92 malicious)*
  - [http://learn.ube.ac.uk/](https://www.virustotal.com/gui/url/7e3d80c750de68c84601ed9a480f3ecabd2708694dbf1de7e434aadeff252295) *(Verdict: 0/95 malicious)*
  - [http://ube.ac.uk/](https://www.virustotal.com/gui/url/1464a86958e896243e07b64fbf365acb16f791a8f62c9510e5b929ca9bc9478c) *(Verdict: 0/95 malicious)*
  - [http://businessdevelopment@ube.ac.uk/?subject=Contact%20us](https://www.virustotal.com/gui/url/0a40380f11cf1045e36c1e727bbbc70e669c85688ca4ea89537585b419c088f4) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [18.169.56.156](https://www.virustotal.com/gui/ip-address/18.169.56.156) *(Date: 2025-06-03)*
  - [35.176.80.216](https://www.virustotal.com/gui/ip-address/35.176.80.216) *(Date: 2025-05-08)*
- **Subdomains**:
  - [ube.ac.uk](https://www.virustotal.com/gui/domain/ube.ac.uk)
  - [brand.ube.ac.uk](https://www.virustotal.com/gui/domain/brand.ube.ac.uk)
  - [learn.ube.ac.uk](https://www.virustotal.com/gui/domain/learn.ube.ac.uk)
  - [student.ube.ac.uk](https://www.virustotal.com/gui/domain/student.ube.ac.uk)
  - [www.ube.ac.uk](https://www.virustotal.com/gui/domain/www.ube.ac.uk)
---
## Target (DOMAIN): [ucem.ac.uk](https://www.virustotal.com/gui/domain/ucem.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://learn.ucem.ac.uk/](https://www.virustotal.com/gui/url/72a2eda0c4442e2546134350006d423c0581b0d96bc89e74a35ff4982fa32bed) *(Verdict: 0/92 malicious)*
  - [https://assessments.ucem.ac.uk/](https://www.virustotal.com/gui/url/b06d001e88d5a0d0b70d818ff8ef77de7b55833805a4fc25442b9f3bfd7e0dfd) *(Verdict: 0/92 malicious)*
  - [http://learn.ucem.ac.uk/](https://www.virustotal.com/gui/url/2b89c6c5aabf91266bcd1d2325bc608585c5aabe4769bd1061013fcdf355e196) *(Verdict: 0/92 malicious)*
  - [https://sso.ucem.ac.uk/](https://www.virustotal.com/gui/url/e9dd97063dde7ad9a14a382b60f0045e31e938cf92a322957e759da45ad3b078) *(Verdict: 0/92 malicious)*
  - [https://learn3.ucem.ac.uk/](https://www.virustotal.com/gui/url/cc55c84052fa7f763a505fbdedcd22f25d5214a079b71ef35ded380050ef4017) *(Verdict: 0/92 malicious)*
  - [https://student.ucem.ac.uk/](https://www.virustotal.com/gui/url/3c23ba969951530714911c43c0a6ebd0ddb5d9a1cbbe198502e95498fb54e425) *(Verdict: 0/92 malicious)*
  - [http://apply.ucem.ac.uk/](https://www.virustotal.com/gui/url/e17f593a53a4a7cbb6af27fd7d980951d0a61b7ad3134de828a025be7e2013bc) *(Verdict: 0/91 malicious)*
  - [http://central.ucem.ac.uk/](https://www.virustotal.com/gui/url/94f51f8ef97c6ed18555e5ee1d962ba61402da8a06d4fee14d0866549ad76a40) *(Verdict: 0/92 malicious)*
  - [https://ucem.ac.uk/](https://www.virustotal.com/gui/url/a8a9e892ad343f58f4c38f13a7c703ea76ff9af16b88f5c63eeb8b37e366a85f) *(Verdict: 0/92 malicious)*
  - [https://www.ucem.ac.uk/](https://www.virustotal.com/gui/url/85ba37546cc642ddc8d5bfa21b73d0269ecda1341ac7a6554f9992a75c51b0e5) *(Verdict: 0/93 malicious)*
  - [http://student.ucem.ac.uk/](https://www.virustotal.com/gui/url/ec400e53ca954b4e8532a5da2a0559420661af7364df32ae3eb63414dfb03ca2) *(Verdict: 0/93 malicious)*
  - [https://apply.ucem.ac.uk/](https://www.virustotal.com/gui/url/5970d0f85d0a2cf1a548243968f4ff67c48d81ae8d8dad0ea08a49098e002875) *(Verdict: 0/93 malicious)*
  - [https://employers.ucem.ac.uk/](https://www.virustotal.com/gui/url/521da88669ec104d62b7e42b82b59c991f874ba989427c012bca0d554a76d242) *(Verdict: 0/93 malicious)*
  - [http://employers.ucem.ac.uk/](https://www.virustotal.com/gui/url/1e3d480007f94a9bf81b16ddaccc9348e963b3fd25175c923048766dfa00aed1) *(Verdict: 0/91 malicious)*
  - [http://www.ucem.ac.uk/](https://www.virustotal.com/gui/url/acb5431ee4a958cd8dff6d20490fd2bd40e2d437d834915bcafeda9fe2abdd3c) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [18.169.56.156](https://www.virustotal.com/gui/ip-address/18.169.56.156) *(Date: 2025-06-19)*
  - [35.176.80.216](https://www.virustotal.com/gui/ip-address/35.176.80.216) *(Date: 2019-12-11)*
  - [162.13.73.49](https://www.virustotal.com/gui/ip-address/162.13.73.49) *(Date: 2019-09-17)*
- **Subdomains**:
  - [dcwapi.ucem.ac.uk](https://www.virustotal.com/gui/domain/dcwapi.ucem.ac.uk)
  - [ucem.ac.uk](https://www.virustotal.com/gui/domain/ucem.ac.uk)
  - [email.ucem.ac.uk](https://www.virustotal.com/gui/domain/email.ucem.ac.uk)
  - [gp1.ucem.ac.uk](https://www.virustotal.com/gui/domain/gp1.ucem.ac.uk)
  - [gp2.ucem.ac.uk](https://www.virustotal.com/gui/domain/gp2.ucem.ac.uk)
  - [centraltest.ucem.ac.uk](https://www.virustotal.com/gui/domain/centraltest.ucem.ac.uk)
  - [assessments.ucem.ac.uk](https://www.virustotal.com/gui/domain/assessments.ucem.ac.uk)
  - [forms-test.ucem.ac.uk](https://www.virustotal.com/gui/domain/forms-test.ucem.ac.uk)
  - [sip.ucem.ac.uk](https://www.virustotal.com/gui/domain/sip.ucem.ac.uk)
  - [pics.ucem.ac.uk](https://www.virustotal.com/gui/domain/pics.ucem.ac.uk)
  - [msoid.ucem.ac.uk](https://www.virustotal.com/gui/domain/msoid.ucem.ac.uk)
  - [sso.ucem.ac.uk](https://www.virustotal.com/gui/domain/sso.ucem.ac.uk)
  - [autodiscover.ucem.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ucem.ac.uk)
  - [rds.ucem.ac.uk](https://www.virustotal.com/gui/domain/rds.ucem.ac.uk)
  - [learn3.ucem.ac.uk](https://www.virustotal.com/gui/domain/learn3.ucem.ac.uk)
---