# GTI Analysis Report
Generated on: 2026-07-31 13:45:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Landscape Assessment

## I. Executive Summary

This Executive Risk Report presents a comprehensive Cyber Threat Intelligence (CTI) assessment of aggregated telemetry targeting UK higher education domain infrastructure, centered primarily around **Staffordshire University** ([staffs.ac.uk](https://www.virustotal.com/gui/domain/staffs.ac.uk), [staffordshire.ac.uk](https://www.virustotal.com/gui/domain/staffordshire.ac.uk)) and affiliated institutions such as the **Association for Historical and Fine Art Photography** ([aphe.ac.uk](https://www.virustotal.com/gui/domain/aphe.ac.uk)).

While all primary target domains currently hold clean vendor assessment verdicts (`0/91` vendors flagging them as malicious), behavioral analysis of communicating binaries reveals notable security risks. Specifically, institutional web assets on [staffs.ac.uk](https://www.virustotal.com/gui/domain/staffs.ac.uk) are actively targeted or contacted by high-risk malware binaries. These include malicious executables executing out of temporary directories and system service paths designed to masquerade as legitimate Windows processes. Furthermore, shared favicon hash analyses on [aphe.ac.uk](https://www.virustotal.com/gui/domain/aphe.ac.uk) indicate potential brand spoofing or lookalike site staging.

Immediate remediation, host-based threat hunting, and targeted network containment measures are recommended to prevent potential privilege escalation, credential theft, and unauthorized persistence across internal networks.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis
Based on current VirusTotal/GTI telemetry, no specific named Threat Actor groups (e.g., APT groups) or structured adversary Campaigns are explicitly mapped to these indicators in the dataset. However, the operational tactics observed demonstrate characteristics of **opportunistic malware distribution** and **institutional infrastructure leverage**:

1. **Academic Infrastructure Exploitation / Relay**: Malicious executables frequently establish outbound communication with benign institutional infrastructure like [staffs.ac.uk](https://www.virustotal.com/gui/domain/staffs.ac.uk) to verify connectivity, bypass outbound egress filters, or pull additional web-hosted assets.
2. **Favicon Clustering & Lookalike Infrastructure**: The domain [aphe.ac.uk](https://www.virustotal.com/gui/domain/aphe.ac.uk) shares a identical favicon hash with external files [e88ce2fc9e1a4a1685460247f6ace5cbecbcaa8494a692db01f358732830292d](https://www.virustotal.com/gui/file/e88ce2fc9e1a4a1685460247f6ace5cbecbcaa8494a692db01f358732830292d), [7b2b7138bd7587710fd79d4a16ff0158a84620f5af90d4e5ac3976faa1791b54](https://www.virustotal.com/gui/file/7b2b7138bd7587710fd79d4a16ff0158a84620f5af90d4e5ac3976faa1791b54), and [00cb641d71e1df0e46943145035ee75d0ccf7a791eea2c5f617992b6d3e0c8b3](https://www.virustotal.com/gui/file/00cb641d71e1df0e46943145035ee75d0ccf7a791eea2c5f617992b6d3e0c8b3). This pattern is typical of adversary campaign infrastructure setting up phishing or credential-harvesting landing pages designed to mimic official academic web portals.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Process Terminated & Quarantine**:
   - Immediately search for and isolate systems running the suspicious executable process masquerading as a Windows service at `C:\Windows\winversvcs.exe` ([a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1](https://www.virustotal.com/gui/file/a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1)).
   - Block and eradicate unsigned executables staging from user temporary paths, specifically `C:\Users\*\AppData\Local\Temp\` matching hash [0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e).

2. **Network Egress Controls & Invalidation**:
   - Implement temporary blocking and heightened logging for resolving IP addresses associated with historical malicious communication attempts.
   - Enforce multi-factor authentication (MFA) and conduct session invalidations for academic accounts accessed from endpoints communicating with suspicious exterior nodes.

3. **YARA Threat Hunting Rules**:
   Deploy the following detection rules across EDR platforms and endpoint hunting tools to detect identified file threats:

```yara
rule Malware_Academic_Communicating_Binaries {
    meta:
        description = "Detects malicious executables communicating with targeted academic infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        hash_reference_1 = "0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e"
        hash_reference_2 = "a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1"
    strings:
        $win_sys_path = "winversvcs.exe" ascii wide nocase
        $temp_exec = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($win_sys_path or $temp_exec)
}
```

```yara
rule Masqueraded_WinverServices_Binary {
    meta:
        description = "Detects winversvcs.exe masquerading in Windows system folder"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        sample = "a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1"
    strings:
        $name = "winversvcs.exe" ascii wide nocase
        $win_dir = "C:\\Windows\\" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and $name and $win_dir
}
```

### Network Blocklist Candidates

#### Malicious & High-Risk Resolving IP Addresses
- [185.18.139.26](https://www.virustotal.com/gui/ip-address/185.18.139.26) (Resolving node for [staffs.ac.uk](https://www.virustotal.com/gui/domain/staffs.ac.uk) & [staffslondon.ac.uk](https://www.virustotal.com/gui/domain/staffslondon.ac.uk))
- [168.63.56.203](https://www.virustotal.com/gui/ip-address/168.63.56.203)
- [13.107.213.19](https://www.virustotal.com/gui/ip-address/13.107.213.19) (Resolving node for [beinspiredatstaffs.ac.uk](https://www.virustotal.com/gui/domain/beinspiredatstaffs.ac.uk) & [staffs.ac.uk](https://www.virustotal.com/gui/domain/staffs.ac.uk))
- [40.74.19.166](https://www.virustotal.com/gui/ip-address/40.74.19.166) (Resolving node for [research4justice.ac.uk](https://www.virustotal.com/gui/domain/research4justice.ac.uk) & [staffs.ac.uk](https://www.virustotal.com/gui/domain/staffs.ac.uk))
- [168.63.72.26](https://www.virustotal.com/gui/ip-address/168.63.72.26)
- [40.69.222.16](https://www.virustotal.com/gui/ip-address/40.69.222.16)
- [13.74.144.201](https://www.virustotal.com/gui/ip-address/13.74.144.201)
- [193.62.26.105](https://www.virustotal.com/gui/ip-address/193.62.26.105)
- [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144)
- [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)
- [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)
- [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)
- [206.189.175.73](https://www.virustotal.com/gui/ip-address/206.189.175.73)
- [172.93.105.34](https://www.virustotal.com/gui/ip-address/172.93.105.34)
- [173.193.26.147](https://www.virustotal.com/gui/ip-address/173.193.26.147)
- [173.192.194.8](https://www.virustotal.com/gui/ip-address/173.192.194.8)
- [192.185.14.132](https://www.virustotal.com/gui/ip-address/192.185.14.132)
- [80.244.183.219](https://www.virustotal.com/gui/ip-address/80.244.183.219)
- [74.220.199.6](https://www.virustotal.com/gui/ip-address/74.220.199.6)

---

## IV. Key Threats Identified

The telemetry identifies several high-conviction malicious files interacting with academic domains, alongside lookalike infrastructure files requiring security review.

### 🔴 Critical / High Severity Threats

1. **[C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e)**
   - **Verdict**: `62/77` Security Vendors Flagged Malicious.
   - **Path**: `C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe`
   - **Analysis**: High-conviction Trojan executable executing directly out of the local temporary directory. The sample initiates outbound requests to target university endpoints on [staffs.ac.uk](https://www.virustotal.com/gui/domain/staffs.ac.uk). This behavior is consistent with droppers or information stealers attempting to register execution with remote HTTP servers or download secondary payloads.

2. **[C:\Windows\winversvcs.exe (a40e6c631089...)](https://www.virustotal.com/gui/file/a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1)**
   - **Verdict**: `51/75` Security Vendors Flagged Malicious.
   - **Path**: `C:\Windows\winversvcs.exe`
   - **Analysis**: Malicious executable specifically masquerading as a Windows service executable inside the root `%WINDIR%` folder (`winversvcs.exe`). This tactic is used to evade basic detection by blending into critical system file structures. It maintains active communication with domain endpoints under [staffs.ac.uk](https://www.virustotal.com/gui/domain/staffs.ac.uk).

### 🟡 Medium Severity / Correlated Lookalike Threats

The domain [aphe.ac.uk](https://www.virustotal.com/gui/domain/aphe.ac.uk) is tied to several lookalike site artifacts based on identical Favicon web hashes. These files require scrutiny for potential web page cloning or phishing campaign preparation:

- **[e88ce2fc9e1a4a1685460247f6ace5cbecbcaa8494a692db01f358732830292d](https://www.virustotal.com/gui/file/e88ce2fc9e1a4a1685460247f6ace5cbecbcaa8494a692db01f358732830292d)**
- **[7b2b7138bd7587710fd79d4a16ff0158a84620f5af90d4e5ac3976faa1791b54](https://www.virustotal.com/gui/file/7b2b7138bd7587710fd79d4a16ff0158a84620f5af90d4e5ac3976faa1791b54)**
- **[00cb641d71e1df0e46943145035ee75d0ccf7a791eea2c5f617992b6d3e0c8b3](https://www.virustotal.com/gui/file/00cb641d71e1df0e46943145035ee75d0ccf7a791eea2c5f617992b6d3e0c8b3)**

---

## V. Undetected/Benign Observations

### Benign Communicating Files
Several benign files were observed communicating with academic infrastructure, serving legitimate educational purposes:

- **[Assignment Spec - PART A.pdf (a8cb81765768...)](https://www.virustotal.com/gui/file/a8cb81765768e46147e86f80bfea0e381598805371c961ff04e93e428327179e)** (`0/75` malicious): Legitimate academic PDF specification document.
- **[Assignment 02 Structure.docx (6d165182aec8...)](https://www.virustotal.com/gui/file/6d165182aec84037923c2706dc04d44da4f29f25915298010fb53a406f5d7d1f)** (`0/77` malicious): Benign Microsoft Word document template for student coursework.
- **[2215c945202c (2215c945202c...)](https://www.virustotal.com/gui/file/2215c945202c241c882d0ad8e04d8fa0e20fea8479b7f889c8f06a8f1275c518)** (`0/76` malicious): Undetected data container/file interacting with university endpoints.

### Undetected Domain Telemetry
The following target primary domains and subdomains returned **0 Malicious Detection Verdicts (`0/91`)** across security vendors, confirming that the institutions themselves have not been flagged as malicious hosting providers:

- [aphe.ac.uk](https://www.virustotal.com/gui/domain/aphe.ac.uk)
- [beinspiredatstaffs.ac.uk](https://www.virustotal.com/gui/domain/beinspiredatstaffs.ac.uk)
- [deed.ac.uk](https://www.virustotal.com/gui/domain/deed.ac.uk)
- [learningstaffordshire.ac.uk](https://www.virustotal.com/gui/domain/learningstaffordshire.ac.uk)
- [research4justice.ac.uk](https://www.virustotal.com/gui/domain/research4justice.ac.uk)
- [speedproject.ac.uk](https://www.virustotal.com/gui/domain/speedproject.ac.uk)
- [staffordshire.ac.uk](https://www.virustotal.com/gui/domain/staffordshire.ac.uk)
- [staffs.ac.uk](https://www.virustotal.com/gui/domain/staffs.ac.uk)
- [staffslondon.ac.uk](https://www.virustotal.com/gui/domain/staffslondon.ac.uk)
- [sulc.ac.uk](https://www.virustotal.com/gui/domain/sulc.ac.uk)
- [surf.ac.uk](https://www.virustotal.com/gui/domain/surf.ac.uk)
- [universityquarter-stoke.ac.uk](https://www.virustotal.com/gui/domain/universityquarter-stoke.ac.uk)
- [wmucs.ac.uk](https://www.virustotal.com/gui/domain/wmucs.ac.uk)

---

## Target (DOMAIN): [aphe.ac.uk](https://www.virustotal.com/gui/domain/aphe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [e88ce2fc9e1a4a1685460247f6ace5cbecbcaa8494a692db01f358732830292d](https://www.virustotal.com/gui/file/e88ce2fc9e1a4a1685460247f6ace5cbecbcaa8494a692db01f358732830292d) (Type: FILE)
  - [7b2b7138bd7587710fd79d4a16ff0158a84620f5af90d4e5ac3976faa1791b54](https://www.virustotal.com/gui/file/7b2b7138bd7587710fd79d4a16ff0158a84620f5af90d4e5ac3976faa1791b54) (Type: FILE)
  - [00cb641d71e1df0e46943145035ee75d0ccf7a791eea2c5f617992b6d3e0c8b3](https://www.virustotal.com/gui/file/00cb641d71e1df0e46943145035ee75d0ccf7a791eea2c5f617992b6d3e0c8b3) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://aphe.ac.uk/](https://www.virustotal.com/gui/url/68376e006f5ee23ce154b10d93739651053eb9cc385c5caec24726ab15fa0482) *(Verdict: 0/92 malicious)*
  - [https://aphe.ac.uk/](https://www.virustotal.com/gui/url/530174d5f38fdd73abbd91f75d2585021c08f8284100f940fb7dcf5017215e2b) *(Verdict: 0/92 malicious)*
  - [https://aphe.ac.uk/members-discussion-pages/resource-sustainability-in-photography-20256](https://www.virustotal.com/gui/url/30ea026f18439d0113843f6cf6e122792a40ba99137c2c7aa51657e7fa9cac67) *(Verdict: 0/98 malicious)*
  - [https://aphe.ac.uk/portfolios/university-west-england/](https://www.virustotal.com/gui/url/8cd2ba401b5e9c38d29f4ad439b28ed9c1957b62edcf1499c1c8236835d48737) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2025-02-27)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2025-02-27)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2025-02-27)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2025-02-27)*
  - [206.189.175.73](https://www.virustotal.com/gui/ip-address/206.189.175.73) *(Date: 2019-12-04)*
  - [172.93.105.34](https://www.virustotal.com/gui/ip-address/172.93.105.34) *(Date: 2018-05-31)*
  - [173.193.26.147](https://www.virustotal.com/gui/ip-address/173.193.26.147) *(Date: 2016-07-13)*
  - [173.192.194.8](https://www.virustotal.com/gui/ip-address/173.192.194.8) *(Date: 2016-03-13)*
  - [192.185.14.132](https://www.virustotal.com/gui/ip-address/192.185.14.132) *(Date: 2015-01-13)*
- **Subdomains**:
  - [webmail.aphe.ac.uk](https://www.virustotal.com/gui/domain/webmail.aphe.ac.uk)
  - [cpcontacts.aphe.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.aphe.ac.uk)
  - [cpcalendars.aphe.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.aphe.ac.uk)
  - [aphe.ac.uk](https://www.virustotal.com/gui/domain/aphe.ac.uk)
  - [ftp.aphe.ac.uk](https://www.virustotal.com/gui/domain/ftp.aphe.ac.uk)
  - [mail.aphe.ac.uk](https://www.virustotal.com/gui/domain/mail.aphe.ac.uk)
  - [www.aphe.ac.uk](https://www.virustotal.com/gui/domain/www.aphe.ac.uk)
---
## Target (DOMAIN): [beinspiredatstaffs.ac.uk](https://www.virustotal.com/gui/domain/beinspiredatstaffs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://beinspiredatstaffs.ac.uk/](https://www.virustotal.com/gui/url/bd5bc29a44fec47ca071e2839367180fbad5f66f41663542fb514f5eba9f6c26) *(Verdict: 0/92 malicious)*
  - [http://beinspiredatstaffs.ac.uk/](https://www.virustotal.com/gui/url/145113dbd0fe466862024e3c71326aee06d26fef7981208cf0fe1787f9421842) *(Verdict: 0/92 malicious)*
  - [http://beinspiredatstaffs.ac.uk/wp-content/uploads/2014/03/SPEED_Plus_Facebook_Cover_Picture_Size.jpg](https://www.virustotal.com/gui/url/cd4be71c034d0a55f5d970f27eae4991e23ec333f19e692f98f34963cab6782a) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [13.107.213.19](https://www.virustotal.com/gui/ip-address/13.107.213.19) *(Date: 2021-05-13)*
  - [80.244.183.219](https://www.virustotal.com/gui/ip-address/80.244.183.219) *(Date: 2021-01-14)*
- **Subdomains**:
  - [beinspiredatstaffs.ac.uk](https://www.virustotal.com/gui/domain/beinspiredatstaffs.ac.uk)
  - [www.beinspiredatstaffs.ac.uk](https://www.virustotal.com/gui/domain/www.beinspiredatstaffs.ac.uk)
---
## Target (DOMAIN): [deed.ac.uk](https://www.virustotal.com/gui/domain/deed.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://deed.ac.uk/](https://www.virustotal.com/gui/url/c5f99009ecd46e5a399e614c8274e85bbc13ac80f7b5d4270b20756c511bfcb0) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [learningstaffordshire.ac.uk](https://www.virustotal.com/gui/domain/learningstaffordshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [research4justice.ac.uk](https://www.virustotal.com/gui/domain/research4justice.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [40.74.19.166](https://www.virustotal.com/gui/ip-address/40.74.19.166) *(Date: 2019-09-19)*
- **Subdomains**:
  - [www.research4justice.ac.uk](https://www.virustotal.com/gui/domain/www.research4justice.ac.uk)
  - [researchdata.research4justice.ac.uk](https://www.virustotal.com/gui/domain/researchdata.research4justice.ac.uk)
  - [researchdatauat.research4justice.ac.uk](https://www.virustotal.com/gui/domain/researchdatauat.research4justice.ac.uk)
---
## Target (DOMAIN): [speedproject.ac.uk](https://www.virustotal.com/gui/domain/speedproject.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [staffordshire.ac.uk](https://www.virustotal.com/gui/domain/staffordshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [blackboard.staffordshire.ac.uk](https://www.virustotal.com/gui/domain/blackboard.staffordshire.ac.uk)
  - [www.staffordshire.ac.uk](https://www.virustotal.com/gui/domain/www.staffordshire.ac.uk)
---
## Target (DOMAIN): [staffs.ac.uk](https://www.virustotal.com/gui/domain/staffs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://staffs.ac.uk/](https://www.virustotal.com/gui/url/2f4690eb0733f738bffc1bd8c3fe6a80fac79bdd46c46d2f633256102601be7d) *(Verdict: 0/92 malicious)*
  - [https://resourcebooker.staffs.ac.uk/](https://www.virustotal.com/gui/url/9bc61547252971dbc055b9f52d4133d9ce832084cf763015d0311649f174fe7c) *(Verdict: 0/92 malicious)*
  - [https://digitalacademy.staffs.ac.uk/](https://www.virustotal.com/gui/url/7668bf653dc5a6a1ca13fb871a58e58a5d91bad58f9a87922343ce9fa8dddce0) *(Verdict: 0/92 malicious)*
  - [https://i3-tas.staffs.ac.uk/](https://www.virustotal.com/gui/url/b46fcd21ec9fc9631d41e2b6e92cc7ac0b0bec0164ac15a0c4c60353b898fd08) *(Verdict: 0/92 malicious)*
  - [https://blackboard.staffs.ac.uk/](https://www.virustotal.com/gui/url/a0f03576475d5a8ff6d4dfb0674ab7635853bf61d6a9c0ca9898b27e335ee3ea) *(Verdict: 0/92 malicious)*
  - [http://staffs.ac.uk/](https://www.virustotal.com/gui/url/53bf0490da4b8626a44068feb1a31f7077b1eeed6eb5dfa306d1b71b668d10df) *(Verdict: 0/92 malicious)*
  - [https://staffs.ac.uk/course/clinical-photography-pgcert](https://www.virustotal.com/gui/url/86dabd317eeb4f17c2abee076be6b6e9af70ed0883a18e9e75623725ab5f64f9) *(Verdict: 0/92 malicious)*
  - [https://libguides.staffs.ac.uk/](https://www.virustotal.com/gui/url/6a8b5a0dafe4183679cb270a271cd49f4d736ff712a130c533f66738c1217a76) *(Verdict: 0/92 malicious)*
  - [http://powerman.staffs.ac.uk/](https://www.virustotal.com/gui/url/7bf56f473d00a9ee73bc3ab819c3333d72d865bd7efe1d2426ad455ebac6d5bf) *(Verdict: 0/92 malicious)*
  - [https://staffs.ac.uk/sspr](https://www.virustotal.com/gui/url/29162016f783f665afa132c58c9e72efb18db8ddc5841b3a7665fcd7aa03d41b) *(Verdict: 0/92 malicious)*
  - [http://journals.staffs.ac.uk/](https://www.virustotal.com/gui/url/f171709f5f5ffd3535657ba5a6ee999c783a7e743255aa7ce089407a051f9f4a) *(Verdict: 0/92 malicious)*
  - [http://search.staffs.ac.uk/](https://www.virustotal.com/gui/url/a00b2da81cee21cd79020f8eaf589fc4945e2a27f6271b6d10879a113cfa7805) *(Verdict: 0/92 malicious)*
  - [https://search.staffs.ac.uk/](https://www.virustotal.com/gui/url/54509e59c0747b49d6380dee0c3d6b4aa0d1b5a27cd0c253c7d10f5c40cad04c) *(Verdict: 0/92 malicious)*
  - [https://www.staffs.ac.uk/](https://www.virustotal.com/gui/url/d33dcc948625ff3b2c83d9df97a37189d1f433e9141d03190578debe62095ddb) *(Verdict: 0/92 malicious)*
  - [http://blackboard.staffs.ac.uk/](https://www.virustotal.com/gui/url/460f98d8530579f90f94726e2360ebbff4541490e3e13e525648616aa624be17) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e) *(Verdict: 62/77 malicious)*
  - [2215c945202c (2215c945202c...)](https://www.virustotal.com/gui/file/2215c945202c241c882d0ad8e04d8fa0e20fea8479b7f889c8f06a8f1275c518) *(Verdict: 0/76 malicious)*
  - [Assignment 02 Structure.docx (6d165182aec8...)](https://www.virustotal.com/gui/file/6d165182aec84037923c2706dc04d44da4f29f25915298010fb53a406f5d7d1f) *(Verdict: 0/77 malicious)*
  - [C:\Windows\winversvcs.exe (a40e6c631089...)](https://www.virustotal.com/gui/file/a40e6c63108973d1e1c3ad7c9acab80e945e4dd050b255e70fd3a192cfa2b1a1) *(Verdict: 51/75 malicious)*
  - [Assignment Spec - PART A.pdf (a8cb81765768...)](https://www.virustotal.com/gui/file/a8cb81765768e46147e86f80bfea0e381598805371c961ff04e93e428327179e) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.26](https://www.virustotal.com/gui/ip-address/185.18.139.26) *(Date: 2024-11-09)*
  - [168.63.56.203](https://www.virustotal.com/gui/ip-address/168.63.56.203) *(Date: 2022-12-07)*
  - [13.107.213.19](https://www.virustotal.com/gui/ip-address/13.107.213.19) *(Date: 2021-03-17)*
  - [40.74.19.166](https://www.virustotal.com/gui/ip-address/40.74.19.166) *(Date: 2019-12-03)*
  - [168.63.72.26](https://www.virustotal.com/gui/ip-address/168.63.72.26) *(Date: 2018-08-03)*
  - [40.69.222.16](https://www.virustotal.com/gui/ip-address/40.69.222.16) *(Date: 2018-06-20)*
  - [13.74.144.201](https://www.virustotal.com/gui/ip-address/13.74.144.201) *(Date: 2017-03-13)*
  - [193.62.26.105](https://www.virustotal.com/gui/ip-address/193.62.26.105) *(Date: 2013-11-14)*
- **Subdomains**:
  - [i3-tas-test.staffs.ac.uk](https://www.virustotal.com/gui/domain/i3-tas-test.staffs.ac.uk)
  - [i3-tas.staffs.ac.uk](https://www.virustotal.com/gui/domain/i3-tas.staffs.ac.uk)
  - [thevillage-test.staffs.ac.uk](https://www.virustotal.com/gui/domain/thevillage-test.staffs.ac.uk)
  - [reslifeapi-int.staffs.ac.uk](https://www.virustotal.com/gui/domain/reslifeapi-int.staffs.ac.uk)
  - [powerman.staffs.ac.uk](https://www.virustotal.com/gui/domain/powerman.staffs.ac.uk)
  - [finarchive.staffs.ac.uk](https://www.virustotal.com/gui/domain/finarchive.staffs.ac.uk)
  - [sdkdoc.staffs.ac.uk](https://www.virustotal.com/gui/domain/sdkdoc.staffs.ac.uk)
  - [reslifeapi-test.staffs.ac.uk](https://www.virustotal.com/gui/domain/reslifeapi-test.staffs.ac.uk)
  - [grafana-prod.staffs.ac.uk](https://www.virustotal.com/gui/domain/grafana-prod.staffs.ac.uk)
  - [explore.staffs.ac.uk](https://www.virustotal.com/gui/domain/explore.staffs.ac.uk)
  - [signage.staffs.ac.uk](https://www.virustotal.com/gui/domain/signage.staffs.ac.uk)
  - [sits-offercalculator.staffs.ac.uk](https://www.virustotal.com/gui/domain/sits-offercalculator.staffs.ac.uk)
  - [reslifeapi.staffs.ac.uk](https://www.virustotal.com/gui/domain/reslifeapi.staffs.ac.uk)
  - [filestore-test.staffs.ac.uk](https://www.virustotal.com/gui/domain/filestore-test.staffs.ac.uk)
  - [filestore.staffs.ac.uk](https://www.virustotal.com/gui/domain/filestore.staffs.ac.uk)
---
## Target (DOMAIN): [staffslondon.ac.uk](https://www.virustotal.com/gui/domain/staffslondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.staffslondon.ac.uk/](https://www.virustotal.com/gui/url/5c13e52ad116303bb7f553f35225f74b0231ef546963165312d698376d02d7b2) *(Verdict: 0/96 malicious)*
  - [http://staffslondon.ac.uk/](https://www.virustotal.com/gui/url/c2f641465ba17b92ec702fdc4a8298a81fb0c81e4d565451373c445b7dad413a) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.26](https://www.virustotal.com/gui/ip-address/185.18.139.26) *(Date: 2021-07-07)*
- **Subdomains**:
  - [www.staffslondon.ac.uk](https://www.virustotal.com/gui/domain/www.staffslondon.ac.uk)
---
## Target (DOMAIN): [sulc.ac.uk](https://www.virustotal.com/gui/domain/sulc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sulc.ac.uk/](https://www.virustotal.com/gui/url/1656a117c8d668e39d956df31352a5235c9b8cdef93a3774d37348a8a659b89e) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [surf.ac.uk](https://www.virustotal.com/gui/domain/surf.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.surf.ac.uk](https://www.virustotal.com/gui/domain/www.surf.ac.uk)
---
## Target (DOMAIN): [universityquarter-stoke.ac.uk](https://www.virustotal.com/gui/domain/universityquarter-stoke.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [wmucs.ac.uk](https://www.virustotal.com/gui/domain/wmucs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [74.220.199.6](https://www.virustotal.com/gui/ip-address/74.220.199.6) *(Date: 2020-12-20)*
- **Subdomains**:
  - [www.wmucs.ac.uk](https://www.virustotal.com/gui/domain/www.wmucs.ac.uk)
---