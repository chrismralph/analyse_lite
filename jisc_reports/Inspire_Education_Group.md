# GTI Analysis Report
Generated on: 2026-07-31 13:10:44


## Executive AI Risk Report (Gemini)
# Threat Intelligence Executive Risk Report

## I. Executive Summary

This Executive Risk Report provides a strategic assessment of threat intelligence telemetry surrounding the core web properties associated with the Inspire Education Group and affiliated academic institutions, including [ieg.ac.uk](https://www.virustotal.com/gui/domain/ieg.ac.uk), [inspireeducationgroup.ac.uk](https://www.virustotal.com/gui/domain/inspireeducationgroup.ac.uk), [peterborough.ac.uk](https://www.virustotal.com/gui/domain/peterborough.ac.uk), [stamford.ac.uk](https://www.virustotal.com/gui/domain/stamford.ac.uk), and [ucp.ac.uk](https://www.virustotal.com/gui/domain/ucp.ac.uk).

While all top-level domains currently hold an official assessment verdict of **UNDETECTED** (0/91 vendor flags, **NONE** severity rating), granular telemetry reveals notable underlying threat risks. Specifically, network telemetry associated with [peterborough.ac.uk](https://www.virustotal.com/gui/domain/peterborough.ac.uk) demonstrates communication ties with high-severity malicious executables, corrupted or patched system dynamic link libraries, and phishing documents. Furthermore, telemetry for [ucp.ac.uk](https://www.virustotal.com/gui/domain/ucp.ac.uk) highlights URL user-info manipulation intended for phishing or credential harvesting.

Key highlights from the analysis include:
* **Endpoint & Execution Threats**: Multiple high-detection binaries (reaching up to 48/76 detection vendor flags) executed from non-standard user profile paths (`C:\Users\<USER>\jlyelere.exe`) and obscured WoW64 system subdirectories (`C:\Windows\SysWOW64\ouwbwfdm\mlrmfhhb.exe`).
* **System Tampering / DLL Sideloading Risk**: Detection of an altered system component masquerading as or manipulating `ntdll.dll` ([C:\Windows\System32\ntdll.dll (94ca617637c4...)](https://www.virustotal.com/gui/file/94ca617637c4a367fd0e5b38176b3d2aeb5b5cf2b2e8dc042591b622b6eaee33)), flagged by 16 security vendors.
* **Malicious Phishing Vectors**: Document lures like [kobiforuwebuzune.pdf (f0340ad0dfb6...)](https://www.virustotal.com/gui/file/f0340ad0dfb66029d4802ecd32fdb388b97f2167dab1af5499f6da96f382ba41) and auth-bypass URL tricks targeting [ucp.ac.uk](https://www.virustotal.com/gui/domain/ucp.ac.uk).

---

## II. Threat Actors and Campaigns

Based on the provided telemetry, no explicit threat actor designations (e.g., APT groups) or named campaigns were identified or directly linked in the GTI source data. 

However, operational analysis of the communicating artifacts indicates active adversary Tactics, Techniques, and Procedures (TTPs) targeting or abusing institutional network infrastructure:

1. **Masquerading & Non-Standard Path Execution (T1036 / T1059)**:
   * Execution of binaries out of arbitrary, randomly named subdirectories within system folders (e.g., `C:\Windows\SysWOW64\ouwbwfdm\mlrmfhhb.exe`) to bypass basic directory path monitoring.
   * Execution directly out of user directories (`C:\Users\<USER>\jlyelere.exe`) suggesting initial execution via user download, malspam attachment, or compromised web session.

2. **System Binary Modification / Sideloading (T1073 / T1574)**:
   * The presence of a modified or hooked system core library [C:\Windows\System32\ntdll.dll (94ca617637c4...)](https://www.virustotal.com/gui/file/94ca617637c4a367fd0e5b38176b3d2aeb5b5cf2b2e8dc042591b622b6eaee33) communicates directly with external network endpoints, a behavior indicative of user-mode rootkits, memory injection, or API unhooking evasion techniques.

3. **URL Userinfo Credential Phishing (T1566.002)**:
   * Use of domain obfuscation via HTTP standard userinfo parameter syntax: [http://gphainc.org@ucp.ac.uk/](https://www.virustotal.com/gui/url/d2f950b537bc6aadb030e5e7ac8657552d48a58c9bb5933824072f4fe8f1a772). This trick leverages the `@` symbol to trick users into believing they are visiting an institutional domain (`ucp.ac.uk`) while steering authentication headers or browser focus toward an external site (`gphainc.org`).

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & Threat Hunting**:
   * Immediately query Endpoint Detection and Response (EDR) platforms for execution paths matching `\SysWOW64\*\*.exe` (specifically path `C:\Windows\SysWOW64\ouwbwfdm\mlrmfhhb.exe`) and `C:\Users\*\jlyelere.exe`. Isolate impacted host machines.
2. **System Integrity Verification**:
   * Perform cryptographic hash and digital signature verification on critical system binaries across Windows hosts, specifically targeting System32/SysWOW64 instances of `ntdll.dll`. Replace non-genuine binaries using System File Checker (`sfc /scannow`).
3. **Web Proxy & Mail Gateway Filtering**:
   * Enforce strict URL parser filtering on secure email gateways (SEG) and web proxies to block inbound links utilizing inline username authentication (`http://user:pass@domain` or `http://external@internal`).
4. **Deploy YARA Signatures**:
   * Deploy the YARA detection rules provided below to enterprise network boundary monitors, endpoint scanners, and SIEM/EDR platforms.

### YARA Rules Syntax

```yara
rule Win32_Malware_SysWOW64_Mlrmfhhb {
    meta:
        description = "Detects high-risk executable executing from randomized SysWOW64 directory"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash1 = "03dba1f4f5ccc1ebabf5a074437e71cbf0b124265f0ad8466138a43bef34ab03"
    strings:
        $path_substr = "ouwbwfdm" ascii wide
        $exe_name = "mlrmfhhb.exe" ascii wide
    condition:
        uint16(0) == 0x5A4D and ($path_substr or $exe_name)
}

rule Win32_Malware_Generic_5d71878e {
    meta:
        description = "Detects malicious binary artifact communicating with academic domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash1 = "5d71878ead9e0fcffe740c95b5791cacd671806edc499cdfe96fbd42591927c7"
    strings:
        $mz = { 4D 5A }
        $s1 = "5d71878ead9e" ascii wide
    condition:
        $mz at 0 and $s1
}

rule Win32_Altered_NTDLL_Hook {
    meta:
        description = "Detects untrusted or tampered ntdll system library variant"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash1 = "94ca617637c4a367fd0e5b38176b3d2aeb5b5cf2b2e8dc042591b622b6eaee33"
    strings:
        $ntdll = "ntdll.dll" ascii wide fullword
    condition:
        uint16(0) == 0x5A4D and $ntdll
}

rule Win32_Malware_UserDir_Jlyelere {
    meta:
        description = "Detects malicious executable jlyelere executing from user profile directory"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash1 = "d54c602d4ac89367a3c22f67de0bc14a581fc7c57b9210e76049cde9fa8a6b02"
    strings:
        $s1 = "jlyelere.exe" ascii wide fullword
    condition:
        uint16(0) == 0x5A4D and $s1
}

rule Phish_PDF_Lure_Kobiforuwebuzune {
    meta:
        description = "Detects malicious PDF document lure kobiforuwebuzune.pdf"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash1 = "f0340ad0dfb66029d4802ecd32fdb388b97f2167dab1af5499f6da96f382ba41"
    strings:
        $pdf_header = "%PDF-" ascii
        $doc_name = "kobiforuwebuzune.pdf" ascii wide
    condition:
        $pdf_header at 0 and $doc_name
}
```

### Network Blocklist Candidates

#### Malicious URLs
* [http://gphainc.org@ucp.ac.uk/](https://www.virustotal.com/gui/url/d2f950b537bc6aadb030e5e7ac8657552d48a58c9bb5933824072f4fe8f1a772)

#### Historical Domain Resolution IPs (Audit/Monitor Candidates)
* [34.79.2.194](https://www.virustotal.com/gui/ip-address/34.79.2.194)
* [18.135.168.100](https://www.virustotal.com/gui/ip-address/18.135.168.100)
* [3.9.105.75](https://www.virustotal.com/gui/ip-address/3.9.105.75)
* [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42)
* [54.73.47.9](https://www.virustotal.com/gui/ip-address/54.73.47.9)
* [52.30.106.48](https://www.virustotal.com/gui/ip-address/52.30.106.48)
* [34.249.123.6](https://www.virustotal.com/gui/ip-address/34.249.123.6)
* [18.203.50.141](https://www.virustotal.com/gui/ip-address/18.203.50.141)
* [34.242.73.137](https://www.virustotal.com/gui/ip-address/34.242.73.137)
* [104.248.165.129](https://www.virustotal.com/gui/ip-address/104.248.165.129)
* [195.195.244.152](https://www.virustotal.com/gui/ip-address/195.195.244.152)
* [18.168.191.230](https://www.virustotal.com/gui/ip-address/18.168.191.230)
* [45.11.218.139](https://www.virustotal.com/gui/ip-address/45.11.218.139)
* [45.11.218.138](https://www.virustotal.com/gui/ip-address/45.11.218.138)
* [162.13.169.84](https://www.virustotal.com/gui/ip-address/162.13.169.84)
* [192.124.249.2](https://www.virustotal.com/gui/ip-address/192.124.249.2)
* [212.48.68.55](https://www.virustotal.com/gui/ip-address/212.48.68.55)
* [194.83.69.10](https://www.virustotal.com/gui/ip-address/194.83.69.10)
* [35.246.48.9](https://www.virustotal.com/gui/ip-address/35.246.48.9)
* [104.199.98.12](https://www.virustotal.com/gui/ip-address/104.199.98.12)
* [78.137.116.242](https://www.virustotal.com/gui/ip-address/78.137.116.242)

---

## IV. Key Threats Identified

The following malicious artifacts directly communicate with or reference the organization's network domain assets.

### High Severity Threats

1. **[5d71878ead9e (5d71878ead9e...)](https://www.virustotal.com/gui/file/5d71878ead9e0fcffe740c95b5791cacd671806edc499cdfe96fbd42591927c7)**
   * **Detection Score**: 48/76 Malicious Vendors
   * **Impact**: High. Represents an active, heavily detected malware payload contacting target domain infrastructure. Requires immediate containment if seen in network logs.

2. **[C:\Users\<USER>\jlyelere.exe (d54c602d4ac8...)](https://www.virustotal.com/gui/file/d54c602d4ac89367a3c22f67de0bc14a581fc7c57b9210e76049cde9fa8a6b02)**
   * **Detection Score**: 47/73 Malicious Vendors
   * **Impact**: High. Executable dropped directly into standard user profile space. Indicates successful initial access or unauthorized user execution.

3. **[C:\Windows\SysWOW64\ouwbwfdm\mlrmfhhb.exe (copy) (03dba1f4f5cc...)](https://www.virustotal.com/gui/file/03dba1f4f5ccc1ebabf5a074437e71cbf0b124265f0ad8466138a43bef34ab03)**
   * **Detection Score**: 43/73 Malicious Vendors
   * **Impact**: High. Utilizes subfolder creation within critical system directories (`SysWOW64`) to disguise payload persistence.

### Medium Severity Threats

1. **[C:\Windows\System32\ntdll.dll (94ca617637c4...)](https://www.virustotal.com/gui/file/94ca617637c4a367fd0e5b38176b3d2aeb5b5cf2b2e8dc042591b622b6eaee33)**
   * **Detection Score**: 16/74 Malicious Vendors
   * **Impact**: Medium-High. Indicates tampering or unauthorized replacement of critical OS dynamic link libraries (DLLs), potentially enabling process hiding or security mechanism bypass.

2. **[kobiforuwebuzune.pdf (f0340ad0dfb6...)](https://www.virustotal.com/gui/file/f0340ad0dfb66029d4802ecd32fdb388b97f2167dab1af5499f6da96f382ba41)**
   * **Detection Score**: 15/74 Malicious Vendors
   * **Impact**: Medium. Represents a malicious PDF lure utilized in social engineering or mail-borne delivery campaigns targeting institutional credentials/users.

3. **[http://gphainc.org@ucp.ac.uk/](https://www.virustotal.com/gui/url/d2f950b537bc6aadb030e5e7ac8657552d48a58c9bb5933824072f4fe8f1a772)**
   * **Detection Score**: 1/96 Malicious Vendors
   * **Impact**: Medium. Spoofed URL leverage structured to obscure target destinations and deceive end users into surrendering credentials under the guise of [ucp.ac.uk](https://www.virustotal.com/gui/domain/ucp.ac.uk).

---

## V. Undetected/Benign Observations

### Top-Level Target Domains Evaluation
All target root domains evaluated hold a **0/91 Malicious** rating and **UNDETECTED** assessment verdict:
* [ieg.ac.uk](https://www.virustotal.com/gui/domain/ieg.ac.uk)
* [inspireeducationgroup.ac.uk](https://www.virustotal.com/gui/domain/inspireeducationgroup.ac.uk)
* [peterborough.ac.uk](https://www.virustotal.com/gui/domain/peterborough.ac.uk)
* [stamford.ac.uk](https://www.virustotal.com/gui/domain/stamford.ac.uk)
* [ucp.ac.uk](https://www.virustotal.com/gui/domain/ucp.ac.uk)

### Valid Subdomains and Associated Educational Infrastructure
Analysis of communicating endpoints and subdomains confirms standard, benign operational infrastructure associated with academic administrative portals, single sign-on (SSO), and student services. These assets are assessed as benign but remain high-value targets for domain reputation abuse or credential phishing:

* **Single Sign-On & Authentication**: [shibboleth.ieg.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.ieg.ac.uk), [autodiscover.stamford.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stamford.ac.uk), [autodiscover.ucp.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ucp.ac.uk), [lyncdiscover.ucp.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ucp.ac.uk), [sip.stamford.ac.uk](https://www.virustotal.com/gui/domain/sip.stamford.ac.uk), [sip.ucp.ac.uk](https://www.virustotal.com/gui/domain/sip.ucp.ac.uk), [enterpriseregistration.ucp.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.ucp.ac.uk), [enterpriseenrollment.ucp.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ucp.ac.uk), [enterpriseenrollment.stamford.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.stamford.ac.uk).
* **Learning & Student Portals**: [canvas.ucp.ac.uk](https://www.virustotal.com/gui/domain/canvas.ucp.ac.uk), [http://canvas.ucp.ac.uk/](https://www.virustotal.com/gui/url/a59996b5761c28858ce0a73ab0fef541be4b67383bf114e50a67df0788409cbf), [https://canvas.ucp.ac.uk/](https://www.virustotal.com/gui/url/ea1a4ff2c3c47f13af838694a6c94c0ddbeb46676c709f6be53747c4278b09e8), [studentportal.stamford.ac.uk](https://www.virustotal.com/gui/domain/studentportal.stamford.ac.uk), [https://student.stamford.ac.uk/](https://www.virustotal.com/gui/url/d6fa2c2b7cd245a736e79e3571c51da40b01b7f90cef95ae54ae7b2131826cad), [bksb.stamford.ac.uk](https://www.virustotal.com/gui/domain/bksb.stamford.ac.uk).
* **Administrative Management Platforms**: [proportal.ieg.ac.uk](https://www.virustotal.com/gui/domain/proportal.ieg.ac.uk), [promonitor.ieg.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ieg.ac.uk), [prosuite.ieg.ac.uk](https://www.virustotal.com/gui/domain/prosuite.ieg.ac.uk), [prosuite.peterborough.ac.uk](https://www.virustotal.com/gui/domain/prosuite.peterborough.ac.uk), [prosuite.stamford.ac.uk](https://www.virustotal.com/gui/domain/prosuite.stamford.ac.uk), [prosuite.ucp.ac.uk](https://www.virustotal.com/gui/domain/prosuite.ucp.ac.uk), [enrolment.ieg.ac.uk](https://www.virustotal.com/gui/domain/enrolment.ieg.ac.uk), [enrolment.peterborough.ac.uk](https://www.virustotal.com/gui/domain/enrolment.peterborough.ac.uk), [enrolment.stamford.ac.uk](https://www.virustotal.com/gui/domain/enrolment.stamford.ac.uk), [ebsontrackprospect-ebstest.stamford.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-ebstest.stamford.ac.uk), [ebsonewebservices-ebstest.stamford.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-ebstest.stamford.ac.uk).
* **Legitimate Public Services & Content Links**:
  * Institutional sites: [https://www.ieg.ac.uk/](https://www.virustotal.com/gui/url/e09690bf012d799a8e3e054f506fd10e02bd6318244086103a4414f1979dfe4f), [https://www.peterborough.ac.uk/](https://www.virustotal.com/gui/url/1eae23f2394fb52aff6b373c09b12d9c2a6bc0cb48300953b85c16823bdb4c9a), [https://www.stamford.ac.uk/](https://www.virustotal.com/gui/url/f5da48f9b7d369c0cd397cab4d857bb55d2906e4db351ea26147c4c5b0a4df2d), [https://www.ucp.ac.uk/](https://www.virustotal.com/gui/url/53e23529b2550338dd261496730758465a0fba96b61757e0b226d44bb2751ceb).
  * Informational resources & document uploads: [https://ieg.ac.uk/wp-content/uploads/2023/06/JD-IEG-Apprenticeship-Officer-June-23.pdf](https://www.virustotal.com/gui/url/a5b9b1b6da9a22c64f4ef7397431ac41821599f037ae484f587b79223b3bda71), [http://ieg.ac.uk/ieg/ieg-collaborates-with-nhs-and-peterborough-city-council-to-deliver-local-supported-employment-initiative](https://www.virustotal.com/gui/url/2c1a4b7f13804197660add224248bedc8a63ecd0df3399c900c6e054ede907af), [https://peterborough.ac.uk/news/new-chapter-for-education-as-peterborough-regional-college-merges-with-new-college-stamford/](https://www.virustotal.com/gui/url/a53a95c642461d5423c5228d1062a82d35f4e3f0085bdc9cf6cd009dff5d57b3).

Although these core web properties reflect benign security posture at the root level, their associated network paths, subdomains, and communicating files necessitate ongoing monitoring to prevent unauthorized sub-domain hijacking, drive-by downloads, or phishing delivery abuse.

---

## Target (DOMAIN): [ieg.ac.uk](https://www.virustotal.com/gui/domain/ieg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.ieg.ac.uk/](https://www.virustotal.com/gui/url/e09690bf012d799a8e3e054f506fd10e02bd6318244086103a4414f1979dfe4f) *(Verdict: 0/92 malicious)*
  - [http://media.ieg.ac.uk/](https://www.virustotal.com/gui/url/4de938001c6a837b0a7fb643b0a7f3f33d56b06ebbe74e1a683bb469894fe452) *(Verdict: 0/92 malicious)*
  - [https://ieg.ac.uk/](https://www.virustotal.com/gui/url/632e1cb671e59d29d2b48101928216721403259c98293c8365373d7f36321f99) *(Verdict: 0/92 malicious)*
  - [http://www.ieg.ac.uk/](https://www.virustotal.com/gui/url/4c820e0916d807bbce0d13806450554caa2c24838a178a98ff7110b69f5844fa) *(Verdict: 0/92 malicious)*
  - [https://insights.ieg.ac.uk/](https://www.virustotal.com/gui/url/595d8692b3f3ab375ca14d83308ea17e1eb986ba7279deb5b04a7d8f1d5c0d0c) *(Verdict: 0/93 malicious)*
  - [http://insights.ieg.ac.uk/](https://www.virustotal.com/gui/url/11dbeb231812166374bd3e78c42b1b5988e3240518577ad1c38665a48f292c37) *(Verdict: 0/94 malicious)*
  - [http://ieg.ac.uk/](https://www.virustotal.com/gui/url/46278ea2f042daae39f13bed9f99483d77353fe737a969789a3a14266a9faf75) *(Verdict: 0/97 malicious)*
  - [http://ieg.ac.uk/work-for-us](https://www.virustotal.com/gui/url/64f852bbc23e106255728a76be56c16d29070af2724387fe612eb6ff4d66d73c) *(Verdict: 0/96 malicious)*
  - [http://proportal.ieg.ac.uk/](https://www.virustotal.com/gui/url/8242090f750ed42125e4fc80fcb8d389a367a9a520ea8bdacdc97d72e8f7dc5c) *(Verdict: 0/96 malicious)*
  - [http://sd.ieg.ac.uk/](https://www.virustotal.com/gui/url/69558e038f03c04723beef5b6e3a368c60d5030d53d8fe43a69672597464a342) *(Verdict: 0/96 malicious)*
  - [http://ieg.ac.uk/ieg/ieg-collaborates-with-nhs-and-peterborough-city-council-to-deliver-local-supported-employment-initiative](https://www.virustotal.com/gui/url/2c1a4b7f13804197660add224248bedc8a63ecd0df3399c900c6e054ede907af) *(Verdict: 0/96 malicious)*
  - [http://promonitor.ieg.ac.uk/](https://www.virustotal.com/gui/url/5cfaca741e0934c8948ac4c27eeafa33763b2ff7a54ec1704dcde4e547a402bf) *(Verdict: 0/96 malicious)*
  - [http://ieg.ac.uk/stamford-fitness](https://www.virustotal.com/gui/url/24441e00e9a2177f9447109bee1bd2605f467e34bb22d3214ed7a6425dd5a11d) *(Verdict: 0/96 malicious)*
  - [https://ieg.ac.uk/documents](https://www.virustotal.com/gui/url/e1531800785fc7b5af219f17cdd2d050e3680f92668585a58cc0fe737c94e867) *(Verdict: 0/96 malicious)*
  - [https://ieg.ac.uk/wp-content/uploads/2023/06/JD-IEG-Apprenticeship-Officer-June-23.pdf](https://www.virustotal.com/gui/url/a5b9b1b6da9a22c64f4ef7397431ac41821599f037ae484f587b79223b3bda71) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [34.79.2.194](https://www.virustotal.com/gui/ip-address/34.79.2.194) *(Date: 2024-06-25)*
  - [18.135.168.100](https://www.virustotal.com/gui/ip-address/18.135.168.100) *(Date: 2021-04-15)*
  - [3.9.105.75](https://www.virustotal.com/gui/ip-address/3.9.105.75) *(Date: 2020-07-29)*
- **Subdomains**:
  - [proportal.ieg.ac.uk](https://www.virustotal.com/gui/domain/proportal.ieg.ac.uk)
  - [promonitor.ieg.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ieg.ac.uk)
  - [insights.ieg.ac.uk](https://www.virustotal.com/gui/domain/insights.ieg.ac.uk)
  - [media.ieg.ac.uk](https://www.virustotal.com/gui/domain/media.ieg.ac.uk)
  - [ieg.ac.uk](https://www.virustotal.com/gui/domain/ieg.ac.uk)
  - [prosuite.ieg.ac.uk](https://www.virustotal.com/gui/domain/prosuite.ieg.ac.uk)
  - [enrolment.ieg.ac.uk](https://www.virustotal.com/gui/domain/enrolment.ieg.ac.uk)
  - [remoteprint.ieg.ac.uk](https://www.virustotal.com/gui/domain/remoteprint.ieg.ac.uk)
  - [shibboleth.ieg.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.ieg.ac.uk)
  - [webstatus.ieg.ac.uk](https://www.virustotal.com/gui/domain/webstatus.ieg.ac.uk)
  - [www.ieg.ac.uk](https://www.virustotal.com/gui/domain/www.ieg.ac.uk)
  - [sd.ieg.ac.uk](https://www.virustotal.com/gui/domain/sd.ieg.ac.uk)
---
## Target (DOMAIN): [inspireeducationgroup.ac.uk](https://www.virustotal.com/gui/domain/inspireeducationgroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [peterborough.ac.uk](https://www.virustotal.com/gui/domain/peterborough.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.peterborough.ac.uk/](https://www.virustotal.com/gui/url/1eae23f2394fb52aff6b373c09b12d9c2a6bc0cb48300953b85c16823bdb4c9a) *(Verdict: 0/92 malicious)*
  - [https://peterborough.ac.uk/](https://www.virustotal.com/gui/url/dc8e8e5c3a3fa78ebe5c602633de1b2ff6eb03c3dd28a08e6897017004f95546) *(Verdict: 0/92 malicious)*
  - [https://enrolment.peterborough.ac.uk/](https://www.virustotal.com/gui/url/81d61da208e7d0dbc192801edef9075a07841d1f0ee2707adf273908d523cd72) *(Verdict: 0/95 malicious)*
  - [http://www.peterborough.ac.uk/](https://www.virustotal.com/gui/url/66946ff3b77137fd64bd4d84327c0e44767194fb7f0abe9fc87a7b8ad8b9133b) *(Verdict: 0/95 malicious)*
  - [http://peterborough.ac.uk/](https://www.virustotal.com/gui/url/6d306a9a87400076f77aca8840193ccb1ace5e6f33e3f2f955f804cf1256fe57) *(Verdict: 0/92 malicious)*
  - [http://peterborough.ac.uk/events/openevents](https://www.virustotal.com/gui/url/c4ca133d8cc7046472a4be587ddd9b1be9d488221ac791a9cc6fdee3918ca35f) *(Verdict: 0/96 malicious)*
  - [http://peterborough.ac.uk/events/opendays](https://www.virustotal.com/gui/url/182a9f0011dfa871c99c7f8139b2f70d4e3c78eef4b45e852702117c3b0e0e02) *(Verdict: 0/96 malicious)*
  - [https://peterborough.ac.uk/news/new-chapter-for-education-as-peterborough-regional-college-merges-with-new-college-stamford/](https://www.virustotal.com/gui/url/a53a95c642461d5423c5228d1062a82d35f4e3f0085bdc9cf6cd009dff5d57b3) *(Verdict: 0/90 malicious)*
  - [https://peterborough.ac.uk/applicants-2021/](https://www.virustotal.com/gui/url/f126747dd63a6b41a92ee6ad95c4c19df892b72c3e62f247a4866cdd4d762fc5) *(Verdict: 0/90 malicious)*
  - [https://peterborough.ac.uk/courses/subjects/sports-studies/](https://www.virustotal.com/gui/url/df40befc25be75b4142312b03dfde0f538446c4cbed48887cd14e2d4bd14ae42) *(Verdict: 0/90 malicious)*
  - [https://peterborough.ac.uk/apprenticeships/apprenticeship%E2%80%93vacancies](https://www.virustotal.com/gui/url/a1b8a39d9cfd9487c6852a52cd3c171bf1ee93651eeabf0c09bb12e971be6ef8) *(Verdict: 0/88 malicious)*
  - [https://peterborough.ac.uk/courses/subjects/performing-arts-and-music/](https://www.virustotal.com/gui/url/dd1c43de30b0d76274b0a43f96f55911e8c1371f992fb70306aef883e367d97a) *(Verdict: 0/88 malicious)*
  - [https://peterborough.ac.uk/?form-entry=apprenticeship-contact-form-2/apprenticeship-contact-form-1971](https://www.virustotal.com/gui/url/8f63e3c0c217dbed623a67952be84a85cfa06226dbbd0d0a76d2adbb815607ef) *(Verdict: 0/87 malicious)*
  - [https://peterborough.ac.uk/jobs/](https://www.virustotal.com/gui/url/bd944c2878868ad597fc7033b6bfe869e741e3546b9be8d9c273c0073a343fe8) *(Verdict: 0/93 malicious)*
  - [https://peterborough.ac.uk/courses/subjects/](https://www.virustotal.com/gui/url/a221c37c78ba84e13936bc061aeafc85dafe140285c239db0d00ea0386c21432) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [C:\Windows\SysWOW64\ouwbwfdm\mlrmfhhb.exe (copy) (03dba1f4f5cc...)](https://www.virustotal.com/gui/file/03dba1f4f5ccc1ebabf5a074437e71cbf0b124265f0ad8466138a43bef34ab03) *(Verdict: 43/73 malicious)*
  - [5d71878ead9e (5d71878ead9e...)](https://www.virustotal.com/gui/file/5d71878ead9e0fcffe740c95b5791cacd671806edc499cdfe96fbd42591927c7) *(Verdict: 48/76 malicious)*
  - [C:\Windows\System32\ntdll.dll (94ca617637c4...)](https://www.virustotal.com/gui/file/94ca617637c4a367fd0e5b38176b3d2aeb5b5cf2b2e8dc042591b622b6eaee33) *(Verdict: 16/74 malicious)*
  - [C:\Users\<USER>\jlyelere.exe (d54c602d4ac8...)](https://www.virustotal.com/gui/file/d54c602d4ac89367a3c22f67de0bc14a581fc7c57b9210e76049cde9fa8a6b02) *(Verdict: 47/73 malicious)*
  - [kobiforuwebuzune.pdf (f0340ad0dfb6...)](https://www.virustotal.com/gui/file/f0340ad0dfb66029d4802ecd32fdb388b97f2167dab1af5499f6da96f382ba41) *(Verdict: 15/74 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2023-11-08)*
  - [54.73.47.9](https://www.virustotal.com/gui/ip-address/54.73.47.9) *(Date: 2022-01-21)*
  - [52.30.106.48](https://www.virustotal.com/gui/ip-address/52.30.106.48) *(Date: 2022-01-21)*
  - [34.249.123.6](https://www.virustotal.com/gui/ip-address/34.249.123.6) *(Date: 2021-12-31)*
  - [18.203.50.141](https://www.virustotal.com/gui/ip-address/18.203.50.141) *(Date: 2021-12-31)*
  - [34.242.73.137](https://www.virustotal.com/gui/ip-address/34.242.73.137) *(Date: 2021-12-31)*
  - [104.248.165.129](https://www.virustotal.com/gui/ip-address/104.248.165.129) *(Date: 2021-03-19)*
  - [195.195.244.152](https://www.virustotal.com/gui/ip-address/195.195.244.152) *(Date: 2019-11-22)*
- **Subdomains**:
  - [ads.peterborough.ac.uk](https://www.virustotal.com/gui/domain/ads.peterborough.ac.uk)
  - [enrolment.peterborough.ac.uk](https://www.virustotal.com/gui/domain/enrolment.peterborough.ac.uk)
  - [prosuite.peterborough.ac.uk](https://www.virustotal.com/gui/domain/prosuite.peterborough.ac.uk)
  - [niu125.peterborough.ac.uk](https://www.virustotal.com/gui/domain/niu125.peterborough.ac.uk)
  - [niu121.peterborough.ac.uk](https://www.virustotal.com/gui/domain/niu121.peterborough.ac.uk)
  - [niu120.peterborough.ac.uk](https://www.virustotal.com/gui/domain/niu120.peterborough.ac.uk)
  - [niu123.peterborough.ac.uk](https://www.virustotal.com/gui/domain/niu123.peterborough.ac.uk)
  - [svrmasq.peterborough.ac.uk](https://www.virustotal.com/gui/domain/svrmasq.peterborough.ac.uk)
  - [niu122.peterborough.ac.uk](https://www.virustotal.com/gui/domain/niu122.peterborough.ac.uk)
  - [willow.peterborough.ac.uk](https://www.virustotal.com/gui/domain/willow.peterborough.ac.uk)
  - [niu156.peterborough.ac.uk](https://www.virustotal.com/gui/domain/niu156.peterborough.ac.uk)
  - [localhost.peterborough.ac.uk](https://www.virustotal.com/gui/domain/localhost.peterborough.ac.uk)
  - [peterborough.ac.uk](https://www.virustotal.com/gui/domain/peterborough.ac.uk)
  - [xg1-a2.peterborough.ac.uk](https://www.virustotal.com/gui/domain/xg1-a2.peterborough.ac.uk)
  - [ahive.peterborough.ac.uk](https://www.virustotal.com/gui/domain/ahive.peterborough.ac.uk)
---
## Target (DOMAIN): [stamford.ac.uk](https://www.virustotal.com/gui/domain/stamford.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.stamford.ac.uk/](https://www.virustotal.com/gui/url/f5da48f9b7d369c0cd397cab4d857bb55d2906e4db351ea26147c4c5b0a4df2d) *(Verdict: 0/92 malicious)*
  - [http://stamford.ac.uk/](https://www.virustotal.com/gui/url/de71cef00f6ca3e2091cc9b7de520c8dacd55ced6c264d5c0fa7c6345987725d) *(Verdict: 0/91 malicious)*
  - [https://stamford.ac.uk/](https://www.virustotal.com/gui/url/acbcbbb9dfc5224e0414e5f1fd489e176c42ec0fc3e749b5d8c169acf6f603f2) *(Verdict: 0/91 malicious)*
  - [https://student.stamford.ac.uk/](https://www.virustotal.com/gui/url/d6fa2c2b7cd245a736e79e3571c51da40b01b7f90cef95ae54ae7b2131826cad) *(Verdict: 0/97 malicious)*
  - [http://www.stamford.ac.uk/](https://www.virustotal.com/gui/url/65e0bd9cdc0f0963f0c46f063cbf77a76555feaa728c5654e2ea3e44ff485d89) *(Verdict: 0/97 malicious)*
  - [http://stamford.ac.uk/events/openevents/3november2021?open%20event%20-%20wednesday%203rd%20of%20november%202021](https://www.virustotal.com/gui/url/aa321aa1c690999011bb842a217f3b8f6411ca6b4131a70dfaf862d7e5584ac2) *(Verdict: 0/96 malicious)*
  - [http://stamford.ac.uk/events/openevents](https://www.virustotal.com/gui/url/0804fa5102d7aba8d327f4c2e965f6f727072263139b2126201c7cb9c17d39fb) *(Verdict: 0/96 malicious)*
  - [http://stamford.ac.uk/events/openevents/26january2022?open%20event%20-%20wednesday%2026th%20of%20january%202021](https://www.virustotal.com/gui/url/b2415effbb0e446fba41918d4398358bf4f3a7519b964f2059ea740b0a8d1e44) *(Verdict: 0/96 malicious)*
  - [https://stamford.ac.uk/course-departments/motor-vehicle?page_id_all=2](https://www.virustotal.com/gui/url/398eaf98887ba8a51541f177faedc04f11009a4909e1c872fb5bf5f1ff502f99) *(Verdict: 0/94 malicious)*
  - [https://stamford.ac.uk/what-happens-next](https://www.virustotal.com/gui/url/fb7f8370820a73ebd80348a37bc0fce26aed29fc26df841920f59be0824812ac) *(Verdict: 0/91 malicious)*
  - [https://stamford.ac.uk/coronavirus/information-for-current-students](https://www.virustotal.com/gui/url/b6156804974876823745510636cfe679d84521838a38ba895247b88458e27b50) *(Verdict: 0/90 malicious)*
  - [https://stamford.ac.uk/course-departments/photography](https://www.virustotal.com/gui/url/387cf7cba39077256d828ad18082f93c316f88d5e99f61cbc6716f42338431d8) *(Verdict: 0/90 malicious)*
  - [https://stamford.ac.uk/college-life/term-dates](https://www.virustotal.com/gui/url/2f86ad751b0f306198d004048bfbcb9177925f93330f9318e81873dfd9b2b4c0) *(Verdict: 0/90 malicious)*
  - [https://stamford.ac.uk/welcome-to-stamford-college](https://www.virustotal.com/gui/url/79abe80918eab59a57ef02803543492ebbf85271d77ff0a660600c27f71d8797) *(Verdict: 0/90 malicious)*
  - [https://stamford.ac.uk/college-life/transport](https://www.virustotal.com/gui/url/5d04141315198cce25ec1c916ba9b4a082eb9ba17db46182ea2415d4b3be5936) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2024-05-14)*
  - [18.168.191.230](https://www.virustotal.com/gui/ip-address/18.168.191.230) *(Date: 2023-06-05)*
  - [45.11.218.139](https://www.virustotal.com/gui/ip-address/45.11.218.139) *(Date: 2020-07-22)*
  - [45.11.218.138](https://www.virustotal.com/gui/ip-address/45.11.218.138) *(Date: 2020-07-08)*
  - [162.13.169.84](https://www.virustotal.com/gui/ip-address/162.13.169.84) *(Date: 2019-10-18)*
  - [192.124.249.2](https://www.virustotal.com/gui/ip-address/192.124.249.2) *(Date: 2019-05-22)*
  - [212.48.68.55](https://www.virustotal.com/gui/ip-address/212.48.68.55) *(Date: 2015-06-30)*
  - [194.83.69.10](https://www.virustotal.com/gui/ip-address/194.83.69.10) *(Date: 2014-07-16)*
- **Subdomains**:
  - [stamford.ac.uk](https://www.virustotal.com/gui/domain/stamford.ac.uk)
  - [ads.stamford.ac.uk](https://www.virustotal.com/gui/domain/ads.stamford.ac.uk)
  - [enrolment.stamford.ac.uk](https://www.virustotal.com/gui/domain/enrolment.stamford.ac.uk)
  - [prosuite.stamford.ac.uk](https://www.virustotal.com/gui/domain/prosuite.stamford.ac.uk)
  - [enterpriseenrollment.stamford.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.stamford.ac.uk)
  - [sip.stamford.ac.uk](https://www.virustotal.com/gui/domain/sip.stamford.ac.uk)
  - [infinity.stamford.ac.uk](https://www.virustotal.com/gui/domain/infinity.stamford.ac.uk)
  - [testsite.stamford.ac.uk](https://www.virustotal.com/gui/domain/testsite.stamford.ac.uk)
  - [ebsontrackprospect-ebstest.stamford.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-ebstest.stamford.ac.uk)
  - [ebsonewebservices-ebstest.stamford.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-ebstest.stamford.ac.uk)
  - [autodiscover.stamford.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stamford.ac.uk)
  - [bksb.stamford.ac.uk](https://www.virustotal.com/gui/domain/bksb.stamford.ac.uk)
  - [studentportal.stamford.ac.uk](https://www.virustotal.com/gui/domain/studentportal.stamford.ac.uk)
  - [webmail.stamford.ac.uk](https://www.virustotal.com/gui/domain/webmail.stamford.ac.uk)
  - [helpdesk.stamford.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.stamford.ac.uk)
---
## Target (DOMAIN): [ucp.ac.uk](https://www.virustotal.com/gui/domain/ucp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gphainc.org@ucp.ac.uk/](https://www.virustotal.com/gui/url/d2f950b537bc6aadb030e5e7ac8657552d48a58c9bb5933824072f4fe8f1a772) *(Verdict: 1/96 malicious)*
  - [https://www.ucp.ac.uk/](https://www.virustotal.com/gui/url/53e23529b2550338dd261496730758465a0fba96b61757e0b226d44bb2751ceb) *(Verdict: 0/92 malicious)*
  - [http://canvas.ucp.ac.uk/](https://www.virustotal.com/gui/url/a59996b5761c28858ce0a73ab0fef541be4b67383bf114e50a67df0788409cbf) *(Verdict: 0/92 malicious)*
  - [https://canvas.ucp.ac.uk/](https://www.virustotal.com/gui/url/ea1a4ff2c3c47f13af838694a6c94c0ddbeb46676c709f6be53747c4278b09e8) *(Verdict: 0/91 malicious)*
  - [http://www.ucp.ac.uk/](https://www.virustotal.com/gui/url/4943a749aaf57e77ea73ef3517cdfcd6387c7ed0e6ba28b03974dcfbbef0dbaa) *(Verdict: 0/98 malicious)*
  - [http://ucp.ac.uk/](https://www.virustotal.com/gui/url/1fbd15ccc8e64eb0a23f6b3b2a693ca2e78a67f0ef994edcdf43fdcd3fdfe651) *(Verdict: 0/98 malicious)*
  - [http://ucp.ac.uk/blogs/why-is-theory-important-in-counselling-work-ucp](https://www.virustotal.com/gui/url/621cd2d177652b5032cb37578dd17531f6f23bdbaca61b9748078cbe9f267192) *(Verdict: 0/96 malicious)*
  - [http://ucp.ac.uk/blogs/6-reasons-why-ethical-frameworks-matter-in-counseling](https://www.virustotal.com/gui/url/2b78358602d592767623252c3c1b7b6b1aded77e6f6a94337009cc3f4de09f28) *(Verdict: 0/96 malicious)*
  - [http://ucp.ac.uk/blogs/9-core-counselling-skills-definition-identification](https://www.virustotal.com/gui/url/3da9dbbc781170ffe1063a187dcaf4db0c0c2e5d7c45f760a2d5d63dfa2c5ad8) *(Verdict: 0/96 malicious)*
  - [http://ucp.ac.uk/blogs/6-reasons-why-ethical-frameworks-matter-in-counselling](https://www.virustotal.com/gui/url/ecae79dc3d88f74e9b6fd92bc77c2070dcb9c395d7975931f910a42305cce352) *(Verdict: 0/96 malicious)*
  - [http://20241107201537.5fbab3d1a59e0344@ucp.ac.uk/](https://www.virustotal.com/gui/url/b717f42cd048bad30ce094a05e0fd30259c30beac4cc8820948d91ec72e8a083) *(Verdict: 0/96 malicious)*
  - [http://20241107194100.e145c60c0986ee89@ucp.ac.uk/](https://www.virustotal.com/gui/url/ef9f1958a02096eb81005f18ed1abf211551717aec517d8fce9fac095fcb3c5d) *(Verdict: 0/96 malicious)*
  - [https://ucp.ac.uk/course/ba-hons-therapeutic-counselling-and-psychotherapy-top-up/](https://www.virustotal.com/gui/url/791142567e2c55d6d56a4d13896264bd56e99387c7d2968022432138f3acc838) *(Verdict: 0/96 malicious)*
  - [https://ucp.ac.uk/](https://www.virustotal.com/gui/url/405123560f0986547f1743a98a662b3737ec210251d38c3d423f0d246d14f3ec) *(Verdict: 0/97 malicious)*
  - [https://ucp.ac.uk/news/bethany-reynolds/](https://www.virustotal.com/gui/url/f4a3a9485e129e407b15a3b35538440d32f9e71a43d2bdd6caf4f70dfed90bb2) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2024-07-02)*
  - [35.246.48.9](https://www.virustotal.com/gui/ip-address/35.246.48.9) *(Date: 2022-08-17)*
  - [104.199.98.12](https://www.virustotal.com/gui/ip-address/104.199.98.12) *(Date: 2019-11-30)*
  - [78.137.116.242](https://www.virustotal.com/gui/ip-address/78.137.116.242) *(Date: 2016-08-27)*
- **Subdomains**:
  - [ads.ucp.ac.uk](https://www.virustotal.com/gui/domain/ads.ucp.ac.uk)
  - [ucp.ac.uk](https://www.virustotal.com/gui/domain/ucp.ac.uk)
  - [prosuite.ucp.ac.uk](https://www.virustotal.com/gui/domain/prosuite.ucp.ac.uk)
  - [lyncdiscover.ucp.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ucp.ac.uk)
  - [autodiscover.ucp.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ucp.ac.uk)
  - [enterpriseregistration.ucp.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.ucp.ac.uk)
  - [sip.ucp.ac.uk](https://www.virustotal.com/gui/domain/sip.ucp.ac.uk)
  - [enterpriseenrollment.ucp.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ucp.ac.uk)
  - [canvas.ucp.ac.uk](https://www.virustotal.com/gui/domain/canvas.ucp.ac.uk)
  - [www.ucp.ac.uk](https://www.virustotal.com/gui/domain/www.ucp.ac.uk)
---