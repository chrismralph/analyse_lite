# GTI Analysis Report
Generated on: 2026-07-31 13:01:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report presents an in-depth Cyber Threat Intelligence (CTI) assessment of two primary target academic domains: [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk) and [wearside.ac.uk](https://www.virustotal.com/gui/domain/wearside.ac.uk). 

While both root domains maintain an official vendor verdict of **UNDETECTED** (0/91 malicious detections), advanced telemetry analysis reveals significant secondary risk associated with [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk). Specifically, multiple high-severity malicious executables have been observed actively communicating with infrastructure belonging to [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk). This pattern suggests that academic web endpoints or subdomains may be compromised or exploited as dead-drop resolvers, command-and-control (C2) fallback nodes, or payload hosts by cybercriminals seeking to abuse legitimate domain reputation to bypass secure web gateways (SWGs).

In contrast, [wearside.ac.uk](https://www.virustotal.com/gui/domain/wearside.ac.uk) demonstrates a clean security posture with no associated malicious communications, subdomains, or file interactions recorded.

---

## II. Threat Actors and Campaigns

While no specific named Advanced Persistent Threat (APT) group or tracked campaign identifier is explicitly assigned in the raw telemetry, the execution paths and behavior profiles of the communicating malware binaries reveal distinct threat patterns:

1. **Abuse of Academic Domain Reputation**: Malware operators frequently leverage compromised educational servers (such as those under [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk)) to host malicious payloads or relay C2 traffic. Educational domains often benefit from default trust in corporate web filtering configurations, enabling payloads to evade perimeter security.
2. **Commodity Droppers & Loaders Execution Patterns**:
   - Execution from temporary directories (e.g., [C:\Users\<USER>\AppData\Local\Temp\kmhngtd.exe (097081a66498...)](https://www.virustotal.com/gui/file/097081a664984d20f8a4bf8b965bf797805da87827c1353b06b12494404c4179)) indicates initial access via phishing attachments, drive-by downloads, or malicious email links.
   - Persistence and deployment into system subdirectories (e.g., [c:\windows\syswow64\syhhohvk\wjxaccan.exe (4937c94f17e8...)](https://www.virustotal.com/gui/file/4937c94f17e874964273656c0bb156bca39991ebce731df053d3404ccb56862d)) demonstrate attempts to blend into standard Windows 32-bit subsystem directories on 64-bit hosts (`SysWOW64`), a common tactic seen in trojanized loaders and stealer malware campaigns.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Threat Hunting & Containment**:
   - Query Endpoint Detection and Response (EDR) platforms immediately for file names, execution paths, and hashes matching [c:\windows\syswow64\syhhohvk\wjxaccan.exe (4937c94f17e8...)](https://www.virustotal.com/gui/file/4937c94f17e874964273656c0bb156bca39991ebce731df053d3404ccb56862d), [9ed5aa572b1ae92e2df8eb0880420457 (9dbc9be06a77...)](https://www.virustotal.com/gui/file/9dbc9be06a7716846ad84a7345bc6982f7d8a5e3ff472ec66db349ae612cd97c), and [C:\Users\<USER>\AppData\Local\Temp\kmhngtd.exe (097081a66498...)](https://www.virustotal.com/gui/file/097081a664984d20f8a4bf8b965bf797805da87827c1353b06b12494404c4179).
   - Terminate processes executing out of random subdirectories under `%WINDIR%\SysWOW64\` or `%LOCALAPPDATA%\Temp\`.

2. **Web Server Audit & Incident Response for Darlington Infrastructure**:
   - Perform a forensic compromise assessment on web servers hosting [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk) resources—specifically inspecting the directory structure behind [https://darlington.ac.uk/courses/](https://www.virustotal.com/gui/url/2a2953f3d0183e5b285c285a7814c9a9e601f569e53702e02598031e6ee67b61) (which recorded a 1/97 vendor detection).
   - Audit web server access logs for anomalous POST requests or file upload attempts corresponding to the historic IP resolutions [5.134.10.140](https://www.virustotal.com/gui/ip-address/5.134.10.140) and [162.13.114.105](https://www.virustotal.com/gui/ip-address/162.13.114.105).

3. **Subdomain Attack Surface Management**:
   - Review DNS configurations for public-facing subdomains such as [dcbksb.darlington.ac.uk](https://www.virustotal.com/gui/domain/dcbksb.darlington.ac.uk), [idp.darlington.ac.uk](https://www.virustotal.com/gui/domain/idp.darlington.ac.uk), and [intranet.darlington.ac.uk](https://www.virustotal.com/gui/domain/intranet.darlington.ac.uk) to ensure multi-factor authentication (MFA) enforcement and prevent unauthorized external access.

---

### YARA Detection Rules

```yara
rule Threat_Win32_Communicating_Payload_A {
    meta:
        description = "Detects high-detection binary communicating with academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash_reference = "4937c94f17e874964273656c0bb156bca39991ebce731df053d3404ccb56862d"
    strings:
        $mz = "MZ"
        $path_fragment = "syhhohvk\\wjxaccan.exe" ascii wide NOCASE
    condition:
        uint16(0) == 0x5A4D and $path_fragment
}

rule Threat_Win32_Communicating_Payload_B {
    meta:
        description = "Detects malicious executable executing from local user temp directory"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash_reference = "097081a664984d20f8a4bf8b965bf797805da87827c1353b06b12494404c4179"
    strings:
        $mz = "MZ"
        $temp_filename = "kmhngtd.exe" ascii wide NOCASE
    condition:
        uint16(0) == 0x5A4D and $temp_filename
}
```

---

### Network Blocklist Candidates

**Malicious / Suspicious URLs & Domains**:
- [https://darlington.ac.uk/courses/](https://www.virustotal.com/gui/url/2a2953f3d0183e5b285c285a7814c9a9e601f569e53702e02598031e6ee67b61) *(1/97 Security Vendor Flag)*

**Historical IP Resolution Blocklist Candidates**:
- [5.134.10.140](https://www.virustotal.com/gui/ip-address/5.134.10.140) *(Resolved 2019-10-28)*
- [162.13.114.105](https://www.virustotal.com/gui/ip-address/162.13.114.105) *(Resolved 2014-09-16)*

---

## IV. Key Threats Identified

The following malicious files have been identified as communicating with [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk), ranked by severity:

### Critical Severity Threats

1. **[c:\windows\syswow64\syhhohvk\wjxaccan.exe (4937c94f17e8...)](https://www.virustotal.com/gui/file/4937c94f17e874964273656c0bb156bca39991ebce731df053d3404ccb56862d)**
   - **Verdict**: 60/75 Malicious Vendors
   - **Path**: `c:\windows\syswow64\syhhohvk\wjxaccan.exe`
   - **Analysis**: Extremely high detection score. This payload attempts to masquerade inside Windows system directories using randomized folder/file naming structures (`syhhohvk\wjxaccan.exe`). Its communications with [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk) indicate C2 beaconing or payload retrieval activity.

2. **[9ed5aa572b1ae92e2df8eb0880420457 (9dbc9be06a77...)](https://www.virustotal.com/gui/file/9dbc9be06a7716846ad84a7345bc6982f7d8a5e3ff472ec66db349ae612cd97c)**
   - **Verdict**: 60/74 Malicious Vendors
   - **Analysis**: High-confidence malicious binary associated with widespread detection across security controls. Represents a severe operational risk if present within an enterprise network environment.

### High Severity Threats

3. **[C:\Users\<USER>\AppData\Local\Temp\kmhngtd.exe (097081a66498...)](https://www.virustotal.com/gui/file/097081a664984d20f8a4bf8b965bf797805da87827c1353b06b12494404c4179)**
   - **Verdict**: 48/73 Malicious Vendors
   - **Path**: `C:\Users\<USER>\AppData\Local\Temp\kmhngtd.exe`
   - **Analysis**: Active dropper or initial payload staged in the local user temporary directory. Demonstrates clear indicators of compromise (IoCs) consistent with malware delivery via web browsers or malicious document macros.

4. **[f00abd6849453165ace70e2b434606f5 (1e19ac855020...)](https://www.virustotal.com/gui/file/1e19ac855020b9d3f28d61b2164c0a3598aae869a58cf418ec10d6fe5b3ff0ce)**
   - **Verdict**: 27/46 Malicious Vendors
   - **Analysis**: Confirmed malicious executable linked to network interaction with the target domain.

---

## V. Undetected/Benign Observations

### 1. Primary Target Domains & Subdomains
- **[wearside.ac.uk](https://www.virustotal.com/gui/domain/wearside.ac.uk)**: Assessed as completely benign and undetected (0/91 vendors flagging). No malicious communication channels or file associations were detected.
- **[darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk)** (Domain root): Maintains a 0/91 direct security vendor detection score. However, risk is elevated due to communicating payloads analyzed in Section IV.
- **Academic Portal Infrastructure**: Key web services and administrative subdomains registered under [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk) show no active vendor flags:
  - Enterprise SSO / Authentication: [idp.darlington.ac.uk](https://www.virustotal.com/gui/domain/idp.darlington.ac.uk), [msoid.darlington.ac.uk](https://www.virustotal.com/gui/domain/msoid.darlington.ac.uk), [autodiscover.darlington.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.darlington.ac.uk)
  - Student & Internal Services: [my.darlington.ac.uk](https://www.virustotal.com/gui/url/b8f05500abfefaf0ad5144481a96fb6384727e47faa349cfaf3b47d65606481d), [intranet.darlington.ac.uk](https://www.virustotal.com/gui/domain/intranet.darlington.ac.uk), [itservicedesk.darlington.ac.uk](https://www.virustotal.com/gui/domain/itservicedesk.darlington.ac.uk), [reportandsupport.darlington.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.darlington.ac.uk), [dcnet.darlington.ac.uk](https://www.virustotal.com/gui/domain/dcnet.darlington.ac.uk), [dcbksb.darlington.ac.uk](https://www.virustotal.com/gui/domain/dcbksb.darlington.ac.uk), [fe.darlington.ac.uk](https://www.virustotal.com/gui/domain/fe.darlington.ac.uk), [courses.darlington.ac.uk](https://www.virustotal.com/gui/domain/courses.darlington.ac.uk), [folders.darlington.ac.uk](https://www.virustotal.com/gui/domain/folders.darlington.ac.uk), [sip.darlington.ac.uk](https://www.virustotal.com/gui/domain/sip.darlington.ac.uk), [lyncdiscover.darlington.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.darlington.ac.uk), and [localhost.darlington.ac.uk](https://www.virustotal.com/gui/domain/localhost.darlington.ac.uk).

### 2. Verified Benign Web Endpoint Resources
Standard public web pages on [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk) exhibit no security engine flags (0/91 to 0/96 vendor scores):
- [http://www.darlington.ac.uk/](https://www.virustotal.com/gui/url/c0749cda295f197c4fc4ef43c3a7a1d3f9a8ac8d00fd1ae509503357028c46ad)
- [http://darlington.ac.uk/](https://www.virustotal.com/gui/url/4f1245076c4bf65f92607fbdbc4af656a31b56cd40a8ff2cffe2cab9e9413961)
- [https://darlington.ac.uk/](https://www.virustotal.com/gui/url/8bc14516a3df0c96cf9046ef385592a18458b85f55bbfa191489c59a282e0b17)
- [https://darlington.ac.uk/school-leavers/](https://www.virustotal.com/gui/url/066b358293430bda7f6788a21a51161608617632ace2804f6e22a048b3826198)
- [https://darlington.ac.uk/about/](https://www.virustotal.com/gui/url/8632b9390e642538c32beff15aac52205d1596392419c493df3b7bccdf546a07)
- [https://darlington.ac.uk/?id=21](https://www.virustotal.com/gui/url/d56853484a752979c31c67f87895aa562c13224816b979f3c62d2b3433280007)
- [https://darlington.ac.uk/about/college-policies-and-information/](https://www.virustotal.com/gui/url/f4d1b498b3689a44aa99322460c2448d51d09393b8b59945fc947b86de812071)
- [https://darlington.ac.uk/course/177819/pre-entry-level-esol-study-programme/](https://www.virustotal.com/gui/url/20cef4e2c6f38f2e4c03f6b743c39d5aed68046c0973b6e2405d52bf5ec61c88)
- [https://darlington.ac.uk/courses/apply/](https://www.virustotal.com/gui/url/93d7c6546d41109e46d42e2e3070d5f381a764c047dd2c3247daf4e2468c1b55)
- [https://darlington.ac.uk/course-search/?category=2](https://www.virustotal.com/gui/url/7bddc3d0242b59cf1663ae4a65bec821775c3f97013b4bb169e37b85884bd0cc)
- [https://darlington.ac.uk/about/principals-welcome/corporate-social-responsibility/](https://www.virustotal.com/gui/url/e937bfd5b5d346aef7f767186f8717ebfb3b45b2089901fa2902418176a91094)
- [https://darlington.ac.uk/life-at-darlington-college/why-choose-darlington-college/the-campus/](https://www.virustotal.com/gui/url/a4ee814bdc4c4d49ff91ab4367d74cc36a27a43288ccd68b9c4bce7aca853ffd)
- [https://darlington.ac.uk/courses/important-dates/enrolment/](https://www.virustotal.com/gui/url/8acab5234ba771f34f9088d3f1ec7a93ba5a3181f33321b50e0c1f884f925dd9)

### 3. Undetected File Artifacts
- **[db0735e8c84d654c2a6ccc39189bd2fb.virus (bdeb6a2d7b57...)](https://www.virustotal.com/gui/file/bdeb6a2d7b570b6136e4c9a769f85082b2158778f223654caacdbd412f645f74)**
  - **Verdict**: 0/55 Malicious Vendors
  - **Analysis**: Despite carrying a `.virus` file extension, current security vendor signature databases categorize this file as benign or undetected. Continuous monitoring is recommended to ensure vendor signatures do not re-classify this artifact upon further dynamic sandbox analysis.

---

## Target (DOMAIN): [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://darlington.ac.uk/courses/](https://www.virustotal.com/gui/url/2a2953f3d0183e5b285c285a7814c9a9e601f569e53702e02598031e6ee67b61) *(Verdict: 1/97 malicious)*
  - [http://www.darlington.ac.uk/](https://www.virustotal.com/gui/url/c0749cda295f197c4fc4ef43c3a7a1d3f9a8ac8d00fd1ae509503357028c46ad) *(Verdict: 0/91 malicious)*
  - [http://darlington.ac.uk/](https://www.virustotal.com/gui/url/4f1245076c4bf65f92607fbdbc4af656a31b56cd40a8ff2cffe2cab9e9413961) *(Verdict: 0/93 malicious)*
  - [https://darlington.ac.uk/](https://www.virustotal.com/gui/url/8bc14516a3df0c96cf9046ef385592a18458b85f55bbfa191489c59a282e0b17) *(Verdict: 0/93 malicious)*
  - [https://darlington.ac.uk/school-leavers/](https://www.virustotal.com/gui/url/066b358293430bda7f6788a21a51161608617632ace2804f6e22a048b3826198) *(Verdict: 0/95 malicious)*
  - [https://my.darlington.ac.uk/](https://www.virustotal.com/gui/url/b8f05500abfefaf0ad5144481a96fb6384727e47faa349cfaf3b47d65606481d) *(Verdict: 0/95 malicious)*
  - [https://darlington.ac.uk/about/](https://www.virustotal.com/gui/url/8632b9390e642538c32beff15aac52205d1596392419c493df3b7bccdf546a07) *(Verdict: 0/94 malicious)*
  - [https://darlington.ac.uk/?id=21](https://www.virustotal.com/gui/url/d56853484a752979c31c67f87895aa562c13224816b979f3c62d2b3433280007) *(Verdict: 0/96 malicious)*
  - [https://darlington.ac.uk/about/college-policies-and-information/](https://www.virustotal.com/gui/url/f4d1b498b3689a44aa99322460c2448d51d09393b8b59945fc947b86de812071) *(Verdict: 0/96 malicious)*
  - [https://darlington.ac.uk/course/177819/pre-entry-level-esol-study-programme/](https://www.virustotal.com/gui/url/20cef4e2c6f38f2e4c03f6b743c39d5aed68046c0973b6e2405d52bf5ec61c88) *(Verdict: 0/96 malicious)*
  - [https://darlington.ac.uk/courses/apply/](https://www.virustotal.com/gui/url/93d7c6546d41109e46d42e2e3070d5f381a764c047dd2c3247daf4e2468c1b55) *(Verdict: 0/96 malicious)*
  - [https://darlington.ac.uk/course-search/?category=2](https://www.virustotal.com/gui/url/7bddc3d0242b59cf1663ae4a65bec821775c3f97013b4bb169e37b85884bd0cc) *(Verdict: 0/96 malicious)*
  - [https://darlington.ac.uk/about/principals-welcome/corporate-social-responsibility/](https://www.virustotal.com/gui/url/e937bfd5b5d346aef7f767186f8717ebfb3b45b2089901fa2902418176a91094) *(Verdict: 0/96 malicious)*
  - [https://darlington.ac.uk/life-at-darlington-college/why-choose-darlington-college/the-campus/](https://www.virustotal.com/gui/url/a4ee814bdc4c4d49ff91ab4367d74cc36a27a43288ccd68b9c4bce7aca853ffd) *(Verdict: 0/96 malicious)*
  - [https://darlington.ac.uk/courses/important-dates/enrolment/](https://www.virustotal.com/gui/url/8acab5234ba771f34f9088d3f1ec7a93ba5a3181f33321b50e0c1f884f925dd9) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\kmhngtd.exe (097081a66498...)](https://www.virustotal.com/gui/file/097081a664984d20f8a4bf8b965bf797805da87827c1353b06b12494404c4179) *(Verdict: 48/73 malicious)*
  - [f00abd6849453165ace70e2b434606f5 (1e19ac855020...)](https://www.virustotal.com/gui/file/1e19ac855020b9d3f28d61b2164c0a3598aae869a58cf418ec10d6fe5b3ff0ce) *(Verdict: 27/46 malicious)*
  - [c:\windows\syswow64\syhhohvk\wjxaccan.exe (4937c94f17e8...)](https://www.virustotal.com/gui/file/4937c94f17e874964273656c0bb156bca39991ebce731df053d3404ccb56862d) *(Verdict: 60/75 malicious)*
  - [9ed5aa572b1ae92e2df8eb0880420457 (9dbc9be06a77...)](https://www.virustotal.com/gui/file/9dbc9be06a7716846ad84a7345bc6982f7d8a5e3ff472ec66db349ae612cd97c) *(Verdict: 60/74 malicious)*
  - [db0735e8c84d654c2a6ccc39189bd2fb.virus (bdeb6a2d7b57...)](https://www.virustotal.com/gui/file/bdeb6a2d7b570b6136e4c9a769f85082b2158778f223654caacdbd412f645f74) *(Verdict: 0/55 malicious)*
- **IP / Domain Resolutions**:
  - [5.134.10.140](https://www.virustotal.com/gui/ip-address/5.134.10.140) *(Date: 2019-10-28)*
  - [162.13.114.105](https://www.virustotal.com/gui/ip-address/162.13.114.105) *(Date: 2014-09-16)*
- **Subdomains**:
  - [dcbksb.darlington.ac.uk](https://www.virustotal.com/gui/domain/dcbksb.darlington.ac.uk)
  - [darlington.ac.uk](https://www.virustotal.com/gui/domain/darlington.ac.uk)
  - [reportandsupport.darlington.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.darlington.ac.uk)
  - [itservicedesk.darlington.ac.uk](https://www.virustotal.com/gui/domain/itservicedesk.darlington.ac.uk)
  - [courses.darlington.ac.uk](https://www.virustotal.com/gui/domain/courses.darlington.ac.uk)
  - [autodiscover.darlington.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.darlington.ac.uk)
  - [msoid.darlington.ac.uk](https://www.virustotal.com/gui/domain/msoid.darlington.ac.uk)
  - [sip.darlington.ac.uk](https://www.virustotal.com/gui/domain/sip.darlington.ac.uk)
  - [lyncdiscover.darlington.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.darlington.ac.uk)
  - [localhost.darlington.ac.uk](https://www.virustotal.com/gui/domain/localhost.darlington.ac.uk)
  - [folders.darlington.ac.uk](https://www.virustotal.com/gui/domain/folders.darlington.ac.uk)
  - [intranet.darlington.ac.uk](https://www.virustotal.com/gui/domain/intranet.darlington.ac.uk)
  - [idp.darlington.ac.uk](https://www.virustotal.com/gui/domain/idp.darlington.ac.uk)
  - [fe.darlington.ac.uk](https://www.virustotal.com/gui/domain/fe.darlington.ac.uk)
  - [dcnet.darlington.ac.uk](https://www.virustotal.com/gui/domain/dcnet.darlington.ac.uk)
---
## Target (DOMAIN): [wearside.ac.uk](https://www.virustotal.com/gui/domain/wearside.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---