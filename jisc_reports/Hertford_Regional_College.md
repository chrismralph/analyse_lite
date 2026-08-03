# GTI Analysis Report
Generated on: 2026-07-31 13:09:28


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [hertreg.ac.uk](https://www.virustotal.com/gui/domain/hertreg.ac.uk), [herts-regional.ac.uk](https://www.virustotal.com/gui/domain/herts-regional.ac.uk), and [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk)

---

## I. Executive Summary

An in-depth risk analysis was conducted on infrastructure belonging to Hertfordshire Regional College, specifically focusing on the domains [hertreg.ac.uk](https://www.virustotal.com/gui/domain/hertreg.ac.uk), [herts-regional.ac.uk](https://www.virustotal.com/gui/domain/herts-regional.ac.uk), and [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk). 

All three apex domains currently carry a clean reputation score from major security vendors (`0/91` detection rate, categorized as **UNDETECTED** with a **NONE** threat severity rating). However, institutional infrastructure remains heavily targeted or abused by malicious actors. Threat intelligence telemetry reveals **5 high-conviction malicious binaries** that actively communicate with or reference services hosted across [hertreg.ac.uk](https://www.virustotal.com/gui/domain/hertreg.ac.uk) and [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk). Vendor detection rates for these binaries range from `40/68` up to `59/73`.

Key risk factors identified include:
1. **Communicating Payloads:** Executables executing from temporary directories (`AppData\Local\Temp`) and system subdirectories (`%windir%\SysWOW64`) contacting target domain infrastructure.
2. **Exposed High-Value Infrastructure:** Active subdomains hosting Identity and Access Management (IAM) systems ([adfs.hrc.ac.uk](https://www.virustotal.com/gui/domain/adfs.hrc.ac.uk), [shibboleth.hrc.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.hrc.ac.uk)), password management vaults ([passbolt.hrc.ac.uk](https://www.virustotal.com/gui/domain/passbolt.hrc.ac.uk)), and administrative portals ([spxportal.hrc.ac.uk](https://www.virustotal.com/gui/domain/spxportal.hrc.ac.uk), [gateway.hertreg.ac.uk](https://www.virustotal.com/gui/domain/gateway.hertreg.ac.uk)).

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated dataset provided, no specific threat actor groups (e.g., APT or ransomware affiliates) or formally named campaigns are explicitly associated with these IOCs.

However, analysis of the file paths (`AppData\Local\Temp\joyoch.exe`, `AppData\Local\Temp\ojqnmjfg.exe`, and `%windir%\SysWOW64\vhojcwxq\yzxhkdit.exe`) along with randomized executable naming conventions points to the following operational behaviors:
* **Automated Dropper & Commodity Malware Delivery:** The staging of executables in user `Temp` directories and execution from `SysWOW64` are hallmarks of commodity loaders/droppers (such as SmokeLoader, Amadey, or similar botnets).
* **Targeting/Abuse of Academic Networks:** Academic networks are frequently leveraged by threat actors for C2 infrastructure staging, phishing relay points, or proxy traffic due to their high bandwidth and complex network topologies.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation and Proactive Threat Hunting:**
   * Query SIEM/EDR logs for process creation events pointing to `%AppData%\Local\Temp\joyoch.exe`, `%AppData%\Local\Temp\ojqnmjfg.exe`, and `%windir%\SysWOW64\vhojcwxq\yzxhkdit.exe`.
   * Immediately isolate endpoints showing outbound network connections to [hertreg.ac.uk](https://www.virustotal.com/gui/domain/hertreg.ac.uk) or [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk) associated with non-browser, unsigned binaries.
2. **Access & Authentication Hardening:**
   * Audit authentication logs for single sign-on endpoints ([adfs.hrc.ac.uk](https://www.virustotal.com/gui/domain/adfs.hrc.ac.uk) and [shibboleth.hrc.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.hrc.ac.uk)) for anomalous login locations or password-spraying attempts.
   * Restrict external access to [passbolt.hrc.ac.uk](https://www.virustotal.com/gui/domain/passbolt.hrc.ac.uk) via IP whitelisting or corporate VPN/Zero-Trust Network Access (ZTNA).
3. **Network Boundary Controls:**
   * Ingest historical IP resolution indicators into network firewalls and perimeter monitoring tools.

### YARA Rule Syntax

```yara
rule Threat_Communicating_Binaries_HRC {
    meta:
        description = "Detects malicious executables communicating with or staging against HRC academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $path1 = "AppData\\Local\\Temp\\joyoch.exe" ascii wide
        $path2 = "AppData\\Local\\Temp\\ojqnmjfg.exe" ascii wide
        $path3 = "\\SysWOW64\\vhojcwxq\\yzxhkdit.exe" ascii wide
        $virus1 = "1e270d0189e864cdac278bfc339cc289" ascii wide
        $virus2 = "43aed09c378b91bdce87730aa0ec01b1" ascii wide
    condition:
        $mz at 0 and (any of ($path*) or any of ($virus*))
}
```

### Network Blocklist Candidates

#### Malicious/Associated IP Addresses
* [104.19.154.92](https://www.virustotal.com/gui/ip-address/104.19.154.92)
* [212.121.4.1](https://www.virustotal.com/gui/ip-address/212.121.4.1)
* [103.77.224.40](https://www.virustotal.com/gui/ip-address/103.77.224.40)
* [94.229.163.85](https://www.virustotal.com/gui/ip-address/94.229.163.85)
* [212.121.5.5](https://www.virustotal.com/gui/ip-address/212.121.5.5)
* [212.121.5.7](https://www.virustotal.com/gui/ip-address/212.121.5.7)
* [178.32.71.118](https://www.virustotal.com/gui/ip-address/178.32.71.118)
* [185.35.151.86](https://www.virustotal.com/gui/ip-address/185.35.151.86)

---

## IV. Key Threats Identified

The dataset reveals five malicious files communicating directly with target infrastructure endpoints. They have been categorized by detection severity and behavioral impact:

### High Severity Threats

1. **File:** [43aed09c378b91bdce87730aa0ec01b1.virus (e830ba1b1072...)](https://www.virustotal.com/gui/file/e830ba1b10726c2c94dfbd4893f9bb5d2a940bb7e72f2d0684d21196a2bf7ea1)
   * **Verdict:** 59/73 Security Vendors Flagged Malicious
   * **Target Communicated:** [hertreg.ac.uk](https://www.virustotal.com/gui/domain/hertreg.ac.uk)
   * **Analysis:** Highest vendor consensus payload in the dataset. Represents an active binary communicating directly with [hertreg.ac.uk](https://www.virustotal.com/gui/domain/hertreg.ac.uk), posing severe risk of compromise, execution, or C2 signaling.

2. **File:** [1e270d0189e864cdac278bfc339cc289.virus (5df05e322056...)](https://www.virustotal.com/gui/file/5df05e322056e243e6b19872ec215c6ad680cae8dd5051f191027b8af32ed008)
   * **Verdict:** 54/71 Security Vendors Flagged Malicious
   * **Target Communicated:** [hertreg.ac.uk](https://www.virustotal.com/gui/domain/hertreg.ac.uk)
   * **Analysis:** Critical detection rate executable establishing network relationships with institutional infrastructure.

3. **File:** [C:\Users\user\AppData\Local\Temp\ojqnmjfg.exe (13aadefdd191...)](https://www.virustotal.com/gui/file/13aadefdd191366d78948a56e277acb82e3e75df380dce2cfec8a7224f4cc256)
   * **Verdict:** 51/71 Security Vendors Flagged Malicious
   * **Target Communicated:** [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk)
   * **Path:** `C:\Users\user\AppData\Local\Temp\ojqnmjfg.exe`
   * **Analysis:** Staged within the user profile temporary directory (`Temp`), indicating execution via malicious attachment, web drop, or secondary stager.

4. **File:** [%windir%\SysWOW64\vhojcwxq\yzxhkdit.exe (50cf53414fa7...)](https://www.virustotal.com/gui/file/50cf53414fa7afbe5f7947feba07442ea23f1e2fde973e3088f3c19a0692ffa0)
   * **Verdict:** 47/72 Security Vendors Flagged Malicious
   * **Target Communicated:** [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk)
   * **Path:** `%windir%\SysWOW64\vhojcwxq\yzxhkdit.exe`
   * **Analysis:** Located in Windows system subdirectories (`SysWOW64`), demonstrating evasion techniques and potential privilege escalation or persistent installation.

5. **File:** [C:\Users\user\AppData\Local\Temp\joyoch.exe (1368304fde45...)](https://www.virustotal.com/gui/file/1368304fde45a3d053171ad7cf207e9c185a3d408834a03f32aba616866aa07e)
   * **Verdict:** 40/68 Security Vendors Flagged Malicious
   * **Target Communicated:** [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk)
   * **Path:** `C:\Users\user\AppData\Local\Temp\joyoch.exe`
   * **Analysis:** Executable dropped into local user temporary directories communicating out to [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk).

---

## V. Undetected/Benign Observations

### Primary Domains and Main Web Resources
The primary target domain names and associated web pages return completely benign verdicts across security vendor tests, demonstrating no direct malicious content hosted on the main pages themselves:
* **Apex Domains:** [hertreg.ac.uk](https://www.virustotal.com/gui/domain/hertreg.ac.uk) (`0/91`), [herts-regional.ac.uk](https://www.virustotal.com/gui/domain/herts-regional.ac.uk) (`0/91`), and [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk) (`0/91`).
* **Web Pages & Documents:**
  * [http://hertreg.ac.uk/](https://www.virustotal.com/gui/url/e305966a6aacbbb52e65e9f8ce89e6e7f2ff122ccb4f81793e29b99ef0fefa5f) (`0/92`)
  * [https://hertreg.ac.uk/](https://www.virustotal.com/gui/url/022f3c65f5bf35150e7224b720d597be464b7cfb6b58ed050a7707d40d2bca10) (`0/92`)
  * [https://hrc.ac.uk/](https://www.virustotal.com/gui/url/3f21001403d6e8e074576dfaee56b47a9f3b1b7cd666a19216337a266ba91ee6) (`0/92`)
  * [http://hrc.ac.uk/](https://www.virustotal.com/gui/url/2f78ebbcd13c06f69a68d76c94c7756a1e53109cf3a8f8ae5ea8142e87b07f96) (`0/92`)
  * [http://www.hrc.ac.uk/](https://www.virustotal.com/gui/url/bb283568cf436a8bcdc8e3ce9e3607318aa49affc2ad3ef0135ada520c25ac59) (`0/95`)
  * [https://parentportal.hrc.ac.uk/](https://www.virustotal.com/gui/url/586a3bb4b3ef5af5e16957d14e612195c4d0bb66bd7f19a527a3c43d2d640bce) (`0/98`)
  * [https://hrc.ac.uk/student-links/](https://www.virustotal.com/gui/url/7d1c3477a16217a66e81e0084a318c26d9ceda0c8b6726ba466d33dda6399b5d) (`0/97`)
  * [https://psweb.hrc.ac.uk/](https://www.virustotal.com/gui/url/5afbc6c1699beb95f6930cd10e336778be147d9a97b636dc663d35b29a1e4978) (`0/97`)
  * [https://hrc.ac.uk/subject-areas/](https://www.virustotal.com/gui/url/9b4ce301adced55ea4d188ea406d3e558d4fd7f94bede3e3081035c70f32576d) (`0/97`)
  * [https://hrc.ac.uk/images/Consolidated_Report_and_Financial_Statements_2023_-_FINAL_-_SIGNED_002.pdf](https://www.virustotal.com/gui/url/360f32532ac7c47670c26623447b9ece4f93d27a70256b982a6b9ba07280c007) (`0/96`)

### Infrastructure Subdomains
Analysis of identified subdomains reveals critical infrastructure services. While these domains are legitimate operational resources, their visibility emphasizes key attack vectors that security operations must safeguard:
* **DNS Services:** [brxdns.hertreg.ac.uk](https://www.virustotal.com/gui/domain/brxdns.hertreg.ac.uk), [wredns.hertreg.ac.uk](https://www.virustotal.com/gui/domain/wredns.hertreg.ac.uk), [brxdns01.hertreg.ac.uk](https://www.virustotal.com/gui/domain/brxdns01.hertreg.ac.uk), [wredns01.hertreg.ac.uk](https://www.virustotal.com/gui/domain/wredns01.hertreg.ac.uk)
* **Authentication & Identity Management:** [adfs.hrc.ac.uk](https://www.virustotal.com/gui/domain/adfs.hrc.ac.uk), [shibboleth.hrc.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.hrc.ac.uk), [federatedaccess2.hrc.ac.uk](https://www.virustotal.com/gui/domain/federatedaccess2.hrc.ac.uk)
* **Credential Vaulting & Secrets Management:** [passbolt.hrc.ac.uk](https://www.virustotal.com/gui/domain/passbolt.hrc.ac.uk)
* **Remote Management & Gateway Portals:** [gateway.hertreg.ac.uk](https://www.virustotal.com/gui/domain/gateway.hertreg.ac.uk), [ftp.hertreg.ac.uk](https://www.virustotal.com/gui/domain/ftp.hertreg.ac.uk), [brxutm01.hrc.ac.uk](https://www.virustotal.com/gui/domain/brxutm01.hrc.ac.uk), [spxportal.hrc.ac.uk](https://www.virustotal.com/gui/domain/spxportal.hrc.ac.uk), [userportal.hrc.ac.uk](https://www.virustotal.com/gui/domain/userportal.hrc.ac.uk)
* **Internal Services & IT Helpdesk:** [casper.hrc.ac.uk](https://www.virustotal.com/gui/domain/casper.hrc.ac.uk), [wresnipeit.hrc.ac.uk](https://www.virustotal.com/gui/domain/wresnipeit.hrc.ac.uk), [tla.hrc.ac.uk](https://www.virustotal.com/gui/domain/tla.hrc.ac.uk), [applicationportal.hrc.ac.uk](https://www.virustotal.com/gui/domain/applicationportal.hrc.ac.uk), [ithelpdesk.hrc.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.hrc.ac.uk), [sip.hrc.ac.uk](https://www.virustotal.com/gui/domain/sip.hrc.ac.uk), [studentnet.hrc.ac.uk](https://www.virustotal.com/gui/domain/studentnet.hrc.ac.uk), [www.hertreg.ac.uk](https://www.virustotal.com/gui/domain/www.hertreg.ac.uk), [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk)

---

## Target (DOMAIN): [hertreg.ac.uk](https://www.virustotal.com/gui/domain/hertreg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hertreg.ac.uk/](https://www.virustotal.com/gui/url/e305966a6aacbbb52e65e9f8ce89e6e7f2ff122ccb4f81793e29b99ef0fefa5f) *(Verdict: 0/92 malicious)*
  - [https://hertreg.ac.uk/](https://www.virustotal.com/gui/url/022f3c65f5bf35150e7224b720d597be464b7cfb6b58ed050a7707d40d2bca10) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [1e270d0189e864cdac278bfc339cc289.virus (5df05e322056...)](https://www.virustotal.com/gui/file/5df05e322056e243e6b19872ec215c6ad680cae8dd5051f191027b8af32ed008) *(Verdict: 54/71 malicious)*
  - [43aed09c378b91bdce87730aa0ec01b1.virus (e830ba1b1072...)](https://www.virustotal.com/gui/file/e830ba1b10726c2c94dfbd4893f9bb5d2a940bb7e72f2d0684d21196a2bf7ea1) *(Verdict: 59/73 malicious)*
- **Subdomains**:
  - [brxdns.hertreg.ac.uk](https://www.virustotal.com/gui/domain/brxdns.hertreg.ac.uk)
  - [wredns.hertreg.ac.uk](https://www.virustotal.com/gui/domain/wredns.hertreg.ac.uk)
  - [ftp.hertreg.ac.uk](https://www.virustotal.com/gui/domain/ftp.hertreg.ac.uk)
  - [gateway.hertreg.ac.uk](https://www.virustotal.com/gui/domain/gateway.hertreg.ac.uk)
  - [brxdns01.hertreg.ac.uk](https://www.virustotal.com/gui/domain/brxdns01.hertreg.ac.uk)
  - [wredns01.hertreg.ac.uk](https://www.virustotal.com/gui/domain/wredns01.hertreg.ac.uk)
  - [www.hertreg.ac.uk](https://www.virustotal.com/gui/domain/www.hertreg.ac.uk)
---
## Target (DOMAIN): [herts-regional.ac.uk](https://www.virustotal.com/gui/domain/herts-regional.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hrc.ac.uk/](https://www.virustotal.com/gui/url/3f21001403d6e8e074576dfaee56b47a9f3b1b7cd666a19216337a266ba91ee6) *(Verdict: 0/92 malicious)*
  - [http://hrc.ac.uk/](https://www.virustotal.com/gui/url/2f78ebbcd13c06f69a68d76c94c7756a1e53109cf3a8f8ae5ea8142e87b07f96) *(Verdict: 0/92 malicious)*
  - [http://www.hrc.ac.uk/](https://www.virustotal.com/gui/url/bb283568cf436a8bcdc8e3ce9e3607318aa49affc2ad3ef0135ada520c25ac59) *(Verdict: 0/95 malicious)*
  - [https://parentportal.hrc.ac.uk/](https://www.virustotal.com/gui/url/586a3bb4b3ef5af5e16957d14e612195c4d0bb66bd7f19a527a3c43d2d640bce) *(Verdict: 0/98 malicious)*
  - [https://hrc.ac.uk/student-links/](https://www.virustotal.com/gui/url/7d1c3477a16217a66e81e0084a318c26d9ceda0c8b6726ba466d33dda6399b5d) *(Verdict: 0/97 malicious)*
  - [https://psweb.hrc.ac.uk/](https://www.virustotal.com/gui/url/5afbc6c1699beb95f6930cd10e336778be147d9a97b636dc663d35b29a1e4978) *(Verdict: 0/97 malicious)*
  - [https://hrc.ac.uk/subject-areas/](https://www.virustotal.com/gui/url/9b4ce301adced55ea4d188ea406d3e558d4fd7f94bede3e3081035c70f32576d) *(Verdict: 0/97 malicious)*
  - [https://hrc.ac.uk/images/Consolidated_Report_and_Financial_Statements_2023_-_FINAL_-_SIGNED_002.pdf](https://www.virustotal.com/gui/url/360f32532ac7c47670c26623447b9ece4f93d27a70256b982a6b9ba07280c007) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\joyoch.exe (1368304fde45...)](https://www.virustotal.com/gui/file/1368304fde45a3d053171ad7cf207e9c185a3d408834a03f32aba616866aa07e) *(Verdict: 40/68 malicious)*
  - [C:\Users\user\AppData\Local\Temp\ojqnmjfg.exe (13aadefdd191...)](https://www.virustotal.com/gui/file/13aadefdd191366d78948a56e277acb82e3e75df380dce2cfec8a7224f4cc256) *(Verdict: 51/71 malicious)*
  - [%windir%\SysWOW64\vhojcwxq\yzxhkdit.exe (50cf53414fa7...)](https://www.virustotal.com/gui/file/50cf53414fa7afbe5f7947feba07442ea23f1e2fde973e3088f3c19a0692ffa0) *(Verdict: 47/72 malicious)*
- **IP / Domain Resolutions**:
  - [104.19.154.92](https://www.virustotal.com/gui/ip-address/104.19.154.92) *(Date: 2024-07-05)*
  - [212.121.4.1](https://www.virustotal.com/gui/ip-address/212.121.4.1) *(Date: 2021-11-20)*
  - [103.77.224.40](https://www.virustotal.com/gui/ip-address/103.77.224.40) *(Date: 2019-11-10)*
  - [94.229.163.85](https://www.virustotal.com/gui/ip-address/94.229.163.85) *(Date: 2019-04-17)*
  - [212.121.5.5](https://www.virustotal.com/gui/ip-address/212.121.5.5) *(Date: 2017-02-09)*
  - [212.121.5.7](https://www.virustotal.com/gui/ip-address/212.121.5.7) *(Date: 2016-10-11)*
  - [178.32.71.118](https://www.virustotal.com/gui/ip-address/178.32.71.118) *(Date: 2016-05-27)*
  - [185.35.151.86](https://www.virustotal.com/gui/ip-address/185.35.151.86) *(Date: 2015-02-13)*
- **Subdomains**:
  - [casper.hrc.ac.uk](https://www.virustotal.com/gui/domain/casper.hrc.ac.uk)
  - [hrc.ac.uk](https://www.virustotal.com/gui/domain/hrc.ac.uk)
  - [wresnipeit.hrc.ac.uk](https://www.virustotal.com/gui/domain/wresnipeit.hrc.ac.uk)
  - [passbolt.hrc.ac.uk](https://www.virustotal.com/gui/domain/passbolt.hrc.ac.uk)
  - [tla.hrc.ac.uk](https://www.virustotal.com/gui/domain/tla.hrc.ac.uk)
  - [applicationportal.hrc.ac.uk](https://www.virustotal.com/gui/domain/applicationportal.hrc.ac.uk)
  - [federatedaccess2.hrc.ac.uk](https://www.virustotal.com/gui/domain/federatedaccess2.hrc.ac.uk)
  - [ithelpdesk.hrc.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.hrc.ac.uk)
  - [shibboleth.hrc.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.hrc.ac.uk)
  - [sip.hrc.ac.uk](https://www.virustotal.com/gui/domain/sip.hrc.ac.uk)
  - [adfs.hrc.ac.uk](https://www.virustotal.com/gui/domain/adfs.hrc.ac.uk)
  - [brxutm01.hrc.ac.uk](https://www.virustotal.com/gui/domain/brxutm01.hrc.ac.uk)
  - [spxportal.hrc.ac.uk](https://www.virustotal.com/gui/domain/spxportal.hrc.ac.uk)
  - [studentnet.hrc.ac.uk](https://www.virustotal.com/gui/domain/studentnet.hrc.ac.uk)
  - [userportal.hrc.ac.uk](https://www.virustotal.com/gui/domain/userportal.hrc.ac.uk)
---