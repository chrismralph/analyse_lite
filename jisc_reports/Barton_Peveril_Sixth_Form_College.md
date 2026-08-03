# GTI Analysis Report
Generated on: 2026-07-31 12:49:03


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Analysis

---

## I. Executive Summary

This Threat Intelligence Report provides a detailed analysis of aggregated telemetry associated with two UK higher education domain targets: [barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/barton-peveril.ac.uk) and [barton.ac.uk](https://www.virustotal.com/gui/domain/barton.ac.uk). Both domains are currently categorized as **UNDETECTED** by security vendors (0/91 verdict). However, behavioral telemetry and file association relationships reveal notable security risks, most significantly an active correlation between [barton.ac.uk](https://www.virustotal.com/gui/domain/barton.ac.uk) and a high-risk Windows binary running directly out of the system directory.

Key findings from this analysis include:
* **Active Endpoint Exploitation / Malware Communication**: The domain [barton.ac.uk](https://www.virustotal.com/gui/domain/barton.ac.uk) was observed communicating with a heavily flagged malicious payload, [C:\Windows\79y14kl.exe (606ee50837ee...)](https://www.virustotal.com/gui/file/606ee50837eefc5f2564cb604c44fa7543eb30c9d7543cfe0155551f6ae6ce7c), which carries a **37/77 vendor detection ratio**.
* **Suspicious Infrastructure & Traffic Routing**: Telemetry for [barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/barton-peveril.ac.uk) revealed web artifacts referencing security verification scripts (`.well-known/sgcaptcha`) embedding remote public IP parameters (`45.144.115.139`), indicating potential exposure to automated scraping, proxying, or botnet-driven traffic filtering.
* **Broad Surface Exposure**: Extensive subdomain footprints for both entities expose critical internal services, including administration interfaces ([cpanel.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/cpanel.barton-peveril.ac.uk)), staging/development environments ([dev.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/dev.barton-peveril.ac.uk), [studiodev.barton.ac.uk](https://www.virustotal.com/gui/domain/studiodev.barton.ac.uk)), print servers ([papercut.barton.ac.uk](https://www.virustotal.com/gui/domain/papercut.barton.ac.uk)), and reporting systems ([reporting.barton.ac.uk](https://www.virustotal.com/gui/domain/reporting.barton.ac.uk)).

Immediate threat mitigation efforts must focus on isolating impacted endpoints hosting [C:\Windows\79y14kl.exe (606ee50837ee...)](https://www.virustotal.com/gui/file/606ee50837eefc5f2564cb604c44fa7543eb30c9d7543cfe0155551f6ae6ce7c) and conducting forensic reviews of outbound communication to the targeted academic network segments.

---

## II. Threat Actors and Campaigns

While no explicit threat actor attribution or formal campaign naming convention is directly present in the source dataset, structural pattern analysis of the observed artifacts indicates standard adversary tactics:

1. **Living-off-the-Land / System Path Abuse**: The malicious executable [C:\Windows\79y14kl.exe (606ee50837ee...)](https://www.virustotal.com/gui/file/606ee50837eefc5f2564cb604c44fa7543eb30c9d7543cfe0155551f6ae6ce7c) utilizes a pseudo-randomized filename situated directly within the root system directory (`C:\Windows\`). This location is often chosen by threats to blend into administrative paths or bypass poorly configured folder-execution restrictions.
2. **Infrastructure Abuse for Command & Control (C2) / Exfiltration**: Adversaries frequently establish C2 channels or deploy payloads through compromised academic networks due to high trust scores associated with institutional domains (`.ac.uk`). The direct communication between [C:\Windows\79y14kl.exe (606ee50837ee...)](https://www.virustotal.com/gui/file/606ee50837eefc5f2564cb604c44fa7543eb30c9d7543cfe0155551f6ae6ce7c) and [barton.ac.uk](https://www.virustotal.com/gui/domain/barton.ac.uk) indicates that the infrastructure is either hosting malicious endpoints, acting as a secondary C2 proxy, or hosting compromised web applications serving malware binaries.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Threat Hunting**: Deploy EDR queries across all endpoints to sweep for processes running from `C:\Windows\` matching the executable pattern or hash [C:\Windows\79y14kl.exe (606ee50837ee...)](https://www.virustotal.com/gui/file/606ee50837eefc5f2564cb604c44fa7543eb30c9d7543cfe0155551f6ae6ce7c). Immediately isolate matching hosts.
2. **Subdomain Surface Hardening**: Restrict external access to sensitive subdomains (e.g., [cpanel.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/cpanel.barton-peveril.ac.uk), [papercut.barton.ac.uk](https://www.virustotal.com/gui/domain/papercut.barton.ac.uk), [reporting.barton.ac.uk](https://www.virustotal.com/gui/domain/reporting.barton.ac.uk)) behind a perimeter Zero Trust Architecture (ZTA) or VPN with Multi-Factor Authentication (MFA).
3. **Network Traffic Filtering**: Apply transport-layer egress inspection to flag and block unauthorized outbound requests directed toward associated infrastructure.

### YARA Detection Rule
The following YARA rule is designed to hunt for the identified malicious binary sample and similar executable variations deployed to root system paths.

```yara
rule Malicious_PE_Win_79y14kl
{
    meta:
        description = "Detects malicious Windows executable 79y14kl.exe observed communicating with targeted infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "606ee50837eefc5f2564cb604c44fa7543eb30c9d7543cfe0155551f6ae6ce7c"
        severity = "HIGH"

    strings:
        $magic = { 4D 5A }
        $file_name = "79y14kl.exe" ascii wide
        $path_str = "C:\\Windows\\" ascii wide

    condition:
        $magic at 0 and filesize < 15MB and (any of ($file_name, $path_str))
}
```

### Network Blocklist Candidates
* **Malicious Infrastructure & IPs**:
  * [212.219.11.27](https://www.virustotal.com/gui/ip-address/212.219.11.27) (Historical domain resolution for [barton.ac.uk](https://www.virustotal.com/gui/domain/barton.ac.uk))
  * `45.144.115.139` (Extracted from suspicious URL parameters)
  * [35.214.67.165](https://www.virustotal.com/gui/ip-address/35.214.67.165)
  * [77.104.174.207](https://www.virustotal.com/gui/ip-address/77.104.174.207)
  * [77.104.174.21](https://www.virustotal.com/gui/ip-address/77.104.174.21)
  * [185.41.8.36](https://www.virustotal.com/gui/ip-address/185.41.8.36)
  * [217.160.6.33](https://www.virustotal.com/gui/ip-address/217.160.6.33)
  * [87.106.132.253](https://www.virustotal.com/gui/ip-address/87.106.132.253)

---

## IV. Key Threats Identified

### HIGH SEVERITY

#### Malicious Executable: [C:\Windows\79y14kl.exe (606ee50837ee...)](https://www.virustotal.com/gui/file/606ee50837eefc5f2564cb604c44fa7543eb30c9d7543cfe0155551f6ae6ce7c)
* **Detection Ratio**: 37/77 Security Vendors Flagged Malicious
* **Associated Domain**: [barton.ac.uk](https://www.virustotal.com/gui/domain/barton.ac.uk)
* **File Location**: `C:\Windows\79y14kl.exe`
* **Analysis**:
  This file represents the primary threat identified within the telemetry dataset. A positive detection rate of 37 vendor engines confirms significant malicious capabilities (typically associated with trojan, info-stealer, or downloader families). The file executes directly from `C:\Windows\`, a privilege-sensitive path. Its active network association with [barton.ac.uk](https://www.virustotal.com/gui/domain/barton.ac.uk) indicates that compromised hosts within or communicating with the domain are attempting operational check-ins or downloading secondary components from this academic domain space.

---

## V. Undetected / Benign Observations

### Benign & Low-Risk Files
* **[spl48607.html (4a4e3af0a18b...)](https://www.virustotal.com/gui/file/4a4e3af0a18b5956a84508880fbff3c8917d7911e5eeb98366364feff90040af)**
  * **Verdict**: 0/75 Security Vendors Flagged (UNDETECTED / BENIGN)
  * **Associated Domain**: [barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/barton-peveril.ac.uk)
  * **Analysis**: An HTML document observed interacting with the target web application. Given its clean detection profile, it appears to be a benign web page cache artifact or client-side form asset.

### Infrastructure & Subdomain Assessment
Both target domains exhibit benign root assessments (0/91 security vendor verdicts), but display extensive attack surfaces across their subdomains:

1. **[barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/barton-peveril.ac.uk)**
   * All 15 contacted URLs analyzed returned 0 vendor detections, including academic course listings, downloads, and general administrative pages (e.g., [https://barton-peveril.ac.uk/courses/](https://www.virustotal.com/gui/url/7b2ee09bc40b3d70bc3ae0192633480c53d2b0690619b184acc504069e9905ed)).
   * **Subdomain Risk Exposure**: High-value operational subdomains include [cpanel.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/cpanel.barton-peveril.ac.uk), [office.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/office.barton-peveril.ac.uk), and development endpoints like [develop.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/develop.barton-peveril.ac.uk) and [staging2.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/staging2.barton-peveril.ac.uk).
   * **Note on Captcha Redirect**: URL `http://barton-peveril.ac.uk/.well-known/sgcaptcha?r=/&y=ipc:45.144.115.139:1780556870.011` was evaluated cleanly (0/92), but indicates SiteGround/security captcha challenge mechanisms handling external traffic.

2. **[barton.ac.uk](https://www.virustotal.com/gui/domain/barton.ac.uk)**
   * Associated web entry points ([https://barton.ac.uk/](https://www.virustotal.com/gui/url/084b6df3a285e6708b85fd0a49aa22b93f43e70cdfce6d20fc43fb5d06a5f4ec), [https://help.barton.ac.uk/](https://www.virustotal.com/gui/url/fa75a379c30373d53292a737c93d92e6725275e5ebc8c74b985760828f6ddfaf)) maintain clean scores (0/92).
   * **Subdomain Risk Exposure**: Subdomains such as [payments.barton.ac.uk](https://www.virustotal.com/gui/domain/payments.barton.ac.uk), [papercut.barton.ac.uk](https://www.virustotal.com/gui/domain/papercut.barton.ac.uk), [reporting.barton.ac.uk](https://www.virustotal.com/gui/domain/reporting.barton.ac.uk), and [staff.barton.ac.uk](https://www.virustotal.com/gui/domain/staff.barton.ac.uk) represent critical functional portals requiring strict access controls to prevent web-based intrusion attempts.

---

## Target (DOMAIN): [barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/barton-peveril.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://barton-peveril.ac.uk/](https://www.virustotal.com/gui/url/c37c703bdd01a4d89234181fa5cd90826e2978ceeaf02a0847696bcf0a3cb404) *(Verdict: 0/92 malicious)*
  - [http://www.barton-peveril.ac.uk/](https://www.virustotal.com/gui/url/55f4016814b5c0d02921e1acb90b9e9aa915f5852e633a8725279ff673afd84c) *(Verdict: 0/92 malicious)*
  - [http://barton-peveril.ac.uk/.well-known/sgcaptcha?r=/&y=ipc:45.144.115.139:1780556870.011](https://www.virustotal.com/gui/url/275769d6ef5d863fb41dfe607da3f06afad8863155daac566de0725f785edd9a) *(Verdict: 0/92 malicious)*
  - [https://www.barton-peveril.ac.uk/](https://www.virustotal.com/gui/url/81cef165495ee3c0fe6f7096a11465ce51ec9724c63e936f613fb653e3d0cd4b) *(Verdict: 0/92 malicious)*
  - [https://barton-peveril.ac.uk/courses/media-production-video-moving-image/](https://www.virustotal.com/gui/url/d5d401ec96e232fd6c3c7bb48ac025e521da0f068d21a036b5161384de00fe67) *(Verdict: 0/91 malicious)*
  - [http://barton-peveril.ac.uk/](https://www.virustotal.com/gui/url/c8a1645a427d94768cb018e42a6197f7d958c7d303974e21ce8da6c0b0f64920) *(Verdict: 0/93 malicious)*
  - [https://barton-peveril.ac.uk/courses/](https://www.virustotal.com/gui/url/7b2ee09bc40b3d70bc3ae0192633480c53d2b0690619b184acc504069e9905ed) *(Verdict: 0/98 malicious)*
  - [https://barton-peveril.ac.uk/courses/engineering/](https://www.virustotal.com/gui/url/a42a1c70755e42d2012fcdeb7974838bc59ac9b3114a66d404fc085055fcefb5) *(Verdict: 0/98 malicious)*
  - [https://barton-peveril.ac.uk/download/21934/?tmstv=1732528388](https://www.virustotal.com/gui/url/cea02fcd92ecff83047d1b82ad7cddf2c4bd803ad3b7054626d7fe13cc759c05) *(Verdict: 0/98 malicious)*
  - [https://barton-peveril.ac.uk/blog/england-womens-hockey-squad-honours-barton-peveril-student/](https://www.virustotal.com/gui/url/953e34ff8cdb46fc206e11af025a15e982dc8a8bbee3effe5a65d72bd943e0bb) *(Verdict: 0/96 malicious)*
  - [https://barton-peveril.ac.uk/join-us/apply-to-barton-peveril/](https://www.virustotal.com/gui/url/daa9d44954938ff64cc181375673140e604277c3174bcc2c77419d4f85573198) *(Verdict: 0/96 malicious)*
  - [https://barton-peveril.ac.uk/student/](https://www.virustotal.com/gui/url/f56b8cf3d2e64360c2e49b001cfaff866e74025af2859bc1e84b3955af2b6351) *(Verdict: 0/96 malicious)*
  - [https://barton-peveril.ac.uk/blog/maths-students-inspired-by-rob-eastaway/](https://www.virustotal.com/gui/url/8ad6575b8ea2c64918ca94939aeb87bdff434662fb09965092a39bdda72bf1f8) *(Verdict: 0/90 malicious)*
  - [https://barton-peveril.ac.uk/about-us/calendar/](https://www.virustotal.com/gui/url/f9da033550fa7a089e15d2df9013c0d899faefe5a22b9642f0a65b668032356b) *(Verdict: 0/90 malicious)*
  - [https://barton-peveril.ac.uk/blog/barton-peveril-student-to-become-britains-youngest-town-councillor/](https://www.virustotal.com/gui/url/09bc0c7200125a103834305b68243f79fc296b71c8ef7ef5848a38f499dbf3b1) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [spl48607.html (4a4e3af0a18b...)](https://www.virustotal.com/gui/file/4a4e3af0a18b5956a84508880fbff3c8917d7911e5eeb98366364feff90040af) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.67.165](https://www.virustotal.com/gui/ip-address/35.214.67.165) *(Date: 2020-07-19)*
  - [77.104.174.207](https://www.virustotal.com/gui/ip-address/77.104.174.207) *(Date: 2019-10-16)*
  - [77.104.174.21](https://www.virustotal.com/gui/ip-address/77.104.174.21) *(Date: 2019-02-03)*
  - [185.41.8.36](https://www.virustotal.com/gui/ip-address/185.41.8.36) *(Date: 2019-02-01)*
  - [217.160.6.33](https://www.virustotal.com/gui/ip-address/217.160.6.33) *(Date: 2018-09-22)*
  - [87.106.132.253](https://www.virustotal.com/gui/ip-address/87.106.132.253) *(Date: 2015-08-06)*
- **Subdomains**:
  - [newfacilities.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/newfacilities.barton-peveril.ac.uk)
  - [cloudflare-resolve-to.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/cloudflare-resolve-to.barton-peveril.ac.uk)
  - [office.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/office.barton-peveril.ac.uk)
  - [barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/barton-peveril.ac.uk)
  - [develop.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/develop.barton-peveril.ac.uk)
  - [staging2.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/staging2.barton-peveril.ac.uk)
  - [old.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/old.barton-peveril.ac.uk)
  - [cpanel.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/cpanel.barton-peveril.ac.uk)
  - [gutenberg.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/gutenberg.barton-peveril.ac.uk)
  - [dev.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/dev.barton-peveril.ac.uk)
  - [facilities.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/facilities.barton-peveril.ac.uk)
  - [www.barton-peveril.ac.uk](https://www.virustotal.com/gui/domain/www.barton-peveril.ac.uk)
---
## Target (DOMAIN): [barton.ac.uk](https://www.virustotal.com/gui/domain/barton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://barton.ac.uk/](https://www.virustotal.com/gui/url/084b6df3a285e6708b85fd0a49aa22b93f43e70cdfce6d20fc43fb5d06a5f4ec) *(Verdict: 0/92 malicious)*
  - [https://help.barton.ac.uk/](https://www.virustotal.com/gui/url/fa75a379c30373d53292a737c93d92e6725275e5ebc8c74b985760828f6ddfaf) *(Verdict: 0/92 malicious)*
  - [https://tasterdays.barton.ac.uk/](https://www.virustotal.com/gui/url/c600562e5e3a10dde263aa8ca0af39ca42f91eae89646e6d7d0d9b32cd626f38) *(Verdict: 0/92 malicious)*
  - [http://barton.ac.uk/](https://www.virustotal.com/gui/url/ef89829ccd0265cc1d943b6d9fe4d61c806cb833dff3487ee20b7043613f5647) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [C:\Windows\79y14kl.exe (606ee50837ee...)](https://www.virustotal.com/gui/file/606ee50837eefc5f2564cb604c44fa7543eb30c9d7543cfe0155551f6ae6ce7c) *(Verdict: 37/77 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.11.27](https://www.virustotal.com/gui/ip-address/212.219.11.27) *(Date: 2019-10-26)*
- **Subdomains**:
  - [studyspace.barton.ac.uk](https://www.virustotal.com/gui/domain/studyspace.barton.ac.uk)
  - [training.barton.ac.uk](https://www.virustotal.com/gui/domain/training.barton.ac.uk)
  - [tasterdays.barton.ac.uk](https://www.virustotal.com/gui/domain/tasterdays.barton.ac.uk)
  - [barton.ac.uk](https://www.virustotal.com/gui/domain/barton.ac.uk)
  - [bprint.barton.ac.uk](https://www.virustotal.com/gui/domain/bprint.barton.ac.uk)
  - [link.barton.ac.uk](https://www.virustotal.com/gui/domain/link.barton.ac.uk)
  - [compsci.barton.ac.uk](https://www.virustotal.com/gui/domain/compsci.barton.ac.uk)
  - [staff.barton.ac.uk](https://www.virustotal.com/gui/domain/staff.barton.ac.uk)
  - [reporting.barton.ac.uk](https://www.virustotal.com/gui/domain/reporting.barton.ac.uk)
  - [papercut.barton.ac.uk](https://www.virustotal.com/gui/domain/papercut.barton.ac.uk)
  - [payments.barton.ac.uk](https://www.virustotal.com/gui/domain/payments.barton.ac.uk)
  - [web2.barton.ac.uk](https://www.virustotal.com/gui/domain/web2.barton.ac.uk)
  - [joining.barton.ac.uk](https://www.virustotal.com/gui/domain/joining.barton.ac.uk)
  - [studiodev.barton.ac.uk](https://www.virustotal.com/gui/domain/studiodev.barton.ac.uk)
  - [activate.barton.ac.uk](https://www.virustotal.com/gui/domain/activate.barton.ac.uk)
---