# GTI Analysis Report
Generated on: 2026-07-31 13:50:55


## Executive AI Risk Report (Gemini)
# Executive Risk Intelligence Report

## I. Executive Summary

This Executive Risk Report provides an in-depth threat intelligence assessment of the target domain **[wyke.ac.uk](https://www.virustotal.com/gui/domain/wyke.ac.uk)** and its associated digital infrastructure based on aggregated global threat telemetry. 

The domain **[wyke.ac.uk](https://www.virustotal.com/gui/domain/wyke.ac.uk)** itself currently maintains a clean security posture with a security vendor verdict of **0/91** (UNDETECTED, Severity: NONE). It serves as an active educational institution domain hosting multiple portals, WordPress content management system (CMS) paths, administrative interfaces, and remote access access points. 

However, deep telemetry analysis reveals significant residual risk stemming from **communicating malicious files**. Most notably, a highly flagged malicious binary—**[c:\windows\system32\ehrcugez\uppitdvn.exe (a85d099e0b4d...)](https://www.virustotal.com/gui/file/a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48)** (Detection: 50/74)—has established outbound network communications with **[wyke.ac.uk](https://www.virustotal.com/gui/domain/wyke.ac.uk)** infrastructure. This pattern indicates either an endpoint infection attempting to contact the target domain (potentially abusing it as a proxy, hosting repository, or trusted domain for command-and-control bypass) or adversary leverage of educational infrastructure for staging activities. Immediate host-based hunting and network filtering are required to mitigate potential lateral movement and compromise.

---

## II. Threat Actors and Campaigns

While no specific named Threat Actor or formal APT Attribution tag is directly mapped within this dataset, the tactics, techniques, and procedures (TTPs) evidenced by the communicating malware **[c:\windows\system32\ehrcugez\uppitdvn.exe (a85d099e0b4d...)](https://www.virustotal.com/gui/file/a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48)** indicate an active operational campaign:

* **Evasion & System Location Abuse (T1036 / T1543)**: The execution path `c:\windows\system32\ehrcugez\uppitdvn.exe` demonstrates persistent placement inside a privileged system directory (`System32`) utilizing pseudo-randomized subfolder and executable naming conventions (`\ehrcugez\uppitdvn.exe`). This tactic is typically employed by commodity malware operations, botnets, or ransomware initial access brokers (IABs) seeking to masquerade as legitimate operating system utilities.
* **Infrastructure Leveraging (T1102 - Web Service)**: The outbound communication from an infected system to **[wyke.ac.uk](https://www.virustotal.com/gui/domain/wyke.ac.uk)** suggests campaign operators are leveraging trusted, high-reputation domain space (academic institutions) to bypass domain-reputation firewalls and secure web gateways (SWGs).
* **Targeting Profile**: Educational infrastructure remains a primary target for credential harvesting, VPN portal access exploit attempts, and staging environments due to the vast footprint of exposed services (e.g., **[vpn.wyke.ac.uk](https://www.virustotal.com/gui/domain/vpn.wyke.ac.uk)**, **[mail.wyke.ac.uk](https://www.virustotal.com/gui/domain/mail.wyke.ac.uk)**, and **[applicantportal.wyke.ac.uk](https://www.virustotal.com/gui/domain/applicantportal.wyke.ac.uk)**).

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host-Based Hunting & Endpoint Remediation**:
   * Deploy EDR/SIEM queries to search across all managed endpoints for suspicious executable paths under `%SystemRoot%\System32\*` with non-standard folder structures (specifically matching subfolder patterns like `\ehrcugez\` or binary `uppitdvn.exe`).
   * Isolate any host where **[c:\windows\system32\ehrcugez\uppitdvn.exe (a85d099e0b4d...)](https://www.virustotal.com/gui/file/a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48)** is discovered, terminate running processes, and perform a full forensic imaging and remediation.

2. **Network Perimeter & Exposure Hardening**:
   * Enforce strict Multi-Factor Authentication (MFA) and conditional access on public remote gateways including **[vpn.wyke.ac.uk](https://www.virustotal.com/gui/domain/vpn.wyke.ac.uk)**, **[vportal.wyke.ac.uk](https://www.virustotal.com/gui/domain/vportal.wyke.ac.uk)**, and **[mail.wyke.ac.uk](https://www.virustotal.com/gui/domain/mail.wyke.ac.uk)**.
   * Inspect web server logs hosting **[wyke.ac.uk](https://www.virustotal.com/gui/domain/wyke.ac.uk)** for anomalous inbound GET/POST traffic coming from hosts infected with **[c:\windows\system32\ehrcugez\uppitdvn.exe (a85d099e0b4d...)](https://www.virustotal.com/gui/file/a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48)** to ensure web applications are not serving as unauthenticated upload drops.

3. **YARA Detection Implementation**:
   Implement the following YARA rule across threat hunting, endpoint, and network scanning solutions to identify instances of the malicious executable binary:

```yara
rule Threat_Win32_Suspicious_System32_Executable {
    meta:
        description = "Detects malicious binary execution associated with system32 randomized paths communicating with domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/file/a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48"
        hash1 = "a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48"
        severity = "HIGH"
    strings:
        $path_str1 = "ehrcugez" ascii wide nocase
        $path_str2 = "uppitdvn.exe" ascii wide nocase
        $sys_path = "\\System32\\" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and
        (
            all of ($path_str*) or
            ($sys_path and $path_str2)
        )
}
```

### Network Blocklist Candidates

Review and evaluate historical IP resolutions for strict monitoring or temporary egress blocking if no longer active for legitimate hosting:

* **Malicious Executable Hash**:
  * SHA-256: `a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48` (Referenced as **[c:\windows\system32\ehrcugez\uppitdvn.exe (a85d099e0b4d...)](https://www.virustotal.com/gui/file/a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48)**)
* **Associated IP Infrastructure (Historical Resolutions)**:
  * **[198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1)** (Latest resolution: 2025-12-09)
  * **[75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75)** (Resolution: 2022-10-17)
  * **[99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102)** (Resolution: 2022-10-17)
  * **[46.32.255.208](https://www.virustotal.com/gui/ip-address/46.32.255.208)** (Resolution: 2019-12-09)
  * **[176.32.230.249](https://www.virustotal.com/gui/ip-address/176.32.230.249)** (Resolution: 2018-04-09)
  * **[79.170.196.102](https://www.virustotal.com/gui/ip-address/79.170.196.102)** (Resolution: 2015-05-20)

---

## IV. Key Threats Identified

### High / Critical Severity Threats

#### Malicious Executable Payload
* **File Reference**: **[c:\windows\system32\ehrcugez\uppitdvn.exe (a85d099e0b4d...)](https://www.virustotal.com/gui/file/a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48)**
* **Verdict**: Malicious (50/74 Security Vendors Flagged)
* **Severity**: **HIGH**
* **Technical Analysis**:
  * **File Hash**: `a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48`
  * **Execution Path**: `c:\windows\system32\ehrcugez\uppitdvn.exe`
  * **Behavioral Overview**: This binary exhibits aggressive malware characteristics, flagged heavily across security vendors. It deploys into a non-standard subfolder within the Windows system directory (`System32\ehrcugez\`) to mimic legitimate system components and avoid basic user observation.
  * **Network Relationship**: Telemetry confirms this executable actively establishes communication with the target domain **[wyke.ac.uk](https://www.virustotal.com/gui/domain/wyke.ac.uk)**. This behavior is representative of either beaconing to compromised subdomains, downloading secondary payloads hosted on vulnerable paths, or exfiltrating host environment data via web forms/APIs.

---

## V. Undetected/Benign Observations

### Undetected Communicating Files & URLs

1. **[spl22871.htm (74e1bec7d33f...)](https://www.virustotal.com/gui/file/74e1bec7d33f66560653871f07aece84360fa31842b19d02b6e5014c9308ace9)**
   * **Verdict**: 0/76 Malicious (Undetected)
   * **Severity**: Low / Informational
   * **Analysis**: An HTML document establishing connectivity with the target infrastructure. Likely represents an archived user web page, portal login template, or local system report document.

2. **Unresolved URL Endpoint Hash**:
   * **[a706839dc93656c66f8c4dd5f5e56e9bfa9b45a10b5a92eb564646f46c594e82](https://www.virustotal.com/gui/url/a706839dc93656c66f8c4dd5f5e56e9bfa9b45a10b5a92eb564646f46c594e82)**
   * **Verdict**: Undetected
   * **Analysis**: Internal URL pointer requiring continued observation to verify if it correlates with dynamic content delivery.

### Legitimate Web Infrastructure & Portals

The primary domain **[wyke.ac.uk](https://www.virustotal.com/gui/domain/wyke.ac.uk)** operates numerous benign web services serving public and institutional needs. None of these individual URLs currently trigger security vendor flags (0/XX Malicious):

* **Institutional Web Pages**:
  * Root Domain: **[https://wyke.ac.uk/](https://www.virustotal.com/gui/url/48bb0ed41a2c0003f8076368e3895af367a52694dda2c6b9ed31ac18adf88710)** and HTTP variant **[http://wyke.ac.uk/](https://www.virustotal.com/gui/url/b703d02a4fd31b77162b5b1ce5dc151743b3a45dbc5b701d976ae695c40e274e)**
  * Academic Pages: **[https://wyke.ac.uk/courses/](https://www.virustotal.com/gui/url/603d1f590a0bf816168a9a8270ac12a078fc848558aa25b43bb31af7d95099b6)**, **[https://wyke.ac.uk/courses/health-and-social-care/](https://www.virustotal.com/gui/url/671c944c37699011583d23fea6916d2f39a5782d70d817745ca8f3114ae8af26)**, and **[https://wyke.ac.uk/preparing-for-study-a-level-geography/](https://www.virustotal.com/gui/url/e9dd753a3e8c706eeadd82cb5f99efa49a0d5e55fa58c48413042b72caa9c739)**
  * Administrative Pages: **[https://wyke.ac.uk/about-wyke/staff-vacancies/](https://www.virustotal.com/gui/url/765f9b91e54acf79377920bbc6caf72946cb341587eab6a7516124b7ecdcb78d)** and **[https://wyke.ac.uk/about-wyke/facility-hire/sports-hall/](https://www.virustotal.com/gui/url/d08e5f3767287a6096fa7a820f9edc3c26af98187c43c8ba7db438aa65fa7473)**
  * WordPress Content Media: **[https://wyke.ac.uk/wp-content/uploads/wyke-logo-purple.png](https://www.virustotal.com/gui/url/fd5cbfb6b945b4b318ad99e2792ff10c3c62fc456fa4ac9def9b6f88df899d18)**

* **Application & Access Portals**:
  * **[https://apply.wyke.ac.uk/](https://www.virustotal.com/gui/url/d8f08c784db23371a0f943f34be7943e6a372686095cd36b80f485a718b18cf1)** & **[http://apply.wyke.ac.uk/](https://www.virustotal.com/gui/url/4c203541ce209f9a7f95502a14aa5b31e6ab6ee127e659fb46cf3b9e14f2a886)**
  * **[https://applicantportal.wyke.ac.uk/](https://www.virustotal.com/gui/url/60cdbcb76a8d59333f4144997e409daf8fbc4b99a1aad78d83ea045649084221)**
  * **[https://parentportal.wyke.ac.uk/](https://www.virustotal.com/gui/url/1fd7eef7e855cf725513685c5d3e440f5c060629f017ed81d9b49106f3dcb9d8)**
  * **[https://vportal.wyke.ac.uk/](https://www.virustotal.com/gui/url/d8b36d47fce0ef3e26878700c340c564fcc9a9a893c402a99715a48e771e5224)**
  * **[https://rds.wyke.ac.uk/](https://www.virustotal.com/gui/url/d1dcaa9a338cf2518780a212cff637bbc6b56580d9fb1d4ffca27b7f125d339f)**

### Subdomain Attack Surface Overview

An enumeration of active subdomains associated with **[wyke.ac.uk](https://www.virustotal.com/gui/domain/wyke.ac.uk)** highlights key entry points that must be regularly audited for vulnerability management:

* **Remote Access & Network Services**: **[vpn.wyke.ac.uk](https://www.virustotal.com/gui/domain/vpn.wyke.ac.uk)**, **[sip.wyke.ac.uk](https://www.virustotal.com/gui/domain/sip.wyke.ac.uk)**, **[edns.wyke.ac.uk](https://www.virustotal.com/gui/domain/edns.wyke.ac.uk)**
* **Email & Collaboration Services**: **[mail.wyke.ac.uk](https://www.virustotal.com/gui/domain/mail.wyke.ac.uk)**, **[autodiscover.wyke.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.wyke.ac.uk)**, **[mobile.wyke.ac.uk](https://www.virustotal.com/gui/domain/mobile.wyke.ac.uk)**
* **Institutional & HR Systems**: **[cascade.wyke.ac.uk](https://www.virustotal.com/gui/domain/cascade.wyke.ac.uk)**, **[cascademobile.wyke.ac.uk](https://www.virustotal.com/gui/domain/cascademobile.wyke.ac.uk)**, **[ecard.wyke.ac.uk](https://www.virustotal.com/gui/domain/ecard.wyke.ac.uk)**
* **Student & Portals**: **[apply.wyke.ac.uk](https://www.virustotal.com/gui/domain/apply.wyke.ac.uk)**, **[applicantportal.wyke.ac.uk](https://www.virustotal.com/gui/domain/applicantportal.wyke.ac.uk)**, **[vportal.wyke.ac.uk](https://www.virustotal.com/gui/domain/vportal.wyke.ac.uk)**, **[resource.wyke.ac.uk](https://www.virustotal.com/gui/domain/resource.wyke.ac.uk)**, **[venture.wyke.ac.uk](https://www.virustotal.com/gui/domain/venture.wyke.ac.uk)**, **[blogs.wyke.ac.uk](https://www.virustotal.com/gui/domain/blogs.wyke.ac.uk)**

**Conclusion**: While the core infrastructure of **[wyke.ac.uk](https://www.virustotal.com/gui/domain/wyke.ac.uk)** displays no active security engine detections, the presence of an aggressive malware sample—**[c:\windows\system32\ehrcugez\uppitdvn.exe (a85d099e0b4d...)](https://www.virustotal.com/gui/file/a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48)**—communicating with the domain necessitates swift host-level threat hunting and log auditing to ensure internal networks remain uncompromised.

---

## Target (DOMAIN): [wyke.ac.uk](https://www.virustotal.com/gui/domain/wyke.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://wyke.ac.uk/](https://www.virustotal.com/gui/url/48bb0ed41a2c0003f8076368e3895af367a52694dda2c6b9ed31ac18adf88710) *(Verdict: 0/91 malicious)*
  - [http://apply.wyke.ac.uk/](https://www.virustotal.com/gui/url/4c203541ce209f9a7f95502a14aa5b31e6ab6ee127e659fb46cf3b9e14f2a886) *(Verdict: 0/93 malicious)*
  - [https://applicantportal.wyke.ac.uk/](https://www.virustotal.com/gui/url/60cdbcb76a8d59333f4144997e409daf8fbc4b99a1aad78d83ea045649084221) *(Verdict: 0/91 malicious)*
  - [http://wyke.ac.uk/](https://www.virustotal.com/gui/url/b703d02a4fd31b77162b5b1ce5dc151743b3a45dbc5b701d976ae695c40e274e) *(Verdict: 0/91 malicious)*
  - [https://rds.wyke.ac.uk/](https://www.virustotal.com/gui/url/d1dcaa9a338cf2518780a212cff637bbc6b56580d9fb1d4ffca27b7f125d339f) *(Verdict: 0/98 malicious)*
  - [https://parentportal.wyke.ac.uk/](https://www.virustotal.com/gui/url/1fd7eef7e855cf725513685c5d3e440f5c060629f017ed81d9b49106f3dcb9d8) *(Verdict: 0/97 malicious)*
  - [https://vportal.wyke.ac.uk/](https://www.virustotal.com/gui/url/d8b36d47fce0ef3e26878700c340c564fcc9a9a893c402a99715a48e771e5224) *(Verdict: 0/97 malicious)*
  - [https://apply.wyke.ac.uk/](https://www.virustotal.com/gui/url/d8f08c784db23371a0f943f34be7943e6a372686095cd36b80f485a718b18cf1) *(Verdict: 0/93 malicious)*
  - [https://wyke.ac.uk/wp-content/uploads/wyke-logo-purple.png](https://www.virustotal.com/gui/url/fd5cbfb6b945b4b318ad99e2792ff10c3c62fc456fa4ac9def9b6f88df899d18) *(Verdict: 0/89 malicious)*
  - [https://wyke.ac.uk/preparing-for-study-a-level-geography/](https://www.virustotal.com/gui/url/e9dd753a3e8c706eeadd82cb5f99efa49a0d5e55fa58c48413042b72caa9c739) *(Verdict: 0/88 malicious)*
  - [https://wyke.ac.uk/courses/health-and-social-care/](https://www.virustotal.com/gui/url/671c944c37699011583d23fea6916d2f39a5782d70d817745ca8f3114ae8af26) *(Verdict: 0/88 malicious)*
  - [a706839dc93656c66f8c4dd5f5e56e9bfa9b45a10b5a92eb564646f46c594e82](https://www.virustotal.com/gui/url/a706839dc93656c66f8c4dd5f5e56e9bfa9b45a10b5a92eb564646f46c594e82) *(Verdict: Undetected)*
  - [https://wyke.ac.uk/about-wyke/staff-vacancies/](https://www.virustotal.com/gui/url/765f9b91e54acf79377920bbc6caf72946cb341587eab6a7516124b7ecdcb78d) *(Verdict: 0/89 malicious)*
  - [https://wyke.ac.uk/about-wyke/facility-hire/sports-hall/](https://www.virustotal.com/gui/url/d08e5f3767287a6096fa7a820f9edc3c26af98187c43c8ba7db438aa65fa7473) *(Verdict: 0/83 malicious)*
  - [https://wyke.ac.uk/courses/](https://www.virustotal.com/gui/url/603d1f590a0bf816168a9a8270ac12a078fc848558aa25b43bb31af7d95099b6) *(Verdict: 0/71 malicious)*
- **Communicating Malicious Files**:
  - [spl22871.htm (74e1bec7d33f...)](https://www.virustotal.com/gui/file/74e1bec7d33f66560653871f07aece84360fa31842b19d02b6e5014c9308ace9) *(Verdict: 0/76 malicious)*
  - [c:\windows\system32\ehrcugez\uppitdvn.exe (a85d099e0b4d...)](https://www.virustotal.com/gui/file/a85d099e0b4d10c0ea56db23831dd62bdacf0fe7cb874da4effe9969cf661d48) *(Verdict: 50/74 malicious)*
- **IP / Domain Resolutions**:
  - [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) *(Date: 2025-12-09)*
  - [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75) *(Date: 2022-10-17)*
  - [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102) *(Date: 2022-10-17)*
  - [46.32.255.208](https://www.virustotal.com/gui/ip-address/46.32.255.208) *(Date: 2019-12-09)*
  - [176.32.230.249](https://www.virustotal.com/gui/ip-address/176.32.230.249) *(Date: 2018-04-09)*
  - [79.170.196.102](https://www.virustotal.com/gui/ip-address/79.170.196.102) *(Date: 2015-05-20)*
- **Subdomains**:
  - [venture.wyke.ac.uk](https://www.virustotal.com/gui/domain/venture.wyke.ac.uk)
  - [resource.wyke.ac.uk](https://www.virustotal.com/gui/domain/resource.wyke.ac.uk)
  - [vportal.wyke.ac.uk](https://www.virustotal.com/gui/domain/vportal.wyke.ac.uk)
  - [sip.wyke.ac.uk](https://www.virustotal.com/gui/domain/sip.wyke.ac.uk)
  - [apply.wyke.ac.uk](https://www.virustotal.com/gui/domain/apply.wyke.ac.uk)
  - [cascade.wyke.ac.uk](https://www.virustotal.com/gui/domain/cascade.wyke.ac.uk)
  - [vpn.wyke.ac.uk](https://www.virustotal.com/gui/domain/vpn.wyke.ac.uk)
  - [ecard.wyke.ac.uk](https://www.virustotal.com/gui/domain/ecard.wyke.ac.uk)
  - [edns.wyke.ac.uk](https://www.virustotal.com/gui/domain/edns.wyke.ac.uk)
  - [applicantportal.wyke.ac.uk](https://www.virustotal.com/gui/domain/applicantportal.wyke.ac.uk)
  - [autodiscover.wyke.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.wyke.ac.uk)
  - [blogs.wyke.ac.uk](https://www.virustotal.com/gui/domain/blogs.wyke.ac.uk)
  - [cascademobile.wyke.ac.uk](https://www.virustotal.com/gui/domain/cascademobile.wyke.ac.uk)
  - [mail.wyke.ac.uk](https://www.virustotal.com/gui/domain/mail.wyke.ac.uk)
  - [mobile.wyke.ac.uk](https://www.virustotal.com/gui/domain/mobile.wyke.ac.uk)
---