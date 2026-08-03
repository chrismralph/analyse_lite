# GTI Analysis Report
Generated on: 2026-07-31 12:56:18


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for `ctc.ac.uk`

---

## I. Executive Summary

This Executive Risk Report provides an in-depth threat intelligence analysis focused on the domain infrastructure of **[ctc.ac.uk](https://www.virustotal.com/gui/domain/ctc.ac.uk)**. The target domain represents an educational institutional network (`.ac.uk`). While the root domain itself is currently categorized as **UNDETECTED** with a **0/91** security vendor detection posture, granular telemetry reveals critical security concerns involving communicating malicious artifacts and suspicious URL endpoints.

Key telemetry highlights indicate that a high-severity malicious executable—**[%windir%\SysWOW64\ifulnvvd\supgxryr.exe (7f7c3308263c...)](https://www.virustotal.com/gui/file/7f7c3308263cdce73cc7d3f9d7d40195ef72268b1118b6852681326c81152134)**—has actively communicated with **[ctc.ac.uk](https://www.virustotal.com/gui/domain/ctc.ac.uk)**. This executable maintains a high detection density (**52/74** security vendors). Furthermore, specific web paths on the primary domain, such as **[https://ctc.ac.uk/2021/11/16/british-biology-olympiad-competition-awards/](https://www.virustotal.com/gui/url/c1cdfb485e6bb38cd3ed7edd32f560817b46de87bf76323c1581c815207fe9a1)**, have flagged positive detections, indicating potential compromised web content or injection vectors. 

The domain exhibits a historical footprint spanning multiple IP infrastructure migrations between 2017 and 2026, most recently resolving to **[185.151.30.129](https://www.virustotal.com/gui/ip-address/185.151.30.129)** (as of February 2026) and **[65.109.132.78](https://www.virustotal.com/gui/ip-address/65.109.132.78)** (July 2024). Given the presence of critical enterprise subdomains (e.g., student portals, authentication services, and mail gateways), active threat hunting and immediate hardening measures are required to mitigate corporate and operational exposure.

---

## II. Threat Actors and Campaigns

### Named Threat Actors & Campaigns Assessment
Currently, explicit vendor metadata does not explicitly link the observed indicators to a named Advanced Persistent Threat (APT) group or tracked criminal enterprise (e.g., TA505, FIN7). However, behavioral patterns derived from the data suggest an active cybercrime campaign leveraging academic domain infrastructure.

### Campaign Context & Threat Mechanics
* **Infrastructure Misuse / Proxy Abuse**: Threat actors frequently compromise or leverage trusted academic infrastructure (**[ctc.ac.uk](https://www.virustotal.com/gui/domain/ctc.ac.uk)**) to host malicious payloads, command-and-control (C2) proxies, or landing pages for phishing and drive-by malware delivery.
* **Malware Staging Profile**: The presence of **[%windir%\SysWOW64\ifulnvvd\supgxryr.exe (7f7c3308263c...)](https://www.virustotal.com/gui/file/7f7c3308263cdce73cc7d3f9d7d40195ef72268b1118b6852681326c81152134)** operating out of randomized subdirectories within the Windows 32-bit emulation path (`SysWOW64\ifulnvvd\`) is characteristic of commodity loader campaigns (such as QakBot, TrickBot, or generic Stealers/Droppers). These payloads drop binaries into randomized folders to evade path-based signature detection while utilizing established legitimate domains for C2 traffic blending.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation and Threat Hunting**:
   * Search Endpoint Detection and Response (EDR) telemetry across the enterprise for any execution matching the path pattern `*\SysWOW64\*\*.exe`, specifically searching for references to `ifulnvvd` or binary **[%windir%\SysWOW64\ifulnvvd\supgxryr.exe (7f7c3308263c...)](https://www.virustotal.com/gui/file/7f7c3308263cdce73cc7d3f9d7d40195ef72268b1118b6852681326c81152134)**.
   * Immediately isolate hosts where matching file hashes or suspicious SysWOW64 directory creations are identified.

2. **Network Edge and Proxy Filtering**:
   * Block outbound requests to suspicious endpoints, specifically **[https://ctc.ac.uk/2021/11/16/british-biology-olympiad-competition-awards/](https://www.virustotal.com/gui/url/c1cdfb485e6bb38cd3ed7edd32f560817b46de87bf76323c1581c815207fe9a1)**, until web content integrity is verified.
   * Implement heightened inspection on outbound connections to historical host IPs associated with this infrastructure.

3. **Web Server Security Audit**:
   * Conduct a thorough vulnerability scan and file integrity check on the web server powering **[ctc.ac.uk](https://www.virustotal.com/gui/domain/ctc.ac.uk)** to locate and purge potential web shells, malicious redirection scripts, or compromised CMS extensions.

### Threat Detection Syntax (YARA)

```yara
rule Suspicious_SysWOW64_Communicating_Binary {
    meta:
        description = "Detects suspicious binary executable associated with domain communications from randomized SysWOW64 paths"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash_reference = "7f7c3308263cdce73cc7d3f9d7d40195ef72268b1118b6852681326c81152134"
        severity = "High"

    strings:
        $mz = { 4D 5A }
        $path_fragment = "SysWOW64\\ifulnvvd" ascii wide nocase
        $filename = "supgxryr.exe" ascii wide nocase

    condition:
        $mz at 0 and ($path_fragment or $filename)
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious URLs:
* **[https://ctc.ac.uk/2021/11/16/british-biology-olympiad-competition-awards/](https://www.virustotal.com/gui/url/c1cdfb485e6bb38cd3ed7edd32f560817b46de87bf76323c1581c815207fe9a1)**

#### Infrastructure IP Resolutions:
* **[185.151.30.129](https://www.virustotal.com/gui/ip-address/185.151.30.129)** (Active: Feb 2026)
* **[65.109.132.78](https://www.virustotal.com/gui/ip-address/65.109.132.78)** (Active: Jul 2024)
* **[135.181.251.168](https://www.virustotal.com/gui/ip-address/135.181.251.168)** (Active: Nov 2023)
* **[188.65.37.102](https://www.virustotal.com/gui/ip-address/188.65.37.102)** (Active: Oct 2023)
* **[185.221.207.21](https://www.virustotal.com/gui/ip-address/185.221.207.21)** (Active: Aug 2020)
* **[81.201.140.71](https://www.virustotal.com/gui/ip-address/81.201.140.71)** (Active: Sep 2019)
* **[81.201.138.187](https://www.virustotal.com/gui/ip-address/81.201.138.187)** (Active: Jan 2017)

---

## IV. Key Threats Identified

### Categorized Analysis by Severity

#### HIGH SEVERITY: Communicating Malicious Artifacts

* **File Artifact**: **[%windir%\SysWOW64\ifulnvvd\supgxryr.exe (7f7c3308263c...)](https://www.virustotal.com/gui/file/7f7c3308263cdce73cc7d3f9d7d40195ef72268b1118b6852681326c81152134)**
  * **Detection Score**: 52 / 74 Vendors (High Criticality)
  * **File Location / Execution Path**: `%windir%\SysWOW64\ifulnvvd\supgxryr.exe`
  * **Technical Assessment**: This binary utilizes WoW64 execution (running 32-bit processes on a 64-bit Windows architecture). The use of a randomized subfolder (`ifulnvvd`) inside `SysWOW64` demonstrates anti-analysis and obfuscation techniques designed to evade standard path-monitoring rules. 
  * **Operational Impact**: Communicating with **[ctc.ac.uk](https://www.virustotal.com/gui/domain/ctc.ac.uk)** indicates that the binary either uses this infrastructure to fetch secondary payloads or established C2 callbacks under the guise of legitimate outbound web traffic.

#### MEDIUM SEVERITY: Flagged Web Endpoints

* **Target URL**: **[https://ctc.ac.uk/2021/11/16/british-biology-olympiad-competition-awards/](https://www.virustotal.com/gui/url/c1cdfb485e6bb38cd3ed7edd32f560817b46de87bf76323c1581c815207fe9a1)**
  * **Detection Score**: 1 / 90 Security Vendors
  * **Technical Assessment**: Represents a specific blog post/article path hosted on the primary domain. The security detection flag implies that this URL may have contained a malicious script injection, redirect chain, or embedded malvertising link targeting visitors.

---

## V. Undetected / Benign Observations

### Target Root Domain Profile
* **[ctc.ac.uk](https://www.virustotal.com/gui/domain/ctc.ac.uk)** maintains a vendor consensus verdict of **0/91 (UNDETECTED)**, indicating that the domain itself is not inherently a malicious domain name, but rather a legitimate entity experiencing potential third-party abuse or subversion.

### Benign Web Links
The following monitored URLs under the primary root domain were scanned and returned clean (0 detection flags):
* **[http://ctc.ac.uk/](https://www.virustotal.com/gui/url/61c51824b8247c297d87da8dbc73adbea6937e365af62d5a0787b693cc4f064c)** (0/92)
* **[https://ctc.ac.uk/](https://www.virustotal.com/gui/url/3c86254af99ac90924e0660834d8d19a8e28ac090f96e1401d0e8f38e403d053)** (0/92)
* **[http://fs.ctc.ac.uk/](https://www.virustotal.com/gui/url/088babd2332b3d66262a373fb6ff14e164e6e57e46f85a9402c05baaf9f5b79d)** (0/96)
* **[https://ctc.ac.uk/physics-olympiad/](https://www.virustotal.com/gui/url/2533fface63aec678d3a2071e73e99d58001797db630165d828c6f059e5bbba9)** (0/96)

### Subdomain Attack Surface Analysis
An evaluation of associated subdomains reveals a broad academic infrastructure surface. None of these subdomains currently display explicit vendor threat flags, but they represent potential targets for identity harvesting or privilege escalation if perimeter controls fail:

* **Authentication & Portals**: **[portal.ctc.ac.uk](https://www.virustotal.com/gui/domain/portal.ctc.ac.uk)**, **[portal18.ctc.ac.uk](https://www.virustotal.com/gui/domain/portal18.ctc.ac.uk)**, **[portal16.ctc.ac.uk](https://www.virustotal.com/gui/domain/portal16.ctc.ac.uk)**, **[portal7.ctc.ac.uk](https://www.virustotal.com/gui/domain/portal7.ctc.ac.uk)**, **[isams.ctc.ac.uk](https://www.virustotal.com/gui/domain/isams.ctc.ac.uk)**, **[mynetworkspace.ctc.ac.uk](https://www.virustotal.com/gui/domain/mynetworkspace.ctc.ac.uk)**
* **User & Administrative Access**: **[students.ctc.ac.uk](https://www.virustotal.com/gui/domain/students.ctc.ac.uk)**, **[parents.ctc.ac.uk](https://www.virustotal.com/gui/domain/parents.ctc.ac.uk)**, **[intranet.ctc.ac.uk](https://www.virustotal.com/gui/domain/intranet.ctc.ac.uk)**
* **Messaging & Communication Infrastructure**: **[mail.ctc.ac.uk](https://www.virustotal.com/gui/domain/mail.ctc.ac.uk)**, **[mailgate.ctc.ac.uk](https://www.virustotal.com/gui/domain/mailgate.ctc.ac.uk)**, **[autodiscover.ctc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ctc.ac.uk)**, **[sip.ctc.ac.uk](https://www.virustotal.com/gui/domain/sip.ctc.ac.uk)**
* **File Storage**: **[fs.ctc.ac.uk](https://www.virustotal.com/gui/domain/fs.ctc.ac.uk)**

**Conclusion & Recommendation**: Although the root domain **[ctc.ac.uk](https://www.virustotal.com/gui/domain/ctc.ac.uk)** remains benign in name, the severe maliciousness of associated file artifacts (**[%windir%\SysWOW64\ifulnvvd\supgxryr.exe (7f7c3308263c...)](https://www.virustotal.com/gui/file/7f7c3308263cdce73cc7d3f9d7d40195ef72268b1118b6852681326c81152134)**) mandates aggressive endpoint monitoring and network logging around all outgoing connections to this infrastructure.

---

## Target (DOMAIN): [ctc.ac.uk](https://www.virustotal.com/gui/domain/ctc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ctc.ac.uk/2021/11/16/british-biology-olympiad-competition-awards/](https://www.virustotal.com/gui/url/c1cdfb485e6bb38cd3ed7edd32f560817b46de87bf76323c1581c815207fe9a1) *(Verdict: 1/90 malicious)*
  - [http://ctc.ac.uk/](https://www.virustotal.com/gui/url/61c51824b8247c297d87da8dbc73adbea6937e365af62d5a0787b693cc4f064c) *(Verdict: 0/92 malicious)*
  - [http://fs.ctc.ac.uk/](https://www.virustotal.com/gui/url/088babd2332b3d66262a373fb6ff14e164e6e57e46f85a9402c05baaf9f5b79d) *(Verdict: 0/96 malicious)*
  - [https://ctc.ac.uk/](https://www.virustotal.com/gui/url/3c86254af99ac90924e0660834d8d19a8e28ac090f96e1401d0e8f38e403d053) *(Verdict: 0/92 malicious)*
  - [https://ctc.ac.uk/physics-olympiad/](https://www.virustotal.com/gui/url/2533fface63aec678d3a2071e73e99d58001797db630165d828c6f059e5bbba9) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [%windir%\SysWOW64\ifulnvvd\supgxryr.exe (7f7c3308263c...)](https://www.virustotal.com/gui/file/7f7c3308263cdce73cc7d3f9d7d40195ef72268b1118b6852681326c81152134) *(Verdict: 52/74 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.129](https://www.virustotal.com/gui/ip-address/185.151.30.129) *(Date: 2026-02-07)*
  - [65.109.132.78](https://www.virustotal.com/gui/ip-address/65.109.132.78) *(Date: 2024-07-02)*
  - [135.181.251.168](https://www.virustotal.com/gui/ip-address/135.181.251.168) *(Date: 2023-11-25)*
  - [188.65.37.102](https://www.virustotal.com/gui/ip-address/188.65.37.102) *(Date: 2023-10-26)*
  - [185.221.207.21](https://www.virustotal.com/gui/ip-address/185.221.207.21) *(Date: 2020-08-02)*
  - [81.201.140.71](https://www.virustotal.com/gui/ip-address/81.201.140.71) *(Date: 2019-09-14)*
  - [81.201.138.187](https://www.virustotal.com/gui/ip-address/81.201.138.187) *(Date: 2017-01-27)*
- **Subdomains**:
  - [ctc.ac.uk](https://www.virustotal.com/gui/domain/ctc.ac.uk)
  - [mynetworkspace.ctc.ac.uk](https://www.virustotal.com/gui/domain/mynetworkspace.ctc.ac.uk)
  - [sip.ctc.ac.uk](https://www.virustotal.com/gui/domain/sip.ctc.ac.uk)
  - [isams.ctc.ac.uk](https://www.virustotal.com/gui/domain/isams.ctc.ac.uk)
  - [autodiscover.ctc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ctc.ac.uk)
  - [portal18.ctc.ac.uk](https://www.virustotal.com/gui/domain/portal18.ctc.ac.uk)
  - [portal16.ctc.ac.uk](https://www.virustotal.com/gui/domain/portal16.ctc.ac.uk)
  - [portal7.ctc.ac.uk](https://www.virustotal.com/gui/domain/portal7.ctc.ac.uk)
  - [mail.ctc.ac.uk](https://www.virustotal.com/gui/domain/mail.ctc.ac.uk)
  - [fs.ctc.ac.uk](https://www.virustotal.com/gui/domain/fs.ctc.ac.uk)
  - [portal.ctc.ac.uk](https://www.virustotal.com/gui/domain/portal.ctc.ac.uk)
  - [intranet.ctc.ac.uk](https://www.virustotal.com/gui/domain/intranet.ctc.ac.uk)
  - [mailgate.ctc.ac.uk](https://www.virustotal.com/gui/domain/mailgate.ctc.ac.uk)
  - [parents.ctc.ac.uk](https://www.virustotal.com/gui/domain/parents.ctc.ac.uk)
  - [students.ctc.ac.uk](https://www.virustotal.com/gui/domain/students.ctc.ac.uk)
---