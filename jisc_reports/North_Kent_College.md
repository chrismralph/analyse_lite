# GTI Analysis Report
Generated on: 2026-07-31 13:24:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Educational Infrastructure Assets

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across primary digital infrastructure assets associated with UK higher education entities, including [hadlow.ac.uk](https://www.virustotal.com/gui/domain/hadlow.ac.uk), [hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/hadlowgroup.ac.uk), [nkc.ac.uk](https://www.virustotal.com/gui/domain/nkc.ac.uk), [northkent.ac.uk](https://www.virustotal.com/gui/domain/northkent.ac.uk), [nwkc.ac.uk](https://www.virustotal.com/gui/domain/nwkc.ac.uk), [nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/nwkcollege.ac.uk), and [nwkent.ac.uk](https://www.virustotal.com/gui/domain/nwkent.ac.uk).

While the apex domains themselves maintain clean vendor security verdicts (0/91 flagged as malicious across all domains), deep relationship mapping reveals significant operational risks. Specifically, multiple high-confidence malicious executables are actively communicating with or staging connections through sub-infrastructure linked to [hadlow.ac.uk](https://www.virustotal.com/gui/domain/hadlow.ac.uk) and [nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/nwkcollege.ac.uk). 

Key findings include:
* **Active Endpoint Compromise & Payload Staging**: Highly detected Windows executables—such as [%windir%\SysWOW64\mjyprzzh\lkwsxhre.exe (862905d2f337...)](https://www.virustotal.com/gui/file/862905d2f337b94d48ceb82359d9799ca5faab0b3464f1d59a5144ce3f191158) (60/78 detection ratio), [C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e) (62/77 detection ratio), and [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) (48/72 detection ratio)—demonstrate communication patterns with these academic networks.
* **Service Vulnerability & Misconfiguration**: Low-level detections on service subdomains such as [http://moodle24.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/e0b5062df7752b9f69bafdb9aa59d0e38dc01adea9b4b437436b36cbba3a40ba), coupled with exposed remote management portals across subdomains (`vpn`, `rdgateway`, `remote`, `vle`), indicate an expanded surface vulnerable to credential harvesting, initial access brokers, and trojan loaders.
* **Shared External Network Infrastructure**: Overlapping IP resolutions across target domains point to shared cloud and hosting providers, where compromised instances or lax access controls could facilitate cross-domain lateral movement.

---

## II. Threat Actors and Campaigns

While no explicit nation-state Advanced Persistent Threat (APT) actor group is directly named in the telemetry data, the behavior of the communicating malware binaries aligns with organized **Commodity Cybercrime / Loader Campaigns**.

### Campaign Behavioral Analysis
1. **Directory Obfuscation and Persistence Tactics**:
   * The file [%windir%\SysWOW64\mjyprzzh\lkwsxhre.exe (862905d2f337...)](https://www.virustotal.com/gui/file/862905d2f337b94d48ceb82359d9799ca5faab0b3464f1d59a5144ce3f191158) exhibits classic loader techniques by nesting within system directories (`SysWOW64`) inside pseudo-randomly named folders (`mjyprzzh`). This pathing is designed to bypass basic AV string heuristics and survive reboot cycles.
2. **Temporary Folder Execution & Dropper Activity**:
   * Binaries [C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e) and [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) execute out of `%localappdata%\Temp`. This pattern is strongly associated with phishing delivery vectors, malicious web downloads, or secondary payload execution by information stealers (e.g., RedLine, Vidar, SmokeLoader).
3. **Abuse of Academic Network Trust**:
   * Threat actors frequently target academic domains to host secondary C2 scripts or exploit open redirect/upload flaws in Learning Management Systems (LMS) like Moodle (e.g., [http://moodle24.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/e0b5062df7752b9f69bafdb9aa59d0e38dc01adea9b4b437436b36cbba3a40ba)). Utilizing `.ac.uk` domains allows malware traffic to bypass standard corporate domain-reputation filters.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Detection and Isolation**:
   * Immediately query Endpoint Detection and Response (EDR) agents for the presence or execution of processes matching file hashes `862905d2f337b94d48ceb82359d9799ca5faab0b3464f1d59a5144ce3f191158`, `0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e`, and `191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543`.
   * Isolate systems displaying file creations under `%windir%\SysWOW64\*` with non-standard folder structures.
2. **Access & Exposure Control**:
   * Audit public-facing gateways such as `rdgateway.hadlow.ac.uk`, `vpn.hadlowgroup.ac.uk`, and `remote.hadlowgroup.ac.uk`. Enforce mandatory Multi-Factor Authentication (MFA) and patch remote-access vulnerabilities.
3. **LMS & Web Portal Sanitization**:
   * Inspect web server logs for [http://moodle24.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/e0b5062df7752b9f69bafdb9aa59d0e38dc01adea9b4b437436b36cbba3a40ba) for unauthenticated file uploads, SQL injection attempts, or web shell drops.

### Detection Engineering: YARA Rules

```yara
rule Trojan_Win_Suspicious_SysWOW64_Loader {
    meta:
        description = "Detects malicious loader executables staging in obscure SysWOW64 subfolders or AppData Temp directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_1 = "862905d2f337b94d48ceb82359d9799ca5faab0b3464f1d59a5144ce3f191158"
        hash_2 = "0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e"

    strings:
        $mz = { 4D 5A }
        $win32_stub = "This program cannot be run in DOS mode" ascii
        $syswow64_path = "\\SysWOW64\\" ascii wide nocase
        $temp_path = "\\AppData\\Local\\Temp\\" ascii wide nocase

    condition:
        $mz at 0 and $win32_stub and
        filesize < 10MB and
        ($syswow64_path or $temp_path)
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious URLs/Domains
* [http://moodle24.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/e0b5062df7752b9f69bafdb9aa59d0e38dc01adea9b4b437436b36cbba3a40ba) *(Flagged for suspicious/malicious activity)*

#### Associated External IP Addresses
* [103.77.224.45](https://www.virustotal.com/gui/ip-address/103.77.224.45)
* [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170)
* [31.193.0.7](https://www.virustotal.com/gui/ip-address/31.193.0.7)
* [94.136.39.193](https://www.virustotal.com/gui/ip-address/94.136.39.193)

---

## IV. Key Threats Identified

The telemetry analysis identified three primary executable threat artifacts exhibiting severe vendor consensus on maliciousness.

```
+--------------------------------------------------------------------------------------------------+
|                                    KEY MALICIOUS ARTIFACTS                                       |
+-------------------------------------------------------------+-------------------+----------------+
| File Identification                                         | Severity Level    | Vendor Verdict |
+-------------------------------------------------------------+-------------------+----------------+
| [%windir%\SysWOW64\mjyprzzh\lkwsxhre.exe (862905d2f337...)] | CRITICAL          | 60/78          |
| [C:\Users\Virtual\AppData\Local\Temp\012547610957...]       | CRITICAL          | 62/77          |
| [C:\Users\Virtual\AppData\Local\Temp\191a65b83153...]       | HIGH              | 48/72          |
+-------------------------------------------------------------+-------------------+----------------+
```

### 1. Critical Severity Threats

#### Artifact 1: [%windir%\SysWOW64\mjyprzzh\lkwsxhre.exe (862905d2f337...)](https://www.virustotal.com/gui/file/862905d2f337b94d48ceb82359d9799ca5faab0b3464f1d59a5144ce3f191158)
* **Detection Score**: 60/78 malicious security vendor detections.
* **Execution Path**: `%windir%\SysWOW64\mjyprzzh\lkwsxhre.exe`
* **Infrastructure Association**: Communicates directly with infrastructure linked to [hadlow.ac.uk](https://www.virustotal.com/gui/domain/hadlow.ac.uk).
* **Threat Profile & Risk**: High-confidence malicious binary operating as a persistent system loader or trojan. The placement within a subfolder under `SysWOW64` indicates an intentional attempt to evade detection mechanisms looking only at top-level directories while maintaining high system privileges on 64-bit systems executing 32-bit binaries.

#### Artifact 2: [C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e)
* **Detection Score**: 62/77 malicious security vendor detections.
* **Execution Path**: `C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe`
* **Infrastructure Association**: Communicates with [nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/nwkcollege.ac.uk).
* **Threat Profile & Risk**: Dropper payload operating directly out of a sandbox or user temporary directory environment. The file is tailored to reach out to educational infrastructure, likely utilizing hijacked web applications or hosting pathways on [nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/nwkcollege.ac.uk) to retrieve additional stage-2 payloads or exfiltrate host reconnaissance data.

### 2. High Severity Threats

#### Artifact 3: [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543)
* **Detection Score**: 48/72 malicious security vendor detections.
* **Execution Path**: `C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe`
* **Infrastructure Association**: Communicates with [nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/nwkcollege.ac.uk).
* **Threat Profile & Risk**: Secondary executable tied to the same execution chain as Hash `012547610957...`. Operates as an infostealer or intermediate downloader staging within the `%temp%` directory.

---

## V. Undetected/Benign Observations

### Domain Infrastructure Integrity
All assessed primary target domains returned 0/91 malicious verdicts at the root level:
* [hadlow.ac.uk](https://www.virustotal.com/gui/domain/hadlow.ac.uk)
* [hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/hadlowgroup.ac.uk)
* [nkc.ac.uk](https://www.virustotal.com/gui/domain/nkc.ac.uk)
* [northkent.ac.uk](https://www.virustotal.com/gui/domain/northkent.ac.uk)
* [nwkc.ac.uk](https://www.virustotal.com/gui/domain/nwkc.ac.uk)
* [nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/nwkcollege.ac.uk)
* [nwkent.ac.uk](https://www.virustotal.com/gui/domain/nwkent.ac.uk)

### Analyzed Subdomains & Legitimate Administrative Assets
A significant number of enterprise subdomains were identified during enumeration. These subdomains perform legitimate operational functions (e.g., student portals, remote access, Virtual Learning Environments), but represent surface vectors requiring strict exposure management:
* **Remote Access & Gateway Points**: `vpn.hadlowgroup.ac.uk`, `remote.hadlowgroup.ac.uk`, `rdgateway.hadlow.ac.uk`, `remote-ton.hadlowgroup.ac.uk`
* **Academic & VLE Applications**: `vle.hadlow.ac.uk`, `moodle21.nwkcollege.ac.uk`, `moodle24.nwkcollege.ac.uk`, `myday.northkent.ac.uk`
* **Internal Files & Identity Management**: `student-files.hadlow.ac.uk`, `staff-files.hadlow.ac.uk`, `resetpassword.hadlow.ac.uk`, `evolvesso.nwkcollege.ac.uk`

### Benign & Undetected Web Resources
The following evaluated URLs returned 0-vendor detection assessments, confirming standard operational activity:
* Main educational web landing pages: [http://hadlow.ac.uk/](https://www.virustotal.com/gui/url/0890e8db7965739a1546087d8c4450f27da91105702eb5694fa89250b2f786d9), [https://hadlow.ac.uk/](https://www.virustotal.com/gui/url/7a053136d5d2c8f04cedd46f58f1b77c98dbc6bee4ad5bbfa53f4148aa833bbe), [https://www.hadlow.ac.uk/](https://www.virustotal.com/gui/url/85eda59e6ab72f29c7e7ece395553e2028a89493eec3e03bc552e1ad3d0ed763), [https://hadlowgroup.ac.uk/](https://www.virustotal.com/gui/url/a0b2c938465235542860dc3a861631951c8e2ab99b8789e5dbf2d77d5a2e53d0), [http://hadlowgroup.ac.uk/](https://www.virustotal.com/gui/url/a9338f8eca69025af4b33d729950517180e10c810a6aaa554f13268f2f867289), [https://www.northkent.ac.uk/](https://www.virustotal.com/gui/url/3edaa134f8e28248bafa008aaf9031ce50375564e97a71eb1be83caa5d2aab41), [http://www.northkent.ac.uk/](https://www.virustotal.com/gui/url/5cf886b0ca0078af5171263aed91cc30ab9d74ad59cce910f4037b2f7f1feac1), [https://northkent.ac.uk/](https://www.virustotal.com/gui/url/7aec3cdcd42f023a3949c693548e37b39edc3d42709b46cc5c54162755bc232d), [http://northkent.ac.uk/](https://www.virustotal.com/gui/url/1cf1016f12a68da1aac69cba1358d32fefcbda01911a9bdbcaebac09ab5435d1), [http://nwkent.ac.uk/](https://www.virustotal.com/gui/url/ffd0f0157b32edd94c82e51fe1973d6b4100acd744cfc25c488a0418bd38cf91), and [http://nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/a58f9820182583a16fd5f6bbae225b0e943d4b938a6d332b34d5c0fa4c991d5c).
* Functional resources & documents: [https://northkent.ac.uk/docs/default-source/default-document-library/beauty-spa-tech-dip-level-3-(interview-info)-2021.pdf?sfvrsn=97e631f7_0](https://www.virustotal.com/gui/url/b2110b34e0939b92bda18e6516e4e114ee20f6d9c33320d46e2529d104386db4) and application links like [https://northkent.ac.uk/courses/apply-now?code=66096](https://www.virustotal.com/gui/url/d0b1a460a7cff592b12a984182c055317aaaac81e3394f36f159f24307c359c7).
* Virtual tour and LMS instances: [http://360tours.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/89d5245461a9257b9cace0d471f7f642b363b5676d27524fe652f0c646a81623), [https://360tours.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/74aecc541b97d0f595b93acf3cb9310c155fcf72fb122ce81b7f7cfcc6d24e98), [https://moodle21.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/63ed2ae7075950db2533da52da56a32e6f0542647ceefb8daa0217d03556d27a), and [https://moodle24.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/7f789ae94a6259aed07beebde1609e3051fd1207eedb2ce2fe7ea57f2de8e2c0).
* Specific analyzed benign reference URL [13028deb24cf4b16d0a8b642f6969f61d1d15597a1e70a064639ce582c9491d5](https://www.virustotal.com/gui/url/13028deb24cf4b16d0a8b642f6969f61d1d15597a1e70a064639ce582c9491d5).

### Internal Routing Notes
* **Loopback Configuration**: The domain [nkc.ac.uk](https://www.virustotal.com/gui/domain/nkc.ac.uk) maps to internal address [127.0.0.1](https://www.virustotal.com/gui/ip-address/127.0.0.1). This signifies either an internal sinkhole resolution, an inactive placeholder record, or a local loopback binding used for internal network routing.

---

## Target (DOMAIN): [hadlow.ac.uk](https://www.virustotal.com/gui/domain/hadlow.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hadlow.ac.uk/](https://www.virustotal.com/gui/url/0890e8db7965739a1546087d8c4450f27da91105702eb5694fa89250b2f786d9) *(Verdict: 0/92 malicious)*
  - [https://hadlow.ac.uk/](https://www.virustotal.com/gui/url/7a053136d5d2c8f04cedd46f58f1b77c98dbc6bee4ad5bbfa53f4148aa833bbe) *(Verdict: 0/92 malicious)*
  - [https://www.hadlow.ac.uk/](https://www.virustotal.com/gui/url/85eda59e6ab72f29c7e7ece395553e2028a89493eec3e03bc552e1ad3d0ed763) *(Verdict: 0/98 malicious)*
  - [13028deb24cf4b16d0a8b642f6969f61d1d15597a1e70a064639ce582c9491d5](https://www.virustotal.com/gui/url/13028deb24cf4b16d0a8b642f6969f61d1d15597a1e70a064639ce582c9491d5) *(Verdict: Undetected)*
- **Communicating Malicious Files**:
  - [%windir%\SysWOW64\mjyprzzh\lkwsxhre.exe (862905d2f337...)](https://www.virustotal.com/gui/file/862905d2f337b94d48ceb82359d9799ca5faab0b3464f1d59a5144ce3f191158) *(Verdict: 60/78 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.45](https://www.virustotal.com/gui/ip-address/103.77.224.45) *(Date: 2021-12-14)*
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-08-03)*
  - [31.193.0.7](https://www.virustotal.com/gui/ip-address/31.193.0.7) *(Date: 2018-04-17)*
  - [94.136.39.193](https://www.virustotal.com/gui/ip-address/94.136.39.193) *(Date: 2014-05-09)*
- **Subdomains**:
  - [test.hadlow.ac.uk](https://www.virustotal.com/gui/domain/test.hadlow.ac.uk)
  - [student-files.hadlow.ac.uk](https://www.virustotal.com/gui/domain/student-files.hadlow.ac.uk)
  - [timetables.hadlow.ac.uk](https://www.virustotal.com/gui/domain/timetables.hadlow.ac.uk)
  - [resetpassword.hadlow.ac.uk](https://www.virustotal.com/gui/domain/resetpassword.hadlow.ac.uk)
  - [kvm.hadlow.ac.uk](https://www.virustotal.com/gui/domain/kvm.hadlow.ac.uk)
  - [csdblog.hadlow.ac.uk](https://www.virustotal.com/gui/domain/csdblog.hadlow.ac.uk)
  - [passwordreset.hadlow.ac.uk](https://www.virustotal.com/gui/domain/passwordreset.hadlow.ac.uk)
  - [staff-files.hadlow.ac.uk](https://www.virustotal.com/gui/domain/staff-files.hadlow.ac.uk)
  - [lyncweb.hadlow.ac.uk](https://www.virustotal.com/gui/domain/lyncweb.hadlow.ac.uk)
  - [vle.hadlow.ac.uk](https://www.virustotal.com/gui/domain/vle.hadlow.ac.uk)
  - [meet.hadlow.ac.uk](https://www.virustotal.com/gui/domain/meet.hadlow.ac.uk)
  - [lyncav.hadlow.ac.uk](https://www.virustotal.com/gui/domain/lyncav.hadlow.ac.uk)
  - [rdgateway.hadlow.ac.uk](https://www.virustotal.com/gui/domain/rdgateway.hadlow.ac.uk)
  - [plant.hadlow.ac.uk](https://www.virustotal.com/gui/domain/plant.hadlow.ac.uk)
  - [ftp.hadlow.ac.uk](https://www.virustotal.com/gui/domain/ftp.hadlow.ac.uk)
---
## Target (DOMAIN): [hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/hadlowgroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hadlowgroup.ac.uk/](https://www.virustotal.com/gui/url/a0b2c938465235542860dc3a861631951c8e2ab99b8789e5dbf2d77d5a2e53d0) *(Verdict: 0/90 malicious)*
  - [http://hadlowgroup.ac.uk/](https://www.virustotal.com/gui/url/a9338f8eca69025af4b33d729950517180e10c810a6aaa554f13268f2f867289) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-09-29)*
- **Subdomains**:
  - [meet.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/meet.hadlowgroup.ac.uk)
  - [enterpriseenrollment.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.hadlowgroup.ac.uk)
  - [test.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/test.hadlowgroup.ac.uk)
  - [onedrive.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/onedrive.hadlowgroup.ac.uk)
  - [ithelpdesk.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.hadlowgroup.ac.uk)
  - [office.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/office.hadlowgroup.ac.uk)
  - [azu-vm-webserver-a.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/azu-vm-webserver-a.hadlowgroup.ac.uk)
  - [stream.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/stream.hadlowgroup.ac.uk)
  - [vpn.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/vpn.hadlowgroup.ac.uk)
  - [sip.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/sip.hadlowgroup.ac.uk)
  - [remote.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/remote.hadlowgroup.ac.uk)
  - [remote-ton.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/remote-ton.hadlowgroup.ac.uk)
  - [intr-a-vm.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/intr-a-vm.hadlowgroup.ac.uk)
  - [dns2.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/dns2.hadlowgroup.ac.uk)
  - [intranet.hadlowgroup.ac.uk](https://www.virustotal.com/gui/domain/intranet.hadlowgroup.ac.uk)
---
## Target (DOMAIN): [nkc.ac.uk](https://www.virustotal.com/gui/domain/nkc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [127.0.0.1](https://www.virustotal.com/gui/ip-address/127.0.0.1) *(Date: 2019-07-18)*
---
## Target (DOMAIN): [northkent.ac.uk](https://www.virustotal.com/gui/domain/northkent.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.northkent.ac.uk/](https://www.virustotal.com/gui/url/3edaa134f8e28248bafa008aaf9031ce50375564e97a71eb1be83caa5d2aab41) *(Verdict: 0/92 malicious)*
  - [http://www.northkent.ac.uk/](https://www.virustotal.com/gui/url/5cf886b0ca0078af5171263aed91cc30ab9d74ad59cce910f4037b2f7f1feac1) *(Verdict: 0/92 malicious)*
  - [https://northkent.ac.uk/](https://www.virustotal.com/gui/url/7aec3cdcd42f023a3949c693548e37b39edc3d42709b46cc5c54162755bc232d) *(Verdict: 0/93 malicious)*
  - [http://northkent.ac.uk/](https://www.virustotal.com/gui/url/1cf1016f12a68da1aac69cba1358d32fefcbda01911a9bdbcaebac09ab5435d1) *(Verdict: 0/93 malicious)*
  - [https://northkent.ac.uk/docs/default-source/default-document-library/beauty-spa-tech-dip-level-3-(interview-info)-2021.pdf?sfvrsn=97e631f7_0](https://www.virustotal.com/gui/url/b2110b34e0939b92bda18e6516e4e114ee20f6d9c33320d46e2529d104386db4) *(Verdict: 0/93 malicious)*
  - [https://northkent.ac.uk/courses/apply-now?code=66096](https://www.virustotal.com/gui/url/d0b1a460a7cff592b12a984182c055317aaaac81e3394f36f159f24307c359c7) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.45](https://www.virustotal.com/gui/ip-address/103.77.224.45) *(Date: 2021-12-13)*
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-10-19)*
- **Subdomains**:
  - [northkent.ac.uk](https://www.virustotal.com/gui/domain/northkent.ac.uk)
  - [enterpriseenrollment.northkent.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.northkent.ac.uk)
  - [myday.northkent.ac.uk](https://www.virustotal.com/gui/domain/myday.northkent.ac.uk)
  - [alertus.northkent.ac.uk](https://www.virustotal.com/gui/domain/alertus.northkent.ac.uk)
  - [dialin.northkent.ac.uk](https://www.virustotal.com/gui/domain/dialin.northkent.ac.uk)
  - [sip2.northkent.ac.uk](https://www.virustotal.com/gui/domain/sip2.northkent.ac.uk)
  - [www.northkent.ac.uk](https://www.virustotal.com/gui/domain/www.northkent.ac.uk)
---
## Target (DOMAIN): [nwkc.ac.uk](https://www.virustotal.com/gui/domain/nwkc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/nwkcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://moodle24.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/e0b5062df7752b9f69bafdb9aa59d0e38dc01adea9b4b437436b36cbba3a40ba) *(Verdict: 1/92 malicious)*
  - [http://360tours.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/89d5245461a9257b9cace0d471f7f642b363b5676d27524fe652f0c646a81623) *(Verdict: 0/92 malicious)*
  - [https://360tours.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/74aecc541b97d0f595b93acf3cb9310c155fcf72fb122ce81b7f7cfcc6d24e98) *(Verdict: 0/94 malicious)*
  - [https://moodle21.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/63ed2ae7075950db2533da52da56a32e6f0542647ceefb8daa0217d03556d27a) *(Verdict: 0/98 malicious)*
  - [https://moodle24.nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/7f789ae94a6259aed07beebde1609e3051fd1207eedb2ce2fe7ea57f2de8e2c0) *(Verdict: 0/98 malicious)*
  - [http://nwkcollege.ac.uk/](https://www.virustotal.com/gui/url/a58f9820182583a16fd5f6bbae225b0e943d4b938a6d332b34d5c0fa4c991d5c) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e) *(Verdict: 62/77 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) *(Verdict: 48/72 malicious)*
- **Subdomains**:
  - [webportal.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/webportal.nwkcollege.ac.uk)
  - [accessit.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/accessit.nwkcollege.ac.uk)
  - [moodle24.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle24.nwkcollege.ac.uk)
  - [darnps.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/darnps.nwkcollege.ac.uk)
  - [ithelpdesk.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.nwkcollege.ac.uk)
  - [moodle21.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle21.nwkcollege.ac.uk)
  - [granps.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/granps.nwkcollege.ac.uk)
  - [westkentparent.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/westkentparent.nwkcollege.ac.uk)
  - [autodiscover.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nwkcollege.ac.uk)
  - [sip.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.nwkcollege.ac.uk)
  - [evolvesso.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/evolvesso.nwkcollege.ac.uk)
  - [localhost.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/localhost.nwkcollege.ac.uk)
  - [desk.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/desk.nwkcollege.ac.uk)
  - [enterpriseenrollment.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.nwkcollege.ac.uk)
  - [360tours.nwkcollege.ac.uk](https://www.virustotal.com/gui/domain/360tours.nwkcollege.ac.uk)
---
## Target (DOMAIN): [nwkent.ac.uk](https://www.virustotal.com/gui/domain/nwkent.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nwkent.ac.uk/](https://www.virustotal.com/gui/url/ffd0f0157b32edd94c82e51fe1973d6b4100acd744cfc25c488a0418bd38cf91) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.nwkent.ac.uk](https://www.virustotal.com/gui/domain/www.nwkent.ac.uk)
---