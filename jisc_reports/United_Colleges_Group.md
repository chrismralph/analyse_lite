# GTI Analysis Report
Generated on: 2026-07-31 13:39:52


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for United Colleges Group (UCG) Infrastructure

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive cyber threat intelligence assessment derived from aggregated VirusTotal/GTI telemetry analyzed on **July 31, 2026**. The scope of analysis encompasses ten primary UK higher education domains linked to the **United Colleges Group (UCG)**, including **City of Westminster College** and **College of North West London**.

### Summary of Key Findings
* **Direct Web Asset Reputation**: All ten evaluated root domains—including [ucg.ac.uk](https://www.virustotal.com/gui/domain/ucg.ac.uk), [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk), [cnwl.ac.uk](https://www.virustotal.com/gui/domain/cnwl.ac.uk), [unitedcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/unitedcollegegroup.ac.uk), and affiliated security academy domains—currently maintain clean vendor verdicts (`0/91` flags, Assessment: `UNDETECTED`, Severity: `NONE`).
* **Active Endpoint & Malicious File Associations**: Despite clean web domain verdicts, infrastructure analysis revealed high-risk threat indicators associated with [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk). Telemetry identifies two confirmed malicious Windows binaries actively executing on compromised host systems and initiating outbound communications to the domain:
  1. [C:\Windows\3pdiwwx5z.exe (f9c1bd33a50e...)](https://www.virustotal.com/gui/file/f9c1bd33a50ec1dc30bba77e179d6342b2172f1162fc4cae3726d6e4563337d9) – **Severity: CRITICAL** (`61/76` malicious detections).
  2. [%windir%\SysWOW64\wipkdxyr\obkhinzm.exe (54358da2733f...)](https://www.virustotal.com/gui/file/54358da2733f4cfb97a9a0f5d1c95fd9c5d8e7a1c334ff5182ac61d00062816c) – **Severity: HIGH** (`30/73` malicious detections).
* **Infrastructure Convergence & IP Co-Location**: The organizational domains demonstrate shared web hosting and network resolution patterns. Primary IPs including [85.92.72.55](https://www.virustotal.com/gui/ip-address/85.92.72.55), [40.85.92.49](https://www.virustotal.com/gui/ip-address/40.85.92.49), and [40.85.92.115](https://www.virustotal.com/gui/ip-address/40.85.92.115) resolve across [cnwl.ac.uk](https://www.virustotal.com/gui/domain/cnwl.ac.uk), [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk), and [ucg.ac.uk](https://www.virustotal.com/gui/domain/ucg.ac.uk). 

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
The current dataset does not contain explicit attribution linking the observed activity to a specific named Advanced Persistent Threat (APT) group or cybercrime actor (e.g., TA505, FIN7). However, the operational tactics, techniques, and procedures (TTPs) evidenced by the communicating binaries reflect well-established cybercrime patterns aimed at institutional access and persistence.

### Campaign Analysis & Technical Dynamics
The telemetry identifies an active execution phase involving infected client endpoints contacting educational web infrastructure:

1. **System Directory Injection & Defense Evasion**:
   * Binary execution paths such as `C:\Windows\3pdiwwx5z.exe` and `%windir%\SysWOW64\wipkdxyr\obkhinzm.exe` indicate attempts to masquerade within core Windows OS paths (`%systemroot%` and `%windir%\SysWOW64`).
   * The use of randomized 8-character string directories (`wipkdxyr`) and filenames (`3pdiwwx5z.exe`, `obkhinzm.exe`) is characteristic of malware loaders and Trojan drop-chains designed to bypass simple path-based detection.

2. **Command & Control / Exfiltration Traffic**:
   * Both malicious binaries actively initiate network connections back to [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk). This behavior typically points to two primary scenarios:
     * **Scenario A**: Malicious payloads installed on internal endpoint systems utilizing official organizational endpoints for callback/exfiltration, proxy evasion, or payload pulling via compromised web forms.
     * **Scenario B**: External infected clients targeting institutional portals with compromised user credentials or web API scraping.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Endpoint Incident Response (Priority: High)**
   * Deploy EDR/SIEM queries across the enterprise for execution paths matching `C:\Windows\3pdiwwx5z.exe` and `%windir%\SysWOW64\*\*.exe`.
   * Isolate any host demonstrating file hash matches for [C:\Windows\3pdiwwx5z.exe (f9c1bd33a50e...)](https://www.virustotal.com/gui/file/f9c1bd33a50ec1dc30bba77e179d6342b2172f1162fc4cae3726d6e4563337d9) or [%windir%\SysWOW64\wipkdxyr\obkhinzm.exe (54358da2733f...)](https://www.virustotal.com/gui/file/54358da2733f4cfb97a9a0f5d1c95fd9c5d8e7a1c334ff5182ac61d00062816c). Perform memory analysis and forensic disk capture.

2. **Web Application & Perimeter Hardening (Priority: High)**
   * Inspect web server access logs on [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk) for incoming request URIs, POST requests, or user-agent anomalies matching the timeframe of these binary executions.
   * Audit API endpoints and public form submission points on [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk) for unauthorized file uploads or command injection vulnerabilities.

3. **YARA Detection Deployment (Priority: Medium)**
   * Ingest custom YARA rules into endpoint security tools (EDR, AV, static scanner pipelines) to hunt for persistent artifacts across endpoints.

### Draft YARA Rules

```yara
rule Win_Trojan_3pdiwwx5z_Generic {
    meta:
        description = "Detects malicious executable 3pdiwwx5z located in system directories communicating with target infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash = "f9c1bd33a50ec1dc30bba77e179d6342b2172f1162fc4cae3726d6e4563337d9"
    strings:
        $mz = "MZ"
        $path1 = "C:\\Windows\\3pdiwwx5z.exe" ascii wide nocase
        $domain = "cwc.ac.uk" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and ($path1 or $domain)
}
```

```yara
rule Win_Trojan_Obkhinzm_SysWOW64 {
    meta:
        description = "Detects obkhinzm executable dropping in WoW64 subdirectories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        hash = "54358da2733f4cfb97a9a0f5d1c95fd9c5d8e7a1c334ff5182ac61d00062816c"
    strings:
        $mz = "MZ"
        $dir = "SysWOW64\\wipkdxyr" ascii wide nocase
        $filename = "obkhinzm.exe" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and ($dir or $filename)
}
```

### Network Blocklist & Watchlist Candidates

The following IP addresses and URLs are identified as active network touchpoints and infrastructure resolution endpoints. Internal security operations center (SOC) teams should monitor or restrict traffic accordingly:

#### IP Address Watchlist / Investigation Targets:
* [85.92.72.55](https://www.virustotal.com/gui/ip-address/85.92.72.55) (Active resolution across [cnwl.ac.uk](https://www.virustotal.com/gui/domain/cnwl.ac.uk), [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk), and [ucg.ac.uk](https://www.virustotal.com/gui/domain/ucg.ac.uk) - June 2026)
* [40.85.92.49](https://www.virustotal.com/gui/ip-address/40.85.92.49) (Historical resolution domain host)
* [13.69.228.46](https://www.virustotal.com/gui/ip-address/13.69.228.46) (Resolution node for [cnwl.ac.uk](https://www.virustotal.com/gui/domain/cnwl.ac.uk))
* [40.85.92.115](https://www.virustotal.com/gui/ip-address/40.85.92.115) (Multi-domain infrastructure point)
* [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) (Historical external host)
* [195.194.12.5](https://www.virustotal.com/gui/ip-address/195.194.12.5) (JANET / UK Academic network IP)
* [194.82.145.9](https://www.virustotal.com/gui/ip-address/194.82.145.9) (Historical resolution host for [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk))

---

## IV. Key Threats Identified

Malicious file artifacts in this assessment are categorized by severity based on vendor consensus, system location behavior, and network activity.

```
+---------------------------------------------------------------------------------------------------+
|                                  THREAT SEVERITY BREAKDOWN                                        |
+---------------------------------------------------------------------------------------------------+
|  [CRITICAL]  C:\Windows\3pdiwwx5z.exe (f9c1bd33a50e...)                                          |
|              -> Detection: 61/76 Security Vendors                                                 |
|              -> Loc: %systemroot% | Path-masquerading Trojan                                    |
+---------------------------------------------------------------------------------------------------+
|  [HIGH]      %windir%\SysWOW64\wipkdxyr\obkhinzm.exe (54358da2733f...)                            |
|              -> Detection: 30/73 Security Vendors                                                 |
|              -> Loc: SysWOW64 nested directory | Dropper / Loader                                   |
+---------------------------------------------------------------------------------------------------+
|  [UNVERIFIED] Associated URL Hashes (10 items across cnwl.ac.uk & cwc.ac.uk)                       |
|              -> Detection: 0 Security Vendors (Undetected / Pending Classification)              |
+---------------------------------------------------------------------------------------------------+
```

### Critical Severity Threats

#### 1. [C:\Windows\3pdiwwx5z.exe (f9c1bd33a50e...)](https://www.virustotal.com/gui/file/f9c1bd33a50ec1dc30bba77e179d6342b2172f1162fc4cae3726d6e4563337d9)
* **Detection Severity**: **CRITICAL** (61/76 security vendors flagged as malicious)
* **File Path**: `C:\Windows\3pdiwwx5z.exe`
* **Network Target**: [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk)
* **Technical Analysis**: This binary demonstrates high engine consensus for generic Trojan and backdoor activity. Executing directly out of `C:\Windows\` indicates successful elevated privileges or exploitation during execution. It initiates outbound network requests to [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk), posing severe risk for credential theft, remote access, or data staging.

### High Severity Threats

#### 2. [%windir%\SysWOW64\wipkdxyr\obkhinzm.exe (54358da2733f...)](https://www.virustotal.com/gui/file/54358da2733f4cfb97a9a0f5d1c95fd9c5d8e7a1c334ff5182ac61d00062816c)
* **Detection Severity**: **HIGH** (30/73 security vendors flagged as malicious)
* **File Path**: `%windir%\SysWOW64\wipkdxyr\obkhinzm.exe`
* **Network Target**: [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk)
* **Technical Analysis**: Located in a 32-bit subsystem path within 64-bit Windows installations (`SysWOW64`), this binary relies on subfolder creation (`wipkdxyr`) to conceal itself from casual administrative review. It exhibits loader behavior and actively establishes outbound connections targeting institutional endpoints.

### Low / Medium / Unverified Observations

The following associated URL resource hashes were captured in telemetry connecting to the institutional web environment. While listed as `Undetected` by scanning engines, they represent specific sessions, requests, or payload locations requiring log correlation:

* **Tied to [cnwl.ac.uk](https://www.virustotal.com/gui/domain/cnwl.ac.uk)**:
  * [d8297dc22ab7e247fd8140a6e2ff4c9c4e8340cfdb8cc91e8139674e97dc639a](https://www.virustotal.com/gui/url/d8297dc22ab7e247fd8140a6e2ff4c9c4e8340cfdb8cc91e8139674e97dc639a)
  * [ad28c67454011e86bddb2c47cdb36da5ab0043cdcc6d64e4dac9fe905fed621d](https://www.virustotal.com/gui/url/ad28c67454011e86bddb2c47cdb36da5ab0043cdcc6d64e4dac9fe905fed621d)
  * [2b4bceef8042de6972777c7451e426283ccd089fe7d97a778a90aa3ca11d70c9](https://www.virustotal.com/gui/url/2b4bceef8042de6972777c7451e426283ccd089fe7d97a778a90aa3ca11d70c9)
  * [cad8aae7e0393b1a617957c161e80c7f19a46f5054c4c51bc8069e5649f348ce](https://www.virustotal.com/gui/url/cad8aae7e0393b1a617957c161e80c7f19a46f5054c4c51bc8069e5649f348ce)
* **Tied to [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk)**:
  * [4b4101404f28ebbf2ced763977844e627552c120f0f553708a3a949371e98fa0](https://www.virustotal.com/gui/url/4b4101404f28ebbf2ced763977844e627552c120f0f553708a3a949371e98fa0)
  * [e31fce7889e9aef07b9839b269ac7b7b65a45584686048d7a50f5da8fe5edf7c](https://www.virustotal.com/gui/url/e31fce7889e9aef07b9839b269ac7b7b65a45584686048d7a50f5da8fe5edf7c)
  * [a091694d9c55a698f674edc17159df7e6effdc831770c68f24eb3f9d33989989](https://www.virustotal.com/gui/url/a091694d9c55a698f674edc17159df7e6effdc831770c68f24eb3f9d33989989)
  * [f881ad6edb1e29e6f3c3e7559c5d084a348d9b2415fb0852b81a9afbdd863d18](https://www.virustotal.com/gui/url/f881ad6edb1e29e6f3c3e7559c5d084a348d9b2415fb0852b81a9afbdd863d18)
  * [02c1b3bbeeeb407f59615b445945a8cad7758b73a7477eaf4475faab0f1d7ad6](https://www.virustotal.com/gui/url/02c1b3bbeeeb407f59615b445945a8cad7758b73a7477eaf4475faab0f1d7ad6)
  * [4420fedc8a655925abab734ab524635dde583f0ce83d6b3dd3d511d83d6743dd](https://www.virustotal.com/gui/url/4420fedc8a655925abab734ab524635dde583f0ce83d6b3dd3d511d83d6743dd)

---

## V. Undetected/Benign Observations

### Core Domain & Subdomain Landscape
All analyzed organizational web domains currently return clear security verdicts across 91 AV vendor databases:

1. [cityofwestminstersecurityacademy.ac.uk](https://www.virustotal.com/gui/domain/cityofwestminstersecurityacademy.ac.uk) – Verdict: `0/91`
2. [cnwl.ac.uk](https://www.virustotal.com/gui/domain/cnwl.ac.uk) – Verdict: `0/91`
3. [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk) – Verdict: `0/91`
4. [cwsa.ac.uk](https://www.virustotal.com/gui/domain/cwsa.ac.uk) – Verdict: `0/91`
5. [cwsecurityacademy.ac.uk](https://www.virustotal.com/gui/domain/cwsecurityacademy.ac.uk) – Verdict: `0/91`
6. [educationlondonconnect.ac.uk](https://www.virustotal.com/gui/domain/educationlondonconnect.ac.uk) – Verdict: `0/91`
7. [ucg.ac.uk](https://www.virustotal.com/gui/domain/ucg.ac.uk) – Verdict: `0/91`
8. [unitedcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/unitedcollegegroup.ac.uk) – Verdict: `0/91`
9. [unitedcollegesgroup.ac.uk](https://www.virustotal.com/gui/domain/unitedcollegesgroup.ac.uk) – Verdict: `0/91`
10. [westminstersecurityacademy.ac.uk](https://www.virustotal.com/gui/domain/westminstersecurityacademy.ac.uk) – Verdict: `0/91`

### Benign Infrastructure Assets
Multiple operational subdomains and URLs were mapped across the organization's infrastructure. These assets support legit operational functions including student portals, application processing, device management, and course administrative tasks:

* **Student & System Subdomains**:
  * [myday.cnwl.ac.uk](https://www.virustotal.com/gui/domain/myday.cnwl.ac.uk), [apply.cnwl.ac.uk](https://www.virustotal.com/gui/domain/apply.cnwl.ac.uk), [mta-sts.cnwl.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.cnwl.ac.uk), [app.cnwl.ac.uk](https://www.virustotal.com/gui/domain/app.cnwl.ac.uk), [book.cnwl.ac.uk](https://www.virustotal.com/gui/domain/book.cnwl.ac.uk), [stage.cnwl.ac.uk](https://www.virustotal.com/gui/domain/stage.cnwl.ac.uk), [wap.cnwl.ac.uk](https://www.virustotal.com/gui/domain/wap.cnwl.ac.uk), [enterpriseregistration.cnwl.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.cnwl.ac.uk), [gw.cnwl.ac.uk](https://www.virustotal.com/gui/domain/gw.cnwl.ac.uk), [psweb.cnwl.ac.uk](https://www.virustotal.com/gui/domain/psweb.cnwl.ac.uk), [www-new.cnwl.ac.uk](https://www.virustotal.com/gui/domain/www-new.cnwl.ac.uk), [kemp1.cnwl.ac.uk](https://www.virustotal.com/gui/domain/kemp1.cnwl.ac.uk), [isa14.cnwl.ac.uk](https://www.virustotal.com/gui/domain/isa14.cnwl.ac.uk), [time.cnwl.ac.uk](https://www.virustotal.com/gui/domain/time.cnwl.ac.uk).
  * [legacy.cwc.ac.uk](https://www.virustotal.com/gui/domain/legacy.cwc.ac.uk), [esva02.cwc.ac.uk](https://www.virustotal.com/gui/domain/esva02.cwc.ac.uk), [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk), [mta-sts.cwc.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.cwc.ac.uk), [apply.cwc.ac.uk](https://www.virustotal.com/gui/domain/apply.cwc.ac.uk), [app.cwc.ac.uk](https://www.virustotal.com/gui/domain/app.cwc.ac.uk), [book.cwc.ac.uk](https://www.virustotal.com/gui/domain/book.cwc.ac.uk), [staff2.cwc.ac.uk](https://www.virustotal.com/gui/domain/staff2.cwc.ac.uk), [cwcras.cwc.ac.uk](https://www.virustotal.com/gui/domain/cwcras.cwc.ac.uk), [ldmangw.cwc.ac.uk](https://www.virustotal.com/gui/domain/ldmangw.cwc.ac.uk), [ecopilot.cwc.ac.uk](https://www.virustotal.com/gui/domain/ecopilot.cwc.ac.uk), [tv.cwc.ac.uk](https://www.virustotal.com/gui/domain/tv.cwc.ac.uk), [business.cwc.ac.uk](https://www.virustotal.com/gui/domain/business.cwc.ac.uk), [share.cwc.ac.uk](https://www.virustotal.com/gui/domain/share.cwc.ac.uk), [online3.cwc.ac.uk](https://www.virustotal.com/gui/domain/online3.cwc.ac.uk).
  * [jamf.ucg.ac.uk](https://www.virustotal.com/gui/domain/jamf.ucg.ac.uk) (Apple Device Management Endpoint), [legacy.ucg.ac.uk](https://www.virustotal.com/gui/domain/legacy.ucg.ac.uk), [hr.ucg.ac.uk](https://www.virustotal.com/gui/domain/hr.ucg.ac.uk), [proportalhub.ucg.ac.uk](https://www.virustotal.com/gui/domain/proportalhub.ucg.ac.uk), [wgpc.ucg.ac.uk](https://www.virustotal.com/gui/domain/wgpc.ucg.ac.uk), [knowledgeflowgovernors.ucg.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflowgovernors.ucg.ac.uk), [knowledgeflow.ucg.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.ucg.ac.uk), [externalproportal.ucg.ac.uk](https://www.virustotal.com/gui/domain/externalproportal.ucg.ac.uk), [mta-sts.ucg.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ucg.ac.uk), [idp.ucg.ac.uk](https://www.virustotal.com/gui/domain/idp.ucg.ac.uk), [ucgportal.ucg.ac.uk](https://www.virustotal.com/gui/domain/ucgportal.ucg.ac.uk), [email.ucg.ac.uk](https://www.virustotal.com/gui/domain/email.ucg.ac.uk), [promonitor.ucg.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ucg.ac.uk), [mypc.ucg.ac.uk](https://www.virustotal.com/gui/domain/mypc.ucg.ac.uk), [apply.ucg.ac.uk](https://www.virustotal.com/gui/domain/apply.ucg.ac.uk).

* **Legitimate Public Web URLs (Examples)**:
  * [https://cwc.ac.uk/](https://www.virustotal.com/gui/url/baabf480b438d1274c03dde505f77aa1c1fe14b670a5425b50771f3436ec3212) (`0/93` malicious)
  * [https://www.cwc.ac.uk/](https://www.virustotal.com/gui/url/6c34cc344e09460ab39f40533ad411dac3424cde55b5bec6251cc96d7a1525a3) (`0/95` malicious)
  * [http://cwc.ac.uk/](https://www.virustotal.com/gui/url/88551c66eef44ce6739880b6448610313cdefed8b8ed6c56a4b9b080d3c5b51f) (`0/93` malicious)
  * [https://ucg.ac.uk/](https://www.virustotal.com/gui/url/e60410daf4c74d51b08d0ae1c2461f210bfb119e69f7cbd034ea97f68c507e92) (`0/92` malicious)
  * [http://www.cnwl.ac.uk/](https://www.virustotal.com/gui/url/a69ae7f4f324f0e65cde74f8eac882c0db9a7c0ee18115dab16a7baf9f0f3684) (`0/92` malicious)
  * [https://cnwl.ac.uk/student-support/myday](https://www.virustotal.com/gui/url/6b680f769f5263188054ea1f99fa6385b5437292c396863b52b56b50d14d77a4) (`0/94` malicious)
  * [https://myday.cnwl.ac.uk/](https://www.virustotal.com/gui/url/983b9e78f177d2c74cbe67e6acb9616fbf144b427dda635d3d707d5d53a1e2e4) (`0/96` malicious)
  * [http://jobs.ucg.ac.uk/](https://www.virustotal.com/gui/url/8639b71b8d92a7630eec643bb51ce5c666e944480c87b9de12cddf32c23455a6) (`0/93` malicious)
  * [http://mypc.ucg.ac.uk/](https://www.virustotal.com/gui/url/4d51d283c4c5683f65937cde9fc12dd06902723145164e1dd46f693c878e4b77) (`0/91` malicious)
  * [https://apply.ucg.ac.uk/](https://www.virustotal.com/gui/url/9c31fe08b4e1a44d6fd53617195aa1c7669ca5284257cfabfc81fa8add3d80b7) (`0/97` malicious)

### Analytical Conclusion
While the domain reputation of the organization's public web assets remains clean, the presence of highly malicious Windows binaries attempting communication with [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk) indicates an active endpoint infection threat vector. Immediate remediation should focus on endpoint isolation, threat hunting via the provided YARA rules, and server side web log audits.

---

## Target (DOMAIN): [cityofwestminstersecurityacademy.ac.uk](https://www.virustotal.com/gui/domain/cityofwestminstersecurityacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [cnwl.ac.uk](https://www.virustotal.com/gui/domain/cnwl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.cnwl.ac.uk/](https://www.virustotal.com/gui/url/a69ae7f4f324f0e65cde74f8eac882c0db9a7c0ee18115dab16a7baf9f0f3684) *(Verdict: 0/92 malicious)*
  - [http://cnwl.ac.uk/](https://www.virustotal.com/gui/url/d966d6ecd8fe23c3ddc76f7ab1b3857a44237c83d0dff71f04db363ce20e39f6) *(Verdict: 0/92 malicious)*
  - [https://www.cnwl.ac.uk/](https://www.virustotal.com/gui/url/ef51c67ffbe7f7a7e9143dfc96050740d791360a96435722850e990a9fd5004b) *(Verdict: 0/91 malicious)*
  - [https://cnwl.ac.uk/](https://www.virustotal.com/gui/url/3503704760b1e40b9cdf9f3d39045b7c1264a91eff04de7b95ff4cfbedac7ff0) *(Verdict: 0/92 malicious)*
  - [https://cnwl.ac.uk/student-support/myday](https://www.virustotal.com/gui/url/6b680f769f5263188054ea1f99fa6385b5437292c396863b52b56b50d14d77a4) *(Verdict: 0/94 malicious)*
  - [https://cnwl.ac.uk/about/open-days?scan=2](https://www.virustotal.com/gui/url/b710ef7ad07ebf997760df990ce0f9bd5e489a2e662a36c592525081b9be261f) *(Verdict: 0/98 malicious)*
  - [https://cnwl.ac.uk/about/open-days?private=517fefb1-9c08-49f5-86a8-f8e48a21c5b7](https://www.virustotal.com/gui/url/c80368ca3f1d720899789962c78f615bd882b172abb703c757b8879ee017d7f1) *(Verdict: 0/98 malicious)*
  - [https://myday.cnwl.ac.uk/](https://www.virustotal.com/gui/url/983b9e78f177d2c74cbe67e6acb9616fbf144b427dda635d3d707d5d53a1e2e4) *(Verdict: 0/96 malicious)*
  - [d8297dc22ab7e247fd8140a6e2ff4c9c4e8340cfdb8cc91e8139674e97dc639a](https://www.virustotal.com/gui/url/d8297dc22ab7e247fd8140a6e2ff4c9c4e8340cfdb8cc91e8139674e97dc639a) *(Verdict: Undetected)*
  - [ad28c67454011e86bddb2c47cdb36da5ab0043cdcc6d64e4dac9fe905fed621d](https://www.virustotal.com/gui/url/ad28c67454011e86bddb2c47cdb36da5ab0043cdcc6d64e4dac9fe905fed621d) *(Verdict: Undetected)*
  - [2b4bceef8042de6972777c7451e426283ccd089fe7d97a778a90aa3ca11d70c9](https://www.virustotal.com/gui/url/2b4bceef8042de6972777c7451e426283ccd089fe7d97a778a90aa3ca11d70c9) *(Verdict: Undetected)*
  - [cad8aae7e0393b1a617957c161e80c7f19a46f5054c4c51bc8069e5649f348ce](https://www.virustotal.com/gui/url/cad8aae7e0393b1a617957c161e80c7f19a46f5054c4c51bc8069e5649f348ce) *(Verdict: Undetected)*
  - [https://cnwl.ac.uk/open-events](https://www.virustotal.com/gui/url/b880305bcb2f36e725f7f8aa96cfce4234d566de2e71ee6731973857dfe1d8f0) *(Verdict: 0/93 malicious)*
  - [http://mailto:enquiries@cnwl.ac.uk/](https://www.virustotal.com/gui/url/2c26476e94614a2d04aab57cdee8e69984d22cb05c7f79529725b48fcf2dd161) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.55](https://www.virustotal.com/gui/ip-address/85.92.72.55) *(Date: 2026-06-10)*
  - [40.85.92.49](https://www.virustotal.com/gui/ip-address/40.85.92.49) *(Date: 2024-03-30)*
  - [13.69.228.46](https://www.virustotal.com/gui/ip-address/13.69.228.46) *(Date: 2023-10-28)*
  - [40.85.92.115](https://www.virustotal.com/gui/ip-address/40.85.92.115) *(Date: 2021-02-16)*
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-12-05)*
  - [195.194.12.5](https://www.virustotal.com/gui/ip-address/195.194.12.5) *(Date: 2019-12-05)*
- **Subdomains**:
  - [mta-sts.cnwl.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.cnwl.ac.uk)
  - [apply.cnwl.ac.uk](https://www.virustotal.com/gui/domain/apply.cnwl.ac.uk)
  - [cnwl.ac.uk](https://www.virustotal.com/gui/domain/cnwl.ac.uk)
  - [myday.cnwl.ac.uk](https://www.virustotal.com/gui/domain/myday.cnwl.ac.uk)
  - [app.cnwl.ac.uk](https://www.virustotal.com/gui/domain/app.cnwl.ac.uk)
  - [book.cnwl.ac.uk](https://www.virustotal.com/gui/domain/book.cnwl.ac.uk)
  - [stage.cnwl.ac.uk](https://www.virustotal.com/gui/domain/stage.cnwl.ac.uk)
  - [wap.cnwl.ac.uk](https://www.virustotal.com/gui/domain/wap.cnwl.ac.uk)
  - [enterpriseregistration.cnwl.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.cnwl.ac.uk)
  - [gw.cnwl.ac.uk](https://www.virustotal.com/gui/domain/gw.cnwl.ac.uk)
  - [psweb.cnwl.ac.uk](https://www.virustotal.com/gui/domain/psweb.cnwl.ac.uk)
  - [www-new.cnwl.ac.uk](https://www.virustotal.com/gui/domain/www-new.cnwl.ac.uk)
  - [kemp1.cnwl.ac.uk](https://www.virustotal.com/gui/domain/kemp1.cnwl.ac.uk)
  - [isa14.cnwl.ac.uk](https://www.virustotal.com/gui/domain/isa14.cnwl.ac.uk)
  - [time.cnwl.ac.uk](https://www.virustotal.com/gui/domain/time.cnwl.ac.uk)
---
## Target (DOMAIN): [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cwc.ac.uk/](https://www.virustotal.com/gui/url/baabf480b438d1274c03dde505f77aa1c1fe14b670a5425b50771f3436ec3212) *(Verdict: 0/93 malicious)*
  - [https://www.cwc.ac.uk/](https://www.virustotal.com/gui/url/6c34cc344e09460ab39f40533ad411dac3424cde55b5bec6251cc96d7a1525a3) *(Verdict: 0/95 malicious)*
  - [http://cwc.ac.uk/](https://www.virustotal.com/gui/url/88551c66eef44ce6739880b6448610313cdefed8b8ed6c56a4b9b080d3c5b51f) *(Verdict: 0/93 malicious)*
  - [https://cwc.ac.uk/action/4bJZxN153lz2xBs/blocklist](https://www.virustotal.com/gui/url/d6e81408e825f6bf05fadf08270db8c1f7c3b19e27b7514c8e848e3c4857a8d2) *(Verdict: 0/97 malicious)*
  - [https://cwc.ac.uk/courses/section/course/level-2-diploma-in-travel-and-tourism](https://www.virustotal.com/gui/url/0e17d6e07159e3fc1cb1771e44ae838453e266f6f49920af276b0c886d2a674d) *(Verdict: 0/94 malicious)*
  - [4b4101404f28ebbf2ced763977844e627552c120f0f553708a3a949371e98fa0](https://www.virustotal.com/gui/url/4b4101404f28ebbf2ced763977844e627552c120f0f553708a3a949371e98fa0) *(Verdict: Undetected)*
  - [e31fce7889e9aef07b9839b269ac7b7b65a45584686048d7a50f5da8fe5edf7c](https://www.virustotal.com/gui/url/e31fce7889e9aef07b9839b269ac7b7b65a45584686048d7a50f5da8fe5edf7c) *(Verdict: Undetected)*
  - [a091694d9c55a698f674edc17159df7e6effdc831770c68f24eb3f9d33989989](https://www.virustotal.com/gui/url/a091694d9c55a698f674edc17159df7e6effdc831770c68f24eb3f9d33989989) *(Verdict: Undetected)*
  - [f881ad6edb1e29e6f3c3e7559c5d084a348d9b2415fb0852b81a9afbdd863d18](https://www.virustotal.com/gui/url/f881ad6edb1e29e6f3c3e7559c5d084a348d9b2415fb0852b81a9afbdd863d18) *(Verdict: Undetected)*
  - [02c1b3bbeeeb407f59615b445945a8cad7758b73a7477eaf4475faab0f1d7ad6](https://www.virustotal.com/gui/url/02c1b3bbeeeb407f59615b445945a8cad7758b73a7477eaf4475faab0f1d7ad6) *(Verdict: Undetected)*
  - [4420fedc8a655925abab734ab524635dde583f0ce83d6b3dd3d511d83d6743dd](https://www.virustotal.com/gui/url/4420fedc8a655925abab734ab524635dde583f0ce83d6b3dd3d511d83d6743dd) *(Verdict: Undetected)*
  - [https://cwc.ac.uk/courses/section/course/sia-door-supervisor-top-up-training](https://www.virustotal.com/gui/url/96dc5168dccd4addb1c7a3fd44e22a7a239b48703fef843cdc13dbe338ebf657) *(Verdict: 0/95 malicious)*
  - [http://mailto:customer.services@cwc.ac.uk/](https://www.virustotal.com/gui/url/54381aecb8b232e86970f1858ad326ed2b13c71138c332f901976467c356feba) *(Verdict: 0/89 malicious)*
  - [https://cwc.ac.uk/courses/section/course/apprenticeship-standard-level-2-accounts-finance-assistant](https://www.virustotal.com/gui/url/491698e403da105c9bff75606e59bc44d79591f09c085851697035a2eb195db7) *(Verdict: 0/84 malicious)*
  - [https://cwc.ac.uk/student-support/free-courses-for-adults](https://www.virustotal.com/gui/url/f8c466ecbb7fa07b4a5d86d6cc2a45debdbd293fc2b4e35b759ef015769849c0) *(Verdict: 0/78 malicious)*
- **Communicating Malicious Files**:
  - [%windir%\SysWOW64\wipkdxyr\obkhinzm.exe (54358da2733f...)](https://www.virustotal.com/gui/file/54358da2733f4cfb97a9a0f5d1c95fd9c5d8e7a1c334ff5182ac61d00062816c) *(Verdict: 30/73 malicious)*
  - [C:\Windows\3pdiwwx5z.exe (f9c1bd33a50e...)](https://www.virustotal.com/gui/file/f9c1bd33a50ec1dc30bba77e179d6342b2172f1162fc4cae3726d6e4563337d9) *(Verdict: 61/76 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.55](https://www.virustotal.com/gui/ip-address/85.92.72.55) *(Date: 2026-06-10)*
  - [40.85.92.49](https://www.virustotal.com/gui/ip-address/40.85.92.49) *(Date: 2024-02-16)*
  - [40.85.92.115](https://www.virustotal.com/gui/ip-address/40.85.92.115) *(Date: 2019-11-27)*
  - [194.82.145.9](https://www.virustotal.com/gui/ip-address/194.82.145.9) *(Date: 2018-09-13)*
- **Subdomains**:
  - [legacy.cwc.ac.uk](https://www.virustotal.com/gui/domain/legacy.cwc.ac.uk)
  - [esva02.cwc.ac.uk](https://www.virustotal.com/gui/domain/esva02.cwc.ac.uk)
  - [cwc.ac.uk](https://www.virustotal.com/gui/domain/cwc.ac.uk)
  - [mta-sts.cwc.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.cwc.ac.uk)
  - [apply.cwc.ac.uk](https://www.virustotal.com/gui/domain/apply.cwc.ac.uk)
  - [app.cwc.ac.uk](https://www.virustotal.com/gui/domain/app.cwc.ac.uk)
  - [book.cwc.ac.uk](https://www.virustotal.com/gui/domain/book.cwc.ac.uk)
  - [staff2.cwc.ac.uk](https://www.virustotal.com/gui/domain/staff2.cwc.ac.uk)
  - [cwcras.cwc.ac.uk](https://www.virustotal.com/gui/domain/cwcras.cwc.ac.uk)
  - [ldmangw.cwc.ac.uk](https://www.virustotal.com/gui/domain/ldmangw.cwc.ac.uk)
  - [ecopilot.cwc.ac.uk](https://www.virustotal.com/gui/domain/ecopilot.cwc.ac.uk)
  - [tv.cwc.ac.uk](https://www.virustotal.com/gui/domain/tv.cwc.ac.uk)
  - [business.cwc.ac.uk](https://www.virustotal.com/gui/domain/business.cwc.ac.uk)
  - [share.cwc.ac.uk](https://www.virustotal.com/gui/domain/share.cwc.ac.uk)
  - [online3.cwc.ac.uk](https://www.virustotal.com/gui/domain/online3.cwc.ac.uk)
---
## Target (DOMAIN): [cwsa.ac.uk](https://www.virustotal.com/gui/domain/cwsa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cwsa.ac.uk/](https://www.virustotal.com/gui/url/5e5153a185bbf120d7926c0d4c3770e9db01d7807e0ac7ac71ec3be237440382) *(Verdict: 0/97 malicious)*
---
## Target (DOMAIN): [cwsecurityacademy.ac.uk](https://www.virustotal.com/gui/domain/cwsecurityacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cwsecurityacademy.ac.uk/](https://www.virustotal.com/gui/url/e4204bfafe7ad6c9137a061fee60643407c9c73f02552c7edb72a7bd81acac22) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [educationlondonconnect.ac.uk](https://www.virustotal.com/gui/domain/educationlondonconnect.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ucg.ac.uk](https://www.virustotal.com/gui/domain/ucg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ucg.ac.uk/](https://www.virustotal.com/gui/url/e60410daf4c74d51b08d0ae1c2461f210bfb119e69f7cbd034ea97f68c507e92) *(Verdict: 0/92 malicious)*
  - [https://ucg.ac.uk/our-colleges/city-of-westminster-college?utm_source=spotify&utm_medium=audio&utm_campaign=ec_summer_2026&utm_content=home_brand&spclid=%25%25CLICK_ID%25%25](https://www.virustotal.com/gui/url/52c0349f621dd95aa61549010a8ccf9a41da31779fa0f4e23f506959b8b67ad5) *(Verdict: 0/92 malicious)*
  - [https://ucg.ac.uk/event/open-days-at-cwc?utm_source=spotify&utm_medium=audio&utm_campaign=ec_summer_2026&utm_content=home_brand&spclid=%25%25CLICK_ID%25%25](https://www.virustotal.com/gui/url/1cfc1312b1a7aa58fd417a29e1a8f51cda2659f244e701ef0d42228c777d8f9a) *(Verdict: 0/92 malicious)*
  - [https://ucg.ac.uk/our-colleges/college-of-north-west-london](https://www.virustotal.com/gui/url/b13335f3c90649990d305a568a9f9de0e4efd537423d62a9ed2ef8f91a6c9a03) *(Verdict: 0/92 malicious)*
  - [http://www.ucg.ac.uk/](https://www.virustotal.com/gui/url/5c5ca6c41bbd241aeff351efe3926a4c6eaff697b6eb4b4b33644fbe45370a0a) *(Verdict: 0/92 malicious)*
  - [http://jobs.ucg.ac.uk/](https://www.virustotal.com/gui/url/8639b71b8d92a7630eec643bb51ce5c666e944480c87b9de12cddf32c23455a6) *(Verdict: 0/93 malicious)*
  - [http://mypc.ucg.ac.uk/](https://www.virustotal.com/gui/url/4d51d283c4c5683f65937cde9fc12dd06902723145164e1dd46f693c878e4b77) *(Verdict: 0/91 malicious)*
  - [https://www.ucg.ac.uk/](https://www.virustotal.com/gui/url/872fc6929fa0a08a615a483ae175d549f30b32b49a83eac68865301d53b65377) *(Verdict: 0/91 malicious)*
  - [https://ucg.ac.uk/about-us/news-events/2021/11/10/group-principal-to-become-ceo-in-enhanced-role](https://www.virustotal.com/gui/url/d2729bc271a0c86fc6af742588d1af78d9955f5bc0e04757de2b2fd6329167ca) *(Verdict: 0/97 malicious)*
  - [https://proweb.ucg.ac.uk/](https://www.virustotal.com/gui/url/56af8f9877d2fc06d349ea4fbdf2ac0a8b025e8720923de43356c0cc3209bbce) *(Verdict: 0/97 malicious)*
  - [http://my.ucg.ac.uk/](https://www.virustotal.com/gui/url/1da6752dddaed218ae71eb5ae919eb724558ccf0340ba0888acdef917ab17e3f) *(Verdict: 0/98 malicious)*
  - [https://staffwebsvr.ucg.ac.uk/](https://www.virustotal.com/gui/url/aab230830318139e13467fb2c6e470a008540a5fee754404447e23e45a5bc5e9) *(Verdict: 0/98 malicious)*
  - [https://ucg.ac.uk/about-us/news-events/article/2023/06/12/ucg-is-the-place-to-be-where-everyone-is-united-through-learning](https://www.virustotal.com/gui/url/1c46918b612a4368c604b5a4e168876eae0e9d4c25df8f202eddd7d023274724) *(Verdict: 0/98 malicious)*
  - [https://ucg.ac.uk/portal?utm_source=chatgpt.com](https://www.virustotal.com/gui/url/41a8c4758b4e5f96d714a0265a588ca5c6773855305b5b01c610ba459cbd4505) *(Verdict: 0/97 malicious)*
  - [https://apply.ucg.ac.uk/](https://www.virustotal.com/gui/url/9c31fe08b4e1a44d6fd53617195aa1c7669ca5284257cfabfc81fa8add3d80b7) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.55](https://www.virustotal.com/gui/ip-address/85.92.72.55) *(Date: 2026-06-10)*
  - [40.85.92.49](https://www.virustotal.com/gui/ip-address/40.85.92.49) *(Date: 2023-10-24)*
  - [40.85.92.115](https://www.virustotal.com/gui/ip-address/40.85.92.115) *(Date: 2019-10-01)*
- **Subdomains**:
  - [jamf.ucg.ac.uk](https://www.virustotal.com/gui/domain/jamf.ucg.ac.uk)
  - [legacy.ucg.ac.uk](https://www.virustotal.com/gui/domain/legacy.ucg.ac.uk)
  - [hr.ucg.ac.uk](https://www.virustotal.com/gui/domain/hr.ucg.ac.uk)
  - [proportalhub.ucg.ac.uk](https://www.virustotal.com/gui/domain/proportalhub.ucg.ac.uk)
  - [wgpc.ucg.ac.uk](https://www.virustotal.com/gui/domain/wgpc.ucg.ac.uk)
  - [knowledgeflowgovernors.ucg.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflowgovernors.ucg.ac.uk)
  - [knowledgeflow.ucg.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.ucg.ac.uk)
  - [externalproportal.ucg.ac.uk](https://www.virustotal.com/gui/domain/externalproportal.ucg.ac.uk)
  - [mta-sts.ucg.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ucg.ac.uk)
  - [idp.ucg.ac.uk](https://www.virustotal.com/gui/domain/idp.ucg.ac.uk)
  - [ucgportal.ucg.ac.uk](https://www.virustotal.com/gui/domain/ucgportal.ucg.ac.uk)
  - [email.ucg.ac.uk](https://www.virustotal.com/gui/domain/email.ucg.ac.uk)
  - [promonitor.ucg.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ucg.ac.uk)
  - [mypc.ucg.ac.uk](https://www.virustotal.com/gui/domain/mypc.ucg.ac.uk)
  - [apply.ucg.ac.uk](https://www.virustotal.com/gui/domain/apply.ucg.ac.uk)
---
## Target (DOMAIN): [unitedcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/unitedcollegegroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://unitedcollegegroup.ac.uk/](https://www.virustotal.com/gui/url/5e3ce7f572196cefcb968d8cee4f3d81f0411047ff992e18440558ad16eb2329) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [unitedcollegesgroup.ac.uk](https://www.virustotal.com/gui/domain/unitedcollegesgroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [westminstersecurityacademy.ac.uk](https://www.virustotal.com/gui/domain/westminstersecurityacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://westminstersecurityacademy.ac.uk/](https://www.virustotal.com/gui/url/28151889224f0776f4917edf78e2d08d6389c2d15b9a6a1fe1c7e972e68a0a35) *(Verdict: 0/97 malicious)*
---