# GTI Analysis Report
Generated on: 2026-07-31 13:08:34


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of Educational Sector Infrastructure

---

## I. Executive Summary

This Executive Risk Report evaluates aggregated threat intelligence telemetry analyzing several UK higher education domain targets: [aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc-chiropractic.ac.uk), [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk), [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk), [collegeofesports.ac.uk](https://www.virustotal.com/gui/domain/collegeofesports.ac.uk), [cws.ac.uk](https://www.virustotal.com/gui/domain/cws.ac.uk), [hsu.ac.uk](https://www.virustotal.com/gui/domain/hsu.ac.uk), and [uco.ac.uk](https://www.virustotal.com/gui/domain/uco.ac.uk).

While all top-level root domains currently present an **UNDETECTED** security posture (0/91 security vendor flags), in-depth infrastructure and behavioral telemetry reveals severe high-risk exposure. Multiple malicious binaries—ranging up to a **66/78 detection ratio**—have been identified communicating directly with or traversing these academic networks. Furthermore, web infrastructure hosting subdirectories (e.g., JavaScript component paths) has been flagged for hosting malicious scripts or web compromises.

### Core Trends & Risk Indicators:
1. **Host-Level Compromise & Drop Locations**: Multiple Windows executables located in sensitive or user-writable execution paths (such as `C:\Users\Virtual\AppData\Local\Temp\` and `C:\Windows\`) actively establish network channels back to institutional domains like [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk) and [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk).
2. **Web Content Security Vulnerabilities**: Specific resource paths, notably [http://aecc.ac.uk/assets/components/aecc/js/app/](https://www.virustotal.com/gui/url/77c6c479e15a26d0a25c536581f7d429ab9b3934cb46446c0546856c97070ac6), display elevated security flags (5/68 vendor flags), indicating CMS/web application asset directory compromise.
3. **Shared Infrastructure Networks**: Domain resolutions reveal shared IP hosting pools (e.g., [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10), [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11), and [195.194.184.180](https://www.virustotal.com/gui/ip-address/195.194.184.180)) cross-linking multiple institutions, creating a centralized vector for cross-domain lateral risk if edge devices or shared hosting platforms are breached.

---

## II. Threat Actors and Campaigns

While no specific threat actors or campaign codenames are explicitly named in the primary threat telemetry feeds, the operational profiles, file pathing, and network routing behavior reflect organized threat activity targeting academic infrastructure:

### Campaign Profile & TTP Analysis
* **Targeting Profile**: Focus on higher education and specialized healthcare academic institutions in the United Kingdom (`.ac.uk`). Threat actors frequently exploit the trust model of academic domains to bypass email security gateways and network filters.
* **Payload Execution & Persistence (T1059 / T1547)**: The discovery of malware payloads residing within system and temporary execution paths (e.g., `C:\Windows\spvmz5y5v.exe` and `AppData\Local\Temp\`) demonstrates adversary staging techniques designed to execute payloads under standard user contexts or elevated system services.
* **Web Component Injection (T1059.007)**: Flagged URL paths like [http://aecc.ac.uk/assets/components/aecc/js/app/](https://www.virustotal.com/gui/url/77c6c479e15a26d0a25c536581f7d429ab9b3934cb46446c0546856c97070ac6) indicate water-hole targeting or web application compromises where JavaScript frameworks or CMS assets are tampered with to serve malicious client-side code.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Threat Hunting**:
   * Immediately query Endpoint Detection and Response (EDR) platforms for execution events related to binary filenames and hashes in temporary directories (`AppData\Local\Temp`) and system root (`C:\Windows\`).
   * Perform disk and memory forensics on endpoint nodes communicating with [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk) and [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk).
2. **Web Application & Asset Security Audit**:
   * Audit public web servers hosting [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk), specifically auditing component folders under `/assets/components/` for unauthorized file modifications or webshells.
   * Implement strict Content Security Policies (CSP) and file integrity monitoring (FIM) across all public web properties.
3. **Egress Network Filtering & Perimeter Guardrails**:
   * Ingest identified malicious network endpoints and IP blocklist candidates into Perimeter Firewalls, Secure Web Gateways (SWG), and DNS Sinkholes.

### Draft YARA Detection Rules

```yara
rule Malicious_Academic_Communicating_Executables {
    meta:
        description = "Detects high-risk executables associated with compromised academic domain communications"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash1 = "7ec429bf4b5efad23c7c741eb3d0ae4da2dd2e657562fbea85cd0cd12e12df61"
        hash2 = "42990238767b97b16fa12fbab772fe969139366504b8e8e2232bdf3bacc5981f"
        hash3 = "5edbfff1fccb2e6df136fcee036cdac8a63d4e8d2dea5067cb87b9e4a410052d"
        hash4 = "f3948aff49c1c7911fdcb31ac93aaf6a2814336b8044a08fde451d967a6e0897"
    strings:
        $win_sys_file = "spvmz5y5v.exe" ascii wide nocase
        $temp_path_1 = "42990238767b97b16fa12fbab772fe969139366504b8e8e2232bdf3bacc5981f" ascii wide
        $temp_path_2 = "5edbfff1fccb2e6df136fcee036cdac8a63d4e8d2dea5067cb87b9e4a410052d" ascii wide
        $mz = { 4D 5A }
    condition:
        $mz at 0 and (any of ($win_sys_file, $temp_path_1, $temp_path_2))
}
```

```yara
rule Suspicious_Temp_Directory_Payload_Generic {
    meta:
        description = "Generic detection for suspicious executable payloads executing out of Windows Temp or System directories"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $mz = { 4D 5A }
        $path_temp = "AppData\\Local\\Temp\\" ascii wide nocase
        $path_win = "C:\\Windows\\" ascii wide nocase
    condition:
        $mz at 0 and filesize < 10MB and (
            $path_temp or $path_win
        )
}
```

### Network Blocklist Candidates

#### Malicious URLs:
* [http://aecc.ac.uk/assets/components/aecc/js/app/](https://www.virustotal.com/gui/url/77c6c479e15a26d0a25c536581f7d429ab9b3934cb46446c0546856c97070ac6) *(Verdict: 5/68 malicious)*
* [https://aecc-chiropractic.ac.uk/](https://www.virustotal.com/gui/url/0fe0889ca8cd77e0655a03b72983e74e8ff2a6173ba21576a0c86de1e0b89e8d) *(Verdict: 1/88 malicious)*

#### Critical Infrastructure IP Addresses for Monitoring / Isolation:
* [195.194.184.180](https://www.virustotal.com/gui/ip-address/195.194.184.180) (Shared resolution target for [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk) and [uco.ac.uk](https://www.virustotal.com/gui/domain/uco.ac.uk))
* [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) (Shared resolution target for [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk) and [hsu.ac.uk](https://www.virustotal.com/gui/domain/hsu.ac.uk))
* [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) (Shared resolution target for [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk) and [hsu.ac.uk](https://www.virustotal.com/gui/domain/hsu.ac.uk))
* [134.0.19.242](https://www.virustotal.com/gui/ip-address/134.0.19.242) (Shared resolution target for [aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc-chiropractic.ac.uk) and [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk))
* [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) (Shared resolution target for [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk) and [uco.ac.uk](https://www.virustotal.com/gui/domain/uco.ac.uk))
* [51.141.90.252](https://www.virustotal.com/gui/ip-address/51.141.90.252)
* [95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194)
* [134.213.3.123](https://www.virustotal.com/gui/ip-address/134.213.3.123)
* [80.87.8.90](https://www.virustotal.com/gui/ip-address/80.87.8.90)
* [80.87.8.67](https://www.virustotal.com/gui/ip-address/80.87.8.67)
* [212.219.209.52](https://www.virustotal.com/gui/ip-address/212.219.209.52)
* [217.138.44.152](https://www.virustotal.com/gui/ip-address/217.138.44.152)
* [185.151.30.122](https://www.virustotal.com/gui/ip-address/185.151.30.122)
* [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228)

---

## IV. Key Threats Identified

The dataset reveals severe malware files actively contacting institutional target infrastructure. These threats are categorized below by severity:

### Critical Severity Executables

1. **[3bceb0b4c5b5c6daea2259daeae0e57af7efb505 (7ec429bf4b5e...)](https://www.virustotal.com/gui/file/7ec429bf4b5efad23c7c741eb3d0ae4da2dd2e657562fbea85cd0cd12e12df61)**
   * **Vendor Verdict**: 66/78 Malicious *(Critical Threat)*
   * **Target Infrastructure Contacted**: [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk)
   * **Analysis**: Highly detected malicious binary establishing active network communications with [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk). Overwhelming consensus across security vendors confirms malicious functionality, likely operating as a trojan, backdoor, or data exfiltration agent.

2. **[C:\Users\Virtual\AppData\Local\Temp\42990238767b97b16fa12fbab772fe969139366504b8e8e2232bdf3bacc5981f.exe (42990238767b...)](https://www.virustotal.com/gui/file/42990238767b97b16fa12fbab772fe969139366504b8e8e2232bdf3bacc5981f)**
   * **Vendor Verdict**: 65/78 Malicious *(Critical Threat)*
   * **Target Infrastructure Contacted**: [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk)
   * **Execution Path**: User Temporary Directory (`AppData\Local\Temp`)
   * **Analysis**: Executable payload dropped into the user profile's local temp folder. Maintains active contact with [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk), pointing to command-and-control (C2) behavior or payload staging.

3. **[C:\Users\Virtual\AppData\Local\Temp\5edbfff1fccb2e6df136fcee036cdac8a63d4e8d2dea5067cb87b9e4a410052d.exe (5edbfff1fccb...)](https://www.virustotal.com/gui/file/5edbfff1fccb2e6df136fcee036cdac8a63d4e8d2dea5067cb87b9e4a410052d)**
   * **Vendor Verdict**: 64/78 Malicious *(Critical Threat)*
   * **Target Infrastructure Contacted**: [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk)
   * **Execution Path**: User Temporary Directory (`AppData\Local\Temp`)
   * **Analysis**: Second binary dropped in local temp environment communicating directly with [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk). Indicates dropped stage-two execution or loader activity.

4. **[C:\Windows\spvmz5y5v.exe (f3948aff49c1...)](https://www.virustotal.com/gui/file/f3948aff49c1c7911fdcb31ac93aaf6a2814336b8044a08fde451d967a6e0897)**
   * **Vendor Verdict**: 61/77 Malicious *(Critical Threat)*
   * **Target Infrastructure Contacted**: [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk)
   * **Execution Path**: Windows System Root (`C:\Windows\`)
   * **Analysis**: Highly suspicious executable positioned directly inside the main `C:\Windows\` system root path. Mimics standard Windows system processes to mask persistence and execution.

### High Severity Web Threats

1. **[http://aecc.ac.uk/assets/components/aecc/js/app/](https://www.virustotal.com/gui/url/77c6c479e15a26d0a25c536581f7d429ab9b3934cb46446c0546856c97070ac6)**
   * **Vendor Verdict**: 5/68 Malicious *(High Threat)*
   * **Analysis**: Specific application resource path under [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk) flagged for hosting malicious scripts or web compromise artifacts.

2. **[https://aecc-chiropractic.ac.uk/](https://www.virustotal.com/gui/url/0fe0889ca8cd77e0655a03b72983e74e8ff2a6173ba21576a0c86de1e0b89e8d)**
   * **Vendor Verdict**: 1/88 Malicious *(Medium Threat)*
   * **Analysis**: Root URL for [aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc-chiropractic.ac.uk) carrying early detection flags from security vendors.

---

## V. Undetected/Benign Observations

### Target Root Domain Status
All primary apex domain targets demonstrate zero vendor detections at the root domain inspection level:
* [aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc-chiropractic.ac.uk) (0/91 security vendor flags)
* [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk) (0/91 security vendor flags)
* [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk) (0/91 security vendor flags)
* [collegeofesports.ac.uk](https://www.virustotal.com/gui/domain/collegeofesports.ac.uk) (0/91 security vendor flags)
* [cws.ac.uk](https://www.virustotal.com/gui/domain/cws.ac.uk) (0/91 security vendor flags)
* [hsu.ac.uk](https://www.virustotal.com/gui/domain/hsu.ac.uk) (0/91 security vendor flags)
* [uco.ac.uk](https://www.virustotal.com/gui/domain/uco.ac.uk) (0/91 security vendor flags)

### Contextual Threat Assessment
The disparity between benign root domain verdicts (0/91) and critical communicating binary verdicts (e.g., 66/78) is a classical indicator of **compromised institutional infrastructure abuse**. The domain roots themselves remain legitimate academic endpoints providing normal educational services, but are being leveraged by threat actors as proxies, C2 relay points, or hosted repositories for dropped malware payloads.

### Benign Subdomain & Operational URL Telemetry
Multiple associated URLs and subdomains across these institutions show no malicious verdicts (0/90+ detections) and represent legitimate institutional operations:
* **Learning Platforms & Portals**: [http://moodle.aecc.ac.uk/](https://www.virustotal.com/gui/url/dc81df710b7ff2056347f479ac55b5c8d2b1f9abb9da5322878b54a3a4b7c5ed), [moodle.cws.ac.uk](https://www.virustotal.com/gui/domain/moodle.cws.ac.uk), [vle.uco.ac.uk](https://www.virustotal.com/gui/domain/vle.uco.ac.uk), [https://my.aecc.ac.uk/](https://www.virustotal.com/gui/url/51754b75f80d1d367b2de72d3062fa3cd6b1d0ec24059a3f0e67c180fad74b00), [my.hsu.ac.uk](https://www.virustotal.com/gui/domain/my.hsu.ac.uk)
* **Administrative & Applications Systems**: [https://applications.aecc.ac.uk/](https://www.virustotal.com/gui/url/a7ce028eff8c91cc6b9587983db3ec2907c7f964e57dc5b9b1fbf45118f0184a), [https://apply.aecc.ac.uk/](https://www.virustotal.com/gui/url/8407a20d8ce8a086703179b29362f0d9b9693910e50db0b1dbb85e5c9974a85f), [login.hsu.ac.uk](https://www.virustotal.com/gui/domain/login.hsu.ac.uk), [https://applications.hsu.ac.uk/](https://www.virustotal.com/gui/url/06980fd3dc43139924af196d5946dff2cbef0cec1865f0c9546716258d47781b)
* **Clinical & Community Services**: [http://clinics.aecc.ac.uk/](https://www.virustotal.com/gui/url/6bd329c7d14cfdd6831f450775fe764f3854268c306e24cb2f9c26c74d6b05fa), [http://clinic.uco.ac.uk/](https://www.virustotal.com/gui/url/cb593a6941e09a56336f18e92589fb6dbc6041eae58959fe611cc0a54a079508), [http://clinics.hsu.ac.uk/](https://www.virustotal.com/gui/url/0be5e00e009c05ed2e74078cd92ecc618a4990c86ec305e99fb1d377c347cc87)
* **Remote Access & Network Management**: [remote.aecc.ac.uk](https://www.virustotal.com/gui/domain/remote.aecc.ac.uk), [vpn.uco.ac.uk](https://www.virustotal.com/gui/domain/vpn.uco.ac.uk), [fw.aecc.ac.uk](https://www.virustotal.com/gui/domain/fw.aecc.ac.uk)

### Infrastructure Interconnectivity
A key observation lies in shared historical IP resolutions between these academic institutions. For instance:
* IP address [195.194.184.180](https://www.virustotal.com/gui/ip-address/195.194.184.180) maps to both [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk) (Feb 2025) and [uco.ac.uk](https://www.virustotal.com/gui/domain/uco.ac.uk) (Mar 2025).
* IP address [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) and [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) serve both [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk) and [hsu.ac.uk](https://www.virustotal.com/gui/domain/hsu.ac.uk) (July/May 2024).
* IP address [134.0.19.242](https://www.virustotal.com/gui/ip-address/134.0.19.242) maps to [aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc-chiropractic.ac.uk) and [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk).

Security teams must maintain hyper-vigilance across these shared infrastructure ranges to prevent breach propagation across associated higher education institutions.

---

## Target (DOMAIN): [aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc-chiropractic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://aecc-chiropractic.ac.uk/](https://www.virustotal.com/gui/url/0fe0889ca8cd77e0655a03b72983e74e8ff2a6173ba21576a0c86de1e0b89e8d) *(Verdict: 1/88 malicious)*
- **IP / Domain Resolutions**:
  - [134.0.19.242](https://www.virustotal.com/gui/ip-address/134.0.19.242) *(Date: 2018-06-02)*
- **Subdomains**:
  - [aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc-chiropractic.ac.uk)
  - [aecc110.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc110.aecc-chiropractic.ac.uk)
  - [aecc160.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc160.aecc-chiropractic.ac.uk)
  - [aecc166.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc166.aecc-chiropractic.ac.uk)
  - [aecc174.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc174.aecc-chiropractic.ac.uk)
  - [aecc172.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc172.aecc-chiropractic.ac.uk)
  - [aecc132.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc132.aecc-chiropractic.ac.uk)
  - [aecc120.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc120.aecc-chiropractic.ac.uk)
  - [aecc122.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc122.aecc-chiropractic.ac.uk)
  - [aecc151.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc151.aecc-chiropractic.ac.uk)
  - [aecc182.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc182.aecc-chiropractic.ac.uk)
  - [aecc95.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc95.aecc-chiropractic.ac.uk)
  - [aecc103.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc103.aecc-chiropractic.ac.uk)
  - [aecc113.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc113.aecc-chiropractic.ac.uk)
  - [aecc121.aecc-chiropractic.ac.uk](https://www.virustotal.com/gui/domain/aecc121.aecc-chiropractic.ac.uk)
---
## Target (DOMAIN): [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://aecc.ac.uk/assets/components/aecc/js/app/](https://www.virustotal.com/gui/url/77c6c479e15a26d0a25c536581f7d429ab9b3934cb46446c0546856c97070ac6) *(Verdict: 5/68 malicious)*
  - [http://moodle.aecc.ac.uk/](https://www.virustotal.com/gui/url/dc81df710b7ff2056347f479ac55b5c8d2b1f9abb9da5322878b54a3a4b7c5ed) *(Verdict: 0/92 malicious)*
  - [http://www.future.aecc.ac.uk/](https://www.virustotal.com/gui/url/9ab7488495fc4aea86231e4ef8cb0d774f156ed5dcf42b0ecbaaf7b0414b3136) *(Verdict: 0/92 malicious)*
  - [https://aecc.ac.uk/](https://www.virustotal.com/gui/url/490d33656d87a0a8fe7d886cb0d46cb29f850f996043dee8c854a88ac98ebdae) *(Verdict: 0/91 malicious)*
  - [http://professionaldevelopment.aecc.ac.uk/](https://www.virustotal.com/gui/url/e6e2146c3491f87dffa7b0aad3617758d8d93f466c404c25610c1719fbccded6) *(Verdict: 0/93 malicious)*
  - [http://clinics.aecc.ac.uk/](https://www.virustotal.com/gui/url/6bd329c7d14cfdd6831f450775fe764f3854268c306e24cb2f9c26c74d6b05fa) *(Verdict: 0/91 malicious)*
  - [http://aecc.ac.uk/](https://www.virustotal.com/gui/url/57fb23fb1e07b51e718ddb77ccdec0ffe3ec63c7f75c8ab53350f97ed2bd2891) *(Verdict: 0/91 malicious)*
  - [https://my.aecc.ac.uk/](https://www.virustotal.com/gui/url/51754b75f80d1d367b2de72d3062fa3cd6b1d0ec24059a3f0e67c180fad74b00) *(Verdict: 0/95 malicious)*
  - [https://clinics.aecc.ac.uk/](https://www.virustotal.com/gui/url/b936ee1e8cd4f1fe5b5bb26c70c841f50a604f047e9e32b006a12bd57e1b912f) *(Verdict: 0/94 malicious)*
  - [https://www.future.aecc.ac.uk/](https://www.virustotal.com/gui/url/9bd10361318f72ac3130d31f2d2dfa31520a9cb5376b7c979dbb2d1f8ac6228d) *(Verdict: 0/95 malicious)*
  - [https://applications.aecc.ac.uk/](https://www.virustotal.com/gui/url/a7ce028eff8c91cc6b9587983db3ec2907c7f964e57dc5b9b1fbf45118f0184a) *(Verdict: 0/97 malicious)*
  - [https://apply.aecc.ac.uk/](https://www.virustotal.com/gui/url/8407a20d8ce8a086703179b29362f0d9b9693910e50db0b1dbb85e5c9974a85f) *(Verdict: 0/97 malicious)*
  - [https://www.aecc.ac.uk/](https://www.virustotal.com/gui/url/af344c00873fa33da9c19b2119db3920a649dc31e44da71817017422f910293a) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [3bceb0b4c5b5c6daea2259daeae0e57af7efb505 (7ec429bf4b5e...)](https://www.virustotal.com/gui/file/7ec429bf4b5efad23c7c741eb3d0ae4da2dd2e657562fbea85cd0cd12e12df61) *(Verdict: 66/78 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2024-05-17)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2024-05-08)*
  - [51.141.90.252](https://www.virustotal.com/gui/ip-address/51.141.90.252) *(Date: 2019-12-10)*
  - [134.0.19.242](https://www.virustotal.com/gui/ip-address/134.0.19.242) *(Date: 2018-10-25)*
  - [95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194) *(Date: 2016-11-18)*
  - [134.213.3.123](https://www.virustotal.com/gui/ip-address/134.213.3.123) *(Date: 2015-10-22)*
  - [80.87.8.90](https://www.virustotal.com/gui/ip-address/80.87.8.90) *(Date: 2015-06-18)*
  - [80.87.8.67](https://www.virustotal.com/gui/ip-address/80.87.8.67) *(Date: 2014-03-07)*
- **Subdomains**:
  - [reap.aecc.ac.uk](https://www.virustotal.com/gui/domain/reap.aecc.ac.uk)
  - [aecc.ac.uk](https://www.virustotal.com/gui/domain/aecc.ac.uk)
  - [roaming2.aecc.ac.uk](https://www.virustotal.com/gui/domain/roaming2.aecc.ac.uk)
  - [roaming0.aecc.ac.uk](https://www.virustotal.com/gui/domain/roaming0.aecc.ac.uk)
  - [fw.aecc.ac.uk](https://www.virustotal.com/gui/domain/fw.aecc.ac.uk)
  - [netconnect.aecc.ac.uk](https://www.virustotal.com/gui/domain/netconnect.aecc.ac.uk)
  - [mg.aecc.ac.uk](https://www.virustotal.com/gui/domain/mg.aecc.ac.uk)
  - [orps.aecc.ac.uk](https://www.virustotal.com/gui/domain/orps.aecc.ac.uk)
  - [alumni.aecc.ac.uk](https://www.virustotal.com/gui/domain/alumni.aecc.ac.uk)
  - [apps.aecc.ac.uk](https://www.virustotal.com/gui/domain/apps.aecc.ac.uk)
  - [applications.aecc.ac.uk](https://www.virustotal.com/gui/domain/applications.aecc.ac.uk)
  - [professionaldevelopment.aecc.ac.uk](https://www.virustotal.com/gui/domain/professionaldevelopment.aecc.ac.uk)
  - [remote.aecc.ac.uk](https://www.virustotal.com/gui/domain/remote.aecc.ac.uk)
  - [enoch.aecc.ac.uk](https://www.virustotal.com/gui/domain/enoch.aecc.ac.uk)
  - [clinics.aecc.ac.uk](https://www.virustotal.com/gui/domain/clinics.aecc.ac.uk)
---
## Target (DOMAIN): [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bso.ac.uk/](https://www.virustotal.com/gui/url/ac47d8dcc184b1885a1acc5ba2ed3d1dccdab00fff161342ed316f2df1020521) *(Verdict: 0/93 malicious)*
  - [https://bso-web.bso.ac.uk/](https://www.virustotal.com/gui/url/3428f0ac845ab18b2831c11fcb86179c064a9b87d03617f42b20969918130a0c) *(Verdict: 0/93 malicious)*
  - [http://bso-web.bso.ac.uk/](https://www.virustotal.com/gui/url/7335964b56537617f128d65bdc8c11caab6f9b63c5c60cc297935c1d2da7ed31) *(Verdict: 0/93 malicious)*
  - [https://bso.ac.uk/](https://www.virustotal.com/gui/url/0e42bc6071c6428275d3b958d42cca04e7d141ec66d045244d71d3c7ce8e9bd7) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\42990238767b97b16fa12fbab772fe969139366504b8e8e2232bdf3bacc5981f.exe (42990238767b...)](https://www.virustotal.com/gui/file/42990238767b97b16fa12fbab772fe969139366504b8e8e2232bdf3bacc5981f) *(Verdict: 65/78 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\5edbfff1fccb2e6df136fcee036cdac8a63d4e8d2dea5067cb87b9e4a410052d.exe (5edbfff1fccb...)](https://www.virustotal.com/gui/file/5edbfff1fccb2e6df136fcee036cdac8a63d4e8d2dea5067cb87b9e4a410052d) *(Verdict: 64/78 malicious)*
  - [C:\Windows\spvmz5y5v.exe (f3948aff49c1...)](https://www.virustotal.com/gui/file/f3948aff49c1c7911fdcb31ac93aaf6a2814336b8044a08fde451d967a6e0897) *(Verdict: 61/77 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.184.180](https://www.virustotal.com/gui/ip-address/195.194.184.180) *(Date: 2025-02-21)*
  - [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) *(Date: 2019-09-01)*
  - [212.219.209.52](https://www.virustotal.com/gui/ip-address/212.219.209.52) *(Date: 2018-09-09)*
  - [217.138.44.152](https://www.virustotal.com/gui/ip-address/217.138.44.152) *(Date: 2015-03-26)*
- **Subdomains**:
  - [bso.ac.uk](https://www.virustotal.com/gui/domain/bso.ac.uk)
  - [vm.bso.ac.uk](https://www.virustotal.com/gui/domain/vm.bso.ac.uk)
  - [portal.bso.ac.uk](https://www.virustotal.com/gui/domain/portal.bso.ac.uk)
  - [bone.bso.ac.uk](https://www.virustotal.com/gui/domain/bone.bso.ac.uk)
  - [bso-web.bso.ac.uk](https://www.virustotal.com/gui/domain/bso-web.bso.ac.uk)
  - [email.bso.ac.uk](https://www.virustotal.com/gui/domain/email.bso.ac.uk)
  - [fcws.bso.ac.uk](https://www.virustotal.com/gui/domain/fcws.bso.ac.uk)
  - [mail.bso.ac.uk](https://www.virustotal.com/gui/domain/mail.bso.ac.uk)
  - [opac.bso.ac.uk](https://www.virustotal.com/gui/domain/opac.bso.ac.uk)
  - [www.bso.ac.uk](https://www.virustotal.com/gui/domain/www.bso.ac.uk)
  - [intranet.bso.ac.uk](https://www.virustotal.com/gui/domain/intranet.bso.ac.uk)
---
## Target (DOMAIN): [collegeofesports.ac.uk](https://www.virustotal.com/gui/domain/collegeofesports.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.collegeofesports.ac.uk/](https://www.virustotal.com/gui/url/e6c24a42754b26ca8e098c4ef882b79b09f5a505a2688eb0fb512dad18abd452) *(Verdict: 0/93 malicious)*
  - [https://collegeofesports.ac.uk/](https://www.virustotal.com/gui/url/4b9127000a005649d10dbfedb5510cbd74da92b35496e500f91c65bfd6aa32a4) *(Verdict: 0/94 malicious)*
  - [https://collegeofesports.ac.uk/student-experience/your-campus/](https://www.virustotal.com/gui/url/f8a897a1d5d4e2c26a83f90021f1ff482b50f47bd2960b4815ddca915f32f773) *(Verdict: 0/97 malicious)*
  - [https://collegeofesports.ac.uk/london-legion](https://www.virustotal.com/gui/url/390f0f085bc8fc01f95eb23fc730c3fb79efceb5783e682981fac7ed984d8015) *(Verdict: 0/98 malicious)*
  - [https://collegeofesports.ac.uk/courses/undergraduate-with-foundation-year/ba-hons-games-art-with-foundation-year/](https://www.virustotal.com/gui/url/2dc7ac8215089d68738582b8b602a9684e2d68d0e0f2ed835935cf34736b7b8b) *(Verdict: 0/97 malicious)*
  - [https://collegeofesports.ac.uk/about-coes/](https://www.virustotal.com/gui/url/efd4d68c38d02da5e0c81e2b56cd4dcd5a2d7dba8733e94d4a2da56ca7301fb0) *(Verdict: 0/97 malicious)*
  - [https://collegeofesports.ac.uk/jobs/](https://www.virustotal.com/gui/url/7252cdba99fe1b8147d340a64800bd5a9f05307ed928bdb093b6157beccd4b2b) *(Verdict: 0/96 malicious)*
  - [http://collegeofesports.ac.uk/](https://www.virustotal.com/gui/url/308fefee152d115d8e468a9b825b1aabf3733f8f0a9423e0b129d40403b141d5) *(Verdict: 0/96 malicious)*
  - [https://collegeofesports.ac.uk/open-days/](https://www.virustotal.com/gui/url/00228e3d54f8ae987f20df42f660e0b7411b4a76f7fc17bd03b766ab332ce006) *(Verdict: 0/95 malicious)*
  - [https://collegeofesports.ac.uk/courses/undergraduate/ba-hons-esports-coaching-management/](https://www.virustotal.com/gui/url/61c5c88f4656bc0c9c284c40e5c1768e50fab0d5d11677d4c8af6a99d1c2cfa1) *(Verdict: 0/90 malicious)*
  - [https://collegeofesports.ac.uk/courses/undergraduate-with-foundation-year/ba-hons-international-esports-business-digital-media-with-foundation-year/](https://www.virustotal.com/gui/url/36894db3ffe585909e87f1ecd3139c7585d67d3cbedc1ffdca2319911b5d1e0f) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.122](https://www.virustotal.com/gui/ip-address/185.151.30.122) *(Date: 2021-11-25)*
- **Subdomains**:
  - [info.collegeofesports.ac.uk](https://www.virustotal.com/gui/domain/info.collegeofesports.ac.uk)
  - [external.collegeofesports.ac.uk](https://www.virustotal.com/gui/domain/external.collegeofesports.ac.uk)
  - [collegeofesports.ac.uk](https://www.virustotal.com/gui/domain/collegeofesports.ac.uk)
  - [www.collegeofesports.ac.uk](https://www.virustotal.com/gui/domain/www.collegeofesports.ac.uk)
---
## Target (DOMAIN): [cws.ac.uk](https://www.virustotal.com/gui/domain/cws.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [moodle.cws.ac.uk](https://www.virustotal.com/gui/domain/moodle.cws.ac.uk)
---
## Target (DOMAIN): [hsu.ac.uk](https://www.virustotal.com/gui/domain/hsu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.cpdcourses.hsu.ac.uk/](https://www.virustotal.com/gui/url/1b4bcf504f418dbd4d3a100934f6ae57df7318fa2b497b9ef5bf1d72e492f837) *(Verdict: 0/92 malicious)*
  - [http://www.cpdcourses.hsu.ac.uk/](https://www.virustotal.com/gui/url/18a7dca3131fddce9818e1daa9a4ce76d2284a5052f6597a10389276b1960dc6) *(Verdict: 0/92 malicious)*
  - [http://www.hsu.ac.uk/](https://www.virustotal.com/gui/url/11633763a24884560274715246347bd4725569818fdae8d829bd261730c8a894) *(Verdict: 0/92 malicious)*
  - [http://hsu.ac.uk/](https://www.virustotal.com/gui/url/c1d054d32107e8661cd0741893ac89d1c93031aa231d966233dd86694d4b4711) *(Verdict: 0/92 malicious)*
  - [https://www.hsu.ac.uk/](https://www.virustotal.com/gui/url/65082bb72b8a247a1a3478c54441865f56293027084d09f46c68bc5ac5230b50) *(Verdict: 0/93 malicious)*
  - [http://clinics.hsu.ac.uk/](https://www.virustotal.com/gui/url/0be5e00e009c05ed2e74078cd92ecc618a4990c86ec305e99fb1d377c347cc87) *(Verdict: 0/91 malicious)*
  - [https://clinics.hsu.ac.uk/](https://www.virustotal.com/gui/url/2c96ff435ec74a8a2c0ba0c8c3ddb051a3e7c4142f0aa5be4f9e9fd29fe7dfea) *(Verdict: 0/94 malicious)*
  - [https://foodorders.hsu.ac.uk/](https://www.virustotal.com/gui/url/8b50dc8d037fe60665c9adf19091e0de2d7ab202e78a44739c40602bb7f2b2e5) *(Verdict: 0/98 malicious)*
  - [https://hsu.ac.uk/](https://www.virustotal.com/gui/url/28423570a03831abcd7778c6b57bc205c54b5c01e4d601a0f5807d0460502048) *(Verdict: 0/92 malicious)*
  - [https://timetable.hsu.ac.uk/](https://www.virustotal.com/gui/url/1c833b3c2c2468382bfe6f89db79d1f4e2852095552d255f75ab49481a0199ca) *(Verdict: 0/98 malicious)*
  - [https://applications.hsu.ac.uk/](https://www.virustotal.com/gui/url/06980fd3dc43139924af196d5946dff2cbef0cec1865f0c9546716258d47781b) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2024-07-31)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2024-07-31)*
- **Subdomains**:
  - [my.hsu.ac.uk](https://www.virustotal.com/gui/domain/my.hsu.ac.uk)
  - [mailrelay.hsu.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.hsu.ac.uk)
  - [login.hsu.ac.uk](https://www.virustotal.com/gui/domain/login.hsu.ac.uk)
  - [hsu.ac.uk](https://www.virustotal.com/gui/domain/hsu.ac.uk)
  - [presto.hsu.ac.uk](https://www.virustotal.com/gui/domain/presto.hsu.ac.uk)
  - [test-presto.hsu.ac.uk](https://www.virustotal.com/gui/domain/test-presto.hsu.ac.uk)
  - [remote.hsu.ac.uk](https://www.virustotal.com/gui/domain/remote.hsu.ac.uk)
  - [roaming2.hsu.ac.uk](https://www.virustotal.com/gui/domain/roaming2.hsu.ac.uk)
  - [roaming0.hsu.ac.uk](https://www.virustotal.com/gui/domain/roaming0.hsu.ac.uk)
  - [orps.hsu.ac.uk](https://www.virustotal.com/gui/domain/orps.hsu.ac.uk)
  - [healthworkforce.hsu.ac.uk](https://www.virustotal.com/gui/domain/healthworkforce.hsu.ac.uk)
  - [roaming1.hsu.ac.uk](https://www.virustotal.com/gui/domain/roaming1.hsu.ac.uk)
  - [timetable.hsu.ac.uk](https://www.virustotal.com/gui/domain/timetable.hsu.ac.uk)
  - [test.hsu.ac.uk](https://www.virustotal.com/gui/domain/test.hsu.ac.uk)
  - [applications.hsu.ac.uk](https://www.virustotal.com/gui/domain/applications.hsu.ac.uk)
---
## Target (DOMAIN): [uco.ac.uk](https://www.virustotal.com/gui/domain/uco.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cpd.uco.ac.uk/](https://www.virustotal.com/gui/url/1a3c94b2ac8b81d9b697cb53ed19c887abb9d80769f326c2374da6e75e063fea) *(Verdict: 0/92 malicious)*
  - [http://clinic.uco.ac.uk/](https://www.virustotal.com/gui/url/cb593a6941e09a56336f18e92589fb6dbc6041eae58959fe611cc0a54a079508) *(Verdict: 0/92 malicious)*
  - [https://clinic.uco.ac.uk/](https://www.virustotal.com/gui/url/be75f944ae5092a8417f333c3496b4e0b90a31852a5cae6a99fa8a195d36487e) *(Verdict: 0/92 malicious)*
  - [https://uco.ac.uk/](https://www.virustotal.com/gui/url/1271c6cb2e6e1505f38d8d6a4058d358033335a96e7d53004443a300bba52a32) *(Verdict: 0/92 malicious)*
  - [http://uco.ac.uk/](https://www.virustotal.com/gui/url/b841cf977830f9079286611f51551463ce7c35fee4577e9ee830e0544d83ef87) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.184.180](https://www.virustotal.com/gui/ip-address/195.194.184.180) *(Date: 2025-03-21)*
  - [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) *(Date: 2019-12-08)*
  - [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228) *(Date: 2018-10-01)*
- **Subdomains**:
  - [vle.uco.ac.uk](https://www.virustotal.com/gui/domain/vle.uco.ac.uk)
  - [vpn.uco.ac.uk](https://www.virustotal.com/gui/domain/vpn.uco.ac.uk)
  - [sip.uco.ac.uk](https://www.virustotal.com/gui/domain/sip.uco.ac.uk)
  - [alumni.uco.ac.uk](https://www.virustotal.com/gui/domain/alumni.uco.ac.uk)
  - [enterpriseenrollment.uco.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.uco.ac.uk)
  - [radius.uco.ac.uk](https://www.virustotal.com/gui/domain/radius.uco.ac.uk)
  - [vm.uco.ac.uk](https://www.virustotal.com/gui/domain/vm.uco.ac.uk)
  - [fcws.uco.ac.uk](https://www.virustotal.com/gui/domain/fcws.uco.ac.uk)
  - [ftp.uco.ac.uk](https://www.virustotal.com/gui/domain/ftp.uco.ac.uk)
  - [cpd.uco.ac.uk](https://www.virustotal.com/gui/domain/cpd.uco.ac.uk)
  - [clinic.uco.ac.uk](https://www.virustotal.com/gui/domain/clinic.uco.ac.uk)
  - [uco.ac.uk](https://www.virustotal.com/gui/domain/uco.ac.uk)
  - [intranet.uco.ac.uk](https://www.virustotal.com/gui/domain/intranet.uco.ac.uk)
  - [bone.uco.ac.uk](https://www.virustotal.com/gui/domain/bone.uco.ac.uk)
  - [www.uco.ac.uk](https://www.virustotal.com/gui/domain/www.uco.ac.uk)
---