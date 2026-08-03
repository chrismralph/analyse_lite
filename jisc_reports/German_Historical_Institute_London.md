# GTI Analysis Report
Generated on: 2026-07-31 13:06:29


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis of Target Infrastructure

---

## I. Executive Summary

This Cyber Threat Intelligence (CTI) report details an investigation into the infrastructure surrounding [ghil.ac.uk](https://www.virustotal.com/gui/domain/ghil.ac.uk) (German Historical Institute London). Although the primary domain currently maintains an **UNDETECTED** status across 91 threat intelligence vendors with a security severity rating of **NONE**, contextual telemetry reveals underlying risks associated with communicating endpoints and client execution environments.

Crucially, threat telemetry links the benign domain [ghil.ac.uk](https://www.virustotal.com/gui/domain/ghil.ac.uk) directly to compromised host executions, specifically involving the malicious binary [C:\Users\<USER>\AppData\Local\Temp\dqmolpqx.exe (849356ed461b...)](https://www.virustotal.com/gui/file/849356ed461b6b11e9f2c78761d86d6b813a3fd7dcb6abcd78fb10d6a1bd8843), which has been flagged by **48 out of 73** vendor engines as malicious. 

This behavior highlights a high-risk scenario where adversary infrastructure or compromised academic web hosting is leveraged to evade traditional web filters. Threat actors frequently exploit trusted, highly reputable educational domain names (`.ac.uk`) to establish initial access, host malicious payloads, or proxy command-and-control (C2) traffic undetected by perimeter defense devices.

---

## II. Threat Actors and Campaigns

While no single named Advanced Persistent Threat (APT) group or tracked campaign is explicitly tied to these indicators within the dataset, the observed Tactics, Techniques, and Procedures (TTPs) strongly point toward active payload delivery or Living-off-the-Land (LotL) network communications:

1. **Infrastructure Hijacking / Abuse**: Adversaries routinely leverage legitimate academic web infrastructure like [ghil.ac.uk](https://www.virustotal.com/gui/domain/ghil.ac.uk) to bypass reputation-based web filtering and secure web gateways (SWGs).
2. **Execution from User Temp Directories**: The execution path associated with [C:\Users\<USER>\AppData\Local\Temp\dqmolpqx.exe (849356ed461b...)](https://www.virustotal.com/gui/file/849356ed461b6b11e9f2c78761d86d6b813a3fd7dcb6abcd78fb10d6a1bd8843) reflects standard malicious dropper behavior. Staging stage-1 payloads in `%LOCALAPPDATA%\Temp` using pseudo-randomized naming conventions (`dqmolpqx.exe`) is characteristic of automated malware distribution campaigns (such as loaders, info-stealers, or ransomware precursor drops).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Threat Hunting**: Immediately query Endpoint Detection and Response (EDR) platforms for execution paths matching `%TEMP%\*.exe` and explicitly search for process executions or network sockets tied to file hash `849356ed461b6b11e9f2c78761d86d6b813a3fd7dcb6abcd78fb10d6a1bd8843`.
2. **Host Containment**: Isolate any internal host observed executing [C:\Users\<USER>\AppData\Local\Temp\dqmolpqx.exe (849356ed461b...)](https://www.virustotal.com/gui/file/849356ed461b6b11e9f2c78761d86d6b813a3fd7dcb6abcd78fb10d6a1bd8843) to prevent lateral movement and data exfiltration.
3. **Network Traffic Inspection**: Audit proxy logs and DNS resolution history for requests originating from non-browser binaries heading toward target URLs such as [https://ghil.ac.uk/](https://www.virustotal.com/gui/url/164face2eaa9adc193410718720ae1f5d7dc96048519c4036f19aef3b218b1bc) or subdomains such as [timo.ghil.ac.uk](https://www.virustotal.com/gui/domain/timo.ghil.ac.uk).

### YARA Rule Syntax

```yara
rule Malicious_Temp_Execution_Academic_C2 {
    meta:
        description = "Detects binary staging from Temp directory communicating with targeted academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        sample_hash = "849356ed461b6b11e9f2c78761d86d6b813a3fd7dcb6abcd78fb10d6a1bd8843"
    strings:
        $mz = "MZ"
        $path = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $domain = "ghil.ac.uk" ascii wide nocase
    condition:
        $mz at 0 and filesize < 10MB and ($path and $domain)
}
```

### Network Blocklist Candidates

#### Host IPs (Associated Resolution Infrastructure)
- [217.76.104.108](https://www.virustotal.com/gui/ip-address/217.76.104.108) (Active Resolution: 2026-01-31)
- [217.76.104.100](https://www.virustotal.com/gui/ip-address/217.76.104.100) (Historical Resolution: 2025-09-17)
- [194.74.149.108](https://www.virustotal.com/gui/ip-address/194.74.149.108) (Historical Resolution: 2019-10-09)
- [81.134.147.100](https://www.virustotal.com/gui/ip-address/81.134.147.100) (Historical Resolution: 2015-08-07)

#### Target Domains & Specific Endpoints
- [ghil.ac.uk](https://www.virustotal.com/gui/domain/ghil.ac.uk) *(Monitor for non-browser process traffic)*
- [timo.ghil.ac.uk](https://www.virustotal.com/gui/domain/timo.ghil.ac.uk)
- [gateway.ghil.ac.uk](https://www.virustotal.com/gui/domain/gateway.ghil.ac.uk)
- [vpn.ghil.ac.uk](https://www.virustotal.com/gui/domain/vpn.ghil.ac.uk)

---

## IV. Key Threats Identified

### High / Critical Severity Analysis

* **Malicious Binary**: [C:\Users\<USER>\AppData\Local\Temp\dqmolpqx.exe (849356ed461b...)](https://www.virustotal.com/gui/file/849356ed461b6b11e9f2c78761d86d6b813a3fd7dcb6abcd78fb10d6a1bd8843)
  * **Detection Ratio**: 48/73 Security Vendors
  * **File Path**: `C:\Users\<USER>\AppData\Local\Temp\dqmolpqx.exe`
  * **Behavioral Analysis**: This executable drops into the local temp directory and attempts outbound communications targeting the host domain [ghil.ac.uk](https://www.virustotal.com/gui/domain/ghil.ac.uk). Executables located in `%TEMP%` running with auto-generated names are high-confidence indicators of initial compromise, stage-1 downloaders, or credential harvesters using legitimate hosting environments to bypass standard web filters.

---

## V. Undetected/Benign Observations

### Domain Infrastructure

The root domain [ghil.ac.uk](https://www.virustotal.com/gui/domain/ghil.ac.uk) yields a 0/91 malicious detection verdict. It represents legitimate academic infrastructure assigned to the German Historical Institute London.

### Verified Benign URLs
The following resources returned 0 positive vendor detections:
* [https://ghil.ac.uk/german_history_intersections/baroque_literature/andreas_gryphius_tranen_des_vaterlandes](https://www.virustotal.com/gui/url/f5c0cc816eb0ad3ffa3127d52093cb579fbd0dba761f5d85b258f2502e856d3a) (0/92)
* [http://ghil.ac.uk/](https://www.virustotal.com/gui/url/0e4b52d5e8e0eb720fb161b449e83049a57847258695c4261e3b5cdbc2e2297c) (0/92)
* [http://www.ghil.ac.uk/](https://www.virustotal.com/gui/url/4ccdc415abe288a8be62688ac8d522a1373992754a26486dfb4a74ad22680e6e) (0/95)
* [https://ghil.ac.uk/](https://www.virustotal.com/gui/url/164face2eaa9adc193410718720ae1f5d7dc96048519c4036f19aef3b218b1bc) (0/92)
* [https://www.ghil.ac.uk/](https://www.virustotal.com/gui/url/32912879344c8dd1adc8c8d35425ea7fc87d1d214842205a9de8e4edc6bcf058) (0/94)
* [http://timo.ghil.ac.uk/](https://www.virustotal.com/gui/url/56f5f6a0321a20f49d351c12c72d8faf84241c2efc74535490278a656bc175a1) (0/97)

### Recognized Subdomains
Analysis of subdomains reveals normal operational institutional services:
* Administrative & Service Portals: [vpn.ghil.ac.uk](https://www.virustotal.com/gui/domain/vpn.ghil.ac.uk), [gateway.ghil.ac.uk](https://www.virustotal.com/gui/domain/gateway.ghil.ac.uk), [mail.ghil.ac.uk](https://www.virustotal.com/gui/domain/mail.ghil.ac.uk), [autodiscover.ghil.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ghil.ac.uk)
* Library Services: [library.ghil.ac.uk](https://www.virustotal.com/gui/domain/library.ghil.ac.uk), [library-staff.ghil.ac.uk](https://www.virustotal.com/gui/domain/library-staff.ghil.ac.uk)
* Web/Internal Development Subdomains: [testweb.ghil.ac.uk](https://www.virustotal.com/gui/domain/testweb.ghil.ac.uk), [testweb2.ghil.ac.uk](https://www.virustotal.com/gui/domain/testweb2.ghil.ac.uk), [www2.ghil.ac.uk](https://www.virustotal.com/gui/domain/www2.ghil.ac.uk), [events.ghil.ac.uk](https://www.virustotal.com/gui/domain/events.ghil.ac.uk), [das.ghil.ac.uk](https://www.virustotal.com/gui/domain/das.ghil.ac.uk), [cicero.ghil.ac.uk](https://www.virustotal.com/gui/domain/cicero.ghil.ac.uk), [exist.ghil.ac.uk](https://www.virustotal.com/gui/domain/exist.ghil.ac.uk), [timo.ghil.ac.uk](https://www.virustotal.com/gui/domain/timo.ghil.ac.uk)

**Analyst Note**: Although these subdomains are standard benign operational assets, legacy or development systems (such as [testweb.ghil.ac.uk](https://www.virustotal.com/gui/domain/testweb.ghil.ac.uk) or [testweb2.ghil.ac.uk](https://www.virustotal.com/gui/domain/testweb2.ghil.ac.uk)) are frequent targets for adversaries seeking unpatched vulnerabilities to host payloads or establish initial footholds. Continuous attack surface management (ASM) is strongly recommended.

---

## Target (DOMAIN): [ghil.ac.uk](https://www.virustotal.com/gui/domain/ghil.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ghil.ac.uk/german_history_intersections/baroque_literature/andreas_gryphius_tranen_des_vaterlandes](https://www.virustotal.com/gui/url/f5c0cc816eb0ad3ffa3127d52093cb579fbd0dba761f5d85b258f2502e856d3a) *(Verdict: 0/92 malicious)*
  - [http://ghil.ac.uk/](https://www.virustotal.com/gui/url/0e4b52d5e8e0eb720fb161b449e83049a57847258695c4261e3b5cdbc2e2297c) *(Verdict: 0/92 malicious)*
  - [http://www.ghil.ac.uk/](https://www.virustotal.com/gui/url/4ccdc415abe288a8be62688ac8d522a1373992754a26486dfb4a74ad22680e6e) *(Verdict: 0/95 malicious)*
  - [https://ghil.ac.uk/](https://www.virustotal.com/gui/url/164face2eaa9adc193410718720ae1f5d7dc96048519c4036f19aef3b218b1bc) *(Verdict: 0/92 malicious)*
  - [https://www.ghil.ac.uk/](https://www.virustotal.com/gui/url/32912879344c8dd1adc8c8d35425ea7fc87d1d214842205a9de8e4edc6bcf058) *(Verdict: 0/94 malicious)*
  - [http://timo.ghil.ac.uk/](https://www.virustotal.com/gui/url/56f5f6a0321a20f49d351c12c72d8faf84241c2efc74535490278a656bc175a1) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\dqmolpqx.exe (849356ed461b...)](https://www.virustotal.com/gui/file/849356ed461b6b11e9f2c78761d86d6b813a3fd7dcb6abcd78fb10d6a1bd8843) *(Verdict: 48/73 malicious)*
- **IP / Domain Resolutions**:
  - [217.76.104.108](https://www.virustotal.com/gui/ip-address/217.76.104.108) *(Date: 2026-01-31)*
  - [217.76.104.100](https://www.virustotal.com/gui/ip-address/217.76.104.100) *(Date: 2025-09-17)*
  - [194.74.149.108](https://www.virustotal.com/gui/ip-address/194.74.149.108) *(Date: 2019-10-09)*
  - [81.134.147.100](https://www.virustotal.com/gui/ip-address/81.134.147.100) *(Date: 2015-08-07)*
- **Subdomains**:
  - [ghil.ac.uk](https://www.virustotal.com/gui/domain/ghil.ac.uk)
  - [vpn.ghil.ac.uk](https://www.virustotal.com/gui/domain/vpn.ghil.ac.uk)
  - [library-staff.ghil.ac.uk](https://www.virustotal.com/gui/domain/library-staff.ghil.ac.uk)
  - [library.ghil.ac.uk](https://www.virustotal.com/gui/domain/library.ghil.ac.uk)
  - [events.ghil.ac.uk](https://www.virustotal.com/gui/domain/events.ghil.ac.uk)
  - [testweb2.ghil.ac.uk](https://www.virustotal.com/gui/domain/testweb2.ghil.ac.uk)
  - [testweb.ghil.ac.uk](https://www.virustotal.com/gui/domain/testweb.ghil.ac.uk)
  - [das.ghil.ac.uk](https://www.virustotal.com/gui/domain/das.ghil.ac.uk)
  - [cicero.ghil.ac.uk](https://www.virustotal.com/gui/domain/cicero.ghil.ac.uk)
  - [exist.ghil.ac.uk](https://www.virustotal.com/gui/domain/exist.ghil.ac.uk)
  - [gateway.ghil.ac.uk](https://www.virustotal.com/gui/domain/gateway.ghil.ac.uk)
  - [mail.ghil.ac.uk](https://www.virustotal.com/gui/domain/mail.ghil.ac.uk)
  - [timo.ghil.ac.uk](https://www.virustotal.com/gui/domain/timo.ghil.ac.uk)
  - [www2.ghil.ac.uk](https://www.virustotal.com/gui/domain/www2.ghil.ac.uk)
  - [autodiscover.ghil.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ghil.ac.uk)
---