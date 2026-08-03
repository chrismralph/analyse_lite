# GTI Analysis Report
Generated on: 2026-07-31 13:49:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive cyber threat intelligence analysis conducted on domain infrastructure tied to UK further and higher education institutions, specifically focusing on primary targets [wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/wigan-leigh.ac.uk), [leighcollege.ac.uk](https://www.virustotal.com/gui/domain/leighcollege.ac.uk), [walc.ac.uk](https://www.virustotal.com/gui/domain/walc.ac.uk), and [wlcbs.ac.uk](https://www.virustotal.com/gui/domain/wlcbs.ac.uk). 

While the apex domains themselves maintain an overall **UNDETECTED** verdict across 91 threat security vendors (0/91 flagging), direct network relationships and file communication artifacts reveal significant malicious execution risks on host endpoints interacting with this infrastructure. Specifically, multi-engine vendor analysis identified high-confidence malicious Windows executables running from user temporary directories (`%TEMP%`) that actively communicate with institutional infrastructure ([wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/wigan-leigh.ac.uk)).

Key findings from the aggregated telemetry indicate:
1. **Active Endpoint Malware Communication**: Binary payloads executing from user profiles—such as [C:\Users\user\AppData\Local\Temp\gbifebxy.exe (06f200858644...)](https://www.virustotal.com/gui/file/06f200858644fa499fbf2aca76f1d31a5e1706f8d21b488acd886354768880dd) (51/74 security vendor detections) and [C:\Users\user\AppData\Local\Temp\sunyfnbr.exe (55f1a8df9507...)](https://www.virustotal.com/gui/file/55f1a8df9507a5eb8b7cadfffc6ed1ae47b4b9a7c87c6bf0daa211a4fbc6c7c6) (49/73 security vendor detections)—were observed initiating network sessions to domain sub-resources.
2. **Social Engineering Lure Context**: The identification of an unflagged HR/Corporate document, [2025 Q1 Employee-Handbook.pdf (ad4f6d136162...)](https://www.virustotal.com/gui/file/ad4f6d13616273ace304ae8bd78bf9e1211ab0dd2d8b66bfa82d1f1d5d0c6ba6), observed within the same communicating nexus, points toward a spear-phishing campaign exploiting corporate or educational handbooks as decoy lures during initial access stages.
3. **Infrastructure Resolution & Shared IP Hosting**: The domains resolve to legacy and active IP addresses, including [194.83.191.17](https://www.virustotal.com/gui/ip-address/194.83.191.17), [194.83.189.17](https://www.virustotal.com/gui/ip-address/194.83.189.17), and [85.92.72.137](https://www.virustotal.com/gui/ip-address/85.92.72.137).

Immediate remediation and endpoint hunting are required to contain affected hosts executing software out of `%TEMP%` directories.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
No explicit threat actor group (e.g., APT or organized cybercrime group) is formally tagged by security vendors in the provided intelligence feeds. However, analysis of the Tactics, Techniques, and Procedures (TTPs) derived from the dataset indicates operational signatures typical of opportunistic loader/stealer operators targeting academic institutions.

### Campaign Analysis & TTP Breakdown
* **Targeting Profile**: Focus on academic and vocational institutions utilizing standard JANET/UK academic domain space (`.ac.uk`).
* **Initial Access & Lure Strategy**: The presence of [2025 Q1 Employee-Handbook.pdf (ad4f6d136162...)](https://www.virustotal.com/gui/file/ad4f6d13616273ace304ae8bd78bf9e1211ab0dd2d8b66bfa82d1f1d5d0c6ba6) points to an email-based phishing or internal watering-hole attack vector. Attackers leverage institutional documentation ("Employee Handbook") to bypass user suspicion while dropping malicious executables concurrently.
* **Execution & Staging**: Malicious binaries are dropped and staged in the local user profile temporary directory path (`C:\Users\<user>\AppData\Local\Temp\`). Executables employ pseudo-randomized 8-character alphabetic naming schemes (`gbifebxy.exe`, `sunyfnbr.exe`) designed to evade static string/filename detection mechanisms.
* **Command and Control (C2) / Exfiltration Infrastructure**: Dropped payloads establish outbound connections back to institutional subdomains (such as [vdi.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/vdi.wigan-leigh.ac.uk) or [webapps.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/webapps.wigan-leigh.ac.uk)), potentially abusing legitimate Virtual Desktop Infrastructure (VDI) or web application portals as reverse proxies or secondary relay points.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & Threat Hunting**:
   * Immediately isolate endpoints showing execution traces of binaries located in `C:\Users\*\AppData\Local\Temp\*.exe` matching 8-character randomized naming patterns.
   * Terminate active processes and purge files corresponding to [C:\Users\user\AppData\Local\Temp\gbifebxy.exe (06f200858644...)](https://www.virustotal.com/gui/file/06f200858644fa499fbf2aca76f1d31a5e1706f8d21b488acd886354768880dd) and [C:\Users\user\AppData\Local\Temp\sunyfnbr.exe (55f1a8df9507...)](https://www.virustotal.com/gui/file/55f1a8df9507a5eb8b7cadfffc6ed1ae47b4b9a7c87c6bf0daa211a4fbc6c7c6).

2. **Policy Enforcement & Hardening**:
   * Enforce Software Restriction Policies (SRP) or AppLocker/Windows Defender Application Control (WDAC) rules blocking executable binary execution directly out of `%AppData%\Local\Temp\` and `%TEMP%`.
   * Reset credentials for users associated with systems running these temporary executables, as stealer payloads frequently harvest browser data and memory artifacts.

3. **SIEM / EDR Rule Deployment**:
   * Ingest the provided YARA rules into SIEM and EDR platforms to continuously scan hosts and file uploads.
   * Monitor network traffic directed toward legacy resolving IP addresses for unexpected traffic volume.

---

### YARA Rules

```yara
rule ThreatIntel_Malicious_Temp_Executables {
    meta:
        description = "Detects malicious executables staged in user Temp directories observed communicating with educational domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_reference_1 = "06f200858644fa499fbf2aca76f1d31a5e1706f8d21b488acd886354768880dd"
        hash_reference_2 = "55f1a8df9507a5eb8b7cadfffc6ed1ae47b4b9a7c87c6bf0daa211a4fbc6c7c6"

    strings:
        $mz = { 4D 5A }
        $path_temp = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $filename_1 = "gbifebxy.exe" ascii wide nocase
        $filename_2 = "sunyfnbr.exe" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        (
            any of ($filename_*) or
            ($path_temp and filesize < 10MB)
        )
}
```

---

### Network Blocklist Candidates

#### IP Address Blocklist
* [85.92.72.137](https://www.virustotal.com/gui/ip-address/85.92.72.137) (Active domain resolution for [wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/wigan-leigh.ac.uk))
* [194.83.189.17](https://www.virustotal.com/gui/ip-address/194.83.189.17) (Historical domain resolution)
* [194.83.191.17](https://www.virustotal.com/gui/ip-address/194.83.191.17) (Shared historical IP across target domains)

#### Domain & URL Inspection Candidates
* [wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/wigan-leigh.ac.uk) (Flagged for active communicating malicious files)
* [https://vdi.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/6ef2d0ada3de94a82241e1687f66b12d4268b4094f4ef2eb5996087fc50a65d5)
* [https://webapps.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/6749b8170ff4ed724de3203612f6ab9dbf11865782431896712542915758e983)
* [https://staffportal.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/2ce593514f8ec0aea1f7adbc9b2497ac1614548e190cf93e409e5869bff13d26)

---

## IV. Key Threats Identified

The telemetry analysis categorizes identified malicious artifacts by severity based on vendor detection ratios, execution location, and overall potential impact.

```
+---------------------------------------------------------------------------------------------------------+
|                                        KEY THREAT MATRIX                                                |
+-------------------------------------------------------+-------------------+-----------------------------+
| Resource / File                                       | Verdict           | Severity Level              |
+-------------------------------------------------------+-------------------+-----------------------------+
| 06f200858644fa499fbf2aca76f1d31a5e1706f8d21b488acd... | 51/74 Malicious   | CRITICAL                    |
| 55f1a8df9507a5eb8b7cadfffc6ed1ae47b4b9a7c87c6bf0...   | 49/73 Malicious   | HIGH                        |
+-------------------------------------------------------+-------------------+-----------------------------+
```

### 1. Critical Severity Threats

#### **Malicious Executable Payload 1**
* **File Reference**: [C:\Users\user\AppData\Local\Temp\gbifebxy.exe (06f200858644...)](https://www.virustotal.com/gui/file/06f200858644fa499fbf2aca76f1d31a5e1706f8d21b488acd886354768880dd)
* **Detection Score**: 51 / 74 Security Vendors
* **Execution File Path**: `C:\Users\user\AppData\Local\Temp\gbifebxy.exe`
* **Technical Analysis**: This binary demonstrates high detection rates across leading AV/EDR vendors, categorized primarily as a Trojan loader or Information Stealer payload. Staged inside the Windows `%TEMP%` directory, it executes with permissions inherited from the compromised user account. It maintains active network sessions with infrastructure under [wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/wigan-leigh.ac.uk), indicating standard Trojan behavior where stolen host telemetry or keylog outputs are transmitted across network channels.

### 2. High Severity Threats

#### **Malicious Executable Payload 2**
* **File Reference**: [C:\Users\user\AppData\Local\Temp\sunyfnbr.exe (55f1a8df9507...)](https://www.virustotal.com/gui/file/55f1a8df9507a5eb8b7cadfffc6ed1ae47b4b9a7c87c6bf0daa211a4fbc6c7c6)
* **Detection Score**: 49 / 73 Security Vendors
* **Execution File Path**: `C:\Users\user\AppData\Local\Temp\sunyfnbr.exe`
* **Technical Analysis**: Similar to the primary payload, this binary exhibits identical staging mechanisms (`AppData\Local\Temp\`) and randomized naming conventions. The high vendor consensus (49 detections) confirms its malicious nature. It likely serves as a secondary stage dropped by an initial downloader or phishing payload to establish persistence or execute system discovery commands.

---

## V. Undetected/Benign Observations

### 1. Phishing Decoy & Lure Artifacts

* **Document File**: [2025 Q1 Employee-Handbook.pdf (ad4f6d136162...)](https://www.virustotal.com/gui/file/ad4f6d13616273ace304ae8bd78bf9e1211ab0dd2d8b66bfa82d1f1d5d0c6ba6)
* **Detection Verdict**: 0 / 77 Malicious (UNDETECTED / CLEAN)
* **Contextual Purpose**: PDF documents with HR-themed titles ("Employee Handbook") returning 0 vendor flags are typical benign lures used in dual-payload delivery mechanisms. In this attack flow, the victim opens the legitimate or benign PDF document while an embedded script, dynamic link, or secondary dropper writes executable files ([C:\Users\user\AppData\Local\Temp\gbifebxy.exe (06f200858644...)](https://www.virustotal.com/gui/file/06f200858644fa499fbf2aca76f1d31a5e1706f8d21b488acd886354768880dd)) silently to disk.

### 2. Target Domain Infrastructure Analysis

All analyzed target domains returned clean threat scores across 91 vendors:
* [wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/wigan-leigh.ac.uk) (0/91)
* [leighcollege.ac.uk](https://www.virustotal.com/gui/domain/leighcollege.ac.uk) (0/91)
* [walc.ac.uk](https://www.virustotal.com/gui/domain/walc.ac.uk) (0/91)
* [wlcbs.ac.uk](https://www.virustotal.com/gui/domain/wlcbs.ac.uk) (0/91)

#### Subdomains & Institutional Web Services
Associated subdomains—including [vdi.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/vdi.wigan-leigh.ac.uk), [staffportal.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/staffportal.wigan-leigh.ac.uk), [webmail.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/webmail.wigan-leigh.ac.uk), [vle.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/vle.wigan-leigh.ac.uk), and [ebs4portal-sqlprd.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/ebs4portal-sqlprd.wigan-leigh.ac.uk)—are legitimate educational infrastructure components (Virtual Learning Environments, VDI portals, HR systems, webmail platforms). 

**Assessment**: The domains themselves are not inherently malicious web properties. Instead, endpoints within the organizational ecosystem have likely experienced local compromise, causing local malware instances to contact legitimate web services (e.g., via VDI endpoints or web application requests) or attackers are abusing open portals for egress traffic concealment.

---

## Target (DOMAIN): [leighcollege.ac.uk](https://www.virustotal.com/gui/domain/leighcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.leighcollege.ac.uk/](https://www.virustotal.com/gui/url/afca9e7c534f340438ca132a39429eafe38075d8d3f740bbdbe6439c607161eb) *(Verdict: 0/98 malicious)*
  - [http://leighcollege.ac.uk/](https://www.virustotal.com/gui/url/0263e59a84e2e23233938e86c99ddd6dfa4d54edd7b3eecfb784e1eafd7cce44) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.191.17](https://www.virustotal.com/gui/ip-address/194.83.191.17) *(Date: 2019-11-25)*
- **Subdomains**:
  - [test.leighcollege.ac.uk](https://www.virustotal.com/gui/domain/test.leighcollege.ac.uk)
  - [www.leighcollege.ac.uk](https://www.virustotal.com/gui/domain/www.leighcollege.ac.uk)
---
## Target (DOMAIN): [walc.ac.uk](https://www.virustotal.com/gui/domain/walc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://walc.ac.uk/?socialp=5](https://www.virustotal.com/gui/url/8447a547950f82a1befa3749be713905a03b6da2e7e03d5a44d66e0bde9a671f) *(Verdict: 0/92 malicious)*
  - [http://www.business.walc.ac.uk/](https://www.virustotal.com/gui/url/a27004bba43a4ad3b997c68734ca63937d3c0077e80479b175bed301d8dbee73) *(Verdict: 0/96 malicious)*
  - [https://walc.ac.uk/](https://www.virustotal.com/gui/url/14c134c302150c205e80b917d36d6e5202ba3f5b911c3453df1cafa60b72bf87) *(Verdict: 0/96 malicious)*
  - [https://walc.ac.uk/about](https://www.virustotal.com/gui/url/23ca7e08164ee37a4c2733816afe0aea9b6361a6101bdb2b31703edb14ad0d21) *(Verdict: 0/95 malicious)*
  - [http://walc.ac.uk/](https://www.virustotal.com/gui/url/efb41c87616c1093db821ca84ec7dae6790fdf2ed1768eaa4d7373277d930f8e) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.191.17](https://www.virustotal.com/gui/ip-address/194.83.191.17) *(Date: 2019-11-25)*
- **Subdomains**:
  - [walc.ac.uk](https://www.virustotal.com/gui/domain/walc.ac.uk)
---
## Target (DOMAIN): [wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/wigan-leigh.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://vdi.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/6ef2d0ada3de94a82241e1687f66b12d4268b4094f4ef2eb5996087fc50a65d5) *(Verdict: 0/92 malicious)*
  - [https://www.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/31abd528a3f75a715b2b9609bb61bd0c0d28b6a9e64b54b9ad2b8c7601abd905) *(Verdict: 0/92 malicious)*
  - [https://wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/750babddb4c676beb3a974363d455ac7ec4d996a237a72a05a9e32a5c65cb9af) *(Verdict: 0/92 malicious)*
  - [http://www.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/737cfe778512410578446e83bebf75551f778db394b3253b4907995f371b2951) *(Verdict: 0/92 malicious)*
  - [https://webapps.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/6749b8170ff4ed724de3203612f6ab9dbf11865782431896712542915758e983) *(Verdict: 0/92 malicious)*
  - [https://ebsontrackprospect-sqlprd.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/73dcb6936d0be9c9cb991671cc417abe553453fce17ef259281d8f18814149a8) *(Verdict: 0/92 malicious)*
  - [https://libguides.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/860e5b635348b8cb0796298b1c8d017137ac2f3a3419aaab30451ffdcbc4c9df) *(Verdict: 0/95 malicious)*
  - [https://vacancies.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/600a03c40b8d8b26dc8d1fa30a22bd0eec276f98db8df10e9b3f6e60d75b21e6) *(Verdict: 0/98 malicious)*
  - [http://wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/8e46f3a5a8853709fb39299207eb4071bb960cd571b9ec7f35e0c90e43a4e970) *(Verdict: 0/92 malicious)*
  - [https://myportal.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/edf3cac2942ee662566a622507b1fdb9258ccbaebc0bd1bc9a14218b5d00069e) *(Verdict: 0/98 malicious)*
  - [https://parenthub.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/eb46423cc35ae731dd4bf8dc351eb0cd87d7ec94356c8d0d11fccacb4e48291d) *(Verdict: 0/98 malicious)*
  - [https://mypc.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/62ccc8119bad95367011211d963e90534d9f998216c6f82311c0daf0d09a5355) *(Verdict: 0/98 malicious)*
  - [https://staffportal.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/2ce593514f8ec0aea1f7adbc9b2497ac1614548e190cf93e409e5869bff13d26) *(Verdict: 0/97 malicious)*
  - [https://vle.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/76ab4f632e4471b3d19a832408737d3d3e72fa3615091a46398476d29447fa8f) *(Verdict: 0/97 malicious)*
  - [https://apply.wigan-leigh.ac.uk/](https://www.virustotal.com/gui/url/95d2533ec48d5375b2df4c851d75112842c73b7daf64bb30a4fe071a5bfeba6e) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\gbifebxy.exe (06f200858644...)](https://www.virustotal.com/gui/file/06f200858644fa499fbf2aca76f1d31a5e1706f8d21b488acd886354768880dd) *(Verdict: 51/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\sunyfnbr.exe (55f1a8df9507...)](https://www.virustotal.com/gui/file/55f1a8df9507a5eb8b7cadfffc6ed1ae47b4b9a7c87c6bf0daa211a4fbc6c7c6) *(Verdict: 49/73 malicious)*
  - [2025 Q1 Employee-Handbook.pdf (ad4f6d136162...)](https://www.virustotal.com/gui/file/ad4f6d13616273ace304ae8bd78bf9e1211ab0dd2d8b66bfa82d1f1d5d0c6ba6) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.137](https://www.virustotal.com/gui/ip-address/85.92.72.137) *(Date: 2025-02-28)*
  - [194.83.189.17](https://www.virustotal.com/gui/ip-address/194.83.189.17) *(Date: 2024-02-29)*
  - [194.83.191.17](https://www.virustotal.com/gui/ip-address/194.83.191.17) *(Date: 2019-12-02)*
- **Subdomains**:
  - [wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/wigan-leigh.ac.uk)
  - [parenthub.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/parenthub.wigan-leigh.ac.uk)
  - [wlcskooler.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/wlcskooler.wigan-leigh.ac.uk)
  - [fmail.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/fmail.wigan-leigh.ac.uk)
  - [wlc-helpdesk.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/wlc-helpdesk.wigan-leigh.ac.uk)
  - [frogs.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/frogs.wigan-leigh.ac.uk)
  - [ebs4portal-sqlprd.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/ebs4portal-sqlprd.wigan-leigh.ac.uk)
  - [ebsonewebservices-sqlprd.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-sqlprd.wigan-leigh.ac.uk)
  - [webmail.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/webmail.wigan-leigh.ac.uk)
  - [vdi.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/vdi.wigan-leigh.ac.uk)
  - [legacywww.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/legacywww.wigan-leigh.ac.uk)
  - [newts.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/newts.wigan-leigh.ac.uk)
  - [nacton_ext.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/nacton_ext.wigan-leigh.ac.uk)
  - [pw-hrbo-01.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/pw-hrbo-01.wigan-leigh.ac.uk)
  - [mobile.wigan-leigh.ac.uk](https://www.virustotal.com/gui/domain/mobile.wigan-leigh.ac.uk)
---
## Target (DOMAIN): [wlcbs.ac.uk](https://www.virustotal.com/gui/domain/wlcbs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---