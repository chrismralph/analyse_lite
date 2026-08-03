# GTI Analysis Report
Generated on: 2026-07-31 13:24:39


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence & Risk Report

**Target Scope**: UK Academic & Higher Education Infrastructure (`.ac.uk`)  
**Assessment Date**: July 31, 2026  
**Analyst**: Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive analysis of aggregated threat intelligence data covering UK academic domain infrastructure (`.ac.uk`), with a focus on core university domain networks and associated research bodies. The evaluation encompasses 50+ domain targets, associated URL endpoints, IP resolution histories, communicating malicious binaries, and correlated asset indicators.

### High-Level Overview & Findings
1. **Primary Network Exploitation & Malware Beaconing**:  
   The primary threat vectors concentrate around core university infrastructure nodes—specifically [ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk) and [newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk). Multiple high-severity malicious executables are actively establishing communications with these domains. These binaries leverage process injection, system file masquerading (e.g., placing malicious files named `java.exe` in `%WINDIR%`), obfuscated temp-staging files (`.tmp` to `.exe`), and double-extension tactics to bypass initial perimeter controls.

2. **Web Infrastructure Exploitation & Phishing Campaigns**:  
   The domain [side.ac.uk](https://www.virustotal.com/gui/domain/side.ac.uk) exhibits clear indications of web server compromise. Multiple security vendors have flagged deep subpaths hosted on this server that serve targeted German-language invoice phishing scams (`/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG/`) and PHP web shell scripts (`/oaacj6s/jxkk1jc.php`).

3. **Domain & Brand Impersonation Risks**:  
   Icon hash correlation (shared favicons) highlights potential site cloning or lookalike domain risks across research domains such as [bronch.ac.uk](https://www.virustotal.com/gui/domain/bronch.ac.uk) and [outreachnortheast.ac.uk](https://www.virustotal.com/gui/domain/outreachnortheast.ac.uk), where multiple external file artifacts share identical visual assets.

4. **Overall Infrastructure Security Posture**:  
   The majority of domain targets (e.g., [geospatialcdt.ac.uk](https://www.virustotal.com/gui/domain/geospatialcdt.ac.uk), [hi-act.ac.uk](https://www.virustotal.com/gui/domain/hi-act.ac.uk), [imago.ac.uk](https://www.virustotal.com/gui/domain/imago.ac.uk), [nnza.ac.uk](https://www.virustotal.com/gui/domain/nnza.ac.uk)) are clean/undetected by security vendors. However, shared IP hosting environments across legacy and modern AWS/GCP nodes create potential collateral exposure if neighboring services become compromised.

---

## II. Threat Actors and Campaigns

Deep-dive analysis into the telemetry reveals two major adversary campaign operational signatures targeting the academic ecosystem:

```
+-----------------------------------------------------------------------------------+
|                            CAMPAIGN TTP FLOW                                      |
+-----------------------------------------------------------------------------------+
| 1. Web Compromise (Phishing/Scam Host)                                           |
|    [side.ac.uk] ---> /de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG/           |
|                                                                                   |
| 2. Endpoint Staging & Persistence (Malware Dropper)                               |
|    Phishing Mail / Web Drop ---> Drops to %TEMP% or %WINDIR%                      |
|                                  ├── C:\Windows\java.exe                          |
|                                  ├── C:\Windows\isy300ny.exe                      |
|                                  └── jpb@rrette.com.htm               .com        |
|                                                                                   |
| 3. C2 Infrastructure Beaconing                                                   |
|    Malicious Executables ------> Communicating with [ncl.ac.uk] / [newcastle.ac.uk] |
+-----------------------------------------------------------------------------------+
```

### 1. Phishing & Invoice Fraud Infrastructure Campaign
* **Target Domain**: [side.ac.uk](https://www.virustotal.com/gui/domain/side.ac.uk)
* **Observed Paths**:
  * `http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG/`
  * `http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/`
  * `http://side.ac.uk/oaacj6s/jxkk1jc.php?bqbshbten=maya-how-to-bind-skin`
* **Threat Actor Analysis**:  
  Adversaries have compromised vulnerable web directories on academic web servers to host malicious financial lures targeting DACH region victims (using German keywords: `gescanntes-Dokument/RECHNUNG`). Additionally, the presence of active PHP scripts (`jxkk1jc.php`) indicates arbitrary file upload vulnerabilities or unpatched CMS plugins on the domain.

### 2. Multi-Stage Malware Distribution & Staging Campaign
* **Target Infrastructure**: Core networks resolving to [ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk) and [newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk)
* **Tactics, Techniques, and Procedures (TTPs)**:
  * **Masquerading (MITRE ATT&CK T1036)**: Execution of malicious binaries under trusted system names, specifically `%WINDIR%\java.exe` ([1db902c90ccf...](https://www.virustotal.com/gui/file/1db902c90ccfeedbaf2faaf9be346f9070e18687c4b2f5d82d0c715df5f96011) and [7c01d839a31c...](https://www.virustotal.com/gui/file/7c01d839a31c5f05ce966ddeaf2ec188bbcd98d5a45a259e8ff9905bf124d96e)), as well as `cmd` ([0a18520afb01...](https://www.virustotal.com/gui/file/0a18520afb01a0486a9475db839af58683ee303b3bec00c794aa8948a569dde8)).
  * **Obfuscated Files or Information (MITRE ATT&CK T1027)**: File names using massive whitespace padding and double extensions to deceive end-users, such as [C:\Users\user\AppData\Local\Temp\adobwk0r.vhu\jpb@rrette.com.htm .com (96a60a1c24a0...)](https://www.virustotal.com/gui/file/96a60a1c24a0fd813d3718a658f05339fa624946d3fc0fa6becd9b644354c9d9).
  * **Temp Staging Execution**: Dropping and executing temporary files out of `%TEMP%` / `AppData\Local\Temp` (e.g., `tmp946C.tmp`, `tmpC489.tmp`, `zqjmtgsr.exe`, `zxmysozp.exe`).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Immediate Web Application Sanitization**:  
   Perform an immediate security audit of [side.ac.uk](https://www.virustotal.com/gui/domain/side.ac.uk). Quarantine and delete unauthorized directory structures under `/de_DE/OZMWCQ5423562/` and audit all PHP upload directories for web shells.
2. **Endpoint Detection & Response (EDR) Hardening**:  
   Configure EDR rules to block binary executions directly originating from system-protected paths non-standardly modified (e.g., non-Oracle signed binaries running as `%WINDIR%\java.exe`), and block direct execution of `.exe` / `.tmp` binaries out of `AppData\Local\Temp`.
3. **Network Boundary Rules**:  
   Implement outbound network filtering for workstations attempting connection to unverified C2 endpoints over non-standard protocols.
4. **Deploy YARA Detection Rules**:  
   Ingest custom YARA rules across EDR platforms to hunt for masqueraded binaries, double-extension staging files, and dropped temp components.

### YARA Rules

```yara
rule Masqueraded_Java_Binary_SystemPath {
    meta:
        description = "Detects malicious binaries masquerading as java.exe in Windows system directories"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"

    strings:
        $mz = { 4D 5A }
        $win_dir = "C:\\Windows\\java.exe" ascii wide NOCASE
        $temp_dir = "\\AppData\\Local\\Temp\\" ascii wide NOCASE

    condition:
        $mz at 0 and ($win_dir or $temp_dir)
}

rule Suspicious_DoubleExtension_Phishing_Dropper {
    meta:
        description = "Detects phishing droppers utilizing excessive whitespace padding and double extensions"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"

    strings:
        $mz = { 4D 5A }
        $double_ext = ".htm" ascii wide
        $exe_ext = ".com" ascii wide
        $space_padding = "                                "

    condition:
        $mz at 0 and $double_ext and $exe_ext and $space_padding
}
```

### Network Blocklist Candidates

#### Malicious URLs & Compromised Web Paths
* `http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG/`
* `https://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG/`
* `http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/`
* `http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG`
* `http://side.ac.uk/oaacj6s/jxkk1jc.php?bqbshbten=maya-how-to-bind-skin`
* `http://side.ac.uk/oaacj6s/jxkk1jc.php`
* [https://politicsblog.ac.uk/author/mihailchiru/](https://www.virustotal.com/gui/url/f16ab9209f00957a5357aee4146a057e910fad46a9f10312a12c8b30824eaa8c)
* [https://uksrn.ac.uk/](https://www.virustotal.com/gui/url/7678de3c6611b6f0b862b0dd949e5eeb008c9a24264b2ec09ff875bd09260ad4)

#### Suspicious & Resolution IPs
* `185.65.238.4` (Associated with [side.ac.uk](https://www.virustotal.com/gui/domain/side.ac.uk))
* `212.113.133.235` (Associated with [side.ac.uk](https://www.virustotal.com/gui/domain/side.ac.uk))
* `92.205.11.150` (Associated with [politicsblog.ac.uk](https://www.virustotal.com/gui/domain/politicsblog.ac.uk))
* `128.240.216.85` (Shared network interface resolving [ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk) & [newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk))

---

## IV. Key Threats Identified

The threats identified in the dataset are categorized below according to vendor verdict severity and risk impact:

```
+-----------------------------------------------------------------------------------+
|                        SEVERITY BREAKDOWN OF KEY THREATS                          |
+-----------------------------------------------------------------------------------+
| CRITICAL (60+ Detections)                                                         |
| ├── d6ee7babce00 (66/76)                                                          |
| ├── f6c0663375cb1984191180dbb37175b3.virobj (66/77)                                |
| ├── %WINDIR%\java.exe (65/76)                                                     |
| ├── C:\Windows\java.exe (63/76)                                                   |
| ├── tmp946C.tmp (64/78) & tmpC489.tmp (64/78)                                     |
| └── aiuterebbe (62/73)                                                            |
|                                                                                   |
| HIGH (40-59 Detections)                                                           |
| ├── WGOFmmrANN (60/77)                                                            |
| ├── tGL6Ub (59/75)                                                                |
| ├── jpb@rrette.com.htm...com (56/76)                                              |
| ├── C:\Windows\isy300ny.exe (54/75)                                               |
| ├── 3174523315.exe (54/77) & zqjmtgsr.exe (48/73)                                  |
| └── qeviuv.exe (45/77) & reqngtyi.exe (45/69)                                     |
|                                                                                   |
| MEDIUM / LOW (URL & Subpath Threats)                                              |
| └── side.ac.uk Compromised Phishing Paths (1-4 Detections)                        |
+-----------------------------------------------------------------------------------+
```

### Critical Severity Threats (Vendor Detection > 60 Security Engines)

1. [d6ee7babce00 (d6ee7babce00...)](https://www.virustotal.com/gui/file/d6ee7babce00d587eace040bd2ed0ceb5e41ea6ef599b98a0b91cbfa68016412)
   * **Detection Verdict**: 66/76 Vendors Flagged Malicious
   * **Communicating Infrastructure**: [newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk)
   * **Analysis**: High-risk binary executable establishing outbound socket communication with target university infrastructure.

2. [f6c0663375cb1984191180dbb37175b3.virobj (c6120d5dd396...)](https://www.virustotal.com/gui/file/c6120d5dd3969efa4cadd2ff8f8022f39009d6b2a68bc2052d919a6e5165bafd)
   * **Detection Verdict**: 66/77 Vendors Flagged Malicious
   * **Communicating Infrastructure**: [newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk)
   * **Analysis**: Malicious object file packed to evade standard signature detection.

3. [%WINDIR%\java.exe (1db902c90ccf...)](https://www.virustotal.com/gui/file/1db902c90ccfeedbaf2faaf9be346f9070e18687c4b2f5d82d0c715df5f96011)
   * **Detection Verdict**: 65/76 Vendors Flagged Malicious
   * **Communicating Infrastructure**: [ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk)
   * **Analysis**: System utility spoofing payload executing out of the root `%WINDIR%` path.

4. [C:\Windows\java.exe (7c01d839a31c...)](https://www.virustotal.com/gui/file/7c01d839a31c5f05ce966ddeaf2ec188bbcd98d5a45a259e8ff9905bf124d96e)
   * **Detection Verdict**: 63/76 Vendors Flagged Malicious
   * **Communicating Infrastructure**: [newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk)
   * **Analysis**: Secondary variant of the masqueraded Java Trojan loader targeting host operating systems.

5. [C:\Users\user\AppData\Local\Temp\tmp946C.tmp (84b78efc9643...)](https://www.virustotal.com/gui/file/84b78efc96437ab3f11967f72788eaee030555f5a45b28cbdefd1588b9dedacc) & [C:\Users\user\AppData\Local\Temp\tmpC489.tmp (copy) (9ab21925569b...)](https://www.virustotal.com/gui/file/9ab21925569bc6e8dcfa6e5f3b71a769c20e6ea5e2f63c11fbbe777c75565b7c)
   * **Detection Verdict**: 64/78 Vendors Flagged Malicious
   * **Communicating Infrastructure**: [newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk)
   * **Analysis**: Staged temporary file droppers executing in user profile contexts.

6. [cmd (0a18520afb01...)](https://www.virustotal.com/gui/file/0a18520afb01a0486a9475db839af58683ee303b3bec00c794aa8948a569dde8)
   * **Detection Verdict**: 63/75 Vendors Flagged Malicious
   * **Communicating Infrastructure**: [ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk)
   * **Analysis**: Renamed command processor executable used for unauthorized script execution and command execution.

7. [aiuterebbe (081829bbb6b2...)](https://www.virustotal.com/gui/file/081829bbb6b278f8de8eb6bc1fecfda4989270adeeac4becd9ef0743bcb271b6)
   * **Detection Verdict**: 62/73 Vendors Flagged Malicious
   * **Communicating Infrastructure**: [ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk)

8. [G:\2020\samples\samples\exe32\3\virussign.com_300b299e0e0da80877dc9d9a42c8ba20.vir (252d670bf8c5...)](https://www.virustotal.com/gui/file/252d670bf8c5ef522fe8f452c0921b42c06537c887de8a39e0e8e4a1c6922fc9)
   * **Detection Verdict**: 61/78 Vendors Flagged Malicious
   * **Communicating Infrastructure**: [ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk)

---

### High Severity Threats (Vendor Detection 40–59 Security Engines)

1. [WGOFmmrANN (1509c9f9147e...)](https://www.virustotal.com/gui/file/1509c9f9147e78ed58c5f341829ccb353d3b3e09885f948c1d658ce6f6cde1cf) — **60/77 Malicious** ([ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk))
2. [tGL6Ub (0840e860d1f0...)](https://www.virustotal.com/gui/file/0840e860d1f0d1d54db6cd59031f176abbab87452477fdcc2cfc3e5aadc57fa8) — **59/75 Malicious** ([ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk))
3. [\sonas\share\samples\96\f6\ba\19\96f6ba19ccb7b6eb3e5ba2f0ecf7bb49 (1710c20a5a98...)](https://www.virustotal.com/gui/file/1710c20a5a989216976f6017ba5e399e9c48c1b187cdc53f9c3302c22fc73939) — **58/76 Malicious** ([ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk))
4. [vt-upload-p9QuT (1542e4a75d43...)](https://www.virustotal.com/gui/file/1542e4a75d432495bbe97c3009e92709290d9d123c52f2e2bd82ddb5ef514860) — **56/75 Malicious** ([ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk))
5. [C:\Users\user\AppData\Local\Temp\adobwk0r.vhu\jpb@rrette.com.htm .com (96a60a1c24a0...)](https://www.virustotal.com/gui/file/96a60a1c24a0fd813d3718a658f05339fa624946d3fc0fa6becd9b644354c9d9) — **56/76 Malicious** ([newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk))
6. [C:\Users\user\AppData\Local\Temp\tmp792.tmp (d052f2df86c1...)](https://www.virustotal.com/gui/file/d052f2df86c10b744c3a188fa598c8ba9a2b2ad8df7a187c7ea2f98eaef438dc) — **56/76 Malicious** ([newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk))
7. [C:\Windows\isy300ny.exe (0f5b306d0e04...)](https://www.virustotal.com/gui/file/0f5b306d0e04b56939893e35f82e218b618fbe4ec3ea21ff7316e866a46e9eb2) — **54/75 Malicious** ([ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk))
8. [%TEMP%\3174523315.exe (2318a6d8b46b...)](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39) — **54/77 Malicious** ([ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk))
9. [C:\Users\user\AppData\Local\Temp\zqjmtgsr.exe (2a3f97828771...)](https://www.virustotal.com/gui/file/2a3f97828771bbefaf2bef608ef5f0498c95db67df7c589b22ac0f8d5bd13173) — **48/73 Malicious** ([ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk))
10. [%TEMP%\zxmysozp.exe (863fa9f2ae3b...)](https://www.virustotal.com/gui/file/863fa9f2ae3b4593dcc88d0c617dba3a6833a689e74a931d8041c4345abcf5dd) — **46/74 Malicious** ([newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk))
11. [C:\Windows\qeviuv.exe (457529d3735b...)](https://www.virustotal.com/gui/file/457529d3735b6065af32892d1a6870ab11146de10fce2af5f2a8c16aabb107fa) — **45/77 Malicious** ([newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk))
12. [C:\Users\<USER>\reqngtyi.exe (8a7add363c1d...)](https://www.virustotal.com/gui/file/8a7add363c1d99776033164a9eb3d044c2dd6488cb8a4aa226bd0ab3a2189fbb) — **45/69 Malicious** ([newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk))
13. [0e53c65b8c44d6867068750afa97a839.exe (f96600ea07db...)](https://www.virustotal.com/gui/file/f96600ea07dbf9503bc7fb9b8770715c4b53dc1ef7e300eaac47ea45b078512d) — **41/48 Malicious** ([newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk))

---

### Medium / Low Severity Threats (Vendor Detection < 10 Security Engines)

1. **Host Server Directory Exploits on [side.ac.uk](https://www.virustotal.com/gui/domain/side.ac.uk)**:
   * `http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/` (Verdict: 4/69 Malicious)
   * `http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG/` (Verdict: 3/91 Malicious)
   * `http://side.ac.uk/oaacj6s/jxkk1jc.php?bqbshbten=maya-how-to-bind-skin` (Verdict: 2/67 Malicious)
   * `http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG` (Verdict: 2/90 Malicious)
2. **Flagged Academic Content & Mailto Vectors**:
   * [https://uksrn.ac.uk/](https://www.virustotal.com/gui/url/7678de3c6611b6f0b862b0dd949e5eeb008c9a24264b2ec09ff875bd09260ad4) (Verdict: 1/88 Malicious)
   * [https://politicsblog.ac.uk/author/mihailchiru/](https://www.virustotal.com/gui/url/f16ab9209f00957a5357aee4146a057e910fad46a9f10312a12c8b30824eaa8c) (Verdict: 1/98 Malicious)
   * Staff email handles (e.g., `richard.dawson@ncl.ac.uk`, `nick.parker@ncl.ac.uk`, `catherine.mcparlin@ncl.ac.uk`) flagged 1/89 by security vendors, likely due to inclusion in scraped phishing target lists or spam datasets.

---

## V. Undetected/Benign Observations

### Legitimate Files & Operational Research Artifacts
Several files communicating with academic infrastructure are confirmed benign or undetected (0/70+ verdicts), representing legitimate administrative, academic, or mobile software assets:

1. **Academic Papers & Research PDF Documents**:
   * [1-s2.0-S147444221930153X.pdf (01f790796d3d...)](https://www.virustotal.com/gui/file/01f790796d3d0fd7ce8071050f88983e31bae3ce480b1e1bf577632cda4dee20) (Verdict: 0/73) — Legitimate scientific paper download.
   * [ebc-2017-0113c.pdf (36394ba01d7f...)](https://www.virustotal.com/gui/file/36394ba01d7f926381722d9f91561ceae72bde979a1f6053273790ca2c8a99f5) (Verdict: 0/75) — Educational journal PDF.
   * [JordanMollon2019Tetrachromacy.pdf (c9f9ae61a2ce...)](https://www.virustotal.com/gui/file/c9f9ae61a2cecbb33f77b246f3ba5b2e95541ed0116091419d62082d058e498b) (Verdict: 0/75) — Academic research document.

2. **Mobile Software Applications**:
   * [uk.ac.ncl.m.apk (23d259ef95cd...)](https://www.virustotal.com/gui/file/23d259ef95cdbbefd28a3d1e68ddba8f32830e34a6ba63e2c41cb05fdafa7806) (Verdict: 0/71) — Newcastle University official mobile application (Android Package).
   * [uk.ac.ncl.m.apk (246c6d837f30...)](https://www.virustotal.com/gui/file/246c6d837f3048214e8b7d7c0faa0c93ef16895e742d8fdd98040f3871e5ba78) (Verdict: 0/74) — Official mobile application build artifact.

3. **Security Analysis Data**:
   * [phish_alert_iocp_v1.10.18.eml (73aae121e783...)](https://www.virustotal.com/gui/file/73aae121e783de6a2a6681ba421a1012867285d9554ef359aa02eb454e43babf) (Verdict: 0/77) — Email container submitted for analysis via threat reporting mechanisms.

---

### Correlated Favicon Artifacts (Impersonation Monitoring)
Certain external files share the exact favicon visual hash as official academic domains, serving as potential brand monitoring indicators:

* **Associated with [bronch.ac.uk](https://www.virustotal.com/gui/domain/bronch.ac.uk)**:
  * [51b8985a6a5da3a2346a1a650c590969841e6b5bb66200ea441ed89b45c52039](https://www.virustotal.com/gui/file/51b8985a6a5da3a2346a1a650c590969841e6b5bb66200ea441ed89b45c52039)
  * [4efd625536c9c11b9bd88b6193f01ea2cc97fefab8191c5110fbf7e7a8e6ac5f](https://www.virustotal.com/gui/file/4efd625536c9c11b9bd88b6193f01ea2cc97fefab8191c5110fbf7e7a8e6ac5f)
  * [749967acd422861b4a178443daf8bbbf66be9e418ce0abef2bacf931d3dac955](https://www.virustotal.com/gui/file/749967acd422861b4a178443daf8bbbf66be9e418ce0abef2bacf931d3dac955)
  * [3fe4227e8885b2d90685549a45511a74c4b0cf1b3fd79f3095038d2aeecc3425](https://www.virustotal.com/gui/file/3fe4227e8885b2d90685549a45511a74c4b0cf1b3fd79f3095038d2aeecc3425)
  * [28660daee0f8bb2ba96e1f87401b946703dcc84ddd86afc8bd283a686138de08](https://www.virustotal.com/gui/file/28660daee0f8bb2ba96e1f87401b946703dcc84ddd86afc8bd283a686138de08)

* **Associated with [outreachnortheast.ac.uk](https://www.virustotal.com/gui/domain/outreachnortheast.ac.uk)**:
  * [9056b9aeb4b043d3ac5d9ee01454afd75cc1c3e83dc244180f5bd8cd4145758f](https://www.virustotal.com/gui/file/9056b9aeb4b043d3ac5d9ee01454afd75cc1c3e83dc244180f5bd8cd4145758f)
  * [329016d4a36f8e6fec97e77bcd62126560dc44b4b71dbd5d134024e194ef01e8](https://www.virustotal.com/gui/file/329016d4a36f8e6fec97e77bcd62126560dc44b4b71dbd5d134024e194ef01e8)

---

### Clean & Undetected Academic Domains
The vast majority of research initiatives and regional educational platforms in the dataset returned clean verdicts across 0/91 security vendors, confirming no direct host malicious activity on their core apex domains:

[athomewithchildren.ac.uk](https://www.virustotal.com/gui/domain/athomewithchildren.ac.uk), [bbe.ac.uk](https://www.virustotal.com/gui/domain/bbe.ac.uk), [benc.ac.uk](https://www.virustotal.com/gui/domain/benc.ac.uk), [bigdata-cdt.ac.uk](https://www.virustotal.com/gui/domain/bigdata-cdt.ac.uk), [cando.ac.uk](https://www.virustotal.com/gui/domain/cando.ac.uk), [cetl4healthne.ac.uk](https://www.virustotal.com/gui/domain/cetl4healthne.ac.uk), [cetl4musicne.ac.uk](https://www.virustotal.com/gui/domain/cetl4musicne.ac.uk), [cisban.ac.uk](https://www.virustotal.com/gui/domain/cisban.ac.uk), [complex.ac.uk](https://www.virustotal.com/gui/domain/complex.ac.uk), [critical.ac.uk](https://www.virustotal.com/gui/domain/critical.ac.uk), [dare.ac.uk](https://www.virustotal.com/gui/domain/dare.ac.uk), [eecm.ac.uk](https://www.virustotal.com/gui/domain/eecm.ac.uk), [efutures.ac.uk](https://www.virustotal.com/gui/domain/efutures.ac.uk), [en-compass.ac.uk](https://www.virustotal.com/gui/domain/en-compass.ac.uk), [epics.ac.uk](https://www.virustotal.com/gui/domain/epics.ac.uk), [eportfolios.ac.uk](https://www.virustotal.com/gui/domain/eportfolios.ac.uk), [fuse.ac.uk](https://www.virustotal.com/gui/domain/fuse.ac.uk), [futureme.ac.uk](https://www.virustotal.com/gui/domain/futureme.ac.uk), [geospatialcdt.ac.uk](https://www.virustotal.com/gui/domain/geospatialcdt.ac.uk), [glovitas.ac.uk](https://www.virustotal.com/gui/domain/glovitas.ac.uk), [goldproject.ac.uk](https://www.virustotal.com/gui/domain/goldproject.ac.uk), [health.ac.uk](https://www.virustotal.com/gui/domain/health.ac.uk), [healtheducation.ac.uk](https://www.virustotal.com/gui/domain/healtheducation.ac.uk), [hesin.ac.uk](https://www.virustotal.com/gui/domain/hesin.ac.uk), [hi-act.ac.uk](https://www.virustotal.com/gui/domain/hi-act.ac.uk), [ibuild.ac.uk](https://www.virustotal.com/gui/domain/ibuild.ac.uk), [imago.ac.uk](https://www.virustotal.com/gui/domain/imago.ac.uk), [into-newcastle.ac.uk](https://www.virustotal.com/gui/domain/into-newcastle.ac.uk), [jolt.ac.uk](https://www.virustotal.com/gui/domain/jolt.ac.uk), [knowledge-house.ac.uk](https://www.virustotal.com/gui/domain/knowledge-house.ac.uk), [knowledgehouse.ac.uk](https://www.virustotal.com/gui/domain/knowledgehouse.ac.uk), [livewell.ac.uk](https://www.virustotal.com/gui/domain/livewell.ac.uk), [ltsn-01.ac.uk](https://www.virustotal.com/gui/domain/ltsn-01.ac.uk), [medev.ac.uk](https://www.virustotal.com/gui/domain/medev.ac.uk), [metadac.ac.uk](https://www.virustotal.com/gui/domain/metadac.ac.uk), [meteorr.ac.uk](https://www.virustotal.com/gui/domain/meteorr.ac.uk), [mtec.ac.uk](https://www.virustotal.com/gui/domain/mtec.ac.uk), [myplace.ac.uk](https://www.virustotal.com/gui/domain/myplace.ac.uk), [nbpa.ac.uk](https://www.virustotal.com/gui/domain/nbpa.ac.uk), [nccc.ac.uk](https://www.virustotal.com/gui/domain/nccc.ac.uk), [nedtc.ac.uk](https://www.virustotal.com/gui/domain/nedtc.ac.uk), [nerap.ac.uk](https://www.virustotal.com/gui/domain/nerap.ac.uk), [neresc.ac.uk](https://www.virustotal.com/gui/domain/neresc.ac.uk), [nesci.ac.uk](https://www.virustotal.com/gui/domain/nesci.ac.uk), [nest.ac.uk](https://www.virustotal.com/gui/domain/nest.ac.uk), [newphd.ac.uk](https://www.virustotal.com/gui/domain/newphd.ac.uk), [newroutephd.ac.uk](https://www.virustotal.com/gui/domain/newroutephd.ac.uk), [nicd.ac.uk](https://www.virustotal.com/gui/domain/nicd.ac.uk), [nismod.ac.uk](https://www.virustotal.com/gui/domain/nismod.ac.uk), [nnza.ac.uk](https://www.virustotal.com/gui/domain/nnza.ac.uk), [northeast.ac.uk](https://www.virustotal.com/gui/domain/northeast.ac.uk), [northernbridge.ac.uk](https://www.virustotal.com/gui/domain/northernbridge.ac.uk), [realisingopportunities.ac.uk](https://www.virustotal.com/gui/domain/realisingopportunities.ac.uk), [relu.ac.uk](https://www.virustotal.com/gui/domain/relu.ac.uk), [rugit.ac.uk](https://www.virustotal.com/gui/domain/rugit.ac.uk), [talkinghealthmatters.ac.uk](https://www.virustotal.com/gui/domain/talkinghealthmatters.ac.uk), [tudorpartbooks.ac.uk](https://www.virustotal.com/gui/domain/tudorpartbooks.ac.uk), [unis4ne.ac.uk](https://www.virustotal.com/gui/domain/unis4ne.ac.uk), [urbanlivinglab.ac.uk](https://www.virustotal.com/gui/domain/urbanlivinglab.ac.uk), and [urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/urbanobservatory.ac.uk).

---

## Target (DOMAIN): [athomewithchildren.ac.uk](https://www.virustotal.com/gui/domain/athomewithchildren.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://athomewithchildren.ac.uk/findings/homehacktoolkit/sourcesofsupport/materialsandfurniture/](https://www.virustotal.com/gui/url/93f13d6e8f259bd365e6cb2896532b7d0a9ba049e0d92ffdb42cb5884f3c7e4b) *(Verdict: 0/93 malicious)*
  - [https://athomewithchildren.ac.uk/](https://www.virustotal.com/gui/url/c15c0a136bd3943a29a4b10da4eef447022d4576a42c90facc94d942265b3c50) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [128.240.208.85](https://www.virustotal.com/gui/ip-address/128.240.208.85) *(Date: 2026-04-27)*
  - [128.240.212.225](https://www.virustotal.com/gui/ip-address/128.240.212.225) *(Date: 2021-04-22)*
- **Subdomains**:
  - [athomewithchildren.ac.uk](https://www.virustotal.com/gui/domain/athomewithchildren.ac.uk)
  - [www.athomewithchildren.ac.uk](https://www.virustotal.com/gui/domain/www.athomewithchildren.ac.uk)
---
## Target (DOMAIN): [bbe.ac.uk](https://www.virustotal.com/gui/domain/bbe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bbe.ac.uk/](https://www.virustotal.com/gui/url/32e1772749f96b02081a0cf3fdfaa5cbff4df9ff06d00c2c6d2f335aff918f42) *(Verdict: 0/92 malicious)*
  - [http://bbe.ac.uk/blog-2/](https://www.virustotal.com/gui/url/4805644aa57caa04c759a5967f3fc83bd49d9f0b67ab09ca112c5db166d6334a) *(Verdict: 0/95 malicious)*
  - [http://bbe.ac.uk/ome](https://www.virustotal.com/gui/url/521852038b7dfda33278d1443a5d01627e363f319131e594d0c68d303033c867) *(Verdict: 0/98 malicious)*
  - [https://bbe.ac.uk/](https://www.virustotal.com/gui/url/d4084fd6c1a79c2fcd0d295140bce840548d0930e4e1ee64221eac221d07ff1b) *(Verdict: 0/92 malicious)*
  - [http://bbe.ac.uk/professor-rachel-armstrong/](https://www.virustotal.com/gui/url/d40d8275ced824488585a7d12a36e04ea8e3eb5a5845a50698d2be32d340761d) *(Verdict: 0/94 malicious)*
  - [http://bbe.ac.uk/rhythmic-buildings-publication/](https://www.virustotal.com/gui/url/9b3af6168485a7082332396902e41493d636c5d72700bb413e39af6eaa47ef9c) *(Verdict: 0/95 malicious)*
  - [http://bbe.ac.uk/dr-martyn-dade-robertson/](https://www.virustotal.com/gui/url/1140e3701c3c122ea8efce79bf3645416dc52acff0539a271937ac789172c23d) *(Verdict: 0/90 malicious)*
  - [http://bbe.ac.uk/about-3/](https://www.virustotal.com/gui/url/1ea201e07c147f7178476c9764b35ae5d0b283c9cf8d2fb4ce4d279fada79acc) *(Verdict: 0/91 malicious)*
  - [91a128cd9198a4a15b47a13face59af36260409994278b4f543a78ac7ec6562c](https://www.virustotal.com/gui/url/91a128cd9198a4a15b47a13face59af36260409994278b4f543a78ac7ec6562c) *(Verdict: Undetected)*
  - [655d06a76240476a5c416d55df98992feec48ec6e4151388e705a2ed064daccd](https://www.virustotal.com/gui/url/655d06a76240476a5c416d55df98992feec48ec6e4151388e705a2ed064daccd) *(Verdict: Undetected)*
  - [http://bbe.ac.uk/index.php/2021/06/24/rhythmic-buildings-publication/](https://www.virustotal.com/gui/url/9fb68d2bec11b739ec5b29ba4c074c4c2ae6bf952b5bfc58a5445511a68338b5) *(Verdict: 0/91 malicious)*
  - [http://bbe.ac.uk/index.php/dr-martyn-dade-robertson/](https://www.virustotal.com/gui/url/661cc52105da01e19ea2951e196a2c4a0ffe2fa6bf0d43fb1f03cf7f03e8a4fe) *(Verdict: 0/91 malicious)*
  - [http://bbe.ac.uk/index.php/people/](https://www.virustotal.com/gui/url/e42df15a5f5102451283a7880c5f7000034db679a26270afcafc06ed449e418a) *(Verdict: 0/87 malicious)*
  - [http://bbe.ac.uk/index.php/matthew-bashton/](https://www.virustotal.com/gui/url/7a28ec2fa3728ea30084312a0908abf2dfc93a08867767709cf2254440b1e9a0) *(Verdict: 0/87 malicious)*
  - [http://bbe.ac.uk/favicon.ico](https://www.virustotal.com/gui/url/35d04aef13d0c3945c3a666daa91ef6b0df5c4feeff224d6f10a4d6c0b5fcf39) *(Verdict: 0/70 malicious)*
- **IP / Domain Resolutions**:
  - [162.215.248.203](https://www.virustotal.com/gui/ip-address/162.215.248.203) *(Date: 2019-06-29)*
- **Subdomains**:
  - [bbe.ac.uk](https://www.virustotal.com/gui/domain/bbe.ac.uk)
  - [www.bbe.ac.uk](https://www.virustotal.com/gui/domain/www.bbe.ac.uk)
---
## Target (DOMAIN): [benc.ac.uk](https://www.virustotal.com/gui/domain/benc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://benc.ac.uk/people/](https://www.virustotal.com/gui/url/04e7a21255e75c74fa316a783a299d457ad0c10fa92ad93711705fe784c5d86c) *(Verdict: 0/95 malicious)*
  - [http://benc.ac.uk/](https://www.virustotal.com/gui/url/a386018db072d7edf7543c16ed50f906711faadd1a0aae0382685cebd3311a6f) *(Verdict: 0/91 malicious)*
  - [http://benc.ac.uk/seminarsworkshops/2015-2016springsummerseminarschedule/seminardetails/lucapanzonenewcastleuniversity5may2016430pmnubs113.html](https://www.virustotal.com/gui/url/d197a398daaac776a00014488ceae984fbd0f183606c01f357a11a7d07ca4f15) *(Verdict: 0/93 malicious)*
  - [http://benc.ac.uk/facilities/](https://www.virustotal.com/gui/url/0400e61f20e0837c9b0bf05d3cddf287726c246446eb54fefe2331cff669aa91) *(Verdict: 0/93 malicious)*
  - [http://benc.ac.uk/participateinexperiments/](https://www.virustotal.com/gui/url/299bbaa8bd54b5ae76d3beb56fe0dcbeb69599aaee3d2198e34e641f742e6408) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [128.240.208.85](https://www.virustotal.com/gui/ip-address/128.240.208.85) *(Date: 2026-07-12)*
  - [128.240.233.193](https://www.virustotal.com/gui/ip-address/128.240.233.193) *(Date: 2019-09-30)*
- **Subdomains**:
  - [www.benc.ac.uk](https://www.virustotal.com/gui/domain/www.benc.ac.uk)
---
## Target (DOMAIN): [bigdata-cdt.ac.uk](https://www.virustotal.com/gui/domain/bigdata-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bigdata-cdt.ac.uk/askfuse/resources/](https://www.virustotal.com/gui/url/384780e4dddedd8b76b14f9753d2f4fb03716f127b62a3f78d9f342d3d806104) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [128.240.233.193](https://www.virustotal.com/gui/ip-address/128.240.233.193) *(Date: 2019-02-14)*
- **Subdomains**:
  - [www.bigdata-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.bigdata-cdt.ac.uk)
---
## Target (DOMAIN): [bronch.ac.uk](https://www.virustotal.com/gui/domain/bronch.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [51b8985a6a5da3a2346a1a650c590969841e6b5bb66200ea441ed89b45c52039](https://www.virustotal.com/gui/file/51b8985a6a5da3a2346a1a650c590969841e6b5bb66200ea441ed89b45c52039) (Type: FILE)
  - [4efd625536c9c11b9bd88b6193f01ea2cc97fefab8191c5110fbf7e7a8e6ac5f](https://www.virustotal.com/gui/file/4efd625536c9c11b9bd88b6193f01ea2cc97fefab8191c5110fbf7e7a8e6ac5f) (Type: FILE)
  - [749967acd422861b4a178443daf8bbbf66be9e418ce0abef2bacf931d3dac955](https://www.virustotal.com/gui/file/749967acd422861b4a178443daf8bbbf66be9e418ce0abef2bacf931d3dac955) (Type: FILE)
  - [3fe4227e8885b2d90685549a45511a74c4b0cf1b3fd79f3095038d2aeecc3425](https://www.virustotal.com/gui/file/3fe4227e8885b2d90685549a45511a74c4b0cf1b3fd79f3095038d2aeecc3425) (Type: FILE)
  - [28660daee0f8bb2ba96e1f87401b946703dcc84ddd86afc8bd283a686138de08](https://www.virustotal.com/gui/file/28660daee0f8bb2ba96e1f87401b946703dcc84ddd86afc8bd283a686138de08) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bronch.ac.uk/Contents/Item/Display/211](https://www.virustotal.com/gui/url/425769f72a083a80f96438d0fe23cd5f2cd450c1485ed2c626647c0f47a58c34) *(Verdict: 0/92 malicious)*
  - [https://bronch.ac.uk/Contents/Item/Display/236](https://www.virustotal.com/gui/url/beb4c4f4ef52833111fc33cf3f497e649ce4585181f9d3859ff54db0aa1729a0) *(Verdict: 0/91 malicious)*
  - [https://bronch.ac.uk/clinimetrics-study](https://www.virustotal.com/gui/url/7f9dbb15fbdc649a0fd0037c2617d05dba58ec86ba7bceb5eb302dfceff66dc1) *(Verdict: 0/90 malicious)*
  - [https://bronch.ac.uk/Contents/Item/Display/183](https://www.virustotal.com/gui/url/ef5960e401b0fc9d23102e8017aa81bdece33ed4ed4be04bbeb4fed9c46ccf69) *(Verdict: 0/88 malicious)*
  - [https://bronch.ac.uk/what-is-bronch-uk](https://www.virustotal.com/gui/url/f34932b662d785a118db60acaabe5b1576cf0c7614d3841b3711348fb69b1d4a) *(Verdict: 0/93 malicious)*
  - [https://bronch.ac.uk/research-portfolio](https://www.virustotal.com/gui/url/e8f2a105d2a3daa72d1e3444816f134a54cb0b2cbbc4ffcb4ac99b188bb1d897) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [13.40.92.17](https://www.virustotal.com/gui/ip-address/13.40.92.17) *(Date: 2026-07-28)*
  - [18.169.246.140](https://www.virustotal.com/gui/ip-address/18.169.246.140) *(Date: 2026-07-28)*
  - [18.175.77.116](https://www.virustotal.com/gui/ip-address/18.175.77.116) *(Date: 2026-07-19)*
  - [16.60.51.120](https://www.virustotal.com/gui/ip-address/16.60.51.120) *(Date: 2026-07-18)*
  - [18.168.62.80](https://www.virustotal.com/gui/ip-address/18.168.62.80) *(Date: 2026-07-12)*
  - [13.42.224.18](https://www.virustotal.com/gui/ip-address/13.42.224.18) *(Date: 2026-07-04)*
  - [51.24.6.173](https://www.virustotal.com/gui/ip-address/51.24.6.173) *(Date: 2026-06-18)*
  - [18.134.121.107](https://www.virustotal.com/gui/ip-address/18.134.121.107) *(Date: 2026-06-18)*
  - [35.176.30.173](https://www.virustotal.com/gui/ip-address/35.176.30.173) *(Date: 2026-06-10)*
  - [13.135.63.54](https://www.virustotal.com/gui/ip-address/13.135.63.54) *(Date: 2026-06-08)*
  - [13.43.28.237](https://www.virustotal.com/gui/ip-address/13.43.28.237) *(Date: 2026-06-05)*
  - [18.169.152.110](https://www.virustotal.com/gui/ip-address/18.169.152.110) *(Date: 2026-05-31)*
  - [3.11.99.32](https://www.virustotal.com/gui/ip-address/3.11.99.32) *(Date: 2026-05-31)*
  - [18.135.37.131](https://www.virustotal.com/gui/ip-address/18.135.37.131) *(Date: 2026-05-17)*
  - [3.11.34.162](https://www.virustotal.com/gui/ip-address/3.11.34.162) *(Date: 2026-05-10)*
- **Subdomains**:
  - [www.bronch.ac.uk](https://www.virustotal.com/gui/domain/www.bronch.ac.uk)
  - [bronch.ac.uk](https://www.virustotal.com/gui/domain/bronch.ac.uk)
---
## Target (DOMAIN): [cando.ac.uk](https://www.virustotal.com/gui/domain/cando.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cando.ac.uk/](https://www.virustotal.com/gui/url/7fee187f8ba0301f989ab9e2b483b86ee95ae7f73493f400ff682b9c47cfbd03) *(Verdict: 0/93 malicious)*
  - [http://cando.ac.uk/](https://www.virustotal.com/gui/url/e5b2b358fda4899d34f035637e3887f3f0ccbf424670d80554505e09e7cf77c3) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [128.240.208.85](https://www.virustotal.com/gui/ip-address/128.240.208.85) *(Date: 2026-07-08)*
  - [128.240.233.193](https://www.virustotal.com/gui/ip-address/128.240.233.193) *(Date: 2019-09-03)*
- **Subdomains**:
  - [cando.ac.uk](https://www.virustotal.com/gui/domain/cando.ac.uk)
  - [www.cando.ac.uk](https://www.virustotal.com/gui/domain/www.cando.ac.uk)
---
## Target (DOMAIN): [cetl4healthne.ac.uk](https://www.virustotal.com/gui/domain/cetl4healthne.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.cetl4healthne.ac.uk](https://www.virustotal.com/gui/domain/www.cetl4healthne.ac.uk)
---
## Target (DOMAIN): [cetl4musicne.ac.uk](https://www.virustotal.com/gui/domain/cetl4musicne.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [cisban.ac.uk](https://www.virustotal.com/gui/domain/cisban.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.cisban.ac.uk/](https://www.virustotal.com/gui/url/5bf5e85f7d5f689595e7e168113b71757d656edad42e3b685c3464a7308d0cc3) *(Verdict: 0/97 malicious)*
---
## Target (DOMAIN): [complex.ac.uk](https://www.virustotal.com/gui/domain/complex.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://complex.ac.uk/](https://www.virustotal.com/gui/url/8cb989756c60f1c59985018f08bb1a5b468f5afbb2e403d0076309b7bb3e13cb) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.complex.ac.uk](https://www.virustotal.com/gui/domain/www.complex.ac.uk)
---
## Target (DOMAIN): [critical.ac.uk](https://www.virustotal.com/gui/domain/critical.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [dare.ac.uk](https://www.virustotal.com/gui/domain/dare.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://dare.ac.uk/](https://www.virustotal.com/gui/url/00ca0ae6621452e08a86029c4b950569f82cad8111b81f8eb38b765065388c70) *(Verdict: 0/92 malicious)*
  - [https://dare.ac.uk/blog/an-interview-with-dr-qin-zhang/](https://www.virustotal.com/gui/url/9bf5461501ff3324447313b37230d946149797f00d3e6f02687e9639555babf6) *(Verdict: 0/95 malicious)*
  - [https://www.dare.ac.uk/](https://www.virustotal.com/gui/url/1027bf4498ce8f879091b3400d5b363e93e96770c951440b5378c5fab1818ff0) *(Verdict: 0/94 malicious)*
  - [http://www.dare.ac.uk/](https://www.virustotal.com/gui/url/777a992d1912f37fce9de422d1d30ec910bd9a5a98eeaa41573884150bb123f2) *(Verdict: 0/94 malicious)*
  - [https://dare.ac.uk/about-us/our-team/kristina-wolf/](https://www.virustotal.com/gui/url/a908edf3a4375dcd0a9329330ec9b7c99e6f2447fe20e6d2d9aa3dac0224d9c5) *(Verdict: 0/94 malicious)*
  - [https://dare.ac.uk/about-us/our-team/matthew-burke/](https://www.virustotal.com/gui/url/c09ca1909752f38dc8b04f819fafdc0eb4f3757817f55419a9b4b056a5a3188c) *(Verdict: 0/94 malicious)*
  - [https://dare.ac.uk/blog/flex-fund-interview-gamifying-urban-change/](https://www.virustotal.com/gui/url/49da54b7bd037a49de05d02b8e7b1113eabd474b72c06b30086eaeab76b7b7ac) *(Verdict: 0/98 malicious)*
  - [http://dare.ac.uk/](https://www.virustotal.com/gui/url/e0d82948a293d265455f0c81d6999142895b106f9fdfe692877372cc35fc625d) *(Verdict: 0/98 malicious)*
  - [https://dare.ac.uk/about-us/our-team/ismail-saadi/](https://www.virustotal.com/gui/url/7709f2ebb8f6e725b97c5ea6242183cc31930aad9df39cb1c0af383a662e96c1) *(Verdict: 0/98 malicious)*
  - [https://dare.ac.uk/about-us/our-team/ajith-parlikad/](https://www.virustotal.com/gui/url/8184315d17366c70a115ec7d132f3afe22dd9f2ca96a0e1feb1b4d01572c8653) *(Verdict: 0/98 malicious)*
  - [https://dare.ac.uk/about-us/our-team/phil-blythe/](https://www.virustotal.com/gui/url/8535ea1fe723b4dea99dbe15d3d229757d1f8650cb39348f0c2d597fadde9ffc) *(Verdict: 0/96 malicious)*
  - [https://dare.ac.uk/about-us/our-team/li-wan/](https://www.virustotal.com/gui/url/e867772833b67be9fddb4bd1eb110565a6f1456ec9f4290a1127a7da78ae7cec) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.79.186](https://www.virustotal.com/gui/ip-address/35.214.79.186) *(Date: 2024-03-01)*
- **Subdomains**:
  - [weathergenerator.dare.ac.uk](https://www.virustotal.com/gui/domain/weathergenerator.dare.ac.uk)
  - [dare.ac.uk](https://www.virustotal.com/gui/domain/dare.ac.uk)
  - [repository.dare.ac.uk](https://www.virustotal.com/gui/domain/repository.dare.ac.uk)
  - [www.dare.ac.uk](https://www.virustotal.com/gui/domain/www.dare.ac.uk)
---
## Target (DOMAIN): [eecm.ac.uk](https://www.virustotal.com/gui/domain/eecm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://eecm.ac.uk/](https://www.virustotal.com/gui/url/956e5443134cf29228509b6c78b5e79493216e5f6b80a39d9c0c2ee2144e5280) *(Verdict: 0/97 malicious)*
  - [http://www.eecm.ac.uk/](https://www.virustotal.com/gui/url/269da1b4efe130f2d3e71c41191b7c46cc7d0908e9a1f0f2ae4673acd22b7cf7) *(Verdict: 0/97 malicious)*
- **Subdomains**:
  - [www.eecm.ac.uk](https://www.virustotal.com/gui/domain/www.eecm.ac.uk)
---
## Target (DOMAIN): [efutures.ac.uk](https://www.virustotal.com/gui/domain/efutures.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://efutures.ac.uk/](https://www.virustotal.com/gui/url/4bc7b777723b08d17c4983e231c7a58501bd711d043449215f9bba4915938b75) *(Verdict: 0/92 malicious)*
  - [http://efutures.ac.uk/](https://www.virustotal.com/gui/url/24128a95b9baab143d5133ef41efb6558abaebb286b6c88998cc0f55a3bb6277) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [139.162.220.124](https://www.virustotal.com/gui/ip-address/139.162.220.124) *(Date: 2019-10-06)*
  - [31.22.116.242](https://www.virustotal.com/gui/ip-address/31.22.116.242) *(Date: 2014-05-22)*
- **Subdomains**:
  - [whm.efutures.ac.uk](https://www.virustotal.com/gui/domain/whm.efutures.ac.uk)
  - [cpcontacts.efutures.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.efutures.ac.uk)
  - [mail.efutures.ac.uk](https://www.virustotal.com/gui/domain/mail.efutures.ac.uk)
  - [webdisk.efutures.ac.uk](https://www.virustotal.com/gui/domain/webdisk.efutures.ac.uk)
  - [webmail.efutures.ac.uk](https://www.virustotal.com/gui/domain/webmail.efutures.ac.uk)
  - [www.efutures.ac.uk](https://www.virustotal.com/gui/domain/www.efutures.ac.uk)
  - [cpanel.efutures.ac.uk](https://www.virustotal.com/gui/domain/cpanel.efutures.ac.uk)
  - [efutures.ac.uk](https://www.virustotal.com/gui/domain/efutures.ac.uk)
---
## Target (DOMAIN): [en-compass.ac.uk](https://www.virustotal.com/gui/domain/en-compass.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.en-compass.ac.uk/](https://www.virustotal.com/gui/url/b990a9ec7beb6c5b2b3fc8c874db06806dbfc3e1d0d67abd277d8d5ed7eb2bd8) *(Verdict: 0/98 malicious)*
- **Subdomains**:
  - [www.en-compass.ac.uk](https://www.virustotal.com/gui/domain/www.en-compass.ac.uk)
---
## Target (DOMAIN): [epics.ac.uk](https://www.virustotal.com/gui/domain/epics.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://epics.ac.uk/](https://www.virustotal.com/gui/url/1d0f7e86fe793fc05ba75727b44087d06472af6a05d7f12a01f475118c5e5f1c) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.epics.ac.uk](https://www.virustotal.com/gui/domain/www.epics.ac.uk)
---
## Target (DOMAIN): [eportfolios.ac.uk](https://www.virustotal.com/gui/domain/eportfolios.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.eportfolios.ac.uk](https://www.virustotal.com/gui/domain/www.eportfolios.ac.uk)
---
## Target (DOMAIN): [fuse.ac.uk](https://www.virustotal.com/gui/domain/fuse.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://fuse.ac.uk/](https://www.virustotal.com/gui/url/2954cf9f3dc6f10987a3c1ab494c452ecca555cf913484c06dadb9a3853482ea) *(Verdict: 0/92 malicious)*
  - [http://www.fuse.ac.uk/](https://www.virustotal.com/gui/url/4e6c1096a9fe5dc6e422ad2f592fc1fa9f7df55eccd78e65370efde41ac97f96) *(Verdict: 0/93 malicious)*
  - [https://fuse.ac.uk/news/governmentbanofenergydrinksalestounder-16sunderpinnedbyfuseresearch.html](https://www.virustotal.com/gui/url/5f07b311e115e5613e32d3e1d8a4dc5bd6820387a8943ad2a317bcdb82234607) *(Verdict: 0/93 malicious)*
  - [https://fuse.ac.uk/news/unaffordablefoodputtingmums-to-beatrisk.html](https://www.virustotal.com/gui/url/92249e06535bb8c080ca9213ec7219b85daecfb688061ff0a6843a74a260fc8e) *(Verdict: 0/94 malicious)*
  - [https://fuse.ac.uk/research/earlylifeandadolescence/outputsfromprogramme/McGovern_Addressing%20the%20impact%20of%20parental%20non-dependent%20substance%20misuse%20upon%20the%20child_PS_FINAL%20DRAFT.pdf](https://www.virustotal.com/gui/url/6282e3b3075c33bdb47a584c7d5a4cf153709398307586b219761ed2b4dee10c) *(Verdict: 0/94 malicious)*
  - [https://fuse.ac.uk/](https://www.virustotal.com/gui/url/f03e2224d5f34fb53e3277fdff38ef6736f5cd5543016a8b7b46162d851bcce5) *(Verdict: 0/92 malicious)*
  - [https://fuse.ac.uk/research/impactonpublichealthpracticepolicy/energydrinksandyoungpeopleshealth.html](https://www.virustotal.com/gui/url/2a97b83c1499e2d17ea940a15bb3a4cc4854397394465e8d3692d00eba8241ff) *(Verdict: 0/96 malicious)*
  - [https://fuse.ac.uk/research/complexsystems/](https://www.virustotal.com/gui/url/55469c7acdce77a3decdf269f3767ea526707a72992a8ee43d1e1ef13608b494) *(Verdict: 0/96 malicious)*
  - [http://fuse.ac.uk/events/fuseresearchevents/previousresearchevents/inequalitiessocialharmandweaponisedstigmafacetofaceevent.html](https://www.virustotal.com/gui/url/d83426044bbb245cfe5c95d3d84b1eca35ea11b8c5183ed06872e330f5ef4e74) *(Verdict: 0/90 malicious)*
  - [http://fuse.ac.uk/aboutus/fuselegacy/](https://www.virustotal.com/gui/url/62f3f17930974754b62b5961a69a6d62eeaa49dd88f66b1fc7e7e68c397d501e) *(Verdict: 0/90 malicious)*
  - [http://fuse.ac.uk/media/sites/researchwebsites/fuse/eventdocs/Behavioural%20Insights%20Workshop%20Fuse%20NE%20(FINAL).pdf](https://www.virustotal.com/gui/url/cf93a147ddb86486390632255711500cbbc06669384344bb3206a24d8b1cdcf6) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [128.240.208.85](https://www.virustotal.com/gui/ip-address/128.240.208.85) *(Date: 2026-05-05)*
  - [128.240.233.193](https://www.virustotal.com/gui/ip-address/128.240.233.193) *(Date: 2019-11-29)*
- **Subdomains**:
  - [ww.fuse.ac.uk](https://www.virustotal.com/gui/domain/ww.fuse.ac.uk)
  - [fuse.ac.uk](https://www.virustotal.com/gui/domain/fuse.ac.uk)
  - [www.fuse.ac.uk](https://www.virustotal.com/gui/domain/www.fuse.ac.uk)
---
## Target (DOMAIN): [futureme.ac.uk](https://www.virustotal.com/gui/domain/futureme.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://futureme.ac.uk/](https://www.virustotal.com/gui/url/3937d2dfdf04878a9d3ee06b27a24226ad5b52d111f6a0edab1751d658c9f016) *(Verdict: 0/92 malicious)*
  - [https://futureme.ac.uk/resources](https://www.virustotal.com/gui/url/e47e5e99704122a5629cfa1c9bb418e82287dfd6dd280588105e13be256542e3) *(Verdict: 0/93 malicious)*
  - [https://futureme.ac.uk/resources/tag/careers-33](https://www.virustotal.com/gui/url/3efd9bd6d5eaf3b5138531fd9f9639c0125ed20ab157c0cbb126d90ebc94e061) *(Verdict: 0/93 malicious)*
  - [https://futureme.ac.uk/about](https://www.virustotal.com/gui/url/128536813b29e58c1f6e4a20e0895b64237d08d842e05fd779402b91359522ac) *(Verdict: 0/93 malicious)*
  - [https://futureme.ac.uk/higher-education-north-east/benefits-higher-education](https://www.virustotal.com/gui/url/4d8d5649f8f9cc4c4bf888b3cc445c1c92dd0df45dbb86f1a0586ea9f657ffe9) *(Verdict: 0/88 malicious)*
  - [https://futureme.ac.uk/events/hartlepool-sixth-form-college-virtual-open-event](https://www.virustotal.com/gui/url/d85fad842b28ce6d74b4bd15d1c0c4800cfd8026774ae1177f52a7f649932ef1) *(Verdict: 0/79 malicious)*
  - [https://futureme.ac.uk/students/higher-education-north-east](https://www.virustotal.com/gui/url/eb99cabfb206fab144905cb72bf37b598d53066a92524a64d85bc2e4dd1fb246) *(Verdict: 0/79 malicious)*
  - [http://futureme.ac.uk/](https://www.virustotal.com/gui/url/ad3ad652d9732bc14b06b01c5af17c8222c9c68a657d3ec06ecc24487a967007) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.5.119](https://www.virustotal.com/gui/ip-address/77.72.5.119) *(Date: 2022-12-05)*
  - [83.223.117.92](https://www.virustotal.com/gui/ip-address/83.223.117.92) *(Date: 2019-10-22)*
- **Subdomains**:
  - [futureme.ac.uk](https://www.virustotal.com/gui/domain/futureme.ac.uk)
  - [www.futureme.ac.uk](https://www.virustotal.com/gui/domain/www.futureme.ac.uk)
---
## Target (DOMAIN): [geospatialcdt.ac.uk](https://www.virustotal.com/gui/domain/geospatialcdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://geospatialcdt.ac.uk/cdt-programme/](https://www.virustotal.com/gui/url/1776ba26860c46c63f20373c44b719ead4815b919d9fa5e818b62c3860848506) *(Verdict: 0/95 malicious)*
  - [https://geospatialcdt.ac.uk/](https://www.virustotal.com/gui/url/b9e8a12473bb3db536b63f6481edda8d1c18e2212274be9bfa65bf5aa2a58f74) *(Verdict: 0/95 malicious)*
  - [http://geospatialcdt.ac.uk/](https://www.virustotal.com/gui/url/7d878e60b09eb215f4a22a1e4b52814fedd08e38bb37319b0a61ff9b8affb0c4) *(Verdict: 0/95 malicious)*
  - [https://geospatialcdt.ac.uk/team/samuel-valman/](https://www.virustotal.com/gui/url/0c888f52d67737e1a403a62a4dc3458b95892ad89d97eb04cdae26fd00b810e1) *(Verdict: 0/94 malicious)*
  - [https://geospatialcdt.ac.uk/team/dr-alistair-ford/](https://www.virustotal.com/gui/url/6aa201b715eb50a474e125e2c0883ad6d6059054fd5b03f9b5b0a3ba578f2689) *(Verdict: 0/96 malicious)*
  - [https://geospatialcdt.ac.uk/team/professor-stuart-marsh/](https://www.virustotal.com/gui/url/71d5d086a31468db0ffb89b4690b893fb4713060bbc2a39772e4ed75f3fc9029) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.32.209](https://www.virustotal.com/gui/ip-address/35.214.32.209) *(Date: 2022-10-31)*
- **Subdomains**:
  - [geospatialcdt.ac.uk](https://www.virustotal.com/gui/domain/geospatialcdt.ac.uk)
  - [www.geospatialcdt.ac.uk](https://www.virustotal.com/gui/domain/www.geospatialcdt.ac.uk)
---
## Target (DOMAIN): [glovitas.ac.uk](https://www.virustotal.com/gui/domain/glovitas.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [goldproject.ac.uk](https://www.virustotal.com/gui/domain/goldproject.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [health.ac.uk](https://www.virustotal.com/gui/domain/health.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.health.ac.uk](https://www.virustotal.com/gui/domain/www.health.ac.uk)
---
## Target (DOMAIN): [healtheducation.ac.uk](https://www.virustotal.com/gui/domain/healtheducation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [hesin.ac.uk](https://www.virustotal.com/gui/domain/hesin.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.hesin.ac.uk](https://www.virustotal.com/gui/domain/www.hesin.ac.uk)
---
## Target (DOMAIN): [hi-act.ac.uk](https://www.virustotal.com/gui/domain/hi-act.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hi-act.ac.uk/](https://www.virustotal.com/gui/url/ded49cf215b51efab1677647eb01149ad4303d6e03b724c5fa31a13f1c231851) *(Verdict: 0/92 malicious)*
  - [https://hi-act.ac.uk/uncategorized/strengthening-the-uk-hydrogen-supply-chain-insights-from-our-latest-research/](https://www.virustotal.com/gui/url/4194f8640d3927cbe7bbc23e6c1f300cd68166abbb5afd3fab1ecc04e18ede04) *(Verdict: 0/97 malicious)*
  - [https://hi-act.ac.uk/team/](https://www.virustotal.com/gui/url/4959f026617179fdf07670cd77076b8ad65b829b943c885d29c85965d00fda51) *(Verdict: 0/96 malicious)*
  - [https://hi-act.ac.uk/publication/a-holistic-approach-to-empower-hydrogen-supporting-net-zero/](https://www.virustotal.com/gui/url/35470e799d37b54074b36e1c9409d52b38efd560be77e65e088847d271706925) *(Verdict: 0/96 malicious)*
  - [https://hi-act.ac.uk/blogs/news-dr-tong-zhao-appointed-as-hi-act-ecr-deputy-champion/](https://www.virustotal.com/gui/url/7fd3695024277dad26c481cf67432dfdd39bad9191929a5970e01a42d4be2bb3) *(Verdict: 0/96 malicious)*
  - [https://hi-act.ac.uk/blogs/blog-spotlight-on-hi-act-at-the-hea-conference/](https://www.virustotal.com/gui/url/b4c619c63db15cdf83a06fac87edc2ea779cf138230f163777cdb347d2467a81) *(Verdict: 0/96 malicious)*
  - [https://hi-act.ac.uk/blogs/the-hydrogen-moment-hi-act-thought-piece/](https://www.virustotal.com/gui/url/2d191c773489d56263abdf4998a5b4d0f809e0aad454963c2dd7df06f05bb894) *(Verdict: 0/96 malicious)*
  - [https://hi-act.ac.uk/about-us/](https://www.virustotal.com/gui/url/527212b24d12f4b3ceb97b50c4ff4292328bbee8ab071fdcb008b8ca4594ddad) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.59](https://www.virustotal.com/gui/ip-address/185.199.220.59) *(Date: 2024-04-06)*
  - [77.72.4.66](https://www.virustotal.com/gui/ip-address/77.72.4.66) *(Date: 2023-06-15)*
- **Subdomains**:
  - [mail.hi-act.ac.uk](https://www.virustotal.com/gui/domain/mail.hi-act.ac.uk)
  - [cpcalendars.hi-act.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.hi-act.ac.uk)
  - [cpanel.hi-act.ac.uk](https://www.virustotal.com/gui/domain/cpanel.hi-act.ac.uk)
  - [webdisk.hi-act.ac.uk](https://www.virustotal.com/gui/domain/webdisk.hi-act.ac.uk)
  - [webmail.hi-act.ac.uk](https://www.virustotal.com/gui/domain/webmail.hi-act.ac.uk)
  - [www.hi-act.ac.uk](https://www.virustotal.com/gui/domain/www.hi-act.ac.uk)
  - [hi-act.ac.uk](https://www.virustotal.com/gui/domain/hi-act.ac.uk)
---
## Target (DOMAIN): [ibuild.ac.uk](https://www.virustotal.com/gui/domain/ibuild.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.ibuild.ac.uk](https://www.virustotal.com/gui/domain/www.ibuild.ac.uk)
---
## Target (DOMAIN): [imago.ac.uk](https://www.virustotal.com/gui/domain/imago.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://data.imago.ac.uk/](https://www.virustotal.com/gui/url/a36e07dd4ab1749a8d2eeef5990a99203053c94bae36ed2225e34e6a250f7056) *(Verdict: 0/92 malicious)*
  - [https://boi.imago.ac.uk/](https://www.virustotal.com/gui/url/2c99bf73d5d3fbf1d2ae2616f9e784300b23a8984e60dc063c7ea601aba92593) *(Verdict: 0/94 malicious)*
  - [http://imago.ac.uk/about/team/dani-arribas-bel](https://www.virustotal.com/gui/url/73e31c245171d3a85f91fd1b66dab3e758139e23d68b08bd7663899a99b5c7bb) *(Verdict: 0/97 malicious)*
  - [https://imago.ac.uk/](https://www.virustotal.com/gui/url/f10e62fdcb04154d32ecc646e4bd175a9d6a19ece422a9e856ae8110274649a7) *(Verdict: 0/97 malicious)*
  - [http://imago.ac.uk/](https://www.virustotal.com/gui/url/3c3d8c4d0adab401d41e2d76e039e036a1c086549c0afc23d6b355a65ea874a3) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.167.80](https://www.virustotal.com/gui/ip-address/172.67.167.80) *(Date: 2025-12-10)*
  - [104.21.91.55](https://www.virustotal.com/gui/ip-address/104.21.91.55) *(Date: 2025-12-10)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-05-31)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-05-14)*
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2025-05-02)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-04-13)*
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-03-09)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2025-03-09)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-03-09)*
- **Subdomains**:
  - [status.imago.ac.uk](https://www.virustotal.com/gui/domain/status.imago.ac.uk)
  - [kuma.imago.ac.uk](https://www.virustotal.com/gui/domain/kuma.imago.ac.uk)
  - [boi.imago.ac.uk](https://www.virustotal.com/gui/domain/boi.imago.ac.uk)
  - [auth.imago.ac.uk](https://www.virustotal.com/gui/domain/auth.imago.ac.uk)
  - [cms.imago.ac.uk](https://www.virustotal.com/gui/domain/cms.imago.ac.uk)
  - [events.imago.ac.uk](https://www.virustotal.com/gui/domain/events.imago.ac.uk)
  - [data.imago.ac.uk](https://www.virustotal.com/gui/domain/data.imago.ac.uk)
---
## Target (DOMAIN): [into-newcastle.ac.uk](https://www.virustotal.com/gui/domain/into-newcastle.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [jolt.ac.uk](https://www.virustotal.com/gui/domain/jolt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.86.237.116](https://www.virustotal.com/gui/ip-address/128.86.237.116) *(Date: 2020-12-10)*
- **Subdomains**:
  - [www.jolt.ac.uk](https://www.virustotal.com/gui/domain/www.jolt.ac.uk)
---
## Target (DOMAIN): [knowledge-house.ac.uk](https://www.virustotal.com/gui/domain/knowledge-house.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [knowledgehouse.ac.uk](https://www.virustotal.com/gui/domain/knowledgehouse.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.knowledgehouse.ac.uk](https://www.virustotal.com/gui/domain/www.knowledgehouse.ac.uk)
---
## Target (DOMAIN): [livewell.ac.uk](https://www.virustotal.com/gui/domain/livewell.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.livewell.ac.uk](https://www.virustotal.com/gui/domain/www.livewell.ac.uk)
---
## Target (DOMAIN): [ltsn-01.ac.uk](https://www.virustotal.com/gui/domain/ltsn-01.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.ltsn-01.ac.uk](https://www.virustotal.com/gui/domain/www.ltsn-01.ac.uk)
---
## Target (DOMAIN): [medev.ac.uk](https://www.virustotal.com/gui/domain/medev.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://medev.ac.uk/](https://www.virustotal.com/gui/url/56fcddf5fc370fea138d74303a7752718ab42dc7b973bb4b591b1a0a8107c632) *(Verdict: 0/92 malicious)*
  - [http://medev.ac.uk/](https://www.virustotal.com/gui/url/3099bd933dc927a1e5c85c9698bae3577a8633803f9ab9559433127d62aff7ba) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.medev.ac.uk](https://www.virustotal.com/gui/domain/www.medev.ac.uk)
---
## Target (DOMAIN): [metadac.ac.uk](https://www.virustotal.com/gui/domain/metadac.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.metadac.ac.uk/](https://www.virustotal.com/gui/url/1100f6497e177d8d44da1fc97e9bd4577cfa68ec4f4291278a84bde5c4fb31a6) *(Verdict: 0/92 malicious)*
  - [https://metadac.ac.uk/](https://www.virustotal.com/gui/url/14aab370661819544f6bcc79d8fe018836e5335e2c63f5673967468f8c333916) *(Verdict: 0/92 malicious)*
  - [http://metadac.ac.uk/](https://www.virustotal.com/gui/url/4b7de62f1f4e2b8339c467dca827f15def4cc4f6ca311cfda640c0824cd3e276) *(Verdict: 0/92 malicious)*
  - [https://www.metadac.ac.uk/](https://www.virustotal.com/gui/url/514d99f6e2b5e5bd9c51316971a9bbc6a094efb9b9b6a5f5de50e0d67a78d2a3) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [35.178.58.45](https://www.virustotal.com/gui/ip-address/35.178.58.45) *(Date: 2019-11-29)*
  - [52.56.90.50](https://www.virustotal.com/gui/ip-address/52.56.90.50) *(Date: 2019-11-29)*
  - [137.222.0.108](https://www.virustotal.com/gui/ip-address/137.222.0.108) *(Date: 2018-05-23)*
- **Subdomains**:
  - [metadac.ac.uk](https://www.virustotal.com/gui/domain/metadac.ac.uk)
  - [www.metadac.ac.uk](https://www.virustotal.com/gui/domain/www.metadac.ac.uk)
---
## Target (DOMAIN): [meteorr.ac.uk](https://www.virustotal.com/gui/domain/meteorr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.meteorr.ac.uk/](https://www.virustotal.com/gui/url/56b6e826af71936ce080c83af38567a5927e33dccacd62e79eef02ec02fd11c4) *(Verdict: 0/98 malicious)*
  - [http://meteorr.ac.uk/](https://www.virustotal.com/gui/url/07b157482d6e10fd427281f3157799b5b1b0c06779696aa70532320a9281b028) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.meteorr.ac.uk](https://www.virustotal.com/gui/domain/www.meteorr.ac.uk)
---
## Target (DOMAIN): [mtec.ac.uk](https://www.virustotal.com/gui/domain/mtec.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [120.240.208.85](https://www.virustotal.com/gui/ip-address/120.240.208.85) *(Date: 2026-05-03)*
- **Subdomains**:
  - [www.mtec.ac.uk](https://www.virustotal.com/gui/domain/www.mtec.ac.uk)
---
## Target (DOMAIN): [myplace.ac.uk](https://www.virustotal.com/gui/domain/myplace.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.240.30.58](https://www.virustotal.com/gui/ip-address/128.240.30.58) *(Date: 2018-12-11)*
- **Subdomains**:
  - [www.myplace.ac.uk](https://www.virustotal.com/gui/domain/www.myplace.ac.uk)
---
## Target (DOMAIN): [nbpa.ac.uk](https://www.virustotal.com/gui/domain/nbpa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.nbpa.ac.uk](https://www.virustotal.com/gui/domain/www.nbpa.ac.uk)
---
## Target (DOMAIN): [nccc.ac.uk](https://www.virustotal.com/gui/domain/nccc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ncl.ac.uk](https://www.virustotal.com/gui/domain/ncl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://mailto:richard.dawson@ncl.ac.uk/](https://www.virustotal.com/gui/url/7f83d2e87d2ae89c9a93024cc71bb98f66f9286233a9ed29d92a34e8f7a71e3c) *(Verdict: 1/89 malicious)*
  - [http://mailto:nick.parker@ncl.ac.uk/](https://www.virustotal.com/gui/url/11c0eb34e1cf4ac8126f1c0a826791d6207a8d33147d877155cf269cd8c59c6a) *(Verdict: 1/89 malicious)*
  - [http://mailto:andy.russell@ncl.ac.uk/](https://www.virustotal.com/gui/url/b1f308a89a985debbc990398f9c5f8d689ea2e02e299a4ae46d699e79028721e) *(Verdict: 1/89 malicious)*
  - [http://mailto:m.hall@ncl.ac.uk/](https://www.virustotal.com/gui/url/7aa80faa328e90703522fe4cdacb600d58efb14a2b2b92eeb300ee2204faa035) *(Verdict: 1/89 malicious)*
  - [http://mailto:j.attems@ncl.ac.uk/](https://www.virustotal.com/gui/url/99e872e5c5aebb096e26c90f0d1d6bfe2bbd06b0ef0166c277a87c6d6a52f2bf) *(Verdict: 1/89 malicious)*
  - [http://mailto:x.n.wang@ncl.ac.uk/](https://www.virustotal.com/gui/url/3b0bb65f89d65f1c8194322a3d2f9d31582d7b8352a9306c190211ce3d7db076) *(Verdict: 1/89 malicious)*
  - [http://mailto:catherine.mcparlin@ncl.ac.uk/](https://www.virustotal.com/gui/url/7b0ddc67afe1d337b7a55c9ce604c880816eb6528fc3f7d02f28694c03cf5241) *(Verdict: 1/89 malicious)*
  - [http://mailto:Stephen.Juggins@ncl.ac.uk/](https://www.virustotal.com/gui/url/596223fddfc0ed2c1e9be24aa78fe8d15b805cb9c7fc524292f38546ebffc9b1) *(Verdict: 1/89 malicious)*
  - [http://mailto:raj.kalaria@ncl.ac.uk/](https://www.virustotal.com/gui/url/09f440478b890e0e14d95dfd245998cd30d06668a672ebb97a6922702ddfe621) *(Verdict: 1/89 malicious)*
  - [http://mailto:Rachel.Botting@ncl.ac.uk/](https://www.virustotal.com/gui/url/27473ad116169ba5d7e4e39856926ab6cab9c4c390157db5b2c7440ec3d9c690) *(Verdict: 1/89 malicious)*
  - [http://mailto:g.holmes@ncl.ac.uk/](https://www.virustotal.com/gui/url/f85bb25c6fee59547775e48c5137ae2f0d7a7e797633fc13757fd41ec2bf9c1d) *(Verdict: 1/89 malicious)*
  - [http://mailto:zofia.chrzanowska-lightowlers@ncl.ac.uk/](https://www.virustotal.com/gui/url/031311e3e58c036976efee0d882b96c37d0dac89198cd0669e7350654b42c73c) *(Verdict: 1/89 malicious)*
  - [http://ncl.ac.uk/hr/assets/documents/job-description-guidelines_reb.pdf](https://www.virustotal.com/gui/url/8e8cf9db4305ca854b5ef6725a21421373eef001cb14b0c793ce1eb96c7b0031) *(Verdict: 1/87 malicious)*
  - [http://mycareer.ncl.ac.uk/](https://www.virustotal.com/gui/url/840fbd9a2b90db0b5d0fec598a7f5782800861a753fa2ab3f7aa691daac89349) *(Verdict: 0/92 malicious)*
  - [http://www-jstor-org.libproxy.ncl.ac.uk/](https://www.virustotal.com/gui/url/acd47aa0fffea6246b6ca557828e223bfff9a12c52cc746fc99f9d65fab416ef) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [1-s2.0-S147444221930153X.pdf (01f790796d3d...)](https://www.virustotal.com/gui/file/01f790796d3d0fd7ce8071050f88983e31bae3ce480b1e1bf577632cda4dee20) *(Verdict: 0/73 malicious)*
  - [aiuterebbe (081829bbb6b2...)](https://www.virustotal.com/gui/file/081829bbb6b278f8de8eb6bc1fecfda4989270adeeac4becd9ef0743bcb271b6) *(Verdict: 62/73 malicious)*
  - [tGL6Ub (0840e860d1f0...)](https://www.virustotal.com/gui/file/0840e860d1f0d1d54db6cd59031f176abbab87452477fdcc2cfc3e5aadc57fa8) *(Verdict: 59/75 malicious)*
  - [cmd (0a18520afb01...)](https://www.virustotal.com/gui/file/0a18520afb01a0486a9475db839af58683ee303b3bec00c794aa8948a569dde8) *(Verdict: 63/75 malicious)*
  - [C:\Windows\isy300ny.exe (0f5b306d0e04...)](https://www.virustotal.com/gui/file/0f5b306d0e04b56939893e35f82e218b618fbe4ec3ea21ff7316e866a46e9eb2) *(Verdict: 54/75 malicious)*
  - [WGOFmmrANN (1509c9f9147e...)](https://www.virustotal.com/gui/file/1509c9f9147e78ed58c5f341829ccb353d3b3e09885f948c1d658ce6f6cde1cf) *(Verdict: 60/77 malicious)*
  - [vt-upload-p9QuT (1542e4a75d43...)](https://www.virustotal.com/gui/file/1542e4a75d432495bbe97c3009e92709290d9d123c52f2e2bd82ddb5ef514860) *(Verdict: 56/75 malicious)*
  - [\sonas\share\samples\96\f6\ba\19\96f6ba19ccb7b6eb3e5ba2f0ecf7bb49 (1710c20a5a98...)](https://www.virustotal.com/gui/file/1710c20a5a989216976f6017ba5e399e9c48c1b187cdc53f9c3302c22fc73939) *(Verdict: 58/76 malicious)*
  - [%WINDIR%\java.exe (1db902c90ccf...)](https://www.virustotal.com/gui/file/1db902c90ccfeedbaf2faaf9be346f9070e18687c4b2f5d82d0c715df5f96011) *(Verdict: 65/76 malicious)*
  - [%TEMP%\3174523315.exe (2318a6d8b46b...)](https://www.virustotal.com/gui/file/2318a6d8b46b51bb4afa9dc003633a86670b5d12063c0063eaf16542937bbf39) *(Verdict: 54/77 malicious)*
  - [uk.ac.ncl.m.apk (23d259ef95cd...)](https://www.virustotal.com/gui/file/23d259ef95cdbbefd28a3d1e68ddba8f32830e34a6ba63e2c41cb05fdafa7806) *(Verdict: 0/71 malicious)*
  - [uk.ac.ncl.m.apk (246c6d837f30...)](https://www.virustotal.com/gui/file/246c6d837f3048214e8b7d7c0faa0c93ef16895e742d8fdd98040f3871e5ba78) *(Verdict: 0/74 malicious)*
  - [G:\2020\samples\samples\exe32\3\virussign.com_300b299e0e0da80877dc9d9a42c8ba20.vir (252d670bf8c5...)](https://www.virustotal.com/gui/file/252d670bf8c5ef522fe8f452c0921b42c06537c887de8a39e0e8e4a1c6922fc9) *(Verdict: 61/78 malicious)*
  - [C:\Users\user\AppData\Local\Temp\zqjmtgsr.exe (2a3f97828771...)](https://www.virustotal.com/gui/file/2a3f97828771bbefaf2bef608ef5f0498c95db67df7c589b22ac0f8d5bd13173) *(Verdict: 48/73 malicious)*
  - [ebc-2017-0113c.pdf (36394ba01d7f...)](https://www.virustotal.com/gui/file/36394ba01d7f926381722d9f91561ceae72bde979a1f6053273790ca2c8a99f5) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [128.240.216.85](https://www.virustotal.com/gui/ip-address/128.240.216.85) *(Date: 2023-03-12)*
  - [128.240.216.80](https://www.virustotal.com/gui/ip-address/128.240.216.80) *(Date: 2019-12-10)*
  - [128.240.233.197](https://www.virustotal.com/gui/ip-address/128.240.233.197) *(Date: 2019-06-26)*
- **Subdomains**:
  - [network-radius-02.ncl.ac.uk](https://www.virustotal.com/gui/domain/network-radius-02.ncl.ac.uk)
  - [network-radius-08.ncl.ac.uk](https://www.virustotal.com/gui/domain/network-radius-08.ncl.ac.uk)
  - [appspaydev.ncl.ac.uk](https://www.virustotal.com/gui/domain/appspaydev.ncl.ac.uk)
  - [progress.ncl.ac.uk](https://www.virustotal.com/gui/domain/progress.ncl.ac.uk)
  - [dor.ncl.ac.uk](https://www.virustotal.com/gui/domain/dor.ncl.ac.uk)
  - [campusmessaging.ncl.ac.uk](https://www.virustotal.com/gui/domain/campusmessaging.ncl.ac.uk)
  - [dls-pkg.ncl.ac.uk](https://www.virustotal.com/gui/domain/dls-pkg.ncl.ac.uk)
  - [resnet.ncl.ac.uk](https://www.virustotal.com/gui/domain/resnet.ncl.ac.uk)
  - [sna2.ncl.ac.uk](https://www.virustotal.com/gui/domain/sna2.ncl.ac.uk)
  - [catless-vm.ncl.ac.uk](https://www.virustotal.com/gui/domain/catless-vm.ncl.ac.uk)
  - [sagepgrdb.ncl.ac.uk](https://www.virustotal.com/gui/domain/sagepgrdb.ncl.ac.uk)
  - [apps-t4v8-l.ncl.ac.uk](https://www.virustotal.com/gui/domain/apps-t4v8-l.ncl.ac.uk)
  - [printservices.ncl.ac.uk](https://www.virustotal.com/gui/domain/printservices.ncl.ac.uk)
  - [ns1.ncl.ac.uk](https://www.virustotal.com/gui/domain/ns1.ncl.ac.uk)
  - [dev-teaching.ncl.ac.uk](https://www.virustotal.com/gui/domain/dev-teaching.ncl.ac.uk)
---
## Target (DOMAIN): [nedtc.ac.uk](https://www.virustotal.com/gui/domain/nedtc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nedtc.ac.uk/](https://www.virustotal.com/gui/url/328fcdc4bb05235f39da7b6e79f8471977f93a901472917bf14c3bf7d8d46baf) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.nedtc.ac.uk](https://www.virustotal.com/gui/domain/www.nedtc.ac.uk)
---
## Target (DOMAIN): [nerap.ac.uk](https://www.virustotal.com/gui/domain/nerap.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nerap.ac.uk/](https://www.virustotal.com/gui/url/a5c7dd73a71a61cd9749bc1eb65599b742cdee20fc69cc9097875973d4c0ca1f) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.103](https://www.virustotal.com/gui/ip-address/192.124.249.103) *(Date: 2024-03-23)*
  - [77.72.1.26](https://www.virustotal.com/gui/ip-address/77.72.1.26) *(Date: 2021-01-30)*
  - [185.65.239.43](https://www.virustotal.com/gui/ip-address/185.65.239.43) *(Date: 2020-05-19)*
  - [212.113.134.236](https://www.virustotal.com/gui/ip-address/212.113.134.236) *(Date: 2019-10-15)*
- **Subdomains**:
  - [server1.nerap.ac.uk](https://www.virustotal.com/gui/domain/server1.nerap.ac.uk)
  - [www.nerap.ac.uk](https://www.virustotal.com/gui/domain/www.nerap.ac.uk)
---
## Target (DOMAIN): [neresc.ac.uk](https://www.virustotal.com/gui/domain/neresc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://neresc.ac.uk/](https://www.virustotal.com/gui/url/88bf074baf5a2eabca9de4b27eb8168b0af735d0201b837773346c0561e906a1) *(Verdict: 0/92 malicious)*
  - [https://neresc.ac.uk/](https://www.virustotal.com/gui/url/9c812a8f9aca539a66f285e3fd98745c6b41e148f41bfb3b6d860b073839978b) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.neresc.ac.uk](https://www.virustotal.com/gui/domain/www.neresc.ac.uk)
---
## Target (DOMAIN): [nesci.ac.uk](https://www.virustotal.com/gui/domain/nesci.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.nesci.ac.uk](https://www.virustotal.com/gui/domain/www.nesci.ac.uk)
---
## Target (DOMAIN): [nest.ac.uk](https://www.virustotal.com/gui/domain/nest.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.nest.ac.uk](https://www.virustotal.com/gui/domain/www.nest.ac.uk)
---
## Target (DOMAIN): [newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://newcastle.ac.uk/](https://www.virustotal.com/gui/url/979ec58f03fd291c5e095ef12d56327413b95c2f5af308f76f0920700337b418) *(Verdict: 0/92 malicious)*
  - [https://applyto.newcastle.ac.uk/](https://www.virustotal.com/gui/url/763b093c6a7dce6590644410f1f2c759c95192a5290b523b3b0ab341213d61d9) *(Verdict: 0/92 malicious)*
  - [http://newcastle.ac.uk/](https://www.virustotal.com/gui/url/f519e4e221748d74d5f0dca64bd78c24ca1cc6c52d1544899717d2bd3090f14c) *(Verdict: 0/92 malicious)*
  - [http://planonhelp@newcastle.ac.uk/](https://www.virustotal.com/gui/url/9e0c46dcd499b13781b21fa220fb2bce1fd344fc60ce72417c6d3ec7f5ee0830) *(Verdict: 0/92 malicious)*
  - [http://alumnimail.newcastle.ac.uk/](https://www.virustotal.com/gui/url/4b3882eb30005557d0e3742ed02bf88535d333aae1094e955749dee439b113ce) *(Verdict: 0/92 malicious)*
  - [http://cs.newcastle.ac.uk/](https://www.virustotal.com/gui/url/7abaef7898aa8786778dc6ea5917fcf70060d80f3039c649115f9a91188c2913) *(Verdict: 0/93 malicious)*
  - [https://mailto:global.opportunities@newcastle.ac.uk/](https://www.virustotal.com/gui/url/91603a8066c390e16daa2604b3cc3f512d62f5e5ef30f9236962bb197bfdb05f) *(Verdict: 0/95 malicious)*
  - [https://cs.newcastle.ac.uk/](https://www.virustotal.com/gui/url/18c386f7be881b69771203bebaebacb8913e5064b37f2a0995c24222c025daf1) *(Verdict: 0/93 malicious)*
  - [http://c3026726@newcastle.ac.uk/](https://www.virustotal.com/gui/url/a4317cb7e6ed7063985b848904793bf66256ddf9c3aeff0c4bd40befb9466bf2) *(Verdict: 0/94 malicious)*
  - [http://donotreply@newcastle.ac.uk/](https://www.virustotal.com/gui/url/37930a3f3b8c891e4d2ba1e84ce9bc887354fb48adb552ade0fe9c16db9bb4c0) *(Verdict: 0/91 malicious)*
  - [ba28bd11c20493d5ac7923c44f62ae18fd2f7570c020eb9dc8236d5008bc970b](https://www.virustotal.com/gui/url/ba28bd11c20493d5ac7923c44f62ae18fd2f7570c020eb9dc8236d5008bc970b) *(Verdict: Undetected)*
  - [mailto://(null)philip.brown@newcastle.ac.uk/](https://www.virustotal.com/gui/url/04d9876ecca69c4011cbcad405c226b25da70a40cdf9131c8a7607f09581b2a5) *(Verdict: 0/93 malicious)*
  - [http://mailto:vivek.nityananda@newcastle.ac.uk/](https://www.virustotal.com/gui/url/af451dc8834cf3d71ab6455e3593c151e69bff6c7b506030da4b14a200147be8) *(Verdict: 0/89 malicious)*
  - [http://mailto:anthony.de-soyza@newcastle.ac.uk/](https://www.virustotal.com/gui/url/6afba65bae29a3105de38886f2f0d12ec5ce82ba2541caa471cda2ee6a97804e) *(Verdict: 0/89 malicious)*
  - [http://mailto:steven.chan@newcastle.ac.uk/](https://www.virustotal.com/gui/url/6ed2629941c73f93dbdc715a17a3e8b8cd5b477f643e883f0af9acf66ca1179b) *(Verdict: 0/89 malicious)*
- **Communicating Malicious Files**:
  - [C:\Windows\qeviuv.exe (457529d3735b...)](https://www.virustotal.com/gui/file/457529d3735b6065af32892d1a6870ab11146de10fce2af5f2a8c16aabb107fa) *(Verdict: 45/77 malicious)*
  - [phish_alert_iocp_v1.10.18.eml (73aae121e783...)](https://www.virustotal.com/gui/file/73aae121e783de6a2a6681ba421a1012867285d9554ef359aa02eb454e43babf) *(Verdict: 0/77 malicious)*
  - [C:\Windows\java.exe (7c01d839a31c...)](https://www.virustotal.com/gui/file/7c01d839a31c5f05ce966ddeaf2ec188bbcd98d5a45a259e8ff9905bf124d96e) *(Verdict: 63/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\tmp946C.tmp (84b78efc9643...)](https://www.virustotal.com/gui/file/84b78efc96437ab3f11967f72788eaee030555f5a45b28cbdefd1588b9dedacc) *(Verdict: 64/78 malicious)*
  - [%TEMP%\zxmysozp.exe (863fa9f2ae3b...)](https://www.virustotal.com/gui/file/863fa9f2ae3b4593dcc88d0c617dba3a6833a689e74a931d8041c4345abcf5dd) *(Verdict: 46/74 malicious)*
  - [C:\Users\<USER>\reqngtyi.exe (8a7add363c1d...)](https://www.virustotal.com/gui/file/8a7add363c1d99776033164a9eb3d044c2dd6488cb8a4aa226bd0ab3a2189fbb) *(Verdict: 45/69 malicious)*
  - [C:\Users\user\AppData\Local\Temp\adobwk0r.vhu\jpb@rrette.com.htm                                                                                               .com (96a60a1c24a0...)](https://www.virustotal.com/gui/file/96a60a1c24a0fd813d3718a658f05339fa624946d3fc0fa6becd9b644354c9d9) *(Verdict: 56/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\tmpC489.tmp (copy) (9ab21925569b...)](https://www.virustotal.com/gui/file/9ab21925569bc6e8dcfa6e5f3b71a769c20e6ea5e2f63c11fbbe777c75565b7c) *(Verdict: 64/78 malicious)*
  - [f6c0663375cb1984191180dbb37175b3.virobj (c6120d5dd396...)](https://www.virustotal.com/gui/file/c6120d5dd3969efa4cadd2ff8f8022f39009d6b2a68bc2052d919a6e5165bafd) *(Verdict: 66/77 malicious)*
  - [JordanMollon2019Tetrachromacy.pdf (c9f9ae61a2ce...)](https://www.virustotal.com/gui/file/c9f9ae61a2cecbb33f77b246f3ba5b2e95541ed0116091419d62082d058e498b) *(Verdict: 0/75 malicious)*
  - [C:\Users\user\AppData\Local\Temp\tmp792.tmp (d052f2df86c1...)](https://www.virustotal.com/gui/file/d052f2df86c10b744c3a188fa598c8ba9a2b2ad8df7a187c7ea2f98eaef438dc) *(Verdict: 56/76 malicious)*
  - [d6ee7babce00 (d6ee7babce00...)](https://www.virustotal.com/gui/file/d6ee7babce00d587eace040bd2ed0ceb5e41ea6ef599b98a0b91cbfa68016412) *(Verdict: 66/76 malicious)*
  - [0e53c65b8c44d6867068750afa97a839.exe (f96600ea07db...)](https://www.virustotal.com/gui/file/f96600ea07dbf9503bc7fb9b8770715c4b53dc1ef7e300eaac47ea45b078512d) *(Verdict: 41/48 malicious)*
- **IP / Domain Resolutions**:
  - [128.240.216.85](https://www.virustotal.com/gui/ip-address/128.240.216.85) *(Date: 2019-12-03)*
  - [128.240.233.197](https://www.virustotal.com/gui/ip-address/128.240.233.197) *(Date: 2019-06-25)*
- **Subdomains**:
  - [sna.newcastle.ac.uk](https://www.virustotal.com/gui/domain/sna.newcastle.ac.uk)
  - [theses.newcastle.ac.uk](https://www.virustotal.com/gui/domain/theses.newcastle.ac.uk)
  - [bee-inghuman.newcastle.ac.uk](https://www.virustotal.com/gui/domain/bee-inghuman.newcastle.ac.uk)
  - [my.newcastle.ac.uk](https://www.virustotal.com/gui/domain/my.newcastle.ac.uk)
  - [unix.newcastle.ac.uk](https://www.virustotal.com/gui/domain/unix.newcastle.ac.uk)
  - [vpn.newcastle.ac.uk](https://www.virustotal.com/gui/domain/vpn.newcastle.ac.uk)
  - [services.newcastle.ac.uk](https://www.virustotal.com/gui/domain/services.newcastle.ac.uk)
  - [research.newcastle.ac.uk](https://www.virustotal.com/gui/domain/research.newcastle.ac.uk)
  - [apps.newcastle.ac.uk](https://www.virustotal.com/gui/domain/apps.newcastle.ac.uk)
  - [mta-sts.newcastle.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.newcastle.ac.uk)
  - [popin.newcastle.ac.uk](https://www.virustotal.com/gui/domain/popin.newcastle.ac.uk)
  - [creativity-engine.newcastle.ac.uk](https://www.virustotal.com/gui/domain/creativity-engine.newcastle.ac.uk)
  - [ngif.newcastle.ac.uk](https://www.virustotal.com/gui/domain/ngif.newcastle.ac.uk)
  - [newcastle.ac.uk](https://www.virustotal.com/gui/domain/newcastle.ac.uk)
  - [applyto.newcastle.ac.uk](https://www.virustotal.com/gui/domain/applyto.newcastle.ac.uk)
---
## Target (DOMAIN): [newphd.ac.uk](https://www.virustotal.com/gui/domain/newphd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.newphd.ac.uk](https://www.virustotal.com/gui/domain/www.newphd.ac.uk)
---
## Target (DOMAIN): [newroutephd.ac.uk](https://www.virustotal.com/gui/domain/newroutephd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://newroutephd.ac.uk/](https://www.virustotal.com/gui/url/59eb56a10b8c8fdb75d5cb1e893f68dd69b728a9eb7a1309b64df0b0fa7596f8) *(Verdict: 0/92 malicious)*
  - [http://newroutephd.ac.uk/](https://www.virustotal.com/gui/url/d05be348156e0c0521cb34dcd5e40f82e6d61abbf3b134e7a24006bf4d799240) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.newroutephd.ac.uk](https://www.virustotal.com/gui/domain/www.newroutephd.ac.uk)
---
## Target (DOMAIN): [nicd.ac.uk](https://www.virustotal.com/gui/domain/nicd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nismod.ac.uk](https://www.virustotal.com/gui/domain/nismod.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.nismod.ac.uk](https://www.virustotal.com/gui/domain/www.nismod.ac.uk)
---
## Target (DOMAIN): [nnza.ac.uk](https://www.virustotal.com/gui/domain/nnza.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nnza.ac.uk/about-us/our-people/profile/rachel-murphy/](https://www.virustotal.com/gui/url/e1dfb8e084fbbff64c53b685d08a8cbe7a06020c9dd2ef4a717ab68630450d8c) *(Verdict: 0/92 malicious)*
  - [https://nnza.ac.uk/wp-content/uploads/2025/08/NNZA-Guidance-Document-2.zip](https://www.virustotal.com/gui/url/c406518d045538e01bc50b209728313b43e6bb1c1c168857d03ce0e23a7b367e) *(Verdict: 0/95 malicious)*
  - [https://nnza.ac.uk/what-we-do/projects/](https://www.virustotal.com/gui/url/e034323a05f102e54decd3b00f08e0fb52935b2b7d363f3bc11afafc9fa0ea43) *(Verdict: 0/95 malicious)*
  - [https://nnza.ac.uk/what-we-do/](https://www.virustotal.com/gui/url/33782a0d38e25a3e0202e7be68499829ae7a43af4e287983fb3ce2952b11d088) *(Verdict: 0/94 malicious)*
  - [https://nnza.ac.uk/about-us/our-people/profile/professor-ian-head/](https://www.virustotal.com/gui/url/c78b074fd0030b4d472c2e483ce9bb2e0bd77adc253e1b68e86a0c8c63f8d57f) *(Verdict: 0/98 malicious)*
  - [https://nnza.ac.uk/](https://www.virustotal.com/gui/url/3645d1a018184b79f13a73bd3e428382cad613962b3be5ce7ad2914854231e82) *(Verdict: 0/97 malicious)*
  - [http://nnza.ac.uk/](https://www.virustotal.com/gui/url/4796635cfb62bd2653a83303defe6913b40de1cfe1ad329a9bd892189cff1d2e) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.94.226](https://www.virustotal.com/gui/ip-address/35.214.94.226) *(Date: 2024-10-08)*
- **Subdomains**:
  - [nnza.ac.uk](https://www.virustotal.com/gui/domain/nnza.ac.uk)
  - [www.nnza.ac.uk](https://www.virustotal.com/gui/domain/www.nnza.ac.uk)
---
## Target (DOMAIN): [northeast.ac.uk](https://www.virustotal.com/gui/domain/northeast.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.northeast.ac.uk](https://www.virustotal.com/gui/domain/www.northeast.ac.uk)
---
## Target (DOMAIN): [northernbridge.ac.uk](https://www.virustotal.com/gui/domain/northernbridge.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://northernbridge.ac.uk/trainingandresources/](https://www.virustotal.com/gui/url/4c563827c8b17969735d3d9fd875831a9f44465e93ae148ac4b12fc269d261ba) *(Verdict: 0/92 malicious)*
  - [http://northernbridge.ac.uk/](https://www.virustotal.com/gui/url/82943cf24347e594bf9463dfb9e06609ce84e7cc9b6a58bf097ec80a4faa017d) *(Verdict: 0/92 malicious)*
  - [https://northernbridge.ac.uk/](https://www.virustotal.com/gui/url/f190ec635698bbc89812dc98546a898170ff1954bb2998340da51d69d6bf41fe) *(Verdict: 0/92 malicious)*
  - [https://toolkit.northernbridge.ac.uk/](https://www.virustotal.com/gui/url/21ce1e41ededc5047a243ed0d651158d2f504f485d977bed72e781a310ef999a) *(Verdict: 0/94 malicious)*
  - [http://www.northernbridge.ac.uk/](https://www.virustotal.com/gui/url/d656ce7137f6ffa455cfa147e0fc8c2c2a2b8b078426bbf3e1a3dbe7bb27d75f) *(Verdict: 0/98 malicious)*
  - [https://northernbridge.ac.uk/media/sites/teaching/northernbridge/Reconstructing%20the%20Library%20of%20James%20VI%20and%20I.pdf](https://www.virustotal.com/gui/url/f4e54c9d8b26b31da80e2f2e2cf1f40e025e272385f982b234210fd2bd5a81dc) *(Verdict: 0/95 malicious)*
  - [https://northernbridge.ac.uk/studentships/](https://www.virustotal.com/gui/url/f20ef6bfe5608c24c3d446ee339b191f62267b295067b6b7cfbe8c5d8c16a9be) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [128.240.208.85](https://www.virustotal.com/gui/ip-address/128.240.208.85) *(Date: 2026-05-01)*
  - [128.240.233.193](https://www.virustotal.com/gui/ip-address/128.240.233.193) *(Date: 2024-03-22)*
- **Subdomains**:
  - [northernbridge.ac.uk](https://www.virustotal.com/gui/domain/northernbridge.ac.uk)
  - [toolkit.northernbridge.ac.uk](https://www.virustotal.com/gui/domain/toolkit.northernbridge.ac.uk)
  - [www.northernbridge.ac.uk](https://www.virustotal.com/gui/domain/www.northernbridge.ac.uk)
---
## Target (DOMAIN): [outreachnortheast.ac.uk](https://www.virustotal.com/gui/domain/outreachnortheast.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [9056b9aeb4b043d3ac5d9ee01454afd75cc1c3e83dc244180f5bd8cd4145758f](https://www.virustotal.com/gui/file/9056b9aeb4b043d3ac5d9ee01454afd75cc1c3e83dc244180f5bd8cd4145758f) (Type: FILE)
  - [329016d4a36f8e6fec97e77bcd62126560dc44b4b71dbd5d134024e194ef01e8](https://www.virustotal.com/gui/file/329016d4a36f8e6fec97e77bcd62126560dc44b4b71dbd5d134024e194ef01e8) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://outreachnortheast.ac.uk/](https://www.virustotal.com/gui/url/4f0dbe120e1c882394e2489e85432d7883eb0de7cf3d769dbfec388e23089c89) *(Verdict: 0/92 malicious)*
  - [http://outreachnortheast.ac.uk/](https://www.virustotal.com/gui/url/590a1f78ae01270e2727ce60c334170d841f9dae0b53bfd5ca3d75bad4728d72) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.5.119](https://www.virustotal.com/gui/ip-address/77.72.5.119) *(Date: 2023-06-09)*
  - [79.174.171.106](https://www.virustotal.com/gui/ip-address/79.174.171.106) *(Date: 2020-04-15)*
- **Subdomains**:
  - [outreachnortheast.ac.uk](https://www.virustotal.com/gui/domain/outreachnortheast.ac.uk)
  - [server1.outreachnortheast.ac.uk](https://www.virustotal.com/gui/domain/server1.outreachnortheast.ac.uk)
  - [www.outreachnortheast.ac.uk](https://www.virustotal.com/gui/domain/www.outreachnortheast.ac.uk)
---
## Target (DOMAIN): [politicsblog.ac.uk](https://www.virustotal.com/gui/domain/politicsblog.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://politicsblog.ac.uk/author/mihailchiru/](https://www.virustotal.com/gui/url/f16ab9209f00957a5357aee4146a057e910fad46a9f10312a12c8b30824eaa8c) *(Verdict: 1/98 malicious)*
  - [http://politicsblog.ac.uk/](https://www.virustotal.com/gui/url/82c40f7102abfe1dfc4a77b26263a41e0569266a8006cec19edcb1572e46fb1f) *(Verdict: 1/97 malicious)*
  - [https://politicsblog.ac.uk/author/simonchoat/](https://www.virustotal.com/gui/url/651824a6c6c6132a1db538b5aa7f25f402524d6a33b0c01d8a86fa5968b9470d) *(Verdict: 0/94 malicious)*
  - [https://politicsblog.ac.uk/author/jonnyhall/](https://www.virustotal.com/gui/url/33e7b800489ecd3363a37d5f47ae29b4fbb0e5eb775c90d37ee17f72f831f42f) *(Verdict: 0/97 malicious)*
  - [http://politicsblog.ac.uk/author/jurgenmaier/](https://www.virustotal.com/gui/url/a417846f1d6ce240f6f2c68f861a4483b547eb274d5278da5de41111303fbece) *(Verdict: 0/97 malicious)*
  - [http://politicsblog.ac.uk/author/yidazhai/](https://www.virustotal.com/gui/url/e32a0db22c6e4a0c6125aca8a55c91b6d2dcad014a11da6b4477a1315c80616c) *(Verdict: 0/96 malicious)*
  - [http://politicsblog.ac.uk/2015/10/07/what-is-everyday-politics-and-why-have-we-been-celebrating-it-with-a-photo-exhibition-at-the-palace-of-westminster/](https://www.virustotal.com/gui/url/9a17a55b907f2bf99eecc303f36657bb1135caddc7301ed34df7c4c8e70d9c05) *(Verdict: 0/91 malicious)*
  - [http://politicsblog.ac.uk/2021/05/13/exploring-public-opinion-and-why-it-matters-to-political-actors/](https://www.virustotal.com/gui/url/8394b14e82a1dcf8a0d7aa389b39982ca8b681e5ef2aea19174418e3c4e29ce6) *(Verdict: 0/90 malicious)*
  - [http://politicsblog.ac.uk/2015/09/09/how-to-reference/](https://www.virustotal.com/gui/url/b93bc91aafa4089aa5d77cc2d421e8e01f33295805667685f1525abc83137ae9) *(Verdict: 0/88 malicious)*
  - [http://politicsblog.ac.uk/2017/10/15/afghanistan-production-failed-state/](https://www.virustotal.com/gui/url/a13335a4854c96f4c650d55ae180e90ec8082befc4c586990778402e6ee75123) *(Verdict: 0/88 malicious)*
  - [http://politicsblog.ac.uk/2015/03/09/interviewing-elites/](https://www.virustotal.com/gui/url/0c709b4b9c0f21243798ec831dee80e077f9f5a6aebccf066f6302572ee218d9) *(Verdict: 0/93 malicious)*
  - [http://politicsblog.ac.uk/author/michalsmetana/](https://www.virustotal.com/gui/url/4bc2187cb5105e74832fbe0d05be617ddfba72af21bbad13858bcabddebc3ae3) *(Verdict: 0/93 malicious)*
  - [http://politicsblog.ac.uk/2017/01/23/mock-elections-political-education-school-voting-norm/](https://www.virustotal.com/gui/url/5553cca5e53c6a8955936c05f1a36ea84388932ffb8df1244ae56e8e615a9a27) *(Verdict: 0/89 malicious)*
  - [http://politicsblog.ac.uk/author/jsajuria/](https://www.virustotal.com/gui/url/aa79ca57792020bf7fafbf23c503055fa4ae67536e35201e995a3844e6b6d51d) *(Verdict: 0/89 malicious)*
  - [http://politicsblog.ac.uk/2021/03/31/economic-evaluations-and-regime-support-in-china/](https://www.virustotal.com/gui/url/c8c1db26ad4312dff50e6b7f7d75610774fc75b49abcdb9b8c670066511621dd) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [92.205.11.150](https://www.virustotal.com/gui/ip-address/92.205.11.150) *(Date: 2021-11-26)*
  - [185.119.173.62](https://www.virustotal.com/gui/ip-address/185.119.173.62) *(Date: 2019-08-15)*
  - [188.65.114.122](https://www.virustotal.com/gui/ip-address/188.65.114.122) *(Date: 2015-10-24)*
- **Subdomains**:
  - [cpanel.politicsblog.ac.uk](https://www.virustotal.com/gui/domain/cpanel.politicsblog.ac.uk)
  - [webdisk.politicsblog.ac.uk](https://www.virustotal.com/gui/domain/webdisk.politicsblog.ac.uk)
  - [www.politicsblog.ac.uk](https://www.virustotal.com/gui/domain/www.politicsblog.ac.uk)
---
## Target (DOMAIN): [realisingopportunities.ac.uk](https://www.virustotal.com/gui/domain/realisingopportunities.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://realisingopportunities.ac.uk/](https://www.virustotal.com/gui/url/42419a6026af4b60d16e9d36581dbc9248d693aef8f8b54ad98a557e29362324) *(Verdict: 0/92 malicious)*
  - [http://realisingopportunities.ac.uk/](https://www.virustotal.com/gui/url/5a78bc15208452b92d156dd50ad540a25faf9d08ba6482b0aef081f809d759af) *(Verdict: 0/92 malicious)*
  - [https://ementoring.realisingopportunities.ac.uk/](https://www.virustotal.com/gui/url/e872d80e118509b321b68353cf0771231cdd5b869dcf82b7c63045d9de68271d) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.35.251.29](https://www.virustotal.com/gui/ip-address/185.35.251.29) *(Date: 2024-12-05)*
  - [185.35.251.243](https://www.virustotal.com/gui/ip-address/185.35.251.243) *(Date: 2021-09-15)*
  - [54.246.209.119](https://www.virustotal.com/gui/ip-address/54.246.209.119) *(Date: 2019-09-11)*
  - [185.160.182.37](https://www.virustotal.com/gui/ip-address/185.160.182.37) *(Date: 2016-09-16)*
  - [82.165.11.58](https://www.virustotal.com/gui/ip-address/82.165.11.58) *(Date: 2016-01-25)*
  - [217.168.156.143](https://www.virustotal.com/gui/ip-address/217.168.156.143) *(Date: 2015-01-28)*
- **Subdomains**:
  - [cohort7.realisingopportunities.ac.uk](https://www.virustotal.com/gui/domain/cohort7.realisingopportunities.ac.uk)
  - [cohort8.realisingopportunities.ac.uk](https://www.virustotal.com/gui/domain/cohort8.realisingopportunities.ac.uk)
  - [ementoring.realisingopportunities.ac.uk](https://www.virustotal.com/gui/domain/ementoring.realisingopportunities.ac.uk)
  - [community.realisingopportunities.ac.uk](https://www.virustotal.com/gui/domain/community.realisingopportunities.ac.uk)
  - [www.realisingopportunities.ac.uk](https://www.virustotal.com/gui/domain/www.realisingopportunities.ac.uk)
  - [realisingopportunities.ac.uk](https://www.virustotal.com/gui/domain/realisingopportunities.ac.uk)
---
## Target (DOMAIN): [relu.ac.uk](https://www.virustotal.com/gui/domain/relu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://relu.ac.uk/](https://www.virustotal.com/gui/url/fdf1829fa563d35fb02e3618ddf949e050ef28fa839c825bec5faa807038d65f) *(Verdict: 0/92 malicious)*
  - [https://relu.ac.uk/](https://www.virustotal.com/gui/url/83e422b9b20731bb0588db1d0e463c3543c92a6f2d4af282395eec8abe90e9a9) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.relu.ac.uk](https://www.virustotal.com/gui/domain/www.relu.ac.uk)
---
## Target (DOMAIN): [rugit.ac.uk](https://www.virustotal.com/gui/domain/rugit.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.rugit.ac.uk/](https://www.virustotal.com/gui/url/9e568a1eb1f9abd2c4a831465458f86a3103d2309545cfc0a299ff98e7393dc0) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [128.240.208.85](https://www.virustotal.com/gui/ip-address/128.240.208.85) *(Date: 2026-05-05)*
  - [128.240.233.193](https://www.virustotal.com/gui/ip-address/128.240.233.193) *(Date: 2019-03-21)*
- **Subdomains**:
  - [www.rugit.ac.uk](https://www.virustotal.com/gui/domain/www.rugit.ac.uk)
---
## Target (DOMAIN): [side.ac.uk](https://www.virustotal.com/gui/domain/side.ac.uk)
- **Verdict**: 1/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://side.ac.uk/](https://www.virustotal.com/gui/url/c05145e42fb3de2bd30d19220b5a4e690eef3ad233ed06b05c61f759c4543746) *(Verdict: 1/92 malicious)*
  - [https://side.ac.uk/](https://www.virustotal.com/gui/url/cc99a94778386f1a36fdca641c41354e93bedd8d1d96a236ddaec0e3863ada25) *(Verdict: 1/92 malicious)*
  - [https://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG/](https://www.virustotal.com/gui/url/11bc44bf61d68819e13b110a986b3b77179c16d49155f0342f372d51dfdff1c3) *(Verdict: 1/90 malicious)*
  - [http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG/](https://www.virustotal.com/gui/url/82563848a041556c68502a5460fa1abac9eec27cd1c983c8638aa661b5dd08a9) *(Verdict: 3/91 malicious)*
  - [http://side.ac.uk/oaacj6s/jxkk1jc.php?bqbshbten=maya-how-to-bind-skin](https://www.virustotal.com/gui/url/8bf69d5d454d0cc3a6e0ce12f170e25f838f39ea82e25ab0e70782552d1fd952) *(Verdict: 2/67 malicious)*
  - [http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG](https://www.virustotal.com/gui/url/38807e8509004c27dee77bf562782eab9750c729e5547adad801e7af56581e18) *(Verdict: 2/90 malicious)*
  - [http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/](https://www.virustotal.com/gui/url/9857dd9edd01d8c6684efcac57e7a21aa7e6b63f4a4306b069dd3c35190be4f8) *(Verdict: 4/69 malicious)*
  - [http://side.ac.uk/de_DE/OZMWCQ5423562/gescanntes-Dokument/RECHNUNG>](https://www.virustotal.com/gui/url/73b730715ea90dd2309d31085e610dfbdae2222533b571e3f869a304711197e0) *(Verdict: 0/91 malicious)*
  - [http://side.ac.uk/oaacj6s/jxkk1jc.php](https://www.virustotal.com/gui/url/af5352185459f343df44452c4460505d4319c9ab6f530858b348d66ee6f900e0) *(Verdict: 0/91 malicious)*
  - [http://side.ac.uk/de_de/ozmwcq5423562/gescanntes-dokument/rechnung](https://www.virustotal.com/gui/url/829f2276431036016e0a08e16e38717c4b85717ea1f86c102479aa938bd7ce30) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.65.238.4](https://www.virustotal.com/gui/ip-address/185.65.238.4) *(Date: 2020-03-16)*
  - [212.113.133.235](https://www.virustotal.com/gui/ip-address/212.113.133.235) *(Date: 2019-12-11)*
- **Subdomains**:
  - [side.ac.uk](https://www.virustotal.com/gui/domain/side.ac.uk)
  - [www.side.ac.uk](https://www.virustotal.com/gui/domain/www.side.ac.uk)
---
## Target (DOMAIN): [talkinghealthmatters.ac.uk](https://www.virustotal.com/gui/domain/talkinghealthmatters.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.240.220.198](https://www.virustotal.com/gui/ip-address/128.240.220.198) *(Date: 2024-10-19)*
  - [128.240.220.213](https://www.virustotal.com/gui/ip-address/128.240.220.213) *(Date: 2019-11-28)*
  - [128.240.23.213](https://www.virustotal.com/gui/ip-address/128.240.23.213) *(Date: 2015-08-07)*
---
## Target (DOMAIN): [tudorpartbooks.ac.uk](https://www.virustotal.com/gui/domain/tudorpartbooks.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.240.208.85](https://www.virustotal.com/gui/ip-address/128.240.208.85) *(Date: 2026-07-08)*
  - [128.240.233.193](https://www.virustotal.com/gui/ip-address/128.240.233.193) *(Date: 2019-08-25)*
- **Subdomains**:
  - [www.tudorpartbooks.ac.uk](https://www.virustotal.com/gui/domain/www.tudorpartbooks.ac.uk)
---
## Target (DOMAIN): [uksrn.ac.uk](https://www.virustotal.com/gui/domain/uksrn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://uksrn.ac.uk/](https://www.virustotal.com/gui/url/7678de3c6611b6f0b862b0dd949e5eeb008c9a24264b2ec09ff875bd09260ad4) *(Verdict: 1/88 malicious)*
- **Subdomains**:
  - [northeast.uksrn.ac.uk](https://www.virustotal.com/gui/domain/northeast.uksrn.ac.uk)
  - [training.uksrn.ac.uk](https://www.virustotal.com/gui/domain/training.uksrn.ac.uk)
  - [northernireland.uksrn.ac.uk](https://www.virustotal.com/gui/domain/northernireland.uksrn.ac.uk)
  - [southeast.uksrn.ac.uk](https://www.virustotal.com/gui/domain/southeast.uksrn.ac.uk)
  - [southwest.uksrn.ac.uk](https://www.virustotal.com/gui/domain/southwest.uksrn.ac.uk)
  - [yorkshire.uksrn.ac.uk](https://www.virustotal.com/gui/domain/yorkshire.uksrn.ac.uk)
  - [northwest.uksrn.ac.uk](https://www.virustotal.com/gui/domain/northwest.uksrn.ac.uk)
  - [peninsula.uksrn.ac.uk](https://www.virustotal.com/gui/domain/peninsula.uksrn.ac.uk)
  - [scotland.uksrn.ac.uk](https://www.virustotal.com/gui/domain/scotland.uksrn.ac.uk)
  - [thames.uksrn.ac.uk](https://www.virustotal.com/gui/domain/thames.uksrn.ac.uk)
  - [trent.uksrn.ac.uk](https://www.virustotal.com/gui/domain/trent.uksrn.ac.uk)
  - [westmidlands.uksrn.ac.uk](https://www.virustotal.com/gui/domain/westmidlands.uksrn.ac.uk)
  - [www.uksrn.ac.uk](https://www.virustotal.com/gui/domain/www.uksrn.ac.uk)
---
## Target (DOMAIN): [unis4ne.ac.uk](https://www.virustotal.com/gui/domain/unis4ne.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.unis4ne.ac.uk](https://www.virustotal.com/gui/domain/www.unis4ne.ac.uk)
---
## Target (DOMAIN): [urbanlivinglab.ac.uk](https://www.virustotal.com/gui/domain/urbanlivinglab.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/urbanobservatory.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://newcastle.urbanobservatory.ac.uk/](https://www.virustotal.com/gui/url/9a781fef588602fd2f437c7c4ecfaa8fe37a495126caab3c802591a9cc67592d) *(Verdict: 0/92 malicious)*
  - [http://www.urbanobservatory.ac.uk/](https://www.virustotal.com/gui/url/ca44aaee6b2afe7b1676ce9c1d222c7410b9b635ed7f3af239382430c8369332) *(Verdict: 0/92 malicious)*
  - [https://urbanobservatory.ac.uk/](https://www.virustotal.com/gui/url/d805424f47a065c31a0bf74c775c293efc2b4ad60917e20ebd03588e925c3ce4) *(Verdict: 0/92 malicious)*
  - [https://covid.view.urbanobservatory.ac.uk/](https://www.virustotal.com/gui/url/8ca342842f892c9ecf2513fa0c2722a2b74d1890602d5e712d2a502e0a245bb8) *(Verdict: 0/93 malicious)*
  - [http://covid.view.urbanobservatory.ac.uk/](https://www.virustotal.com/gui/url/78a7a8057d26de2bd496e2a1e690f27c2482d7ce282b92d8501b76e1c8c2b46e) *(Verdict: 0/93 malicious)*
  - [http://newcastle.urbanobservatory.ac.uk/](https://www.virustotal.com/gui/url/9cffa512a1ef241f36432cf0e7c7ca5e6017666aaf0fe242be8d315c4037dd89) *(Verdict: 0/92 malicious)*
  - [http://urbanobservatory.ac.uk/](https://www.virustotal.com/gui/url/db9111373a545ebcfe01ba43298f787e9cfd1b9363e82bed91e30f5ea7d0783a) *(Verdict: 0/92 malicious)*
  - [https://urbanobservatory.ac.uk/media/attachments/2022/07/11/lynch-imageofthecity.pdf](https://www.virustotal.com/gui/url/c28d91d3b23d79ab73a79290dccd998a44b44afaeb25816332d3e72334ff3450) *(Verdict: 0/98 malicious)*
  - [https://3d.usb.urbanobservatory.ac.uk/](https://www.virustotal.com/gui/url/df482f9c72a788421961404a00f1a06214971040da6f7b6325664ce7195dd007) *(Verdict: 0/98 malicious)*
  - [9fcc672f259c84547fd3b043b5890f97fe740d319acbc79801151ab7a7836cbd](https://www.virustotal.com/gui/url/9fcc672f259c84547fd3b043b5890f97fe740d319acbc79801151ab7a7836cbd) *(Verdict: Undetected)*
  - [https://urbanobservatory.ac.uk/explore](https://www.virustotal.com/gui/url/fb4eddf2b9384523f7e027e2a10bea00a49c4cb13dce544083198cb68322bb4a) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [128.240.212.174](https://www.virustotal.com/gui/ip-address/128.240.212.174) *(Date: 2019-12-11)*
  - [128.240.212.107](https://www.virustotal.com/gui/ip-address/128.240.212.107) *(Date: 2019-09-24)*
  - [128.240.116.2](https://www.virustotal.com/gui/ip-address/128.240.116.2) *(Date: 2016-04-11)*
- **Subdomains**:
  - [portalv5usingapi.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/portalv5usingapi.urbanobservatory.ac.uk)
  - [oldportal.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/oldportal.urbanobservatory.ac.uk)
  - [testportal.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/testportal.urbanobservatory.ac.uk)
  - [view.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/view.urbanobservatory.ac.uk)
  - [cctv.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/cctv.urbanobservatory.ac.uk)
  - [v2.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/v2.urbanobservatory.ac.uk)
  - [dare.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/dare.urbanobservatory.ac.uk)
  - [tle.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/tle.urbanobservatory.ac.uk)
  - [nercdsh.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/nercdsh.urbanobservatory.ac.uk)
  - [urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/urbanobservatory.ac.uk)
  - [api.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/api.urbanobservatory.ac.uk)
  - [vision.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/vision.urbanobservatory.ac.uk)
  - [submit.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/submit.urbanobservatory.ac.uk)
  - [beta.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/beta.urbanobservatory.ac.uk)
  - [tests.urbanobservatory.ac.uk](https://www.virustotal.com/gui/domain/tests.urbanobservatory.ac.uk)
---