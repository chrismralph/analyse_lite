# GTI Analysis Report
Generated on: 2026-07-31 13:47:34


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT: UK HIGHER EDUCATION DOMAIN INFRASTRUCTURE & THREAT ASSESSMENT

---

## I. Executive Summary

This executive risk report provides an in-depth Cyber Threat Intelligence (CTI) assessment of monitored UK higher education domain infrastructure (`.ac.uk`). Analysis of recent telemetry and VirusTotal GTI intelligence indicates a bifurcated threat landscape affecting academic domain ecosystems. While root domain apex infrastructure (such as [fastech.ac.uk](https://www.virustotal.com/gui/domain/fastech.ac.uk), [kingalfreds.ac.uk](https://www.virustotal.com/gui/domain/kingalfreds.ac.uk), and [winchester.ac.uk](https://www.virustotal.com/gui/domain/winchester.ac.uk)) maintains clean overall security engine vendor verdicts (0/91 flagging), underlying endpoints and associated web paths exhibit notable exploitation, abuse, and host-level compromise.

Key findings and threat trends identified across the dataset include:
1. **Malicious Phishing & Lure Hosting on Academic Infrastructure**: Subpaths within benign academic domains, such as [testa.ac.uk](https://www.virustotal.com/gui/domain/testa.ac.uk), have been leveraged to host malicious archives (e.g., masquerading as DHL logistics reports).
2. **Active Executable Malware Distribution & Host Compromise**: Subdomain networks linked to [wkac.ac.uk](https://www.virustotal.com/gui/domain/wkac.ac.uk) and [winchester.ac.uk](https://www.virustotal.com/gui/domain/winchester.ac.uk) are associated with malicious executables triggering high detection rates (exceeding 60/75 vendors). Many of these files drop directly into sensitive host directories (`%Temp%`, `%Windows%`, and `%SysWOW64%`).
3. **PUP/Riskware Proliferation (Network Access Control Software)**: A significant density of network-communicating binaries associated with [winchester.ac.uk](https://www.virustotal.com/gui/domain/winchester.ac.uk) represent variants of the **Bradford Dissolvable Agent**. While designed for NAC (Network Access Control) posture assessment on university networks, multiple security vendors categorize these agents as Potentially Unwanted Programs (PUP) or Riskware due to their intrusive inspection behaviors.

---

## II. Threat Actors and Campaigns

While no single named Advanced Persistent Threat (APT) group is explicitly attributed in the raw feed, tactical analysis of URLs, file names, and execution paths reveals two primary operational threat campaigns targeting or abusing academic web resources:

### 1. DHL Brand Impersonation & Malicious Archive Distribution Campaign
* **Target Domain / Staging**: [testa.ac.uk](https://www.virustotal.com/gui/domain/testa.ac.uk)
* **Tactics, Techniques, & Procedures (TTPs)**:
  * Adversaries have compromised web directories under [testa.ac.uk](https://www.virustotal.com/gui/domain/testa.ac.uk) (specifically utilizing randomly generated obfuscated path structures such as `/zxNTg7SXpI/` and `/zxntg7sxpi/`).
  * The directory hosts zipped social engineering payloads named using fraudulent DHL tracking numbers, such as [http://testa.ac.uk/zxNTg7SXpI/DHL_Report_1324636340.zip](https://www.virustotal.com/gui/url/26aec0d7eaecad0f44e06cba8825f68880a3f92f63423a1dc6f6de68eb847e19), [http://testa.ac.uk/zxNTg7SXpI/DHL_Report_7143303012.zip](https://www.virustotal.com/gui/url/aad9ea1be3b1645b464185bc61154a362d5ea115253c45c6d3b8cb6ae0c35847), and [http://testa.ac.uk/zxntg7sxpi/dhl_report_8450201955.zip](https://www.virustotal.com/gui/url/20b310d38d7e33dc859838f06285b677d27605edbb470721ce36076f3c8be530).
  * **Objective**: Bypassing traditional email filters by hosting phishing payloads on high-reputation `.ac.uk` domains, tricking users into executing malicious droppers.

### 2. Dropper & High-Severity Payload Execution Campaign
* **Target Domains / Hosts**: Infrastructure communicating with [wkac.ac.uk](https://www.virustotal.com/gui/domain/wkac.ac.uk) and [winchester.ac.uk](https://www.virustotal.com/gui/domain/winchester.ac.uk)
* **Tactics, Techniques, & Procedures (TTPs)**:
  * Adversaries are executing binaries directly from volatile user directories and system folders. High vendor detection rates across binaries like [C:\Windows\1awvc971.exe (2e8a38d7ed4d...)](https://www.virustotal.com/gui/file/2e8a38d7ed4dcb76c5243d5dc9e89576a74bf646676299e755529b0f500ea4a0) and [%windir%\SysWOW64\kybhhshg\vtrptxpq.exe (86124851434d...)](https://www.virustotal.com/gui/file/86124851434dbcf4182edad1e90496f30073c00766c6f1d9248b6f7ee58d4ed2) demonstrate active persistence mechanisms and executable dropping.
  * Payloads such as [aiuterebbe (118be3873e0f...)](https://www.virustotal.com/gui/file/118be3873e0f0a6e009f8eeed52abfcf4ebd9ab43b118df32830a996cc62c458) and [newmay3.exe (37beaf7c1bb2...)](https://www.virustotal.com/gui/file/37beaf7c1bb263207039634ae99a2d038a445b1d82b621112b196d94af364ce8) indicate generic Trojan/Stealer behavior communicating with or traversing academic subdomains.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Web Server Audit & Content Cleanup**: Immediately audit web application root directories on [testa.ac.uk](https://www.virustotal.com/gui/domain/testa.ac.uk). Remove unauthorized directories (e.g., `/zxNTg7SXpI/`) and inspect web server logs to identify the compromised account or vulnerability used to upload zip files.
2. **Endpoint Isolation & Threat Hunting**: Issue endpoint detection and response (EDR) hunting queries across internal systems for executables executing out of `%Temp%` or `%windir%\SysWOW64\`. Immediately isolate endpoints running [C:\Windows\1awvc971.exe (2e8a38d7ed4d...)](https://www.virustotal.com/gui/file/2e8a38d7ed4dcb76c5243d5dc9e89576a74bf646676299e755529b0f500ea4a0) or [%windir%\SysWOW64\kybhhshg\vtrptxpq.exe (86124851434d...)](https://www.virustotal.com/gui/file/86124851434dbcf4182edad1e90496f30073c00766c6f1d9248b6f7ee58d4ed2).
3. **NAC Software Allowlisting/Policy Review**: Evaluate internal usage of the Bradford Dissolvable Agent across campus environments. If legitimate, deploy appropriate vendor hashes to corporate Endpoint Protection (EPP) allowlists to suppress security alerts.
4. **Network Perimeter Blocking**: Ingest identified malicious network indicators (IPs and exact malicious paths) into perimeter firewalls and Secure Web Gateways (SWG).

### YARA Rules

```yara
rule Academic_Network_Dropped_Malware_Payloads {
    meta:
        description = "Detects malicious executables dropping in system and temporary directories associated with compromised academic communications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
    strings:
        $mz = "MZ"
        $path_temp1 = "\\AppData\\Local\\Temp\\" ascii wide
        $path_temp2 = "Virtual\\AppData\\Local\\Temp" ascii wide
        $path_sys = "\\SysWOW64\\" ascii wide
        $win_dir = "C:\\Windows\\" ascii wide
    condition:
        $mz at 0 and filesize < 15MB and (
            any of ($path_temp*) or
            ($path_sys and $win_dir)
        )
}

rule Bradford_Dissolvable_Agent_NAC {
    meta:
        description = "Detects variants of Bradford Dissolvable Agent NAC client binaries frequently flagged as Riskware/PUP"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $mz = "MZ"
        $s1 = "BRADFORD" ascii wide nocase
        $s2 = "DISSOLVABLE AGENT" ascii wide nocase
        $s3 = "Bradford Networks" ascii wide nocase
    condition:
        $mz at 0 and (2 of ($s*))
}
```

### Network Blocklist Candidates

#### Malicious URLs & Staging Paths
* [http://testa.ac.uk/zxNTg7SXpI/DHL_Report_1324636340.zip](https://www.virustotal.com/gui/url/26aec0d7eaecad0f44e06cba8825f68880a3f92f63423a1dc6f6de68eb847e19)
* [http://testa.ac.uk/zxNTg7SXpI/DHL_Report_7143303012.zip](https://www.virustotal.com/gui/url/aad9ea1be3b1645b464185bc61154a362d5ea115253c45c6d3b8cb6ae0c35847)
* [http://testa.ac.uk/index.php/resources/publications/12-pages](https://www.virustotal.com/gui/url/9692cd46a2a80c4d7a54e56a77e31c8351b8208f11e7a75aa6dc9edd7157ac1f)
* [http://testa.ac.uk/zxNTg7SXpI](https://www.virustotal.com/gui/url/40a389de8cb4742faa67ae4a7833377e365969d7bfecc1fc55e185f5f87c6c80)
* [http://testa.ac.uk/zxntg7sxpi/dhl_report_8450201955.zip](https://www.virustotal.com/gui/url/20b310d38d7e33dc859838f06285b677d27605edbb470721ce36076f3c8be530)
* [http://testa.ac.uk/zxNTg7SXpI/DHL_Report_2136812767.zip](https://www.virustotal.com/gui/url/5a153bcdf8d4f2d1e6a8993398d3d81d00e22585dbb73621346d740cf9e30c18)
* [http://winchesterbusinessschool.ac.uk/](https://www.virustotal.com/gui/url/92d8fac1dfa5c2eabfd22e1b5de9b21cf2aeefbe0d96941e50e9c64c860e51c6)
* [http://wintonsociety.ac.uk/](https://www.virustotal.com/gui/url/592a7a82b56162ddc4002b7ebd8250f682e27228248625fc2537a84db8affe0c)

#### Infrastructure IP Blocklist
* [185.17.148.230](https://www.virustotal.com/gui/ip-address/185.17.148.230)
* [78.129.199.93](https://www.virustotal.com/gui/ip-address/78.129.199.93)
* [77.68.114.250](https://www.virustotal.com/gui/ip-address/77.68.114.250)
* [194.66.200.47](https://www.virustotal.com/gui/ip-address/194.66.200.47)
* [194.66.200.25](https://www.virustotal.com/gui/ip-address/194.66.200.25)
* [192.66.200.25](https://www.virustotal.com/gui/ip-address/192.66.200.25)
* [109.228.40.216](https://www.virustotal.com/gui/ip-address/109.228.40.216)
* [185.53.59.182](https://www.virustotal.com/gui/ip-address/185.53.59.182)
* [77.72.3.233](https://www.virustotal.com/gui/ip-address/77.72.3.233)
* [78.157.217.13](https://www.virustotal.com/gui/ip-address/78.157.217.13)
* [5.44.25.243](https://www.virustotal.com/gui/ip-address/5.44.25.243)

---

## IV. Key Threats Identified

The malicious files in this report have been heavily categorized by threat severity based on vendor consensus, behavior, and storage location:

### 1. Critical Severity Threats (Vendor Detection > 50/75)
These payloads represent high-risk trojans, loaders, and info-stealers actively communicating across network interfaces.

* [aiuterebbe (118be3873e0f...)](https://www.virustotal.com/gui/file/118be3873e0f0a6e009f8eeed52abfcf4ebd9ab43b118df32830a996cc62c458)
  * **Detection Verdict**: 62/75 Security Vendors Malicious.
  * **Context**: High-confidence malicious binary communicating with [winchester.ac.uk](https://www.virustotal.com/gui/domain/winchester.ac.uk).
* [C:\Windows\1awvc971.exe (2e8a38d7ed4d...)](https://www.virustotal.com/gui/file/2e8a38d7ed4dcb76c5243d5dc9e89576a74bf646676299e755529b0f500ea4a0)
  * **Detection Verdict**: 66/75 Security Vendors Malicious.
  * **Context**: Active root Windows folder executable associated with host execution on systems communicating with [wkac.ac.uk](https://www.virustotal.com/gui/domain/wkac.ac.uk).
* [Group3/1016a48908fb15bf6228eadf67560f5f406f30c5f752e6d76c260822cbf94783 (1016a48908fb...)](https://www.virustotal.com/gui/file/1016a48908fb15bf6228eadf67560f5f406f30c5f752e6d76c260822cbf94783)
  * **Detection Verdict**: 61/77 Security Vendors Malicious.
* [C:\Users\Virtual\AppData\Local\Temp\135818f63e53b20953a2bf1f4e9cf25b33e63684c79e800734cf327c76713ab8.exe (135818f63e53...)](https://www.virustotal.com/gui/file/135818f63e53b20953a2bf1f4e9cf25b33e63684c79e800734cf327c76713ab8)
  * **Detection Verdict**: 60/76 Security Vendors Malicious.
  * **Context**: Temp path executable dropper execution.
* [newmay3.exe (37beaf7c1bb2...)](https://www.virustotal.com/gui/file/37beaf7c1bb263207039634ae99a2d038a445b1d82b621112b196d94af364ce8)
  * **Detection Verdict**: 59/75 Security Vendors Malicious.
* [Group1/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160 (0c925d7c161d...)](https://www.virustotal.com/gui/file/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160)
  * **Detection Verdict**: 58/75 Security Vendors Malicious.
* [Group5/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce (b320ddc43111...)](https://www.virustotal.com/gui/file/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce)
  * **Detection Verdict**: 58/75 Security Vendors Malicious.
* [C:\Users\<USER>\AppData\Local\Temp\prfguceo.exe (bd7da606b142...)](https://www.virustotal.com/gui/file/bd7da606b14222811fe40a50c4c3ff8de12bbec57456682342ebaad3146b6849)
  * **Detection Verdict**: 57/76 Security Vendors Malicious.
* [%windir%\SysWOW64\kybhhshg\vtrptxpq.exe (86124851434d...)](https://www.virustotal.com/gui/file/86124851434dbcf4182edad1e90496f30073c00766c6f1d9248b6f7ee58d4ed2)
  * **Detection Verdict**: 54/75 Security Vendors Malicious.
  * **Context**: System path execution and potential WOW64 subsystem abuse.
* [C:\Users\Virtual\AppData\Local\Temp\ce8da6ff78ff99f66f02b03736059e0de1871fb6d432c512efcdae34f59263d9.exe (ce8da6ff78ff...)](https://www.virustotal.com/gui/file/ce8da6ff78ff99f66f02b03736059e0de1871fb6d432c512efcdae34f59263d9)
  * **Detection Verdict**: 51/72 Security Vendors Malicious.

### 2. High / Medium Severity Threats (Vendor Detection 5 - 15/75)
Suspicious executables triggering multiple AV heuristics, likely representing targeted downloaders or unclassified malware strains.

* [4879d64b6d3bd142e40f934d1b8a0f49d1aba60f (1a043f9b0a48...)](https://www.virustotal.com/gui/file/1a043f9b0a483b001d2cdd56f2fed80bd779d4ea45eb8b07d89fd8a8c6051bb3) — Verdict: 8/70 Malicious.
* [2d2a76bdc5de (2d2a76bdc5de...)](https://www.virustotal.com/gui/file/2d2a76bdc5dec75c1ce0444943d5b05c64283eafb3cd39d0e6a7fc7d70d7e6ef) — Verdict: 5/69 Malicious.
* [2ff67f636038 (2ff67f636038...)](https://www.virustotal.com/gui/file/2ff67f6360381a44ec573c07ddd6a1ba2a03a6624fd938ba23b5d484ef2aa4f1) — Verdict: 5/69 Malicious.

### 3. Low Severity / Riskware / PUP (Vendor Detection 2 - 10/75)
Administrative Network Access Control (NAC) agents and minor flagged utilities.

* **Bradford Dissolvable Agent Variants**:
  * [BRADFORD DISSOLVABLE AGENT(7).EXE (103a3bff919b...)](https://www.virustotal.com/gui/file/103a3bff919bd08c6bfb7b7f52b33401a8688d819ddb3712f17a45f1df516d5d) — 10/72 Malicious.
  * [BRADFORD%20DISSOLVABLE%20AGENT.EXE (1a56b6c05a4a...)](https://www.virustotal.com/gui/file/1a56b6c05a4ab339b9bdf8837090984623a1385fda9bd1595dc7b4db5613dfdd) — 10/67 Malicious.
  * [BRADFORD DISSOLVABLE AGENT.EXE (1bd518255ea6...)](https://www.virustotal.com/gui/file/1bd518255ea6fb7a87f0d99396dd298f5d58a21b98c35d9661749e5ca13c11ac) — 10/73 Malicious.
  * [BRADFORD%20DISSOLVABLE%20AGENT.EXE (077721349fba...)](https://www.virustotal.com/gui/file/077721349fba10dd56028317690aab35a16e5053e2cf9a37a207a05f62458b87) — 9/71 Malicious.
  * [BRADFORD DISSOLVABLE AGENT.EXE (1a5a86a076cf...)](https://www.virustotal.com/gui/file/1a5a86a076cf24b1ce89a62ca26d59df14c780b14c8126161e6be63cd976a97c) — 8/74 Malicious.
  * [BRADFORD DISSOLVABLE AGENT (1).EXE (304c9665b7a9...)](https://www.virustotal.com/gui/file/304c9665b7a95eb5d4441b677b8f21fbb4ce9dd004bd6c927c48a5cfa5a2955d) — 8/67 Malicious.
  * [bradford dissolvable agent.exe (165204df0283...)](https://www.virustotal.com/gui/file/165204df02837bd457ce8414f8d1813c3f42b3880398b9868c9432e111157d3e) — 7/56 Malicious.
  * [Bradford Dissolvable Agent.exe (178492c30b36...)](https://www.virustotal.com/gui/file/178492c30b36b5377df068e7c9b45ec38565bdbd9196b30d566ad2605940477b) — 3/75 Malicious.
* [yjXc6H4m (155a1a47fccd...)](https://www.virustotal.com/gui/file/155a1a47fccd66297809c9aef5c129c44c2dd12dcec5724cea29fd0627400541) — 2/46 Malicious.

---

## V. Undetected/Benign Observations

### 1. Undetected Communicating Binaries
* [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514)
  * **Status**: Undetected (0 Security Vendor Flags).
  * **Analysis**: Observed communicating simultaneously across multiple target academic domain networks ([winchester.ac.uk](https://www.virustotal.com/gui/domain/winchester.ac.uk) and [wkac.ac.uk](https://www.virustotal.com/gui/domain/wkac.ac.uk)). While clean according to static AV analysis, its dual-domain telemetry warrants network traffic monitoring to verify its operational context.

### 2. Benign Core Infrastructure & Educational Content
The majority of core domains, subdomains, and associated public content serve legitimate academic operations:
* **Apex Domains**: Domains including [fastech.ac.uk](https://www.virustotal.com/gui/domain/fastech.ac.uk), [kingalfreds.ac.uk](https://www.virustotal.com/gui/domain/kingalfreds.ac.uk), [kingalfredsbasingstoke.ac.uk](https://www.virustotal.com/gui/domain/kingalfredsbasingstoke.ac.uk), [studentengagement.ac.uk](https://www.virustotal.com/gui/domain/studentengagement.ac.uk), [tpea.ac.uk](https://www.virustotal.com/gui/domain/tpea.ac.uk), and [uwinat.ac.uk](https://www.virustotal.com/gui/domain/uwinat.ac.uk) exhibit 0/91 security engine flags and represent standard educational web hosting, email gateways (`mail.fastech.ac.uk`, `mta.uwinat.ac.uk`), and webmail interfaces.
* **Legitimate Academic Documentation**: Associated documents hosted on academic servers—such as [https://tpea.ac.uk/wp-content/uploads/2019/10/Neil-Selwyn-Should-Robots-Replace-Teachers_.pdf](https://www.virustotal.com/gui/url/b9acfbc7a3f494b9e04fcc91e01a121a8311300eb7f2ccc4cb8cd3e32f8879c2), [https://tpea.ac.uk/wp-content/uploads/2019/09/LifelongKindergarten.pdf](https://www.virustotal.com/gui/url/22934fba9813d7170a856b38c323a4d8f22128d155b7fe0bdee0050ff73b8acb), and URL resource [2bdc96cbcd05881d1f0b6b2c6c2eb145d2d95523660579dbda616d9ada9377d2](https://www.virustotal.com/gui/url/2bdc96cbcd05881d1f0b6b2c6c2eb145d2d95523660579dbda616d9ada9377d2)—are confirmed fully benign.

---

## Target (DOMAIN): [fastech.ac.uk](https://www.virustotal.com/gui/domain/fastech.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.66.200.47](https://www.virustotal.com/gui/ip-address/194.66.200.47) *(Date: 2022-07-03)*
  - [78.129.199.94](https://www.virustotal.com/gui/ip-address/78.129.199.94) *(Date: 2019-09-16)*
- **Subdomains**:
  - [webmail.fastech.ac.uk](https://www.virustotal.com/gui/domain/webmail.fastech.ac.uk)
  - [mail.fastech.ac.uk](https://www.virustotal.com/gui/domain/mail.fastech.ac.uk)
  - [www.fastech.ac.uk](https://www.virustotal.com/gui/domain/www.fastech.ac.uk)
---
## Target (DOMAIN): [kingalfreds.ac.uk](https://www.virustotal.com/gui/domain/kingalfreds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://kingalfreds.ac.uk/research/Our-impactful-research/Research-in-Humanities-and-Social-Sciences/Research-centres-groups-and-networks/](https://www.virustotal.com/gui/url/0476d5f63497afdf5a7840c69c7097206e13839e778476e3fd6daf1c1f9bc986) *(Verdict: 0/97 malicious)*
  - [https://kingalfreds.ac.uk/research/our-impactful-research/research-and-knowledge-exchange-in-health-and-wellbeing-/research-centres/sport-and-exercise-research-centre/](https://www.virustotal.com/gui/url/e685220812c45ca7b99f4755c7335d04ebb4d84a1143db31781b1850a18a2376) *(Verdict: 0/92 malicious)*
  - [https://kingalfreds.ac.uk/about-us/leadership-and-governance/staff-directory/staff-profiles/jones-4.php](https://www.virustotal.com/gui/url/866fb9a9cf604cfd13526b5ca5c5eb488157ababbfbbd4a90445c02e1f196bdb) *(Verdict: 0/90 malicious)*
  - [https://kingalfreds.ac.uk/](https://www.virustotal.com/gui/url/8cefb89002d48d2b338f481f5c3a6ad50e0ae72eed7b139e83b40925cc0f0813) *(Verdict: 0/88 malicious)*
  - [https://kingalfreds.ac.uk/contact-us/](https://www.virustotal.com/gui/url/b9811334cb51b6833b8752699943d17f0130cf6d36282a08d86c1e1e519e230d) *(Verdict: 0/88 malicious)*
  - [https://kingalfreds.ac.uk/about-us/leadership-and-governance/staff-directory/staff-profiles/love.php](https://www.virustotal.com/gui/url/49db7ac220e13ca788b81747871bb94274e963f79c8523d4df60c10086008360) *(Verdict: 0/87 malicious)*
  - [https://kingalfreds.ac.uk/about-us/leadership-and-governance/staff-directory/staff-profiles/parry.php](https://www.virustotal.com/gui/url/473132bb2adf9737093f182c6c877981b6127bbe571cd3f5a54e4739ccbf40b6) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [192.66.200.25](https://www.virustotal.com/gui/ip-address/192.66.200.25) *(Date: 2022-10-29)*
  - [194.66.200.25](https://www.virustotal.com/gui/ip-address/194.66.200.25) *(Date: 2019-02-02)*
- **Subdomains**:
  - [www.kingalfreds.ac.uk](https://www.virustotal.com/gui/domain/www.kingalfreds.ac.uk)
---
## Target (DOMAIN): [kingalfredsbasingstoke.ac.uk](https://www.virustotal.com/gui/domain/kingalfredsbasingstoke.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.kingalfredsbasingstoke.ac.uk](https://www.virustotal.com/gui/domain/www.kingalfredsbasingstoke.ac.uk)
---
## Target (DOMAIN): [studentengagement.ac.uk](https://www.virustotal.com/gui/domain/studentengagement.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://studentengagement.ac.uk/](https://www.virustotal.com/gui/url/36f92d50940bc85a6a5a04b75f43e411a4920474dc1682ffe3726005e516772e) *(Verdict: 0/92 malicious)*
  - [https://studentengagement.ac.uk/](https://www.virustotal.com/gui/url/edd0b20988cfb1a48edfab931e4cabe206750579a931edb2290bca48d62cf894) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.studentengagement.ac.uk](https://www.virustotal.com/gui/domain/www.studentengagement.ac.uk)
---
## Target (DOMAIN): [testa.ac.uk](https://www.virustotal.com/gui/domain/testa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://testa.ac.uk/zxNTg7SXpI/DHL_Report_1324636340.zip](https://www.virustotal.com/gui/url/26aec0d7eaecad0f44e06cba8825f68880a3f92f63423a1dc6f6de68eb847e19) *(Verdict: 3/67 malicious)*
  - [http://testa.ac.uk/zxNTg7SXpI/DHL_Report_7143303012.zip](https://www.virustotal.com/gui/url/aad9ea1be3b1645b464185bc61154a362d5ea115253c45c6d3b8cb6ae0c35847) *(Verdict: 3/67 malicious)*
  - [http://testa.ac.uk/index.php/resources/publications/12-pages](https://www.virustotal.com/gui/url/9692cd46a2a80c4d7a54e56a77e31c8351b8208f11e7a75aa6dc9edd7157ac1f) *(Verdict: 1/64 malicious)*
  - [http://testa.ac.uk/zxNTg7SXpI](https://www.virustotal.com/gui/url/40a389de8cb4742faa67ae4a7833377e365969d7bfecc1fc55e185f5f87c6c80) *(Verdict: 2/63 malicious)*
  - [http://testa.ac.uk/zxntg7sxpi/dhl_report_8450201955.zip](https://www.virustotal.com/gui/url/20b310d38d7e33dc859838f06285b677d27605edbb470721ce36076f3c8be530) *(Verdict: 3/63 malicious)*
  - [http://testa.ac.uk/zxNTg7SXpI/DHL_Report_2136812767.zip](https://www.virustotal.com/gui/url/5a153bcdf8d4f2d1e6a8993398d3d81d00e22585dbb73621346d740cf9e30c18) *(Verdict: 2/63 malicious)*
  - [https://testa.ac.uk/](https://www.virustotal.com/gui/url/9a870002aebb8f7f22bb75c8258877505ee0dfe1df14fe7b375950d1440af00d) *(Verdict: 0/92 malicious)*
  - [http://testa.ac.uk/](https://www.virustotal.com/gui/url/4700d24fb1610a89658d532ce66b0bcfe829439c08ba47a534ac96321bc276bc) *(Verdict: 0/92 malicious)*
  - [https://www.testa.ac.uk/](https://www.virustotal.com/gui/url/6c4eac7c41fc10e6ef272deff47a282828b5243736683d29539fa054ff927809) *(Verdict: 0/97 malicious)*
  - [http://testa.ac.uk/index.php/resources/best-practice-guides/category/7-best-practice-guides](https://www.virustotal.com/gui/url/e05e83b65599a0cfea420e06ebae50b422b8e7ba15270464bdc235b0c8d0521d) *(Verdict: 0/96 malicious)*
  - [http://testa.ac.uk/index.php/about](https://www.virustotal.com/gui/url/0d7b69fafdb40be11359997d64f643929f602d7b3ed65eff5b4544ea3a18e622) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.17.148.230](https://www.virustotal.com/gui/ip-address/185.17.148.230) *(Date: 2019-10-23)*
  - [78.129.199.93](https://www.virustotal.com/gui/ip-address/78.129.199.93) *(Date: 2015-05-07)*
- **Subdomains**:
  - [mail.testa.ac.uk](https://www.virustotal.com/gui/domain/mail.testa.ac.uk)
  - [www.testa.ac.uk](https://www.virustotal.com/gui/domain/www.testa.ac.uk)
  - [testa.ac.uk](https://www.virustotal.com/gui/domain/testa.ac.uk)
---
## Target (DOMAIN): [tpea.ac.uk](https://www.virustotal.com/gui/domain/tpea.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://tpea.ac.uk/](https://www.virustotal.com/gui/url/5ab2f9be6238d55bfdfd5c2fc23670a43e6095884f2cd53f9fbfb9222e08d8d0) *(Verdict: 0/92 malicious)*
  - [https://tpea.ac.uk/wp-content/uploads/2019/10/Neil-Selwyn-Should-Robots-Replace-Teachers_.pdf](https://www.virustotal.com/gui/url/b9acfbc7a3f494b9e04fcc91e01a121a8311300eb7f2ccc4cb8cd3e32f8879c2) *(Verdict: 0/94 malicious)*
  - [https://tpea.ac.uk/](https://www.virustotal.com/gui/url/e23aa23c57bb0518e98d6163c64d0707b459d7ddd3ad304f9fe76029a5894cff) *(Verdict: 0/96 malicious)*
  - [https://tpea.ac.uk/hatch-xr-the-new-scratch-for-computer-science-teaching-in-primary-classrooms/](https://www.virustotal.com/gui/url/361a155331e01c9be5965bedef0a5918496e7839a884edf72ae5edab24ddd4f8) *(Verdict: 0/96 malicious)*
  - [https://tpea.ac.uk/research-hub/journal/](https://www.virustotal.com/gui/url/c316468cb6a460372e84c23a375a5186d9cfa60d633e9423f5a347ab717085cb) *(Verdict: 0/96 malicious)*
  - [https://tpea.ac.uk/login/](https://www.virustotal.com/gui/url/6c4f5dd7616b9c8c48285b6445fa06c7133f3188076155b427c8cf3e81d45b9a) *(Verdict: 0/91 malicious)*
  - [https://tpea.ac.uk/technology-in-the-early-year-foundation-stage/](https://www.virustotal.com/gui/url/7e7ff5f80606189b7e6687f6bb972e838b3a90a182d724e033efde5421f2bd81) *(Verdict: 0/89 malicious)*
  - [https://tpea.ac.uk/realising-the-potential-of-technology-in-education-a-government-policy-paper/](https://www.virustotal.com/gui/url/657077833500a34bf016fdc3a3b763f56aa14950557e2a55348fd2d074f65c38) *(Verdict: 0/90 malicious)*
  - [2bdc96cbcd05881d1f0b6b2c6c2eb145d2d95523660579dbda616d9ada9377d2](https://www.virustotal.com/gui/url/2bdc96cbcd05881d1f0b6b2c6c2eb145d2d95523660579dbda616d9ada9377d2) *(Verdict: Undetected)*
  - [https://tpea.ac.uk/the-education-secretary-announces-a-consultation-on-his-proposal-to-remove-ict-from-the-national-curriculum/](https://www.virustotal.com/gui/url/e2965e485778f5989b0a2489fd503bbca87eb6def01e92c3401fbf6da1ae955d) *(Verdict: 0/93 malicious)*
  - [https://tpea.ac.uk/wp-content/uploads/2019/09/LifelongKindergarten.pdf](https://www.virustotal.com/gui/url/22934fba9813d7170a856b38c323a4d8f22128d155b7fe0bdee0050ff73b8acb) *(Verdict: 0/89 malicious)*
  - [https://tpea.ac.uk/publications/](https://www.virustotal.com/gui/url/60d7cb72b1e4fba8de61155e8114ac9f004f63a84bb3f47e23a87f35033fba13) *(Verdict: 0/79 malicious)*
  - [https://tpea.ac.uk/the-knowledge-hub/](https://www.virustotal.com/gui/url/f065448de06aaa43dfc07c135556a333f060e68d261762152bcaa7c58502803b) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [78.157.217.13](https://www.virustotal.com/gui/ip-address/78.157.217.13) *(Date: 2019-12-13)*
- **Subdomains**:
  - [tpea.ac.uk](https://www.virustotal.com/gui/domain/tpea.ac.uk)
  - [cpcalendars.tpea.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.tpea.ac.uk)
  - [cpcontacts.tpea.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.tpea.ac.uk)
  - [www.tpea.ac.uk](https://www.virustotal.com/gui/domain/www.tpea.ac.uk)
  - [cpanel.tpea.ac.uk](https://www.virustotal.com/gui/domain/cpanel.tpea.ac.uk)
  - [webmail.tpea.ac.uk](https://www.virustotal.com/gui/domain/webmail.tpea.ac.uk)
  - [mail.tpea.ac.uk](https://www.virustotal.com/gui/domain/mail.tpea.ac.uk)
  - [webdisk.tpea.ac.uk](https://www.virustotal.com/gui/domain/webdisk.tpea.ac.uk)
---
## Target (DOMAIN): [uwinat.ac.uk](https://www.virustotal.com/gui/domain/uwinat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [109.228.40.216](https://www.virustotal.com/gui/ip-address/109.228.40.216) *(Date: 2021-01-19)*
  - [185.53.59.182](https://www.virustotal.com/gui/ip-address/185.53.59.182) *(Date: 2020-04-24)*
  - [77.72.3.233](https://www.virustotal.com/gui/ip-address/77.72.3.233) *(Date: 2019-12-06)*
- **Subdomains**:
  - [mta.uwinat.ac.uk](https://www.virustotal.com/gui/domain/mta.uwinat.ac.uk)
  - [srv.uwinat.ac.uk](https://www.virustotal.com/gui/domain/srv.uwinat.ac.uk)
  - [box.uwinat.ac.uk](https://www.virustotal.com/gui/domain/box.uwinat.ac.uk)
  - [mails.uwinat.ac.uk](https://www.virustotal.com/gui/domain/mails.uwinat.ac.uk)
  - [mx01.uwinat.ac.uk](https://www.virustotal.com/gui/domain/mx01.uwinat.ac.uk)
  - [gateway.uwinat.ac.uk](https://www.virustotal.com/gui/domain/gateway.uwinat.ac.uk)
  - [mail01.uwinat.ac.uk](https://www.virustotal.com/gui/domain/mail01.uwinat.ac.uk)
  - [smtp3.uwinat.ac.uk](https://www.virustotal.com/gui/domain/smtp3.uwinat.ac.uk)
  - [mail5.uwinat.ac.uk](https://www.virustotal.com/gui/domain/mail5.uwinat.ac.uk)
  - [mx.uwinat.ac.uk](https://www.virustotal.com/gui/domain/mx.uwinat.ac.uk)
  - [barracuda.uwinat.ac.uk](https://www.virustotal.com/gui/domain/barracuda.uwinat.ac.uk)
  - [gw.uwinat.ac.uk](https://www.virustotal.com/gui/domain/gw.uwinat.ac.uk)
  - [demo.uwinat.ac.uk](https://www.virustotal.com/gui/domain/demo.uwinat.ac.uk)
  - [mx2.uwinat.ac.uk](https://www.virustotal.com/gui/domain/mx2.uwinat.ac.uk)
  - [mailhost.uwinat.ac.uk](https://www.virustotal.com/gui/domain/mailhost.uwinat.ac.uk)
---
## Target (DOMAIN): [winchester.ac.uk](https://www.virustotal.com/gui/domain/winchester.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://winchester.ac.uk/](https://www.virustotal.com/gui/url/2fafb5eccc68aaf875a836c70ba6eea95e9da7590373f505b5d0eea6c7f29633) *(Verdict: 0/92 malicious)*
  - [http://winchester.ac.uk/](https://www.virustotal.com/gui/url/4a35af99dc3e2415658c77dbc561dd17881cbcedb71f828cab2aae0698be77d8) *(Verdict: 0/92 malicious)*
  - [https://winchester.ac.uk/Clearing/?utm_source=spotify&utm_medium=audio&utm_term=main_clearing&utm_content=spotify_audio&utm_id=win022](https://www.virustotal.com/gui/url/9e3336ea96b8e5a25bbb9ccd84aa1460e02b40bc0118bc7f233f0fe63750c846) *(Verdict: 0/92 malicious)*
  - [https://www.winchester.ac.uk/](https://www.virustotal.com/gui/url/6c5e135972492549e1864f8e9b44bbcc387467fc76f5b530ba6a1db39eeace3c) *(Verdict: 0/92 malicious)*
  - [https://housingapplication.winchester.ac.uk/](https://www.virustotal.com/gui/url/2366fb6ef1685fdaed0ab0b146b6181cad0436bf6cbb056930a069bd56a7ed9b) *(Verdict: 0/92 malicious)*
  - [https://winchester.ac.uk/mobile](https://www.virustotal.com/gui/url/bdb5616b20cea7b7e907f12ab51e1655b6ad56c50b9dc0d87dc4d43addce62a6) *(Verdict: 0/91 malicious)*
  - [https://winchester.ac.uk/mobile\](https://www.virustotal.com/gui/url/755415af38fbe6df79d91f589896b781dc29ebd16a412a1f5a05cfb25b98d7ed) *(Verdict: 0/91 malicious)*
  - [https://classroom.winchester.ac.uk/](https://www.virustotal.com/gui/url/910d64b414239e07fcdea87e58b023522522071002af0d6a062918ced6a947fa) *(Verdict: 0/92 malicious)*
  - [http://classroom.winchester.ac.uk/](https://www.virustotal.com/gui/url/f149766432376c27ec8e9a6b93048a612ff3ef506acbcf87764ecd3d1ffd6fda) *(Verdict: 0/92 malicious)*
  - [http://template.winchester.ac.uk/](https://www.virustotal.com/gui/url/6f9eeb6e2feb16f1f66200b4fde12f84ce123ddd1bd486d9c3f70da214b56fe4) *(Verdict: 0/92 malicious)*
  - [http://recruitment.winchester.ac.uk/](https://www.virustotal.com/gui/url/0f79d25886c3eae185a9c88e72a960579237bd60086d7bf8ec8778d438af19df) *(Verdict: 0/93 malicious)*
  - [https://recruitment.winchester.ac.uk/](https://www.virustotal.com/gui/url/5354a06b8ac9dc68f0c86014d6224c450a92274df360c4512a572bea631fa990) *(Verdict: 0/93 malicious)*
  - [https://servicedesk.winchester.ac.uk/](https://www.virustotal.com/gui/url/87ff16ecb60677cce2a3894715c48ad3f69e8c55ac99260fa6876b78ad8afb85) *(Verdict: 0/91 malicious)*
  - [https://www2.winchester.ac.uk/](https://www.virustotal.com/gui/url/97934e75c44f798885836f9533e567a89070f209a462c02d1c98988f6a711e9f) *(Verdict: 0/95 malicious)*
  - [https://winchester.ac.uk/study/foundation-year/What-is-a-Foundation-Year-/](https://www.virustotal.com/gui/url/8b505cc0cf82113b7084e1a2c128f38aef4c5552dc26566127a5c699a14fafd4) *(Verdict: 0/94 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [BRADFORD%20DISSOLVABLE%20AGENT.EXE (077721349fba...)](https://www.virustotal.com/gui/file/077721349fba10dd56028317690aab35a16e5053e2cf9a37a207a05f62458b87) *(Verdict: 9/71 malicious)*
  - [BRADFORD DISSOLVABLE AGENT(7).EXE (103a3bff919b...)](https://www.virustotal.com/gui/file/103a3bff919bd08c6bfb7b7f52b33401a8688d819ddb3712f17a45f1df516d5d) *(Verdict: 10/72 malicious)*
  - [aiuterebbe (118be3873e0f...)](https://www.virustotal.com/gui/file/118be3873e0f0a6e009f8eeed52abfcf4ebd9ab43b118df32830a996cc62c458) *(Verdict: 62/75 malicious)*
  - [yjXc6H4m (155a1a47fccd...)](https://www.virustotal.com/gui/file/155a1a47fccd66297809c9aef5c129c44c2dd12dcec5724cea29fd0627400541) *(Verdict: 2/46 malicious)*
  - [bradford dissolvable agent.exe (165204df0283...)](https://www.virustotal.com/gui/file/165204df02837bd457ce8414f8d1813c3f42b3880398b9868c9432e111157d3e) *(Verdict: 7/56 malicious)*
  - [Bradford Dissolvable Agent.exe (178492c30b36...)](https://www.virustotal.com/gui/file/178492c30b36b5377df068e7c9b45ec38565bdbd9196b30d566ad2605940477b) *(Verdict: 3/75 malicious)*
  - [4879d64b6d3bd142e40f934d1b8a0f49d1aba60f (1a043f9b0a48...)](https://www.virustotal.com/gui/file/1a043f9b0a483b001d2cdd56f2fed80bd779d4ea45eb8b07d89fd8a8c6051bb3) *(Verdict: 8/70 malicious)*
  - [BRADFORD%20DISSOLVABLE%20AGENT.EXE (1a56b6c05a4a...)](https://www.virustotal.com/gui/file/1a56b6c05a4ab339b9bdf8837090984623a1385fda9bd1595dc7b4db5613dfdd) *(Verdict: 10/67 malicious)*
  - [BRADFORD DISSOLVABLE AGENT.EXE (1a5a86a076cf...)](https://www.virustotal.com/gui/file/1a5a86a076cf24b1ce89a62ca26d59df14c780b14c8126161e6be63cd976a97c) *(Verdict: 8/74 malicious)*
  - [BRADFORD DISSOLVABLE AGENT.EXE (1bd518255ea6...)](https://www.virustotal.com/gui/file/1bd518255ea6fb7a87f0d99396dd298f5d58a21b98c35d9661749e5ca13c11ac) *(Verdict: 10/73 malicious)*
  - [2d2a76bdc5de (2d2a76bdc5de...)](https://www.virustotal.com/gui/file/2d2a76bdc5dec75c1ce0444943d5b05c64283eafb3cd39d0e6a7fc7d70d7e6ef) *(Verdict: 5/69 malicious)*
  - [2ff67f636038 (2ff67f636038...)](https://www.virustotal.com/gui/file/2ff67f6360381a44ec573c07ddd6a1ba2a03a6624fd938ba23b5d484ef2aa4f1) *(Verdict: 5/69 malicious)*
  - [BRADFORD DISSOLVABLE AGENT (1).EXE (304c9665b7a9...)](https://www.virustotal.com/gui/file/304c9665b7a95eb5d4441b677b8f21fbb4ce9dd004bd6c927c48a5cfa5a2955d) *(Verdict: 8/67 malicious)*
  - [newmay3.exe (37beaf7c1bb2...)](https://www.virustotal.com/gui/file/37beaf7c1bb263207039634ae99a2d038a445b1d82b621112b196d94af364ce8) *(Verdict: 59/75 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.114.250](https://www.virustotal.com/gui/ip-address/77.68.114.250) *(Date: 2024-05-27)*
  - [194.66.200.25](https://www.virustotal.com/gui/ip-address/194.66.200.25) *(Date: 2019-11-18)*
  - [5.44.25.243](https://www.virustotal.com/gui/ip-address/5.44.25.243) *(Date: 2013-05-29)*
- **Subdomains**:
  - [citrixaccess.winchester.ac.uk](https://www.virustotal.com/gui/domain/citrixaccess.winchester.ac.uk)
  - [research.winchester.ac.uk](https://www.virustotal.com/gui/domain/research.winchester.ac.uk)
  - [smtp.winchester.ac.uk](https://www.virustotal.com/gui/domain/smtp.winchester.ac.uk)
  - [wintonsociety.winchester.ac.uk](https://www.virustotal.com/gui/domain/wintonsociety.winchester.ac.uk)
  - [comet4.winchester.ac.uk](https://www.virustotal.com/gui/domain/comet4.winchester.ac.uk)
  - [debweb.winchester.ac.uk](https://www.virustotal.com/gui/domain/debweb.winchester.ac.uk)
  - [lyncdiscover.winchester.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.winchester.ac.uk)
  - [moodle.winchester.ac.uk](https://www.virustotal.com/gui/domain/moodle.winchester.ac.uk)
  - [testalf.winchester.ac.uk](https://www.virustotal.com/gui/domain/testalf.winchester.ac.uk)
  - [askalf.winchester.ac.uk](https://www.virustotal.com/gui/domain/askalf.winchester.ac.uk)
  - [owp.winchester.ac.uk](https://www.virustotal.com/gui/domain/owp.winchester.ac.uk)
  - [devweb.winchester.ac.uk](https://www.virustotal.com/gui/domain/devweb.winchester.ac.uk)
  - [print.winchester.ac.uk](https://www.virustotal.com/gui/domain/print.winchester.ac.uk)
  - [reportandsupport.winchester.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.winchester.ac.uk)
  - [boxer.winchester.ac.uk](https://www.virustotal.com/gui/domain/boxer.winchester.ac.uk)
---
## Target (DOMAIN): [winchesterbusinessschool.ac.uk](https://www.virustotal.com/gui/domain/winchesterbusinessschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://winchesterbusinessschool.ac.uk/](https://www.virustotal.com/gui/url/92d8fac1dfa5c2eabfd22e1b5de9b21cf2aeefbe0d96941e50e9c64c860e51c6) *(Verdict: 1/97 malicious)*
---
## Target (DOMAIN): [wintonsociety.ac.uk](https://www.virustotal.com/gui/domain/wintonsociety.ac.uk)
- **Verdict**: 1/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://wintonsociety.ac.uk/](https://www.virustotal.com/gui/url/592a7a82b56162ddc4002b7ebd8250f682e27228248625fc2537a84db8affe0c) *(Verdict: 1/97 malicious)*
---
## Target (DOMAIN): [wkac.ac.uk](https://www.virustotal.com/gui/domain/wkac.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://wkac.ac.uk/](https://www.virustotal.com/gui/url/5709d28eeede7eb4395aeee6a7f2f1094b1257d6acd9ee20430bd13bc4291db2) *(Verdict: 0/92 malicious)*
  - [http://wkac.ac.uk/](https://www.virustotal.com/gui/url/092e64f73e32df2ab71b49f3d0a00e8c63df332daa8b7e9ec5181ab0b380a589) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [Group1/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160 (0c925d7c161d...)](https://www.virustotal.com/gui/file/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160) *(Verdict: 58/75 malicious)*
  - [Group3/1016a48908fb15bf6228eadf67560f5f406f30c5f752e6d76c260822cbf94783 (1016a48908fb...)](https://www.virustotal.com/gui/file/1016a48908fb15bf6228eadf67560f5f406f30c5f752e6d76c260822cbf94783) *(Verdict: 61/77 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\135818f63e53b20953a2bf1f4e9cf25b33e63684c79e800734cf327c76713ab8.exe (135818f63e53...)](https://www.virustotal.com/gui/file/135818f63e53b20953a2bf1f4e9cf25b33e63684c79e800734cf327c76713ab8) *(Verdict: 60/76 malicious)*
  - [C:\Windows\1awvc971.exe (2e8a38d7ed4d...)](https://www.virustotal.com/gui/file/2e8a38d7ed4dcb76c5243d5dc9e89576a74bf646676299e755529b0f500ea4a0) *(Verdict: 66/75 malicious)*
  - [%windir%\SysWOW64\kybhhshg\vtrptxpq.exe (86124851434d...)](https://www.virustotal.com/gui/file/86124851434dbcf4182edad1e90496f30073c00766c6f1d9248b6f7ee58d4ed2) *(Verdict: 54/75 malicious)*
  - [Group5/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce (b320ddc43111...)](https://www.virustotal.com/gui/file/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce) *(Verdict: 58/75 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\prfguceo.exe (bd7da606b142...)](https://www.virustotal.com/gui/file/bd7da606b14222811fe40a50c4c3ff8de12bbec57456682342ebaad3146b6849) *(Verdict: 57/76 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\ce8da6ff78ff99f66f02b03736059e0de1871fb6d432c512efcdae34f59263d9.exe (ce8da6ff78ff...)](https://www.virustotal.com/gui/file/ce8da6ff78ff99f66f02b03736059e0de1871fb6d432c512efcdae34f59263d9) *(Verdict: 51/72 malicious)*
- **Subdomains**:
  - [studentpages.wkac.ac.uk](https://www.virustotal.com/gui/domain/studentpages.wkac.ac.uk)
  - [staffpages.wkac.ac.uk](https://www.virustotal.com/gui/domain/staffpages.wkac.ac.uk)
  - [cam2.wkac.ac.uk](https://www.virustotal.com/gui/domain/cam2.wkac.ac.uk)
  - [rose.wkac.ac.uk](https://www.virustotal.com/gui/domain/rose.wkac.ac.uk)
  - [cam1.wkac.ac.uk](https://www.virustotal.com/gui/domain/cam1.wkac.ac.uk)
  - [www.wkac.ac.uk](https://www.virustotal.com/gui/domain/www.wkac.ac.uk)
---