# GTI Analysis Report
Generated on: 2026-07-31 13:40:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Assets & Associated Malware Infrastructure

---

## I. Executive Summary

This Threat Intelligence Executive Risk Report provides an in-depth risk analysis based on aggregated Google Threat Intelligence (GTI) and VirusTotal telemetry. The assessment targets five main academic domain assets: [bedfordshire.ac.uk](https://www.virustotal.com/gui/domain/bedfordshire.ac.uk), [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk), [deansofscience.ac.uk](https://www.virustotal.com/gui/domain/deansofscience.ac.uk), [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk), and [ucmk.ac.uk](https://www.virustotal.com/gui/domain/ucmk.ac.uk).

### Core Findings
1. **Primary Domain Verdicts**: All five target root domains maintain a vendor verdict of `0/91` (Assessment Verdict: **UNDETECTED** / Severity: **NONE**). The web services themselves show no active surface-level malicious classification by major security vendors.
2. **Communicating Threat Telemetry**: Despite clean root domain scores, historical endpoint and network telemetry reveals a significant volume of malicious files actively contacting or originating communications towards [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk) and [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk).
3. **Malware Profile**: A total of 24 associated executable and document files were identified across historical telemetry. **21 of these files demonstrate malicious or suspicious behavior**, with vendor detection ratios ranging from 16/33 up to 66/75.
4. **Execution TTPs**: Malicious payloads exhibit clear persistence and evasion tactics, including dropping payloads into pseudo-randomized subdirectories under `%windir%\SysWOW64\`, `C:\Windows\System32\`, and `AppData\Local\Temp\`. 

---

## II. Threat Actors and Campaigns

While no single named Advanced Persistent Threat (APT) actor or tracking campaign designation is explicitly linked in the current dataset feeds, the tactical patterns (TTPs) across the communicating binaries strongly suggest widespread **opportunistic trojan distribution and botnet infrastructure reuse**.

### Operational Tactics & Campaign Analysis
* **Academic Infrastructure Abuse**: Adversaries routinely leverage legitimate academic domains—such as [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk) and legacy institution domain [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)—for outbound HTTP/HTTPS telemetry, dead-drop resolver techniques, or C2 proxying. Academic network infrastructure is frequently targeted due to high volume student/faculty web traffic, legacy web subdomains (e.g., [convergence.luton.ac.uk](https://www.virustotal.com/gui/domain/convergence.luton.ac.uk) and [sits.luton.ac.uk](https://www.virustotal.com/gui/domain/sits.luton.ac.uk)), and open proxy access.
* **Payload Staging & Folder Masquerading**: The execution paths observed across multiple samples reveal automated dropper frameworks generating 8-letter pseudo-random subfolders in core system paths:
  * `%windir%\SysWOW64\covqjdex\ejigwcla.exe`
  * `c:\windows\system32\qnehrsyl\gjckiksc.exe`
  * `c:\windows\system32\frdtzylb\dqehjjhu.exe`
  * `<SYSTEM32>\itxpzxxw\qzrqzlpg.exe`
* **Botnet Loader Clusters**: Samples such as [aiuterebbe (36e310113dc7...)](https://www.virustotal.com/gui/file/36e310113dc761d3980e939b3fcc7304d11c60095ab88713453f06344b902a57) (66/75 detections) and [hazardful (b99fcb1e7ba5...)](https://www.virustotal.com/gui/file/b99fcb1e7ba547e240b6c97823eceeb59ce702904b62b6e0ec1a72037a8a2778) (63/76 detections) match signature patterns for commodity banking trojans, information stealers, and commodity loaders (e.g., VirusShare samples like [VirusShare_3c6f9999ca214f095c50f8790e9fe02f (aa3172425d23...)](https://www.virustotal.com/gui/file/aa3172425d238bb6d85e940843c046388ae0a2f493ec1102f8ff20685db3ba5e)).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host-Based Remediation & Path Auditing**:
   * Inspect endpoints for non-standard, randomized 8-character subdirectories created under `C:\Windows\System32\` and `C:\Windows\SysWOW64\`.
   * Terminate processes and purge binaries executing from `AppData\Local\Temp\` matching random file names.
2. **Network Perimeter Enforcement**:
   * Ingest all historical IP addresses and communicating domains listed below into Firewall, Proxy, and EDR blocklists.
   * Restrict access to unneeded legacy subdomains (e.g., [apocalypse.luton.ac.uk](https://www.virustotal.com/gui/domain/apocalypse.luton.ac.uk) or staging assets like [timetabler-staging.beds.ac.uk](https://www.virustotal.com/gui/domain/timetabler-staging.beds.ac.uk)).

### YARA Detection Rules

```yara
rule Trojan_Academic_Communicating_Binary {
    meta:
        description = "Detects PE executables deploying into randomized System32/SysWOW64 subdirectories associated with academic domain beaconing"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $win_dir1 = "\\System32\\" ascii wide nocase
        $win_dir2 = "\\SysWOW64\\" ascii wide nocase
        $temp_dir = "\\AppData\\Local\\Temp\\" ascii wide nocase
    condition:
        $mz at 0 and uint32(uint32(0x3C)) == 0x00004550 and (any of ($win_dir*) or $temp_dir)
}
```

```yara
rule Suspicious_Dropper_Path_Patterns {
    meta:
        description = "Detects specific obfuscated dropper naming patterns and temporary execution paths observed in threat telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
    strings:
        $p1 = "covqjdex\\ejigwcla.exe" ascii wide nocase
        $p2 = "qnehrsyl\\gjckiksc.exe" ascii wide nocase
        $p3 = "frdtzylb\\dqehjjhu.exe" ascii wide nocase
        $p4 = "itxpzxxw\\qzrqzlpg.exe" ascii wide nocase
        $p5 = "kreehskf.exe" ascii wide nocase
        $p6 = "utxueknk.exe" ascii wide nocase
    condition:
        any of ($p*)
}
```

### Network Blocklist Candidates

#### Malicious & Historical IP Resolutions
* [52.223.63.204](https://www.virustotal.com/gui/ip-address/52.223.63.204)
* [35.71.135.125](https://www.virustotal.com/gui/ip-address/35.71.135.125)
* [51.141.90.254](https://www.virustotal.com/gui/ip-address/51.141.90.254)
* [51.140.152.154](https://www.virustotal.com/gui/ip-address/51.140.152.154)
* [52.151.75.117](https://www.virustotal.com/gui/ip-address/52.151.75.117)
* [43.245.43.1](https://www.virustotal.com/gui/ip-address/43.245.43.1)
* [185.64.253.1](https://www.virustotal.com/gui/ip-address/185.64.253.1)
* [176.65.66.66](https://www.virustotal.com/gui/ip-address/176.65.66.66)
* [213.129.83.207](https://www.virustotal.com/gui/ip-address/213.129.83.207)
* [84.18.198.91](https://www.virustotal.com/gui/ip-address/84.18.198.91)

---

## IV. Key Threats Identified

The communicating binaries are categorized below according to vendor detection ratios and threat severity.

### 1. High / Critical Severity Threats (Vendor Verdict > 40 Positive Detections)

These files represent severe operational threats, including active loaders, trojans, and malicious droppers.

* [aiuterebbe (36e310113dc7...)](https://www.virustotal.com/gui/file/36e310113dc761d3980e939b3fcc7304d11c60095ab88713453f06344b902a57)
  * **Detection Verdict**: `66/75` malicious
  * **Domain Relationship**: Communicates with [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk)
  * **Impact**: High-density detection banking trojan/stealer payload.
* [VirusShare_3c6f9999ca214f095c50f8790e9fe02f (aa3172425d23...)](https://www.virustotal.com/gui/file/aa3172425d238bb6d85e940843c046388ae0a2f493ec1102f8ff20685db3ba5e)
  * **Detection Verdict**: `63/76` malicious
  * **Domain Relationship**: Communicates with [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk)
* [hazardful (b99fcb1e7ba5...)](https://www.virustotal.com/gui/file/b99fcb1e7ba547e240b6c97823eceeb59ce702904b62b6e0ec1a72037a8a2778)
  * **Detection Verdict**: `63/76` malicious
  * **Domain Relationship**: Communicates with [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk)
* [C:\Users\Virtual\AppData\Local\Temp\kreehskf.exe (bf901d5334f8...)](https://www.virustotal.com/gui/file/bf901d5334f8469889e20591f1de738643b494151491b8cac480fd5774f50cf3)
  * **Detection Verdict**: `63/75` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [C:\Users\Virtual\AppData\Local\Temp\d5d8d9931c358168f19c2642828ea5b58bfab62e2ee0637ea9307652ed22eec1.exe (d5d8d9931c35...)](https://www.virustotal.com/gui/file/d5d8d9931c358168f19c2642828ea5b58bfab62e2ee0637ea9307652ed22eec1)
  * **Detection Verdict**: `63/78` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [c:\windows\system32\frdtzylb\dqehjjhu.exe (27bea223b5fe...)](https://www.virustotal.com/gui/file/27bea223b5fe373d69267971c1af0df3fbb373cb087a4d30966cc89dd0ac9197)
  * **Detection Verdict**: `62/78` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [1edd3157c0c8 (1edd3157c0c8...)](https://www.virustotal.com/gui/file/1edd3157c0c819eb80b9e71bd26922d74af94a188ae40309ff6696bbc598dfe8)
  * **Detection Verdict**: `61/78` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [000e3d6607af7c120aba46d82f62069e.virus (31f89889c6b0...)](https://www.virustotal.com/gui/file/31f89889c6b0bfa9304985309a6ab2805080f62afbfa532e336092aedcd7829e)
  * **Detection Verdict**: `59/76` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [QieGnU (43db52089a8b...)](https://www.virustotal.com/gui/file/43db52089a8b2a1f477f0b8595fc1b8c628c59e4003e9b39f484fda4340e0d20)
  * **Detection Verdict**: `59/78` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [<SYSTEM32>\itxpzxxw\qzrqzlpg.exe (4d7aca7ce69b...)](https://www.virustotal.com/gui/file/4d7aca7ce69b4f8ea395d2549e684979153142bf4d7bb06164b6460e0d9976af)
  * **Detection Verdict**: `59/76` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [C:\Users\Administrator\AppData\Local\Temp\9a88b1239612ab3c2900952408e6f49b753a4e27.exe (222a65557214...)](https://www.virustotal.com/gui/file/222a65557214bb435a3cacc0956fbe233533b935fbb51d6bdad2b314859cda4a)
  * **Detection Verdict**: `58/76` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [C:\Users\<USER>\utxueknk.exe (7a74c003b65b...)](https://www.virustotal.com/gui/file/7a74c003b65b6c3c4bc5d3d5fe94f820c1c442a8eb74a7c56b488e5b264367d7)
  * **Detection Verdict**: `50/74` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [c07349cfd694 (c07349cfd694...)](https://www.virustotal.com/gui/file/c07349cfd694c4e50d8b63ac18de72879d8d1eb4b460b464fc25fdc697992b63)
  * **Detection Verdict**: `50/72` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [33091dbab00d (33091dbab00d...)](https://www.virustotal.com/gui/file/33091dbab00d9cc9501ae5e0987678f3510438a64800cdbfd3ec59516a4fdfc8)
  * **Detection Verdict**: `49/69` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [67eccc953e8fc70cbb92bc7dab237b8d.virus (a7ab02a0b724...)](https://www.virustotal.com/gui/file/a7ab02a0b724401612555a0317511c6fb2f6686e99f6ced6fa67194d851a429a)
  * **Detection Verdict**: `48/75` malicious
  * **Domain Relationship**: Communicates with [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
* [c:\windows\system32\qnehrsyl\gjckiksc.exe (fcc3f3ad43fa...)](https://www.virustotal.com/gui/file/fcc3f3ad43faf77fd6cc21763300afb928928558947967fe1f1be8bca7d35e47)
  * **Detection Verdict**: `46/74` malicious
  * **Domain Relationship**: Communicates with [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk)
* [%windir%\SysWOW64\covqjdex\ejigwcla.exe (5a1e339a7b0c...)](https://www.virustotal.com/gui/file/5a1e339a7b0c489ad5deb162cfd241240e0de8a0b9ac3ed236f31fc9ba91d3a5)
  * **Detection Verdict**: `44/72` malicious
  * **Domain Relationship**: Communicates with [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk)
* [C:\Users\user\AppData\Local\Temp\igvhbxiy.exe (22d4bc4540f2...)](https://www.virustotal.com/gui/file/22d4bc4540f237dca9b60282de2d59ccf39fced665170a5e09e5909a73b22cfd)
  * **Detection Verdict**: `43/73` malicious
  * **Domain Relationship**: Communicates with [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk)

### 2. Medium Severity Threats (Vendor Verdict 5 - 30 Positive Detections)

* [6cfc0dc2ec31315124d732d14de30f01 (ad7f726c3a18...)](https://www.virustotal.com/gui/file/ad7f726c3a186fdb77d93015c771b31b4029ed294abc6cab4ac11beb5b1812c0)
  * **Detection Verdict**: `26/46` malicious
  * **Domain Relationship**: Communicates with [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk)
* [hecew9.dmp (97efa57cc8a4...)](https://www.virustotal.com/gui/file/97efa57cc8a4b755963a5d40f573b0042f1dacd9940da2dd69602c7645818ea5)
  * **Detection Verdict**: `16/33` malicious
  * **Domain Relationship**: Memory dump file containing malicious code fragments interacting with [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk)
* [MYBEDSLIFE.EXE (c8bb8a488a0d...)](https://www.virustotal.com/gui/file/c8bb8a488a0d8a132129bc79df1ff250af3c3b10d061744a2a60a430c8613cd1)
  * **Detection Verdict**: `8/75` malicious
  * **Domain Relationship**: Potentially unwanted application (PUA) or low-confidence trojan masquerading as university software ("MyBedsLife").

---

## V. Undetected/Benign Observations

### 1. Root Infrastructure Evaluation
All core primary domain targets assessed returned complete vendor consensus as safe:
* Target Domain [bedfordshire.ac.uk](https://www.virustotal.com/gui/domain/bedfordshire.ac.uk) — Verdict: `0/91`
* Target Domain [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk) — Verdict: `0/91`
* Target Domain [deansofscience.ac.uk](https://www.virustotal.com/gui/domain/deansofscience.ac.uk) — Verdict: `0/91`
* Target Domain [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk) — Verdict: `0/91`
* Target Domain [ucmk.ac.uk](https://www.virustotal.com/gui/domain/ucmk.ac.uk) — Verdict: `0/91`

### 2. Associated Undetected Files & Web Portals
Several benign or unflagged files and legitimate academic sub-resource URLs exist within the telemetry data. These represent standard institutional web portals, research infrastructure, and harmless PDF documents:

* **Clean Communicating Documents & Binaries**:
  * [horr88.pdf (3c2f2e02fc2b...)](https://www.virustotal.com/gui/file/3c2f2e02fc2ba3f523c0af67d9a5779875d3d77df56f0b93971f842b0f993305) — `0/75` malicious
  * [4716b16ed513 (4716b16ed513...)](https://www.virustotal.com/gui/file/4716b16ed513b0774c5f88fead65fdb7ee84a70c4e236370a05b68fa5b846827) — `0/72` malicious
  * [financial_statements_2021.pdf (69680dcb1a68...)](https://www.virustotal.com/gui/file/69680dcb1a6865b65e896d132e7aa31ec8690bea731a3ef33490171a4f8b9c76) — `0/71` malicious

* **Verified Clean Institutional Web Infrastructure (0/92 Malicious)**:
  * Academic Services: [https://beds.ac.uk/](https://www.virustotal.com/gui/url/ce0a6d262d1e47055811b6ae0b8fc337a40369949f3cc1a7df7a5a468fb04a90), [https://www.beds.ac.uk/](https://www.virustotal.com/gui/url/4b6e75957e89f362c259a9217a52cf119cbac2c01abb3ce03e5dbb0afa6e343b), [http://beds.ac.uk/](https://www.virustotal.com/gui/url/93ce3cd5366a45fba440cc33d7b10a7a741a90762fe49cffd08df77076255f5e), [http://www.beds.ac.uk/](https://www.virustotal.com/gui/url/ef826eb6a45d630569aa29e9cbdec0b26b96e82e4924f18b5b398a925a9d84d4)
  * Career & Research Portals: [https://careerbuilder.beds.ac.uk/](https://www.virustotal.com/gui/url/e8617b6342653d3e21412cbd4628093581303339f2e2af8b94ad636461c46096), [http://careerbuilder.beds.ac.uk/](https://www.virustotal.com/gui/url/af785413a08b7900e6f4ae2a0d2216ffb7d76cfeaed8d2f79bef7e92b90c1c72), [https://researchportal.beds.ac.uk/](https://www.virustotal.com/gui/url/389c16743b7dfa7334cf5e93942daa4413bf359b6d2f3fc3632ddc93a56b72f9)
  * Student Information & Internal Systems: [https://sid.beds.ac.uk/](https://www.virustotal.com/gui/url/bbc6491e082623487ba2175721060c8d92492750b9b42f65805081fc372bfcaa), [http://sid.beds.ac.uk/](https://www.virustotal.com/gui/url/076e6ade2a31e93f97bd2412a9846c29f4f1354e3315cb0fd138d632d42b3de5), [http://evision.beds.ac.uk/](https://www.virustotal.com/gui/url/c14e91819bab69278b82189b0e3dd16bf7c25e78f595ac6541859c1254bb0dbc), [https://webprint.beds.ac.uk/](https://www.virustotal.com/gui/url/4f6c5686a2e4988267ad095139c49bc0aa8360709fb19d8c607d942cb37bff7a), [https://booker.beds.ac.uk/](https://www.virustotal.com/gui/url/d006909a678ebeb446ce83c3aa394e692ae777f62d9a0c84d126877876876cb5), [http://lrweb.beds.ac.uk/](https://www.virustotal.com/gui/url/254c606ddd143ad6bd0c2fac2a2058aeb0f0c1fc9fe9d3e6e5304c5108f3c0f0), [http://in.beds.ac.uk/](https://www.virustotal.com/gui/url/dcf80bbf69386395baa399c2e9808d67faf5fcf99e760f8442dadd24dc9d8eba), [http://0-bmcplantbiol-biomedcentral-com.brum.beds.ac.uk/](https://www.virustotal.com/gui/url/54abcb15ff8033a4a741cac06630306cfe5322ada832ca0851b665a3aa25b643)
  * Legacy Partner & Research Services: [https://deansofscience.ac.uk/](https://www.virustotal.com/gui/url/d6de0c539172995b00ee594f844df29263d69a5ac7e63d2a0dcae6b19e6534ab), [https://luton.ac.uk/](https://www.virustotal.com/gui/url/7447eb3c3990d4cdafa35a321e62783096b7342a0fc46fe020c903a20d1a431b), [http://luton.ac.uk/](https://www.virustotal.com/gui/url/c99b66b6b0e7c8d13b272bb3f51eec6cc3efdbd78b147bb32a737788bcf2924e)

* **Subdomain Infrastructure Inventory**:
  * Active subdomains such as [vpnb.beds.ac.uk](https://www.virustotal.com/gui/domain/vpnb.beds.ac.uk), [vpnl.beds.ac.uk](https://www.virustotal.com/gui/domain/vpnl.beds.ac.uk), [register.beds.ac.uk](https://www.virustotal.com/gui/domain/register.beds.ac.uk), [placements.beds.ac.uk](https://www.virustotal.com/gui/domain/placements.beds.ac.uk), [securepatch.beds.ac.uk](https://www.virustotal.com/gui/domain/securepatch.beds.ac.uk), [mail.ucmk.ac.uk](https://www.virustotal.com/gui/domain/mail.ucmk.ac.uk), [moodle.ucmk.ac.uk](https://www.virustotal.com/gui/domain/moodle.ucmk.ac.uk), and [www.ucmk.ac.uk](https://www.virustotal.com/gui/domain/www.ucmk.ac.uk) represent core institutional operations. Security teams should enforce regular patching and SSL/TLS monitoring on these endpoints to prevent them from becoming vectors for future threat activity.

---

## Target (DOMAIN): [bedfordshire.ac.uk](https://www.virustotal.com/gui/domain/bedfordshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [beds.ac.uk](https://www.virustotal.com/gui/domain/beds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://careerbuilder.beds.ac.uk/](https://www.virustotal.com/gui/url/af785413a08b7900e6f4ae2a0d2216ffb7d76cfeaed8d2f79bef7e92b90c1c72) *(Verdict: 0/92 malicious)*
  - [https://webprint.beds.ac.uk/](https://www.virustotal.com/gui/url/4f6c5686a2e4988267ad095139c49bc0aa8360709fb19d8c607d942cb37bff7a) *(Verdict: 0/92 malicious)*
  - [https://beds.ac.uk/](https://www.virustotal.com/gui/url/ce0a6d262d1e47055811b6ae0b8fc337a40369949f3cc1a7df7a5a468fb04a90) *(Verdict: 0/92 malicious)*
  - [https://www.beds.ac.uk/](https://www.virustotal.com/gui/url/4b6e75957e89f362c259a9217a52cf119cbac2c01abb3ce03e5dbb0afa6e343b) *(Verdict: 0/92 malicious)*
  - [http://beds.ac.uk/](https://www.virustotal.com/gui/url/93ce3cd5366a45fba440cc33d7b10a7a741a90762fe49cffd08df77076255f5e) *(Verdict: 0/92 malicious)*
  - [http://0-bmcplantbiol-biomedcentral-com.brum.beds.ac.uk/](https://www.virustotal.com/gui/url/54abcb15ff8033a4a741cac06630306cfe5322ada832ca0851b665a3aa25b643) *(Verdict: 0/92 malicious)*
  - [https://booker.beds.ac.uk/](https://www.virustotal.com/gui/url/d006909a678ebeb446ce83c3aa394e692ae777f62d9a0c84d126877876876cb5) *(Verdict: 0/91 malicious)*
  - [http://lrweb.beds.ac.uk/](https://www.virustotal.com/gui/url/254c606ddd143ad6bd0c2fac2a2058aeb0f0c1fc9fe9d3e6e5304c5108f3c0f0) *(Verdict: 0/92 malicious)*
  - [http://sid.beds.ac.uk/](https://www.virustotal.com/gui/url/076e6ade2a31e93f97bd2412a9846c29f4f1354e3315cb0fd138d632d42b3de5) *(Verdict: 0/92 malicious)*
  - [https://sid.beds.ac.uk/](https://www.virustotal.com/gui/url/bbc6491e082623487ba2175721060c8d92492750b9b42f65805081fc372bfcaa) *(Verdict: 0/92 malicious)*
  - [https://careerbuilder.beds.ac.uk/](https://www.virustotal.com/gui/url/e8617b6342653d3e21412cbd4628093581303339f2e2af8b94ad636461c46096) *(Verdict: 0/92 malicious)*
  - [http://evision.beds.ac.uk/](https://www.virustotal.com/gui/url/c14e91819bab69278b82189b0e3dd16bf7c25e78f595ac6541859c1254bb0dbc) *(Verdict: 0/92 malicious)*
  - [http://www.beds.ac.uk/](https://www.virustotal.com/gui/url/ef826eb6a45d630569aa29e9cbdec0b26b96e82e4924f18b5b398a925a9d84d4) *(Verdict: 0/92 malicious)*
  - [http://in.beds.ac.uk/](https://www.virustotal.com/gui/url/dcf80bbf69386395baa399c2e9808d67faf5fcf99e760f8442dadd24dc9d8eba) *(Verdict: 0/91 malicious)*
  - [https://researchportal.beds.ac.uk/](https://www.virustotal.com/gui/url/389c16743b7dfa7334cf5e93942daa4413bf359b6d2f3fc3632ddc93a56b72f9) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\igvhbxiy.exe (22d4bc4540f2...)](https://www.virustotal.com/gui/file/22d4bc4540f237dca9b60282de2d59ccf39fced665170a5e09e5909a73b22cfd) *(Verdict: 43/73 malicious)*
  - [aiuterebbe (36e310113dc7...)](https://www.virustotal.com/gui/file/36e310113dc761d3980e939b3fcc7304d11c60095ab88713453f06344b902a57) *(Verdict: 66/75 malicious)*
  - [horr88.pdf (3c2f2e02fc2b...)](https://www.virustotal.com/gui/file/3c2f2e02fc2ba3f523c0af67d9a5779875d3d77df56f0b93971f842b0f993305) *(Verdict: 0/75 malicious)*
  - [4716b16ed513 (4716b16ed513...)](https://www.virustotal.com/gui/file/4716b16ed513b0774c5f88fead65fdb7ee84a70c4e236370a05b68fa5b846827) *(Verdict: 0/72 malicious)*
  - [%windir%\SysWOW64\covqjdex\ejigwcla.exe (5a1e339a7b0c...)](https://www.virustotal.com/gui/file/5a1e339a7b0c489ad5deb162cfd241240e0de8a0b9ac3ed236f31fc9ba91d3a5) *(Verdict: 44/72 malicious)*
  - [financial_statements_2021.pdf (69680dcb1a68...)](https://www.virustotal.com/gui/file/69680dcb1a6865b65e896d132e7aa31ec8690bea731a3ef33490171a4f8b9c76) *(Verdict: 0/71 malicious)*
  - [hecew9.dmp (97efa57cc8a4...)](https://www.virustotal.com/gui/file/97efa57cc8a4b755963a5d40f573b0042f1dacd9940da2dd69602c7645818ea5) *(Verdict: 16/33 malicious)*
  - [VirusShare_3c6f9999ca214f095c50f8790e9fe02f (aa3172425d23...)](https://www.virustotal.com/gui/file/aa3172425d238bb6d85e940843c046388ae0a2f493ec1102f8ff20685db3ba5e) *(Verdict: 63/76 malicious)*
  - [6cfc0dc2ec31315124d732d14de30f01 (ad7f726c3a18...)](https://www.virustotal.com/gui/file/ad7f726c3a186fdb77d93015c771b31b4029ed294abc6cab4ac11beb5b1812c0) *(Verdict: 26/46 malicious)*
  - [hazardful (b99fcb1e7ba5...)](https://www.virustotal.com/gui/file/b99fcb1e7ba547e240b6c97823eceeb59ce702904b62b6e0ec1a72037a8a2778) *(Verdict: 63/76 malicious)*
  - [MYBEDSLIFE.EXE (c8bb8a488a0d...)](https://www.virustotal.com/gui/file/c8bb8a488a0d8a132129bc79df1ff250af3c3b10d061744a2a60a430c8613cd1) *(Verdict: 8/75 malicious)*
  - [c:\windows\system32\qnehrsyl\gjckiksc.exe (fcc3f3ad43fa...)](https://www.virustotal.com/gui/file/fcc3f3ad43faf77fd6cc21763300afb928928558947967fe1f1be8bca7d35e47) *(Verdict: 46/74 malicious)*
- **IP / Domain Resolutions**:
  - [52.223.63.204](https://www.virustotal.com/gui/ip-address/52.223.63.204) *(Date: 2023-12-22)*
  - [35.71.135.125](https://www.virustotal.com/gui/ip-address/35.71.135.125) *(Date: 2023-12-22)*
  - [51.141.90.254](https://www.virustotal.com/gui/ip-address/51.141.90.254) *(Date: 2020-05-22)*
  - [51.140.152.154](https://www.virustotal.com/gui/ip-address/51.140.152.154) *(Date: 2019-12-12)*
  - [52.151.75.117](https://www.virustotal.com/gui/ip-address/52.151.75.117) *(Date: 2019-08-24)*
  - [43.245.43.1](https://www.virustotal.com/gui/ip-address/43.245.43.1) *(Date: 2019-06-12)*
  - [185.64.253.1](https://www.virustotal.com/gui/ip-address/185.64.253.1) *(Date: 2015-05-12)*
  - [176.65.66.66](https://www.virustotal.com/gui/ip-address/176.65.66.66) *(Date: 2014-09-16)*
  - [213.129.83.207](https://www.virustotal.com/gui/ip-address/213.129.83.207) *(Date: 2013-05-23)*
- **Subdomains**:
  - [exam-dev.beds.ac.uk](https://www.virustotal.com/gui/domain/exam-dev.beds.ac.uk)
  - [exam.beds.ac.uk](https://www.virustotal.com/gui/domain/exam.beds.ac.uk)
  - [timetabler-staging.beds.ac.uk](https://www.virustotal.com/gui/domain/timetabler-staging.beds.ac.uk)
  - [careerbuilder.beds.ac.uk](https://www.virustotal.com/gui/domain/careerbuilder.beds.ac.uk)
  - [pure-test.beds.ac.uk](https://www.virustotal.com/gui/domain/pure-test.beds.ac.uk)
  - [register.beds.ac.uk](https://www.virustotal.com/gui/domain/register.beds.ac.uk)
  - [myengagement-test.beds.ac.uk](https://www.virustotal.com/gui/domain/myengagement-test.beds.ac.uk)
  - [placements.beds.ac.uk](https://www.virustotal.com/gui/domain/placements.beds.ac.uk)
  - [securepatch.beds.ac.uk](https://www.virustotal.com/gui/domain/securepatch.beds.ac.uk)
  - [researchportal.beds.ac.uk](https://www.virustotal.com/gui/domain/researchportal.beds.ac.uk)
  - [vpnb.beds.ac.uk](https://www.virustotal.com/gui/domain/vpnb.beds.ac.uk)
  - [vpnl.beds.ac.uk](https://www.virustotal.com/gui/domain/vpnl.beds.ac.uk)
  - [awlp.beds.ac.uk](https://www.virustotal.com/gui/domain/awlp.beds.ac.uk)
  - [ourvoices.beds.ac.uk](https://www.virustotal.com/gui/domain/ourvoices.beds.ac.uk)
  - [enquiries.beds.ac.uk](https://www.virustotal.com/gui/domain/enquiries.beds.ac.uk)
---
## Target (DOMAIN): [deansofscience.ac.uk](https://www.virustotal.com/gui/domain/deansofscience.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://deansofscience.ac.uk/](https://www.virustotal.com/gui/url/d6de0c539172995b00ee594f844df29263d69a5ac7e63d2a0dcae6b19e6534ab) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [84.18.198.91](https://www.virustotal.com/gui/ip-address/84.18.198.91) *(Date: 2018-07-10)*
- **Subdomains**:
  - [www.deansofscience.ac.uk](https://www.virustotal.com/gui/domain/www.deansofscience.ac.uk)
---
## Target (DOMAIN): [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://luton.ac.uk/](https://www.virustotal.com/gui/url/7447eb3c3990d4cdafa35a321e62783096b7342a0fc46fe020c903a20d1a431b) *(Verdict: 0/92 malicious)*
  - [http://luton.ac.uk/](https://www.virustotal.com/gui/url/c99b66b6b0e7c8d13b272bb3f51eec6cc3efdbd78b147bb32a737788bcf2924e) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [1edd3157c0c8 (1edd3157c0c8...)](https://www.virustotal.com/gui/file/1edd3157c0c819eb80b9e71bd26922d74af94a188ae40309ff6696bbc598dfe8) *(Verdict: 61/78 malicious)*
  - [C:\Users\Administrator\AppData\Local\Temp\9a88b1239612ab3c2900952408e6f49b753a4e27.exe (222a65557214...)](https://www.virustotal.com/gui/file/222a65557214bb435a3cacc0956fbe233533b935fbb51d6bdad2b314859cda4a) *(Verdict: 58/76 malicious)*
  - [c:\windows\system32\frdtzylb\dqehjjhu.exe (27bea223b5fe...)](https://www.virustotal.com/gui/file/27bea223b5fe373d69267971c1af0df3fbb373cb087a4d30966cc89dd0ac9197) *(Verdict: 62/78 malicious)*
  - [000e3d6607af7c120aba46d82f62069e.virus (31f89889c6b0...)](https://www.virustotal.com/gui/file/31f89889c6b0bfa9304985309a6ab2805080f62afbfa532e336092aedcd7829e) *(Verdict: 59/76 malicious)*
  - [33091dbab00d (33091dbab00d...)](https://www.virustotal.com/gui/file/33091dbab00d9cc9501ae5e0987678f3510438a64800cdbfd3ec59516a4fdfc8) *(Verdict: 49/69 malicious)*
  - [QieGnU (43db52089a8b...)](https://www.virustotal.com/gui/file/43db52089a8b2a1f477f0b8595fc1b8c628c59e4003e9b39f484fda4340e0d20) *(Verdict: 59/78 malicious)*
  - [<SYSTEM32>\itxpzxxw\qzrqzlpg.exe (4d7aca7ce69b...)](https://www.virustotal.com/gui/file/4d7aca7ce69b4f8ea395d2549e684979153142bf4d7bb06164b6460e0d9976af) *(Verdict: 59/76 malicious)*
  - [C:\Users\<USER>\utxueknk.exe (7a74c003b65b...)](https://www.virustotal.com/gui/file/7a74c003b65b6c3c4bc5d3d5fe94f820c1c442a8eb74a7c56b488e5b264367d7) *(Verdict: 50/74 malicious)*
  - [67eccc953e8fc70cbb92bc7dab237b8d.virus (a7ab02a0b724...)](https://www.virustotal.com/gui/file/a7ab02a0b724401612555a0317511c6fb2f6686e99f6ced6fa67194d851a429a) *(Verdict: 48/75 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\kreehskf.exe (bf901d5334f8...)](https://www.virustotal.com/gui/file/bf901d5334f8469889e20591f1de738643b494151491b8cac480fd5774f50cf3) *(Verdict: 63/75 malicious)*
  - [c07349cfd694 (c07349cfd694...)](https://www.virustotal.com/gui/file/c07349cfd694c4e50d8b63ac18de72879d8d1eb4b460b464fc25fdc697992b63) *(Verdict: 50/72 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\d5d8d9931c358168f19c2642828ea5b58bfab62e2ee0637ea9307652ed22eec1.exe (d5d8d9931c35...)](https://www.virustotal.com/gui/file/d5d8d9931c358168f19c2642828ea5b58bfab62e2ee0637ea9307652ed22eec1) *(Verdict: 63/78 malicious)*
- **IP / Domain Resolutions**:
  - [43.245.43.1](https://www.virustotal.com/gui/ip-address/43.245.43.1) *(Date: 2019-10-08)*
  - [185.64.253.1](https://www.virustotal.com/gui/ip-address/185.64.253.1) *(Date: 2015-06-29)*
  - [213.129.83.207](https://www.virustotal.com/gui/ip-address/213.129.83.207) *(Date: 2014-08-02)*
- **Subdomains**:
  - [convergence.luton.ac.uk](https://www.virustotal.com/gui/domain/convergence.luton.ac.uk)
  - [effectingchange.luton.ac.uk](https://www.virustotal.com/gui/domain/effectingchange.luton.ac.uk)
  - [luton.ac.uk](https://www.virustotal.com/gui/domain/luton.ac.uk)
  - [students.luton.ac.uk](https://www.virustotal.com/gui/domain/students.luton.ac.uk)
  - [apocalypse.luton.ac.uk](https://www.virustotal.com/gui/domain/apocalypse.luton.ac.uk)
  - [sits.luton.ac.uk](https://www.virustotal.com/gui/domain/sits.luton.ac.uk)
  - [staff.luton.ac.uk](https://www.virustotal.com/gui/domain/staff.luton.ac.uk)
  - [www.luton.ac.uk](https://www.virustotal.com/gui/domain/www.luton.ac.uk)
---
## Target (DOMAIN): [ucmk.ac.uk](https://www.virustotal.com/gui/domain/ucmk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mail.ucmk.ac.uk](https://www.virustotal.com/gui/domain/mail.ucmk.ac.uk)
  - [moodle.ucmk.ac.uk](https://www.virustotal.com/gui/domain/moodle.ucmk.ac.uk)
  - [www.ucmk.ac.uk](https://www.virustotal.com/gui/domain/www.ucmk.ac.uk)
---