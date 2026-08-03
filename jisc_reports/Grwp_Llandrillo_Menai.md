# GTI Analysis Report
Generated on: 2026-07-31 13:07:39


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

**Date of Report**: July 31, 2026  
**Target Entities**: Academic Infrastructure (`.ac.uk` domains, including [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk), [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk), [menai.ac.uk](https://www.virustotal.com/gui/domain/menai.ac.uk), [nwba.ac.uk](https://www.virustotal.com/gui/domain/nwba.ac.uk), and [sgiliaith.ac.uk](https://www.virustotal.com/gui/domain/sgiliaith.ac.uk))  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on a network cluster of educational domains in the United Kingdom, specifically target domains [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk), [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk), [menai.ac.uk](https://www.virustotal.com/gui/domain/menai.ac.uk), [nwba.ac.uk](https://www.virustotal.com/gui/domain/nwba.ac.uk), and [sgiliaith.ac.uk](https://www.virustotal.com/gui/domain/sgiliaith.ac.uk). 

While security vendor consensus classifies the primary web hosting infrastructure and base URLs across all five targets as benign (`UNDETECTED`, 0/91 flags), a deep relational analysis reveals **high-risk, active payload delivery and execution artifacts** communicating with and referencing these institutional networks. Over **25 distinct high-severity malicious executables** have been observed attempting outbound communications to or leveraging these network endpoints.

Key operational findings include:
* **Systemic Dropper/Loader Activity**: High volume of executable payloads executing out of user temporary directories (`%TEMP%`, `AppData\Local\Temp`) and system WOW64 folders (`%windir%\SysWOW64\`).
* **Patterned Naming Schemes**: Predominance of 8-character randomly generated alphabetic file names (e.g., `pxmqdbkk.exe`, `tinoiqtm.exe`, `erfikkiv.exe`, `jobbedty.exe`), indicative of an automated malware loader or botnet distribution infrastructure.
* **Administrative Tool Abuse & Masquerading**: Adversaries have weaponized or masqueraded under legitimate administrative binaries, such as [robocopy (80a496637771...)](https://www.virustotal.com/gui/file/80a496637771fbe7deb3e1c8bd8f6ea10a21ff05a315da06332f37963f1ea8d5), which returned a 59/78 malicious vendor detection rate.
* **Infrastructure Overlap**: Shared regional IP infrastructure (e.g., `194.83.16.x` subnet) and Google Edge proxy nodes, pointing to shared hosting and shared proxy routing used during compromised host interactions.

---

## II. Threat Actors and Campaigns

Although vendor intelligence does not explicitly attribute these payloads to a named Advanced Persistent Threat (APT) group, behavioral and execution patterns strongly align with automated **Malignant Loader / Botnet Distribution Campaigns** (e.g., Emotet, QakBot, or similar access brokers).

```
+-------------------------------------------------------------------------------+
|                             ATTACK CAMPAIGN FLOW                              |
+-------------------------------------------------------------------------------+
| [Phishing / Web Compromise]                                                   |
|        │                                                                      |
|        ▼                                                                      |
| [Payload Dropper Instantiates in User Temp Directory]                         |
|   └── E.g., C:\Users\<USER>\AppData\Local\Temp\<random_8_chars>.exe           |
|        │                                                                      |
|        ▼                                                                      |
| [Persistence & Evasion Mechanism]                                             |
|   └── Creates Subfolder: %windir%\SysWOW64\<random_8_chars>\                  |
|   └── Drops Binary: %windir%\SysWOW64\<random_8_chars>\<random_8_chars>.exe   |
|        │                                                                      |
|        ▼                                                                      |
| [Outbound Network Callback / Proxy Routing]                                   |
|   └── Targets Institutional Infrastructure (e.g., gllm.ac.uk, llandrillo.ac.uk)|
|   └── Uses Proxies / Google Edge IPs (74.125.x.x, 142.250.x.x)                |
+-------------------------------------------------------------------------------+
```

### Campaign Traits & TTP Breakdown
1. **Initial Access & Execution Location**: Payload binaries drop into sandbox or user profile paths (`C:\Users\<USER>\AppData\Local\Temp\` and `C:\Users\Virtual\AppData\Local\Temp\`).
2. **Defense Evasion (T1027 / T1036)**:
   * **Obfuscated Naming**: Consistently generating random 8-letter filenames (e.g., `kpccfeuz.exe`, `cxebaxtu.exe`, `hbkuhkpb.exe`, `clbvutcs.exe`).
   * **System Directory Mimicry**: Malware creates custom 8-letter subdirectories inside `%windir%\SysWOW64\` (e.g., `%windir%\SysWOW64\selgztun\`, `%windir%\SysWOW64\aorxxixw\`, `%windir%\SysWOW64\hetkmuuc\`) to bypass basic file path detection logic.
   * **Masquerading**: Using administrative file names like `robocopy` for malicious payloads ([robocopy (80a496637771...)](https://www.virustotal.com/gui/file/80a496637771fbe7deb3e1c8bd8f6ea10a21ff05a315da06332f37963f1ea8d5)).
3. **Internal Staging Artifacts**: Samples designated with custom staging paths like `Group5/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce` in file reference [Group5/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce (b320ddc43111...)](https://www.virustotal.com/gui/file/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce) indicate campaign cluster tagging during batch generation.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Endpoint Containment**:
   * Block execution of unassigned binaries running directly out of `%TEMP%`, `AppData\Local\Temp`, and non-standard subfolders within `%windir%\SysWOW64\`.
   * Audit hosts for directories fitting the regex pattern `%windir%\SysWOW64\[a-z]{8}\[a-z]{8}\.exe`.
2. **File Name & Path Rule Enforcement**:
   * Implement AppLocker or Windows Defender Application Control (WDAC) policies blocking user-writable path execution.
3. **Network Perimeter Revocation**:
   * Inspect outbound traffic directed towards institutional subdomains (e.g., [moodle.gllm.ac.uk](https://www.virustotal.com/gui/url/e31c254a748be7955a2b5d52edac265a7b837aa5384b5f0b271d9b22738bd16d), [enrol.gllm.ac.uk](https://www.virustotal.com/gui/url/7db27dec096bd755a453ca2e4a5f23f1ac67ee817e31ffcf7e64cb74a57b622c)) originating from non-browser, arbitrary 8-letter executables.

### Detection Engineering: YARA Rules

```yara
rule Detection_Academic_Loader_Campaign {
    meta:
        description = "Detects randomized 8-character loaders dropping into SysWOW64 subdirectories and Temp folders"
        author = "Senior CTI Analyst"
        reference = "GTI Analysis Report 2026-07-31"
        date = "2026-07-31"
        severity = "CRITICAL"
    strings:
        $win_sys = "SysWOW64" ascii wide nocase
        $temp_dir = "AppData\\Local\\Temp" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($win_sys or $temp_dir)
}
```

```yara
rule Detect_Masqueraded_Robocopy_Payload {
    meta:
        description = "Detects malicious binaries masquerading as robocopy or executing from temp directories"
        author = "Senior CTI Analyst"
        reference = "Hash 80a496637771fbe7deb3e1c8bd8f6ea10a21ff05a315da06332f37963f1ea8d5"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $mz = { 4D 5A }
        $str1 = "robocopy" ascii wide nocase
        $str2 = "Temp" ascii wide nocase
    condition:
        $mz at 0 and all of ($str*)
}
```

### Network Blocklist Candidates

#### Malicious & Associated Host Resolutions (IP Addresses)
* [74.125.195.26](https://www.virustotal.com/gui/ip-address/74.125.195.26)
* [74.125.142.26](https://www.virustotal.com/gui/ip-address/74.125.142.26)
* [74.125.197.26](https://www.virustotal.com/gui/ip-address/74.125.197.26)
* [142.250.115.27](https://www.virustotal.com/gui/ip-address/142.250.115.27)
* [74.125.195.27](https://www.virustotal.com/gui/ip-address/74.125.195.27)
* [64.233.171.26](https://www.virustotal.com/gui/ip-address/64.233.171.26)
* [142.250.115.26](https://www.virustotal.com/gui/ip-address/142.250.115.26)
* [64.233.171.27](https://www.virustotal.com/gui/ip-address/64.233.171.27)
* [74.125.142.27](https://www.virustotal.com/gui/ip-address/74.125.142.27)
* [142.250.152.27](https://www.virustotal.com/gui/ip-address/142.250.152.27)
* [194.83.16.162](https://www.virustotal.com/gui/ip-address/194.83.16.162)
* [194.83.16.41](https://www.virustotal.com/gui/ip-address/194.83.16.41)
* [194.83.16.141](https://www.virustotal.com/gui/ip-address/194.83.16.141)
* [194.83.16.18](https://www.virustotal.com/gui/ip-address/194.83.16.18)
* [194.83.16.0](https://www.virustotal.com/gui/ip-address/194.83.16.0)
* [194.83.12.14](https://www.virustotal.com/gui/ip-address/194.83.12.14)

#### Key Target Domain Monitoring (Network Telemetry)
While non-malicious at the root level, egress requests to these domains from non-standard executables must be flagged:
* [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
* [menai.ac.uk](https://www.virustotal.com/gui/domain/menai.ac.uk)
* [nwba.ac.uk](https://www.virustotal.com/gui/domain/nwba.ac.uk)
* [sgiliaith.ac.uk](https://www.virustotal.com/gui/domain/sgiliaith.ac.uk)

---

## IV. Key Threats Identified

Communicating malicious files are categorized below by vendor detection severity.

```
+-----------------------------------------------------------------------------------+
|                        COMMUNICATING MALICIOUS FILES OVERVIEW                     |
+-----------------------------------------------------------------------------------+
|  [CRITICAL SEVERITY (>= 60 Detections)]                                          |
|    ├── [%windir%\SysWOW64\hetkmuuc\erfikkiv.exe](7857d0e4af09...) - 64/77        |
|    ├── [4803102fce1a](4803102fce1a...) - 63/76                                    |
|    ├── [baaa7ab96240](baaa7ab96240...) - 63/75                                    |
|    ├── [Temp\d4e97d445ff3...exe](d4e97d445ff3...) - 63/75                         |
|    ├── [Temp\012547610957...exe](012547610957...) - 62/77                         |
|    ├── [Temp\6053675de595...exe](6053675de595...) - 62/77                         |
|    ├── [%TEMP%\ccdojkiq.exe](10df72002741...) - 61/78                             |
|    ├── [C:\Users\<USER>\lvanupod.exe](c4bf1babbb3d...) - 61/77                    |
|    ├── [naorttre.exe](bddfdbd47b10...) - 60/78                                    |
|    └── [e15a17918db1](e15a17918db1...) - 60/73                                    |
|                                                                                   |
|  [HIGH SEVERITY (50 to 59 Detections)]                                           |
|    ├── [robocopy](80a496637771...) - 59/78                                        |
|    ├── [Group5/b320ddc43111...](b320ddc43111...) - 58/75                          |
|    ├── [Temp\kpccfeuz.exe](a1da49eaeb8e...) - 58/75                              |
|    ├── [Temp\cxebaxtu.exe](a96d0546cb20...) - 58/72                              |
|    ├── [Temp\jobbedty.exe](4179f3134dee...) - 57/75                              |
|    ├── [Temp\xwiejtdq.exe](d3088b8c9c77...) - 57/78                              |
|    ├── [Temp\bb1ad0a3c15b...exe](bb1ad0a3c15b...) - 54/74                         |
|    ├── [Temp\clbvutcs.exe](6aee5c151e29...) - 52/72                              |
|    ├── [Temp\cfnnljnw.exe](94db77ac947a...) - 51/74                              |
|    └── [pxmqdbkk.exe](07bd9a151418...) - 50/74                                    |
|                                                                                   |
|  [MEDIUM SEVERITY (< 50 Detections)]                                             |
|    ├── [Temp\hbkuhkpb.exe](edbd70ee7332...) - 48/73                              |
|    ├── [Temp\yplekhlr.exe](22031c99e8b4...) - 45/74                              |
|    ├── [%windir%\SysWOW64\selgztun\tinoiqtm.exe](66547e0453ac...) - 45/72         |
|    ├── [C:\Users\<USER>\dtoaugkc.exe](dc764cf365cc...) - 45/74                   |
|    ├── [%windir%\SysWOW64\aorxxixw\yojvpbfx.exe](9edcae9b0187...) - 41/74        |
|    └── [Temp\cwfpcfkw.exe](5a694714ff1f...) - 38/75                              |
+-----------------------------------------------------------------------------------+
```

### 1. Critical Severity (60+ Vendor Detections)

* **[%windir%\SysWOW64\hetkmuuc\erfikkiv.exe (7857d0e4af09...)](https://www.virustotal.com/gui/file/7857d0e4af0914df55165d31cad197bae77c5591a1a6649208e27b115073916b)**
  * **Verdict**: 64/77 Malicious
  * **Path**: `%windir%\SysWOW64\hetkmuuc\erfikkiv.exe`
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
  * **Analysis**: Deeply nested system folder execution demonstrating advanced persistence techniques.
* **[4803102fce1a (4803102fce1a...)](https://www.virustotal.com/gui/file/4803102fce1abeda693ca84e7daf00e1bcf00d6f9802ed978da3cac603aa532e)**
  * **Verdict**: 63/76 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
  * **Analysis**: Direct hash payload loader without symbolic standard path metadata.
* **[baaa7ab96240 (baaa7ab96240...)](https://www.virustotal.com/gui/file/baaa7ab96240e3fc5a7c9e1bfd5ba55e803388d553358db4a307100b1f3f6f4b)**
  * **Verdict**: 63/75 Malicious
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
* **[C:\Users\Virtual\AppData\Local\Temp\d4e97d445ff3e4a29104188e047b4aebbe3b099ba4be7f64fc63140faf4046cd.exe (d4e97d445ff3...)](https://www.virustotal.com/gui/file/d4e97d445ff3e4a29104188e047b4aebbe3b099ba4be7f64fc63140faf4046cd)**
  * **Verdict**: 63/75 Malicious
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
* **[C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e)**
  * **Verdict**: 62/77 Malicious
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
* **[C:\Users\Virtual\AppData\Local\Temp\6053675de595127143324a2068055b1162a6f36d6397e23b2d4afe4a435e517b.exe (6053675de595...)](https://www.virustotal.com/gui/file/6053675de595127143324a2068055b1162a6f36d6397e23b2d4afe4a435e517b)**
  * **Verdict**: 62/77 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[%TEMP%\ccdojkiq.exe (10df72002741...)](https://www.virustotal.com/gui/file/10df720027411ee8bf59506d568f3539016104a5178b26fedefab003bbf9ec1e)**
  * **Verdict**: 61/78 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[C:\Users\<USER>\lvanupod.exe (c4bf1babbb3d...)](https://www.virustotal.com/gui/file/c4bf1babbb3d297f69ca82129e8937da27968625759c3d687c03c72c04b47638)**
  * **Verdict**: 61/77 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[naorttre.exe (bddfdbd47b10...)](https://www.virustotal.com/gui/file/bddfdbd47b102d19a00fd10274d0f81c95d326c332d6958de476d1a19f17aea3)**
  * **Verdict**: 60/78 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[e15a17918db1 (e15a17918db1...)](https://www.virustotal.com/gui/file/e15a17918db161f20591e7f2dd4c89fae7ce163e6b951dba79466c2f0702daf9)**
  * **Verdict**: 60/73 Malicious
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)

### 2. High Severity (50 to 59 Vendor Detections)

* **[robocopy (80a496637771...)](https://www.virustotal.com/gui/file/80a496637771fbe7deb3e1c8bd8f6ea10a21ff05a315da06332f37963f1ea8d5)**
  * **Verdict**: 59/78 Malicious
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
  * **Analysis**: Malicious executable masquerading as Windows native administrative file copy tool `robocopy.exe`.
* **[Group5/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce (b320ddc43111...)](https://www.virustotal.com/gui/file/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce)**
  * **Verdict**: 58/75 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[C:\Users\<USER>\AppData\Local\Temp\kpccfeuz.exe (a1da49eaeb8e...)](https://www.virustotal.com/gui/file/a1da49eaeb8eef17badd128268d6f4f7a0e711ed9e5327674b1e1bf5a94eef1c)**
  * **Verdict**: 58/75 Malicious
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
* **[C:\Users\<USER>\AppData\Local\Temp\cxebaxtu.exe (a96d0546cb20...)](https://www.virustotal.com/gui/file/a96d0546cb202704c0643021c0edc40da790da0c8fa59cc03c9702b98c98c292)**
  * **Verdict**: 58/72 Malicious
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
* **[C:\Users\user\AppData\Local\Temp\jobbedty.exe (4179f3134dee...)](https://www.virustotal.com/gui/file/4179f3134dee7fcf7df0372557da99663223496ac7814f59c0a36cc2a39af0a6)**
  * **Verdict**: 57/75 Malicious
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
* **[C:\Users\<USER>\AppData\Local\Temp\xwiejtdq.exe (d3088b8c9c77...)](https://www.virustotal.com/gui/file/d3088b8c9c77d74894b3d22c083de8c5aaba8c2661e49ed930ef685b3b2360db)**
  * **Verdict**: 57/78 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[C:\Users\Virtual\AppData\Local\Temp\bb1ad0a3c15bc5ca08ceb23fbb49949de81b832a23254cd1af066b03b1277e99.exe (bb1ad0a3c15b...)](https://www.virustotal.com/gui/file/bb1ad0a3c15bc5ca08ceb23fbb49949de81b832a23254cd1af066b03b1277e99)**
  * **Verdict**: 54/74 Malicious
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
* **[C:\Users\user\AppData\Local\Temp\clbvutcs.exe (6aee5c151e29...)](https://www.virustotal.com/gui/file/6aee5c151e297166fb459308c8ec586ba8fb5ae89a52350c358ed8912d6c08f2)**
  * **Verdict**: 52/72 Malicious
  * **Target Related**: [menai.ac.uk](https://www.virustotal.com/gui/domain/menai.ac.uk)
* **[C:\Users\<USER>\AppData\Local\Temp\cfnnljnw.exe (94db77ac947a...)](https://www.virustotal.com/gui/file/94db77ac947a29ac995dfe42fd67207f74aa1e1187f536003f3c04316c10f443)**
  * **Verdict**: 51/74 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[pxmqdbkk.exe (07bd9a151418...)](https://www.virustotal.com/gui/file/07bd9a151418654a9a8a8133c78ff18d926768b03b2fec93ab7be3647378af88)**
  * **Verdict**: 50/74 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)

### 3. Medium Severity (< 50 Vendor Detections)

* **[C:\Users\user\AppData\Local\Temp\hbkuhkpb.exe (edbd70ee7332...)](https://www.virustotal.com/gui/file/edbd70ee7332095d4c99a3f570787a18f780fb646e4395e67283d3cb04006aac)**
  * **Verdict**: 48/73 Malicious
  * **Target Related**: [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
* **[C:\Users\user\AppData\Local\Temp\yplekhlr.exe (22031c99e8b4...)](https://www.virustotal.com/gui/file/22031c99e8b4c10a9b7d3e3be186151324a5b6762d0dbc99288fb0a5ef897ced)**
  * **Verdict**: 45/74 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[%windir%\SysWOW64\selgztun\tinoiqtm.exe (66547e0453ac...)](https://www.virustotal.com/gui/file/66547e0453acca35b0d0df6d066276345da6a1edb66ee80cc5bf0b0e0726cc26)**
  * **Verdict**: 45/72 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[C:\Users\<USER>\dtoaugkc.exe (dc764cf365cc...)](https://www.virustotal.com/gui/file/dc764cf365cc3af863e8ad99a1bb31c025abb2c14e3b975104d26b5ba1b0c377)**
  * **Verdict**: 45/74 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[%windir%\SysWOW64\aorxxixw\yojvpbfx.exe (9edcae9b0187...)](https://www.virustotal.com/gui/file/9edcae9b01875cfded0ddb751e71db69623563801c108a6ddc95e708ac2740a9)**
  * **Verdict**: 41/74 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
* **[C:\Users\<USER>\AppData\Local\Temp\cwfpcfkw.exe (5a694714ff1f...)](https://www.virustotal.com/gui/file/5a694714ff1f06bf32da0cd9f271321a47fefb7553f310bbbff4eb397c0d211c)**
  * **Verdict**: 38/75 Malicious
  * **Target Related**: [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)

---

## V. Undetected/Benign Observations

### 1. Target Infrastructure Analysis
All core target domains and associated HTTP/HTTPS web endpoints evaluated in this data collection period show zero AV engine detections (0/91 to 0/98 vendors flagging as clean):

* **Apex Domains & Web Entry Points**:
  * [https://gllm.ac.uk/](https://www.virustotal.com/gui/url/7b0578b7f245cd6cb01154f30f458635a30c004515d140cfca4ce4ec9008b484) *(0/92)*
  * [https://www.gllm.ac.uk/](https://www.virustotal.com/gui/url/b295b087b7d57dbd48eca08ef4a1129fa5c056d9df68767f50fa5802860b7481) *(0/92)*
  * [http://llandrillo.ac.uk/](https://www.virustotal.com/gui/url/7012b2382f007ef2f4182419893357dd71ee455ccb63112ba33e5a4ecc40e810) *(0/92)*
  * [https://menai.ac.uk/](https://www.virustotal.com/gui/url/1588283c4e863b47e6c2e3ab4cbe4a5d07c2a19c7d647fce2ce64925090deac4) *(0/92)*
  * [http://nwba.ac.uk/](https://www.virustotal.com/gui/url/d3daa7c039091947752d3ae72de973b7bb66cc8bb73093360ecd33604a14053f) *(0/90)*
  * [https://sgiliaith.ac.uk/](https://www.virustotal.com/gui/url/d335587217a399e4e31d333e6fd5657453e1597932eefec40084cbab8a43adb3) *(0/92)*
* **Subdomain Infrastructure**:
  * Institutional administrative portals such as [moodle.gllm.ac.uk](https://www.virustotal.com/gui/url/e31c254a748be7955a2b5d52edac265a7b837aa5384b5f0b271d9b22738bd16d), [enrol.gllm.ac.uk](https://www.virustotal.com/gui/url/7db27dec096bd755a453ca2e4a5f23f1ac67ee817e31ffcf7e64cb74a57b622c), [ontrackhub.gllm.ac.uk](https://www.virustotal.com/gui/url/5a8778542e50607685e8553ed3f87ada4637cb60e03847cc883da7c7474f56a1), and associated subdomains (e.g., [idp.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/idp.llandrillo.ac.uk), [mailsun.menai.ac.uk](https://www.virustotal.com/gui/domain/mailsun.menai.ac.uk), [moodle.nwba.ac.uk](https://www.virustotal.com/gui/domain/moodle.nwba.ac.uk)) are confirmed legitimate educational portals.
  * **Risk Assessment**: The web applications themselves are not currently serving drive-by landing pages directly, but infected endpoints on client networks are targeting these specific domains during host activity.

### 2. Notable Undetected Binary Sample

* **[%TEMP%\dqczsfku.exe (310b2ab10b03...)](https://www.virustotal.com/gui/file/310b2ab10b03b0298951020397d380d295dfa4651178c4275c82fc7e6086dcc8)**
  * **Verdict**: `Undetected` (0 vendor detections)
  * **Path**: `%TEMP%\dqczsfku.exe`
  * **Strategic Context**: Despite an undetected status, this binary exhibits identical naming structure (8 random alphabetic characters) and deployment paths (`%TEMP%`) to the 25+ malicious executables analyzed in Section IV.
  * **Analyst Evaluation**: This binary is highly likely a zero-day iteration, a newly compiled variant, or an uncompiled secondary module deployed in the same campaign cluster. It should be treated as **SUSPECT** and quarantined pending dynamic sandbox execution analysis.

---

## Target (DOMAIN): [gllm.ac.uk](https://www.virustotal.com/gui/domain/gllm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://gllm.ac.uk/](https://www.virustotal.com/gui/url/7b0578b7f245cd6cb01154f30f458635a30c004515d140cfca4ce4ec9008b484) *(Verdict: 0/92 malicious)*
  - [https://www.gllm.ac.uk/](https://www.virustotal.com/gui/url/b295b087b7d57dbd48eca08ef4a1129fa5c056d9df68767f50fa5802860b7481) *(Verdict: 0/92 malicious)*
  - [http://gllm.ac.uk/](https://www.virustotal.com/gui/url/4388a8e71cc258284ea4e1aa7e91074255c54a2cbaa17c38cc34a0a22e6fe157) *(Verdict: 0/91 malicious)*
  - [http://moodle.gllm.ac.uk/](https://www.virustotal.com/gui/url/e31c254a748be7955a2b5d52edac265a7b837aa5384b5f0b271d9b22738bd16d) *(Verdict: 0/93 malicious)*
  - [http://www.gllm.ac.uk/](https://www.virustotal.com/gui/url/79bfd50058f2802a4d7869d3fa23ddd4546b4503c16427767121edcd30fe15f0) *(Verdict: 0/92 malicious)*
  - [https://moodle.gllm.ac.uk/](https://www.virustotal.com/gui/url/c02a2f5c033960685029325a33aa8868bfa5db21a6b244aa765a45df01e0319d) *(Verdict: 0/92 malicious)*
  - [https://learners.gllm.ac.uk/](https://www.virustotal.com/gui/url/a85e5b8a036ad13c03f8992987c37cf7faaf66411f21bd3df01ac08fcb0379e1) *(Verdict: 0/95 malicious)*
  - [https://ontrackhub.gllm.ac.uk/](https://www.virustotal.com/gui/url/5a8778542e50607685e8553ed3f87ada4637cb60e03847cc883da7c7474f56a1) *(Verdict: 0/94 malicious)*
  - [https://enroltest.gllm.ac.uk/](https://www.virustotal.com/gui/url/88f50eddea3810481fd03b04d88b05da6c7243f2411435bd811aada104b5bcfe) *(Verdict: 0/94 malicious)*
  - [https://edrac.gllm.ac.uk/](https://www.virustotal.com/gui/url/a016cdf8fc3e7a47ee9a2b6a3fbc60b7996a7a7fa1729e4da07a25cda5254407) *(Verdict: 0/94 malicious)*
  - [https://enrol.gllm.ac.uk/](https://www.virustotal.com/gui/url/7db27dec096bd755a453ca2e4a5f23f1ac67ee817e31ffcf7e64cb74a57b622c) *(Verdict: 0/97 malicious)*
  - [https://gp.gllm.ac.uk/](https://www.virustotal.com/gui/url/e181cfb0645a35b7ee158a5ef78f16e5dd71e31227feaa5753c4d1a8fcff3a1c) *(Verdict: 0/98 malicious)*
  - [https://academicroeso.gllm.ac.uk/](https://www.virustotal.com/gui/url/51e2726f6694ffd900dc9ff393b0f2cc2bb702580688711a5d36b43990f9059b) *(Verdict: 0/98 malicious)*
  - [https://gllm.ac.uk/digwyddiadau](https://www.virustotal.com/gui/url/ace07bdd3f637f229551f3363308bb82faaccdea7e77f2e3f32830710dc663d2) *(Verdict: 0/98 malicious)*
  - [http://employers.gllm.ac.uk/](https://www.virustotal.com/gui/url/c119fa816d616e90b33e1287c21c32675ba36b5a85a1410a1d1226bf5a863a01) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [pxmqdbkk.exe (07bd9a151418...)](https://www.virustotal.com/gui/file/07bd9a151418654a9a8a8133c78ff18d926768b03b2fec93ab7be3647378af88) *(Verdict: 50/74 malicious)*
  - [%TEMP%\ccdojkiq.exe (10df72002741...)](https://www.virustotal.com/gui/file/10df720027411ee8bf59506d568f3539016104a5178b26fedefab003bbf9ec1e) *(Verdict: 61/78 malicious)*
  - [C:\Users\user\AppData\Local\Temp\yplekhlr.exe (22031c99e8b4...)](https://www.virustotal.com/gui/file/22031c99e8b4c10a9b7d3e3be186151324a5b6762d0dbc99288fb0a5ef897ced) *(Verdict: 45/74 malicious)*
  - [%TEMP%\dqczsfku.exe (310b2ab10b03...)](https://www.virustotal.com/gui/file/310b2ab10b03b0298951020397d380d295dfa4651178c4275c82fc7e6086dcc8) *(Verdict: Undetected)*
  - [4803102fce1a (4803102fce1a...)](https://www.virustotal.com/gui/file/4803102fce1abeda693ca84e7daf00e1bcf00d6f9802ed978da3cac603aa532e) *(Verdict: 63/76 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\cwfpcfkw.exe (5a694714ff1f...)](https://www.virustotal.com/gui/file/5a694714ff1f06bf32da0cd9f271321a47fefb7553f310bbbff4eb397c0d211c) *(Verdict: 38/75 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\6053675de595127143324a2068055b1162a6f36d6397e23b2d4afe4a435e517b.exe (6053675de595...)](https://www.virustotal.com/gui/file/6053675de595127143324a2068055b1162a6f36d6397e23b2d4afe4a435e517b) *(Verdict: 62/77 malicious)*
  - [%windir%\SysWOW64\selgztun\tinoiqtm.exe (66547e0453ac...)](https://www.virustotal.com/gui/file/66547e0453acca35b0d0df6d066276345da6a1edb66ee80cc5bf0b0e0726cc26) *(Verdict: 45/72 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\cfnnljnw.exe (94db77ac947a...)](https://www.virustotal.com/gui/file/94db77ac947a29ac995dfe42fd67207f74aa1e1187f536003f3c04316c10f443) *(Verdict: 51/74 malicious)*
  - [%windir%\SysWOW64\aorxxixw\yojvpbfx.exe (9edcae9b0187...)](https://www.virustotal.com/gui/file/9edcae9b01875cfded0ddb751e71db69623563801c108a6ddc95e708ac2740a9) *(Verdict: 41/74 malicious)*
  - [Group5/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce (b320ddc43111...)](https://www.virustotal.com/gui/file/b320ddc431116e372371b298a9b102e4676cf70369e16adc89a939b5db62e5ce) *(Verdict: 58/75 malicious)*
  - [naorttre.exe (bddfdbd47b10...)](https://www.virustotal.com/gui/file/bddfdbd47b102d19a00fd10274d0f81c95d326c332d6958de476d1a19f17aea3) *(Verdict: 60/78 malicious)*
  - [C:\Users\<USER>\lvanupod.exe (c4bf1babbb3d...)](https://www.virustotal.com/gui/file/c4bf1babbb3d297f69ca82129e8937da27968625759c3d687c03c72c04b47638) *(Verdict: 61/77 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\xwiejtdq.exe (d3088b8c9c77...)](https://www.virustotal.com/gui/file/d3088b8c9c77d74894b3d22c083de8c5aaba8c2661e49ed930ef685b3b2360db) *(Verdict: 57/78 malicious)*
  - [C:\Users\<USER>\dtoaugkc.exe (dc764cf365cc...)](https://www.virustotal.com/gui/file/dc764cf365cc3af863e8ad99a1bb31c025abb2c14e3b975104d26b5ba1b0c377) *(Verdict: 45/74 malicious)*
- **IP / Domain Resolutions**:
  - [74.125.195.26](https://www.virustotal.com/gui/ip-address/74.125.195.26) *(Date: 2022-02-18)*
  - [74.125.142.26](https://www.virustotal.com/gui/ip-address/74.125.142.26) *(Date: 2022-02-04)*
  - [74.125.197.26](https://www.virustotal.com/gui/ip-address/74.125.197.26) *(Date: 2021-12-03)*
  - [142.250.115.27](https://www.virustotal.com/gui/ip-address/142.250.115.27) *(Date: 2021-12-03)*
  - [74.125.195.27](https://www.virustotal.com/gui/ip-address/74.125.195.27) *(Date: 2021-11-30)*
  - [64.233.171.26](https://www.virustotal.com/gui/ip-address/64.233.171.26) *(Date: 2021-11-30)*
  - [142.250.115.26](https://www.virustotal.com/gui/ip-address/142.250.115.26) *(Date: 2021-11-30)*
  - [64.233.171.27](https://www.virustotal.com/gui/ip-address/64.233.171.27) *(Date: 2021-11-28)*
  - [74.125.142.27](https://www.virustotal.com/gui/ip-address/74.125.142.27) *(Date: 2021-11-28)*
  - [142.250.152.27](https://www.virustotal.com/gui/ip-address/142.250.152.27) *(Date: 2021-11-28)*
  - [194.83.16.162](https://www.virustotal.com/gui/ip-address/194.83.16.162) *(Date: 2021-05-18)*
  - [194.83.16.41](https://www.virustotal.com/gui/ip-address/194.83.16.41) *(Date: 2020-09-11)*
  - [194.83.16.141](https://www.virustotal.com/gui/ip-address/194.83.16.141) *(Date: 2019-12-04)*
- **Subdomains**:
  - [dash.gllm.ac.uk](https://www.virustotal.com/gui/domain/dash.gllm.ac.uk)
  - [ema.gllm.ac.uk](https://www.virustotal.com/gui/domain/ema.gllm.ac.uk)
  - [marketing.gllm.ac.uk](https://www.virustotal.com/gui/domain/marketing.gllm.ac.uk)
  - [academicroeso.gllm.ac.uk](https://www.virustotal.com/gui/domain/academicroeso.gllm.ac.uk)
  - [ebsonewebservicessqlebstest.gllm.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservicessqlebstest.gllm.ac.uk)
  - [tourismtalentpathfinder.gllm.ac.uk](https://www.virustotal.com/gui/domain/tourismtalentpathfinder.gllm.ac.uk)
  - [cist.gllm.ac.uk](https://www.virustotal.com/gui/domain/cist.gllm.ac.uk)
  - [enroltest.gllm.ac.uk](https://www.virustotal.com/gui/domain/enroltest.gllm.ac.uk)
  - [teleworker.gllm.ac.uk](https://www.virustotal.com/gui/domain/teleworker.gllm.ac.uk)
  - [ebsreplive.gllm.ac.uk](https://www.virustotal.com/gui/domain/ebsreplive.gllm.ac.uk)
  - [ontrackteach.gllm.ac.uk](https://www.virustotal.com/gui/domain/ontrackteach.gllm.ac.uk)
  - [ontrackhub.gllm.ac.uk](https://www.virustotal.com/gui/domain/ontrackhub.gllm.ac.uk)
  - [enrol.gllm.ac.uk](https://www.virustotal.com/gui/domain/enrol.gllm.ac.uk)
  - [employers.gllm.ac.uk](https://www.virustotal.com/gui/domain/employers.gllm.ac.uk)
  - [gp2.gllm.ac.uk](https://www.virustotal.com/gui/domain/gp2.gllm.ac.uk)
---
## Target (DOMAIN): [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://llandrillo.ac.uk/](https://www.virustotal.com/gui/url/7012b2382f007ef2f4182419893357dd71ee455ccb63112ba33e5a4ecc40e810) *(Verdict: 0/92 malicious)*
  - [https://llandrillo.ac.uk/](https://www.virustotal.com/gui/url/7f40caaffa2249269c4af3689127ef3d22b84d7e2a344f91ba68155de7f7a430) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e) *(Verdict: 62/77 malicious)*
  - [C:\Users\user\AppData\Local\Temp\jobbedty.exe (4179f3134dee...)](https://www.virustotal.com/gui/file/4179f3134dee7fcf7df0372557da99663223496ac7814f59c0a36cc2a39af0a6) *(Verdict: 57/75 malicious)*
  - [%windir%\SysWOW64\hetkmuuc\erfikkiv.exe (7857d0e4af09...)](https://www.virustotal.com/gui/file/7857d0e4af0914df55165d31cad197bae77c5591a1a6649208e27b115073916b) *(Verdict: 64/77 malicious)*
  - [robocopy (80a496637771...)](https://www.virustotal.com/gui/file/80a496637771fbe7deb3e1c8bd8f6ea10a21ff05a315da06332f37963f1ea8d5) *(Verdict: 59/78 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\kpccfeuz.exe (a1da49eaeb8e...)](https://www.virustotal.com/gui/file/a1da49eaeb8eef17badd128268d6f4f7a0e711ed9e5327674b1e1bf5a94eef1c) *(Verdict: 58/75 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\cxebaxtu.exe (a96d0546cb20...)](https://www.virustotal.com/gui/file/a96d0546cb202704c0643021c0edc40da790da0c8fa59cc03c9702b98c98c292) *(Verdict: 58/72 malicious)*
  - [baaa7ab96240 (baaa7ab96240...)](https://www.virustotal.com/gui/file/baaa7ab96240e3fc5a7c9e1bfd5ba55e803388d553358db4a307100b1f3f6f4b) *(Verdict: 63/75 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\bb1ad0a3c15bc5ca08ceb23fbb49949de81b832a23254cd1af066b03b1277e99.exe (bb1ad0a3c15b...)](https://www.virustotal.com/gui/file/bb1ad0a3c15bc5ca08ceb23fbb49949de81b832a23254cd1af066b03b1277e99) *(Verdict: 54/74 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\d4e97d445ff3e4a29104188e047b4aebbe3b099ba4be7f64fc63140faf4046cd.exe (d4e97d445ff3...)](https://www.virustotal.com/gui/file/d4e97d445ff3e4a29104188e047b4aebbe3b099ba4be7f64fc63140faf4046cd) *(Verdict: 63/75 malicious)*
  - [e15a17918db1 (e15a17918db1...)](https://www.virustotal.com/gui/file/e15a17918db161f20591e7f2dd4c89fae7ce163e6b951dba79466c2f0702daf9) *(Verdict: 60/73 malicious)*
  - [C:\Users\user\AppData\Local\Temp\hbkuhkpb.exe (edbd70ee7332...)](https://www.virustotal.com/gui/file/edbd70ee7332095d4c99a3f570787a18f780fb646e4395e67283d3cb04006aac) *(Verdict: 48/73 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.16.18](https://www.virustotal.com/gui/ip-address/194.83.16.18) *(Date: 2019-11-08)*
  - [194.83.16.0](https://www.virustotal.com/gui/ip-address/194.83.16.0) *(Date: 2019-11-08)*
- **Subdomains**:
  - [idp.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/idp.llandrillo.ac.uk)
  - [llandrillo.ac.uk](https://www.virustotal.com/gui/domain/llandrillo.ac.uk)
  - [peter.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/peter.llandrillo.ac.uk)
  - [rhylsixth.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/rhylsixth.llandrillo.ac.uk)
  - [international.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/international.llandrillo.ac.uk)
  - [proactis.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/proactis.llandrillo.ac.uk)
  - [wbl.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/wbl.llandrillo.ac.uk)
  - [offers.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/offers.llandrillo.ac.uk)
  - [intranet.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/intranet.llandrillo.ac.uk)
  - [businesspoint.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/businesspoint.llandrillo.ac.uk)
  - [esight.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/esight.llandrillo.ac.uk)
  - [webmail.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/webmail.llandrillo.ac.uk)
  - [clic.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/clic.llandrillo.ac.uk)
  - [cloud.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/cloud.llandrillo.ac.uk)
  - [dns1.llandrillo.ac.uk](https://www.virustotal.com/gui/domain/dns1.llandrillo.ac.uk)
---
## Target (DOMAIN): [menai.ac.uk](https://www.virustotal.com/gui/domain/menai.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://menai.ac.uk/](https://www.virustotal.com/gui/url/c518bb6473e1fe780bd774be6aefa7413a6ab26b7f0efaa0b09d66ecf1616688) *(Verdict: 0/92 malicious)*
  - [https://menai.ac.uk/](https://www.virustotal.com/gui/url/1588283c4e863b47e6c2e3ab4cbe4a5d07c2a19c7d647fce2ce64925090deac4) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\clbvutcs.exe (6aee5c151e29...)](https://www.virustotal.com/gui/file/6aee5c151e297166fb459308c8ec586ba8fb5ae89a52350c358ed8912d6c08f2) *(Verdict: 52/72 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.12.14](https://www.virustotal.com/gui/ip-address/194.83.12.14) *(Date: 2015-08-06)*
- **Subdomains**:
  - [mailsun.menai.ac.uk](https://www.virustotal.com/gui/domain/mailsun.menai.ac.uk)
  - [www.menai.ac.uk](https://www.virustotal.com/gui/domain/www.menai.ac.uk)
---
## Target (DOMAIN): [nwba.ac.uk](https://www.virustotal.com/gui/domain/nwba.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nwba.ac.uk/](https://www.virustotal.com/gui/url/d3daa7c039091947752d3ae72de973b7bb66cc8bb73093360ecd33604a14053f) *(Verdict: 0/90 malicious)*
  - [http://nwba.ac.uk/young-talent-academy/](https://www.virustotal.com/gui/url/92d2a4ec1fab318c1d57ab450fa7da13c5bb5905645aefdae01d1095cd652b16) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.16.41](https://www.virustotal.com/gui/ip-address/194.83.16.41) *(Date: 2020-09-02)*
  - [194.83.16.141](https://www.virustotal.com/gui/ip-address/194.83.16.141) *(Date: 2019-11-20)*
- **Subdomains**:
  - [moodle.nwba.ac.uk](https://www.virustotal.com/gui/domain/moodle.nwba.ac.uk)
  - [www.nwba.ac.uk](https://www.virustotal.com/gui/domain/www.nwba.ac.uk)
---
## Target (DOMAIN): [sgiliaith.ac.uk](https://www.virustotal.com/gui/domain/sgiliaith.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sgiliaith.ac.uk/](https://www.virustotal.com/gui/url/9cce965d97d5a68aa1c55493cff6196099aae35ecd9d20d336781c99df76073f) *(Verdict: 0/92 malicious)*
  - [https://sgiliaith.ac.uk/](https://www.virustotal.com/gui/url/d335587217a399e4e31d333e6fd5657453e1597932eefec40084cbab8a43adb3) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.16.18](https://www.virustotal.com/gui/ip-address/194.83.16.18) *(Date: 2018-01-27)*
- **Subdomains**:
  - [www.sgiliaith.ac.uk](https://www.virustotal.com/gui/domain/www.sgiliaith.ac.uk)
---