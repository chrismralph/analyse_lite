# GTI Analysis Report
Generated on: 2026-07-31 12:57:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of Educational Infrastructure

## I. Executive Summary

This report provides a threat intelligence evaluation based on aggregated VirusTotal/GTI telemetry generated on July 31, 2026. The dataset encompasses 25 target domains associated with UK educational institutions—primarily regional colleges and training entities within the Sussex and Chichester area.

### Key Intelligence Findings & Trends

1. **Root Domain Reputation & Clean Verdicts**:
   All 25 primary target domains evaluated ([bognor-training.ac.uk](https://www.virustotal.com/gui/domain/bognor-training.ac.uk), [bognor.ac.uk](https://www.virustotal.com/gui/domain/bognor.ac.uk), [bourne.ac.uk](https://www.virustotal.com/gui/domain/bourne.ac.uk), [brightonmet.ac.uk](https://www.virustotal.com/gui/domain/brightonmet.ac.uk), [brinsbury.ac.uk](https://www.virustotal.com/gui/domain/brinsbury.ac.uk), [brinsburycollege.ac.uk](https://www.virustotal.com/gui/domain/brinsburycollege.ac.uk), [brinscoll.ac.uk](https://www.virustotal.com/gui/domain/brinscoll.ac.uk), [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk), [ccgapprenticeships.ac.uk](https://www.virustotal.com/gui/domain/ccgapprenticeships.ac.uk), [ccgtraining.ac.uk](https://www.virustotal.com/gui/domain/ccgtraining.ac.uk), [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk), [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk), [chichestercollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chichestercollegegroup.ac.uk), [chigroup.ac.uk](https://www.virustotal.com/gui/domain/chigroup.ac.uk), [crawley-college.ac.uk](https://www.virustotal.com/gui/domain/crawley-college.ac.uk), [crawley.ac.uk](https://www.virustotal.com/gui/domain/crawley.ac.uk), [gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmc.ac.uk), [haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/haywardsheath.ac.uk), [hhc.ac.uk](https://www.virustotal.com/gui/domain/hhc.ac.uk), [littlehampton.ac.uk](https://www.virustotal.com/gui/domain/littlehampton.ac.uk), [midhurst.ac.uk](https://www.virustotal.com/gui/domain/midhurst.ac.uk), [nbcol.ac.uk](https://www.virustotal.com/gui/domain/nbcol.ac.uk), [northbrook-online.ac.uk](https://www.virustotal.com/gui/domain/northbrook-online.ac.uk), [northbrook.ac.uk](https://www.virustotal.com/gui/domain/northbrook.ac.uk), [northbrookcollege.ac.uk](https://www.virustotal.com/gui/domain/northbrookcollege.ac.uk), [selsey.ac.uk](https://www.virustotal.com/gui/domain/selsey.ac.uk), [sussexsurreyiot.ac.uk](https://www.virustotal.com/gui/domain/sussexsurreyiot.ac.uk), [sussexvirtualcollege.ac.uk](https://www.virustotal.com/gui/domain/sussexvirtualcollege.ac.uk), and [worthing.ac.uk](https://www.virustotal.com/gui/domain/worthing.ac.uk)) received an assessment verdict of **UNDETECTED** with a `0/91` vendor detection ratio and `NONE` severity level.

2. **Severe Malicious File Communications**:
   Despite root domain security vendor consensus being clean, 4 specific domains exhibit active historical or operational communications with highly malicious executable files:
   * [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk) is associated with 3 malicious executables scoring up to 63/75 vendor detections.
   * [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk) is linked to 2 malicious files scoring up to 60/75 vendor detections.
   * [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk) communicates with 6 malicious executables with vendor detections ranging from 27/72 to 57/75.
   * [hhc.ac.uk](https://www.virustotal.com/gui/domain/hhc.ac.uk) connects to 1 malicious executable scoring 55/73 vendor detections.

3. **Infrastructure Shared Hosting & Brand Impersonation Vectors**:
   * *Hosting Overlaps*: Multiple academic domains resolve to shared external hosting and CDN IP infrastructure, notably [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) (shared by [brightonmet.ac.uk](https://www.virustotal.com/gui/domain/brightonmet.ac.uk), [brinsbury.ac.uk](https://www.virustotal.com/gui/domain/brinsbury.ac.uk), [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk), [chigroup.ac.uk](https://www.virustotal.com/gui/domain/chigroup.ac.uk), [crawley.ac.uk](https://www.virustotal.com/gui/domain/crawley.ac.uk), [gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmc.ac.uk), [haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/haywardsheath.ac.uk), [northbrook.ac.uk](https://www.virustotal.com/gui/domain/northbrook.ac.uk), [sussexsurreyiot.ac.uk](https://www.virustotal.com/gui/domain/sussexsurreyiot.ac.uk), and [worthing.ac.uk](https://www.virustotal.com/gui/domain/worthing.ac.uk)) and [34.250.43.153](https://www.virustotal.com/gui/ip-address/34.250.43.153).
   * *Favicon Lookalike Clustering*: Target domain [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk) is correlated with 20 lookalike site files sharing identical favicon hashes, pointing to brand impersonation or credential harvesting infrastructure risks.

---

## II. Threat Actors and Campaigns

### Explicit Threat Actor and Campaign Analysis
The provided GTI dataset does **not** explicitly reference or name specific Threat Actor groups (e.g., APT designations) or named adversary campaigns. 

### Inferred Adversary Tactics and Campaign Patterns
Based strictly on the telemetry details provided in the dataset, adversary activity exhibits consistent operational patterns targeting or abusing academic endpoints and infrastructure:

1. **System Path Abuses & Staging Techniques**:
   Malicious executables communicating with [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk) and [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk) leverage localized user and system directories for staging:
   * **SysWOW64 Subdirectories**: Exploitation of pseudo-random 8-letter folder structures under `%windir%\SysWOW64\`, such as `%windir%\SysWOW64\bynegoow\wngjqdpo.exe`, `%windir%\SysWOW64\selgztun\slzldxzm.exe`, `%windir%\SysWOW64\ftwccncb\fuhdpoht.exe`, and `%windir%\SysWOW64\kybhhshg\vcobkxys.exe`.
   * **Temp Folder Execution**: Staging and payload dropping within user local temp directories (`C:\Users\<USER>\AppData\Local\Temp\` and `C:\Users\Virtual\AppData\Local\Temp\`), as seen in payloads [C:\Users\user\AppData\Local\Temp\ilrlalwc.exe (39276fa8f2d6...)](https://www.virustotal.com/gui/file/39276fa8f2d6c42bb98de1c91aeccd49e0bb7782d9b9714b15382e6d184e43cb), [C:\Users\<USER>\AppData\Local\Temp\mjuzxheb.exe (a4227bd64613...)](https://www.virustotal.com/gui/file/a4227bd64613b08e439a1cd1cc16399331a989d87c222e5c42cdfc3556981a5a), and [C:\Users\Virtual\AppData\Local\Temp\bdc64600a9726fbc06a39a1f612aca9124f5bca0c9b999a41618454bad563687.exe (bdc64600a972...)](https://www.virustotal.com/gui/file/bdc64600a9726fbc06a39a1f612aca9124f5bca0c9b999a41618454bad563687).

2. **Favicon Correlation & Visual Cloning**:
   The presence of 20 distinct files correlated with [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk) via identical favicons indicates a deliberate campaign leveraging asset replication to construct lookalike websites for phishing or rogue credential collection.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Endpoint Quarantine & Investigation**:
   * Inspect endpoints for execution from randomized `%windir%\SysWOW64\*` paths and temporary folders (`AppData\Local\Temp\*`). Kill associated tasks and isolate endpoints exhibiting network connections to [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk), [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk), [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk), or [hhc.ac.uk](https://www.virustotal.com/gui/domain/hhc.ac.uk).

2. **Network Protocol & Egress Control**:
   * Implement strict outbound filtering blocking direct socket/process connections initiated by non-standard executables toward academic host IP resolutions ([89.197.119.247](https://www.virustotal.com/gui/ip-address/89.197.119.247), [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170), [5.79.25.114](https://www.virustotal.com/gui/ip-address/5.79.25.114), [195.195.237.36](https://www.virustotal.com/gui/ip-address/195.195.237.36), [188.114.117.34](https://www.virustotal.com/gui/ip-address/188.114.117.34), [193.133.28.42](https://www.virustotal.com/gui/ip-address/193.133.28.42)).

3. **Brand Protection Takedowns**:
   * Review all 20 correlated lookalike files linked to [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk) to determine active external hostings and submit domain/hosting takedown notices.

---

### Draft YARA Rules Syntax

The following YARA rule is drafted to detect executable file artifacts and staging directory patterns identified across the target dataset:

```yara
rule Educational_Infrastructure_Communicating_Malware {
    meta:
        description = "Detects malicious executables communicating with targeted UK academic infrastructure based on GTI telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
    strings:
        $p1 = "SysWOW64\\bynegoow\\wngjqdpo.exe" ascii wide nocase
        $p2 = "SysWOW64\\selgztun\\slzldxzm.exe" ascii wide nocase
        $p3 = "SysWOW64\\ftwccncb\\fuhdpoht.exe" ascii wide nocase
        $p4 = "SysWOW64\\kybhhshg\\vcobkxys.exe" ascii wide nocase
        $p5 = "AppData\\Local\\Temp\\ilrlalwc.exe" ascii wide nocase
        $p6 = "AppData\\Local\\Temp\\mjuzxheb.exe" ascii wide nocase
        $s1 = "aiuterebbe" ascii wide
        $s2 = "8a1688d62432fb74e1f86ebef3b6c6b2" ascii wide
        $s3 = "Wextract" ascii wide
    condition:
        uint16(0) == 0x5A4D and (any of ($p*) or any of ($s*))
}
```

---

### Network Blocklist Candidates

#### Malicious Domain Candidates (Abused Host Infrastructure)
* [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk)
* [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk)
* [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk)
* [hhc.ac.uk](https://www.virustotal.com/gui/domain/hhc.ac.uk)

#### IP Address Blocklist Candidates (Historical & Current Resolutions tied to Communicating Domains)
* [89.197.119.247](https://www.virustotal.com/gui/ip-address/89.197.119.247) (Resolved by [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk) & [gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmc.ac.uk))
* [195.195.237.36](https://www.virustotal.com/gui/ip-address/195.195.237.36) (Resolved by [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk))
* [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) (Resolved by [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk) & [crawley.ac.uk](https://www.virustotal.com/gui/domain/crawley.ac.uk))
* [5.79.25.114](https://www.virustotal.com/gui/ip-address/5.79.25.114) (Resolved by [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk))
* [188.114.117.34](https://www.virustotal.com/gui/ip-address/188.114.117.34) (Resolved by [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk) & [chichestercollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chichestercollegegroup.ac.uk))
* [193.133.28.42](https://www.virustotal.com/gui/ip-address/193.133.28.42) (Resolved by [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk))
* [185.164.44.31](https://www.virustotal.com/gui/ip-address/185.164.44.31) (Resolved by [brinsbury.ac.uk](https://www.virustotal.com/gui/domain/brinsbury.ac.uk), [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk), & [chichestercollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chichestercollegegroup.ac.uk))
* [157.230.67.179](https://www.virustotal.com/gui/ip-address/157.230.67.179) (Resolved by [nbcol.ac.uk](https://www.virustotal.com/gui/domain/nbcol.ac.uk) & [northbrook.ac.uk](https://www.virustotal.com/gui/domain/northbrook.ac.uk))
* [89.197.119.235](https://www.virustotal.com/gui/ip-address/89.197.119.235) (Resolved by [nbcol.ac.uk](https://www.virustotal.com/gui/domain/nbcol.ac.uk))
* [89.197.119.231](https://www.virustotal.com/gui/ip-address/89.197.119.231) (Resolved by [northbrook.ac.uk](https://www.virustotal.com/gui/domain/northbrook.ac.uk))
* [188.39.86.167](https://www.virustotal.com/gui/ip-address/188.39.86.167) (Resolved by [northbrook.ac.uk](https://www.virustotal.com/gui/domain/northbrook.ac.uk))
* [213.131.162.135](https://www.virustotal.com/gui/ip-address/213.131.162.135) (Resolved by [northbrook-online.ac.uk](https://www.virustotal.com/gui/domain/northbrook-online.ac.uk))
* [194.83.71.220](https://www.virustotal.com/gui/ip-address/194.83.71.220) (Resolved by [gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmc.ac.uk))
* [89.197.118.72](https://www.virustotal.com/gui/ip-address/89.197.118.72) (Resolved by [gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmc.ac.uk))
* [195.195.237.159](https://www.virustotal.com/gui/ip-address/195.195.237.159) (Resolved by [gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmc.ac.uk))
* [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) (Resolved by [worthing.ac.uk](https://www.virustotal.com/gui/domain/worthing.ac.uk))
* [208.123.213.127](https://www.virustotal.com/gui/ip-address/208.123.213.127) (Resolved by [worthing.ac.uk](https://www.virustotal.com/gui/domain/worthing.ac.uk))

---

## IV. Key Threats Identified

The malicious files identified in the dataset are heavily categorized below by severity level based on VirusTotal security vendor verdicts:

### 1. Critical Severity Threats (>50 Vendor Detections)

* **[8a1688d62432fb74e1f86ebef3b6c6b2.virus (73f53ee1f427...)](https://www.virustotal.com/gui/file/73f53ee1f4275640cf613a30c28416128f1c338461fb16d5ea0e05b1403b9099)**
  * **Detection Verdict**: 63/75 malicious vendors
  * **Associated Target Domain**: [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk)
  * **Impact**: Highly detected malicious binary communicating directly with educational domain infrastructure.

* **[aiuterebbe (0eb255d093cb...)](https://www.virustotal.com/gui/file/0eb255d093cb30a4e82e38c858503c809d3fd2b88981262f4458750995137952)**
  * **Detection Verdict**: 60/75 malicious vendors
  * **Associated Target Domain**: [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk)
  * **Impact**: Executable payload establishing active communication channels with Central Sussex network endpoints.

* **[3eb259c4f7ec (3eb259c4f7ec...)](https://www.virustotal.com/gui/file/3eb259c4f7ec1124d773f7137983d5fb997cd020ce25be763ebf1f4b02bec0b2)**
  * **Detection Verdict**: 57/77 malicious vendors
  * **Associated Target Domain**: [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk)
  * **Impact**: High-verdict malicious executable communicating with target host resources.

* **[Wextract (3656f8a2d103...)](https://www.virustotal.com/gui/file/3656f8a2d103edf862b12b014646e6064bbec245abea4ecf363e6ae789c0f517)**
  * **Detection Verdict**: 57/75 malicious vendors
  * **Associated Target Domain**: [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk)
  * **Impact**: Extraction payload/dropper communicating with Chichester College domain.

* **[48112155c160 (48112155c160...)](https://www.virustotal.com/gui/file/48112155c16035e81c09c09aceb1db82cc950b5d0c3ec4fd4286843233ab82d4)**
  * **Detection Verdict**: 56/69 malicious vendors
  * **Associated Target Domain**: [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk)
  * **Impact**: High-severity malicious binary engaging in domain communications.

* **[C:\Users\Virtual\AppData\Local\Temp\bdc64600a9726fbc06a39a1f612aca9124f5bca0c9b999a41618454bad563687.exe (bdc64600a972...)](https://www.virustotal.com/gui/file/bdc64600a9726fbc06a39a1f612aca9124f5bca0c9b999a41618454bad563687)**
  * **Detection Verdict**: 55/73 malicious vendors
  * **Associated Target Domain**: [hhc.ac.uk](https://www.virustotal.com/gui/domain/hhc.ac.uk)
  * **Impact**: Executable executing out of the local virtual temp folder, establishing network traffic to `hhc.ac.uk`.

* **[%windir%\SysWOW64\bynegoow\wngjqdpo.exe (3c706ac9fc6f...)](https://www.virustotal.com/gui/file/3c706ac9fc6fc7ec7759ab7a2d77b1ef1ba73d17c2e3339cbbbdb40bf7866bca)**
  * **Detection Verdict**: 52/74 malicious vendors
  * **Associated Target Domain**: [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk)
  * **Impact**: Malicious executable utilizing system WOW64 path persistence and obfuscated folder structuring.

---

### 2. High Severity Threats (20–49 Vendor Detections)

* **[%windir%\SysWOW64\kybhhshg\vcobkxys.exe (f76118881c86...)](https://www.virustotal.com/gui/file/f76118881c86a4416a866048dbb10c0ce90802a716454087e7f8d384aec7aaab)**
  * **Detection Verdict**: 49/74 malicious vendors
  * **Associated Target Domain**: [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk)
  * **Pathing**: `%windir%\SysWOW64\kybhhshg\vcobkxys.exe`

* **[%windir%\SysWOW64\ftwccncb\fuhdpoht.exe (deb5897594cf...)](https://www.virustotal.com/gui/file/deb5897594cf71e995ceaf57cf7569fb7dd91806a7eb6e2077e98c066d77f44d)**
  * **Detection Verdict**: 47/74 malicious vendors
  * **Associated Target Domain**: [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk)
  * **Pathing**: `%windir%\SysWOW64\ftwccncb\fuhdpoht.exe`

* **[C:\Users\user\AppData\Local\Temp\ilrlalwc.exe (39276fa8f2d6...)](https://www.virustotal.com/gui/file/39276fa8f2d6c42bb98de1c91aeccd49e0bb7782d9b9714b15382e6d184e43cb)**
  * **Detection Verdict**: 44/74 malicious vendors
  * **Associated Target Domain**: [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk)
  * **Pathing**: `C:\Users\user\AppData\Local\Temp\ilrlalwc.exe`

* **[%windir%\SysWOW64\selgztun\slzldxzm.exe (890bb07432c3...)](https://www.virustotal.com/gui/file/890bb07432c3a5b88e322a1f88e1217c2abd0c492ecc614a93055de55d4c1a07)**
  * **Detection Verdict**: 43/72 malicious vendors
  * **Associated Target Domain**: [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk)
  * **Pathing**: `%windir%\SysWOW64\selgztun\slzldxzm.exe`

* **[C:\Users\<USER>\AppData\Local\Temp\mjuzxheb.exe (a4227bd64613...)](https://www.virustotal.com/gui/file/a4227bd64613b08e439a1cd1cc16399331a989d87c222e5c42cdfc3556981a5a)**
  * **Detection Verdict**: 27/72 malicious vendors
  * **Associated Target Domain**: [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk)
  * **Pathing**: `C:\Users\<USER>\AppData\Local\Temp\mjuzxheb.exe`

---

### 3. Correlated Lookalike Site Artifacts (Favicon Match Cluster)

Target domain [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk) shares visual asset hashes (favicons) with 20 identified lookalike site files:

1. [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9)
2. [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f)
3. [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40)
4. [c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136](https://www.virustotal.com/gui/file/c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136)
5. [43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103](https://www.virustotal.com/gui/file/43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103)
6. [4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4](https://www.virustotal.com/gui/file/4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4)
7. [6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175](https://www.virustotal.com/gui/file/6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175)
8. [91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9](https://www.virustotal.com/gui/file/91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9)
9. [67e701476927078d89ab0bbb39fff12d69702592a7a428237a21168a21ec1038](https://www.virustotal.com/gui/file/67e701476927078d89ab0bbb39fff12d69702592a7a428237a21168a21ec1038)
10. [b800fac7d2f0a75b17fad7009707ea49134919e48984e89815a9d24c0fa704d8](https://www.virustotal.com/gui/file/b800fac7d2f0a75b17fad7009707ea49134919e48984e89815a9d24c0fa704d8)
11. [c56ab9375b149ba1c5ee268f22b3cf6507bb47986f628391500fba38147dab28](https://www.virustotal.com/gui/file/c56ab9375b149ba1c5ee268f22b3cf6507bb47986f628391500fba38147dab28)
12. [db1a1c0d985f99689e79c14735d50b6a28dac1d5f0cba52390d63d83e5d34203](https://www.virustotal.com/gui/file/db1a1c0d985f99689e79c14735d50b6a28dac1d5f0cba52390d63d83e5d34203)
13. [b8b26708d71b4c7a5cf5311abcdfa741fee39c9f5e1383d49ca0c677fcdb03cd](https://www.virustotal.com/gui/file/b8b26708d71b4c7a5cf5311abcdfa741fee39c9f5e1383d49ca0c677fcdb03cd)
14. [a156e52d79ae432320eb985051b68e5e117323d13416144ef9d279c52ad18d24](https://www.virustotal.com/gui/file/a156e52d79ae432320eb985051b68e5e117323d13416144ef9d279c52ad18d24)
15. [a4ed3dd0dda3f0a5f9553cc39d808b36b18c3ff43d78e4cc1f33dce70d898ca8](https://www.virustotal.com/gui/file/a4ed3dd0dda3f0a5f9553cc39d808b36b18c3ff43d78e4cc1f33dce70d898ca8)
16. [ee30dfca0048544b9308f0a2c1bd020ed0b73e06248fd0c72a67caeda3e96003](https://www.virustotal.com/gui/file/ee30dfca0048544b9308f0a2c1bd020ed0b73e06248fd0c72a67caeda3e96003)
17. [c0f930a722a16df986923bf419081d1090f9476a7287c8b655ab36ffc08064cb](https://www.virustotal.com/gui/file/c0f930a722a16df986923bf419081d1090f9476a7287c8b655ab36ffc08064cb)
18. [948ee1d9e0df1dc678f420239fddce99e0268978e65502d0ec31615b0a57b29a](https://www.virustotal.com/gui/file/948ee1d9e0df1dc678f420239fddce99e0268978e65502d0ec31615b0a57b29a)
19. [e6bedf92937dc82ee74adc08487908be984023f28f0536ae95ecdf10736dbce6](https://www.virustotal.com/gui/file/e6bedf92937dc82ee74adc08487908be984023f28f0536ae95ecdf10736dbce6)
20. [ef1955ae757c8b966c83248350331bd3a30f658ced11f387f8ebf05ab3368629](https://www.virustotal.com/gui/file/ef1955ae757c8b966c83248350331bd3a30f658ced11f387f8ebf05ab3368629)

---

## V. Undetected/Benign Observations

### 1. Verified Benign Communicating Document Artifacts
Two legitimate PDF prospectuses were evaluated within the dataset communicating with college web servers. Both files returned **0/74** vendor verdicts and are verified as non-malicious operational assets:

* **[/docs/default-source/downloads/course-guides/haywardsheathcollegeprospectus2223.pdf (aa610c022ccc...)](https://www.virustotal.com/gui/file/aa610c022ccca54849256356690b1a9b559b79f229c72aa23e0c4bd2f99703e8)**
  * **Verdict**: 0/74 malicious
  * **Associated Target Domain**: [haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/haywardsheath.ac.uk)
  * **Description**: Haywards Heath College Prospectus document file.

* **[/docs/default-source/downloads/course-guides/worthingprospectus.pdf (c494bea5c089...)](https://www.virustotal.com/gui/file/c494bea5c089f6c6c3b50859f3c7236b2af62bee1a44f84d0eeb909f8320f3ef)**
  * **Verdict**: 0/74 malicious
  * **Associated Target Domain**: [worthing.ac.uk](https://www.virustotal.com/gui/domain/worthing.ac.uk)
  * **Description**: Worthing College Prospectus document file.

### 2. Verified Clean Institutional URLs and Subdomains
All HTTP and HTTPS web endpoints evaluated across the dataset received clean vendor verdicts:

* **[brightonmet.ac.uk](https://www.virustotal.com/gui/domain/brightonmet.ac.uk)**: Web links [https://www.brightonmet.ac.uk/](https://www.virustotal.com/gui/url/3312a3ff9b0c60e23cdae66fbb3558b3bafa94f1ba0b8b82c964555b930b8ea2) (0/91), [http://www.brightonmet.ac.uk/](https://www.virustotal.com/gui/url/1e87340596282310bae97091bb457389cdcf52a03afccd93947e7e6f66d45296) (0/97), and [http://brightonmet.ac.uk/](https://www.virustotal.com/gui/url/b7fca38bfdc8ded59254e6efa8b728ac75d60cda2f2ba6c6869111c68084a792) (0/97). Subdomains include [link.brightonmet.ac.uk](https://www.virustotal.com/gui/domain/link.brightonmet.ac.uk), [marketing.brightonmet.ac.uk](https://www.virustotal.com/gui/domain/marketing.brightonmet.ac.uk), and [www.brightonmet.ac.uk](https://www.virustotal.com/gui/domain/www.brightonmet.ac.uk).
* **[brinsbury.ac.uk](https://www.virustotal.com/gui/domain/brinsbury.ac.uk)**: Web links [http://www.brinsbury.ac.uk/](https://www.virustotal.com/gui/url/1696a11bbd34c3469d178b28826a537926c7c6e8ae5a0567e914b076f96e2f7e) (0/92), [http://brinsbury.ac.uk/](https://www.virustotal.com/gui/url/5af23649187d9a4000b4a8a6e510c70d2f693a0139a8fdf22fb365af611809e9) (0/98), [https://www.brinsbury.ac.uk/](https://www.virustotal.com/gui/url/4495def804033cb7ffb5bc6dc92689ac438eec346771ef29c381c9bad0163fe3) (0/97), and [https://brinsbury.ac.uk/](https://www.virustotal.com/gui/url/63c1538f2d7e6c96612c693e770454f6c85b4bafbb07a3f6ebca0416ae94e4a3) (0/94).
* **[brinsburycollege.ac.uk](https://www.virustotal.com/gui/domain/brinsburycollege.ac.uk)**: Web link [http://brinsburycollege.ac.uk/](https://www.virustotal.com/gui/url/b61959d2e22699cc664f73f91ed88345db11794ea578abf8676b4863bd00e647) (0/96).
* **[ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk)**: Web links [http://ccb.ac.uk/](https://www.virustotal.com/gui/url/549d9f7c974a67a5347d68e4e07d7eaed4ed8318642645cb3d2d5e484f94c585) (0/92) and [https://ccb.ac.uk/](https://www.virustotal.com/gui/url/7484e6f4b63f86f50006ab6003df15a8ef6b4a4fe2499635738e51143804c8f3) (0/92). Subdomains evaluated include [ezproxy.ccb.ac.uk](https://www.virustotal.com/gui/domain/ezproxy.ccb.ac.uk), [alumni.ccb.ac.uk](https://www.virustotal.com/gui/domain/alumni.ccb.ac.uk), [alumni2.ccb.ac.uk](https://www.virustotal.com/gui/domain/alumni2.ccb.ac.uk), [cityapprenticeships.ccb.ac.uk](https://www.virustotal.com/gui/domain/cityapprenticeships.ccb.ac.uk), [cityblog.ccb.ac.uk](https://www.virustotal.com/gui/domain/cityblog.ccb.ac.uk), [elearning.ccb.ac.uk](https://www.virustotal.com/gui/domain/elearning.ccb.ac.uk), [etrackr.ccb.ac.uk](https://www.virustotal.com/gui/domain/etrackr.ccb.ac.uk), [groupwise.ccb.ac.uk](https://www.virustotal.com/gui/domain/groupwise.ccb.ac.uk), [gwweb.ccb.ac.uk](https://www.virustotal.com/gui/domain/gwweb.ccb.ac.uk), [jobs.ccb.ac.uk](https://www.virustotal.com/gui/domain/jobs.ccb.ac.uk), [libcat.ccb.ac.uk](https://www.virustotal.com/gui/domain/libcat.ccb.ac.uk), [mktgmail.ccb.ac.uk](https://www.virustotal.com/gui/domain/mktgmail.ccb.ac.uk), [oservices.ccb.ac.uk](https://www.virustotal.com/gui/domain/oservices.ccb.ac.uk), [ptweb0.ccb.ac.uk](https://www.virustotal.com/gui/domain/ptweb0.ccb.ac.uk), and [cloudapps.ccb.ac.uk](https://www.virustotal.com/gui/domain/cloudapps.ccb.ac.uk).
* **[centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk)**: Web links [http://centralsussex.ac.uk/](https://www.virustotal.com/gui/url/2705f79f514f4b3bc05682d8356e4a6c8b99039247e8b15d5bf13eaf433df817) (0/92) and [https://centralsussex.ac.uk/](https://www.virustotal.com/gui/url/cde4de3494d96b31dff83dc37659ff61059279019a8b0886c17c8a826db4ca54) (0/92). Subdomains include [sip.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/sip.centralsussex.ac.uk), [autodiscover.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.centralsussex.ac.uk), [news.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/news.centralsussex.ac.uk), [enterpriseregistration.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.centralsussex.ac.uk), [enterpriseenrollment.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.centralsussex.ac.uk), [localhost.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/localhost.centralsussex.ac.uk), [msoid.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/msoid.centralsussex.ac.uk), [lyncdiscover.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.centralsussex.ac.uk), [cscwebservices.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/cscwebservices.centralsussex.ac.uk), [filter1.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/filter1.centralsussex.ac.uk), [filter2.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/filter2.centralsussex.ac.uk), [hhbooking.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/hhbooking.centralsussex.ac.uk), [ilp.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/ilp.centralsussex.ac.uk), and [jobs.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/jobs.centralsussex.ac.uk).
* **[chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk)**: Evaluated 15 web links including [https://estore.chichester.ac.uk/](https://www.virustotal.com/gui/url/04076dd8559927792cbffb71861b93e9bcdf6a7bf9772d37640813ca98a3e3fc) (0/92), [https://www.chichester.ac.uk/](https://www.virustotal.com/gui/url/815ec83992039674034b6959f4dde12cef371152948d33e7c6926fbb88988599) (0/92), [http://chichester.ac.uk/](https://www.virustotal.com/gui/url/355046fb6587318b80cd11516040212beeb4b9058f9d87ec944756f7bc8b8bc7) (0/92), [https://chichester.ac.uk/content/privacy-policy](https://www.virustotal.com/gui/url/d8b803b51c9df66f1eeb202d2977703519f6151ccec015c2e32e2389b50109c8) (0/93), [https://ccgonline.chichester.ac.uk/](https://www.virustotal.com/gui/url/34ab314040ac3cbd15bcfc2b591fdf0039a5e86ebd5276765661fb5446f51a20) (0/93), [http://www.chichester.ac.uk/](https://www.virustotal.com/gui/url/1cf57b226850cccd9a6caf24c688357961bfb82429e5e812b05ab1e74c18bcbd) (0/95), [https://chichester.ac.uk/](https://www.virustotal.com/gui/url/c267f3d9c160522c2e62d13f23a335b524c4c7b2a7b8ff6c0a223ac9e78fbe72) (0/92), [http://ccgonline.chichester.ac.uk/](https://www.virustotal.com/gui/url/6445109b66234f63a9bf6b1f8bc08553e713e974c8fecc420fbe296484fda57c) (0/94), [http://WAT50122984@stu.chichester.ac.uk/](https://www.virustotal.com/gui/url/0ae5872caea8c6e4a93db6cf1fa24545c92f6382ae7d8ba74252ff820f04cae1) (0/98), [https://s3tutor.chichester.ac.uk/](https://www.virustotal.com/gui/url/e70ae1aff9fe8442c9ab9d13154cd687a1f32bd0ffc016e78cf3fc74495ac886) (0/97), [https://lsg.chichester.ac.uk/](https://www.virustotal.com/gui/url/6d38fd7feb827793c61cb40c8dd92495bba3fee9ee42f408e7a70df197941a89) (0/97), [https://chichester.ac.uk/content/why-hire-apprentice](https://www.virustotal.com/gui/url/cdc3b16ecef87ca509efea20ce234b14a3d15da6683e475ec4444b67b304bb64) (0/92), [https://chichester.ac.uk/news/coronavirus-latest-update-6-march-2020](https://www.virustotal.com/gui/url/16356512b8734999222cfa3513e5af63c74677f18559d1860003ce9354c0f352) (0/76), [https://chichester.ac.uk/jobs](https://www.virustotal.com/gui/url/d817b59e682a253db26c79713a8695687124f5c7419de5a2170a6c90650e07bf) (0/72), and [https://chichester.ac.uk/content/apprenticeship-vacancies](https://www.virustotal.com/gui/url/703f22a96f2db00b422cb023eb583bcb95cc0d1652bcdde8573ec7e02757244b) (0/71). Associated subdomains include [link.chichester.ac.uk](https://www.virustotal.com/gui/domain/link.chichester.ac.uk), [marketing.chichester.ac.uk](https://www.virustotal.com/gui/domain/marketing.chichester.ac.uk), [sportscentrebookings.chichester.ac.uk](https://www.virustotal.com/gui/domain/sportscentrebookings.chichester.ac.uk), [prosolution.chichester.ac.uk](https://www.virustotal.com/gui/domain/prosolution.chichester.ac.uk), [he-openday.chichester.ac.uk](https://www.virustotal.com/gui/domain/he-openday.chichester.ac.uk), [enterpriseenrollment.chichester.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.chichester.ac.uk), [lyncdiscover.chichester.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.chichester.ac.uk), [enterpriseregistration.chichester.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.chichester.ac.uk), [linux.chichester.ac.uk](https://www.virustotal.com/gui/domain/linux.chichester.ac.uk), [sharepoint.chichester.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.chichester.ac.uk), [msoid.chichester.ac.uk](https://www.virustotal.com/gui/domain/msoid.chichester.ac.uk), [localhost.chichester.ac.uk](https://www.virustotal.com/gui/domain/localhost.chichester.ac.uk), [sip.chichester.ac.uk](https://www.virustotal.com/gui/domain/sip.chichester.ac.uk), [applications.chichester.ac.uk](https://www.virustotal.com/gui/domain/applications.chichester.ac.uk), and [kx.chichester.ac.uk](https://www.virustotal.com/gui/domain/kx.chichester.ac.uk).
* **[chichestercollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chichestercollegegroup.ac.uk)**: Web links [https://chichestercollegegroup.ac.uk/](https://www.virustotal.com/gui/url/e44fc9d7dd8831502828e3c00e07204adf22bea65259663a329c7adc91d91811) (0/72) and [http://chichestercollegegroup.ac.uk/](https://www.virustotal.com/gui/url/9256667b694484e280e07b48f223120f9b634d32fd801444eae205702a13ce7c) (0/71). Subdomains include [www.chichestercollegegroup.ac.uk](https://www.virustotal.com/gui/domain/www.chichestercollegegroup.ac.uk) and [chichestercollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chichestercollegegroup.ac.uk).
* **[chigroup.ac.uk](https://www.virustotal.com/gui/domain/chigroup.ac.uk)**: Web links [https://applicationtracker.chigroup.ac.uk/](https://www.virustotal.com/gui/url/54c6171b507de8df13f06fbfa4f3d84cc00a7c1e7511757791d58f51961373e0) (0/92), [https://www.chigroup.ac.uk/](https://www.virustotal.com/gui/url/8a61647cebabb0aa06a99fdc43d60e1e6c00fe7c445a3f862d33aad1e14cfc82) (0/91), [http://www.chigroup.ac.uk/](https://www.virustotal.com/gui/url/cd97f4e3cf082cf7a92b059447628ed6fe76b20c34242ef9feea635553f91727) (0/97), [http://careers.chigroup.ac.uk/](https://www.virustotal.com/gui/url/68ed2c90872add6d32496c5bb1693b26cc0f4725e183dffd977174f8e3ef41b2) (0/98), and [http://chigroup.ac.uk/](https://www.virustotal.com/gui/url/e0f86608fdc34dae13648eff9e10d792e4442ccd01b0f2e044965736ad01212a) (0/97). Subdomains include [myexamresults.chigroup.ac.uk](https://www.virustotal.com/gui/domain/myexamresults.chigroup.ac.uk), [candidate.chigroup.ac.uk](https://www.virustotal.com/gui/domain/candidate.chigroup.ac.uk), [recruiter.chigroup.ac.uk](https://www.virustotal.com/gui/domain/recruiter.chigroup.ac.uk), [apply.chigroup.ac.uk](https://www.virustotal.com/gui/domain/apply.chigroup.ac.uk), [link.chigroup.ac.uk](https://www.virustotal.com/gui/domain/link.chigroup.ac.uk), [marketing.chigroup.ac.uk](https://www.virustotal.com/gui/domain/marketing.chigroup.ac.uk), [careers.chigroup.ac.uk](https://www.virustotal.com/gui/domain/careers.chigroup.ac.uk), [media.chigroup.ac.uk](https://www.virustotal.com/gui/domain/media.chigroup.ac.uk), [applicationtracker.chigroup.ac.uk](https://www.virustotal.com/gui/domain/applicationtracker.chigroup.ac.uk), [catalogue.chigroup.ac.uk](https://www.virustotal.com/gui/domain/catalogue.chigroup.ac.uk), [estates.chigroup.ac.uk](https://www.virustotal.com/gui/domain/estates.chigroup.ac.uk), [collegeconnect.chigroup.ac.uk](https://www.virustotal.com/gui/domain/collegeconnect.chigroup.ac.uk), and [www.chigroup.ac.uk](https://www.virustotal.com/gui/domain/www.chigroup.ac.uk).
* **[crawley.ac.uk](https://www.virustotal.com/gui/domain/crawley.ac.uk)**: Web links [https://crawley.ac.uk/](https://www.virustotal.com/gui/url/ffb7c895398880efc36a66f7471a0814a72c4a0abacb65584161fee4832a272d) (0/91), [https://www.crawley.ac.uk/](https://www.virustotal.com/gui/url/4cee7ec5f51b8b31a10f0e0bbfa2031cebe59307743375ad06e6377e173edc9a) (0/95), [http://www.crawley.ac.uk/](https://www.virustotal.com/gui/url/ea8bc43189f71f617aa0929a8b7c35adf6e64e00d464db86fd8b1381b60f8d94) (0/97), and [http://crawley.ac.uk/](https://www.virustotal.com/gui/url/ff9b0cbef2b48632f32aac4ac26185db1b4d8ff19f8c0992a2d2a123e9e0a7c4) (0/96). Subdomains include [link.crawley.ac.uk](https://www.virustotal.com/gui/domain/link.crawley.ac.uk), [crawley.ac.uk](https://www.virustotal.com/gui/domain/crawley.ac.uk), [marketing.crawley.ac.uk](https://www.virustotal.com/gui/domain/marketing.crawley.ac.uk), [he-openday.crawley.ac.uk](https://www.virustotal.com/gui/domain/he-openday.crawley.ac.uk), [fg.crawley.ac.uk](https://www.virustotal.com/gui/domain/fg.crawley.ac.uk), [mail.crawley.ac.uk](https://www.virustotal.com/gui/domain/mail.crawley.ac.uk), [email.crawley.ac.uk](https://www.virustotal.com/gui/domain/email.crawley.ac.uk), [remote.crawley.ac.uk](https://www.virustotal.com/gui/domain/remote.crawley.ac.uk), [shib-idp.crawley.ac.uk](https://www.virustotal.com/gui/domain/shib-idp.crawley.ac.uk), [onlineservices.crawley.ac.uk](https://www.virustotal.com/gui/domain/onlineservices.crawley.ac.uk), and [www.crawley.ac.uk](https://www.virustotal.com/gui/domain/www.crawley.ac.uk).
* **[gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmc.ac.uk)**: Web links [https://gbmc.ac.uk/](https://www.virustotal.com/gui/url/bf0cc7fe1a49834e996aa40c22a487041b65901ca645fdd3d45cf94bd6a34991) (0/92), [http://gbmc.ac.uk/](https://www.virustotal.com/gui/url/10dff115806de021f7c3aceb2fd673bb3918e585daadf27eca0fac35c713ab37) (0/93), [https://jobs.gbmc.ac.uk/](https://www.virustotal.com/gui/url/131e8513ae0809d79f0af26086b5c032c5e18168495f14b42e07e6f24f769e26) (0/95), and [http://www.gbmc.ac.uk/](https://www.virustotal.com/gui/url/53928d1cb81a3e3a94501d1398d6d30961b32e3965f935bf5fd87d8d3e308921) (0/95). Subdomains include [wd-r-eduroam01.gbmc.ac.uk](https://www.virustotal.com/gui/domain/wd-r-eduroam01.gbmc.ac.uk), [gbmetremote.gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmetremote.gbmc.ac.uk), [hub.gbmc.ac.uk](https://www.virustotal.com/gui/domain/hub.gbmc.ac.uk), [webaccess.gbmc.ac.uk](https://www.virustotal.com/gui/domain/webaccess.gbmc.ac.uk), [gbmetportal.gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmetportal.gbmc.ac.uk), [gbmetremote2.gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmetremote2.gbmc.ac.uk), [portal.gbmc.ac.uk](https://www.virustotal.com/gui/domain/portal.gbmc.ac.uk), [ontrackprospect.gbmc.ac.uk](https://www.virustotal.com/gui/domain/ontrackprospect.gbmc.ac.uk), [elearning.gbmc.ac.uk](https://www.virustotal.com/gui/domain/elearning.gbmc.ac.uk), [mail.gbmc.ac.uk](https://www.virustotal.com/gui/domain/mail.gbmc.ac.uk), [news.gbmc.ac.uk](https://www.virustotal.com/gui/domain/news.gbmc.ac.uk), [jobs.gbmc.ac.uk](https://www.virustotal.com/gui/domain/jobs.gbmc.ac.uk), [enrolment.gbmc.ac.uk](https://www.virustotal.com/gui/domain/enrolment.gbmc.ac.uk), and [www.gbmc.ac.uk](https://www.virustotal.com/gui/domain/www.gbmc.ac.uk).
* **[haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/haywardsheath.ac.uk)**: Web links [http://haywardsheath.ac.uk/](https://www.virustotal.com/gui/url/49e5469f2b8ff76bc319c135f5f53c1b0ffe0fcc9df6c5bdce9aefd097ac787e) (0/92), [https://www.haywardsheath.ac.uk/](https://www.virustotal.com/gui/url/852ec75d917fbbc9f2bda0309f3c60c419830631d1ea58c81fa4043bec7ecfea) (0/91), [http://www.haywardsheath.ac.uk/](https://www.virustotal.com/gui/url/ecebcc66ce7d5d265c320b4f9f21361999d11db16a6a2c6b8520bd5e7f40874c) (0/97), and [https://haywardsheath.ac.uk/](https://www.virustotal.com/gui/url/506d3fd794458720b4a5a69cfb4cddaab8a254bc1458da75637e1f4cf849e13f) (0/93). Subdomains include [link.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/link.haywardsheath.ac.uk), [marketing.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/marketing.haywardsheath.ac.uk), [hh-chiradius3.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/hh-chiradius3.haywardsheath.ac.uk), [sip.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/sip.haywardsheath.ac.uk), [onedrive.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/onedrive.haywardsheath.ac.uk), [idp.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/idp.haywardsheath.ac.uk), and [www.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/www.haywardsheath.ac.uk).
* **[northbrook.ac.uk](https://www.virustotal.com/gui/domain/northbrook.ac.uk)**: Web links [http://northbrook.ac.uk/](https://www.virustotal.com/gui/url/8fea596e0fd729969e116dd594d54ba01e657cda3a144ceb18c6358b41648d45) (0/92), [https://northbrook.ac.uk/](https://www.virustotal.com/gui/url/779741f1a3eccfb1b5d56557cd183817e8a85f71ac0a4ab2c767139eddd0a0eb) (0/92), [https://www.northbrook.ac.uk/](https://www.virustotal.com/gui/url/cf467fe97852cc57a6be6653bde89bce116a40874d88e574f215b764d1e18d28) (0/98), [http://www.northbrook.ac.uk/](https://www.virustotal.com/gui/url/33ab9ceb9107f51f16ec60563e2111401ce79a75702aa58fe5614049e54a2e42) (0/97), and [http://northbrook.ac.uk/wex/](https://www.virustotal.com/gui/url/56d2ec4aff7b958e9597995a315e0d7b4b6f2347725cf2151fcb83d8bc7124e8) (0/90). Subdomains include [link.northbrook.ac.uk](https://www.virustotal.com/gui/domain/link.northbrook.ac.uk), [marketing.northbrook.ac.uk](https://www.virustotal.com/gui/domain/marketing.northbrook.ac.uk), [edit.northbrook.ac.uk](https://www.virustotal.com/gui/domain/edit.northbrook.ac.uk), [ftp.northbrook.ac.uk](https://www.virustotal.com/gui/domain/ftp.northbrook.ac.uk), [mail.northbrook.ac.uk](https://www.virustotal.com/gui/domain/mail.northbrook.ac.uk), [jobs.northbrook.ac.uk](https://www.virustotal.com/gui/domain/jobs.northbrook.ac.uk), [learners.northbrook.ac.uk](https://www.virustotal.com/gui/domain/learners.northbrook.ac.uk), [my.northbrook.ac.uk](https://www.virustotal.com/gui/domain/my.northbrook.ac.uk), and [www.northbrook.ac.uk](https://www.virustotal.com/gui/domain/www.northbrook.ac.uk).
* **[northbrookcollege.ac.uk](https://www.virustotal.com/gui/domain/northbrookcollege.ac.uk)**: Web link [http://northbrookcollege.ac.uk/](https://www.virustotal.com/gui/url/872c71122509fa8d11da13aa5a436d5253cc2a7e8ed4751c4bc091b4c3fe02bc) (0/71).
* **[sussexsurreyiot.ac.uk](https://www.virustotal.com/gui/domain/sussexsurreyiot.ac.uk)**: Web links [http://www.sussexsurreyiot.ac.uk/](https://www.virustotal.com/gui/url/08de0d31649b48e415a28074b5279dcb79f6a09e40df3fd119c55f2f067f7720) (0/92) and [https://www.sussexsurreyiot.ac.uk/](https://www.virustotal.com/gui/url/be3f6d4113ddb55f9bf15d32f4b12cf294ee3abad6a79a73b59004ac98120665) (0/92). Subdomains include [link.sussexsurreyiot.ac.uk](https://www.virustotal.com/gui/domain/link.sussexsurreyiot.ac.uk), [marketing.sussexsurreyiot.ac.uk](https://www.virustotal.com/gui/domain/marketing.sussexsurreyiot.ac.uk), and [www.sussexsurreyiot.ac.uk](https://www.virustotal.com/gui/domain/www.sussexsurreyiot.ac.uk).
* **[worthing.ac.uk](https://www.virustotal.com/gui/domain/worthing.ac.uk)**: Web links [https://www.worthing.ac.uk/](https://www.virustotal.com/gui/url/de89af2ff8d64cfeadbf9d0f0e7031f28a2efe23ffa83acfe7360142779d8158) (0/92), [https://worthing.ac.uk/](https://www.virustotal.com/gui/url/5554b669b0823b1276cab29d5ed2f6076502bb9f4fa849dcfdefe15c77c5bd4b) (0/92), [http://www.worthing.ac.uk/](https://www.virustotal.com/gui/url/5bc3ea74eb0b810122469ef83e989377042feb1a3ca583aca488d6c465d9ea01) (0/94), and [http://worthing.ac.uk/](https://www.virustotal.com/gui/url/6e8a7c975e91f05c06f4074e6617eb5b88545c44197c6177bad30333879ce8a5) (0/92). Subdomains include [link.worthing.ac.uk](https://www.virustotal.com/gui/domain/link.worthing.ac.uk), [marketing.worthing.ac.uk](https://www.virustotal.com/gui/domain/marketing.worthing.ac.uk), [m.worthing.ac.uk](https://www.virustotal.com/gui/domain/m.worthing.ac.uk), [fg.worthing.ac.uk](https://www.virustotal.com/gui/domain/fg.worthing.ac.uk), [moodlewfe.worthing.ac.uk](https://www.virustotal.com/gui/domain/moodlewfe.worthing.ac.uk), [remote.worthing.ac.uk](https://www.virustotal.com/gui/domain/remote.worthing.ac.uk), [mail.worthing.ac.uk](https://www.virustotal.com/gui/domain/mail.worthing.ac.uk), [recruitment.worthing.ac.uk](https://www.virustotal.com/gui/domain/recruitment.worthing.ac.uk), [sts.worthing.ac.uk](https://www.virustotal.com/gui/domain/sts.worthing.ac.uk), [students.worthing.ac.uk](https://www.virustotal.com/gui/domain/students.worthing.ac.uk), [wcradius.worthing.ac.uk](https://www.virustotal.com/gui/domain/wcradius.worthing.ac.uk), [systems.worthing.ac.uk](https://www.virustotal.com/gui/domain/systems.worthing.ac.uk), [moodle.worthing.ac.uk](https://www.virustotal.com/gui/domain/moodle.worthing.ac.uk), and [www.worthing.ac.uk](https://www.virustotal.com/gui/domain/www.worthing.ac.uk).

---

## Target (DOMAIN): [bognor-training.ac.uk](https://www.virustotal.com/gui/domain/bognor-training.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bognor.ac.uk](https://www.virustotal.com/gui/domain/bognor.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bourne.ac.uk](https://www.virustotal.com/gui/domain/bourne.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [brightonmet.ac.uk](https://www.virustotal.com/gui/domain/brightonmet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.brightonmet.ac.uk/](https://www.virustotal.com/gui/url/3312a3ff9b0c60e23cdae66fbb3558b3bafa94f1ba0b8b82c964555b930b8ea2) *(Verdict: 0/91 malicious)*
  - [http://www.brightonmet.ac.uk/](https://www.virustotal.com/gui/url/1e87340596282310bae97091bb457389cdcf52a03afccd93947e7e6f66d45296) *(Verdict: 0/97 malicious)*
  - [http://brightonmet.ac.uk/](https://www.virustotal.com/gui/url/b7fca38bfdc8ded59254e6efa8b728ac75d60cda2f2ba6c6869111c68084a792) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-09-15)*
- **Subdomains**:
  - [link.brightonmet.ac.uk](https://www.virustotal.com/gui/domain/link.brightonmet.ac.uk)
  - [marketing.brightonmet.ac.uk](https://www.virustotal.com/gui/domain/marketing.brightonmet.ac.uk)
  - [www.brightonmet.ac.uk](https://www.virustotal.com/gui/domain/www.brightonmet.ac.uk)
---
## Target (DOMAIN): [brinsbury.ac.uk](https://www.virustotal.com/gui/domain/brinsbury.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.brinsbury.ac.uk/](https://www.virustotal.com/gui/url/1696a11bbd34c3469d178b28826a537926c7c6e8ae5a0567e914b076f96e2f7e) *(Verdict: 0/92 malicious)*
  - [http://brinsbury.ac.uk/](https://www.virustotal.com/gui/url/5af23649187d9a4000b4a8a6e510c70d2f693a0139a8fdf22fb365af611809e9) *(Verdict: 0/98 malicious)*
  - [https://www.brinsbury.ac.uk/](https://www.virustotal.com/gui/url/4495def804033cb7ffb5bc6dc92689ac438eec346771ef29c381c9bad0163fe3) *(Verdict: 0/97 malicious)*
  - [https://brinsbury.ac.uk/](https://www.virustotal.com/gui/url/63c1538f2d7e6c96612c693e770454f6c85b4bafbb07a3f6ebca0416ae94e4a3) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-05-21)*
  - [13.248.238.78](https://www.virustotal.com/gui/ip-address/13.248.238.78) *(Date: 2023-12-01)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2021-07-16)*
  - [34.250.43.153](https://www.virustotal.com/gui/ip-address/34.250.43.153) *(Date: 2020-03-30)*
  - [185.164.44.31](https://www.virustotal.com/gui/ip-address/185.164.44.31) *(Date: 2019-11-29)*
- **Subdomains**:
  - [link.brinsbury.ac.uk](https://www.virustotal.com/gui/domain/link.brinsbury.ac.uk)
  - [marketing.brinsbury.ac.uk](https://www.virustotal.com/gui/domain/marketing.brinsbury.ac.uk)
  - [www.brinsbury.ac.uk](https://www.virustotal.com/gui/domain/www.brinsbury.ac.uk)
  - [brinsbury.ac.uk](https://www.virustotal.com/gui/domain/brinsbury.ac.uk)
---
## Target (DOMAIN): [brinsburycollege.ac.uk](https://www.virustotal.com/gui/domain/brinsburycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://brinsburycollege.ac.uk/](https://www.virustotal.com/gui/url/b61959d2e22699cc664f73f91ed88345db11794ea578abf8676b4863bd00e647) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [brinscoll.ac.uk](https://www.virustotal.com/gui/domain/brinscoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ccb.ac.uk](https://www.virustotal.com/gui/domain/ccb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ccb.ac.uk/](https://www.virustotal.com/gui/url/549d9f7c974a67a5347d68e4e07d7eaed4ed8318642645cb3d2d5e484f94c585) *(Verdict: 0/92 malicious)*
  - [https://ccb.ac.uk/](https://www.virustotal.com/gui/url/7484e6f4b63f86f50006ab6003df15a8ef6b4a4fe2499635738e51143804c8f3) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [%windir%\SysWOW64\bynegoow\wngjqdpo.exe (3c706ac9fc6f...)](https://www.virustotal.com/gui/file/3c706ac9fc6fc7ec7759ab7a2d77b1ef1ba73d17c2e3339cbbbdb40bf7866bca) *(Verdict: 52/74 malicious)*
  - [48112155c160 (48112155c160...)](https://www.virustotal.com/gui/file/48112155c16035e81c09c09aceb1db82cc950b5d0c3ec4fd4286843233ab82d4) *(Verdict: 56/69 malicious)*
  - [8a1688d62432fb74e1f86ebef3b6c6b2.virus (73f53ee1f427...)](https://www.virustotal.com/gui/file/73f53ee1f4275640cf613a30c28416128f1c338461fb16d5ea0e05b1403b9099) *(Verdict: 63/75 malicious)*
- **IP / Domain Resolutions**:
  - [89.197.119.247](https://www.virustotal.com/gui/ip-address/89.197.119.247) *(Date: 2019-11-18)*
  - [195.195.237.36](https://www.virustotal.com/gui/ip-address/195.195.237.36) *(Date: 2014-07-16)*
- **Subdomains**:
  - [ezproxy.ccb.ac.uk](https://www.virustotal.com/gui/domain/ezproxy.ccb.ac.uk)
  - [alumni.ccb.ac.uk](https://www.virustotal.com/gui/domain/alumni.ccb.ac.uk)
  - [alumni2.ccb.ac.uk](https://www.virustotal.com/gui/domain/alumni2.ccb.ac.uk)
  - [cityapprenticeships.ccb.ac.uk](https://www.virustotal.com/gui/domain/cityapprenticeships.ccb.ac.uk)
  - [cityblog.ccb.ac.uk](https://www.virustotal.com/gui/domain/cityblog.ccb.ac.uk)
  - [elearning.ccb.ac.uk](https://www.virustotal.com/gui/domain/elearning.ccb.ac.uk)
  - [etrackr.ccb.ac.uk](https://www.virustotal.com/gui/domain/etrackr.ccb.ac.uk)
  - [groupwise.ccb.ac.uk](https://www.virustotal.com/gui/domain/groupwise.ccb.ac.uk)
  - [gwweb.ccb.ac.uk](https://www.virustotal.com/gui/domain/gwweb.ccb.ac.uk)
  - [jobs.ccb.ac.uk](https://www.virustotal.com/gui/domain/jobs.ccb.ac.uk)
  - [libcat.ccb.ac.uk](https://www.virustotal.com/gui/domain/libcat.ccb.ac.uk)
  - [mktgmail.ccb.ac.uk](https://www.virustotal.com/gui/domain/mktgmail.ccb.ac.uk)
  - [oservices.ccb.ac.uk](https://www.virustotal.com/gui/domain/oservices.ccb.ac.uk)
  - [ptweb0.ccb.ac.uk](https://www.virustotal.com/gui/domain/ptweb0.ccb.ac.uk)
  - [cloudapps.ccb.ac.uk](https://www.virustotal.com/gui/domain/cloudapps.ccb.ac.uk)
---
## Target (DOMAIN): [ccgapprenticeships.ac.uk](https://www.virustotal.com/gui/domain/ccgapprenticeships.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [34.250.43.153](https://www.virustotal.com/gui/ip-address/34.250.43.153) *(Date: 2020-05-12)*
- **Subdomains**:
  - [www.ccgapprenticeships.ac.uk](https://www.virustotal.com/gui/domain/www.ccgapprenticeships.ac.uk)
---
## Target (DOMAIN): [ccgtraining.ac.uk](https://www.virustotal.com/gui/domain/ccgtraining.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [151.139.128.11](https://www.virustotal.com/gui/ip-address/151.139.128.11) *(Date: 2021-09-13)*
  - [34.250.43.153](https://www.virustotal.com/gui/ip-address/34.250.43.153) *(Date: 2020-06-24)*
- **Subdomains**:
  - [www.ccgtraining.ac.uk](https://www.virustotal.com/gui/domain/www.ccgtraining.ac.uk)
---
## Target (DOMAIN): [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9) (Type: FILE)
  - [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f) (Type: FILE)
  - [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40) (Type: FILE)
  - [c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136](https://www.virustotal.com/gui/file/c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136) (Type: FILE)
  - [43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103](https://www.virustotal.com/gui/file/43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103) (Type: FILE)
  - [4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4](https://www.virustotal.com/gui/file/4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4) (Type: FILE)
  - [6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175](https://www.virustotal.com/gui/file/6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175) (Type: FILE)
  - [91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9](https://www.virustotal.com/gui/file/91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9) (Type: FILE)
  - [67e701476927078d89ab0bbb39fff12d69702592a7a428237a21168a21ec1038](https://www.virustotal.com/gui/file/67e701476927078d89ab0bbb39fff12d69702592a7a428237a21168a21ec1038) (Type: FILE)
  - [b800fac7d2f0a75b17fad7009707ea49134919e48984e89815a9d24c0fa704d8](https://www.virustotal.com/gui/file/b800fac7d2f0a75b17fad7009707ea49134919e48984e89815a9d24c0fa704d8) (Type: FILE)
  - [c56ab9375b149ba1c5ee268f22b3cf6507bb47986f628391500fba38147dab28](https://www.virustotal.com/gui/file/c56ab9375b149ba1c5ee268f22b3cf6507bb47986f628391500fba38147dab28) (Type: FILE)
  - [db1a1c0d985f99689e79c14735d50b6a28dac1d5f0cba52390d63d83e5d34203](https://www.virustotal.com/gui/file/db1a1c0d985f99689e79c14735d50b6a28dac1d5f0cba52390d63d83e5d34203) (Type: FILE)
  - [b8b26708d71b4c7a5cf5311abcdfa741fee39c9f5e1383d49ca0c677fcdb03cd](https://www.virustotal.com/gui/file/b8b26708d71b4c7a5cf5311abcdfa741fee39c9f5e1383d49ca0c677fcdb03cd) (Type: FILE)
  - [a156e52d79ae432320eb985051b68e5e117323d13416144ef9d279c52ad18d24](https://www.virustotal.com/gui/file/a156e52d79ae432320eb985051b68e5e117323d13416144ef9d279c52ad18d24) (Type: FILE)
  - [a4ed3dd0dda3f0a5f9553cc39d808b36b18c3ff43d78e4cc1f33dce70d898ca8](https://www.virustotal.com/gui/file/a4ed3dd0dda3f0a5f9553cc39d808b36b18c3ff43d78e4cc1f33dce70d898ca8) (Type: FILE)
  - [ee30dfca0048544b9308f0a2c1bd020ed0b73e06248fd0c72a67caeda3e96003](https://www.virustotal.com/gui/file/ee30dfca0048544b9308f0a2c1bd020ed0b73e06248fd0c72a67caeda3e96003) (Type: FILE)
  - [c0f930a722a16df986923bf419081d1090f9476a7287c8b655ab36ffc08064cb](https://www.virustotal.com/gui/file/c0f930a722a16df986923bf419081d1090f9476a7287c8b655ab36ffc08064cb) (Type: FILE)
  - [948ee1d9e0df1dc678f420239fddce99e0268978e65502d0ec31615b0a57b29a](https://www.virustotal.com/gui/file/948ee1d9e0df1dc678f420239fddce99e0268978e65502d0ec31615b0a57b29a) (Type: FILE)
  - [e6bedf92937dc82ee74adc08487908be984023f28f0536ae95ecdf10736dbce6](https://www.virustotal.com/gui/file/e6bedf92937dc82ee74adc08487908be984023f28f0536ae95ecdf10736dbce6) (Type: FILE)
  - [ef1955ae757c8b966c83248350331bd3a30f658ced11f387f8ebf05ab3368629](https://www.virustotal.com/gui/file/ef1955ae757c8b966c83248350331bd3a30f658ced11f387f8ebf05ab3368629) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://centralsussex.ac.uk/](https://www.virustotal.com/gui/url/2705f79f514f4b3bc05682d8356e4a6c8b99039247e8b15d5bf13eaf433df817) *(Verdict: 0/92 malicious)*
  - [https://centralsussex.ac.uk/](https://www.virustotal.com/gui/url/cde4de3494d96b31dff83dc37659ff61059279019a8b0886c17c8a826db4ca54) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [aiuterebbe (0eb255d093cb...)](https://www.virustotal.com/gui/file/0eb255d093cb30a4e82e38c858503c809d3fd2b88981262f4458750995137952) *(Verdict: 60/75 malicious)*
  - [3eb259c4f7ec (3eb259c4f7ec...)](https://www.virustotal.com/gui/file/3eb259c4f7ec1124d773f7137983d5fb997cd020ce25be763ebf1f4b02bec0b2) *(Verdict: 57/77 malicious)*
- **IP / Domain Resolutions**:
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-11-22)*
  - [5.79.25.114](https://www.virustotal.com/gui/ip-address/5.79.25.114) *(Date: 2014-08-02)*
- **Subdomains**:
  - [centralsussex.ac.uk](https://www.virustotal.com/gui/domain/centralsussex.ac.uk)
  - [sip.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/sip.centralsussex.ac.uk)
  - [autodiscover.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.centralsussex.ac.uk)
  - [news.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/news.centralsussex.ac.uk)
  - [enterpriseregistration.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.centralsussex.ac.uk)
  - [enterpriseenrollment.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.centralsussex.ac.uk)
  - [localhost.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/localhost.centralsussex.ac.uk)
  - [msoid.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/msoid.centralsussex.ac.uk)
  - [lyncdiscover.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.centralsussex.ac.uk)
  - [cscwebservices.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/cscwebservices.centralsussex.ac.uk)
  - [filter1.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/filter1.centralsussex.ac.uk)
  - [filter2.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/filter2.centralsussex.ac.uk)
  - [hhbooking.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/hhbooking.centralsussex.ac.uk)
  - [ilp.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/ilp.centralsussex.ac.uk)
  - [jobs.centralsussex.ac.uk](https://www.virustotal.com/gui/domain/jobs.centralsussex.ac.uk)
---
## Target (DOMAIN): [chichester.ac.uk](https://www.virustotal.com/gui/domain/chichester.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://estore.chichester.ac.uk/](https://www.virustotal.com/gui/url/04076dd8559927792cbffb71861b93e9bcdf6a7bf9772d37640813ca98a3e3fc) *(Verdict: 0/92 malicious)*
  - [https://www.chichester.ac.uk/](https://www.virustotal.com/gui/url/815ec83992039674034b6959f4dde12cef371152948d33e7c6926fbb88988599) *(Verdict: 0/92 malicious)*
  - [http://chichester.ac.uk/](https://www.virustotal.com/gui/url/355046fb6587318b80cd11516040212beeb4b9058f9d87ec944756f7bc8b8bc7) *(Verdict: 0/92 malicious)*
  - [https://chichester.ac.uk/content/privacy-policy](https://www.virustotal.com/gui/url/d8b803b51c9df66f1eeb202d2977703519f6151ccec015c2e32e2389b50109c8) *(Verdict: 0/93 malicious)*
  - [https://ccgonline.chichester.ac.uk/](https://www.virustotal.com/gui/url/34ab314040ac3cbd15bcfc2b591fdf0039a5e86ebd5276765661fb5446f51a20) *(Verdict: 0/93 malicious)*
  - [http://www.chichester.ac.uk/](https://www.virustotal.com/gui/url/1cf57b226850cccd9a6caf24c688357961bfb82429e5e812b05ab1e74c18bcbd) *(Verdict: 0/95 malicious)*
  - [https://chichester.ac.uk/](https://www.virustotal.com/gui/url/c267f3d9c160522c2e62d13f23a335b524c4c7b2a7b8ff6c0a223ac9e78fbe72) *(Verdict: 0/92 malicious)*
  - [http://ccgonline.chichester.ac.uk/](https://www.virustotal.com/gui/url/6445109b66234f63a9bf6b1f8bc08553e713e974c8fecc420fbe296484fda57c) *(Verdict: 0/94 malicious)*
  - [http://WAT50122984@stu.chichester.ac.uk/](https://www.virustotal.com/gui/url/0ae5872caea8c6e4a93db6cf1fa24545c92f6382ae7d8ba74252ff820f04cae1) *(Verdict: 0/98 malicious)*
  - [https://s3tutor.chichester.ac.uk/](https://www.virustotal.com/gui/url/e70ae1aff9fe8442c9ab9d13154cd687a1f32bd0ffc016e78cf3fc74495ac886) *(Verdict: 0/97 malicious)*
  - [https://lsg.chichester.ac.uk/](https://www.virustotal.com/gui/url/6d38fd7feb827793c61cb40c8dd92495bba3fee9ee42f408e7a70df197941a89) *(Verdict: 0/97 malicious)*
  - [https://chichester.ac.uk/content/why-hire-apprentice](https://www.virustotal.com/gui/url/cdc3b16ecef87ca509efea20ce234b14a3d15da6683e475ec4444b67b304bb64) *(Verdict: 0/92 malicious)*
  - [https://chichester.ac.uk/news/coronavirus-latest-update-6-march-2020](https://www.virustotal.com/gui/url/16356512b8734999222cfa3513e5af63c74677f18559d1860003ce9354c0f352) *(Verdict: 0/76 malicious)*
  - [https://chichester.ac.uk/jobs](https://www.virustotal.com/gui/url/d817b59e682a253db26c79713a8695687124f5c7419de5a2170a6c90650e07bf) *(Verdict: 0/72 malicious)*
  - [https://chichester.ac.uk/content/apprenticeship-vacancies](https://www.virustotal.com/gui/url/703f22a96f2db00b422cb023eb583bcb95cc0d1652bcdde8573ec7e02757244b) *(Verdict: 0/71 malicious)*
- **Communicating Malicious Files**:
  - [Wextract (3656f8a2d103...)](https://www.virustotal.com/gui/file/3656f8a2d103edf862b12b014646e6064bbec245abea4ecf363e6ae789c0f517) *(Verdict: 57/75 malicious)*
  - [C:\Users\user\AppData\Local\Temp\ilrlalwc.exe (39276fa8f2d6...)](https://www.virustotal.com/gui/file/39276fa8f2d6c42bb98de1c91aeccd49e0bb7782d9b9714b15382e6d184e43cb) *(Verdict: 44/74 malicious)*
  - [%windir%\SysWOW64\selgztun\slzldxzm.exe (890bb07432c3...)](https://www.virustotal.com/gui/file/890bb07432c3a5b88e322a1f88e1217c2abd0c492ecc614a93055de55d4c1a07) *(Verdict: 43/72 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\mjuzxheb.exe (a4227bd64613...)](https://www.virustotal.com/gui/file/a4227bd64613b08e439a1cd1cc16399331a989d87c222e5c42cdfc3556981a5a) *(Verdict: 27/72 malicious)*
  - [%windir%\SysWOW64\ftwccncb\fuhdpoht.exe (deb5897594cf...)](https://www.virustotal.com/gui/file/deb5897594cf71e995ceaf57cf7569fb7dd91806a7eb6e2077e98c066d77f44d) *(Verdict: 47/74 malicious)*
  - [%windir%\SysWOW64\kybhhshg\vcobkxys.exe (f76118881c86...)](https://www.virustotal.com/gui/file/f76118881c86a4416a866048dbb10c0ce90802a716454087e7f8d384aec7aaab) *(Verdict: 49/74 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-06-03)*
  - [13.248.238.78](https://www.virustotal.com/gui/ip-address/13.248.238.78) *(Date: 2023-12-01)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2021-07-16)*
  - [34.250.43.153](https://www.virustotal.com/gui/ip-address/34.250.43.153) *(Date: 2020-03-30)*
  - [185.164.44.31](https://www.virustotal.com/gui/ip-address/185.164.44.31) *(Date: 2019-11-29)*
  - [188.114.117.34](https://www.virustotal.com/gui/ip-address/188.114.117.34) *(Date: 2018-07-22)*
  - [193.133.28.42](https://www.virustotal.com/gui/ip-address/193.133.28.42) *(Date: 2014-12-15)*
- **Subdomains**:
  - [link.chichester.ac.uk](https://www.virustotal.com/gui/domain/link.chichester.ac.uk)
  - [marketing.chichester.ac.uk](https://www.virustotal.com/gui/domain/marketing.chichester.ac.uk)
  - [sportscentrebookings.chichester.ac.uk](https://www.virustotal.com/gui/domain/sportscentrebookings.chichester.ac.uk)
  - [prosolution.chichester.ac.uk](https://www.virustotal.com/gui/domain/prosolution.chichester.ac.uk)
  - [he-openday.chichester.ac.uk](https://www.virustotal.com/gui/domain/he-openday.chichester.ac.uk)
  - [enterpriseenrollment.chichester.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.chichester.ac.uk)
  - [lyncdiscover.chichester.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.chichester.ac.uk)
  - [enterpriseregistration.chichester.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.chichester.ac.uk)
  - [linux.chichester.ac.uk](https://www.virustotal.com/gui/domain/linux.chichester.ac.uk)
  - [sharepoint.chichester.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.chichester.ac.uk)
  - [msoid.chichester.ac.uk](https://www.virustotal.com/gui/domain/msoid.chichester.ac.uk)
  - [localhost.chichester.ac.uk](https://www.virustotal.com/gui/domain/localhost.chichester.ac.uk)
  - [sip.chichester.ac.uk](https://www.virustotal.com/gui/domain/sip.chichester.ac.uk)
  - [applications.chichester.ac.uk](https://www.virustotal.com/gui/domain/applications.chichester.ac.uk)
  - [kx.chichester.ac.uk](https://www.virustotal.com/gui/domain/kx.chichester.ac.uk)
---
## Target (DOMAIN): [chichestercollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chichestercollegegroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://chichestercollegegroup.ac.uk/](https://www.virustotal.com/gui/url/e44fc9d7dd8831502828e3c00e07204adf22bea65259663a329c7adc91d91811) *(Verdict: 0/72 malicious)*
  - [http://chichestercollegegroup.ac.uk/](https://www.virustotal.com/gui/url/9256667b694484e280e07b48f223120f9b634d32fd801444eae205702a13ce7c) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [34.250.43.153](https://www.virustotal.com/gui/ip-address/34.250.43.153) *(Date: 2020-03-30)*
  - [185.164.44.31](https://www.virustotal.com/gui/ip-address/185.164.44.31) *(Date: 2019-12-13)*
  - [188.114.117.34](https://www.virustotal.com/gui/ip-address/188.114.117.34) *(Date: 2018-07-17)*
- **Subdomains**:
  - [www.chichestercollegegroup.ac.uk](https://www.virustotal.com/gui/domain/www.chichestercollegegroup.ac.uk)
  - [chichestercollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chichestercollegegroup.ac.uk)
---
## Target (DOMAIN): [chigroup.ac.uk](https://www.virustotal.com/gui/domain/chigroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://applicationtracker.chigroup.ac.uk/](https://www.virustotal.com/gui/url/54c6171b507de8df13f06fbfa4f3d84cc00a7c1e7511757791d58f51961373e0) *(Verdict: 0/92 malicious)*
  - [https://www.chigroup.ac.uk/](https://www.virustotal.com/gui/url/8a61647cebabb0aa06a99fdc43d60e1e6c00fe7c445a3f862d33aad1e14cfc82) *(Verdict: 0/91 malicious)*
  - [http://www.chigroup.ac.uk/](https://www.virustotal.com/gui/url/cd97f4e3cf082cf7a92b059447628ed6fe76b20c34242ef9feea635553f91727) *(Verdict: 0/97 malicious)*
  - [http://careers.chigroup.ac.uk/](https://www.virustotal.com/gui/url/68ed2c90872add6d32496c5bb1693b26cc0f4725e183dffd977174f8e3ef41b2) *(Verdict: 0/98 malicious)*
  - [http://chigroup.ac.uk/](https://www.virustotal.com/gui/url/e0f86608fdc34dae13648eff9e10d792e4442ccd01b0f2e044965736ad01212a) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-05-22)*
  - [13.248.238.78](https://www.virustotal.com/gui/ip-address/13.248.238.78) *(Date: 2023-12-05)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2021-08-17)*
  - [34.250.43.153](https://www.virustotal.com/gui/ip-address/34.250.43.153) *(Date: 2020-03-30)*
- **Subdomains**:
  - [myexamresults.chigroup.ac.uk](https://www.virustotal.com/gui/domain/myexamresults.chigroup.ac.uk)
  - [candidate.chigroup.ac.uk](https://www.virustotal.com/gui/domain/candidate.chigroup.ac.uk)
  - [recruiter.chigroup.ac.uk](https://www.virustotal.com/gui/domain/recruiter.chigroup.ac.uk)
  - [apply.chigroup.ac.uk](https://www.virustotal.com/gui/domain/apply.chigroup.ac.uk)
  - [link.chigroup.ac.uk](https://www.virustotal.com/gui/domain/link.chigroup.ac.uk)
  - [marketing.chigroup.ac.uk](https://www.virustotal.com/gui/domain/marketing.chigroup.ac.uk)
  - [careers.chigroup.ac.uk](https://www.virustotal.com/gui/domain/careers.chigroup.ac.uk)
  - [media.chigroup.ac.uk](https://www.virustotal.com/gui/domain/media.chigroup.ac.uk)
  - [applicationtracker.chigroup.ac.uk](https://www.virustotal.com/gui/domain/applicationtracker.chigroup.ac.uk)
  - [catalogue.chigroup.ac.uk](https://www.virustotal.com/gui/domain/catalogue.chigroup.ac.uk)
  - [estates.chigroup.ac.uk](https://www.virustotal.com/gui/domain/estates.chigroup.ac.uk)
  - [collegeconnect.chigroup.ac.uk](https://www.virustotal.com/gui/domain/collegeconnect.chigroup.ac.uk)
  - [www.chigroup.ac.uk](https://www.virustotal.com/gui/domain/www.chigroup.ac.uk)
---
## Target (DOMAIN): [crawley-college.ac.uk](https://www.virustotal.com/gui/domain/crawley-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www1.crawley-college.ac.uk](https://www.virustotal.com/gui/domain/www1.crawley-college.ac.uk)
  - [www.crawley-college.ac.uk](https://www.virustotal.com/gui/domain/www.crawley-college.ac.uk)
  - [student.crawley-college.ac.uk](https://www.virustotal.com/gui/domain/student.crawley-college.ac.uk)
  - [dns0.crawley-college.ac.uk](https://www.virustotal.com/gui/domain/dns0.crawley-college.ac.uk)
---
## Target (DOMAIN): [crawley.ac.uk](https://www.virustotal.com/gui/domain/crawley.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://crawley.ac.uk/](https://www.virustotal.com/gui/url/ffb7c895398880efc36a66f7471a0814a72c4a0abacb65584161fee4832a272d) *(Verdict: 0/91 malicious)*
  - [https://www.crawley.ac.uk/](https://www.virustotal.com/gui/url/4cee7ec5f51b8b31a10f0e0bbfa2031cebe59307743375ad06e6377e173edc9a) *(Verdict: 0/95 malicious)*
  - [http://www.crawley.ac.uk/](https://www.virustotal.com/gui/url/ea8bc43189f71f617aa0929a8b7c35adf6e64e00d464db86fd8b1381b60f8d94) *(Verdict: 0/97 malicious)*
  - [http://crawley.ac.uk/](https://www.virustotal.com/gui/url/ff9b0cbef2b48632f32aac4ac26185db1b4d8ff19f8c0992a2d2a123e9e0a7c4) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-05-01)*
  - [13.248.238.78](https://www.virustotal.com/gui/ip-address/13.248.238.78) *(Date: 2023-11-29)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2021-07-16)*
  - [34.250.43.153](https://www.virustotal.com/gui/ip-address/34.250.43.153) *(Date: 2020-03-30)*
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-12-03)*
- **Subdomains**:
  - [link.crawley.ac.uk](https://www.virustotal.com/gui/domain/link.crawley.ac.uk)
  - [crawley.ac.uk](https://www.virustotal.com/gui/domain/crawley.ac.uk)
  - [marketing.crawley.ac.uk](https://www.virustotal.com/gui/domain/marketing.crawley.ac.uk)
  - [he-openday.crawley.ac.uk](https://www.virustotal.com/gui/domain/he-openday.crawley.ac.uk)
  - [fg.crawley.ac.uk](https://www.virustotal.com/gui/domain/fg.crawley.ac.uk)
  - [mail.crawley.ac.uk](https://www.virustotal.com/gui/domain/mail.crawley.ac.uk)
  - [email.crawley.ac.uk](https://www.virustotal.com/gui/domain/email.crawley.ac.uk)
  - [remote.crawley.ac.uk](https://www.virustotal.com/gui/domain/remote.crawley.ac.uk)
  - [shib-idp.crawley.ac.uk](https://www.virustotal.com/gui/domain/shib-idp.crawley.ac.uk)
  - [onlineservices.crawley.ac.uk](https://www.virustotal.com/gui/domain/onlineservices.crawley.ac.uk)
  - [www.crawley.ac.uk](https://www.virustotal.com/gui/domain/www.crawley.ac.uk)
---
## Target (DOMAIN): [gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://gbmc.ac.uk/](https://www.virustotal.com/gui/url/bf0cc7fe1a49834e996aa40c22a487041b65901ca645fdd3d45cf94bd6a34991) *(Verdict: 0/92 malicious)*
  - [http://gbmc.ac.uk/](https://www.virustotal.com/gui/url/10dff115806de021f7c3aceb2fd673bb3918e585daadf27eca0fac35c713ab37) *(Verdict: 0/93 malicious)*
  - [https://jobs.gbmc.ac.uk/](https://www.virustotal.com/gui/url/131e8513ae0809d79f0af26086b5c032c5e18168495f14b42e07e6f24f769e26) *(Verdict: 0/95 malicious)*
  - [http://www.gbmc.ac.uk/](https://www.virustotal.com/gui/url/53928d1cb81a3e3a94501d1398d6d30961b32e3965f935bf5fd87d8d3e308921) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-07-01)*
  - [194.83.71.220](https://www.virustotal.com/gui/ip-address/194.83.71.220) *(Date: 2022-05-10)*
  - [89.197.118.72](https://www.virustotal.com/gui/ip-address/89.197.118.72) *(Date: 2019-11-21)*
  - [89.197.119.247](https://www.virustotal.com/gui/ip-address/89.197.119.247) *(Date: 2017-09-27)*
  - [195.195.237.159](https://www.virustotal.com/gui/ip-address/195.195.237.159) *(Date: 2017-05-12)*
- **Subdomains**:
  - [gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmc.ac.uk)
  - [wd-r-eduroam01.gbmc.ac.uk](https://www.virustotal.com/gui/domain/wd-r-eduroam01.gbmc.ac.uk)
  - [gbmetremote.gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmetremote.gbmc.ac.uk)
  - [hub.gbmc.ac.uk](https://www.virustotal.com/gui/domain/hub.gbmc.ac.uk)
  - [webaccess.gbmc.ac.uk](https://www.virustotal.com/gui/domain/webaccess.gbmc.ac.uk)
  - [gbmetportal.gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmetportal.gbmc.ac.uk)
  - [gbmetremote2.gbmc.ac.uk](https://www.virustotal.com/gui/domain/gbmetremote2.gbmc.ac.uk)
  - [portal.gbmc.ac.uk](https://www.virustotal.com/gui/domain/portal.gbmc.ac.uk)
  - [ontrackprospect.gbmc.ac.uk](https://www.virustotal.com/gui/domain/ontrackprospect.gbmc.ac.uk)
  - [elearning.gbmc.ac.uk](https://www.virustotal.com/gui/domain/elearning.gbmc.ac.uk)
  - [mail.gbmc.ac.uk](https://www.virustotal.com/gui/domain/mail.gbmc.ac.uk)
  - [news.gbmc.ac.uk](https://www.virustotal.com/gui/domain/news.gbmc.ac.uk)
  - [jobs.gbmc.ac.uk](https://www.virustotal.com/gui/domain/jobs.gbmc.ac.uk)
  - [enrolment.gbmc.ac.uk](https://www.virustotal.com/gui/domain/enrolment.gbmc.ac.uk)
  - [www.gbmc.ac.uk](https://www.virustotal.com/gui/domain/www.gbmc.ac.uk)
---
## Target (DOMAIN): [haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/haywardsheath.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://haywardsheath.ac.uk/](https://www.virustotal.com/gui/url/49e5469f2b8ff76bc319c135f5f53c1b0ffe0fcc9df6c5bdce9aefd097ac787e) *(Verdict: 0/92 malicious)*
  - [https://www.haywardsheath.ac.uk/](https://www.virustotal.com/gui/url/852ec75d917fbbc9f2bda0309f3c60c419830631d1ea58c81fa4043bec7ecfea) *(Verdict: 0/91 malicious)*
  - [http://www.haywardsheath.ac.uk/](https://www.virustotal.com/gui/url/ecebcc66ce7d5d265c320b4f9f21361999d11db16a6a2c6b8520bd5e7f40874c) *(Verdict: 0/97 malicious)*
  - [https://haywardsheath.ac.uk/](https://www.virustotal.com/gui/url/506d3fd794458720b4a5a69cfb4cddaab8a254bc1458da75637e1f4cf849e13f) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [/docs/default-source/downloads/course-guides/haywardsheathcollegeprospectus2223.pdf (aa610c022ccc...)](https://www.virustotal.com/gui/file/aa610c022ccca54849256356690b1a9b559b79f229c72aa23e0c4bd2f99703e8) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-05-22)*
  - [13.248.238.78](https://www.virustotal.com/gui/ip-address/13.248.238.78) *(Date: 2023-12-05)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2021-02-25)*
- **Subdomains**:
  - [link.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/link.haywardsheath.ac.uk)
  - [marketing.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/marketing.haywardsheath.ac.uk)
  - [haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/haywardsheath.ac.uk)
  - [hh-chiradius3.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/hh-chiradius3.haywardsheath.ac.uk)
  - [sip.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/sip.haywardsheath.ac.uk)
  - [onedrive.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/onedrive.haywardsheath.ac.uk)
  - [idp.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/idp.haywardsheath.ac.uk)
  - [www.haywardsheath.ac.uk](https://www.virustotal.com/gui/domain/www.haywardsheath.ac.uk)
---
## Target (DOMAIN): [hhc.ac.uk](https://www.virustotal.com/gui/domain/hhc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\bdc64600a9726fbc06a39a1f612aca9124f5bca0c9b999a41618454bad563687.exe (bdc64600a972...)](https://www.virustotal.com/gui/file/bdc64600a9726fbc06a39a1f612aca9124f5bca0c9b999a41618454bad563687) *(Verdict: 55/73 malicious)*
- **Subdomains**:
  - [afw.hhc.ac.uk](https://www.virustotal.com/gui/domain/afw.hhc.ac.uk)
  - [www.hhc.ac.uk](https://www.virustotal.com/gui/domain/www.hhc.ac.uk)
  - [acad.hhc.ac.uk](https://www.virustotal.com/gui/domain/acad.hhc.ac.uk)
---
## Target (DOMAIN): [littlehampton.ac.uk](https://www.virustotal.com/gui/domain/littlehampton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [midhurst.ac.uk](https://www.virustotal.com/gui/domain/midhurst.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nbcol.ac.uk](https://www.virustotal.com/gui/domain/nbcol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [157.230.67.179](https://www.virustotal.com/gui/ip-address/157.230.67.179) *(Date: 2021-08-16)*
  - [89.197.119.235](https://www.virustotal.com/gui/ip-address/89.197.119.235) *(Date: 2019-09-12)*
- **Subdomains**:
  - [autodiscover.nbcol.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nbcol.ac.uk)
  - [email.nbcol.ac.uk](https://www.virustotal.com/gui/domain/email.nbcol.ac.uk)
  - [www.nbcol.ac.uk](https://www.virustotal.com/gui/domain/www.nbcol.ac.uk)
  - [nbcol.ac.uk](https://www.virustotal.com/gui/domain/nbcol.ac.uk)
---
## Target (DOMAIN): [northbrook-online.ac.uk](https://www.virustotal.com/gui/domain/northbrook-online.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [213.131.162.135](https://www.virustotal.com/gui/ip-address/213.131.162.135) *(Date: 2016-03-04)*
- **Subdomains**:
  - [www.northbrook-online.ac.uk](https://www.virustotal.com/gui/domain/www.northbrook-online.ac.uk)
  - [email.northbrook-online.ac.uk](https://www.virustotal.com/gui/domain/email.northbrook-online.ac.uk)
  - [bbstore.northbrook-online.ac.uk](https://www.virustotal.com/gui/domain/bbstore.northbrook-online.ac.uk)
  - [smtp2.northbrook-online.ac.uk](https://www.virustotal.com/gui/domain/smtp2.northbrook-online.ac.uk)
---
## Target (DOMAIN): [northbrook.ac.uk](https://www.virustotal.com/gui/domain/northbrook.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://northbrook.ac.uk/](https://www.virustotal.com/gui/url/8fea596e0fd729969e116dd594d54ba01e657cda3a144ceb18c6358b41648d45) *(Verdict: 0/92 malicious)*
  - [https://northbrook.ac.uk/](https://www.virustotal.com/gui/url/779741f1a3eccfb1b5d56557cd183817e8a85f71ac0a4ab2c767139eddd0a0eb) *(Verdict: 0/92 malicious)*
  - [https://www.northbrook.ac.uk/](https://www.virustotal.com/gui/url/cf467fe97852cc57a6be6653bde89bce116a40874d88e574f215b764d1e18d28) *(Verdict: 0/98 malicious)*
  - [http://www.northbrook.ac.uk/](https://www.virustotal.com/gui/url/33ab9ceb9107f51f16ec60563e2111401ce79a75702aa58fe5614049e54a2e42) *(Verdict: 0/97 malicious)*
  - [http://northbrook.ac.uk/wex/](https://www.virustotal.com/gui/url/56d2ec4aff7b958e9597995a315e0d7b4b6f2347725cf2151fcb83d8bc7124e8) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-11-07)*
  - [157.230.67.179](https://www.virustotal.com/gui/ip-address/157.230.67.179) *(Date: 2021-08-13)*
  - [89.197.119.231](https://www.virustotal.com/gui/ip-address/89.197.119.231) *(Date: 2019-08-18)*
  - [188.39.86.167](https://www.virustotal.com/gui/ip-address/188.39.86.167) *(Date: 2014-10-31)*
- **Subdomains**:
  - [link.northbrook.ac.uk](https://www.virustotal.com/gui/domain/link.northbrook.ac.uk)
  - [marketing.northbrook.ac.uk](https://www.virustotal.com/gui/domain/marketing.northbrook.ac.uk)
  - [northbrook.ac.uk](https://www.virustotal.com/gui/domain/northbrook.ac.uk)
  - [edit.northbrook.ac.uk](https://www.virustotal.com/gui/domain/edit.northbrook.ac.uk)
  - [ftp.northbrook.ac.uk](https://www.virustotal.com/gui/domain/ftp.northbrook.ac.uk)
  - [mail.northbrook.ac.uk](https://www.virustotal.com/gui/domain/mail.northbrook.ac.uk)
  - [jobs.northbrook.ac.uk](https://www.virustotal.com/gui/domain/jobs.northbrook.ac.uk)
  - [learners.northbrook.ac.uk](https://www.virustotal.com/gui/domain/learners.northbrook.ac.uk)
  - [my.northbrook.ac.uk](https://www.virustotal.com/gui/domain/my.northbrook.ac.uk)
  - [www.northbrook.ac.uk](https://www.virustotal.com/gui/domain/www.northbrook.ac.uk)
---
## Target (DOMAIN): [northbrookcollege.ac.uk](https://www.virustotal.com/gui/domain/northbrookcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://northbrookcollege.ac.uk/](https://www.virustotal.com/gui/url/872c71122509fa8d11da13aa5a436d5253cc2a7e8ed4751c4bc091b4c3fe02bc) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [selsey.ac.uk](https://www.virustotal.com/gui/domain/selsey.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [sussexsurreyiot.ac.uk](https://www.virustotal.com/gui/domain/sussexsurreyiot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.sussexsurreyiot.ac.uk/](https://www.virustotal.com/gui/url/08de0d31649b48e415a28074b5279dcb79f6a09e40df3fd119c55f2f067f7720) *(Verdict: 0/92 malicious)*
  - [https://www.sussexsurreyiot.ac.uk/](https://www.virustotal.com/gui/url/be3f6d4113ddb55f9bf15d32f4b12cf294ee3abad6a79a73b59004ac98120665) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2023-09-03)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2023-05-06)*
- **Subdomains**:
  - [link.sussexsurreyiot.ac.uk](https://www.virustotal.com/gui/domain/link.sussexsurreyiot.ac.uk)
  - [marketing.sussexsurreyiot.ac.uk](https://www.virustotal.com/gui/domain/marketing.sussexsurreyiot.ac.uk)
  - [www.sussexsurreyiot.ac.uk](https://www.virustotal.com/gui/domain/www.sussexsurreyiot.ac.uk)
---
## Target (DOMAIN): [sussexvirtualcollege.ac.uk](https://www.virustotal.com/gui/domain/sussexvirtualcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.sussexvirtualcollege.ac.uk](https://www.virustotal.com/gui/domain/www.sussexvirtualcollege.ac.uk)
---
## Target (DOMAIN): [worthing.ac.uk](https://www.virustotal.com/gui/domain/worthing.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.worthing.ac.uk/](https://www.virustotal.com/gui/url/de89af2ff8d64cfeadbf9d0f0e7031f28a2efe23ffa83acfe7360142779d8158) *(Verdict: 0/92 malicious)*
  - [https://worthing.ac.uk/](https://www.virustotal.com/gui/url/5554b669b0823b1276cab29d5ed2f6076502bb9f4fa849dcfdefe15c77c5bd4b) *(Verdict: 0/92 malicious)*
  - [http://www.worthing.ac.uk/](https://www.virustotal.com/gui/url/5bc3ea74eb0b810122469ef83e989377042feb1a3ca583aca488d6c465d9ea01) *(Verdict: 0/94 malicious)*
  - [http://worthing.ac.uk/](https://www.virustotal.com/gui/url/6e8a7c975e91f05c06f4074e6617eb5b88545c44197c6177bad30333879ce8a5) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [/docs/default-source/downloads/course-guides/worthingprospectus.pdf (c494bea5c089...)](https://www.virustotal.com/gui/file/c494bea5c089f6c6c3b50859f3c7236b2af62bee1a44f84d0eeb909f8320f3ef) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-05-22)*
  - [13.248.238.78](https://www.virustotal.com/gui/ip-address/13.248.238.78) *(Date: 2024-01-20)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2021-05-13)*
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2019-10-28)*
  - [208.123.213.127](https://www.virustotal.com/gui/ip-address/208.123.213.127) *(Date: 2014-07-16)*
- **Subdomains**:
  - [link.worthing.ac.uk](https://www.virustotal.com/gui/domain/link.worthing.ac.uk)
  - [marketing.worthing.ac.uk](https://www.virustotal.com/gui/domain/marketing.worthing.ac.uk)
  - [worthing.ac.uk](https://www.virustotal.com/gui/domain/worthing.ac.uk)
  - [m.worthing.ac.uk](https://www.virustotal.com/gui/domain/m.worthing.ac.uk)
  - [fg.worthing.ac.uk](https://www.virustotal.com/gui/domain/fg.worthing.ac.uk)
  - [moodlewfe.worthing.ac.uk](https://www.virustotal.com/gui/domain/moodlewfe.worthing.ac.uk)
  - [remote.worthing.ac.uk](https://www.virustotal.com/gui/domain/remote.worthing.ac.uk)
  - [mail.worthing.ac.uk](https://www.virustotal.com/gui/domain/mail.worthing.ac.uk)
  - [recruitment.worthing.ac.uk](https://www.virustotal.com/gui/domain/recruitment.worthing.ac.uk)
  - [sts.worthing.ac.uk](https://www.virustotal.com/gui/domain/sts.worthing.ac.uk)
  - [students.worthing.ac.uk](https://www.virustotal.com/gui/domain/students.worthing.ac.uk)
  - [wcradius.worthing.ac.uk](https://www.virustotal.com/gui/domain/wcradius.worthing.ac.uk)
  - [systems.worthing.ac.uk](https://www.virustotal.com/gui/domain/systems.worthing.ac.uk)
  - [moodle.worthing.ac.uk](https://www.virustotal.com/gui/domain/moodle.worthing.ac.uk)
  - [www.worthing.ac.uk](https://www.virustotal.com/gui/domain/www.worthing.ac.uk)
---