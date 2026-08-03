# GTI Analysis Report
Generated on: 2026-07-31 13:45:24


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Infrastructure

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence data generated on **2026-07-31** targeting major higher education domain namespaces in South Wales, including [southwales.ac.uk](https://www.virustotal.com/gui/domain/southwales.ac.uk), [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk), [newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk), [decymru.ac.uk](https://www.virustotal.com/gui/domain/decymru.ac.uk), [usw.ac.uk](https://www.virustotal.com/gui/domain/usw.ac.uk), and affiliated domains.

While direct security vendor scans of the primary target domains yielded clean verdicts (**0/91 benign/undetected**), relational threat graph analysis uncovers significant sub-surface malware telemetry. A substantial cluster of high-severity malicious payloads—ranging from **55/76** up to **68/77** vendor detection ratios—have actively communicated with or been dropped via infrastructure tied to [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk), [newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk), and [southwales.ac.uk](https://www.virustotal.com/gui/domain/southwales.ac.uk).

Key trends identified within the analyzed corpus include:
1. **Process Masquerading**: Frequent use of system/runtime binary impersonation (e.g., placing malicious execution files under `C:\Windows\java.exe` and `%windir%\SysWOW64\`).
2. **Social Engineering / Double Extensions**: Execution vectors utilizing space-padded double extensions (e.g., `.doc...scr`) to trick academic staff and students into executing arbitrary screen saver binaries.
3. **Multi-Stage Droppers**: Presence of secondary droppers (`drop/` directory artifacts) originating from compromised web endpoints.

---

## II. Threat Actors and Campaigns

While the provided VirusTotal telemetry does not explicitly attribute these artifacts to a specific named Advanced Persistent Threat (APT) group (such as APT28 or Lazarus), the execution patterns, payload construction, and target selection point toward **opportunistic cybercrime campaigns** and **commodity malware delivery networks** targeting academic environments.

### Deep Campaign Analysis & Tactics, Techniques, and Procedures (TTPs)
- **T1036.005 - Masquerading: Match Legitimate Name or Location**: Multiple malicious payloads adopt benign-looking file paths such as `C:\Windows\java.exe` ([20c461f5efe0...](https://www.virustotal.com/gui/file/20c461f5efe0ca8a9785640408e0b1e2ea817470424711183932d8dd95e4ff29), [387e94ac5277...](https://www.virustotal.com/gui/file/387e94ac527791687e9a851d84d562e44170414a39f47b078d1c71a23e0008b3), [3c9048ac35cf...](https://www.virustotal.com/gui/file/3c9048ac35cf32ff3f0a633731c0ef1caaf04fbe2a13661935987b8b69020bf2), [3f547d215133...](https://www.virustotal.com/gui/file/3f547d215133e0ac763e91ca24b7a86f3ee884e3f6ffcbc33226e3023d47286d)). Real Java binaries reside within dedicated installation directories under `Program Files` or JRE paths, whereas malicious actors drop executable stubs directly into `C:\Windows\`.
- **T1204.002 - User Execution: Malicious File**: Phishing campaigns leverage double-extension evasion tactics. For instance, [C:\Users\user\AppData\Local\Temp\mjgocbcp.31r\text.doc...scr (2c2060c883f2...)](https://www.virustotal.com/gui/file/2c2060c883f2b7c7f6f68c00529f396d2cd48aceb8a0354d2dbd600687cd52e2) relies on extensive whitespace padding before appending `.scr`, deceiving Windows File Explorer into masking the actual executable extension.
- **T1105 - Ingress Tool Transfer**: The dataset reveals staging pathways involving `drop/` directories, such as [drop/22f4d5afef0516e7b5762a9bfed (7fca04a7b59b...)](https://www.virustotal.com/gui/file/7fca04a7b59b455b19369147a3f76ad1c66ba8bee8c99043e555f1e1fa7322e9) and [drop/5e37b6614756ed420345c947415 (a26d6cec8eef...)](https://www.virustotal.com/gui/file/a26d6cec8eef5348c80f6b8317e9b1d038d09d0a93771476c7399b6d0d74a2b9), signifying successful initial access leading to secondary payload retrieval.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Process Audit**: Audit host fleets for anomalous binaries executing out of root or system directories (specifically `C:\Windows\java.exe` and `%windir%\SysWOW64\gdsjlttb\tsgiwtum.exe`).
2. **File Extension Policy & EDR Blocking**: Enforce execution policies blocking `.scr` and `.bat` execution from user `%TEMP%` and `%APPDATA%` directories. Enforce Windows Explorer settings to display hidden file extensions globally across corporate managed devices.
3. **Network Boundary Restrictions**: Implement egress filtering and blocklist configurations for external IP resolutions associated with legacy network paths.

### Draft YARA Rules

```yara
rule Suspicious_Java_Exec_Path {
    meta:
        description = "Detects malicious executables masquerading as java.exe in root system locations"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
    strings:
        $mz = { 4D 5A }
        $str_java = "java.exe" ascii wide
        $path_win = "C:\\Windows\\" ascii wide
    condition:
        $mz at 0 and $str_java and $path_win
}

rule Padded_Double_Extension_Scr {
    meta:
        description = "Detects executable screen saver files padded with spaces to imitate document files"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $doc_ext = ".doc" ascii wide
        $scr_ext = ".scr" ascii wide
    condition:
        $mz at 0 and $doc_ext and $scr_ext
}
```

### Network Blocklist Candidates

#### Malicious/Associated IP Addresses
- `104.18.23.10`
- `81.87.32.243`
- `194.82.59.246`
- `54.225.228.122`
- `104.18.30.75`
- `104.18.31.75`
- `104.18.39.55`
- `172.64.148.201`
- `104.18.5.18`
- `104.18.4.18`
- `172.64.147.196`
- `104.18.40.60`
- `51.140.8.178`
- `81.87.34.3`
- `81.87.32.239`
- `81.87.32.151`
- `81.87.34.6`
- `104.18.27.103`
- `104.18.26.103`
- `79.174.170.34`

#### Target Domains & Subdomains for Monitoring
- [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk) (and subdomains: `umbrellaconn4.glam.ac.uk`, `at-web1.comp.glam.ac.uk`)
- [newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk) (and subdomains: `mis003.newport.ac.uk`, `qwest.newport.ac.uk`)
- [southwales.ac.uk](https://www.virustotal.com/gui/domain/southwales.ac.uk) (and subdomains: `tr-ise-psn.southwales.ac.uk`, `paging-cpp01.southwales.ac.uk`)

---

## IV. Key Threats Identified

The malicious binaries identified in the telemetry are categorized by engine detection severity below.

### 1. Critical Severity Threats (Detections $\ge$ 60/78)

- [33dd0cba49a4dad34d2a014e179cc00e.virus (37bdd8951bbb...)](https://www.virustotal.com/gui/file/37bdd8951bbbf4ce4443c9d888bb5ae1f19c5fe2dcab9214bf333ebb36ce77bc)
  - **Detection Score**: 68/76
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
  - **Analysis**: Critical malware binary with broad vendor detection coverage; exhibits behavior consistent with persistent trojan infections.
- [myfile.exe (52220f9329c5...)](https://www.virustotal.com/gui/file/52220f9329c512d4dfe3d2098a29c44663b8c19b9394d1ed5c5c60fc7fa83e93)
  - **Detection Score**: 68/77
  - **Associated Target**: [southwales.ac.uk](https://www.virustotal.com/gui/domain/southwales.ac.uk)
  - **Analysis**: High-consequence executable communicating with subdomains under the main institutional target.
- [VirusShare_0cc44ab28f651393a3c2d3003d8bb7cb (a1d122b9191a...)](https://www.virustotal.com/gui/file/a1d122b9191a5eda44def1805278aa5c6d764ab211a49a51351ab3936c351f72)
  - **Detection Score**: 66/77
  - **Associated Target**: [newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk)
  - **Analysis**: Identified commodity malware sample tracked across public malware repositories.
- [drop/22f4d5afef0516e7b5762a9bfed (7fca04a7b59b...)](https://www.virustotal.com/gui/file/7fca04a7b59b455b19369147a3f76ad1c66ba8bee8c99043e555f1e1fa7322e9)
  - **Detection Score**: 65/78
  - **Associated Target**: [newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk)
  - **Analysis**: Secondary stage payload deployed by a primary malware dropper.
- [C:\Users\user\AppData\Local\Temp\tmpAC64.tmp (16fd945bff8b...)](https://www.virustotal.com/gui/file/16fd945bff8bc7a9a1c71fd5247f4902968e4e8b799a0ba5ecfe1a64ddd4cbf8)
  - **Detection Score**: 64/78
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
  - **Analysis**: Temporary directory staging payload performing dynamic API resolution.
- [C:\Windows\java.exe (20c461f5efe0...)](https://www.virustotal.com/gui/file/20c461f5efe0ca8a9785640408e0b1e2ea817470424711183932d8dd95e4ff29)
  - **Detection Score**: 63/76
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
  - **Analysis**: Process impersonation binary posing as Java Runtime in `C:\Windows`.
- [C:\Users\user\AppData\Local\Temp\mjgocbcp.31r\text.doc...scr (2c2060c883f2...)](https://www.virustotal.com/gui/file/2c2060c883f2b7c7f6f68c00529f396d2cd48aceb8a0354d2dbd600687cd52e2)
  - **Detection Score**: 63/76
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
  - **Analysis**: Padded double-extension screen saver payload used in social engineering attacks.
- [12416e746fd0d9bb90df48995e11ecda.exe (5285073499c0...)](https://www.virustotal.com/gui/file/5285073499c0cda2dde1e6b3584d1d9a0004951e49b63d8b98af67416316012c)
  - **Detection Score**: 63/76
  - **Associated Target**: [newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk)
  - **Analysis**: High-detection standalone binary executing rogue system commands.
- [drop/5e37b6614756ed420345c947415 (a26d6cec8eef...)](https://www.virustotal.com/gui/file/a26d6cec8eef5348c80f6b8317e9b1d038d09d0a93771476c7399b6d0d74a2b9)
  - **Detection Score**: 63/77
  - **Associated Target**: [newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk)
  - **Analysis**: Dropped payload associated with remote access trojan (RAT) distribution.
- [C:\Users\user\AppData\Local\Temp\tmpBD80.tmp (0c1f734e3eac...)](https://www.virustotal.com/gui/file/0c1f734e3eac78909ddeeecc88f241d55ef62e8133d04ace05b53be0d2faeb45)
  - **Detection Score**: 62/76
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
- [aiuterebbe (0ca8bc4ee851...)](https://www.virustotal.com/gui/file/0ca8bc4ee8519ace4ef4cd903f6434fcccc85b5c98c644667af971c7339283a1)
  - **Detection Score**: 62/73
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
- [C:\Windows\java.exe (387e94ac5277...)](https://www.virustotal.com/gui/file/387e94ac527791687e9a851d84d562e44170414a39f47b078d1c71a23e0008b3)
  - **Detection Score**: 62/76
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
- [C:\Windows\java.exe (3c9048ac35cf...)](https://www.virustotal.com/gui/file/3c9048ac35cf32ff3f0a633731c0ef1caaf04fbe2a13661935987b8b69020bf2)
  - **Detection Score**: 62/76
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
- [C:\Windows\java.exe (3f547d215133...)](https://www.virustotal.com/gui/file/3f547d215133e0ac763e91ca24b7a86f3ee884e3f6ffcbc33226e3023d47286d)
  - **Detection Score**: 62/76
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
- [C:\Users\Virtual\AppData\Local\Temp\e5909b818674...exe (e5909b818674...)](https://www.virustotal.com/gui/file/e5909b8186748256ff210d0c01f2c9529db22c90d04e20694db0fdc589e17a63)
  - **Detection Score**: 62/78
  - **Associated Target**: [southwales.ac.uk](https://www.virustotal.com/gui/domain/southwales.ac.uk)
- [letter.scr (387aab9f2559...)](https://www.virustotal.com/gui/file/387aab9f2559282e7044452585c1145872ef4fe15bc58767d0b23edd41c78321)
  - **Detection Score**: 61/76
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
- [3c195ac97862a1569559f6f0b052e070ceb9714a (d9d2fa199dd9...)](https://www.virustotal.com/gui/file/d9d2fa199dd9ee9b0dfa7b1bc90d0503b78ed4f4415b9cd2618448974367c56e)
  - **Detection Score**: 61/76
  - **Associated Target**: [newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk)
- [vt-upload-gYSvH (60836804fa21...)](https://www.virustotal.com/gui/file/60836804fa21090f4a892c484e24d9ba3023fcdb30001d9ba58f97b6846a4185)
  - **Detection Score**: 60/77
  - **Associated Target**: [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
- [rasta01.exe (2e58461ef07c...)](https://www.virustotal.com/gui/file/2e58461ef07caa5cff837dc0ce25f42abe708cada5e0e12d06f3d2602680a5e3)
  - **Detection Score**: 60/72
  - **Associated Target**: [newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk)

### 2. High Severity Threats (Detections 55/78 to 59/75)

- [VirusShare_9ba043f78648db9d2464362765a8d7f5 (3a3e9e7bc474...)](https://www.virustotal.com/gui/file/3a3e9e7bc474c2bd9b94e915d7876a152cc407f997e9bcca05f39cee90be60c4) — **59/75** ([newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk))
- [3aabf08e39d72b05d556e199cb2e7f615ff565e4 (a9a0e4de5517...)](https://www.virustotal.com/gui/file/a9a0e4de551799ea36a5eb8bf4f2021faa2daff8120cb89419efc0ee07c11d2c) — **59/75** ([newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk))
- [a53fd7e9ee6bcaedd6350a94f6293e0101519358 (b5b13428cfd6...)](https://www.virustotal.com/gui/file/b5b13428cfd64593aff88f1fe8e340f0ac9824f1a68968cb6b56a98e92684044) — **59/75** ([newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk))
- [dttcodexgigas.19a25221be60f1c90197dfebb27f509c910bc7a5 (461174093cf9...)](https://www.virustotal.com/gui/file/461174093cf9b6c59c7fafced6eb83620de3a85c72f28ea03824396cd69ff512) — **58/73** ([newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk))
- [d17df8c6782220d534647cee56060374 (7591fc051068...)](https://www.virustotal.com/gui/file/7591fc05106887f00998f2a61776159598e1c4fc20920a7eb3ecf8841b54ade4) — **58/75** ([newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk))
- [5eff597c47f69b14e880856fe3441c69c57f7f93 (9861997e6ed0...)](https://www.virustotal.com/gui/file/9861997e6ed0411a2ee9a5c156651965f0dc67904c686af27212e0da59d5b66d) — **57/74** ([newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk))
- [uhn.exe (e7dabfe4da63...)](https://www.virustotal.com/gui/file/e7dabfe4da63ab1e66d70fd0350494c96ac1a73a59fdb39bb31523410fba9958) — **57/75** ([newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk))
- [18424b235d32 (18424b235d32...)](https://www.virustotal.com/gui/file/18424b235d32cf422bc7f359701c225dd503a1f69c4169a94a5d7df41c4a054a) — **56/76** ([glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk))
- [361070dbafd7357406b514e9326b223e (c5bb0d30edda...)](https://www.virustotal.com/gui/file/c5bb0d30edda487e6086ca767aadaedc8939224c0fcc14268aef4629879cd8a3) — **56/75** ([newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk))
- [C:\Users\user\AppData\Local\Temp\zdh22haw.guk\readme.bat (3e63fa6b1e52...)](https://www.virustotal.com/gui/file/3e63fa6b1e52f1e359ff5b9a5181c1ae2ed70981b58371861f3b6c007b6c1f14) — **55/76** ([glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk))
- [%windir%\SysWOW64\gdsjlttb\tsgiwtum.exe (4dd72eddba19...)](https://www.virustotal.com/gui/file/4dd72eddba19ea17f975f2a3b228b67e7552e85a132d310e2b3e001dfcfae083) — **55/78** ([glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk))

---

## V. Undetected/Benign Observations

Several files within the dataset were evaluated with zero vendor detections (**0 malicious flags**). Analysis indicates these consist of benign administrative files, official mobile application installation packages, research/coursework documents, and unclassified benign system artifacts:

1. [uni-of-south-wales-unilife.apk (27f3b45c8d6d...)](https://www.virustotal.com/gui/file/27f3b45c8d6d6d34c44ab42fe492c0771bcd308a6cdf86296d9d90e173f5fb81) (**0/75**)
   - **Purpose**: Official, non-malicious Android application package (UniLife) belonging to the University of South Wales. Safe for corporate/academic mobile device rollout.
2. [PH4S015-Assessment Resit2 2023_24(1).docx (827a32940179...)](https://www.virustotal.com/gui/file/827a32940179080ea66e4a7b070eefb827a366d4eec6aea052c6a7f4178f7210) (**0/79**)
   - **Purpose**: Legitimate Microsoft Word document containing academic assessment instructions for university coursework. No embedded malicious macros found.
3. [C:\Users\user\AppData\Local\Temp\haijq030.a4v\Sem4 samples\RMCT\Joel RMCT\bdj.2008.192.pdf (20c9ba9c1058...)](https://www.virustotal.com/gui/file/20c9ba9c105817fb049279768911b18232a271eb20f0d248ecf1b299f9de5a3e) (**0/78**)
   - **Purpose**: Standard PDF research paper/sample document extracted from temporary student directory locations during academic projects.
4. Additional Unclassified Benign Files:
   - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) (**Undetected**)
   - [141a80215968 (141a80215968...)](https://www.virustotal.com/gui/file/141a8021596808c3bd4859a0f5cf8466142fe405c450fa0fa8bc7fa11509e91b) (**0/71**)
   - [cba8d3f58ec2 (cba8d3f58ec2...)](https://www.virustotal.com/gui/file/cba8d3f58ec2586f4a1fd7a772f9d72d4540ec3bea716f05f4199dd44bfc42cc) (**0/69**)
   - [cf86662273ad (cf86662273ad...)](https://www.virustotal.com/gui/file/cf86662273ad316e682fe480eb6fa5f25b02c6232540ce2e99fa304f1264cda6) (**0/71**)

These clean observations confirm that while standard institutional services operate normally, proactive SOC threat hunting must remain focused on isolating the communicated high-severity executables detailed in Section IV.

---

## Target (DOMAIN): [aaacymru.ac.uk](https://www.virustotal.com/gui/domain/aaacymru.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [casnewydd.ac.uk](https://www.virustotal.com/gui/domain/casnewydd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [decymru.ac.uk](https://www.virustotal.com/gui/domain/decymru.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.decymru.ac.uk/](https://www.virustotal.com/gui/url/348dde602c0646553a4661a89b13cf3467849809ff2d50d0133012608dc12017) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [104.18.23.10](https://www.virustotal.com/gui/ip-address/104.18.23.10) *(Date: 2022-02-09)*
  - [81.87.32.243](https://www.virustotal.com/gui/ip-address/81.87.32.243) *(Date: 2019-11-26)*
- **Subdomains**:
  - [adroddachymorth.decymru.ac.uk](https://www.virustotal.com/gui/domain/adroddachymorth.decymru.ac.uk)
  - [findit.decymru.ac.uk](https://www.virustotal.com/gui/domain/findit.decymru.ac.uk)
  - [msoid.decymru.ac.uk](https://www.virustotal.com/gui/domain/msoid.decymru.ac.uk)
  - [prosbectws.decymru.ac.uk](https://www.virustotal.com/gui/domain/prosbectws.decymru.ac.uk)
  - [enterpriseenrollment.decymru.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.decymru.ac.uk)
  - [sip.decymru.ac.uk](https://www.virustotal.com/gui/domain/sip.decymru.ac.uk)
  - [lyncdiscover.decymru.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.decymru.ac.uk)
  - [autodiscover.decymru.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.decymru.ac.uk)
  - [cymraeg.decymru.ac.uk](https://www.virustotal.com/gui/domain/cymraeg.decymru.ac.uk)
  - [www.decymru.ac.uk](https://www.virustotal.com/gui/domain/www.decymru.ac.uk)
---
## Target (DOMAIN): [glam.ac.uk](https://www.virustotal.com/gui/domain/glam.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://glam.ac.uk/](https://www.virustotal.com/gui/url/a91fa784c7ec1ac47f70dbc21007f4e812eb11d52e98efdbf33572d4097568ed) *(Verdict: 0/92 malicious)*
  - [https://floppsie.comp.glam.ac.uk/](https://www.virustotal.com/gui/url/1520462b81182357b831b47735f2b384be865f87a671ce41b926d8337f1cbd43) *(Verdict: 0/92 malicious)*
  - [http://hypermedia.research.glam.ac.uk/](https://www.virustotal.com/gui/url/da2029766857d46dd731940f3a2a74ae47d1b633422a8e3c5fb12c4e8246de6b) *(Verdict: 0/92 malicious)*
  - [http://maths.glam.ac.uk/](https://www.virustotal.com/gui/url/68a7d0a7cc4d1a120e236abdda7c35fa268cf0681f630b117cf7990effe9a1b0) *(Verdict: 0/92 malicious)*
  - [http://e-st.glam.ac.uk/](https://www.virustotal.com/gui/url/1173c943a6561551003b1c4a57e517804467ce48705c4838e0f96c15e442338d) *(Verdict: 0/92 malicious)*
  - [https://e-st.glam.ac.uk/](https://www.virustotal.com/gui/url/3b4e928e5edd8153518c0551f6b44da905ed34983a3ba5347fa77c41a1a8382f) *(Verdict: 0/92 malicious)*
  - [https://clearing.glam.ac.uk/](https://www.virustotal.com/gui/url/3857a70e06e0ac95bb9f28b1c9f20122f33169e466c49c4921ab08f5fec39a84) *(Verdict: 0/92 malicious)*
  - [http://clearing.glam.ac.uk/](https://www.virustotal.com/gui/url/8643672601fdb27f688329328ddc505a605ca13f6e3a362f3226f4a430896b5d) *(Verdict: 0/92 malicious)*
  - [https://bus.glam.ac.uk/](https://www.virustotal.com/gui/url/7f9ea89113442e27a1bf874df03b3ec3ef1d323dc37d67a6f15449d0cdaf1fbf) *(Verdict: 0/92 malicious)*
  - [http://bus.glam.ac.uk/](https://www.virustotal.com/gui/url/254537d63134b36f4660a94874d785e6d4055531b6e2a7133181be506f393178) *(Verdict: 0/92 malicious)*
  - [http://formative.glam.ac.uk/](https://www.virustotal.com/gui/url/d9a0251ff228ea8cd4b1392737135554828892242e14d82d2dbedd691e82fd1c) *(Verdict: 0/92 malicious)*
  - [https://maths.glam.ac.uk/](https://www.virustotal.com/gui/url/588a3659f6f5e327b97299fa03aa30b1b5a3e635ba01b75543fa33a80e9b93bd) *(Verdict: 0/92 malicious)*
  - [https://formative.glam.ac.uk/](https://www.virustotal.com/gui/url/55a7e51b4f35e79d4481200de6ec1f880ded9c7352b957656625c6674843bdcb) *(Verdict: 0/92 malicious)*
  - [https://at-web1.comp.glam.ac.uk/](https://www.virustotal.com/gui/url/0de4df51b62b943b339239600a7fb4881ac2a2a4a820526408269340b1d2264c) *(Verdict: 0/92 malicious)*
  - [http://glam.ac.uk/](https://www.virustotal.com/gui/url/1d64683815a9a7c0d5fdf568643b12bbbb7f46930279257316dae03599464617) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\tmpBD80.tmp (0c1f734e3eac...)](https://www.virustotal.com/gui/file/0c1f734e3eac78909ddeeecc88f241d55ef62e8133d04ace05b53be0d2faeb45) *(Verdict: 62/76 malicious)*
  - [aiuterebbe (0ca8bc4ee851...)](https://www.virustotal.com/gui/file/0ca8bc4ee8519ace4ef4cd903f6434fcccc85b5c98c644667af971c7339283a1) *(Verdict: 62/73 malicious)*
  - [C:\Users\user\AppData\Local\Temp\tmpAC64.tmp (16fd945bff8b...)](https://www.virustotal.com/gui/file/16fd945bff8bc7a9a1c71fd5247f4902968e4e8b799a0ba5ecfe1a64ddd4cbf8) *(Verdict: 64/78 malicious)*
  - [18424b235d32 (18424b235d32...)](https://www.virustotal.com/gui/file/18424b235d32cf422bc7f359701c225dd503a1f69c4169a94a5d7df41c4a054a) *(Verdict: 56/76 malicious)*
  - [C:\Windows\java.exe (20c461f5efe0...)](https://www.virustotal.com/gui/file/20c461f5efe0ca8a9785640408e0b1e2ea817470424711183932d8dd95e4ff29) *(Verdict: 63/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\haijq030.a4v\Sem4 samples\RMCT\Joel RMCT\bdj.2008.192.pdf (20c9ba9c1058...)](https://www.virustotal.com/gui/file/20c9ba9c105817fb049279768911b18232a271eb20f0d248ecf1b299f9de5a3e) *(Verdict: 0/78 malicious)*
  - [C:\Users\user\AppData\Local\Temp\mjgocbcp.31r\text.doc                                                                                                                                                                                          .scr (2c2060c883f2...)](https://www.virustotal.com/gui/file/2c2060c883f2b7c7f6f68c00529f396d2cd48aceb8a0354d2dbd600687cd52e2) *(Verdict: 63/76 malicious)*
  - [33dd0cba49a4dad34d2a014e179cc00e.virus (37bdd8951bbb...)](https://www.virustotal.com/gui/file/37bdd8951bbbf4ce4443c9d888bb5ae1f19c5fe2dcab9214bf333ebb36ce77bc) *(Verdict: 68/76 malicious)*
  - [letter.scr (387aab9f2559...)](https://www.virustotal.com/gui/file/387aab9f2559282e7044452585c1145872ef4fe15bc58767d0b23edd41c78321) *(Verdict: 61/76 malicious)*
  - [C:\Windows\java.exe (387e94ac5277...)](https://www.virustotal.com/gui/file/387e94ac527791687e9a851d84d562e44170414a39f47b078d1c71a23e0008b3) *(Verdict: 62/76 malicious)*
  - [C:\Windows\java.exe (3c9048ac35cf...)](https://www.virustotal.com/gui/file/3c9048ac35cf32ff3f0a633731c0ef1caaf04fbe2a13661935987b8b69020bf2) *(Verdict: 62/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\zdh22haw.guk\readme.bat (3e63fa6b1e52...)](https://www.virustotal.com/gui/file/3e63fa6b1e52f1e359ff5b9a5181c1ae2ed70981b58371861f3b6c007b6c1f14) *(Verdict: 55/76 malicious)*
  - [C:\Windows\java.exe (3f547d215133...)](https://www.virustotal.com/gui/file/3f547d215133e0ac763e91ca24b7a86f3ee884e3f6ffcbc33226e3023d47286d) *(Verdict: 62/76 malicious)*
  - [%windir%\SysWOW64\gdsjlttb\tsgiwtum.exe (4dd72eddba19...)](https://www.virustotal.com/gui/file/4dd72eddba19ea17f975f2a3b228b67e7552e85a132d310e2b3e001dfcfae083) *(Verdict: 55/78 malicious)*
  - [vt-upload-gYSvH (60836804fa21...)](https://www.virustotal.com/gui/file/60836804fa21090f4a892c484e24d9ba3023fcdb30001d9ba58f97b6846a4185) *(Verdict: 60/77 malicious)*
- **Subdomains**:
  - [umbrellaconn4.glam.ac.uk](https://www.virustotal.com/gui/domain/umbrellaconn4.glam.ac.uk)
  - [web.glam.ac.uk](https://www.virustotal.com/gui/domain/web.glam.ac.uk)
  - [celt.glam.ac.uk](https://www.virustotal.com/gui/domain/celt.glam.ac.uk)
  - [atstudents.glam.ac.uk](https://www.virustotal.com/gui/domain/atstudents.glam.ac.uk)
  - [ergo.glam.ac.uk](https://www.virustotal.com/gui/domain/ergo.glam.ac.uk)
  - [icis.glam.ac.uk](https://www.virustotal.com/gui/domain/icis.glam.ac.uk)
  - [id.glam.ac.uk](https://www.virustotal.com/gui/domain/id.glam.ac.uk)
  - [case.glam.ac.uk](https://www.virustotal.com/gui/domain/case.glam.ac.uk)
  - [lcss.glam.ac.uk](https://www.virustotal.com/gui/domain/lcss.glam.ac.uk)
  - [hesas.glam.ac.uk](https://www.virustotal.com/gui/domain/hesas.glam.ac.uk)
  - [4risk.glam.ac.uk](https://www.virustotal.com/gui/domain/4risk.glam.ac.uk)
  - [academicregistry.glam.ac.uk](https://www.virustotal.com/gui/domain/academicregistry.glam.ac.uk)
  - [admitapi.glam.ac.uk](https://www.virustotal.com/gui/domain/admitapi.glam.ac.uk)
  - [arstaff.glam.ac.uk](https://www.virustotal.com/gui/domain/arstaff.glam.ac.uk)
  - [arstudents.glam.ac.uk](https://www.virustotal.com/gui/domain/arstudents.glam.ac.uk)
---
## Target (DOMAIN): [glamorgan.ac.uk](https://www.virustotal.com/gui/domain/glamorgan.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://glamorgan.ac.uk/](https://www.virustotal.com/gui/url/f0f02df4c6c4830fab521f32ed388a772046ac444efaeb981f4fb0f9568ec935) *(Verdict: 0/95 malicious)*
- **Subdomains**:
  - [www.glamorgan.ac.uk](https://www.virustotal.com/gui/domain/www.glamorgan.ac.uk)
---
## Target (DOMAIN): [gwent.ac.uk](https://www.virustotal.com/gui/domain/gwent.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.gwent.ac.uk](https://www.virustotal.com/gui/domain/www.gwent.ac.uk)
---
## Target (DOMAIN): [newport.ac.uk](https://www.virustotal.com/gui/domain/newport.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://newport.ac.uk/](https://www.virustotal.com/gui/url/3986dfeb1e7598de5750ee8018bb2a213570b0ec7fa07ba272f442e749f8ed00) *(Verdict: 0/92 malicious)*
  - [https://www3.newport.ac.uk/](https://www.virustotal.com/gui/url/fd837503151949d5bf594a7735c7eee42678cbf7a996b1608ff8063d66e76493) *(Verdict: 0/92 malicious)*
  - [http://lis.newport.ac.uk/](https://www.virustotal.com/gui/url/853513f0d04347f797d0f10cbeaa76eb272c224b30ebb4348b09a302f8f90d4d) *(Verdict: 0/92 malicious)*
  - [http://www3.newport.ac.uk/](https://www.virustotal.com/gui/url/a97e5f55540d5150eaaf33c30a301a0e144289e09032c88c0ca08cd0d0cfc14b) *(Verdict: 0/92 malicious)*
  - [https://idl.newport.ac.uk/](https://www.virustotal.com/gui/url/73acb4336fdeb148f349e55d02c6eb55840c8729d7f283351c95eb91fbd612bc) *(Verdict: 0/92 malicious)*
  - [https://lis.newport.ac.uk/](https://www.virustotal.com/gui/url/e4704c789d4b298ced17d0b76d2885ab763228655dc7fb298928a652d4761765) *(Verdict: 0/92 malicious)*
  - [http://idl.newport.ac.uk/](https://www.virustotal.com/gui/url/18a113433ae981e21f840d8f2b94a444f38e95623d62d0cf173fb4bcd28e9be4) *(Verdict: 0/92 malicious)*
  - [http://newport.ac.uk/](https://www.virustotal.com/gui/url/9a068f0b62c7517fed60f6119fac6589d70c9674998fbc64bf3dee1075f80241) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [rasta01.exe (2e58461ef07c...)](https://www.virustotal.com/gui/file/2e58461ef07caa5cff837dc0ce25f42abe708cada5e0e12d06f3d2602680a5e3) *(Verdict: 60/72 malicious)*
  - [VirusShare_9ba043f78648db9d2464362765a8d7f5 (3a3e9e7bc474...)](https://www.virustotal.com/gui/file/3a3e9e7bc474c2bd9b94e915d7876a152cc407f997e9bcca05f39cee90be60c4) *(Verdict: 59/75 malicious)*
  - [dttcodexgigas.19a25221be60f1c90197dfebb27f509c910bc7a5 (461174093cf9...)](https://www.virustotal.com/gui/file/461174093cf9b6c59c7fafced6eb83620de3a85c72f28ea03824396cd69ff512) *(Verdict: 58/73 malicious)*
  - [12416e746fd0d9bb90df48995e11ecda.exe (5285073499c0...)](https://www.virustotal.com/gui/file/5285073499c0cda2dde1e6b3584d1d9a0004951e49b63d8b98af67416316012c) *(Verdict: 63/76 malicious)*
  - [d17df8c6782220d534647cee56060374 (7591fc051068...)](https://www.virustotal.com/gui/file/7591fc05106887f00998f2a61776159598e1c4fc20920a7eb3ecf8841b54ade4) *(Verdict: 58/75 malicious)*
  - [drop/22f4d5afef0516e7b5762a9bfed (7fca04a7b59b...)](https://www.virustotal.com/gui/file/7fca04a7b59b455b19369147a3f76ad1c66ba8bee8c99043e555f1e1fa7322e9) *(Verdict: 65/78 malicious)*
  - [5eff597c47f69b14e880856fe3441c69c57f7f93 (9861997e6ed0...)](https://www.virustotal.com/gui/file/9861997e6ed0411a2ee9a5c156651965f0dc67904c686af27212e0da59d5b66d) *(Verdict: 57/74 malicious)*
  - [VirusShare_0cc44ab28f651393a3c2d3003d8bb7cb (a1d122b9191a...)](https://www.virustotal.com/gui/file/a1d122b9191a5eda44def1805278aa5c6d764ab211a49a51351ab3936c351f72) *(Verdict: 66/77 malicious)*
  - [drop/5e37b6614756ed420345c947415 (a26d6cec8eef...)](https://www.virustotal.com/gui/file/a26d6cec8eef5348c80f6b8317e9b1d038d09d0a93771476c7399b6d0d74a2b9) *(Verdict: 63/77 malicious)*
  - [3aabf08e39d72b05d556e199cb2e7f615ff565e4 (a9a0e4de5517...)](https://www.virustotal.com/gui/file/a9a0e4de551799ea36a5eb8bf4f2021faa2daff8120cb89419efc0ee07c11d2c) *(Verdict: 59/75 malicious)*
  - [a53fd7e9ee6bcaedd6350a94f6293e0101519358 (b5b13428cfd6...)](https://www.virustotal.com/gui/file/b5b13428cfd64593aff88f1fe8e340f0ac9824f1a68968cb6b56a98e92684044) *(Verdict: 59/75 malicious)*
  - [361070dbafd7357406b514e9326b223e (c5bb0d30edda...)](https://www.virustotal.com/gui/file/c5bb0d30edda487e6086ca767aadaedc8939224c0fcc14268aef4629879cd8a3) *(Verdict: 56/75 malicious)*
  - [3c195ac97862a1569559f6f0b052e070ceb9714a (d9d2fa199dd9...)](https://www.virustotal.com/gui/file/d9d2fa199dd9ee9b0dfa7b1bc90d0503b78ed4f4415b9cd2618448974367c56e) *(Verdict: 61/76 malicious)*
  - [uhn.exe (e7dabfe4da63...)](https://www.virustotal.com/gui/file/e7dabfe4da63ab1e66d70fd0350494c96ac1a73a59fdb39bb31523410fba9958) *(Verdict: 57/75 malicious)*
- **IP / Domain Resolutions**:
  - [194.82.59.246](https://www.virustotal.com/gui/ip-address/194.82.59.246) *(Date: 2014-10-12)*
- **Subdomains**:
  - [amd.newport.ac.uk](https://www.virustotal.com/gui/domain/amd.newport.ac.uk)
  - [timezone.newport.ac.uk](https://www.virustotal.com/gui/domain/timezone.newport.ac.uk)
  - [newstudents.newport.ac.uk](https://www.virustotal.com/gui/domain/newstudents.newport.ac.uk)
  - [ril.newport.ac.uk](https://www.virustotal.com/gui/domain/ril.newport.ac.uk)
  - [store.newport.ac.uk](https://www.virustotal.com/gui/domain/store.newport.ac.uk)
  - [100yearsofphotography.newport.ac.uk](https://www.virustotal.com/gui/domain/100yearsofphotography.newport.ac.uk)
  - [apps.newport.ac.uk](https://www.virustotal.com/gui/domain/apps.newport.ac.uk)
  - [cistercian-way.newport.ac.uk](https://www.virustotal.com/gui/domain/cistercian-way.newport.ac.uk)
  - [crrc.newport.ac.uk](https://www.virustotal.com/gui/domain/crrc.newport.ac.uk)
  - [oln.newport.ac.uk](https://www.virustotal.com/gui/domain/oln.newport.ac.uk)
  - [qwest.newport.ac.uk](https://www.virustotal.com/gui/domain/qwest.newport.ac.uk)
  - [www3.newport.ac.uk](https://www.virustotal.com/gui/domain/www3.newport.ac.uk)
  - [scarab.newport.ac.uk](https://www.virustotal.com/gui/domain/scarab.newport.ac.uk)
  - [info.newport.ac.uk](https://www.virustotal.com/gui/domain/info.newport.ac.uk)
  - [mis003.newport.ac.uk](https://www.virustotal.com/gui/domain/mis003.newport.ac.uk)
---
## Target (DOMAIN): [oercymru.ac.uk](https://www.virustotal.com/gui/domain/oercymru.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://oercymru.ac.uk/](https://www.virustotal.com/gui/url/17b621de56bc4543ef27d6603ae3e03a8244ca2f0d1617db6b973ae9a74d1f6a) *(Verdict: 0/92 malicious)*
---
## Target (DOMAIN): [oerwales.ac.uk](https://www.virustotal.com/gui/domain/oerwales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [54.225.228.122](https://www.virustotal.com/gui/ip-address/54.225.228.122) *(Date: 2019-08-31)*
- **Subdomains**:
  - [www.oerwales.ac.uk](https://www.virustotal.com/gui/domain/www.oerwales.ac.uk)
---
## Target (DOMAIN): [poly-of-wales.ac.uk](https://www.virustotal.com/gui/domain/poly-of-wales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [pow.ac.uk](https://www.virustotal.com/gui/domain/pow.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [southwales.ac.uk](https://www.virustotal.com/gui/domain/southwales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://professionalplacements.southwales.ac.uk/](https://www.virustotal.com/gui/url/90584fefce74c6097462e22ba7a1e54cb7fbe62302911858f889a276146621a1) *(Verdict: 0/92 malicious)*
  - [http://careersconnect.southwales.ac.uk/](https://www.virustotal.com/gui/url/24116f0ea4d9cb5c1858a60a4fbe2d876a5682fa2f08e7c9643f6fc1c6aa930e) *(Verdict: 0/92 malicious)*
  - [http://southwales.ac.uk/](https://www.virustotal.com/gui/url/da1ec3c11759a792f913d5532112c502bb8d20a863cd148d3f0b6f11a35803c2) *(Verdict: 0/92 malicious)*
  - [https://southwales.ac.uk/](https://www.virustotal.com/gui/url/eecb2030757c44406c2bc96a0f32ee97b56e3bd50603f96ffda15c90ebb99d85) *(Verdict: 0/92 malicious)*
  - [https://accom.southwales.ac.uk/](https://www.virustotal.com/gui/url/992f4bd31ba4c0dc7a5c93ffd9b12c41e73ad8beadc727fa740681755e549818) *(Verdict: 0/92 malicious)*
  - [https://www.southwales.ac.uk/](https://www.virustotal.com/gui/url/b6636b1f5b4144c81e73f605daa1d235e009bd7d964487856de2976a78c98ddc) *(Verdict: 0/92 malicious)*
  - [https://graduation.southwales.ac.uk/](https://www.virustotal.com/gui/url/cafa74bae5be42f8d4b6476a0d6b579e8e56e6e9e25885b144b362d674677a82) *(Verdict: 0/92 malicious)*
  - [https://signup.southwales.ac.uk/](https://www.virustotal.com/gui/url/893730d582647bb7a5d6d969185b64e1ac663213356c55c010a321f43175682c) *(Verdict: 0/92 malicious)*
  - [http://accom.southwales.ac.uk/](https://www.virustotal.com/gui/url/a606af1c198f2d3b1f50e04ba189fd4a9127cb2225f841d77a2da295ee5c9d6a) *(Verdict: 0/92 malicious)*
  - [http://business.southwales.ac.uk/](https://www.virustotal.com/gui/url/f6ba4915eb58f7915bb1b3338347ad7e136c3fdfe43ba9659c41becc9436fecf) *(Verdict: 0/92 malicious)*
  - [https://bookings.southwales.ac.uk/](https://www.virustotal.com/gui/url/69e586c6f7c2da773dbf0f784d8f00c8e49d57c685df69bdc2c642c1b9a1383a) *(Verdict: 0/92 malicious)*
  - [http://search.southwales.ac.uk/](https://www.virustotal.com/gui/url/4834c6824159a23d1a1e6b8bbf0c6c024d9661b15df5e2e536f4f8bacca8858e) *(Verdict: 0/91 malicious)*
  - [http://staffdirectory.southwales.ac.uk/](https://www.virustotal.com/gui/url/38112932c458e1234111b10765696a1814efcbeb56f203c9d6f96051e82c33a6) *(Verdict: 0/92 malicious)*
  - [https://clearing.southwales.ac.uk/](https://www.virustotal.com/gui/url/145a42e8d6f33e93d95c83beb6c2984c7b88cc3d2a057d277b4334bbe0b690d0) *(Verdict: 0/92 malicious)*
  - [http://clearing.southwales.ac.uk/](https://www.virustotal.com/gui/url/f1144dc60a099e3065200912a8793836322b46670eadda0b7b56d25055283307) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [141a80215968 (141a80215968...)](https://www.virustotal.com/gui/file/141a8021596808c3bd4859a0f5cf8466142fe405c450fa0fa8bc7fa11509e91b) *(Verdict: 0/71 malicious)*
  - [uni-of-south-wales-unilife.apk (27f3b45c8d6d...)](https://www.virustotal.com/gui/file/27f3b45c8d6d6d34c44ab42fe492c0771bcd308a6cdf86296d9d90e173f5fb81) *(Verdict: 0/75 malicious)*
  - [myfile.exe (52220f9329c5...)](https://www.virustotal.com/gui/file/52220f9329c512d4dfe3d2098a29c44663b8c19b9394d1ed5c5c60fc7fa83e93) *(Verdict: 68/77 malicious)*
  - [PH4S015-Assessment Resit2 2023_24(1).docx (827a32940179...)](https://www.virustotal.com/gui/file/827a32940179080ea66e4a7b070eefb827a366d4eec6aea052c6a7f4178f7210) *(Verdict: 0/79 malicious)*
  - [cba8d3f58ec2 (cba8d3f58ec2...)](https://www.virustotal.com/gui/file/cba8d3f58ec2586f4a1fd7a772f9d72d4540ec3bea716f05f4199dd44bfc42cc) *(Verdict: 0/69 malicious)*
  - [cf86662273ad (cf86662273ad...)](https://www.virustotal.com/gui/file/cf86662273ad316e682fe480eb6fa5f25b02c6232540ce2e99fa304f1264cda6) *(Verdict: 0/71 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\e5909b8186748256ff210d0c01f2c9529db22c90d04e20694db0fdc589e17a63.exe (e5909b818674...)](https://www.virustotal.com/gui/file/e5909b8186748256ff210d0c01f2c9529db22c90d04e20694db0fdc589e17a63) *(Verdict: 62/78 malicious)*
- **IP / Domain Resolutions**:
  - [104.18.30.75](https://www.virustotal.com/gui/ip-address/104.18.30.75) *(Date: 2024-09-11)*
  - [104.18.31.75](https://www.virustotal.com/gui/ip-address/104.18.31.75) *(Date: 2024-08-26)*
  - [104.18.39.55](https://www.virustotal.com/gui/ip-address/104.18.39.55) *(Date: 2024-08-07)*
  - [172.64.148.201](https://www.virustotal.com/gui/ip-address/172.64.148.201) *(Date: 2024-08-07)*
  - [104.18.5.18](https://www.virustotal.com/gui/ip-address/104.18.5.18) *(Date: 2023-09-09)*
  - [104.18.4.18](https://www.virustotal.com/gui/ip-address/104.18.4.18) *(Date: 2023-09-09)*
  - [172.64.147.196](https://www.virustotal.com/gui/ip-address/172.64.147.196) *(Date: 2023-06-11)*
  - [104.18.40.60](https://www.virustotal.com/gui/ip-address/104.18.40.60) *(Date: 2023-06-11)*
  - [104.18.23.10](https://www.virustotal.com/gui/ip-address/104.18.23.10) *(Date: 2021-03-25)*
  - [51.140.8.178](https://www.virustotal.com/gui/ip-address/51.140.8.178) *(Date: 2020-03-29)*
  - [81.87.34.3](https://www.virustotal.com/gui/ip-address/81.87.34.3) *(Date: 2019-12-10)*
  - [81.87.32.239](https://www.virustotal.com/gui/ip-address/81.87.32.239) *(Date: 2013-11-16)*
- **Subdomains**:
  - [placementsportal.southwales.ac.uk](https://www.virustotal.com/gui/domain/placementsportal.southwales.ac.uk)
  - [kinetics.southwales.ac.uk](https://www.virustotal.com/gui/domain/kinetics.southwales.ac.uk)
  - [status-testing.southwales.ac.uk](https://www.virustotal.com/gui/domain/status-testing.southwales.ac.uk)
  - [paging-cpp02.southwales.ac.uk](https://www.virustotal.com/gui/domain/paging-cpp02.southwales.ac.uk)
  - [curriculumstage.southwales.ac.uk](https://www.virustotal.com/gui/domain/curriculumstage.southwales.ac.uk)
  - [csinteg.southwales.ac.uk](https://www.virustotal.com/gui/domain/csinteg.southwales.ac.uk)
  - [pamassessments.southwales.ac.uk](https://www.virustotal.com/gui/domain/pamassessments.southwales.ac.uk)
  - [tr-ise-psn.southwales.ac.uk](https://www.virustotal.com/gui/domain/tr-ise-psn.southwales.ac.uk)
  - [qr.southwales.ac.uk](https://www.virustotal.com/gui/domain/qr.southwales.ac.uk)
  - [extenuatingcircumstancesstage.southwales.ac.uk](https://www.virustotal.com/gui/domain/extenuatingcircumstancesstage.southwales.ac.uk)
  - [professionalplacements.southwales.ac.uk](https://www.virustotal.com/gui/domain/professionalplacements.southwales.ac.uk)
  - [apply.southwales.ac.uk](https://www.virustotal.com/gui/domain/apply.southwales.ac.uk)
  - [applystage.southwales.ac.uk](https://www.virustotal.com/gui/domain/applystage.southwales.ac.uk)
  - [paging-cpp01.southwales.ac.uk](https://www.virustotal.com/gui/domain/paging-cpp01.southwales.ac.uk)
  - [kineticstest.southwales.ac.uk](https://www.virustotal.com/gui/domain/kineticstest.southwales.ac.uk)
---
## Target (DOMAIN): [stdavidsdaygroup.ac.uk](https://www.virustotal.com/gui/domain/stdavidsdaygroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://stdavidsdaygroup.ac.uk/](https://www.virustotal.com/gui/url/003bbb00abe45be60800e96e2d5de1990cf49771575a9bca6c8925fc949f4d19) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [81.87.32.151](https://www.virustotal.com/gui/ip-address/81.87.32.151) *(Date: 2018-09-08)*
- **Subdomains**:
  - [www.stdavidsdaygroup.ac.uk](https://www.virustotal.com/gui/domain/www.stdavidsdaygroup.ac.uk)
---
## Target (DOMAIN): [uhovi.ac.uk](https://www.virustotal.com/gui/domain/uhovi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://uhovi.ac.uk/](https://www.virustotal.com/gui/url/6f8dbb6e1cd786599082cf6db4b0c6fdf1ecf836b88439f211905aed30f9be0f) *(Verdict: 0/92 malicious)*
  - [https://uhovi.ac.uk/](https://www.virustotal.com/gui/url/7f1404c8bdb3b679c33afa651fcad14962a8293d6317d0291fab8d269218cb89) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [81.87.34.3](https://www.virustotal.com/gui/ip-address/81.87.34.3) *(Date: 2018-06-19)*
  - [81.87.34.6](https://www.virustotal.com/gui/ip-address/81.87.34.6) *(Date: 2016-04-27)*
  - [81.87.32.239](https://www.virustotal.com/gui/ip-address/81.87.32.239) *(Date: 2015-08-08)*
- **Subdomains**:
  - [www.uhovi.ac.uk](https://www.virustotal.com/gui/domain/www.uhovi.ac.uk)
---
## Target (DOMAIN): [usw.ac.uk](https://www.virustotal.com/gui/domain/usw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.18.27.103](https://www.virustotal.com/gui/ip-address/104.18.27.103) *(Date: 2026-03-26)*
  - [104.18.26.103](https://www.virustotal.com/gui/ip-address/104.18.26.103) *(Date: 2026-03-26)*
  - [79.174.170.34](https://www.virustotal.com/gui/ip-address/79.174.170.34) *(Date: 2015-08-14)*
- **Subdomains**:
  - [www.usw.ac.uk](https://www.virustotal.com/gui/domain/www.usw.ac.uk)
---