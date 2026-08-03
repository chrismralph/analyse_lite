# GTI Analysis Report
Generated on: 2026-07-31 13:19:27


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Assessment for Middlesex University

---

## I. Executive Summary

This Executive Risk Report presents an analysis of threat intelligence telemetry associated with domain infrastructure for Middlesex University, specifically evaluating targets [mdx.ac.uk](https://www.virustotal.com/gui/domain/mdx.ac.uk) and [middlesex.ac.uk](https://www.virustotal.com/gui/domain/middlesex.ac.uk). 

Both primary organizational domain names currently retain clean security assessment verdicts (**0/91 security vendors** flagging them as malicious, resulting in an overall verdict of **UNDETECTED**). However, cross-infrastructure telemetry reveals significant threat exposure driven by high-severity malware samples communicating with or executing within the environment surrounding [mdx.ac.uk](https://www.virustotal.com/gui/domain/mdx.ac.uk).

Key findings include:
- **Active Malicious File Telemetry**: A total of **10 highly malicious binary executables**—with engine detection rates reaching as high as **69/75 vendors**—have established network communications with [mdx.ac.uk](https://www.virustotal.com/gui/domain/mdx.ac.uk).
- **Execution Path Anomalies**: Malicious binaries exhibit persistence and staging patterns residing in standard Windows execution directories (e.g., `%windir%`, `System32`, `SysWOW64`) as well as user temp directories (`%AppData%\Local\Temp`).
- **Infrastructure Surface**: Broader mapping identified multiple administrative, authentication, archive, and UAT (User Acceptance Testing) subdomains (e.g., [mysisadmin.mdx.ac.uk](https://www.virustotal.com/gui/domain/mysisadmin.mdx.ac.uk), [verify-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/verify-uat.mdx.ac.uk)), alongside associated IP addresses across AWS, Microsoft, and regional hosting providers.

While the primary web properties remain clean, the volume of malware communicating with institutional domains poses an elevated risk of secondary compromise, endpoint infection propagation, or domain abuse for Command-and-Control (C2) / exfiltration traffic.

---

## II. Threat Actors and Campaigns

Direct attribution to specific named threat actors (e.g., APT groups or specific ransomware syndicates) is currently **unconfirmed** based solely on the raw VT telemetry dataset. However, analysis of execution behaviors and binary characteristics points to active campaigns utilizing commodity loader and Trojan infrastructure:

1. **Randomized Folder & Filename Generation (Loader Behavior)**:
   - Multiple binaries demonstrate automated obfuscation tactics by dropping executables into randomized subdirectories under system folders. Examples include [c:\windows\system32\frdtzylb\dqehjjhu.exe (27bea223b5fe...)](https://www.virustotal.com/gui/file/27bea223b5fe373d69267971c1af0df3fbb373cb087a4d30966cc89dd0ac9197) and [%windir%\SysWOW64\iwzffqfe\krusttjx.exe (8ec74dfff660...)](https://www.virustotal.com/gui/file/8ec74dfff66068f1be1034ea73696ae974230fb420ea65d0b668ab5d0261a09e).
   - This technique is consistent with widespread Trojan distribution campaigns attempting to bypass static file path detection rules.

2. **Endpoint Targeting and Temp Directory Staging**:
   - Binaries such as [C:\Users\Virtual\AppData\Local\Temp\1e3301838c832579694fdaf53f9655fbd7260dd5936518c7f795eb2c5979a9bc.exe (1e3301838c83...)](https://www.virustotal.com/gui/file/1e3301838c832579694fdaf53f9655fbd7260dd5936518c7f795eb2c5979a9bc) and [C:\Users\<USER>\AppData\Local\Temp\tweecaen.exe (27935be5943b...)](https://www.virustotal.com/gui/file/27935be5943bbf724468760da3a26b71396f258c4bdba2fdfc0521934a6981d5) reflect sandbox or user endpoint infections reaching out to institutional infrastructure. 

3. **Academic Infrastructure Exploitation Trend**:
   - Threat actors frequently target educational domain spaces like [mdx.ac.uk](https://www.virustotal.com/gui/domain/mdx.ac.uk) to leverage trusted domain reputation, bypass web application firewalls (WAFs), or establish covert channels through legitimate institutional web services.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & Threat Hunting**:
   - Immediately query EDR/SIEM telemetry for execution paths matching `%windir%\*.exe`, `%windir%\System32\*\*.exe`, `%windir%\SysWOW64\*\*.exe`, and `%LocalAppData%\Temp\*.exe`.
   - Terminate processes and isolate endpoints presenting matches to high-confidence malicious hashes listed in Section IV.

2. **Subdomain and Exposure Hardening**:
   - Audit and enforce Strict Access Control Lists (ACLs) and Multi-Factor Authentication (MFA) across exposed UAT and administrative subdomains, specifically [mysisadmin.mdx.ac.uk](https://www.virustotal.com/gui/domain/mysisadmin.mdx.ac.uk), [dcwadmin-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/dcwadmin-uat.mdx.ac.uk), and [verify-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/verify-uat.mdx.ac.uk).

3. **Egress Traffic Inspection**:
   - Inspect DNS and HTTP egress logs originating from infected endpoint segments destined for [mdx.ac.uk](https://www.virustotal.com/gui/domain/mdx.ac.uk) endpoints to determine if communication represents C2 beaconing, data exfiltration, or legitimate user interaction with infected devices.

### YARA Rules Draft

The following YARA rules are designed to detect execution artifacts and path signatures associated with the malicious binaries communicating with the domain infrastructure:

```yara
rule Malicious_Educational_Communicating_Binaries {
    meta:
        description = "Detects malicious executables communicating with target domain infrastructure based on file pathing and naming patterns."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"

    strings:
        $pe_magic = { 4D 5A }
        $path_syswow64 = "\\SysWOW64\\" ascii wide nocase
        $path_system32 = "\\System32\\" ascii wide nocase
        $path_temp = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $rand_subfolder1 = "\\frdtzylb\\" ascii wide nocase
        $rand_subfolder2 = "\\iwzffqfe\\" ascii wide nocase

    condition:
        $pe_magic at 0 and
        (
            (any of ($path_*) and any of ($rand_subfolder*)) or
            ($path_temp and filesize < 10MB)
        )
}
```

```yara
rule High_Detection_Trojan_WinRoot {
    meta:
        description = "Detects malicious binaries staged directly within the Windows root or System directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"

    strings:
        $pe_magic = { 4D 5A }
        $win_root = "C:\\Windows\\" ascii wide nocase
        $exe_krp = "krpujuds.exe" ascii wide nocase
        $exe_twe = "tweecaen.exe" ascii wide nocase
        $exe_dqe = "dqehjjhu.exe" ascii wide nocase

    condition:
        $pe_magic at 0 and
        ($win_root or any of ($exe_*))
}
```

### Network Blocklist Candidates

The following IP addresses have historically resolved to [mdx.ac.uk](https://www.virustotal.com/gui/domain/mdx.ac.uk) or [middlesex.ac.uk](https://www.virustotal.com/gui/domain/middlesex.ac.uk) and should be evaluated in network gateway security devices for perimeter logging and conditional access blocking where appropriate:

- [35.71.145.196](https://www.virustotal.com/gui/ip-address/35.71.145.196) (Observed: 2024-04-24)
- [52.223.41.154](https://www.virustotal.com/gui/ip-address/52.223.41.154) (Observed: 2024-04-24)
- [104.47.5.36](https://www.virustotal.com/gui/ip-address/104.47.5.36) (Observed: 2021-12-17)
- [104.47.4.36](https://www.virustotal.com/gui/ip-address/104.47.4.36) (Observed: 2021-11-20)
- [104.47.6.36](https://www.virustotal.com/gui/ip-address/104.47.6.36) (Observed: 2021-11-20)
- [43.245.43.69](https://www.virustotal.com/gui/ip-address/43.245.43.69) (Observed: 2023-06-04 / 2019-12-06)
- [185.64.253.63](https://www.virustotal.com/gui/ip-address/185.64.253.63) (Observed: 2015-10-08)

---

## IV. Key Threats Identified

A significant cluster of malicious binaries has been identified actively communicating with [mdx.ac.uk](https://www.virustotal.com/gui/domain/mdx.ac.uk). Below is the breakdown structured by severity level.

### 1. Critical Severity Threats (>60 Detection Verdicts)

- **[C:\Windows\krpujuds.exe (887cfc004397...)](https://www.virustotal.com/gui/file/887cfc004397493d32a787f5f643a9964d672c3a499d5af4e7ee3566f79b0a60)**
  - **Verdict**: **69/75 Malicious**
  - **Path**: `C:\Windows\krpujuds.exe`
  - **Analysis**: Represents the highest-risk payload in the dataset. Dropping an executable directly into `%windir%` requires elevated permissions, suggesting execution following administrative privilege escalation.

- **[C:\Users\Virtual\AppData\Local\Temp\1e3301838c832579694fdaf53f9655fbd7260dd5936518c7f795eb2c5979a9bc.exe (1e3301838c83...)](https://www.virustotal.com/gui/file/1e3301838c832579694fdaf53f9655fbd7260dd5936518c7f795eb2c5979a9bc)**
  - **Verdict**: **62/77 Malicious**
  - **Path**: `C:\Users\Virtual\AppData\Local\Temp\`
  - **Analysis**: Executes from user temp space within virtualized/sandbox environments, indicative of automated malware sandbox detonation or user initial access vector.

- **[C:\Users\<USER>\AppData\Local\Temp\tweecaen.exe (27935be5943b...)](https://www.virustotal.com/gui/file/27935be5943bbf724468760da3a26b71396f258c4bdba2fdfc0521934a6981d5)**
  - **Verdict**: **62/78 Malicious**
  - **Path**: `C:\Users\<USER>\AppData\Local\Temp\tweecaen.exe`
  - **Analysis**: High-confidence Trojan payload executing out of local user profile temporary folders.

- **[c:\windows\system32\frdtzylb\dqehjjhu.exe (27bea223b5fe...)](https://www.virustotal.com/gui/file/27bea223b5fe373d69267971c1af0df3fbb373cb087a4d30966cc89dd0ac9197)**
  - **Verdict**: **62/78 Malicious**
  - **Path**: `c:\windows\system32\frdtzylb\dqehjjhu.exe`
  - **Analysis**: Staged inside System32 within a secondary pseudo-random folder (`frdtzylb`), demonstrating persistence and evasion capabilities.

- **[467a6fdd1ec5 (467a6fdd1ec5...)](https://www.virustotal.com/gui/file/467a6fdd1ec599cdc8b6f6ea168e6885a58d35c896f7d0905f009d4e471128d9)**
  - **Verdict**: **62/76 Malicious**
  - **Analysis**: Unnamed executable artifact displaying widespread vendor detection consensus.

### 2. High Severity Threats (40–59 Detection Verdicts)

- **[Skxs8 (49fba96cb3e7...)](https://www.virustotal.com/gui/file/49fba96cb3e74e4d45ecdb151dfda745891aff86130bbaa1a038393d55f16797)**
  - **Verdict**: **53/75 Malicious**
- **[6ZmUv (856f0613f024...)](https://www.virustotal.com/gui/file/856f0613f024de14ba344a333c345964f628c76d7a4f6f0ea4a8cd3175ce7d38)**
  - **Verdict**: **50/76 Malicious**
- **[%windir%\SysWOW64\iwzffqfe\krusttjx.exe (8ec74dfff660...)](https://www.virustotal.com/gui/file/8ec74dfff66068f1be1034ea73696ae974230fb420ea65d0b668ab5d0261a09e)**
  - **Verdict**: **50/72 Malicious**
  - **Path**: `%windir%\SysWOW64\iwzffqfe\krusttjx.exe`
  - **Analysis**: 32-bit subsystem binary running on 64-bit systems, employing subfolder obfuscation inside SysWOW64.
- **[3eda3da80606877da024f4c6ea16d0bf3b6c92155ad0f12b714d4564c868cbd3.vir (3eda3da80606...)](https://www.virustotal.com/gui/file/3eda3da80606877da024f4c6ea16d0bf3b6c92155ad0f12b714d4564c868cbd3)**
  - **Verdict**: **46/53 Malicious**
  - **Analysis**: Renamed `.vir` sample indicating quarantined or captured malware artifact communicating with target infrastructure.
- **[C:\Users\<USER>\gwwwlcia.exe (b04e30e60912...)](https://www.virustotal.com/gui/file/b04e30e60912bd6c15e56588d90bcb2b2da4ecf1227e20213c0eb39a764a2a1d)**
  - **Verdict**: **41/73 Malicious**
  - **Path**: `C:\Users\<USER>\gwwwlcia.exe`

---

## V. Undetected/Benign Observations

Alongside the malicious file cluster, several legitimate and non-malicious objects were identified in association with [mdx.ac.uk](https://www.virustotal.com/gui/domain/mdx.ac.uk) and [middlesex.ac.uk](https://www.virustotal.com/gui/domain/middlesex.ac.uk).

### Benign & Undetected Communicating Files

1. **Document Templates & Academic Records**:
   - **[Application Form Middlesex University.doc (1944c09130c6...)](https://www.virustotal.com/gui/file/1944c09130c6150ece680a9949b9ee5ec1524daf442504a43aa8f162d7d53f1c)** (*Verdict: 0/73 malicious*): Legitimate university admission/application form document.
   - **[/__data/assets/word_doc/0033/587247/Appendix-5g-Partnership-Agreement-Template-2020_21-Final_.docx (65934cec0966...)](https://www.virustotal.com/gui/file/65934cec096601b12ef08e462762d6d1263a0e6e2683b93d58de387d63b82f8b)** (*Verdict: 0/73 malicious*): Official partnership agreement document hosted on institutional asset paths.
   - **[RF87.pdf (297c73d7ac1f...)](https://www.virustotal.com/gui/file/297c73d7ac1fd197e8ab333b1c95e3ad983385a47364dc982ae9c19b10616171)** (*Verdict: 0/75 malicious*): Standard PDF document.

2. **Web Scripts & Unclassified Files**:
   - **[getUpload.php (0f3eda2865d1...)](https://www.virustotal.com/gui/file/0f3eda2865d1aedbba883be8612ff63570a767f8a1797cef6282aaaedaaa51d4)** (*Verdict: 0/76 malicious*): Server-side PHP script utilized for web file upload functions.
   - **[018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514)** (*Verdict: Undetected*): Unclassified file sample.

### Clean Subdomains and Web Infrastructure

All contacted institutional subdomains and URLs returned **0/92 malicious verdicts**, confirming that official institutional web servers are currently unflagged by public vendor engines. Key clean assets include:

- **Web Portal Infrastructure**: [https://www.mdx.ac.uk/](https://www.virustotal.com/gui/url/639adcee7e488fb7a866d2bd5d14da5d32b48bcacd39336d5353641e585b3ca1), [http://cs.mdx.ac.uk/](https://www.virustotal.com/gui/url/cc70046ade15325643acc24517ff9c9eaa22676447dd0b9cb21c0a06ef5b8b55), [https://cs.mdx.ac.uk/](https://www.virustotal.com/gui/url/7dfae6acb40685f8fe4c806e3ac73e507b4b8622720095826b03342cbac651d7), [www.middlesex.ac.uk](https://www.virustotal.com/gui/domain/www.middlesex.ac.uk).
- **Academic & Research Systems**: [https://eprints.mdx.ac.uk/](https://www.virustotal.com/gui/url/8018ca6a398f90ed669ee77198aa6f66cfe023321156d6888e958115dae26402), [http://moodlekaf.mdx.ac.uk/](https://www.virustotal.com/gui/url/db6c55baf5f8b37ec8ed8101cbe22e1de9f713d1fe5ee073c44b985094b47c07), [https://5g-iot.mdx.ac.uk/](https://www.virustotal.com/gui/url/c189f03405bd7c85904dcb8c9f49e036dc93cf84bce33169ee116f51492445aa), [https://librarysearch.mdx.ac.uk/](https://www.virustotal.com/gui/url/2f4264f949724b2a0ebfb28c7a788da54baa75cd6692f058a35ba4df68319851), [http://libguides.mdx.ac.uk/](https://www.virustotal.com/gui/url/84979274f92c97e987d753a29291da881447affe839227db158cd986273cf04e).
- **Development & Staging Subdomains**: [http://sat-dev.mdx.ac.uk/](https://www.virustotal.com/gui/url/b61202547e872d82aaec9f8dc60cd0050e33fea319aacd9350a1079abf9ac3cb), [http://lhen-sat-webc.mdx.ac.uk/](https://www.virustotal.com/gui/url/e0b5acf1957f4ded9155b42933573faca5b0aaff07120b102555b79526adaabb), [http://sat-chaos.mdx.ac.uk/](https://www.virustotal.com/gui/url/77e3c6a1a4b2a21ad1c675a238e29d16d95999d850369374c87d2b3cc49910ef), [http://sat-hop01.mdx.ac.uk/](https://www.virustotal.com/gui/url/11aa7462d88a8f0d922404681f347f4a5adff5639dde8bcbf3bcd005fd39cd2b), [https://dt.mdx.ac.uk/](https://www.virustotal.com/gui/url/9125cbbc5255d6b52a066f0457f547b5a7cdf96287b64ae551cc9fa0eaa34903).
- **Subdomain Inventory**:
  - Administrative & Auth: [mysisadmin.mdx.ac.uk](https://www.virustotal.com/gui/domain/mysisadmin.mdx.ac.uk), [unipas.mdx.ac.uk](https://www.virustotal.com/gui/domain/unipas.mdx.ac.uk), [touchnet.mdx.ac.uk](https://www.virustotal.com/gui/domain/touchnet.mdx.ac.uk).
  - UAT Testing Environments: [digitaldocs-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/digitaldocs-uat.mdx.ac.uk), [dcwapi-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/dcwapi-uat.mdx.ac.uk), [verify-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/verify-uat.mdx.ac.uk), [verifications-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/verifications-uat.mdx.ac.uk), [dcwadmin-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/dcwadmin-uat.mdx.ac.uk).
  - Archives & Services: [ai-archive.mdx.ac.uk](https://www.virustotal.com/gui/domain/ai-archive.mdx.ac.uk), [sobarchive.mdx.ac.uk](https://www.virustotal.com/gui/domain/sobarchive.mdx.ac.uk), [surveys.mdx.ac.uk](https://www.virustotal.com/gui/domain/surveys.mdx.ac.uk), [dcwapi.mdx.ac.uk](https://www.virustotal.com/gui/domain/dcwapi.mdx.ac.uk), [lhen-sat-webd.mdx.ac.uk](https://www.virustotal.com/gui/domain/lhen-sat-webd.mdx.ac.uk), [lhen-sat-glogs.mdx.ac.uk](https://www.virustotal.com/gui/domain/lhen-sat-glogs.mdx.ac.uk), [lln1p-spca01.mdx.ac.uk](https://www.virustotal.com/gui/domain/lln1p-spca01.mdx.ac.uk).

---

## Target (DOMAIN): [mdx.ac.uk](https://www.virustotal.com/gui/domain/mdx.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cs.mdx.ac.uk/](https://www.virustotal.com/gui/url/cc70046ade15325643acc24517ff9c9eaa22676447dd0b9cb21c0a06ef5b8b55) *(Verdict: 0/92 malicious)*
  - [https://cs.mdx.ac.uk/](https://www.virustotal.com/gui/url/7dfae6acb40685f8fe4c806e3ac73e507b4b8622720095826b03342cbac651d7) *(Verdict: 0/92 malicious)*
  - [https://mdx.ac.uk/](https://www.virustotal.com/gui/url/c910489f1a8d1d8f426950a3dbe827a8797404dad0ea2b8a8b9e59b8d4bc111a) *(Verdict: 0/92 malicious)*
  - [http://mdx.ac.uk/](https://www.virustotal.com/gui/url/6d9c79efede13b7b2e7d5a067f76babd5995cca47698587fcc7185e9adf7a8bc) *(Verdict: 0/92 malicious)*
  - [https://www.mdx.ac.uk/](https://www.virustotal.com/gui/url/639adcee7e488fb7a866d2bd5d14da5d32b48bcacd39336d5353641e585b3ca1) *(Verdict: 0/92 malicious)*
  - [https://eprints.mdx.ac.uk/](https://www.virustotal.com/gui/url/8018ca6a398f90ed669ee77198aa6f66cfe023321156d6888e958115dae26402) *(Verdict: 0/92 malicious)*
  - [http://moodlekaf.mdx.ac.uk/](https://www.virustotal.com/gui/url/db6c55baf5f8b37ec8ed8101cbe22e1de9f713d1fe5ee073c44b985094b47c07) *(Verdict: 0/92 malicious)*
  - [http://sat-dev.mdx.ac.uk/](https://www.virustotal.com/gui/url/b61202547e872d82aaec9f8dc60cd0050e33fea319aacd9350a1079abf9ac3cb) *(Verdict: 0/92 malicious)*
  - [http://lhen-sat-webc.mdx.ac.uk/](https://www.virustotal.com/gui/url/e0b5acf1957f4ded9155b42933573faca5b0aaff07120b102555b79526adaabb) *(Verdict: 0/92 malicious)*
  - [http://sat-chaos.mdx.ac.uk/](https://www.virustotal.com/gui/url/77e3c6a1a4b2a21ad1c675a238e29d16d95999d850369374c87d2b3cc49910ef) *(Verdict: 0/92 malicious)*
  - [https://5g-iot.mdx.ac.uk/](https://www.virustotal.com/gui/url/c189f03405bd7c85904dcb8c9f49e036dc93cf84bce33169ee116f51492445aa) *(Verdict: 0/92 malicious)*
  - [http://sat-hop01.mdx.ac.uk/](https://www.virustotal.com/gui/url/11aa7462d88a8f0d922404681f347f4a5adff5639dde8bcbf3bcd005fd39cd2b) *(Verdict: 0/92 malicious)*
  - [https://librarysearch.mdx.ac.uk/](https://www.virustotal.com/gui/url/2f4264f949724b2a0ebfb28c7a788da54baa75cd6692f058a35ba4df68319851) *(Verdict: 0/92 malicious)*
  - [http://libguides.mdx.ac.uk/](https://www.virustotal.com/gui/url/84979274f92c97e987d753a29291da881447affe839227db158cd986273cf04e) *(Verdict: 0/92 malicious)*
  - [https://dt.mdx.ac.uk/](https://www.virustotal.com/gui/url/9125cbbc5255d6b52a066f0457f547b5a7cdf96287b64ae551cc9fa0eaa34903) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [getUpload.php (0f3eda2865d1...)](https://www.virustotal.com/gui/file/0f3eda2865d1aedbba883be8612ff63570a767f8a1797cef6282aaaedaaa51d4) *(Verdict: 0/76 malicious)*
  - [Application Form Middlesex University.doc (1944c09130c6...)](https://www.virustotal.com/gui/file/1944c09130c6150ece680a9949b9ee5ec1524daf442504a43aa8f162d7d53f1c) *(Verdict: 0/73 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\1e3301838c832579694fdaf53f9655fbd7260dd5936518c7f795eb2c5979a9bc.exe (1e3301838c83...)](https://www.virustotal.com/gui/file/1e3301838c832579694fdaf53f9655fbd7260dd5936518c7f795eb2c5979a9bc) *(Verdict: 62/77 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\tweecaen.exe (27935be5943b...)](https://www.virustotal.com/gui/file/27935be5943bbf724468760da3a26b71396f258c4bdba2fdfc0521934a6981d5) *(Verdict: 62/78 malicious)*
  - [c:\windows\system32\frdtzylb\dqehjjhu.exe (27bea223b5fe...)](https://www.virustotal.com/gui/file/27bea223b5fe373d69267971c1af0df3fbb373cb087a4d30966cc89dd0ac9197) *(Verdict: 62/78 malicious)*
  - [RF87.pdf (297c73d7ac1f...)](https://www.virustotal.com/gui/file/297c73d7ac1fd197e8ab333b1c95e3ad983385a47364dc982ae9c19b10616171) *(Verdict: 0/75 malicious)*
  - [3eda3da80606877da024f4c6ea16d0bf3b6c92155ad0f12b714d4564c868cbd3.vir (3eda3da80606...)](https://www.virustotal.com/gui/file/3eda3da80606877da024f4c6ea16d0bf3b6c92155ad0f12b714d4564c868cbd3) *(Verdict: 46/53 malicious)*
  - [467a6fdd1ec5 (467a6fdd1ec5...)](https://www.virustotal.com/gui/file/467a6fdd1ec599cdc8b6f6ea168e6885a58d35c896f7d0905f009d4e471128d9) *(Verdict: 62/76 malicious)*
  - [Skxs8 (49fba96cb3e7...)](https://www.virustotal.com/gui/file/49fba96cb3e74e4d45ecdb151dfda745891aff86130bbaa1a038393d55f16797) *(Verdict: 53/75 malicious)*
  - [/__data/assets/word_doc/0033/587247/Appendix-5g-Partnership-Agreement-Template-2020_21-Final_.docx (65934cec0966...)](https://www.virustotal.com/gui/file/65934cec096601b12ef08e462762d6d1263a0e6e2683b93d58de387d63b82f8b) *(Verdict: 0/73 malicious)*
  - [6ZmUv (856f0613f024...)](https://www.virustotal.com/gui/file/856f0613f024de14ba344a333c345964f628c76d7a4f6f0ea4a8cd3175ce7d38) *(Verdict: 50/76 malicious)*
  - [C:\Windows\krpujuds.exe (887cfc004397...)](https://www.virustotal.com/gui/file/887cfc004397493d32a787f5f643a9964d672c3a499d5af4e7ee3566f79b0a60) *(Verdict: 69/75 malicious)*
  - [%windir%\SysWOW64\iwzffqfe\krusttjx.exe (8ec74dfff660...)](https://www.virustotal.com/gui/file/8ec74dfff66068f1be1034ea73696ae974230fb420ea65d0b668ab5d0261a09e) *(Verdict: 50/72 malicious)*
  - [C:\Users\<USER>\gwwwlcia.exe (b04e30e60912...)](https://www.virustotal.com/gui/file/b04e30e60912bd6c15e56588d90bcb2b2da4ecf1227e20213c0eb39a764a2a1d) *(Verdict: 41/73 malicious)*
- **IP / Domain Resolutions**:
  - [35.71.145.196](https://www.virustotal.com/gui/ip-address/35.71.145.196) *(Date: 2024-04-24)*
  - [52.223.41.154](https://www.virustotal.com/gui/ip-address/52.223.41.154) *(Date: 2024-04-24)*
  - [104.47.5.36](https://www.virustotal.com/gui/ip-address/104.47.5.36) *(Date: 2021-12-17)*
  - [104.47.4.36](https://www.virustotal.com/gui/ip-address/104.47.4.36) *(Date: 2021-11-20)*
  - [104.47.6.36](https://www.virustotal.com/gui/ip-address/104.47.6.36) *(Date: 2021-11-20)*
  - [43.245.43.69](https://www.virustotal.com/gui/ip-address/43.245.43.69) *(Date: 2019-12-06)*
  - [185.64.253.63](https://www.virustotal.com/gui/ip-address/185.64.253.63) *(Date: 2015-10-08)*
- **Subdomains**:
  - [mysisadmin.mdx.ac.uk](https://www.virustotal.com/gui/domain/mysisadmin.mdx.ac.uk)
  - [unipas.mdx.ac.uk](https://www.virustotal.com/gui/domain/unipas.mdx.ac.uk)
  - [digitaldocs-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/digitaldocs-uat.mdx.ac.uk)
  - [dcwapi-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/dcwapi-uat.mdx.ac.uk)
  - [verify-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/verify-uat.mdx.ac.uk)
  - [verifications-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/verifications-uat.mdx.ac.uk)
  - [dcwadmin-uat.mdx.ac.uk](https://www.virustotal.com/gui/domain/dcwadmin-uat.mdx.ac.uk)
  - [surveys.mdx.ac.uk](https://www.virustotal.com/gui/domain/surveys.mdx.ac.uk)
  - [lln1p-spca01.mdx.ac.uk](https://www.virustotal.com/gui/domain/lln1p-spca01.mdx.ac.uk)
  - [sobarchive.mdx.ac.uk](https://www.virustotal.com/gui/domain/sobarchive.mdx.ac.uk)
  - [lhen-sat-webd.mdx.ac.uk](https://www.virustotal.com/gui/domain/lhen-sat-webd.mdx.ac.uk)
  - [touchnet.mdx.ac.uk](https://www.virustotal.com/gui/domain/touchnet.mdx.ac.uk)
  - [dcwapi.mdx.ac.uk](https://www.virustotal.com/gui/domain/dcwapi.mdx.ac.uk)
  - [ai-archive.mdx.ac.uk](https://www.virustotal.com/gui/domain/ai-archive.mdx.ac.uk)
  - [lhen-sat-glogs.mdx.ac.uk](https://www.virustotal.com/gui/domain/lhen-sat-glogs.mdx.ac.uk)
---
## Target (DOMAIN): [middlesex.ac.uk](https://www.virustotal.com/gui/domain/middlesex.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [43.245.43.69](https://www.virustotal.com/gui/ip-address/43.245.43.69) *(Date: 2023-06-04)*
- **Subdomains**:
  - [www.middlesex.ac.uk](https://www.virustotal.com/gui/domain/www.middlesex.ac.uk)
---