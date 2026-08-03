# GTI Analysis Report
Generated on: 2026-07-31 13:37:45


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Intelligence Analysis

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across nine primary UK higher education and further education domain infrastructures: [clarendon.ac.uk](https://www.virustotal.com/gui/domain/clarendon.ac.uk), [elder-cove.ac.uk](https://www.virustotal.com/gui/domain/elder-cove.ac.uk), [gmcg.ac.uk](https://www.virustotal.com/gui/domain/gmcg.ac.uk), [greatermanchestercolleges.ac.uk](https://www.virustotal.com/gui/domain/greatermanchestercolleges.ac.uk), [hyde.ac.uk](https://www.virustotal.com/gui/domain/hyde.ac.uk), [hydeclarendon.ac.uk](https://www.virustotal.com/gui/domain/hydeclarendon.ac.uk), [tamescol.ac.uk](https://www.virustotal.com/gui/domain/tamescol.ac.uk), [tameside.ac.uk](https://www.virustotal.com/gui/domain/tameside.ac.uk), and [tamesidecollege.ac.uk](https://www.virustotal.com/gui/domain/tamesidecollege.ac.uk). 

While security vendors currently assess all primary web domains as **UNDETECTED (0/91 flagging standard web traffic as malicious)**, deeper relational analysis reveals a critical compromise indicator involving [tameside.ac.uk](https://www.virustotal.com/gui/domain/tameside.ac.uk). Specifically, telemetry links this domain directly to execution traces of a highly malicious binary, [%windir%\SysWOW64\hvyeeped\lanjvunz.exe (8976e8953fe4...)](https://www.virustotal.com/gui/file/8976e8953fe40688e2f4de04ec765f822b2f4918bf0674f29e7b2cfe513ac857), which carries a severe vendor detection verdict of **48/74**.

Additionally, passive DNS enumerations indicate potential operational security risks surrounding internal asset disclosure—most notably under [tamescol.ac.uk](https://www.virustotal.com/gui/domain/tamescol.ac.uk), which exposes multiple internal endpoint computer names via publicly resolvable subdomains. Immediate containment, host-based threat hunting, and external surface management actions are required to mitigate exposure.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
No named advanced persistent threat (APT) actor group or explicit threat actor designator was present within the provided dataset. However, behavioral patterns associated with [%windir%\SysWOW64\hvyeeped\lanjvunz.exe (8976e8953fe4...)](https://www.virustotal.com/gui/file/8976e8953fe40688e2f4de04ec765f822b2f4918bf0674f29e7b2cfe513ac857) strongly align with opportunistically deployed loaders or commodity Trojan families targeting educational infrastructure.

### Campaign Analysis
* **Execution & Persistence TTPs**: The binary path `%windir%\SysWOW64\hvyeeped\lanjvunz.exe` demonstrates standard execution masking techniques. Adversaries place 32-bit PE binaries inside non-standard, obfuscated subdirectories (e.g., `hvyeeped`) within system directories (`SysWOW64`) to blend in with legitimate Windows subsystem processes and evade superficial inspection.
* **Infrastructure Leveraging**: The observed association between the malicious file and [tameside.ac.uk](https://www.virustotal.com/gui/domain/tameside.ac.uk) indicates either unauthorized command-and-control (C2) communication, compromised web host infrastructure serving payload dependencies, or an infected internal host making outbound connections during runtime.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host Isolation & Incident Response**: Immediately run Endpoint Detection and Response (EDR) sweeps across all enterprise endpoints for execution traces originating from `%windir%\SysWOW64\*\*.exe` (specifically inspecting directory `hvyeeped` and process `lanjvunz.exe`). Quarantine any host exhibiting the file hash `8976e8953fe40688e2f4de04ec765f822b2f4918bf0674f29e7b2cfe513ac857`.
2. **Network Perimeter Inspection**: Review web proxy and DNS telemetry for outbound requests toward [tameside.ac.uk](https://www.virustotal.com/gui/domain/tameside.ac.uk) or directly associated infrastructure coinciding with process execution of [%windir%\SysWOW64\hvyeeped\lanjvunz.exe (8976e8953fe4...)](https://www.virustotal.com/gui/file/8976e8953fe40688e2f4de04ec765f822b2f4918bf0674f29e7b2cfe513ac857).
3. **Attack Surface Management**: Audit publicly resolvable subdomains on [tamescol.ac.uk](https://www.virustotal.com/gui/domain/tamescol.ac.uk) (e.g., internal workstation names such as `pc009`, `pc462`, `pc1132`) and restrict external DNS disclosure of internal naming conventions.

### Draft YARA Rule
The following YARA rule is designed to detect the identified malicious executable based on path attributes, string characteristics, and file indicators:

```yara
rule Win32_Malware_SysWOW64_Suspicious_Path {
    meta:
        description = "Detects malicious binary associated with SysWOW64 directory execution and tameside.ac.uk infrastructure communication"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        reference_hash = "8976e8953fe40688e2f4de04ec765f822b2f4918bf0674f29e7b2cfe513ac857"

    strings:
        $path_fragment = "hvyeeped" ascii wide
        $exe_name = "lanjvunz.exe" ascii wide
        $syswow64 = "SysWOW64" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        (
            all of ($path_fragment, $exe_name) or
            ($syswow64 and $exe_name)
        )
}
```

### Network Blocklist Candidates

#### Malicious File Indicators
* **File Hash (SHA-256)**: `8976e8953fe40688e2f4de04ec765f822b2f4918bf0674f29e7b2cfe513ac857` ([%windir%\SysWOW64\hvyeeped\lanjvunz.exe (8976e8953fe4...)](https://www.virustotal.com/gui/file/8976e8953fe40688e2f4de04ec765f822b2f4918bf0674f29e7b2cfe513ac857))

#### Infrastructure Monitoring / Investigatory Blocklist
* **IP Addresses**:
  * [212.219.76.1](https://www.virustotal.com/gui/ip-address/212.219.76.1) (Resolved by [clarendon.ac.uk](https://www.virustotal.com/gui/domain/clarendon.ac.uk) and [tameside.ac.uk](https://www.virustotal.com/gui/domain/tameside.ac.uk))
  * [51.38.78.128](https://www.virustotal.com/gui/ip-address/51.38.78.128) (Resolved by [gmcg.ac.uk](https://www.virustotal.com/gui/domain/gmcg.ac.uk))
  * [145.239.201.93](https://www.virustotal.com/gui/ip-address/145.239.201.93) (Resolved by [gmcg.ac.uk](https://www.virustotal.com/gui/domain/gmcg.ac.uk))
  * [51.89.184.198](https://www.virustotal.com/gui/ip-address/51.89.184.198) (Resolved by [gmcg.ac.uk](https://www.virustotal.com/gui/domain/gmcg.ac.uk))
  * [188.65.114.122](https://www.virustotal.com/gui/ip-address/188.65.114.122) (Resolved by [gmcg.ac.uk](https://www.virustotal.com/gui/domain/gmcg.ac.uk))

---

## IV. Key Threats Identified

### High / Critical Severity Threats

#### 1. Malicious Executable Deployment
* **File Reference**: [%windir%\SysWOW64\hvyeeped\lanjvunz.exe (8976e8953fe4...)](https://www.virustotal.com/gui/file/8976e8953fe40688e2f4de04ec765f822b2f4918bf0674f29e7b2cfe513ac857)
* **Verdict**: **48/74 Security Vendor Detections (Malicious)**
* **Severity**: **CRITICAL**
* **File Location**: `%windir%\SysWOW64\hvyeeped\lanjvunz.exe`
* **Associated Infrastructure**: [tameside.ac.uk](https://www.virustotal.com/gui/domain/tameside.ac.uk)
* **Detailed Technical Analysis**:
  * The file presents severe risk to host integrity. Executing within `%windir%\SysWOW64\`, the binary relies on 32-bit execution context on 64-bit Windows architectures.
  * The directory structure (`hvyeeped`) and binary name (`lanjvunz.exe`) follow pseudo-random string generation patterns commonly leveraged by malware droppers to hinder static path detection.
  * The process actively communicates with [tameside.ac.uk](https://www.virustotal.com/gui/domain/tameside.ac.uk). This relationship suggests the binary uses the domain as a C2 channel, secondary payload distribution host, or exfiltration target.

---

## V. Undetected / Benign Observations

### Assessed Domains (Vendor Verdict: 0/91 Flagged)
The following primary targets evaluated return benign or undetected verdicts across modern security vendor engine databases:

1. **[clarendon.ac.uk](https://www.virustotal.com/gui/domain/clarendon.ac.uk)** (Verdict: Undetected)
   * Resolves to [212.219.76.1](https://www.virustotal.com/gui/ip-address/212.219.76.1). Associated web URLs (e.g., [https://www.clarendon.ac.uk/](https://www.virustotal.com/gui/url/4cea94d096d6144620cea9de2065f29b83c1efeedd0dfb87c7f41efe8d80948c), [https://open.clarendon.ac.uk/](https://www.virustotal.com/gui/url/dc4f8cdf6ecb977673a8a638c2bba24f9f9e445301af52cbfe2f72bb8b084faa)) show 0 vendor flags.
2. **[elder-cove.ac.uk](https://www.virustotal.com/gui/domain/elder-cove.ac.uk)** (Verdict: Undetected)
3. **[gmcg.ac.uk](https://www.virustotal.com/gui/domain/gmcg.ac.uk)** (Verdict: Undetected)
   * Resolves to multiple OVH/hosting IP ranges: [51.38.78.128](https://www.virustotal.com/gui/ip-address/51.38.78.128), [145.239.201.93](https://www.virustotal.com/gui/ip-address/145.239.201.93), [51.89.184.198](https://www.virustotal.com/gui/ip-address/51.89.184.198), and [188.65.114.122](https://www.virustotal.com/gui/ip-address/188.65.114.122). Associated media files like [https://gmcg.ac.uk/wp-content/uploads/2025/10/GMColleges-Local-Skills-Improvement-Fund-2023-2025-Achievements.pdf](https://www.virustotal.com/gui/url/2cace9f19cf0729eab666fc41596579a8fc4d563e9f0fa4254c97e64056f81ea) display no malicious behavior.
4. **[greatermanchestercolleges.ac.uk](https://www.virustotal.com/gui/domain/greatermanchestercolleges.ac.uk)** (Verdict: Undetected)
5. **[hyde.ac.uk](https://www.virustotal.com/gui/domain/hyde.ac.uk)** (Verdict: Undetected)
6. **[hydeclarendon.ac.uk](https://www.virustotal.com/gui/domain/hydeclarendon.ac.uk)** (Verdict: Undetected)
7. **[tamesidecollege.ac.uk](https://www.virustotal.com/gui/domain/tamesidecollege.ac.uk)** (Verdict: Undetected)

### Subdomain Information Disclosure Exposure
While assessed as undetected for direct malicious content, notable structural findings were identified:

* **[tamescol.ac.uk](https://www.virustotal.com/gui/domain/tamescol.ac.uk)**: Passive DNS details reveal a list of operational hostnames matching internal client computer naming conventions (e.g., `pc009.tamescol.ac.uk`, `pc462.tamescol.ac.uk`, `pc1132.tamescol.ac.uk`, `pc1072.tamescol.ac.uk`, `pc1033.tamescol.ac.uk`). This configuration exposes internal enterprise asset counts and naming schemes to threat actors conducting reconnaissance.
* **[tameside.ac.uk](https://www.virustotal.com/gui/domain/tameside.ac.uk)**: Subdomains include various operational portals ([apply.tameside.ac.uk](https://www.virustotal.com/gui/domain/apply.tameside.ac.uk), [he.tameside.ac.uk](https://www.virustotal.com/gui/domain/he.tameside.ac.uk), [vle.tameside.ac.uk](https://www.virustotal.com/gui/domain/vle.tameside.ac.uk)) which test clean, but require heightened logging due to the communicating file [%windir%\SysWOW64\hvyeeped\lanjvunz.exe (8976e8953fe4...)](https://www.virustotal.com/gui/file/8976e8953fe40688e2f4de04ec765f822b2f4918bf0674f29e7b2cfe513ac857).

---

## Target (DOMAIN): [clarendon.ac.uk](https://www.virustotal.com/gui/domain/clarendon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.clarendon.ac.uk/](https://www.virustotal.com/gui/url/9a4ad8bfb3a7ae839ba52b8b0d692661224b355f25cbd07d5b58fdf7ef9f8a94) *(Verdict: 0/98 malicious)*
  - [https://open.clarendon.ac.uk/](https://www.virustotal.com/gui/url/dc4f8cdf6ecb977673a8a638c2bba24f9f9e445301af52cbfe2f72bb8b084faa) *(Verdict: 0/98 malicious)*
  - [https://www.clarendon.ac.uk/](https://www.virustotal.com/gui/url/4cea94d096d6144620cea9de2065f29b83c1efeedd0dfb87c7f41efe8d80948c) *(Verdict: 0/97 malicious)*
  - [https://clarendon.ac.uk/](https://www.virustotal.com/gui/url/e4d79c8751afa9ee7bb0fa6915497380dbbfea357d5d1be61b35d91d3e8657d0) *(Verdict: 0/97 malicious)*
  - [http://clarendon.ac.uk/](https://www.virustotal.com/gui/url/140ca23c58b7704726f4dadbc623bb7fba940de8a795b04a730a2e9bb21b9715) *(Verdict: 0/97 malicious)*
  - [https://clarendon.ac.uk/course/level-3-fashion-textiles](https://www.virustotal.com/gui/url/d13801cb0a23b30bfd1e292265c1b820cbddc13338b6bda5b2d9d493355f7981) *(Verdict: 0/94 malicious)*
  - [http://clarendon.ac.uk/course/level-2-applied-science](https://www.virustotal.com/gui/url/d4b43445cf9474b7f75e8fb5b2f4adae651b63a65cd8beb8eb2feb8141b28913) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.76.1](https://www.virustotal.com/gui/ip-address/212.219.76.1) *(Date: 2019-12-21)*
- **Subdomains**:
  - [open.clarendon.ac.uk](https://www.virustotal.com/gui/domain/open.clarendon.ac.uk)
  - [www.clarendon.ac.uk](https://www.virustotal.com/gui/domain/www.clarendon.ac.uk)
---
## Target (DOMAIN): [elder-cove.ac.uk](https://www.virustotal.com/gui/domain/elder-cove.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [gmcg.ac.uk](https://www.virustotal.com/gui/domain/gmcg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://gmcg.ac.uk/wp-content/uploads/2025/10/GMColleges-Local-Skills-Improvement-Fund-2023-2025-Achievements.pdf](https://www.virustotal.com/gui/url/2cace9f19cf0729eab666fc41596579a8fc4d563e9f0fa4254c97e64056f81ea) *(Verdict: 0/92 malicious)*
  - [https://gmcg.ac.uk/](https://www.virustotal.com/gui/url/3a2b214c6473de00269b1437646053d321f320eaf510ab8b2580ff74ca32ce56) *(Verdict: 0/95 malicious)*
  - [https://gmcg.ac.uk/feif/](https://www.virustotal.com/gui/url/f5300de1d9b1ab28f7378350b8cfd5c0752088c7674fd790d57330a3656682e8) *(Verdict: 0/94 malicious)*
  - [https://gmcg.ac.uk/about/](https://www.virustotal.com/gui/url/1e322ab3667e742e2612bd8d5a57cb8b3b34ef8d1a7085ba98df8cacf5b20610) *(Verdict: 0/94 malicious)*
  - [https://gmcg.ac.uk/news/ground-breaking-new-partnership-for-hopwood-hall-college-and-university-centre/](https://www.virustotal.com/gui/url/07f5a2f53768da074620206f3f963761d5cd005bc81e838f813c60c34fc1c76d) *(Verdict: 0/98 malicious)*
  - [https://gmcg.ac.uk/news/college-appoints-new-chair-vice-chair-to-corporation-board/](https://www.virustotal.com/gui/url/6c2db11757c4b71855359f7d3c822c05604ba329459bd092ef084e329c0d474d) *(Verdict: 0/97 malicious)*
  - [http://gmcg.ac.uk/](https://www.virustotal.com/gui/url/8d5d089b0a7231c7d7423c8b4618c71f926d7964eff95bc365e5bcd8edafd118) *(Verdict: 0/97 malicious)*
  - [https://gmcg.ac.uk/our-colleges/](https://www.virustotal.com/gui/url/e9c30b49b5ce291e64ac586d806aa234e5d68fd6a9bd7f12dd70c5bffe64d61d) *(Verdict: 0/94 malicious)*
  - [https://gmcg.ac.uk/projects/aeb-adult-education-budget-project/](https://www.virustotal.com/gui/url/4765caf3e0cdb9e7e1a88657576635b1b04b2e38353700401c2e6c344d4da8fa) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [51.38.78.128](https://www.virustotal.com/gui/ip-address/51.38.78.128) *(Date: 2025-11-28)*
  - [145.239.201.93](https://www.virustotal.com/gui/ip-address/145.239.201.93) *(Date: 2025-11-07)*
  - [51.89.184.198](https://www.virustotal.com/gui/ip-address/51.89.184.198) *(Date: 2021-11-11)*
  - [188.65.114.122](https://www.virustotal.com/gui/ip-address/188.65.114.122) *(Date: 2021-10-01)*
- **Subdomains**:
  - [gmcg.ac.uk](https://www.virustotal.com/gui/domain/gmcg.ac.uk)
  - [www.gmcg.ac.uk](https://www.virustotal.com/gui/domain/www.gmcg.ac.uk)
---
## Target (DOMAIN): [greatermanchestercolleges.ac.uk](https://www.virustotal.com/gui/domain/greatermanchestercolleges.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://greatermanchestercolleges.ac.uk/](https://www.virustotal.com/gui/url/3bd7eeef86edceb1c96b454c1da4e423e6eba9dbeb9e0569f46eaa563af5438e) *(Verdict: 0/95 malicious)*
---
## Target (DOMAIN): [hyde.ac.uk](https://www.virustotal.com/gui/domain/hyde.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mobile.hyde.ac.uk](https://www.virustotal.com/gui/domain/mobile.hyde.ac.uk)
  - [mailserver.hyde.ac.uk](https://www.virustotal.com/gui/domain/mailserver.hyde.ac.uk)
  - [www.hyde.ac.uk](https://www.virustotal.com/gui/domain/www.hyde.ac.uk)
---
## Target (DOMAIN): [hydeclarendon.ac.uk](https://www.virustotal.com/gui/domain/hydeclarendon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mailserver.hydeclarendon.ac.uk](https://www.virustotal.com/gui/domain/mailserver.hydeclarendon.ac.uk)
  - [www.hydeclarendon.ac.uk](https://www.virustotal.com/gui/domain/www.hydeclarendon.ac.uk)
---
## Target (DOMAIN): [tamescol.ac.uk](https://www.virustotal.com/gui/domain/tamescol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tamescol.ac.uk/](https://www.virustotal.com/gui/url/e622cf5397a2049734156d299aa1c2bf867824ef6280dd4e0c1e8c2e76ae2456) *(Verdict: 0/92 malicious)*
  - [http://tamescol.ac.uk/](https://www.virustotal.com/gui/url/e64af677b79dd31f71c5ed3d71f5d1cb699f42cece23f60f417d8c59032112b9) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [pc009.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc009.tamescol.ac.uk)
  - [pc462.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc462.tamescol.ac.uk)
  - [pc1132.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc1132.tamescol.ac.uk)
  - [pc1072.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc1072.tamescol.ac.uk)
  - [pc1033.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc1033.tamescol.ac.uk)
  - [pc062.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc062.tamescol.ac.uk)
  - [pc059.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc059.tamescol.ac.uk)
  - [pc776.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc776.tamescol.ac.uk)
  - [pc440.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc440.tamescol.ac.uk)
  - [pc160.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc160.tamescol.ac.uk)
  - [pc1121.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc1121.tamescol.ac.uk)
  - [pc1039.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc1039.tamescol.ac.uk)
  - [pc606.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc606.tamescol.ac.uk)
  - [pc484.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc484.tamescol.ac.uk)
  - [pc818.tamescol.ac.uk](https://www.virustotal.com/gui/domain/pc818.tamescol.ac.uk)
---
## Target (DOMAIN): [tameside.ac.uk](https://www.virustotal.com/gui/domain/tameside.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tameside.ac.uk/](https://www.virustotal.com/gui/url/95bff64b71251583869e1268e0de38bea78a91b74db39ff61f9f2ad988a05975) *(Verdict: 0/92 malicious)*
  - [https://www.tameside.ac.uk/](https://www.virustotal.com/gui/url/86c6f12ad5ed09e17581a963d87d63df5cedd086b40f7366fd986c763376dc7f) *(Verdict: 0/92 malicious)*
  - [https://he.tameside.ac.uk/](https://www.virustotal.com/gui/url/46b7cec1d595f5f1b60bd455fcb7ec184197727060725274877dea884af974e8) *(Verdict: 0/92 malicious)*
  - [https://therestaurant.tameside.ac.uk/](https://www.virustotal.com/gui/url/5f5c473bf37f413830124ac15687db3678bcbc40d005e701f29f6d31a4064ecb) *(Verdict: 0/93 malicious)*
  - [http://tameside.ac.uk/](https://www.virustotal.com/gui/url/9fe82e9a3ae43038988920744e92fc5e407cce8d887b6b925c6993cdc16c4bab) *(Verdict: 0/92 malicious)*
  - [https://apply.tameside.ac.uk/](https://www.virustotal.com/gui/url/1a9f48bb4f5efb368e5f1e0a00de92fc29acb7499b50e7f3db3a5a64586e7ac8) *(Verdict: 0/95 malicious)*
  - [https://careers.tameside.ac.uk/](https://www.virustotal.com/gui/url/cca3ddba46f85bd8c2cf192d9ca14fc86796e6de81c13974040bfd3eafd715ae) *(Verdict: 0/94 malicious)*
  - [https://lbox.tameside.ac.uk/](https://www.virustotal.com/gui/url/76a830281988331018489bba50c42e584cad4541520aa3bfc7634623447b3bbf) *(Verdict: 0/97 malicious)*
  - [http://www.tameside.ac.uk/](https://www.virustotal.com/gui/url/a412131882b2ace97c554b094995f2d5cdaf3d5a0f103982ff680e73258c0a3d) *(Verdict: 0/98 malicious)*
  - [https://thesalon.tameside.ac.uk/](https://www.virustotal.com/gui/url/cff7e6e89117268156c5660049db8d4aa7af536d77b64cd174d441fee2a0e021) *(Verdict: 0/98 malicious)*
  - [https://staff.tameside.ac.uk/](https://www.virustotal.com/gui/url/bc7eb5f36ad1392051f97f4d2bf616bda97687a7a7668a674afa1d1a28c3fe63) *(Verdict: 0/97 malicious)*
  - [https://parents.tameside.ac.uk/](https://www.virustotal.com/gui/url/d22a7764c7e791ee696324c782ad1624d7e95299b89895c9e338efd812150b9d) *(Verdict: 0/97 malicious)*
  - [https://open.tameside.ac.uk/](https://www.virustotal.com/gui/url/100eb15132302104909684d01afe6d5cb8d0712a2af32bdbe6d649a68a52ff96) *(Verdict: 0/97 malicious)*
  - [http://thesalon.tameside.ac.uk/](https://www.virustotal.com/gui/url/5c85daf3c99fd0c3000c3e852058c603ba308fa52080af29611054737f8e725a) *(Verdict: 0/97 malicious)*
  - [http://tameside.ac.uk/images/email](https://www.virustotal.com/gui/url/dcc464239cb63c509d6c178416921103b0920af601a0f0c61f354b61613db1c9) *(Verdict: 0/88 malicious)*
- **Communicating Malicious Files**:
  - [%windir%\SysWOW64\hvyeeped\lanjvunz.exe (8976e8953fe4...)](https://www.virustotal.com/gui/file/8976e8953fe40688e2f4de04ec765f822b2f4918bf0674f29e7b2cfe513ac857) *(Verdict: 48/74 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.76.1](https://www.virustotal.com/gui/ip-address/212.219.76.1) *(Date: 2019-12-03)*
- **Subdomains**:
  - [tameside.ac.uk](https://www.virustotal.com/gui/domain/tameside.ac.uk)
  - [university.tameside.ac.uk](https://www.virustotal.com/gui/domain/university.tameside.ac.uk)
  - [vls.tameside.ac.uk](https://www.virustotal.com/gui/domain/vls.tameside.ac.uk)
  - [localhost.tameside.ac.uk](https://www.virustotal.com/gui/domain/localhost.tameside.ac.uk)
  - [he.tameside.ac.uk](https://www.virustotal.com/gui/domain/he.tameside.ac.uk)
  - [apply.tameside.ac.uk](https://www.virustotal.com/gui/domain/apply.tameside.ac.uk)
  - [mobile.tameside.ac.uk](https://www.virustotal.com/gui/domain/mobile.tameside.ac.uk)
  - [upload.tameside.ac.uk](https://www.virustotal.com/gui/domain/upload.tameside.ac.uk)
  - [autodiscover.tameside.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tameside.ac.uk)
  - [enrol.tameside.ac.uk](https://www.virustotal.com/gui/domain/enrol.tameside.ac.uk)
  - [sip.tameside.ac.uk](https://www.virustotal.com/gui/domain/sip.tameside.ac.uk)
  - [jupiter.tameside.ac.uk](https://www.virustotal.com/gui/domain/jupiter.tameside.ac.uk)
  - [employers.tameside.ac.uk](https://www.virustotal.com/gui/domain/employers.tameside.ac.uk)
  - [enquire.tameside.ac.uk](https://www.virustotal.com/gui/domain/enquire.tameside.ac.uk)
  - [vle.tameside.ac.uk](https://www.virustotal.com/gui/domain/vle.tameside.ac.uk)
---
## Target (DOMAIN): [tamesidecollege.ac.uk](https://www.virustotal.com/gui/domain/tamesidecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.tamesidecollege.ac.uk](https://www.virustotal.com/gui/domain/www.tamesidecollege.ac.uk)
  - [mailserver.tamesidecollege.ac.uk](https://www.virustotal.com/gui/domain/mailserver.tamesidecollege.ac.uk)
---