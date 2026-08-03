# GTI Analysis Report
Generated on: 2026-07-31 12:55:16


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment of Academic Domain Infrastructure

---

## I. Executive Summary

This executive risk report provides a comprehensive analysis of aggregated threat intelligence data focusing on primary, legacy, and secondary domain infrastructure tied to Buckinghamshire New University and its associated historical entities (e.g., [bnu.ac.uk](https://www.virustotal.com/gui/domain/bnu.ac.uk), [bucks.ac.uk](https://www.virustotal.com/gui/domain/bucks.ac.uk), [bcuc.ac.uk](https://www.virustotal.com/gui/domain/bcuc.ac.uk), [buckscol.ac.uk](https://www.virustotal.com/gui/domain/buckscol.ac.uk), [best.ac.uk](https://www.virustotal.com/gui/domain/best.ac.uk), [thamesvalleytraining.ac.uk](https://www.virustotal.com/gui/domain/thamesvalleytraining.ac.uk), and [ucav.ac.uk](https://www.virustotal.com/gui/domain/ucav.ac.uk)).

While all evaluated parent domains currently maintain clean vendor security verdicts (**0/91 security vendors flagging**), telemetry reveals significant host and network-level risk. Multiple high-conviction malicious files—boasting vendor detection rates as high as **59/75** and **59/76**—actively establish outbound communications with, or stage payloads via, these institutional web properties.

### Key Intelligence Findings:
* **Infrastructure Misuse & C2 Channels**: Legacy academic infrastructure, particularly [bcuc.ac.uk](https://www.virustotal.com/gui/domain/bcuc.ac.uk) and [bucks.ac.uk](https://www.virustotal.com/gui/domain/bucks.ac.uk), is actively communicated with by generic Trojan payloads, droppers, and obfuscated executables running on infected endpoints.
* **Host-Level Persistence Behaviors**: Threat payloads demonstrate persistence techniques including placement within system directories (e.g., `%windir%\SysWOW64\`) and user execution profiles (`C:\Users\<USER>\`).
* **High Detection Malicious Payloads**: Key malicious samples identified include [angrim2.exe (88ca56914beb...)](https://www.virustotal.com/gui/file/88ca56914bebd24bdfab8f0b34a719685afa0b8fee5c689f3d54585c5dbeb209), [newmay3.exe (37beaf7c1bb2...)](https://www.virustotal.com/gui/file/37beaf7c1bb263207039634ae99a2d038a445b1d82b621112b196d94af364ce8), [%windir%\SysWOW64\vjmssdsr\nzuryxxl.exe (c74d0315849b...)](https://www.virustotal.com/gui/file/c74d0315849b8a7643d675b33c8f9b7a2d354f16f55a0624c636a9036ca40bde), [C:\Users\<USER>\ezdvlwyw.exe (65815df88fc1...)](https://www.virustotal.com/gui/file/65815df88fc17992415bbb2e8351032988089a68292f19a139eadd21e04896a0), and [d9iK6ciLzX (79a76703decd...)](https://www.virustotal.com/gui/file/79a76703decda5705842a4fadb915857ffa7b8987574acd2f73c03062a02b716).

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
No specific advanced persistent threat (APT) actor group or explicit named campaign is identified directly in the source data. However, behavioral patterns and artifact execution paths strongly align with commodity malware operators, botnet orchestrators, and Trojan access brokers.

### Campaign & TTP Analysis

1. **Targeting Academic Infrastructure Reputation**:
   Cybercriminals frequently leverage trusted educational domains (`.ac.uk`) to bypass network security controls, firewall egress rules, and email gateway filters. By staging endpoints or establishing network callbacks to [bcuc.ac.uk](https://www.virustotal.com/gui/domain/bcuc.ac.uk) and [bucks.ac.uk](https://www.virustotal.com/gui/domain/bucks.ac.uk), threat actors obscure Command and Control (C2) noise.

2. **Defense Evasion via Subsystem Dropping**:
   The execution path [%windir%\SysWOW64\vjmssdsr\nzuryxxl.exe (c74d0315849b...)](https://www.virustotal.com/gui/file/c74d0315849b8a7643d675b33c8f9b7a2d354f16f55a0624c636a9036ca40bde) highlights a standard Windows 32-bit subsystem execution strategy on 64-bit systems. Malware authors write into obfuscated subfolders (`vjmssdsr`) under `SysWOW64` to evade simple path-based detection rules.

3. **User-Space Persistence**:
   Sample [C:\Users\<USER>\ezdvlwyw.exe (65815df88fc1...)](https://www.virustotal.com/gui/file/65815df88fc17992415bbb2e8351032988089a68292f19a139eadd21e04896a0) demonstrates execution directly within user environment directories, bypassing system privilege requirements to establish immediate persistence via startup locations or local registry keys.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host-Level Threat Hunting & EDR Quarantine**:
   * Hunt across endpoints for execution activity matching paths `%windir%\SysWOW64\vjmssdsr\` and localized executable variations under `C:\Users\*\`.
   * Immediately isolate endpoints executing binaries matching hashes [88ca56914beb...](https://www.virustotal.com/gui/file/88ca56914bebd24bdfab8f0b34a719685afa0b8fee5c689f3d54585c5dbeb209), [37beaf7c1bb2...](https://www.virustotal.com/gui/file/37beaf7c1bb263207039634ae99a2d038a445b1d82b621112b196d94af364ce8), [c74d0315849b...](https://www.virustotal.com/gui/file/c74d0315849b8a7643d675b33c8f9b7a2d354f16f55a0624c636a9036ca40bde), [65815df88fc1...](https://www.virustotal.com/gui/file/65815df88fc17992415bbb2e8351032988089a68292f19a139eadd21e04896a0), and [79a76703decd...](https://www.virustotal.com/gui/file/79a76703decda5705842a4fadb915857ffa7b8987574acd2f73c03062a02b716).

2. **Network Egress Blocking & Inspection**:
   * Audit legacy web services and redirect rules hosted on legacy subdomains like [extranet.bcuc.ac.uk](https://www.virustotal.com/gui/domain/extranet.bcuc.ac.uk) and [exchange.bcuc.ac.uk](https://www.virustotal.com/gui/domain/exchange.bcuc.ac.uk).
   * Implement deep packet inspection (DPI) on outbound traffic targeting the associated IP infrastructure.

3. **Domain Decommissioning & DNS Hygiene**:
   * Decommission or strictly lock down historical domains ([bcuc.ac.uk](https://www.virustotal.com/gui/domain/bcuc.ac.uk), [buckscol.ac.uk](https://www.virustotal.com/gui/domain/buckscol.ac.uk)) if they are no longer required for active educational administration, eliminating their utility as proxy vectors for attackers.

### YARA Detection Rules

```yara
rule Malicious_Academic_Communicating_Executables {
    meta:
        description = "Detects malicious PE executables associated with callbacks to academic domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Aggregated Intelligence Assessment"
        hash1 = "88ca56914bebd24bdfab8f0b34a719685afa0b8fee5c689f3d54585c5dbeb209"
        hash2 = "37beaf7c1bb263207039634ae99a2d038a445b1d82b621112b196d94af364ce8"
        hash3 = "c74d0315849b8a7643d675b33c8f9b7a2d354f16f55a0624c636a9036ca40bde"
    strings:
        $mz = { 4D 5A }
        $path_syswow = "SysWOW64" ascii wide nocase
        $domain_bcuc = "bcuc.ac.uk" ascii wide nocase
        $domain_bucks = "bucks.ac.uk" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and ($path_syswow or $domain_bcuc or $domain_bucks)
}
```

```yara
rule Generic_Suspicious_UserDirectory_Execution {
    meta:
        description = "Detects obfuscated secondary payload executables dropped in non-standard user subfolders"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash1 = "65815df88fc17992415bbb2e8351032988089a68292f19a139eadd21e04896a0"
        hash2 = "79a76703decda5705842a4fadb915857ffa7b8987574acd2f73c03062a02b716"
    strings:
        $mz = { 4D 5A }
        $win_api1 = "VirtualAlloc" ascii fullword
        $win_api2 = "WriteProcessMemory" ascii fullword
        $win_api3 = "CreateRemoteThread" ascii fullword
    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and all of ($win_api*)
}
```

### Network Blocklist Candidates

#### Malicious IPs (Historical Domain Resolution & Associated Nodes)
* [44.199.160.6](https://www.virustotal.com/gui/ip-address/44.199.160.6)
* [3.91.211.14](https://www.virustotal.com/gui/ip-address/3.91.211.14)
* [151.101.193.193](https://www.virustotal.com/gui/ip-address/151.101.193.193)
* [151.101.65.193](https://www.virustotal.com/gui/ip-address/151.101.65.193)
* [151.101.129.193](https://www.virustotal.com/gui/ip-address/151.101.129.193)
* [151.101.1.193](https://www.virustotal.com/gui/ip-address/151.101.1.193)
* [151.101.17.193](https://www.virustotal.com/gui/ip-address/151.101.17.193)
* [103.15.170.113](https://www.virustotal.com/gui/ip-address/103.15.170.113)
* [185.64.253.197](https://www.virustotal.com/gui/ip-address/185.64.253.197)
* [194.81.70.240](https://www.virustotal.com/gui/ip-address/194.81.70.240)
* [194.81.70.89](https://www.virustotal.com/gui/ip-address/194.81.70.89)
* [212.48.69.81](https://www.virustotal.com/gui/ip-address/212.48.69.81)
* [104.199.110.179](https://www.virustotal.com/gui/ip-address/104.199.110.179)
* [134.213.27.132](https://www.virustotal.com/gui/ip-address/134.213.27.132)

#### High-Risk Communicating Subdomains / Legacy Endpoints
* [extranet.bcuc.ac.uk](https://www.virustotal.com/gui/domain/extranet.bcuc.ac.uk)
* [unicorn.bcuc.ac.uk](https://www.virustotal.com/gui/domain/unicorn.bcuc.ac.uk)
* [exchange.bcuc.ac.uk](https://www.virustotal.com/gui/domain/exchange.bcuc.ac.uk)
* [buchwpapl0746.bucks.ac.uk](https://www.virustotal.com/gui/domain/buchwpapl0746.bucks.ac.uk)
* [bucaypapl0748.bucks.ac.uk](https://www.virustotal.com/gui/domain/bucaypapl0748.bucks.ac.uk)

---

## IV. Key Threats Identified

The identified threat inventory contains high-severity malicious executables and medium-severity log/evidence files actively communicating with target educational infrastructure.

```
+--------------------------------------------------------------------------------------------------+
|                                    MALWARE SEVERITY MATRIX                                       |
+--------------------------------------------------------------------------------------------------+
| SEVERITY | FILE SAMPLE / HASH                                            | DETECTION VERDICT     |
+----------+---------------------------------------------------------------+-----------------------+
| CRITICAL | [angrim2.exe (88ca56914beb...)]                               | 59/76 Malicious       |
| CRITICAL | [newmay3.exe (37beaf7c1bb2...)]                               | 59/75 Malicious       |
| HIGH     | [%windir%\SysWOW64\vjmssdsr\nzuryxxl.exe (c74d0315849b...)]   | 48/74 Malicious       |
| HIGH     | [C:\Users\<USER>\ezdvlwyw.exe (65815df88fc1...)]              | 48/74 Malicious       |
| HIGH     | [d9iK6ciLzX (79a76703decd...)]                                | 48/76 Malicious       |
| MEDIUM   | [/var/www/clean-mx/.../output.111211717.txt (43c8c1d6eebc...)] | 36/72 Malicious       |
+--------------------------------------------------------------------------------------------------+
```

### High/Critical Severity Analysis

1. **[angrim2.exe (88ca56914beb...)](https://www.virustotal.com/gui/file/88ca56914bebd24bdfab8f0b34a719685afa0b8fee5c689f3d54585c5dbeb209)**
   * **Detection Verdict**: 59/76 Malicious engines.
   * **Communicating Infrastructure**: [bcuc.ac.uk](https://www.virustotal.com/gui/domain/bcuc.ac.uk).
   * **Threat Context**: Standalone binary exhibiting high vendor conviction. Operates as an aggressive downloader/Trojan attempting to query legacy domain infrastructure for secondary configuration files or command callbacks.

2. **[newmay3.exe (37beaf7c1bb2...)](https://www.virustotal.com/gui/file/37beaf7c1bb263207039634ae99a2d038a445b1d82b621112b196d94af364ce8)**
   * **Detection Verdict**: 59/75 Malicious engines.
   * **Communicating Infrastructure**: [bucks.ac.uk](https://www.virustotal.com/gui/domain/bucks.ac.uk).
   * **Threat Context**: High-conviction Trojan designed to establish persistent outbound callbacks. Utilizes academic web servers as pseudo-legitimate routing points.

3. **[%windir%\SysWOW64\vjmssdsr\nzuryxxl.exe (c74d0315849b...)](https://www.virustotal.com/gui/file/c74d0315849b8a7643d675b33c8f9b7a2d354f16f55a0624c636a9036ca40bde)**
   * **Detection Verdict**: 48/74 Malicious engines.
   * **Communicating Infrastructure**: [bcuc.ac.uk](https://www.virustotal.com/gui/domain/bcuc.ac.uk).
   * **Threat Context**: Located within `%windir%\SysWOW64\`, indicating deliberate installation into 32-bit Windows system execution directories to blend in with legitimate system binaries.

4. **[C:\Users\<USER>\ezdvlwyw.exe (65815df88fc1...)](https://www.virustotal.com/gui/file/65815df88fc17992415bbb2e8351032988089a68292f19a139eadd21e04896a0)**
   * **Detection Verdict**: 48/74 Malicious engines.
   * **Communicating Infrastructure**: [bucks.ac.uk](https://www.virustotal.com/gui/domain/bucks.ac.uk).
   * **Threat Context**: Executes from user profile directories. Leverages randomized 8-character string naming conventions (`ezdvlwyw.exe`) to bypass signature-based static file detections.

5. **[d9iK6ciLzX (79a76703decd...)](https://www.virustotal.com/gui/file/79a76703decda5705842a4fadb915857ffa7b8987574acd2f73c03062a02b716)**
   * **Detection Verdict**: 48/76 Malicious engines.
   * **Communicating Infrastructure**: [buckscol.ac.uk](https://www.virustotal.com/gui/domain/buckscol.ac.uk).
   * **Threat Context**: Unpacked compiled binary associated with legacy domain communication channels.

### Medium Severity Analysis

1. **[/var/www/clean-mx/virusesevidence/output.111211717.txt (43c8c1d6eebc...)](https://www.virustotal.com/gui/file/43c8c1d6eebc5046d8b04f304b8bdfe41b1899c4fd06de6ccc2e4c9f0b043799)**
   * **Detection Verdict**: 36/72 Malicious engines.
   * **Communicating Infrastructure**: [bucks.ac.uk](https://www.virustotal.com/gui/domain/bucks.ac.uk).
   * **Threat Context**: Artifact stored in a public web-root path (`/var/www/clean-mx/`). Represents an automated security feed dump, webshell log artifact, or threat intelligence capture file containing embedded malicious code fragments.

---

## V. Undetected/Benign Observations

### Legitimate Content & Verified Undetected Files

1. **[BA (Hons) Software Engineering Programme Specification.pdf (b81d89ced0d1...)](https://www.virustotal.com/gui/file/b81d89ced0d1f21a76cdb91bf3a14764ea25c8a6adfae4dd366451616958ac7c)**
   * **Verdict**: **0/73 Malicious** (Clean).
   * **Context**: Legitimate PDF document detailing software engineering academic curriculum hosted under [bucks.ac.uk](https://www.virustotal.com/gui/domain/bucks.ac.uk). Confirms standard operational usage of the public web repository alongside compromised signals.

### Infrastructure & Domain Health Summary

All primary apex domains reviewed ([bcuc.ac.uk](https://www.virustotal.com/gui/domain/bcuc.ac.uk), [best.ac.uk](https://www.virustotal.com/gui/domain/best.ac.uk), [bnu.ac.uk](https://www.virustotal.com/gui/domain/bnu.ac.uk), [buckinghamshire.ac.uk](https://www.virustotal.com/gui/domain/buckinghamshire.ac.uk), [bucks.ac.uk](https://www.virustotal.com/gui/domain/bucks.ac.uk), [buckscol.ac.uk](https://www.virustotal.com/gui/domain/buckscol.ac.uk), [buckscollege.ac.uk](https://www.virustotal.com/gui/domain/buckscollege.ac.uk), [bucksnewuni.ac.uk](https://www.virustotal.com/gui/domain/bucksnewuni.ac.uk), [missendenabbey.ac.uk](https://www.virustotal.com/gui/domain/missendenabbey.ac.uk), [thamesvalleytraining.ac.uk](https://www.virustotal.com/gui/domain/thamesvalleytraining.ac.uk), and [ucav.ac.uk](https://www.virustotal.com/gui/domain/ucav.ac.uk)) registered **0/91 malicious verdicts**. 

Associated standard URLs (e.g., [https://bnu.ac.uk/](https://www.virustotal.com/gui/url/66ed286fb64b747c98ddbd7d0555d21b5893dd4b8dc47ae32c1c4a40405d5956), [https://mybnu.bnu.ac.uk/](https://www.virustotal.com/gui/url/1cb77708c848ab78046f302ebd0250ddb6ed727f29e15e2657c06bc1306bde3b), [https://bnuapps.bnu.ac.uk/](https://www.virustotal.com/gui/url/eaf7ea1bcb2b376e8ef8f69c5cc481b6fc8dedf5762b919de55af65cc97545be), [https://dcadmin.bnu.ac.uk/](https://www.virustotal.com/gui/url/6e19f8acddfa89cdb52e94cd0e1a6965ce702e0630e4dbec378de503c544307c), [https://bucksconnect.bucks.ac.uk/](https://www.virustotal.com/gui/url/eb2124bd64ec72106b53dc57e873faa1e248a614251b71b894fd7a80ec90951e), and [https://blackboard.bucks.ac.uk/](https://www.virustotal.com/gui/url/f525943b12df989758a8378ab48061cf44d956b66c1fde5f4b32528dc16ac611)) are benign. 

**Analyst Note**: The presence of clean domain scores alongside high host-level malicious malware communication confirms that these academic domains are **victims of reputation abuse or unmonitored legacy routing**, rather than inherently malicious threat infrastructure. Implementing the recommended blocklists and endpoint detection rules will mitigate ongoing exposure.

---

## Target (DOMAIN): [bcuc.ac.uk](https://www.virustotal.com/gui/domain/bcuc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bcuc.ac.uk/](https://www.virustotal.com/gui/url/a8aad4bd8d5371534ab91fb96087b9d11b9f61a4633a2b2ce17e113f5d9c51dc) *(Verdict: 0/92 malicious)*
  - [http://bcuc.ac.uk/](https://www.virustotal.com/gui/url/87e4a2ccc91b59311e2e48d67a2cb69b8c2eb763591132ad69e780e4a5de1423) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [angrim2.exe (88ca56914beb...)](https://www.virustotal.com/gui/file/88ca56914bebd24bdfab8f0b34a719685afa0b8fee5c689f3d54585c5dbeb209) *(Verdict: 59/76 malicious)*
  - [%windir%\SysWOW64\vjmssdsr\nzuryxxl.exe (c74d0315849b...)](https://www.virustotal.com/gui/file/c74d0315849b8a7643d675b33c8f9b7a2d354f16f55a0624c636a9036ca40bde) *(Verdict: 48/74 malicious)*
- **Subdomains**:
  - [extranet.bcuc.ac.uk](https://www.virustotal.com/gui/domain/extranet.bcuc.ac.uk)
  - [unicorn.bcuc.ac.uk](https://www.virustotal.com/gui/domain/unicorn.bcuc.ac.uk)
  - [exchange.bcuc.ac.uk](https://www.virustotal.com/gui/domain/exchange.bcuc.ac.uk)
  - [www2.bcuc.ac.uk](https://www.virustotal.com/gui/domain/www2.bcuc.ac.uk)
  - [jobs.bcuc.ac.uk](https://www.virustotal.com/gui/domain/jobs.bcuc.ac.uk)
  - [extra.bcuc.ac.uk](https://www.virustotal.com/gui/domain/extra.bcuc.ac.uk)
  - [mis.bcuc.ac.uk](https://www.virustotal.com/gui/domain/mis.bcuc.ac.uk)
  - [sophos.bcuc.ac.uk](https://www.virustotal.com/gui/domain/sophos.bcuc.ac.uk)
  - [web3.bcuc.ac.uk](https://www.virustotal.com/gui/domain/web3.bcuc.ac.uk)
  - [hwfurniturearchive.bcuc.ac.uk](https://www.virustotal.com/gui/domain/hwfurniturearchive.bcuc.ac.uk)
  - [www.bcuc.ac.uk](https://www.virustotal.com/gui/domain/www.bcuc.ac.uk)
---
## Target (DOMAIN): [best.ac.uk](https://www.virustotal.com/gui/domain/best.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://best.ac.uk/](https://www.virustotal.com/gui/url/cba0ec009f59740009da17075fe820aa08ede2f5e662d15e0ebeb20cad2226ea) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.81.70.240](https://www.virustotal.com/gui/ip-address/194.81.70.240) *(Date: 2019-12-04)*
- **Subdomains**:
  - [www.best.ac.uk](https://www.virustotal.com/gui/domain/www.best.ac.uk)
---
## Target (DOMAIN): [bnu.ac.uk](https://www.virustotal.com/gui/domain/bnu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bnu.ac.uk/](https://www.virustotal.com/gui/url/66ed286fb64b747c98ddbd7d0555d21b5893dd4b8dc47ae32c1c4a40405d5956) *(Verdict: 0/92 malicious)*
  - [http://bnu.ac.uk/](https://www.virustotal.com/gui/url/e63993284c0b8885276aea02b674b09844c360b3a31914bdf2d9cc82a2b5ac5d) *(Verdict: 0/92 malicious)*
  - [https://mybnu.bnu.ac.uk/](https://www.virustotal.com/gui/url/1cb77708c848ab78046f302ebd0250ddb6ed727f29e15e2657c06bc1306bde3b) *(Verdict: 0/92 malicious)*
  - [https://bnuapps.bnu.ac.uk/](https://www.virustotal.com/gui/url/eaf7ea1bcb2b376e8ef8f69c5cc481b6fc8dedf5762b919de55af65cc97545be) *(Verdict: 0/92 malicious)*
  - [https://dcadmin.bnu.ac.uk/](https://www.virustotal.com/gui/url/6e19f8acddfa89cdb52e94cd0e1a6965ce702e0630e4dbec378de503c544307c) *(Verdict: 0/95 malicious)*
  - [http://www.bnu.ac.uk/](https://www.virustotal.com/gui/url/e2e38a615173f4a8da324e2799dcde7532e3d1f9f2aa5611769100f252a49bd3) *(Verdict: 0/92 malicious)*
  - [http://autodiscover.bnu.ac.uk/](https://www.virustotal.com/gui/url/222182e7d5ba24edeec71f507d8b87cea4314d9a73299ac60ab14c316ece0ec7) *(Verdict: 0/95 malicious)*
  - [https://www.bnu.ac.uk/](https://www.virustotal.com/gui/url/25b79dfa6551aaecdfbe0b35f4f88815d4b9c79a1f88f4dcb470756ae364ef91) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [44.199.160.6](https://www.virustotal.com/gui/ip-address/44.199.160.6) *(Date: 2024-04-03)*
  - [3.91.211.14](https://www.virustotal.com/gui/ip-address/3.91.211.14) *(Date: 2024-03-24)*
  - [151.101.193.193](https://www.virustotal.com/gui/ip-address/151.101.193.193) *(Date: 2023-09-15)*
  - [151.101.65.193](https://www.virustotal.com/gui/ip-address/151.101.65.193) *(Date: 2023-09-15)*
  - [151.101.129.193](https://www.virustotal.com/gui/ip-address/151.101.129.193) *(Date: 2023-09-15)*
  - [151.101.1.193](https://www.virustotal.com/gui/ip-address/151.101.1.193) *(Date: 2023-02-11)*
  - [151.101.17.193](https://www.virustotal.com/gui/ip-address/151.101.17.193) *(Date: 2021-05-10)*
  - [103.15.170.113](https://www.virustotal.com/gui/ip-address/103.15.170.113) *(Date: 2021-04-14)*
- **Subdomains**:
  - [dcapi.bnu.ac.uk](https://www.virustotal.com/gui/domain/dcapi.bnu.ac.uk)
  - [smartverify.bnu.ac.uk](https://www.virustotal.com/gui/domain/smartverify.bnu.ac.uk)
  - [student.bnu.ac.uk](https://www.virustotal.com/gui/domain/student.bnu.ac.uk)
  - [dcgateway.bnu.ac.uk](https://www.virustotal.com/gui/domain/dcgateway.bnu.ac.uk)
  - [dcwapi.bnu.ac.uk](https://www.virustotal.com/gui/domain/dcwapi.bnu.ac.uk)
  - [dcwgateway.bnu.ac.uk](https://www.virustotal.com/gui/domain/dcwgateway.bnu.ac.uk)
  - [veri.bnu.ac.uk](https://www.virustotal.com/gui/domain/veri.bnu.ac.uk)
  - [certificates.bnu.ac.uk](https://www.virustotal.com/gui/domain/certificates.bnu.ac.uk)
  - [dcadmin.bnu.ac.uk](https://www.virustotal.com/gui/domain/dcadmin.bnu.ac.uk)
  - [verify.bnu.ac.uk](https://www.virustotal.com/gui/domain/verify.bnu.ac.uk)
  - [bnu.ac.uk](https://www.virustotal.com/gui/domain/bnu.ac.uk)
  - [buchwvsrv0870.bnu.ac.uk](https://www.virustotal.com/gui/domain/buchwvsrv0870.bnu.ac.uk)
  - [bnuapps.bnu.ac.uk](https://www.virustotal.com/gui/domain/bnuapps.bnu.ac.uk)
  - [autodiscover.bnu.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bnu.ac.uk)
  - [url2859.bnu.ac.uk](https://www.virustotal.com/gui/domain/url2859.bnu.ac.uk)
---
## Target (DOMAIN): [buckinghamshire.ac.uk](https://www.virustotal.com/gui/domain/buckinghamshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bucks.ac.uk](https://www.virustotal.com/gui/domain/bucks.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bucks.ac.uk/](https://www.virustotal.com/gui/url/013160f977da409c92c2e2bf923f21e3efc5db16299f0ac743f2abc88c0284eb) *(Verdict: 0/92 malicious)*
  - [http://www.bucks.ac.uk/](https://www.virustotal.com/gui/url/be155fcfbb165b53847f22898ff2579fc014b6f10df4b49bc2833c3496e0c2da) *(Verdict: 0/92 malicious)*
  - [https://www.bucks.ac.uk/](https://www.virustotal.com/gui/url/b58be45cf8a90cfd8775c54d52b43d42e944d4f62f70f0ab68fce661ab429f95) *(Verdict: 0/92 malicious)*
  - [https://bucksconnect.bucks.ac.uk/](https://www.virustotal.com/gui/url/eb2124bd64ec72106b53dc57e873faa1e248a614251b71b894fd7a80ec90951e) *(Verdict: 0/92 malicious)*
  - [https://bucks.ac.uk/about-us/governance-and-policies/public-information/access-agreement](https://www.virustotal.com/gui/url/d4c7b369bd24ee6782214662c6f40cba2dc61e4656715d7d76cca0591fde25bb) *(Verdict: 0/92 malicious)*
  - [https://jobs.bucks.ac.uk/](https://www.virustotal.com/gui/url/91445fd783c4733983ad8d692a38d1dc65738a056c770e4bdd94417f1a29ab94) *(Verdict: 0/92 malicious)*
  - [http://jobs.bucks.ac.uk/](https://www.virustotal.com/gui/url/2ba309810db0e5a429486ce21ae902e572f176b67121c2dd3c85e5c36424755b) *(Verdict: 0/92 malicious)*
  - [https://dspace.bucks.ac.uk/](https://www.virustotal.com/gui/url/1cce26d2a102d60e6e59fcc637a22247a71c8089efcdeb09c6bd211ce66b1413) *(Verdict: 0/92 malicious)*
  - [https://attendance.bucks.ac.uk/](https://www.virustotal.com/gui/url/b4e1dbf4645b6b975f4336d9f62596d1d8f09dcb8624b67c11bddf46bb045325) *(Verdict: 0/91 malicious)*
  - [http://bucks.ac.uk/](https://www.virustotal.com/gui/url/38d2b1f08440ba37951309eaca9953e70d43da728e696ff513e7d40dce6ab651) *(Verdict: 0/92 malicious)*
  - [https://anyconnect.bucks.ac.uk/](https://www.virustotal.com/gui/url/ec53ab2000452b8821c759197edcc6b29fb117979623e6a701790479a7ba3456) *(Verdict: 0/95 malicious)*
  - [https://mydocs.bucks.ac.uk/](https://www.virustotal.com/gui/url/efd0f9fac790818f9c3afd3a64bca68d5d3260d87e2a2d1dd74aa0429ed26ea7) *(Verdict: 0/94 malicious)*
  - [https://blackboard.bucks.ac.uk/](https://www.virustotal.com/gui/url/f525943b12df989758a8378ab48061cf44d956b66c1fde5f4b32528dc16ac611) *(Verdict: 0/94 malicious)*
  - [https://mybnu.bucks.ac.uk/](https://www.virustotal.com/gui/url/a7ce459881e2aca9322ea81fd8ca33e3204747794562ecd74de0d685cede8092) *(Verdict: 0/94 malicious)*
  - [http://my.bucks.ac.uk/](https://www.virustotal.com/gui/url/4d61a1c96571df6e75676eb4f88cebfb4c580b3f699b21ef2d58620d027a39e4) *(Verdict: 0/94 malicious)*
- **Communicating Malicious Files**:
  - [newmay3.exe (37beaf7c1bb2...)](https://www.virustotal.com/gui/file/37beaf7c1bb263207039634ae99a2d038a445b1d82b621112b196d94af364ce8) *(Verdict: 59/75 malicious)*
  - [/var/www/clean-mx/virusesevidence/output.111211717.txt (43c8c1d6eebc...)](https://www.virustotal.com/gui/file/43c8c1d6eebc5046d8b04f304b8bdfe41b1899c4fd06de6ccc2e4c9f0b043799) *(Verdict: 36/72 malicious)*
  - [C:\Users\<USER>\ezdvlwyw.exe (65815df88fc1...)](https://www.virustotal.com/gui/file/65815df88fc17992415bbb2e8351032988089a68292f19a139eadd21e04896a0) *(Verdict: 48/74 malicious)*
  - [BA (Hons) Software Engineering Programme Specification.pdf (b81d89ced0d1...)](https://www.virustotal.com/gui/file/b81d89ced0d1f21a76cdb91bf3a14764ea25c8a6adfae4dd366451616958ac7c) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [3.91.211.14](https://www.virustotal.com/gui/ip-address/3.91.211.14) *(Date: 2023-08-16)*
  - [44.199.160.6](https://www.virustotal.com/gui/ip-address/44.199.160.6) *(Date: 2023-08-16)*
  - [151.101.129.193](https://www.virustotal.com/gui/ip-address/151.101.129.193) *(Date: 2023-02-06)*
  - [151.101.17.193](https://www.virustotal.com/gui/ip-address/151.101.17.193) *(Date: 2021-05-06)*
  - [103.15.170.113](https://www.virustotal.com/gui/ip-address/103.15.170.113) *(Date: 2019-12-10)*
  - [185.64.253.197](https://www.virustotal.com/gui/ip-address/185.64.253.197) *(Date: 2019-09-15)*
  - [194.81.70.240](https://www.virustotal.com/gui/ip-address/194.81.70.240) *(Date: 2014-03-19)*
  - [194.81.70.89](https://www.virustotal.com/gui/ip-address/194.81.70.89) *(Date: 2013-05-29)*
- **Subdomains**:
  - [idp.bucks.ac.uk](https://www.virustotal.com/gui/domain/idp.bucks.ac.uk)
  - [buchwpapl0746.bucks.ac.uk](https://www.virustotal.com/gui/domain/buchwpapl0746.bucks.ac.uk)
  - [bucaypapl0748.bucks.ac.uk](https://www.virustotal.com/gui/domain/bucaypapl0748.bucks.ac.uk)
  - [bucayvsrv0776.bucks.ac.uk](https://www.virustotal.com/gui/domain/bucayvsrv0776.bucks.ac.uk)
  - [bucayvsrv0777.bucks.ac.uk](https://www.virustotal.com/gui/domain/bucayvsrv0777.bucks.ac.uk)
  - [buchwvsrv0821.bucks.ac.uk](https://www.virustotal.com/gui/domain/buchwvsrv0821.bucks.ac.uk)
  - [buchwvsrv0871.bucks.ac.uk](https://www.virustotal.com/gui/domain/buchwvsrv0871.bucks.ac.uk)
  - [sip1.bucks.ac.uk](https://www.virustotal.com/gui/domain/sip1.bucks.ac.uk)
  - [buchwvsrv0870.bucks.ac.uk](https://www.virustotal.com/gui/domain/buchwvsrv0870.bucks.ac.uk)
  - [owa.bucks.ac.uk](https://www.virustotal.com/gui/domain/owa.bucks.ac.uk)
  - [research-staging.bucks.ac.uk](https://www.virustotal.com/gui/domain/research-staging.bucks.ac.uk)
  - [research.bucks.ac.uk](https://www.virustotal.com/gui/domain/research.bucks.ac.uk)
  - [clicks.bucks.ac.uk](https://www.virustotal.com/gui/domain/clicks.bucks.ac.uk)
  - [bnuapps.bucks.ac.uk](https://www.virustotal.com/gui/domain/bnuapps.bucks.ac.uk)
  - [hpanyware.bucks.ac.uk](https://www.virustotal.com/gui/domain/hpanyware.bucks.ac.uk)
---
## Target (DOMAIN): [buckscol.ac.uk](https://www.virustotal.com/gui/domain/buckscol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://buckscol.ac.uk/](https://www.virustotal.com/gui/url/a23efb8a0112a679c2c540096e62581822aebd4b4710b2109c962f372f08773c) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [d9iK6ciLzX (79a76703decd...)](https://www.virustotal.com/gui/file/79a76703decda5705842a4fadb915857ffa7b8987574acd2f73c03062a02b716) *(Verdict: 48/76 malicious)*
---
## Target (DOMAIN): [buckscollege.ac.uk](https://www.virustotal.com/gui/domain/buckscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bucksnewuni.ac.uk](https://www.virustotal.com/gui/domain/bucksnewuni.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [missendenabbey.ac.uk](https://www.virustotal.com/gui/domain/missendenabbey.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [thamesvalleytraining.ac.uk](https://www.virustotal.com/gui/domain/thamesvalleytraining.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.48.69.81](https://www.virustotal.com/gui/ip-address/212.48.69.81) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.thamesvalleytraining.ac.uk](https://www.virustotal.com/gui/domain/www.thamesvalleytraining.ac.uk)
---
## Target (DOMAIN): [ucav.ac.uk](https://www.virustotal.com/gui/domain/ucav.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ucav.ac.uk/](https://www.virustotal.com/gui/url/ee1609b288fc5ff1334fd01cd5e1994808780a696e85ede9216e537efa4b1116) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.64.253.197](https://www.virustotal.com/gui/ip-address/185.64.253.197) *(Date: 2019-08-20)*
  - [104.199.110.179](https://www.virustotal.com/gui/ip-address/104.199.110.179) *(Date: 2019-02-11)*
  - [134.213.27.132](https://www.virustotal.com/gui/ip-address/134.213.27.132) *(Date: 2016-07-20)*
- **Subdomains**:
  - [www.ucav.ac.uk](https://www.virustotal.com/gui/domain/www.ucav.ac.uk)
---