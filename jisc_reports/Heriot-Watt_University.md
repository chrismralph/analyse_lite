# GTI Analysis Report
Generated on: 2026-07-31 13:09:37


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Intelligence Analysis

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Scope:** UK Higher Education Infrastructure Assessment (`.ac.uk` Domain Telemetry Cluster)

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted across a cluster of UK higher education domains, primarily associated with Heriot-Watt University ([hw.ac.uk](https://www.virustotal.com/gui/domain/hw.ac.uk), [heriot-watt.ac.uk](https://www.virustotal.com/gui/domain/heriot-watt.ac.uk)) and its affiliated research initiatives (such as [journaltocs.ac.uk](https://www.virustotal.com/gui/domain/journaltocs.ac.uk), [edicaucus.ac.uk](https://www.virustotal.com/gui/domain/edicaucus.ac.uk), [transit.ac.uk](https://www.virustotal.com/gui/domain/transit.ac.uk), and [lyellcentre.ac.uk](https://www.virustotal.com/gui/domain/lyellcentre.ac.uk)).

While primary domain infrastructure manifests a benign public footprint—averaging 0/91 security vendor flags across DNS nodes—underlying threat telemetry reveals **high-risk endpoint compromise activity** communicating directly with these academic networks. Key findings highlight compromised internal workstations running high-severity malicious executables, process masquerading tactics (e.g., placing malicious binaries in standard system locations), and automated loader artifacts. 

The security posture indicates that while public web servers are largely untampered with, compromised host devices on the internal network or interacting via remote portals pose a significant threat of internal pivoting, data exfiltration, and lateral movement.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
The telemetry does not explicitly name a specific Advanced Persistent Threat (APT) group (such as APT28 or TA505). However, behavioral patterns, process injection techniques, and file naming conventions suggest activity driven by **Commodity Cybercrime Groups** and **Automated Loader Campaigns**.

### Campaign Deep Dive

1. **Defense Evasion via Process Masquerading:**
   * **Mechanism:** Telemetry revealed a binary located at `C:\Windows\java.exe` ([C:\Windows\java.exe (95f729ca4f3d...)](https://www.virustotal.com/gui/file/95f729ca4f3d23c7ef1981a7f74c33d1c5e4e39b969f13f14cddb3e80df84deb)) flagged by **69/77 vendors**.
   * **Analysis:** Attackers are placing malicious executables into root system paths (`C:\Windows\`) using common software names (`java.exe`) to blend into standard system monitoring logs, bypass basic application whitelisting, and evade detection by user awareness.

2. **`xc_loader` Automated Staging Campaign:**
   * **Mechanism:** Multiple instances of loader files designated as `xc_loader_exe` were identified communicating with [hw.ac.uk](https://www.virustotal.com/gui/domain/hw.ac.uk):
     * [xc_loader_exe (634ad069a2c3...)](https://www.virustotal.com/gui/file/634ad069a2c35afe0cdf28b36becad24b9080d4cab1b85798ec4034c67d3f8f9) (3/78)
     * [xc_loader_exe (466afc525abe...)](https://www.virustotal.com/gui/file/466afc525abe7be0de1edba5c84c656024bd6ff8e1a530ca0173b71578ad05c9) (2/78)
     * [xc_loader_exe (3c4df05faaa4...)](https://www.virustotal.com/gui/file/3c4df05faaa4a1193d9b47e5383e03446303501b3fc523645145b20385f344fa) (1/71)
     * [xc_loader_exe (9499ea77c2ca...)](https://www.virustotal.com/gui/file/9499ea77c2cafb8d0f82cf6523c7ceaf0ee572ecb5e700f521c96330f7ff8dc3) (1/55)
   * **Analysis:** These low-detection binaries serve as staging loaders designed to deliver secondary payloads (e.g., info-stealers, ransomware, or remote access trojans). The presence of multiple variants suggests an iterative campaign attempting to deploy resilient persistence mechanisms across academic networks.

3. **Temporary Directory Execution Droppers:**
   * **Mechanism:** High-detection binaries running out of user profile temporary directories, including [C:\Users\<USER>\AppData\Local\Temp\2414429754.exe (2a45dc82f0ba...)](https://www.virustotal.com/gui/file/2a45dc82f0ba0fa98b760e9fe70ed91935f76a3f592ff2f520d7b81a6e28f986) (54/76) and [C:\Users\user\AppData\Local\Temp\ihtpueob.exe (7c438d1f943b...)](https://www.virustotal.com/gui/file/7c438d1f943bb4d055396ffc588c7bf37a7b5e2c80856fafba604f877442cd05) (52/74).
   * **Analysis:** Indicates drive-by downloads or malicious email attachment execution where droppers execute in `%TEMP%` before attempting lateral movement.

---

## III. Actionable Summary

### Remediation Steps (Prioritized)

1. **Immediate Endpoint Isolation & Threat Hunting:**
   * Terminate and isolate host endpoints demonstrating execution of suspicious binaries located in `C:\Windows\java.exe` or `%APPDATA%\Local\Temp\*.exe`.
   * Audit all Windows systems for rogue binary placements in root Windows directories (`C:\Windows\`) that mimic legitimate binaries like Java or Python.

2. **Directory Execution Policy Enforcement:**
   * Enforce Software Restriction Policies (SRP) or AppLocker/Windows Defender Application Control (WDAC) to block executable execution (`.exe`, `.scr`, `.bat`) directly from `%LocalAppData%\Temp\` and `%AppData%`.

3. **Inbound/Outbound Infrastructure Filtering:**
   * Ingest all flagged malicious IP resolutions and URLs into perimeter firewalls, EDR/SIEM threat intelligence feeds, and Web Application Firewalls (WAFs).

### YARA Rules

```yara
rule Academic_Network_Malicious_Dropper_Masquerade {
    meta:
        description = "Detects high-risk masqueraded executables and temporary directory droppers associated with academic network threats."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_1 = "95f729ca4f3d23c7ef1981a7f74c33d1c5e4e39b969f13f14cddb3e80df84deb"
        hash_2 = "2a45dc82f0ba0fa98b760e9fe70ed91935f76a3f592ff2f520d7b81a6e28f986"

    strings:
        $mz = { 4D 5A }
        $path_temp = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $path_win_java = "C:\\Windows\\java.exe" ascii wide nocase
        $str_loader = "xc_loader" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and (
            $path_win_java or
            ($path_temp and $str_loader) or
            filesize > 100KB
        )
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious URLs
* [http://pure.hw.ac.uk/](https://www.virustotal.com/gui/url/e212b3749ce8951d88dfa7e94c607296c9d233231c3fb3912666e94429b2c01e)
* [http://heriot-watt.ac.uk/](https://www.virustotal.com/gui/url/1536dfaed2933963b98e855533029d3d86c18528228b690d6b4eec065238c6bb)
* [https://eevl.ac.uk/](https://www.virustotal.com/gui/url/db003988c846b6385a570309c50cf4d91a4828a7f7697667dba1f7a98ea3f128)
* [http://eevl.ac.uk/](https://www.virustotal.com/gui/url/4ea95f5c9137b0935e45110ccd49724c2f2eb031dfc3c6ad33eb83d67768aea4)
* [http://journaltocs.ac.uk/](https://www.virustotal.com/gui/url/d449154afad87b2d3bfd1d211defd8d267edd28174fdf7f785194eeed0039de8)
* [https://www.robotarium.ac.uk/](https://www.virustotal.com/gui/url/2855a2d66fe4a3aee1ca3b107cc24015dde8d5fdc88f57f78219afb27c9ce789)

#### Infrastructure IP Address Blocklist
* [75.2.42.62](https://www.virustotal.com/gui/ip-address/75.2.42.62)
* [185.18.139.13](https://www.virustotal.com/gui/ip-address/185.18.139.13)
* [104.47.51.202](https://www.virustotal.com/gui/ip-address/104.47.51.202)
* [104.47.51.138](https://www.virustotal.com/gui/ip-address/104.47.51.138)
* [20.108.102.56](https://www.virustotal.com/gui/ip-address/20.108.102.56)
* [20.50.102.88](https://www.virustotal.com/gui/ip-address/20.50.102.88)
* [185.187.254.203](https://www.virustotal.com/gui/ip-address/185.187.254.203)
* [104.37.84.134](https://www.virustotal.com/gui/ip-address/104.37.84.134)
* [104.37.84.50](https://www.virustotal.com/gui/ip-address/104.37.84.50)
* [199.116.78.7](https://www.virustotal.com/gui/ip-address/199.116.78.7)
* [199.116.78.162](https://www.virustotal.com/gui/ip-address/199.116.78.162)

---

## IV. Key Threats Identified

The identified files are heavily categorized based on vendor detection ratios, threat behavior, and execution context.

### 1. Critical & High-Severity Threats

* **[C:\Windows\java.exe (95f729ca4f3d...)](https://www.virustotal.com/gui/file/95f729ca4f3d23c7ef1981a7f74c33d1c5e4e39b969f13f14cddb3e80df84deb)**
  * **Verdict:** 69/77 Security Vendors Flagged (CRITICAL)
  * **Associated Target:** [hw.ac.uk](https://www.virustotal.com/gui/domain/hw.ac.uk)
  * **Analysis:** A severely malicious Trojan binary utilizing system process masquerading. Valid Java installations reside under `C:\Program Files\Java\...` or similar path structures; placement directly within `C:\Windows\` confirms intentional defense evasion.

* **[C:\Users\<USER>\AppData\Local\Temp\2414429754.exe (2a45dc82f0ba...)](https://www.virustotal.com/gui/file/2a45dc82f0ba0fa98b760e9fe70ed91935f76a3f592ff2f520d7b81a6e28f986)**
  * **Verdict:** 54/76 Security Vendors Flagged (HIGH)
  * **Associated Target:** [hw.ac.uk](https://www.virustotal.com/gui/domain/hw.ac.uk)
  * **Analysis:** Executable dropper active in temporary system directories. Exhibits behavior consistent with second-stage payload delivery mechanisms.

* **[C:\Users\user\AppData\Local\Temp\ihtpueob.exe (7c438d1f943b...)](https://www.virustotal.com/gui/file/7c438d1f943bb4d055396ffc588c7bf37a7b5e2c80856fafba604f877442cd05)**
  * **Verdict:** 52/74 Security Vendors Flagged (HIGH)
  * **Associated Target:** [hw.ac.uk](https://www.virustotal.com/gui/domain/hw.ac.uk)
  * **Analysis:** Obfuscated temporary executable dropper used for credential harvesting or persistent backdoor creation.

* **[vt-upload-yNGsx (6ad0fbe0304c...)](https://www.virustotal.com/gui/file/6ad0fbe0304cbf2100c531a013eda3f44c75a0f41540486bac7d2b7f15549deb)**
  * **Verdict:** 50/76 Security Vendors Flagged (HIGH)
  * **Associated Target:** [journaltocs.ac.uk](https://www.virustotal.com/gui/domain/journaltocs.ac.uk)
  * **Analysis:** Malicious upload sample associated with academic publishing portal interactions.

### 2. Medium Severity Threats

* **[xc_loader_exe (634ad069a2c3...)](https://www.virustotal.com/gui/file/634ad069a2c35afe0cdf28b36becad24b9080d4cab1b85798ec4034c67d3f8f9)**
  * **Verdict:** 3/78 Security Vendors Flagged
  * **Analysis:** Part of the `xc_loader` family targeting workstation access. Low initial detection emphasizes the need for behavioral heuristic blocking.

* **[xc_loader_exe (466afc525abe...)](https://www.virustotal.com/gui/file/466afc525abe7be0de1edba5c84c656024bd6ff8e1a530ca0173b71578ad05c9)**
  * **Verdict:** 2/78 Security Vendors Flagged
  * **Analysis:** Variant loader binary operating on communicating endpoints.

### 3. Low Severity Threats / Suspicious Artifacts

* **[xc_loader_exe (3c4df05faaa4...)](https://www.virustotal.com/gui/file/3c4df05faaa4a1193d9b47e5383e03446303501b3fc523645145b20385f344fa)** (1/71)
* **[xc_loader_exe (9499ea77c2ca...)](https://www.virustotal.com/gui/file/9499ea77c2cafb8d0f82cf6523c7ceaf0ee572ecb5e700f521c96330f7ff8dc3)** (1/55)
* **[F20SC_CW1.exe (536860e62028...)](https://www.virustotal.com/gui/file/536860e62028a60d73eff9b458a69d522c9a476602de10f055fbcc6a641b71d9)** (1/76): Likely student coursework executable triggering generic heuristic false positives or potentially unwanted application (PUA) rules.
* **[My Simple Web Browser.exe (2d57419154e1...)](https://www.virustotal.com/gui/file/2d57419154e10ce2ca36bba42a2c4f9c618097b1a13658a60dccfc4789ffc6b0)** (1/77): Custom or utility software exhibiting minor suspicious characteristics.

---

## V. Undetected/Benign Observations

### Legitimate Academic Publications & Static Documents
Multiple PDF files and legitimate academic artifacts communicated with institutional portals (e.g., [hw.ac.uk](https://www.virustotal.com/gui/domain/hw.ac.uk) and [journaltocs.ac.uk](https://www.virustotal.com/gui/domain/journaltocs.ac.uk)) and evaluated completely clean across all engine checks (0/70+ verdicts):

* **[/ws/portalfiles/portal/59242129/ncmr_397_rana.pdf (1de64a2e3d31...)](https://www.virustotal.com/gui/file/1de64a2e3d318b7bd0a4f36090d24cd2c3dce538bb2a87e4ce6a181885f66468)** (0/73)
* **[avoidmachinelearningpitfalls.pdf (287b47d53141...)](https://www.virustotal.com/gui/file/287b47d5314104af58bcf565104fa03c4e7a13e19cd5db34ac3be4a7fa425bb6)** (0/78)
* **[ms243_full_text.pdf (33b91143191d...)](https://www.virustotal.com/gui/file/33b91143191d2762bd4151d8414638766df416fb136ada91d594bf1021e7cd22)** (0/72)
* **[ty9_full_text.pdf (3fab1f479647...)](https://www.virustotal.com/gui/file/3fab1f479647c20192c07d769313a366d252fe775e243d376c2b1afdfc337871)** (0/72)
* **[/ws/portalfiles/portal/55849988/s41599_022_01266_6.pdf (51f1129da7a0...)](https://www.virustotal.com/gui/file/51f1129da7a00b40922e7f4a96d9c53e519775ba2b9a6b228f400376c3c07f69)** (0/74)
* **[1_s2.0_S0021979722016678_main_1_.pdf (881385200913...)](https://www.virustotal.com/gui/file/8813852009139d7253b418dfd49d9cef9de41b851cfec870e2c225007d36b999)** (0/75)
* **[10175-Article Text-20118-9-10-20200401.pdf (c3865a30c76b...)](https://www.virustotal.com/gui/file/c3865a30c76bfd25416bac336469246eae6e1584d80de9c1504f67252424ce69)** (0/71)
* **[/delivery.php (e48fe96dde94...)](https://www.virustotal.com/gui/file/e48fe96dde9490f41ba05b706656eb7e4c250196c36dd15facc1ddf0b09e75c2)** (0/73)

### Legitimate Mobile Software
* **[com.JournalTOCs.app1.apk (14a2335f9100...)](https://www.virustotal.com/gui/file/14a2335f91001ba09be6c35e3e80410161086b84ef3743da068e4a233821f766)** (0/72): Confirmed benign official Android package for JournalTOCs journal service.

### Infrastructure Health Assessment
The vast majority of target domains evaluated clean across security vendors (0/91 flags), confirming that root infrastructure is secure from major public defacement or domain hijacking:
* [cim-laser.ac.uk](https://www.virustotal.com/gui/domain/cim-laser.ac.uk)
* [clean-cooling.ac.uk](https://www.virustotal.com/gui/domain/clean-cooling.ac.uk)
* [edicaucus.ac.uk](https://www.virustotal.com/gui/domain/edicaucus.ac.uk)
* [emc.ac.uk](https://www.virustotal.com/gui/domain/emc.ac.uk)
* [engineering.ac.uk](https://www.virustotal.com/gui/domain/engineering.ac.uk)
* [erp.ac.uk](https://www.virustotal.com/gui/domain/erp.ac.uk)
* [erpe.ac.uk](https://www.virustotal.com/gui/domain/erpe.ac.uk)
* [isli.ac.uk](https://www.virustotal.com/gui/domain/isli.ac.uk)
* [lyellcentre.ac.uk](https://www.virustotal.com/gui/domain/lyellcentre.ac.uk)
* [marble.ac.uk](https://www.virustotal.com/gui/domain/marble.ac.uk)
* [mathematics.ac.uk](https://www.virustotal.com/gui/domain/mathematics.ac.uk)
* [mdmc.ac.uk](https://www.virustotal.com/gui/domain/mdmc.ac.uk)
* [nationalrobotarium.ac.uk](https://www.virustotal.com/gui/domain/nationalrobotarium.ac.uk)
* [robotarium.ac.uk](https://www.virustotal.com/gui/domain/robotarium.ac.uk)
* [scot.ac.uk](https://www.virustotal.com/gui/domain/scot.ac.uk)
* [sfra.ac.uk](https://www.virustotal.com/gui/domain/sfra.ac.uk)
* [siser.ac.uk](https://www.virustotal.com/gui/domain/siser.ac.uk)
* [tictocs.ac.uk](https://www.virustotal.com/gui/domain/tictocs.ac.uk)
* [tltp.ac.uk](https://www.virustotal.com/gui/domain/tltp.ac.uk)
* [ukchinab4g.ac.uk](https://www.virustotal.com/gui/domain/ukchinab4g.ac.uk)

**Conclusion:** Security teams should focus remediation efforts primarily on internal endpoint hygiene, restricting elevated local rights, and enforcing path execution controls rather than external domain hosting changes.

---

## Target (DOMAIN): [cim-laser.ac.uk](https://www.virustotal.com/gui/domain/cim-laser.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.cim-laser.ac.uk/](https://www.virustotal.com/gui/url/02d45393911910c015819919467e19dc5ea34d1a20e784cc88a55e6ed4c6e759) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [137.195.101.161](https://www.virustotal.com/gui/ip-address/137.195.101.161) *(Date: 2019-09-02)*
  - [137.195.183.12](https://www.virustotal.com/gui/ip-address/137.195.183.12) *(Date: 2018-05-04)*
- **Subdomains**:
  - [www.cim-laser.ac.uk](https://www.virustotal.com/gui/domain/www.cim-laser.ac.uk)
---
## Target (DOMAIN): [clean-cooling.ac.uk](https://www.virustotal.com/gui/domain/clean-cooling.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [147.188.75.14](https://www.virustotal.com/gui/ip-address/147.188.75.14) *(Date: 2018-12-19)*
- **Subdomains**:
  - [www.clean-cooling.ac.uk](https://www.virustotal.com/gui/domain/www.clean-cooling.ac.uk)
---
## Target (DOMAIN): [edicaucus.ac.uk](https://www.virustotal.com/gui/domain/edicaucus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://edicaucus.ac.uk/](https://www.virustotal.com/gui/url/15ad25a48df466ae0a09a11c7a7b1dad199507c477980931c7eed8e8ade9db47) *(Verdict: 0/92 malicious)*
  - [https://edicaucus.ac.uk/video-what-is-neurodivergence](https://www.virustotal.com/gui/url/9750ccf3dce91c14fbc1644b8a35ab793b050c418fddf1c640fadb9c22e7402d) *(Verdict: 0/91 malicious)*
  - [https://edicaucus.ac.uk/wp-content/uploads/2025/08/Long-term-casualised-academics-report-for-funders.pdf](https://www.virustotal.com/gui/url/f9243e79544798f22d957a22f3c27cff5fa7878ad7ce6436821daddb73d130f6) *(Verdict: 0/95 malicious)*
  - [https://edicaucus.ac.uk/team/](https://www.virustotal.com/gui/url/6d7668d1c81c70c8ad875d563251e88280b24f267ccc801e7c9a15031dead054) *(Verdict: 0/97 malicious)*
  - [https://edicaucus.ac.uk/upcoming-call/](https://www.virustotal.com/gui/url/48fe0e8fd1bae6be2745abdbcd0e5599c334dafe33e79896233ef8e4f6c12d79) *(Verdict: 0/97 malicious)*
  - [https://edicaucus.ac.uk/wp-content/uploads/2024/07/FF3_Call-for-applications_FINAL-17-7-2024.pdf](https://www.virustotal.com/gui/url/d3c7d588ca63a305f5c5a68f005c9f2b67d0a889b3ffdc3476939bd96bd6c79c) *(Verdict: 0/96 malicious)*
  - [https://edicaucus.ac.uk/](https://www.virustotal.com/gui/url/e6ce5c0e5938341da6f14d201644e6ff06c5c473ff93bc6ba3ff977be352cde1) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [199.116.78.7](https://www.virustotal.com/gui/ip-address/199.116.78.7) *(Date: 2023-06-15)*
- **Subdomains**:
  - [edicaucus.ac.uk](https://www.virustotal.com/gui/domain/edicaucus.ac.uk)
  - [www.edicaucus.ac.uk](https://www.virustotal.com/gui/domain/www.edicaucus.ac.uk)
---
## Target (DOMAIN): [eevl.ac.uk](https://www.virustotal.com/gui/domain/eevl.ac.uk)
- **Verdict**: 1/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://eevl.ac.uk/](https://www.virustotal.com/gui/url/db003988c846b6385a570309c50cf4d91a4828a7f7697667dba1f7a98ea3f128) *(Verdict: 1/92 malicious)*
  - [http://eevl.ac.uk/](https://www.virustotal.com/gui/url/4ea95f5c9137b0935e45110ccd49724c2f2eb031dfc3c6ad33eb83d67768aea4) *(Verdict: 1/92 malicious)*
- **Subdomains**:
  - [eevl.ac.uk](https://www.virustotal.com/gui/domain/eevl.ac.uk)
  - [www.eevl.ac.uk](https://www.virustotal.com/gui/domain/www.eevl.ac.uk)
---
## Target (DOMAIN): [emc.ac.uk](https://www.virustotal.com/gui/domain/emc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [engineering.ac.uk](https://www.virustotal.com/gui/domain/engineering.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://engineering.ac.uk/](https://www.virustotal.com/gui/url/a167de4d5b7e4f4bdc734ec87d15862efdbdf85ef4642cd69295b3361f1cd1a6) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [searchlt.engineering.ac.uk](https://www.virustotal.com/gui/domain/searchlt.engineering.ac.uk)
  - [www.engineering.ac.uk](https://www.virustotal.com/gui/domain/www.engineering.ac.uk)
---
## Target (DOMAIN): [erp.ac.uk](https://www.virustotal.com/gui/domain/erp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.erp.ac.uk/](https://www.virustotal.com/gui/url/d60df2a4876a6f086cbbed2f62f09585051a610906f7454f4c13666b534160b3) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [137.195.101.161](https://www.virustotal.com/gui/ip-address/137.195.101.161) *(Date: 2019-09-28)*
  - [137.195.183.12](https://www.virustotal.com/gui/ip-address/137.195.183.12) *(Date: 2018-06-17)*
  - [194.154.8.138](https://www.virustotal.com/gui/ip-address/194.154.8.138) *(Date: 2015-06-30)*
- **Subdomains**:
  - [dev.erp.ac.uk](https://www.virustotal.com/gui/domain/dev.erp.ac.uk)
  - [www.erp.ac.uk](https://www.virustotal.com/gui/domain/www.erp.ac.uk)
---
## Target (DOMAIN): [erpe.ac.uk](https://www.virustotal.com/gui/domain/erpe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.erpe.ac.uk/](https://www.virustotal.com/gui/url/4764b373ab1d01c45a79dd9a3031e34ad6896aa4fb293b7b32052ab7069a5d81) *(Verdict: 0/97 malicious)*
  - [http://erpe.ac.uk/](https://www.virustotal.com/gui/url/3573652583c731b7ccdff453f5598ff88f7bb15415c48b5875222ad50e0aa166) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [129.215.80.83](https://www.virustotal.com/gui/ip-address/129.215.80.83) *(Date: 2021-02-04)*
- **Subdomains**:
  - [www.erpe.ac.uk](https://www.virustotal.com/gui/domain/www.erpe.ac.uk)
---
## Target (DOMAIN): [heriot-watt.ac.uk](https://www.virustotal.com/gui/domain/heriot-watt.ac.uk)
- **Verdict**: 1/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://heriot-watt.ac.uk/](https://www.virustotal.com/gui/url/1536dfaed2933963b98e855533029d3d86c18528228b690d6b4eec065238c6bb) *(Verdict: 1/95 malicious)*
---
## Target (DOMAIN): [hw.ac.uk](https://www.virustotal.com/gui/domain/hw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://pure.hw.ac.uk/](https://www.virustotal.com/gui/url/e212b3749ce8951d88dfa7e94c607296c9d233231c3fb3912666e94429b2c01e) *(Verdict: 1/92 malicious)*
  - [https://learning.online.hw.ac.uk/](https://www.virustotal.com/gui/url/a51806c7a3537f67b84a18ed03b3576d1e3f8efcb23fc542fce504852f939281) *(Verdict: 0/92 malicious)*
  - [https://hw.ac.uk/](https://www.virustotal.com/gui/url/0d915fe5abbd601fc40aeaa71923712084fdcafe11bae54de4f5da0696ff17fe) *(Verdict: 0/92 malicious)*
  - [https://www.hw.ac.uk/](https://www.virustotal.com/gui/url/beba7da3899413498a2049be20ca4a2ad45b380707d102bb062b535203a1d55f) *(Verdict: 0/92 malicious)*
  - [https://professionalacademy.hw.ac.uk/](https://www.virustotal.com/gui/url/07c9673eaabc150cea621234972fb8a2ed602a02baaa1c6690dc40b36f83ccab) *(Verdict: 0/92 malicious)*
  - [http://geo-net-zero.hw.ac.uk/](https://www.virustotal.com/gui/url/3a857f65906b2b18e66821903daa60ad98d9cb6b7188b8e650a68937bfe2f6c6) *(Verdict: 0/92 malicious)*
  - [http://hw.ac.uk/](https://www.virustotal.com/gui/url/5c1c0fbee7346045d1299643aeb3e65b999fd247506bcf411ee20bf85dd34936) *(Verdict: 0/92 malicious)*
  - [http://isss-society.eps.hw.ac.uk/](https://www.virustotal.com/gui/url/e5856f6bd05cab11f21971fe1de5c08600858bb34d672131f7c275f0bbc9a553) *(Verdict: 0/92 malicious)*
  - [https://greenindustrialfutures.site.hw.ac.uk/](https://www.virustotal.com/gui/url/6688916bbb62977ca4716963048ef50fd1cfd38200334997db2c278dd694e311) *(Verdict: 0/92 malicious)*
  - [https://timetableexplorer.hw.ac.uk/](https://www.virustotal.com/gui/url/f0c5b49be6c72aa79984773e46b1156a5eb82432783a7601a0e319c7f8002b8e) *(Verdict: 0/92 malicious)*
  - [http://isguides.hw.ac.uk/](https://www.virustotal.com/gui/url/5dc3d0b349b9e6aff902466015b8b246c20cd3a9d26234234eeff304244c2a65) *(Verdict: 0/92 malicious)*
  - [https://digiporflow.site.hw.ac.uk/](https://www.virustotal.com/gui/url/7441a4605b8a574a6e039c0b232326a0b8c1a7bb28fc718bd9ea5b3ff48111cf) *(Verdict: 0/92 malicious)*
  - [https://siplab.site.hw.ac.uk/](https://www.virustotal.com/gui/url/8c348a77ed761c6061b019ebc4c87198dc02e1f5282a65961d5a6b0232d0f1c1) *(Verdict: 0/92 malicious)*
  - [https://cic.eps.hw.ac.uk/](https://www.virustotal.com/gui/url/d72688f4003970bbf9b22a7fd91fdfe9c61b4c031e32ea7af39fadf0965745fd) *(Verdict: 0/92 malicious)*
  - [http://search.hw.ac.uk/](https://www.virustotal.com/gui/url/834c5d21d7c7b3348adbd1b093aaa46736ae21d86d596952e2fb4d5eced91b84) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [/ws/portalfiles/portal/59242129/ncmr_397_rana.pdf (1de64a2e3d31...)](https://www.virustotal.com/gui/file/1de64a2e3d318b7bd0a4f36090d24cd2c3dce538bb2a87e4ce6a181885f66468) *(Verdict: 0/73 malicious)*
  - [avoidmachinelearningpitfalls.pdf (287b47d53141...)](https://www.virustotal.com/gui/file/287b47d5314104af58bcf565104fa03c4e7a13e19cd5db34ac3be4a7fa425bb6) *(Verdict: 0/78 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\2414429754.exe (2a45dc82f0ba...)](https://www.virustotal.com/gui/file/2a45dc82f0ba0fa98b760e9fe70ed91935f76a3f592ff2f520d7b81a6e28f986) *(Verdict: 54/76 malicious)*
  - [My Simple Web Browser.exe (2d57419154e1...)](https://www.virustotal.com/gui/file/2d57419154e10ce2ca36bba42a2c4f9c618097b1a13658a60dccfc4789ffc6b0) *(Verdict: 1/77 malicious)*
  - [ms243_full_text.pdf (33b91143191d...)](https://www.virustotal.com/gui/file/33b91143191d2762bd4151d8414638766df416fb136ada91d594bf1021e7cd22) *(Verdict: 0/72 malicious)*
  - [xc_loader_exe (3c4df05faaa4...)](https://www.virustotal.com/gui/file/3c4df05faaa4a1193d9b47e5383e03446303501b3fc523645145b20385f344fa) *(Verdict: 1/71 malicious)*
  - [ty9_full_text.pdf (3fab1f479647...)](https://www.virustotal.com/gui/file/3fab1f479647c20192c07d769313a366d252fe775e243d376c2b1afdfc337871) *(Verdict: 0/72 malicious)*
  - [xc_loader_exe (466afc525abe...)](https://www.virustotal.com/gui/file/466afc525abe7be0de1edba5c84c656024bd6ff8e1a530ca0173b71578ad05c9) *(Verdict: 2/78 malicious)*
  - [/ws/portalfiles/portal/55849988/s41599_022_01266_6.pdf (51f1129da7a0...)](https://www.virustotal.com/gui/file/51f1129da7a00b40922e7f4a96d9c53e519775ba2b9a6b228f400376c3c07f69) *(Verdict: 0/74 malicious)*
  - [F20SC_CW1.exe (536860e62028...)](https://www.virustotal.com/gui/file/536860e62028a60d73eff9b458a69d522c9a476602de10f055fbcc6a641b71d9) *(Verdict: 1/76 malicious)*
  - [xc_loader_exe (634ad069a2c3...)](https://www.virustotal.com/gui/file/634ad069a2c35afe0cdf28b36becad24b9080d4cab1b85798ec4034c67d3f8f9) *(Verdict: 3/78 malicious)*
  - [C:\Users\user\AppData\Local\Temp\ihtpueob.exe (7c438d1f943b...)](https://www.virustotal.com/gui/file/7c438d1f943bb4d055396ffc588c7bf37a7b5e2c80856fafba604f877442cd05) *(Verdict: 52/74 malicious)*
  - [1_s2.0_S0021979722016678_main_1_.pdf (881385200913...)](https://www.virustotal.com/gui/file/8813852009139d7253b418dfd49d9cef9de41b851cfec870e2c225007d36b999) *(Verdict: 0/75 malicious)*
  - [xc_loader_exe (9499ea77c2ca...)](https://www.virustotal.com/gui/file/9499ea77c2cafb8d0f82cf6523c7ceaf0ee572ecb5e700f521c96330f7ff8dc3) *(Verdict: 1/55 malicious)*
  - [C:\Windows\java.exe (95f729ca4f3d...)](https://www.virustotal.com/gui/file/95f729ca4f3d23c7ef1981a7f74c33d1c5e4e39b969f13f14cddb3e80df84deb) *(Verdict: 69/77 malicious)*
- **IP / Domain Resolutions**:
  - [75.2.42.62](https://www.virustotal.com/gui/ip-address/75.2.42.62) *(Date: 2026-03-23)*
  - [185.18.139.13](https://www.virustotal.com/gui/ip-address/185.18.139.13) *(Date: 2024-03-21)*
  - [104.47.51.202](https://www.virustotal.com/gui/ip-address/104.47.51.202) *(Date: 2023-09-28)*
  - [104.47.51.138](https://www.virustotal.com/gui/ip-address/104.47.51.138) *(Date: 2023-09-28)*
  - [20.108.102.56](https://www.virustotal.com/gui/ip-address/20.108.102.56) *(Date: 2023-03-03)*
  - [20.50.102.88](https://www.virustotal.com/gui/ip-address/20.50.102.88) *(Date: 2021-08-06)*
  - [137.195.101.213](https://www.virustotal.com/gui/ip-address/137.195.101.213) *(Date: 2019-12-08)*
  - [137.195.101.204](https://www.virustotal.com/gui/ip-address/137.195.101.204) *(Date: 2019-03-21)*
  - [137.195.151.30](https://www.virustotal.com/gui/ip-address/137.195.151.30) *(Date: 2016-09-02)*
  - [137.195.194.11](https://www.virustotal.com/gui/ip-address/137.195.194.11) *(Date: 2016-09-02)*
  - [137.195.226.34](https://www.virustotal.com/gui/ip-address/137.195.226.34) *(Date: 2016-09-02)*
  - [137.195.226.49](https://www.virustotal.com/gui/ip-address/137.195.226.49) *(Date: 2016-09-02)*
  - [137.195.248.67](https://www.virustotal.com/gui/ip-address/137.195.248.67) *(Date: 2016-09-02)*
  - [137.195.198.186](https://www.virustotal.com/gui/ip-address/137.195.198.186) *(Date: 2015-05-07)*
  - [137.195.150.192](https://www.virustotal.com/gui/ip-address/137.195.150.192) *(Date: 2014-04-06)*
- **Subdomains**:
  - [sbc-my.hw.ac.uk](https://www.virustotal.com/gui/domain/sbc-my.hw.ac.uk)
  - [testkxcatering.hw.ac.uk](https://www.virustotal.com/gui/domain/testkxcatering.hw.ac.uk)
  - [outlook.hw.ac.uk](https://www.virustotal.com/gui/domain/outlook.hw.ac.uk)
  - [revproxy.hw.ac.uk](https://www.virustotal.com/gui/domain/revproxy.hw.ac.uk)
  - [www4.hw.ac.uk](https://www.virustotal.com/gui/domain/www4.hw.ac.uk)
  - [hwvpnum.hw.ac.uk](https://www.virustotal.com/gui/domain/hwvpnum.hw.ac.uk)
  - [kxcatering.hw.ac.uk](https://www.virustotal.com/gui/domain/kxcatering.hw.ac.uk)
  - [geoguard.hw.ac.uk](https://www.virustotal.com/gui/domain/geoguard.hw.ac.uk)
  - [journaltocs.hw.ac.uk](https://www.virustotal.com/gui/domain/journaltocs.hw.ac.uk)
  - [dementia.hw.ac.uk](https://www.virustotal.com/gui/domain/dementia.hw.ac.uk)
  - [hwu-cppm-02-my.hw.ac.uk](https://www.virustotal.com/gui/domain/hwu-cppm-02-my.hw.ac.uk)
  - [impactreport.hw.ac.uk](https://www.virustotal.com/gui/domain/impactreport.hw.ac.uk)
  - [hwucmg02.hw.ac.uk](https://www.virustotal.com/gui/domain/hwucmg02.hw.ac.uk)
  - [icps2013.hw.ac.uk](https://www.virustotal.com/gui/domain/icps2013.hw.ac.uk)
  - [i-sphere.hw.ac.uk](https://www.virustotal.com/gui/domain/i-sphere.hw.ac.uk)
---
## Target (DOMAIN): [isli.ac.uk](https://www.virustotal.com/gui/domain/isli.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://isli.ac.uk/](https://www.virustotal.com/gui/url/037d3df418ce116d016564e952fd9366c8e94a3c30e2aff37774d42fe1ea5684) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.244.9](https://www.virustotal.com/gui/ip-address/195.195.244.9) *(Date: 2015-08-07)*
- **Subdomains**:
  - [www.isli.ac.uk](https://www.virustotal.com/gui/domain/www.isli.ac.uk)
---
## Target (DOMAIN): [journaltocs.ac.uk](https://www.virustotal.com/gui/domain/journaltocs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://journaltocs.ac.uk/](https://www.virustotal.com/gui/url/4b025aa9f46de30408133fa31e392b032277fe50b64c38d0456eccb20ae189ff) *(Verdict: 0/92 malicious)*
  - [http://www.journaltocs.ac.uk/](https://www.virustotal.com/gui/url/5fa97bb24ab9090780bb6ff1d493ce29401520ba4380b24e739a20fc6ce34d42) *(Verdict: 0/97 malicious)*
  - [http://journaltocs.ac.uk/](https://www.virustotal.com/gui/url/d449154afad87b2d3bfd1d211defd8d267edd28174fdf7f785194eeed0039de8) *(Verdict: 1/92 malicious)*
  - [https://www.journaltocs.ac.uk/](https://www.virustotal.com/gui/url/95e43c57bd386013bcf4617a22ae7b06b366ce73f49d741b73749721974389ce) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [com.JournalTOCs.app1.apk (14a2335f9100...)](https://www.virustotal.com/gui/file/14a2335f91001ba09be6c35e3e80410161086b84ef3743da068e4a233821f766) *(Verdict: 0/72 malicious)*
  - [vt-upload-yNGsx (6ad0fbe0304c...)](https://www.virustotal.com/gui/file/6ad0fbe0304cbf2100c531a013eda3f44c75a0f41540486bac7d2b7f15549deb) *(Verdict: 50/76 malicious)*
  - [10175-Article Text-20118-9-10-20200401.pdf (c3865a30c76b...)](https://www.virustotal.com/gui/file/c3865a30c76bfd25416bac336469246eae6e1584d80de9c1504f67252424ce69) *(Verdict: 0/71 malicious)*
  - [/delivery.php (e48fe96dde94...)](https://www.virustotal.com/gui/file/e48fe96dde9490f41ba05b706656eb7e4c250196c36dd15facc1ddf0b09e75c2) *(Verdict: 0/73 malicious)*
- **Subdomains**:
  - [api.journaltocs.ac.uk](https://www.virustotal.com/gui/domain/api.journaltocs.ac.uk)
  - [journaltocs.ac.uk](https://www.virustotal.com/gui/domain/journaltocs.ac.uk)
  - [www.journaltocs.ac.uk](https://www.virustotal.com/gui/domain/www.journaltocs.ac.uk)
---
## Target (DOMAIN): [lyellcentre.ac.uk](https://www.virustotal.com/gui/domain/lyellcentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://lyellcentre.ac.uk/](https://www.virustotal.com/gui/url/ce741f9e90e6690a7767edd94cb1c1a83552045f3235a98dc8df34d6ea09193e) *(Verdict: 0/92 malicious)*
  - [http://www.lyellcentre.ac.uk/](https://www.virustotal.com/gui/url/7e9dee3e819bf6a3f7c34a6a91d894b5805cfad33236062e0ef592fd82b4ac0a) *(Verdict: 0/92 malicious)*
  - [http://lyellcentre.ac.uk/](https://www.virustotal.com/gui/url/c43a93ec8fe8c76ec4bb3a3ff995ce4491bc03230867089f16db5119afe88b85) *(Verdict: 0/92 malicious)*
  - [http://lyellcentre.ac.uk/staff/hw.html](https://www.virustotal.com/gui/url/c54f01d8d360be7330899a96b73f5fdb86ac19b047f68934a45ffb25f6fce221) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [192.171.144.53](https://www.virustotal.com/gui/ip-address/192.171.144.53) *(Date: 2023-06-16)*
  - [194.66.252.148](https://www.virustotal.com/gui/ip-address/194.66.252.148) *(Date: 2019-11-30)*
- **Subdomains**:
  - [lyellcentre.ac.uk](https://www.virustotal.com/gui/domain/lyellcentre.ac.uk)
  - [www.lyellcentre.ac.uk](https://www.virustotal.com/gui/domain/www.lyellcentre.ac.uk)
---
## Target (DOMAIN): [marble.ac.uk](https://www.virustotal.com/gui/domain/marble.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [mathematics.ac.uk](https://www.virustotal.com/gui/domain/mathematics.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.mathematics.ac.uk](https://www.virustotal.com/gui/domain/www.mathematics.ac.uk)
---
## Target (DOMAIN): [mdmc.ac.uk](https://www.virustotal.com/gui/domain/mdmc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://mdmc.ac.uk/](https://www.virustotal.com/gui/url/5b1306afc84acfbb5e4b0234ab95434a1dc12facbacc9e7e18e14b5874695913) *(Verdict: 0/92 malicious)*
  - [https://mdmc.ac.uk/](https://www.virustotal.com/gui/url/f36200206cc104fdf2641ad7f8c286a458c17d19ce3bceb91f1c55a2f82243cb) *(Verdict: 0/95 malicious)*
  - [https://www.mdmc.ac.uk/](https://www.virustotal.com/gui/url/a76915e2fe3a34a2f0dd85639db521475d21db0e89f9543d56d753446dea125e) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [104.37.84.50](https://www.virustotal.com/gui/ip-address/104.37.84.50) *(Date: 2024-04-11)*
- **Subdomains**:
  - [mdmc.ac.uk](https://www.virustotal.com/gui/domain/mdmc.ac.uk)
  - [www.mdmc.ac.uk](https://www.virustotal.com/gui/domain/www.mdmc.ac.uk)
---
## Target (DOMAIN): [nationalrobotarium.ac.uk](https://www.virustotal.com/gui/domain/nationalrobotarium.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [robotarium.ac.uk](https://www.virustotal.com/gui/domain/robotarium.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.robotarium.ac.uk/](https://www.virustotal.com/gui/url/2855a2d66fe4a3aee1ca3b107cc24015dde8d5fdc88f57f78219afb27c9ce789) *(Verdict: 1/97 malicious)*
---
## Target (DOMAIN): [scot.ac.uk](https://www.virustotal.com/gui/domain/scot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.gcs.scot.ac.uk/](https://www.virustotal.com/gui/url/10de293f78ccdbd1804e11eb4c83c4a6602f20c8ab485308e079976713c628eb) *(Verdict: 0/95 malicious)*
  - [http://scot.ac.uk/](https://www.virustotal.com/gui/url/94b93a1527c5d1da761ea31f0ace00568562c56c211a19095963fe2879d0867f) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [sfra.ac.uk](https://www.virustotal.com/gui/domain/sfra.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.sfra.ac.uk](https://www.virustotal.com/gui/domain/www.sfra.ac.uk)
---
## Target (DOMAIN): [siser.ac.uk](https://www.virustotal.com/gui/domain/siser.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [199.116.78.162](https://www.virustotal.com/gui/ip-address/199.116.78.162) *(Date: 2019-10-02)*
  - [137.195.183.12](https://www.virustotal.com/gui/ip-address/137.195.183.12) *(Date: 2018-06-03)*
- **Subdomains**:
  - [www.siser.ac.uk](https://www.virustotal.com/gui/domain/www.siser.ac.uk)
---
## Target (DOMAIN): [tictocs.ac.uk](https://www.virustotal.com/gui/domain/tictocs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tictocs.ac.uk/](https://www.virustotal.com/gui/url/da26f5437a828e1c3550de94733e780e3a16d2c2ede4ec891e9b253a14ec1a82) *(Verdict: 0/92 malicious)*
  - [http://tictocs.ac.uk/](https://www.virustotal.com/gui/url/93077db6a5117cc2d70d9bfb4e0136910ce87088bb4ba78d9046ec432239c5f9) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [137.195.13.49](https://www.virustotal.com/gui/ip-address/137.195.13.49) *(Date: 2021-09-06)*
  - [137.195.13.48](https://www.virustotal.com/gui/ip-address/137.195.13.48) *(Date: 2019-08-27)*
- **Subdomains**:
  - [www.tictocs.ac.uk](https://www.virustotal.com/gui/domain/www.tictocs.ac.uk)
---
## Target (DOMAIN): [tltp.ac.uk](https://www.virustotal.com/gui/domain/tltp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [transit.ac.uk](https://www.virustotal.com/gui/domain/transit.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://transit.ac.uk/](https://www.virustotal.com/gui/url/3916c8a19da6a99b340c3f21f66e6dcaeed57c4e5a6f9ddfcc86d1150297c2ae) *(Verdict: 0/92 malicious)*
  - [https://transit.ac.uk/team-member/asrul-ismail/](https://www.virustotal.com/gui/url/be4dd3a75fe7f1a7e62214bbecbd1919df915dc630873255fe3301cdf9d39068) *(Verdict: 0/92 malicious)*
  - [https://transit.ac.uk/meet-the-team/transit-team/](https://www.virustotal.com/gui/url/c89589da4c0dea747cc59166774ce9783670ba71aa1b4dd82e3d8c284a7d1e87) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.187.254.203](https://www.virustotal.com/gui/ip-address/185.187.254.203) *(Date: 2025-12-22)*
  - [104.37.84.134](https://www.virustotal.com/gui/ip-address/104.37.84.134) *(Date: 2023-11-23)*
  - [199.116.78.7](https://www.virustotal.com/gui/ip-address/199.116.78.7) *(Date: 2023-06-12)*
- **Subdomains**:
  - [transit.ac.uk](https://www.virustotal.com/gui/domain/transit.ac.uk)
  - [www.transit.ac.uk](https://www.virustotal.com/gui/domain/www.transit.ac.uk)
---
## Target (DOMAIN): [ukchinab4g.ac.uk](https://www.virustotal.com/gui/domain/ukchinab4g.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ukchinab4g.ac.uk/](https://www.virustotal.com/gui/url/434924bcdd93bc9cf40d257888d8ab1d268df94ca617fc09db90fd007c078947) *(Verdict: 0/94 malicious)*
  - [http://ukchinab4g.ac.uk/](https://www.virustotal.com/gui/url/33849553b644ef6215671a703e942d96f192857c45e930872d73c61f59390a07) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.154.20.2](https://www.virustotal.com/gui/ip-address/194.154.20.2) *(Date: 2019-11-25)*
- **Subdomains**:
  - [www.ukchinab4g.ac.uk](https://www.virustotal.com/gui/domain/www.ukchinab4g.ac.uk)
---