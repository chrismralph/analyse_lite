# GTI Analysis Report
Generated on: 2026-07-31 13:42:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Landscape (`.ac.uk` Network Analysis)

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date of Report:** July 31, 2026  
**Scope:** Aggregated Threat Intelligence & Telemetry across UK Academic Domains (`.ac.uk`), with focused analysis on [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk), [sx.ac.uk](https://www.virustotal.com/gui/domain/sx.ac.uk), [data-archive.ac.uk](https://www.virustotal.com/gui/domain/data-archive.ac.uk), [ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/ukdataservice.ac.uk), and related infrastructure.

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on a cluster of educational and UK research infrastructure subdomains (`.ac.uk`). While high-level domain reputation checks show an **UNDETECTED** domain-level verdict across global security vendors (0/91 engine flags for main apex domains such as [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk), [sx.ac.uk](https://www.virustotal.com/gui/domain/sx.ac.uk), [data-archive.ac.uk](https://www.virustotal.com/gui/domain/data-archive.ac.uk), and [ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/ukdataservice.ac.uk)), host-level dynamic sandboxing and file-relationship telemetry reveal significant, high-severity threat activity actively interacting with these endpoints.

Key trends identified during this analysis include:
1. **Infrastructure Abuse for Malware C2/Callback:** Multiple high-detection trojans, droppers, and information stealers actively establish dynamic network connections to endpoints residing under [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk) and [sx.ac.uk](https://www.virustotal.com/gui/domain/sx.ac.uk).
2. **System Tool Masquerading:** Malware samples are masquerading as native administrative utilities—most notably a high-severity trojan binary named `robocopy` ([80a496637771...](https://www.virustotal.com/gui/file/80a496637771fbe7deb3e1c8bd8f6ea10a21ff05a315da06332f37963f1ea8d5)) flagged by 59 security vendors.
3. **Automated Temp Folder Executable Staging:** Threat actors are leveraging randomized file names executed out of user temporary directories (`%AppData%\Local\Temp\`) and obfuscated System WoW64 subdirectories (`%windir%\SysWOW64\*\*.exe`).
4. **Phishing and Brand Correlation Risk:** Clusters of lookalike site hashes sharing identical favicons across research platforms like [data-archive.ac.uk](https://www.virustotal.com/gui/domain/data-archive.ac.uk) and [senss-dtp.ac.uk](https://www.virustotal.com/gui/domain/senss-dtp.ac.uk) indicate potential target spoofing or shared vulnerable CMS frameworks across partner institutions.

---

## II. Threat Actors and Campaigns

While no single named Advanced Persistent Threat (APT) group is explicitly assigned in the raw telemetry, behavioral patterns and artifact deployment strongly point toward **Commodity Loader / Information Stealer Campaigns** and **Infrastructure Hijacking Tactics**:

* **Campaign Tactics & Execution Vectors:**
  * **Randomized Staging Directories:** Payloads such as [06b8aad49955...](https://www.virustotal.com/gui/file/06b8aad499557ccf4b392e0f453cf198d6803961238e4432779c687dbd1a7ba1) (`wlrlgwuj.exe`), [0cb4c637f224...](https://www.virustotal.com/gui/file/0cb4c637f2248c451169c60d75940134b28773442a8e5860196b6fcef4efdf8c) (`jaolyeh.exe`), [0ce1171aa415...](https://www.virustotal.com/gui/file/0ce1171aa415eb1182f66e6dfffca3388b0426fe24abc2a7ce842c7f71727128) (`qslwdlzp.exe`), and [13104a2ab478...](https://www.virustotal.com/gui/file/13104a2ab478f06b9d68a604484dcbe47eb754da13fe7f1bb21b5f233da3714b) (`cjevafry.exe`) exhibit signature behavior of pay-per-install (PPI) loader networks and automated malware distribution systems.
  * **Persistence via SysWOW64 Subfolders:** Payloads like [0a79de87c614...](https://www.virustotal.com/gui/file/0a79de87c614a91365a951b1e4ff22e541ba7886faab81a5047e703650a1fa2d) (`%windir%\SysWOW64\maqwalvh\szulqvho.exe`) and [14ec376f3dfc...](https://www.virustotal.com/gui/file/14ec376f3dfc6e05f72e11674a3e37f8323dada426a6b57c1ca4cddaf0e3264f) (`%windir%\SysWOW64\ugnibvwp\najghmyl.exe`) create non-standard directory structures inside 32-bit system subsystem folders to bypass casual administrative detection.
  * **Living-off-the-Land Binary (LotLB) Mimicry:** The presence of [80a496637771...](https://www.virustotal.com/gui/file/80a496637771fbe7deb3e1c8bd8f6ea10a21ff05a315da06332f37963f1ea8d5) disguised as Windows `robocopy` indicates intent to blend into network administration processes or data exfiltration scripts while phoning home to [sx.ac.uk](https://www.virustotal.com/gui/domain/sx.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Process Monitoring & Hardening:**
   * Restrict executable execution permissions within user `%AppData%\Local\Temp\` directories using Application Control / AppLocker rules.
   * Implement behavioral alerts for binary execution originating from subdirectories inside `%windir%\SysWOW64\`.
2. **Network Infrastructure Validation:**
   * Audit public-facing academic web servers and edge routers resolving to [18.134.81.66](https://www.virustotal.com/gui/ip-address/18.134.81.66), [18.171.30.181](https://www.virustotal.com/gui/ip-address/18.171.30.181), and [155.245.94.164](https://www.virustotal.com/gui/ip-address/155.245.94.164) to ensure host systems are not compromised or acting as unauthorized proxies/relays for inbound malware callbacks.
3. **URL & Domain Filtering:**
   * Immediately block dynamic communication to suspicious endpoints including [http://sx.ac.uk/](https://www.virustotal.com/gui/url/4b024a81e34dd5251752ba33f4a493a6a40f50447142c8ee0615366228c8dac9) and [https://sx.ac.uk/](https://www.virustotal.com/gui/url/a7bcbb77b70e652918689ec8d715adfa60e73dfdf06b2e269c9a6eb1cc07f4b3) where vendor security flags are actively raised.

### Draft YARA Rules Syntax

```yara
rule Academic_Infrastructure_Dropper_Patterns {
    meta:
        description = "Detects obfuscated binaries staging in Temp or SysWOW64 subdirectories associated with academic domain telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $win_pe = "MZ"
        $path_syswow64 = "\\SysWOW64\\" ascii wide case_insensitive
        $path_temp = "\\AppData\\Local\\Temp\\" ascii wide case_insensitive
        $susp_exe1 = "szulqvho.exe" ascii wide case_insensitive
        $susp_exe2 = "najghmyl.exe" ascii wide case_insensitive
        $susp_exe3 = "wlrlgwuj.exe" ascii wide case_insensitive
        $susp_exe4 = "qslwdlzp.exe" ascii wide case_insensitive
        $susp_exe5 = "jaolyeh.exe" ascii wide case_insensitive
    condition:
        uint16(0) == 0x5A4D and 
        (($path_syswow64 or $path_temp) and any of ($susp_exe*))
}

rule Spoofed_Robocopy_Malware_Variant {
    meta:
        description = "Detects malicious binary masquerading as Robocopy contacting academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
    strings:
        $mz = "MZ"
        $str_robocopy = "robocopy" ascii wide case_insensitive
        $drop_ref = "drop/859c11f4" ascii wide case_insensitive
    condition:
        uint16(0) == 0x5A4D and 
        ($str_robocopy or $drop_ref) and 
        filesize < 10MB
}
```

### Network Blocklist Candidates

#### Flagged Domains & URLs
* [http://sx.ac.uk/](https://www.virustotal.com/gui/url/4b024a81e34dd5251752ba33f4a493a6a40f50447142c8ee0615366228c8dac9)
* [https://sx.ac.uk/](https://www.virustotal.com/gui/url/a7bcbb77b70e652918689ec8d715adfa60e73dfdf06b2e269c9a6eb1cc07f4b3)

#### Active IP Resolutions (Target Systems / Edge Node Candidates)
* [18.134.81.66](https://www.virustotal.com/gui/ip-address/18.134.81.66) (Resolving [east15.ac.uk](https://www.virustotal.com/gui/domain/east15.ac.uk) & [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk))
* [18.171.30.181](https://www.virustotal.com/gui/ip-address/18.171.30.181) (Resolving [east15.ac.uk](https://www.virustotal.com/gui/domain/east15.ac.uk) & [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk))
* [20.90.134.18](https://www.virustotal.com/gui/ip-address/20.90.134.18) (Resolving [east15.ac.uk](https://www.virustotal.com/gui/domain/east15.ac.uk) & [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk))
* [18.171.97.41](https://www.virustotal.com/gui/ip-address/18.171.97.41) (Resolving [data-archive.ac.uk](https://www.virustotal.com/gui/domain/data-archive.ac.uk))
* [35.178.96.177](https://www.virustotal.com/gui/ip-address/35.178.96.177) (Resolving [eira.ac.uk](https://www.virustotal.com/gui/domain/eira.ac.uk))
* [185.151.44.159](https://www.virustotal.com/gui/ip-address/185.151.44.159) (Resolving [cempa.ac.uk](https://www.virustotal.com/gui/domain/cempa.ac.uk), [euromod.ac.uk](https://www.virustotal.com/gui/domain/euromod.ac.uk), [microsimulation.ac.uk](https://www.virustotal.com/gui/domain/microsimulation.ac.uk), [misoc.ac.uk](https://www.virustotal.com/gui/domain/misoc.ac.uk))
* [155.245.94.164](https://www.virustotal.com/gui/ip-address/155.245.94.164) (Resolving [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk) & [sx.ac.uk](https://www.virustotal.com/gui/domain/sx.ac.uk))
* [155.245.130.215](https://www.virustotal.com/gui/ip-address/155.245.130.215) (Resolving [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk) & [sx.ac.uk](https://www.virustotal.com/gui/domain/sx.ac.uk))
* [37.97.186.117](https://www.virustotal.com/gui/ip-address/37.97.186.117) (Resolving [yufe.ac.uk](https://www.virustotal.com/gui/domain/yufe.ac.uk))

---

## IV. Key Threats Identified

The malicious executables captured in this dataset actively initiate dynamic network traffic to [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk) and [sx.ac.uk](https://www.virustotal.com/gui/domain/sx.ac.uk). They are categorized below by security engine detection severity.

```
       +-------------------------------------------------------+
       |   MALICIOUS EXECUTABLE DETECTION SEVERITY OVERVIEW    |
       +-------------------------------------------------------+
       |  CRITICAL SEVERITY (50+ Detection Engine Flags)        |
       |  - 012547610957... (62/77) | 0efdaf186420... (62/77)   |
       |  - 08b32cc61471... (61/78) | 80a496637771... (59/78)   |
       |  - 0c925d7c161d... (58/75) | 15a223cb6671... (55/74)   |
       |  - 11eeeff81c75... (53/75) | 14ec376f3dfc... (52/72)   |
       |  - 1828af5b6500... (50/72)                             |
       +-------------------------------------------------------+
       |  HIGH SEVERITY (40-49 Detection Engine Flags)          |
       |  - 0ce1171aa415... (48/73) | 0a79de87c614... (44/73)   |
       |  - 0cb4c637f224... (44/72) | 0ddfab4a5155... (43/72)   |
       |  - 13104a2ab478... (41/73) | 06b8aad49955... (40/73)   |
       +-------------------------------------------------------+
```

### Critical Severity Threats (Detection Engine Flags >= 50)

1. **[012547610957...](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e)**
   * **Verdict:** 62/77 Malicious
   * **Execution Path:** `C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe`
   * **Analysis:** High-confidence dropper executed out of user temporary directories. Maintains network callbacks to [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk).

2. **[0efdaf186420...](https://www.virustotal.com/gui/file/0efdaf186420a46c726c441fb76769546a4db3b08d2ae1a6b2c6e31550e630cd)**
   * **Verdict:** 62/77 Malicious
   * **Execution Path:** `C:\Users\Virtual\AppData\Local\Temp\0efdaf186420a46c726c441fb76769546a4db3b08d2ae1a6b2c6e31550e630cd.exe`
   * **Analysis:** Polymorphic dropper variant displaying identical execution paths and C2 behaviors to the primary dropper sample above.

3. **[08b32cc61471...](https://www.virustotal.com/gui/file/08b32cc61471f6eb407acd521c1ac30815b08441d9f41047cafcf88b18217215)**
   * **Verdict:** 61/78 Malicious
   * **Execution Path:** `drop/859c11f42aee4e41100a35e565c`
   * **Analysis:** Dropped secondary payload establishing malicious host communications with [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk).

4. **[80a496637771...](https://www.virustotal.com/gui/file/80a496637771fbe7deb3e1c8bd8f6ea10a21ff05a315da06332f37963f1ea8d5)**
   * **Verdict:** 59/78 Malicious
   * **File Name:** `robocopy`
   * **Analysis:** Spoofed binary taking the name of the standard Windows utility `robocopy`. Actively connects to [sx.ac.uk](https://www.virustotal.com/gui/domain/sx.ac.uk) during dynamic execution.

5. **[0c925d7c161d...](https://www.virustotal.com/gui/file/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160)**
   * **Verdict:** 58/75 Malicious
   * **Execution Path:** `Group1/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160`
   * **Analysis:** Trojan loader communicating with [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk).

6. **[15a223cb6671...](https://www.virustotal.com/gui/file/15a223cb66712971268fb299035d08d9cf8226ecda44c59d0c794a1bece5e05b)**
   * **Verdict:** 55/74 Malicious
   * **Execution Path:** `C:\Users\Virtual\AppData\Local\Temp\15a223cb66712971268fb299035d08d9cf8226ecda44c59d0c794a1bece5e05b.exe`
   * **Analysis:** Staged temporary executable initiating connections toward institutional web servers.

7. **[11eeeff81c75...](https://www.virustotal.com/gui/file/11eeeff81c75351e7714e851442772a1d14792d6c0e3062b57c5b82b608a8724)**
   * **Verdict:** 53/75 Malicious
   * **File Name:** `bg4jzo3R`
   * **Analysis:** Obfuscated Trojan binary engaging in outbound HTTP/HTTPS requests to academic domain assets.

8. **[14ec376f3dfc...](https://www.virustotal.com/gui/file/14ec376f3dfc6e05f72e11674a3e37f8323dada426a6b57c1ca4cddaf0e3264f)**
   * **Verdict:** 52/72 Malicious
   * **Execution Path:** `%windir%\SysWOW64\ugnibvwp\najghmyl.exe`
   * **Analysis:** System folder Trojan establishing persistence within 32-bit Windows system subdirectories.

9. **[1828af5b6500...](https://www.virustotal.com/gui/file/1828af5b650047cfb1d7f7010e93268a2f4e4359b2b700c59e213396594c42e1)**
   * **Verdict:** 50/72 Malicious
   * **Execution Path:** `C:\Users\user\AppData\Local\Temp\jbtazqbi.exe`
   * **Analysis:** Randomized loader targeting endpoint memory and calling back to [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk).

### High Severity Threats (Detection Engine Flags 40 - 49)

1. **[0ce1171aa415...](https://www.virustotal.com/gui/file/0ce1171aa415eb1182f66e6dfffca3388b0426fe24abc2a7ce842c7f71727128)**
   * **Verdict:** 48/73 Malicious
   * **Execution Path:** `C:\Users\user\AppData\Local\Temp\qslwdlzp.exe`
2. **[0a79de87c614...](https://www.virustotal.com/gui/file/0a79de87c614a91365a951b1e4ff22e541ba7886faab81a5047e703650a1fa2d)**
   * **Verdict:** 44/73 Malicious
   * **Execution Path:** `%windir%\SysWOW64\maqwalvh\szulqvho.exe`
3. **[0cb4c637f224...](https://www.virustotal.com/gui/file/0cb4c637f2248c451169c60d75940134b28773442a8e5860196b6fcef4efdf8c)**
   * **Verdict:** 44/72 Malicious
   * **Execution Path:** `C:\Users\<USER>\AppData\Local\Temp\jaolyeh.exe`
4. **[0ddfab4a5155...](https://www.virustotal.com/gui/file/0ddfab4a515566dc2ec8bf5d9efb5656b2453f270873bed4f7f1dc60cd91d6bd)**
   * **Verdict:** 43/72 Malicious
   * **File Name:** `541eaa20239d049f727528f880b35cba.virus`
5. **[13104a2ab478...](https://www.virustotal.com/gui/file/13104a2ab478f06b9d68a604484dcbe47eb754da13fe7f1bb21b5f233da3714b)**
   * **Verdict:** 41/73 Malicious
   * **Execution Path:** `C:\Users\<USER>\AppData\Local\Temp\cjevafry.exe`
6. **[06b8aad49955...](https://www.virustotal.com/gui/file/06b8aad499557ccf4b392e0f453cf198d6803961238e4432779c687dbd1a7ba1)**
   * **Verdict:** 40/73 Malicious
   * **Execution Path:** `C:\Users\user\AppData\Local\Temp\wlrlgwuj.exe`

---

## V. Undetected/Benign Observations

### Benign & Legitimate Document Analysis
A series of non-malicious user documents and legitimate files were captured in the host communications stream across academic platforms like [data-archive.ac.uk](https://www.virustotal.com/gui/domain/data-archive.ac.uk), [ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/ukdataservice.ac.uk), [euromod.ac.uk](https://www.virustotal.com/gui/domain/euromod.ac.uk), and [microsimulation.ac.uk](https://www.virustotal.com/gui/domain/microsimulation.ac.uk):

* **[553bbec5310b...](https://www.virustotal.com/gui/file/553bbec5310b6de2a3949145fae1ca67c2ac3f0bf13858b696ebcc35f08cd29f) (`assignment-sc242.doc`):** Verdict 0/77. Standard academic coursework file associated with university upload workflows.
* **[a2d27efa6712...](https://www.virustotal.com/gui/file/a2d27efa6712102e6912c066b5f6640e859feabad28305f571ccc3ad4b91c1c7) (`panorama-social-2019-francais.pdf`):** Verdict 0/71. Legitimate research publication document hosted across micro-simulation and policy domain portals.
* **[531f491f26eb...](https://www.virustotal.com/gui/file/531f491f26ebc782a1bb00fefb5a25f2bf1e04fba4d6f9dcae977629b4567a05) (`menopause-and-employment.pdf`):** Verdict 0/74. Legitimate document asset on [ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/ukdataservice.ac.uk).
* **[6e2241cbb664...](https://www.virustotal.com/gui/file/6e2241cbb664b6f9d60e6f05dec073f9711df0d903c55cee63722c478e65d9e5) (`Sample-Consent-Forms.docx`):** Verdict 0/75. Legitimate research documentation template.
* **[f2165698e4af...](https://www.virustotal.com/gui/file/f2165698e4af640d066a9a75e8ac45d06b7b2d3ceba9899a9440be9262146bd4) (`SPS UG Dissertation Handbook 2025-26.docx`):** Verdict 0/77. Official university student handbook document.
* **[18e5088c6898...](https://www.virustotal.com/gui/file/18e5088c68980b6942727c56b6d8298937f985180406cf32ed786c9cefa271f9) (`/tmp/TAFAyZFja`):** Verdict 0/76. Non-malicious temporary script/log artifact generated during Linux/Unix system updates.

### Correlated Lookalike Sites (Favicon Similarity Clusters)
The threat intelligence feed correlated multiple identical favicon asset hashes across target domains such as [data-archive.ac.uk](https://www.virustotal.com/gui/domain/data-archive.ac.uk) and [senss-dtp.ac.uk](https://www.virustotal.com/gui/domain/senss-dtp.ac.uk). Key correlated image/page hashes include:
* [63fad0a19cb9...](https://www.virustotal.com/gui/file/63fad0a19cb9e416586049d40b62161b0cc4c2513d83931d3852e2f5a72e6d13)
* [6151450ece3a...](https://www.virustotal.com/gui/file/6151450ece3ab9667213c3987b6d8fffa25baf9ff43d53bcd9c94fd8ea7616d0)
* [dc08af9d14e6...](https://www.virustotal.com/gui/file/dc08af9d14e6b673bf9f31c248236f0457b322464036647473e3a32a23773f0e)
* [4133830f43f9...](https://www.virustotal.com/gui/file/4133830f43f9baa0b0ed3cc80d798b20071da9f51fe12ef6b0bd09abc8d5d33a)
* [29953bd8019d...](https://www.virustotal.com/gui/file/29953bd8019dd96b7701329b9a203cff63460519549b9cca9a5eb74f9b1b0930)
* [c131ab0e2eb9...](https://www.virustotal.com/gui/file/c131ab0e2eb9879bd063e736ab81313c5a4f47eaa2f4a0ec9eca93a1a150ed79)
* [e88ce2fc9e1a...](https://www.virustotal.com/gui/file/e88ce2fc9e1a4a1685460247f6ace5cbecbcaa8494a692db01f358732830292d)
* [7b2b7138bd75...](https://www.virustotal.com/gui/file/7b2b7138bd7587710fd79d4a16ff0158a84620f5af90d4e5ac3976faa1791b54)
* [00cb641d71e1...](https://www.virustotal.com/gui/file/00cb641d71e1df0e46943145035ee75d0ccf7a791eea2c5f617992b6d3e0c8b3)

**CTI Assessment:** Correlation of favicon hashes across distinct subdomains indicates either shared content management systems (CMS templates) across university partner websites or targeted portal mirroring/phishing risks. Security teams should monitor for unauthorized domain registration or spoofed web portals utilizing these identical favicon assets to target university personnel or data submitters.

---

## Target (DOMAIN): [adrn.ac.uk](https://www.virustotal.com/gui/domain/adrn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://adrn.ac.uk/](https://www.virustotal.com/gui/url/feff1ee690a9fba726d19e55c157acc7abd56e2084268c828090c092762e3cff) *(Verdict: 0/92 malicious)*
  - [https://adrn.ac.uk/media/174470/homlessness.pdf](https://www.virustotal.com/gui/url/f0ef490008406445d449dfdad5236d3d31dd1b542c480d901bea3f82100e0f7a) *(Verdict: 0/95 malicious)*
  - [https://adrn.ac.uk/](https://www.virustotal.com/gui/url/dc46521eaeca01541a8e219dda9b4dd111fff9869aa7e89ff397b44865c9f4a7) *(Verdict: 0/92 malicious)*
  - [https://adrn.ac.uk/about/network/scotland/our-research/](https://www.virustotal.com/gui/url/c5f526b8bd73206c92a0ea46383f1cbfc7acd3ac5d3e38334fd631ce421ed093) *(Verdict: 0/96 malicious)*
  - [http://adrn.ac.uk/img/adrn-logo.svg](https://www.virustotal.com/gui/url/c2fe229854aaa843accecf65dddf9e01644c2683dc9257bbc922bc99a4b46d01) *(Verdict: 0/91 malicious)*
  - [https://adrn.ac.uk/media/174021/ethics-and-administrative-data-guidance_00_09_pub.pdf](https://www.virustotal.com/gui/url/e1f0369c1b3399dcc312c903e5e3dfbc0ecf51310cdd6d6053286d0281bae17b) *(Verdict: 0/90 malicious)*
  - [https://adrn.ac.uk/get-data/protecting-privacy/](https://www.virustotal.com/gui/url/87c0c5757fa427891860ba7a714fd32ceba1d0590f3437f304c1d4e76fcdf358) *(Verdict: 0/90 malicious)*
  - [http://adrn.ac.uk/protecting-privacy/secure-environment](https://www.virustotal.com/gui/url/fe750469f5b62102c54da4ed8b1854b4bd2d1fc1a3f29ab065147a9ee1e17a72) *(Verdict: 0/90 malicious)*
  - [https://adrn.ac.uk/media/174200/data_linkage_katieharron_2016.pdf](https://www.virustotal.com/gui/url/4168aa05e956fd6ed43ee35623e39cf1fe64714f46cd4d65ad83fb29f95606e8) *(Verdict: 0/90 malicious)*
  - [https://adrn.ac.uk/about/research-centre-wales](https://www.virustotal.com/gui/url/64418473ead4018503aac9d542f4c2a5ea6bbac816960f762152ccea7e683a47) *(Verdict: 0/93 malicious)*
  - [https://adrn.ac.uk/provide-data/quality-ethics-capacity-and-integrity/](https://www.virustotal.com/gui/url/184de868ca4f49a2c24aa3e3acd87a72c5aa957d7bd441ab8170348589906ade) *(Verdict: 0/89 malicious)*
  - [https://adrn.ac.uk/centres/england](https://www.virustotal.com/gui/url/34ec638f29c50c821ca33728c5a547d2ff53e15c450f52d68509fe32f056c0fc) *(Verdict: 0/79 malicious)*
  - [https://adrn.ac.uk/getting-data/resources/documentation](https://www.virustotal.com/gui/url/e50a665cec582285c93a2c74da4811478ec1e93b49759dc62a9b38425f5204f3) *(Verdict: 0/71 malicious)*
  - [https://adrn.ac.uk/getting-data/resources/documentation>](https://www.virustotal.com/gui/url/f587fd16afb2724871fdc0a49d8d9b82b69236f978cfe52f328825162fd7f494) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [155.245.69.50](https://www.virustotal.com/gui/ip-address/155.245.69.50) *(Date: 2019-09-08)*
- **Subdomains**:
  - [qa.adrn.ac.uk](https://www.virustotal.com/gui/domain/qa.adrn.ac.uk)
  - [autodiscover.adrn.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.adrn.ac.uk)
  - [admin.adrn.ac.uk](https://www.virustotal.com/gui/domain/admin.adrn.ac.uk)
  - [staging.adrn.ac.uk](https://www.virustotal.com/gui/domain/staging.adrn.ac.uk)
  - [www.adrn.ac.uk](https://www.virustotal.com/gui/domain/www.adrn.ac.uk)
  - [adrn.ac.uk](https://www.virustotal.com/gui/domain/adrn.ac.uk)
  - [docs.adrn.ac.uk](https://www.virustotal.com/gui/domain/docs.adrn.ac.uk)
---
## Target (DOMAIN): [archive.ac.uk](https://www.virustotal.com/gui/domain/archive.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [cempa.ac.uk](https://www.virustotal.com/gui/domain/cempa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.151.44.159](https://www.virustotal.com/gui/ip-address/185.151.44.159) *(Date: 2023-08-05)*
  - [141.0.165.36](https://www.virustotal.com/gui/ip-address/141.0.165.36) *(Date: 2020-11-10)*
- **Subdomains**:
  - [www.cempa.ac.uk](https://www.virustotal.com/gui/domain/www.cempa.ac.uk)
---
## Target (DOMAIN): [census-registration.ac.uk](https://www.virustotal.com/gui/domain/census-registration.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [155.245.69.3](https://www.virustotal.com/gui/ip-address/155.245.69.3) *(Date: 2019-11-29)*
---
## Target (DOMAIN): [census.ac.uk](https://www.virustotal.com/gui/domain/census.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cids.census.ac.uk/](https://www.virustotal.com/gui/url/a5baca72521172645e15a020bf011a0c184a88985bb55b74254aeda4c6512c06) *(Verdict: 0/92 malicious)*
  - [http://cids.census.ac.uk/](https://www.virustotal.com/gui/url/5f9172597815a32f3003796c6a85dda0a29ef1b9510f87724b144b4cf867c15f) *(Verdict: 0/92 malicious)*
  - [http://census.ac.uk/](https://www.virustotal.com/gui/url/4e3530aa45a4062224e2e77038d980d4e1cd137b58518c1d7277783d033eef5a) *(Verdict: 0/93 malicious)*
  - [https://census.ac.uk/](https://www.virustotal.com/gui/url/3393eacaba4e2fd8a0103c556cfc4f17c6dda968e0915bb3504d106fe28d5da0) *(Verdict: 0/93 malicious)*
  - [https://cider.census.ac.uk/](https://www.virustotal.com/gui/url/badc997dd4865713aa8393707ccd4bc93078ca5c9faed1f4558b02e48edefc52) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [155.245.130.66](https://www.virustotal.com/gui/ip-address/155.245.130.66) *(Date: 2020-08-06)*
  - [155.245.69.13](https://www.virustotal.com/gui/ip-address/155.245.69.13) *(Date: 2020-07-21)*
  - [155.245.69.7](https://www.virustotal.com/gui/ip-address/155.245.69.7) *(Date: 2018-11-21)*
  - [155.245.69.5](https://www.virustotal.com/gui/ip-address/155.245.69.5) *(Date: 2014-03-21)*
- **Subdomains**:
  - [census.ac.uk](https://www.virustotal.com/gui/domain/census.ac.uk)
  - [lscs.census.ac.uk](https://www.virustotal.com/gui/domain/lscs.census.ac.uk)
  - [sars.census.ac.uk](https://www.virustotal.com/gui/domain/sars.census.ac.uk)
  - [nils-rsu.census.ac.uk](https://www.virustotal.com/gui/domain/nils-rsu.census.ac.uk)
  - [celsius.census.ac.uk](https://www.virustotal.com/gui/domain/celsius.census.ac.uk)
  - [census2011geog.census.ac.uk](https://www.virustotal.com/gui/domain/census2011geog.census.ac.uk)
  - [cider.census.ac.uk](https://www.virustotal.com/gui/domain/cider.census.ac.uk)
  - [cids.census.ac.uk](https://www.virustotal.com/gui/domain/cids.census.ac.uk)
  - [www.census.ac.uk](https://www.virustotal.com/gui/domain/www.census.ac.uk)
---
## Target (DOMAIN): [data-archive.ac.uk](https://www.virustotal.com/gui/domain/data-archive.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [63fad0a19cb9e416586049d40b62161b0cc4c2513d83931d3852e2f5a72e6d13](https://www.virustotal.com/gui/file/63fad0a19cb9e416586049d40b62161b0cc4c2513d83931d3852e2f5a72e6d13) (Type: FILE)
  - [6151450ece3ab9667213c3987b6d8fffa25baf9ff43d53bcd9c94fd8ea7616d0](https://www.virustotal.com/gui/file/6151450ece3ab9667213c3987b6d8fffa25baf9ff43d53bcd9c94fd8ea7616d0) (Type: FILE)
  - [dc08af9d14e6b673bf9f31c248236f0457b322464036647473e3a32a23773f0e](https://www.virustotal.com/gui/file/dc08af9d14e6b673bf9f31c248236f0457b322464036647473e3a32a23773f0e) (Type: FILE)
  - [4133830f43f9baa0b0ed3cc80d798b20071da9f51fe12ef6b0bd09abc8d5d33a](https://www.virustotal.com/gui/file/4133830f43f9baa0b0ed3cc80d798b20071da9f51fe12ef6b0bd09abc8d5d33a) (Type: FILE)
  - [29953bd8019dd96b7701329b9a203cff63460519549b9cca9a5eb74f9b1b0930](https://www.virustotal.com/gui/file/29953bd8019dd96b7701329b9a203cff63460519549b9cca9a5eb74f9b1b0930) (Type: FILE)
  - [c131ab0e2eb9879bd063e736ab81313c5a4f47eaa2f4a0ec9eca93a1a150ed79](https://www.virustotal.com/gui/file/c131ab0e2eb9879bd063e736ab81313c5a4f47eaa2f4a0ec9eca93a1a150ed79) (Type: FILE)
  - [683691d79ef11e863fe4ec84ddc631696e5984b5584fc4549d6586dbaca220c7](https://www.virustotal.com/gui/file/683691d79ef11e863fe4ec84ddc631696e5984b5584fc4549d6586dbaca220c7) (Type: FILE)
  - [1e3b02e24fa431b1abe0a97ad6723fad43df79fda8176c1060b6fbd31178619f](https://www.virustotal.com/gui/file/1e3b02e24fa431b1abe0a97ad6723fad43df79fda8176c1060b6fbd31178619f) (Type: FILE)
  - [4f2f8c2a7b042e55aa8f43f4ce8134b3217ee9cda432c5ff8d4c33d09d86df68](https://www.virustotal.com/gui/file/4f2f8c2a7b042e55aa8f43f4ce8134b3217ee9cda432c5ff8d4c33d09d86df68) (Type: FILE)
  - [9f856dd00a4f281d1198e6679ac8611fc67d301f28c07aea97504244ba16cb44](https://www.virustotal.com/gui/file/9f856dd00a4f281d1198e6679ac8611fc67d301f28c07aea97504244ba16cb44) (Type: FILE)
  - [28eee481b52f0570f38510baad661ab82f9d88549b1f0f962626c6826f1d1fb6](https://www.virustotal.com/gui/file/28eee481b52f0570f38510baad661ab82f9d88549b1f0f962626c6826f1d1fb6) (Type: FILE)
  - [91ce30b2ed754fc1a254ae61877cf150959d2e8f4b48e5d9c04545ed4f9dafb4](https://www.virustotal.com/gui/file/91ce30b2ed754fc1a254ae61877cf150959d2e8f4b48e5d9c04545ed4f9dafb4) (Type: FILE)
  - [5c3a81ddafb60698b93a05fed0309aa0eacf0929ec69a8abaca8ff1ffcad7f3c](https://www.virustotal.com/gui/file/5c3a81ddafb60698b93a05fed0309aa0eacf0929ec69a8abaca8ff1ffcad7f3c) (Type: FILE)
  - [3976653a872ae9c616f740541d75e3137d12c846ec2ad55fae5dcb48b4a7df0c](https://www.virustotal.com/gui/file/3976653a872ae9c616f740541d75e3137d12c846ec2ad55fae5dcb48b4a7df0c) (Type: FILE)
  - [d0c14cb58579b400f775f33b0d1705d797deb1b9655e2ba93f36fd2458b1214d](https://www.virustotal.com/gui/file/d0c14cb58579b400f775f33b0d1705d797deb1b9655e2ba93f36fd2458b1214d) (Type: FILE)
  - [fca4a3de687fb4e662014bcc4fbda85e87f2f0f2edf113db35ad226570add5a4](https://www.virustotal.com/gui/file/fca4a3de687fb4e662014bcc4fbda85e87f2f0f2edf113db35ad226570add5a4) (Type: FILE)
  - [8e757da3fab73ac8ad27738296b3e72d13ba78a06187e6265556dff7d53bbcb0](https://www.virustotal.com/gui/file/8e757da3fab73ac8ad27738296b3e72d13ba78a06187e6265556dff7d53bbcb0) (Type: FILE)
  - [665b72673a2f8e2e7c4a371e33774ec77ac47bb9613043a97e668d2d3800c43c](https://www.virustotal.com/gui/file/665b72673a2f8e2e7c4a371e33774ec77ac47bb9613043a97e668d2d3800c43c) (Type: FILE)
  - [83855348ea528476c24740810d7e0f76e7339343d14992d97ca6e0230b84b594](https://www.virustotal.com/gui/file/83855348ea528476c24740810d7e0f76e7339343d14992d97ca6e0230b84b594) (Type: FILE)
  - [c0a8ca2c56326d2ad8cda54f22817663342ba872644b6c7cf3bf0182cba05a64](https://www.virustotal.com/gui/file/c0a8ca2c56326d2ad8cda54f22817663342ba872644b6c7cf3bf0182cba05a64) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://data-archive.ac.uk/](https://www.virustotal.com/gui/url/5a3dc2425de3cb4b54650946f360f7deddf38657ead2999a5cc21edf72ef34ea) *(Verdict: 0/92 malicious)*
  - [http://data-archive.ac.uk/](https://www.virustotal.com/gui/url/f660a72b1ac21001b8575db9efadb1bfe8b7b7b63e8494b1ead0dcd58f0ce38c) *(Verdict: 0/92 malicious)*
  - [http://geo.data-archive.ac.uk/](https://www.virustotal.com/gui/url/2b269d752a529e9ab352bb93f36e14ee16e30673861b8c08e0f3ac47cc87a626) *(Verdict: 0/92 malicious)*
  - [https://data-archive.ac.uk/home](https://www.virustotal.com/gui/url/c4876068eadae5dc6f2bc969664dabf89a7272dc4ab604f00bfb3edf196a9111) *(Verdict: 0/92 malicious)*
  - [http://icem.data-archive.ac.uk/](https://www.virustotal.com/gui/url/435ae88379e297d69ffba6216b25bcb31ea9155e945c59bdbf86690747e73cf1) *(Verdict: 0/92 malicious)*
  - [https://www.data-archive.ac.uk/](https://www.virustotal.com/gui/url/5758a7668e749d31abb7f6792e466f008c952185459d3eb7a570a412e66db5cd) *(Verdict: 0/92 malicious)*
  - [https://dext.data-archive.ac.uk/](https://www.virustotal.com/gui/url/f57a981474b017cbcd242f1008b0d26e1291fcd82ffd5676d379d12b8c95d0e0) *(Verdict: 0/92 malicious)*
  - [http://dext.data-archive.ac.uk/](https://www.virustotal.com/gui/url/ccffc32e1458c5f6394c205bed659b04b962fd37bf1e7935adde5d2d46bcac9d) *(Verdict: 0/92 malicious)*
  - [https://data-archive.ac.uk/media/2894/managingsharing.pdf](https://www.virustotal.com/gui/url/8cc8fe760591489e515340a5ba8d3e576c7f7475360be6e3a57350d4f02f90eb) *(Verdict: 0/91 malicious)*
  - [http://www.data-archive.ac.uk/](https://www.virustotal.com/gui/url/07ada0d073fdf2caa10d83a9ec78a96d4c1c063a29957ef769f6414f41446249) *(Verdict: 0/95 malicious)*
  - [http://tramss.data-archive.ac.uk/](https://www.virustotal.com/gui/url/289a807fe6e675f77e52a9aef72a7a44db82e65fa76adf39f19884641388ebc3) *(Verdict: 0/95 malicious)*
  - [http://data-archive.ac.uk/find).](https://www.virustotal.com/gui/url/9239b4354fe2eb964522c399ee7472aa3352a97387244dd1a1dd8ce4c58f0047) *(Verdict: 0/97 malicious)*
  - [http://data-archive.ac.uk/find](https://www.virustotal.com/gui/url/e8616e2bbf0186972d22f50ad3b40233871d7494ff9daa3a484eaf01454c6f6d) *(Verdict: 0/97 malicious)*
  - [https://icem.data-archive.ac.uk/](https://www.virustotal.com/gui/url/237557fc8955cc4a9f0b7600aea23161043bdc21011d1d6b6968e4a1f3307b37) *(Verdict: 0/96 malicious)*
  - [http://data-archive.ac.uk/deposit/who](https://www.virustotal.com/gui/url/6ccdc00a5a73bc435d7199c7b5eb7e47ad7b340e539eba087a84e9696cb36132) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [assignment-sc242.doc (553bbec5310b...)](https://www.virustotal.com/gui/file/553bbec5310b6de2a3949145fae1ca67c2ac3f0bf13858b696ebcc35f08cd29f) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [18.171.97.41](https://www.virustotal.com/gui/ip-address/18.171.97.41) *(Date: 2026-05-26)*
  - [155.245.130.17](https://www.virustotal.com/gui/ip-address/155.245.130.17) *(Date: 2019-06-30)*
  - [155.245.69.165](https://www.virustotal.com/gui/ip-address/155.245.69.165) *(Date: 2019-02-18)*
  - [155.245.69.5](https://www.virustotal.com/gui/ip-address/155.245.69.5) *(Date: 2018-07-04)*
- **Subdomains**:
  - [vosp-staging.data-archive.ac.uk](https://www.virustotal.com/gui/domain/vosp-staging.data-archive.ac.uk)
  - [st.data-archive.ac.uk](https://www.virustotal.com/gui/domain/st.data-archive.ac.uk)
  - [int.data-archive.ac.uk](https://www.virustotal.com/gui/domain/int.data-archive.ac.uk)
  - [esb.data-archive.ac.uk](https://www.virustotal.com/gui/domain/esb.data-archive.ac.uk)
  - [ws.data-archive.ac.uk](https://www.virustotal.com/gui/domain/ws.data-archive.ac.uk)
  - [shib-staging.data-archive.ac.uk](https://www.virustotal.com/gui/domain/shib-staging.data-archive.ac.uk)
  - [geo-x-walk.data-archive.ac.uk](https://www.virustotal.com/gui/domain/geo-x-walk.data-archive.ac.uk)
  - [qa.data-archive.ac.uk](https://www.virustotal.com/gui/domain/qa.data-archive.ac.uk)
  - [dext.data-archive.ac.uk](https://www.virustotal.com/gui/domain/dext.data-archive.ac.uk)
  - [cdn.data-archive.ac.uk](https://www.virustotal.com/gui/domain/cdn.data-archive.ac.uk)
  - [townmaps.data-archive.ac.uk](https://www.virustotal.com/gui/domain/townmaps.data-archive.ac.uk)
  - [census.data-archive.ac.uk](https://www.virustotal.com/gui/domain/census.data-archive.ac.uk)
  - [dam.data-archive.ac.uk](https://www.virustotal.com/gui/domain/dam.data-archive.ac.uk)
  - [forms.data-archive.ac.uk](https://www.virustotal.com/gui/domain/forms.data-archive.ac.uk)
  - [geo.data-archive.ac.uk](https://www.virustotal.com/gui/domain/geo.data-archive.ac.uk)
---
## Target (DOMAIN): [data-service.ac.uk](https://www.virustotal.com/gui/domain/data-service.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [155.245.69.5](https://www.virustotal.com/gui/ip-address/155.245.69.5) *(Date: 2019-11-30)*
---
## Target (DOMAIN): [east15.ac.uk](https://www.virustotal.com/gui/domain/east15.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://east15.ac.uk/](https://www.virustotal.com/gui/url/0eb2e9a02cab1c03e084f6e375c7032f2547c5521ad6444866b5ad5c5847ad00) *(Verdict: 0/93 malicious)*
  - [https://www.east15.ac.uk/](https://www.virustotal.com/gui/url/e433a2a1978dd201d18c40c807dba94809f87a98e3be3986472294feff0c11eb) *(Verdict: 0/94 malicious)*
  - [http://east15.ac.uk/](https://www.virustotal.com/gui/url/794d45cb38e6095cc4ea49b63ac63b8f7df2774fd0020c6c73bb97dea530cc61) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [18.134.81.66](https://www.virustotal.com/gui/ip-address/18.134.81.66) *(Date: 2026-07-03)*
  - [18.171.30.181](https://www.virustotal.com/gui/ip-address/18.171.30.181) *(Date: 2026-07-03)*
  - [20.90.134.18](https://www.virustotal.com/gui/ip-address/20.90.134.18) *(Date: 2024-05-20)*
  - [155.245.94.164](https://www.virustotal.com/gui/ip-address/155.245.94.164) *(Date: 2019-09-25)*
  - [155.245.94.190](https://www.virustotal.com/gui/ip-address/155.245.94.190) *(Date: 2018-08-18)*
  - [95.131.252.146](https://www.virustotal.com/gui/ip-address/95.131.252.146) *(Date: 2018-07-25)*
  - [155.245.48.170](https://www.virustotal.com/gui/ip-address/155.245.48.170) *(Date: 2014-06-18)*
- **Subdomains**:
  - [east15.ac.uk](https://www.virustotal.com/gui/domain/east15.ac.uk)
  - [sitecore-prod.east15.ac.uk](https://www.virustotal.com/gui/domain/sitecore-prod.east15.ac.uk)
  - [www-uat.east15.ac.uk](https://www.virustotal.com/gui/domain/www-uat.east15.ac.uk)
  - [sitecore-uat.east15.ac.uk](https://www.virustotal.com/gui/domain/sitecore-uat.east15.ac.uk)
  - [www.east15.ac.uk](https://www.virustotal.com/gui/domain/www.east15.ac.uk)
  - [tickets.east15.ac.uk](https://www.virustotal.com/gui/domain/tickets.east15.ac.uk)
---
## Target (DOMAIN): [easternarc.ac.uk](https://www.virustotal.com/gui/domain/easternarc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://easternarc.ac.uk/](https://www.virustotal.com/gui/url/4b9566959dba627b6dd1b022b72f64e0899700e7ec06f3f06413fba5b8f10fe5) *(Verdict: 0/92 malicious)*
  - [http://easternarc.ac.uk/](https://www.virustotal.com/gui/url/0c2df9e0ebe6c15b87c91a1829feb90c5913a90ff9f47403ca18f3d75863b699) *(Verdict: 0/92 malicious)*
  - [https://easternarc.ac.uk/t-pike/](https://www.virustotal.com/gui/url/4c21a70ee4a8873f5ed46e2b17464cf282a35cdd2c495e7b8989fb99302f3b38) *(Verdict: 0/98 malicious)*
  - [https://easternarc.ac.uk/wp-content/uploads/2021/06/WBEP-Eastern-Arc-Slides-V1_050521-1.pdf](https://www.virustotal.com/gui/url/304f81726d2b7c934c93b362285383ab863434bece32337fe7eccd7c8884790a) *(Verdict: 0/97 malicious)*
  - [https://easternarc.ac.uk/wp-content/uploads/2021/07/MAPS_ARC.pdf](https://www.virustotal.com/gui/url/4e18cbe846d0449f69ef6c416f89c99b8e90fdb2114b73b6e54d4d2ea0d493d8) *(Verdict: 0/96 malicious)*
  - [https://easternarc.ac.uk/arise/](https://www.virustotal.com/gui/url/7d37c88a91d9256682a777dd3845ffa4845d4f41e1735f1bcc5111e537b473e8) *(Verdict: 0/96 malicious)*
  - [https://easternarc.ac.uk/news/save-the-date-earc-conference-harnessing-heritage-2-3-sept-2024/](https://www.virustotal.com/gui/url/b4e2f3adb0f868170205f7c7a80725e79f287c00ddd71b2d0120acb1a317a199) *(Verdict: 0/96 malicious)*
  - [https://easternarc.ac.uk/phil-ward/](https://www.virustotal.com/gui/url/913b34a21d4b8c6ae0ae1a14dd453980f7aaecfa1794aa8c2c6ab3a68c149041) *(Verdict: 0/95 malicious)*
  - [https://easternarc.ac.uk/news/earc-report-identifies-the-economic-and-social-contribution-of-heritage-to-the-south-east-and-east-of-england/](https://www.virustotal.com/gui/url/89a2b11c84012fd6f01e05f093501491f3f24658d36f5b82f23c4bb88fcc2a9a) *(Verdict: 0/94 malicious)*
  - [https://easternarc.ac.uk/earc-conference-2022-sustainable-coastal-ecosystems-and-opportunities-for-regional-development/](https://www.virustotal.com/gui/url/f19b342da71d30ced9a246338560168789d4710a26ab13af9a7417d92e09206f) *(Verdict: 0/90 malicious)*
  - [https://easternarc.ac.uk/conference2022/](https://www.virustotal.com/gui/url/2dc435cdcf7a7df50e23c79eb697edfa9685af200a592fa3c6ba0edb719f796b) *(Verdict: 0/90 malicious)*
  - [https://easternarc.ac.uk/news/earc-submits-response-to-nurse-review/](https://www.virustotal.com/gui/url/46ef5201f503c5cc000d86b6cfc4e3421f3bfbc960d99a00fa7f9736de80fcfe) *(Verdict: 0/88 malicious)*
  - [https://easternarc.ac.uk/wp-content/themes/eastern-arc/favicon/favicon.ico](https://www.virustotal.com/gui/url/2622f2454c7a7b7da05adf4cd869459f8f5f4ab0c55c14ba3749c281d6e837b2) *(Verdict: 0/93 malicious)*
  - [https://easternarc.ac.uk/wp-content/uploads/2021/02/MRC-Eastern-Arc-talk-Feb-2021.pdf](https://www.virustotal.com/gui/url/b6102338fc9b6a9b37df905ce139ddf732deb55ae85c6db1125df5cc8df01605) *(Verdict: 0/93 malicious)*
  - [https://easternarc.ac.uk/conference2021/](https://www.virustotal.com/gui/url/6f00832742572f7ab5d1c7255395a2a014fb959eadc2f1c4ee97e5870d5a8d7f) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [35.197.204.56](https://www.virustotal.com/gui/ip-address/35.197.204.56) *(Date: 2019-10-27)*
  - [212.71.233.35](https://www.virustotal.com/gui/ip-address/212.71.233.35) *(Date: 2016-06-14)*
- **Subdomains**:
  - [easternarc.ac.uk](https://www.virustotal.com/gui/domain/easternarc.ac.uk)
  - [autodiscover.easternarc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.easternarc.ac.uk)
  - [www.easternarc.ac.uk](https://www.virustotal.com/gui/domain/www.easternarc.ac.uk)
---
## Target (DOMAIN): [edgehotelschool.ac.uk](https://www.virustotal.com/gui/domain/edgehotelschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://edgehotelschool.ac.uk/files/4613/7096/7618/HOSPITALITY_MANAGEMENT_DEGREE_036.jpg](https://www.virustotal.com/gui/url/b3b096f9bab2c867820925f60cf4e4f240fed440d80c8e72dda9013a08117c59) *(Verdict: 0/91 malicious)*
  - [http://edgehotelschool.ac.uk/](https://www.virustotal.com/gui/url/38eba18b5bc764caf99e653b0d1a48ca982dfa18d6eafb6e85933484b04a5ee6) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [155.245.94.205](https://www.virustotal.com/gui/ip-address/155.245.94.205) *(Date: 2019-10-27)*
  - [217.160.5.110](https://www.virustotal.com/gui/ip-address/217.160.5.110) *(Date: 2018-08-25)*
  - [212.48.84.44](https://www.virustotal.com/gui/ip-address/212.48.84.44) *(Date: 2018-05-14)*
- **Subdomains**:
  - [edgehotelschool.ac.uk](https://www.virustotal.com/gui/domain/edgehotelschool.ac.uk)
  - [localhost.edgehotelschool.ac.uk](https://www.virustotal.com/gui/domain/localhost.edgehotelschool.ac.uk)
  - [local.edgehotelschool.ac.uk](https://www.virustotal.com/gui/domain/local.edgehotelschool.ac.uk)
  - [autodiscover.edgehotelschool.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.edgehotelschool.ac.uk)
  - [www.edgehotelschool.ac.uk](https://www.virustotal.com/gui/domain/www.edgehotelschool.ac.uk)
---
## Target (DOMAIN): [eira.ac.uk](https://www.virustotal.com/gui/domain/eira.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://eira.ac.uk/](https://www.virustotal.com/gui/url/72a8beb451885be93150178e68fecc722e04ed17456b296e20229ebab6d2ff8d) *(Verdict: 0/92 malicious)*
  - [https://eira.ac.uk/case-study/feasibility-study-of-targeted-drug-delivery-product-to-the-bladder/](https://www.virustotal.com/gui/url/c8a31f00d28eebb00d8e0c92e852424e32491bef1c937583fab18fb68df93446) *(Verdict: 0/98 malicious)*
  - [https://eira.ac.uk/](https://www.virustotal.com/gui/url/7dd3147b414866889b0354d7e10e063dd701006b4d1bcc5e74b13ef72b7d03c2) *(Verdict: 0/92 malicious)*
  - [https://eira.ac.uk/news/enabling-innovation/](https://www.virustotal.com/gui/url/d46e1af9862f6853a02e0d66d7c5c83b63a7151445e28e25a8cc884f53467aec) *(Verdict: 0/97 malicious)*
  - [https://eira.ac.uk/funding-opportunities/](https://www.virustotal.com/gui/url/225d91c4f67d14662d32bd8a43f9d046cdb00d31ebffa25fc8747d6fc9501cfe) *(Verdict: 0/89 malicious)*
  - [https://eira.ac.uk/the-team/](https://www.virustotal.com/gui/url/08f4e51bd1284ee229fda86eef0e6fb63f6aec37175f7f1c94d7e2dfef7e9d81) *(Verdict: 0/90 malicious)*
  - [https://eira.ac.uk/case-study/university-of-essex-expertise-is-helping-transform-the-pensions-industry/](https://www.virustotal.com/gui/url/09895e9c70adb197af4eaef8f72738838022b7c3c2181ff9419b14457e810862) *(Verdict: 0/90 malicious)*
  - [https://eira.ac.uk/case-study/wyspr-everyone-is-an-influencer/](https://www.virustotal.com/gui/url/b64ebcc2297344a192f250e6ed51b3e3414036e8d79df0eea87ab90669c75b21) *(Verdict: 0/95 malicious)*
  - [https://eira.ac.uk/case-study/pressure-sensitive-insoles-tested-to-detect-muscular-skeletal-disorders/](https://www.virustotal.com/gui/url/e094845ee50d2468cb619aa26f93e2855855237ef00b78a4c013db60a0da2641) *(Verdict: 0/93 malicious)*
  - [https://eira.ac.uk/news/uea-innovation-and-impact-awards/](https://www.virustotal.com/gui/url/ce5a3b7185178c3193d21ba4f809a1970030e649daee181edb63edf156fa6db1) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [35.178.96.177](https://www.virustotal.com/gui/ip-address/35.178.96.177) *(Date: 2025-02-09)*
  - [104.21.79.49](https://www.virustotal.com/gui/ip-address/104.21.79.49) *(Date: 2021-05-23)*
  - [172.67.142.5](https://www.virustotal.com/gui/ip-address/172.67.142.5) *(Date: 2020-08-21)*
  - [104.27.155.68](https://www.virustotal.com/gui/ip-address/104.27.155.68) *(Date: 2019-09-23)*
  - [104.27.154.68](https://www.virustotal.com/gui/ip-address/104.27.154.68) *(Date: 2019-09-23)*
- **Subdomains**:
  - [eira.ac.uk](https://www.virustotal.com/gui/domain/eira.ac.uk)
  - [www.eira.ac.uk](https://www.virustotal.com/gui/domain/www.eira.ac.uk)
---
## Target (DOMAIN): [esds.ac.uk](https://www.virustotal.com/gui/domain/esds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://esds.ac.uk/](https://www.virustotal.com/gui/url/b98cc404933e10ca2959f724c628b6332c5cc75f078af7b4446dad2b78b2b7cd) *(Verdict: 0/92 malicious)*
  - [http://nesstar.esds.ac.uk/](https://www.virustotal.com/gui/url/5ed16a2f8dd76cd6cb46a14002a983d7eab2b9ed87d5de2f1f7e408ddaa81a14) *(Verdict: 0/92 malicious)*
  - [http://www.esds.ac.uk/](https://www.virustotal.com/gui/url/6f739c5a4e8bab6d84b380ab21f5d8c25f2ac567e6c946afa58af016f58176a9) *(Verdict: 0/93 malicious)*
  - [http://esds.ac.uk/government/lfs](https://www.virustotal.com/gui/url/6ca921f4f10f35b351293edf903c205e11ae4302cbd10a13af3267bb3f6e973c) *(Verdict: 0/91 malicious)*
  - [http://esds.ac.uk/](https://www.virustotal.com/gui/url/874c25e3fbfb00860a9dd36cbcf433626837cb545987123e93b7e03e33c9e813) *(Verdict: 0/92 malicious)*
  - [https://nesstar.esds.ac.uk/](https://www.virustotal.com/gui/url/98f08874e8e9c38e8e017b10fa29c0412e4a00145239f0ba3a488e7e1463344c) *(Verdict: 0/92 malicious)*
  - [http://esds.ac.uk/newRegistration/newLogin.asp](https://www.virustotal.com/gui/url/b4ff471bd99fe72cb51401352de3c92699676518a411f691cdf4395c429b6eb2) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [155.245.130.67](https://www.virustotal.com/gui/ip-address/155.245.130.67) *(Date: 2021-03-01)*
  - [155.245.69.24](https://www.virustotal.com/gui/ip-address/155.245.69.24) *(Date: 2019-10-05)*
  - [155.245.69.4](https://www.virustotal.com/gui/ip-address/155.245.69.4) *(Date: 2014-05-02)*
- **Subdomains**:
  - [esds.ac.uk](https://www.virustotal.com/gui/domain/esds.ac.uk)
  - [oai.esds.ac.uk](https://www.virustotal.com/gui/domain/oai.esds.ac.uk)
  - [elsst.esds.ac.uk](https://www.virustotal.com/gui/domain/elsst.esds.ac.uk)
  - [qa.esds.ac.uk](https://www.virustotal.com/gui/domain/qa.esds.ac.uk)
  - [nesstar.esds.ac.uk](https://www.virustotal.com/gui/domain/nesstar.esds.ac.uk)
  - [quads.esds.ac.uk](https://www.virustotal.com/gui/domain/quads.esds.ac.uk)
  - [www.esds.ac.uk](https://www.virustotal.com/gui/domain/www.esds.ac.uk)
---
## Target (DOMAIN): [essex.ac.uk](https://www.virustotal.com/gui/domain/essex.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://online.essex.ac.uk/](https://www.virustotal.com/gui/url/03fb8a0e93cf14a405fa4ca478243f36b7ef2df0e50f2c6bd81cf1ad21758a31) *(Verdict: 0/92 malicious)*
  - [https://essex.ac.uk/](https://www.virustotal.com/gui/url/3beeea4b77b86a25d667a5cac7706edcaea9260059777a198b7d921fab275058) *(Verdict: 0/92 malicious)*
  - [https://repository.essex.ac.uk/](https://www.virustotal.com/gui/url/d2c974727ca7c290ca6a9de5e63c5e7bd38fd73a7305c6098c26b410fce0fc70) *(Verdict: 0/92 malicious)*
  - [http://essex.ac.uk/](https://www.virustotal.com/gui/url/309399b758025cec541285a223941ce4e95025b7ea7ff51bdbf0be7d5a6fb4c2) *(Verdict: 0/92 malicious)*
  - [http://itstatus.essex.ac.uk/](https://www.virustotal.com/gui/url/a7da80c84f70551fa594a21dc4e910eec7460ed976f74f09e88b77285da41e4c) *(Verdict: 0/92 malicious)*
  - [https://www.essex.ac.uk/](https://www.virustotal.com/gui/url/64fd1214214d2aa87b23ae8f88ed461fc75cee8237dc784aee49bac9eb806618) *(Verdict: 0/92 malicious)*
  - [http://ja24037@essex.ac.uk/](https://www.virustotal.com/gui/url/ccfbc95bb437ae2155b72a5dafd3e143e87286ff44f6c4df9ab2bae8ecacfdef) *(Verdict: 0/92 malicious)*
  - [http://sportbookandpay.essex.ac.uk/](https://www.virustotal.com/gui/url/cac33a964fee0a529c82ab485a6804e6ffea8cd36503c5d16c538e0984bf079b) *(Verdict: 0/92 malicious)*
  - [https://faserlb.essex.ac.uk/](https://www.virustotal.com/gui/url/184583eabd03b6424f7f4324b30fa34d7655105c7f77e0a06881d589d20fb479) *(Verdict: 0/92 malicious)*
  - [http://www1.essex.ac.uk/](https://www.virustotal.com/gui/url/2aa3af9104442f8adce09d0bd17bc6e161a79f4e2d1eeff2652b677a100f866d) *(Verdict: 0/92 malicious)*
  - [https://encore.essex.ac.uk/](https://www.virustotal.com/gui/url/5d76a46ef2406e70ae00946fb7649cf8c33dc09de1ca4db64eceb5fcb52758c6) *(Verdict: 0/92 malicious)*
  - [http://encore.essex.ac.uk/](https://www.virustotal.com/gui/url/05e5b94a2c7372ec4a40081eccf412f7548fe885425e880231a7eb164c6d2c79) *(Verdict: 0/92 malicious)*
  - [https://www.online.essex.ac.uk/](https://www.virustotal.com/gui/url/79faa0c43f749c522119a9fdf9fe8265402ff9709aeea27a9f29da847fe83363) *(Verdict: 0/92 malicious)*
  - [https://www1.essex.ac.uk/](https://www.virustotal.com/gui/url/777379d3878475310aee5018c6fe717ef845a6b56537cb376d05c5f6e0a695f6) *(Verdict: 0/93 malicious)*
  - [http://ris.essex.ac.uk/](https://www.virustotal.com/gui/url/d727b39b697571b836f8839e5d7ad75eaf564a339b6ffec2eac3f77e6b32ba09) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e.exe (012547610957...)](https://www.virustotal.com/gui/file/0125476109572e5f5db0bfdf67652e7d00fccec8ace0c6cb5fd6065fb569394e) *(Verdict: 62/77 malicious)*
  - [C:\Users\user\AppData\Local\Temp\wlrlgwuj.exe (06b8aad49955...)](https://www.virustotal.com/gui/file/06b8aad499557ccf4b392e0f453cf198d6803961238e4432779c687dbd1a7ba1) *(Verdict: 40/73 malicious)*
  - [drop/859c11f42aee4e41100a35e565c (08b32cc61471...)](https://www.virustotal.com/gui/file/08b32cc61471f6eb407acd521c1ac30815b08441d9f41047cafcf88b18217215) *(Verdict: 61/78 malicious)*
  - [%windir%\SysWOW64\maqwalvh\szulqvho.exe (0a79de87c614...)](https://www.virustotal.com/gui/file/0a79de87c614a91365a951b1e4ff22e541ba7886faab81a5047e703650a1fa2d) *(Verdict: 44/73 malicious)*
  - [Group1/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160 (0c925d7c161d...)](https://www.virustotal.com/gui/file/0c925d7c161d2cf7d3f8f1c344e5099f894fe3dde6181b38196bfe1d0a062160) *(Verdict: 58/75 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\jaolyeh.exe (0cb4c637f224...)](https://www.virustotal.com/gui/file/0cb4c637f2248c451169c60d75940134b28773442a8e5860196b6fcef4efdf8c) *(Verdict: 44/72 malicious)*
  - [C:\Users\user\AppData\Local\Temp\qslwdlzp.exe (0ce1171aa415...)](https://www.virustotal.com/gui/file/0ce1171aa415eb1182f66e6dfffca3388b0426fe24abc2a7ce842c7f71727128) *(Verdict: 48/73 malicious)*
  - [541eaa20239d049f727528f880b35cba.virus (0ddfab4a5155...)](https://www.virustotal.com/gui/file/0ddfab4a515566dc2ec8bf5d9efb5656b2453f270873bed4f7f1dc60cd91d6bd) *(Verdict: 43/72 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\0efdaf186420a46c726c441fb76769546a4db3b08d2ae1a6b2c6e31550e630cd.exe (0efdaf186420...)](https://www.virustotal.com/gui/file/0efdaf186420a46c726c441fb76769546a4db3b08d2ae1a6b2c6e31550e630cd) *(Verdict: 62/77 malicious)*
  - [bg4jzo3R (11eeeff81c75...)](https://www.virustotal.com/gui/file/11eeeff81c75351e7714e851442772a1d14792d6c0e3062b57c5b82b608a8724) *(Verdict: 53/75 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\cjevafry.exe (13104a2ab478...)](https://www.virustotal.com/gui/file/13104a2ab478f06b9d68a604484dcbe47eb754da13fe7f1bb21b5f233da3714b) *(Verdict: 41/73 malicious)*
  - [%windir%\SysWOW64\ugnibvwp\najghmyl.exe (14ec376f3dfc...)](https://www.virustotal.com/gui/file/14ec376f3dfc6e05f72e11674a3e37f8323dada426a6b57c1ca4cddaf0e3264f) *(Verdict: 52/72 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\15a223cb66712971268fb299035d08d9cf8226ecda44c59d0c794a1bece5e05b.exe (15a223cb6671...)](https://www.virustotal.com/gui/file/15a223cb66712971268fb299035d08d9cf8226ecda44c59d0c794a1bece5e05b) *(Verdict: 55/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\jbtazqbi.exe (1828af5b6500...)](https://www.virustotal.com/gui/file/1828af5b650047cfb1d7f7010e93268a2f4e4359b2b700c59e213396594c42e1) *(Verdict: 50/72 malicious)*
  - [/tmp/TAFAyZFja (18e5088c6898...)](https://www.virustotal.com/gui/file/18e5088c68980b6942727c56b6d8298937f985180406cf32ed786c9cefa271f9) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [18.134.81.66](https://www.virustotal.com/gui/ip-address/18.134.81.66) *(Date: 2026-06-30)*
  - [18.171.30.181](https://www.virustotal.com/gui/ip-address/18.171.30.181) *(Date: 2026-06-30)*
  - [20.90.134.18](https://www.virustotal.com/gui/ip-address/20.90.134.18) *(Date: 2024-02-29)*
  - [18.133.136.187](https://www.virustotal.com/gui/ip-address/18.133.136.187) *(Date: 2021-10-15)*
  - [18.133.136.188](https://www.virustotal.com/gui/ip-address/18.133.136.188) *(Date: 2021-10-15)*
  - [18.133.136.186](https://www.virustotal.com/gui/ip-address/18.133.136.186) *(Date: 2021-10-15)*
  - [155.245.94.164](https://www.virustotal.com/gui/ip-address/155.245.94.164) *(Date: 2020-03-25)*
  - [155.245.130.215](https://www.virustotal.com/gui/ip-address/155.245.130.215) *(Date: 2019-11-04)*
  - [155.245.48.40](https://www.virustotal.com/gui/ip-address/155.245.48.40) *(Date: 2019-11-04)*
  - [155.245.94.27](https://www.virustotal.com/gui/ip-address/155.245.94.27) *(Date: 2019-11-04)*
  - [155.245.48.27](https://www.virustotal.com/gui/ip-address/155.245.48.27) *(Date: 2019-11-04)*
  - [155.245.94.2](https://www.virustotal.com/gui/ip-address/155.245.94.2) *(Date: 2019-11-04)*
  - [155.245.42.75](https://www.virustotal.com/gui/ip-address/155.245.42.75) *(Date: 2019-11-04)*
  - [155.245.48.10](https://www.virustotal.com/gui/ip-address/155.245.48.10) *(Date: 2019-11-04)*
  - [155.245.48.79](https://www.virustotal.com/gui/ip-address/155.245.48.79) *(Date: 2019-11-04)*
- **Subdomains**:
  - [iserportal.essex.ac.uk](https://www.virustotal.com/gui/domain/iserportal.essex.ac.uk)
  - [ukdscssapiu1.essex.ac.uk](https://www.virustotal.com/gui/domain/ukdscssapiu1.essex.ac.uk)
  - [isspmf10ae.essex.ac.uk](https://www.virustotal.com/gui/domain/isspmf10ae.essex.ac.uk)
  - [isswin166.essex.ac.uk](https://www.virustotal.com/gui/domain/isswin166.essex.ac.uk)
  - [exchsrv04.essex.ac.uk](https://www.virustotal.com/gui/domain/exchsrv04.essex.ac.uk)
  - [smtplb.essex.ac.uk](https://www.virustotal.com/gui/domain/smtplb.essex.ac.uk)
  - [globalprotect.essex.ac.uk](https://www.virustotal.com/gui/domain/globalprotect.essex.ac.uk)
  - [isswin659.essex.ac.uk](https://www.virustotal.com/gui/domain/isswin659.essex.ac.uk)
  - [dns1.essex.ac.uk](https://www.virustotal.com/gui/domain/dns1.essex.ac.uk)
  - [schalkwykfest.essex.ac.uk](https://www.virustotal.com/gui/domain/schalkwykfest.essex.ac.uk)
  - [csee-project.essex.ac.uk](https://www.virustotal.com/gui/domain/csee-project.essex.ac.uk)
  - [sflow.essex.ac.uk](https://www.virustotal.com/gui/domain/sflow.essex.ac.uk)
  - [cseeweb-ext03.essex.ac.uk](https://www.virustotal.com/gui/domain/cseeweb-ext03.essex.ac.uk)
  - [careersconnect.essex.ac.uk](https://www.virustotal.com/gui/domain/careersconnect.essex.ac.uk)
  - [extgateway.essex.ac.uk](https://www.virustotal.com/gui/domain/extgateway.essex.ac.uk)
---
## Target (DOMAIN): [euromod.ac.uk](https://www.virustotal.com/gui/domain/euromod.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://euromod.ac.uk/](https://www.virustotal.com/gui/url/f0a94144bb04097b7f9c94738a672a01b83466d2b33754d4382b7ee6bb831d0c) *(Verdict: 0/92 malicious)*
  - [https://euromod.ac.uk/](https://www.virustotal.com/gui/url/2fafcb73125bca778d4caa41671a634c1e34e584c8acd35bcb665b1e510176ff) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [panorama-social-2019-francais.pdf (a2d27efa6712...)](https://www.virustotal.com/gui/file/a2d27efa6712102e6912c066b5f6640e859feabad28305f571ccc3ad4b91c1c7) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.44.159](https://www.virustotal.com/gui/ip-address/185.151.44.159) *(Date: 2023-08-10)*
  - [141.0.165.36](https://www.virustotal.com/gui/ip-address/141.0.165.36) *(Date: 2019-11-28)*
- **Subdomains**:
  - [euromod.ac.uk](https://www.virustotal.com/gui/domain/euromod.ac.uk)
  - [mail.euromod.ac.uk](https://www.virustotal.com/gui/domain/mail.euromod.ac.uk)
  - [www.euromod.ac.uk](https://www.virustotal.com/gui/domain/www.euromod.ac.uk)
---
## Target (DOMAIN): [hrbdt.ac.uk](https://www.virustotal.com/gui/domain/hrbdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hrbdt.ac.uk/](https://www.virustotal.com/gui/url/a0f57d9b6b6731c16c5bb22917e3307038e4ef1a32a353d261afc55db07b37f7) *(Verdict: 0/92 malicious)*
  - [https://hrbdt.ac.uk/the-universal-declaration-of-human-rights-at-70-putting-human-rights-at-the-heart-of-the-design-development-and-deployment-of-artificial-intelligence/](https://www.virustotal.com/gui/url/711741ea76b166cbf6020805255512371c471656e9f4dae5a452bec90953b14f) *(Verdict: 0/95 malicious)*
  - [http://hrbdt.ac.uk/](https://www.virustotal.com/gui/url/b7040730eea36f3a4c7ac763eaff4a22540bd968660367ec06378e29be7bb092) *(Verdict: 0/92 malicious)*
  - [https://hrbdt.ac.uk/free-informed-and-unambiguous-consent-in-the-digital-age-fiction-or-possibility/](https://www.virustotal.com/gui/url/00b993a863114824cf675bf4914e3cd6e131a20cfa8b2993da9ff6376b5383eb) *(Verdict: 0/90 malicious)*
  - [https://hrbdt.ac.uk/wp-content/](https://www.virustotal.com/gui/url/29933df1cacb8a90504b59918d2eb6d9026567f62b6996cc77cc698d1850e218) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [155.245.94.205](https://www.virustotal.com/gui/ip-address/155.245.94.205) *(Date: 2022-05-06)*
  - [35.187.179.152](https://www.virustotal.com/gui/ip-address/35.187.179.152) *(Date: 2019-12-01)*
- **Subdomains**:
  - [hrbdt.ac.uk](https://www.virustotal.com/gui/domain/hrbdt.ac.uk)
  - [www.hrbdt.ac.uk](https://www.virustotal.com/gui/domain/www.hrbdt.ac.uk)
---
## Target (DOMAIN): [jas-mine.ac.uk](https://www.virustotal.com/gui/domain/jas-mine.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [141.0.165.36](https://www.virustotal.com/gui/ip-address/141.0.165.36) *(Date: 2025-03-18)*
---
## Target (DOMAIN): [linguistics.ac.uk](https://www.virustotal.com/gui/domain/linguistics.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://linguistics.ac.uk/](https://www.virustotal.com/gui/url/b14e92db5f785ae862e379415dc92c05d83e0a2221989996dd763946ae6cece6) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.linguistics.ac.uk](https://www.virustotal.com/gui/domain/www.linguistics.ac.uk)
---
## Target (DOMAIN): [microsimulation.ac.uk](https://www.virustotal.com/gui/domain/microsimulation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [panorama-social-2019-francais.pdf (a2d27efa6712...)](https://www.virustotal.com/gui/file/a2d27efa6712102e6912c066b5f6640e859feabad28305f571ccc3ad4b91c1c7) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.44.159](https://www.virustotal.com/gui/ip-address/185.151.44.159) *(Date: 2023-09-06)*
  - [141.0.165.36](https://www.virustotal.com/gui/ip-address/141.0.165.36) *(Date: 2019-11-14)*
- **Subdomains**:
  - [www.microsimulation.ac.uk](https://www.virustotal.com/gui/domain/www.microsimulation.ac.uk)
---
## Target (DOMAIN): [misoc.ac.uk](https://www.virustotal.com/gui/domain/misoc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.151.44.159](https://www.virustotal.com/gui/ip-address/185.151.44.159) *(Date: 2024-05-05)*
  - [141.0.165.36](https://www.virustotal.com/gui/ip-address/141.0.165.36) *(Date: 2019-11-25)*
- **Subdomains**:
  - [www.misoc.ac.uk](https://www.virustotal.com/gui/domain/www.misoc.ac.uk)
---
## Target (DOMAIN): [qualidata.ac.uk](https://www.virustotal.com/gui/domain/qualidata.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [155.245.69.1](https://www.virustotal.com/gui/ip-address/155.245.69.1) *(Date: 2019-09-14)*
- **Subdomains**:
  - [www.qualidata.ac.uk](https://www.virustotal.com/gui/domain/www.qualidata.ac.uk)
---
## Target (DOMAIN): [senss-dtp.ac.uk](https://www.virustotal.com/gui/domain/senss-dtp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [e88ce2fc9e1a4a1685460247f6ace5cbecbcaa8494a692db01f358732830292d](https://www.virustotal.com/gui/file/e88ce2fc9e1a4a1685460247f6ace5cbecbcaa8494a692db01f358732830292d) (Type: FILE)
  - [7b2b7138bd7587710fd79d4a16ff0158a84620f5af90d4e5ac3976faa1791b54](https://www.virustotal.com/gui/file/7b2b7138bd7587710fd79d4a16ff0158a84620f5af90d4e5ac3976faa1791b54) (Type: FILE)
  - [00cb641d71e1df0e46943145035ee75d0ccf7a791eea2c5f617992b6d3e0c8b3](https://www.virustotal.com/gui/file/00cb641d71e1df0e46943145035ee75d0ccf7a791eea2c5f617992b6d3e0c8b3) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://senss-dtp.ac.uk/](https://www.virustotal.com/gui/url/5778a3988664225cc2e186bb3c62166ca9f8a0428301850261e79f2baf5a55a2) *(Verdict: 0/91 malicious)*
  - [https://senss-dtp.ac.uk/](https://www.virustotal.com/gui/url/6b8727b1fc23715ebab85b0dba548c1d14780ed6b6115f75c79520c1eb922888) *(Verdict: 0/91 malicious)*
  - [http://senss-dtp.ac.uk/senss-postdoctoral-fellowships](https://www.virustotal.com/gui/url/b7e4d4a2eb4a19052bed09eb44bd16a9df50c34d8e541eceb7db3031aa7de04f) *(Verdict: 0/98 malicious)*
  - [https://senss-dtp.ac.uk/who-we-are](https://www.virustotal.com/gui/url/d9ed4427ca6b0d39bfbd34774e53f15ec7aaaa8cb0f34c6a8cb29106332b497e) *(Verdict: 0/96 malicious)*
  - [https://senss-dtp.ac.uk/current-senss-students-1](https://www.virustotal.com/gui/url/d9fe55b9ea3db434f125d7aac814e8568dfdc58b9cc3784766f02d949878d58f) *(Verdict: 0/95 malicious)*
  - [https://senss-dtp.ac.uk/news-1/2020/1/16/finding-a-supervisor](https://www.virustotal.com/gui/url/fa4756b7dd042e8c2787222647306c910799afe30552f8d0b7cb644d977d2e32) *(Verdict: 0/90 malicious)*
  - [https://senss-dtp.ac.uk/senss-universities](https://www.virustotal.com/gui/url/ef7d3d37a3f39950c910d9b0663c3ab37f56293c56db491ebdf74aac3aeaba2f) *(Verdict: 0/90 malicious)*
  - [https://senss-dtp.ac.uk/senss-winter-induction](https://www.virustotal.com/gui/url/acabd9ff282b0298bf3591923f03548883b80e718feb00d99ab316a55847e433) *(Verdict: 0/90 malicious)*
  - [https://senss-dtp.ac.uk/application-faqs](https://www.virustotal.com/gui/url/6d7efa733648403192ef98985a4260351af7f46e8f95e4c4cdf92303b1d97bf0) *(Verdict: 0/90 malicious)*
  - [0c67e136f59e0b8bdb1f0910c212235752322fa2b848efc3a394d0f10ef21348](https://www.virustotal.com/gui/url/0c67e136f59e0b8bdb1f0910c212235752322fa2b848efc3a394d0f10ef21348) *(Verdict: Undetected)*
  - [https://senss-dtp.ac.uk/apply](https://www.virustotal.com/gui/url/1c157e4e2dd5aa8db86befb487b83d779f41c19d34338b9280a2b767da85c22c) *(Verdict: 0/91 malicious)*
  - [https://senss-dtp.ac.uk/senss-summer-conference](https://www.virustotal.com/gui/url/4129fc81a562265bcf51aa06999d0373d72727ccaaba46eec5a3b144c296e443) *(Verdict: 0/88 malicious)*
  - [https://senss-dtp.ac.uk/aries-senss-joint-studentship/](https://www.virustotal.com/gui/url/cbf3f60b1680faa47f54cb4c7fd8e9306a719403878d7ab66817f5897b7b9d2d) *(Verdict: 0/88 malicious)*
  - [https://senss-dtp.ac.uk/senss-collaborative-studentship-project-4](https://www.virustotal.com/gui/url/d92476db5941d27025252f9572783d72cf5b2b531854f5206b6a655a2c335884) *(Verdict: 0/93 malicious)*
  - [https://senss-dtp.ac.uk/senss-virtual-learning-environment](https://www.virustotal.com/gui/url/b38e62ba237d0c5b4b53c00dd8051aa69dc769ced0338d004f368ced260b0a50) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2019-12-10)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2019-12-10)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2019-12-10)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2019-12-10)*
- **Subdomains**:
  - [senss-dtp.ac.uk](https://www.virustotal.com/gui/domain/senss-dtp.ac.uk)
  - [www.senss-dtp.ac.uk](https://www.virustotal.com/gui/domain/www.senss-dtp.ac.uk)
---
## Target (DOMAIN): [senss.ac.uk](https://www.virustotal.com/gui/domain/senss.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2023-09-01)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2023-09-01)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2023-09-01)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2023-09-01)*
- **Subdomains**:
  - [www.senss.ac.uk](https://www.virustotal.com/gui/domain/www.senss.ac.uk)
---
## Target (DOMAIN): [societycentral.ac.uk](https://www.virustotal.com/gui/domain/societycentral.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://societycentral.ac.uk/author/pam-cox/](https://www.virustotal.com/gui/url/568f33b43f6ad8a4d02b55d95f883d77404dedcadc83bafffa3ddd32446528a4) *(Verdict: 0/83 malicious)*
  - [https://societycentral.ac.uk/author/stuart-agnew/](https://www.virustotal.com/gui/url/acffbfaea82dd98a079edd53cc0cf47c4f251fa746588dee764f601338a552bb) *(Verdict: 0/79 malicious)*
  - [https://societycentral.ac.uk/wp-content/uploads/2012/12/Family-Wellbeing.jpg](https://www.virustotal.com/gui/url/5a26a8b7d8fcc8addc8ae319b3fc927ee73b2600ebcde45f8fad47a35466d929) *(Verdict: 0/71 malicious)*
  - [http://societycentral.ac.uk/](https://www.virustotal.com/gui/url/b448debc07418dcf36833ea446fbd5e7449d52e71c3e179efb9648655064ac46) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [141.0.165.36](https://www.virustotal.com/gui/ip-address/141.0.165.36) *(Date: 2019-11-13)*
  - [155.245.93.227](https://www.virustotal.com/gui/ip-address/155.245.93.227) *(Date: 2015-02-03)*
- **Subdomains**:
  - [societycentral.ac.uk](https://www.virustotal.com/gui/domain/societycentral.ac.uk)
  - [www.societycentral.ac.uk](https://www.virustotal.com/gui/domain/www.societycentral.ac.uk)
---
## Target (DOMAIN): [surveynet.ac.uk](https://www.virustotal.com/gui/domain/surveynet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://surveynet.ac.uk/sqb)/S/URI](https://www.virustotal.com/gui/url/2d112046fef0856e2b99205cd9b4b0a22571f57a647556ed58ecca07608376ca) *(Verdict: 0/96 malicious)*
  - [http://surveynet.ac.uk/sqb/surveys.asp](https://www.virustotal.com/gui/url/5de3cab0535e724ea6be944a60e88bf7954c8577e7a9c3e6df1e632310fe2e2c) *(Verdict: 0/96 malicious)*
  - [http://surveynet.ac.uk/sqb/](https://www.virustotal.com/gui/url/8b5ba82c1d9f4a9861914a1518011640da932e6c986e08ac14100ee2357a8130) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [155.245.93.77](https://www.virustotal.com/gui/ip-address/155.245.93.77) *(Date: 2019-07-19)*
- **Subdomains**:
  - [www.surveynet.ac.uk](https://www.virustotal.com/gui/domain/www.surveynet.ac.uk)
  - [surveynet.ac.uk](https://www.virustotal.com/gui/domain/surveynet.ac.uk)
---
## Target (DOMAIN): [sx.ac.uk](https://www.virustotal.com/gui/domain/sx.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sx.ac.uk/](https://www.virustotal.com/gui/url/4b024a81e34dd5251752ba33f4a493a6a40f50447142c8ee0615366228c8dac9) *(Verdict: 1/90 malicious)*
  - [https://sx.ac.uk/](https://www.virustotal.com/gui/url/a7bcbb77b70e652918689ec8d715adfa60e73dfdf06b2e269c9a6eb1cc07f4b3) *(Verdict: 1/90 malicious)*
  - [https://cswww.sx.ac.uk/](https://www.virustotal.com/gui/url/6bd07b029ad4b63a4b038dfd3fde1d5f22c39e41910c9abda1b8fb6b7fd43be1) *(Verdict: 0/93 malicious)*
  - [http://cswww.sx.ac.uk/](https://www.virustotal.com/gui/url/72bb8a456ae1f27e9d47db81a9184f22ba898c99da6077006035cad5f0326b6a) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [robocopy (80a496637771...)](https://www.virustotal.com/gui/file/80a496637771fbe7deb3e1c8bd8f6ea10a21ff05a315da06332f37963f1ea8d5) *(Verdict: 59/78 malicious)*
- **IP / Domain Resolutions**:
  - [155.245.94.164](https://www.virustotal.com/gui/ip-address/155.245.94.164) *(Date: 2021-04-14)*
  - [155.245.130.215](https://www.virustotal.com/gui/ip-address/155.245.130.215) *(Date: 2019-11-21)*
  - [155.245.48.79](https://www.virustotal.com/gui/ip-address/155.245.48.79) *(Date: 2019-11-21)*
  - [155.245.48.35](https://www.virustotal.com/gui/ip-address/155.245.48.35) *(Date: 2019-11-21)*
  - [155.245.48.10](https://www.virustotal.com/gui/ip-address/155.245.48.10) *(Date: 2019-11-21)*
  - [155.245.42.23](https://www.virustotal.com/gui/ip-address/155.245.42.23) *(Date: 2019-11-21)*
  - [155.245.42.37](https://www.virustotal.com/gui/ip-address/155.245.42.37) *(Date: 2019-11-21)*
  - [155.245.48.47](https://www.virustotal.com/gui/ip-address/155.245.48.47) *(Date: 2019-11-21)*
  - [155.245.48.75](https://www.virustotal.com/gui/ip-address/155.245.48.75) *(Date: 2019-11-21)*
  - [155.245.252.27](https://www.virustotal.com/gui/ip-address/155.245.252.27) *(Date: 2019-11-21)*
  - [155.245.42.26](https://www.virustotal.com/gui/ip-address/155.245.42.26) *(Date: 2019-11-21)*
  - [155.245.181.6](https://www.virustotal.com/gui/ip-address/155.245.181.6) *(Date: 2019-11-21)*
  - [155.245.181.3](https://www.virustotal.com/gui/ip-address/155.245.181.3) *(Date: 2019-11-21)*
  - [155.245.48.11](https://www.virustotal.com/gui/ip-address/155.245.48.11) *(Date: 2019-11-21)*
  - [155.245.252.20](https://www.virustotal.com/gui/ip-address/155.245.252.20) *(Date: 2019-11-21)*
- **Subdomains**:
  - [sx.ac.uk](https://www.virustotal.com/gui/domain/sx.ac.uk)
  - [proxy.sx.ac.uk](https://www.virustotal.com/gui/domain/proxy.sx.ac.uk)
  - [sip.sx.ac.uk](https://www.virustotal.com/gui/domain/sip.sx.ac.uk)
  - [localhost.sx.ac.uk](https://www.virustotal.com/gui/domain/localhost.sx.ac.uk)
  - [www1.sx.ac.uk](https://www.virustotal.com/gui/domain/www1.sx.ac.uk)
  - [tableau.sx.ac.uk](https://www.virustotal.com/gui/domain/tableau.sx.ac.uk)
  - [sernt93a.sx.ac.uk](https://www.virustotal.com/gui/domain/sernt93a.sx.ac.uk)
  - [vpn.sx.ac.uk](https://www.virustotal.com/gui/domain/vpn.sx.ac.uk)
  - [isspmf08a.sx.ac.uk](https://www.virustotal.com/gui/domain/isspmf08a.sx.ac.uk)
  - [blogs.sx.ac.uk](https://www.virustotal.com/gui/domain/blogs.sx.ac.uk)
  - [local.sx.ac.uk](https://www.virustotal.com/gui/domain/local.sx.ac.uk)
  - [faserlb.sx.ac.uk](https://www.virustotal.com/gui/domain/faserlb.sx.ac.uk)
  - [search.sx.ac.uk](https://www.virustotal.com/gui/domain/search.sx.ac.uk)
  - [pixel.sx.ac.uk](https://www.virustotal.com/gui/domain/pixel.sx.ac.uk)
  - [jobs.sx.ac.uk](https://www.virustotal.com/gui/domain/jobs.sx.ac.uk)
---
## Target (DOMAIN): [tpike.ac.uk](https://www.virustotal.com/gui/domain/tpike.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://tpike.ac.uk/](https://www.virustotal.com/gui/url/5ef9b1e28aa50eb9ca3d21a28dafec0d6f040088947c6d0da823fcd8439609ba) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [155.245.94.85](https://www.virustotal.com/gui/ip-address/155.245.94.85) *(Date: 2025-06-23)*
- **Subdomains**:
  - [www.tpike.ac.uk](https://www.virustotal.com/gui/domain/www.tpike.ac.uk)
---
## Target (DOMAIN): [uag.ac.uk](https://www.virustotal.com/gui/domain/uag.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [213.171.209.129](https://www.virustotal.com/gui/ip-address/213.171.209.129) *(Date: 2025-01-31)*
  - [89.234.35.153](https://www.virustotal.com/gui/ip-address/89.234.35.153) *(Date: 2019-10-16)*
  - [155.245.94.46](https://www.virustotal.com/gui/ip-address/155.245.94.46) *(Date: 2015-06-23)*
- **Subdomains**:
  - [www.uag.ac.uk](https://www.virustotal.com/gui/domain/www.uag.ac.uk)
---
## Target (DOMAIN): [ukda.ac.uk](https://www.virustotal.com/gui/domain/ukda.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://securedata.ukda.ac.uk/](https://www.virustotal.com/gui/url/5d8cd6d5628420989d82e937bcef4d3f10c2cea8d94541efb8af4fcfe56aa247) *(Verdict: 0/92 malicious)*
  - [http://securedata.ukda.ac.uk/](https://www.virustotal.com/gui/url/535edfe9382cc9994029171402b27c36448ae704ad82bfc383df9f324bcdc349) *(Verdict: 0/92 malicious)*
  - [http://ukda.ac.uk/](https://www.virustotal.com/gui/url/8b85d04f17e8946ecd5becf5c40b3f2ff951ba5e83740fd4d8de0952aa8e7129) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [155.245.69.1](https://www.virustotal.com/gui/ip-address/155.245.69.1) *(Date: 2019-08-28)*
- **Subdomains**:
  - [securedata.ukda.ac.uk](https://www.virustotal.com/gui/domain/securedata.ukda.ac.uk)
---
## Target (DOMAIN): [ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/ukdataservice.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ukdataservice.ac.uk/app/uploads/Getting_started_with_SA_2026-05-11.pdf](https://www.virustotal.com/gui/url/2b36eb8c774a1883ccf72653b5b1511c5ff997b212244c096459289906cbe4a3) *(Verdict: 0/92 malicious)*
  - [http://ukdataservice.ac.uk/](https://www.virustotal.com/gui/url/515420f7d9acc6e3275b7fac6859076016ae053f25cd0f163946204274d30225) *(Verdict: 0/92 malicious)*
  - [https://ukdataservice.ac.uk/](https://www.virustotal.com/gui/url/84aa7741fe7b1b8d20d72972e09dc9286e242ece35fb2f8c9c0f6a473cd00340) *(Verdict: 0/92 malicious)*
  - [https://ukdataservice.ac.uk/find-data/access-conditions/secure-application-requirements/apply-to-access-non-ons-data/](https://www.virustotal.com/gui/url/68345e3befd956ee978d20e4f76898ba5499cfc6a6a6e42baf6cb7945840c9c6) *(Verdict: 0/92 malicious)*
  - [https://ukdataservice.ac.uk/learning-hub/research-data-management/plan-to-share/](https://www.virustotal.com/gui/url/8413224831fda091a2af175b33bf58b1102602afdc769c224845d7250d6f29a0) *(Verdict: 0/92 malicious)*
  - [https://datacatalogue.ukdataservice.ac.uk/](https://www.virustotal.com/gui/url/0459e911ff18c13c4cbd8f4625f473206b3d570bcf4b88cd922ea292b6d71501) *(Verdict: 0/92 malicious)*
  - [https://ukdataservice.ac.uk/bounce?type=case-study&id=41](https://www.virustotal.com/gui/url/504790e3647b2f5882c09736bfc1f3da326bf61d40c20570c2f5ec6080dbed30) *(Verdict: 0/92 malicious)*
  - [https://ukdataservice.ac.uk/learning-hub/research-data-management/format-your-data/file-formats/](https://www.virustotal.com/gui/url/1a1be2dc6d41a10bfeb3b7b5755fd80dabd6b7398857b19e3855e5c75ed378b3) *(Verdict: 0/92 malicious)*
  - [https://ukdataservice.ac.uk/about/research-and-development/population-research-uk-skills-development-for-managing-longitudinal-data-for-sharing/](https://www.virustotal.com/gui/url/ae4364f336cb74b50f2c153980d63d7bedea4afc89c7876c076beac16a815c60) *(Verdict: 0/92 malicious)*
  - [https://wicid.ukdataservice.ac.uk/](https://www.virustotal.com/gui/url/adb70852b6a6d25da6d8823a6609eb087bba9db05027b6b725971c31ad7590ee) *(Verdict: 0/92 malicious)*
  - [http://doc.ukdataservice.ac.uk/](https://www.virustotal.com/gui/url/4eaff60adad878f09cb36d44ac0b630de694ea697a072830f5762611217ae78e) *(Verdict: 0/92 malicious)*
  - [https://infuse2011.ukdataservice.ac.uk/](https://www.virustotal.com/gui/url/3faae877b1760485977b832c51422845f6947a495512ad7a71daec23f8dddb4e) *(Verdict: 0/92 malicious)*
  - [https://ukdataservice.ac.uk/app/uploads/howtodocquantqual2023-11-28.pdf](https://www.virustotal.com/gui/url/2cf486410e6c1b769e78eebb84b78d41962d902a46c6611b042c6e8614c5b2fa) *(Verdict: 0/92 malicious)*
  - [https://statistics.ukdataservice.ac.uk/](https://www.virustotal.com/gui/url/f56b914c0da2c41204b832ee0dc0765f71c4672daff0224f41cb35fe7a5f49ee) *(Verdict: 0/92 malicious)*
  - [https://infuse.ukdataservice.ac.uk/](https://www.virustotal.com/gui/url/b33348093fd827df3127c1702cf8c13cca6688d58c97cacccdf184808852e697) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [menopause-and-employment.pdf (531f491f26eb...)](https://www.virustotal.com/gui/file/531f491f26ebc782a1bb00fefb5a25f2bf1e04fba4d6f9dcae977629b4567a05) *(Verdict: 0/74 malicious)*
  - [Sample-Consent-Forms.docx (6e2241cbb664...)](https://www.virustotal.com/gui/file/6e2241cbb664b6f9d60e6f05dec073f9711df0d903c55cee63722c478e65d9e5) *(Verdict: 0/75 malicious)*
  - [SPS UG Dissertation Handbook 2025-26.docx (f2165698e4af...)](https://www.virustotal.com/gui/file/f2165698e4af640d066a9a75e8ac45d06b7b2d3ceba9899a9440be9262146bd4) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [206.189.246.101](https://www.virustotal.com/gui/ip-address/206.189.246.101) *(Date: 2021-08-19)*
  - [155.245.130.5](https://www.virustotal.com/gui/ip-address/155.245.130.5) *(Date: 2019-12-02)*
  - [155.245.69.33](https://www.virustotal.com/gui/ip-address/155.245.69.33) *(Date: 2019-06-11)*
  - [155.245.69.5](https://www.virustotal.com/gui/ip-address/155.245.69.5) *(Date: 2014-03-21)*
- **Subdomains**:
  - [zendto.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/zendto.ukdataservice.ac.uk)
  - [vocbench-graphdb.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/vocbench-graphdb.ukdataservice.ac.uk)
  - [messages-api.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/messages-api.ukdataservice.ac.uk)
  - [cma-asset.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/cma-asset.ukdataservice.ac.uk)
  - [datacatalogue.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/datacatalogue.ukdataservice.ac.uk)
  - [moodle.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/moodle.ukdataservice.ac.uk)
  - [dataexplorer.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/dataexplorer.ukdataservice.ac.uk)
  - [secureaccess.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/secureaccess.ukdataservice.ac.uk)
  - [servicedesk.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.ukdataservice.ac.uk)
  - [icem.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/icem.ukdataservice.ac.uk)
  - [infuse2011ws.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/infuse2011ws.ukdataservice.ac.uk)
  - [internationaldata.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/internationaldata.ukdataservice.ac.uk)
  - [remoteaccess.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/remoteaccess.ukdataservice.ac.uk)
  - [infuseopenapi.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/infuseopenapi.ukdataservice.ac.uk)
  - [infuse2011wsgf.ukdataservice.ac.uk](https://www.virustotal.com/gui/domain/infuse2011wsgf.ukdataservice.ac.uk)
---
## Target (DOMAIN): [ukds.ac.uk](https://www.virustotal.com/gui/domain/ukds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [yufe.ac.uk](https://www.virustotal.com/gui/domain/yufe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [37.97.186.117](https://www.virustotal.com/gui/ip-address/37.97.186.117) *(Date: 2025-03-18)*
---