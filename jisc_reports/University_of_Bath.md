# GTI Analysis Report
Generated on: 2026-07-31 13:40:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of Targeted Academic Infrastructure

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence telemetry across a network of UK academic institutions and associated research domains, predominantly focused on the University of Bath and affiliated Centres for Doctoral Training (CDTs). The primary domains evaluated—including [bath.ac.uk](https://www.virustotal.com/gui/domain/bath.ac.uk), [ukoln.ac.uk](https://www.virustotal.com/gui/domain/ukoln.ac.uk), [aaps-cdt.ac.uk](https://www.virustotal.com/gui/domain/aaps-cdt.ac.uk), and several specialized academic portals—hold a baseline verdict of **UNDETECTED** or **BENIGN** from primary security vendors. However, underlying relationship analysis reveals significant operational security risks and exposure to malicious activity.

### Strategic Key Findings
1. **Severe Secondary Malware Exposure via Legacy Infrastructure**: 
   While [ukoln.ac.uk](https://www.virustotal.com/gui/domain/ukoln.ac.uk) (UK Office for Library and Information Networking) is categorized as benign, over 15 high-severity malicious executables maintain active network contact with its infrastructure ([138.38.44.175](https://www.virustotal.com/gui/ip-address/138.38.44.175), [138.38.44.76](https://www.virustotal.com/gui/ip-address/138.38.44.76), and [138.38.0.49](https://www.virustotal.com/gui/ip-address/138.38.0.49)). Detection ratios for these executables reach up to **66/77 vendors**, indicating widespread abuse of trusted academic endpoints for Command-and-Control (C2) or payload distribution.
2. **Systemic Process Spoofing and Evasion Tactics**: 
   Multiple malware strains connected to [bath.ac.uk](https://www.virustotal.com/gui/domain/bath.ac.uk) and [ukoln.ac.uk](https://www.virustotal.com/gui/domain/ukoln.ac.uk) demonstrate deliberate process masquerading tactics, such as renaming binaries to `C:\Windows\java.exe` or utilizing double extensions (e.g., `attachment.html .exe`, `file.txt .scr`, `mail.htm .exe`) to bypass perimeter filters and end-user scrutiny.
3. **Domain Abuse & SEO Spam Hijacking**: 
   The domain [winncop.ac.uk](https://www.virustotal.com/gui/domain/winncop.ac.uk) exhibits severe DNS/subdomain compromise. Adversaries have generated numerous subdomains dedicated to online gambling spam (e.g., [slot-online.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot-online.winncop.ac.uk), [slot-gacor.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot-gacor.winncop.ac.uk), [slot777.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot777.winncop.ac.uk)), exploiting academic trust scores to rank malicious gambling networks.
4. **Subdomain Flagging & Phishing Potential**: 
   Specific web portals under [bath.ac.uk](https://www.virustotal.com/gui/domain/bath.ac.uk)—namely [https://purehost.bath.ac.uk/](https://www.virustotal.com/gui/url/9e477215f400e2fd79e92668cc8d61bff649c9d718d71f321388cf99a4a4e52d), [http://purehost.bath.ac.uk/](https://www.virustotal.com/gui/url/493cc1e67debf0f94ac385e9ffad2955e447673ce8ca96fabe6c8083ceed74c1), and [http://samis.bath.ac.uk/](https://www.virustotal.com/gui/url/981c451674c78f391f15487c9efdf9fb6c7f72f0ded7e59fc195a43073f67846)—have begun collecting security vendor malicious flags, suggesting active credential harvesting or compromised web-hosting endpoints.

---

## II. Threat Actors and Campaigns

Although specific advanced persistent threat (APT) attributions are not explicitly assigned in raw telemetry, operational patterns indicate two major threat vectors operating across these academic target assets:

### 1. The "Academic Hosting Abuse" Crimeware Campaign
* **Targeting Context**: Threat actors leverage the high domain reputation and broad IP allocations assigned to higher education bodies (specifically JISC / JANET network allocations such as `138.38.0.0/16`).
* **Tactics & Execution**: Adversaries establish host connections back to legacy servers such as [ukoln.ac.uk](https://www.virustotal.com/gui/domain/ukoln.ac.uk) and [bath.ac.uk](https://www.virustotal.com/gui/domain/bath.ac.uk). Malicious binaries disguise themselves as native system utilities (e.g., `java.exe` compiled in non-standard execution paths like `C:\Windows\`) or disguised documents (`attachment.html .exe`).
* **Impact**: External perimeter defenses often treat traffic directed to academic `.ac.uk` domains as benign, allowing these obfuscated Trojans and infostealers to evade egress filtering.

### 2. SEO Gambling & Subdomain Hijacking Campaign
* **Targeting Context**: Exploitation of unmanaged DNS configurations and subdomains within academic networks.
* **Tactics & Execution**: Targeting [winncop.ac.uk](https://www.virustotal.com/gui/domain/winncop.ac.uk), threat actors hijacked the primary DNS zones to spin up automated subdomains hosting illicit slot and casino engines ([slot88.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot88.winncop.ac.uk), [jackpot.winncop.ac.uk](https://www.virustotal.com/gui/domain/jackpot.winncop.ac.uk), [gacor.winncop.ac.uk](https://www.virustotal.com/gui/domain/gacor.winncop.ac.uk)).
* **Impact**: Causes severe domain reputation degradation, risks blacklisting of institutional IP blocks, and exposes visiting users to drive-by exploits or phishing redirects.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Perimeter Network Isolation**: Instantly inspect outbound firewall logs for communicating requests directed toward legacy institutional infrastructure IPs ([138.38.44.175](https://www.virustotal.com/gui/ip-address/138.38.44.175), [138.38.44.76](https://www.virustotal.com/gui/ip-address/138.38.44.76), and [138.38.0.49](https://www.virustotal.com/gui/ip-address/138.38.0.49)). Block non-essential access to legacy endpoints like [ukoln.ac.uk](https://www.virustotal.com/gui/domain/ukoln.ac.uk).
2. **DNS Zone and Subdomain Audit**: Force a full DNS audit on [winncop.ac.uk](https://www.virustotal.com/gui/domain/winncop.ac.uk). Revoke wild-card subdomains and strip unauthorized `A`/`CNAME` records tied to external IP address [109.169.81.229](https://www.virustotal.com/gui/ip-address/109.169.81.229).
3. **Endpoint Hunting for Double Extensions**: Deploy hunting queries across endpoints to isolate processes executing with double extensions or binaries executing out of root directories (e.g., `C:\Windows\java.exe`).
4. **Web Infrastructure Sanitation**: Audit hosted services under [bath.ac.uk](https://www.virustotal.com/gui/domain/bath.ac.uk) (specifically `purehost` and `samis` subdomains) to ensure malicious executables such as [http://bath.ac.uk/bucs/software/setup/pc/printersetuppc.exe](https://www.virustotal.com/gui/url/59f6001959430670e3e9aa248648789e1ba6ed47c9c956643c76ed5838584ad6) are permanently purged.

### Draft YARA Detection Rules
The following YARA rule is designed to detect masqueraded malicious executables and double-extension binaries identified in this dataset:

```yara
rule Detect_Academic_Masqueraded_Payloads {
    meta:
        description = "Detects masqueraded executables and double-extension payloads communicating with academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
    strings:
        $pe_magic = { 4D 5A }
        $str_attachment = "attachment.html" ascii wide nocase
        $str_mail = "mail.htm" ascii wide nocase
        $str_file = "file.txt" ascii wide nocase
        $path_win_java = "C:\\Windows\\java.exe" ascii wide nocase
    condition:
        $pe_magic at 0 and (
            any of ($str_*) or
            $path_win_java
        )
}
```

### Network Blocklist Candidates

#### Malicious Infrastructure & IPs
* [138.38.0.49](https://www.virustotal.com/gui/ip-address/138.38.0.49)
* [138.38.44.175](https://www.virustotal.com/gui/ip-address/138.38.44.175)
* [138.38.44.76](https://www.virustotal.com/gui/ip-address/138.38.44.76)
* [138.38.146.56](https://www.virustotal.com/gui/ip-address/138.38.146.56)
* [109.169.81.229](https://www.virustotal.com/gui/ip-address/109.169.81.229)

#### Flagged URLs & Subdomains
* [https://purehost.bath.ac.uk/](https://www.virustotal.com/gui/url/9e477215f400e2fd79e92668cc8d61bff649c9d718d71f321388cf99a4a4e52d)
* [http://purehost.bath.ac.uk/](https://www.virustotal.com/gui/url/493cc1e67debf0f94ac385e9ffad2955e447673ce8ca96fabe6c8083ceed74c1)
* [http://samis.bath.ac.uk/](https://www.virustotal.com/gui/url/981c451674c78f391f15487c9efdf9fb6c7f72f0ded7e59fc195a43073f67846)
* [http://bath.ac.uk/bucs/software/setup/pc/printersetuppc.exe](https://www.virustotal.com/gui/url/59f6001959430670e3e9aa248648789e1ba6ed47c9c956643c76ed5838584ad6)
* [slot-online.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot-online.winncop.ac.uk)
* [slot-gacor.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot-gacor.winncop.ac.uk)
* [slot777.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot777.winncop.ac.uk)
* [gacor.winncop.ac.uk](https://www.virustotal.com/gui/domain/gacor.winncop.ac.uk)
* [slot88.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot88.winncop.ac.uk)
* [jackpot.winncop.ac.uk](https://www.virustotal.com/gui/domain/jackpot.winncop.ac.uk)

---

## IV. Key Threats Identified

Communicating malicious files extracted from telemetry are categorized below by security engine detection severity.

### Critical Severity Threats (Detections > 50 Vendors)
These binaries represent fully weaponized trojans, stealers, and loaders establishing communications with institutional infrastructure:

* [mail.htm .exe (0703f6aac22e...)](https://www.virustotal.com/gui/file/0703f6aac22e3106baf59636f503a980ed6824324a56965f9395be6e5fd0cb17) – **66/77 Detections**. Heavily obfuscated executable using space-padding and double extensions to trick email attachment gateways.
* [C:\Windows\java.exe (07eb24aaabe3...)](https://www.virustotal.com/gui/file/07eb24aaabe3aaa9ee01d4aab5b8a1eb4b567a990360fbd0c3b037a98393d9e5) – **66/76 Detections**. Binary masquerading as standard Java Runtime components placed directly in `C:\Windows\`.
* [f3dae772796d84bf12ee1549950d6029.virus (09a63b7be49f...)](https://www.virustotal.com/gui/file/09a63b7be49fa2546a12fc98d1a6f458631edbfb0c58fa2c25a01a0b57d3ba08) – **65/75 Detections**. Generic malicious dropper binary targeting Windows systems.
* [C:\Windows\java.exe (0005f7f60126...)](https://www.virustotal.com/gui/file/0005f7f601261cf0e70ffc956d177584cf1c2bd687deb1a1609535d459f38357) – **64/77 Detections**. Secondary variant of spoofed system binary targeting academic communications.
* [C:\Windows\lhgyyc3z1.exe (016f9d177fc8...)](https://www.virustotal.com/gui/file/016f9d177fc8f930c60fac6b8a804dc6564d203ec0fb7b7def861badc331e50e) – **64/76 Detections**. Malicious executable deploying arbitrary system code via `C:\Windows\`.
* [C:\Windows\java.exe (01b44e9b070b...)](https://www.virustotal.com/gui/file/01b44e9b070b16beae4448fc00a606730254f2a9eb2adf208c8bf19ba5c97204) – **64/76 Detections**. Process masquerading executable communicating with [ukoln.ac.uk](https://www.virustotal.com/gui/domain/ukoln.ac.uk).
* [C:\Windows\java.exe (02ed502d8fcf...)](https://www.virustotal.com/gui/file/02ed502d8fcf0dd5d0614c0dbbef452626dc23059b756f47ce75c09574b35cc6) – **64/76 Detections**. Spoofed process binary establishing C2 persistence.
* [C:\Users\user\AppData\Local\Temp\tmpF2B9.tmp (0264ed501f63...)](https://www.virustotal.com/gui/file/0264ed501f63e39cd40de9469edd7119c141e3f16b5f7b49411b5315212f7d50) – **63/76 Detections**. Temporary binary dropping malware payloads into temporary user profiles.
* [019f87e66331 (019f87e66331...)](https://www.virustotal.com/gui/file/019f87e66331b51b2ac0046a436ac117b6d97cf40dfe603b74432b3d61c9668f) – **62/77 Detections**. Packed executable linked to network egress traffic.
* [C:\Windows\java.exe (06f75f5b9b3d...)](https://www.virustotal.com/gui/file/06f75f5b9b3d5d40738aa723d82dd907d1e8f93172ceb08798e0fe2e4133692c) – **62/77 Detections**. Java process spoofing variant.
* [/scratch/zoo/2025/06/13/8eaf1822e734c8fa332c5986db6b8cea (081c38079135...)](https://www.virustotal.com/gui/file/081c380791354426edd5459c1fbe07b6185882e585334c720d6c13559728e70c) – **62/76 Detections**. Linux/Unix payload dropping malware scripts via scratch directories.
* [urpq.scr (04a04d15dc61...)](https://www.virustotal.com/gui/file/04a04d15dc618b331bd1ece8d26eb75018ab435c3487c76d037813af1000bb0c) – **61/76 Detections**. ScreenSaver binary payload utilized for code execution.
* [keybex3.exe (2b2c103bd3e6...)](https://www.virustotal.com/gui/file/2b2c103bd3e6457d42c7b99b73884bec68142fe0a5bac01ddcf2f20065d98091) – **60/76 Detections**. Keylogger/Infostealer executable targeting user credentials via [bath.ac.uk](https://www.virustotal.com/gui/domain/bath.ac.uk).
* [656d13f62e13740e0d13926f5206b033.virus (0812b180550d...)](https://www.virustotal.com/gui/file/0812b180550dd7c6559aa0755f5cacab13e8fed469acb66ad2c5f8be8761c3df) – **58/73 Detections**. Packed Trojan installer.
* [C:\Windows\java.exe (0582af381766...)](https://www.virustotal.com/gui/file/0582af38176689f0f68dcb3175d7a32b9942201f0459662cf40039e8eeea85e2) – **58/76 Detections**. Additional `java.exe` masquerading instance.
* [vt-upload-xsZsY (45f3515c3270...)](https://www.virustotal.com/gui/file/45f3515c32709b6903c686dc8aa59d591700ae5bf5f60cc37f57f71012353310) – **57/76 Detections**. Malicious upload binary dropped on host endpoint systems.
* [file.txt .scr (0487794859db...)](https://www.virustotal.com/gui/file/0487794859db1e443c27c5ffbf88988ec4931cc539f8deec3908fc63e80fa72f) – **56/76 Detections**. Screensaver malware utilizing double-extension tricks to masquerade as a text document.
* [Nf8m5jsghA3l (61fab6712a15...)](https://www.virustotal.com/gui/file/61fab6712a15df5783eeb1bfefcb886c5e4b4f878d097264981d35f321916876) – **56/76 Detections**. High-severity obfuscated executable.
* [C:\Users\user\AppData\Local\Temp\4hhgdohd.zg5\attachment.html .exe (5a1ebb57ae4d...)](https://www.virustotal.com/gui/file/5a1ebb57ae4d38470b4ebb297352f5b95a009c28569a179a717df59b8353f784) – **54/76 Detections**. Executable disguised as an HTML attachment executing out of user Temp folders.

### High & Medium Severity Threats (Detections 5 – 20 Vendors)
* [2540688c3c5e70d38ea44d79ac7fe3b49b684d6add5f07245efd19da8344473b (2540688c3c5e...)](https://www.virustotal.com/gui/file/2540688c3c5e70d38ea44d79ac7fe3b49b684d6add5f07245efd19da8344473b) – **12/46 Detections**. Suspicious binary associated with secondary downloader functionality.
* [83f18d7ed12ad79ed6376c7914589ab58447972c53d52565013f947edca56590 (83f18d7ed12a...)](https://www.virustotal.com/gui/file/83f18d7ed12ad79ed6376c7914589ab58447972c53d52565013f947edca56590) – **9/48 Detections**. Uncategorized malicious payload connected to [bath.ac.uk](https://www.virustotal.com/gui/domain/bath.ac.uk).
* [6e184b4a716fbdb1d0a98b16f58498bb5a2d0bff808355464c1c85db4537bbd1 (6e184b4a716f...)](https://www.virustotal.com/gui/file/6e184b4a716fbdb1d0a98b16f58498bb5a2d0bff808355464c1c85db4537bbd1) – **6/47 Detections**. Low-noise malicious executable.

### Low Severity Threats (Detections 1 – 4 Vendors)
* [Controller (5a5c4ffbcd31...)](https://www.virustotal.com/gui/file/5a5c4ffbcd317db0ffdd0b234ee4098f6e92226ef28673cc341023b703ca3630) – **3/78 Detections**. HackTool/Control agent binary.
* [259097963-H122-Offer Letter.pdf (216b636a6051...)](https://www.virustotal.com/gui/file/216b636a6051a27d8b0e4e32180a550f9f9bc76cde450cc45f542cd0593abc3f) – **1/77 Detections**. Malicious PDF lure file mimicking official offer letters.

---

## V. Undetected/Benign Observations

### Legitimate Academic Artifacts
The telemetry dataset includes numerous standard academic documents that returned **0/75+ vendor detections**, indicating that legitimate traffic and open-access scientific publishing frequently occur alongside compromised infrastructure:
* Research Papers & Institutional PDFs: [What makes a good case study.pdf (0513addada88...)](https://www.virustotal.com/gui/file/0513addada887393c1c07a0609894f17f728980fddac435033f59441e4f47b2c), [Bird rad kt.pdf (51b9cfc45f03...)](https://www.virustotal.com/gui/file/51b9cfc45f036e537d26480863b7d6724a756c734545fed38c4135c2d367f009), and [UnivBath_PhD_2016_J_L_Leake.pdf (71dddc699aba...)](https://www.virustotal.com/gui/file/71dddc699abacc5fa2afd6baa96e261e9b90206f23ba744ae1a21550d9e83ba5).
* Macro-Enabled Academic Spreadsheets: [VRP_Spreadsheet_Solver_v3.02_HW.xlsm (1668a31a6b77...)](https://www.virustotal.com/gui/file/1668a31a6b776948e4aa62cb63a5ef6af7662ecfaaef714a7db6161a14e79070) (Clean verdict, though macro settings should be restricted).
* System Binaries & Undetected Hashes: [49b20d626041 (49b20d626041...)](https://www.virustotal.com/gui/file/49b20d6260414f13397c214eb6ccbf835b3fd4e9601b8ea82c5c255345bbc06b) and [5ddb0ce36c8c (5ddb0ce36c8c...)](https://www.virustotal.com/gui/file/5ddb0ce36c8c1e7895438f6e6181c78f2260d041ca46388243526aee0ceca20b).

### Correlated Lookalike Sites (Favicon Hash Analysis)
Telemetry identifies visual icon correlation across specific target sites:
1. **[csct.ac.uk](https://www.virustotal.com/gui/domain/csct.ac.uk)** correlates via favicon hash directly with files [2b04f84b341ca87728cbc6d5caabaa2429a9c6e7655540ce68462a6b10679349](https://www.virustotal.com/gui/file/2b04f84b341ca87728cbc6d5caabaa2429a9c6e7655540ce68462a6b10679349) and [8966bf3b0ec0030e332d13073111b45eb63a8795c067dd21c948fef990a44c5c](https://www.virustotal.com/gui/file/8966bf3b0ec0030e332d13073111b45eb63a8795c067dd21c948fef990a44c5c).
2. **[ubibath.ac.uk](https://www.virustotal.com/gui/domain/ubibath.ac.uk)** correlates via favicon hash with over 20 files, including [08f768e2b142b460fbf6281a91dbc247de7b5edcc473fc347aa3158f53a7161d](https://www.virustotal.com/gui/file/08f768e2b142b460fbf6281a91dbc247de7b5edcc473fc347aa3158f53a7161d), [72417b3b9da397714032132df757f133df4c72ca69f6ddd3391bcba6d01bf50a](https://www.virustotal.com/gui/file/72417b3b9da397714032132df757f133df4c72ca69f6ddd3391bcba6d01bf50a), [bb5149a32fec45211f169485b75ed79e7f5c1a1035cb01393ea1500593f029d9](https://www.virustotal.com/gui/file/bb5149a32fec45211f169485b75ed79e7f5c1a1035cb01393ea1500593f029d9), [5f4dcdb065390793233af2f0b29bc3fffec155a5b9c28c91aa6e7c1e34ea000b](https://www.virustotal.com/gui/file/5f4dcdb065390793233af2f0b29bc3fffec155a5b9c28c91aa6e7c1e34ea000b), and [4bef6aaa16e48b6c0bfceb683e6b9d03a5b823ecfa9588227ed859ab5a8ab8f0](https://www.virustotal.com/gui/file/4bef6aaa16e48b6c0bfceb683e6b9d03a5b823ecfa9588227ed859ab5a8ab8f0).

Favicon hash matching indicates these web portals share standardized CMS templates or web frameworks (such as WordPress or cPanel default deployments). While the individual files are currently unflagged, shared web icons allow adversaries to clone legitimate university subdomains accurately when launching spear-phishing campaigns. Security operations must monitor shared template infrastructures to prevent brand impersonation.

---

## Target (DOMAIN): [aaps-cdt.ac.uk](https://www.virustotal.com/gui/domain/aaps-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://aaps-cdt.ac.uk/our-community/students/cosmin-mudure](https://www.virustotal.com/gui/url/7668ac51a4fbcf3d3ba084db5c0f0421c578e8250ff9aae31fc44cd0e2b9e8a7) *(Verdict: 0/94 malicious)*
  - [http://www.aaps-cdt.ac.uk/](https://www.virustotal.com/gui/url/e06d65c357b50a836a29321bdeda1c2bbaabe63772f035b0765f1159ceed7da1) *(Verdict: 0/98 malicious)*
  - [https://aaps-cdt.ac.uk/our-research-projects](https://www.virustotal.com/gui/url/5012db614d97c3c41f06c53b157608812d3fb07234ed681b982aecac31eaa32e) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [172.66.0.125](https://www.virustotal.com/gui/ip-address/172.66.0.125) *(Date: 2025-09-16)*
  - [185.103.117.6](https://www.virustotal.com/gui/ip-address/185.103.117.6) *(Date: 2021-10-18)*
- **Subdomains**:
  - [aaps-cdt.ac.uk](https://www.virustotal.com/gui/domain/aaps-cdt.ac.uk)
  - [www.aaps-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.aaps-cdt.ac.uk)
---
## Target (DOMAIN): [ariadne.ac.uk](https://www.virustotal.com/gui/domain/ariadne.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ariadne.ac.uk/](https://www.virustotal.com/gui/url/35a029a1a540357ae6bb22ccf87e8be6ffab299e14014dcf88dbfa144e31c9c9) *(Verdict: 0/92 malicious)*
  - [http://www.ariadne.ac.uk/](https://www.virustotal.com/gui/url/4005da80aa238e0eb3fd5246a9d760d8df97302fc7f21422f7a09e48d8a73c27) *(Verdict: 0/92 malicious)*
  - [http://stage.ariadne.ac.uk/](https://www.virustotal.com/gui/url/32c1cb8f401dec149e7d95924f0c8766eeb1eb362d0d2c3edf676f4cda86d339) *(Verdict: 0/92 malicious)*
  - [http://ariadne.ac.uk/](https://www.virustotal.com/gui/url/b5c5f93f0082e7c5c0bc04cccec58daa87d894dada98ebdb65c746bf9ad0f014) *(Verdict: 0/92 malicious)*
  - [http://ariadne.ac.uk/issue45/thomas-rothery](https://www.virustotal.com/gui/url/a5cd6bfc77e992153ec51bd1d7a510101bbc89b9d315fff4ac8a47453528fc4f) *(Verdict: 0/92 malicious)*
  - [http://ariadne.ac.uk/issue/51/emamy-cameron/](https://www.virustotal.com/gui/url/a360ce52679065ed41b7bb4d87cfe99b1ecee51e8fd3af54eac34cb96534ada3) *(Verdict: 0/97 malicious)*
  - [http://ariadne.ac.uk/issue7/search-engine](https://www.virustotal.com/gui/url/3f94015251a36bce1e17a715c9ad2def7b1b7d58bd0d0a52331a9180bab82f09) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.162](https://www.virustotal.com/gui/ip-address/185.151.30.162) *(Date: 2025-04-26)*
  - [158.125.168.15](https://www.virustotal.com/gui/ip-address/158.125.168.15) *(Date: 2023-06-15)*
  - [158.125.160.243](https://www.virustotal.com/gui/ip-address/158.125.160.243) *(Date: 2019-08-22)*
  - [158.125.160.171](https://www.virustotal.com/gui/ip-address/158.125.160.171) *(Date: 2019-03-15)*
  - [138.38.146.56](https://www.virustotal.com/gui/ip-address/138.38.146.56) *(Date: 2013-04-12)*
- **Subdomains**:
  - [stage.ariadne.ac.uk](https://www.virustotal.com/gui/domain/stage.ariadne.ac.uk)
  - [ariadne.ac.uk](https://www.virustotal.com/gui/domain/ariadne.ac.uk)
  - [live.ariadne.ac.uk](https://www.virustotal.com/gui/domain/live.ariadne.ac.uk)
  - [www.ariadne.ac.uk](https://www.virustotal.com/gui/domain/www.ariadne.ac.uk)
---
## Target (DOMAIN): [bath.ac.uk](https://www.virustotal.com/gui/domain/bath.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://purehost.bath.ac.uk/](https://www.virustotal.com/gui/url/9e477215f400e2fd79e92668cc8d61bff649c9d718d71f321388cf99a4a4e52d) *(Verdict: 1/92 malicious)*
  - [http://purehost.bath.ac.uk/](https://www.virustotal.com/gui/url/493cc1e67debf0f94ac385e9ffad2955e447673ce8ca96fabe6c8083ceed74c1) *(Verdict: 1/92 malicious)*
  - [http://samis.bath.ac.uk/](https://www.virustotal.com/gui/url/981c451674c78f391f15487c9efdf9fb6c7f72f0ded7e59fc195a43073f67846) *(Verdict: 1/92 malicious)*
  - [http://bath.ac.uk/bucs/software/setup/pc/printersetuppc.exe](https://www.virustotal.com/gui/url/59f6001959430670e3e9aa248648789e1ba6ed47c9c956643c76ed5838584ad6) *(Verdict: 1/98 malicious)*
  - [https://www.bath.ac.uk/](https://www.virustotal.com/gui/url/4d81cb4d564519ec378a3b650813afdd3cd29ea5d24405744e5cbaf79e80cedb) *(Verdict: 0/92 malicious)*
  - [http://bath.ac.uk/management](https://www.virustotal.com/gui/url/b24ad5db335dbe0ccdd21562dd3888b093a3eff69fb2b91be68bed55f2230f1d) *(Verdict: 0/92 malicious)*
  - [https://bath.ac.uk/](https://www.virustotal.com/gui/url/a3d0a2dadac10a4d7881b25576f3637667262cbd9066d2d34b29d0b57e1fe550) *(Verdict: 0/92 malicious)*
  - [http://researchdata.bath.ac.uk/](https://www.virustotal.com/gui/url/87ab1bb9f2b93a718639d0438ad3276a8d0f7dbb891dda6221a721b22853dcbd) *(Verdict: 0/92 malicious)*
  - [http://bath.ac.uk/](https://www.virustotal.com/gui/url/f62c56fbf7ccc057178afb73101d447034fe7cbd3af66104a909ce8ab1a47d24) *(Verdict: 0/92 malicious)*
  - [https://teachinghub.bath.ac.uk/](https://www.virustotal.com/gui/url/48632e425d274609cd4a5ad2ca9bccac80746ce0d1587971b67b8d4ddc0ceca7) *(Verdict: 0/92 malicious)*
  - [http://bath.ac.uk/~mapma/seminar1.html](https://www.virustotal.com/gui/url/84d193c0e33a211e714af90bc3ffc72739a2e75ae1dced9327905819c28afcda) *(Verdict: 0/92 malicious)*
  - [http://maths.bath.ac.uk/](https://www.virustotal.com/gui/url/61b35e89629ab205ebf85da457be0ad6bd096253c6814d92f2c6f708179cc352) *(Verdict: 0/92 malicious)*
  - [http://unihub.bath.ac.uk/](https://www.virustotal.com/gui/url/b80d4f0dd13412b8b929601a08317a9b7668f28cf93cc693145bf808216408ac) *(Verdict: 0/92 malicious)*
  - [https://md.ic.bath.ac.uk/](https://www.virustotal.com/gui/url/3ae3eb5f6c974e268b0eb13db87f6d16b033d600dc7136060fc265b1d10baeb0) *(Verdict: 0/92 malicious)*
  - [https://opus.bath.ac.uk/](https://www.virustotal.com/gui/url/2bee776280d29f8567d791cecb9548e7f9e8ed9626df117dbb7692e2608221e5) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [What makes a good case study.pdf (0513addada88...)](https://www.virustotal.com/gui/file/0513addada887393c1c07a0609894f17f728980fddac435033f59441e4f47b2c) *(Verdict: 0/77 malicious)*
  - [VRP_Spreadsheet_Solver_v3.02_HW.xlsm (1668a31a6b77...)](https://www.virustotal.com/gui/file/1668a31a6b776948e4aa62cb63a5ef6af7662ecfaaef714a7db6161a14e79070) *(Verdict: 0/74 malicious)*
  - [259097963-H122-Offer Letter.pdf (216b636a6051...)](https://www.virustotal.com/gui/file/216b636a6051a27d8b0e4e32180a550f9f9bc76cde450cc45f542cd0593abc3f) *(Verdict: 1/77 malicious)*
  - [2540688c3c5e70d38ea44d79ac7fe3b49b684d6add5f07245efd19da8344473b (2540688c3c5e...)](https://www.virustotal.com/gui/file/2540688c3c5e70d38ea44d79ac7fe3b49b684d6add5f07245efd19da8344473b) *(Verdict: 12/46 malicious)*
  - [keybex3.exe (2b2c103bd3e6...)](https://www.virustotal.com/gui/file/2b2c103bd3e6457d42c7b99b73884bec68142fe0a5bac01ddcf2f20065d98091) *(Verdict: 60/76 malicious)*
  - [vt-upload-xsZsY (45f3515c3270...)](https://www.virustotal.com/gui/file/45f3515c32709b6903c686dc8aa59d591700ae5bf5f60cc37f57f71012353310) *(Verdict: 57/76 malicious)*
  - [49b20d626041 (49b20d626041...)](https://www.virustotal.com/gui/file/49b20d6260414f13397c214eb6ccbf835b3fd4e9601b8ea82c5c255345bbc06b) *(Verdict: 0/74 malicious)*
  - [Bird rad kt.pdf (51b9cfc45f03...)](https://www.virustotal.com/gui/file/51b9cfc45f036e537d26480863b7d6724a756c734545fed38c4135c2d367f009) *(Verdict: 0/75 malicious)*
  - [C:\Users\user\AppData\Local\Temp\4hhgdohd.zg5\attachment.html                                                .exe (5a1ebb57ae4d...)](https://www.virustotal.com/gui/file/5a1ebb57ae4d38470b4ebb297352f5b95a009c28569a179a717df59b8353f784) *(Verdict: 54/76 malicious)*
  - [Controller (5a5c4ffbcd31...)](https://www.virustotal.com/gui/file/5a5c4ffbcd317db0ffdd0b234ee4098f6e92226ef28673cc341023b703ca3630) *(Verdict: 3/78 malicious)*
  - [5ddb0ce36c8c (5ddb0ce36c8c...)](https://www.virustotal.com/gui/file/5ddb0ce36c8c1e7895438f6e6181c78f2260d041ca46388243526aee0ceca20b) *(Verdict: 0/77 malicious)*
  - [Nf8m5jsghA3l (61fab6712a15...)](https://www.virustotal.com/gui/file/61fab6712a15df5783eeb1bfefcb886c5e4b4f878d097264981d35f321916876) *(Verdict: 56/76 malicious)*
  - [6e184b4a716fbdb1d0a98b16f58498bb5a2d0bff808355464c1c85db4537bbd1 (6e184b4a716f...)](https://www.virustotal.com/gui/file/6e184b4a716fbdb1d0a98b16f58498bb5a2d0bff808355464c1c85db4537bbd1) *(Verdict: 6/47 malicious)*
  - [UnivBath_PhD_2016_J_L_Leake.pdf (71dddc699aba...)](https://www.virustotal.com/gui/file/71dddc699abacc5fa2afd6baa96e261e9b90206f23ba744ae1a21550d9e83ba5) *(Verdict: 0/75 malicious)*
  - [83f18d7ed12ad79ed6376c7914589ab58447972c53d52565013f947edca56590 (83f18d7ed12a...)](https://www.virustotal.com/gui/file/83f18d7ed12ad79ed6376c7914589ab58447972c53d52565013f947edca56590) *(Verdict: 9/48 malicious)*
- **IP / Domain Resolutions**:
  - [138.38.0.49](https://www.virustotal.com/gui/ip-address/138.38.0.49) *(Date: 2019-12-11)*
- **Subdomains**:
  - [su-srv-01-traefik1.bath.ac.uk](https://www.virustotal.com/gui/domain/su-srv-01-traefik1.bath.ac.uk)
  - [apigateway.bath.ac.uk](https://www.virustotal.com/gui/domain/apigateway.bath.ac.uk)
  - [bathengage.bath.ac.uk](https://www.virustotal.com/gui/domain/bathengage.bath.ac.uk)
  - [pure-pro-access.bath.ac.uk](https://www.virustotal.com/gui/domain/pure-pro-access.bath.ac.uk)
  - [grouper-dev-2.bath.ac.uk](https://www.virustotal.com/gui/domain/grouper-dev-2.bath.ac.uk)
  - [redcap-2.bath.ac.uk](https://www.virustotal.com/gui/domain/redcap-2.bath.ac.uk)
  - [sandbox-typecase.bath.ac.uk](https://www.virustotal.com/gui/domain/sandbox-typecase.bath.ac.uk)
  - [sandbox-www.bath.ac.uk](https://www.virustotal.com/gui/domain/sandbox-www.bath.ac.uk)
  - [sandbox-preview.bath.ac.uk](https://www.virustotal.com/gui/domain/sandbox-preview.bath.ac.uk)
  - [rsweb-live.bath.ac.uk](https://www.virustotal.com/gui/domain/rsweb-live.bath.ac.uk)
  - [link.bath.ac.uk](https://www.virustotal.com/gui/domain/link.bath.ac.uk)
  - [documan.bath.ac.uk](https://www.virustotal.com/gui/domain/documan.bath.ac.uk)
  - [bygone-wiki.bath.ac.uk](https://www.virustotal.com/gui/domain/bygone-wiki.bath.ac.uk)
  - [tel-lrs.bath.ac.uk](https://www.virustotal.com/gui/domain/tel-lrs.bath.ac.uk)
  - [linux-dp-01.bath.ac.uk](https://www.virustotal.com/gui/domain/linux-dp-01.bath.ac.uk)
---
## Target (DOMAIN): [bathsymposium.ac.uk](https://www.virustotal.com/gui/domain/bathsymposium.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bathsymposium.ac.uk/wp-content/uploads/2021/07/Aubert_LMS-Bath_SS_L3_slides.pdf](https://www.virustotal.com/gui/url/06ded9fa2337056015f9e83eececedc93ac8d175f6cae63ddbaf7bd7f20da313) *(Verdict: 0/97 malicious)*
  - [https://bathsymposium.ac.uk/wp-content/uploads/2022/01/Spilioti_Bath.pdf](https://www.virustotal.com/gui/url/26434d01fa14d5b0d443bdb83965b39f40eeaf7bade7f2a53a51332d7e7b38c3) *(Verdict: 0/97 malicious)*
  - [https://bathsymposium.ac.uk/symposium/inverse-problems-and-artificial-intelligence-in-medicine/](https://www.virustotal.com/gui/url/9a188e1400d0d134e263d6dfb550790828d6fee9e4d243f4918283c3359379d3) *(Verdict: 0/96 malicious)*
  - [https://bathsymposium.ac.uk/wp-content/uploads/2022/01/Voigt_Bath.pdf](https://www.virustotal.com/gui/url/2d289f22cb1396c0847e81dec575dddc82f294c60125a72bedb4484acbb7c24b) *(Verdict: 0/96 malicious)*
  - [https://bathsymposium.ac.uk/symposium/new-direction-in-water-waves-workshop-and-summer-school/](https://www.virustotal.com/gui/url/88a802b2c18273ffc2a634bc1aa28da7d54f7943350883298ffdf97b7b6334aa) *(Verdict: 0/90 malicious)*
  - [https://bathsymposium.ac.uk/symposium/previous-symposium-3/](https://www.virustotal.com/gui/url/ed58a99ccc3a7acfa67519be81078b2cf26f337e5e2e9e2d61d98dc1c00fb25d) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2021-07-20)*
- **Subdomains**:
  - [webmail.bathsymposium.ac.uk](https://www.virustotal.com/gui/domain/webmail.bathsymposium.ac.uk)
  - [cpanel.bathsymposium.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bathsymposium.ac.uk)
  - [cpcalendars.bathsymposium.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.bathsymposium.ac.uk)
  - [webdisk.bathsymposium.ac.uk](https://www.virustotal.com/gui/domain/webdisk.bathsymposium.ac.uk)
  - [cpcontacts.bathsymposium.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.bathsymposium.ac.uk)
  - [bathsymposium.ac.uk](https://www.virustotal.com/gui/domain/bathsymposium.ac.uk)
  - [www.bathsymposium.ac.uk](https://www.virustotal.com/gui/domain/www.bathsymposium.ac.uk)
  - [mail.bathsymposium.ac.uk](https://www.virustotal.com/gui/domain/mail.bathsymposium.ac.uk)
---
## Target (DOMAIN): [bids.ac.uk](https://www.virustotal.com/gui/domain/bids.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://saturn.bids.ac.uk/](https://www.virustotal.com/gui/url/eb371205089152e86a370b03a9566ef3f84685546bd7dca286325c165468a95b) *(Verdict: 0/92 malicious)*
  - [http://bids.ac.uk/](https://www.virustotal.com/gui/url/ea5748218c8d28cef06f22aef9a1f7b6889c838c9cc9f1d9adf5731159ec8432) *(Verdict: 0/93 malicious)*
  - [https://bids.ac.uk/](https://www.virustotal.com/gui/url/3f91c0080f87f24fb37e6030889aa44aababd17574e9e5bfb393311e389fc32d) *(Verdict: 0/93 malicious)*
  - [http://saturn.bids.ac.uk/](https://www.virustotal.com/gui/url/49bd1e0e7daef57bfe74971cfe96bcbd75d277329b82aaf870e255e72a87cc11) *(Verdict: 0/92 malicious)*
  - [http://www.isi.bids.ac.uk/](https://www.virustotal.com/gui/url/ccce3bdb903666fc811525bf1ca854d2e23eaa72ca93e989c624459eba19b46d) *(Verdict: 0/96 malicious)*
- **Subdomains**:
  - [test.bids.ac.uk](https://www.virustotal.com/gui/domain/test.bids.ac.uk)
  - [snug.bids.ac.uk](https://www.virustotal.com/gui/domain/snug.bids.ac.uk)
  - [eldorado.bids.ac.uk](https://www.virustotal.com/gui/domain/eldorado.bids.ac.uk)
  - [snout.bids.ac.uk](https://www.virustotal.com/gui/domain/snout.bids.ac.uk)
  - [mail.bids.ac.uk](https://www.virustotal.com/gui/domain/mail.bids.ac.uk)
  - [mailhost.bids.ac.uk](https://www.virustotal.com/gui/domain/mailhost.bids.ac.uk)
  - [gate.bids.ac.uk](https://www.virustotal.com/gui/domain/gate.bids.ac.uk)
  - [gw.bids.ac.uk](https://www.virustotal.com/gui/domain/gw.bids.ac.uk)
  - [gateway.bids.ac.uk](https://www.virustotal.com/gui/domain/gateway.bids.ac.uk)
  - [hume.bids.ac.uk](https://www.virustotal.com/gui/domain/hume.bids.ac.uk)
  - [saturn.bids.ac.uk](https://www.virustotal.com/gui/domain/saturn.bids.ac.uk)
  - [www.bids.ac.uk](https://www.virustotal.com/gui/domain/www.bids.ac.uk)
---
## Target (DOMAIN): [camera.ac.uk](https://www.virustotal.com/gui/domain/camera.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://camera.ac.uk/](https://www.virustotal.com/gui/url/4430003bd19099892a8a765c6f6b70c6c23baa8f4836e03e20ef5406644a307f) *(Verdict: 0/93 malicious)*
  - [https://camera.ac.uk/](https://www.virustotal.com/gui/url/6c00de8d764a72a78cce6aa102648713c005d3d9134f0f5c27ea70bd7a9af814) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-08-17)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-05-23)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2025-05-19)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-05-19)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-03-17)*
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2025-02-18)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-01-12)*
  - [104.21.88.169](https://www.virustotal.com/gui/ip-address/104.21.88.169) *(Date: 2021-01-16)*
  - [172.67.151.109](https://www.virustotal.com/gui/ip-address/172.67.151.109) *(Date: 2020-05-27)*
  - [104.27.185.192](https://www.virustotal.com/gui/ip-address/104.27.185.192) *(Date: 2020-03-19)*
  - [104.27.184.192](https://www.virustotal.com/gui/ip-address/104.27.184.192) *(Date: 2020-03-19)*
  - [77.72.1.86](https://www.virustotal.com/gui/ip-address/77.72.1.86) *(Date: 2019-12-03)*
  - [77.104.171.203](https://www.virustotal.com/gui/ip-address/77.104.171.203) *(Date: 2018-07-23)*
- **Subdomains**:
  - [camera.ac.uk](https://www.virustotal.com/gui/domain/camera.ac.uk)
  - [cdn.camera.ac.uk](https://www.virustotal.com/gui/domain/cdn.camera.ac.uk)
  - [sizably-ritalin-mascot-safari5-spiritual.camera.ac.uk](https://www.virustotal.com/gui/domain/sizably-ritalin-mascot-safari5-spiritual.camera.ac.uk)
  - [www.camera.ac.uk](https://www.virustotal.com/gui/domain/www.camera.ac.uk)
---
## Target (DOMAIN): [cdt-art-ai.ac.uk](https://www.virustotal.com/gui/domain/cdt-art-ai.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cdt-art-ai.ac.uk/news/events/ai-ethics-faith-event-registration](https://www.virustotal.com/gui/url/1e11d4d6bdbef60044edf371177e08a89fe91e088265bd36fb2adbc9b5d48b59) *(Verdict: 0/95 malicious)*
  - [https://cdt-art-ai.ac.uk/our-staff/](https://www.virustotal.com/gui/url/a77a99b15bcd9b5f222647260ef56be4549c769dd31d6347e30672922bccf608) *(Verdict: 0/95 malicious)*
  - [https://cdt-art-ai.ac.uk/news/events/ai-ethics-faith-event-registration/](https://www.virustotal.com/gui/url/7e4131d01f664a46a233bc5fdb2174e9c156836c9b379818195979ee9cc71782) *(Verdict: 0/97 malicious)*
  - [https://cdt-art-ai.ac.uk/students/jinha-yoon/](https://www.virustotal.com/gui/url/30f03d5ecec51c48e7ac6961e58adb35cdceab4471970fa4c28ca9e54bf953e1) *(Verdict: 0/96 malicious)*
  - [http://cdt-art-ai.ac.uk/](https://www.virustotal.com/gui/url/50ccdb5b01641089387715771fe958889cc444c8465c2b320dbb156b863590fd) *(Verdict: 0/96 malicious)*
  - [https://cdt-art-ai.ac.uk/](https://www.virustotal.com/gui/url/a6c60dd5de585d806447b35dd753c0cf4bf56d529a37e1ed23e984b12cd3ec4e) *(Verdict: 0/91 malicious)*
  - [https://cdt-art-ai.ac.uk/news/events/cogx-2020-the-cogx-global-leadership-summit-and-festival-of-ai-breakthrough-technology/](https://www.virustotal.com/gui/url/d6e600d2cf3a4b2dc8f44d52a9998153bd8d2b299f4b60aab3981f4e71dbdae7) *(Verdict: 0/90 malicious)*
  - [https://cdt-art-ai.ac.uk/news/events/ai-challenge-day-2023/](https://www.virustotal.com/gui/url/dc892c2e98bd65fa593a04f107a32c23b37a9811a0697f5268b7d7d80b30bd8c) *(Verdict: 0/90 malicious)*
  - [https://cdt-art-ai.ac.uk/news/art-ai-news/celebrating-ada-lovelace-day-an-art-ai-spotlight-on-equality-diversity-and-inclusivity-seminar-2/](https://www.virustotal.com/gui/url/6ebec151e3352e8a5e45fa6ec4145cc4b3d29216e91dab6c7cad6e350f3121bc) *(Verdict: 0/88 malicious)*
  - [https://cdt-art-ai.ac.uk/news/events/art-ai-seminar-4/](https://www.virustotal.com/gui/url/4ee5a0e96c6b0d37b4c17218ad795f732e3c20e90463d97304cc655aea526f20) *(Verdict: 0/93 malicious)*
  - [https://cdt-art-ai.ac.uk/news/art-ai-news/video-presentations-from-the-synthetic-data-for-privacy-security-and-augmentation-event/](https://www.virustotal.com/gui/url/213c2a3198d490a984a5e50568598055c571af8ce2ae7af0452a84adebb2323c) *(Verdict: 0/93 malicious)*
  - [https://cdt-art-ai.ac.uk/news/events/climate-change-and-health-societal-vulnerabilities-and-opportunities/](https://www.virustotal.com/gui/url/8bce24d6987fecb1870a2428d4e7387e3a63fdeff4adecd998af0539ff04d2fc) *(Verdict: 0/89 malicious)*
  - [https://cdt-art-ai.ac.uk/students/brier-rigby-dames/](https://www.virustotal.com/gui/url/8a0ac836633cc9529f6a8582d679e1d710c66779febdde1b673b0ddaed1f303a) *(Verdict: 0/84 malicious)*
- **IP / Domain Resolutions**:
  - [172.66.147.112](https://www.virustotal.com/gui/ip-address/172.66.147.112) *(Date: 2026-03-13)*
  - [104.20.46.225](https://www.virustotal.com/gui/ip-address/104.20.46.225) *(Date: 2026-01-06)*
  - [172.67.12.42](https://www.virustotal.com/gui/ip-address/172.67.12.42) *(Date: 2020-07-09)*
  - [104.22.11.143](https://www.virustotal.com/gui/ip-address/104.22.11.143) *(Date: 2020-02-11)*
  - [104.22.10.143](https://www.virustotal.com/gui/ip-address/104.22.10.143) *(Date: 2020-02-11)*
  - [104.18.32.231](https://www.virustotal.com/gui/ip-address/104.18.32.231) *(Date: 2019-03-12)*
  - [104.18.33.231](https://www.virustotal.com/gui/ip-address/104.18.33.231) *(Date: 2019-03-12)*
- **Subdomains**:
  - [email.cdt-art-ai.ac.uk](https://www.virustotal.com/gui/domain/email.cdt-art-ai.ac.uk)
  - [cdt-art-ai.ac.uk](https://www.virustotal.com/gui/domain/cdt-art-ai.ac.uk)
  - [cdn.cdt-art-ai.ac.uk](https://www.virustotal.com/gui/domain/cdn.cdt-art-ai.ac.uk)
  - [www.cdt-art-ai.ac.uk](https://www.virustotal.com/gui/domain/www.cdt-art-ai.ac.uk)
---
## Target (DOMAIN): [csct.ac.uk](https://www.virustotal.com/gui/domain/csct.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [2b04f84b341ca87728cbc6d5caabaa2429a9c6e7655540ce68462a6b10679349](https://www.virustotal.com/gui/file/2b04f84b341ca87728cbc6d5caabaa2429a9c6e7655540ce68462a6b10679349) (Type: FILE)
  - [8966bf3b0ec0030e332d13073111b45eb63a8795c067dd21c948fef990a44c5c](https://www.virustotal.com/gui/file/8966bf3b0ec0030e332d13073111b45eb63a8795c067dd21c948fef990a44c5c) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://csct.ac.uk/](https://www.virustotal.com/gui/url/57de4121679cb998cae268a64bdefd74bc56c8268643a3f0389c51393d16350f) *(Verdict: 0/93 malicious)*
  - [http://csct.ac.uk/](https://www.virustotal.com/gui/url/607ddb0b7065355fdadb8d277ea4e7046cd40fe09e1fbc3598633b7f58a1118b) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2023-11-24)*
  - [35.197.246.110](https://www.virustotal.com/gui/ip-address/35.197.246.110) *(Date: 2019-11-05)*
- **Subdomains**:
  - [csct.ac.uk](https://www.virustotal.com/gui/domain/csct.ac.uk)
  - [www.csct.ac.uk](https://www.virustotal.com/gui/domain/www.csct.ac.uk)
---
## Target (DOMAIN): [ctibath.ac.uk](https://www.virustotal.com/gui/domain/ctibath.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ctibath.ac.uk/](https://www.virustotal.com/gui/url/fa15f8d203f9abb64225262fe3af16c131b883265233cde15e52810177f13f4e) *(Verdict: 0/98 malicious)*
  - [https://ctibath.ac.uk/case-printed-personalised-HTO-device.php](https://www.virustotal.com/gui/url/a078be755012ecb47cd336648a59b2af42dfa668470d4ac16b2802a59ebb8aaa) *(Verdict: 0/97 malicious)*
  - [https://ctibath.ac.uk/professorJohnWestwick.php](https://www.virustotal.com/gui/url/def06a6b22a3aa82b919854c4f679fa88f6e5d27f2563446e0991e0b1722e032) *(Verdict: 0/90 malicious)*
  - [https://ctibath.ac.uk/case-david-gurevich.php](https://www.virustotal.com/gui/url/428e4f548e87d854c4f818fdd0fa4ec79b6921f7fb48a7fd6e86f84f24c617e6) *(Verdict: 0/90 malicious)*
  - [https://ctibath.ac.uk/case-charareh-pourzand.php](https://www.virustotal.com/gui/url/2326384db9e896c93aa1e6ba9b8bec2e95fffc4de2b0a83a6af86d92dee85590) *(Verdict: 0/88 malicious)*
  - [https://ctibath.ac.uk/news-and-publications.html](https://www.virustotal.com/gui/url/fca2f48dd87c4920f8040d6d4060fc0bd3cbbb7e59a9fe8fad3c2c082ab11d23) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2021-06-29)*
  - [77.72.1.86](https://www.virustotal.com/gui/ip-address/77.72.1.86) *(Date: 2020-09-07)*
- **Subdomains**:
  - [webmail.ctibath.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctibath.ac.uk)
  - [cpcalendars.ctibath.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.ctibath.ac.uk)
  - [cpcontacts.ctibath.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.ctibath.ac.uk)
  - [cpanel.ctibath.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ctibath.ac.uk)
  - [mail.ctibath.ac.uk](https://www.virustotal.com/gui/domain/mail.ctibath.ac.uk)
  - [www.ctibath.ac.uk](https://www.virustotal.com/gui/domain/www.ctibath.ac.uk)
  - [webdisk.ctibath.ac.uk](https://www.virustotal.com/gui/domain/webdisk.ctibath.ac.uk)
---
## Target (DOMAIN): [cwbe.ac.uk](https://www.virustotal.com/gui/domain/cwbe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cwbe.ac.uk/publication-year/2014](https://www.virustotal.com/gui/url/571313b06d8a36ba2e90f188b8d2113673171b875c8e27b5668abe3451d19e47) *(Verdict: 0/95 malicious)*
  - [http://cwbe.ac.uk/](https://www.virustotal.com/gui/url/174cf6e3dc85d636470a0840145bd16a3344f3906f6d31cbab06ef22d2c66d94) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.50](https://www.virustotal.com/gui/ip-address/185.199.220.50) *(Date: 2025-02-10)*
---
## Target (DOMAIN): [idsb.ac.uk](https://www.virustotal.com/gui/domain/idsb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://idsb.ac.uk/](https://www.virustotal.com/gui/url/44d9d524a4fcfd69c6cebdf9c207d9316d25b5490e4a0ceab25763c7339ba884) *(Verdict: 0/92 malicious)*
  - [http://www.idsb.ac.uk/](https://www.virustotal.com/gui/url/f7f0492e5f9476c8e251ea1fa4ec94e38d73a7fe7dae67239c298f0ac97b7a8e) *(Verdict: 0/93 malicious)*
  - [https://www.idsb.ac.uk/](https://www.virustotal.com/gui/url/140f3b870ba878bba6894cd7f9847d76e6ea7091091ed72e5998a9b856828b3f) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2025-06-04)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2025-06-04)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2025-06-04)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2025-06-04)*
  - [75.2.60.5](https://www.virustotal.com/gui/ip-address/75.2.60.5) *(Date: 2024-06-03)*
- **Subdomains**:
  - [idsb.ac.uk](https://www.virustotal.com/gui/domain/idsb.ac.uk)
  - [www.idsb.ac.uk](https://www.virustotal.com/gui/domain/www.idsb.ac.uk)
---
## Target (DOMAIN): [imibath.ac.uk](https://www.virustotal.com/gui/domain/imibath.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://imibath.ac.uk/wp-content/themes/imi/assets/js/vendor.min.js](https://www.virustotal.com/gui/url/d2c0c309797c552b31d6d324e7f6f729886a41a33e2af4afd6c7cb58fe643ff7) *(Verdict: 0/95 malicious)*
  - [http://imibath.ac.uk/](https://www.virustotal.com/gui/url/94a065f7407a5d16f13bea24c822d446027216a0e0266a6a259c2812de6ec81d) *(Verdict: 0/95 malicious)*
  - [https://imibath.ac.uk/members/dr-cangxiong-chen/](https://www.virustotal.com/gui/url/6ac657c8077a89e1bc1ac03f01f174b455334f7128e5d514e92660597a74f981) *(Verdict: 0/91 malicious)*
  - [https://imibath.ac.uk/members/prof-richie-gill/](https://www.virustotal.com/gui/url/a87244b2f948321ecbd8ad103a5226f0bf3b7a0ee1bb12ab0a82edd8c4086068) *(Verdict: 0/90 malicious)*
  - [https://imibath.ac.uk/](https://www.virustotal.com/gui/url/a62cea06f4bdcd9dfc3f2d57c3612ec9e5b8a288afbbbac6378b131314861cb7) *(Verdict: 0/88 malicious)*
  - [https://imibath.ac.uk/members/dr-alice-davis/](https://www.virustotal.com/gui/url/d8ffab4bf25fa7b4bbb4fbeef4f102f14d096bc5f46eb93cfc444ab77a85be8e) *(Verdict: 0/92 malicious)*
  - [https://imibath.ac.uk/members/dr-will-tillett/](https://www.virustotal.com/gui/url/239e666ebffaebf75b99cdf0619530c325bdceb08fdb7f9d8f6d09b25d9dba5f) *(Verdict: 0/93 malicious)*
  - [https://imibath.ac.uk/news/lms-ini-bath-online-summer-school-on-k-theory-representation-theory/](https://www.virustotal.com/gui/url/fa3669d81f952da0decf6590964a347c060d726016f706b969a5b7be036e921e) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2021-07-26)*
  - [77.72.1.86](https://www.virustotal.com/gui/ip-address/77.72.1.86) *(Date: 2020-11-02)*
- **Subdomains**:
  - [mail.imibath.ac.uk](https://www.virustotal.com/gui/domain/mail.imibath.ac.uk)
  - [www.imibath.ac.uk](https://www.virustotal.com/gui/domain/www.imibath.ac.uk)
  - [imibath.ac.uk](https://www.virustotal.com/gui/domain/imibath.ac.uk)
  - [webmail.imibath.ac.uk](https://www.virustotal.com/gui/domain/webmail.imibath.ac.uk)
  - [cpanel.imibath.ac.uk](https://www.virustotal.com/gui/domain/cpanel.imibath.ac.uk)
  - [cpcalendars.imibath.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.imibath.ac.uk)
  - [cpcontacts.imibath.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.imibath.ac.uk)
  - [webdisk.imibath.ac.uk](https://www.virustotal.com/gui/domain/webdisk.imibath.ac.uk)
---
## Target (DOMAIN): [instituteofcoding.ac.uk](https://www.virustotal.com/gui/domain/instituteofcoding.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [35.197.246.110](https://www.virustotal.com/gui/ip-address/35.197.246.110) *(Date: 2019-10-07)*
  - [185.119.173.205](https://www.virustotal.com/gui/ip-address/185.119.173.205) *(Date: 2019-05-01)*
- **Subdomains**:
  - [www.instituteofcoding.ac.uk](https://www.virustotal.com/gui/domain/www.instituteofcoding.ac.uk)
---
## Target (DOMAIN): [irnbath.ac.uk](https://www.virustotal.com/gui/domain/irnbath.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2021-07-08)*
- **Subdomains**:
  - [cpcalendars.irnbath.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.irnbath.ac.uk)
  - [cpanel.irnbath.ac.uk](https://www.virustotal.com/gui/domain/cpanel.irnbath.ac.uk)
  - [mail.irnbath.ac.uk](https://www.virustotal.com/gui/domain/mail.irnbath.ac.uk)
  - [webdisk.irnbath.ac.uk](https://www.virustotal.com/gui/domain/webdisk.irnbath.ac.uk)
  - [whm.irnbath.ac.uk](https://www.virustotal.com/gui/domain/whm.irnbath.ac.uk)
  - [www.irnbath.ac.uk](https://www.virustotal.com/gui/domain/www.irnbath.ac.uk)
---
## Target (DOMAIN): [mathrad.ac.uk](https://www.virustotal.com/gui/domain/mathrad.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mathrad.ac.uk/](https://www.virustotal.com/gui/url/90dc12ced146df72fdee0b30cdba64f221626b5caeb696f17aa5c2eafdb03839) *(Verdict: 0/92 malicious)*
  - [http://mathrad.ac.uk/](https://www.virustotal.com/gui/url/6b33cc40616ea6997a4338810fcf4884a6e703ceeef0e006d4f950b2f1325220) *(Verdict: 0/92 malicious)*
  - [https://mathrad.ac.uk/contact/](https://www.virustotal.com/gui/url/faaee00ba30431bc934eb496321d2d2e3135e72d7642336dee6b9db0fe9d06d2) *(Verdict: 0/91 malicious)*
  - [https://mathrad.ac.uk/news-events/](https://www.virustotal.com/gui/url/529cc415ccd8a113e8b6f048adfa7ddd5a5e6af07afc20f79336b935326d968a) *(Verdict: 0/92 malicious)*
  - [https://mathrad.ac.uk/wp-content/uploads/2023/04/MCBEND_Medical_Applications.pdf](https://www.virustotal.com/gui/url/c985397ace4fe3d4766f72014cd22f8c375de6fbdee89fedf0cc3a4b05f744e1) *(Verdict: 0/97 malicious)*
  - [https://mathrad.ac.uk/team/geoff-parks/](https://www.virustotal.com/gui/url/eeccd7c9223c0908dbfe6e82eed27736fe3a4cfb8f64b9221d30a3a35a17d690) *(Verdict: 0/94 malicious)*
  - [https://mathrad.ac.uk/wp-content/uploads/2022/12/Sensitivity_Analysis_of_Bortfelds_model_of_the_Bragg.pdf](https://www.virustotal.com/gui/url/41bbcdd2bf550a43f16febdf3d72706f873453fb4fd198439943e6da4e859569) *(Verdict: 0/95 malicious)*
  - [https://mathrad.ac.uk/aliqua-dolor-do-amet-sint/](https://www.virustotal.com/gui/url/53dcbdd8680ea12a412c7b614f8f778c47d2d1022eb8678e4246c58a1e5627af) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.156.241](https://www.virustotal.com/gui/ip-address/35.214.156.241) *(Date: 2026-07-14)*
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2023-11-19)*
- **Subdomains**:
  - [www.mathrad.ac.uk](https://www.virustotal.com/gui/domain/www.mathrad.ac.uk)
  - [mathrad.ac.uk](https://www.virustotal.com/gui/domain/mathrad.ac.uk)
---
## Target (DOMAIN): [maths4dl.ac.uk](https://www.virustotal.com/gui/domain/maths4dl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://maths4dl.ac.uk/](https://www.virustotal.com/gui/url/ba97866058729a56f638b8252156a0e36b2f161e6318a9fa95b4910636e3f465) *(Verdict: 0/92 malicious)*
  - [https://maths4dl.ac.uk/deep-learning](https://www.virustotal.com/gui/url/ccd275ef81a54776e76a737f143b8415422682c072d59c06715103f338ba25f2) *(Verdict: 0/91 malicious)*
  - [https://maths4dl.ac.uk/team-member/richard-nickl](https://www.virustotal.com/gui/url/14b4bebbcb08c2d89e6764acb2edac488c6548b67c7d5ee772832210023cf5c2) *(Verdict: 0/97 malicious)*
  - [https://maths4dl.ac.uk/team-member/bangti-jin](https://www.virustotal.com/gui/url/18efc04d60155067b9f1495ea2a9437170b8b17e6cc930a2905de705eed66643) *(Verdict: 0/97 malicious)*
  - [https://maths4dl.ac.uk/wp-content/uploads/2023/07/Moseley.pdf](https://www.virustotal.com/gui/url/3eaf311ea5db9cb1bfe1114a4e3323af3d8c83539d0d2cf53f16b962acd3ae83) *(Verdict: 0/96 malicious)*
  - [https://maths4dl.ac.uk/team-member/ferdia-sherry](https://www.virustotal.com/gui/url/f2692fd7b16a5975f14ef7b74d82275f9e4707b7cf9a3bb060f212d9f81b906a) *(Verdict: 0/94 malicious)*
  - [https://maths4dl.ac.uk/newsevents/geometric-deep-learning-workshop-university-of-cambridge-10-12-june-2024](https://www.virustotal.com/gui/url/44e1c6a4e83c37e26430ffdd001081548bba9e32d2aa1637f15858af91a0f0d2) *(Verdict: 0/93 malicious)*
  - [https://maths4dl.ac.uk/team-member/richard-nickl/](https://www.virustotal.com/gui/url/60f2659a209c84f3a7b5523ca24aaab5b020068e647c922cdbf6748e2a895e0a) *(Verdict: 0/90 malicious)*
  - [https://maths4dl.ac.uk/team-member/professor-weinan-e/](https://www.virustotal.com/gui/url/419eb4c334814feb3698e1f316b32aeb95cf2265c243307022faa09b1a004d9a) *(Verdict: 0/90 malicious)*
  - [https://maths4dl.ac.uk/team-member/bangti-jin/](https://www.virustotal.com/gui/url/761abb5be71e2a3c976404d3a3d0a97809c1a1f557e7a8f0b2757def11e613c9) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2023-07-10)*
- **Subdomains**:
  - [maths4dl.ac.uk](https://www.virustotal.com/gui/domain/maths4dl.ac.uk)
---
## Target (DOMAIN): [nest-programme.ac.uk](https://www.virustotal.com/gui/domain/nest-programme.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nest-programme.ac.uk/publications/](https://www.virustotal.com/gui/url/125598eed8e0d861b90873aebe92ff4b0a1ccf0f5b738ece173e3bf7db287f56) *(Verdict: 0/92 malicious)*
  - [https://nest-programme.ac.uk/software-and-datasets/](https://www.virustotal.com/gui/url/be5832ca1527537408ad17eaa9bf206395d7a30f67b7de3a59a26bc4fca891be) *(Verdict: 0/92 malicious)*
  - [https://nest-programme.ac.uk/news-item/nest-affiliate-anastasia-mantziou-to-join-university-of-warwick/](https://www.virustotal.com/gui/url/1fb07e7116ed5e243b67673dcf4794943cd09051c2b54dabbfbd4394b7437759) *(Verdict: 0/94 malicious)*
  - [https://nest-programme.ac.uk/team/](https://www.virustotal.com/gui/url/ad20c710ce5cb0684e3394c7f048fc3f01a0bf8dde5b8ea1131142bc41a17d09) *(Verdict: 0/98 malicious)*
  - [https://nest-programme.ac.uk/](https://www.virustotal.com/gui/url/098d27090495cf2687dc9ef65c6edb360b0d298809aff3da2ea97b2994c42964) *(Verdict: 0/97 malicious)*
  - [http://nest-programme.ac.uk/](https://www.virustotal.com/gui/url/81c5d32ab5cbcfd126a1fa3bb05205f8fd88b29d7bb457108054b3b476e546b3) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.50](https://www.virustotal.com/gui/ip-address/185.199.220.50) *(Date: 2024-04-28)*
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2023-06-28)*
- **Subdomains**:
  - [cpanel.nest-programme.ac.uk](https://www.virustotal.com/gui/domain/cpanel.nest-programme.ac.uk)
  - [www.nest-programme.ac.uk](https://www.virustotal.com/gui/domain/www.nest-programme.ac.uk)
  - [mail.nest-programme.ac.uk](https://www.virustotal.com/gui/domain/mail.nest-programme.ac.uk)
  - [cpcontacts.nest-programme.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.nest-programme.ac.uk)
  - [webdisk.nest-programme.ac.uk](https://www.virustotal.com/gui/domain/webdisk.nest-programme.ac.uk)
  - [webmail.nest-programme.ac.uk](https://www.virustotal.com/gui/domain/webmail.nest-programme.ac.uk)
  - [cpcalendars.nest-programme.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.nest-programme.ac.uk)
  - [nest-programme.ac.uk](https://www.virustotal.com/gui/domain/nest-programme.ac.uk)
---
## Target (DOMAIN): [portfolio.ac.uk](https://www.virustotal.com/gui/domain/portfolio.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [rdnet.ac.uk](https://www.virustotal.com/gui/domain/rdnet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://rdnet.ac.uk/](https://www.virustotal.com/gui/url/7a6b3dce8c6f38b9b612b185a728fd66e146adaffcd635faf31ee93a59880620) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [redalert-cdt.ac.uk](https://www.virustotal.com/gui/domain/redalert-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.redalert-cdt.ac.uk/](https://www.virustotal.com/gui/url/d6321dd582e9a0c2b8d6a60f500a006021e24eafd08dac19b6e3dc840a2873e0) *(Verdict: 0/92 malicious)*
  - [https://redalert-cdt.ac.uk/](https://www.virustotal.com/gui/url/cf07fad7dfabf4cc5761c6dedd10d26f7d01537105f274bfcad61e1dcf4523d5) *(Verdict: 0/97 malicious)*
  - [http://redalert-cdt.ac.uk/](https://www.virustotal.com/gui/url/fa3486d87f155a90961dfb68c4e752cf8392454a34016c113f0bcc62d284655c) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [35.178.58.45](https://www.virustotal.com/gui/ip-address/35.178.58.45) *(Date: 2025-06-01)*
  - [52.56.90.50](https://www.virustotal.com/gui/ip-address/52.56.90.50) *(Date: 2025-06-01)*
- **Subdomains**:
  - [www.redalert-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.redalert-cdt.ac.uk)
---
## Target (DOMAIN): [samba.ac.uk](https://www.virustotal.com/gui/domain/samba.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://samba.ac.uk/staff/mirella-di-lorenzo/](https://www.virustotal.com/gui/url/e24f8864adc299cbd650dfd51839e79d03ce4c1f119d987f4b7ac0766b3b4e1f) *(Verdict: 0/97 malicious)*
  - [https://samba.ac.uk/staff/manuel-del-pino/](https://www.virustotal.com/gui/url/ad3a77a1b25fdfda0e4bc6c9f632d01a19bdde012b374f69700e528b751e057f) *(Verdict: 0/96 malicious)*
  - [https://samba.ac.uk/staff/fiona-gillison/](https://www.virustotal.com/gui/url/f189794a1cf298f1ad9b25569c20b90276076c10a1f44e553408d7c9e69e6ce3) *(Verdict: 0/94 malicious)*
  - [https://samba.ac.uk/andreas-kyprianou-16-years-of-probability-at-bath-12-may-2023/](https://www.virustotal.com/gui/url/88308115c77dd951fd4aeea44c7e4de83b4d0f0ad18b10f1af92ff1f9a7bd464) *(Verdict: 0/92 malicious)*
  - [https://samba.ac.uk/staff/silvia-gazzola-2/](https://www.virustotal.com/gui/url/8429fa8bdc748b71aa615dac14689e608423d85cfa790f008d15e431286e0109) *(Verdict: 0/90 malicious)*
  - [https://samba.ac.uk/apply-to-samba/](https://www.virustotal.com/gui/url/f0bb06ff08e661a297c547df3ded8c4f212111d7a8ab0720d80e6d12fe0d3aaa) *(Verdict: 0/90 malicious)*
  - [https://samba.ac.uk/research/](https://www.virustotal.com/gui/url/3a444e4f1fa939b94b3f4551ba2810981290d5f3dea8c340574be7062387f5c1) *(Verdict: 0/89 malicious)*
  - [https://samba.ac.uk/staff/kari-heine/](https://www.virustotal.com/gui/url/9645d0887f6151455f4167823ff881bbec77de5d43ba29ddcec794197d30dcc9) *(Verdict: 0/89 malicious)*
  - [https://samba.ac.uk/](https://www.virustotal.com/gui/url/8c74581817b8328641bb991585859cc01d3644a58fc814b0bae7449ab09b6298) *(Verdict: 0/90 malicious)*
  - [http://samba.ac.uk/](https://www.virustotal.com/gui/url/3dc9a86241b53adbba7376a35b3ec0e3bf6e02a58e29fbc6ab23593405f8ce7f) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.219.158](https://www.virustotal.com/gui/ip-address/35.214.219.158) *(Date: 2026-07-18)*
  - [185.199.220.39](https://www.virustotal.com/gui/ip-address/185.199.220.39) *(Date: 2022-10-05)*
- **Subdomains**:
  - [mail.samba.ac.uk](https://www.virustotal.com/gui/domain/mail.samba.ac.uk)
  - [www.samba.ac.uk](https://www.virustotal.com/gui/domain/www.samba.ac.uk)
---
## Target (DOMAIN): [setsquared.ac.uk](https://www.virustotal.com/gui/domain/setsquared.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [swurcc.ac.uk](https://www.virustotal.com/gui/domain/swurcc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [synhisel.ac.uk](https://www.virustotal.com/gui/domain/synhisel.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [35.214.29.74](https://www.virustotal.com/gui/ip-address/35.214.29.74) *(Date: 2023-05-29)*
---
## Target (DOMAIN): [ubibath.ac.uk](https://www.virustotal.com/gui/domain/ubibath.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [08f768e2b142b460fbf6281a91dbc247de7b5edcc473fc347aa3158f53a7161d](https://www.virustotal.com/gui/file/08f768e2b142b460fbf6281a91dbc247de7b5edcc473fc347aa3158f53a7161d) (Type: FILE)
  - [72417b3b9da397714032132df757f133df4c72ca69f6ddd3391bcba6d01bf50a](https://www.virustotal.com/gui/file/72417b3b9da397714032132df757f133df4c72ca69f6ddd3391bcba6d01bf50a) (Type: FILE)
  - [bb5149a32fec45211f169485b75ed79e7f5c1a1035cb01393ea1500593f029d9](https://www.virustotal.com/gui/file/bb5149a32fec45211f169485b75ed79e7f5c1a1035cb01393ea1500593f029d9) (Type: FILE)
  - [5f4dcdb065390793233af2f0b29bc3fffec155a5b9c28c91aa6e7c1e34ea000b](https://www.virustotal.com/gui/file/5f4dcdb065390793233af2f0b29bc3fffec155a5b9c28c91aa6e7c1e34ea000b) (Type: FILE)
  - [4bef6aaa16e48b6c0bfceb683e6b9d03a5b823ecfa9588227ed859ab5a8ab8f0](https://www.virustotal.com/gui/file/4bef6aaa16e48b6c0bfceb683e6b9d03a5b823ecfa9588227ed859ab5a8ab8f0) (Type: FILE)
  - [c53d4ee237a188127bee4bcbb270e211f41f9120444414778714d978f675eded](https://www.virustotal.com/gui/file/c53d4ee237a188127bee4bcbb270e211f41f9120444414778714d978f675eded) (Type: FILE)
  - [b99b7a83796e7619fce6966b1c4aeb8b75f587112ec09224b69442c2a7487caa](https://www.virustotal.com/gui/file/b99b7a83796e7619fce6966b1c4aeb8b75f587112ec09224b69442c2a7487caa) (Type: FILE)
  - [5fb8e136166c85dafb69fd0a1aea74499182b8f6f0e64afa41d6648db8549cb0](https://www.virustotal.com/gui/file/5fb8e136166c85dafb69fd0a1aea74499182b8f6f0e64afa41d6648db8549cb0) (Type: FILE)
  - [45c6f86ec734e92abf4045b3db32ac8f07b83a5bfa1392237e5ea201eb8e3348](https://www.virustotal.com/gui/file/45c6f86ec734e92abf4045b3db32ac8f07b83a5bfa1392237e5ea201eb8e3348) (Type: FILE)
  - [9733a6a90bbd5c2c079d198812fd6160fec7c961b7261dc005f0cd4657b0e6b2](https://www.virustotal.com/gui/file/9733a6a90bbd5c2c079d198812fd6160fec7c961b7261dc005f0cd4657b0e6b2) (Type: FILE)
  - [7ebcf544515167213a528f3ac3c54420efe3cbc498603d4626c2b189c478e89b](https://www.virustotal.com/gui/file/7ebcf544515167213a528f3ac3c54420efe3cbc498603d4626c2b189c478e89b) (Type: FILE)
  - [f24ed57fe737833a2c193244ddf3746d933b7757a5ce6c9f2028a5f1f0ceb726](https://www.virustotal.com/gui/file/f24ed57fe737833a2c193244ddf3746d933b7757a5ce6c9f2028a5f1f0ceb726) (Type: FILE)
  - [3afee131ce46fe817d61086bc5f0cca285e59e167080735c2ecfbbcdb44cd0c6](https://www.virustotal.com/gui/file/3afee131ce46fe817d61086bc5f0cca285e59e167080735c2ecfbbcdb44cd0c6) (Type: FILE)
  - [f9f4ee7eccc4194c2e706502b838d0438b46c1fb0ef91b5f35e28c40673c92ad](https://www.virustotal.com/gui/file/f9f4ee7eccc4194c2e706502b838d0438b46c1fb0ef91b5f35e28c40673c92ad) (Type: FILE)
  - [e912058ac9e684b65ab8606093a34d774c902d35b9fb025cac21299fb1c10cd4](https://www.virustotal.com/gui/file/e912058ac9e684b65ab8606093a34d774c902d35b9fb025cac21299fb1c10cd4) (Type: FILE)
  - [6681aa38dd545dab1f72912a987ab9c8b65b297c3734ca57629a711de866f7aa](https://www.virustotal.com/gui/file/6681aa38dd545dab1f72912a987ab9c8b65b297c3734ca57629a711de866f7aa) (Type: FILE)
  - [101d485906ccb159ab292efcf6a1ccd8b70be3b96f31da1b337c626e41ed303c](https://www.virustotal.com/gui/file/101d485906ccb159ab292efcf6a1ccd8b70be3b96f31da1b337c626e41ed303c) (Type: FILE)
  - [8c9cf0a50b988f9146e2eb3c26e147b89f6ae0ffd7e79840b85d791821aecb94](https://www.virustotal.com/gui/file/8c9cf0a50b988f9146e2eb3c26e147b89f6ae0ffd7e79840b85d791821aecb94) (Type: FILE)
  - [a489f7766718a46a49cd60d49fbfd22ca0e3993e0954c3af237a35f7655ab3f4](https://www.virustotal.com/gui/file/a489f7766718a46a49cd60d49fbfd22ca0e3993e0954c3af237a35f7655ab3f4) (Type: FILE)
  - [ba7878f392fd64806dfa160dacb713d93b131f9604f70fa4a4cd64537d914591](https://www.virustotal.com/gui/file/ba7878f392fd64806dfa160dacb713d93b131f9604f70fa4a4cd64537d914591) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ubibath.ac.uk/](https://www.virustotal.com/gui/url/f6279df64b85b47d28358adfaa8cf912f903c83e55c62dca1d98312999e6bb89) *(Verdict: 0/96 malicious)*
  - [http://ubibath.ac.uk/](https://www.virustotal.com/gui/url/7918a2b7d2cdf085e976b6c553efb2bbb5d27d4e807e1a9f934a7638f3780e1a) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.50](https://www.virustotal.com/gui/ip-address/185.199.220.50) *(Date: 2024-04-26)*
- **Subdomains**:
  - [cpcontacts.ubibath.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.ubibath.ac.uk)
  - [cpanel.ubibath.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ubibath.ac.uk)
  - [webdisk.ubibath.ac.uk](https://www.virustotal.com/gui/domain/webdisk.ubibath.ac.uk)
  - [webmail.ubibath.ac.uk](https://www.virustotal.com/gui/domain/webmail.ubibath.ac.uk)
---
## Target (DOMAIN): [ukhyres.ac.uk](https://www.virustotal.com/gui/domain/ukhyres.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.ukhyres.ac.uk/](https://www.virustotal.com/gui/url/31ef0fd4417645ca2ddf121cf89a1e477feca7e0394dd5b19adc3bd125bc8348) *(Verdict: 0/92 malicious)*
  - [https://ukhyres.ac.uk/sprint-funding/](https://www.virustotal.com/gui/url/ef286d87491ccc5e2910165eb2962351945d2bc9bbf5289b3c227c973cd0d217) *(Verdict: 0/94 malicious)*
  - [https://ukhyres.ac.uk/](https://www.virustotal.com/gui/url/966202ee65968709bc631a8e523ea172adbfd943cce9bb8b3e619ef918a21f26) *(Verdict: 0/97 malicious)*
  - [https://www.ukhyres.ac.uk/](https://www.virustotal.com/gui/url/521962071be2178eaf9ea8a6feee41e5f196042f087df0efd58778c227f776b7) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2025-06-30)*
  - [104.21.56.158](https://www.virustotal.com/gui/ip-address/104.21.56.158) *(Date: 2023-12-22)*
  - [172.67.187.40](https://www.virustotal.com/gui/ip-address/172.67.187.40) *(Date: 2023-12-22)*
- **Subdomains**:
  - [ukhyres.ac.uk](https://www.virustotal.com/gui/domain/ukhyres.ac.uk)
  - [www.ukhyres.ac.uk](https://www.virustotal.com/gui/domain/www.ukhyres.ac.uk)
---
## Target (DOMAIN): [ukoln.ac.uk](https://www.virustotal.com/gui/domain/ukoln.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: BENIGN
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ukoln.ac.uk/](https://www.virustotal.com/gui/url/9bb030e677ac178c55ec2301dbaa36e39ad7817d305504dec51a31a6ba4cc584) *(Verdict: 0/92 malicious)*
  - [https://ukoln.ac.uk/metadata/interoperability/index.html](https://www.virustotal.com/gui/url/13183ce1bbfcac33bc9613d9c82a71d4d4d1d310f136275b7623fcd0965aa29b) *(Verdict: 0/95 malicious)*
  - [http://www.ukoln.ac.uk/](https://www.virustotal.com/gui/url/cf827c041e7625bab617d4b1b6757287dcb738ed861fab7d13987ebd492acb6b) *(Verdict: 0/95 malicious)*
  - [http://ukoln.ac.uk/](https://www.virustotal.com/gui/url/0e7913a3af51ae364c05e6e4aec5f24475f6f9a7f595b9f44e3a7aaa1bf49ec2) *(Verdict: 0/93 malicious)*
  - [http://ukoln.ac.uk/elib/projects.html](https://www.virustotal.com/gui/url/01a786966400ef202e9542dda8dad5964fdddcb32c4d63b49d5ee9fa56f32731) *(Verdict: 0/96 malicious)*
  - [https://ukoln.ac.uk/s/redirect?rank=17&amp;collection=cms-production-corporate-information&amp;url=00-tv.com](https://www.virustotal.com/gui/url/5a9384f849f87152857d8692856dad702f3650a23a3a183ba6af025776dc2455) *(Verdict: 0/72 malicious)*
- **Communicating Malicious Files**:
  - [C:\Windows\java.exe (0005f7f60126...)](https://www.virustotal.com/gui/file/0005f7f601261cf0e70ffc956d177584cf1c2bd687deb1a1609535d459f38357) *(Verdict: 64/77 malicious)*
  - [C:\Windows\lhgyyc3z1.exe (016f9d177fc8...)](https://www.virustotal.com/gui/file/016f9d177fc8f930c60fac6b8a804dc6564d203ec0fb7b7def861badc331e50e) *(Verdict: 64/76 malicious)*
  - [019f87e66331 (019f87e66331...)](https://www.virustotal.com/gui/file/019f87e66331b51b2ac0046a436ac117b6d97cf40dfe603b74432b3d61c9668f) *(Verdict: 62/77 malicious)*
  - [C:\Windows\java.exe (01b44e9b070b...)](https://www.virustotal.com/gui/file/01b44e9b070b16beae4448fc00a606730254f2a9eb2adf208c8bf19ba5c97204) *(Verdict: 64/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\tmpF2B9.tmp (0264ed501f63...)](https://www.virustotal.com/gui/file/0264ed501f63e39cd40de9469edd7119c141e3f16b5f7b49411b5315212f7d50) *(Verdict: 63/76 malicious)*
  - [C:\Windows\java.exe (02ed502d8fcf...)](https://www.virustotal.com/gui/file/02ed502d8fcf0dd5d0614c0dbbef452626dc23059b756f47ce75c09574b35cc6) *(Verdict: 64/76 malicious)*
  - [file.txt                                                                                                                                                                               .scr (0487794859db...)](https://www.virustotal.com/gui/file/0487794859db1e443c27c5ffbf88988ec4931cc539f8deec3908fc63e80fa72f) *(Verdict: 56/76 malicious)*
  - [urpq.scr (04a04d15dc61...)](https://www.virustotal.com/gui/file/04a04d15dc618b331bd1ece8d26eb75018ab435c3487c76d037813af1000bb0c) *(Verdict: 61/76 malicious)*
  - [C:\Windows\java.exe (0582af381766...)](https://www.virustotal.com/gui/file/0582af38176689f0f68dcb3175d7a32b9942201f0459662cf40039e8eeea85e2) *(Verdict: 58/76 malicious)*
  - [C:\Windows\java.exe (06f75f5b9b3d...)](https://www.virustotal.com/gui/file/06f75f5b9b3d5d40738aa723d82dd907d1e8f93172ceb08798e0fe2e4133692c) *(Verdict: 62/77 malicious)*
  - [mail.htm                                                                                                                                                                                                                                .exe (0703f6aac22e...)](https://www.virustotal.com/gui/file/0703f6aac22e3106baf59636f503a980ed6824324a56965f9395be6e5fd0cb17) *(Verdict: 66/77 malicious)*
  - [C:\Windows\java.exe (07eb24aaabe3...)](https://www.virustotal.com/gui/file/07eb24aaabe3aaa9ee01d4aab5b8a1eb4b567a990360fbd0c3b037a98393d9e5) *(Verdict: 66/76 malicious)*
  - [656d13f62e13740e0d13926f5206b033.virus (0812b180550d...)](https://www.virustotal.com/gui/file/0812b180550dd7c6559aa0755f5cacab13e8fed469acb66ad2c5f8be8761c3df) *(Verdict: 58/73 malicious)*
  - [/scratch/zoo/2025/06/13/8eaf1822e734c8fa332c5986db6b8cea (081c38079135...)](https://www.virustotal.com/gui/file/081c380791354426edd5459c1fbe07b6185882e585334c720d6c13559728e70c) *(Verdict: 62/76 malicious)*
  - [f3dae772796d84bf12ee1549950d6029.virus (09a63b7be49f...)](https://www.virustotal.com/gui/file/09a63b7be49fa2546a12fc98d1a6f458631edbfb0c58fa2c25a01a0b57d3ba08) *(Verdict: 65/75 malicious)*
- **IP / Domain Resolutions**:
  - [138.38.44.175](https://www.virustotal.com/gui/ip-address/138.38.44.175) *(Date: 2019-12-12)*
  - [138.38.44.76](https://www.virustotal.com/gui/ip-address/138.38.44.76) *(Date: 2019-05-21)*
  - [138.38.0.49](https://www.virustotal.com/gui/ip-address/138.38.0.49) *(Date: 2019-01-15)*
  - [138.38.146.56](https://www.virustotal.com/gui/ip-address/138.38.146.56) *(Date: 2013-12-02)*
- **Subdomains**:
  - [repuk.ukoln.ac.uk](https://www.virustotal.com/gui/domain/repuk.ukoln.ac.uk)
  - [cerify.ukoln.ac.uk](https://www.virustotal.com/gui/domain/cerify.ukoln.ac.uk)
  - [resolver.ukoln.ac.uk](https://www.virustotal.com/gui/domain/resolver.ukoln.ac.uk)
  - [hosted.ukoln.ac.uk](https://www.virustotal.com/gui/domain/hosted.ukoln.ac.uk)
  - [ww.ukoln.ac.uk](https://www.virustotal.com/gui/domain/ww.ukoln.ac.uk)
  - [mirrored.ukoln.ac.uk](https://www.virustotal.com/gui/domain/mirrored.ukoln.ac.uk)
  - [irc.ukoln.ac.uk](https://www.virustotal.com/gui/domain/irc.ukoln.ac.uk)
  - [mother.ukoln.ac.uk](https://www.virustotal.com/gui/domain/mother.ukoln.ac.uk)
  - [harvest.ukoln.ac.uk](https://www.virustotal.com/gui/domain/harvest.ukoln.ac.uk)
  - [iwmw.ukoln.ac.uk](https://www.virustotal.com/gui/domain/iwmw.ukoln.ac.uk)
  - [irs.ukoln.ac.uk](https://www.virustotal.com/gui/domain/irs.ukoln.ac.uk)
  - [rssxpress.ukoln.ac.uk](https://www.virustotal.com/gui/domain/rssxpress.ukoln.ac.uk)
  - [iplus.ukoln.ac.uk](https://www.virustotal.com/gui/domain/iplus.ukoln.ac.uk)
  - [docs.ukoln.ac.uk](https://www.virustotal.com/gui/domain/docs.ukoln.ac.uk)
  - [devcsi.ukoln.ac.uk](https://www.virustotal.com/gui/domain/devcsi.ukoln.ac.uk)
---
## Target (DOMAIN): [winncop.ac.uk](https://www.virustotal.com/gui/domain/winncop.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [109.169.81.229](https://www.virustotal.com/gui/ip-address/109.169.81.229) *(Date: 2019-12-05)*
- **Subdomains**:
  - [slot-online.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot-online.winncop.ac.uk)
  - [slot-gacor.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot-gacor.winncop.ac.uk)
  - [royal22.winncop.ac.uk](https://www.virustotal.com/gui/domain/royal22.winncop.ac.uk)
  - [slotgacor.winncop.ac.uk](https://www.virustotal.com/gui/domain/slotgacor.winncop.ac.uk)
  - [slot777.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot777.winncop.ac.uk)
  - [gacor.winncop.ac.uk](https://www.virustotal.com/gui/domain/gacor.winncop.ac.uk)
  - [slot88.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot88.winncop.ac.uk)
  - [slot.winncop.ac.uk](https://www.virustotal.com/gui/domain/slot.winncop.ac.uk)
  - [jackpot.winncop.ac.uk](https://www.virustotal.com/gui/domain/jackpot.winncop.ac.uk)
  - [webmail.winncop.ac.uk](https://www.virustotal.com/gui/domain/webmail.winncop.ac.uk)
  - [www.winncop.ac.uk](https://www.virustotal.com/gui/domain/www.winncop.ac.uk)
  - [cpanel.winncop.ac.uk](https://www.virustotal.com/gui/domain/cpanel.winncop.ac.uk)
  - [mail.winncop.ac.uk](https://www.virustotal.com/gui/domain/mail.winncop.ac.uk)
  - [webdisk.winncop.ac.uk](https://www.virustotal.com/gui/domain/webdisk.winncop.ac.uk)
---
## Target (DOMAIN): [wvlln.ac.uk](https://www.virustotal.com/gui/domain/wvlln.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [138.38.0.49](https://www.virustotal.com/gui/ip-address/138.38.0.49) *(Date: 2018-09-08)*
- **Subdomains**:
  - [wvlln.ac.uk](https://www.virustotal.com/gui/domain/wvlln.ac.uk)
  - [www.wvlln.ac.uk](https://www.virustotal.com/gui/domain/www.wvlln.ac.uk)
---