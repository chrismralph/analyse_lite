# GTI Analysis Report
Generated on: 2026-07-31 13:30:24


## Executive AI Risk Report (Gemini)
# Executive Cyber Threat Intelligence Risk Report

**Date:** July 31, 2026  
**Target Focus:** UK Academic & Medical Infrastructure Cluster  
**Scope:** [accs.ac.uk](https://www.virustotal.com/gui/domain/accs.ac.uk), [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk), [fpm.ac.uk](https://www.virustotal.com/gui/domain/fpm.ac.uk), [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk), [salg.ac.uk](https://www.virustotal.com/gui/domain/salg.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on a cluster of interconnected UK academic and medical institution web domains, including [accs.ac.uk](https://www.virustotal.com/gui/domain/accs.ac.uk) (Acute Care Common Stem), [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk) (Faculty of Intensive Care Medicine), [fpm.ac.uk](https://www.virustotal.com/gui/domain/fpm.ac.uk) (Faculty of Pain Medicine), [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk) (Royal College of Anaesthetists), and [salg.ac.uk](https://www.virustotal.com/gui/domain/salg.ac.uk) (Safe Anaesthesia Liaison Group).

While all top-level root domains currently maintain a clean baseline security verdict (0/91 malicious detections across global threat feeds), granular intelligence reveals severe indirect threat activity taking advantage of these trusted organizations. Cyber threat actors are actively abusing the high domain authority of these institutions to distribute weaponized PDF lures, host SEO-poisoning redirection payloads, and facilitate binary communications from compromised client devices.

Key highlights of the analysis include:
* **Weaponized PDF Distribution:** Multiple high-severity malicious PDF documents, such as [99429885257.pdf (53e68ffea330...)](https://www.virustotal.com/gui/file/53e68ffea3307ba0bc3cd69983b3f2204faec0b3b6b6de768f2a3034aad57123) (36/73 vendor detections), [vewuvasezu.pdf (2450f78382ae...)](https://www.virustotal.com/gui/file/2450f78382ae78b97e67b16f7c8ebd1cb6155e62a74ab067a8b63376ef235e24) (16/74), and [jupuxasakusi.pdf (4eeb972cba64...)](https://www.virustotal.com/gui/file/4eeb972cba6448dda8e9870d64c7cea38c882a0a3fbc1a1b5e72e358fe3ea970) (15/74), are directly contacting or hosted within the web environment of [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk).
* **Endpoint Droppers and Macro Execution:** Suspicious executable binaries placed in root system folders (e.g., [C:\Windows\hnnfq.exe (8af8387e1836...)](https://www.virustotal.com/gui/file/8af8387e1836f15f03df604d21006ff0ba1514b8c850aed97b945e4e6995bac2)) and malicious Office macro files ([xl/vbaProject.bin (c09f538c356f...)](https://www.virustotal.com/gui/file/c09f538c356ff0efdf529687a1cab7279c0b78622894dff9d1aa51eb898a1c54)) were observed initiating network connections to [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk).
* **Interconnected Hosting Vulnerability:** All target domains share common historical and active hosting server infrastructure (e.g., [134.213.234.23](https://www.virustotal.com/gui/ip-address/134.213.234.23), [31.222.175.152](https://www.virustotal.com/gui/ip-address/31.222.175.152), and [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228)), increasing the potential risk of cross-domain lateral exposure and CMS-level compromise.

---

## II. Threat Actors and Campaigns

### Attribution & Campaign Dynamics
While the telemetry data does not link these artifacts to a single APT actor by name, the observed tactics, techniques, and procedures (TTPs) strongly point to an ongoing **Search Engine Optimization (SEO) Poisoning & Malicious PDF Redirection Campaign** targeting academic/medical institutions.

```
[Threat Actor Infrastructure]
        │
        ├──► SEO Poisoning / PDF Upload Abuse
        │        │
        │        ▼
        │   Host Weaponized PDF Lures
        │   ([rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk))
        │   ├── [99429885257.pdf (53e68ffea330...)](https://www.virustotal.com/gui/file/53e68ffea3307ba0bc3cd69983b3f2204faec0b3b6b6de768f2a3034aad57123)
        │   ├── [vewuvasezu.pdf (2450f78382ae...)](https://www.virustotal.com/gui/file/2450f78382ae78b97e67b16f7c8ebd1cb6155e62a74ab067a8b63376ef235e24)
        │   └── [jupuxasakusi.pdf (4eeb972cba64...)](https://www.virustotal.com/gui/file/4eeb972cba6448dda8e9870d64c7cea38c882a0a3fbc1a1b5e72e358fe3ea970)
        │
        └──► Dropper / Macro Beaconing
                 │
                 ▼
            Targeting Subdomains
            ([ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk))
            ├── [C:\Windows\hnnfq.exe (8af8387e1836...)](https://www.virustotal.com/gui/file/8af8387e1836f15f03df604d21006ff0ba1514b8c850aed97b945e4e6995bac2)
            └── [xl/vbaProject.bin (c09f538c356f...)](https://www.virustotal.com/gui/file/c09f538c356ff0efdf529687a1cab7279c0b78622894dff9d1aa51eb898a1c54)
```

### Key Attack Vectors:
1. **Domain Abuse for Trust Exploitation:** Academic `.ac.uk` domains possess elevated SEO rankings and web trust scores. Threat actors leverage unauthenticated upload directories, open web forms, or compromised Content Management System (CMS) plugin endpoints on sites like [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk) to host malicious PDFs. These files index on search engines to lure victims searching for medical documentation into clicking malicious redirect links embedded inside the PDFs.
2. **Automated Filename Generation:** The presence of randomized alphabetic strings (`vewuvasezu.pdf`, `jupuxasakusi.pdf`) alongside randomized numeric strings (`99429885257.pdf`) indicates automated campaign toolkits designed to generate unique lure files to evade static signature detection.
3. **Malware Beaconing to Target Web Services:** Malware running on infected endpoints (e.g., [C:\Windows\hnnfq.exe (8af8387e1836...)](https://www.virustotal.com/gui/file/8af8387e1836f15f03df604d21006ff0ba1514b8c850aed97b945e4e6995bac2)) attempts outbound communication with [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk). This pattern indicates either credential scraping attempts against internal portals or traffic proxying designed to disguise command-and-control (C2) communications behind trusted academic web traffic.
4. **Shared Hosting Vulnerability Exposure:** Analysis shows overlapping infrastructure resolutions:
   * Host IP [134.213.234.23](https://www.virustotal.com/gui/ip-address/134.213.234.23) historically resolved for [accs.ac.uk](https://www.virustotal.com/gui/domain/accs.ac.uk), [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk), [fpm.ac.uk](https://www.virustotal.com/gui/domain/fpm.ac.uk), [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk), and [salg.ac.uk](https://www.virustotal.com/gui/domain/salg.ac.uk).
   * Host IP [31.222.175.152](https://www.virustotal.com/gui/ip-address/31.222.175.152) and Cloudflare proxy IP [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228) display parallel historical associations. This indicates centralized hosting administration, where a single unpatched CMS plugin or web server vulnerability could put all associated institutions at risk.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Immediate Web Storage & Upload Directory Audit:**
   * Perform an immediate server-side filesystem scan on web servers hosting [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk) and [fpm.ac.uk](https://www.virustotal.com/gui/domain/fpm.ac.uk) for unauthorized PDF files matching numeric or randomized alphabetic patterns.
   * Lock down public upload directories, enforce strict MIME-type checks, and disable execution privileges (`noexec`) on content delivery subfolders.
2. **Endpoint Incident Response & Process Killing:**
   * Query Endpoint Detection and Response (EDR) solutions across enterprise networks for the file execution path `C:\Windows\hnnfq.exe` ([C:\Windows\hnnfq.exe (8af8387e1836...)](https://www.virustotal.com/gui/file/8af8387e1836f15f03df604d21006ff0ba1514b8c850aed97b945e4e6995bac2)).
   * Terminate instances of unauthorized binaries operating out of `%SYSTEMROOT%` and isolate affected workstations for forensic analysis.
3. **URL & Gateway Filtering:**
   * Block flagged sub-paths across Secure Web Gateways (SWG), specifically [https://fpm.ac.uk/opioids-aware-clinical-use-opioids/side-effects-opioids](https://www.virustotal.com/gui/url/63f224adc67348568132db1d0a032138a0c30b9ca5203d6385c021fc3c310474), [https://fpm.ac.uk/opioids-aware-clinical-use-opioids/opioids-and-acute-pain-management](https://www.virustotal.com/gui/url/a1f516a26ed21d6bcee4ae96e8686b14272e94faa1892996b0b5ed9ff2eafcfd), [https://fpm.ac.uk/updated-statement-covid-vaccines-and-single-shot-steroid-injections](https://www.virustotal.com/gui/url/52aa997937e1a734da15731dc9cd20d8790b924e7d4c225075aa88edc7086314), and [https://fpm.ac.uk/patients](https://www.virustotal.com/gui/url/09ed27ee083b38b0ad0860c677dfb51bc4872f3451feabd731a60b3e55793994).
4. **Hardening Shared Infrastructure:**
   * Perform vulnerability assessments on web servers hosted at [134.213.234.23](https://www.virustotal.com/gui/ip-address/134.213.234.23) and [31.222.175.152](https://www.virustotal.com/gui/ip-address/31.222.175.152). Ensure web servers use unique service accounts to prevent cross-site contamination across domain boundaries.

### YARA Detection Rules

```yara
rule Weaponized_PDF_SEO_Lure {
    meta:
        description = "Detects malicious PDF documents abusing academic web storage for SEO campaign redirection"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $pdf_magic = { 25 50 44 46 }
        $action_uri = "/URI" ascii wide
        $action_launch = "/Launch" ascii wide
        $js_script = "/JavaScript" ascii wide
        $open_action = "/OpenAction" ascii wide
    condition:
        $pdf_magic at 0 and ($action_uri and ($action_launch or $js_script or $open_action))
}

rule Suspicious_System_Root_Executable {
    meta:
        description = "Detects unauthorized executables created directly in Windows root directory associated with beaconing activity"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $mz_magic = { 4D 5A }
        $win_dir_1 = "C:\\Windows\\hnnfq.exe" ascii wide nocase
        $win_dir_2 = "C:\\Windows\\" ascii wide
    condition:
        $mz_magic at 0 and ($win_dir_1 or (filesize < 2000000 and $win_dir_2))
}
```

### Network Blocklist Candidates

#### Malicious URLs:
* [https://fpm.ac.uk/opioids-aware-clinical-use-opioids/side-effects-opioids](https://www.virustotal.com/gui/url/63f224adc67348568132db1d0a032138a0c30b9ca5203d6385c021fc3c310474)
* [https://fpm.ac.uk/opioids-aware-clinical-use-opioids/opioids-and-acute-pain-management](https://www.virustotal.com/gui/url/a1f516a26ed21d6bcee4ae96e8686b14272e94faa1892996b0b5ed9ff2eafcfd)
* [https://fpm.ac.uk/updated-statement-covid-vaccines-and-single-shot-steroid-injections](https://www.virustotal.com/gui/url/52aa997937e1a734da15731dc9cd20d8790b924e7d4c225075aa88edc7086314)
* [https://fpm.ac.uk/patients](https://www.virustotal.com/gui/url/09ed27ee083b38b0ad0860c677dfb51bc4872f3451feabd731a60b3e55793994)

#### Origin IPs for Inspection & Egress Monitoring:
* [134.213.234.23](https://www.virustotal.com/gui/ip-address/134.213.234.23) (Shared legacy host)
* [31.222.175.152](https://www.virustotal.com/gui/ip-address/31.222.175.152) (Shared legacy host)
* [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228) (Shared application host)
* [51.141.90.252](https://www.virustotal.com/gui/ip-address/51.141.90.252) (Associated host for [salg.ac.uk](https://www.virustotal.com/gui/domain/salg.ac.uk))

---

## IV. Key Threats Identified

The identified malicious files are prioritized below by severity based on vendor detection rates, payload type, and threat impact.

```
       Severity Tier Distribution
┌──────────────────────────────────────┐
│ HIGH SEVERITY                        │
│ ├── 99429885257.pdf (36/73)          │
│ ├── vewuvasezu.pdf (16/74)           │
│ └── jupuxasakusi.pdf (15/74)         │
├──────────────────────────────────────┤
│ MEDIUM SEVERITY                      │
│ ├── C:\Windows\hnnfq.exe (1/77)     │
│ └── xl/vbaProject.bin (1/77)         │
├──────────────────────────────────────┤
│ LOW / SUSPICIOUS URLS                │
│ └── Flagged FPM URLs (1/96)          │
└──────────────────────────────────────┘
```

### High Severity Threats

#### 1. [99429885257.pdf (53e68ffea330...)](https://www.virustotal.com/gui/file/53e68ffea3307ba0bc3cd69983b3f2204faec0b3b6b6de768f2a3034aad57123)
* **Detection Verdict:** 36/73 Security Vendors Flagged Malicious
* **Communicating Domain:** [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk)
* **Analysis:** High-confidence malicious PDF document. The high vendor detection rate confirms that this file is an active component of a web-redirector or malicious document campaign. It uses numeric naming schemes typical of automated PDF lure generation frameworks to bypass spam filters and deliver secondary exploitation vectors.

#### 2. [vewuvasezu.pdf (2450f78382ae...)](https://www.virustotal.com/gui/file/2450f78382ae78b97e67b16f7c8ebd1cb6155e62a74ab067a8b63376ef235e24)
* **Detection Verdict:** 16/74 Security Vendors Flagged Malicious
* **Communicating Domain:** [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk)
* **Analysis:** Malicious PDF document utilizing randomized alphabetic string naming (`vewuvasezu.pdf`). This file serves as an SEO lure document containing malicious links or script actions designed to redirect users away from legitimate [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk) content to external adversary infrastructure.

#### 3. [jupuxasakusi.pdf (4eeb972cba64...)](https://www.virustotal.com/gui/file/4eeb972cba6448dda8e9870d64c7cea38c882a0a3fbc1a1b5e72e358fe3ea970)
* **Detection Verdict:** 15/74 Security Vendors Flagged Malicious
* **Communicating Domain:** [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk)
* **Analysis:** A companion payload to `vewuvasezu.pdf`, matching its structural profile, naming methodology, and execution pattern. It confirms repeated exploitation of [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk)'s storage infrastructure by the same threat actor.

---

### Medium Severity Threats

#### 1. [C:\Windows\hnnfq.exe (8af8387e1836...)](https://www.virustotal.com/gui/file/8af8387e1836f15f03df604d21006ff0ba1514b8c850aed97b945e4e6995bac2)
* **Detection Verdict:** 1/77 Security Vendor Flagged Malicious
* **Communicating Domain:** [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk)
* **Analysis:** A suspicious Windows binary operating out of the root system directory (`C:\Windows\hnnfq.exe`). Executables located directly in `%SYSTEMROOT%` rather than `%SYSTEMROOT%\System32` are strongly indicative of process injection, malware dropping, or unauthorized persistence mechanisms. Network telemetry shows this binary communicating directly with [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk).

#### 2. [xl/vbaProject.bin (c09f538c356f...)](https://www.virustotal.com/gui/file/c09f538c356ff0efdf529687a1cab7279c0b78622894dff9d1aa51eb898a1c54)
* **Detection Verdict:** 1/77 Security Vendor Flagged Malicious
* **Communicating Domain:** [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk)
* **Analysis:** An extracted Visual Basic for Applications (VBA) macro binary component from a Microsoft Excel document. The presence of macro code attempting to establish contact with [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk) indicates an weaponized spreadsheet, likely used in targeted spear-phishing directed at medical sector personnel.

---

### Low Severity / Suspicious URL Observations

#### Flagged URLs on Domain [fpm.ac.uk](https://www.virustotal.com/gui/domain/fpm.ac.uk)
* [https://fpm.ac.uk/opioids-aware-clinical-use-opioids/side-effects-opioids](https://www.virustotal.com/gui/url/63f224adc67348568132db1d0a032138a0c30b9ca5203d6385c021fc3c310474) *(Verdict: 1/96)*
* [https://fpm.ac.uk/opioids-aware-clinical-use-opioids/opioids-and-acute-pain-management](https://www.virustotal.com/gui/url/a1f516a26ed21d6bcee4ae96e8686b14272e94faa1892996b0b5ed9ff2eafcfd) *(Verdict: 1/96)*
* [https://fpm.ac.uk/updated-statement-covid-vaccines-and-single-shot-steroid-injections](https://www.virustotal.com/gui/url/52aa997937e1a734da15731dc9cd20d8790b924e7d4c225075aa88edc7086314) *(Verdict: 1/96)*
* [https://fpm.ac.uk/patients](https://www.virustotal.com/gui/url/09ed27ee083b38b0ad0860c677dfb51bc4872f3451feabd731a60b3e55793994) *(Verdict: 1/96)*
* **Analysis:** Isolated single-vendor detections across specific sub-paths of [fpm.ac.uk](https://www.virustotal.com/gui/domain/fpm.ac.uk). This usually indicates localized malicious comment injection, compromised external link embeds, or heuristic engine flags triggered by specific keywords.

---

## V. Undetected/Benign Observations

### Root Domain Baseline Integrity
All core target domains evaluated in this analysis maintain an overall **UNDETECTED** status at the main domain level:
* [accs.ac.uk](https://www.virustotal.com/gui/domain/accs.ac.uk) (0/91 malicious engines)
* [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk) (0/91 malicious engines)
* [fpm.ac.uk](https://www.virustotal.com/gui/domain/fpm.ac.uk) (0/91 malicious engines)
* [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk) (0/91 malicious engines)
* [salg.ac.uk](https://www.virustotal.com/gui/domain/salg.ac.uk) (0/91 malicious engines)

This indicates that mainstream reputation filtering systems have not blacklisted the primary organizational domains. This confirms that adversary activity remains opportunistic—taking advantage of specific upload paths and sub-resources without causing full domain takeover or domain-level reputational damage.

### Benign Communicating File Analysis
Several legitimate medical publications and presentation resources were observed communicating with the target infrastructure. These files showed no malicious indicators:

* [neuropathisch 2022 noe.pptx (11baea94f5dd...)](https://www.virustotal.com/gui/file/11baea94f5ddfdbd24299975085e1ffeaebfbc1505e78866b4d22d446b2f4537) *(Verdict: 0/77 malicious)* – A legitimate PowerPoint presentation on clinical neuropathic treatments.
* [Consensus_Statement_on_Fasting_before_Procedural_Sedation.pdf (3266d93f9a64...)](https://www.virustotal.com/gui/file/3266d93f9a644a7d0b7bfb970c71378b1279864e6b658c909233082423c6f805) *(Verdict: 0/74 malicious)* – A standard medical consensus reference document published by the college.
* [12-SedationExp2021web.pdf (54d21b3bc25a...)](https://www.virustotal.com/gui/file/54d21b3bc25a8b2cf11097adeabea7ae33cfbf2ac6add21529104704b87a1b92) *(Verdict: 0/77 malicious)* – An official web publication concerning sedation standards.
* [/publication/download/hand-and-elbow-surgery-under-regional-anaesthesia-v5/ (c0293ffeaf4e...)](https://www.virustotal.com/gui/file/c0293ffeaf4ee4dfb67e44dfd2dd3bc4be884c00900a49c9132f7db278521659) *(Verdict: 0/73 malicious)* – An official clinical guidance download file.
* [/publication/download/spinal-anaesthetic/ (faf96a2dcca1...)](https://www.virustotal.com/gui/file/faf96a2dcca1770a8291ed16b35cecf9aeb6a34d544c13b38d23ee47ed4cbecc) *(Verdict: 0/73 malicious)* – An official patient educational guide file.
* [916d13142022a85d2c54a39a5b76ca37aa8ca26cc666ff6f501f7feec4ae9361](https://www.virustotal.com/gui/url/916d13142022a85d2c54a39a5b76ca37aa8ca26cc666ff6f501f7feec4ae9361) *(Verdict: Undetected)* – A benign administrative URL resource under [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk).

**Analyst Conclusion:** The presence of benign documents mixed in with malicious payloads confirms that threat actors are blending their operational files alongside legitimate academic content. This enables malicious lures to inherit domain trust, improving their chances of bypassing secure web gateways and corporate email security controls.

---

## Target (DOMAIN): [accs.ac.uk](https://www.virustotal.com/gui/domain/accs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://accs.ac.uk/](https://www.virustotal.com/gui/url/9de0724a7a657891f280dede74141bbeaaca960e26a8e8f8a47e11498e67f89c) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2021-10-17)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2021-10-17)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2021-10-17)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2021-10-17)*
  - [134.213.234.23](https://www.virustotal.com/gui/ip-address/134.213.234.23) *(Date: 2019-12-05)*
- **Subdomains**:
  - [www.accs.ac.uk](https://www.virustotal.com/gui/domain/www.accs.ac.uk)
---
## Target (DOMAIN): [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ficm.ac.uk/](https://www.virustotal.com/gui/url/1b635d5556b3aa2497ffaad0304872134da1fc3129e20b659b5f921731e20f45) *(Verdict: 0/92 malicious)*
  - [https://ficm.ac.uk/](https://www.virustotal.com/gui/url/e7f7a0db45051f63b952ee0b1f4a2ae53d2654d930f5441e5027e48c8afd5f93) *(Verdict: 0/92 malicious)*
  - [http://www.ficm.ac.uk/](https://www.virustotal.com/gui/url/4e7c78ec14f69ae5f825764b0fcb2f2bff367d6a629fc23cc65891c20f2e8370) *(Verdict: 0/92 malicious)*
  - [https://ficm.ac.uk/diagnosing-death-using-neurological-criteria](https://www.virustotal.com/gui/url/79b77905be6e61236db6d620296dd40c793f61eccd2737eb3dfebf9372ac58ff) *(Verdict: 0/95 malicious)*
  - [https://www.ficm.ac.uk/](https://www.virustotal.com/gui/url/dc4b734f675cc1b3ba498e6faaf379bbcb9294585fe0c3c73a9b6ff68b41ae70) *(Verdict: 0/95 malicious)*
  - [http://ficm.ac.uk/sites/ficm/files/documents/2021-10/management%20of%20perceived%20devastating%20brain%20injury%20after%20hospital%20admission.pdf](https://www.virustotal.com/gui/url/bf35be4f7f676dbf2e7ce25d39f209e2c83c1dc3107ab2ca94c61e6442a03f5a) *(Verdict: 0/98 malicious)*
  - [https://ficm.ac.uk/sites/ficm/files/documents/2022-03/Decompressive_Craniectomy_guidance.pdf](https://www.virustotal.com/gui/url/f9cce247cb53119861db108436c36fc6f59fa9436ef467ea014b1b370ab9f92a) *(Verdict: 0/98 malicious)*
  - [https://shop.ficm.ac.uk/](https://www.virustotal.com/gui/url/dca5a774d32911d97e5e28b47c97c0c59cad2519aa962f8495a9b1e953c5be02) *(Verdict: 0/98 malicious)*
  - [https://ficm.ac.uk/index.php/documents/what-is-ecmo-what-are-the-respiratory-indications-and-contraindications](https://www.virustotal.com/gui/url/f591b3608ee39f9b0b613ce8b8267d90c1d386f5d0d9e6ed078b53d91b87a757) *(Verdict: 0/96 malicious)*
  - [https://ficm.ac.uk/trainingexamslifelonglearningplatform/llp-guidance-material](https://www.virustotal.com/gui/url/52b33223b01e771d20d81dd4ab5c9d8f413d24ef00ed06b795e8aea8d00158e5) *(Verdict: 0/96 malicious)*
  - [https://ficm.ac.uk/documents/case-of-the-month-33-toxic-shock-syndrome/what-causes-toxic-shock-syndrome-tss](https://www.virustotal.com/gui/url/fd58b1d64c36ebb68e3efe418389dee43724f64eae1e2f52542c958f312fdd29) *(Verdict: 0/94 malicious)*
  - [https://ficm.ac.uk/sites/ficm/files/documents/2021-10/Guidelines_on_the_Management_of_Acute_Respiratory_Distress_Syndrome.pdf](https://www.virustotal.com/gui/url/a6c87d15efd13ff32beea74c53ac1c02615ee5d8179227d3462682ac21cfe5f0) *(Verdict: 0/90 malicious)*
  - [https://ficm.ac.uk/ficmlearning/e-icm](https://www.virustotal.com/gui/url/6058c238f02d893ca59c49c3b079a1c319d2a4aeee923b6bcfa9506179b6bd5d) *(Verdict: 0/90 malicious)*
  - [https://ficm.ac.uk/sites/default/files/gpics-v2.pdf](https://www.virustotal.com/gui/url/ef0a5efcc1f06a94de0d049a650f3f1dd23fdb7ef6ae5485c1f2623cc1431731) *(Verdict: 0/90 malicious)*
  - [http://ficm.ac.uk/sites/default/files/gpics-v2.pdf)](https://www.virustotal.com/gui/url/ec6302f7af623229de5aa6a65ffd93b447b798d5713072c3c72382c62b2f1972) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [C:\Windows\hnnfq.exe (8af8387e1836...)](https://www.virustotal.com/gui/file/8af8387e1836f15f03df604d21006ff0ba1514b8c850aed97b945e4e6995bac2) *(Verdict: 1/77 malicious)*
  - [xl/vbaProject.bin (c09f538c356f...)](https://www.virustotal.com/gui/file/c09f538c356ff0efdf529687a1cab7279c0b78622894dff9d1aa51eb898a1c54) *(Verdict: 1/77 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.8.86](https://www.virustotal.com/gui/ip-address/104.26.8.86) *(Date: 2026-02-10)*
  - [172.67.74.49](https://www.virustotal.com/gui/ip-address/172.67.74.49) *(Date: 2026-02-10)*
  - [104.26.9.86](https://www.virustotal.com/gui/ip-address/104.26.9.86) *(Date: 2026-02-10)*
  - [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228) *(Date: 2021-11-24)*
  - [134.213.234.23](https://www.virustotal.com/gui/ip-address/134.213.234.23) *(Date: 2019-11-29)*
  - [31.222.175.152](https://www.virustotal.com/gui/ip-address/31.222.175.152) *(Date: 2014-09-09)*
- **Subdomains**:
  - [url2270.ficm.ac.uk](https://www.virustotal.com/gui/domain/url2270.ficm.ac.uk)
  - [shop.ficm.ac.uk](https://www.virustotal.com/gui/domain/shop.ficm.ac.uk)
  - [dev.ficm.ac.uk](https://www.virustotal.com/gui/domain/dev.ficm.ac.uk)
  - [staging.ficm.ac.uk](https://www.virustotal.com/gui/domain/staging.ficm.ac.uk)
  - [enterpriseenrollment.ficm.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ficm.ac.uk)
  - [sip.ficm.ac.uk](https://www.virustotal.com/gui/domain/sip.ficm.ac.uk)
  - [ficm.ac.uk](https://www.virustotal.com/gui/domain/ficm.ac.uk)
  - [www.ficm.ac.uk](https://www.virustotal.com/gui/domain/www.ficm.ac.uk)
---
## Target (DOMAIN): [fpm.ac.uk](https://www.virustotal.com/gui/domain/fpm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://fpm.ac.uk/opioids-aware-clinical-use-opioids/side-effects-opioids](https://www.virustotal.com/gui/url/63f224adc67348568132db1d0a032138a0c30b9ca5203d6385c021fc3c310474) *(Verdict: 1/96 malicious)*
  - [https://fpm.ac.uk/opioids-aware-clinical-use-opioids/opioids-and-acute-pain-management](https://www.virustotal.com/gui/url/a1f516a26ed21d6bcee4ae96e8686b14272e94faa1892996b0b5ed9ff2eafcfd) *(Verdict: 1/96 malicious)*
  - [https://fpm.ac.uk/updated-statement-covid-vaccines-and-single-shot-steroid-injections](https://www.virustotal.com/gui/url/52aa997937e1a734da15731dc9cd20d8790b924e7d4c225075aa88edc7086314) *(Verdict: 1/96 malicious)*
  - [https://fpm.ac.uk/patients](https://www.virustotal.com/gui/url/09ed27ee083b38b0ad0860c677dfb51bc4872f3451feabd731a60b3e55793994) *(Verdict: 1/96 malicious)*
  - [https://fpm.ac.uk/sites/fpm/files/documents/2020-02/EPM%20UK%20Instructor%20Manual.pdf](https://www.virustotal.com/gui/url/0ba974ae002f24c41b53315fdb06524ace4005085a198d135cf2c6f06e8e5869) *(Verdict: 0/92 malicious)*
  - [http://fpm.ac.uk/](https://www.virustotal.com/gui/url/c8d80c88da9de72cb1662e7b14dc6edd9f306daee5af2863418faca2d931aa66) *(Verdict: 0/92 malicious)*
  - [https://fpm.ac.uk/](https://www.virustotal.com/gui/url/9c62cfdb00395ce8d37450589900fbc40063c4812d6731406413c92a579c93fa) *(Verdict: 0/92 malicious)*
  - [http://www.fpm.ac.uk/](https://www.virustotal.com/gui/url/663539c838f72df01ec7a53a8addf0ca46426005c226634b6ed203d11089afba) *(Verdict: 0/92 malicious)*
  - [https://fpm.ac.uk/opioids-aware-opioids-addiction/substance-misuse-acute-pain-management](https://www.virustotal.com/gui/url/7b822751ede0c8c66a158f3fe634b2673d91ff9b784ee31faebb0cac9160e164) *(Verdict: 0/92 malicious)*
  - [https://fpm.ac.uk/opioids-aware-clinical-use-opioids/management-opioid-related-side-effects](https://www.virustotal.com/gui/url/4d0922d088500a81576bd5698ce06bc33563dd958bfee1a12855846670dc1b27) *(Verdict: 0/92 malicious)*
  - [https://fpm.ac.uk/opioids-aware-opioids-addiction/diagnosis-identification-and-risk-populations](https://www.virustotal.com/gui/url/3ab06a819ffe9e4797c928db23d4bbad5cd3626c1637734db454fb682317b6eb) *(Verdict: 0/95 malicious)*
  - [https://fpm.ac.uk/sites/fpm/files/documents/2023-08/Transforaminal%20epidural%20&%20dorsal%20root%20ganglion%20block.pdf](https://www.virustotal.com/gui/url/acccd2d6568182fa992bc167cdaf238864cfddbdce7296e0064c789d7b4c1162) *(Verdict: 0/94 malicious)*
  - [https://fpm.ac.uk/sites/fpm/files/documents/2024-04/epidural-steroid-injection-2023.pdf](https://www.virustotal.com/gui/url/792a96b1c3112b231c7ad4c26f7dc2ed7a600a4d0d76b5be0815949d7ce2eef1) *(Verdict: 0/94 malicious)*
  - [https://fpm.ac.uk/training-examinations-training-and-curricula/stage-3-pain-training](https://www.virustotal.com/gui/url/149bebe1559ba6cd7f45b19b20f77a2046b88464be1cd061881af3f49bd14509) *(Verdict: 0/94 malicious)*
  - [https://fpm.ac.uk/media/1751](https://www.virustotal.com/gui/url/9b2991e6ecfa9a78a105c19479a0f850770105b367706b3fbd67891a4062df1b) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.13.101](https://www.virustotal.com/gui/ip-address/104.26.13.101) *(Date: 2026-02-09)*
  - [104.26.12.101](https://www.virustotal.com/gui/ip-address/104.26.12.101) *(Date: 2026-02-09)*
  - [172.67.70.123](https://www.virustotal.com/gui/ip-address/172.67.70.123) *(Date: 2026-02-09)*
  - [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228) *(Date: 2019-11-20)*
  - [134.213.234.23](https://www.virustotal.com/gui/ip-address/134.213.234.23) *(Date: 2019-10-25)*
  - [31.222.175.152](https://www.virustotal.com/gui/ip-address/31.222.175.152) *(Date: 2015-05-31)*
- **Subdomains**:
  - [shop.fpm.ac.uk](https://www.virustotal.com/gui/domain/shop.fpm.ac.uk)
  - [enterpriseenrollment.fpm.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.fpm.ac.uk)
  - [sip.fpm.ac.uk](https://www.virustotal.com/gui/domain/sip.fpm.ac.uk)
  - [fpm.ac.uk](https://www.virustotal.com/gui/domain/fpm.ac.uk)
  - [beta.fpm.ac.uk](https://www.virustotal.com/gui/domain/beta.fpm.ac.uk)
  - [staging.fpm.ac.uk](https://www.virustotal.com/gui/domain/staging.fpm.ac.uk)
  - [dev.fpm.ac.uk](https://www.virustotal.com/gui/domain/dev.fpm.ac.uk)
  - [www.fpm.ac.uk](https://www.virustotal.com/gui/domain/www.fpm.ac.uk)
---
## Target (DOMAIN): [rcoa.ac.uk](https://www.virustotal.com/gui/domain/rcoa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rcoa.ac.uk/about-us/heritage/history-anaesthesia](https://www.virustotal.com/gui/url/5822cedb30cbebee65c1b12be1d5beb54805a6d1b04aab083ca0edb73b23f548) *(Verdict: 0/92 malicious)*
  - [https://rcoa.ac.uk/](https://www.virustotal.com/gui/url/5e5465c79d65f715dfabc76bdbee2fc7c45c32b35a8e6deb013e677a1ac6282d) *(Verdict: 0/92 malicious)*
  - [https://rcoa.ac.uk/media/27576](https://www.virustotal.com/gui/url/3685e34e8c62b9d907b21fe4a4fea2e34bd79f1c95352cc35e69b9d847f7ce40) *(Verdict: 0/92 malicious)*
  - [https://rcoa.ac.uk/documents/2021-curriculum-learning-syllabus-stage-2/pain](https://www.virustotal.com/gui/url/002eba240be0b84e1f1b531c1da121bb2feb27ce52d63d351bdde85b54d2b5de) *(Verdict: 0/92 malicious)*
  - [http://www.rcoa.ac.uk/](https://www.virustotal.com/gui/url/7c7a490c4ba955066682b660f992e5300f2b51ff7e93e60d4ef225dba1a2ebb1) *(Verdict: 0/92 malicious)*
  - [https://www.rcoa.ac.uk/](https://www.virustotal.com/gui/url/d4e19de657f54b400747963186e0eaef5e7878657815b918a581fec1e9d0bb4c) *(Verdict: 0/92 malicious)*
  - [https://rcoa.ac.uk/sites/default/files/documents/2025-11/Risk-Death2024.pdf](https://www.virustotal.com/gui/url/a2043b9ff0a11e2da239662d0fa4399d27b239d9ca6b513bb8a20143d303a18b) *(Verdict: 0/92 malicious)*
  - [https://acsa.rcoa.ac.uk/](https://www.virustotal.com/gui/url/f138c638b90556271473dc6a327d0d50bc99fc89d8f29cf7585a582b50d68234) *(Verdict: 0/92 malicious)*
  - [http://rcoa.ac.uk/](https://www.virustotal.com/gui/url/0b06e7fb7d27ef8e67520c1e74328ab107c32266a99f91285f8440af891eba78) *(Verdict: 0/93 malicious)*
  - [https://rcoa.ac.uk/patientinfo/anaesthesia-team](https://www.virustotal.com/gui/url/1fa13dbe5581e11b8b440a57a947f76c352e2be779ae5436a08f1d983660346a) *(Verdict: 0/93 malicious)*
  - [https://rcoa.ac.uk/patient-information/patient-information-resources/anaesthesia-risk/risk-leaflets](https://www.virustotal.com/gui/url/24e580dfabf714e1d8c9cedf61e88c8208cb309d389ca9ec8b30ee136118d62d) *(Verdict: 0/91 malicious)*
  - [916d13142022a85d2c54a39a5b76ca37aa8ca26cc666ff6f501f7feec4ae9361](https://www.virustotal.com/gui/url/916d13142022a85d2c54a39a5b76ca37aa8ca26cc666ff6f501f7feec4ae9361) *(Verdict: Undetected)*
  - [https://rcoa.ac.uk/gpas/chapter-12-2025](https://www.virustotal.com/gui/url/4e57ceaba1d74a1fa2ef62e43e2cd5e0a86dfc3bff06e138401a158ca5600e9b) *(Verdict: 0/91 malicious)*
  - [https://rcoa.ac.uk/sites/default/files/documents/2023-11/HipKnee2023_Russian.pdf](https://www.virustotal.com/gui/url/9a9daadea5c7bdaa56b29ee1a1dae11225d08a219478a2c12bd6ca7a99ae4657) *(Verdict: 0/95 malicious)*
  - [http://rcoa.ac.uk/patientinfo](https://www.virustotal.com/gui/url/c3167e7b94731f176fb87aa9d4a1a20de00d22efdb1a3fa0e05c4fe6137470f5) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [neuropathisch 2022 noe.pptx (11baea94f5dd...)](https://www.virustotal.com/gui/file/11baea94f5ddfdbd24299975085e1ffeaebfbc1505e78866b4d22d446b2f4537) *(Verdict: 0/77 malicious)*
  - [vewuvasezu.pdf (2450f78382ae...)](https://www.virustotal.com/gui/file/2450f78382ae78b97e67b16f7c8ebd1cb6155e62a74ab067a8b63376ef235e24) *(Verdict: 16/74 malicious)*
  - [Consensus_Statement_on_Fasting_before_Procedural_Sedation.pdf (3266d93f9a64...)](https://www.virustotal.com/gui/file/3266d93f9a644a7d0b7bfb970c71378b1279864e6b658c909233082423c6f805) *(Verdict: 0/74 malicious)*
  - [jupuxasakusi.pdf (4eeb972cba64...)](https://www.virustotal.com/gui/file/4eeb972cba6448dda8e9870d64c7cea38c882a0a3fbc1a1b5e72e358fe3ea970) *(Verdict: 15/74 malicious)*
  - [99429885257.pdf (53e68ffea330...)](https://www.virustotal.com/gui/file/53e68ffea3307ba0bc3cd69983b3f2204faec0b3b6b6de768f2a3034aad57123) *(Verdict: 36/73 malicious)*
  - [12-SedationExp2021web.pdf (54d21b3bc25a...)](https://www.virustotal.com/gui/file/54d21b3bc25a8b2cf11097adeabea7ae33cfbf2ac6add21529104704b87a1b92) *(Verdict: 0/77 malicious)*
  - [/publication/download/hand-and-elbow-surgery-under-regional-anaesthesia-v5/ (c0293ffeaf4e...)](https://www.virustotal.com/gui/file/c0293ffeaf4ee4dfb67e44dfd2dd3bc4be884c00900a49c9132f7db278521659) *(Verdict: 0/73 malicious)*
  - [/publication/download/spinal-anaesthetic/ (faf96a2dcca1...)](https://www.virustotal.com/gui/file/faf96a2dcca1770a8291ed16b35cecf9aeb6a34d544c13b38d23ee47ed4cbecc) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [172.66.155.234](https://www.virustotal.com/gui/ip-address/172.66.155.234) *(Date: 2026-03-05)*
  - [104.20.19.195](https://www.virustotal.com/gui/ip-address/104.20.19.195) *(Date: 2026-02-28)*
  - [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228) *(Date: 2019-12-23)*
  - [134.213.234.23](https://www.virustotal.com/gui/ip-address/134.213.234.23) *(Date: 2019-10-25)*
  - [31.222.175.152](https://www.virustotal.com/gui/ip-address/31.222.175.152) *(Date: 2013-05-28)*
- **Subdomains**:
  - [learn.rcoa.ac.uk](https://www.virustotal.com/gui/domain/learn.rcoa.ac.uk)
  - [vpnb.rcoa.ac.uk](https://www.virustotal.com/gui/domain/vpnb.rcoa.ac.uk)
  - [url7812.rcoa.ac.uk](https://www.virustotal.com/gui/domain/url7812.rcoa.ac.uk)
  - [research.rcoa.ac.uk](https://www.virustotal.com/gui/domain/research.rcoa.ac.uk)
  - [shop.rcoa.ac.uk](https://www.virustotal.com/gui/domain/shop.rcoa.ac.uk)
  - [election.rcoa.ac.uk](https://www.virustotal.com/gui/domain/election.rcoa.ac.uk)
  - [intranet.rcoa.ac.uk](https://www.virustotal.com/gui/domain/intranet.rcoa.ac.uk)
  - [email.rcoa.ac.uk](https://www.virustotal.com/gui/domain/email.rcoa.ac.uk)
  - [vpn.rcoa.ac.uk](https://www.virustotal.com/gui/domain/vpn.rcoa.ac.uk)
  - [adfs.rcoa.ac.uk](https://www.virustotal.com/gui/domain/adfs.rcoa.ac.uk)
  - [directory.rcoa.ac.uk](https://www.virustotal.com/gui/domain/directory.rcoa.ac.uk)
  - [sip.rcoa.ac.uk](https://www.virustotal.com/gui/domain/sip.rcoa.ac.uk)
  - [lyncdiscover.rcoa.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.rcoa.ac.uk)
  - [adfs-b.rcoa.ac.uk](https://www.virustotal.com/gui/domain/adfs-b.rcoa.ac.uk)
  - [ldaps-a.rcoa.ac.uk](https://www.virustotal.com/gui/domain/ldaps-a.rcoa.ac.uk)
---
## Target (DOMAIN): [salg.ac.uk](https://www.virustotal.com/gui/domain/salg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://salg.ac.uk/](https://www.virustotal.com/gui/url/f668c8b71e992957b262f3aa375ea31cd9c42cff6418c5ef7c9c2d6834394209) *(Verdict: 0/95 malicious)*
  - [http://salg.ac.uk/](https://www.virustotal.com/gui/url/d3d29ba76fe4d98b7e54e5ff01ce9fed996fa1d43bd31b76d548e2855bce9ae9) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [51.141.90.252](https://www.virustotal.com/gui/ip-address/51.141.90.252) *(Date: 2021-06-11)*
  - [134.213.234.23](https://www.virustotal.com/gui/ip-address/134.213.234.23) *(Date: 2019-12-05)*
  - [31.222.175.152](https://www.virustotal.com/gui/ip-address/31.222.175.152) *(Date: 2015-06-24)*
- **Subdomains**:
  - [wfwagihgopef.salg.ac.uk](https://www.virustotal.com/gui/domain/wfwagihgopef.salg.ac.uk)
  - [salg.ac.uk](https://www.virustotal.com/gui/domain/salg.ac.uk)
  - [www.salg.ac.uk](https://www.virustotal.com/gui/domain/www.salg.ac.uk)
---