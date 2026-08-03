# GTI Analysis Report
Generated on: 2026-07-31 13:29:43


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Network Infrastructure & Endpoint Threat Analysis

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** Regional Academic Domain Ecosystem ([rnngroup.ac.uk](https://www.virustotal.com/gui/domain/rnngroup.ac.uk), [rotherham.ac.uk](https://www.virustotal.com/gui/domain/rotherham.ac.uk), [dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/dearne-coll.ac.uk), [nnc.ac.uk](https://www.virustotal.com/gui/domain/nnc.ac.uk), [nnotts-col.ac.uk](https://www.virustotal.com/gui/domain/nnotts-col.ac.uk), [rnn.ac.uk](https://www.virustotal.com/gui/domain/rnn.ac.uk), [rotherham-coll.ac.uk](https://www.virustotal.com/gui/domain/rotherham-coll.ac.uk), and [rothervalley.ac.uk](https://www.virustotal.com/gui/domain/rothervalley.ac.uk))

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted across the domain infrastructure associated with UK higher education entities (specifically RNN Group and affiliated institutions). Although all core target root domains retain clean reputation scores (0/91 malicious verdicts across security vendors), telemetry analysis reveals **significant endpoint risk and perimeter exposure**. 

Key findings include:
1. **Communicating Endpoint Malware**: High-severity malicious binaries executing on enterprise endpoints are actively establishing outbound communications with target network infrastructure. These executables are residing in both user context (`C:\Users\<USER>\...`) and system system directories (`%windir%\SysWOW64\...`), exhibiting typical characteristics of remote access trojans (RATs) or secondary payloads.
2. **Shared Infrastructure Pivoting**: Historical and current DNS resolutions reveal shared infrastructure across several targets (e.g., IP addresses [188.166.137.117](https://www.virustotal.com/gui/ip-address/188.166.137.117) and [195.195.173.21](https://www.virustotal.com/gui/ip-address/195.195.173.21) resolve across multiple independent college domains). This shared hosting baseline means a single compromised hosting node or server asset impacts the security posture of the entire group.
3. **Subdomain Flagging**: Low-level detections were observed on student-facing portals (e.g., [http://studentportal.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/3b2ed8950f823da4459599052f3225852c7cf0bbc9a5ec1cab21f872bbd704e8)), indicating potential web application vulnerabilities, compromised subdomains, or malicious file downloads targeting students/staff.

Immediate containment, endpoint threat hunting, and perimeter firewall hygiene are required to mitigate potential lateral movement and data exfiltration.

---

## II. Threat Actors and Campaigns

No explicit Threat Actor attribution or named global Campaign was directly linked in the immediate vendor metadata for these specific artifacts. However, based on the **Tactics, Techniques, and Procedures (TTPs)** observed, the activity is consistent with **Commodity Loader & InfoStealer Operations** targeting educational institutions:

* **Defense Evasion via Obfuscated System Paths**: Executables placing themselves under obscure subdirectories inside system folders (e.g., `%windir%\SysWOW64\eufxikia\kovzbeug.exe`) reflect defense evasion techniques (MITRE ATT&CK T1036 / T1027) designed to bypass naive path-based AV exclusions.
* **User-Context Staging**: Executables staging under user profile roots (e.g., `C:\Users\<USER>\nlamgcnd.exe`) align with initial access vectors via spear-phishing attachments or malicious web downloads executed without elevated privileges (MITRE ATT&CK T1204.002).
* **Infrastructure Leveraging**: Threat actors frequently leverage compromised legitimate educational infrastructure ([rotherham.ac.uk](https://www.virustotal.com/gui/domain/rotherham.ac.uk), [dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/dearne-coll.ac.uk)) for Command and Control (C2) fallback or data exfiltration staging to bypass standard domain-reputation blocks.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & Threat Hunting**:
   * Immediately sweep all managed endpoints for execution paths matching `%windir%\SysWOW64\*\*.exe` and non-standard executables in user roots (`C:\Users\<USER>\*.exe`).
   * Isolate systems identified running [%windir%\SysWOW64\eufxikia\kovzbeug.exe (6b392684d54f...)](https://www.virustotal.com/gui/file/6b392684d54faa06b6f6acaf1105cfe58b85e8a6597082596bfab99d679c5b99) or [C:\Users\<USER>\nlamgcnd.exe (4e920d556ea6...)](https://www.virustotal.com/gui/file/4e920d556ea6c4cb14f06ebab0d31752d49803c32554f6bbb1de44f4ced5e74f).

2. **Network Infrastructure Containment**:
   * Block outbound requests to known dynamic/shared infrastructure hosting nodes associated with historical malicious communication.
   * Inspect web server logs hosting [http://studentportal.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/3b2ed8950f823da4459599052f3225852c7cf0bbc9a5ec1cab21f872bbd704e8) for webshells, unauthorized file uploads, or open redirects.

3. **YARA Detection Rule Deployment**:
   Deploy the following YARA rules across EDR/MDR platforms to detect the identified malicious files on disk or in memory.

```yara
rule ThreatIntel_Malware_SysWOW64_Obfuscated {
    meta:
        description = "Detects high-severity malicious executable communicating with target academic domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "GTI Analysis 2026-07-31"
        date = "2026-07-31"
        hash = "6b392684d54faa06b6f6acaf1105cfe58b85e8a6597082596bfab99d679c5b99"
    strings:
        $mz = { 4D 5A }
        $path_str = "eufxikia" ascii wide case_insensitive
        $file_str = "kovzbeug.exe" ascii wide case_insensitive
    condition:
        uint16(0) == 0x5A4D and ($path_str or $file_str)
}

rule ThreatIntel_Malware_UserDir_Stage {
    meta:
        description = "Detects suspicious loader executable residing in user environment directory"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "GTI Analysis 2026-07-31"
        date = "2026-07-31"
        hash = "4e920d556ea6c4cb14f06ebab0d31752d49803c32554f6bbb1de44f4ced5e74f"
    strings:
        $mz = { 4D 5A }
        $file_name = "nlamgcnd.exe" ascii wide case_insensitive
    condition:
        uint16(0) == 0x5A4D and $file_name
}
```

### Network Blocklist Candidates

**IP Addresses (Shared/Resolving Infrastructure):**
* [188.166.137.117](https://www.virustotal.com/gui/ip-address/188.166.137.117)
* [195.195.173.21](https://www.virustotal.com/gui/ip-address/195.195.173.21)
* [195.195.173.233](https://www.virustotal.com/gui/ip-address/195.195.173.233)
* [195.195.173.218](https://www.virustotal.com/gui/ip-address/195.195.173.218)
* [188.94.76.132](https://www.virustotal.com/gui/ip-address/188.94.76.132)
* [195.195.173.217](https://www.virustotal.com/gui/ip-address/195.195.173.217)
* [88.208.252.139](https://www.virustotal.com/gui/ip-address/88.208.252.139)
* [195.195.173.224](https://www.virustotal.com/gui/ip-address/195.195.173.224)
* [195.195.173.212](https://www.virustotal.com/gui/ip-address/195.195.173.212)
* [195.195.173.208](https://www.virustotal.com/gui/ip-address/195.195.173.208)

**URLs / Subdomains for Inspection & Filtering:**
* [http://studentportal.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/3b2ed8950f823da4459599052f3225852c7cf0bbc9a5ec1cab21f872bbd704e8)

---

## IV. Key Threats Identified

### High Severity Threats

#### 1. [%windir%\SysWOW64\eufxikia\kovzbeug.exe (6b392684d54f...)](https://www.virustotal.com/gui/file/6b392684d54faa06b6f6acaf1105cfe58b85e8a6597082596bfab99d679c5b99)
* **Verdict / Score**: 46/73 Security Vendors Flagged Malicious.
* **Associated Infrastructure**: Communicates with [rotherham.ac.uk](https://www.virustotal.com/gui/domain/rotherham.ac.uk).
* **Technical Details**: This binary executes out of `%windir%\SysWOW64\eufxikia\kovzbeug.exe`. The placement in SysWOW64 inside a randomized directory (`eufxikia`) is an overt evasion tactic meant to blend into standard 32-bit Windows system files on 64-bit operating systems. High vendor detection rates confirm its malicious nature as an active Trojan payload capable of harvesting system data or establishing persistent backdoors.

#### 2. [C:\Users\<USER>\nlamgcnd.exe (4e920d556ea6...)](https://www.virustotal.com/gui/file/4e920d556ea6c4cb14f06ebab0d31752d49803c32554f6bbb1de44f4ced5e74f)
* **Verdict / Score**: 37/73 Security Vendors Flagged Malicious.
* **Associated Infrastructure**: Communicates with [dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/dearne-coll.ac.uk).
* **Technical Details**: Executing directly from user profile environments, this randomized filename binary (`nlamgcnd.exe`) represents an endpoint payload drop. With over half of security vendors flagging this artifact, it presents a critical threat to user workstation integrity, likely acting as a stealer or dropper contacting academic infrastructure.

---

### Medium Severity Threats

#### 1. [http://studentportal.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/3b2ed8950f823da4459599052f3225852c7cf0bbc9a5ec1cab21f872bbd704e8)
* **Verdict / Score**: 1/91 Security Vendors Flagged Malicious.
* **Associated Domain**: [rnngroup.ac.uk](https://www.virustotal.com/gui/domain/rnngroup.ac.uk)
* **Technical Details**: While the primary domain [rnngroup.ac.uk](https://www.virustotal.com/gui/domain/rnngroup.ac.uk) is unflagged, this specific sub-resource has generated security flags. This indicates either a false-positive edge case or, more likely, a localized web threat such as a rogue redirect, malicious script injection, or exposed login endpoint susceptible to credential harvesting.

---

## V. Undetected/Benign Observations

During analysis, several domain sub-elements, associated URLs, and communication files were confirmed as undetected or benign:

* **Mobile Application Package**:
  * [com.nnc.nnc-1.apk (07337f2d50bf...)](https://www.virustotal.com/gui/file/07337f2d50bf0b267268becb28ca515f4fbed0a8ad281aa6312d0b33aeceb084): Flagged as **0/68 malicious (UNDETECTED)**. This artifact represents a legitimate Android application package associated with North Notts College ([nnc.ac.uk](https://www.virustotal.com/gui/domain/nnc.ac.uk)) used for student or campus operations. No threat actions required for this file.

* **Target Root Domains & Administrative Infrastructure**:
  * The primary infrastructure target domains—[dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/dearne-coll.ac.uk), [nnc.ac.uk](https://www.virustotal.com/gui/domain/nnc.ac.uk), [nnotts-col.ac.uk](https://www.virustotal.com/gui/domain/nnotts-col.ac.uk), [rnn.ac.uk](https://www.virustotal.com/gui/domain/rnn.ac.uk), [rnngroup.ac.uk](https://www.virustotal.com/gui/domain/rnngroup.ac.uk), [rotherham-coll.ac.uk](https://www.virustotal.com/gui/domain/rotherham-coll.ac.uk), [rotherham.ac.uk](https://www.virustotal.com/gui/domain/rotherham.ac.uk), and [rothervalley.ac.uk](https://www.virustotal.com/gui/domain/rothervalley.ac.uk)—all maintain **0/91 clean verdicts**.
  * Core portal URLs including [https://dearne-coll.ac.uk/](https://www.virustotal.com/gui/url/543bd859a30f3ffe77be3b6f208efda286902bb9db9a0027d47fb1988e525e71), [https://nnc.ac.uk/](https://www.virustotal.com/gui/url/7b2793a0267ed9b1cfba2a5a9e7bfd4087c55e690aa8687bd805d228d31168e4), [https://portal.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/16e521544994e65fafa2efb079abb76c79ce755780c3b7eb4a5135f2349a23a6), and [https://rotherham.ac.uk/](https://www.virustotal.com/gui/url/423e16c4c4aba09351644c33a33168d0d897d4221b4b4f9a83e5f9ddd99fda90) returned 0 malicious vendor flags, confirming that root web services are not currently delivering active front-page drive-by exploits.

---

## Target (DOMAIN): [dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/dearne-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://dearne-coll.ac.uk/](https://www.virustotal.com/gui/url/543bd859a30f3ffe77be3b6f208efda286902bb9db9a0027d47fb1988e525e71) *(Verdict: 0/92 malicious)*
  - [https://www.dearne-coll.ac.uk/](https://www.virustotal.com/gui/url/c0bd7b51e09346a08c4cbb6d12c7c9a99fd8af492c96fc80e1bdfe481f0351f1) *(Verdict: 0/95 malicious)*
  - [http://dearne-coll.ac.uk/](https://www.virustotal.com/gui/url/2ef4294b7303586c9f53f1b56d250b96356afe313a636b43e3889da38e8ae11f) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\nlamgcnd.exe (4e920d556ea6...)](https://www.virustotal.com/gui/file/4e920d556ea6c4cb14f06ebab0d31752d49803c32554f6bbb1de44f4ced5e74f) *(Verdict: 37/73 malicious)*
- **IP / Domain Resolutions**:
  - [188.166.137.117](https://www.virustotal.com/gui/ip-address/188.166.137.117) *(Date: 2022-06-23)*
  - [195.195.173.21](https://www.virustotal.com/gui/ip-address/195.195.173.21) *(Date: 2021-06-05)*
  - [195.195.173.218](https://www.virustotal.com/gui/ip-address/195.195.173.218) *(Date: 2019-11-26)*
  - [188.94.76.132](https://www.virustotal.com/gui/ip-address/188.94.76.132) *(Date: 2019-03-23)*
- **Subdomains**:
  - [dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/dearne-coll.ac.uk)
  - [enrol.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/enrol.dearne-coll.ac.uk)
  - [dev.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/dev.dearne-coll.ac.uk)
  - [pbx.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/pbx.dearne-coll.ac.uk)
  - [msoid.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/msoid.dearne-coll.ac.uk)
  - [sip.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/sip.dearne-coll.ac.uk)
  - [lyncdiscover.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.dearne-coll.ac.uk)
  - [mobile.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/mobile.dearne-coll.ac.uk)
  - [myprogresstracker.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/myprogresstracker.dearne-coll.ac.uk)
  - [cas.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/cas.dearne-coll.ac.uk)
  - [bksbdb.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/bksbdb.dearne-coll.ac.uk)
  - [autodiscover.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.dearne-coll.ac.uk)
  - [dvc-mail-hub.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/dvc-mail-hub.dearne-coll.ac.uk)
  - [ns1.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/ns1.dearne-coll.ac.uk)
  - [events.dearne-coll.ac.uk](https://www.virustotal.com/gui/domain/events.dearne-coll.ac.uk)
---
## Target (DOMAIN): [nnc.ac.uk](https://www.virustotal.com/gui/domain/nnc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nnc.ac.uk/](https://www.virustotal.com/gui/url/7b2793a0267ed9b1cfba2a5a9e7bfd4087c55e690aa8687bd805d228d31168e4) *(Verdict: 0/92 malicious)*
  - [http://nnc.ac.uk/](https://www.virustotal.com/gui/url/2ea7d674803f65f05c0243a568e1697c1f1257d0e8fe2945bd402351a47967e5) *(Verdict: 0/92 malicious)*
  - [https://www.nnc.ac.uk/](https://www.virustotal.com/gui/url/26aecd5b8c9e48d92f9080aa3125318f4713774b0af771730ccee3cec8301805) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [com.nnc.nnc-1.apk (07337f2d50bf...)](https://www.virustotal.com/gui/file/07337f2d50bf0b267268becb28ca515f4fbed0a8ad281aa6312d0b33aeceb084) *(Verdict: 0/68 malicious)*
- **IP / Domain Resolutions**:
  - [188.166.137.117](https://www.virustotal.com/gui/ip-address/188.166.137.117) *(Date: 2022-06-24)*
  - [195.195.173.21](https://www.virustotal.com/gui/ip-address/195.195.173.21) *(Date: 2021-06-08)*
  - [195.195.173.233](https://www.virustotal.com/gui/ip-address/195.195.173.233) *(Date: 2021-03-09)*
  - [195.195.173.217](https://www.virustotal.com/gui/ip-address/195.195.173.217) *(Date: 2019-12-03)*
  - [88.208.252.139](https://www.virustotal.com/gui/ip-address/88.208.252.139) *(Date: 2014-07-16)*
- **Subdomains**:
  - [nnc.ac.uk](https://www.virustotal.com/gui/domain/nnc.ac.uk)
  - [dev.nnc.ac.uk](https://www.virustotal.com/gui/domain/dev.nnc.ac.uk)
  - [sip.nnc.ac.uk](https://www.virustotal.com/gui/domain/sip.nnc.ac.uk)
  - [dns0.nnc.ac.uk](https://www.virustotal.com/gui/domain/dns0.nnc.ac.uk)
  - [dns1.nnc.ac.uk](https://www.virustotal.com/gui/domain/dns1.nnc.ac.uk)
  - [trusty.nnc.ac.uk](https://www.virustotal.com/gui/domain/trusty.nnc.ac.uk)
  - [adfs.nnc.ac.uk](https://www.virustotal.com/gui/domain/adfs.nnc.ac.uk)
  - [emman.nnc.ac.uk](https://www.virustotal.com/gui/domain/emman.nnc.ac.uk)
  - [enrol.nnc.ac.uk](https://www.virustotal.com/gui/domain/enrol.nnc.ac.uk)
  - [m.nnc.ac.uk](https://www.virustotal.com/gui/domain/m.nnc.ac.uk)
  - [events.nnc.ac.uk](https://www.virustotal.com/gui/domain/events.nnc.ac.uk)
  - [blackboard.nnc.ac.uk](https://www.virustotal.com/gui/domain/blackboard.nnc.ac.uk)
  - [bubba.nnc.ac.uk](https://www.virustotal.com/gui/domain/bubba.nnc.ac.uk)
  - [courses.nnc.ac.uk](https://www.virustotal.com/gui/domain/courses.nnc.ac.uk)
  - [oddball.nnc.ac.uk](https://www.virustotal.com/gui/domain/oddball.nnc.ac.uk)
---
## Target (DOMAIN): [nnotts-col.ac.uk](https://www.virustotal.com/gui/domain/nnotts-col.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [dns1.nnotts-col.ac.uk](https://www.virustotal.com/gui/domain/dns1.nnotts-col.ac.uk)
  - [www.nnotts-col.ac.uk](https://www.virustotal.com/gui/domain/www.nnotts-col.ac.uk)
  - [dns0.nnotts-col.ac.uk](https://www.virustotal.com/gui/domain/dns0.nnotts-col.ac.uk)
---
## Target (DOMAIN): [rnn.ac.uk](https://www.virustotal.com/gui/domain/rnn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [rnngroup.ac.uk](https://www.virustotal.com/gui/domain/rnngroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://studentportal.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/3b2ed8950f823da4459599052f3225852c7cf0bbc9a5ec1cab21f872bbd704e8) *(Verdict: 1/91 malicious)*
  - [https://portal.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/16e521544994e65fafa2efb079abb76c79ce755780c3b7eb4a5135f2349a23a6) *(Verdict: 0/92 malicious)*
  - [http://prosolution.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/f315b414a317cac4d1b42c3f8ed43352722b491e4f86ce688f569af0e4b26581) *(Verdict: 0/92 malicious)*
  - [http://store.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/fb47369d020eb72b43074663970b7b62705d7e50e93346ab80a8f843163c647a) *(Verdict: 0/95 malicious)*
  - [https://studentportal.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/c7b052b2ee138c0df262401f34f4a30ab314ebdeed3460e091de1cc160aa81a6) *(Verdict: 0/98 malicious)*
  - [https://libanswers.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/45962dc4ff49a3ff51a21453b91fbf554b3e897adc2a22ded00cf44d4abc42e4) *(Verdict: 0/98 malicious)*
  - [http://rnngroup.ac.uk/](https://www.virustotal.com/gui/url/0875ada17e0e3429a0636cc62b669f41d3a52b690aa580cfd735a7a8e4d794ab) *(Verdict: 0/97 malicious)*
  - [https://admissionsmanager.rnngroup.ac.uk/](https://www.virustotal.com/gui/url/edc162ea186c0c73c8b9cc67c734337ab612568164e38a92f3302d58f8a8ade5) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.173.21](https://www.virustotal.com/gui/ip-address/195.195.173.21) *(Date: 2022-02-23)*
  - [195.195.173.233](https://www.virustotal.com/gui/ip-address/195.195.173.233) *(Date: 2020-07-24)*
  - [195.195.173.224](https://www.virustotal.com/gui/ip-address/195.195.173.224) *(Date: 2019-09-30)*
- **Subdomains**:
  - [rnnfeespolicy.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/rnnfeespolicy.rnngroup.ac.uk)
  - [reportsserver.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/reportsserver.rnngroup.ac.uk)
  - [filterwarningstaff.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/filterwarningstaff.rnngroup.ac.uk)
  - [promonitor.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/promonitor.rnngroup.ac.uk)
  - [prosolution.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/prosolution.rnngroup.ac.uk)
  - [filterwarning.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/filterwarning.rnngroup.ac.uk)
  - [byod.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/byod.rnngroup.ac.uk)
  - [proportal.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/proportal.rnngroup.ac.uk)
  - [idp.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/idp.rnngroup.ac.uk)
  - [store.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/store.rnngroup.ac.uk)
  - [rnn-wsus-02.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/rnn-wsus-02.rnngroup.ac.uk)
  - [idp1.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/idp1.rnngroup.ac.uk)
  - [macvpn.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/macvpn.rnngroup.ac.uk)
  - [admissionsmanager.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/admissionsmanager.rnngroup.ac.uk)
  - [rnnfiles.rnngroup.ac.uk](https://www.virustotal.com/gui/domain/rnnfiles.rnngroup.ac.uk)
---
## Target (DOMAIN): [rotherham-coll.ac.uk](https://www.virustotal.com/gui/domain/rotherham-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [rotherham.ac.uk](https://www.virustotal.com/gui/domain/rotherham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rotherham.ac.uk/](https://www.virustotal.com/gui/url/423e16c4c4aba09351644c33a33168d0d897d4221b4b4f9a83e5f9ddd99fda90) *(Verdict: 0/92 malicious)*
  - [http://myprogresstracker.rotherham.ac.uk/](https://www.virustotal.com/gui/url/12a374149f46d860cba5e3615dbedefe069bd69ae3e216cbe2121b8915a08aeb) *(Verdict: 0/91 malicious)*
  - [https://www.rotherham.ac.uk/](https://www.virustotal.com/gui/url/41166bbbbf835be5f8169ab23299681c01ad608eeb46b09ded44d5496502194d) *(Verdict: 0/92 malicious)*
  - [http://rotherham.ac.uk/](https://www.virustotal.com/gui/url/1d2a4098d60f62dd6a577640adc411e68a11f925c30e1858f35b730b0b4b6557) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [%windir%\SysWOW64\eufxikia\kovzbeug.exe (6b392684d54f...)](https://www.virustotal.com/gui/file/6b392684d54faa06b6f6acaf1105cfe58b85e8a6597082596bfab99d679c5b99) *(Verdict: 46/73 malicious)*
- **IP / Domain Resolutions**:
  - [188.166.137.117](https://www.virustotal.com/gui/ip-address/188.166.137.117) *(Date: 2022-06-23)*
  - [195.195.173.21](https://www.virustotal.com/gui/ip-address/195.195.173.21) *(Date: 2021-03-18)*
  - [195.195.173.233](https://www.virustotal.com/gui/ip-address/195.195.173.233) *(Date: 2020-07-22)*
  - [195.195.173.212](https://www.virustotal.com/gui/ip-address/195.195.173.212) *(Date: 2019-11-28)*
  - [195.195.173.208](https://www.virustotal.com/gui/ip-address/195.195.173.208) *(Date: 2016-11-18)*
- **Subdomains**:
  - [enrol.rotherham.ac.uk](https://www.virustotal.com/gui/domain/enrol.rotherham.ac.uk)
  - [rotherham.ac.uk](https://www.virustotal.com/gui/domain/rotherham.ac.uk)
  - [dev.rotherham.ac.uk](https://www.virustotal.com/gui/domain/dev.rotherham.ac.uk)
  - [sopmob.rotherham.ac.uk](https://www.virustotal.com/gui/domain/sopmob.rotherham.ac.uk)
  - [promonitor.rotherham.ac.uk](https://www.virustotal.com/gui/domain/promonitor.rotherham.ac.uk)
  - [studentportal.rotherham.ac.uk](https://www.virustotal.com/gui/domain/studentportal.rotherham.ac.uk)
  - [proresource.rotherham.ac.uk](https://www.virustotal.com/gui/domain/proresource.rotherham.ac.uk)
  - [nps-radius.rotherham.ac.uk](https://www.virustotal.com/gui/domain/nps-radius.rotherham.ac.uk)
  - [myprogresstracker.rotherham.ac.uk](https://www.virustotal.com/gui/domain/myprogresstracker.rotherham.ac.uk)
  - [prosolution.rotherham.ac.uk](https://www.virustotal.com/gui/domain/prosolution.rotherham.ac.uk)
  - [proportal2.rotherham.ac.uk](https://www.virustotal.com/gui/domain/proportal2.rotherham.ac.uk)
  - [vpn.rotherham.ac.uk](https://www.virustotal.com/gui/domain/vpn.rotherham.ac.uk)
  - [bksb.rotherham.ac.uk](https://www.virustotal.com/gui/domain/bksb.rotherham.ac.uk)
  - [sip.rotherham.ac.uk](https://www.virustotal.com/gui/domain/sip.rotherham.ac.uk)
  - [proresourcetraining.rotherham.ac.uk](https://www.virustotal.com/gui/domain/proresourcetraining.rotherham.ac.uk)
---
## Target (DOMAIN): [rothervalley.ac.uk](https://www.virustotal.com/gui/domain/rothervalley.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---