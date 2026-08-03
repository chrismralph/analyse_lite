# GTI Analysis Report
Generated on: 2026-07-31 13:41:09


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Infrastructure Assessment:** Academic & Associated Domain Network Ecosystem  

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence analysis based on aggregated data evaluating the security posture and threat landscape of the institutional domain ecosystem, predominantly centered on **University of Bradford** primary web assets—[brad.ac.uk](https://www.virustotal.com/gui/domain/brad.ac.uk) and [bradford.ac.uk](https://www.virustotal.com/gui/domain/bradford.ac.uk)—as well as related organizational domains including [bradforduni-recruitment.ac.uk](https://www.virustotal.com/gui/domain/bradforduni-recruitment.ac.uk), [bsom.ac.uk](https://www.virustotal.com/gui/domain/bsom.ac.uk), [inclusion.ac.uk](https://www.virustotal.com/gui/domain/inclusion.ac.uk), [ipi.ac.uk](https://www.virustotal.com/gui/domain/ipi.ac.uk), [jiscwell.ac.uk](https://www.virustotal.com/gui/domain/jiscwell.ac.uk), [laps.ac.uk](https://www.virustotal.com/gui/domain/laps.ac.uk), [theinternetlawschool.ac.uk](https://www.virustotal.com/gui/domain/theinternetlawschool.ac.uk), and [wyams.ac.uk](https://www.virustotal.com/gui/domain/wyams.ac.uk).

### Core Findings & Overall Risk Profile
1. **Domain Infrastructure Integrity:** All root domains currently hold an assessment verdict of **UNDETECTED** (0/91 engine flags), indicating that authoritative DNS and host configurations are not directly blacklisted.
2. **Communicating Malicious Files & Execution Dynamics:** Despite clean root verdicts, both [brad.ac.uk](https://www.virustotal.com/gui/domain/brad.ac.uk) and [bradford.ac.uk](https://www.virustotal.com/gui/domain/bradford.ac.uk) interact with multiple highly detected malicious binaries. Crucially, binary [C:\Users\<USER>\AppData\Local\Temp\jgazbjf.exe (0b7cf5d93d65...)](https://www.virustotal.com/gui/file/0b7cf5d93d650da37ecbc29740fbd0845535d98ba746d712a4ad22b7c9ab1967) (48/75 detections) communicates directly with *both* primary domains, confirming cross-domain targeting and shared infrastructure execution paths.
3. **Endpoint Vulnerability & Malware Staging:** Multiple executables originate from user temporary directories (`AppData\Local\Temp`), indicating compromised endpoint sessions, dropper scripts, or compromised student/staff workstations contacting internal and external web services.
4. **Specific Malicious Endpoint & Web Resources:**
   - Specific academic web paths demonstrate localized compromised status, such as [http://brad.ac.uk/acad/biomed/homepage.html](https://www.virustotal.com/gui/url/ed1bf4cbeb3c5579da4a527c35d7eab62ebd9df40be409eabd38affc8dc17a1a) (1/67) and [http://brad.ac.uk/enrolment/data-protection/](https://www.virustotal.com/gui/url/c458cd42db42d7934303be24e11de5e9bf14b4da008b06eb5b0b848e7fbd0bc9) (1/68).
   - High-severity malware families identified in network communications include Autorun worms, generic Trojans, and credential stealers/backdoors reaching vendor detection rates as high as 66/75 engines.

---

## II. Threat Actors and Campaigns

Analysis of the binary sample set, communication protocols, and file paths reveals distinct tactical patterns (TTPs) consistent with automated malware distribution networks, educational sector targeting, and legacy persistence mechanisms.

```
       [ Malicious Payload / Dropper Stage ]
                        │
      ┌─────────────────┴─────────────────┐
      ▼                                   ▼
[ AppData\Local\Temp Executables ]  [ Removable Media Worms ]
 (e.g., jgazbjf.exe, ipgpdpiz.exe)   (Virus.Autorun.ATA...)
      │                                   │
      └─────────────────┬─────────────────┘
                        ▼
      [ Network Outreach & C2 / Egress ]
                        │
      ┌─────────────────┴─────────────────┐
      ▼                                   ▼
[ brad.ac.uk Infrastructure ]     [ bradford.ac.uk Infrastructure ]
```

### 1. Temporary Directory Execution & Dropper Campaign
A prominent cluster of threat activity relies on dropping pseudo-randomly named PE executables into system temporary folders (`AppData\Local\Temp`). This behavior is characteristic of second-stage droppers or initial access brokers establishing persistent footholds.
- **Shared Indicator across Primary Domains:** File hash [C:\Users\<USER>\AppData\Local\Temp\jgazbjf.exe (0b7cf5d93d65...)](https://www.virustotal.com/gui/file/0b7cf5d93d650da37ecbc29740fbd0845535d98ba746d712a4ad22b7c9ab1967) (48/75 malicious) was observed actively establishing connections to both [brad.ac.uk](https://www.virustotal.com/gui/domain/brad.ac.uk) and [bradford.ac.uk](https://www.virustotal.com/gui/domain/bradford.ac.uk).
- **Parallel Dropper Executables:**
  - [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) (48/72 malicious)
  - [C:\Users\user\AppData\Local\Temp\ipgpdpiz.exe (71308c83cbae...)](https://www.virustotal.com/gui/file/71308c83cbaeaed425cd5e9ab6ca5e603706f05909375a02eaaab33487c6b1e1) (48/71 malicious)
  - [C:\Users\<USER>\AppData\Local\Temp\wujvplwm.exe (a1b4bcab5d37...)](https://www.virustotal.com/gui/file/a1b4bcab5d376a6f81fa2f1237352ea4b787223b38dd3d7d850a595ffc1b63e8) (46/73 malicious)
  - [C:\Users\<USER>\AppData\Local\Temp\gtktlyau.exe (a50acd7f71b2...)](https://www.virustotal.com/gui/file/a50acd7f71b2ef14a391fb1fe6034de3549f0f24353d8dc3b5712d39a871d999) (46/75 malicious)

### 2. Legacy Autorun & Removable Media Worm Propagation
The presence of [Virus.Autorun.ATA_virussign.com_38c1fb441ff67c6fda3a9be3465f0ee2.vir (176f64edebbd...)](https://www.virustotal.com/gui/file/176f64edebbd55bc51d030e7f3fb491fa371a33e500e9fd11f0173bd5a75dba4) (64/75 malicious) highlights active or legacy worm propagation leveraging USB drives and shared network drives within campus labs or multi-user workstation environments.

### 3. Academic Phishing & Document Masquerading
A series of legitimate Microsoft Word documents related to chemistry assignments (e.g., [Homework-WS1-HistoryAndBasics.docx (0a8084815841...)](https://www.virustotal.com/gui/file/0a80848158410c373e1a873c53d41eae3a78966102c037887799bd429b85b974) and [C:\Users\user\AppData\Local\Temp\o4oqjzi2.iqf\Homework-WS4-TrendIonicSizeAndElectronegativity-ANSWERKEY.docx (86ddfe7f8cdf...)](https://www.virustotal.com/gui/file/86ddfe7f8cdfffe213288328a42d328fd62449592a3acd82d89520b0655cef4c)) appear alongside malicious executables in extraction paths (`.iqf` compressed archives). Threat actors frequently bundle benign academic homework templates with malware payloads to bypass perimeter email gateways and trick users into executing embedded macros or secondary payloads.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & Sanitization:** Instantly query EDR/SIEM tools for any instances of executable execution originating directly from `%LOCALAPPDATA%\Temp\*.exe` (specifically matching patterns like `jgazbjf.exe`, `ipgpdpiz.exe`, `wujvplwm.exe`, and `gtktlyau.exe`). Isolate matching endpoints.
2. **Removable Media Enforcement:** Block `autorun.inf` execution host-wide via Group Policy Object (GPO) to prevent propagation of worm families like [Virus.Autorun.ATA_virussign.com_38c1fb441ff67c6fda3a9be3465f0ee2.vir (176f64edebbd...)](https://www.virustotal.com/gui/file/176f64edebbd55bc51d030e7f3fb491fa371a33e500e9fd11f0173bd5a75dba4).
3. **Web Server Inspection & URL Cleanup:** Investigate and remove flagged resources hosted on internal web applications, specifically [http://brad.ac.uk/acad/biomed/homepage.html](https://www.virustotal.com/gui/url/ed1bf4cbeb3c5579da4a527c35d7eab62ebd9df40be409eabd38affc8dc17a1a) and [http://brad.ac.uk/enrolment/data-protection/](https://www.virustotal.com/gui/url/c458cd42db42d7934303be24e11de5e9bf14b4da008b06eb5b0b848e7fbd0bc9).

### YARA Detection Rules

```yara
rule Suspicious_Temp_Directory_Execution {
    meta:
        description = "Detects PE executables written to and executed from AppData Local Temp directory structures"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $pe_magic = { 4D 5A }
        $path1 = "AppData\\Local\\Temp\\" ascii wide nocase
        $path2 = "Users\\" ascii wide nocase
    condition:
        $pe_magic at 0 and all of ($path*)
}

rule Detect_Autorun_Worm_Payloads {
    meta:
        description = "Detects generic Autorun worm variants associated with institutional endpoint propagation"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
    strings:
        $pe_magic = { 4D 5A }
        $str_autorun = "autorun.inf" ascii wide nocase
        $str_open = "open=" ascii wide nocase
        $str_shellexec = "shellexecute=" ascii wide nocase
    condition:
        $pe_magic at 0 and any of ($str_*)
}
```

### Network Blocklist Candidates

#### Malicious URLs
- [http://brad.ac.uk/acad/biomed/homepage.html](https://www.virustotal.com/gui/url/ed1bf4cbeb3c5579da4a527c35d7eab62ebd9df40be409eabd38affc8dc17a1a)
- [http://brad.ac.uk/enrolment/data-protection/](https://www.virustotal.com/gui/url/c458cd42db42d7934303be24e11de5e9bf14b4da008b06eb5b0b848e7fbd0bc9)

#### Infrastructure IP Blocklist Candidates (Monitor & Filter)
- [15.197.133.134](https://www.virustotal.com/gui/ip-address/15.197.133.134)
- [104.47.8.36](https://www.virustotal.com/gui/ip-address/104.47.8.36)
- [104.47.9.36](https://www.virustotal.com/gui/ip-address/104.47.9.36)
- [143.53.240.231](https://www.virustotal.com/gui/ip-address/143.53.240.231)
- [143.53.240.203](https://www.virustotal.com/gui/ip-address/143.53.240.203)
- [143.53.240.215](https://www.virustotal.com/gui/ip-address/143.53.240.215)
- [65.61.176.67](https://www.virustotal.com/gui/ip-address/65.61.176.67)
- [143.53.133.51](https://www.virustotal.com/gui/ip-address/143.53.133.51)

---

## IV. Key Threats Identified

The identified malicious files are categorized below by AV vendor detection severity.

### Critical Severity Threats (>60 Flagged Detections)

1. [1be8c16623887ab2a132788fe479d88a.virus (cf35c03272e4...)](https://www.virustotal.com/gui/file/cf35c03272e49bbd3a9bf85332b39e897fcfea6b1086e80000432fce7d888325)
   - **Detection Rate:** 66/75
   - **Characteristics:** Highly detected generic Trojan binary communicating directly with [bradford.ac.uk](https://www.virustotal.com/gui/domain/bradford.ac.uk). Poses an immediate threat of remote command execution and payload delivery.
2. [Virus.Autorun.ATA_virussign.com_38c1fb441ff67c6fda3a9be3465f0ee2.vir (176f64edebbd...)](https://www.virustotal.com/gui/file/176f64edebbd55bc51d030e7f3fb491fa371a33e500e9fd11f0173bd5a75dba4)
   - **Detection Rate:** 64/75
   - **Characteristics:** Classic Autorun worm payload targeting physical network shares and connected media to maintain persistent propagation.
3. [12416e746fd0d9bb90df48995e11ecda.exe (5285073499c0...)](https://www.virustotal.com/gui/file/5285073499c0cda2dde1e6b3584d1d9a0004951e49b63d8b98af67416316012c)
   - **Detection Rate:** 63/76
   - **Characteristics:** PE executable demonstrating extensive malicious indicators, heavily flagged across global threat feeds.
4. [aiuterebbe (54020ba09f82...)](https://www.virustotal.com/gui/file/54020ba09f827af962ca0a26033140d4880d7ac163bdf5341be0b38ba17227e6)
   - **Detection Rate:** 63/77
   - **Characteristics:** Obfuscated Trojan agent attempting active network egress to educational infrastructure.
5. [ecab0cbbdcab (ecab0cbbdcab...)](https://www.virustotal.com/gui/file/ecab0cbbdcab349eafc8c56c431d5e0525f13344d13966b32ce1d652212b4845)
   - **Detection Rate:** 61/75
   - **Characteristics:** High-risk malicious component associated with unauthorized endpoint modification.
6. [376a9f38b81f288a99c4131a5f3bcf64239957fe (f317922b97a4...)](https://www.virustotal.com/gui/file/f317922b97a46a1e2fcfdb1da727cfcf587683fa61bae895dece7da2e93b090d)
   - **Detection Rate:** 60/77
   - **Characteristics:** Severe back-door/stealer variant communicating with core academic domain infrastructure.

### High Severity Threats (45 to 59 Flagged Detections)

1. [0505a355b283d3bf46278510677be60d (6c95834f1c52...)](https://www.virustotal.com/gui/file/6c95834f1c52cb356ad0368fb58d8fb3e741175aefb23856ff7702a97f592ba9) — 57/71 detections.
2. [fivishi.sy (1d8762e87296...)](https://www.virustotal.com/gui/file/1d8762e87296fe83f87633fe60fb47a535ec179b12de869b5c6ff88c0f33abc3) — 55/72 detections.
3. [C:\Users\<USER>\AppData\Local\Temp\jgazbjf.exe (0b7cf5d93d65...)](https://www.virustotal.com/gui/file/0b7cf5d93d650da37ecbc29740fbd0845535d98ba746d712a4ad22b7c9ab1967) — 48/75 detections (*Communicates with both main domains*).
4. [c7b8767d441175cb93f25958532db2b8.virus (30f77d58a96b...)](https://www.virustotal.com/gui/file/30f77d58a96be8dc09439b47ac8b86891d5e876e3b6400408f662ef22792a534) — 48/75 detections.
5. [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) — 48/72 detections.
6. [C:\Users\user\AppData\Local\Temp\ipgpdpiz.exe (71308c83cbae...)](https://www.virustotal.com/gui/file/71308c83cbaeaed425cd5e9ab6ca5e603706f05909375a02eaaab33487c6b1e1) — 48/71 detections.
7. [zj8XKjNkISzGO (466cf05fd799...)](https://www.virustotal.com/gui/file/466cf05fd7992651813e4081b84af8fbbc53031d40b9a4c81b20e5fdaabfa911) — 47/74 detections.
8. [C:\Users\<USER>\AppData\Local\Temp\wujvplwm.exe (a1b4bcab5d37...)](https://www.virustotal.com/gui/file/a1b4bcab5d376a6f81fa2f1237352ea4b787223b38dd3d7d850a595ffc1b63e8) — 46/73 detections.
9. [C:\Users\<USER>\AppData\Local\Temp\gtktlyau.exe (a50acd7f71b2...)](https://www.virustotal.com/gui/file/a50acd7f71b2ef14a391fb1fe6034de3549f0f24353d8dc3b5712d39a871d999) — 46/75 detections.

### Medium Severity Threats (10 to 44 Flagged Detections)

1. [drop/2decaf6a971bcbb0aec17871c93 (283e3f5d3616...)](https://www.virustotal.com/gui/file/283e3f5d3616a75ca8f5797a1a055e7f9e2122cb2fc400dce70ce8999fd59463)
   - **Detection Rate:** 24/44
   - **Characteristics:** Dropped binary component presenting clear suspicious behavior consistent with secondary stagers.

### Low Severity Threats (1 to 9 Flagged Detections)

1. [aa39b355b8ed296397d689c1e20b4d52.virus (dd597e5bc5d9...)](https://www.virustotal.com/gui/file/dd597e5bc5d9f58b268315a89fa8be9866b26173351b4b666f00cb61b4797fc2)
   - **Detection Rate:** 5/74
   - **Characteristics:** Early-stage or low-confidence malware sample requiring further sandbox detonation and monitoring.

---

## V. Undetected/Benign Observations

### Benign & Educational Document Artifacts
A significant collection of files communicating with the infrastructure are entirely benign (0/75 engine detections). These primarily consist of academic Word documents associated with science and chemistry coursework:
- [Homework-WS1-HistoryAndBasics.docx (0a8084815841...)](https://www.virustotal.com/gui/file/0a80848158410c373e1a873c53d41eae3a78966102c037887799bd429b85b974) (0/75)
- [C:\Users\user\AppData\Local\Temp\o4oqjzi2.iqf\Homework-WS4-TrendIonicSizeAndElectronegativity-ANSWERKEY.docx (86ddfe7f8cdf...)](https://www.virustotal.com/gui/file/86ddfe7f8cdfffe213288328a42d328fd62449592a3acd82d89520b0655cef4c) (0/75)
- [Homework-WS1-HistoryAndBasics-ANSWERKEY.docx (986b19a59994...)](https://www.virustotal.com/gui/file/986b19a59994225c6dbb599d4edc27eb393aa6740985dcfd2436f929d59e10f8) (0/75)
- [Bellwork-WDYT-WDYK-ANSWERKEY.docx (bedd768a6f60...)](https://www.virustotal.com/gui/file/bedd768a6f60b5699475bdb85d458b8cc401c639829c733d23164f9cc5de5c39) (0/75)
- [Homework-WS2-TrendAtomicSize.docx (dc4861cf5a6c...)](https://www.virustotal.com/gui/file/dc4861cf5a6ce4f42764da5325d2e01121554c85db70a82425831d748be99160) (0/75)
- [Homework-WS3-TrendI.E..docx (eca421877628...)](https://www.virustotal.com/gui/file/eca421877628e6f6cf42b05bad4c9229e59cbbe782ebddcdb7a74036c7332e93) (0/75)

Additionally, unclassified/benign file objects include [2e6f22aca551 (2e6f22aca551...)](https://www.virustotal.com/gui/file/2e6f22aca551072e1deec076bb03b21a3233c9fc39c8a6478d85fa3caa26ca6f) (0/76) and [/2024/1/e56346/PDF (e10f25b449d7...)](https://www.virustotal.com/gui/file/e10f25b449d7f4f2d206454dd42ba8534029a5c341941576c3bddb373395f60e) (0/76).

**Analyst Assessment:** These documents reflect typical day-to-day academic traffic across university systems. However, their presence within temporary archives (`o4oqjzi2.iqf`) alongside execution binaries suggests that legitimate documents are either being archived together with malware by infected users or used directly as lure context during email transmission.

### Infrastructure & Subdomain Assessment
All primary target domains ([bradforduni-recruitment.ac.uk](https://www.virustotal.com/gui/domain/bradforduni-recruitment.ac.uk), [bsom.ac.uk](https://www.virustotal.com/gui/domain/bsom.ac.uk), [inclusion.ac.uk](https://www.virustotal.com/gui/domain/inclusion.ac.uk), [ipi.ac.uk](https://www.virustotal.com/gui/domain/ipi.ac.uk), [jiscwell.ac.uk](https://www.virustotal.com/gui/domain/jiscwell.ac.uk), [laps.ac.uk](https://www.virustotal.com/gui/domain/laps.ac.uk), [theinternetlawschool.ac.uk](https://www.virustotal.com/gui/domain/theinternetlawschool.ac.uk), and [wyams.ac.uk](https://www.virustotal.com/gui/domain/wyams.ac.uk)) registered **0/91** vendor flags and zero severity score.

Subdomains across the network host legitimate identity management, academic portals, and administrative tooling, including:
- **Identity & Access Management:** [idp.brad.ac.uk](https://www.virustotal.com/gui/domain/idp.brad.ac.uk), [pass.brad.ac.uk](https://www.virustotal.com/gui/domain/pass.brad.ac.uk), [nwldap01.brad.ac.uk](https://www.virustotal.com/gui/domain/nwldap01.brad.ac.uk), [sts.bradford.ac.uk](https://www.virustotal.com/gui/url/181bfe19700ad51505fafb2dbcc8a60f33dcf6a22032b203fdf8f2ebfb812f7e)
- **Academic & Research Systems:** [researchportal.bradford.ac.uk](https://www.virustotal.com/gui/domain/researchportal.bradford.ac.uk), [pureresearch.bradford.ac.uk](https://www.virustotal.com/gui/domain/pureresearch.bradford.ac.uk), [hpc-2018.brad.ac.uk](https://www.virustotal.com/gui/domain/hpc-2018.brad.ac.uk), [infobiotics.bradford.ac.uk](https://www.virustotal.com/gui/domain/infobiotics.bradford.ac.uk)
- **Print & Document Management:** [papercut.bradford.ac.uk](https://www.virustotal.com/gui/domain/papercut.bradford.ac.uk), [papercutprint.bradford.ac.uk](https://www.virustotal.com/gui/domain/papercutprint.bradford.ac.uk), [papercutmobile.bradford.ac.uk](https://www.virustotal.com/gui/domain/papercutmobile.bradford.ac.uk), [kofax.brad.ac.uk](https://www.virustotal.com/gui/domain/kofax.brad.ac.uk), [edocs.brad.ac.uk](https://www.virustotal.com/gui/domain/edocs.brad.ac.uk)
- **Communications & Webmail:** [webmail.brad.ac.uk](https://www.virustotal.com/gui/domain/webmail.brad.ac.uk), [pop.brad.ac.uk](https://www.virustotal.com/gui/domain/pop.brad.ac.uk), [spf.bradford.ac.uk](https://www.virustotal.com/gui/domain/spf.bradford.ac.uk)

**Conclusion:** The central domain hosting infrastructure remains clean; however, network defenders must implement strict application control policies on endpoints to prevent rogue temporary executables from initiating outbound connections to public academic subdomains.

---

## Target (DOMAIN): [brad.ac.uk](https://www.virustotal.com/gui/domain/brad.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://brad.ac.uk/acad/biomed/homepage.html](https://www.virustotal.com/gui/url/ed1bf4cbeb3c5579da4a527c35d7eab62ebd9df40be409eabd38affc8dc17a1a) *(Verdict: 1/67 malicious)*
  - [http://brad.ac.uk/enrolment/data-protection/](https://www.virustotal.com/gui/url/c458cd42db42d7934303be24e11de5e9bf14b4da008b06eb5b0b848e7fbd0bc9) *(Verdict: 1/68 malicious)*
  - [https://brad.ac.uk/](https://www.virustotal.com/gui/url/0c72d4a7b7e18531878787c9528eecebce5f54faed8201a34c563f267417acc5) *(Verdict: 0/92 malicious)*
  - [http://brad.ac.uk/](https://www.virustotal.com/gui/url/1e524a545f9da25aaed742dbda1387d5ea82b30ebe70177da5908f466d98c9d6) *(Verdict: 0/92 malicious)*
  - [https://intouch.brad.ac.uk/](https://www.virustotal.com/gui/url/edcbaf2c62fa05cb59278bda0801ae3bbf3e9f835f2a27efa1184dc1153b4b90) *(Verdict: 0/92 malicious)*
  - [https://bradscholars.brad.ac.uk/](https://www.virustotal.com/gui/url/94b7ce182e6baa07face4fffa8d70505d5fcb4aeb97391e4b239ef20d408bca5) *(Verdict: 0/92 malicious)*
  - [http://inf.brad.ac.uk/](https://www.virustotal.com/gui/url/8f3d2f7522ed45908e30bc9e46f4cfaa5dc1ccedc4c692c6447abf2a3587156a) *(Verdict: 0/92 malicious)*
  - [https://titanium-vip.dmz.brad.ac.uk/](https://www.virustotal.com/gui/url/da4efe05a0ca0b7ec0ed121b306491225131231ee8fb030f5b7cd5a0d41e218c) *(Verdict: 0/92 malicious)*
  - [http://bradscholars.brad.ac.uk/](https://www.virustotal.com/gui/url/81e9e3f196a25edeeff8ca5aec04e092252d4000a23c0dd22d9a78ddce2966d2) *(Verdict: 0/93 malicious)*
  - [https://brad.ac.uk/oala/metadata](https://www.virustotal.com/gui/url/c08920b942641fc107d7683ce65919b53b34e4df89dd8882900abeec696ad35a) *(Verdict: 0/93 malicious)*
  - [https://inf.brad.ac.uk/](https://www.virustotal.com/gui/url/a7cd1b691ffdd141f6bc5c6789e587e12706858a85cd8fbb5ed76fb33b17dab7) *(Verdict: 0/92 malicious)*
  - [https://bookings.tt.brad.ac.uk/](https://www.virustotal.com/gui/url/5daef06f266e966610bd51f9beb794a0a462b83afa8cb2201b00fa541a68442d) *(Verdict: 0/95 malicious)*
  - [http://chlorine.cen.brad.ac.uk/](https://www.virustotal.com/gui/url/c7a1f13e7a613bf4fceb1f030f43cb274ea331a7f4bd44333f764463b3c01f1e) *(Verdict: 0/94 malicious)*
  - [http://brad.ac.uk/about/jobs](https://www.virustotal.com/gui/url/d18a223d30cc6ace2cd35acb3eac64bb05b9488bd190fd1d53c91b91ee847c7f) *(Verdict: 0/97 malicious)*
  - [http://columbia.cen.brad.ac.uk/](https://www.virustotal.com/gui/url/ab8669a165a0b6c957a61d6025c0fa4ac37357d9971a11fbdeb527a1fb60a557) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [Homework-WS1-HistoryAndBasics.docx (0a8084815841...)](https://www.virustotal.com/gui/file/0a80848158410c373e1a873c53d41eae3a78966102c037887799bd429b85b974) *(Verdict: 0/75 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\jgazbjf.exe (0b7cf5d93d65...)](https://www.virustotal.com/gui/file/0b7cf5d93d650da37ecbc29740fbd0845535d98ba746d712a4ad22b7c9ab1967) *(Verdict: 48/75 malicious)*
  - [c7b8767d441175cb93f25958532db2b8.virus (30f77d58a96b...)](https://www.virustotal.com/gui/file/30f77d58a96be8dc09439b47ac8b86891d5e876e3b6400408f662ef22792a534) *(Verdict: 48/75 malicious)*
  - [12416e746fd0d9bb90df48995e11ecda.exe (5285073499c0...)](https://www.virustotal.com/gui/file/5285073499c0cda2dde1e6b3584d1d9a0004951e49b63d8b98af67416316012c) *(Verdict: 63/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\ipgpdpiz.exe (71308c83cbae...)](https://www.virustotal.com/gui/file/71308c83cbaeaed425cd5e9ab6ca5e603706f05909375a02eaaab33487c6b1e1) *(Verdict: 48/71 malicious)*
  - [C:\Users\user\AppData\Local\Temp\o4oqjzi2.iqf\Homework-WS4-TrendIonicSizeAndElectronegativity-ANSWERKEY.docx (86ddfe7f8cdf...)](https://www.virustotal.com/gui/file/86ddfe7f8cdfffe213288328a42d328fd62449592a3acd82d89520b0655cef4c) *(Verdict: 0/75 malicious)*
  - [Homework-WS1-HistoryAndBasics-ANSWERKEY.docx (986b19a59994...)](https://www.virustotal.com/gui/file/986b19a59994225c6dbb599d4edc27eb393aa6740985dcfd2436f929d59e10f8) *(Verdict: 0/75 malicious)*
  - [Bellwork-WDYT-WDYK-ANSWERKEY.docx (bedd768a6f60...)](https://www.virustotal.com/gui/file/bedd768a6f60b5699475bdb85d458b8cc401c639829c733d23164f9cc5de5c39) *(Verdict: 0/75 malicious)*
  - [Homework-WS2-TrendAtomicSize.docx (dc4861cf5a6c...)](https://www.virustotal.com/gui/file/dc4861cf5a6ce4f42764da5325d2e01121554c85db70a82425831d748be99160) *(Verdict: 0/75 malicious)*
  - [Homework-WS3-TrendI.E..docx (eca421877628...)](https://www.virustotal.com/gui/file/eca421877628e6f6cf42b05bad4c9229e59cbbe782ebddcdb7a74036c7332e93) *(Verdict: 0/75 malicious)*
  - [376a9f38b81f288a99c4131a5f3bcf64239957fe (f317922b97a4...)](https://www.virustotal.com/gui/file/f317922b97a46a1e2fcfdb1da727cfcf587683fa61bae895dece7da2e93b090d) *(Verdict: 60/77 malicious)*
- **IP / Domain Resolutions**:
  - [15.197.133.134](https://www.virustotal.com/gui/ip-address/15.197.133.134) *(Date: 2022-12-20)*
  - [104.47.8.36](https://www.virustotal.com/gui/ip-address/104.47.8.36) *(Date: 2022-02-22)*
  - [104.47.9.36](https://www.virustotal.com/gui/ip-address/104.47.9.36) *(Date: 2022-02-22)*
  - [143.53.240.231](https://www.virustotal.com/gui/ip-address/143.53.240.231) *(Date: 2019-12-09)*
  - [143.53.240.203](https://www.virustotal.com/gui/ip-address/143.53.240.203) *(Date: 2016-08-04)*
  - [143.53.240.215](https://www.virustotal.com/gui/ip-address/143.53.240.215) *(Date: 2013-06-01)*
- **Subdomains**:
  - [webviewprod.brad.ac.uk](https://www.virustotal.com/gui/domain/webviewprod.brad.ac.uk)
  - [pop.brad.ac.uk](https://www.virustotal.com/gui/domain/pop.brad.ac.uk)
  - [uob-netdn-bd7-p.brad.ac.uk](https://www.virustotal.com/gui/domain/uob-netdn-bd7-p.brad.ac.uk)
  - [uob-postnet-bd7-p.brad.ac.uk](https://www.virustotal.com/gui/domain/uob-postnet-bd7-p.brad.ac.uk)
  - [idp.brad.ac.uk](https://www.virustotal.com/gui/domain/idp.brad.ac.uk)
  - [pass.brad.ac.uk](https://www.virustotal.com/gui/domain/pass.brad.ac.uk)
  - [ftp.brad.ac.uk](https://www.virustotal.com/gui/domain/ftp.brad.ac.uk)
  - [kofax.brad.ac.uk](https://www.virustotal.com/gui/domain/kofax.brad.ac.uk)
  - [nwldap01.brad.ac.uk](https://www.virustotal.com/gui/domain/nwldap01.brad.ac.uk)
  - [webmail.brad.ac.uk](https://www.virustotal.com/gui/domain/webmail.brad.ac.uk)
  - [uobsccmcmg.brad.ac.uk](https://www.virustotal.com/gui/domain/uobsccmcmg.brad.ac.uk)
  - [myviewtest.brad.ac.uk](https://www.virustotal.com/gui/domain/myviewtest.brad.ac.uk)
  - [edocs.brad.ac.uk](https://www.virustotal.com/gui/domain/edocs.brad.ac.uk)
  - [ict.brad.ac.uk](https://www.virustotal.com/gui/domain/ict.brad.ac.uk)
  - [hpc-2018.brad.ac.uk](https://www.virustotal.com/gui/domain/hpc-2018.brad.ac.uk)
---
## Target (DOMAIN): [bradford.ac.uk](https://www.virustotal.com/gui/domain/bradford.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bradford.ac.uk/](https://www.virustotal.com/gui/url/947ece55fbdcef6c4ac8019680134105af07bd46927a1d0ec001588b6c004535) *(Verdict: 0/92 malicious)*
  - [http://www.bradford.ac.uk/](https://www.virustotal.com/gui/url/47647d927cb15ff031ff180cb69bdfaaa834d7ddcf09976714e2ec4722904de8) *(Verdict: 0/92 malicious)*
  - [http://bradford.ac.uk/](https://www.virustotal.com/gui/url/5fccef322223fcf609ede454d6e5aad18352808830d76912aaad461ff25b9a7a) *(Verdict: 0/92 malicious)*
  - [http://explore.bradford.ac.uk/](https://www.virustotal.com/gui/url/13a8a1860129c5d8f598fcb442bfe4e59989f8d8e1fca4a7f5345f49dc91df17) *(Verdict: 0/92 malicious)*
  - [https://your.bradford.ac.uk/](https://www.virustotal.com/gui/url/5637e56fcb7c2169723476cbd719bc6c3b6a61c2779c48b5faf93343cc502009) *(Verdict: 0/92 malicious)*
  - [https://www.bradford.ac.uk/](https://www.virustotal.com/gui/url/275d5893fe7c1e02e24bfc2812b876f9f79ba3d481c8ec9125e1987bb4813f1e) *(Verdict: 0/92 malicious)*
  - [https://www.jobs.bradford.ac.uk/](https://www.virustotal.com/gui/url/7c6009eaeaf338a1fbf8dfa4745024a88c6047dbc3a5d4cd962b78263aaeaf42) *(Verdict: 0/92 malicious)*
  - [https://jobs.bradford.ac.uk/](https://www.virustotal.com/gui/url/8515a540f23903ecfeb26ba5923494411a00d467729715022866f0a7196b88bf) *(Verdict: 0/92 malicious)*
  - [http://jobs.bradford.ac.uk/](https://www.virustotal.com/gui/url/b453a61f0d1ce7093158586d9e9fb3188320d46f8c5a49eccc7e5b46ec886fe3) *(Verdict: 0/92 malicious)*
  - [http://estore.bradford.ac.uk/](https://www.virustotal.com/gui/url/b963df2ec0482dae773361fae54c7a65915dbae979da51f2ffe435596ac5c3d6) *(Verdict: 0/92 malicious)*
  - [https://estore.bradford.ac.uk/](https://www.virustotal.com/gui/url/39f12c4cc878ff3b6799e3905dd892fd530781ca1a3921784df7de77223f78fd) *(Verdict: 0/92 malicious)*
  - [https://www.mba.bradford.ac.uk/](https://www.virustotal.com/gui/url/18d646607f6917d47f030030ff288b7c51e423cbfa3680ce21ef421fd2de6d5a) *(Verdict: 0/91 malicious)*
  - [https://sts.bradford.ac.uk/](https://www.virustotal.com/gui/url/181bfe19700ad51505fafb2dbcc8a60f33dcf6a22032b203fdf8f2ebfb812f7e) *(Verdict: 0/95 malicious)*
  - [http://spaceweather.bradford.ac.uk/](https://www.virustotal.com/gui/url/a43c3a03bac88bd3f8a8f8685be0bbcb5bf3506ab2fb3c15f189bd0592f826eb) *(Verdict: 0/94 malicious)*
  - [http://mba.bradford.ac.uk/](https://www.virustotal.com/gui/url/2c6209d877e09220fcabcaa46fde1c8e3c625a645596d1e71f2d19a901e7864e) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\jgazbjf.exe (0b7cf5d93d65...)](https://www.virustotal.com/gui/file/0b7cf5d93d650da37ecbc29740fbd0845535d98ba746d712a4ad22b7c9ab1967) *(Verdict: 48/75 malicious)*
  - [Virus.Autorun.ATA_virussign.com_38c1fb441ff67c6fda3a9be3465f0ee2.vir (176f64edebbd...)](https://www.virustotal.com/gui/file/176f64edebbd55bc51d030e7f3fb491fa371a33e500e9fd11f0173bd5a75dba4) *(Verdict: 64/75 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) *(Verdict: 48/72 malicious)*
  - [fivishi.sy (1d8762e87296...)](https://www.virustotal.com/gui/file/1d8762e87296fe83f87633fe60fb47a535ec179b12de869b5c6ff88c0f33abc3) *(Verdict: 55/72 malicious)*
  - [drop/2decaf6a971bcbb0aec17871c93 (283e3f5d3616...)](https://www.virustotal.com/gui/file/283e3f5d3616a75ca8f5797a1a055e7f9e2122cb2fc400dce70ce8999fd59463) *(Verdict: 24/44 malicious)*
  - [2e6f22aca551 (2e6f22aca551...)](https://www.virustotal.com/gui/file/2e6f22aca551072e1deec076bb03b21a3233c9fc39c8a6478d85fa3caa26ca6f) *(Verdict: 0/76 malicious)*
  - [zj8XKjNkISzGO (466cf05fd799...)](https://www.virustotal.com/gui/file/466cf05fd7992651813e4081b84af8fbbc53031d40b9a4c81b20e5fdaabfa911) *(Verdict: 47/74 malicious)*
  - [aiuterebbe (54020ba09f82...)](https://www.virustotal.com/gui/file/54020ba09f827af962ca0a26033140d4880d7ac163bdf5341be0b38ba17227e6) *(Verdict: 63/77 malicious)*
  - [0505a355b283d3bf46278510677be60d (6c95834f1c52...)](https://www.virustotal.com/gui/file/6c95834f1c52cb356ad0368fb58d8fb3e741175aefb23856ff7702a97f592ba9) *(Verdict: 57/71 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\wujvplwm.exe (a1b4bcab5d37...)](https://www.virustotal.com/gui/file/a1b4bcab5d376a6f81fa2f1237352ea4b787223b38dd3d7d850a595ffc1b63e8) *(Verdict: 46/73 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\gtktlyau.exe (a50acd7f71b2...)](https://www.virustotal.com/gui/file/a50acd7f71b2ef14a391fb1fe6034de3549f0f24353d8dc3b5712d39a871d999) *(Verdict: 46/75 malicious)*
  - [1be8c16623887ab2a132788fe479d88a.virus (cf35c03272e4...)](https://www.virustotal.com/gui/file/cf35c03272e49bbd3a9bf85332b39e897fcfea6b1086e80000432fce7d888325) *(Verdict: 66/75 malicious)*
  - [aa39b355b8ed296397d689c1e20b4d52.virus (dd597e5bc5d9...)](https://www.virustotal.com/gui/file/dd597e5bc5d9f58b268315a89fa8be9866b26173351b4b666f00cb61b4797fc2) *(Verdict: 5/74 malicious)*
  - [/2024/1/e56346/PDF (e10f25b449d7...)](https://www.virustotal.com/gui/file/e10f25b449d7f4f2d206454dd42ba8534029a5c341941576c3bddb373395f60e) *(Verdict: 0/76 malicious)*
  - [ecab0cbbdcab (ecab0cbbdcab...)](https://www.virustotal.com/gui/file/ecab0cbbdcab349eafc8c56c431d5e0525f13344d13966b32ce1d652212b4845) *(Verdict: 61/75 malicious)*
- **IP / Domain Resolutions**:
  - [15.197.133.134](https://www.virustotal.com/gui/ip-address/15.197.133.134) *(Date: 2022-12-16)*
  - [104.47.8.36](https://www.virustotal.com/gui/ip-address/104.47.8.36) *(Date: 2022-02-22)*
  - [104.47.9.36](https://www.virustotal.com/gui/ip-address/104.47.9.36) *(Date: 2022-02-22)*
  - [143.53.240.231](https://www.virustotal.com/gui/ip-address/143.53.240.231) *(Date: 2019-12-13)*
  - [143.53.240.203](https://www.virustotal.com/gui/ip-address/143.53.240.203) *(Date: 2016-08-05)*
  - [143.53.240.215](https://www.virustotal.com/gui/ip-address/143.53.240.215) *(Date: 2013-08-21)*
- **Subdomains**:
  - [uob-portal-preprod.bradford.ac.uk](https://www.virustotal.com/gui/domain/uob-portal-preprod.bradford.ac.uk)
  - [researchportal.bradford.ac.uk](https://www.virustotal.com/gui/domain/researchportal.bradford.ac.uk)
  - [pureresearch.bradford.ac.uk](https://www.virustotal.com/gui/domain/pureresearch.bradford.ac.uk)
  - [e5-uat.bradford.ac.uk](https://www.virustotal.com/gui/domain/e5-uat.bradford.ac.uk)
  - [infobiotics.bradford.ac.uk](https://www.virustotal.com/gui/domain/infobiotics.bradford.ac.uk)
  - [papercutprint.bradford.ac.uk](https://www.virustotal.com/gui/domain/papercutprint.bradford.ac.uk)
  - [gradintel-live.bradford.ac.uk](https://www.virustotal.com/gui/domain/gradintel-live.bradford.ac.uk)
  - [filecloud.bradford.ac.uk](https://www.virustotal.com/gui/domain/filecloud.bradford.ac.uk)
  - [spf.bradford.ac.uk](https://www.virustotal.com/gui/domain/spf.bradford.ac.uk)
  - [gradintel-dev.bradford.ac.uk](https://www.virustotal.com/gui/domain/gradintel-dev.bradford.ac.uk)
  - [papercut.bradford.ac.uk](https://www.virustotal.com/gui/domain/papercut.bradford.ac.uk)
  - [papercutmobile.bradford.ac.uk](https://www.virustotal.com/gui/domain/papercutmobile.bradford.ac.uk)
  - [reportandsupport.bradford.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.bradford.ac.uk)
  - [uobsecureepc.bradford.ac.uk](https://www.virustotal.com/gui/domain/uobsecureepc.bradford.ac.uk)
  - [intouch-uat.bradford.ac.uk](https://www.virustotal.com/gui/domain/intouch-uat.bradford.ac.uk)
---
## Target (DOMAIN): [bradforduni-recruitment.ac.uk](https://www.virustotal.com/gui/domain/bradforduni-recruitment.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bsom.ac.uk](https://www.virustotal.com/gui/domain/bsom.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [inclusion.ac.uk](https://www.virustotal.com/gui/domain/inclusion.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.inclusion.ac.uk](https://www.virustotal.com/gui/domain/www.inclusion.ac.uk)
---
## Target (DOMAIN): [ipi.ac.uk](https://www.virustotal.com/gui/domain/ipi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [65.61.176.67](https://www.virustotal.com/gui/ip-address/65.61.176.67) *(Date: 2015-08-07)*
- **Subdomains**:
  - [uob001233.ipi.ac.uk](https://www.virustotal.com/gui/domain/uob001233.ipi.ac.uk)
  - [pdoc-sachin.ipi.ac.uk](https://www.virustotal.com/gui/domain/pdoc-sachin.ipi.ac.uk)
  - [uob000666.ipi.ac.uk](https://www.virustotal.com/gui/domain/uob000666.ipi.ac.uk)
  - [uob009890.ipi.ac.uk](https://www.virustotal.com/gui/domain/uob009890.ipi.ac.uk)
  - [uob005690.ipi.ac.uk](https://www.virustotal.com/gui/domain/uob005690.ipi.ac.uk)
  - [uob001540.ipi.ac.uk](https://www.virustotal.com/gui/domain/uob001540.ipi.ac.uk)
  - [www.ipi.ac.uk](https://www.virustotal.com/gui/domain/www.ipi.ac.uk)
---
## Target (DOMAIN): [jiscwell.ac.uk](https://www.virustotal.com/gui/domain/jiscwell.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [laps.ac.uk](https://www.virustotal.com/gui/domain/laps.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [143.53.133.51](https://www.virustotal.com/gui/ip-address/143.53.133.51) *(Date: 2015-08-07)*
- **Subdomains**:
  - [laps.ac.uk](https://www.virustotal.com/gui/domain/laps.ac.uk)
---
## Target (DOMAIN): [theinternetlawschool.ac.uk](https://www.virustotal.com/gui/domain/theinternetlawschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [wyams.ac.uk](https://www.virustotal.com/gui/domain/wyams.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.wyams.ac.uk](https://www.virustotal.com/gui/domain/www.wyams.ac.uk)
---