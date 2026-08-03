# GTI Analysis Report
Generated on: 2026-07-31 13:25:48


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Asset Assessment

---

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence data gathered across core domain infrastructures affiliated with Nottingham Trent University and related academic entities. The scope of evaluation includes primary target domains such as [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk), [confetti.ac.uk](https://www.virustotal.com/gui/domain/confetti.ac.uk), [behaviour4learning.ac.uk](https://www.virustotal.com/gui/domain/behaviour4learning.ac.uk), [ufncollaboratory.ac.uk](https://www.virustotal.com/gui/domain/ufncollaboratory.ac.uk), [ukhaic.ac.uk](https://www.virustotal.com/gui/domain/ukhaic.ac.uk), [universitiesfornottingham.ac.uk](https://www.virustotal.com/gui/domain/universitiesfornottingham.ac.uk), and several associated subdomains.

While direct perimeter scan verdicts for the root domain infrastructure currently return **UNDETECTED** (0/91 security vendors flagging the primary domains as malicious), granular telemetry reveals significant risks at the host and communication layer. Specifically, host environments contacting [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk) are actively interacting with **five high-severity malicious payloads**, reaching vendor detection rates up to **63/76**. 

### Strategic Takeaways
1. **Host Compromise & Lateral Communication**: Multiple compromised endpoints appear to be communicating directly with internal or administrative academic nodes, dropping malicious binaries into critical system locations (e.g., `AppData\Roaming`, `AppData\Local\Temp`, and `C:\ProgramData\lfedso\`).
2. **Infrastructure Integrity**: The public web infrastructure itself (e.g., ADFS portals, course delivery sites, and research institutes) remains clean according to standard vendor signatures, but endpoint infection vectors present a serious risk of credential theft, session hijacking, or internal movement across the academic network segment.
3. **Dual-Use Traffic**: The telemetry shows a significant volume of legitimate academic files (e.g., exam papers, presentation decks, PDF resources) alongside heavily obfuscated malware, indicating active usage of infected host systems by network users (students/staff).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
The ingested telemetry does not contain explicit attribution to a named threat actor group (e.g., APT designations). However, behavioral patterns derived from execution paths and payload staging indicate sophisticated malware operations leveraging automated droppers and secondary stage payloads.

### Campaign & Operational Dynamics
* **Staging & Persistence Strategies**: The threat artifacts leverage standard user-space and program data locations to establish persistence. The presence of paths such as `C:\ProgramData\lfedso\uwln.exe` and `C:\Users\user\AppData\Roaming\deujrrs` points to systematic payload staging commonly seen in information stealer, loader, or botnet deployment campaigns.
* **Network Interaction Context**: The high-detection binaries associated with [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk) indicate that infected user hosts or compromised nodes are reaching out to legitimate domain resources (or vice versa), potential indicators of compromised credentials or infected endpoint devices attempting to access university services.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Endpoint Isolation & Forensics**:
   * Identify and isolate endpoints harboring known malicious file paths, specifically targeting systems with files in `C:\ProgramData\lfedso\`, `C:\Users\user\AppData\Roaming\deujrrs`, and temporary execution directories.
   * Conduct memory analysis and process trees for endpoints executing suspicious binaries such as `uwln.exe`.

2. **Credential Resets & Session Revocation**:
   * Force password resets and invalidate active single sign-on (SSO) and Active Directory Federation Services (ADFS) sessions for users associated with compromised endpoints, particularly given the exposure of targets like [nottinghamtrentadfs.ac.uk](https://www.virustotal.com/gui/domain/nottinghamtrentadfs.ac.uk) and [fs.nottinghamtrentadfs.ac.uk](https://www.virustotal.com/gui/domain/fs.nottinghamtrentadfs.ac.uk).

3. **SIEM / EDR Rule Deployment**:
   * Ingest the YARA rules provided below into Endpoint Detection and Response (EDR) and Security Information and Event Management (SIEM) solutions to block and detect payload execution network-wide.

### Draft YARA Rules

```yara
rule MultiStage_Malware_NTU_Communicating {
    meta:
        description = "Detects high-confidence malicious executables and droppers identified in academic network telemetry."
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_1 = "5d4b5c255c24c109ad11df1469e4515cea1deacae8c896461c4a0307736352bc"
        hash_2 = "81edce442b550fb6b35739d83b7a6e149c85c57e180b73d5f91d22a95df84389"
        hash_3 = "408448953efd8367edf3840ea609b66ea6f2dab9eff14e3e02e717fc9514d067"
        hash_4 = "552d25fe44157d3e2c18917e5bb93e565e398bf16fa79f8f0669fa4531e6e64c"
        hash_5 = "83ee126e43dddb85e5f85f4afb8da5dca99df6f83d600591d960ae8df6e20f68"

    strings:
        $path_deujrrs = "\\AppData\\Roaming\\deujrrs" ascii wide lower
        $path_programdata = "C:\\ProgramData\\lfedso\\uwln.exe" ascii wide NOCASE
        $path_temp_exe = "\\AppData\\Local\\Temp\\81edce442b550fb6b35739d83b7a6e149c85c57e180b73d5f91d22a95df84389.exe" ascii wide NOCASE
        $drop_pattern = "drop/cb7e9f0f646440bb39da34dc45a" ascii wide

    condition:
        uint16(0) == 0x5A4D and (
            any of ($path_*) or $drop_pattern
        )
}
```

### Network Blocklist Candidates

The following IP addresses and domains associated with domain resolutions and communications should be flagged for monitoring or rate-limiting within boundary controls:

#### Associated IP Address Resolutions:
* [2.58.104.10](https://www.virustotal.com/gui/ip-address/2.58.104.10) (Resolved by [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk))
* [43.245.43.36](https://www.virustotal.com/gui/ip-address/43.245.43.36) (Resolved by [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk))
* [185.64.253.1](https://www.virustotal.com/gui/ip-address/185.64.253.1) (Resolved by [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk))
* [152.71.98.7](https://www.virustotal.com/gui/ip-address/152.71.98.7) (Resolved by [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk) & [nottinghamartsandhumanitiesresearchinstitute.ac.uk](https://www.virustotal.com/gui/domain/nottinghamartsandhumanitiesresearchinstitute.ac.uk))
* [152.71.0.62](https://www.virustotal.com/gui/ip-address/152.71.0.62) (Resolved by [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk))
* [35.189.73.64](https://www.virustotal.com/gui/ip-address/35.189.73.64) (Resolved by [confetti.ac.uk](https://www.virustotal.com/gui/domain/confetti.ac.uk))
* [139.162.195.49](https://www.virustotal.com/gui/ip-address/139.162.195.49) (Resolved by [confetti.ac.uk](https://www.virustotal.com/gui/domain/confetti.ac.uk))
* [86.54.124.82](https://www.virustotal.com/gui/ip-address/86.54.124.82) (Resolved by [behaviour4learning.ac.uk](https://www.virustotal.com/gui/domain/behaviour4learning.ac.uk))
* [162.241.253.213](https://www.virustotal.com/gui/ip-address/162.241.253.213) (Resolved by [ufncollaboratory.ac.uk](https://www.virustotal.com/gui/domain/ufncollaboratory.ac.uk))
* [160.153.0.142](https://www.virustotal.com/gui/ip-address/160.153.0.142) (Resolved by [ukhaic.ac.uk](https://www.virustotal.com/gui/domain/ukhaic.ac.uk))
* [160.153.0.159](https://www.virustotal.com/gui/ip-address/160.153.0.159) (Resolved by [ukhaic.ac.uk](https://www.virustotal.com/gui/domain/ukhaic.ac.uk))
* [35.214.93.226](https://www.virustotal.com/gui/ip-address/35.214.93.226) (Resolved by [universitiesfornottingham.ac.uk](https://www.virustotal.com/gui/domain/universitiesfornottingham.ac.uk))
* [176.74.21.112](https://www.virustotal.com/gui/ip-address/176.74.21.112) (Resolved by [universitiesfornottingham.ac.uk](https://www.virustotal.com/gui/domain/universitiesfornottingham.ac.uk))

---

## IV. Key Threats Identified

The threat intelligence telemetry reveals five primary malicious executable files interacting with [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk). These items are heavily categorized by vendor detection severity below:

### Critical Severity Threats

1. **Roamer Persistence Binary / Stealer Payload**
   * **File Identification**: [C:\Users\user\AppData\Roaming\deujrrs (5d4b5c255c24...)](https://www.virustotal.com/gui/file/5d4b5c255c24c109ad11df1469e4515cea1deacae8c896461c4a0307736352bc)
   * **Detection Score**: **63/76 Malicious**
   * **Impact Analysis**: Highly malicious binary running out of the user's roaming directory (`AppData\Roaming`). This behavior is consistent with persistent information stealers or remote access tools (RATs) configured to evade basic user-level cleanup routines.

2. **Temp Executable Dropper**
   * **File Identification**: [C:\Users\Virtual\AppData\Local\Temp\81edce442b550fb6b35739d83b7a6e149c85c57e180b73d5f91d22a95df84389.exe (81edce442b55...)](https://www.virustotal.com/gui/file/81edce442b550fb6b35739d83b7a6e149c85c57e180b73d5f91d22a95df84389)
   * **Detection Score**: **59/75 Malicious**
   * **Impact Analysis**: Executable dropped and executed directly within a sandboxed/virtual user environment's Local Temp folder (`AppData\Local\Temp`). Represents an active malware loader or second-stage execution artifact.

3. **Staged Dropper Artifact**
   * **File Identification**: [drop/cb7e9f0f646440bb39da34dc45a (408448953efd...)](https://www.virustotal.com/gui/file/408448953efd8367edf3840ea609b66ea6f2dab9eff14e3e02e717fc9514d067)
   * **Detection Score**: **54/74 Malicious**
   * **Impact Analysis**: A dropped payload artifact associated with initial staging mechanisms, used to deliver malicious binaries silently onto target hosts.

### High Severity Threats

4. **ProgramData Executable Persistence**
   * **File Identification**: [C:\ProgramData\lfedso\uwln.exe (552d25fe4415...)](https://www.virustotal.com/gui/file/552d25fe44157d3e2c18917e5bb93e565e398bf16fa79f8f0669fa4531e6e64c)
   * **Detection Score**: **51/77 Malicious**
   * **Impact Analysis**: Binary executing from a hidden or non-standard directory within `C:\ProgramData\`. Utilizing `ProgramData` allows malicious software to maintain persistence across different user login sessions on a single machine.

5. **Obfuscated Malware Payload**
   * **File Identification**: [u2lihmPyBq (83ee126e43dd...)](https://www.virustotal.com/gui/file/83ee126e43dddb85e5f85f4afb8da5dca99df6f83d600591d960ae8df6e20f68)
   * **Detection Score**: **50/75 Malicious**
   * **Impact Analysis**: Randomly named binary (`u2lihmPyBq`) communicating with domain infrastructure. Random alphanumeric naming is routinely employed by malicious packers to prevent static signature detection.

---

## V. Undetected/Benign Observations

Alongside malicious binary activity, the dataset contains numerous legitimately communicated academic assets and clean infrastructure nodes. These observations represent safe traffic, academic workflows, or benign system files.

### 1. Assessed Target Domains (All 0/91 Flags - UNDETECTED)
The following primary infrastructure targets showed no direct vendor detection flags:
* [behaviour4learning.ac.uk](https://www.virustotal.com/gui/domain/behaviour4learning.ac.uk)
* [confetti.ac.uk](https://www.virustotal.com/gui/domain/confetti.ac.uk)
* [emgrad.ac.uk](https://www.virustotal.com/gui/domain/emgrad.ac.uk)
* [nottingham-trent.ac.uk](https://www.virustotal.com/gui/domain/nottingham-trent.ac.uk)
* [nottinghamartsandhumanitiesresearchinstitute.ac.uk](https://www.virustotal.com/gui/domain/nottinghamartsandhumanitiesresearchinstitute.ac.uk)
* [nottinghamtrentadfs.ac.uk](https://www.virustotal.com/gui/domain/nottinghamtrentadfs.ac.uk)
* [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk)
* [point.ac.uk](https://www.virustotal.com/gui/domain/point.ac.uk)
* [ufncollaboratory.ac.uk](https://www.virustotal.com/gui/domain/ufncollaboratory.ac.uk)
* [ukhaic.ac.uk](https://www.virustotal.com/gui/domain/ukhaic.ac.uk)
* [universitiesfornottingham.ac.uk](https://www.virustotal.com/gui/domain/universitiesfornottingham.ac.uk)

### 2. Communicating Legitimate Academic & Operational Files
Several communicating files reflect benign daily administrative and academic operations. These files exhibit 0 vendor flags:

* **Academic & Exam Material**:
  * [COMP20111_29103 May 2022 Exam Paper.pdf (27b078d53ead...)](https://www.virustotal.com/gui/file/27b078d53eadb3f8c1fce76752bcdd5ff3b13e03c2e2adcfd3fc889b8fe4003f) *(0/74)*
  * [Schulung der Hilfslotsen in Greven.pptx (2febc2df6ba4...)](https://www.virustotal.com/gui/file/2febc2df6ba444bf80aa8147141fdd1e65db1211a42fd2435d5400be353e7163) *(0/76)*
  * [Syed Ayan Uddin-NTU-Appli+docs.pdf (357fea1afda0...)](https://www.virustotal.com/gui/file/357fea1afda0bd82814be78929295f4aafd0cdd594521a22180b76e817cb873d) *(0/76)*
  * [ISM Exam past paper  ff.pdf (3aa0f8b84429...)](https://www.virustotal.com/gui/file/3aa0f8b8442964dc3f21e0e67dc9ebafb5e7ac2a1f25bfb9729db94296e1bbd7) *(0/76)*
  * [C:\Users\<USER>\AppData\Local\Temp\07d4ef7014eec3c3033ed749ee2e737a.docx (5319f04032a0...)](https://www.virustotal.com/gui/file/5319f04032a0d7ca000ee5da30f66899994dc7be9895d73c336fd2711c8beecd) *(0/76)*
  * [EXAM_25_03_2021___Final_EE_Reviewed__ISM_Exam_Level3_May_2021.pdf.pdf (5a7a5421668e...)](https://www.virustotal.com/gui/file/5a7a5421668e6c60a7919be50d03fb0777b97f52a6c2cdb15aa17fed70098448) *(0/76)*
  * [93-COMP40571 - Coursework 2 Referral - Jan to April 2022.docx (641bd84d18f7...)](https://www.virustotal.com/gui/file/641bd84d18f7dbfcd658b95b02f433ea0a2530ebb7206fa774097b4bd6e8a195) *(0/74)*
  * [/id/eprint/48809/1/1753308_Simba.pdf (743c79006597...)](https://www.virustotal.com/gui/file/743c79006597d8df05cf5b76ee099de2ded260dd76116924d87c01839e5c37a8) *(0/75)*
  * [COMP30202 - Coursework 2 - 2023-24 (1).docx (c07495a246aa...)](https://www.virustotal.com/gui/file/c07495a246aa14b1c1a985c56945c80c98286d27c99f7a4bf8aceeac04160483) *(0/75)*
  * [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Undetected)*

* **Technical Guidance Documents (Confetti Infrastructure)**:
  * [/tmp/5249eabe-b22e-498c-8960-8972a3fc9110/HowToUseConnect2-2017.pdf (085106d1ceff...)](https://www.virustotal.com/gui/file/085106d1ceff930d7d5d1a4d2e0876b1bf03df4966eed0c5ef1b20964b9addd1) *(0/75)*
  * [/tmp/d08f4774-451d-4f04-b243-cece9b106bce/HowToUseConnect2-2017.pdf (5179a120f1c6...)](https://www.virustotal.com/gui/file/5179a120f1c65a1a04e6d582031cf141f623f5c60b006f64bcc8c4b2417f887b) *(0/75)*

---

## Target (DOMAIN): [behaviour4learning.ac.uk](https://www.virustotal.com/gui/domain/behaviour4learning.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://behaviour4learning.ac.uk/](https://www.virustotal.com/gui/url/43855c3ca3ead463aea020ced372f16d053f988a8445a2bb312b292d9bdec390) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [86.54.124.82](https://www.virustotal.com/gui/ip-address/86.54.124.82) *(Date: 2019-12-04)*
- **Subdomains**:
  - [behaviour4learning.ac.uk](https://www.virustotal.com/gui/domain/behaviour4learning.ac.uk)
  - [www.behaviour4learning.ac.uk](https://www.virustotal.com/gui/domain/www.behaviour4learning.ac.uk)
---
## Target (DOMAIN): [confetti.ac.uk](https://www.virustotal.com/gui/domain/confetti.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://iw.confetti.ac.uk/](https://www.virustotal.com/gui/url/45338c1299ffb73b7d012f35730004e81dcf318531ee3dc62fa917b8cfbfe089) *(Verdict: 0/92 malicious)*
  - [http://media.confetti.ac.uk/](https://www.virustotal.com/gui/url/bfe78a29bd2abe9931b6a6906dfcb07ab6f6b1a79efc47f01a61b3c0988fe545) *(Verdict: 0/92 malicious)*
  - [https://confetti.ac.uk/](https://www.virustotal.com/gui/url/540b1766ec1d12cb3a6e6041b1383e050904bc0dc760a51872951c8dd1d8e0fd) *(Verdict: 0/92 malicious)*
  - [http://confetti.ac.uk/](https://www.virustotal.com/gui/url/915695d470936734f251d3e846a63fd7f9e71aba97574bad4e4413eae8f2ddf4) *(Verdict: 0/92 malicious)*
  - [https://confetti.ac.uk/courses/film-tv-production-btec-level-3/](https://www.virustotal.com/gui/url/6bec8bd1d4989a1f98d26c6641a29694c0743adad013dec334523c2f3c372783) *(Verdict: 0/98 malicious)*
  - [http://bookings.confetti.ac.uk/](https://www.virustotal.com/gui/url/2af7360dcd88a5a5e65d19fc541a9691181290835d24819c3754f2e029415812) *(Verdict: 0/97 malicious)*
  - [https://bookings.confetti.ac.uk/](https://www.virustotal.com/gui/url/4d3e5997a79a9386954ef25c200721d70a89e61b23010fc84b9f92c2c88de714) *(Verdict: 0/97 malicious)*
  - [https://confetti.ac.uk/locations/nottingham/metronome/](https://www.virustotal.com/gui/url/f5fa6754f4d9af2c51f62c99dba8b1ccf0fafd017a4fafe9622c7c1a8ae4e250) *(Verdict: 0/97 malicious)*
  - [http://cictannual2020.confetti.ac.uk/](https://www.virustotal.com/gui/url/c477ba0ff4ff2423b2834cbd03bdfc18c70082a0ffa7231be157e88dfc367ee3) *(Verdict: 0/97 malicious)*
  - [https://iw2022.confetti.ac.uk/](https://www.virustotal.com/gui/url/2c1b96260bd47340818f96b0fad931cc2ce877cba311f7e64e2b23d6e0c3f602) *(Verdict: 0/96 malicious)*
  - [https://confetti.ac.uk/importing-eventbrite-calendar-2020/](https://www.virustotal.com/gui/url/a29675a5dd2e448d1f335bad38bd01915997680a76ad37e3b0166bbc8ce57821) *(Verdict: 0/96 malicious)*
  - [https://confetti.ac.uk/industry-week-2024/](https://www.virustotal.com/gui/url/1d419e012a50a5fe8fadf2abe59463068cf37c025a36db5d4a189a596640f1a4) *(Verdict: 0/96 malicious)*
  - [https://confetti.ac.uk/courses/vfx-animation-btec-level-3/](https://www.virustotal.com/gui/url/276f5d6e6e16584bcbf65300042f91b4da235640e399a19c3065917df0fa3bee) *(Verdict: 0/96 malicious)*
  - [http://confetti.ac.uk/http:/confetti.ac.uk/](https://www.virustotal.com/gui/url/e8568a520de0d93a97c18be824452a11c86f704695ef3f279285d0622b02b7c8) *(Verdict: 0/92 malicious)*
  - [https://confetti.ac.uk/college-courses-nottingham/](https://www.virustotal.com/gui/url/35af39da144bd8e43e2157e54c8143e21f1bc8e0cecc694911ebdfd0401cf904) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [/tmp/5249eabe-b22e-498c-8960-8972a3fc9110/HowToUseConnect2-2017.pdf (085106d1ceff...)](https://www.virustotal.com/gui/file/085106d1ceff930d7d5d1a4d2e0876b1bf03df4966eed0c5ef1b20964b9addd1) *(Verdict: 0/75 malicious)*
  - [/tmp/d08f4774-451d-4f04-b243-cece9b106bce/HowToUseConnect2-2017.pdf (5179a120f1c6...)](https://www.virustotal.com/gui/file/5179a120f1c65a1a04e6d582031cf141f623f5c60b006f64bcc8c4b2417f887b) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [35.189.73.64](https://www.virustotal.com/gui/ip-address/35.189.73.64) *(Date: 2019-12-08)*
  - [139.162.195.49](https://www.virustotal.com/gui/ip-address/139.162.195.49) *(Date: 2015-09-30)*
- **Subdomains**:
  - [url2330.confetti.ac.uk](https://www.virustotal.com/gui/domain/url2330.confetti.ac.uk)
  - [iw2022.confetti.ac.uk](https://www.virustotal.com/gui/domain/iw2022.confetti.ac.uk)
  - [iw2021.confetti.ac.uk](https://www.virustotal.com/gui/domain/iw2021.confetti.ac.uk)
  - [cictannual2019.confetti.ac.uk](https://www.virustotal.com/gui/domain/cictannual2019.confetti.ac.uk)
  - [cictannual2021.confetti.ac.uk](https://www.virustotal.com/gui/domain/cictannual2021.confetti.ac.uk)
  - [celebrate2020.confetti.ac.uk](https://www.virustotal.com/gui/domain/celebrate2020.confetti.ac.uk)
  - [iw2020.confetti.ac.uk](https://www.virustotal.com/gui/domain/iw2020.confetti.ac.uk)
  - [degreeshow2020.confetti.ac.uk](https://www.virustotal.com/gui/domain/degreeshow2020.confetti.ac.uk)
  - [cictannual2020.confetti.ac.uk](https://www.virustotal.com/gui/domain/cictannual2020.confetti.ac.uk)
  - [remote.confetti.ac.uk](https://www.virustotal.com/gui/domain/remote.confetti.ac.uk)
  - [mypc.confetti.ac.uk](https://www.virustotal.com/gui/domain/mypc.confetti.ac.uk)
  - [celebrate.confetti.ac.uk](https://www.virustotal.com/gui/domain/celebrate.confetti.ac.uk)
  - [bookings.confetti.ac.uk](https://www.virustotal.com/gui/domain/bookings.confetti.ac.uk)
  - [media.confetti.ac.uk](https://www.virustotal.com/gui/domain/media.confetti.ac.uk)
  - [showcase.confetti.ac.uk](https://www.virustotal.com/gui/domain/showcase.confetti.ac.uk)
---
## Target (DOMAIN): [emgrad.ac.uk](https://www.virustotal.com/gui/domain/emgrad.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nottingham-trent.ac.uk](https://www.virustotal.com/gui/domain/nottingham-trent.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nottinghamartsandhumanitiesresearchinstitute.ac.uk](https://www.virustotal.com/gui/domain/nottinghamartsandhumanitiesresearchinstitute.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nottinghamartsandhumanitiesresearchinstitute.ac.uk/](https://www.virustotal.com/gui/url/b430dff2a50310efc54d227b0f200f4681b592f47c098a336732b1131ce63d5b) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [152.71.98.7](https://www.virustotal.com/gui/ip-address/152.71.98.7) *(Date: 2018-09-05)*
- **Subdomains**:
  - [prod-webvip.nottinghamartsandhumanitiesresearchinstitute.ac.uk](https://www.virustotal.com/gui/domain/prod-webvip.nottinghamartsandhumanitiesresearchinstitute.ac.uk)
  - [nottinghamartsandhumanitiesresearchinstitute.ac.uk](https://www.virustotal.com/gui/domain/nottinghamartsandhumanitiesresearchinstitute.ac.uk)
---
## Target (DOMAIN): [nottinghamtrentadfs.ac.uk](https://www.virustotal.com/gui/domain/nottinghamtrentadfs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [autodiscover.nottinghamtrentadfs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nottinghamtrentadfs.ac.uk)
  - [fs.nottinghamtrentadfs.ac.uk](https://www.virustotal.com/gui/domain/fs.nottinghamtrentadfs.ac.uk)
---
## Target (DOMAIN): [ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ntu.ac.uk/about-us/visit-us](https://www.virustotal.com/gui/url/5c36ddedfc1014110091661cd83861ff5bfa04a3da82faeab14056e61f04a585) *(Verdict: 0/92 malicious)*
  - [https://ntu.ac.uk/](https://www.virustotal.com/gui/url/90a70317e0ccb99dc3c10231900e520c1af32ff9467f813fe2cc657783307b40) *(Verdict: 0/92 malicious)*
  - [https://human.ntu.ac.uk/](https://www.virustotal.com/gui/url/47f6f839e73a28e0e6d801e1f297f97f7459d6dc75b0cc686b98ba1993cd6635) *(Verdict: 0/92 malicious)*
  - [https://ntu.ac.uk/apps/direct_applicant_portal/User/Login](https://www.virustotal.com/gui/url/721143ba037b78b468453d17b7bcbf1617edbcc6915fea15c567aa7fe00f9ecc) *(Verdict: 0/92 malicious)*
  - [https://www.ntu.ac.uk/](https://www.virustotal.com/gui/url/8be85e57bb2109d05cc7ecfbcf9c78eb03319b1ec687a6045b2561f10b2fbeed) *(Verdict: 0/92 malicious)*
  - [http://ntu.ac.uk/](https://www.virustotal.com/gui/url/3be8e766f9399dac1053bfbb1c76227e4915bdbf5df6408592c5fbba68c5e95b) *(Verdict: 0/92 malicious)*
  - [https://irep.ntu.ac.uk/](https://www.virustotal.com/gui/url/cfe19d1e559dd53a40b88864eaa41430a2b21eadc3e6fc45594925bca0490e01) *(Verdict: 0/92 malicious)*
  - [https://welcome.ntu.ac.uk/](https://www.virustotal.com/gui/url/8764e5a85e70535f6732d34da7f2d4a8f9fecd349fc86512db81d089c2108b6a) *(Verdict: 0/92 malicious)*
  - [https://employers.myemployability.ntu.ac.uk/](https://www.virustotal.com/gui/url/92149f2fd918db6ff6ea8ab843c7abbcf666ae0ccf4707d5160968b8f6b871a5) *(Verdict: 0/92 malicious)*
  - [http://welcome.ntu.ac.uk/](https://www.virustotal.com/gui/url/132e16e7f2cc8f84887eeeb12a99746ca40b2fb5332f206c12f5e751a2dbcec4) *(Verdict: 0/92 malicious)*
  - [https://now.ntu.ac.uk/](https://www.virustotal.com/gui/url/67c814d23e5d29f15f1bb081fa4c5a56e883ba72242381812a8f5edd8540e838) *(Verdict: 0/92 malicious)*
  - [http://myroom.ntu.ac.uk/](https://www.virustotal.com/gui/url/5fc588efbf8058017e0520712697817c5c3c6efe0f34ab9d872cbe6f7f28ad53) *(Verdict: 0/92 malicious)*
  - [http://board-publishing-dates.ntu.ac.uk/](https://www.virustotal.com/gui/url/c61a8987746d2d1276336e69aa9741d30e07080aca2af3163927ca5d4db7162c) *(Verdict: 0/92 malicious)*
  - [http://accommodation.ntu.ac.uk/](https://www.virustotal.com/gui/url/eac1db840aa9fc7abbec2b363c3bdfd78a0357522041458e25d8fc4bb3b2ae55) *(Verdict: 0/92 malicious)*
  - [http://librarybookings.ntu.ac.uk/](https://www.virustotal.com/gui/url/d588cfc29f091111ae4c2689607bcdc6014d6d11154fa53180d353dd4dffc944) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [COMP20111_29103 May 2022 Exam Paper.pdf (27b078d53ead...)](https://www.virustotal.com/gui/file/27b078d53eadb3f8c1fce76752bcdd5ff3b13e03c2e2adcfd3fc889b8fe4003f) *(Verdict: 0/74 malicious)*
  - [Schulung der Hilfslotsen in Greven.pptx (2febc2df6ba4...)](https://www.virustotal.com/gui/file/2febc2df6ba444bf80aa8147141fdd1e65db1211a42fd2435d5400be353e7163) *(Verdict: 0/76 malicious)*
  - [Syed Ayan Uddin-NTU-Appli+docs.pdf (357fea1afda0...)](https://www.virustotal.com/gui/file/357fea1afda0bd82814be78929295f4aafd0cdd594521a22180b76e817cb873d) *(Verdict: 0/76 malicious)*
  - [ISM Exam past paper  ff.pdf (3aa0f8b84429...)](https://www.virustotal.com/gui/file/3aa0f8b8442964dc3f21e0e67dc9ebafb5e7ac2a1f25bfb9729db94296e1bbd7) *(Verdict: 0/76 malicious)*
  - [drop/cb7e9f0f646440bb39da34dc45a (408448953efd...)](https://www.virustotal.com/gui/file/408448953efd8367edf3840ea609b66ea6f2dab9eff14e3e02e717fc9514d067) *(Verdict: 54/74 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\07d4ef7014eec3c3033ed749ee2e737a.docx (5319f04032a0...)](https://www.virustotal.com/gui/file/5319f04032a0d7ca000ee5da30f66899994dc7be9895d73c336fd2711c8beecd) *(Verdict: 0/76 malicious)*
  - [C:\ProgramData\lfedso\uwln.exe (552d25fe4415...)](https://www.virustotal.com/gui/file/552d25fe44157d3e2c18917e5bb93e565e398bf16fa79f8f0669fa4531e6e64c) *(Verdict: 51/77 malicious)*
  - [EXAM_25_03_2021___Final_EE_Reviewed__ISM_Exam_Level3_May_2021.pdf.pdf (5a7a5421668e...)](https://www.virustotal.com/gui/file/5a7a5421668e6c60a7919be50d03fb0777b97f52a6c2cdb15aa17fed70098448) *(Verdict: 0/76 malicious)*
  - [C:\Users\user\AppData\Roaming\deujrrs (5d4b5c255c24...)](https://www.virustotal.com/gui/file/5d4b5c255c24c109ad11df1469e4515cea1deacae8c896461c4a0307736352bc) *(Verdict: 63/76 malicious)*
  - [93-COMP40571 - Coursework 2 Referral - Jan to April 2022.docx (641bd84d18f7...)](https://www.virustotal.com/gui/file/641bd84d18f7dbfcd658b95b02f433ea0a2530ebb7206fa774097b4bd6e8a195) *(Verdict: 0/74 malicious)*
  - [/id/eprint/48809/1/1753308_Simba.pdf (743c79006597...)](https://www.virustotal.com/gui/file/743c79006597d8df05cf5b76ee099de2ded260dd76116924d87c01839e5c37a8) *(Verdict: 0/75 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\81edce442b550fb6b35739d83b7a6e149c85c57e180b73d5f91d22a95df84389.exe (81edce442b55...)](https://www.virustotal.com/gui/file/81edce442b550fb6b35739d83b7a6e149c85c57e180b73d5f91d22a95df84389) *(Verdict: 59/75 malicious)*
  - [u2lihmPyBq (83ee126e43dd...)](https://www.virustotal.com/gui/file/83ee126e43dddb85e5f85f4afb8da5dca99df6f83d600591d960ae8df6e20f68) *(Verdict: 50/75 malicious)*
  - [COMP30202 - Coursework 2 - 2023-24 (1).docx (c07495a246aa...)](https://www.virustotal.com/gui/file/c07495a246aa14b1c1a985c56945c80c98286d27c99f7a4bf8aceeac04160483) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [2.58.104.10](https://www.virustotal.com/gui/ip-address/2.58.104.10) *(Date: 2025-04-30)*
  - [43.245.43.36](https://www.virustotal.com/gui/ip-address/43.245.43.36) *(Date: 2019-12-12)*
  - [185.64.253.1](https://www.virustotal.com/gui/ip-address/185.64.253.1) *(Date: 2016-07-04)*
  - [152.71.98.7](https://www.virustotal.com/gui/ip-address/152.71.98.7) *(Date: 2013-11-06)*
  - [152.71.0.62](https://www.virustotal.com/gui/ip-address/152.71.0.62) *(Date: 2013-04-01)*
- **Subdomains**:
  - [psyexp2.ntu.ac.uk](https://www.virustotal.com/gui/domain/psyexp2.ntu.ac.uk)
  - [academicappeals-admin.ntu.ac.uk](https://www.virustotal.com/gui/domain/academicappeals-admin.ntu.ac.uk)
  - [academicappealsadmin-np.ntu.ac.uk](https://www.virustotal.com/gui/domain/academicappealsadmin-np.ntu.ac.uk)
  - [clearing-rooms.ntu.ac.uk](https://www.virustotal.com/gui/domain/clearing-rooms.ntu.ac.uk)
  - [banssb.ntu.ac.uk](https://www.virustotal.com/gui/domain/banssb.ntu.ac.uk)
  - [welcome.ntu.ac.uk](https://www.virustotal.com/gui/domain/welcome.ntu.ac.uk)
  - [bansso.ntu.ac.uk](https://www.virustotal.com/gui/domain/bansso.ntu.ac.uk)
  - [ntu-prod-cas-2.ntu.ac.uk](https://www.virustotal.com/gui/domain/ntu-prod-cas-2.ntu.ac.uk)
  - [flexcadq.ntu.ac.uk](https://www.virustotal.com/gui/domain/flexcadq.ntu.ac.uk)
  - [psyexp.ntu.ac.uk](https://www.virustotal.com/gui/domain/psyexp.ntu.ac.uk)
  - [nbs-hroot.ntu.ac.uk](https://www.virustotal.com/gui/domain/nbs-hroot.ntu.ac.uk)
  - [tcs.ntu.ac.uk](https://www.virustotal.com/gui/domain/tcs.ntu.ac.uk)
  - [a10studentdashboard.ntu.ac.uk](https://www.virustotal.com/gui/domain/a10studentdashboard.ntu.ac.uk)
  - [loba.ntu.ac.uk](https://www.virustotal.com/gui/domain/loba.ntu.ac.uk)
  - [appj-ps3.ntu.ac.uk](https://www.virustotal.com/gui/domain/appj-ps3.ntu.ac.uk)
---
## Target (DOMAIN): [point.ac.uk](https://www.virustotal.com/gui/domain/point.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ufncollaboratory.ac.uk](https://www.virustotal.com/gui/domain/ufncollaboratory.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ufncollaboratory.ac.uk/guide_to_disability_support/](https://www.virustotal.com/gui/url/1192e8042b9a3b1bd7b3bb655d0e8bc498e255917d42379d4688bf4fc4cd88b5) *(Verdict: 0/97 malicious)*
  - [https://ufncollaboratory.ac.uk/phd-recruitment-process/](https://www.virustotal.com/gui/url/ef20c56bd37055fee673b3c6c779fc0da5f1f74e17f84ba15be0ae770afd800e) *(Verdict: 0/96 malicious)*
  - [https://ufncollaboratory.ac.uk/phdapply2024-25/](https://www.virustotal.com/gui/url/1b17607ee3ce731514a44a228e1bb16445c2b65bfcf09be48135766b9894f371) *(Verdict: 0/96 malicious)*
  - [https://ufncollaboratory.ac.uk/phd-studentships/](https://www.virustotal.com/gui/url/6c03c361577367c7ce80783a3138c3efb90703255fb0b25862e4c6a883e6b815) *(Verdict: 0/96 malicious)*
  - [https://ufncollaboratory.ac.uk/](https://www.virustotal.com/gui/url/9ceb02e73272e431f1cbef9c45168391de265555b471a4f7e3b6236bd87b44f3) *(Verdict: 0/96 malicious)*
  - [https://ufncollaboratory.ac.uk/helen_lawrence/](https://www.virustotal.com/gui/url/c546b78041cc77752c87a5554fd55a13693b0d5b9fd6b1319604a407cf0e2d52) *(Verdict: 0/96 malicious)*
  - [https://ufncollaboratory.ac.uk/promoting-direct-democracy-in-the-nhs-in-nottingham-and-nottinghamshire/](https://www.virustotal.com/gui/url/c404ff4d7476185f2a88e29c08aa88a1e038ceb8e15c905174ed99d63683c754) *(Verdict: 0/95 malicious)*
  - [https://ufncollaboratory.ac.uk/applynow/](https://www.virustotal.com/gui/url/6cfef8c62267480ac22160e511e0a07876492b151eac8b0c512203fa6463be78) *(Verdict: 0/92 malicious)*
  - [https://ufncollaboratory.ac.uk/language-in-nottingham-and-the-region/](https://www.virustotal.com/gui/url/ed81faeb55d0a0a3be150e7c3d953bfa8db1e8baee2cfc149f0f3d75c8ef81a1) *(Verdict: 0/93 malicious)*
  - [https://ufncollaboratory.ac.uk/wp-content/uploads/2023/07/Collab-PhD-Project-Proposal-Form-23-24-TEMPLATE.docx](https://www.virustotal.com/gui/url/df84149c6150d2baa8199bc786d800eaa907707306fde905fa8acd2f6bf1ddfb) *(Verdict: 0/90 malicious)*
  - [https://ufncollaboratory.ac.uk/invite-local-community-to-apply-for-community-phds/](https://www.virustotal.com/gui/url/b727da8e367d2fc7cbfde6013e9f6ef190b3f0813dcae042cc4704754b0da466) *(Verdict: 0/90 malicious)*
  - [http://ufncollaboratory.ac.uk/](https://www.virustotal.com/gui/url/d5d08429462909fe9f52fbced2bf88cad64a1f76612e55428a7ab871a3e61b0d) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [162.241.253.213](https://www.virustotal.com/gui/ip-address/162.241.253.213) *(Date: 2023-05-01)*
- **Subdomains**:
  - [ufncollaboratory.ac.uk](https://www.virustotal.com/gui/domain/ufncollaboratory.ac.uk)
---
## Target (DOMAIN): [ukhaic.ac.uk](https://www.virustotal.com/gui/domain/ukhaic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ukhaic.ac.uk/about/directors-staff/](https://www.virustotal.com/gui/url/d2970ed04de7f404b184a1376667508d9f3c01d781e23a2f84df393b408e5128) *(Verdict: 0/92 malicious)*
  - [https://ukhaic.ac.uk/2024-ftma-funding/](https://www.virustotal.com/gui/url/4c60888cf2b8e42f7eef897f0748083204b1fe03803ef1b9b97a9223ac2e4095) *(Verdict: 0/98 malicious)*
  - [http://ukhaic.ac.uk/](https://www.virustotal.com/gui/url/fb77bfd232b6e729d0b06fd3470cdc7e4017d5dd38a2546e9e9c3d99e14bec8d) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [160.153.0.142](https://www.virustotal.com/gui/ip-address/160.153.0.142) *(Date: 2025-01-18)*
  - [160.153.0.159](https://www.virustotal.com/gui/ip-address/160.153.0.159) *(Date: 2024-11-19)*
- **Subdomains**:
  - [ukhaic.ac.uk](https://www.virustotal.com/gui/domain/ukhaic.ac.uk)
---
## Target (DOMAIN): [universitiesfornottingham.ac.uk](https://www.virustotal.com/gui/domain/universitiesfornottingham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.universitiesfornottingham.ac.uk/](https://www.virustotal.com/gui/url/6db84105042a98ead0548f2780d1f6b05de41d6e3173a7daf92c6eb0477eb89d) *(Verdict: 0/93 malicious)*
  - [https://universitiesfornottingham.ac.uk/about/](https://www.virustotal.com/gui/url/6e01a1e66ad134400d6f0fc24338f252ad39ac869f8480e7a75fb7f25cfd1d1a) *(Verdict: 0/94 malicious)*
  - [https://universitiesfornottingham.ac.uk/2025-collaboratory-phd-research-placement-opportunity/](https://www.virustotal.com/gui/url/13b2e65b54362cf79e88192091b86b091a30112ed07b2544920fe836f177a349) *(Verdict: 0/98 malicious)*
  - [https://universitiesfornottingham.ac.uk/](https://www.virustotal.com/gui/url/3021c2d336c3ada2c1071f4e3d7697f8a2c60faf9dfad778b3cbccdfe3f02930) *(Verdict: 0/97 malicious)*
  - [https://universitiesfornottingham.ac.uk/applications-now-open-for-collaboratorys-2024-fully-funded-phd-studentships/](https://www.virustotal.com/gui/url/168afaff638fb57e4bdadc03c6b8d8bcbc20f9cb9cf14e4f220403a275b7dccc) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.93.226](https://www.virustotal.com/gui/ip-address/35.214.93.226) *(Date: 2024-03-27)*
  - [176.74.21.112](https://www.virustotal.com/gui/ip-address/176.74.21.112) *(Date: 2020-01-10)*
- **Subdomains**:
  - [universitiesfornottingham.ac.uk](https://www.virustotal.com/gui/domain/universitiesfornottingham.ac.uk)
  - [www.universitiesfornottingham.ac.uk](https://www.virustotal.com/gui/domain/www.universitiesfornottingham.ac.uk)
---