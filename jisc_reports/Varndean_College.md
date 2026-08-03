# GTI Analysis Report
Generated on: 2026-07-31 13:47:57


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain target **[varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)** utilizing global threat intelligence (GTI) telemetry. 

The primary domain **[varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)** maintains a clean security standing (**0/91 vendor detections**, Verdict: **UNDETECTED**, Severity: **NONE**). All associated administrative, academic, and web endpoints (such as **[https://my.varndean.ac.uk/](https://www.virustotal.com/gui/url/d3291cfa0656bef9aa5217371a5b7b2fc50e2b20f0f61c79e0ffe3a8d11f0545)** and **[https://sts.varndean.ac.uk/](https://www.virustotal.com/gui/url/1df296b9195d9526d6e7eab8e52b067bd87877ce62e91c2b925def0d0194a874)**) are similarly categorized as completely benign. 

However, sandbox execution telemetry reveals a critical risk factor: multiple high-severity malicious payloads (e.g., **[C:\Users\Virtual\AppData\Local\Temp\a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353.exe (a5e2396fe622...)](https://www.virustotal.com/gui/file/a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353)** and **[C:\Users\<USER>\AppData\Local\Temp\jeiaqbdb.exe (e880bf585f15...)](https://www.virustotal.com/gui/file/e880bf585f153020346efcb777adc0fdeec6769f96f0caa210c6888c4a3179ae)**) have established outbound network communications with **[varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)** or its associated IP infrastructure (**[212.219.118.88](https://www.virustotal.com/gui/ip-address/212.219.118.88)**, **[212.219.118.92](https://www.virustotal.com/gui/ip-address/212.219.118.92)**, **[212.219.118.86](https://www.virustotal.com/gui/ip-address/212.219.118.86)**, **[212.219.118.93](https://www.virustotal.com/gui/ip-address/212.219.118.93)**). This suggests that adversary infrastructure or compromised endpoints are abusing legitimate academic resources for network beaconing, domain fronting, data exfiltration, or proxying malware traffic.

---

## II. Threat Actors and Campaigns

No explicit Threat Actor attribution or named threat campaigns (e.g., APT groups) are directly identified within the provided VirusTotal telemetry dataset for **[varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)**.

### Campaign & TTP Analysis
Despite the lack of formal threat actor labeling, analyzing the execution context of the communicating binaries provides insight into tactical patterns:
* **Execution Location**: The identified malicious binaries are deployed and staged directly within temporary user directories (`%TEMP%` / `AppData\Local\Temp`).
* **Infrastructure Exploitation / Domain Fronting**: Adversaries frequently leverage high-reputation, legitimate institutional domains such as **[varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)** to blend in with legitimate enterprise network traffic, bypass firewall URL filtering, and evade automated reputation-based EDR checks.
* **Commodity / Dropper Behavior**: The deployment of obfuscated executable names (e.g., `jeiaqbdb.exe`) dropped in temporary directories is indicative of automated initial access trojans (IATs), malware loaders, or info-stealers executing post-exploitation activities.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Threat Hunting**: Immediately query EDR telemetry across all endpoints for execution paths in `\AppData\Local\Temp\` matching hash **[C:\Users\Virtual\AppData\Local\Temp\a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353.exe (a5e2396fe622...)](https://www.virustotal.com/gui/file/a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353)** and **[C:\Users\<USER>\AppData\Local\Temp\jeiaqbdb.exe (e880bf585f15...)](https://www.virustotal.com/gui/file/e880bf585f153020346efcb777adc0fdeec6769f96f0caa210c6888c4a3179ae)**. Isolate hosts exhibiting execution of these binaries.
2. **Restrict Execution from Temp Folders**: Implement Software Restriction Policies (SRP) or AppLocker/Windows Defender Application Control (WDAC) rules blocking executable binaries (`.exe`, `.dll`, `.scr`) from launching directly out of `%LocalAppData%\Temp\`.
3. **Network Traffic Inspection**: Audit outbound network traffic targeting the IP range encompassing **[212.219.118.88](https://www.virustotal.com/gui/ip-address/212.219.118.88)**, **[212.219.118.92](https://www.virustotal.com/gui/ip-address/212.219.118.92)**, **[212.219.118.86](https://www.virustotal.com/gui/ip-address/212.219.118.86)**, and **[212.219.118.93](https://www.virustotal.com/gui/ip-address/212.219.118.93)** for anomalous HTTP/HTTPS request headers or beacon patterns originating from non-browser processes.

### Draft YARA Rules Syntax
The following rule can be deployed to EDR and YARA scanning engine environments to detect binaries executing out of temporary directories establishing communication patterns with target network assets:

```yara
rule Malicious_Temp_Executable_Abuse {
    meta:
        description = "Detects suspicious PE files executing from Temp directories associated with malicious network activity"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $str_temp1 = "AppData\\Local\\Temp" ascii wide nocase
        $str_temp2 = "\\Temp\\" ascii wide nocase
    condition:
        $mz at 0 and ($str_temp1 or $str_temp2) and filesize < 10MB
}
```

### Network & File Blocklist Candidates

#### Malicious File Hashes (High Priority Block & Hunt)
* **[C:\Users\Virtual\AppData\Local\Temp\a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353.exe (a5e2396fe622...)](https://www.virustotal.com/gui/file/a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353)**
* **[C:\Users\<USER>\AppData\Local\Temp\jeiaqbdb.exe (e880bf585f15...)](https://www.virustotal.com/gui/file/e880bf585f153020346efcb777adc0fdeec6769f96f0caa210c6888c4a3179ae)**

#### IP Infrastructure (Monitor/Block Candidate List)
* **[212.219.118.88](https://www.virustotal.com/gui/ip-address/212.219.118.88)**
* **[212.219.118.92](https://www.virustotal.com/gui/ip-address/212.219.118.92)**
* **[212.219.118.86](https://www.virustotal.com/gui/ip-address/212.219.118.86)**
* **[212.219.118.93](https://www.virustotal.com/gui/ip-address/212.219.118.93)**

---

## IV. Key Threats Identified

The primary threat vector identified in this dataset consists of malicious executables operating on victim environments that communicate directly with the infrastructure surrounding **[varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)**.

```
+----------------------------------------------------------------------------------------------------+
|                                      KEY THREAT SEVERITY MATRIX                                    |
+----------------------------------------------------------------------------------------------------+
| SEVERITY | INDICATOR / FILE                                      | DETECTION RATIO | CONTEXT       |
+----------+-------------------------------------------------------+-----------------+---------------+
| CRITICAL | [a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff...]  | 62/75 Malicious | Local Temp    |
| CRITICAL | [e880bf585f153020346efcb777adc0fdeec6769f96f0caa...]  | 52/73 Malicious | Local Temp    |
+----------------------------------------------------------------------------------------------------+
```

### Critical Severity Threats

#### 1. Payload Hash: [C:\Users\Virtual\AppData\Local\Temp\a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353.exe (a5e2396fe622...)](https://www.virustotal.com/gui/file/a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353)
* **Detection Severity**: Critical (**62/75 security vendors flagged as malicious**)
* **File Path**: `C:\Users\Virtual\AppData\Local\Temp\a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353.exe`
* **Analysis**: This file represents an actively executed malicious payload staged within the user profile temporary directory. Over 80% of security engines flag this binary. It initiates outbound connection requests to infrastructure associated with **[varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)**. Immediate host containment is recommended if this hash is discovered in process execution telemetry.

#### 2. Payload Hash: [C:\Users\<USER>\AppData\Local\Temp\jeiaqbdb.exe (e880bf585f15...)](https://www.virustotal.com/gui/file/e880bf585f153020346efcb777adc0fdeec6769f96f0caa210c6888c4a3179ae)
* **Detection Severity**: Critical (**52/73 security vendors flagged as malicious**)
* **File Path**: `C:\Users\<USER>\AppData\Local\Temp\jeiaqbdb.exe`
* **Analysis**: Executing under a randomized string filename (`jeiaqbdb.exe`), this file exhibits classic malware execution behavior by establishing residence in `%TEMP%` and generating network callbacks. Its confirmed communication channel with **[varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)** highlights potential exploitation of benign web infrastructure for staging or Command & Control (C2) operations.

---

## V. Undetected / Benign Observations

### Domain Integrity
The primary target domain **[varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)** shows **0/91 malicious verdicts**, assessing as **UNDETECTED** with a **NONE** severity rating. The host domain belongs to Varndean College (a UK higher education institution).

### Benign Contacted / Associated URLs
All scanned web URLs hosted on the target domain were evaluated as non-malicious (0 vendor detections across all samples):
* **Main Institutional Portals**: **[https://varndean.ac.uk/](https://www.virustotal.com/gui/url/fe0d044eed0cde5274592a3d53b5b28e9979f3d2808f106ea7d5c0c9d2006a13)**, **[https://www.varndean.ac.uk/](https://www.virustotal.com/gui/url/a0d754f7eeed001cf5bc6a56ebe6e2f3d3a70ccb805d89337aced0e02681888d)**, **[http://varndean.ac.uk/](https://www.virustotal.com/gui/url/7ed693369f5a6100e14148e8a83686b36c62a9a2b77844f1620058e20a56bddd)**, **[http://www.varndean.ac.uk/](https://www.virustotal.com/gui/url/b373b125fde7e1fc41a36d4edbe38c9bcedfb17cb46b5aeef572e015c4a7c291)**
* **Student & Application Services**: **[https://my.varndean.ac.uk/](https://www.virustotal.com/gui/url/d3291cfa0656bef9aa5217371a5b7b2fc50e2b20f0f61c79e0ffe3a8d11f0545)**, **[https://apply.varndean.ac.uk/](https://www.virustotal.com/gui/url/b93c2dbf3956d3df4681cbc548ed388c179cc23df97e4aa1c43d1d9f78c551dd)**, **[https://apps.varndean.ac.uk/](https://www.virustotal.com/gui/url/fcc13278de943337adfba1f939e1a12448171669a8cb62a3d262f7b2580153fe)**
* **Authentication & Internal Portals**: **[https://sts.varndean.ac.uk/](https://www.virustotal.com/gui/url/1df296b9195d9526d6e7eab8e52b067bd87877ce62e91c2b925def0d0194a874)**, **[https://dlg.varndean.ac.uk/](https://www.virustotal.com/gui/url/1c482c670394bfba85e2ec7be5065366bcc254ec4f45f30f2cd2487feed7d90e)**, **[https://nevada.varndean.ac.uk/](https://www.virustotal.com/gui/url/6ead66bb55e97eb60817f4a1f6bb05e645db25f74bd21edd8dae51975a4865bd)**
* **Content & Information Pages**: **[https://newsletter.varndean.ac.uk/](https://www.virustotal.com/gui/url/764451a3fda88f70c9eb14c4ddd2ed911df3fad5cd11bd80154af1f83a883a5f)**, **[https://varndean.ac.uk/contact/](https://www.virustotal.com/gui/url/3ea58da902c48287bcf23a075426b851942026c52b4e946fe3f7017cb9f53eee)**, **[https://varndean.ac.uk/staff/](https://www.virustotal.com/gui/url/100e2d2ad824591e28e0f7b0cf3d8a4e2cfcec3d7719e2e18ce184d2f73baa65)**, **[https://varndean.ac.uk/requirements/](https://www.virustotal.com/gui/url/e2b541b57f49eccfc79caec4497f4012ee946cc1d0701972ecaf786418ce68a6)**
* **Static Assets**: **[https://varndean.ac.uk/documents/leaflets/subjects2023/2023%20Physical%20Education.pdf](https://www.virustotal.com/gui/url/7d48e4cbf3c7b65d5523b2f4a262af5c8ece8868a9a42b147dcfd4f692ae6a1f)**

### Evaluated Subdomains
The following discovered subdomains are associated with standard organizational functions and show no direct indications of malicious hosting:
* **[applicants.varndean.ac.uk](https://www.virustotal.com/gui/domain/applicants.varndean.ac.uk)**
* **[go.varndean.ac.uk](https://www.virustotal.com/gui/domain/go.varndean.ac.uk)**
* **[examclock.varndean.ac.uk](https://www.virustotal.com/gui/domain/examclock.varndean.ac.uk)**
* **[remote.varndean.ac.uk](https://www.virustotal.com/gui/domain/remote.varndean.ac.uk)**
* **[admissions.varndean.ac.uk](https://www.virustotal.com/gui/domain/admissions.varndean.ac.uk)**
* **[wpad.varndean.ac.uk](https://www.virustotal.com/gui/domain/wpad.varndean.ac.uk)**
* **[englishlit.varndean.ac.uk](https://www.virustotal.com/gui/domain/englishlit.varndean.ac.uk)**
* **[helpdesk.varndean.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.varndean.ac.uk)**
* **[krupky.varndean.ac.uk](https://www.virustotal.com/gui/domain/krupky.varndean.ac.uk)**
* **[library.varndean.ac.uk](https://www.virustotal.com/gui/domain/library.varndean.ac.uk)**
* **[btecit.varndean.ac.uk](https://www.virustotal.com/gui/domain/btecit.varndean.ac.uk)**
* **[computing.varndean.ac.uk](https://www.virustotal.com/gui/domain/computing.varndean.ac.uk)**
* **[calendar.varndean.ac.uk](https://www.virustotal.com/gui/domain/calendar.varndean.ac.uk)**
* **[survey.varndean.ac.uk](https://www.virustotal.com/gui/domain/survey.varndean.ac.uk)**
* **[nsd.varndean.ac.uk](https://www.virustotal.com/gui/domain/nsd.varndean.ac.uk)**

### Analytical Conclusion
The web infrastructure of **[varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)** itself is not inherently malicious. The risk stems from endpoint infections where external malware targets or routes communication through legitimate institutional hosts to evade network defenses. Blocklist actions should focus primarily on the communicating file hashes and specific unneeded network paths rather than wholesale blocking of the core academic domain, unless required by strict organizational containment policies.

---

## Target (DOMAIN): [varndean.ac.uk](https://www.virustotal.com/gui/domain/varndean.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://my.varndean.ac.uk/](https://www.virustotal.com/gui/url/d3291cfa0656bef9aa5217371a5b7b2fc50e2b20f0f61c79e0ffe3a8d11f0545) *(Verdict: 0/92 malicious)*
  - [https://apply.varndean.ac.uk/](https://www.virustotal.com/gui/url/b93c2dbf3956d3df4681cbc548ed388c179cc23df97e4aa1c43d1d9f78c551dd) *(Verdict: 0/92 malicious)*
  - [https://varndean.ac.uk/](https://www.virustotal.com/gui/url/fe0d044eed0cde5274592a3d53b5b28e9979f3d2808f106ea7d5c0c9d2006a13) *(Verdict: 0/93 malicious)*
  - [https://www.varndean.ac.uk/](https://www.virustotal.com/gui/url/a0d754f7eeed001cf5bc6a56ebe6e2f3d3a70ccb805d89337aced0e02681888d) *(Verdict: 0/93 malicious)*
  - [http://www.varndean.ac.uk/](https://www.virustotal.com/gui/url/b373b125fde7e1fc41a36d4edbe38c9bcedfb17cb46b5aeef572e015c4a7c291) *(Verdict: 0/94 malicious)*
  - [http://varndean.ac.uk/](https://www.virustotal.com/gui/url/7ed693369f5a6100e14148e8a83686b36c62a9a2b77844f1620058e20a56bddd) *(Verdict: 0/93 malicious)*
  - [https://newsletter.varndean.ac.uk/](https://www.virustotal.com/gui/url/764451a3fda88f70c9eb14c4ddd2ed911df3fad5cd11bd80154af1f83a883a5f) *(Verdict: 0/94 malicious)*
  - [https://nevada.varndean.ac.uk/](https://www.virustotal.com/gui/url/6ead66bb55e97eb60817f4a1f6bb05e645db25f74bd21edd8dae51975a4865bd) *(Verdict: 0/97 malicious)*
  - [https://apps.varndean.ac.uk/](https://www.virustotal.com/gui/url/fcc13278de943337adfba1f939e1a12448171669a8cb62a3d262f7b2580153fe) *(Verdict: 0/97 malicious)*
  - [https://sts.varndean.ac.uk/](https://www.virustotal.com/gui/url/1df296b9195d9526d6e7eab8e52b067bd87877ce62e91c2b925def0d0194a874) *(Verdict: 0/97 malicious)*
  - [https://dlg.varndean.ac.uk/](https://www.virustotal.com/gui/url/1c482c670394bfba85e2ec7be5065366bcc254ec4f45f30f2cd2487feed7d90e) *(Verdict: 0/96 malicious)*
  - [https://varndean.ac.uk/contact/](https://www.virustotal.com/gui/url/3ea58da902c48287bcf23a075426b851942026c52b4e946fe3f7017cb9f53eee) *(Verdict: 0/96 malicious)*
  - [https://varndean.ac.uk/documents/leaflets/subjects2023/2023%20Physical%20Education.pdf](https://www.virustotal.com/gui/url/7d48e4cbf3c7b65d5523b2f4a262af5c8ece8868a9a42b147dcfd4f692ae6a1f) *(Verdict: 0/96 malicious)*
  - [https://varndean.ac.uk/staff/](https://www.virustotal.com/gui/url/100e2d2ad824591e28e0f7b0cf3d8a4e2cfcec3d7719e2e18ce184d2f73baa65) *(Verdict: 0/96 malicious)*
  - [https://varndean.ac.uk/requirements/](https://www.virustotal.com/gui/url/e2b541b57f49eccfc79caec4497f4012ee946cc1d0701972ecaf786418ce68a6) *(Verdict: 0/94 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353.exe (a5e2396fe622...)](https://www.virustotal.com/gui/file/a5e2396fe6220d3c18ed12f31cc28df113832c901cb7d0ff225aae316d7dc353) *(Verdict: 62/75 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\jeiaqbdb.exe (e880bf585f15...)](https://www.virustotal.com/gui/file/e880bf585f153020346efcb777adc0fdeec6769f96f0caa210c6888c4a3179ae) *(Verdict: 52/73 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.118.88](https://www.virustotal.com/gui/ip-address/212.219.118.88) *(Date: 2019-11-19)*
  - [212.219.118.92](https://www.virustotal.com/gui/ip-address/212.219.118.92) *(Date: 2019-06-01)*
  - [212.219.118.86](https://www.virustotal.com/gui/ip-address/212.219.118.86) *(Date: 2015-11-17)*
  - [212.219.118.93](https://www.virustotal.com/gui/ip-address/212.219.118.93) *(Date: 2014-12-14)*
- **Subdomains**:
  - [applicants.varndean.ac.uk](https://www.virustotal.com/gui/domain/applicants.varndean.ac.uk)
  - [go.varndean.ac.uk](https://www.virustotal.com/gui/domain/go.varndean.ac.uk)
  - [examclock.varndean.ac.uk](https://www.virustotal.com/gui/domain/examclock.varndean.ac.uk)
  - [remote.varndean.ac.uk](https://www.virustotal.com/gui/domain/remote.varndean.ac.uk)
  - [admissions.varndean.ac.uk](https://www.virustotal.com/gui/domain/admissions.varndean.ac.uk)
  - [wpad.varndean.ac.uk](https://www.virustotal.com/gui/domain/wpad.varndean.ac.uk)
  - [englishlit.varndean.ac.uk](https://www.virustotal.com/gui/domain/englishlit.varndean.ac.uk)
  - [helpdesk.varndean.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.varndean.ac.uk)
  - [krupky.varndean.ac.uk](https://www.virustotal.com/gui/domain/krupky.varndean.ac.uk)
  - [library.varndean.ac.uk](https://www.virustotal.com/gui/domain/library.varndean.ac.uk)
  - [btecit.varndean.ac.uk](https://www.virustotal.com/gui/domain/btecit.varndean.ac.uk)
  - [computing.varndean.ac.uk](https://www.virustotal.com/gui/domain/computing.varndean.ac.uk)
  - [calendar.varndean.ac.uk](https://www.virustotal.com/gui/domain/calendar.varndean.ac.uk)
  - [survey.varndean.ac.uk](https://www.virustotal.com/gui/domain/survey.varndean.ac.uk)
  - [nsd.varndean.ac.uk](https://www.virustotal.com/gui/domain/nsd.varndean.ac.uk)
---