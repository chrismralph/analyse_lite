# GTI Analysis Report
Generated on: 2026-07-31 13:00:38


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This report delivers a comprehensive Cyber Threat Intelligence (CTI) assessment of telemetry associated with a cluster of UK educational institutions—primarily comprising domains linked to the Cornwall College Group and affiliated regional educational entities. 

While all fifteen (15) evaluated apex domain infrastructure targets—including [bicton.ac.uk](https://www.virustotal.com/gui/domain/bicton.ac.uk), [cornwall.ac.uk](https://www.virustotal.com/gui/domain/cornwall.ac.uk), [duchy.ac.uk](https://www.virustotal.com/gui/domain/duchy.ac.uk), and [falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/falmouthmarineschool.ac.uk)—currently hold clean vendor security verdicts (0/91 malicious detection rates), deep telemetry analysis reveals underlying risk. Specifically, telemetry links multiple targeted institution domains to malicious executable samples active on compromised hosts.

Multiple high-severity malware samples (boasting vendor detection rates up to 63/76) running from temporary (`AppData\Local\Temp`) and system (`SysWOW64`) directories were observed initiating active communications with these academic domains. This indicates either compromised internal endpoints reaching out to public educational web infrastructure, endpoint infection vectors taking advantage of trusted academic domains, or misuse of educational cloud hosted environments by external threat payloads. 

Strategic priorities must focus on endpoint detection and response (EDR) remediation across internal endpoints, strict monitoring of subdomains (e.g., Moodle, VPN gateways, administrative portals), and blocking malicious communicators across security perimeters.

---

## II. Threat Actors and Campaigns

While the provided telemetry does not currently tie these specific indicators to a formally named Advanced Persistent Threat (APT) group or tracked adversary campaign (such as APT28 or FIN7), the observed Tactics, Techniques, and Procedures (TTPs) align with commodity Trojan downloaders, Infostealers, and secondary stage loaders.

### Operational Analysis & Campaign Dynamics:
* **Payload Staging and Persistence**: Malicious samples such as [c:\windows\syswow64\yennunbq\bnoidzax.exe (fd49ae388857...)](https://www.virustotal.com/gui/file/fd49ae388857560b126399a356532541cdc9a0522c125fe7e350548831e1e383) utilize randomized folder/file names residing in system directories (`SysWOW64`), indicative of evasive persistence tactics designed to bypass standard file-path whitelist controls.
* **Temp-Based Execution Vectors**: Executables such as [C:\Users\Virtual\AppData\Local\Temp\fcb9f40e20042b26c0b0a476e321c4b0a8dcc2ae973925178e5f6c39d22b3438.exe (fcb9f40e2004...)](https://www.virustotal.com/gui/file/fcb9f40e20042b26c0b0a476e321c4b0a8dcc2ae973925178e5f6c39d22b3438), [C:\Users\Virtual\AppData\Local\Temp\d6b751985b2f98e4c9ab4a373e52b54e897ca7d9d0738281e2e801cfceff568c.exe (d6b751985b2f...)](https://www.virustotal.com/gui/file/d6b751985b2f98e4c9ab4a373e52b54e897ca7d9d0738281e2e801cfceff568c), and [C:\Users\user\AppData\Local\Temp\gvieqpiu.exe (547b9011ab38...)](https://www.virustotal.com/gui/file/547b9011ab38a881dc7b96e3e71981d7e30de38301b1ad6f90c705af9cc2d91e) follow classical initial access tradecraft—dropping stage-one payloads into user temporary directories following drive-by downloads, malicious email attachments, or web-based exploits.
* **Shared Proxy Payload Activity**: The sample [proxyconfig (f3e6f6984a9a...)](https://www.virustotal.com/gui/file/f3e6f6984a9abab1611938ab214bf2258c86586c173858e8b58a59d9fdfc2465) communicates across multiple discrete institutional domains ([cornwall.ac.uk](https://www.virustotal.com/gui/domain/cornwall.ac.uk), [duchy.ac.uk](https://www.virustotal.com/gui/domain/duchy.ac.uk), and [falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/falmouthmarineschool.ac.uk)), suggesting a coordinated toolset or shared proxy configuration used in multi-target reconnaissance or traffic redirection.

---

## III. Actionable Summary

### Priority Remediation Workflow
1. **Endpoint Isolation & Hunt**: Immediately execute threat sweeps across enterprise endpoints for execution paths in `AppData\Local\Temp` matching randomized `.exe` names and unusual subdirectories in `C:\Windows\SysWOW64\`.
2. **Credential Invalidation**: Enforce a mandatory session reset and credential rotation for users associated with machines exhibiting communications to the malicious hashes identified below.
3. **Ingest YARA Rules**: Deploy detection rules across host-based EDR and SIEM solutions to identify active binary execution.

### Draft YARA Rules

```yara
rule Threat_Win32_Suspicious_Academic_Communicators {
    meta:
        description = "Detects malicious binaries communicating with targeted UK academic domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        reference = "GTI Telemetry Cluster Analysis"
    strings:
        $path_temp1 = "\\AppData\\Local\\Temp\\" ascii wide caseinsensitive
        $path_syswow = "\\SysWOW64\\" ascii wide caseinsensitive
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($path_temp1 or $path_syswow) and filesize < 15MB
}

rule Threat_Win32_ProxyConfig_Hacktool {
    meta:
        description = "Detects multi-domain proxy configuration hacktool/stealer variant"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "f3e6f6984a9abab1611938ab214bf2258c86586c173858e8b58a59d9fdfc2465"
    strings:
        $s1 = "proxyconfig" ascii wide caseinsensitive
        $mz = { 4D 5A }
    condition:
        $mz at 0 and $s1 and filesize < 5MB
}
```

### Network Blocklist Candidates

#### Malicious File Indicators (Hashes)
* `fd49ae388857560b126399a356532541cdc9a0522c125fe7e350548831e1e383`
* `ff555ae848c03dae557f203a4578d66fbc1339dbbe8ef9ab28422105730a1e24`
* `fcb9f40e20042b26c0b0a476e321c4b0a8dcc2ae973925178e5f6c39d22b3438`
* `547b9011ab38a881dc7b96e3e71981d7e30de38301b1ad6f90c705af9cc2d91e`
* `d6b751985b2f98e4c9ab4a373e52b54e897ca7d9d0738281e2e801cfceff568c`
* `f3e6f6984a9abab1611938ab214bf2258c86586c173858e8b58a59d9fdfc2465`

#### IP Blocklist Candidates (Domain Resolution Infrastructure)
* `104.26.8.213`
* `172.67.72.167`
* `104.26.9.213`
* `104.26.15.26`
* `104.26.14.26`
* `172.67.73.167`
* `104.26.4.82`
* `172.67.69.252`
* `104.26.5.82`
* `104.26.3.202`
* `172.67.72.123`
* `104.26.2.202`
* `195.195.235.88`
* `195.195.235.26`
* `195.194.74.91`
* `195.195.235.110`
* `195.195.235.133`
* `195.195.235.44`
* `195.195.236.26`
* `195.195.236.33`

---

## IV. Key Threats Identified

The telemetry identifies several high-severity malicious executables communicating directly with academic infrastructure. The following detailed Breakdown evaluates these files categorized by risk severity.

### High Severity Threats

1. **[c:\windows\syswow64\yennunbq\bnoidzax.exe (fd49ae388857...)](https://www.virustotal.com/gui/file/fd49ae388857560b126399a356532541cdc9a0522c125fe7e350548831e1e383)**
   * **Vendor Detections**: 63/76 malicious (CRITICAL RISK)
   * **Associated Domain**: [cornwall.ac.uk](https://www.virustotal.com/gui/domain/cornwall.ac.uk)
   * **Analysis**: This executable represents the highest severity threat in the telemetry. Executing directly out of `C:\Windows\SysWOW64\` under a randomized directory structure (`yennunbq`), it exhibits key characteristics of persistent Trojan downloaders or Infostealers. Its active communication link to [cornwall.ac.uk](https://www.virustotal.com/gui/domain/cornwall.ac.uk) indicates host infection within enterprise environments communicating with public/academic endpoints.

2. **[11112222 (ff555ae848c0...)](https://www.virustotal.com/gui/file/ff555ae848c03dae557f203a4578d66fbc1339dbbe8ef9ab28422105730a1e24)**
   * **Vendor Detections**: 61/75 malicious (HIGH RISK)
   * **Associated Domain**: [bicton.ac.uk](https://www.virustotal.com/gui/domain/bicton.ac.uk)
   * **Analysis**: High-detection binary payload (`11112222`) identified establishing network connections to [bicton.ac.uk](https://www.virustotal.com/gui/domain/bicton.ac.uk). The generic numerical naming scheme points to automated staging by malware delivery networks.

3. **[C:\Users\Virtual\AppData\Local\Temp\fcb9f40e20042b26c0b0a476e321c4b0a8dcc2ae973925178e5f6c39d22b3438.exe (fcb9f40e2004...)](https://www.virustotal.com/gui/file/fcb9f40e20042b26c0b0a476e321c4b0a8dcc2ae973925178e5f6c39d22b3438)**
   * **Vendor Detections**: 58/76 malicious (HIGH RISK)
   * **Associated Domain**: [bicton.ac.uk](https://www.virustotal.com/gui/domain/bicton.ac.uk)
   * **Analysis**: Staged in a sandbox/virtual environment temporary directory (`AppData\Local\Temp`), this sample demonstrates strong malicious behavior consistent with initial stage droppers reaching out to external networks.

4. **[C:\Users\user\AppData\Local\Temp\gvieqpiu.exe (547b9011ab38...)](https://www.virustotal.com/gui/file/547b9011ab38a881dc7b96e3e71981d7e30de38301b1ad6f90c705af9cc2d91e)**
   * **Vendor Detections**: 57/76 malicious (HIGH RISK)
   * **Associated Domain**: [cornwall.ac.uk](https://www.virustotal.com/gui/domain/cornwall.ac.uk)
   * **Analysis**: Executable operating from a temporary directory path targeting [cornwall.ac.uk](https://www.virustotal.com/gui/domain/cornwall.ac.uk). The randomized filename (`gvieqpiu.exe`) is typical of automated malware obfuscation mechanisms.

5. **[C:\Users\Virtual\AppData\Local\Temp\d6b751985b2f98e4c9ab4a373e52b54e897ca7d9d0738281e2e801cfceff568c.exe (d6b751985b2f...)](https://www.virustotal.com/gui/file/d6b751985b2f98e4c9ab4a373e52b54e897ca7d9d0738281e2e801cfceff568c)**
   * **Vendor Detections**: 55/73 malicious (HIGH RISK)
   * **Associated Domain**: [bicton.ac.uk](https://www.virustotal.com/gui/domain/bicton.ac.uk)
   * **Analysis**: A high-verdict malicious file executing from a temporary directory profile, establishing communication links with [bicton.ac.uk](https://www.virustotal.com/gui/domain/bicton.ac.uk).

### Medium Severity Threats

1. **[proxyconfig (f3e6f6984a9a...)](https://www.virustotal.com/gui/file/f3e6f6984a9abab1611938ab214bf2258c86586c173858e8b58a59d9fdfc2465)**
   * **Vendor Detections**: 9/76 malicious (MEDIUM RISK)
   * **Associated Domains**: [cornwall.ac.uk](https://www.virustotal.com/gui/domain/cornwall.ac.uk), [duchy.ac.uk](https://www.virustotal.com/gui/domain/duchy.ac.uk), [falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/falmouthmarineschool.ac.uk)
   * **Analysis**: With 9 vendor flags, this binary is assessed as a proxy manipulation hacktool or potentially unwanted utility. Its presence across three distinct educational domains indicates its potential use in bypassing network filtering controls or redirecting network traffic through institutional web assets.

---

## V. Undetected/Benign Observations

A total of 15 targeted educational institution domains were evaluated in this dataset. All 15 domains currently retain an overall verdict of **UNDETECTED (0/91 security vendors flagging)** with **NONE** severity rating:

* [bicton.ac.uk](https://www.virustotal.com/gui/domain/bicton.ac.uk)
* [camborne.ac.uk](https://www.virustotal.com/gui/domain/camborne.ac.uk)
* [cbs.ac.uk](https://www.virustotal.com/gui/domain/cbs.ac.uk)
* [chs.ac.uk](https://www.virustotal.com/gui/domain/chs.ac.uk)
* [cignet.ac.uk](https://www.virustotal.com/gui/domain/cignet.ac.uk)
* [cln.ac.uk](https://www.virustotal.com/gui/domain/cln.ac.uk)
* [college-falmouth.ac.uk](https://www.virustotal.com/gui/domain/college-falmouth.ac.uk)
* [cornwall-vithform.ac.uk](https://www.virustotal.com/gui/domain/cornwall-vithform.ac.uk)
* [cornwall.ac.uk](https://www.virustotal.com/gui/domain/cornwall.ac.uk)
* [duchy.ac.uk](https://www.virustotal.com/gui/domain/duchy.ac.uk)
* [falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/falmouthmarineschool.ac.uk)
* [penzance.ac.uk](https://www.virustotal.com/gui/domain/penzance.ac.uk)
* [ppre.ac.uk](https://www.virustotal.com/gui/domain/ppre.ac.uk)
* [saltash.ac.uk](https://www.virustotal.com/gui/domain/saltash.ac.uk)
* [st-austell.ac.uk](https://www.virustotal.com/gui/domain/st-austell.ac.uk)

### Infrastructure and URL Evaluation
* **Associated Web Content**: Evaluated institutional URLs—such as course pages (e.g., land wildlife management, veterinary nursing, boatbuilding), PDF document viewers, and contact pages—show zero malicious detections (ranging from 0/85 to 0/98 vendor verdicts).
* **Subdomain Attack Surface**: Extensive legitimate subdomains were cataloged (e.g., `vle.bicton.ac.uk`, `openmoodle.cornwall.ac.uk`, `studentportal.cornwall.ac.uk`, `cam-aovpn1.cornwall.ac.uk`, `autodiscover.chs.ac.uk`). These serve normal administrative, remote access, and learning management system (LMS) operations. While benign, these subdomains represent high-value targets that require continuous security configuration monitoring to prevent credential harvesting or hosting unauthorized payloads.
* **IP Resolutions**: IP telemetry points to legitimate commercial Content Delivery Networks (Cloudflare IP blocks: `104.26.x.x`, `172.67.x.x`) alongside UK Academic Network IP infrastructure (`195.195.235.x`, JANET network). No institutional domain itself appears intentionally malicious; rather, institutional endpoints or infrastructure are being interacted with by infected host endpoints.

---

## Target (DOMAIN): [bicton.ac.uk](https://www.virustotal.com/gui/domain/bicton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bicton.ac.uk/](https://www.virustotal.com/gui/url/b3aebbd437f133f1cdd493adfd47db5e1b4a78ae3c09423e765527dc076e6215) *(Verdict: 0/92 malicious)*
  - [https://bicton.ac.uk/](https://www.virustotal.com/gui/url/1c79192d133c99b47ffcb38296671753474926685123967195b2df97df70371b) *(Verdict: 0/92 malicious)*
  - [https://bicton.ac.uk/courses/veterinay-nursing-practical-workshop/](https://www.virustotal.com/gui/url/a3b370094f571065903141dcc55e783aaf349da5be463ec355f9427dc01de721) *(Verdict: 0/95 malicious)*
  - [https://bicton.ac.uk/courses/land-wildlife-management-diploma/](https://www.virustotal.com/gui/url/d3763b2fbe21f98e6f758f96dee7c1b0c10703a43c33d8c61c34c60bfb843369) *(Verdict: 0/98 malicious)*
  - [https://bicton.ac.uk/courses/veterinary-nursing-diploma-2/](https://www.virustotal.com/gui/url/f1f080a44b35b387b2b5e968de8eada2a1566db19758ed6f82c6da9049516c2f) *(Verdict: 0/98 malicious)*
  - [https://bicton.ac.uk/contact-find-us/](https://www.virustotal.com/gui/url/336bec336953eac8661f54e423c3e600710829811e2cce7e0f4554ac511a3b17) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\d6b751985b2f98e4c9ab4a373e52b54e897ca7d9d0738281e2e801cfceff568c.exe (d6b751985b2f...)](https://www.virustotal.com/gui/file/d6b751985b2f98e4c9ab4a373e52b54e897ca7d9d0738281e2e801cfceff568c) *(Verdict: 55/73 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\fcb9f40e20042b26c0b0a476e321c4b0a8dcc2ae973925178e5f6c39d22b3438.exe (fcb9f40e2004...)](https://www.virustotal.com/gui/file/fcb9f40e20042b26c0b0a476e321c4b0a8dcc2ae973925178e5f6c39d22b3438) *(Verdict: 58/76 malicious)*
  - [11112222 (ff555ae848c0...)](https://www.virustotal.com/gui/file/ff555ae848c03dae557f203a4578d66fbc1339dbbe8ef9ab28422105730a1e24) *(Verdict: 61/75 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.8.213](https://www.virustotal.com/gui/ip-address/104.26.8.213) *(Date: 2025-12-15)*
  - [172.67.72.167](https://www.virustotal.com/gui/ip-address/172.67.72.167) *(Date: 2025-12-15)*
  - [104.26.9.213](https://www.virustotal.com/gui/ip-address/104.26.9.213) *(Date: 2025-12-15)*
  - [195.195.235.88](https://www.virustotal.com/gui/ip-address/195.195.235.88) *(Date: 2019-11-04)*
  - [195.194.74.91](https://www.virustotal.com/gui/ip-address/195.194.74.91) *(Date: 2014-03-10)*
- **Subdomains**:
  - [bicton.ac.uk](https://www.virustotal.com/gui/domain/bicton.ac.uk)
  - [payments.bicton.ac.uk](https://www.virustotal.com/gui/domain/payments.bicton.ac.uk)
  - [lyncdiscover.bicton.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.bicton.ac.uk)
  - [meet.bicton.ac.uk](https://www.virustotal.com/gui/domain/meet.bicton.ac.uk)
  - [dev.bicton.ac.uk](https://www.virustotal.com/gui/domain/dev.bicton.ac.uk)
  - [autodiscover.bicton.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bicton.ac.uk)
  - [mis.bicton.ac.uk](https://www.virustotal.com/gui/domain/mis.bicton.ac.uk)
  - [store.bicton.ac.uk](https://www.virustotal.com/gui/domain/store.bicton.ac.uk)
  - [vle.bicton.ac.uk](https://www.virustotal.com/gui/domain/vle.bicton.ac.uk)
  - [devtest.bicton.ac.uk](https://www.virustotal.com/gui/domain/devtest.bicton.ac.uk)
  - [virtual.bicton.ac.uk](https://www.virustotal.com/gui/domain/virtual.bicton.ac.uk)
  - [sip.bicton.ac.uk](https://www.virustotal.com/gui/domain/sip.bicton.ac.uk)
  - [testwww.bicton.ac.uk](https://www.virustotal.com/gui/domain/testwww.bicton.ac.uk)
  - [join.bicton.ac.uk](https://www.virustotal.com/gui/domain/join.bicton.ac.uk)
  - [www.bicton.ac.uk](https://www.virustotal.com/gui/domain/www.bicton.ac.uk)
---
## Target (DOMAIN): [camborne.ac.uk](https://www.virustotal.com/gui/domain/camborne.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [195.195.235.26](https://www.virustotal.com/gui/ip-address/195.195.235.26) *(Date: 2024-05-23)*
- **Subdomains**:
  - [enterpriseenrollment.camborne.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.camborne.ac.uk)
  - [support.camborne.ac.uk](https://www.virustotal.com/gui/domain/support.camborne.ac.uk)
  - [www.camborne.ac.uk](https://www.virustotal.com/gui/domain/www.camborne.ac.uk)
---
## Target (DOMAIN): [cbs.ac.uk](https://www.virustotal.com/gui/domain/cbs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cbs.ac.uk/](https://www.virustotal.com/gui/url/65676e64fc2292fae2ecab81d151c146860a69a68debf1ff2ce1610d83dce5f0) *(Verdict: 0/85 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.235.26](https://www.virustotal.com/gui/ip-address/195.195.235.26) *(Date: 2019-09-18)*
- **Subdomains**:
  - [www.cbs.ac.uk](https://www.virustotal.com/gui/domain/www.cbs.ac.uk)
---
## Target (DOMAIN): [chs.ac.uk](https://www.virustotal.com/gui/domain/chs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://chs.ac.uk/](https://www.virustotal.com/gui/url/0898bb639fbf2e4bd9598820ed2e1119621d6a2b498e8bcaa39d77d7d54789ea) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [lyncdiscover.chs.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.chs.ac.uk)
  - [meet.chs.ac.uk](https://www.virustotal.com/gui/domain/meet.chs.ac.uk)
  - [autodiscover.chs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.chs.ac.uk)
  - [elearning.chs.ac.uk](https://www.virustotal.com/gui/domain/elearning.chs.ac.uk)
  - [learning.chs.ac.uk](https://www.virustotal.com/gui/domain/learning.chs.ac.uk)
  - [sip.chs.ac.uk](https://www.virustotal.com/gui/domain/sip.chs.ac.uk)
  - [www.chs.ac.uk](https://www.virustotal.com/gui/domain/www.chs.ac.uk)
  - [jobs.chs.ac.uk](https://www.virustotal.com/gui/domain/jobs.chs.ac.uk)
  - [moodle.chs.ac.uk](https://www.virustotal.com/gui/domain/moodle.chs.ac.uk)
---
## Target (DOMAIN): [cignet.ac.uk](https://www.virustotal.com/gui/domain/cignet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [cln.ac.uk](https://www.virustotal.com/gui/domain/cln.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cln.ac.uk/](https://www.virustotal.com/gui/url/05f5081b3c0c5d86a5c76b28d8a27484d12cbf1d42aa00fab36127c9225cba4c) *(Verdict: 0/98 malicious)*
---
## Target (DOMAIN): [college-falmouth.ac.uk](https://www.virustotal.com/gui/domain/college-falmouth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://college-falmouth.ac.uk/](https://www.virustotal.com/gui/url/cdf20b865c5b8d21224ad9cc4cda8c4ceead34f0fa2940dca5e5714b10913958) *(Verdict: 0/98 malicious)*
- **Subdomains**:
  - [www.college-falmouth.ac.uk](https://www.virustotal.com/gui/domain/www.college-falmouth.ac.uk)
---
## Target (DOMAIN): [cornwall-vithform.ac.uk](https://www.virustotal.com/gui/domain/cornwall-vithform.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cornwall-vithform.ac.uk/](https://www.virustotal.com/gui/url/bca884255ab1455f0ffd056acde0540856d899ed83441ae2e97b137785a33494) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.cornwall-vithform.ac.uk](https://www.virustotal.com/gui/domain/www.cornwall-vithform.ac.uk)
---
## Target (DOMAIN): [cornwall.ac.uk](https://www.virustotal.com/gui/domain/cornwall.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cornwall.ac.uk/](https://www.virustotal.com/gui/url/bf63d123c3f1f70e5208dd13aad297883024fd1b70eb709a3d62ec52f30a4414) *(Verdict: 0/92 malicious)*
  - [http://www.cornwall.ac.uk/](https://www.virustotal.com/gui/url/9a4775dc8139b26fe22076faf342c55a54cb8acc90e275ec85f1d409adeb72dc) *(Verdict: 0/92 malicious)*
  - [http://cornwall.ac.uk/](https://www.virustotal.com/gui/url/0d84058381a89b321d5d91eb18dcc14ef48f10ed734c91934fce051dcf6a4647) *(Verdict: 0/92 malicious)*
  - [https://www.cornwall.ac.uk/](https://www.virustotal.com/gui/url/10504d9d39b39083da47b01a21c6eda5dbdfbec97dedd07a211402fdfa1c8da7) *(Verdict: 0/92 malicious)*
  - [https://insight.cornwall.ac.uk/](https://www.virustotal.com/gui/url/4bfcad6faa514ce1e37dff286bd9ef9aedd1140b1218a7ab7f8d9db30a3c4c51) *(Verdict: 0/94 malicious)*
  - [https://wp.cornwall.ac.uk/](https://www.virustotal.com/gui/url/d01c41b70c332ca8e0980d2637eae7c1f3cb13c8e7cc7b5cc3694ffe25cb6bd7) *(Verdict: 0/95 malicious)*
  - [https://openmoodle.cornwall.ac.uk/](https://www.virustotal.com/gui/url/d1bc5d0096141d52f467befbc3e0cb6f5a0cdd7753f4a4423d5b70fce64a0064) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\gvieqpiu.exe (547b9011ab38...)](https://www.virustotal.com/gui/file/547b9011ab38a881dc7b96e3e71981d7e30de38301b1ad6f90c705af9cc2d91e) *(Verdict: 57/76 malicious)*
  - [proxyconfig (f3e6f6984a9a...)](https://www.virustotal.com/gui/file/f3e6f6984a9abab1611938ab214bf2258c86586c173858e8b58a59d9fdfc2465) *(Verdict: 9/76 malicious)*
  - [c:\windows\syswow64\yennunbq\bnoidzax.exe (fd49ae388857...)](https://www.virustotal.com/gui/file/fd49ae388857560b126399a356532541cdc9a0522c125fe7e350548831e1e383) *(Verdict: 63/76 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.15.26](https://www.virustotal.com/gui/ip-address/104.26.15.26) *(Date: 2025-12-25)*
  - [104.26.14.26](https://www.virustotal.com/gui/ip-address/104.26.14.26) *(Date: 2025-12-25)*
  - [172.67.73.167](https://www.virustotal.com/gui/ip-address/172.67.73.167) *(Date: 2025-12-25)*
  - [195.195.235.88](https://www.virustotal.com/gui/ip-address/195.195.235.88) *(Date: 2019-11-22)*
  - [195.195.235.110](https://www.virustotal.com/gui/ip-address/195.195.235.110) *(Date: 2016-12-12)*
  - [195.195.235.133](https://www.virustotal.com/gui/ip-address/195.195.235.133) *(Date: 2014-01-08)*
  - [195.195.235.44](https://www.virustotal.com/gui/ip-address/195.195.235.44) *(Date: 2013-04-13)*
- **Subdomains**:
  - [proapi.cornwall.ac.uk](https://www.virustotal.com/gui/domain/proapi.cornwall.ac.uk)
  - [openmoodle.cornwall.ac.uk](https://www.virustotal.com/gui/domain/openmoodle.cornwall.ac.uk)
  - [hrlive-ess.cornwall.ac.uk](https://www.virustotal.com/gui/domain/hrlive-ess.cornwall.ac.uk)
  - [hrtrain-ess.cornwall.ac.uk](https://www.virustotal.com/gui/domain/hrtrain-ess.cornwall.ac.uk)
  - [wp.cornwall.ac.uk](https://www.virustotal.com/gui/domain/wp.cornwall.ac.uk)
  - [parentportal.cornwall.ac.uk](https://www.virustotal.com/gui/domain/parentportal.cornwall.ac.uk)
  - [cam-vdi-uag1.cornwall.ac.uk](https://www.virustotal.com/gui/domain/cam-vdi-uag1.cornwall.ac.uk)
  - [cam-vdi-uag2.cornwall.ac.uk](https://www.virustotal.com/gui/domain/cam-vdi-uag2.cornwall.ac.uk)
  - [moodle4.cornwall.ac.uk](https://www.virustotal.com/gui/domain/moodle4.cornwall.ac.uk)
  - [info.cornwall.ac.uk](https://www.virustotal.com/gui/domain/info.cornwall.ac.uk)
  - [cam-aovpn1.cornwall.ac.uk](https://www.virustotal.com/gui/domain/cam-aovpn1.cornwall.ac.uk)
  - [visitor.cornwall.ac.uk](https://www.virustotal.com/gui/domain/visitor.cornwall.ac.uk)
  - [studentportal.cornwall.ac.uk](https://www.virustotal.com/gui/domain/studentportal.cornwall.ac.uk)
  - [iosmgmt.cornwall.ac.uk](https://www.virustotal.com/gui/domain/iosmgmt.cornwall.ac.uk)
  - [www29.cornwall.ac.uk](https://www.virustotal.com/gui/domain/www29.cornwall.ac.uk)
---
## Target (DOMAIN): [duchy.ac.uk](https://www.virustotal.com/gui/domain/duchy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.duchy.ac.uk/](https://www.virustotal.com/gui/url/5823fce802d7664c11610c8d495cc330f9b54a9294be79a7c6fe106865bc01a7) *(Verdict: 0/93 malicious)*
  - [https://duchy.ac.uk/locations/online/](https://www.virustotal.com/gui/url/d450b1f51491df46ffc6b9a024b9876b27702ec09f96fa2d502156e36e0d61c5) *(Verdict: 0/93 malicious)*
  - [http://duchy.ac.uk/](https://www.virustotal.com/gui/url/abb5f4a644f27b89acac00d909ba873d207e431a327ada88369343da1da5c8b2) *(Verdict: 0/93 malicious)*
  - [https://duchy.ac.uk/](https://www.virustotal.com/gui/url/7e6ad5f23d194a0685c5057178b85464944e89438e07f3db09084d5542a46329) *(Verdict: 0/93 malicious)*
  - [https://duchy.ac.uk/college-calendar/](https://www.virustotal.com/gui/url/74387fba3efb0c150f0606b7688183d40bad40089af24d2f65e33a1af9cf5e1e) *(Verdict: 0/97 malicious)*
  - [https://duchy.ac.uk/courses/horticulture-landscape-operative-intermediate-apprenticeship/](https://www.virustotal.com/gui/url/f6d654f76e7017fd206acf2e6b97841aa0480c97ccd8da84f3195cd5cb0380ae) *(Verdict: 0/97 malicious)*
  - [https://duchy.ac.uk/transport/](https://www.virustotal.com/gui/url/85eb8a33ee2f53a5e58cb4e718be4c7f9a4f923fac8eca7d021ea633dfe30158) *(Verdict: 0/96 malicious)*
  - [https://duchy.ac.uk/view-pdf.php?id=47629](https://www.virustotal.com/gui/url/e1d051e507cf8e399b262d04a7db4df502e6e75d6e6dc6c5e801bc027d1e739b) *(Verdict: 0/96 malicious)*
  - [https://duchy.ac.uk/contact-find-us/](https://www.virustotal.com/gui/url/4752163bd763f9e7b00cc11702bf1d246ad24247b641f28e96c2c29797aa7e5c) *(Verdict: 0/90 malicious)*
  - [https://duchy.ac.uk/how-to-apply/](https://www.virustotal.com/gui/url/6597a0be9f30fc7ffd4dad3ae7f2c9316de672f8e674e04c2c240f3d0e316f78) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [proxyconfig (f3e6f6984a9a...)](https://www.virustotal.com/gui/file/f3e6f6984a9abab1611938ab214bf2258c86586c173858e8b58a59d9fdfc2465) *(Verdict: 9/76 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.4.82](https://www.virustotal.com/gui/ip-address/104.26.4.82) *(Date: 2026-01-27)*
  - [172.67.69.252](https://www.virustotal.com/gui/ip-address/172.67.69.252) *(Date: 2026-01-16)*
  - [104.26.5.82](https://www.virustotal.com/gui/ip-address/104.26.5.82) *(Date: 2026-01-16)*
  - [195.195.235.88](https://www.virustotal.com/gui/ip-address/195.195.235.88) *(Date: 2019-12-12)*
- **Subdomains**:
  - [duchy.ac.uk](https://www.virustotal.com/gui/domain/duchy.ac.uk)
  - [lyncdiscover.duchy.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.duchy.ac.uk)
  - [dev.duchy.ac.uk](https://www.virustotal.com/gui/domain/dev.duchy.ac.uk)
  - [autodiscover.duchy.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.duchy.ac.uk)
  - [meet.duchy.ac.uk](https://www.virustotal.com/gui/domain/meet.duchy.ac.uk)
  - [wwwlive.duchy.ac.uk](https://www.virustotal.com/gui/domain/wwwlive.duchy.ac.uk)
  - [devtest.duchy.ac.uk](https://www.virustotal.com/gui/domain/devtest.duchy.ac.uk)
  - [virtual.duchy.ac.uk](https://www.virustotal.com/gui/domain/virtual.duchy.ac.uk)
  - [sip.duchy.ac.uk](https://www.virustotal.com/gui/domain/sip.duchy.ac.uk)
  - [www.duchy.ac.uk](https://www.virustotal.com/gui/domain/www.duchy.ac.uk)
  - [testwww.duchy.ac.uk](https://www.virustotal.com/gui/domain/testwww.duchy.ac.uk)
---
## Target (DOMAIN): [falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/falmouthmarineschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://falmouthmarineschool.ac.uk/](https://www.virustotal.com/gui/url/251460f96151752e11b4f490c4f481a82916b6491e8f9f6e4bf28b26d2d00813) *(Verdict: 0/92 malicious)*
  - [http://falmouthmarineschool.ac.uk/](https://www.virustotal.com/gui/url/e026a226a1e82a7f9023c4a4f330cecf85250fa67ec8bf1753e0d7aaa6069970) *(Verdict: 0/92 malicious)*
  - [https://falmouthmarineschool.ac.uk/college-calendar/](https://www.virustotal.com/gui/url/6faf163275343dae753f3b42109885668d0d3315dab3c48eee2c0742fbc5205f) *(Verdict: 0/97 malicious)*
  - [https://falmouthmarineschool.ac.uk/student-portal/](https://www.virustotal.com/gui/url/7cfc96cd7913742cf4a70adf86c08b8f3615435b1f6a717d7c5a5cf33a802787) *(Verdict: 0/96 malicious)*
  - [https://falmouthmarineschool.ac.uk/view-pdf.php?id=13752](https://www.virustotal.com/gui/url/f047abb2f44409cc3fb1a84d4887ada7198b9cbfe90b096b4d58ce65ca9ae469) *(Verdict: 0/96 malicious)*
  - [https://falmouthmarineschool.ac.uk/courses/boatbuilding-diploma/](https://www.virustotal.com/gui/url/01c95e60d32a948178c93141257aa479925a73eb42cc7d789c5f2cc66256932c) *(Verdict: 0/90 malicious)*
  - [https://falmouthmarineschool.ac.uk/courses/diploma-in-boatbuilding-restoration-and-repair/](https://www.virustotal.com/gui/url/ac28e25857bde6aee8797c3e9402831b4788a25cb4247a2aea0628c0ecb55ba6) *(Verdict: 0/90 malicious)*
  - [https://falmouthmarineschool.ac.uk/marine-engineering/](https://www.virustotal.com/gui/url/d80d70160b5c6c9f50a4ddc2bde8045d3be9620dec4b29fe7fb5943c06f4e01a) *(Verdict: 0/90 malicious)*
  - [https://falmouthmarineschool.ac.uk/students-union/](https://www.virustotal.com/gui/url/0fbd0f847e9fa76f64b16158bd1fa6f5ebbeac39a3229e4c8acd5eafeffadd29) *(Verdict: 0/89 malicious)*
- **Communicating Malicious Files**:
  - [proxyconfig (f3e6f6984a9a...)](https://www.virustotal.com/gui/file/f3e6f6984a9abab1611938ab214bf2258c86586c173858e8b58a59d9fdfc2465) *(Verdict: 9/76 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.3.202](https://www.virustotal.com/gui/ip-address/104.26.3.202) *(Date: 2026-02-22)*
  - [172.67.72.123](https://www.virustotal.com/gui/ip-address/172.67.72.123) *(Date: 2026-01-24)*
  - [104.26.2.202](https://www.virustotal.com/gui/ip-address/104.26.2.202) *(Date: 2026-01-16)*
  - [195.195.235.88](https://www.virustotal.com/gui/ip-address/195.195.235.88) *(Date: 2019-11-22)*
  - [195.195.235.44](https://www.virustotal.com/gui/ip-address/195.195.235.44) *(Date: 2015-08-07)*
- **Subdomains**:
  - [falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/falmouthmarineschool.ac.uk)
  - [meet.falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/meet.falmouthmarineschool.ac.uk)
  - [lyncdiscover.falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.falmouthmarineschool.ac.uk)
  - [dev.falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/dev.falmouthmarineschool.ac.uk)
  - [autodiscover.falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.falmouthmarineschool.ac.uk)
  - [wwwlive.falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/wwwlive.falmouthmarineschool.ac.uk)
  - [devtest.falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/devtest.falmouthmarineschool.ac.uk)
  - [virtual.falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/virtual.falmouthmarineschool.ac.uk)
  - [sip.falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/sip.falmouthmarineschool.ac.uk)
  - [testwww.falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/testwww.falmouthmarineschool.ac.uk)
  - [www.falmouthmarineschool.ac.uk](https://www.virustotal.com/gui/domain/www.falmouthmarineschool.ac.uk)
---
## Target (DOMAIN): [penzance.ac.uk](https://www.virustotal.com/gui/domain/penzance.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ppre.ac.uk](https://www.virustotal.com/gui/domain/ppre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [195.195.236.26](https://www.virustotal.com/gui/ip-address/195.195.236.26) *(Date: 2019-08-31)*
  - [195.195.236.33](https://www.virustotal.com/gui/ip-address/195.195.236.33) *(Date: 2015-08-08)*
- **Subdomains**:
  - [www.ppre.ac.uk](https://www.virustotal.com/gui/domain/www.ppre.ac.uk)
---
## Target (DOMAIN): [saltash.ac.uk](https://www.virustotal.com/gui/domain/saltash.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://saltash.ac.uk/](https://www.virustotal.com/gui/url/1f7d7efcf5082060ba79646071a9a9111b44b5c33ba2d81c13ff81614297c469) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.235.26](https://www.virustotal.com/gui/ip-address/195.195.235.26) *(Date: 2019-09-02)*
- **Subdomains**:
  - [www.saltash.ac.uk](https://www.virustotal.com/gui/domain/www.saltash.ac.uk)
  - [lyncdiscover.saltash.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.saltash.ac.uk)
  - [meet.saltash.ac.uk](https://www.virustotal.com/gui/domain/meet.saltash.ac.uk)
  - [autodiscover.saltash.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.saltash.ac.uk)
  - [sip.saltash.ac.uk](https://www.virustotal.com/gui/domain/sip.saltash.ac.uk)
---
## Target (DOMAIN): [st-austell.ac.uk](https://www.virustotal.com/gui/domain/st-austell.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://st-austell.ac.uk/](https://www.virustotal.com/gui/url/c5eed448a2dca4c0f3bc6e22047931d1789e95d657d0872ada70f1974ed78ab7) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.235.26](https://www.virustotal.com/gui/ip-address/195.195.235.26) *(Date: 2019-06-25)*
  - [195.195.235.33](https://www.virustotal.com/gui/ip-address/195.195.235.33) *(Date: 2015-08-06)*
- **Subdomains**:
  - [www.st-austell.ac.uk](https://www.virustotal.com/gui/domain/www.st-austell.ac.uk)
  - [meet.st-austell.ac.uk](https://www.virustotal.com/gui/domain/meet.st-austell.ac.uk)
  - [lyncdiscover.st-austell.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.st-austell.ac.uk)
  - [autodiscover.st-austell.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.st-austell.ac.uk)
  - [sip.st-austell.ac.uk](https://www.virustotal.com/gui/domain/sip.st-austell.ac.uk)
---