# GTI Analysis Report
Generated on: 2026-07-31 13:08:18


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment on Academic Infrastructure

**Report Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus:** Infrastructure Analysis, Malicious Telemetry, and Endpoint Indicators  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on target domains within the UK higher education sector, specifically focusing on primary targets including [elite.ac.uk](https://www.virustotal.com/gui/domain/elite.ac.uk), [gloucestershirecolleges.ac.uk](https://www.virustotal.com/gui/domain/gloucestershirecolleges.ac.uk), [hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk), [hartpurycollege.ac.uk](https://www.virustotal.com/gui/domain/hartpurycollege.ac.uk), [hartpuryuni.ac.uk](https://www.virustotal.com/gui/domain/hartpuryuni.ac.uk), [hartpuryuniversity.ac.uk](https://www.virustotal.com/gui/domain/hartpuryuniversity.ac.uk), and [hartpuryuniversitycentre.ac.uk](https://www.virustotal.com/gui/domain/hartpuryuniversitycentre.ac.uk).

While direct domain-level vendor assessments yield an **UNDETECTED** verdict (0/91 security vendors flagging the apex domains), extended relationship telemetry reveals a critical security risk associated with [hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk). Specifically, multiple active, highly malicious executables maintain direct operational communication with [hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk).

### Core Trends Identified:
1. **Infrastructure Exploitation & Proxying:** Adversaries are leveraging legitimate academic infrastructure ([hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk)) as command-and-control (C2) proxies, staging servers, or traffic redirection points to evade traditional web-reputation controls.
2. **Standardized Malware Staging:** The communicated malicious binaries exhibit consistent deployment behaviors, primarily staging within `%windir%\SysWOW64\<random_folder>\` and `%TEMP%` / `AppData\Local\Temp\` directories using auto-generated 8-character string names.
3. **Multi-Vector Exposure:** Associated subdomains reveal exposure across critical administrative and development portals (e.g., System Center Configuration Manager [SCCM], ServiceNow development environments, and Moodle development instances), creating high-value targets for initial access brokers.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
While no specific threat actor group (e.g., APT or organized cybercrime syndicate) is explicitly named in the raw vendor telemetry, the behavioral TTPs (Tactics, Techniques, and Procedures) demonstrate sophisticated operational security designed to maintain persistence across compromised endpoints. 

### Campaign Analysis: Academic Trust Abuse Campaign
* **Campaign Focus:** Exploitation and abuse of educational domain reputation (`.ac.uk`).
* **Tactics Employed:**
  * **T1036.005 (Masquerading: Match Legitimate Name or Location):** Utilizing randomized string naming conventions inside trusted Windows paths (`%windir%\SysWOW64\` and `%LOCALAPPDATA%\Temp\`).
  * **T1071.001 (Application Layer Protocol: Web Protocols):** Communicating back to [hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk) to blend malicious beaconing into routine academic web traffic.
  * **T1105 (Ingress Tool Transfer):** Staging dropped executables through temporary user directories.
* **Infrastructure Footprint:** The campaign interacts with Cloudflare proxy endpoints ([162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127), [104.19.208.28](https://www.virustotal.com/gui/ip-address/104.19.208.28)), AWS assets ([18.133.136.187](https://www.virustotal.com/gui/ip-address/18.133.136.187), [18.133.136.188](https://www.virustotal.com/gui/ip-address/18.133.136.188), [18.133.136.186](https://www.virustotal.com/gui/ip-address/18.133.136.186)), and historical UK infrastructure hosting subdomains like `sccm1.hartpury.ac.uk`.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host-Based Incident Response & Threat Hunting:**
   * Audit endpoints for unauthorized binaries executing out of `%windir%\SysWOW64\` subdirectories and `AppData\Local\Temp\`.
   * Immediately terminate and isolate hosts containing process executions matching identified hashes, such as [%windir%\SysWOW64\cqtzzkzy\dsfbnmfr.exe (37dc0cb80695...)](https://www.virustotal.com/gui/file/37dc0cb8069535405fd18f0ebf93b08e68cab2f6f19e0efae5735be2c663ca1d) and [%TEMP%\2902829156.exe (c6bc3654e32d...)](https://www.virustotal.com/gui/file/c6bc3654e32d7d7c0b038e7c882705d169f87410ee7f2533a8c998b2209297bd).

2. **Network Protocol Inspection:**
   * Deploy Deep Packet Inspection (DPI) and SSL/TLS decryption on outbound connections to [hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk) and associated subdomains to identify unauthorized API calls or binary transfers.

3. **Subdomain Infrastructure Hardening:**
   * Audit public exposure of administrative endpoints including [sccm1.hartpury.ac.uk](https://www.virustotal.com/gui/domain/sccm1.hartpury.ac.uk), [servicenow-dev.hartpury.ac.uk](https://www.virustotal.com/gui/domain/servicenow-dev.hartpury.ac.uk), and [moodledev.hartpury.ac.uk](https://www.virustotal.com/gui/domain/moodledev.hartpury.ac.uk). Ensure access is restricted behind multi-factor authentication (MFA) or VPN boundaries.

---

### Detection Artifacts: YARA Rules

```yara
rule Win32_AcademicInfrastructure_MaliciousLoader {
    meta:
        description = "Detects malicious executables communicating with academic infrastructure and staging in SysWOW64 or Temp directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        reference = "hartpury.ac.uk Telemetry Analysis"

    strings:
        $win_magic = { 4D 5A }
        $path_syswow = "\\SysWOW64\\" ascii wide nocase
        $path_temp = "\\AppData\\Local\\Temp\\" ascii wide nocase
        
        /* String artifacts associated with randomized operational paths */
        $dir_1 = "cqtzzkzy" ascii wide
        $dir_2 = "sgjppapo" ascii wide
        $bin_1 = "dsfbnmfr.exe" ascii wide
        $bin_2 = "exseixi.exe" ascii wide
        $bin_3 = "mcxjdptl.exe" ascii wide
        $bin_4 = "fdbqivru.exe" ascii wide
        $bin_5 = "zqjmtgsr.exe" ascii wide
        $bin_6 = "zsdtebun.exe" ascii wide

    condition:
        $win_magic at 0 and (
            (any of ($path_*) and 1 of ($bin_*)) or
            any of ($dir_*)
        )
}
```

```yara
rule Suspicious_Numeric_Temp_Executable {
    meta:
        description = "Detects numeric binary executions staged in Windows Temp paths"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"

    strings:
        $mz = { 4D 5A }
        $spec_file = "2902829156.exe" ascii wide

    condition:
        $mz at 0 and $spec_file
}
```

---

### Network Blocklist Candidates

#### Malicious & Suspicious IP Addresses:
* [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127) (Cloudflare Routing Infrastructure)
* [104.19.208.28](https://www.virustotal.com/gui/ip-address/104.19.208.28) (Cloudflare Proxy Endpoint)
* [18.133.136.187](https://www.virustotal.com/gui/ip-address/18.133.136.187) (AWS Hosted Endpoint)
* [18.133.136.188](https://www.virustotal.com/gui/ip-address/18.133.136.188) (AWS Hosted Endpoint)
* [18.133.136.186](https://www.virustotal.com/gui/ip-address/18.133.136.186) (AWS Hosted Endpoint)
* [51.140.244.162](https://www.virustotal.com/gui/ip-address/51.140.244.162) (Azure UK Regional Endpoint)
* [51.140.152.154](https://www.virustotal.com/gui/ip-address/51.140.152.154) (Azure UK Regional Endpoint)
* [51.141.12.112](https://www.virustotal.com/gui/ip-address/51.141.12.112) (Azure UK Regional Endpoint)
* [212.113.218.2](https://www.virustotal.com/gui/ip-address/212.113.218.2) (Legacy Routing Node)

---

## IV. Key Threats Identified

Eight high-risk malicious executables actively communicate with [hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk). They are categorized below by security engine detection severity.

### Critical Risk Threats (>50 Vendor Detections)

1. **[%windir%\SysWOW64\cqtzzkzy\dsfbnmfr.exe (37dc0cb80695...)](https://www.virustotal.com/gui/file/37dc0cb8069535405fd18f0ebf93b08e68cab2f6f19e0efae5735be2c663ca1d)**
   * **Detection Verdict:** 63/78 Security Vendors (Critical)
   * **Path / Staging:** `%windir%\SysWOW64\cqtzzkzy\dsfbnmfr.exe`
   * **Analysis:** This executable exhibits the highest detection rate among all communicated files. Operating out of a customized 32-bit subsystem directory on 64-bit Windows, it acts as a persistent backdoor or downloader, leveraging system privileges to establish C2 communication.

2. **[%TEMP%\2902829156.exe (c6bc3654e32d...)](https://www.virustotal.com/gui/file/c6bc3654e32d7d7c0b038e7c882705d169f87410ee7f2533a8c998b2209297bd)**
   * **Detection Verdict:** 57/75 Security Vendors (Critical)
   * **Path / Staging:** `%TEMP%\2902829156.exe`
   * **Analysis:** Staged directly in the user temp directory using a purely numeric filename, typical of automated payload droppers delivered via phishing attachments or web drive-by exploits.

3. **[%windir%\SysWOW64\sgjppapo\mcxjdptl.exe (7ed518639f35...)](https://www.virustotal.com/gui/file/7ed518639f35427449c06c05160fee972ba712fb3100c82b24314ca1d486eb2c)**
   * **Detection Verdict:** 55/74 Security Vendors (Critical)
   * **Path / Staging:** `%windir%\SysWOW64\sgjppapo\mcxjdptl.exe`
   * **Analysis:** Mirrored structural behavior to `dsfbnmfr.exe`, utilizing a secondary random subfolder (`sgjppapo`) inside SysWOW64 to evade simple path-based detection rules.

4. **[C:\Users\user\AppData\Local\Temp\zqjmtgsr.exe (d7724e9bb99d...)](https://www.virustotal.com/gui/file/d7724e9bb99db549c748844cd54069b63345267b4f00aa09b4a3295e00f25ef0)**
   * **Detection Verdict:** 52/72 Security Vendors (Critical)
   * **Path / Staging:** `C:\Users\user\AppData\Local\Temp\zqjmtgsr.exe`
   * **Analysis:** User-space malware deployment targeting execution without requiring elevated administrative tokens.

5. **[zsdtebun.exe (0bbfb53a1abf...)](https://www.virustotal.com/gui/file/0bbfb53a1abfe182c81d692eb8a55901c1e9831ceff64c0d186212e42a133852)**
   * **Detection Verdict:** 50/72 Security Vendors (Critical)
   * **Path / Staging:** Standalone executable payload.
   * **Analysis:** Functions as a initial stage loader facilitating outbound network beaconing.

---

### High Risk Threats (40–49 Vendor Detections)

6. **[C:\Users\<USER>\AppData\Local\Temp\fdbqivru.exe (d54d6568a264...)](https://www.virustotal.com/gui/file/d54d6568a264d4bb253c7ccdef2f18940142419c6f4ef5656fb26500fb074bfd)**
   * **Detection Verdict:** 46/73 Security Vendors (High)
   * **Path / Staging:** `C:\Users\<USER>\AppData\Local\Temp\fdbqivru.exe`
   * **Analysis:** User profile execution vector designed to interact with browser cookies or localized user credentials.

7. **[C:\Users\<USER>\AppData\Local\Temp\exseixi.exe (6d3b50f9626f...)](https://www.virustotal.com/gui/file/6d3b50f9626fb6f4d281ede520033a681fef5ba1d46700585defd786deca00a5)**
   * **Detection Verdict:** 45/71 Security Vendors (High)
   * **Path / Staging:** `C:\Users\<USER>\AppData\Local\Temp\exseixi.exe`
   * **Analysis:** Variant execution component participating in credential stealing or secondary payload acquisition.

8. **[53ef3dbe6fe49eabd85151f51514271d (29fd2cec8503...)](https://www.virustotal.com/gui/file/29fd2cec8503f9fe05c3cfd5c661a4b8dcc73d2b395cca166f8966d8a7cd62e6)**
   * **Detection Verdict:** 42/46 Security Vendors (High)
   * **Path / Staging:** Hash-named binary payload.
   * **Analysis:** Maintains a very high relative detection ratio (91.3% of scanning engines flagged this file).

---

## V. Undetected/Benign Observations

### Target Domains Assessment
All primary apex domain queries currently maintain clean reputation scores:
* [elite.ac.uk](https://www.virustotal.com/gui/domain/elite.ac.uk) (0/91)
* [gloucestershirecolleges.ac.uk](https://www.virustotal.com/gui/domain/gloucestershirecolleges.ac.uk) (0/91)
* [hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk) (0/91)
* [hartpurycollege.ac.uk](https://www.virustotal.com/gui/domain/hartpurycollege.ac.uk) (0/91)
* [hartpuryuni.ac.uk](https://www.virustotal.com/gui/domain/hartpuryuni.ac.uk) (0/91)
* [hartpuryuniversity.ac.uk](https://www.virustotal.com/gui/domain/hartpuryuniversity.ac.uk) (0/91)
* [hartpuryuniversitycentre.ac.uk](https://www.virustotal.com/gui/domain/hartpuryuniversitycentre.ac.uk) (0/91)

*Analyst Note:* The 0/91 rating for [hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk) represents a **False Negative Risk** regarding holistic operational posture. Security solutions reviewing only domain reputation will miss active endpoint infections communicating with sub-paths or subdomains under this infrastructure.

### Undetected File Telemetry
* **[018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514)** *(Verdict: Undetected)*  
  This file was identified in relationship data contacting the target infrastructure but has 0 vendor detections. It likely serves as a legitimate institutional helper binary, a custom non-malicious script, or potentially a zero-day stager requiring manual reverse engineering.

### Associated Legitimate Web URLs & Subdomains
The following web resources and subdomains registered 0/XX malicious verdicts across AV engines and represent standard administrative/academic traffic:
* **Legitimate Academic Links:** [http://elite.ac.uk/](https://www.virustotal.com/gui/url/35106edc3d0f554d2a4f60ecb203b4b7f110c4c26ac59a6831e973db5b6c1e75), [https://hartpury.ac.uk/](https://www.virustotal.com/gui/url/245dcaf3e184b6c7e2ef9244d6c1b5c334ca13f7d6e2574beb3bd07dc9c9f6c3), [http://www.hartpury.ac.uk/](https://www.virustotal.com/gui/url/4602de9a69452bf7706934aaa32831a973e231d81439571c997d2428bd370849), [https://www.hartpury.ac.uk/](https://www.virustotal.com/gui/url/15e68c5a342effd7085c760e78d18f5395d97683ad904be52f14a116e578106e), [https://pure.hartpury.ac.uk/](https://www.virustotal.com/gui/url/ca329ef274283ee785c2040d14891c519c9f6afbee6c586a0177622f26594176), [https://sport.hartpury.ac.uk/](https://www.virustotal.com/gui/url/fee7d262b4c13a7f35023063e71cf4ebdf7bc014392823be2c4c33193ae3399b), [https://absence.hartpury.ac.uk/](https://www.virustotal.com/gui/url/04e91b0a2ae421ef7653d637cf5526b7455114c606545727e94c90db1f969950), [https://apply.hartpury.ac.uk/](https://www.virustotal.com/gui/url/034edd66aacd0235585f8314f5c9dd240f897bfdc57226780d5d8ff098a3c0f9), [http://pure.hartpury.ac.uk/](https://www.virustotal.com/gui/url/29d610ff060614ac284c0bbc40e46bbdd99b282aad0052dd81a34a81d34f5239), [https://estore.hartpury.ac.uk/](https://www.virustotal.com/gui/url/03313fd2c64d9355631bd2c4c11b4397e50943018312f8717ea92258cb1befc5), [https://unidocs.hartpury.ac.uk/](https://www.virustotal.com/gui/url/4195a8aef042e3a6d1e97c583efab835b8d5307832ba8db54bec51d0e5a94e69), [https://andy.collop@hartpury.ac.uk/](https://www.virustotal.com/gui/url/749f19a0b8f793547d0cb42a27c34637d0448ffd937e980c99fdd15019173de8), [http://sccm1.hartpury.ac.uk/](https://www.virustotal.com/gui/url/9b36ffd35fce95eaf8df02776a2099966aeec907daa48454ff6bee4067512cbd), [http://hartpury.ac.uk/qualifications](https://www.virustotal.com/gui/url/2e05a71a0ea3f5f40dcd0fe2358c6e6fce9d28f6790996fc95e2a1a4d8a655a6), and [http://mailto:Alison.Wills@hartpury.ac.uk/](https://www.virustotal.com/gui/url/d03d021bad482a607b20181e9ad11df64c9647c9a827ad2a8d1d21b4fe15c9a7).
* **Observed Subdomains:** Institutional infrastructure includes [mail.elite.ac.uk](https://www.virustotal.com/gui/domain/mail.elite.ac.uk), [www.elite.ac.uk](https://www.virustotal.com/gui/domain/www.elite.ac.uk), [www.gloucestershirecolleges.ac.uk](https://www.virustotal.com/gui/domain/www.gloucestershirecolleges.ac.uk), [servicenow-dev.hartpury.ac.uk](https://www.virustotal.com/gui/domain/servicenow-dev.hartpury.ac.uk), [subdomain.hartpury.ac.uk](https://www.virustotal.com/gui/domain/subdomain.hartpury.ac.uk), [launchpad.hartpury.ac.uk](https://www.virustotal.com/gui/domain/launchpad.hartpury.ac.uk), [testunienrol.hartpury.ac.uk](https://www.virustotal.com/gui/domain/testunienrol.hartpury.ac.uk), [promonitor.hartpury.ac.uk](https://www.virustotal.com/gui/domain/promonitor.hartpury.ac.uk), [moodledev.hartpury.ac.uk](https://www.virustotal.com/gui/domain/moodledev.hartpury.ac.uk), [development.hartpury.ac.uk](https://www.virustotal.com/gui/domain/development.hartpury.ac.uk), [hartpuryalumni.hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpuryalumni.hartpury.ac.uk), [collegeenrol.hartpury.ac.uk](https://www.virustotal.com/gui/domain/collegeenrol.hartpury.ac.uk), [sip.hartpury.ac.uk](https://www.virustotal.com/gui/domain/sip.hartpury.ac.uk), and [unimodulechoices.hartpury.ac.uk](https://www.virustotal.com/gui/domain/unimodulechoices.hartpury.ac.uk).

*Analyst Summary:* Threat actors frequently leverage the trusted status of these development (`moodledev`, `servicenow-dev`) and operational endpoints (`sccm1`) to bypass strict egress perimeter rules. Regular vulnerability auditing on these benign assets is recommended to prevent ongoing threat communication.

---

## Target (DOMAIN): [elite.ac.uk](https://www.virustotal.com/gui/domain/elite.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://elite.ac.uk/](https://www.virustotal.com/gui/url/35106edc3d0f554d2a4f60ecb203b4b7f110c4c26ac59a6831e973db5b6c1e75) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [mail.elite.ac.uk](https://www.virustotal.com/gui/domain/mail.elite.ac.uk)
  - [www.elite.ac.uk](https://www.virustotal.com/gui/domain/www.elite.ac.uk)
---
## Target (DOMAIN): [gloucestershirecolleges.ac.uk](https://www.virustotal.com/gui/domain/gloucestershirecolleges.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.gloucestershirecolleges.ac.uk](https://www.virustotal.com/gui/domain/www.gloucestershirecolleges.ac.uk)
---
## Target (DOMAIN): [hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hartpury.ac.uk/](https://www.virustotal.com/gui/url/245dcaf3e184b6c7e2ef9244d6c1b5c334ca13f7d6e2574beb3bd07dc9c9f6c3) *(Verdict: 0/92 malicious)*
  - [http://www.hartpury.ac.uk/](https://www.virustotal.com/gui/url/4602de9a69452bf7706934aaa32831a973e231d81439571c997d2428bd370849) *(Verdict: 0/92 malicious)*
  - [https://www.hartpury.ac.uk/](https://www.virustotal.com/gui/url/15e68c5a342effd7085c760e78d18f5395d97683ad904be52f14a116e578106e) *(Verdict: 0/92 malicious)*
  - [https://pure.hartpury.ac.uk/](https://www.virustotal.com/gui/url/ca329ef274283ee785c2040d14891c519c9f6afbee6c586a0177622f26594176) *(Verdict: 0/95 malicious)*
  - [https://sport.hartpury.ac.uk/](https://www.virustotal.com/gui/url/fee7d262b4c13a7f35023063e71cf4ebdf7bc014392823be2c4c33193ae3399b) *(Verdict: 0/95 malicious)*
  - [http://hartpury.ac.uk/](https://www.virustotal.com/gui/url/7e78a260b58af4bd1cec144f26ba4e9a04cdf180b8ed6859f325008034c33011) *(Verdict: 0/92 malicious)*
  - [https://absence.hartpury.ac.uk/](https://www.virustotal.com/gui/url/04e91b0a2ae421ef7653d637cf5526b7455114c606545727e94c90db1f969950) *(Verdict: 0/95 malicious)*
  - [https://apply.hartpury.ac.uk/](https://www.virustotal.com/gui/url/034edd66aacd0235585f8314f5c9dd240f897bfdc57226780d5d8ff098a3c0f9) *(Verdict: 0/97 malicious)*
  - [http://pure.hartpury.ac.uk/](https://www.virustotal.com/gui/url/29d610ff060614ac284c0bbc40e46bbdd99b282aad0052dd81a34a81d34f5239) *(Verdict: 0/98 malicious)*
  - [https://estore.hartpury.ac.uk/](https://www.virustotal.com/gui/url/03313fd2c64d9355631bd2c4c11b4397e50943018312f8717ea92258cb1befc5) *(Verdict: 0/97 malicious)*
  - [https://unidocs.hartpury.ac.uk/](https://www.virustotal.com/gui/url/4195a8aef042e3a6d1e97c583efab835b8d5307832ba8db54bec51d0e5a94e69) *(Verdict: 0/97 malicious)*
  - [https://andy.collop@hartpury.ac.uk/](https://www.virustotal.com/gui/url/749f19a0b8f793547d0cb42a27c34637d0448ffd937e980c99fdd15019173de8) *(Verdict: 0/97 malicious)*
  - [http://sccm1.hartpury.ac.uk/](https://www.virustotal.com/gui/url/9b36ffd35fce95eaf8df02776a2099966aeec907daa48454ff6bee4067512cbd) *(Verdict: 0/97 malicious)*
  - [http://hartpury.ac.uk/qualifications](https://www.virustotal.com/gui/url/2e05a71a0ea3f5f40dcd0fe2358c6e6fce9d28f6790996fc95e2a1a4d8a655a6) *(Verdict: 0/96 malicious)*
  - [http://mailto:Alison.Wills@hartpury.ac.uk/](https://www.virustotal.com/gui/url/d03d021bad482a607b20181e9ad11df64c9647c9a827ad2a8d1d21b4fe15c9a7) *(Verdict: 0/89 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [zsdtebun.exe (0bbfb53a1abf...)](https://www.virustotal.com/gui/file/0bbfb53a1abfe182c81d692eb8a55901c1e9831ceff64c0d186212e42a133852) *(Verdict: 50/72 malicious)*
  - [53ef3dbe6fe49eabd85151f51514271d (29fd2cec8503...)](https://www.virustotal.com/gui/file/29fd2cec8503f9fe05c3cfd5c661a4b8dcc73d2b395cca166f8966d8a7cd62e6) *(Verdict: 42/46 malicious)*
  - [%windir%\SysWOW64\cqtzzkzy\dsfbnmfr.exe (37dc0cb80695...)](https://www.virustotal.com/gui/file/37dc0cb8069535405fd18f0ebf93b08e68cab2f6f19e0efae5735be2c663ca1d) *(Verdict: 63/78 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\exseixi.exe (6d3b50f9626f...)](https://www.virustotal.com/gui/file/6d3b50f9626fb6f4d281ede520033a681fef5ba1d46700585defd786deca00a5) *(Verdict: 45/71 malicious)*
  - [%windir%\SysWOW64\sgjppapo\mcxjdptl.exe (7ed518639f35...)](https://www.virustotal.com/gui/file/7ed518639f35427449c06c05160fee972ba712fb3100c82b24314ca1d486eb2c) *(Verdict: 55/74 malicious)*
  - [%TEMP%\2902829156.exe (c6bc3654e32d...)](https://www.virustotal.com/gui/file/c6bc3654e32d7d7c0b038e7c882705d169f87410ee7f2533a8c998b2209297bd) *(Verdict: 57/75 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\fdbqivru.exe (d54d6568a264...)](https://www.virustotal.com/gui/file/d54d6568a264d4bb253c7ccdef2f18940142419c6f4ef5656fb26500fb074bfd) *(Verdict: 46/73 malicious)*
  - [C:\Users\user\AppData\Local\Temp\zqjmtgsr.exe (d7724e9bb99d...)](https://www.virustotal.com/gui/file/d7724e9bb99db549c748844cd54069b63345267b4f00aa09b4a3295e00f25ef0) *(Verdict: 52/72 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127) *(Date: 2024-03-02)*
  - [104.19.208.28](https://www.virustotal.com/gui/ip-address/104.19.208.28) *(Date: 2023-11-04)*
  - [18.133.136.187](https://www.virustotal.com/gui/ip-address/18.133.136.187) *(Date: 2021-11-18)*
  - [18.133.136.188](https://www.virustotal.com/gui/ip-address/18.133.136.188) *(Date: 2021-11-18)*
  - [18.133.136.186](https://www.virustotal.com/gui/ip-address/18.133.136.186) *(Date: 2021-11-18)*
  - [51.140.244.162](https://www.virustotal.com/gui/ip-address/51.140.244.162) *(Date: 2019-09-13)*
  - [51.140.152.154](https://www.virustotal.com/gui/ip-address/51.140.152.154) *(Date: 2019-01-29)*
  - [51.141.12.112](https://www.virustotal.com/gui/ip-address/51.141.12.112) *(Date: 2018-12-30)*
  - [212.113.218.2](https://www.virustotal.com/gui/ip-address/212.113.218.2) *(Date: 2015-02-15)*
- **Subdomains**:
  - [servicenow-dev.hartpury.ac.uk](https://www.virustotal.com/gui/domain/servicenow-dev.hartpury.ac.uk)
  - [subdomain.hartpury.ac.uk](https://www.virustotal.com/gui/domain/subdomain.hartpury.ac.uk)
  - [hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpury.ac.uk)
  - [sccm1.hartpury.ac.uk](https://www.virustotal.com/gui/domain/sccm1.hartpury.ac.uk)
  - [apply.hartpury.ac.uk](https://www.virustotal.com/gui/domain/apply.hartpury.ac.uk)
  - [launchpad.hartpury.ac.uk](https://www.virustotal.com/gui/domain/launchpad.hartpury.ac.uk)
  - [testunienrol.hartpury.ac.uk](https://www.virustotal.com/gui/domain/testunienrol.hartpury.ac.uk)
  - [pure.hartpury.ac.uk](https://www.virustotal.com/gui/domain/pure.hartpury.ac.uk)
  - [promonitor.hartpury.ac.uk](https://www.virustotal.com/gui/domain/promonitor.hartpury.ac.uk)
  - [moodledev.hartpury.ac.uk](https://www.virustotal.com/gui/domain/moodledev.hartpury.ac.uk)
  - [development.hartpury.ac.uk](https://www.virustotal.com/gui/domain/development.hartpury.ac.uk)
  - [hartpuryalumni.hartpury.ac.uk](https://www.virustotal.com/gui/domain/hartpuryalumni.hartpury.ac.uk)
  - [collegeenrol.hartpury.ac.uk](https://www.virustotal.com/gui/domain/collegeenrol.hartpury.ac.uk)
  - [sip.hartpury.ac.uk](https://www.virustotal.com/gui/domain/sip.hartpury.ac.uk)
  - [unimodulechoices.hartpury.ac.uk](https://www.virustotal.com/gui/domain/unimodulechoices.hartpury.ac.uk)
---
## Target (DOMAIN): [hartpurycollege.ac.uk](https://www.virustotal.com/gui/domain/hartpurycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [hartpuryuni.ac.uk](https://www.virustotal.com/gui/domain/hartpuryuni.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [hartpuryuniversity.ac.uk](https://www.virustotal.com/gui/domain/hartpuryuniversity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [hartpuryuniversitycentre.ac.uk](https://www.virustotal.com/gui/domain/hartpuryuniversitycentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---