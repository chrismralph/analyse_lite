# GTI Analysis Report
Generated on: 2026-07-31 12:59:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Domain Portfolio Assessment

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on a cluster of educational and academic network assets in the United Kingdom (`.ac.uk` TLD), including [ccta.ac.uk](https://www.virustotal.com/gui/domain/ccta.ac.uk), [ceredigion.ac.uk](https://www.virustotal.com/gui/domain/ceredigion.ac.uk), [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk), [csg.ac.uk](https://www.virustotal.com/gui/domain/csg.ac.uk), [csgcc.ac.uk](https://www.virustotal.com/gui/domain/csgcc.ac.uk), [eandc-sirgar.ac.uk](https://www.virustotal.com/gui/domain/eandc-sirgar.ac.uk), [skillscompetitionwales.ac.uk](https://www.virustotal.com/gui/domain/skillscompetitionwales.ac.uk), [virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/virtualcollege.ac.uk), and the Punycode domain [xn--colegsirgr-c5a.ac.uk](https://www.virustotal.com/gui/domain/xn--colegsirgr-c5a.ac.uk).

### Core Findings & Risk Posture
1. **Domain Reputation Status:** All target root domains evaluated maintain an **UNDETECTED / CLEAN** verdict across security vendors (0/91 flags). None of the host names themselves are currently flagged as malicious infrastructure by global Threat Intelligence providers.
2. **Endpoint Compromise & Communicating Malware:** Despite clean domain reputations, active communication telemetry links two specific domains—[ceredigion.ac.uk](https://www.virustotal.com/gui/domain/ceredigion.ac.uk) and [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk)—to high-severity malicious executables running from user temporary directories (`%LOCALAPPDATA%\Temp`).
3. **Infrastructure Overlap:** A shared cloud IP resource ([35.179.205.126](https://www.virustotal.com/gui/ip-address/35.179.205.126)) was resolved by [ceredigion.ac.uk](https://www.virustotal.com/gui/domain/ceredigion.ac.uk), [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk), and [csgcc.ac.uk](https://www.virustotal.com/gui/domain/csgcc.ac.uk) in late 2024, representing consolidated hosting or shared gateway infrastructure.
4. **Primary Threat Vectors:** The malicious files interacting with these domains exhibit characteristics of initial access payloads, stealers, or droppers executing within user profiles. Threat actors are likely utilizing academic web portals, API gateways, or application endpoints to bypass network egress filtering or stage second-stage payloads.

---

## II. Threat Actors and Campaigns

### Direct Threat Actor Attribution
The current aggregated dataset from VirusTotal/GTI does not attribute these explicit file hashes to a specific named Advanced Persistent Threat (APT) group (e.g., APT28, FIN7, or Lazarus). However, the operational patterns and telemetry provide significant analytical insight into campaign mechanics.

### Campaign Dynamics & Operational Mechanics
1. **Automated Payload Generation:**
   The identification of randomly named executables running from temporary directories—specifically [C:\Users\user\AppData\Local\Temp\afbtrug.exe (811303516efc...)](https://www.virustotal.com/gui/file/811303516efcf35329a82d30f6d7c9b1bcf00158e5b79b27ba15325cfdf82aef) and [C:\Users\user\AppData\Local\Temp\pjhbcrzo.exe (832707b19bfb...)](https://www.virustotal.com/gui/file/832707b19bfb34299ac3d22755e0f634e62acade4e0b0cba32c1e601c5f9eec2)—is consistent with widespread commodity malware delivery campaigns. These payloads are typical of Information Stealers (e.g., RedLine, Raccoon, Vidar) or Loader/Dropper malware distributed via phishing or malicious browser extensions.
2. **Abuse of Legitimate Academic Infrastructure:**
   The communication observed between these executables and legitimate educational infrastructure ([ceredigion.ac.uk](https://www.virustotal.com/gui/domain/ceredigion.ac.uk) and [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk)) highlights two potential threat actor tactics:
   * **Tunneling / Living-off-the-Land (LotL):** Malware using trusted `.ac.uk` domains or subdomains as proxy channels, file hosting locations, or exfiltration routes to circumvent perimeter firewall controls.
   * **Infected Academic Endpoints:** Internal devices belonging to staff or students participating in network activities while infected, attempting to query local administrative subdomains such as [portal.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/portal.ceredigion.ac.uk) or [gateway.colegsirgar.ac.uk](https://www.virustotal.com/gui/url/90dc5863fdc0608474288b11825e728ae8d70124ed504bbfa5ac27991f001aca).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Containment & Threat Hunting:**
   * Sweep all managed endpoints for execution artifacts within `C:\Users\*\AppData\Local\Temp\*.exe` matching 7-to-8 character randomized filenames.
   * Immediately isolate hosts exhibiting network requests originating from `%TEMP%` binaries contacting educational infrastructure.
2. **Application Control & Ringfencing:**
   * Implement strict Software Restriction Policies (SRP) or AppLocker / Windows Defender Application Control (WDAC) rules blocking the execution of binaries directly from `%LOCALAPPDATA%\Temp\` and user-writable directories.
3. **Gateway & Egress Inspection:**
   * Deploy Deep Packet Inspection (DPI) on outgoing HTTP/HTTPS traffic to [ceredigion.ac.uk](https://www.virustotal.com/gui/domain/ceredigion.ac.uk) and [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk) to identify anomalous User-Agents and unauthorized file uploads/downloads.
4. **Credential Reset:**
   * Mandate password resets and MFA re-authentication for user accounts associated with host paths executing [C:\Users\user\AppData\Local\Temp\afbtrug.exe (811303516efc...)](https://www.virustotal.com/gui/file/811303516efcf35329a82d30f6d7c9b1bcf00158e5b79b27ba15325cfdf82aef) or [C:\Users\user\AppData\Local\Temp\pjhbcrzo.exe (832707b19bfb...)](https://www.virustotal.com/gui/file/832707b19bfb34299ac3d22755e0f634e62acade4e0b0cba32c1e601c5f9eec2).

### Draft YARA Rule
The following YARA rule can be deployed across endpoint detection systems (EDR) and threat-hunting platforms to flag suspicious executables executing from user temporary paths:

```yara
rule Detect_Academic_Communicating_Temp_Malware {
    meta:
        description = "Detects malicious executables communicating with academic infrastructure running from Temp folders"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI-ANALYSIS-2026-0731"
        hash_1 = "811303516efcf35329a82d30f6d7c9b1bcf00158e5b79b27ba15325cfdf82aef"
        hash_2 = "832707b19bfb34299ac3d22755e0f634e62acade4e0b0cba32c1e601c5f9eec2"
    strings:
        $mz = { 4D 5A }
        $path_temp = "AppData\\Local\\Temp" ascii wide nocase
        $file_1 = "afbtrug.exe" ascii wide nocase
        $file_2 = "pjhbcrzo.exe" ascii wide nocase
    condition:
        $mz at 0 and $path_temp and ($file_1 or $file_2)
}
```

### Network Blocklist Candidates
While standard domain blocking on legitimate educational websites may cause operational disruption, historical non-academic IP resolutions and anomalous shared cloud IPs linked to these incidents should be subjected to strict logging and threat monitoring:

* **High-Risk IP Candidates for Network Monitoring/Blocking:**
  * [35.179.205.126](https://www.virustotal.com/gui/ip-address/35.179.205.126) *(Shared Cloud Node for multiple targets)*
  * [94.237.57.243](https://www.virustotal.com/gui/ip-address/94.237.57.243)
  * [192.162.216.4](https://www.virustotal.com/gui/ip-address/192.162.216.4)
  * [192.162.217.4](https://www.virustotal.com/gui/ip-address/192.162.217.4)
  * [51.179.205.99](https://www.virustotal.com/gui/ip-address/51.179.205.99)
  * [91.197.230.217](https://www.virustotal.com/gui/ip-address/91.197.230.217)
  * [46.37.190.7](https://www.virustotal.com/gui/ip-address/46.37.190.7)
  * [212.48.70.34](https://www.virustotal.com/gui/ip-address/212.48.70.34)
  * [194.83.80.4](https://www.virustotal.com/gui/ip-address/194.83.80.4)

---

## IV. Key Threats Identified

The core threat vectors identified in this analysis consist of high-severity malicious executables observed actively communicating with target academic domains.

### CRITICAL / HIGH SEVERITY THREATS

#### 1. Payload Hash: [C:\Users\user\AppData\Local\Temp\afbtrug.exe (811303516efc...)](https://www.virustotal.com/gui/file/811303516efcf35329a82d30f6d7c9b1bcf00158e5b79b27ba15325cfdf82aef)
* **Detection Severity:** **HIGH**
* **Vendor Security Verdict:** **48/72 Malicious**
* **File Path:** `C:\Users\user\AppData\Local\Temp\afbtrug.exe`
* **Target Domain Associated:** [ceredigion.ac.uk](https://www.virustotal.com/gui/domain/ceredigion.ac.uk)
* **Analysis:**
  This executable exhibits a very high vendor engine detection rate (48 out of 72 engines flagging as malicious). Executing out of the local user `%TEMP%` directory, the binary uses an obfuscated alphanumeric string name (`afbtrug.exe`) designed to bypass standard string searches. Its direct network communication association with [ceredigion.ac.uk](https://www.virustotal.com/gui/domain/ceredigion.ac.uk) suggests it attempts to contact web services, online portals like [apply.ceredigion.ac.uk](https://www.virustotal.com/gui/url/8de9b5bc9e5cc63755fbeb62e3474d0c4b6eeebac9853a916406932e9d6eec89), or authorization services hosted under the domain for C2 beacons, data staging, or secondary payload retrieval.

#### 2. Payload Hash: [C:\Users\user\AppData\Local\Temp\pjhbcrzo.exe (832707b19bfb...)](https://www.virustotal.com/gui/file/832707b19bfb34299ac3d22755e0f634e62acade4e0b0cba32c1e601c5f9eec2)
* **Detection Severity:** **HIGH**
* **Vendor Security Verdict:** **45/72 Malicious**
* **File Path:** `C:\Users\user\AppData\Local\Temp\pjhbcrzo.exe`
* **Target Domain Associated:** [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk)
* **Analysis:**
  Similar in execution pattern and structure to `afbtrug.exe`, this binary (45/72 vendor detection) executes within user temporary directories (`pjhbcrzo.exe`). The payload establishes outbound connections to [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk). Given the broad array of administrative subdomains available under Coleg Sir Gâr (e.g., [login.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/login.colegsirgar.ac.uk), [gateway.colegsirgar.ac.uk](https://www.virustotal.com/gui/url/90dc5863fdc0608474288b11825e728ae8d70124ed504bbfa5ac27991f001aca)), this process represents an elevated risk of credential theft, session hijacking, or automated administrative portal abuse.

---

## V. Undetected/Benign Observations

All assessed domain names return clean security vendor verdicts (0/91 malicious). They represent legitimate UK academic and vocational training institutions. However, their technical configuration and subdomain structures reveal critical operational exposure points.

### Detailed Target Analysis

#### 1. [ccta.ac.uk](https://www.virustotal.com/gui/domain/ccta.ac.uk)
* **Verdict:** 0/91 Security Vendors (Undetected)
* **Infrastructure Links:** Resolves to JANET network space ([194.82.224.206](https://www.virustotal.com/gui/ip-address/194.82.224.206) and [194.82.224.72](https://www.virustotal.com/gui/ip-address/194.82.224.72)).
* **Associated Web Resource:** [http://ccta.ac.uk/](https://www.virustotal.com/gui/url/9a9ff69e939f80f8d1189847da5f84b32d2254f298466f9c5cafbfb7d83c90a9) (0/71 malicious).
* **Subdomain Structure:** [www.ccta.ac.uk](https://www.virustotal.com/gui/domain/www.ccta.ac.uk).

#### 2. [ceredigion.ac.uk](https://www.virustotal.com/gui/domain/ceredigion.ac.uk)
* **Verdict:** 0/91 Security Vendors (Undetected)
* **Infrastructure Links:** Resolves to AWS cloud infrastructure [35.179.205.126](https://www.virustotal.com/gui/ip-address/35.179.205.126) alongside legacy academic IPs ([194.82.224.82](https://www.virustotal.com/gui/ip-address/194.82.224.82), [194.82.224.83](https://www.virustotal.com/gui/ip-address/194.82.224.83), [194.82.224.70](https://www.virustotal.com/gui/ip-address/194.82.224.70)).
* **Subdomain Exposure:**
  Identified subdomains indicate central management and authentication systems:
  * Authentication/SSO: [idp.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/idp.ceredigion.ac.uk), [password.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/password.ceredigion.ac.uk), [autodiscover.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ceredigion.ac.uk)
  * Student Services: [portal.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/portal.ceredigion.ac.uk), [apply.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/apply.ceredigion.ac.uk), [student.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/student.ceredigion.ac.uk), [online.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/online.ceredigion.ac.uk)
  * Infrastructure Services: [cereradiusc1.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/cereradiusc1.ceredigion.ac.uk), [sip.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/sip.ceredigion.ac.uk), [cerebmsl1.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/cerebmsl1.ceredigion.ac.uk), [masterhttps.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/masterhttps.ceredigion.ac.uk), [gwneudcais.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/gwneudcais.ceredigion.ac.uk), and [www.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/www.ceredigion.ac.uk).
  * Associated Clean URLs: [https://ceredigion.ac.uk/](https://www.virustotal.com/gui/url/481a8ef40cee00d549353695cb101cc53edbd108c659bbf6f4e119ef2bb6a435), [http://ceredigion.ac.uk/](https://www.virustotal.com/gui/url/91bbb07d27859874cfd76301432229d59fde4508e156ffda64462bf223927381), and [https://apply.ceredigion.ac.uk/](https://www.virustotal.com/gui/url/8de9b5bc9e5cc63755fbeb62e3474d0c4b6eeebac9853a916406932e9d6eec89).

#### 3. [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk)
* **Verdict:** 0/91 Security Vendors (Undetected)
* **Infrastructure Links:** Shared cloud IP [35.179.205.126](https://www.virustotal.com/gui/ip-address/35.179.205.126) along with [194.82.224.210](https://www.virustotal.com/gui/ip-address/194.82.224.210), [194.82.224.206](https://www.virustotal.com/gui/ip-address/194.82.224.206), [194.82.224.205](https://www.virustotal.com/gui/ip-address/194.82.224.205), and [194.82.224.209](https://www.virustotal.com/gui/ip-address/194.82.224.209).
* **Subdomain Exposure:**
  Significant administrative exposure points present high-value targets for threat actors seeking lateral movement:
  * Security & Management: [eset-mdc.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/eset-mdc.colegsirgar.ac.uk) (ESET Mobile Device Connector), [loghost.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/loghost.colegsirgar.ac.uk), [zcm-p2.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/zcm-p2.colegsirgar.ac.uk), [zcm-p3.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/zcm-p3.colegsirgar.ac.uk) (Zenworks Configuration Management).
  * Portals & Auth: [login.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/login.colegsirgar.ac.uk), [advauth.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/advauth.colegsirgar.ac.uk), [namag.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/namag.colegsirgar.ac.uk), [gwneudcais.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/gwneudcais.colegsirgar.ac.uk), [reserve.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/reserve.colegsirgar.ac.uk).
  * Communications & Support: [vcemailserver.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/vcemailserver.colegsirgar.ac.uk), [olsjoomla.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/olsjoomla.colegsirgar.ac.uk), [cs-knowledgebase.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/cs-knowledgebase.colegsirgar.ac.uk), [gr-apple.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/gr-apple.colegsirgar.ac.uk), [gmail.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/gmail.colegsirgar.ac.uk), and [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk).
  * Associated Clean URLs: [http://student-admin.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/f39dd6ed2b7311a4ab0340af5d67b8f5a09c7997283ac39a4d48d4ddd640e7b4), [http://colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/97bc733c75b366dc85f17a3febb2e50b2b4fc3b595f18a768a4f95d0ab4b98b2), [https://gateway.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/90dc5863fdc0608474288b11825e728ae8d70124ed504bbfa5ac27991f001aca), [https://colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/ace91cee14dd55804f3a67d3b11d3a94695d41ecb9f899fe59fabba83bcc139b), [https://mi-core.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/370d00c03e537afbb28ffa7846522b4130783761d3feb7d917f8857884dc7124), [https://mdm.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/1667f972935d9e975d017b46d07066f1cab9d199175c056a9c581d9c75f002b0), [https://servicedesk.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/7d1143b674b7263fce5f01ab7a22ecf74ec7bca7b989b6d69f9cd14f104ec9f8), and [https://apply.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/415afd3a95992412a11d79191c4878a51083c307c19db9ae63afdaf31a9755bd).

#### 4. [csg.ac.uk](https://www.virustotal.com/gui/domain/csg.ac.uk) & [csgcc.ac.uk](https://www.virustotal.com/gui/domain/csgcc.ac.uk)
* **Verdict:** 0/91 Security Vendors (Undetected)
* **Infrastructure Links:** [csgcc.ac.uk](https://www.virustotal.com/gui/domain/csgcc.ac.uk) shares the AWS node [35.179.205.126](https://www.virustotal.com/gui/ip-address/35.179.205.126).
* **Subdomains & URLs:** Includes [nhsai.csgcc.ac.uk](https://www.virustotal.com/gui/domain/nhsai.csgcc.ac.uk), [ai.csgcc.ac.uk](https://www.virustotal.com/gui/domain/ai.csgcc.ac.uk), [csgcc.ac.uk](https://www.virustotal.com/gui/domain/csgcc.ac.uk), [www.csgcc.ac.uk](https://www.virustotal.com/gui/domain/www.csgcc.ac.uk), [https://www.csgcc.ac.uk/](https://www.virustotal.com/gui/url/18b464745ed851590f24746142d5169d195dded41487cbd9bd79c754e82951f9), and [http://csgcc.ac.uk/](https://www.virustotal.com/gui/url/b6f1df322974ae32f42ab40f2d9c7d0bb32035fd6cf57cdca1fd407c070f09df).

#### 5. [eandc-sirgar.ac.uk](https://www.virustotal.com/gui/domain/eandc-sirgar.ac.uk) & [skillscompetitionwales.ac.uk](https://www.virustotal.com/gui/domain/skillscompetitionwales.ac.uk)
* **Verdict:** 0/91 Security Vendors (Undetected)
* **Infrastructure Links:** [skillscompetitionwales.ac.uk](https://www.virustotal.com/gui/domain/skillscompetitionwales.ac.uk) resolves to JANET network node [194.82.224.197](https://www.virustotal.com/gui/ip-address/194.82.224.197).
* **Associated Web Resource:** [http://skillscompetitionwales.ac.uk/](https://www.virustotal.com/gui/url/5e8013cd3abcd72bb3975377a57f80e6852d70ffec39556d65ac6c40c9a56588) and subdomain [www.skillscompetitionwales.ac.uk](https://www.virustotal.com/gui/domain/www.skillscompetitionwales.ac.uk).

#### 6. [virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/virtualcollege.ac.uk)
* **Verdict:** 0/91 Security Vendors (Undetected)
* **Infrastructure Links:** Resolves to JANET nodes [194.82.224.215](https://www.virustotal.com/gui/ip-address/194.82.224.215), [194.82.224.214](https://www.virustotal.com/gui/ip-address/194.82.224.214), and [194.82.224.88](https://www.virustotal.com/gui/ip-address/194.82.224.88).
* **Subdomains Identified:** Hosts e-learning systems including Moodle platforms:
  * Learning Systems: [moodle22.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle22.virtualcollege.ac.uk), [learning.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/learning.virtualcollege.ac.uk), [rlp.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/rlp.virtualcollege.ac.uk), [m4t.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/m4t.virtualcollege.ac.uk).
  * Infrastructure Services: [mail.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.virtualcollege.ac.uk), [admin.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/admin.virtualcollege.ac.uk), [vcserver.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/vcserver.virtualcollege.ac.uk), [roothttpsvc.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/roothttpsvc.virtualcollege.ac.uk), [ssiw.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/ssiw.virtualcollege.ac.uk), [demo.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/demo.virtualcollege.ac.uk), and [www.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/www.virtualcollege.ac.uk).
  * Associated URL: [http://virtualcollege.ac.uk/](https://www.virustotal.com/gui/url/bdb73b91f2b31892c811995ec2a3e4e15734e64e14c43e24b812d0009f20e14b).

#### 7. [xn--colegsirgr-c5a.ac.uk](https://www.virustotal.com/gui/domain/xn--colegsirgr-c5a.ac.uk)
* **Verdict:** 0/91 Security Vendors (Undetected)
* **Analysis:** This Internationalized Domain Name (IDN) Punycode string translates to Welsh special character representation `colegsirgâr.ac.uk`. It serves as a defensive domain registration to prevent typosquatting/homograph attacks targeting Coleg Sir Gâr.

---

## Target (DOMAIN): [ccta.ac.uk](https://www.virustotal.com/gui/domain/ccta.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ccta.ac.uk/](https://www.virustotal.com/gui/url/9a9ff69e939f80f8d1189847da5f84b32d2254f298466f9c5cafbfb7d83c90a9) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.82.224.206](https://www.virustotal.com/gui/ip-address/194.82.224.206) *(Date: 2019-09-29)*
  - [194.82.224.72](https://www.virustotal.com/gui/ip-address/194.82.224.72) *(Date: 2015-06-30)*
- **Subdomains**:
  - [www.ccta.ac.uk](https://www.virustotal.com/gui/domain/www.ccta.ac.uk)
---
## Target (DOMAIN): [ceredigion.ac.uk](https://www.virustotal.com/gui/domain/ceredigion.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ceredigion.ac.uk/](https://www.virustotal.com/gui/url/481a8ef40cee00d549353695cb101cc53edbd108c659bbf6f4e119ef2bb6a435) *(Verdict: 0/93 malicious)*
  - [http://ceredigion.ac.uk/](https://www.virustotal.com/gui/url/91bbb07d27859874cfd76301432229d59fde4508e156ffda64462bf223927381) *(Verdict: 0/93 malicious)*
  - [https://apply.ceredigion.ac.uk/](https://www.virustotal.com/gui/url/8de9b5bc9e5cc63755fbeb62e3474d0c4b6eeebac9853a916406932e9d6eec89) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\afbtrug.exe (811303516efc...)](https://www.virustotal.com/gui/file/811303516efcf35329a82d30f6d7c9b1bcf00158e5b79b27ba15325cfdf82aef) *(Verdict: 48/72 malicious)*
- **IP / Domain Resolutions**:
  - [35.179.205.126](https://www.virustotal.com/gui/ip-address/35.179.205.126) *(Date: 2024-11-13)*
  - [194.82.224.82](https://www.virustotal.com/gui/ip-address/194.82.224.82) *(Date: 2024-01-04)*
  - [194.82.224.83](https://www.virustotal.com/gui/ip-address/194.82.224.83) *(Date: 2024-01-04)*
  - [194.82.224.70](https://www.virustotal.com/gui/ip-address/194.82.224.70) *(Date: 2019-12-02)*
  - [91.197.230.217](https://www.virustotal.com/gui/ip-address/91.197.230.217) *(Date: 2018-12-28)*
  - [46.37.190.7](https://www.virustotal.com/gui/ip-address/46.37.190.7) *(Date: 2018-08-15)*
  - [212.48.70.34](https://www.virustotal.com/gui/ip-address/212.48.70.34) *(Date: 2015-08-07)*
  - [194.83.80.4](https://www.virustotal.com/gui/ip-address/194.83.80.4) *(Date: 2013-09-11)*
- **Subdomains**:
  - [ceredigion.ac.uk](https://www.virustotal.com/gui/domain/ceredigion.ac.uk)
  - [password.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/password.ceredigion.ac.uk)
  - [gwneudcais.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/gwneudcais.ceredigion.ac.uk)
  - [cereradiusc1.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/cereradiusc1.ceredigion.ac.uk)
  - [sip.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/sip.ceredigion.ac.uk)
  - [cerebmsl1.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/cerebmsl1.ceredigion.ac.uk)
  - [portal.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/portal.ceredigion.ac.uk)
  - [apply.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/apply.ceredigion.ac.uk)
  - [masterhttps.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/masterhttps.ceredigion.ac.uk)
  - [autodiscover.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ceredigion.ac.uk)
  - [online.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/online.ceredigion.ac.uk)
  - [student.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/student.ceredigion.ac.uk)
  - [idp.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/idp.ceredigion.ac.uk)
  - [www.ceredigion.ac.uk](https://www.virustotal.com/gui/domain/www.ceredigion.ac.uk)
---
## Target (DOMAIN): [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://student-admin.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/f39dd6ed2b7311a4ab0340af5d67b8f5a09c7997283ac39a4d48d4ddd640e7b4) *(Verdict: 0/92 malicious)*
  - [http://colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/97bc733c75b366dc85f17a3febb2e50b2b4fc3b595f18a768a4f95d0ab4b98b2) *(Verdict: 0/92 malicious)*
  - [https://gateway.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/90dc5863fdc0608474288b11825e728ae8d70124ed504bbfa5ac27991f001aca) *(Verdict: 0/95 malicious)*
  - [https://colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/ace91cee14dd55804f3a67d3b11d3a94695d41ecb9f899fe59fabba83bcc139b) *(Verdict: 0/92 malicious)*
  - [https://mi-core.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/370d00c03e537afbb28ffa7846522b4130783761d3feb7d917f8857884dc7124) *(Verdict: 0/98 malicious)*
  - [https://mdm.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/1667f972935d9e975d017b46d07066f1cab9d199175c056a9c581d9c75f002b0) *(Verdict: 0/97 malicious)*
  - [https://servicedesk.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/7d1143b674b7263fce5f01ab7a22ecf74ec7bca7b989b6d69f9cd14f104ec9f8) *(Verdict: 0/97 malicious)*
  - [https://apply.colegsirgar.ac.uk/](https://www.virustotal.com/gui/url/415afd3a95992412a11d79191c4878a51083c307c19db9ae63afdaf31a9755bd) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\pjhbcrzo.exe (832707b19bfb...)](https://www.virustotal.com/gui/file/832707b19bfb34299ac3d22755e0f634e62acade4e0b0cba32c1e601c5f9eec2) *(Verdict: 45/72 malicious)*
- **IP / Domain Resolutions**:
  - [35.179.205.126](https://www.virustotal.com/gui/ip-address/35.179.205.126) *(Date: 2024-11-13)*
  - [194.82.224.210](https://www.virustotal.com/gui/ip-address/194.82.224.210) *(Date: 2023-12-31)*
  - [194.82.224.206](https://www.virustotal.com/gui/ip-address/194.82.224.206) *(Date: 2023-12-31)*
  - [194.82.224.205](https://www.virustotal.com/gui/ip-address/194.82.224.205) *(Date: 2023-12-21)*
  - [194.82.224.209](https://www.virustotal.com/gui/ip-address/194.82.224.209) *(Date: 2023-12-21)*
  - [94.237.57.243](https://www.virustotal.com/gui/ip-address/94.237.57.243) *(Date: 2022-01-23)*
  - [192.162.216.4](https://www.virustotal.com/gui/ip-address/192.162.216.4) *(Date: 2022-01-23)*
  - [192.162.217.4](https://www.virustotal.com/gui/ip-address/192.162.217.4) *(Date: 2022-01-23)*
  - [51.179.205.99](https://www.virustotal.com/gui/ip-address/51.179.205.99) *(Date: 2022-01-23)*
- **Subdomains**:
  - [zcm-p3.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/zcm-p3.colegsirgar.ac.uk)
  - [zcm-p2.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/zcm-p2.colegsirgar.ac.uk)
  - [advauth.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/advauth.colegsirgar.ac.uk)
  - [colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/colegsirgar.ac.uk)
  - [namag.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/namag.colegsirgar.ac.uk)
  - [login.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/login.colegsirgar.ac.uk)
  - [gwneudcais.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/gwneudcais.colegsirgar.ac.uk)
  - [reserve.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/reserve.colegsirgar.ac.uk)
  - [vcemailserver.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/vcemailserver.colegsirgar.ac.uk)
  - [olsjoomla.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/olsjoomla.colegsirgar.ac.uk)
  - [cs-knowledgebase.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/cs-knowledgebase.colegsirgar.ac.uk)
  - [gr-apple.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/gr-apple.colegsirgar.ac.uk)
  - [eset-mdc.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/eset-mdc.colegsirgar.ac.uk)
  - [loghost.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/loghost.colegsirgar.ac.uk)
  - [gmail.colegsirgar.ac.uk](https://www.virustotal.com/gui/domain/gmail.colegsirgar.ac.uk)
---
## Target (DOMAIN): [csg.ac.uk](https://www.virustotal.com/gui/domain/csg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [csgcc.ac.uk](https://www.virustotal.com/gui/domain/csgcc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.csgcc.ac.uk/](https://www.virustotal.com/gui/url/18b464745ed851590f24746142d5169d195dded41487cbd9bd79c754e82951f9) *(Verdict: 0/91 malicious)*
  - [http://csgcc.ac.uk/](https://www.virustotal.com/gui/url/b6f1df322974ae32f42ab40f2d9c7d0bb32035fd6cf57cdca1fd407c070f09df) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [35.179.205.126](https://www.virustotal.com/gui/ip-address/35.179.205.126) *(Date: 2024-11-11)*
- **Subdomains**:
  - [nhsai.csgcc.ac.uk](https://www.virustotal.com/gui/domain/nhsai.csgcc.ac.uk)
  - [csgcc.ac.uk](https://www.virustotal.com/gui/domain/csgcc.ac.uk)
  - [ai.csgcc.ac.uk](https://www.virustotal.com/gui/domain/ai.csgcc.ac.uk)
  - [www.csgcc.ac.uk](https://www.virustotal.com/gui/domain/www.csgcc.ac.uk)
---
## Target (DOMAIN): [eandc-sirgar.ac.uk](https://www.virustotal.com/gui/domain/eandc-sirgar.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [skillscompetitionwales.ac.uk](https://www.virustotal.com/gui/domain/skillscompetitionwales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://skillscompetitionwales.ac.uk/](https://www.virustotal.com/gui/url/5e8013cd3abcd72bb3975377a57f80e6852d70ffec39556d65ac6c40c9a56588) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.82.224.197](https://www.virustotal.com/gui/ip-address/194.82.224.197) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.skillscompetitionwales.ac.uk](https://www.virustotal.com/gui/domain/www.skillscompetitionwales.ac.uk)
---
## Target (DOMAIN): [virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/virtualcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://virtualcollege.ac.uk/](https://www.virustotal.com/gui/url/bdb73b91f2b31892c811995ec2a3e4e15734e64e14c43e24b812d0009f20e14b) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.82.224.215](https://www.virustotal.com/gui/ip-address/194.82.224.215) *(Date: 2024-05-20)*
  - [194.82.224.214](https://www.virustotal.com/gui/ip-address/194.82.224.214) *(Date: 2024-05-20)*
  - [194.82.224.88](https://www.virustotal.com/gui/ip-address/194.82.224.88) *(Date: 2015-08-07)*
- **Subdomains**:
  - [roothttpsvc.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/roothttpsvc.virtualcollege.ac.uk)
  - [mail.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.virtualcollege.ac.uk)
  - [admin.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/admin.virtualcollege.ac.uk)
  - [vcserver.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/vcserver.virtualcollege.ac.uk)
  - [ssiw.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/ssiw.virtualcollege.ac.uk)
  - [demo.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/demo.virtualcollege.ac.uk)
  - [m4t.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/m4t.virtualcollege.ac.uk)
  - [moodle22.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle22.virtualcollege.ac.uk)
  - [rlp.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/rlp.virtualcollege.ac.uk)
  - [learning.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/learning.virtualcollege.ac.uk)
  - [www.virtualcollege.ac.uk](https://www.virustotal.com/gui/domain/www.virtualcollege.ac.uk)
---
## Target (DOMAIN): [xn--colegsirgr-c5a.ac.uk](https://www.virustotal.com/gui/domain/xn--colegsirgr-c5a.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---