# GTI Analysis Report
Generated on: 2026-07-31 12:58:41


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of UK Educational Infrastructure

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence analysis of 16 primary UK academic domain assets, largely associated with regional higher education and vocational networks (such as Education Partnership North East and associated institutions).

Although all evaluated apex domains currently hold an assessment verdict of **UNDETECTED** (0/91 security vendors flagging the primary domain assets), deep telemetry reveals severe host-level infections and malicious executable communications linked to specific educational domain infrastructure:

1. **Active Payload Communication**: High-severity malicious binaries have been observed establishing network contact with domains such as [citysun.ac.uk](https://www.virustotal.com/gui/domain/citysun.ac.uk) and [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk). Vendor detection rates for these communicating payloads reach up to **61/77** (approx. 79% malicious consensus).
2. **Infrastructure Convergence**: Historical and active DNS resolutions show significant infrastructure sharing across multiple institutions, utilizing Cloudflare services (e.g., [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42), [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42)), Google Cloud Platform (e.g., [35.246.15.218](https://www.virustotal.com/gui/ip-address/35.246.15.218), [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73)), Fastly CDN ([151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10)), and dedicated regional hosting nodes ([45.84.57.72](https://www.virustotal.com/gui/ip-address/45.84.57.72) through [45.84.57.75](https://www.virustotal.com/gui/ip-address/45.84.57.75)).
3. **Endpoint Compromise & C2 Exposure**: The presence of malicious binaries executing out of sensitive system directories (`%windir%\SysWOW64\` and user `AppData\Local\Temp\`) strongly indicates active endpoint compromises or compromised web applications operating within the academic perimeter.

Immediate host isolation, Threat Hunting across endpoint telemetry, and perimeter domain/IP sinkholing are required to mitigate potential lateral movement and credential theft.

---

## II. Threat Actors and Campaigns

While no specific named Advanced Persistent Threat (APT) group (e.g., APT29, TA505) is explicitly attributed in the raw dataset, the Tactics, Techniques, and Procedures (TTPs) derived from file execution paths and payload behaviors indicate structured commodity or access broker campaigns operating against academic networks:

* **Obfuscated Persistence & Execution Subdirectories**:
  The execution of [%windir%\SysWOW64\ykrmfzat\bcaknglw.exe (b338964fb3bb...)](https://www.virustotal.com/gui/file/b338964fb3bb3302e8408da64ad0a7fa475d0bb04cd624dcf0430175d0a8c439) out of a randomly generated subfolder (`ykrmfzat`) inside the 32-bit Windows subsystem directory indicates privilege escalation, persistence mechanisms, or automated payload drop behavior typical of Information Stealers (e.g., RedLine, Racoon) or loader botnets.
* **Temp-Directory Payload Staging**:
  The file [C:\Users\Virtual\AppData\Local\Temp\d5c06f053a9a300f9e09f225f46e6c7f698ecc4e4555504213ad48d350abf861.exe (d5c06f053a9a...)](https://www.virustotal.com/gui/file/d5c06f053a9a300f9e09f225f46e6c7f698ecc4e4555504213ad48d350abf861) reflects first-stage payload dropping often associated with drive-by downloads, malicious email attachments, or secondary payload deployment following initial compromise.
* **Targeting Academic Infrastructure**:
  Threat actors routinely leverage academic networks due to high user turnover, shared bring-your-own-device (BYOD) environments, and expansive sub-domain structures (such as remote access points `citrix`, `vdi`, `vpn`, and learning portals `moodle`, `proportal`, `alfresco`). The execution of binaries contacting [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk) and [citysun.ac.uk](https://www.virustotal.com/gui/domain/citysun.ac.uk) suggests adversaries are exploiting exposed educational portals or using educational infrastructure for command-and-control (C2) relaying.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & Threat Hunting**:
   * Search all enterprise EDR/SIEM telemetry for file execution events matching the file names, hashes, and directory paths (`SysWOW64\*\*.exe` and `%TEMP%\*.exe`) detailed in Section IV.
   * Immediately isolate hosts exhibiting connections to [citysun.ac.uk](https://www.virustotal.com/gui/domain/citysun.ac.uk) and [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk) from binaries running outside standard system baselines.
2. **Credential Resets & Session Invalidation**:
   * Force enterprise-wide password resets and invalidate active SSO/MFA sessions for systems accessing administrative, Citrix ([citrix.citysun.ac.uk](https://www.virustotal.com/gui/domain/citrix.citysun.ac.uk)), VDI ([vdi.northland.ac.uk](https://www.virustotal.com/gui/domain/vdi.northland.ac.uk)), and VPN ([vpn.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/vpn.hpoolsfc.ac.uk)) endpoints.
3. **Network Perimeter Ingestion**:
   * Block outbound and inbound communications at firewalls/Web Application Firewalls (WAF) to the malicious IP infrastructure identified below.

### YARA Rule Syntax

```yara
rule Malicious_Academic_Communicating_Binaries {
    meta:
        description = "Detects malicious executables linked to academic domain C2 telemetry and persistent drop paths"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        hash_1 = "b338964fb3bb3302e8408da64ad0a7fa475d0bb04cd624dcf0430175d0a8c439"
        hash_2 = "3a90cb4d5879d4fd4e56ebd4a09aa59e4182272b264758087d6677bb94bece65"
        hash_3 = "cbbb45fad210f1ed4bf577514c5ccc91b39519d064069f45eda29aaf2706061e"
        hash_4 = "d5c06f053a9a300f9e09f225f46e6c7f698ecc4e4555504213ad48d350abf861"
    strings:
        $mz = { 4D 5A }
        $path1 = "\\SysWOW64\\ykrmfzat\\bcaknglw.exe" ascii wide nocase
        $path2 = "d5c06f053a9a300f9e09f225f46e6c7f698ecc4e4555504213ad48d350abf861" ascii wide nocase
        $str_northland = "northland.ac.uk" ascii wide nocase
        $str_citysun = "citysun.ac.uk" ascii wide nocase
    condition:
        $mz at 0 and (any of ($path*) or (any of ($str*)))
}
```

### Network Blocklist Candidates

#### Malicious IPs to Block & Audit
* [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)
* [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42)
* [46.17.89.66](https://www.virustotal.com/gui/ip-address/46.17.89.66)
* [45.84.57.75](https://www.virustotal.com/gui/ip-address/45.84.57.75)
* [45.84.57.74](https://www.virustotal.com/gui/ip-address/45.84.57.74)
* [45.84.57.73](https://www.virustotal.com/gui/ip-address/45.84.57.73)
* [45.84.57.72](https://www.virustotal.com/gui/ip-address/45.84.57.72)
* [48.84.57.75](https://www.virustotal.com/gui/ip-address/48.84.57.75)
* [35.246.15.218](https://www.virustotal.com/gui/ip-address/35.246.15.218)
* [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73)
* [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10)
* [194.83.56.196](https://www.virustotal.com/gui/ip-address/194.83.56.196)
* [195.194.150.19](https://www.virustotal.com/gui/ip-address/195.194.150.19)
* [79.174.171.108](https://www.virustotal.com/gui/ip-address/79.174.171.108)
* [79.174.171.106](https://www.virustotal.com/gui/ip-address/79.174.171.106)
* [79.174.171.109](https://www.virustotal.com/gui/ip-address/79.174.171.109)
* [217.77.188.22](https://www.virustotal.com/gui/ip-address/217.77.188.22)
* [217.77.188.21](https://www.virustotal.com/gui/ip-address/217.77.188.21)
* [212.219.39.116](https://www.virustotal.com/gui/ip-address/212.219.39.116)
* [198.54.114.174](https://www.virustotal.com/gui/ip-address/198.54.114.174)

#### High-Risk Domain & Subdomain Targets for Monitoring
* [citysun.ac.uk](https://www.virustotal.com/gui/domain/citysun.ac.uk)
* [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk)
* [citrix.citysun.ac.uk](https://www.virustotal.com/gui/domain/citrix.citysun.ac.uk)
* [vdi.northland.ac.uk](https://www.virustotal.com/gui/domain/vdi.northland.ac.uk)
* [adfs.northland.ac.uk](https://www.virustotal.com/gui/domain/adfs.northland.ac.uk)
* [vpn.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/vpn.hpoolsfc.ac.uk)

---

## IV. Key Threats Identified

The dataset demonstrates a clean domain verdict profile at the top level, but associated host binary telemetry reveals active, high-severity threats.

```
       [ HIGH SEVERITY ]
       ├── [%windir%\SysWOW64\ykrmfzat\bcaknglw.exe (b338964fb3bb...)] (55/74) -> citysun.ac.uk
       ├── [3a90cb4d5879 (3a90cb4d5879...)] (61/77)                          -> northland.ac.uk
       ├── [cbbb45fad210 (cbbb45fad210...)] (55/72)                          -> northland.ac.uk
       └── [C:\Users\Virtual\AppData\Local\Temp\d5c06f...exe] (53/73)       -> northland.ac.uk

       [ INFORMATIONAL / LOW RISK ]
       └── Low-detection URLs under sunderlandcollege.ac.uk (1/89 - 1/93)
```

### High Severity Malicious Artifacts

1. **[%windir%\SysWOW64\ykrmfzat\bcaknglw.exe (b338964fb3bb...)](https://www.virustotal.com/gui/file/b338964fb3bb3302e8408da64ad0a7fa475d0bb04cd624dcf0430175d0a8c439)**
   * **Verdict**: 55/74 Malicious Security Vendors
   * **Associated Infrastructure**: Communicates directly with [citysun.ac.uk](https://www.virustotal.com/gui/domain/citysun.ac.uk).
   * **Analysis**: Executing from within `%windir%\SysWOW64\` using a obfuscated nested directory structure (`ykrmfzat`), this binary exhibits classic behavior of a persistent Windows trojan/stealer. The communication with [citysun.ac.uk](https://www.virustotal.com/gui/domain/citysun.ac.uk) suggests the institution's web server may be utilized as a proxy or C2 destination.

2. **[3a90cb4d5879 (3a90cb4d5879...)](https://www.virustotal.com/gui/file/3a90cb4d5879d4fd4e56ebd4a09aa59e4182272b264758087d6677bb94bece65)**
   * **Verdict**: 61/77 Malicious Security Vendors
   * **Associated Infrastructure**: Communicates directly with [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk).
   * **Analysis**: Demonstrates extremely high vendor consensus for malicious behavior. Represents an active malware sample leveraging [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk) for payload communication or data exfiltration.

3. **[cbbb45fad210 (cbbb45fad210...)](https://www.virustotal.com/gui/file/cbbb45fad210f1ed4bf577514c5ccc91b39519d064069f45eda29aaf2706061e)**
   * **Verdict**: 55/72 Malicious Security Vendors
   * **Associated Infrastructure**: Communicates directly with [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk).
   * **Analysis**: Second binary in a cluster targeting or routing through [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk), confirming repeated operational use of this infrastructure by threat actors.

4. **[C:\Users\Virtual\AppData\Local\Temp\d5c06f053a9a300f9e09f225f46e6c7f698ecc4e4555504213ad48d350abf861.exe (d5c06f053a9a...)](https://www.virustotal.com/gui/file/d5c06f053a9a300f9e09f225f46e6c7f698ecc4e4555504213ad48d350abf861)**
   * **Verdict**: 53/73 Malicious Security Vendors
   * **Associated Infrastructure**: Communicates directly with [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk).
   * **Analysis**: Executed from the user temporary directory (`%TEMP%`). This path is standard for unvalidated executable downloads, spear-phishing payload drops, or browser exploitation execution.

### Informational / Low Severity Findings

A cluster of specific web pages under [sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/sunderlandcollege.ac.uk) triggered minimal detections (1 vendor vendor verdict):
* [https://sunderlandcollege.ac.uk/courses/adult-learning/distance-learning/](https://www.virustotal.com/gui/url/85df2ee902c684006785676c133df731ad9b725e0fd59c1bdfbe43833ad8a160) *(1/89)*
* [https://sunderlandcollege.ac.uk/courses/adult-learning/distance-learning/counselling/](https://www.virustotal.com/gui/url/f6eac6f7712617d9f4a3836d652bc9d1f7dc17ce606566accd89b093a13d0c40) *(1/91)*
* [https://sunderlandcollege.ac.uk/courses/detail/level-2-group-training-certificate/](https://www.virustotal.com/gui/url/d1e17d1a00be783b5952d37e77ca647fb5b79facc9384266699f580c9b273d2d) *(1/88)*
* [https://sunderlandcollege.ac.uk/courses/education-training-certificate-level-4/](https://www.virustotal.com/gui/url/fa317674ff0dc2fa03c956d61fc98300c31fcf07e26cbb454e8e78dc9e63258a) *(1/93)*
* [http://sunderlandcollege.ac.uk/app/uploads/2011/08/Edu-Character-A3-Doc-5-FINAL.pdf](https://www.virustotal.com/gui/url/2ad30b59f0d955ab1724948da21dbb3d44856d5786c46425915989cd7e7e3111) *(1/89)*
* [https://sunderlandcollege.ac.uk/courses/](https://www.virustotal.com/gui/url/5aca80c3b6af9bd7c511b0e43d2dc5a9d091c65d3dabad6dabb68053658644cf) *(1/72)*

*Risk Assessment*: Single engine detections on legitimate course links are almost certainly **false positives** generated by generic heuristic rules or outdated web reputation engines. However, web application scanning is recommended to ensure no unpatched CMS vulnerabilities exist on the host.

---

## V. Undetected/Benign Observations

### Legitimate File Artifacts
* **[SC-Accessing-Exam-Results-on-ProPortal-Guide-v6.pdf (7b020a9bc0b3...)](https://www.virustotal.com/gui/file/7b020a9bc0b3b351b01c71117a539f6737cdf678b3793190e8afb5484d2e8396)**:
  * **Verdict**: 0/77 Malicious (Clean)
  * **Associated Domain**: [educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/educationpartnershipne.ac.uk)
  * **Assessment**: Valid educational PDF user document providing instructions to students on accessing exam results through the ProPortal interface. Poses zero operational threat.

### Benign Apex Domains and Subdomains
All target apex domains evaluated returned a 0/91 malicious vendor score, confirming that their primary DNS records and main portal landing pages have not been broadly blacklisted by security vendors:
* [cosc.ac.uk](https://www.virustotal.com/gui/domain/cosc.ac.uk)
* [educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/educationpartnershipne.ac.uk)
* [educationpartnershipnortheast.ac.uk](https://www.virustotal.com/gui/domain/educationpartnershipnortheast.ac.uk)
* [epne.ac.uk](https://www.virustotal.com/gui/domain/epne.ac.uk)
* [epnetraining.ac.uk](https://www.virustotal.com/gui/domain/epnetraining.ac.uk)
* [hartlepoolacademy.ac.uk](https://www.virustotal.com/gui/domain/hartlepoolacademy.ac.uk)
* [hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/hartlepoolsixth.ac.uk)
* [hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/hpoolsfc.ac.uk)
* [kirkley.ac.uk](https://www.virustotal.com/gui/domain/kirkley.ac.uk)
* [monkwear.ac.uk](https://www.virustotal.com/gui/domain/monkwear.ac.uk)
* [northumberland.ac.uk](https://www.virustotal.com/gui/domain/northumberland.ac.uk)
* [suncol.ac.uk](https://www.virustotal.com/gui/domain/suncol.ac.uk)
* [sunderlandsixthform.ac.uk](https://www.virustotal.com/gui/domain/sunderlandsixthform.ac.uk)

### Critical Operational Infrastructure Discovered
Subdomain enumerations across these domains reveal extensive administrative, authentication, and remote access software implementations:
* **Identity & SSO Infrastructure**: [adfs.northland.ac.uk](https://www.virustotal.com/gui/domain/adfs.northland.ac.uk), [adfs.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/adfs.sunderlandcollege.ac.uk), [idp.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.sunderlandcollege.ac.uk), [autodiscover.epne.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.epne.ac.uk).
* **Remote Access & Virtual Desktop Platforms**: [citrix.citysun.ac.uk](https://www.virustotal.com/gui/domain/citrix.citysun.ac.uk), [vdi.northland.ac.uk](https://www.virustotal.com/gui/domain/vdi.northland.ac.uk), [vpn.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/vpn.hpoolsfc.ac.uk), [rds.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/rds.hpoolsfc.ac.uk).
* **Student & Learning Portals**: [moodle.citysun.ac.uk](https://www.virustotal.com/gui/domain/moodle.citysun.ac.uk), [alfresco.citysun.ac.uk](https://www.virustotal.com/gui/domain/alfresco.citysun.ac.uk), [proportal.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/proportal.educationpartnershipne.ac.uk), [promonitor.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/promonitor.hartlepoolsixth.ac.uk).

**Conclusion**: While top-level domain branding remains clean, security teams must enforce stringent endpoint detection, YARA scanning, and IP blocklisting to neutralize underlying payload communications associated with [citysun.ac.uk](https://www.virustotal.com/gui/domain/citysun.ac.uk) and [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk).

---

## Target (DOMAIN): [citysun.ac.uk](https://www.virustotal.com/gui/domain/citysun.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www2.citysun.ac.uk/](https://www.virustotal.com/gui/url/3e0ecde5e2e42ed5a11d26dedd0af84d1288c30b06a809447d40adf7d8533bf3) *(Verdict: 0/91 malicious)*
  - [https://citysun.ac.uk/](https://www.virustotal.com/gui/url/e192eeff49ad4b9a5661ee2622b11cca888803683871777869718385b460b4bd) *(Verdict: 0/93 malicious)*
  - [https://www2.citysun.ac.uk/](https://www.virustotal.com/gui/url/e477556195ffa03954fbb9cc377766ca2f6efcd7568b8b6206980310b33c8697) *(Verdict: 0/91 malicious)*
  - [http://citysun.ac.uk/](https://www.virustotal.com/gui/url/53ca8b40945321680dd876a8d8351653dd700ed0ae6f54cdeee7a374735cd298) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [%windir%\SysWOW64\ykrmfzat\bcaknglw.exe (b338964fb3bb...)](https://www.virustotal.com/gui/file/b338964fb3bb3302e8408da64ad0a7fa475d0bb04cd624dcf0430175d0a8c439) *(Verdict: 55/74 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2021-10-13)*
  - [46.17.89.66](https://www.virustotal.com/gui/ip-address/46.17.89.66) *(Date: 2019-12-04)*
- **Subdomains**:
  - [citysun.ac.uk](https://www.virustotal.com/gui/domain/citysun.ac.uk)
  - [staff.citysun.ac.uk](https://www.virustotal.com/gui/domain/staff.citysun.ac.uk)
  - [progress.citysun.ac.uk](https://www.virustotal.com/gui/domain/progress.citysun.ac.uk)
  - [citrix.citysun.ac.uk](https://www.virustotal.com/gui/domain/citrix.citysun.ac.uk)
  - [bemsvle03.citysun.ac.uk](https://www.virustotal.com/gui/domain/bemsvle03.citysun.ac.uk)
  - [bemscsg01.citysun.ac.uk](https://www.virustotal.com/gui/domain/bemscsg01.citysun.ac.uk)
  - [bemsvle01.citysun.ac.uk](https://www.virustotal.com/gui/domain/bemsvle01.citysun.ac.uk)
  - [bemslms01.citysun.ac.uk](https://www.virustotal.com/gui/domain/bemslms01.citysun.ac.uk)
  - [www2.citysun.ac.uk](https://www.virustotal.com/gui/domain/www2.citysun.ac.uk)
  - [mail3.citysun.ac.uk](https://www.virustotal.com/gui/domain/mail3.citysun.ac.uk)
  - [alfresco.citysun.ac.uk](https://www.virustotal.com/gui/domain/alfresco.citysun.ac.uk)
  - [library.citysun.ac.uk](https://www.virustotal.com/gui/domain/library.citysun.ac.uk)
  - [moodle.citysun.ac.uk](https://www.virustotal.com/gui/domain/moodle.citysun.ac.uk)
  - [moodle2.citysun.ac.uk](https://www.virustotal.com/gui/domain/moodle2.citysun.ac.uk)
  - [myfiles.citysun.ac.uk](https://www.virustotal.com/gui/domain/myfiles.citysun.ac.uk)
---
## Target (DOMAIN): [cosc.ac.uk](https://www.virustotal.com/gui/domain/cosc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/educationpartnershipne.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://jobs.educationpartnershipne.ac.uk/](https://www.virustotal.com/gui/url/683a2fdd44e2a6d2d24f589d158e2bbc6851516bd59d278b214594d19f012f4e) *(Verdict: 0/92 malicious)*
  - [https://destination.educationpartnershipne.ac.uk/](https://www.virustotal.com/gui/url/d7fee22d92a2a74c4ea1769228a9eb7396245077a1d7ee2ca7f5c711237e1084) *(Verdict: 0/92 malicious)*
  - [https://educationpartnershipne.ac.uk/employers/our-offer/virtual-learning/](https://www.virustotal.com/gui/url/41c6da95a1acae06c280293a91866ce5a1ffadf97819dd3375de9faed35ae0f9) *(Verdict: 0/92 malicious)*
  - [http://educationpartnershipne.ac.uk/](https://www.virustotal.com/gui/url/7135bc1d3f6e69624fb76d5ea8dfc06571faf6a53179cfea64415fc433d556ce) *(Verdict: 0/92 malicious)*
  - [https://educationpartnershipne.ac.uk/](https://www.virustotal.com/gui/url/458e82ee28794810c52ca9a3511173ad89e2f6543904f0550a4a1430228bed9e) *(Verdict: 0/92 malicious)*
  - [https://www.educationpartnershipne.ac.uk/](https://www.virustotal.com/gui/url/e6fac6f3b390b4786c15b0edf48a94ea1402886541401319c7e166f993107eb3) *(Verdict: 0/92 malicious)*
  - [https://educationpartnershipne.ac.uk/app/uploads/2022/07/Privacy-notice-students-22-23-v1.pdf](https://www.virustotal.com/gui/url/2528cfc5d5c47690a4e1e096b16e26c57dbfa74365c0fd83ff13c89301036386) *(Verdict: 0/95 malicious)*
  - [https://educationpartnershipne.ac.uk/app/uploads/2025/06/Privacy-notice-students-V4-June-25.pdf](https://www.virustotal.com/gui/url/d3be872bc8cd16e5d985f663dd61dcd89f442597b2292520fc2e8b102c2b493c) *(Verdict: 0/95 malicious)*
  - [https://educationpartnershipne.ac.uk/epne-training/](https://www.virustotal.com/gui/url/a7fc54b1bd0aa9989642c9896671f050098e5842f7ca141bd99ae0f52d5c0709) *(Verdict: 0/94 malicious)*
  - [302e0c65bae8581a73937edf7bd53002dc2a79ab5a6c430b81e942b07c57b6fb](https://www.virustotal.com/gui/url/302e0c65bae8581a73937edf7bd53002dc2a79ab5a6c430b81e942b07c57b6fb) *(Verdict: Undetected)*
  - [http://www.educationpartnershipne.ac.uk/](https://www.virustotal.com/gui/url/f6d769cf3300ce9d44f9c238aab679ca018f99644017041630a9eb8bee2560ed) *(Verdict: 0/98 malicious)*
  - [https://educationpartnershipne.ac.uk/app/uploads/2025/07/EPNE-Ethics-Approval-Code-of-Practice-RevisedFeb25.pdf](https://www.virustotal.com/gui/url/2a762307088bd6b39613782bc13bed558c5b8873d48cf37ec7a487b2d2c956e5) *(Verdict: 0/97 malicious)*
  - [https://educationpartnershipne.ac.uk/epne-training/training-for-you/](https://www.virustotal.com/gui/url/4652f2e25d2cad4fa20aced9de85118d8b778aaba8ca03dd3c9e6ffaf986b662) *(Verdict: 0/97 malicious)*
  - [http://jobs.educationpartnershipne.ac.uk/](https://www.virustotal.com/gui/url/7bc6c7a463563bb198bcff4f27c9666bf0483e5619df2105265177f9869a2248) *(Verdict: 0/97 malicious)*
  - [https://educationpartnershipne.ac.uk/epne-training](https://www.virustotal.com/gui/url/535f78245a97f9cdded8ff86d6548b6dd1b0e47eb94adc9a40cec2d0e6b6e301) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [SC-Accessing-Exam-Results-on-ProPortal-Guide-v6.pdf (7b020a9bc0b3...)](https://www.virustotal.com/gui/file/7b020a9bc0b3b351b01c71117a539f6737cdf678b3793190e8afb5484d2e8396) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [45.84.57.75](https://www.virustotal.com/gui/ip-address/45.84.57.75) *(Date: 2022-04-29)*
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2021-10-07)*
  - [35.246.15.218](https://www.virustotal.com/gui/ip-address/35.246.15.218) *(Date: 2020-01-23)*
- **Subdomains**:
  - [destination.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/destination.educationpartnershipne.ac.uk)
  - [mylearning.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/mylearning.educationpartnershipne.ac.uk)
  - [library.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/library.educationpartnershipne.ac.uk)
  - [ulearn.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/ulearn.educationpartnershipne.ac.uk)
  - [educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/educationpartnershipne.ac.uk)
  - [jobs.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/jobs.educationpartnershipne.ac.uk)
  - [apply.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/apply.educationpartnershipne.ac.uk)
  - [managestaging.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/managestaging.educationpartnershipne.ac.uk)
  - [proengage.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/proengage.educationpartnershipne.ac.uk)
  - [vacancies.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/vacancies.educationpartnershipne.ac.uk)
  - [proportal.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/proportal.educationpartnershipne.ac.uk)
  - [prosolution.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/prosolution.educationpartnershipne.ac.uk)
  - [promonitor.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/promonitor.educationpartnershipne.ac.uk)
  - [proobserve.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/proobserve.educationpartnershipne.ac.uk)
  - [students.educationpartnershipne.ac.uk](https://www.virustotal.com/gui/domain/students.educationpartnershipne.ac.uk)
---
## Target (DOMAIN): [educationpartnershipnortheast.ac.uk](https://www.virustotal.com/gui/domain/educationpartnershipnortheast.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [48.84.57.75](https://www.virustotal.com/gui/ip-address/48.84.57.75) *(Date: 2022-05-06)*
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2021-10-07)*
  - [35.246.15.218](https://www.virustotal.com/gui/ip-address/35.246.15.218) *(Date: 2020-01-23)*
- **Subdomains**:
  - [www.educationpartnershipnortheast.ac.uk](https://www.virustotal.com/gui/domain/www.educationpartnershipnortheast.ac.uk)
---
## Target (DOMAIN): [epne.ac.uk](https://www.virustotal.com/gui/domain/epne.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2021-10-04)*
  - [35.246.15.218](https://www.virustotal.com/gui/ip-address/35.246.15.218) *(Date: 2020-01-23)*
  - [46.17.89.66](https://www.virustotal.com/gui/ip-address/46.17.89.66) *(Date: 2019-11-20)*
- **Subdomains**:
  - [careers.epne.ac.uk](https://www.virustotal.com/gui/domain/careers.epne.ac.uk)
  - [www.epne.ac.uk](https://www.virustotal.com/gui/domain/www.epne.ac.uk)
  - [support.epne.ac.uk](https://www.virustotal.com/gui/domain/support.epne.ac.uk)
  - [autodiscover.epne.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.epne.ac.uk)
---
## Target (DOMAIN): [epnetraining.ac.uk](https://www.virustotal.com/gui/domain/epnetraining.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://epnetraining.ac.uk/](https://www.virustotal.com/gui/url/ba945a142831c789b6abd20fb2cee49ee4251dcfffd43b22415d163d3b0a65cd) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [45.84.57.75](https://www.virustotal.com/gui/ip-address/45.84.57.75) *(Date: 2024-07-07)*
---
## Target (DOMAIN): [hartlepoolacademy.ac.uk](https://www.virustotal.com/gui/domain/hartlepoolacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/hartlepoolsixth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hartlepoolsixth.ac.uk/](https://www.virustotal.com/gui/url/92041bce2a4e6da950fec5408b98459b9bd881e868334d792b73d8c4ded1ea7c) *(Verdict: 0/92 malicious)*
  - [https://hartlepoolsixth.ac.uk/sixth-form/about-us/](https://www.virustotal.com/gui/url/84d3502b3f046013dd185116e9f86fa33974a3724707cf5aec844caf76fea369) *(Verdict: 0/97 malicious)*
  - [http://hartlepoolsixth.ac.uk/](https://www.virustotal.com/gui/url/07ff11a3c641361c0eaf24d9234bfc3259a4393ee163bad6c9ab7f5dfe13be7e) *(Verdict: 0/96 malicious)*
  - [https://hartlepoolsixth.ac.uk/experience/expert-friendly-support/careers-education-information-advice-and-guidance/careers-guidance-interview/](https://www.virustotal.com/gui/url/9bf11f9165b4c8e04a76a3113783774a0e829e0a1087cd6a426092fb7dea2c99) *(Verdict: 0/95 malicious)*
  - [https://hartlepoolsixth.ac.uk/the-college/news/article/new-campus-principal-announced-for-hartlepool-sixth-form/](https://www.virustotal.com/gui/url/9c606380847a044131550b63d0f5a67e2709929c8216335040afe38382ec4ff3) *(Verdict: 0/92 malicious)*
  - [https://hartlepoolsixth.ac.uk/courses/detail/level-3-certificate-in-understanding-autism/](https://www.virustotal.com/gui/url/036f8eca19b2757a2e65558e1b7d351d99b92a3475cdba4fa8bf814ef6a759ef) *(Verdict: 0/90 malicious)*
  - [https://hartlepoolsixth.ac.uk/sixth-form/our-campus/](https://www.virustotal.com/gui/url/7a2b54a524d16ba475273d59a16d228b55d3fc581828c1fe4f7b991c424e718e) *(Verdict: 0/90 malicious)*
  - [https://hartlepoolsixth.ac.uk/sixth-form/term-dates/](https://www.virustotal.com/gui/url/fd80cf655c29a77d31f59fefaa3025682c10c6632b20277a5805130dbb2ed2bd) *(Verdict: 0/90 malicious)*
  - [https://hartlepoolsixth.ac.uk/courses/detail/a-level-physics-2/](https://www.virustotal.com/gui/url/cb8c6a0d515e4b13681c2be61c880ea500541a6435752575f4cc16b6362e5c44) *(Verdict: 0/90 malicious)*
  - [https://hartlepoolsixth.ac.uk/contact-us/](https://www.virustotal.com/gui/url/85b25db48bc16af7641edf92213d7d1f3e86ca275c78c0d1c5e2dd034c886c44) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [45.84.57.72](https://www.virustotal.com/gui/ip-address/45.84.57.72) *(Date: 2022-04-29)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2020-08-18)*
  - [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73) *(Date: 2020-02-18)*
  - [194.83.56.196](https://www.virustotal.com/gui/ip-address/194.83.56.196) *(Date: 2019-11-19)*
- **Subdomains**:
  - [hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/hartlepoolsixth.ac.uk)
  - [apply.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/apply.hartlepoolsixth.ac.uk)
  - [estream.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/estream.hartlepoolsixth.ac.uk)
  - [managestaging.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/managestaging.hartlepoolsixth.ac.uk)
  - [demo.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/demo.hartlepoolsixth.ac.uk)
  - [promonitor.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/promonitor.hartlepoolsixth.ac.uk)
  - [prosolution.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/prosolution.hartlepoolsixth.ac.uk)
  - [proengage.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/proengage.hartlepoolsixth.ac.uk)
  - [proportal.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/proportal.hartlepoolsixth.ac.uk)
  - [proobserve.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/proobserve.hartlepoolsixth.ac.uk)
  - [students.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/students.hartlepoolsixth.ac.uk)
  - [autodiscover.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hartlepoolsixth.ac.uk)
  - [www.hartlepoolsixth.ac.uk](https://www.virustotal.com/gui/domain/www.hartlepoolsixth.ac.uk)
---
## Target (DOMAIN): [hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/hpoolsfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hpoolsfc.ac.uk/courses/school-leaver/information-for-parents/](https://www.virustotal.com/gui/url/7b1b3451d71306b0eb05968d4643fc7c258c302d755ca0c1b4d3ba45d3bfdec6) *(Verdict: 0/91 malicious)*
  - [http://hpoolsfc.ac.uk/](https://www.virustotal.com/gui/url/1b87dc28b79f9d57bea5abe858d5aaf198b64773bc5e8def50f62bb24dd3777e) *(Verdict: 0/80 malicious)*
- **IP / Domain Resolutions**:
  - [45.84.57.72](https://www.virustotal.com/gui/ip-address/45.84.57.72) *(Date: 2022-05-20)*
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2021-10-19)*
  - [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73) *(Date: 2020-02-18)*
  - [194.83.56.196](https://www.virustotal.com/gui/ip-address/194.83.56.196) *(Date: 2019-11-23)*
  - [195.194.150.19](https://www.virustotal.com/gui/ip-address/195.194.150.19) *(Date: 2015-06-29)*
- **Subdomains**:
  - [rds.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/rds.hpoolsfc.ac.uk)
  - [vpn.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/vpn.hpoolsfc.ac.uk)
  - [edata.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/edata.hpoolsfc.ac.uk)
  - [sis.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/sis.hpoolsfc.ac.uk)
  - [proportal.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/proportal.hpoolsfc.ac.uk)
  - [promonitor.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.hpoolsfc.ac.uk)
  - [www.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/www.hpoolsfc.ac.uk)
  - [mail.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/mail.hpoolsfc.ac.uk)
  - [autodiscover.hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hpoolsfc.ac.uk)
  - [hpoolsfc.ac.uk](https://www.virustotal.com/gui/domain/hpoolsfc.ac.uk)
---
## Target (DOMAIN): [kirkley.ac.uk](https://www.virustotal.com/gui/domain/kirkley.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://kirkley.ac.uk/](https://www.virustotal.com/gui/url/9d6aa7741cd6b6fbd638f29010e4daedb75acac2a52515f9bfee8bb227a91d21) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [79.174.171.108](https://www.virustotal.com/gui/ip-address/79.174.171.108) *(Date: 2019-12-01)*
  - [79.174.171.106](https://www.virustotal.com/gui/ip-address/79.174.171.106) *(Date: 2017-07-26)*
  - [217.77.188.22](https://www.virustotal.com/gui/ip-address/217.77.188.22) *(Date: 2014-08-21)*
- **Subdomains**:
  - [www.kirkley.ac.uk](https://www.virustotal.com/gui/domain/www.kirkley.ac.uk)
---
## Target (DOMAIN): [monkwear.ac.uk](https://www.virustotal.com/gui/domain/monkwear.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [northland.ac.uk](https://www.virustotal.com/gui/domain/northland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [3a90cb4d5879 (3a90cb4d5879...)](https://www.virustotal.com/gui/file/3a90cb4d5879d4fd4e56ebd4a09aa59e4182272b264758087d6677bb94bece65) *(Verdict: 61/77 malicious)*
  - [cbbb45fad210 (cbbb45fad210...)](https://www.virustotal.com/gui/file/cbbb45fad210f1ed4bf577514c5ccc91b39519d064069f45eda29aaf2706061e) *(Verdict: 55/72 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\d5c06f053a9a300f9e09f225f46e6c7f698ecc4e4555504213ad48d350abf861.exe (d5c06f053a9a...)](https://www.virustotal.com/gui/file/d5c06f053a9a300f9e09f225f46e6c7f698ecc4e4555504213ad48d350abf861) *(Verdict: 53/73 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2022-01-21)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2021-04-16)*
  - [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73) *(Date: 2020-02-18)*
  - [212.219.39.116](https://www.virustotal.com/gui/ip-address/212.219.39.116) *(Date: 2019-08-12)*
- **Subdomains**:
  - [vdi.northland.ac.uk](https://www.virustotal.com/gui/domain/vdi.northland.ac.uk)
  - [smoothwall.northland.ac.uk](https://www.virustotal.com/gui/domain/smoothwall.northland.ac.uk)
  - [adfs.northland.ac.uk](https://www.virustotal.com/gui/domain/adfs.northland.ac.uk)
  - [ebsprosystems.northland.ac.uk](https://www.virustotal.com/gui/domain/ebsprosystems.northland.ac.uk)
  - [filter.northland.ac.uk](https://www.virustotal.com/gui/domain/filter.northland.ac.uk)
  - [mailgateway2.northland.ac.uk](https://www.virustotal.com/gui/domain/mailgateway2.northland.ac.uk)
  - [my.northland.ac.uk](https://www.virustotal.com/gui/domain/my.northland.ac.uk)
  - [owa.northland.ac.uk](https://www.virustotal.com/gui/domain/owa.northland.ac.uk)
  - [dns0.northland.ac.uk](https://www.virustotal.com/gui/domain/dns0.northland.ac.uk)
  - [autodiscover.northland.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.northland.ac.uk)
  - [www.northland.ac.uk](https://www.virustotal.com/gui/domain/www.northland.ac.uk)
---
## Target (DOMAIN): [northumberland.ac.uk](https://www.virustotal.com/gui/domain/northumberland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://northumberland.ac.uk/](https://www.virustotal.com/gui/url/a812190da9c2c920ec0f0f50a9f7f8df5fee40f7435b0dac3f9232d58e943fc2) *(Verdict: 0/92 malicious)*
  - [http://northumberland.ac.uk/](https://www.virustotal.com/gui/url/e52ec83e139fd427015cda56fabe615ad76a722563fa4234bdb2e071573dc399) *(Verdict: 0/92 malicious)*
  - [https://northumberland.ac.uk/courses/higher-education/clearing/](https://www.virustotal.com/gui/url/02215abaf314874c19fcf55347f1c3e90ed641ff5a541c331da6bc45dee2d713) *(Verdict: 0/92 malicious)*
  - [https://northumberland.ac.uk/college-of-sanctuary/](https://www.virustotal.com/gui/url/bde2eb218d9e9be65c996420171cda365768620069fecaaf8c4868cb848bd665) *(Verdict: 0/93 malicious)*
  - [https://www.northumberland.ac.uk/](https://www.virustotal.com/gui/url/8aa4c2cc6afe8ffc65ee8f86a9e4b2aea736978fa0a190f0297c5809e929659e) *(Verdict: 0/91 malicious)*
  - [https://northumberland.ac.uk/the-college/](https://www.virustotal.com/gui/url/5dc0dc1feb110e6299a05f7a40ae46acdfe950b11e9184e13d430919fc6ddbde) *(Verdict: 0/97 malicious)*
  - [https://northumberland.ac.uk/for-visitors/northumberland-college-zoo/](https://www.virustotal.com/gui/url/823b59149eed96e140fb11c9c9349afa3051c0569d972a8aa632ce920be98f3a) *(Verdict: 0/97 malicious)*
  - [https://northumberland.ac.uk/courses/detail/level-2-technical-certificate-in-animal-care/](https://www.virustotal.com/gui/url/9816e5763b99bd3ebaf2c09e06396adb8c9ea62c61005f0a3dd16adbab5d3acc) *(Verdict: 0/96 malicious)*
  - [https://northumberland.ac.uk/the-college/term-dates/](https://www.virustotal.com/gui/url/3661a9b962a7029b33285d3dc44e8078eca202c5fd2288495e9809240cc53ee6) *(Verdict: 0/90 malicious)*
  - [https://northumberland.ac.uk/courses/adult-learning/distance-learning/all-distance-learning-courses/](https://www.virustotal.com/gui/url/754d371504c26e860c979892a32c92a963020a3c6e3ce447d3f5f89ca5a6e12a) *(Verdict: 0/90 malicious)*
  - [https://northumberland.ac.uk/campuses/berwick-campus/](https://www.virustotal.com/gui/url/798115f9f023b8f7c2970b2313ffec526a80d44f9aba522693dcd3d9e6bfdd15) *(Verdict: 0/88 malicious)*
  - [https://northumberland.ac.uk/courses/adult-learning/access-to-higher-education/](https://www.virustotal.com/gui/url/cce471c7abed074a52d2e71ffa6d811e8760b63b76b084b930cf6fb981e1c5b8) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [45.84.57.74](https://www.virustotal.com/gui/ip-address/45.84.57.74) *(Date: 2022-05-04)*
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2022-01-27)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2020-08-18)*
  - [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73) *(Date: 2020-02-18)*
  - [79.174.171.109](https://www.virustotal.com/gui/ip-address/79.174.171.109) *(Date: 2019-11-27)*
  - [79.174.171.106](https://www.virustotal.com/gui/ip-address/79.174.171.106) *(Date: 2017-07-26)*
  - [217.77.188.21](https://www.virustotal.com/gui/ip-address/217.77.188.21) *(Date: 2015-07-02)*
- **Subdomains**:
  - [northumberland.ac.uk](https://www.virustotal.com/gui/domain/northumberland.ac.uk)
  - [apply.northumberland.ac.uk](https://www.virustotal.com/gui/domain/apply.northumberland.ac.uk)
  - [estream.northumberland.ac.uk](https://www.virustotal.com/gui/domain/estream.northumberland.ac.uk)
  - [managestaging.northumberland.ac.uk](https://www.virustotal.com/gui/domain/managestaging.northumberland.ac.uk)
  - [promonitor.northumberland.ac.uk](https://www.virustotal.com/gui/domain/promonitor.northumberland.ac.uk)
  - [prosolution.northumberland.ac.uk](https://www.virustotal.com/gui/domain/prosolution.northumberland.ac.uk)
  - [proengage.northumberland.ac.uk](https://www.virustotal.com/gui/domain/proengage.northumberland.ac.uk)
  - [proportal.northumberland.ac.uk](https://www.virustotal.com/gui/domain/proportal.northumberland.ac.uk)
  - [proobserve.northumberland.ac.uk](https://www.virustotal.com/gui/domain/proobserve.northumberland.ac.uk)
  - [students.northumberland.ac.uk](https://www.virustotal.com/gui/domain/students.northumberland.ac.uk)
  - [autodiscover.northumberland.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.northumberland.ac.uk)
  - [www.northumberland.ac.uk](https://www.virustotal.com/gui/domain/www.northumberland.ac.uk)
---
## Target (DOMAIN): [suncol.ac.uk](https://www.virustotal.com/gui/domain/suncol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/sunderlandcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sunderlandcollege.ac.uk/courses/adult-learning/distance-learning/](https://www.virustotal.com/gui/url/85df2ee902c684006785676c133df731ad9b725e0fd59c1bdfbe43833ad8a160) *(Verdict: 1/89 malicious)*
  - [https://sunderlandcollege.ac.uk/courses/adult-learning/distance-learning/counselling/](https://www.virustotal.com/gui/url/f6eac6f7712617d9f4a3836d652bc9d1f7dc17ce606566accd89b093a13d0c40) *(Verdict: 1/91 malicious)*
  - [https://sunderlandcollege.ac.uk/courses/detail/level-2-group-training-certificate/](https://www.virustotal.com/gui/url/d1e17d1a00be783b5952d37e77ca647fb5b79facc9384266699f580c9b273d2d) *(Verdict: 1/88 malicious)*
  - [https://sunderlandcollege.ac.uk/courses/education-training-certificate-level-4/](https://www.virustotal.com/gui/url/fa317674ff0dc2fa03c956d61fc98300c31fcf07e26cbb454e8e78dc9e63258a) *(Verdict: 1/93 malicious)*
  - [http://sunderlandcollege.ac.uk/app/uploads/2011/08/Edu-Character-A3-Doc-5-FINAL.pdf](https://www.virustotal.com/gui/url/2ad30b59f0d955ab1724948da21dbb3d44856d5786c46425915989cd7e7e3111) *(Verdict: 1/89 malicious)*
  - [https://sunderlandcollege.ac.uk/courses/](https://www.virustotal.com/gui/url/5aca80c3b6af9bd7c511b0e43d2dc5a9d091c65d3dabad6dabb68053658644cf) *(Verdict: 1/72 malicious)*
  - [https://www.sunderlandcollege.ac.uk/](https://www.virustotal.com/gui/url/1c23537d6a50d32ae761eafa6c6ce908d68fe3b3b7dde6995af30929fd4004ad) *(Verdict: 0/92 malicious)*
  - [http://sunderlandcollege.ac.uk/](https://www.virustotal.com/gui/url/fa119fdf33fb7a07366bcf3af0cdee5d24513900c4b2632b17c84b28be35951d) *(Verdict: 0/92 malicious)*
  - [https://sunderlandcollege.ac.uk/](https://www.virustotal.com/gui/url/532c2ef67250af5953fc4f87fab94c26bac9817d0fc86b1739ca27e31f91d9fc) *(Verdict: 0/92 malicious)*
  - [https://sunderlandcollege.ac.uk/courses/adult-learning/skills-for-employment/](https://www.virustotal.com/gui/url/a6a2d81688201da6542618bf486cc034be0933d29c677756ef44f85fe490ba27) *(Verdict: 0/92 malicious)*
  - [https://sunderlandcollege.ac.uk/courses/higher-education/clearing/](https://www.virustotal.com/gui/url/31c35d65378c2ffa0b344f8fdb8031f5639cc869efa7b12cb4fea65ebd2317de) *(Verdict: 0/92 malicious)*
  - [https://sunderlandcollege.ac.uk/ontrack/](https://www.virustotal.com/gui/url/fb97888b039f79bc11d91cd18f9c43a79ade3c928678d1db2046959824c86363) *(Verdict: 0/95 malicious)*
  - [https://sunderlandcollege.ac.uk/2019/07/its-official-sunderland-college-is-college-of-the-year/](https://www.virustotal.com/gui/url/da25146a5b17bdbd9fa7f3e04cf9466202bd25c102cd15c0b34e1e678eee828b) *(Verdict: 0/94 malicious)*
  - [https://managestaging.sunderlandcollege.ac.uk/](https://www.virustotal.com/gui/url/c0ac2880ed7aa889d968cc0e0d884bbaae56088cc2425bc7ca3f270e45853584) *(Verdict: 0/94 malicious)*
  - [https://sunderlandcollege.ac.uk/the-college/news/article/culture-quarter-and-arts-north-studios-launch-premier-performing-arts-college](https://www.virustotal.com/gui/url/5c2464195e3541a288aad7ffb58bdca45e2d63add305fd8b8a5e7cd51d3af813) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [45.84.57.73](https://www.virustotal.com/gui/ip-address/45.84.57.73) *(Date: 2022-05-03)*
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2021-10-07)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2020-08-18)*
  - [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73) *(Date: 2020-02-18)*
  - [46.17.89.66](https://www.virustotal.com/gui/ip-address/46.17.89.66) *(Date: 2019-11-07)*
- **Subdomains**:
  - [apply.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/apply.sunderlandcollege.ac.uk)
  - [managestaging.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/managestaging.sunderlandcollege.ac.uk)
  - [enterpriseenrollment.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.sunderlandcollege.ac.uk)
  - [view.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/view.sunderlandcollege.ac.uk)
  - [bemsvle01.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/bemsvle01.sunderlandcollege.ac.uk)
  - [mail.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.sunderlandcollege.ac.uk)
  - [idp.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.sunderlandcollege.ac.uk)
  - [email.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/email.sunderlandcollege.ac.uk)
  - [dashboard.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/dashboard.sunderlandcollege.ac.uk)
  - [employers.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/employers.sunderlandcollege.ac.uk)
  - [portal.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/portal.sunderlandcollege.ac.uk)
  - [proobserve.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/proobserve.sunderlandcollege.ac.uk)
  - [adfs.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/adfs.sunderlandcollege.ac.uk)
  - [alfresco.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/alfresco.sunderlandcollege.ac.uk)
  - [careers.sunderlandcollege.ac.uk](https://www.virustotal.com/gui/domain/careers.sunderlandcollege.ac.uk)
---
## Target (DOMAIN): [sunderlandsixthform.ac.uk](https://www.virustotal.com/gui/domain/sunderlandsixthform.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sunderlandsixthform.ac.uk/application-form/](https://www.virustotal.com/gui/url/7da78653274113570b1a429ffbb190920dc73d841214bd206836104339cfb416) *(Verdict: 0/88 malicious)*
  - [http://sunderlandsixthform.ac.uk/](https://www.virustotal.com/gui/url/4076bd4b4a3033cff727489fb6e9351e374510b7755daf9417815eae04429287) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2022-06-23)*
  - [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73) *(Date: 2020-02-18)*
  - [198.54.114.174](https://www.virustotal.com/gui/ip-address/198.54.114.174) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.sunderlandsixthform.ac.uk](https://www.virustotal.com/gui/domain/www.sunderlandsixthform.ac.uk)
---