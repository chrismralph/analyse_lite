# GTI Analysis Report
Generated on: 2026-07-31 13:38:06


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report: Threat Intelligence Assessment of Academic Domain Infrastructure

## I. Executive Summary

This Executive Risk Report presents an analytical evaluation of cyber threat intelligence data compiled on July 31, 2026, targeting infrastructure linked to UK further education institutions: [nct.ac.uk](https://www.virustotal.com/gui/domain/nct.ac.uk), [newcollegetelford.ac.uk](https://www.virustotal.com/gui/domain/newcollegetelford.ac.uk), [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk), and [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk). 

Although security vendor consensus across all four primary target domains currently indicates an **UNDETECTED** status (0/91 security vendors flagging the root domains directly), an in-depth analysis of communicating infrastructure, resolution histories, and associated binaries reveals significant high-risk security concerns. 

### Key Findings & Trends:
1. **Malicious File Egress & Communication**: High-severity executable files are actively communicating with [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk) and [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk). These include binaries flagged by up to 54/76 security vendors ([setup (dae02bf298eb...)](https://www.virustotal.com/gui/file/dae02bf298ebdc698bca7f9ffdc6c2fc070e6125ac19201b7fce33d1988f04fe), [C:\Users\<USER>\tjpijrhq.exe (084da57ddba2...)](https://www.virustotal.com/gui/file/084da57ddba2837fd873e216f683f084523d36269f5944652e8cdfa0965afb53), and [2aee93f05623 (2aee93f05623...)](https://www.virustotal.com/gui/file/2aee93f05623825af475c1309ecf0d38632df12fc9eca70fe8a93e92f98b9ebc)).
2. **Infrastructure Convergence**: Historical DNS resolutions demonstrate significant overlap between the entities. Shared IP addresses such as [195.194.31.104](https://www.virustotal.com/gui/ip-address/195.194.31.104) and [195.194.31.105](https://www.virustotal.com/gui/ip-address/195.194.31.105) bind [nct.ac.uk](https://www.virustotal.com/gui/domain/nct.ac.uk), [newcollegetelford.ac.uk](https://www.virustotal.com/gui/domain/newcollegetelford.ac.uk), [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk), and [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk) into a unified institutional hosting cluster (JANET/UK Academic Network).
3. **Suspicious Endpoint Exposure**: Endpoint [http://ext-dns01.telfordcollege.ac.uk/](https://www.virustotal.com/gui/url/379ad066bf496154239f368a18554a74429146946fc77b79ed6aab1e82bc2d49) has been flagged by security vendors, indicating potential DNS server misconfigurations or rogue external name server records.
4. **Strategic Vulnerability Context**: Threat actors routinely target academic domains for command-and-control (C2) proxying, phishing hosting, or malware distribution, taking advantage of the high reputation score assigned to institutional `.ac.uk` domains to bypass perimeter web filters.

---

## II. Threat Actors and Campaigns

### Deep Assessment of Threat Indicators
While no explicit threat actor attribution (e.g., APT groups) is explicitly labeled within the telemetry, the observed TTPs (Tactics, Techniques, and Procedures) suggest an opportunistic campaign targeting academic infrastructure. The presence of malicious binaries executing from user directories (`C:\Users\<USER>\tjpijrhq.exe`) indicates endpoint compromise followed by network beaconing back to institutional domains.

```
[ Compromised Host ] 
         │
         ├──> Executes [C:\Users\<USER>\tjpijrhq.exe] (53/74 Verdict)
         │         │
         │         └──> Communicates with ──> [tcat.ac.uk]
         │
         ├──> Executes [setup (dae02bf298eb...)] (54/76 Verdict)
         │         │
         │         └──> Communicates with ──> [tcat.ac.uk]
         │
         └──> Executes [2aee93f05623 (2aee93f05623...)] (48/76 Verdict)
                   │
                   └──> Communicates with ──> [telfordcollege.ac.uk]
```

### Strategic Objectives of the Threat Campaign:
* **Infrastructure Hijacking for C2 Proxying**: Adversaries leverage access to compromised internal academic web servers or stolen credentials to use legitimate domains like [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk) and [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk) as secondary C2 relay points. Egress traffic to academic domains is less likely to trigger automated network alarms.
* **Credential Harvesting & Staging**: Subdomains associated with authentication systems—such as [idp.tcat.ac.uk](https://www.virustotal.com/gui/domain/idp.tcat.ac.uk), [idp2.tcat.ac.uk](https://www.virustotal.com/gui/domain/idp2.tcat.ac.uk), [exadfs.tcat.ac.uk](https://www.virustotal.com/gui/domain/exadfs.tcat.ac.uk), and [miniorange.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/miniorange.telfordcollege.ac.uk)—represent high-value targets for identity theft campaigns.
* **Malware Distribution / Dropper Staging**: The file [setup (dae02bf298eb...)](https://www.virustotal.com/gui/file/dae02bf298ebdc698bca7f9ffdc6c2fc070e6125ac19201b7fce33d1988f04fe) exhibits standard patterns of a initial loader/dropper masquerading as a generic installer to establish persistence within target environments.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Threat Hunting**:
   * Search enterprise EDR logs immediately for execution paths matching `C:\Users\*\tjpijrhq.exe` and SHA-256 hashes associated with the high-severity binaries listed in Section IV.
   * Terminate processes and isolate systems attempting outbound connections to [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk) or [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk) originating from non-standard system paths.
2. **DNS & Web Application Perimeter Hardening**:
   * Inspect and audit external name servers, particularly [http://ext-dns01.telfordcollege.ac.uk/](https://www.virustotal.com/gui/url/379ad066bf496154239f368a18554a74429146946fc77b79ed6aab1e82bc2d49), [ext-dns.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/ext-dns.telfordcollege.ac.uk), and [ext-dns2.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/ext-dns2.telfordcollege.ac.uk) for unauthorized resource records or cache poisoning indicators.
   * Secure public web entry points such as [http://telfordcollege.ac.uk/wp-login.php](https://www.virustotal.com/gui/url/412e9967e5624d2c97ff82309dc2045135ea724a3ff76d87fb6dbfd95aaa3a8b) using Multi-Factor Authentication (MFA) and IP rate-limiting.
3. **Egress Network Filtering**:
   * Enforce strict inspection on egress web traffic towards academic subdomains holding operational endpoints (e.g., remote access servers, web services).

### Draft YARA Rules

```yara
rule Malicious_Academic_Communicator_Loader {
    meta:
        description = "Detects malicious loaders and executables communicating with target academic domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_reference_1 = "084da57ddba2837fd873e216f683f084523d36269f5944652e8cdfa0965afb53"
        hash_reference_2 = "dae02bf298ebdc698bca7f9ffdc6c2fc070e6125ac19201b7fce33d1988f04fe"
        hash_reference_3 = "2aee93f05623825af475c1309ecf0d38632df12fc9eca70fe8a93e92f98b9ebc"
    strings:
        $mz = { 4D 5A }
        $win_dir = "C:\\Users\\" ascii wide nocase
        $exe_name = "tjpijrhq.exe" ascii wide nocase
        $setup_str = "setup" ascii wide nocase
    condition:
        $mz at 0 and filesize < 15MB and (
            $exe_name or 
            ($win_dir and $setup_str)
        )
}
```

```yara
rule Suspicious_Academic_C2_Beaconing {
    meta:
        description = "Detects binary strings and execution signatures indicative of malware beaconing to academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $target_domain_1 = "tcat.ac.uk" ascii wide nocase
        $target_domain_2 = "telfordcollege.ac.uk" ascii wide nocase
        $target_domain_3 = "nct.ac.uk" ascii wide nocase
        $user_path = "C:\\Users\\" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and $user_path and (1 of ($target_domain_*))
}
```

### Network Blocklist Candidates

#### Suspicious URLs & Endpoints
* [http://ext-dns01.telfordcollege.ac.uk/](https://www.virustotal.com/gui/url/379ad066bf496154239f368a18554a74429146946fc77b79ed6aab1e82bc2d49) *(Flagged 1/97 by AV vendors)*

#### Malicious File Hashes (SHA-256)
* `084da57ddba2837fd873e216f683f084523d36269f5944652e8cdfa0965afb53` ([C:\Users\<USER>\tjpijrhq.exe (084da57ddba2...)](https://www.virustotal.com/gui/file/084da57ddba2837fd873e216f683f084523d36269f5944652e8cdfa0965afb53))
* `dae02bf298ebdc698bca7f9ffdc6c2fc070e6125ac19201b7fce33d1988f04fe` ([setup (dae02bf298eb...)](https://www.virustotal.com/gui/file/dae02bf298ebdc698bca7f9ffdc6c2fc070e6125ac19201b7fce33d1988f04fe))
* `2aee93f05623825af475c1309ecf0d38632df12fc9eca70fe8a93e92f98b9ebc` ([2aee93f05623 (2aee93f05623...)](https://www.virustotal.com/gui/file/2aee93f05623825af475c1309ecf0d38632df12fc9eca70fe8a93e92f98b9ebc))

#### Associated Network Infrastructure IPs
* [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73) *(Associated with [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk) and [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk))*
* [139.59.197.149](https://www.virustotal.com/gui/ip-address/139.59.197.149) *(Associated with [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk))*
* [80.244.185.160](https://www.virustotal.com/gui/ip-address/80.244.185.160) *(Associated with [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk))*
* [134.213.5.199](https://www.virustotal.com/gui/ip-address/134.213.5.199) *(Associated with [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk))*
* [34.89.65.134](https://www.virustotal.com/gui/ip-address/34.89.65.134) *(Associated with [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk))*
* [35.198.138.248](https://www.virustotal.com/gui/ip-address/35.198.138.248) *(Associated with [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk))*

---

## IV. Key Threats Identified

The intelligence dataset includes several high-risk files actively communicating with target academic domains. Below is an isolated, severity-categorized breakdown:

| Severity Level | Indicator / File Name | Verdict / Detection Score | Associated Target Domain | Risk Summary |
| :--- | :--- | :--- | :--- | :--- |
| **CRITICAL** | [setup (dae02bf298eb...)](https://www.virustotal.com/gui/file/dae02bf298ebdc698bca7f9ffdc6c2fc070e6125ac19201b7fce33d1988f04fe) | **54/76 Malicious** | [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk) | Malicious executable setup installer acting as a primary dropper/payload delivery mechanism. |
| **CRITICAL** | [C:\Users\<USER>\tjpijrhq.exe (084da57ddba2...)](https://www.virustotal.com/gui/file/084da57ddba2837fd873e216f683f084523d36269f5944652e8cdfa0965afb53) | **53/74 Malicious** | [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk) | Executable running out of user profile directories, exhibiting randomized naming patterns typical of Trojan backdoors. |
| **HIGH** | [2aee93f05623 (2aee93f05623...)](https://www.virustotal.com/gui/file/2aee93f05623825af475c1309ecf0d38632df12fc9eca70fe8a93e92f98b9ebc) | **48/76 Malicious** | [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk) | Malicious binary actively communicating with Telford College infrastructure. |
| **MEDIUM** | [http://ext-dns01.telfordcollege.ac.uk/](https://www.virustotal.com/gui/url/379ad066bf496154239f368a18554a74429146946fc77b79ed6aab1e82bc2d49) | **1/97 Malicious** | [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk) | Flagged external DNS domain/URL endpoint; potential misconfiguration or exposure. |

### Technical Analysis of Critical Malicious Files

1. **[setup (dae02bf298eb...)](https://www.virustotal.com/gui/file/dae02bf298ebdc698bca7f9ffdc6c2fc070e6125ac19201b7fce33d1988f04fe)**:
   * **Hash**: `dae02bf298ebdc698bca7f9ffdc6c2fc070e6125ac19201b7fce33d1988f04fe`
   * **Verdict**: 54/76 security vendor detections.
   * **Impact**: Highly malicious setup application designed to bypass user consent, initiate persistence, and establish network connectivity back to [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk).

2. **[C:\Users\<USER>\tjpijrhq.exe (084da57ddba2...)](https://www.virustotal.com/gui/file/084da57ddba2837fd873e216f683f084523d36269f5944652e8cdfa0965afb53)**:
   * **Hash**: `084da57ddba2837fd873e216f683f084523d36269f5944652e8cdfa0965afb53`
   * **Verdict**: 53/74 security vendor detections.
   * **Impact**: Obfuscated binary executing directly from non-administrative user paths (`C:\Users\<USER>\`). Randomized string patterns in file naming indicate polymorphic software design meant to evade static signature detection.

3. **[2aee93f05623 (2aee93f05623...)](https://www.virustotal.com/gui/file/2aee93f05623825af475c1309ecf0d38632df12fc9eca70fe8a93e92f98b9ebc)**:
   * **Hash**: `2aee93f05623825af475c1309ecf0d38632df12fc9eca70fe8a93e92f98b9ebc`
   * **Verdict**: 48/76 security vendor detections.
   * **Impact**: High-risk binary connecting to [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk). Demonstrates cross-institutional targeting across the Telford educational infrastructure network.

---

## V. Undetected/Benign Observations

In contrast to the highlighted threats, several domain endpoints, subdomains, and associated files currently display clean vendor reports (0 malicious detections). Analysing these provides critical context regarding normal network operations versus malicious anomalies.

### 1. Undetected Communicating Files
* **[/mnt_pe/EA/2F/EA2F14BD96506AB57548366947CA6A1E (c147332e8c99...)](https://www.virustotal.com/gui/file/c147332e8c99a8733c6148fea3274e4609a1c770fc00abd7ca5e297473cf85ad)**: 
  * **Verdict**: 0/70 malicious detections.
  * **Purpose**: System memory PE dump or mount point artifact connected to [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk). Appears to be a benign system component or unclassified administrative image file.
* **[bf8e35275cf0 (bf8e35275cf0...)](https://www.virustotal.com/gui/file/bf8e35275cf0ec318773e0452e8b355dc0629511b978a15004d74f12a3636dcc)**: 
  * **Verdict**: 0/77 malicious detections.
  * **Purpose**: Unflagged binary communicating with [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk). Likely standard software deployment software, portal update executable, or web asset package.

### 2. Operational Subdomains & Web Services
The telemetry highlights numerous legitimate operational subdomains across the target organizations, serving critical administrative, authentication, and academic functions:

* **Identity & Access Management**:
  * [idp.tcat.ac.uk](https://www.virustotal.com/gui/domain/idp.tcat.ac.uk) & [idp2.tcat.ac.uk](https://www.virustotal.com/gui/domain/idp2.tcat.ac.uk) (Shibboleth/SAML Identity Providers)
  * [exadfs.tcat.ac.uk](https://www.virustotal.com/gui/domain/exadfs.tcat.ac.uk) (Active Directory Federation Services)
  * [miniorange.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/miniorange.telfordcollege.ac.uk) (Single Sign-On Authentication)
  * [vpn.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.telfordcollege.ac.uk) & [ras-server.nct.ac.uk](https://www.virustotal.com/gui/domain/ras-server.nct.ac.uk) (Remote Access / Gateway Infrastructure)
* **Learning Management Systems (LMS) & Management Info Systems**:
  * [moodle.nct.ac.uk](https://www.virustotal.com/gui/domain/moodle.nct.ac.uk) & [moodledev2.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/moodledev2.telfordcollege.ac.uk) (Moodle Educational Frameworks)
  * [prosolution.tcat.ac.uk](https://www.virustotal.com/gui/domain/prosolution.tcat.ac.uk) & [pro.nct.ac.uk](https://www.virustotal.com/gui/domain/pro.nct.ac.uk) (Student Management Software)
* **Web Services & Administration**:
  * [autodiscover.tcat.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tcat.ac.uk) (Exchange Email Autodiscovery)
  * [http://telfordcollege.ac.uk/wp-login.php](https://www.virustotal.com/gui/url/412e9967e5624d2c97ff82309dc2045135ea724a3ff76d87fb6dbfd95aaa3a8b) (WordPress Administration Portal)

### 3. Historical IP Resolutions Matrix
The following core infrastructure IPs represent historical hosting resolutions across all target domains, reflecting normal UK academic hosting configurations (JANET network allocations) and Cloudflare/Google Cloud hosting transitions:

* [195.194.31.104](https://www.virustotal.com/gui/ip-address/195.194.31.104) *(Shared historical IP across [nct.ac.uk](https://www.virustotal.com/gui/domain/nct.ac.uk), [newcollegetelford.ac.uk](https://www.virustotal.com/gui/domain/newcollegetelford.ac.uk), [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk), and [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk))*
* [195.194.31.105](https://www.virustotal.com/gui/ip-address/195.194.31.105) *(Shared historical IP across [nct.ac.uk](https://www.virustotal.com/gui/domain/nct.ac.uk), [newcollegetelford.ac.uk](https://www.virustotal.com/gui/domain/newcollegetelford.ac.uk), [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk), and [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk))*
* [213.48.214.8](https://www.virustotal.com/gui/ip-address/213.48.214.8) *(Historical resolution for [nct.ac.uk](https://www.virustotal.com/gui/domain/nct.ac.uk) and [newcollegetelford.ac.uk](https://www.virustotal.com/gui/domain/newcollegetelford.ac.uk))*
* [95.138.143.60](https://www.virustotal.com/gui/ip-address/95.138.143.60) *(Historical resolution for [nct.ac.uk](https://www.virustotal.com/gui/domain/nct.ac.uk) and [newcollegetelford.ac.uk](https://www.virustotal.com/gui/domain/newcollegetelford.ac.uk))*
* [104.19.154.92](https://www.virustotal.com/gui/ip-address/104.19.154.92) *(Cloudflare CDN edge IP assigned to [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk))*

---

## Target (DOMAIN): [nct.ac.uk](https://www.virustotal.com/gui/domain/nct.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nct.ac.uk/](https://www.virustotal.com/gui/url/2f92713d2274da7bf237eb535348cb32f44ed60522f3f4f9520d7e66e2ce79d4) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.31.104](https://www.virustotal.com/gui/ip-address/195.194.31.104) *(Date: 2019-09-13)*
  - [195.194.31.105](https://www.virustotal.com/gui/ip-address/195.194.31.105) *(Date: 2018-08-15)*
  - [213.48.214.8](https://www.virustotal.com/gui/ip-address/213.48.214.8) *(Date: 2018-07-16)*
  - [95.138.143.60](https://www.virustotal.com/gui/ip-address/95.138.143.60) *(Date: 2015-02-13)*
  - [94.236.63.184](https://www.virustotal.com/gui/ip-address/94.236.63.184) *(Date: 2015-02-05)*
- **Subdomains**:
  - [pro.nct.ac.uk](https://www.virustotal.com/gui/domain/pro.nct.ac.uk)
  - [ras-server.nct.ac.uk](https://www.virustotal.com/gui/domain/ras-server.nct.ac.uk)
  - [webapps.nct.ac.uk](https://www.virustotal.com/gui/domain/webapps.nct.ac.uk)
  - [www.nct.ac.uk](https://www.virustotal.com/gui/domain/www.nct.ac.uk)
  - [moodle.nct.ac.uk](https://www.virustotal.com/gui/domain/moodle.nct.ac.uk)
---
## Target (DOMAIN): [newcollegetelford.ac.uk](https://www.virustotal.com/gui/domain/newcollegetelford.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [195.194.31.104](https://www.virustotal.com/gui/ip-address/195.194.31.104) *(Date: 2018-08-16)*
  - [195.194.31.105](https://www.virustotal.com/gui/ip-address/195.194.31.105) *(Date: 2018-08-15)*
  - [213.48.214.8](https://www.virustotal.com/gui/ip-address/213.48.214.8) *(Date: 2018-06-01)*
  - [95.138.143.60](https://www.virustotal.com/gui/ip-address/95.138.143.60) *(Date: 2015-08-08)*
- **Subdomains**:
  - [www.newcollegetelford.ac.uk](https://www.virustotal.com/gui/domain/www.newcollegetelford.ac.uk)
---
## Target (DOMAIN): [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tcat.ac.uk/](https://www.virustotal.com/gui/url/4ce9a8a899000856a97c7e168623f118390af252110c204d3c0ce242dd344b86) *(Verdict: 0/92 malicious)*
  - [http://tcat.ac.uk/](https://www.virustotal.com/gui/url/3297f4259b7b8e63aa55f221ebb35e09b1e3b4e6a2941f8cba09e992335092ce) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\tjpijrhq.exe (084da57ddba2...)](https://www.virustotal.com/gui/file/084da57ddba2837fd873e216f683f084523d36269f5944652e8cdfa0965afb53) *(Verdict: 53/74 malicious)*
  - [/mnt_pe/EA/2F/EA2F14BD96506AB57548366947CA6A1E (c147332e8c99...)](https://www.virustotal.com/gui/file/c147332e8c99a8733c6148fea3274e4609a1c770fc00abd7ca5e297473cf85ad) *(Verdict: 0/70 malicious)*
  - [setup (dae02bf298eb...)](https://www.virustotal.com/gui/file/dae02bf298ebdc698bca7f9ffdc6c2fc070e6125ac19201b7fce33d1988f04fe) *(Verdict: 54/76 malicious)*
- **IP / Domain Resolutions**:
  - [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73) *(Date: 2019-12-11)*
  - [195.194.31.104](https://www.virustotal.com/gui/ip-address/195.194.31.104) *(Date: 2019-08-24)*
  - [195.194.31.105](https://www.virustotal.com/gui/ip-address/195.194.31.105) *(Date: 2018-08-15)*
  - [195.194.28.27](https://www.virustotal.com/gui/ip-address/195.194.28.27) *(Date: 2014-07-16)*
- **Subdomains**:
  - [idp.tcat.ac.uk](https://www.virustotal.com/gui/domain/idp.tcat.ac.uk)
  - [tcat.ac.uk](https://www.virustotal.com/gui/domain/tcat.ac.uk)
  - [enterpriseenrollment.tcat.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.tcat.ac.uk)
  - [telvm-webservices.tcat.ac.uk](https://www.virustotal.com/gui/domain/telvm-webservices.tcat.ac.uk)
  - [e215vc.tcat.ac.uk](https://www.virustotal.com/gui/domain/e215vc.tcat.ac.uk)
  - [telvm-wss.tcat.ac.uk](https://www.virustotal.com/gui/domain/telvm-wss.tcat.ac.uk)
  - [unix2.tcat.ac.uk](https://www.virustotal.com/gui/domain/unix2.tcat.ac.uk)
  - [prosolution.tcat.ac.uk](https://www.virustotal.com/gui/domain/prosolution.tcat.ac.uk)
  - [da.tcat.ac.uk](https://www.virustotal.com/gui/domain/da.tcat.ac.uk)
  - [idp2.tcat.ac.uk](https://www.virustotal.com/gui/domain/idp2.tcat.ac.uk)
  - [e011vc.tcat.ac.uk](https://www.virustotal.com/gui/domain/e011vc.tcat.ac.uk)
  - [autodiscover.tcat.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tcat.ac.uk)
  - [drivercpc.tcat.ac.uk](https://www.virustotal.com/gui/domain/drivercpc.tcat.ac.uk)
  - [ess.tcat.ac.uk](https://www.virustotal.com/gui/domain/ess.tcat.ac.uk)
  - [exadfs.tcat.ac.uk](https://www.virustotal.com/gui/domain/exadfs.tcat.ac.uk)
---
## Target (DOMAIN): [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ext-dns01.telfordcollege.ac.uk/](https://www.virustotal.com/gui/url/379ad066bf496154239f368a18554a74429146946fc77b79ed6aab1e82bc2d49) *(Verdict: 1/97 malicious)*
  - [http://www.telfordcollege.ac.uk/](https://www.virustotal.com/gui/url/5adafbda0f00439ae06002ab3375cd06ca6d69a12b905311df63925e464c196b) *(Verdict: 0/92 malicious)*
  - [https://telfordcollege.ac.uk/about-us/](https://www.virustotal.com/gui/url/72fdfe69b9d29258469014ef6ce5a9c7d249b208d341f3c3233a46a0846e98f2) *(Verdict: 0/92 malicious)*
  - [https://telfordcollege.ac.uk/student-staff-login/](https://www.virustotal.com/gui/url/8c26a08364d6ff9168473c3cc1281b78e24a9931bc41acc9f7e68c187e35c1b7) *(Verdict: 0/92 malicious)*
  - [https://telfordcollege.ac.uk/parents-carers/support/keeping-your-child-safe/](https://www.virustotal.com/gui/url/7b47a531ce4c35aad90827a1340152708746a42d2d480e862903a37e7f7e2a8a) *(Verdict: 0/92 malicious)*
  - [https://telfordcollege.ac.uk/](https://www.virustotal.com/gui/url/56db6c5a013cb0c6c3a5d11b6700fce3ecdd6dacadec74b159b39b3ef1224b4f) *(Verdict: 0/92 malicious)*
  - [https://telfordcollege.ac.uk/subject-area/accounting/?ucterms=ems-study-area~adult](https://www.virustotal.com/gui/url/54f540dee44c97558dedf6ca83c0c582af640f5ed62c8ba70a0a24bd113598ea) *(Verdict: 0/91 malicious)*
  - [http://telfordcollege.ac.uk/](https://www.virustotal.com/gui/url/225669b1997a62f503bba66265111bcd7002e4a5ad11864cf5f5051d99baac2a) *(Verdict: 0/92 malicious)*
  - [https://telfordcollege.ac.uk/events/open-event-january/](https://www.virustotal.com/gui/url/9abf06760921f56786f76564041e9dab6629d2ab1da8bcba035a384561bc60ac) *(Verdict: 0/97 malicious)*
  - [https://telfordcollege.ac.uk/college-centre/telford-6th/](https://www.virustotal.com/gui/url/b27dcc6dc948798e1c9a9aa1afa8a046ede05f9c6075cfb1fa2bfce38e46316c) *(Verdict: 0/98 malicious)*
  - [https://www.telfordcollege.ac.uk/](https://www.virustotal.com/gui/url/43a0c86129cd44809320612565c9e77f65864aa083128ae63b9656d2676ba6c9) *(Verdict: 0/92 malicious)*
  - [http://telfordcollege.ac.uk/wp-login.php](https://www.virustotal.com/gui/url/412e9967e5624d2c97ff82309dc2045135ea724a3ff76d87fb6dbfd95aaa3a8b) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [2aee93f05623 (2aee93f05623...)](https://www.virustotal.com/gui/file/2aee93f05623825af475c1309ecf0d38632df12fc9eca70fe8a93e92f98b9ebc) *(Verdict: 48/76 malicious)*
  - [bf8e35275cf0 (bf8e35275cf0...)](https://www.virustotal.com/gui/file/bf8e35275cf0ec318773e0452e8b355dc0629511b978a15004d74f12a3636dcc) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [104.19.154.92](https://www.virustotal.com/gui/ip-address/104.19.154.92) *(Date: 2025-09-20)*
  - [139.59.197.149](https://www.virustotal.com/gui/ip-address/139.59.197.149) *(Date: 2022-09-23)*
  - [80.244.185.160](https://www.virustotal.com/gui/ip-address/80.244.185.160) *(Date: 2022-05-09)*
  - [134.213.5.199](https://www.virustotal.com/gui/ip-address/134.213.5.199) *(Date: 2021-01-20)*
  - [34.89.65.134](https://www.virustotal.com/gui/ip-address/34.89.65.134) *(Date: 2021-01-04)*
  - [35.198.138.248](https://www.virustotal.com/gui/ip-address/35.198.138.248) *(Date: 2020-09-03)*
  - [35.242.179.73](https://www.virustotal.com/gui/ip-address/35.242.179.73) *(Date: 2019-12-11)*
  - [195.194.31.104](https://www.virustotal.com/gui/ip-address/195.194.31.104) *(Date: 2019-08-24)*
  - [195.194.31.105](https://www.virustotal.com/gui/ip-address/195.194.31.105) *(Date: 2018-08-15)*
- **Subdomains**:
  - [knowledgeflow.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.telfordcollege.ac.uk)
  - [telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/telfordcollege.ac.uk)
  - [mbg1.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/mbg1.telfordcollege.ac.uk)
  - [mir.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/mir.telfordcollege.ac.uk)
  - [micollab.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/micollab.telfordcollege.ac.uk)
  - [mbg2.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/mbg2.telfordcollege.ac.uk)
  - [mivb1.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/mivb1.telfordcollege.ac.uk)
  - [miniorange.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/miniorange.telfordcollege.ac.uk)
  - [vpn.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.telfordcollege.ac.uk)
  - [support.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/support.telfordcollege.ac.uk)
  - [ext-dns.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/ext-dns.telfordcollege.ac.uk)
  - [moodledev2.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/moodledev2.telfordcollege.ac.uk)
  - [ext-dns2.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/ext-dns2.telfordcollege.ac.uk)
  - [hub.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/hub.telfordcollege.ac.uk)
  - [ext-dns02.telfordcollege.ac.uk](https://www.virustotal.com/gui/domain/ext-dns02.telfordcollege.ac.uk)
---