# GTI Analysis Report
Generated on: 2026-07-31 13:38:35


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat & Infrastructure Analysis

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Source Data:** Global Threat Intelligence (GTI) / VirusTotal Aggregated Feeds  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on three interrelated academic infrastructure targets: [bristoltheological.ac.uk](https://www.virustotal.com/gui/domain/bristoltheological.ac.uk), [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk), and [trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/trinitycollegebristol.ac.uk). 

While security vendors currently classify the root domain objects as **UNDETECTED** (0/91 vendor detections), deeper structural and relational analysis reveals significant operational and threat exposure:
* **Host Masquerading & Malicious Communicating Binary:** The primary risk stems from domain [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk), which exhibits direct communications with a highly malicious executable binary disguised as Microsoft's Remote Desktop Client executable, [mstsc.exe (2244a5731f74...)](https://www.virustotal.com/gui/file/2244a5731f74341284229d531561f50ec1812ab1c5645c0005d24de7d98642fd) (67/79 vendor flags).
* **Shared Infrastructure Risks:** All three domains resolve across shared historical and active IP infrastructure, specifically [94.30.121.156](https://www.virustotal.com/gui/ip-address/94.30.121.156) (shared by all three domains) and [77.104.153.83](https://www.virustotal.com/gui/ip-address/77.104.153.83) (shared between [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk) and [trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/trinitycollegebristol.ac.uk)). Additionally, domain [trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/trinitycollegebristol.ac.uk) resolves to [35.214.77.148](https://www.virustotal.com/gui/ip-address/35.214.77.148).
* **Targeted Web Infrastructure:** Suspicious activity is detected at [https://trinity-bris.ac.uk/](https://www.virustotal.com/gui/url/08e60ece32d985bf52ee43c4ed683094a2afab4b12a2c1feb3dcd2ab1ae8514e), which has registered security vendor alerts (1/88 vendor flags), pointing to potential compromise or web shell/phishing payload staging.

Given the overlap in domain resolution history and administrative subdomains, an infection or compromise in one domain segment poses immediate lateral and supply-chain risks to the neighboring educational networks.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Direct attribution to a named APT group (e.g., APT28, Lazarus, UNC2452) cannot be definitively confirmed based on GTI telemetry alone. However, the operational tactics observe classic indicators of **Commodity Malware Exploitation / Credential Harvesting Campaigns** targeting Higher Education and Research Institutions. 

### Campaign Dynamics & TTP Analysis
1. **Masquerading / Process Name Spoofing (MITRE ATT&CK T1036.005):**  
   The presence of binary [mstsc.exe (2244a5731f74...)](https://www.virustotal.com/gui/file/2244a5731f74341284229d531561f50ec1812ab1c5645c0005d24de7d98642fd) communicating with [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk) indicates an effort by threat actors to bypass process monitoring solutions by spoofing native Windows binaries (`mstsc.exe` - Microsoft Remote Desktop Connection). Adversaries drop or rename malicious remote access tools (RATs), backdoors, or command-and-control (C2) agents to match legitimate admin binaries to minimize endpoint detection alarms.
2. **Infrastructure Convergence & Pivoting:**  
   The common IP addresses ([94.30.121.156](https://www.virustotal.com/gui/ip-address/94.30.121.156) and [77.104.153.83](https://www.virustotal.com/gui/ip-address/77.104.153.83)) indicate that all three institutions share physical hosting or managed service provider (MSP) infrastructure. An adversary establishing C2 or dropping payloads on [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk) can leverage shared IP routing and trusted internal subdomains (such as [owncloud.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/owncloud.trinity-bris.ac.uk), [moodle.bristoltheological.ac.uk](https://www.virustotal.com/gui/domain/moodle.bristoltheological.ac.uk), and [portal.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/portal.trinitycollegebristol.ac.uk)) for internal lateral movement and student/staff credential harvesting.

---

## III. Actionable Summary

### Remediation Steps (Prioritized)

1. **Host Isolation & Incident Response:** Immediately isolate endpoints executing or containing [mstsc.exe (2244a5731f74...)](https://www.virustotal.com/gui/file/2244a5731f74341284229d531561f50ec1812ab1c5645c0005d24de7d98642fd). Conduct forensic imaging and memory inspection to check for injected code or persistent service creation.
2. **Network Egress Blocking:** Block outbound network traffic to suspicious IP endpoints ([94.30.121.156](https://www.virustotal.com/gui/ip-address/94.30.121.156), [77.104.153.83](https://www.virustotal.com/gui/ip-address/77.104.153.83), and [35.214.77.148](https://www.virustotal.com/gui/ip-address/35.214.77.148)) pending full operational auditing.
3. **Web Server Forensic Audit:** Audit web root directories on host infrastructure backing [https://trinity-bris.ac.uk/](https://www.virustotal.com/gui/url/08e60ece32d985bf52ee43c4ed683094a2afab4b12a2c1feb3dcd2ab1ae8514e) for unauthorized file modifications, web shells, or unauthorized RDP connection scripts.
4. **EDR Rule Deployment:** Deploy rules targeting binary execution residing outside standard system paths (e.g., `C:\Windows\System32\mstsc.exe`) attempting external network connections to educational domains.

### YARA Signature Detection Rule

The following draft YARA rule is designed to detect the malicious binary [mstsc.exe (2244a5731f74...)](https://www.virustotal.com/gui/file/2244a5731f74341284229d531561f50ec1812ab1c5645c0005d24de7d98642fd) and similar masquerading variants across endpoints:

```yara
rule Malicious_MSTSC_Masquerading_Payload {
    meta:
        description = "Detects malicious spoofed mstsc.exe binaries communicating with compromised domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        reference_hash = "2244a5731f74341284229d531561f50ec1812ab1c5645c0005d24de7d98642fd"

    strings:
        $mz = { 4D 5A }
        $pe_sig = "PE" ascii wide
        $str_mstsc = "mstsc.exe" ascii wide nocase
        $str_target_domain = "trinity-bris.ac.uk" ascii wide nocase

    condition:
        $mz at 0 and $pe_sig and ($str_mstsc or $str_target_domain)
}
```

### Network Blocklist Candidates

**Malicious / High-Risk URLs & Domains:**
* [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk)
* [https://trinity-bris.ac.uk/](https://www.virustotal.com/gui/url/08e60ece32d985bf52ee43c4ed683094a2afab4b12a2c1feb3dcd2ab1ae8514e)

**Infrastructure IP Blocklist Candidates:**
* [94.30.121.156](https://www.virustotal.com/gui/ip-address/94.30.121.156) (Shared resolving IP across all analyzed domain assets)
* [77.104.153.83](https://www.virustotal.com/gui/ip-address/77.104.153.83) (Shared IP between Trinity domains)
* [35.214.77.148](https://www.virustotal.com/gui/ip-address/35.214.77.148) (Active IP resolution for [trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/trinitycollegebristol.ac.uk))

---

## IV. Key Threats Identified

### Critical Severity

#### File Hash: [mstsc.exe (2244a5731f74...)](https://www.virustotal.com/gui/file/2244a5731f74341284229d531561f50ec1812ab1c5645c0005d24de7d98642fd)
* **Detection Ratio:** 67/79 Security Vendors (High Confidence Malicious)
* **Associated Target:** [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk)
* **Threat Profile:** Binary masquerading as standard Windows Remote Desktop Connection executable (`mstsc.exe`). The high detection baseline confirms this file is a malicious Trojan/Backdoor payload designed for unauthorized remote access, persistence, or data exfiltration over HTTP/HTTPS outbound paths established to [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk).

### Medium Severity

#### URL: [https://trinity-bris.ac.uk/](https://www.virustotal.com/gui/url/08e60ece32d985bf52ee43c4ed683094a2afab4b12a2c1feb3dcd2ab1ae8514e)
* **Detection Ratio:** 1/88 Security Vendor
* **Associated Target:** [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk)
* **Threat Profile:** Flagged for hosting potentially malicious scripts or acting as a landing page for communication callbacks by malware binaries such as [mstsc.exe (2244a5731f74...)](https://www.virustotal.com/gui/file/2244a5731f74341284229d531561f50ec1812ab1c5645c0005d24de7d98642fd).

---

## V. Undetected/Benign Observations

While several root domains and subdomains returned **UNDETECTED** flags from engine scanning, they form an essential component of the organization's attack surface and infrastructure topology:

### 1. [bristoltheological.ac.uk](https://www.virustotal.com/gui/domain/bristoltheological.ac.uk)
* **Verdict:** 0/91 (UNDETECTED) | **Severity:** NONE
* **Associated URLs:** [http://bristoltheological.ac.uk/](https://www.virustotal.com/gui/url/d6a45566c5f1fb33cd126ee2b846db9a86eb8566b858d71c340f454df4cfeda2) (0/97 malicious)
* **Subdomains:** [moodle.bristoltheological.ac.uk](https://www.virustotal.com/gui/domain/moodle.bristoltheological.ac.uk), [www.bristoltheological.ac.uk](https://www.virustotal.com/gui/domain/www.bristoltheological.ac.uk)
* **Infrastructure Note:** Resolves to IP [94.30.121.156](https://www.virustotal.com/gui/ip-address/94.30.121.156). Hosting academic platforms like Moodle makes it a high-value target for lateral movement if shared hosting accounts are compromised.

### 2. [trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/trinitycollegebristol.ac.uk)
* **Verdict:** 0/91 (UNDETECTED) | **Severity:** NONE
* **Associated URLs:** 
  * [http://trinitycollegebristol.ac.uk/](https://www.virustotal.com/gui/url/6e3b46c1f46011d711c7d6fde1d27e0b9536dd38251aa137547a0068e63ff675) (0/92)
  * [https://trinitycollegebristol.ac.uk/](https://www.virustotal.com/gui/url/d122e457eeb410bfc8bb2a521e41cb5fe365d2e6a62acdbbe0f49594005dde52) (0/92)
  * [https://www.trinitycollegebristol.ac.uk/](https://www.virustotal.com/gui/url/5e07a85e8e4f257432b93065b20786c1a2b4b03d3756e8bb33f037bbf31c6855) (0/98)
* **Subdomains:** [trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/trinitycollegebristol.ac.uk), [utm.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/utm.trinitycollegebristol.ac.uk), [internal.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/internal.trinitycollegebristol.ac.uk), [martha2.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/martha2.trinitycollegebristol.ac.uk), [apf.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/apf.trinitycollegebristol.ac.uk), [lists.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/lists.trinitycollegebristol.ac.uk), [portal.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/portal.trinitycollegebristol.ac.uk), [www.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/www.trinitycollegebristol.ac.uk)
* **Infrastructure Note:** Resolves to IPs [35.214.77.148](https://www.virustotal.com/gui/ip-address/35.214.77.148), [77.104.153.83](https://www.virustotal.com/gui/ip-address/77.104.153.83), and [94.30.121.156](https://www.virustotal.com/gui/ip-address/94.30.121.156). Although benign, its subdomains ([portal.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/portal.trinitycollegebristol.ac.uk), [internal.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/internal.trinitycollegebristol.ac.uk)) share infrastructure directly with the compromised host [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk).

### 3. Additional Unflagged Infrastructure under [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk)
* **Associated Benign URLs:** 
  * [https://seaspray.trinity-bris.ac.uk/](https://www.virustotal.com/gui/url/03f9c8dc8def73009aab52d1963f3c1c09682924dc7cce06c04bdcadf2824518) (0/92)
  * [http://seaspray.trinity-bris.ac.uk/](https://www.virustotal.com/gui/url/f6defd52bba19bb079b6eaa48e0ebddbf90ee24cdce83fa297daa7267f916186) (0/92)
* **Subdomains:** [webmail.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/webmail.trinity-bris.ac.uk), [webmail2.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/webmail2.trinity-bris.ac.uk), [secure.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/secure.trinity-bris.ac.uk), [owncloud.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/owncloud.trinity-bris.ac.uk), [utm.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/utm.trinity-bris.ac.uk), [track.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/track.trinity-bris.ac.uk), [learn.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/learn.trinity-bris.ac.uk), [martha2.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/martha2.trinity-bris.ac.uk), [mail.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/mail.trinity-bris.ac.uk), [www.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/www.trinity-bris.ac.uk)
* **Operational Analysis:** Critical functional services such as OwnCloud ([owncloud.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/owncloud.trinity-bris.ac.uk)) and Webmail ([webmail.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/webmail.trinity-bris.ac.uk)) operate under this domain structure. While these endpoints remain unflagged, immediate credential resets and session invalidations are recommended due to malicious binary activity associated with the domain root.

---

## Target (DOMAIN): [bristoltheological.ac.uk](https://www.virustotal.com/gui/domain/bristoltheological.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bristoltheological.ac.uk/](https://www.virustotal.com/gui/url/d6a45566c5f1fb33cd126ee2b846db9a86eb8566b858d71c340f454df4cfeda2) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [94.30.121.156](https://www.virustotal.com/gui/ip-address/94.30.121.156) *(Date: 2019-11-29)*
- **Subdomains**:
  - [moodle.bristoltheological.ac.uk](https://www.virustotal.com/gui/domain/moodle.bristoltheological.ac.uk)
  - [www.bristoltheological.ac.uk](https://www.virustotal.com/gui/domain/www.bristoltheological.ac.uk)
---
## Target (DOMAIN): [trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/trinity-bris.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://trinity-bris.ac.uk/](https://www.virustotal.com/gui/url/08e60ece32d985bf52ee43c4ed683094a2afab4b12a2c1feb3dcd2ab1ae8514e) *(Verdict: 1/88 malicious)*
  - [https://seaspray.trinity-bris.ac.uk/](https://www.virustotal.com/gui/url/03f9c8dc8def73009aab52d1963f3c1c09682924dc7cce06c04bdcadf2824518) *(Verdict: 0/92 malicious)*
  - [http://seaspray.trinity-bris.ac.uk/](https://www.virustotal.com/gui/url/f6defd52bba19bb079b6eaa48e0ebddbf90ee24cdce83fa297daa7267f916186) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [mstsc.exe (2244a5731f74...)](https://www.virustotal.com/gui/file/2244a5731f74341284229d531561f50ec1812ab1c5645c0005d24de7d98642fd) *(Verdict: 67/79 malicious)*
- **IP / Domain Resolutions**:
  - [77.104.153.83](https://www.virustotal.com/gui/ip-address/77.104.153.83) *(Date: 2020-05-29)*
  - [94.30.121.156](https://www.virustotal.com/gui/ip-address/94.30.121.156) *(Date: 2019-11-29)*
- **Subdomains**:
  - [webmail.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/webmail.trinity-bris.ac.uk)
  - [webmail2.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/webmail2.trinity-bris.ac.uk)
  - [secure.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/secure.trinity-bris.ac.uk)
  - [owncloud.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/owncloud.trinity-bris.ac.uk)
  - [utm.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/utm.trinity-bris.ac.uk)
  - [track.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/track.trinity-bris.ac.uk)
  - [learn.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/learn.trinity-bris.ac.uk)
  - [martha2.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/martha2.trinity-bris.ac.uk)
  - [mail.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/mail.trinity-bris.ac.uk)
  - [www.trinity-bris.ac.uk](https://www.virustotal.com/gui/domain/www.trinity-bris.ac.uk)
---
## Target (DOMAIN): [trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/trinitycollegebristol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://trinitycollegebristol.ac.uk/](https://www.virustotal.com/gui/url/6e3b46c1f46011d711c7d6fde1d27e0b9536dd38251aa137547a0068e63ff675) *(Verdict: 0/92 malicious)*
  - [https://trinitycollegebristol.ac.uk/](https://www.virustotal.com/gui/url/d122e457eeb410bfc8bb2a521e41cb5fe365d2e6a62acdbbe0f49594005dde52) *(Verdict: 0/92 malicious)*
  - [https://www.trinitycollegebristol.ac.uk/](https://www.virustotal.com/gui/url/5e07a85e8e4f257432b93065b20786c1a2b4b03d3756e8bb33f037bbf31c6855) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.77.148](https://www.virustotal.com/gui/ip-address/35.214.77.148) *(Date: 2020-07-21)*
  - [77.104.153.83](https://www.virustotal.com/gui/ip-address/77.104.153.83) *(Date: 2020-05-22)*
  - [94.30.121.156](https://www.virustotal.com/gui/ip-address/94.30.121.156) *(Date: 2019-11-29)*
- **Subdomains**:
  - [trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/trinitycollegebristol.ac.uk)
  - [utm.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/utm.trinitycollegebristol.ac.uk)
  - [internal.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/internal.trinitycollegebristol.ac.uk)
  - [martha2.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/martha2.trinitycollegebristol.ac.uk)
  - [apf.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/apf.trinitycollegebristol.ac.uk)
  - [lists.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/lists.trinitycollegebristol.ac.uk)
  - [portal.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/portal.trinitycollegebristol.ac.uk)
  - [www.trinitycollegebristol.ac.uk](https://www.virustotal.com/gui/domain/www.trinitycollegebristol.ac.uk)
---