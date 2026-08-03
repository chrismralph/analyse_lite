# GTI Analysis Report
Generated on: 2026-07-31 13:39:49


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of Educational Infrastructure Assets

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation of domain assets associated with UK higher/further education entities, specifically focused on **USP College** and its historically merged or linked institutions: [itec.ac.uk](https://www.virustotal.com/gui/domain/itec.ac.uk), [ncb.ac.uk](https://www.virustotal.com/gui/domain/ncb.ac.uk), [new-campus-basildon.ac.uk](https://www.virustotal.com/gui/domain/new-campus-basildon.ac.uk), [newbasildon.ac.uk](https://www.virustotal.com/gui/domain/newbasildon.ac.uk), [newcampusbasildon.ac.uk](https://www.virustotal.com/gui/domain/newcampusbasildon.ac.uk), [palmers.ac.uk](https://www.virustotal.com/gui/domain/palmers.ac.uk), [seevic-college.ac.uk](https://www.virustotal.com/gui/domain/seevic-college.ac.uk), [spcollege.ac.uk](https://www.virustotal.com/gui/domain/spcollege.ac.uk), and [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk).

While all target domain root names currently maintain a clean vendor verdict (0/91 security vendors flagging the primary domains as malicious), a **Critical Risk Exposure** was identified within the environment of [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk). Telemetry reveals that a high-consequence malicious executable, [D:\auto_black_abuse\resources\unzipped\20260731_013753_2026-07-28\1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32.exe (1d9bbba8601d...)](https://www.virustotal.com/gui/file/1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32) (flagged by **54 out of 76** security engines), has established network communication with [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk).

This telemetry strongly indicates that hostile actors are either leveraging educational infrastructure to host command-and-control (C2) communication channels, using compromised endpoints to route traffic, or taking advantage of trusted academic domain reputations (`.ac.uk`) to bypass perimeter security filters. Immediate remediation and threat-hunting workflows must be executed.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis

* **Identified Actor / Group Attribution**: Unattributed / Threat Group Operating Opportunistic Campaigns.
* **Associated Infrastructure / Targets**: Primary target sector observed is UK Further Education institutions, specifically [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk) and associated legacy campus domains.
* **Observed Tactics, Techniques, and Procedures (TTPs)**:
  * **Domain Reputation Exploitation**: Threat actors leverage trusted domain namespaces (such as academic `.ac.uk` domains) to facilitate binary communication and outbound command-and-control (C2) beacons, bypassing typical reputation-based web gateways.
  * **Staged Binary Execution**: The malicious sample [D:\auto_black_abuse\resources\unzipped\20260731_013753_2026-07-28\1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32.exe (1d9bbba8601d...)](https://www.virustotal.com/gui/file/1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32) exhibits path artifacts indicative of automated unpacking/abuse environments, pointing toward automated payload delivery or post-exploitation framework activity.
  * **Institutional Blending**: Legitimate operational files, such as [USP College Safeguarding Introdution  2024 25 .pdf (72c3dbb32f66...)](https://www.virustotal.com/gui/file/72c3dbb32f66b37f383e4ba6c8267a0109ecbf7434602d879b20f9888660086d), share identical host communication networks, creating an environment where malicious telemetry blends seamlessly into normal educational administrative traffic.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Endpoint Isolation & Threat Hunting**:
   * Deploy EDR query rules across host environments to search for execution paths containing `1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32` or related hash variants.
   * Isolate any internal host discovered running the executable [D:\auto_black_abuse\resources\unzipped\20260731_013753_2026-07-28\1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32.exe (1d9bbba8601d...)](https://www.virustotal.com/gui/file/1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32).

2. **Web Server & Infrastructure Audit**:
   * Audit public-facing web servers and endpoints associated with [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk) (including [77.68.76.87](https://www.virustotal.com/gui/ip-address/77.68.76.87) and [212.219.58.249](https://www.virustotal.com/gui/ip-address/212.219.58.249)) for unauthorized web shells, unauthenticated upload endpoints, or proxy services being misused by external malware.

3. **Subdomain Security Hardening**:
   * Inspect exposure across remote-access and portal subdomains such as [vpn.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/vpn.seevic-college.ac.uk), [adfs.palmers.ac.uk](https://www.virustotal.com/gui/domain/adfs.palmers.ac.uk), and [intranet.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.uspcollege.ac.uk) for multi-factor authentication enforcement and vulnerable software versions.

### YARA Rules

```yara
rule Threat_Malicious_Exe_1d9bbba8 {
    meta:
        description = "Detects malicious payload communicating with educational domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        reference = "VirusTotal Threat Telemetry"
        hash1 = "1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32"
    strings:
        $header = { 4D 5A }
        $path_fragment = "auto_black_abuse" ascii wide
        $sec_string1 = "unzipped" ascii wide
        $sec_string2 = "resources" ascii wide
    condition:
        $header at 0 and filesize < 20MB and (
            $path_fragment or ($sec_string1 and $sec_string2)
        )
}
```

### Network Blocklist Candidates

#### Malicious File Hashes (SHA-256)
* `1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32` ([Link to Analysis](https://www.virustotal.com/gui/file/1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32))

#### High-Risk Communicating Domains & Infrastructure
* [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk) *(Monitor and inspect executable traffic)*
* [cirls.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/cirls.uspcollege.ac.uk)
* [intranet.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.uspcollege.ac.uk)

#### Resolved Infrastructure IP Addresses (Inspect Network Beacons)
* [77.68.76.87](https://www.virustotal.com/gui/ip-address/77.68.76.87)
* [212.219.58.249](https://www.virustotal.com/gui/ip-address/212.219.58.249)
* [194.164.125.39](https://www.virustotal.com/gui/ip-address/194.164.125.39)
* [212.219.58.206](https://www.virustotal.com/gui/ip-address/212.219.58.206)
* [212.219.58.220](https://www.virustotal.com/gui/ip-address/212.219.58.220)
* [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170)
* [193.63.86.35](https://www.virustotal.com/gui/ip-address/193.63.86.35)
* [93.191.26.13](https://www.virustotal.com/gui/ip-address/93.191.26.13)
* [212.219.58.218](https://www.virustotal.com/gui/ip-address/212.219.58.218)
* [212.219.58.223](https://www.virustotal.com/gui/ip-address/212.219.58.223)

---

## IV. Key Threats Identified

### High / Critical Severity Threats

#### 1. Malicious Binary Payload Execution & Network Communication
* **File Identifier**: [D:\auto_black_abuse\resources\unzipped\20260731_013753_2026-07-28\1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32.exe (1d9bbba8601d...)](https://www.virustotal.com/gui/file/1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32)
* **Detection Score**: **54/76 Security Vendors Flagged as Malicious**
* **Associated Domain**: [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk)
* **Risk Breakdown**: Over 70% of threat detection engines recognize this file as an active threat. The binary initiates outgoing network connections directly targeting [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk). This suggests that adversaries are either hosting malware control interfaces on educational infrastructure or employing client-side binaries that utilize institutional endpoints for exfiltration or staging secondary payloads.

---

## V. Undetected/Benign Observations

### Benign File Telemetry
* **Document Name**: [USP College Safeguarding Introdution  2024 25 .pdf (72c3dbb32f66...)](https://www.virustotal.com/gui/file/72c3dbb32f66b37f383e4ba6c8267a0109ecbf7434602d879b20f9888660086d)
* **Verdict**: 0/78 Malicious (Clean)
* **Analysis**: Legitimate administrative and policy document hosted on institutional servers. Serves as a baseline for valid HTTP payload communications originating from [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk).

### Target Domain Evaluation (All Undetected)

All target primary domains returned a vendor verdict of **0/91 (UNDETECTED / Severity NONE)**, indicating the DNS roots themselves are not currently flagged on global threat blocklists. However, extensive attack surface analysis reveals significant legacy infrastructure and sensitive portal exposure across subdomains:

| Target Domain | Resolved IPs | Key Exposed Subdomains & Interfaces |
| :--- | :--- | :--- |
| [itec.ac.uk](https://www.virustotal.com/gui/domain/itec.ac.uk) | [194.164.125.39](https://www.virustotal.com/gui/ip-address/194.164.125.39), [212.219.58.206](https://www.virustotal.com/gui/ip-address/212.219.58.206) | [email.itec.ac.uk](https://www.virustotal.com/gui/domain/email.itec.ac.uk), [www.itec.ac.uk](https://www.virustotal.com/gui/domain/www.itec.ac.uk) |
| [ncb.ac.uk](https://www.virustotal.com/gui/domain/ncb.ac.uk) | [212.219.58.220](https://www.virustotal.com/gui/ip-address/212.219.58.220) | [www.ncb.ac.uk](https://www.virustotal.com/gui/domain/www.ncb.ac.uk) |
| [new-campus-basildon.ac.uk](https://www.virustotal.com/gui/domain/new-campus-basildon.ac.uk) | N/A | [www.new-campus-basildon.ac.uk](https://www.virustotal.com/gui/domain/www.new-campus-basildon.ac.uk) |
| [newbasildon.ac.uk](https://www.virustotal.com/gui/domain/newbasildon.ac.uk) | [212.219.58.220](https://www.virustotal.com/gui/ip-address/212.219.58.220) | Legacy redirect endpoints |
| [newcampusbasildon.ac.uk](https://www.virustotal.com/gui/domain/newcampusbasildon.ac.uk) | [212.219.58.220](https://www.virustotal.com/gui/ip-address/212.219.58.220) | [www.newcampusbasildon.ac.uk](https://www.virustotal.com/gui/domain/www.newcampusbasildon.ac.uk) |
| [palmers.ac.uk](https://www.virustotal.com/gui/domain/palmers.ac.uk) | [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170), [193.63.86.35](https://www.virustotal.com/gui/ip-address/193.63.86.35), [93.191.26.13](https://www.virustotal.com/gui/ip-address/93.191.26.13) | High exposure: [adfs.palmers.ac.uk](https://www.virustotal.com/gui/domain/adfs.palmers.ac.uk), [idp.palmers.ac.uk](https://www.virustotal.com/gui/domain/idp.palmers.ac.uk), [gw.palmers.ac.uk](https://www.virustotal.com/gui/domain/gw.palmers.ac.uk), [moodle.palmers.ac.uk](https://www.virustotal.com/gui/domain/moodle.palmers.ac.uk) |
| [seevic-college.ac.uk](https://www.virustotal.com/gui/domain/seevic-college.ac.uk) | [212.219.58.218](https://www.virustotal.com/gui/ip-address/212.219.58.218) | High exposure: [vpn.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/vpn.seevic-college.ac.uk), [owncloud.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/owncloud.seevic-college.ac.uk), [exchange.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/exchange.seevic-college.ac.uk) |
| [spcollege.ac.uk](https://www.virustotal.com/gui/domain/spcollege.ac.uk) | [212.219.58.223](https://www.virustotal.com/gui/ip-address/212.219.58.223) | Core routing IP |
| [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk) | [77.68.76.87](https://www.virustotal.com/gui/ip-address/77.68.76.87), [212.219.58.249](https://www.virustotal.com/gui/ip-address/212.219.58.249) | High exposure: [autodiscover.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.uspcollege.ac.uk), [intranet.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.uspcollege.ac.uk), [email.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/email.uspcollege.ac.uk) |

### Key Risk Assessment of Undetected Domain Surface
Although clean from active reputation blocks, subdomains such as [vpn.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/vpn.seevic-college.ac.uk), [owncloud.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/owncloud.seevic-college.ac.uk), and [adfs.palmers.ac.uk](https://www.virustotal.com/gui/domain/adfs.palmers.ac.uk) represent high-value targets for credential harvesting, initial access brokers, and persistence. Decommissioning legacy subdomains that are no longer operational will significantly shrink the available attack surface across the broader educational network.

---

## Target (DOMAIN): [itec.ac.uk](https://www.virustotal.com/gui/domain/itec.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.itec.ac.uk/](https://www.virustotal.com/gui/url/7b609a55bf86ea40f814f52b0de72ce697295d96356fd9ec60ea8468cab0e42d) *(Verdict: 0/97 malicious)*
  - [http://itec.ac.uk/](https://www.virustotal.com/gui/url/5846387694092933f4c2e74d65cf92159fa0931f1ef4586e4ede6ee43a6143a7) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [194.164.125.39](https://www.virustotal.com/gui/ip-address/194.164.125.39) *(Date: 2025-03-10)*
  - [212.219.58.206](https://www.virustotal.com/gui/ip-address/212.219.58.206) *(Date: 2019-10-24)*
- **Subdomains**:
  - [email.itec.ac.uk](https://www.virustotal.com/gui/domain/email.itec.ac.uk)
  - [www.itec.ac.uk](https://www.virustotal.com/gui/domain/www.itec.ac.uk)
---
## Target (DOMAIN): [ncb.ac.uk](https://www.virustotal.com/gui/domain/ncb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.58.220](https://www.virustotal.com/gui/ip-address/212.219.58.220) *(Date: 2019-10-25)*
- **Subdomains**:
  - [www.ncb.ac.uk](https://www.virustotal.com/gui/domain/www.ncb.ac.uk)
---
## Target (DOMAIN): [new-campus-basildon.ac.uk](https://www.virustotal.com/gui/domain/new-campus-basildon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.new-campus-basildon.ac.uk](https://www.virustotal.com/gui/domain/www.new-campus-basildon.ac.uk)
---
## Target (DOMAIN): [newbasildon.ac.uk](https://www.virustotal.com/gui/domain/newbasildon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.58.220](https://www.virustotal.com/gui/ip-address/212.219.58.220) *(Date: 2019-11-29)*
---
## Target (DOMAIN): [newcampusbasildon.ac.uk](https://www.virustotal.com/gui/domain/newcampusbasildon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.58.220](https://www.virustotal.com/gui/ip-address/212.219.58.220) *(Date: 2015-08-08)*
- **Subdomains**:
  - [www.newcampusbasildon.ac.uk](https://www.virustotal.com/gui/domain/www.newcampusbasildon.ac.uk)
---
## Target (DOMAIN): [palmers.ac.uk](https://www.virustotal.com/gui/domain/palmers.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://learner.palmers.ac.uk/](https://www.virustotal.com/gui/url/650b8a12d1e8cb08bbc779c1d624bbb75332f6f1569248ccc3c057402359acea) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-10-25)*
  - [193.63.86.35](https://www.virustotal.com/gui/ip-address/193.63.86.35) *(Date: 2019-10-25)*
  - [93.191.26.13](https://www.virustotal.com/gui/ip-address/93.191.26.13) *(Date: 2014-03-21)*
- **Subdomains**:
  - [idp.palmers.ac.uk](https://www.virustotal.com/gui/domain/idp.palmers.ac.uk)
  - [gw.palmers.ac.uk](https://www.virustotal.com/gui/domain/gw.palmers.ac.uk)
  - [internal.palmers.ac.uk](https://www.virustotal.com/gui/domain/internal.palmers.ac.uk)
  - [sophos.palmers.ac.uk](https://www.virustotal.com/gui/domain/sophos.palmers.ac.uk)
  - [ns1.palmers.ac.uk](https://www.virustotal.com/gui/domain/ns1.palmers.ac.uk)
  - [adfs.palmers.ac.uk](https://www.virustotal.com/gui/domain/adfs.palmers.ac.uk)
  - [desktop.palmers.ac.uk](https://www.virustotal.com/gui/domain/desktop.palmers.ac.uk)
  - [eros.palmers.ac.uk](https://www.virustotal.com/gui/domain/eros.palmers.ac.uk)
  - [etracker.palmers.ac.uk](https://www.virustotal.com/gui/domain/etracker.palmers.ac.uk)
  - [intra.palmers.ac.uk](https://www.virustotal.com/gui/domain/intra.palmers.ac.uk)
  - [intranet.palmers.ac.uk](https://www.virustotal.com/gui/domain/intranet.palmers.ac.uk)
  - [learner.palmers.ac.uk](https://www.virustotal.com/gui/domain/learner.palmers.ac.uk)
  - [moodle.palmers.ac.uk](https://www.virustotal.com/gui/domain/moodle.palmers.ac.uk)
  - [parents.palmers.ac.uk](https://www.virustotal.com/gui/domain/parents.palmers.ac.uk)
  - [portal.palmers.ac.uk](https://www.virustotal.com/gui/domain/portal.palmers.ac.uk)
---
## Target (DOMAIN): [seevic-college.ac.uk](https://www.virustotal.com/gui/domain/seevic-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.58.218](https://www.virustotal.com/gui/ip-address/212.219.58.218) *(Date: 2019-12-04)*
- **Subdomains**:
  - [atlas.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/atlas.seevic-college.ac.uk)
  - [ex16usp.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/ex16usp.seevic-college.ac.uk)
  - [svc1.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/svc1.seevic-college.ac.uk)
  - [helpme.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/helpme.seevic-college.ac.uk)
  - [support.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/support.seevic-college.ac.uk)
  - [compass-pro.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/compass-pro.seevic-college.ac.uk)
  - [vpn.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/vpn.seevic-college.ac.uk)
  - [portal.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/portal.seevic-college.ac.uk)
  - [spm.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/spm.seevic-college.ac.uk)
  - [owncloud.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/owncloud.seevic-college.ac.uk)
  - [scs3.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/scs3.seevic-college.ac.uk)
  - [studentmail.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/studentmail.seevic-college.ac.uk)
  - [exchange.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/exchange.seevic-college.ac.uk)
  - [staff2.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/staff2.seevic-college.ac.uk)
  - [online.seevic-college.ac.uk](https://www.virustotal.com/gui/domain/online.seevic-college.ac.uk)
---
## Target (DOMAIN): [spcollege.ac.uk](https://www.virustotal.com/gui/domain/spcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.58.223](https://www.virustotal.com/gui/ip-address/212.219.58.223) *(Date: 2020-12-02)*
---
## Target (DOMAIN): [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.uspcollege.ac.uk/](https://www.virustotal.com/gui/url/8db7da2e884149314c287e2af6ffbd834aecf161e0886c42e4e636bac29cf75b) *(Verdict: 0/92 malicious)*
  - [http://www.uspcollege.ac.uk/](https://www.virustotal.com/gui/url/40c2d44182abedeb9778faf5f62fdc1673867e94b45c2bc140c7f9fe1b5a099e) *(Verdict: 0/92 malicious)*
  - [http://uspcollege.ac.uk/](https://www.virustotal.com/gui/url/f07d2c9f342903ec828a9471f3b09e345c30c4bd79af492d90d08eb47fc9d6e1) *(Verdict: 0/92 malicious)*
  - [https://uspcollege.ac.uk/](https://www.virustotal.com/gui/url/a539be73fdc0f5f3ccc06ea9b84d8b6d4bcdc436b3078715f66cf6c3a0f59b9e) *(Verdict: 0/92 malicious)*
  - [https://intranet.uspcollege.ac.uk/](https://www.virustotal.com/gui/url/303a8d4d2d1cbc626865922152e19a6cc5315dab7e352e887e0aad4057ce0437) *(Verdict: 0/98 malicious)*
  - [https://cirls.uspcollege.ac.uk/](https://www.virustotal.com/gui/url/a497c717a202551c6a0504ffee9a993ba6d4d5d95da8c6bf34b7a127bd0997ce) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [D:\auto_black_abuse\resources\unzipped\20260731_013753_2026-07-28\1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32.exe (1d9bbba8601d...)](https://www.virustotal.com/gui/file/1d9bbba8601db0ad5ef2a66b75a1a0f1c8f4c4cb01378bce031d360c9c543f32) *(Verdict: 54/76 malicious)*
  - [USP College Safeguarding Introdution  2024 25 .pdf (72c3dbb32f66...)](https://www.virustotal.com/gui/file/72c3dbb32f66b37f383e4ba6c8267a0109ecbf7434602d879b20f9888660086d) *(Verdict: 0/78 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.76.87](https://www.virustotal.com/gui/ip-address/77.68.76.87) *(Date: 2024-09-13)*
  - [212.219.58.249](https://www.virustotal.com/gui/ip-address/212.219.58.249) *(Date: 2019-09-28)*
- **Subdomains**:
  - [knowledgeflow.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.uspcollege.ac.uk)
  - [intranet.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.uspcollege.ac.uk)
  - [usp.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/usp.uspcollege.ac.uk)
  - [uspcollege.ac.uk](https://www.virustotal.com/gui/domain/uspcollege.ac.uk)
  - [onlinecourses.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/onlinecourses.uspcollege.ac.uk)
  - [rems.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/rems.uspcollege.ac.uk)
  - [reports.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/reports.uspcollege.ac.uk)
  - [premises.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/premises.uspcollege.ac.uk)
  - [qoe.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/qoe.uspcollege.ac.uk)
  - [studyonline.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/studyonline.uspcollege.ac.uk)
  - [autodiscover.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.uspcollege.ac.uk)
  - [parentportal.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/parentportal.uspcollege.ac.uk)
  - [cirls.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/cirls.uspcollege.ac.uk)
  - [iag.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/iag.uspcollege.ac.uk)
  - [email.uspcollege.ac.uk](https://www.virustotal.com/gui/domain/email.uspcollege.ac.uk)
---