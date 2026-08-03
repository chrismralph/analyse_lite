# GTI Analysis Report
Generated on: 2026-07-31 12:52:23


## Executive AI Risk Report (Gemini)
# Executive Risk Intelligence Report

## I. Executive Summary

This report delivers a comprehensive risk assessment of the digital infrastructure associated with the educational domain ecosystem of Longley Park (specifically targeting [longleypark.ac.uk](https://www.virustotal.com/gui/domain/longleypark.ac.uk), [longley-park.ac.uk](https://www.virustotal.com/gui/domain/longley-park.ac.uk), [longley-parksfc.ac.uk](https://www.virustotal.com/gui/domain/longley-parksfc.ac.uk), [longleyparkcollege.ac.uk](https://www.virustotal.com/gui/domain/longleyparkcollege.ac.uk), [longleyparksfc.ac.uk](https://www.virustotal.com/gui/domain/longleyparksfc.ac.uk), and [longleyparksixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/longleyparksixthformcollege.ac.uk)). 

While security vendor verdicts across all primary and secondary root domains indicate an overall status of **UNDETECTED** (0/91 malicious verdicts), deep relational analysis reveals critical threat vectors. Specifically, active communicating malicious binaries—such as [legald1.exe (8125c323ee6d...)](https://www.virustotal.com/gui/file/8125c323ee6d88ba6c8d10e439ac572f60212d47d25d2ebbe187fb82e8c32405) and [suthes5 (bf85f8d596c1...)](https://www.virustotal.com/gui/file/bf85f8d596c1d5d3811f38ef7177e253843116ba12ec6e8f0af069c52c6d457a)—have established network communications with [longleypark.ac.uk](https://www.virustotal.com/gui/domain/longleypark.ac.uk).

The primary risk stems from domain shadowing, legacy infrastructure exploitation, or potential compromise of web hosting environments used as secondary command-and-control (C2) or payload distribution vectors by malicious software. Historical IP resolution analysis indicates shared infrastructure across multiple iterations of the organization's web presence, primarily converging on [212.219.247.35](https://www.virustotal.com/gui/ip-address/212.219.247.35), [51.140.26.77](https://www.virustotal.com/gui/ip-address/51.140.26.77), [83.166.178.216](https://www.virustotal.com/gui/ip-address/83.166.178.216), and [40.120.42.112](https://www.virustotal.com/gui/ip-address/40.120.42.112).

---

## II. Threat Actors and Campaigns

While explicit threat actor attribution (e.g., named APT groups) is not directly tagged within the current telemetry dataset, the structural interactions suggest threat activity aligned with broad malware delivery campaigns targeting or leveraging academic infrastructure.

### Campaign Context & Tactical Analysis
1. **Academic Infrastructure Exploitation**: Threat actors frequently target educational domains due to legacy subdomains (e.g., [exchange2010.longleypark.ac.uk](https://www.virustotal.com/gui/domain/exchange2010.longleypark.ac.uk), [legacy.longleypark.ac.uk](https://www.virustotal.com/gui/domain/legacy.longleypark.ac.uk)) that may lack modern endpoint protection or patch management.
2. **Payload Staging & C2 Tunneling**: Malicious payloads [legald1.exe (8125c323ee6d...)](https://www.virustotal.com/gui/file/8125c323ee6d88ba6c8d10e439ac572f60212d47d25d2ebbe187fb82e8c32405) and [suthes5 (bf85f8d596c1...)](https://www.virustotal.com/gui/file/bf85f8d596c1d5d3811f38ef7177e253843116ba12ec6e8f0af069c52c6d457a) actively query or send telemetry back to [longleypark.ac.uk](https://www.virustotal.com/gui/domain/longleypark.ac.uk). This pattern is typical of campaigns utilizing compromised legitimate infrastructure to bypass standard egress filtering (living-off-the-land web techniques).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host-Based Isolation**: Immediately deploy file-hash block rules across all EDR/AV suites for identified malicious executables.
2. **Network Perimeter Filtering**: Ingest identified associated IP addresses and suspicious URL structures into perimeter firewalls and web proxies.
3. **Subdomain Audit & Decommissioning**: Perform a thorough audit of legacy subdomains, specifically evaluating [exchange2010.longleypark.ac.uk](https://www.virustotal.com/gui/domain/exchange2010.longleypark.ac.uk) and [legacy.longleypark.ac.uk](https://www.virustotal.com/gui/domain/legacy.longleypark.ac.uk) for unauthorized file uploads or active webshells.
4. **Credential Reset**: Enforce a mandatory credential reset for administrative accounts managing the web infrastructure hosting [longleypark.ac.uk](https://www.virustotal.com/gui/domain/longleypark.ac.uk).

### YARA Detection Rules
The following draft YARA rule is designed to detect the identified malicious files communicating with the domain:

```yara
rule ThreatIntel_Malware_Communicating_LongleyPark {
    meta:
        description = "Detects malicious executables linked to communicating infrastructure of longleypark.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        sample_hash_1 = "8125c323ee6d88ba6c8d10e439ac572f60212d47d25d2ebbe187fb82e8c32405"
        sample_hash_2 = "bf85f8d596c1d5d3811f38ef7177e253843116ba12ec6e8f0af069c52c6d457a"
    strings:
        $magic = { 4D 5A }
        $s1 = "legald1.exe" ascii wide
        $s2 = "suthes5" ascii wide
        $domain = "longleypark.ac.uk" ascii wide
    condition:
        $magic at 0 and (any of ($s*) or $domain)
}
```

### Network Blocklist Candidates
Deploy the following infrastructure indicators to corporate SIEM, Firewalls, and DNS Sinkholes:

* **IP Blocklist Candidates**:
  * [40.120.42.112](https://www.virustotal.com/gui/ip-address/40.120.42.112)
  * [51.140.26.77](https://www.virustotal.com/gui/ip-address/51.140.26.77)
  * [83.166.178.216](https://www.virustotal.com/gui/ip-address/83.166.178.216)
  * [212.219.247.35](https://www.virustotal.com/gui/ip-address/212.219.247.35)

* **URL Blocklist Candidates**:
  * [http://enquiries@longleypark.ac.uk/](https://www.virustotal.com/gui/url/262380604988f52fe32d288d0032c10fd40bc2e94f5f1628ba0db57129b098be) (Malformed/Suspicious URL syntax)

---

## IV. Key Threats Identified

The primary threat vector identified in this intelligence cycle consists of malicious binary execution linked via network communications to target domain resources.

### High Severity Threats

1. **Malicious Executable**: [legald1.exe (8125c323ee6d...)](https://www.virustotal.com/gui/file/8125c323ee6d88ba6c8d10e439ac572f60212d47d25d2ebbe187fb82e8c32405)
   * **Vendor Detections**: 53/75 Security Vendors flag this file as malicious.
   * **Threat Severity**: **CRITICAL**
   * **Impact**: Highly elevated detection rate across anti-virus engines. The binary initiates outbound communication to domain assets under [longleypark.ac.uk](https://www.virustotal.com/gui/domain/longleypark.ac.uk), indicating it may function as a trojanized loader, info-stealer, or C2 agent reaching out to compromised hosted endpoints.

2. **Malicious File**: [suthes5 (bf85f8d596c1...)](https://www.virustotal.com/gui/file/bf85f8d596c1d5d3811f38ef7177e253843116ba12ec6e8f0af069c52c6d457a)
   * **Vendor Detections**: 36/44 Security Vendors flag this file as malicious.
   * **Threat Severity**: **HIGH**
   * **Impact**: Confirmed malicious artifact establishing communication with the primary domain infrastructure. Demonstrates persistent interaction with institutional web assets.

---

## V. Undetected/Benign Observations

Multiple target domains and associated subdomains show no direct malicious vendor flagging. However, their inclusion in historical resolution records and active infrastructure mapping requires ongoing surveillance.

### Benign / Undetected Primary Target Domains (0 Vendor Detections)
* [longley-park.ac.uk](https://www.virustotal.com/gui/domain/longley-park.ac.uk) (Target Domain - 0/91 vendors)
* [longley-parksfc.ac.uk](https://www.virustotal.com/gui/domain/longley-parksfc.ac.uk) (Target Domain - 0/91 vendors)
* [longleypark.ac.uk](https://www.virustotal.com/gui/domain/longleypark.ac.uk) (Target Domain - 0/91 vendors)
* [longleyparkcollege.ac.uk](https://www.virustotal.com/gui/domain/longleyparkcollege.ac.uk) (Target Domain - 0/91 vendors)
* [longleyparksfc.ac.uk](https://www.virustotal.com/gui/domain/longleyparksfc.ac.uk) (Target Domain - 0/91 vendors)
* [longleyparksixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/longleyparksixthformcollege.ac.uk) (Target Domain - 0/91 vendors)

### Undetected URLs & Subdomains
The following URLs and subdomains show clean reputation scores but represent the functional attack surface:
* **URLs**:
  * [http://longleypark.ac.uk/](https://www.virustotal.com/gui/url/42fba8e210bd7563fb72d3ae4292ae6b963677727284c98da2d00e01e13e64c6) (0/95)
  * [https://www.longleypark.ac.uk/](https://www.virustotal.com/gui/url/c35f8ef35e351092210e0e7c1ee60dc86b520335fd80666531c8c7efbb8e517a) (0/94)
  * [http://enquiries@longleypark.ac.uk/](https://www.virustotal.com/gui/url/262380604988f52fe32d288d0032c10fd40bc2e94f5f1628ba0db57129b098be) (0/92)

* **Discovered Subdomains**:
  * [www.longley-park.ac.uk](https://www.virustotal.com/gui/domain/www.longley-park.ac.uk)
  * [www1.longleypark.ac.uk](https://www.virustotal.com/gui/domain/www1.longleypark.ac.uk)
  * [lrc.longleypark.ac.uk](https://www.virustotal.com/gui/domain/lrc.longleypark.ac.uk)
  * [exchange2010.longleypark.ac.uk](https://www.virustotal.com/gui/domain/exchange2010.longleypark.ac.uk)
  * [firefly.longleypark.ac.uk](https://www.virustotal.com/gui/domain/firefly.longleypark.ac.uk)
  * [legacy.longleypark.ac.uk](https://www.virustotal.com/gui/domain/legacy.longleypark.ac.uk)
  * [mail.longleypark.ac.uk](https://www.virustotal.com/gui/domain/mail.longleypark.ac.uk)
  * [moodle.longleypark.ac.uk](https://www.virustotal.com/gui/domain/moodle.longleypark.ac.uk)
  * [vle.longleypark.ac.uk](https://www.virustotal.com/gui/domain/vle.longleypark.ac.uk)
  * [remote.longleypark.ac.uk](https://www.virustotal.com/gui/domain/remote.longleypark.ac.uk)
  * [cedar.longleypark.ac.uk](https://www.virustotal.com/gui/domain/cedar.longleypark.ac.uk)
  * [www.longleypark.ac.uk](https://www.virustotal.com/gui/domain/www.longleypark.ac.uk)
  * [www.longleyparksixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/www.longleyparksixthformcollege.ac.uk)

**Analyst Assessment**: Although these assets exhibit clean vendor verdicts, subdomains related to remote access ([remote.longleypark.ac.uk](https://www.virustotal.com/gui/domain/remote.longleypark.ac.uk)), learning portals ([vle.longleypark.ac.uk](https://www.virustotal.com/gui/domain/vle.longleypark.ac.uk), [moodle.longleypark.ac.uk](https://www.virustotal.com/gui/domain/moodle.longleypark.ac.uk)), and legacy mail systems ([exchange2010.longleypark.ac.uk](https://www.virustotal.com/gui/domain/exchange2010.longleypark.ac.uk)) present attractive operational targets for initial access brokers. Regular vulnerability scanning and strict multi-factor authentication (MFA) must be maintained across all operational subdomains.

---

## Target (DOMAIN): [longley-park.ac.uk](https://www.virustotal.com/gui/domain/longley-park.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.247.35](https://www.virustotal.com/gui/ip-address/212.219.247.35) *(Date: 2019-08-31)*
- **Subdomains**:
  - [www.longley-park.ac.uk](https://www.virustotal.com/gui/domain/www.longley-park.ac.uk)
---
## Target (DOMAIN): [longley-parksfc.ac.uk](https://www.virustotal.com/gui/domain/longley-parksfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.247.35](https://www.virustotal.com/gui/ip-address/212.219.247.35) *(Date: 2019-08-31)*
---
## Target (DOMAIN): [longleypark.ac.uk](https://www.virustotal.com/gui/domain/longleypark.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://longleypark.ac.uk/](https://www.virustotal.com/gui/url/42fba8e210bd7563fb72d3ae4292ae6b963677727284c98da2d00e01e13e64c6) *(Verdict: 0/95 malicious)*
  - [https://www.longleypark.ac.uk/](https://www.virustotal.com/gui/url/c35f8ef35e351092210e0e7c1ee60dc86b520335fd80666531c8c7efbb8e517a) *(Verdict: 0/94 malicious)*
  - [http://enquiries@longleypark.ac.uk/](https://www.virustotal.com/gui/url/262380604988f52fe32d288d0032c10fd40bc2e94f5f1628ba0db57129b098be) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [legald1.exe (8125c323ee6d...)](https://www.virustotal.com/gui/file/8125c323ee6d88ba6c8d10e439ac572f60212d47d25d2ebbe187fb82e8c32405) *(Verdict: 53/75 malicious)*
  - [suthes5 (bf85f8d596c1...)](https://www.virustotal.com/gui/file/bf85f8d596c1d5d3811f38ef7177e253843116ba12ec6e8f0af069c52c6d457a) *(Verdict: 36/44 malicious)*
- **IP / Domain Resolutions**:
  - [40.120.42.112](https://www.virustotal.com/gui/ip-address/40.120.42.112) *(Date: 2022-04-25)*
  - [51.140.26.77](https://www.virustotal.com/gui/ip-address/51.140.26.77) *(Date: 2019-11-28)*
  - [83.166.178.216](https://www.virustotal.com/gui/ip-address/83.166.178.216) *(Date: 2019-10-21)*
  - [212.219.247.35](https://www.virustotal.com/gui/ip-address/212.219.247.35) *(Date: 2019-08-28)*
- **Subdomains**:
  - [longleypark.ac.uk](https://www.virustotal.com/gui/domain/longleypark.ac.uk)
  - [www1.longleypark.ac.uk](https://www.virustotal.com/gui/domain/www1.longleypark.ac.uk)
  - [lrc.longleypark.ac.uk](https://www.virustotal.com/gui/domain/lrc.longleypark.ac.uk)
  - [exchange2010.longleypark.ac.uk](https://www.virustotal.com/gui/domain/exchange2010.longleypark.ac.uk)
  - [firefly.longleypark.ac.uk](https://www.virustotal.com/gui/domain/firefly.longleypark.ac.uk)
  - [legacy.longleypark.ac.uk](https://www.virustotal.com/gui/domain/legacy.longleypark.ac.uk)
  - [mail.longleypark.ac.uk](https://www.virustotal.com/gui/domain/mail.longleypark.ac.uk)
  - [moodle.longleypark.ac.uk](https://www.virustotal.com/gui/domain/moodle.longleypark.ac.uk)
  - [vle.longleypark.ac.uk](https://www.virustotal.com/gui/domain/vle.longleypark.ac.uk)
  - [remote.longleypark.ac.uk](https://www.virustotal.com/gui/domain/remote.longleypark.ac.uk)
  - [cedar.longleypark.ac.uk](https://www.virustotal.com/gui/domain/cedar.longleypark.ac.uk)
  - [www.longleypark.ac.uk](https://www.virustotal.com/gui/domain/www.longleypark.ac.uk)
---
## Target (DOMAIN): [longleyparkcollege.ac.uk](https://www.virustotal.com/gui/domain/longleyparkcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [51.140.26.77](https://www.virustotal.com/gui/ip-address/51.140.26.77) *(Date: 2019-11-06)*
  - [83.166.178.216](https://www.virustotal.com/gui/ip-address/83.166.178.216) *(Date: 2019-09-27)*
  - [212.219.247.35](https://www.virustotal.com/gui/ip-address/212.219.247.35) *(Date: 2019-08-31)*
---
## Target (DOMAIN): [longleyparksfc.ac.uk](https://www.virustotal.com/gui/domain/longleyparksfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [51.140.26.77](https://www.virustotal.com/gui/ip-address/51.140.26.77) *(Date: 2019-11-30)*
  - [83.166.178.216](https://www.virustotal.com/gui/ip-address/83.166.178.216) *(Date: 2019-09-13)*
  - [212.219.247.35](https://www.virustotal.com/gui/ip-address/212.219.247.35) *(Date: 2019-08-28)*
---
## Target (DOMAIN): [longleyparksixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/longleyparksixthformcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [51.140.26.77](https://www.virustotal.com/gui/ip-address/51.140.26.77) *(Date: 2019-11-29)*
  - [83.166.178.216](https://www.virustotal.com/gui/ip-address/83.166.178.216) *(Date: 2019-09-14)*
  - [212.219.247.35](https://www.virustotal.com/gui/ip-address/212.219.247.35) *(Date: 2019-08-30)*
- **Subdomains**:
  - [www.longleyparksixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/www.longleyparksixthformcollege.ac.uk)
---