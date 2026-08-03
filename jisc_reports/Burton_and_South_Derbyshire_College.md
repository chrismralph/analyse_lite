# GTI Analysis Report
Generated on: 2026-07-31 12:55:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Domain Infrastructure Threat Intelligence Analysis

**Date**: July 31, 2026  
**Target Sector**: Higher Education / Academic Infrastructure  
**Primary Focus**: Burton and South Derbyshire College Domain Ecosystem  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across five primary domain targets and associated web infrastructure linked to Burton and South Derbyshire College:

* [bsdc.ac.uk](https://www.virustotal.com/gui/domain/bsdc.ac.uk)
* [burton-college.ac.uk](https://www.virustotal.com/gui/domain/burton-college.ac.uk)
* [burton-southderbyshirecollege.ac.uk](https://www.virustotal.com/gui/domain/burton-southderbyshirecollege.ac.uk)
* [burton.ac.uk](https://www.virustotal.com/gui/domain/burton.ac.uk)
* [burtonandsouthderbyshirecollege.ac.uk](https://www.virustotal.com/gui/domain/burtonandsouthderbyshirecollege.ac.uk)

### Key Findings & Security Posture
* **Vendor Consensus**: **0/91 security vendors** flagged any of the primary domains as malicious. All evaluated targets maintain an assessment verdict of **UNDETECTED** with a **NONE** threat severity rating.
* **Malicious Files & Payload Analysis**: No malicious payloads, binary executables, or malicious file hashes were identified within the evaluated dataset.
* **Infrastructure & Connectivity Analysis**: Across all associated URLs—including [https://www.bsdc.ac.uk/](https://www.virustotal.com/gui/url/e5133214ea9f5ea9dad719dc31525d2326635711a1df9a0503940d586011c668), [http://bsdc.ac.uk/index.php?itemid=634](https://www.virustotal.com/gui/url/0e3cbc7baf29c38be60051ca4071f6c6b02adabc752aca12fc530a13b1978ecc), [https://resources.bsdc.ac.uk/](https://www.virustotal.com/gui/url/bdc295b1dad0af1b69e0ce8456e2627d94ed77adb8458af37c47faa00ed625a7), and [http://burton.ac.uk/](https://www.virustotal.com/gui/url/8cc8ee4be23bfa2d2133002fafefef4cc24bd59502704be4b9b0e7518a53ca61)—vendor detection rates remained uniformly clean (0/87 to 0/97).
* **Attack Surface Risk**: While active threat activity is absent, the infrastructure footprint presents informational exposure risks. Public DNS records expose explicit internal database naming schemes (e.g., [ebsonewebservrest-livesql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservrest-livesql.bsdc.ac.uk), [ebsontrackprospect-livesql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-livesql.bsdc.ac.uk)), identity endpoints ([adfs.bsdc.ac.uk](https://www.virustotal.com/gui/domain/adfs.bsdc.ac.uk)), and remote access gateways ([vpn.bsdc.ac.uk](https://www.virustotal.com/gui/domain/vpn.bsdc.ac.uk)), which require strict access controls and continuous exposure monitoring.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
* **Identified Actors**: **None.** 
* **Deep Analysis**: No threat actors (APT groups, financially motivated cybercrime collectives, or initial access brokers) were detected interacting with or abusing this infrastructure in the provided telemetry. The absence of malicious indicators (IOCs) or malicious file hashes confirms that these domain assets are currently not associated with known adversary infrastructure or active threat campaigns.

### Campaign Tracking
* **Identified Campaigns**: **None.**
* **Contextual Overview**: Higher education institutions are frequently targeted for credential harvesting, phishing, and ransomware deployments. However, telemetry reveals zero active phishing campaigns, typosquatting vectors, or malicious redirect chains operating on or targeting [bsdc.ac.uk](https://www.virustotal.com/gui/domain/bsdc.ac.uk) or its legacy aliases ([burton-college.ac.uk](https://www.virustotal.com/gui/domain/burton-college.ac.uk), [burton.ac.uk](https://www.virustotal.com/gui/domain/burton.ac.uk)).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Obfuscate and Restrict External DNS Mapping**:
   * Internal database services, such as [ebsonewebservrest-livesql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservrest-livesql.bsdc.ac.uk), [ebsontrackprospect-testsql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-testsql.bsdc.ac.uk), and [ebsontrackprospect-livesql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-livesql.bsdc.ac.uk), reveal specific software dependencies (EBS On Track / SQL). Restrict these hostname resolutions to internal DNS resolvers or implement Split-Brain DNS so external threat actors cannot map internal database architectures.

2. **Fortify Remote Access & Authentication Gateways**:
   * Enforce Multi-Factor Authentication (MFA) and conditional access policies on identity portals, specifically [adfs.bsdc.ac.uk](https://www.virustotal.com/gui/domain/adfs.bsdc.ac.uk), [passport.burton-college.ac.uk](https://www.virustotal.com/gui/domain/passport.burton-college.ac.uk), and [vpn.bsdc.ac.uk](https://www.virustotal.com/gui/domain/vpn.bsdc.ac.uk). Ensure these gateways are patched against active remote code execution (RCE) and authentication-bypass vulnerabilities.

3. **Audit Historical IP Resolutions**:
   * Audit legacy and active hosting environments at IP addresses [85.92.72.111](https://www.virustotal.com/gui/ip-address/85.92.72.111), [213.205.148.61](https://www.virustotal.com/gui/ip-address/213.205.148.61), and [194.81.42.53](https://www.virustotal.com/gui/ip-address/194.81.42.53) to ensure open ports are minimized and web application firewalls (WAF) are operational.

### Draft YARA Rule
Although no malicious files were identified in this dataset, proactive YARA rules should be deployed to monitor web servers hosting sensitive institutional portals (e.g., IIS / ASP.NET / PHP environments) for web shell uploads or unauthorized execution vectors:

```yara
rule WebShell_Generic_Academic_Portal_Hunter {
    meta:
        author = "Senior CTI Analyst"
        description = "Detects generic web shell payloads targeting exposed academic web endpoints and portal servers"
        date = "2026-07-31"
        severity = "High"
        reference = "Internal Operational Baseline"
    strings:
        $cmd1 = "cmd.exe /c" ascii wide nocase
        $cmd2 = "/bin/bash" ascii wide nocase
        $php1 = "eval(base64_decode(" ascii wide nocase
        $php2 = "system($_POST[" ascii wide nocase
        $asp1 = "Server.CreateObject(\"WSCRIPT.SHELL\")" ascii wide nocase
        $asp2 = "Request.Form(\"cmd\")" ascii wide nocase
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x666D743F) and (any of ($cmd*) or any of ($php*) or any of ($asp*))
}
```

### Network Monitoring & Blocklist Candidates

#### Historical IP Addresses (For SOC Monitoring & Ingress Traffic Inspection)
* [85.92.72.111](https://www.virustotal.com/gui/ip-address/85.92.72.111) *(Active Resolution Date: 2024-02-06)*
* [213.205.148.61](https://www.virustotal.com/gui/ip-address/213.205.148.61) *(Historical Resolution Dates: 2019-12-05, 2021-04-22)*
* [194.81.42.53](https://www.virustotal.com/gui/ip-address/194.81.42.53) *(Historical Resolution Date: 2015-10-18)*

#### Domain Entities under Organizational Control (Audit for DNS Hijacking & Typosquatting Monitoring)
* [bsdc.ac.uk](https://www.virustotal.com/gui/domain/bsdc.ac.uk)
* [burton-college.ac.uk](https://www.virustotal.com/gui/domain/burton-college.ac.uk)
* [burton-southderbyshirecollege.ac.uk](https://www.virustotal.com/gui/domain/burton-southderbyshirecollege.ac.uk)
* [burton.ac.uk](https://www.virustotal.com/gui/domain/burton.ac.uk)
* [burtonandsouthderbyshirecollege.ac.uk](https://www.virustotal.com/gui/domain/burtonandsouthderbyshirecollege.ac.uk)

---

## IV. Key Threats Identified

### High / Critical Severity Threats
* **None Detected**: Zero malicious files, malicious network IOCs, or compromised URLs were identified in the telemetry.

### Medium Severity Exposure (Attack Surface Exposure Analysis)
While no threat execution was observed, the following subdomains introduce structural attack surface risks if left unmonitored:

1. **Exposed Database Identifiers**:
   * Subdomains [ebsonewebservrest-livesql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservrest-livesql.bsdc.ac.uk), [ebsontrackprospect-testsql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-testsql.bsdc.ac.uk), and [ebsontrackprospect-livesql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-livesql.bsdc.ac.uk) advertise direct access or REST interfaces to core SQL backends. If these services are directly exposed to the internet without WAF protection, they present prime targets for automated SQL injection (SQLi) scanners.

2. **Authentication Gateways**:
   * Services hosted at [adfs.bsdc.ac.uk](https://www.virustotal.com/gui/domain/adfs.bsdc.ac.uk) (Active Directory Federation Services), [passport.burton-college.ac.uk](https://www.virustotal.com/gui/domain/passport.burton-college.ac.uk), and [vpn.bsdc.ac.uk](https://www.virustotal.com/gui/domain/vpn.bsdc.ac.uk) represent high-value targets for credential stuffing, password spraying, and adversary-in-the-middle (AiTM) phishing frameworks.

3. **Domain Name System (DNS) Redundancy**:
   * Secondary DNS servers, including [bcdns02.bsdc.ac.uk](https://www.virustotal.com/gui/domain/bcdns02.bsdc.ac.uk), [cadns02.burton-college.ac.uk](https://www.virustotal.com/gui/domain/cadns02.burton-college.ac.uk), [dns1.burton-college.ac.uk](https://www.virustotal.com/gui/domain/dns1.burton-college.ac.uk), [dns2.burton-college.ac.uk](https://www.virustotal.com/gui/domain/dns2.burton-college.ac.uk), [bsdcdns03.burton-college.ac.uk](https://www.virustotal.com/gui/domain/bsdcdns03.burton-college.ac.uk), and [bsdcdns02.burton-college.ac.uk](https://www.virustotal.com/gui/domain/bsdcdns02.burton-college.ac.uk), must be regularly audited to prevent DNS zone transfer vulnerabilities and cache poisoning exploits.

---

## V. Undetected/Benign Observations

### Analysis of Undetected Domain Endpoints
All target domains were scanned across 91 industry-standard security vendors (e.g., Kaspersky, CrowdStrike, Palo Alto Networks, Fortinet) with a 100% clean verdict:

* **[bsdc.ac.uk](https://www.virustotal.com/gui/domain/bsdc.ac.uk)**: Primary operational web domain. Verdict: 0/91.
* **[burton-college.ac.uk](https://www.virustotal.com/gui/domain/burton-college.ac.uk)**: Secondary institutional domain. Verdict: 0/91.
* **[burton-southderbyshirecollege.ac.uk](https://www.virustotal.com/gui/domain/burton-southderbyshirecollege.ac.uk)**: Legacy domain pointer. Verdict: 0/91.
* **[burton.ac.uk](https://www.virustotal.com/gui/domain/burton.ac.uk)**: Shortened academic domain name. Verdict: 0/91.
* **[burtonandsouthderbyshirecollege.ac.uk](https://www.virustotal.com/gui/domain/burtonandsouthderbyshirecollege.ac.uk)**: Full name domain redirect/alias. Verdict: 0/91.

### Associated URL Integrity
All associated operational URLs exhibit benign behavior and serve legitimate organizational functions:

* **Main Portals**: [https://www.bsdc.ac.uk/](https://www.virustotal.com/gui/url/e5133214ea9f5ea9dad719dc31525d2326635711a1df9a0503940d586011c668), [https://bsdc.ac.uk/](https://www.virustotal.com/gui/url/689c75cfc14eb1ffa1a45a83c09a638321af7d9c22b8eeb05e748afb7cbb7488), [http://www.bsdc.ac.uk/](https://www.virustotal.com/gui/url/20d68da40dd5d7b624138a98bf4595fcac6c331220214d2d1f791c4813f262be), and [http://bsdc.ac.uk/](https://www.virustotal.com/gui/url/0313a786acaab1bcd2bd9d00b647c82991c8de026185b7edb5fce6d00471fb85) (Verdicts: 0/92 to 0/95).
* **Specific Academic Endpoints**:
  * [http://bsdc.ac.uk/index.php?itemid=634](https://www.virustotal.com/gui/url/0e3cbc7baf29c38be60051ca4071f6c6b02adabc752aca12fc530a13b1978ecc) (Verdict: 0/92) – Content management resource ID.
  * [https://resources.bsdc.ac.uk/](https://www.virustotal.com/gui/url/bdc295b1dad0af1b69e0ce8456e2627d94ed77adb8458af37c47faa00ed625a7) (Verdict: 0/92) – Operational resource endpoint.
  * [https://admissions.bsdc.ac.uk/](https://www.virustotal.com/gui/url/3171c70f57d411581da09e375b1f80d84323f341da261b6e60523d4c2229055e) (Verdict: 0/97) – Student application portal.
  * [https://registers.bsdc.ac.uk/](https://www.virustotal.com/gui/url/740c587074e9fe4d846cad269eedde2b24fbc9092f5f9c231d5c081a7c009e3b) (Verdict: 0/97) – Academic attendance system.
  * [http://burton.ac.uk/](https://www.virustotal.com/gui/url/8cc8ee4be23bfa2d2133002fafefef4cc24bd59502704be4b9b0e7518a53ca61) (Verdict: 0/87) – Secondary homepage endpoint.

### Internal Administrative & Student Service Subdomains
The analysis identified several subdomains that host core educational platforms. None exhibit malicious indicators:

* **Student & Academic Platforms**: [coursefinder.bsdc.ac.uk](https://www.virustotal.com/gui/domain/coursefinder.bsdc.ac.uk), [ilp.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ilp.bsdc.ac.uk) (Individual Learning Plan portal), [intranet.bsdc.ac.uk](https://www.virustotal.com/gui/domain/intranet.bsdc.ac.uk), [disclaimer.bsdc.ac.uk](https://www.virustotal.com/gui/domain/disclaimer.bsdc.ac.uk), [library.burton-college.ac.uk](https://www.virustotal.com/gui/domain/library.burton-college.ac.uk), and [www.burtonandsouthderbyshirecollege.ac.uk](https://www.virustotal.com/gui/domain/www.burtonandsouthderbyshirecollege.ac.uk).
* **Operational Infrastructure**: [relay.bsdc.ac.uk](https://www.virustotal.com/gui/domain/relay.bsdc.ac.uk) (Mail relay host), [ebsontrackprospect-live.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-live.bsdc.ac.uk), [registers.bsdc.ac.uk](https://www.virustotal.com/gui/domain/registers.bsdc.ac.uk), [bsdcdom03.burton-college.ac.uk](https://www.virustotal.com/gui/domain/bsdcdom03.burton-college.ac.uk), [www.burton-college.ac.uk](https://www.virustotal.com/gui/domain/www.burton-college.ac.uk), and [www.burton.ac.uk](https://www.virustotal.com/gui/domain/www.burton.ac.uk).

**Conclusion**: The overall operational environment shows **no active compromise**. Continued success relies on maintaining routine vulnerability management, restricting exposure of internal database subdomains, and enforcing strong authentication across identity and remote access infrastructure.

---

## Target (DOMAIN): [bsdc.ac.uk](https://www.virustotal.com/gui/domain/bsdc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.bsdc.ac.uk/](https://www.virustotal.com/gui/url/e5133214ea9f5ea9dad719dc31525d2326635711a1df9a0503940d586011c668) *(Verdict: 0/92 malicious)*
  - [http://bsdc.ac.uk/index.php?itemid=634](https://www.virustotal.com/gui/url/0e3cbc7baf29c38be60051ca4071f6c6b02adabc752aca12fc530a13b1978ecc) *(Verdict: 0/92 malicious)*
  - [https://resources.bsdc.ac.uk/](https://www.virustotal.com/gui/url/bdc295b1dad0af1b69e0ce8456e2627d94ed77adb8458af37c47faa00ed625a7) *(Verdict: 0/92 malicious)*
  - [https://bsdc.ac.uk/](https://www.virustotal.com/gui/url/689c75cfc14eb1ffa1a45a83c09a638321af7d9c22b8eeb05e748afb7cbb7488) *(Verdict: 0/93 malicious)*
  - [http://www.bsdc.ac.uk/](https://www.virustotal.com/gui/url/20d68da40dd5d7b624138a98bf4595fcac6c331220214d2d1f791c4813f262be) *(Verdict: 0/95 malicious)*
  - [http://bsdc.ac.uk/](https://www.virustotal.com/gui/url/0313a786acaab1bcd2bd9d00b647c82991c8de026185b7edb5fce6d00471fb85) *(Verdict: 0/93 malicious)*
  - [https://admissions.bsdc.ac.uk/](https://www.virustotal.com/gui/url/3171c70f57d411581da09e375b1f80d84323f341da261b6e60523d4c2229055e) *(Verdict: 0/97 malicious)*
  - [https://registers.bsdc.ac.uk/](https://www.virustotal.com/gui/url/740c587074e9fe4d846cad269eedde2b24fbc9092f5f9c231d5c081a7c009e3b) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.111](https://www.virustotal.com/gui/ip-address/85.92.72.111) *(Date: 2024-02-06)*
  - [213.205.148.61](https://www.virustotal.com/gui/ip-address/213.205.148.61) *(Date: 2019-12-05)*
  - [194.81.42.53](https://www.virustotal.com/gui/ip-address/194.81.42.53) *(Date: 2015-10-18)*
- **Subdomains**:
  - [bsdc.ac.uk](https://www.virustotal.com/gui/domain/bsdc.ac.uk)
  - [relay.bsdc.ac.uk](https://www.virustotal.com/gui/domain/relay.bsdc.ac.uk)
  - [ebsonewebservrest-livesql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservrest-livesql.bsdc.ac.uk)
  - [ebsontrackprospect-testsql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-testsql.bsdc.ac.uk)
  - [registers.bsdc.ac.uk](https://www.virustotal.com/gui/domain/registers.bsdc.ac.uk)
  - [ebsontrackprospect-livesql.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-livesql.bsdc.ac.uk)
  - [vpn.bsdc.ac.uk](https://www.virustotal.com/gui/domain/vpn.bsdc.ac.uk)
  - [bcdns02.bsdc.ac.uk](https://www.virustotal.com/gui/domain/bcdns02.bsdc.ac.uk)
  - [ebsontrackprospect-live.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-live.bsdc.ac.uk)
  - [adfs.bsdc.ac.uk](https://www.virustotal.com/gui/domain/adfs.bsdc.ac.uk)
  - [admissions.bsdc.ac.uk](https://www.virustotal.com/gui/domain/admissions.bsdc.ac.uk)
  - [coursefinder.bsdc.ac.uk](https://www.virustotal.com/gui/domain/coursefinder.bsdc.ac.uk)
  - [disclaimer.bsdc.ac.uk](https://www.virustotal.com/gui/domain/disclaimer.bsdc.ac.uk)
  - [ilp.bsdc.ac.uk](https://www.virustotal.com/gui/domain/ilp.bsdc.ac.uk)
  - [intranet.bsdc.ac.uk](https://www.virustotal.com/gui/domain/intranet.bsdc.ac.uk)
---
## Target (DOMAIN): [burton-college.ac.uk](https://www.virustotal.com/gui/domain/burton-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [bsdcdom03.burton-college.ac.uk](https://www.virustotal.com/gui/domain/bsdcdom03.burton-college.ac.uk)
  - [cadns02.burton-college.ac.uk](https://www.virustotal.com/gui/domain/cadns02.burton-college.ac.uk)
  - [dns1.burton-college.ac.uk](https://www.virustotal.com/gui/domain/dns1.burton-college.ac.uk)
  - [dns2.burton-college.ac.uk](https://www.virustotal.com/gui/domain/dns2.burton-college.ac.uk)
  - [passport.burton-college.ac.uk](https://www.virustotal.com/gui/domain/passport.burton-college.ac.uk)
  - [bsdcdns03.burton-college.ac.uk](https://www.virustotal.com/gui/domain/bsdcdns03.burton-college.ac.uk)
  - [bsdcdns02.burton-college.ac.uk](https://www.virustotal.com/gui/domain/bsdcdns02.burton-college.ac.uk)
  - [www.burton-college.ac.uk](https://www.virustotal.com/gui/domain/www.burton-college.ac.uk)
  - [library.burton-college.ac.uk](https://www.virustotal.com/gui/domain/library.burton-college.ac.uk)
---
## Target (DOMAIN): [burton-southderbyshirecollege.ac.uk](https://www.virustotal.com/gui/domain/burton-southderbyshirecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [burton.ac.uk](https://www.virustotal.com/gui/domain/burton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://burton.ac.uk/](https://www.virustotal.com/gui/url/8cc8ee4be23bfa2d2133002fafefef4cc24bd59502704be4b9b0e7518a53ca61) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [213.205.148.61](https://www.virustotal.com/gui/ip-address/213.205.148.61) *(Date: 2021-04-22)*
- **Subdomains**:
  - [www.burton.ac.uk](https://www.virustotal.com/gui/domain/www.burton.ac.uk)
---
## Target (DOMAIN): [burtonandsouthderbyshirecollege.ac.uk](https://www.virustotal.com/gui/domain/burtonandsouthderbyshirecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.burtonandsouthderbyshirecollege.ac.uk](https://www.virustotal.com/gui/domain/www.burtonandsouthderbyshirecollege.ac.uk)
---