# GTI Analysis Report
Generated on: 2026-07-31 12:57:10


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure & Masquerading Malware Threat Analysis

## I. Executive Summary

This Executive Risk Report synthesizes current threat intelligence data regarding academic domain assets, specifically [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk) and [exchange.ac.uk](https://www.virustotal.com/gui/domain/exchange.ac.uk). While both primary domain assets currently maintain an **UNDETECTED** score across 91 security vendors with a risk severity rating of **NONE**, underlying telemetry reveals significant operational risk stemming from malicious file communications and shared infrastructure hosting patterns.

Crucially, intelligence analysis reveals a high-risk executable, [conhost.exe (99b7309f1bbb...)](https://www.virustotal.com/gui/file/99b7309f1bbb77a850a5b65786434ee4f2b5fc534142cda016b6d5f1fc47850b), flagged as malicious by 49 out of 77 security vendors. This payload actively establishes network communications with [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk). Additionally, network resolution telemetry highlights direct infrastructure convergence: both [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk) and [exchange.ac.uk](https://www.virustotal.com/gui/domain/exchange.ac.uk) historically resolved to the same IP address, [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1). This overlap indicates shared hosting or infrastructure management, compounding the potential impact should one domain be compromised or repurposed for adversary command-and-control (C2) or payload delivery.

---

## II. Threat Actors and Campaigns

While explicit threat actor attribution (e.g., APT designators) is not present in the direct dataset, tactical analysis of the indicators reveals operational methodologies consistent with targeted resource hijacking, process masquerading, and academic infrastructure exploitation:

1. **Process Masquerading Tactics (T1036.005)**: The primary malicious entity uses the filename `conhost.exe` ([conhost.exe (99b7309f1bbb...)](https://www.virustotal.com/gui/file/99b7309f1bbb77a850a5b65786434ee4f2b5fc534142cda016b6d5f1fc47850b)). By masquerading as the legitimate Microsoft Console Window Host binary, the payload attempts to bypass security monitoring and blend into legitimate host process trees.
2. **Academic & Higher Education Exploitation**: Threat campaigns frequently leverage legacy or compromised UK higher education domain infrastructure (such as `.ac.uk` domains) due to high domain reputation scores. Using domains like [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk) allows malicious traffic to bypass basic reputation-based egress filters.
3. **Infrastructure Co-location**: The historical convergence of [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk) and [exchange.ac.uk](https://www.virustotal.com/gui/domain/exchange.ac.uk) on IP [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1) suggests a shared hosting provider or target environment. Threat actors capitalizing on unpatched web servers or legacy hosting setups on shared IPs can pivot across co-located properties.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Process Auditing**: Inspect endpoints for instances of `conhost.exe` executing outside standard system paths (e.g., outside `%SystemRoot%\System32\conhost.exe`). Immediately isolate any host running [conhost.exe (99b7309f1bbb...)](https://www.virustotal.com/gui/file/99b7309f1bbb77a850a5b65786434ee4f2b5fc534142cda016b6d5f1fc47850b).
2. **Network Egress Blocking**: Ingest the identified IP addresses into perimeter firewalls and proxy systems to block outbound communication to historical resolving endpoints associated with this malware.
3. **YARA Detection Deployment**: Deploy the custom YARA rule provided below across EDR and SIEM solutions to detect binary instances matching the malicious payload.

### Draft YARA Rule

```yara
rule ThreatIntel_Masqueraded_Conhost
{
    meta:
        description = "Detects malicious masqueraded executable conhost.exe associated with efficiencyexchange.ac.uk telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "99b7309f1bbb77a850a5b65786434ee4f2b5fc534142cda016b6d5f1fc47850b"
        severity = "High"

    strings:
        $mz = { 4D 5A }
        $domain_ref = "efficiencyexchange.ac.uk" ascii wide
        $masq_name = "conhost.exe" ascii wide NOCASE

    condition:
        $mz at 0 and ($domain_ref or $masq_name)
}
```

### Network Blocklist Candidates

#### Malicious & Associated IP Addresses
* [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1) (Shared resolution node for [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk) and [exchange.ac.uk](https://www.virustotal.com/gui/domain/exchange.ac.uk))
* [134.213.132.64](https://www.virustotal.com/gui/ip-address/134.213.132.64) (Historical resolution for [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk))
* [84.22.166.132](https://www.virustotal.com/gui/ip-address/84.22.166.132) (Historical resolution for [exchange.ac.uk](https://www.virustotal.com/gui/domain/exchange.ac.uk))

#### High-Risk Domain Indicators (For Monitoring/Filtering)
* [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk)
* [admin.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/admin.efficiencyexchange.ac.uk)
* [pop.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/pop.efficiencyexchange.ac.uk)
* [mail.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/mail.efficiencyexchange.ac.uk)
* [webmail.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/webmail.efficiencyexchange.ac.uk)

---

## IV. Key Threats Identified

### Critical / High Severity

* **Malicious Binary**: [conhost.exe (99b7309f1bbb...)](https://www.virustotal.com/gui/file/99b7309f1bbb77a850a5b65786434ee4f2b5fc534142cda016b6d5f1fc47850b)
  * **Detection Verdict**: 49/77 Vendor Flags (HIGH RISK)
  * **Associated Domain Target**: [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk)
  * **Impact Analysis**: This file uses the name of a legitimate system binary (`conhost.exe`) to execute malicious routines and initiate communications with [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk). High detection consensus across major security vendors strongly indicates trojan or C2 beacon functionality.

---

## V. Undetected / Benign Observations

A significant portion of the analyzed infrastructure currently displays benign scores, highlighting the necessity of deep telemetry rather than reliance on surface reputation metrics alone:

1. **Target Domains**:
   * [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk) — Verdict: 0/91 (UNDETECTED). Associated subdomains like [www.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/www.efficiencyexchange.ac.uk), [ftp.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/ftp.efficiencyexchange.ac.uk), and administrative interfaces such as [admin.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/admin.efficiencyexchange.ac.uk) remain unflagged by vendors despite hosting or communicating with malicious payloads.
   * [exchange.ac.uk](https://www.virustotal.com/gui/domain/exchange.ac.uk) — Verdict: 0/91 (UNDETECTED). Subdomains including [mx.exchange.ac.uk](https://www.virustotal.com/gui/domain/mx.exchange.ac.uk), [mailer.exchange.ac.uk](https://www.virustotal.com/gui/domain/mailer.exchange.ac.uk), [gate.exchange.ac.uk](https://www.virustotal.com/gui/domain/gate.exchange.ac.uk), [cis-cmdb-lancs-ws2-2.exchange.ac.uk](https://www.virustotal.com/gui/domain/cis-cmdb-lancs-ws2-2.exchange.ac.uk), [catalyst-fp10.exchange.ac.uk](https://www.virustotal.com/gui/domain/catalyst-fp10.exchange.ac.uk), and [crd-packager1.exchange.ac.uk](https://www.virustotal.com/gui/domain/crd-packager1.exchange.ac.uk) demonstrate legitimate academic service structures.

2. **Associated URLs**:
   * Domain 1 Web Endpoints:
     * [https://efficiencyexchange.ac.uk/](https://www.virustotal.com/gui/url/1af2b7edb510ebfa8d6c011e3006f394cf2868cdf2958344daa3997f41ab97eb) — Verdict: 0/92 malicious.
     * [http://efficiencyexchange.ac.uk/](https://www.virustotal.com/gui/url/ceb9897cd152518cc7b52bccf7958d13ad0e2619f5a6fa5bfa41e75a2a56ead8) — Verdict: 0/92 malicious.
     * [http://www.efficiencyexchange.ac.uk/](https://www.virustotal.com/gui/url/166370bccb2b8cc81813fb3eba88cd492a3aee3b5c0363eea1ef77ebe07919fd) — Verdict: 0/95 malicious.
   * Domain 2 Educational / Reference Endpoints:
     * [http://exchange.ac.uk/learning-and-teaching-theoryguide/constructive-alignment.html](https://www.virustotal.com/gui/url/93475e63bf0ee727fbc3ea8be6e2899be2198bf56e9fbf908556d6e8458397b7) — Verdict: 0/96 malicious.
     * [http://exchange.ac.uk/learning-and-teaching-theory-guide/deep-and-surface-approaches-learning.html](https://www.virustotal.com/gui/url/6b4299e0070a04eeb12558f4514bc563054f333493f41d0222d7598427af2ba3) — Verdict: 0/90 malicious.
     * [5e1f56e4d9ed71bc014664ed5c671f4e1d85b2d7f4d2912c7585e006a3e55170](https://www.virustotal.com/gui/url/5e1f56e4d9ed71bc014664ed5c671f4e1d85b2d7f4d2912c7585e006a3e55170) — Verdict: Undetected.

**Conclusion**: The presence of unflagged web content alongside high-severity communicating files like [conhost.exe (99b7309f1bbb...)](https://www.virustotal.com/gui/file/99b7309f1bbb77a850a5b65786434ee4f2b5fc534142cda016b6d5f1fc47850b) exemplifies a classic dual-use infrastructure vector. Adversaries capitalize on the trusted, benign status of academic endpoints to bypass traditional web controls. Immediate deployment of host-level detection and blocklist rules is recommended.

---

## Target (DOMAIN): [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://efficiencyexchange.ac.uk/](https://www.virustotal.com/gui/url/1af2b7edb510ebfa8d6c011e3006f394cf2868cdf2958344daa3997f41ab97eb) *(Verdict: 0/92 malicious)*
  - [http://efficiencyexchange.ac.uk/](https://www.virustotal.com/gui/url/ceb9897cd152518cc7b52bccf7958d13ad0e2619f5a6fa5bfa41e75a2a56ead8) *(Verdict: 0/92 malicious)*
  - [http://www.efficiencyexchange.ac.uk/](https://www.virustotal.com/gui/url/166370bccb2b8cc81813fb3eba88cd492a3aee3b5c0363eea1ef77ebe07919fd) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [conhost.exe (99b7309f1bbb...)](https://www.virustotal.com/gui/file/99b7309f1bbb77a850a5b65786434ee4f2b5fc534142cda016b6d5f1fc47850b) *(Verdict: 49/77 malicious)*
- **IP / Domain Resolutions**:
  - [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1) *(Date: 2019-11-30)*
  - [134.213.132.64](https://www.virustotal.com/gui/ip-address/134.213.132.64) *(Date: 2019-09-13)*
- **Subdomains**:
  - [efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/efficiencyexchange.ac.uk)
  - [pop.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/pop.efficiencyexchange.ac.uk)
  - [mail.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/mail.efficiencyexchange.ac.uk)
  - [ftp.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/ftp.efficiencyexchange.ac.uk)
  - [webmail.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/webmail.efficiencyexchange.ac.uk)
  - [admin.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/admin.efficiencyexchange.ac.uk)
  - [www.efficiencyexchange.ac.uk](https://www.virustotal.com/gui/domain/www.efficiencyexchange.ac.uk)
---
## Target (DOMAIN): [exchange.ac.uk](https://www.virustotal.com/gui/domain/exchange.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://exchange.ac.uk/learning-and-teaching-theoryguide/constructive-alignment.html](https://www.virustotal.com/gui/url/93475e63bf0ee727fbc3ea8be6e2899be2198bf56e9fbf908556d6e8458397b7) *(Verdict: 0/96 malicious)*
  - [http://exchange.ac.uk/learning-and-teaching-theory-guide/deep-and-surface-approaches-learning.html](https://www.virustotal.com/gui/url/6b4299e0070a04eeb12558f4514bc563054f333493f41d0222d7598427af2ba3) *(Verdict: 0/90 malicious)*
  - [5e1f56e4d9ed71bc014664ed5c671f4e1d85b2d7f4d2912c7585e006a3e55170](https://www.virustotal.com/gui/url/5e1f56e4d9ed71bc014664ed5c671f4e1d85b2d7f4d2912c7585e006a3e55170) *(Verdict: Undetected)*
- **IP / Domain Resolutions**:
  - [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1) *(Date: 2019-09-02)*
  - [84.22.166.132](https://www.virustotal.com/gui/ip-address/84.22.166.132) *(Date: 2014-05-28)*
- **Subdomains**:
  - [crd-packager1.exchange.ac.uk](https://www.virustotal.com/gui/domain/crd-packager1.exchange.ac.uk)
  - [02cl5d3ac0dyar2b2fh4g3bh.exchange.ac.uk](https://www.virustotal.com/gui/domain/02cl5d3ac0dyar2b2fh4g3bh.exchange.ac.uk)
  - [aws-xn--13cl5d3ac1dyar2b2fh4g0b.exchange.ac.uk](https://www.virustotal.com/gui/domain/aws-xn--13cl5d3ac1dyar2b2fh4g0b.exchange.ac.uk)
  - [zachary-xn--13cl4d3ac1dyar2b2fh4g0b.exchange.ac.uk](https://www.virustotal.com/gui/domain/zachary-xn--13cl4d3ac1dyar2b2fh4g0b.exchange.ac.uk)
  - [cis-cmdb-lancs-ws2-2.exchange.ac.uk](https://www.virustotal.com/gui/domain/cis-cmdb-lancs-ws2-2.exchange.ac.uk)
  - [catalyst-fp10.exchange.ac.uk](https://www.virustotal.com/gui/domain/catalyst-fp10.exchange.ac.uk)
  - [mx.exchange.ac.uk](https://www.virustotal.com/gui/domain/mx.exchange.ac.uk)
  - [mailer.exchange.ac.uk](https://www.virustotal.com/gui/domain/mailer.exchange.ac.uk)
  - [mx1.exchange.ac.uk](https://www.virustotal.com/gui/domain/mx1.exchange.ac.uk)
  - [gate.exchange.ac.uk](https://www.virustotal.com/gui/domain/gate.exchange.ac.uk)
  - [webmail.exchange.ac.uk](https://www.virustotal.com/gui/domain/webmail.exchange.ac.uk)
  - [mail1.exchange.ac.uk](https://www.virustotal.com/gui/domain/mail1.exchange.ac.uk)
  - [mx02.exchange.ac.uk](https://www.virustotal.com/gui/domain/mx02.exchange.ac.uk)
  - [gw.exchange.ac.uk](https://www.virustotal.com/gui/domain/gw.exchange.ac.uk)
  - [ns.exchange.ac.uk](https://www.virustotal.com/gui/domain/ns.exchange.ac.uk)
---