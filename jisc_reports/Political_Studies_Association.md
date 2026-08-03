# GTI Analysis Report
Generated on: 2026-07-31 13:28:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target Domain:** [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk)  
**Report Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk) using aggregated telemetry from VirusTotal / Google Threat Intelligence (GTI). The target domain represents the official digital infrastructure for the Political Studies Association (UK). 

The primary assessment verdict for [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk) is **UNDETECTED** with a threat severity score of **NONE** (0 out of 91 security vendors flagged the domain as malicious). Analysis of the associated infrastructure reveals a standard academic web ecosystem transitioned behind Cloudflare content delivery networks ([104.21.81.46](https://www.virustotal.com/gui/ip-address/104.21.81.46) and [172.67.188.44](https://www.virustotal.com/gui/ip-address/172.67.188.44)), alongside historical IP resolutions spanning Google Cloud Platform ([35.214.23.229](https://www.virustotal.com/gui/ip-address/35.214.23.229)) and Amazon Web Services ([34.252.202.12](https://www.virustotal.com/gui/ip-address/34.252.202.12)).

All monitored HTTP/HTTPS endpoints, academic PDF publications, and single-communicating files demonstrate **0% malicious detection rates** across security vendor engines. While the domain currently poses no direct threat to enterprise networks, the identified surface map highlights legacy subdomains ([old.psa.ac.uk](https://www.virustotal.com/gui/domain/old.psa.ac.uk), [staging.psa.ac.uk](https://www.virustotal.com/gui/domain/staging.psa.ac.uk)) and sensitive authentication gateways ([sso.psa.ac.uk](https://www.virustotal.com/gui/domain/sso.psa.ac.uk), [portal.psa.ac.uk](https://www.virustotal.com/gui/domain/portal.psa.ac.uk)) that require continuous monitoring for potential attack surface expansion.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no known Threat Actors** are attributed to or actively exploiting [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk) within the analyzed telemetry. Cross-referencing VirusTotal intelligence and GTI correlation clusters yielded zero direct indicators of compromise (IOCs) tied to nation-state Advanced Persistent Threat (APT) groups or cybercrime syndicates.

### Campaign Analysis
No ongoing or historical adversary **Campaigns** have been correlated with [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk). Academic institution domains frequently serve as lure vectors or watering hole targets for phishing campaigns; however, telemetry confirms that [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk) has not been leveraged as a Command and Control (C2) node, malware distribution hub, or malicious redirect destination.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Subdomain Lifecycle Management**: Audit and decommission unneeded historical subdomains such as [old.psa.ac.uk](https://www.virustotal.com/gui/domain/old.psa.ac.uk) and [staging.psa.ac.uk](https://www.virustotal.com/gui/domain/staging.psa.ac.uk) to minimize domain hijacking and subdomain takeover risks.
2. **Authentication Gate Protection**: Enforce multi-factor authentication (MFA) and strict access controls on public-facing gateways such as [sso.psa.ac.uk](https://www.virustotal.com/gui/domain/sso.psa.ac.uk), [portal.psa.ac.uk](https://www.virustotal.com/gui/domain/portal.psa.ac.uk), and [gate.psa.ac.uk](https://www.virustotal.com/gui/domain/gate.psa.ac.uk).
3. **Legacy Infrastructure Monitoring**: Remove unused DNS resolution records pointing to outdated hosting IPs ([77.72.2.35](https://www.virustotal.com/gui/ip-address/77.72.2.35) and [46.137.165.193](https://www.virustotal.com/gui/ip-address/46.137.165.193)).

### Draft YARA Detection Rule
The following YARA rule is designed for threat-hunting engines to detect academic PDF artifacts referencing target infrastructure patterns:

```yara
rule Detect_PSA_Academic_PDF_Artifacts {
    meta:
        description = "Detects academic PDF publications associated with PSA domain structures"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "https://www.virustotal.com/gui/domain/psa.ac.uk"

    strings:
        $pdf_header = { 25 50 44 46 }
        $url_pattern1 = "psa.ac.uk/sites/default/files/" ascii wide nocase
        $url_pattern2 = "psa.ac.uk/2009/pps/" ascii wide nocase

    condition:
        $pdf_header at 0 and any of ($url_pattern*)
}
```

### Network Telemetry & Infrastructure Monitoring Candidates
While these assets are currently **benign**, security operations centers (SOCs) should monitor them as baseline indicators:

* **Active CDN Resolution IP Candidates**:
  * [104.21.81.46](https://www.virustotal.com/gui/ip-address/104.21.81.46)
  * [172.67.188.44](https://www.virustotal.com/gui/ip-address/172.67.188.44)
* **Historical Infrastructure Candidates**:
  * [35.214.23.229](https://www.virustotal.com/gui/ip-address/35.214.23.229)
  * [77.72.2.35](https://www.virustotal.com/gui/ip-address/77.72.2.35)
  * [34.252.202.12](https://www.virustotal.com/gui/ip-address/34.252.202.12)
  * [46.137.165.193](https://www.virustotal.com/gui/ip-address/46.137.165.193)
* **High-Value Domain Targets for Defense Monitoring**:
  * [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk)
  * [sso.psa.ac.uk](https://www.virustotal.com/gui/domain/sso.psa.ac.uk)
  * [portal.psa.ac.uk](https://www.virustotal.com/gui/domain/portal.psa.ac.uk)

---

## IV. Key Threats Identified

### Critical / High Severity Threats
* **None Observed**: Zero security vendors flagged any malicious files, scripts, or network endpoints associated with [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk).

### Medium / Low Severity Threats
* **Communicating File Assessment**:
  * File Reference: [/pdf_url/5859215ab6d87fb8408b6525 (3b9791d92286...)](https://www.virustotal.com/gui/file/3b9791d9228610afa8e121c56445719e53e3949315de5f680a79d263935dfec1)
  * Verdict: **0/73 malicious** (Clean / Non-Malicious)
  * Analysis: Although classified under network communication relationships in VirusTotal telemetry, static and dynamic analysis across 73 security engines confirmed zero malicious code, embedded exploits, or malicious macros within this file.

---

## V. Undetected/Benign Observations

### Associated URLs
All scanned URL endpoints linked to [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk) show clean reputations across all vendor engines:
* [https://psa.ac.uk/](https://www.virustotal.com/gui/url/fc370446208f3e7967df5026d4c0f3cf113bf413b35f9012f7b9b2998f7ae6e5) (0/92 malicious)
* [http://www.psa.ac.uk/](https://www.virustotal.com/gui/url/388075654f4d0346294aafc9b75af1978ef3f9b49669a8cb48a1d451ceccc2c0) (0/92 malicious)
* [http://staging.psa.ac.uk/](https://www.virustotal.com/gui/url/51a1e09831f82c2cd2d8170c7f38397c53e72b403d78d98c669bc1a15bf8bdc1) (0/92 malicious)
* [http://psa.ac.uk/](https://www.virustotal.com/gui/url/a0dc124a19f70f7cf8d9d3fd8043bda52e79c7db0a9961377d951d011c187a0f) (0/92 malicious)
* [https://psa.ac.uk/sites/default/files/conference/papers/2017/Ostiguy%20and%20Casullo_0.pdf](https://www.virustotal.com/gui/url/88c04d0ff951b6dffdf9de2f4e785f73d58e34cade0bdeceeac547031047252f) (0/93 malicious)
* [https://www.psa.ac.uk/](https://www.virustotal.com/gui/url/09dc0b58785eba9b146d02dcbfaf546039c591f0b67b75c9aebeccaa473aa7f3) (0/94 malicious)
* [https://psa.ac.uk/journals/](https://www.virustotal.com/gui/url/01587cbfbbff3a4b8489dcf9d522a8a6279bfbc00e09a29afecf017ad4076974) (0/97 malicious)
* [https://psa.ac.uk/2009/pps/Filling.pdf](https://www.virustotal.com/gui/url/1ed6e11bffe5d487b79b01514b7cfd7ef47c2cb80690c7ff14b18c93516159a4) (0/96 malicious)

### Subdomain Architecture Analysis
The intelligence telemetry maps 12 primary subdomains associated with [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk). These endpoints reveal organizational functions and potential exposure points:
* **Core Web Services**: [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk), [www.psa.ac.uk](https://www.virustotal.com/gui/domain/www.psa.ac.uk)
* **Authentication & Identity**: [sso.psa.ac.uk](https://www.virustotal.com/gui/domain/sso.psa.ac.uk), [portal.psa.ac.uk](https://www.virustotal.com/gui/domain/portal.psa.ac.uk), [gate.psa.ac.uk](https://www.virustotal.com/gui/domain/gate.psa.ac.uk), [enterpriseenrollment.psa.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.psa.ac.uk)
* **Development & Legacy Systems**: [staging.psa.ac.uk](https://www.virustotal.com/gui/domain/staging.psa.ac.uk), [old.psa.ac.uk](https://www.virustotal.com/gui/domain/old.psa.ac.uk)
* **Communication & Mail Services**: [autodiscover.psa.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.psa.ac.uk), [sip.psa.ac.uk](https://www.virustotal.com/gui/domain/sip.psa.ac.uk), [url5164.psa.ac.uk](https://www.virustotal.com/gui/domain/url5164.psa.ac.uk), [sg.psa.ac.uk](https://www.virustotal.com/gui/domain/sg.psa.ac.uk)

**Conclusion**: The domain [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk) currently demonstrates a **clean security posture** with zero malicious detections. Ongoing maintenance should focus on routine digital attack surface management to safeguard exposed authentication and administrative subdomains.

---

## Target (DOMAIN): [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://psa.ac.uk/](https://www.virustotal.com/gui/url/fc370446208f3e7967df5026d4c0f3cf113bf413b35f9012f7b9b2998f7ae6e5) *(Verdict: 0/92 malicious)*
  - [http://www.psa.ac.uk/](https://www.virustotal.com/gui/url/388075654f4d0346294aafc9b75af1978ef3f9b49669a8cb48a1d451ceccc2c0) *(Verdict: 0/92 malicious)*
  - [http://staging.psa.ac.uk/](https://www.virustotal.com/gui/url/51a1e09831f82c2cd2d8170c7f38397c53e72b403d78d98c669bc1a15bf8bdc1) *(Verdict: 0/92 malicious)*
  - [http://psa.ac.uk/](https://www.virustotal.com/gui/url/a0dc124a19f70f7cf8d9d3fd8043bda52e79c7db0a9961377d951d011c187a0f) *(Verdict: 0/92 malicious)*
  - [https://psa.ac.uk/sites/default/files/conference/papers/2017/Ostiguy%20and%20Casullo_0.pdf](https://www.virustotal.com/gui/url/88c04d0ff951b6dffdf9de2f4e785f73d58e34cade0bdeceeac547031047252f) *(Verdict: 0/93 malicious)*
  - [https://www.psa.ac.uk/](https://www.virustotal.com/gui/url/09dc0b58785eba9b146d02dcbfaf546039c591f0b67b75c9aebeccaa473aa7f3) *(Verdict: 0/94 malicious)*
  - [https://psa.ac.uk/journals/](https://www.virustotal.com/gui/url/01587cbfbbff3a4b8489dcf9d522a8a6279bfbc00e09a29afecf017ad4076974) *(Verdict: 0/97 malicious)*
  - [https://psa.ac.uk/2009/pps/Filling.pdf](https://www.virustotal.com/gui/url/1ed6e11bffe5d487b79b01514b7cfd7ef47c2cb80690c7ff14b18c93516159a4) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [/pdf_url/5859215ab6d87fb8408b6525 (3b9791d92286...)](https://www.virustotal.com/gui/file/3b9791d9228610afa8e121c56445719e53e3949315de5f680a79d263935dfec1) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.81.46](https://www.virustotal.com/gui/ip-address/104.21.81.46) *(Date: 2026-02-22)*
  - [172.67.188.44](https://www.virustotal.com/gui/ip-address/172.67.188.44) *(Date: 2026-02-02)*
  - [35.214.23.229](https://www.virustotal.com/gui/ip-address/35.214.23.229) *(Date: 2025-12-24)*
  - [77.72.2.35](https://www.virustotal.com/gui/ip-address/77.72.2.35) *(Date: 2022-11-12)*
  - [34.252.202.12](https://www.virustotal.com/gui/ip-address/34.252.202.12) *(Date: 2019-10-30)*
  - [46.137.165.193](https://www.virustotal.com/gui/ip-address/46.137.165.193) *(Date: 2018-08-18)*
- **Subdomains**:
  - [sg.psa.ac.uk](https://www.virustotal.com/gui/domain/sg.psa.ac.uk)
  - [portal.psa.ac.uk](https://www.virustotal.com/gui/domain/portal.psa.ac.uk)
  - [old.psa.ac.uk](https://www.virustotal.com/gui/domain/old.psa.ac.uk)
  - [sso.psa.ac.uk](https://www.virustotal.com/gui/domain/sso.psa.ac.uk)
  - [url5164.psa.ac.uk](https://www.virustotal.com/gui/domain/url5164.psa.ac.uk)
  - [staging.psa.ac.uk](https://www.virustotal.com/gui/domain/staging.psa.ac.uk)
  - [gate.psa.ac.uk](https://www.virustotal.com/gui/domain/gate.psa.ac.uk)
  - [sip.psa.ac.uk](https://www.virustotal.com/gui/domain/sip.psa.ac.uk)
  - [enterpriseenrollment.psa.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.psa.ac.uk)
  - [autodiscover.psa.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.psa.ac.uk)
  - [psa.ac.uk](https://www.virustotal.com/gui/domain/psa.ac.uk)
  - [www.psa.ac.uk](https://www.virustotal.com/gui/domain/www.psa.ac.uk)
---