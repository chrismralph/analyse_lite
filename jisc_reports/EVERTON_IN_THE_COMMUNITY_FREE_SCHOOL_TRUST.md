# GTI Analysis Report
Generated on: 2026-07-31 13:04:54


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the domain [evertonfc.ac.uk](https://www.virustotal.com/gui/domain/evertonfc.ac.uk) using global threat intelligence dataset telemetry as of July 31, 2026. 

The domain [evertonfc.ac.uk](https://www.virustotal.com/gui/domain/evertonfc.ac.uk) is assessed with an overall verdict of **UNDETECTED**, with **0 out of 91** security vendors flagging the domain as malicious. The assessed risk severity level across all evaluated associated infrastructure, subdomains, and endpoints is **NONE**. Telemetry demonstrates that the infrastructure corresponds to standard educational and administrative web endpoints, showing zero indicators of compromise (IOCs) or malicious behavior.

---

## II. Threat Actors and Campaigns

Based strictly on the provided threat intelligence dataset, there are **no Threat Actors** or **threat campaigns** associated with [evertonfc.ac.uk](https://www.virustotal.com/gui/domain/evertonfc.ac.uk) or its resolved IP infrastructure. No malicious attribution, adversary group linkages, or targeted campaigns were identified.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Maintain Standard Infrastructure Monitoring**: Continue routine network logging and DNS monitoring for [evertonfc.ac.uk](https://www.virustotal.com/gui/domain/evertonfc.ac.uk) and its subdomain [www.evertonfc.ac.uk](https://www.virustotal.com/gui/domain/www.evertonfc.ac.uk).
2. **No Blocking Action Required**: Do not implement blocking rules for the evaluated domain, subdomains, or associated IP addresses, as all assessed entities exhibit clean security vendor verdicts.

### Draft YARA Rule Syntax
Because zero malicious file samples or binary payloads were identified in the telemetry data, no payload-specific malicious YARA signatures are required. Below is a baseline YARA rule structure matching the domain context for monitoring purposes:

```yara
rule Baseline_Domain_EvertonFC_AC_UK {
    meta:
        description = "Baseline detection rule for domain strings related to evertonfc.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain_str = "evertonfc.ac.uk" ascii wide nocase
    condition:
        $domain_str
}
```

### Network Blocklist Candidates
* **Malicious IPs**: *None identified.* The resolved IP addresses [46.17.94.43](https://www.virustotal.com/gui/ip-address/46.17.94.43) and [46.17.94.3](https://www.virustotal.com/gui/ip-address/46.17.94.3) have no malicious detections reported in the dataset. Blocking is **not** recommended.
* **Malicious Domains**: *None identified.* The domain [evertonfc.ac.uk](https://www.virustotal.com/gui/domain/evertonfc.ac.uk) and its subdomain [www.evertonfc.ac.uk](https://www.virustotal.com/gui/domain/www.evertonfc.ac.uk) are clean. Blocking is **not** recommended.

---

## IV. Key Threats Identified

A complete analysis of the provided dataset reveals **zero (0)** malicious files, malware binaries, or active threats.

* **High Severity Threats**: None
* **Medium Severity Threats**: None
* **Low Severity Threats**: None

---

## V. Undetected/Benign Observations

All analyzed URLs, domains, subdomains, and IP address resolutions associated with [evertonfc.ac.uk](https://www.virustotal.com/gui/domain/evertonfc.ac.uk) returned clean, undetected statuses across all reporting security vendors.

### Evaluated Infrastructure & Domain Resolutions
* **Target Domain**: [evertonfc.ac.uk](https://www.virustotal.com/gui/domain/evertonfc.ac.uk) (Verdict: 0/91 malicious vendors)
* **Subdomains**: [www.evertonfc.ac.uk](https://www.virustotal.com/gui/domain/www.evertonfc.ac.uk)
* **IP Address Resolutions**:
  * [46.17.94.43](https://www.virustotal.com/gui/ip-address/46.17.94.43) (Resolution Date: 2026-04-27)
  * [46.17.94.3](https://www.virustotal.com/gui/ip-address/46.17.94.3) (Resolution Date: 2023-05-29)

### Evaluated Associated URLs
All contact and associated web endpoints resolved cleanly with no security vendor flagging them as malicious:
* [https://evertonfc.ac.uk/](https://www.virustotal.com/gui/url/9b7ec6530f0105d8d180ec595028929b7c95966a5e2e4440e6f533477229bd33) *(Verdict: 0/97 malicious)*
* [http://evertonfc.ac.uk/](https://www.virustotal.com/gui/url/56ee95bb87c9b09ce3e820917c94360ab1f806b90907755b8e90cce189ff54ea) *(Verdict: 0/96 malicious)*
* [https://evertonfc.ac.uk/Term-dates-for-2024-2025-academic-year](https://www.virustotal.com/gui/url/1a33001b050f674adf9274ac63cd6a748ad62f3ea8397c27b96b0fcc290cf070) *(Verdict: 0/96 malicious)*
* [https://evertonfc.ac.uk/Admissions-and-term-dates](https://www.virustotal.com/gui/url/f04ed726da9408f84fe78b458335f9be1e8ad872f20b52d1e924744d1d8f63d1) *(Verdict: 0/96 malicious)*
* [https://evertonfc.ac.uk/Meet-Our-People](https://www.virustotal.com/gui/url/332d9679c17e23ec967305f4ea9184fd668142010a1e61fab9520d207fabe40e) *(Verdict: 0/94 malicious)*
* [https://evertonfc.ac.uk/Education](https://www.virustotal.com/gui/url/93595be326ce7611a5aaceb7851af9e1853523b76c2d2067f7d1d913fb50287b) *(Verdict: 0/92 malicious)*
* [https://evertonfc.ac.uk/Contact](https://www.virustotal.com/gui/url/84537514e490ba70faa0af9cb1428f622d016b8e2f8634ce09a8542facfaad65) *(Verdict: 0/90 malicious)*
* [https://evertonfc.ac.uk/Player-Analysis](https://www.virustotal.com/gui/url/6605946c02629404908a3a4a48b34642d0df30ec17251b61723dd798e823241a) *(Verdict: 0/90 malicious)*

---

## Target (DOMAIN): [evertonfc.ac.uk](https://www.virustotal.com/gui/domain/evertonfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://evertonfc.ac.uk/](https://www.virustotal.com/gui/url/9b7ec6530f0105d8d180ec595028929b7c95966a5e2e4440e6f533477229bd33) *(Verdict: 0/97 malicious)*
  - [http://evertonfc.ac.uk/](https://www.virustotal.com/gui/url/56ee95bb87c9b09ce3e820917c94360ab1f806b90907755b8e90cce189ff54ea) *(Verdict: 0/96 malicious)*
  - [https://evertonfc.ac.uk/Term-dates-for-2024-2025-academic-year](https://www.virustotal.com/gui/url/1a33001b050f674adf9274ac63cd6a748ad62f3ea8397c27b96b0fcc290cf070) *(Verdict: 0/96 malicious)*
  - [https://evertonfc.ac.uk/Admissions-and-term-dates](https://www.virustotal.com/gui/url/f04ed726da9408f84fe78b458335f9be1e8ad872f20b52d1e924744d1d8f63d1) *(Verdict: 0/96 malicious)*
  - [https://evertonfc.ac.uk/Meet-Our-People](https://www.virustotal.com/gui/url/332d9679c17e23ec967305f4ea9184fd668142010a1e61fab9520d207fabe40e) *(Verdict: 0/94 malicious)*
  - [https://evertonfc.ac.uk/Education](https://www.virustotal.com/gui/url/93595be326ce7611a5aaceb7851af9e1853523b76c2d2067f7d1d913fb50287b) *(Verdict: 0/92 malicious)*
  - [https://evertonfc.ac.uk/Contact](https://www.virustotal.com/gui/url/84537514e490ba70faa0af9cb1428f622d016b8e2f8634ce09a8542facfaad65) *(Verdict: 0/90 malicious)*
  - [https://evertonfc.ac.uk/Player-Analysis](https://www.virustotal.com/gui/url/6605946c02629404908a3a4a48b34642d0df30ec17251b61723dd798e823241a) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [46.17.94.43](https://www.virustotal.com/gui/ip-address/46.17.94.43) *(Date: 2026-04-27)*
  - [46.17.94.3](https://www.virustotal.com/gui/ip-address/46.17.94.3) *(Date: 2023-05-29)*
- **Subdomains**:
  - [www.evertonfc.ac.uk](https://www.virustotal.com/gui/domain/www.evertonfc.ac.uk)
---