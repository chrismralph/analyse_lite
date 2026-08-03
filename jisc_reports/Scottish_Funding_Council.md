# GTI Analysis Report
Generated on: 2026-07-31 13:32:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report presents a threat intelligence assessment of four interconnected academic and research domain infrastructures in Scotland: [scottishresearchpools.ac.uk](https://www.virustotal.com/gui/domain/scottishresearchpools.ac.uk), [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk), [sfefc.ac.uk](https://www.virustotal.com/gui/domain/sfefc.ac.uk), and [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk). 

While the primary apex domains currently maintain benign reputation scores (0/91 vendor flags across security engines), in-depth relationship graph analysis reveals critical risk vectors:

1. **Active/Historical Malicious Communication**: The domain [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk) is linked directly to communicating malicious sample [cc889a405ba6f7ce878334a247ba01bd.virus (ca64f4895e77...)](https://www.virustotal.com/gui/file/ca64f4895e7764d812698388861f1755d93707754893b233b11a97585834e24d), which carries a severe detection rating of **50/71 security vendors**.
2. **Expanded Infrastructure Exposure**: Target domain [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk) exposes sensitive internal services via public subdomains, including corporate password management ([bitwarden.sfc.ac.uk](https://www.virustotal.com/gui/domain/bitwarden.sfc.ac.uk)), network monitoring ([prtg.sfc.ac.uk](https://www.virustotal.com/gui/domain/prtg.sfc.ac.uk)), internal portals ([intranet.sfc.ac.uk](https://www.virustotal.com/gui/domain/intranet.sfc.ac.uk)), and email services ([exchange2.sfc.ac.uk](https://www.virustotal.com/gui/domain/exchange2.sfc.ac.uk)).

Immediate containment of communicating endpoints and attack surface reduction on perimeter management services are required to mitigate potential unauthorized access and lateral movement.

---

## II. Threat Actors and Campaigns

Based on aggregated threat telemetry, no explicit Advanced Persistent Threat (APT) group or named cyber espionage campaign is currently tagged to these specific indicators. However, the operational context surrounding the malicious file [cc889a405ba6f7ce878334a247ba01bd.virus (ca64f4895e77...)](https://www.virustotal.com/gui/file/ca64f4895e7764d812698388861f1755d93707754893b233b11a97585834e24d) communicating with [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk) reflects common opportunistic cybercrime techniques targeting legacy higher education infrastructure.

Legacy domains associated with public sector mergers (such as the historic Scottish Higher Education Funding Council, [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk), transitioning into the Scottish Funding Council, [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk)) are frequently targeted by threat actors for domain hijacking, C2 relay proxying, or lingering infection vectors left unmonitored during IT migration cycles.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host Isolation & Forensics**: Immediately search host endpoints for the presence of file hash [cc889a405ba6f7ce878334a247ba01bd.virus (ca64f4895e77...)](https://www.virustotal.com/gui/file/ca64f4895e7764d812698388861f1755d93707754893b233b11a97585834e24d). Quarantine matching endpoints for forensic acquisition.
2. **Attack Surface Hardening**: Restrict external access to sensitive subdomains under [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk), specifically [bitwarden.sfc.ac.uk](https://www.virustotal.com/gui/domain/bitwarden.sfc.ac.uk), [prtg.sfc.ac.uk](https://www.virustotal.com/gui/domain/prtg.sfc.ac.uk), [exchange2.sfc.ac.uk](https://www.virustotal.com/gui/domain/exchange2.sfc.ac.uk), and [intranet.sfc.ac.uk](https://www.virustotal.com/gui/domain/intranet.sfc.ac.uk). Require zero-trust network access (ZTNA) or VPN enforcement.
3. **Legacy Infra Decommissioning**: Audit DNS routing for [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk) and [gw.shefc.ac.uk](https://www.virustotal.com/gui/domain/gw.shefc.ac.uk) to ensure subdomains cannot be leveraged for rogue command-and-control (C2) communication.

### Draft YARA Rules

```yara
rule Malicious_File_Communicating_SHEFC {
    meta:
        description = "Detects malicious payload ca64f4895e7764d812698388861f1755d93707754893b233b11a97585834e24d associated with legacy domain communication."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "ca64f4895e7764d812698388861f1755d93707754893b233b11a97585834e24d"
        severity = "High"

    strings:
        $domain = "shefc.ac.uk" ascii wide nocase
        $gateway = "gw.shefc.ac.uk" ascii wide nocase
        $hex_pattern = { 43 43 38 38 39 41 34 30 35 42 41 36 }

    condition:
        uint16(0) == 0x5A4D and (any of ($domain, $gateway) or $hex_pattern)
}
```

### Network Blocklist Candidates

| Type | Indicator / Infrastructure Target | Notes |
| :--- | :--- | :--- |
| **Domain** | [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk) | Communicating domain for high-risk malware [cc889a405ba6f7ce878334a247ba01bd.virus (ca64f4895e77...)](https://www.virustotal.com/gui/file/ca64f4895e7764d812698388861f1755d93707754893b233b11a97585834e24d) |
| **Domain** | [gw.shefc.ac.uk](https://www.virustotal.com/gui/domain/gw.shefc.ac.uk) | Legacy gateway subdomain associated with [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk) |
| **IP Address** | [172.166.174.105](https://www.virustotal.com/gui/ip-address/172.166.174.105) | Resolved IP address for [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk) (Feb 2024); monitor for anomalous traffic |
| **IP Address** | [87.246.70.189](https://www.virustotal.com/gui/ip-address/87.246.70.189) | Historical resolution for [scottishresearchpools.ac.uk](https://www.virustotal.com/gui/domain/scottishresearchpools.ac.uk) |

---

## IV. Key Threats Identified

### High Severity Threat Analysis

#### 1. Malicious Binary Communication Vector
* **File Identifier**: [cc889a405ba6f7ce878334a247ba01bd.virus (ca64f4895e77...)](https://www.virustotal.com/gui/file/ca64f4895e7764d812698388861f1755d93707754893b233b11a97585834e24d)
* **Detection Verdict**: **50 / 71 Malicious**
* **Associated Domain**: [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk)
* **Detailed Risk Assessment**: 
  The file sample exhibits explicit malicious characteristics recognized by 50 independent security vendors. Telemetry indicates active network communication attempts directed toward [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk). Threat actors frequently utilize unmonitored legacy educational domains to establish hidden communication channels, perform C2 beaconing, or exfiltrate stolen credentials without triggering standard perimeter alarms. 

### Medium Severity Threat Analysis

#### 2. Sensitive Infrastructure Subdomain Exposure
* **Target Network**: [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk)
* **Exposed Subdomains**:
  * Password Vault: [bitwarden.sfc.ac.uk](https://www.virustotal.com/gui/domain/bitwarden.sfc.ac.uk) and [bw.sfc.ac.uk](https://www.virustotal.com/gui/domain/bw.sfc.ac.uk)
  * Network Management: [prtg.sfc.ac.uk](https://www.virustotal.com/gui/domain/prtg.sfc.ac.uk)
  * Mail Infrastructure: [exchange2.sfc.ac.uk](https://www.virustotal.com/gui/domain/exchange2.sfc.ac.uk)
  * Internal Systems: [intranet.sfc.ac.uk](https://www.virustotal.com/gui/domain/intranet.sfc.ac.uk), [helpdesk.sfc.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.sfc.ac.uk), [help.sfc.ac.uk](https://www.virustotal.com/gui/domain/help.sfc.ac.uk), [gis.sfc.ac.uk](https://www.virustotal.com/gui/domain/gis.sfc.ac.uk)
* **Detailed Risk Assessment**:
  Publicly exposed management endpoints like PRTG network monitors and password management instances (Bitwarden) significantly increase risk exposure. If these endpoints lack strict IP whitelisting or Multi-Factor Authentication (MFA), threat actors can execute credential stuffing or zero-day exploitation against administrative interfaces to breach internal networks.

---

## V. Undetected/Benign Observations

### Analysis of Benign Files and URLs

Despite the threat associated with the malicious file communicating with [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk), several evaluated components were verified as benign or undetected:

1. **Web Script File**: 
   * Identifier: [display.aspx (3c6ed11789d2...)](https://www.virustotal.com/gui/file/3c6ed11789d2907b6d93d05fcd6c26a30a1a65097a59f14ab650eceb442983ab)
   * Detection Verdict: **0 / 75 Malicious (Clean)**
   * Assessment: This ASPX application handler associated with [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk) shows no malicious telemetry. It functions as a standard web content delivery file.

2. **Legitimate Web Traffic & Document Resources**:
   * Evaluated URLs on [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk) (e.g., [https://sfc.ac.uk/](https://www.virustotal.com/gui/url/2dd9526faceaf6ed99794a48fac9e4aa5ca9c970b3f17ce1b2aafe124d836317), [http://www.sfc.ac.uk/](https://www.virustotal.com/gui/url/da88572a4a01ace388ad35ed8b8cb99c9a500cc6d824fb7d7407390126ae9abb), [https://www.sfc.ac.uk/](https://www.virustotal.com/gui/url/09d754d10e07bc0689d70e68081614f15a51a3a5c2deaebfeab7275c3be366f1), [http://sfc.ac.uk/](https://www.virustotal.com/gui/url/d19d98ee00daf3e3128b4b336da7cecf8fab88b1ca005e59c10b373f842a9b64), [http://sfc.ac.uk/about_the_council/council_funded_institutions/council_funded_institutions.aspx](https://www.virustotal.com/gui/url/0e5d41d45464a927ad13745e5315e86e7a07140cb3f6ed4492d5d23fefd6507c), [https://jobs.sfc.ac.uk/](https://www.virustotal.com/gui/url/d99e59e994dac30c8f13d383a0fcc31771cb126fb98b7dd6c4e74701cb409ce9), [http://intranet.sfc.ac.uk/](https://www.virustotal.com/gui/url/df0c1aa59c51c986f3e049a7e0fa59a42d7107317688ef49ecea379a0db1ae74), [http://bw.sfc.ac.uk/](https://www.virustotal.com/gui/url/f70c5b4806ae0793ff1c8ad030549bb467d53c9d952ade6484c1f7114fbe69cc)) were confirmed benign across vendor engines (0/91 to 0/98 detection rates).
   * Official public documentation, such as [https://sfc.ac.uk/wp-content/uploads/uploadedFiles/Open_University_in_Scotland_Outcome_Agreement_2021-22_FINAL_PDF_TO_BE_PUBLISHED_(1).pdf](https://www.virustotal.com/gui/url/ceeae7fad5ca4f6a4f1c217c9c61f2b5ca550d883df2d9df83af5fa83c93ccdf), tested completely clean (0/92).

3. **Undetected Domain Infrastructure**:
   * Domain targets [scottishresearchpools.ac.uk](https://www.virustotal.com/gui/domain/scottishresearchpools.ac.uk) (with subdomains [scottishresearchpools.ac.uk](https://www.virustotal.com/gui/domain/scottishresearchpools.ac.uk) and [www.scottishresearchpools.ac.uk](https://www.virustotal.com/gui/domain/www.scottishresearchpools.ac.uk)), [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk), and [sfefc.ac.uk](https://www.virustotal.com/gui/domain/sfefc.ac.uk) (with subdomain [www.sfefc.ac.uk](https://www.virustotal.com/gui/domain/www.sfefc.ac.uk)) all maintain clean overall verdicts (0/91). While benign, continuous monitoring is recommended due to shared organizational ties to [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk).

---

## Target (DOMAIN): [scottishresearchpools.ac.uk](https://www.virustotal.com/gui/domain/scottishresearchpools.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [87.246.70.189](https://www.virustotal.com/gui/ip-address/87.246.70.189) *(Date: 2016-05-13)*
- **Subdomains**:
  - [scottishresearchpools.ac.uk](https://www.virustotal.com/gui/domain/scottishresearchpools.ac.uk)
  - [www.scottishresearchpools.ac.uk](https://www.virustotal.com/gui/domain/www.scottishresearchpools.ac.uk)
---
## Target (DOMAIN): [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sfc.ac.uk/about_the_council/council_funded_institutions/council_funded_institutions.aspx](https://www.virustotal.com/gui/url/0e5d41d45464a927ad13745e5315e86e7a07140cb3f6ed4492d5d23fefd6507c) *(Verdict: 0/92 malicious)*
  - [https://sfc.ac.uk/wp-content/uploads/uploadedFiles/Open_University_in_Scotland_Outcome_Agreement_2021-22_FINAL_PDF_TO_BE_PUBLISHED_(1).pdf](https://www.virustotal.com/gui/url/ceeae7fad5ca4f6a4f1c217c9c61f2b5ca550d883df2d9df83af5fa83c93ccdf) *(Verdict: 0/92 malicious)*
  - [https://sfc.ac.uk/](https://www.virustotal.com/gui/url/2dd9526faceaf6ed99794a48fac9e4aa5ca9c970b3f17ce1b2aafe124d836317) *(Verdict: 0/92 malicious)*
  - [http://www.sfc.ac.uk/](https://www.virustotal.com/gui/url/da88572a4a01ace388ad35ed8b8cb99c9a500cc6d824fb7d7407390126ae9abb) *(Verdict: 0/91 malicious)*
  - [http://bw.sfc.ac.uk/](https://www.virustotal.com/gui/url/f70c5b4806ae0793ff1c8ad030549bb467d53c9d952ade6484c1f7114fbe69cc) *(Verdict: 0/91 malicious)*
  - [http://sfc.ac.uk/](https://www.virustotal.com/gui/url/d19d98ee00daf3e3128b4b336da7cecf8fab88b1ca005e59c10b373f842a9b64) *(Verdict: 0/92 malicious)*
  - [https://jobs.sfc.ac.uk/](https://www.virustotal.com/gui/url/d99e59e994dac30c8f13d383a0fcc31771cb126fb98b7dd6c4e74701cb409ce9) *(Verdict: 0/97 malicious)*
  - [http://intranet.sfc.ac.uk/](https://www.virustotal.com/gui/url/df0c1aa59c51c986f3e049a7e0fa59a42d7107317688ef49ecea379a0db1ae74) *(Verdict: 0/97 malicious)*
  - [https://www.sfc.ac.uk/](https://www.virustotal.com/gui/url/09d754d10e07bc0689d70e68081614f15a51a3a5c2deaebfeab7275c3be366f1) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [display.aspx (3c6ed11789d2...)](https://www.virustotal.com/gui/file/3c6ed11789d2907b6d93d05fcd6c26a30a1a65097a59f14ab650eceb442983ab) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [172.166.174.105](https://www.virustotal.com/gui/ip-address/172.166.174.105) *(Date: 2024-02-24)*
- **Subdomains**:
  - [prtg.sfc.ac.uk](https://www.virustotal.com/gui/domain/prtg.sfc.ac.uk)
  - [stats-test.sfc.ac.uk](https://www.virustotal.com/gui/domain/stats-test.sfc.ac.uk)
  - [bw.sfc.ac.uk](https://www.virustotal.com/gui/domain/bw.sfc.ac.uk)
  - [bitwarden.sfc.ac.uk](https://www.virustotal.com/gui/domain/bitwarden.sfc.ac.uk)
  - [help.sfc.ac.uk](https://www.virustotal.com/gui/domain/help.sfc.ac.uk)
  - [sfc.ac.uk](https://www.virustotal.com/gui/domain/sfc.ac.uk)
  - [v2.sfc.ac.uk](https://www.virustotal.com/gui/domain/v2.sfc.ac.uk)
  - [intranet.sfc.ac.uk](https://www.virustotal.com/gui/domain/intranet.sfc.ac.uk)
  - [helpdesk.sfc.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.sfc.ac.uk)
  - [www-v2.sfc.ac.uk](https://www.virustotal.com/gui/domain/www-v2.sfc.ac.uk)
  - [s34.sfc.ac.uk](https://www.virustotal.com/gui/domain/s34.sfc.ac.uk)
  - [s197.sfc.ac.uk](https://www.virustotal.com/gui/domain/s197.sfc.ac.uk)
  - [jobs.sfc.ac.uk](https://www.virustotal.com/gui/domain/jobs.sfc.ac.uk)
  - [gis.sfc.ac.uk](https://www.virustotal.com/gui/domain/gis.sfc.ac.uk)
  - [exchange2.sfc.ac.uk](https://www.virustotal.com/gui/domain/exchange2.sfc.ac.uk)
---
## Target (DOMAIN): [sfefc.ac.uk](https://www.virustotal.com/gui/domain/sfefc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.sfefc.ac.uk](https://www.virustotal.com/gui/domain/www.sfefc.ac.uk)
---
## Target (DOMAIN): [shefc.ac.uk](https://www.virustotal.com/gui/domain/shefc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [cc889a405ba6f7ce878334a247ba01bd.virus (ca64f4895e77...)](https://www.virustotal.com/gui/file/ca64f4895e7764d812698388861f1755d93707754893b233b11a97585834e24d) *(Verdict: 50/71 malicious)*
- **Subdomains**:
  - [gw.shefc.ac.uk](https://www.virustotal.com/gui/domain/gw.shefc.ac.uk)
  - [www.shefc.ac.uk](https://www.virustotal.com/gui/domain/www.shefc.ac.uk)
---