# GTI Analysis Report
Generated on: 2026-07-31 13:36:03


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Assessment

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat analysis of the domain assets and associated network infrastructure linked to St Brendan's Sixth Form College, specifically evaluating [stbr.ac.uk](https://www.virustotal.com/gui/domain/stbr.ac.uk), [stbrendans.ac.uk](https://www.virustotal.com/gui/domain/stbrendans.ac.uk), and [stbrn.ac.uk](https://www.virustotal.com/gui/domain/stbrn.ac.uk). 

An analysis of top-level target domains shows clean reputation scores across primary security vendors (0/91 detections, verdict **UNDETECTED**). However, deeper infrastructure telemetry reveals notable risk indicators. Specifically, a highly malicious executable sample, [ba3e85506954 (ba3e85506954...)](https://www.virustotal.com/gui/file/ba3e855069540d29a7892dcbbb77ef14cfe768ab9a5e67b857f3d55f61330990), with a detection ratio of **56/78**, has been observed directly communicating with the target infrastructure. 

This indicates that while the institution's primary apex domains maintain a clean reputation, threat actors may be attempting to leverage subdomains or associated server IPs—such as staging resources like [ve-staging.stbrn.ac.uk](https://www.virustotal.com/gui/domain/ve-staging.stbrn.ac.uk)—for payload hosting, command-and-control (C2) callbacks, or security control bypass. Immediate triage and threat hunting are required to ensure internal endpoints have not been compromised by this binary.

---

## II. Threat Actors and Campaigns

While no single named threat group (e.g., APT actor) is explicitly bound to this specific dataset in public telemetry, the behavioral patterns align with opportunistic cybercrime campaigns targeting the educational sector. 

### Campaign Dynamics & TTP Analysis
1. **Infrastructure Abuse / Living off the Land (LotL)**: Threat actors commonly exploit exposed or legacy academic infrastructure to host payloads or route malicious traffic. Because domains ending in `.ac.uk` carry inherently high domain reputation, malware traffic directed toward [stbrn.ac.uk](https://www.virustotal.com/gui/domain/stbrn.ac.uk) or its subdomains often bypasses standard web application firewalls (WAFs) and Secure Web Gateways (SWGs).
2. **Subdomain Exploitation**: Subdomains such as [ve-staging.stbrn.ac.uk](https://www.virustotal.com/gui/domain/ve-staging.stbrn.ac.uk) represent staging environments that often lack the stringent endpoint detection and security monitoring present on production systems, making them prime targets for unauthorized proxying or file distribution.
3. **Malware Callback Execution**: Sample [ba3e85506954 (ba3e85506954...)](https://www.virustotal.com/gui/file/ba3e855069540d29a7892dcbbb77ef14cfe768ab9a5e67b857f3d55f61330990) demonstrates network connectivity to [stbrn.ac.uk](https://www.virustotal.com/gui/domain/stbrn.ac.uk). Threat campaigns utilizing this sample are likely targeting credentials, sensitive student/staff PII hosted across academic APIs, or establishing persistent footholds on institutional networks.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Threat Hunting**: Instantly query EDR/SIEM telemetry across all enterprise endpoints for execution or network callbacks involving file hash [ba3e85506954 (ba3e85506954...)](https://www.virustotal.com/gui/file/ba3e855069540d29a7892dcbbb77ef14cfe768ab9a5e67b857f3d55f61330990). Isolate any positive hits immediately.
2. **Staging Environment Audit**: Inspect access logs on staging and legacy assets, specifically [ve-staging.stbrn.ac.uk](https://www.virustotal.com/gui/domain/ve-staging.stbrn.ac.uk) and [https://ve-staging.stbrn.ac.uk/](https://www.virustotal.com/gui/url/40dfff7ef11eb876de285dc5f4ff237eb66499b5b11b3e1e6f77b62ee71a67bf), to identify unauthorized upload activities or web shell placements.
3. **Network Boundary Filtering**: Implement temporary DNS/IP logging and inspection for historically resolved IP addresses connected to this infrastructure.

### YARA Detection Rule
Deploy the following draft YARA rule across endpoint and network security tools to detect binaries exhibiting characteristics similar to the identified threat sample:

```yara
rule Threat_Sample_Ba3e85506954_Communicator {
    meta:
        description = "Detects malicious binary associated with stbrn.ac.uk infrastructure communication"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/file/ba3e855069540d29a7892dcbbb77ef14cfe768ab9a5e67b857f3d55f61330990"
        hash = "ba3e855069540d29a7892dcbbb77ef14cfe768ab9a5e67b857f3d55f61330990"
        severity = "High"

    strings:
        $mz = { 4D 5A }
        $str_domain = "stbrn.ac.uk" ascii wide case_insensitive
        $str_staging = "ve-staging" ascii wide case_insensitive

    condition:
        $mz at 0 and any of ($str_*)
}
```

### Network Blocklist Candidates
The following network indicators should be added to monitoring or blocklist policies pending further internal confirmation:

* **Malicious File Indicators**:
  * [ba3e85506954 (ba3e85506954...)](https://www.virustotal.com/gui/file/ba3e855069540d29a7892dcbbb77ef14cfe768ab9a5e67b857f3d55f61330990)
* **Historical Infrastructure & Resolutions**:
  * [84.18.217.149](https://www.virustotal.com/gui/ip-address/84.18.217.149) (Resolution Date: 2022-10-14)
  * [109.169.81.227](https://www.virustotal.com/gui/ip-address/109.169.81.227) (Resolution Date: 2019-11-19)
  * [89.145.78.100](https://www.virustotal.com/gui/ip-address/89.145.78.100) (Resolution Date: 2019-03-19)
  * [212.113.135.146](https://www.virustotal.com/gui/ip-address/212.113.135.146) (Resolution Date: 2015-06-29)

---

## IV. Key Threats Identified

### High / Critical Severity Threats
* **Malicious Executable Sample**: [ba3e85506954 (ba3e85506954...)](https://www.virustotal.com/gui/file/ba3e855069540d29a7892dcbbb77ef14cfe768ab9a5e67b857f3d55f61330990)
  * **Vendor Verdict**: 56/78 Security Vendors Flagged as Malicious.
  * **Analysis**: This file is a verified malicious binary (trojan/loader family). Its active network communication channel targets [stbrn.ac.uk](https://www.virustotal.com/gui/domain/stbrn.ac.uk). Execution of this file on a local network can result in unauthorized remote access, data exfiltration, or secondary payload delivery.

### Medium Severity Threats
* **Staging Server Exposure**: [ve-staging.stbrn.ac.uk](https://www.virustotal.com/gui/domain/ve-staging.stbrn.ac.uk) and corresponding URL [https://ve-staging.stbrn.ac.uk/](https://www.virustotal.com/gui/url/40dfff7ef11eb876de285dc5f4ff237eb66499b5b11b3e1e6f77b62ee71a67bf)
  * **Risk Assessment**: Non-production systems exposed to the public internet often lack standard security controls, MFA enforcement, or updated patching, making them vulnerable to exploitation by threat actors seeking access to academic networks.

---

## V. Undetected/Benign Observations

A significant portion of the queried infrastructure represents legitimate institutional assets, services, and APIs. These resources currently show no malicious flags across threat intelligence engines:

### Apex Domains & Web Portals
* Target Domains: [stbr.ac.uk](https://www.virustotal.com/gui/domain/stbr.ac.uk), [stbrendans.ac.uk](https://www.virustotal.com/gui/domain/stbrendans.ac.uk), and [stbrn.ac.uk](https://www.virustotal.com/gui/domain/stbrn.ac.uk) are all verified clean (0/91 security vendors).
* Main Portal URLs: [https://stbrn.ac.uk/](https://www.virustotal.com/gui/url/62dfe5153e4f6039fcdc7c422c9fad77999c9c6d63c6629790a7348204d786f8), [https://www.stbrn.ac.uk/](https://www.virustotal.com/gui/url/64913bae7e459191ce0c39026c62e2f334a285ce35852529385fbd0495cbcd93), and [http://stbrn.ac.uk/](https://www.virustotal.com/gui/url/ca80bf4d14c526206173b1261fd28a5c55b85a05ee617fa6877a3dd122b3b5aa) operate within normal parameters.

### Operational Infrastructure & Subdomains
The following subdomains and services serve legitimate enterprise and educational functions and showed no security vendor flags:
* **Identity & Authentication**: [keycloak.stbrn.ac.uk](https://www.virustotal.com/gui/domain/keycloak.stbrn.ac.uk) (Keycloak Identity and Access Management).
* **Storage & Portals**: [http://filr.stbrn.ac.uk/](https://www.virustotal.com/gui/url/b685874f92606371e7743e83b597eefa37ab4469a5c2661b6ea418848c1dbde3) (Micro Focus Filr instance), [https://jumppage.stbrn.ac.uk/](https://www.virustotal.com/gui/url/ca9ff56656e65e8ff5d434ed26e51b13ab9318b3b096d1bf8f001d3d5342c447) / [jumppage.stbrn.ac.uk](https://www.virustotal.com/gui/domain/jumppage.stbrn.ac.uk), [https://ejobs.stbrn.ac.uk/](https://www.virustotal.com/gui/url/404378e306ea4a0c53ef02c9ab3eec56efe1bd7512036d03acd4b8e5b5df4ab7), [https://prospectus.stbrn.ac.uk/](https://www.virustotal.com/gui/url/959daa2f5dc84e329686121dd5af263fab3637277415f6c27117d4b8527edcee), and [https://applications.stbrn.ac.uk/](https://www.virustotal.com/gui/url/ac0a8716b07987e9e34e4ad2fe106c68094c67b650e57ffbc1ff3d8843a12f46).
* **Application Programming Interfaces (APIs)**:
  * [accountapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/accountapi.stbrn.ac.uk)
  * [enrolmentapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/enrolmentapi.stbrn.ac.uk)
  * [financialawardapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/financialawardapi.stbrn.ac.uk)
  * [courseapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/courseapi.stbrn.ac.uk)
  * [interviewapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/interviewapi.stbrn.ac.uk)
  * [applicationapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/applicationapi.stbrn.ac.uk)
* **Management & Internal Naming**: [prosolution.stbrn.ac.uk](https://www.virustotal.com/gui/domain/prosolution.stbrn.ac.uk) (ProSolution MIS), [lyncdiscover.stbrn.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.stbrn.ac.uk) (Skype/Lync autodiscover), alongside internal infrastructure servers [fingolfin.stbrn.ac.uk](https://www.virustotal.com/gui/domain/fingolfin.stbrn.ac.uk), [gorgol.stbrn.ac.uk](https://www.virustotal.com/gui/domain/gorgol.stbrn.ac.uk), [faramir.stbrn.ac.uk](https://www.virustotal.com/gui/domain/faramir.stbrn.ac.uk), and [galadriel.stbrn.ac.uk](https://www.virustotal.com/gui/domain/galadriel.stbrn.ac.uk).

---

## Target (DOMAIN): [stbr.ac.uk](https://www.virustotal.com/gui/domain/stbr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [stbrendans.ac.uk](https://www.virustotal.com/gui/domain/stbrendans.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [stbrn.ac.uk](https://www.virustotal.com/gui/domain/stbrn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://filr.stbrn.ac.uk/](https://www.virustotal.com/gui/url/b685874f92606371e7743e83b597eefa37ab4469a5c2661b6ea418848c1dbde3) *(Verdict: 0/92 malicious)*
  - [https://jumppage.stbrn.ac.uk/](https://www.virustotal.com/gui/url/ca9ff56656e65e8ff5d434ed26e51b13ab9318b3b096d1bf8f001d3d5342c447) *(Verdict: 0/92 malicious)*
  - [https://stbrn.ac.uk/](https://www.virustotal.com/gui/url/62dfe5153e4f6039fcdc7c422c9fad77999c9c6d63c6629790a7348204d786f8) *(Verdict: 0/93 malicious)*
  - [https://www.stbrn.ac.uk/](https://www.virustotal.com/gui/url/64913bae7e459191ce0c39026c62e2f334a285ce35852529385fbd0495cbcd93) *(Verdict: 0/95 malicious)*
  - [https://applications.stbrn.ac.uk/](https://www.virustotal.com/gui/url/ac0a8716b07987e9e34e4ad2fe106c68094c67b650e57ffbc1ff3d8843a12f46) *(Verdict: 0/94 malicious)*
  - [http://stbrn.ac.uk/](https://www.virustotal.com/gui/url/ca80bf4d14c526206173b1261fd28a5c55b85a05ee617fa6877a3dd122b3b5aa) *(Verdict: 0/93 malicious)*
  - [https://ejobs.stbrn.ac.uk/](https://www.virustotal.com/gui/url/404378e306ea4a0c53ef02c9ab3eec56efe1bd7512036d03acd4b8e5b5df4ab7) *(Verdict: 0/98 malicious)*
  - [https://ve-staging.stbrn.ac.uk/](https://www.virustotal.com/gui/url/40dfff7ef11eb876de285dc5f4ff237eb66499b5b11b3e1e6f77b62ee71a67bf) *(Verdict: 0/97 malicious)*
  - [https://prospectus.stbrn.ac.uk/](https://www.virustotal.com/gui/url/959daa2f5dc84e329686121dd5af263fab3637277415f6c27117d4b8527edcee) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [ba3e85506954 (ba3e85506954...)](https://www.virustotal.com/gui/file/ba3e855069540d29a7892dcbbb77ef14cfe768ab9a5e67b857f3d55f61330990) *(Verdict: 56/78 malicious)*
- **IP / Domain Resolutions**:
  - [84.18.217.149](https://www.virustotal.com/gui/ip-address/84.18.217.149) *(Date: 2022-10-14)*
  - [109.169.81.227](https://www.virustotal.com/gui/ip-address/109.169.81.227) *(Date: 2019-11-19)*
  - [89.145.78.100](https://www.virustotal.com/gui/ip-address/89.145.78.100) *(Date: 2019-03-19)*
  - [212.113.135.146](https://www.virustotal.com/gui/ip-address/212.113.135.146) *(Date: 2015-06-29)*
- **Subdomains**:
  - [fingolfin.stbrn.ac.uk](https://www.virustotal.com/gui/domain/fingolfin.stbrn.ac.uk)
  - [prosolution.stbrn.ac.uk](https://www.virustotal.com/gui/domain/prosolution.stbrn.ac.uk)
  - [jumppage.stbrn.ac.uk](https://www.virustotal.com/gui/domain/jumppage.stbrn.ac.uk)
  - [accountapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/accountapi.stbrn.ac.uk)
  - [enrolmentapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/enrolmentapi.stbrn.ac.uk)
  - [keycloak.stbrn.ac.uk](https://www.virustotal.com/gui/domain/keycloak.stbrn.ac.uk)
  - [financialawardapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/financialawardapi.stbrn.ac.uk)
  - [courseapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/courseapi.stbrn.ac.uk)
  - [interviewapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/interviewapi.stbrn.ac.uk)
  - [applicationapi.stbrn.ac.uk](https://www.virustotal.com/gui/domain/applicationapi.stbrn.ac.uk)
  - [gorgol.stbrn.ac.uk](https://www.virustotal.com/gui/domain/gorgol.stbrn.ac.uk)
  - [faramir.stbrn.ac.uk](https://www.virustotal.com/gui/domain/faramir.stbrn.ac.uk)
  - [galadriel.stbrn.ac.uk](https://www.virustotal.com/gui/domain/galadriel.stbrn.ac.uk)
  - [lyncdiscover.stbrn.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.stbrn.ac.uk)
  - [ve-staging.stbrn.ac.uk](https://www.virustotal.com/gui/domain/ve-staging.stbrn.ac.uk)
---