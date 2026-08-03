# GTI Analysis Report
Generated on: 2026-07-31 13:19:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Targets**: Academic Infrastructure & Associated Entities ([gowales.ac.uk](https://www.virustotal.com/gui/domain/gowales.ac.uk), [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk))

---

## I. Executive Summary

A comprehensive threat intelligence synthesis was conducted using VirusTotal/GTI telemetry focusing on two key primary educational/government domains in the United Kingdom: [gowales.ac.uk](https://www.virustotal.com/gui/domain/gowales.ac.uk) and [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk) (Higher Education Funding Council for Wales).

### Key Findings:
1. **Infrastructure Security Posture**: Both target domains currently display a clean security profile. Security vendors have registered zero malicious flags (0/91) across both [gowales.ac.uk](https://www.virustotal.com/gui/domain/gowales.ac.uk) and [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk).
2. **Communicating Artifacts**: A single communicating file was identified in association with [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk): an ASP.NET application file titled [display.aspx (3c6ed11789d2...)](https://www.virustotal.com/gui/file/3c6ed11789d2907b6d93d05fcd6c26a30a1a65097a59f14ab650eceb442983ab). Scans across 75 security engines returned 0 malicious detections, confirming its current status as benign.
3. **Attack Surface & Exposure**: While no active malicious activity was detected, the infrastructure landscape reveals a broad exposure surface. Specifically, subdomains such as [fuzz.hefcw.ac.uk](https://www.virustotal.com/gui/domain/fuzz.hefcw.ac.uk) (potentially associated with vulnerability scanning or development), [hefcw-test.hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw-test.hefcw.ac.uk), and remote access entry points like [securevpn.hefcw.ac.uk](https://www.virustotal.com/gui/domain/securevpn.hefcw.ac.uk) present potential targets for future opportunistic threat campaigns.

Overall, the risk assessment score for the evaluated assets remains **LOW / NONE**. Continuous monitoring and surface reduction are recommended to maintain this posture.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the current threat intelligence feeds and multi-engine telemetry:
* **Attribution**: No Advanced Persistent Threat (APT) groups, threat groups, or known cybercrime syndicates are currently linked to the evaluated domains or communication endpoints.
* **Malware Families**: No signatures associated with known threat actor toolkits (e.g., Cobalt Strike, Web Shell payloads, Infostealers) were observed in relation to the primary domains or communicating files.

### Campaign Analysis
* **Active Campaigns**: There are no active malicious campaigns identified targeting or utilizing [gowales.ac.uk](https://www.virustotal.com/gui/domain/gowales.ac.uk) or [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk) as command-and-control (C2) or payload hosting infrastructure.
* **Historical/Opportunistic Threat Profile**: While no campaign is actively flagged, academic and educational administration domains routinely face threats related to credential harvesting and phishing campaigns. The existence of exposed remote services like [securevpn.hefcw.ac.uk](https://www.virustotal.com/gui/domain/securevpn.hefcw.ac.uk) and webmail portals like [mail.hefcw.ac.uk](https://www.virustotal.com/gui/domain/mail.hefcw.ac.uk) and [newmail.hefcw.ac.uk](https://www.virustotal.com/gui/domain/newmail.hefcw.ac.uk) makes these assets logical targets for future initial access brokers (IABs).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Reduce Public Test/Fuzzing Surface**:
   * Audit public access to subdomains such as [fuzz.hefcw.ac.uk](https://www.virustotal.com/gui/domain/fuzz.hefcw.ac.uk) and [hefcw-test.hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw-test.hefcw.ac.uk). Ensure testing endpoints are restricted behind internal access controls or IP allowlists.
2. **Web Application Security Review**:
   * Inspect web application components handling dynamic requests, such as [display.aspx (3c6ed11789d2...)](https://www.virustotal.com/gui/file/3c6ed11789d2907b6d93d05fcd6c26a30a1a65097a59f14ab650eceb442983ab), to ensure robust input validation, preventing potential SQL Injection (SQLi) or Arbitrary File Upload attacks.
3. **Identity and Access Management (IAM)**:
   * Enforce mandatory Multi-Factor Authentication (MFA) across exposed authentication portals including [securevpn.hefcw.ac.uk](https://www.virustotal.com/gui/domain/securevpn.hefcw.ac.uk), [mail.hefcw.ac.uk](https://www.virustotal.com/gui/domain/mail.hefcw.ac.uk), and [autodiscover.hefcw.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hefcw.ac.uk).

### YARA Rule Signature
To proactively monitor for potentially malicious ASPX webshell execution or suspicious code injection targeting ASP.NET application environments (similar to [display.aspx (3c6ed11789d2...)](https://www.virustotal.com/gui/file/3c6ed11789d2907b6d93d05fcd6c26a30a1a65097a59f14ab650eceb442983ab)), deploy the following detection rule:

```yara
rule Suspicious_ASPX_Webshell_Patterns {
    meta:
        description = "Detects suspicious execution patterns and commands in ASPX web applications"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "High"
        reference = "Internal Baseline Threat Monitoring"

    strings:
        $aspx_header = "<%@ Page" ascii case_insensitive
        $csharp_code = "Language=\"C#\"" ascii case_insensitive
        $proc_start = "System.Diagnostics.Process.Start" ascii
        $cmd_exec = "cmd.exe" ascii case_insensitive
        $ps_exec = "powershell.exe" ascii case_insensitive
        $enc_payload = "FromBase64String" ascii

    condition:
        $aspx_header and $csharp_code and ($proc_start or $cmd_exec or $ps_exec or $enc_payload)
}
```

### Network Monitoring & Infrastructure Candidates
While no assets are currently confirmed malicious, the following infrastructure resolutions should be logged for anomalies in network egress/ingress telemetry:

* **Monitoring Candidates (IP Infrastructure)**:
  * [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) (Active hosting node for [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk))
  * [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) (Active hosting node for [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk))
  * [192.124.249.65](https://www.virustotal.com/gui/ip-address/192.124.249.65) (Historical hosting node for [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk))
  * [137.44.60.27](https://www.virustotal.com/gui/ip-address/137.44.60.27) (Historical node for [gowales.ac.uk](https://www.virustotal.com/gui/domain/gowales.ac.uk))

* **Domains to Audit**:
  * [fuzz.hefcw.ac.uk](https://www.virustotal.com/gui/domain/fuzz.hefcw.ac.uk)
  * [hefcw-test.hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw-test.hefcw.ac.uk)

---

## IV. Key Threats Identified

Threat findings categorized strictly by severity levels based on engine detection ratios and vulnerability analysis:

### 1. Critical Severity Threats
* *No critical severity files, malware, or compromised endpoints were observed in the dataset.*

### 2. High Severity Threats
* *No high severity threats were identified.*

### 3. Medium Severity / Attack Surface Threats
* **Asset Name**: Subdomain Exposure – [fuzz.hefcw.ac.uk](https://www.virustotal.com/gui/domain/fuzz.hefcw.ac.uk)
  * **Type**: Exposed Development/Testing Infrastructure
  * **Risk Assessment**: The term "fuzz" typically denotes fuzzing or dynamic security testing environments. If accessible publicly, it can provide adversary intelligence regarding known security weaknesses or leak internal debug details.

### 4. Low Severity / Non-Malicious Technical Artifacts
* **File Identifier**: [display.aspx (3c6ed11789d2...)](https://www.virustotal.com/gui/file/3c6ed11789d2907b6d93d05fcd6c26a30a1a65097a59f14ab650eceb442983ab)
  * **Hash**: `3c6ed11789d2907b6d93d05fcd6c26a30a1a65097a59f14ab650eceb442983ab`
  * **Detection Verdict**: 0/75 engines (Clean / Undetected)
  * **Context**: Associated as a communicating file with [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk). This ASP.NET dynamic script acts as a legitimate component of the web service architecture.

---

## V. Undetected/Benign Observations

A total analysis of benign assets indicates clean infrastructure operating within normal operational parameters. 

### 1. Primary Domains and URLs
* **Target Domain**: [gowales.ac.uk](https://www.virustotal.com/gui/domain/gowales.ac.uk)
  * **Status**: Clean (0/91 vendors)
  * **Associated URLs**: [http://gowales.ac.uk/](https://www.virustotal.com/gui/url/a63a9b133ae0eae6b31f058b66d6b5caa463a1e94f80c41c5baabe1250035520) (0/71 malicious)
  * **Associated Subdomain**: [www.gowales.ac.uk](https://www.virustotal.com/gui/domain/www.gowales.ac.uk)
* **Target Domain**: [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk)
  * **Status**: Clean (0/91 vendors)
  * **Associated URLs**:
    * [https://hefcw.ac.uk/](https://www.virustotal.com/gui/url/62dd28289de01257c646f03f50b435ad4f447b5c9ad7d01e18c5995ac284ea17) (0/92 malicious)
    * [http://hefcw.ac.uk/](https://www.virustotal.com/gui/url/d206398cdf6265a5005d4416a796604c5def80808bda1dcccde133dd796b495f) (0/92 malicious)
    * [https://www.hefcw.ac.uk/](https://www.virustotal.com/gui/url/80abbb2de84156e255493916e78b921be871d584035ea2ea0914aa25a61fafc3) (0/91 malicious)

### 2. IP Resolution History
* [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) – Resolved on 2024-09-11 (Managed hosting environment)
* [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) – Resolved on 2024-09-11 (Managed hosting environment)
* [192.124.249.65](https://www.virustotal.com/gui/ip-address/192.124.249.65) – Historical resolution on 2021-07-14 (Web Application Firewall / Proxy distribution)
* [137.44.60.27](https://www.virustotal.com/gui/ip-address/137.44.60.27) – Historical resolution on 2019-11-30 (Academic network block / JANET)

### 3. Enumerated Subdomain Assets
The following legitimate subdomains were cataloged during infrastructure mapping. All subdomains show non-malicious indicators and correspond to enterprise academic web hosting, remote connectivity, and collaboration services:
* Base Domain & Web Servers: [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk), [www.hefcw.ac.uk](https://www.virustotal.com/gui/domain/www.hefcw.ac.uk), [newwww.hefcw.ac.uk](https://www.virustotal.com/gui/domain/newwww.hefcw.ac.uk), [hefcw-production.hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw-production.hefcw.ac.uk)
* Testing Environments: [hefcw-test.hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw-test.hefcw.ac.uk), [fuzz.hefcw.ac.uk](https://www.virustotal.com/gui/domain/fuzz.hefcw.ac.uk)
* Messaging & Email Services: [mail.hefcw.ac.uk](https://www.virustotal.com/gui/domain/mail.hefcw.ac.uk), [newmail.hefcw.ac.uk](https://www.virustotal.com/gui/domain/newmail.hefcw.ac.uk), [autodiscover.hefcw.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hefcw.ac.uk), [archive.hefcw.ac.uk](https://www.virustotal.com/gui/domain/archive.hefcw.ac.uk)
* Remote Access & Institutional Mobility: [securevpn.hefcw.ac.uk](https://www.virustotal.com/gui/domain/securevpn.hefcw.ac.uk), [eduroam1.hefcw.ac.uk](https://www.virustotal.com/gui/domain/eduroam1.hefcw.ac.uk), [wireless.hefcw.ac.uk](https://www.virustotal.com/gui/domain/wireless.hefcw.ac.uk), [meetings.hefcw.ac.uk](https://www.virustotal.com/gui/domain/meetings.hefcw.ac.uk)

---

## Target (DOMAIN): [gowales.ac.uk](https://www.virustotal.com/gui/domain/gowales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gowales.ac.uk/](https://www.virustotal.com/gui/url/a63a9b133ae0eae6b31f058b66d6b5caa463a1e94f80c41c5baabe1250035520) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [137.44.60.27](https://www.virustotal.com/gui/ip-address/137.44.60.27) *(Date: 2019-11-30)*
- **Subdomains**:
  - [www.gowales.ac.uk](https://www.virustotal.com/gui/domain/www.gowales.ac.uk)
---
## Target (DOMAIN): [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hefcw.ac.uk/](https://www.virustotal.com/gui/url/62dd28289de01257c646f03f50b435ad4f447b5c9ad7d01e18c5995ac284ea17) *(Verdict: 0/92 malicious)*
  - [http://hefcw.ac.uk/](https://www.virustotal.com/gui/url/d206398cdf6265a5005d4416a796604c5def80808bda1dcccde133dd796b495f) *(Verdict: 0/92 malicious)*
  - [https://www.hefcw.ac.uk/](https://www.virustotal.com/gui/url/80abbb2de84156e255493916e78b921be871d584035ea2ea0914aa25a61fafc3) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [display.aspx (3c6ed11789d2...)](https://www.virustotal.com/gui/file/3c6ed11789d2907b6d93d05fcd6c26a30a1a65097a59f14ab650eceb442983ab) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2024-09-11)*
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2024-09-11)*
  - [192.124.249.65](https://www.virustotal.com/gui/ip-address/192.124.249.65) *(Date: 2021-07-14)*
- **Subdomains**:
  - [hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw.ac.uk)
  - [fuzz.hefcw.ac.uk](https://www.virustotal.com/gui/domain/fuzz.hefcw.ac.uk)
  - [hefcw-production.hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw-production.hefcw.ac.uk)
  - [newwww.hefcw.ac.uk](https://www.virustotal.com/gui/domain/newwww.hefcw.ac.uk)
  - [newmail.hefcw.ac.uk](https://www.virustotal.com/gui/domain/newmail.hefcw.ac.uk)
  - [archive.hefcw.ac.uk](https://www.virustotal.com/gui/domain/archive.hefcw.ac.uk)
  - [hefcw-test.hefcw.ac.uk](https://www.virustotal.com/gui/domain/hefcw-test.hefcw.ac.uk)
  - [eduroam1.hefcw.ac.uk](https://www.virustotal.com/gui/domain/eduroam1.hefcw.ac.uk)
  - [autodiscover.hefcw.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hefcw.ac.uk)
  - [mail.hefcw.ac.uk](https://www.virustotal.com/gui/domain/mail.hefcw.ac.uk)
  - [wireless.hefcw.ac.uk](https://www.virustotal.com/gui/domain/wireless.hefcw.ac.uk)
  - [meetings.hefcw.ac.uk](https://www.virustotal.com/gui/domain/meetings.hefcw.ac.uk)
  - [securevpn.hefcw.ac.uk](https://www.virustotal.com/gui/domain/securevpn.hefcw.ac.uk)
  - [www.hefcw.ac.uk](https://www.virustotal.com/gui/domain/www.hefcw.ac.uk)
---