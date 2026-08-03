# GTI Analysis Report
Generated on: 2026-07-31 13:11:30


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target Analysis**: [ipem.ac.uk](https://www.virustotal.com/gui/domain/ipem.ac.uk)  
**Date of Evaluation**: July 31, 2026  
**Assessment Verdict**: UNDETECTED (0/91 Vendor Detection Rate)  
**Overall Risk Severity**: NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [ipem.ac.uk](https://www.virustotal.com/gui/domain/ipem.ac.uk) (Institute of Physics and Engineering in Medicine). The dataset collected via VirusTotal/GTI indicates a benign posture, with **0 out of 91 security vendors** flagging the primary domain as malicious or suspicious. 

Analysis of connected infrastructure, including associated URLs, IP resolution history, and subdomains, reveals no active malicious activity, command-and-control (C2) associations, malware hosting, or phishing campaigns. The historical IP resolutions trace a standard infrastructure evolution, culminating in current hosting on Microsoft Azure infrastructure ([51.104.28.72](https://www.virustotal.com/gui/ip-address/51.104.28.72)). 

While the assessment indicates **zero active external threats**, routine hygiene risks exist regarding surface exposure—specifically open dev/staging subdomains such as [staging.ipem.ac.uk](https://www.virustotal.com/gui/domain/staging.ipem.ac.uk) and legacy endpoints like [old.ipem.ac.uk](https://www.virustotal.com/gui/domain/old.ipem.ac.uk).

---

## II. Threat Actors and Campaigns

Based on current global threat intelligence correlation:
* **Identified Threat Actors**: **None.** No state-sponsored (APT) or financially motivated threat actor groups are currently associated with [ipem.ac.uk](https://www.virustotal.com/gui/domain/ipem.ac.uk) or its resolved IP assets.
* **Active Campaigns**: **None.** There is no evidence of active watering hole attacks, credential harvesting campaigns, or malware delivery operations utilizing [ipem.ac.uk](https://www.virustotal.com/gui/domain/ipem.ac.uk) or its associated infrastructure.

Academic and medical research organisations remain generalized targets for intellectual property theft and opportunistic phishing; however, no adversary presence or telemetry overlaps have been detected in relation to this domain.

---

## III. Actionable Summary

### Prioritized Remediation & Hygiene Steps

1. **Subdomain Surface Reduction**:
   * Review and prune unnecessary or legacy subdomains. Subdomains such as [old.ipem.ac.uk](https://www.virustotal.com/gui/domain/old.ipem.ac.uk), [staging.ipem.ac.uk](https://www.virustotal.com/gui/domain/staging.ipem.ac.uk), and [localhost.ipem.ac.uk](https://www.virustotal.com/gui/domain/localhost.ipem.ac.uk) should be evaluated for dangling CNAME records (subdomain takeover risks) and restricted from public access if no longer required.
2. **Mail & Identity Infrastructure Security**:
   * Ensure strict SPF, DKIM, and DMARC (`p=reject`) policies are enforced on mail endpoints, specifically [mail.ipem.ac.uk](https://www.virustotal.com/gui/domain/mail.ipem.ac.uk), [email.ipem.ac.uk](https://www.virustotal.com/gui/domain/email.ipem.ac.uk), and [autodiscover.ipem.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ipem.ac.uk) to prevent identity spoofing.
3. **Continuous Asset Monitoring**:
   * Audit public-facing resources, such as ASPX web applications (e.g., [https://ipem.ac.uk/scientificjournalspublications/mrisafetynotices.aspx](https://www.virustotal.com/gui/url/2531243596115d16749003dfbf301300c5cc1867793176a28a49b90defb30810)), ensuring underlying ASP.NET software components are fully patched against deserialization or Remote Code Execution (RCE) vulnerabilities.

### Draft YARA Rule
Although no malware samples were observed, the following hunting rule is generated to proactively inspect web root directories hosting ASP.NET applications under [ipem.ac.uk](https://www.virustotal.com/gui/domain/ipem.ac.uk) for potential web shell injections.

```yara
rule Hunt_ASPX_WebShell_Generic {
    meta:
        description = "Proactive threat hunting rule for malicious ASPX web shell artifacts in IIS/ASP.NET web applications"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $aspx_header = "<%@ Page" ascii wide nocase
        $cmd_exec1 = "System.Diagnostics.Process" ascii wide
        $cmd_exec2 = "ProcessStartInfo" ascii wide
        $shell1 = "cmd.exe" ascii wide nocase
        $shell2 = "powershell.exe" ascii wide nocase
    condition:
        $aspx_header and (any of ($cmd_exec*)) and (any of ($shell*))
}
```

### Network Blocklist Candidates
Because zero threat activity was identified across security vendors, **no active blocking is recommended** for these infrastructure elements. Blocking these legitimate domains or IPs would disrupt operational traffic.

* **Malicious IPs**: *None identified.*
* **Malicious Domains**: *None identified.*

*(Note: Active resolution IP [51.104.28.72](https://www.virustotal.com/gui/ip-address/51.104.28.72) belongs to legitimate Microsoft Azure Cloud Services in the UK South region).*

---

## IV. Key Threats Identified

No malicious entities, malware payloads, or exploit vectors were identified during this assessment.

### Severity Breakdown:

* **Critical Severity**: None
* **High Severity**: None
* **Medium Severity**: None
* **Low / Informational**:
  * **Attack Surface Footprint**: Presence of multiple operational and administrative subdomains including [crm.ipem.ac.uk](https://www.virustotal.com/gui/domain/crm.ipem.ac.uk), [events.ipem.ac.uk](https://www.virustotal.com/gui/domain/events.ipem.ac.uk), [learn.ipem.ac.uk](https://www.virustotal.com/gui/domain/learn.ipem.ac.uk), and [mycareerpath.ipem.ac.uk](https://www.virustotal.com/gui/domain/mycareerpath.ipem.ac.uk). These domains increase the attack surface and must maintain strong authentication and TLS security controls.

---

## V. Undetected/Benign Observations

All observed domains, URLs, and historical IP addresses evaluated in this dataset returned fully benign/clean verdicts across all security vendors.

### Benign Domains & Subdomains
The main domain [ipem.ac.uk](https://www.virustotal.com/gui/domain/ipem.ac.uk) and its subdomains were evaluated with clean scores:
* [ipem.ac.uk](https://www.virustotal.com/gui/domain/ipem.ac.uk) (0/91 security vendors flagged)
* [www.ipem.ac.uk](https://www.virustotal.com/gui/domain/www.ipem.ac.uk)
* [learn.ipem.ac.uk](https://www.virustotal.com/gui/domain/learn.ipem.ac.uk)
* [old.ipem.ac.uk](https://www.virustotal.com/gui/domain/old.ipem.ac.uk)
* [my.ipem.ac.uk](https://www.virustotal.com/gui/domain/my.ipem.ac.uk)
* [localhost.ipem.ac.uk](https://www.virustotal.com/gui/domain/localhost.ipem.ac.uk)
* [webserver.ipem.ac.uk](https://www.virustotal.com/gui/domain/webserver.ipem.ac.uk)
* [mail.ipem.ac.uk](https://www.virustotal.com/gui/domain/mail.ipem.ac.uk)
* [autodiscover.ipem.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ipem.ac.uk)
* [crm.ipem.ac.uk](https://www.virustotal.com/gui/domain/crm.ipem.ac.uk)
* [staging.ipem.ac.uk](https://www.virustotal.com/gui/domain/staging.ipem.ac.uk)
* [landing.ipem.ac.uk](https://www.virustotal.com/gui/domain/landing.ipem.ac.uk)
* [mycareerpath.ipem.ac.uk](https://www.virustotal.com/gui/domain/mycareerpath.ipem.ac.uk)
* [email.ipem.ac.uk](https://www.virustotal.com/gui/domain/email.ipem.ac.uk)
* [events.ipem.ac.uk](https://www.virustotal.com/gui/domain/events.ipem.ac.uk)

### Benign Contacted / Associated URLs
All analyzed URLs represent standard institutional web assets, scientific publications, and PDF documentation, showing zero malicious detections:
* [http://www.ipem.ac.uk/](https://www.virustotal.com/gui/url/63c782f95fbb027499f1c69764faa22c122f62882fbae75a742577370021616d) (0/91 malicious)
* [https://ipem.ac.uk/](https://www.virustotal.com/gui/url/4d301de440c4ab1fa411f237773f8f8046731e8fc8f3a0a1bcb155b4e1e8da5b) (0/92 malicious)
* [http://ipem.ac.uk/](https://www.virustotal.com/gui/url/9026580d5b6fbad3cbe7c794d454592cc7b7f6e81cac15abd2c7f48074baf63f) (0/92 malicious)
* [https://www.ipem.ac.uk/](https://www.virustotal.com/gui/url/55321e0b2153208410d33ddce860d81590a8c57f9f48452730902174eca6785e) (0/94 malicious)
* [http://ipem.ac.uk/publications/wwp.pdf](https://www.virustotal.com/gui/url/d60681e006bbdf041fef5b11822e245138486d5597ea571e1c49edf9746b6d3c) (0/94 malicious)
* [https://ipem.ac.uk/scientificjournalspublications/mrisafetynotices.aspx](https://www.virustotal.com/gui/url/2531243596115d16749003dfbf301300c5cc1867793176a28a49b90defb30810) (0/93 malicious)

### Historical IP Resolutions
The domain's historical IP resolutions map to standard hosting environments and cloud providers, with zero malicious flags:
* [51.104.28.72](https://www.virustotal.com/gui/ip-address/51.104.28.72) (Active since July 2025 – Microsoft Azure UK)
* [78.40.147.146](https://www.virustotal.com/gui/ip-address/78.40.147.146) (Observed March 2022)
* [162.13.248.11](https://www.virustotal.com/gui/ip-address/162.13.248.11) (Observed August 2019)
* [83.138.171.216](https://www.virustotal.com/gui/ip-address/83.138.171.216) (Observed September 2014)

---

## Target (DOMAIN): [ipem.ac.uk](https://www.virustotal.com/gui/domain/ipem.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.ipem.ac.uk/](https://www.virustotal.com/gui/url/63c782f95fbb027499f1c69764faa22c122f62882fbae75a742577370021616d) *(Verdict: 0/91 malicious)*
  - [https://ipem.ac.uk/](https://www.virustotal.com/gui/url/4d301de440c4ab1fa411f237773f8f8046731e8fc8f3a0a1bcb155b4e1e8da5b) *(Verdict: 0/92 malicious)*
  - [http://ipem.ac.uk/publications/wwp.pdf](https://www.virustotal.com/gui/url/d60681e006bbdf041fef5b11822e245138486d5597ea571e1c49edf9746b6d3c) *(Verdict: 0/94 malicious)*
  - [http://ipem.ac.uk/](https://www.virustotal.com/gui/url/9026580d5b6fbad3cbe7c794d454592cc7b7f6e81cac15abd2c7f48074baf63f) *(Verdict: 0/92 malicious)*
  - [https://www.ipem.ac.uk/](https://www.virustotal.com/gui/url/55321e0b2153208410d33ddce860d81590a8c57f9f48452730902174eca6785e) *(Verdict: 0/94 malicious)*
  - [https://ipem.ac.uk/scientificjournalspublications/mrisafetynotices.aspx](https://www.virustotal.com/gui/url/2531243596115d16749003dfbf301300c5cc1867793176a28a49b90defb30810) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [51.104.28.72](https://www.virustotal.com/gui/ip-address/51.104.28.72) *(Date: 2025-07-17)*
  - [78.40.147.146](https://www.virustotal.com/gui/ip-address/78.40.147.146) *(Date: 2022-03-16)*
  - [162.13.248.11](https://www.virustotal.com/gui/ip-address/162.13.248.11) *(Date: 2019-08-22)*
  - [83.138.171.216](https://www.virustotal.com/gui/ip-address/83.138.171.216) *(Date: 2014-09-17)*
- **Subdomains**:
  - [learn.ipem.ac.uk](https://www.virustotal.com/gui/domain/learn.ipem.ac.uk)
  - [old.ipem.ac.uk](https://www.virustotal.com/gui/domain/old.ipem.ac.uk)
  - [my.ipem.ac.uk](https://www.virustotal.com/gui/domain/my.ipem.ac.uk)
  - [localhost.ipem.ac.uk](https://www.virustotal.com/gui/domain/localhost.ipem.ac.uk)
  - [webserver.ipem.ac.uk](https://www.virustotal.com/gui/domain/webserver.ipem.ac.uk)
  - [ipem.ac.uk](https://www.virustotal.com/gui/domain/ipem.ac.uk)
  - [mail.ipem.ac.uk](https://www.virustotal.com/gui/domain/mail.ipem.ac.uk)
  - [autodiscover.ipem.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ipem.ac.uk)
  - [crm.ipem.ac.uk](https://www.virustotal.com/gui/domain/crm.ipem.ac.uk)
  - [staging.ipem.ac.uk](https://www.virustotal.com/gui/domain/staging.ipem.ac.uk)
  - [landing.ipem.ac.uk](https://www.virustotal.com/gui/domain/landing.ipem.ac.uk)
  - [mycareerpath.ipem.ac.uk](https://www.virustotal.com/gui/domain/mycareerpath.ipem.ac.uk)
  - [email.ipem.ac.uk](https://www.virustotal.com/gui/domain/email.ipem.ac.uk)
  - [events.ipem.ac.uk](https://www.virustotal.com/gui/domain/events.ipem.ac.uk)
  - [www.ipem.ac.uk](https://www.virustotal.com/gui/domain/www.ipem.ac.uk)
---