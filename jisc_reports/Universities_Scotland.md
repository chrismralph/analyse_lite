# GTI Analysis Report
Generated on: 2026-07-31 13:40:21


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Sector Infrastructure Threat & Posture Assessment

---

## I. Executive Summary

This executive threat intelligence report presents an in-depth analysis of telemetry gathered from VirusTotal / Global Threat Intelligence (GTI) regarding core UK academic web infrastructure—specifically focusing on the domains [scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/scottishuniversitygovernance.ac.uk) and [universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/universities-scotland.ac.uk).

### Key Findings & Threat Trends:
* **Current Threat Posture**: Both target domains currently present an **UNDETECTED** verdict with a **NONE** overall severity rating across all participating security vendor engines (0/91 flags).
* **Malicious File Activity**: No malicious payloads, executable binaries, or active exploit documents were observed communicating directly with or hosted on these primary domain structures.
* **Attack Surface & Perimeter Risk**: Analysis of associated subdomains reveals typical enterprise web hosting and email configurations (e.g., cPanel administrative management, Webmail, FTP, SIP, and Autodiscover services). While benign, these management interfaces frequently represent high-value targets for credential harvesting, brute-force attacks, and social engineering campaigns targeting higher education institutions.
* **Infrastructure Footprint**: The monitored assets span multiple historical and active IP resolutions in European IP space, presenting standard web server hosting profiles.

---

## II. Threat Actors and Campaigns

Based on the aggregated dataset provided, **no explicit Threat Actor groups (e.g., APTs) or organized malware campaigns** were detected interacting directly with [scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/scottishuniversitygovernance.ac.uk) or [universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/universities-scotland.ac.uk). 

### Contextual Sector Threats
While active attribution is absent in this specific telemetry set, the academic sector remains a prime target for threat actors specializing in:
1. **Credential Harvesting Campaigns**: Adversaries targeting Webmail and cPanel management endpoints (e.g., [webmail.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/webmail.universities-scotland.ac.uk) and [cpanel.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/cpanel.scottishuniversitygovernance.ac.uk)) via lookalike login portals.
2. **Business Email Compromise (BEC)**: Exploitation of mail exchange subdomains such as [mail.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/mail.scottishuniversitygovernance.ac.uk) or [mail.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/mail.universities-scotland.ac.uk).
3. **Domain Typosquatting / Brand Abuse**: Creation of rogue domains mimicking academic governance boards to deliver phishing payloads or malware.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Administrative Access Control**: Restrict public internet access to cPanel management consoles ([cpanel.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/cpanel.scottishuniversitygovernance.ac.uk) and [cpanel.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/cpanel.universities-scotland.ac.uk)) behind an IP allowlist, administrative VPN, or Web Application Firewall (WAF) enforcing Multi-Factor Authentication (MFA).
2. **Mail & Communication Security**: Ensure Multi-Factor Authentication (MFA) is strictly enforced for all users interacting with webmail portals ([webmail.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/webmail.scottishuniversitygovernance.ac.uk) and [webmail.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/webmail.universities-scotland.ac.uk)). Enforce strict SPF, DKIM, and DMARC policies (`p=reject`) on both primary domains.
3. **FTP & Legacy Protocol Audit**: Review security policies on [ftp.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/ftp.universities-scotland.ac.uk) and disable unencrypted protocol access, favoring SFTP/FTPS with key-based authentication.

### Draft YARA Detection Rule
The following YARA rule is designed for threat hunting across web server directories or email attachment dumps to identify potential phishing templates or scripts referencing these target institutional domains alongside sensitive control endpoints:

```yara
rule Hunt_Academic_Phishing_Artifacts {
    meta:
        description = "Detects web scripts or phishing artifacts referencing target Scottish university domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain1 = "scottishuniversitygovernance.ac.uk" ascii wide nocase
        $domain2 = "universities-scotland.ac.uk" ascii wide nocase
        $endpoint1 = "cpanel" ascii wide nocase
        $endpoint2 = "webmail" ascii wide nocase
        $endpoint3 = "autodiscover" ascii wide nocase
    condition:
        any of ($domain*) and any of ($endpoint*)
}
```

### Network Monitoring & Blocklist Candidates
*Note: While these assets are currently assessed as benign/undetected, monitoring network traffic to these endpoints helps establish baseline behavior and detect potential sub-domain hijacking or unauthorized proxying.*

#### Domain Infrastructure Candidates
* Primary Target: [scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/scottishuniversitygovernance.ac.uk)
* Subdomains:
  * [cpcontacts.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.scottishuniversitygovernance.ac.uk)
  * [mail.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/mail.scottishuniversitygovernance.ac.uk)
  * [webmail.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/webmail.scottishuniversitygovernance.ac.uk)
  * [webdisk.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/webdisk.scottishuniversitygovernance.ac.uk)
  * [cpcalendars.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.scottishuniversitygovernance.ac.uk)
  * [cpanel.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/cpanel.scottishuniversitygovernance.ac.uk)
  * [www.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/www.scottishuniversitygovernance.ac.uk)
* Primary Target: [universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/universities-scotland.ac.uk)
* Subdomains:
  * [universalpartners.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/universalpartners.universities-scotland.ac.uk)
  * [totobeta.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/totobeta.universities-scotland.ac.uk)
  * [40faces.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/40faces.universities-scotland.ac.uk)
  * [webdisk.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/webdisk.universities-scotland.ac.uk)
  * [cpanel.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/cpanel.universities-scotland.ac.uk)
  * [cpcalendars.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.universities-scotland.ac.uk)
  * [mail.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/mail.universities-scotland.ac.uk)
  * [webmail.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/webmail.universities-scotland.ac.uk)
  * [temp.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/temp.universities-scotland.ac.uk)
  * [cpcontacts.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.universities-scotland.ac.uk)
  * [sip.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/sip.universities-scotland.ac.uk)
  * [autodiscover.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.universities-scotland.ac.uk)
  * [stats.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/stats.universities-scotland.ac.uk)
  * [ftp.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/ftp.universities-scotland.ac.uk)

#### Resolved IP Infrastructure Candidates
* [95.128.135.80](https://www.virustotal.com/gui/ip-address/95.128.135.80) (Associated with [scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/scottishuniversitygovernance.ac.uk))
* [195.8.197.105](https://www.virustotal.com/gui/ip-address/195.8.197.105) (Associated with [universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/universities-scotland.ac.uk))
* [81.92.206.227](https://www.virustotal.com/gui/ip-address/81.92.206.227)
* [89.238.189.219](https://www.virustotal.com/gui/ip-address/89.238.189.219)
* [91.197.230.77](https://www.virustotal.com/gui/ip-address/91.197.230.77)
* [89.238.188.42](https://www.virustotal.com/gui/ip-address/89.238.188.42)

---

## IV. Key Threats Identified

A thorough breakdown of identified assets indicates **zero malicious binary payloads or compromised hosts** associated with the query. Threat analysis focuses instead on surface attack vectors:

### Severity Tier Breakdown

#### CRITICAL / HIGH SEVERITY
* **No Critical/High Malicious Files Found**: No malware binaries, ransomware, backdoors, or malicious document droppers were present in the provided intelligence set.

#### MEDIUM SEVERITY (Attack Surface & Management Vulnerabilities)
* **Exposed Web Hosting Control Panels**: 
  * Endpoints: [cpanel.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/cpanel.scottishuniversitygovernance.ac.uk) and [cpanel.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/cpanel.universities-scotland.ac.uk)
  * Risk Factor: Publicly exposed cPanel instances invite brute-force credential stuffing and potential remote code execution if software updates lag.
* **Webmail & Mail Autodiscover Interfaces**:
  * Endpoints: [webmail.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/webmail.scottishuniversitygovernance.ac.uk), [webmail.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/webmail.universities-scotland.ac.uk), and [autodiscover.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.universities-scotland.ac.uk)
  * Risk Factor: Frequently leveraged by adversaries to stage social engineering portals or intercept credentials.
* **Development/Staging Infrastructure**:
  * Endpoints: [temp.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/temp.universities-scotland.ac.uk) and [totobeta.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/totobeta.universities-scotland.ac.uk)
  * Risk Factor: Staging or "temp" subdomains often run unpatched code or lack standard production security monitoring controls.

#### LOW / INFORMATIONAL SEVERITY
* **Standard Institutional Endpoints**: Services such as [stats.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/stats.universities-scotland.ac.uk), [cpcalendars.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.universities-scotland.ac.uk), and [40faces.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/40faces.universities-scotland.ac.uk) appear standard and present minimal inherent risk beyond routine web application hosting.

---

## V. Undetected/Benign Observations

All targeted URLs, primary domains, and resolution records verified in this dataset show clean security vendor verdicts.

### Analysis of Benign Domain & URL Metrics
1. **Target Domain [scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/scottishuniversitygovernance.ac.uk)**
   * **Verdict**: 0/91 malicious flags.
   * **Associated URL**: [http://scottishuniversitygovernance.ac.uk/](https://www.virustotal.com/gui/url/e374e32c7e9a64e8a4cd4e65931144c26355700ce84800b31b6423663f511c74) (Verdict: 0/71 malicious).
   * **Infrastructure Resolution**: Historically linked to IP [95.128.135.80](https://www.virustotal.com/gui/ip-address/95.128.135.80) (as of 2019-09-28).
   * **Subdomains**: Subdomains such as [www.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/www.scottishuniversitygovernance.ac.uk), [webdisk.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/webdisk.scottishuniversitygovernance.ac.uk), and [cpcontacts.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.scottishuniversitygovernance.ac.uk) represent standard cPanel host configurations and show no malicious activity.

2. **Target Domain [universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/universities-scotland.ac.uk)**
   * **Verdict**: 0/91 malicious flags.
   * **Associated URLs Tested**:
     * [https://universities-scotland.ac.uk/](https://www.virustotal.com/gui/url/d2420f33be81fba053cd970a7f8c26bc33dc77bd673b7f0de327dd4bc18c7819) (Verdict: 0/93 malicious)
     * [http://www.universities-scotland.ac.uk/](https://www.virustotal.com/gui/url/c873039e23414857850b64beb85de9d22fdb25e890f55f23d8bfd510730d76f5) (Verdict: 0/91 malicious)
     * [https://www.universities-scotland.ac.uk/](https://www.virustotal.com/gui/url/17a30d6bc3f0ae4dfdfd46b304967500603a53a2d3c66d695d766784dd86883d) (Verdict: 0/91 malicious)
     * [http://universities-scotland.ac.uk/](https://www.virustotal.com/gui/url/94a0c885a3f8dc41f49fc77d3357f405cb7410b99a46a62222b6d5356aebee7c) (Verdict: 0/93 malicious)
     * [https://totobeta.universities-scotland.ac.uk/](https://www.virustotal.com/gui/url/72ae1af7749ccd40894ef8d5ad8d93464aa355df27473d88b235b73230774e67) (Verdict: 0/97 malicious)
   * **Historical IP Resolutions**:
     * [195.8.197.105](https://www.virustotal.com/gui/ip-address/195.8.197.105) (2022-10-07)
     * [81.92.206.227](https://www.virustotal.com/gui/ip-address/81.92.206.227) (2019-09-30)
     * [89.238.189.219](https://www.virustotal.com/gui/ip-address/89.238.189.219) (2019-09-24)
     * [91.197.230.77](https://www.virustotal.com/gui/ip-address/91.197.230.77) (2019-03-04)
     * [89.238.188.42](https://www.virustotal.com/gui/ip-address/89.238.188.42) (2018-12-20)
   * **Specialized Subdomains**: Additional subdomains, including campaign site [40faces.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/40faces.universities-scotland.ac.uk) and partnership portal [universalpartners.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/universalpartners.universities-scotland.ac.uk), remain undetected across security vendors.

### Conclusion
The target domain portfolio currently exhibits an exceptionally clean threat profile with zero malicious detections. Ongoing monitoring should focus on securing public-facing administration portals and ensuring consistent SSL/TLS and DNS security controls.

---

## Target (DOMAIN): [scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/scottishuniversitygovernance.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://scottishuniversitygovernance.ac.uk/](https://www.virustotal.com/gui/url/e374e32c7e9a64e8a4cd4e65931144c26355700ce84800b31b6423663f511c74) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [95.128.135.80](https://www.virustotal.com/gui/ip-address/95.128.135.80) *(Date: 2019-09-28)*
- **Subdomains**:
  - [cpcontacts.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.scottishuniversitygovernance.ac.uk)
  - [mail.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/mail.scottishuniversitygovernance.ac.uk)
  - [webmail.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/webmail.scottishuniversitygovernance.ac.uk)
  - [webdisk.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/webdisk.scottishuniversitygovernance.ac.uk)
  - [cpcalendars.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.scottishuniversitygovernance.ac.uk)
  - [cpanel.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/cpanel.scottishuniversitygovernance.ac.uk)
  - [www.scottishuniversitygovernance.ac.uk](https://www.virustotal.com/gui/domain/www.scottishuniversitygovernance.ac.uk)
---
## Target (DOMAIN): [universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/universities-scotland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://universities-scotland.ac.uk/](https://www.virustotal.com/gui/url/d2420f33be81fba053cd970a7f8c26bc33dc77bd673b7f0de327dd4bc18c7819) *(Verdict: 0/93 malicious)*
  - [http://www.universities-scotland.ac.uk/](https://www.virustotal.com/gui/url/c873039e23414857850b64beb85de9d22fdb25e890f55f23d8bfd510730d76f5) *(Verdict: 0/91 malicious)*
  - [https://www.universities-scotland.ac.uk/](https://www.virustotal.com/gui/url/17a30d6bc3f0ae4dfdfd46b304967500603a53a2d3c66d695d766784dd86883d) *(Verdict: 0/91 malicious)*
  - [http://universities-scotland.ac.uk/](https://www.virustotal.com/gui/url/94a0c885a3f8dc41f49fc77d3357f405cb7410b99a46a62222b6d5356aebee7c) *(Verdict: 0/93 malicious)*
  - [https://totobeta.universities-scotland.ac.uk/](https://www.virustotal.com/gui/url/72ae1af7749ccd40894ef8d5ad8d93464aa355df27473d88b235b73230774e67) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [195.8.197.105](https://www.virustotal.com/gui/ip-address/195.8.197.105) *(Date: 2022-10-07)*
  - [81.92.206.227](https://www.virustotal.com/gui/ip-address/81.92.206.227) *(Date: 2019-09-30)*
  - [89.238.189.219](https://www.virustotal.com/gui/ip-address/89.238.189.219) *(Date: 2019-09-24)*
  - [91.197.230.77](https://www.virustotal.com/gui/ip-address/91.197.230.77) *(Date: 2019-03-04)*
  - [89.238.188.42](https://www.virustotal.com/gui/ip-address/89.238.188.42) *(Date: 2018-12-20)*
- **Subdomains**:
  - [universalpartners.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/universalpartners.universities-scotland.ac.uk)
  - [universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/universities-scotland.ac.uk)
  - [totobeta.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/totobeta.universities-scotland.ac.uk)
  - [40faces.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/40faces.universities-scotland.ac.uk)
  - [webdisk.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/webdisk.universities-scotland.ac.uk)
  - [cpanel.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/cpanel.universities-scotland.ac.uk)
  - [cpcalendars.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.universities-scotland.ac.uk)
  - [mail.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/mail.universities-scotland.ac.uk)
  - [webmail.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/webmail.universities-scotland.ac.uk)
  - [temp.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/temp.universities-scotland.ac.uk)
  - [cpcontacts.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.universities-scotland.ac.uk)
  - [sip.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/sip.universities-scotland.ac.uk)
  - [autodiscover.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.universities-scotland.ac.uk)
  - [stats.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/stats.universities-scotland.ac.uk)
  - [ftp.universities-scotland.ac.uk](https://www.virustotal.com/gui/domain/ftp.universities-scotland.ac.uk)
---