# GTI Analysis Report
Generated on: 2026-07-31 13:15:21


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report

---

## I. Executive Summary

This report evaluates aggregated threat intelligence telemetry collected on target domains associated with UK educational services: [calat.ac.uk](https://www.virustotal.com/gui/domain/calat.ac.uk) (Croydon Adult Learning and Training) and [croydonacl.ac.uk](https://www.virustotal.com/gui/domain/croydonacl.ac.uk). Across 91 independent security vendor engines, both primary domain targets currently hold a **0/91 Malicious Verdict (UNDETECTED)** with an overall threat severity assessment of **NONE**.

Key findings and historical infrastructure trends include:
1. **Infrastructure Dispersion**: [calat.ac.uk](https://www.virustotal.com/gui/domain/calat.ac.uk) exhibits an extensive historical IP resolution footprint across multiple cloud providers (AWS, Azure, and UK-based hosting networks), shifting over time from 2018 through 2023.
2. **Exposed Operational Attack Surface**: Multiple public subdomains were identified, including active webmail interfaces ([mail.calat.ac.uk](https://www.virustotal.com/gui/domain/mail.calat.ac.uk), [webmail.calat.ac.uk](https://www.virustotal.com/gui/domain/webmail.calat.ac.uk), and [mailserver.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/mailserver.croydonacl.ac.uk)) as well as development/staging environments ([dev.calat.ac.uk](https://www.virustotal.com/gui/domain/dev.calat.ac.uk), [newdev.calat.ac.uk](https://www.virustotal.com/gui/domain/newdev.calat.ac.uk), and [beta.calat.ac.uk](https://www.virustotal.com/gui/domain/beta.calat.ac.uk)).
3. **Clean Telemetry Baseline**: Communicating URLs, including [https://www.calat.ac.uk/](https://www.virustotal.com/gui/url/dffea7b8a9893c4a03ae585780cb0e90744dd35100d7696f6b0df97d7478a24a), [http://www.calat.ac.uk/](https://www.virustotal.com/gui/url/2b8b51bf56a99cd29839162b9e73680b06e351e2fe0e97cbaf108c108d5cd944), [https://calat.ac.uk/free-adult-care-level-3-training/](https://www.virustotal.com/gui/url/ea743eefc36eaeb92d60eba7b210effb91d22dbb725c93ad3709aabe9370c76f), and [http://calat.ac.uk/contact-us/](https://www.virustotal.com/gui/url/ca9acdfd4f84d9589017bd57dfefb30cdd187b0bfe9336f0d9629276571701b1), returned zero flags across all security vendor engines.

While no active malware distribution, phishing campaigns, or adversary infrastructure were detected during this analysis window, the presence of public-facing staging assets and webmail access interfaces requires ongoing operational vigilance to prevent domain hijacking, sub-domain takeover, or credential harvesting targeting the educational institution.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the present time, telemetry does not link [calat.ac.uk](https://www.virustotal.com/gui/domain/calat.ac.uk) or [croydonacl.ac.uk](https://www.virustotal.com/gui/domain/croydonacl.ac.uk) to any specific Advanced Persistent Threat (APT) group, ransomware affiliate, or known cybercrime syndicate. 

### Campaign Context
No active malicious campaigns (e.g., spear-phishing, water-holing, or drive-by downloads) were observed leveraging these endpoints. However, from a threat intelligence perspective, academic institutions using `.ac.uk` TLDs represent high-value targets for:
* **Business Email Compromise (BEC) and Phishing**: Subdomains like [webmail.calat.ac.uk](https://www.virustotal.com/gui/domain/webmail.calat.ac.uk) and [mailserver.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/mailserver.croydonacl.ac.uk) present potential targets for credential harvesting campaigns seeking legitimate academic email credentials.
* **Attack Surface Exploitation**: Non-production instances such as [dev.calat.ac.uk](https://www.virustotal.com/gui/domain/dev.calat.ac.uk) or [newdev.calat.ac.uk](https://www.virustotal.com/gui/domain/newdev.calat.ac.uk) are common attack vectors if debug modes, weak security controls, or outdated web software remain exposed to the public internet.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Management & Subdomain Decommissioning**:
   * Review accessibility and authorization controls on development endpoints ([dev.calat.ac.uk](https://www.virustotal.com/gui/domain/dev.calat.ac.uk), [newdev.calat.ac.uk](https://www.virustotal.com/gui/domain/newdev.calat.ac.uk), [beta.calat.ac.uk](https://www.virustotal.com/gui/domain/beta.calat.ac.uk)). Restrict external access via IP allowlisting or VPN/Zero Trust Architecture (ZTA).
2. **Mail Server Hardening & Authentication**:
   * Verify robust SPF, DKIM, and strict DMARC (`p=reject`) policies for [calat.ac.uk](https://www.virustotal.com/gui/domain/calat.ac.uk) and [croydonacl.ac.uk](https://www.virustotal.com/gui/domain/croydonacl.ac.uk) to prevent email spoofing targeting student and administrative user accounts connected to [mail.calat.ac.uk](https://www.virustotal.com/gui/domain/mail.calat.ac.uk) and [mailserver.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/mailserver.croydonacl.ac.uk).
3. **Multi-Factor Authentication (MFA)**:
   * Enforce phishing-resistant MFA across portals, specifically [register.calat.ac.uk](https://www.virustotal.com/gui/domain/register.calat.ac.uk) and [learn.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/learn.croydonacl.ac.uk).

### Proactive YARA Detection Rule
To safeguard enterprise endpoint and web server environments against potential web shells or phishing forms masquerading as legitimate educational portals, the following YARA rule is provided:

```yara
rule ThreatIntel_Educational_Phish_Or_Webshell_Detection {
    meta:
        description = "Detects suspicious HTML/JS payloads targeting educational domains and learning portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain1 = "calat.ac.uk" ascii wide nocase
        $domain2 = "croydonacl.ac.uk" ascii wide nocase
        $login1 = "type=\"password\"" ascii wide nocase
        $login2 = "name=\"passwd\"" ascii wide nocase
        $kw1 = "register" ascii wide nocase
        $kw2 = "webmail" ascii wide nocase
    condition:
        (any of ($domain*)) and (any of ($login*)) and (any of ($kw*))
}
```

### Infrastructure Watchlist / Monitoring Candidates
Although the following domains and IP addresses are currently unflagged, security operations teams should track them within SIEM and network threat hunting logs for anomalous traffic spikes or configuration changes:

* **Monitored Domains**:
  * [calat.ac.uk](https://www.virustotal.com/gui/domain/calat.ac.uk)
  * [croydonacl.ac.uk](https://www.virustotal.com/gui/domain/croydonacl.ac.uk)
  * [mail.calat.ac.uk](https://www.virustotal.com/gui/domain/mail.calat.ac.uk)
  * [webmail.calat.ac.uk](https://www.virustotal.com/gui/domain/webmail.calat.ac.uk)
  * [dev.calat.ac.uk](https://www.virustotal.com/gui/domain/dev.calat.ac.uk)
  * [newdev.calat.ac.uk](https://www.virustotal.com/gui/domain/newdev.calat.ac.uk)
  * [beta.calat.ac.uk](https://www.virustotal.com/gui/domain/beta.calat.ac.uk)
  * [register.calat.ac.uk](https://www.virustotal.com/gui/domain/register.calat.ac.uk)
  * [www.calat.ac.uk](https://www.virustotal.com/gui/domain/www.calat.ac.uk)
  * [www.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/www.croydonacl.ac.uk)
  * [mailserver.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/mailserver.croydonacl.ac.uk)
  * [learn.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/learn.croydonacl.ac.uk)

* **Associated Historical / Active IP Infrastructure**:
  * [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9)
  * [51.140.185.151](https://www.virustotal.com/gui/ip-address/51.140.185.151)
  * [54.194.10.7](https://www.virustotal.com/gui/ip-address/54.194.10.7)
  * [34.249.170.177](https://www.virustotal.com/gui/ip-address/34.249.170.177)
  * [52.214.153.219](https://www.virustotal.com/gui/ip-address/52.214.153.219)
  * [34.242.116.231](https://www.virustotal.com/gui/ip-address/34.242.116.231)
  * [34.247.19.169](https://www.virustotal.com/gui/ip-address/34.247.19.169)
  * [52.17.240.158](https://www.virustotal.com/gui/ip-address/52.17.240.158)
  * [52.31.165.10](https://www.virustotal.com/gui/ip-address/52.31.165.10)
  * [34.246.245.182](https://www.virustotal.com/gui/ip-address/34.246.245.182)
  * [52.18.62.61](https://www.virustotal.com/gui/ip-address/52.18.62.61)
  * [34.246.252.220](https://www.virustotal.com/gui/ip-address/34.246.252.220)
  * [52.17.6.99](https://www.virustotal.com/gui/ip-address/52.17.6.99)
  * [52.215.41.17](https://www.virustotal.com/gui/ip-address/52.215.41.17)
  * [34.240.228.47](https://www.virustotal.com/gui/ip-address/34.240.228.47)
  * [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)

---

## IV. Key Threats Identified

### Critical Severity
* *No Critical threats detected.* No malicious file samples, executable payloads, or active command-and-control (C2) nodes were identified in the telemetry dataset.

### High Severity
* *No High-severity threats detected.*

### Medium Severity
* *No Medium-severity threats detected.*

### Low / Informational Vulnerabilities (Attack Surface Exposure)
* **Unrestricted Development Subdomains**:
  * Targets: [dev.calat.ac.uk](https://www.virustotal.com/gui/domain/dev.calat.ac.uk), [newdev.calat.ac.uk](https://www.virustotal.com/gui/domain/newdev.calat.ac.uk), and [beta.calat.ac.uk](https://www.virustotal.com/gui/domain/beta.calat.ac.uk).
  * Risk: Development assets often run pre-release software, verbose logging, or unpatched software frameworks, presenting elevated exposure risks if reachable externally.
* **Exposed Webmail Portals**:
  * Targets: [webmail.calat.ac.uk](https://www.virustotal.com/gui/domain/webmail.calat.ac.uk) and [mail.calat.ac.uk](https://www.virustotal.com/gui/domain/mail.calat.ac.uk).
  * Risk: Public access interfaces increase susceptibility to brute-force attacks and password spraying.

---

## V. Undetected/Benign Observations

Analysis of the provided dataset confirms that all submitted domain names, communicating URLs, subdomains, and IP address resolutions carry clean vendor assessments without malicious flags.

### Monitored Domain Assets
* **Target Domain**: [calat.ac.uk](https://www.virustotal.com/gui/domain/calat.ac.uk) (0/91 Malicious Flags)
* **Target Domain**: [croydonacl.ac.uk](https://www.virustotal.com/gui/domain/croydonacl.ac.uk) (0/91 Malicious Flags)

### Communicating URLs & Endpoints
All evaluated web paths reflect operational web infrastructure for educational services and maintain a zero-threat rating across antivirus and web security engines:
* [https://www.calat.ac.uk/](https://www.virustotal.com/gui/url/dffea7b8a9893c4a03ae585780cb0e90744dd35100d7696f6b0df97d7478a24a) (0/94 malicious)
* [http://www.calat.ac.uk/](https://www.virustotal.com/gui/url/2b8b51bf56a99cd29839162b9e73680b06e351e2fe0e97cbaf108c108d5cd944) (0/96 malicious)
* [https://calat.ac.uk/free-adult-care-level-3-training/](https://www.virustotal.com/gui/url/ea743eefc36eaeb92d60eba7b210effb91d22dbb725c93ad3709aabe9370c76f) (0/88 malicious)
* [http://calat.ac.uk/contact-us/](https://www.virustotal.com/gui/url/ca9acdfd4f84d9589017bd57dfefb30cdd187b0bfe9336f0d9629276571701b1) (0/71 malicious)

### Domain Resolutions & Network History
Historical DNS resolutions indicate legitimate hosting patterns across major public cloud providers (Amazon Web Services, Microsoft Azure) and local UK ISPs:
* **[calat.ac.uk](https://www.virustotal.com/gui/domain/calat.ac.uk)** resolves historically to IPs including [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) (2023-07-21), [51.140.185.151](https://www.virustotal.com/gui/ip-address/51.140.185.151) (2021-02-01), [54.194.10.7](https://www.virustotal.com/gui/ip-address/54.194.10.7) (2020-06-03), [34.249.170.177](https://www.virustotal.com/gui/ip-address/34.249.170.177) (2020-06-03), [52.214.153.219](https://www.virustotal.com/gui/ip-address/52.214.153.219) (2019-11-01), [34.242.116.231](https://www.virustotal.com/gui/ip-address/34.242.116.231) (2019-11-01), [34.247.19.169](https://www.virustotal.com/gui/ip-address/34.247.19.169) (2019-09-28), [52.17.240.158](https://www.virustotal.com/gui/ip-address/52.17.240.158) (2019-09-28), [52.31.165.10](https://www.virustotal.com/gui/ip-address/52.31.165.10) (2019-06-26), [34.246.245.182](https://www.virustotal.com/gui/ip-address/34.246.245.182) (2019-02-06), [52.18.62.61](https://www.virustotal.com/gui/ip-address/52.18.62.61) (2019-02-06), [34.246.252.220](https://www.virustotal.com/gui/ip-address/34.246.252.220) (2018-11-23), [52.17.6.99](https://www.virustotal.com/gui/ip-address/52.17.6.99) (2018-11-23), [52.215.41.17](https://www.virustotal.com/gui/ip-address/52.215.41.17) (2018-09-13), and [34.240.228.47](https://www.virustotal.com/gui/ip-address/34.240.228.47) (2018-09-13).
* **[croydonacl.ac.uk](https://www.virustotal.com/gui/domain/croydonacl.ac.uk)** resolves to [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) (2020-12-14).

### Subdomain Mapping
Subdomains mapped under [calat.ac.uk](https://www.virustotal.com/gui/domain/calat.ac.uk) include [mail.calat.ac.uk](https://www.virustotal.com/gui/domain/mail.calat.ac.uk), [newdev.calat.ac.uk](https://www.virustotal.com/gui/domain/newdev.calat.ac.uk), [webmail.calat.ac.uk](https://www.virustotal.com/gui/domain/webmail.calat.ac.uk), [beta.calat.ac.uk](https://www.virustotal.com/gui/domain/beta.calat.ac.uk), [dev.calat.ac.uk](https://www.virustotal.com/gui/domain/dev.calat.ac.uk), [register.calat.ac.uk](https://www.virustotal.com/gui/domain/register.calat.ac.uk), and [www.calat.ac.uk](https://www.virustotal.com/gui/domain/www.calat.ac.uk). Subdomains mapped under [croydonacl.ac.uk](https://www.virustotal.com/gui/domain/croydonacl.ac.uk) include [www.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/www.croydonacl.ac.uk), [mailserver.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/mailserver.croydonacl.ac.uk), and [learn.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/learn.croydonacl.ac.uk). None of these subdomains currently exhibit malicious behavior.

### Intelligence Conclusion
The overall operational environment remains benign. Ongoing routine domain protection, external asset management, and web application monitoring are recommended to maintain standard defense-in-depth security posture.

---

## Target (DOMAIN): [calat.ac.uk](https://www.virustotal.com/gui/domain/calat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.calat.ac.uk/](https://www.virustotal.com/gui/url/dffea7b8a9893c4a03ae585780cb0e90744dd35100d7696f6b0df97d7478a24a) *(Verdict: 0/94 malicious)*
  - [http://www.calat.ac.uk/](https://www.virustotal.com/gui/url/2b8b51bf56a99cd29839162b9e73680b06e351e2fe0e97cbaf108c108d5cd944) *(Verdict: 0/96 malicious)*
  - [https://calat.ac.uk/free-adult-care-level-3-training/](https://www.virustotal.com/gui/url/ea743eefc36eaeb92d60eba7b210effb91d22dbb725c93ad3709aabe9370c76f) *(Verdict: 0/88 malicious)*
  - [http://calat.ac.uk/contact-us/](https://www.virustotal.com/gui/url/ca9acdfd4f84d9589017bd57dfefb30cdd187b0bfe9336f0d9629276571701b1) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2023-07-21)*
  - [51.140.185.151](https://www.virustotal.com/gui/ip-address/51.140.185.151) *(Date: 2021-02-01)*
  - [54.194.10.7](https://www.virustotal.com/gui/ip-address/54.194.10.7) *(Date: 2020-06-03)*
  - [34.249.170.177](https://www.virustotal.com/gui/ip-address/34.249.170.177) *(Date: 2020-06-03)*
  - [52.214.153.219](https://www.virustotal.com/gui/ip-address/52.214.153.219) *(Date: 2019-11-01)*
  - [34.242.116.231](https://www.virustotal.com/gui/ip-address/34.242.116.231) *(Date: 2019-11-01)*
  - [34.247.19.169](https://www.virustotal.com/gui/ip-address/34.247.19.169) *(Date: 2019-09-28)*
  - [52.17.240.158](https://www.virustotal.com/gui/ip-address/52.17.240.158) *(Date: 2019-09-28)*
  - [52.31.165.10](https://www.virustotal.com/gui/ip-address/52.31.165.10) *(Date: 2019-06-26)*
  - [34.246.245.182](https://www.virustotal.com/gui/ip-address/34.246.245.182) *(Date: 2019-02-06)*
  - [52.18.62.61](https://www.virustotal.com/gui/ip-address/52.18.62.61) *(Date: 2019-02-06)*
  - [34.246.252.220](https://www.virustotal.com/gui/ip-address/34.246.252.220) *(Date: 2018-11-23)*
  - [52.17.6.99](https://www.virustotal.com/gui/ip-address/52.17.6.99) *(Date: 2018-11-23)*
  - [52.215.41.17](https://www.virustotal.com/gui/ip-address/52.215.41.17) *(Date: 2018-09-13)*
  - [34.240.228.47](https://www.virustotal.com/gui/ip-address/34.240.228.47) *(Date: 2018-09-13)*
- **Subdomains**:
  - [mail.calat.ac.uk](https://www.virustotal.com/gui/domain/mail.calat.ac.uk)
  - [newdev.calat.ac.uk](https://www.virustotal.com/gui/domain/newdev.calat.ac.uk)
  - [webmail.calat.ac.uk](https://www.virustotal.com/gui/domain/webmail.calat.ac.uk)
  - [calat.ac.uk](https://www.virustotal.com/gui/domain/calat.ac.uk)
  - [beta.calat.ac.uk](https://www.virustotal.com/gui/domain/beta.calat.ac.uk)
  - [dev.calat.ac.uk](https://www.virustotal.com/gui/domain/dev.calat.ac.uk)
  - [register.calat.ac.uk](https://www.virustotal.com/gui/domain/register.calat.ac.uk)
  - [www.calat.ac.uk](https://www.virustotal.com/gui/domain/www.calat.ac.uk)
---
## Target (DOMAIN): [croydonacl.ac.uk](https://www.virustotal.com/gui/domain/croydonacl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2020-12-14)*
- **Subdomains**:
  - [www.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/www.croydonacl.ac.uk)
  - [mailserver.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/mailserver.croydonacl.ac.uk)
  - [learn.croydonacl.ac.uk](https://www.virustotal.com/gui/domain/learn.croydonacl.ac.uk)
---