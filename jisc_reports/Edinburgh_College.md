# GTI Analysis Report
Generated on: 2026-07-31 13:03:24


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Infrastructure

---

## I. Executive Summary

This Executive Risk Report provides a threat intelligence evaluation of aggregated telemetry for ten academic domain targets registered within the UK higher and further education sector (`.ac.uk`), primarily associated with Edinburgh College and legacy/merged educational entities (e.g., Jewel and Esk College, Telford College). 

Across all ten evaluated domains—including [ed-coll.ac.uk](https://www.virustotal.com/gui/domain/ed-coll.ac.uk), [edcoll.ac.uk](https://www.virustotal.com/gui/domain/edcoll.ac.uk), [edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/edinburghcollege.ac.uk), [edinburghstelford.ac.uk](https://www.virustotal.com/gui/domain/edinburghstelford.ac.uk), [edinburghstelfordcollege.ac.uk](https://www.virustotal.com/gui/domain/edinburghstelfordcollege.ac.uk), [edinburghtc.ac.uk](https://www.virustotal.com/gui/domain/edinburghtc.ac.uk), [jec.ac.uk](https://www.virustotal.com/gui/domain/jec.ac.uk), [jevc.ac.uk](https://www.virustotal.com/gui/domain/jevc.ac.uk), [jewel-esk.ac.uk](https://www.virustotal.com/gui/domain/jewel-esk.ac.uk), [lothiancolleges.ac.uk](https://www.virustotal.com/gui/domain/lothiancolleges.ac.uk), and [rsc-ne-scotland.ac.uk](https://www.virustotal.com/gui/domain/rsc-ne-scotland.ac.uk)—0 out of 91 security vendors flagged any malicious activity. The overall threat severity assessment across the infrastructure is **NONE** / **UNDETECTED**.

Key observations from the intelligence dataset include:
1. **Clean Reputation**: No active Command and Control (C2), malware hosting, or malicious domain resolutions were detected across the target infrastructure.
2. **Communicating Files**: The sole associated communicating executable sample, [409b6419c985 (409b6419c985...)](https://www.virustotal.com/gui/file/409b6419c985101070e543138dac264c9d04176e5789086ac28ee981830b0efd), was flagged by 0 of 75 security engines, confirming benign behavior.
3. **Attack Surface & Identity Exposure**: Telemetry revealed exposed remote access, single sign-on (SSO), and identity provider infrastructure, such as Active Directory Federation Services ([adfs.jec.ac.uk](https://www.virustotal.com/gui/domain/adfs.jec.ac.uk)), identity provider services ([idp.jec.ac.uk](https://www.virustotal.com/gui/domain/idp.jec.ac.uk), [idp.edinburghcollege.ac.uk](https://www.virustotal.com/gui/url/ae2ef202c8c6b1d9fc4491c8813cf55f6a5d8450394d932dea09b34d6c0694ac)), and virtual private network endpoints ([vpn.jec.ac.uk](https://www.virustotal.com/gui/domain/vpn.jec.ac.uk)). While currently benign, these public endpoints represent primary vectors for credential harvesting and targeted initial access.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based on the dataset provided, **no explicit Threat Actors** (e.g., APT groups, ransomware affiliates, or credential harvesting syndicates) have been attributed to or observed leveraging these target assets. 

### Campaign Analysis
No ongoing or historical adversary cyber campaigns were identified within the telemetry. 

However, from an operational threat intelligence perspective, academic institutions exhibiting widespread subdomains for authentication endpoints—such as [adfs.jec.ac.uk](https://www.virustotal.com/gui/domain/adfs.jec.ac.uk), [idp.edinburghcollege.ac.uk](https://www.virustotal.com/gui/url/ae2ef202c8c6b1d9fc4491c8813cf55f6a5d8450394d932dea09b34d6c0694ac), [connect.jec.ac.uk](https://www.virustotal.com/gui/domain/connect.jec.ac.uk), and [vpn.jec.ac.uk](https://www.virustotal.com/gui/domain/vpn.jec.ac.uk)—frequently fall target to:
- **Adversary-in-the-Middle (AiTM) Phishing Campaigns**: Threat groups establishing proxy portals mimicking identity providers to bypass Multi-Factor Authentication (MFA).
- **Password Spraying / Brute-Force Campaigns**: Automated credential attacks directed against exposed RADIUS services ([radius1.jec.ac.uk](https://www.virustotal.com/gui/domain/radius1.jec.ac.uk), [radius2.jec.ac.uk](https://www.virustotal.com/gui/domain/radius2.jec.ac.uk)) and webmail interfaces ([webmail.jec.ac.uk](https://www.virustotal.com/gui/domain/webmail.jec.ac.uk)).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Attack Surface Reduction & Legacy Domain Sunsetting**:
   - Decommission or strictly redirect legacy domains that are no longer actively hosting institutional content (e.g., [edinburghstelford.ac.uk](https://www.virustotal.com/gui/domain/edinburghstelford.ac.uk), [edinburghstelfordcollege.ac.uk](https://www.virustotal.com/gui/domain/edinburghstelfordcollege.ac.uk), [edinburghtc.ac.uk](https://www.virustotal.com/gui/domain/edinburghtc.ac.uk), [jewel-esk.ac.uk](https://www.virustotal.com/gui/domain/jewel-esk.ac.uk)).
   - Remove internal/non-public subdomains from public DNS resolution where possible (e.g., [localhost.jec.ac.uk](https://www.virustotal.com/gui/domain/localhost.jec.ac.uk), [myec-slave.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/myec-slave.edinburghcollege.ac.uk)).

2. **Identity Provider & Remote Access Hardening**:
   - Ensure FIDO2/WebAuthn phishing-resistant MFA is enforced across identity endpoints such as [idp.edinburghcollege.ac.uk](https://www.virustotal.com/gui/url/ae2ef202c8c6b1d9fc4491c8813cf55f6a5d8450394d932dea09b34d6c0694ac) and [adfs.jec.ac.uk](https://www.virustotal.com/gui/domain/adfs.jec.ac.uk).
   - Enforce rate-limiting and IP reputation filtering on remote endpoints ([vpn.jec.ac.uk](https://www.virustotal.com/gui/domain/vpn.jec.ac.uk), [remote2.edinburghcollege.ac.uk](https://www.virustotal.com/gui/url/ed1699592904ecbfb313af54684371c07729ee79fae143d31de8cf84e24b952f)).

3. **Detection Engineering & YARA Rules**:
   Generate proactive YARA detection logic to hunt for unauthorized web shells or phishing artifacts deployed on academic infrastructure or mimicking institutional identity interfaces.

```yara
rule Hunt_Academic_Identity_Phishing_Landing
{
    meta:
        description = "Detects web phishing templates targeting UK academic institution identity provider endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Aggregated Threat Intelligence Analysis"
    strings:
        $domain1 = "edinburghcollege.ac.uk" ascii wide nocase
        $domain2 = "jec.ac.uk" ascii wide nocase
        $auth_endpoint1 = "adfs/ls" ascii wide nocase
        $auth_endpoint2 = "idp/profile/SAML2" ascii wide nocase
        $phish_form1 = "type=\"password\"" ascii wide nocase
        $phish_form2 = "name=\"Username\"" ascii wide nocase
    condition:
        1 of ($domain*) and 1 of ($auth_endpoint*) and all of ($phish_form*)
}
```

```yara
rule Hunt_Suspicious_Academic_Webshell_Context
{
    meta:
        description = "Proactive rule hunting for web shells dropped on academic intranet and management portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $str_cmd = "cmd.exe /c" ascii wide nocase
        $str_ps = "powershell -executionpolicy" ascii wide nocase
        $eval_php = "eval(base64_decode(" ascii wide nocase
        $eval_jsp = "Runtime.getRuntime().exec(" ascii wide nocase
        $target_ref1 = "miswebapps" ascii wide nocase
        $target_ref2 = "staffintranet" ascii wide nocase
    condition:
        (1 of ($str_cmd, $str_ps, $eval_php, $eval_jsp)) and (1 of ($target_ref*))
}
```

### Infrastructure Watchlist & Network Blocklist Candidates
Although the IP addresses below are associated with legitimate hosting, cloud services (e.g., Microsoft Azure), and institutional DNS services, SOC teams should include them on monitoring watchlists to detect anomalous outbound traffic or credential misuse:

- **IP Address Watchlist Candidates**:
  - [199.83.130.172](https://www.virustotal.com/gui/ip-address/199.83.130.172)
  - [149.126.72.27](https://www.virustotal.com/gui/ip-address/149.126.72.27)
  - [20.90.134.35](https://www.virustotal.com/gui/ip-address/20.90.134.35)
  - [51.104.28.67](https://www.virustotal.com/gui/ip-address/51.104.28.67)
  - [195.242.214.67](https://www.virustotal.com/gui/ip-address/195.242.214.67)
  - [195.242.215.189](https://www.virustotal.com/gui/ip-address/195.242.215.189)

- **Domain Watchlist Candidates**:
  - [ftp.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/ftp.ed-coll.ac.uk) (Monitored cleartext protocol endpoint)
  - [vpn.jec.ac.uk](https://www.virustotal.com/gui/domain/vpn.jec.ac.uk) (Remote access gateway)
  - [adfs.jec.ac.uk](https://www.virustotal.com/gui/domain/adfs.jec.ac.uk) (Federated identity endpoint)

---

## IV. Key Threats Identified

A granular review of the dataset indicates zero active critical or high-severity threats across all targets.

| Severity | Threat Object / Indicator | Category / Type | Analysis Summary |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | *None* | N/A | No malicious C2 servers, ransomware payloads, or active exploits were detected. |
| **HIGH** | *None* | N/A | No security vendors flagged any malicious assets in the analyzed dataset. |
| **MEDIUM** | [vpn.jec.ac.uk](https://www.virustotal.com/gui/domain/vpn.jec.ac.uk), [adfs.jec.ac.uk](https://www.virustotal.com/gui/domain/adfs.jec.ac.uk), [remote2.edinburghcollege.ac.uk](https://www.virustotal.com/gui/url/ed1699592904ecbfb313af54684371c07729ee79fae143d31de8cf84e24b952f) | External Attack Surface Exposure | Publicly accessible VPN and authentication endpoints pose exposure risk for brute-force and credential stuffing attacks. |
| **LOW** | [ftp.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/ftp.ed-coll.ac.uk) | Unencrypted Service | Legacy FTP service endpoint potentially transmitting credentials in cleartext. |
| **INFORMATIONAL** | [409b6419c985 (409b6419c985...)](https://www.virustotal.com/gui/file/409b6419c985101070e543138dac264c9d04176e5789086ac28ee981830b0efd) | Benign File | Communicating file evaluated by 75 engines with 0 malicious detections. Benign status confirmed. |

---

## V. Undetected/Benign Observations

All assessed domain targets, subdomains, URLs, and communicating files demonstrated clean vendor verdicts (`0/91`, `0/92`, `0/95`, `0/98`, or `0/75`). Below is a detailed review of the observed benign infrastructure:

### 1. Primary Institutional Domains
- **[edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/edinburghcollege.ac.uk)** (Verdict: 0/91)
  - Main operational domain for Edinburgh College.
  - Associated clean URLs include web applications and administrative services:
    - Main portal: [https://edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/eb3abef2dad54aeb51d94c762c9646c3e42dfe0666be4d06962aa80b7b87f322), [http://www.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/36bc1b801b05c5accfdb20adfca31a0bc2b6bb05d836bd20755f146872b9f832), [https://www.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/4af950a8b8f3a98b5535d0968e8022d902887f85d7f548d2e5c71f51423df501), [http://edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/934006164523ee95270dd518952d05603c71ed208e34a6869e2d188bf0f45bd5).
    - Student & staff services: [https://myec.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/1a94192e4e7728efd8bee284ea1055bd8bd548add87ca446a3a2965ebf4042f4), [https://enrol.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/e028debd50b1cd78b8c73556515e9adad978c2d11ff96b56ac51fe0897c11c81), [http://application.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/53eb5dab0e0b4b0ec58ab9acc3df38e52d4d3fa4cadb4e981cf66ac82c6aa766), [https://applicationbeta.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/3c28595cc9a4a3fac99e203a18a0839b35a86eff9a600de2a7015fb01707a6f2), [https://edinburghcollege.ac.uk/information-and-advice/application-advice](https://www.virustotal.com/gui/url/2cb7a28d3a2f68a25ce6c0613b83e3878e65ad83b651ed39316093d586d3785e).
    - Remote & Learning systems: [https://idp.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/ae2ef202c8c6b1d9fc4491c8813cf55f6a5d8450394d932dea09b34d6c0694ac), [https://remote2.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/ed1699592904ecbfb313af54684371c07729ee79fae143d31de8cf84e24b952f), [http://www.moodle.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/4d860289eb375fc882b3570fc8dd3d3793923c643fd2cc1a6213260f2a7edaba), [http://jobzone.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/e53cf84d1fa2b556d016a481b197c65cfda1863906255bac327f1229ebbfdcfa), [https://doc.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/91069ffd79d0a8f09f095f2e6d2dade3e24f6472a60f16e220873b2f91ccd0f0), [http://international.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/bf383854dff6e8bbde5b40e231859ee23b3acf280baa29074a61dbfcb4c1f18d).
  - Domain Resolutions: Hosted on Microsoft cloud IPs [20.90.134.35](https://www.virustotal.com/gui/ip-address/20.90.134.35) and [51.104.28.67](https://www.virustotal.com/gui/ip-address/51.104.28.67).
  - Subdomain Infrastructure: Includes administrative and academic portals like [ulearntest.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/ulearntest.edinburghcollege.ac.uk), [miswebapps.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/miswebapps.edinburghcollege.ac.uk), [miswebapps-test.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/miswebapps-test.edinburghcollege.ac.uk), [skms.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/skms.edinburghcollege.ac.uk), [migrate.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/migrate.edinburghcollege.ac.uk), [myec-slave.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/myec-slave.edinburghcollege.ac.uk), [celcatlive.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/celcatlive.edinburghcollege.ac.uk), [myec-l.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/myec-l.edinburghcollege.ac.uk), [cre8bookings.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/cre8bookings.edinburghcollege.ac.uk), [hrrc.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/hrrc.edinburghcollege.ac.uk), [stormcollection.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/stormcollection.edinburghcollege.ac.uk), [staffintranet.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/staffintranet.edinburghcollege.ac.uk), [timetables.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/timetables.edinburghcollege.ac.uk), [library.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/library.edinburghcollege.ac.uk), and [ulearn.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/ulearn.edinburghcollege.ac.uk).
  - Executable Sample: [409b6419c985 (409b6419c985...)](https://www.virustotal.com/gui/file/409b6419c985101070e543138dac264c9d04176e5789086ac28ee981830b0efd) communicating with this domain is clean (0/75 engines).

### 2. Secondary & Legacy Domain Assets
- **[ed-coll.ac.uk](https://www.virustotal.com/gui/domain/ed-coll.ac.uk)** (Verdict: 0/91)
  - Associated URLs: [https://ed-coll.ac.uk/](https://www.virustotal.com/gui/url/26a8e73e59ef08fb8b6fb0f0640b0264fc005780c2ac7f5cbcb6420dacaf21c2), [http://ed-coll.ac.uk/](https://www.virustotal.com/gui/url/8bc8329b787f1a1b7a99af6963f75cfeaedc6b17fdc9b858559beef7eaff4ebf) (0/92).
  - Resolved to IPs [199.83.130.172](https://www.virustotal.com/gui/ip-address/199.83.130.172) and [149.126.72.27](https://www.virustotal.com/gui/ip-address/149.126.72.27).
  - Subdomains: [promonitor.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ed-coll.ac.uk), [ftp.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/ftp.ed-coll.ac.uk), [ed-coll.ac.uk](https://www.virustotal.com/gui/domain/ed-coll.ac.uk), [courses.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/courses.ed-coll.ac.uk), [pass.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/pass.ed-coll.ac.uk), [questionmark.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/questionmark.ed-coll.ac.uk), [studentmail.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/studentmail.ed-coll.ac.uk), and [www.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/www.ed-coll.ac.uk).

- **[edcoll.ac.uk](https://www.virustotal.com/gui/domain/edcoll.ac.uk)** (Verdict: 0/91)
  - Subdomain: [www.edcoll.ac.uk](https://www.virustotal.com/gui/domain/www.edcoll.ac.uk).

- **[jec.ac.uk](https://www.virustotal.com/gui/domain/jec.ac.uk)** (Verdict: 0/91)
  - Legacy domain for Jewel and Esk College.
  - Associated URLs: [https://jec.ac.uk/](https://www.virustotal.com/gui/url/2d9139f47d40d472154e5ae957338ebdf3ef1c89e74451ba62a6b9c88aec20e0) and [http://jec.ac.uk/](https://www.virustotal.com/gui/url/a6cb657ae13dc6de1b9015880a3287896a51f4171701912b3f6cdf962011bc0a) (0/92).
  - Resolved to IP [195.242.214.67](https://www.virustotal.com/gui/ip-address/195.242.214.67).
  - Subdomains: [jec.ac.uk](https://www.virustotal.com/gui/domain/jec.ac.uk), [localhost.jec.ac.uk](https://www.virustotal.com/gui/domain/localhost.jec.ac.uk), [vpn.jec.ac.uk](https://www.virustotal.com/gui/domain/vpn.jec.ac.uk), [radius2.jec.ac.uk](https://www.virustotal.com/gui/domain/radius2.jec.ac.uk), [connect.jec.ac.uk](https://www.virustotal.com/gui/domain/connect.jec.ac.uk), [mconnect.jec.ac.uk](https://www.virustotal.com/gui/domain/mconnect.jec.ac.uk), [adfs.jec.ac.uk](https://www.virustotal.com/gui/domain/adfs.jec.ac.uk), [radius1.jec.ac.uk](https://www.virustotal.com/gui/domain/radius1.jec.ac.uk), [bigblue.jec.ac.uk](https://www.virustotal.com/gui/domain/bigblue.jec.ac.uk), [mycourses.jec.ac.uk](https://www.virustotal.com/gui/domain/mycourses.jec.ac.uk), [heritage.jec.ac.uk](https://www.virustotal.com/gui/domain/heritage.jec.ac.uk), [idp.jec.ac.uk](https://www.virustotal.com/gui/domain/idp.jec.ac.uk), [hosting.jec.ac.uk](https://www.virustotal.com/gui/domain/hosting.jec.ac.uk), [webmail.jec.ac.uk](https://www.virustotal.com/gui/domain/webmail.jec.ac.uk), and [webmail2.jec.ac.uk](https://www.virustotal.com/gui/domain/webmail2.jec.ac.uk).

- **[jevc.ac.uk](https://www.virustotal.com/gui/domain/jevc.ac.uk)** (Verdict: 0/91)
  - Resolved to IP [195.242.215.189](https://www.virustotal.com/gui/ip-address/195.242.215.189).
  - Subdomains: [www.jevc.ac.uk](https://www.virustotal.com/gui/domain/www.jevc.ac.uk) and [wwwcab.jevc.ac.uk](https://www.virustotal.com/gui/domain/wwwcab.jevc.ac.uk).

- **[lothiancolleges.ac.uk](https://www.virustotal.com/gui/domain/lothiancolleges.ac.uk)** (Verdict: 0/91)
  - Associated URL: [http://lothiancolleges.ac.uk/](https://www.virustotal.com/gui/url/e7febed28ea219cee5f8e7acf2d87c57ebed888194015e6f3706fa2d7e7cc68f) (0/90).
  - Subdomains: [dns0.lothiancolleges.ac.uk](https://www.virustotal.com/gui/domain/dns0.lothiancolleges.ac.uk) and [dns1.lothiancolleges.ac.uk](https://www.virustotal.com/gui/domain/dns1.lothiancolleges.ac.uk).

- **[rsc-ne-scotland.ac.uk](https://www.virustotal.com/gui/domain/rsc-ne-scotland.ac.uk)** (Verdict: 0/91)
  - Subdomain: [www.rsc-ne-scotland.ac.uk](https://www.virustotal.com/gui/domain/www.rsc-ne-scotland.ac.uk).

- **Fully Dormant/Unlinked Infrastructure** (Verdict: 0/91):
  - [edinburghstelford.ac.uk](https://www.virustotal.com/gui/domain/edinburghstelford.ac.uk)
  - [edinburghstelfordcollege.ac.uk](https://www.virustotal.com/gui/domain/edinburghstelfordcollege.ac.uk)
  - [edinburghtc.ac.uk](https://www.virustotal.com/gui/domain/edinburghtc.ac.uk)
  - [jewel-esk.ac.uk](https://www.virustotal.com/gui/domain/jewel-esk.ac.uk)

### Conclusion
The target infrastructure is clear of identified malicious activity. The primary defensive objective is to maintain security hygiene, restrict public exposure of authentication portals, and monitor legacy domains for unauthorized registration or abuse.

---

## Target (DOMAIN): [ed-coll.ac.uk](https://www.virustotal.com/gui/domain/ed-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ed-coll.ac.uk/](https://www.virustotal.com/gui/url/26a8e73e59ef08fb8b6fb0f0640b0264fc005780c2ac7f5cbcb6420dacaf21c2) *(Verdict: 0/92 malicious)*
  - [http://ed-coll.ac.uk/](https://www.virustotal.com/gui/url/8bc8329b787f1a1b7a99af6963f75cfeaedc6b17fdc9b858559beef7eaff4ebf) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [199.83.130.172](https://www.virustotal.com/gui/ip-address/199.83.130.172) *(Date: 2019-11-24)*
  - [149.126.72.27](https://www.virustotal.com/gui/ip-address/149.126.72.27) *(Date: 2019-11-24)*
- **Subdomains**:
  - [promonitor.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ed-coll.ac.uk)
  - [ftp.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/ftp.ed-coll.ac.uk)
  - [ed-coll.ac.uk](https://www.virustotal.com/gui/domain/ed-coll.ac.uk)
  - [courses.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/courses.ed-coll.ac.uk)
  - [pass.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/pass.ed-coll.ac.uk)
  - [questionmark.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/questionmark.ed-coll.ac.uk)
  - [studentmail.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/studentmail.ed-coll.ac.uk)
  - [www.ed-coll.ac.uk](https://www.virustotal.com/gui/domain/www.ed-coll.ac.uk)
---
## Target (DOMAIN): [edcoll.ac.uk](https://www.virustotal.com/gui/domain/edcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.edcoll.ac.uk](https://www.virustotal.com/gui/domain/www.edcoll.ac.uk)
---
## Target (DOMAIN): [edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/edinburghcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/eb3abef2dad54aeb51d94c762c9646c3e42dfe0666be4d06962aa80b7b87f322) *(Verdict: 0/92 malicious)*
  - [http://international.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/bf383854dff6e8bbde5b40e231859ee23b3acf280baa29074a61dbfcb4c1f18d) *(Verdict: 0/91 malicious)*
  - [https://doc.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/91069ffd79d0a8f09f095f2e6d2dade3e24f6472a60f16e220873b2f91ccd0f0) *(Verdict: 0/91 malicious)*
  - [http://www.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/36bc1b801b05c5accfdb20adfca31a0bc2b6bb05d836bd20755f146872b9f832) *(Verdict: 0/91 malicious)*
  - [http://jobzone.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/e53cf84d1fa2b556d016a481b197c65cfda1863906255bac327f1229ebbfdcfa) *(Verdict: 0/91 malicious)*
  - [https://www.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/4af950a8b8f3a98b5535d0968e8022d902887f85d7f548d2e5c71f51423df501) *(Verdict: 0/95 malicious)*
  - [https://myec.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/1a94192e4e7728efd8bee284ea1055bd8bd548add87ca446a3a2965ebf4042f4) *(Verdict: 0/95 malicious)*
  - [https://edinburghcollege.ac.uk/information-and-advice/application-advice](https://www.virustotal.com/gui/url/2cb7a28d3a2f68a25ce6c0613b83e3878e65ad83b651ed39316093d586d3785e) *(Verdict: 0/95 malicious)*
  - [https://applicationbeta.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/3c28595cc9a4a3fac99e203a18a0839b35a86eff9a600de2a7015fb01707a6f2) *(Verdict: 0/98 malicious)*
  - [https://enrol.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/e028debd50b1cd78b8c73556515e9adad978c2d11ff96b56ac51fe0897c11c81) *(Verdict: 0/98 malicious)*
  - [http://edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/934006164523ee95270dd518952d05603c71ed208e34a6869e2d188bf0f45bd5) *(Verdict: 0/92 malicious)*
  - [http://application.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/53eb5dab0e0b4b0ec58ab9acc3df38e52d4d3fa4cadb4e981cf66ac82c6aa766) *(Verdict: 0/98 malicious)*
  - [https://idp.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/ae2ef202c8c6b1d9fc4491c8813cf55f6a5d8450394d932dea09b34d6c0694ac) *(Verdict: 0/98 malicious)*
  - [https://remote2.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/ed1699592904ecbfb313af54684371c07729ee79fae143d31de8cf84e24b952f) *(Verdict: 0/97 malicious)*
  - [http://www.moodle.edinburghcollege.ac.uk/](https://www.virustotal.com/gui/url/4d860289eb375fc882b3570fc8dd3d3793923c643fd2cc1a6213260f2a7edaba) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [409b6419c985 (409b6419c985...)](https://www.virustotal.com/gui/file/409b6419c985101070e543138dac264c9d04176e5789086ac28ee981830b0efd) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [20.90.134.35](https://www.virustotal.com/gui/ip-address/20.90.134.35) *(Date: 2025-05-06)*
  - [51.104.28.67](https://www.virustotal.com/gui/ip-address/51.104.28.67) *(Date: 2021-11-08)*
- **Subdomains**:
  - [ulearntest.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/ulearntest.edinburghcollege.ac.uk)
  - [miswebapps.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/miswebapps.edinburghcollege.ac.uk)
  - [miswebapps-test.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/miswebapps-test.edinburghcollege.ac.uk)
  - [skms.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/skms.edinburghcollege.ac.uk)
  - [migrate.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/migrate.edinburghcollege.ac.uk)
  - [myec-slave.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/myec-slave.edinburghcollege.ac.uk)
  - [celcatlive.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/celcatlive.edinburghcollege.ac.uk)
  - [myec-l.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/myec-l.edinburghcollege.ac.uk)
  - [cre8bookings.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/cre8bookings.edinburghcollege.ac.uk)
  - [hrrc.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/hrrc.edinburghcollege.ac.uk)
  - [stormcollection.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/stormcollection.edinburghcollege.ac.uk)
  - [staffintranet.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/staffintranet.edinburghcollege.ac.uk)
  - [timetables.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/timetables.edinburghcollege.ac.uk)
  - [library.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/library.edinburghcollege.ac.uk)
  - [ulearn.edinburghcollege.ac.uk](https://www.virustotal.com/gui/domain/ulearn.edinburghcollege.ac.uk)
---
## Target (DOMAIN): [edinburghstelford.ac.uk](https://www.virustotal.com/gui/domain/edinburghstelford.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [edinburghstelfordcollege.ac.uk](https://www.virustotal.com/gui/domain/edinburghstelfordcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [edinburghtc.ac.uk](https://www.virustotal.com/gui/domain/edinburghtc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [jec.ac.uk](https://www.virustotal.com/gui/domain/jec.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://jec.ac.uk/](https://www.virustotal.com/gui/url/2d9139f47d40d472154e5ae957338ebdf3ef1c89e74451ba62a6b9c88aec20e0) *(Verdict: 0/92 malicious)*
  - [http://jec.ac.uk/](https://www.virustotal.com/gui/url/a6cb657ae13dc6de1b9015880a3287896a51f4171701912b3f6cdf962011bc0a) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [195.242.214.67](https://www.virustotal.com/gui/ip-address/195.242.214.67) *(Date: 2019-10-27)*
- **Subdomains**:
  - [jec.ac.uk](https://www.virustotal.com/gui/domain/jec.ac.uk)
  - [localhost.jec.ac.uk](https://www.virustotal.com/gui/domain/localhost.jec.ac.uk)
  - [vpn.jec.ac.uk](https://www.virustotal.com/gui/domain/vpn.jec.ac.uk)
  - [radius2.jec.ac.uk](https://www.virustotal.com/gui/domain/radius2.jec.ac.uk)
  - [connect.jec.ac.uk](https://www.virustotal.com/gui/domain/connect.jec.ac.uk)
  - [mconnect.jec.ac.uk](https://www.virustotal.com/gui/domain/mconnect.jec.ac.uk)
  - [adfs.jec.ac.uk](https://www.virustotal.com/gui/domain/adfs.jec.ac.uk)
  - [radius1.jec.ac.uk](https://www.virustotal.com/gui/domain/radius1.jec.ac.uk)
  - [bigblue.jec.ac.uk](https://www.virustotal.com/gui/domain/bigblue.jec.ac.uk)
  - [mycourses.jec.ac.uk](https://www.virustotal.com/gui/domain/mycourses.jec.ac.uk)
  - [heritage.jec.ac.uk](https://www.virustotal.com/gui/domain/heritage.jec.ac.uk)
  - [idp.jec.ac.uk](https://www.virustotal.com/gui/domain/idp.jec.ac.uk)
  - [hosting.jec.ac.uk](https://www.virustotal.com/gui/domain/hosting.jec.ac.uk)
  - [webmail.jec.ac.uk](https://www.virustotal.com/gui/domain/webmail.jec.ac.uk)
  - [webmail2.jec.ac.uk](https://www.virustotal.com/gui/domain/webmail2.jec.ac.uk)
---
## Target (DOMAIN): [jevc.ac.uk](https://www.virustotal.com/gui/domain/jevc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [195.242.215.189](https://www.virustotal.com/gui/ip-address/195.242.215.189) *(Date: 2019-10-24)*
- **Subdomains**:
  - [www.jevc.ac.uk](https://www.virustotal.com/gui/domain/www.jevc.ac.uk)
  - [wwwcab.jevc.ac.uk](https://www.virustotal.com/gui/domain/wwwcab.jevc.ac.uk)
---
## Target (DOMAIN): [jewel-esk.ac.uk](https://www.virustotal.com/gui/domain/jewel-esk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [lothiancolleges.ac.uk](https://www.virustotal.com/gui/domain/lothiancolleges.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lothiancolleges.ac.uk/](https://www.virustotal.com/gui/url/e7febed28ea219cee5f8e7acf2d87c57ebed888194015e6f3706fa2d7e7cc68f) *(Verdict: 0/90 malicious)*
- **Subdomains**:
  - [dns0.lothiancolleges.ac.uk](https://www.virustotal.com/gui/domain/dns0.lothiancolleges.ac.uk)
  - [dns1.lothiancolleges.ac.uk](https://www.virustotal.com/gui/domain/dns1.lothiancolleges.ac.uk)
---
## Target (DOMAIN): [rsc-ne-scotland.ac.uk](https://www.virustotal.com/gui/domain/rsc-ne-scotland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.rsc-ne-scotland.ac.uk](https://www.virustotal.com/gui/domain/www.rsc-ne-scotland.ac.uk)
---