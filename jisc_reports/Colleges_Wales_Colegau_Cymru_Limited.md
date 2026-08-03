# GTI Analysis Report
Generated on: 2026-07-31 13:00:04


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This executive risk report evaluates intelligence derived from VirusTotal and Google Threat Intelligence (GTI) regarding two primary academic web domains associated with Welsh higher and further education representation: [colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/colegaucymru.ac.uk) and [collegeswales.ac.uk](https://www.virustotal.com/gui/domain/collegeswales.ac.uk). 

Based on telemetry aggregated across over 90 security vendors, both primary targets maintain an overall verdict of **UNDETECTED** with a threat severity rating of **NONE** (0/91 vendor flags). 

Analysis of infrastructure overlap reveals that both domains represent parallel linguistic/brand variants of the same operational entity (ColegauCymru / CollegesWales). Historically, both organizations shared identical IP infrastructure hosting resolutions including [217.160.0.157](https://www.virustotal.com/gui/ip-address/217.160.0.157), [212.227.247.5](https://www.virustotal.com/gui/ip-address/212.227.247.5), [104.45.95.61](https://www.virustotal.com/gui/ip-address/104.45.95.61), and [23.101.53.88](https://www.virustotal.com/gui/ip-address/23.101.53.88). Current hosting for [collegeswales.ac.uk](https://www.virustotal.com/gui/domain/collegeswales.ac.uk) resides on [51.75.172.133](https://www.virustotal.com/gui/ip-address/51.75.172.133). 

While no active security compromise, malware hosting, or phishing activity is currently detected across any associated subdomains or specific web paths, the attack surface exposed by endpoints such as remote access infrastructure ([vpn.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/vpn.colegaucymru.ac.uk)) and learning management systems ([moodle.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/moodle.colegaucymru.ac.uk)) requires ongoing monitoring and security hygiene.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis
Currently, there is **no explicit attribution to known Threat Actors or Advanced Persistent Threat (APT) groups** within the evaluated telemetry. Furthermore, no active malicious campaigns were observed targeting or utilizing the evaluated infrastructure.

### Exposure & Vulnerability Risk Considerations
Although no active campaigns are associated with these assets, academic sector infrastructure frequently presents attractive targets for threat actors seeking access to institutional networks or credentials. 

Key exposure points identified in the subdomains include:
1. **Remote Work & Perimeter Entry**: Assets such as [vpn.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/vpn.colegaucymru.ac.uk) and [sip.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/sip.colegaucymru.ac.uk) are classic vectors targeted by initial access brokers (IABs) leveraging credential stuffing or unpatched VPN appliance vulnerabilities.
2. **Educational Applications**: Systems such as [moodle.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/moodle.colegaucymru.ac.uk) are potential vectors for Web Application attacks (SQLi, XSS, or Remote Code Execution) if underlying software versions lag behind patch cycles.

---

## III. Actionable Summary

### Prioritized Remediation & Risk Mitigation Steps

1. **Attack Surface Management & Subdomain Audit**:
   * Inspect legacy or internal-facing infrastructure targets such as [newserver.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/newserver.colegaucymru.ac.uk) and [ftp.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/ftp.colegaucymru.ac.uk) to ensure unneeded services are decommissioned or restricted behind access controls.
2. **Access Security & VPN Enforcement**:
   * Require Multi-Factor Authentication (MFA) across all remote entry portals including [vpn.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/vpn.colegaucymru.ac.uk) and enterprise enrollment endpoints such as [enterpriseenrollment.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.colegaucymru.ac.uk).
3. **URL Parsing & Input Validation**:
   * Remediate web application routing logic to prevent malformed URL handling, as seen in the evaluated string [http://www.colegaucymru.ac.ukhelo@colegaucymru.ac.uk/](https://www.virustotal.com/gui/url/6b69793aada63e93f25c5bb85e8a2bdf4d0447d60cc16bcd289338f3ff5c76df), ensuring proper sanitization of host headers and paths.

### Defensive YARA Rule Syntax

Because no malicious files were identified in the dataset, the following proactive baseline YARA rule is provided to detect potential web-shell uploads or unauthorized PHP payload executions on PHP-based academic content endpoints (e.g., `NewsContent.php` or `content.php` vectors).

```yara
rule Suspicious_Academic_Webshell_Pattern {
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Detects common PHP webshell execution patterns on public web application servers"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $php_tag = "<?php" ascii lower
        $eval1 = "eval(base64_decode(" ascii
        $eval2 = "eval($_POST[" ascii lower
        $exec1 = "system($_GET[" ascii lower
        $exec2 = "passthru($_REQUEST[" ascii lower
        $shell = "shell_exec(" ascii lower
    condition:
        $php_tag at 0 and (1 of ($eval*) or 1 of ($exec*) or $shell)
}
```

### Network Blocklist Candidates

#### Malicious IPs and Domains
* **Malicious IPs**: *None identified in current GTI telemetry (0/91 flags).*
* **Malicious Domains**: *None identified in current GTI telemetry (0/91 flags).*

*Note: Monitored benign infrastructure IPs ([51.75.172.133](https://www.virustotal.com/gui/ip-address/51.75.172.133), [145.239.207.17](https://www.virustotal.com/gui/ip-address/145.239.207.17), [217.160.0.157](https://www.virustotal.com/gui/ip-address/217.160.0.157), [212.227.247.5](https://www.virustotal.com/gui/ip-address/212.227.247.5), [104.45.95.61](https://www.virustotal.com/gui/ip-address/104.45.95.61), [23.101.53.88](https://www.virustotal.com/gui/ip-address/23.101.53.88)) should **not** be blocked as they are legitimate hosting servers for institutional web services.*

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

* **CRITICAL SEVERITY**: None detected.
* **HIGH SEVERITY**: None detected.
* **MEDIUM SEVERITY**: None detected.
* **LOW SEVERITY**: None detected.

Across all telemetry associated with the targets, no malicious file payloads, scripts, binaries, or document exploits were discovered. 

---

## V. Undetected/Benign Observations

All observed domains, subdomains, URLs, and IP resolution records within the dataset returned benign verdicts. Below is an inventory and contextual analysis of these legitimate infrastructure components.

### 1. Primary Domains
* [colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/colegaucymru.ac.uk) *(Verdict: 0/91 - UNDETECTED)*: Primary Welsh-language domain for CollegesWales.
* [collegeswales.ac.uk](https://www.virustotal.com/gui/domain/collegeswales.ac.uk) *(Verdict: 0/91 - UNDETECTED)*: Primary English-language domain for CollegesWales.

### 2. Associated Subdomains
The following subdomains represent standard enterprise and academic operations and are assessed as benign:
* **Remote Access & Networking**: [vpn.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/vpn.colegaucymru.ac.uk), [sip.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/sip.colegaucymru.ac.uk)
* **Mail & Identity Management**: [mail.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/mail.colegaucymru.ac.uk), [mail.collegeswales.ac.uk](https://www.virustotal.com/gui/domain/mail.collegeswales.ac.uk), [enterpriseenrollment.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.colegaucymru.ac.uk)
* **Learning & Institutional Services**: [moodle.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/moodle.colegaucymru.ac.uk), [gofal.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/gofal.colegaucymru.ac.uk), [gregynog.collegeswales.ac.uk](https://www.virustotal.com/gui/domain/gregynog.collegeswales.ac.uk)
* **Web & File Servers**: [www.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/www.colegaucymru.ac.uk), [www.collegeswales.ac.uk](https://www.virustotal.com/gui/domain/www.collegeswales.ac.uk), [ftp.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/ftp.colegaucymru.ac.uk), [newserver.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/newserver.colegaucymru.ac.uk)

### 3. IP Infrastructure Resolutions
The following hosting IPs reflect legitimate web hosting infrastructure utilized over time:
* [51.75.172.133](https://www.virustotal.com/gui/ip-address/51.75.172.133) *(Active 2026-05-12)*: Current hosting resolution for [collegeswales.ac.uk](https://www.virustotal.com/gui/domain/collegeswales.ac.uk).
* [145.239.207.17](https://www.virustotal.com/gui/ip-address/145.239.207.17) *(Active 2020-08-30)*: Historical hosting node.
* [217.160.0.157](https://www.virustotal.com/gui/ip-address/217.160.0.157) *(Active 2019)* & [212.227.247.5](https://www.virustotal.com/gui/ip-address/212.227.247.5) *(Active 2018-2019)*: Shared hosting environments utilized by both [colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/colegaucymru.ac.uk) and [collegeswales.ac.uk](https://www.virustotal.com/gui/domain/collegeswales.ac.uk).
* [104.45.95.61](https://www.virustotal.com/gui/ip-address/104.45.95.61) *(Active 2016)* & [23.101.53.88](https://www.virustotal.com/gui/ip-address/23.101.53.88) *(Active 2015)*: Microsoft Azure cloud infrastructure utilized historically.

### 4. Evaluated URLs & Web Pages
All analyzed URLs returned zero detections across security vendors:
* [http://colegaucymru.ac.uk/](https://www.virustotal.com/gui/url/927e96d430442e74f5aa1e3f10796fa8b74b994366c5de90760e1120a34def36) *(Verdict: 0/71)*
* [http://collegeswales.ac.uk/](https://www.virustotal.com/gui/url/51912898707eb455ee01481043c10f34a84fcff5f88de4294fdbcdcc951a915d) *(Verdict: 0/93)*
* [http://www.collegeswales.ac.uk/](https://www.virustotal.com/gui/url/de0648ba92f6c8b29f98daa10d505e6cc3cc40e06ae336e67c1d1df11314cc8a) *(Verdict: 0/91)*
* [https://collegeswales.ac.uk/](https://www.virustotal.com/gui/url/cdad9ef2010c588752eedf0841927e68847db70febb31ff00ec39ec10e0b2667) *(Verdict: 0/93)*
* [http://collegeswales.ac.uk/NewsContent.php?N=146](https://www.virustotal.com/gui/url/d6ed5b21b56dcab4404a03cdbd219633264d2be9a3345d7b2e93022c23f54d41) *(Verdict: 0/90)*
* [http://collegeswales.ac.uk/NewsContent.php?N=209](https://www.virustotal.com/gui/url/ec0ee6bb78c7ddf8028c8f29de01636e44da37d64b6deceb5524e3fbcb564ad0) *(Verdict: 0/83)*
* [http://collegeswales.ac.uk/content.php?N=27](https://www.virustotal.com/gui/url/ff0d6f092710df0fc5109dc339a415a130fc752d768f8066992efd44dde09eec) *(Verdict: 0/79)*
* [http://www.colegaucymru.ac.ukhelo@colegaucymru.ac.uk/](https://www.virustotal.com/gui/url/6b69793aada63e93f25c5bb85e8a2bdf4d0447d60cc16bcd289338f3ff5c76df) *(Verdict: 0/90)*: Noted as a syntactically malformed URL string, but confirming zero malicious indicators.

---

## Target (DOMAIN): [colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/colegaucymru.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.colegaucymru.ac.ukhelo@colegaucymru.ac.uk/](https://www.virustotal.com/gui/url/6b69793aada63e93f25c5bb85e8a2bdf4d0447d60cc16bcd289338f3ff5c76df) *(Verdict: 0/90 malicious)*
  - [http://colegaucymru.ac.uk/](https://www.virustotal.com/gui/url/927e96d430442e74f5aa1e3f10796fa8b74b994366c5de90760e1120a34def36) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [217.160.0.157](https://www.virustotal.com/gui/ip-address/217.160.0.157) *(Date: 2019-08-15)*
  - [212.227.247.5](https://www.virustotal.com/gui/ip-address/212.227.247.5) *(Date: 2018-05-22)*
  - [104.45.95.61](https://www.virustotal.com/gui/ip-address/104.45.95.61) *(Date: 2016-03-22)*
  - [23.101.53.88](https://www.virustotal.com/gui/ip-address/23.101.53.88) *(Date: 2015-08-07)*
- **Subdomains**:
  - [vpn.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/vpn.colegaucymru.ac.uk)
  - [enterpriseenrollment.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.colegaucymru.ac.uk)
  - [ftp.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/ftp.colegaucymru.ac.uk)
  - [sip.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/sip.colegaucymru.ac.uk)
  - [newserver.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/newserver.colegaucymru.ac.uk)
  - [mail.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/mail.colegaucymru.ac.uk)
  - [gofal.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/gofal.colegaucymru.ac.uk)
  - [colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/colegaucymru.ac.uk)
  - [www.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/www.colegaucymru.ac.uk)
  - [moodle.colegaucymru.ac.uk](https://www.virustotal.com/gui/domain/moodle.colegaucymru.ac.uk)
---
## Target (DOMAIN): [collegeswales.ac.uk](https://www.virustotal.com/gui/domain/collegeswales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://collegeswales.ac.uk/](https://www.virustotal.com/gui/url/51912898707eb455ee01481043c10f34a84fcff5f88de4294fdbcdcc951a915d) *(Verdict: 0/93 malicious)*
  - [http://www.collegeswales.ac.uk/](https://www.virustotal.com/gui/url/de0648ba92f6c8b29f98daa10d505e6cc3cc40e06ae336e67c1d1df11314cc8a) *(Verdict: 0/91 malicious)*
  - [https://collegeswales.ac.uk/](https://www.virustotal.com/gui/url/cdad9ef2010c588752eedf0841927e68847db70febb31ff00ec39ec10e0b2667) *(Verdict: 0/93 malicious)*
  - [http://collegeswales.ac.uk/NewsContent.php?N=146](https://www.virustotal.com/gui/url/d6ed5b21b56dcab4404a03cdbd219633264d2be9a3345d7b2e93022c23f54d41) *(Verdict: 0/90 malicious)*
  - [http://collegeswales.ac.uk/NewsContent.php?N=209](https://www.virustotal.com/gui/url/ec0ee6bb78c7ddf8028c8f29de01636e44da37d64b6deceb5524e3fbcb564ad0) *(Verdict: 0/83 malicious)*
  - [http://collegeswales.ac.uk/content.php?N=27](https://www.virustotal.com/gui/url/ff0d6f092710df0fc5109dc339a415a130fc752d768f8066992efd44dde09eec) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [51.75.172.133](https://www.virustotal.com/gui/ip-address/51.75.172.133) *(Date: 2026-05-12)*
  - [145.239.207.17](https://www.virustotal.com/gui/ip-address/145.239.207.17) *(Date: 2020-08-30)*
  - [217.160.0.157](https://www.virustotal.com/gui/ip-address/217.160.0.157) *(Date: 2019-09-25)*
  - [212.227.247.5](https://www.virustotal.com/gui/ip-address/212.227.247.5) *(Date: 2019-07-28)*
  - [104.45.95.61](https://www.virustotal.com/gui/ip-address/104.45.95.61) *(Date: 2016-03-22)*
  - [23.101.53.88](https://www.virustotal.com/gui/ip-address/23.101.53.88) *(Date: 2015-06-29)*
- **Subdomains**:
  - [mail.collegeswales.ac.uk](https://www.virustotal.com/gui/domain/mail.collegeswales.ac.uk)
  - [gregynog.collegeswales.ac.uk](https://www.virustotal.com/gui/domain/gregynog.collegeswales.ac.uk)
  - [www.collegeswales.ac.uk](https://www.virustotal.com/gui/domain/www.collegeswales.ac.uk)
  - [collegeswales.ac.uk](https://www.virustotal.com/gui/domain/collegeswales.ac.uk)
---