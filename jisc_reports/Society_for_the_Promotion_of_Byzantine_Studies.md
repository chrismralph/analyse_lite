# GTI Analysis Report
Generated on: 2026-07-31 13:34:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `byzantium.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Assessed:** [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic/institutional domain [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) utilizing threat feeds and telemetry from Google Threat Intelligence (GTI) and VirusTotal. 

Based on multi-engine scanning and infrastructure relationship analysis, [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) maintains an **UNDETECTED** assessment verdict with **0 out of 91** security vendors flagging the domain or associated infrastructure as malicious. Overall technical risk is currently evaluated as **NONE to LOW**.

### Key Assessment Takeaways:
1. **Clean Reputation**: The root domain [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) and associated web URLs ([https://byzantium.ac.uk/](https://www.virustotal.com/gui/url/274a95d12fb5571f80ba22a9d71c983b30acd5e06745cb0d1d5a36d63f40b9bd), [http://byzantium.ac.uk/](https://www.virustotal.com/gui/url/8dd9bddefc9b27c9cff88e0ee55a2e145b74ec649bf96f78abd171dcc89e3387), and [https://www.byzantium.ac.uk/](https://www.virustotal.com/gui/url/1aba042e8e80e1857f352c9670aa5b231c5587498e51a59220a51a5a2a2911ab)) show zero vendor detections across 93+ security scanning vendors.
2. **Infrastructure Trajectory**: The domain has historically resolved to several UK-centric web hosting IP addresses between 2015 and 2023, most recently binding to [185.194.90.25](https://www.virustotal.com/gui/ip-address/185.194.90.25) (October 2023).
3. **Exposed Subdomains & Attack Surface**: Common administrative and service subdomains—including [cpanel.byzantium.ac.uk](https://www.virustotal.com/gui/domain/cpanel.byzantium.ac.uk), [webmail.byzantium.ac.uk](https://www.virustotal.com/gui/domain/webmail.byzantium.ac.uk), and [webdisk.byzantium.ac.uk](https://www.virustotal.com/gui/domain/webdisk.byzantium.ac.uk)—are exposed. While standard for cPanel-managed web hosting, these interfaces present common attack surfaces for credential harvesting or brute-force activities.

---

## II. Threat Actors and Campaigns

Currently, **no explicit Threat Actors or active Threat Campaigns** have been associated with [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) or its subdomains within the ingested telemetry dataset.

### Threat Intelligence Context & Risk Analysis:
- **Academic Domain Targeting (.ac.uk)**: Academic domains are high-value targets for Advanced Persistent Threat (APT) groups and cybercrime actors (e.g., spear-phishing campaigns aimed at gaining access to academic research, library access, or institutional credentials). 
- **Administrative Endpoint Exposure**: Subdomains such as [cpanel.byzantium.ac.uk](https://www.virustotal.com/gui/domain/cpanel.byzantium.ac.uk) and [webmail.byzantium.ac.uk](https://www.virustotal.com/gui/domain/webmail.byzantium.ac.uk) are routinely targeted by automated credential stuffing engines and web-shell deployment tools. Although no active threat campaigns are flagged, monitoring these entry points remains crucial.

---

## III. Actionable Summary

### Prioritized Remediation & Mitigation Steps:

1. **Implement Multi-Factor Authentication (MFA)**: Enforce mandatory MFA on exposed administrative portals, specifically targeting [cpanel.byzantium.ac.uk](https://www.virustotal.com/gui/domain/cpanel.byzantium.ac.uk) and [webmail.byzantium.ac.uk](https://www.virustotal.com/gui/domain/webmail.byzantium.ac.uk).
2. **IP Access Control & Restriction**: Restrict access to administrative interfaces (cPanel/WebDisk) to authorized institutional IP spaces or require VPN access.
3. **Historical IP Audit**: Conduct security baseline audits on legacy hosting IP addresses that previously hosted [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) to ensure no forgotten DNS records or orphaned services remain exposed.
4. **DNS Monitoring & Logging**: Enable continuous DNS resolution logging for [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) and subdomains to detect unexpected IP shifts or unauthorized sub-domain creation.

---

### YARA Detection Rules

The following YARA rules are designed to detect potential malicious web-shell deployment and phishing artifacts that commonly target hosting platforms like cPanel/Webmail environments.

```yara
rule Suspicious_Webmail_Phishing_Page {
    meta:
        description = "Detects potential credential harvesting phishing templates targeting webmail and cPanel login portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $s1 = "cPanel" ascii nocase
        $s2 = "Webmail" ascii nocase
        $s3 = "type=\"password\"" ascii nocase
        $p1 = "http-equiv=\"refresh\"" ascii nocase
        $p2 = "document.location.href=" ascii nocase
        $p3 = "action=\"http" ascii nocase
    condition:
        all of ($s*) and 1 of ($p*)
}
```

```yara
rule Detect_Generic_Webshell_PHP {
    meta:
        description = "Detects PHP web-shell artifacts potentially uploaded via compromised web application control panels"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php = "<?php" ascii
        $func1 = "eval(base64_decode(" ascii nocase
        $func2 = "system($_POST[" ascii nocase
        $func3 = "passthru($_REQUEST[" ascii nocase
        $func4 = "shell_exec($_GET[" ascii nocase
    condition:
        $php at 0 and 1 of ($func*)
}
```

---

### Network Blocklist / Infrastructure Monitoring Candidates

The following historical IP resolutions associated with [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) should be included in network telemetry monitoring to track historical infrastructure changes:

| Indicator / IP Address | Associated Domain | First/Last Seen Date | Recommended Status |
| :--- | :--- | :--- | :--- |
| [185.194.90.25](https://www.virustotal.com/gui/ip-address/185.194.90.25) | [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) | 2023-10-22 | Active Resolution / Monitor |
| [77.72.1.66](https://www.virustotal.com/gui/ip-address/77.72.1.66) | [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) | 2019-09-30 | Legacy / Baseline Monitoring |
| [78.31.104.40](https://www.virustotal.com/gui/ip-address/78.31.104.40) | [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) | 2018-06-05 | Legacy / Archive |
| [78.129.229.25](https://www.virustotal.com/gui/ip-address/78.129.229.25) | [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) | 2018-04-13 | Legacy / Archive |
| [89.200.143.203](https://www.virustotal.com/gui/ip-address/89.200.143.203) | [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) | 2015-06-30 | Legacy / Archive |

---

## IV. Key Threats Identified

A breakdown of findings categorized by severity level:

### Critical Severity Threats
*No Critical threats or malicious binary payloads identified.*

### High Severity Threats
*No High severity vulnerabilities or malicious file associations identified.*

### Medium Severity Threats
*No Medium severity malicious indicators identified.*

### Low / Info Risk Categories: Attack Surface Exposure
* **Exposed Administrative Services**: Subdomains [cpanel.byzantium.ac.uk](https://www.virustotal.com/gui/domain/cpanel.byzantium.ac.uk), [webdisk.byzantium.ac.uk](https://www.virustotal.com/gui/domain/webdisk.byzantium.ac.uk), and [webmail.byzantium.ac.uk](https://www.virustotal.com/gui/domain/webmail.byzantium.ac.uk) expose standard administrative endpoints publicly. While default behavior for hosting environments, these services are subject to brute-force attacks and web application exploits.

---

## V. Undetected / Benign Observations

All ingested assets demonstrate standard, benign operational patterns across public scanning vendors:

### Analyzed URLs (0/93 Vendor Detections - Clean)
* [https://byzantium.ac.uk/](https://www.virustotal.com/gui/url/274a95d12fb5571f80ba22a9d71c983b30acd5e06745cb0d1d5a36d63f40b9bd) — Clean root HTTPS URL.
* [http://byzantium.ac.uk/](https://www.virustotal.com/gui/url/8dd9bddefc9b27c9cff88e0ee55a2e145b74ec649bf96f78abd171dcc89e3387) — Clean HTTP redirect endpoint.
* [https://www.byzantium.ac.uk/](https://www.virustotal.com/gui/url/1aba042e8e80e1857f352c9670aa5b231c5587498e51a59220a51a5a2a2911ab) — Clean WWW sub-resource HTTPS endpoint.

### Confirmed Undetected Infrastructure Subdomains
* [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) (Apex domain)
* [www.byzantium.ac.uk](https://www.virustotal.com/gui/domain/www.byzantium.ac.uk) (Web server entry point)
* [mail.byzantium.ac.uk](https://www.virustotal.com/gui/domain/mail.byzantium.ac.uk) (Mail transfer agent service)
* [webmail.byzantium.ac.uk](https://www.virustotal.com/gui/domain/webmail.byzantium.ac.uk) (Webmail access portal)
* [cpanel.byzantium.ac.uk](https://www.virustotal.com/gui/domain/cpanel.byzantium.ac.uk) (cPanel management interface)
* [webdisk.byzantium.ac.uk](https://www.virustotal.com/gui/domain/webdisk.byzantium.ac.uk) (WebDisk storage interface)

### Conclusion
The target infrastructure associated with [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk) currently exhibits no evidence of malicious compromise, command-and-control (C2) activity, or phishing distribution. Routine monitoring and hardening of administrative subdomains remain recommended.

---

## Target (DOMAIN): [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://byzantium.ac.uk/](https://www.virustotal.com/gui/url/274a95d12fb5571f80ba22a9d71c983b30acd5e06745cb0d1d5a36d63f40b9bd) *(Verdict: 0/93 malicious)*
  - [http://byzantium.ac.uk/](https://www.virustotal.com/gui/url/8dd9bddefc9b27c9cff88e0ee55a2e145b74ec649bf96f78abd171dcc89e3387) *(Verdict: 0/93 malicious)*
  - [https://www.byzantium.ac.uk/](https://www.virustotal.com/gui/url/1aba042e8e80e1857f352c9670aa5b231c5587498e51a59220a51a5a2a2911ab) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [185.194.90.25](https://www.virustotal.com/gui/ip-address/185.194.90.25) *(Date: 2023-10-22)*
  - [77.72.1.66](https://www.virustotal.com/gui/ip-address/77.72.1.66) *(Date: 2019-09-30)*
  - [78.31.104.40](https://www.virustotal.com/gui/ip-address/78.31.104.40) *(Date: 2018-06-05)*
  - [78.129.229.25](https://www.virustotal.com/gui/ip-address/78.129.229.25) *(Date: 2018-04-13)*
  - [89.200.143.203](https://www.virustotal.com/gui/ip-address/89.200.143.203) *(Date: 2015-06-30)*
- **Subdomains**:
  - [byzantium.ac.uk](https://www.virustotal.com/gui/domain/byzantium.ac.uk)
  - [webdisk.byzantium.ac.uk](https://www.virustotal.com/gui/domain/webdisk.byzantium.ac.uk)
  - [webmail.byzantium.ac.uk](https://www.virustotal.com/gui/domain/webmail.byzantium.ac.uk)
  - [cpanel.byzantium.ac.uk](https://www.virustotal.com/gui/domain/cpanel.byzantium.ac.uk)
  - [mail.byzantium.ac.uk](https://www.virustotal.com/gui/domain/mail.byzantium.ac.uk)
  - [www.byzantium.ac.uk](https://www.virustotal.com/gui/domain/www.byzantium.ac.uk)
---