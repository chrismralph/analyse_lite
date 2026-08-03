# GTI Analysis Report
Generated on: 2026-07-31 13:02:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the infrastructure associated with the primary domain [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk). The target represents an educational institution domain in the United Kingdom.

Based on telemetry aggregated from 91 global security vendors and threat intelligence databases, the assessment verdict for [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk) is **UNDETECTED** with a **NONE** severity rating (0/91 engine detections). All associated network communication endpoints, including [https://www.derwentside.ac.uk/](https://www.virustotal.com/gui/url/06f1ca2b760eaf56c346168aa6ef159a3336486d10d107cb73b17e4ba1ebce26) (0/92), [http://derwentside.ac.uk/](https://www.virustotal.com/gui/url/b878bfa83eedc705b9c16661411e6e7d07f4d7fb94b53e766340fe1c06d7ae8b) (0/92), and [http://www.derwentside.ac.uk/](https://www.virustotal.com/gui/url/ab554ffc663672863d9cf539537efd9182fdf1cc86a85b89556c7cfcb34c1195) (0/95), demonstrate clean records with zero security vendor flags.

Analysis of the resolution data indicates that [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk) maps to IP address [79.174.170.70](https://www.virustotal.com/gui/ip-address/79.174.170.70). Enumerated subdomains reveal standard, operational academic infrastructure including Learning Management Systems (LMS), staff portals, application hubs, and DNS servers. No active command-and-control (C2) activity, malicious file distribution, or compromised landing pages were identified during this assessment.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
* **Identified Threat Actors**: None
* **Analysis**: No known Advanced Persistent Threat (APT) groups or cybercriminal syndicates are currently linked to [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk) or its resolving IP address [79.174.170.70](https://www.virustotal.com/gui/ip-address/79.174.170.70). 

### Threat Campaign Analysis
* **Identified Campaigns**: None
* **Analysis**: There is no active threat campaign data associated with this infrastructure. While academic institutions are historically high-value targets for opportunistic phishing, credential harvesting, and web application exploitation, no active campaign indicators were discovered across the provided telemetry.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Attack Surface Monitoring**: Continuously monitor exposed web applications and portals such as [moodle.derwentside.ac.uk](https://www.virustotal.com/gui/domain/moodle.derwentside.ac.uk), [moodle2.derwentside.ac.uk](https://www.virustotal.com/gui/domain/moodle2.derwentside.ac.uk), [staffnet.derwentside.ac.uk](https://www.virustotal.com/gui/domain/staffnet.derwentside.ac.uk), and [app.derwentside.ac.uk](https://www.virustotal.com/gui/domain/app.derwentside.ac.uk) for web application vulnerabilities (e.g., SQLi, XSS, Remote Code Execution) and ensure timely patch management.
2. **Email Security Alignment**: Validate that proper email authentication controls (SPF, DKIM, DMARC) are configured for [autodiscover.derwentside.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.derwentside.ac.uk) and [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk) to prevent domain spoofing and phishing attacks targeting staff and students.
3. **Multi-Factor Authentication (MFA)**: Enforce MFA across exposed authentication portals, particularly on staff resources like [staffnet.derwentside.ac.uk](https://www.virustotal.com/gui/domain/staffnet.derwentside.ac.uk) and administrative endpoints.

### Defensive YARA Rule Syntax

While no malicious files were directly identified in this evaluation, the following YARA rule is provided as a hunting control to detect potential web shell uploads on PHP-based educational portals (such as Moodle instances running under subdomains of [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk)):

```yara
rule WebShell_Generic_PHP_Hunting {
    meta:
        description = "Detects generic suspicious PHP web shell function executions on web application servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $php_tag = "<?php" ascii wide
        $func1 = "passthru(" ascii wide
        $func2 = "shell_exec(" ascii wide
        $func3 = "system(" ascii wide
        $func4 = "eval(base64_decode(" ascii wide
        $func5 = "proc_open(" ascii wide
    condition:
        $php_tag at 0 and 2 of ($func*)
}
```

### Network Blocklist Candidates

* **Malicious IPs for Blocklisting**: *None identified.*
* **Malicious Domains for Blocklisting**: *None identified.*
* **Allowlist / Legitimate Infrastructure Note**: The domain [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk) and IP [79.174.170.70](https://www.virustotal.com/gui/ip-address/79.174.170.70) are evaluated as benign educational assets and **should not** be added to perimeter blocklists.

---

## IV. Key Threats Identified

### Malicious Files Analysis

* **Critical Severity**: None
* **High Severity**: None
* **Medium Severity**: None
* **Low Severity**: None

### Informational Risk / Attack Surface Analysis

While no malicious files or active threats were found, the exposure of institutional subdomains defines the public attack surface for [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk):

| Domain / Subdomain | Risk Profile | Functional Purpose |
| :--- | :--- | :--- |
| [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk) | Informational | Apex Institutional Domain |
| [www.derwentside.ac.uk](https://www.virustotal.com/gui/domain/www.derwentside.ac.uk) | Informational | Primary Web Portal |
| [autodiscover.derwentside.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.derwentside.ac.uk) | Informational | Exchange / Email Auto-configuration Service |
| [staffnet.derwentside.ac.uk](https://www.virustotal.com/gui/domain/staffnet.derwentside.ac.uk) | Informational | Internal Staff Intranet Portal |
| [dns.derwentside.ac.uk](https://www.virustotal.com/gui/domain/dns.derwentside.ac.uk) | Informational | Core DNS Name Server |
| [moodle.derwentside.ac.uk](https://www.virustotal.com/gui/domain/moodle.derwentside.ac.uk) | Informational | Primary Learning Management System (LMS) |
| [moodle2.derwentside.ac.uk](https://www.virustotal.com/gui/domain/moodle2.derwentside.ac.uk) | Informational | Secondary/Legacy Learning Management System |
| [app.derwentside.ac.uk](https://www.virustotal.com/gui/domain/app.derwentside.ac.uk) | Informational | Web Application Portal |

---

## V. Undetected/Benign Observations

All observed technical assets within this dataset are verified as benign and clean across security engine telemetry:

1. **Target Domain**: [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk) (Verdict: 0/91 Malicious engines, UNDETECTED).
2. **Web Communications**:
   * [https://www.derwentside.ac.uk/](https://www.virustotal.com/gui/url/06f1ca2b760eaf56c346168aa6ef159a3336486d10d107cb73b17e4ba1ebce26) — 0/92 security vendors flagged as malicious.
   * [http://derwentside.ac.uk/](https://www.virustotal.com/gui/url/b878bfa83eedc705b9c16661411e6e7d07f4d7fb94b53e766340fe1c06d7ae8b) — 0/92 security vendors flagged as malicious.
   * [http://www.derwentside.ac.uk/](https://www.virustotal.com/gui/url/ab554ffc663672863d9cf539537efd9182fdf1cc86a85b89556c7cfcb34c1195) — 0/95 security vendors flagged as malicious.
3. **Resolving IP Node**: [79.174.170.70](https://www.virustotal.com/gui/ip-address/79.174.170.70) (Resolution recorded on 2026-02-09). The host serves standard web traffic for the institution without malicious threat indicators attached.

---

## Target (DOMAIN): [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.derwentside.ac.uk/](https://www.virustotal.com/gui/url/06f1ca2b760eaf56c346168aa6ef159a3336486d10d107cb73b17e4ba1ebce26) *(Verdict: 0/92 malicious)*
  - [http://derwentside.ac.uk/](https://www.virustotal.com/gui/url/b878bfa83eedc705b9c16661411e6e7d07f4d7fb94b53e766340fe1c06d7ae8b) *(Verdict: 0/92 malicious)*
  - [http://www.derwentside.ac.uk/](https://www.virustotal.com/gui/url/ab554ffc663672863d9cf539537efd9182fdf1cc86a85b89556c7cfcb34c1195) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [79.174.170.70](https://www.virustotal.com/gui/ip-address/79.174.170.70) *(Date: 2026-02-09)*
- **Subdomains**:
  - [derwentside.ac.uk](https://www.virustotal.com/gui/domain/derwentside.ac.uk)
  - [autodiscover.derwentside.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.derwentside.ac.uk)
  - [staffnet.derwentside.ac.uk](https://www.virustotal.com/gui/domain/staffnet.derwentside.ac.uk)
  - [dns.derwentside.ac.uk](https://www.virustotal.com/gui/domain/dns.derwentside.ac.uk)
  - [moodle.derwentside.ac.uk](https://www.virustotal.com/gui/domain/moodle.derwentside.ac.uk)
  - [moodle2.derwentside.ac.uk](https://www.virustotal.com/gui/domain/moodle2.derwentside.ac.uk)
  - [app.derwentside.ac.uk](https://www.virustotal.com/gui/domain/app.derwentside.ac.uk)
  - [www.derwentside.ac.uk](https://www.virustotal.com/gui/domain/www.derwentside.ac.uk)
---