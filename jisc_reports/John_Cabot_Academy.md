# GTI Analysis Report
Generated on: 2026-07-31 13:12:23


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for `cabot.ac.uk`

## I. Executive Summary

This report provides a threat intelligence evaluation of the domain **[cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)** based on multi-engine telemetry from VirusTotal/GTI compiled on July 31, 2026. **[cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)** represents an academic endpoint (`.ac.uk` country-code top-level domain for United Kingdom higher education/learning institutions). 

The primary domain **[cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)** carries a verdict of **UNDETECTED** with a security detection ratio of **0/91** vendors and an assigned severity rating of **NONE**. A review of associated web resources, historical IP resolutions, and infrastructure relationships indicates that the domain serves standard administrative, operational, and portal endpoints (e.g., Office 365 integration, webmail, student/staff portals). 

No active malicious campaigns, malware hosting, or communication links to known Command and Control (C2) servers were detected in the analyzed dataset. However, due to the presence of a Content Management System (CMS) directory footprint (**[https://cabot.ac.uk/wp-content/uploads/](https://www.virustotal.com/gui/url/2c0066403dd7449f5276825e9ad4696f613439bb74054c087aba57a8363492b3)**), standard defense-in-depth measures regarding CMS plugin security, file upload sanitization, and access control monitoring remain recommended.

---

## II. Threat Actors and Campaigns

Based on the aggregated threat telemetry provided, **no Threat Actors or active Cyber Threat Campaigns are associated** with **[cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)** or its related subdomains and IP resolutions.

### Threat Landscape Assessment
While no targeted campaigns or APT activity were identified in this telemetry:
- **Academic Sector Targetability**: Academic institutions are frequently targeted by opportunistic cybercriminals and nation-state actors for intellectual property theft, credential harvesting via phishing pages targeting portals like **[o365.cabot.ac.uk](https://www.virustotal.com/gui/domain/o365.cabot.ac.uk)** or **[portal.cabot.ac.uk](https://www.virustotal.com/gui/domain/portal.cabot.ac.uk)**, and ransomware deployments.
- **WordPress Infrastructure Exposure**: The presence of **[https://cabot.ac.uk/wp-content/uploads/](https://www.virustotal.com/gui/url/2c0066403dd7449f5276825e9ad4696f613439bb74054c087aba57a8363492b3)** indicates a WordPress installation. Unpatched CMS plugins or permissive upload directories often serve as initial access vectors for threat actors deploying PHP webshells or hosting phishing landing pages.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **CMS & Upload Security**: Restrict executable permissions within the `wp-content/uploads/` directory on **[cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)**. Ensure PHP execution is disabled within file upload paths.
2. **Subdomain Hardening & Authentication**: Enforce Multi-Factor Authentication (MFA) across exposed external identity and mail subdomains including **[accounts.cabot.ac.uk](https://www.virustotal.com/gui/domain/accounts.cabot.ac.uk)**, **[o365.cabot.ac.uk](https://www.virustotal.com/gui/domain/o365.cabot.ac.uk)**, **[mail.cabot.ac.uk](https://www.virustotal.com/gui/domain/mail.cabot.ac.uk)**, and **[portal.cabot.ac.uk](https://www.virustotal.com/gui/domain/portal.cabot.ac.uk)**.
3. **Attack Surface Management**: Audit inactive or legacy subdomains (e.g., **[pop3.cabot.ac.uk](https://www.virustotal.com/gui/domain/pop3.cabot.ac.uk)**, **[bca-hap.cabot.ac.uk](https://www.virustotal.com/gui/domain/bca-hap.cabot.ac.uk)**) to ensure stale DNS records do not facilitate subdomain takeover attacks.
4. **Email Security Posture**: Validate SPF, DKIM, and DMARC enforcement policies (`p=reject`) to protect the primary domain from being spoofed in credential-phishing campaigns.

### Draft Detection YARA Rule
Although no malicious payloads were identified in the telemetry, the following proactive rule is structured to detect common PHP webshells that commonly target CMS upload paths like **[https://cabot.ac.uk/wp-content/uploads/](https://.virustotal.com/gui/url/2c0066403dd7449f5276825e9ad4696f613439bb74054c087aba57a8363492b3)**:

```yara
rule Generic_PHP_Webshell_Detection
{
    meta:
        description = "Detects generic PHP webshell payloads and backdoor functions in web upload directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"

    strings:
        $php_tag = "<?php" ascii wide
        $eval = "eval(base64_decode(" ascii wide
        $system = "system(" ascii wide
        $passthru = "passthru(" ascii wide
        $exec = "shell_exec(" ascii wide
        $proc = "proc_open(" ascii wide

    condition:
        $php_tag at 0 and 2 of ($eval, $system, $passthru, $exec, $proc)
}
```

### Network Blocklist Candidates
*Note: At present, no active malicious blocklist candidates are recommended based on the strict 0/91 benign verdict.*

#### Historical Infrastructure (Monitor Only — Do NOT Block Active Services):
The following IP addresses are historical host resolutions for **[cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)** and should be retained for historical threat hunting and log correlation:
- **[160.153.138.219](https://www.virustotal.com/gui/ip-address/160.153.138.219)** *(Resolution Date: 2022-04-20)*
- **[87.247.244.43](https://www.virustotal.com/gui/ip-address/87.247.244.43)** *(Resolution Date: 2019-11-17)*
- **[95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194)** *(Resolution Date: 2019-09-23)*
- **[82.33.246.132](https://www.virustotal.com/gui/ip-address/82.33.246.132)** *(Resolution Date: 2015-08-07)*

---

## IV. Key Threats Identified

The dataset was thoroughly analyzed across threat detection vectors. Analysis reveals zero malicious files or active threats. Threat severity categorization is detailed below:

### Critical Severity Threats
* **None Identified**: No critical malicious binaries, active ransomware, dynamic C2 frameworks, or exploit artifacts were found linked to **[cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)**.

### High Severity Threats
* **None Identified**: No high-severity indicators, credential harvesters, or unauthorized access tools were detected.

### Medium Severity Threats
* **None Identified**: No suspicious files, riskware, or potentially unwanted applications (PUAs) were identified in the current telemetry.

### Low Severity / Operational Risks
* **Exposed CMS Upload Directory**: Endpoint **[https://cabot.ac.uk/wp-content/uploads/](https://www.virustotal.com/gui/url/2c0066403dd7449f5276825e9ad4696f613439bb74054c087aba57a8363492b3)** is an open or indexable WordPress uploads directory. While current security engines rate this **0/87 malicious**, unmonitored CMS upload directories present an operational risk for unauthorized file uploads if the underlying CMS contains unpatched vulnerabilities.

---

## V. Undetected/Benign Observations

All observed infrastructure related to **[cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)** currently demonstrates clean vendor detection results. Below is a categorized overview of benign assets and infrastructure relationships:

### Target Domain
- **[cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)** — Verdict: **UNDETECTED** (0/91 Security Vendors).

### Evaluated Web Endpoints
The following web resources were analyzed and confirmed clean across vendor scanners:
- **[http://cabot.ac.uk/](https://www.virustotal.com/gui/url/1fd49434903c844928afbb589c34531603bc9439b95cdc82b712d31014f567c9)** (0/96 malicious) — Main Web Landing Page
- **[https://cabot.ac.uk/policies/](https://www.virustotal.com/gui/url/5375682039866d6b54b8432f940c8bef7bf49bbac7f8af1dc276957722323174)** (0/88 malicious) — Institutional Policy Section
- **[https://cabot.ac.uk/wp-content/uploads/](https://www.virustotal.com/gui/url/2c0066403dd7449f5276825e9ad4696f613439bb74054c087aba57a8363492b3)** (0/87 malicious) — CMS Content Storage
- **[https://cabot.ac.uk/curriculum-statement/](https://www.virustotal.com/gui/url/29589c5d1465461275224db9940f6f4b5a5cd8c8532746067768fa912f13cbad)** (0/84 malicious) — Academic Information
- **[https://cabot.ac.uk/contact-us/](https://www.virustotal.com/gui/url/4d82900c9aa9a92ae948211b0f0244da5e7cfda3bf000574ecb43c71808beaf6)** (0/79 malicious) — Contact Portal
- **[http://cabot.ac.uk/p-e/](https://www.virustotal.com/gui/url/63290ca3df4ac111f610730474d8d86af073ca6b5d8af29748806f466f9d31c5)** (0/78 malicious) — Physical Education / Department Page

### Associated Subdomains
The domain hosts standard academic services across several subdomains:
- **Authentication & Portals**: **[accounts.cabot.ac.uk](https://www.virustotal.com/gui/domain/accounts.cabot.ac.uk)**, **[portal.cabot.ac.uk](https://www.virustotal.com/gui/domain/portal.cabot.ac.uk)**, **[o365.cabot.ac.uk](https://www.virustotal.com/gui/domain/o365.cabot.ac.uk)**
- **Email Infrastructure**: **[mail.cabot.ac.uk](https://www.virustotal.com/gui/domain/mail.cabot.ac.uk)**, **[pop3.cabot.ac.uk](https://www.virustotal.com/gui/domain/pop3.cabot.ac.uk)**
- **IT Support & Internal Systems**: **[itservices.cabot.ac.uk](https://www.virustotal.com/gui/domain/itservices.cabot.ac.uk)**, **[helpdesk.cabot.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.cabot.ac.uk)**, **[ims.cabot.ac.uk](https://www.virustotal.com/gui/domain/ims.cabot.ac.uk)**, **[insight.cabot.ac.uk](https://www.virustotal.com/gui/domain/insight.cabot.ac.uk)**
- **Academic & Resource Hosting**: **[cs.cabot.ac.uk](https://www.virustotal.com/gui/domain/cs.cabot.ac.uk)**, **[library.cabot.ac.uk](https://www.virustotal.com/gui/domain/library.cabot.ac.uk)**, **[gdocs.cabot.ac.uk](https://www.virustotal.com/gui/domain/gdocs.cabot.ac.uk)**, **[bca-hap.cabot.ac.uk](https://www.virustotal.com/gui/domain/bca-hap.cabot.ac.uk)**, **[fc.cabot.ac.uk](https://www.virustotal.com/gui/domain/fc.cabot.ac.uk)**, **[hap.cabot.ac.uk](https://www.virustotal.com/gui/domain/hap.cabot.ac.uk)**

### Historical IP Resolutions
Historical DNS mapping reveals routine server hosting migrations over time:
- **[160.153.138.219](https://www.virustotal.com/gui/ip-address/160.153.138.219)**
- **[87.247.244.43](https://www.virustotal.com/gui/ip-address/87.247.244.43)**
- **[95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194)**
- **[82.33.246.132](https://www.virustotal.com/gui/ip-address/82.33.246.132)**

**Conclusion**: **[cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)** exhibits a clean threat profile with no evidence of compromise. Continued routine monitoring and regular vulnerability scanning are recommended to maintain standard security posture.

---

## Target (DOMAIN): [cabot.ac.uk](https://www.virustotal.com/gui/domain/cabot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cabot.ac.uk/](https://www.virustotal.com/gui/url/1fd49434903c844928afbb589c34531603bc9439b95cdc82b712d31014f567c9) *(Verdict: 0/96 malicious)*
  - [https://cabot.ac.uk/policies/](https://www.virustotal.com/gui/url/5375682039866d6b54b8432f940c8bef7bf49bbac7f8af1dc276957722323174) *(Verdict: 0/88 malicious)*
  - [https://cabot.ac.uk/wp-content/uploads/](https://www.virustotal.com/gui/url/2c0066403dd7449f5276825e9ad4696f613439bb74054c087aba57a8363492b3) *(Verdict: 0/87 malicious)*
  - [https://cabot.ac.uk/curriculum-statement/](https://www.virustotal.com/gui/url/29589c5d1465461275224db9940f6f4b5a5cd8c8532746067768fa912f13cbad) *(Verdict: 0/84 malicious)*
  - [https://cabot.ac.uk/contact-us/](https://www.virustotal.com/gui/url/4d82900c9aa9a92ae948211b0f0244da5e7cfda3bf000574ecb43c71808beaf6) *(Verdict: 0/79 malicious)*
  - [http://cabot.ac.uk/p-e/](https://www.virustotal.com/gui/url/63290ca3df4ac111f610730474d8d86af073ca6b5d8af29748806f466f9d31c5) *(Verdict: 0/78 malicious)*
- **IP / Domain Resolutions**:
  - [160.153.138.219](https://www.virustotal.com/gui/ip-address/160.153.138.219) *(Date: 2022-04-20)*
  - [87.247.244.43](https://www.virustotal.com/gui/ip-address/87.247.244.43) *(Date: 2019-11-17)*
  - [95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194) *(Date: 2019-09-23)*
  - [82.33.246.132](https://www.virustotal.com/gui/ip-address/82.33.246.132) *(Date: 2015-08-07)*
- **Subdomains**:
  - [cs.cabot.ac.uk](https://www.virustotal.com/gui/domain/cs.cabot.ac.uk)
  - [library.cabot.ac.uk](https://www.virustotal.com/gui/domain/library.cabot.ac.uk)
  - [ims.cabot.ac.uk](https://www.virustotal.com/gui/domain/ims.cabot.ac.uk)
  - [gdocs.cabot.ac.uk](https://www.virustotal.com/gui/domain/gdocs.cabot.ac.uk)
  - [pop3.cabot.ac.uk](https://www.virustotal.com/gui/domain/pop3.cabot.ac.uk)
  - [helpdesk.cabot.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.cabot.ac.uk)
  - [mail.cabot.ac.uk](https://www.virustotal.com/gui/domain/mail.cabot.ac.uk)
  - [accounts.cabot.ac.uk](https://www.virustotal.com/gui/domain/accounts.cabot.ac.uk)
  - [bca-hap.cabot.ac.uk](https://www.virustotal.com/gui/domain/bca-hap.cabot.ac.uk)
  - [fc.cabot.ac.uk](https://www.virustotal.com/gui/domain/fc.cabot.ac.uk)
  - [hap.cabot.ac.uk](https://www.virustotal.com/gui/domain/hap.cabot.ac.uk)
  - [insight.cabot.ac.uk](https://www.virustotal.com/gui/domain/insight.cabot.ac.uk)
  - [itservices.cabot.ac.uk](https://www.virustotal.com/gui/domain/itservices.cabot.ac.uk)
  - [o365.cabot.ac.uk](https://www.virustotal.com/gui/domain/o365.cabot.ac.uk)
  - [portal.cabot.ac.uk](https://www.virustotal.com/gui/domain/portal.cabot.ac.uk)
---