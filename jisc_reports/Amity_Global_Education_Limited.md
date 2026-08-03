# GTI Analysis Report
Generated on: 2026-07-31 12:30:21


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `amity.ac.uk`

---

## I. Executive Summary

A comprehensive threat intelligence evaluation of the target domain [amity.ac.uk](https://www.virustotal.com/gui/domain/amity.ac.uk) was conducted using global threat intelligence telemetry. Out of **91 security vendors**, zero vendors flagged the domain as malicious (**0/91** verdict). The overall assessment verdict for this infrastructure is **UNDETECTED**, yielding an overall risk severity classification of **NONE**.

The domain belongs to an educational institution operating under the UK academic top-level domain `.ac.uk`. Telemetry indicates a standard operational posture featuring web hosting services, remote access endpoints, email routing infrastructure, and learning management system (LMS) portals.

Key associated URLs—including [http://amity.ac.uk/](https://www.virustotal.com/gui/url/e04d6efe64adcba074cc6152d9abdb91392a5e4eae2771cc34c8b9508adab3c2) (**0/92**), [https://amity.ac.uk/](https://www.virustotal.com/gui/url/aeb3746ed2e6e488520d024e8d674b969c39e4dfc59da94ecf29ff702803c0dc) (**0/92**), and [https://www.moodle.amity.ac.uk/](https://www.virustotal.com/gui/url/3f6d7d565e568cfbf523e138e760f836e70c7b9689dde974dd2c9e85ef3e93fc) (**0/97**)—show clean reputations across all reporting vendors. Historical DNS resolutions link the domain to IP addresses [91.232.125.146](https://www.virustotal.com/gui/ip-address/91.232.125.146), [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144), and [91.232.125.217](https://www.virustotal.com/gui/ip-address/91.232.125.217).

While no direct active threats or malicious binaries are attributed to this domain, the presence of administrative login management interfaces (cPanel/WHM) and student LMS platforms represents an expanded attack surface that requires continuous security oversight to prevent initial access vector exploitation.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no specific Threat Actors** are explicitly associated with or observed targeting [amity.ac.uk](https://www.virustotal.com/gui/domain/amity.ac.uk) within the analyzed dataset. 

### Campaign Context
No active malicious campaigns or malware distribution operations were detected linking back to [amity.ac.uk](https://www.virustotal.com/gui/domain/amity.ac.uk) or its subdomains.

#### Strategic Risk Context (Higher Education Sector)
Although no threat actor activity is detected in this instance, higher education infrastructure hosting webmail, Moodle, and control panels commonly encounters opportunistic targeting by generic threat groups, including:
* **Credential Harvesting / Phishing Campaigns**: Targeting student portals like [student.amity.ac.uk](https://www.virustotal.com/gui/domain/student.amity.ac.uk) and webmail logins like [webmail.amity.ac.uk](https://www.virustotal.com/gui/domain/webmail.amity.ac.uk).
* **Initial Access Brokers (IABs)**: Targeting unpatched cPanel/WHM management portals such as [whm.amity.ac.uk](https://www.virustotal.com/gui/domain/whm.amity.ac.uk) and [cpanel.amity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.amity.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Restrict Access to Administrative Portals**:
   * Restrict access to administrative subdomains [cpanel.amity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.amity.ac.uk) and [whm.amity.ac.uk](https://www.virustotal.com/gui/domain/whm.amity.ac.uk) using IP allowlists/VPN requirements rather than exposing them directly to the public internet.

2. **Enforce Multi-Factor Authentication (MFA)**:
   * Mandatory MFA implementation across all email and learning management interfaces, specifically [webmail.amity.ac.uk](https://www.virustotal.com/gui/domain/webmail.amity.ac.uk), [mail.amity.ac.uk](https://www.virustotal.com/gui/domain/mail.amity.ac.uk), and [moodle.amity.ac.uk](https://www.virustotal.com/gui/domain/moodle.amity.ac.uk).

3. **Disable Unencrypted File Transfers**:
   * Enforce FTPS/SFTP policies on [ftp.amity.ac.uk](https://www.virustotal.com/gui/domain/ftp.amity.ac.uk) and disable unencrypted FTP listening ports to mitigate credential interception risk.

4. **Continuous Infrastructure Monitoring**:
   * Establish baseline anomaly detection on historical IP infrastructure, specifically observing inbound/outbound communication involving [91.232.125.146](https://www.virustotal.com/gui/ip-address/91.232.125.146), [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144), and [91.232.125.217](https://www.virustotal.com/gui/ip-address/91.232.125.217).

---

### YARA Detection Rule

Because no malicious binary samples were identified in the telemetry, the following pro-active YARA hunting rule is designed to detect web shells or obfuscated PHP backdoors that frequently target exposed hosting management (cPanel/WHM) and LMS environments like Moodle:

```yara
rule ThreatIntel_Generic_PHP_Webshell_Detection {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Proactive detection rule for generic PHP web shells commonly targeting cPanel/WHM web hosting environments."
        date = "2026-07-31"
        severity = "High"
        target_domain = "amity.ac.uk"

    strings:
        $php_tag = "<?php" ascii lower
        $eval_base64 = /eval\s*\(\s*base64_decode\s*\(/ ascii lower
        $system_exec = /shell_exec\s*\(|passthru\s*\(|system\s*\(/ ascii lower
        $cpanel_bypass = "cPanel" ascii wide
        $obfuscated_str = /gzinflate\s*\(\s*base64_decode\s*\(/ ascii lower

    condition:
        $php_tag at 0 and (
            $eval_base64 or 
            $obfuscated_str or 
            (2 of ($system_exec, $cpanel_bypass))
        )
}
```

---

### Network Blocklist & Monitoring Candidates

Although none of the infrastructure is currently classified as malicious, security operations center (SOC) teams should monitor the following assets for baseline deviations:

| Indicator Type | Indicator Value / Hyperlink | Risk Assessment | Action Recommended |
| :--- | :--- | :--- | :--- |
| **IP Address** | [91.232.125.146](https://www.virustotal.com/gui/ip-address/91.232.125.146) | Clean / Historical | Monitor for abnormal traffic |
| **IP Address** | [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) | Clean / Historical | Monitor for abnormal traffic |
| **IP Address** | [91.232.125.217](https://www.virustotal.com/gui/ip-address/91.232.125.217) | Clean / Historical | Monitor for abnormal traffic |
| **Domain** | [amity.ac.uk](https://www.virustotal.com/gui/domain/amity.ac.uk) | Clean Target Domain | Domain threat monitoring |
| **Subdomain** | [whm.amity.ac.uk](https://www.virustotal.com/gui/domain/whm.amity.ac.uk) | Attack Surface Vector | Restrict access via VPN/Allowlist |
| **Subdomain** | [cpanel.amity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.amity.ac.uk) | Attack Surface Vector | Restrict access via VPN/Allowlist |

---

## IV. Key Threats Identified

### Malicious File Analysis

* **Critical Severity**: None detected.
* **High Severity**: None detected.
* **Medium Severity**: None detected.
* **Low / Informational Severity**: None detected.

### Vulnerability & Attack Surface Exposure Analysis

While no malicious files or hashes were present in the provided telemetry, an operational security review of the identified subdomains reveals critical surfaces that require hardening:

1. **Server Management Control Panels**:
   * Subdomains [whm.amity.ac.uk](https://www.virustotal.com/gui/domain/whm.amity.ac.uk) (Web Host Manager) and [cpanel.amity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.amity.ac.uk) (cPanel) grant elevated root/account administration privileges. Public exposure of these portals increases susceptibility to brute-force attacks, credential stuffing, and unauthenticated RCE exploits targeting the host control software.

2. **Educational Portals & LMS**:
   * The subdomains [moodle.amity.ac.uk](https://www.virustotal.com/gui/domain/moodle.amity.ac.uk) and [student.amity.ac.uk](https://www.virustotal.com/gui/domain/student.amity.ac.uk) represent high-volume user authentication points. Unpatched Moodle plugins or exposed user forms are potential vectors for SQL injection, Cross-Site Scripting (XSS), or file upload vulnerabilities.

3. **Mail Infrastructure & Storage Protocols**:
   * Services hosted on [smtp.amity.ac.uk](https://www.virustotal.com/gui/domain/smtp.amity.ac.uk), [mail.amity.ac.uk](https://www.virustotal.com/gui/domain/mail.amity.ac.uk), [autodiscover.amity.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.amity.ac.uk), and [ftp.amity.ac.uk](https://www.virustotal.com/gui/domain/ftp.amity.ac.uk) present opportunity vectors for social engineering campaigns and unauthorized file access if transport security and authentication checks are misconfigured.

---

## V. Undetected/Benign Observations

All assets identified within the intelligence feed exhibit **clean, undetected verdicts** across security vendors. Below is the breakdown of these benign observations:

### Verified URLs
* [http://amity.ac.uk/](https://www.virustotal.com/gui/url/e04d6efe64adcba074cc6152d9abdb91392a5e4eae2771cc34c8b9508adab3c2) — Primary HTTP web portal (**0/92** vendor detections).
* [https://amity.ac.uk/](https://www.virustotal.com/gui/url/aeb3746ed2e6e488520d024e8d674b969c39e4dfc59da94ecf29ff702803c0dc) — Primary Secure HTTPS web portal (**0/92** vendor detections).
* [https://www.moodle.amity.ac.uk/](https://www.virustotal.com/gui/url/3f6d7d565e568cfbf523e138e760f836e70c7b9689dde974dd2c9e85ef3e93fc) — Secure Learning Management System URL (**0/97** vendor detections).

### Institutional Subdomains
* [amity.ac.uk](https://www.virustotal.com/gui/domain/amity.ac.uk) — Main apex domain.
* [www.amity.ac.uk](https://www.virustotal.com/gui/domain/www.amity.ac.uk) — Primary public-facing web address.
* [student.amity.ac.uk](https://www.virustotal.com/gui/domain/student.amity.ac.uk) — Student portal interface.
* [moodle.amity.ac.uk](https://www.virustotal.com/gui/domain/moodle.amity.ac.uk) — Moodle learning portal.
* [webmail.amity.ac.uk](https://www.virustotal.com/gui/domain/webmail.amity.ac.uk) — Web-based email client interface.
* [mail.amity.ac.uk](https://www.virustotal.com/gui/domain/mail.amity.ac.uk) — Mail server infrastructure.
* [smtp.amity.ac.uk](https://www.virustotal.com/gui/domain/smtp.amity.ac.uk) — Outbound mail relay (SMTP) server.
* [autodiscover.amity.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.amity.ac.uk) — Mail client configuration endpoint.
* [cpanel.amity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.amity.ac.uk) — User hosting control panel interface.
* [whm.amity.ac.uk](https://www.virustotal.com/gui/domain/whm.amity.ac.uk) — Web Host Manager administrative server interface.
* [ftp.amity.ac.uk](https://www.virustotal.com/gui/domain/ftp.amity.ac.uk) — File Transfer Protocol endpoint.
* [webdisk.amity.ac.uk](https://www.virustotal.com/gui/domain/webdisk.amity.ac.uk) — WebDisk storage system service.
* [system1.amity.ac.uk](https://www.virustotal.com/gui/domain/system1.amity.ac.uk) — Internal/system management infrastructure domain.

### Historical IP Address Resolutions
* [91.232.125.146](https://www.virustotal.com/gui/ip-address/91.232.125.146) — Recorded resolution date: 2023-11-21.
* [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) — Recorded resolution date: 2019-11-30.
* [91.232.125.217](https://www.virustotal.com/gui/ip-address/91.232.125.217) — Recorded resolution date: 2019-05-04.

---

## Target (DOMAIN): [amity.ac.uk](https://www.virustotal.com/gui/domain/amity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://amity.ac.uk/](https://www.virustotal.com/gui/url/e04d6efe64adcba074cc6152d9abdb91392a5e4eae2771cc34c8b9508adab3c2) *(Verdict: 0/92 malicious)*
  - [https://amity.ac.uk/](https://www.virustotal.com/gui/url/aeb3746ed2e6e488520d024e8d674b969c39e4dfc59da94ecf29ff702803c0dc) *(Verdict: 0/92 malicious)*
  - [https://www.moodle.amity.ac.uk/](https://www.virustotal.com/gui/url/3f6d7d565e568cfbf523e138e760f836e70c7b9689dde974dd2c9e85ef3e93fc) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [91.232.125.146](https://www.virustotal.com/gui/ip-address/91.232.125.146) *(Date: 2023-11-21)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2019-11-30)*
  - [91.232.125.217](https://www.virustotal.com/gui/ip-address/91.232.125.217) *(Date: 2019-05-04)*
- **Subdomains**:
  - [amity.ac.uk](https://www.virustotal.com/gui/domain/amity.ac.uk)
  - [whm.amity.ac.uk](https://www.virustotal.com/gui/domain/whm.amity.ac.uk)
  - [smtp.amity.ac.uk](https://www.virustotal.com/gui/domain/smtp.amity.ac.uk)
  - [system1.amity.ac.uk](https://www.virustotal.com/gui/domain/system1.amity.ac.uk)
  - [ftp.amity.ac.uk](https://www.virustotal.com/gui/domain/ftp.amity.ac.uk)
  - [autodiscover.amity.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.amity.ac.uk)
  - [webmail.amity.ac.uk](https://www.virustotal.com/gui/domain/webmail.amity.ac.uk)
  - [student.amity.ac.uk](https://www.virustotal.com/gui/domain/student.amity.ac.uk)
  - [www.amity.ac.uk](https://www.virustotal.com/gui/domain/www.amity.ac.uk)
  - [cpanel.amity.ac.uk](https://www.virustotal.com/gui/domain/cpanel.amity.ac.uk)
  - [webdisk.amity.ac.uk](https://www.virustotal.com/gui/domain/webdisk.amity.ac.uk)
  - [mail.amity.ac.uk](https://www.virustotal.com/gui/domain/mail.amity.ac.uk)
  - [moodle.amity.ac.uk](https://www.virustotal.com/gui/domain/moodle.amity.ac.uk)
---