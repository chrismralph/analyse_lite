# GTI Analysis Report
Generated on: 2026-07-31 13:39:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of [siva.ac.uk](https://www.virustotal.com/gui/domain/siva.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence review was performed on the target domain **[siva.ac.uk](https://www.virustotal.com/gui/domain/siva.ac.uk)** using aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). The primary organizational entity associated with this domain is the **Society for Intravenous Anaesthesia (SIVA)**, an academic and medical professional body operating under the UK academic domain infrastructure (`.ac.uk`).

### Key Findings & Trends
* **Domain Verdict**: **UNDETECTED** across **0/91** security vendors. Overall assessed severity is **NONE**.
* **Observed Infrastructure**: The target hosts legitimate web infrastructure running a Joomla Content Management System (CMS), observed primarily under directory routes such as `/joom2/`.
* **Subdomain & Service Surface**: Standard administrative, email, and management subdomains are exposed (e.g., [cpanel.siva.ac.uk](https://www.virustotal.com/gui/domain/cpanel.siva.ac.uk), [mail.siva.ac.uk](https://www.virustotal.com/gui/domain/mail.siva.ac.uk), [webdisk.siva.ac.uk](https://www.virustotal.com/gui/domain/webdisk.siva.ac.uk)).
* **Malicious Telemetry**: No malicious payloads, web shells, operational command-and-control (C2) channels, or malicious communication endpoints were identified in association with this domain.

The domain maintains a benign security posture. However, open access management endpoints and older CMS implementations present a baseline attack surface that requires standard preventative hygiene to prevent future exploitation.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry and VirusTotal/GTI data, **no specific Threat Actors or active Cyber Campaigns** have been associated with **[siva.ac.uk](https://www.virustotal.com/gui/domain/siva.ac.uk)** or its infrastructure.

### Strategic Analysis
Academic and healthcare-adjacent entities often serve as targets for opportunistic threat actors, including:
1. **Initial Access Brokers (IABs)** scanning for vulnerable Joomla implementations to establish operational footholds.
2. **Credential Harvesting Campaigns** targeting administrative management tools such as cPanel/Webmail endpoints.

While no active Advanced Persistent Threat (APT) group or known criminal syndicate is actively linked to [siva.ac.uk](https://www.virustotal.com/gui/domain/siva.ac.uk), security teams should remain vigilant regarding automated vulnerability scanning against exposed CMS frameworks.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **CMS Patching & Maintenance**: Audit the Joomla instance hosted under `/joom2/` across [siva.ac.uk](https://www.virustotal.com/gui/domain/siva.ac.uk) to confirm all extensions, plugins, and core files are patched against known remote code execution (RCE) and SQL injection (SQLi) vulnerabilities.
2. **Access Control Hardening**: Restrict administrative endpoints including [cpanel.siva.ac.uk](https://www.virustotal.com/gui/domain/cpanel.siva.ac.uk), [webdisk.siva.ac.uk](https://www.virustotal.com/gui/domain/webdisk.siva.ac.uk), and [ftp.siva.ac.uk](https://www.virustotal.com/gui/domain/ftp.siva.ac.uk) behind multi-factor authentication (MFA) or IP access control lists (ACLs).
3. **Historical IP Monitoring**: Monitor historical hosting infrastructure to ensure no lingering legacy connections or rogue DNS pointers exist across past resolutions:
   * [91.238.164.172](https://www.virustotal.com/gui/ip-address/91.238.164.172) (Active resolution as of July 2023)
   * [52.56.154.222](https://www.virustotal.com/gui/ip-address/52.56.154.222) (Historical)
   * [85.13.222.148](https://www.virustotal.com/gui/ip-address/85.13.222.148) (Historical)
   * [109.70.138.81](https://www.virustotal.com/gui/ip-address/109.70.138.81) (Historical)

---

### Proactive YARA Rules
To proactively guard against potential PHP web shells or malicious uploads targeting Joomla/CMS deployments on academic servers, deploy the following YARA rules:

```yara
rule Generic_CMS_PHP_Webshell {
    meta:
        description = "Detects generic PHP web shells and backdoors targeting vulnerable CMS instances"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii wide
        $eval1 = "eval(base64_decode(" ascii wide
        $eval2 = "eval(gzinflate(" ascii wide
        $cmd1 = "system($_POST[" ascii wide
        $cmd2 = "passthru($_REQUEST[" ascii wide
        $cmd3 = "shell_exec($_GET[" ascii wide
    condition:
        $php_tag at 0 and 1 of ($eval1, $eval2, $cmd1, $cmd2, $cmd3)
}
```

```yara
rule Suspicious_Joomla_Uploader_Backdoor {
    meta:
        description = "Detects obfuscated PHP file uploaders commonly deployed to Joomla media directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $php = "<?php" ascii
        $func1 = "move_uploaded_file" ascii
        $func2 = "$_FILES" ascii
        $susp1 = "multipart/form-data" ascii wide
        $susp2 = "chmod(" ascii
    condition:
        $php and all of ($func*) and 1 of ($susp*)
}
```

---

### Network Blocklist Candidates
*Note: No active malicious indicators were detected. The following infrastructure elements are listed for telemetry logging, baseline monitoring, and exposure management rather than hard blocklisting.*

* **Infrastructure IP Candidates for Log Monitoring**:
  * [91.238.164.172](https://www.virustotal.com/gui/ip-address/91.238.164.172)
  * [52.56.154.222](https://www.virustotal.com/gui/ip-address/52.56.154.222)
  * [85.13.222.148](https://www.virustotal.com/gui/ip-address/85.13.222.148)
  * [109.70.138.81](https://www.virustotal.com/gui/ip-address/109.70.138.81)

* **Monitored Domain & Subdomains**:
  * [siva.ac.uk](https://www.virustotal.com/gui/domain/siva.ac.uk)
  * [cpanel.siva.ac.uk](https://www.virustotal.com/gui/domain/cpanel.siva.ac.uk)
  * [ftp.siva.ac.uk](https://www.virustotal.com/gui/domain/ftp.siva.ac.uk)
  * [webdisk.siva.ac.uk](https://www.virustotal.com/gui/domain/webdisk.siva.ac.uk)

---

## IV. Key Threats Identified

A breakdown of potential risk factors across severity categories reveals no active exploitation.

### 🔴 Critical Severity
* *No threats identified.*

### 🟠 High Severity
* *No threats identified.*

### 🟡 Medium Severity
* **Attack Surface Risk — Exposed Administrative Management Interfaces**:
  * Subdomains like [cpanel.siva.ac.uk](https://www.virustotal.com/gui/domain/cpanel.siva.ac.uk), [webmail.siva.ac.uk](https://www.virustotal.com/gui/domain/webmail.siva.ac.uk), [webdisk.siva.ac.uk](https://www.virustotal.com/gui/domain/webdisk.siva.ac.uk), and [ftp.siva.ac.uk](https://www.virustotal.com/gui/domain/ftp.siva.ac.uk) are publicly discoverable. While standard for web hosting environments, exposed administrative services increase susceptibility to credential brute-forcing, password spraying, and zero-day login bypass techniques.

### 🔵 Low / Informational Severity
* **Legacy Subdomains & Services**:
  * Exposure of utility subdomains including [cpcontacts.siva.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.siva.ac.uk) and [cpcalendars.siva.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.siva.ac.uk).
  * Presence of Joomla CMS deployment indicators (e.g., `/joom2/` directory structure) across public URLs.

---

## V. Undetected / Benign Observations

All analyzed URLs and domain infrastructure entries within the dataset were classified as **benign / undetected** by security engines. 

### Examined Web Endpoints
The following endpoints were verified as non-malicious legitimate content pages associated with academic conferences, educational tools, and organizational governance:

* **Core Domain and Root Directories**:
  * [https://siva.ac.uk/](https://www.virustotal.com/gui/url/5a3837ac1e9ca54d02f161da86fb6db5be6e786ebb359b31b9d4b8880acec50a) *(0/66 vendors)*
  * [http://siva.ac.uk/](https://www.virustotal.com/gui/url/fba266ee91015ec3796ee4ca6ea2854a7ea459197a166cb8c716ba61b237aedb) *(0/91 vendors)*
  * [http://siva.ac.uk/joom2](https://www.virustotal.com/gui/url/ee448c8bfcd31d61405c046b75fefb73426fb8421e32d87631f43d7a8a414338) *(0/92 vendors)*
  * [https://siva.ac.uk/joom2/](https://www.virustotal.com/gui/url/4b44c0f8a3e6fa3adb3f94e9694c1ca8022878e9b058f42ac50456e4e2b36801) *(0/96 vendors)*
  * [https://siva.ac.uk/joom2](https://www.virustotal.com/gui/url/95dce60a8471d045cb53c91decdb99577634d4762d3bbfc26a4fd9c0e51e10f9) *(0/93 vendors)*

* **Educational Resources and Meeting Archives**:
  * [https://siva.ac.uk/joom2/index.php/meetings/2023-glasgow/ceilidh-2023](https://www.virustotal.com/gui/url/5e3beba4dc367adf2cb69cfc2a633be6574db7679fc4929d7bdf61f7338bb8ec) *(0/96 vendors — Glasgow 2023 Conference Details)*
  * [https://siva.ac.uk/joom2/index.php/24-meetings/2019-bristol/115-siva2019bristol](https://www.virustotal.com/gui/url/43dd9ec5d1796e9253a01b65c4e30b848bfb3f79313604f12caf5912bd9da1a6) *(0/95 vendors — Bristol 2019 Meeting Details)*
  * [https://siva.ac.uk/joom2/index.php/resources/tiva-education-tools](https://www.virustotal.com/gui/url/9f8cccc46d8000a904042f438d133d39ea980eba08d827b93cedc70f8257cfd4) *(0/92 vendors — TIVA Educational Resources)*
  * [https://siva.ac.uk/joom2/index.php/meetings/](https://www.virustotal.com/gui/url/d2d4670746d2002358cf15d90cfa0a0e34960b94438e1a573aaa97787e6c7db8) *(0/88 vendors — General Meetings Landing Page)*
  * [https://siva.ac.uk/joom2/index.php/about-siva/honorary-members/iain-glen](https://www.virustotal.com/gui/url/b4813a74130f79cbb142ad3e97b4ae4f8dbc26090f92245d4e754e901d32c65f) *(0/90 vendors — Member Profile Page)*
  * [https://siva.ac.uk/joom2/index.php/about-siva/honorary-members/gavin-kenny](https://www.virustotal.com/gui/url/a369db32ed1f2f389b999f1e7173c0286cfb051552237f2e7acc9ba0ee38ae0f) *(0/83 vendors — Member Profile Page)*

* **Associated Infrastructure Subdomains**:
  * [siva.ac.uk](https://www.virustotal.com/gui/domain/siva.ac.uk), [www.siva.ac.uk](https://www.virustotal.com/gui/domain/www.siva.ac.uk), [mail.siva.ac.uk](https://www.virustotal.com/gui/domain/mail.siva.ac.uk), [webmail.siva.ac.uk](https://www.virustotal.com/gui/domain/webmail.siva.ac.uk), [cpanel.siva.ac.uk](https://www.virustotal.com/gui/domain/cpanel.siva.ac.uk), [cpcontacts.siva.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.siva.ac.uk), [cpcalendars.siva.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.siva.ac.uk), [webdisk.siva.ac.uk](https://www.virustotal.com/gui/domain/webdisk.siva.ac.uk), [ftp.siva.ac.uk](https://www.virustotal.com/gui/domain/ftp.siva.ac.uk).

### Assessment Conclusion
All assessed URLs reflect expected, standard web routing for a legitimate academic society platform. No suspicious redirects, injected scripts, drive-by download vectors, or phishing structures were present. Regular vulnerability management of the CMS engine remains the recommended course of action.

---

## Target (DOMAIN): [siva.ac.uk](https://www.virustotal.com/gui/domain/siva.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://siva.ac.uk/joom2](https://www.virustotal.com/gui/url/ee448c8bfcd31d61405c046b75fefb73426fb8421e32d87631f43d7a8a414338) *(Verdict: 0/92 malicious)*
  - [https://siva.ac.uk/joom2/index.php/meetings/2023-glasgow/ceilidh-2023](https://www.virustotal.com/gui/url/5e3beba4dc367adf2cb69cfc2a633be6574db7679fc4929d7bdf61f7338bb8ec) *(Verdict: 0/96 malicious)*
  - [https://siva.ac.uk/joom2/](https://www.virustotal.com/gui/url/4b44c0f8a3e6fa3adb3f94e9694c1ca8022878e9b058f42ac50456e4e2b36801) *(Verdict: 0/96 malicious)*
  - [https://siva.ac.uk/joom2/index.php/24-meetings/2019-bristol/115-siva2019bristol](https://www.virustotal.com/gui/url/43dd9ec5d1796e9253a01b65c4e30b848bfb3f79313604f12caf5912bd9da1a6) *(Verdict: 0/95 malicious)*
  - [https://siva.ac.uk/joom2/index.php/resources/tiva-education-tools](https://www.virustotal.com/gui/url/9f8cccc46d8000a904042f438d133d39ea980eba08d827b93cedc70f8257cfd4) *(Verdict: 0/92 malicious)*
  - [https://siva.ac.uk/joom2/index.php/about-siva/honorary-members/iain-glen](https://www.virustotal.com/gui/url/b4813a74130f79cbb142ad3e97b4ae4f8dbc26090f92245d4e754e901d32c65f) *(Verdict: 0/90 malicious)*
  - [http://siva.ac.uk/](https://www.virustotal.com/gui/url/fba266ee91015ec3796ee4ca6ea2854a7ea459197a166cb8c716ba61b237aedb) *(Verdict: 0/91 malicious)*
  - [https://siva.ac.uk/joom2](https://www.virustotal.com/gui/url/95dce60a8471d045cb53c91decdb99577634d4762d3bbfc26a4fd9c0e51e10f9) *(Verdict: 0/93 malicious)*
  - [https://siva.ac.uk/joom2/index.php/meetings/](https://www.virustotal.com/gui/url/d2d4670746d2002358cf15d90cfa0a0e34960b94438e1a573aaa97787e6c7db8) *(Verdict: 0/88 malicious)*
  - [https://siva.ac.uk/joom2/index.php/about-siva/honorary-members/gavin-kenny](https://www.virustotal.com/gui/url/a369db32ed1f2f389b999f1e7173c0286cfb051552237f2e7acc9ba0ee38ae0f) *(Verdict: 0/83 malicious)*
  - [https://siva.ac.uk/](https://www.virustotal.com/gui/url/5a3837ac1e9ca54d02f161da86fb6db5be6e786ebb359b31b9d4b8880acec50a) *(Verdict: 0/66 malicious)*
- **IP / Domain Resolutions**:
  - [91.238.164.172](https://www.virustotal.com/gui/ip-address/91.238.164.172) *(Date: 2023-07-16)*
  - [52.56.154.222](https://www.virustotal.com/gui/ip-address/52.56.154.222) *(Date: 2019-08-05)*
  - [85.13.222.148](https://www.virustotal.com/gui/ip-address/85.13.222.148) *(Date: 2018-09-11)*
  - [109.70.138.81](https://www.virustotal.com/gui/ip-address/109.70.138.81) *(Date: 2014-07-21)*
- **Subdomains**:
  - [siva.ac.uk](https://www.virustotal.com/gui/domain/siva.ac.uk)
  - [cpanel.siva.ac.uk](https://www.virustotal.com/gui/domain/cpanel.siva.ac.uk)
  - [cpcontacts.siva.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.siva.ac.uk)
  - [cpcalendars.siva.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.siva.ac.uk)
  - [mail.siva.ac.uk](https://www.virustotal.com/gui/domain/mail.siva.ac.uk)
  - [webdisk.siva.ac.uk](https://www.virustotal.com/gui/domain/webdisk.siva.ac.uk)
  - [webmail.siva.ac.uk](https://www.virustotal.com/gui/domain/webmail.siva.ac.uk)
  - [ftp.siva.ac.uk](https://www.virustotal.com/gui/domain/ftp.siva.ac.uk)
  - [www.siva.ac.uk](https://www.virustotal.com/gui/domain/www.siva.ac.uk)
---