# GTI Analysis Report
Generated on: 2026-07-31 13:18:33


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain [maryvale.ac.uk](https://www.virustotal.com/gui/domain/maryvale.ac.uk). Based on telemetry aggregated on 2026-07-31 from VirusTotal and Global Threat Intelligence (GTI), the domain currently holds an overall assessment verdict of **UNDETECTED** with a **NONE** severity rating (0 out of 91 security vendors flagging it as malicious).

Key findings from the analysis include:
* **Clean Reputation**: Both HTTP and HTTPS web root entry points ([http://maryvale.ac.uk/](https://www.virustotal.com/gui/url/b113f331bed18de03ba5fa73b4da2d3cee2ccd1fe03b73a4484116fe7f3cbf0a) and [https://maryvale.ac.uk/](https://www.virustotal.com/gui/url/d81c64c851c1110f3dea92210b8a81e4cfed6499f6c03fe7553f253f7b565c2e)) returned 0/92 vendor detections, confirming no active web application compromise or drive-by malware delivery is currently detected.
* **Infrastructure Evolution**: Domain resolution records trace an active migration history, transitioning across multiple IP addresses from 2015 to the most recent active resolution at [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) in July 2026.
* **Attack Surface Risk**: A review of 14 enumerated subdomains highlights substantial operational complexity, including legacy learning platforms (e.g., [moodle346.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle346.maryvale.ac.uk), [moodle353.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle353.maryvale.ac.uk), [oldmv.maryvale.ac.uk](https://www.virustotal.com/gui/domain/oldmv.maryvale.ac.uk)) and development/testing interfaces ([dev.maryvale.ac.uk](https://www.virustotal.com/gui/domain/dev.maryvale.ac.uk), [testing.maryvale.ac.uk](https://www.virustotal.com/gui/domain/testing.maryvale.ac.uk)). While unflagged, these legacy and non-production assets represent potential target surfaces for opportunistic threat actors seeking initial access into academic networks.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, there are **no explicit Threat Actors** linked to [maryvale.ac.uk](https://www.virustotal.com/gui/domain/maryvale.ac.uk) within the provided threat intelligence dataset.

### Campaign Analysis
There are **no active or historical Cyber Campaigns** directly attributed to this domain infrastructure in the analyzed telemetry.

#### Threat Context & Risk Modeling
While no adversary group is actively mapped to this infrastructure, academic domain infrastructure (`.ac.uk`) routinely faces targeting from threat actors focused on credential harvesting, unauthorized access to learning management systems (LMS), and research data exfiltration. The presence of public-facing endpoints such as [vle.maryvale.ac.uk](https://www.virustotal.com/gui/domain/vle.maryvale.ac.uk), [moodle.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle.maryvale.ac.uk), and [webmail.maryvale.ac.uk](https://www.virustotal.com/gui/domain/webmail.maryvale.ac.uk) presents standard exposure vectors for spear-phishing and web application exploit campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Decommission Legacy & Staging Assets**: Audit and deprecate non-essential legacy or development subdomains—specifically [oldmv.maryvale.ac.uk](https://www.virustotal.com/gui/domain/oldmv.maryvale.ac.uk), [dev.maryvale.ac.uk](https://www.virustotal.com/gui/domain/dev.maryvale.ac.uk), [testing.maryvale.ac.uk](https://www.virustotal.com/gui/domain/testing.maryvale.ac.uk), [moodle346.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle346.maryvale.ac.uk), and [moodle353.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle353.maryvale.ac.uk)—to minimize exposure to unpatched web vulnerabilities.
2. **Access Control & Multi-Factor Authentication**: Enforce strict Multi-Factor Authentication (MFA) across all webmail and LMS portals, including [webmail.maryvale.ac.uk](https://www.virustotal.com/gui/domain/webmail.maryvale.ac.uk), [mail.maryvale.ac.uk](https://www.virustotal.com/gui/domain/mail.maryvale.ac.uk), and [vle.maryvale.ac.uk](https://www.virustotal.com/gui/domain/vle.maryvale.ac.uk).
3. **Secure File Transfer Services**: Restrict administrative access to [ftp.maryvale.ac.uk](https://www.virustotal.com/gui/domain/ftp.maryvale.ac.uk), ensuring unencrypted FTP protocols are disabled in favor of SFTP/FTPS with strong key-based authentication.

### Detection Rule Generation (YARA)
To proactively defend against common web application threats (such as PHP webshell deployments on Linux/Apache/Moodle infrastructure), the following threat hunting YARA rule is provided:

```yara
rule Web_Server_Generic_PHP_Webshell_Hunter {
    meta:
        description = "Detects common PHP webshell signatures and command execution functions on web application servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(" ascii lower
        $system = "system(" ascii lower
        $passthru = "passthru(" ascii lower
        $shell_exec = "shell_exec(" ascii lower
        $base64_decode = "base64_decode(" ascii lower
        $cmd_param = "$_POST[" ascii
        $get_param = "$_GET[" ascii
    condition:
        $php_tag and (2 of ($eval, $system, $passthru, $shell_exec, $base64_decode)) and (1 of ($cmd_param, $get_param))
}
```

### Network Monitoring & Infrastructure Candidates
Although no IPs or subdomains are currently classified as malicious by security vendors, security operations teams should log and monitor connections involving both current and historical infrastructure for anomaly detection:

* **Primary Active IP**:
  * [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) *(Active as of July 2026)*
* **Historical Infrastructure IP Candidates (Audit for legacy connections)**:
  * [77.72.2.87](https://www.virustotal.com/gui/ip-address/77.72.2.87) *(Resolved Nov 2023)*
  * [77.72.1.2](https://www.virustotal.com/gui/ip-address/77.72.1.2) *(Resolved Sep 2019)*
  * [185.119.173.36](https://www.virustotal.com/gui/ip-address/185.119.173.36) *(Resolved Dec 2016)*
  * [82.147.19.70](https://www.virustotal.com/gui/ip-address/82.147.19.70) *(Resolved Aug 2015)*

---

## IV. Key Threats Identified

### Malicious Files Analysis
* **Critical Severity**: None identified.
* **High Severity**: None identified.
* **Medium Severity**: None identified.
* **Low Severity**: None identified.

*Assessment Note*: Zero malicious file samples or payload distributions are currently associated with [maryvale.ac.uk](https://www.virustotal.com/gui/domain/maryvale.ac.uk) or its subdomains in the provided dataset.

---

## V. Undetected/Benign Observations

### Domain and URL Status Analysis
All evaluated endpoints associated with [maryvale.ac.uk](https://www.virustotal.com/gui/domain/maryvale.ac.uk) demonstrate clean engine evaluations across 90+ security vendors.

1. **Root Domain & URLs**:
   * Domain: [maryvale.ac.uk](https://www.virustotal.com/gui/domain/maryvale.ac.uk) — Verdict: **0/91** vendors flagged.
   * Secure URL: [https://maryvale.ac.uk/](https://www.virustotal.com/gui/url/d81c64c851c1110f3dea92210b8a81e4cfed6499f6c03fe7553f253f7b565c2e) — Verdict: **0/92** vendors flagged.
   * HTTP URL: [http://maryvale.ac.uk/](https://www.virustotal.com/gui/url/b113f331bed18de03ba5fa73b4da2d3cee2ccd1fe03b73a4484116fe7f3cbf0a) — Verdict: **0/92** vendors flagged.

2. **Subdomain Infrastructure Assessment**:
   * **Core Administrative & Communication**: [mail.maryvale.ac.uk](https://www.virustotal.com/gui/domain/mail.maryvale.ac.uk), [webmail.maryvale.ac.uk](https://www.virustotal.com/gui/domain/webmail.maryvale.ac.uk), [support.maryvale.ac.uk](https://www.virustotal.com/gui/domain/support.maryvale.ac.uk), [ftp.maryvale.ac.uk](https://www.virustotal.com/gui/domain/ftp.maryvale.ac.uk).
   * **Learning & Academic Platforms**: [vle.maryvale.ac.uk](https://www.virustotal.com/gui/domain/vle.maryvale.ac.uk), [moodle.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle.maryvale.ac.uk), [moodle346.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle346.maryvale.ac.uk), [moodle353.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle353.maryvale.ac.uk), [library.maryvale.ac.uk](https://www.virustotal.com/gui/domain/library.maryvale.ac.uk), [research.maryvale.ac.uk](https://www.virustotal.com/gui/domain/research.maryvale.ac.uk), [resman.maryvale.ac.uk](https://www.virustotal.com/gui/domain/resman.maryvale.ac.uk).
   * **Development & Staging Environments**: [dev.maryvale.ac.uk](https://www.virustotal.com/gui/domain/dev.maryvale.ac.uk), [testing.maryvale.ac.uk](https://www.virustotal.com/gui/domain/testing.maryvale.ac.uk), [oldmv.maryvale.ac.uk](https://www.virustotal.com/gui/domain/oldmv.maryvale.ac.uk).

3. **Infrastructure & IP Resolution Context**:
   * The active IP [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) serves as the primary endpoint. Historical resolutions at [77.72.2.87](https://www.virustotal.com/gui/ip-address/77.72.2.87), [77.72.1.2](https://www.virustotal.com/gui/ip-address/77.72.1.2), [185.119.173.36](https://www.virustotal.com/gui/ip-address/185.119.173.36), and [82.147.19.70](https://www.virustotal.com/gui/ip-address/82.147.19.70) reflect multi-year hosting migrations typical of managed institutional infrastructure. No malicious flags exist on these historical resolutions in the current telemetry context.

---

## Target (DOMAIN): [maryvale.ac.uk](https://www.virustotal.com/gui/domain/maryvale.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://maryvale.ac.uk/](https://www.virustotal.com/gui/url/d81c64c851c1110f3dea92210b8a81e4cfed6499f6c03fe7553f253f7b565c2e) *(Verdict: 0/92 malicious)*
  - [http://maryvale.ac.uk/](https://www.virustotal.com/gui/url/b113f331bed18de03ba5fa73b4da2d3cee2ccd1fe03b73a4484116fe7f3cbf0a) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) *(Date: 2026-07-23)*
  - [77.72.2.87](https://www.virustotal.com/gui/ip-address/77.72.2.87) *(Date: 2023-11-05)*
  - [77.72.1.2](https://www.virustotal.com/gui/ip-address/77.72.1.2) *(Date: 2019-09-14)*
  - [185.119.173.36](https://www.virustotal.com/gui/ip-address/185.119.173.36) *(Date: 2016-12-30)*
  - [82.147.19.70](https://www.virustotal.com/gui/ip-address/82.147.19.70) *(Date: 2015-08-07)*
- **Subdomains**:
  - [maryvale.ac.uk](https://www.virustotal.com/gui/domain/maryvale.ac.uk)
  - [ftp.maryvale.ac.uk](https://www.virustotal.com/gui/domain/ftp.maryvale.ac.uk)
  - [webmail.maryvale.ac.uk](https://www.virustotal.com/gui/domain/webmail.maryvale.ac.uk)
  - [dev.maryvale.ac.uk](https://www.virustotal.com/gui/domain/dev.maryvale.ac.uk)
  - [moodle346.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle346.maryvale.ac.uk)
  - [moodle353.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle353.maryvale.ac.uk)
  - [oldmv.maryvale.ac.uk](https://www.virustotal.com/gui/domain/oldmv.maryvale.ac.uk)
  - [support.maryvale.ac.uk](https://www.virustotal.com/gui/domain/support.maryvale.ac.uk)
  - [testing.maryvale.ac.uk](https://www.virustotal.com/gui/domain/testing.maryvale.ac.uk)
  - [mail.maryvale.ac.uk](https://www.virustotal.com/gui/domain/mail.maryvale.ac.uk)
  - [moodle.maryvale.ac.uk](https://www.virustotal.com/gui/domain/moodle.maryvale.ac.uk)
  - [vle.maryvale.ac.uk](https://www.virustotal.com/gui/domain/vle.maryvale.ac.uk)
  - [research.maryvale.ac.uk](https://www.virustotal.com/gui/domain/research.maryvale.ac.uk)
  - [resman.maryvale.ac.uk](https://www.virustotal.com/gui/domain/resman.maryvale.ac.uk)
  - [library.maryvale.ac.uk](https://www.virustotal.com/gui/domain/library.maryvale.ac.uk)
---