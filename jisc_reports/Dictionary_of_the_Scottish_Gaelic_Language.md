# GTI Analysis Report
Generated on: 2026-07-31 13:02:12


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Infrastructure Assessment

## I. Executive Summary

This Executive Risk Report presents a comprehensive evaluation of threat intelligence data concerning the academic web domain [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk) and its associated network infrastructure. Based on global threat engine aggregations from VirusTotal and Google Threat Intelligence (GTI) as of July 31, 2026, the target domain maintains an overall assessment of **UNDETECTED** with a threat severity level of **NONE**. 

Out of 91 participating security vendors, 0 vendors flagged [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk) as malicious or suspicious. Analysis of historical IP resolutions—specifically [35.214.59.35](https://www.virustotal.com/gui/ip-address/35.214.59.35) and [130.209.99.241](https://www.virustotal.com/gui/ip-address/130.209.99.241)—and seven associated web endpoints (including active dynamic application scripts like `entries.php` and `orainsear.php`) reveals no current indicators of compromise (IOCs), malicious file hosting, or active command-and-control (C2) behavior. 

Although the current risk profile is negligible, public-facing academic systems hosting dynamic web applications remain routine targets for opportunistic exploitation. Ongoing routine monitoring and proactive web application security measures are advised to sustain this baseline posture.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or active Cyber Campaigns** have been associated with [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk) or its resolved IP infrastructure ([35.214.59.35](https://www.virustotal.com/gui/ip-address/35.214.59.35) and [130.209.99.241](https://www.virustotal.com/gui/ip-address/130.209.99.241)).

### Threat Context & Exposure Analysis
* **Academic Sector Context**: UK academic domains (`.ac.uk`) are frequently targeted by threat actors for secondary operations, such as hosting phishing landing pages, storing unauthorized tools, or leveraging established institutional domain reputation to bypass spam/reputation filters.
* **Infrastructure Assessment**: The absence of linked malicious file hashes or active threat campaign tags indicates that neither the main domain [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk) nor its subdomain [www.faclair.ac.uk](https://www.virustotal.com/gui/domain/www.faclair.ac.uk) has been co-opted into malicious infrastructure (such as botnet C2 servers or compromised watering holes) during the evaluated period.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Baseline Monitoring**: Ensure standard passive network monitoring and logging remain active for traffic directed to [35.214.59.35](https://www.virustotal.com/gui/ip-address/35.214.59.35) and [130.209.99.241](https://www.virustotal.com/gui/ip-address/130.209.99.241).
2. **Web Application Hardening**: Audit dynamic server-side scripts hosted on the application—specifically [https://faclair.ac.uk/entries.php](https://www.virustotal.com/gui/url/130d70a4f00c2f5e72ce459759938f6bb7c80e11d3ea2de5cfa534311800cc10), [https://faclair.ac.uk/orains-n.php](https://www.virustotal.com/gui/url/e3e5c6587f1f1748100f72c9a15f9a16e2081e83601bf0430ac6b96e8052b953), and [https://faclair.ac.uk/orainsear.php](https://www.virustotal.com/gui/url/f4f84b8581cd16e8accea00a85611963c6beebbbbcb5a0e6af99e5f1f397184e)—against common web vulnerabilities (e.g., SQL injection, Remote Code Execution, and Cross-Site Scripting).
3. **Enforce HTTPS Redirects**: Verify strict Transport Security (HSTS) settings to ensure all unencrypted HTTP traffic ([http://faclair.ac.uk/](https://www.virustotal.com/gui/url/2329e7863cffdc29d714e5941ca0c21c6b746d236b380d37d87499249daf4e80)) is automatically redirected to secure TLS protocols ([https://faclair.ac.uk/](https://www.virustotal.com/gui/url/2d769b639f868261e7ffe099db32ea4baa28b8bd2b4b3e813ffbe5ae2ef0ba9e)).

### Preventative Detection Syntax (YARA)
While no malicious binaries or file payloads were detected in the analyzed dataset, the following preventative YARA rule is provided to detect potential webshell payloads or unauthorized file modifications targeting PHP web application environments like those hosted on [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk):

```yara
rule WebShell_Generic_PHP_Monitoring {
    meta:
        description = "Preventative detection for malicious PHP web shells on academic server endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(" ascii lower
        $base64 = "base64_decode(" ascii lower
        $system = "system(" ascii lower
        $passthru = "passthru(" ascii lower
        $shell_exec = "shell_exec(" ascii lower
        $proc_open = "proc_open(" ascii lower
    condition:
        $php_tag and (2 of ($eval, $base64, $system, $passthru, $shell_exec, $proc_open))
}
```

### Network Blocklist Status
* **Recommended Active Blocks**: **None**. Neither the primary domain [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk), the secondary host [www.faclair.ac.uk](https://www.virustotal.com/gui/domain/www.faclair.ac.uk), nor the IP addresses [35.214.59.35](https://www.virustotal.com/gui/ip-address/35.214.59.35) and [130.209.99.241](https://www.virustotal.com/gui/ip-address/130.209.99.241) meet the criteria for active network blocking or firewall ban lists at this time.
* **Allowlist / Baseline Inventory Candidates**:
  * Infrastructure Domain: [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk)
  * Infrastructure Subdomain: [www.faclair.ac.uk](https://www.virustotal.com/gui/domain/www.faclair.ac.uk)
  * Resolved Host IP 1: [35.214.59.35](https://www.virustotal.com/gui/ip-address/35.214.59.35)
  * Resolved Host IP 2: [130.209.99.241](https://www.virustotal.com/gui/ip-address/130.209.99.241)

---

## IV. Key Threats Identified

A granular assessment of potential threat vectors based on infrastructure telemetry yields the following breakdown categorized by severity:

### Critical Severity Threats
* *No threats identified in this category.*

### High Severity Threats
* *No threats identified in this category.*

### Medium Severity Threats
* *No threats identified in this category.*

### Low Severity / Operational Exposure Risk

| Threat Component | Identified Asset | Detection Ratio | Risk Analysis & Context |
| :--- | :--- | :--- | :--- |
| **Dynamic Script Endpoint** | [https://faclair.ac.uk/entries.php](https://www.virustotal.com/gui/url/130d70a4f00c2f5e72ce459759938f6bb7c80e11d3ea2de5cfa534311800cc10) | 0/96 | Dynamic database entry queries present operational attack surfaces if input validation is inadequate. Currently clean. |
| **Search Module Endpoint** | [https://faclair.ac.uk/orainsear.php](https://www.virustotal.com/gui/url/f4f84b8581cd16e8accea00a85611963c6beebbbbcb5a0e6af99e5f1f397184e) | 0/90 | User search functions can be targets for SQLi or XSS attempts. Currently clean across all vendor scans. |
| **Application Script Endpoint** | [https://faclair.ac.uk/orains-n.php](https://www.virustotal.com/gui/url/e3e5c6587f1f1748100f72c9a15f9a16e2081e83601bf0430ac6b96e8052b953) | 0/95 | Dynamic content delivery script. Currently verified clean. |

---

## V. Undetected/Benign Observations

All observed domains, URLs, and IP resolutions associated with [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk) demonstrate benign behavior consistent with legitimate, non-malicious academic web applications.

### 1. Domain and Host Structure
* [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk): Evaluated by 91 security engines with a 0/91 verdict. Serves as the primary root domain for a Gaelic language repository/dictionary resource.
* [www.faclair.ac.uk](https://www.virustotal.com/gui/domain/www.faclair.ac.uk): Evaluated standard `www` subdomain alias. No malicious activity or redirection anomalies detected.

### 2. Evaluated Web Endpoints
The following web endpoints were analyzed across vendor security databases, returning zero security alerts:
* [http://faclair.ac.uk/](https://www.virustotal.com/gui/url/2329e7863cffdc29d714e5941ca0c21c6b746d236b380d37d87499249daf4e80) (0/92 vendor alerts) — Unencrypted root entry point.
* [https://faclair.ac.uk/](https://www.virustotal.com/gui/url/2d769b639f868261e7ffe099db32ea4baa28b8bd2b4b3e813ffbe5ae2ef0ba9e) (0/92 vendor alerts) — Encrypted HTTPS root entry point.
* [https://www.faclair.ac.uk/](https://www.virustotal.com/gui/url/7ba3e06c152df2650dc8bc918f5d0a1dde192b60677207b97b77372870ed5f74) (0/97 vendor alerts) — Secure host root point.
* [https://faclair.ac.uk/blog](https://www.virustotal.com/gui/url/86680a785bf9dea3435616687b55c3d22488c68cc0e2cae7858749abfd0f4edb) (0/98 vendor alerts) — Standard content publishing section.
* [https://faclair.ac.uk/entries.php](https://www.virustotal.com/gui/url/130d70a4f00c2f5e72ce459759938f6bb7c80e11d3ea2de5cfa534311800cc10) (0/96 vendor alerts) — Dictionary entry viewing script.
* [https://faclair.ac.uk/orains-n.php](https://www.virustotal.com/gui/url/e3e5c6587f1f1748100f72c9a15f9a16e2081e83601bf0430ac6b96e8052b953) (0/95 vendor alerts) — Content listing script.
* [https://faclair.ac.uk/orainsear.php](https://www.virustotal.com/gui/url/f4f84b8581cd16e8accea00a85611963c6beebbbbcb5a0e6af99e5f1f397184e) (0/90 vendor alerts) — Interactive search engine page.

### 3. IP Infrastructure Mapping
* [35.214.59.35](https://www.virustotal.com/gui/ip-address/35.214.59.35): Historical resolution logged on 2023-12-17. Belongs to cloud hosting infrastructure (Google Cloud Platform, Europe-West region). No current malicious associations recorded.
* [130.209.99.241](https://www.virustotal.com/gui/ip-address/130.209.99.241): Historical resolution logged on 2023-06-19. Resolves to the UK Academic & Research Network (JANET) hosted at the University of Glasgow. Fully benign operational status.

---

## Target (DOMAIN): [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://faclair.ac.uk/](https://www.virustotal.com/gui/url/2329e7863cffdc29d714e5941ca0c21c6b746d236b380d37d87499249daf4e80) *(Verdict: 0/92 malicious)*
  - [https://faclair.ac.uk/](https://www.virustotal.com/gui/url/2d769b639f868261e7ffe099db32ea4baa28b8bd2b4b3e813ffbe5ae2ef0ba9e) *(Verdict: 0/92 malicious)*
  - [https://faclair.ac.uk/blog](https://www.virustotal.com/gui/url/86680a785bf9dea3435616687b55c3d22488c68cc0e2cae7858749abfd0f4edb) *(Verdict: 0/98 malicious)*
  - [https://www.faclair.ac.uk/](https://www.virustotal.com/gui/url/7ba3e06c152df2650dc8bc918f5d0a1dde192b60677207b97b77372870ed5f74) *(Verdict: 0/97 malicious)*
  - [https://faclair.ac.uk/entries.php](https://www.virustotal.com/gui/url/130d70a4f00c2f5e72ce459759938f6bb7c80e11d3ea2de5cfa534311800cc10) *(Verdict: 0/96 malicious)*
  - [https://faclair.ac.uk/orains-n.php](https://www.virustotal.com/gui/url/e3e5c6587f1f1748100f72c9a15f9a16e2081e83601bf0430ac6b96e8052b953) *(Verdict: 0/95 malicious)*
  - [https://faclair.ac.uk/orainsear.php](https://www.virustotal.com/gui/url/f4f84b8581cd16e8accea00a85611963c6beebbbbcb5a0e6af99e5f1f397184e) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.59.35](https://www.virustotal.com/gui/ip-address/35.214.59.35) *(Date: 2023-12-17)*
  - [130.209.99.241](https://www.virustotal.com/gui/ip-address/130.209.99.241) *(Date: 2023-06-19)*
- **Subdomains**:
  - [faclair.ac.uk](https://www.virustotal.com/gui/domain/faclair.ac.uk)
  - [www.faclair.ac.uk](https://www.virustotal.com/gui/domain/www.faclair.ac.uk)
---