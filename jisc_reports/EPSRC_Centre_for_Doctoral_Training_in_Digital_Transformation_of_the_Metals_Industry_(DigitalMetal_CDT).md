# GTI Analysis Report
Generated on: 2026-07-31 13:04:35


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report

**Target Domain Under Assessment:** [digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/digitalmetal-cdt.ac.uk)  
**Date of Assessment:** July 31, 2026  
**Assessment Verdict:** UNDETECTED  
**Overall Risk Severity:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/digitalmetal-cdt.ac.uk) using aggregate security data from VirusTotal/GTI. The target represents an official UK academic entity—specifically associated with a Centre for Doctoral Training (CDT) focusing on digital metalworking and advanced manufacturing research.

Based on multi-engine scanning and infrastructure telemetry, **0 out of 91 security vendors** have flagged [digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/digitalmetal-cdt.ac.uk) as malicious. Associated web endpoints—including [https://digitalmetal-cdt.ac.uk/](https://www.virustotal.com/gui/url/d83a50fe9f977a0cd53038318dbb3cbf44cf3180c1fb2b1e55cbce8f4d3c7119) (0/98), [https://digitalmetal-cdt.ac.uk/academics/](https://www.virustotal.com/gui/url/67a24a18dd13789553793b8e3527a6b94997deb7f0dbf4d8953db9b3b771789d) (0/97), and [http://digitalmetal-cdt.ac.uk/](https://www.virustotal.com/gui/url/d6008c44699f54fdc439c072794d3cff8ef2378ba8815472e6c10644d93db98d) (0/96)—show uniform clean scores across all major security vendors.

Historical DNS resolutions show hosting transitions across secure infrastructure provider networks, shifting from academic network space [143.210.56.24](https://www.virustotal.com/gui/ip-address/143.210.56.24) (October 2024) to Amazon Web Services [35.176.158.247](https://www.virustotal.com/gui/ip-address/35.176.158.247) (November 2024). There are currently no indications of active malicious activity, malicious payload hosting, C2 communication, or domain squatting associated with [digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/digitalmetal-cdt.ac.uk) or its subdomain [www.digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.digitalmetal-cdt.ac.uk).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No specific **Threat Actors** were identified in connection with [digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/digitalmetal-cdt.ac.uk) in the telemetry analyzed.

### Campaign Analysis
No active or historical malicious **Campaigns** were detected linked to [digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/digitalmetal-cdt.ac.uk), its subdomains, or its resolving IP addresses.

*Sector Risk Context:* Although no threat campaigns were linked to this target, higher education and academic research infrastructure (particularly `.ac.uk` domains involved in advanced metallurgy and engineering) are generally recognized as targets for intellectual property theft, credential harvesting, and spear-phishing by nation-state Advanced Persistent Threat (APT) groups. Routine operational security monitoring remains recommended.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Maintain Baseline Monitoring:** Continue normal telemetry logging and TLS certificate monitoring for [digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/digitalmetal-cdt.ac.uk) and [www.digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.digitalmetal-cdt.ac.uk).
2. **Infrastructure Verification:** Verify that DNS records pointing to [35.176.158.247](https://www.virustotal.com/gui/ip-address/35.176.158.247) are protected by cloud access controls (e.g., AWS IAM and Security Groups) to prevent potential domain/IP takeover.
3. **HTTP Strict Transport Security (HSTS):** Ensure HTTP-to-HTTPS redirection (from [http://digitalmetal-cdt.ac.uk/](https://www.virustotal.com/gui/url/d6008c44699f54fdc439c072794d3cff8ef2378ba8815472e6c10644d93db98d) to [https://digitalmetal-cdt.ac.uk/](https://www.virustotal.com/gui/url/d83a50fe9f977a0cd53038318dbb3cbf44cf3180c1fb2b1e55cbce8f4d3c7119)) is enforced via standard HSTS headers to mitigate cleartext interception risks.

### Proactive YARA Rules

Because no malicious files were identified in the telemetry, a proactive hunting YARA rule is provided below to identify web shell components or unauthorized administrative access pages on hosted web servers:

```yara
rule Hunt_Academic_WebShell_Generic {
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Proactive detection for unauthorized generic web shell artifacts on academic infrastructure"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $p1 = "eval(base64_decode(" ascii wide nocase
        $p2 = "system($_POST[" ascii wide nocase
        $p3 = "passthru($_REQUEST[" ascii wide nocase
        $p4 = "shell_exec(" ascii wide nocase
    condition:
        uint16(0) == 0x3F3C and any of ($p*)
}
```

### Network Blocklist Candidates

* **Domains / IPs Recommended for Blocklist:** **None.** All observed infrastructure is benign.
* **Infrastructure Recommended for Allowlist / Monitoring:**
  * Target Domain: [digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/digitalmetal-cdt.ac.uk)
  * Subdomain: [www.digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.digitalmetal-cdt.ac.uk)
  * Host IP (AWS Cloud Infrastructure): [35.176.158.247](https://www.virustotal.com/gui/ip-address/35.176.158.247)
  * Host IP (Academic Infrastructure): [143.210.56.24](https://www.virustotal.com/gui/ip-address/143.210.56.24)

---

## IV. Key Threats Identified

No malicious files, malicious payloads, or threat artifacts were present in the analyzed dataset.

| Severity Category | Threat Artifact | Analysis / Description |
| :--- | :--- | :--- |
| **CRITICAL** | None Identified | No malicious samples detected. |
| **HIGH** | None Identified | No high-risk files or components found. |
| **MEDIUM** | None Identified | No suspicious scripts or PUPs detected. |
| **LOW** | None Identified | No low-risk telemetry flags recorded. |

---

## V. Undetected/Benign Observations

All observed domains, URLs, and IP addresses within the provided telemetry returned **UNDETECTED** and show no evidence of compromise or hostile intent:

### 1. Domains & Subdomains
* [digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/digitalmetal-cdt.ac.uk): Evaluated by 91 vendor engines with a score of 0/91. Represents a clean academic site domain.
* [www.digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.digitalmetal-cdt.ac.uk): Standard `www` web subdomain pointing to the primary organizational web server.

### 2. Communicating Web URLs
* [https://digitalmetal-cdt.ac.uk/](https://www.virustotal.com/gui/url/d83a50fe9f977a0cd53038318dbb3cbf44cf3180c1fb2b1e55cbce8f4d3c7119): Root SSL/TLS web endpoint (Verdict: 0/98 malicious).
* [https://digitalmetal-cdt.ac.uk/academics/](https://www.virustotal.com/gui/url/67a24a18dd13789553793b8e3527a6b94997deb7f0dbf4d8953db9b3b771789d): Academic path listing research/program details (Verdict: 0/97 malicious).
* [http://digitalmetal-cdt.ac.uk/](https://www.virustotal.com/gui/url/d6008c44699f54fdc439c072794d3cff8ef2378ba8815472e6c10644d93db98d): HTTP endpoint functioning as standard entry redirect (Verdict: 0/96 malicious).

### 3. IP Resolution History
* [35.176.158.247](https://www.virustotal.com/gui/ip-address/35.176.158.247): Recorded resolution on 2024-11-27. Belongs to Amazon Web Services (AWS) Europe (London) region (`eu-west-2`), representing standard cloud web hosting.
* [143.210.56.24](https://www.virustotal.com/gui/ip-address/143.210.56.24): Recorded resolution on 2024-10-15. Belongs to the UK JANET academic network / University of Leicester subnet, reflecting typical UK higher education network hosting before or during web server deployment.

---

## Target (DOMAIN): [digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/digitalmetal-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://digitalmetal-cdt.ac.uk/](https://www.virustotal.com/gui/url/d83a50fe9f977a0cd53038318dbb3cbf44cf3180c1fb2b1e55cbce8f4d3c7119) *(Verdict: 0/98 malicious)*
  - [https://digitalmetal-cdt.ac.uk/academics/](https://www.virustotal.com/gui/url/67a24a18dd13789553793b8e3527a6b94997deb7f0dbf4d8953db9b3b771789d) *(Verdict: 0/97 malicious)*
  - [http://digitalmetal-cdt.ac.uk/](https://www.virustotal.com/gui/url/d6008c44699f54fdc439c072794d3cff8ef2378ba8815472e6c10644d93db98d) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [35.176.158.247](https://www.virustotal.com/gui/ip-address/35.176.158.247) *(Date: 2024-11-27)*
  - [143.210.56.24](https://www.virustotal.com/gui/ip-address/143.210.56.24) *(Date: 2024-10-15)*
- **Subdomains**:
  - [www.digitalmetal-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.digitalmetal-cdt.ac.uk)
---