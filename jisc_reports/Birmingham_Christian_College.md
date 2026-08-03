# GTI Analysis Report
Generated on: 2026-07-31 12:50:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Assessment:** July 31, 2026  
**Target Domain:** [bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the target primary domain **[bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk)** using aggregated telemetry from Google Threat Intelligence (GTI) and VirusTotal. The assessment reveals an overall assessment verdict of **UNDETECTED** with a threat severity rating of **NONE**. 

Out of 91 independent security vendor engines, **0 vendors** flagged the primary domain or its associated web assets as malicious. The target domain represents standard academic digital infrastructure associated with a UK educational institution, hosting public-facing course information and learning management systems (LMS). Historical IP resolutions point toward standard Content Delivery Network (CDN) / modern web hosting infrastructure ([185.199.220.111](https://www.virustotal.com/gui/ip-address/185.199.220.111)). 

Currently, there are zero active malicious indicators, malware payloads, or exploit vectors directly associated with this domain. However, due to the high target value of academic LMS instances for credential harvesting and phishing attacks, continuous monitoring and standard security hygiene remain recommended.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the time of this assessment, **no threat actors** have been linked to [bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk) or its subdomains in the available intelligence telemetry. There is no evidence suggesting nation-state Advanced Persistent Threats (APTs) or financially motivated cybercrime groups (e.g., ransomware operators) are currently leveraging or target-squatting this infrastructure.

### Campaign Analysis
There are **no active or historical cyber campaigns** identified involving [bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk). The infrastructure does not align with known command-and-control (C2) patterns, dynamic DNS abuse, or compromised infrastructure reused in widespread phishing campaigns.

*Strategic Context:* Although no campaign activity is present, educational institutions operating Moodle portals—such as [moodle.bccoll.ac.uk](https://www.virustotal.com/gui/domain/moodle.bccoll.ac.uk) and [churchtrainingmoodle.bccoll.ac.uk](https://www.virustotal.com/gui/domain/churchtrainingmoodle.bccoll.ac.uk)—are frequently targeted by opportunistic threat actors aiming to harvest employee/student credentials or upload web shells for initial access.

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Steps
1. **LMS Security Posture Maintenance:** Ensure that all applications running on [moodle.bccoll.ac.uk](https://www.virustotal.com/gui/domain/moodle.bccoll.ac.uk) and [churchtrainingmoodle.bccoll.ac.uk](https://www.virustotal.com/gui/domain/churchtrainingmoodle.bccoll.ac.uk) are patched against known remote code execution (RCE) and cross-site scripting (XSS) vulnerabilities.
2. **Infrastructure Auditing:** Periodically audit DNS hosting records and IP resolutions associated with [185.199.220.111](https://www.virustotal.com/gui/ip-address/185.199.220.111) to guard against sub-domain hijacking or unauthorized DNS modification.
3. **Multi-Factor Authentication (MFA):** Enforce strict MFA policies across all public-facing login portals accessible under [https://moodle.bccoll.ac.uk/](https://www.virustotal.com/gui/url/8126140b1b1142f87210700444c513d1ca9b89f65b0041c07c9e2cd6ae395e51).

### Threat Hunting YARA Rule Syntax
While no malicious binaries were retrieved in this telemetry, the following draft YARA rule is provided for security teams to proactively monitor web hosting environments for common PHP-based web shells and backdoor uploads typically targeting web applications (such as Moodle):

```yara
rule Detection_Generic_PHP_Webshell {
    meta:
        description = "Proactive threat hunting rule to detect uploaded PHP web shells on academic application servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Baseline"
    strings:
        $php_tag = "<?php" ascii
        $s1 = "eval(base64_decode(" ascii wide
        $s2 = "system($_POST[" ascii wide
        $s3 = "passthru($_GET[" ascii wide
        $s4 = "shell_exec(" ascii wide
        $s5 = "cmd.exe" ascii wide case_insensitive
    condition:
        $php_tag at 0 and (2 of ($s*))
}
```

### Network Blocklist Candidates
* **Malicious IPs / Blocklist Candidates:** **None.** Blocklisting [185.199.220.111](https://www.virustotal.com/gui/ip-address/185.199.220.111) is **strongly discouraged** as it appears to belong to shared/CDN infrastructure (e.g., GitHub Pages) and blocking it may impact legitimate web services.
* **Allowlist / Safe Domain Candidates:** 
  * [bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk)
  * [moodle.bccoll.ac.uk](https://www.virustotal.com/gui/domain/moodle.bccoll.ac.uk)
  * [churchtrainingmoodle.bccoll.ac.uk](https://www.virustotal.com/gui/domain/churchtrainingmoodle.bccoll.ac.uk)

---

## IV. Key Threats Identified

A detailed severity analysis of telemetry items returned in the analysis:

### 1. Critical Severity
* *No threats identified.* Zero file hashes or payloads with critical classifications were associated with this infrastructure.

### 2. High Severity
* *No threats identified.* No malicious software distribution, C2 infrastructure, or active exploit attempts were recorded.

### 3. Medium Severity
* *No threats identified.* No malicious files or suspicious behavior identified.

### 4. Low / Informational Risk
* **Publicly Exposed Educational Applications:**
  * **Asset:** [https://moodle.bccoll.ac.uk/](https://www.virustotal.com/gui/url/8126140b1b1142f87210700444c513d1ca9b89f65b0041c07c9e2cd6ae395e51)
  * **Risk Profile:** Exposure of learning platforms provides an operational attack surface for brute-force login attempts or vulnerability exploitation. However, standard administrative hardening mitigates this risk.

---

## V. Undetected/Benign Observations

All observed subdomains, URLs, and IP mappings associated with [bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk) returned negative detection scores across all security vendors, confirming benign activity.

### Analyzed Infrastructure & Network Resolutions
* **Primary Domain:** [bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk) — Verdict: **0/91 Malicious**
* **Host IP Resolution:** [185.199.220.111](https://www.virustotal.com/gui/ip-address/185.199.220.111) — Resolved on 2024-01-01; recognized as hosting CDN/static site infrastructure.
* **Subdomains Identified:**
  * [bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk)
  * [moodle.bccoll.ac.uk](https://www.virustotal.com/gui/domain/moodle.bccoll.ac.uk)
  * [churchtrainingmoodle.bccoll.ac.uk](https://www.virustotal.com/gui/domain/churchtrainingmoodle.bccoll.ac.uk)

### Verified Benign Web Endpoints (0 Engine Detections)
Analysis of individual institutional endpoints demonstrates fully standard educational content and site navigation:
* [https://bccoll.ac.uk/](https://www.virustotal.com/gui/url/1c34c3eb850d5e65257a753ece0b55a7eb4ab4f8c00de904b37bed8bea6e6e64) *(0/95 malicious)* — Root portal.
* [http://bccoll.ac.uk/](https://www.virustotal.com/gui/url/8df5c8e8ee7a060aeb4e5143b7a36b043ba73e71a6adfd2d7cbbbe22a98ed2a0) *(0/96 malicious)* — HTTP web redirect/entry.
* [https://bccoll.ac.uk/vision-mission-and-partners/](https://www.virustotal.com/gui/url/36844c5e5b0425516f0f920bdda55308744b57057d218a3efbf5a8f66c72b71a) *(0/92 malicious)* — Institutional page.
* [https://bccoll.ac.uk/courses/undergraduate/](https://www.virustotal.com/gui/url/af039096d90add0e0b35cdaf6010431e5386c2b1410607e8c3a0db49090a5303) *(0/97 malicious)* — Course directory.
* [https://bccoll.ac.uk/courses/counselling/tc-l4/](https://www.virustotal.com/gui/url/7f129e002dff5b05148f1f03005043821e496f4a9c6246e006ded54170e4a2f7) *(0/97 malicious)* — Academic path detail.
* [https://bccoll.ac.uk/courses/counselling/csk-l2/](https://www.virustotal.com/gui/url/765521106a1e7bd3f50e53e0799000b05af53199474e655677ca0646a8e0a9d5) *(0/97 malicious)* — Academic path detail.
* [https://bccoll.ac.uk/courses/short-courses/](https://www.virustotal.com/gui/url/0844aae975b872296df03598da47f7bf99e5aadf8cad7de5b70bf3475369197a) *(0/97 malicious)* — Course directory.
* [https://bccoll.ac.uk/courses/graduate-certificate-diploma-in-theology/](https://www.virustotal.com/gui/url/3e80581f147cef07a4df663b947e06f88ea2ccd8de6cf36df88a39b21ff8e41e) *(0/94 malicious)* — Academic path detail.
* [https://moodle.bccoll.ac.uk/](https://www.virustotal.com/gui/url/8126140b1b1142f87210700444c513d1ca9b89f65b0041c07c9e2cd6ae395e51) *(0/96 malicious)* — Institutional learning portal.

**Conclusion:** No further containment or emergency incident response steps are required for [bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk) at this time. Standard routine operational monitoring should continue as normal.

---

## Target (DOMAIN): [bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bccoll.ac.uk/vision-mission-and-partners/](https://www.virustotal.com/gui/url/36844c5e5b0425516f0f920bdda55308744b57057d218a3efbf5a8f66c72b71a) *(Verdict: 0/92 malicious)*
  - [https://bccoll.ac.uk/](https://www.virustotal.com/gui/url/1c34c3eb850d5e65257a753ece0b55a7eb4ab4f8c00de904b37bed8bea6e6e64) *(Verdict: 0/95 malicious)*
  - [https://bccoll.ac.uk/courses/counselling/tc-l4/](https://www.virustotal.com/gui/url/7f129e002dff5b05148f1f03005043821e496f4a9c6246e006ded54170e4a2f7) *(Verdict: 0/97 malicious)*
  - [https://bccoll.ac.uk/courses/undergraduate/](https://www.virustotal.com/gui/url/af039096d90add0e0b35cdaf6010431e5386c2b1410607e8c3a0db49090a5303) *(Verdict: 0/97 malicious)*
  - [https://bccoll.ac.uk/courses/counselling/csk-l2/](https://www.virustotal.com/gui/url/765521106a1e7bd3f50e53e0799000b05af53199474e655677ca0646a8e0a9d5) *(Verdict: 0/97 malicious)*
  - [https://bccoll.ac.uk/courses/short-courses/](https://www.virustotal.com/gui/url/0844aae975b872296df03598da47f7bf99e5aadf8cad7de5b70bf3475369197a) *(Verdict: 0/97 malicious)*
  - [https://moodle.bccoll.ac.uk/](https://www.virustotal.com/gui/url/8126140b1b1142f87210700444c513d1ca9b89f65b0041c07c9e2cd6ae395e51) *(Verdict: 0/96 malicious)*
  - [http://bccoll.ac.uk/](https://www.virustotal.com/gui/url/8df5c8e8ee7a060aeb4e5143b7a36b043ba73e71a6adfd2d7cbbbe22a98ed2a0) *(Verdict: 0/96 malicious)*
  - [https://bccoll.ac.uk/courses/graduate-certificate-diploma-in-theology/](https://www.virustotal.com/gui/url/3e80581f147cef07a4df663b947e06f88ea2ccd8de6cf36df88a39b21ff8e41e) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.111](https://www.virustotal.com/gui/ip-address/185.199.220.111) *(Date: 2024-01-01)*
- **Subdomains**:
  - [bccoll.ac.uk](https://www.virustotal.com/gui/domain/bccoll.ac.uk)
  - [churchtrainingmoodle.bccoll.ac.uk](https://www.virustotal.com/gui/domain/churchtrainingmoodle.bccoll.ac.uk)
  - [moodle.bccoll.ac.uk](https://www.virustotal.com/gui/domain/moodle.bccoll.ac.uk)
---