# GTI Analysis Report
Generated on: 2026-07-31 13:28:17


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Analysis

**Target Domain:** [primarygoal.ac.uk](https://www.virustotal.com/gui/domain/primarygoal.ac.uk)  
**Report Date:** July 31, 2026  
**Assessment Verdict:** UNDETECTED (Severity: NONE)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on [primarygoal.ac.uk](https://www.virustotal.com/gui/domain/primarygoal.ac.uk), an educational/academic domain (`.ac.uk` TLD) based in the United Kingdom. Aggregated telemetry across 91 security vendor engines returned a **0/91 verdict**, indicating that the target infrastructure is currently clean, uncompromised, and poses **no active security risk** within the evaluated dataset.

Key strategic and operational findings include:
* **Zero Malicious Signatures:** No malicious files, malware delivery mechanisms, active C2 communications, or malicious web indicators were detected across associated URLs and historical resolutions.
* **Infrastructure Footprint:** The domain routes through clean cloud and hosting providers across its historical resolution lifecycle, moving from legacy Squarespace (`198.185.159.x`, `198.49.23.x`) and Cloudflare (`104.28.14.x`) infrastructure toward current hosting assets like [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) and [217.199.160.158](https://www.virustotal.com/gui/ip-address/217.199.160.158).
* **Attack Surface Overview:** The organization maintains a broad educational sub-domain posture, including Learning Management Systems (LMS) ([moodle.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/moodle.primarygoal.ac.uk), [courses.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/courses.primarygoal.ac.uk)), staging environments ([development.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/development.primarygoal.ac.uk)), and voice communication infrastructure ([sip.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/sip.primarygoal.ac.uk)). While clean, these entry points represent attack surfaces requiring ongoing exposure monitoring.

---

## II. Threat Actors and Campaigns

Based on the aggregated VirusTotal threat intelligence dataset, **no Threat Actors or active Threat Campaigns** are explicitly linked to [primarygoal.ac.uk](https://www.virustotal.com/gui/domain/primarygoal.ac.uk).

### Deep Threat Landscape Context
Although no active APT (Advanced Persistent Threat) or cybercrime group activity has been detected:
1. **Academic/Training Sector Vulnerability:** Domains under the `.ac.uk` top-level domain are frequent targets for opportunistic phishing campaigns, credential harvesting, and web shell injection due to their high domain authority and public trust.
2. **Subdomain Hijacking & Development Risks:** The presence of exposure surfaces such as [development.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/development.primarygoal.ac.uk) and [box.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/box.primarygoal.ac.uk) presents potential vector risks if staging systems are left exposed or unpatched. However, no threat actor infrastructure alignment or campaign tagging exists at this time.

---

## III. Actionable Summary

### 1. Prioritized Remediation & Defense Steps
Even though no active threats were identified, the following preventive actions are recommended to maintain security posture:

1. **Conduct Attack Surface Management (ASM) on Subdomains:**
   * Audit public exposure and access controls on staging and administrative subdomains, specifically [development.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/development.primarygoal.ac.uk), [box.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/box.primarygoal.ac.uk), and [moodle.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/moodle.primarygoal.ac.uk). Ensure administrative access to Moodle and Webmail platforms ([webmail.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/webmail.primarygoal.ac.uk)) requires Multi-Factor Authentication (MFA).
2. **Dynamic Endpoint Security on Web Scripts:**
   * Harden dynamic PHP web forms such as [https://primarygoal.ac.uk/Php/becomeApprentice.php](https://www.virustotal.com/gui/url/3a7865a72807da18a208a000f514f886cae263ad8363c002d9e726534ec37fc9) against file upload vulnerabilities, SQL injection (SQLi), and remote code execution (RCE).
3. **DNS Hygiene & Monitoring:**
   * Ensure old, unused DNS pointers (such as historical IPs [104.28.14.174](https://www.virustotal.com/gui/ip-address/104.28.14.174) or [13.69.77.174](https://www.virustotal.com/gui/ip-address/13.69.77.174)) are fully decommissioned in authoritative DNS records to prevent subdomain takeover attacks.

### 2. Proactive YARA Hunting Rule
To proactively monitor web server assets (specifically dynamic script endpoints such as PHP submission pages) for web shell uploads or remote code execution artifacts, deploy the following YARA rule:

```yara
rule Proactive_PHP_Webshell_Detection {
    meta:
        description = "Detects common obfuscated PHP web shells and backdoor execution routines"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        target_entity = "Primary Goal Web Assets"
    strings:
        $php_tag = "<?php" ascii
        $exec_1 = "eval(" ascii wide
        $exec_2 = "system(" ascii wide
        $exec_3 = "shell_exec(" ascii wide
        $exec_4 = "passthru(" ascii wide
        $exec_5 = "proc_open(" ascii wide
        $obfus_1 = "base64_decode(" ascii wide
        $obfus_2 = "gzinflate(" ascii wide
        $obfus_3 = "str_rot13(" ascii wide
    condition:
        uint32(0) != 0x464C457F and
        $php_tag at 0 and
        (2 of ($exec_*)) and
        (1 of ($obfus_*))
}
```

### 3. Network Blocklist Candidates
Because [primarygoal.ac.uk](https://www.virustotal.com/gui/domain/primarygoal.ac.uk) and its associated infrastructure are evaluated as completely benign (**0/91 engine flags**), **no IP addresses or domains are recommended for active blocking at this time.** Blocking these infrastructure points would cause operational disruption to legitimate services.

#### Neutral / Monitored Infrastructure Indicators (For SIEM Tracking Only)
* **Target Domain:** [primarygoal.ac.uk](https://www.virustotal.com/gui/domain/primarygoal.ac.uk)
* **Primary Subdomains:** [www.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/www.primarygoal.ac.uk), [ilearn.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/ilearn.primarygoal.ac.uk), [moodle.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/moodle.primarygoal.ac.uk), [on-demand.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/on-demand.primarygoal.ac.uk), [webmail.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/webmail.primarygoal.ac.uk)
* **Active Historical IPs:** [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1), [217.199.160.158](https://www.virustotal.com/gui/ip-address/217.199.160.158), [92.205.190.152](https://www.virustotal.com/gui/ip-address/92.205.190.152)

---

## IV. Key Threats Identified

A thorough breakdown of identified files and telemetry categorised by severity level:

### Critical Severity
* *No threats identified.* No ransomware, destructive wipers, or critical C2 channels were found associated with this domain.

### High Severity
* *No threats identified.* No trojans, backdoors, or credential-stealing binaries were associated with any sampled endpoints or network artifacts.

### Medium Severity
* *No threats identified.* No potentially unwanted applications (PUAs), adware, or suspicious scripts were flagged.

### Low Severity / Informational
* *No threats identified.*

---

## V. Undetected / Benign Observations

All evaluated URLs, IP addresses, and subdomains in the provided GTI dataset returned undetected verdicts, confirming standard institutional operations.

### 1. Evaluated Web Endpoints
The following web resources were analyzed and confirmed clean by security vendors:
* [https://primarygoal.ac.uk/](https://www.virustotal.com/gui/url/2ef38860e3b5aab2dd11b27607cc70f861622bf257e10c063c8c8896f99f8e6a) *(0/97 malicious)* — Main root domain HTTP endpoint.
* [http://primarygoal.ac.uk/](https://www.virustotal.com/gui/url/27b4edd46f9703a2ed2893e4278b03f18088eceae8ae7a03845e4504b871e0b8) *(0/97 malicious)* — Standard non-SSL HTTP landing page.
* [https://primarygoal.ac.uk/our-policies](https://www.virustotal.com/gui/url/9c135adc980d9bd47a79c481d1221c111c26ae47e38c5e3df16d3908e8dad486) *(0/95 malicious)* — Governance and compliance page.
* [https://primarygoal.ac.uk/policies](https://www.virustotal.com/gui/url/d8d17ffababea7864b0d2e95a29e72a6df8f6372d1a316b903971b4079387787) *(0/98 malicious)* — Institutional policy documentation.
* [https://primarygoal.ac.uk/our-partnerships/](https://www.virustotal.com/gui/url/e8ee85734e5922b47c32316346f6c7aeb7a0b46faff4679bf2d3740fd502bf9a) *(0/97 malicious)* — Organizational partner page.
* [https://primarygoal.ac.uk/blog/whats-the-difference-between-it-and-digital/](https://www.virustotal.com/gui/url/325b8a7eca5141bf4e155ed4448c08d71c4123659c7db4cc9d553a39c385ae26) *(0/97 malicious)* — Educational blog article.
* [https://on-demand.primarygoal.ac.uk/](https://www.virustotal.com/gui/url/461313ce2420e58d878f30df86996120e0e7dbd1addeab4c55070acb1b4a69ce) *(0/96 malicious)* — On-demand learning platform portal.
* [https://primarygoal.ac.uk/schools](https://www.virustotal.com/gui/url/4a3d08f171a668310d6c75a3db8cc2bfb441c3892d6166492ccb0998f66cd944) *(0/95 malicious)* — Educational services portal.
* [https://primarygoal.ac.uk/about](https://www.virustotal.com/gui/url/75afe29cba1dc42f71edba11672be3077dd502f061cf31b3981520eea6a600ef) *(0/93 malicious)* — Corporate background page.
* [https://primarygoal.ac.uk/Php/becomeApprentice.php](https://www.virustotal.com/gui/url/3a7865a72807da18a208a000f514f886cae263ad8363c002d9e726534ec37fc9) *(0/70 malicious)* — Dynamic application form script.

### 2. Infrastructure & Subdomain Mapping
The organization hosts several legitimate operational subdomains across well-known administrative and academic service lines:
* **Learning Platforms:** [ilearn.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/ilearn.primarygoal.ac.uk), [courses.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/courses.primarygoal.ac.uk), [moodle.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/moodle.primarygoal.ac.uk), [ondemand.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/ondemand.primarygoal.ac.uk), and [on-demand.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/on-demand.primarygoal.ac.uk).
* **Communication & Support Operations:** [webmail.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/webmail.primarygoal.ac.uk), [sip.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/sip.primarygoal.ac.uk), [support.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/support.primarygoal.ac.uk), and [helpdesk.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.primarygoal.ac.uk).
* **Internal / Staging Subdomains:** [development.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/development.primarygoal.ac.uk), [lp.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/lp.primarygoal.ac.uk), [link.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/link.primarygoal.ac.uk), and [box.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/box.primarygoal.ac.uk).

### 3. Historical IP Resolutions
Analysis of historical IP bindings demonstrates routine hosting transitions across standard enterprise platforms:
* **Recent Hosting Assets (2024–2025):** [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) (Nov 2025 resolution), [217.199.160.158](https://www.virustotal.com/gui/ip-address/217.199.160.158) (Jun 2025 resolution), and [92.205.190.152](https://www.virustotal.com/gui/ip-address/92.205.190.152) (Apr 2024 resolution).
* **Historical Web Builder Hosting (Squarespace):** [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144), [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144), [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145), and [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) (Jan 2020 resolutions).
* **Cloud & Edge Distribution:** Microsoft Azure / UK infrastructure at [51.140.157.186](https://www.virustotal.com/gui/ip-address/51.140.157.186) and [13.69.77.174](https://www.virustotal.com/gui/ip-address/13.69.77.174), alongside Cloudflare CDN endpoints [104.28.14.174](https://www.virustotal.com/gui/ip-address/104.28.14.174) and [104.28.15.174](https://www.virustotal.com/gui/ip-address/104.28.15.174).

---

## Target (DOMAIN): [primarygoal.ac.uk](https://www.virustotal.com/gui/domain/primarygoal.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://primarygoal.ac.uk/our-policies](https://www.virustotal.com/gui/url/9c135adc980d9bd47a79c481d1221c111c26ae47e38c5e3df16d3908e8dad486) *(Verdict: 0/95 malicious)*
  - [https://primarygoal.ac.uk/policies](https://www.virustotal.com/gui/url/d8d17ffababea7864b0d2e95a29e72a6df8f6372d1a316b903971b4079387787) *(Verdict: 0/98 malicious)*
  - [http://primarygoal.ac.uk/](https://www.virustotal.com/gui/url/27b4edd46f9703a2ed2893e4278b03f18088eceae8ae7a03845e4504b871e0b8) *(Verdict: 0/97 malicious)*
  - [https://primarygoal.ac.uk/our-partnerships/](https://www.virustotal.com/gui/url/e8ee85734e5922b47c32316346f6c7aeb7a0b46faff4679bf2d3740fd502bf9a) *(Verdict: 0/97 malicious)*
  - [https://primarygoal.ac.uk/blog/whats-the-difference-between-it-and-digital/](https://www.virustotal.com/gui/url/325b8a7eca5141bf4e155ed4448c08d71c4123659c7db4cc9d553a39c385ae26) *(Verdict: 0/97 malicious)*
  - [https://on-demand.primarygoal.ac.uk/](https://www.virustotal.com/gui/url/461313ce2420e58d878f30df86996120e0e7dbd1addeab4c55070acb1b4a69ce) *(Verdict: 0/96 malicious)*
  - [https://primarygoal.ac.uk/](https://www.virustotal.com/gui/url/2ef38860e3b5aab2dd11b27607cc70f861622bf257e10c063c8c8896f99f8e6a) *(Verdict: 0/97 malicious)*
  - [https://primarygoal.ac.uk/schools](https://www.virustotal.com/gui/url/4a3d08f171a668310d6c75a3db8cc2bfb441c3892d6166492ccb0998f66cd944) *(Verdict: 0/95 malicious)*
  - [https://primarygoal.ac.uk/about](https://www.virustotal.com/gui/url/75afe29cba1dc42f71edba11672be3077dd502f061cf31b3981520eea6a600ef) *(Verdict: 0/93 malicious)*
  - [https://primarygoal.ac.uk/Php/becomeApprentice.php](https://www.virustotal.com/gui/url/3a7865a72807da18a208a000f514f886cae263ad8363c002d9e726534ec37fc9) *(Verdict: 0/70 malicious)*
- **IP / Domain Resolutions**:
  - [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) *(Date: 2025-11-15)*
  - [217.199.160.158](https://www.virustotal.com/gui/ip-address/217.199.160.158) *(Date: 2025-06-16)*
  - [92.205.190.152](https://www.virustotal.com/gui/ip-address/92.205.190.152) *(Date: 2024-04-23)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2020-01-23)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2020-01-23)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2020-01-23)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2020-01-23)*
  - [51.140.157.186](https://www.virustotal.com/gui/ip-address/51.140.157.186) *(Date: 2019-10-27)*
  - [13.69.77.174](https://www.virustotal.com/gui/ip-address/13.69.77.174) *(Date: 2018-02-07)*
  - [104.28.14.174](https://www.virustotal.com/gui/ip-address/104.28.14.174) *(Date: 2017-01-04)*
  - [104.28.15.174](https://www.virustotal.com/gui/ip-address/104.28.15.174) *(Date: 2016-11-08)*
- **Subdomains**:
  - [primarygoal.ac.uk](https://www.virustotal.com/gui/domain/primarygoal.ac.uk)
  - [ilearn.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/ilearn.primarygoal.ac.uk)
  - [lp.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/lp.primarygoal.ac.uk)
  - [ondemand.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/ondemand.primarygoal.ac.uk)
  - [link.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/link.primarygoal.ac.uk)
  - [courses.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/courses.primarygoal.ac.uk)
  - [webmail.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/webmail.primarygoal.ac.uk)
  - [on-demand.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/on-demand.primarygoal.ac.uk)
  - [sip.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/sip.primarygoal.ac.uk)
  - [development.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/development.primarygoal.ac.uk)
  - [support.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/support.primarygoal.ac.uk)
  - [helpdesk.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.primarygoal.ac.uk)
  - [www.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/www.primarygoal.ac.uk)
  - [box.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/box.primarygoal.ac.uk)
  - [moodle.primarygoal.ac.uk](https://www.virustotal.com/gui/domain/moodle.primarygoal.ac.uk)
---