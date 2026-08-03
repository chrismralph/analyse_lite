# GTI Analysis Report
Generated on: 2026-07-31 13:17:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `magnacartacollege.ac.uk`

**Date of Analysis:** July 31, 2026  
**Target Domain:** [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk)  
**Overall Assessment:** UNDETECTED (0/91 Security Vendor Flagged)  
**Severity Level:** NONE (Informational / Attack Surface Review)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk) based on telemetry aggregated from Google Threat Intelligence (GTI) and VirusTotal as of July 31, 2026. The primary domain is associated with an educational institution in the United Kingdom. 

Across 91 security vendor engines, [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk) maintains an **UNDETECTED** status with zero security vendor detections. Furthermore, 11 associated web endpoints evaluated yielded clean verdicts across all scanning engines.

Despite the absence of active malicious malware payloads, structural analysis reveals a dynamic IP resolution history (15 distinct IP addresses since August 2023) and an expanded external attack surface comprising 15 subdomains. Notably, the presence of active or exposed administrative portals (e.g., [cpanel.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.magnacartacollege.ac.uk), [cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cms.magnacartacollege.ac.uk)), development/staging environments (e.g., [staging.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging.magnacartacollege.ac.uk), [staging-cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging-cms.magnacartacollege.ac.uk)), and legacy architecture (e.g., [oldsite.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/oldsite.magnacartacollege.ac.uk), [v2.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/v2.magnacartacollege.ac.uk), [v8.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/v8.magnacartacollege.ac.uk)) represents potential operational risk. If unmanaged, these endpoints can become high-value targets for threat actors seeking initial access through web application exploitation or credential theft.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no specific Threat Actors** are linked to [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk) or its associated infrastructure within the provided threat intelligence dataset.

### Campaign Analysis
There are **no active malicious campaigns** (e.g., spear-phishing, ransomware staging, or malware distribution) associated with [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk).

### Strategic Risk & Industry Context
While no active adversary is currently associated with [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk), higher education domains are frequently targeted by opportunistic threat actors (such as initial access brokers, e-crime syndicates, and state-sponsored APTs) due to the following attack vectors:
1. **CMS Vulnerabilities:** Content management systems exposed via endpoints like [cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cms.magnacartacollege.ac.uk) and [staging-cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging-cms.magnacartacollege.ac.uk) are primary targets for automated exploits (e.g., remote code execution or file upload vulnerabilities).
2. **Credential Harvesting:** Exposed administrative portals such as [cpanel.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.magnacartacollege.ac.uk) and webmail services like [autodiscover.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.magnacartacollege.ac.uk) are susceptible to brute-force attacks and adversary-in-the-middle (AiTM) phishing schemes.
3. **Legacy Infrastructure Subversion:** Unmaintained domains like [oldsite.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/oldsite.magnacartacollege.ac.uk) often run unpatched software frameworks, enabling web shell placement or SEO poisoning.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Decommission Legacy & Staging Infrastructure:** Review DNS records and take down or restrict access to legacy and staging subdomains such as [oldsite.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/oldsite.magnacartacollege.ac.uk), [staging.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging.magnacartacollege.ac.uk), [staging-cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging-cms.magnacartacollege.ac.uk), [v2.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/v2.magnacartacollege.ac.uk), and [v8.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/v8.magnacartacollege.ac.uk).
2. **Restrict Administrative Portals:** Apply strict IP whitelisting and Multi-Factor Authentication (MFA) to administrative entry points, specifically [cpanel.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.magnacartacollege.ac.uk) and [cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cms.magnacartacollege.ac.uk).
3. **Web Application Firewall (WAF) Deployment:** Ensure WAF rules are enforced across all active HTTP/HTTPS routes, including [https://cms.magnacartacollege.ac.uk/](https://www.virustotal.com/gui/url/cac18a07aedbdbafcaa1825ce038ec0656b8ded63ddcbdd18a82a4e8f40d83bb) and public landing pages.
4. **Enforce HTTPS Enforcement:** Redirect legacy HTTP requests (e.g., [http://magnacartacollege.ac.uk/](https://www.virustotal.com/gui/url/7878eb722c710cd0571efa469aa51a05ea91a736da4814747ff94ed22dd9a54b)) strictly to HTTPS endpoints enforcing TLS 1.3/1.2 protocols.

### Proactive Detection Engineering (YARA Rule Syntax)
To protect web hosting environments and staging platforms against malicious code execution (e.g., PHP web shell uploads on CMS infrastructure), deploy the following YARA rule across server directories:

```yara
rule Generic_Webshell_PHP_Execution {
    meta:
        description = "Detects generic PHP web shells and obfuscated execution patterns on web infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        target_entity = "Educational Web Infrastructure Staging & CMS"
        severity = "High"

    strings:
        $php_tag = "<?php" ascii wide lower
        $func_eval = "eval(" ascii wide
        $func_system = "system(" ascii wide
        $func_shell = "shell_exec(" ascii wide
        $func_passthru = "passthru(" ascii wide
        $func_b64 = "base64_decode(" ascii wide
        $obfuscated_var = /\$[a-zA-Z0-9_]+\(\$[a-zA-Z0-9_]+\)/

    condition:
        $php_tag and (
            2 of ($func_eval, $func_system, $func_shell, $func_passthru, $func_b64) or
            $obfuscated_var
        )
}
```

### Network Monitoring Infrastructure Candidates
The following historical IP resolutions and subdomains should be ingested into Security Information and Event Management (SIEM) systems for routine threat monitoring, egress filtering, and anomalous communication detection:

#### Network Infrastructure (IP Addresses)
* Primary Active Resolution: [46.202.158.47](https://www.virustotal.com/gui/ip-address/46.202.158.47)
* Recent Resolutions (2025):
  * [88.223.87.236](https://www.virustotal.com/gui/ip-address/88.223.87.236)
  * [147.79.72.94](https://www.virustotal.com/gui/ip-address/147.79.72.94)
  * [77.37.76.13](https://www.virustotal.com/gui/ip-address/77.37.76.13)
* Historical Resolutions (2023):
  * [193.203.176.51](https://www.virustotal.com/gui/ip-address/193.203.176.51)
  * [84.32.84.37](https://www.virustotal.com/gui/ip-address/84.32.84.37)
  * [84.32.84.12](https://www.virustotal.com/gui/ip-address/84.32.84.12)
  * [154.41.250.209](https://www.virustotal.com/gui/ip-address/154.41.250.209)
  * [84.32.84.239](https://www.virustotal.com/gui/ip-address/84.32.84.239)
  * [191.101.104.183](https://www.virustotal.com/gui/ip-address/191.101.104.183)
  * [84.32.84.41](https://www.virustotal.com/gui/ip-address/84.32.84.41)
  * [154.62.105.13](https://www.virustotal.com/gui/ip-address/154.62.105.13)
  * [154.41.250.108](https://www.virustotal.com/gui/ip-address/154.41.250.108)
  * [191.96.144.186](https://www.virustotal.com/gui/ip-address/191.96.144.186)
  * [191.96.144.141](https://www.virustotal.com/gui/ip-address/191.96.144.141)

#### High-Risk Subdomain Attack Surface Candidates
* Staging / Dev Environments:
  * [staging.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging.magnacartacollege.ac.uk)
  * [staging-cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging-cms.magnacartacollege.ac.uk)
* Legacy Subdomains:
  * [oldsite.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/oldsite.magnacartacollege.ac.uk)
  * [v2.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/v2.magnacartacollege.ac.uk)
  * [v8.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/v8.magnacartacollege.ac.uk)
* Administrative Portals:
  * [cpanel.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.magnacartacollege.ac.uk)
  * [cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cms.magnacartacollege.ac.uk)

---

## IV. Key Threats Identified

The provided dataset contains **zero malicious binaries, web scripts, or file hashes**. Security scan engines have registered 0/91 flags for [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk). Below is the breakdown of findings categorized strictly by operational threat level:

```
+-------------------------------------------------------------------------+
|                        SEVERITY BREAKDOWN TABLE                         |
+------------------+------------------------------------------------------+
| Critical         | 0 Threats Detected                                   |
| High             | 0 Threats Detected                                   |
| Medium           | 0 Active Threats (Subdomain Attack Surface Risk)     |
| Low / Info       | 1 Domain, 11 URLs, 15 IP Resolutions, 15 Subdomains  |
+------------------+------------------------------------------------------+
```

### 1. Critical Severity
* **Status:** Clean.
* **Findings:** No active ransomware, backdoors, wipers, or credential-stealing malware binaries observed.

### 2. High Severity
* **Status:** Clean.
* **Findings:** No malicious URLs or command-and-control (C2) domains identified.

### 3. Medium Severity (Operational Risk Assessment)
* **Status:** Informational Security Hygiene Concerns.
* **Findings:** While no malicious activity was recorded, exposure of management interfaces (such as [cpanel.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.magnacartacollege.ac.uk) and [cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cms.magnacartacollege.ac.uk)) and unauthenticated staging sites (such as [staging.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging.magnacartacollege.ac.uk)) represents moderate exposure if software updates or authentication barriers lapse.

### 4. Low / Informational Severity
* **Status:** Verified Clean Infrastructure.
* **Findings:** Core educational web pages, including course directory links and faculty profiles, maintain clean reputations across all threat engines.

---

## V. Undetected/Benign Observations

### 1. Evaluated Web Endpoints (URLs)
All evaluated HTTP/HTTPS resources associated with [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk) returned clean verdicts (0 malicious flags):

* Main Landing Page: [https://magnacartacollege.ac.uk/](https://www.virustotal.com/gui/url/1861d2d9dc1ef2189fa406329b9f76b05bb0329bce5d818a89c8dc84a87bf492) *(0/96 engines)*
* HTTP Insecure Entry: [http://magnacartacollege.ac.uk/](https://www.virustotal.com/gui/url/7878eb722c710cd0571efa469aa51a05ea91a736da4814747ff94ed22dd9a54b) *(0/90 engines)*
* Content Management Endpoint: [https://cms.magnacartacollege.ac.uk/](https://www.virustotal.com/gui/url/cac18a07aedbdbafcaa1825ce038ec0656b8ded63ddcbdd18a82a4e8f40d83bb) *(0/98 engines)*
* Academic & Institutional Pages:
  * [https://magnacartacollege.ac.uk/why-mcc/](https://www.virustotal.com/gui/url/11ab97451928a7386e3f0d70de586807e2d1d9bbfed199fc5182450511f19079) *(0/94 engines)*
  * [https://magnacartacollege.ac.uk/hnd-business-management/](https://www.virustotal.com/gui/url/17ec468655f92e4b3b7a24ca4a7e87f6c142af9c2b6778ed30abe4bbceb7f946) *(0/96 engines)*
  * [https://magnacartacollege.ac.uk/hnd-business-entrepreneurship-and-small-business-management/](https://www.virustotal.com/gui/url/de21005305ad066b3007155f72f6ad34ab4c4413e695feec6c68288aaf4ed732) *(0/96 engines)*
  * [https://magnacartacollege.ac.uk/team-and-faculty/](https://www.virustotal.com/gui/url/77575f8c12ffae41c8b761ae572f3c71dd520657bd7067cb6b1703b309b22423) *(0/94 engines)*
  * [https://magnacartacollege.ac.uk/message-from-dean/](https://www.virustotal.com/gui/url/7e3a2263524849dbfa44ad924a657f9632b40cb5379912734e68e44742a94dba) *(0/89 engines)*
  * [https://magnacartacollege.ac.uk/hnd-business-marketing/](https://www.virustotal.com/gui/url/c482e838e776a143c3b0dfb3cd6f3ecd191950db22a17126bea6429849c959d2) *(0/90 engines)*
  * [https://magnacartacollege.ac.uk/international-mba-top-up/](https://www.virustotal.com/gui/url/c9c07d8f858138511dd7bc235a7e01618e801f2884e2d8af7bbbc211ce68227e) *(0/89 engines)*
  * [https://magnacartacollege.ac.uk/ba-in-business-management/](https://www.virustotal.com/gui/url/5f5a13648aa21bc25e2d7b2d575b421453fc1a84594d6ccaf4c9ddb713165cbe) *(0/95 engines)*

### 2. Historical IP Address Resolution Analysis
The target domain has transitioned through several web hosting providers between August 2023 and July 2025:
* **2025 Resolutions:**
  * [46.202.158.47](https://www.virustotal.com/gui/ip-address/46.202.158.47) (Resolved 2025-07-25) — *Current primary hosting endpoint*
  * [88.223.87.236](https://www.virustotal.com/gui/ip-address/88.223.87.236) (Resolved 2025-03-12)
  * [147.79.72.94](https://www.virustotal.com/gui/ip-address/147.79.72.94) (Resolved 2025-03-12)
  * [77.37.76.13](https://www.virustotal.com/gui/ip-address/77.37.76.13) (Resolved 2025-02-27)
* **2023 Resolutions:**
  * [193.203.176.51](https://www.virustotal.com/gui/ip-address/193.203.176.51) (Resolved 2023-12-29)
  * [84.32.84.37](https://www.virustotal.com/gui/ip-address/84.32.84.37), [84.32.84.12](https://www.virustotal.com/gui/ip-address/84.32.84.12), [84.32.84.239](https://www.virustotal.com/gui/ip-address/84.32.84.239), [84.32.84.41](https://www.virustotal.com/gui/ip-address/84.32.84.41)
  * [154.41.250.209](https://www.virustotal.com/gui/ip-address/154.41.250.209), [154.62.105.13](https://www.virustotal.com/gui/ip-address/154.62.105.13), [154.41.250.108](https://www.virustotal.com/gui/ip-address/154.41.250.108)
  * [191.101.104.183](https://www.virustotal.com/gui/ip-address/191.101.104.183), [191.96.144.186](https://www.virustotal.com/gui/ip-address/191.96.144.186), [191.96.144.141](https://www.virustotal.com/gui/ip-address/191.96.144.141)

### 3. Complete Subdomain Ecosystem Overview
The host organization maintains a multi-subdomain environment supporting operational, administrative, and academic functions:
* Core Root Domain: [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk)
* Academic & Platform Services:
  * [mooc.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/mooc.magnacartacollege.ac.uk) (Massive Open Online Courses platform)
  * [ec.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/ec.magnacartacollege.ac.uk)
  * [ssd.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/ssd.magnacartacollege.ac.uk) & [notts-ssd.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/notts-ssd.magnacartacollege.ac.uk)
  * [operations.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/operations.magnacartacollege.ac.uk)
* Administrative Infrastructure:
  * [cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cms.magnacartacollege.ac.uk)
  * [cpanel.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.magnacartacollege.ac.uk)
  * [cpcalendars.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.magnacartacollege.ac.uk)
  * [autodiscover.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.magnacartacollege.ac.uk)
* Staging & Testing Environments:
  * [staging.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging.magnacartacollege.ac.uk)
  * [staging-cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging-cms.magnacartacollege.ac.uk)
* Legacy Subdomains:
  * [oldsite.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/oldsite.magnacartacollege.ac.uk)
  * [v2.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/v2.magnacartacollege.ac.uk)
  * [v8.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/v8.magnacartacollege.ac.uk)

---

## Target (DOMAIN): [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://magnacartacollege.ac.uk/why-mcc/](https://www.virustotal.com/gui/url/11ab97451928a7386e3f0d70de586807e2d1d9bbfed199fc5182450511f19079) *(Verdict: 0/94 malicious)*
  - [https://cms.magnacartacollege.ac.uk/](https://www.virustotal.com/gui/url/cac18a07aedbdbafcaa1825ce038ec0656b8ded63ddcbdd18a82a4e8f40d83bb) *(Verdict: 0/98 malicious)*
  - [https://magnacartacollege.ac.uk/hnd-business-management/](https://www.virustotal.com/gui/url/17ec468655f92e4b3b7a24ca4a7e87f6c142af9c2b6778ed30abe4bbceb7f946) *(Verdict: 0/96 malicious)*
  - [https://magnacartacollege.ac.uk/](https://www.virustotal.com/gui/url/1861d2d9dc1ef2189fa406329b9f76b05bb0329bce5d818a89c8dc84a87bf492) *(Verdict: 0/96 malicious)*
  - [https://magnacartacollege.ac.uk/hnd-business-entrepreneurship-and-small-business-management/](https://www.virustotal.com/gui/url/de21005305ad066b3007155f72f6ad34ab4c4413e695feec6c68288aaf4ed732) *(Verdict: 0/96 malicious)*
  - [https://magnacartacollege.ac.uk/team-and-faculty/](https://www.virustotal.com/gui/url/77575f8c12ffae41c8b761ae572f3c71dd520657bd7067cb6b1703b309b22423) *(Verdict: 0/94 malicious)*
  - [http://magnacartacollege.ac.uk/](https://www.virustotal.com/gui/url/7878eb722c710cd0571efa469aa51a05ea91a736da4814747ff94ed22dd9a54b) *(Verdict: 0/90 malicious)*
  - [https://magnacartacollege.ac.uk/message-from-dean/](https://www.virustotal.com/gui/url/7e3a2263524849dbfa44ad924a657f9632b40cb5379912734e68e44742a94dba) *(Verdict: 0/89 malicious)*
  - [https://magnacartacollege.ac.uk/hnd-business-marketing/](https://www.virustotal.com/gui/url/c482e838e776a143c3b0dfb3cd6f3ecd191950db22a17126bea6429849c959d2) *(Verdict: 0/90 malicious)*
  - [https://magnacartacollege.ac.uk/international-mba-top-up/](https://www.virustotal.com/gui/url/c9c07d8f858138511dd7bc235a7e01618e801f2884e2d8af7bbbc211ce68227e) *(Verdict: 0/89 malicious)*
  - [https://magnacartacollege.ac.uk/ba-in-business-management/](https://www.virustotal.com/gui/url/5f5a13648aa21bc25e2d7b2d575b421453fc1a84594d6ccaf4c9ddb713165cbe) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [46.202.158.47](https://www.virustotal.com/gui/ip-address/46.202.158.47) *(Date: 2025-07-25)*
  - [88.223.87.236](https://www.virustotal.com/gui/ip-address/88.223.87.236) *(Date: 2025-03-12)*
  - [147.79.72.94](https://www.virustotal.com/gui/ip-address/147.79.72.94) *(Date: 2025-03-12)*
  - [77.37.76.13](https://www.virustotal.com/gui/ip-address/77.37.76.13) *(Date: 2025-02-27)*
  - [193.203.176.51](https://www.virustotal.com/gui/ip-address/193.203.176.51) *(Date: 2023-12-29)*
  - [84.32.84.37](https://www.virustotal.com/gui/ip-address/84.32.84.37) *(Date: 2023-08-21)*
  - [84.32.84.12](https://www.virustotal.com/gui/ip-address/84.32.84.12) *(Date: 2023-08-20)*
  - [154.41.250.209](https://www.virustotal.com/gui/ip-address/154.41.250.209) *(Date: 2023-08-20)*
  - [84.32.84.239](https://www.virustotal.com/gui/ip-address/84.32.84.239) *(Date: 2023-08-19)*
  - [191.101.104.183](https://www.virustotal.com/gui/ip-address/191.101.104.183) *(Date: 2023-08-19)*
  - [84.32.84.41](https://www.virustotal.com/gui/ip-address/84.32.84.41) *(Date: 2023-08-17)*
  - [154.62.105.13](https://www.virustotal.com/gui/ip-address/154.62.105.13) *(Date: 2023-08-17)*
  - [154.41.250.108](https://www.virustotal.com/gui/ip-address/154.41.250.108) *(Date: 2023-08-14)*
  - [191.96.144.186](https://www.virustotal.com/gui/ip-address/191.96.144.186) *(Date: 2023-08-14)*
  - [191.96.144.141](https://www.virustotal.com/gui/ip-address/191.96.144.141) *(Date: 2023-08-08)*
- **Subdomains**:
  - [operations.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/operations.magnacartacollege.ac.uk)
  - [staging.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging.magnacartacollege.ac.uk)
  - [oldsite.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/oldsite.magnacartacollege.ac.uk)
  - [magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/magnacartacollege.ac.uk)
  - [notts-ssd.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/notts-ssd.magnacartacollege.ac.uk)
  - [staging-cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/staging-cms.magnacartacollege.ac.uk)
  - [cms.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cms.magnacartacollege.ac.uk)
  - [mooc.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/mooc.magnacartacollege.ac.uk)
  - [ssd.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/ssd.magnacartacollege.ac.uk)
  - [v8.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/v8.magnacartacollege.ac.uk)
  - [v2.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/v2.magnacartacollege.ac.uk)
  - [ec.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/ec.magnacartacollege.ac.uk)
  - [cpanel.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.magnacartacollege.ac.uk)
  - [cpcalendars.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.magnacartacollege.ac.uk)
  - [autodiscover.magnacartacollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.magnacartacollege.ac.uk)
---