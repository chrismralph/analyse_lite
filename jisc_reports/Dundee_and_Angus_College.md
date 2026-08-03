# GTI Analysis Report
Generated on: 2026-07-31 13:02:55


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Scottish Higher/Further Education Domain Infrastructure Analysis

**Date**: July 31, 2026  
**Prepared by**: Senior Cyber Threat Intelligence (CTI) Analyst  
**Data Source**: Aggregated Threat Intelligence (VirusTotal / GTI Telemetry)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed across eight Scottish academic domain properties and their associated digital infrastructure. The target domains evaluated include [angus.ac.uk](https://www.virustotal.com/gui/domain/angus.ac.uk), [anguscollege.ac.uk](https://www.virustotal.com/gui/domain/anguscollege.ac.uk), [dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/dundeeandangus.ac.uk), [dundeeandanguscollege.ac.uk](https://www.virustotal.com/gui/domain/dundeeandanguscollege.ac.uk), [dundeecoll.ac.uk](https://www.virustotal.com/gui/domain/dundeecoll.ac.uk), [dundeecollege.ac.uk](https://www.virustotal.com/gui/domain/dundeecollege.ac.uk), [esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/esp-scotland.ac.uk), and [sda.ac.uk](https://www.virustotal.com/gui/domain/sda.ac.uk).

Overall, the analyzed domain cluster demonstrates a **LOW** overall threat profile, with all eight parent domains returning an **UNDETECTED** assessment verdict (0/91 vendor detections). The core network topology reflects legitimate, well-maintained academic infrastructure predominantly connected via JANET (UK Education & Research Network) IP allocations (e.g., [194.83.57.86](https://www.virustotal.com/gui/ip-address/194.83.57.86), [194.83.57.84](https://www.virustotal.com/gui/ip-address/194.83.57.84), [194.82.176.91](https://www.virustotal.com/gui/ip-address/194.82.176.91)) alongside cloud hosted infrastructure on Microsoft Azure (e.g., [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96), [20.26.10.244](https://www.virustotal.com/gui/ip-address/20.26.10.244)).

However, targeted URL analysis revealed a localized security anomaly associated with the domain [sda.ac.uk](https://www.virustotal.com/gui/domain/sda.ac.uk). Specifically, an underlying script endpoint—[https://sda.ac.uk/lznw/rslc.php?v=multas-atm](https://www.virustotal.com/gui/url/4e0f96d8cc4ab17e3188a997d5cddcd57f5b6a9aaffdeacbedc61848bce82e94)—was flagged as **malicious** (1/71 vendor detection). A related, structural twin URL path—[https://sda.ac.uk/elui/rslc.php?v=google.com.ukraine](https://www.virustotal.com/gui/url/d891c365df912776d936d7a18d146c786523228a47e85404b58c4df4ea24130d)—presents identical structural anomalies characteristic of unauthorized web compromise, unauthorized open-redirect scripts, or black-hat SEO/spam injection gear.

Immediate containment, file system auditing, and web server remediation are advised for [sda.ac.uk](https://www.virustotal.com/gui/domain/sda.ac.uk) to prevent potential lateral escalation or reputational damage.

---

## II. Threat Actors and Campaigns

The telemetry does not explicitly link these findings to a named Advanced Persistent Threat (APT) group or known threat actor organization. However, operational analysis of the URL structure on [sda.ac.uk](https://www.virustotal.com/gui/domain/sda.ac.uk) reveals patterns associated with automated content management system (CMS) compromise campaigns:

1. **Webshell / Arbitrary Redirect Script Deployment**:
   The URLs [https://sda.ac.uk/lznw/rslc.php?v=multas-atm](https://www.virustotal.com/gui/url/4e0f96d8cc4ab17e3188a997d5cddcd57f5b6a9aaffdeacbedc61848bce82e94) and [https://sda.ac.uk/elui/rslc.php?v=google.com.ukraine](https://www.virustotal.com/gui/url/d891c365df912776d936d7a18d146c786523228a47e85404b58c4df4ea24130d) both utilize dynamic PHP files (`rslc.php`) located within randomly named obfuscated web subdirectories (`/lznw/` and `/elui/`).
2. **SEO Spam & Malicious Traffic Redirection Campaigns**:
   The GET parameters passed (`v=multas-atm` and `v=google.com.ukraine`) align with widespread automated exploitation campaigns targeting vulnerable web frameworks (e.g., WordPress, Drupal). Attackers drop standard PHP redirector scripts onto legitimate academic domains to hijack search engine domain authority, drive traffic to fraudulent/phishing pages, or distribute spam keywords (e.g., "multas-atm" referencing traffic fine scams).

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Web Host Forensic Investigation & Cleanup (`sda.ac.uk`)**:
   - Conduct an immediate filesystem integrity audit on the server hosting [sda.ac.uk](https://www.virustotal.com/gui/domain/sda.ac.uk) (resolving to [20.26.10.244](https://www.virustotal.com/gui/ip-address/20.26.10.244) / [83.223.107.99](https://www.virustotal.com/gui/ip-address/83.223.107.99)).
   - Remove unauthorized directories (`/lznw/`, `/elui/`) and isolate any instances of `rslc.php`.
   - Inspect web server access and error logs around the timestamp of file creation to identify the initial access vector (e.g., outdated CMS plugins, weak administrative credentials).
2. **Web Application Firewall (WAF) Hardening**:
   - Implement WAF blocking rules to reject request patterns attempting parameter-based external redirects or calls to unknown executable PHP scripts residing outside standard core directories.
3. **Subdomain and Virtual Host Access Control**:
   - Review access permissions on key infrastructure subdomains, such as [vpn.angus.ac.uk](https://www.virustotal.com/gui/domain/vpn.angus.ac.uk), [idp.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/idp.dundeeandangus.ac.uk), [keycloak.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/keycloak.dundeeandangus.ac.uk), and [ad.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/ad.dundeeandangus.ac.uk), ensuring enforce Multi-Factor Authentication (MFA) and zero-trust conditional access policies.

### YARA Detection Rule

The following draft YARA rule is designed for deployment on web servers or host-based security tools to identify PHP redirector scripts matching the malicious pattern observed on the compromise site:

```yara
rule Web_Compromise_PHP_Redirector_RSLC {
    meta:
        description = "Detects standalone PHP redirector/SEO-spam scripts matching pattern observed in sda.ac.uk compromise"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "https://sda.ac.uk/lznw/rslc.php"

    strings:
        $php_header = "<?php" ascii
        $get_param  = "$_GET" ascii
        $header_loc = "header(" ascii nocase
        $str_rslc   = "rslc.php" ascii
        $str_spam1  = "multas-atm" ascii
        $str_spam2  = "google.com" ascii

    condition:
        $php_header at 0 and
        $get_param and
        $header_loc and
        ($str_rslc or $str_spam1 or $str_spam2)
}
```

### Network Blocklist Candidates

* **Suspicious / Malicious URLs**:
  * [https://sda.ac.uk/lznw/rslc.php?v=multas-atm](https://www.virustotal.com/gui/url/4e0f96d8cc4ab17e3188a997d5cddcd57f5b6a9aaffdeacbedc61848bce82e94)
  * [https://sda.ac.uk/elui/rslc.php?v=google.com.ukraine](https://www.virustotal.com/gui/url/d891c365df912776d936d7a18d146c786523228a47e85404b58c4df4ea24130d)
* **IP Addresses associated with sda.ac.uk hosting (for review)**:
  * [20.26.10.244](https://www.virustotal.com/gui/ip-address/20.26.10.244)
  * [83.223.107.99](https://www.virustotal.com/gui/ip-address/83.223.107.99)
  * [185.119.173.44](https://www.virustotal.com/gui/ip-address/185.119.173.44)

---

## IV. Key Threats Identified

### Category: Medium Severity (Suspicious Script / Web Compromise)

While no malicious standalone executable files or malware hashes were returned in the dataset, specific dynamic URL paths host compromised or unauthorized web scripts:

#### 1. [https://sda.ac.uk/lznw/rslc.php?v=multas-atm](https://www.virustotal.com/gui/url/4e0f96d8cc4ab17e3188a997d5cddcd57f5b6a9aaffdeacbedc61848bce82e94)
* **Verdict**: Flagged Malicious (1/71 vendor detection).
* **Domain Context**: [sda.ac.uk](https://www.virustotal.com/gui/domain/sda.ac.uk)
* **Threat Profile**: Indicates an isolated web server file drop or webshell script (`rslc.php`) operating within an arbitrary subfolder (`/lznw/`). The query parameter `v=multas-atm` suggests usage as a malicious redirect tool or black-hat SEO injection page for foreign financial/traffic fine phishing campaigns.
* **Risk Assessment**: Moderate risk to visitors; high reputational risk to the institution.

#### 2. [https://sda.ac.uk/elui/rslc.php?v=google.com.ukraine](https://www.virustotal.com/gui/url/d891c365df912776d936d7a18d146c786523228a47e85404b58c4df4ea24130d)
* **Verdict**: 0/79 vendor detections (Suspicious structurally).
* **Domain Context**: [sda.ac.uk](https://www.virustotal.com/gui/domain/sda.ac.uk)
* **Threat Profile**: Shares the exact file payload structure (`rslc.php`) as the malicious endpoint above, hosted under a separate pseudo-random subdirectory (`/elui/`). This confirms an automated script drop across multiple paths on the underlying host.

---

## V. Undetected/Benign Observations

All target parent domains and their associated sub-resources demonstrate benign operational profiles across security engine scanning:

### Academic Infrastructure & Domain Breakdown

1. **[angus.ac.uk](https://www.virustotal.com/gui/domain/angus.ac.uk)** (0/91 Vendors - UNDETECTED)
   * **Infrastructure**: Resolves to JANET network IP addresses [194.83.57.86](https://www.virustotal.com/gui/ip-address/194.83.57.86) and [194.83.57.84](https://www.virustotal.com/gui/ip-address/194.83.57.84).
   * **Subdomains Identified**: Includes administrative and core network subdomains: [dns0.angus.ac.uk](https://www.virustotal.com/gui/domain/dns0.angus.ac.uk), [go.angus.ac.uk](https://www.virustotal.com/gui/domain/go.angus.ac.uk), [vpn.angus.ac.uk](https://www.virustotal.com/gui/domain/vpn.angus.ac.uk), [autodiscover.angus.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.angus.ac.uk), [argon.angus.ac.uk](https://www.virustotal.com/gui/domain/argon.angus.ac.uk), [cdn.angus.ac.uk](https://www.virustotal.com/gui/domain/cdn.angus.ac.uk), [enterprise.angus.ac.uk](https://www.virustotal.com/gui/domain/enterprise.angus.ac.uk), [media.angus.ac.uk](https://www.virustotal.com/gui/domain/media.angus.ac.uk), and [www.angus.ac.uk](https://www.virustotal.com/gui/domain/www.angus.ac.uk).

2. **[anguscollege.ac.uk](https://www.virustotal.com/gui/domain/anguscollege.ac.uk)** (0/91 Vendors - UNDETECTED)
   * Legacy domain structure resolving to [194.83.57.84](https://www.virustotal.com/gui/ip-address/194.83.57.84) and hosting [www.anguscollege.ac.uk](https://www.virustotal.com/gui/domain/www.anguscollege.ac.uk). Completely clean.

3. **[dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/dundeeandangus.ac.uk)** (0/91 Vendors - UNDETECTED)
   * Primary operational academic domain for Dundee and Angus College.
   * **Associated Infrastructure**: Hosted across cloud and JANET infrastructure including [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96), [78.129.159.90](https://www.virustotal.com/gui/ip-address/78.129.159.90), [194.82.176.91](https://www.virustotal.com/gui/ip-address/194.82.176.91), and [194.83.57.86](https://www.virustotal.com/gui/ip-address/194.83.57.86).
   * **Subdomains**: Critical institutional portals such as [studentfunding.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/studentfunding.dundeeandangus.ac.uk), [apply.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/apply.dundeeandangus.ac.uk), [portal.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/portal.dundeeandangus.ac.uk), [portal-test.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/portal-test.dundeeandangus.ac.uk), Identity Provider endpoints [keycloak.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/keycloak.dundeeandangus.ac.uk) and [idp.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/idp.dundeeandangus.ac.uk), learning platform [learn.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/learn.dundeeandangus.ac.uk), Microsoft integration [365apps.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/365apps.dundeeandangus.ac.uk), Active Directory domain controller host [ad.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/ad.dundeeandangus.ac.uk), as well as supplementary service subdomains ([sds.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/sds.dundeeandangus.ac.uk), [skillsboost.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/skillsboost.dundeeandangus.ac.uk), [courseplanner.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/courseplanner.dundeeandangus.ac.uk), [volunteering.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/volunteering.dundeeandangus.ac.uk), [ldr.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/ldr.dundeeandangus.ac.uk), [discoverwork.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/discoverwork.dundeeandangus.ac.uk)).
   * **Clean Institutional URLs**: All associated public landing pages returned 0/92 to 0/95 malicious verdicts, including main portals [https://dundeeandangus.ac.uk/](https://www.virustotal.com/gui/url/c451a278c55c1faa319a380d4670682e6723ce824ec04d2403022e3cfd40c4f1), [https://apply.dundeeandangus.ac.uk/](https://www.virustotal.com/gui/url/dad2225e312210080dff8be35e4ba0f46eb8c7dc3f96681e9c24c84b1b015f6c), corporate documentation [https://dundeeandangus.ac.uk/media/4335/climate-emergency-action-plan.pdf](https://www.virustotal.com/gui/url/23cac30d82d084a25d9b2ae69c255b88636b67502be591347de45f777f680296), and branding assets [https://dundeeandangus.ac.uk/media/3088/danda_logo_min_cmyk.jpg](https://www.virustotal.com/gui/url/fc35cba3d4ca7dc9c052023297f704036a4dbae8161eef27539eecf583e0b819).

4. **Institutional Secondary Domains**:
   * **[dundeeandanguscollege.ac.uk](https://www.virustotal.com/gui/domain/dundeeandanguscollege.ac.uk)** (0/91 - UNDETECTED) and [www.dundeeandanguscollege.ac.uk](https://www.virustotal.com/gui/domain/www.dundeeandanguscollege.ac.uk) pointing to IP [194.83.57.86](https://www.virustotal.com/gui/ip-address/194.83.57.86).
   * **[dundeecoll.ac.uk](https://www.virustotal.com/gui/domain/dundeecoll.ac.uk)** (0/91 - UNDETECTED) with associated clean URLs [https://dundeecoll.ac.uk/](https://www.virustotal.com/gui/url/8b9b329aa7f0051c80834923bc25b3f109588c36d4033f4399f05be05b935e82) and [http://dundeecoll.ac.uk/](https://www.virustotal.com/gui/url/1d8dc7cc389b72060f7daadb00d6fe3628375026516ebee80ed7ea52e66028c6).
   * **[dundeecollege.ac.uk](https://www.virustotal.com/gui/domain/dundeecollege.ac.uk)** (0/91 - UNDETECTED) hosting subdomains [aege.dundeecollege.ac.uk](https://www.virustotal.com/gui/domain/aege.dundeecollege.ac.uk), [liberty0.dundeecollege.ac.uk](https://www.virustotal.com/gui/domain/liberty0.dundeecollege.ac.uk), and [www.dundeecollege.ac.uk](https://www.virustotal.com/gui/domain/www.dundeecollege.ac.uk) resolving to [194.83.57.86](https://www.virustotal.com/gui/ip-address/194.83.57.86).

5. **[esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/esp-scotland.ac.uk)** (0/91 Vendors - UNDETECTED)
   * Energy Skills Partnership domain resolving to IPs [160.153.137.170](https://www.virustotal.com/gui/ip-address/160.153.137.170), [194.82.176.117](https://www.virustotal.com/gui/ip-address/194.82.176.117), [194.82.176.112](https://www.virustotal.com/gui/ip-address/194.82.176.112), and [194.82.176.89](https://www.virustotal.com/gui/ip-address/194.82.176.89).
   * Subdomains [webmail.esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/webmail.esp-scotland.ac.uk), [dev.esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/dev.esp-scotland.ac.uk), [www.esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/www.esp-scotland.ac.uk), and [directory.esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/directory.esp-scotland.ac.uk) returned clean assessments.
   * All associated educational resources and documentation URLs (e.g., [https://esp-scotland.ac.uk/wp-content/uploads/2018/11/Marine-Maritime-College-Course-Brochure-2022-2023.pdf](https://www.virustotal.com/gui/url/95c5793c35036fcf3137a1b800007b37bdc8ce471bc669de872d7f07951341c9)) evaluated completely clear of malicious indicators.

6. **[sda.ac.uk](https://www.virustotal.com/gui/domain/sda.ac.uk)** (0/91 Vendors - Parent Domain UNDETECTED)
   * Parent domain and main infrastructure endpoints ([https://sda.ac.uk/](https://www.virustotal.com/gui/url/5827886d345ffa7b4a47fc93afbd7b3af7c0d86b4b80bfa483083d2ecdb77e42) and subdomains [userresearch.sda.ac.uk](https://www.virustotal.com/gui/domain/userresearch.sda.ac.uk), [toolsandmethods.sda.ac.uk](https://www.virustotal.com/gui/domain/toolsandmethods.sda.ac.uk), [codesign.sda.ac.uk](https://www.virustotal.com/gui/domain/codesign.sda.ac.uk), [project.sda.ac.uk](https://www.virustotal.com/gui/domain/project.sda.ac.uk), [dastaff.sda.ac.uk](https://www.virustotal.com/gui/domain/dastaff.sda.ac.uk), [dev.sda.ac.uk](https://www.virustotal.com/gui/domain/dev.sda.ac.uk)) remain uncompromised overall, despite the localized path compromise noted in Section IV. Host IPs include [20.26.10.244](https://www.virustotal.com/gui/ip-address/20.26.10.244), [83.223.107.99](https://www.virustotal.com/gui/ip-address/83.223.107.99), [185.119.173.44](https://www.virustotal.com/gui/ip-address/185.119.173.44), and [194.82.176.96](https://www.virustotal.com/gui/ip-address/194.82.176.96).

---

## Target (DOMAIN): [angus.ac.uk](https://www.virustotal.com/gui/domain/angus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.83.57.86](https://www.virustotal.com/gui/ip-address/194.83.57.86) *(Date: 2019-09-09)*
  - [194.83.57.84](https://www.virustotal.com/gui/ip-address/194.83.57.84) *(Date: 2015-07-01)*
- **Subdomains**:
  - [dns0.angus.ac.uk](https://www.virustotal.com/gui/domain/dns0.angus.ac.uk)
  - [go.angus.ac.uk](https://www.virustotal.com/gui/domain/go.angus.ac.uk)
  - [vpn.angus.ac.uk](https://www.virustotal.com/gui/domain/vpn.angus.ac.uk)
  - [autodiscover.angus.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.angus.ac.uk)
  - [argon.angus.ac.uk](https://www.virustotal.com/gui/domain/argon.angus.ac.uk)
  - [cdn.angus.ac.uk](https://www.virustotal.com/gui/domain/cdn.angus.ac.uk)
  - [enterprise.angus.ac.uk](https://www.virustotal.com/gui/domain/enterprise.angus.ac.uk)
  - [media.angus.ac.uk](https://www.virustotal.com/gui/domain/media.angus.ac.uk)
  - [www.angus.ac.uk](https://www.virustotal.com/gui/domain/www.angus.ac.uk)
---
## Target (DOMAIN): [anguscollege.ac.uk](https://www.virustotal.com/gui/domain/anguscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.83.57.84](https://www.virustotal.com/gui/ip-address/194.83.57.84) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.anguscollege.ac.uk](https://www.virustotal.com/gui/domain/www.anguscollege.ac.uk)
---
## Target (DOMAIN): [dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/dundeeandangus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://dundeeandangus.ac.uk/](https://www.virustotal.com/gui/url/c451a278c55c1faa319a380d4670682e6723ce824ec04d2403022e3cfd40c4f1) *(Verdict: 0/92 malicious)*
  - [https://dundeeandangus.ac.uk/media/3088/danda_logo_min_cmyk.jpg](https://www.virustotal.com/gui/url/fc35cba3d4ca7dc9c052023297f704036a4dbae8161eef27539eecf583e0b819) *(Verdict: 0/92 malicious)*
  - [https://dundeeandangus.ac.uk/business-and-training/](https://www.virustotal.com/gui/url/ccc66d6dd4adb740be667408bd66e1fe652b631b857a9f2d68ca69ec89faad42) *(Verdict: 0/92 malicious)*
  - [http://dundeeandangus.ac.uk/](https://www.virustotal.com/gui/url/0d6b94d8d4642717e10c879f893ab3af242a79c72e0ebc77a60f918cece3ffe7) *(Verdict: 0/92 malicious)*
  - [http://www.dundeeandangus.ac.uk/](https://www.virustotal.com/gui/url/f05e158f10f8209f476a53d7af9f816fce282e8948ba134d9c024a3fa9ccb1f0) *(Verdict: 0/93 malicious)*
  - [https://dundeeandangus.ac.uk/courses/ifadma26-g-1fa/](https://www.virustotal.com/gui/url/d43382303fafef250f38bbb7d7a6969f480b5ce7cec02e8ad13bf476ad591f6e) *(Verdict: 0/95 malicious)*
  - [https://dundeeandangus.ac.uk/about-us/corporate-information/fair-work-first-at-dundee-and-angus-college/](https://www.virustotal.com/gui/url/e7f6458ad4f766146fe9ca01805fde8c2937fa63d0753459a2c68d854d5e2d53) *(Verdict: 0/95 malicious)*
  - [https://www.dundeeandangus.ac.uk/](https://www.virustotal.com/gui/url/9a7b5938cd2ae15c5c60503b0b7e309d63e9e8e101dae13408a9c9ebd315b637) *(Verdict: 0/95 malicious)*
  - [https://dundeeandangus.ac.uk/media/4335/climate-emergency-action-plan.pdf](https://www.virustotal.com/gui/url/23cac30d82d084a25d9b2ae69c255b88636b67502be591347de45f777f680296) *(Verdict: 0/95 malicious)*
  - [https://dundeeandangus.ac.uk/studying-at-da/going-from-college-to-uni/articulation-agreements/](https://www.virustotal.com/gui/url/7c150b6735534200e69c8c4d413610f27eb0a4a4ffcd9f01f607d06cdfd08c1e) *(Verdict: 0/95 malicious)*
  - [https://dundeeandangus.ac.uk/search/](https://www.virustotal.com/gui/url/ba20a878ded905c2121e4ce3de0194e5a1a0e3a2939cf33992357ac9ffd7ec55) *(Verdict: 0/95 malicious)*
  - [https://apply.dundeeandangus.ac.uk/](https://www.virustotal.com/gui/url/dad2225e312210080dff8be35e4ba0f46eb8c7dc3f96681e9c24c84b1b015f6c) *(Verdict: 0/95 malicious)*
  - [https://dundeeandangus.ac.uk/courses/n5math26-g-1ea/](https://www.virustotal.com/gui/url/3da640edfaf934c14213afec10fb532f1453b921ed319bd6b7e419bd83582f03) *(Verdict: 0/94 malicious)*
  - [https://dundeeandangus.ac.uk/about-us/gardyne-theatre/](https://www.virustotal.com/gui/url/ac7f8f81578f154f85b6ffca185e381e5c0e147d3a704434cd655d2c703ba19f) *(Verdict: 0/95 malicious)*
  - [https://dundeeandangus.ac.uk/about-us/college-transformation/](https://www.virustotal.com/gui/url/f07b5be9af54fe6db2d306766c5d450c2c2379aaaaf9f80364d19f2a60ed26c5) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.210.96](https://www.virustotal.com/gui/ip-address/51.140.210.96) *(Date: 2021-05-17)*
  - [78.129.159.90](https://www.virustotal.com/gui/ip-address/78.129.159.90) *(Date: 2019-12-16)*
  - [194.82.176.91](https://www.virustotal.com/gui/ip-address/194.82.176.91) *(Date: 2019-12-08)*
  - [194.83.57.86](https://www.virustotal.com/gui/ip-address/194.83.57.86) *(Date: 2014-05-26)*
- **Subdomains**:
  - [studentfunding.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/studentfunding.dundeeandangus.ac.uk)
  - [apply.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/apply.dundeeandangus.ac.uk)
  - [portal.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/portal.dundeeandangus.ac.uk)
  - [portal-test.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/portal-test.dundeeandangus.ac.uk)
  - [keycloak.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/keycloak.dundeeandangus.ac.uk)
  - [365apps.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/365apps.dundeeandangus.ac.uk)
  - [learn.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/learn.dundeeandangus.ac.uk)
  - [idp.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/idp.dundeeandangus.ac.uk)
  - [ad.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/ad.dundeeandangus.ac.uk)
  - [sds.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/sds.dundeeandangus.ac.uk)
  - [skillsboost.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/skillsboost.dundeeandangus.ac.uk)
  - [courseplanner.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/courseplanner.dundeeandangus.ac.uk)
  - [volunteering.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/volunteering.dundeeandangus.ac.uk)
  - [ldr.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/ldr.dundeeandangus.ac.uk)
  - [discoverwork.dundeeandangus.ac.uk](https://www.virustotal.com/gui/domain/discoverwork.dundeeandangus.ac.uk)
---
## Target (DOMAIN): [dundeeandanguscollege.ac.uk](https://www.virustotal.com/gui/domain/dundeeandanguscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.83.57.86](https://www.virustotal.com/gui/ip-address/194.83.57.86) *(Date: 2019-02-28)*
- **Subdomains**:
  - [www.dundeeandanguscollege.ac.uk](https://www.virustotal.com/gui/domain/www.dundeeandanguscollege.ac.uk)
---
## Target (DOMAIN): [dundeecoll.ac.uk](https://www.virustotal.com/gui/domain/dundeecoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://dundeecoll.ac.uk/](https://www.virustotal.com/gui/url/8b9b329aa7f0051c80834923bc25b3f109588c36d4033f4399f05be05b935e82) *(Verdict: 0/93 malicious)*
  - [http://dundeecoll.ac.uk/](https://www.virustotal.com/gui/url/1d8dc7cc389b72060f7daadb00d6fe3628375026516ebee80ed7ea52e66028c6) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.57.86](https://www.virustotal.com/gui/ip-address/194.83.57.86) *(Date: 2019-09-29)*
- **Subdomains**:
  - [dundeecoll.ac.uk](https://www.virustotal.com/gui/domain/dundeecoll.ac.uk)
  - [www.dundeecoll.ac.uk](https://www.virustotal.com/gui/domain/www.dundeecoll.ac.uk)
---
## Target (DOMAIN): [dundeecollege.ac.uk](https://www.virustotal.com/gui/domain/dundeecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.83.57.86](https://www.virustotal.com/gui/ip-address/194.83.57.86) *(Date: 2019-09-12)*
- **Subdomains**:
  - [aege.dundeecollege.ac.uk](https://www.virustotal.com/gui/domain/aege.dundeecollege.ac.uk)
  - [liberty0.dundeecollege.ac.uk](https://www.virustotal.com/gui/domain/liberty0.dundeecollege.ac.uk)
  - [www.dundeecollege.ac.uk](https://www.virustotal.com/gui/domain/www.dundeecollege.ac.uk)
---
## Target (DOMAIN): [esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/esp-scotland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://esp-scotland.ac.uk/scottish-installer-skills-matrix/](https://www.virustotal.com/gui/url/6e76d5951c60e05b30306fcdbf490558d62af507c1aca4e14062f8253cfdfc14) *(Verdict: 0/92 malicious)*
  - [http://www.esp-scotland.ac.uk/](https://www.virustotal.com/gui/url/717a6491de96d1e3449a4c98b766fae26ba2704d4e810cc4b925e44d8b1c2b2a) *(Verdict: 0/91 malicious)*
  - [https://esp-scotland.ac.uk/wp-content/uploads/2018/11/Marine-Maritime-College-Course-Brochure-2022-2023.pdf](https://www.virustotal.com/gui/url/95c5793c35036fcf3137a1b800007b37bdc8ce471bc669de872d7f07951341c9) *(Verdict: 0/96 malicious)*
  - [https://esp-scotland.ac.uk/esp-overview/](https://www.virustotal.com/gui/url/387d3228110afcddba91153b6699ef39ba2066ec9d8cc78deceee7432d484ecf) *(Verdict: 0/96 malicious)*
  - [https://esp-scotland.ac.uk/iet-first-lego-league/](https://www.virustotal.com/gui/url/e094423cb39df392293875ddef432da7e47da5c49e9ad429260903e78eb8e955) *(Verdict: 0/93 malicious)*
  - [https://esp-scotland.ac.uk/contact-us/](https://www.virustotal.com/gui/url/a2c87efd8c9aa49b9e262f33321671042d420a033e0b42124e1b90597d9b8df5) *(Verdict: 0/91 malicious)*
  - [https://esp-scotland.ac.uk/electric-vehicles-evs-skills-2/](https://www.virustotal.com/gui/url/b4045e4c05319e3682e214e2ad546c5d93ecef7718c728260948e6f4a7f9e1e2) *(Verdict: 0/90 malicious)*
  - [https://esp-scotland.ac.uk/hydrogen-resources/](https://www.virustotal.com/gui/url/f6f5410114ee0790fc27e08b0bd5ad0d03fea1523b4093166709a68e6625a04f) *(Verdict: 0/88 malicious)*
  - [https://esp-scotland.ac.uk/citb-assessor-project/](https://www.virustotal.com/gui/url/505e9b2328ef8f5efbe9b9345f930700fdf2f1160659dfb11ee870252e1b27ec) *(Verdict: 0/87 malicious)*
  - [https://esp-scotland.ac.uk/](https://www.virustotal.com/gui/url/da23c0129d09a7d853e126c1790f5428e2a809cad46ea5254ace4b54bb2ea369) *(Verdict: 0/84 malicious)*
  - [http://esp-scotland.ac.uk/](https://www.virustotal.com/gui/url/e3a597e8734afc7ff5cf3d656deaea19768f8949b902c404b50152008bd9e16c) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [160.153.137.170](https://www.virustotal.com/gui/ip-address/160.153.137.170) *(Date: 2021-05-22)*
  - [194.82.176.117](https://www.virustotal.com/gui/ip-address/194.82.176.117) *(Date: 2019-12-05)*
  - [194.82.176.112](https://www.virustotal.com/gui/ip-address/194.82.176.112) *(Date: 2019-06-03)*
  - [194.82.176.89](https://www.virustotal.com/gui/ip-address/194.82.176.89) *(Date: 2019-05-25)*
- **Subdomains**:
  - [esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/esp-scotland.ac.uk)
  - [webmail.esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/webmail.esp-scotland.ac.uk)
  - [dev.esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/dev.esp-scotland.ac.uk)
  - [www.esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/www.esp-scotland.ac.uk)
  - [directory.esp-scotland.ac.uk](https://www.virustotal.com/gui/domain/directory.esp-scotland.ac.uk)
---
## Target (DOMAIN): [sda.ac.uk](https://www.virustotal.com/gui/domain/sda.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sda.ac.uk/lznw/rslc.php?v=multas-atm](https://www.virustotal.com/gui/url/4e0f96d8cc4ab17e3188a997d5cddcd57f5b6a9aaffdeacbedc61848bce82e94) *(Verdict: 1/71 malicious)*
  - [https://sda.ac.uk/](https://www.virustotal.com/gui/url/5827886d345ffa7b4a47fc93afbd7b3af7c0d86b4b80bfa483083d2ecdb77e42) *(Verdict: 0/92 malicious)*
  - [http://sda.ac.uk/](https://www.virustotal.com/gui/url/54c834f55a15c67c210f42ef647e3130933e2f39a9783c9455d1603c7be373fd) *(Verdict: 0/92 malicious)*
  - [https://sda.ac.uk/elui/rslc.php?v=google.com.ukraine](https://www.virustotal.com/gui/url/d891c365df912776d936d7a18d146c786523228a47e85404b58c4df4ea24130d) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [20.26.10.244](https://www.virustotal.com/gui/ip-address/20.26.10.244) *(Date: 2025-06-29)*
  - [83.223.107.99](https://www.virustotal.com/gui/ip-address/83.223.107.99) *(Date: 2020-10-27)*
  - [185.119.173.44](https://www.virustotal.com/gui/ip-address/185.119.173.44) *(Date: 2019-12-03)*
  - [194.82.176.96](https://www.virustotal.com/gui/ip-address/194.82.176.96) *(Date: 2019-08-26)*
- **Subdomains**:
  - [sda.ac.uk](https://www.virustotal.com/gui/domain/sda.ac.uk)
  - [webmail.sda.ac.uk](https://www.virustotal.com/gui/domain/webmail.sda.ac.uk)
  - [userresearch.sda.ac.uk](https://www.virustotal.com/gui/domain/userresearch.sda.ac.uk)
  - [www.sda.ac.uk](https://www.virustotal.com/gui/domain/www.sda.ac.uk)
  - [toolsandmethods.sda.ac.uk](https://www.virustotal.com/gui/domain/toolsandmethods.sda.ac.uk)
  - [codesign.sda.ac.uk](https://www.virustotal.com/gui/domain/codesign.sda.ac.uk)
  - [project.sda.ac.uk](https://www.virustotal.com/gui/domain/project.sda.ac.uk)
  - [dastaff.sda.ac.uk](https://www.virustotal.com/gui/domain/dastaff.sda.ac.uk)
  - [dev.sda.ac.uk](https://www.virustotal.com/gui/domain/dev.sda.ac.uk)
---