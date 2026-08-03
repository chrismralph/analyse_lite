# GTI Analysis Report
Generated on: 2026-07-31 13:32:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/sandaacademy.ac.uk) using aggregated Global Threat Intelligence (GTI) and VirusTotal telemetry. 

The primary domain [sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/sandaacademy.ac.uk) currently holds a overall **UNDETECTED** verdict, with **0 out of 91** security vendors marking the infrastructure as malicious. The overall calculated threat severity for this entity is **NONE**.

The domain functions as part of a legitimate UK educational academy infrastructure (.ac.uk). Technical analysis reveals standard usage of enterprise Cloudflare Content Delivery Network (CDN) nodes ([172.67.167.249](https://www.virustotal.com/gui/ip-address/172.67.167.249) and [104.21.82.93](https://www.virustotal.com/gui/ip-address/104.21.82.93)), managed web application hosting servers ([141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10), [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11), and [51.195.234.92](https://www.virustotal.com/gui/ip-address/51.195.234.92)), alongside standard email service integrations (Mailchimp and SendGrid CNAME records). 

While no active malware distribution, phishing campaigns, or command-and-control (C2) communications were detected, potential operational risks stem from publicly exposed web hosting administrative management portals (e.g., cPanel endpoints).

---

## II. Threat Actors and Campaigns

Based on current multi-vendor intelligence telemetry:
* **Attributed Threat Actors**: None identified.
* **Active Malicious Campaigns**: None identified.

### Contextual Threat Landscape Analysis
Educational domains (.ac.uk) represent high-value targets for Advanced Persistent Threat (APT) groups and opportunistic threat actors primarily for credential harvesting, domain reputation hijacking, and open-redirect abuse in spear-phishing campaigns. 

Although no malicious campaigns are tied to [sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/sandaacademy.ac.uk), administrative subdomains such as [cpanel.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sandaacademy.ac.uk) and [webdisk.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sandaacademy.ac.uk) are frequently scanned by automated reconnaissance bots looking for weak credentials or unpatched vulnerabilities.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Restrict Administrative Web Interfaces**: Access to web management panels such as [cpanel.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sandaacademy.ac.uk) and [webdisk.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sandaacademy.ac.uk) should be protected behind an IP whitelist, VPN, or Zero Trust Network Access (ZTNA) broker. Enforce Multi-Factor Authentication (MFA) across all administrative portals.
2. **Email Security Configuration**: Validate SPF, DKIM, and DMARC enforcement policies on [sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/sandaacademy.ac.uk) to prevent threat actors from spoofing the domain in phishing campaigns, specifically monitoring dedicated email tracking subdomains like [url7044.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/url7044.sandaacademy.ac.uk).
3. **Infrastructure Monitoring**: Establish continuous monitoring for DNS modifications and new subdomains created under [sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/sandaacademy.ac.uk) to detect rogue subdomains or unauthorized CNAME delegations.

### Proactive YARA Threat Hunting Rule
*Note: Because zero malicious binaries were identified in the telemetry data, the following rule provides proactive threat hunting capabilities against potential PHP webshell uploads targeting cPanel/WordPress environments.*

```yara
rule Generic_PHP_Webshell_cPanel_Hunt {
    meta:
        description = "Detects common PHP webshell signatures and obfuscated execution code on web hosting servers."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii
        $func_eval = "eval(base64_decode(" ascii wide
        $func_system = "system(" ascii wide
        $func_shell = "shell_exec(" ascii wide
        $func_passthru = "passthru(" ascii wide
        $cpanel_target = "cpanel" ascii case_insensitive
    condition:
        $php_tag at 0 and 2 of ($func_*) and $cpanel_target
}
```

### Network Blocklist Candidates
* **Active Malicious IPs / Domains**: **None** (Blocking production domain components is **not recommended** as it will disrupt legitimate academic services).
* **Monitoring List (For Passive Logging & Threat Hunting Only)**:
  * [sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/sandaacademy.ac.uk)
  * [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)
  * [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)
  * [172.67.167.249](https://www.virustotal.com/gui/ip-address/172.67.167.249)
  * [104.21.82.93](https://www.virustotal.com/gui/ip-address/104.21.82.93)
  * [51.195.234.92](https://www.virustotal.com/gui/ip-address/51.195.234.92)

---

## IV. Key Threats Identified

No malicious files, malicious network traffic, or threat payloads were identified in the provided dataset. 

### Severity Breakdown
* **CRITICAL SEVERITY**: None identified (0/91 flags).
* **HIGH SEVERITY**: None identified.
* **MEDIUM SEVERITY**: None identified.
* **LOW SEVERITY**: Exposed cPanel control panel infrastructure ([cpanel.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sandaacademy.ac.uk) and [webdisk.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sandaacademy.ac.uk)). Exposed administrative entry points increase exposure to brute-force and credential stuffing attacks.

---

## V. Undetected/Benign Observations

All observed domains, URLs, subdomains, and IP resolutions are assessed as **Benign / Undetected**. Below is an analysis of their functions:

### 1. Primary Domain & Subdomains
* [sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/sandaacademy.ac.uk) (*Verdict: 0/91 Malicious*): Main root domain for S&A Academy.
* [www.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/www.sandaacademy.ac.uk) (*Verdict: Benign*): Standard WWW web pointer.
* [url7044.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/url7044.sandaacademy.ac.uk) (*Verdict: Benign*): Dedicated email link tracking domain configured for email service provider integration (e.g., SendGrid).
* [cpanel.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sandaacademy.ac.uk) (*Verdict: Benign*): cPanel administrative web interface.
* [webdisk.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sandaacademy.ac.uk) (*Verdict: Benign*): cPanel WebDisk file management access endpoint.
* [cpcalendars.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sandaacademy.ac.uk) (*Verdict: Benign*): cPanel Calendar service integration point.

### 2. Communicating URLs
* [https://sandaacademy.ac.uk/?mc_phishing_protection_id=28396-d626ihfs2tutudgdp6j0](https://www.virustotal.com/gui/url/c3af8deddfa8cc782899324846b338d092e5d47cebb044aa0b450b49ba3210db) (*Verdict: 0/94 Malicious*): Legitimate URL parameter utilizing Mailchimp anti-phishing protection tracking identifiers.
* [https://sandaacademy.ac.uk/?mc_phishing_protection_id=28396-d626i6vs2tutudgdp3vg](https://www.virustotal.com/gui/url/3d64ec979c6305b1264b5658b35bd1633fb0ff6dcffd66d9090af19b9d806ef7) (*Verdict: 0/94 Malicious*): Secondary Mailchimp protected link parameter.
* [https://sandaacademy.ac.uk/technology-academy/software-developer-apprenticeships/](https://www.virustotal.com/gui/url/a6487f17fc6d31443ad73b1392bf91a9e2ecf7ec90720494e98c8896bb4c9b15) (*Verdict: 0/97 Malicious*): Valid course information landing page.
* [https://sandaacademy.ac.uk/faq-questions-and-answers-about-uk-apprenticeships/](https://www.virustotal.com/gui/url/f0a0883dcbd8944e35f02309f0adce5b7562b9c3b968d424f03acccd110f2668) (*Verdict: 0/95 Malicious*): Valid FAQ landing page.
* [http://sandaacademy.ac.uk/](https://www.virustotal.com/gui/url/fc19b9a3189522c9eff67de3fc3f0d3ff8f8dc1b45082451c73ceb0afd74a7d3) (*Verdict: 0/92 Malicious*): Standard base web landing endpoint.

### 3. Historical IP Resolutions
* [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) & [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11): WP Engine managed WordPress hosting infrastructure.
* [172.67.167.249](https://www.virustotal.com/gui/ip-address/172.67.167.249) & [104.21.82.93](https://www.virustotal.com/gui/ip-address/104.21.82.93): Anycast DNS & WAF infrastructure hosted by Cloudflare.
* [51.195.234.92](https://www.virustotal.com/gui/ip-address/51.195.234.92): OVH SAS web hosting node located in Europe.

---

## Target (DOMAIN): [sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/sandaacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sandaacademy.ac.uk/?mc_phishing_protection_id=28396-d626ihfs2tutudgdp6j0](https://www.virustotal.com/gui/url/c3af8deddfa8cc782899324846b338d092e5d47cebb044aa0b450b49ba3210db) *(Verdict: 0/94 malicious)*
  - [https://sandaacademy.ac.uk/?mc_phishing_protection_id=28396-d626i6vs2tutudgdp3vg](https://www.virustotal.com/gui/url/3d64ec979c6305b1264b5658b35bd1633fb0ff6dcffd66d9090af19b9d806ef7) *(Verdict: 0/94 malicious)*
  - [https://sandaacademy.ac.uk/technology-academy/software-developer-apprenticeships/](https://www.virustotal.com/gui/url/a6487f17fc6d31443ad73b1392bf91a9e2ecf7ec90720494e98c8896bb4c9b15) *(Verdict: 0/97 malicious)*
  - [https://sandaacademy.ac.uk/faq-questions-and-answers-about-uk-apprenticeships/](https://www.virustotal.com/gui/url/f0a0883dcbd8944e35f02309f0adce5b7562b9c3b968d424f03acccd110f2668) *(Verdict: 0/95 malicious)*
  - [http://sandaacademy.ac.uk/](https://www.virustotal.com/gui/url/fc19b9a3189522c9eff67de3fc3f0d3ff8f8dc1b45082451c73ceb0afd74a7d3) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2024-05-14)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2024-04-02)*
  - [172.67.167.249](https://www.virustotal.com/gui/ip-address/172.67.167.249) *(Date: 2024-02-25)*
  - [104.21.82.93](https://www.virustotal.com/gui/ip-address/104.21.82.93) *(Date: 2024-02-25)*
  - [51.195.234.92](https://www.virustotal.com/gui/ip-address/51.195.234.92) *(Date: 2023-08-04)*
- **Subdomains**:
  - [sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/sandaacademy.ac.uk)
  - [url7044.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/url7044.sandaacademy.ac.uk)
  - [www.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/www.sandaacademy.ac.uk)
  - [cpanel.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/cpanel.sandaacademy.ac.uk)
  - [webdisk.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/webdisk.sandaacademy.ac.uk)
  - [cpcalendars.sandaacademy.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sandaacademy.ac.uk)
---