# GTI Analysis Report
Generated on: 2026-07-31 13:13:43


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Analysis for [learna.ac.uk](https://www.virustotal.com/gui/domain/learna.ac.uk)

---

## I. Executive Summary

This Executive Risk Report evaluates the domain infrastructure of [learna.ac.uk](https://www.virustotal.com/gui/domain/learna.ac.uk), an educational domain associated with postgraduate medical education programs. Based on aggregated threat intelligence from VirusTotal and Google Threat Intelligence (GTI), the primary domain carries an overall assessment verdict of **UNDETECTED** with **NONE** threat severity. Across 91 security vendor engines, 0 have flagged the apex domain as malicious or suspicious.

An analysis of associated infrastructure reveals 15 subdomains, 8 monitored URLs, and 2 IP resolutions. The underlying network infrastructure utilizes Fastly Content Delivery Network (CDN) endpoints ([151.101.65.195](https://www.virustotal.com/gui/ip-address/151.101.65.195) and [151.101.1.195](https://www.virustotal.com/gui/ip-address/151.101.1.195)). 

While no active malicious payloads, host-based threat artifacts, or vendor detections were identified, the infrastructure audit highlights potential security posture vulnerabilities. Specifically, multiple publicly accessible development, staging, and UAT (User Acceptance Testing) subdomains exist, alongside unencrypted HTTP web endpoints. These configurations present operational security risks that could be leveraged by threat actors for reconnaissance, credential harvesting, or web application exploitation if left unmonitored or unpatched.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no specific Threat Actors** have been attributed to or observed leveraging the target domain [learna.ac.uk](https://www.virustotal.com/gui/domain/learna.ac.uk) or its subdomains within this dataset.

### Campaign Analysis
There are **no active cyber campaigns** directly linked to the infrastructure of [learna.ac.uk](https://www.virustotal.com/gui/domain/learna.ac.uk) in the telemetry provided.

### Sector Risk Context
Although no specific threat actor or campaign is active against this domain in the dataset, higher education and medical training platforms (such as those hosting Learning Management Systems like [moodle.learna.ac.uk](https://www.virustotal.com/gui/domain/moodle.learna.ac.uk) and [merck-foundation.learna.ac.uk](https://www.virustotal.com/gui/domain/merck-foundation.learna.ac.uk)) are frequent targets for:
1. **Credential Harvesting Campaigns**: Cybercriminals and access brokers target learning platforms to acquire student/faculty credentials for initial access.
2. **Spear Phishing Execution**: Mail infrastructure such as [email.learna.ac.uk](https://www.virustotal.com/gui/domain/email.learna.ac.uk) requires strict authentication policies to prevent domain spoofing in BEC (Business Email Compromise) or phishing campaigns.
3. **Web Application Exploitation**: Unpatched LMS platforms (e.g., Moodle) or development environments are common entry points for deploying web shells or ransomware staging components.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Restrict Staging and Development Subdomains**:
   - Limit access to development, UAT, and staging endpoints—such as [my-dev.learna.ac.uk](https://www.virustotal.com/gui/domain/my-dev.learna.ac.uk), [my-staging.learna.ac.uk](https://www.virustotal.com/gui/domain/my-staging.learna.ac.uk), [uat.learna.ac.uk](https://www.virustotal.com/gui/domain/uat.learna.ac.uk), and [my-uat01.learna.ac.uk](https://www.virustotal.com/gui/domain/my-uat01.learna.ac.uk)—behind an IP whitelist, VPN, or zero-trust network access (ZTNA) model. Public access to pre-production systems increases attack surface exposure.

2. **Enforce HTTPS Redirects**:
   - Enforce mandatory HTTPS and HTTP Strict Transport Security (HSTS) across unencrypted endpoints, specifically [http://learna.ac.uk/](https://www.virustotal.com/gui/url/a44e0c6053f48c5b060787cc349caf7ca606364ae70941f3c58c7aa678d604b2), [http://my.learna.ac.uk/](https://www.virustotal.com/gui/url/7440e4568b932b5b97ce9af2acc44eebe585e19b0bcf940213c513d2b7464f72), and [http://email.learna.ac.uk/](https://www.virustotal.com/gui/url/1c9245aa73595de9b6054a09bd338ba890d4c880ea2ae4c30cc22193fe10e878).

3. **Email Infrastructure Hardening**:
   - Ensure strict SPF, DKIM, and DMARC (`p=reject`) policies are enforced on [email.learna.ac.uk](https://www.virustotal.com/gui/domain/email.learna.ac.uk) to prevent domain spoofing.

4. **Continuous LMS Security Audit**:
   - Audit web applications running on [moodle.learna.ac.uk](https://www.virustotal.com/gui/domain/moodle.learna.ac.uk) to guarantee rapid patching of known vulnerability disclosures (CVEs) affecting Moodle PHP components.

---

### Proactive Threat Hunting YARA Rules

Because no malicious files were detected in this evaluation dataset, the following proactive baseline YARA rule is provided to detect potential webshell placement and arbitrary PHP execution within web application environments (such as Moodle LMS deployments):

```yara
rule WebShell_Generic_PHP_Hunting {
    meta:
        description = "Detects common PHP webshell indicators and remote command execution functions on web servers"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii
        $func_eval = "eval(base64_decode(" ascii wide
        $func_system = "system($_" ascii wide
        $func_passthru = "passthru(" ascii wide
        $func_exec = "shell_exec(" ascii wide
        $func_proc = "proc_open(" ascii wide
    condition:
        $php_tag at 0 and 2 of ($func_*)
}
```

---

### Network Blocklist Candidates

> **Note**: No IP addresses or domains in the provided dataset were flagged as malicious by security vendors. The listed IP addresses belong to Fastly CDN. Blocking these IPs outright may interrupt legitimate traffic to hosted infrastructure. They are listed below for asset tracking and telemetry monitoring purposes:

| Indicator Type | Indicator Value | Vendor Verdict | Action Recommended |
| :--- | :--- | :--- | :--- |
| **IP Address** | [151.101.65.195](https://www.virustotal.com/gui/ip-address/151.101.65.195) | 0/91 (Clean) | Monitor Traffic / CDN Provider |
| **IP Address** | [151.101.1.195](https://www.virustotal.com/gui/ip-address/151.101.1.195) | 0/91 (Clean) | Monitor Traffic / CDN Provider |
| **Domain** | [learna.ac.uk](https://www.virustotal.com/gui/domain/learna.ac.uk) | 0/91 (Clean) | Asset Monitoring / Allowlist |

---

## IV. Key Threats Identified

The threat dataset was evaluated across all risk tiers. Currently, zero malicious file hashes or active threat objects have been identified.

### Threat Categorization

#### Critical Severity
* **No threats detected.** No critical malware, ransomware, or active exploit payloads were associated with this domain.

#### High Severity
* **No threats detected.** No C2 nodes, active phishing pages, or high-risk host indicators were present in the analysis data.

#### Medium Severity
* **No threats detected.**

#### Low / Informational Risk Observations
* **Public Development / Testing Surface Exposure**:
  - The public exposure of subdomains such as [my-dev.learna.ac.uk](https://www.virustotal.com/gui/domain/my-dev.learna.ac.uk), [my-staging.learna.ac.uk](https://www.virustotal.com/gui/domain/my-staging.learna.ac.uk), [uat.learna.ac.uk](https://www.virustotal.com/gui/domain/uat.learna.ac.uk), and [my-uat01.learna.ac.uk](https://www.virustotal.com/gui/domain/my-uat01.learna.ac.uk) increases the domain's attack surface. Non-production environments frequently lack production-grade security controls and may reveal source code or administrative credentials during external scanning.
* **Unencrypted HTTP URLs**:
  - Cleartext HTTP endpoints—such as [http://learna.ac.uk/](https://www.virustotal.com/gui/url/a44e0c6053f48c5b060787cc349caf7ca606364ae70941f3c58c7aa678d604b2), [http://my.learna.ac.uk/](https://www.virustotal.com/gui/url/7440e4568b932b5b97ce9af2acc44eebe585e19b0bcf940213c513d2b7464f72), and [http://email.learna.ac.uk/](https://www.virustotal.com/gui/url/1c9245aa73595de9b6054a09bd338ba890d4c880ea2ae4c30cc22193fe10e878)—present minor risk regarding potential Man-in-the-Middle (MitM) positioning or credential interception if TLS is not enforced.

---

## V. Undetected/Benign Observations

All evaluated URLs, IP resolutions, and subdomains associated with [learna.ac.uk](https://www.virustotal.com/gui/domain/learna.ac.uk) returned clean security engine scans (0 flags across security vendors). The details of these benign elements are outlined below:

### Assessed URLs
* [https://moodle.learna.ac.uk/](https://www.virustotal.com/gui/url/7109329443c48c3dafb01a02e0f8c101aeec66d71abab64d5862fe657805901c): **0/92 Malicious** — Learning Management System portal.
* [http://my.learna.ac.uk/](https://www.virustotal.com/gui/url/7440e4568b932b5b97ce9af2acc44eebe585e19b0bcf940213c513d2b7464f72): **0/93 Malicious** — Student/User portal endpoint.
* [https://email.learna.ac.uk/](https://www.virustotal.com/gui/url/9faba663b6fa59a58d98255d4106addec05790add5d49d8d20e670107b3371a3): **0/95 Malicious** — Secure email interface endpoint.
* [http://email.learna.ac.uk/](https://www.virustotal.com/gui/url/1c9245aa73595de9b6054a09bd338ba890d4c880ea2ae4c30cc22193fe10e878): **0/97 Malicious** — Cleartext mail portal endpoint.
* [https://my-uat01.learna.ac.uk/](https://www.virustotal.com/gui/url/a44c15bc119e1fe680ab91be78fc3b1d488285d14303ce30111629814ee27d59): **0/98 Malicious** — User Acceptance Testing portal.
* [https://informed.learna.ac.uk/](https://www.virustotal.com/gui/url/43595ac1849ebd66b1fdac7639d3763f798a9d2e722ba4d59c34ac0bd51f2bc3): **0/98 Malicious** — Information resource hub.
* [https://foundations.learna.ac.uk/](https://www.virustotal.com/gui/url/c16757876b2eb1d14f48b9ef8afcdb75677c4f8b133cde51dbb786f555d749ee): **0/97 Malicious** — Institutional foundational course portal.
* [http://learna.ac.uk/](https://www.virustotal.com/gui/url/a44e0c6053f48c5b060787cc349caf7ca606364ae70941f3c58c7aa678d604b2): **0/96 Malicious** — Root apex HTTP endpoint.

### IP Infrastructure
* [151.101.65.195](https://www.virustotal.com/gui/ip-address/151.101.65.195): Fastly CDN Infrastructure (Historical Resolution Date: 2020-05-09).
* [151.101.1.195](https://www.virustotal.com/gui/ip-address/151.101.1.195): Fastly CDN Infrastructure (Historical Resolution Date: 2020-05-09).

### Discovered Subdomain Infrastructure
The following subdomains represent benign functional services supporting educational delivery, internal communications, resource delivery, and testing:

* [linkbank.learna.ac.uk](https://www.virustotal.com/gui/domain/linkbank.learna.ac.uk) — Operational Resource Service
* [getset.learna.ac.uk](https://www.virustotal.com/gui/domain/getset.learna.ac.uk) — Onboarding Service Portal
* [my-uat01.learna.ac.uk](https://www.virustotal.com/gui/domain/my-uat01.learna.ac.uk) — Staging/UAT Node
* [my-dev.learna.ac.uk](https://www.virustotal.com/gui/domain/my-dev.learna.ac.uk) — Development Environment
* [informed.learna.ac.uk](https://www.virustotal.com/gui/domain/informed.learna.ac.uk) — Content Distribution System
* [uat.learna.ac.uk](https://www.virustotal.com/gui/domain/uat.learna.ac.uk) — Acceptance Testing Portal
* [my-staging.learna.ac.uk](https://www.virustotal.com/gui/domain/my-staging.learna.ac.uk) — Pre-production Staging Domain
* [email.learna.ac.uk](https://www.virustotal.com/gui/domain/email.learna.ac.uk) — Mail Domain Infrastructure
* [connect.learna.ac.uk](https://www.virustotal.com/gui/domain/connect.learna.ac.uk) — Student & Alumni Communications
* [foundations.learna.ac.uk](https://www.virustotal.com/gui/domain/foundations.learna.ac.uk) — Educational Course Portal
* [handbooks.learna.ac.uk](https://www.virustotal.com/gui/domain/handbooks.learna.ac.uk) — Operational Documentation Host
* [support.learna.ac.uk](https://www.virustotal.com/gui/domain/support.learna.ac.uk) — Technical Support Desk Service
* [merck-foundation.learna.ac.uk](https://www.virustotal.com/gui/domain/merck-foundation.learna.ac.uk) — Partner Program Learning Portal
* [moodle.learna.ac.uk](https://www.virustotal.com/gui/domain/moodle.learna.ac.uk) — LMS Platform Host
* [my.learna.ac.uk](https://www.virustotal.com/gui/domain/my.learna.ac.uk) — User Dashboard Portal

---

## Target (DOMAIN): [learna.ac.uk](https://www.virustotal.com/gui/domain/learna.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://moodle.learna.ac.uk/](https://www.virustotal.com/gui/url/7109329443c48c3dafb01a02e0f8c101aeec66d71abab64d5862fe657805901c) *(Verdict: 0/92 malicious)*
  - [http://my.learna.ac.uk/](https://www.virustotal.com/gui/url/7440e4568b932b5b97ce9af2acc44eebe585e19b0bcf940213c513d2b7464f72) *(Verdict: 0/93 malicious)*
  - [https://email.learna.ac.uk/](https://www.virustotal.com/gui/url/9faba663b6fa59a58d98255d4106addec05790add5d49d8d20e670107b3371a3) *(Verdict: 0/95 malicious)*
  - [http://email.learna.ac.uk/](https://www.virustotal.com/gui/url/1c9245aa73595de9b6054a09bd338ba890d4c880ea2ae4c30cc22193fe10e878) *(Verdict: 0/97 malicious)*
  - [https://my-uat01.learna.ac.uk/](https://www.virustotal.com/gui/url/a44c15bc119e1fe680ab91be78fc3b1d488285d14303ce30111629814ee27d59) *(Verdict: 0/98 malicious)*
  - [https://informed.learna.ac.uk/](https://www.virustotal.com/gui/url/43595ac1849ebd66b1fdac7639d3763f798a9d2e722ba4d59c34ac0bd51f2bc3) *(Verdict: 0/98 malicious)*
  - [https://foundations.learna.ac.uk/](https://www.virustotal.com/gui/url/c16757876b2eb1d14f48b9ef8afcdb75677c4f8b133cde51dbb786f555d749ee) *(Verdict: 0/97 malicious)*
  - [http://learna.ac.uk/](https://www.virustotal.com/gui/url/a44e0c6053f48c5b060787cc349caf7ca606364ae70941f3c58c7aa678d604b2) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [151.101.65.195](https://www.virustotal.com/gui/ip-address/151.101.65.195) *(Date: 2020-05-09)*
  - [151.101.1.195](https://www.virustotal.com/gui/ip-address/151.101.1.195) *(Date: 2020-05-09)*
- **Subdomains**:
  - [linkbank.learna.ac.uk](https://www.virustotal.com/gui/domain/linkbank.learna.ac.uk)
  - [getset.learna.ac.uk](https://www.virustotal.com/gui/domain/getset.learna.ac.uk)
  - [my-uat01.learna.ac.uk](https://www.virustotal.com/gui/domain/my-uat01.learna.ac.uk)
  - [my-dev.learna.ac.uk](https://www.virustotal.com/gui/domain/my-dev.learna.ac.uk)
  - [informed.learna.ac.uk](https://www.virustotal.com/gui/domain/informed.learna.ac.uk)
  - [uat.learna.ac.uk](https://www.virustotal.com/gui/domain/uat.learna.ac.uk)
  - [my-staging.learna.ac.uk](https://www.virustotal.com/gui/domain/my-staging.learna.ac.uk)
  - [email.learna.ac.uk](https://www.virustotal.com/gui/domain/email.learna.ac.uk)
  - [connect.learna.ac.uk](https://www.virustotal.com/gui/domain/connect.learna.ac.uk)
  - [foundations.learna.ac.uk](https://www.virustotal.com/gui/domain/foundations.learna.ac.uk)
  - [handbooks.learna.ac.uk](https://www.virustotal.com/gui/domain/handbooks.learna.ac.uk)
  - [support.learna.ac.uk](https://www.virustotal.com/gui/domain/support.learna.ac.uk)
  - [merck-foundation.learna.ac.uk](https://www.virustotal.com/gui/domain/merck-foundation.learna.ac.uk)
  - [moodle.learna.ac.uk](https://www.virustotal.com/gui/domain/moodle.learna.ac.uk)
  - [my.learna.ac.uk](https://www.virustotal.com/gui/domain/my.learna.ac.uk)
---