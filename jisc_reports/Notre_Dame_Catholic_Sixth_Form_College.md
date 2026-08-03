# GTI Analysis Report
Generated on: 2026-07-31 13:25:32


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Intelligence Analysis

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Scope:** Target Infrastructure Assessment for [ndonline.ac.uk](https://www.virustotal.com/gui/domain/ndonline.ac.uk) and [notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/notredamecoll.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence and exposure assessment was performed on the web infrastructure and domain footprint associated with Notre Dame Catholic Sixth Form College (UK higher education domain space `.ac.uk`). The primary domain targets evaluated include [ndonline.ac.uk](https://www.virustotal.com/gui/domain/ndonline.ac.uk) and [notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/notredamecoll.ac.uk). 

Across 91 security vendors evaluated via VirusTotal / Google Threat Intelligence (GTI), both primary domains received a security verdict of **UNDETECTED** with a overall threat severity rating of **NONE**. Neither domain currently shows active indicators of compromise (IoCs), malware hosting, command-and-control (C2) activity, or phishing disposition across global threat feeds.

However, from an attack surface management perspective, both infrastructure clusters share identical hosting environments across historical and active IP resolutions, specifically [51.195.234.66](https://www.virustotal.com/gui/ip-address/51.195.234.66), [51.255.26.1](https://www.virustotal.com/gui/ip-address/51.255.26.1), and [195.195.38.9](https://www.virustotal.com/gui/ip-address/195.195.38.9). Furthermore, several publicly exposed operational endpoints—including Active Directory Federation Services ([adfs.ndonline.ac.uk](https://www.virustotal.com/gui/domain/adfs.ndonline.ac.uk)), Learning Management Systems ([moodle.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/moodle.notredamecoll.ac.uk)), portal infrastructure ([cedar.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/cedar.notredamecoll.ac.uk)), development environments ([dev.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/dev.notredamecoll.ac.uk)), and remote access protocols ([remote.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/remote.notredamecoll.ac.uk))—represent high-value target assets that require strict security baseline controls to guard against potential credential harvesting and initial access vectors.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the present time, **no specific Threat Actors** (e.g., APT groups, ransomware affiliates, or access brokers) are directly attributed to or actively exploiting the domains [ndonline.ac.uk](https://www.virustotal.com/gui/domain/ndonline.ac.uk) or [notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/notredamecoll.ac.uk) based on the telemetry provided.

### Campaign Context & Sector Vulnerability
While no specific named **Campaigns** were observed in the dataset, the educational sector (`.ac.uk`) remains a primary target for several adversary profiles:
1. **Initial Access Brokers (IABs) & Ransomware Affiliates:** Educational institutions are frequently targeted for credential theft via exposed single sign-on (SSO) systems such as [adfs.ndonline.ac.uk](https://www.virustotal.com/gui/domain/adfs.ndonline.ac.uk) or webmail services like [webmail.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/webmail.notredamecoll.ac.uk).
2. **Web Content Management System Exploitation:** The presence of a WordPress media upload directory at [http://notredamecoll.ac.uk/wp-content/uploads](https://www.virustotal.com/gui/url/43b168ca62c493a1eeb81b1c83a763c1631f2e180743a88b93990816ce3a2987) represents a common attack surface for automated botnet campaigns targeting vulnerable plugins, webshell drop locations, and unauthenticated file upload vulnerabilities.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Harden Publicly Exposed Portals and SSO Systems:**
   - Enforce mandatory Multi-Factor Authentication (MFA) on all access interfaces connected to [adfs.ndonline.ac.uk](https://www.virustotal.com/gui/domain/adfs.ndonline.ac.uk), [remote.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/remote.notredamecoll.ac.uk), [email.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/email.notredamecoll.ac.uk), and [webmail.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/webmail.notredamecoll.ac.uk).
   - Implement rate-limiting and brute-force protection controls on authentication endpoints.

2. **Restrict and Secure Staging and CMS Environments:**
   - Restrict access to [dev.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/dev.notredamecoll.ac.uk) via IP whitelisting or VPN access to prevent leakage of unpatched code or staging credentials.
   - Restrict execution permissions (e.g., disable PHP/script execution) within the directory [http://notredamecoll.ac.uk/wp-content/uploads](https://www.virustotal.com/gui/url/43b168ca62c493a1eeb81b1c83a763c1631f2e180743a88b93990816ce3a2987) to prevent webshell persistence.

3. **Email Infrastructure Hardening:**
   - Verify MTA-STS policy configurations on [mta-sts.ndonline.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ndonline.ac.uk) and [mta-sts.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.notredamecoll.ac.uk) alongside strict SPF, DKIM, and DMARC `reject` policies to mitigate domain spoofing.

---

### Detection Engineering: Draft YARA Rule

To proactively monitor for generic web shell drops and malicious PHP code execution within WordPress upload directories such as [http://notredamecoll.ac.uk/wp-content/uploads](https://www.virustotal.com/gui/url/43b168ca62c493a1eeb81b1c83a763c1631f2e180743a88b93990816ce3a2987), deploy the following threat-hunting YARA detection rule:

```yara
rule WebShell_Generic_PHP_In_Uploads {
    meta:
        description = "Detects suspicious generic PHP webshell constructs within public uploads directory"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii case_insensitive
        $eval = "eval(" ascii case_insensitive
        $base64 = "base64_decode(" ascii case_insensitive
        $system = "system(" ascii case_insensitive
        $exec = "shell_exec(" ascii case_insensitive
        $passthru = "passthru(" ascii case_insensitive
        $cmd = "$_POST[" ascii case_insensitive
        $request = "$_REQUEST[" ascii case_insensitive
    condition:
        $php_tag and (
            ($eval and $base64) or
            ($cmd and ($system or $exec or $passthru)) or
            ($request and ($system or $exec or $passthru))
        )
}
```

---

### Network Indicators & Monitoring Watchlist

Although no IPs or domains are currently flagged as malicious by security vendors, the following shared infrastructure IP addresses should be monitored within SOC logs for anomalous outbound connections, unexpected port listener additions, or brute-force telemetry:

* **Monitoring / Infrastructure IP Candidates:**
  * [51.195.234.66](https://www.virustotal.com/gui/ip-address/51.195.234.66) (Active Resolution)
  * [51.255.26.1](https://www.virustotal.com/gui/ip-address/51.255.26.1) (Historical Resolution)
  * [195.195.38.9](https://www.virustotal.com/gui/ip-address/195.195.38.9) (Historical Resolution)

* **Core Domain Watchlist:**
  * [ndonline.ac.uk](https://www.virustotal.com/gui/domain/ndonline.ac.uk)
  * [notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/notredamecoll.ac.uk)

---

## IV. Key Threats Identified

A thorough analysis across all security engines yields **zero (0) high or critical malicious file hashes** directly associated with the dataset.

| Threat Category | Identifier / Asset | Detection Ratio | Verdict / Assessment | Threat Level |
| :--- | :--- | :--- | :--- | :--- |
| Domain Infrastructure | [ndonline.ac.uk](https://www.virustotal.com/gui/domain/ndonline.ac.uk) | 0/91 | Clean / Undetected | **NONE** |
| Domain Infrastructure | [notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/notredamecoll.ac.uk) | 0/91 | Clean / Undetected | **NONE** |
| Identity / SSO Endpoint | [adfs.ndonline.ac.uk](https://www.virustotal.com/gui/domain/adfs.ndonline.ac.uk) | N/A | Operational Surface | **INFORMATIONAL** |
| CMS Upload Directory | [http://notredamecoll.ac.uk/wp-content/uploads](https://www.virustotal.com/gui/url/43b168ca62c493a1eeb81b1c83a763c1631f2e180743a88b93990816ce3a2987) | 0/88 | Clean / Public Vector | **INFORMATIONAL** |

### Exposure & Attack Surface Assessment
While zero malicious binaries or active infections were identified, security posture concerns stem from structural exposure:
1. **Identity & Federation Vector:** The endpoint [adfs.ndonline.ac.uk](https://www.virustotal.com/gui/domain/adfs.ndonline.ac.uk) manages single sign-on functions. Unmonitored identity servers are prime targets for Password Spraying and OAuth consent abuse.
2. **Development Environment Exposure:** The domain [dev.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/dev.notredamecoll.ac.uk) poses potential risk if development code, database backups, or API keys are left publicly accessible.
3. **Remote Access Infrastructure:** Services operating under [remote.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/remote.notredamecoll.ac.uk) and [sip.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/sip.notredamecoll.ac.uk) require strict network access control list (NACL) enforcement and routine patch management against remote code execution (RCE) vulnerabilities.

---

## V. Undetected/Benign Observations

All observed subdomains, URLs, and IP infrastructure associated with both targets show clean operational histories without engine flags. Below is an overview of the verified benign subdomains and their operational roles:

### 1. Educational Platforms & Internal Applications
* [moodle.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/moodle.notredamecoll.ac.uk) & [m2.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/m2.notredamecoll.ac.uk): Hosting environments for Moodle LMS, facilitating course materials and student interaction.
* [cedar.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/cedar.notredamecoll.ac.uk) / [https://cedar.notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/860959d1ee10e2289a6f8f65dc0841d7d8ccdc64b9eb13245db9ab6f0ad6ed69) (0/96 detection): Student/staff management portal infrastructure.

### 2. Communication & Collaboration Services
* [email.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/email.notredamecoll.ac.uk) & [webmail.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/webmail.notredamecoll.ac.uk): Standard mail transfer and webmail access endpoints.
* [sip.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/sip.notredamecoll.ac.uk): VoIP / Session Initiation Protocol service endpoint.
* [helpdesk.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.notredamecoll.ac.uk): Internal IT service management ticketing portal.

### 3. Mail Security Standards Infrastructure
* [mta-sts.ndonline.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ndonline.ac.uk) / [http://mta-sts.ndonline.ac.uk/](https://www.virustotal.com/gui/url/b638a5028168b5149f4e969c9c5132af549bd50df7c4996bad045f7b1227b685) (0/92 detection)
* [mta-sts.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.notredamecoll.ac.uk) / [http://mta-sts.notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/2077793bce0391d5c284ef6353534722438bb640a299ba1a69c3a397e33d8715) (0/91 detection)
  * *Assessment:* These domains service SMTP MTA-STS (Mail Transfer Agent Strict Transport Security) policies, signaling good security hygiene for mail encryption in transit.

### 4. Primary Web Infrastructure URLs
* [http://ndonline.ac.uk/](https://www.virustotal.com/gui/url/f4936382b346fb8baca713a3293bc6f6b0e6ff7f5f2b1702ddf0444f63df1942) (0/71 detection)
* [http://notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/25ae6a7968f82233f2bca18bdd27e82095052c4c147c164455061917a8e610e5) (0/92 detection)
* [https://notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/d60f56964c5049774d554c1e5758fd49150704a0e4f8c5863278c44af0d319b2) (0/92 detection)
* [http://www.notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/1f5ed594d3bb4bdf9b24ed3b23e858985f47526a8e218d67c150f3fc66ea7465) (0/94 detection)
* [https://www.notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/8d548781df111ca6221d70644edc5c8ddfe37cc40f0817673661aca571b56f08) (0/92 detection)
* Subdomains [www.ndonline.ac.uk](https://www.virustotal.com/gui/domain/www.ndonline.ac.uk) and [www.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/www.notredamecoll.ac.uk)
  * *Assessment:* Core public web endpoints for the college, operating normally with standard HTTP/HTTPS availability.

---

## Target (DOMAIN): [ndonline.ac.uk](https://www.virustotal.com/gui/domain/ndonline.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://mta-sts.ndonline.ac.uk/](https://www.virustotal.com/gui/url/b638a5028168b5149f4e969c9c5132af549bd50df7c4996bad045f7b1227b685) *(Verdict: 0/92 malicious)*
  - [http://ndonline.ac.uk/](https://www.virustotal.com/gui/url/f4936382b346fb8baca713a3293bc6f6b0e6ff7f5f2b1702ddf0444f63df1942) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [51.195.234.66](https://www.virustotal.com/gui/ip-address/51.195.234.66) *(Date: 2026-04-16)*
  - [51.255.26.1](https://www.virustotal.com/gui/ip-address/51.255.26.1) *(Date: 2026-03-26)*
  - [195.195.38.9](https://www.virustotal.com/gui/ip-address/195.195.38.9) *(Date: 2019-08-31)*
- **Subdomains**:
  - [mta-sts.ndonline.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ndonline.ac.uk)
  - [adfs.ndonline.ac.uk](https://www.virustotal.com/gui/domain/adfs.ndonline.ac.uk)
  - [www.ndonline.ac.uk](https://www.virustotal.com/gui/domain/www.ndonline.ac.uk)
---
## Target (DOMAIN): [notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/notredamecoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/25ae6a7968f82233f2bca18bdd27e82095052c4c147c164455061917a8e610e5) *(Verdict: 0/92 malicious)*
  - [https://www.notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/8d548781df111ca6221d70644edc5c8ddfe37cc40f0817673661aca571b56f08) *(Verdict: 0/92 malicious)*
  - [http://mta-sts.notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/2077793bce0391d5c284ef6353534722438bb640a299ba1a69c3a397e33d8715) *(Verdict: 0/91 malicious)*
  - [https://notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/d60f56964c5049774d554c1e5758fd49150704a0e4f8c5863278c44af0d319b2) *(Verdict: 0/92 malicious)*
  - [http://www.notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/1f5ed594d3bb4bdf9b24ed3b23e858985f47526a8e218d67c150f3fc66ea7465) *(Verdict: 0/94 malicious)*
  - [https://cedar.notredamecoll.ac.uk/](https://www.virustotal.com/gui/url/860959d1ee10e2289a6f8f65dc0841d7d8ccdc64b9eb13245db9ab6f0ad6ed69) *(Verdict: 0/96 malicious)*
  - [http://notredamecoll.ac.uk/wp-content/uploads](https://www.virustotal.com/gui/url/43b168ca62c493a1eeb81b1c83a763c1631f2e180743a88b93990816ce3a2987) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [51.195.234.66](https://www.virustotal.com/gui/ip-address/51.195.234.66) *(Date: 2026-05-25)*
  - [51.255.26.1](https://www.virustotal.com/gui/ip-address/51.255.26.1) *(Date: 2020-02-25)*
  - [195.195.38.9](https://www.virustotal.com/gui/ip-address/195.195.38.9) *(Date: 2019-10-08)*
- **Subdomains**:
  - [notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/notredamecoll.ac.uk)
  - [mta-sts.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.notredamecoll.ac.uk)
  - [helpdesk.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.notredamecoll.ac.uk)
  - [email.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/email.notredamecoll.ac.uk)
  - [remote.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/remote.notredamecoll.ac.uk)
  - [sip.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/sip.notredamecoll.ac.uk)
  - [moodle.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/moodle.notredamecoll.ac.uk)
  - [webmail.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/webmail.notredamecoll.ac.uk)
  - [cedar.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/cedar.notredamecoll.ac.uk)
  - [m2.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/m2.notredamecoll.ac.uk)
  - [dev.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/dev.notredamecoll.ac.uk)
  - [www.notredamecoll.ac.uk](https://www.virustotal.com/gui/domain/www.notredamecoll.ac.uk)
---