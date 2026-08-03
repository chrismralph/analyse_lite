# GTI Analysis Report
Generated on: 2026-07-31 13:02:17


## Executive AI Risk Report (Gemini)
# Cyber Threat Intelligence Analysis: [disc.ac.uk](https://www.virustotal.com/gui/domain/disc.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence review was performed on the domain **[disc.ac.uk](https://www.virustotal.com/gui/domain/disc.ac.uk)** based on multi-engine scanning and infrastructure telemetry collected up to **July 31, 2026**. 

The overall assessment verdict for **[disc.ac.uk](https://www.virustotal.com/gui/domain/disc.ac.uk)** is **UNDETECTED** with a **NONE** threat severity level. Out of 91 security vendor engines, none flagged the primary domain as malicious or suspicious. Analysis of associated web endpoints—including **[https://disc.ac.uk/](https://www.virustotal.com/gui/url/e7dcec88eef8dc5590e94692326d1a59cc3eaea0d4b32756834551223cf91476)**, **[https://disc.ac.uk/about-us/](https://www.virustotal.com/gui/url/97a3a06da95f783f29886962b37295e9c362cc7f7255344443d74e0fe205a3c4)**, and **[https://disc.ac.uk/elementor-11/](https://www.virustotal.com/gui/url/ac4d3f199c4d60d5d77ff19533876c29c3d54a978a323fe3c05e40e708493efc)**—similarly revealed clean vendor reputations (0 malicious detections across all queries).

The infrastructure is associated with UK academic/research operations (`.ac.uk` TLD) and displays typical enterprise web hosting shifts over time across Google Cloud Platform and UK hosting providers. Although no active malicious activity, compromised payloads, or threat actor campaigns are linked to this domain, administrators should maintain continuous visibility over critical endpoints such as portal subdomains (**[staff.disc.ac.uk](https://www.virustotal.com/gui/domain/staff.disc.ac.uk)** and **[vault.disc.ac.uk](https://www.virustotal.com/gui/domain/vault.disc.ac.uk)**) and Content Management System (CMS) plugin paths.

---

## II. Threat Actors and Campaigns

Based on current GTI telemetry, **no explicit Threat Actors or specific malicious Cyber Campaigns** have been associated with **[disc.ac.uk](https://www.virustotal.com/gui/domain/disc.ac.uk)** or its infrastructure.

### Strategic Threat Vector Consideration
While no adversary activity is actively flagged, academic and institutional domains matching the `.ac.uk` governance profile are frequent targets for:
1. **Credential Harvesting & Phishing**: Subdomains indicating portal access—such as **[staff.disc.ac.uk](https://www.virustotal.com/gui/domain/staff.disc.ac.uk)**, **[interns.disc.ac.uk](https://www.virustotal.com/gui/domain/interns.disc.ac.uk)**, and **[vault.disc.ac.uk](https://www.virustotal.com/gui/domain/vault.disc.ac.uk)**—are prime vectors for adversary interest (e.g., spoofed SSO login pages).
2. **CMS Exploitation**: The URL **[https://disc.ac.uk/elementor-11/](https://www.virustotal.com/gui/url/ac4d3f199c4d60d5d77ff19533876c29c3d54a978a323fe3c05e40e708493efc)** indicates the presence of WordPress utilizing the Elementor page builder. Unpatched vulnerabilities in popular CMS page builders are routinely exploited by threat actors for automated web shell injection, SEO spam redirects, and drive-by malware delivery.

---

## III. Actionable Summary

### Prioritized Remediation & Safeguards
1. **CMS Patching & Management**: Ensure WordPress core components and plugins (specifically Elementor endpoints identified via **[https://disc.ac.uk/elementor-11/](https://www.virustotal.com/gui/url/ac4d3f199c4d60d5d77ff19533876c29c3d54a978a323fe3c05e40e708493efc)**) are updated to the latest security releases to prevent arbitrary file upload or remote code execution (RCE) attacks.
2. **Portal Subdomain Security**: Apply Multi-Factor Authentication (MFA) and strict access controls across identity gateways hosted under **[staff.disc.ac.uk](https://www.virustotal.com/gui/domain/staff.disc.ac.uk)** and **[vault.disc.ac.uk](https://www.virustotal.com/gui/domain/vault.disc.ac.uk)**.
3. **Subdomain Hijacking Audits**: Periodically verify DNS CNAME records for staging/testing subdomains such as **[vault-demo.disc.ac.uk](https://www.virustotal.com/gui/domain/vault-demo.disc.ac.uk)** to prevent dangling DNS / subdomain takeover vulnerabilities.

### Proactive YARA Detection Rule
To proactively monitor web server assets for malicious webshells or obfuscated PHP backdoors often deployed through CMS plugin vulnerabilities (e.g., Elementor exploits):

```yara
rule WebShell_Generic_CMS_Exploit_Hunter {
    meta:
        description = "Detects common generic PHP web shells and backdoor entry points in CMS assets"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii lower
        $eval1 = "eval(base64_decode(" ascii
        $eval2 = "eval(gzinflate(" ascii
        $system1 = "system($_POST[" ascii
        $system2 = "passthru($_REQUEST[" ascii
        $shell = "shell_exec(" ascii
    condition:
        filesize < 500KB and
        $php_tag at 0 and
        (1 of ($eval*) or 1 of ($system*) or $shell)
}
```

### Network Blocklist Candidates & Infrastructure Observables
*Note: The following infrastructure components currently report a benign reputation. They should be audited or placed under observational monitoring within SIEM environments rather than outright blocked.*

* **Associated Domain**: **[disc.ac.uk](https://www.virustotal.com/gui/domain/disc.ac.uk)**
* **Subdomains for Auditing**:
  * **[interns.disc.ac.uk](https://www.virustotal.com/gui/domain/interns.disc.ac.uk)**
  * **[vault.disc.ac.uk](https://www.virustotal.com/gui/domain/vault.disc.ac.uk)**
  * **[www.disc.ac.uk](https://www.virustotal.com/gui/domain/www.disc.ac.uk)**
  * **[staff.disc.ac.uk](https://www.virustotal.com/gui/domain/staff.disc.ac.uk)**
  * **[vault-demo.disc.ac.uk](https://www.virustotal.com/gui/domain/vault-demo.disc.ac.uk)**
* **IP Address History**:
  * **[35.214.94.58](https://www.virustotal.com/gui/ip-address/35.214.94.58)** (Resolved: 2025-05-20)
  * **[35.214.108.70](https://www.virustotal.com/gui/ip-address/35.214.108.70)** (Resolved: 2022-06-23)
  * **[213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)** (Resolved: 2022-06-19)

---

## IV. Key Threats Identified

### Critical Severity Threats
*No Critical severity malicious files or threat indicators were observed in the current dataset.*

### High Severity Threats
*No High severity malicious files or threat indicators were observed in the current dataset.*

### Medium / Low Severity Threats
*No Medium or Low severity malicious files or threat indicators were observed in the current dataset.*

---

## V. Undetected/Benign Observations

All assets present in the provided dataset were systematically reviewed and verified as benign or undetected by global security vendors.

### 1. Primary Domain & Web Endpoints
* **[disc.ac.uk](https://www.virustotal.com/gui/domain/disc.ac.uk)**: Flagged as 0/91 (Undetected). Represents the root academic domain.
* **[https://disc.ac.uk/](https://www.virustotal.com/gui/url/e7dcec88eef8dc5590e94692326d1a59cc3eaea0d4b32756834551223cf91476)**: Flagged as 0/93 (Undetected). Root HTTP/HTTPS endpoint.
* **[https://disc.ac.uk/about-us/](https://www.virustotal.com/gui/url/97a3a06da95f783f29886962b37295e9c362cc7f7255344443d74e0fe205a3c4)**: Flagged as 0/97 (Undetected). Standard institutional informational page.
* **[https://disc.ac.uk/elementor-11/](https://www.virustotal.com/gui/url/ac4d3f199c4d60d5d77ff19533876c29c3d54a978a323fe3c05e40e708493efc)**: Flagged as 0/92 (Undetected). Resource page hosted on the site using the Elementor site-builder plugin.

### 2. IP Resolution History
* **[35.214.94.58](https://www.virustotal.com/gui/ip-address/35.214.94.58)**: Google Cloud Platform (europe-west2 / London). Active resolution as of May 2025.
* **[35.214.108.70](https://www.virustotal.com/gui/ip-address/35.214.108.70)**: Google Cloud Platform infrastructure historical resolution from June 2022.
* **[213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)**: Legacy IP address hosted by Fasthosts Internet Ltd (UK), historical resolution from June 2022.

### 3. Discovered Subdomains
* **[www.disc.ac.uk](https://www.virustotal.com/gui/domain/www.disc.ac.uk)**: Standard primary web alias.
* **[staff.disc.ac.uk](https://www.virustotal.com/gui/domain/staff.disc.ac.uk)**: Dedicated portal domain for institutional personnel.
* **[interns.disc.ac.uk](https://www.virustotal.com/gui/domain/interns.disc.ac.uk)**: Dedicated access portal for internship programs/personnel.
* **[vault.disc.ac.uk](https://www.virustotal.com/gui/domain/vault.disc.ac.uk)**: Secure storage or secrets management deployment (e.g., HashiCorp Vault or secure file repository).
* **[vault-demo.disc.ac.uk](https://www.virustotal.com/gui/domain/vault-demo.disc.ac.uk)**: Demonstration/staging deployment for vault services.

---

## Target (DOMAIN): [disc.ac.uk](https://www.virustotal.com/gui/domain/disc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://disc.ac.uk/](https://www.virustotal.com/gui/url/e7dcec88eef8dc5590e94692326d1a59cc3eaea0d4b32756834551223cf91476) *(Verdict: 0/93 malicious)*
  - [https://disc.ac.uk/about-us/](https://www.virustotal.com/gui/url/97a3a06da95f783f29886962b37295e9c362cc7f7255344443d74e0fe205a3c4) *(Verdict: 0/97 malicious)*
  - [https://disc.ac.uk/elementor-11/](https://www.virustotal.com/gui/url/ac4d3f199c4d60d5d77ff19533876c29c3d54a978a323fe3c05e40e708493efc) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.94.58](https://www.virustotal.com/gui/ip-address/35.214.94.58) *(Date: 2025-05-20)*
  - [35.214.108.70](https://www.virustotal.com/gui/ip-address/35.214.108.70) *(Date: 2022-06-23)*
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2022-06-19)*
- **Subdomains**:
  - [interns.disc.ac.uk](https://www.virustotal.com/gui/domain/interns.disc.ac.uk)
  - [vault.disc.ac.uk](https://www.virustotal.com/gui/domain/vault.disc.ac.uk)
  - [www.disc.ac.uk](https://www.virustotal.com/gui/domain/www.disc.ac.uk)
  - [staff.disc.ac.uk](https://www.virustotal.com/gui/domain/staff.disc.ac.uk)
  - [vault-demo.disc.ac.uk](https://www.virustotal.com/gui/domain/vault-demo.disc.ac.uk)
---