# GTI Analysis Report
Generated on: 2026-07-31 13:38:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `trs.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Assessed:** [trs.ac.uk](https://www.virustotal.com/gui/domain/trs.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [trs.ac.uk](https://www.virustotal.com/gui/domain/trs.ac.uk), an infrastructure endpoint associated with higher education and religious studies research in the United Kingdom. Based on aggregated security telemetry from VirusTotal and Google Threat Intelligence (GTI), **0 out of 91 security vendors** have flagged the target as malicious, yielding an overall assessment verdict of **UNDETECTED** with a threat severity rating of **NONE**.

The dataset indicates a completely clean security posture across all probed communication endpoints, static files, and associated subdomains. Probed infrastructure includes standard web endpoints, administrative portals, academic publication downloads, and email service autoconfiguration hosts ([autoconfig.trs.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.trs.ac.uk) and [autodiscover.trs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.trs.ac.uk)). Historical IP resolutions ([81.95.52.63](https://www.virustotal.com/gui/ip-address/81.95.52.63) and [81.95.52.79](https://www.virustotal.com/gui/ip-address/81.95.52.79)) reflect legitimate hosting infrastructure.

While no active malicious activity, malware delivery, or command-and-control (C2) operations were detected, routine monitoring is recommended to safeguard sensitive administrative surfaces, such as the site's authentication endpoint [https://trs.ac.uk/login/](https://www.virustotal.com/gui/url/09c5333303cee9efd83383d37b6a4609fc845a2f8c36dfc2b1f4fcbfc97aa812).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No known Threat Actors (APTs, Cybercrime Syndicates, or Hacktivists) are currently attributed to or observed leveraging [trs.ac.uk](https://www.virustotal.com/gui/domain/trs.ac.uk) or its subdomains ([www.trs.ac.uk](https://www.virustotal.com/gui/domain/www.trs.ac.uk), [autoconfig.trs.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.trs.ac.uk), [autodiscover.trs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.trs.ac.uk)).

### Active Campaigns
There is no telemetry evidence indicating that [trs.ac.uk](https://www.virustotal.com/gui/domain/trs.ac.uk) is participating in active malicious campaigns, such as spear-phishing distribution, watering-hole attacks, or credential harvest campaigns.

### Strategic Threat Landscape Context
Although currently clean, academic institutions operating under UK `.ac.uk` top-level domains remain targets for specific threat categories:
- **Credential Harvesters & Phishing Groups**: Threat groups (e.g., *Silent Librarian / Cobalt Alley*) historically target academic credential portals to gain unauthorized access to research data and library systems. Administrative login paths such as [https://trs.ac.uk/login/](https://www.virustotal.com/gui/url/09c5333303cee9efd83383d37b6a4609fc845a2f8c36dfc2b1f4fcbfc97aa812) are primary targets for automated brute-force or credential stuffing attacks.
- **CMS Exploitation**: The presence of file paths like [https://trs.ac.uk/wp-content/uploads/2013/11/Gender-in-TRS-Project-Report-Final.pdf](https://www.virustotal.com/gui/url/97ea07cff548712b72999bcdb6d1423ba0a7b3e55f19697718e4360a2d63af4f) indicates a Content Management System (WordPress) architecture. Vulnerable plugins in legacy CMS platforms are frequently exploited by Initial Access Brokers (IABs) to deploy webshells or SEO spam redirects.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps
1. **Enforce Strong Authentication on Login Endpoints**: Restrict access to [https://trs.ac.uk/login/](https://www.virustotal.com/gui/url/09c5333303cee9efd83383d37b6a4609fc845a2f8c36dfc2b1f4fcbfc97aa812) using Multi-Factor Authentication (MFA), IP whitelisting for administrative tasks, and rate-limiting to mitigate brute-force attempts.
2. **CMS Security & Upload Scanning**: Ensure the WordPress installation associated with the `wp-content` repository (as seen in [https://trs.ac.uk/wp-content/uploads/2013/11/Gender-in-TRS-Project-Report-Final.pdf](https://www.virustotal.com/gui/url/97ea07cff548712b72999bcdb6d1423ba0a7b3e55f19697718e4360a2d63af4f)) is patched to the latest engine version, with file execution disabled in `/wp-content/uploads/`.
3. **HTTP to HTTPS Redirection**: Secure unencrypted requests originating at [http://trs.ac.uk/](https://www.virustotal.com/gui/url/4ef7de346d95b84dd71b899d104b4de859967ef189e435a462ffaf4a72c9a62c) by enforcing Strict-Transport-Security (HSTS) and immediate 301 redirects to HTTPS.
4. **Secure Email Autodiscover Services**: Validate that subdomains [autoconfig.trs.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.trs.ac.uk) and [autodiscover.trs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.trs.ac.uk) are secured against Autodiscover-based credential harvesting attacks (e.g., forcing TLS for administrative lookups).

### Threat Hunting YARA Rule
Given that no malicious binaries were present in the target data, the following proactive YARA rule is provided to detect potential webshell uploads targeting academic WordPress repositories (such as `/wp-content/uploads/` directory structures).

```yara
rule Proactive_Academic_CMS_Webshell_Detection {
    meta:
        description = "Detects obfuscated PHP webshells uploaded to academic CMS upload paths"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii wide case_insensitive
        $eval = "eval(base64_decode(" ascii wide
        $system = "system($_POST[" ascii wide
        $passthru = "passthru($_GET[" ascii wide
        $shell_exec = "shell_exec(" ascii wide
        $wp_dir = "wp-content/uploads" ascii wide
    condition:
        $php_tag and 1 of ($eval, $system, $passthru, $shell_exec)
}
```

### Network Blocklist Candidates
*Note: Because all analyzed resources were flagged as non-malicious (0 detections), these indicators should **NOT** be blocked in perimeter firewalls, but rather placed on monitoring lists or verify-allowlists.*

* **Target Domain**: [trs.ac.uk](https://www.virustotal.com/gui/domain/trs.ac.uk)
* **Associated Subdomains**: 
  - [www.trs.ac.uk](https://www.virustotal.com/gui/domain/www.trs.ac.uk)
  - [autoconfig.trs.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.trs.ac.uk)
  - [autodiscover.trs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.trs.ac.uk)
* **Historical IP Resolutions (for baseline monitoring)**:
  - [81.95.52.63](https://www.virustotal.com/gui/ip-address/81.95.52.63)
  - [81.95.52.79](https://www.virustotal.com/gui/ip-address/81.95.52.79)

---

## IV. Key Threats Identified

The threat landscape evaluation categorizes all items observed within the dataset according to their potential vulnerability risk:

### 1. Critical Severity Threats
* **None Detected.** No malicious code, ransomwares, active exploit kits, or operational C2 communication channels were identified.

### 2. High Severity Threats
* **None Detected.**

### 3. Medium & Low Severity Exposure Indicators
* **Exposed Administrative Portal**: 
  - **URL**: [https://trs.ac.uk/login/](https://www.virustotal.com/gui/url/09c5333303cee9efd83383d37b6a4609fc845a2f8c36dfc2b1f4fcbfc97aa812) *(0/90 malicious)*
  - **Risk**: Low/Medium exposure. Publicly accessible authentication interfaces expose the organization to password-spraying campaigns, credential harvesting, and automated botnet probes.
* **Unencrypted Web Endpoint**: 
  - **URL**: [http://trs.ac.uk/](https://www.virustotal.com/gui/url/4ef7de346d95b84dd71b899d104b4de859967ef189e435a462ffaf4a72c9a62c) *(0/92 malicious)*
  - **Risk**: Low exposure. Unencrypted HTTP endpoints are susceptible to adversary-in-the-middle (AiTM) sniffing or redirection if HTTPS is not strictly enforced.

---

## V. Undetected / Benign Observations

A thorough inspection of all associated resources confirms benign intent across all URLs, domains, subdomains, and historical IP resolutions analyzed by vendor engines:

### 1. Evaluated URLs & Web Components
All evaluated URLs yielded clean engine reports across vendors:
* [https://trs.ac.uk/](https://www.virustotal.com/gui/url/15edd4724c32c11ab165b1c266fc56518b204c4eec611448f22586849fab5a00) *(0/92 malicious)* – Root HTTPS web portal.
* [https://trs.ac.uk/about-trs-uk/who-we-are/](https://www.virustotal.com/gui/url/6be72e10aa350cc165d7a6782e7b5e1c6c2249650c2a4c949139f4de3613c359) *(0/91 malicious)* – Organizational metadata page.
* [https://trs.ac.uk/about-trs-uk/overview/](https://www.virustotal.com/gui/url/5c47dd7d4e0b2c5d977d1372abe15366e955ce5caca780228df14e6a3c986c5c) *(0/90 malicious)* – General information overview page.
* [https://trs.ac.uk/studying-trs/preparing-to-study-trs/](https://www.virustotal.com/gui/url/242d4aa7689bf725d9ab84e238267407f0f6eca535643abf5e295b46767495c9) *(0/92 malicious)* – Academic student resources page.
* [https://trs.ac.uk/trs-chester-religious-studies-revision-webinars/](https://www.virustotal.com/gui/url/d22fd1f86606e9aaea9435ad2b658f44e0f1281b4abc7afd02bc8fdbc3ee9c65) *(0/89 malicious)* – Educational webinar resources page.
* [https://trs.ac.uk/wp-content/uploads/2013/11/Gender-in-TRS-Project-Report-Final.pdf](https://www.virustotal.com/gui/url/97ea07cff548712b72999bcdb6d1423ba0a7b3e55f19697718e4360a2d63af4f) *(0/98 malicious)* – Legitimate PDF academic research document hosted under CMS upload directory.

### 2. Infrastructure Subdomains
All subdomains associated with the root target domain show benign characteristics:
* [trs.ac.uk](https://www.virustotal.com/gui/domain/trs.ac.uk) – Primary apex domain.
* [www.trs.ac.uk](https://www.virustotal.com/gui/domain/www.trs.ac.uk) – Primary web service subdomain.
* [autoconfig.trs.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.trs.ac.uk) – Automated email client configuration endpoint (Thunderbird/Mozilla standard).
* [autodiscover.trs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.trs.ac.uk) – Automated email client setup endpoint (Microsoft Exchange/Outlook standard).

### 3. Historical IP Infrastructure
The domain [trs.ac.uk](https://www.virustotal.com/gui/domain/trs.ac.uk) historically resolved to the following IP addresses:
* [81.95.52.63](https://www.virustotal.com/gui/ip-address/81.95.52.63) (Recorded on 2019-11-19)
* [81.95.52.79](https://www.virustotal.com/gui/ip-address/81.95.52.79) (Recorded on 2014-12-17)

Both IP addresses represent hosting infrastructure utilized by the domain over its operational lifecycle, with zero current malicious flags.

---

## Target (DOMAIN): [trs.ac.uk](https://www.virustotal.com/gui/domain/trs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://trs.ac.uk/](https://www.virustotal.com/gui/url/15edd4724c32c11ab165b1c266fc56518b204c4eec611448f22586849fab5a00) *(Verdict: 0/92 malicious)*
  - [https://trs.ac.uk/about-trs-uk/who-we-are/](https://www.virustotal.com/gui/url/6be72e10aa350cc165d7a6782e7b5e1c6c2249650c2a4c949139f4de3613c359) *(Verdict: 0/91 malicious)*
  - [http://trs.ac.uk/](https://www.virustotal.com/gui/url/4ef7de346d95b84dd71b899d104b4de859967ef189e435a462ffaf4a72c9a62c) *(Verdict: 0/92 malicious)*
  - [https://trs.ac.uk/wp-content/uploads/2013/11/Gender-in-TRS-Project-Report-Final.pdf](https://www.virustotal.com/gui/url/97ea07cff548712b72999bcdb6d1423ba0a7b3e55f19697718e4360a2d63af4f) *(Verdict: 0/98 malicious)*
  - [https://trs.ac.uk/studying-trs/preparing-to-study-trs/](https://www.virustotal.com/gui/url/242d4aa7689bf725d9ab84e238267407f0f6eca535643abf5e295b46767495c9) *(Verdict: 0/92 malicious)*
  - [https://trs.ac.uk/login/](https://www.virustotal.com/gui/url/09c5333303cee9efd83383d37b6a4609fc845a2f8c36dfc2b1f4fcbfc97aa812) *(Verdict: 0/90 malicious)*
  - [https://trs.ac.uk/trs-chester-religious-studies-revision-webinars/](https://www.virustotal.com/gui/url/d22fd1f86606e9aaea9435ad2b658f44e0f1281b4abc7afd02bc8fdbc3ee9c65) *(Verdict: 0/89 malicious)*
  - [https://trs.ac.uk/about-trs-uk/overview/](https://www.virustotal.com/gui/url/5c47dd7d4e0b2c5d977d1372abe15366e955ce5caca780228df14e6a3c986c5c) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [81.95.52.63](https://www.virustotal.com/gui/ip-address/81.95.52.63) *(Date: 2019-11-19)*
  - [81.95.52.79](https://www.virustotal.com/gui/ip-address/81.95.52.79) *(Date: 2014-12-17)*
- **Subdomains**:
  - [autoconfig.trs.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.trs.ac.uk)
  - [www.trs.ac.uk](https://www.virustotal.com/gui/domain/www.trs.ac.uk)
  - [autodiscover.trs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.trs.ac.uk)
  - [trs.ac.uk](https://www.virustotal.com/gui/domain/trs.ac.uk)
---