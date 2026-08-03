# GTI Analysis Report
Generated on: 2026-07-31 13:40:17


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Infrastructure & Assessment for `uall.ac.uk`

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Assessed:** [uall.ac.uk](https://www.virustotal.com/gui/domain/uall.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the domain [uall.ac.uk](https://www.virustotal.com/gui/domain/uall.ac.uk), associated with the Universities Association for Lifelong Learning (UALL) in the United Kingdom. Telemetry derived from VirusTotal and Global Threat Intelligence (GTI) platforms indicates an overall security verdict of **UNDETECTED** with a **NONE** severity rating (**0/91** security vendor detection ratio).

Key findings from the intelligence analysis:
* **Clean Reputation:** Neither the primary domain [uall.ac.uk](https://www.virustotal.com/gui/domain/uall.ac.uk) nor its direct web endpoints demonstrate any active malicious behaviors, phishing activities, or malware distribution.
* **Attack Surface Overview:** The domain exhibits a standard academic web ecosystem comprising publicly exposed administrative/service endpoints (cPanel, Webmail) and non-production infrastructure (staging domains).
* **Infrastructure History:** IP resolution history traces back to several hosters across Western Europe and Google Cloud Infrastructure, most recently resolving to [35.214.108.95](https://www.virustotal.com/gui/ip-address/35.214.108.95) in late 2023.

While no active operational risk or compromise was observed, exposure of unhardened staging environments and management portals presents potential security debt that requires ongoing oversight.

---

## II. Threat Actors and Campaigns

Based on aggregated GTI telemetry and current threat landscape indicators:

* **Identified Threat Actors:** **None.** There are currently no known Advanced Persistent Threat (APT) groups, financially motivated cybercrime actors, or threat syndicates explicitly associated with [uall.ac.uk](https://www.virustotal.com/gui/domain/uall.ac.uk) or its historical infrastructure.
* **Identified Campaigns:** **None.** No active malware distribution campaigns, spear-phishing operations, or credential harvesting campaigns have been observed utilizing [uall.ac.uk](https://www.virustotal.com/gui/domain/uall.ac.uk) or its associated subdomains.

### Attack Surface Threat Modeling
Although no threat actor is actively targeting or leveraging this infrastructure according to available data, academic domains hosting administrative services like [cpanel.uall.ac.uk](https://www.virustotal.com/gui/domain/cpanel.uall.ac.uk) and [webmail.uall.ac.uk](https://www.virustotal.com/gui/domain/webmail.uall.ac.uk) remain frequent targets for automated password spraying, credential stuffing, and vulnerability scanning by initial access brokers (IABs).

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Restrict Staging Infrastructure Exposure:**
   * Decommission or place behind zero-trust access control (e.g., IP whitelisting or SSO authentication) exposed non-production endpoints such as [staging.uall.ac.uk](https://www.virustotal.com/gui/domain/staging.uall.ac.uk) and [staging-frontend.uall.ac.uk](https://www.virustotal.com/gui/domain/staging-frontend.uall.ac.uk).

2. **Secure Administrative Services:**
   * Restrict public internet access to administrative interfaces like [cpanel.uall.ac.uk](https://www.virustotal.com/gui/domain/cpanel.uall.ac.uk) and webmail endpoints like [webmail.uall.ac.uk](https://www.virustotal.com/gui/domain/webmail.uall.ac.uk) using VPNs or strict network access control lists (ACLs). Enforce multi-factor authentication (MFA) across all webmail and cPanel user accounts.

3. **Domain & DNS Monitoring:**
   * Continuously monitor DNS records and subdomains associated with [uall.ac.uk](https://www.virustotal.com/gui/domain/uall.ac.uk) to detect unauthorized subdomain creation (subdomain takeover risks).

---

### Detection Artifacts & YARA Rule

Although no malicious file hashes were present in the target telemetry, the following proactive threat hunting YARA rule is provided to monitor web server environments hosting `uall.ac.uk` content for generic web shell backdoors and credential harvesting scripts.

```yara
rule ThreatHunt_Academic_WebShell_And_Phish_Keywords {
    meta:
        description = "Detects generic web shell signatures and potential credential harvest artifacts targeting web servers"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "uall.ac.uk Threat Intelligence Audit"
    strings:
        $domain = "uall.ac.uk" ascii wide nocase
        $ws1 = "eval(base64_decode(" ascii wide
        $ws2 = "system($_GET[" ascii wide
        $ws3 = "shell_exec(" ascii wide
        $phish1 = "cpanel_login" ascii wide nocase
        $phish2 = "webmail_pass" ascii wide nocase
    condition:
        uint16(0) == 0x3F3C or uint16(0) == 0x213C or uint32(0) == 0x61703F3C // PHP tag variations
        and ($domain and (any of ($ws*) or any of ($phish*)))
}
```

---

### Network Indicators & Monitoring List

*Note: None of the following infrastructure elements are currently flagged as malicious. However, security teams should maintain visibility over outbound and inbound connections involving these assets.*

#### Identified Subdomains (For Monitoring/Asset Management)
* [uall.ac.uk](https://www.virustotal.com/gui/domain/uall.ac.uk)
* [www.uall.ac.uk](https://www.virustotal.com/gui/domain/www.uall.ac.uk)
* [mail.uall.ac.uk](https://www.virustotal.com/gui/domain/mail.uall.ac.uk)
* [webmail.uall.ac.uk](https://www.virustotal.com/gui/domain/webmail.uall.ac.uk)
* [cpanel.uall.ac.uk](https://www.virustotal.com/gui/domain/cpanel.uall.ac.uk)
* [cpcontacts.uall.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.uall.ac.uk)
* [webdisk.uall.ac.uk](https://www.virustotal.com/gui/domain/webdisk.uall.ac.uk)
* [staging.uall.ac.uk](https://www.virustotal.com/gui/domain/staging.uall.ac.uk)
* [staging-frontend.uall.ac.uk](https://www.virustotal.com/gui/domain/staging-frontend.uall.ac.uk)

#### Historical IP Resolutions (For Traffic Correlation)
* [35.214.108.95](https://www.virustotal.com/gui/ip-address/35.214.108.95) (Google Cloud - Active Resolution as of Oct 2023)
* [77.72.1.52](https://www.virustotal.com/gui/ip-address/77.72.1.52) (Historical - Jun 2023)
* [77.72.2.14](https://www.virustotal.com/gui/ip-address/77.72.2.14) (Historical - Oct 2019)
* [95.142.152.196](https://www.virustotal.com/gui/ip-address/95.142.152.196) (Historical - Sep 2019)
* [91.208.99.14](https://www.virustotal.com/gui/ip-address/91.208.99.14) (Historical - Aug 2015)

---

## IV. Key Threats Identified

Threat findings are categorized by severity below based on GTI multi-engine analysis:

### 1. Critical Severity Threats
* **No Critical Threats Identified.** No known malware payloads, command-and-control (C2) servers, ransomware, or exploits are connected to [uall.ac.uk](https://www.virustotal.com/gui/domain/uall.ac.uk).

### 2. High Severity Threats
* **No High Severity Threats Identified.**

### 3. Medium Severity Threats
* **No Medium Severity Threats Identified.**

### 4. Low Severity / Informational Exposures
* **Attack Surface Exposure – Staging Infrastructure:**
  The subdomains [staging.uall.ac.uk](https://www.virustotal.com/gui/domain/staging.uall.ac.uk) and [staging-frontend.uall.ac.uk](https://www.virustotal.com/gui/domain/staging-frontend.uall.ac.uk) exist within public DNS records. Staging environments frequently contain unpatched code, exposed debug logs, or weaker security controls compared to production environments.
* **Service Access Portals:**
  The presence of active subdomains for service control platforms, specifically [cpanel.uall.ac.uk](https://www.virustotal.com/gui/domain/cpanel.uall.ac.uk), [webdisk.uall.ac.uk](https://www.virustotal.com/gui/domain/webdisk.uall.ac.uk), and [cpcontacts.uall.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.uall.ac.uk), increases vulnerability to brute-force and credential harvesting vectors if not protected by strict rate-limiting and MFA.

---

## V. Undetected/Benign Observations

Analysis of associated URLs and infrastructure confirms that all sampled HTTP endpoints are completely benign and consistent with legitimate organizational operations of an academic association:

### Sampled Endpoints Analysis
* **Conference & Academic Content:**
  * [https://uall.ac.uk/uall-scutrea-conference-2026/](https://www.virustotal.com/gui/url/d15b4cfe5ede674ade58a887e7f4b023ed7fcb13441d10503a6502522982360b) (Verdict: **0/92** malicious)
  * [https://uall.ac.uk/call-for-papers-and-workshop-proposals-uall-2024-conference/](https://www.virustotal.com/gui/url/4a26f36503b57cac2b499add5ca196fa0e0dd8d3d3368a911478b6f436f67eb5) (Verdict: **0/96** malicious)
  * [https://uall.ac.uk/events/conference-2022](https://www.virustotal.com/gui/url/af2b4ea866df3551a48ecebf723a52a922aee96d56425891264eb58bd7bbbedb) (Verdict: **0/90** malicious)
  * [https://uall.ac.uk/eventsconferences/](https://www.virustotal.com/gui/url/6220260905ffd0d97d19e123af93e34a1738324b2976836789ad68d6ae9bdae7) (Verdict: **0/95** malicious)
  * [https://uall.ac.uk/events/](https://www.virustotal.com/gui/url/ff778fb6aedc8406ebf1b1301e5491c7b1db87a18befa1bd42b5bbfe8053954c) (Verdict: **0/90** malicious)
* **Institutional Pages:**
  * [https://uall.ac.uk/members/](https://www.virustotal.com/gui/url/f6bc45ccdf153b64188d222a46da87eacafd4122ea316aee54755c6711c30b1c) (Verdict: **0/97** malicious)
  * [https://uall.ac.uk/about/](https://www.virustotal.com/gui/url/fd774df5d517726960a2d399bb3419498b8855e1a521b5cc82223ce186c456c8) (Verdict: **0/90** malicious)

### Conclusion
All evaluated URLs host legitimate academic materials, event information, and organizational resources for higher education lifelong learning. There are no indications of unauthorized content injection, drive-by download vectors, or malicious redirections on any of these pages. Continued adherence to web application security best practices is recommended to maintain this security posture.

---

## Target (DOMAIN): [uall.ac.uk](https://www.virustotal.com/gui/domain/uall.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://uall.ac.uk/uall-scutrea-conference-2026/](https://www.virustotal.com/gui/url/d15b4cfe5ede674ade58a887e7f4b023ed7fcb13441d10503a6502522982360b) *(Verdict: 0/92 malicious)*
  - [https://uall.ac.uk/members/](https://www.virustotal.com/gui/url/f6bc45ccdf153b64188d222a46da87eacafd4122ea316aee54755c6711c30b1c) *(Verdict: 0/97 malicious)*
  - [https://uall.ac.uk/call-for-papers-and-workshop-proposals-uall-2024-conference/](https://www.virustotal.com/gui/url/4a26f36503b57cac2b499add5ca196fa0e0dd8d3d3368a911478b6f436f67eb5) *(Verdict: 0/96 malicious)*
  - [https://uall.ac.uk/eventsconferences/](https://www.virustotal.com/gui/url/6220260905ffd0d97d19e123af93e34a1738324b2976836789ad68d6ae9bdae7) *(Verdict: 0/95 malicious)*
  - [https://uall.ac.uk/events/conference-2022](https://www.virustotal.com/gui/url/af2b4ea866df3551a48ecebf723a52a922aee96d56425891264eb58bd7bbbedb) *(Verdict: 0/90 malicious)*
  - [https://uall.ac.uk/events/](https://www.virustotal.com/gui/url/ff778fb6aedc8406ebf1b1301e5491c7b1db87a18befa1bd42b5bbfe8053954c) *(Verdict: 0/90 malicious)*
  - [https://uall.ac.uk/about/](https://www.virustotal.com/gui/url/fd774df5d517726960a2d399bb3419498b8855e1a521b5cc82223ce186c456c8) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.108.95](https://www.virustotal.com/gui/ip-address/35.214.108.95) *(Date: 2023-10-29)*
  - [77.72.1.52](https://www.virustotal.com/gui/ip-address/77.72.1.52) *(Date: 2023-06-17)*
  - [77.72.2.14](https://www.virustotal.com/gui/ip-address/77.72.2.14) *(Date: 2019-10-02)*
  - [95.142.152.196](https://www.virustotal.com/gui/ip-address/95.142.152.196) *(Date: 2019-09-25)*
  - [91.208.99.14](https://www.virustotal.com/gui/ip-address/91.208.99.14) *(Date: 2015-08-08)*
- **Subdomains**:
  - [uall.ac.uk](https://www.virustotal.com/gui/domain/uall.ac.uk)
  - [webdisk.uall.ac.uk](https://www.virustotal.com/gui/domain/webdisk.uall.ac.uk)
  - [webmail.uall.ac.uk](https://www.virustotal.com/gui/domain/webmail.uall.ac.uk)
  - [cpcontacts.uall.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.uall.ac.uk)
  - [cpanel.uall.ac.uk](https://www.virustotal.com/gui/domain/cpanel.uall.ac.uk)
  - [mail.uall.ac.uk](https://www.virustotal.com/gui/domain/mail.uall.ac.uk)
  - [staging-frontend.uall.ac.uk](https://www.virustotal.com/gui/domain/staging-frontend.uall.ac.uk)
  - [staging.uall.ac.uk](https://www.virustotal.com/gui/domain/staging.uall.ac.uk)
  - [www.uall.ac.uk](https://www.virustotal.com/gui/domain/www.uall.ac.uk)
---