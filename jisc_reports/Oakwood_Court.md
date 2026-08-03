# GTI Analysis Report
Generated on: 2026-07-31 13:25:59


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT: THREAT INTELLIGENCE ASSESSMENT

**Target Domain:** [oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/oakwoodcourt.ac.uk)  
**Date of Assessment:** July 31, 2026  
**Assessment Verdict:** UNDETECTED / CLEAN  
**Overall Threat Severity:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain target [oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/oakwoodcourt.ac.uk). Telemetry aggregated across 91 security vendors confirms an overall assessment verdict of **UNDETECTED**, establishing zero indications of active malicious hosting, command-and-control (C2) activity, malware distribution, or compromised infrastructure.

The target infrastructure relies heavily on Cloudflare’s Content Delivery Network (CDN) and Web Application Firewall (WAF) services, as evidenced by active IP resolutions including [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1), [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1), and [172.67.184.195](https://www.virustotal.com/gui/ip-address/172.67.184.195). Subdomain enumeration identified standard cPanel/Webmail operational services (e.g., [cpanel.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/cpanel.oakwoodcourt.ac.uk), [webmail.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/webmail.oakwoodcourt.ac.uk)). While no threat actors or active malicious campaigns are currently associated with these endpoints, standard administrative and mail interfaces inherent to educational institutions represent primary targets for credential harvesting attacks.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal/GTI telemetry data:
* **Identified Threat Actors:** None attributed.
* **Active Campaigns:** None observed.

### Threat Landscape Context
Although no specific threat actors (e.g., Advanced Persistent Threats or opportunistic cybercrime groups) are linked to [oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/oakwoodcourt.ac.uk), educational institutions routinely face targeting from threat groups specializing in credential harvesting and Business Email Compromise (BEC). Key exposure vectors within the asset footprint include subdomains dedicated to remote access and email configuration, such as [webmail.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/webmail.oakwoodcourt.ac.uk), [autodiscover.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.oakwoodcourt.ac.uk), and administrative interfaces like [cpanel.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/cpanel.oakwoodcourt.ac.uk).

---

## III. Actionable Summary

To maintain the current clean security posture and mitigate potential attack surface exposure, security teams should implement the following prioritized remediation and defensive strategies:

### Prioritized Remediation & Attack Surface Hardening
1. **Administrative Access Controls:** Restrict access to control panel services such as [cpanel.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/cpanel.oakwoodcourt.ac.uk) and web management services ([webdisk.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/webdisk.oakwoodcourt.ac.uk), [ftp.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/ftp.oakwoodcourt.ac.uk)) behind multi-factor authentication (MFA) and IP whitelisting.
2. **Email Security Enforcement:** Ensure robust SPF, DKIM, and DMARC (`p=reject`) policies are enforced for [mail.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/mail.oakwoodcourt.ac.uk) to block domain spoofing.
3. **CDN/WAF Rule Tuning:** Maintain active Cloudflare proxying across all web endpoints, ensuring legacy infrastructure such as [209.124.66.19](https://www.virustotal.com/gui/ip-address/209.124.66.19) and [31.193.5.101](https://www.virustotal.com/gui/ip-address/31.193.5.101) is fully decommissioned.

### Draft YARA Rule
The following YARA rule is drafted for proactive threat hunting to identify potential credential harvesting kits or malicious pages targeting the domain's webmail and administrative portals:

```yara
rule Hunt_OakwoodCourt_Phishing_Kit {
    meta:
        description = "Detects phishing templates or malicious artifacts referencing Oakwood Court web portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain = "oakwoodcourt.ac.uk" ascii wide nocase
        $str_cpanel = "cpanel.oakwoodcourt.ac.uk" ascii wide nocase
        $str_webmail = "webmail.oakwoodcourt.ac.uk" ascii wide nocase
        $phish_pattern1 = "login_form" ascii wide nocase
        $phish_pattern2 = "passwd" ascii wide nocase
    condition:
        $domain and (any of ($str_*)) and (1 of ($phish_pattern*))
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified in current dataset.
* **Malicious Domains:** None identified in current dataset.
* **Infrastructure Note:** Do **NOT** block Cloudflare IPs ([104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1), [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1), [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1), [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1), [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1), [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1), [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1), [104.21.84.17](https://www.virustotal.com/gui/ip-address/104.21.84.17), [172.67.184.195](https://www.virustotal.com/gui/ip-address/172.67.184.195)) at the network layer, as these are shared CDN nodes.

---

## IV. Key Threats Identified

A breakdown of analyzed assets by threat severity indicates an absence of critical security risks:

### Critical Severity Threats
* *No critical file hashes, malware samples, or malicious C2 channels were identified.*

### High Severity Threats
* *No high-severity threats detected.*

### Medium / Low Severity (Attack Surface Exposure)
While no malicious indicators exist, subdomains revealed during infrastructure analysis represent potential exposure vectors requiring standard administrative oversight:
* [cpanel.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/cpanel.oakwoodcourt.ac.uk): Management portal exposure.
* [webmail.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/webmail.oakwoodcourt.ac.uk): Webmail access interface.
* [ftp.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/ftp.oakwoodcourt.ac.uk): File Transfer Protocol endpoint.
* [webdisk.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/webdisk.oakwoodcourt.ac.uk): WebDisk storage service.

---

## V. Undetected/Benign Observations

All associated URLs and domain resources submitted to security vendors returned 100% clean detection ratios, confirming legitimate operational status.

### Benign Web Endpoints Analyzed
* **Primary Domain Target:** [oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/oakwoodcourt.ac.uk) — Verdict: **0/91** malicious detections.
* **Main Portal URLs:**
  * [https://oakwoodcourt.ac.uk/](https://www.virustotal.com/gui/url/26b93c9698677e68913b9ab20125f8a0001fa8d2a1e534749def30dc5d0d0f73) — Verdict: **0/95**
  * [https://www.oakwoodcourt.ac.uk/](https://www.virustotal.com/gui/url/29e7cdbdf3694d3da33780dba73db052fd14318993e81a523732ec00e06a99b6) — Verdict: **0/94**
  * [http://www.oakwoodcourt.ac.uk/](https://www.virustotal.com/gui/url/0815b61ef401168f7c207a951a31bb85668ea235cb5aa31c9dfd6b817a00769b) — Verdict: **0/92**
  * [http://oakwoodcourt.ac.uk/](https://www.virustotal.com/gui/url/a831b3bf86c3b041ae3ce69e7f1c5ddcb6cc81a480b6ed309619270d074c17ce) — Verdict: **0/79**
* **Sub-Pages:**
  * [https://oakwoodcourt.ac.uk/yate/](https://www.virustotal.com/gui/url/7a9774dab84f2e304c034af1de5c3fdbed247fce5b9efd13a9ba99cf3ae1c348) — Verdict: **0/89**
  * [https://oakwoodcourt.ac.uk/college-governance.html](https://www.virustotal.com/gui/url/de5815d923aeef5652a3414c8ce2dd2bd5d2969d13134e56a1872cb33b4868d0) — Verdict: **0/88**
  * [https://oakwoodcourt.ac.uk/policies.html](https://www.virustotal.com/gui/url/6ba58fbee1078c908ca3df8d12645de00a13236b21de8cfce3b491801327623c) — Verdict: **0/83**

### Identified Infrastructure & Subdomains
The domain routes traffic through standard Cloudflare infrastructure and maintains typical hosting subdomains:
* **Active Cloudflare Anycast IPs:** [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1), [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1), [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1), [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1), [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1), [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1), [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1), [104.21.84.17](https://www.virustotal.com/gui/ip-address/104.21.84.17), and [172.67.184.195](https://www.virustotal.com/gui/ip-address/172.67.184.195).
* **Historical IP Resolutions:** [209.124.66.19](https://www.virustotal.com/gui/ip-address/209.124.66.19) (2019) and [31.193.5.101](https://www.virustotal.com/gui/ip-address/31.193.5.101) (2015).
* **Enumerated Subdomains:**
  * [www.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/www.oakwoodcourt.ac.uk)
  * [mail.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/mail.oakwoodcourt.ac.uk)
  * [autoconfig.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.oakwoodcourt.ac.uk)
  * [autodiscover.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.oakwoodcourt.ac.uk)
  * [cpcontacts.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.oakwoodcourt.ac.uk)
  * [cpcalendars.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.oakwoodcourt.ac.uk)

**Conclusion:** The asset [oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/oakwoodcourt.ac.uk) displays no active indicators of compromise (IOCs) and poses a minimal current risk level to network defenders.

---

## Target (DOMAIN): [oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/oakwoodcourt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.oakwoodcourt.ac.uk/](https://www.virustotal.com/gui/url/0815b61ef401168f7c207a951a31bb85668ea235cb5aa31c9dfd6b817a00769b) *(Verdict: 0/92 malicious)*
  - [https://www.oakwoodcourt.ac.uk/](https://www.virustotal.com/gui/url/29e7cdbdf3694d3da33780dba73db052fd14318993e81a523732ec00e06a99b6) *(Verdict: 0/94 malicious)*
  - [https://oakwoodcourt.ac.uk/yate/](https://www.virustotal.com/gui/url/7a9774dab84f2e304c034af1de5c3fdbed247fce5b9efd13a9ba99cf3ae1c348) *(Verdict: 0/89 malicious)*
  - [https://oakwoodcourt.ac.uk/college-governance.html](https://www.virustotal.com/gui/url/de5815d923aeef5652a3414c8ce2dd2bd5d2969d13134e56a1872cb33b4868d0) *(Verdict: 0/88 malicious)*
  - [https://oakwoodcourt.ac.uk/](https://www.virustotal.com/gui/url/26b93c9698677e68913b9ab20125f8a0001fa8d2a1e534749def30dc5d0d0f73) *(Verdict: 0/95 malicious)*
  - [https://oakwoodcourt.ac.uk/policies.html](https://www.virustotal.com/gui/url/6ba58fbee1078c908ca3df8d12645de00a13236b21de8cfce3b491801327623c) *(Verdict: 0/83 malicious)*
  - [http://oakwoodcourt.ac.uk/](https://www.virustotal.com/gui/url/a831b3bf86c3b041ae3ce69e7f1c5ddcb6cc81a480b6ed309619270d074c17ce) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2025-03-27)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-03-27)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-03-27)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2025-03-27)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-03-27)*
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-03-27)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-03-27)*
  - [104.21.84.17](https://www.virustotal.com/gui/ip-address/104.21.84.17) *(Date: 2024-08-18)*
  - [172.67.184.195](https://www.virustotal.com/gui/ip-address/172.67.184.195) *(Date: 2024-08-18)*
  - [209.124.66.19](https://www.virustotal.com/gui/ip-address/209.124.66.19) *(Date: 2019-10-16)*
  - [31.193.5.101](https://www.virustotal.com/gui/ip-address/31.193.5.101) *(Date: 2015-08-07)*
- **Subdomains**:
  - [autoconfig.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.oakwoodcourt.ac.uk)
  - [ftp.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/ftp.oakwoodcourt.ac.uk)
  - [webmail.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/webmail.oakwoodcourt.ac.uk)
  - [autodiscover.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.oakwoodcourt.ac.uk)
  - [cpcontacts.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.oakwoodcourt.ac.uk)
  - [cpcalendars.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.oakwoodcourt.ac.uk)
  - [webdisk.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/webdisk.oakwoodcourt.ac.uk)
  - [mail.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/mail.oakwoodcourt.ac.uk)
  - [cpanel.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/cpanel.oakwoodcourt.ac.uk)
  - [www.oakwoodcourt.ac.uk](https://www.virustotal.com/gui/domain/www.oakwoodcourt.ac.uk)
---