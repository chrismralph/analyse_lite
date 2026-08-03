# GTI Analysis Report
Generated on: 2026-07-31 13:05:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `face.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  
**Target Domain:** [face.ac.uk](https://www.virustotal.com/gui/domain/face.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the domain [face.ac.uk](https://www.virustotal.com/gui/domain/face.ac.uk) using aggregated Global Threat Intelligence (GTI) and VirusTotal telemetry. Based on structural analysis, IP resolution history, associated subdomains, and URL telemetry, the overall risk assessment for [face.ac.uk](https://www.virustotal.com/gui/domain/face.ac.uk) is **UNDETECTED** with a threat severity of **NONE**. Across 91 independent security vendors, zero engines have flagged the target domain as malicious or suspicious.

The domain belongs to an academic body operating under the UK `.ac.uk` top-level domain (specifically associated with access, higher education research, and educational forums). Telemetry across 14 associated URLs confirms standard web content, including WordPress framework installations, PDF publication hosting, conference portals, and login pages—none of which exhibit indicators of compromise (IOCs), malicious redirects, or web-shell deployment. Historical IP resolutions ([85.118.233.233](https://www.virustotal.com/gui/ip-address/85.118.233.233), [91.232.125.142](https://www.virustotal.com/gui/ip-address/91.232.125.142), [95.215.224.20](https://www.virustotal.com/gui/ip-address/95.215.224.20)) reflect typical cloud or shared hosting migrations over time. While the domain currently presents no active threat, continuous monitoring of exposed management services (e.g., cPanel, Webmail, and administrative login paths) is recommended to maintain defensive posture.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence feeds, vendor consensus, and payload analysis, **no Threat Actors or tracked Threat Campaigns** are linked to [face.ac.uk](https://www.virustotal.com/gui/domain/face.ac.uk) or its subdomains.

* **Attribution & APT Activity:** There is no evidence connecting this infrastructure to known Advanced Persistent Threat (APT) groups, cybercrime syndicates, or active phishing operations.
* **Campaign Identification:** No malware distribution or credential-harvesting campaigns have been detected traversing [face.ac.uk](https://www.virustotal.com/gui/domain/face.ac.uk), [old.face.ac.uk](https://www.virustotal.com/gui/domain/old.face.ac.uk), or any related hosting nodes.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations
Although no immediate threat exists, organizational security hygiene requires maintaining defensive standards on exposed subdomains and CMS management interfaces:

1. **Secure Administrative Subdomains:** Restrict access to cPanel and administrative infrastructure such as [cpanel.face.ac.uk](https://www.virustotal.com/gui/domain/cpanel.face.ac.uk), [webdisk.face.ac.uk](https://www.virustotal.com/gui/domain/webdisk.face.ac.uk), and [ftp.face.ac.uk](https://www.virustotal.com/gui/domain/ftp.face.ac.uk) via IP whitelisting or VPN access.
2. **Decommission Legacy Assets:** Evaluate legacy host endpoints such as [old.face.ac.uk](https://www.virustotal.com/gui/domain/old.face.ac.uk) and [https://www.old.face.ac.uk/](https://www.virustotal.com/gui/url/d70b0a74c91dc25d25c5ef214920c034e54d471222eb3aa5c6f15d3cad422017) to prevent sub-domain takeovers or unpatched CMS vulnerabilities.
3. **Protect Login Gateways:** Enforce Multi-Factor Authentication (MFA) and rate-limiting on authentication paths such as [https://face.ac.uk/login-page/](https://www.virustotal.com/gui/url/d32e6f8ff163ce8492ba9c571b5a29ca404617b3134aea11e7ab42bfd36893bd).

### Detection Rules (YARA)
Because no active malicious binaries or file hashes were identified in the telemetry data, the following proactive YARA rule is provided to detect potential web-shell uploads targeting WordPress environments (`wp-content/uploads/`) on educational domains:

```yara
rule Web_Generic_CMS_Upload_Hunting {
    meta:
        description = "Proactive detection for obfuscated PHP web-shells uploaded into public CMS upload paths"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(" ascii lower
        $base64_decode = "base64_decode(" ascii lower
        $gzinflate = "gzinflate(" ascii lower
        $system = "system(" ascii lower
        $passthru = "passthru(" ascii lower
        $exec = "shell_exec(" ascii lower
    condition:
        $php_tag and ($eval or $base64_decode or $gzinflate) and 1 of ($system, $passthru, $exec)
}
```

### Network Blocklist Candidates
* **Malicious IPs & Domains:** None. All identified domain infrastructure and historical IPs currently demonstrate benign scores (0 malicious detections across security providers).
* **Infrastructure Monitoring List:** The following infrastructure assets should be monitored (not blocked) for abnormal behavior:
  * Domain: [face.ac.uk](https://www.virustotal.com/gui/domain/face.ac.uk)
  * Historical IPs: [85.118.233.233](https://www.virustotal.com/gui/ip-address/85.118.233.233), [91.232.125.142](https://www.virustotal.com/gui/ip-address/91.232.125.142), [95.215.224.20](https://www.virustotal.com/gui/ip-address/95.215.224.20)

---

## IV. Key Threats Identified

Threat analysis categorizes observed infrastructure into standard risk tiers.

### Critical Risk Threats
* *None identified.*

### High Risk Threats
* *None identified.*

### Medium Risk Threats
* *None identified.*

### Low Risk / Informational Findings
* **Target Domain Evaluation:** [face.ac.uk](https://www.virustotal.com/gui/domain/face.ac.uk)  
  * **Verdict:** 0/91 Security Vendors Flagged.  
  * **Risk Rating:** Informational / Benign.  
  * **Details:** Zero security vendors report malicious activity across primary or secondary endpoints.
* **Exposed Administrative Subdomains:**  
  * [cpanel.face.ac.uk](https://www.virustotal.com/gui/domain/cpanel.face.ac.uk)  
  * [webdisk.face.ac.uk](https://www.virustotal.com/gui/domain/webdisk.face.ac.uk)  
  * [webmail.face.ac.uk](https://www.virustotal.com/gui/domain/webmail.face.ac.uk)  
  * [ftp.face.ac.uk](https://www.virustotal.com/gui/domain/ftp.face.ac.uk)  
  * **Risk Rating:** Informational. Exposure of control interfaces increases the attack surface for password spraying or brute-force attacks if left unmonitored.

---

## V. Undetected/Benign Observations

Analysis of all submitted URLs, document objects, subdomains, and historical network routing indicates clean, operational web assets.

### Associated Web Endpoints & Verdicts
All tested URLs returned clean verdicts across scanning engines:
* Main Sites: [https://face.ac.uk/](https://www.virustotal.com/gui/url/1c11c3e33d211fd4ea0d76fd61427b52dcb0fdda262155e6321949d5b5eef86f) (0/92), [http://face.ac.uk/](https://www.virustotal.com/gui/url/e6eb60c90b4d641393a4da835b26b782c00ef3b98d598b5a2a02d6e8d612a20a) (0/92), [https://www.face.ac.uk](https://www.virustotal.com/gui/domain/www.face.ac.uk)
* Legacy Mirror: [https://www.old.face.ac.uk/](https://www.virustotal.com/gui/url/d70b0a74c91dc25d25c5ef214920c034e54d471222eb3aa5c6f15d3cad422017) (0/98)
* Hosted Document: [https://face.ac.uk/wp-content/uploads/2023/10/Times-they-are-changing-evaluating-interventions-in-a-new-era.pdf](https://www.virustotal.com/gui/url/4c52864b8a20e801a02b42652ce28e081299138a97ce272bcc608b2e248f65d2) (0/97) — Valid academic paper publication.
* Educational Articles & Research Posts:
  * [https://face.ac.uk/what-do-students-think-about-contextual-admissions/](https://www.virustotal.com/gui/url/b223c65752c882e517fb25a57ab101f44c5246021755a5ef8d123388bd2f7099) (0/97)
  * [https://face.ac.uk/about-us/](https://www.virustotal.com/gui/url/d64687e6b42251e9deddca0a6143882e25fe371897cd58b454c7fa25efa3c095) (0/97)
  * [https://face.ac.uk/how-will-taso-transform-access-and-student-outcomes-in-higher-education/](https://www.virustotal.com/gui/url/02c0ed8fff87334b7fa1017be3d9bdfa32a941a66284dd434762112c2a805ef6) (0/96)
  * [https://face.ac.uk/pioneering-the-path/](https://www.virustotal.com/gui/url/bbea1ca9e926d165efb14fea02a720e834b84c16c016f30c7fb9881eba64eddb) (0/96)
  * [https://face.ac.uk/blog-post/face-2023-a-time-for-energic-thoughtful-refletion-and-collaboration/](https://www.virustotal.com/gui/url/9c11ddb636bbb18c22575d9bde271442d3c80c079cdb9f97644e7f984fc41b19) (0/95)
  * [https://face.ac.uk/events/](https://www.virustotal.com/gui/url/a5a15e79141ce9aa2e4db0dad31d3f80cd49ca6c59eb885871f10ce51bd529a1) (0/95)
  * [https://face.ac.uk/access-game-changers-the-potential-of-fe-colleges/](https://www.virustotal.com/gui/url/4a7b42cfc86efb81fdbc392a8181997eaf3daa7848f746eca061626551a1ad9f) (0/90)
  * [https://face.ac.uk/what-is-the-impact-of-an-access-programme/](https://www.virustotal.com/gui/url/8350d25b09c9c87c0b657f1e094a801abee7eb99426487073ea8dfc76f135900) (0/89)
  * [https://face.ac.uk/are-universities-doing-enough-to-attract-learners-over-the-age-of-60/](https://www.virustotal.com/gui/url/3f67b09934e771cd92b50c6060ade086e4f85819f1ffa1a41a39d8e19da42549) (0/90)
  * [https://face.ac.uk/login-page/](https://www.virustotal.com/gui/url/d32e6f8ff163ce8492ba9c571b5a29ca404617b3134aea11e7ab42bfd36893bd) (0/90)

### Subdomain Infrastructure Analysis
The following subdomains are associated with standard host features (cPanel hosting, email services, conferencing, and auto-discovery protocols):
* Core Domain: [face.ac.uk](https://www.virustotal.com/gui/domain/face.ac.uk)
* Legacy Web Host: [old.face.ac.uk](https://www.virustotal.com/gui/domain/old.face.ac.uk)
* Mail and Service Connectors: [mail.face.ac.uk](https://www.virustotal.com/gui/domain/mail.face.ac.uk), [autodiscover.face.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.face.ac.uk), [cpcontacts.face.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.face.ac.uk), [cpcalendars.face.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.face.ac.uk)
* Conference Portal: [conference.face.ac.uk](https://www.virustotal.com/gui/domain/conference.face.ac.uk)

### Historical IP Resolution Analysis
The target domain has historically resolved to three main IP addresses:
1. [85.118.233.233](https://www.virustotal.com/gui/ip-address/85.118.233.233) (Resolved: June 26, 2023) — Current/Recent web hosting node.
2. [91.232.125.142](https://www.virustotal.com/gui/ip-address/91.232.125.142) (Resolved: April 14, 2022) — Previous hosting node.
3. [95.215.224.20](https://www.virustotal.com/gui/ip-address/95.215.224.20) (Resolved: November 30, 2019) — Historical infrastructure asset.

None of these historical IPs carry active malicious reputation scores or are associated with known command-and-control (C2) servers in current telemetry.

---

## Target (DOMAIN): [face.ac.uk](https://www.virustotal.com/gui/domain/face.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://face.ac.uk/](https://www.virustotal.com/gui/url/1c11c3e33d211fd4ea0d76fd61427b52dcb0fdda262155e6321949d5b5eef86f) *(Verdict: 0/92 malicious)*
  - [http://face.ac.uk/](https://www.virustotal.com/gui/url/e6eb60c90b4d641393a4da835b26b782c00ef3b98d598b5a2a02d6e8d612a20a) *(Verdict: 0/92 malicious)*
  - [https://www.old.face.ac.uk/](https://www.virustotal.com/gui/url/d70b0a74c91dc25d25c5ef214920c034e54d471222eb3aa5c6f15d3cad422017) *(Verdict: 0/98 malicious)*
  - [https://face.ac.uk/what-do-students-think-about-contextual-admissions/](https://www.virustotal.com/gui/url/b223c65752c882e517fb25a57ab101f44c5246021755a5ef8d123388bd2f7099) *(Verdict: 0/97 malicious)*
  - [https://face.ac.uk/wp-content/uploads/2023/10/Times-they-are-changing-evaluating-interventions-in-a-new-era.pdf](https://www.virustotal.com/gui/url/4c52864b8a20e801a02b42652ce28e081299138a97ce272bcc608b2e248f65d2) *(Verdict: 0/97 malicious)*
  - [https://face.ac.uk/about-us/](https://www.virustotal.com/gui/url/d64687e6b42251e9deddca0a6143882e25fe371897cd58b454c7fa25efa3c095) *(Verdict: 0/97 malicious)*
  - [https://face.ac.uk/how-will-taso-transform-access-and-student-outcomes-in-higher-education/](https://www.virustotal.com/gui/url/02c0ed8fff87334b7fa1017be3d9bdfa32a941a66284dd434762112c2a805ef6) *(Verdict: 0/96 malicious)*
  - [https://face.ac.uk/pioneering-the-path/](https://www.virustotal.com/gui/url/bbea1ca9e926d165efb14fea02a720e834b84c16c016f30c7fb9881eba64eddb) *(Verdict: 0/96 malicious)*
  - [https://face.ac.uk/blog-post/face-2023-a-time-for-energic-thoughtful-refletion-and-collaboration/](https://www.virustotal.com/gui/url/9c11ddb636bbb18c22575d9bde271442d3c80c079cdb9f97644e7f984fc41b19) *(Verdict: 0/95 malicious)*
  - [https://face.ac.uk/events/](https://www.virustotal.com/gui/url/a5a15e79141ce9aa2e4db0dad31d3f80cd49ca6c59eb885871f10ce51bd529a1) *(Verdict: 0/95 malicious)*
  - [https://face.ac.uk/access-game-changers-the-potential-of-fe-colleges/](https://www.virustotal.com/gui/url/4a7b42cfc86efb81fdbc392a8181997eaf3daa7848f746eca061626551a1ad9f) *(Verdict: 0/90 malicious)*
  - [https://face.ac.uk/what-is-the-impact-of-an-access-programme/](https://www.virustotal.com/gui/url/8350d25b09c9c87c0b657f1e094a801abee7eb99426487073ea8dfc76f135900) *(Verdict: 0/89 malicious)*
  - [https://face.ac.uk/are-universities-doing-enough-to-attract-learners-over-the-age-of-60/](https://www.virustotal.com/gui/url/3f67b09934e771cd92b50c6060ade086e4f85819f1ffa1a41a39d8e19da42549) *(Verdict: 0/90 malicious)*
  - [https://face.ac.uk/login-page/](https://www.virustotal.com/gui/url/d32e6f8ff163ce8492ba9c571b5a29ca404617b3134aea11e7ab42bfd36893bd) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [85.118.233.233](https://www.virustotal.com/gui/ip-address/85.118.233.233) *(Date: 2023-06-26)*
  - [91.232.125.142](https://www.virustotal.com/gui/ip-address/91.232.125.142) *(Date: 2022-04-14)*
  - [95.215.224.20](https://www.virustotal.com/gui/ip-address/95.215.224.20) *(Date: 2019-11-30)*
- **Subdomains**:
  - [face.ac.uk](https://www.virustotal.com/gui/domain/face.ac.uk)
  - [old.face.ac.uk](https://www.virustotal.com/gui/domain/old.face.ac.uk)
  - [ftp.face.ac.uk](https://www.virustotal.com/gui/domain/ftp.face.ac.uk)
  - [cpcontacts.face.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.face.ac.uk)
  - [cpcalendars.face.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.face.ac.uk)
  - [cpanel.face.ac.uk](https://www.virustotal.com/gui/domain/cpanel.face.ac.uk)
  - [webdisk.face.ac.uk](https://www.virustotal.com/gui/domain/webdisk.face.ac.uk)
  - [webmail.face.ac.uk](https://www.virustotal.com/gui/domain/webmail.face.ac.uk)
  - [mail.face.ac.uk](https://www.virustotal.com/gui/domain/mail.face.ac.uk)
  - [www.face.ac.uk](https://www.virustotal.com/gui/domain/www.face.ac.uk)
  - [autodiscover.face.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.face.ac.uk)
  - [conference.face.ac.uk](https://www.virustotal.com/gui/domain/conference.face.ac.uk)
---