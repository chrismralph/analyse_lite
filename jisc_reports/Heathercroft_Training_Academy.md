# GTI Analysis Report
Generated on: 2026-07-31 13:08:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Assessment for hts.ac.uk

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  
**Target Assessed:** [hts.ac.uk](https://www.virustotal.com/gui/domain/hts.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [hts.ac.uk](https://www.virustotal.com/gui/domain/hts.ac.uk), an academic domain associated with Heathercroft Training Services in the United Kingdom. Based on multi-engine telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI), the domain currently holds an overall verdict of **UNDETECTED** with **0 out of 91 security vendors** flagging it as malicious, resulting in an assigned threat severity of **NONE**.

The associated web pages, subdomains, and historical IP resolutions display characteristics of standard educational and hosting infrastructure without evidence of current compromise, active malware staging, or credential harvesting operations. Analysis of communicating infrastructure reveals routine cPanel-managed web hosting features, standard mail server records (`autodiscover`, `mail`), remote connectivity services, and legitimate UK vocational training course offerings. While educational domains (`.ac.uk`) represent high-value targets for threat actors seeking domain-reputation abuse, no active malicious indicators, malware payloads, or malicious communications were identified in this telemetry dataset.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis
* **Identified Threat Actors:** **None**
* **Identified Active Campaigns:** **None**

### Threat Intelligence Context
Although no specific Threat Actors or Campaigns were identified in relation to [hts.ac.uk](https://www.virustotal.com/gui/domain/hts.ac.uk), educational institutional domains ending in `.ac.uk` are frequently targeted in broader cybersecurity threat models. Common threat vectors affecting similar academic hosting environments include:
1. **Subdomain Hijacking & Takeover:** Unmonitored subdomains (e.g., legacy services or cPanel administrative interfaces) can become exposed to takeover if DNS records point to unallocated third-party resources.
2. **Credential Harvesting via cPanel:** Administrative panels such as [cpanel.hts.ac.uk](https://www.virustotal.com/gui/domain/cpanel.hts.ac.uk) and webmail endpoints like [mail.hts.ac.uk](https://www.virustotal.com/gui/domain/mail.hts.ac.uk) are routinely targeted via automated brute-force attacks or targeted spear-phishing campaigns to gain unauthorized access to institutional networks.
3. **Reputation Hijacking:** Compromised legitimate academic infrastructure is often leveraged by cybercrime groups to host phishing landing pages or distribute malicious attachments, bypassing traditional secure email gateway (SEG) filters due to favorable domain reputation.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Administrative Access Protection:** Enforce Multi-Factor Authentication (MFA) and IP restriction policies on administrative and portal subdomains, specifically [cpanel.hts.ac.uk](https://www.virustotal.com/gui/domain/cpanel.hts.ac.uk), [webdisk.hts.ac.uk](https://www.virustotal.com/gui/domain/webdisk.hts.ac.uk), and [remote.hts.ac.uk](https://www.virustotal.com/gui/domain/remote.hts.ac.uk).
2. **DNS & Email Authentication Hygiene:** Ensure robust SPF, DKIM, and DMARC enforcement policies (`p=reject`) are configured for [hts.ac.uk](https://www.virustotal.com/gui/domain/hts.ac.uk) and its mail subdomains ([mail.hts.ac.uk](https://www.virustotal.com/gui/domain/mail.hts.ac.uk), [autodiscover.hts.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hts.ac.uk)) to prevent email spoofing.
3. **Subdomain Audit:** Regularly audit active subdomains, ensuring internal default entries like [localhost.hts.ac.uk](https://www.virustotal.com/gui/domain/localhost.hts.ac.uk) are not exposed externally or misconfigured.

### Proactive Detection Rules (YARA Syntax)
The following YARA rule is provided as a proactive threat hunting rule designed to detect potential credential harvesting templates or phishing kits attempting to mimic academic cPanel login portals:

```yara
rule Hunting_Academic_cPanel_Phishing_Harvester {
    meta:
        description = "Proactive hunt rule to identify generic cPanel and Webmail credential harvesting templates targeting academic infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $s1 = "cPanel Login" ascii wide nocase
        $s2 = "Webmail Login" ascii wide nocase
        $s3 = "autodiscover" ascii wide nocase
        $p1 = "action=\"login.php\"" ascii wide nocase
        $p2 = "type=\"password\"" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D or all of ($s*) or ($p1 and $p2)
}
```

### Network Blocklist Candidates
* **Malicious IPs:** **None.** Neither [62.182.20.35](https://www.virustotal.com/gui/ip-address/62.182.20.35) nor [77.72.204.220](https://www.virustotal.com/gui/ip-address/77.72.204.220) show active threat flags.
* **Malicious Domains:** **None.** Blocking [hts.ac.uk](https://www.virustotal.com/gui/domain/hts.ac.uk) or its subdomains is **NOT recommended**, as it represents legitimate academic infrastructure.

---

## IV. Key Threats Identified

### Severity Level Breakdown

| Severity | Count | Threat Description / Indicators |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | No critical threat indicators identified. |
| **HIGH** | 0 | No high severity malicious files or communications identified. |
| **MEDIUM** | 0 | No medium risk indicators identified. |
| **LOW** | 0 | No low severity suspicious anomalies identified. |
| **NONE / BENIGN** | All | All assessed domains, URLs, and IP resolutions tested clean (0 vendor detections). |

### Detailed Analysis
No malicious files, samples, or payloads were observed communicating with [hts.ac.uk](https://www.virustotal.com/gui/domain/hts.ac.uk). The target domain exhibits a clean operational history across all evaluated security vendors.

---

## V. Undetected / Benign Observations

### 1. Evaluated Communicating URLs
All evaluated HTTP/HTTPS endpoints under [hts.ac.uk](https://www.virustotal.com/gui/domain/hts.ac.uk) returned clear benign verdicts (0 detections across vendor engines). These endpoints reflect legitimate vocational education and training site pages:

* [https://hts.ac.uk/](https://www.virustotal.com/gui/url/97a183420eae5b927a4e645cf4cb60695d93662ad2a0757de36a66e68fe32cb0) *(Verdict: 0/90 malicious)* - Main landing page.
* [http://hts.ac.uk/](https://www.virustotal.com/gui/url/6ee5ba926abf5d706cf85f14dcbc7bd0c9ddfccd06cce74414973e29b0230691) *(Verdict: 0/95 malicious)* - HTTP entry point / redirect.
* [https://hts.ac.uk/about/](https://www.virustotal.com/gui/url/ca168656bc165f0dcfab6f82c882d00248f9844e030693e7a8097034bed81c2d) *(Verdict: 0/96 malicious)* - Institutional background information.
* [https://hts.ac.uk/about/testimonials/](https://www.virustotal.com/gui/url/bb487015b798ab7e3dfd1f3630aa5920ae98d137d190f956be6e8b61ea940a16) *(Verdict: 0/92 malicious)* - Institutional testimonials.
* [https://hts.ac.uk/level-3-early-years-educator/](https://www.virustotal.com/gui/url/fddcc183b230d3525645a364f142a448842fa18f6f85aa96ad14a7d0bf98bb30) *(Verdict: 0/90 malicious)* - Course page for Early Years Educator Level 3.
* [https://hts.ac.uk/level-4-children-young-people-and-families-practitioner/](https://www.virustotal.com/gui/url/233cdc1f286998cd6e23e7aabd47b27ecc6b3b6a33bb73f06ec2aad2452a6ee4) *(Verdict: 0/96 malicious)* - Course page for Practitioner Level 4.

### 2. Subdomain Structure Analysis
The observed subdomains align with standard cPanel hosting infrastructure and routine enterprise web/mail services:
* Core Web & Branding: [www.hts.ac.uk](https://www.virustotal.com/gui/domain/www.hts.ac.uk), [heathercroft.hts.ac.uk](https://www.virustotal.com/gui/domain/heathercroft.hts.ac.uk)
* Administrative & Storage Services: [cpanel.hts.ac.uk](https://www.virustotal.com/gui/domain/cpanel.hts.ac.uk), [webdisk.hts.ac.uk](https://www.virustotal.com/gui/domain/webdisk.hts.ac.uk), [remote.hts.ac.uk](https://www.virustotal.com/gui/domain/remote.hts.ac.uk)
* Mail & Calendar Services: [mail.hts.ac.uk](https://www.virustotal.com/gui/domain/mail.hts.ac.uk), [autodiscover.hts.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hts.ac.uk), [cpcalendars.hts.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.hts.ac.uk), [cpcontacts.hts.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.hts.ac.uk)
* Local Loopback / Default Record: [localhost.hts.ac.uk](https://www.virustotal.com/gui/domain/localhost.hts.ac.uk)

### 3. IP Resolution History
Historical DNS resolutions indicate routine hosting migration without association to known malicious infrastructure or command-and-control (C2) servers:
* [62.182.20.35](https://www.virustotal.com/gui/ip-address/62.182.20.35) *(Recorded: July 26, 2021)*
* [77.72.204.220](https://www.virustotal.com/gui/ip-address/77.72.204.220) *(Recorded: November 19, 2019)*

---

## Target (DOMAIN): [hts.ac.uk](https://www.virustotal.com/gui/domain/hts.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hts.ac.uk/level-4-children-young-people-and-families-practitioner/](https://www.virustotal.com/gui/url/233cdc1f286998cd6e23e7aabd47b27ecc6b3b6a33bb73f06ec2aad2452a6ee4) *(Verdict: 0/96 malicious)*
  - [https://hts.ac.uk/about/](https://www.virustotal.com/gui/url/ca168656bc165f0dcfab6f82c882d00248f9844e030693e7a8097034bed81c2d) *(Verdict: 0/96 malicious)*
  - [https://hts.ac.uk/level-3-early-years-educator/](https://www.virustotal.com/gui/url/fddcc183b230d3525645a364f142a448842fa18f6f85aa96ad14a7d0bf98bb30) *(Verdict: 0/90 malicious)*
  - [https://hts.ac.uk/](https://www.virustotal.com/gui/url/97a183420eae5b927a4e645cf4cb60695d93662ad2a0757de36a66e68fe32cb0) *(Verdict: 0/90 malicious)*
  - [http://hts.ac.uk/](https://www.virustotal.com/gui/url/6ee5ba926abf5d706cf85f14dcbc7bd0c9ddfccd06cce74414973e29b0230691) *(Verdict: 0/95 malicious)*
  - [https://hts.ac.uk/about/testimonials/](https://www.virustotal.com/gui/url/bb487015b798ab7e3dfd1f3630aa5920ae98d137d190f956be6e8b61ea940a16) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [62.182.20.35](https://www.virustotal.com/gui/ip-address/62.182.20.35) *(Date: 2021-07-26)*
  - [77.72.204.220](https://www.virustotal.com/gui/ip-address/77.72.204.220) *(Date: 2019-11-19)*
- **Subdomains**:
  - [remote.hts.ac.uk](https://www.virustotal.com/gui/domain/remote.hts.ac.uk)
  - [hts.ac.uk](https://www.virustotal.com/gui/domain/hts.ac.uk)
  - [heathercroft.hts.ac.uk](https://www.virustotal.com/gui/domain/heathercroft.hts.ac.uk)
  - [cpcontacts.hts.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.hts.ac.uk)
  - [localhost.hts.ac.uk](https://www.virustotal.com/gui/domain/localhost.hts.ac.uk)
  - [autodiscover.hts.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hts.ac.uk)
  - [cpcalendars.hts.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.hts.ac.uk)
  - [mail.hts.ac.uk](https://www.virustotal.com/gui/domain/mail.hts.ac.uk)
  - [cpanel.hts.ac.uk](https://www.virustotal.com/gui/domain/cpanel.hts.ac.uk)
  - [webdisk.hts.ac.uk](https://www.virustotal.com/gui/domain/webdisk.hts.ac.uk)
  - [www.hts.ac.uk](https://www.virustotal.com/gui/domain/www.hts.ac.uk)
---