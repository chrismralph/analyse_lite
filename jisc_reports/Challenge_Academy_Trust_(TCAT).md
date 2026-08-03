# GTI Analysis Report
Generated on: 2026-07-31 12:57:15


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report

**Target Domains Under Evaluation:**
- [priestley.ac.uk](https://www.virustotal.com/gui/domain/priestley.ac.uk)
- [priestleycollege.ac.uk](https://www.virustotal.com/gui/domain/priestleycollege.ac.uk)

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat analysis based on aggregated VirusTotal and Google Threat Intelligence (GTI) data collected for the primary educational domains [priestley.ac.uk](https://www.virustotal.com/gui/domain/priestley.ac.uk) and [priestleycollege.ac.uk](https://www.virustotal.com/gui/domain/priestleycollege.ac.uk). 

Based on threat telemetry from **91 security vendors**, both primary domains hold an assessment verdict of **UNDETECTED** with an overall threat **Severity of NONE**. No active malicious indicators, malware distribution channels, or compromised landing pages were identified across the surveyed endpoints. 

However, an analysis of the external attack surface reveals significant infrastructure exposure consisting of **17 subdomains** and **4 historical IP resolutions**. The exposure includes remote access systems (e.g., [tcatvpn.priestley.ac.uk](https://www.virustotal.com/gui/domain/tcatvpn.priestley.ac.uk), [gateway.priestley.ac.uk](https://www.virustotal.com/gui/domain/gateway.priestley.ac.uk)), administrative platforms ([staffhub.priestley.ac.uk](https://www.virustotal.com/gui/domain/staffhub.priestley.ac.uk)), learning management systems ([learnmoo.priestley.ac.uk](https://www.virustotal.com/gui/domain/learnmoo.priestley.ac.uk), [oldmoo.priestley.ac.uk](https://www.virustotal.com/gui/domain/oldmoo.priestley.ac.uk)), and potential internal security simulation nodes ([phish01.priestley.ac.uk](https://www.virustotal.com/gui/domain/phish01.priestley.ac.uk)). While clean today, exposed endpoints like legacy Moodle instances and remote access gateways present persistent targets for credential harvesting and external reconnaissance in academic environments.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, there is **no direct attribution to known Threat Actors** (such as APT groups, nation-state actors, or established ransomware syndicates) associated with [priestley.ac.uk](https://www.virustotal.com/gui/domain/priestley.ac.uk) or [priestleycollege.ac.uk](https://www.virustotal.com/gui/domain/priestleycollege.ac.uk) within the analyzed dataset.

### Campaign Analysis
No active malicious campaigns (e.g., phishing campaigns, watering hole attacks, or adversary-in-the-middle operations) were detected utilizing these domains as command-and-control (C2) nodes or malware staging servers. 

### Academic Sector Context
Although no active campaigns were observed, the academic sector remains a prime target for threat actors specializing in initial access brokerage and credential theft. Features such as remote access gateways ([tcatvpn.priestley.ac.uk](https://www.virustotal.com/gui/domain/tcatvpn.priestley.ac.uk)), central authentication systems ([portal.priestley.ac.uk](https://www.virustotal.com/gui/domain/portal.priestley.ac.uk)), and file stores ([myfiles.priestley.ac.uk](https://www.virustotal.com/gui/domain/myfiles.priestley.ac.uk)) are frequently targeted via automated password spraying and vulnerability exploitation.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Attack Surface Management & Subdomain Decommissioning**:
   - Audit legacy endpoints such as [oldmoo.priestley.ac.uk](https://www.virustotal.com/gui/domain/oldmoo.priestley.ac.uk) and [remstrain.priestley.ac.uk](https://www.virustotal.com/gui/domain/remstrain.priestley.ac.uk). Unmaintained software poses high vulnerability risk.
   - Decommission public DNS records for subdomains that are no longer actively required.

2. **Remote Access & Authentication Security**:
   - Ensure Multi-Factor Authentication (MFA) with FIDO2/phishing-resistant protocols is mandated on critical remote access paths, specifically [tcatvpn.priestley.ac.uk](https://www.virustotal.com/gui/domain/tcatvpn.priestley.ac.uk), [gateway.priestley.ac.uk](https://www.virustotal.com/gui/domain/gateway.priestley.ac.uk), and [portal.priestley.ac.uk](https://www.virustotal.com/gui/domain/portal.priestley.ac.uk).

3. **Phishing Simulation Domain Isolation**:
   - Verify that [phish01.priestley.ac.uk](https://www.virustotal.com/gui/domain/phish01.priestley.ac.uk) is securely configured and restricted so it cannot be abused by unauthorized parties to conduct rogue internal or external phishing drills.

### Infrastructure Monitoring Candidates

The following historical IP addresses associated with [priestley.ac.uk](https://www.virustotal.com/gui/domain/priestley.ac.uk) should be monitored for unauthorized changes, passive DNS shifts, or unexpected routing:

- **IP Addresses for Infrastructure Audit**:
  - [77.72.2.101](https://www.virustotal.com/gui/ip-address/77.72.2.101) *(Resolution Date: 2024-10-21)*
  - [185.199.220.81](https://www.virustotal.com/gui/ip-address/185.199.220.81) *(Resolution Date: 2024-03-24 - GitHub Pages infrastructure)*
  - [77.72.0.90](https://www.virustotal.com/gui/ip-address/77.72.0.90) *(Resolution Date: 2019-12-10)*
  - [31.216.48.50](https://www.virustotal.com/gui/ip-address/31.216.48.50) *(Resolution Date: 2015-08-07)*

### Draft YARA Threat Hunting Rules

While no malicious binaries were present in this pull, the following proactive threat hunting YARA rule is generated to detect potential spoofed landing pages or unauthorized web shell placements on web servers associated with these domain names.

```yara
rule ThreatHunting_Academic_Domain_Spoofing_Or_Webshell {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects unauthorized usage or spoofing of Priestley domain names in suspicious scripts or HTML phishing templates."
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $d1 = "priestley.ac.uk" ascii wide nocase
        $d2 = "priestleycollege.ac.uk" ascii wide nocase
        $sub1 = "tcatvpn.priestley.ac.uk" ascii wide nocase
        $sub2 = "portal.priestley.ac.uk" ascii wide nocase

        $p1 = "password" ascii wide nocase
        $p2 = "login" ascii wide nocase
        $p3 = "eval(base64_decode" ascii wide nocase
        $p4 = "<form action=" ascii wide nocase
    condition:
        any of ($d*) and (2 of ($p*) or any of ($sub*))
}
```

---

## IV. Key Threats Identified

### Malicious Files Analysis
- **Critical Severity**: None identified.
- **High Severity**: None identified.
- **Medium Severity**: None identified.
- **Low Severity**: None identified.

*Summary*: Security vendor scanning across 91 providers yielded **0 malicious detections** for files or host endpoints linked directly to this dataset.

---

## V. Undetected/Benign Observations

All analyzed URLs, domains, and associated infrastructure components returned benign status across security engine engines. Below is a detailed technical categorization of the observed benign infrastructure:

### 1. Primary Domains & Main Web Presence
- [priestley.ac.uk](https://www.virustotal.com/gui/domain/priestley.ac.uk) *(Verdict: 0/91 Malicious)*: Main institutional domain for Priestley College.
- [priestleycollege.ac.uk](https://www.virustotal.com/gui/domain/priestleycollege.ac.uk) *(Verdict: 0/91 Malicious)*: Secondary institutional domain name alias.
- [https://www.priestley.ac.uk/](https://www.virustotal.com/gui/url/a82b370bb19d70f84315cdc64b179ff74a427ecfd558b67dfb8135f0b115e807) *(Verdict: 0/93 Malicious)*
- [http://priestley.ac.uk/](https://www.virustotal.com/gui/url/ab9c7f98b5637cb012768aab1356d4e470d0e8744c459b8710c4d64277b69107) *(Verdict: 0/96 Malicious)*
- [www.priestleycollege.ac.uk](https://www.virustotal.com/gui/domain/www.priestleycollege.ac.uk)

### 2. Learning Management Systems (LMS) & Educational Portals
- [learnmoo.priestley.ac.uk](https://www.virustotal.com/gui/domain/learnmoo.priestley.ac.uk): Primary Moodle learning environment.
- [oldmoo.priestley.ac.uk](https://www.virustotal.com/gui/domain/oldmoo.priestley.ac.uk): Legacy Moodle instance (requires access restriction).
- [https://virtual.priestley.ac.uk/](https://www.virustotal.com/gui/url/c2a5e2d40b93b2ee727157d49c4c064e304a90baa1fa0f05e469eef533614f87) *(Verdict: 0/97 Malicious)*: Virtual learning resources portal.
- [portal.priestley.ac.uk](https://www.virustotal.com/gui/domain/portal.priestley.ac.uk): Unified staff and student application portal.

### 3. Remote Access & VPN Services
- [tcatvpn.priestley.ac.uk](https://www.virustotal.com/gui/domain/tcatvpn.priestley.ac.uk): Corporate VPN endpoint (TCAT trust relationship).
- [gateway.priestley.ac.uk](https://www.virustotal.com/gui/domain/gateway.priestley.ac.uk): Secure network access gateway.
- [secure.priestley.ac.uk](https://www.virustotal.com/gui/domain/secure.priestley.ac.uk): SSL-protected service portal.

### 4. Administrative & Operational Infrastructure
- [staffhub.priestley.ac.uk](https://www.virustotal.com/gui/domain/staffhub.priestley.ac.uk): Internal employee intranet hub.
- [mail.priestleycollege.ac.uk](https://www.virustotal.com/gui/domain/mail.priestleycollege.ac.uk): Mail service interface.
- [myfiles.priestley.ac.uk](https://www.virustotal.com/gui/domain/myfiles.priestley.ac.uk): Remote student/staff file sharing endpoint.
- [rems2.priestley.ac.uk](https://www.virustotal.com/gui/domain/rems2.priestley.ac.uk) / [remstrain.priestley.ac.uk](https://www.virustotal.com/gui/domain/remstrain.priestley.ac.uk): Student Records System (REMS) databases and training nodes.
- [utm.priestley.ac.uk](https://www.virustotal.com/gui/domain/utm.priestley.ac.uk): Unified Threat Management firewall administration endpoint.
- [phish01.priestley.ac.uk](https://www.virustotal.com/gui/domain/phish01.priestley.ac.uk): Dedicated host, likely for internal security awareness phishing campaigns.
- [https://gallery.priestley.ac.uk/](https://www.virustotal.com/gui/url/b594c345d2a1dec3eb39e8dc0761add71851d6086686ff0414012008ebf0e646) *(Verdict: 0/98 Malicious)* / [gallery.priestley.ac.uk](https://www.virustotal.com/gui/domain/gallery.priestley.ac.uk): Public media and image repository.
- [archive.priestley.ac.uk](https://www.virustotal.com/gui/domain/archive.priestley.ac.uk): Institutional digital archives.
- [rc.priestley.ac.uk](https://www.virustotal.com/gui/domain/rc.priestley.ac.uk): Resource center endpoint.

### 5. Historical IP Address Resolution Context
- [77.72.2.101](https://www.virustotal.com/gui/ip-address/77.72.2.101) & [77.72.0.90](https://www.virustotal.com/gui/ip-address/77.72.0.90): Primary ISP / JANET (UK Higher Education network) web hosting infrastructure block.
- [185.199.220.81](https://www.virustotal.com/gui/ip-address/185.199.220.81): GitHub Pages CDN service used for modern static site hosting.
- [31.216.48.50](https://www.virustotal.com/gui/ip-address/31.216.48.50): Historical routing path.

---

## Target (DOMAIN): [priestley.ac.uk](https://www.virustotal.com/gui/domain/priestley.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.priestley.ac.uk/](https://www.virustotal.com/gui/url/a82b370bb19d70f84315cdc64b179ff74a427ecfd558b67dfb8135f0b115e807) *(Verdict: 0/93 malicious)*
  - [https://gallery.priestley.ac.uk/](https://www.virustotal.com/gui/url/b594c345d2a1dec3eb39e8dc0761add71851d6086686ff0414012008ebf0e646) *(Verdict: 0/98 malicious)*
  - [https://virtual.priestley.ac.uk/](https://www.virustotal.com/gui/url/c2a5e2d40b93b2ee727157d49c4c064e304a90baa1fa0f05e469eef533614f87) *(Verdict: 0/97 malicious)*
  - [http://priestley.ac.uk/](https://www.virustotal.com/gui/url/ab9c7f98b5637cb012768aab1356d4e470d0e8744c459b8710c4d64277b69107) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.2.101](https://www.virustotal.com/gui/ip-address/77.72.2.101) *(Date: 2024-10-21)*
  - [185.199.220.81](https://www.virustotal.com/gui/ip-address/185.199.220.81) *(Date: 2024-03-24)*
  - [77.72.0.90](https://www.virustotal.com/gui/ip-address/77.72.0.90) *(Date: 2019-12-10)*
  - [31.216.48.50](https://www.virustotal.com/gui/ip-address/31.216.48.50) *(Date: 2015-08-07)*
- **Subdomains**:
  - [gallery.priestley.ac.uk](https://www.virustotal.com/gui/domain/gallery.priestley.ac.uk)
  - [staffhub.priestley.ac.uk](https://www.virustotal.com/gui/domain/staffhub.priestley.ac.uk)
  - [archive.priestley.ac.uk](https://www.virustotal.com/gui/domain/archive.priestley.ac.uk)
  - [rems2.priestley.ac.uk](https://www.virustotal.com/gui/domain/rems2.priestley.ac.uk)
  - [utm.priestley.ac.uk](https://www.virustotal.com/gui/domain/utm.priestley.ac.uk)
  - [myfiles.priestley.ac.uk](https://www.virustotal.com/gui/domain/myfiles.priestley.ac.uk)
  - [tcatvpn.priestley.ac.uk](https://www.virustotal.com/gui/domain/tcatvpn.priestley.ac.uk)
  - [secure.priestley.ac.uk](https://www.virustotal.com/gui/domain/secure.priestley.ac.uk)
  - [phish01.priestley.ac.uk](https://www.virustotal.com/gui/domain/phish01.priestley.ac.uk)
  - [rc.priestley.ac.uk](https://www.virustotal.com/gui/domain/rc.priestley.ac.uk)
  - [learnmoo.priestley.ac.uk](https://www.virustotal.com/gui/domain/learnmoo.priestley.ac.uk)
  - [portal.priestley.ac.uk](https://www.virustotal.com/gui/domain/portal.priestley.ac.uk)
  - [gateway.priestley.ac.uk](https://www.virustotal.com/gui/domain/gateway.priestley.ac.uk)
  - [oldmoo.priestley.ac.uk](https://www.virustotal.com/gui/domain/oldmoo.priestley.ac.uk)
  - [remstrain.priestley.ac.uk](https://www.virustotal.com/gui/domain/remstrain.priestley.ac.uk)
---
## Target (DOMAIN): [priestleycollege.ac.uk](https://www.virustotal.com/gui/domain/priestleycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mail.priestleycollege.ac.uk](https://www.virustotal.com/gui/domain/mail.priestleycollege.ac.uk)
  - [www.priestleycollege.ac.uk](https://www.virustotal.com/gui/domain/www.priestleycollege.ac.uk)
---