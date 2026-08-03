# GTI Analysis Report
Generated on: 2026-07-31 12:57:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Subject Infrastructure:** Primary Educational Domain Assets — [centralbeds.ac.uk](https://www.virustotal.com/gui/domain/centralbeds.ac.uk) and [dunstable.ac.uk](https://www.virustotal.com/gui/domain/dunstable.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on two UK academic infrastructure targets: [centralbeds.ac.uk](https://www.virustotal.com/gui/domain/centralbeds.ac.uk) and [dunstable.ac.uk](https://www.virustotal.com/gui/domain/dunstable.ac.uk). Across 91 security vendor engines aggregated within Global Threat Intelligence (GTI), both primary domains yielded a **0/91 malicious detection verdict** (Status: **UNDETECTED**, Overall Threat Severity: **NONE**).

Despite the absence of active malware detection or security vendor flags, technical analysis reveals a broad public attack surface spanning 17 total subdomains and historical IP resolution patterns dating from 2014 through February 2025. Key operational services including identity provider portals, employee web portals, FTP services, VoIP (SIP) gateways, and internal management interfaces are exposed via DNS enumeration. While no malicious behavior or compromise was flagged in current telemetry, these assets represent high-value targets for credential harvesting, initial access brokers (IABs), and phishing campaigns against academic sector entities.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on current VirusTotal/GTI intelligence data, **no specific APT groups or financially motivated Threat Actors** are explicitly associated with either [centralbeds.ac.uk](https://www.virustotal.com/gui/domain/centralbeds.ac.uk) or [dunstable.ac.uk](https://www.virustotal.com/gui/domain/dunstable.ac.uk). Neither domain has been observed serving as active Command and Control (C2) infrastructure or payload delivery nodes in tracked threat actor infrastructure lists.

### Active Campaigns
There are **no documented malicious campaigns** linked to these target domains or their associated URLs. However, threat intelligence monitoring indicates that academic domains featuring remote worker portals and identity provider services—such as [staffportal.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/staffportal.centralbeds.ac.uk) and [idp.dunstable.ac.uk](https://www.virustotal.com/gui/domain/idp.dunstable.ac.uk)—are continuously scanned by automated reconnaissance bots looking for vulnerabilities in single sign-on (SSO) engines, exposed FTP servers ([ftp.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/ftp.centralbeds.ac.uk)), and surveillance management endpoints ([cctv.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/cctv.centralbeds.ac.uk)).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Attack Surface Reduction & Access Control**:
   - Restrict public access to sensitive administrative subdomains such as [cctv.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/cctv.centralbeds.ac.uk), [ftp.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/ftp.centralbeds.ac.uk), and internal management systems ([optimus.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/optimus.centralbeds.ac.uk), [octane.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/octane.centralbeds.ac.uk), [atlas.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/atlas.centralbeds.ac.uk)) using IP whitelisting or behind an enterprise VPN/Zero Trust Network Access (ZTNA) solution.
   - Enforce Multi-Factor Authentication (MFA) across authentication endpoints, specifically [idp.dunstable.ac.uk](https://www.virustotal.com/gui/domain/idp.dunstable.ac.uk), [portal.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/portal.centralbeds.ac.uk), and [staffportal.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/staffportal.centralbeds.ac.uk).

2. **IP Infrastructure Auditing**:
   - Verify ownership and security posture of current and historical IP resolutions, notably the most recent resolution [46.255.248.110](https://www.virustotal.com/gui/ip-address/46.255.248.110) (associated with [centralbeds.ac.uk](https://www.virustotal.com/gui/domain/centralbeds.ac.uk) as of Feb 2025), to prevent dangling DNS risks or unauthorized host hijacking.

3. **Detection Engineering**:
   - Deploy YARA signature rules across web proxy logs and email security gateways to detect unauthorized credential harvesting pages or phishing templates spoofing these academic institutions.

### Draft YARA Rule Syntax

```yara
rule ThreatHunt_Academic_Credential_Phishing {
    meta:
        description = "Detects web content and HTML artifacts referencing target educational infrastructure components for phishing hunting"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain_1 = "centralbeds.ac.uk" ascii wide nocase
        $domain_2 = "dunstable.ac.uk" ascii wide nocase
        $auth_1 = "staffportal" ascii wide nocase
        $auth_2 = "idp.dunstable" ascii wide nocase
        $auth_3 = "enrolments" ascii wide nocase
        $phish_1 = "login" ascii wide nocase
        $phish_2 = "password" ascii wide nocase
    condition:
        any of ($domain_*) and any of ($auth_*) and any of ($phish_*)
}
```

### Network Monitoring & Audit Candidates
While no assets are currently classified as malicious, the following infrastructure components should be monitored in network telemetry and proxy logs for anomalous traffic spikes or unauthorized access attempts:

* **Target Domains & Subdomains for Monitoring**:
  * [centralbeds.ac.uk](https://www.virustotal.com/gui/domain/centralbeds.ac.uk)
  * [dunstable.ac.uk](https://www.virustotal.com/gui/domain/dunstable.ac.uk)
  * [staffportal.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/staffportal.centralbeds.ac.uk)
  * [portal.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/portal.centralbeds.ac.uk)
  * [idp.dunstable.ac.uk](https://www.virustotal.com/gui/domain/idp.dunstable.ac.uk)
  * [ftp.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/ftp.centralbeds.ac.uk)
  * [cctv.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/cctv.centralbeds.ac.uk)
* **Historical IP Resolutions to Audit**:
  * [46.255.248.110](https://www.virustotal.com/gui/ip-address/46.255.248.110) (Active/Recent: 2025-02-19)
  * [93.191.26.20](https://www.virustotal.com/gui/ip-address/93.191.26.20) (Historical: 2023-11-02)
  * [103.77.224.30](https://www.virustotal.com/gui/ip-address/103.77.224.30) (Historical: 2020-04-16)
  * [94.229.163.85](https://www.virustotal.com/gui/ip-address/94.229.163.85) (Historical: 2019-12-05)
  * [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1) (Historical: 2014-08-03)

---

## IV. Key Threats Identified

Threat analysis categorizes observed infrastructure elements into severity levels based on empirical vendor evaluations and threat intelligence findings:

### Critical Severity
* *None identified.* No files, domains, or IPs scored positive flags for critical threat vectors (e.g., Ransomware, Trojan droppers, C2 channels).

### High Severity
* *None identified.*

### Medium Severity
* *None identified.*

### Low / Informational Severity (Attack Surface Exposures)
* **Primary Target Domains**:
  * [centralbeds.ac.uk](https://www.virustotal.com/gui/domain/centralbeds.ac.uk) — Verdict: **0/91** vendor detections. Clean score, but exhibits an extensive subdomain footprint.
  * [dunstable.ac.uk](https://www.virustotal.com/gui/domain/dunstable.ac.uk) — Verdict: **0/91** vendor detections. Clean score.
* **Service Exposure Findings**: Public exposure of specialized internal infrastructure subdomains creates risk for administrative targeted exploits:
  * Surveillance/Physical Security Gateway: [cctv.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/cctv.centralbeds.ac.uk)
  * Authentication / Identity Nodes: [idp.dunstable.ac.uk](https://www.virustotal.com/gui/domain/idp.dunstable.ac.uk), [staffportal.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/staffportal.centralbeds.ac.uk), and [portal.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/portal.centralbeds.ac.uk)
  * Legacy Protocols: [ftp.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/ftp.centralbeds.ac.uk) and [sip.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/sip.centralbeds.ac.uk)

---

## V. Undetected/Benign Observations

### Analyzed Web Endpoints & URLs
All sampled endpoints returned clean verdicts across full vendor security checks, representing standard institutional web activity:

* [https://centralbeds.ac.uk/](https://www.virustotal.com/gui/url/ed91b579a18c516a2544d54b4a5caaf9c1aa9a8bf486b360ca15662464402d77) — Verdict: 0/92 malicious. Standard root HTTPS landing page.
* [http://centralbeds.ac.uk/](https://www.virustotal.com/gui/url/8ae2abeaad98df730d73eda99bba4aff5ead67280ba5c692660e64383cd8c7d3) — Verdict: 0/92 malicious. Standard HTTP entry point.
* [https://centralbeds.ac.uk/college-life/31-college-life.html](https://www.virustotal.com/gui/url/6434c2a7afeca947cddd5f590c5fd91218d1fddfe963dcde90bc37687d3e0564) — Verdict: 0/91 malicious. Informational student life content page.
* [https://centralbeds.ac.uk/new-build](https://www.virustotal.com/gui/url/f2b6f5e9a28b50cb444c927e4cdac78b9af5e1a821d04ad7c5c914216ad80725) — Verdict: 0/87 malicious. Operational campus news content page.
* [https://centralbeds.ac.uk/online-courses](https://www.virustotal.com/gui/url/6c8a8a969552f7993b766a5748c20d9446949cee4ccc1368b627114220ab4ca6) — Verdict: 0/93 malicious. Educational course registration portal page.
* [http://dunstable.ac.uk/](https://www.virustotal.com/gui/url/55b11b9c35fc80befb26b72246fe6d9a49d293655d4c3193e1249504c1f89687) — Verdict: 0/96 malicious. Standard root landing page.

### Domain Subdomain Mapping Analysis
The mapped subdomains reveal typical operational academic enterprise IT structures:

1. **Student & Operational Services**:
   * [student.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/student.centralbeds.ac.uk) — Student learning portal.
   * [applicant.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/applicant.centralbeds.ac.uk) & [enrolments.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/enrolments.centralbeds.ac.uk) — Registration processing endpoints.
   * [selfservice.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/selfservice.centralbeds.ac.uk) — User self-service gateway.
   * [helpdesk.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.centralbeds.ac.uk) — Internal IT helpdesk support portal.

2. **Core Enterprise Infrastructure**:
   * [autodiscover.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.centralbeds.ac.uk) — Exchange/Mail client autodiscover service.
   * [sip.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/sip.centralbeds.ac.uk) — Session Initiation Protocol gateway for VoIP communication.
   * [ftp.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/ftp.centralbeds.ac.uk) — File Transfer Protocol host.
   * [cctv.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/cctv.centralbeds.ac.uk) — Physical security video service host.

3. **Internal Applications & Management**:
   * [optimus.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/optimus.centralbeds.ac.uk), [atlas.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/atlas.centralbeds.ac.uk), and [octane.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/octane.centralbeds.ac.uk) — Dedicated internal management servers/applications.
   * [idp.dunstable.ac.uk](https://www.virustotal.com/gui/domain/idp.dunstable.ac.uk) & [www.dunstable.ac.uk](https://www.virustotal.com/gui/domain/www.dunstable.ac.uk) — Identity provider and main host for the Dunstable domain.

**Conclusion**: Current telemetry confirms both institutional networks are clean of known security flags. Continuous monitoring of the external attack surface and strict authentication controls on exposed identity nodes are advised to maintain security compliance.

---

## Target (DOMAIN): [centralbeds.ac.uk](https://www.virustotal.com/gui/domain/centralbeds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://centralbeds.ac.uk/](https://www.virustotal.com/gui/url/ed91b579a18c516a2544d54b4a5caaf9c1aa9a8bf486b360ca15662464402d77) *(Verdict: 0/92 malicious)*
  - [http://centralbeds.ac.uk/](https://www.virustotal.com/gui/url/8ae2abeaad98df730d73eda99bba4aff5ead67280ba5c692660e64383cd8c7d3) *(Verdict: 0/92 malicious)*
  - [https://centralbeds.ac.uk/college-life/31-college-life.html](https://www.virustotal.com/gui/url/6434c2a7afeca947cddd5f590c5fd91218d1fddfe963dcde90bc37687d3e0564) *(Verdict: 0/91 malicious)*
  - [https://centralbeds.ac.uk/new-build](https://www.virustotal.com/gui/url/f2b6f5e9a28b50cb444c927e4cdac78b9af5e1a821d04ad7c5c914216ad80725) *(Verdict: 0/87 malicious)*
  - [https://centralbeds.ac.uk/online-courses](https://www.virustotal.com/gui/url/6c8a8a969552f7993b766a5748c20d9446949cee4ccc1368b627114220ab4ca6) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [46.255.248.110](https://www.virustotal.com/gui/ip-address/46.255.248.110) *(Date: 2025-02-19)*
  - [93.191.26.20](https://www.virustotal.com/gui/ip-address/93.191.26.20) *(Date: 2023-11-02)*
  - [103.77.224.30](https://www.virustotal.com/gui/ip-address/103.77.224.30) *(Date: 2020-04-16)*
  - [94.229.163.85](https://www.virustotal.com/gui/ip-address/94.229.163.85) *(Date: 2019-12-05)*
  - [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1) *(Date: 2014-08-03)*
- **Subdomains**:
  - [centralbeds.ac.uk](https://www.virustotal.com/gui/domain/centralbeds.ac.uk)
  - [selfservice.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/selfservice.centralbeds.ac.uk)
  - [optimus.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/optimus.centralbeds.ac.uk)
  - [helpdesk.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.centralbeds.ac.uk)
  - [sip.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/sip.centralbeds.ac.uk)
  - [cctv.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/cctv.centralbeds.ac.uk)
  - [ftp.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/ftp.centralbeds.ac.uk)
  - [atlas.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/atlas.centralbeds.ac.uk)
  - [enrolments.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/enrolments.centralbeds.ac.uk)
  - [student.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/student.centralbeds.ac.uk)
  - [autodiscover.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.centralbeds.ac.uk)
  - [octane.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/octane.centralbeds.ac.uk)
  - [portal.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/portal.centralbeds.ac.uk)
  - [staffportal.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/staffportal.centralbeds.ac.uk)
  - [applicant.centralbeds.ac.uk](https://www.virustotal.com/gui/domain/applicant.centralbeds.ac.uk)
---
## Target (DOMAIN): [dunstable.ac.uk](https://www.virustotal.com/gui/domain/dunstable.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://dunstable.ac.uk/](https://www.virustotal.com/gui/url/55b11b9c35fc80befb26b72246fe6d9a49d293655d4c3193e1249504c1f89687) *(Verdict: 0/96 malicious)*
- **Subdomains**:
  - [idp.dunstable.ac.uk](https://www.virustotal.com/gui/domain/idp.dunstable.ac.uk)
  - [www.dunstable.ac.uk](https://www.virustotal.com/gui/domain/www.dunstable.ac.uk)
---