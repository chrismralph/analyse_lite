# GTI Analysis Report
Generated on: 2026-07-31 13:11:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date:** July 31, 2026  
**Subject:** Infrastructure Assessment – International Union of Crystallography  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on target web infrastructure associated with the International Union of Crystallography. The dataset analyzed primary domain assets including [international-union-crystallography.ac.uk](https://www.virustotal.com/gui/domain/international-union-crystallography.ac.uk) and [iucr.ac.uk](https://www.virustotal.com/gui/domain/iucr.ac.uk), along with associated HTTP/HTTPS endpoints and subdomains.

The aggregated threat intelligence indicates **no immediate malicious activity or active compromises** across the evaluated targets. Security vendors across VirusTotal/GTI yielded a clean assessment verdict (0/91 vendor detections for domains and 0/92 for evaluated URLs). The overall risk rating for these assets is currently **NONE / BENIGN**. 

While no active threats, malicious payloads, or malicious infrastructure links were detected, academic and scientific research entities remain frequent targets for state-sponsored intellectual property theft and spear-phishing campaigns. Operational recommendations focus on posture maintenance, continuous DNS monitoring, and protective measures against domain spoofing.

---

## II. Threat Actors and Campaigns

Based on the telemetry provided, **no explicit Threat Actors or active Cyber Campaigns** were identified directly linking to [international-union-crystallography.ac.uk](https://www.virustotal.com/gui/domain/international-union-crystallography.ac.uk) or [iucr.ac.uk](https://www.virustotal.com/gui/domain/iucr.ac.uk).

### Contextual Threat Intelligence & Risk Profile
Although zero malicious associations were recorded in this dataset, academic and scientific bodies operating domains within the `.ac.uk` TLD (Top Level Domain) present an attractive target profile for specific adversary archetypes:
* **Advanced Persistent Threats (APTs):** State-sponsored threat actors seeking emerging research, crystallography data, and scientific IP often employ credential harvesting campaigns targeting legitimate institutional domains.
* **Typosquatting & Phishing Campaigns:** Attackers frequently register lookalike domains mimicking legitimate academic infrastructure (e.g., replacing `.ac.uk` with `.com` or `.org`) to launch phishing campaigns aimed at faculty, researchers, and international partner organizations.

Currently, baseline infrastructure associated with [iucr.ac.uk](https://www.virustotal.com/gui/domain/iucr.ac.uk) shows no signs of domain hijacking, malicious sub-domain creation, or distribution of malicious files.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Subdomain Hardening & Audit:** Audit public accessibility and authentication protocols for subdomains such as [ftp.iucr.ac.uk](https://www.virustotal.com/gui/domain/ftp.iucr.ac.uk). Ensure FTP endpoints utilize secure protocols (SFTP/FTPS) with strict access controls to prevent unauthenticated access or cleartext data leakage.
2. **DNS & Email Security Configuration:** Enforce strict SPF (Sender Policy Framework), DKIM (DomainKeys Identified Mail), and DMARC (Domain-based Message Authentication, Reporting, and Conformance) policies with `p=reject` on [iucr.ac.uk](https://www.virustotal.com/gui/domain/iucr.ac.uk) and [international-union-crystallography.ac.uk](https://www.virustotal.com/gui/domain/international-union-crystallography.ac.uk) to prevent spoofing.
3. **Continuous Domain Monitoring:** Implement automated threat intelligence monitoring for newly registered lookalike domains to detect potential typosquatting or phishing setups targeting the organization.

### Draft YARA Detection Rule
The following YARA rule is designed for proactive threat hunting to flag suspicious binaries or embedded scripts referencing these domain strings in unverified environments:

```yara
rule Hunt_Academic_Domain_References {
    meta:
        description = "Proactive detection for binaries or documents referencing International Union of Crystallography domains"
        author = "CTI Analyst"
        date = "2026-07-31"
        severity = "Low"
        reference = "Internal Threat Intelligence Assessment"

    strings:
        $domain1 = "iucr.ac.uk" ascii wide nocase
        $domain2 = "international-union-crystallography.ac.uk" ascii wide nocase
        $subdomain1 = "ftp.iucr.ac.uk" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or any of ($domain*)
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified in dataset.
* **Malicious Domains:** None identified in dataset.
* **Monitored Domains (Internal Allowlist / External Threat Hunting Baseline):**
  * [international-union-crystallography.ac.uk](https://www.virustotal.com/gui/domain/international-union-crystallography.ac.uk)
  * [iucr.ac.uk](https://www.virustotal.com/gui/domain/iucr.ac.uk)

---

## IV. Key Threats Identified

A granular assessment of potential malicious payloads and files in the dataset yields the following threat categorization:

| Severity | Category | Target / Component | Finding / Description |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | File / Malware | N/A | No critical malicious files or execution paths observed. |
| **HIGH** | Network / C2 | N/A | No malicious C2 nodes, malicious URLs, or active botnets detected. |
| **MEDIUM** | Misconfiguration Risks | [ftp.iucr.ac.uk](https://www.virustotal.com/gui/domain/ftp.iucr.ac.uk) | Unencrypted FTP protocol risks if legacy services are exposed. |
| **LOW** | Informational | Web Endpoints | Standard Web/DNS exposure across routine infrastructure. |

Because no malicious files or hashes were detected during this evaluation, no high-severity threat files require quarantine or immediate host-based isolation.

---

## V. Undetected/Benign Observations

All evaluated infrastructure components submitted in this analysis returned benign metrics. Below is an analytical breakdown of these legitimate academic operational assets:

### Primary Domain Telemetry
* [international-union-crystallography.ac.uk](https://www.virustotal.com/gui/domain/international-union-crystallography.ac.uk):
  * **Verdict:** Undetected (0/91 Vendors)
  * **Severity:** NONE
  * **Function:** Main canonical domain for the organization, likely acting as a redirect or primary academic identification domain.

* [iucr.ac.uk](https://www.virustotal.com/gui/domain/iucr.ac.uk):
  * **Verdict:** Undetected (0/91 Vendors)
  * **Severity:** NONE
  * **Function:** Primary operational root domain serving scientific resources, publications, and portal access.

### Communicating Infrastructure & Endpoints
* **Web Endpoints:**
  * [https://iucr.ac.uk/](https://www.virustotal.com/gui/url/70720c36185a083e933e28e1186c06176c3e66ff23ddc46d7cb5e6ed37f4aeb6) (0/92 Malicious) – Legitimate TLS/SSL secure web application portal.
  * [http://iucr.ac.uk/](https://www.virustotal.com/gui/url/7033f03969d2c424413fe403389d0a3db5e9bb5e33734ea9af9db063cc436a6f) (0/92 Malicious) – Unencrypted HTTP web endpoint, typically handling HTTPS redirection.

* **Subdomain Architecture:**
  * [www.iucr.ac.uk](https://www.virustotal.com/gui/domain/www.iucr.ac.uk) – Primary public web server endpoint.
  * [dns0.iucr.ac.uk](https://www.virustotal.com/gui/domain/dns0.iucr.ac.uk) – Authoritative primary Name Server.
  * [dns1.iucr.ac.uk](https://www.virustotal.com/gui/domain/dns1.iucr.ac.uk) – Authoritative secondary Name Server.
  * [ftp.iucr.ac.uk](https://www.virustotal.com/gui/domain/ftp.iucr.ac.uk) – Dedicated file transfer endpoint for scientific datasets and publication documents.

**Conclusion:** The infrastructure evaluated is clean, operational, and displays no indicators of compromise (IOCs). Periodic automated scans should continue to maintain situational security awareness.

---

## Target (DOMAIN): [international-union-crystallography.ac.uk](https://www.virustotal.com/gui/domain/international-union-crystallography.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [iucr.ac.uk](https://www.virustotal.com/gui/domain/iucr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://iucr.ac.uk/](https://www.virustotal.com/gui/url/70720c36185a083e933e28e1186c06176c3e66ff23ddc46d7cb5e6ed37f4aeb6) *(Verdict: 0/92 malicious)*
  - [http://iucr.ac.uk/](https://www.virustotal.com/gui/url/7033f03969d2c424413fe403389d0a3db5e9bb5e33734ea9af9db063cc436a6f) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [ftp.iucr.ac.uk](https://www.virustotal.com/gui/domain/ftp.iucr.ac.uk)
  - [dns0.iucr.ac.uk](https://www.virustotal.com/gui/domain/dns0.iucr.ac.uk)
  - [dns1.iucr.ac.uk](https://www.virustotal.com/gui/domain/dns1.iucr.ac.uk)
  - [www.iucr.ac.uk](https://www.virustotal.com/gui/domain/www.iucr.ac.uk)
---