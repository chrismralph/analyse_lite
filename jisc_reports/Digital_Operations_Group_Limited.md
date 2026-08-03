# GTI Analysis Report
Generated on: 2026-07-31 13:02:23


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of collegewebsites.ac.uk

## I. Executive Summary

A comprehensive threat intelligence review was conducted for the domain **[collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/collegewebsites.ac.uk)** using aggregated VirusTotal/GTI telemetry. The analysis indicates an overall assessment verdict of **UNDETECTED** with a **NONE** severity score. Out of 91 security vendors evaluated, zero engines flagged the domain as malicious or suspicious.

The infrastructure associated with **[collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/collegewebsites.ac.uk)** reflects a standard web-hosting deployment typically associated with educational or institutional web management platforms running cPanel/WHM environments. The primary domain recently resolved to IP address **[109.75.164.21](https://www.virustotal.com/gui/ip-address/109.75.164.21)** (as of July 8, 2026), following historic resolutions to **[109.75.164.171](https://www.virustotal.com/gui/ip-address/109.75.164.171)** (December 2025) and **[109.203.107.38](https://www.virustotal.com/gui/ip-address/109.203.107.38)** (August 2019). Tested web endpoints, including **[https://www.collegewebsites.ac.uk/](https://www.virustotal.com/gui/url/6a07dca6091d3f4e5795507271f71330789e6362ef7b5767eb154b1922c266a2)** and **[http://collegewebsites.ac.uk/](https://www.virustotal.com/gui/url/fa5b85d554ee7d02bc0a90cb5728045bab935d3d9f0a12072d6ba5b39c3057a5)**, yielded clean verdicts across 92 and 96 security vendors, respectively.

While no active malware, malicious files, or malicious network behavior are currently tied to this domain, the exposure of cPanel and administrative management endpoints ([cpanel.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegewebsites.ac.uk), [webmail.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/webmail.collegewebsites.ac.uk), [server.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/server.collegewebsites.ac.uk)) highlights standard administrative attack surfaces that should be hardened against credential harvesting and unauthorized access attempts.

---

## II. Threat Actors and Campaigns

### Explicit Threat Intelligence Attribution
Based on the current VirusTotal/GTI telemetry dataset, **no Threat Actors or named Threat Campaigns** have been observed or correlated with **[collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/collegewebsites.ac.uk)** or its associated IP addresses (**[109.75.164.21](https://www.virustotal.com/gui/ip-address/109.75.164.21)**, **[109.75.164.171](https://www.virustotal.com/gui/ip-address/109.75.164.171)**, **[109.203.107.38](https://www.virustotal.com/gui/ip-address/109.203.107.38)**).

### Strategic Analysis
Although no active advanced persistent threat (APT) or cybercrime group is linked to this infrastructure, cPanel-hosted academic domains frequently face opportunistic attacks, including:
* **Credential Harvesting / Phishing Campaigns:** Attackers targeting subdomains such as **[webmail.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/webmail.collegewebsites.ac.uk)** or **[cpanel.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegewebsites.ac.uk)** to steal user and administrator credentials.
* **Webshell Deployment:** Abuse of CMS platforms hosted on subdomains like **[new.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/new.collegewebsites.ac.uk)** or **[www.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/www.collegewebsites.ac.uk)** for malicious file upload and persistence.

Continued monitoring is advised to detect any future infrastructure hijacking or malicious redirection.

---

## III. Actionable Summary

### Remediation & Monitoring Recommendations

1. **Implement Multi-Factor Authentication (MFA):** Enforce mandatory MFA across all public-facing management interfaces, specifically **[cpanel.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegewebsites.ac.uk)**, **[webmail.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/webmail.collegewebsites.ac.uk)**, and **[autodiscover.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.collegewebsites.ac.uk)**.
2. **Access Control & IP Whitelisting:** Restrict administrative access to **[server.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/server.collegewebsites.ac.uk)** and **[cpanel.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegewebsites.ac.uk)** to authorized management networks via IP whitelisting or VPN access.
3. **Continuous Subdomain Auditing:** Decommission or secure staging/legacy subdomains such as **[new.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/new.collegewebsites.ac.uk)** if they are no longer in active development.

### Proactive Threat Detection (YARA Rule)

To proactively detect potential phishing artifacts or unauthorized login panel clones targeting cPanel webmail environments associated with this domain structure, the following YARA rule has been authored:

```yara
rule Suspicious_Academic_Webmail_Phish_Indicator {
    meta:
        description = "Detects suspicious HTML credential harvesting forms targeting cPanel academic webmail instances"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "collegewebsites.ac.uk infrastructure monitoring"

    strings:
        $s1 = "cPanel" ascii wide nocase
        $s2 = "webmail" ascii wide nocase
        $s3 = "login" ascii wide nocase
        $p1 = "<form" ascii wide nocase
        $p2 = "type=\"password\"" ascii wide nocase
        $p3 = "collegewebsites.ac.uk" ascii wide nocase

    condition:
        all of ($s*) and all of ($p*)
}
```

### Infrastructure Watchlist & Network Indicators

The following assets have been categorized for passive security monitoring (not currently flagged as malicious):

#### Domain & Subdomain Assets:
* **[collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/collegewebsites.ac.uk)**
* **[www.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/www.collegewebsites.ac.uk)**
* **[new.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/new.collegewebsites.ac.uk)**
* **[server.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/server.collegewebsites.ac.uk)**
* **[cpanel.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegewebsites.ac.uk)**
* **[webmail.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/webmail.collegewebsites.ac.uk)**
* **[webdisk.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/webdisk.collegewebsites.ac.uk)**
* **[mail.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/mail.collegewebsites.ac.uk)**
* **[autodiscover.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.collegewebsites.ac.uk)**
* **[cpcontacts.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.collegewebsites.ac.uk)**
* **[cpcalendars.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.collegewebsites.ac.uk)**
* **[ns1.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/ns1.collegewebsites.ac.uk)**
* **[ns2.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/ns2.collegewebsites.ac.uk)**

#### IP Address Resolutions:
* **[109.75.164.21](https://www.virustotal.com/gui/ip-address/109.75.164.21)** *(Current Active IP - July 2026)*
* **[109.75.164.171](https://www.virustotal.com/gui/ip-address/109.75.164.171)** *(Historical IP - Dec 2025)*
* **[109.203.107.38](https://www.virustotal.com/gui/ip-address/109.203.107.38)** *(Historical IP - Aug 2019)*

---

## IV. Key Threats Identified

### Malicious File Analysis
* **Critical / High / Medium Severity:** **None.** No malicious payloads, drops, or infected file samples were observed in correlation with **[collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/collegewebsites.ac.uk)** or its communicating subdomains.

### Attack Surface & Exposure Analysis
Although no malicious code is currently present, the following infrastructure exposure poses operational security considerations:

* **Administrative Access Control Exposure:** Subdomains such as **[cpanel.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegewebsites.ac.uk)** and **[server.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/server.collegewebsites.ac.uk)** expose direct login portals to internet-wide scanning engines, making them targets for automated brute-force attacks.
* **Mail & User Services:** **[webmail.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/webmail.collegewebsites.ac.uk)**, **[cpcontacts.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.collegewebsites.ac.uk)**, and **[cpcalendars.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.collegewebsites.ac.uk)** are standard WebDAV/cPanel service endpoints that require strict SSL configuration and rate limiting.

---

## V. Undetected/Benign Observations

### Evaluation of Clean Components
All evaluated URLs and domain relations associated with **[collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/collegewebsites.ac.uk)** demonstrated clean health checks:

1. **Primary URLs:**
   * **[https://www.collegewebsites.ac.uk/](https://www.virustotal.com/gui/url/6a07dca6091d3f4e5795507271f71330789e6362ef7b5767eb154b1922c266a2)**: Evaluated by 92 security vendors; 0 flags for malware, phishing, or social engineering.
   * **[http://collegewebsites.ac.uk/](https://www.virustotal.com/gui/url/fa5b85d554ee7d02bc0a90cb5728045bab935d3d9f0a12072d6ba5b39c3057a5)**: Evaluated by 96 security vendors; 0 flags detected.

2. **Domain Name System (DNS) & Infrastructure:**
   * **Nameservers:** **[ns1.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/ns1.collegewebsites.ac.uk)** and **[ns2.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/ns2.collegewebsites.ac.uk)** function as localized authority servers.
   * **Autodiscover & Mail Infrastructure:** **[autodiscover.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.collegewebsites.ac.uk)** and **[mail.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/mail.collegewebsites.ac.uk)** represent standard Exchange/cPanel automated email client setup services, operating as intended without anomalous behavior.
   * **Development Subdomains:** **[new.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/new.collegewebsites.ac.uk)** represents a staging or updated site portal. It shows no malicious associations, though administrative oversight is recommended to prevent staging environment vulnerabilities.

---

## Target (DOMAIN): [collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/collegewebsites.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.collegewebsites.ac.uk/](https://www.virustotal.com/gui/url/6a07dca6091d3f4e5795507271f71330789e6362ef7b5767eb154b1922c266a2) *(Verdict: 0/92 malicious)*
  - [http://collegewebsites.ac.uk/](https://www.virustotal.com/gui/url/fa5b85d554ee7d02bc0a90cb5728045bab935d3d9f0a12072d6ba5b39c3057a5) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [109.75.164.21](https://www.virustotal.com/gui/ip-address/109.75.164.21) *(Date: 2026-07-08)*
  - [109.75.164.171](https://www.virustotal.com/gui/ip-address/109.75.164.171) *(Date: 2025-12-09)*
  - [109.203.107.38](https://www.virustotal.com/gui/ip-address/109.203.107.38) *(Date: 2019-08-24)*
- **Subdomains**:
  - [new.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/new.collegewebsites.ac.uk)
  - [ns1.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/ns1.collegewebsites.ac.uk)
  - [ns2.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/ns2.collegewebsites.ac.uk)
  - [autodiscover.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.collegewebsites.ac.uk)
  - [server.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/server.collegewebsites.ac.uk)
  - [cpcontacts.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.collegewebsites.ac.uk)
  - [mail.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/mail.collegewebsites.ac.uk)
  - [webdisk.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/webdisk.collegewebsites.ac.uk)
  - [webmail.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/webmail.collegewebsites.ac.uk)
  - [www.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/www.collegewebsites.ac.uk)
  - [cpanel.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpanel.collegewebsites.ac.uk)
  - [cpcalendars.collegewebsites.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.collegewebsites.ac.uk)
---