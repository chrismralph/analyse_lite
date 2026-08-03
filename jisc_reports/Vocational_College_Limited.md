# GTI Analysis Report
Generated on: 2026-07-31 13:48:31


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT: INFRASTRUCTURE & THREAT LANDSCAPE ASSESSMENT

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on key domain assets associated with academic infrastructure, specifically targeting [vcol.ac.uk](https://www.virustotal.com/gui/domain/vcol.ac.uk) and [vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcoll.ac.uk). Across all standard security vendors aggregated by VirusTotal and Google Threat Intelligence (GTI), both primary domains and their associated infrastructure currently maintain an **UNDETECTED** assessment verdict with a overall risk severity rating of **NONE**.

Key highlights of the analysis include:
* **Zero Malicious Detections**: Out of 91 security engines, 0 vendor detections were observed for both primary domains, as well as 0/90 detections for tested URL endpoints such as [https://vcoll.ac.uk/](https://www.virustotal.com/gui/url/040428db2d3c82be480ba22f9269b6b863415c04b845e571ece9ed360919d4da).
* **Infrastructure Profile**: The infrastructure reflects standard academic/enterprise email and hosting services, featuring mail gateways, legacy web portals, hybrid cloud setup endpoints, and traditional email access protocols (IMAP, POP, SMTP, Autodiscover).
* **Historical IP Mapping**: Domain resolution history records point back to historical IP addresses including [88.150.168.58](https://www.virustotal.com/gui/ip-address/88.150.168.58) (last active 2019-04-06) and [81.136.195.173](https://www.virustotal.com/gui/ip-address/81.136.195.173) (last active 2015-08-08).

While no immediate malicious activity is detected on these endpoints, academic domains (`.ac.uk`) represent high-value targets for credential harvesting, spear-phishing campaigns, and supply-chain pivoting.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Correlation Analysis
Direct analysis of the provided threat intelligence dataset reveals **no explicit threat actor attribution or active malicious campaigns** directly associated with [vcol.ac.uk](https://www.virustotal.com/gui/domain/vcol.ac.uk) or [vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcoll.ac.uk). 

### Sector Threat Landscape Context
Although no active adversary infrastructure overlap was flagged in the telemetry, the exposed subdomains provide insight into potential attack surfaces favored by threat actors targeting higher education institutions:
* **Credential Harvesting & Spear Phishing**: Subdomains such as [autodiscover.vcoll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.vcoll.ac.uk), [mailgate.vcoll.ac.uk](https://www.virustotal.com/gui/domain/mailgate.vcoll.ac.uk), and [vcollmail.vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcollmail.vcoll.ac.uk) are prime candidates for adversary spoofing or password-spraying campaigns, frequently leveraged by cybercrime groups (e.g., Initial Access Brokers) and state-sponsored APTs to compromise academic credentials.
* **Hybrid Cloud Pivoting**: Endpoints such as [hybrid.vcoll.ac.uk](https://www.virustotal.com/gui/domain/hybrid.vcoll.ac.uk) signal hybrid Active Directory / Exchange deployment architectures, which are often prioritized by attackers attempting identity federated exploitation.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Email Authentication & Gateway Security**:
   * Enforce strict Sender Policy Framework (SPF), DomainKeys Identified Mail (DKIM), and Domain-based Message Authentication, Reporting, and Conformance (DMARC) `p=reject` policies on both [vcol.ac.uk](https://www.virustotal.com/gui/domain/vcol.ac.uk) and [vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcoll.ac.uk) to prevent domain spoofing.
   * Secure email endpoints including [mailgate.vcol.ac.uk](https://www.virustotal.com/gui/domain/mailgate.vcol.ac.uk), [mailgate.vcoll.ac.uk](https://www.virustotal.com/gui/domain/mailgate.vcoll.ac.uk), and [mail.vcoll.ac.uk](https://www.virustotal.com/gui/domain/mail.vcoll.ac.uk) behind multi-factor authentication (MFA) and modern email security gateways.

2. **Web Application & Endpoint Shielding**:
   * Inspect web application frameworks hosted under [vcollwebapps.vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcollwebapps.vcoll.ac.uk) and the root web application at [https://vcoll.ac.uk/](https://www.virustotal.com/gui/url/040428db2d3c82be480ba22f9269b6b863415c04b845e571ece9ed360919d4da) for web application vulnerabilities (e.g., OWASP Top 10).

3. **Legacy Infrastructure Auditing**:
   * Validate that historical IP addresses [88.150.168.58](https://www.virustotal.com/gui/ip-address/88.150.168.58) and [81.136.195.173](https://www.virustotal.com/gui/ip-address/81.136.195.173) no longer retain administrative access to organizational networks or host abandoned services.

### Threat Detection Rules (Draft YARA Rule)

The following proactive YARA rule is drafted to assist SOC and hunting teams in detecting potential credential harvesting pages or phishing templates impersonating these organization assets:

```yara
rule Hunt_Academic_Phishing_Landing_Page {
    meta:
        description = "Detects potential phishing templates targeting academic mail and web applications"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Risk Assessment - vcoll.ac.uk"

    strings:
        $hdr1 = "<form" ascii wide case_insensitive
        $hdr2 = "type=\"password\"" ascii wide case_insensitive
        $brand1 = "vcoll" ascii wide case_insensitive
        $brand2 = "autodiscover" ascii wide case_insensitive
        $mail1 = "mailgate" ascii wide case_insensitive
        $mail2 = "vcollwebapps" ascii wide case_insensitive

    condition:
        all of ($hdr*) and 2 of ($brand*, $mail*)
}
```

### Network Monitoring & Blocklist Review Candidates

* **Historical IP Addresses (For Auditing & Verification)**:
  * [88.150.168.58](https://www.virustotal.com/gui/ip-address/88.150.168.58)
  * [81.136.195.173](https://www.virustotal.com/gui/ip-address/81.136.195.173)
* **Monitored Domain Assets**:
  * [vcol.ac.uk](https://www.virustotal.com/gui/domain/vcol.ac.uk)
  * [vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcoll.ac.uk)

---

## IV. Key Threats Identified

### Categorized Malicious Analysis

| Severity Level | Threat Details | Status / Detections |
| :--- | :--- | :--- |
| **Critical** | None Identified | 0 Malicious Indicators |
| **High** | None Identified | 0 Malicious Indicators |
| **Medium** | None Identified | 0 Malicious Indicators |
| **Low** | Surface Exposure of Administrative/Mail Subdomains | Informational Risk |

No malicious payloads, malware files, C2 operational nodes, or malicious URL payloads were identified in the telemetry submitted for [vcol.ac.uk](https://www.virustotal.com/gui/domain/vcol.ac.uk) or [vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcoll.ac.uk).

---

## V. Undetected/Benign Observations

All assets in the dataset currently show **UNDETECTED** status across security vendors. Below is the detailed inventory of observed benign assets and their functional classification:

### 1. Primary Domains
* [vcol.ac.uk](https://www.virustotal.com/gui/domain/vcol.ac.uk): Clean verdict (0/91 vendors). Primary institutional domain structure.
* [vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcoll.ac.uk): Clean verdict (0/91 vendors). Secondary institutional domain structure.

### 2. Analyzed URL Endpoints
* [https://vcoll.ac.uk/](https://www.virustotal.com/gui/url/040428db2d3c82be480ba22f9269b6b863415c04b845e571ece9ed360919d4da): Clean verdict (0/90 vendors). Standard web landing portal.

### 3. Subdomains & Operational Infrastructure
* **Email & Security Gateways**:
  * [mailgate.vcol.ac.uk](https://www.virustotal.com/gui/domain/mailgate.vcol.ac.uk)
  * [mailgate.vcoll.ac.uk](https://www.virustotal.com/gui/domain/mailgate.vcoll.ac.uk)
  * [vcollmail.vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcollmail.vcoll.ac.uk)
  * [mail.vcoll.ac.uk](https://www.virustotal.com/gui/domain/mail.vcoll.ac.uk)
* **Mail Protocol Endpoints**:
  * [pop.vcoll.ac.uk](https://www.virustotal.com/gui/domain/pop.vcoll.ac.uk)
  * [smtp.vcoll.ac.uk](https://www.virustotal.com/gui/domain/smtp.vcoll.ac.uk)
  * [imap.vcoll.ac.uk](https://www.virustotal.com/gui/domain/imap.vcoll.ac.uk)
  * [autodiscover.vcoll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.vcoll.ac.uk)
* **Web Portals & Hybrid Services**:
  * [www.vcoll.ac.uk](https://www.virustotal.com/gui/domain/www.vcoll.ac.uk)
  * [vcollwebapps.vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcollwebapps.vcoll.ac.uk)
  * [hybrid.vcoll.ac.uk](https://www.virustotal.com/gui/domain/hybrid.vcoll.ac.uk)
  * [vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcoll.ac.uk) (Self-referential subdomain)

### 4. Historical IP Address Resolution Records
* [88.150.168.58](https://www.virustotal.com/gui/ip-address/88.150.168.58): Resolution timestamp recorded on 2019-04-06.
* [81.136.195.173](https://www.virustotal.com/gui/ip-address/81.136.195.173): Resolution timestamp recorded on 2015-08-08.

**Conclusion**: The infrastructure currently exhibits no active malicious indicators. Security posture efforts should remain focused on baseline perimeter hygiene and defensive protection of key identity/email gateways.

---

## Target (DOMAIN): [vcol.ac.uk](https://www.virustotal.com/gui/domain/vcol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mailgate.vcol.ac.uk](https://www.virustotal.com/gui/domain/mailgate.vcol.ac.uk)
---
## Target (DOMAIN): [vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://vcoll.ac.uk/](https://www.virustotal.com/gui/url/040428db2d3c82be480ba22f9269b6b863415c04b845e571ece9ed360919d4da) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [88.150.168.58](https://www.virustotal.com/gui/ip-address/88.150.168.58) *(Date: 2019-04-06)*
  - [81.136.195.173](https://www.virustotal.com/gui/ip-address/81.136.195.173) *(Date: 2015-08-08)*
- **Subdomains**:
  - [hybrid.vcoll.ac.uk](https://www.virustotal.com/gui/domain/hybrid.vcoll.ac.uk)
  - [mailgate.vcoll.ac.uk](https://www.virustotal.com/gui/domain/mailgate.vcoll.ac.uk)
  - [vcollmail.vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcollmail.vcoll.ac.uk)
  - [pop.vcoll.ac.uk](https://www.virustotal.com/gui/domain/pop.vcoll.ac.uk)
  - [smtp.vcoll.ac.uk](https://www.virustotal.com/gui/domain/smtp.vcoll.ac.uk)
  - [autodiscover.vcoll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.vcoll.ac.uk)
  - [mail.vcoll.ac.uk](https://www.virustotal.com/gui/domain/mail.vcoll.ac.uk)
  - [imap.vcoll.ac.uk](https://www.virustotal.com/gui/domain/imap.vcoll.ac.uk)
  - [vcollwebapps.vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcollwebapps.vcoll.ac.uk)
  - [vcoll.ac.uk](https://www.virustotal.com/gui/domain/vcoll.ac.uk)
  - [www.vcoll.ac.uk](https://www.virustotal.com/gui/domain/www.vcoll.ac.uk)
---