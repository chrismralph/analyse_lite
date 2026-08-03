# GTI Analysis Report
Generated on: 2026-07-31 13:28:48


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `queens.ac.uk`

## I. Executive Summary

This Executive Risk Report presents a threat intelligence analysis of the primary domain **[queens.ac.uk](https://www.virustotal.com/gui/domain/queens.ac.uk)** and its associated digital infrastructure based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI).

The overall risk verdict for **[queens.ac.uk](https://www.virustotal.com/gui/domain/queens.ac.uk)** is **UNDETECTED**, with **0 out of 91** security vendors flagging the domain as malicious or suspicious. The overall severity level across the entire analyzed footprint is assessed as **NONE**.

### Key Findings
* **Zero Malicious Flags**: All associated URLs, historical IP resolutions, and subdomains analyzed return benign verdicts across standard threat intelligence vendors.
* **Attack Surface Footprint**: The domain hosts typical academic and administrative infrastructure. A total of 14 subdomains were identified, including email servers ([exchange.queens.ac.uk](https://www.virustotal.com/gui/domain/exchange.queens.ac.uk), [ex1.queens.ac.uk](https://www.virustotal.com/gui/domain/ex1.queens.ac.uk)), identity/directory services ([dc1.queens.ac.uk](https://www.virustotal.com/gui/domain/dc1.queens.ac.uk)), remote access portals ([gateway.queens.ac.uk](https://www.virustotal.com/gui/domain/gateway.queens.ac.uk)), and learning platforms ([learning.queens.ac.uk](https://www.virustotal.com/gui/domain/learning.queens.ac.uk)).
* **Infrastructure Evolution**: Historical IP resolution telemetry indicates hosting migration across major cloud and educational networks, moving from DigitalOcean in 2015 ([178.62.115.69](https://www.virustotal.com/gui/ip-address/178.62.115.69)) to JANET academic infrastructure in 2019 ([195.62.29.223](https://www.virustotal.com/gui/ip-address/195.62.29.223)), and Google Cloud Platform in 2024 ([35.214.61.120](https://www.virustotal.com/gui/ip-address/35.214.61.120)).

No active malware payloads, command-and-control (C2) activity, or malicious communications were identified in relation to this domain.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence data, **no Advanced Persistent Threat (APT) groups, known threat actors, or active cybercrime campaigns** are currently linked to **[queens.ac.uk](https://www.virustotal.com/gui/domain/queens.ac.uk)** or its associated subdomains.

### Intelligence Context
While no active attribution exists within the dataset, higher education domains (`.ac.uk`) represent high-value targets for threat actors seeking:
1. **Credential Harvesting**: Targeting learning portals like **[learning.queens.ac.uk](https://www.virustotal.com/gui/domain/learning.queens.ac.uk)** and webmail portals like **[exchange.queens.ac.uk](https://www.virustotal.com/gui/domain/exchange.queens.ac.uk)** to gain initial access.
2. **Research Exfiltration**: Targeting specialized academic systems or internal application servers such as **[tqfc-nht-app01.queens.ac.uk](https://www.virustotal.com/gui/domain/tqfc-nht-app01.queens.ac.uk)**.
3. **Domain Reputation Exploitation**: Hijacking legitimate academic subdomains or email relays (**[autodiscover.queens.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.queens.ac.uk)**) to bypass SPF/DKIM/DMARC checks for outbound spear-phishing.

Continuous threat surface monitoring is recommended to ensure these unflagged assets remain uncompromised.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Subdomain Security & DNS Hygiene**:
   * Review externally exposed internal naming conventions (e.g., **[dc1.queens.ac.uk](https://www.virustotal.com/gui/domain/dc1.queens.ac.uk)**). Restrict external DNS disclosure of internal Active Directory infrastructure names to prevent adversary reconnaissance.
2. **Access Control & Identity Defense**:
   * Enforce mandatory Multi-Factor Authentication (MFA) across all authentication interfaces, specifically **[exchange.queens.ac.uk](https://www.virustotal.com/gui/domain/exchange.queens.ac.uk)**, **[gateway.queens.ac.uk](https://www.virustotal.com/gui/domain/gateway.queens.ac.uk)**, and portal subdomains (**[studentadv.queens.ac.uk](https://www.virustotal.com/gui/domain/studentadv.queens.ac.uk)**, **[staffadv.queens.ac.uk](https://www.virustotal.com/gui/domain/staffadv.queens.ac.uk)**).
3. **Proactive Brand Protection**:
   * Monitor for typosquatting domains and unauthorized credential harvesting pages targeting **[queens.ac.uk](https://www.virustotal.com/gui/domain/queens.ac.uk)** branding.

### Draft YARA Rule Syntax

The following YARA rule is provided for proactive hunting against potential phishing landing pages or rogue HTML pages attempting to clone official **[queens.ac.uk](https://www.virustotal.com/gui/domain/queens.ac.uk)** web interfaces:

```yara
rule Academic_Portal_Impersonation_Hunter {
    meta:
        author = "Senior CTI Analyst"
        description = "Detects potential credential harvesting forms targeting Queen's academic portals"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $dom1 = "queens.ac.uk" ascii wide nocase
        $sub1 = "learning.queens.ac.uk" ascii wide nocase
        $sub2 = "exchange.queens.ac.uk" ascii wide nocase
        $sub3 = "autodiscover.queens.ac.uk" ascii wide nocase
        
        $form1 = "<form" ascii wide nocase
        $type1 = "type=\"password\"" ascii wide nocase
        $action = "action=\"http" ascii wide nocase
    condition:
        $dom1 and $form1 and $type1 and ($action or any of ($sub*))
}
```

### Network Blocklist Candidates

* **Malicious IPs**: **None**. (All associated IP addresses—**[35.214.61.120](https://www.virustotal.com/gui/ip-address/35.214.61.120)**, **[195.62.29.223](https://www.virustotal.com/gui/ip-address/195.62.29.223)**, and **[178.62.115.69](https://www.virustotal.com/gui/ip-address/178.62.115.69)**—are legitimate operational or cloud infrastructure). Blocklisting is **NOT recommended**.
* **Malicious Domains**: **None**. Blocklisting **[queens.ac.uk](https://www.virustotal.com/gui/domain/queens.ac.uk)** or its subdomains is **NOT recommended** as doing so would interrupt legitimate operational traffic.

---

## IV. Key Threats Identified

A thorough evaluation of all files, URLs, and network elements connected to **[queens.ac.uk](https://www.virustotal.com/gui/domain/queens.ac.uk)** yielded no active threats or malicious binaries.

### Severity Categorization Analysis

| Severity Level | Threat Count | Description / Specific Artifacts |
| :--- | :--- | :--- |
| **Critical** | **0** | No critical threats, malware, or active exploits identified. |
| **High** | **0** | No high-severity malicious indicators found. |
| **Medium** | **0** | No active phishing or C2 infrastructure observed. |
| **Low / Info** | **Low Risk** | External exposure of infrastructure naming conventions (e.g., Domain Controllers, Mail Servers, Internal Gateways via public DNS resolution). |

---

## V. Undetected/Benign Observations

All observed infrastructure artifacts in the provided dataset are clean and serve benign, operational functions for the educational organization.

### 1. Associated URLs
All analyzed HTTP/HTTPS endpoints yielded 0 vendor detections:
* **[http://www.queens.ac.uk/](https://www.virustotal.com/gui/url/6500e4dbbb8213327c5d3da416273513e532abbc1dae4a61272d31eaa9aa224d)** (0/92 malicious) – Standard web landing redirect.
* **[https://queens.ac.uk/](https://www.virustotal.com/gui/url/b0ad9c465411ba56800254ad951e69a5a4db5cbff44dff14e86d9a8713683a2a)** (0/93 malicious) – Secure main domain endpoint.
* **[http://queens.ac.uk/](https://www.virustotal.com/gui/url/5df8190524b7f5db754191fb42d863e5876dbb36feb19f707ad34abdcab5c877)** (0/93 malicious) – Unencrypted HTTP root endpoint.
* **[https://learning.queens.ac.uk/](https://www.virustotal.com/gui/url/4fb77a63ce0fb4b95d298bde758239c70bd916a32d8285fc493cc335e07d8698)** (0/98 malicious) – Virtual Learning Environment (VLE) / LMS portal.
* **[https://www.queens.ac.uk/](https://www.virustotal.com/gui/url/3ba51d8ef3c48a72418f41da3e21e0631336cf7d565c2504b7abea72c6528f64)** (0/96 malicious) – Primary secure institutional portal.

### 2. IP / Domain Resolutions
* **[35.214.61.120](https://www.virustotal.com/gui/ip-address/35.214.61.120)** *(Resolved: 2024-04-07)*: Google Cloud Platform (GCP) hosting instance.
* **[195.62.29.223](https://www.virustotal.com/gui/ip-address/195.62.29.223)** *(Resolved: 2019-11-05)*: JANET (UK Higher Education & Research Network) infrastructure.
* **[178.62.115.69](https://www.virustotal.com/gui/ip-address/178.62.115.69)** *(Resolved: 2015-06-17)*: DigitalOcean cloud host (Historical).

### 3. Subdomains Breakdown
The following subdomains represent benign administrative and operational services:
* **Core Institutional Web Services**: **[queens.ac.uk](https://www.virustotal.com/gui/domain/queens.ac.uk)**, **[www.queens.ac.uk](https://www.virustotal.com/gui/domain/www.queens.ac.uk)**, **[a120.queens.ac.uk](https://www.virustotal.com/gui/domain/a120.queens.ac.uk)**.
* **Academic & Student Portals**: **[learning.queens.ac.uk](https://www.virustotal.com/gui/domain/learning.queens.ac.uk)**, **[studentadv.queens.ac.uk](https://www.virustotal.com/gui/domain/studentadv.queens.ac.uk)**, **[staffadv.queens.ac.uk](https://www.virustotal.com/gui/domain/staffadv.queens.ac.uk)**, **[advantage.queens.ac.uk](https://www.virustotal.com/gui/domain/advantage.queens.ac.uk)**.
* **Messaging & Directory Services**: **[autodiscover.queens.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.queens.ac.uk)**, **[exchange.queens.ac.uk](https://www.virustotal.com/gui/domain/exchange.queens.ac.uk)**, **[ex1.queens.ac.uk](https://www.virustotal.com/gui/domain/ex1.queens.ac.uk)**, **[st1.queens.ac.uk](https://www.virustotal.com/gui/domain/st1.queens.ac.uk)**.
* **Infrastructure & Internal Gateways**: **[dc1.queens.ac.uk](https://www.virustotal.com/gui/domain/dc1.queens.ac.uk)**, **[gateway.queens.ac.uk](https://www.virustotal.com/gui/domain/gateway.queens.ac.uk)**, **[tqfc-nht-app01.queens.ac.uk](https://www.virustotal.com/gui/domain/tqfc-nht-app01.queens.ac.uk)**.

---

## Target (DOMAIN): [queens.ac.uk](https://www.virustotal.com/gui/domain/queens.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.queens.ac.uk/](https://www.virustotal.com/gui/url/6500e4dbbb8213327c5d3da416273513e532abbc1dae4a61272d31eaa9aa224d) *(Verdict: 0/92 malicious)*
  - [https://queens.ac.uk/](https://www.virustotal.com/gui/url/b0ad9c465411ba56800254ad951e69a5a4db5cbff44dff14e86d9a8713683a2a) *(Verdict: 0/93 malicious)*
  - [http://queens.ac.uk/](https://www.virustotal.com/gui/url/5df8190524b7f5db754191fb42d863e5876dbb36feb19f707ad34abdcab5c877) *(Verdict: 0/93 malicious)*
  - [https://learning.queens.ac.uk/](https://www.virustotal.com/gui/url/4fb77a63ce0fb4b95d298bde758239c70bd916a32d8285fc493cc335e07d8698) *(Verdict: 0/98 malicious)*
  - [https://www.queens.ac.uk/](https://www.virustotal.com/gui/url/3ba51d8ef3c48a72418f41da3e21e0631336cf7d565c2504b7abea72c6528f64) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.61.120](https://www.virustotal.com/gui/ip-address/35.214.61.120) *(Date: 2024-04-07)*
  - [195.62.29.223](https://www.virustotal.com/gui/ip-address/195.62.29.223) *(Date: 2019-11-05)*
  - [178.62.115.69](https://www.virustotal.com/gui/ip-address/178.62.115.69) *(Date: 2015-06-17)*
- **Subdomains**:
  - [queens.ac.uk](https://www.virustotal.com/gui/domain/queens.ac.uk)
  - [tqfc-nht-app01.queens.ac.uk](https://www.virustotal.com/gui/domain/tqfc-nht-app01.queens.ac.uk)
  - [learning.queens.ac.uk](https://www.virustotal.com/gui/domain/learning.queens.ac.uk)
  - [studentadv.queens.ac.uk](https://www.virustotal.com/gui/domain/studentadv.queens.ac.uk)
  - [dc1.queens.ac.uk](https://www.virustotal.com/gui/domain/dc1.queens.ac.uk)
  - [autodiscover.queens.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.queens.ac.uk)
  - [staffadv.queens.ac.uk](https://www.virustotal.com/gui/domain/staffadv.queens.ac.uk)
  - [st1.queens.ac.uk](https://www.virustotal.com/gui/domain/st1.queens.ac.uk)
  - [ex1.queens.ac.uk](https://www.virustotal.com/gui/domain/ex1.queens.ac.uk)
  - [advantage.queens.ac.uk](https://www.virustotal.com/gui/domain/advantage.queens.ac.uk)
  - [exchange.queens.ac.uk](https://www.virustotal.com/gui/domain/exchange.queens.ac.uk)
  - [a120.queens.ac.uk](https://www.virustotal.com/gui/domain/a120.queens.ac.uk)
  - [gateway.queens.ac.uk](https://www.virustotal.com/gui/domain/gateway.queens.ac.uk)
  - [www.queens.ac.uk](https://www.virustotal.com/gui/domain/www.queens.ac.uk)
---