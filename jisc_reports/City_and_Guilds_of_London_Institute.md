# GTI Analysis Report
Generated on: 2026-07-31 12:58:04


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Infrastructure Assessment

**Generated:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Infrastructure:** Academic/Institutional Domain Telemetry  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on two target primary web domains and their associated infrastructure assets:
* [city-and-guilds.ac.uk](https://www.virustotal.com/gui/domain/city-and-guilds.ac.uk)
* [cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/cityandguilds.ac.uk)

Based on global threat telemetry aggregated from 91 security vendor engines via VirusTotal/GTI, both domains exhibit a clean security posture with **0/91 malicious or suspicious flags**, resulting in an overall assessment verdict of **UNDETECTED** and a technical risk severity of **NONE**. 

### Risk Overview
| Target Domain | Detection Ratio | Risk Rating | Operational Context |
| :--- | :--- | :--- | :--- |
| [city-and-guilds.ac.uk](https://www.virustotal.com/gui/domain/city-and-guilds.ac.uk) | 0/91 | NONE | Primary Academic Domain Asset |
| [cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/cityandguilds.ac.uk) | 0/91 | NONE | Alternative Domain / Web Portal Infrastructure |

Although current static and behavioral telemetry reveals zero active technical compromise or malware hosting, academic and vocational training institutions remain high-value targets for credential harvesting, brand spoofing, and typosquatting campaigns. Continuous monitoring of passive DNS (pDNS) resolutions and associated edge infrastructure—such as the IP resolution [144.126.225.133](https://www.virustotal.com/gui/ip-address/144.126.225.133)—remains critical to ensure operational continuity and defend against strategic impersonation risks.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the time of analysis, **no known Threat Actors (APTs or Cybercrime Syndicates)** are directly linked or attributed to the infrastructure components evaluated in this dataset.

### Campaign Analysis
No active malicious campaigns (e.g., spear-phishing, dynamic C2 operations, payload distribution) were observed interacting with or leveraging [city-and-guilds.ac.uk](https://www.virustotal.com/gui/domain/city-and-guilds.ac.uk) or [cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/cityandguilds.ac.uk).

### Strategic Threat Context
While no attribution or campaign correlation exists in the current data, educational and certification bodies are routinely subject to:
1. **Brand Impersonation**: Malicious registration of lookalike domains (e.g., swapping hyphens or altered TLDs) intended to trick students or administrators.
2. **Credential Harvesting**: Creation of rogue authentication portals mirroring legitimate institutional domains to compromise single sign-on (SSO) credentials.

---

## III. Actionable Summary

To maintain defensive posture and preemptively mitigate risks associated with potential domain typosquatting or phishing kits referencing these assets, the following prioritized steps are recommended:

### Recommended Defense Actions
1. **Passive DNS Monitoring**: Implement automated alerts for new domain registrations containing variations of `cityandguilds` or `city-and-guilds`.
2. **Strict Email Authentication (SPF/DKIM/DMARC)**: Ensure both [city-and-guilds.ac.uk](https://www.virustotal.com/gui/domain/city-and-guilds.ac.uk) and [cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/cityandguilds.ac.uk) enforce a DMARC policy of `reject` to prevent unauthorized domain spoofing in phishing campaigns.
3. **Web Infrastructure Auditing**: Monitor resolved edge endpoints such as [144.126.225.133](https://www.virustotal.com/gui/ip-address/144.126.225.133) for unauthorized configuration changes or unauthorized sub-hosting.

### Proactive Threat Detection Rule
The following draft YARA rule is designed to proactively detect offline or scraped HTML phishing templates that impersonate the target domains or attempt credential theft targeting users of these portals.

```yara
rule Hunt_Phishing_CityAndGuilds_Impersonation {
    meta:
        description = "Detects web phishing templates and HTML pages targeting City & Guilds domain assets"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Proactive Threat Hunting"
    strings:
        $str_brand1 = "City & Guilds" ascii wide nocase
        $str_brand2 = "cityandguilds" ascii wide nocase
        $str_domain1 = "city-and-guilds.ac.uk" ascii wide nocase
        $str_domain2 = "cityandguilds.ac.uk" ascii wide nocase

        $phish_elem1 = "type=\"password\"" ascii wide nocase
        $phish_elem2 = "name=\"login\"" ascii wide nocase
        $phish_elem3 = "action=\"http" ascii wide nocase
    condition:
        (uint16(0) == 0x213C or uint16(0) == 0x3C21 or uint16(0) == 0x3C21) and
        (any of ($str_*)) and
        (2 of ($phish_elem*))
}
```

### Network Infrastructure Candidates
The infrastructure assets below were observed in telemetry. While currently rated as clean/benign, security teams should include them in normal administrative traffic allowlists and monitor them for anomalous activity:

* **Primary Domains**:
  * [city-and-guilds.ac.uk](https://www.virustotal.com/gui/domain/city-and-guilds.ac.uk)
  * [cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/cityandguilds.ac.uk)
* **Associated Subdomains**:
  * [www.city-and-guilds.ac.uk](https://www.virustotal.com/gui/domain/www.city-and-guilds.ac.uk)
  * [www.cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/www.cityandguilds.ac.uk)
* **Resolved Infrastructure IP**:
  * [144.126.225.133](https://www.virustotal.com/gui/ip-address/144.126.225.133)

---

## IV. Key Threats Identified

### Malicious File Analysis
* **High / Critical Severity Files**: None identified.
* **Medium Severity Files**: None identified.
* **Low Severity Files**: None identified.

*Assessment Summary*: Across all security providers, no executable binaries, documents, scripts, or network artifacts associated with these domains yielded malicious detection signatures.

---

## V. Undetected / Benign Observations

The telemetry indicates that all evaluated domain artifacts are legitimate institutional domain endpoints with zero vendor flagging.

### Infrastructure Detailed Analysis

1. **[city-and-guilds.ac.uk](https://www.virustotal.com/gui/domain/city-and-guilds.ac.uk)**
   * **Verdict**: UNDETECTED (0/91 engines)
   * **Severity**: NONE
   * **Subdomains**: [www.city-and-guilds.ac.uk](https://www.virustotal.com/gui/domain/www.city-and-guilds.ac.uk)
   * **Observation**: Primary domain format featuring standard hyphenation. Exhibits clean reputation scores across all active threat security vendors.

2. **[cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/cityandguilds.ac.uk)**
   * **Verdict**: UNDETECTED (0/91 engines)
   * **Severity**: NONE
   * **Subdomains**: [www.cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/www.cityandguilds.ac.uk)
   * **Resolutions**: Recorded active resolution to IP address [144.126.225.133](https://www.virustotal.com/gui/ip-address/144.126.225.133) (Historical resolution date: April 19, 2024).
   * **Observation**: Non-hyphenated variant domain asset utilized for institutional traffic routing and web application mapping.

3. **[144.126.225.133](https://www.virustotal.com/gui/ip-address/144.126.225.133)**
   * **Role**: Communicating Infrastructure / Hosting Node
   * **Assessment**: Represents the host server supporting web traffic for [cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/cityandguilds.ac.uk). Currently clear of any malicious associations or blacklisting flags.

---

## Target (DOMAIN): [city-and-guilds.ac.uk](https://www.virustotal.com/gui/domain/city-and-guilds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.city-and-guilds.ac.uk](https://www.virustotal.com/gui/domain/www.city-and-guilds.ac.uk)
---
## Target (DOMAIN): [cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/cityandguilds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [144.126.225.133](https://www.virustotal.com/gui/ip-address/144.126.225.133) *(Date: 2024-04-19)*
- **Subdomains**:
  - [www.cityandguilds.ac.uk](https://www.virustotal.com/gui/domain/www.cityandguilds.ac.uk)
---