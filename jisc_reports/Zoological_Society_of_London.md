# GTI Analysis Report
Generated on: 2026-07-31 13:51:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for `ioz.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date:** July 31, 2026  
**Target Assessed:** [`ioz.ac.uk`](https://www.virustotal.com/gui/domain/ioz.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the domain [`ioz.ac.uk`](https://www.virustotal.com/gui/domain/ioz.ac.uk) (Institute of Zoology, UK academic domain) and its associated infrastructure assets utilizing VirusTotal/GTI telemetry. 

The evaluation returned an overall verdict of **UNDETECTED** with a threat severity rating of **NONE**. Out of 91 security vendors evaluated, zero (0/91) flagged the root domain or associated web resources as malicious or suspicious. Network resolution histories indicate stable historical routing to legacy IP blocks. No active malicious files, compromised subdomains, or malicious communication endpoints were identified within the target dataset. 

While the risk profile for [`ioz.ac.uk`](https://www.virustotal.com/gui/domain/ioz.ac.uk) remains negligible based on current data, academic and research organizations are historically targeted by nation-state threat actors for intellectual property theft and credential harvesting. Continued passive DNS monitoring, routine domain auditing, and protective security controls are recommended.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no explicit threat actors or adversary campaigns** have been identified actively targeting or abusing [`ioz.ac.uk`](https://www.virustotal.com/gui/domain/ioz.ac.uk). 

### Threat Context & Strategic Risk Analysis
Although no active adversary attribution is present in the dataset, educational and research domains (`*.ac.uk`) are frequently targeted in broader industry campaigns:
* **Academic Espionage & Credential Harvesting:** State-sponsored groups (e.g., APT35 / Silent Librarian / Cobalt Mirage) routinely deploy spear-phishing campaigns mirroring legitimate academic infrastructure to steal research data, login credentials, and institutional access.
* **Autodiscover & Mail Service Misconfiguration Risks:** Subdomains such as [`autodiscover.ioz.ac.uk`](https://www.virustotal.com/gui/domain/autodiscover.ioz.ac.uk) represent critical mail configuration endpoints. Threat actors often scan and attempt to exploit misconfigured Exchange autodiscover endpoints for password spraying or Man-in-the-Middle (MitM) credential interception.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Domain & Subdomain Hygiene:** Perform periodic DNS audits on discovered subdomains including [`www.ioz.ac.uk`](https://www.virustotal.com/gui/domain/www.ioz.ac.uk) and [`autodiscover.ioz.ac.uk`](https://www.virustotal.com/gui/domain/autodiscover.ioz.ac.uk) to prevent subdomain hijacking.
2. **Mail Server Security & Authentication:** Ensure strong SPF, DKIM, and DMARC enforcement across [`ioz.ac.uk`](https://www.virustotal.com/gui/domain/ioz.ac.uk) to prevent spoofing of academic personnel email addresses (such as those associated with [`http://mailto:oliver.wearn@ioz.ac.uk/`](https://www.virustotal.com/gui/url/a1fbb13acf132c447edc3d5f920573542c6f2c787e4a8b3dff3e67955231d1e4)).
3. **Continuous Monitoring:** Implement real-time SIEM logging for unexpected external connections originating from or pointing to historical host infrastructure.

### YARA Detection Syntax
To proactively detect potential spear-phishing HTML templates or malicious documents attempting to spoof or harvest credentials belonging to [`ioz.ac.uk`](https://www.virustotal.com/gui/domain/ioz.ac.uk), the following YARA rule has been drafted for deployment across EDR/NDR platforms:

```yara
rule Hunt_Academic_Phishing_IOZ {
    meta:
        description = "Detects suspicious HTML or phishing artifacts impersonating ioz.ac.uk"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Assessment"
    strings:
        $target_domain = "ioz.ac.uk" ascii wide nocase
        $auth_1 = "login" ascii wide nocase
        $auth_2 = "password" ascii wide nocase
        $auth_3 = "autodiscover" ascii wide nocase
        $suspicious_form = "<form" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and $target_domain and $suspicious_form and 2 of ($auth_*)
}
```

### Network Blocklist Candidates
*Note: The following infrastructure components were identified during historical resolution analysis. No malicious activity is currently detected on these IPs, but they should be placed on a **Watchlist** rather than hard blocking, to preserve legitimate research traffic.*

* **Monitored Domains:**
  * [`ioz.ac.uk`](https://www.virustotal.com/gui/domain/ioz.ac.uk)
  * [`www.ioz.ac.uk`](https://www.virustotal.com/gui/domain/www.ioz.ac.uk)
  * [`autodiscover.ioz.ac.uk`](https://www.virustotal.com/gui/domain/autodiscover.ioz.ac.uk)
* **Historical IP Address Watchlist (Resolution Date: 2019-11-21):**
  * [`96.45.83.102`](https://www.virustotal.com/gui/ip-address/96.45.83.102)
  * [`96.45.82.139`](https://www.virustotal.com/gui/ip-address/96.45.82.139)
  * [`96.45.82.83`](https://www.virustotal.com/gui/ip-address/96.45.82.83)
  * [`96.45.83.223`](https://www.virustotal.com/gui/ip-address/96.45.83.223)

---

## IV. Key Threats Identified

A complete breakdown of telemetry data indicates **no active malware samples, compromised payloads, or direct threat vectors** currently linked to this target.

| Severity Level | Threat Count | Status / Notes |
| :--- | :--- | :--- |
| **Critical** | 0 | No ransomware, zero-day exploits, or active C2 channels identified. |
| **High** | 0 | No confirmed malicious binaries, loaders, or remote access trojans (RATs). |
| **Medium** | 0 | No suspicious adware, grayware, or risky tools mapped to the assets. |
| **Low** | 0 | No minor security policy violations observed in telemetry. |

---

## V. Undetected/Benign Observations

All assets analyzed within this GTI dataset were categorized as benign, undetected, or legitimate institutional infrastructure.

### Detailed Asset Breakdown

1. **Root Domain:**
   * [`ioz.ac.uk`](https://www.virustotal.com/gui/domain/ioz.ac.uk): Flagged as **0/91 malicious** by security engines. Represents the core web domain of the Institute of Zoology.

2. **Associated URLs:**
   * [`http://ioz.ac.uk/`](https://www.virustotal.com/gui/url/dbdc0595a5be1cb36c8a7a94a6c7e026c4c5e7d1e59f2b9d21842e69d946a627): Main entry HTTP URL (**0/91 malicious**). Functions as standard academic web traffic redirect/endpoint.
   * [`http://mailto:oliver.wearn@ioz.ac.uk/`](https://www.virustotal.com/gui/url/a1fbb13acf132c447edc3d5f920573542c6f2c787e4a8b3dff3e67955231d1e4): Public mailto protocol link for academic staff (**0/89 malicious**). No spam or malicious distribution detected.

3. **Infrastructure & Subdomains:**
   * [`www.ioz.ac.uk`](https://www.virustotal.com/gui/domain/www.ioz.ac.uk): Standard public web server host header.
   * [`autodiscover.ioz.ac.uk`](https://www.virustotal.com/gui/domain/autodiscover.ioz.ac.uk): Essential Microsoft Exchange Autodiscover service utilized by email clients for automated configuration settings.
   * **Historical IP Resolutions:** IPs [`96.45.83.102`](https://www.virustotal.com/gui/ip-address/96.45.83.102), [`96.45.82.139`](https://www.virustotal.com/gui/ip-address/96.45.82.139), [`96.45.82.83`](https://www.virustotal.com/gui/ip-address/96.45.82.83), and [`96.45.83.223`](https://www.virustotal.com/gui/ip-address/96.45.83.223) represent valid historical hosting infrastructure recorded on 2019-11-21, exhibiting clean vendor records across security datasets.

---

## Target (DOMAIN): [ioz.ac.uk](https://www.virustotal.com/gui/domain/ioz.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ioz.ac.uk/](https://www.virustotal.com/gui/url/dbdc0595a5be1cb36c8a7a94a6c7e026c4c5e7d1e59f2b9d21842e69d946a627) *(Verdict: 0/91 malicious)*
  - [http://mailto:oliver.wearn@ioz.ac.uk/](https://www.virustotal.com/gui/url/a1fbb13acf132c447edc3d5f920573542c6f2c787e4a8b3dff3e67955231d1e4) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [96.45.83.102](https://www.virustotal.com/gui/ip-address/96.45.83.102) *(Date: 2019-11-21)*
  - [96.45.82.139](https://www.virustotal.com/gui/ip-address/96.45.82.139) *(Date: 2019-11-21)*
  - [96.45.82.83](https://www.virustotal.com/gui/ip-address/96.45.82.83) *(Date: 2019-11-21)*
  - [96.45.83.223](https://www.virustotal.com/gui/ip-address/96.45.83.223) *(Date: 2019-11-21)*
- **Subdomains**:
  - [ioz.ac.uk](https://www.virustotal.com/gui/domain/ioz.ac.uk)
  - [www.ioz.ac.uk](https://www.virustotal.com/gui/domain/www.ioz.ac.uk)
  - [autodiscover.ioz.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ioz.ac.uk)
---