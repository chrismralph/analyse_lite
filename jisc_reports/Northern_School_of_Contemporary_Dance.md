# GTI Analysis Report
Generated on: 2026-07-31 13:25:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Target Subject:** Domain Infrastructure Analysis – [nscd.ac.uk](https://www.virustotal.com/gui/domain/nscd.ac.uk)  
**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain [nscd.ac.uk](https://www.virustotal.com/gui/domain/nscd.ac.uk) using aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). 

The macro assessment verdict for [nscd.ac.uk](https://www.virustotal.com/gui/domain/nscd.ac.uk) is **UNDETECTED** with a vendor detection score of **0/91** and a calculated threat severity of **NONE**. Primary communication channels and web entry points tested—including [http://nscd.ac.uk/](https://www.virustotal.com/gui/url/64bbec5c3e43bcc445694de0217a59933d6125f93963ea7529729213e5581329), [http://www.nscd.ac.uk/](https://www.virustotal.com/gui/url/32ddf55b2d582d19f73a1eae415ca2038bee9b5769843ea2683de0f4cf2b57f2), [https://nscd.ac.uk/](https://www.virustotal.com/gui/url/afd235082c1325f0ff3bd1ea292acc0cd8c1168b040b14ead2c18eede79e07d0), and [http://estream.nscd.ac.uk/](https://www.virustotal.com/gui/url/ae896e245bcf89463e716481ef9c74a903cf1d279e53c24723f36f0d470d9fbb)—yielded clean verdicts across security engines.

Despite the absence of active malicious flags, continuous attack surface monitoring reveals fifteen (15) subdomains and historical infrastructure resolutions that require ongoing management. Notably, the domain historically resolved to IP address [185.220.61.51](https://www.virustotal.com/gui/ip-address/185.220.61.51) on 2024-05-12, an IP range commonly associated with privacy proxies and Tor exit nodes. Furthermore, public access interfaces such as [owa.nscd.ac.uk](https://www.virustotal.com/gui/domain/owa.nscd.ac.uk), [exchange.nscd.ac.uk](https://www.virustotal.com/gui/domain/exchange.nscd.ac.uk), [remote.nscd.ac.uk](https://www.virustotal.com/gui/domain/remote.nscd.ac.uk), and [ftp.nscd.ac.uk](https://www.virustotal.com/gui/domain/ftp.nscd.ac.uk) expand the external threat surface, representing prime targets for credential harvesting, brute-force attacks, and exploitation.

---

## II. Threat Actors and Campaigns

Based on current telemetry, **no explicit Threat Actors or active Cyber Campaigns** are directly linked to [nscd.ac.uk](https://www.virustotal.com/gui/domain/nscd.ac.uk) or its sub-entities in the analyzed dataset. 

However, contextual threat intelligence highlights specific operational risks based on infrastructure patterns:

1. **Anonymization & Proxy Infrastructure Exposure:** The resolution on 2024-05-12 to [185.220.61.51](https://www.virustotal.com/gui/ip-address/185.220.61.51) places the domain's historical telemetry in proximity to anonymization networks (e.g., Tor exit points). Threat actors frequently utilize these networks for initial reconnaissance, masking command-and-control (C2) traffic, or attempting unauthorized administrative access.
2. **Academic & Enterprise Targeting:** Enterprise mail and remote management subdomains such as [exchange.nscd.ac.uk](https://www.virustotal.com/gui/domain/exchange.nscd.ac.uk) and [owa.nscd.ac.uk](https://www.virustotal.com/gui/domain/owa.nscd.ac.uk) fall into threat profiles targeted by initial access brokers (IABs) and state-sponsored Advanced Persistent Threat (APT) groups seeking persistence inside educational and research institutes via vulnerability exploitation (e.g., Microsoft Exchange remote code execution flaws) or spear-phishing.

---

## III. Actionable Summary

### Remediation & Defense Prioritization
1. **Audit Remote & Email Interfaces:** Enforce strict Multi-Factor Authentication (MFA), IP whitelisting, and rate-limiting across administrative and access portals including [owa.nscd.ac.uk](https://www.virustotal.com/gui/domain/owa.nscd.ac.uk), [exchange.nscd.ac.uk](https://www.virustotal.com/gui/domain/exchange.nscd.ac.uk), [remote.nscd.ac.uk](https://www.virustotal.com/gui/domain/remote.nscd.ac.uk), and [mail.nscd.ac.uk](https://www.virustotal.com/gui/domain/mail.nscd.ac.uk).
2. **Filter Anonymized Traffic:** Monitor and apply heightened inspection rules for inbound/outbound connections involving historical hosting infrastructure, specifically IP [185.220.61.51](https://www.virustotal.com/gui/ip-address/185.220.61.51).
3. **Subdomain Hygiene & Decommissioning:** Perform an audit of stale or legacy services such as [heritage.nscd.ac.uk](https://www.virustotal.com/gui/domain/heritage.nscd.ac.uk), [slotproject.nscd.ac.uk](https://www.virustotal.com/gui/domain/slotproject.nscd.ac.uk), and legacy file transfers on [ftp.nscd.ac.uk](https://www.virustotal.com/gui/domain/ftp.nscd.ac.uk) to prevent subdomain hijacking (DNS dangling risks).

### Proactive Threat Hunting Rules (YARA)
The following YARA rule is drafted for deployment on web servers (e.g., IIS hosting Outlook Web App/Exchange interfaces) to detect generic webshell implants or unauthorized code execution attempts across exposed endpoints:

```yara
rule ThreatHunt_Academic_WebShell_Implant {
    meta:
        description = "Detects generic ASPX webshells or malicious code execution attempts targeting exposed exchange and web portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $aspx_header = "<%@ Page Language=" ascii case-insensitive
        $proc_start = "System.Diagnostics.Process" ascii
        $cmd_1 = "cmd.exe" ascii case-insensitive
        $cmd_2 = "powershell.exe" ascii case-insensitive
        $enc_payload = "Convert.FromBase64String" ascii
    condition:
        uint16(0) == 0x3C25 and $aspx_header and $proc_start and (1 of ($cmd_*) or $enc_payload)
}
```

### Network Blocklist & Infrastructure Monitoring Candidates
The following network indicators should be added to SIEM/EDR detection lists for telemetry monitoring:

* **Suspicious/Anonymized IP Resolutions:**
  * [185.220.61.51](https://www.virustotal.com/gui/ip-address/185.220.61.51) *(Associated with Tor/Privacy Nodes)*
  * [185.166.129.25](https://www.virustotal.com/gui/ip-address/185.166.129.25) *(Historical Resolution)*
  * [162.13.249.235](https://www.virustotal.com/gui/ip-address/162.13.249.235) *(Historical Resolution)*

* **High-Value Subdomain Monitoring Candidates:**
  * [owa.nscd.ac.uk](https://www.virustotal.com/gui/domain/owa.nscd.ac.uk)
  * [exchange.nscd.ac.uk](https://www.virustotal.com/gui/domain/exchange.nscd.ac.uk)
  * [remote.nscd.ac.uk](https://www.virustotal.com/gui/domain/remote.nscd.ac.uk)
  * [ftp.nscd.ac.uk](https://www.virustotal.com/gui/domain/ftp.nscd.ac.uk)

---

## IV. Key Threats Identified

No malicious payloads, malware executables, or specific file hashes were reported in the provided intelligence dataset. Consequently, key risk drivers are evaluated by external exposure severity:

### Critical / High Severity
* **None Detected.** No file samples or malicious URLs currently trigger security vendor alerts.

### Medium Severity (Attack Surface Vulnerabilities)
* **Webmail & Identity Access Endpoints:** 
  * [owa.nscd.ac.uk](https://www.virustotal.com/gui/domain/owa.nscd.ac.uk)
  * [exchange.nscd.ac.uk](https://www.virustotal.com/gui/domain/exchange.nscd.ac.uk)
  * [mail.nscd.ac.uk](https://www.virustotal.com/gui/domain/mail.nscd.ac.uk)
  * *Risk:* Exposure of Microsoft Exchange interfaces presents a high-value vector for authentication bypass, pass-the-hash attacks, and password spraying.
* **Remote Access & File Transfer Services:**
  * [remote.nscd.ac.uk](https://www.virustotal.com/gui/domain/remote.nscd.ac.uk)
  * [ftp.nscd.ac.uk](https://www.virustotal.com/gui/domain/ftp.nscd.ac.uk)
  * [cloudstore.nscd.ac.uk](https://www.virustotal.com/gui/domain/cloudstore.nscd.ac.uk)
  * *Risk:* Unencrypted or unpatched file transfer and remote management interfaces increase susceptibility to unauthorized data exfiltration or initial network access.

---

## V. Undetected/Benign Observations

### Target & URL Health Assessment
All scanned URLs related to the apex domain return clean security records:
* Apex Domain: [nscd.ac.uk](https://www.virustotal.com/gui/domain/nscd.ac.uk) – **0/91 Malicious**
* Web Entry Point: [http://nscd.ac.uk/](https://www.virustotal.com/gui/url/64bbec5c3e43bcc445694de0217a59933d6125f93963ea7529729213e5581329) – **0/92 Malicious**
* World Wide Web Endpoint: [http://www.nscd.ac.uk/](https://www.virustotal.com/gui/url/32ddf55b2d582d19f73a1eae415ca2038bee9b5769843ea2683de0f4cf2b57f2) – **0/92 Malicious**
* HTTPS Secure Web Endpoint: [https://nscd.ac.uk/](https://www.virustotal.com/gui/url/afd235082c1325f0ff3bd1ea292acc0cd8c1168b040b14ead2c18eede79e07d0) – **0/92 Malicious**
* Media/Streaming Endpoint: [http://estream.nscd.ac.uk/](https://www.virustotal.com/gui/url/ae896e245bcf89463e716481ef9c74a903cf1d279e53c24723f36f0d470d9fbb) – **0/97 Malicious**

### Subdomain Inventory
The infrastructure consists of several subdomains supporting standard organizational, academic, and administrative capabilities:
* Financial & Administrative Systems: [fms.nscd.ac.uk](https://www.virustotal.com/gui/domain/fms.nscd.ac.uk)
* Digital Learning & Media Portals: [digital.nscd.ac.uk](https://www.virustotal.com/gui/domain/digital.nscd.ac.uk), [estream.nscd.ac.uk](https://www.virustotal.com/gui/domain/estream.nscd.ac.uk)
* Student Management & Admissions: [applyto.nscd.ac.uk](https://www.virustotal.com/gui/domain/applyto.nscd.ac.uk), [enterpriseenrollment.nscd.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.nscd.ac.uk), [cap.nscd.ac.uk](https://www.virustotal.com/gui/domain/cap.nscd.ac.uk)
* Specialized/Project Portals: [heritage.nscd.ac.uk](https://www.virustotal.com/gui/domain/heritage.nscd.ac.uk), [slotproject.nscd.ac.uk](https://www.virustotal.com/gui/domain/slotproject.nscd.ac.uk)

### Historical Resolution Timeline
Historical IP mapping indicates past server migrations or proxy usage:
* **2024-05-12:** Resolved to [185.220.61.51](https://www.virustotal.com/gui/ip-address/185.220.61.51)
* **2020-02-14:** Resolved to [185.166.129.25](https://www.virustotal.com/gui/ip-address/185.166.129.25)
* **2019-11-25:** Resolved to [162.13.249.235](https://www.virustotal.com/gui/ip-address/162.13.249.235)

Overall, while [nscd.ac.uk](https://www.virustotal.com/gui/domain/nscd.ac.uk) exhibits a clean security posture today, security personnel should maintain routine vigilance over exposed remote management subdomains to ensure security controls remain robust against emerging threat vectors.

---

## Target (DOMAIN): [nscd.ac.uk](https://www.virustotal.com/gui/domain/nscd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nscd.ac.uk/](https://www.virustotal.com/gui/url/64bbec5c3e43bcc445694de0217a59933d6125f93963ea7529729213e5581329) *(Verdict: 0/92 malicious)*
  - [http://www.nscd.ac.uk/](https://www.virustotal.com/gui/url/32ddf55b2d582d19f73a1eae415ca2038bee9b5769843ea2683de0f4cf2b57f2) *(Verdict: 0/92 malicious)*
  - [https://nscd.ac.uk/](https://www.virustotal.com/gui/url/afd235082c1325f0ff3bd1ea292acc0cd8c1168b040b14ead2c18eede79e07d0) *(Verdict: 0/92 malicious)*
  - [http://estream.nscd.ac.uk/](https://www.virustotal.com/gui/url/ae896e245bcf89463e716481ef9c74a903cf1d279e53c24723f36f0d470d9fbb) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.220.61.51](https://www.virustotal.com/gui/ip-address/185.220.61.51) *(Date: 2024-05-12)*
  - [185.166.129.25](https://www.virustotal.com/gui/ip-address/185.166.129.25) *(Date: 2020-02-14)*
  - [162.13.249.235](https://www.virustotal.com/gui/ip-address/162.13.249.235) *(Date: 2019-11-25)*
- **Subdomains**:
  - [fms.nscd.ac.uk](https://www.virustotal.com/gui/domain/fms.nscd.ac.uk)
  - [nscd.ac.uk](https://www.virustotal.com/gui/domain/nscd.ac.uk)
  - [exchange.nscd.ac.uk](https://www.virustotal.com/gui/domain/exchange.nscd.ac.uk)
  - [digital.nscd.ac.uk](https://www.virustotal.com/gui/domain/digital.nscd.ac.uk)
  - [owa.nscd.ac.uk](https://www.virustotal.com/gui/domain/owa.nscd.ac.uk)
  - [ftp.nscd.ac.uk](https://www.virustotal.com/gui/domain/ftp.nscd.ac.uk)
  - [enterpriseenrollment.nscd.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.nscd.ac.uk)
  - [cap.nscd.ac.uk](https://www.virustotal.com/gui/domain/cap.nscd.ac.uk)
  - [heritage.nscd.ac.uk](https://www.virustotal.com/gui/domain/heritage.nscd.ac.uk)
  - [remote.nscd.ac.uk](https://www.virustotal.com/gui/domain/remote.nscd.ac.uk)
  - [slotproject.nscd.ac.uk](https://www.virustotal.com/gui/domain/slotproject.nscd.ac.uk)
  - [applyto.nscd.ac.uk](https://www.virustotal.com/gui/domain/applyto.nscd.ac.uk)
  - [cloudstore.nscd.ac.uk](https://www.virustotal.com/gui/domain/cloudstore.nscd.ac.uk)
  - [estream.nscd.ac.uk](https://www.virustotal.com/gui/domain/estream.nscd.ac.uk)
  - [mail.nscd.ac.uk](https://www.virustotal.com/gui/domain/mail.nscd.ac.uk)
---