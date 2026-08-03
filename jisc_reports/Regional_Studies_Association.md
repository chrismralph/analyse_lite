# GTI Analysis Report
Generated on: 2026-07-31 13:29:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Domain Telemetry Analysis

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Assessment Target:** Regional Academic Infrastructure (`.ac.uk` domains)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on two target academic domain infrastructures registered under the United Kingdom’s `.ac.uk` top-level domain: [regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/regional-studies-assoc.ac.uk) and [rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/rsa-ls.ac.uk).

Based on real-time and historical multi-scanner threat telemetry from VirusTotal/GTI, **both target infrastructures demonstrate a clean security posture (Verdict: UNDETECTED, Severity: NONE)**. Across a broad sample of security vendors (0 out of 91 vendors flagging malicious intent), no malicious payloads, active phishing pages, command-and-control (C2) communications, or malicious hosting indicators were identified. 

Key infrastructure characteristics include standard web, mail, remote access, and administrative subdomains typical of legitimate academic organizations. Historical IP resolution dates back to 2019, indicating stable, long-standing domain assets without recent malicious displacement or domain hijacking indicators.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated threat telemetry:

* **Threat Actors:** **None Identified.** There are no attributable Advanced Persistent Threat (APT) groups, cybercrime syndicates, or opportunistic threat actors linked to [regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/regional-studies-assoc.ac.uk) or [rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/rsa-ls.ac.uk).
* **Campaigns:** **None Identified.** No active or historical malware distribution, credential harvesting, or spear-phishing campaigns were linked to these domains or their associated subdomains.

The assets represent legitimate institutional infrastructure associated with academic/regional studies organizations rather than adversary-controlled operational infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Steps
1. **Maintain Exposure Management & Authentication Controls:** While current verdicts are clear, sensitive subdomains such as [login.regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/login.regional-studies-assoc.ac.uk), [webmail.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/webmail.rsa-ls.ac.uk), and [remote.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/remote.rsa-ls.ac.uk) represent high-value attack surfaces for credential stuffing and brute-force attacks. Enforce Multi-Factor Authentication (MFA) across all remote login interface points.
2. **Email & Domain Spoofing Protection:** Ensure rigorous SPF, DKIM, and DMARC (`p=reject`) policies are deployed across both parent domains to prevent threat actors from spoofing official academic communications.
3. **Infrastructure Monitoring:** Monitor network traffic connecting to the historical IP resolutions [213.212.67.170](https://www.virustotal.com/gui/ip-address/213.212.67.170) and [213.123.219.18](https://www.virustotal.com/gui/ip-address/213.123.219.18) for unexpected configuration changes or rogue service hosting.

### Draft YARA Rule Syntax
Because no malicious file artifacts were identified in this telemetry set, the following informational YARA rule is provided to detect potential embedded network references or configuration strings targeting these academic domains across endpoint or memory artifacts:

```yara
rule Info_Academic_Domain_Telemetry_Reference {
    meta:
        description = "Detects plain string references to evaluated regional academic domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "informational"
    strings:
        $domain_1 = "regional-studies-assoc.ac.uk" ascii wide nocase
        $domain_2 = "rsa-ls.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist Candidates
* **Malicious IPs:** *None.* (Active blocking is **not recommended** for the resolved IP addresses as they host benign academic infrastructure).
* **Malicious Domains:** *None.*

---

## IV. Key Threats Identified

A thorough breakdown of file payloads, binaries, and network threats categorized by risk severity:

### Critical Severity Threats
* **No threats identified.** No malicious executables, documents, or memory payloads were observed communicating with the target assets.

### High Severity Threats
* **No threats identified.**

### Medium Severity Threats
* **No threats identified.**

### Low / Informational Severity Threats
* **No threats identified.**

---

## V. Undetected/Benign Observations

All evaluated target domain assets, subdomains, URLs, and resolved IP addresses returned neutral/benign flags across all security vendors.

### 1. Target Infrastructure: [regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/regional-studies-assoc.ac.uk)
* **Overall Assessment:** UNDETECTED (0/91 Security Vendors Flagged)
* **Severity:** NONE
* **Communicating Web Resources:**
  * [http://regional-studies-assoc.ac.uk/](https://www.virustotal.com/gui/url/9cf528b04c4d5961a2c2b7250b88973f2738c1b07b7dd8aa4ca6575ea79b00c3) — Verdict: 0/92 malicious
  * [https://regional-studies-assoc.ac.uk/](https://www.virustotal.com/gui/url/c52d4b9250eeecfc1ee56cc537d33dda9082fd59070c4b67c7d456eb522bab71) — Verdict: 0/92 malicious
* **Historical Network Resolution:**
  * Resolved to IP address [213.212.67.170](https://www.virustotal.com/gui/ip-address/213.212.67.170) (Timestamp: 2019-02-27).
* **Associated Subdomains:**
  * [regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/regional-studies-assoc.ac.uk)
  * [login.regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/login.regional-studies-assoc.ac.uk)
  * [www.regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/www.regional-studies-assoc.ac.uk)

### 2. Target Infrastructure: [rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/rsa-ls.ac.uk)
* **Overall Assessment:** UNDETECTED (0/91 Security Vendors Flagged)
* **Severity:** NONE
* **Communicating Web Resources:**
  * [http://rsa-ls.ac.uk/](https://www.virustotal.com/gui/url/66af76c246b1c2f09d5440fc4b2e5ebaea1a3fac56e0387165ed520495ef594e) — Verdict: 0/96 malicious
* **Historical Network Resolution:**
  * Resolved to IP address [213.123.219.18](https://www.virustotal.com/gui/ip-address/213.123.219.18) (Timestamp: 2019-10-26).
* **Associated Subdomains:**
  * [www.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/www.rsa-ls.ac.uk)
  * [mail.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/mail.rsa-ls.ac.uk)
  * [webmail.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/webmail.rsa-ls.ac.uk)
  * [remote.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/remote.rsa-ls.ac.uk)
  * [ftp.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/ftp.rsa-ls.ac.uk)
  * [test.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/test.rsa-ls.ac.uk)

**Conclusion:** Both primary domain environments exhibit standard operational configurations with no indicators of compromise (IoCs) or adverse security flags present in current threat intelligence feeds. Standard boundary defenses and routine logging remain the recommended security posture.

---

## Target (DOMAIN): [regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/regional-studies-assoc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://regional-studies-assoc.ac.uk/](https://www.virustotal.com/gui/url/9cf528b04c4d5961a2c2b7250b88973f2738c1b07b7dd8aa4ca6575ea79b00c3) *(Verdict: 0/92 malicious)*
  - [https://regional-studies-assoc.ac.uk/](https://www.virustotal.com/gui/url/c52d4b9250eeecfc1ee56cc537d33dda9082fd59070c4b67c7d456eb522bab71) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [213.212.67.170](https://www.virustotal.com/gui/ip-address/213.212.67.170) *(Date: 2019-02-27)*
- **Subdomains**:
  - [regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/regional-studies-assoc.ac.uk)
  - [login.regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/login.regional-studies-assoc.ac.uk)
  - [www.regional-studies-assoc.ac.uk](https://www.virustotal.com/gui/domain/www.regional-studies-assoc.ac.uk)
---
## Target (DOMAIN): [rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/rsa-ls.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://rsa-ls.ac.uk/](https://www.virustotal.com/gui/url/66af76c246b1c2f09d5440fc4b2e5ebaea1a3fac56e0387165ed520495ef594e) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [213.123.219.18](https://www.virustotal.com/gui/ip-address/213.123.219.18) *(Date: 2019-10-26)*
- **Subdomains**:
  - [test.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/test.rsa-ls.ac.uk)
  - [webmail.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/webmail.rsa-ls.ac.uk)
  - [mail.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/mail.rsa-ls.ac.uk)
  - [ftp.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/ftp.rsa-ls.ac.uk)
  - [www.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/www.rsa-ls.ac.uk)
  - [remote.rsa-ls.ac.uk](https://www.virustotal.com/gui/domain/remote.rsa-ls.ac.uk)
---