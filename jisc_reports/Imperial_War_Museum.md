# GTI Analysis Report
Generated on: 2026-07-31 13:10:30


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Infrastructure & Domain Assessment

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence assessment of the target domain **[iwm.ac.uk](https://www.virustotal.com/gui/domain/iwm.ac.uk)** based on aggregated VirusTotal and Google Threat Intelligence (GTI) telemetry collected on July 31, 2026. 

The primary domain **[iwm.ac.uk](https://www.virustotal.com/gui/domain/iwm.ac.uk)** currently demonstrates an **UNDETECTED** security posture with a severity rating of **NONE**. Out of 91 security vendors evaluated, 0 flagged the domain or its immediate infrastructure as malicious. 

Despite the clean reputation across security engines, an analysis of the communicating infrastructure reveals standard institutional external attack surfaces—including remote access VPNs, mail exchanges, file transfer protocols, and cloud/VPS instances. While no active malicious campaigns or payloads were identified in connection with **[iwm.ac.uk](https://www.virustotal.com/gui/domain/iwm.ac.uk)**, proactive defenses are recommended to monitor exposed subdomains against potential spoofing, credential harvesting, or exploitation attempts.

---

## II. Threat Actors and Campaigns

Based on current GTI telemetry, there are **no explicit Threat Actors or Active Campaigns** directly linked to **[iwm.ac.uk](https://www.virustotal.com/gui/domain/iwm.ac.uk)** or its subdomains.

### Exposure & Vulnerability Risk Analysis
Although no active Advanced Persistent Threat (APT) groups or cybercrime actors have been directly attributed to this domain telemetry, the presence of critical enterprise assets—such as **[vpn.iwm.ac.uk](https://www.virustotal.com/gui/domain/vpn.iwm.ac.uk)** and **[mail.iwm.ac.uk](https://www.virustotal.com/gui/domain/mail.iwm.ac.uk)**—makes this environment a potential target for:
* **Credential Harvesting Campaigns**: Adversaries frequently target educational/institutional mail and VPN portals to obtain initial access.
* **Infrastructure Mimicking**: Threat actors often register lookalike domains targeting institutional users of **[www.iwm.ac.uk](https://www.virustotal.com/gui/domain/www.iwm.ac.uk)** to deploy spear-phishing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **DNS Audit and Cleanup**: Investigate and sanitize unmapped or orphaned subdomains, specifically **[no-reverse-defined.iwm.ac.uk](https://www.virustotal.com/gui/domain/no-reverse-defined.iwm.ac.uk)**, to prevent subdomain hijacking.
2. **Multi-Factor Authentication (MFA) Hardening**: Enforce strict MFA on sensitive entry points including **[vpn.iwm.ac.uk](https://www.virustotal.com/gui/domain/vpn.iwm.ac.uk)** and mail infrastructure via **[mail.iwm.ac.uk](https://www.virustotal.com/gui/domain/mail.iwm.ac.uk)**.
3. **Protocol Security Assessment**: Secure legacy endpoints like **[ftp.iwm.ac.uk](https://www.virustotal.com/gui/domain/ftp.iwm.ac.uk)** by disabling unencrypted FTP in favor of SFTP/FTPS and enforcing IP whitelisting.
4. **Email Security Enforcement**: Verify DMARC, DKIM, and SPF policies for **[mx.iwm.ac.uk](https://www.virustotal.com/gui/domain/mx.iwm.ac.uk)** to prevent domain spoofing.

### Proactive Detection Rules
The following YARA rule is drafted to detect potential credential phishing kits or malicious artifacts designed to target or mimic the **[iwm.ac.uk](https://www.virustotal.com/gui/domain/iwm.ac.uk)** infrastructure:

```yara
rule Hunt_Phishing_Targeting_IWM {
    meta:
        description = "Detects phishing artifacts or impersonation kits targeting iwm.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "https://www.virustotal.com/gui/domain/iwm.ac.uk"

    strings:
        $domain = "iwm.ac.uk" ascii wide nocase
        $sub1 = "vpn.iwm.ac.uk" ascii wide nocase
        $sub2 = "mail.iwm.ac.uk" ascii wide nocase
        
        // Phishing kit indicators
        $phish1 = "login_submit" ascii wide nocase
        $phish2 = "password" ascii wide nocase
        $phish3 = "auth" ascii wide nocase

    condition:
        uint16(0) != 0x5A4D and
        $domain and
        any of ($sub*) and
        2 of ($phish*)
}
```

### Network Blocklist Candidates
* **Active Malicious IPs/Domains**: *None identified in the current dataset.*
* **Monitoring Watchlist** (Subdomains requiring continuous security oversight):
  * **[vpn.iwm.ac.uk](https://www.virustotal.com/gui/domain/vpn.iwm.ac.uk)**
  * **[ftp.iwm.ac.uk](https://www.virustotal.com/gui/domain/ftp.iwm.ac.uk)**
  * **[vps.iwm.ac.uk](https://www.virustotal.com/gui/domain/vps.iwm.ac.uk)**
  * **[server.iwm.ac.uk](https://www.virustotal.com/gui/domain/server.iwm.ac.uk)**
  * **[no-reverse-defined.iwm.ac.uk](https://www.virustotal.com/gui/domain/no-reverse-defined.iwm.ac.uk)**

---

## IV. Key Threats Identified

A detailed evaluation of the threat landscape associated with the query indicates **zero (0)** malicious files, hashes, or URLs present in the evaluation dataset. 

| Severity Level | Detections Count | Affected Hashes / Assets | Description |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | 0 | None | No active malware, ransomware, or C2 components identified. |
| **HIGH** | 0 | None | No malicious exploits or weaponized documents detected. |
| **MEDIUM** | 0 | None | No adware, riskware, or suspicious utilities observed. |
| **LOW** | 0 | None | No potentially unwanted programs (PUPs) found. |

---

## V. Undetected/Benign Observations

All infrastructure associated with **[iwm.ac.uk](https://www.virustotal.com/gui/domain/iwm.ac.uk)** returned a vendor detection score of **0/91**, confirming an **UNDETECTED** status across major security vendor databases.

### Analysis of Subdomains & Communicating Infrastructure

The following subdomains represent the organization's mapped operational attack surface:

1. **Web & Primary Services**:
   * **[www.iwm.ac.uk](https://www.virustotal.com/gui/domain/www.iwm.ac.uk)**: The main public-facing web gateway. Completely clean across vendor engine checks.

2. **Remote Access & Servers**:
   * **[vpn.iwm.ac.uk](https://www.virustotal.com/gui/domain/vpn.iwm.ac.uk)**: Remote access node for internal access. Must be continuously monitored for vulnerability exploitation (e.g., CVEs targeting SSL-VPN gateways).
   * **[vps.iwm.ac.uk](https://www.virustotal.com/gui/domain/vps.iwm.ac.uk)** & **[server.iwm.ac.uk](https://www.virustotal.com/gui/domain/server.iwm.ac.uk)**: Hosting and virtual server infrastructure. Assessed as benign; internal access logging is recommended.

3. **Mail Infrastructure**:
   * **[mail.iwm.ac.uk](https://www.virustotal.com/gui/domain/mail.iwm.ac.uk)** & **[mx.iwm.ac.uk](https://www.virustotal.com/gui/domain/mx.iwm.ac.uk)**: Primary email routing endpoints. Requires strict enforcement of TLS for mail transport and DMARC alignment.

4. **File Transfer & Unmapped Infrastructure**:
   * **[ftp.iwm.ac.uk](https://www.virustotal.com/gui/domain/ftp.iwm.ac.uk)**: Legacy file transport subdomain. Verify that anonymous FTP access is disabled.
   * **[no-reverse-defined.iwm.ac.uk](https://www.virustotal.com/gui/domain/no-reverse-defined.iwm.ac.uk)**: Represents a domain asset lacking proper reverse DNS (PTR) configuration. While undetected by security vendors, unassigned or misconfigured DNS records present an operational oversight that should be remediated to reduce attack surface exposure.

---

## Target (DOMAIN): [iwm.ac.uk](https://www.virustotal.com/gui/domain/iwm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mail.iwm.ac.uk](https://www.virustotal.com/gui/domain/mail.iwm.ac.uk)
  - [vps.iwm.ac.uk](https://www.virustotal.com/gui/domain/vps.iwm.ac.uk)
  - [ftp.iwm.ac.uk](https://www.virustotal.com/gui/domain/ftp.iwm.ac.uk)
  - [vpn.iwm.ac.uk](https://www.virustotal.com/gui/domain/vpn.iwm.ac.uk)
  - [server.iwm.ac.uk](https://www.virustotal.com/gui/domain/server.iwm.ac.uk)
  - [mx.iwm.ac.uk](https://www.virustotal.com/gui/domain/mx.iwm.ac.uk)
  - [no-reverse-defined.iwm.ac.uk](https://www.virustotal.com/gui/domain/no-reverse-defined.iwm.ac.uk)
  - [www.iwm.ac.uk](https://www.virustotal.com/gui/domain/www.iwm.ac.uk)
---