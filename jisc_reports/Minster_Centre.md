# GTI Analysis Report
Generated on: 2026-07-31 13:19:45


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `minstercentre.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Assessed:** [minstercentre.ac.uk](https://www.virustotal.com/gui/domain/minstercentre.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain [minstercentre.ac.uk](https://www.virustotal.com/gui/domain/minstercentre.ac.uk), an educational domain belonging to The Minster Centre (a UK-based psychotherapy and counselling training institute). Telemetry aggregated across 91 security vendor engines returned a verdict of **0/91 detections**, corresponding to an overall risk rating of **NONE / BENIGN**.

Analysis of associated subdomains and historical IP resolutions reveals a standard higher-education enterprise IT infrastructure. The domain actively utilizes Cloudflare reverse-proxy and DDoS protection infrastructure (e.g., [104.26.0.195](https://www.virustotal.com/gui/ip-address/104.26.0.195), [172.67.69.63](https://www.virustotal.com/gui/ip-address/172.67.69.63), and [104.26.1.195](https://www.virustotal.com/gui/ip-address/104.26.1.195)) alongside dedicated hosting provider IPs. Core services exposed include learning management systems (Moodle), email servers (Exchange/IMAP), cPanel management tools, and remote access interfaces.

Currently, there are no indicators of malicious compromise, active phishing campaigns hosted on the domain, or association with known Advanced Persistent Threat (APT) activity.

---

## II. Threat Actors and Campaigns

Based on current global threat intelligence databases and VirusTotal/GTI telemetry, **no specific Threat Actors or malicious Campaigns** are currently linked to [minstercentre.ac.uk](https://www.virustotal.com/gui/domain/minstercentre.ac.uk) or its sub-infrastructure.

### Attack Surface Exposure Assessment
While no active campaigns target or utilize this domain directly, educational institutions are frequently targeted by threat actors (e.g., opportunistic ransomware operators, credential harvesting phishing campaigns). The exposed endpoints below represent key attack vectors that require strict exposure management:

*   **Learning Platform:** [moodle.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/moodle.minstercentre.ac.uk) – Common target for web vulnerabilities and student/faculty credential harvesting.
*   **Remote Work Portal:** [remote.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/remote.minstercentre.ac.uk) – High-value target for initial access brokers attempting brute-force or SSL VPN exploit attacks.
*   **Mail Infrastructure:** [exchange.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/exchange.minstercentre.ac.uk), [mx1.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/mx1.minstercentre.ac.uk), and [imap.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/imap.minstercentre.ac.uk) – Target vectors for Business Email Compromise (BEC) and Exchange CVE exploitations.

---

## III. Actionable Summary

### Priority Recommendations
1. **Maintain Web Infrastructure Hygiene:** Ensure platforms hosted at [moodle.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/moodle.minstercentre.ac.uk) and [vps.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/vps.minstercentre.ac.uk) are regularly updated with vendor security patches to avoid web application vulnerabilities.
2. **Enforce Multi-Factor Authentication (MFA):** Enforce MFA across remote login gateways like [remote.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/remote.minstercentre.ac.uk) and webmail portals associated with [exchange.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/exchange.minstercentre.ac.uk).
3. **Monitor Infrastructure Changes:** Regularly audit DNS records for anomalous subdomains, such as [1334480693015493210.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/1334480693015493210.minstercentre.ac.uk), to ensure unauthorized domain modification (subdomain takeover) does not occur.

### Draft YARA Rule
The following rule detects potential malicious executables or scripts staging phishing pages or credential harvesting payloads targeting users of [minstercentre.ac.uk](https://www.virustotal.com/gui/domain/minstercentre.ac.uk):

```yara
rule ThreatIntel_Academic_Phishing_MinsterCentre {
    meta:
        description = "Detects binary strings or artifacts targeting Minster Centre login pages and infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Analysis"

    strings:
        $domain = "minstercentre.ac.uk" ascii wide nocase
        $sub_moodle = "moodle.minstercentre.ac.uk" ascii wide nocase
        $sub_exchange = "exchange.minstercentre.ac.uk" ascii wide nocase
        $sub_remote = "remote.minstercentre.ac.uk" ascii wide nocase
        
        $login_term1 = "login_username" ascii wide nocase
        $login_term2 = "login_password" ascii wide nocase
        $login_term3 = "AuthUser" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        any of ($domain, $sub_moodle, $sub_exchange, $sub_remote) and
        1 of ($login_term*)
}
```

### Network Blocklist Candidates
Because zero vendors have flagged any associated infrastructure as malicious, **no IPs or domains are currently recommended for proactive network blocking**. Adding these IPs to blocklists could disrupt legitimate communications with academic services.

For SIEM monitoring purposes, observe traffic directed toward the historical and active IP resolutions:
*   `104.26.0.195` ([104.26.0.195](https://www.virustotal.com/gui/ip-address/104.26.0.195))
*   `172.67.69.63` ([172.67.69.63](https://www.virustotal.com/gui/ip-address/172.67.69.63))
*   `104.26.1.195` ([104.26.1.195](https://www.virustotal.com/gui/ip-address/104.26.1.195))
*   `185.151.30.122` ([185.151.30.122](https://www.virustotal.com/gui/ip-address/185.151.30.122))
*   `92.204.68.30` ([92.204.68.30](https://www.virustotal.com/gui/ip-address/92.204.68.30))
*   `104.21.49.209` ([104.21.49.209](https://www.virustotal.com/gui/ip-address/104.21.49.209))
*   `172.67.193.139` ([172.67.193.139](https://www.virustotal.com/gui/ip-address/172.67.193.139))
*   `172.67.72.49` ([172.67.72.49](https://www.virustotal.com/gui/ip-address/172.67.72.49))
*   `104.26.15.226` ([104.26.15.226](https://www.virustotal.com/gui/ip-address/104.26.15.226))
*   `104.26.14.226` ([104.26.14.226](https://www.virustotal.com/gui/ip-address/104.26.14.226))
*   `176.32.230.7` ([176.32.230.7](https://www.virustotal.com/gui/ip-address/176.32.230.7))

---

## IV. Key Threats Identified

A breakdown of evaluated URLs and assets by severity level shows no malicious behavior present in telemetry:

### Critical Severity Threats
*None identified.*

### High Severity Threats
*None identified.*

### Medium / Low Severity Threats
*None identified.*

### Assessed Communicating URLs (All Clean / 0 Detections)
*   [http://analytics.minstercentre.ac.uk/](https://www.virustotal.com/gui/url/ea3c12b9479ff1b3f2effb73bf1c40c379cf74cb08dbe4dc8efce9b7f1d77b00) — *0/92 vendors flagged*
*   [http://moodle.minstercentre.ac.uk/](https://www.virustotal.com/gui/url/69cc283d4bc48d8c177ccbd7b84695db825812ea779a3df91c83033ac6bd7a1d) — *0/92 vendors flagged*
*   [http://www.minstercentre.ac.uk/](https://www.virustotal.com/gui/url/48d306c69b2d019731971fb184e4fb9cabbdbe8f49f9385fe50a41aaf33f455f) — *0/92 vendors flagged*
*   [https://www.minstercentre.ac.uk/](https://www.virustotal.com/gui/url/a42be41eaffae058afe07084840f14019f0217ec999c6d123fe029e70d52cf8a) — *0/92 vendors flagged*
*   [http://minstercentre.ac.uk/](https://www.virustotal.com/gui/url/6c164241b50d1e5b34e664dd448b14758d79fdf5a88017a9905a46d123340c37) — *0/96 vendors flagged*
*   [https://minstercentre.ac.uk/](https://www.virustotal.com/gui/url/3b8f74575ffc76001a708e14a31297e7e15c274edb2101a2b7a127bbca0ba2e0) — *0/96 vendors flagged*

---

## V. Undetected/Benign Observations

### Domain Infrastructure Topology
The target root domain [minstercentre.ac.uk](https://www.virustotal.com/gui/domain/minstercentre.ac.uk) displays standard academic operational architecture.

#### 1. Identified Subdomains
*   [www.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/www.minstercentre.ac.uk): Public face and web portal for the institution.
*   [moodle.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/moodle.minstercentre.ac.uk): Learning Management System (LMS) serving course material to students.
*   [analytics.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/analytics.minstercentre.ac.uk): Internal analytics and telemetry platform.
*   [exchange.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/exchange.minstercentre.ac.uk) & [imap.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/imap.minstercentre.ac.uk): Email service endpoints for staff and students.
*   [mx1.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/mx1.minstercentre.ac.uk): Primary Mail Exchange record for incoming email traffic.
*   [remote.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/remote.minstercentre.ac.uk): Work-from-home or administrative gateway (e.g., VPN / Webmail).
*   [vps.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/vps.minstercentre.ac.uk): Virtual Private Server infrastructure hosting auxiliary services.
*   [cpcontacts.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.minstercentre.ac.uk): Service entry point for cPanel web hosting contact integrations.
*   [1334480693015493210.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/1334480693015493210.minstercentre.ac.uk): Numeric record typically generated during automated domain verification, SSL certificate issuance, or cloud service configuration.

#### 2. Historical Resolution Profile
Resolution telemetry indicates a logical progression toward modern cloud CDN/WAF defenses:
*   **Current Resolutions (2026):** Active Cloudflare reverse proxy IPs [104.26.0.195](https://www.virustotal.com/gui/ip-address/104.26.0.195), [172.67.69.63](https://www.virustotal.com/gui/ip-address/172.67.69.63), and [104.26.1.195](https://www.virustotal.com/gui/ip-address/104.26.1.195).
*   **Prior Resolutions (2025):** Direct dedicated hosting IPs [185.151.30.122](https://www.virustotal.com/gui/ip-address/185.151.30.122) and [92.204.68.30](https://www.virustotal.com/gui/ip-address/92.204.68.30).
*   **Legacy Resolutions (2019–2022):** Previous Cloudflare deployments including [104.21.49.209](https://www.virustotal.com/gui/ip-address/104.21.49.209), [172.67.193.139](https://www.virustotal.com/gui/ip-address/172.67.193.139), [172.67.72.49](https://www.virustotal.com/gui/ip-address/172.67.72.49), [104.26.15.226](https://www.virustotal.com/gui/ip-address/104.26.15.226), [104.26.14.226](https://www.virustotal.com/gui/ip-address/104.26.14.226), and hosting provider IP [176.32.230.7](https://www.virustotal.com/gui/ip-address/176.32.230.7).

### Conclusion
The target domain [minstercentre.ac.uk](https://www.virustotal.com/gui/domain/minstercentre.ac.uk) poses no current security risk to the organization. Continuous baseline monitoring is advised to ensure exposed subdomains remain secured against unauthorized modifications.

---

## Target (DOMAIN): [minstercentre.ac.uk](https://www.virustotal.com/gui/domain/minstercentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://analytics.minstercentre.ac.uk/](https://www.virustotal.com/gui/url/ea3c12b9479ff1b3f2effb73bf1c40c379cf74cb08dbe4dc8efce9b7f1d77b00) *(Verdict: 0/92 malicious)*
  - [http://moodle.minstercentre.ac.uk/](https://www.virustotal.com/gui/url/69cc283d4bc48d8c177ccbd7b84695db825812ea779a3df91c83033ac6bd7a1d) *(Verdict: 0/92 malicious)*
  - [http://www.minstercentre.ac.uk/](https://www.virustotal.com/gui/url/48d306c69b2d019731971fb184e4fb9cabbdbe8f49f9385fe50a41aaf33f455f) *(Verdict: 0/92 malicious)*
  - [https://www.minstercentre.ac.uk/](https://www.virustotal.com/gui/url/a42be41eaffae058afe07084840f14019f0217ec999c6d123fe029e70d52cf8a) *(Verdict: 0/92 malicious)*
  - [http://minstercentre.ac.uk/](https://www.virustotal.com/gui/url/6c164241b50d1e5b34e664dd448b14758d79fdf5a88017a9905a46d123340c37) *(Verdict: 0/96 malicious)*
  - [https://minstercentre.ac.uk/](https://www.virustotal.com/gui/url/3b8f74575ffc76001a708e14a31297e7e15c274edb2101a2b7a127bbca0ba2e0) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.0.195](https://www.virustotal.com/gui/ip-address/104.26.0.195) *(Date: 2026-04-22)*
  - [172.67.69.63](https://www.virustotal.com/gui/ip-address/172.67.69.63) *(Date: 2026-04-22)*
  - [104.26.1.195](https://www.virustotal.com/gui/ip-address/104.26.1.195) *(Date: 2026-04-22)*
  - [185.151.30.122](https://www.virustotal.com/gui/ip-address/185.151.30.122) *(Date: 2025-11-13)*
  - [92.204.68.30](https://www.virustotal.com/gui/ip-address/92.204.68.30) *(Date: 2025-08-02)*
  - [104.21.49.209](https://www.virustotal.com/gui/ip-address/104.21.49.209) *(Date: 2022-05-11)*
  - [172.67.193.139](https://www.virustotal.com/gui/ip-address/172.67.193.139) *(Date: 2022-05-11)*
  - [172.67.72.49](https://www.virustotal.com/gui/ip-address/172.67.72.49) *(Date: 2020-07-11)*
  - [104.26.15.226](https://www.virustotal.com/gui/ip-address/104.26.15.226) *(Date: 2019-11-04)*
  - [104.26.14.226](https://www.virustotal.com/gui/ip-address/104.26.14.226) *(Date: 2019-11-04)*
  - [176.32.230.7](https://www.virustotal.com/gui/ip-address/176.32.230.7) *(Date: 2019-05-22)*
- **Subdomains**:
  - [analytics.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/analytics.minstercentre.ac.uk)
  - [1334480693015493210.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/1334480693015493210.minstercentre.ac.uk)
  - [exchange.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/exchange.minstercentre.ac.uk)
  - [imap.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/imap.minstercentre.ac.uk)
  - [mx1.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/mx1.minstercentre.ac.uk)
  - [vps.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/vps.minstercentre.ac.uk)
  - [cpcontacts.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.minstercentre.ac.uk)
  - [moodle.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/moodle.minstercentre.ac.uk)
  - [www.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/www.minstercentre.ac.uk)
  - [remote.minstercentre.ac.uk](https://www.virustotal.com/gui/domain/remote.minstercentre.ac.uk)
---