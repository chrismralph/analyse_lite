# GTI Analysis Report
Generated on: 2026-07-31 13:03:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `esl.ac.uk`

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** [esl.ac.uk](https://www.virustotal.com/gui/domain/esl.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain [esl.ac.uk](https://www.virustotal.com/gui/domain/esl.ac.uk). Based on multi-engine scanning aggregations from Google Threat Intelligence (GTI) and VirusTotal telemetry, the overall threat assessment verdict for the domain is **UNDETECTED**, with a severity rating of **NONE** (0 out of 91 security vendors flagging malicious intent).

Key findings from the telemetry analysis include:
* **Clean Reputation:** Primary entry points, including [https://esl.ac.uk/](https://www.virustotal.com/gui/url/5e6cc045a51fea7b9cc3de380b1f87a12640367c4fdae7d972ef069289a9f9d5), [http://esl.ac.uk/](https://www.virustotal.com/gui/url/f27c81211fed0c332153a9d888e11006ba87cc3f0f7279ef18d1e8f2b4367772), [https://www.esl.ac.uk/](https://www.virustotal.com/gui/url/8d10ae81aff93594536084049427b4c17f6095eac3e1925167fedd5e118a72d5), and [http://www.esl.ac.uk/](https://www.virustotal.com/gui/url/dd13ac2a3c14177136c15eed99bdad662f078b8f2a861bbaed8814feb347e892), maintain a completely clean history across 90+ scanning engines.
* **Hosting Infrastructure:** The domain resolves to IP address [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21), associated with Vercel's global edge network infrastructure.
* **Attack Surface Overview:** A scan of subdomains revealed standard educational and enterprise services, including portals ([portal.esl.ac.uk](https://www.virustotal.com/gui/domain/portal.esl.ac.uk), [studenthub.esl.ac.uk](https://www.virustotal.com/gui/domain/studenthub.esl.ac.uk), [myesl.esl.ac.uk](https://www.virustotal.com/gui/domain/myesl.esl.ac.uk)), administrative management ([admin.esl.ac.uk](https://www.virustotal.com/gui/domain/admin.esl.ac.uk), [cpanel.esl.ac.uk](https://www.virustotal.com/gui/domain/cpanel.esl.ac.uk)), and email services ([mail.esl.ac.uk](https://www.virustotal.com/gui/domain/mail.esl.ac.uk), [webmail.esl.ac.uk](https://www.virustotal.com/gui/domain/webmail.esl.ac.uk)).

Although no active threat activity or malicious payloads are associated with this domain currently, the administrative endpoints represent high-value potential targets for credential harvesting and phishing attacks targeting the academic sector.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no active Threat Actors** have been attributed to [esl.ac.uk](https://www.virustotal.com/gui/domain/esl.ac.uk) within the analyzed dataset. No state-sponsored (APT) or financially motivated threat actor infrastructure has been observed interacting directly with these endpoints.

### Campaign Analysis
There are **no active malicious campaigns** linked to [esl.ac.uk](https://www.virustotal.com/gui/domain/esl.ac.uk) or its resolved subdomains in the current telemetry. 

*Sector-Specific Context:* While no specific campaign is present, academic institutions (`.ac.uk`) are historically targeted by Advanced Persistent Threat (APT) groups and access brokers seeking intellectual property, student databases, and institutional credentials. Threat vectors typically attempt to exploit exposed web portals such as [portal.esl.ac.uk](https://www.virustotal.com/gui/domain/portal.esl.ac.uk) and remote administration interfaces like [cpanel.esl.ac.uk](https://www.virustotal.com/gui/domain/cpanel.esl.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation and Hardening Steps
1. **Secure Administrative & Webmail Subdomains:** Enforce strict Multi-Factor Authentication (MFA) and access control policies on sensitive subdomains, including [admin.esl.ac.uk](https://www.virustotal.com/gui/domain/admin.esl.ac.uk), [cpanel.esl.ac.uk](https://www.virustotal.com/gui/domain/cpanel.esl.ac.uk), and [webmail.esl.ac.uk](https://www.virustotal.com/gui/domain/webmail.esl.ac.uk). Restrict access to administrative interfaces via IP whitelisting or VPN where feasible.
2. **Implement Content Security Policy (CSP) and DNS Hardening:** Ensure proper SPF, DKIM, and strict DMARC policies (`p=reject`) are enforced on [mail.esl.ac.uk](https://www.virustotal.com/gui/domain/mail.esl.ac.uk) to prevent domain spoofing in business email compromise (BEC) or phishing campaigns.
3. **Continuous Subdomain Monitoring:** Implement automated monitoring for newly created subdomains under [esl.ac.uk](https://www.virustotal.com/gui/domain/esl.ac.uk) to detect unauthorized subdomain takeover attempts or rogue shadow IT deployments.

### Proactive Detection Rules (YARA)
Because no specific malicious binary was returned in the dataset, the following generic proactive YARA rule is drafted to hunt for potential credential phishing landing pages or web shells targeting cPanel/webmail login environments mirroring legitimate academic services:

```yara
rule ThreatIntel_Academic_Phishing_Or_Webshell_Hunter {
    meta:
        description = "Detects suspicious credential harvesting keywords or web shell patterns tailored towards academic web interfaces"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        target_domain = "esl.ac.uk"

    strings:
        $s1 = "cPanel" ascii wide nocase
        $s2 = "webmail" ascii wide nocase
        $s3 = "studenthub" ascii wide nocase
        $p1 = "<form action=" ascii wide nocase
        $p2 = "type=\"password\"" ascii wide nocase
        $p3 = "login_submit" ascii wide nocase

    condition:
        uint16(0) == 0x213c or uint16(0) == 0x3f3c // HTML or PHP header
        and all of ($p*)
        and 1 of ($s*)
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified in current dataset.
* **Malicious Domains / URLs:** None identified in current dataset.
* **Infrastructure Monitoring (Allowlist/Monitor List):**
  * Primary Domain: [esl.ac.uk](https://www.virustotal.com/gui/domain/esl.ac.uk)
  * Server IP: [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Shared Vercel edge infrastructure – do NOT block outright to avoid service disruption).*

---

## IV. Key Threats Identified

A breakdown of potential threat vectors based on the telemetry analysis:

| Severity Level | Threat Description | Status / Telemetry Flag |
| :--- | :--- | :--- |
| **CRITICAL** | Executable Malware / Ransomware | **0 Identified** |
| **HIGH** | Active Command & Control (C2) Communication | **0 Identified** |
| **MEDIUM** | Exposed High-Risk Administrative Endpoints | **Potential Risk Surface** ([cpanel.esl.ac.uk](https://www.virustotal.com/gui/domain/cpanel.esl.ac.uk), [admin.esl.ac.uk](https://www.virustotal.com/gui/domain/admin.esl.ac.uk)) |
| **LOW / NONE** | Domain Maliciousness & Reputation | **0/91 Detections** ([esl.ac.uk](https://www.virustotal.com/gui/domain/esl.ac.uk)) |

---

## V. Undetected/Benign Observations

All observed infrastructure artifacts currently show clean detection records and benign operational status across all security vendors.

### Analyzed Benign Infrastructure & Telemetry Summary

#### 1. Core Target Domain
* [esl.ac.uk](https://www.virustotal.com/gui/domain/esl.ac.uk): Clean across 91 engines. Verdict: **UNDETECTED**.

#### 2. Communicating URLs
* [https://www.esl.ac.uk/](https://www.virustotal.com/gui/url/8d10ae81aff93594536084049427b4c17f6095eac3e1925167fedd5e118a72d5) (0/91 malicious flags)
* [http://www.esl.ac.uk/](https://www.virustotal.com/gui/url/dd13ac2a3c14177136c15eed99bdad662f078b8f2a861bbaed8814feb347e892) (0/94 malicious flags)
* [https://www.myesl.esl.ac.uk/](https://www.virustotal.com/gui/url/0ef9b82f10361e5e93f860c9f24ef5bb5d8a27b3084b094e5beff55e2d2ea3cd) (0/98 malicious flags)
* [https://esl.ac.uk/](https://www.virustotal.com/gui/url/5e6cc045a51fea7b9cc3de380b1f87a12640367c4fdae7d972ef069289a9f9d5) (0/97 malicious flags)
* [http://esl.ac.uk/](https://www.virustotal.com/gui/url/f27c81211fed0c332153a9d888e11006ba87cc3f0f7279ef18d1e8f2b4367772) (0/96 malicious flags)

#### 3. Resolved Infrastructure
* [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) (Last resolution recorded on 2024-02-29).

#### 4. Subdomain Infrastructure Mapping
The domain host maintains multiple operational subdomains supporting web administration, messaging, and student portals:
* Portal Interfaces: [portal.esl.ac.uk](https://www.virustotal.com/gui/domain/portal.esl.ac.uk), [myesl.esl.ac.uk](https://www.virustotal.com/gui/domain/myesl.esl.ac.uk), [studenthub.esl.ac.uk](https://www.virustotal.com/gui/domain/studenthub.esl.ac.uk), [www.esl.ac.uk](https://www.virustotal.com/gui/domain/www.esl.ac.uk)
* Administrative Interfaces: [admin.esl.ac.uk](https://www.virustotal.com/gui/domain/admin.esl.ac.uk), [cpanel.esl.ac.uk](https://www.virustotal.com/gui/domain/cpanel.esl.ac.uk), [webdisk.esl.ac.uk](https://www.virustotal.com/gui/domain/webdisk.esl.ac.uk)
* Messaging & Contact Infrastructure: [mail.esl.ac.uk](https://www.virustotal.com/gui/domain/mail.esl.ac.uk), [webmail.esl.ac.uk](https://www.virustotal.com/gui/domain/webmail.esl.ac.uk), [cpcontacts.esl.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.esl.ac.uk)

**Conclusion:** The subject entity demonstrates a healthy security posture with zero immediate threats detected. Continued monitoring of administrative entry points remains recommended to protect against future credential compromise attempts.

---

## Target (DOMAIN): [esl.ac.uk](https://www.virustotal.com/gui/domain/esl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.esl.ac.uk/](https://www.virustotal.com/gui/url/8d10ae81aff93594536084049427b4c17f6095eac3e1925167fedd5e118a72d5) *(Verdict: 0/91 malicious)*
  - [http://www.esl.ac.uk/](https://www.virustotal.com/gui/url/dd13ac2a3c14177136c15eed99bdad662f078b8f2a861bbaed8814feb347e892) *(Verdict: 0/94 malicious)*
  - [https://www.myesl.esl.ac.uk/](https://www.virustotal.com/gui/url/0ef9b82f10361e5e93f860c9f24ef5bb5d8a27b3084b094e5beff55e2d2ea3cd) *(Verdict: 0/98 malicious)*
  - [https://esl.ac.uk/](https://www.virustotal.com/gui/url/5e6cc045a51fea7b9cc3de380b1f87a12640367c4fdae7d972ef069289a9f9d5) *(Verdict: 0/97 malicious)*
  - [http://esl.ac.uk/](https://www.virustotal.com/gui/url/f27c81211fed0c332153a9d888e11006ba87cc3f0f7279ef18d1e8f2b4367772) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Date: 2024-02-29)*
- **Subdomains**:
  - [portal.esl.ac.uk](https://www.virustotal.com/gui/domain/portal.esl.ac.uk)
  - [admin.esl.ac.uk](https://www.virustotal.com/gui/domain/admin.esl.ac.uk)
  - [myesl.esl.ac.uk](https://www.virustotal.com/gui/domain/myesl.esl.ac.uk)
  - [studenthub.esl.ac.uk](https://www.virustotal.com/gui/domain/studenthub.esl.ac.uk)
  - [www.esl.ac.uk](https://www.virustotal.com/gui/domain/www.esl.ac.uk)
  - [mail.esl.ac.uk](https://www.virustotal.com/gui/domain/mail.esl.ac.uk)
  - [cpanel.esl.ac.uk](https://www.virustotal.com/gui/domain/cpanel.esl.ac.uk)
  - [webdisk.esl.ac.uk](https://www.virustotal.com/gui/domain/webdisk.esl.ac.uk)
  - [cpcontacts.esl.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.esl.ac.uk)
  - [webmail.esl.ac.uk](https://www.virustotal.com/gui/domain/webmail.esl.ac.uk)
---