# GTI Analysis Report
Generated on: 2026-07-31 13:18:16


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `mpw.ac.uk`

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain **[mpw.ac.uk](https://www.virustotal.com/gui/domain/mpw.ac.uk)** utilizing global threat intelligence aggregator datasets. The target domain, associated with Mander Portman Woodward (an independent educational group in the United Kingdom), currently holds a security verdict of **UNDETECTED** with a overall **NONE** severity rating. Out of 91 security vendors evaluated, **0** flagged the domain as malicious or suspicious.

Analysis of associated communicative infrastructure, including HTTP/HTTPS endpoints and historical IP resolutions, indicates clean operational status across monitored vectors. Identified subdomains reflect standard enterprise administrative, mail, and enrollment infrastructure (e.g., **[autodiscover.mpw.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.mpw.ac.uk)**, **[enterpriseenrollment.mpw.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.mpw.ac.uk)**, and **[mail.mpw.ac.uk](https://www.virustotal.com/gui/domain/mail.mpw.ac.uk)**). While no active malicious indicators or compromised infrastructure were identified in the dataset, public-facing academic enterprise services remain attractive targets for credential harvesting and phishing attacks. 

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or active Threat Campaigns** are directly linked to **[mpw.ac.uk](https://www.virustotal.com/gui/domain/mpw.ac.uk)** or its infrastructure. 

### Strategic Risk Context:
Although no explicit Advanced Persistent Threat (APT) or cybercrime group has been linked to this target in the provided dataset, educational institutions using domains like **[mpw.ac.uk](https://www.virustotal.com/gui/domain/mpw.ac.uk)** frequently face sector-wide threats:
* **Credential Harvesting:** Endpoints such as **[autodiscover.mpw.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.mpw.ac.uk)** and **[mail.mpw.ac.uk](https://www.virustotal.com/gui/domain/mail.mpw.ac.uk)** are typical vectors targeted by phishing groups seeking access to institutional Microsoft Exchange or Office 365 environments.
* **Enrollment Spoofing:** Subdomains like **[enterpriseenrollment.mpw.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.mpw.ac.uk)** represent high-value administrative interfaces that threat actors may attempt to clone in lookalike domain campaigns for student/staff credential theft.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Infrastructure Attack Surface Management:** Conduct periodic audits on active DNS records for exposed subdomains including **[enterpriseenrollment.mpw.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.mpw.ac.uk)**, **[sip.mpw.ac.uk](https://www.virustotal.com/gui/domain/sip.mpw.ac.uk)**, and **[go.mpw.ac.uk](https://www.virustotal.com/gui/domain/go.mpw.ac.uk)** to prevent subdomain takeover or unauthorized service exposure.
2. **Email Security Posture Enforcement:** Ensure rigorous SPF, DKIM, and DMARC policies (`p=reject`) are configured across **[mpw.ac.uk](https://www.virustotal.com/gui/domain/mpw.ac.uk)** and **[mail.mpw.ac.uk](https://www.virustotal.com/gui/domain/mail.mpw.ac.uk)** to prevent domain spoofing in BEC or phishing campaigns.
3. **Legacy IP Resolution Review:** Review historic hosting resolutions such as **[159.65.91.139](https://www.virustotal.com/gui/ip-address/159.65.91.139)**, **[185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90)**, **[46.17.90.1](https://www.virustotal.com/gui/ip-address/46.17.90.1)**, and **[62.255.175.181](https://www.virustotal.com/gui/ip-address/62.255.175.181)** to ensure no residual access or outdated A records linger on non-Cloudflare infrastructure.

### Draft YARA Rule Syntax
To proactively detect suspicious HTML phishing artifacts or malicious payloads attempting to spoof or reference **[mpw.ac.uk](https://www.virustotal.com/gui/domain/mpw.ac.uk)** authentication services, the following YARA rule can be deployed across web proxies, email gateways, or endpoint inspection tools:

```yara
rule Suspicious_MPW_Phishing_Spoof
{
    meta:
        description = "Detects potential phishing landing pages spoofing MPW infrastructure or authentication portals"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "https://www.virustotal.com/gui/domain/mpw.ac.uk"

    strings:
        $domain = "mpw.ac.uk" ascii wide nocase
        $sub1 = "autodiscover.mpw.ac.uk" ascii wide nocase
        $sub2 = "enterpriseenrollment.mpw.ac.uk" ascii wide nocase
        
        $html_tag1 = "<form" ascii wide nocase
        $html_tag2 = "type=\"password\"" ascii wide nocase
        $phish_kw1 = "sign in" ascii wide nocase
        $phish_kw2 = "login" ascii wide nocase

    condition:
        (uint16(0) == 0x213C or uint32(0) == 0x616D683C or uint16(0) == 0x3C3F) and
        $domain and
        (any of ($sub*)) and
        (all of ($html_tag*)) and
        (any of ($phish_kw*))
}
```

### Network Blocklist Candidates
* **Malicious IPs & Domains:** Currently, **0** malicious network candidates exist in the dataset. Neither **[mpw.ac.uk](https://www.virustotal.com/gui/domain/mpw.ac.uk)** nor its associated IP addresses exhibit malicious telemetry warranting active perimeter blocking.

---

## IV. Key Threats Identified

A breakdown of threat findings categorized by severity:

### Critical Severity
* *None Identified.*

### High Severity
* *None Identified.*

### Medium Severity
* *None Identified.*

### Low / Informational Severity
* **Attack Surface Footprint:** Broad subdomain infrastructure poses standard security risk if left unmonitored.
  * Domains involved: **[enterpriseenrollment.mpw.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.mpw.ac.uk)**, **[autodiscover.mpw.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.mpw.ac.uk)**, **[mail.mpw.ac.uk](https://www.virustotal.com/gui/domain/mail.mpw.ac.uk)**, **[sip.mpw.ac.uk](https://www.virustotal.com/gui/domain/sip.mpw.ac.uk)**, **[cf1.mpw.ac.uk](https://www.virustotal.com/gui/domain/cf1.mpw.ac.uk)**, and **[go.mpw.ac.uk](https://www.virustotal.com/gui/domain/go.mpw.ac.uk)**.
  * **Risk Note:** Unmanaged endpoints in SIP or Enterprise Enrollment services can be probed by opportunistic attackers for authentication bypass or remote access vulnerabilities.

---

## V. Undetected / Benign Observations

All inspected assets within the dataset returned clean verdicts, confirming benign status across major threat feeds.

### Evaluated Web Resources & Domains
* **[mpw.ac.uk](https://www.virustotal.com/gui/domain/mpw.ac.uk)**: Main domain, clean verdict (0/91 flags).
* **Associated URLs evaluated (All 0 Malicious Flags):**
  * **[http://mpw.ac.uk/](https://www.virustotal.com/gui/url/d5b6dc8b6d4d55ce4ed15351093855dc89cab4b2a3ac67d8bc092ac81cabed0a)** (0/92 vendors)
  * **[https://www.mpw.ac.uk/](https://www.virustotal.com/gui/url/e7bacca6fad34025139ecf62f231bebae4e6648c9f9e4b7f6999a1a610db6344)** (0/95 vendors)
  * **[http://www.mpw.ac.uk/](https://www.virustotal.com/gui/url/98a2c9b2dd123021b3ce0862e7b3f59514679117977c7dbc58885c5584acfa93)** (0/97 vendors)
  * **[https://mpw.ac.uk/](https://www.virustotal.com/gui/url/692eeaa5bcfe5d24c1abf16c6779b2677e0761564b1fdd1472392173c8ffab67)** (0/92 vendors)
  * **[http://mpw.ac.uk/ncuk-foundation](https://www.virustotal.com/gui/url/f47e651e4d23a9932052b8dd910e15831e7c8d1d7e993bc1da8101556b4128c4)** (0/89 vendors) - Legitimate academic pathway program page.

### Discovered Subdomains
* **[www.mpw.ac.uk](https://www.virustotal.com/gui/domain/www.mpw.ac.uk)**: Primary website host.
* **[go.mpw.ac.uk](https://www.virustotal.com/gui/domain/go.mpw.ac.uk)**: Typical redirection or campaign portal.
* **[enterpriseenrollment.mpw.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.mpw.ac.uk)**: Microsoft MDM/Intune enrollment endpoint.
* **[sip.mpw.ac.uk](https://www.virustotal.com/gui/domain/sip.mpw.ac.uk)**: VoIP/Telephony signaling server endpoint.
* **[autodiscover.mpw.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.mpw.ac.uk)**: Mail client autodiscover service.
* **[cf1.mpw.ac.uk](https://www.virustotal.com/gui/domain/cf1.mpw.ac.uk)**: Cloudflare/Content routing infrastructure.
* **[mail.mpw.ac.uk](https://www.virustotal.com/gui/domain/mail.mpw.ac.uk)**: Enterprise mail gateway.

### IP Resolution History
* **[162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)** (Resolved on 2025-06-29): Cloudflare CDN/DDoS Protection IP infrastructure.
* **[159.65.91.139](https://www.virustotal.com/gui/ip-address/159.65.91.139)** (Resolved on 2024-05-02): DigitalOcean cloud platform hosting.
* **[185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90)** (Resolved on 2021-01-26): Historical hosting provider resolution.
* **[46.17.90.1](https://www.virustotal.com/gui/ip-address/46.17.90.1)** (Resolved on 2019-12-05): Historical infrastructure resolution.
* **[62.255.175.181](https://www.virustotal.com/gui/ip-address/62.255.175.181)** (Resolved on 2015-09-21): Historical legacy IP resolution.

**Conclusion:** **[mpw.ac.uk](https://www.virustotal.com/gui/domain/mpw.ac.uk)** represents a low-risk target in its current posture, showing no evidence of compromise or malicious activity. Standard security maintenance and continuous monitoring of subdomains are recommended.

---

## Target (DOMAIN): [mpw.ac.uk](https://www.virustotal.com/gui/domain/mpw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://mpw.ac.uk/](https://www.virustotal.com/gui/url/d5b6dc8b6d4d55ce4ed15351093855dc89cab4b2a3ac67d8bc092ac81cabed0a) *(Verdict: 0/92 malicious)*
  - [https://www.mpw.ac.uk/](https://www.virustotal.com/gui/url/e7bacca6fad34025139ecf62f231bebae4e6648c9f9e4b7f6999a1a610db6344) *(Verdict: 0/95 malicious)*
  - [http://www.mpw.ac.uk/](https://www.virustotal.com/gui/url/98a2c9b2dd123021b3ce0862e7b3f59514679117977c7dbc58885c5584acfa93) *(Verdict: 0/97 malicious)*
  - [https://mpw.ac.uk/](https://www.virustotal.com/gui/url/692eeaa5bcfe5d24c1abf16c6779b2677e0761564b1fdd1472392173c8ffab67) *(Verdict: 0/92 malicious)*
  - [http://mpw.ac.uk/ncuk-foundation](https://www.virustotal.com/gui/url/f47e651e4d23a9932052b8dd910e15831e7c8d1d7e993bc1da8101556b4128c4) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2025-06-29)*
  - [159.65.91.139](https://www.virustotal.com/gui/ip-address/159.65.91.139) *(Date: 2024-05-02)*
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) *(Date: 2021-01-26)*
  - [46.17.90.1](https://www.virustotal.com/gui/ip-address/46.17.90.1) *(Date: 2019-12-05)*
  - [62.255.175.181](https://www.virustotal.com/gui/ip-address/62.255.175.181) *(Date: 2015-09-21)*
- **Subdomains**:
  - [mpw.ac.uk](https://www.virustotal.com/gui/domain/mpw.ac.uk)
  - [go.mpw.ac.uk](https://www.virustotal.com/gui/domain/go.mpw.ac.uk)
  - [enterpriseenrollment.mpw.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.mpw.ac.uk)
  - [sip.mpw.ac.uk](https://www.virustotal.com/gui/domain/sip.mpw.ac.uk)
  - [autodiscover.mpw.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.mpw.ac.uk)
  - [cf1.mpw.ac.uk](https://www.virustotal.com/gui/domain/cf1.mpw.ac.uk)
  - [mail.mpw.ac.uk](https://www.virustotal.com/gui/domain/mail.mpw.ac.uk)
  - [www.mpw.ac.uk](https://www.virustotal.com/gui/domain/www.mpw.ac.uk)
---