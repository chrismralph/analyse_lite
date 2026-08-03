# GTI Analysis Report
Generated on: 2026-07-31 13:21:17


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence analysis of the domain **[natmatsci.ac.uk](https://www.virustotal.com/gui/domain/natmatsci.ac.uk)** (The National Mathematics and Science College) based on aggregated threat data. 

Currently, **[natmatsci.ac.uk](https://www.virustotal.com/gui/domain/natmatsci.ac.uk)** holds an overall assessment verdict of **UNDETECTED** with a **NONE** severity rating. Out of **91 security vendors** querying the domain, **0** flagged it as malicious or suspicious. Furthermore, analysis of associated URLs, hosting infrastructure, and subdomains reveals no active malware hosting, malicious redirects, or command-and-control (C2) activity.

While no active threat activity is present, an analysis of the institution’s exposed subdomains reveals a substantial attack surface typical of academic environments. These include remote access gateways (**[forti.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/forti.natmatsci.ac.uk)**), Virtual Desktop Infrastructure (**[vdi.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/vdi.natmatsci.ac.uk)**), email portals (**[zimbra.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/zimbra.natmatsci.ac.uk)**), and Learning Management Systems (**[moodle.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/moodle.natmatsci.ac.uk)**). Defensive hardening measures are recommended to maintain this clean threat profile.

---

## II. Threat Actors and Campaigns

Based on the dataset provided, **no explicit Threat Actors or organized Cyber Crime Campaigns** have been associated with **[natmatsci.ac.uk](https://www.virustotal.com/gui/domain/natmatsci.ac.uk)** or its associated subdomains. 

### Threat Landscape Context for Academic Infrastructure
Although no active adversary groups are flagged in the telemetry, educational institutions are frequently targeted by threat actors for:
1. **Credential Harvesting:** Targeting webmail instances like **[zimbra.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/zimbra.natmatsci.ac.uk)** or portals like **[learn.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/learn.natmatsci.ac.uk)**.
2. **Initial Access via Remote Services:** Exploiting vulnerabilities in remote entry points such as Fortinet SSL-VPN endpoints (**[forti.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/forti.natmatsci.ac.uk)**) or VDI gateways (**[vdi.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/vdi.natmatsci.ac.uk)**).
3. **Email Infrastructure Abuse:** Hijacking outgoing mail servers like **[outmail.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/outmail.natmatsci.ac.uk)** or **[smtps.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/smtps.natmatsci.ac.uk)** for spam or spear-phishing distribution.

Continuous proactive monitoring is required to ensure malicious campaigns do not leverage these assets.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps
1. **Enforce Multi-Factor Authentication (MFA):** Ensure strict MFA is implemented across high-value exposure endpoints including **[forti.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/forti.natmatsci.ac.uk)**, **[vdi.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/vdi.natmatsci.ac.uk)**, and **[zimbra.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/zimbra.natmatsci.ac.uk)**.
2. **Patch & Vulnerability Management:** Conduct routine patching on exposed web applications, specifically Moodle (**[moodle.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/moodle.natmatsci.ac.uk)**) and Zimbra mail services (**[zimbra.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/zimbra.natmatsci.ac.uk)**), which are historically targeted by vulnerability exploit chains.
3. **Mail Gateway Hardening:** Restrict relay access on mail servers (**[outmail.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/outmail.natmatsci.ac.uk)**, **[smtps.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/smtps.natmatsci.ac.uk)**, **[mail12.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/mail12.natmatsci.ac.uk)**) and ensure strict SPF, DKIM, and DMARC enforcement.

### Defensive YARA Rule Syntax
The following YARA rule is drafted for proactive hunting within web server directories or email attachments to detect potential phishing pages impersonating the organization's authentication services:

```yara
rule Academic_Portal_Phishing_Hunter {
    meta:
        description = "Detects credential harvesting pages targeting internal academic login endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain = "natmatsci.ac.uk" ascii nocase
        $login1 = "zimbra" ascii nocase
        $login2 = "moodle" ascii nocase
        $login3 = "fortinet" ascii nocase
        $form_pwd = "type=\"password\"" ascii nocase
    condition:
        $domain and 1 of ($login*) and $form_pwd
}
```

### Network Blocklist Candidates
* **Domains & IPs Recommended for Blocking:** **None**.
* *Rationale:* The target domain **[natmatsci.ac.uk](https://www.virustotal.com/gui/domain/natmatsci.ac.uk)**, associated infrastructure IPs (**[35.214.66.130](https://www.virustotal.com/gui/ip-address/35.214.66.130)**, **[77.104.149.81](https://www.virustotal.com/gui/ip-address/77.104.149.81)**), and all subdomains are clean with 0 malicious vendor detections. Blocking these network assets would result in self-inflicted operational disruption (false positives).

---

## IV. Key Threats Identified

### Categorization by Severity

#### Critical Severity Threats
* *No critical threats identified in the telemetry.*

#### High Severity Threats
* *No high severity threats identified in the telemetry.*

#### Medium Severity Threats
* *No medium severity threats identified in the telemetry.*

#### Low / Attack Surface Risk Considerations
While no active malware or malicious indicators were found, the exposure of specific network interfaces represents an informational attack surface risk:
* **Remote Access Gateways:** **[forti.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/forti.natmatsci.ac.uk)** and **[vdi.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/vdi.natmatsci.ac.uk)** expose internal network interfaces to the public internet, requiring strict authentication controls.
* **Mail Infrastructure Exposures:** Multiple exposed email-related subdomains (**[zimbra.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/zimbra.natmatsci.ac.uk)**, **[outmail.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/outmail.natmatsci.ac.uk)**, **[smtps.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/smtps.natmatsci.ac.uk)**, **[pop.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/pop.natmatsci.ac.uk)**, **[mail12.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/mail12.natmatsci.ac.uk)**, **[mx2.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/mx2.natmatsci.ac.uk)**) present potential targets for brute-force attacks and credential stuffing.

---

## V. Undetected/Benign Observations

All sampled endpoints, web pages, and subdomains associated with **[natmatsci.ac.uk](https://www.virustotal.com/gui/domain/natmatsci.ac.uk)** show clean verdicts across all scanning engines.

### 1. Associated URLs (All Undetected / Benign)
* **[http://natmatsci.ac.uk/](https://www.virustotal.com/gui/url/9376e9190afa823eecb47f955e69e04249f18f8dd3845b4844a7997a6b98007f)** — Verdict: 0/92 malicious vendors.
* **[https://natmatsci.ac.uk/](https://www.virustotal.com/gui/url/c3d008c5e13e8942315704cf35d96c2489c968093378c5d6ffed6f7ab021c3ef)** — Verdict: 0/92 malicious vendors.
* **[https://natmatsci.ac.uk/about-us/](https://www.virustotal.com/gui/url/716c18bf9fa0b60ca77bca1eab572943e0af1709ea3256abc0d6b82610563723)** — Verdict: 0/93 malicious vendors.
* **[https://natmatsci.ac.uk/whos-who-at-natmatsci/](https://www.virustotal.com/gui/url/e8b1d60fc6868490b4bdce7a01486d68d65c4c8b9ae37549250b11f1422710d8)** — Verdict: 0/96 malicious vendors.
* **[https://natmatsci.ac.uk/the-chemistry-race-at-cambridge-university/](https://www.virustotal.com/gui/url/60af9f339ed3a161496e1dd2189c198ccadbba67e498791167f4ff616fb5a8f8)** — Verdict: 0/90 malicious vendors.
* **[https://natmatsci.ac.uk/stem/logo_gamma/](https://www.virustotal.com/gui/url/288482d49dfa7574cd821b0363267321d3bd2ef8a54138742c41a7c13570d7c2)** — Verdict: 0/83 malicious vendors.
* **[https://natmatsci.ac.uk/news/ofsted-2020-report/](https://www.virustotal.com/gui/url/f5bff7605c21839801d3d58d044f7d6dddbdebdf817b0a4d99739168da269676)** — Verdict: 0/80 malicious vendors.
* **[https://natmatsci.ac.uk/confetti-web-homepage/](https://www.virustotal.com/gui/url/b56423dca511c001da9aea32921f4889b314951ef89ccecb96196d63e283ac44)** — Verdict: 0/79 malicious vendors.

### 2. IP Resolutions
* **[35.214.66.130](https://www.virustotal.com/gui/ip-address/35.214.66.130)** (Recorded 2020-07-31): Google Cloud platform infrastructure host; benign status.
* **[77.104.149.81](https://www.virustotal.com/gui/ip-address/77.104.149.81)** (Recorded 2019-12-04): Legitimate shared web hosting IP (SiteGround); benign status.

### 3. Discovered Subdomains List
The following legitimate organizational subdomains were identified:
* **[jobs.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/jobs.natmatsci.ac.uk)** (Employment Portal)
* **[url4400.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/url4400.natmatsci.ac.uk)** (Email Tracking / Marketing Subdomain)
* **[summer.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/summer.natmatsci.ac.uk)** (Summer Programs Portal)
* **[vdi.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/vdi.natmatsci.ac.uk)** (Virtual Desktop Interface)
* **[forti.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/forti.natmatsci.ac.uk)** (Fortinet Security Gateway)
* **[moodle.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/moodle.natmatsci.ac.uk)** (Moodle Learning Platform)
* **[zimbra.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/zimbra.natmatsci.ac.uk)** (Zimbra Webmail Interface)
* **[learn.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/learn.natmatsci.ac.uk)** (E-Learning Portal)
* **[enterpriseenrollment.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.natmatsci.ac.uk)** (MDM / Device Enrollment)
* **[podcast.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/podcast.natmatsci.ac.uk)** (Media Portal)
* **[smtps.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/smtps.natmatsci.ac.uk)** (Secure Mail Server)
* **[pop.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/pop.natmatsci.ac.uk)** (POP Mail Server)
* **[outmail.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/outmail.natmatsci.ac.uk)** (Outbound Relay Server)
* **[mail12.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/mail12.natmatsci.ac.uk)** (Mail Server Endpoint)
* **[mx2.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/mx2.natmatsci.ac.uk)** (Secondary Mail Exchange Server)

---

## Target (DOMAIN): [natmatsci.ac.uk](https://www.virustotal.com/gui/domain/natmatsci.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://natmatsci.ac.uk/](https://www.virustotal.com/gui/url/9376e9190afa823eecb47f955e69e04249f18f8dd3845b4844a7997a6b98007f) *(Verdict: 0/92 malicious)*
  - [https://natmatsci.ac.uk/about-us/](https://www.virustotal.com/gui/url/716c18bf9fa0b60ca77bca1eab572943e0af1709ea3256abc0d6b82610563723) *(Verdict: 0/93 malicious)*
  - [https://natmatsci.ac.uk/](https://www.virustotal.com/gui/url/c3d008c5e13e8942315704cf35d96c2489c968093378c5d6ffed6f7ab021c3ef) *(Verdict: 0/92 malicious)*
  - [https://natmatsci.ac.uk/whos-who-at-natmatsci/](https://www.virustotal.com/gui/url/e8b1d60fc6868490b4bdce7a01486d68d65c4c8b9ae37549250b11f1422710d8) *(Verdict: 0/96 malicious)*
  - [https://natmatsci.ac.uk/the-chemistry-race-at-cambridge-university/](https://www.virustotal.com/gui/url/60af9f339ed3a161496e1dd2189c198ccadbba67e498791167f4ff616fb5a8f8) *(Verdict: 0/90 malicious)*
  - [https://natmatsci.ac.uk/stem/logo_gamma/](https://www.virustotal.com/gui/url/288482d49dfa7574cd821b0363267321d3bd2ef8a54138742c41a7c13570d7c2) *(Verdict: 0/83 malicious)*
  - [https://natmatsci.ac.uk/news/ofsted-2020-report/](https://www.virustotal.com/gui/url/f5bff7605c21839801d3d58d044f7d6dddbdebdf817b0a4d99739168da269676) *(Verdict: 0/80 malicious)*
  - [https://natmatsci.ac.uk/confetti-web-homepage/](https://www.virustotal.com/gui/url/b56423dca511c001da9aea32921f4889b314951ef89ccecb96196d63e283ac44) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.66.130](https://www.virustotal.com/gui/ip-address/35.214.66.130) *(Date: 2020-07-31)*
  - [77.104.149.81](https://www.virustotal.com/gui/ip-address/77.104.149.81) *(Date: 2019-12-04)*
- **Subdomains**:
  - [jobs.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/jobs.natmatsci.ac.uk)
  - [url4400.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/url4400.natmatsci.ac.uk)
  - [summer.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/summer.natmatsci.ac.uk)
  - [vdi.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/vdi.natmatsci.ac.uk)
  - [forti.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/forti.natmatsci.ac.uk)
  - [moodle.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/moodle.natmatsci.ac.uk)
  - [zimbra.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/zimbra.natmatsci.ac.uk)
  - [learn.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/learn.natmatsci.ac.uk)
  - [enterpriseenrollment.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.natmatsci.ac.uk)
  - [podcast.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/podcast.natmatsci.ac.uk)
  - [smtps.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/smtps.natmatsci.ac.uk)
  - [pop.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/pop.natmatsci.ac.uk)
  - [outmail.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/outmail.natmatsci.ac.uk)
  - [mail12.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/mail12.natmatsci.ac.uk)
  - [mx2.natmatsci.ac.uk](https://www.virustotal.com/gui/domain/mx2.natmatsci.ac.uk)
---