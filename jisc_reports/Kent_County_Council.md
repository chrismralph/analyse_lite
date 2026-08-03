# GTI Analysis Report
Generated on: 2026-07-31 13:12:45


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This Cyber Threat Intelligence (CTI) assessment evaluates telemetry and relationship data collected regarding primary academic web assets serving adult education and community learning services in Kent, UK. The analysis encompasses three primary domain targets: [kaes.ac.uk](https://www.virustotal.com/gui/domain/kaes.ac.uk), [kentadulteducation.ac.uk](https://www.virustotal.com/gui/domain/kentadulteducation.ac.uk), and [kentcls.ac.uk](https://www.virustotal.com/gui/domain/kentcls.ac.uk). 

Overall security vendor consensus assesses these primary domains as **UNDETECTED** (0/91 malicious vendor detections). However, deep contextual analysis of historical network traffic and associated URLs reveals active web application probing. Specifically, an explicit SQL Injection (SQLi) attack vector targeting a legacy Active Server Pages (`.asp`) web script was identified on [kaes.ac.uk](https://www.virustotal.com/gui/domain/kaes.ac.uk). 

While no active malware binaries or widespread compromised infrastructure were identified within the target environments, legacy web endpoints remain exposed to automated application-layer exploitation attempts designed to exfiltrate administrative database credentials.

---

## II. Threat Actors and Campaigns

Currently, no specific Advanced Persistent Threat (APT) group or tracked cybercrime campaign (e.g., FIN/TA threat groups) can be definitively linked to this telemetry. 

However, the nature of the identified exploit attempt—specifically targeting legacy ASP scripts via Classic SQL Injection patterns—indicates opportunistic activity typical of automated vulnerability scanners and web scraping botnets. Cybercriminals frequently target public sector and educational infrastructure using scripted automated scanners to probe for low-hanging vulnerabilities (OWASP Top 10 - A03:2021 Injection). The intent of such reconnaissance is typically credential harvesting (targeting `admin` tables) to establish initial access for subsequent access broker monetization or ransomware deployment.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Web Application Firewall (WAF) Implementation & Tuning**:
   - Immediately deploy or update WAF rule sets (such as OWASP Core Rule Set) to detect and block SQL Injection attempts targeting parameters such as `union select`, `CHR()`, and string concatenation across all public-facing endpoints.
2. **Audit Legacy Active Server Pages (ASP)**:
   - Perform a immediate static and dynamic application security testing (SAST/DAST) audit on legacy scripts such as `NewsType.asp` hosted under [kaes.ac.uk](https://www.virustotal.com/gui/domain/kaes.ac.uk). Migrate legacy ASP scripts to modern, parameterized web frameworks or enforce parameterized queries (Prepared Statements) to eliminate direct SQL concatenation.
3. **Database Hardening & Least Privilege**:
   - Ensure web application database user accounts do not have read access to system authentication tables (`admin`, `users`) unless strictly required. Enforce strong password hashing (e.g., Argon2, bcrypt) so that even if data exfiltration occurs, raw credentials remain protected.
4. **Subdomain and Infrastructure Decommissioning**:
   - Review inactive infrastructure such as [temp.kentcls.ac.uk](https://www.virustotal.com/gui/domain/temp.kentcls.ac.uk) to minimize the attack surface and prevent DNS subdomain takeover risks.

### Draft YARA Rule

The following YARA rule is drafted to detect URI-based SQL Injection payloads attempting database exfiltration against legacy web servers or application log files:

```yara
rule Web_SQLInjection_ASP_Exploit {
    meta:
        description = "Detects SQL Injection payloads targeting legacy ASP endpoints aiming to exfiltrate database credentials"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $sql_union = "union" ascii nocase
        $sql_select = "select" ascii nocase
        $sql_chr = "CHR(" ascii nocase
        $sql_admin = "from admin" ascii nocase
        $asp_target = "NewsType.asp" ascii nocase
    condition:
        $asp_target and ($sql_union and $sql_select) and ($sql_chr or $sql_admin)
}
```

### Network Blocklist Candidates

While the hosting IP addresses represent public educational infrastructure, web application firewalls and network proxies should monitor or temporarily restrict requests containing known malicious query parameters derived from the following infrastructure:

* **Observed Target Domains & Subdomains**:
  * [kaes.ac.uk](https://www.virustotal.com/gui/domain/kaes.ac.uk)
  * [mail.kaes.ac.uk](https://www.virustotal.com/gui/domain/mail.kaes.ac.uk)
  * [www.kaes.ac.uk](https://www.virustotal.com/gui/domain/www.kaes.ac.uk)
  * [kentadulteducation.ac.uk](https://www.virustotal.com/gui/domain/kentadulteducation.ac.uk)
  * [kentcls.ac.uk](https://www.virustotal.com/gui/domain/kentcls.ac.uk)
  * [temp.kentcls.ac.uk](https://www.virustotal.com/gui/domain/temp.kentcls.ac.uk)
  * [learnerportal.kentcls.ac.uk](https://www.virustotal.com/gui/domain/learnerportal.kentcls.ac.uk)
  * [www.kentcls.ac.uk](https://www.virustotal.com/gui/domain/www.kentcls.ac.uk)
  * [vle.kentcls.ac.uk](https://www.virustotal.com/gui/domain/vle.kentcls.ac.uk)
  * [hub2.kentcls.ac.uk](https://www.virustotal.com/gui/domain/hub2.kentcls.ac.uk)
  * [hub.kentcls.ac.uk](https://www.virustotal.com/gui/domain/hub.kentcls.ac.uk)
  * [staffsite.kentcls.ac.uk](https://www.virustotal.com/gui/domain/staffsite.kentcls.ac.uk)
  * [moodle.kentcls.ac.uk](https://www.virustotal.com/gui/domain/moodle.kentcls.ac.uk)

* **Associated IP Address Resolutions**:
  * [194.80.130.53](https://www.virustotal.com/gui/ip-address/194.80.130.53)
  * [4.210.92.89](https://www.virustotal.com/gui/ip-address/4.210.92.89)
  * [212.219.86.160](https://www.virustotal.com/gui/ip-address/212.219.86.160)
  * [194.80.130.51](https://www.virustotal.com/gui/ip-address/194.80.130.51)

---

## IV. Key Threats Identified

### High Severity: Application Vulnerability Exploitation (SQL Injection)

* **Threat Type**: SQL Injection / Parameter Tampering
* **Associated Asset**: [http://kaes.ac.uk/NewsType.asp?SmallClass=%27%20union%20select%200,username%2BCHR(124)%2Bpassword,2,3,4,5,6,7,8,9%20from%20admin%20union%20select%20*%20from%20news%20where%201=2%20and%20%27%27=%27](https://www.virustotal.com/gui/url/8ab85584b4fa31474a08bd2fb53ceeec7c8778142daa2785b8c993e3554a77c8)
* **Technical Analysis**:
  Although security vendors returned a 0/71 detection status for this URL, manual threat extraction confirms a classic SQL Injection payload embedded within the HTTP GET query parameter `SmallClass`.
  
  * **Payload Breakdown**:
    * `' union select 0,username+CHR(124)+password,2,3,4,5,6,7,8,9 from admin ...`
  * **Exploit Intent**:
    The attack leverages a `UNION SELECT` statement to concatenate data from the `admin` table into the legitimate application response. The use of `CHR(124)` (ASCII pipe character `|`) serves as a deliberate delimiter to separate extracted `username` and `password` fields within a single returned column, facilitating automated parsing by the attacker.
  * **Risk Profile**: High risk of data breach, exposure of administrator credentials, and potential backend database takeover if database administrative roles (e.g., `db_owner` or `sa`) are assigned to the web application user context.

---

## V. Undetected/Benign Observations

The remaining assets analyzed across the dataset demonstrate clean vendor reputations (0/91 vendor security flags) and represent benign administrative, learning management, and communications infrastructure:

1. **[kentcls.ac.uk](https://www.virustotal.com/gui/domain/kentcls.ac.uk)** and **[kentadulteducation.ac.uk](https://www.virustotal.com/gui/domain/kentadulteducation.ac.uk)**:
   - Evaluated as benign, legitimate domains hosting academic web applications for Kent Adult Education.
   - Associated operational URLs such as [http://hub2.kentcls.ac.uk/](https://www.virustotal.com/gui/url/317f8bbc5244583106ea2ac0e90fddb06b11bb339d98eb0ec6801b7eb4a6f600), [https://staffsite.kentcls.ac.uk/](https://www.virustotal.com/gui/url/92e68a499efd3542f6b83bde030490a43a1b73b00e11429867e3e738bd7a0cf1), [https://vle.kentcls.ac.uk/](https://www.virustotal.com/gui/url/66884ee9422f6701a7c6cad5d2f2530e2db83d700191e3e22cb95f5a89ab5abf), and [http://kentcls.ac.uk/](https://www.virustotal.com/gui/url/8708e7ad51bbbbc5351462f7588e18c06de4a3ab588ee58050121a767ce95a3d) show high vendor trust scores (0/92 to 0/98 malicious).

2. **Subdomain Infrastructure & IP Resolutions**:
   - Educational platforms including Virtual Learning Environments ([vle.kentcls.ac.uk](https://www.virustotal.com/gui/domain/vle.kentcls.ac.uk), [moodle.kentcls.ac.uk](https://www.virustotal.com/gui/domain/moodle.kentcls.ac.uk)), portals ([learnerportal.kentcls.ac.uk](https://www.virustotal.com/gui/domain/learnerportal.kentcls.ac.uk), [hub.kentcls.ac.uk](https://www.virustotal.com/gui/domain/hub.kentcls.ac.uk)), and mail servers ([mail.kaes.ac.uk](https://www.virustotal.com/gui/domain/mail.kaes.ac.uk)) reflect legitimate institutional infrastructure.
   - Associated IP addresses—including [194.80.130.53](https://www.virustotal.com/gui/ip-address/194.80.130.53), [4.210.92.89](https://www.virustotal.com/gui/ip-address/4.210.92.89), [212.219.86.160](https://www.virustotal.com/gui/ip-address/212.219.86.160), and [194.80.130.51](https://www.virustotal.com/gui/ip-address/194.80.130.51)—represent standard network resolutions for UK academic netblocks (JANET network space) and cloud hosting services.

---

## Target (DOMAIN): [kaes.ac.uk](https://www.virustotal.com/gui/domain/kaes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://kaes.ac.uk/NewsType.asp?SmallClass=%27%20union%20select%200,username%2BCHR(124)%2Bpassword,2,3,4,5,6,7,8,9%20from%20admin%20union%20select%20*%20from%20news%20where%201=2%20and%20%27%27=%27](https://www.virustotal.com/gui/url/8ab85584b4fa31474a08bd2fb53ceeec7c8778142daa2785b8c993e3554a77c8) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.80.130.53](https://www.virustotal.com/gui/ip-address/194.80.130.53) *(Date: 2019-08-26)*
- **Subdomains**:
  - [mail.kaes.ac.uk](https://www.virustotal.com/gui/domain/mail.kaes.ac.uk)
  - [www.kaes.ac.uk](https://www.virustotal.com/gui/domain/www.kaes.ac.uk)
---
## Target (DOMAIN): [kentadulteducation.ac.uk](https://www.virustotal.com/gui/domain/kentadulteducation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [kentcls.ac.uk](https://www.virustotal.com/gui/domain/kentcls.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hub2.kentcls.ac.uk/](https://www.virustotal.com/gui/url/317f8bbc5244583106ea2ac0e90fddb06b11bb339d98eb0ec6801b7eb4a6f600) *(Verdict: 0/92 malicious)*
  - [https://staffsite.kentcls.ac.uk/](https://www.virustotal.com/gui/url/92e68a499efd3542f6b83bde030490a43a1b73b00e11429867e3e738bd7a0cf1) *(Verdict: 0/93 malicious)*
  - [https://vle.kentcls.ac.uk/](https://www.virustotal.com/gui/url/66884ee9422f6701a7c6cad5d2f2530e2db83d700191e3e22cb95f5a89ab5abf) *(Verdict: 0/98 malicious)*
  - [http://kentcls.ac.uk/](https://www.virustotal.com/gui/url/8708e7ad51bbbbc5351462f7588e18c06de4a3ab588ee58050121a767ce95a3d) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [4.210.92.89](https://www.virustotal.com/gui/ip-address/4.210.92.89) *(Date: 2023-12-22)*
  - [212.219.86.160](https://www.virustotal.com/gui/ip-address/212.219.86.160) *(Date: 2021-03-15)*
  - [194.80.130.51](https://www.virustotal.com/gui/ip-address/194.80.130.51) *(Date: 2021-02-02)*
- **Subdomains**:
  - [kentcls.ac.uk](https://www.virustotal.com/gui/domain/kentcls.ac.uk)
  - [temp.kentcls.ac.uk](https://www.virustotal.com/gui/domain/temp.kentcls.ac.uk)
  - [learnerportal.kentcls.ac.uk](https://www.virustotal.com/gui/domain/learnerportal.kentcls.ac.uk)
  - [www.kentcls.ac.uk](https://www.virustotal.com/gui/domain/www.kentcls.ac.uk)
  - [vle.kentcls.ac.uk](https://www.virustotal.com/gui/domain/vle.kentcls.ac.uk)
  - [hub2.kentcls.ac.uk](https://www.virustotal.com/gui/domain/hub2.kentcls.ac.uk)
  - [hub.kentcls.ac.uk](https://www.virustotal.com/gui/domain/hub.kentcls.ac.uk)
  - [staffsite.kentcls.ac.uk](https://www.virustotal.com/gui/domain/staffsite.kentcls.ac.uk)
  - [moodle.kentcls.ac.uk](https://www.virustotal.com/gui/domain/moodle.kentcls.ac.uk)
---