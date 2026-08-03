# GTI Analysis Report
Generated on: 2026-07-31 13:29:37


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

This Executive Risk Report presents a threat intelligence analysis performed on two primary target domains belonging to UK higher education/theological institutions: **[rcc.ac.uk](https://www.virustotal.com/gui/domain/rcc.ac.uk)** and **[ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/ripon-cuddesdon.ac.uk)**. 

Based on multi-engine telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI), both primary domains currently reflect a **CLEAN / UNDETECTED** security posture, carrying a overall assessment verdict of **UNDETECTED** and a severity score of **NONE**. 

### Key Findings:
1. **Zero Malicious Detections**: Neither domain has been flagged by any of the 91 security vendors scanning the domain infrastructure.
2. **Infrastructure Health**: Associated URLs (including main web pages, portal, application systems, and content management endpoints) yielded 0/92 to 0/98 vendor detections across all categories.
3. **Network & Hosting Architecture**: Domain resolutions indicate historical transition through various infrastructure providers, including Cloudflare reverse proxy services ([104.21.17.226](https://www.virustotal.com/gui/ip-address/104.21.17.226) and [172.67.178.160](https://www.virustotal.com/gui/ip-address/172.67.178.160)), Hetzner Online GmbH ([138.201.193.103](https://www.virustotal.com/gui/ip-address/138.201.193.103)), and traditional UK hosters ([78.129.187.42](https://www.virustotal.com/gui/ip-address/78.129.187.42) and [195.8.197.75](https://www.virustotal.com/gui/ip-address/195.8.197.75)).
4. **Attack Surface Overview**: Analysis of active subdomains across both entities highlights exposed public services such as mail systems ([mail.rcc.ac.uk](https://www.virustotal.com/gui/domain/mail.rcc.ac.uk), [mail.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/mail.ripon-cuddesdon.ac.uk)), webmail, Moodle LMS ([moodle.rcc.ac.uk](https://www.virustotal.com/gui/domain/moodle.rcc.ac.uk)), SIP/VoIP endpoints, FTP services, and Microsoft Exchange autodiscover endpoints.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the time of this assessment, **no threat actors** are directly linked or attributed to the infrastructure of **[rcc.ac.uk](https://www.virustotal.com/gui/domain/rcc.ac.uk)** or **[ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/ripon-cuddesdon.ac.uk)** in the dataset provided.

### Campaign Tracking
There are currently **no active malicious campaigns** associated with these domains, subdomains, or historical IP addresses. 

### Risk Assessment & Attack Vector Vulnerabilities
While no threat actors or active campaigns have been identified:
* Academic and educational environments remain high-value targets for Advanced Persistent Threats (APTs) and cybercrime groups (e.g., initial access brokers, ransomware affiliates) seeking credential harvesting or access to institutional research.
* Publicly accessible administrative endpoints like [moodle.rcc.ac.uk](https://www.virustotal.com/gui/domain/moodle.rcc.ac.uk), [portal.rcc.ac.uk](https://www.virustotal.com/gui/domain/portal.rcc.ac.uk), [autodiscover.rcc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rcc.ac.uk), and [autodiscover.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ripon-cuddesdon.ac.uk) represent standard attack vectors for credential phishing, password spraying, and web application exploitation.

---

## III. Actionable Summary

### Recommended Defense & Remediation Steps
1. **Proactive Monitoring**: Implement continuous logging and anomaly detection on exposed authentication endpoints such as [portal.rcc.ac.uk](https://www.virustotal.com/gui/domain/portal.rcc.ac.uk), [webmail.rcc.ac.uk](https://www.virustotal.com/gui/domain/webmail.rcc.ac.uk), and [mail.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/mail.ripon-cuddesdon.ac.uk).
2. **Multi-Factor Authentication (MFA)**: Enforce MFA across all Microsoft Exchange/Autodiscover ([autodiscover.rcc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rcc.ac.uk) / [autodiscover.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ripon-cuddesdon.ac.uk)) and LMS portals ([moodle.rcc.ac.uk](https://www.virustotal.com/gui/domain/moodle.rcc.ac.uk)).
3. **FTP and Legacy Service Hardening**: Decommission or severely restrict access to legacy file transfer protocols such as [ftp.rcc.ac.uk](https://www.virustotal.com/gui/domain/ftp.rcc.ac.uk).
4. **Cloudflare Security Posture**: Ensure proxy policies are enforcing strict Web Application Firewall (WAF) rules on Cloudflare-proxied IPs [104.21.17.226](https://www.virustotal.com/gui/ip-address/104.21.17.226) and [172.67.178.160](https://www.virustotal.com/gui/ip-address/172.67.178.160).

### Threat Hunting YARA Rule
Although no malicious payloads were identified in this intelligence cycle, the following proactive threat hunting YARA rule is provided to detect potential webshell upload attempts or malicious credential harvest kits targeting academic PHP/portal infrastructure:

```yara
rule Hunt_Academic_Webshell_And_Phishing_Indicators {
    meta:
        description = "Proactive hunting rule for webshell deployment or credential harvesting templates targeting academic web infrastructure."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        reference = "Internal Threat Intelligence Framework"
    strings:
        $phish1 = "login_username" ascii wide nocase
        $phish2 = "login_password" ascii wide nocase
        $phish3 = "moodle" ascii wide nocase
        $shell1 = "eval(base64_decode" ascii wide
        $shell2 = "passthru(" ascii wide
        $shell3 = "system($_POST" ascii wide
        $shell4 = "shell_exec(" ascii wide
    condition:
        (2 of ($phish*)) or (1 of ($shell*))
}
```

### Network Blocklist Candidates
* **Malicious IPs**: **None** (No IPs currently exhibit malicious activity).
* **Malicious Domains**: **None** (No domains currently exhibit malicious activity).
* *Note on Infrastructure*: Shared Cloudflare IPs ([104.21.17.226](https://www.virustotal.com/gui/ip-address/104.21.17.226) and [172.67.178.160](https://www.virustotal.com/gui/ip-address/172.67.178.160)) **must not** be blocked, as doing so would interrupt benign multi-tenant Cloudflare traffic.

---

## IV. Key Threats Identified

### Malicious Files Categorization
No malicious files, malware samples, or file hashes were identified in connection with either domain during this telemetry review.

| Severity Level | Threat Identification | Description / Context |
| :--- | :--- | :--- |
| **CRITICAL** | None | No critical malware or malicious hashes detected. |
| **HIGH** | None | No high-severity malicious samples found. |
| **MEDIUM** | None | No medium-risk payloads or compromised artifacts identified. |
| **LOW** | None | No low-risk PUPs/PUAs observed. |

---

## V. Undetected/Benign Observations

All inspected assets and entities within the provided datasets returned benign verdicts. Below is an analytical breakdown of the validated infrastructure.

### 1. Primary Target Domains
* **[rcc.ac.uk](https://www.virustotal.com/gui/domain/rcc.ac.uk)**
  * **Verdict**: 0/91 security vendors flagged (UNDETECTED)
  * **Severity**: NONE
* **[ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/ripon-cuddesdon.ac.uk)**
  * **Verdict**: 0/91 security vendors flagged (UNDETECTED)
  * **Severity**: NONE

### 2. Evaluated URLs & Web Infrastructure
All evaluated web endpoints returned clean scores:
* [http://www.rcc.ac.uk/](https://www.virustotal.com/gui/url/39cb983c1a6b1b18caaf2bba3d30ba8b37107633bcc9a96c5da2faf3655d1957) *(Verdict: 0/92 malicious)*
* [https://www.rcc.ac.uk/](https://www.virustotal.com/gui/url/843b7991cd53edd10526241dd5e1efb37ec609bdcf59b403e684c540cc391bf9) *(Verdict: 0/92 malicious)*
* [https://rcc.ac.uk/](https://www.virustotal.com/gui/url/3b354e84da083167440656f473ca44ec862471de1abefc56264e296a496dca75) *(Verdict: 0/93 malicious)*
* [http://rcc.ac.uk/](https://www.virustotal.com/gui/url/c045621203bddf1059f703147ae64ee143ce317a7c00347a86bb98461069629d) *(Verdict: 0/93 malicious)*
* [https://cdms.rcc.ac.uk/](https://www.virustotal.com/gui/url/3876e3dc0daf5a1e041dea3e7eccbcdec38e6d99c2e9d1030e46df9e462b67c3) *(Verdict: 0/98 malicious)*
* [https://apply.rcc.ac.uk/](https://www.virustotal.com/gui/url/a087f0fc6537937814de14d40a6ea936e5cbb8b8197df30a11bd954f840046fb) *(Verdict: 0/98 malicious)*
* [https://portal.rcc.ac.uk/](https://www.virustotal.com/gui/url/6a3db709623c0360a4753d514aeea9787acf547d55fba06adf36ba054bce43c9) *(Verdict: 0/97 malicious)*

### 3. IP Address Resolutions Analysis
* [104.21.17.226](https://www.virustotal.com/gui/ip-address/104.21.17.226) *(Cloudflare Content Delivery Network / WAF infrastructure, mapped Jan 2022)*
* [172.67.178.160](https://www.virustotal.com/gui/ip-address/172.67.178.160) *(Cloudflare Content Delivery Network / WAF infrastructure, mapped Jan 2022)*
* [138.201.193.103](https://www.virustotal.com/gui/ip-address/138.201.193.103) *(Hetzner hosting infrastructure, mapped Dec 2019)*
* [78.129.187.42](https://www.virustotal.com/gui/ip-address/78.129.187.42) *(Legacy hosting infrastructure, mapped Oct 2018)*
* [195.8.197.75](https://www.virustotal.com/gui/ip-address/195.8.197.75) *(Legacy hosting infrastructure, mapped Dec 2014)*

### 4. Subdomain Mapping & Purpose Analysis

#### Infrastructure Subdomains for **[rcc.ac.uk](https://www.virustotal.com/gui/domain/rcc.ac.uk)**:
* [www.rcc.ac.uk](https://www.virustotal.com/gui/domain/www.rcc.ac.uk) & [rcc.ac.uk](https://www.virustotal.com/gui/domain/rcc.ac.uk): Main institutional public web presence.
* [portal.rcc.ac.uk](https://www.virustotal.com/gui/domain/portal.rcc.ac.uk) & [apply.rcc.ac.uk](https://www.virustotal.com/gui/domain/apply.rcc.ac.uk): Student application and internal access portal.
* [cdms.rcc.ac.uk](https://www.virustotal.com/gui/domain/cdms.rcc.ac.uk): Course or Course Directory Management System.
* [moodle.rcc.ac.uk](https://www.virustotal.com/gui/domain/moodle.rcc.ac.uk): Moodle Learning Management System (LMS).
* [mail.rcc.ac.uk](https://www.virustotal.com/gui/domain/mail.rcc.ac.uk) & [webmail.rcc.ac.uk](https://www.virustotal.com/gui/domain/webmail.rcc.ac.uk): Email services and webmail login interface.
* [autodiscover.rcc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rcc.ac.uk) & [enterpriseenrollment.rcc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.rcc.ac.uk): Microsoft Exchange & device management client autoconfiguration services.
* [sip.rcc.ac.uk](https://www.virustotal.com/gui/domain/sip.rcc.ac.uk): Session Initiation Protocol (VoIP/telephony communications).
* [ftp.rcc.ac.uk](https://www.virustotal.com/gui/domain/ftp.rcc.ac.uk): File Transfer Protocol endpoint.
* [heritage.rcc.ac.uk](https://www.virustotal.com/gui/domain/heritage.rcc.ac.uk): Institutional library, archive, or heritage system portal.

#### Infrastructure Subdomains for **[ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/ripon-cuddesdon.ac.uk)**:
* [theo.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/theo.ripon-cuddesdon.ac.uk): Theological department or specialized portal.
* [mail.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/mail.ripon-cuddesdon.ac.uk): Mail gateway server.
* [autodiscover.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ripon-cuddesdon.ac.uk) & [enterpriseenrollment.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ripon-cuddesdon.ac.uk): Mail client autoconfiguration and device enrollment infrastructure.
* [sip.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/sip.ripon-cuddesdon.ac.uk): VoIP/telephony communications service.

---

## Target (DOMAIN): [rcc.ac.uk](https://www.virustotal.com/gui/domain/rcc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.rcc.ac.uk/](https://www.virustotal.com/gui/url/39cb983c1a6b1b18caaf2bba3d30ba8b37107633bcc9a96c5da2faf3655d1957) *(Verdict: 0/92 malicious)*
  - [https://www.rcc.ac.uk/](https://www.virustotal.com/gui/url/843b7991cd53edd10526241dd5e1efb37ec609bdcf59b403e684c540cc391bf9) *(Verdict: 0/92 malicious)*
  - [https://rcc.ac.uk/](https://www.virustotal.com/gui/url/3b354e84da083167440656f473ca44ec862471de1abefc56264e296a496dca75) *(Verdict: 0/93 malicious)*
  - [http://rcc.ac.uk/](https://www.virustotal.com/gui/url/c045621203bddf1059f703147ae64ee143ce317a7c00347a86bb98461069629d) *(Verdict: 0/93 malicious)*
  - [https://cdms.rcc.ac.uk/](https://www.virustotal.com/gui/url/3876e3dc0daf5a1e041dea3e7eccbcdec38e6d99c2e9d1030e46df9e462b67c3) *(Verdict: 0/98 malicious)*
  - [https://apply.rcc.ac.uk/](https://www.virustotal.com/gui/url/a087f0fc6537937814de14d40a6ea936e5cbb8b8197df30a11bd954f840046fb) *(Verdict: 0/98 malicious)*
  - [https://portal.rcc.ac.uk/](https://www.virustotal.com/gui/url/6a3db709623c0360a4753d514aeea9787acf547d55fba06adf36ba054bce43c9) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.17.226](https://www.virustotal.com/gui/ip-address/104.21.17.226) *(Date: 2022-01-22)*
  - [172.67.178.160](https://www.virustotal.com/gui/ip-address/172.67.178.160) *(Date: 2022-01-22)*
  - [138.201.193.103](https://www.virustotal.com/gui/ip-address/138.201.193.103) *(Date: 2019-12-05)*
  - [78.129.187.42](https://www.virustotal.com/gui/ip-address/78.129.187.42) *(Date: 2018-10-08)*
  - [195.8.197.75](https://www.virustotal.com/gui/ip-address/195.8.197.75) *(Date: 2014-12-07)*
- **Subdomains**:
  - [cdms.rcc.ac.uk](https://www.virustotal.com/gui/domain/cdms.rcc.ac.uk)
  - [apply.rcc.ac.uk](https://www.virustotal.com/gui/domain/apply.rcc.ac.uk)
  - [portal.rcc.ac.uk](https://www.virustotal.com/gui/domain/portal.rcc.ac.uk)
  - [rcc.ac.uk](https://www.virustotal.com/gui/domain/rcc.ac.uk)
  - [webmail.rcc.ac.uk](https://www.virustotal.com/gui/domain/webmail.rcc.ac.uk)
  - [ftp.rcc.ac.uk](https://www.virustotal.com/gui/domain/ftp.rcc.ac.uk)
  - [sip.rcc.ac.uk](https://www.virustotal.com/gui/domain/sip.rcc.ac.uk)
  - [enterpriseenrollment.rcc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.rcc.ac.uk)
  - [autodiscover.rcc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rcc.ac.uk)
  - [heritage.rcc.ac.uk](https://www.virustotal.com/gui/domain/heritage.rcc.ac.uk)
  - [mail.rcc.ac.uk](https://www.virustotal.com/gui/domain/mail.rcc.ac.uk)
  - [moodle.rcc.ac.uk](https://www.virustotal.com/gui/domain/moodle.rcc.ac.uk)
  - [www.rcc.ac.uk](https://www.virustotal.com/gui/domain/www.rcc.ac.uk)
---
## Target (DOMAIN): [ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/ripon-cuddesdon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [theo.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/theo.ripon-cuddesdon.ac.uk)
  - [enterpriseenrollment.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ripon-cuddesdon.ac.uk)
  - [autodiscover.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ripon-cuddesdon.ac.uk)
  - [sip.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/sip.ripon-cuddesdon.ac.uk)
  - [mail.ripon-cuddesdon.ac.uk](https://www.virustotal.com/gui/domain/mail.ripon-cuddesdon.ac.uk)
---