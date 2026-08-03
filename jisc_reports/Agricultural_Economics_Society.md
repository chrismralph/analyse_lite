# GTI Analysis Report
Generated on: 2026-07-31 12:20:52


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `aes.ac.uk`

---

## I. Executive Summary

A comprehensive threat intelligence analysis was conducted on the domain **[aes.ac.uk](https://www.virustotal.com/gui/domain/aes.ac.uk)** using aggregated telemetry from VirusTotal and Global Threat Intelligence (GTI). The domain **[aes.ac.uk](https://www.virustotal.com/gui/domain/aes.ac.uk)** is associated with an educational establishment in the United Kingdom (`.ac.uk` top-level domain). 

### Key Findings
* **Overall Threat Status**: **UNDETECTED** / **BENIGN** (Verdict: 0/91 security vendors flagged this domain as malicious).
* **Associated Infrastructure Risk**: Low. None of the sampled associated URLs, root subdomains, or historically resolved IP addresses are flagged as malicious by security engines.
* **Hosting Evolution**: Historical DNS resolution data reflects standard infrastructure maintenance over time, with active DNS resolution shifting across multiple provider blocks between 2015 and 2026, most recently resolving to **[5.77.41.136](https://www.virustotal.com/gui/ip-address/5.77.41.136)** as of May 2026.
* **Attack Surface Overview**: Telemetry highlights legacy Active Server Pages (`.asp`) infrastructure (e.g., event listings, news feeds) alongside traditional service subdomains (**[ftp.aes.ac.uk](https://www.virustotal.com/gui/domain/ftp.aes.ac.uk)**, **[pop3.aes.ac.uk](https://www.virustotal.com/gui/domain/pop3.aes.ac.uk)**, and **[imap.aes.ac.uk](https://www.virustotal.com/gui/domain/imap.aes.ac.uk)**). While no active malicious activity is detected, legacy ASP dynamic parameters (e.g., `eventID`, `newsID`, `ID`) represent common target vectors for SQL Injection (SQLi) or Remote Code Execution (RCE) if left unpatched.

---

## II. Threat Actors and Campaigns

Currently, **no specific Threat Actors or active Cyberattack Campaigns** are explicitly correlated with **[aes.ac.uk](https://www.virustotal.com/gui/domain/aes.ac.uk)** or its associated subdomains across current global threat intelligence feeds.

### Strategic Intelligence Context
While no direct threat actor alignment was identified:
1. **Academic Target Profile**: Academic domain infrastructure (`.ac.uk`) is frequently targeted by opportunistic threat actors (e.g., initial access brokers, phishing actors, and ransomware groups) seeking user credentials, research data, or legitimate infrastructure for proxying malicious traffic.
2. **Legacy ASP Attack Surface**: Threat actors routinely perform automated scans against ASP-driven portals looking for unpatched IIS vulnerabilities or web shell insertion points. Security teams must ensure modern Web Application Firewall (WAF) controls shield dynamic ASP endpoints.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Web Application Firewall (WAF) Enforcement**: Implement strict input validation rules for legacy ASP endpoints to block SQL injection and path traversal attempts targeting parameters such as `?ID=`, `?eventID=`, and `?newsID=`.
2. **Secure Legacy Services**: Ensure that email subdomains (**[pop3.aes.ac.uk](https://www.virustotal.com/gui/domain/pop3.aes.ac.uk)**, **[imap.aes.ac.uk](https://www.virustotal.com/gui/domain/imap.aes.ac.uk)**) require strong authentication (MFA) and explicit TLS encryption. Audit access logging on **[ftp.aes.ac.uk](https://www.virustotal.com/gui/domain/ftp.aes.ac.uk)** to prevent unauthenticated anonymous file storage.
3. **DNS & Infrastructure Monitoring**: Monitor historical IP address space for suspicious changes, particularly tracking traffic routed through **[5.77.41.136](https://www.virustotal.com/gui/ip-address/5.77.41.136)** and **[85.233.160.101](https://www.virustotal.com/gui/ip-address/85.233.160.101)**.

### Proactive Threat Hunting YARA Rule
Although no malicious payloads were identified in this telemetry dataset, the following detection rule is provided to hunt proactively for common IIS/ASP web shell implementations across web servers hosting content for **[aes.ac.uk](https://www.virustotal.com/gui/domain/aes.ac.uk)**:

```yara
rule WebShell_ASP_Generic_Hunting {
    meta:
        description = "Proactive threat hunting rule to detect ASP webshell artifacts on web endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        reference = "Internal Threat Intelligence Baseline"
    strings:
        $asp_header = "<%@ Language=" ascii wide nocase
        $cmd_exec1 = "Server.CreateObject(\"WSCRIPT.SHELL\")" ascii wide nocase
        $cmd_exec2 = "Server.CreateObject(\"SHELL.APPLICATION\")" ascii wide nocase
        $eval_func = "Execute(" ascii wide nocase
        $param_cmd = "Request.QueryString(\"cmd\")" ascii wide nocase
        $param_form = "Request.Form(\"cmd\")" ascii wide nocase
    condition:
        $asp_header and (1 of ($cmd_exec*) or $eval_func or $param_cmd or $param_form)
}
```

### Network Blocklist Candidates
*Note: The following IPs and domains currently maintain a **0/90+ Benign/Undetected** rating. They are candidate indicators for baseline monitoring and passive logging rather than immediate hard blocking.*

* **Active Domain & Subdomains for Monitoring**:
  * **[aes.ac.uk](https://www.virustotal.com/gui/domain/aes.ac.uk)**
  * **[www.aes.ac.uk](https://www.virustotal.com/gui/domain/www.aes.ac.uk)**
  * **[ftp.aes.ac.uk](https://www.virustotal.com/gui/domain/ftp.aes.ac.uk)**
  * **[pop3.aes.ac.uk](https://www.virustotal.com/gui/domain/pop3.aes.ac.uk)**
  * **[imap.aes.ac.uk](https://www.virustotal.com/gui/domain/imap.aes.ac.uk)**

* **Resolved IP Infrastructure Candidates**:
  * **[5.77.41.136](https://www.virustotal.com/gui/ip-address/5.77.41.136)** *(Active Resolution - May 2026)*
  * **[85.233.160.101](https://www.virustotal.com/gui/ip-address/85.233.160.101)** *(Historical - May 2024)*
  * **[195.7.240.251](https://www.virustotal.com/gui/ip-address/195.7.240.251)** *(Historical - Nov 2019)*
  * **[81.88.60.34](https://www.virustotal.com/gui/ip-address/81.88.60.34)** *(Historical - Dec 2018)*
  * **[217.69.41.8](https://www.virustotal.com/gui/ip-address/217.69.41.8)** *(Historical - Aug 2015)*

---

## IV. Key Threats Identified

A thorough assessment of files and endpoints linked to the target reveals **no confirmed malicious threats**. 

| Severity Level | Threat Identification / File Hash | Vendor Detection Ratio | Technical Details & Threat Analysis |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | *None Identified* | N/A | No critical files or active malware signatures were detected in this dataset. |
| **HIGH** | *None Identified* | N/A | No high-severity malicious samples found. |
| **MEDIUM** | *None Identified* | N/A | No medium-severity suspicious files detected. |
| **LOW / INFORMATIONAL** | Legacy ASP Web Parameters | 0 Flags | Dynamic web parameter structure (`.asp?eventID=`, `?ID=`) introduces theoretical exposure to automated scanning tools. |

---

## V. Undetected/Benign Observations

All analyzed URLs and infrastructure components associated with **[aes.ac.uk](https://www.virustotal.com/gui/domain/aes.ac.uk)** display clean vendor security scores.

### Analyzed Web Endpoints
The following web requests were evaluated and confirmed clean across security engines:
* **[http://aes.ac.uk/](https://www.virustotal.com/gui/url/29e46e0dd08a5dc978d41f239dd6a16c19896a4c6c527cb114e6df7fd4e15088)** (0/92 malicious flags) – Standard HTTP apex domain redirect.
* **[https://aes.ac.uk/](https://www.virustotal.com/gui/url/954ccf491999a6e31f7df1a222daaf5b558fdc07a86f5cef29fbeaf7886405ba)** (0/92 malicious flags) – Main secure HTTPS root portal.
* **[https://www.aes.ac.uk/](https://www.virustotal.com/gui/url/ccf79a87163ce93c1962fd57f56ab9b8863816be48a7e3163d61e28d8986a9ec)** (0/95 malicious flags) – Secure www-subdomain index page.
* **[https://aes.ac.uk/page.asp?ID=5](https://www.virustotal.com/gui/url/215c5b56e6d938d3165f8e3546214ae83d1dd77f7640ba0ed59d2cf4268939bb)** (0/92 malicious flags) – Static informational subpage.
* **[https://aes.ac.uk/events_more.asp?eventID=182](https://www.virustotal.com/gui/url/077ac38f3bb711ee5de783513c9d47e313347586f061c62d2603839255a177f3)** (0/92 malicious flags) – Academic event listing entry.
* **[https://aes.ac.uk/events_more.asp?eventID=207](https://www.virustotal.com/gui/url/493d6ef227961e91538074a9a8f87ff80e85ad0d9765575b045f5d618bf4d258)** (0/95 malicious flags) – Academic event listing entry.
* **[https://aes.ac.uk/news_more.asp?newsID=1083](https://www.virustotal.com/gui/url/24158f02f04e2614c60e51b4b205028f312449a3489aaa1739e17550c06c9415)** (0/88 malicious flags) – Institutional news publication entry.
* **[https://aes.ac.uk/temporary-registration](https://www.virustotal.com/gui/url/7f0443588c35476fb9393af4b100d9845ff73d1c7ad9ed491eb99f388da92bd9)** (0/91 malicious flags) – Registration workflow page.
* **[f28d7ce8a216d1803369c0b42a58f26d484cadb28416ee3fe2c646a832009e00](https://www.virustotal.com/gui/url/f28d7ce8a216d1803369c0b42a58f26d484cadb28416ee3fe2c646a832009e00)** (Undetected) – Internal URL identifier object within telemetry.

### Domain & Subdomain Network Structure
The domain architecture follows typical educational administrative conventions:
* **Web Services**: **[aes.ac.uk](https://www.virustotal.com/gui/domain/aes.ac.uk)** and **[www.aes.ac.uk](https://www.virustotal.com/gui/domain/www.aes.ac.uk)** handle public HTTP/HTTPS traffic.
* **File Transfer**: **[ftp.aes.ac.uk](https://www.virustotal.com/gui/domain/ftp.aes.ac.uk)** provides remote file management capabilities.
* **Email Infrastructure**: **[pop3.aes.ac.uk](https://www.virustotal.com/gui/domain/pop3.aes.ac.uk)** and **[imap.aes.ac.uk](https://www.virustotal.com/gui/domain/imap.aes.ac.uk)** handle inbound and outbound email synchronization protocols.

### DNS History Analysis
Historical DNS records demonstrate long-term stability with routine hosting migrations over an eleven-year period:
* **2015**: Hosting provided via **[217.69.41.8](https://www.virustotal.com/gui/ip-address/217.69.41.8)**.
* **2018**: Transitioned to **[81.88.60.34](https://www.virustotal.com/gui/ip-address/81.88.60.34)**.
* **2019**: Re-assigned to **[195.7.240.251](https://www.virustotal.com/gui/ip-address/195.7.240.251)**.
* **2024**: Migrated to **[85.233.160.101](https://www.virustotal.com/gui/ip-address/85.233.160.101)**.
* **2026**: Currently active address resolved as **[5.77.41.136](https://www.virustotal.com/gui/ip-address/5.77.41.136)**.

**Conclusion**: The domain **[aes.ac.uk](https://www.virustotal.com/gui/domain/aes.ac.uk)** presents a **clean operational baseline**. Continuous threat intelligence monitoring is recommended to ensure that legacy web applications remain securely maintained.

---

## Target (DOMAIN): [aes.ac.uk](https://www.virustotal.com/gui/domain/aes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://aes.ac.uk/page.asp?ID=5](https://www.virustotal.com/gui/url/215c5b56e6d938d3165f8e3546214ae83d1dd77f7640ba0ed59d2cf4268939bb) *(Verdict: 0/92 malicious)*
  - [http://aes.ac.uk/](https://www.virustotal.com/gui/url/29e46e0dd08a5dc978d41f239dd6a16c19896a4c6c527cb114e6df7fd4e15088) *(Verdict: 0/92 malicious)*
  - [https://aes.ac.uk/events_more.asp?eventID=182](https://www.virustotal.com/gui/url/077ac38f3bb711ee5de783513c9d47e313347586f061c62d2603839255a177f3) *(Verdict: 0/92 malicious)*
  - [https://www.aes.ac.uk/](https://www.virustotal.com/gui/url/ccf79a87163ce93c1962fd57f56ab9b8863816be48a7e3163d61e28d8986a9ec) *(Verdict: 0/95 malicious)*
  - [https://aes.ac.uk/events_more.asp?eventID=207](https://www.virustotal.com/gui/url/493d6ef227961e91538074a9a8f87ff80e85ad0d9765575b045f5d618bf4d258) *(Verdict: 0/95 malicious)*
  - [https://aes.ac.uk/](https://www.virustotal.com/gui/url/954ccf491999a6e31f7df1a222daaf5b558fdc07a86f5cef29fbeaf7886405ba) *(Verdict: 0/92 malicious)*
  - [f28d7ce8a216d1803369c0b42a58f26d484cadb28416ee3fe2c646a832009e00](https://www.virustotal.com/gui/url/f28d7ce8a216d1803369c0b42a58f26d484cadb28416ee3fe2c646a832009e00) *(Verdict: Undetected)*
  - [https://aes.ac.uk/temporary-registration](https://www.virustotal.com/gui/url/7f0443588c35476fb9393af4b100d9845ff73d1c7ad9ed491eb99f388da92bd9) *(Verdict: 0/91 malicious)*
  - [https://aes.ac.uk/news_more.asp?newsID=1083](https://www.virustotal.com/gui/url/24158f02f04e2614c60e51b4b205028f312449a3489aaa1739e17550c06c9415) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [5.77.41.136](https://www.virustotal.com/gui/ip-address/5.77.41.136) *(Date: 2026-05-26)*
  - [85.233.160.101](https://www.virustotal.com/gui/ip-address/85.233.160.101) *(Date: 2024-05-23)*
  - [195.7.240.251](https://www.virustotal.com/gui/ip-address/195.7.240.251) *(Date: 2019-11-27)*
  - [81.88.60.34](https://www.virustotal.com/gui/ip-address/81.88.60.34) *(Date: 2018-12-04)*
  - [217.69.41.8](https://www.virustotal.com/gui/ip-address/217.69.41.8) *(Date: 2015-08-07)*
- **Subdomains**:
  - [aes.ac.uk](https://www.virustotal.com/gui/domain/aes.ac.uk)
  - [pop3.aes.ac.uk](https://www.virustotal.com/gui/domain/pop3.aes.ac.uk)
  - [imap.aes.ac.uk](https://www.virustotal.com/gui/domain/imap.aes.ac.uk)
  - [ftp.aes.ac.uk](https://www.virustotal.com/gui/domain/ftp.aes.ac.uk)
  - [www.aes.ac.uk](https://www.virustotal.com/gui/domain/www.aes.ac.uk)
---