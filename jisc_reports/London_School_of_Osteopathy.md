# GTI Analysis Report
Generated on: 2026-07-31 13:16:27


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of [lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat assessment of the primary domain **[lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)** based on aggregated telemetry and intelligence data retrieved from VirusTotal / Google Threat Intelligence (GTI) as of **July 31, 2026**.

Key findings regarding the current security posture include:
* **Domain Status & Overall Verdict**: The domain **[lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)** evaluated to an overall assessment verdict of **UNDETECTED**, with **0 out of 91** security vendors flagging the infrastructure as malicious or suspicious. The assessed threat severity is **NONE**.
* **Target Identification**: The target infrastructure belongs to the London School of Osteopathy, an educational institution operating under the UK academic top-level domain space (`.ac.uk`).
* **Web Content & Communications**: A review of 15 associated URLs—ranging from core educational portals to downloadable academic PDF resources—yielded **0 security vendor flags across all endpoints**, confirming that the web server is not actively serving malware, host-based exploits, or phishing content.
* **Infrastructure Topology**: Historical IP resolution records track infrastructure movements spanning from 2014 to 2025. The most recent DNS resolution was recorded on November 11, 2025, pointing to **[35.213.234.186](https://www.virustotal.com/gui/ip-address/35.213.234.186)**.
* **Attack Surface Overview**: Telemetry indicates standard web hosting and administration management interfaces operating under subdomains such as **[cpanel.lso.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lso.ac.uk)**, **[webmail.lso.ac.uk](https://www.virustotal.com/gui/domain/webmail.lso.ac.uk)**, and **[webdisk.lso.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lso.ac.uk)**. While these do not exhibit malicious behavior, administrative portals on academic networks represent high-value targets for credential harvesting and brute-force campaigns.

---

## II. Threat Actors and Campaigns

Based on current global threat intelligence feeds and multi-vendor telemetry:
* **Identified Threat Actors**: **None.** No Advanced Persistent Threat (APT) groups, cybercrime syndicates, or initial access brokers (IABs) are currently attributed to **[lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)** or its associated infrastructure.
* **Active Campaigns**: **None.** There are no active malicious campaigns (e.g., watering hole attacks, spear-phishing drives, or supply chain compromises) leveraging **[lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)** or its subdomains as Command and Control (C2) nodes or payload distribution hosts.

### Strategic Threat Context
Although no threat actor footprint is present in the dataset, educational domains (`.ac.uk`) are inherently attractive targets for threat actors due to:
1. **Domain Reputation Exploitation**: High domain trust scores can be abused by attackers using compromised subdomains (e.g., **[sites.lso.ac.uk](https://www.virustotal.com/gui/domain/sites.lso.ac.uk)**) to bypass email security gateways and secure web gateways (SWGs).
2. **Exposed Management Interfaces**: Publicly reachable management endpoints such as **[cpanel.lso.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lso.ac.uk)** and webmail systems like **[webmail.lso.ac.uk](https://www.virustotal.com/gui/domain/webmail.lso.ac.uk)** are routinely targeted by automated password spraying and credential stuffing bots.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Access Control & Multi-Factor Authentication (MFA)**:
   * Enforce strict MFA and IP access controls on administrative and portal subdomains, specifically **[cpanel.lso.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lso.ac.uk)**, **[webmail.lso.ac.uk](https://www.virustotal.com/gui/domain/webmail.lso.ac.uk)**, **[mail.lso.ac.uk](https://www.virustotal.com/gui/domain/mail.lso.ac.uk)**, and **[webdisk.lso.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lso.ac.uk)**.
2. **Infrastructure Monitoring**:
   * Monitor DNS changes associated with current and historical hosting IPs, including **[35.213.234.186](https://www.virustotal.com/gui/ip-address/35.213.234.186)** and legacy IPs, to detect unauthorized hijacking or domain fronting.
3. **Content Integrity Verification**:
   * Implement automated security scanning on uploaded web assets within Content Management Systems (CMS) hosted on **[www.lso.ac.uk](https://www.virustotal.com/gui/domain/www.lso.ac.uk)** to prevent unauthenticated file uploads in directories like `/wp-content/uploads/`.

### Proactive YARA Hunting Rule
To safeguard against potential future campaigns where attackers attempt to abuse academic document repositories on domains like **[lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)** by uploading malicious lure PDFs containing active code or launching mechanisms, the following proactive hunting rule is deployed:

```yara
rule Proactive_Academic_PDF_Lure_Detection {
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Detects potentially malicious PDF lures harboring auto-execution actions or active scripting."
        target_domain = "lso.ac.uk"
        severity = "Medium"
        date = "2026-07-31"
    strings:
        $pdf_header = { 25 50 44 46 }
        $js1 = "/JavaScript" ascii wide nocase
        $js2 = "/JS" ascii wide nocase
        $act1 = "/Launch" ascii wide nocase
        $act2 = "/OpenAction" ascii wide nocase
        $act3 = "/AA" ascii wide
        $embed = "/EmbeddedFile" ascii wide nocase
    condition:
        $pdf_header at 0 and (any of ($js*) or any of ($act*) or $embed)
}
```

### Network Blocklist Analysis
* **Malicious IOC Blocklist Candidates**: **0 candidates**. No malicious IPs, domains, or URLs were identified in the telemetry.
* **Infrastructure Observation List (Non-Blocking)**: The following historical IP addresses were previously associated with **[lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)** and should be monitored for unexpected routing changes:
  * **[35.213.234.186](https://www.virustotal.com/gui/ip-address/35.213.234.186)** (Active as of 2025-11-11)
  * **[194.110.243.198](https://www.virustotal.com/gui/ip-address/194.110.243.198)** (Active as of 2024-06-08)
  * **[87.247.245.131](https://www.virustotal.com/gui/ip-address/87.247.245.131)** (Active as of 2019-12-08)
  * **[91.103.216.239](https://www.virustotal.com/gui/ip-address/91.103.216.239)** (Active as of 2019-07-25)
  * **[91.103.218.53](https://www.virustotal.com/gui/ip-address/91.103.218.53)** (Active as of 2015-02-12)
  * **[91.103.216.32](https://www.virustotal.com/gui/ip-address/91.103.216.32)** (Active as of 2014-10-26)

---

## IV. Key Threats Identified

A structured severity breakdown confirms that no active threat vectors were discovered across the dataset:

| Threat Severity | Identified Threats / Hash Counts | Analysis & Operational Impact |
| :--- | :--- | :--- |
| **CRITICAL** | **0** | No critical threats, active backdoors, or ransomware components detected. |
| **HIGH** | **0** | No high-risk exploit kits, trojans, or malicious scripts identified. |
| **MEDIUM** | **0** | No medium-risk adware, potentially unwanted applications (PUAs), or suspicious redirects found. |
| **LOW / INFO** | **0 Malicious Files** | Administrative exposure risk identified due to public DNS records for management platforms like **[cpanel.lso.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lso.ac.uk)**. |

---

## V. Undetected/Benign Observations

All sampled resources linked to **[lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)** passed vendor inspection with clean security verdicts. Below is an operational breakdown of these legitimate assets.

### 1. Web Portal & Content URLs (All Verdicts: 0 Malicious Flags)
* **[https://www.lso.ac.uk/](https://www.virustotal.com/gui/url/df647362e74aaed1aaccecd94cd823f8a9cfd46ea2afe605a890dca0e9597d7f)** *(0/98 vendors)* – Primary institutional website interface.
* **[https://lso.ac.uk/](https://www.virustotal.com/gui/url/a1e494e4754f09d2a7014809465c0c0ec9c6e35cd9b8e01a1c4788c3b3423c9a)** *(0/90 vendors)* – Root domain redirect landing page.
* **[https://lso.ac.uk/clinic-2/](https://www.virustotal.com/gui/url/36de5b0d826d4ce3c6b6ed7f47d18ddb8acacc26146d6bcb0001b9404f168c08)** *(0/96 vendors)* & **[https://lso.ac.uk/lso-osteopathy-clinic/](https://www.virustotal.com/gui/url/182f6582a86852cc38bcb76e971ae76e1d3bd7f0fccfdee5071c08ca0bf8ff14)** *(0/95 vendors)* – Clinical services information pages.
* **[https://lso.ac.uk/osteopathy-degree/](https://www.virustotal.com/gui/url/ba5fb2b153b398d1e7a0e752427c680444f86014aeacf501d0f75b3e498c736f)** *(0/90 vendors)* & **[https://lso.ac.uk/osteopathy-entry-requirements/](https://www.virustotal.com/gui/url/3fe84daa13b7a0f6752d464e9ce3ab558d14d194747978aa9f0112bec32fbadd)** *(0/96 vendors)* – Degree program and admission requirements.
* **[https://lso.ac.uk/apply-now/](https://www.virustotal.com/gui/url/cfd84b9aaca9e546d3921a64ca1c9b4ff3bcb45343d526fa7d7b98befa2a3455)** *(0/96 vendors)* – Student registration and application intake page.
* **[https://lso.ac.uk/term-dates/](https://www.virustotal.com/gui/url/64791c5660b8f8e262726e083e22e44ec645c729a00234cb47306e3eef48d233)** *(0/95 vendors)*, **[https://lso.ac.uk/course-fees/](https://www.virustotal.com/gui/url/a71a1d908411a779c778101cd6473794c15373969c98cb56ed094d3513a25e5c)** *(0/85 vendors)*, & **[https://lso.ac.uk/the-library/](https://www.virustotal.com/gui/url/837877c278cb4a66f42e6e0b75c39a525b32d6f4837e950cf44b4501ff5e4d24)** *(0/87 vendors)* – General academic support information.
* **[https://lso.ac.uk/student-facilities-and-support/](https://www.virustotal.com/gui/url/3285a73c0e277f31fb45f2ba65bd0baa3cbe1c264ac37e0a923778d66e445957)** *(0/93 vendors)*, **[https://lso.ac.uk/osteopathy-frequently-asked-questions/](https://www.virustotal.com/gui/url/74fd6d2d06186282310cab72538f3b1820bf816dc190dd1687e7f5281c805801)** *(0/90 vendors)*, & **[https://lso.ac.uk/sample-page/](https://www.virustotal.com/gui/url/4d9f3f4ee21427f1ba0528c20c32d476a376bda233e5b2e03449aa7d245e1ae9)** *(0/83 vendors)* – Standard CMS pages.

### 2. Downloadable Static Documents (All Verdicts: 0 Malicious Flags)
* **[https://lso.ac.uk/wp-content/uploads/2021/09/4-INTRODUCTION-TO-THE-NERVOUS-SYSTEM-Workbook-2020-21.docx.pdf](https://www.virustotal.com/gui/url/59e21557519706a90c527b45b562ef4a5e26184e9202dacf606727203c6915fc)** *(0/95 vendors)* – Benign academic workbook document.
* **[https://lso.ac.uk/wp-content/uploads/2019/10/Bone-and-joint-week-PN-iO-FNL-Oct-19.pdf](https://www.virustotal.com/gui/url/b499592646bc2d4a8b1ea2e8e811d44321639d3892adadf6798551567350c422)** *(0/93 vendors)* – Benign informational publication PDF.

### 3. Subdomain Mapping & Analysis
The following subdomains were identified in relationship mapping. All are clean, functional subdomains dedicated to standard institutional administration and user connectivity:
* **[www.lso.ac.uk](https://www.virustotal.com/gui/domain/www.lso.ac.uk)** – Host web server interface.
* **[sites.lso.ac.uk](https://www.virustotal.com/gui/domain/sites.lso.ac.uk)** – Multi-site network directory host.
* **[mail.lso.ac.uk](https://www.virustotal.com/gui/domain/mail.lso.ac.uk)** & **[webmail.lso.ac.uk](https://www.virustotal.com/gui/domain/webmail.lso.ac.uk)** – Webmail client interfaces.
* **[cpanel.lso.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lso.ac.uk)** – Control Panel administration interface.
* **[webdisk.lso.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lso.ac.uk)** – Remote storage access portal.
* **[cpcalendars.lso.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.lso.ac.uk)** & **[cpcontacts.lso.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.lso.ac.uk)** – cPanel integrated service endpoints for calendars and contact management.

### Conclusion
The target domain **[lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)** exhibits a fully benign security posture across all vendor telemetry. Routine operational maintenance, strong authentication policies on administrative endpoints, and ongoing content monitoring remain recommended to maintain this security baseline.

---

## Target (DOMAIN): [lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.lso.ac.uk/](https://www.virustotal.com/gui/url/df647362e74aaed1aaccecd94cd823f8a9cfd46ea2afe605a890dca0e9597d7f) *(Verdict: 0/98 malicious)*
  - [https://lso.ac.uk/clinic-2/](https://www.virustotal.com/gui/url/36de5b0d826d4ce3c6b6ed7f47d18ddb8acacc26146d6bcb0001b9404f168c08) *(Verdict: 0/96 malicious)*
  - [https://lso.ac.uk/osteopathy-entry-requirements/](https://www.virustotal.com/gui/url/3fe84daa13b7a0f6752d464e9ce3ab558d14d194747978aa9f0112bec32fbadd) *(Verdict: 0/96 malicious)*
  - [https://lso.ac.uk/apply-now/](https://www.virustotal.com/gui/url/cfd84b9aaca9e546d3921a64ca1c9b4ff3bcb45343d526fa7d7b98befa2a3455) *(Verdict: 0/96 malicious)*
  - [https://lso.ac.uk/wp-content/uploads/2021/09/4-INTRODUCTION-TO-THE-NERVOUS-SYSTEM-Workbook-2020-21.docx.pdf](https://www.virustotal.com/gui/url/59e21557519706a90c527b45b562ef4a5e26184e9202dacf606727203c6915fc) *(Verdict: 0/95 malicious)*
  - [https://lso.ac.uk/term-dates/](https://www.virustotal.com/gui/url/64791c5660b8f8e262726e083e22e44ec645c729a00234cb47306e3eef48d233) *(Verdict: 0/95 malicious)*
  - [https://lso.ac.uk/osteopathy-frequently-asked-questions/](https://www.virustotal.com/gui/url/74fd6d2d06186282310cab72538f3b1820bf816dc190dd1687e7f5281c805801) *(Verdict: 0/90 malicious)*
  - [https://lso.ac.uk/](https://www.virustotal.com/gui/url/a1e494e4754f09d2a7014809465c0c0ec9c6e35cd9b8e01a1c4788c3b3423c9a) *(Verdict: 0/90 malicious)*
  - [https://lso.ac.uk/osteopathy-degree/](https://www.virustotal.com/gui/url/ba5fb2b153b398d1e7a0e752427c680444f86014aeacf501d0f75b3e498c736f) *(Verdict: 0/90 malicious)*
  - [https://lso.ac.uk/lso-osteopathy-clinic/](https://www.virustotal.com/gui/url/182f6582a86852cc38bcb76e971ae76e1d3bd7f0fccfdee5071c08ca0bf8ff14) *(Verdict: 0/95 malicious)*
  - [https://lso.ac.uk/wp-content/uploads/2019/10/Bone-and-joint-week-PN-iO-FNL-Oct-19.pdf](https://www.virustotal.com/gui/url/b499592646bc2d4a8b1ea2e8e811d44321639d3892adadf6798551567350c422) *(Verdict: 0/93 malicious)*
  - [https://lso.ac.uk/student-facilities-and-support/](https://www.virustotal.com/gui/url/3285a73c0e277f31fb45f2ba65bd0baa3cbe1c264ac37e0a923778d66e445957) *(Verdict: 0/93 malicious)*
  - [https://lso.ac.uk/the-library/](https://www.virustotal.com/gui/url/837877c278cb4a66f42e6e0b75c39a525b32d6f4837e950cf44b4501ff5e4d24) *(Verdict: 0/87 malicious)*
  - [https://lso.ac.uk/course-fees/](https://www.virustotal.com/gui/url/a71a1d908411a779c778101cd6473794c15373969c98cb56ed094d3513a25e5c) *(Verdict: 0/85 malicious)*
  - [https://lso.ac.uk/sample-page/](https://www.virustotal.com/gui/url/4d9f3f4ee21427f1ba0528c20c32d476a376bda233e5b2e03449aa7d245e1ae9) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [35.213.234.186](https://www.virustotal.com/gui/ip-address/35.213.234.186) *(Date: 2025-11-11)*
  - [194.110.243.198](https://www.virustotal.com/gui/ip-address/194.110.243.198) *(Date: 2024-06-08)*
  - [87.247.245.131](https://www.virustotal.com/gui/ip-address/87.247.245.131) *(Date: 2019-12-08)*
  - [91.103.216.239](https://www.virustotal.com/gui/ip-address/91.103.216.239) *(Date: 2019-07-25)*
  - [91.103.218.53](https://www.virustotal.com/gui/ip-address/91.103.218.53) *(Date: 2015-02-12)*
  - [91.103.216.32](https://www.virustotal.com/gui/ip-address/91.103.216.32) *(Date: 2014-10-26)*
- **Subdomains**:
  - [sites.lso.ac.uk](https://www.virustotal.com/gui/domain/sites.lso.ac.uk)
  - [cpcalendars.lso.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.lso.ac.uk)
  - [lso.ac.uk](https://www.virustotal.com/gui/domain/lso.ac.uk)
  - [webmail.lso.ac.uk](https://www.virustotal.com/gui/domain/webmail.lso.ac.uk)
  - [cpcontacts.lso.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.lso.ac.uk)
  - [webdisk.lso.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lso.ac.uk)
  - [mail.lso.ac.uk](https://www.virustotal.com/gui/domain/mail.lso.ac.uk)
  - [www.lso.ac.uk](https://www.virustotal.com/gui/domain/www.lso.ac.uk)
  - [cpanel.lso.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lso.ac.uk)
---