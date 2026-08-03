# GTI Analysis Report
Generated on: 2026-07-31 13:15:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Analysis

---

## I. Executive Summary

This Executive Risk Report presents a threat intelligence analysis performed on targeted domain infrastructure associated with UK academic domains (`.ac.uk`). Based on the aggregated Google Threat Intelligence (GTI) and VirusTotal telemetry generated on **2026-07-31**, the targets evaluated include **[newceys.ac.uk](https://www.virustotal.com/gui/domain/newceys.ac.uk)** and **[onls.ac.uk](https://www.virustotal.com/gui/domain/onls.ac.uk)**. 

### Key Findings & Trends:
* **Clean Security Posture**: Both target domains currently hold a verdict of **UNDETECTED** with a severity rating of **NONE**. Out of 91 evaluating security vendors, zero vendors flagged either domain as malicious, suspicious, or unsafe.
* **Associated Web Artifacts**: Specific URLs analyzed under **[onls.ac.uk](https://www.virustotal.com/gui/domain/onls.ac.uk)**—including **[https://onls.ac.uk/](https://www.virustotal.com/gui/url/de23e67cffce248824ee9a2788f9b569a4b2380939be84c927d94e4edd9b8a14)**, **[http://onls.ac.uk/venues.php](https://www.virustotal.com/gui/url/356e05f74d20b2616cb784bd651a5c1893b0b905006b2df443c62ea893054a6b)**, and **[http://onls.ac.uk/student-info.php](https://www.virustotal.com/gui/url/76d74008e23776547cb1459438450682adcaa6d851f92d3e68bdf3b001ffb173)**—showed clean verdicts across up to 98 engine checks.
* **Hosting Infrastructure**: **[onls.ac.uk](https://www.virustotal.com/gui/domain/onls.ac.uk)** historical IP resolutions point to modern hosting and content delivery platforms, including GitHub Pages/Fastly CDN IP **[185.199.220.53](https://www.virustotal.com/gui/ip-address/185.199.220.53)** (resolved 2024-09-17) and web server host **[92.204.208.126](https://www.virustotal.com/gui/ip-address/92.204.208.126)** (resolved 2023-06-27).
* **Overall Risk Assessment**: Negligible direct threat detected. However, academic endpoints remain high-value targets for compromised web shell deployment and credential harvesting campaigns, necessitating continued baseline monitoring.

---

## II. Threat Actors and Campaigns

Based on the telemetry provided in the dataset, **no Threat Actors or active Cyber Threat Campaigns** are explicitly associated with **[newceys.ac.uk](https://www.virustotal.com/gui/domain/newceys.ac.uk)** or **[onls.ac.uk](https://www.virustotal.com/gui/domain/onls.ac.uk)**.

### Strategic Threat Context:
While no active malicious campaigns are tied to these assets, academic domain spaces (`.ac.uk`) are historically targeted by Advanced Persistent Threat (APT) groups and cybercrime networks for:
1. **Domain Reputation Exploitation**: Utilizing trusted educational domains to send phishing emails that bypass email gateway filters.
2. **Web Script Abuse**: Exploiting legacy PHP scripts (e.g., dynamic endpoints like **[http://onls.ac.uk/venues.php](https://www.virustotal.com/gui/url/356e05f74d20b2616cb784bd651a5c1893b0b905006b2df443c62ea893054a6b)** or **[http://onls.ac.uk/student-info.php](https://www.virustotal.com/gui/url/76d74008e23776547cb1459438450682adcaa6d851f92d3e68bdf3b001ffb173)**) to host arbitrary webshells or redirection scripts.

Continuous auditing of these non-malicious assets is recommended to prevent future compromise.

---

## III. Actionable Summary

### Prioritized Remediation Steps:
1. **Maintain Perimeter Monitoring**: Ensure DNS resolution changes for **[newceys.ac.uk](https://www.virustotal.com/gui/domain/newceys.ac.uk)** and **[onls.ac.uk](https://www.virustotal.com/gui/domain/onls.ac.uk)** are logged in security information and event management (SIEM) systems.
2. **Audit Web Endpoints**: Perform periodic vulnerability scans against web applications hosted on **[onls.ac.uk](https://www.virustotal.com/gui/domain/onls.ac.uk)**, specifically reviewing scripts such as `venues.php` and `student-info.php` for input validation flaws (e.g., SQL injection, Remote Code Execution).
3. **CDN and Server Hardening**: Review controls surrounding hosting IPs **[185.199.220.53](https://www.virustotal.com/gui/ip-address/185.199.220.53)** and **[92.204.208.126](https://www.virustotal.com/gui/ip-address/92.204.208.126)** to prevent unauthorized subdomain takeover or rogue content hosting via CDN repositories.

### Proactive YARA Detection Rule Syntax
Since no malicious file binaries were identified in the dataset, the following proactive rule is tailored for detecting obfuscated web shell scripts or malicious PHP injection attempts targeting web servers similar to those identified in the dataset:

```yara
rule Proactive_Generic_PHP_Webshell_Detection {
    meta:
        description = "Detects obfuscated PHP code execution patterns on public academic web infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(" ascii
        $base64 = "base64_decode(" ascii
        $system = "system(" ascii
        $passthru = "passthru(" ascii
        $shell_exec = "shell_exec(" ascii
        $gzinflate = "gzinflate(" ascii
    condition:
        $php_tag at 0 and 3 of ($eval, $base64, $system, $passthru, $shell_exec, $gzinflate)
}
```

### Network Blocklist Candidates
* **Domains & Subdomains**: No blocklist enforcement recommended at this time.
  * **[newceys.ac.uk](https://www.virustotal.com/gui/domain/newceys.ac.uk)** *(Verdict: Undetected - 0/91 engines)*
  * **[onls.ac.uk](https://www.virustotal.com/gui/domain/onls.ac.uk)** *(Verdict: Undetected - 0/91 engines)*
  * **[www.onls.ac.uk](https://www.virustotal.com/gui/domain/www.onls.ac.uk)** *(Verdict: Undetected)*
* **IP Addresses**: No blocking recommended (CDN / Infrastructure IPs).
  * **[185.199.220.53](https://www.virustotal.com/gui/ip-address/185.199.220.53)** *(Shared infrastructure / CDN)*
  * **[92.204.208.126](https://www.virustotal.com/gui/ip-address/92.204.208.126)** *(Hosting provider)*

---

## IV. Key Threats Identified

A strict severity categorization of analyzed artifacts within the GTI dataset yields the following breakdown:

### Critical Severity Threats
* *None identified.*

### High Severity Threats
* *None identified.*

### Medium Severity Threats
* *None identified.*

### Low / Info Severity Threat Summary
* No file hashes, malicious payloads, or infected binaries were associated with the requested domain scope in this telemetry sample. All evaluated artifacts returned 0 malicious detections across security providers.

---

## V. Undetected / Benign Observations

The telemetry contains several benign and undetected operational assets. The detailed analysis of these items is provided below:

### 1. Target Domains
* **[newceys.ac.uk](https://www.virustotal.com/gui/domain/newceys.ac.uk)**
  * **Assessment**: UNDETECTED (0/91 vendor detections).
  * **Severity**: NONE.
  * **Context**: Academic root domain with no recorded malicious URLs or communications in the current dataset.

* **[onls.ac.uk](https://www.virustotal.com/gui/domain/onls.ac.uk)**
  * **Assessment**: UNDETECTED (0/91 vendor detections).
  * **Severity**: NONE.
  * **Context**: Active academic domain serving legitimate public web resources and student portal information.

### 2. Associated URLs & Endpoints
* **[https://onls.ac.uk/](https://www.virustotal.com/gui/url/de23e67cffce248824ee9a2788f9b569a4b2380939be84c927d94e4edd9b8a14)**
  * **Detection**: 0/98 vendors flagged.
  * **Purpose**: Primary HTTPS root portal for the institution.
* **[http://onls.ac.uk/venues.php](https://www.virustotal.com/gui/url/356e05f74d20b2616cb784bd651a5c1893b0b905006b2df443c62ea893054a6b)**
  * **Detection**: 0/98 vendors flagged.
  * **Purpose**: PHP script handling venue or facility information queries.
* **[http://onls.ac.uk/student-info.php](https://www.virustotal.com/gui/url/76d74008e23776547cb1459438450682adcaa6d851f92d3e68bdf3b001ffb173)**
  * **Detection**: 0/96 vendors flagged.
  * **Purpose**: Student information portal page.

### 3. Subdomains and Resolving Infrastructure
* **[www.onls.ac.uk](https://www.virustotal.com/gui/domain/www.onls.ac.uk)**: Standard web host subdomain alias.
* **[185.199.220.53](https://www.virustotal.com/gui/ip-address/185.199.220.53)**: Active DNS resolution recorded on 2024-09-17, corresponding to GitHub Pages CDN infrastructure.
* **[92.204.208.126](https://www.virustotal.com/gui/ip-address/92.204.208.126)**: Historical DNS resolution recorded on 2023-06-27, serving standard web hosting.

---

## Target (DOMAIN): [newceys.ac.uk](https://www.virustotal.com/gui/domain/newceys.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [onls.ac.uk](https://www.virustotal.com/gui/domain/onls.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://onls.ac.uk/](https://www.virustotal.com/gui/url/de23e67cffce248824ee9a2788f9b569a4b2380939be84c927d94e4edd9b8a14) *(Verdict: 0/98 malicious)*
  - [http://onls.ac.uk/venues.php](https://www.virustotal.com/gui/url/356e05f74d20b2616cb784bd651a5c1893b0b905006b2df443c62ea893054a6b) *(Verdict: 0/98 malicious)*
  - [http://onls.ac.uk/student-info.php](https://www.virustotal.com/gui/url/76d74008e23776547cb1459438450682adcaa6d851f92d3e68bdf3b001ffb173) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.53](https://www.virustotal.com/gui/ip-address/185.199.220.53) *(Date: 2024-09-17)*
  - [92.204.208.126](https://www.virustotal.com/gui/ip-address/92.204.208.126) *(Date: 2023-06-27)*
- **Subdomains**:
  - [www.onls.ac.uk](https://www.virustotal.com/gui/domain/www.onls.ac.uk)
---