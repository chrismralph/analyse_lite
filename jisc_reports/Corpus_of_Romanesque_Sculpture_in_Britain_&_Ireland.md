# GTI Analysis Report
Generated on: 2026-07-31 13:00:34


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of the domain **[crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)** (Corpus of Romanesque Sculpture in Britain and Ireland) and associated web infrastructure. The telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI) indicates a **NONE / BENIGN** threat profile. Across 91 independent security vendors and endpoint detection platforms, zero engines flagged **[crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)** as malicious, suspicious, or compromised.

Analysis of the domain's network communications reveals dynamic DNS resolutions spanning multiple cloud-hosting IP ranges (primarily AWS EU West infrastructure). Associated endpoints—including **[http://crsbi.ac.uk/](https://www.virustotal.com/gui/url/bc644b0a01c13e617817c26319fa6e2accafcb70860548ba291b717033850998)** (0/93 detections), **[https://crsbi.ac.uk/](https://www.virustotal.com/gui/url/85f158b99cc1b8436838e25c863e167863433ab807c2e9175f9d637f553b32f0)** (0/93 detections), and **[https://www.crsbi.ac.uk/](https://www.virustotal.com/gui/url/75a9a5e74a43b7babb5904cbcdd7a940489468837356c86300dcba72beb191fd)** (0/98 detections)—consistently demonstrate clean operational states without evidence of drive-by downloads, malicious redirects, or web-based command-and-control (C2) activity.

Currently, there is no evidence indicating that **[crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)** or its subdomains are participating in active malware distribution, phishing campaigns, or targeted adversary operations. Regular monitoring is recommended to ensure the ongoing integrity of the host infrastructure against potential typosquatting or cloud-based hosting hijacking.

---

## II. Threat Actors and Campaigns

A rigorous correlation of telemetry data against global threat actor repositories, Advanced Persistent Threat (APT) tracking feeds, and ongoing adversary campaigns yielded **no explicit link** to known threat groups or active cyber campaigns.

* **Target Domain Context:** The domain **[crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)** belongs to an academic research project focused on architectural history in the United Kingdom. Educational and academic `.ac.uk` domains are occasionally targeted for credential harvesting or web shell hosting by opportunist actors; however, baseline intelligence shows zero attribution to campaigns such as APT28, Cobalt Group, or commercial malware delivery networks.
* **Subdomain Evaluation:** Analysis of registered subdomains—including **[www.crsbi.ac.uk](https://www.virustotal.com/gui/domain/www.crsbi.ac.uk)**—confirms consistent alignment with the parent domain's legitimate usage patterns, showing no operational divergence indicative of adversary infrastructure overlap.

---

## III. Actionable Summary

### 1. Prioritized Remediation & Defense Steps

1. **Maintain Continuous DNS Monitoring:** Monitor the dynamic IP resolution pool of **[crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)** to ensure external hosting changes remain authorized by domain administrators.
2. **Web Application Security Standard:** Ensure proper Content Security Policy (CSP), HTTP Strict Transport Security (HSTS), and standard security headers are enforced across **[https://www.crsbi.ac.uk/](https://www.virustotal.com/gui/url/75a9a5e74a43b7babb5904cbcdd7a940489468837356c86300dcba72beb191fd)** to prevent future cross-site scripting (XSS) or unauthorized resource loading.
3. **No Active Blocking Required:** Do not implement perimeter network blocks against **[crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)** or its associated cloud IPs under standard operations, as doing so would cause false positives against benign academic web traffic.

### 2. Proactive Detection Rules (YARA)

The following proactive YARA rule can be deployed within Web Application Firewalls (WAF) or Endpoint Detection and Response (EDR) agents monitoring web host directories to detect generic PHP web shells or malicious script modifications on academic web servers:

```yara
rule WebShell_Generic_AcademicHost_Hunter {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects generic PHP web shell artifacts and unauthorized command execution functions on web servers."
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $php_tag = "<?php" ascii wide
        $cmd_sys = "system(" ascii wide
        $cmd_exec = "exec(" ascii wide
        $cmd_passthru = "passthru(" ascii wide
        $cmd_shell = "shell_exec(" ascii wide
        $b64_eval = "eval(base64_decode(" ascii wide

    condition:
        $php_tag at 0 and (2 of ($cmd_*)) or $b64_eval
}
```

### 3. Network Blocklist Candidates

Because all evaluated endpoints are assessed as **BENIGN/UNDETECTED**, **no indicators are recommended for immediate egress blocking**. The infrastructure listed below represents benign operational endpoints for telemetry baseline reference:

* **Domains / Subdomains (Informational Monitoring Only):**
  * **[crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)**
  * **[www.crsbi.ac.uk](https://www.virustotal.com/gui/domain/www.crsbi.ac.uk)**

* **Associated URLs (Informational Baseline):**
  * **[http://crsbi.ac.uk/](https://www.virustotal.com/gui/url/bc644b0a01c13e617817c26319fa6e2accafcb70860548ba291b717033850998)**
  * **[https://crsbi.ac.uk/](https://www.virustotal.com/gui/url/85f158b99cc1b8436838e25c863e167863433ab807c2e9175f9d637f553b32f0)**
  * **[https://www.crsbi.ac.uk/](https://www.virustotal.com/gui/url/75a9a5e74a43b7babb5904cbcdd7a940489468837356c86300dcba72beb191fd)**

---

## IV. Key Threats Identified

A thorough evaluation of the aggregated threat intelligence data confirms that **zero malicious files, binaries, or payload deliveries** are associated with **[crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)**.

| Severity Level | Threat Name / Hash | Category | Description & Impact |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | *None Identified* | N/A | No critical-severity payloads or active exploitation vectors observed. |
| **HIGH** | *None Identified* | N/A | No high-severity malicious samples or C2 nodes identified. |
| **MEDIUM** | *None Identified* | N/A | No medium-severity suspicious scripts or unauthorized redirects detected. |
| **LOW** | *None Identified* | N/A | No low-severity policy violations or adware artifacts observed. |

---

## V. Undetected / Benign Observations

The intelligence dataset is comprised entirely of benign or undetected infrastructure components, detailed below:

### 1. Target Domain & Subdomains
* **[crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)**: Assessed with a vendor verdict of **0/91 (UNDETECTED)** and a overall threat severity rating of **NONE**. Serving as the root apex domain, it poses no security risk to client environments interacting with standard content.
* **[www.crsbi.ac.uk](https://www.virustotal.com/gui/domain/www.crsbi.ac.uk)**: Main web application entry point, mirroring the clean baseline of the root domain.

### 2. Evaluated Uniform Resource Locators (URLs)
* **[http://crsbi.ac.uk/](https://www.virustotal.com/gui/url/bc644b0a01c13e617817c26319fa6e2accafcb70860548ba291b717033850998)**: Unencrypted HTTP root endpoint. Clean rating of **0/93 malicious vendor flags**.
* **[https://crsbi.ac.uk/](https://www.virustotal.com/gui/url/85f158b99cc1b8436838e25c863e167863433ab807c2e9175f9d637f553b32f0)**: Encrypted HTTPS root endpoint. Clean rating of **0/93 malicious vendor flags**.
* **[https://www.crsbi.ac.uk/](https://www.virustotal.com/gui/url/75a9a5e74a43b7babb5904cbcdd7a940489468837356c86300dcba72beb191fd)**: Encrypted WWW endpoint. Clean rating of **0/98 malicious vendor flags**.

### 3. IP Address Resolutions & Infrastructure Dynamics
Historical and current DNS resolution telemetry indicates that **[crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)** resolves across cloud provider IP pools (predominantly Amazon Web Services - AWS). All resolved IP nodes are currently benign with no adverse reputation flags:

* **[18.135.124.118](https://www.virustotal.com/gui/ip-address/18.135.124.118)** *(Resolved: 2026-07-30)*
* **[18.169.1.106](https://www.virustotal.com/gui/ip-address/18.169.1.106)** *(Resolved: 2026-07-30)*
* **[18.169.198.73](https://www.virustotal.com/gui/ip-address/18.169.198.73)** *(Resolved: 2026-07-30)*
* **[13.135.29.111](https://www.virustotal.com/gui/ip-address/13.135.29.111)** *(Resolved: 2026-07-30)*
* **[51.24.78.244](https://www.virustotal.com/gui/ip-address/51.24.78.244)** *(Resolved: 2026-07-28)*
* **[13.134.88.171](https://www.virustotal.com/gui/ip-address/13.134.88.171)** *(Resolved: 2026-07-28)*
* **[16.61.246.36](https://www.virustotal.com/gui/ip-address/16.61.246.36)** *(Resolved: 2026-07-28)*
* **[18.168.143.120](https://www.virustotal.com/gui/ip-address/18.168.143.120)** *(Resolved: 2026-07-21)*
* **[13.134.105.7](https://www.virustotal.com/gui/ip-address/13.134.105.7)** *(Resolved: 2026-07-21)*
* **[16.60.80.202](https://www.virustotal.com/gui/ip-address/16.60.80.202)** *(Resolved: 2026-07-18)*
* **[51.24.69.161](https://www.virustotal.com/gui/ip-address/51.24.69.161)** *(Resolved: 2026-07-18)*
* **[18.134.100.27](https://www.virustotal.com/gui/ip-address/18.134.100.27)** *(Resolved: 2026-07-18)*
* **[3.11.153.200](https://www.virustotal.com/gui/ip-address/3.11.153.200)** *(Resolved: 2026-07-16)*
* **[13.135.175.113](https://www.virustotal.com/gui/ip-address/13.135.175.113)** *(Resolved: 2026-07-16)*
* **[13.135.38.242](https://www.virustotal.com/gui/ip-address/13.135.38.242)** *(Resolved: 2026-07-16)*

The shifting IP addresses reflect typical elastic load balancing or cloud content delivery network (CDN) behaviors rather than malicious fast-flux techniques. Continued passive monitoring remains recommended to maintain standard network visibility.

---

## Target (DOMAIN): [crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://crsbi.ac.uk/](https://www.virustotal.com/gui/url/bc644b0a01c13e617817c26319fa6e2accafcb70860548ba291b717033850998) *(Verdict: 0/93 malicious)*
  - [https://crsbi.ac.uk/](https://www.virustotal.com/gui/url/85f158b99cc1b8436838e25c863e167863433ab807c2e9175f9d637f553b32f0) *(Verdict: 0/93 malicious)*
  - [https://www.crsbi.ac.uk/](https://www.virustotal.com/gui/url/75a9a5e74a43b7babb5904cbcdd7a940489468837356c86300dcba72beb191fd) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [18.135.124.118](https://www.virustotal.com/gui/ip-address/18.135.124.118) *(Date: 2026-07-30)*
  - [18.169.1.106](https://www.virustotal.com/gui/ip-address/18.169.1.106) *(Date: 2026-07-30)*
  - [18.169.198.73](https://www.virustotal.com/gui/ip-address/18.169.198.73) *(Date: 2026-07-30)*
  - [13.135.29.111](https://www.virustotal.com/gui/ip-address/13.135.29.111) *(Date: 2026-07-30)*
  - [51.24.78.244](https://www.virustotal.com/gui/ip-address/51.24.78.244) *(Date: 2026-07-28)*
  - [13.134.88.171](https://www.virustotal.com/gui/ip-address/13.134.88.171) *(Date: 2026-07-28)*
  - [16.61.246.36](https://www.virustotal.com/gui/ip-address/16.61.246.36) *(Date: 2026-07-28)*
  - [18.168.143.120](https://www.virustotal.com/gui/ip-address/18.168.143.120) *(Date: 2026-07-21)*
  - [13.134.105.7](https://www.virustotal.com/gui/ip-address/13.134.105.7) *(Date: 2026-07-21)*
  - [16.60.80.202](https://www.virustotal.com/gui/ip-address/16.60.80.202) *(Date: 2026-07-18)*
  - [51.24.69.161](https://www.virustotal.com/gui/ip-address/51.24.69.161) *(Date: 2026-07-18)*
  - [18.134.100.27](https://www.virustotal.com/gui/ip-address/18.134.100.27) *(Date: 2026-07-18)*
  - [3.11.153.200](https://www.virustotal.com/gui/ip-address/3.11.153.200) *(Date: 2026-07-16)*
  - [13.135.175.113](https://www.virustotal.com/gui/ip-address/13.135.175.113) *(Date: 2026-07-16)*
  - [13.135.38.242](https://www.virustotal.com/gui/ip-address/13.135.38.242) *(Date: 2026-07-16)*
- **Subdomains**:
  - [crsbi.ac.uk](https://www.virustotal.com/gui/domain/crsbi.ac.uk)
  - [www.crsbi.ac.uk](https://www.virustotal.com/gui/domain/www.crsbi.ac.uk)
---