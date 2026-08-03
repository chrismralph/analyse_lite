# GTI Analysis Report
Generated on: 2026-07-31 13:30:16


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `rbge.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Assessed:** [rbge.ac.uk](https://www.virustotal.com/gui/domain/rbge.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure associated with [rbge.ac.uk](https://www.virustotal.com/gui/domain/rbge.ac.uk) (Royal Botanic Garden Edinburgh). Aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI) yields a overall risk score of **NONE / UNDETECTED** (0 out of 91 security vendor detections). 

The infrastructure is associated with public-facing educational platforms, online learning management systems (LMS), and digital portfolio services hosted across hybrid infrastructure. Network resolutions point toward UK academic routing (JANET network via [193.62.154.117](https://www.virustotal.com/gui/ip-address/193.62.154.117)) and enterprise cloud resources (Microsoft Cloud via [13.107.237.52](https://www.virustotal.com/gui/ip-address/13.107.237.52)). 

While current detection metrics indicate no ongoing malicious activity, active subdomains dedicated to testing and sandbox environments (e.g., [portfoliosandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/portfoliosandpit.rbge.ac.uk)) present inherent operational risks if left unmanaged or insufficiently segregated from corporate environments.

---

## II. Threat Actors and Campaigns

Based on current telemetry, **no explicit threat actor profiles or active APT campaigns** have been tied to [rbge.ac.uk](https://www.virustotal.com/gui/domain/rbge.ac.uk) or its subdomains. 

However, academic and botanical/research institutions globally are targeted by opportunistic threat actors and advanced persistent threat (APT) groups focusing on:
1. **Credential Harvesting:** Exploiting learning management systems such as [propagatelearning.rbge.ac.uk](https://www.virustotal.com/gui/domain/propagatelearning.rbge.ac.uk) to capture SSO (Single Sign-On) credentials.
2. **Web Shell Deployment in Sandboxes:** Test environments like [propagatesandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/propagatesandpit.rbge.ac.uk) and [portfoliosandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/portfoliosandpit.rbge.ac.uk) often run less restrictive upload policies, making them candidates for arbitrary file upload vulnerabilities and web shell placement.
3. **Phishing Relay Infrastructure:** Using trusted academic `.ac.uk` domains to bypass initial email security gateway (ESG) filters.

Continuous surveillance of DNS updates and perimeter interfaces is recommended to preserve this low-threat posture.

---

## III. Actionable Summary

### 1. Prioritized Remediation & Defense Steps
* **Enforce HTTPS Enforcement & HSTS:** Upgrade HTTP links such as [http://rbge.ac.uk/](https://www.virustotal.com/gui/url/a036f77da10443f737377cb1bb78b58358cae9c83e337353d5742e0a52a8a363), [http://propagatelearning.rbge.ac.uk/](https://www.virustotal.com/gui/url/07e8f96abdf57372b5dcc15c26ce546b91e43c392a8b5ad3a55b8060e52a6798), and [http://myportfolio.rbge.ac.uk/](https://www.virustotal.com/gui/url/4a242c41f6e0874e34f040208f0aabd6970202fb3426f27cad3e73fafbb7169e) to force secure connections via TLS 1.3 to avoid cleartext credential interception.
* **Isolate Sandbox Subdomains:** Restrict access or enforce strict access controls on development/test endpoints, including [portfoliosandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/portfoliosandpit.rbge.ac.uk) and [propagatesandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/propagatesandpit.rbge.ac.uk).
* **Monitor Infrastructure Pivots:** Track IP address shifts away from benign ranges like [13.107.237.52](https://www.virustotal.com/gui/ip-address/13.107.237.52) and [193.62.154.117](https://www.virustotal.com/gui/ip-address/193.62.154.117).

### 2. Detection Logic (YARA Rule)
The following YARA rule is engineered to detect generic web shell deployment attempts often aimed at educational sandboxes and portfolio uploading endpoints.

```yara
rule WebApp_Academic_Sandbox_Webshell_Detection {
    meta:
        description = "Detects common PHP/generic webshell execution indicators targeting educational portal uploads"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        target_domain = "rbge.ac.uk"
    strings:
        $php_start = "<?php" ascii wide
        $func_eval = "eval(base64_decode(" ascii wide nocase
        $func_system = "system($_" ascii wide nocase
        $func_shell = "shell_exec($_" ascii wide nocase
        $func_passthru = "passthru($_" ascii wide nocase
        $func_proc = "proc_open($_" ascii wide nocase
    condition:
        $php_start at 0 and (
            $func_eval or 
            $func_system or 
            $func_shell or 
            $func_passthru or 
            $func_proc
        )
}
```

### 3. Network Indicators & Blocklist Candidates
Because zero malicious indicators were reported, **no immediate IP/domain blocking is required** for corporate traffic. However, for baseline perimeter auditing, track the following infrastructure:

* **Monitored Domains:**
  * [rbge.ac.uk](https://www.virustotal.com/gui/domain/rbge.ac.uk)
  * [www.rbge.ac.uk](https://www.virustotal.com/gui/domain/www.rbge.ac.uk)
  * [propagatelearning.rbge.ac.uk](https://www.virustotal.com/gui/domain/propagatelearning.rbge.ac.uk)
  * [myportfolio.rbge.ac.uk](https://www.virustotal.com/gui/domain/myportfolio.rbge.ac.uk)
  * [onlinecourses.rbge.ac.uk](https://www.virustotal.com/gui/domain/onlinecourses.rbge.ac.uk)
  * [portfoliosandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/portfoliosandpit.rbge.ac.uk)
  * [propagatesandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/propagatesandpit.rbge.ac.uk)
* **Associated Network Infrastructure IPs (Non-Malicious / Baseline Tracking):**
  * [13.107.237.52](https://www.virustotal.com/gui/ip-address/13.107.237.52) (Microsoft Azure Infrastructure)
  * [193.62.154.117](https://www.virustotal.com/gui/ip-address/193.62.154.117) (JANET / UK Academic Infrastructure)

---

## IV. Key Threats Identified

Threat intelligence results reveal no critical, high, or medium-severity active malicious assets. 

| Severity Level | Indicator / Entity | Risk Description | Status |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | *None* | No active malicious payloads or command-and-control (C2) channels detected. | N/A |
| **HIGH** | *None* | No active exploitation or malicious host detections recorded. | N/A |
| **MEDIUM** | *None* | No verified malicious domain or URL associations identified. | N/A |
| **LOW / INFORMATIONAL** | [http://rbge.ac.uk/](https://www.virustotal.com/gui/url/a036f77da10443f737377cb1bb78b58358cae9c83e337353d5742e0a52a8a363) | Plaintext HTTP accessibility; vulnerable to potential Man-in-the-Middle (MitM) inspection. | Active |
| **LOW / INFORMATIONAL** | [http://propagatelearning.rbge.ac.uk/](https://www.virustotal.com/gui/url/07e8f96abdf57372b5dcc15c26ce546b91e43c392a8b5ad3a55b8060e52a6798) | Plaintext HTTP entry point for learning portal login pages. | Active |
| **LOW / INFORMATIONAL** | [http://myportfolio.rbge.ac.uk/](https://www.virustotal.com/gui/url/4a242c41f6e0874e34f040208f0aabd6970202fb3426f27cad3e73fafbb7169e) | Plaintext HTTP entry point for user portfolio management systems. | Active |

---

## V. Undetected/Benign Observations

Analysis of all associated URLs, subdomains, and host infrastructure indicates legitimate academic and public administrative activity:

### Subdomain Integrity
* **Core Institutional Web Presence:** The main public portal [www.rbge.ac.uk](https://www.virustotal.com/gui/domain/www.rbge.ac.uk) and root domain [rbge.ac.uk](https://www.virustotal.com/gui/domain/rbge.ac.uk) return 0 security vendor flags.
* **E-Learning & Distance Education:** Domains such as [propagatelearning.rbge.ac.uk](https://www.virustotal.com/gui/domain/propagatelearning.rbge.ac.uk), [onlinecourses.rbge.ac.uk](https://www.virustotal.com/gui/domain/onlinecourses.rbge.ac.uk), and [myportfolio.rbge.ac.uk](https://www.virustotal.com/gui/domain/myportfolio.rbge.ac.uk) host legitimate e-learning and portfolio systems (e.g., Moodle/Mahara LMS frameworks). Associated secure communication URLs including [https://propagatelearning.rbge.ac.uk/](https://www.virustotal.com/gui/url/eec14c188f5f0eafd41c2029ec053c07e9ee422ed3d0f303f7e39173123ba180) (0/92 vendor flags) and [https://myportfolio.rbge.ac.uk/](https://www.virustotal.com/gui/url/f7f9fc8a7479a5e2c32a3ea655a373f6ce3fed038981d75d08d7aec197a771b1) (0/96 vendor flags) present completely benign postures.
* **Development & Staging Environments:** Sandbox domains [portfoliosandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/portfoliosandpit.rbge.ac.uk) and [propagatesandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/propagatesandpit.rbge.ac.uk) are benign development builds, though they should be periodically reviewed to ensure they do not accidentally expose sensitive debug information.

### Hosting & Infrastructure
* **Microsoft Azure Edge Services:** Domain resolutions to IP address [13.107.237.52](https://www.virustotal.com/gui/ip-address/13.107.237.52) reflect standard deployment behind Microsoft cloud services (Azure Front Door / Office 365 services).
* **UK Academic & Research Network (JANET):** Older resolution data points to [193.62.154.117](https://www.virustotal.com/gui/ip-address/193.62.154.117), confirming historical and ongoing integration with the UK higher education infrastructure network.

**Conclusion:** [rbge.ac.uk](https://www.virustotal.com/gui/domain/rbge.ac.uk) presents an overall safe security posture with no actionable threats detected at this time. Standard web hygiene (enforcing HTTPS across all subdomains) is recommended.

---

## Target (DOMAIN): [rbge.ac.uk](https://www.virustotal.com/gui/domain/rbge.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://propagatelearning.rbge.ac.uk/](https://www.virustotal.com/gui/url/eec14c188f5f0eafd41c2029ec053c07e9ee422ed3d0f303f7e39173123ba180) *(Verdict: 0/92 malicious)*
  - [http://propagatelearning.rbge.ac.uk/](https://www.virustotal.com/gui/url/07e8f96abdf57372b5dcc15c26ce546b91e43c392a8b5ad3a55b8060e52a6798) *(Verdict: 0/94 malicious)*
  - [http://myportfolio.rbge.ac.uk/](https://www.virustotal.com/gui/url/4a242c41f6e0874e34f040208f0aabd6970202fb3426f27cad3e73fafbb7169e) *(Verdict: 0/97 malicious)*
  - [https://myportfolio.rbge.ac.uk/](https://www.virustotal.com/gui/url/f7f9fc8a7479a5e2c32a3ea655a373f6ce3fed038981d75d08d7aec197a771b1) *(Verdict: 0/96 malicious)*
  - [http://rbge.ac.uk/](https://www.virustotal.com/gui/url/a036f77da10443f737377cb1bb78b58358cae9c83e337353d5742e0a52a8a363) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [13.107.237.52](https://www.virustotal.com/gui/ip-address/13.107.237.52) *(Date: 2023-08-06)*
  - [193.62.154.117](https://www.virustotal.com/gui/ip-address/193.62.154.117) *(Date: 2020-05-01)*
- **Subdomains**:
  - [rbge.ac.uk](https://www.virustotal.com/gui/domain/rbge.ac.uk)
  - [portfoliosandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/portfoliosandpit.rbge.ac.uk)
  - [propagatesandpit.rbge.ac.uk](https://www.virustotal.com/gui/domain/propagatesandpit.rbge.ac.uk)
  - [www.rbge.ac.uk](https://www.virustotal.com/gui/domain/www.rbge.ac.uk)
  - [propagatelearning.rbge.ac.uk](https://www.virustotal.com/gui/domain/propagatelearning.rbge.ac.uk)
  - [myportfolio.rbge.ac.uk](https://www.virustotal.com/gui/domain/myportfolio.rbge.ac.uk)
  - [onlinecourses.rbge.ac.uk](https://www.virustotal.com/gui/domain/onlinecourses.rbge.ac.uk)
---