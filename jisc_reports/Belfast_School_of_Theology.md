# GTI Analysis Report
Generated on: 2026-07-31 12:50:10


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [bst.ac.uk](https://www.virustotal.com/gui/domain/bst.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Threat Level:** NONE / UNDETECTED  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain [bst.ac.uk](https://www.virustotal.com/gui/domain/bst.ac.uk) utilizing threat intelligence feeds from VirusTotal/GTI. Based on multi-engine scanning and infrastructure association analysis, the target domain is assessed as **UNDETECTED** with an overall threat verdict of **0/91** malicious detections across participating security vendors.

The primary domain [bst.ac.uk](https://www.virustotal.com/gui/domain/bst.ac.uk) is associated with an academic institution (`.ac.uk` top-level domain). Analysis of the communicating infrastructure, including historic IP resolutions and associated web resource URLs, revealed no active malicious payloads, phishing campaigns, or compromised endpoint activities. The primary host endpoints—[https://www.bst.ac.uk/](https://www.virustotal.com/gui/url/17ebc84bbfc8008060c2bfb812cf1e5f82d424a5bfab18b58abc9e7a0572308a), [http://bst.ac.uk/](https://www.virustotal.com/gui/url/bcf0acfa6f43ef65af2ebf8ce3bd02bc186d791d60e492efe9a9dc55f283858b), and [http://www.bst.ac.uk/](https://www.virustotal.com/gui/url/1295a2cd44491db2406346e29841fd4176b10c0e1566f43f0469cd9c530c694c)—were consistently flagged clean across security vendor scanning engines (up to 0/97 engines).

---

## II. Threat Actors and Campaigns

### Explicit Analysis
Currently, **no threat actors or tracked cybercrime campaigns** have been identified in direct association with [bst.ac.uk](https://www.virustotal.com/gui/domain/bst.ac.uk) or its resolved IP infrastructure.

### Strategic Threat Context
While no active attribution exists within the dataset:
* **Academic Sector Targeting:** Educational domains under the `.ac.uk` TLD are frequent targets for credential harvesting, spear-phishing campaigns, and unauthorized resource utilization (e.g., relay nodes or web shells) by opportunistic threat actors or Advanced Persistent Threat (APT) groups focusing on research theft.
* **Infrastructure Assessment:** Historical IP resolutions to [109.228.34.52](https://www.virustotal.com/gui/ip-address/109.228.34.52) (July 2024) and [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) (May 2024) show standard hosting setups. Neither IP address exhibits malicious associations in the evaluated dataset.

---

## III. Actionable Summary

### Prioritized Remediation & Safeguards
1. **Enforce Mandatory HTTPS/HSTS:** Ensure all unencrypted HTTP requests to [http://bst.ac.uk/](https://www.virustotal.com/gui/url/bcf0acfa6f43ef65af2ebf8ce3bd02bc186d791d60e492efe9a9dc55f283858b) and [http://www.bst.ac.uk/](https://www.virustotal.com/gui/url/1295a2cd44491db2406346e29841fd4176b10c0e1566f43f0469cd9c530c694c) enforce strict 301 redirects to HTTPS ([https://www.bst.ac.uk/](https://www.virustotal.com/gui/url/17ebc84bbfc8008060c2bfb812cf1e5f82d424a5bfab18b58abc9e7a0572308a)) with HTTP Strict Transport Security (HSTS) headers enabled.
2. **Passive DNS & Certificate Monitoring:** Monitor DNS records and TLS certificate issuance for subdomains such as [www.bst.ac.uk](https://www.virustotal.com/gui/domain/www.bst.ac.uk) to prevent domain shadowing or rogue subdomain takeover attempts.

### Draft Detection Rules (YARA)
Because no malicious files were identified in this telemetry set, the following proactively designed threat hunting YARA rule is provided to detect generic web shell payloads or unauthorized PHP execution artifacts on Linux/Unix web application hosting environments tied to academic servers.

```yara
rule WebShell_Proactive_PHP_Generic {
    meta:
        description = "Proactive threat hunting rule to detect generic PHP web shells on academic hosting infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $p1 = "<?php" ascii lower
        $s1 = "eval(base64_decode(" ascii
        $s2 = "system($_GET[" ascii
        $s3 = "passthru($_POST[" ascii
        $s4 = "shell_exec(" ascii
    condition:
        $p1 at 0 and any of ($s*)
}
```

### Network Blocklist Candidates
* **Domains:** None. Blocklisting [bst.ac.uk](https://www.virustotal.com/gui/domain/bst.ac.uk) or [www.bst.ac.uk](https://www.virustotal.com/gui/domain/www.bst.ac.uk) is **not recommended**, as these represent benign academic web services.
* **IP Addresses:** 
  * [109.228.34.52](https://www.virustotal.com/gui/ip-address/109.228.34.52) - **Do Not Block** (Clean resolution history; place on monitoring watch list if necessary).
  * [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) - **Do Not Block** (Clean resolution history; place on monitoring watch list if necessary).

---

## IV. Key Threats Identified

A systematic breakdown of malicious artifacts categorized by severity:

* **Critical Severity Threats:** None detected.
* **High Severity Threats:** None detected.
* **Medium Severity Threats:** None detected.
* **Low / Informational Threats:** None detected.

Across all evaluated engines, zero files, URLs, or active connection objects associated with [bst.ac.uk](https://www.virustotal.com/gui/domain/bst.ac.uk) demonstrated malicious behaviors, heuristics, or signature matches.

---

## V. Undetected/Benign Observations

The following table details the legitimate, benign, and currently undetected assets analyzed during this intelligence cycle:

| Asset / Endpoint | Resource Type | Vendor Verdict | Analyst Assessment & Context |
| :--- | :--- | :--- | :--- |
| [bst.ac.uk](https://www.virustotal.com/gui/domain/bst.ac.uk) | Domain | 0/91 Clean | Primary academic domain root. Verified standard web infrastructure. |
| [www.bst.ac.uk](https://www.virustotal.com/gui/domain/www.bst.ac.uk) | Subdomain | Clean | Primary web hostname record linked to [bst.ac.uk](https://www.virustotal.com/gui/domain/bst.ac.uk). |
| [https://www.bst.ac.uk/](https://www.virustotal.com/gui/url/17ebc84bbfc8008060c2bfb812cf1e5f82d424a5bfab18b58abc9e7a0572308a) | URL | 0/92 Clean | Secure HTTPS entry point for organizational web portal. |
| [http://bst.ac.uk/](https://www.virustotal.com/gui/url/bcf0acfa6f43ef65af2ebf8ce3bd02bc186d791d60e492efe9a9dc55f283858b) | URL | 0/97 Clean | Standard HTTP root URL. |
| [http://www.bst.ac.uk/](https://www.virustotal.com/gui/url/1295a2cd44491db2406346e29841fd4176b10c0e1566f43f0469cd9c530c694c) | URL | 0/96 Clean | Standard HTTP sub-domain URL redirect endpoint. |
| [109.228.34.52](https://www.virustotal.com/gui/ip-address/109.228.34.52) | IP Address | Clean | Resolution endpoint observed on 2024-07-11. |
| [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) | IP Address | Clean | Resolution endpoint observed on 2024-05-03. |

### Conclusion
The target domain [bst.ac.uk](https://www.virustotal.com/gui/domain/bst.ac.uk) and its sub-components do not display any indicators of compromise (IoCs) or malicious contamination. Routine maintenance of security controls and standard network logging remain recommended.

---

## Target (DOMAIN): [bst.ac.uk](https://www.virustotal.com/gui/domain/bst.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.bst.ac.uk/](https://www.virustotal.com/gui/url/17ebc84bbfc8008060c2bfb812cf1e5f82d424a5bfab18b58abc9e7a0572308a) *(Verdict: 0/92 malicious)*
  - [http://bst.ac.uk/](https://www.virustotal.com/gui/url/bcf0acfa6f43ef65af2ebf8ce3bd02bc186d791d60e492efe9a9dc55f283858b) *(Verdict: 0/97 malicious)*
  - [http://www.bst.ac.uk/](https://www.virustotal.com/gui/url/1295a2cd44491db2406346e29841fd4176b10c0e1566f43f0469cd9c530c694c) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [109.228.34.52](https://www.virustotal.com/gui/ip-address/109.228.34.52) *(Date: 2024-07-11)*
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2024-05-03)*
- **Subdomains**:
  - [www.bst.ac.uk](https://www.virustotal.com/gui/domain/www.bst.ac.uk)
---