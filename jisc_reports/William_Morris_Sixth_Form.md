# GTI Analysis Report
Generated on: 2026-07-31 13:49:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmsf.ac.uk)  
**Date of Assessment:** July 31, 2026  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendor Detections)  
**Overall Risk Severity:** LOW / NONE  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the target domain [wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmsf.ac.uk), associated with an academic institution in the United Kingdom (`.ac.uk`). Analysis across 91 major threat intelligence and security vendor engines indicates that the domain and its associated core infrastructure currently maintain a clean reputation with zero malicious detections.

While no active malware distribution or command-and-control (C2) activity was observed directly within the primary telemetry, analysis of the exposed subdomains reveals an extensive public attack surface typical of academic environments. High-value operational infrastructure—including single sign-on ([sso.wmsf.ac.uk](https://www.virustotal.com/gui/domain/sso.wmsf.ac.uk)), remote desktop services ([wmrds.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmrds.wmsf.ac.uk)), learning management systems ([moodle.wmsf.ac.uk](https://www.virustotal.com/gui/domain/moodle.wmsf.ac.uk)), and file storage ([foldr.wmsf.ac.uk](https://www.virustotal.com/gui/domain/foldr.wmsf.ac.uk))—presents potential vector points for credential harvesting, initial access, or remote exploitation if not properly secured. 

---

## II. Threat Actors and Campaigns

Currently, **no specific threat actors or active malicious campaigns** have been attributed to [wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmsf.ac.uk) within the provided VirusTotal/GTI telemetry.

### Strategic Risk Exposure & Threat Context
Although no threat actor attribution exists for this domain directly, educational institutions (.ac.uk) are prime targets for specific threat actor profiles:
* **Initial Access Brokers (IABs) & Ransomware Affiliates:** Frequently target exposed Remote Desktop Services like [wmrds.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmrds.wmsf.ac.uk) and [remote.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remote.wmsf.ac.uk) via brute-force or credential stuffing attacks.
* **Phishing & Credential Theft Campaigns:** Portals such as [sso.wmsf.ac.uk](https://www.virustotal.com/gui/domain/sso.wmsf.ac.uk) and [portal.wmsf.ac.uk](https://www.virustotal.com/gui/domain/portal.wmsf.ac.uk) represent high-value targets for reverse-proxy phishing kits (e.g., Evilginx) aiming to bypass Multi-Factor Authentication (MFA).
* **Web Exploitation Campaigns:** Educational portals leveraging web applications like Moodle ([moodle.wmsf.ac.uk](https://www.virustotal.com/gui/domain/moodle.wmsf.ac.uk), [wmmoodle.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmmoodle.wmsf.ac.uk)) and Mahara ([mahara.wmsf.ac.uk](https://www.virustotal.com/gui/domain/mahara.wmsf.ac.uk)) are regularly probed by automated scanners searching for unpatched Remote Code Execution (RCE) vulnerabilities or file upload exploits.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Access Control & Identity Security:** Enforce mandatory Multi-Factor Authentication (MFA) across all identity endpoints, specifically [sso.wmsf.ac.uk](https://www.virustotal.com/gui/domain/sso.wmsf.ac.uk) and [mail.wmsf.ac.uk](https://www.virustotal.com/gui/domain/mail.wmsf.ac.uk).
2. **Remote Access Hardening:** Restrict direct internet exposure for Remote Desktop Services on [wmrds.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmrds.wmsf.ac.uk), [remote.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remote.wmsf.ac.uk), and [remotesims.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remotesims.wmsf.ac.uk) behind a Network Access Control / Zero Trust Network Access (ZTNA) or VPN solution.
3. **Application Patching:** Maintain strict patching schedules for core web applications operating on [moodle.wmsf.ac.uk](https://www.virustotal.com/gui/domain/moodle.wmsf.ac.uk) and [mahara.wmsf.ac.uk](https://www.virustotal.com/gui/domain/mahara.wmsf.ac.uk).
4. **Historical Infrastructure Audit:** Review legacy network connections associated with historical IP addresses [5.134.13.251](https://www.virustotal.com/gui/ip-address/5.134.13.251) and [185.35.248.205](https://www.virustotal.com/gui/ip-address/185.35.248.205) to ensure no orphaned systems remain connected to internal assets.

### YARA Rule for Threat Hunting
Because no malicious payload files were returned in this dataset, the following threat hunting YARA rule is drafted to detect web shell uploads targeting academic platforms (e.g., Moodle/Mahara content stores):

```yara
rule Proactive_Academic_Webshell_Detection {
    meta:
        description = "Detects generic PHP web shells and backdoors targeting exposed academic CMS platforms"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(" ascii
        $base64 = "base64_decode(" ascii
        $system = "system(" ascii
        $passthru = "passthru(" ascii
        $shell_exec = "shell_exec(" ascii
        $proc_open = "proc_open(" ascii
    condition:
        $php_tag at 0 and 3 of ($eval, $base64, $system, $passthru, $shell_exec, $proc_open)
}
```

### Network Monitoring & Infrastructure Candidates
While non-malicious, the following infrastructure components should be monitored in network security logging (SIEM/EDR) for unauthorized changes, abnormal traffic spikes, or unusual outbound connections:

* **Monitored Domain Endpoints:**
  * [wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmsf.ac.uk)
  * [sso.wmsf.ac.uk](https://www.virustotal.com/gui/domain/sso.wmsf.ac.uk)
  * [wmrds.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmrds.wmsf.ac.uk)
  * [portal.wmsf.ac.uk](https://www.virustotal.com/gui/domain/portal.wmsf.ac.uk)
  * [remote.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remote.wmsf.ac.uk)
  * [data.wmsf.ac.uk](https://www.virustotal.com/gui/domain/data.wmsf.ac.uk)
  * [mahara.wmsf.ac.uk](https://www.virustotal.com/gui/domain/mahara.wmsf.ac.uk)
  * [mail.wmsf.ac.uk](https://www.virustotal.com/gui/domain/mail.wmsf.ac.uk)
  * [moodle.wmsf.ac.uk](https://www.virustotal.com/gui/domain/moodle.wmsf.ac.uk)
  * [remotesims.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remotesims.wmsf.ac.uk)
  * [connected.wmsf.ac.uk](https://www.virustotal.com/gui/domain/connected.wmsf.ac.uk)
  * [wmmoodle.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmmoodle.wmsf.ac.uk)
  * [foldr.wmsf.ac.uk](https://www.virustotal.com/gui/domain/foldr.wmsf.ac.uk)
  * [www.wmsf.ac.uk](https://www.virustotal.com/gui/domain/www.wmsf.ac.uk)

* **Historical IP Infrastructure Resolutions:**
  * [5.134.13.251](https://www.virustotal.com/gui/ip-address/5.134.13.251) *(Resolved: 2022-02-08)*
  * [185.35.248.205](https://www.virustotal.com/gui/ip-address/185.35.248.205) *(Resolved: 2019-07-26)*

---

## IV. Key Threats Identified

No malicious files, malicious hostnames, or active C2 servers were identified in the GTI dataset.

### Categorized Analysis by Risk Level

#### Critical Risk
* *None identified.*

#### High Risk
* *None identified.*

#### Medium Risk (Inherent Attack Surface Risk)
* **Exposed Identity & Remote Management Surfaces:**  
  * Domains: [sso.wmsf.ac.uk](https://www.virustotal.com/gui/domain/sso.wmsf.ac.uk), [wmrds.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmrds.wmsf.ac.uk), [remote.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remote.wmsf.ac.uk), [remotesims.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remotesims.wmsf.ac.uk)
  * Severity: Medium (Structural Exposure)
  * Analysis: While clean of active infections, these exposed management interface endpoints represent critical potential entry points for initial access through stolen credentials or Zero-Day remote code execution flaws.

#### Low / Minimal Risk
* **Public Web Interfaces & Redirections:**  
  * URLs: [https://www.wmsf.ac.uk/](https://www.virustotal.com/gui/url/df33e03246aaddadafddd3636d144d694c79dc65902e0b4e7a11a52f15cd59a8) (0/95), [http://wmsf.ac.uk/](https://www.virustotal.com/gui/url/1c8734007191d17bacff8d31e47e636baa04e083af6c8c784685f6f8081d4cfc) (0/96), [https://wmsf.ac.uk/](https://www.virustotal.com/gui/url/38a4813966be74aae5039038087bc855d8413f4002a21d2216dbf8a52f27673f) (0/89)
  * Severity: Low / None
  * Analysis: Core public-facing website URLs. Clean evaluation across all vendor engines.

---

## V. Undetected/Benign Observations

All observed infrastructure related to [wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmsf.ac.uk) appears clean and benign in current telemetry. Below is a detailed technical summary of the benign assets and their presumed organizational functions:

### 1. Web Endpoints & URLs
* [https://www.wmsf.ac.uk/](https://www.virustotal.com/gui/url/df33e03246aaddadafddd3636d144d694c79dc65902e0b4e7a11a52f15cd59a8) — Flagged 0/95 malicious. Main Secure Web Portal.
* [http://wmsf.ac.uk/](https://www.virustotal.com/gui/url/1c8734007191d17bacff8d31e47e636baa04e083af6c8c784685f6f8081d4cfc) — Flagged 0/96 malicious. Unencrypted HTTP Web Endpoint (Redirects to HTTPS).
* [https://wmsf.ac.uk/](https://www.virustotal.com/gui/url/38a4813966be74aae5039038087bc855d8413f4002a21d2216dbf8a52f27673f) — Flagged 0/89 malicious. Secure Root Domain Endpoint.

### 2. Infrastructure & IP Resolutions
* [5.134.13.251](https://www.virustotal.com/gui/ip-address/5.134.13.251) — Historical resolution recorded on 2022-02-08.
* [185.35.248.205](https://www.virustotal.com/gui/ip-address/185.35.248.205) — Historical resolution recorded on 2019-07-26.

### 3. Subdomain Mapping
The organization hosts standard academic administrative, e-learning, and remote workforce management tools:
* **Identity & Portals:** [sso.wmsf.ac.uk](https://www.virustotal.com/gui/domain/sso.wmsf.ac.uk) (Single Sign-On Authentication), [portal.wmsf.ac.uk](https://www.virustotal.com/gui/domain/portal.wmsf.ac.uk) (Main User Portal), [connected.wmsf.ac.uk](https://www.virustotal.com/gui/domain/connected.wmsf.ac.uk).
* **Remote Access & Management:** [wmrds.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmrds.wmsf.ac.uk) (Remote Desktop Services), [remote.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remote.wmsf.ac.uk) (Remote Gateway), [remotesims.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remotesims.wmsf.ac.uk) (SIMS Remote Management Access).
* **Learning Management Systems (LMS):** [moodle.wmsf.ac.uk](https://www.virustotal.com/gui/domain/moodle.wmsf.ac.uk), [wmmoodle.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmmoodle.wmsf.ac.uk), [mahara.wmsf.ac.uk](https://www.virustotal.com/gui/domain/mahara.wmsf.ac.uk) (E-portfolio platform).
* **Data & Mail Storage:** [data.wmsf.ac.uk](https://www.virustotal.com/gui/domain/data.wmsf.ac.uk), [mail.wmsf.ac.uk](https://www.virustotal.com/gui/domain/mail.wmsf.ac.uk) (Mail Exchange), [foldr.wmsf.ac.uk](https://www.virustotal.com/gui/domain/foldr.wmsf.ac.uk) (Unified File Access Platform), [www.wmsf.ac.uk](https://www.virustotal.com/gui/domain/www.wmsf.ac.uk) (World Wide Web Host).

**Conclusion:** [wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmsf.ac.uk) presents no immediate malicious threat according to threat intelligence sources. Continuous security monitoring is recommended to ensure public-facing authentication and remote access endpoints remain defended against opportunistic attack vectors.

---

## Target (DOMAIN): [wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmsf.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.wmsf.ac.uk/](https://www.virustotal.com/gui/url/df33e03246aaddadafddd3636d144d694c79dc65902e0b4e7a11a52f15cd59a8) *(Verdict: 0/95 malicious)*
  - [http://wmsf.ac.uk/](https://www.virustotal.com/gui/url/1c8734007191d17bacff8d31e47e636baa04e083af6c8c784685f6f8081d4cfc) *(Verdict: 0/96 malicious)*
  - [https://wmsf.ac.uk/](https://www.virustotal.com/gui/url/38a4813966be74aae5039038087bc855d8413f4002a21d2216dbf8a52f27673f) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [5.134.13.251](https://www.virustotal.com/gui/ip-address/5.134.13.251) *(Date: 2022-02-08)*
  - [185.35.248.205](https://www.virustotal.com/gui/ip-address/185.35.248.205) *(Date: 2019-07-26)*
- **Subdomains**:
  - [sso.wmsf.ac.uk](https://www.virustotal.com/gui/domain/sso.wmsf.ac.uk)
  - [wmrds.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmrds.wmsf.ac.uk)
  - [portal.wmsf.ac.uk](https://www.virustotal.com/gui/domain/portal.wmsf.ac.uk)
  - [remote.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remote.wmsf.ac.uk)
  - [data.wmsf.ac.uk](https://www.virustotal.com/gui/domain/data.wmsf.ac.uk)
  - [mahara.wmsf.ac.uk](https://www.virustotal.com/gui/domain/mahara.wmsf.ac.uk)
  - [mail.wmsf.ac.uk](https://www.virustotal.com/gui/domain/mail.wmsf.ac.uk)
  - [moodle.wmsf.ac.uk](https://www.virustotal.com/gui/domain/moodle.wmsf.ac.uk)
  - [remotesims.wmsf.ac.uk](https://www.virustotal.com/gui/domain/remotesims.wmsf.ac.uk)
  - [connected.wmsf.ac.uk](https://www.virustotal.com/gui/domain/connected.wmsf.ac.uk)
  - [wmmoodle.wmsf.ac.uk](https://www.virustotal.com/gui/domain/wmmoodle.wmsf.ac.uk)
  - [foldr.wmsf.ac.uk](https://www.virustotal.com/gui/domain/foldr.wmsf.ac.uk)
  - [www.wmsf.ac.uk](https://www.virustotal.com/gui/domain/www.wmsf.ac.uk)
---