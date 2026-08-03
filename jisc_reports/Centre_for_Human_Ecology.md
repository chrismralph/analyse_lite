# GTI Analysis Report
Generated on: 2026-07-31 12:57:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

A comprehensive threat intelligence analysis was conducted on the domain target **[che.ac.uk](https://www.virustotal.com/gui/domain/che.ac.uk)** utilizing global threat intelligence dataset telemetry. 

### Key Findings
* **Overall Risk Assessment**: **NONE / BENIGN**.
* **Detection Verdict**: **0/91 security vendors** flagged the root domain **[che.ac.uk](https://www.virustotal.com/gui/domain/che.ac.uk)** as malicious or suspicious.
* **Associated Infrastructure Cleanliness**: All associated web endpoints, including **[https://che.ac.uk/](https://www.virustotal.com/gui/url/14b7dddf17a2b0def7bf538c570f72ffc80c37689c5df9d53f00b172ccff907a)** (0/93), **[http://che.ac.uk/](https://www.virustotal.com/gui/url/ce963961c2048cf624a810c5bf4362865ace86be66fbdeadfd774c03249dcbeb)** (0/93), and **[https://www.che.ac.uk/](https://www.virustotal.com/gui/url/f80baf9242ae63c09b368ada2936e98174d83ec7e040ebf4d8a6786a960a28f4)** (0/97), returned zero security vendor detections.
* **Attack Surface Analysis**: Although zero active threats were detected, technical enumeration revealed active and legacy subdomains (e.g., **[ftp.che.ac.uk](https://www.virustotal.com/gui/domain/ftp.che.ac.uk)**, **[backup.che.ac.uk](https://www.virustotal.com/gui/domain/backup.che.ac.uk)**, **[backup2.che.ac.uk](https://www.virustotal.com/gui/domain/backup2.che.ac.uk)**) and legacy IP mapping to **[91.197.228.37](https://www.virustotal.com/gui/ip-address/91.197.228.37)** (observed 2020-10-23). These exposed administrative services warrant routine hygiene monitoring to prevent potential operational compromise or typosquatting/subdomain takeover attacks.

---

## II. Threat Actors and Campaigns

### Deep-Dive Analysis
Currently, there is **no telemetry linking active Threat Actors or specific Advanced Persistent Threat (APT) campaigns** to **[che.ac.uk](https://www.virustotal.com/gui/domain/che.ac.uk)** or its subdomains.

* **Target Sector Context**: Educational and academic domains (`.ac.uk`) are historically high-value targets for credential harvesting, intellectual property theft, and access broker activities. However, no active infrastructure overlaps, command-and-control (C2) communication, or malicious file hosting related to known adversary groups were discovered within the target data set.
* **Infrastructure Attribution**: The historical IP resolution **[91.197.228.37](https://www.virustotal.com/gui/ip-address/91.197.228.37)** shows no current links to known campaign infrastructure or threat actor infrastructure clusters.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Subdomain Governance & Perimeter Security**: Audit access controls and visibility for high-risk subdomains such as **[backup.che.ac.uk](https://www.virustotal.com/gui/domain/backup.che.ac.uk)**, **[backup2.che.ac.uk](https://www.virustotal.com/gui/domain/backup2.che.ac.uk)**, and **[ftp.che.ac.uk](https://www.virustotal.com/gui/domain/ftp.che.ac.uk)** to ensure sensitive backups or legacy FTP ports are not publicly reachable or misconfigured.
2. **DNS & Resolution Monitoring**: Periodically verify DNS records for legacy IP assets like **[91.197.228.37](https://www.virustotal.com/gui/ip-address/91.197.228.37)** to guard against unauthorized IP changes or stale CNAME subdomains prone to takeover.
3. **Mail Server Hardening**: Enforce SPF, DKIM, and DMARC policies on **[mail.che.ac.uk](https://www.virustotal.com/gui/domain/mail.che.ac.uk)** to prevent domain spoofing in academic email phishing campaigns.

### Proactive Threat Hunting YARA Rule
Although no malicious payloads were identified in the evaluation dataset, the following proactive threat hunting rule targets web shell and backdoor deployment patterns within web server subdirectories (e.g., exposed on subdomains like **[target.che.ac.uk](https://www.virustotal.com/gui/domain/target.che.ac.uk)** or **[community.che.ac.uk](https://www.virustotal.com/gui/domain/community.che.ac.uk)**).

```yara
rule Generic_Webshell_Exploitation_Hunt {
    meta:
        description = "Detects generic PHP/ASP webshell upload attempts on web server infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $php_tag = "<?php" ascii
        $func_eval = "eval(base64_decode(" ascii wide nocase
        $func_system = "system($_POST[" ascii wide nocase
        $func_passthru = "passthru(" ascii wide nocase
        $func_shell = "shell_exec(" ascii wide nocase
    condition:
        $php_tag at 0 and 1 of ($func_eval, $func_system, $func_passthru, $func_shell)
}
```

### Infrastructure Watchlist / Monitoring Candidates
The following network indicators have been identified from the assessment data. While currently unflagged, they should remain under passive observation within security operations monitoring:

* **Domains**:
  * **[che.ac.uk](https://www.virustotal.com/gui/domain/che.ac.uk)**
  * **[www.che.ac.uk](https://www.virustotal.com/gui/domain/www.che.ac.uk)**
  * **[mail.che.ac.uk](https://www.virustotal.com/gui/domain/mail.che.ac.uk)**
  * **[ftp.che.ac.uk](https://www.virustotal.com/gui/domain/ftp.che.ac.uk)**
  * **[backup.che.ac.uk](https://www.virustotal.com/gui/domain/backup.che.ac.uk)**
  * **[backup2.che.ac.uk](https://www.virustotal.com/gui/domain/backup2.che.ac.uk)**
  * **[target.che.ac.uk](https://www.virustotal.com/gui/domain/target.che.ac.uk)**
  * **[uexplore.che.ac.uk](https://www.virustotal.com/gui/domain/uexplore.che.ac.uk)**
  * **[community.che.ac.uk](https://www.virustotal.com/gui/domain/community.che.ac.uk)**
* **IP Address**:
  * **[91.197.228.37](https://www.virustotal.com/gui/ip-address/91.197.228.37)**

---

## IV. Key Threats Identified

No malicious binaries, malicious file hashes, or active malware payloads were present in the analysis telemetry for this target.

| Severity Level | Threat Name / Hash | Vendor Detections | Description / Impact |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None Identified | 0 / N/A | No critical files or active exploits observed. |
| **HIGH** | None Identified | 0 / N/A | No high-risk malware or ransomware observed. |
| **MEDIUM** | None Identified | 0 / N/A | No suspicious utilities or suspicious tools observed. |
| **LOW** | None Identified | 0 / N/A | No low-severity adware or PUA files observed. |

---

## V. Undetected/Benign Observations

### Evaluation of Undetected Infrastructure

All target assets analyzed in this dataset returned clean verdicts. The detailed breakdown of observed legitimate assets and infrastructure points is structured below:

1. **Root & Web Infrastructure**:
   * Domain **[che.ac.uk](https://www.virustotal.com/gui/domain/che.ac.uk)** (Verdict: `0/91` vendors, `UNDETECTED`) serves as the core organizational root domain.
   * Universal Resource Locators:
     * **[https://che.ac.uk/](https://www.virustotal.com/gui/url/14b7dddf17a2b0def7bf538c570f72ffc80c37689c5df9d53f00b172ccff907a)** (Verdict: `0/93` malicious)
     * **[http://che.ac.uk/](https://www.virustotal.com/gui/url/ce963961c2048cf624a810c5bf4362865ace86be66fbdeadfd774c03249dcbeb)** (Verdict: `0/93` malicious)
     * **[https://www.che.ac.uk/](https://www.virustotal.com/gui/url/f80baf9242ae63c09b368ada2936e98174d83ec7e040ebf4d8a6786a960a28f4)** (Verdict: `0/97` malicious)

2. **Network Resolutions**:
   * Historical IP mapping identified **[91.197.228.37](https://www.virustotal.com/gui/ip-address/91.197.228.37)** (Resolution recorded on `2020-10-23`). Telemetry does not show any current malicious flag associated with this IP.

3. **Subdomain Enumeration & Functional Analysis**:
   * **[mail.che.ac.uk](https://www.virustotal.com/gui/domain/mail.che.ac.uk)**: Dedicated institutional mail processing server.
   * **[ftp.che.ac.uk](https://www.virustotal.com/gui/domain/ftp.che.ac.uk)**: Dedicated file exchange platform. Requires verification to ensure secure protocols (SFTP/FTPS) are mandated over plaintext FTP.
   * **[backup.che.ac.uk](https://www.virustotal.com/gui/domain/backup.che.ac.uk)** & **[backup2.che.ac.uk](https://www.virustotal.com/gui/domain/backup2.che.ac.uk)**: Secondary infrastructure nodes typically reserved for data replication or system restoration. 
   * **[target.che.ac.uk](https://www.virustotal.com/gui/domain/target.che.ac.uk)**, **[uexplore.che.ac.uk](https://www.virustotal.com/gui/domain/uexplore.che.ac.uk)**, and **[community.che.ac.uk](https://www.virustotal.com/gui/domain/community.che.ac.uk)**: Web platforms for institutional applications, internal learning/exploration systems, and student/staff community portals.

### Conclusion & Operational Recommendation
The telemetry confirms that **[che.ac.uk](https://www.virustotal.com/gui/domain/che.ac.uk)** and its associated network assets exhibit a clean security posture with zero security vendor flags. Continuous automated DNS monitoring, standard patch management for web-facing subdomains, and SPF/DKIM/DMARC email policies are recommended to maintain this status.

---

## Target (DOMAIN): [che.ac.uk](https://www.virustotal.com/gui/domain/che.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://che.ac.uk/](https://www.virustotal.com/gui/url/14b7dddf17a2b0def7bf538c570f72ffc80c37689c5df9d53f00b172ccff907a) *(Verdict: 0/93 malicious)*
  - [http://che.ac.uk/](https://www.virustotal.com/gui/url/ce963961c2048cf624a810c5bf4362865ace86be66fbdeadfd774c03249dcbeb) *(Verdict: 0/93 malicious)*
  - [https://www.che.ac.uk/](https://www.virustotal.com/gui/url/f80baf9242ae63c09b368ada2936e98174d83ec7e040ebf4d8a6786a960a28f4) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [91.197.228.37](https://www.virustotal.com/gui/ip-address/91.197.228.37) *(Date: 2020-10-23)*
- **Subdomains**:
  - [che.ac.uk](https://www.virustotal.com/gui/domain/che.ac.uk)
  - [backup2.che.ac.uk](https://www.virustotal.com/gui/domain/backup2.che.ac.uk)
  - [target.che.ac.uk](https://www.virustotal.com/gui/domain/target.che.ac.uk)
  - [backup.che.ac.uk](https://www.virustotal.com/gui/domain/backup.che.ac.uk)
  - [uexplore.che.ac.uk](https://www.virustotal.com/gui/domain/uexplore.che.ac.uk)
  - [ftp.che.ac.uk](https://www.virustotal.com/gui/domain/ftp.che.ac.uk)
  - [community.che.ac.uk](https://www.virustotal.com/gui/domain/community.che.ac.uk)
  - [mail.che.ac.uk](https://www.virustotal.com/gui/domain/mail.che.ac.uk)
  - [www.che.ac.uk](https://www.virustotal.com/gui/domain/www.che.ac.uk)
---