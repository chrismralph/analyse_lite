# GTI Analysis Report
Generated on: 2026-07-31 13:36:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the domain infrastructure associated with **[grad2teach.ac.uk](https://www.virustotal.com/gui/domain/grad2teach.ac.uk)** utilizing telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI). 

Based on multi-engine scanning and infrastructure relationship mapping, **[grad2teach.ac.uk](https://www.virustotal.com/gui/domain/grad2teach.ac.uk)** currently presents a **NONE / UNDETECTED** severity risk profile. Zero out of 91 security vendors have flagged the target domain or its immediate entry endpoints as malicious. 

The domain appears to represent legitimate academic or educational training infrastructure within the UK (`.ac.uk` top-level domain). Historical resolution records demonstrate standard domain hosting migration over time across hosting providers, spanning IP ranges from 2020 through 2024. No malicious binaries, malware distribution campaigns, command-and-control (C2) channels, or threat actor attribution were observed in connection with this infrastructure during the reporting period.

---

## II. Threat Actors and Campaigns

### Explicit Threat Actor Analysis
At the time of this analysis, **no known Advanced Persistent Threat (APT) groups or financially motivated threat actors** are associated with **[grad2teach.ac.uk](https://www.virustotal.com/gui/domain/grad2teach.ac.uk)** or its historical resolutions. 

### Active Campaign Assessment
There are **no active or historical cyber campaigns** identified leveraging this domain infrastructure. Telemetry shows no indicators of compromised educational infrastructure being repurposed for watering-hole attacks, credential harvesting, or hosting malicious payloads. 

Continuous passive DNS and telemetry monitoring are recommended to ensure that subdomains such as **[hs.grad2teach.ac.uk](https://www.virustotal.com/gui/domain/hs.grad2teach.ac.uk)** or **[www.grad2teach.ac.uk](https://www.virustotal.com/gui/domain/www.grad2teach.ac.uk)** do not suffer sub-domain takeover or unauthorized modification.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Standard Infrastructure Controls**: Ensure DNS records (SPF, DKIM, DMARC) for **[grad2teach.ac.uk](https://www.virustotal.com/gui/domain/grad2teach.ac.uk)** are properly configured to prevent domain spoofing in email communications.
2. **Subdomain Lifecycle Management**: Regularly audit active subdomains, specifically tracking legacy or third-party hosted endpoints like **[hs.grad2teach.ac.uk](https://www.virustotal.com/gui/domain/hs.grad2teach.ac.uk)** (often associated with HubSpot or external SaaS portals) to prevent subdomain hijacking.
3. **Infrastructure Monitoring**: Perform periodic threat intelligence sweeps on historical resolution IPs to ensure adjacent hosting tenants on shared infrastructure do not introduce collateral reputation risks.

### Draft YARA Rule Syntax
The following rule detects potential references to this host infrastructure inside suspect binaries, scripts, or process memory space for proactive monitoring:

```yara
rule Infrastructure_Hunt_Grad2Teach {
    meta:
        description = "Detects explicit references to grad2teach domain infrastructure in memory or file artifacts."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "grad2teach.ac.uk"
    strings:
        $d1 = "grad2teach.ac.uk" ascii wide nocase
        $d2 = "hs.grad2teach.ac.uk" ascii wide nocase
        $d3 = "www.grad2teach.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist Candidates
*Note: The following infrastructure elements are currently marked benign/undetected. Listing them serves monitoring and audit purposes rather than immediate blocklist enforcement.*

* **Domains**:
  * **[grad2teach.ac.uk](https://www.virustotal.com/gui/domain/grad2teach.ac.uk)**
  * **[www.grad2teach.ac.uk](https://www.virustotal.com/gui/domain/www.grad2teach.ac.uk)**
  * **[hs.grad2teach.ac.uk](https://www.virustotal.com/gui/domain/hs.grad2teach.ac.uk)**
* **IP Address History (For Monitoring/Contextual Correlation)**:
  * **[94.130.210.88](https://www.virustotal.com/gui/ip-address/94.130.210.88)** (Active: 2024-08-23)
  * **[185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)** (Historical: 2021-04-06)
  * **[96.45.83.101](https://www.virustotal.com/gui/ip-address/96.45.83.101)** (Historical: 2020-12-09)
  * **[96.45.83.132](https://www.virustotal.com/gui/ip-address/96.45.83.132)** (Historical: 2020-12-09)
  * **[96.45.82.108](https://www.virustotal.com/gui/ip-address/96.45.82.108)** (Historical: 2020-12-09)
  * **[96.45.82.193](https://www.virustotal.com/gui/ip-address/96.45.82.193)** (Historical: 2020-12-09)

---

## IV. Key Threats Identified

A breakdown of findings categorized by severity level:

### Critical Severity Threats
* *None Identified*: No high-confidence malicious payloads or exploits were detected.

### High Severity Threats
* *None Identified*: No malware, remote access trojans (RATs), or ransomware references found.

### Medium Severity Threats
* *None Identified*: No suspicious behaviors, grayware, or potentially unwanted programs (PUPs) linked to this asset.

### Low / Info Severity Threats
* *None Identified*: Domain health remains clean across all 91 vendor telemetry engines.

---

## V. Undetected/Benign Observations

Analysis of benign components, historical resolutions, and web infrastructure endpoints linked to the domain:

### Domain & URL Status
* **[grad2teach.ac.uk](https://www.virustotal.com/gui/domain/grad2teach.ac.uk)**: Evaluated by 91 security vendors with a **0 vendor detection count**. Categorized strictly as clean/undetected.
* **[https://www.grad2teach.ac.uk/](https://www.virustotal.com/gui/url/5633fb64338dcc6e7f74f6119ce5f0b1e531bea912cc6fd1088d58a702d1e419)**: Scanned by 91 engines with **0 security detections**.
* **[http://grad2teach.ac.uk/](https://www.virustotal.com/gui/url/7dd5274107d9f471c68ac1c30e59451ca3e0fa05f0a1d2e3ff42c4d716beb908)**: Scanned by 96 engines with **0 security detections**.

### Subdomains Identified
1. **[www.grad2teach.ac.uk](https://www.virustotal.com/gui/domain/www.grad2teach.ac.uk)**: Main web application frontend host.
2. **[hs.grad2teach.ac.uk](https://www.virustotal.com/gui/domain/hs.grad2teach.ac.uk)**: Third-party integration subdomain (typically representing HubSpot content delivery or form routing).

### IP Resolution Analysis
The target domain has a stable DNS resolution history that reflects normal infrastructure maintenance and hosting platform migrations:
* **[94.130.210.88](https://www.virustotal.com/gui/ip-address/94.130.210.88)**: Most recent resolution observed on **2024-08-23**.
* **[185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)**: Historical resolution recorded on **2021-04-06**.
* **[96.45.83.101](https://www.virustotal.com/gui/ip-address/96.45.83.101)**: Historical resolution recorded on **2020-12-09**.
* **[96.45.83.132](https://www.virustotal.com/gui/ip-address/96.45.83.132)**: Historical resolution recorded on **2020-12-09**.
* **[96.45.82.108](https://www.virustotal.com/gui/ip-address/96.45.82.108)**: Historical resolution recorded on **2020-12-09**.
* **[96.45.82.193](https://www.virustotal.com/gui/ip-address/96.45.82.193)**: Historical resolution recorded on **2020-12-09**.

**Conclusion**: The target entity displays an entirely benign security posture at this time. Standard monitoring protocols should remain active.

---

## Target (DOMAIN): [grad2teach.ac.uk](https://www.virustotal.com/gui/domain/grad2teach.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.grad2teach.ac.uk/](https://www.virustotal.com/gui/url/5633fb64338dcc6e7f74f6119ce5f0b1e531bea912cc6fd1088d58a702d1e419) *(Verdict: 0/91 malicious)*
  - [http://grad2teach.ac.uk/](https://www.virustotal.com/gui/url/7dd5274107d9f471c68ac1c30e59451ca3e0fa05f0a1d2e3ff42c4d716beb908) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [94.130.210.88](https://www.virustotal.com/gui/ip-address/94.130.210.88) *(Date: 2024-08-23)*
  - [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171) *(Date: 2021-04-06)*
  - [96.45.83.101](https://www.virustotal.com/gui/ip-address/96.45.83.101) *(Date: 2020-12-09)*
  - [96.45.83.132](https://www.virustotal.com/gui/ip-address/96.45.83.132) *(Date: 2020-12-09)*
  - [96.45.82.108](https://www.virustotal.com/gui/ip-address/96.45.82.108) *(Date: 2020-12-09)*
  - [96.45.82.193](https://www.virustotal.com/gui/ip-address/96.45.82.193) *(Date: 2020-12-09)*
- **Subdomains**:
  - [hs.grad2teach.ac.uk](https://www.virustotal.com/gui/domain/hs.grad2teach.ac.uk)
  - [www.grad2teach.ac.uk](https://www.virustotal.com/gui/domain/www.grad2teach.ac.uk)
---