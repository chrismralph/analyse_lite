# GTI Analysis Report
Generated on: 2026-07-31 12:53:38


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Analysis

## I. Executive Summary

This Executive Risk Report provides a comprehensive Threat Intelligence analysis based on aggregated data evaluating two primary academic domains registered in the United Kingdom: **[bps.ac.uk](https://www.virustotal.com/gui/domain/bps.ac.uk)** and **[prescribe.ac.uk](https://www.virustotal.com/gui/domain/prescribe.ac.uk)**. 

Both core domains currently exhibit a **NONE** severity rating with an overall assessment verdict of **UNDETECTED** across 91 participating security vendors on Google Threat Intelligence (GTI) / VirusTotal. Infrastructure analysis indicates shared hosting history, specifically overlapping on IP address **[139.162.254.72](https://www.virustotal.com/gui/ip-address/139.162.254.72)**. Furthermore, telemetry identified a single communicating file, **[eea39758d501 (eea39758d501...)](https://www.virustotal.com/gui/file/eea39758d501cd51aeb0fc78eb1f6c2da297d7a3ea8015b142b7da398446ac1b)**, which interacts with **[bps.ac.uk](https://www.virustotal.com/gui/domain/bps.ac.uk)** but maintains a 0/75 malicious detection score.

While no active malware outbreaks or operational threat campaigns were observed during this review window, monitoring exposed attack surfaces (such as staging environments and administrative portals) remains essential to maintaining security hygiene.

---

## II. Threat Actors and Campaigns

### Explicit Attribution Analysis
Based on the current threat intelligence telemetry provided by GTI/VirusTotal:
* **Attributed Threat Actors**: **None Identified**. No explicit links exist between the evaluated infrastructure and known Advanced Persistent Threat (APT) groups or cybercrime syndicates.
* **Active Cyber Campaigns**: **None Identified**. There are no documented ongoing phishing, watering hole, or command-and-control (C2) campaigns associated with **[bps.ac.uk](https://www.virustotal.com/gui/domain/bps.ac.uk)** or **[prescribe.ac.uk](https://www.virustotal.com/gui/domain/prescribe.ac.uk)**.

### Infrastructure Context
While no direct threat actor mapping exists, academic (.ac.uk) infrastructure is historically targeted for credential harvesting and intellectual property theft. The historical resolution of both domains to cloud/hosting provider infrastructure—specifically **[139.162.254.72](https://www.virustotal.com/gui/ip-address/139.162.254.72)**—warrants continuous monitoring to ensure shared hosting environments are not leveraged by external adversaries for malicious pivoting.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Subdomain Security & Decommissioning**: Audit exposed subdomains, particularly **[staging.bps.ac.uk](https://www.virustotal.com/gui/domain/staging.bps.ac.uk)** and **[main.bps.ac.uk](https://www.virustotal.com/gui/domain/main.bps.ac.uk)**, ensuring test environments are properly authenticated and restricted from open internet indexing.
2. **Endpoint Artifact Monitoring**: Implement endpoint detection rules for file interactions matching **[eea39758d501 (eea39758d501...)](https://www.virustotal.com/gui/file/eea39758d501cd51aeb0fc78eb1f6c2da297d7a3ea8015b142b7da398446ac1b)** to verify its legitimate software origins within the environment.
3. **DNS and SSL/TLS Auditing**: Monitor resolution changes across historical IPs including **[77.72.2.109](https://www.virustotal.com/gui/ip-address/77.72.2.109)**, **[139.162.254.72](https://www.virustotal.com/gui/ip-address/139.162.254.72)**, **[80.253.110.82](https://www.virustotal.com/gui/ip-address/80.253.110.82)**, **[176.52.209.158](https://www.virustotal.com/gui/ip-address/176.52.209.158)**, and **[139.133.1.4](https://www.virustotal.com/gui/ip-address/139.133.1.4)** to prevent DNS hijacking or sub-domain takeover risks.

### Draft YARA Rule Syntax
The following YARA rule is designed to hunt for potential artifacts or custom tooling attempting network telemetry or communication against the target domain infrastructure.

```yara
rule ThreatHunt_Academic_Domain_Communication
{
    meta:
        description = "Detects binary strings or network telemetry associated with target academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference_hash = "eea39758d501cd51aeb0fc78eb1f6c2da297d7a3ea8015b142b7da398446ac1b"
        severity = "Low / Threat Hunting"

    strings:
        $domain1 = "bps.ac.uk" ascii wide nocase
        $domain2 = "prescribe.ac.uk" ascii wide nocase
        $subdomain1 = "staging.bps.ac.uk" ascii wide nocase
        $subdomain2 = "my.bps.ac.uk" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and any of ($domain*, $subdomain*)
}
```

### Infrastructure Watchlist & Network Candidates
*The following IP addresses and domains are recommended for proactive security monitoring (SIEM/EDR watchlist) rather than immediate hard blocks, given their benign vendor verdicts:*

* **Monitored Domains**:
  * **[bps.ac.uk](https://www.virustotal.com/gui/domain/bps.ac.uk)**
  * **[prescribe.ac.uk](https://www.virustotal.com/gui/domain/prescribe.ac.uk)**
* **Associated Historical Resolutions**:
  * **[77.72.2.109](https://www.virustotal.com/gui/ip-address/77.72.2.109)** (Recorded: 2025-12-03)
  * **[139.162.254.72](https://www.virustotal.com/gui/ip-address/139.162.254.72)** (Recorded: 2018–2019)
  * **[80.253.110.82](https://www.virustotal.com/gui/ip-address/80.253.110.82)** (Recorded: 2015-02-04)
  * **[176.52.209.158](https://www.virustotal.com/gui/ip-address/176.52.209.158)** (Recorded: 2017-05-13)
  * **[139.133.1.4](https://www.virustotal.com/gui/ip-address/139.133.1.4)** (Recorded: 2016-11-11)

---

## IV. Key Threats Identified

### Malicious & Low-Risk Categorization Analysis

#### 1. Critical & High Severity
* **No Critical or High-severity threats were identified** in the analyzed dataset.

#### 2. Medium Severity
* **No Medium-severity threats were identified.**

#### 3. Low Severity / Telemetry Artifacts
* **File Sample**: **[eea39758d501 (eea39758d501...)](https://www.virustotal.com/gui/file/eea39758d501cd51aeb0fc78eb1f6c2da297d7a3ea8015b142b7da398446ac1b)**
  * **Detection Ratio**: `0/75 malicious` (Clean / Undetected)
  * **Relationship Context**: Categorized as a communicating file contacting **[bps.ac.uk](https://www.virustotal.com/gui/domain/bps.ac.uk)**.
  * **Risk Assessment**: Despite appearing under network communication logs, 0 out of 75 antivirus engines flag this file as malicious. It is evaluated as likely benign application software or legitimate web client telemetry.

---

## V. Undetected/Benign Observations

A total of two top-level target domains, five associated URLs, fourteen subdomains, and five IP address resolutions were evaluated. All display clean vendor reputations.

### 1. Web Endpoints & URLs
The following web resources returned 0 malicious detections across security engines:
* **[https://bps.ac.uk/](https://www.virustotal.com/gui/url/c333cdf7e45975bcd6c21b1a36e3957de72c8ae209e20a436df7a15a7881841b)** (0/93)
* **[https://www.bps.ac.uk/](https://www.virustotal.com/gui/url/8f93cdb0911bd1e999cc1e6e08bd82718a50ff5ff4bac379c06f36b78fed0cca)** (0/91)
* **[http://bps.ac.uk/](https://www.virustotal.com/gui/url/663306b771a6344bc964c8a3225d2d5625e19361e5c3b3466548baa41b329c90)** (0/93)
* **[https://my.bps.ac.uk/](https://www.virustotal.com/gui/url/7fc990648bed183d17d27e2b72615eb12282b993750a9c6555c26d0d21173a25)** (0/97)
* **[http://www.bps.ac.uk/](https://www.virustotal.com/gui/url/1af2ee4420d38b4428b3cad740d6c8bec6f17ab4f7134fbaf8d7f1db7f1b7f75)** (0/97)

### 2. Subdomain Structure & Functional Purpose
The infrastructure for **[bps.ac.uk](https://www.virustotal.com/gui/domain/bps.ac.uk)** displays standard institutional service separation:
* **User & Portal Services**: **[my.bps.ac.uk](https://www.virustotal.com/gui/domain/my.bps.ac.uk)**, **[community.bps.ac.uk](https://www.virustotal.com/gui/domain/community.bps.ac.uk)**, **[networks.bps.ac.uk](https://www.virustotal.com/gui/domain/networks.bps.ac.uk)**, **[egroups.bps.ac.uk](https://www.virustotal.com/gui/domain/egroups.bps.ac.uk)**
* **Communication & Collaboration**: **[mail.bps.ac.uk](https://www.virustotal.com/gui/domain/mail.bps.ac.uk)**, **[sip.bps.ac.uk](https://www.virustotal.com/gui/domain/sip.bps.ac.uk)**, **[meetings.bps.ac.uk](https://www.virustotal.com/gui/domain/meetings.bps.ac.uk)**
* **Core & Administrative Services**: **[services.bps.ac.uk](https://www.virustotal.com/gui/domain/services.bps.ac.uk)**, **[sage.bps.ac.uk](https://www.virustotal.com/gui/domain/sage.bps.ac.uk)**, **[main.bps.ac.uk](https://www.virustotal.com/gui/domain/main.bps.ac.uk)**, **[link.bps.ac.uk](https://www.virustotal.com/gui/domain/link.bps.ac.uk)**, **[www.bps.ac.uk](https://www.virustotal.com/gui/domain/www.bps.ac.uk)**
* **Development / Pre-production**: **[staging.bps.ac.uk](https://www.virustotal.com/gui/domain/staging.bps.ac.uk)**
* **Secondary Domain**: **[prescribe.ac.uk](https://www.virustotal.com/gui/domain/prescribe.ac.uk)** and its host **[www.prescribe.ac.uk](https://www.virustotal.com/gui/domain/www.prescribe.ac.uk)** represent clean academic web targets.

### Conclusion & Operational Outlook
The overall risk profile for these entities remains **Low**. Continued threat hunting focused on routine web application security, subdomain hygiene, and standard network monitoring is recommended.

---

## Target (DOMAIN): [bps.ac.uk](https://www.virustotal.com/gui/domain/bps.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bps.ac.uk/](https://www.virustotal.com/gui/url/c333cdf7e45975bcd6c21b1a36e3957de72c8ae209e20a436df7a15a7881841b) *(Verdict: 0/93 malicious)*
  - [https://www.bps.ac.uk/](https://www.virustotal.com/gui/url/8f93cdb0911bd1e999cc1e6e08bd82718a50ff5ff4bac379c06f36b78fed0cca) *(Verdict: 0/91 malicious)*
  - [http://bps.ac.uk/](https://www.virustotal.com/gui/url/663306b771a6344bc964c8a3225d2d5625e19361e5c3b3466548baa41b329c90) *(Verdict: 0/93 malicious)*
  - [https://my.bps.ac.uk/](https://www.virustotal.com/gui/url/7fc990648bed183d17d27e2b72615eb12282b993750a9c6555c26d0d21173a25) *(Verdict: 0/97 malicious)*
  - [http://www.bps.ac.uk/](https://www.virustotal.com/gui/url/1af2ee4420d38b4428b3cad740d6c8bec6f17ab4f7134fbaf8d7f1db7f1b7f75) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [eea39758d501 (eea39758d501...)](https://www.virustotal.com/gui/file/eea39758d501cd51aeb0fc78eb1f6c2da297d7a3ea8015b142b7da398446ac1b) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.2.109](https://www.virustotal.com/gui/ip-address/77.72.2.109) *(Date: 2025-12-03)*
  - [139.162.254.72](https://www.virustotal.com/gui/ip-address/139.162.254.72) *(Date: 2019-10-03)*
  - [80.253.110.82](https://www.virustotal.com/gui/ip-address/80.253.110.82) *(Date: 2015-02-04)*
- **Subdomains**:
  - [staging.bps.ac.uk](https://www.virustotal.com/gui/domain/staging.bps.ac.uk)
  - [link.bps.ac.uk](https://www.virustotal.com/gui/domain/link.bps.ac.uk)
  - [my.bps.ac.uk](https://www.virustotal.com/gui/domain/my.bps.ac.uk)
  - [bps.ac.uk](https://www.virustotal.com/gui/domain/bps.ac.uk)
  - [sip.bps.ac.uk](https://www.virustotal.com/gui/domain/sip.bps.ac.uk)
  - [mail.bps.ac.uk](https://www.virustotal.com/gui/domain/mail.bps.ac.uk)
  - [egroups.bps.ac.uk](https://www.virustotal.com/gui/domain/egroups.bps.ac.uk)
  - [meetings.bps.ac.uk](https://www.virustotal.com/gui/domain/meetings.bps.ac.uk)
  - [sage.bps.ac.uk](https://www.virustotal.com/gui/domain/sage.bps.ac.uk)
  - [networks.bps.ac.uk](https://www.virustotal.com/gui/domain/networks.bps.ac.uk)
  - [services.bps.ac.uk](https://www.virustotal.com/gui/domain/services.bps.ac.uk)
  - [community.bps.ac.uk](https://www.virustotal.com/gui/domain/community.bps.ac.uk)
  - [main.bps.ac.uk](https://www.virustotal.com/gui/domain/main.bps.ac.uk)
  - [www.bps.ac.uk](https://www.virustotal.com/gui/domain/www.bps.ac.uk)
---
## Target (DOMAIN): [prescribe.ac.uk](https://www.virustotal.com/gui/domain/prescribe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [139.162.254.72](https://www.virustotal.com/gui/ip-address/139.162.254.72) *(Date: 2018-02-11)*
  - [176.52.209.158](https://www.virustotal.com/gui/ip-address/176.52.209.158) *(Date: 2017-05-13)*
  - [139.133.1.4](https://www.virustotal.com/gui/ip-address/139.133.1.4) *(Date: 2016-11-11)*
- **Subdomains**:
  - [www.prescribe.ac.uk](https://www.virustotal.com/gui/domain/www.prescribe.ac.uk)
---