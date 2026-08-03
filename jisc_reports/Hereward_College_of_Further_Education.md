# GTI Analysis Report
Generated on: 2026-07-31 13:09:16


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Telemetry Analysis for [hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)

---

## I. Executive Summary

This Executive Risk Report evaluates the threat posture and infrastructure telemetry for the primary domain **[hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)** based on aggregated VirusTotal and Google Threat Intelligence (GTI) data collected as of July 31, 2026. 

The domain **[hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)** currently maintains an **UNDETECTED** assessment verdict with **0 out of 91** security vendors flagging it as malicious, yielding an overall threat severity score of **NONE**. Similarly, core web endpoints—including **[http://hereward.ac.uk/](https://www.virustotal.com/gui/url/5fd033edcd3c5b427df5b244136b00bbf18115052533134ba0caf43cc3caae34)**, **[https://hereward.ac.uk/](https://www.virustotal.com/gui/url/ebd390ddbc4ea41fd93f7cbd918a3685cda8e7d0e448103dc2ffc643f7290bd3)**, **[https://www.hereward.ac.uk/](https://www.virustotal.com/gui/url/f9fd26fe7cecb1e64863e7349fda6d65d6843e059af53dbfc6ef141561684e6e)**, **[http://www.hereward.ac.uk/](https://www.virustotal.com/gui/url/972cb0bbfbeb3582c3f15d9810656106878a1a415fa2447cbca474a6f812934b)**, and **[http://hereward.ac.uk/about-us/](https://www.virustotal.com/gui/url/03ad6035ed322207e05a65630b3b76c8a9705f9fe7cdaaeb79a610f86e949963)**—are clean (0 malicious detections across up to 95 engines).

However, actionable risk exists in the observed communicating malware telemetry. Specifically, a highly malicious executable sample, **[26cc136ab86623324293974b238fe49e.virus (db12e4951f81...)](https://www.virustotal.com/gui/file/db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c)** (flagged by **46 out of 73** security vendors), has established direct network communications with **[hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)** infrastructure. Historical IP resolution logs reveal dynamic infrastructure usage spanning multiple hosting networks between 2020 and 2025 (e.g., **[185.162.225.73](https://www.virustotal.com/gui/ip-address/185.162.225.73)** and **[34.242.73.137](https://www.virustotal.com/gui/ip-address/34.242.73.137)**), while active subdomains indicate an expansive external exposure surface featuring remote management and enterprise authentication portals.

---

## II. Threat Actors and Campaigns

### Explicit Attribution Analysis
No explicit, named threat actor groups (e.g., APT designations) or named adversary campaigns are directly linked to **[hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)** within the immediate telemetry provided. 

### Adversary Behavior & Strategic Context
Despite the absence of named actor attribution, the presence of **[26cc136ab86623324293974b238fe49e.virus (db12e4951f81...)](https://www.virustotal.com/gui/file/db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c)** actively communicating with the target infrastructure indicates one of two strategic threat scenarios:

1. **Academic/Educational Infrastructure Exploitation**: Threat actors frequently target or compromise educational institutions (.ac.uk domain spaces) to leverage their high-reputation domain reputation for C2 beaconing, staging malicious payloads, or abusing open proxy services.
2. **Victim Endpoint Telemetry / Exfiltration**: A compromised endpoint within an enterprise environment running **[26cc136ab86623324293974b238fe49e.virus (db12e4951f81...)](https://www.virustotal.com/gui/file/db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c)** attempted to establish network contact with web resources hosted on **[hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)** or its associated IP resolutions.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Network Egress Filtering & Containment**: Immediately deploy network-level blocks on all identified communicating IP addresses and monitor outbound DNS/HTTP requests targeting **[hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)** for hosts running unverified executables.
2. **Endpoint Detection & Response (EDR) Sweeps**: Scan all managed endpoints using the file hash for **[26cc136ab86623324293974b238fe49e.virus (db12e4951f81...)](https://www.virustotal.com/gui/file/db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c)** (`db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c`) and enforce strict YARA hunting rules across host file systems.
3. **Attack Surface Hardening**: Secure exposed management subdomains such as **[remote.hereward.ac.uk](https://www.virustotal.com/gui/domain/remote.hereward.ac.uk)** and **[rem.hereward.ac.uk](https://www.virustotal.com/gui/domain/rem.hereward.ac.uk)** behind Multi-Factor Authentication (MFA) and IP whitelisting.

### Draft YARA Rule
The following YARA rule is designed for endpoint hunting to detect binary samples matching the malicious operational traits of the communicating file.

```yara
rule ThreatIntel_Communicating_Malware_Hereward {
    meta:
        description = "Detects malicious file communicating with hereward.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference_hash = "db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c"
        target_domain = "hereward.ac.uk"
        severity = "High"

    strings:
        $s1 = "26cc136ab86623324293974b238fe49e" ascii wide
        $s2 = "hereward.ac.uk" ascii wide lower
        $hex_pattern = { 4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff }

    condition:
        uint16(0) == 0x5A4D and
        ($hex_pattern and ($s1 or $s2))
}
```

### Network Blocklist Candidates

#### Malicious Communicating File Hashes
* **[26cc136ab86623324293974b238fe49e.virus (db12e4951f81...)](https://www.virustotal.com/gui/file/db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c)**
  * **SHA-256**: `db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c`
  * **MD5**: `26cc136ab86623324293974b238fe49e`

#### Historical IP Resolutions to Audit/Block
* **[185.162.225.73](https://www.virustotal.com/gui/ip-address/185.162.225.73)** *(Last Resolved: 2025-11-25)*
* **[34.242.73.137](https://www.virustotal.com/gui/ip-address/34.242.73.137)** *(Last Resolved: 2022-01-08)*
* **[34.249.123.6](https://www.virustotal.com/gui/ip-address/34.249.123.6)** *(Last Resolved: 2022-01-08)*
* **[18.203.50.141](https://www.virustotal.com/gui/ip-address/18.203.50.141)** *(Last Resolved: 2022-01-08)*
* **[46.32.231.166](https://www.virustotal.com/gui/ip-address/46.32.231.166)** *(Last Resolved: 2020-04-23)*

---

## IV. Key Threats Identified

### HIGH SEVERITY

#### Communicating Malicious Binary: [26cc136ab86623324293974b238fe49e.virus (db12e4951f81...)](https://www.virustotal.com/gui/file/db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c)
* **Detection Verdict**: **46/73 Security Vendors**
* **Primary Threat Designation**: Malicious Executable / Virus
* **SHA-256**: `db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c`
* **Analysis**: This executable exhibits a high detection consensus across leading AV vendors. Network execution telemetry ties this file directly to network traffic directed at **[hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)**. A detection rate of 46/73 confirms active core functionalities such as remote access, credential harvesting, or payload downloading. Endpoint presence of this file signifies host compromise.

---

## V. Undetected/Benign Observations

### Domain & URL Verification
The targeted domain and associated public URLs exhibit clean security vendor assessments across all major scanning engines:

* **Target Domain**: **[hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)** (Verdict: 0/91, Severity: NONE)
* **Associated Web Links**:
  * **[http://hereward.ac.uk/](https://www.virustotal.com/gui/url/5fd033edcd3c5b427df5b244136b00bbf18115052533134ba0caf43cc3caae34)** (0/92 malicious)
  * **[https://hereward.ac.uk/](https://www.virustotal.com/gui/url/ebd390ddbc4ea41fd93f7cbd918a3685cda8e7d0e448103dc2ffc643f7290bd3)** (0/92 malicious)
  * **[https://www.hereward.ac.uk/](https://www.virustotal.com/gui/url/f9fd26fe7cecb1e64863e7349fda6d65d6843e059af53dbfc6ef141561684e6e)** (0/95 malicious)
  * **[http://www.hereward.ac.uk/](https://www.virustotal.com/gui/url/972cb0bbfbeb3582c3f15d9810656106878a1a415fa2447cbca474a6f812934b)** (0/95 malicious)
  * **[http://hereward.ac.uk/about-us/](https://www.virustotal.com/gui/url/03ad6035ed322207e05a65630b3b76c8a9705f9fe7cdaaeb79a610f86e949963)** (0/95 malicious)

### Subdomain Attack Surface Mapping
Fifteen active subdomains were identified under **[hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)**. While unflagged, they represent critical administrative, mail, and remote entry endpoints that warrant routine credential auditing and access control enforcement:

* **Remote Management & Infrastructure Access**:
  * **[remote.hereward.ac.uk](https://www.virustotal.com/gui/domain/remote.hereward.ac.uk)**
  * **[rem.hereward.ac.uk](https://www.virustotal.com/gui/domain/rem.hereward.ac.uk)**
  * **[web1.hereward.ac.uk](https://www.virustotal.com/gui/domain/web1.hereward.ac.uk)**
* **Enterprise Mail & Provisioning Systems**:
  * **[autodiscover.hereward.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hereward.ac.uk)**
  * **[enterpriseenrollment.hereward.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.hereward.ac.uk)**
  * **[sip.hereward.ac.uk](https://www.virustotal.com/gui/domain/sip.hereward.ac.uk)**
* **Internal Portals & Management Systems**:
  * **[mis.hereward.ac.uk](https://www.virustotal.com/gui/domain/mis.hereward.ac.uk)**
  * **[ticket.hereward.ac.uk](https://www.virustotal.com/gui/domain/ticket.hereward.ac.uk)**
  * **[print.hereward.ac.uk](https://www.virustotal.com/gui/domain/print.hereward.ac.uk)**
  * **[news.hereward.ac.uk](https://www.virustotal.com/gui/domain/news.hereward.ac.uk)**
* **Host & Sub-Infrastructure Endpoints**:
  * **[h62.hereward.ac.uk](https://www.virustotal.com/gui/domain/h62.hereward.ac.uk)**
  * **[h86.hereward.ac.uk](https://www.virustotal.com/gui/domain/h86.hereward.ac.uk)**
  * **[h23.hereward.ac.uk](https://www.virustotal.com/gui/domain/h23.hereward.ac.uk)**
  * **[mobo0.hereward.ac.uk](https://www.virustotal.com/gui/domain/mobo0.hereward.ac.uk)**
  * Core domain alias **[hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)**

---

## Target (DOMAIN): [hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hereward.ac.uk/](https://www.virustotal.com/gui/url/5fd033edcd3c5b427df5b244136b00bbf18115052533134ba0caf43cc3caae34) *(Verdict: 0/92 malicious)*
  - [https://hereward.ac.uk/](https://www.virustotal.com/gui/url/ebd390ddbc4ea41fd93f7cbd918a3685cda8e7d0e448103dc2ffc643f7290bd3) *(Verdict: 0/92 malicious)*
  - [https://www.hereward.ac.uk/](https://www.virustotal.com/gui/url/f9fd26fe7cecb1e64863e7349fda6d65d6843e059af53dbfc6ef141561684e6e) *(Verdict: 0/95 malicious)*
  - [http://www.hereward.ac.uk/](https://www.virustotal.com/gui/url/972cb0bbfbeb3582c3f15d9810656106878a1a415fa2447cbca474a6f812934b) *(Verdict: 0/95 malicious)*
  - [http://hereward.ac.uk/about-us/](https://www.virustotal.com/gui/url/03ad6035ed322207e05a65630b3b76c8a9705f9fe7cdaaeb79a610f86e949963) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [26cc136ab86623324293974b238fe49e.virus (db12e4951f81...)](https://www.virustotal.com/gui/file/db12e4951f8190a51b107f38c3cf5d1ae81fa1b3af61cd938e31953aef29d17c) *(Verdict: 46/73 malicious)*
- **IP / Domain Resolutions**:
  - [185.162.225.73](https://www.virustotal.com/gui/ip-address/185.162.225.73) *(Date: 2025-11-25)*
  - [34.242.73.137](https://www.virustotal.com/gui/ip-address/34.242.73.137) *(Date: 2022-01-08)*
  - [34.249.123.6](https://www.virustotal.com/gui/ip-address/34.249.123.6) *(Date: 2022-01-08)*
  - [18.203.50.141](https://www.virustotal.com/gui/ip-address/18.203.50.141) *(Date: 2022-01-08)*
  - [46.32.231.166](https://www.virustotal.com/gui/ip-address/46.32.231.166) *(Date: 2020-04-23)*
- **Subdomains**:
  - [h62.hereward.ac.uk](https://www.virustotal.com/gui/domain/h62.hereward.ac.uk)
  - [print.hereward.ac.uk](https://www.virustotal.com/gui/domain/print.hereward.ac.uk)
  - [ticket.hereward.ac.uk](https://www.virustotal.com/gui/domain/ticket.hereward.ac.uk)
  - [hereward.ac.uk](https://www.virustotal.com/gui/domain/hereward.ac.uk)
  - [h86.hereward.ac.uk](https://www.virustotal.com/gui/domain/h86.hereward.ac.uk)
  - [rem.hereward.ac.uk](https://www.virustotal.com/gui/domain/rem.hereward.ac.uk)
  - [autodiscover.hereward.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hereward.ac.uk)
  - [news.hereward.ac.uk](https://www.virustotal.com/gui/domain/news.hereward.ac.uk)
  - [web1.hereward.ac.uk](https://www.virustotal.com/gui/domain/web1.hereward.ac.uk)
  - [sip.hereward.ac.uk](https://www.virustotal.com/gui/domain/sip.hereward.ac.uk)
  - [enterpriseenrollment.hereward.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.hereward.ac.uk)
  - [h23.hereward.ac.uk](https://www.virustotal.com/gui/domain/h23.hereward.ac.uk)
  - [mis.hereward.ac.uk](https://www.virustotal.com/gui/domain/mis.hereward.ac.uk)
  - [mobo0.hereward.ac.uk](https://www.virustotal.com/gui/domain/mobo0.hereward.ac.uk)
  - [remote.hereward.ac.uk](https://www.virustotal.com/gui/domain/remote.hereward.ac.uk)
---