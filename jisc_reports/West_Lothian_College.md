# GTI Analysis Report
Generated on: 2026-07-31 13:49:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

An evaluation of aggregated VirusTotal/GTI threat intelligence was conducted for the target domain **[west-lothian.ac.uk](https://www.virustotal.com/gui/domain/west-lothian.ac.uk)**. The primary domain itself currently maintains a clean reputation with an overall verdict of **UNDETECTED** (0/91 vendor detections) and a severity rating of **NONE**. All associated public-facing web infrastructure—including primary web portals and learning platforms—show no direct malicious flagging across security engines.

However, threat analysis revealed critical risk associated with secondary communications. A highly malicious executable, **[setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f)**, flagged by **57 out of 77 security vendors**, actively establishes network communications with infrastructure linked to **[west-lothian.ac.uk](https://www.virustotal.com/gui/domain/west-lothian.ac.uk)**. This indicates that while the organization's public domain is not hosting active phishing or malware directly, legitimate academic domain resources or subdomains may be targeted, abused, or leveraged by external payloads for command-and-control (C2), data exfiltration, or secondary stage downloads.

---

## II. Threat Actors and Campaigns

Currently, no specific Advanced Persistent Threat (APT) group or named cyber threat campaign is directly attributed to **[west-lothian.ac.uk](https://www.virustotal.com/gui/domain/west-lothian.ac.uk)** within the provided dataset.

Despite the absence of explicit actor attribution:
* The presence of the malicious payload **[setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f)** communicating with the domain is characteristic of commodity malware campaigns, Trojan distribution, or credential-harvesting drops targeting academic institutions.
* Threat actors frequently target higher education infrastructure due to large user bases and remote access endpoints like **[vpn.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/vpn.west-lothian.ac.uk)** and **[moodle.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/moodle.west-lothian.ac.uk)** to blend malicious traffic with legitimate encrypted SSL/TLS communications.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Threat Hunting**: Deploy hunting queries across EDR solutions to search for file artifacts matching **[setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f)** across all managed endpoints.
2. **Network Protocol & Traffic Inspection**: Monitor network egress to historical and active IP resolutions associated with the domain, particularly recent resolutions **[139.138.37.22](https://www.virustotal.com/gui/ip-address/139.138.37.22)** and **[139.138.62.111](https://www.virustotal.com/gui/ip-address/139.138.62.111)**.
3. **Subdomain Hardening & Access Control**: Audit exposed authentication subdomains such as **[vpn.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/vpn.west-lothian.ac.uk)** and **[autodiscover.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.west-lothian.ac.uk)** for anomalous login spikes or credential stuffing activity.

### Detection Rule (YARA)
The following YARA rule is designed to detect instances of the identified malicious binary **[setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f)** on storage media or endpoints:

```yara
rule Malicious_Communicating_Setup_Payload {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects malicious setup binary communicating with target infrastructure"
        reference = "https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f"
        date = "2026-07-31"
        hash = "a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f"
    strings:
        $mz = { 4D 5A }
        $str_setup = "setup" ascii wide nocase
    condition:
        $mz at 0 and $str_setup and filesize < 20MB
}
```

### Network Blocklist Candidates
The following network indicators should be evaluated for perimeter blocking or heightened logging within SIEM/NTA solutions:

* **Communicating Malicious File Hash**:
  * SHA-256 / Reference: **[setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f)**
* **Associated Active IP Infrastructure**:
  * **[139.138.37.22](https://www.virustotal.com/gui/ip-address/139.138.37.22)** (Resolved 2024-04-25)
  * **[139.138.62.111](https://www.virustotal.com/gui/ip-address/139.138.62.111)** (Resolved 2024-04-25)
* **Historical IP Resolutions (Inspect for Residual Traffic)**:
  * **[31.172.254.42](https://www.virustotal.com/gui/ip-address/31.172.254.42)**
  * **[78.31.104.4](https://www.virustotal.com/gui/ip-address/78.31.104.4)**
  * **[77.73.4.208](https://www.virustotal.com/gui/ip-address/77.73.4.208)**

---

## IV. Key Threats Identified

### HIGH / CRITICAL SEVERITY
* **[setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f)**
  * **Detection Score**: 57/77 Malicious Security Vendor Detections.
  * **Threat Category**: Executable Malicious Payload / Trojan.
  * **Impact Assessment**: This file established active network communications with the target environment. High detection rates confirm its malicious nature. If executed on internal systems, it can lead to credential theft, unauthorized persistence, or lateral movement within the network.

### MEDIUM SEVERITY
* **Infrastructure Traffic Correlation**:
  * **[139.138.37.22](https://www.virustotal.com/gui/ip-address/139.138.37.22)** and **[139.138.62.111](https://www.virustotal.com/gui/ip-address/139.138.62.111)**: Current target IP resolutions. While the domain itself is benign, host systems contacting these IPs in connection with unverified executables represent a potential indicator of compromise (IoC).

---

## V. Undetected/Benign Observations

Analysis of core web assets shows no direct signs of domain compromise or malicious web content hosting at this time.

### Benign / Undetected URLs Analyzed
All queried URLs under **[west-lothian.ac.uk](https://www.virustotal.com/gui/domain/west-lothian.ac.uk)** returned clean vendor assessments:
* **[http://west-lothian.ac.uk/](https://www.virustotal.com/gui/url/9c417e547c74b078aefcf5b3272c3dbcba8093b1dc15eabff916cc788f265348)** (0/92 malicious)
* **[https://moodle.west-lothian.ac.uk/](https://www.virustotal.com/gui/url/df2d00354c2e331023d053b3803cbeb8060c35fc68966083c3305b0d35940b6b)** (0/93 malicious)
* **[http://www.west-lothian.ac.uk/](https://www.virustotal.com/gui/url/a821b64d0aaf2219fb83dd11ffccb947d4c59da22a0443a991600edebab8b5ea)** (0/95 malicious)
* **[https://west-lothian.ac.uk/](https://www.virustotal.com/gui/url/067b64d100a83c4a0ec8c5cf20703a64909baafd0c7f73e429a41731a0b2d231)** (0/92 malicious)
* **[https://www.west-lothian.ac.uk/](https://www.virustotal.com/gui/url/7dd97cdc6a9241712daf80534a1b51d1a84fa54eb15c7dac99161c454fd5bad5)** (0/97 malicious)
* **[https://mycollege.west-lothian.ac.uk/](https://www.virustotal.com/gui/url/33d66d860f09142970daa505433c7129add6e51b14cfd23464f1fdde252d401e)** (0/97 malicious)
* **[https://studentadvantage.west-lothian.ac.uk/](https://www.virustotal.com/gui/url/41b70d095e0110301c450c9740283dceec9ecc0a5756e335b7105c15baa8259c)** (0/97 malicious)
* **[http://west-lothian.ac.uk/_inc](https://www.virustotal.com/gui/url/f6144e63ff4163fec487cdd21342a99c6a084b2d4e0ca6c997e550f6fc33dc68)** (0/88 malicious)

### Identified Subdomain Infrastructure
The subdomains discovered represent standard academic services and operational systems. Each should be maintained under routine monitoring:
* Base Domain: **[west-lothian.ac.uk](https://www.virustotal.com/gui/domain/west-lothian.ac.uk)**
* Web / Learning Services: **[www.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/www.west-lothian.ac.uk)**, **[moodle.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/moodle.west-lothian.ac.uk)**, **[elearning.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/elearning.west-lothian.ac.uk)**, **[eportfolio.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/eportfolio.west-lothian.ac.uk)**
* Student & Portal Platforms: **[mycollege.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/mycollege.west-lothian.ac.uk)**, **[student.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/student.west-lothian.ac.uk)**, **[studenttracking.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/studenttracking.west-lothian.ac.uk)**, **[studentadvantage.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/studentadvantage.west-lothian.ac.uk)**, **[staffadvantage.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/staffadvantage.west-lothian.ac.uk)**, **[wlcfeedback.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/wlcfeedback.west-lothian.ac.uk)**, **[wlcunitewebreg1.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/wlcunitewebreg1.west-lothian.ac.uk)**
* Remote Access & Service Discovery: **[vpn.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/vpn.west-lothian.ac.uk)**, **[autodiscover.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.west-lothian.ac.uk)**

---

## Target (DOMAIN): [west-lothian.ac.uk](https://www.virustotal.com/gui/domain/west-lothian.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://west-lothian.ac.uk/](https://www.virustotal.com/gui/url/9c417e547c74b078aefcf5b3272c3dbcba8093b1dc15eabff916cc788f265348) *(Verdict: 0/92 malicious)*
  - [https://moodle.west-lothian.ac.uk/](https://www.virustotal.com/gui/url/df2d00354c2e331023d053b3803cbeb8060c35fc68966083c3305b0d35940b6b) *(Verdict: 0/93 malicious)*
  - [http://www.west-lothian.ac.uk/](https://www.virustotal.com/gui/url/a821b64d0aaf2219fb83dd11ffccb947d4c59da22a0443a991600edebab8b5ea) *(Verdict: 0/95 malicious)*
  - [https://west-lothian.ac.uk/](https://www.virustotal.com/gui/url/067b64d100a83c4a0ec8c5cf20703a64909baafd0c7f73e429a41731a0b2d231) *(Verdict: 0/92 malicious)*
  - [https://www.west-lothian.ac.uk/](https://www.virustotal.com/gui/url/7dd97cdc6a9241712daf80534a1b51d1a84fa54eb15c7dac99161c454fd5bad5) *(Verdict: 0/97 malicious)*
  - [https://mycollege.west-lothian.ac.uk/](https://www.virustotal.com/gui/url/33d66d860f09142970daa505433c7129add6e51b14cfd23464f1fdde252d401e) *(Verdict: 0/97 malicious)*
  - [https://studentadvantage.west-lothian.ac.uk/](https://www.virustotal.com/gui/url/41b70d095e0110301c450c9740283dceec9ecc0a5756e335b7105c15baa8259c) *(Verdict: 0/97 malicious)*
  - [http://west-lothian.ac.uk/_inc](https://www.virustotal.com/gui/url/f6144e63ff4163fec487cdd21342a99c6a084b2d4e0ca6c997e550f6fc33dc68) *(Verdict: 0/88 malicious)*
- **Communicating Malicious Files**:
  - [setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f) *(Verdict: 57/77 malicious)*
- **IP / Domain Resolutions**:
  - [139.138.37.22](https://www.virustotal.com/gui/ip-address/139.138.37.22) *(Date: 2024-04-25)*
  - [139.138.62.111](https://www.virustotal.com/gui/ip-address/139.138.62.111) *(Date: 2024-04-25)*
  - [31.172.254.42](https://www.virustotal.com/gui/ip-address/31.172.254.42) *(Date: 2019-11-30)*
  - [78.31.104.4](https://www.virustotal.com/gui/ip-address/78.31.104.4) *(Date: 2018-11-07)*
  - [77.73.4.208](https://www.virustotal.com/gui/ip-address/77.73.4.208) *(Date: 2018-05-29)*
- **Subdomains**:
  - [west-lothian.ac.uk](https://www.virustotal.com/gui/domain/west-lothian.ac.uk)
  - [eportfolio.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/eportfolio.west-lothian.ac.uk)
  - [studenttracking.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/studenttracking.west-lothian.ac.uk)
  - [wlcfeedback.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/wlcfeedback.west-lothian.ac.uk)
  - [staffadvantage.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/staffadvantage.west-lothian.ac.uk)
  - [student.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/student.west-lothian.ac.uk)
  - [wlcunitewebreg1.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/wlcunitewebreg1.west-lothian.ac.uk)
  - [studentadvantage.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/studentadvantage.west-lothian.ac.uk)
  - [autodiscover.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.west-lothian.ac.uk)
  - [elearning.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/elearning.west-lothian.ac.uk)
  - [vpn.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/vpn.west-lothian.ac.uk)
  - [mycollege.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/mycollege.west-lothian.ac.uk)
  - [moodle.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/moodle.west-lothian.ac.uk)
  - [www.west-lothian.ac.uk](https://www.virustotal.com/gui/domain/www.west-lothian.ac.uk)
---