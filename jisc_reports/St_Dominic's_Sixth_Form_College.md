# GTI Analysis Report
Generated on: 2026-07-31 13:36:13


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain target **[stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)** based on multi-engine detection telemetry aggregated via VirusTotal/GTI. The evaluation evaluated security detection verdicts across 91 distinct security vendors, historical IP resolutions, associated subdomains, and communicating URLs.

**Overall Assessment**:
* **Target Analyzed**: **[stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)**
* **Verdict**: 0/91 Vendor Detection (UNDETECTED)
* **Severity Level**: NONE
* **Risk Score**: 0/100 (Benign Academic Infrastructure)

The target infrastructure represents legitimate educational computing assets associated with St. Dominic's Sixth Form College (`.ac.uk` academic domain space in the United Kingdom). Analysis reveals no malicious file associations, command-and-control (C2) activity, malware hosting, or active phishing campaigns tied to this domain or its subdomains. Network telemetry shows historical DNS resolutions spanning reputable cloud and academic hosting providers (including Google, AWS, and JANET network infrastructure).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
* **Identified Threat Actors**: **None**

No known Advanced Persistent Threat (APT) groups, financially motivated cybercrime syndicates, or threat actors were linked to **[stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)** or its associated infrastructure within the evaluated dataset.

### Campaign Analysis
* **Identified Campaigns**: **None**

There are no active or historical threat campaigns (such as credential harvesting, ransomware distribution, or BEC schemes) associated with **[stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)** or its subdomains.

---

## III. Actionable Summary

### Prioritized Remediation & Hygiene Recommendations
1. **Maintain Defensive Monitoring**: Continue standard monitoring of DNS queries and web traffic related to **[stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)**. No blocking or immediate containment is required.
2. **Subdomain Security Oversight**: Ensure that administrative portals such as **[portal.stdoms.ac.uk](https://www.virustotal.com/gui/domain/portal.stdoms.ac.uk)**, **[desktop.stdoms.ac.uk](https://www.virustotal.com/gui/domain/desktop.stdoms.ac.uk)**, and **[apply.stdoms.ac.uk](https://www.virustotal.com/gui/url/89677e94eb7260fa148c9480ddaf91c14d794ada9beebb5cd7600983ee327aee)** enforce strong Multi-Factor Authentication (MFA) and proper TLS/SSL configurations to prevent potential future abuse by opportunistic threat actors.
3. **DNS Hygiene**: Maintain up-to-date SPF, DKIM, and DMARC enforcement policies on **[stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)** to prevent domain spoofing in email communications.

### Draft YARA Rule
While no malicious binaries were identified in the telemetry dataset for this domain, the following YARA rule is provided for proactive hunting against potential artifacts referencing this infrastructure within corporate endpoint or network logs:

```yara
rule Hunt_Domain_References_StDoms {
    meta:
        description = "Proactive threat hunting rule for artifacts referencing the stdoms.ac.uk domain"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
    strings:
        $d1 = "stdoms.ac.uk" ascii wide nocase
        $d2 = "portal.stdoms.ac.uk" ascii wide nocase
        $d3 = "desktop.stdoms.ac.uk" ascii wide nocase
    condition:
        any of ($d*)
}
```

### Network Blocklist Candidates
* **Malicious IPs**: **None** (All observed IP resolutions—**[185.151.30.168](https://www.virustotal.com/gui/ip-address/185.151.30.168)**, **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)**, **[216.239.32.21](https://www.virustotal.com/gui/ip-address/216.239.32.21)**, and **[195.194.9.214](https://www.virustotal.com/gui/ip-address/195.194.9.214)**—show zero security vendor flags and represent standard infrastructure).
* **Malicious Domains**: **None** (No domain blocking recommended).

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

* **Critical Severity**: None identified (0/0)
* **High Severity**: None identified (0/0)
* **Medium Severity**: None identified (0/0)
* **Low Severity**: None identified (0/0)

No malicious samples, payloads, or malicious communications were identified in relation to **[stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)** during this evaluation cycle.

---

## V. Undetected/Benign Observations

### 1. Primary Target & Communicating URLs
The domain **[stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)** carries a vendor detection ratio of 0/91 and is classified as **UNDETECTED / BENIGN**. Associated web services evaluated include:
* **[http://stdoms.ac.uk/](https://www.virustotal.com/gui/url/02b4e1115b5a3f38ab3605612acf909aae185f7529ca232df3da3b8dddcc77d5)** (0/95 vendor flags)
* **[https://www.stdoms.ac.uk/](https://www.virustotal.com/gui/url/8f781dfc7a5bf9d1c2f335ef227f29a807c0c1fdf20a8dc1cc789f87dd1b6b5c)** (0/94 vendor flags)
* **[https://apply.stdoms.ac.uk/](https://www.virustotal.com/gui/url/89677e94eb7260fa148c9480ddaf91c14d794ada9beebb5cd7600983ee327aee)** (0/97 vendor flags) - Student application portal
* **[https://sid.stdoms.ac.uk/](https://www.virustotal.com/gui/url/c96b1d38cbb0e40c59b3e15a9f41b2f5c1a7501bb8a55bc5c62812ba079683ff)** (0/93 vendor flags) - Student Information System portal

### 2. Domain & Subdomain Structure
The domain maintains standard educational subdomains used for administrative services, remote desktop accesses, and network routing hostnames:
* User Access & Portals: **[portal.stdoms.ac.uk](https://www.virustotal.com/gui/domain/portal.stdoms.ac.uk)**, **[desktop.stdoms.ac.uk](https://www.virustotal.com/gui/domain/desktop.stdoms.ac.uk)**
* Network Endpoint Hostnames:
  * **[host-195-194-9-2.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-2.stdoms.ac.uk)**
  * **[host-195-194-9-13.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-13.stdoms.ac.uk)**
  * **[host-195-194-9-20.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-20.stdoms.ac.uk)**
  * **[host-195-194-9-22.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-22.stdoms.ac.uk)**
  * **[host-195-194-9-35.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-35.stdoms.ac.uk)**
  * **[host-195-194-9-83.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-83.stdoms.ac.uk)**
  * **[host-195-194-9-90.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-90.stdoms.ac.uk)**
  * **[host-195-194-9-117.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-117.stdoms.ac.uk)**
  * **[host-195-194-9-124.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-124.stdoms.ac.uk)**
  * **[host-195-194-9-159.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-159.stdoms.ac.uk)**
  * **[host-195-194-9-191.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-191.stdoms.ac.uk)**
  * **[host-195-194-9-234.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-234.stdoms.ac.uk)**
  * **[host-195-194-9-235.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-235.stdoms.ac.uk)**

### 3. Historical IP Resolutions
Historical DNS resolutions for **[stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)** map to well-known cloud providers and academic networks:
* **[185.151.30.168](https://www.virustotal.com/gui/ip-address/185.151.30.168)** (Recorded: 2024-05-29) - Web hosting infrastructure
* **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)** (Recorded: 2019-12-08) - Amazon Web Services (AWS) Europe
* **[216.239.32.21](https://www.virustotal.com/gui/ip-address/216.239.32.21)** (Recorded: 2018-08-29) - Google Infrastructure / Anycast DNS
* **[195.194.9.214](https://www.virustotal.com/gui/ip-address/195.194.9.214)** (Recorded: 2015-02-26) - JANET Academic Network Subnet (`195.194.9.0/24`)

**Conclusion**: **[stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)** presents no threat vectors or malicious exposure. It is safe to allow standard access to this domain in corporate and institutional network environments.

---

## Target (DOMAIN): [stdoms.ac.uk](https://www.virustotal.com/gui/domain/stdoms.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sid.stdoms.ac.uk/](https://www.virustotal.com/gui/url/c96b1d38cbb0e40c59b3e15a9f41b2f5c1a7501bb8a55bc5c62812ba079683ff) *(Verdict: 0/93 malicious)*
  - [https://www.stdoms.ac.uk/](https://www.virustotal.com/gui/url/8f781dfc7a5bf9d1c2f335ef227f29a807c0c1fdf20a8dc1cc789f87dd1b6b5c) *(Verdict: 0/94 malicious)*
  - [https://apply.stdoms.ac.uk/](https://www.virustotal.com/gui/url/89677e94eb7260fa148c9480ddaf91c14d794ada9beebb5cd7600983ee327aee) *(Verdict: 0/97 malicious)*
  - [http://stdoms.ac.uk/](https://www.virustotal.com/gui/url/02b4e1115b5a3f38ab3605612acf909aae185f7529ca232df3da3b8dddcc77d5) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.168](https://www.virustotal.com/gui/ip-address/185.151.30.168) *(Date: 2024-05-29)*
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2019-12-08)*
  - [216.239.32.21](https://www.virustotal.com/gui/ip-address/216.239.32.21) *(Date: 2018-08-29)*
  - [195.194.9.214](https://www.virustotal.com/gui/ip-address/195.194.9.214) *(Date: 2015-02-26)*
- **Subdomains**:
  - [desktop.stdoms.ac.uk](https://www.virustotal.com/gui/domain/desktop.stdoms.ac.uk)
  - [host-195-194-9-22.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-22.stdoms.ac.uk)
  - [host-195-194-9-13.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-13.stdoms.ac.uk)
  - [host-195-194-9-20.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-20.stdoms.ac.uk)
  - [host-195-194-9-124.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-124.stdoms.ac.uk)
  - [host-195-194-9-191.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-191.stdoms.ac.uk)
  - [host-195-194-9-117.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-117.stdoms.ac.uk)
  - [host-195-194-9-235.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-235.stdoms.ac.uk)
  - [portal.stdoms.ac.uk](https://www.virustotal.com/gui/domain/portal.stdoms.ac.uk)
  - [host-195-194-9-2.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-2.stdoms.ac.uk)
  - [host-195-194-9-35.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-35.stdoms.ac.uk)
  - [host-195-194-9-234.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-234.stdoms.ac.uk)
  - [host-195-194-9-90.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-90.stdoms.ac.uk)
  - [host-195-194-9-83.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-83.stdoms.ac.uk)
  - [host-195-194-9-159.stdoms.ac.uk](https://www.virustotal.com/gui/domain/host-195-194-9-159.stdoms.ac.uk)
---