# GTI Analysis Report
Generated on: 2026-07-31 13:01:51


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Assessment of UK Defence Academic Entities

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on key domain infrastructure associated with UK Defence Education and Training, specifically focusing on the domains **[defac.ac.uk](https://www.virustotal.com/gui/domain/defac.ac.uk)** and **[defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/defenceacademy.ac.uk)**. 

### Key Findings & Security Posture
* **Zero Security Vendor Detections**: Security telemetry aggregated across 91 VirusTotal/GTI security vendors returned a verdict of **UNDETECTED** with a **NONE** severity rating for both primary domains.
* **URL & Web Resource Cleanliness**: Communicating web endpoints, including **[https://defac.ac.uk/](https://www.virustotal.com/gui/url/10c8f241dcc6da2de89fb51ea087b96534af00ca8dcfeecae8810c26a57614af)**, **[http://defac.ac.uk/](https://www.virustotal.com/gui/url/5ddfcc3146ae66d4472c54762c4d96d34d5fc21e15cca8f27b65524f8bcd8bbb)**, **[https://defenceacademy.ac.uk/](https://www.virustotal.com/gui/url/76f67dcc248fc52386e34229fc6ceaf9973655dba36e957d63794ba7a4e193a2)**, and **[http://defenceacademy.ac.uk/](https://www.virustotal.com/gui/url/cacda63a886ef577490760b9a9dc57dcabd7118ca90a3bbec018707aabcc37c8)**, registered 0/93 malicious detections.
* **Infrastructure Convergence**: Both **[defac.ac.uk](https://www.virustotal.com/gui/domain/defac.ac.uk)** and **[defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/defenceacademy.ac.uk)** resolve to overlapping IP infrastructure hosted primarily within Microsoft Azure IP space (e.g., **[51.105.74.163](https://www.virustotal.com/gui/ip-address/51.105.74.163)**, **[51.140.37.241](https://www.virustotal.com/gui/ip-address/51.140.37.241)**, and **[20.77.161.155](https://www.virustotal.com/gui/ip-address/20.77.161.155)**) alongside legacy cloud and JANET UK educational infrastructure.
* **Strategic Risk Profile**: Although current technical indicators reflect benign infrastructure, defense educational institutions remain high-value targets for Advanced Persistent Threat (APT) groups engaging in strategic espionage, credential harvesting, and research exfiltration.

---

## II. Threat Actors and Campaigns

### Threat Actor Assessment
Based on current VirusTotal/GTI intelligence data, **no specific Threat Actors or active malicious Campaigns** were directly linked to **[defac.ac.uk](https://www.virustotal.com/gui/domain/defac.ac.uk)** or **[defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/defenceacademy.ac.uk)** at the time of analysis.

### Campaign Threat Modeling & Targeted Risk Context
While no active compromised nodes were detected in this dataset, academic domains linked to national defense sectors are historically targeted in broader espionage campaigns. Likely threat vectors targeting these specific infrastructure endpoints include:
1. **Spear-Phishing & Credential Harvesters**: Targeting academic portals such as **[vle.defac.ac.uk](https://www.virustotal.com/gui/domain/vle.defac.ac.uk)** and **[learning.defac.ac.uk](https://www.virustotal.com/gui/domain/learning.defac.ac.uk)** to steal user credentials.
2. **Typosquatting & Brand Impersonation**: Malicious registration of similar domain names to spoof legitimate portals like **[www.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/www.defenceacademy.ac.uk)** or **[www.defac.ac.uk](https://www.virustotal.com/gui/domain/www.defac.ac.uk)**.
3. **Supply Chain Exploitation**: Compromising third-party web services or hosting providers serving remote learning modules hosted on infrastructure such as **[meeting.defac.ac.uk](https://www.virustotal.com/gui/domain/meeting.defac.ac.uk)**.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Implement Domain-Based Message Authentication (Email Security)**
   * Ensure strict enforcement of `SPF`, `DKIM`, and `DMARC` (`p=reject`) policies across both **[defac.ac.uk](https://www.virustotal.com/gui/domain/defac.ac.uk)** and **[defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/defenceacademy.ac.uk)** to prevent domain spoofing in targeted phishing attacks.

2. **Continuous Subdomain & Certificate Transparency Monitoring**
   * Monitor for unauthorized subdomains expanding upon **[ns1.defac.ac.uk](https://www.virustotal.com/gui/domain/ns1.defac.ac.uk)**, **[ns1.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/ns1.defenceacademy.ac.uk)**, **[ns2.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/ns2.defenceacademy.ac.uk)**, and **[ns3.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/ns3.defenceacademy.ac.uk)**.

3. **Multi-Factor Authentication (MFA) Mandate**
   * Mandate phishing-resistant FIDO2/WebAuthn MFA across all web portals, especially Virtual Learning Environments such as **[vle.defac.ac.uk](https://www.virustotal.com/gui/domain/vle.defac.ac.uk)** and **[learning.defac.ac.uk](https://www.virustotal.com/gui/domain/learning.defac.ac.uk)**.

---

### Detection Engineering: Draft YARA Rules

To proactively hunt for malicious files or phishing templates attempting to harvest credentials or spoof the target portals, the following YARA rules have been generated for threat hunting operations:

```yara
rule Hunt_DefenseAcademy_Phishing_Spoof
{
    meta:
        description = "Detects phishing kits or HTML payloads spoofing UK Defence Academy domains and learning portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        reference = "Internal Threat Intelligence Assessment"

    strings:
        $d1 = "defac.ac.uk" ascii wide nocase
        $d2 = "defenceacademy.ac.uk" ascii wide nocase
        $sub1 = "vle.defac.ac.uk" ascii wide nocase
        $sub2 = "learning.defac.ac.uk" ascii wide nocase
        $sub3 = "acts.defac.ac.uk" ascii wide nocase
        
        $login1 = "type=\"password\"" ascii wide nocase
        $login2 = "Auth" ascii wide nocase
        $login3 = "Virtual Learning Environment" ascii wide nocase

    condition:
        uint16(0) != 0x5A4D and
        (any of ($d*) or any of ($sub*)) and
        1 of ($login*)
}
```

```yara
rule Hunt_DefenseAcademy_Suspicious_Document
{
    meta:
        description = "Detects malicious Office documents embedding links to Defence Academy infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $target_dom1 = "defac.ac.uk" ascii wide nocase
        $target_dom2 = "defenceacademy.ac.uk" ascii wide nocase
        
        $doc_magic1 = { 50 4B 03 04 } // ZIP / OOXML header
        $doc_magic2 = { D0 CF 11 E0 } // OLE header

    condition:
        ($doc_magic1 at 0 or $doc_magic2 at 0) and
        (any of ($target_dom*))
}
```

---

### Network Blocklist Analysis & Review

The IP addresses identified in historical resolutions are legitimate cloud endpoints and host infrastructure. **Direct blocklisting is NOT recommended** as it would disrupt access to legitimate UK Defence Academic operations. However, these IPs should be flagged for monitoring and context building within SOC SIEM tools:

| Associated IP Address | Cloud / Network Provider | Resolution Dates Observed | Recommendation |
| :--- | :--- | :--- | :--- |
| **[51.105.74.163](https://www.virustotal.com/gui/ip-address/51.105.74.163)** | Microsoft Azure (UK Region) | 2026-06-22 | Allow / Monitor |
| **[51.140.37.241](https://www.virustotal.com/gui/ip-address/51.140.37.241)** | Microsoft Azure (UK Region) | 2026-06-22 | Allow / Monitor |
| **[20.77.161.155](https://www.virustotal.com/gui/ip-address/20.77.161.155)** | Microsoft Azure (UK Region) | 2025-09-23 – 2025-11-10 | Allow / Monitor |
| **[96.45.83.128](https://www.virustotal.com/gui/ip-address/96.45.83.128)** | Enterprise Hosting / CDN | 2020-04-24 – 2022-01-30 | Historical Logging |
| **[96.45.83.19](https://www.virustotal.com/gui/ip-address/96.45.83.19)** | Enterprise Hosting / CDN | 2020-04-24 – 2022-01-30 | Historical Logging |
| **[96.45.82.218](https://www.virustotal.com/gui/ip-address/96.45.82.218)** | Enterprise Hosting / CDN | 2020-04-24 – 2022-01-30 | Historical Logging |
| **[96.45.82.45](https://www.virustotal.com/gui/ip-address/96.45.82.45)** | Enterprise Hosting / CDN | 2020-04-24 – 2022-01-30 | Historical Logging |
| **[193.240.172.90](https://www.virustotal.com/gui/ip-address/193.240.172.90)** | Academic / JANET Network | 2018-06-12 – 2019-02-03 | Historical Logging |
| **[193.63.245.40](https://www.virustotal.com/gui/ip-address/193.63.245.40)** | Academic / JANET Network | 2015-06-30 | Historical Logging |

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

Analysis of VirusTotal data shows **zero malicious file samples directly associated with or hosted on** **[defac.ac.uk](https://www.virustotal.com/gui/domain/defac.ac.uk)** or **[defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/defenceacademy.ac.uk)**.

#### Threat Severity Categorization

* **CRITICAL SEVERITY**: None Identified (0 Indicators)
* **HIGH SEVERITY**: None Identified (0 Indicators)
* **MEDIUM SEVERITY**: None Identified (0 Indicators)
* **LOW / INFORMATIONAL SEVERITY**: Potential Exposure via Educational Subdomains
  * Educational and conferencing subdomains such as **[vle.defac.ac.uk](https://www.virustotal.com/gui/domain/vle.defac.ac.uk)**, **[learning.defac.ac.uk](https://www.virustotal.com/gui/domain/learning.defac.ac.uk)**, and **[meeting.defac.ac.uk](https://www.virustotal.com/gui/domain/meeting.defac.ac.uk)** present potential operational exposure risks if web applications hosted on them are left unpatched or lack robust authentication controls.

---

## V. Undetected/Benign Observations

### Analysis of Benign Subdomains & Infrastructure

The analyzed telemetry demonstrates clean performance metrics across all active and historical domains, URLs, and network endpoints.

#### 1. Primary Domains and Web Services
* **[defac.ac.uk](https://www.virustotal.com/gui/domain/defac.ac.uk)**: Flagged 0/91 by security vendors. Serves as the primary short alias domain for the Defence Academy.
  * **[https://defac.ac.uk/](https://www.virustotal.com/gui/url/10c8f241dcc6da2de89fb51ea087b96534af00ca8dcfeecae8810c26a57614af)**: Flagged 0/93 (Undetected).
  * **[http://defac.ac.uk/](https://www.virustotal.com/gui/url/5ddfcc3146ae66d4472c54762c4d96d34d5fc21e15cca8f27b65524f8bcd8bbb)**: Flagged 0/93 (Undetected).
* **[defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/defenceacademy.ac.uk)**: Flagged 0/91 by security vendors. Primary canonical domain.
  * **[https://defenceacademy.ac.uk/](https://www.virustotal.com/gui/url/76f67dcc248fc52386e34229fc6ceaf9973655dba36e957d63794ba7a4e193a2)**: Flagged 0/93 (Undetected).
  * **[http://defenceacademy.ac.uk/](https://www.virustotal.com/gui/url/cacda63a886ef577490760b9a9dc57dcabd7118ca90a3bbec018707aabcc37c8)**: Flagged 0/93 (Undetected).

#### 2. Functional Subdomain Breakdown
* **[www.defac.ac.uk](https://www.virustotal.com/gui/domain/www.defac.ac.uk)** & **[www.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/www.defenceacademy.ac.uk)**: Core institutional web portals.
* **[vle.defac.ac.uk](https://www.virustotal.com/gui/domain/vle.defac.ac.uk)** & **[learning.defac.ac.uk](https://www.virustotal.com/gui/domain/learning.defac.ac.uk)**: Virtual Learning Environments providing web-based course materials to defense personnel.
* **[meeting.defac.ac.uk](https://www.virustotal.com/gui/domain/meeting.defac.ac.uk)**: Video conferencing and collaboration web portal.
* **[acts.defac.ac.uk](https://www.virustotal.com/gui/domain/acts.defac.ac.uk)**: Academic support and training management system endpoint.

#### 3. DNS Infrastructure
* Core domain name resolution services are delegated across authoritative name servers including **[ns1.defac.ac.uk](https://www.virustotal.com/gui/domain/ns1.defac.ac.uk)**, **[ns1.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/ns1.defenceacademy.ac.uk)**, **[ns2.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/ns2.defenceacademy.ac.uk)**, and **[ns3.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/ns3.defenceacademy.ac.uk)**.

#### 4. Historical IP Resolution Migration Trend
The resolution data highlights a clear infrastructure migration over time:
* **2015 – 2019**: Hosted on UK academic IP networks such as **[193.63.245.40](https://www.virustotal.com/gui/ip-address/193.63.245.40)** and **[193.240.172.90](https://www.virustotal.com/gui/ip-address/193.240.172.90)**.
* **2020 – 2022**: Migration to enterprise web hosting blocks including **[96.45.83.128](https://www.virustotal.com/gui/ip-address/96.45.83.128)**, **[96.45.83.19](https://www.virustotal.com/gui/ip-address/96.45.83.19)**, **[96.45.82.218](https://www.virustotal.com/gui/ip-address/96.45.82.218)**, and **[96.45.82.45](https://www.virustotal.com/gui/ip-address/96.45.82.45)**.
* **2025 – 2026**: Transition to modern cloud architecture hosted within Microsoft Azure UK data centers at **[51.105.74.163](https://www.virustotal.com/gui/ip-address/51.105.74.163)**, **[51.140.37.241](https://www.virustotal.com/gui/ip-address/51.140.37.241)**, and **[20.77.161.155](https://www.virustotal.com/gui/ip-address/20.77.161.155)**.

---

## Target (DOMAIN): [defac.ac.uk](https://www.virustotal.com/gui/domain/defac.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://defac.ac.uk/](https://www.virustotal.com/gui/url/10c8f241dcc6da2de89fb51ea087b96534af00ca8dcfeecae8810c26a57614af) *(Verdict: 0/93 malicious)*
  - [http://defac.ac.uk/](https://www.virustotal.com/gui/url/5ddfcc3146ae66d4472c54762c4d96d34d5fc21e15cca8f27b65524f8bcd8bbb) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [51.105.74.163](https://www.virustotal.com/gui/ip-address/51.105.74.163) *(Date: 2026-06-22)*
  - [51.140.37.241](https://www.virustotal.com/gui/ip-address/51.140.37.241) *(Date: 2026-06-22)*
  - [20.77.161.155](https://www.virustotal.com/gui/ip-address/20.77.161.155) *(Date: 2025-11-10)*
  - [96.45.83.128](https://www.virustotal.com/gui/ip-address/96.45.83.128) *(Date: 2020-04-24)*
  - [96.45.83.19](https://www.virustotal.com/gui/ip-address/96.45.83.19) *(Date: 2020-04-24)*
  - [96.45.82.218](https://www.virustotal.com/gui/ip-address/96.45.82.218) *(Date: 2020-04-24)*
  - [96.45.82.45](https://www.virustotal.com/gui/ip-address/96.45.82.45) *(Date: 2020-04-24)*
  - [193.240.172.90](https://www.virustotal.com/gui/ip-address/193.240.172.90) *(Date: 2019-02-03)*
  - [193.63.245.40](https://www.virustotal.com/gui/ip-address/193.63.245.40) *(Date: 2015-06-30)*
- **Subdomains**:
  - [defac.ac.uk](https://www.virustotal.com/gui/domain/defac.ac.uk)
  - [ns1.defac.ac.uk](https://www.virustotal.com/gui/domain/ns1.defac.ac.uk)
  - [acts.defac.ac.uk](https://www.virustotal.com/gui/domain/acts.defac.ac.uk)
  - [learning.defac.ac.uk](https://www.virustotal.com/gui/domain/learning.defac.ac.uk)
  - [meeting.defac.ac.uk](https://www.virustotal.com/gui/domain/meeting.defac.ac.uk)
  - [vle.defac.ac.uk](https://www.virustotal.com/gui/domain/vle.defac.ac.uk)
  - [www.defac.ac.uk](https://www.virustotal.com/gui/domain/www.defac.ac.uk)
---
## Target (DOMAIN): [defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/defenceacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://defenceacademy.ac.uk/](https://www.virustotal.com/gui/url/cacda63a886ef577490760b9a9dc57dcabd7118ca90a3bbec018707aabcc37c8) *(Verdict: 0/93 malicious)*
  - [https://defenceacademy.ac.uk/](https://www.virustotal.com/gui/url/76f67dcc248fc52386e34229fc6ceaf9973655dba36e957d63794ba7a4e193a2) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [51.105.74.163](https://www.virustotal.com/gui/ip-address/51.105.74.163) *(Date: 2026-06-22)*
  - [51.140.37.241](https://www.virustotal.com/gui/ip-address/51.140.37.241) *(Date: 2026-06-22)*
  - [20.77.161.155](https://www.virustotal.com/gui/ip-address/20.77.161.155) *(Date: 2025-09-23)*
  - [96.45.83.19](https://www.virustotal.com/gui/ip-address/96.45.83.19) *(Date: 2022-01-30)*
  - [96.45.82.45](https://www.virustotal.com/gui/ip-address/96.45.82.45) *(Date: 2022-01-30)*
  - [96.45.83.128](https://www.virustotal.com/gui/ip-address/96.45.83.128) *(Date: 2022-01-30)*
  - [96.45.82.218](https://www.virustotal.com/gui/ip-address/96.45.82.218) *(Date: 2022-01-30)*
  - [193.240.172.90](https://www.virustotal.com/gui/ip-address/193.240.172.90) *(Date: 2018-06-12)*
- **Subdomains**:
  - [www.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/www.defenceacademy.ac.uk)
  - [defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/defenceacademy.ac.uk)
  - [ns2.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/ns2.defenceacademy.ac.uk)
  - [ns1.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/ns1.defenceacademy.ac.uk)
  - [ns3.defenceacademy.ac.uk](https://www.virustotal.com/gui/domain/ns3.defenceacademy.ac.uk)
---