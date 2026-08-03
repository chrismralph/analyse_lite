# GTI Analysis Report
Generated on: 2026-07-31 12:52:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Domain Security Analysis

## I. Executive Summary

This report provides a comprehensive threat intelligence evaluation of two UK higher education domain environments: [bam.ac.uk](https://www.virustotal.com/gui/domain/bam.ac.uk) (British Academy of Management) and [gimsig.ac.uk](https://www.virustotal.com/gui/domain/gimsig.ac.uk). Based on telemetry compiled on July 31, 2026, both targets evaluated return a **0/91 Clean / Undetected** verdict across security vendors, establishing a **NONE** severity rating for direct malicious indicators.

Despite the absence of active malware flags, an analysis of the associated infrastructure reveals key attack surface indicators common in academic settings. Notably, exposure of legacy access endpoints—such as Outlook Web App ([owa.bam.ac.uk](https://www.virustotal.com/gui/domain/owa.bam.ac.uk)), FTP servers ([ftp.bam.ac.uk](https://www.virustotal.com/gui/domain/ftp.bam.ac.uk)), and legacy subdomains ([old.bam.ac.uk](https://www.virustotal.com/gui/domain/old.bam.ac.uk))—presents potential vector exposure for credential harvesting and initial access. Furthermore, hosted legacy office assets (e.g., [http://gimsig.ac.uk/Workshop/HBOS%20Julie%20Harris-Burland.ppt](https://www.virustotal.com/gui/url/62d4801bf371bb3a941dd317badd88c92a5788a4f0e141419638760f5942f100)) represent soft targets for document-borne vector exploitation if left unmonitored.

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, there is **no direct vendor attribution** linking [bam.ac.uk](https://www.virustotal.com/gui/domain/bam.ac.uk) or [gimsig.ac.uk](https://www.virustotal.com/gui/domain/gimsig.ac.uk) to active Advanced Persistent Threat (APT) groups or cybercrime actors. 

### Campaign Context
While no active campaign signatures were identified in this dataset, academic domains (`.ac.uk`) are systematically targeted by threat actors (e.g., state-sponsored cyber espionage groups and ransomware affiliates) utilizing:
1. **Spear-Phishing & Credential Access**: Targeting webmail portals like [mail.bam.ac.uk](https://www.virustotal.com/gui/domain/mail.bam.ac.uk) and [owa.bam.ac.uk](https://www.virustotal.com/gui/domain/owa.bam.ac.uk) to bypass MFA or leverage stolen institutional credentials.
2. **Subdomain Hijacking / Shadow IT**: Leveraging unmaintained subdomains such as [old.bam.ac.uk](https://www.virustotal.com/gui/domain/old.bam.ac.uk) or secondary project spaces like [wsuww.bam.ac.uk](https://www.virustotal.com/gui/domain/wsuww.bam.ac.uk).
3. **Legacy Document Exploitation**: Staging malicious OLE objects inside older legacy formats (`.ppt`, `.doc`) hosted on institutional web servers like [gimsig.ac.uk](https://www.virustotal.com/gui/domain/gimsig.ac.uk).

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Attack Surface Management (ASM)**: Audit and decommission deprecated endpoints including [old.bam.ac.uk](https://www.virustotal.com/gui/domain/old.bam.ac.uk) and legacy FTP servers like [ftp.bam.ac.uk](https://www.virustotal.com/gui/domain/ftp.bam.ac.uk).
2. **Access Control & Identity**: Enforce Modern Authentication with strict Multi-Factor Authentication (MFA) on Exchange/OWA interfaces such as [owa.bam.ac.uk](https://www.virustotal.com/gui/domain/owa.bam.ac.uk) and mail routing interfaces like [mail.bam.ac.uk](https://www.virustotal.com/gui/domain/mail.bam.ac.uk).
3. **Asset & Content Hygiene**: Inspect static presentation resources stored on [gimsig.ac.uk](https://www.virustotal.com/gui/domain/gimsig.ac.uk) (such as [http://gimsig.ac.uk/Workshop/HBOS%20Julie%20Harris-Burland.ppt](https://www.virustotal.com/gui/url/62d4801bf371bb3a941dd317badd88c92a5788a4f0e141419638760f5942f100)) to confirm no legacy VBA macros or embedded OLE objects exist.

### Proactive Detection Rules (YARA)
To proactively detect potential malicious macro-enabled or weaponized legacy Office documents (`.ppt` files) that could be staged within academic web assets, the following YARA detection rule is deployed:

```yara
rule ThreatIntel_Academic_Legacy_PPT_Macro_Detection {
    meta:
        description = "Detects legacy OLE PowerPoint files containing suspicious VBA streams or embedded executable payloads"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $vba_project = "_VBA_PROJECT" ascii wide
        $vba_macro = "VBA" ascii wide
        $suspicious_exec = "Shell" ascii wide nocase
        $suspicious_ps = "powershell" ascii wide nocase
    condition:
        $ole_header at 0 and any of ($vba_project, $vba_macro) and any of ($suspicious_exec, $suspicious_ps)
}
```

### Network Monitoring & Infrastructure Candidates
While no active malicious verdicts were recorded, monitoring network communication directed at associated IPs and subdomains is recommended for anomaly detection.

#### Domain Candidates
* Primary Domains: [bam.ac.uk](https://www.virustotal.com/gui/domain/bam.ac.uk), [gimsig.ac.uk](https://www.virustotal.com/gui/domain/gimsig.ac.uk)
* Subdomains: [ftp.bam.ac.uk](https://www.virustotal.com/gui/domain/ftp.bam.ac.uk), [old.bam.ac.uk](https://www.virustotal.com/gui/domain/old.bam.ac.uk), [m.bam.ac.uk](https://www.virustotal.com/gui/domain/m.bam.ac.uk), [mail.bam.ac.uk](https://www.virustotal.com/gui/domain/mail.bam.ac.uk), [owa.bam.ac.uk](https://www.virustotal.com/gui/domain/owa.bam.ac.uk), [wsuww.bam.ac.uk](https://www.virustotal.com/gui/domain/wsuww.bam.ac.uk), [conference.bam.ac.uk](https://www.virustotal.com/gui/domain/conference.bam.ac.uk), [www.bam.ac.uk](https://www.virustotal.com/gui/domain/www.bam.ac.uk), [www.gimsig.ac.uk](https://www.virustotal.com/gui/domain/www.gimsig.ac.uk)

#### IP Address Candidates (Historical & Cloud Infrastructure)
* Cloudflare CDN Nodes: [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1), [104.21.66.200](https://www.virustotal.com/gui/ip-address/104.21.66.200), [172.67.207.59](https://www.virustotal.com/gui/ip-address/172.67.207.59), [104.24.126.70](https://www.virustotal.com/gui/ip-address/104.24.126.70), [104.24.127.70](https://www.virustotal.com/gui/ip-address/104.24.127.70), [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11), [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)
* Dedicated Hosting Nodes: [78.129.132.2](https://www.virustotal.com/gui/ip-address/78.129.132.2), [212.110.173.142](https://www.virustotal.com/gui/ip-address/212.110.173.142), [213.138.111.209](https://www.virustotal.com/gui/ip-address/213.138.111.209), [139.153.14.1](https://www.virustotal.com/gui/ip-address/139.153.14.1), [139.153.12.163](https://www.virustotal.com/gui/ip-address/139.153.12.163)

## IV. Key Threats Identified

### Critical / High / Medium / Low Severity Breakdown

| Risk Level | Threat Indicator / Asset | Threat Description | Assessment |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None Identified | No malicious payloads or active C2 servers observed. | 0 Vendor Flags |
| **HIGH** | None Identified | No exploit activity or active phishing campaigns detected. | 0 Vendor Flags |
| **MEDIUM** | [owa.bam.ac.uk](https://www.virustotal.com/gui/domain/owa.bam.ac.uk), [mail.bam.ac.uk](https://www.virustotal.com/gui/domain/mail.bam.ac.uk) | Exposed remote authentication web services susceptible to brute-forcing. | Exposure Vector |
| **LOW** | [ftp.bam.ac.uk](https://www.virustotal.com/gui/domain/ftp.bam.ac.uk), [old.bam.ac.uk](https://www.virustotal.com/gui/domain/old.bam.ac.uk) | Legacy services and outdated subdomains increasing overall attack surface. | Exposure Vector |

## V. Undetected/Benign Observations

### Evaluation of Undetected Targets
Both primary organizational domains show clean reputation metrics across vendor scans:

1. **[bam.ac.uk](https://www.virustotal.com/gui/domain/bam.ac.uk)**
   * **Status**: Clean (0/91 security vendors).
   * **URL Observations**: Standard web routing across variants including [http://bam.ac.uk/](https://www.virustotal.com/gui/url/7a22ca7baee2af41e31363b10b776f41ca0701e8b48c07d94e2324a19da8723a), [https://www.bam.ac.uk/](https://www.virustotal.com/gui/url/5495988aa7ce83c104060517c074983b9ef173f3e74d4dd1d582c505b25e7aa1), [http://www.bam.ac.uk/](https://www.virustotal.com/gui/url/46d1e6493aceb3196569e1885da943a411984dfacb34405313ce33ee9aa1d6ea), and [https://bam.ac.uk/](https://www.virustotal.com/gui/url/b10a5f9935bf10ccf0045cef40ccb5737b31d5cc859ca98df41f1dcdc2d36462). All returned 0 vendor detections.
   * **Subdomain Infrastructure**: Includes primary portal [www.bam.ac.uk](https://www.virustotal.com/gui/domain/www.bam.ac.uk), event site [conference.bam.ac.uk](https://www.virustotal.com/gui/domain/conference.bam.ac.uk), mobile site [m.bam.ac.uk](https://www.virustotal.com/gui/domain/m.bam.ac.uk), mail host [mail.bam.ac.uk](https://www.virustotal.com/gui/domain/mail.bam.ac.uk), webmail service [owa.bam.ac.uk](https://www.virustotal.com/gui/domain/owa.bam.ac.uk), legacy hosting host [old.bam.ac.uk](https://www.virustotal.com/gui/domain/old.bam.ac.uk), file transfer server [ftp.bam.ac.uk](https://www.virustotal.com/gui/domain/ftp.bam.ac.uk), and specialized host [wsuww.bam.ac.uk](https://www.virustotal.com/gui/domain/wsuww.bam.ac.uk).
   * **Infrastructure Resolution**: Transitioned over time through various IP providers. Current resolutions reflect Cloudflare protection via [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) and [104.21.66.200](https://www.virustotal.com/gui/ip-address/104.21.66.200). Historical records include [172.67.207.59](https://www.virustotal.com/gui/ip-address/172.67.207.59), [104.24.126.70](https://www.virustotal.com/gui/ip-address/104.24.126.70), [104.24.127.70](https://www.virustotal.com/gui/ip-address/104.24.127.70), [78.129.132.2](https://www.virustotal.com/gui/ip-address/78.129.132.2), [212.110.173.142](https://www.virustotal.com/gui/ip-address/212.110.173.142), and [213.138.111.209](https://www.virustotal.com/gui/ip-address/213.138.111.209).

2. **[gimsig.ac.uk](https://www.virustotal.com/gui/domain/gimsig.ac.uk)**
   * **Status**: Clean (0/91 security vendors).
   * **Subdomains & Hosted Content**: Hosts [www.gimsig.ac.uk](https://www.virustotal.com/gui/domain/www.gimsig.ac.uk) and static workshop presentation resources such as [http://gimsig.ac.uk/Workshop/HBOS%20Julie%20Harris-Burland.ppt](https://www.virustotal.com/gui/url/62d4801bf371bb3a941dd317badd88c92a5788a4f0e141419638760f5942f100) (0/91 malicious verdict).
   * **Infrastructure Resolution**: Hosted behind Cloudflare edge nodes [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) and [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10). Historical IP resolutions resolve to university hosting infrastructure [139.153.14.1](https://www.virustotal.com/gui/ip-address/139.153.14.1) and [139.153.12.163](https://www.virustotal.com/gui/ip-address/139.153.12.163).

---

## Target (DOMAIN): [bam.ac.uk](https://www.virustotal.com/gui/domain/bam.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bam.ac.uk/](https://www.virustotal.com/gui/url/7a22ca7baee2af41e31363b10b776f41ca0701e8b48c07d94e2324a19da8723a) *(Verdict: 0/92 malicious)*
  - [https://www.bam.ac.uk/](https://www.virustotal.com/gui/url/5495988aa7ce83c104060517c074983b9ef173f3e74d4dd1d582c505b25e7aa1) *(Verdict: 0/93 malicious)*
  - [http://www.bam.ac.uk/](https://www.virustotal.com/gui/url/46d1e6493aceb3196569e1885da943a411984dfacb34405313ce33ee9aa1d6ea) *(Verdict: 0/94 malicious)*
  - [https://bam.ac.uk/](https://www.virustotal.com/gui/url/b10a5f9935bf10ccf0045cef40ccb5737b31d5cc859ca98df41f1dcdc2d36462) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) *(Date: 2022-10-02)*
  - [104.21.66.200](https://www.virustotal.com/gui/ip-address/104.21.66.200) *(Date: 2021-02-06)*
  - [172.67.207.59](https://www.virustotal.com/gui/ip-address/172.67.207.59) *(Date: 2020-12-08)*
  - [104.24.126.70](https://www.virustotal.com/gui/ip-address/104.24.126.70) *(Date: 2020-12-08)*
  - [104.24.127.70](https://www.virustotal.com/gui/ip-address/104.24.127.70) *(Date: 2020-12-08)*
  - [78.129.132.2](https://www.virustotal.com/gui/ip-address/78.129.132.2) *(Date: 2020-08-05)*
  - [212.110.173.142](https://www.virustotal.com/gui/ip-address/212.110.173.142) *(Date: 2019-08-22)*
  - [213.138.111.209](https://www.virustotal.com/gui/ip-address/213.138.111.209) *(Date: 2018-11-20)*
- **Subdomains**:
  - [bam.ac.uk](https://www.virustotal.com/gui/domain/bam.ac.uk)
  - [ftp.bam.ac.uk](https://www.virustotal.com/gui/domain/ftp.bam.ac.uk)
  - [old.bam.ac.uk](https://www.virustotal.com/gui/domain/old.bam.ac.uk)
  - [m.bam.ac.uk](https://www.virustotal.com/gui/domain/m.bam.ac.uk)
  - [mail.bam.ac.uk](https://www.virustotal.com/gui/domain/mail.bam.ac.uk)
  - [owa.bam.ac.uk](https://www.virustotal.com/gui/domain/owa.bam.ac.uk)
  - [wsuww.bam.ac.uk](https://www.virustotal.com/gui/domain/wsuww.bam.ac.uk)
  - [conference.bam.ac.uk](https://www.virustotal.com/gui/domain/conference.bam.ac.uk)
  - [www.bam.ac.uk](https://www.virustotal.com/gui/domain/www.bam.ac.uk)
---
## Target (DOMAIN): [gimsig.ac.uk](https://www.virustotal.com/gui/domain/gimsig.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gimsig.ac.uk/Workshop/HBOS%20Julie%20Harris-Burland.ppt](https://www.virustotal.com/gui/url/62d4801bf371bb3a941dd317badd88c92a5788a4f0e141419638760f5942f100) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2024-10-04)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2024-10-04)*
  - [139.153.14.1](https://www.virustotal.com/gui/ip-address/139.153.14.1) *(Date: 2019-12-02)*
  - [139.153.12.163](https://www.virustotal.com/gui/ip-address/139.153.12.163) *(Date: 2019-02-04)*
- **Subdomains**:
  - [www.gimsig.ac.uk](https://www.virustotal.com/gui/domain/www.gimsig.ac.uk)
---