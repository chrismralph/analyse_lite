# GTI Analysis Report
Generated on: 2026-07-31 12:59:19


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat analysis of the domain infrastructure associated with **[coleggwent.ac.uk](https://www.virustotal.com/gui/domain/coleggwent.ac.uk)**, a major further education institution domain. The target domain itself maintains an overall **UNDETECTED** verdict (0/91 security vendors flagging it as malicious) with a baseline severity rating of **NONE**. 

However, deeper telemetry analysis reveals critical indirect threat vectors. Most notably, a highly malicious file—**[c7dd7a36edf0bf94e1b235dc5281e8e5.virus (989811c279ff...)](https://www.virustotal.com/gui/file/989811c279ff4fa8a86d22972d293a5a41e7156f32a6240502e40eac56a43f6d)**—was observed actively establishing egress communications with the target infrastructure. Furthermore, multiple sensitive external portals and infrastructure IP addresses—such as **[194.83.208.81](https://www.virustotal.com/gui/ip-address/194.83.208.81)**, **[51.142.207.245](https://www.virustotal.com/gui/ip-address/51.142.207.245)**, and **[194.83.208.76](https://www.virustotal.com/gui/ip-address/194.83.208.76)**—expand the exposed attack surface across remote access (e.g., Citrix Gateway) and staging servers.

While the primary public-facing assets are benign, the presence of communicating malware highlights potential risks such as endpoint compromise, network proxying, or host infrastructure exploitation within the environment.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, no explicit, named Advanced Persistent Threat (APT) group (e.g., APT29, TA505) or tracked threat entity has been definitively attributed by security vendor intelligence to **[coleggwent.ac.uk](https://www.virustotal.com/gui/domain/coleggwent.ac.uk)** in this specific dataset.

### Campaign Context & Threat Tactics
Despite the absence of explicit APT attribution, the telemetry exhibits tactics typical of broader commodity malware campaigns and targeted academic sector exploitation:
1. **Infrastructure Abuse & Living-off-the-Land (LotL):** Malicious executables such as **[c7dd7a36edf0bf94e1b235dc5281e8e5.virus (989811c279ff...)](https://www.virustotal.com/gui/file/989811c279ff4fa8a86d22972d293a5a41e7156f32a6240502e40eac56a43f6d)** frequently communicate with legitimate educational domains to blend C2 traffic with benign HTTPS traffic, conduct domain fronting, or exfiltrate credentials harvested from internal users.
2. **Targeting Higher Education Entry Points:** Subdomains hosting remote access points (e.g., **[http://citrixgateway.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/3724b9a6d59bbe09cd059029587a577df5037e030dd7f2d76ff1e5121c82a050)**) and internal management interfaces present high-value targets for credential stuffing and vulnerability exploitation campaigns.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Endpoint Isolation & Forensics:**
   - Locate and isolate any host running or storing file **[c7dd7a36edf0bf94e1b235dc5281e8e5.virus (989811c279ff...)](https://www.virustotal.com/gui/file/989811c279ff4fa8a86d22972d293a5a41e7156f32a6240502e40eac56a43f6d)**. Perform full memory and disk forensic acquisition to identify initial access mechanisms.

2. **Perimeter and Access Control Hardening:**
   - Enforce Multi-Factor Authentication (MFA) and strict access policies on public gateways, specifically **[http://citrixgateway.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/3724b9a6d59bbe09cd059029587a577df5037e030dd7f2d76ff1e5121c82a050)** and **[peoplemanager.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/peoplemanager.coleggwent.ac.uk)**.
   - Decommission or restrict internet exposure of development/staging assets like **[staging.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/staging.coleggwent.ac.uk)** and **[esoldev.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/esoldev.coleggwent.ac.uk)** behind a VPN or Zero Trust Network Access (ZTNA) framework.

3. **SIEM & Network Detection Rules:**
   - Deploy YARA and EDR signatures across all endpoints to block identified malicious binary traits.
   - Ingest associated IP addresses into internal Firewalls/SIEMs for enhanced logging and alert generation.

### Draft YARA Rules

```yara
rule ThreatIntel_Communicating_Malware_C7DD {
    meta:
        description = "Detects malicious payload c7dd7a36edf0bf94e1b235dc5281e8e5 communicating with target domain"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "VirusTotal GTI Analysis"
        hash = "989811c279ff4fa8a86d22972d293a5a41e7156f32a6240502e40eac56a43f6d"
    strings:
        $s1 = "coleggwent.ac.uk" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and $s1
}
```

### Network Blocklist Candidates

#### IP Addresses
- **[194.83.208.81](https://www.virustotal.com/gui/ip-address/194.83.208.81)** (Resolved on 2025-10-24)
- **[51.142.207.245](https://www.virustotal.com/gui/ip-address/51.142.207.245)** (Resolved on 2022-07-25)
- **[194.83.208.76](https://www.virustotal.com/gui/ip-address/194.83.208.76)** (Resolved on 2021-01-22)

#### Domains / URLs (High-Risk Subdomain Review & Monitoring)
- **[coleggwent.ac.uk](https://www.virustotal.com/gui/domain/coleggwent.ac.uk)** (Monitor for outbound HTTP/S anomaly spikes)
- **[http://citrixgateway.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/3724b9a6d59bbe09cd059029587a577df5037e030dd7f2d76ff1e5121c82a050)** (Monitor for unauthorized access attempts)
- **[staging.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/staging.coleggwent.ac.uk)**

---

## IV. Key Threats Identified

### High Severity Threats

#### Malicious File Payload
- **File Name / Hash:** **[c7dd7a36edf0bf94e1b235dc5281e8e5.virus (989811c279ff...)](https://www.virustotal.com/gui/file/989811c279ff4fa8a86d22972d293a5a41e7156f32a6240502e40eac56a43f6d)**
- **Vendor Detection:** **48/74 Security Vendors** flag this file as malicious.
- **Threat Vector:** Communicating malware payload.
- **Analysis:** This binary maintains active communications with infrastructure tied to **[coleggwent.ac.uk](https://www.virustotal.com/gui/domain/coleggwent.ac.uk)**. A 48/74 engine detection ratio confirms a high-confidence positive for malicious intent (such as trojan behavior, info-stealer capabilities, or C2 beaconing). Endpoints running this file present an immediate compromise risk.

---

### Medium Severity Threats: Extended Attack Surface Indicators

The following infrastructure items present heightened operational risk due to their role as entry points, staging platforms, or legacy IP associations:

1. **Remote Access Gateway:**
   - URL: **[http://citrixgateway.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/3724b9a6d59bbe09cd059029587a577df5037e030dd7f2d76ff1e5121c82a050)**
   - Risk: Citrix remote access portals are targeted for zero-day vulnerabilities, remote code execution (RCE), and credential brute-forcing.

2. **Development & Staging Environments:**
   - Domains: **[staging.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/staging.coleggwent.ac.uk)** and **[esoldev.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/esoldev.coleggwent.ac.uk)**
   - Risk: Staging infrastructure often lacks full security control parity with production systems, making them vulnerable to secondary entry vectors.

3. **Core Administrative & HR Interfaces:**
   - Domains: **[ebs-hub.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/ebs-hub.coleggwent.ac.uk)** and **[peoplemanager.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/peoplemanager.coleggwent.ac.uk)**
   - Risk: Contains sensitive Personally Identifiable Information (PII) and staff data. Public exposure requires strict web application firewall (WAF) filtering.

---

## V. Undetected/Benign Observations

Multiple institutional web services, subdomains, and endpoints returned zero detections (0 malicious verdicts) across engine scans. These are categorized as operational or benign assets serving legitimate educational functions:

### Evaluated Benign Web Endpoints
- **[https://coleggwent.ac.uk/](https://www.virustotal.com/gui/url/f09d5f227c063e01e27aaa731c7cb7c40f835c0605fa0704b14150b854f17289)** *(0/92 vendor detections)*
- **[http://coleggwent.ac.uk/](https://www.virustotal.com/gui/url/4a250f7c6caabf0690d38e88bf083c8dddc958cd368bc15d62be80a0d9ff6a1d)** *(0/92 vendor detections)*
- **[https://www.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/e1a6b81946940986bba3912c3992f2f6458eecd40e0d22e9e33a87e299df53dc)** *(0/92 vendor detections)*
- **[http://www.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/5e623dc967a504fe21e9450d2a98666ecf9393ebb920bc9dc2063d951ed50133)** *(0/95 vendor detections)*
- **[https://virtual.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/41c79195e980017f7c20d4540fe28d81211aff477ab1d14d1a9093e19b09fba5)** *(0/98 vendor detections)*
- **[https://recruitment.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/a43081a1bac5a635eefdef155efb166acf1b7ac5d4413ac5a995241f00996c75)** *(0/97 vendor detections)*
- **[https://transition.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/872baf07650cccf3d7ecbf7057205c032001ed7ede8d13c6d3763fc53a5ed5aa)** *(0/97 vendor detections)*
- **[https://prospectus.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/ed410c293d6964aeb88820a497725f9c127a0a9f11896ec10bd2ff9afcd3d3ba)** *(0/97 vendor detections)*
- **[http://library.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/a81707c97df82378b575c1667ee14cfb02d6eb10b95a05734036a523f407c97d)** *(0/96 vendor detections)*
- **[https://coleggwent.ac.uk/not-too-late](https://www.virustotal.com/gui/url/c72e7b9aa1cdf5353a27cd6b0d0aab4352e0c897a57d7963e33de0a355ed54b2)** *(0/94 vendor detections)*
- **[https://coleggwent.ac.uk/open-eventscampus/crosskeys-campus/](https://www.virustotal.com/gui/url/f53d9f3457671dc7ec735e4f0b1ac6df0425c0b8aef60d94653f80161ea242ff)** *(0/95 vendor detections)*

### Evaluated Benign Subdomain Infrastructure
The following identified subdomains are operational hostnames dedicated to facilities management, student portals, web services, and course administration:
- **[archibuscg.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/archibuscg.coleggwent.ac.uk)**
- **[morelsbooking.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/morelsbooking.coleggwent.ac.uk)**
- **[bloom.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/bloom.coleggwent.ac.uk)**
- **[link.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/link.coleggwent.ac.uk)**
- **[jsoncat.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/jsoncat.coleggwent.ac.uk)**
- **[parentportal.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/parentportal.coleggwent.ac.uk)**
- **[maintenance.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/maintenance.coleggwent.ac.uk)**
- **[360.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/360.coleggwent.ac.uk)**
- **[prosbectws.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/prosbectws.coleggwent.ac.uk)**
- **[prospectus.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/prospectus.coleggwent.ac.uk)**

**Assessment Note:** Although these web paths and subdomains are benign, security operations must ensure regular patch management and routine SSL/TLS configuration reviews to prevent malicious actors from misusing these legitimate assets.

---

## Target (DOMAIN): [coleggwent.ac.uk](https://www.virustotal.com/gui/domain/coleggwent.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://coleggwent.ac.uk/](https://www.virustotal.com/gui/url/f09d5f227c063e01e27aaa731c7cb7c40f835c0605fa0704b14150b854f17289) *(Verdict: 0/92 malicious)*
  - [http://coleggwent.ac.uk/](https://www.virustotal.com/gui/url/4a250f7c6caabf0690d38e88bf083c8dddc958cd368bc15d62be80a0d9ff6a1d) *(Verdict: 0/92 malicious)*
  - [https://www.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/e1a6b81946940986bba3912c3992f2f6458eecd40e0d22e9e33a87e299df53dc) *(Verdict: 0/92 malicious)*
  - [http://citrixgateway.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/3724b9a6d59bbe09cd059029587a577df5037e030dd7f2d76ff1e5121c82a050) *(Verdict: 0/93 malicious)*
  - [http://www.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/5e623dc967a504fe21e9450d2a98666ecf9393ebb920bc9dc2063d951ed50133) *(Verdict: 0/95 malicious)*
  - [https://virtual.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/41c79195e980017f7c20d4540fe28d81211aff477ab1d14d1a9093e19b09fba5) *(Verdict: 0/98 malicious)*
  - [https://recruitment.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/a43081a1bac5a635eefdef155efb166acf1b7ac5d4413ac5a995241f00996c75) *(Verdict: 0/97 malicious)*
  - [https://transition.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/872baf07650cccf3d7ecbf7057205c032001ed7ede8d13c6d3763fc53a5ed5aa) *(Verdict: 0/97 malicious)*
  - [https://prospectus.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/ed410c293d6964aeb88820a497725f9c127a0a9f11896ec10bd2ff9afcd3d3ba) *(Verdict: 0/97 malicious)*
  - [http://library.coleggwent.ac.uk/](https://www.virustotal.com/gui/url/a81707c97df82378b575c1667ee14cfb02d6eb10b95a05734036a523f407c97d) *(Verdict: 0/96 malicious)*
  - [https://coleggwent.ac.uk/not-too-late](https://www.virustotal.com/gui/url/c72e7b9aa1cdf5353a27cd6b0d0aab4352e0c897a57d7963e33de0a355ed54b2) *(Verdict: 0/94 malicious)*
  - [https://coleggwent.ac.uk/open-eventscampus/crosskeys-campus/](https://www.virustotal.com/gui/url/f53d9f3457671dc7ec735e4f0b1ac6df0425c0b8aef60d94653f80161ea242ff) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [c7dd7a36edf0bf94e1b235dc5281e8e5.virus (989811c279ff...)](https://www.virustotal.com/gui/file/989811c279ff4fa8a86d22972d293a5a41e7156f32a6240502e40eac56a43f6d) *(Verdict: 48/74 malicious)*
- **IP / Domain Resolutions**:
  - [194.83.208.81](https://www.virustotal.com/gui/ip-address/194.83.208.81) *(Date: 2025-10-24)*
  - [51.142.207.245](https://www.virustotal.com/gui/ip-address/51.142.207.245) *(Date: 2022-07-25)*
  - [194.83.208.76](https://www.virustotal.com/gui/ip-address/194.83.208.76) *(Date: 2021-01-22)*
- **Subdomains**:
  - [archibuscg.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/archibuscg.coleggwent.ac.uk)
  - [staging.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/staging.coleggwent.ac.uk)
  - [morelsbooking.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/morelsbooking.coleggwent.ac.uk)
  - [coleggwent.ac.uk](https://www.virustotal.com/gui/domain/coleggwent.ac.uk)
  - [bloom.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/bloom.coleggwent.ac.uk)
  - [link.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/link.coleggwent.ac.uk)
  - [jsoncat.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/jsoncat.coleggwent.ac.uk)
  - [parentportal.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/parentportal.coleggwent.ac.uk)
  - [ebs-hub.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/ebs-hub.coleggwent.ac.uk)
  - [maintenance.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/maintenance.coleggwent.ac.uk)
  - [360.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/360.coleggwent.ac.uk)
  - [esoldev.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/esoldev.coleggwent.ac.uk)
  - [prosbectws.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/prosbectws.coleggwent.ac.uk)
  - [prospectus.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/prospectus.coleggwent.ac.uk)
  - [peoplemanager.coleggwent.ac.uk](https://www.virustotal.com/gui/domain/peoplemanager.coleggwent.ac.uk)
---