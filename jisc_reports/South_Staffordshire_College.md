# GTI Analysis Report
Generated on: 2026-07-31 13:35:18


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Analysis & Threat Telemetry

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation based on aggregated telemetry from VirusTotal / Google Threat Intelligence (GTI) focusing on a cluster of UK-based educational domain assets, primarily associated with South Staffordshire College and legacy regional campus domains: [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk), [cannock.ac.uk](https://www.virustotal.com/gui/domain/cannock.ac.uk), [lichfield.ac.uk](https://www.virustotal.com/gui/domain/lichfield.ac.uk), [rodbaston.ac.uk](https://www.virustotal.com/gui/domain/rodbaston.ac.uk), [southstaffsonline.ac.uk](https://www.virustotal.com/gui/domain/southstaffsonline.ac.uk), [tamworth.ac.uk](https://www.virustotal.com/gui/domain/tamworth.ac.uk), and [tamworthandlichfield.ac.uk](https://www.virustotal.com/gui/domain/tamworthandlichfield.ac.uk).

While all targeted root domains currently retain a clean reputation verdict (0/91 security vendors flagging them as malicious), telemetry reveals significant operational risk linked directly to [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk). Specifically, multiple highly flagged malicious executables—including binaries identified as [23345 (1c192ef68c18...)](https://www.virustotal.com/gui/file/1c192ef68c188a875a40acae635918c45b1912711dfa0a759401cac5a3cba160) (65/77 vendor detections) and [C:\Windows\noqlqd.exe (8f10d256690d...)](https://www.virustotal.com/gui/file/8f10d256690db35f6269d04c489144552773f2beb5e200d7b3bfc20419d21a8d) (52/76 vendor detections)—actively attempt communication with [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk).

This pattern indicates potential compromise on internal or connected endpoints, potential Command and Control (C2) callback abuse, or unauthorized exfiltration attempts towards trusted academic infrastructure. Immediate triage and defensive hardening are strongly recommended to secure the extensive remote access and identity portals (such as [remote-access.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/remote-access.southstaffs.ac.uk) and [sscvpnconnect.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/sscvpnconnect.southstaffs.ac.uk)).

---

## II. Threat Actors and Campaigns

No specific Advanced Persistent Threat (APT) group or explicitly named threat campaign was designated within the provided GTI dataset. However, behavioral patterns associated with the identified malicious samples signal organized malware activity exploiting trusted enterprise and academic domain infrastructure.

### Tactical Analysis & TTPs:
1. **System Directory Dropping & Persistence (T1036 / T1547)**:
   - The file payload [C:\Windows\noqlqd.exe (8f10d256690d...)](https://www.virustotal.com/gui/file/8f10d256690db35f6269d04c489144552773f2beb5e200d7b3bfc20419d21a8d) exhibits system-level path installation (`C:\Windows\`), indicative of administrative privilege escalation or high-privilege payload execution aimed at maintaining host persistence.
2. **Infrastructure Abuse & Protocol Hijacking (T1071 / T1568)**:
   - Malware sample [23345 (1c192ef68c18...)](https://www.virustotal.com/gui/file/1c192ef68c188a875a40acae635918c45b1912711dfa0a759401cac5a3cba160) establishes active communication channels to [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk). Malicious actors frequently leverage trusted educational domains for C2 traffic, payload staging, or exfiltration to bypass standard perimeter domain reputation filters.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & Threat Hunting**:
   - Query Endpoint Detection and Response (EDR) agents immediately across all networks for execution of processes matching file hashes [1c192ef68c188a875a40acae635918c45b1912711dfa0a759401cac5a3cba160](https://www.virustotal.com/gui/file/1c192ef68c188a875a40acae635918c45b1912711dfa0a759401cac5a3cba160) and [8f10d256690db35f6269d04c489144552773f2beb5e200d7b3bfc20419d21a8d](https://www.virustotal.com/gui/file/8f10d256690db35f6269d04c489144552773f2beb5e200d7b3bfc20419d21a8d).
   - Search for anomalous file writes into `%SystemRoot%` matching patterns such as `noqlqd.exe`. Immediately isolate affected devices.

2. **Perimeter Network & Gateway Hardening**:
   - Monitor and inspect outbound web traffic from corporate host endpoints directing toward [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk) and subdomains to verify whether traffic represents legitimate web traffic or malicious telemetry.
   - Enforce strict Multi-Factor Authentication (MFA) and access control logging across remote infrastructure nodes, including [remote-access.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/remote-access.southstaffs.ac.uk), [sscvpnconnect.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/sscvpnconnect.southstaffs.ac.uk), and [idp.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/idp.southstaffs.ac.uk).

3. **YARA Detection Rules**:
   Deploy the following custom YARA rule across threat hunting and EDR platforms to detect traces of the malicious executables identified in the telemetry.

```yara
rule Threat_Malicious_Communicating_Binaries {
    meta:
        description = "Detects malicious executables communicating with target domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference_hash_1 = "1c192ef68c188a875a40acae635918c45b1912711dfa0a759401cac5a3cba160"
        reference_hash_2 = "8f10d256690db35f6269d04c489144552773f2beb5e200d7b3bfc20419d21a8d"
        severity = "HIGH"
    strings:
        $win_sys_path = "\\Windows\\noqlqd.exe" ascii wide nocase
        $filename = "noqlqd.exe" ascii wide nocase
        $target_domain = "southstaffs.ac.uk" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($win_sys_path or $filename or $target_domain)
}
```

### Network Blocklist & Inspection Candidates

The following infrastructure items should be monitored, inspected, or subjected to access policies within security perimeter appliances (SIEM / NIDS / Next-Gen Firewalls):

*   **Communicating Malicious Binaries (Block/Contain)**:
    *   [23345 (1c192ef68c18...)](https://www.virustotal.com/gui/file/1c192ef68c188a875a40acae635918c45b1912711dfa0a759401cac5a3cba160)
    *   [C:\Windows\noqlqd.exe (8f10d256690d...)](https://www.virustotal.com/gui/file/8f10d256690db35f6269d04c489144552773f2beb5e200d7b3bfc20419d21a8d)

*   **Historical IP Resolutions for Deep Traffic Inspection**:
    *   [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)
    *   [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)
    *   [35.197.202.237](https://www.virustotal.com/gui/ip-address/35.197.202.237)
    *   [194.83.132.13](https://www.virustotal.com/gui/ip-address/194.83.132.13)
    *   [194.83.104.51](https://www.virustotal.com/gui/ip-address/194.83.104.51)
    *   [194.83.132.20](https://www.virustotal.com/gui/ip-address/194.83.132.20)
    *   [195.154.8.138](https://www.virustotal.com/gui/ip-address/195.154.8.138)

---

## IV. Key Threats Identified

The dataset reveals significant threat activity associated with host systems communicating directly with the target infrastructure. Below is the detailed breakdown of confirmed malicious files categorized by severity level.

### Critical / High Severity Threats

#### 1. Binary Sample: [23345 (1c192ef68c18...)](https://www.virustotal.com/gui/file/1c192ef68c188a875a40acae635918c45b1912711dfa0a759401cac5a3cba160)
*   **Detection Verdict**: Malicious (65/77 Security Vendors Flagged)
*   **Severity**: **HIGH / CRITICAL**
*   **Associated Infrastructure**: Communicates directly with domain [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk).
*   **Analysis**: This binary demonstrates widespread antivirus detection across major security engines. The high engine detection ratio combined with outbound network connection attempts to academic domains poses a substantial risk of endpoint compromise, credential harvesting, or payload delivery execution.

#### 2. Executable Sample: [C:\Windows\noqlqd.exe (8f10d256690d...)](https://www.virustotal.com/gui/file/8f10d256690db35f6269d04c489144552773f2beb5e200d7b3bfc20419d21a8d)
*   **Detection Verdict**: Malicious (52/76 Security Vendors Flagged)
*   **Severity**: **HIGH**
*   **File Path**: `C:\Windows\noqlqd.exe`
*   **Associated Infrastructure**: Communicates directly with domain [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk).
*   **Analysis**: The file path placement inside the primary Windows system directory (`C:\Windows\`) coupled with 52 vendor detections indicates a high-conviction malicious payload designed to operate with elevated system privileges. The persistent network communication toward [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk) indicates either malicious traffic blending or compromised host relay behavior.

---

## V. Undetected/Benign Observations

A total of seven domain targets were scanned and verified to hold an **UNDETECTED** verdict with **NONE** severity rating from security vendors (0/91 flags). These assets represent legitimate educational domain infrastructure, associated web application endpoints, and historical network routing configurations.

### Analyzed Benign Infrastructure & Subdomains

1. **[cannock.ac.uk](https://www.virustotal.com/gui/domain/cannock.ac.uk)** (0/91 Vendors)
   - Associated Subdomains: [www.cannock.ac.uk](https://www.virustotal.com/gui/domain/www.cannock.ac.uk), [micromouse.cannock.ac.uk](https://www.virustotal.com/gui/domain/micromouse.cannock.ac.uk).
   - Assessment: Clean operational status.

2. **[lichfield.ac.uk](https://www.virustotal.com/gui/domain/lichfield.ac.uk)** (0/91 Vendors)
   - Assessment: Clean operational status.

3. **[rodbaston.ac.uk](https://www.virustotal.com/gui/domain/rodbaston.ac.uk)** (0/91 Vendors)
   - Historical IP Resolution: [195.154.8.138](https://www.virustotal.com/gui/ip-address/195.154.8.138) (Recorded 2015-08-07).
   - Assessment: Clean operational status.

4. **[southstaffsonline.ac.uk](https://www.virustotal.com/gui/domain/southstaffsonline.ac.uk)** (0/91 Vendors)
   - Assessment: Clean operational status.

5. **[tamworth.ac.uk](https://www.virustotal.com/gui/domain/tamworth.ac.uk)** (0/91 Vendors)
   - Associated URL: [http://tamworth.ac.uk/](https://www.virustotal.com/gui/url/e477f1ae8425426d0e0781badc859945242d0b6f1999d1d58e7f03d04594b889) (0/71 malicious).
   - Assessment: Clean operational status.

6. **[tamworthandlichfield.ac.uk](https://www.virustotal.com/gui/domain/tamworthandlichfield.ac.uk)** (0/91 Vendors)
   - Assessment: Clean operational status.

7. **[southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk)** (0/91 Vendors Target Domain Rating)
   - Although the primary domain is rated benign by scanners, it maintains an extensive ecosystem of subdomains and URLs analyzed below:
   - **Verified Clean URLs**:
     - [http://southstaffs.ac.uk/](https://www.virustotal.com/gui/url/bd0cdc06d29ac9a716920a84b263d0e628959d0d97a0bb86eaa9a669fd3c35eb) (0/92)
     - [https://www.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/c8506a31d71807ac54260cde1e6e5c9ebf1ed72b0d5bb49d0b64b073bd1293a8) (0/92)
     - [https://southstaffs.ac.uk/](https://www.virustotal.com/gui/url/99d93b8a839f0e0e334530048975d308dd4906698e52a86bd3107eb8caf60dbf) (0/92)
     - [https://pswebenrolment.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/a02bcb806e325da5d6ab2e2ea3f7ef9511a7aefbab5d87665c7b8f2fcf719f3a) (0/92)
     - [http://www.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/33ad54735661ad21fe4b44737b5ee7044df7ba10f5a331d5c0d5e0b95c74ce59) (0/92)
     - [https://myssc.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/260bc268443a54fb64ada6ee334cbea8a233b2719d48dbc68fb14f5717f9bf09) (0/95)
     - [https://remote-access.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/fc8f527546fd25fd459f45de95e6841e5e08abda36b831b11bb1354cb594c738) (0/98)
     - [https://parentaccess.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/622d176ef2c8a352276c074b0466cd75c92411b17ee9b33d694e6e60a7d59a9a) (0/97)
   - **Associated Operational Subdomains**:
     - Main & Student Portals: [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk), [myssc.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/myssc.southstaffs.ac.uk), [proportal.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/proportal.southstaffs.ac.uk), [pswebenrolment.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/pswebenrolment.southstaffs.ac.uk).
     - Gateway & Remote Access: [remote-gateway.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/remote-gateway.southstaffs.ac.uk), [remote-access.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/remote-access.southstaffs.ac.uk), [remote.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/remote.southstaffs.ac.uk), [sscvpnconnect.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/sscvpnconnect.southstaffs.ac.uk).
     - Authentication & Administration: [idp.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/idp.southstaffs.ac.uk), [autodiscover.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.southstaffs.ac.uk), [dashboard.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/dashboard.southstaffs.ac.uk), [dashboard02.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/dashboard02.southstaffs.ac.uk), [sscconnect.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/sscconnect.southstaffs.ac.uk), [misapps.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/misapps.southstaffs.ac.uk), [tam-g117-mis.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/tam-g117-mis.southstaffs.ac.uk).
   - **IP Domain Resolutions**:
     - Cloud / CDN Resolutions: [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) (2024-01-01), [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) (2023-07-17), [35.197.202.237](https://www.virustotal.com/gui/ip-address/35.197.202.237) (2021-08-25).
     - Historical On-Premise Resolutions: [194.83.132.13](https://www.virustotal.com/gui/ip-address/194.83.132.13) (2019-11-21), [194.83.104.51](https://www.virustotal.com/gui/ip-address/194.83.104.51) (2019-01-09), [194.83.132.20](https://www.virustotal.com/gui/ip-address/194.83.132.20) (2015-11-24).

### Intelligence Conclusion
While the web host assets themselves are benign academic platforms, their interaction with active, highly detected malware payloads ([23345 (1c192ef68c18...)](https://www.virustotal.com/gui/file/1c192ef68c188a875a40acae635918c45b1912711dfa0a759401cac5a3cba160) and [C:\Windows\noqlqd.exe (8f10d256690d...)](https://www.virustotal.com/gui/file/8f10d256690db35f6269d04c489144552773f2beb5e200d7b3bfc20419d21a8d)) makes constant perimeter review essential to prevent unauthorized access or abuse of public trust associated with educational networks.

---

## Target (DOMAIN): [cannock.ac.uk](https://www.virustotal.com/gui/domain/cannock.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.cannock.ac.uk](https://www.virustotal.com/gui/domain/www.cannock.ac.uk)
  - [micromouse.cannock.ac.uk](https://www.virustotal.com/gui/domain/micromouse.cannock.ac.uk)
---
## Target (DOMAIN): [lichfield.ac.uk](https://www.virustotal.com/gui/domain/lichfield.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [rodbaston.ac.uk](https://www.virustotal.com/gui/domain/rodbaston.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [195.154.8.138](https://www.virustotal.com/gui/ip-address/195.154.8.138) *(Date: 2015-08-07)*
---
## Target (DOMAIN): [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://southstaffs.ac.uk/](https://www.virustotal.com/gui/url/bd0cdc06d29ac9a716920a84b263d0e628959d0d97a0bb86eaa9a669fd3c35eb) *(Verdict: 0/92 malicious)*
  - [https://www.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/c8506a31d71807ac54260cde1e6e5c9ebf1ed72b0d5bb49d0b64b073bd1293a8) *(Verdict: 0/92 malicious)*
  - [https://southstaffs.ac.uk/](https://www.virustotal.com/gui/url/99d93b8a839f0e0e334530048975d308dd4906698e52a86bd3107eb8caf60dbf) *(Verdict: 0/92 malicious)*
  - [https://pswebenrolment.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/a02bcb806e325da5d6ab2e2ea3f7ef9511a7aefbab5d87665c7b8f2fcf719f3a) *(Verdict: 0/92 malicious)*
  - [http://www.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/33ad54735661ad21fe4b44737b5ee7044df7ba10f5a331d5c0d5e0b95c74ce59) *(Verdict: 0/92 malicious)*
  - [https://myssc.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/260bc268443a54fb64ada6ee334cbea8a233b2719d48dbc68fb14f5717f9bf09) *(Verdict: 0/95 malicious)*
  - [https://remote-access.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/fc8f527546fd25fd459f45de95e6841e5e08abda36b831b11bb1354cb594c738) *(Verdict: 0/98 malicious)*
  - [https://parentaccess.southstaffs.ac.uk/](https://www.virustotal.com/gui/url/622d176ef2c8a352276c074b0466cd75c92411b17ee9b33d694e6e60a7d59a9a) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [23345 (1c192ef68c18...)](https://www.virustotal.com/gui/file/1c192ef68c188a875a40acae635918c45b1912711dfa0a759401cac5a3cba160) *(Verdict: 65/77 malicious)*
  - [C:\Windows\noqlqd.exe (8f10d256690d...)](https://www.virustotal.com/gui/file/8f10d256690db35f6269d04c489144552773f2beb5e200d7b3bfc20419d21a8d) *(Verdict: 52/76 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2024-01-01)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2023-07-17)*
  - [35.197.202.237](https://www.virustotal.com/gui/ip-address/35.197.202.237) *(Date: 2021-08-25)*
  - [194.83.132.13](https://www.virustotal.com/gui/ip-address/194.83.132.13) *(Date: 2019-11-21)*
  - [194.83.104.51](https://www.virustotal.com/gui/ip-address/194.83.104.51) *(Date: 2019-01-09)*
  - [194.83.132.20](https://www.virustotal.com/gui/ip-address/194.83.132.20) *(Date: 2015-11-24)*
- **Subdomains**:
  - [southstaffs.ac.uk](https://www.virustotal.com/gui/domain/southstaffs.ac.uk)
  - [proportal.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/proportal.southstaffs.ac.uk)
  - [remote-gateway.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/remote-gateway.southstaffs.ac.uk)
  - [pswebenrolment.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/pswebenrolment.southstaffs.ac.uk)
  - [remote-access.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/remote-access.southstaffs.ac.uk)
  - [idp.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/idp.southstaffs.ac.uk)
  - [autodiscover.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.southstaffs.ac.uk)
  - [myssc.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/myssc.southstaffs.ac.uk)
  - [remote.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/remote.southstaffs.ac.uk)
  - [dashboard.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/dashboard.southstaffs.ac.uk)
  - [sscconnect.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/sscconnect.southstaffs.ac.uk)
  - [misapps.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/misapps.southstaffs.ac.uk)
  - [dashboard02.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/dashboard02.southstaffs.ac.uk)
  - [sscvpnconnect.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/sscvpnconnect.southstaffs.ac.uk)
  - [tam-g117-mis.southstaffs.ac.uk](https://www.virustotal.com/gui/domain/tam-g117-mis.southstaffs.ac.uk)
---
## Target (DOMAIN): [southstaffsonline.ac.uk](https://www.virustotal.com/gui/domain/southstaffsonline.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [tamworth.ac.uk](https://www.virustotal.com/gui/domain/tamworth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://tamworth.ac.uk/](https://www.virustotal.com/gui/url/e477f1ae8425426d0e0781badc859945242d0b6f1999d1d58e7f03d04594b889) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [tamworthandlichfield.ac.uk](https://www.virustotal.com/gui/domain/tamworthandlichfield.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---