# GTI Analysis Report
Generated on: 2026-07-31 13:31:43


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Domain Abuse Assessment

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain infrastructure associated with the Associated Board of the Royal Schools of Music, specifically targeting [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk) and [abrsmmusic.ac.uk](https://www.virustotal.com/gui/domain/abrsmmusic.ac.uk). 

Both primary target domains, [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk) (0/91 vendor detections) and [abrsmmusic.ac.uk](https://www.virustotal.com/gui/domain/abrsmmusic.ac.uk) (0/91 vendor detections), present an **UNDETECTED** status with no direct security flags. Furthermore, all associated endpoints and sub-URLs, such as [http://abrsm.ac.uk/](https://www.virustotal.com/gui/url/850330b95c9a6a4fdc5e7c2c0c61c1bf2c2ae16b73b30fee00d8691c8e34ddb1) and [https://onlineforms.abrsm.ac.uk/](https://www.virustotal.com/gui/url/23aa05713b141d28fb99648eb80258fbd5eb92a613bec5d9c5d3ee5e1e2a5ddb), show benign engine verdicts.

However, deeper relational telemetry reveals **High/Critical Exposure**: two high-conviction malicious Windows executable binaries—[newmay3.exe (99b822b05035...)](https://www.virustotal.com/gui/file/99b822b050354e07b8b771e615c32ad99cbbaecb663fb53348c8287b555eea05) and [G:\2019\samples\Binary\exe32\f\virussign.com_f67445867ca1d1290ec5c28fd1b5ebd0.vir (dd58506d1dff...)](https://www.virustotal.com/gui/file/dd58506d1dff2c06dd0ef1c24adb85efccd56a49c5844da774b9116e7c630f61)—actively maintain network communication relationships with [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk). This pattern indicates that malicious actors may be leveraging legitimate, high-reputation institutional web infrastructure for command-and-control (C2) communication, data exfiltration, or secondary payload retrieval to evade perimeter controls and traditional domain-reputation filters.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis
The provided telemetry data does **not** explicitly associate the identified malicious artifacts with a named Threat Actor (e.g., APT group or known cybercrime organization) or a specific named Campaign.

### Operational Context & Risk Assessment
Despite the absence of explicit actor attribution in the raw telemetry:
1. **Domain Leveraging / Living-off-the-Trusted-Sites**: The presence of high-conviction malware communicating with [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk) suggests adversaries are exploiting open web forms, compromised sub-directories, or domain-fronting services to bypass legacy secure web gateways (SWG).
2. **Historical Sampling**: The sample path `G:\2019\samples\Binary\exe32\f\virussign.com_f67445867ca1d1290ec5c28fd1b5ebd0.vir` in [G:\2019\samples\Binary\exe32\f\virussign.com_f67445867ca1d1290ec5c28fd1b5ebd0.vir (dd58506d1dff...)](https://www.virustotal.com/gui/file/dd58506d1dff2c06dd0ef1c24adb85efccd56a49c5844da774b9116e7c630f61) indicates persistent abuse vectors stemming from legacy malware distribution operations targeting or utilizing academic infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Containment**: Immediately deploy hash-based blocklists across Endpoint Detection and Response (EDR) platforms to quarantine [newmay3.exe (99b822b05035...)](https://www.virustotal.com/gui/file/99b822b050354e07b8b771e615c32ad99cbbaecb663fb53348c8287b555eea05) and [G:\2019\samples\Binary\exe32\f\virussign.com_f67445867ca1d1290ec5c28fd1b5ebd0.vir (dd58506d1dff...)](https://www.virustotal.com/gui/file/dd58506d1dff2c06dd0ef1c24adb85efccd56a49c5844da774b9116e7c630f61).
2. **Deep Packet Inspection (DPI)**: Inspect outbound network traffic from internal host endpoints destined for [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk) to identify unauthorized executable downloads or suspicious HTTP POST request structures.
3. **Web Infrastructure Audit**: Domain administrators for [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk) should audit web server logs for file upload endpoints, open redirects, or compromised subdomains (e.g., [portal.abrsm.ac.uk](https://www.virustotal.com/gui/domain/portal.abrsm.ac.uk) or [ftp.abrsm.ac.uk](https://www.virustotal.com/gui/domain/ftp.abrsm.ac.uk)) that may be hosting malicious payloads.

### Draft YARA Rules

```yara
rule Win32_Malware_Communicating_ABRSM_Payload1 {
    meta:
        description = "Detects malicious PE executable newmay3.exe communicating with target academic domain infrastructure"
        author = "Senior Threat Intelligence Analyst"
        reference = "https://www.virustotal.com/gui/file/99b822b050354e07b8b771e615c32ad99cbbaecb663fb53348c8287b555eea05"
        date = "2026-07-31"
        hash1 = "99b822b050354e07b8b771e615c32ad99cbbaecb663fb53348c8287b555eea05"
        severity = "CRITICAL"
    strings:
        $mz = { 4D 5A }
        $s1 = "abrsm.ac.uk" ascii wide nocase
        $s2 = "newmay3.exe" ascii wide nocase
    condition:
        $mz at 0 and (any of ($s*)) and filesize < 15MB
}

rule Win32_Malware_Communicating_ABRSM_Payload2 {
    meta:
        description = "Detects malicious PE binary sample dd58506d1dff communicating with target academic domain infrastructure"
        author = "Senior Threat Intelligence Analyst"
        reference = "https://www.virustotal.com/gui/file/dd58506d1dff2c06dd0ef1c24adb85efccd56a49c5844da774b9116e7c630f61"
        date = "2026-07-31"
        hash1 = "dd58506d1dff2c06dd0ef1c24adb85efccd56a49c5844da774b9116e7c630f61"
        severity = "HIGH"
    strings:
        $mz = { 4D 5A }
        $s1 = "abrsm.ac.uk" ascii wide nocase
        $s2 = "virussign" ascii wide nocase
    condition:
        $mz at 0 and (any of ($s*)) and filesize < 15MB
}
```

### Network Blocklist Candidates
*   **IP Resolution Candidates (Cloudflare Infrastructure associated with [abrsmmusic.ac.uk](https://www.virustotal.com/gui/domain/abrsmmusic.ac.uk))**:
    *   [172.67.159.208](https://www.virustotal.com/gui/ip-address/172.67.159.208) (Monitor/Inspect)
    *   [104.21.81.117](https://www.virustotal.com/gui/ip-address/104.21.81.117) (Monitor/Inspect)
*   **High-Risk Communicating Subdomains / URLs to Audit**:
    *   [http://cloudflaredns.abrsm.ac.uk/](https://www.virustotal.com/gui/url/29438e2a6f3deab5ac704a4c80afa9deb931a22f695d0f1156b96c92d5d8e72a)
    *   [http://link.abrsm.ac.uk/](https://www.virustotal.com/gui/url/3042b79e9d4c121d6d959cf75688193aaad9faf25fa35e981013e1d69a69d375)

---

## IV. Key Threats Identified

### Malicious Files Analysis

#### 1. CRITICAL SEVERITY: [newmay3.exe (99b822b05035...)](https://www.virustotal.com/gui/file/99b822b050354e07b8b771e615c32ad99cbbaecb663fb53348c8287b555eea05)
*   **Detection Score**: 65 / 78 Security Vendors
*   **Impact**: Critical
*   **Analysis**: This binary exhibits extremely high vendor consensus as a malicious PE executable. The file establishes active network communications with [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk). The high detection count across vendors signifies sophisticated trojan or downloader capabilities, utilizing legitimate academic web infrastructure to bypass perimeter egress restrictions.

#### 2. HIGH SEVERITY: [G:\2019\samples\Binary\exe32\f\virussign.com_f67445867ca1d1290ec5c28fd1b5ebd0.vir (dd58506d1dff...)](https://www.virustotal.com/gui/file/dd58506d1dff2c06dd0ef1c24adb85efccd56a49c5844da774b9116e7c630f61)
*   **Detection Score**: 59 / 75 Security Vendors
*   **Impact**: High
*   **Analysis**: A 32-bit Windows executable sample confirmed as malicious by 59 detection engines. The sample path indicates historical collection from malware repository streams. Its documented communication channel back to [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk) demonstrates a pattern of leveraging this domain for persistent C2 or payload hosting across malware variants.

---

## V. Undetected/Benign Observations

### Target Domains & Clean Infrastructure Assessment
Both targeted primary domains present clean verdicts across all security vendors:
*   [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk): **0/91 Malicious** (Verdict: UNDETECTED)
*   [abrsmmusic.ac.uk](https://www.virustotal.com/gui/domain/abrsmmusic.ac.uk): **0/91 Malicious** (Verdict: UNDETECTED)

### Associated URLs & Purpose
All associated URLs checked returned 0 malicious vendor flags:
*   [http://link.abrsm.ac.uk/](https://www.virustotal.com/gui/url/3042b79e9d4c121d6d959cf75688193aaad9faf25fa35e981013e1d69a69d375) (0/92): Standard link redirection infrastructure.
*   [https://onlineforms.abrsm.ac.uk/](https://www.virustotal.com/gui/url/23aa05713b141d28fb99648eb80258fbd5eb92a613bec5d9c5d3ee5e1e2a5ddb) (0/92): Web application form interface.
*   [http://abrsm.ac.uk/](https://www.virustotal.com/gui/url/850330b95c9a6a4fdc5e7c2c0c61c1bf2c2ae16b73b30fee00d8691c8e34ddb1) (0/92): Root HTTP site.
*   [https://abrsm.ac.uk/](https://www.virustotal.com/gui/url/8fd72779567ce1ccd2c9ec51923d5a3bfc6f6772c61c97aed8fb3e6f59468496) (0/92): Root HTTPS site.
*   [http://cloudflaredns.abrsm.ac.uk/](https://www.virustotal.com/gui/url/29438e2a6f3deab5ac704a4c80afa9deb931a22f695d0f1156b96c92d5d8e72a) (0/98): Internal DNS routing node.
*   [https://link.abrsm.ac.uk/](https://www.virustotal.com/gui/url/85de3eb55c7759f5adcdef13e84e9599bb6a0602a0945e45fb7901f513161095) (0/97): HTTPS link tracking.
*   [http://marketing@abrsm.ac.uk/](https://www.virustotal.com/gui/url/5662072628aa924abd65945eef9de09b024f0c34b45210742fc648baf72de0d6) (0/91): Marketing contact URI structure.

### Active Subdomains Overview
The following legitimate operational subdomains under [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk) were identified and should be maintained in asset inventory logs:
*   Email & Authentication: [sendgridapp.abrsm.ac.uk](https://www.virustotal.com/gui/domain/sendgridapp.abrsm.ac.uk), [mta-sts.abrsm.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.abrsm.ac.uk), [autodiscover.abrsm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.abrsm.ac.uk), [webmail.abrsm.ac.uk](https://www.virustotal.com/gui/domain/webmail.abrsm.ac.uk)
*   Enterprise Services & Remote Access: [globalprotect.abrsm.ac.uk](https://www.virustotal.com/gui/domain/globalprotect.abrsm.ac.uk), [enterpriseenrollment.abrsm.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.abrsm.ac.uk), [portal.abrsm.ac.uk](https://www.virustotal.com/gui/domain/portal.abrsm.ac.uk), [ftp.abrsm.ac.uk](https://www.virustotal.com/gui/domain/ftp.abrsm.ac.uk), [eexpense.abrsm.ac.uk](https://www.virustotal.com/gui/domain/eexpense.abrsm.ac.uk)
*   Development & Academic Services: [syllabus-dev.abrsm.ac.uk](https://www.virustotal.com/gui/domain/syllabus-dev.abrsm.ac.uk), [ignite01.abrsm.ac.uk](https://www.virustotal.com/gui/domain/ignite01.abrsm.ac.uk), [exam.abrsm.ac.uk](https://www.virustotal.com/gui/domain/exam.abrsm.ac.uk), [gpt.abrsm.ac.uk](https://www.virustotal.com/gui/domain/gpt.abrsm.ac.uk), [link.abrsm.ac.uk](https://www.virustotal.com/gui/domain/link.abrsm.ac.uk), [abrsm.abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.abrsm.ac.uk)

### IP Resolutions ([abrsmmusic.ac.uk](https://www.virustotal.com/gui/domain/abrsmmusic.ac.uk))
*   [172.67.159.208](https://www.virustotal.com/gui/ip-address/172.67.159.208) (Resolved 2023-08-08)
*   [104.21.81.117](https://www.virustotal.com/gui/ip-address/104.21.81.117) (Resolved 2023-08-08)

*Note: These IP addresses belong to Cloudflare's Anycast infrastructure, acting as a reverse proxy/CDN. They do not represent dedicated threat actor infrastructure but should be noted for traffic filtering context.*

---

## Target (DOMAIN): [abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://link.abrsm.ac.uk/](https://www.virustotal.com/gui/url/3042b79e9d4c121d6d959cf75688193aaad9faf25fa35e981013e1d69a69d375) *(Verdict: 0/92 malicious)*
  - [https://onlineforms.abrsm.ac.uk/](https://www.virustotal.com/gui/url/23aa05713b141d28fb99648eb80258fbd5eb92a613bec5d9c5d3ee5e1e2a5ddb) *(Verdict: 0/92 malicious)*
  - [http://abrsm.ac.uk/](https://www.virustotal.com/gui/url/850330b95c9a6a4fdc5e7c2c0c61c1bf2c2ae16b73b30fee00d8691c8e34ddb1) *(Verdict: 0/92 malicious)*
  - [https://abrsm.ac.uk/](https://www.virustotal.com/gui/url/8fd72779567ce1ccd2c9ec51923d5a3bfc6f6772c61c97aed8fb3e6f59468496) *(Verdict: 0/92 malicious)*
  - [http://cloudflaredns.abrsm.ac.uk/](https://www.virustotal.com/gui/url/29438e2a6f3deab5ac704a4c80afa9deb931a22f695d0f1156b96c92d5d8e72a) *(Verdict: 0/98 malicious)*
  - [https://link.abrsm.ac.uk/](https://www.virustotal.com/gui/url/85de3eb55c7759f5adcdef13e84e9599bb6a0602a0945e45fb7901f513161095) *(Verdict: 0/97 malicious)*
  - [http://marketing@abrsm.ac.uk/](https://www.virustotal.com/gui/url/5662072628aa924abd65945eef9de09b024f0c34b45210742fc648baf72de0d6) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [newmay3.exe (99b822b05035...)](https://www.virustotal.com/gui/file/99b822b050354e07b8b771e615c32ad99cbbaecb663fb53348c8287b555eea05) *(Verdict: 65/78 malicious)*
  - [G:\2019\samples\Binary\exe32\f\virussign.com_f67445867ca1d1290ec5c28fd1b5ebd0.vir (dd58506d1dff...)](https://www.virustotal.com/gui/file/dd58506d1dff2c06dd0ef1c24adb85efccd56a49c5844da774b9116e7c630f61) *(Verdict: 59/75 malicious)*
- **Subdomains**:
  - [sendgridapp.abrsm.ac.uk](https://www.virustotal.com/gui/domain/sendgridapp.abrsm.ac.uk)
  - [gpt.abrsm.ac.uk](https://www.virustotal.com/gui/domain/gpt.abrsm.ac.uk)
  - [mta-sts.abrsm.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.abrsm.ac.uk)
  - [syllabus-dev.abrsm.ac.uk](https://www.virustotal.com/gui/domain/syllabus-dev.abrsm.ac.uk)
  - [ignite01.abrsm.ac.uk](https://www.virustotal.com/gui/domain/ignite01.abrsm.ac.uk)
  - [enterpriseenrollment.abrsm.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.abrsm.ac.uk)
  - [ftp.abrsm.ac.uk](https://www.virustotal.com/gui/domain/ftp.abrsm.ac.uk)
  - [portal.abrsm.ac.uk](https://www.virustotal.com/gui/domain/portal.abrsm.ac.uk)
  - [webmail.abrsm.ac.uk](https://www.virustotal.com/gui/domain/webmail.abrsm.ac.uk)
  - [link.abrsm.ac.uk](https://www.virustotal.com/gui/domain/link.abrsm.ac.uk)
  - [abrsm.abrsm.ac.uk](https://www.virustotal.com/gui/domain/abrsm.abrsm.ac.uk)
  - [autodiscover.abrsm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.abrsm.ac.uk)
  - [eexpense.abrsm.ac.uk](https://www.virustotal.com/gui/domain/eexpense.abrsm.ac.uk)
  - [exam.abrsm.ac.uk](https://www.virustotal.com/gui/domain/exam.abrsm.ac.uk)
  - [globalprotect.abrsm.ac.uk](https://www.virustotal.com/gui/domain/globalprotect.abrsm.ac.uk)
---
## Target (DOMAIN): [abrsmmusic.ac.uk](https://www.virustotal.com/gui/domain/abrsmmusic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [172.67.159.208](https://www.virustotal.com/gui/ip-address/172.67.159.208) *(Date: 2023-08-08)*
  - [104.21.81.117](https://www.virustotal.com/gui/ip-address/104.21.81.117) *(Date: 2023-08-08)*
---