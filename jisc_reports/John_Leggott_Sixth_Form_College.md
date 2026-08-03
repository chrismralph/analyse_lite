# GTI Analysis Report
Generated on: 2026-07-31 13:12:24


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of UK Academic Infrastructure

---

## I. Executive Summary

This Executive Risk Report synthesizes aggregated threat intelligence from VirusTotal/GTI regarding primary internet-facing infrastructure belonging to UK educational institutions: **[jlc.ac.uk](https://www.virustotal.com/gui/domain/jlc.ac.uk)** (John Leggott College), **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)**, and **[venncolleges.ac.uk](https://www.virustotal.com/gui/domain/venncolleges.ac.uk)**. 

While all three apex domains currently display an overall clean security vendor verdict (**0/91 malicious**), deeper operational analysis reveals critical threat vectors associated with the infrastructure surrounding **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)**. Specifically, telemetry identifies active execution and network communication involving a high-severity malicious binary, **[C:\Users\<USER>\AppData\Local\Temp\apcykjco.exe (3d1e08ae5f53...)](https://www.virustotal.com/gui/file/3d1e08ae5f53a8c0aa3a0ceb51eb35a1af37a02dc34b2242f8eac7a5b8f09998)** (**45/74 malicious** verdict), which connects directly to **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)**.

This indicates one of two primary security scenarios:
1. **Infrastructure Abuse/Compromise:** Threat actors are utilizing compromised endpoints or hosted services within **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)** as command-and-control (C2) or payload distribution nodes to exploit the high reputation of educational domains.
2. **Internal Endpoint Infection:** A system within or contacting the institutional environment has been infected with malware executing out of the `%LocalAppData%\Temp` directory, actively beaconing or exfiltrating data to institutional web assets.

Furthermore, extensive historical DNS resolution data and a broad surface of exposed subdomains—including Remote Desktop/Terminal Services Gateways (**[tsgw.leggott.ac.uk](https://www.virustotal.com/gui/domain/tsgw.leggott.ac.uk)**), IT Helpdesks (**[ithelpdesk.leggott.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.leggott.ac.uk)**, **[jlc-ithelpdesk.leggott.ac.uk](https://www.virustotal.com/gui/domain/jlc-ithelpdesk.leggott.ac.uk)**), and Security Gateways (**[fw.leggott.ac.uk](https://www.virustotal.com/gui/domain/fw.leggott.ac.uk)**)—highlight a wide attack surface susceptible to credential harvesting, initial access brokers, and living-off-the-land techniques.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis

While specific named Threat Actors (e.g., APT groups or ransomware affiliates) or formal campaign codenames are not explicitly tagged in the raw feed telemetry, the operational Tactics, Techniques, and Procedures (TTPs) associated with **[C:\Users\<USER>\AppData\Local\Temp\apcykjco.exe (3d1e08ae5f53...)](https://www.virustotal.com/gui/file/3d1e08ae5f53a8c0aa3a0ceb51eb35a1af37a02dc34b2242f8eac7a5b8f09998)** align with high-volume **Loader/Commodity Infostealer Campaigns**.

*   **Tactic - Execution & Persistence (TA0002 / TA0003):** Execution directly from `%LocalAppData%\Temp` (`apcykjco.exe`) is standard behavior for dropped payloads originating from malicious email attachments (phishing), drive-by downloads, or secondary staging scripts (e.g., PowerShell/JS downloaders).
*   **Infrastructure Weaponization:** Weaponizing trusted educational domain space like **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)** allows campaigns to bypass Secure Web Gateways (SWG) and Email Security Solutions, as academic domains typically possess positive web reputation scores.
*   **Targeting Context:** Educational institutions (FE/HE colleges in the UK) are frequent targets for opportunistic Initial Access Brokers (IABs) and ransomware pre-cursor campaigns due to open BYOD policies, wide remote access infrastructures like **[byod.leggott.ac.uk](https://www.virustotal.com/gui/domain/byod.leggott.ac.uk)** and **[tsgw.leggott.ac.uk](https://www.virustotal.com/gui/domain/tsgw.leggott.ac.uk)**, and high user turnaround.

---

## III. Actionable Summary

### Prioritized Mitigation & Remediation Steps

1.  **Immediate Host Isolation & Endpoint Threat Hunting:**
    *   Deploy Endpoint Detection and Response (EDR) queries across all corporate and academic endpoints to search for instances of executables running from `%TEMP%` or `%LocalAppData%\Temp\` matching the pattern of **[C:\Users\<USER>\AppData\Local\Temp\apcykjco.exe (3d1e08ae5f53...)](https://www.virustotal.com/gui/file/3d1e08ae5f53a8c0aa3a0ceb51eb35a1af37a02dc34b2242f8eac7a5b8f09998)** or hash `3d1e08ae5f53a8c0aa3a0ceb51eb35a1af37a02dc34b2242f8eac7a5b8f09998`.
    *   Immediately isolate any impacted host and perform credential resets for users associated with the endpoint.
2.  **Inbound/Outbound Network Boundary Filtering:**
    *   Apply block rules for historical/suspicious IP infrastructure associated with domain resolutions and communications detailed below.
    *   Inspect SSL/TLS traffic reaching **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)** endpoints for abnormal POST requests or uncommon user-agents originating from temporary directories.
3.  **Attack Surface Reduction & Subdomain Audit:**
    *   Audit remote management and authentication interfaces such as **[tsgw.leggott.ac.uk](https://www.virustotal.com/gui/domain/tsgw.leggott.ac.uk)**, **[rproxy.leggott.ac.uk](https://www.virustotal.com/gui/domain/rproxy.leggott.ac.uk)**, **[fw.leggott.ac.uk](https://www.virustotal.com/gui/domain/fw.leggott.ac.uk)**, and **[ithelpdesk.leggott.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.leggott.ac.uk)**. Enforce strict Multi-Factor Authentication (MFA) and IP-whitelisting where applicable.

### YARA Detection Rule

The following draft YARA rule is designed to detect dropped binary artifacts matching the characteristics of the observed threat executing from user temp directories:

```yara
rule Detect_Malicious_Temp_Executable {
    meta:
        description = "Detects malicious executable payload associated with compromised academic infrastructure communications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference_hash = "3d1e08ae5f53a8c0aa3a0ceb51eb35a1af37a02dc34b2242f8eac7a5b8f09998"
        severity = "High"

    strings:
        $mz = { 4D 5A }
        $temp_path1 = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $temp_path2 = "Temp\\apcykjco.exe" ascii wide nocase

    condition:
        $mz at 0 and
        filesize < 10MB and
        (any of ($temp_path*))
}
```

### Network Blocklist Candidates

#### Malicious & Communicating IPs
*   **[23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)** (Historical Domain Resolution)
*   **[52.29.173.66](https://www.virustotal.com/gui/ip-address/52.29.173.66)** (Historical Domain Resolution)
*   **[185.136.235.62](https://www.virustotal.com/gui/ip-address/185.136.235.62)** (Historical Domain Resolution)
*   **[31.28.89.65](https://www.virustotal.com/gui/ip-address/31.28.89.65)** (Historical Domain Resolution)
*   **[37.122.209.159](https://www.virustotal.com/gui/ip-address/37.122.209.159)** (Historical Domain Resolution)
*   **[194.83.71.228](https://www.virustotal.com/gui/ip-address/194.83.71.228)** (Historical Domain Resolution)
*   **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)** (Associated with **[jlc.ac.uk](https://www.virustotal.com/gui/domain/jlc.ac.uk)**)
*   **[46.32.255.208](https://www.virustotal.com/gui/ip-address/46.32.255.208)** (Associated with **[venncolleges.ac.uk](https://www.virustotal.com/gui/domain/venncolleges.ac.uk)**)

#### Monitor/Block Domains & URLs
*   **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)** (Monitor for unauthorized host communications)
*   **[http://cedar.leggott.ac.uk/](https://www.virustotal.com/gui/url/09cb9e5ed81e2a47ad6b2e7c84f92fe52e5484654524d674b06d3163e9c6e6e7)**

---

## IV. Key Threats Identified

### High Severity Threats

#### Malicious Executable Payload
*   **File Identifier:** **[C:\Users\<USER>\AppData\Local\Temp\apcykjco.exe (3d1e08ae5f53...)](https://www.virustotal.com/gui/file/3d1e08ae5f53a8c0aa3a0ceb51eb35a1af37a02dc34b2242f8eac7a5b8f09998)**
*   **Verdict:** **45/74 Security Vendors Flagged as Malicious** (High Severity)
*   **Execution Path:** `C:\Users\<USER>\AppData\Local\Temp\apcykjco.exe`
*   **Threat Analysis:** This file exhibits classic malicious characteristics of dropped secondary payloads or infostealers. Its location within the `%TEMP%` directory of a user profile confirms staging without user administrative privilege necessity.
*   **Infrastructure Association:** Telemetry explicitly identifies this file communicating directly with target domain **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)**. This connectivity indicates that either the domain's web servers were compromised to act as a staging/C2 server, or an endpoint on the institution's network was actively beaconing out during an infection cycle.

---

## V. Undetected/Benign Observations

### Domain Infrastructure Assessment

The primary apex domains analyzed currently show no direct vendor flags; however, their public attack surface presents operational risk:

1.  **[jlc.ac.uk](https://www.virustotal.com/gui/domain/jlc.ac.uk)**
    *   **Verdict:** 0/91 Vendors (UNDETECTED / NONE)
    *   **Resolved IP:** **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)**
    *   **Associated URLs:** **[https://jlc.ac.uk/](https://www.virustotal.com/gui/url/ea9b3e3a2693e81f584bff06883feed9b3614eec533f208ade2df4a59e7a3498)** (0/96), **[http://jlc.ac.uk/](https://www.virustotal.com/gui/url/6271996b6252c9245e88bd4359de0c4226d7173afdf2d54495abbfa2a5f419cc)** (0/96)
    *   **Subdomain:** **[www.jlc.ac.uk](https://www.virustotal.com/gui/domain/www.jlc.ac.uk)**
    *   **Observation:** Appears to be benign baseline infrastructure for John Leggott College.

2.  **[venncolleges.ac.uk](https://www.virustotal.com/gui/domain/venncolleges.ac.uk)**
    *   **Verdict:** 0/91 Vendors (UNDETECTED / NONE)
    *   **Resolved IP:** **[46.32.255.208](https://www.virustotal.com/gui/ip-address/46.32.255.208)**
    *   **Subdomain:** **[www.venncolleges.ac.uk](https://www.virustotal.com/gui/domain/www.venncolleges.ac.uk)**
    *   **Observation:** Currently non-malicious standard web presence.

3.  **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)**
    *   **Verdict:** 0/91 Vendors (UNDETECTED / NONE - Apex Domain level)
    *   **Associated URLs:**
        *   **[https://leggott.ac.uk/](https://www.virustotal.com/gui/url/efcc190f55636ff74a0d3f4086a2e676c29bfc519b553117ea0f3c08c2ef62fe)** (0/92)
        *   **[http://cedar.leggott.ac.uk/](https://www.virustotal.com/gui/url/09cb9e5ed81e2a47ad6b2e7c84f92fe52e5484654524d674b06d3163e9c6e6e7)** (0/92)
        *   **[http://leggott.ac.uk/](https://www.virustotal.com/gui/url/715d8926971b00bc9a6c0f05add618b682f6a7cbf8b831793492d8caaff7f152)** (0/92)
        *   **[https://www.leggott.ac.uk/](https://www.virustotal.com/gui/url/fcdf39e1eddce4c1080dd528c4964035682085cb5fe7737a4773c499512cab28)** (0/98)
        *   **[http://www.leggott.ac.uk/](https://www.virustotal.com/gui/url/9e52a88c40e87068d4e1f8161f008fc86789a8f158e25013bdb2fcd20881054e)** (0/97)

### Exposure & Attack Surface Breakdown

While individual URLs and subdomains evaluate as benign in automated scanner vendor checks, the exposure of specific institutional subdomains requires rigorous ongoing auditing:

*   **Remote Access & Infrastructure Controls:**
    *   **[tsgw.leggott.ac.uk](https://www.virustotal.com/gui/domain/tsgw.leggott.ac.uk)** (Terminal Services Gateway - High value target for brute-force and vulnerability exploitation)
    *   **[rproxy.leggott.ac.uk](https://www.virustotal.com/gui/domain/rproxy.leggott.ac.uk)** (Reverse Proxy)
    *   **[fw.leggott.ac.uk](https://www.virustotal.com/gui/domain/fw.leggott.ac.uk)** (Firewall Management Endpoint)
*   **Mail & External Communications:**
    *   **[mail.leggott.ac.uk](https://www.virustotal.com/gui/domain/mail.leggott.ac.uk)**
    *   **[mailrelay.leggott.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.leggott.ac.uk)**
*   **Internal Operational Services:**
    *   **[ithelpdesk.leggott.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.leggott.ac.uk)** & **[jlc-ithelpdesk.leggott.ac.uk](https://www.virustotal.com/gui/domain/jlc-ithelpdesk.leggott.ac.uk)**
    *   **[classroom.leggott.ac.uk](https://www.virustotal.com/gui/domain/classroom.leggott.ac.uk)**
    *   **[cedarunite.leggott.ac.uk](https://www.virustotal.com/gui/domain/cedarunite.leggott.ac.uk)**
    *   **[byod.leggott.ac.uk](https://www.virustotal.com/gui/domain/byod.leggott.ac.uk)**
    *   **[sip.leggott.ac.uk](https://www.virustotal.com/gui/domain/sip.leggott.ac.uk)**
    *   **[ar.leggott.ac.uk](https://www.virustotal.com/gui/domain/ar.leggott.ac.uk)**
    *   **[es.leggott.ac.uk](https://www.virustotal.com/gui/domain/es.leggott.ac.uk)**
    *   **[international.leggott.ac.uk](https://www.virustotal.com/gui/domain/international.leggott.ac.uk)**
    *   **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)**

**Conclusion:** Although the main web pages are not flagged as malicious by static AV engines, the presence of **[C:\Users\<USER>\AppData\Local\Temp\apcykjco.exe (3d1e08ae5f53...)](https://www.virustotal.com/gui/file/3d1e08ae5f53a8c0aa3a0ceb51eb35a1af37a02dc34b2242f8eac7a5b8f09998)** communicating with **[leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)** mandates an active threat hunting response to verify that subdomains or endpoints have not been compromised as part of a broader intrusion effort.

---

## Target (DOMAIN): [jlc.ac.uk](https://www.virustotal.com/gui/domain/jlc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://jlc.ac.uk/](https://www.virustotal.com/gui/url/ea9b3e3a2693e81f584bff06883feed9b3614eec533f208ade2df4a59e7a3498) *(Verdict: 0/96 malicious)*
  - [http://jlc.ac.uk/](https://www.virustotal.com/gui/url/6271996b6252c9245e88bd4359de0c4226d7173afdf2d54495abbfa2a5f419cc) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2025-02-04)*
- **Subdomains**:
  - [www.jlc.ac.uk](https://www.virustotal.com/gui/domain/www.jlc.ac.uk)
---
## Target (DOMAIN): [leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://leggott.ac.uk/](https://www.virustotal.com/gui/url/efcc190f55636ff74a0d3f4086a2e676c29bfc519b553117ea0f3c08c2ef62fe) *(Verdict: 0/92 malicious)*
  - [http://cedar.leggott.ac.uk/](https://www.virustotal.com/gui/url/09cb9e5ed81e2a47ad6b2e7c84f92fe52e5484654524d674b06d3163e9c6e6e7) *(Verdict: 0/92 malicious)*
  - [http://leggott.ac.uk/](https://www.virustotal.com/gui/url/715d8926971b00bc9a6c0f05add618b682f6a7cbf8b831793492d8caaff7f152) *(Verdict: 0/92 malicious)*
  - [https://www.leggott.ac.uk/](https://www.virustotal.com/gui/url/fcdf39e1eddce4c1080dd528c4964035682085cb5fe7737a4773c499512cab28) *(Verdict: 0/98 malicious)*
  - [http://www.leggott.ac.uk/](https://www.virustotal.com/gui/url/9e52a88c40e87068d4e1f8161f008fc86789a8f158e25013bdb2fcd20881054e) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\apcykjco.exe (3d1e08ae5f53...)](https://www.virustotal.com/gui/file/3d1e08ae5f53a8c0aa3a0ceb51eb35a1af37a02dc34b2242f8eac7a5b8f09998) *(Verdict: 45/74 malicious)*
- **IP / Domain Resolutions**:
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2023-03-02)*
  - [52.29.173.66](https://www.virustotal.com/gui/ip-address/52.29.173.66) *(Date: 2019-11-29)*
  - [185.136.235.62](https://www.virustotal.com/gui/ip-address/185.136.235.62) *(Date: 2019-09-29)*
  - [31.28.89.65](https://www.virustotal.com/gui/ip-address/31.28.89.65) *(Date: 2019-08-05)*
  - [37.122.209.159](https://www.virustotal.com/gui/ip-address/37.122.209.159) *(Date: 2017-04-19)*
  - [194.83.71.228](https://www.virustotal.com/gui/ip-address/194.83.71.228) *(Date: 2015-06-30)*
- **Subdomains**:
  - [leggott.ac.uk](https://www.virustotal.com/gui/domain/leggott.ac.uk)
  - [mail.leggott.ac.uk](https://www.virustotal.com/gui/domain/mail.leggott.ac.uk)
  - [ithelpdesk.leggott.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.leggott.ac.uk)
  - [classroom.leggott.ac.uk](https://www.virustotal.com/gui/domain/classroom.leggott.ac.uk)
  - [jlc-ithelpdesk.leggott.ac.uk](https://www.virustotal.com/gui/domain/jlc-ithelpdesk.leggott.ac.uk)
  - [cedarunite.leggott.ac.uk](https://www.virustotal.com/gui/domain/cedarunite.leggott.ac.uk)
  - [rproxy.leggott.ac.uk](https://www.virustotal.com/gui/domain/rproxy.leggott.ac.uk)
  - [tsgw.leggott.ac.uk](https://www.virustotal.com/gui/domain/tsgw.leggott.ac.uk)
  - [sip.leggott.ac.uk](https://www.virustotal.com/gui/domain/sip.leggott.ac.uk)
  - [mailrelay.leggott.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.leggott.ac.uk)
  - [ar.leggott.ac.uk](https://www.virustotal.com/gui/domain/ar.leggott.ac.uk)
  - [byod.leggott.ac.uk](https://www.virustotal.com/gui/domain/byod.leggott.ac.uk)
  - [es.leggott.ac.uk](https://www.virustotal.com/gui/domain/es.leggott.ac.uk)
  - [fw.leggott.ac.uk](https://www.virustotal.com/gui/domain/fw.leggott.ac.uk)
  - [international.leggott.ac.uk](https://www.virustotal.com/gui/domain/international.leggott.ac.uk)
---
## Target (DOMAIN): [venncolleges.ac.uk](https://www.virustotal.com/gui/domain/venncolleges.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [46.32.255.208](https://www.virustotal.com/gui/ip-address/46.32.255.208) *(Date: 2021-02-12)*
- **Subdomains**:
  - [www.venncolleges.ac.uk](https://www.virustotal.com/gui/domain/www.venncolleges.ac.uk)
---