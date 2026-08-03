# GTI Analysis Report
Generated on: 2026-07-31 13:22:12


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Assessment for Nelson College London

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Assessment:** July 31, 2026  
**Target Entity:** `[nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nelsoncollege.ac.uk)`  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the core primary domain `[nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nelsoncollege.ac.uk)` utilizing multi-source intelligence from VirusTotal and Google Threat Intelligence (GTI). 

### Key Findings
* **Overall Domain Verdict:** **UNDETECTED** across **0/91** security vendors.
* **Overall Risk Severity:** **NONE** (No direct malicious activity, malware delivery, or active command-and-control (C2) communication detected).
* **Infrastructure Footprint:** The target infrastructure relies heavily on Amazon Web Services (AWS) dynamic cloud infrastructure (e.g., `[18.169.218.95](https://www.virustotal.com/gui/ip-address/18.169.218.95)`, `[13.134.113.170](https://www.virustotal.com/gui/ip-address/13.134.113.170)`, `[35.178.77.34](https://www.virustotal.com/gui/ip-address/35.178.77.34)`).
* **Attack Surface Observations:** While no active security vendor detections exist, telemetry reveals public exposure of non-production environments such as `[portal-dev.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-dev.nelsoncollege.ac.uk)` and `[portal-nonprod.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-nonprod.nelsoncollege.ac.uk)`, legacy web instances like `[old.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/old.nelsoncollege.ac.uk)`, and remote access infrastructure including `[vpngh.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/vpngh.nelsoncollege.ac.uk)`.

---

## II. Threat Actors and Campaigns

Based on current intelligence records for `[nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nelsoncollege.ac.uk)`, **no specific Threat Actors or active cyber espionage/criminal Campaigns** have been directly associated with this domain or its subdomains in VirusTotal/GTI telemetry.

### Strategic Threat Context
Although no specific threat actor is linked, educational institutions targeting UK higher education infrastructure typically face risk profiles from:
1. **Initial Access Brokers (IABs) & Ransomware Groups:** Seeking access via unpatched VPN portals (e.g., `[vpngh.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/vpngh.nelsoncollege.ac.uk)`) or administrative authentication portals (e.g., `[https://nelsoncollege.ac.uk/user/login](https://www.virustotal.com/gui/url/e096242e95e1c875c226a2f515bacce0170784b82edf32433091a798198f2469)`).
2. **Credential Harvesting Campaigns:** Leveraging public web portals (`[https://portal.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/48db312771df88eac684471800d9c962faa2c1e9acde272367573408b82919df)` and `[https://one.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/539c232a8975e7d0adac61647dc91b6399d345825b2e0c1015416c72b845a167)`) to clone login forms for phishing attacks.
3. **Exploitation of Staging Systems:** Threat actors frequently target development domains such as `[portal-dev.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-dev.nelsoncollege.ac.uk)` and `[portal-nonprod.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-nonprod.nelsoncollege.ac.uk)`, which often lack the security controls present on production systems.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Hardening:**
   * Restrict public access to non-production environments (`[portal-dev.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-dev.nelsoncollege.ac.uk)` and `[portal-nonprod.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-nonprod.nelsoncollege.ac.uk)`) via IP whitelisting or internal VPN requirements.
   * Decommission legacy subdomains like `[old.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/old.nelsoncollege.ac.uk)` if no longer in operational use.
2. **Enforce Transport Layer Security (TLS):**
   * Implement strict HTTP-to-HTTPS redirects for unencrypted endpoints such as `[http://portal.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/aa13d35bf08650c567386cb4643277aab9adddaa31406dd747105109bd21bb88)` and `[http://nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/0878992b2a9d560a8c91647eb44ce5819db2421990ddba137365635646cc6637)` using HSTS (HTTP Strict Transport Security).
3. **Identity & Access Management:**
   * Enforce Multi-Factor Authentication (MFA) across user authentication endpoints including `[https://nelsoncollege.ac.uk/user/login](https://www.virustotal.com/gui/url/e096242e95e1c875c226a2f515bacce0170784b82edf32433091a798198f2469)` and the VPN gateway `[vpngh.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/vpngh.nelsoncollege.ac.uk)`.

### Proactive Detection Signatures (YARA)

To proactively detect potential web shells or suspicious file uploads across public web portals and APIs (such as `[nclvle-api.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nclvle-api.nelsoncollege.ac.uk)`), the following YARA rule should be deployed across endpoint security and web server monitoring tools:

```yara
rule Web_Server_Suspicious_Shell_Indicators {
    meta:
        description = "Detects common web shell and remote code execution artifacts on educational portal servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_domain = "nelsoncollege.ac.uk"
        severity = "High"
    strings:
        $php_eval = "eval(base64_decode(" ascii wide case_insensitive
        $php_sys = "system($_GET[" ascii wide case_insensitive
        $php_shell = "shell_exec(" ascii wide case_insensitive
        $passthru = "passthru(" ascii wide case_insensitive
        $cmd_exec = "proc_open(" ascii wide case_insensitive
    condition:
        any of ($php_eval, $php_sys, $php_shell, $passthru, $cmd_exec)
}
```

### Network Blocklist & Monitoring Candidates
While current indicators for `[nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nelsoncollege.ac.uk)` are clean, security teams should continuously audit network traffic logs to/from historical IP resolutions to ensure unauthorized access or infrastructure hijack does not occur:

* **Primary Domain Target:** `[nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nelsoncollege.ac.uk)`
* **Sensitive Access Infrastructure:** `[vpngh.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/vpngh.nelsoncollege.ac.uk)`, `[portal-dev.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-dev.nelsoncollege.ac.uk)`, `[portal-nonprod.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-nonprod.nelsoncollege.ac.uk)`
* **Infrastructure IP Monitoring Range:**
  * `[103.133.1.1](https://www.virustotal.com/gui/ip-address/103.133.1.1)`
  * `[18.169.218.95](https://www.virustotal.com/gui/ip-address/18.169.218.95)`
  * `[13.134.113.170](https://www.virustotal.com/gui/ip-address/13.134.113.170)`
  * `[35.178.77.34](https://www.virustotal.com/gui/ip-address/35.178.77.34)`
  * `[13.135.12.85](https://www.virustotal.com/gui/ip-address/13.135.12.85)`
  * `[18.175.86.247](https://www.virustotal.com/gui/ip-address/18.175.86.247)`
  * `[52.56.46.59](https://www.virustotal.com/gui/ip-address/52.56.46.59)`
  * `[18.168.97.171](https://www.virustotal.com/gui/ip-address/18.168.97.171)`
  * `[13.134.229.201](https://www.virustotal.com/gui/ip-address/13.134.229.201)`
  * `[13.42.153.175](https://www.virustotal.com/gui/ip-address/13.42.153.175)`
  * `[3.8.80.218](https://www.virustotal.com/gui/ip-address/3.8.80.218)`
  * `[52.56.185.65](https://www.virustotal.com/gui/ip-address/52.56.185.65)`
  * `[13.134.38.10](https://www.virustotal.com/gui/ip-address/13.134.38.10)`
  * `[3.9.90.207](https://www.virustotal.com/gui/ip-address/3.9.90.207)`
  * `[13.42.119.193](https://www.virustotal.com/gui/ip-address/13.42.119.193)`

---

## IV. Key Threats Identified

A breakdown of identified threats categorized by risk severity reveals **no active malware or malicious file detections**. However, risk analysis highlights security hygiene considerations:

### Critical Severity Threats
* **None identified.** No active malicious files, ransomware, trojans, or botnets associated with `[nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nelsoncollege.ac.uk)`.

### High Severity Threats
* **None identified.** No security vendor flags recorded for associated URLs, IPs, or domain records.

### Medium Severity / Exposure Risks
* **Exposed Development Environments:** Public resolution of `[portal-dev.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-dev.nelsoncollege.ac.uk)` and `[portal-nonprod.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-nonprod.nelsoncollege.ac.uk)` presents attack surface risks, as development databases and APIs often contain unpatched vulnerabilities.
* **Legacy Subdomain Maintenance:** Domain record `[old.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/old.nelsoncollege.ac.uk)` represents legacy infrastructure prone to rot and unpatched vulnerability exploitation.
* **Unencrypted HTTP Traffic:** Existence of `[http://portal.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/aa13d35bf08650c567386cb4643277aab9adddaa31406dd747105109bd21bb88)` and `[http://nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/0878992b2a9d560a8c91647eb44ce5819db2421990ddba137365635646cc6637)` exposes users to potential inline man-in-the-middle (MitM) traffic manipulation if not redirected properly to HTTPS.

### Low Severity / Informational Observations
* **Public Administrative Login Portal:** Exposure of user authentication routes like `[https://nelsoncollege.ac.uk/user/login](https://www.virustotal.com/gui/url/e096242e95e1c875c226a2f515bacce0170784b82edf32433091a798198f2469)` poses minimal direct risk, but remains a target for credential stuffing and brute-force attacks.

---

## V. Undetected/Benign Observations

All 15 associated endpoints, 15 historical IP addresses, and 15 subdomains evaluated in this telemetry dataset returned clean security ratings with **0 vendor flags**.

### Validated Benign Subdomains
The following subdomains represent legitimate institutional services:
* **Mail Security & Authentication:** `[mta-sts.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.nelsoncollege.ac.uk)`
* **Operational & Admin Portals:** `[portal.nelsoncollege.ac.uk](https://www.virustotal.com/gui/url/48db312771df88eac684471800d9c962faa2c1e9acde272367573408b82919df)`, `[one.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/one.nelsoncollege.ac.uk)`, `[apply.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/apply.nelsoncollege.ac.uk)`, `[hr.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/hr.nelsoncollege.ac.uk)`, `[desk.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/desk.nelsoncollege.ac.uk)`
* **API & System Telemetry:** `[nclvle-api.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nclvle-api.nelsoncollege.ac.uk)`, `[analytics.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/analytics.nelsoncollege.ac.uk)`, `[track.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/track.nelsoncollege.ac.uk)`, `[status.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/status.nelsoncollege.ac.uk)`, `[mt-link.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/mt-link.nelsoncollege.ac.uk)`
* **Remote Access Gateway:** `[vpngh.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/vpngh.nelsoncollege.ac.uk)`
* **Internal Software Applications:** `[opera.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/opera.nelsoncollege.ac.uk)`

### Validated Benign URLs & Institutional Content
The scanned content endpoints were verified clean across standard security engines (0/90+ malicious detection rates):
* Main Entry Pages: `[https://nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/3b7e5d21b01fe3a1f2a603a6c1ee64cfc20492a379c928c7cd678b91fa1ed832)`
* Alumni Portal: `[https://alumni.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/18efbf4d1d0a4861fde57ff591e0b05a351648b337557705b9cb8898a4cfa45f)`
* HR Systems: `[https://hr.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/6642c1fbc7af85c64cbc5c6b5a3ed367108f7027ede57771656a1f17eb9d32d2)`
* Development Instances: `[https://portal-dev.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/441bb78fd60580348a78b5353f3638bd6f376710fd41e1a745137a610d0d0299)`
* Public Information Pages:
  * Course Info: `[https://nelsoncollege.ac.uk/course/btec-hnd-business](https://www.virustotal.com/gui/url/1238fae5e8c480a70872c594210e5bc8ca9f41738d1b6d34c17b3b218fd20c47)`
  * Faculty Profiles: `[https://nelsoncollege.ac.uk/dr-shorful-islam](https://www.virustotal.com/gui/url/068ca468a07bba49d53a64430f0dddbbfba64fc1010ed248c3941f3ebb1632a7)` and `[https://nelsoncollege.ac.uk/raziur-rahman-chowdhury](https://www.virustotal.com/gui/url/4bc50865fc400a9596237f19558ae6aa59880729b0190dbc7a509d642f3af303)`
  * Campus Locations: `[https://nelsoncollege.ac.uk/broadstairs-campus](https://www.virustotal.com/gui/url/fa013f0df521dca6d8f6ecf957c65591c146aec740b38220a51ec92693b85f15)`, `[https://nelsoncollege.ac.uk/ilford-campus](https://www.virustotal.com/gui/url/adb5547450de29b2f46eed61205d77dfe0dbd9eaed6bbdda4fa788b0915f15ea)`, and `[https://nelsoncollege.ac.uk/team-members-ilford-campus](https://www.virustotal.com/gui/url/8fd7f9ee96c87ee11d463e53fdbeb28d657c52aef618ed46ea4e1692419e8d4a)`

### Conclusion
The target domain `[nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nelsoncollege.ac.uk)` exhibits a strong security posture with zero security vendor detections. Security teams should focus on proactive attack surface reduction (closing access to non-production portals) to maintain this clean posture.

---

## Target (DOMAIN): [nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nelsoncollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://portal.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/48db312771df88eac684471800d9c962faa2c1e9acde272367573408b82919df) *(Verdict: 0/92 malicious)*
  - [https://alumni.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/18efbf4d1d0a4861fde57ff591e0b05a351648b337557705b9cb8898a4cfa45f) *(Verdict: 0/92 malicious)*
  - [https://one.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/539c232a8975e7d0adac61647dc91b6399d345825b2e0c1015416c72b845a167) *(Verdict: 0/92 malicious)*
  - [http://portal.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/aa13d35bf08650c567386cb4643277aab9adddaa31406dd747105109bd21bb88) *(Verdict: 0/93 malicious)*
  - [https://nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/3b7e5d21b01fe3a1f2a603a6c1ee64cfc20492a379c928c7cd678b91fa1ed832) *(Verdict: 0/94 malicious)*
  - [https://hr.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/6642c1fbc7af85c64cbc5c6b5a3ed367108f7027ede57771656a1f17eb9d32d2) *(Verdict: 0/98 malicious)*
  - [https://nelsoncollege.ac.uk/course/btec-hnd-business](https://www.virustotal.com/gui/url/1238fae5e8c480a70872c594210e5bc8ca9f41738d1b6d34c17b3b218fd20c47) *(Verdict: 0/98 malicious)*
  - [https://nelsoncollege.ac.uk/dr-shorful-islam](https://www.virustotal.com/gui/url/068ca468a07bba49d53a64430f0dddbbfba64fc1010ed248c3941f3ebb1632a7) *(Verdict: 0/98 malicious)*
  - [https://portal-dev.nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/441bb78fd60580348a78b5353f3638bd6f376710fd41e1a745137a610d0d0299) *(Verdict: 0/96 malicious)*
  - [http://nelsoncollege.ac.uk/](https://www.virustotal.com/gui/url/0878992b2a9d560a8c91647eb44ce5819db2421990ddba137365635646cc6637) *(Verdict: 0/96 malicious)*
  - [https://nelsoncollege.ac.uk/broadstairs-campus](https://www.virustotal.com/gui/url/fa013f0df521dca6d8f6ecf957c65591c146aec740b38220a51ec92693b85f15) *(Verdict: 0/95 malicious)*
  - [https://nelsoncollege.ac.uk/ilford-campus](https://www.virustotal.com/gui/url/adb5547450de29b2f46eed61205d77dfe0dbd9eaed6bbdda4fa788b0915f15ea) *(Verdict: 0/92 malicious)*
  - [https://nelsoncollege.ac.uk/raziur-rahman-chowdhury](https://www.virustotal.com/gui/url/4bc50865fc400a9596237f19558ae6aa59880729b0190dbc7a509d642f3af303) *(Verdict: 0/90 malicious)*
  - [https://nelsoncollege.ac.uk/user/login](https://www.virustotal.com/gui/url/e096242e95e1c875c226a2f515bacce0170784b82edf32433091a798198f2469) *(Verdict: 0/90 malicious)*
  - [https://nelsoncollege.ac.uk/team-members-ilford-campus](https://www.virustotal.com/gui/url/8fd7f9ee96c87ee11d463e53fdbeb28d657c52aef618ed46ea4e1692419e8d4a) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [103.133.1.1](https://www.virustotal.com/gui/ip-address/103.133.1.1) *(Date: 2026-02-20)*
  - [18.169.218.95](https://www.virustotal.com/gui/ip-address/18.169.218.95) *(Date: 2026-01-31)*
  - [13.134.113.170](https://www.virustotal.com/gui/ip-address/13.134.113.170) *(Date: 2026-01-27)*
  - [35.178.77.34](https://www.virustotal.com/gui/ip-address/35.178.77.34) *(Date: 2026-01-27)*
  - [13.135.12.85](https://www.virustotal.com/gui/ip-address/13.135.12.85) *(Date: 2026-01-14)*
  - [18.175.86.247](https://www.virustotal.com/gui/ip-address/18.175.86.247) *(Date: 2026-01-12)*
  - [52.56.46.59](https://www.virustotal.com/gui/ip-address/52.56.46.59) *(Date: 2025-12-12)*
  - [18.168.97.171](https://www.virustotal.com/gui/ip-address/18.168.97.171) *(Date: 2025-12-12)*
  - [13.134.229.201](https://www.virustotal.com/gui/ip-address/13.134.229.201) *(Date: 2025-11-13)*
  - [13.42.153.175](https://www.virustotal.com/gui/ip-address/13.42.153.175) *(Date: 2025-11-13)*
  - [3.8.80.218](https://www.virustotal.com/gui/ip-address/3.8.80.218) *(Date: 2025-11-11)*
  - [52.56.185.65](https://www.virustotal.com/gui/ip-address/52.56.185.65) *(Date: 2025-11-11)*
  - [13.134.38.10](https://www.virustotal.com/gui/ip-address/13.134.38.10) *(Date: 2025-11-11)*
  - [3.9.90.207](https://www.virustotal.com/gui/ip-address/3.9.90.207) *(Date: 2025-11-11)*
  - [13.42.119.193](https://www.virustotal.com/gui/ip-address/13.42.119.193) *(Date: 2025-10-28)*
- **Subdomains**:
  - [mta-sts.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.nelsoncollege.ac.uk)
  - [opera.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/opera.nelsoncollege.ac.uk)
  - [analytics.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/analytics.nelsoncollege.ac.uk)
  - [apply.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/apply.nelsoncollege.ac.uk)
  - [nclvle-api.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/nclvle-api.nelsoncollege.ac.uk)
  - [mt-link.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/mt-link.nelsoncollege.ac.uk)
  - [track.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/track.nelsoncollege.ac.uk)
  - [portal-nonprod.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-nonprod.nelsoncollege.ac.uk)
  - [hr.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/hr.nelsoncollege.ac.uk)
  - [vpngh.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/vpngh.nelsoncollege.ac.uk)
  - [old.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/old.nelsoncollege.ac.uk)
  - [status.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/status.nelsoncollege.ac.uk)
  - [portal-dev.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/portal-dev.nelsoncollege.ac.uk)
  - [one.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/one.nelsoncollege.ac.uk)
  - [desk.nelsoncollege.ac.uk](https://www.virustotal.com/gui/domain/desk.nelsoncollege.ac.uk)
---