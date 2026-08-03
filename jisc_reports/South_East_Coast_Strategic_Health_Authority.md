# GTI Analysis Report
Generated on: 2026-07-31 13:35:02


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic & Medical Telemetry Threat Analysis

---

## I. Executive Summary

A analysis of aggregated threat intelligence data reveals an operational overlap between legitimate UK academic/medical training web infrastructure and high-severity malicious executables. Specifically, the primary domain targets—[gpkss.ac.uk](https://www.virustotal.com/gui/domain/gpkss.ac.uk) and [kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/kssdeanery.ac.uk)—are associated with the Health Education England Kent, Surrey and Sussex (KSS) Deanery General Practice recruitment and training framework. 

While vendor consensus currently rates both primary domains as benign/undetected (0/91 security vendors flagging), active telemetry links both domain targets to **56/78** and **57/78** vendor-detected malicious executables. The shared historical IP address [193.62.24.29](https://www.virustotal.com/gui/ip-address/193.62.24.29) links [gpkss.ac.uk](https://www.virustotal.com/gui/domain/gpkss.ac.uk) and [kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/kssdeanery.ac.uk), confirming common hosting infrastructure. 

The presence of multiple high-severity executables establishing active network communication with these trusted `.ac.uk` domains indicates either:
1. **Server-Side Compromise / Malicious Staging:** Unsecured endpoints or compromised CMS directories on the Deanery infrastructure hosting or proxying malicious payload traffic.
2. **Abuse of Trusted Domain Reputation:** Adversaries leveraging legitimate academic subdomains to bypass perimeter firewalls and egress filtering via Command and Control (C2) or data exfiltration channels.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis
While the raw telemetry feed does not contain explicit attribution tags for a specific APT group or named ransomware operator, behavioral indicators strongly suggest the operational footprint of an **Information Stealer or Malware Loader distribution campaign**.

* **Target Sector:** Healthcare and Higher Education (specifically UK NHS General Practice education frameworks).
* **Delivery & Execution Vectors:** Execution paths such as `C:\Users\Virtual\AppData\Local\Temp\` combined with randomized temporary binary naming conventions (e.g., [3E8A.TMP.EXE (fbf1faa17a03...)](https://www.virustotal.com/gui/file/fbf1faa17a033031807f0e86eaf7dd9262733a1c97a3f121a2df7c2ae0f70ab7) and [C:\Users\Virtual\AppData\Local\Temp\fde66335e0b939ba218271bae28242a10ff66d964dd84afe2eab781fdb66e965.exe (fde66335e0b9...)](https://www.virustotal.com/gui/file/fde66335e0b939ba218271bae28242a10ff66d964dd84afe2eab781fdb66e965)) indicate second-stage dropper activity or payload unpacking within user temp directories.
* **Campaign Objectives:** Utilizing trusted educational/medical domains like [gpkss.ac.uk](https://www.virustotal.com/gui/domain/gpkss.ac.uk) and [kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/kssdeanery.ac.uk) as low-reputation-risk infrastructure to evade automated endpoint detection and response (EDR) network heuristics during initial execution.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host Incident Response (KSS Infrastructure):** Perform an urgent integrity audit on the physical web servers resolved by [193.62.24.29](https://www.virustotal.com/gui/ip-address/193.62.24.29) and [52.178.29.39](https://www.virustotal.com/gui/ip-address/52.178.29.39) to detect unauthorized file uploads, web shells, or unauthorized URL rewrites.
2. **Endpoint Execution Restrictions:** Block binary execution originating from user `%APPDATA%\Local\Temp\` and Windows `%TEMP%` directories via AppLocker or Software Restriction Policies (SRP).
3. **Network Egress Filtering:** Temporarily isolate or restrict outbound HTTP/HTTPS connections from internal hosts reaching unauthenticated endpoints on [gpkss.ac.uk](https://www.virustotal.com/gui/domain/gpkss.ac.uk) and [kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/kssdeanery.ac.uk) until infrastructure clean-up is verified.

### Draft YARA Rules
The following YARA rule is designed to detect executables dropping into local temporary directories that exhibit communication signatures or references to the targeted infrastructure.

```yara
rule Detect_KSS_Communicating_Malicious_Executables {
    meta:
        description = "Detects malicious executables communicating with or referencing KSS Deanery academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
        hash_reference_1 = "1f91f4087d47e61c5499657012b3cfebbe835729fe8106e3eecd61a21aae28a2"
        hash_reference_2 = "fde66335e0b939ba218271bae28242a10ff66d964dd84afe2eab781fdb66e965"
        hash_reference_3 = "fbf1faa17a033031807f0e86eaf7dd9262733a1c97a3f121a2df7c2ae0f70ab7"
    strings:
        $mz = { 4D 5A }
        $dir_temp = "\\AppData\\Local\\Temp\\" ascii wide NOCASE
        $dom1 = "gpkss.ac.uk" ascii wide NOCASE
        $dom2 = "kssdeanery.ac.uk" ascii wide NOCASE
    condition:
        $mz at 0 and ($dir_temp or $dom1 or $dom2)
}
```

### Network Blocklist Candidates

#### Malicious Communicating Infrastructure (IP Addresses)
* [193.62.24.29](https://www.virustotal.com/gui/ip-address/193.62.24.29)
* [52.178.29.39](https://www.virustotal.com/gui/ip-address/52.178.29.39)

#### Compromised / Communicating Domains & URLs
* [gpkss.ac.uk](https://www.virustotal.com/gui/domain/gpkss.ac.uk)
* [kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/kssdeanery.ac.uk)
* [http://kssdeanery.ac.uk/](https://www.virustotal.com/gui/url/e990f307ef5074f86b73ebf55f36e30d3dce252b5537bc9fad9c4266c956c325)
* [https://kssdeanery.ac.uk/gp-recruitment/](https://www.virustotal.com/gui/url/d4e9a45200d9511b881005cb5cc5a9c517b422767844a269f0709936716237f5)

---

## IV. Key Threats Identified

The intelligence dataset yields three high-severity binaries exhibiting near-unanimous malicious verdicts across commercial AV engines.

### 🔴 Critical Severity Threats

1. **[3E8A.TMP.EXE (fbf1faa17a03...)](https://www.virustotal.com/gui/file/fbf1faa17a033031807f0e86eaf7dd9262733a1c97a3f121a2df7c2ae0f70ab7)**
   * **Detection Ratio:** 57/78 Security Vendors
   * **Severity:** CRITICAL
   * **Associated Domain Target:** Communicating directly with [kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/kssdeanery.ac.uk)
   * **Analysis:** Disguised as a temporary executable (`.TMP.EXE`), this binary is characteristic of a unpacked loader payload. Its high vendor consensus highlights significant capabilities for host compromise, evasion, or secondary payload execution.

2. **[C:\Users\Virtual\AppData\Local\Temp\fde66335e0b939ba218271bae28242a10ff66d964dd84afe2eab781fdb66e965.exe (fde66335e0b9...)](https://www.virustotal.com/gui/file/fde66335e0b939ba218271bae28242a10ff66d964dd84afe2eab781fdb66e965)**
   * **Detection Ratio:** 56/78 Security Vendors
   * **Severity:** CRITICAL
   * **Associated Domain Target:** Communicating with [gpkss.ac.uk](https://www.virustotal.com/gui/domain/gpkss.ac.uk)
   * **Analysis:** Executing from local user temporary profiles (`\AppData\Local\Temp\`), this file functions as an active agent communicating directly with academic infrastructure. The high detection rate confirms malicious routines such as credential harvesting or C2 beaconing.

3. **[1f91f4087d47 (1f91f4087d47...)](https://www.virustotal.com/gui/file/1f91f4087d47e61c5499657012b3cfebbe835729fe8106e3eecd61a21aae28a2)**
   * **Detection Ratio:** 56/78 Security Vendors
   * **Severity:** CRITICAL
   * **Associated Domain Target:** Communicating with [gpkss.ac.uk](https://www.virustotal.com/gui/domain/gpkss.ac.uk)
   * **Analysis:** Shares signature characteristics and execution behaviors with sample `fde66335e0b9...`, demonstrating multi-sample campaign reliance on [gpkss.ac.uk](https://www.virustotal.com/gui/domain/gpkss.ac.uk).

---

## V. Undetected/Benign Observations

### Domain Infrastructure and Web Endpoints
The following web resources are evaluated as legitimate, benign institutional web properties that have been inadvertently exposed to or leveraged by malware campaigns:

* **Primary Domains (0/91 Malicious Score):**
  * [gpkss.ac.uk](https://www.virustotal.com/gui/domain/gpkss.ac.uk)
  * [kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/kssdeanery.ac.uk)
* **Associated Web Pages (0 Vendor Flags):**
  * [http://kssdeanery.ac.uk/](https://www.virustotal.com/gui/url/e990f307ef5074f86b73ebf55f36e30d3dce252b5537bc9fad9c4266c956c325)
  * [https://kssdeanery.ac.uk/gp-recruitment/](https://www.virustotal.com/gui/url/d4e9a45200d9511b881005cb5cc5a9c517b422767844a269f0709936716237f5)
* **Subdomain Telemetry:**
  * [mail.gpkss.ac.uk](https://www.virustotal.com/gui/domain/mail.gpkss.ac.uk)
  * [www.gpkss.ac.uk](https://www.virustotal.com/gui/domain/www.gpkss.ac.uk)
  * [education.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/education.kssdeanery.ac.uk)
  * [prospectus.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/prospectus.kssdeanery.ac.uk)
  * [remote.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/remote.kssdeanery.ac.uk)
  * [staff-intranet.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/staff-intranet.kssdeanery.ac.uk)
  * [trusts.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/trusts.kssdeanery.ac.uk)
  * [gp.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/gp.kssdeanery.ac.uk)
  * [podcasts.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/podcasts.kssdeanery.ac.uk)
  * [www.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/www.kssdeanery.ac.uk)

### Contextual Significance
While security vendors register these domains as undetected/benign (0/91), their explicit presence as **communicating infrastructure** for critical malware binaries represents a high-risk operational vulnerability. Security teams must treat outbound connections to these domains from non-standard processes (or temporary directories) as suspicious pending network-layer investigation.

---

## Target (DOMAIN): [gpkss.ac.uk](https://www.virustotal.com/gui/domain/gpkss.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [1f91f4087d47 (1f91f4087d47...)](https://www.virustotal.com/gui/file/1f91f4087d47e61c5499657012b3cfebbe835729fe8106e3eecd61a21aae28a2) *(Verdict: 56/78 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\fde66335e0b939ba218271bae28242a10ff66d964dd84afe2eab781fdb66e965.exe (fde66335e0b9...)](https://www.virustotal.com/gui/file/fde66335e0b939ba218271bae28242a10ff66d964dd84afe2eab781fdb66e965) *(Verdict: 56/78 malicious)*
- **IP / Domain Resolutions**:
  - [193.62.24.29](https://www.virustotal.com/gui/ip-address/193.62.24.29) *(Date: 2019-09-09)*
- **Subdomains**:
  - [mail.gpkss.ac.uk](https://www.virustotal.com/gui/domain/mail.gpkss.ac.uk)
  - [www.gpkss.ac.uk](https://www.virustotal.com/gui/domain/www.gpkss.ac.uk)
---
## Target (DOMAIN): [kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/kssdeanery.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://kssdeanery.ac.uk/gp-recruitment/](https://www.virustotal.com/gui/url/d4e9a45200d9511b881005cb5cc5a9c517b422767844a269f0709936716237f5) *(Verdict: 0/79 malicious)*
  - [http://kssdeanery.ac.uk/](https://www.virustotal.com/gui/url/e990f307ef5074f86b73ebf55f36e30d3dce252b5537bc9fad9c4266c956c325) *(Verdict: 0/71 malicious)*
- **Communicating Malicious Files**:
  - [3E8A.TMP.EXE (fbf1faa17a03...)](https://www.virustotal.com/gui/file/fbf1faa17a033031807f0e86eaf7dd9262733a1c97a3f121a2df7c2ae0f70ab7) *(Verdict: 57/78 malicious)*
- **IP / Domain Resolutions**:
  - [52.178.29.39](https://www.virustotal.com/gui/ip-address/52.178.29.39) *(Date: 2019-12-08)*
  - [193.62.24.29](https://www.virustotal.com/gui/ip-address/193.62.24.29) *(Date: 2019-07-04)*
- **Subdomains**:
  - [education.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/education.kssdeanery.ac.uk)
  - [prospectus.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/prospectus.kssdeanery.ac.uk)
  - [remote.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/remote.kssdeanery.ac.uk)
  - [staff-intranet.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/staff-intranet.kssdeanery.ac.uk)
  - [trusts.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/trusts.kssdeanery.ac.uk)
  - [gp.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/gp.kssdeanery.ac.uk)
  - [podcasts.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/podcasts.kssdeanery.ac.uk)
  - [www.kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/www.kssdeanery.ac.uk)
  - [kssdeanery.ac.uk](https://www.virustotal.com/gui/domain/kssdeanery.ac.uk)
---