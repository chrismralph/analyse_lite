# GTI Analysis Report
Generated on: 2026-07-31 13:29:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain target **[rluk.ac.uk](https://www.virustotal.com/gui/domain/rluk.ac.uk)** utilizing multi-vendor threat telemetry aggregated via VirusTotal/GTI. 

### Key Findings
* **Target Domain**: **[rluk.ac.uk](https://www.virustotal.com/gui/domain/rluk.ac.uk)**
* **Verdict**: **UNDETECTED** (0/91 security vendors flagged malicious activity)
* **Severity Level**: **NONE**
* **Active Threats**: No malicious payloads, active campaign indicators, or C2 operational infrastructure were detected in association with this primary domain or its subdomains.
* **Attack Surface Observations**: Analysis of associated subdomains revealed multiple active and historical staging environments (e.g., **[staging2.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging2.rluk.ac.uk)**, **[staging9.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging9.rluk.ac.uk)**). While benign, publicly resolvable staging environments present a hygiene risk if left unmonitored or unauthenticated.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on current GTI telemetry, there are **no known Threat Actors** associated with **[rluk.ac.uk](https://www.virustotal.com/gui/domain/rluk.ac.uk)** or its direct infrastructure. 

### Campaign Analysis
No active cyber exploitation, phishing, or malware distribution campaigns were identified linking to this domain or its subdomains. 

*Analyst Note:* Although no active threat campaigns currently leverage this infrastructure, educational and academic domains (.ac.uk) are frequently targeted for credential harvesting and spear-phishing by advanced persistent threat (APT) groups. Regular monitoring of exposed subdomains is recommended to prevent domain spoofing or unauthorized subdomain takeover.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations
1. **Subdomain Attack Surface Management**: Audit publicly accessible staging subdomains such as **[staging2.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging2.rluk.ac.uk)**, **[staging5.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging5.rluk.ac.uk)**, **[staging6.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging6.rluk.ac.uk)**, and **[staging9.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging9.rluk.ac.uk)**. Ensure these environments require authentication and are restricted from public indexers.
2. **DNS & Certificate Monitoring**: Implement continuous monitoring for potential typosquatting or brand impersonation targeting **[rluk.ac.uk](https://www.virustotal.com/gui/domain/rluk.ac.uk)**.
3. **Infrastructure Hygiene**: Validate historical IP resolutions to ensure unused DNS A-records are purged, reducing risks related to stale DNS records.

### YARA Rule Syntax (Proactive Threat Hunting Baseline)
Because no malicious payloads were identified in this telemetry dataset, the following generic hunting rule is provided to detect common web shell injection attempts targeting academic web servers:

```yara
rule WebServer_Generic_Webshell_Hunting {
    meta:
        description = "Generic hunting rule for web shell artifacts on hosting environments"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $p1 = "eval(base64_decode(" ascii wide case_insensitive
        $p2 = "system($_GET[" ascii wide case_insensitive
        $p3 = "passthru($_POST[" ascii wide case_insensitive
        $p4 = "shell_exec(" ascii wide case_insensitive
    condition:
        uint32(0) != 0x464C457F and any of ($p*)
}
```

### Network Blocklist Candidates
* **Malicious IPs**: None. (Blocking historical resolutions **[35.214.5.221](https://www.virustotal.com/gui/ip-address/35.214.5.221)**, **[77.104.180.39](https://www.virustotal.com/gui/ip-address/77.104.180.39)**, or **[79.125.127.138](https://www.virustotal.com/gui/ip-address/79.125.127.138)** is **NOT recommended**, as they are benign host servers).
* **Malicious Domains**: None.

---

## IV. Key Threats Identified

No critical, high, or medium malicious file threats or malicious infrastructure links were identified in the telemetry dataset provided. 

| Severity | File Name / Entity | Hash / Link | Threat Classification | Status |
| :--- | :--- | :--- | :--- | :--- |
| **CRITICAL** | None Identified | N/A | N/A | N/A |
| **HIGH** | None Identified | N/A | N/A | N/A |
| **MEDIUM** | None Identified | N/A | N/A | N/A |
| **LOW** | Staging Subdomains | **[staging9.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging9.rluk.ac.uk)** | Attack Surface Risk | Active / Benign |

---

## V. Undetected/Benign Observations

All infrastructure components analyzed returned clean engine verdicts (0 detections across all vendors).

### 1. Main Target & Web Endpoints
* **[rluk.ac.uk](https://www.virustotal.com/gui/domain/rluk.ac.uk)** (0/91 Security Vendors Flagged - Clean)
* **[https://rluk.ac.uk/](https://www.virustotal.com/gui/url/82b84ecdbaeec1c350894f6883eb07fc9587a4163933f6cd2b2d20ad04a3b07b)** (0/92 Security Vendors Flagged)
* **[https://www.rluk.ac.uk/](https://www.virustotal.com/gui/url/d5d58f5df4cbfe92288b2495c765845b8b3eef986262f19141418844e6a37457)** (0/93 Security Vendors Flagged)
* **[http://rluk.ac.uk/](https://www.virustotal.com/gui/url/44ff17148bf59e65444187d06954edd988a527641f48f3a180b5d739735bd00d)** (0/92 Security Vendors Flagged)

### 2. Historical IP Resolutions
* **[35.214.5.221](https://www.virustotal.com/gui/ip-address/35.214.5.221)** (Google Cloud Platform - Last observed: 2020-07-20)
* **[77.104.180.39](https://www.virustotal.com/gui/ip-address/77.104.180.39)** (SG hosting - Last observed: 2019-11-23)
* **[79.125.127.138](https://www.virustotal.com/gui/ip-address/79.125.127.138)** (Amazon Web Services AWS - Last observed: 2018-06-11)

### 3. Enumerated Subdomains
The following associated subdomains are categorized as legitimate, non-malicious infrastructure:
* **[www.rluk.ac.uk](https://www.virustotal.com/gui/domain/www.rluk.ac.uk)**
* **[research.rluk.ac.uk](https://www.virustotal.com/gui/domain/research.rluk.ac.uk)**
* **[dcdc.rluk.ac.uk](https://www.virustotal.com/gui/domain/dcdc.rluk.ac.uk)**
* **[strategy.rluk.ac.uk](https://www.virustotal.com/gui/domain/strategy.rluk.ac.uk)**
* **[strategy22-25.rluk.ac.uk](https://www.virustotal.com/gui/domain/strategy22-25.rluk.ac.uk)**
* **[staging2.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging2.rluk.ac.uk)**
* **[staging5.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging5.rluk.ac.uk)**
* **[staging6.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging6.rluk.ac.uk)**
* **[staging9.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging9.rluk.ac.uk)**

*Conclusion:* The overall posture for **[rluk.ac.uk](https://www.virustotal.com/gui/domain/rluk.ac.uk)** is safe with zero active indicators of compromise (IOCs). Standard monitoring practices should continue.

---

## Target (DOMAIN): [rluk.ac.uk](https://www.virustotal.com/gui/domain/rluk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rluk.ac.uk/](https://www.virustotal.com/gui/url/82b84ecdbaeec1c350894f6883eb07fc9587a4163933f6cd2b2d20ad04a3b07b) *(Verdict: 0/92 malicious)*
  - [https://www.rluk.ac.uk/](https://www.virustotal.com/gui/url/d5d58f5df4cbfe92288b2495c765845b8b3eef986262f19141418844e6a37457) *(Verdict: 0/93 malicious)*
  - [http://rluk.ac.uk/](https://www.virustotal.com/gui/url/44ff17148bf59e65444187d06954edd988a527641f48f3a180b5d739735bd00d) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.5.221](https://www.virustotal.com/gui/ip-address/35.214.5.221) *(Date: 2020-07-20)*
  - [77.104.180.39](https://www.virustotal.com/gui/ip-address/77.104.180.39) *(Date: 2019-11-23)*
  - [79.125.127.138](https://www.virustotal.com/gui/ip-address/79.125.127.138) *(Date: 2018-06-11)*
- **Subdomains**:
  - [strategy22-25.rluk.ac.uk](https://www.virustotal.com/gui/domain/strategy22-25.rluk.ac.uk)
  - [research.rluk.ac.uk](https://www.virustotal.com/gui/domain/research.rluk.ac.uk)
  - [dcdc.rluk.ac.uk](https://www.virustotal.com/gui/domain/dcdc.rluk.ac.uk)
  - [staging9.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging9.rluk.ac.uk)
  - [rluk.ac.uk](https://www.virustotal.com/gui/domain/rluk.ac.uk)
  - [strategy.rluk.ac.uk](https://www.virustotal.com/gui/domain/strategy.rluk.ac.uk)
  - [staging6.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging6.rluk.ac.uk)
  - [staging5.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging5.rluk.ac.uk)
  - [staging2.rluk.ac.uk](https://www.virustotal.com/gui/domain/staging2.rluk.ac.uk)
  - [www.rluk.ac.uk](https://www.virustotal.com/gui/domain/www.rluk.ac.uk)
---