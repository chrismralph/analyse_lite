# GTI Analysis Report
Generated on: 2026-07-31 13:49:04


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the domain [emttp.ac.uk](https://www.virustotal.com/gui/domain/emttp.ac.uk) utilizing VirusTotal and Google Threat Intelligence (GTI) aggregated telemetry. As of July 31, 2026, the overall risk posture for this target domain is evaluated as **NONE / UNDETECTED**. 

Out of 91 security vendors evaluated, **0 vendors** flagged [emttp.ac.uk](https://www.virustotal.com/gui/domain/emttp.ac.uk) as malicious or suspicious. Historical network communications, associated endpoints, and domain resolutions indicate benign operational activity consistent with an academic/institutional entity (`.ac.uk`). Historical IP address mappings reveal connectivity to infrastructure including [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) and [212.110.170.141](https://www.virustotal.com/gui/ip-address/212.110.170.141). No malicious file payloads, active C2 channels, or exploit kits were observed communicating with this infrastructure in the provided dataset.

---

## II. Threat Actors and Campaigns

Based on current GTI telemetry and VirusTotal correlation engines, **no known Threat Actors or active Threat Campaigns** are linked to [emttp.ac.uk](https://www.virustotal.com/gui/domain/emttp.ac.uk) or its subdomains.

### Deep Analysis & Strategic Threat Context
While no active Advanced Persistent Threat (APT) or cybercrime syndicate is currently tied to this domain:
* **Academic/Institutional Sector Targeting**: Academic infrastructure (`.ac.uk`) is routinely targeted by adversaries for credential harvesting, research theft, or misuse as trusted relay nodes in spear-phishing campaigns.
* **Infrastructure Hijacking Risks**: Legitimate, clean domains with legacy IP resolutions—such as [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)—must be monitored to ensure stale DNS records do not lead to subdomain takeover or elastic IP abuse.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce Strict HTTPS Enforcement**: Transition all web traffic from cleartext [http://emttp.ac.uk/](https://www.virustotal.com/gui/url/92816edd28b8327b1c7fd7f251fac476bb466f44947edaf24cd81cd531cc7c8f) to secure endpoints [https://www.emttp.ac.uk/](https://www.virustotal.com/gui/url/591a34694fb91787e97a3f49a157c6f0d7f0fd4496e3c03e9661477e06a4a321) using HTTP Strict Transport Security (HSTS).
2. **DNS Record Auditing**: Audit historical IP resolutions, specifically [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) and [212.110.170.141](https://www.virustotal.com/gui/ip-address/212.110.170.141), to confirm active ownership and prevent dangling DNS vulnerabilities across [www.emttp.ac.uk](https://www.virustotal.com/gui/domain/www.emttp.ac.uk).
3. **Continuous Asset Monitoring**: Integrate telemetry logging for subdomains including [www.emttp.ac.uk](https://www.virustotal.com/gui/domain/www.emttp.ac.uk) to detect unmapped endpoint exposure.

### Draft YARA Rule Syntax
*(Note: As no malicious files were detected in the dataset, the following detection rule is structured for proactive threat hunting against suspicious web scripts or credential harvesting templates attempting to spoof institutional domain infrastructure).*

```yara
rule ThreatHunt_Generic_Academic_Phishing_Spoof {
    meta:
        description = "Detects generic credential harvesting scripts attempting to spoof academic portals"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        reference = "Internal Threat Intelligence Assessment"
    strings:
        $phish1 = "login_form" ascii nocase
        $phish2 = "password_input" ascii nocase
        $auth1 = "ac.uk" ascii nocase
        $script = "<script language=\"JavaScript\">" ascii nocase
    condition:
        uint16(0) == 0x3C21 or uint16(0) == 0x3C68 // Starts with HTML tags ('<!' or '<h')
        and all of ($phish*)
        and $auth1
}
```

### Network Monitoring & Indicator Candidates
Below are the network indicators identified in the telemetry. While currently unflagged, they are cataloged for operational monitoring and defensive perimeter auditing:

* **Domain Candidates for Monitoring**:
  * [emttp.ac.uk](https://www.virustotal.com/gui/domain/emttp.ac.uk) (Verdict: Clean)
  * [www.emttp.ac.uk](https://www.virustotal.com/gui/domain/www.emttp.ac.uk) (Subdomain)
* **IP Address Candidates for Monitoring**:
  * [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) (Historical AWS Resolution)
  * [212.110.170.141](https://www.virustotal.com/gui/ip-address/212.110.170.141) (Historical ISP Resolution)

---

## IV. Key Threats Identified

No malicious files, binary payloads, or active malware threats were identified in this telemetry dataset. Threat categorization based on risk levels is as follows:

| Severity Level | Threat Description | Associated Indicators | Vendor Detection |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | *None Identified* | N/A | N/A |
| **HIGH** | *None Identified* | N/A | N/A |
| **MEDIUM** | *None Identified* | N/A | N/A |
| **INFORMATIONAL** | Unencrypted Web Protocol Endpoint | [http://emttp.ac.uk/](https://www.virustotal.com/gui/url/92816edd28b8327b1c7fd7f251fac476bb466f44947edaf24cd81cd531cc7c8f) | 0/71 Vendors |

---

## V. Undetected/Benign Observations

Detailed analysis of the submitted dataset confirms that all assets are classified as benign or undetected by security telemetry.

### Domain & Subdomain Analysis
* **Primary Target**: [emttp.ac.uk](https://www.virustotal.com/gui/domain/emttp.ac.uk) evaluated with a verdict of `0/91` vendor detections.
* **Subdomains**: [www.emttp.ac.uk](https://www.virustotal.com/gui/domain/www.emttp.ac.uk) was resolved as an active host associated with the root domain.

### URL Analysis
* **HTTPS Protocol**: [https://www.emttp.ac.uk/](https://www.virustotal.com/gui/url/591a34694fb91787e97a3f49a157c6f0d7f0fd4496e3c03e9661477e06a4a321) returned `0/96` vendor flags, confirming standard secure operational status.
* **HTTP Protocol**: [http://emttp.ac.uk/](https://www.virustotal.com/gui/url/92816edd28b8327b1c7fd7f251fac476bb466f44947edaf24cd81cd531cc7c8f) returned `0/71` vendor flags.

### IP Resolution History
* **[54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)**: Recorded on `2019-10-28`. Associated with Amazon Web Services (AWS) infrastructure (`eu-west-1` region). No malicious verdicts associated.
* **[212.110.170.141](https://www.virustotal.com/gui/ip-address/212.110.170.141)**: Recorded on `2018-04-30`. Associated with UK network service provider hosting. No malicious verdicts associated.

**Conclusion**: The target domain [emttp.ac.uk](https://www.virustotal.com/gui/domain/emttp.ac.uk) poses **no current threat** to the organization. Standard cybersecurity posture maintenance and regular DNS hygiene are recommended.

---

## Target (DOMAIN): [emttp.ac.uk](https://www.virustotal.com/gui/domain/emttp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.emttp.ac.uk/](https://www.virustotal.com/gui/url/591a34694fb91787e97a3f49a157c6f0d7f0fd4496e3c03e9661477e06a4a321) *(Verdict: 0/96 malicious)*
  - [http://emttp.ac.uk/](https://www.virustotal.com/gui/url/92816edd28b8327b1c7fd7f251fac476bb466f44947edaf24cd81cd531cc7c8f) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2019-10-28)*
  - [212.110.170.141](https://www.virustotal.com/gui/ip-address/212.110.170.141) *(Date: 2018-04-30)*
- **Subdomains**:
  - [www.emttp.ac.uk](https://www.virustotal.com/gui/domain/www.emttp.ac.uk)
---