# GTI Analysis Report
Generated on: 2026-07-31 13:01:52


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Assessment of `dentalschoolscouncil.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  
**Target Assessed:** [dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/dentalschoolscouncil.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain [dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/dentalschoolscouncil.ac.uk), an educational and institutional web property based in the United Kingdom (`.ac.uk`). Aggregated telemetry across **91 security vendors** confirms an overall threat verdict of **UNDETECTED** with a **NONE** severity rating. 

Key telemetry highlights:
- **Zero Malicious Flags:** Neither the root domain, its primary endpoints, nor its historical subdomains exhibited malicious detections across security engines.
- **Infrastructure History:** The domain has historically resolved across four distinct IP addresses between 2015 and 2020, representing standard infrastructure migration over time (including Google Cloud Platform resources).
- **Attack Surface Findings:** Multiple staging subdomains ([staging1.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging1.dentalschoolscouncil.ac.uk), [staging2.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging2.dentalschoolscouncil.ac.uk), [staging3.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging3.dentalschoolscouncil.ac.uk)) and a Voice-over-IP/SIP portal ([sip.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/sip.dentalschoolscouncil.ac.uk)) were identified. While currently undetected, publicly exposed development and telephony subdomains represent structural surface areas that require continuous governance to prevent credential exposure or unauthenticated access.

Overall risk remains **Low to Minimal**. No active compromise, malicious payload delivery, or adversary infrastructure connection was observed in the evaluated GTI telemetry.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry:
- **Identified Threat Actors:** **None.**
- **Associated Campaigns:** **None.**

No threat actor attribution, Advanced Persistent Threat (APT) activity, or ongoing malware campaigns have been linked to [dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/dentalschoolscouncil.ac.uk) or any of its sub-infrastructure. The domain exhibits patterns consistent with a legitimate academic/institutional organization.

---

## III. Actionable Summary

### Prioritized Remediation & Surface Hardening Steps

1. **Audit Exposed Staging Environments:**
   - Inspect [staging1.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging1.dentalschoolscouncil.ac.uk), [staging2.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging2.dentalschoolscouncil.ac.uk), and [staging3.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging3.dentalschoolscouncil.ac.uk). Ensure these non-production environments are protected by strict IP whitelisting or underlying authentication, or decommission them if obsolete.

2. **Hardening Telephony/SIP Gateways:**
   - Review access controls on [sip.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/sip.dentalschoolscouncil.ac.uk) to prevent SIP brute-forcing or unauthorized VoIP traffic routing.

3. **Domain & DNS Monitoring:**
   - Maintain continuous DNS monitoring over the active resolution points to detect unauthorized IP changes, potential subdomain takeover vectors, or cache poisoning attacks.

---

### Detection Artefacts: Proactive YARA Rule

Because no malicious binary payloads or malicious web scripts were identified in this target dataset, the following proactive baseline YARA rule is drafted to detect common PHP/ASP web shells commonly deployed by adversaries when compromising exposed educational web servers or staging portals.

```yara
rule WebShell_Generic_Academic_Baseline_Hunt {
    meta:
        description = "Proactive threat hunt rule for common web shell indicators on web infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $s1 = "eval(base64_decode(" ascii wide
        $s2 = "system($_POST[" ascii wide
        $s3 = "passthru($_GET[" ascii wide
        $s4 = "shell_exec(" ascii wide
        $s5 = "cmd.exe /c" ascii wide
    condition:
        2 of ($s*)
}
```

---

### Network Blocklist Candidates

#### Malicious IPs
* **None Identified** in current security engine evaluation. Historical resolution IPs associated with legitimate hostings are recorded below for audit reference:
  - [35.214.60.93](https://www.virustotal.com/gui/ip-address/35.214.60.93) *(Google Cloud Infrastructure - Neutral/Benign)*
  - [77.104.180.30](https://www.virustotal.com/gui/ip-address/77.104.180.30) *(Neutral/Benign)*
  - [82.71.205.5](https://www.virustotal.com/gui/ip-address/82.71.205.5) *(Neutral/Benign)*
  - [109.108.136.59](https://www.virustotal.com/gui/ip-address/109.108.136.59) *(Neutral/Benign)*

#### Malicious Domains & URLs
* **None Identified.** Target domain [dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/dentalschoolscouncil.ac.uk) and associated subdomains show 0 malicious engine detections and **should NOT be blocked** under standard operations.

---

## IV. Key Threats Identified

A thorough scan of vendor engine outputs for files and infrastructure linked to the target yielded zero malicious threat detections.

| Categorization | File Hash / Artefact | Severity | Vendor Detections | Analysis Summary |
| :--- | :--- | :--- | :--- | :--- |
| **Critical Threats** | *None* | N/A | 0 Engine Hits | No critical threats found. |
| **High Severity** | *None* | N/A | 0 Engine Hits | No high-severity threats found. |
| **Medium Severity**| *None* | N/A | 0 Engine Hits | No medium-severity threats found. |
| **Low Severity**   | *None* | N/A | 0 Engine Hits | No low-severity threats found. |

---

## V. Undetected / Benign Observations

All assets associated with [dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/dentalschoolscouncil.ac.uk) within the dataset evaluated as benign or undetected by global security vendors. Below is the full breakdown of reviewed endpoints and technical infrastructure:

### Target Domain Evaluation
* **[dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/dentalschoolscouncil.ac.uk)**
  * **Verdict:** 0/91 Security Vendors Flagged As Malicious.
  * **Assessment:** Clean institutional root domain.

### Contacted / Associated URLs
* [https://dentalschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/c702f6d813d02953035220ff4c3b6f145c5e676d733c6a844b64db3ada1ee03a) *(0/93 Vendor Detections)* — Primary secure homepage.
* [https://www.dentalschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/c0241efe0d97f6d1a8264976b9e02853a56ba8585a76ec9ba1a7d5748948a71b) *(0/93 Vendor Detections)* — Primary secure WWW endpoint.
* [http://dentalschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/c6a018ae68b672fd2d5f44eee832b96aae4827155dc98cb517ffe65fac44543e) *(0/93 Vendor Detections)* — Standard HTTP redirect entry.
* [http://www.dentalschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/6643ecfa7709f2befaae39f5398abec90aa08c199df16cdcea68f608d060f205) *(0/98 Vendor Detections)* — Standard HTTP WWW entry.

### Associated Subdomain Infrastructure
* [www.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/www.dentalschoolscouncil.ac.uk) — Primary public web application host.
* [sip.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/sip.dentalschoolscouncil.ac.uk) — Telephony Session Initiation Protocol (SIP) endpoint.
* [staging1.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging1.dentalschoolscouncil.ac.uk) — Pre-production development environment 1.
* [staging2.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging2.dentalschoolscouncil.ac.uk) — Pre-production development environment 2.
* [staging3.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging3.dentalschoolscouncil.ac.uk) — Pre-production development environment 3.

### Historical IP Resolutions
* [35.214.60.93](https://www.virustotal.com/gui/ip-address/35.214.60.93) *(First Recorded: 2020-07-20)* — Google Cloud Platform infrastructure.
* [77.104.180.30](https://www.virustotal.com/gui/ip-address/77.104.180.30) *(First Recorded: 2019-12-03)* — Web hosting provider IP address.
* [82.71.205.5](https://www.virustotal.com/gui/ip-address/82.71.205.5) *(First Recorded: 2018-03-15)* — ISP/Hosting provider IP address.
* [109.108.136.59](https://www.virustotal.com/gui/ip-address/109.108.136.59) *(First Recorded: 2015-02-17)* — Legacy resolution host.

**Conclusion:** The infrastructure appears well-maintained with no active intelligence indicating malware propagation, phishing hosting, or C2 activities. Standard attack surface maintenance on staging subdomains is the sole operational recommendation.

---

## Target (DOMAIN): [dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/dentalschoolscouncil.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://dentalschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/c702f6d813d02953035220ff4c3b6f145c5e676d733c6a844b64db3ada1ee03a) *(Verdict: 0/93 malicious)*
  - [https://www.dentalschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/c0241efe0d97f6d1a8264976b9e02853a56ba8585a76ec9ba1a7d5748948a71b) *(Verdict: 0/93 malicious)*
  - [http://dentalschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/c6a018ae68b672fd2d5f44eee832b96aae4827155dc98cb517ffe65fac44543e) *(Verdict: 0/93 malicious)*
  - [http://www.dentalschoolscouncil.ac.uk/](https://www.virustotal.com/gui/url/6643ecfa7709f2befaae39f5398abec90aa08c199df16cdcea68f608d060f205) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.60.93](https://www.virustotal.com/gui/ip-address/35.214.60.93) *(Date: 2020-07-20)*
  - [77.104.180.30](https://www.virustotal.com/gui/ip-address/77.104.180.30) *(Date: 2019-12-03)*
  - [82.71.205.5](https://www.virustotal.com/gui/ip-address/82.71.205.5) *(Date: 2018-03-15)*
  - [109.108.136.59](https://www.virustotal.com/gui/ip-address/109.108.136.59) *(Date: 2015-02-17)*
- **Subdomains**:
  - [dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/dentalschoolscouncil.ac.uk)
  - [staging2.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging2.dentalschoolscouncil.ac.uk)
  - [sip.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/sip.dentalschoolscouncil.ac.uk)
  - [staging1.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging1.dentalschoolscouncil.ac.uk)
  - [staging3.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/staging3.dentalschoolscouncil.ac.uk)
  - [www.dentalschoolscouncil.ac.uk](https://www.virustotal.com/gui/domain/www.dentalschoolscouncil.ac.uk)
---