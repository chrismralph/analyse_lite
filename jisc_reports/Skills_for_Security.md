# GTI Analysis Report
Generated on: 2026-07-31 13:33:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This report presents a threat intelligence assessment of the domain target **[skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/skillsforsecurity.ac.uk)** based on aggregated telemetry and intelligence data retrieved on July 31, 2026. 

Based on multi-engine vendor analysis across 91 security vendors, **[skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/skillsforsecurity.ac.uk)** has been evaluated with a overall verdict of **UNDETECTED** (0/91 engine detections) and carries a severity rating of **NONE**. Associated web endpoints, including **[https://www.skillsforsecurity.ac.uk/](https://www.virustotal.com/gui/url/172f16fde6e95391ac98747e931f8dab746550bfb509bbc20bd3b6e69dd49e1c)**, similarly showed no malicious activity (0/92 vendor detections).

Historical DNS resolutions demonstrate consistent hosting across dedicated IP ranges, specifically **[185.103.116.11](https://www.virustotal.com/gui/ip-address/185.103.116.11)**, **[185.103.119.77](https://www.virustotal.com/gui/ip-address/185.103.119.77)**, and **[185.103.119.72](https://www.virustotal.com/gui/ip-address/185.103.119.72)**. There is currently no telemetry linking this infrastructure to active cyber threats, phishing campaigns, or malicious payload dissemination.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
* **Identified Actors**: None.
* **Analysis**: Analysis of the current threat telemetry and infrastructure relationships for **[skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/skillsforsecurity.ac.uk)** reveals no attribution to known Advanced Persistent Threat (APT) groups, financially motivated threat actors, or cybercrime syndicates.

### Associated Campaigns
* **Identified Campaigns**: None.
* **Analysis**: There are no operational campaigns currently leveraging **[skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/skillsforsecurity.ac.uk)**, its subdomain **[www.skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/www.skillsforsecurity.ac.uk)**, or associated network infrastructure for command-and-control (C2), staging, or malware delivery.

---

## III. Actionable Summary

### Recommended Remediation Steps
1. **Maintain Baseline Monitoring**: Continue automated DNS and domain integrity monitoring for **[skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/skillsforsecurity.ac.uk)** to detect potential future domain typosquatting or unauthorized DNS modifications.
2. **Infrastructure Auditing**: Review historical hosting providers associated with **[185.103.116.11](https://www.virustotal.com/gui/ip-address/185.103.116.11)**, **[185.103.119.77](https://www.virustotal.com/gui/ip-address/185.103.119.77)**, and **[185.103.119.72](https://www.virustotal.com/gui/ip-address/185.103.119.72)** to ensure secure DNS pointer records and routing configuration.
3. **Proactive Hunting**: Deploy proactive threat hunting rules to monitor network traffic for anomalous subdomains or unauthorized requests directed at related infrastructure.

### YARA Hunting Rule
Although no malicious file samples were identified in the telemetry, the following YARA rule can be deployed to hunt for memory or file artifacts attempting to reference or spoof the domain infrastructure of **[skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/skillsforsecurity.ac.uk)**:

```yara
rule Proactive_Domain_Hunting_SkillsForSecurity {
    meta:
        description = "Detects references to skillsforsecurity domain infrastructure in binaries or memory dumps"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $domain = "skillsforsecurity.ac.uk" ascii wide nocase
        $subdomain = "www.skillsforsecurity.ac.uk" ascii wide nocase
        $url = "https://www.skillsforsecurity.ac.uk/" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist Candidates
* **Domains / URLs**:
  * **[skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/skillsforsecurity.ac.uk)** (*Status: Benign / Allowlist candidate*)
  * **[www.skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/www.skillsforsecurity.ac.uk)** (*Status: Benign / Allowlist candidate*)
  * **[https://www.skillsforsecurity.ac.uk/](https://www.virustotal.com/gui/url/172f16fde6e95391ac98747e931f8dab746550bfb509bbc20bd3b6e69dd49e1c)** (*Status: Benign*)
* **IP Address History**:
  * **[185.103.116.11](https://www.virustotal.com/gui/ip-address/185.103.116.11)** (*Status: Neutral / Monitor*)
  * **[185.103.119.77](https://www.virustotal.com/gui/ip-address/185.103.119.77)** (*Status: Neutral / Monitor*)
  * **[185.103.119.72](https://www.virustotal.com/gui/ip-address/185.103.119.72)** (*Status: Neutral / Monitor*)

---

## IV. Key Threats Identified

A comprehensive evaluation of the data indicates **no malicious file objects, drops, or payloads** associated with the target domain.

* **Critical Severity Threats**: None identified.
* **High Severity Threats**: None identified.
* **Medium Severity Threats**: None identified.
* **Low Severity Threats**: None identified.

---

## V. Undetected/Benign Observations

### Domain & URL Infrastructure
* **Target Domain**: **[skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/skillsforsecurity.ac.uk)**
  * **Detection Score**: 0/91 vendors flagged this domain.
  * **Purpose**: Primary domain for an academic/training security organization (`.ac.uk` top-level domain).
* **Subdomains**: **[www.skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/www.skillsforsecurity.ac.uk)**
  * **Purpose**: Public web portal endpoint for user traffic.
* **Associated Web Request**: **[https://www.skillsforsecurity.ac.uk/](https://www.virustotal.com/gui/url/172f16fde6e95391ac98747e931f8dab746550bfb509bbc20bd3b6e69dd49e1c)**
  * **Detection Score**: 0/92 vendors flagged as malicious.
  * **Purpose**: HTTPS index page for legitimate web traffic.

### Historical IP Resolutions
The domain **[skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/skillsforsecurity.ac.uk)** has consistently resolved to benign hosting infrastructure across the following IP addresses:
1. **[185.103.116.11](https://www.virustotal.com/gui/ip-address/185.103.116.11)** (Observed: 2025-11-24)
2. **[185.103.119.77](https://www.virustotal.com/gui/ip-address/185.103.119.77)** (Observed: 2025-08-19)
3. **[185.103.119.72](https://www.virustotal.com/gui/ip-address/185.103.119.72)** (Observed: 2021-07-14)

All observed historical resolution endpoints reflect standard web hosting practices without indications of malicious compromise or malicious co-hosting behavior.

---

## Target (DOMAIN): [skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/skillsforsecurity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.skillsforsecurity.ac.uk/](https://www.virustotal.com/gui/url/172f16fde6e95391ac98747e931f8dab746550bfb509bbc20bd3b6e69dd49e1c) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [185.103.116.11](https://www.virustotal.com/gui/ip-address/185.103.116.11) *(Date: 2025-11-24)*
  - [185.103.119.77](https://www.virustotal.com/gui/ip-address/185.103.119.77) *(Date: 2025-08-19)*
  - [185.103.119.72](https://www.virustotal.com/gui/ip-address/185.103.119.72) *(Date: 2021-07-14)*
- **Subdomains**:
  - [www.skillsforsecurity.ac.uk](https://www.virustotal.com/gui/domain/www.skillsforsecurity.ac.uk)
---