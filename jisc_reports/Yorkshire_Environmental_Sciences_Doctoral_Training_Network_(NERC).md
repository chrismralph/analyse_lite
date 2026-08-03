# GTI Analysis Report
Generated on: 2026-07-31 13:50:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `yes-dtn.ac.uk`

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the academic domain [yes-dtn.ac.uk](https://www.virustotal.com/gui/domain/yes-dtn.ac.uk) using aggregated Global Threat Intelligence (GTI) telemetry. The assessment evaluated domain reputation, associated network infrastructure, historical IP resolutions, active subdomains, and communicated URLs.

**Key Findings:**
* **Overall Assessment:** **UNDETECTED** (0/91 vendor detections).
* **Overall Risk Severity:** **NONE / INFORMATIONAL**.
* **Domain Context:** The target represents a legitimate UK higher education research domain associated with the NERC-funded Doctoral Training Network (Yorkshire, Edinburgh, and Sheffield DTN/YES DTN).
* **Infrastructure Analysis:** The domain resolves to enterprise hosting infrastructure managed across multiple IP addresses: [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21), [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20), [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11), and [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10). No malicious infrastructure overlap or malicious payload associations were detected.

---

## II. Threat Actors and Campaigns

Based on current multi-engine intelligence data and telemetry mapping:

* **Identified Threat Actors:** **None.** No Advanced Persistent Threat (APT) groups, threat syndicates, or cybercrime actors have been correlated with [yes-dtn.ac.uk](https://www.virustotal.com/gui/domain/yes-dtn.ac.uk) or its linked IP infrastructure.
* **Active Campaigns:** **None.** There is no indication that this domain is involved in active phishing campaigns, malware staging, command-and-control (C2) operations, or drive-by download activities.

**Analytical Context:** While educational and research sectors (`.ac.uk`) are frequent targets for spear-phishing and intellectual property theft, current intelligence indicates that [yes-dtn.ac.uk](https://www.virustotal.com/gui/domain/yes-dtn.ac.uk) remains uncompromised and is functioning strictly as an operational academic platform.

---

## III. Actionable Summary

### Prioritized Remediation & Posture Maintenance Steps

1. **Maintain Standard Defense Baseline:** No immediate blocklisting or domain remediation is required for [yes-dtn.ac.uk](https://www.virustotal.com/gui/domain/yes-dtn.ac.uk) or its resolved IP infrastructure.
2. **Proactive Monitoring:** Continue regular DNS and web application scanning on internal asset boundaries to detect potential future compromised subdomains or typosquatted lookalikes.
3. **Phishing Detection Rule:** Deploy preventive content rules aimed at detecting unauthorized impersonation of academic domain structures (`.ac.uk`).

### YARA Rule (Proactive Academic Phishing Detection Template)

Since no malicious payloads were identified in the evaluated dataset, the following YARA rule is provided as a proactive threat-hunting control to detect potential spoofed academic login portals or malicious HTM/HTML landing pages targeting `.ac.uk` credentials:

```yara
rule Proactive_Academic_Phishing_Landing_Page {
    meta:
        description = "Detects generic phishing templates targeting UK academic domain user credentials"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $html_head = "<!DOCTYPE html" ascii wide nocase
        $html_tag  = "<html" ascii wide nocase
        
        $academic_ref = "ac.uk" ascii wide nocase
        
        $login_field1 = "type=\"password\"" ascii wide nocase
        $login_field2 = "name=\"password\"" ascii wide nocase
        $login_field3 = "login" ascii wide nocase
    condition:
        ($html_head at 0 or $html_tag) and
        $academic_ref and
        2 of ($login_field*)
}
```

### Network Blocklist Candidates

* **Malicious IPs:** **None.**
* **Malicious Domains:** **None.**

*Note: The IPs [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21), [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20), [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11), and [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) are legitimate host infrastructure and **must not** be placed on egress blocklists.*

---

## IV. Key Threats Identified

No malicious files, malicious network communication objects, or severe threats were observed within the dataset.

| Threat Severity | Identified Threats / File Hashes | Description & Context |
| :--- | :--- | :--- |
| **Critical** | None | No Critical risk items identified. |
| **High** | None | No High risk items identified. |
| **Medium** | None | No Medium risk items identified. |
| **Low** | None | No Low risk items identified. |

---

## V. Undetected/Benign Observations

All assessed artifacts associated with [yes-dtn.ac.uk](https://www.virustotal.com/gui/domain/yes-dtn.ac.uk) returned clean verdicts across vendor engines. Below is a detailed breakdown of the benign telemetry:

### 1. Main Domain & Subdomain Infrastructure
* **Domain:** [yes-dtn.ac.uk](https://www.virustotal.com/gui/domain/yes-dtn.ac.uk)
  * **Vendor Verdict:** 0/91 detections (Undetected).
  * **Role:** Primary web endpoint for the UK Doctoral Training Network.
* **Subdomains:**
  * [yes-dtn.ac.uk](https://www.virustotal.com/gui/domain/yes-dtn.ac.uk)

### 2. Associated Web Application URLs
All associated endpoints are standard, public-facing web pages hosting academic information, research program updates, and student placement details:

* [https://yes-dtn.ac.uk/](https://www.virustotal.com/gui/url/7327b03dcd9152c4e2a4db7a9b91e3196b2bdda7da4d5afbafd9cc22ed6e9572) *(0/96 malicious)* - Root HTTPS landing page.
* [http://yes-dtn.ac.uk/](https://www.virustotal.com/gui/url/01fd2dd176c6c60e5d4a73d479b6f82863bbcb7568207ff640dd27084efbdb28) *(0/96 malicious)* - Root HTTP redirect endpoint.
* [https://yes-dtn.ac.uk/application-information/](https://www.virustotal.com/gui/url/b330399ec27efe681ff6a0ae356c4b4533b439edb74bfe6f903b5f2b7961eef2) *(0/92 malicious)* - Academic application guidelines page.
* [https://yes-dtn.ac.uk/research/crop-productivity-and-food-supply-chain-modelling-using-machine-learning-and-remote-sensing/](https://www.virustotal.com/gui/url/fcb1776a8449d8d40cff16e5a50dd1e43bc2adef0bd4c7c0f9030e73f48d4a20) *(0/97 malicious)* - Academic research project page regarding machine learning & remote sensing.
* [https://yes-dtn.ac.uk/nerc-funded-summer-2025-placements-at-the-universities-of-leeds/](https://www.virustotal.com/gui/url/02ad0978d56be808f1026cfffe67f2c88b11081a49783637e738a7b1bceda060) *(0/97 malicious)* - Information page for NERC-funded university placement programs.
* [https://yes-dtn.ac.uk/research/quantifying-the-impact-of-tropical-deforestation-on-coral-reefs-to-support-coordinated-tropical-forest-and-marine-conservation/](https://www.virustotal.com/gui/url/7c809e652b739fcc915b82d07d49e0b541f1bc6ccccb5536a89233f44debd63e) *(0/97 malicious)* - Academic research project page covering deforestation and coral reef conservation.

### 3. Network Infrastructure & IP Resolutions
The domain resolves to the following IP addresses, representing standard multi-tenant hosting environments:

* [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Resolution date: 2026-04-01)*
* [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Resolution date: 2026-04-01)*
* [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Resolution date: 2024-11-12)*
* [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Resolution date: 2024-11-12)*

**Conclusion:** The asset poses **no security risk** at this time. Standard web usage and routine security monitoring remain the recommended operational stance.

---

## Target (DOMAIN): [yes-dtn.ac.uk](https://www.virustotal.com/gui/domain/yes-dtn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://yes-dtn.ac.uk/application-information/](https://www.virustotal.com/gui/url/b330399ec27efe681ff6a0ae356c4b4533b439edb74bfe6f903b5f2b7961eef2) *(Verdict: 0/92 malicious)*
  - [https://yes-dtn.ac.uk/research/crop-productivity-and-food-supply-chain-modelling-using-machine-learning-and-remote-sensing/](https://www.virustotal.com/gui/url/fcb1776a8449d8d40cff16e5a50dd1e43bc2adef0bd4c7c0f9030e73f48d4a20) *(Verdict: 0/97 malicious)*
  - [https://yes-dtn.ac.uk/nerc-funded-summer-2025-placements-at-the-universities-of-leeds/](https://www.virustotal.com/gui/url/02ad0978d56be808f1026cfffe67f2c88b11081a49783637e738a7b1bceda060) *(Verdict: 0/97 malicious)*
  - [https://yes-dtn.ac.uk/research/quantifying-the-impact-of-tropical-deforestation-on-coral-reefs-to-support-coordinated-tropical-forest-and-marine-conservation/](https://www.virustotal.com/gui/url/7c809e652b739fcc915b82d07d49e0b541f1bc6ccccb5536a89233f44debd63e) *(Verdict: 0/97 malicious)*
  - [https://yes-dtn.ac.uk/](https://www.virustotal.com/gui/url/7327b03dcd9152c4e2a4db7a9b91e3196b2bdda7da4d5afbafd9cc22ed6e9572) *(Verdict: 0/96 malicious)*
  - [http://yes-dtn.ac.uk/](https://www.virustotal.com/gui/url/01fd2dd176c6c60e5d4a73d479b6f82863bbcb7568207ff640dd27084efbdb28) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2026-04-01)*
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2026-04-01)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2024-11-12)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2024-11-12)*
- **Subdomains**:
  - [yes-dtn.ac.uk](https://www.virustotal.com/gui/domain/yes-dtn.ac.uk)
---