# GTI Analysis Report
Generated on: 2026-07-31 13:32:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

An evaluation of aggregated VirusTotal and Google Threat Intelligence (GTI) data was conducted for the target domain **[scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/scotlandcollegechiro.ac.uk)**. The analysis assessed associated network infrastructure, hosting resolutions, subdomains, and URL telemetry to determine operational risk.

Key findings indicate an overall **NONE / UNDETECTED** severity assessment:
* **Zero Security Vendor Detections**: 0 out of 91 security vendors flagged **[scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/scotlandcollegechiro.ac.uk)** as malicious or suspicious.
* **Infrastructure Baseline**: Historical DNS resolution links the domain to legitimate public web hosting infrastructure (Squarespace IP ranges).
* **Associated Communications**: The primary resource endpoint **[https://www.scotlandcollegechiro.ac.uk/](https://www.virustotal.com/gui/url/be313c2bca095b6736c2c6f32a03e2a6fe456653672e2930640a5806dc994770)** returned a clean verdict across 98 security vendors.

Current intelligence suggests no active malicious campaigns, command-and-control (C2) operations, or malware distribution mechanisms tied to this target. 

---

## II. Threat Actors and Campaigns

Based on current dataset telemetry, there are **no threat actors or tracked Advanced Persistent Threat (APT) campaigns** associated with **[scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/scotlandcollegechiro.ac.uk)** or its resolved IP infrastructure.

* **Contextual Risk Analysis**: Educational domain spaces (`.ac.uk`) are historically targets for credential harvesting, sub-domain takeover, and spear-phishing campaigns due to their inherent domain trust scores. Although no threat actor attribution is established at this time, continuous passive monitoring of host records and subdomains (such as **[www.scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/www.scotlandcollegechiro.ac.uk)**) is advised to prevent future domain hijacking or brand impersonation.

---

## III. Actionable Summary

### 1. Prioritized Remediation & Defense Steps
1. **Passive Monitoring**: Maintain standard threat monitoring protocols on **[scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/scotlandcollegechiro.ac.uk)** to detect any unexpected DNS changes or new subdomain registrations.
2. **Selective Whitelisting**: Ensure defensive perimeters treat the infrastructure as benign while maintaining normal content filtering controls.
3. **Third-Party Infrastructure Auditing**: Verify that web resources hosted on shared IP platforms are securely configured against domain takeover techniques.

### 2. Proactive YARA Rules
Although no malicious payloads were identified in this evaluation, the following YARA rule provides proactive detection for memory, network traffic, or file artifacts attempting to reference or spoof this domain in phishing or dropper scripts.

```yara
rule Hunt_Domain_References_ScotlandCollegeChiro {
    meta:
        description = "Proactive threat hunting rule monitoring for references to scotlandcollegechiro.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "scotlandcollegechiro.ac.uk" ascii wide nocase
        $url = "https://www.scotlandcollegechiro.ac.uk/" ascii wide nocase
    condition:
        any of them
}
```

### 3. Network Blocklist Candidates
*Note: The following infrastructure nodes are associated with clean educational hosting endpoints (Squarespace). Unconditional blocking at the firewall level is **not recommended** unless specific policy mandates domain isolation, as it may affect other legitimate services on shared hosting blocks.*

* **Domains**:
  * **[scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/scotlandcollegechiro.ac.uk)**
  * **[www.scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/www.scotlandcollegechiro.ac.uk)**
* **URLs**:
  * **[https://www.scotlandcollegechiro.ac.uk/](https://www.virustotal.com/gui/url/be313c2bca095b6736c2c6f32a03e2a6fe456653672e2930640a5806dc994770)**
* **IP Address History**:
  * **[198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)**
  * **[198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)**
  * **[198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144)**
  * **[198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)**

---

## IV. Key Threats Identified

* **Critical Severity**: None identified.
* **High Severity**: None identified.
* **Medium Severity**: None identified.
* **Low Severity**: None identified.

No malicious files, binary droppers, webshells, or suspicious payloads were detected in relation to **[scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/scotlandcollegechiro.ac.uk)**.

---

## V. Undetected/Benign Observations

All observed technical artifacts in the dataset returned clean security verdicts:

1. **Target Domain**: **[scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/scotlandcollegechiro.ac.uk)**
   * **Vendor Ratio**: 0/91 (Undetected)
   * **Purpose**: Primary domain namespace for the educational institution.

2. **Web URL Endpoint**: **[https://www.scotlandcollegechiro.ac.uk/](https://www.virustotal.com/gui/url/be313c2bca095b6736c2c6f32a03e2a6fe456653672e2930640a5806dc994770)**
   * **Vendor Ratio**: 0/98 (Undetected)
   * **Purpose**: HTTPS web portal entry point.

3. **Associated Subdomains**:
   * **[www.scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/www.scotlandcollegechiro.ac.uk)**
   * **Purpose**: Standard web host prefix mapping to the main site infrastructure.

4. **IP Resolution Infrastructure**:
   * **[198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)**
   * **[198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)**
   * **[198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144)**
   * **[198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)**
   * **Analysis**: These IP addresses correspond to standard Squarespace web hosting content distribution nodes recorded in June 2023. They demonstrate normal hosting behavior with no associated telemetry showing exploitation or C2 malicious activity.

---

## Target (DOMAIN): [scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/scotlandcollegechiro.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.scotlandcollegechiro.ac.uk/](https://www.virustotal.com/gui/url/be313c2bca095b6736c2c6f32a03e2a6fe456653672e2930640a5806dc994770) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2023-06-02)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2023-06-02)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2023-06-02)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2023-06-02)*
- **Subdomains**:
  - [www.scotlandcollegechiro.ac.uk](https://www.virustotal.com/gui/domain/www.scotlandcollegechiro.ac.uk)
---