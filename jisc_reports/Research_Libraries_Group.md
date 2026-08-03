# GTI Analysis Report
Generated on: 2026-07-31 13:29:23


## Executive AI Risk Report (Gemini)
# Threat Intelligence Risk Report: Institutional Domain & Asset Evaluation

**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Date of Report:** July 31, 2026  
**Target Entity:** [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk) and its associated sub-infrastructure using aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). The analysis evaluated threat vendor scoring, active malware associations, communicating infrastructure, and host reputation.

Currently, **0 out of 91 security vendors** have flagged [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk) as malicious or suspicious. The overall assessment verdict is **UNDETECTED** with a threat severity rating of **NONE**. 

The targeted asset represents academic/research library infrastructure within the United Kingdom `.ac.uk` namespace. While no active malicious activity, malware delivery, or command-and-control (C2) infrastructure was identified in this analysis, higher education and academic consortium domains remain high-value targets for credential harvesting, spear-phishing, and domain hijacking/subdomain takeover attacks. Continuous monitoring of sub-domain infrastructure is strongly advised to maintain this clean security posture.

---

## II. Threat Actors and Campaigns

### Direct Attribution Analysis
Based on the current telemetry dataset, **no specific Threat Actors or active Cyber Campaigns** were directly linked to [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk) or its identified subdomains:
* [culturalmaterials.rlg.ac.uk](https://www.virustotal.com/gui/domain/culturalmaterials.rlg.ac.uk)
* [nameserver1.rlg.ac.uk](https://www.virustotal.com/gui/domain/nameserver1.rlg.ac.uk)
* [www.rlg.ac.uk](https://www.virustotal.com/gui/domain/www.rlg.ac.uk)

### Threat Landscape Context
Although no active malicious threat campaigns were detected, academic domains (`.ac.uk`) are historically targeted by state-sponsored threat groups and advanced persistent threat (APT) actors—such as **TA453 / Silent Librarian (Cobalt/Mabna Institute)**—which routinely deploy specialized credential harvesting campaigns against university and research library assets to steal intellectual property and access academic databases. 

Security teams should remain vigilant regarding spoofed login portals and unauthorized subdomains that might leverage the legitimate reputation of [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk) to bypass secure email gateways (SEGs).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Subdomain Security & DNS Hygiene**:
   * Conduct periodic DNS audit sweeps across [culturalmaterials.rlg.ac.uk](https://www.virustotal.com/gui/domain/culturalmaterials.rlg.ac.uk), [nameserver1.rlg.ac.uk](https://www.virustotal.com/gui/domain/nameserver1.rlg.ac.uk), and [www.rlg.ac.uk](https://www.virustotal.com/gui/domain/www.rlg.ac.uk) to verify active host bindings and prevent dangling CNAME records that could lead to subdomain takeover.
   * Ensure [nameserver1.rlg.ac.uk](https://www.virustotal.com/gui/domain/nameserver1.rlg.ac.uk) is hardened against DNS amplification attacks and unauthorized zone transfers.

2. **Email Authentication Alignment**:
   * Verify robust enforcement of SPF, DKIM, and DMARC (reject policy `p=reject`) for [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk) to block adversaries from spoofing the main institutional domain in spear-phishing campaigns.

3. **Proactive Endpoint & Perimeter Rules**:
   * Deploy proactive detection YARA rules across web proxy logs and endpoint inspection points to identify potential weaponization or phishing kits targeting the institutional domain space.

### Proactive Threat Hunting Rules (YARA)

```yara
rule Proactive_Academic_Phishing_Detection {
    meta:
        author = "Senior CTI Analyst"
        description = "Detects phishing templates and HTML artifacts referencing the target academic domain space"
        date = "2026-07-31"
        severity = "Medium"
        version = "1.0"

    strings:
        $domain = "rlg.ac.uk" ascii wide nocase
        $phish_form = "<form" ascii wide nocase
        $password_field = "type=\"password\"" ascii wide nocase
        $auth_token = "Shibboleth" ascii wide nocase

    condition:
        $domain and $phish_form and ($password_field or $auth_token)
}
```

### Network Blocklist Candidates
* **Malicious IPs**: None identified in current dataset.
* **Malicious Domains**: None identified in current dataset.
* **Infrastructure Watchlist (Monitoring Only - Not to be hard blocked)**:
  * [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk)
  * [culturalmaterials.rlg.ac.uk](https://www.virustotal.com/gui/domain/culturalmaterials.rlg.ac.uk)
  * [nameserver1.rlg.ac.uk](https://www.virustotal.com/gui/domain/nameserver1.rlg.ac.uk)
  * [www.rlg.ac.uk](https://www.virustotal.com/gui/domain/www.rlg.ac.uk)

---

## IV. Key Threats Identified

The analysis evaluated file hashes, subdomains, and communicating network infrastructure associated with [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk). Threat findings are categorized below by severity level:

### Critical Severity
* *No threats identified in this category.*

### High Severity
* *No threats identified in this category.*

### Medium / Low Severity
* **Unmaintained / Exposed Subdomain Risk (Informational/Low)**:
  * **Target Infrastructure**: [culturalmaterials.rlg.ac.uk](https://www.virustotal.com/gui/domain/culturalmaterials.rlg.ac.uk), [nameserver1.rlg.ac.uk](https://www.virustotal.com/gui/domain/nameserver1.rlg.ac.uk), and [www.rlg.ac.uk](https://www.virustotal.com/gui/domain/www.rlg.ac.uk).
  * **Risk Analysis**: Subdomains associated with legacy cultural or educational databases can become prime targets for opportunistic exploitation or web application vulnerabilities if CMS components or underlying hosting infrastructure remain unpatched.

---

## V. Undetected/Benign Observations

All assets identified in this GTI analysis returned clean verdicts across vendor engines.

| Asset Domain | Telemetry Status | Detection Score | Analytical Purpose / Context |
| :--- | :--- | :--- | :--- |
| [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk) | UNDETECTED | 0 / 91 | Primary target apex domain; benign reputation score. |
| [culturalmaterials.rlg.ac.uk](https://www.virustotal.com/gui/domain/culturalmaterials.rlg.ac.uk) | UNDETECTED | Clean | Specialized sub-resource domain associated with academic database archives. |
| [nameserver1.rlg.ac.uk](https://www.virustotal.com/gui/domain/nameserver1.rlg.ac.uk) | UNDETECTED | Clean | Core DNS resolution node for the domain architecture. |
| [www.rlg.ac.uk](https://www.virustotal.com/gui/domain/www.rlg.ac.uk) | UNDETECTED | Clean | Standard public web front-end entry point. |

### Analyst Assessment & Recommendation
The overall posture of [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk) is secure, with no signs of compromise or malicious redirection present in the current dataset. Intelligence teams should continue automated periodic domain sweeps to monitor for new subdomains, unauthorized SSL/TLS certificate issuing, or unexpected hosting changes.

---

## Target (DOMAIN): [rlg.ac.uk](https://www.virustotal.com/gui/domain/rlg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [culturalmaterials.rlg.ac.uk](https://www.virustotal.com/gui/domain/culturalmaterials.rlg.ac.uk)
  - [nameserver1.rlg.ac.uk](https://www.virustotal.com/gui/domain/nameserver1.rlg.ac.uk)
  - [www.rlg.ac.uk](https://www.virustotal.com/gui/domain/www.rlg.ac.uk)
---