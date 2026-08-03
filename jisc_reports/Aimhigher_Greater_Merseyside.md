# GTI Analysis Report
Generated on: 2026-07-31 12:22:35


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Date of Report:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Source Data:** Threat Intelligence / VirusTotal Analytics Data  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on target domain assets within the academic (`.ac.uk`) top-level domain space. Specifically, telemetry and multi-engine security scanning data were evaluated for [ahgtm.ac.uk](https://www.virustotal.com/gui/domain/ahgtm.ac.uk) and [aimhighergreatermerseyside.ac.uk](https://www.virustotal.com/gui/domain/aimhighergreatermerseyside.ac.uk).

Key findings from the aggregated telemetry include:
* **Zero Malicious Detection:** Neither domain exhibited any flags across 91 security vendor engines (0/91).
* **Clean URL Infrastructure:** Associated HTTP resources, including [http://aimhighergreatermerseyside.ac.uk/](https://www.virustotal.com/gui/url/2836ac82af5f46cbe05aeabe6380e763cf18d086933298e43239502ae41da8c9), returned clean verdicts across 71 scanning vendors (0/71).
* **Low Risk Profile:** Both domain assets and their child infrastructure—including subdomains [www.ahgtm.ac.uk](https://www.virustotal.com/gui/domain/www.ahgtm.ac.uk) and [www.aimhighergreatermerseyside.ac.uk](https://www.virustotal.com/gui/domain/www.aimhighergreatermerseyside.ac.uk)—show no indicators of active compromise, malicious payload delivery, or command-and-control (C2) communications.

Overall posture assessment indicates benign infrastructure associated with legitimate UK educational initiatives (Aimhigher Greater Merseyside). Continued routine DNS passive monitoring is recommended.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
* **Identified Threat Actors:** None identified in current dataset.
* **Analysis:** Based on available telemetry, there is no correlation between the evaluated infrastructure and known Advanced Persistent Threat (APT) groups or cybercriminal syndicates. 

### Campaign Analysis
* **Identified Campaigns:** None identified.
* **Analysis:** The infrastructure does not show participation in active phishing campaigns, malware distribution networks, or traffic direction systems (TDS). While academic domains are historically targeted for domain hijacking or credential harvesting campaigns, no active abuse was observed in the provided dataset for [ahgtm.ac.uk](https://www.virustotal.com/gui/domain/ahgtm.ac.uk) or [aimhighergreatermerseyside.ac.uk](https://www.virustotal.com/gui/domain/aimhighergreatermerseyside.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Continuous Passive DNS Monitoring:** Maintain passive DNS tracking for [ahgtm.ac.uk](https://www.virustotal.com/gui/domain/ahgtm.ac.uk) and [aimhighergreatermerseyside.ac.uk](https://www.virustotal.com/gui/domain/aimhighergreatermerseyside.ac.uk) to identify any unauthorized IP re-mappings or subdomain creations.
2. **Domain Lifecycle Management:** Ensure domain registrations under the `.ac.uk` registry remain actively maintained to prevent potential domain drop-catching or unauthorized acquisition by malicious actors.
3. **HTTP/HTTPS Security Enforcements:** Ensure web endpoints associated with [http://aimhighergreatermerseyside.ac.uk/](https://www.virustotal.com/gui/url/2836ac82af5f46cbe05aeabe6380e763cf18d086933298e43239502ae41da8c9) enforce HTTPS with standard HSTS headers to mitigate interception risks.

### Network Blocklist Candidates
* **Malicious Domains:** *None identified.* All analyzed domain assets ([ahgtm.ac.uk](https://www.virustotal.com/gui/domain/ahgtm.ac.uk) and [aimhighergreatermerseyside.ac.uk](https://www.virustotal.com/gui/domain/aimhighergreatermerseyside.ac.uk)) are clean; blocking is **not** recommended as it would result in false positives.
* **Malicious IPs:** *None identified in dataset.*

### Draft YARA Rule
While no malicious binaries were present in the provided dataset, the following generic YARA rule is drafted for proactive hunting against potential credential-harvesting landing pages that attempt to spoof regional academic initiatives:

```yara
rule Suspicious_Academic_Phishing_Landing
{
    meta:
        author = "Threat Intelligence Team"
        description = "Detects generic academic-themed credential harvesting stubs targeting educational domains"
        severity = "MEDIUM"
        date = "2026-07-31"

    strings:
        $p1 = "<form" ascii nocase
        $p2 = "type=\"password\"" ascii nocase
        $a1 = "Aimhigher" ascii nocase
        $a2 = "Greater Merseyside" ascii nocase
        $a3 = ".ac.uk" ascii nocase

    condition:
        uint16(0) == 0x213C or uint32(0) == 0x68746D6C // HTML file markers ('<!' or 'html')
        and all of ($p*)
        and 2 of ($a*)
}
```

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

* **Critical Severity:** None identified.
* **High Severity:** None identified.
* **Medium Severity:** None identified.
* **Low Severity:** None identified.

*Summary:* The dataset contains zero malicious file hashes, binaries, or hostiles. No payload analysis or dynamic sandbox behavior execution was required.

---

## V. Undetected/Benign Observations

This section details the specific infrastructure elements evaluated during the assessment. All assets returned benign statuses across security vendor engines:

1. **Target Domain:** [ahgtm.ac.uk](https://www.virustotal.com/gui/domain/ahgtm.ac.uk)
   * **Verdict:** 0/91 Security Vendors Flagged (Undetected)
   * **Severity:** NONE
   * **Associated Infrastructure:** 
     * Subdomain: [www.ahgtm.ac.uk](https://www.virustotal.com/gui/domain/www.ahgtm.ac.uk)
   * **Assessment:** Clean academic domain shorthand. No dynamic telemetry indicates hostile redirection or underlying abuse.

2. **Target Domain:** [aimhighergreatermerseyside.ac.uk](https://www.virustotal.com/gui/domain/aimhighergreatermerseyside.ac.uk)
   * **Verdict:** 0/91 Security Vendors Flagged (Undetected)
   * **Severity:** NONE
   * **Associated Infrastructure:**
     * Subdomain: [www.aimhighergreatermerseyside.ac.uk](https://www.virustotal.com/gui/domain/www.aimhighergreatermerseyside.ac.uk)
     * Contacted URL: [http://aimhighergreatermerseyside.ac.uk/](https://www.virustotal.com/gui/url/2836ac82af5f46cbe05aeabe6380e763cf18d086933298e43239502ae41da8c9) *(0/71 Security Vendors Flagged)*
   * **Assessment:** Represents the full domain name for the Aimhigher Greater Merseyside initiative. The standard web root link [http://aimhighergreatermerseyside.ac.uk/](https://www.virustotal.com/gui/url/2836ac82af5f46cbe05aeabe6380e763cf18d086933298e43239502ae41da8c9) was fully evaluated and verified clean across vendor web-reputation databases.

---

## Target (DOMAIN): [ahgtm.ac.uk](https://www.virustotal.com/gui/domain/ahgtm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.ahgtm.ac.uk](https://www.virustotal.com/gui/domain/www.ahgtm.ac.uk)
---
## Target (DOMAIN): [aimhighergreatermerseyside.ac.uk](https://www.virustotal.com/gui/domain/aimhighergreatermerseyside.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://aimhighergreatermerseyside.ac.uk/](https://www.virustotal.com/gui/url/2836ac82af5f46cbe05aeabe6380e763cf18d086933298e43239502ae41da8c9) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.aimhighergreatermerseyside.ac.uk](https://www.virustotal.com/gui/domain/www.aimhighergreatermerseyside.ac.uk)
---