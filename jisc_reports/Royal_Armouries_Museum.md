# GTI Analysis Report
Generated on: 2026-07-31 13:30:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the target domain [royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/royalarmouries.ac.uk). Based on aggregated security telemetry from 91 vendor engine scans, the domain returned a vendor detection ratio of **0/91**, yielding an overall assessment verdict of **UNDETECTED** and an assigned overall threat **Severity of NONE**.

Historical infrastructure analysis reveals that [royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/royalarmouries.ac.uk) has resolved to standard content delivery and hosting networks over time, including IP addresses [185.199.221.149](https://www.virustotal.com/gui/ip-address/185.199.221.149), [134.209.190.216](https://www.virustotal.com/gui/ip-address/134.209.190.216), and [151.252.2.199](https://www.virustotal.com/gui/ip-address/151.252.2.199). No current active malicious activity, compromised subdomains, or hosting of threat vectors were associated with this domain during the analysis period. The domain currently poses minimal operational or cyber risk to the environment.

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry:
* **Identified Threat Actors**: None. There are no direct or indirect attributions linking [royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/royalarmouries.ac.uk) or its historical infrastructure ([185.199.221.149](https://www.virustotal.com/gui/ip-address/185.199.221.149), [134.209.190.216](https://www.virustotal.com/gui/ip-address/134.209.190.216), [151.252.2.199](https://www.virustotal.com/gui/ip-address/151.252.2.199)) to known Advanced Persistent Threat (APT) groups or cybercrime threat actors.
* **Identified Campaigns**: None. No tracked cyber espionage, phishing, or malware distribution campaigns were detected involving this domain or its subdomain [www.royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/www.royalarmouries.ac.uk).

## III. Actionable Summary

### Prioritized Remediation & Preventive Steps
1. **Continuous Monitoring**: Maintain continuous passive DNS and threat intelligence monitoring for [royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/royalarmouries.ac.uk) to detect potential future typosquatting or domain hijacking attempts.
2. **Access Control & TLS Baseline**: Ensure standard web application firewall (WAF) and valid TLS security configurations remain enforced on associated web assets like [www.royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/www.royalarmouries.ac.uk).
3. **Infrastructure Review**: Verify that historical IP resolution mappings (e.g., [134.209.190.216](https://www.virustotal.com/gui/ip-address/134.209.190.216) and [151.252.2.199](https://www.virustotal.com/gui/ip-address/151.252.2.199)) are decoupled from production DNS if no longer in use to prevent domain takeover vulnerabilities.

### Detection Engineering (YARA Rule)
Although no active malware was detected, the following detection signature can be deployed to hunt for domain string occurrences in suspect binaries or network scripts:

```yara
rule Hunt_RoyalArmouries_Domain_References {
    meta:
        description = "Detects references to the Royal Armouries domain inside binaries, scripts, or configuration files."
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $d1 = "royalarmouries.ac.uk" ascii wide nocase
        $d2 = "www.royalarmouries.ac.uk" ascii wide nocase
    condition:
        any of ($d*)
}
```

### Network Indicators & Candidates
Because all indicators are evaluated as benign/undetected, active blocking is **not recommended** to prevent false positives. The following network elements are logged for context:

* **Domains**:
  * [royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/royalarmouries.ac.uk) (Target Domain - Clean)
  * [www.royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/www.royalarmouries.ac.uk) (Subdomain - Clean)
* **Historical Resolving IPs**:
  * [185.199.221.149](https://www.virustotal.com/gui/ip-address/185.199.221.149) (GitHub CDN Infrastructure - Clean)
  * [134.209.190.216](https://www.virustotal.com/gui/ip-address/134.209.190.216) (Cloud Hosting Infrastructure - Clean)
  * [151.252.2.199](https://www.virustotal.com/gui/ip-address/151.252.2.199) (Hosting Infrastructure - Clean)

## IV. Key Threats Identified

No malicious files, malicious network communications, or threats were identified in this assessment. 

* **Critical Severity**: None
* **High Severity**: None
* **Medium Severity**: None
* **Low Severity**: None

## V. Undetected/Benign Observations

* **Domain Reputation**: [royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/royalarmouries.ac.uk) is currently evaluated as benign across 91 major security vendors (0/91 detection count).
* **Subdomains**: Analysis of the infrastructure identified the primary web interface subdomain [www.royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/www.royalarmouries.ac.uk), which exhibits clean baseline metrics.
* **Historical Infrastructure**:
  * **[185.199.221.149](https://www.virustotal.com/gui/ip-address/185.199.221.149)**: Observed on 2022-08-17, associated with legitimate CDN/GitHub Pages routing.
  * **[134.209.190.216](https://www.virustotal.com/gui/ip-address/134.209.190.216)**: Observed on 2020-07-21, associated with cloud hosting (DigitalOcean).
  * **[151.252.2.199](https://www.virustotal.com/gui/ip-address/151.252.2.199)**: Observed on 2019-11-30, legacy web host address.

No further action is required at this time beyond standard infrastructure hygiene and automated threat intelligence logging.

---

## Target (DOMAIN): [royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/royalarmouries.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.199.221.149](https://www.virustotal.com/gui/ip-address/185.199.221.149) *(Date: 2022-08-17)*
  - [134.209.190.216](https://www.virustotal.com/gui/ip-address/134.209.190.216) *(Date: 2020-07-21)*
  - [151.252.2.199](https://www.virustotal.com/gui/ip-address/151.252.2.199) *(Date: 2019-11-30)*
- **Subdomains**:
  - [www.royalarmouries.ac.uk](https://www.virustotal.com/gui/domain/www.royalarmouries.ac.uk)
---