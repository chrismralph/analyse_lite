# GTI Analysis Report
Generated on: 2026-07-31 13:04:56


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of target domain `exam-ta.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  
**Target Domain:** [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the domain [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk). Based on current telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI), the target domain exhibits an overall verdict of **UNDETECTED**, with **0 out of 91 security vendors** flagging it as malicious or suspicious. The operational severity level assigned to this asset is **NONE**.

The domain uses the UK academic top-level domain structure (`.ac.uk`) and shows historical infrastructure changes spanning over a decade (2015 to 2026). During this timeframe, [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk) has resolved across four distinct IPv4 addresses: [95.179.233.65](https://www.virustotal.com/gui/ip-address/95.179.233.65), [176.58.99.85](https://www.virustotal.com/gui/ip-address/176.58.99.85), [213.123.60.203](https://www.virustotal.com/gui/ip-address/213.123.60.203), and [62.253.218.153](https://www.virustotal.com/gui/ip-address/62.253.218.153). Furthermore, the associated host subdomain [www.exam-ta.ac.uk](https://www.virustotal.com/gui/domain/www.exam-ta.ac.uk) was identified.

While there is no immediate indication of active compromise, malicious payload hosting, or Command and Control (C2) activity tied directly to [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk), educational and academic domains are frequent targets for credential harvesting, domain hijacking, and sub-domain takeover attacks. Continuous infrastructure monitoring is recommended to ensure the asset maintains its benign posture.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the present time, **no specific Threat Actors** have been attributed to [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk) in the available GTI dataset. No overlap with known Advanced Persistent Threat (APT) groups or cybercrime syndicates has been established.

### Campaign Analysis
No active or historical malware campaigns have been directly tied to [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk) or its resolved subdomains like [www.exam-ta.ac.uk](https://www.virustotal.com/gui/domain/www.exam-ta.ac.uk). 

**Strategic Threat Intelligence Context:**  
Academic infrastructure (`.ac.uk`) is routinely targeted by threat actors (e.g., Silent Librarian / Cobalt Dickens) for spear-phishing and credential theft campaigns to gain unauthorized access to institutional networks and intellectual property. Although [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk) displays no malicious links, security teams should remain vigilant for potential typosquatting or brand-impersonation campaigns mimicking this domain.

---

## III. Actionable Summary

### Prioritized Remediation & Mitigation Steps
1. **Passive Infrastructure Monitoring:** Place DNS tracking on [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk) and [www.exam-ta.ac.uk](https://www.virustotal.com/gui/domain/www.exam-ta.ac.uk) to detect unexpected record alterations or dynamic IP re-assignments.
2. **IP Resolution Auditing:** Inspect historical hosting providers associated with [95.179.233.65](https://www.virustotal.com/gui/ip-address/95.179.233.65), [176.58.99.85](https://www.virustotal.com/gui/ip-address/176.58.99.85), [213.123.60.203](https://www.virustotal.com/gui/ip-address/213.123.60.203), and [62.253.218.153](https://www.virustotal.com/gui/ip-address/62.253.218.153) to verify that no legacy, unmaintained services remain exposed to potential hijacking.
3. **Domain Registrar Security:** Ensure multi-factor authentication (MFA) and registry locks are enabled for [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk) to prevent unauthorized domain transfers or DNS poisoning.

### Threat Hunting YARA Rule Syntax
The following YARA rule can be deployed across endpoint detection and response (EDR) agents or memory dumps to identify network artifacts, scripts, or binaries referencing this infrastructure:

```yara
rule ThreatIntel_Domain_Exam_TA_Hunting {
    meta:
        description = "Detects embedded references to exam-ta.ac.uk domain and related infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis - exam-ta.ac.uk"
        severity = "Informational"

    strings:
        $domain = "exam-ta.ac.uk" ascii wide nocase
        $subdomain = "www.exam-ta.ac.uk" ascii wide nocase
        $ip_recent = "95.179.233.65" ascii wide
        $ip_hist1 = "176.58.99.85" ascii wide
        $ip_hist2 = "213.123.60.203" ascii wide
        $ip_hist3 = "62.253.218.153" ascii wide

    condition:
        any of them
}
```

### Network Blocklist / Watchlist Candidates
* **Domains for Watchlist Monitoring:**
  * [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk)
  * [www.exam-ta.ac.uk](https://www.virustotal.com/gui/domain/www.exam-ta.ac.uk)
* **Associated IP Addresses for SIEM Correlation:**
  * [95.179.233.65](https://www.virustotal.com/gui/ip-address/95.179.233.65) (Most recent resolution: 2026-03-20)
  * [176.58.99.85](https://www.virustotal.com/gui/ip-address/176.58.99.85) (Historical: 2019-12-01)
  * [213.123.60.203](https://www.virustotal.com/gui/ip-address/213.123.60.203) (Historical: 2018-07-27)
  * [62.253.218.153](https://www.virustotal.com/gui/ip-address/62.253.218.153) (Historical: 2015-08-07)

---

## IV. Key Threats Identified

### Malicious Files Analysis
* **Critical Severity:** None identified.
* **High Severity:** None identified.
* **Medium Severity:** None identified.
* **Low Severity:** None identified.

*Note: The current GTI dataset contains zero malicious file hashes or malicious communicating samples linked to [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk).*

---

## V. Undetected/Benign Observations

A total of 91 security vendors have evaluated [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk), with unanimous consensus classifying the domain as **UNDETECTED** (0/91 flags).

### Detailed Infrastructure Breakdown

1. **Target Domain:** [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk)
   * **Status:** Clean / Undetected
   * **Role:** Primary institutional domain asset.

2. **Subdomains:**
   * [www.exam-ta.ac.uk](https://www.virustotal.com/gui/domain/www.exam-ta.ac.uk): Standard web prefix, inheriting the baseline verdict of the parent domain.

3. **Communicating Resolution History:**
   * [95.179.233.65](https://www.virustotal.com/gui/ip-address/95.179.233.65): Resolved on 2026-03-20. Represents the most current hosting endpoint.
   * [176.58.99.85](https://www.virustotal.com/gui/ip-address/176.58.99.85): Resolved on 2019-12-01 (Historical hosting provider).
   * [213.123.60.203](https://www.virustotal.com/gui/ip-address/213.123.60.203): Resolved on 2018-07-27 (Historical hosting provider).
   * [62.253.218.153](https://www.virustotal.com/gui/ip-address/62.253.218.153): Resolved on 2015-08-07 (Historical hosting provider).

**Analyst Conclusion:**  
[exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk) currently poses no active threat to the organizational network. Regular automated rescans should be performed periodically to detect potential shifts in vendor detection rates or dynamic IP resolution behavior.

---

## Target (DOMAIN): [exam-ta.ac.uk](https://www.virustotal.com/gui/domain/exam-ta.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [95.179.233.65](https://www.virustotal.com/gui/ip-address/95.179.233.65) *(Date: 2026-03-20)*
  - [176.58.99.85](https://www.virustotal.com/gui/ip-address/176.58.99.85) *(Date: 2019-12-01)*
  - [213.123.60.203](https://www.virustotal.com/gui/ip-address/213.123.60.203) *(Date: 2018-07-27)*
  - [62.253.218.153](https://www.virustotal.com/gui/ip-address/62.253.218.153) *(Date: 2015-08-07)*
- **Subdomains**:
  - [www.exam-ta.ac.uk](https://www.virustotal.com/gui/domain/www.exam-ta.ac.uk)
---