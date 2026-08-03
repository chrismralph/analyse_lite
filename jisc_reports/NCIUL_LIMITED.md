# GTI Analysis Report
Generated on: 2026-07-31 13:21:43


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Analyzed:** [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk)  
**Assessment Date:** 2026-07-31  
**Overall Verdict:** UNDETECTED (0/91 Security Vendor Detections)  
**Overall Threat Severity:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk). Based on aggregated Global Threat Intelligence (GTI) data from 91 top-tier security vendors, the domain currently presents a **CLEAN / UNDETECTED** security posture with a severity rating of **NONE**.

Key findings and historical infrastructure trends include:
* **Zero Security Flags:** 0 out of 91 vendors flagged [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk) or its subdomains as malicious, suspicious, or involved in phishing activities.
* **Infrastructure Evolution:** Historical resolutions indicate multiple IP migration phases over time, transitioning across infrastructure hosted on [192.124.249.169](https://www.virustotal.com/gui/ip-address/192.124.249.169) (2019-11-15), [18.196.160.208](https://www.virustotal.com/gui/ip-address/18.196.160.208) (2020-02-25), [104.37.183.1](https://www.virustotal.com/gui/ip-address/104.37.183.1) (2020-03-13), and [185.151.30.164](https://www.virustotal.com/gui/ip-address/185.151.30.164) (2020-06-23).
* **Subdomain Mapping:** Active subdomains identified include [sis.nciul.ac.uk](https://www.virustotal.com/gui/domain/sis.nciul.ac.uk), [www.nciul.ac.uk](https://www.virustotal.com/gui/domain/www.nciul.ac.uk), and [ssu.nciul.ac.uk](https://www.virustotal.com/gui/domain/ssu.nciul.ac.uk), representing core web services, student portal management, and student support services.

There is currently no evidence indicating active compromise, abuse for command and control (C2) operations, or hosting of malicious payloads associated with this target domain.

---

## II. Threat Actors and Campaigns

**Explicit Analysis:**  
No threat actors, advanced persistent threat (APT) groups, or active malicious campaigns were directly identified in connection with [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk) within the analyzed data.

**Contextual Threat Intelligence Note:**  
Although no threat actor activity is directly tied to [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk) in this dataset, institutional `.ac.uk` domain spaces are historically high-value targets for threat actors specializing in credential harvesting, spear-phishing, and academic espionage (e.g., Cobalt Dickens / Silent Librarian). Security teams should maintain standard monitoring across portals such as [sis.nciul.ac.uk](https://www.virustotal.com/gui/domain/sis.nciul.ac.uk) to prevent unauthorized credential capture or spoofing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Passive DNS & Infrastructure Monitoring:** Regularly monitor historical and active IP resolutions associated with [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk), ensuring hosting servers like [185.151.30.164](https://www.virustotal.com/gui/ip-address/185.151.30.164) and legacy IPs like [104.37.183.1](https://www.virustotal.com/gui/ip-address/104.37.183.1), [18.196.160.208](https://www.virustotal.com/gui/ip-address/18.196.160.208), and [192.124.249.169](https://www.virustotal.com/gui/ip-address/192.124.249.169) are audited for rogue service deployment.
2. **Subdomain Hardening:** Ensure proper TLS/SSL configurations, web application firewall (WAF) policies, and multi-factor authentication (MFA) enforcement across authentication endpoints like [sis.nciul.ac.uk](https://www.virustotal.com/gui/domain/sis.nciul.ac.uk) and student portals like [ssu.nciul.ac.uk](https://www.virustotal.com/gui/domain/ssu.nciul.ac.uk).
3. **Domain Brand Protection:** Implement DMARC, DKIM, and SPF policies to prevent unauthorized threat actors from spoofing emails from [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk).

### Draft YARA Rule Syntax
Below is a proactive YARA rule designed to detect potential HTML/script-based credential harvesters or web shell deployments targeting educational web portals such as [sis.nciul.ac.uk](https://www.virustotal.com/gui/domain/sis.nciul.ac.uk) or [www.nciul.ac.uk](https://www.virustotal.com/gui/domain/www.nciul.ac.uk).

```yara
rule Proactive_Academic_Portal_Phish_Detector {
    meta:
        author = "Senior CTI Analyst"
        description = "Detects potential credential harvesting forms referencing target institutional domains"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "nciul.ac.uk"
    strings:
        $domain = "nciul.ac.uk" ascii wide nocase
        $portal1 = "sis.nciul.ac.uk" ascii wide nocase
        $form_pwd = "type=\"password\"" ascii wide nocase
        $form_act = "action=" ascii wide nocase
        $harvester1 = "document.location" ascii wide nocase
        $harvester2 = "XMLHttpRequest" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and
        (
            ($domain or $portal1) and
            $form_pwd and
            ($form_act or $harvester1 or $harvester2)
        )
}
```

### Network Blocklist Candidates
*Note: The following infrastructure nodes are historically tied to [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk). They are listed here for baseline tracking and telemetry auditing; none currently exhibit active malicious flags.*

* **Domains / Subdomains for Baseline Telemetry:**
  * [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk)
  * [www.nciul.ac.uk](https://www.virustotal.com/gui/domain/www.nciul.ac.uk)
  * [sis.nciul.ac.uk](https://www.virustotal.com/gui/domain/sis.nciul.ac.uk)
  * [ssu.nciul.ac.uk](https://www.virustotal.com/gui/domain/ssu.nciul.ac.uk)

* **Historical IP Infrastructure:**
  * [185.151.30.164](https://www.virustotal.com/gui/ip-address/185.151.30.164)
  * [104.37.183.1](https://www.virustotal.com/gui/ip-address/104.37.183.1)
  * [18.196.160.208](https://www.virustotal.com/gui/ip-address/18.196.160.208)
  * [192.124.249.169](https://www.virustotal.com/gui/ip-address/192.124.249.169)

---

## IV. Key Threats Identified

The dataset was evaluated for malicious binaries, scripts, and network artefacts across standard severity classifications:

* **Critical Severity:** None identified.
* **High Severity:** None identified.
* **Medium Severity:** None identified.
* **Low Severity:** None identified.

*Summary:* Zero malicious files or active threats were detected in association with [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk) at the time of report generation.

---

## V. Undetected/Benign Observations

All observed entities in the threat intelligence dataset represent benign or currently undetected institutional infrastructure:

1. **Primary Domain:**
   * [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk): Serves as the primary official apex domain for the educational institution. Assessed as **UNDETECTED** by 91/91 security vendors.

2. **Subdomain Infrastructure:**
   * [www.nciul.ac.uk](https://www.virustotal.com/gui/domain/www.nciul.ac.uk): Standard public web portal interface.
   * [sis.nciul.ac.uk](https://www.virustotal.com/gui/domain/sis.nciul.ac.uk): Dedicated Student Information System (SIS) application endpoint.
   * [ssu.nciul.ac.uk](https://www.virustotal.com/gui/domain/ssu.nciul.ac.uk): Dedicated Student Support Unit portal endpoint.

3. **Historical IP Resolutions:**
   * [185.151.30.164](https://www.virustotal.com/gui/ip-address/185.151.30.164): Resolution observed on 2020-06-23 (Most recent hosted infrastructure).
   * [104.37.183.1](https://www.virustotal.com/gui/ip-address/104.37.183.1): Historical resolution recorded on 2020-03-13.
   * [18.196.160.208](https://www.virustotal.com/gui/ip-address/18.196.160.208): Historical resolution recorded on 2020-02-25.
   * [192.124.249.169](https://www.virustotal.com/gui/ip-address/192.124.249.169): Legacy resolution recorded on 2019-11-15.

**Conclusion:** The infrastructure mapped around [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk) shows routine web deployment patterns without indicators of malicious abuse or exposure. Continuous monitoring is recommended as part of standard security posture maintenance.

---

## Target (DOMAIN): [nciul.ac.uk](https://www.virustotal.com/gui/domain/nciul.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.151.30.164](https://www.virustotal.com/gui/ip-address/185.151.30.164) *(Date: 2020-06-23)*
  - [104.37.183.1](https://www.virustotal.com/gui/ip-address/104.37.183.1) *(Date: 2020-03-13)*
  - [18.196.160.208](https://www.virustotal.com/gui/ip-address/18.196.160.208) *(Date: 2020-02-25)*
  - [192.124.249.169](https://www.virustotal.com/gui/ip-address/192.124.249.169) *(Date: 2019-11-15)*
- **Subdomains**:
  - [sis.nciul.ac.uk](https://www.virustotal.com/gui/domain/sis.nciul.ac.uk)
  - [www.nciul.ac.uk](https://www.virustotal.com/gui/domain/www.nciul.ac.uk)
  - [ssu.nciul.ac.uk](https://www.virustotal.com/gui/domain/ssu.nciul.ac.uk)
---