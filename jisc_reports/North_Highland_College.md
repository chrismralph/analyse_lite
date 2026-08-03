# GTI Analysis Report
Generated on: 2026-07-31 13:24:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Domain Telemetry & Infrastructure Analysis

## I. Executive Summary

A comprehensive cyber threat intelligence assessment was performed on domain assets associated with UK higher education and research infrastructure: [eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk) (Environmental Research Institute), [nhcscotland.ac.uk](https://www.virustotal.com/gui/domain/nhcscotland.ac.uk) (North Highland College Scotland), and [northhighland.ac.uk](https://www.virustotal.com/gui/domain/northhighland.ac.uk) (North Highland College). Telemetry evaluated across 91 leading security vendors and threat intelligence databases yielded a verdict of **UNDETECTED** with an overall threat **Severity of NONE**.

Key findings from the analysis include:
* **Zero Malicious Detections:** None of the evaluated primary domains ([eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk), [nhcscotland.ac.uk](https://www.virustotal.com/gui/domain/nhcscotland.ac.uk), [northhighland.ac.uk](https://www.virustotal.com/gui/domain/northhighland.ac.uk)) or associated subdomains ([www.eri.ac.uk](https://www.virustotal.com/gui/domain/www.eri.ac.uk), [www.northhighland.ac.uk](https://www.virustotal.com/gui/domain/www.northhighland.ac.uk)) were flagged by security telemetry providers.
* **Clean Web Assets:** Analysis of 14 distinct contacting/associated URLs linked to [eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk) revealed standard academic content (PDF publications, department pages, recruitment notices, and partner announcements) with 0 malicious engine detections across all samples.
* **Standard Hosting Infrastructure:** IP resolution history indicates domain migration to modern managed hosting infrastructure (Squarespace CDN IPs [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145), [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144), [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144), and [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)) from legacy web hosting environments ([108.179.234.126](https://www.virustotal.com/gui/ip-address/108.179.234.126) and [194.35.197.104](https://www.virustotal.com/gui/ip-address/194.35.197.104)).

At this juncture, there is no evidence of domain hijacking, malicious file hosting, or active C2 deployment across the target infrastructure.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry and VirusTotal GTI records, **no Threat Actors or active threat campaigns** are attributed to or associated with [eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk), [nhcscotland.ac.uk](https://www.virustotal.com/gui/domain/nhcscotland.ac.uk), or [northhighland.ac.uk](https://www.virustotal.com/gui/domain/northhighland.ac.uk).

While educational institutions are historically targeted by threat actors for credential harvesting, spear-phishing, or research data exfiltration, the target assets display no indicators of compromise (IOCs), malicious landing pages, or staging infrastructure linked to known Advanced Persistent Threat (APT) groups or cybercrime actors.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Maintain Domain Brand Protection & Lookalike Monitoring:**
   * Configure defensive monitoring for typosquatting and brand impersonation targeting [eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk), [nhcscotland.ac.uk](https://www.virustotal.com/gui/domain/nhcscotland.ac.uk), and [northhighland.ac.uk](https://www.virustotal.com/gui/domain/northhighland.ac.uk).
2. **Email & DNS Security Enforcement:**
   * Ensure strict SPF (`v=spf1`), DKIM, and DMARC policies (`p=reject`) are enforced across all three domains to prevent unauthorized domain spoofing in phishing campaigns.
3. **Proactive YARA Rules Deployment:**
   * Deploy proactive YARA hunting rules to identify potential web-scraping or brand spoofing artifacts in email attachments or proxy logs.

### Proactive YARA Rules

The following draft YARA rule is provided for security teams to proactively detect malicious files or phishing templates attempting to spoof or reference these academic institutions in internal network traffic or incoming attachments:

```yara
rule Proactive_Academic_Domain_Spoofing_Hunt {
    meta:
        description = "Detects documents or scripts referencing target academic domains for potential spoofing or credential harvesting"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $dom1 = "eri.ac.uk" ascii wide nocase
        $dom2 = "nhcscotland.ac.uk" ascii wide nocase
        $dom3 = "northhighland.ac.uk" ascii wide nocase
        
        // Common phishing/credential harvester indicators
        $p1 = "login" ascii wide nocase
        $p2 = "password" ascii wide nocase
        $p3 = "webmail" ascii wide nocase
        $p4 = "office365" ascii wide nocase
    condition:
        any of ($dom*) and 2 of ($p*)
}
```

### Network Blocklist Candidates

Currently, **no IP addresses or domains qualify for network blocklisting**, as all infrastructure exhibits benign behavior and clean verdicts (0/91 engine flags). 

For operational awareness and allowlisting/monitoring contexts, the infrastructure IP addresses and domain boundaries analyzed include:

* **Domains (Monitored - Do Not Block):**
  * [eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk)
  * [nhcscotland.ac.uk](https://www.virustotal.com/gui/domain/nhcscotland.ac.uk)
  * [northhighland.ac.uk](https://www.virustotal.com/gui/domain/northhighland.ac.uk)
* **Associated Active IPs (Shared CDN / Hosting - Do Not Block):**
  * [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)
  * [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)
  * [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144)
  * [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)

---

## IV. Key Threats Identified

A breakdown of identified threats by severity:

### Critical Severity Threats
* *None identified.* No high-confidence malicious payloads, zero-day vulnerabilities, or C2 networks were detected.

### High Severity Threats
* *None identified.* Zero vendor flags across all target domains and subdomains.

### Medium Severity Threats
* *None identified.*

### Low Severity Threats
* *None identified.*

---

## V. Undetected/Benign Observations

All assets evaluated within this assessment were confirmed as **UNDETECTED** and benign. The technical findings for these assets are detailed below:

### 1. Evaluated Domains & Subdomains

* [eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk): Primary domain for the Environmental Research Institute. Rated 0/91 malicious detections.
  * Subdomains: [www.eri.ac.uk](https://www.virustotal.com/gui/domain/www.eri.ac.uk) and [eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk).
* [nhcscotland.ac.uk](https://www.virustotal.com/gui/domain/nhcscotland.ac.uk): North Highland College Scotland primary domain. Rated 0/91 malicious detections.
* [northhighland.ac.uk](https://www.virustotal.com/gui/domain/northhighland.ac.uk): North Highland College primary domain. Rated 0/91 malicious detections.
  * Subdomains: [www.northhighland.ac.uk](https://www.virustotal.com/gui/domain/www.northhighland.ac.uk).

### 2. Associated Web Resources & Content Analysis

A total of 14 specific endpoints associated with [eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk) were inspected. All endpoints returned a benign verdict:

* **Core Institutional Sites:**
  * [http://eri.ac.uk/](https://www.virustotal.com/gui/url/c7ac98b1be9b7ed46ccbdefa03a663074c11ef442bf815441d46a7a9f4766828) (0/92 malicious)
  * [http://www.eri.ac.uk/](https://www.virustotal.com/gui/url/6b9ca4e4b955752d2bf092a4d593bc2e1ab10fb328b8ab7cd4783c95cbc5c2ef) (0/91 malicious)
  * [https://eri.ac.uk/](https://www.virustotal.com/gui/url/ccace23d060660ff3740cd9d691736668ba972ba10ebcf81a696d2c6c6b2c743) (0/92 malicious)
  * [https://eri.ac.uk/about-us/](https://www.virustotal.com/gui/url/f7c7da77c6a9993da07a78d58cafef60d299ab90f057e5f12624aa7626f4b148) (0/95 malicious)
  * [https://eri.ac.uk/about-us/people/](https://www.virustotal.com/gui/url/4a76088d160296cf31a4084ff904be994280e8823eabfab186d286c87823eb24) (0/96 malicious)
  * [https://eri.ac.uk/services/contact/](https://www.virustotal.com/gui/url/88705235ca2195b38acf78c3e1f1e6a8b346544583a39bf69b049c40ec62772e) (0/93 malicious)
* **Document Downloads & Projects:**
  * PDF Publication: [https://eri.ac.uk/wp-content/uploads/2021/10/ERI_elements_Summer_2021.pdf](https://www.virustotal.com/gui/url/4751fd4d641c71cb1227c5b1bac4d29d572c816d1d6f28d0202599a3a63073e4) (0/96 malicious)
  * Initiative Page: [https://eri.ac.uk/one-health-breakthrough-partnership-ohbp-website-goes-live/](https://www.virustotal.com/gui/url/df6a9b7906c533d46e4fba94f3d7730618b27bf8067a4ea35148aeb64ac60a40) (0/96 malicious)
  * Project Landing Page: [https://eri.ac.uk/huge-project/](https://www.virustotal.com/gui/url/2cd878597ed5207d3be6fe50a806a85c5bdfdf0efc1d4110de11356852b68a1b) (0/96 malicious)
* **Staff Profiles & Recruitment Pages:**
  * Staff Profile: [https://eri.ac.uk/members/stuart-gibb/](https://www.virustotal.com/gui/url/aadddc957959b8602df0266a8cb9f39e63fdcec0db4259fdf525780aad24ed1b) (0/88 malicious)
  * Staff Profile: [https://eri.ac.uk/members/peter-gilbert/](https://www.virustotal.com/gui/url/d945f67b7ebf91aef77303da496b94d0fc1f5bee151b345ffa78ed223845e706) (0/93 malicious)
  * Member Page: [https://eri.ac.uk/members/desislava-todorova/friends/](https://www.virustotal.com/gui/url/0bf6d03189108f83491e4c85e0a40348df2d8636c2df3e5ce00d8ab4abcc9958) (0/85 malicious)
  * Vacancies Category: [https://eri.ac.uk/category/job-vacancies/](https://www.virustotal.com/gui/url/7353dac6981eced2a96aa18953d1596905b295e80af758469868b26003737452) (0/95 malicious)
  * Job Opportunity: [https://eri.ac.uk/we-are-looking-for-a-ktp-associate-electronics-engineer/](https://www.virustotal.com/gui/url/803bd70c8e795bc248a24b282f984de22ac74badf758b69ccf142147eff558cb) (0/88 malicious)

### 3. IP Resolution History

DNS resolutions recorded in the GTI system demonstrate stable host transitions:

* **Active Managed Hosting (Squarespace CDN / Static Hosting - April 2025):**
  * [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)
  * [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)
  * [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144)
  * [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)
* **Historical Infrastructure Resolutions:**
  * [108.179.234.126](https://www.virustotal.com/gui/ip-address/108.179.234.126) *(Recorded November 2019)*
  * [194.35.197.104](https://www.virustotal.com/gui/ip-address/194.35.197.104) *(Recorded August 2015)*

---

## Target (DOMAIN): [eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://eri.ac.uk/](https://www.virustotal.com/gui/url/c7ac98b1be9b7ed46ccbdefa03a663074c11ef442bf815441d46a7a9f4766828) *(Verdict: 0/92 malicious)*
  - [http://www.eri.ac.uk/](https://www.virustotal.com/gui/url/6b9ca4e4b955752d2bf092a4d593bc2e1ab10fb328b8ab7cd4783c95cbc5c2ef) *(Verdict: 0/91 malicious)*
  - [https://eri.ac.uk/](https://www.virustotal.com/gui/url/ccace23d060660ff3740cd9d691736668ba972ba10ebcf81a696d2c6c6b2c743) *(Verdict: 0/92 malicious)*
  - [https://eri.ac.uk/wp-content/uploads/2021/10/ERI_elements_Summer_2021.pdf](https://www.virustotal.com/gui/url/4751fd4d641c71cb1227c5b1bac4d29d572c816d1d6f28d0202599a3a63073e4) *(Verdict: 0/96 malicious)*
  - [https://eri.ac.uk/one-health-breakthrough-partnership-ohbp-website-goes-live/](https://www.virustotal.com/gui/url/df6a9b7906c533d46e4fba94f3d7730618b27bf8067a4ea35148aeb64ac60a40) *(Verdict: 0/96 malicious)*
  - [https://eri.ac.uk/huge-project/](https://www.virustotal.com/gui/url/2cd878597ed5207d3be6fe50a806a85c5bdfdf0efc1d4110de11356852b68a1b) *(Verdict: 0/96 malicious)*
  - [https://eri.ac.uk/about-us/people/](https://www.virustotal.com/gui/url/4a76088d160296cf31a4084ff904be994280e8823eabfab186d286c87823eb24) *(Verdict: 0/96 malicious)*
  - [https://eri.ac.uk/about-us/](https://www.virustotal.com/gui/url/f7c7da77c6a9993da07a78d58cafef60d299ab90f057e5f12624aa7626f4b148) *(Verdict: 0/95 malicious)*
  - [https://eri.ac.uk/category/job-vacancies/](https://www.virustotal.com/gui/url/7353dac6981eced2a96aa18953d1596905b295e80af758469868b26003737452) *(Verdict: 0/95 malicious)*
  - [https://eri.ac.uk/we-are-looking-for-a-ktp-associate-electronics-engineer/](https://www.virustotal.com/gui/url/803bd70c8e795bc248a24b282f984de22ac74badf758b69ccf142147eff558cb) *(Verdict: 0/88 malicious)*
  - [https://eri.ac.uk/members/stuart-gibb/](https://www.virustotal.com/gui/url/aadddc957959b8602df0266a8cb9f39e63fdcec0db4259fdf525780aad24ed1b) *(Verdict: 0/88 malicious)*
  - [https://eri.ac.uk/members/peter-gilbert/](https://www.virustotal.com/gui/url/d945f67b7ebf91aef77303da496b94d0fc1f5bee151b345ffa78ed223845e706) *(Verdict: 0/93 malicious)*
  - [https://eri.ac.uk/services/contact/](https://www.virustotal.com/gui/url/88705235ca2195b38acf78c3e1f1e6a8b346544583a39bf69b049c40ec62772e) *(Verdict: 0/93 malicious)*
  - [https://eri.ac.uk/members/desislava-todorova/friends/](https://www.virustotal.com/gui/url/0bf6d03189108f83491e4c85e0a40348df2d8636c2df3e5ce00d8ab4abcc9958) *(Verdict: 0/85 malicious)*
- **IP / Domain Resolutions**:
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2025-04-23)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2025-04-23)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2025-04-23)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2025-04-23)*
  - [108.179.234.126](https://www.virustotal.com/gui/ip-address/108.179.234.126) *(Date: 2019-11-28)*
  - [194.35.197.104](https://www.virustotal.com/gui/ip-address/194.35.197.104) *(Date: 2015-08-07)*
- **Subdomains**:
  - [www.eri.ac.uk](https://www.virustotal.com/gui/domain/www.eri.ac.uk)
  - [eri.ac.uk](https://www.virustotal.com/gui/domain/eri.ac.uk)
---
## Target (DOMAIN): [nhcscotland.ac.uk](https://www.virustotal.com/gui/domain/nhcscotland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [northhighland.ac.uk](https://www.virustotal.com/gui/domain/northhighland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.northhighland.ac.uk](https://www.virustotal.com/gui/domain/www.northhighland.ac.uk)
---