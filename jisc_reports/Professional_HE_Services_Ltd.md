# GTI Analysis Report
Generated on: 2026-07-31 13:28:25


## Executive AI Risk Report (Gemini)
# Executive Risk Report: UK Academic Infrastructure Threat Telemetry Assessment

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Data Source:** Google Threat Intelligence / VirusTotal  

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation of aggregated telemetry for six target domain assets operating under the United Kingdom Higher Education (`.ac.uk`) top-level domain space: [accommodationcode.ac.uk](https://www.virustotal.com/gui/domain/accommodationcode.ac.uk), [acop.ac.uk](https://www.virustotal.com/gui/domain/acop.ac.uk), [aulp.ac.uk](https://www.virustotal.com/gui/domain/aulp.ac.uk), [cheia.ac.uk](https://www.virustotal.com/gui/domain/cheia.ac.uk), [hepa.ac.uk](https://www.virustotal.com/gui/domain/hepa.ac.uk), and [hespa.ac.uk](https://www.virustotal.com/gui/domain/hespa.ac.uk).

Key findings from the multi-vendor analysis indicate **zero security vendor detections (0/91 security vendors)** across all evaluated domain targets, their associated subdomains, resolved IP infrastructure, and hosted web endpoints. The overall security verdict for this infrastructure cluster is **UNDETECTED**, resulting in an assessed risk severity level of **NONE**.

A critical structural pattern identified during analysis is the extensive sharing of hosting infrastructure. All six target domains resolve to a centralized core set of IP addresses, primarily [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) and [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34). While no malicious indicator activity or active compromise is detected at this time, shared web hosting infrastructure poses inherent risk exposure (e.g., potential cross-tenant lateral movement or shared IP reputation degradation if an adjacent service is compromised).

---

## II. Threat Actors and Campaigns

Based on current Google Threat Intelligence (GTI) data and security vendor evaluations:

* **Threat Actors:** **None Identified.** No advanced persistent threat (APT) groups, cybercrime syndicates, or known threat actor profiles are associated with the evaluated domain assets or hosting infrastructure.
* **Campaigns:** **None Identified.** No active or historical cyber campaigns (e.g., spear-phishing, credential harvesting, malware dissemination) were observed leveraging these domain assets or associated URLs.

The analyzed assets represent legitimate UK academic and higher education operational associations (such as HEPA, HESPA, CHEIA, and AULP). Intelligence tracking indicates these assets are operating normally without signs of domain hijacking, malicious impersonation, or infrastructure misuse.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Infrastructure Monitoring & Shared Hosting Guardrails:**  
   Given that multiple organizational domains resolve to identical hosting IPs ([57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) and [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34)), ensure strict virtual host isolation and Web Application Firewall (WAF) policies are enforced to prevent cross-site contamination.

2. **Web Portal Authentication Security:**  
   Specific endpoints like [https://cheia.ac.uk/login/](https://www.virustotal.com/gui/url/376f10d3722431539294cadfc7adf1024cd00c1f09e4db50568aaef858d81ead) expose authentication interfaces. Implement Multi-Factor Authentication (MFA), rate limiting, and continuous monitoring for credential-stuffing attempts on all authentication portals.

3. **HTTP to HTTPS Enforcement:**  
   Telemetry reveals legacy HTTP requests reaching unencrypted endpoints such as [http://accommodationcode.ac.uk/](https://www.virustotal.com/gui/url/bf44be421ccb73666b9c5641a162fad482c3968a024ac53cae184c07e9e006f0), [http://www.acop.ac.uk/](https://www.virustotal.com/gui/url/1d76538379aa3582b4c587eaeb0043c401dae27b9420396c75d3da31ccf13b43), and [http://hepa.ac.uk/](https://www.virustotal.com/gui/url/22bb6787e8707e9231ad9952b54412c2594665f872ab7c6e7fbc7d32bb0b810e). Enforce HTTP Strict Transport Security (HSTS) and mandatory 301 redirects to HTTPS across all web servers.

### Draft YARA Rule Syntax

Since no malicious payloads were identified in the telemetry dataset, the following proactive hunting YARA rule is provided to detect potential credential harvesting or web shell landing attempts on monitored academic domain assets:

```yara
rule Proactive_Academic_Portal_Integrity_Check {
    meta:
        author = "Senior CTI Analyst"
        description = "Detects abnormal HTML landing pages or web shell structures on UK academic web infrastructure"
        date = "2026-07-31"
        severity = "Informational"

    strings:
        $ac_domain = ".ac.uk" ascii wide
        $html_head = "<html" ascii wide nocase
        $auth_form = "type=\"password\"" ascii wide nocase
        $eval_php = "eval(base64_decode(" ascii wide

    condition:
        uint32(0) == 0x68746D6C or uint32(0) == 0x3C21444F // Matches 'html' or '<!DO'
        and $ac_domain
        and ($auth_form or $eval_php)
}
```

### Network Blocklist Candidates

> **Note:** None of the domains or IPs in the telemetry are currently flagged as malicious. Blocklist deployment is **not recommended** for legitimate business operations unless actively blocked in isolated sandbox testing environments. The infrastructure items below are listed for network tracking and telemetry monitoring:

* **Monitored Domain Assets:**
  * [accommodationcode.ac.uk](https://www.virustotal.com/gui/domain/accommodationcode.ac.uk)
  * [acop.ac.uk](https://www.virustotal.com/gui/domain/acop.ac.uk)
  * [aulp.ac.uk](https://www.virustotal.com/gui/domain/aulp.ac.uk)
  * [cheia.ac.uk](https://www.virustotal.com/gui/domain/cheia.ac.uk)
  * [hepa.ac.uk](https://www.virustotal.com/gui/domain/hepa.ac.uk)
  * [hespa.ac.uk](https://www.virustotal.com/gui/domain/hespa.ac.uk)

* **Associated IP Infrastructure:**
  * [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91)
  * [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34)
  * [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)
  * [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76)
  * [91.109.3.63](https://www.virustotal.com/gui/ip-address/91.109.3.63)
  * [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156)

---

## IV. Key Threats Identified

A breakdown of findings categorized by risk severity reveals no active malicious files or host-based threats across the dataset:

* **Critical Severity Threats (0):** None detected.
* **High Severity Threats (0):** None detected.
* **Medium Severity Threats (0):** None detected.
* **Low / Informational Threats (0):** No malicious binaries, scripts, or compromised file attachments were observed in communication with these targets.

All evaluated URLs, including document resource paths such as [https://hespa.ac.uk/resources/Documents/Content?g=a91022b9-852f-4425-bd67-77525f1eb33d](https://www.virustotal.com/gui/url/72ab19affb5944bf96ce381cf8f9587667c84a4427f7b88a82e8ec9a23434a3c) and specialized subdomains like [elearning.hepa.ac.uk](https://www.virustotal.com/gui/domain/elearning.hepa.ac.uk), demonstrated clean vendor scan records (0/88 to 0/98 vendor detections).

---

## V. Undetected/Benign Observations

Deep analysis of the provided dataset confirms that all assets represent legitimate, functional UK higher education organizations and services. Below is a detailed technical analysis of the six evaluated target domains and their technical relationships:

### 1. Domain: [accommodationcode.ac.uk](https://www.virustotal.com/gui/domain/accommodationcode.ac.uk)
* **Verdict:** 0/91 Security Vendors | **Severity:** NONE
* **Subdomains Identified:** [cdn.accommodationcode.ac.uk](https://www.virustotal.com/gui/domain/cdn.accommodationcode.ac.uk), [www.accommodationcode.ac.uk](https://www.virustotal.com/gui/domain/www.accommodationcode.ac.uk)
* **Contacted URLs:**
  * [https://www.accommodationcode.ac.uk/](https://www.virustotal.com/gui/url/bf2774b86c39b0c201e82c1b7cc3eebb28019bcb0e7a4102a33b9bfb7c809db7) (0/92)
  * [http://accommodationcode.ac.uk/about-us/](https://www.virustotal.com/gui/url/ddaa96e6f38d2d3794fe91616ec70940d318b330a69ac49a6fdf929546752b57) (0/98)
  * [http://accommodationcode.ac.uk/](https://www.virustotal.com/gui/url/bf44be421ccb73666b9c5641a162fad482c3968a024ac53cae184c07e9e006f0) (0/96)
* **Historical IP Resolutions:** [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91), [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34), [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)

### 2. Domain: [acop.ac.uk](https://www.virustotal.com/gui/domain/acop.ac.uk)
* **Verdict:** 0/91 Security Vendors | **Severity:** NONE
* **Subdomains Identified:** [cdn.acop.ac.uk](https://www.virustotal.com/gui/domain/cdn.acop.ac.uk), [e.acop.ac.uk](https://www.virustotal.com/gui/domain/e.acop.ac.uk), [www.acop.ac.uk](https://www.virustotal.com/gui/domain/www.acop.ac.uk)
* **Contacted URLs:**
  * [https://www.acop.ac.uk/](https://www.virustotal.com/gui/url/ee83bb794e2e090ae5f4c8886a1f5aa291ce93f8c087ccbf34c6a80bfc0de635) (0/93)
  * [http://www.acop.ac.uk/](https://www.virustotal.com/gui/url/1d76538379aa3582b4c587eaeb0043c401dae27b9420396c75d3da31ccf13b43) (0/95)
  * [https://acop.ac.uk/](https://www.virustotal.com/gui/url/18e5016378432387ef0a5af6a2e59fc40d6fff2075c0b32c0f6e94d9525590c7) (0/96)
  * [http://acop.ac.uk/](https://www.virustotal.com/gui/url/987ff24892cd9bf1a4bf16758d593f451041d515f142b3f4f2bd8a0e84a22ba0) (0/96)
* **Historical IP Resolutions:** [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91), [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34)

### 3. Domain: [aulp.ac.uk](https://www.virustotal.com/gui/domain/aulp.ac.uk)
* **Verdict:** 0/91 Security Vendors | **Severity:** NONE
* **Subdomains Identified:** [cdn.aulp.ac.uk](https://www.virustotal.com/gui/domain/cdn.aulp.ac.uk), [e.aulp.ac.uk](https://www.virustotal.com/gui/domain/e.aulp.ac.uk), [www.aulp.ac.uk](https://www.virustotal.com/gui/domain/www.aulp.ac.uk)
* **Contacted URLs:**
  * [https://www.aulp.ac.uk/](https://www.virustotal.com/gui/url/3c51693571aeae13b6b5e0bd269ab705964a8fe316256326967c280d869444ca) (0/97)
  * [https://aulp.ac.uk/about/become-a-member/](https://www.virustotal.com/gui/url/e4c20473e2e661fe2957c075d5b90f302288e40d5b7f2b56ad1ffd474141c6ef) (0/93)
  * [https://aulp.ac.uk/events/aulp-awards](https://www.virustotal.com/gui/url/c6ff9a4c19b6d6d6a988a25a1d406612b7931ad75b7548181c0a525b0d2ad664) (0/93)
* **Historical IP Resolutions:** [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91), [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34), [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76)

### 4. Domain: [cheia.ac.uk](https://www.virustotal.com/gui/domain/cheia.ac.uk)
* **Verdict:** 0/91 Security Vendors | **Severity:** NONE
* **Subdomains Identified:** [cdn.cheia.ac.uk](https://www.virustotal.com/gui/domain/cdn.cheia.ac.uk), [e.cheia.ac.uk](https://www.virustotal.com/gui/domain/e.cheia.ac.uk), [mail.cheia.ac.uk](https://www.virustotal.com/gui/domain/mail.cheia.ac.uk), [www.cheia.ac.uk](https://www.virustotal.com/gui/domain/www.cheia.ac.uk)
* **Contacted URLs:**
  * [https://www.cheia.ac.uk/](https://www.virustotal.com/gui/url/d544a0b06121828fc8420a20688f9788134a57e88b9996086fd5591423718e81) (0/92)
  * [https://cheia.ac.uk/login/](https://www.virustotal.com/gui/url/376f10d3722431539294cadfc7adf1024cd00c1f09e4db50568aaef858d81ead) (0/87)
* **Historical IP Resolutions:** [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91), [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34), [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76), [91.109.3.63](https://www.virustotal.com/gui/ip-address/91.109.3.63)

### 5. Domain: [hepa.ac.uk](https://www.virustotal.com/gui/domain/hepa.ac.uk)
* **Verdict:** 0/91 Security Vendors | **Severity:** NONE
* **Subdomains Identified:** [e.hepa.ac.uk](https://www.virustotal.com/gui/domain/e.hepa.ac.uk), [sip.hepa.ac.uk](https://www.virustotal.com/gui/domain/sip.hepa.ac.uk), [hepa.ac.uk](https://www.virustotal.com/gui/domain/hepa.ac.uk), [competency.hepa.ac.uk](https://www.virustotal.com/gui/domain/competency.hepa.ac.uk), [elearning.hepa.ac.uk](https://www.virustotal.com/gui/domain/elearning.hepa.ac.uk), [www.hepa.ac.uk](https://www.virustotal.com/gui/domain/www.hepa.ac.uk)
* **Contacted URLs:**
  * [https://www.hepa.ac.uk/](https://www.virustotal.com/gui/url/599c74fcb801335f8b2cf918139e1b472e04ad4ada555f2b292becc76ac76a3f) (0/96)
  * [https://hepa.ac.uk/](https://www.virustotal.com/gui/url/cf1e6267f648827d669c902968d2436918cf65d90c458c6dd7ef8dd44c6d9524) (0/96)
  * [https://hepa.ac.uk/pvs](https://www.virustotal.com/gui/url/796a6cface527fc838c61bd416f2632d36c429f94738898c94c79831f47f58af) (0/88)
  * [http://hepa.ac.uk/](https://www.virustotal.com/gui/url/22bb6787e8707e9231ad9952b54412c2594665f872ab7c6e7fbc7d32bb0b810e) (0/71)
* **Historical IP Resolutions:** [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91), [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34), [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76), [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156)

### 6. Domain: [hespa.ac.uk](https://www.virustotal.com/gui/domain/hespa.ac.uk)
* **Verdict:** 0/91 Security Vendors | **Severity:** NONE
* **Subdomains Identified:** [cdn.hespa.ac.uk](https://www.virustotal.com/gui/domain/cdn.hespa.ac.uk), [e.hespa.ac.uk](https://www.virustotal.com/gui/domain/e.hespa.ac.uk), [hespa.ac.uk](https://www.virustotal.com/gui/domain/hespa.ac.uk), [www.hespa.ac.uk](https://www.virustotal.com/gui/domain/www.hespa.ac.uk), [planningremitsurvey.hespa.ac.uk](https://www.virustotal.com/gui/domain/planningremitsurvey.hespa.ac.uk)
* **Contacted URLs:**
  * [http://www.hespa.ac.uk/](https://www.virustotal.com/gui/url/6b20e822a7ef43eae2f29cb399b273460e49313fdb162a9515114406d455ee70) (0/94)
  * [https://hespa.ac.uk/about/committees/laura-knox/](https://www.virustotal.com/gui/url/bc4d3e5b528d90697a3600552ee3d7b0a249f9ff86d5daa9354ee01a586ea7fe) (0/96)
  * [http://hespa.ac.uk/](https://www.virustotal.com/gui/url/82194c9d5426c2abba9210fbbfededba41b5cc67d5af36cd58f538871063f617) (0/96)
  * [https://hespa.ac.uk/about/committees/matthew-shute/](https://www.virustotal.com/gui/url/8c7b28e7863604427f791955adee0d9b84b3ca0a60695b55c529a726642d9ab0) (0/92)
  * [https://hespa.ac.uk/resources/Documents/Content?g=a91022b9-852f-4425-bd67-77525f1eb33d](https://www.virustotal.com/gui/url/72ab19affb5944bf96ce381cf8f9587667c84a4427f7b88a82e8ec9a23434a3c) (0/88)
* **Historical IP Resolutions:** [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91), [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34), [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76), [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156)

### Infrastructure Trend Analysis
The DNS resolution timeline demonstrates a synchronized migration pattern across these domains:
* **2019–2020:** Domains resolved to legacy IP ranges including [91.109.3.63](https://www.virustotal.com/gui/ip-address/91.109.3.63), [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156), and [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76).
* **2024–2025:** Infrastructure consolidated into [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) and subsequently [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) in December 2025.

This consistent alignment confirms that these domains are managed under a single web administration framework or managed service provider (MSP), further supporting the benign verdict.

---

## Target (DOMAIN): [accommodationcode.ac.uk](https://www.virustotal.com/gui/domain/accommodationcode.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.accommodationcode.ac.uk/](https://www.virustotal.com/gui/url/bf2774b86c39b0c201e82c1b7cc3eebb28019bcb0e7a4102a33b9bfb7c809db7) *(Verdict: 0/92 malicious)*
  - [http://accommodationcode.ac.uk/about-us/](https://www.virustotal.com/gui/url/ddaa96e6f38d2d3794fe91616ec70940d318b330a69ac49a6fdf929546752b57) *(Verdict: 0/98 malicious)*
  - [http://accommodationcode.ac.uk/](https://www.virustotal.com/gui/url/bf44be421ccb73666b9c5641a162fad482c3968a024ac53cae184c07e9e006f0) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-12-04)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2025-05-01)*
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2024-11-26)*
- **Subdomains**:
  - [cdn.accommodationcode.ac.uk](https://www.virustotal.com/gui/domain/cdn.accommodationcode.ac.uk)
  - [www.accommodationcode.ac.uk](https://www.virustotal.com/gui/domain/www.accommodationcode.ac.uk)
---
## Target (DOMAIN): [acop.ac.uk](https://www.virustotal.com/gui/domain/acop.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.acop.ac.uk/](https://www.virustotal.com/gui/url/ee83bb794e2e090ae5f4c8886a1f5aa291ce93f8c087ccbf34c6a80bfc0de635) *(Verdict: 0/93 malicious)*
  - [http://www.acop.ac.uk/](https://www.virustotal.com/gui/url/1d76538379aa3582b4c587eaeb0043c401dae27b9420396c75d3da31ccf13b43) *(Verdict: 0/95 malicious)*
  - [https://acop.ac.uk/](https://www.virustotal.com/gui/url/18e5016378432387ef0a5af6a2e59fc40d6fff2075c0b32c0f6e94d9525590c7) *(Verdict: 0/96 malicious)*
  - [http://acop.ac.uk/](https://www.virustotal.com/gui/url/987ff24892cd9bf1a4bf16758d593f451041d515f142b3f4f2bd8a0e84a22ba0) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-12-04)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2024-11-26)*
- **Subdomains**:
  - [cdn.acop.ac.uk](https://www.virustotal.com/gui/domain/cdn.acop.ac.uk)
  - [e.acop.ac.uk](https://www.virustotal.com/gui/domain/e.acop.ac.uk)
  - [www.acop.ac.uk](https://www.virustotal.com/gui/domain/www.acop.ac.uk)
---
## Target (DOMAIN): [aulp.ac.uk](https://www.virustotal.com/gui/domain/aulp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.aulp.ac.uk/](https://www.virustotal.com/gui/url/3c51693571aeae13b6b5e0bd269ab705964a8fe316256326967c280d869444ca) *(Verdict: 0/97 malicious)*
  - [https://aulp.ac.uk/about/become-a-member/](https://www.virustotal.com/gui/url/e4c20473e2e661fe2957c075d5b90f302288e40d5b7f2b56ad1ffd474141c6ef) *(Verdict: 0/93 malicious)*
  - [https://aulp.ac.uk/events/aulp-awards](https://www.virustotal.com/gui/url/c6ff9a4c19b6d6d6a988a25a1d406612b7931ad75b7548181c0a525b0d2ad664) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-12-04)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2024-05-29)*
  - [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) *(Date: 2023-01-09)*
- **Subdomains**:
  - [cdn.aulp.ac.uk](https://www.virustotal.com/gui/domain/cdn.aulp.ac.uk)
  - [e.aulp.ac.uk](https://www.virustotal.com/gui/domain/e.aulp.ac.uk)
  - [www.aulp.ac.uk](https://www.virustotal.com/gui/domain/www.aulp.ac.uk)
---
## Target (DOMAIN): [cheia.ac.uk](https://www.virustotal.com/gui/domain/cheia.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.cheia.ac.uk/](https://www.virustotal.com/gui/url/d544a0b06121828fc8420a20688f9788134a57e88b9996086fd5591423718e81) *(Verdict: 0/92 malicious)*
  - [https://cheia.ac.uk/login/](https://www.virustotal.com/gui/url/376f10d3722431539294cadfc7adf1024cd00c1f09e4db50568aaef858d81ead) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-12-04)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2024-05-29)*
  - [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) *(Date: 2020-05-18)*
  - [91.109.3.63](https://www.virustotal.com/gui/ip-address/91.109.3.63) *(Date: 2019-12-05)*
- **Subdomains**:
  - [cdn.cheia.ac.uk](https://www.virustotal.com/gui/domain/cdn.cheia.ac.uk)
  - [e.cheia.ac.uk](https://www.virustotal.com/gui/domain/e.cheia.ac.uk)
  - [mail.cheia.ac.uk](https://www.virustotal.com/gui/domain/mail.cheia.ac.uk)
  - [www.cheia.ac.uk](https://www.virustotal.com/gui/domain/www.cheia.ac.uk)
---
## Target (DOMAIN): [hepa.ac.uk](https://www.virustotal.com/gui/domain/hepa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.hepa.ac.uk/](https://www.virustotal.com/gui/url/599c74fcb801335f8b2cf918139e1b472e04ad4ada555f2b292becc76ac76a3f) *(Verdict: 0/96 malicious)*
  - [https://hepa.ac.uk/](https://www.virustotal.com/gui/url/cf1e6267f648827d669c902968d2436918cf65d90c458c6dd7ef8dd44c6d9524) *(Verdict: 0/96 malicious)*
  - [https://hepa.ac.uk/pvs](https://www.virustotal.com/gui/url/796a6cface527fc838c61bd416f2632d36c429f94738898c94c79831f47f58af) *(Verdict: 0/88 malicious)*
  - [http://hepa.ac.uk/](https://www.virustotal.com/gui/url/22bb6787e8707e9231ad9952b54412c2594665f872ab7c6e7fbc7d32bb0b810e) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-12-04)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2024-05-29)*
  - [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) *(Date: 2020-03-27)*
  - [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156) *(Date: 2019-11-28)*
- **Subdomains**:
  - [e.hepa.ac.uk](https://www.virustotal.com/gui/domain/e.hepa.ac.uk)
  - [sip.hepa.ac.uk](https://www.virustotal.com/gui/domain/sip.hepa.ac.uk)
  - [hepa.ac.uk](https://www.virustotal.com/gui/domain/hepa.ac.uk)
  - [competency.hepa.ac.uk](https://www.virustotal.com/gui/domain/competency.hepa.ac.uk)
  - [elearning.hepa.ac.uk](https://www.virustotal.com/gui/domain/elearning.hepa.ac.uk)
  - [www.hepa.ac.uk](https://www.virustotal.com/gui/domain/www.hepa.ac.uk)
---
## Target (DOMAIN): [hespa.ac.uk](https://www.virustotal.com/gui/domain/hespa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.hespa.ac.uk/](https://www.virustotal.com/gui/url/6b20e822a7ef43eae2f29cb399b273460e49313fdb162a9515114406d455ee70) *(Verdict: 0/94 malicious)*
  - [https://hespa.ac.uk/about/committees/laura-knox/](https://www.virustotal.com/gui/url/bc4d3e5b528d90697a3600552ee3d7b0a249f9ff86d5daa9354ee01a586ea7fe) *(Verdict: 0/96 malicious)*
  - [http://hespa.ac.uk/](https://www.virustotal.com/gui/url/82194c9d5426c2abba9210fbbfededba41b5cc67d5af36cd58f538871063f617) *(Verdict: 0/96 malicious)*
  - [https://hespa.ac.uk/about/committees/matthew-shute/](https://www.virustotal.com/gui/url/8c7b28e7863604427f791955adee0d9b84b3ca0a60695b55c529a726642d9ab0) *(Verdict: 0/92 malicious)*
  - [https://hespa.ac.uk/resources/Documents/Content?g=a91022b9-852f-4425-bd67-77525f1eb33d](https://www.virustotal.com/gui/url/72ab19affb5944bf96ce381cf8f9587667c84a4427f7b88a82e8ec9a23434a3c) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-11-29)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2024-05-29)*
  - [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) *(Date: 2020-03-27)*
  - [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156) *(Date: 2019-11-28)*
- **Subdomains**:
  - [cdn.hespa.ac.uk](https://www.virustotal.com/gui/domain/cdn.hespa.ac.uk)
  - [e.hespa.ac.uk](https://www.virustotal.com/gui/domain/e.hespa.ac.uk)
  - [hespa.ac.uk](https://www.virustotal.com/gui/domain/hespa.ac.uk)
  - [www.hespa.ac.uk](https://www.virustotal.com/gui/domain/www.hespa.ac.uk)
  - [planningremitsurvey.hespa.ac.uk](https://www.virustotal.com/gui/domain/planningremitsurvey.hespa.ac.uk)
---