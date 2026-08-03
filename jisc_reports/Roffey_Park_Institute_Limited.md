# GTI Analysis Report
Generated on: 2026-07-31 13:29:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `roffeypark.ac.uk`

**Date of Analysis:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Assessed:** [roffeypark.ac.uk](https://www.virustotal.com/gui/domain/roffeypark.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the domain [roffeypark.ac.uk](https://www.virustotal.com/gui/domain/roffeypark.ac.uk), representing Roffey Park Institute (a higher education and organizational development institution based in the United Kingdom). Aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI) yields a verdict of **UNDETECTED** with a threat severity rating of **NONE** (0 out of 91 security vendors flagging the root infrastructure as malicious).

All associated URLs evaluated across engine scans demonstrate a 0% malicious detection rate. The surrounding infrastructure—including resolution records spanning Cloudflare content delivery network (CDN) nodes, Amazon Web Services (AWS), and enterprise cloud hosting—reflects standard operations for an academic entity. Subdomains associated with administrative services, digital certificates, planning tools, and marketing integration (e.g., Salesforce Pardot) show no telemetry indicative of domain compromise, DNS hijacking, or malvertising.

While no immediate threat is present, educational institutions operating `.ac.uk` domains represent prime targets for phishing campaigns, credential harvesting, and sub-domain takeover attacks. Proactive defense recommendations and monitoring mechanisms have been outlined below to preserve perimeter integrity.

---

## II. Threat Actors and Campaigns

Based on current multi-engine telemetry and threat intelligence correlation, **no Threat Actors or active Cyber Campaigns** have been linked to [roffeypark.ac.uk](https://www.virustotal.com/gui/domain/roffeypark.ac.uk) or its underlying infrastructure.

*   **Campaign Correlation:** No active C2 (Command and Control) channels, malicious delivery networks, or malware distribution campaigns are currently routing through [roffeypark.ac.uk](https://www.virustotal.com/gui/domain/roffeypark.ac.uk) or its identified subdomains.
*   **Threat Actor Attribution:** Zero overlap was identified between the current DNS/IP footprint and known Advanced Persistent Threat (APT) groups or financially motivated threat actors (e.g., ransomware affiliates, access brokers).
*   **Threat Context:** Educational domains are frequently targeted by threat actors using stolen credentials or exposed web forms for spam relays and phishing landing pages. Continuous vigilance is advised despite the absence of observed malicious activity in this dataset.

---

## III. Actionable Summary

### Prioritized Remediation & Security Recommendations
1.  **Subdomain Governance:** Implement routine automated DNS records auditing for exposed subdomains such as [digitalsignature.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/digitalsignature.roffeypark.ac.uk) and [certificates.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/certificates.roffeypark.ac.uk) to defend against dangling DNS records and potential subdomain takeover attacks.
2.  **Phishing Defense & Email Authentication:** Enforce strict DMARC (`p=reject`), DKIM, and SPF policies across the root domain [roffeypark.ac.uk](https://www.virustotal.com/gui/domain/roffeypark.ac.uk) to prevent spoofing of academic staff aliases such as those observed in telemetry strings (e.g., `alex.norbury@roffeypark.ac.uk`).
3.  **Third-Party Marketing Isolation:** Ensure marketing integrations managed via [pardot.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/pardot.roffeypark.ac.uk) adhere to strict Content Security Policy (CSP) headers to prevent cross-site scripting (XSS) or unauthorized form injection.

### Draft YARA Tracking Rule
The following YARA rule is drafted for threat hunting teams to detect potential external phishing kits or malicious web pages referencing Roffey Park branding and course assets:

```yara
rule Threat_Hunter_RoffeyPark_Phishing_Indicator {
    meta:
        description = "Detects web artifacts and HTML templates targeting or spoofing Roffey Park Institute assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "roffeypark.ac.uk" ascii wide nocase
        $email_pattern = "alex.norbury@roffeypark.ac.uk" ascii wide nocase
        $course1 = "msc-leadership-and-management" ascii wide nocase
        $course2 = "msc-people-and-organisational-development" ascii wide nocase
    condition:
        any of ($domain, $email_pattern, $course1, $course2)
}
```

### Network Blocklist Candidates
*   **Malicious IPs/Domains:** **None.** No domain or IP associated with this infrastructure warrants blocking.
*   **Infrastructure Monitoring Candidates (Allowlist / Monitor):** The following IP addresses are associated with legitimate hosting history for [roffeypark.ac.uk](https://www.virustotal.com/gui/domain/roffeypark.ac.uk) and should be monitored for unexpected anomalous traffic rather than outright blocked:
    *   [178.18.125.53](https://www.virustotal.com/gui/ip-address/178.18.125.53)
    *   [18.169.121.232](https://www.virustotal.com/gui/ip-address/18.169.121.232)
    *   [172.67.178.80](https://www.virustotal.com/gui/ip-address/172.67.178.80)
    *   [104.21.17.210](https://www.virustotal.com/gui/ip-address/104.21.17.210)
    *   [172.67.74.213](https://www.virustotal.com/gui/ip-address/172.67.74.213)
    *   [104.26.9.91](https://www.virustotal.com/gui/ip-address/104.26.9.91)
    *   [104.26.8.91](https://www.virustotal.com/gui/ip-address/104.26.8.91)
    *   [89.187.86.107](https://www.virustotal.com/gui/ip-address/89.187.86.107)

---

## IV. Key Threats Identified

A thorough evaluation of threat intelligence feeds indicates **zero malicious files or active malware threats** directly linked to [roffeypark.ac.uk](https://www.virustotal.com/gui/domain/roffeypark.ac.uk).

### Severity Breakdown
*   **Critical Severity Threats:** None identified.
*   **High Severity Threats:** None identified.
*   **Medium Severity Threats:** None identified.
*   **Low Severity Threats:** None identified.

---

## V. Undetected/Benign Observations

Analysis of the target domain reveals a standard, benign network architecture supporting higher education services, degree program management, and enterprise marketing automation.

### 1. Evaluated Web Resources (URLs)
All queried URLs returned 0 vendor security alerts across 92+ scanning engines:
*   [https://roffeypark.ac.uk/](https://www.virustotal.com/gui/url/25ac4da1f6f2e0dbef168c68fbf929209b0dcca777e09f71a474b3f35f8d00a6) *(0/92 malicious)* – Primary HTTPS domain portal.
*   [http://roffeypark.ac.uk/](https://www.virustotal.com/gui/url/f8695ec90827b63bb6f248b371f38ba02b1e344dc48e88ac74249c461e1f3b69) *(0/92 malicious)* – Plaintext HTTP web endpoint (standard redirect destination).
*   [http://www.roffeypark.ac.uk/](https://www.virustotal.com/gui/url/c9e3b6c26e1e3e5c9f8f9bea932a444e055defe5ce5f9cb5bccd4b181708891b) *(0/98 malicious)* – World Wide Web canonical entry point.
*   [https://roffeypark.ac.uk/msc-people-and-organisational-development/](https://www.virustotal.com/gui/url/c57378dba76d2385d7b5c244d9b4963d3da4ddabf468d5099dd88b6a397d0c42) *(0/92 malicious)* – Legitimate postgraduate course offering landing page.
*   [https://roffeypark.ac.uk/msc-leadership-and-management/](https://www.virustotal.com/gui/url/5c00ec9d607ad1de738bdece35146fe9f67a859b8df273c69af858437af4e963) *(0/97 malicious)* – Legitimate degree program landing page.
*   [http://alex.norbury@roffeypark.ac.uk/](https://www.virustotal.com/gui/url/088245644d69aad8f8d899a3a802c3274b12ad28a92238458397b3d2a5907c30) *(0/96 malicious)* – User credential schema string/URL format artifact associated with legitimate user communication.

### 2. Subdomain Architecture
The following subdomains represent legitimate institutional functions:
*   [planner.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/planner.roffeypark.ac.uk) – Scheduling / educational planning system.
*   [certificates.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/certificates.roffeypark.ac.uk) – Academic qualification verification endpoint.
*   [digitalsignature.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/digitalsignature.roffeypark.ac.uk) – E-signature and official administrative platform.
*   [link.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/link.roffeypark.ac.uk) – Short-link and redirection service.
*   [pardot.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/pardot.roffeypark.ac.uk) – Salesforce Pardot marketing and student acquisition platform.
*   [www.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/www.roffeypark.ac.uk) & [www2.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/www2.roffeypark.ac.uk) – Web front-end redundant hosting nodes.

### 3. IP Resolution Evolution
Historical IP resolution indicates a transition across enterprise Cloudflare protection layers and dedicated server infrastructure:
*   **Most Recent Active Node (Dec 2025):** [178.18.125.53](https://www.virustotal.com/gui/ip-address/178.18.125.53)
*   **AWS / Cloud Infrastructure Node (July 2024):** [18.169.121.232](https://www.virustotal.com/gui/ip-address/18.169.121.232)
*   **Cloudflare Proxy Nodes (2021–2024):** [172.67.178.80](https://www.virustotal.com/gui/ip-address/172.67.178.80), [104.21.17.210](https://www.virustotal.com/gui/ip-address/104.21.17.210), [172.67.74.213](https://www.virustotal.com/gui/ip-address/172.67.74.213), [104.26.9.91](https://www.virustotal.com/gui/ip-address/104.26.9.91), and [104.26.8.91](https://www.virustotal.com/gui/ip-address/104.26.8.91).
*   **Historical Enterprise Hosting Node (2019):** [89.187.86.107](https://www.virustotal.com/gui/ip-address/89.187.86.107).

**Conclusion:** The target domain [roffeypark.ac.uk](https://www.virustotal.com/gui/domain/roffeypark.ac.uk) poses no current security risk to enterprise environments. Monitoring for phishing kit replication referencing this domain is recommended as a standard security precaution.

---

## Target (DOMAIN): [roffeypark.ac.uk](https://www.virustotal.com/gui/domain/roffeypark.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://roffeypark.ac.uk/](https://www.virustotal.com/gui/url/25ac4da1f6f2e0dbef168c68fbf929209b0dcca777e09f71a474b3f35f8d00a6) *(Verdict: 0/92 malicious)*
  - [https://roffeypark.ac.uk/msc-people-and-organisational-development/](https://www.virustotal.com/gui/url/c57378dba76d2385d7b5c244d9b4963d3da4ddabf468d5099dd88b6a397d0c42) *(Verdict: 0/92 malicious)*
  - [http://roffeypark.ac.uk/](https://www.virustotal.com/gui/url/f8695ec90827b63bb6f248b371f38ba02b1e344dc48e88ac74249c461e1f3b69) *(Verdict: 0/92 malicious)*
  - [https://roffeypark.ac.uk/msc-leadership-and-management/](https://www.virustotal.com/gui/url/5c00ec9d607ad1de738bdece35146fe9f67a859b8df273c69af858437af4e963) *(Verdict: 0/97 malicious)*
  - [http://www.roffeypark.ac.uk/](https://www.virustotal.com/gui/url/c9e3b6c26e1e3e5c9f8f9bea932a444e055defe5ce5f9cb5bccd4b181708891b) *(Verdict: 0/98 malicious)*
  - [http://alex.norbury@roffeypark.ac.uk/](https://www.virustotal.com/gui/url/088245644d69aad8f8d899a3a802c3274b12ad28a92238458397b3d2a5907c30) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [178.18.125.53](https://www.virustotal.com/gui/ip-address/178.18.125.53) *(Date: 2025-12-25)*
  - [18.169.121.232](https://www.virustotal.com/gui/ip-address/18.169.121.232) *(Date: 2024-07-25)*
  - [172.67.178.80](https://www.virustotal.com/gui/ip-address/172.67.178.80) *(Date: 2024-02-22)*
  - [104.21.17.210](https://www.virustotal.com/gui/ip-address/104.21.17.210) *(Date: 2024-02-22)*
  - [172.67.74.213](https://www.virustotal.com/gui/ip-address/172.67.74.213) *(Date: 2021-09-14)*
  - [104.26.9.91](https://www.virustotal.com/gui/ip-address/104.26.9.91) *(Date: 2021-09-14)*
  - [104.26.8.91](https://www.virustotal.com/gui/ip-address/104.26.8.91) *(Date: 2021-09-14)*
  - [89.187.86.107](https://www.virustotal.com/gui/ip-address/89.187.86.107) *(Date: 2019-10-18)*
- **Subdomains**:
  - [planner.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/planner.roffeypark.ac.uk)
  - [roffeypark.ac.uk](https://www.virustotal.com/gui/domain/roffeypark.ac.uk)
  - [certificates.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/certificates.roffeypark.ac.uk)
  - [digitalsignature.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/digitalsignature.roffeypark.ac.uk)
  - [link.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/link.roffeypark.ac.uk)
  - [pardot.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/pardot.roffeypark.ac.uk)
  - [www2.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/www2.roffeypark.ac.uk)
  - [www.roffeypark.ac.uk](https://www.virustotal.com/gui/domain/www.roffeypark.ac.uk)
---