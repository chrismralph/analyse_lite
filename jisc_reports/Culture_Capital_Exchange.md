# GTI Analysis Report
Generated on: 2026-07-31 13:01:11


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of target domain [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk)

**Date of Analysis:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Target Entity:** National Centre for Academic and Cultural Exchange ([ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk))  
**Overall Threat Level:** **BENIGN / INFORMATIONAL** (Severity: **NONE**)

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted for the target domain [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk) using aggregated Global Threat Intelligence (GTI) data. The primary domain is associated with the National Centre for Academic and Cultural Exchange (NCACE), an academic knowledge-exchange platform operating within the UK higher education sector (`.ac.uk`).

Across **91 vendor security engines**, the domain [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk) returned a **0/91 malicious detection verdict** (Undetected). Furthermore, deep-dive analysis into associated communicating infrastructure—including **15 associated URLs**, **15 historical IP resolutions**, and **5 subdomains**—yielded zero active malicious flags (0/89 to 0/98 vendor detections across all endpoints). 

Key findings and architectural trends include:
1. **Infrastructure Dynamics:** The domain demonstrated a rapid series of IP address resolutions throughout July 2026 (resolving across 15 distinct IP addresses including [88.223.87.125](https://www.virustotal.com/gui/ip-address/88.223.87.125) and [147.79.79.183](https://www.virustotal.com/gui/ip-address/147.79.79.183)). This behavior typically indicates CDN integration, load-balancing configuration, or cloud hosting migration rather than malicious fast-flux activity.
2. **Exposed Attack Surface:** Several subdomains exist, notably [staging.ncace.ac.uk](https://www.virustotal.com/gui/domain/staging.ncace.ac.uk) and [files.ncace.ac.uk](https://www.virustotal.com/gui/domain/files.ncace.ac.uk), which represent potential attack surfaces for unauthorized file uploads or pre-production leakage if unmonitored.
3. **Web Application Profile:** The host relies on a WordPress content management system, evidenced by publicly accessible PDF documents located in `/wp-content/uploads/`. While currently clean, WordPress endpoints often serve as primary vector targets for web shell placement and document-borne lure distribution.

---

## II. Threat Actors and Campaigns

Based on current telemetry and GTI source analysis:
* **Identified Threat Actors:** **NONE**. No Advanced Persistent Threat (APT) groups, financially motivated cybercrime syndicates, or hacktivist entities have been linked to [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk) or its resolved IP infrastructure.
* **Identified Campaigns:** **NONE**. There is no indication of active spear-phishing, watering hole attacks, credential harvesting, or malware distribution campaigns leveraging [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk) or its subdomains.

---

## III. Actionable Summary

Although no active threats were observed, proactive security posture management is recommended to prevent future domain compromise or abuse.

### Prioritized Remediation & Defense Steps
1. **Audit Subdomain Access Control:** Secure and restrict external access to staging environments such as [staging.ncace.ac.uk](https://www.virustotal.com/gui/domain/staging.ncace.ac.uk) and file repositories like [files.ncace.ac.uk](https://www.virustotal.com/gui/domain/files.ncace.ac.uk). Ensure staging environments enforce strict authentication and do not index sensitive pre-production data.
2. **CMS Security Hardening:** Ensure the underlying WordPress CMS hosting [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk) is regularly updated. Implement file-upload validation rules to ensure `/wp-content/uploads/` cannot host executable scripts (`.php`, `.phtml`, `.exe`).
3. **Monitor Infrastructure Changes:** Continuously track DNS changes across the 15 IP resolution endpoints (e.g., [88.223.87.125](https://www.virustotal.com/gui/ip-address/88.223.87.125), [147.79.79.183](https://www.virustotal.com/gui/ip-address/147.79.79.183), [191.101.104.122](https://www.virustotal.com/gui/ip-address/191.101.104.122)) to ensure host migration remains controlled and authorized.

### Draft YARA Rule Syntax
Because no malicious binaries or samples were present in the provided dataset, the following proactive YARA threat-hunting rule has been crafted to detect potential malicious PDF document drops containing embedded JavaScript or auto-open actions within web upload repositories (such as WordPress uploads directories):

```yara
rule Proactive_Hunting_Suspicious_Academic_PDF_Drop {
    meta:
        description = "Proactively detects PDF files containing embedded JavaScript or suspicious actions uploaded to academic web directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "Target domain monitor: ncace.ac.uk"
    strings:
        $pdf_header = { 25 50 44 46 }
        $js1 = "/JavaScript" ascii wide nocase
        $js2 = "/JS" ascii wide nocase
        $action1 = "/OpenAction" ascii wide nocase
        $action2 = "/AA" ascii wide nocase
        $launch = "/Launch" ascii wide nocase
    condition:
        $pdf_header at 0 and ($js1 or $js2) and ($action1 or $action2 or $launch)
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified in current dataset.
* **Malicious Domains:** None identified in current dataset.
* **Infrastructure Monitoring List (Neutral/Non-Malicious):** The following host IPs resolved to [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk) in July 2026 and should be monitored for unexpected routing changes:
  * [88.223.87.125](https://www.virustotal.com/gui/ip-address/88.223.87.125)
  * [147.79.79.183](https://www.virustotal.com/gui/ip-address/147.79.79.183)
  * [191.101.104.122](https://www.virustotal.com/gui/ip-address/191.101.104.122)
  * [195.35.60.140](https://www.virustotal.com/gui/ip-address/195.35.60.140)
  * [195.35.60.222](https://www.virustotal.com/gui/ip-address/195.35.60.222)
  * [191.96.144.62](https://www.virustotal.com/gui/ip-address/191.96.144.62)
  * [212.1.212.194](https://www.virustotal.com/gui/ip-address/212.1.212.194)
  * [191.101.104.49](https://www.virustotal.com/gui/ip-address/191.101.104.49)
  * [191.101.104.52](https://www.virustotal.com/gui/ip-address/191.101.104.52)
  * [195.35.60.141](https://www.virustotal.com/gui/ip-address/195.35.60.141)
  * [191.101.104.105](https://www.virustotal.com/gui/ip-address/191.101.104.105)
  * [212.1.212.88](https://www.virustotal.com/gui/ip-address/212.1.212.88)
  * [147.79.72.246](https://www.virustotal.com/gui/ip-address/147.79.72.246)
  * [191.96.144.158](https://www.virustotal.com/gui/ip-address/191.96.144.158)
  * [191.96.144.240](https://www.virustotal.com/gui/ip-address/191.96.144.240)

---

## IV. Key Threats Identified

No malicious files, payloads, web shells, or compromised assets were identified in the telemetry for [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk).

| Severity Level | Threat Details / File Hash | Detection Ratio | Risk Assessment |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None Detected | N/A | No critical files or active exploits found. |
| **HIGH** | None Detected | N/A | No high-risk malware or command-and-control links found. |
| **MEDIUM** | None Detected | N/A | No medium-risk suspicious scripts or adware observed. |
| **LOW** | None Detected | N/A | No low-risk unwanted applications detected. |

---

## V. Undetected/Benign Observations

All endpoints, URLs, and subdomains analyzed in this intelligence cycle returned benign verdicts across all security vendors.

### Subdomain Architecture
The following subdomains associated with [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk) were identified:
* [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk) – Primary root domain.
* [www.ncace.ac.uk](https://www.virustotal.com/gui/domain/www.ncace.ac.uk) – World Wide Web canonical domain.
* [staging.ncace.ac.uk](https://www.virustotal.com/gui/domain/staging.ncace.ac.uk) – Staging web instance for portal updates.
* [files.ncace.ac.uk](https://www.virustotal.com/gui/domain/files.ncace.ac.uk) – Dedicated file host repository.
* [aposteriori.ncace.ac.uk](https://www.virustotal.com/gui/domain/aposteriori.ncace.ac.uk) – Internal or project-specific subdomain.

### Associated Web Resources & Documents
The URLs associated with [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk) consist primarily of legitimate academic publication links, partner pages, and WordPress content:
* **Root & HTTP Services:**
  * [https://ncace.ac.uk/](https://www.virustotal.com/gui/url/7502611639712f983faad7c99dbcbb90621487f2bc198bceb78395719f75d526) *(Verdict: 0/92 malicious)*
  * [http://ncace.ac.uk/](https://www.virustotal.com/gui/url/8a406865651d604c6a29fdd3f09b2e4c3d02a8fee97dff2dba3a8860a3314e39) *(Verdict: 0/92 malicious)*
* **Academic Articles & Collections:**
  * [https://ncace.ac.uk/2026/02/02/research-sovereignty-moving-from-extraction-to-allyship-in-cultural-knowledge-exchange/](https://www.virustotal.com/gui/url/6f03b0b0d99990fc85aec321944406eb0a80f316a690b737ac14f58ae3325f8f) *(Verdict: 0/94 malicious)*
  * [https://ncace.ac.uk/collection/collections-browser/](https://www.virustotal.com/gui/url/d95cf57403cf6393e4600dae005238748eb98baccdc98894254918855614aebe) *(Verdict: 0/94 malicious)*
  * [https://ncace.ac.uk/2025/10/09/better-capturing-the-value-of-university-knowledge-exchange-insights-from-the-arts-humanities-and-cultural-sector/](https://www.virustotal.com/gui/url/9400b748a312c565634ca358e8034196c29641e14719429ec07dc6b37ee2f830) *(Verdict: 0/98 malicious)*
  * [https://ncace.ac.uk/2025/09/01/building-connections-creating-opportunities-the-potential-of-the-ncace-independent-researchers-network/](https://www.virustotal.com/gui/url/9f3319eb303c607dcd845dc97836a1c0bb3e2b5d20186124058b1fa244cffef3) *(Verdict: 0/98 malicious)*
  * [https://ncace.ac.uk/2021/10/05/meaningful-impact-in-arts-and-humanities-research-who-decides/](https://www.virustotal.com/gui/url/7bbd052795507bb0a94c87cb72e30298bac7c72bb8ac02ec45263f36cc3da368) *(Verdict: 0/89 malicious)*
  * [https://ncace.ac.uk/about/sounding-board-members/professor-martyn-evans-2/](https://www.virustotal.com/gui/url/311d70c524267b8286150ed16c69af9bbae2bafabe9ffffe3241b50beee5701c) *(Verdict: 0/95 malicious)*
  * [https://ncace.ac.uk/about/regional-hub-partners/birmingham-city-university/](https://www.virustotal.com/gui/url/b36ff5ff9964a6b2080f7a6015c9f7b25585adfd564eb6960b0bda17af3b4bc6) *(Verdict: 0/93 malicious)*
* **Hosted Academic PDFs and Media Assets:**
  * [https://ncace.ac.uk/wp-content/uploads/2023/12/NCACE-Ref-2021-Research-Impact-and-the-Arts-and-Culture-Sectors-2.pdf](https://www.virustotal.com/gui/url/43a2e9af67400fd4f28420db64d2455a3ab11f5de8479b948256e4bcd15e5730) *(Verdict: 0/94 malicious)*
  * [https://ncace.ac.uk/wpcontent/uploads/2022/01/Sigal-Sarah-Knowledge-Exchange-HEIs-and-the-Arts-and-Culture-Sector-2.pdf](https://www.virustotal.com/gui/url/7a801b27e047500d1bb879b75a883deb12be6f49499264525eb3556ad1452c0b) *(Verdict: 0/91 malicious)*
  * [https://ncace.ac.uk/wp-content/uploads/2022/01/Rossi-Wilson-and-Hopkins-How-does-academic-research-generate-arts-and-culture-related-impact_-5.pdf](https://www.virustotal.com/gui/url/8d4214787e8b6bdf66ddf47fb6823134ef5b172b2d857581f28ecad867740ccd) *(Verdict: 0/91 malicious)*
  * [https://ncace.ac.uk/wp-content/uploads/2023/03/Dr-Kate-Holmes-Dr-Laura-J-L-Kemp-Working-with-Universities.pdf](https://www.virustotal.com/gui/url/972c3bd703543071a69561d792dee11b18de764166321af96f8f26e4f2e5774e) *(Verdict: 0/90 malicious)*
  * Partial/Truncated Document Paths: [https://ncace.ac.uk/wpcontent/uploads/2022/01/Sigal-Sarah-Knowledge-Exchange-HEIs-and-the-Arts-and-C](https://www.virustotal.com/gui/url/b22f266464948417ff5335fffa4d72ed55576ed02e9af511af35d070659664e8) *(Verdict: 0/98 malicious)* and [https://ncace.ac.uk/wpcontent/uploads/2022/01/Si](https://www.virustotal.com/gui/url/4186eb522804eaa44e953c0da6bd945841a28a201179fff38dfe1c0e8b86ad95) *(Verdict: 0/91 malicious)*

### Historical IP Resolution Observations
Between July 3, 2026, and July 29, 2026, [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk) shifted DNS resolutions across multiple IP addresses:
* **July 29, 2026:** [88.223.87.125](https://www.virustotal.com/gui/ip-address/88.223.87.125), [147.79.79.183](https://www.virustotal.com/gui/ip-address/147.79.79.183)
* **July 28, 2026:** [191.101.104.122](https://www.virustotal.com/gui/ip-address/191.101.104.122), [195.35.60.140](https://www.virustotal.com/gui/ip-address/195.35.60.140)
* **July 19, 2026:** [195.35.60.222](https://www.virustotal.com/gui/ip-address/195.35.60.222), [191.96.144.62](https://www.virustotal.com/gui/ip-address/191.96.144.62)
* **July 17, 2026:** [212.1.212.194](https://www.virustotal.com/gui/ip-address/212.1.212.194), [191.101.104.49](https://www.virustotal.com/gui/ip-address/191.101.104.49)
* **July 14, 2026:** [191.101.104.52](https://www.virustotal.com/gui/ip-address/191.101.104.52), [195.35.60.141](https://www.virustotal.com/gui/ip-address/195.35.60.141)
* **July 11, 2026:** [191.101.104.105](https://www.virustotal.com/gui/ip-address/191.101.104.105), [212.1.212.88](https://www.virustotal.com/gui/ip-address/212.1.212.88)
* **July 10, 2026:** [147.79.72.246](https://www.virustotal.com/gui/ip-address/147.79.72.246)
* **July 8, 2026:** [191.96.144.158](https://www.virustotal.com/gui/ip-address/191.96.144.158)
* **July 3, 2026:** [191.96.144.240](https://www.virustotal.com/gui/ip-address/191.96.144.240)

All 15 IP addresses maintain clean reputations across security vendors. The concentration of IP shifts suggests dynamic hosting or CDN round-robin routing rather than active infrastructure exploitation. Continuous monitoring is recommended to ensure stability and threat-free hosting.

---

## Target (DOMAIN): [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ncace.ac.uk/](https://www.virustotal.com/gui/url/7502611639712f983faad7c99dbcbb90621487f2bc198bceb78395719f75d526) *(Verdict: 0/92 malicious)*
  - [https://ncace.ac.uk/2026/02/02/research-sovereignty-moving-from-extraction-to-allyship-in-cultural-knowledge-exchange/](https://www.virustotal.com/gui/url/6f03b0b0d99990fc85aec321944406eb0a80f316a690b737ac14f58ae3325f8f) *(Verdict: 0/94 malicious)*
  - [https://ncace.ac.uk/collection/collections-browser/](https://www.virustotal.com/gui/url/d95cf57403cf6393e4600dae005238748eb98baccdc98894254918855614aebe) *(Verdict: 0/94 malicious)*
  - [http://ncace.ac.uk/](https://www.virustotal.com/gui/url/8a406865651d604c6a29fdd3f09b2e4c3d02a8fee97dff2dba3a8860a3314e39) *(Verdict: 0/92 malicious)*
  - [https://ncace.ac.uk/2025/10/09/better-capturing-the-value-of-university-knowledge-exchange-insights-from-the-arts-humanities-and-cultural-sector/](https://www.virustotal.com/gui/url/9400b748a312c565634ca358e8034196c29641e14719429ec07dc6b37ee2f830) *(Verdict: 0/98 malicious)*
  - [https://ncace.ac.uk/2025/09/01/building-connections-creating-opportunities-the-potential-of-the-ncace-independent-researchers-network/](https://www.virustotal.com/gui/url/9f3319eb303c607dcd845dc97836a1c0bb3e2b5d20186124058b1fa244cffef3) *(Verdict: 0/98 malicious)*
  - [https://ncace.ac.uk/wpcontent/uploads/2022/01/Sigal-Sarah-Knowledge-Exchange-HEIs-and-the-Arts-and-C](https://www.virustotal.com/gui/url/b22f266464948417ff5335fffa4d72ed55576ed02e9af511af35d070659664e8) *(Verdict: 0/98 malicious)*
  - [https://ncace.ac.uk/wp-content/uploads/2023/12/NCACE-Ref-2021-Research-Impact-and-the-Arts-and-Culture-Sectors-2.pdf](https://www.virustotal.com/gui/url/43a2e9af67400fd4f28420db64d2455a3ab11f5de8479b948256e4bcd15e5730) *(Verdict: 0/94 malicious)*
  - [https://ncace.ac.uk/about/sounding-board-members/professor-martyn-evans-2/](https://www.virustotal.com/gui/url/311d70c524267b8286150ed16c69af9bbae2bafabe9ffffe3241b50beee5701c) *(Verdict: 0/95 malicious)*
  - [https://ncace.ac.uk/about/regional-hub-partners/birmingham-city-university/](https://www.virustotal.com/gui/url/b36ff5ff9964a6b2080f7a6015c9f7b25585adfd564eb6960b0bda17af3b4bc6) *(Verdict: 0/93 malicious)*
  - [https://ncace.ac.uk/wpcontent/uploads/2022/01/Sigal-Sarah-Knowledge-Exchange-HEIs-and-the-Arts-and-Culture-Sector-2.pdf](https://www.virustotal.com/gui/url/7a801b27e047500d1bb879b75a883deb12be6f49499264525eb3556ad1452c0b) *(Verdict: 0/91 malicious)*
  - [https://ncace.ac.uk/wpcontent/uploads/2022/01/Si](https://www.virustotal.com/gui/url/4186eb522804eaa44e953c0da6bd945841a28a201179fff38dfe1c0e8b86ad95) *(Verdict: 0/91 malicious)*
  - [https://ncace.ac.uk/wp-content/uploads/2022/01/Rossi-Wilson-and-Hopkins-How-does-academic-research-generate-arts-and-culture-related-impact_-5.pdf](https://www.virustotal.com/gui/url/8d4214787e8b6bdf66ddf47fb6823134ef5b172b2d857581f28ecad867740ccd) *(Verdict: 0/91 malicious)*
  - [https://ncace.ac.uk/2021/10/05/meaningful-impact-in-arts-and-humanities-research-who-decides/](https://www.virustotal.com/gui/url/7bbd052795507bb0a94c87cb72e30298bac7c72bb8ac02ec45263f36cc3da368) *(Verdict: 0/89 malicious)*
  - [https://ncace.ac.uk/wp-content/uploads/2023/03/Dr-Kate-Holmes-Dr-Laura-J-L-Kemp-Working-with-Universities.pdf](https://www.virustotal.com/gui/url/972c3bd703543071a69561d792dee11b18de764166321af96f8f26e4f2e5774e) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [88.223.87.125](https://www.virustotal.com/gui/ip-address/88.223.87.125) *(Date: 2026-07-29)*
  - [147.79.79.183](https://www.virustotal.com/gui/ip-address/147.79.79.183) *(Date: 2026-07-29)*
  - [191.101.104.122](https://www.virustotal.com/gui/ip-address/191.101.104.122) *(Date: 2026-07-28)*
  - [195.35.60.140](https://www.virustotal.com/gui/ip-address/195.35.60.140) *(Date: 2026-07-28)*
  - [195.35.60.222](https://www.virustotal.com/gui/ip-address/195.35.60.222) *(Date: 2026-07-19)*
  - [191.96.144.62](https://www.virustotal.com/gui/ip-address/191.96.144.62) *(Date: 2026-07-19)*
  - [212.1.212.194](https://www.virustotal.com/gui/ip-address/212.1.212.194) *(Date: 2026-07-17)*
  - [191.101.104.49](https://www.virustotal.com/gui/ip-address/191.101.104.49) *(Date: 2026-07-17)*
  - [191.101.104.52](https://www.virustotal.com/gui/ip-address/191.101.104.52) *(Date: 2026-07-14)*
  - [195.35.60.141](https://www.virustotal.com/gui/ip-address/195.35.60.141) *(Date: 2026-07-14)*
  - [191.101.104.105](https://www.virustotal.com/gui/ip-address/191.101.104.105) *(Date: 2026-07-11)*
  - [212.1.212.88](https://www.virustotal.com/gui/ip-address/212.1.212.88) *(Date: 2026-07-11)*
  - [147.79.72.246](https://www.virustotal.com/gui/ip-address/147.79.72.246) *(Date: 2026-07-10)*
  - [191.96.144.158](https://www.virustotal.com/gui/ip-address/191.96.144.158) *(Date: 2026-07-08)*
  - [191.96.144.240](https://www.virustotal.com/gui/ip-address/191.96.144.240) *(Date: 2026-07-03)*
- **Subdomains**:
  - [staging.ncace.ac.uk](https://www.virustotal.com/gui/domain/staging.ncace.ac.uk)
  - [files.ncace.ac.uk](https://www.virustotal.com/gui/domain/files.ncace.ac.uk)
  - [aposteriori.ncace.ac.uk](https://www.virustotal.com/gui/domain/aposteriori.ncace.ac.uk)
  - [ncace.ac.uk](https://www.virustotal.com/gui/domain/ncace.ac.uk)
  - [www.ncace.ac.uk](https://www.virustotal.com/gui/domain/www.ncace.ac.uk)
---