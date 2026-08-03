# GTI Analysis Report
Generated on: 2026-07-31 13:03:54


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report

**To:** Executive Leadership & Security Operations Center (SOC)  
**From:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Subject:** Threat Intelligence Assessment: Academic Infrastructure Assets ([colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/colegelidyr.ac.uk) & Associated Entities)

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted across aggregated VirusTotal/GTI telemetry for academic domain assets associated with Coleg Elidyr / Elidyr Communities Trust. The target scope evaluated four primary domain infrastructure nodes:

1. [colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/colegelidyr.ac.uk)
2. [elidyrcommunities.ac.uk](https://www.virustotal.com/gui/domain/elidyrcommunities.ac.uk)
3. [elidyrcommunitiestrust.ac.uk](https://www.virustotal.com/gui/domain/elidyrcommunitiestrust.ac.uk)
4. [elidyrct.ac.uk](https://www.virustotal.com/gui/domain/elidyrct.ac.uk)

### Key Findings & Risk Assessment
* **Threat Verdict**: **UNDETECTED / BENIGN** across 91 participating security vendors for all tested root domains.
* **Severity Level**: **NONE / LOW (Informational Baseline)**.
* **Infrastructure Health**: All analyzed endpoints, communication links, hosted static document assets (including PDF prospectuses and vacancy notices), and IP domain resolutions demonstrate clean security posture without malicious indicators or active abuse.
* **Ecosystem Risk Context**: Although currently clean, academic domain infrastructure ending in `.ac.uk` possesses high domain authority and inherent trust. These attributes make educational portals high-value targets for future typosquatting, credential harvesting, sub-domain hijacking, and drive-by malware distribution campaigns.

---

## II. Threat Actors and Campaigns

### Explicit Analysis
Based on current VirusTotal Global Threat Intelligence telemetry, **no active Threat Actors or malicious Campaigns** are currently linked to or targeting the evaluated domains ([colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/colegelidyr.ac.uk), [elidyrcommunities.ac.uk](https://www.virustotal.com/gui/domain/elidyrcommunities.ac.uk), [elidyrcommunitiestrust.ac.uk](https://www.virustotal.com/gui/domain/elidyrcommunitiestrust.ac.uk), and [elidyrct.ac.uk](https://www.virustotal.com/gui/domain/elidyrct.ac.uk)).

### Threat Context & Attack Surface Evaluation
Although no direct adversary activity is linked to these specific assets:
* **Subdomain Exposure**: Subdomains such as [elidyr-fw.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/elidyr-fw.colegelidyr.ac.uk) (indicating firewall/gateway infrastructure) and [databridge.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/databridge.colegelidyr.ac.uk) (indicating data transit management) represent sensitive administrative nodes. Threat actors frequently scan such exposed naming patterns during reconnaissance phases to identify perimeter access points.
* **Malicious Abuse Vector**: Threat actors targeting UK educational institutions often seek to compromise legacy CMS portals to host malicious PDF redirects or malicious links to exploit the organization's SEO reputation. Continuous oversight is required to ensure these benign assets remain uncompromised.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations
1. **Subdomain Isolation & Perimeter Hardening**: Restrict external access to sensitive network assets such as [elidyr-fw.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/elidyr-fw.colegelidyr.ac.uk) and [databridge.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/databridge.colegelidyr.ac.uk). Ensure these interfaces enforce strict multi-factor authentication (MFA) and IP whitelisting.
2. **Document Integrity & Anti-Tampering Monitoring**: Implement file integrity monitoring (FIM) on public web directories hosting static PDFs (e.g., [https://elidyrct.ac.uk/sites/default/files/2020-09/Coleg%20Elidyr%20Prospectus%20-%20Digital%20Copy.pdf](https://www.virustotal.com/gui/url/3623eab6d66db2996f5a01bfd333402fe978528b8548e173b00c216f8decd099)) to prevent threat actors from swapping legitimate files with malicious variants carrying embedded exploits.
3. **DNS Monitoring & Domain Guard**: Monitor external DNS logs for unexpected updates or resolution changes pointing away from legitimate historical IPs ([94.130.145.107](https://www.virustotal.com/gui/ip-address/94.130.145.107), [87.239.16.72](https://www.virustotal.com/gui/ip-address/87.239.16.72), and [176.58.121.165](https://www.virustotal.com/gui/ip-address/176.58.121.165)).

### Draft YARA Rule
To proactively inspect hosted files across academic portals for potentially malicious embedded objects (such as hidden JavaScript or auto-execution actions inside hosted PDF assets):

```yara
rule Detect_Suspicious_Academic_PDF_Payload {
    meta:
        description = "Proactive detection rule for embedded malicious script objects inside educational hosted PDF files"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_header = "%PDF-"
        $js_action1 = "/JavaScript" ascii wide
        $js_action2 = "/JS" ascii wide
        $open_action = "/OpenAction" ascii wide
        $embedded_file = "/EmbeddedFiles" ascii wide
    condition:
        $pdf_header at 0 and 2 of ($js_action1, $js_action2, $open_action, $embedded_file)
}
```

### Network Blocklist & Watchlist Candidates
* **Active Blocking Candidates**: Currently **NONE**. None of the evaluated IPs or domains demonstrate malicious behavior. Blocking primary domain infrastructure or hosting IPs would disrupt legitimate business operations.
* **Proactive Security Watchlist (SIEM Monitoring)**:
  * IP Resolutions to monitor for anomalous traffic:
    * [94.130.145.107](https://www.virustotal.com/gui/ip-address/94.130.145.107)
    * [87.239.16.72](https://www.virustotal.com/gui/ip-address/87.239.16.72)
    * [176.58.121.165](https://www.virustotal.com/gui/ip-address/176.58.121.165)
  * Target Domains for DNS abuse tracking:
    * [colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/colegelidyr.ac.uk)
    * [elidyrcommunities.ac.uk](https://www.virustotal.com/gui/domain/elidyrcommunities.ac.uk)
    * [elidyrcommunitiestrust.ac.uk](https://www.virustotal.com/gui/domain/elidyrcommunitiestrust.ac.uk)
    * [elidyrct.ac.uk](https://www.virustotal.com/gui/domain/elidyrct.ac.uk)

---

## IV. Key Threats Identified

The telemetry data was thoroughly evaluated across security engines. Below is the severity categorization:

### Critical / High Severity Threats
* **None Identified**: No malicious files, malware delivery endpoints, or command-and-control (C2) servers were detected across any of the target assets.

### Medium / Low Severity Vulnerability Risks
* **Exposed Infrastructure Subdomains**: 
  * The existence of subdomains such as [elidyr-fw.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/elidyr-fw.colegelidyr.ac.uk) and [databridge.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/databridge.colegelidyr.ac.uk) exposes underlying technology usage (firewall platforms and data bridge sync mechanisms) to open-source intelligence (OSINT) collection by adversaries.
* **Unencrypted HTTP Protocol Endpoints**:
  * Legacy endpoints operating over plaintext HTTP, such as [http://colegelidyr.ac.uk/](https://www.virustotal.com/gui/url/abecaf7aa4d81c0b6fa46aa3abfeb718a01e5feab4e72cb504e2e672c8c747d1) and [http://elidyrct.ac.uk/](https://www.virustotal.com/gui/url/8e3a413bd8bfb21f0acf428abda41047e73c18278936321a4406bf351497b40c), present minor man-in-the-middle (MitM) or interception risks if automatic HSTS/HTTPS redirection is not enforced.

---

## V. Undetected/Benign Observations

All assets in the provided telemetry set are confirmed as benign academic resources. Below is the granular breakdown of all validated components.

### 1. Root Domains Assessment
* [colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/colegelidyr.ac.uk) — Verdict: **0/91 Malicious** (UNDETECTED). Primary institutional web domain.
* [elidyrcommunities.ac.uk](https://www.virustotal.com/gui/domain/elidyrcommunities.ac.uk) — Verdict: **0/91 Malicious** (UNDETECTED). Corporate/Trust domain alias.
* [elidyrcommunitiestrust.ac.uk](https://www.virustotal.com/gui/domain/elidyrcommunitiestrust.ac.uk) — Verdict: **0/91 Malicious** (UNDETECTED). Institutional trust domain alias.
* [elidyrct.ac.uk](https://www.virustotal.com/gui/domain/elidyrct.ac.uk) — Verdict: **0/91 Malicious** (UNDETECTED). Abbreviated primary domain asset.

### 2. Communicating Subdomains
* [elidyr-fw.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/elidyr-fw.colegelidyr.ac.uk) — Perimeter firewall system interface.
* [netstats.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/netstats.colegelidyr.ac.uk) — Internal/External network statistical monitoring interface.
* [www.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/www.colegelidyr.ac.uk) — Standard web portal prefix.
* [databridge.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/databridge.colegelidyr.ac.uk) — Educational data bridge integration service portal.
* [jobs.elidyrct.ac.uk](https://www.virustotal.com/gui/domain/jobs.elidyrct.ac.uk) — Recruitment portal endpoint.
* [elidyrct.ac.uk](https://www.virustotal.com/gui/domain/elidyrct.ac.uk) — Canonical root host entry.
* [www.elidyrct.ac.uk](https://www.virustotal.com/gui/domain/www.elidyrct.ac.uk) — Standard public web host alias.

### 3. Contacted / Associated Web URLs & File Objects
* [https://colegelidyr.ac.uk/mission/](https://www.virustotal.com/gui/url/d64d3d8871ad93e3dbbe9d2eca6c671466ec7b07bfa547ea75e0578fb1754c21) — Verdict: **0/85 Malicious**. Institutional mission page.
* [http://colegelidyr.ac.uk/](https://www.virustotal.com/gui/url/abecaf7aa4d81c0b6fa46aa3abfeb718a01e5feab4e72cb504e2e672c8c747d1) — Verdict: **0/71 Malicious**. Plaintext main web landing page.
* [http://elidyrct.ac.uk/](https://www.virustotal.com/gui/url/8e3a413bd8bfb21f0acf428abda41047e73c18278936321a4406bf351497b40c) — Verdict: **0/92 Malicious**. Plaintext Trust landing portal.
* [https://elidyrct.ac.uk/](https://www.virustotal.com/gui/url/114fa133ef2ddfc73cfad0bf6f25d083f54a3e542454f00c60b2bd52351cd39a) — Verdict: **0/92 Malicious**. Secure Trust landing portal.
* [https://elidyrct.ac.uk/sites/default/files/2022-04/ICT%20Coordinator%20.pdf](https://www.virustotal.com/gui/url/b66e66a186fafce639de37dcc5681caab87d3d91a6c5bc3f603378370ff79da8) — Verdict: **0/95 Malicious**. Benign job description PDF file.
* [https://elidyrct.ac.uk/vacancies/international-volunteer-vacancies](https://www.virustotal.com/gui/url/3ba4137d6c1776252b0d2294c1a15f28541872c18df28d9e41c240d03c6a750c) — Verdict: **0/98 Malicious**. Recruitment page.
* [https://elidyrct.ac.uk/provision](https://www.virustotal.com/gui/url/1d9feea25af5ec1ce918943ecd1f64c1e4cfa7ded66e21bb3fef72ab2326a800) — Verdict: **0/96 Malicious**. Program offerings page.
* [https://elidyrct.ac.uk/news](https://www.virustotal.com/gui/url/b1c521a38ec4b9e1a97293a3e54fc2e3dc5472586429aeee71a3d4797c019b4b) — Verdict: **0/96 Malicious**. Public news feed page.
* [https://elidyrct.ac.uk/provision/inclusive-lives](https://www.virustotal.com/gui/url/4dd368ec9855d7fb88ce7ab04d853c23da8b167d8e2fded4e09caa2808d00e0b) — Verdict: **0/92 Malicious**. Educational program details.
* [https://elidyrct.ac.uk/coleg-elidyr-prospectus](https://www.virustotal.com/gui/url/004d42f8166d85c3e5be12ce5736eef36ce17d1bd5fd191406d0ae29caafcf05) — Verdict: **0/90 Malicious**. Online prospectus portal page.
* [https://elidyrct.ac.uk/contact](https://www.virustotal.com/gui/url/04362b9ad1616221dd151a89380c826311699f50f1ea419b342633e2ecdb43b9) — Verdict: **0/90 Malicious**. Public contact page.
* [https://elidyrct.ac.uk/news/work-experience](https://www.virustotal.com/gui/url/042c9dad63ec200b297d9917e6021801eea76d27e500fca0516bb0a77e748e9c) — Verdict: **0/90 Malicious**. Work experience news publication page.
* [https://elidyrct.ac.uk/provision/coleg-elidyr](https://www.virustotal.com/gui/url/135d0d1be5172d59bf7e647c44778d57af84a94d3800bbfa2f18544b76aa374b) — Verdict: **0/90 Malicious**. Provision sub-page.
* [2ed75a5f1eaef439d6988d56e47f140e94ddda526531df2ab6787123e83fdc4f](https://www.virustotal.com/gui/url/2ed75a5f1eaef439d6988d56e47f140e94ddda526531df2ab6787123e83fdc4f) — Verdict: **Undetected**. Web resource URL object hash.
* [https://elidyrct.ac.uk/about/staff](https://www.virustotal.com/gui/url/b0a75eb7e2e29bf68ce4ad288bcf69f3a4b4642961a419e9ff0293281ae974cb) — Verdict: **0/88 Malicious**. Institutional staff directory page.
* [https://elidyrct.ac.uk/sites/default/files/2020-09/Coleg%20Elidyr%20Prospectus%20-%20Digital%20Copy.pdf](https://www.virustotal.com/gui/url/3623eab6d66db2996f5a01bfd333402fe978528b8548e173b00c216f8decd099) — Verdict: **0/88 Malicious**. Institutional prospectus PDF file asset.
* [https://elidyrct.ac.uk/vacancies](https://www.virustotal.com/gui/url/f739ebf82f640e62144caf4905b74e63755a36de95641a030841c0e3934e1a43) — Verdict: **0/93 Malicious**. Job vacancies listing page.

### 4. Historical & Active IP Resolutions
* [94.130.145.107](https://www.virustotal.com/gui/ip-address/94.130.145.107) — Active resolution node (2025-04 to 2025-09).
* [87.239.16.72](https://www.virustotal.com/gui/ip-address/87.239.16.72) — Historical resolution node (2020-07).
* [176.58.121.165](https://www.virustotal.com/gui/ip-address/176.58.121.165) — Legacy resolution node (2019-12).

---
*Report compiled by Senior Cyber Threat Intelligence Analyst.*

---

## Target (DOMAIN): [colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/colegelidyr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://colegelidyr.ac.uk/mission/](https://www.virustotal.com/gui/url/d64d3d8871ad93e3dbbe9d2eca6c671466ec7b07bfa547ea75e0578fb1754c21) *(Verdict: 0/85 malicious)*
  - [http://colegelidyr.ac.uk/](https://www.virustotal.com/gui/url/abecaf7aa4d81c0b6fa46aa3abfeb718a01e5feab4e72cb504e2e672c8c747d1) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [94.130.145.107](https://www.virustotal.com/gui/ip-address/94.130.145.107) *(Date: 2025-09-02)*
  - [87.239.16.72](https://www.virustotal.com/gui/ip-address/87.239.16.72) *(Date: 2020-07-28)*
  - [176.58.121.165](https://www.virustotal.com/gui/ip-address/176.58.121.165) *(Date: 2019-12-09)*
- **Subdomains**:
  - [elidyr-fw.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/elidyr-fw.colegelidyr.ac.uk)
  - [netstats.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/netstats.colegelidyr.ac.uk)
  - [www.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/www.colegelidyr.ac.uk)
  - [databridge.colegelidyr.ac.uk](https://www.virustotal.com/gui/domain/databridge.colegelidyr.ac.uk)
---
## Target (DOMAIN): [elidyrcommunities.ac.uk](https://www.virustotal.com/gui/domain/elidyrcommunities.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [elidyrcommunitiestrust.ac.uk](https://www.virustotal.com/gui/domain/elidyrcommunitiestrust.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [elidyrct.ac.uk](https://www.virustotal.com/gui/domain/elidyrct.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://elidyrct.ac.uk/](https://www.virustotal.com/gui/url/8e3a413bd8bfb21f0acf428abda41047e73c18278936321a4406bf351497b40c) *(Verdict: 0/92 malicious)*
  - [https://elidyrct.ac.uk/](https://www.virustotal.com/gui/url/114fa133ef2ddfc73cfad0bf6f25d083f54a3e542454f00c60b2bd52351cd39a) *(Verdict: 0/92 malicious)*
  - [https://elidyrct.ac.uk/sites/default/files/2022-04/ICT%20Coordinator%20.pdf](https://www.virustotal.com/gui/url/b66e66a186fafce639de37dcc5681caab87d3d91a6c5bc3f603378370ff79da8) *(Verdict: 0/95 malicious)*
  - [https://elidyrct.ac.uk/vacancies/international-volunteer-vacancies](https://www.virustotal.com/gui/url/3ba4137d6c1776252b0d2294c1a15f28541872c18df28d9e41c240d03c6a750c) *(Verdict: 0/98 malicious)*
  - [https://elidyrct.ac.uk/provision](https://www.virustotal.com/gui/url/1d9feea25af5ec1ce918943ecd1f64c1e4cfa7ded66e21bb3fef72ab2326a800) *(Verdict: 0/96 malicious)*
  - [https://elidyrct.ac.uk/news](https://www.virustotal.com/gui/url/b1c521a38ec4b9e1a97293a3e54fc2e3dc5472586429aeee71a3d4797c019b4b) *(Verdict: 0/96 malicious)*
  - [https://elidyrct.ac.uk/provision/inclusive-lives](https://www.virustotal.com/gui/url/4dd368ec9855d7fb88ce7ab04d853c23da8b167d8e2fded4e09caa2808d00e0b) *(Verdict: 0/92 malicious)*
  - [https://elidyrct.ac.uk/coleg-elidyr-prospectus](https://www.virustotal.com/gui/url/004d42f8166d85c3e5be12ce5736eef36ce17d1bd5fd191406d0ae29caafcf05) *(Verdict: 0/90 malicious)*
  - [https://elidyrct.ac.uk/contact](https://www.virustotal.com/gui/url/04362b9ad1616221dd151a89380c826311699f50f1ea419b342633e2ecdb43b9) *(Verdict: 0/90 malicious)*
  - [https://elidyrct.ac.uk/news/work-experience](https://www.virustotal.com/gui/url/042c9dad63ec200b297d9917e6021801eea76d27e500fca0516bb0a77e748e9c) *(Verdict: 0/90 malicious)*
  - [https://elidyrct.ac.uk/provision/coleg-elidyr](https://www.virustotal.com/gui/url/135d0d1be5172d59bf7e647c44778d57af84a94d3800bbfa2f18544b76aa374b) *(Verdict: 0/90 malicious)*
  - [2ed75a5f1eaef439d6988d56e47f140e94ddda526531df2ab6787123e83fdc4f](https://www.virustotal.com/gui/url/2ed75a5f1eaef439d6988d56e47f140e94ddda526531df2ab6787123e83fdc4f) *(Verdict: Undetected)*
  - [https://elidyrct.ac.uk/about/staff](https://www.virustotal.com/gui/url/b0a75eb7e2e29bf68ce4ad288bcf69f3a4b4642961a419e9ff0293281ae974cb) *(Verdict: 0/88 malicious)*
  - [https://elidyrct.ac.uk/sites/default/files/2020-09/Coleg%20Elidyr%20Prospectus%20-%20Digital%20Copy.pdf](https://www.virustotal.com/gui/url/3623eab6d66db2996f5a01bfd333402fe978528b8548e173b00c216f8decd099) *(Verdict: 0/88 malicious)*
  - [https://elidyrct.ac.uk/vacancies](https://www.virustotal.com/gui/url/f739ebf82f640e62144caf4905b74e63755a36de95641a030841c0e3934e1a43) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [94.130.145.107](https://www.virustotal.com/gui/ip-address/94.130.145.107) *(Date: 2025-04-29)*
  - [87.239.16.72](https://www.virustotal.com/gui/ip-address/87.239.16.72) *(Date: 2020-07-24)*
- **Subdomains**:
  - [jobs.elidyrct.ac.uk](https://www.virustotal.com/gui/domain/jobs.elidyrct.ac.uk)
  - [elidyrct.ac.uk](https://www.virustotal.com/gui/domain/elidyrct.ac.uk)
  - [www.elidyrct.ac.uk](https://www.virustotal.com/gui/domain/www.elidyrct.ac.uk)
---