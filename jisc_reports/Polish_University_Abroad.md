# GTI Analysis Report
Generated on: 2026-07-31 13:28:02


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `puno.ac.uk`

**Date of Analysis:** July 31, 2026  
**Target Domain:** [puno.ac.uk](https://www.virustotal.com/gui/domain/puno.ac.uk)  
**Overall Verdict:** UNDETECTED (0/91 Security Vendor Flagged)  
**Overall Risk Assessment:** Severity Level **NONE** / LOW RISK

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the academic domain [puno.ac.uk](https://www.virustotal.com/gui/domain/puno.ac.uk) (Polish University Abroad / Polski Uniwersytet Na Obczyźnie w Londynie) using aggregated VirusTotal and Google Threat Intelligence (GTI) data.

The overall risk posture for [puno.ac.uk](https://www.virustotal.com/gui/domain/puno.ac.uk) is currently **CLEAN**. None of the 91 security vendors evaluated have detected malicious activity, unauthorized redirections, or active phishing campaigns associated with this domain. Analysis of associated infrastructure—including historical IP resolutions ([188.165.6.81](https://www.virustotal.com/gui/ip-address/188.165.6.81), [46.105.204.24](https://www.virustotal.com/gui/ip-address/46.105.204.24), and [79.96.166.17](https://www.virustotal.com/gui/ip-address/79.96.166.17)) and 12 registered subdomains—indicates standard operational usage typical of a higher education institution.

Key findings include:
* Zero security vendors flagged the apex domain or any associated endpoints.
* Hosted content consists primarily of benign academic documents (e.g., PDF publications) and WordPress CMS structural assets.
* Infrastructure is historically hosted across European hosting providers (OVH and Home.pl).

While no immediate threats were identified, educational institutions remain high-value targets for credential harvesting, sub-domain takeover, and web application exploitation (notably WordPress installations). Continuous monitoring and strict DNS governance are recommended.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the current telemetry provided in the GTI dataset, **no known threat actors** (APTs or Cybercrime Groups) are actively attributed to or operating from [puno.ac.uk](https://www.virustotal.com/gui/domain/puno.ac.uk). 

### Campaign Analysis
There are **no active or historical malicious campaigns** detected involving the infrastructure of [puno.ac.uk](https://www.virustotal.com/gui/domain/puno.ac.uk). The URLs cataloged under the domain correspond to standard academic operations, historical journals, and organizational structure pages rather than campaign payloads or landing pages.

*Strategic Context:* Although no active campaigns are bound to this domain, academic `.ac.uk` domains are frequently targeted by threat actors (such as Cobalt/Charcoal Typhoon or financial phishing rings) for spoofing or unauthorized relay usage due to the domain's inherently high reputation score.

---

## III. Actionable Summary

### Prioritized Remediation & Hygiene Steps

1. **WordPress CMS Hardening:**
   * The presence of paths such as `/wp-content/uploads/` indicates WordPress is used. Ensure WordPress core, themes, and plugins are updated to the latest secure versions to prevent unauthorized file uploads.
2. **Subdomain Governance & Legacy Decommissioning:**
   * Review legacy subdomains such as [old.puno.ac.uk](https://www.virustotal.com/gui/domain/old.puno.ac.uk) and [stanislaw-vincenz.puno.ac.uk](https://www.virustotal.com/gui/domain/stanislaw-vincenz.puno.ac.uk). Verify DNS CNAME records to prevent Subdomain Takeover risks.
3. **Email Security Posture Verification:**
   * Given the extensive list of email subdomains ([mailserver.puno.ac.uk](https://www.virustotal.com/gui/domain/mailserver.puno.ac.uk), [mailgate.puno.ac.uk](https://www.virustotal.com/gui/domain/mailgate.puno.ac.uk), [mail1.puno.ac.uk](https://www.virustotal.com/gui/domain/mail1.puno.ac.uk), [mail3.puno.ac.uk](https://www.virustotal.com/gui/domain/mail3.puno.ac.uk), [mail4.puno.ac.uk](https://www.virustotal.com/gui/domain/mail4.puno.ac.uk), [mail8.puno.ac.uk](https://www.virustotal.com/gui/domain/mail8.puno.ac.uk), [mail10.puno.ac.uk](https://www.virustotal.com/gui/domain/mail10.puno.ac.uk), and [post.puno.ac.uk](https://www.virustotal.com/gui/domain/post.puno.ac.uk)), enforce strict SPF, DKIM, and DMARC (`p=reject`) policies to mitigate email spoofing.

### Defensive YARA Rule Syntax

The following YARA rule is drafted to monitor and audit PDF files originating from academic upload paths (e.g., `/wp-content/uploads/`) to ensure no malicious JavaScript or embedded executables are introduced into benign document repositories:

```yara
rule Audit_Academic_PDF_Uploads {
    meta:
        description = "Audits PDF documents associated with academic uploads for potential embedded threats or scripts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_domain = "puno.ac.uk"
        severity = "Informational"

    strings:
        $pdf_magic = { 25 50 44 46 2d } // %PDF-
        
        // Suspicious PDF elements to audit
        $js1 = "/JS" ascii wide nocase
        $js2 = "/JavaScript" ascii wide nocase
        $action = "/AA" ascii wide nocase
        $openaction = "/OpenAction" ascii wide nocase
        $embedded = "/EmbeddedFile" ascii wide nocase

    condition:
        $pdf_magic at 0 and any of ($js1, $js2, $action, $openaction, $embedded)
}
```

### Network Blocklist Candidates

Currently, **no blocklisting is recommended** for the target infrastructure, as all IPs and domains exhibit legitimate and non-malicious functionality. Blocking these assets could cause service disruption to legitimate academic resources. 

For monitoring and operational awareness, the following resolution IPs should be placed in **Watch Status** rather than active blocklists:
* [188.165.6.81](https://www.virustotal.com/gui/ip-address/188.165.6.81) (OVH SAS - Historical resolution)
* [46.105.204.24](https://www.virustotal.com/gui/ip-address/46.105.204.24) (OVH SAS - Historical resolution)
* [79.96.166.17](https://www.virustotal.com/gui/ip-address/79.96.166.17) (Home.pl - Historical resolution)

---

## IV. Key Threats Identified

Threat findings are structured below by risk severity based on multi-engine detection metrics and behavioral telemetry:

### 🔴 Critical Severity
*No assets or files met Critical criteria.*

### 🟠 High Severity
*No assets or files met High criteria.*

### 🟡 Medium Severity
*No assets or files met Medium criteria.*

### 🔵 Low Severity
*No assets or files met Low criteria.*

### 🟢 Informational / Clean Findings
* **Apex Domain:** [puno.ac.uk](https://www.virustotal.com/gui/domain/puno.ac.uk)
  * **Status:** Clean (0/91 security vendors flagged)
  * **Details:** Legitimate academic primary domain.

---

## V. Undetected/Benign Observations

Analysis of associated URLs, subdomains, and IP addresses reveals standard web server behavior without indicators of compromise (IOCs).

### Communicating Infrastructure & Associated URLs
All analyzed URLs returned **0/92, 0/93, 0/95, or 0/96 malicious verdicts**, confirming clean standing across security engines:

* **Academic Publications (PDFs):**
  * [https://puno.ac.uk/wp-content/uploads/2023/05/ZN-PUNO-2022.pdf](https://www.virustotal.com/gui/url/329e938b57db7b49d79083890265928d87bcf25117f4df7764c3a11c41b3e53a) (Zeszyty Naukowe PUNO 2022 publication)
  * [https://puno.ac.uk/wp-content/uploads/2023/05/ZN-PUNO-2020.pdf](https://www.virustotal.com/gui/url/00faafafe6299c8c05a0ffeefc452b3bd1f4eaf4be9b22869805ca7bcaa85cae) (Zeszyty Naukowe PUNO 2020 publication)
* **Web Landing & Navigation Endpoints:**
  * [https://puno.ac.uk/](https://www.virustotal.com/gui/url/9aa087490e75386126ae8446e6808fb10591fe3e7584b777f5bd1b77dc386f5b)
  * [http://www.puno.ac.uk/](https://www.virustotal.com/gui/url/d6c87bcf126489bd6ba7550621d14576a206d5f58c694eadbff6b473e9ee9f42)
  * [http://puno.ac.uk/](https://www.virustotal.com/gui/url/b5829537841f4c99b6b7338025bf9ebc07150394a53a7bc4e2961fc66f0bd1a0)
  * [https://puno.ac.uk/?lang=en](https://www.virustotal.com/gui/url/a4241a19d0868e9846f2b83ed538098437d255ce3e8393146dc22705e759f38a)
* **Institutional & Informational Pages:**
  * [https://puno.ac.uk/prof-halina-taborska/](https://www.virustotal.com/gui/url/d2ef7733e8f3076ba5065da5b9cea57ad96eae9738c211e60d0c8f72692d5f4a)
  * [https://puno.ac.uk/struktura-puno/zaklad-nauczania-jezyka-i-kultury-polskiej-sklad/](https://www.virustotal.com/gui/url/a5fabadfeb2c4afa5e409c44f2a7dbab562e03b506af2aca197f8413596138c5)
  * [https://puno.ac.uk/innovation-radar/](https://www.virustotal.com/gui/url/d4c5cc6184d1574858cad83c25f2477834bc11639efca3a02fd998315764afc7)
  * [https://puno.ac.uk/legal-status/?lang=en](https://www.virustotal.com/gui/url/333fe5bd5cbcff23979fe16b018865523b89787e31477ddc9542d6c020fe31fc)

### Subdomain Inventory Breakdown
The dataset identifies 12 subdomains related to administrative, student portal, and email routing functionality:

* **Web Portals:** [www.puno.ac.uk](https://www.virustotal.com/gui/domain/www.puno.ac.uk), [student.puno.ac.uk](https://www.virustotal.com/gui/domain/student.puno.ac.uk)
* **Legacy & Dedicated Sites:** [old.puno.ac.uk](https://www.virustotal.com/gui/domain/old.puno.ac.uk), [stanislaw-vincenz.puno.ac.uk](https://www.virustotal.com/gui/domain/stanislaw-vincenz.puno.ac.uk)
* **Mail Infrastructure Subdomains:** [post.puno.ac.uk](https://www.virustotal.com/gui/domain/post.puno.ac.uk), [mailserver.puno.ac.uk](https://www.virustotal.com/gui/domain/mailserver.puno.ac.uk), [mailgate.puno.ac.uk](https://www.virustotal.com/gui/domain/mailgate.puno.ac.uk), [mail1.puno.ac.uk](https://www.virustotal.com/gui/domain/mail1.puno.ac.uk), [mail3.puno.ac.uk](https://www.virustotal.com/gui/domain/mail3.puno.ac.uk), [mail4.puno.ac.uk](https://www.virustotal.com/gui/domain/mail4.puno.ac.uk), [mail8.puno.ac.uk](https://www.virustotal.com/gui/domain/mail8.puno.ac.uk), [mail10.puno.ac.uk](https://www.virustotal.com/gui/domain/mail10.puno.ac.uk)

### Historical IP Address Resolutions
* [188.165.6.81](https://www.virustotal.com/gui/ip-address/188.165.6.81) (Resolved on 2022-01-21)
* [46.105.204.24](https://www.virustotal.com/gui/ip-address/46.105.204.24) (Resolved on 2021-10-29)
* [79.96.166.17](https://www.virustotal.com/gui/ip-address/79.96.166.17) (Resolved on 2020-07-04)

All hosting infrastructure aligns with standard European commercial hosting environments and shows no indication of past or present compromise.

---

## Target (DOMAIN): [puno.ac.uk](https://www.virustotal.com/gui/domain/puno.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://puno.ac.uk/wp-content/uploads/2023/05/ZN-PUNO-2022.pdf](https://www.virustotal.com/gui/url/329e938b57db7b49d79083890265928d87bcf25117f4df7764c3a11c41b3e53a) *(Verdict: 0/92 malicious)*
  - [https://puno.ac.uk/](https://www.virustotal.com/gui/url/9aa087490e75386126ae8446e6808fb10591fe3e7584b777f5bd1b77dc386f5b) *(Verdict: 0/92 malicious)*
  - [http://www.puno.ac.uk/](https://www.virustotal.com/gui/url/d6c87bcf126489bd6ba7550621d14576a206d5f58c694eadbff6b473e9ee9f42) *(Verdict: 0/92 malicious)*
  - [http://puno.ac.uk/](https://www.virustotal.com/gui/url/b5829537841f4c99b6b7338025bf9ebc07150394a53a7bc4e2961fc66f0bd1a0) *(Verdict: 0/92 malicious)*
  - [https://puno.ac.uk/?lang=en](https://www.virustotal.com/gui/url/a4241a19d0868e9846f2b83ed538098437d255ce3e8393146dc22705e759f38a) *(Verdict: 0/96 malicious)*
  - [https://puno.ac.uk/prof-halina-taborska/](https://www.virustotal.com/gui/url/d2ef7733e8f3076ba5065da5b9cea57ad96eae9738c211e60d0c8f72692d5f4a) *(Verdict: 0/96 malicious)*
  - [https://puno.ac.uk/wp-content/uploads/2023/05/ZN-PUNO-2020.pdf](https://www.virustotal.com/gui/url/00faafafe6299c8c05a0ffeefc452b3bd1f4eaf4be9b22869805ca7bcaa85cae) *(Verdict: 0/95 malicious)*
  - [https://puno.ac.uk/struktura-puno/zaklad-nauczania-jezyka-i-kultury-polskiej-sklad/](https://www.virustotal.com/gui/url/a5fabadfeb2c4afa5e409c44f2a7dbab562e03b506af2aca197f8413596138c5) *(Verdict: 0/95 malicious)*
  - [https://puno.ac.uk/innovation-radar/](https://www.virustotal.com/gui/url/d4c5cc6184d1574858cad83c25f2477834bc11639efca3a02fd998315764afc7) *(Verdict: 0/93 malicious)*
  - [https://puno.ac.uk/legal-status/?lang=en](https://www.virustotal.com/gui/url/333fe5bd5cbcff23979fe16b018865523b89787e31477ddc9542d6c020fe31fc) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [188.165.6.81](https://www.virustotal.com/gui/ip-address/188.165.6.81) *(Date: 2022-01-21)*
  - [46.105.204.24](https://www.virustotal.com/gui/ip-address/46.105.204.24) *(Date: 2021-10-29)*
  - [79.96.166.17](https://www.virustotal.com/gui/ip-address/79.96.166.17) *(Date: 2020-07-04)*
- **Subdomains**:
  - [puno.ac.uk](https://www.virustotal.com/gui/domain/puno.ac.uk)
  - [student.puno.ac.uk](https://www.virustotal.com/gui/domain/student.puno.ac.uk)
  - [old.puno.ac.uk](https://www.virustotal.com/gui/domain/old.puno.ac.uk)
  - [stanislaw-vincenz.puno.ac.uk](https://www.virustotal.com/gui/domain/stanislaw-vincenz.puno.ac.uk)
  - [www.puno.ac.uk](https://www.virustotal.com/gui/domain/www.puno.ac.uk)
  - [post.puno.ac.uk](https://www.virustotal.com/gui/domain/post.puno.ac.uk)
  - [mail1.puno.ac.uk](https://www.virustotal.com/gui/domain/mail1.puno.ac.uk)
  - [mailserver.puno.ac.uk](https://www.virustotal.com/gui/domain/mailserver.puno.ac.uk)
  - [mail4.puno.ac.uk](https://www.virustotal.com/gui/domain/mail4.puno.ac.uk)
  - [mailgate.puno.ac.uk](https://www.virustotal.com/gui/domain/mailgate.puno.ac.uk)
  - [mail3.puno.ac.uk](https://www.virustotal.com/gui/domain/mail3.puno.ac.uk)
  - [mail10.puno.ac.uk](https://www.virustotal.com/gui/domain/mail10.puno.ac.uk)
  - [mail8.puno.ac.uk](https://www.virustotal.com/gui/domain/mail8.puno.ac.uk)
---