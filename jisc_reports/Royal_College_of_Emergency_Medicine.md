# GTI Analysis Report
Generated on: 2026-07-31 13:30:31


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `rcem.ac.uk`

**Date of Analysis:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Domain:** [rcem.ac.uk](https://www.virustotal.com/gui/domain/rcem.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on [rcem.ac.uk](https://www.virustotal.com/gui/domain/rcem.ac.uk), the primary web domain for the Royal College of Emergency Medicine. Aggregated telemetry from VirusTotal / Google Threat Intelligence (GTI) indicates an overall verdict of **UNDETECTED** with **0 out of 91** security vendors flagging the root domain as malicious. The overall assigned risk severity is **NONE**.

The evaluation analyzed associated infrastructure, historical IP resolutions, active subdomains, and hosted web content (specifically medical guidance documents and portal login endpoints). No active malicious payloads, host compromise indicators, command-and-control (C2) communications, or malicious URL redirections were observed across the evaluated data. The domain and its associated infrastructure reflect benign operational activity consistent with a professional medical academic institution.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the provided telemetry, **no explicit Threat Actors** are directly linked to [rcem.ac.uk](https://www.virustotal.com/gui/domain/rcem.ac.uk) or its subdomains.

### Campaign Analysis
There are **no active or historical malicious campaigns** documented within the current threat intelligence set. 

### Contextual Attack Surface Assessment
While no active threat actors or campaigns were observed, organizational infrastructure within the healthcare and medical academic sector remains a frequent secondary target for threat actors leveraging:
1. **Spear-Phishing / Credential Harvesting:** Authentication endpoints such as [sso.rcem.ac.uk](https://www.virustotal.com/gui/domain/sso.rcem.ac.uk), [login.rcem.ac.uk](https://www.virustotal.com/gui/domain/login.rcem.ac.uk), and [account.rcem.ac.uk](https://www.virustotal.com/gui/domain/account.rcem.ac.uk) represent high-value targets for credential harvesting campaigns targeting clinical professionals.
2. **Drive-by Compromise / Watering Hole Attacks:** Content Management System (CMS) upload paths (e.g., `wp-content/uploads/`) hosting public policy documents represent standard attack vectors if underlying software components remain unpatched.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Subdomain & Authentication Hardening (Priority: High)**
   * Enforce Multi-Factor Authentication (MFA) across all identity endpoints, including [login.rcem.ac.uk](https://www.virustotal.com/gui/domain/login.rcem.ac.uk), [sso.rcem.ac.uk](https://www.virustotal.com/gui/domain/sso.rcem.ac.uk), and [account.rcem.ac.uk](https://www.virustotal.com/gui/domain/account.rcem.ac.uk).
   * Perform regular security audits of legacy infrastructure assets such as [old.rcem.ac.uk](https://www.virustotal.com/gui/domain/old.rcem.ac.uk) to prevent unauthorized access or abandoned service exploitation.

2. **Email Security Enforcement (Priority: Medium)**
   * Verify strong SPF, DKIM, and strict DMARC (`p=reject`) policies across all mail gateways including [mailrelay.rcem.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.rcem.ac.uk), [relay.rcem.ac.uk](https://www.virustotal.com/gui/domain/relay.rcem.ac.uk), and [mailhost.rcem.ac.uk](https://www.virustotal.com/gui/domain/mailhost.rcem.ac.uk) to prevent domain spoofing.

3. **CMS & File Upload Path Protection (Priority: Medium)**
   * Restrict script execution privileges (e.g., PHP, JavaScript execution) within web server upload directories matching `wp-content/uploads/` to mitigate risk against webshell installation or maldoc staging.

### Draft YARA Rule

To proactively detect potential weaponization of PDF documents mimicking official medical guidance from the domain, the following YARA rule targets suspicious embedded JavaScript or auto-action triggers within PDF files:

```yara
rule Detect_Weaponized_PDF_Medical_Guidance {
    meta:
        author = "CTI Analyst"
        description = "Detects PDF documents containing embedded JavaScript or open actions potentially mimicking official medical guidelines"
        severity = "Medium"
        date = "2026-07-31"
    strings:
        $pdf_header = { 25 50 44 46 2d } // %PDF-
        $js_action1 = "/JavaScript" ascii nocase
        $js_action2 = "/JS" ascii nocase
        $open_action = "/OpenAction" ascii nocase
        $launch_act  = "/Launch" ascii nocase
    condition:
        $pdf_header at 0 and
        (($js_action1 or $js_action2) and ($open_action or $launch_act))
}
```

### Network Blocklist Candidates

Currently, **no network indicators are recommended for immediate blocklisting**, as all infrastructure associated with [rcem.ac.uk](https://www.virustotal.com/gui/domain/rcem.ac.uk) shows clean security assessments. However, historical IP resolution monitoring should be maintained for security telemetry matching:

* [139.28.16.197](https://www.virustotal.com/gui/ip-address/139.28.16.197) *(Active Resolution: 2025-07-17)*
* [80.87.128.91](https://www.virustotal.com/gui/ip-address/80.87.128.91) *(Historical Resolution: 2024-02-05)*
* [185.27.21.95](https://www.virustotal.com/gui/ip-address/185.27.21.95) *(Historical Resolution: 2023-07-15)*
* [80.87.128.87](https://www.virustotal.com/gui/ip-address/80.87.128.87) *(Historical Resolution: 2021-11-01)*
* [20.58.20.241](https://www.virustotal.com/gui/ip-address/20.58.20.241) *(Historical Resolution: 2021-03-10)*
* [195.50.110.228](https://www.virustotal.com/gui/ip-address/195.50.110.228) *(Historical Resolution: 2019-08-21)*
* [109.123.101.49](https://www.virustotal.com/gui/ip-address/109.123.101.49) *(Historical Resolution: 2015-10-04)*
* [212.78.79.136](https://www.virustotal.com/gui/ip-address/212.78.79.136) *(Historical Resolution: 2015-06-16)*

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

#### Critical Severity
* *No threats identified in this category.*

#### High Severity
* *No threats identified in this category.*

#### Medium / Low Severity
* *No threats identified in this category.*

All evaluated telemetry returned clean signatures across 90+ threat intelligence vendor engines. No malicious files or hashes are associated with the host infrastructure.

---

## V. Undetected/Benign Observations

### Analyzed Web Resources and Documents

A total of 15 associated URLs were evaluated, all returning **0/91** or **0/92** vendor detection scores. The majority of these resources consist of legitimate clinical guidelines, standard operational policy updates, and core web platform endpoints:

* **Clinical Guidelines & Uploaded Documents:**
  * [https://rcem.ac.uk/wp-content/uploads/2021/10/Clinical_Guidelines_for_the_Management_of_Hyperkalaemia_in_the_Emergency_Department.pdf](https://www.virustotal.com/gui/url/7b2f434765b45c238134f8363c79a2cc91524229c742f4f5041c1e7c274bb2f6) *(0/92 malicious)*
  * [https://rcem.ac.uk/wp-content/uploads/2021/11/Endocrine_Connections_Emergency_Guidance.pdf](https://www.virustotal.com/gui/url/1ee5164d5a5c587a67618eb152daebd7170fa6393885284039a78a81acab798a) *(0/92 malicious)*
  * [https://rcem.ac.uk/wp-content/uploads/2021/10/Pharmacological_Agents_for_Procedural_Sedation_and_Analgesia_October_2020_Revised_230421.pdf](https://www.virustotal.com/gui/url/1f6afe8246898b8622486c4430d1cc4475fe6c7c266a524aba4251cec121ac19) *(0/92 malicious)*
  * [https://rcem.ac.uk/wp-content/uploads/2025/04/Initial-Assessment.pdf](https://www.virustotal.com/gui/url/b5a413ce5a9e737d8cbf0a4ad1ef066bacf8a65823165d49350a0861925b7c70) *(0/92 malicious)*
  * [https://rcem.ac.uk/wp-content/uploads/2021/10/Management_of_Suspected_Internal_Drug_Trafficker_Decem](https://www.virustotal.com/gui/url/7779a1050c416672b07fa753abef32fc59b4e29bf633202ac3a182e3be9aa3fd) *(0/92 malicious)*
  * [https://rcem.ac.uk/wp-content/uploads/2025/12/RCEM-Best-Practice_FIB-in-ED_Oct2025update.pdf](https://www.virustotal.com/gui/url/ca86ef6fe21d8bbf0a1ba421bcc00a480f05f7464669c432bd60d756c9c01f6e) *(0/92 malicious)*
  * [https://rcem.ac.uk/wp-content/uploads/2026/04/Acute-Behavioural-Disturbance-in-Emergency-Departments-April-2026-Update.pdf](https://www.virustotal.com/gui/url/afb938248ef23481aafb8cafa605afb7af473f00404034bf7726daecf5fc452e) *(0/92 malicious)*
  * [https://rcem.ac.uk/docs/College%20Guidelines/5z31.%20Lone%20acute%20severe%20headache%20-%20(Flowchart)%20(Dec%202009).pdf](https://www.virustotal.com/gui/url/1023fbcb9e11048dd361af3551d1fa5dd4c89f1b101921a127ff54d04228b079) *(0/91 malicious)*
  * [https://rcem.ac.uk/wp-content/uploads/2024/01/RCEM_Crowding_Guidance_Jan_2024_final.pdf](https://www.virustotal.com/gui/url/6d9d8537b8e98786fe53e227972fc766e61138b8432c48b4e2d84df38dc15b48) *(0/91 malicious)*

* **Core Platform & Portal Endpoints:**
  * [https://rcem.ac.uk/](https://www.virustotal.com/gui/url/b192a845f182dad34a275a9bc0e7524a0513543b3b8b4d0e175f33ec4978c3b8) *(0/92 malicious)*
  * [http://rcem.ac.uk/](https://www.virustotal.com/gui/url/e7b00356c8ce466ebd05fae53750a3b623f0cb10c74c7543b0f57e7f498e8a2e) *(0/92 malicious)*
  * [https://rcem.ac.uk/safeguarding/](https://www.virustotal.com/gui/url/0196188d4903fb06c41d98b88813d92d5595a36398a2a6cbddcb3769ea3b684b) *(0/92 malicious)*
  * [https://cloud.rcem.ac.uk/](https://www.virustotal.com/gui/url/2228ea725dfc302cb4ba75df450041cb689bf35b26601ca479ebfbcb2b44e4a5) *(0/92 malicious)*
  * [https://rcem.ac.uk/position-statements-and-guidance](https://www.virustotal.com/gui/url/0fd8c255b591a19f9ac00f9a56cf125b1b49c2cffe0d4679684eac3654b03765) *(0/92 malicious)*
  * [https://portal.rcem.ac.uk/](https://www.virustotal.com/gui/url/1c3401af74fae9f4b63d2bda9561cb6ec04fe1efa3bd26c8429a01c9d50a1454) *(0/92 malicious)*

### Subdomain Infrastructure Categorization

Analysis of the 15 identified subdomains reveals a functional operational architecture divided into critical functional categories:

1. **Authentication & User Portals:**
   * [sso.rcem.ac.uk](https://www.virustotal.com/gui/domain/sso.rcem.ac.uk) – Single Sign-On service interface.
   * [login.rcem.ac.uk](https://www.virustotal.com/gui/domain/login.rcem.ac.uk) – Dedicated authentication page.
   * [account.rcem.ac.uk](https://www.virustotal.com/gui/domain/account.rcem.ac.uk) – Member account management portal.

2. **Mail & Communication Routing:**
   * [pop.rcem.ac.uk](https://www.virustotal.com/gui/domain/pop.rcem.ac.uk) – POP mail endpoint.
   * [autodiscover.rcem.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rcem.ac.uk) – Exchange AutoDiscover service.
   * [mailrelay.rcem.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.rcem.ac.uk) – Outbound/Inbound mail relay.
   * [relay.rcem.ac.uk](https://www.virustotal.com/gui/domain/relay.rcem.ac.uk) – Additional mail transfer host.
   * [mailhost.rcem.ac.uk](https://www.virustotal.com/gui/domain/mailhost.rcem.ac.uk) – Primary mail host server.

3. **Academic, Educational, & Quality Portals:**
   * [rcemqip.rcem.ac.uk](https://www.virustotal.com/gui/domain/rcemqip.rcem.ac.uk) – Quality Improvement Programme portal.
   * [eportfolio.rcem.ac.uk](https://www.virustotal.com/gui/domain/eportfolio.rcem.ac.uk) – Medical trainee e-Portfolio portal.
   * [dispatches.rcem.ac.uk](https://www.virustotal.com/gui/domain/dispatches.rcem.ac.uk) – Internal news/publication service.
   * [greened.rcem.ac.uk](https://www.virustotal.com/gui/domain/greened.rcem.ac.uk) – Environmental emergency medicine initiatives.
   * [internationaleducation.rcem.ac.uk](https://www.virustotal.com/gui/domain/internationaleducation.rcem.ac.uk) – Global education programs.
   * [old.rcem.ac.uk](https://www.virustotal.com/gui/domain/old.rcem.ac.uk) – Legacy main site system.
   * [url870.rcem.ac.uk](https://www.virustotal.com/gui/domain/url870.rcem.ac.uk) – SendGrid / Link-tracking service subdomain.

### Conclusion
The target domain [rcem.ac.uk](https://www.virustotal.com/gui/domain/rcem.ac.uk) exhibits a standard corporate/academic defense posture with no current flags or malicious artifacts. Standard operational hygiene and ongoing monitoring of authentication subdomains remain recommended.

---

## Target (DOMAIN): [rcem.ac.uk](https://www.virustotal.com/gui/domain/rcem.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rcem.ac.uk/wp-content/uploads/2021/10/Clinical_Guidelines_for_the_Management_of_Hyperkalaemia_in_the_Emergency_Department.pdf](https://www.virustotal.com/gui/url/7b2f434765b45c238134f8363c79a2cc91524229c742f4f5041c1e7c274bb2f6) *(Verdict: 0/92 malicious)*
  - [https://rcem.ac.uk/](https://www.virustotal.com/gui/url/b192a845f182dad34a275a9bc0e7524a0513543b3b8b4d0e175f33ec4978c3b8) *(Verdict: 0/92 malicious)*
  - [https://rcem.ac.uk/wp-content/uploads/2021/11/Endocrine_Connections_Emergency_Guidance.pdf](https://www.virustotal.com/gui/url/1ee5164d5a5c587a67618eb152daebd7170fa6393885284039a78a81acab798a) *(Verdict: 0/92 malicious)*
  - [http://rcem.ac.uk/](https://www.virustotal.com/gui/url/e7b00356c8ce466ebd05fae53750a3b623f0cb10c74c7543b0f57e7f498e8a2e) *(Verdict: 0/92 malicious)*
  - [https://rcem.ac.uk/wp-content/uploads/2021/10/Pharmacological_Agents_for_Procedural_Sedation_and_Analgesia_October_2020_Revised_230421.pdf](https://www.virustotal.com/gui/url/1f6afe8246898b8622486c4430d1cc4475fe6c7c266a524aba4251cec121ac19) *(Verdict: 0/92 malicious)*
  - [https://rcem.ac.uk/wp-content/uploads/2025/04/Initial-Assessment.pdf](https://www.virustotal.com/gui/url/b5a413ce5a9e737d8cbf0a4ad1ef066bacf8a65823165d49350a0861925b7c70) *(Verdict: 0/92 malicious)*
  - [https://rcem.ac.uk/wp-content/uploads/2021/10/Management_of_Suspected_Internal_Drug_Trafficker_Decem](https://www.virustotal.com/gui/url/7779a1050c416672b07fa753abef32fc59b4e29bf633202ac3a182e3be9aa3fd) *(Verdict: 0/92 malicious)*
  - [https://rcem.ac.uk/wp-content/uploads/2025/12/RCEM-Best-Practice_FIB-in-ED_Oct2025update.pdf](https://www.virustotal.com/gui/url/ca86ef6fe21d8bbf0a1ba421bcc00a480f05f7464669c432bd60d756c9c01f6e) *(Verdict: 0/92 malicious)*
  - [https://rcem.ac.uk/wp-content/uploads/2026/04/Acute-Behavioural-Disturbance-in-Emergency-Departments-April-2026-Update.pdf](https://www.virustotal.com/gui/url/afb938248ef23481aafb8cafa605afb7af473f00404034bf7726daecf5fc452e) *(Verdict: 0/92 malicious)*
  - [https://rcem.ac.uk/safeguarding/](https://www.virustotal.com/gui/url/0196188d4903fb06c41d98b88813d92d5595a36398a2a6cbddcb3769ea3b684b) *(Verdict: 0/92 malicious)*
  - [https://rcem.ac.uk/docs/College%20Guidelines/5z31.%20Lone%20acute%20severe%20headache%20-%20(Flowchart)%20(Dec%202009).pdf](https://www.virustotal.com/gui/url/1023fbcb9e11048dd361af3551d1fa5dd4c89f1b101921a127ff54d04228b079) *(Verdict: 0/91 malicious)*
  - [https://rcem.ac.uk/wp-content/uploads/2024/01/RCEM_Crowding_Guidance_Jan_2024_final.pdf](https://www.virustotal.com/gui/url/6d9d8537b8e98786fe53e227972fc766e61138b8432c48b4e2d84df38dc15b48) *(Verdict: 0/91 malicious)*
  - [https://cloud.rcem.ac.uk/](https://www.virustotal.com/gui/url/2228ea725dfc302cb4ba75df450041cb689bf35b26601ca479ebfbcb2b44e4a5) *(Verdict: 0/92 malicious)*
  - [https://rcem.ac.uk/position-statements-and-guidance](https://www.virustotal.com/gui/url/0fd8c255b591a19f9ac00f9a56cf125b1b49c2cffe0d4679684eac3654b03765) *(Verdict: 0/92 malicious)*
  - [https://portal.rcem.ac.uk/](https://www.virustotal.com/gui/url/1c3401af74fae9f4b63d2bda9561cb6ec04fe1efa3bd26c8429a01c9d50a1454) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [139.28.16.197](https://www.virustotal.com/gui/ip-address/139.28.16.197) *(Date: 2025-07-17)*
  - [80.87.128.91](https://www.virustotal.com/gui/ip-address/80.87.128.91) *(Date: 2024-02-05)*
  - [185.27.21.95](https://www.virustotal.com/gui/ip-address/185.27.21.95) *(Date: 2023-07-15)*
  - [80.87.128.87](https://www.virustotal.com/gui/ip-address/80.87.128.87) *(Date: 2021-11-01)*
  - [20.58.20.241](https://www.virustotal.com/gui/ip-address/20.58.20.241) *(Date: 2021-03-10)*
  - [195.50.110.228](https://www.virustotal.com/gui/ip-address/195.50.110.228) *(Date: 2019-08-21)*
  - [109.123.101.49](https://www.virustotal.com/gui/ip-address/109.123.101.49) *(Date: 2015-10-04)*
  - [212.78.79.136](https://www.virustotal.com/gui/ip-address/212.78.79.136) *(Date: 2015-06-16)*
- **Subdomains**:
  - [pop.rcem.ac.uk](https://www.virustotal.com/gui/domain/pop.rcem.ac.uk)
  - [sso.rcem.ac.uk](https://www.virustotal.com/gui/domain/sso.rcem.ac.uk)
  - [rcemqip.rcem.ac.uk](https://www.virustotal.com/gui/domain/rcemqip.rcem.ac.uk)
  - [eportfolio.rcem.ac.uk](https://www.virustotal.com/gui/domain/eportfolio.rcem.ac.uk)
  - [url870.rcem.ac.uk](https://www.virustotal.com/gui/domain/url870.rcem.ac.uk)
  - [account.rcem.ac.uk](https://www.virustotal.com/gui/domain/account.rcem.ac.uk)
  - [dispatches.rcem.ac.uk](https://www.virustotal.com/gui/domain/dispatches.rcem.ac.uk)
  - [greened.rcem.ac.uk](https://www.virustotal.com/gui/domain/greened.rcem.ac.uk)
  - [internationaleducation.rcem.ac.uk](https://www.virustotal.com/gui/domain/internationaleducation.rcem.ac.uk)
  - [old.rcem.ac.uk](https://www.virustotal.com/gui/domain/old.rcem.ac.uk)
  - [login.rcem.ac.uk](https://www.virustotal.com/gui/domain/login.rcem.ac.uk)
  - [autodiscover.rcem.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rcem.ac.uk)
  - [mailrelay.rcem.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.rcem.ac.uk)
  - [relay.rcem.ac.uk](https://www.virustotal.com/gui/domain/relay.rcem.ac.uk)
  - [mailhost.rcem.ac.uk](https://www.virustotal.com/gui/domain/mailhost.rcem.ac.uk)
---