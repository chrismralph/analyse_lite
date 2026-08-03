# GTI Analysis Report
Generated on: 2026-07-31 13:22:17


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `pec.ac.uk`

**Target Domain:** [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk)  
**Analysis Date:** 2026-07-31 13:22:17  
**Overall Threat Level:** NONE / UNDETECTED (0/91 Security Vendor Detections)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk) utilizing aggregated Global Threat Intelligence (GTI) and VirusTotal telemetry. The target domain functions as an academic and policy research infrastructure (Creative Industries Policy and Evidence Centre).

Key findings from the intelligence dataset include:
* **Clean Security Verdict:** The core domain [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk) yielded a **0/91** detection ratio across all major security vendors, resulting in an overall assessment of **UNDETECTED**.
* **Clean Web Content:** All 15 evaluated endpoints and communicated URLs—including public policy briefings, research reports, and PDF uploads—show zero malicious detections (ranging between 0/91 and 0/95 vendor consensus).
* **Infrastructure Evolution:** Historical domain-to-IP resolution telemetry tracks an infrastructure lifecycle spanning 7 distinct IP addresses between November 2019 and June 2026. The current resolving address as of June 2026 is [2.24.12.112](https://www.virustotal.com/gui/ip-address/2.24.12.112).
* **Attack Surface Overview:** A standard academic network posture is visible via registered subdomains including DNS ([ns.pec.ac.uk](https://www.virustotal.com/gui/domain/ns.pec.ac.uk)), Email services ([mail.pec.ac.uk](https://www.virustotal.com/gui/domain/mail.pec.ac.uk), [webmail.pec.ac.uk](https://www.virustotal.com/gui/domain/webmail.pec.ac.uk)), and File Transfer ([ftp.pec.ac.uk](https://www.virustotal.com/gui/domain/ftp.pec.ac.uk)).

Currently, there is no evidence of active malicious compromise, drive-by download staging, command-and-control (C2) hosting, or phishing campaigns associated with [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the current telemetry provided, **no Threat Actors** have been attributed to [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk) or its associated infrastructure.

### Campaign Analysis
There are **no active or historical cyber campaigns** identified within this dataset targeting or leveraging [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk). 

**Analytical Rationale:**
1. **Zero Malware Association:** None of the communicated URLs or PDF research documents hosted on [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk) contain malicious payloads or exploited structures.
2. **Standard Content Distribution:** Evaluated web traffic reflects legitimate WordPress media distribution (`/wp-content/uploads/`) typical for academic publishing rather than adversary-controlled watering hole mechanisms.
3. **Infrastructure Integrity:** Historic resolution IPs do not cross-reference with known malicious proxy networks or threat group command-and-control frameworks in the analyzed data set.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **WordPress Platform Hardening:** The presence of uploaded media paths such as `wp-content/uploads/` indicates a WordPress CMS deployment. Ensure strict file execution permissions are enforced on the `uploads/` directory to prevent unauthorized PHP execution.
2. **Attack Surface Management:** Secure accessible administrative endpoints, specifically [webmail.pec.ac.uk](https://www.virustotal.com/gui/domain/webmail.pec.ac.uk) and [ftp.pec.ac.uk](https://www.virustotal.com/gui/domain/ftp.pec.ac.uk), using Multi-Factor Authentication (MFA) and IP rate-limiting to mitigate brute-force vector risks.
3. **Content Integrity Verification:** Regularly scan public document upload repositories to ensure uploaded files (such as PDF policy reports) do not contain embedded malicious objects or JavaScript.

### Draft YARA Rule
Although no malicious files were identified in the telemetry, the following proactive YARA rule is provided to detect weaponized PDF documents containing embedded execution triggers or malicious JavaScript streams within content management workflows:

```yara
rule Proactive_Suspicious_PDF_Upload {
    meta:
        description = "Proactively detects PDF documents containing embedded JavaScript or launch actions"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "Infrastructure Audit for pec.ac.uk"
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $pdf_header = "%PDF-"
        $js1 = "/JavaScript" ascii wide nocase
        $js2 = "/JS" ascii wide nocase
        $action = "/Launch" ascii wide nocase
        $open_action = "/OpenAction" ascii wide nocase
    condition:
        $pdf_header at 0 and (any of ($js1, $js2) or any of ($action, $open_action))
}
```

### Network Monitoring Candidates
While none of these IP addresses are currently flagged as malicious (0 vendor detections), the following infrastructure resolution endpoints should be maintained in passive DNS and network security monitoring logs for context:

* **Current Active IP:**
  * [2.24.12.112](https://www.virustotal.com/gui/ip-address/2.24.12.112) *(Resolved: 2026-06-26)*
* **Historical Infrastructure IPs:**
  * [213.219.37.106](https://www.virustotal.com/gui/ip-address/213.219.37.106) *(Resolved: 2026-01-25)*
  * [109.237.27.228](https://www.virustotal.com/gui/ip-address/109.237.27.228) *(Resolved: 2024-03-20)*
  * [176.58.115.202](https://www.virustotal.com/gui/ip-address/176.58.115.202) *(Resolved: 2023-12-22)*
  * [178.128.140.146](https://www.virustotal.com/gui/ip-address/178.128.140.146) *(Resolved: 2022-05-17)*
  * [84.18.198.110](https://www.virustotal.com/gui/ip-address/84.18.198.110) *(Resolved: 2021-07-29)*
  * [84.18.198.91](https://www.virustotal.com/gui/ip-address/84.18.198.91) *(Resolved: 2019-11-15)*

---

## IV. Key Threats Identified

A rigorous analysis of all submitted URLs, hostnames, and domain telemetry returned **0 threats categorized across Critical, High, Medium, or Low severity levels**.

| Severity Level | Threat Count | Status / Summary |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | No active compromise or C2 infrastructure detected. |
| **HIGH** | 0 | No weaponized payloads or malware delivery paths observed. |
| **MEDIUM** | 0 | No suspicious URL redirections or suspicious domain associations found. |
| **LOW** | 0 | No minor policy violations or greyware identified. |

---

## V. Undetected/Benign Observations

All analyzed resources under [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk) exhibit typical characteristics of a benign academic and public policy website.

### 1. Evaluated Subdomains
The following subdomains represent routine institutional infrastructure and present no malicious indicators:
* [www.pec.ac.uk](https://www.virustotal.com/gui/domain/www.pec.ac.uk) — Primary public web application interface.
* [cormorant.pec.ac.uk](https://www.virustotal.com/gui/domain/cormorant.pec.ac.uk) — Named institutional host server.
* [ns.pec.ac.uk](https://www.virustotal.com/gui/domain/ns.pec.ac.uk) — Domain Name System authoritative server.
* [mail.pec.ac.uk](https://www.virustotal.com/gui/domain/mail.pec.ac.uk) & [webmail.pec.ac.uk](https://www.virustotal.com/gui/domain/webmail.pec.ac.uk) — Email routing and webmail login portals.
* [ftp.pec.ac.uk](https://www.virustotal.com/gui/domain/ftp.pec.ac.uk) — File Transfer Protocol endpoint.

### 2. Communicated URLs & Published Artifacts
The analyzed URLs consist of standard web pages, policy briefings, and public research papers. Vendor engines evaluated these items with zero security alerts:

* **Main Site Endpoint:**
  * [http://pec.ac.uk/](https://www.virustotal.com/gui/url/61f1cac6cc26d8569c9025c7791e124f4333ce26ae1589ab9a317ac4609bb898) *(Verdict: 0/92 malicious)*
* **Policy Briefings & Articles:**
  * [https://pec.ac.uk/policy-briefings/business-r-d-in-the-arts-humanities-and-social-sciences](https://www.virustotal.com/gui/url/6e1a46641f4468613d74e372f1be7442c2e5676861cb14645df8e2742a0411e4) *(Verdict: 0/91 malicious)*
  * [https://pec.ac.uk/cbp/](https://www.virustotal.com/gui/url/d43c33b2b74bdb4f945f415783b64a353c2bb56e9d11ee47f5dd2f3761bd990b) *(Verdict: 0/91 malicious)*
  * [https://pec.ac.uk/research-reports/social-mobility-in-the-creative-economy-rebuilding-and-levelling-up%20accessed%2020/4/2023](https://www.virustotal.com/gui/url/261c5178bd8a156de6f1464323c9bcbe27be622fd21c32a97c1d2d429396e171) *(Verdict: 0/95 malicious)*
  * [https://pec.ac.uk/blog/the-challenge-of-engaging-young-audiences](https://www.virustotal.com/gui/url/08f2e7c73dfd8e66db26c106006af75dde896ebb24010e775b1792244c6422a0) *(Verdict: 0/95 malicious)*
  * [https://pec.ac.uk/research-reports/growing-creative-clusters](https://www.virustotal.com/gui/url/22ceee001af8c0858445a9b5aa239279e68a52a32d634558ccd4bf00da2a735c) *(Verdict: 0/94 malicious)*
  * [https://pec.ac.uk/news_entries/cultural-consumption-in-the-uk-during-the-pandemic-a-survey-project-with-the-intellectual-property-office-and-audiencenet/](https://www.virustotal.com/gui/url/25e9740f538f6594bfd6552f5b469aa7b9de51f248e7c1e9252934a39e17d9fb) *(Verdict: 0/94 malicious)*

* **Research PDF Publications:**
  * [https://pec.ac.uk/wp-content/uploads/2024/11/PEC-Understanding-Createch-RD-December-2022_correction2024.pdf](https://www.virustotal.com/gui/url/7286a02d1e7f5fbca5164bdf7ec72032b2d6d57e08e56309a7b3374c5c2eab49) *(Verdict: 0/92 malicious)*
  * [https://pec.ac.uk/wp-content/uploads/2026/02/High-growth-potential-firms-in-the-UKs-creative-industries.pdf](https://www.virustotal.com/gui/url/2d6b6caafb5dba92ecab5133683e922466bdd9537602e3c39ff394b42bc6d1cd) *(Verdict: 0/95 malicious)*
  * [https://pec.ac.uk/wp-content/uploads/2024/05/Arts-Culture-and-Heritage-Audiences-and-Workforce-Creat](https://www.virustotal.com/gui/url/2ab5057863a8a56bf7c83448610959969f00ff66539703acde8199718a38fec8) *(Verdict: 0/95 malicious)*
  * [https://pec.ac.uk/wp-content/uploads/2023/12/PEC-and-Nesta-report-The-art-in-the-artificial.pdf](https://www.virustotal.com/gui/url/6668cb1971537953660a4a73737874a55ff29710d6420caa290188d9358f3be5) *(Verdict: 0/94 malicious)*

* **Undetected File/URL Identifiers:**
  * [afc71888bd7ee84ebafdb504aba3c7e22fd9dad726b6d9467c33c60b602a71d0](https://www.virustotal.com/gui/url/afc71888bd7ee84ebafdb504aba3c7e22fd9dad726b6d9467c33c60b602a71d0) *(Verdict: Undetected)*
  * [a31fb29ae1a03742a6409f8b5dcd11a5d2582a1e64eccc0081e0523992105029](https://www.virustotal.com/gui/url/a31fb29ae1a03742a6409f8b5dcd11a5d2582a1e64eccc0081e0523992105029) *(Verdict: Undetected)*
  * [385036c416c35dbb62a7020ef1b79c1f4d90bdd5c1d3488c28811f73c58b5979](https://www.virustotal.com/gui/url/385036c416c35dbb62a7020ef1b79c1f4d90bdd5c1d3488c28811f73c58b5979) *(Verdict: Undetected)*
  * [2d766554a643ca3ca423227387cae778f10155ac054992bfb7c28f8fcd588232](https://www.virustotal.com/gui/url/2d766554a643ca3ca423227387cae778f10155ac054992bfb7c28f8fcd588232) *(Verdict: Undetected)*

### Conclusion
The target domain [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk) currently maintains a clean threat profile. Periodic routine audits and standard web security posture management are recommended to preserve domain integrity.

---

## Target (DOMAIN): [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://pec.ac.uk/](https://www.virustotal.com/gui/url/61f1cac6cc26d8569c9025c7791e124f4333ce26ae1589ab9a317ac4609bb898) *(Verdict: 0/92 malicious)*
  - [https://pec.ac.uk/wp-content/uploads/2024/11/PEC-Understanding-Createch-RD-December-2022_correction2024.pdf](https://www.virustotal.com/gui/url/7286a02d1e7f5fbca5164bdf7ec72032b2d6d57e08e56309a7b3374c5c2eab49) *(Verdict: 0/92 malicious)*
  - [afc71888bd7ee84ebafdb504aba3c7e22fd9dad726b6d9467c33c60b602a71d0](https://www.virustotal.com/gui/url/afc71888bd7ee84ebafdb504aba3c7e22fd9dad726b6d9467c33c60b602a71d0) *(Verdict: Undetected)*
  - [a31fb29ae1a03742a6409f8b5dcd11a5d2582a1e64eccc0081e0523992105029](https://www.virustotal.com/gui/url/a31fb29ae1a03742a6409f8b5dcd11a5d2582a1e64eccc0081e0523992105029) *(Verdict: Undetected)*
  - [https://pec.ac.uk/policy-briefings/business-r-d-in-the-arts-humanities-and-social-sciences](https://www.virustotal.com/gui/url/6e1a46641f4468613d74e372f1be7442c2e5676861cb14645df8e2742a0411e4) *(Verdict: 0/91 malicious)*
  - [https://pec.ac.uk/cbp/](https://www.virustotal.com/gui/url/d43c33b2b74bdb4f945f415783b64a353c2bb56e9d11ee47f5dd2f3761bd990b) *(Verdict: 0/91 malicious)*
  - [385036c416c35dbb62a7020ef1b79c1f4d90bdd5c1d3488c28811f73c58b5979](https://www.virustotal.com/gui/url/385036c416c35dbb62a7020ef1b79c1f4d90bdd5c1d3488c28811f73c58b5979) *(Verdict: Undetected)*
  - [https://pec.ac.uk/research-reports/social-mobility-in-the-creative-economy-rebuilding-and-levelling-up%20accessed%2020/4/2023](https://www.virustotal.com/gui/url/261c5178bd8a156de6f1464323c9bcbe27be622fd21c32a97c1d2d429396e171) *(Verdict: 0/95 malicious)*
  - [https://pec.ac.uk/blog/the-challenge-of-engaging-young-audiences](https://www.virustotal.com/gui/url/08f2e7c73dfd8e66db26c106006af75dde896ebb24010e775b1792244c6422a0) *(Verdict: 0/95 malicious)*
  - [2d766554a643ca3ca423227387cae778f10155ac054992bfb7c28f8fcd588232](https://www.virustotal.com/gui/url/2d766554a643ca3ca423227387cae778f10155ac054992bfb7c28f8fcd588232) *(Verdict: Undetected)*
  - [https://pec.ac.uk/wp-content/uploads/2026/02/High-growth-potential-firms-in-the-UKs-creative-industries.pdf](https://www.virustotal.com/gui/url/2d6b6caafb5dba92ecab5133683e922466bdd9537602e3c39ff394b42bc6d1cd) *(Verdict: 0/95 malicious)*
  - [https://pec.ac.uk/wp-content/uploads/2024/05/Arts-Culture-and-Heritage-Audiences-and-Workforce-Creat](https://www.virustotal.com/gui/url/2ab5057863a8a56bf7c83448610959969f00ff66539703acde8199718a38fec8) *(Verdict: 0/95 malicious)*
  - [https://pec.ac.uk/research-reports/growing-creative-clusters](https://www.virustotal.com/gui/url/22ceee001af8c0858445a9b5aa239279e68a52a32d634558ccd4bf00da2a735c) *(Verdict: 0/94 malicious)*
  - [https://pec.ac.uk/wp-content/uploads/2023/12/PEC-and-Nesta-report-The-art-in-the-artificial.pdf](https://www.virustotal.com/gui/url/6668cb1971537953660a4a73737874a55ff29710d6420caa290188d9358f3be5) *(Verdict: 0/94 malicious)*
  - [https://pec.ac.uk/news_entries/cultural-consumption-in-the-uk-during-the-pandemic-a-survey-project-with-the-intellectual-property-office-and-audiencenet/](https://www.virustotal.com/gui/url/25e9740f538f6594bfd6552f5b469aa7b9de51f248e7c1e9252934a39e17d9fb) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [2.24.12.112](https://www.virustotal.com/gui/ip-address/2.24.12.112) *(Date: 2026-06-26)*
  - [213.219.37.106](https://www.virustotal.com/gui/ip-address/213.219.37.106) *(Date: 2026-01-25)*
  - [109.237.27.228](https://www.virustotal.com/gui/ip-address/109.237.27.228) *(Date: 2024-03-20)*
  - [176.58.115.202](https://www.virustotal.com/gui/ip-address/176.58.115.202) *(Date: 2023-12-22)*
  - [178.128.140.146](https://www.virustotal.com/gui/ip-address/178.128.140.146) *(Date: 2022-05-17)*
  - [84.18.198.110](https://www.virustotal.com/gui/ip-address/84.18.198.110) *(Date: 2021-07-29)*
  - [84.18.198.91](https://www.virustotal.com/gui/ip-address/84.18.198.91) *(Date: 2019-11-15)*
- **Subdomains**:
  - [cormorant.pec.ac.uk](https://www.virustotal.com/gui/domain/cormorant.pec.ac.uk)
  - [pec.ac.uk](https://www.virustotal.com/gui/domain/pec.ac.uk)
  - [ns.pec.ac.uk](https://www.virustotal.com/gui/domain/ns.pec.ac.uk)
  - [webmail.pec.ac.uk](https://www.virustotal.com/gui/domain/webmail.pec.ac.uk)
  - [mail.pec.ac.uk](https://www.virustotal.com/gui/domain/mail.pec.ac.uk)
  - [ftp.pec.ac.uk](https://www.virustotal.com/gui/domain/ftp.pec.ac.uk)
  - [www.pec.ac.uk](https://www.virustotal.com/gui/domain/www.pec.ac.uk)
---