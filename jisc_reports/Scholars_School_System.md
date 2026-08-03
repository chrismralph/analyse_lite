# GTI Analysis Report
Generated on: 2026-07-31 13:32:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for scholarsschool.ac.uk

## I. Executive Summary

This report provides an in-depth threat intelligence analysis of the primary domain **[scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/scholarsschool.ac.uk)** and its associated digital infrastructure based on VirusTotal / Google Threat Intelligence (GTI) data collected on July 31, 2026. 

The baseline assessment concludes an overall status of **UNDETECTED** with a threat severity rating of **NONE** (0 out of 91 security vendor flags). The analyzed target represents legitimate UK educational web infrastructure associated with Scholars School System. Across all evaluated endpoints, including public web pages, document directories, learning portals, and core mail exchange services, no malicious activity, malware delivery campaigns, command-and-control (C2) beaconing, or active indicators of compromise (IOCs) were detected.

While no active operational risk was detected during this assessment window, higher education institutions frequently serve as high-value targets for credential harvesting, Business Email Compromise (BEC), and phishing campaigns. Defensive strategies should focus on enforcing web application security across public learning environments and maintaining strict email security configurations across the organization's expansive mail domain topology.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the current intelligence dataset, **no known Threat Actors** are directly linked or attributed to the infrastructure hosting **[scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/scholarsschool.ac.uk)** or its associated IP addresses (**[209.42.17.46](https://www.virustotal.com/gui/ip-address/209.42.17.46)**, **[93.114.234.49](https://www.virustotal.com/gui/ip-address/93.114.234.49)**, and **[185.65.42.17](https://www.virustotal.com/gui/ip-address/185.65.42.17)**).

### Active Campaign Analysis
There are **no active threat campaigns** identified targeting or abusing this domain in the provided dataset.

### Strategic Risk Exposure
Although no adversary attribution exists in current telemetry, educational environments face specific strategic threat vectors:
* **Email Infrastructure Exploitation**: The discovery of multi-tier mail servers including **[poczta.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/poczta.scholarsschool.ac.uk)**, **[zmail.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/zmail.scholarsschool.ac.uk)**, **[smtp3.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/smtp3.scholarsschool.ac.uk)**, and **[relay2.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/relay2.scholarsschool.ac.uk)** presents an expanded attack surface. Malicious actors frequently target open mail relays or weakly configured SMTP servers to launch spoofing campaigns.
* **Credential Harvesting Lures**: Public academic web portals and subdomains such as **[vle.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/vle.scholarsschool.ac.uk)** and **[survey.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/survey.scholarsschool.ac.uk)** are typical vectors for spear-phishing campaigns designed to steal student and faculty credentials.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Email Authentication & Security Posture**:
   * Enforce strict **SPF**, **DKIM**, and **DMARC** (`p=reject`) policies across **[scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/scholarsschool.ac.uk)** and all mail-handling subdomains (**[mta-sts.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.scholarsschool.ac.uk)**, **[antispam.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/antispam.scholarsschool.ac.uk)**, **[mails.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mails.scholarsschool.ac.uk)**).
   * Ensure legacy or regional mail endpoints like **[poczta.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/poczta.scholarsschool.ac.uk)** are restricted to authorized networks and protected against unauthorized relaying.

2. **Web Application Security Monitoring**:
   * Implement automated threat monitoring for public PDF policy hosting pathways such as **[https://scholarsschool.ac.uk/doc/policies/Admission%20Policy%20and%20Procedure.pdf](https://www.virustotal.com/gui/url/1e2a3f2842c148c41afeb29cc53bd733105c35136ae574d2738b7a2cca7ac72f)** to protect against PDF-based weaponization or document poisoning.

3. **Infrastructure Monitoring**:
   * Regularly audit DNS resolution records for active hosting on **[209.42.17.46](https://www.virustotal.com/gui/ip-address/209.42.17.46)** and monitor retired IP allocations (**[93.114.234.49](https://www.virustotal.com/gui/ip-address/93.114.234.49)**, **[185.65.42.17](https://www.virustotal.com/gui/ip-address/185.65.42.17)**) to prevent subdomain takeover.

---

### Detection Artifacts & Rules

#### Draft YARA Rule
The following proactive YARA rule is designed to detect malicious PDF documents that mimic standard academic policy documents (such as admission policies) containing embedded JavaScript execution or automatic launch commands.

```yara
rule Academic_PDF_Policy_Weaponization_Detection {
    meta:
        description = "Detects potentially weaponized academic policy PDFs containing executable elements or JavaScript actions"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "scholarsschool.ac.uk infrastructure assessment"
    strings:
        $pdf_header = { 25 50 44 46 }
        $doc_keyword1 = "Admission Policy" ascii wide nocase
        $doc_keyword2 = "Scholars School" ascii wide nocase
        
        // Suspicious execution actions within PDF structures
        $action_js = "/JS" ascii wide
        $action_javascript = "/JavaScript" ascii wide
        $action_open = "/OpenAction" ascii wide
        $action_launch = "/Launch" ascii wide
    condition:
        $pdf_header at 0 and
        any of ($doc_keyword*) and
        any of ($action_*)
}
```

---

### Network Indicators & Monitoring Candidates

While no entities are flagged as malicious, the following infrastructure components are categorized for active monitoring and logging within SIEM / network security controls:

* **Primary Domain Monitor**:
  * **[scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/scholarsschool.ac.uk)**
* **Subdomain Inventory Candidates**:
  * **[survey.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/survey.scholarsschool.ac.uk)**
  * **[mta-sts.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.scholarsschool.ac.uk)**
  * **[careers.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/careers.scholarsschool.ac.uk)**
  * **[vle.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/vle.scholarsschool.ac.uk)**
  * **[ms.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/ms.scholarsschool.ac.uk)**
  * **[relay2.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/relay2.scholarsschool.ac.uk)**
  * **[mx3.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mx3.scholarsschool.ac.uk)**
  * **[poczta.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/poczta.scholarsschool.ac.uk)**
  * **[ns.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/ns.scholarsschool.ac.uk)**
  * **[mails.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mails.scholarsschool.ac.uk)**
  * **[pop.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/pop.scholarsschool.ac.uk)**
  * **[antispam.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/antispam.scholarsschool.ac.uk)**
  * **[zmail.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/zmail.scholarsschool.ac.uk)**
  * **[smtp3.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/smtp3.scholarsschool.ac.uk)**
* **IP Address History Candidates**:
  * **[209.42.17.46](https://www.virustotal.com/gui/ip-address/209.42.17.46)** (Active: 2025-09-09)
  * **[93.114.234.49](https://www.virustotal.com/gui/ip-address/93.114.234.49)** (Historical: 2019-11-17)
  * **[185.65.42.17](https://www.virustotal.com/gui/ip-address/185.65.42.17)** (Historical: 2019-04-03)

---

## IV. Key Threats Identified

A breakdown of potential threat tiers based on technical severity reveals no active malicious findings across all vendor engines:

| Severity Level | Threat Count | Status / Findings Overview |
| :--- | :--- | :--- |
| **CRITICAL** | **0** | No critical threats identified in telemetry. |
| **HIGH** | **0** | No high-risk malware or malicious links detected. |
| **MEDIUM** | **0** | No medium-severity web application abuse detected. |
| **LOW** | **0** | No suspicious low-level artifacts detected. |
| **INFORMATIONAL**| **15 URLs / 15 Subdomains** | All associated infrastructure evaluated as clean/benign. |

### Technical Analysis of Zero-Detection Consensus
The assessment reveals vendor consensus (0/91 security engines flagging the domain) across all evaluated endpoints.
* **Domain Security**: **[scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/scholarsschool.ac.uk)** exhibits clear administrative provenance standard for educational domains operating under the `.ac.uk` registry.
* **Absence of Hostile Payloads**: Hosted files, such as policy documents (**[https://scholarsschool.ac.uk/doc/policies/Admission%20Policy%20and%20Procedure.pdf](https://www.virustotal.com/gui/url/1e2a3f2842c148c41afeb29cc53bd733105c35136ae574d2738b7a2cca7ac72f)**), show zero malicious score markers across 96 security vendors.

---

## V. Undetected/Benign Observations

All 15 associated web URLs, 15 subdomains, and historical IP resolutions evaluated in this report were verified as undetected/benign. Below is a detailed breakdown of these legitimate academic operational resources:

### Legitimate Web Endpoints Evaluated
* **Root & Web Portals**:
  * **[https://scholarsschool.ac.uk/](https://www.virustotal.com/gui/url/2afcf06d4b256bbc748d25e38be425a0224627479c9a7ddbaeb40216bb59215e)** (Verdict: 0/97 malicious)
  * **[http://www.scholarsschool.ac.uk/](https://www.virustotal.com/gui/url/49eb640b58b6179ae19053b98b001417b90c0e8ea509800dcffb3d129c8263c0)** (Verdict: 0/98 malicious)
  * **[http://scholarsschool.ac.uk/](https://www.virustotal.com/gui/url/745c103d3710f11dfdd09719c23c6019e662f2e562bac849fc33afeef1a8abdc)** (Verdict: 0/96 malicious)
  * **[http://scholarsschool.ac.uk:443/](https://www.virustotal.com/gui/url/ca700131e1b6ff0f0210dec5e526d47a981c3855a238c11cf985da3814182253)** (Verdict: 0/96 malicious)
* **Administrative Pages & Resources**:
  * **[https://scholarsschool.ac.uk/about-us](https://www.virustotal.com/gui/url/63b2c3e7b6085394aeca3774d1f7e7be2e7facb1d0c3bea4e212f108eba3abb8)** (Verdict: 0/96 malicious)
  * **[https://scholarsschool.ac.uk/contact-us](https://www.virustotal.com/gui/url/20604bd9b20dc6c9cad314758e74153da6f7797a59a97adacc16e264613232bb)** (Verdict: 0/90 malicious)
  * **[https://scholarsschool.ac.uk/careers](https://www.virustotal.com/gui/url/7ad37a0dd13f248e5100beef7a8f2e54c51a6ef4ad737ccfdbfd9573610c6413)** (Verdict: 0/97 malicious)
  * **[https://scholarsschool.ac.uk/student-support](https://www.virustotal.com/gui/url/df0b3b5511d5704c0d4d2c7a81a6fd3795a79dc1a766d5cce742739a3ef1b79f)** (Verdict: 0/91 malicious)
* **Academic Services & Policy Documents**:
  * **[https://scholarsschool.ac.uk/doc/policies/Admission%20Policy%20and%20Procedure.pdf](https://www.virustotal.com/gui/url/1e2a3f2842c148c41afeb29cc53bd733105c35136ae574d2738b7a2cca7ac72f)** (Verdict: 0/96 malicious)
  * **[https://scholarsschool.ac.uk/courses.php](https://www.virustotal.com/gui/url/c58a7865a2009dd0373dc7c948e5d1f6637774c56232f0a93fc698f9c7fc9607)** (Verdict: 0/93 malicious)
  * **[https://scholarsschool.ac.uk/cbc](https://www.virustotal.com/gui/url/ab865f82028aaa02c740082c1169d4e08d7118d14e276d76f4d23eb9a97b5ceb)** (Verdict: 0/98 malicious)
  * **[https://scholarsschool.ac.uk/ltu](https://www.virustotal.com/gui/url/333152c16c63c86ad9cc307924cfdcd9410fc82bb5e10923a51e60086b27cf66)** (Verdict: 0/90 malicious)
  * **[https://scholarsschool.ac.uk/our-team/ashok-kumar](https://www.virustotal.com/gui/url/e38d3be6fa7e3919915d3b2c789faa0cad237615a87e5729af3dc38c3b76b032)** (Verdict: 0/90 malicious)
  * **[https://scholarsschool.ac.uk/gallery/birmingham-campus/induction-may-2022-intake](https://www.virustotal.com/gui/url/12354323468624b1f8933410bdcefb6412e1e9bfbec2e3e0b9368e0681566696)** (Verdict: 0/93 malicious)
  * **[https://scholarsschool.ac.uk/gallery-sss-manchester-campus.php](https://www.virustotal.com/gui/url/4113bb75ae0db4effdd3fb8ad9737aa24e8139b8333460637a5b27b6f323b5de)** (Verdict: 0/88 malicious)

### Subdomain Functional Classification
The subdomain topography reveals standard institutional organizational structures:
* **Learning Platforms & Portals**: **[vle.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/vle.scholarsschool.ac.uk)** (Virtual Learning Environment) and **[survey.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/survey.scholarsschool.ac.uk)**.
* **Operational & Human Resources**: **[careers.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/careers.scholarsschool.ac.uk)** and **[ms.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/ms.scholarsschool.ac.uk)**.
* **Mail & Infrastructure Stack**:
  * Security standards & filtration: **[mta-sts.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.scholarsschool.ac.uk)**, **[antispam.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/antispam.scholarsschool.ac.uk)**
  * Core DNS & Name Resolution: **[ns.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/ns.scholarsschool.ac.uk)**
  * Inbound/Outbound Routing: **[relay2.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/relay2.scholarsschool.ac.uk)**, **[mx3.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mx3.scholarsschool.ac.uk)**, **[smtp3.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/smtp3.scholarsschool.ac.uk)**
  * Mailboxes & POP/Webmail: **[mails.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mails.scholarsschool.ac.uk)**, **[pop.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/pop.scholarsschool.ac.uk)**, **[poczta.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/poczta.scholarsschool.ac.uk)**, **[zmail.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/zmail.scholarsschool.ac.uk)**

### IP Resolution History
* **[209.42.17.46](https://www.virustotal.com/gui/ip-address/209.42.17.46)**: Most recent resolution observed on September 9, 2025. Standard hosting environment.
* **[93.114.234.49](https://www.virustotal.com/gui/ip-address/93.114.234.49)**: Legacy resolution record from November 17, 2019.
* **[185.65.42.17](https://www.virustotal.com/gui/ip-address/185.65.42.17)**: Legacy resolution record from April 3, 2019.

---

## Target (DOMAIN): [scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/scholarsschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://scholarsschool.ac.uk/](https://www.virustotal.com/gui/url/2afcf06d4b256bbc748d25e38be425a0224627479c9a7ddbaeb40216bb59215e) *(Verdict: 0/97 malicious)*
  - [http://www.scholarsschool.ac.uk/](https://www.virustotal.com/gui/url/49eb640b58b6179ae19053b98b001417b90c0e8ea509800dcffb3d129c8263c0) *(Verdict: 0/98 malicious)*
  - [https://scholarsschool.ac.uk/cbc](https://www.virustotal.com/gui/url/ab865f82028aaa02c740082c1169d4e08d7118d14e276d76f4d23eb9a97b5ceb) *(Verdict: 0/98 malicious)*
  - [https://scholarsschool.ac.uk/careers](https://www.virustotal.com/gui/url/7ad37a0dd13f248e5100beef7a8f2e54c51a6ef4ad737ccfdbfd9573610c6413) *(Verdict: 0/97 malicious)*
  - [http://scholarsschool.ac.uk:443/](https://www.virustotal.com/gui/url/ca700131e1b6ff0f0210dec5e526d47a981c3855a238c11cf985da3814182253) *(Verdict: 0/96 malicious)*
  - [https://scholarsschool.ac.uk/about-us](https://www.virustotal.com/gui/url/63b2c3e7b6085394aeca3774d1f7e7be2e7facb1d0c3bea4e212f108eba3abb8) *(Verdict: 0/96 malicious)*
  - [http://scholarsschool.ac.uk/](https://www.virustotal.com/gui/url/745c103d3710f11dfdd09719c23c6019e662f2e562bac849fc33afeef1a8abdc) *(Verdict: 0/96 malicious)*
  - [https://scholarsschool.ac.uk/doc/policies/Admission%20Policy%20and%20Procedure.pdf](https://www.virustotal.com/gui/url/1e2a3f2842c148c41afeb29cc53bd733105c35136ae574d2738b7a2cca7ac72f) *(Verdict: 0/96 malicious)*
  - [https://scholarsschool.ac.uk/student-support](https://www.virustotal.com/gui/url/df0b3b5511d5704c0d4d2c7a81a6fd3795a79dc1a766d5cce742739a3ef1b79f) *(Verdict: 0/91 malicious)*
  - [https://scholarsschool.ac.uk/ltu](https://www.virustotal.com/gui/url/333152c16c63c86ad9cc307924cfdcd9410fc82bb5e10923a51e60086b27cf66) *(Verdict: 0/90 malicious)*
  - [https://scholarsschool.ac.uk/contact-us](https://www.virustotal.com/gui/url/20604bd9b20dc6c9cad314758e74153da6f7797a59a97adacc16e264613232bb) *(Verdict: 0/90 malicious)*
  - [https://scholarsschool.ac.uk/our-team/ashok-kumar](https://www.virustotal.com/gui/url/e38d3be6fa7e3919915d3b2c789faa0cad237615a87e5729af3dc38c3b76b032) *(Verdict: 0/90 malicious)*
  - [https://scholarsschool.ac.uk/gallery/birmingham-campus/induction-may-2022-intake](https://www.virustotal.com/gui/url/12354323468624b1f8933410bdcefb6412e1e9bfbec2e3e0b9368e0681566696) *(Verdict: 0/93 malicious)*
  - [https://scholarsschool.ac.uk/courses.php](https://www.virustotal.com/gui/url/c58a7865a2009dd0373dc7c948e5d1f6637774c56232f0a93fc698f9c7fc9607) *(Verdict: 0/93 malicious)*
  - [https://scholarsschool.ac.uk/gallery-sss-manchester-campus.php](https://www.virustotal.com/gui/url/4113bb75ae0db4effdd3fb8ad9737aa24e8139b8333460637a5b27b6f323b5de) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [209.42.17.46](https://www.virustotal.com/gui/ip-address/209.42.17.46) *(Date: 2025-09-09)*
  - [93.114.234.49](https://www.virustotal.com/gui/ip-address/93.114.234.49) *(Date: 2019-11-17)*
  - [185.65.42.17](https://www.virustotal.com/gui/ip-address/185.65.42.17) *(Date: 2019-04-03)*
- **Subdomains**:
  - [survey.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/survey.scholarsschool.ac.uk)
  - [scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/scholarsschool.ac.uk)
  - [mta-sts.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.scholarsschool.ac.uk)
  - [careers.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/careers.scholarsschool.ac.uk)
  - [vle.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/vle.scholarsschool.ac.uk)
  - [ms.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/ms.scholarsschool.ac.uk)
  - [relay2.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/relay2.scholarsschool.ac.uk)
  - [mx3.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mx3.scholarsschool.ac.uk)
  - [poczta.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/poczta.scholarsschool.ac.uk)
  - [ns.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/ns.scholarsschool.ac.uk)
  - [mails.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/mails.scholarsschool.ac.uk)
  - [pop.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/pop.scholarsschool.ac.uk)
  - [antispam.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/antispam.scholarsschool.ac.uk)
  - [zmail.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/zmail.scholarsschool.ac.uk)
  - [smtp3.scholarsschool.ac.uk](https://www.virustotal.com/gui/domain/smtp3.scholarsschool.ac.uk)
---