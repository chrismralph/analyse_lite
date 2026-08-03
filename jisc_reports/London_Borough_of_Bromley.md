# GTI Analysis Report
Generated on: 2026-07-31 13:15:22


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive evaluation of threat intelligence telemetry associated with the domain infrastructure of **Bromley Adult Education Centre (BAEC)**, specifically focusing on the primary target domains [baec.ac.uk](https://www.virustotal.com/gui/domain/baec.ac.uk) and [bromleyadulteducation.ac.uk](https://www.virustotal.com/gui/domain/bromleyadulteducation.ac.uk). 

An aggregate analysis across **91 security vendors** yields a vendor assessment verdict of **UNDETECTED** for both primary targets, resulting in an overall severity score of **NONE**. All evaluated communicating URLs, historical IP address resolutions, and associated subdomains show zero indications of active compromise, malicious hosting, or command-and-control (C2) activity.

Infrastructure telemetry reveals a historical migration from legacy local hostings—such as [194.154.20.4](https://www.virustotal.com/gui/ip-address/194.154.20.4) and [94.236.43.160](https://www.virustotal.com/gui/ip-address/94.236.43.160)—toward Cloudflare content delivery and DDoS mitigation networks ([172.67.134.187](https://www.virustotal.com/gui/ip-address/172.67.134.187) and [104.21.6.107](https://www.virustotal.com/gui/ip-address/104.21.6.107)). While the organizational attack surface includes sensitive administrative and learning management portals (e.g., [moodle.baec.ac.uk](https://www.virustotal.com/gui/domain/moodle.baec.ac.uk) and [staff-intranet.baec.ac.uk](https://www.virustotal.com/gui/domain/staff-intranet.baec.ac.uk)), no active threats or exploit vectors were observed in the dataset.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the provided intelligence dataset, **no Threat Actors** are currently attributed to or actively targeting the infrastructure of [baec.ac.uk](https://www.virustotal.com/gui/domain/baec.ac.uk) or [bromleyadulteducation.ac.uk](https://www.virustotal.com/gui/domain/bromleyadulteducation.ac.uk).

### Campaign Attribution
There are **no active threat campaigns** identified within this telemetry. 

#### Threat Context & Sector Risk Profile
Although no explicit adversary campaigns are associated with [baec.ac.uk](https://www.virustotal.com/gui/domain/baec.ac.uk), educational sectors are routinely targeted by opportunistic threat actors for:
1. **Credential Harvesting**: Utilizing phishing sites mimicking portals such as [https://baec.ac.uk/index.php/student-login/](https://www.virustotal.com/gui/url/d37f26f5a02fdad1767722abd1f1d9a65c638dbe234ee6033ec6b2f9a9539d2e) or [moodle.baec.ac.uk](https://www.virustotal.com/gui/domain/moodle.baec.ac.uk).
2. **Infrastructure Spoofing**: Adversaries registering typosquatted domains around [bromleyadulteducation.ac.uk](https://www.virustotal.com/gui/domain/bromleyadulteducation.ac.uk) to target staff and students.

Continuous proactive monitoring is advised to detect future spoofing or credential theft campaigns targeting these endpoints.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Web Application Firewall (WAF) Configurations**: Ensure Cloudflare proxy protection remains active for [baec.ac.uk](https://www.virustotal.com/gui/domain/baec.ac.uk) at IPs [172.67.134.187](https://www.virustotal.com/gui/ip-address/172.67.134.187) and [104.21.6.107](https://www.virustotal.com/gui/ip-address/104.21.6.107).
2. **Secure Internal Portals**: Enforce Multi-Factor Authentication (MFA) across exposed authentication endpoints including [moodle.baec.ac.uk](https://www.virustotal.com/gui/domain/moodle.baec.ac.uk), [intranet.baec.ac.uk](https://www.virustotal.com/gui/domain/intranet.baec.ac.uk), and [staff-intranet.baec.ac.uk](https://www.virustotal.com/gui/domain/staff-intranet.baec.ac.uk).
3. **Decommission Legacy Infrastructure**: Audit older IP bindings such as [208.79.219.57](https://www.virustotal.com/gui/ip-address/208.79.219.57), [146.177.70.49](https://www.virustotal.com/gui/ip-address/146.177.70.49), and [94.236.43.160](https://www.virustotal.com/gui/ip-address/94.236.43.160) to prevent dangling DNS or IP takeover risks.

### Threat Hunting YARA Rules
Because no malicious payloads were identified in the telemetry, the following proactive YARA rule is provided to detect potential external phishing kits designed to replicate the login pages of [baec.ac.uk](https://www.virustotal.com/gui/domain/baec.ac.uk).

```yara
rule Hunt_BAEC_Phishing_Credential Harvesting
{
    meta:
        description = "Proactive threat hunting rule to detect phishing pages spoofing BAEC student/staff portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/domain/baec.ac.uk"
        severity = "Medium"

    strings:
        $brand1 = "Bromley Adult Education Centre" ascii wide nocase
        $brand2 = "BAEC" ascii wide
        $url1 = "baec.ac.uk" ascii wide nocase
        $url2 = "moodle.baec.ac.uk" ascii wide nocase
        $login1 = "student-login" ascii wide nocase
        $login2 = "staff-intranet" ascii wide nocase
        $form = "<form" ascii wide nocase
        $pass = "type=\"password\"" ascii wide nocase

    condition:
        uint32(0) != 0x5A4D and
        ($form and $pass) and
        (2 of ($brand*) or 1 of ($url*)) and
        (1 of ($login*))
}
```

### Network Blocklist Candidates
* **Malicious IPs**: *None identified in the dataset.* (All resolved IPs serve legitimate Cloudflare or legacy hostings).
* **Malicious Domains**: *None identified in the dataset.* (All evaluated domains are benign/legitimate properties).

---

## IV. Key Threats Identified

A granular assessment of the telemetry dataset yields **zero malicious files** or active malware samples linked to the targets. 

### Risk Severity Categorization

| Severity Level | Count | Assessment Summary |
| :--- | :--- | :--- |
| **Critical** | 0 | No critical threats or active malware indicators observed. |
| **High** | 0 | No high-severity vulnerabilities or exploitations detected. |
| **Medium** | 0 | No medium-risk malicious payloads associated with analyzed domains. |
| **Low** | 0 | No low-risk suspicious files flagged by scanning vendors. |

---

## V. Undetected / Benign Observations

The evaluated infrastructure components demonstrate clean threat profiles across all metrics. Below is an analytical breakdown of the benign elements present within the telemetry data.

### 1. Primary Target Domains & Subdomains
Both target domain structures returned a vendor verdict of **0/91 (UNDETECTED)**:

* **Primary Domain**: [baec.ac.uk](https://www.virustotal.com/gui/domain/baec.ac.uk)
* **Secondary Domain**: [bromleyadulteducation.ac.uk](https://www.virustotal.com/gui/domain/bromleyadulteducation.ac.uk)

#### Identified Subdomains (Attack Surface Mapping)
The following subdomains represent functional educational and organizational portals, all maintaining clean security postures:
* [www.baec.ac.uk](https://www.virustotal.com/gui/domain/www.baec.ac.uk) - Primary web frontend.
* [moodle.baec.ac.uk](https://www.virustotal.com/gui/domain/moodle.baec.ac.uk) - Learning Management System (LMS).
* [docs.baec.ac.uk](https://www.virustotal.com/gui/domain/docs.baec.ac.uk) - Document store/repository.
* [intranet.baec.ac.uk](https://www.virustotal.com/gui/domain/intranet.baec.ac.uk) - Internal employee portal.
* [staff-intranet.baec.ac.uk](https://www.virustotal.com/gui/domain/staff-intranet.baec.ac.uk) - Dedicated staff intranet service.
* [ilt.baec.ac.uk](https://www.virustotal.com/gui/domain/ilt.baec.ac.uk) - Information and Learning Technology portal.
* [it.baec.ac.uk](https://www.virustotal.com/gui/domain/it.baec.ac.uk) - IT support and management service.
* [baec-fw1.bromleyadulteducation.ac.uk](https://www.virustotal.com/gui/domain/baec-fw1.bromleyadulteducation.ac.uk) - Perimeter firewall interface endpoint.
* [www.bromleyadulteducation.ac.uk](https://www.virustotal.com/gui/domain/www.bromleyadulteducation.ac.uk) - Alias domain web portal.

### 2. Communicating Web Infrastructure
All evaluated endpoints hosted under [baec.ac.uk](https://www.virustotal.com/gui/domain/baec.ac.uk) were thoroughly analyzed and verified as non-malicious:

* **Base Endpoints**:
  * [http://baec.ac.uk/](https://www.virustotal.com/gui/url/3338c7119d77b7be6d1f574b65edc834efee367f1546e010b39b64d41791ba2b) *(0/91 malicious)*
  * [https://baec.ac.uk/](https://www.virustotal.com/gui/url/4022b085250ebb117a1e8964e1f11db1943be1c0710f63aebcbee3aaefeae869) *(0/97 malicious)*

* **Authentication & Information Portals**:
  * [https://baec.ac.uk/index.php/student-login/](https://www.virustotal.com/gui/url/d37f26f5a02fdad1767722abd1f1d9a65c638dbe234ee6033ec6b2f9a9539d2e) *(0/96 malicious)*
  * [https://baec.ac.uk/index.php/about-us/](https://www.virustotal.com/gui/url/8c739bd501b863599db5a6ac30679e6341e437e796da9e79129576761fcce644) *(0/97 malicious)*
  * [https://baec.ac.uk/index.php/modern-foreign-languages-information/](https://www.virustotal.com/gui/url/c9041ce9510489340188bcc1ddb378ffebee1dc4239f664a79ac528dd1fee82f) *(0/93 malicious)*
  * [https://baec.ac.uk/index.php/get-in-touch-with-baec-how-to-find-us-contact-us/](https://www.virustotal.com/gui/url/9738e9182fe1d849e64dbeb6fbe5e6f32806c391ac2466a9c61aff844d88e416) *(0/90 malicious)*
  * [https://baec.ac.uk/index.php/news/](https://www.virustotal.com/gui/url/931aa674c15200f114d54a039df7844bea28a294346d1e4537572a3c7dfebd53) *(0/90 malicious)*
  * [https://baec.ac.uk/index.php/information-english-maths-esol-gcse/](https://www.virustotal.com/gui/url/092857c0939358b2c206f1824dd14a76da31a05d1c40393b542473efb671adf7) *(0/90 malicious)*
  * [https://baec.ac.uk/index.php/frequently-asked-questions/](https://www.virustotal.com/gui/url/755c1f91d71fd9aa00e72d0ab8df0e8ec5acff93fc8170166a02fd73f756488d) *(0/90 malicious)*
  * [https://baec.ac.uk/index.php/term-dates/](https://www.virustotal.com/gui/url/d55ed46fc34cceca63d7bea125a9f9a583ec584947b0b1a8298d81df8874e628) *(0/88 malicious)*
  * [https://baec.ac.uk/index.php/terms-and-conditions-2021-22/](https://www.virustotal.com/gui/url/f51b1d8c5c28d69ef1b6ecb5b6b2668c047d48de72447ea8d71fbca13def258c) *(0/88 malicious)*
  * [https://baec.ac.uk/index.php/additional-costs-for-specific-courses/](https://www.virustotal.com/gui/url/e887f7d9bb4edf37e91fc1114d9a700e75a024afb934fc8c11230fad480a9337) *(0/93 malicious)*
  * [https://baec.ac.uk/index.php/specialist-learning/](https://www.virustotal.com/gui/url/c8b47916277bc9771c1b21199ed3e2a11ae24ff21bfee8271554d4bda6586d4e) *(0/83 malicious)*
  * [https://baec.ac.uk/index.php/covid-news/](https://www.virustotal.com/gui/url/91b5162543224dae38f2406a0d4f7e93c1b166e948a6cb3535bcc60ac18ba955) *(0/83 malicious)*

### 3. IP Resolution History Analysis
Analysis of IP resolutions shows a baseline infrastructural migration timeline:

* **Active Cloudflare CDN Range (Dec 2025 – Present)**:
  * [172.67.134.187](https://www.virustotal.com/gui/ip-address/172.67.134.187)
  * [104.21.6.107](https://www.virustotal.com/gui/ip-address/104.21.6.107)
* **Historical Dedicated / Hosting IPs (2018 – 2025)**:
  * [208.79.219.57](https://www.virustotal.com/gui/ip-address/208.79.219.57) *(Resolved: 2025-03-10)*
  * [146.177.70.49](https://www.virustotal.com/gui/ip-address/146.177.70.49) *(Resolved: 2021-08-19)*
  * [94.236.43.160](https://www.virustotal.com/gui/ip-address/94.236.43.160) *(Resolved: 2019-12-07)*
  * [194.154.20.9](https://www.virustotal.com/gui/ip-address/194.154.20.9) *(Resolved: 2019-05-07)*
  * [194.154.20.4](https://www.virustotal.com/gui/ip-address/194.154.20.4) *(Resolved: 2018-04-23)*

**Conclusion**: All mapped IP addresses correspond to standard web application proxies or legacy ISP web hosting infrastructure. No IP addresses exhibit indicators of malicious behavior or C2 communication.

---

## Target (DOMAIN): [baec.ac.uk](https://www.virustotal.com/gui/domain/baec.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://baec.ac.uk/](https://www.virustotal.com/gui/url/3338c7119d77b7be6d1f574b65edc834efee367f1546e010b39b64d41791ba2b) *(Verdict: 0/91 malicious)*
  - [https://baec.ac.uk/](https://www.virustotal.com/gui/url/4022b085250ebb117a1e8964e1f11db1943be1c0710f63aebcbee3aaefeae869) *(Verdict: 0/97 malicious)*
  - [https://baec.ac.uk/index.php/about-us/](https://www.virustotal.com/gui/url/8c739bd501b863599db5a6ac30679e6341e437e796da9e79129576761fcce644) *(Verdict: 0/97 malicious)*
  - [https://baec.ac.uk/index.php/student-login/](https://www.virustotal.com/gui/url/d37f26f5a02fdad1767722abd1f1d9a65c638dbe234ee6033ec6b2f9a9539d2e) *(Verdict: 0/96 malicious)*
  - [https://baec.ac.uk/index.php/modern-foreign-languages-information/](https://www.virustotal.com/gui/url/c9041ce9510489340188bcc1ddb378ffebee1dc4239f664a79ac528dd1fee82f) *(Verdict: 0/93 malicious)*
  - [https://baec.ac.uk/index.php/get-in-touch-with-baec-how-to-find-us-contact-us/](https://www.virustotal.com/gui/url/9738e9182fe1d849e64dbeb6fbe5e6f32806c391ac2466a9c61aff844d88e416) *(Verdict: 0/90 malicious)*
  - [https://baec.ac.uk/index.php/news/](https://www.virustotal.com/gui/url/931aa674c15200f114d54a039df7844bea28a294346d1e4537572a3c7dfebd53) *(Verdict: 0/90 malicious)*
  - [https://baec.ac.uk/index.php/information-english-maths-esol-gcse/](https://www.virustotal.com/gui/url/092857c0939358b2c206f1824dd14a76da31a05d1c40393b542473efb671adf7) *(Verdict: 0/90 malicious)*
  - [https://baec.ac.uk/index.php/frequently-asked-questions/](https://www.virustotal.com/gui/url/755c1f91d71fd9aa00e72d0ab8df0e8ec5acff93fc8170166a02fd73f756488d) *(Verdict: 0/90 malicious)*
  - [https://baec.ac.uk/index.php/term-dates/](https://www.virustotal.com/gui/url/d55ed46fc34cceca63d7bea125a9f9a583ec584947b0b1a8298d81df8874e628) *(Verdict: 0/88 malicious)*
  - [https://baec.ac.uk/index.php/terms-and-conditions-2021-22/](https://www.virustotal.com/gui/url/f51b1d8c5c28d69ef1b6ecb5b6b2668c047d48de72447ea8d71fbca13def258c) *(Verdict: 0/88 malicious)*
  - [https://baec.ac.uk/index.php/additional-costs-for-specific-courses/](https://www.virustotal.com/gui/url/e887f7d9bb4edf37e91fc1114d9a700e75a024afb934fc8c11230fad480a9337) *(Verdict: 0/93 malicious)*
  - [https://baec.ac.uk/index.php/specialist-learning/](https://www.virustotal.com/gui/url/c8b47916277bc9771c1b21199ed3e2a11ae24ff21bfee8271554d4bda6586d4e) *(Verdict: 0/83 malicious)*
  - [https://baec.ac.uk/index.php/covid-news/](https://www.virustotal.com/gui/url/91b5162543224dae38f2406a0d4f7e93c1b166e948a6cb3535bcc60ac18ba955) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.134.187](https://www.virustotal.com/gui/ip-address/172.67.134.187) *(Date: 2025-12-03)*
  - [104.21.6.107](https://www.virustotal.com/gui/ip-address/104.21.6.107) *(Date: 2025-12-03)*
  - [208.79.219.57](https://www.virustotal.com/gui/ip-address/208.79.219.57) *(Date: 2025-03-10)*
  - [146.177.70.49](https://www.virustotal.com/gui/ip-address/146.177.70.49) *(Date: 2021-08-19)*
  - [94.236.43.160](https://www.virustotal.com/gui/ip-address/94.236.43.160) *(Date: 2019-12-07)*
  - [194.154.20.9](https://www.virustotal.com/gui/ip-address/194.154.20.9) *(Date: 2019-05-07)*
  - [194.154.20.4](https://www.virustotal.com/gui/ip-address/194.154.20.4) *(Date: 2018-04-23)*
- **Subdomains**:
  - [baec.ac.uk](https://www.virustotal.com/gui/domain/baec.ac.uk)
  - [moodle.baec.ac.uk](https://www.virustotal.com/gui/domain/moodle.baec.ac.uk)
  - [docs.baec.ac.uk](https://www.virustotal.com/gui/domain/docs.baec.ac.uk)
  - [intranet.baec.ac.uk](https://www.virustotal.com/gui/domain/intranet.baec.ac.uk)
  - [staff-intranet.baec.ac.uk](https://www.virustotal.com/gui/domain/staff-intranet.baec.ac.uk)
  - [ilt.baec.ac.uk](https://www.virustotal.com/gui/domain/ilt.baec.ac.uk)
  - [www.baec.ac.uk](https://www.virustotal.com/gui/domain/www.baec.ac.uk)
  - [it.baec.ac.uk](https://www.virustotal.com/gui/domain/it.baec.ac.uk)
---
## Target (DOMAIN): [bromleyadulteducation.ac.uk](https://www.virustotal.com/gui/domain/bromleyadulteducation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [baec-fw1.bromleyadulteducation.ac.uk](https://www.virustotal.com/gui/domain/baec-fw1.bromleyadulteducation.ac.uk)
  - [www.bromleyadulteducation.ac.uk](https://www.virustotal.com/gui/domain/www.bromleyadulteducation.ac.uk)
---