# GTI Analysis Report
Generated on: 2026-07-31 13:16:23


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target Domain:** [lsme.ac.uk](https://www.virustotal.com/gui/domain/lsme.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Threat Level:** NONE / UNDETECTED (0/91 Security Vendor Detections)

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted for the domain [lsme.ac.uk](https://www.virustotal.com/gui/domain/lsme.ac.uk), belonging to the London School of Management and Education. Across all evaluated data vectors—including domain-level telemetry, associated endpoints, communication URLs, and infrastructure resolutions—the overall risk posture is assessed as **BENIGN** with a overall threat severity of **NONE**. Out of 91 global security vendor databases queried on VirusTotal/GTI, 0 flagged the domain as malicious.

The host infrastructure exhibits standard cloud hosting deployment patterns, primarily transitioning across Google Cloud Platform (GCP) IP blocks (e.g., `34.x.x.x` and `35.x.x.x`) in recent years, alongside historical hosting records on dedicated web hosts. Subdomain analysis highlights typical higher-education web architecture, including learning management system (LMS) integrations ([canvas.lsme.ac.uk](https://www.virustotal.com/gui/domain/canvas.lsme.ac.uk)), administrative portals ([agents.lsme.ac.uk](https://www.virustotal.com/gui/domain/agents.lsme.ac.uk), [eeh.lsme.ac.uk](https://www.virustotal.com/gui/domain/eeh.lsme.ac.uk)), and webmail interfaces ([mail.lsme.ac.uk](https://www.virustotal.com/gui/domain/mail.lsme.ac.uk), [webmail.lsme.ac.uk](https://www.virustotal.com/gui/domain/webmail.lsme.ac.uk)).

No active exploitation, malicious payload distribution, command-and-control (C2) hosting, or credential harvesting activity was detected across the evaluated dataset.

---

## II. Threat Actors and Campaigns

Based on the aggregated threat telemetry provided:
* **Identified Threat Actors:** None. No known Advanced Persistent Threat (APT) groups or financially motivated cybercriminal collectives were linked to [lsme.ac.uk](https://www.virustotal.com/gui/domain/lsme.ac.uk) or its associated infrastructure.
* **Identified Campaigns:** None. There is no evidence indicating that [lsme.ac.uk](https://www.virustotal.com/gui/domain/lsme.ac.uk) is currently compromised or being leveraged as a watering hole, phishing pivot, or staging server in active cyber campaigns.

*Threat Context Note:* While no active campaigns were observed, educational institutions are frequent targets for credential harvesting attacks targeting subdomains like [webmail.lsme.ac.uk](https://www.virustotal.com/gui/domain/webmail.lsme.ac.uk) and [canvas.lsme.ac.uk](https://www.virustotal.com/gui/domain/canvas.lsme.ac.uk). Continuous authentication monitoring is recommended as a standard preventive posture.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Attack Surface Monitoring:** Continue routine monitoring on key login portals ([webmail.lsme.ac.uk](https://www.virustotal.com/gui/domain/webmail.lsme.ac.uk), [canvas.lsme.ac.uk](https://www.virustotal.com/gui/domain/canvas.lsme.ac.uk), and [eeh.lsme.ac.uk](https://www.virustotal.com/gui/domain/eeh.lsme.ac.uk)) to prevent spear-phishing or credential stuffing exploits.
2. **WordPress Security Hardening:** Endpoint analysis indicates the domain hosts a Content Management System (CMS) utilizing pathing such as `/wp-content/uploads/`. Ensure all WordPress plugins, core files, and PDF upload handlers (e.g., [https://lsme.ac.uk/wp-content/uploads/college-policies/LSME-Policy-Learning-Support-Policy-and-Procedure.pdf](https://www.virustotal.com/gui/url/96e83ea5fe5a3636889ca27772872f4da64cd9d71494549e7e5be095e3343a32)) are regularly updated and restricted against unauthenticated file uploads.
3. **HTTP-to-HTTPS Enforcement:** Ensure legacy HTTP paths like [http://lsme.ac.uk/](https://www.virustotal.com/gui/url/940095060c1c422ead5b5e7cc4a4ac999df32ad7360c898a52f488f3e1bf0845) enforce 301 redirects to HTTPS endpoints to prevent adversary-in-the-middle (AiTM) downgrade attacks.

### Detection Engineering Rules (YARA)
Because no malicious files were identified in the telemetry, the following proactive hunting rule is provided to detect potential malicious PDF payloads or web shells attempting to leverage CMS upload directories (such as WordPress uploads) within educational environments.

```yara
rule Academic_CMS_Suspicious_PDF_Upload {
    meta:
        description = "Detects PDF documents containing embedded JavaScript or action triggers typically used in PDF spear-phishing"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_magic = { 25 50 44 46 }
        $js_action = "/JavaScript"
        $open_action = "/OpenAction"
        $launch = "/Launch"
    condition:
        $pdf_magic at 0 and 2 of ($js_action, $open_action, $launch)
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified.
* **Malicious Domains:** None identified.
* **Infrastructure Monitoring List (For Internal Allowlisting / Baseline Monitoring Only):**
  * Current GCP IP Resolutions: [34.149.36.179](https://www.virustotal.com/gui/ip-address/34.149.36.179), [35.227.194.51](https://www.virustotal.com/gui/ip-address/35.227.194.51), [35.244.153.44](https://www.virustotal.com/gui/ip-address/35.244.153.44), [35.190.31.54](https://www.virustotal.com/gui/ip-address/35.190.31.54), [34.120.190.48](https://www.virustotal.com/gui/ip-address/34.120.190.48), [34.160.17.71](https://www.virustotal.com/gui/ip-address/34.160.17.71), [34.149.120.3](https://www.virustotal.com/gui/ip-address/34.149.120.3), [34.160.81.203](https://www.virustotal.com/gui/ip-address/34.160.81.203)
  * Historical IPs: [35.214.51.9](https://www.virustotal.com/gui/ip-address/35.214.51.9), [77.104.181.250](https://www.virustotal.com/gui/ip-address/77.104.181.250), [185.11.240.169](https://www.virustotal.com/gui/ip-address/185.11.240.169)

---

## IV. Key Threats Identified

A breakdown of identified file threats categorized by severity:

| Severity Level | Count | Context / Description |
| :--- | :---: | :--- |
| **Critical** | 0 | No critical severity threats identified. |
| **High** | 0 | No high severity threats identified. |
| **Medium** | 0 | No medium severity threats identified. |
| **Low** | 0 | No low severity threats identified. |

All analyzed artifacts associated with [lsme.ac.uk](https://www.virustotal.com/gui/domain/lsme.ac.uk) returned clean assessments across security engine evaluations.

---

## V. Undetected/Benign Observations

All endpoints, subdomains, and historical IPs evaluated returned undetected/clean verdicts. A detailed taxonomy of these benign elements is provided below:

### 1. Main Domains and Subdomains
* [lsme.ac.uk](https://www.virustotal.com/gui/domain/lsme.ac.uk): Root domain for the London School of Management and Education. Flagged 0/91 (Undetected).
* [www.lsme.ac.uk](https://www.virustotal.com/gui/domain/www.lsme.ac.uk): Primary institutional web application portal.
* [canvas.lsme.ac.uk](https://www.virustotal.com/gui/domain/canvas.lsme.ac.uk): Canvas Learning Management System host.
* [eeh.lsme.ac.uk](https://www.virustotal.com/gui/domain/eeh.lsme.ac.uk): Educational and institutional service portal.
* [agents.lsme.ac.uk](https://www.virustotal.com/gui/domain/agents.lsme.ac.uk): Portal dedicated to educational agents/partners.
* [mail.lsme.ac.uk](https://www.virustotal.com/gui/domain/mail.lsme.ac.uk) & [webmail.lsme.ac.uk](https://www.virustotal.com/gui/domain/webmail.lsme.ac.uk): Infrastructure endpoints for institutional email access.

### 2. Communicating URLs and Hosted Documents
* Main Website Root URLs: [https://lsme.ac.uk/](https://www.virustotal.com/gui/url/f1ee7e61d71cd4165d1006d8f789d6cacb1a93a01c2c89240138b251d63b957e) (0/92) and legacy HTTP redirect [http://lsme.ac.uk/](https://www.virustotal.com/gui/url/940095060c1c422ead5b5e7cc4a4ac999df32ad7360c898a52f488f3e1bf0845) (0/96).
* Academic & Policy Content:
  * Policy PDF: [https://lsme.ac.uk/wp-content/uploads/college-policies/LSME-Policy-Learning-Support-Policy-and-Procedure.pdf](https://www.virustotal.com/gui/url/96e83ea5fe5a3636889ca27772872f4da64cd9d71494549e7e5be095e3343a32) (0/94) - Standard institutional policy document.
  * HESA Data Collection Statement: [https://lsme.ac.uk/students/statement-for-hesa-data-collection/](https://www.virustotal.com/gui/url/725a7e013d2cf4659e7aa7005e2a19dd67f4b5efd536d4f91b48acfd169a684b) (0/98).
  * Educational Blog Posts: [https://lsme.ac.uk/blogs/the-three-3-domains-of-learning-cognitive-affective-and-psychomotor-caps-its-application-in-teaching-and-learning/](https://www.virustotal.com/gui/url/6e62d674f502b63b95a1a4269ef2782bb24fae69913aa8f4488fd72214acb8b8) (0/97), [https://lsme.ac.uk/blogs/the-three-3-domains-oflearning-cognitiveaffective-andpsychomotor-caps-itsapplication-in-teachingandlearning/](https://www.virustotal.com/gui/url/4726d31576158f7de57e93f4c33375a486c3295dfe16fc1b10a2f10ee8c0b48e) (0/97), and [https://lsme.ac.uk/blogs/delegation-the-impact-of-delegation-and-its-benefits/](https://www.virustotal.com/gui/url/34b0162f4e33885e04478329cc3b50bc6ecec6125542b514fee25e7298481ca6) (0/96).
  * Institutional Services & Portals: [https://eeh.lsme.ac.uk/](https://www.virustotal.com/gui/url/f73f6984cf7998905d43a7fedf84c0f0261b760b66f87294718dbfe9c362835c) (0/97), [https://lsme.ac.uk/vle/](https://www.virustotal.com/gui/url/2dce19b5c205d3973190ff87f1de6154102ff4d2067ddd39e675951e249b2480) (0/97), [https://lsme.ac.uk/students/wifi/](https://www.virustotal.com/gui/url/ae991b729f11f7285d7653babaa1efb5f0eeed5ae4c5d7a459faafff61262b6b) (0/97), [https://lsme.ac.uk/students/](https://www.virustotal.com/gui/url/1e5f69a120541f6b1aba3d69f7ef93903f203e63bfdf0e6a41d0bfbeef18fd8f) (0/94), [https://lsme.ac.uk/courses/undergraduate-courses/](https://www.virustotal.com/gui/url/43ff21a407a8575195560f5e2415c7ad6a105bc920f69dd956037ea713b56134) (0/92), [https://lsme.ac.uk/jobs/](https://www.virustotal.com/gui/url/4a0a9dac5556208b14c014393a3c47379ea7d78ba195f6b8f26cceda9399a68e) (0/90), and [https://lsme.ac.uk/courses/diplomas/](https://www.virustotal.com/gui/url/b4472b7c1c8b63439da923046c4be738a243094fad71e3a6c729d2907dfd6d78) (0/89).
  * Specific Associated Resource URL: [eb513b84c5719db1cdf36b8b1671a9cc6236e4ef0446bf9470aaea5e04c1028c](https://www.virustotal.com/gui/url/eb513b84c5719db1cdf36b8b1671a9cc6236e4ef0446bf9470aaea5e04c1028c) (Undetected).

### 3. IP Resolution Infrastructure Analysis
Historical and active IP resolutions illustrate standard cloud hosting migration:
* **Active Cloud Load Balancers / Hosting (2024 GCP Infrastructure):**
  * [34.149.36.179](https://www.virustotal.com/gui/ip-address/34.149.36.179) (Resolved 2024-10-10)
  * [35.227.194.51](https://www.virustotal.com/gui/ip-address/35.227.194.51) (Resolved 2024-07-28)
  * [35.244.153.44](https://www.virustotal.com/gui/ip-address/35.244.153.44) (Resolved 2024-06-14)
  * [35.190.31.54](https://www.virustotal.com/gui/ip-address/35.190.31.54) (Resolved 2024-06-14)
  * [34.120.190.48](https://www.virustotal.com/gui/ip-address/34.120.190.48) (Resolved 2024-06-14)
  * [34.160.17.71](https://www.virustotal.com/gui/ip-address/34.160.17.71) (Resolved 2024-05-22)
  * [34.149.120.3](https://www.virustotal.com/gui/ip-address/34.149.120.3) (Resolved 2024-04-28)
  * [34.160.81.203](https://www.virustotal.com/gui/ip-address/34.160.81.203) (Resolved 2024-04-06)
* **Historical Infrastructure (2018–2020):**
  * [35.214.51.9](https://www.virustotal.com/gui/ip-address/35.214.51.9) (Resolved 2020-10-28)
  * [77.104.181.250](https://www.virustotal.com/gui/ip-address/77.104.181.250) (Resolved 2019-11-18)
  * [185.11.240.169](https://www.virustotal.com/gui/ip-address/185.11.240.169) (Resolved 2018-11-08)

All IP resolutions align with standard web platform hosting and show no malicious associations.

---

## Target (DOMAIN): [lsme.ac.uk](https://www.virustotal.com/gui/domain/lsme.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://lsme.ac.uk/](https://www.virustotal.com/gui/url/f1ee7e61d71cd4165d1006d8f789d6cacb1a93a01c2c89240138b251d63b957e) *(Verdict: 0/92 malicious)*
  - [https://lsme.ac.uk/wp-content/uploads/college-policies/LSME-Policy-Learning-Support-Policy-and-Procedure.pdf](https://www.virustotal.com/gui/url/96e83ea5fe5a3636889ca27772872f4da64cd9d71494549e7e5be095e3343a32) *(Verdict: 0/94 malicious)*
  - [https://lsme.ac.uk/students/statement-for-hesa-data-collection/](https://www.virustotal.com/gui/url/725a7e013d2cf4659e7aa7005e2a19dd67f4b5efd536d4f91b48acfd169a684b) *(Verdict: 0/98 malicious)*
  - [https://lsme.ac.uk/blogs/the-three-3-domains-of-learning-cognitive-affective-and-psychomotor-caps-its-application-in-teaching-and-learning/](https://www.virustotal.com/gui/url/6e62d674f502b63b95a1a4269ef2782bb24fae69913aa8f4488fd72214acb8b8) *(Verdict: 0/97 malicious)*
  - [https://lsme.ac.uk/blogs/the-three-3-domains-oflearning-cognitiveaffective-andpsychomotor-caps-itsapplication-in-teachingandlearning/](https://www.virustotal.com/gui/url/4726d31576158f7de57e93f4c33375a486c3295dfe16fc1b10a2f10ee8c0b48e) *(Verdict: 0/97 malicious)*
  - [https://eeh.lsme.ac.uk/](https://www.virustotal.com/gui/url/f73f6984cf7998905d43a7fedf84c0f0261b760b66f87294718dbfe9c362835c) *(Verdict: 0/97 malicious)*
  - [https://lsme.ac.uk/vle/](https://www.virustotal.com/gui/url/2dce19b5c205d3973190ff87f1de6154102ff4d2067ddd39e675951e249b2480) *(Verdict: 0/97 malicious)*
  - [https://lsme.ac.uk/students/wifi/](https://www.virustotal.com/gui/url/ae991b729f11f7285d7653babaa1efb5f0eeed5ae4c5d7a459faafff61262b6b) *(Verdict: 0/97 malicious)*
  - [http://lsme.ac.uk/](https://www.virustotal.com/gui/url/940095060c1c422ead5b5e7cc4a4ac999df32ad7360c898a52f488f3e1bf0845) *(Verdict: 0/96 malicious)*
  - [https://lsme.ac.uk/blogs/delegation-the-impact-of-delegation-and-its-benefits/](https://www.virustotal.com/gui/url/34b0162f4e33885e04478329cc3b50bc6ecec6125542b514fee25e7298481ca6) *(Verdict: 0/96 malicious)*
  - [https://lsme.ac.uk/students/](https://www.virustotal.com/gui/url/1e5f69a120541f6b1aba3d69f7ef93903f203e63bfdf0e6a41d0bfbeef18fd8f) *(Verdict: 0/94 malicious)*
  - [https://lsme.ac.uk/courses/undergraduate-courses/](https://www.virustotal.com/gui/url/43ff21a407a8575195560f5e2415c7ad6a105bc920f69dd956037ea713b56134) *(Verdict: 0/92 malicious)*
  - [https://lsme.ac.uk/jobs/](https://www.virustotal.com/gui/url/4a0a9dac5556208b14c014393a3c47379ea7d78ba195f6b8f26cceda9399a68e) *(Verdict: 0/90 malicious)*
  - [https://lsme.ac.uk/courses/diplomas/](https://www.virustotal.com/gui/url/b4472b7c1c8b63439da923046c4be738a243094fad71e3a6c729d2907dfd6d78) *(Verdict: 0/89 malicious)*
  - [eb513b84c5719db1cdf36b8b1671a9cc6236e4ef0446bf9470aaea5e04c1028c](https://www.virustotal.com/gui/url/eb513b84c5719db1cdf36b8b1671a9cc6236e4ef0446bf9470aaea5e04c1028c) *(Verdict: Undetected)*
- **IP / Domain Resolutions**:
  - [34.149.36.179](https://www.virustotal.com/gui/ip-address/34.149.36.179) *(Date: 2024-10-10)*
  - [35.227.194.51](https://www.virustotal.com/gui/ip-address/35.227.194.51) *(Date: 2024-07-28)*
  - [35.244.153.44](https://www.virustotal.com/gui/ip-address/35.244.153.44) *(Date: 2024-06-14)*
  - [35.190.31.54](https://www.virustotal.com/gui/ip-address/35.190.31.54) *(Date: 2024-06-14)*
  - [34.120.190.48](https://www.virustotal.com/gui/ip-address/34.120.190.48) *(Date: 2024-06-14)*
  - [34.160.17.71](https://www.virustotal.com/gui/ip-address/34.160.17.71) *(Date: 2024-05-22)*
  - [34.149.120.3](https://www.virustotal.com/gui/ip-address/34.149.120.3) *(Date: 2024-04-28)*
  - [34.160.81.203](https://www.virustotal.com/gui/ip-address/34.160.81.203) *(Date: 2024-04-06)*
  - [35.214.51.9](https://www.virustotal.com/gui/ip-address/35.214.51.9) *(Date: 2020-10-28)*
  - [77.104.181.250](https://www.virustotal.com/gui/ip-address/77.104.181.250) *(Date: 2019-11-18)*
  - [185.11.240.169](https://www.virustotal.com/gui/ip-address/185.11.240.169) *(Date: 2018-11-08)*
- **Subdomains**:
  - [agents.lsme.ac.uk](https://www.virustotal.com/gui/domain/agents.lsme.ac.uk)
  - [eeh.lsme.ac.uk](https://www.virustotal.com/gui/domain/eeh.lsme.ac.uk)
  - [canvas.lsme.ac.uk](https://www.virustotal.com/gui/domain/canvas.lsme.ac.uk)
  - [mail.lsme.ac.uk](https://www.virustotal.com/gui/domain/mail.lsme.ac.uk)
  - [webmail.lsme.ac.uk](https://www.virustotal.com/gui/domain/webmail.lsme.ac.uk)
  - [www.lsme.ac.uk](https://www.virustotal.com/gui/domain/www.lsme.ac.uk)
  - [lsme.ac.uk](https://www.virustotal.com/gui/domain/lsme.ac.uk)
---