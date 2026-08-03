# GTI Analysis Report
Generated on: 2026-07-31 12:47:57


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Target Domain:** [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk)  
**Assessment Date:** 2026-07-31  
**Overall Risk Severity:** **NONE (0/91 Security Vendors Flagged)**  

---

## I. Executive Summary

A threat intelligence analysis was conducted on the domain [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk), a domain registered under the UK higher education/academic TLD (`.ac.uk`). Aggregated telemetry across 91 security engine vendors yielded zero detections, resulting in an overall verdict of **UNDETECTED** and an overall threat severity rating of **NONE**.

Key findings include:
* **Clean Reputation:** The target domain [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk) and its evaluated subdomains show no evidence of malicious behavior, malware hosting, command-and-control (C2) activity, or phishing operations.
* **Content Inspection:** All evaluated host paths—including dynamic WordPress pages (`/wp-content/`) and downloadable documentation (e.g., student brochures and policy PDFs)—were verified clear of malicious code across vendor telemetry engines (verdicts ranging from 0/79 to 0/97).
* **Infrastructure Footprint:** Operational subdomains indicate standard enterprise institutional network infrastructure (e.g., SIP/telephony, SMTP mail gateways, network proxies). Historical IP resolutions demonstrate cloud and host server hosting without active malicious threat associations.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry:
* **Identified Threat Actors:** **None.** No explicit threat actor attribution or known Advanced Persistent Threat (APT) groups have been linked to [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk).
* **Active Campaigns:** **None.** There are no indicators suggesting this domain is currently involved in or hijacked for malicious campaigns, watering hole attacks, or credential harvesting operations.

*Analyst Note:* While educational domains are frequently targeted for compromised subdomains or hosted web shell vectors, telemetry confirms [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk) currently maintains a clean security posture.

---

## III. Actionable Summary

### Priority Remediation & Security Recommendations
1. **Maintain DNS Hygiene & Domain Monitoring:** Ensure ongoing DNS monitoring for subdomains such as [proxy.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/proxy.foxesacademy.ac.uk) and [gateway.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/gateway.foxesacademy.ac.uk) to prevent unauthorized subdomain takeover or rogue record insertion.
2. **Web Content Management System (CMS) Hardening:** As paths indicate a WordPress backend (`/wp-content/`), ensure regular updates to plugins, core components, and strict administrative access controls to minimize vulnerability surface.

### Draft YARA Rules
Because no malicious payloads were identified during evaluation, the following proactive hunting rule is provided to inspect incoming PDF files hosted on institutional platforms (e.g., checking for suspicious executable objects or JavaScript actions inside uploaded document repositories):

```yara
rule Suspicious_PDF_Embedded_Payload {
    meta:
        description = "Detects PDF files containing potentially suspicious embedded JavaScript or launch actions"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_header = "%PDF-"
        $js1 = "/JS" ascii wide
        $js2 = "/JavaScript" ascii wide
        $action = "/AA" ascii wide
        $openaction = "/OpenAction" ascii wide
    condition:
        $pdf_header at 0 and any of ($js*) and any of ($action, $openaction)
}
```

### Network Blocklist Candidates
* **Malicious IPs / Domains:** **None.** Zero malicious network infrastructure candidates were flagged in this evaluation.
* **Monitored Infrastructure (Informational Context Only):**
  * Domain: [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk)
  * Historical IP Address: [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) (AWS Europe - 2021-10-13)
  * Historical IP Address: [185.151.30.137](https://www.virustotal.com/gui/ip-address/185.151.30.137) (2019-11-28)
  * Historical IP Address: [5.77.47.72](https://www.virustotal.com/gui/ip-address/5.77.47.72) (2019-02-17)

---

## IV. Key Threats Identified

A breakdown of findings categorized by severity:

### Critical Severity Threats
* *None Identified.*

### High Severity Threats
* *None Identified.*

### Medium / Low Severity Threats
* *None Identified.*

No active file hashes, binary threats, or malicious payloads were detected in association with [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk).

---

## V. Undetected/Benign Observations

Analysis of associated URLs and infrastructure confirms standard, benign educational enterprise behavior.

### Evaluated Infrastructure & Subdomains
The domain resolves to several functional subdomains standard for an academic institution:
* [www.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/www.foxesacademy.ac.uk) – Primary public web presence.
* [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk) – Apex domain.
* [smtp.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/smtp.foxesacademy.ac.uk) – Enterprise mail transfer agent host.
* [sip.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/sip.foxesacademy.ac.uk) – Session Initiation Protocol infrastructure (VoIP/Telephony).
* [gateway.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/gateway.foxesacademy.ac.uk) – Perimeter gateway server.
* [proxy.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/proxy.foxesacademy.ac.uk) – Internal/Outbound network proxy node.
* [nat.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/nat.foxesacademy.ac.uk) – Network Address Translation interface.

### Associated Web Resources & Documents
All scanned web paths and hosted document resources returned completely clean vendor evaluations:
* **Brochures and Documents:**
  * [https://foxesacademy.ac.uk/wp-content/uploads/2019/07/Foxes-Student-Brochure-05-06-19.pdf](https://www.virustotal.com/gui/url/3c1e00dba95bd725e83b5dead68c4558e2f94aa3dda9b6bd57150ee569625d24) *(Verdict: 0/89 malicious)*
  * [https://foxesacademy.ac.uk/wp-content/uploads/2020/09/welcome-booklet-20-21-1.pdf](https://www.virustotal.com/gui/url/1b5880ba336b66d0a8db6e91e57e1ee01db73701b10db2797ead8ee14630ffc9) *(Verdict: 0/88 malicious)*
  * [https://foxesacademy.ac.uk/wp-content/uploads/2021/02/AE13.-Promoting-Positive-Behaviour-Policy-Foxes.pdf](https://www.virustotal.com/gui/url/2f14e3d0195f7508325e6c94047a04e8f329a3317217b1a4f8361c21ba20a19a) *(Verdict: 0/85 malicious)*
* **Institutional Pages:**
  * [http://www.foxesacademy.ac.uk/](https://www.virustotal.com/gui/url/b6aa27d10ff6c2f9881f66ef0c4f6546dbd62b8d9da23e6c7bfe90cd5e6d430d) *(Verdict: 0/92 malicious)*
  * [http://foxesacademy.ac.uk/](https://www.virustotal.com/gui/url/88adf6252bfa578f8bc16eb669551d3c698b31f01984d5c8de58e852d1e3e062) *(Verdict: 0/97 malicious)*
  * [https://foxesacademy.ac.uk/](https://www.virustotal.com/gui/url/75ecac2a5124fcd4cab6065128419b9459434d7e0767cd1ab71d376ca27aba0d) *(Verdict: 0/87 malicious)*
  * [https://foxesacademy.ac.uk/open-day/](https://www.virustotal.com/gui/url/a7f23ce3131cc3109895cb9e1caca48f655eae2e0c8bfe8bec49783a8025ed52) *(Verdict: 0/93 malicious)*
  * [http://foxesacademy.ac.uk/foxes-academy-2/](https://www.virustotal.com/gui/url/d9c91ae5a8c2d697cbc9c461c911a61630701dd4710dcbcfbbd6c001236011ab) *(Verdict: 0/90 malicious)*
  * [https://foxesacademy.ac.uk/category/general/page/3/](https://www.virustotal.com/gui/url/03f17ff43bfef9101e5c1217c4e43bc5e0999509cc8f5a664420dff0ff5c2c5c) *(Verdict: 0/89 malicious)*
  * [https://foxesacademy.ac.uk/2019/02/18/foxes-on-bbcs-the-one-show/](https://www.virustotal.com/gui/url/cbc79ffdbfbba5a93f8fab9209a8bd7499068ef6d49e8554c2b11ed83f7f80e8) *(Verdict: 0/89 malicious)*
  * [https://foxesacademy.ac.uk/admissions/](https://www.virustotal.com/gui/url/953bd9b0f0af1ae496f8fcfb77b81e16ca3751edad9642ff4ec0fa6a72e36a93) *(Verdict: 0/83 malicious)*
  * [https://foxesacademy.ac.uk/nvq-hospitality-and-pathway-to-life-vocational/](https://www.virustotal.com/gui/url/eb0de92de3df02c6d14f1f09ae20b64e6007eb40038b23de3ec69cc20f67368a) *(Verdict: 0/79 malicious)*

**Conclusion:** The domain [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk) is currently benign and presents no measurable risk to enterprise infrastructure.

---

## Target (DOMAIN): [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.foxesacademy.ac.uk/](https://www.virustotal.com/gui/url/b6aa27d10ff6c2f9881f66ef0c4f6546dbd62b8d9da23e6c7bfe90cd5e6d430d) *(Verdict: 0/92 malicious)*
  - [http://foxesacademy.ac.uk/](https://www.virustotal.com/gui/url/88adf6252bfa578f8bc16eb669551d3c698b31f01984d5c8de58e852d1e3e062) *(Verdict: 0/97 malicious)*
  - [http://foxesacademy.ac.uk/foxes-academy-2/](https://www.virustotal.com/gui/url/d9c91ae5a8c2d697cbc9c461c911a61630701dd4710dcbcfbbd6c001236011ab) *(Verdict: 0/90 malicious)*
  - [https://foxesacademy.ac.uk/open-day/](https://www.virustotal.com/gui/url/a7f23ce3131cc3109895cb9e1caca48f655eae2e0c8bfe8bec49783a8025ed52) *(Verdict: 0/93 malicious)*
  - [https://foxesacademy.ac.uk/wp-content/uploads/2019/07/Foxes-Student-Brochure-05-06-19.pdf](https://www.virustotal.com/gui/url/3c1e00dba95bd725e83b5dead68c4558e2f94aa3dda9b6bd57150ee569625d24) *(Verdict: 0/89 malicious)*
  - [https://foxesacademy.ac.uk/category/general/page/3/](https://www.virustotal.com/gui/url/03f17ff43bfef9101e5c1217c4e43bc5e0999509cc8f5a664420dff0ff5c2c5c) *(Verdict: 0/89 malicious)*
  - [https://foxesacademy.ac.uk/2019/02/18/foxes-on-bbcs-the-one-show/](https://www.virustotal.com/gui/url/cbc79ffdbfbba5a93f8fab9209a8bd7499068ef6d49e8554c2b11ed83f7f80e8) *(Verdict: 0/89 malicious)*
  - [https://foxesacademy.ac.uk/wp-content/uploads/2020/09/welcome-booklet-20-21-1.pdf](https://www.virustotal.com/gui/url/1b5880ba336b66d0a8db6e91e57e1ee01db73701b10db2797ead8ee14630ffc9) *(Verdict: 0/88 malicious)*
  - [https://foxesacademy.ac.uk/](https://www.virustotal.com/gui/url/75ecac2a5124fcd4cab6065128419b9459434d7e0767cd1ab71d376ca27aba0d) *(Verdict: 0/87 malicious)*
  - [https://foxesacademy.ac.uk/wp-content/uploads/2021/02/AE13.-Promoting-Positive-Behaviour-Policy-Foxes.pdf](https://www.virustotal.com/gui/url/2f14e3d0195f7508325e6c94047a04e8f329a3317217b1a4f8361c21ba20a19a) *(Verdict: 0/85 malicious)*
  - [https://foxesacademy.ac.uk/admissions/](https://www.virustotal.com/gui/url/953bd9b0f0af1ae496f8fcfb77b81e16ca3751edad9642ff4ec0fa6a72e36a93) *(Verdict: 0/83 malicious)*
  - [https://foxesacademy.ac.uk/nvq-hospitality-and-pathway-to-life-vocational/](https://www.virustotal.com/gui/url/eb0de92de3df02c6d14f1f09ae20b64e6007eb40038b23de3ec69cc20f67368a) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2021-10-13)*
  - [185.151.30.137](https://www.virustotal.com/gui/ip-address/185.151.30.137) *(Date: 2019-11-28)*
  - [5.77.47.72](https://www.virustotal.com/gui/ip-address/5.77.47.72) *(Date: 2019-02-17)*
- **Subdomains**:
  - [proxy.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/proxy.foxesacademy.ac.uk)
  - [gateway.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/gateway.foxesacademy.ac.uk)
  - [sip.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/sip.foxesacademy.ac.uk)
  - [nat.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/nat.foxesacademy.ac.uk)
  - [smtp.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/smtp.foxesacademy.ac.uk)
  - [www.foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/www.foxesacademy.ac.uk)
  - [foxesacademy.ac.uk](https://www.virustotal.com/gui/domain/foxesacademy.ac.uk)
---