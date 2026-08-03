# GTI Analysis Report
Generated on: 2026-07-31 12:56:19


## Executive AI Risk Report (Gemini)
# Threat Intelligence Risk Report: Domain Telemetry Analysis

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/cam-pgmc.ac.uk) (Cambridge Postgraduate Medical Centre). Based on real-time threat telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI), the domain currently exhibits a **NONE / BENIGN** threat severity score with a detection ratio of **0/91 security vendor flags**.

The evaluation analyzed historical IP resolutions, associated web endpoints, subdomains, and communicating infrastructure. Current telemetry indicates no malicious activity, malware distribution, phishing hosting, or command-and-control (C2) communications linked to [cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/cam-pgmc.ac.uk). Historical DNS resolutions link the domain to three distinct IP addresses: [51.38.83.197](https://www.virustotal.com/gui/ip-address/51.38.83.197), [87.247.241.226](https://www.virustotal.com/gui/ip-address/87.247.241.226), and [95.142.159.11](https://www.virustotal.com/gui/ip-address/95.142.159.11).

While the overall threat level is negligible, academic and medical educational portals are frequently targeted by threat actors for credential harvesting, sub-domain hijacking, and web application exploitation. Continuous posture monitoring is recommended.

---

## II. Threat Actors and Campaigns

### Explicit Threat Actor Analysis
Currently, **no active Threat Actors** have been attributed to or associated with [cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/cam-pgmc.ac.uk) within the analyzed dataset. 

### Campaign Analysis
No active or historical malware campaigns, targeted spear-phishing operations, or cyber espionage activities were flagged in relation to this domain or its sub-domains.

*Analyst Note:* While no active campaigns exist, educational and medical sector portals featuring online registration modules—such as [http://cam-pgmc.ac.uk/public/applications/paftas-2024/register](https://www.virustotal.com/gui/url/d666043414cd86063e85d159db4d9ceeebacf3a89d9a5f3a0c7e32229f537f6b)—remain attractive soft targets for opportunistic actors attempting web application exploitation or payment/credential spoofing.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations
1. **Domain & Subdomain Monitoring**: Implement routine Certificate Transparency (CT) log and DNS monitoring across key subdomains such as [govpay-ipn.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/govpay-ipn.cam-pgmc.ac.uk) and [mail.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/mail.cam-pgmc.ac.uk) to prevent subdomain takeover or unauthorized infrastructure changes.
2. **Web Application Hardening**: Ensure strict patching and Content Security Policies (CSP) on dynamic endpoints such as [https://cam-pgmc.ac.uk/public/index.php/courses/simulation-cambridge-airway-training-15-march-2022](https://www.virustotal.com/gui/url/fabcf91f7bb46559dc974ba96d7a7ac7d4307dafc3c59a2c56fc480a18a484ae) to prevent SQLi and XSS injection vectors.
3. **Infrastructure Auditing**: Review legacy IP bindings, specifically legacy IP assignments [87.247.241.226](https://www.virustotal.com/gui/ip-address/87.247.241.226) and [95.142.159.11](https://www.virustotal.com/gui/ip-address/95.142.159.11), to ensure decommissioned infrastructure does not remain pointably routed.

### Proactive Threat Hunting YARA Rule Syntax
Because no malicious payloads were identified in the telemetry, the following proactive threat-hunting YARA rule is drafted to detect potential web-shell deployments or unauthorized credential-harvesting scripts attempting to impersonate or embed within the portal framework.

```yara
rule Proactive_Academic_Portal_Integrity_Check {
    meta:
        description = "Detects unauthorized or suspicious form handlers and potential webshells targeting academic portals"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "cam-pgmc.ac.uk" ascii wide
        $register_path = "paftas-2024" ascii wide
        $php_eval = "eval(base64_decode(" ascii wide
        $passthru = "passthru(" ascii wide
        $cmd = "shell_exec(" ascii wide
    condition:
        $domain and ($php_eval or $passthru or $cmd)
}
```

### Network Blocklist Candidates
* **Malicious IPs**: **None**. Current telemetry reveals no malicious IP indicators requiring external blocking.
* **Malicious Domains**: **None**.
* **Monitored / Internal Routing Infrastructure (Allowlist/Monitor)**:
  * [51.38.83.197](https://www.virustotal.com/gui/ip-address/51.38.83.197) *(Active DNS Resolution)*
  * [87.247.241.226](https://www.virustotal.com/gui/ip-address/87.247.241.226) *(Historical DNS Resolution)*
  * [95.142.159.11](https://www.virustotal.com/gui/ip-address/95.142.159.11) *(Historical DNS Resolution)*

---

## IV. Key Threats Identified

A thorough review of files and hashes linked to the target infrastructure was conducted.

| Severity Level | Threat Details / File Hash | Vendor Verdict | Description |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None Identified | N/A | No critical files or malicious payloads detected. |
| **HIGH** | None Identified | N/A | No high-risk threats detected. |
| **MEDIUM** | None Identified | N/A | No medium-risk threats detected. |
| **LOW** | None Identified | N/A | No low-risk malicious indicators detected. |

---

## V. Undetected/Benign Observations

All observed endpoints, subdomains, and network relationships returned clean scores across security vendors. Below is the detailed breakdown of benign elements analyzed:

### 1. Evaluated Domain Infrastructure
* Target Primary Domain: [cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/cam-pgmc.ac.uk) (0/91 Vendors Flagged as Malicious)

### 2. Associated Subdomains (All Undetected / Benign)
* [govpay-ipn.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/govpay-ipn.cam-pgmc.ac.uk) – Payment Gateway Notification Endpoint
* [elearning.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/elearning.cam-pgmc.ac.uk) – Educational Portal Host
* [mail.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/mail.cam-pgmc.ac.uk) – Mail Server Endpoint
* [link.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/link.cam-pgmc.ac.uk) – Shortening/Redirection Host
* [training.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/training.cam-pgmc.ac.uk) – Medical Training Infrastructure
* [wikify.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/wikify.cam-pgmc.ac.uk) – Documentation Wiki Server
* [fyguide.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/fyguide.cam-pgmc.ac.uk) – Foundation Year Guide Subdomain
* [gpstr.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/gpstr.cam-pgmc.ac.uk) – GP Specialist Training Portal
* [www.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/www.cam-pgmc.ac.uk) – Primary Web Server Subdomain

### 3. Contacted Web URLs
* [http://www.cam-pgmc.ac.uk/](https://www.virustotal.com/gui/url/cfcd7b94d95a0b5a5b9ae67ec85c0165cb41ed2b2aaefb06ec4271a876ccadc5) *(0/94 vendors)*
* [http://elearning.cam-pgmc.ac.uk/](https://www.virustotal.com/gui/url/c97f7c6867cb091388293b2dcdb64a171ef68938b9c45088ab818b9552afddc5) *(0/94 vendors)*
* [http://cam-pgmc.ac.uk/](https://www.virustotal.com/gui/url/8bf598d028ebf07418a94431cb66ce10f7dd3714f53fa984802ef5d1a653e437) *(0/94 vendors)*
* [https://elearning.cam-pgmc.ac.uk/](https://www.virustotal.com/gui/url/a63e625ab9a0af9f1f28e4325a7feff98cb630bd6eca1224196fc577c95725db) *(0/94 vendors)*
* [https://cam-pgmc.ac.uk/](https://www.virustotal.com/gui/url/f919ea5ff434790d4945f4f1ae91df56adf4468078d4d5ba5c18dcfbe06cf6e3) *(0/97 vendors)*
* [http://cam-pgmc.ac.uk/public/applications/paftas-2024/register](https://www.virustotal.com/gui/url/d666043414cd86063e85d159db4d9ceeebacf3a89d9a5f3a0c7e32229f537f6b) *(0/92 vendors)*
* [https://cam-pgmc.ac.uk/public/index.php/courses/simulation-cambridge-airway-training-15-march-2022](https://www.virustotal.com/gui/url/fabcf91f7bb46559dc974ba96d7a7ac7d4307dafc3c59a2c56fc480a18a484ae) *(0/93 vendors)*

### 4. IP Resolution History
* [51.38.83.197](https://www.virustotal.com/gui/ip-address/51.38.83.197) – Most recent resolution date (2024-11-25)
* [87.247.241.226](https://www.virustotal.com/gui/ip-address/87.247.241.226) – Historical resolution date (2019-12-10)
* [95.142.159.11](https://www.virustotal.com/gui/ip-address/95.142.159.11) – Historical resolution date (2019-03-01)

**Conclusion**: Domain [cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/cam-pgmc.ac.uk) presents no direct security concerns at this time. Routine monitoring of subdomains and active web services remains standard operational best practice.

---

## Target (DOMAIN): [cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/cam-pgmc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.cam-pgmc.ac.uk/](https://www.virustotal.com/gui/url/cfcd7b94d95a0b5a5b9ae67ec85c0165cb41ed2b2aaefb06ec4271a876ccadc5) *(Verdict: 0/94 malicious)*
  - [http://elearning.cam-pgmc.ac.uk/](https://www.virustotal.com/gui/url/c97f7c6867cb091388293b2dcdb64a171ef68938b9c45088ab818b9552afddc5) *(Verdict: 0/94 malicious)*
  - [http://cam-pgmc.ac.uk/](https://www.virustotal.com/gui/url/8bf598d028ebf07418a94431cb66ce10f7dd3714f53fa984802ef5d1a653e437) *(Verdict: 0/94 malicious)*
  - [https://elearning.cam-pgmc.ac.uk/](https://www.virustotal.com/gui/url/a63e625ab9a0af9f1f28e4325a7feff98cb630bd6eca1224196fc577c95725db) *(Verdict: 0/94 malicious)*
  - [https://cam-pgmc.ac.uk/](https://www.virustotal.com/gui/url/f919ea5ff434790d4945f4f1ae91df56adf4468078d4d5ba5c18dcfbe06cf6e3) *(Verdict: 0/97 malicious)*
  - [http://cam-pgmc.ac.uk/public/applications/paftas-2024/register](https://www.virustotal.com/gui/url/d666043414cd86063e85d159db4d9ceeebacf3a89d9a5f3a0c7e32229f537f6b) *(Verdict: 0/92 malicious)*
  - [https://cam-pgmc.ac.uk/public/index.php/courses/simulation-cambridge-airway-training-15-march-2022](https://www.virustotal.com/gui/url/fabcf91f7bb46559dc974ba96d7a7ac7d4307dafc3c59a2c56fc480a18a484ae) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [51.38.83.197](https://www.virustotal.com/gui/ip-address/51.38.83.197) *(Date: 2024-11-25)*
  - [87.247.241.226](https://www.virustotal.com/gui/ip-address/87.247.241.226) *(Date: 2019-12-10)*
  - [95.142.159.11](https://www.virustotal.com/gui/ip-address/95.142.159.11) *(Date: 2019-03-01)*
- **Subdomains**:
  - [govpay-ipn.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/govpay-ipn.cam-pgmc.ac.uk)
  - [link.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/link.cam-pgmc.ac.uk)
  - [mail.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/mail.cam-pgmc.ac.uk)
  - [training.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/training.cam-pgmc.ac.uk)
  - [wikify.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/wikify.cam-pgmc.ac.uk)
  - [fyguide.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/fyguide.cam-pgmc.ac.uk)
  - [gpstr.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/gpstr.cam-pgmc.ac.uk)
  - [elearning.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/elearning.cam-pgmc.ac.uk)
  - [cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/cam-pgmc.ac.uk)
  - [www.cam-pgmc.ac.uk](https://www.virustotal.com/gui/domain/www.cam-pgmc.ac.uk)
---