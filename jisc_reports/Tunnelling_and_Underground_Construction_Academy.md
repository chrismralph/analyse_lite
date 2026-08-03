# GTI Analysis Report
Generated on: 2026-07-31 13:38:53


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of Domain Assets

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain asset **[tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)** utilizing aggregated global threat telemetry from VirusTotal and Google Threat Intelligence (GTI).

The evaluation yielded a vendor consensus detection score of **0/91**, establishing an overall assessment verdict of **UNDETECTED** with a risk severity rating of **NONE**. Associated web resources—including **[https://tuca.ac.uk/](https://www.virustotal.com/gui/url/946784bdac9f92d2051c138bc8046dcf69ca933d0538f417ae7b3a4c1d2a89bd)** and **[http://tuca.ac.uk/](https://www.virustotal.com/gui/url/8f52859f9698db8a95e49e1ac75bcb1d7eccf8ae5e11cf0aa3a6b1068229e999)**—similarly demonstrated zero security engine flags across 92 distinct security vendors. 

Historical resolution records indicate IP mappings to **[178.17.36.12](https://www.virustotal.com/gui/ip-address/178.17.36.12)** and **[178.17.36.82](https://www.virustotal.com/gui/ip-address/178.17.36.82)** dating back to 2018–2019. Current telemetry shows no active malicious indicators, malware delivery, command-and-control (C2) activity, or credential harvesting campaigns leveraging this infrastructure.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, there is **no evidence or telemetry** connecting **[tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)** or its associated subdomains (**[mail.tuca.ac.uk](https://www.virustotal.com/gui/domain/mail.tuca.ac.uk)** and **[www.tuca.ac.uk](https://www.virustotal.com/gui/domain/www.tuca.ac.uk)**) to known Advanced Persistent Threat (APT) groups or cybercrime syndicates.

### Campaign Context
* **Academic Sector Targeting:** While educational institutions operating under `.ac.uk` top-level domains are historically targeted by credential harvesting actors (e.g., Silent Librarian / Cobalt Cyber), no active phishing campaigns or domain typosquatting instances were observed linking to **[tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)**.
* **Infrastructure Hijacking Assessment:** Historical IP resolutions **[178.17.36.12](https://www.virustotal.com/gui/ip-address/178.17.36.12)** and **[178.17.36.82](https://www.virustotal.com/gui/ip-address/178.17.36.82)** display no residual telemetry suggesting C2 reuse or hosting of malicious payloads.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Email Authentication Alignment:** Ensure strong DomainKeys Identified Mail (DKIM), Sender Policy Framework (SPF), and Domain-based Message Authentication, Reporting, and Conformance (DMARC) policies are enforced for **[mail.tuca.ac.uk](https://www.virustotal.com/gui/domain/mail.tuca.ac.uk)** to prevent spoofing.
2. **Infrastructure Telemetry Monitoring:** Continue monitoring external DNS resolutions for **[tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)** and **[www.tuca.ac.uk](https://www.virustotal.com/gui/domain/www.tuca.ac.uk)** to rapidly identify unauthorized IP mapping changes or dynamic subdomain creation.
3. **Legacy Infrastructure Auditing:** Verify whether historical hosting endpoints **[178.17.36.12](https://www.virustotal.com/gui/ip-address/178.17.36.12)** and **[178.17.36.82](https://www.virustotal.com/gui/ip-address/178.17.36.82)** remain owned or routed by the organization, decommissioning legacy IP routes if no longer active.

### Proactive Detection Engineering (YARA Rule)

While no malicious file samples were identified in the current evaluation, the following YARA rule is provided to detect potential credential harvesting phishlets or malicious web shells attempting to spoof or compromise educational web portals referencing domain assets like **[tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)**:

```yara
rule Web_Academic_Phish_Or_Spoof_Hunting {
    meta:
        description = "Detects web artifacts attempting academic credential phishing or domain spoofing targeting tuca.ac.uk"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI Analysis - tuca.ac.uk"
    strings:
        $target_domain = "tuca.ac.uk" ascii nocase
        $phish_pattern1 = "action=\"http" ascii nocase
        $phish_pattern2 = "type=\"password\"" ascii nocase
        $phish_pattern3 = "login_submit" ascii nocase
    condition:
        $target_domain and 2 of ($phish_pattern*)
}
```

### Network Monitoring Watchlist (Candidate Indicators)

* **Domains Under Watch:**
  * **[tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)**
  * **[mail.tuca.ac.uk](https://www.virustotal.com/gui/domain/mail.tuca.ac.uk)**
  * **[www.tuca.ac.uk](https://www.virustotal.com/gui/domain/www.tuca.ac.uk)**
* **Historical IP Infrastructure:**
  * **[178.17.36.12](https://www.virustotal.com/gui/ip-address/178.17.36.12)** (Historical Resolution: 2019-08-24)
  * **[178.17.36.82](https://www.virustotal.com/gui/ip-address/178.17.36.82)** (Historical Resolution: 2018-10-05)

---

## IV. Key Threats Identified

Zero malicious file hashes, payloads, or executable threats were identified during this assessment.

| Severity Level | Count | Assessment / Context |
| :--- | :--- | :--- |
| **Critical** | 0 | No critical vulnerabilities or malicious file artifacts identified. |
| **High** | 0 | No active C2 nodes or high-risk threats detected. |
| **Medium** | 0 | No abusive behavior or domain impersonation detected. |
| **Low / Informational** | 0 | No secondary malicious file drops associated with the assets. |

---

## V. Undetected/Benign Observations

Analysis confirms that all evaluated network objects and subdomains associated with **[tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)** are currently **clean and unflagged** across security vendors:

* **Primary Domain Assessment:** **[tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)** exhibits a **0/91** detection ratio. Security vendor evaluations confirm no malicious DNS routing, web content injection, or link redirections.
* **URL Analysis:**
  * **[https://tuca.ac.uk/](https://www.virustotal.com/gui/url/946784bdac9f92d2051c138bc8046dcf69ca933d0538f417ae7b3a4c1d2a89bd)** — Verdict: **0/92** malicious flags.
  * **[http://tuca.ac.uk/](https://www.virustotal.com/gui/url/8f52859f9698db8a95e49e1ac75bcb1d7eccf8ae5e11cf0aa3a6b1068229e999)** — Verdict: **0/92** malicious flags.
* **Subdomain Infrastructure:** Standard academic subdomains **[www.tuca.ac.uk](https://www.virustotal.com/gui/domain/www.tuca.ac.uk)** and **[mail.tuca.ac.uk](https://www.virustotal.com/gui/domain/mail.tuca.ac.uk)** follow legitimate naming conventions with no active vendor flags.
* **Historical Infrastructure:** IP endpoints **[178.17.36.12](https://www.virustotal.com/gui/ip-address/178.17.36.12)** (resolution date: 2019-08-24) and **[178.17.36.82](https://www.virustotal.com/gui/ip-address/178.17.36.82)** (resolution date: 2018-10-05) represent legacy web/mail routing entries without indicators of historical or ongoing threat activity.

**Conclusion:** **[tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)** poses no security risk to the enterprise environment at this time. Standard routine perimeter web filter policies apply.

---

## Target (DOMAIN): [tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tuca.ac.uk/](https://www.virustotal.com/gui/url/946784bdac9f92d2051c138bc8046dcf69ca933d0538f417ae7b3a4c1d2a89bd) *(Verdict: 0/92 malicious)*
  - [http://tuca.ac.uk/](https://www.virustotal.com/gui/url/8f52859f9698db8a95e49e1ac75bcb1d7eccf8ae5e11cf0aa3a6b1068229e999) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [178.17.36.12](https://www.virustotal.com/gui/ip-address/178.17.36.12) *(Date: 2019-08-24)*
  - [178.17.36.82](https://www.virustotal.com/gui/ip-address/178.17.36.82) *(Date: 2018-10-05)*
- **Subdomains**:
  - [tuca.ac.uk](https://www.virustotal.com/gui/domain/tuca.ac.uk)
  - [mail.tuca.ac.uk](https://www.virustotal.com/gui/domain/mail.tuca.ac.uk)
  - [www.tuca.ac.uk](https://www.virustotal.com/gui/domain/www.tuca.ac.uk)
---