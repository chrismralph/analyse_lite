# GTI Analysis Report
Generated on: 2026-07-31 13:18:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for `mediprospects.ac.uk`

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the target domain [mediprospects.ac.uk](https://www.virustotal.com/gui/domain/mediprospects.ac.uk) based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). 

The overall threat assessment verdict for [mediprospects.ac.uk](https://www.virustotal.com/gui/domain/mediprospects.ac.uk) is **UNDETECTED**, with a **NONE** risk severity rating (0 out of 91 security vendors flagged this infrastructure as malicious). Analysis of the associated endpoints, subdomains, and host infrastructure indicates standard operational activity consistent with an accredited UK educational and training provider specializing in health, social care, and vocational courses.

Historical IP resolutions indicate server migration over time, with the domain currently resolving to [178.104.199.198](https://www.virustotal.com/gui/ip-address/178.104.199.198) (as of June 2026), having previously resolved to [159.65.90.12](https://www.virustotal.com/gui/ip-address/159.65.90.12) (May 2022) and [5.77.32.186](https://www.virustotal.com/gui/ip-address/5.77.32.186) (May 2020). None of the associated URLs or subdomains exhibit malicious activity, phishing campaigns, or web-based compromise at this time.

---

## II. Threat Actors and Campaigns

No active **Threat Actors** or tracked threat **Campaigns** were identified in connection with [mediprospects.ac.uk](https://www.virustotal.com/gui/domain/mediprospects.ac.uk) or its subdomains within the current threat intelligence dataset. 

While academic and educational domains (`.ac.uk`) are frequently targeted by threat actors for credential harvesting, spear-phishing, or legitimate infrastructure hijacking, no active exploitation, web shell placement, or malicious redirection was detected across the infrastructure. Continuous monitoring of subdomains—particularly legacy components such as [legacy-ilms.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/legacy-ilms.mediprospects.ac.uk)—is recommended to prevent unauthorized persistence or exploitation by opportunistic threat actors.

---

## III. Actionable Summary

### Key Recommendations
1. **Attack Surface Reduction**: Audit public access to sensitive administrative subdomains such as [staff.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/staff.mediprospects.ac.uk), [hr.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/hr.mediprospects.ac.uk), [hrm.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/hrm.mediprospects.ac.uk), [erp.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/erp.mediprospects.ac.uk), and [crm.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/crm.mediprospects.ac.uk). Ensure strict Multi-Factor Authentication (MFA) and IP whitelisting where appropriate.
2. **Decommission Legacy Assets**: Inspect [legacy-ilms.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/legacy-ilms.mediprospects.ac.uk) and [beta.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/beta.mediprospects.ac.uk) to ensure unmaintained legacy systems do not become vector targets for unpatched vulnerabilities.
3. **DNS Hygiene & Monitoring**: Implement DNS monitoring for unauthorized subdomains and monitor the resolution IPs ([178.104.199.198](https://www.virustotal.com/gui/ip-address/178.104.199.198), [159.65.90.12](https://www.virustotal.com/gui/ip-address/159.65.90.12), and [5.77.32.186](https://www.virustotal.com/gui/ip-address/5.77.32.186)) for anomalous routing.

### Network Observables / Blocklist Candidates (for Monitoring)
The following infrastructure endpoints should be monitored within SIEM/EDR environments for anomalous outbound requests or brand imitation:
* **Current Hosting IP**: [178.104.199.198](https://www.virustotal.com/gui/ip-address/178.104.199.198)
* **Historical IPs**: [159.65.90.12](https://www.virustotal.com/gui/ip-address/159.65.90.12), [5.77.32.186](https://www.virustotal.com/gui/ip-address/5.77.32.186)
* **Core Domain**: [mediprospects.ac.uk](https://www.virustotal.com/gui/domain/mediprospects.ac.uk)
* **Subdomain Candidates**: [campaigns.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/campaigns.mediprospects.ac.uk), [release.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/release.mediprospects.ac.uk)

### Threat Hunting YARA Rule Syntax
The following YARA rule is drafted for threat hunting teams to detect potential web scripts, credential harvesters, or payloads attempting to impersonate or embed references to [mediprospects.ac.uk](https://www.virustotal.com/gui/domain/mediprospects.ac.uk) infrastructure:

```yara
rule ThreatHunting_MediProspects_Domain_References {
    meta:
        description = "Detects embedded domain references to mediprospects.ac.uk infrastructure in suspicious scripts or binaries"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "mediprospects.ac.uk"

    strings:
        $domain = "mediprospects.ac.uk" ascii wide nocase
        $sub1 = "campaigns.mediprospects.ac.uk" ascii wide nocase
        $sub2 = "legacy-ilms.mediprospects.ac.uk" ascii wide nocase
        $login_path = "/login" ascii wide
        $phish_pattern = "Access to HE Nursing" ascii wide

    condition:
        $domain or any of ($sub*) or ($login_path and $phish_pattern)
}
```

---

## IV. Key Threats Identified

No malicious files, malware binaries, or high-severity threat artifacts were discovered within the aggregated dataset for [mediprospects.ac.uk](https://www.virustotal.com/gui/domain/mediprospects.ac.uk). 

| Severity | Count | Details |
| :--- | :--- | :--- |
| **Critical** | 0 | No critical threats found. |
| **High** | 0 | No high-severity malicious samples or phishing hosts found. |
| **Medium** | 0 | No suspicious files or suspicious network activity flagged. |
| **Low / Info** | 0 | No malicious indicators detected. |

---

## V. Undetected/Benign Observations

All endpoints, URLs, and subdomains analyzed returned clean scores across all participating threat intelligence and antivirus security engines.

### 1. Evaluated Web Pages & URLs
The following URLs were evaluated and confirmed to be clean and non-malicious:
* [https://mediprospects.ac.uk/](https://www.virustotal.com/gui/url/abbebbfa0196c51122ff760855472ffbd8202628e5dc689b3ed31a16e179e366) *(Verdict: 0/96 malicious)*
* [http://mediprospects.ac.uk/](https://www.virustotal.com/gui/url/5291035e11a4d78249e5743a591c981cc7ba968eb86de0553b8715d70270b317) *(Verdict: 0/96 malicious)*
* [https://mediprospects.ac.uk/learning-with-mediprospects/](https://www.virustotal.com/gui/url/96346e4d14b78d0f4e0215ae8524b0fbc6464f07a5928d74a8af19edadde20e0) *(Verdict: 0/95 malicious)*
* [https://mediprospects.ac.uk/v2/course/access-to-he-nursing-midwifery](https://www.virustotal.com/gui/url/74337f6e8edc18cc6595c438f0898728602f321b8209cf47f4d8f7486d9adecb) *(Verdict: 0/92 malicious)*
* [https://mediprospects.ac.uk/login](https://www.virustotal.com/gui/url/a95a2fb34d227be522b0468a48329f677de963547581594e18df9075fdf98c34) *(Verdict: 0/90 malicious)*
* [https://mediprospects.ac.uk/course-enquiry/](https://www.virustotal.com/gui/url/bb9be464635b62f13ded4bff92ae62fa539e16d06ec0a0c3f5d9406cfa8dd752) *(Verdict: 0/90 malicious)*
* [https://mediprospects.ac.uk/v2/find-a-course](https://www.virustotal.com/gui/url/3efecfab6945790fffd92d8676a039dd1dfb5ac19ee407ce08f220c57897d2a8) *(Verdict: 0/88 malicious)*
* [https://mediprospects.ac.uk/apprenticeships/apprenticeship-in-pharmacy/](https://www.virustotal.com/gui/url/89c8d8e2560ec2fc26e05ad05533e15be355e80695b7f8ca9588b7556e5eb235) *(Verdict: 0/88 malicious)*

### 2. Subdomain Infrastructure Analysis
The organizational subdomains associated with [mediprospects.ac.uk](https://www.virustotal.com/gui/domain/mediprospects.ac.uk) represent standard administrative, portal, educational, and internal tooling resources:
* **AI & Learning Systems**: [ai360degree.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/ai360degree.mediprospects.ac.uk), [legacy-ilms.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/legacy-ilms.mediprospects.ac.uk)
* **Operational & Corporate Portals**: [staff.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/staff.mediprospects.ac.uk), [hr.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/hr.mediprospects.ac.uk), [hrm.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/hrm.mediprospects.ac.uk), [erp.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/erp.mediprospects.ac.uk), [crm.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/crm.mediprospects.ac.uk)
* **Marketing & System Release Operations**: [campaigns.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/campaigns.mediprospects.ac.uk), [release.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/release.mediprospects.ac.uk), [beta.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/beta.mediprospects.ac.uk)
* **Communications & Academic Services**: [chat.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/chat.mediprospects.ac.uk), [ac.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/ac.mediprospects.ac.uk), [ees.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/ees.mediprospects.ac.uk), [ia.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/ia.mediprospects.ac.uk)

### 3. Network Resolution History
The domain infrastructure has maintained standard IP hosting over time:
* **Current Primary IP**: [178.104.199.198](https://www.virustotal.com/gui/ip-address/178.104.199.198) (First observed 2026-06-23)
* **Historical IP (2022)**: [159.65.90.12](https://www.virustotal.com/gui/ip-address/159.65.90.12) (DigitalOcean IP space)
* **Historical IP (2020)**: [5.77.32.186](https://www.virustotal.com/gui/ip-address/5.77.32.186)

---

## Target (DOMAIN): [mediprospects.ac.uk](https://www.virustotal.com/gui/domain/mediprospects.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mediprospects.ac.uk/](https://www.virustotal.com/gui/url/abbebbfa0196c51122ff760855472ffbd8202628e5dc689b3ed31a16e179e366) *(Verdict: 0/96 malicious)*
  - [http://mediprospects.ac.uk/](https://www.virustotal.com/gui/url/5291035e11a4d78249e5743a591c981cc7ba968eb86de0553b8715d70270b317) *(Verdict: 0/96 malicious)*
  - [https://mediprospects.ac.uk/learning-with-mediprospects/](https://www.virustotal.com/gui/url/96346e4d14b78d0f4e0215ae8524b0fbc6464f07a5928d74a8af19edadde20e0) *(Verdict: 0/95 malicious)*
  - [https://mediprospects.ac.uk/v2/course/access-to-he-nursing-midwifery](https://www.virustotal.com/gui/url/74337f6e8edc18cc6595c438f0898728602f321b8209cf47f4d8f7486d9adecb) *(Verdict: 0/92 malicious)*
  - [https://mediprospects.ac.uk/login](https://www.virustotal.com/gui/url/a95a2fb34d227be522b0468a48329f677de963547581594e18df9075fdf98c34) *(Verdict: 0/90 malicious)*
  - [https://mediprospects.ac.uk/course-enquiry/](https://www.virustotal.com/gui/url/bb9be464635b62f13ded4bff92ae62fa539e16d06ec0a0c3f5d9406cfa8dd752) *(Verdict: 0/90 malicious)*
  - [https://mediprospects.ac.uk/v2/find-a-course](https://www.virustotal.com/gui/url/3efecfab6945790fffd92d8676a039dd1dfb5ac19ee407ce08f220c57897d2a8) *(Verdict: 0/88 malicious)*
  - [https://mediprospects.ac.uk/apprenticeships/apprenticeship-in-pharmacy/](https://www.virustotal.com/gui/url/89c8d8e2560ec2fc26e05ad05533e15be355e80695b7f8ca9588b7556e5eb235) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [178.104.199.198](https://www.virustotal.com/gui/ip-address/178.104.199.198) *(Date: 2026-06-23)*
  - [159.65.90.12](https://www.virustotal.com/gui/ip-address/159.65.90.12) *(Date: 2022-05-31)*
  - [5.77.32.186](https://www.virustotal.com/gui/ip-address/5.77.32.186) *(Date: 2020-05-12)*
- **Subdomains**:
  - [ai360degree.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/ai360degree.mediprospects.ac.uk)
  - [campaigns.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/campaigns.mediprospects.ac.uk)
  - [release.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/release.mediprospects.ac.uk)
  - [legacy-ilms.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/legacy-ilms.mediprospects.ac.uk)
  - [ac.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/ac.mediprospects.ac.uk)
  - [beta.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/beta.mediprospects.ac.uk)
  - [staff.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/staff.mediprospects.ac.uk)
  - [chat.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/chat.mediprospects.ac.uk)
  - [mediprospects.ac.uk](https://www.virustotal.com/gui/domain/mediprospects.ac.uk)
  - [hr.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/hr.mediprospects.ac.uk)
  - [ees.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/ees.mediprospects.ac.uk)
  - [erp.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/erp.mediprospects.ac.uk)
  - [ia.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/ia.mediprospects.ac.uk)
  - [crm.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/crm.mediprospects.ac.uk)
  - [hrm.mediprospects.ac.uk](https://www.virustotal.com/gui/domain/hrm.mediprospects.ac.uk)
---