# GTI Analysis Report
Generated on: 2026-07-31 12:55:15


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT: THREAT INTELLIGENCE EVALUATION

**Date of Analysis:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Infrastructure:** UK Higher Education / Academic Shared Services Infrastructure ([bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk) & [fehesorp.ac.uk](https://www.virustotal.com/gui/domain/fehesorp.ac.uk))

---

## I. Executive Summary

A comprehensive threat intelligence synthesis was conducted across aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI) targeting academic/higher education financial administration domains: [bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk) (British Universities Finance Directors Group) and [fehesorp.ac.uk](https://www.virustotal.com/gui/domain/fehesorp.ac.uk) (Further Education and Higher Education Shared Services).

### Key Findings & Trends
1. **Low Technical Threat Severity**: Both primary target domains—[bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk) and [fehesorp.ac.uk](https://www.virustotal.com/gui/domain/fehesorp.ac.uk)—currently hold a **0/91 vendor detection ratio** (**UNDETECTED** assessment, **NONE** severity rating).
2. **Document Infrastructure Interactions**: Communication telemetry links the primary domain [bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk) to a Word document located in a local user's temp path: [C:\Users\user\AppData\Local\Temp\yu2jd0wq.sre\06031\C06031 General guidance for tables.docx (e1eb6cd1c786...)](https://www.virustotal.com/gui/file/e1eb6cd1c78658a3a61d90d6c9d63ada0b11da5a6d5823454d45c1d15034ad11). This document currently yields a 0/75 vendor malicious detection score.
3. **Infrastructure Resolution Evolution**: Infrastructure historical IP tracking reveals dynamic hosting changes over time. Domain [bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk) transitioned through IP blocks including [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156) (2019), [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) (2020), [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) (2024), to its most recent resolution [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) (December 2025). Domain [fehesorp.ac.uk](https://www.virustotal.com/gui/domain/fehesorp.ac.uk) resolved historically to [158.125.161.120](https://www.virustotal.com/gui/ip-address/158.125.161.120).
4. **Risk Assessment**: While no security vendors have classified these assets as malicious, higher education financial networks are frequent high-value targets for Spear-Phishing, Business Email Compromise (BEC), and supply chain redirection tactics.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based on available GTI engine analytics and host telemetry, **no explicit Threat Actors or Advanced Persistent Threat (APT) groups** are directly attributed to [bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk) or [fehesorp.ac.uk](https://www.virustotal.com/gui/domain/fehesorp.ac.uk) at this time.

### Campaign Analysis
Although active malicious campaigns were not observed in the dataset:
* **Targeting Profile Analysis**: [bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk) represents a crucial hub for finance executives in UK higher education. Threat actors frequently exploit sector-specific administrative hubs to gather reconnaissance or execute social engineering attacks.
* **Email & Link Services Exposure**: The presence of subdomains such as [url76.bufdg.ac.uk](https://www.virustotal.com/gui/domain/url76.bufdg.ac.uk) (typically associated with email delivery and link-tracking infrastructure like SendGrid) and endpoints such as [http://bufdg.ac.uk/Services/Members.svc](https://www.virustotal.com/gui/url/ca71e435f103bb8d711c1cf7ce0c14f0af670f1bc156b07250403f53378adbcd) indicates potential exposure to credential harvesting campaigns targeting member login portals or legitimate communication channels.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Endpoint Process Monitoring**: Monitor temporary execution directories (e.g., `AppData\Local\Temp\*`) for unauthorized Word document extractions or remote template loading linked to files such as [C:\Users\user\AppData\Local\Temp\yu2jd0wq.sre\06031\C06031 General guidance for tables.docx (e1eb6cd1c786...)](https://www.virustotal.com/gui/file/e1eb6cd1c78658a3a61d90d6c9d63ada0b11da5a6d5823454d45c1d15034ad11).
2. **Subdomain and Service Audit**: Perform regular security assessments on subdomains including [url76.bufdg.ac.uk](https://www.virustotal.com/gui/domain/url76.bufdg.ac.uk) and web service endpoints such as [http://bufdg.ac.uk/Services/Members.svc](https://www.virustotal.com/gui/url/ca71e435f103bb8d711c1cf7ce0c14f0af670f1bc156b07250403f53378adbcd) to protect against authentication bypass or SOAP service vulnerabilities.
3. **Egress & DNS Telemetry Watchlists**: Monitor network traffic contacting historical IP infrastructure to ensure legacy hosting environments are not utilized for unauthorized host pivoting.

### Detection Rule (YARA Syntax)

The following draft YARA rule is designed to inspect document artifacts originating from temporary working directories that mirror academic/finance administrative document structures:

```yara
rule Detect_Academic_Guidance_Doc_In_Temp {
    meta:
        description = "Detects Office XML document structures matching guidance documentation isolated in temporary application directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/file/e1eb6cd1c78658a3a61d90d6c9d63ada0b11da5a6d5823454d45c1d15034ad11"
        sample_hash = "e1eb6cd1c78658a3a61d90d6c9d63ada0b11da5a6d5823454d45c1d15034ad11"

    strings:
        $pk_header = { 50 4B 03 04 }
        $word_doc = "word/document.xml" ascii wide
        $guidance_str = "General guidance for tables" ascii wide
        $rel_target = "attachedTemplate" ascii wide

    condition:
        $pk_header at 0 and $word_doc and ($guidance_str or $rel_target)
}
```

### Network Watchlist Candidates

While these assets are currently evaluated as non-malicious (0-vendor detection), security operations should maintain telemetry monitoring on the following domains and host IPs:

| Indicator Type | Indicator / Infrastructure | Assessment Status | Context / Role |
| :--- | :--- | :--- | :--- |
| **Domain** | [bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk) | Clean (0/91) | Primary Academic Finance Domain |
| **Subdomain** | [url76.bufdg.ac.uk](https://www.virustotal.com/gui/domain/url76.bufdg.ac.uk) | Clean (0/91) | Mail Tracking Infrastructure |
| **Subdomain** | [cdn.bufdg.ac.uk](https://www.virustotal.com/gui/domain/cdn.bufdg.ac.uk) | Clean (0/91) | Content Delivery Subdomain |
| **Domain** | [fehesorp.ac.uk](https://www.virustotal.com/gui/domain/fehesorp.ac.uk) | Clean (0/91) | Primary Shared Services Domain |
| **IP Address** | [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) | Clean | Active Resolution (Dec 2025) |
| **IP Address** | [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) | Clean | Historical Resolution (May 2024) |
| **IP Address** | [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) | Clean | Historical Resolution (Mar 2020) |
| **IP Address** | [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156) | Clean | Historical Resolution (Nov 2019) |
| **IP Address** | [158.125.161.120](https://www.virustotal.com/gui/ip-address/158.125.161.120) | Clean | Historical Resolution (Aug 2019) |

---

## IV. Key Threats Identified

### Malicious Threat Categorization

```
[ CRITICAL SEVERITY ] --------------------------------- (0 Detected)
[ HIGH SEVERITY ]     --------------------------------- (0 Detected)
[ MEDIUM SEVERITY ]   --------------------------------- (0 Detected)
[ LOW / INFORMATIONAL ] ------------------------------- (1 File Analyzed)
```

No critical, high, or medium severity malicious files or network artifacts were identified in this intelligence dataset.

#### Informational File Artifact Analysis
* **File Path / Name**: [C:\Users\user\AppData\Local\Temp\yu2jd0wq.sre\06031\C06031 General guidance for tables.docx (e1eb6cd1c786...)](https://www.virustotal.com/gui/file/e1eb6cd1c78658a3a61d90d6c9d63ada0b11da5a6d5823454d45c1d15034ad11)
* **Detection Score**: 0/75 security vendors (UNDETECTED)
* **Technical Assessment**: The file represents a standard DOCX administrative document extracted or placed inside a user's local `AppData\Local\Temp\` directory structure. While the file exhibits no direct malicious payloads or dynamic exploits, temporary directory creation and execution paths require standard operational endpoint auditing to guard against template injection attacks.

---

## V. Undetected/Benign Observations

All infrastructure components present in the aggregated dataset were evaluated as benign or undetected by threat intelligence vendors. Below is the detailed breakdown of the analyzed ecosystem:

### Target 1: [bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk)

#### Subdomains Monitored
* [cdn.bufdg.ac.uk](https://www.virustotal.com/gui/domain/cdn.bufdg.ac.uk) - Content delivery endpoint.
* [bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk) - Root domain.
* [e.bufdg.ac.uk](https://www.virustotal.com/gui/domain/e.bufdg.ac.uk) - Email/marketing subdomain.
* [url76.bufdg.ac.uk](https://www.virustotal.com/gui/domain/url76.bufdg.ac.uk) - Outbound email link-rewriting server.
* [sip.bufdg.ac.uk](https://www.virustotal.com/gui/domain/sip.bufdg.ac.uk) - VoIP / SIP communication record.
* [www.bufdg.ac.uk](https://www.virustotal.com/gui/domain/www.bufdg.ac.uk) - Main web front-end.

#### Specific Associated URLs
* [https://bufdg.ac.uk/](https://www.virustotal.com/gui/url/33bb8f08457cb5cc293e1213aa4a932902806fb2930ec5fb5f0027788789f517) (0/92 malicious)
* [http://bufdg.ac.uk/](https://www.virustotal.com/gui/url/3dabc55fa52d0cd03e8fc34fd63bb23a0763f4cdc18ed7307c2da29123392477) (0/92 malicious)
* [http://matt@bufdg.ac.uk/](https://www.virustotal.com/gui/url/2aa6a5aa6b6ca1328e9a723f665787433c05b2560a941be9b99cc1ff75ee601f) (0/92 malicious)
* [http://www.bufdg.ac.uk/](https://www.virustotal.com/gui/url/4fe592bdd767e3cb8641b46531b6a392791f8a1c4aee042edb11311c2e8086f7) (0/92 malicious)
* [https://www.bufdg.ac.uk/](https://www.virustotal.com/gui/url/e21fa838ec539815307406b17b7faf3bf826cec4909bdf6db4f8167f453aed20) (0/95 malicious)
* [http://info@bufdg.ac.uk/](https://www.virustotal.com/gui/url/cf84e8dee9806e942a1899ade39397ef2731d040fd5b410b5a974a1b5436a82e) (0/91 malicious)
* [https://bufdg.ac.uk/eventbooking/view?id=4352](https://www.virustotal.com/gui/url/f9ef4d83aedf530fd61f40eaa9304f9eae841f42ce08dd425bf4f5d5b5bf5eb2) (0/93 malicious)
* [http://bufdg.ac.uk/Services/Members.svc](https://www.virustotal.com/gui/url/ca71e435f103bb8d711c1cf7ce0c14f0af670f1bc156b07250403f53378adbcd) (0/88 malicious)

#### IP Resolution Timeline
* [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) (Observed: Dec 01, 2025)
* [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) (Observed: May 29, 2024)
* [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) (Observed: Mar 27, 2020)
* [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156) (Observed: Nov 28, 2019)

---

### Target 2: [fehesorp.ac.uk](https://www.virustotal.com/gui/domain/fehesorp.ac.uk)

#### Subdomains & Associated URLs
* Subdomain: [www.fehesorp.ac.uk](https://www.virustotal.com/gui/domain/www.fehesorp.ac.uk)
* [https://fehesorp.ac.uk/](https://www.virustotal.com/gui/url/a66e82beab27b94e02daa341bc914e93979dd22c47064fb922f7b6a7f58579ab) (0/92 malicious)
* [http://fehesorp.ac.uk/](https://www.virustotal.com/gui/url/09cc207937b752bd35dc5dabdb7c4a2935636bd9626962daed2fad995828bbc6) (0/92 malicious)

#### IP Resolution History
* [158.125.161.120](https://www.virustotal.com/gui/ip-address/158.125.161.120) (Observed: Aug 26, 2019)

---

### Conclusion
The target domains and associated artifacts display a clean security posture with zero malicious vendor verdicts. Continual telemetry monitoring of web service endpoints and temporary document extraction paths is recommended to maintain defensive posture across higher education financial operations.

---

## Target (DOMAIN): [bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bufdg.ac.uk/](https://www.virustotal.com/gui/url/33bb8f08457cb5cc293e1213aa4a932902806fb2930ec5fb5f0027788789f517) *(Verdict: 0/92 malicious)*
  - [http://bufdg.ac.uk/](https://www.virustotal.com/gui/url/3dabc55fa52d0cd03e8fc34fd63bb23a0763f4cdc18ed7307c2da29123392477) *(Verdict: 0/92 malicious)*
  - [http://matt@bufdg.ac.uk/](https://www.virustotal.com/gui/url/2aa6a5aa6b6ca1328e9a723f665787433c05b2560a941be9b99cc1ff75ee601f) *(Verdict: 0/92 malicious)*
  - [http://www.bufdg.ac.uk/](https://www.virustotal.com/gui/url/4fe592bdd767e3cb8641b46531b6a392791f8a1c4aee042edb11311c2e8086f7) *(Verdict: 0/92 malicious)*
  - [https://www.bufdg.ac.uk/](https://www.virustotal.com/gui/url/e21fa838ec539815307406b17b7faf3bf826cec4909bdf6db4f8167f453aed20) *(Verdict: 0/95 malicious)*
  - [http://info@bufdg.ac.uk/](https://www.virustotal.com/gui/url/cf84e8dee9806e942a1899ade39397ef2731d040fd5b410b5a974a1b5436a82e) *(Verdict: 0/91 malicious)*
  - [https://bufdg.ac.uk/eventbooking/view?id=4352](https://www.virustotal.com/gui/url/f9ef4d83aedf530fd61f40eaa9304f9eae841f42ce08dd425bf4f5d5b5bf5eb2) *(Verdict: 0/93 malicious)*
  - [http://bufdg.ac.uk/Services/Members.svc](https://www.virustotal.com/gui/url/ca71e435f103bb8d711c1cf7ce0c14f0af670f1bc156b07250403f53378adbcd) *(Verdict: 0/88 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Local\Temp\yu2jd0wq.sre\06031\C06031 General guidance for tables.docx (e1eb6cd1c786...)](https://www.virustotal.com/gui/file/e1eb6cd1c78658a3a61d90d6c9d63ada0b11da5a6d5823454d45c1d15034ad11) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-12-01)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2024-05-29)*
  - [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) *(Date: 2020-03-27)*
  - [46.32.252.156](https://www.virustotal.com/gui/ip-address/46.32.252.156) *(Date: 2019-11-28)*
- **Subdomains**:
  - [cdn.bufdg.ac.uk](https://www.virustotal.com/gui/domain/cdn.bufdg.ac.uk)
  - [bufdg.ac.uk](https://www.virustotal.com/gui/domain/bufdg.ac.uk)
  - [e.bufdg.ac.uk](https://www.virustotal.com/gui/domain/e.bufdg.ac.uk)
  - [url76.bufdg.ac.uk](https://www.virustotal.com/gui/domain/url76.bufdg.ac.uk)
  - [sip.bufdg.ac.uk](https://www.virustotal.com/gui/domain/sip.bufdg.ac.uk)
  - [www.bufdg.ac.uk](https://www.virustotal.com/gui/domain/www.bufdg.ac.uk)
---
## Target (DOMAIN): [fehesorp.ac.uk](https://www.virustotal.com/gui/domain/fehesorp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://fehesorp.ac.uk/](https://www.virustotal.com/gui/url/a66e82beab27b94e02daa341bc914e93979dd22c47064fb922f7b6a7f58579ab) *(Verdict: 0/92 malicious)*
  - [http://fehesorp.ac.uk/](https://www.virustotal.com/gui/url/09cc207937b752bd35dc5dabdb7c4a2935636bd9626962daed2fad995828bbc6) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [158.125.161.120](https://www.virustotal.com/gui/ip-address/158.125.161.120) *(Date: 2019-08-26)*
- **Subdomains**:
  - [www.fehesorp.ac.uk](https://www.virustotal.com/gui/domain/www.fehesorp.ac.uk)
---