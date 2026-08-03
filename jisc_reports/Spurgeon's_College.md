# GTI Analysis Report
Generated on: 2026-07-31 13:35:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

**Target Domain:** [spurgeons.ac.uk](https://www.virustotal.com/gui/domain/spurgeons.ac.uk)  
**Report Date:** July 31, 2026  
**Assessment Verdict:** UNDETECTED / BENIGN (0/91 Security Vendors Flagged)  
**Overall Risk Severity:** NONE / LOW  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [spurgeons.ac.uk](https://www.virustotal.com/gui/domain/spurgeons.ac.uk) using aggregated telemetry from Google Threat Intelligence (GTI) and VirusTotal. The target represents the official web infrastructure of Spurgeon's College, an educational institution based in the United Kingdom (`.ac.uk`).

Out of **91 security vendors**, **0 flagged the domain as malicious or suspicious**. Analysis of related web assets, historical IP resolutions, and subdomains reveals a standard, uncompromised enterprise educational web footprint. Associated resources, including HTTP/HTTPS endpoints and administrative PDF uploads (such as academic course specifications and institutional policy documents), registered **0 detections across up to 96 vendor engines**.

While the primary verdict is **UNDETECTED**, educational domains are frequently targeted by threat actors for credential phishing, unauthorized sub-domain hijacking, and web shell hosting via Content Management Systems (CMS) such as WordPress. Continuous proactive monitoring and infrastructure hardening remain recommended to maintain this risk posture.

---

## II. Threat Actors and Campaigns

Based on the current intelligence dataset:

* **Associated Threat Actors:** **None Identified**
* **Active Threat Campaigns:** **None Identified**

### In-Depth Analysis
A telemetry review indicates no direct correlation between [spurgeons.ac.uk](https://www.virustotal.com/gui/domain/spurgeons.ac.uk) (or its resolved IP assets) and known Advanced Persistent Threat (APT) groups, ransomware syndicates, or active cybercrime campaigns. 

**Contextual Threat Landscape for Academic Domains:**
Although no threat campaigns are actively abusing this infrastructure, academic domains under the `.ac.uk` top-level domain present high trust scores in automated reputation engines. Consequently, threat actors frequently target such infrastructure for:
1. **CMS Exploitation:** Exploiting vulnerable WordPress plugins within public paths (e.g., `/wp-content/uploads/`) to stage malicious binaries or phishing landing pages.
2. **Mail Relay Abuse:** Leveraging mail infrastructure like [mailrelay.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.spurgeons.ac.uk) for spear-phishing or business email compromise (BEC) if SPF/DKIM/DMARC configurations are improperly configured.

At present, telemetry confirms that [spurgeons.ac.uk](https://www.virustotal.com/gui/domain/spurgeons.ac.uk) has maintained a clean security reputation with no observed campaign involvement.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Maintain Subdomain & Infrastructure Hygiene:**
   * Periodically audit inactive or external-facing subdomains such as [m.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/m.spurgeons.ac.uk), [mobile.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/mobile.spurgeons.ac.uk), and [societatem.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/societatem.spurgeons.ac.uk) to prevent dangling DNS / subdomain takeover vulnerabilities.
2. **Harden WordPress Directories:**
   * Restrict script execution (e.g., `.php`, `.phtml`) inside `/wp-content/uploads/` directories where document assets like [Periodic-Review-Procedure.pdf](https://www.virustotal.com/gui/url/f7e8517246af0c273216c32fcc784dc6bddafc361182ebe8b6fa6e46401e14b8) are stored.
3. **Email Security Controls:**
   * Validate strict SPF, DKIM, and DMARC (`p=reject`) policies for [mailrelay.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.spurgeons.ac.uk) to prevent unauthorized domain spoofing in phishing campaigns.

### YARA Detection Rules

The following proactive YARA rule is designed to scan PDF files uploaded to web paths (such as CMS upload directories) for malicious embedded JavaScript, launch actions, or stream obfuscation vectors:

```yara
rule Hunt_Suspicious_PDF_Uploads {
    meta:
        description = "Detects PDF documents containing suspicious JavaScript or automated actions often staged in web upload paths"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "spurgeons.ac.uk"
    strings:
        $pdf_header = "%PDF-" ascii
        $js_action1 = "/JavaScript" ascii wide nocase
        $js_action2 = "/JS" ascii wide nocase
        $open_action = "/OpenAction" ascii wide nocase
        $launch = "/Launch" ascii wide nocase
        $embedded = "/EmbeddedFile" ascii wide nocase
    condition:
        $pdf_header at 0 and (2 of ($js_action1, $js_action2, $open_action, $launch, $embedded))
}
```

### Network Monitoring & Indicator Baseline

Although the following infrastructure elements are currently unflagged and deemed benign/legitimate, they should be logged in SIEM baseline tables for monitoring:

* **Monitored Domain Assets:**
  * [spurgeons.ac.uk](https://www.virustotal.com/gui/domain/spurgeons.ac.uk)
  * [www.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/www.spurgeons.ac.uk)
  * [mailrelay.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.spurgeons.ac.uk)
  * [library.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/library.spurgeons.ac.uk)
  * [societatem.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/societatem.spurgeons.ac.uk)
  * [mobile.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/mobile.spurgeons.ac.uk)
  * [m.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/m.spurgeons.ac.uk)

* **Historical Infrastructure Resolution IPs (For Allowlisting / Traffic Baseline):**
  * [35.214.57.197](https://www.virustotal.com/gui/ip-address/35.214.57.197) (Google Cloud Infrastructure, Active as of 2025-05-12)
  * [80.87.129.190](https://www.virustotal.com/gui/ip-address/80.87.129.190) (Historical, 2024-09-11)
  * [80.87.129.180](https://www.virustotal.com/gui/ip-address/80.87.129.180) (Historical, 2020-09-05)
  * [5.150.105.41](https://www.virustotal.com/gui/ip-address/5.150.105.41) (Historical, 2019-12-06)

---

## IV. Key Threats Identified

No malicious files, payloads, or active threats were identified during this assessment cycle.

### Threat Breakdown by Severity

| Severity Level | Total Identified | Description / Status |
| :--- | :---: | :--- |
| **CRITICAL** | **0** | No critical threats or active command-and-control (C2) nodes. |
| **HIGH** | **0** | No high-risk malicious binaries or active exploitation scripts. |
| **MEDIUM** | **0** | No suspicious low-detection files or suspicious dynamic content. |
| **LOW / INFO** | **0** | No PUPs (Potentially Unwanted Programs) or adware flagged. |

---

## V. Undetected/Benign Observations

All analyzed URLs, document paths, subdomains, and IP resolutions associated with [spurgeons.ac.uk](https://www.virustotal.com/gui/domain/spurgeons.ac.uk) returned standard benign results across all security vendor evaluations.

### Evaluated Web Resources & Documents

1. **Main Entry Points:**
   * [http://spurgeons.ac.uk/](https://www.virustotal.com/gui/url/9e7d4192afde4acf027f97bb3a86abe2c698f937b11c866517efd23844097df2) – **0/92 vendor detections**. Standard HTTP web server endpoint.
   * [https://spurgeons.ac.uk/](https://www.virustotal.com/gui/url/419a907a2ec210d2494523dcfcb13c48592fe206989b13d70f02b465d944c6a7) – **0/92 vendor detections**. Standard HTTPS secure web portal.

2. **Hosted Educational PDF Documents:**
   * [https://spurgeons.ac.uk/wp-content/uploads/Documents/Policies_Procedures/Periodic-Review-Procedure.pdf](https://www.virustotal.com/gui/url/f7e8517246af0c273216c32fcc784dc6bddafc361182ebe8b6fa6e46401e14b8) – **0/96 vendor detections**. Legitimate institutional policy PDF document hosted via WordPress uploads.
   * [https://spurgeons.ac.uk/wp-content/uploads/Documents/Unit_Descriptors/Level-6-Unit-Descriptors-2018-19.pdf](https://www.virustotal.com/gui/url/444254554a3f1ef853b6a07e9e7536abd8ae387613f4e3c33498df4b636b58c0) – **0/71 vendor detections**. Standard academic course guide.
   * [https://spurgeons.ac.uk/wp-content/uploads/Documents/Unit_Descriptors/Level-4-Unit-Descriptors-2018-19.pdf](https://www.virustotal.com/gui/url/f2e2ba4a53d1ddbbbcc1d42f9635d3b35d0f7c4581e4bdd057c479c48a8f3ea0) – **0/71 vendor detections**. Standard academic course guide.

### Infrastructure Evolution Analysis

* **Hosting Migration:** The resolution history demonstrates an architectural shift over time. The domain migrated from legacy European hosting providers at [5.150.105.41](https://www.virustotal.com/gui/ip-address/5.150.105.41) (2019) and [80.87.129.180](https://www.virustotal.com/gui/ip-address/80.87.129.180) / [80.87.129.190](https://www.virustotal.com/gui/ip-address/80.87.129.190) (2020–2024) to a cloud-hosted infrastructure on Google Cloud Platform at IP address [35.214.57.197](https://www.virustotal.com/gui/ip-address/35.214.57.197) as of May 2025.
* **Subdomain Map:** Subdomains including [library.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/library.spurgeons.ac.uk), [mailrelay.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.spurgeons.ac.uk), [societatem.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/societatem.spurgeons.ac.uk), [mobile.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/mobile.spurgeons.ac.uk), and [m.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/m.spurgeons.ac.uk) represent expected functional components of an academic enterprise (library services, email gateways, mobile web portals, and student portals). None exhibit signs of compromise or malicious redirect configurations.

---

## Target (DOMAIN): [spurgeons.ac.uk](https://www.virustotal.com/gui/domain/spurgeons.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://spurgeons.ac.uk/](https://www.virustotal.com/gui/url/9e7d4192afde4acf027f97bb3a86abe2c698f937b11c866517efd23844097df2) *(Verdict: 0/92 malicious)*
  - [https://spurgeons.ac.uk/](https://www.virustotal.com/gui/url/419a907a2ec210d2494523dcfcb13c48592fe206989b13d70f02b465d944c6a7) *(Verdict: 0/92 malicious)*
  - [https://spurgeons.ac.uk/wp-content/uploads/Documents/Policies_Procedures/Periodic-Review-Procedure.pdf](https://www.virustotal.com/gui/url/f7e8517246af0c273216c32fcc784dc6bddafc361182ebe8b6fa6e46401e14b8) *(Verdict: 0/96 malicious)*
  - [https://spurgeons.ac.uk/wp-content/uploads/Documents/Unit_Descriptors/Level-6-Unit-Descriptors-2018-19.pdf](https://www.virustotal.com/gui/url/444254554a3f1ef853b6a07e9e7536abd8ae387613f4e3c33498df4b636b58c0) *(Verdict: 0/71 malicious)*
  - [https://spurgeons.ac.uk/wp-content/uploads/Documents/Unit_Descriptors/Level-4-Unit-Descriptors-2018-19.pdf](https://www.virustotal.com/gui/url/f2e2ba4a53d1ddbbbcc1d42f9635d3b35d0f7c4581e4bdd057c479c48a8f3ea0) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.57.197](https://www.virustotal.com/gui/ip-address/35.214.57.197) *(Date: 2025-05-12)*
  - [80.87.129.190](https://www.virustotal.com/gui/ip-address/80.87.129.190) *(Date: 2024-09-11)*
  - [80.87.129.180](https://www.virustotal.com/gui/ip-address/80.87.129.180) *(Date: 2020-09-05)*
  - [5.150.105.41](https://www.virustotal.com/gui/ip-address/5.150.105.41) *(Date: 2019-12-06)*
- **Subdomains**:
  - [library.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/library.spurgeons.ac.uk)
  - [mobile.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/mobile.spurgeons.ac.uk)
  - [mailrelay.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.spurgeons.ac.uk)
  - [m.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/m.spurgeons.ac.uk)
  - [societatem.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/societatem.spurgeons.ac.uk)
  - [spurgeons.ac.uk](https://www.virustotal.com/gui/domain/spurgeons.ac.uk)
  - [www.spurgeons.ac.uk](https://www.virustotal.com/gui/domain/www.spurgeons.ac.uk)
---