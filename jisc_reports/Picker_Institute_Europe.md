# GTI Analysis Report
Generated on: 2026-07-31 13:27:27


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Domain & Infrastructure Threat Analysis

---

## I. Executive Summary

This Executive Risk Report provides a threat intelligence evaluation of the organizational domains [picker.ac.uk](https://www.virustotal.com/gui/domain/picker.ac.uk) and [pickereurope.ac.uk](https://www.virustotal.com/gui/domain/pickereurope.ac.uk). The analysis is derived from aggregated threat intelligence telemetry and security engine verdicts.

Overall, both primary domain targets present a clean security posture with an official assessment verdict of **UNDETECTED** and a severity score of **NONE**. Out of 91 reporting security vendors, 0 flagged the root domains as malicious.

### Key Intelligence Findings:
* **Infrastructure Parity:** Both target domains exhibit identical DNS hosting patterns over time, pointing to shared infrastructure management. Both resolved to [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) in mid-2022 and migrated to [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) in mid-2024.
* **Low-Confidence URL Detection:** A single associated URL endpoint, [https://pickereurope.ac.uk/](https://www.virustotal.com/gui/url/19e01af1cabbc36cb87e209ba9aca6aa451598e1bb55e264e14b6a794ee6a0ba), registered a **1/96 malicious** verdict, while related endpoints like [https://tracking.pickereurope.ac.uk/](https://www.virustotal.com/gui/url/53e59b9f18b31ad1872d4d7fb8a74d86b6484ca3b0b0ffcbf5f8b7a2095a45e0) returned a clean **0/98** verdict.
* **Subdomain Profiling:** Discovered subdomains reflect legitimate enterprise services including web endpoints ([www.picker.ac.uk](https://www.virustotal.com/gui/domain/www.picker.ac.uk), [www.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/www.pickereurope.ac.uk)), internal portals ([home.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/home.pickereurope.ac.uk)), email gateways ([mail.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/mail.pickereurope.ac.uk), [snapmail.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/snapmail.pickereurope.ac.uk)), and user tracking ([tracking.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/tracking.pickereurope.ac.uk)).

---

## II. Threat Actors and Campaigns

Based on the intelligence provided, there is **no direct attribution** linking [picker.ac.uk](https://www.virustotal.com/gui/domain/picker.ac.uk) or [pickereurope.ac.uk](https://www.virustotal.com/gui/domain/pickereurope.ac.uk) to active Advanced Persistent Threat (APT) groups, threat actors, or ongoing malicious cyber campaigns.

### Analytical Assessment:
1. **Domain Context:** The `.ac.uk` top-level domain (TLD) is restricted to UK academic, research, and non-profit healthcare institutes. Infrastructure registered under this TLD typically experiences low targeted malicious registration rates due to governance controls.
2. **Infrastructure Sharing:** The hosting IPs [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) and [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) represent legitimate enterprise hosting servers rather than dedicated Command and Control (C2) servers or bulletproof hosting providers.
3. **Phishing/Impersonation Risk:** While no active campaigns were identified, domains hosting mail subdomains such as [mail.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/mail.pickereurope.ac.uk) and [snapmail.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/snapmail.pickereurope.ac.uk) should be continuously monitored for email spoofing or credential phishing activities targeting organizational personnel.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps:
1. **Monitor Flagged Endpoint:** Perform a routine web content audit on [https://pickereurope.ac.uk/](https://www.virustotal.com/gui/url/19e01af1cabbc36cb87e209ba9aca6aa451598e1bb55e264e14b6a794ee6a0ba) to clear the isolated vendor flag (1/96) and ensure no third-party scripts or outdated web plugins are causing false positives.
2. **DNS & Email Hardening:** Ensure strong SPF, DKIM, and DMARC enforcement policies across mail servers [mail.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/mail.pickereurope.ac.uk) and [snapmail.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/snapmail.pickereurope.ac.uk) to prevent domain spoofing.
3. **Infrastructure Auditing:** Confirm that servers configured at IP addresses [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) and [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) adhere to organizational hardening guidelines and TLS configuration standards.

### Draft YARA Rule Syntax
The following YARA rule is drafted to detect instances of communication strings, configuration files, or memory signatures associated with these specific domain infrastructures within endpoint analysis:

```yara
rule Detect_Picker_Infrastructure_Artifacts {
    meta:
        description = "Detects references and string artifacts tied to targeted Picker domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low / Informational"
    strings:
        $domain1 = "picker.ac.uk" ascii wide nocase
        $domain2 = "pickereurope.ac.uk" ascii wide nocase
        $subdomain_mail = "mail.pickereurope.ac.uk" ascii wide nocase
        $subdomain_snap = "snapmail.pickereurope.ac.uk" ascii wide nocase
        $ip1 = "88.208.252.9" ascii wide
        $ip2 = "213.171.195.105" ascii wide
    condition:
        any of ($domain*) or any of ($subdomain*) or any of ($ip*)
}
```

### Network Watchlist Candidates:
* **Suspicious URL Endpoint (Watchlist):**
  * [https://pickereurope.ac.uk/](https://www.virustotal.com/gui/url/19e01af1cabbc36cb87e209ba9aca6aa451598e1bb55e264e14b6a794ee6a0ba) *(1/96 detection rate - monitor for content/script changes)*
* **Associated Infrastructure IPs (Passive Monitoring):**
  * [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Active resolution: May/Sept 2024)*
  * [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Historical resolution: July/August 2022)*

---

## IV. Key Threats Identified

The dataset yields **no High or Critical severity malicious files or payloads**. The single identified threat item is categorized under **Low Severity / Anomaly**:

### Low Severity Threat Analysis:
* **Target Entity:** [https://pickereurope.ac.uk/](https://www.virustotal.com/gui/url/19e01af1cabbc36cb87e209ba9aca6aa451598e1bb55e264e14b6a794ee6a0ba)
* **Severity Level:** LOW (Likely False Positive / Heuristic Flag)
* **Vendor Verdict:** 1 / 96 Security Vendors
* **Detailed Evaluation:** 
  A 1/96 detection ratio represents an extremely low statistical confidence score. Isolated single-vendor detections on root domains are typically triggered by benign administrative features, outdated SSL/TLS certificates, or third-party web tracking components rather than active malware distribution. This URL should be audited internally but poses negligible risk under current conditions.

---

## V. Undetected/Benign Observations

The overwhelming majority of infrastructure evaluated displays benign characteristics aligned with legitimate institutional web deployment.

### 1. Primary Target Domains
* [picker.ac.uk](https://www.virustotal.com/gui/domain/picker.ac.uk): Completely benign with 0/91 vendor detections. Operates as a main organizational domain.
* [pickereurope.ac.uk](https://www.virustotal.com/gui/domain/pickereurope.ac.uk): Completely benign with 0/91 vendor detections. Serves as a regional target domain with active subdomains.

### 2. Associated Subdomains & Infrastructure
All identified subdomains reflect standard enterprise administrative categorization:
* **Web Services:** [www.picker.ac.uk](https://www.virustotal.com/gui/domain/www.picker.ac.uk), [www.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/www.pickereurope.ac.uk), and [home.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/home.pickereurope.ac.uk) serve standard host duties.
* **Mail Infrastructure:** [mail.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/mail.pickereurope.ac.uk) and [snapmail.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/snapmail.pickereurope.ac.uk) represent corporate electronic mail services.
* **Telemetry & Tracking:** [tracking.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/tracking.pickereurope.ac.uk) and its evaluated endpoint [https://tracking.pickereurope.ac.uk/](https://www.virustotal.com/gui/url/53e59b9f18b31ad1872d4d7fb8a74d86b6484ca3b0b0ffcbf5f8b7a2095a45e0) (0/98 vendor detections) appear to handle routine user analytics or email tracking without malicious payload deployment.

### 3. Historical DNS Resolution Pattern
Both domains share a timeline of hosting migration:
* **2022 Resolution:** Both [picker.ac.uk](https://www.virustotal.com/gui/domain/picker.ac.uk) (2022-07-08) and [pickereurope.ac.uk](https://www.virustotal.com/gui/domain/pickereurope.ac.uk) (2022-08-18) were co-located on IP address [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105).
* **2024 Resolution:** Both [pickereurope.ac.uk](https://www.virustotal.com/gui/domain/pickereurope.ac.uk) (2024-05-15) and [picker.ac.uk](https://www.virustotal.com/gui/domain/picker.ac.uk) (2024-09-24) transitioned together to IP address [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9).

This synchronization demonstrates centrally managed infrastructure and validates that these domains operate in parallel under the same administrative entity.

---

## Target (DOMAIN): [picker.ac.uk](https://www.virustotal.com/gui/domain/picker.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2024-09-24)*
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2022-07-08)*
- **Subdomains**:
  - [www.picker.ac.uk](https://www.virustotal.com/gui/domain/www.picker.ac.uk)
---
## Target (DOMAIN): [pickereurope.ac.uk](https://www.virustotal.com/gui/domain/pickereurope.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://pickereurope.ac.uk/](https://www.virustotal.com/gui/url/19e01af1cabbc36cb87e209ba9aca6aa451598e1bb55e264e14b6a794ee6a0ba) *(Verdict: 1/96 malicious)*
  - [https://tracking.pickereurope.ac.uk/](https://www.virustotal.com/gui/url/53e59b9f18b31ad1872d4d7fb8a74d86b6484ca3b0b0ffcbf5f8b7a2095a45e0) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2024-05-15)*
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2022-08-18)*
- **Subdomains**:
  - [tracking.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/tracking.pickereurope.ac.uk)
  - [mail.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/mail.pickereurope.ac.uk)
  - [snapmail.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/snapmail.pickereurope.ac.uk)
  - [home.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/home.pickereurope.ac.uk)
  - [www.pickereurope.ac.uk](https://www.virustotal.com/gui/domain/www.pickereurope.ac.uk)
---