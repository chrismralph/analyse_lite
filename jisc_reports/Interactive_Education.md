# GTI Analysis Report
Generated on: 2026-07-31 13:11:34


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Subject:** Infrastructure & Threat Analysis Report: UK Academic/Educational Domain Assets  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI) regarding two domain assets within the United Kingdom academic (`.ac.uk`) namespace: [interactive-e.ac.uk](https://www.virustotal.com/gui/domain/interactive-e.ac.uk) and [interactiveeducation.ac.uk](https://www.virustotal.com/gui/domain/interactiveeducation.ac.uk). 

### Key Findings
* **Clean Security Posture:** Both domains currently maintain a completely clean reputation across security vendors. Neither domain showed any malicious detections across 91 participating vendor security engines (0/91 flags).
* **Overall Assessment:** The assessment verdict for all evaluated infrastructure points is **UNDETECTED** with a **NONE** overall severity rating.
* **Infrastructure Footprint:** Associated endpoints including [http://interactive-e.ac.uk/](https://www.virustotal.com/gui/url/5bb54b82b08c05270ca2c38ad350dd64f45b3d625b2077df9398036e7a98b856), [http://www.interactiveeducation.ac.uk/](https://www.virustotal.com/gui/url/8b7f5fbca517cdef9297db61283d7b371c1fc1ce19080fc04d45079bf097d5fb), and the subdomain [www.interactiveeducation.ac.uk](https://www.virustotal.com/gui/domain/www.interactiveeducation.ac.uk) exhibit no historical or active links to malicious payloads, malicious redirects, or phishing operations.

While current telemetry indicates benign activity, educational domain spaces remain prime targets for typosquatting, domain hijacking, and targeted credential harvesting. Ongoing passive telemetry monitoring is advised to maintain operational security visibility.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the present time, **no specific Threat Actors** are attributed or linked to [interactive-e.ac.uk](https://www.virustotal.com/gui/domain/interactive-e.ac.uk) or [interactiveeducation.ac.uk](https://www.virustotal.com/gui/domain/interactiveeducation.ac.uk) in GTI or VirusTotal intelligence datasets. 

### Campaign Context & Threat Landscape
Although no active malicious campaigns are identified using this specific infrastructure:
* Advanced Persistent Threat (APT) groups frequently target the UK academic sector for intellectual property theft and credential harvesting.
* Typo-squatting or lookalike domains with variations like `interactive-e` versus `interactiveeducation` can be registered by malicious actors to impersonate legitimate educational service providers.
* Security operations should ensure these domains remain monitored for DNS hijacking, unauthorized sub-hosting, or strategic web compromise (watering hole attacks).

---

## III. Actionable Summary

### Recommended Remediation & Monitoring Steps

1. **Continuous Passive DNS Monitoring:** Maintain automated monitoring over DNS record shifts for [interactive-e.ac.uk](https://www.virustotal.com/gui/domain/interactive-e.ac.uk) and [interactiveeducation.ac.uk](https://www.virustotal.com/gui/domain/interactiveeducation.ac.uk) to detect unauthorized zone transfers or IP re-delegation.
2. **Domain Registration Security:** Verify that Domain Name System Security Extensions (DNSSEC) and Registrar Lock features are enabled to mitigate risks of unauthorized domain hijacking.
3. **Email Authentication Frameworks:** Ensure strict SPF, DKIM, and DMARC policies (`p=reject`) are enforced across both domains to prevent unauthorized email spoofing in potential phishing campaigns.

### Draft YARA Rule
Although no malicious files were directly submitted in this dataset, the following generic YARA rule is drafted to detect unauthorized credential harvesting login templates masquerading as educational web portals:

```yara
rule Hunt_Academic_Credential_Phishing {
    meta:
        description = "Detects generic credential harvesting forms designed to impersonate UK educational portals"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $html1 = "<form" ascii wide nocase
        $html2 = "type=\"password\"" ascii wide nocase
        $field1 = "username" ascii wide nocase
        $field2 = "password" ascii wide nocase
        $brand1 = "interactiveeducation" ascii wide nocase
        $brand2 = "interactive-e" ascii wide nocase

    condition:
        all of ($html*) and all of ($field*) and any of ($brand*)
}
```

### Network Blocklist Candidates (Monitoring List)
Because these entities are currently evaluated as benign, strict blocklisting is **not recommended** to prevent false positives. However, security teams should include them in SIEM / DNS telemetry monitoring lists:

* **Domains / Hosts for Monitoring:**
  * [interactive-e.ac.uk](https://www.virustotal.com/gui/domain/interactive-e.ac.uk)
  * [interactiveeducation.ac.uk](https://www.virustotal.com/gui/domain/interactiveeducation.ac.uk)
  * [www.interactiveeducation.ac.uk](https://www.virustotal.com/gui/domain/www.interactiveeducation.ac.uk)

* **URLs for Monitoring:**
  * [http://interactive-e.ac.uk/](https://www.virustotal.com/gui/url/5bb54b82b08c05270ca2c38ad350dd64f45b3d625b2077df9398036e7a98b856)
  * [http://www.interactiveeducation.ac.uk/](https://www.virustotal.com/gui/url/8b7f5fbca517cdef9297db61283d7b371c1fc1ce19080fc04d45079bf097d5fb)

---

## IV. Key Threats Identified

No malicious files, binary samples, or hostile network nodes were identified in the telemetry provided.

| Severity Category | Threat Name / Hash / Asset | Detections | Impact Assessment |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | *None Identified* | N/A | No critical indicators found in the dataset. |
| **HIGH** | *None Identified* | N/A | No high-severity indicators found in the dataset. |
| **MEDIUM** | *None Identified* | N/A | No medium-severity indicators found in the dataset. |
| **LOW** | *None Identified* | N/A | No low-severity indicators found in the dataset. |

---

## V. Undetected/Benign Observations

All assets analyzed in this dataset returned clean verdicts across vendor scanning engines. Below is the detailed breakdown of the benign observations:

### 1. Domain: [interactive-e.ac.uk](https://www.virustotal.com/gui/domain/interactive-e.ac.uk)
* **Verdict:** UNDETECTED (0/91 Vendor Flags)
* **Severity:** NONE
* **Infrastructure Breakdown:**
  * **Associated URL:** [http://interactive-e.ac.uk/](https://www.virustotal.com/gui/url/5bb54b82b08c05270ca2c38ad350dd64f45b3d625b2077df9398036e7a98b856) (0/90 security flags).
  * **Functional Context:** Represents an educational domain endpoint within the `.ac.uk` TLD, showing no signs of compromise or malicious redirection.

### 2. Domain: [interactiveeducation.ac.uk](https://www.virustotal.com/gui/domain/interactiveeducation.ac.uk)
* **Verdict:** UNDETECTED (0/91 Vendor Flags)
* **Severity:** NONE
* **Infrastructure Breakdown:**
  * **Associated URL:** [http://www.interactiveeducation.ac.uk/](https://www.virustotal.com/gui/url/8b7f5fbca517cdef9297db61283d7b371c1fc1ce19080fc04d45079bf097d5fb) (0/92 security flags).
  * **Subdomain:** [www.interactiveeducation.ac.uk](https://www.virustotal.com/gui/domain/www.interactiveeducation.ac.uk).
  * **Functional Context:** Appears to be the primary domain asset related to educational services. Completely clean reputation across all global intelligence partners.

---

## Target (DOMAIN): [interactive-e.ac.uk](https://www.virustotal.com/gui/domain/interactive-e.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://interactive-e.ac.uk/](https://www.virustotal.com/gui/url/5bb54b82b08c05270ca2c38ad350dd64f45b3d625b2077df9398036e7a98b856) *(Verdict: 0/90 malicious)*
---
## Target (DOMAIN): [interactiveeducation.ac.uk](https://www.virustotal.com/gui/domain/interactiveeducation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.interactiveeducation.ac.uk/](https://www.virustotal.com/gui/url/8b7f5fbca517cdef9297db61283d7b371c1fc1ce19080fc04d45079bf097d5fb) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.interactiveeducation.ac.uk](https://www.virustotal.com/gui/domain/www.interactiveeducation.ac.uk)
---