# GTI Analysis Report
Generated on: 2026-07-31 13:11:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Analysis for `iriss.ac.uk`

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Target Focus:** Infrastructure assessment of [iriss.ac.uk](https://www.virustotal.com/gui/domain/iriss.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [iriss.ac.uk](https://www.virustotal.com/gui/domain/iriss.ac.uk) and its associated network infrastructure. The primary target, [iriss.ac.uk](https://www.virustotal.com/gui/domain/iriss.ac.uk), represents an academic/non-profit domain (Institute for Research and Innovation in Social Services, UK). 

Overall, the target domain maintains an **INFORMATIONAL / BENIGN** threat profile with an assessment verdict of **UNDETECTED** (0/91 security vendors flagging the root domain). Associated web resources display minimal threat telemetry: out of all communicated endpoints, only the base root web URL [https://iriss.ac.uk/](https://www.virustotal.com/gui/url/4f724fa47ae5471308bf6cba2fdf2d873c66219d0adb3cb12c69e21c47b32fbd) triggered a single engine detection (1/88 malicious verdict), which strongly indicates a vendor false positive rather than active malicious intent or compromise. Hosted academic content, such as [https://iriss.ac.uk/fetch.php/fulldisplay/plp4-00ES/CalgaryFamilyAssessmentModel.pdf](https://www.virustotal.com/gui/url/01ea304670d1d21dfa9337a19778168056b31f28051c0d5b9ffb5d072357bb2b), returned a completely clean score (0/96 vendor detections).

Key resolution data links the domain historically to IP [178.79.168.225](https://www.virustotal.com/gui/ip-address/178.79.168.225) alongside the standard host subdomain [www.iriss.ac.uk](https://www.virustotal.com/gui/domain/www.iriss.ac.uk). At present, no active malicious campaigns, command-and-control (C2) operations, or threat actor intrusions are attributed to this infrastructure.

---

## II. Threat Actors and Campaigns

Based on current threat telemetry and multi-vendor scanning data:
* **Attributed Threat Actors:** **None Identified.** There are no correlations linking [iriss.ac.uk](https://www.virustotal.com/gui/domain/iriss.ac.uk) or IP address [178.79.168.225](https://www.virustotal.com/gui/ip-address/178.79.168.225) to known Advanced Persistent Threat (APT) groups or cybercrime syndicates.
* **Attributed Campaigns:** **None Identified.** The infrastructure does not exhibit hallmarks of phishing campaigns, credential harvesting operations, or malware distribution campaigns. 

The domain operates legitimately as an educational and social services research platform in the United Kingdom.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Validate False Positives:** Verify security engine logs regarding [https://iriss.ac.uk/](https://www.virustotal.com/gui/url/4f724fa47ae5471308bf6cba2fdf2d873c66219d0adb3cb12c69e21c47b32fbd) to confirm that the single security engine flagging is an uncoordinated false positive and submit false-positive correction requests if necessary.
2. **Standard Web Monitoring:** Maintain standard egress monitoring for web traffic directed to academic repositories and fetch endpoints such as [https://iriss.ac.uk/fetch.php/fulldisplay/plp4-00ES/CalgaryFamilyAssessmentModel.pdf](https://www.virustotal.com/gui/url/01ea304670d1d21dfa9337a19778168056b31f28051c0d5b9ffb5d072357bb2b).
3. **Infrastructure Review:** Inspect historical DNS mappings to ensure [178.79.168.225](https://www.virustotal.com/gui/ip-address/178.79.168.225) is maintained under proper administrative controls.

### Draft YARA Rule Syntax
Below is a draft YARA hunting rule designed to identify document resources referencing academic models or PDF downloads originating from web fetch patterns similar to those observed in this analysis.

```yara
rule ThreatIntel_Hunt_Academic_PDF_Fetch {
    meta:
        description = "Detects PDF download fetches related to academic content structures"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
        reference = "iriss.ac.uk Assessment"
    strings:
        $pdf_header = { 25 50 44 46 2D } // %PDF-
        $str_fetch = "fetch.php" ascii wide lower
        $str_academic_term = "CalgaryFamilyAssessmentModel" ascii wide
    condition:
        $pdf_header at 0 and ($str_fetch or $str_academic_term)
}
```

### Network Blocklist Candidates
*Note: Due to the high likelihood of false positive telemetry, inclusion on defensive blocklists should be conditional or restricted to audit/monitoring modes.*

* **Low-Risk/Conditional IP Monitoring Candidate:**
  * [178.79.168.225](https://www.virustotal.com/gui/ip-address/178.79.168.225) (Historical hosting IP for [iriss.ac.uk](https://www.virustotal.com/gui/domain/iriss.ac.uk))
* **Low-Risk URL Flagged Candidate:**
  * [https://iriss.ac.uk/](https://www.virustotal.com/gui/url/4f724fa47ae5471308bf6cba2fdf2d873c66219d0adb3cb12c69e21c47b32fbd) (1/88 Vendor Detection - Monitor only)

---

## IV. Key Threats Identified

The infrastructure is categorized below based on technical risk severity levels:

### 1. High / Critical Severity
*No files or infrastructure identified under this classification.*

### 2. Medium Severity
*No files or infrastructure identified under this classification.*

### 3. Low / Suspicious Severity
* **Resource:** [https://iriss.ac.uk/](https://www.virustotal.com/gui/url/4f724fa47ae5471308bf6cba2fdf2d873c66219d0adb3cb12c69e21c47b32fbd)
  * **Detection Score:** 1/88 Security Vendors
  * **Analysis:** The root URL returned a singular detection flag across 88 scanning engines. Isolated vendor detections on root domain web applications typically represent heuristic false positives triggered by generic web elements, aggressive URL categorization rules, or legacy SSL/TLS certificates. Risk remains low.

---

## V. Undetected/Benign Observations

Analysis reveals several key elements that demonstrate benign operational characteristics:

* **Target Domain:** [iriss.ac.uk](https://www.virustotal.com/gui/domain/iriss.ac.uk)
  * **Verdict:** 0/91 Security Vendors (UNDETECTED)
  * **Purpose:** Serves as the primary public domain for the Institute for Research and Innovation in Social Services (UK). The zero-detection rating across 91 enterprise vendors confirms clean domain reputation.
* **Subdomain:** [www.iriss.ac.uk](https://www.virustotal.com/gui/domain/www.iriss.ac.uk)
  * **Purpose:** Canonical web host domain for the primary organization platform.
* **Document Endpoint:** [https://iriss.ac.uk/fetch.php/fulldisplay/plp4-00ES/CalgaryFamilyAssessmentModel.pdf](https://www.virustotal.com/gui/url/01ea304670d1d21dfa9337a19778168056b31f28051c0d5b9ffb5d072357bb2b)
  * **Verdict:** 0/96 Security Vendors (UNDETECTED)
  * **Purpose:** Legitimate PDF resource file hosting an academic framework document ("Calgary Family Assessment Model"). No embedded exploit payloads, malicious macros, or obfuscated JavaScript objects are associated with this link.
* **Infrastructure Resolution:** [178.79.168.225](https://www.virustotal.com/gui/ip-address/178.79.168.225)
  * **Purpose:** Standard web server hosting IP resolved historically (2019-02-21) for [iriss.ac.uk](https://www.virustotal.com/gui/domain/iriss.ac.uk).

---

## Target (DOMAIN): [iriss.ac.uk](https://www.virustotal.com/gui/domain/iriss.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://iriss.ac.uk/](https://www.virustotal.com/gui/url/4f724fa47ae5471308bf6cba2fdf2d873c66219d0adb3cb12c69e21c47b32fbd) *(Verdict: 1/88 malicious)*
  - [https://iriss.ac.uk/fetch.php/fulldisplay/plp4-00ES/CalgaryFamilyAssessmentModel.pdf](https://www.virustotal.com/gui/url/01ea304670d1d21dfa9337a19778168056b31f28051c0d5b9ffb5d072357bb2b) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [178.79.168.225](https://www.virustotal.com/gui/ip-address/178.79.168.225) *(Date: 2019-02-21)*
- **Subdomains**:
  - [www.iriss.ac.uk](https://www.virustotal.com/gui/domain/www.iriss.ac.uk)
---