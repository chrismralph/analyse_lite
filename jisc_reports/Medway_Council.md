# GTI Analysis Report
Generated on: 2026-07-31 13:19:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Analysis for `medwayacl.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date:** July 31, 2026  
**Target Focus:** [medwayacl.ac.uk](https://www.virustotal.com/gui/domain/medwayacl.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the academic domain [medwayacl.ac.uk](https://www.virustotal.com/gui/domain/medwayacl.ac.uk) and its associated network artifacts. Analysis of current VirusTotal and Google Threat Intelligence (GTI) telemetry indicates an overall threat verdict of **UNDETECTED / BENIGN** with a security risk assessment score of **NONE** (0 out of 91 vendors flagging malicious intent).

The domain is tied to an educational entity (Medway Adult and Community Learning). Associated web URLs—including a legacy tutorial document [http://medwayacl.ac.uk/Tutorials/Logging_into_Moodle_eVoLvE_learner.doc](https://www.virustotal.com/gui/url/c59a89ef056f4246af3446ce5c4da47dabbcd8bdf25879747b9f3fbabe64426e) and the root web server [http://medwayacl.ac.uk/](https://www.virustotal.com/gui/url/e82cbf43d44de18c730b1a3931e30aead99202f77ae1076107d95abf34fcef62)—show zero detection rates across engine databases. Historical network mapping links the domain to IP address [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23) (resolution recorded in late 2016). While no active malicious campaigns or adversarial actions were identified in this telemetry, legacy Microsoft Word `.doc` files hosted on unencrypted HTTP channels represent minor operational exposure points that warrant routine hygiene controls.

---

## II. Threat Actors and Campaigns

Based on the provided dataset and intelligence telemetry:

* **Identified Threat Actors:** None. No advanced persistent threat (APT) groups, financially motivated threat actors, or ransomware operators are currently linked to [medwayacl.ac.uk](https://www.virustotal.com/gui/domain/medwayacl.ac.uk).
* **Identified Campaigns:** None. There is no evidence of active phishing campaigns, malware distribution operations, or watering-hole attacks taking place via this domain infrastructure.

**Analytical Context:**  
Academic and community learning domains (`.ac.uk`) are frequently targeted for credential harvesting (specifically impersonating learning management systems like Moodle) or leveraged for domain reputation hijacking if left unmonitored. Although no threats are present in the current dataset, ongoing vigilance is recommended around authentication endpoints associated with educational platforms.

---

## III. Actionable Summary

### Priority Remediation & Security Hygiene Steps
1. **Legacy File Hosting Upgrade:** Remove or convert legacy binary Word documents (e.g., [http://medwayacl.ac.uk/Tutorials/Logging_into_Moodle_eVoLvE_learner.doc](https://www.virustotal.com/gui/url/c59a89ef056f4246af3446ce5c4da47dabbcd8bdf25879747b9f3fbabe64426e)) to modern, non-executable document formats (such as non-interactive PDFs or `.docx` without macros) to prevent potential future abuse or weaponization.
2. **Enforce HTTPS Encryption:** Ensure HTTP resources on [medwayacl.ac.uk](https://www.virustotal.com/gui/domain/medwayacl.ac.uk) enforce TLS/HTTPS encryption to safeguard user credentials when navigating learning portals.
3. **Subdomain Auditing:** Perform standard DNS and asset management reviews on active subdomains: [www.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/www.medwayacl.ac.uk), [mail.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/mail.medwayacl.ac.uk), and [ftp.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/ftp.medwayacl.ac.uk) to prevent subdomain takeover or unauthorized mail relaying.

### Prophylactic YARA Rule Syntax
The following rule detects suspicious binary legacy Word documents (`.doc`) referencing learning management portals (e.g., Moodle) that contain VBA macro execution code structures.

```yara
rule Hunting_Legacy_Edu_Document_Macro_Suspicion {
    meta:
        description = "Detects legacy binary OLE DOC files referencing Moodle or portal guides that contain macro execution artifacts"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $ole_magic = { D0 CF 11 E0 A1 B1 1A E1 }
        $keyword_moodle = "Moodle" ascii wide nocase
        $macro_vba1 = "VBA" ascii wide
        $macro_vba2 = "AutoOpen" ascii wide nocase
        $macro_vba3 = "Document_Open" ascii wide nocase
        $macro_vba4 = "Shell" ascii wide nocase
    condition:
        $ole_magic at 0 and $keyword_moodle and (any of ($macro_vba*))
}
```

### Network Monitoring & Indicator Categorization

| Indicator Type | Value / Host | Assessment / Action |
| :--- | :--- | :--- |
| **Domain (Allowlist/Monitor)** | [medwayacl.ac.uk](https://www.virustotal.com/gui/domain/medwayacl.ac.uk) | Primary legitimate academic domain. Monitor for DNS changes. |
| **Subdomain (Monitor)** | [www.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/www.medwayacl.ac.uk) | Primary web server interface. Safe. |
| **Subdomain (Monitor)** | [mail.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/mail.medwayacl.ac.uk) | Mail exchange endpoint. Ensure SPF/DKIM/DMARC policies are configured. |
| **Subdomain (Monitor)** | [ftp.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/ftp.medwayacl.ac.uk) | File transfer protocol endpoint. Restrict or decommission if unused. |
| **Historical IP** | [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23) | Historical IP resolution (2016). Low threat score; keep on passive watch. |

---

## IV. Key Threats Identified

### Critical Severity Threats
* *None identified.*

### High Severity Threats
* *None identified.*

### Medium / Low Severity Security Considerations
* **Legacy Document Hosting over HTTP:**  
  * **Resource:** [http://medwayacl.ac.uk/Tutorials/Logging_into_Moodle_eVoLvE_learner.doc](https://www.virustotal.com/gui/url/c59a89ef056f4246af3446ce5c4da47dabbcd8bdf25879747b9f3fbabe64426e)
  * **Risk Evaluation:** Although currently clean (0/97 vendor detections), hosting legacy OLE binary structured files (`.doc`) over plain HTTP exposes users to potential man-in-the-middle (MitM) alterations or execution of unverified macro code if modified at the origin server.

---

## V. Undetected / Benign Observations

The provided telemetry indicates normal infrastructure operations consistent with an academic institution. Detailed findings for benign indicators are outlined below:

1. **Target Domain:** [medwayacl.ac.uk](https://www.virustotal.com/gui/domain/medwayacl.ac.uk)  
   * **Verdict:** Undetected (0/91 security vendors).
   * **Context:** Functioning as the root domain for Medway Adult and Community Learning.
2. **Root Web URL:** [http://medwayacl.ac.uk/](https://www.virustotal.com/gui/url/e82cbf43d44de18c730b1a3931e30aead99202f77ae1076107d95abf34fcef62)  
   * **Verdict:** Undetected (0/71 security vendors).
   * **Context:** Standard web portal landing page.
3. **Tutorial Resource URL:** [http://medwayacl.ac.uk/Tutorials/Logging_into_Moodle_eVoLvE_learner.doc](https://www.virustotal.com/gui/url/c59a89ef056f4246af3446ce5c4da47dabbcd8bdf25879747b9f3fbabe64426e)  
   * **Verdict:** Undetected (0/97 security vendors).
   * **Context:** Institutional documentation guiding users on authenticating into the Moodle LMS.
4. **Subdomain Infrastructure:**
   * [ftp.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/ftp.medwayacl.ac.uk)
   * [mail.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/mail.medwayacl.ac.uk)
   * [www.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/www.medwayacl.ac.uk)
   * **Context:** Standard organizational subdomains for file transfer, mail server functions, and main web traffic hosting.
5. **Historical IP Resolution:** [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23)  
   * **Context:** Legacy DNS record resolution dated November 11, 2016. No active malicious reputation is attached to this address.

---

## Target (DOMAIN): [medwayacl.ac.uk](https://www.virustotal.com/gui/domain/medwayacl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://medwayacl.ac.uk/Tutorials/Logging_into_Moodle_eVoLvE_learner.doc](https://www.virustotal.com/gui/url/c59a89ef056f4246af3446ce5c4da47dabbcd8bdf25879747b9f3fbabe64426e) *(Verdict: 0/97 malicious)*
  - [http://medwayacl.ac.uk/](https://www.virustotal.com/gui/url/e82cbf43d44de18c730b1a3931e30aead99202f77ae1076107d95abf34fcef62) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23) *(Date: 2016-11-11)*
- **Subdomains**:
  - [ftp.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/ftp.medwayacl.ac.uk)
  - [mail.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/mail.medwayacl.ac.uk)
  - [www.medwayacl.ac.uk](https://www.virustotal.com/gui/domain/www.medwayacl.ac.uk)
  - [medwayacl.ac.uk](https://www.virustotal.com/gui/domain/medwayacl.ac.uk)
---