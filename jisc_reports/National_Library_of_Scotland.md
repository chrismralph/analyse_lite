# GTI Analysis Report
Generated on: 2026-07-31 13:21:03


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Date of Report:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Source Telemetry:** VirusTotal / GTI Threat Intelligence Aggregation  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on specific UK higher education and cultural infrastructure domain targets: **[nls.ac.uk](https://www.virustotal.com/gui/domain/nls.ac.uk)** (National Library of Scotland) and **[scurl.ac.uk](https://www.virustotal.com/gui/domain/scurl.ac.uk)** (Scottish Confederation of University & Research Libraries). 

Telemetry derived from 91 security vendors confirms a benign security posture across all queried domains, subdomains, associated URLs, and historic IP resolutions. Neither domain exhibited malicious indicators, malware distribution signatures, active command-and-control (C2) associations, or compromised staging environments. Both entities currently show a verdict of **UNDETECTED** with a threat severity rating of **NONE**.

While current threat vectors are minimal, academic and research infrastructure remains a frequent secondary target for credential harvesting and supply-chain pivoting. Ongoing monitoring is recommended to ensure hosted assets remain uncompromised.

---

## II. Threat Actors and Campaigns

Based on the provided telemetry, **no active Threat Actors or structured cyber threat campaigns** are linked to [nls.ac.uk](https://www.virustotal.com/gui/domain/nls.ac.uk) or [scurl.ac.uk](https://www.virustotal.com/gui/domain/scurl.ac.uk). 

* **Campaign Analysis:** Zero malicious campaign tags, watermarks, or C2 routing schemes were identified.
* **Actor Attribution:** No Advanced Persistent Threat (APT) groups or cybercrime threat actors are observed utilizing these domains or their associated IP infrastructure ([198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145), [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144), [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144), [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145), [109.74.195.178](https://www.virustotal.com/gui/ip-address/109.74.195.178)).
* **Risk Assessment Context:** Educational and cultural institutions are frequently targeted for identity theft and research espionage. Although no actor activity is evident, continuous monitoring for domain lookalikes (typosquatting) is recommended to prevent brand impersonation.

---

## III. Actionable Summary

### 1. Prioritized Remediation & Defensive Steps
1. **Maintain Baseline DNS & Domain Security:** Continue enforcing CAA records, DNSSEC, and strict SPF/DKIM/DMARC policies on [nls.ac.uk](https://www.virustotal.com/gui/domain/nls.ac.uk) and [scurl.ac.uk](https://www.virustotal.com/gui/domain/scurl.ac.uk) to prevent domain spoofing.
2. **Infrastructure Auditing:** Periodically audit historical hosting endpoints such as [109.74.195.178](https://www.virustotal.com/gui/ip-address/109.74.195.178) and web hosting clusters ([198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) to [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)) to ensure third-party content management systems (CMS) remain patched.
3. **Passive Monitoring:** Monitor subdomains such as [www.nls.ac.uk](https://www.virustotal.com/gui/domain/www.nls.ac.uk) and [www.scurl.ac.uk](https://www.virustotal.com/gui/domain/www.scurl.ac.uk) for unmanaged resource creation.

### 2. YARA Rule Syntax (Detection / Hunting Baseline)
Because no malicious files were identified, the following hunting rule is generated to audit system or network artifacts referencing these legitimate target domains or internal assets to detect potential spoofing or unauthorized embedding:

```yara
rule Informational_Academic_Domain_References {
    meta:
        description = "Detects references to targeted Scottish academic domains for asset tracking and auditing"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain_nls = "nls.ac.uk" ascii wide nocase
        $domain_scurl = "scurl.ac.uk" ascii wide nocase
        $url_shedl = "scurl.ac.uk/WG/SHEDL/" ascii wide nocase
    condition:
        any of them
}
```

### 3. Infrastructure Monitoring Candidates
*Note: Because no entries tested positive for malware, these candidates represent monitored baseline infrastructure rather than active blocking candidates.*

* **Domains for SIEM Monitoring:**
  * [nls.ac.uk](https://www.virustotal.com/gui/domain/nls.ac.uk)
  * [www.nls.ac.uk](https://www.virustotal.com/gui/domain/www.nls.ac.uk)
  * [scurl.ac.uk](https://www.virustotal.com/gui/domain/scurl.ac.uk)
  * [www.scurl.ac.uk](https://www.virustotal.com/gui/domain/www.scurl.ac.uk)
* **Associated Hosting IPs (Audit List):**
  * [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)
  * [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)
  * [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144)
  * [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)
  * [109.74.195.178](https://www.virustotal.com/gui/ip-address/109.74.195.178)

---

## IV. Key Threats Identified

No malicious files, malicious payloads, or threat indicators were flagged during this assessment.

| Severity Level | Threat Count | Description / Affected Hash | Status |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | 0 | None Identified | N/A |
| **HIGH** | 0 | None Identified | N/A |
| **MEDIUM** | 0 | None Identified | N/A |
| **LOW** | 0 | None Identified | N/A |

Both primary target domains returned 0/91 vendor detections, indicating clean standing across global intelligence engines.

---

## V. Undetected/Benign Observations

Analysis of benign telemetry confirms that the requested target structures represent normal, non-malicious academic web resources:

1. **Domain [nls.ac.uk](https://www.virustotal.com/gui/domain/nls.ac.uk):**
   * **Verdict:** 0/91 security vendors flagged this domain.
   * **Associated Infrastructure:** Subdomain [www.nls.ac.uk](https://www.virustotal.com/gui/domain/www.nls.ac.uk) is active and verified benign.

2. **Domain [scurl.ac.uk](https://www.virustotal.com/gui/domain/scurl.ac.uk):**
   * **Verdict:** 0/91 security vendors flagged this domain.
   * **Subdomains:** Identified clean subdomains include [www.scurl.ac.uk](https://www.virustotal.com/gui/domain/www.scurl.ac.uk) and [scurl.ac.uk](https://www.virustotal.com/gui/domain/scurl.ac.uk).
   * **Verified Legitimate URLs:**
     * [https://scurl.ac.uk/](https://www.virustotal.com/gui/url/458416992edc1b63312f4c5c18801c92746599d339783de8a9f2e797b552781b) (0/91 detections) - Root landing page.
     * [http://scurl.ac.uk/WG/SHEDL/about.html](https://www.virustotal.com/gui/url/e0f7f21723e51aa8e5360410c3f9bb30914676bd345136bdcdc6f159883622bd) (0/90 detections) - Scottish Higher Education Digital Library information page.
     * [http://scurl.ac.uk/strathclyde-library-achieved-green-impact-award/](https://www.virustotal.com/gui/url/03df6a67268dc895d21779b0a39fff1b2ae9fe1fcc145de09e392d571825a6b8) (0/89 detections) - Institutional news article.
   * **Historical IP Resolutions:**
     * [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145), [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144), [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144), and [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) (Resolved March 2020) correspond to standard cloud content-hosting infrastructure (e.g., Squarespace).
     * [109.74.195.178](https://www.virustotal.com/gui/ip-address/109.74.195.178) (Resolved November 2019) corresponds to European web hosting services.

**Conclusion:** All observed endpoints operate strictly within their intended capacity without evidence of compromise or malicious intent.

---

## Target (DOMAIN): [nls.ac.uk](https://www.virustotal.com/gui/domain/nls.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.nls.ac.uk](https://www.virustotal.com/gui/domain/www.nls.ac.uk)
---
## Target (DOMAIN): [scurl.ac.uk](https://www.virustotal.com/gui/domain/scurl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://scurl.ac.uk/](https://www.virustotal.com/gui/url/458416992edc1b63312f4c5c18801c92746599d339783de8a9f2e797b552781b) *(Verdict: 0/91 malicious)*
  - [http://scurl.ac.uk/WG/SHEDL/about.html](https://www.virustotal.com/gui/url/e0f7f21723e51aa8e5360410c3f9bb30914676bd345136bdcdc6f159883622bd) *(Verdict: 0/90 malicious)*
  - [http://scurl.ac.uk/strathclyde-library-achieved-green-impact-award/](https://www.virustotal.com/gui/url/03df6a67268dc895d21779b0a39fff1b2ae9fe1fcc145de09e392d571825a6b8) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2020-03-09)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2020-03-09)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2020-03-09)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2020-03-09)*
  - [109.74.195.178](https://www.virustotal.com/gui/ip-address/109.74.195.178) *(Date: 2019-11-14)*
- **Subdomains**:
  - [www.scurl.ac.uk](https://www.virustotal.com/gui/domain/www.scurl.ac.uk)
  - [scurl.ac.uk](https://www.virustotal.com/gui/domain/scurl.ac.uk)
---