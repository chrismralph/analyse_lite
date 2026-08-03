# GTI Analysis Report
Generated on: 2026-07-31 13:14:18


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/leithschoolofart.ac.uk)  
**Assessment Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/leithschoolofart.ac.uk) utilizing multi-engine telemetry from VirusTotal and Google Threat Intelligence (GTI). The primary target is an educational institution domain associated with the Leith School of Art.

Based on current threat intelligence telemetry, **0 out of 91 vendor security engines** have flagged [leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/leithschoolofart.ac.uk) as malicious. The overall risk assessment verdict for this domain is **UNDETECTED**, yielding a calculated threat severity rating of **NONE**. 

Key observations indicate stable, legitimate operational infrastructure. Telemetry demonstrates consistent domain resolutions across expected UK hosting infrastructure over the past two years, with no active indicators of compromise (IOCs), malicious file associations, or active command-and-control (C2) activity tied to the evaluated endpoints.

---

## II. Threat Actors and Campaigns

A rigorous cross-referencing of global threat database records, intelligence feeds, and attribution metrics indicates **no active Threat Actors or Campaigns** currently leveraging or targeting [leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/leithschoolofart.ac.uk).

### Campaign Context & Threat Landscape Analysis
While no Advanced Persistent Threat (APT) groups or cybercrime syndicates (e.g., ransomware operators, credential harvesting campaigns) are linked to this domain, academic and educational institutions remain frequent targets for:
1. **Credential Harvesting & Phishing:** Adversaries frequently register typosquatted domains resembling legitimate educational portals to target staff and students.
2. **Infrastructure Hijacking:** Vulnerable CMS platforms on educational sites are occasionally targeted for web shells or drive-by download redirections.

At present, [leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/leithschoolofart.ac.uk) shows no signs of active exploitation, compromise, or malicious campaign usage.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Continuous Infrastructure Monitoring:** Monitor domain DNS resolution changes (e.g., shifts from recent IP infrastructure) to detect potential DNS hijacking or unauthorized hosting changes.
2. **Implement Brand Protection & Typosquatting Monitoring:** Periodically scan for lookalike domain registrations targeting the main organization.
3. **Enforce HTTPS & HSTS:** Ensure all HTTP requests to [http://www.leithschoolofart.ac.uk/](https://www.virustotal.com/gui/url/967f3a8069e51fb15adf75dc1e39b1f0749cb0d7df2f3c9f05afe72200516ee0) and [http://leithschoolofart.ac.uk/](https://www.virustotal.com/gui/url/fbabcd00c702728dd0d2ac97b6cf81261ba00295e4cd3d3032c9f5f86a877da8) strictly enforce HTTPS via [https://www.leithschoolofart.ac.uk/](https://www.virustotal.com/gui/url/d5fd403ca1db1e9ca199a0df2c5a73cd7abea812f6ab2113407e133174bc6f48).

### YARA Rule (Detection & Proactive Threat Hunting)
The following YARA rule is drafted for deployment across endpoint and network security solutions to hunt for potential phishing kits or malicious scripts spoofing the target domain:

```yara
rule Hunt_LeithSchoolOfArt_Brand_Spoofing {
    meta:
        description = "Detects references to Leith School of Art domains within suspicious binaries or web scripts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "Internal CTI Assessment"
    strings:
        $domain1 = "leithschoolofart.ac.uk" ascii wide nocase
        $domain2 = "www.leithschoolofart.ac.uk" ascii wide nocase
        $fp_cert = "Issued to: leithschoolofart.ac.uk" ascii wide
    condition:
        any of ($domain*) and not $fp_cert
}
```

### Network Blocklist & Infrastructure Tracking Candidates
*Note: The following infrastructure belongs to legitimate web hosting services associated with the target domain. They are provided here for network tracking and baseline inventory rather than active blocking, to avoid unintended service disruption.*

* **Domains Under Baseline Tracking:**
  * [leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/leithschoolofart.ac.uk)
  * [www.leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/www.leithschoolofart.ac.uk)
* **Associated IP Infrastructure (Historical & Current Resolutions):**
  * [95.138.173.212](https://www.virustotal.com/gui/ip-address/95.138.173.212) (Observed: 2026-01-15)
  * [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) (Observed: 2025-03-18)

---

## IV. Key Threats Identified

A breakdown of identified threats categorized by threat severity level:

### Critical Severity Threats
* **None Identified (0/91 Vendors Flagged).**

### High Severity Threats
* **None Identified.**

### Medium Severity Threats
* **None Identified.**

### Low / Informational Severity Threats
* **Infrastructure Evolution Tracking:** The resolution history of [leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/leithschoolofart.ac.uk) shows a hosting transition from [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) (recorded March 18, 2025) to [95.138.173.212](https://www.virustotal.com/gui/ip-address/95.138.173.212) (recorded January 15, 2026). While non-malicious, shifts in hosting providers represent routine points of interest for attack surface management.

---

## V. Undetected / Benign Observations

Detailed analysis of benign telemetry and communicating infrastructure evaluated during this assessment:

1. **Evaluated URLs & Web Infrastructure:**
   * [https://www.leithschoolofart.ac.uk/](https://www.virustotal.com/gui/url/d5fd403ca1db1e9ca199a0df2c5a73cd7abea812f6ab2113407e133174bc6f48): Assessed by 98 security vendors with **0 malicious detections**. Serves as the primary secure web portal for the institution.
   * [http://www.leithschoolofart.ac.uk/](https://www.virustotal.com/gui/url/967f3a8069e51fb15adf75dc1e39b1f0749cb0d7df2f3c9f05afe72200516ee0): Assessed by 92 security vendors with **0 malicious detections**. Serves as standard HTTP web traffic.
   * [http://leithschoolofart.ac.uk/](https://www.virustotal.com/gui/url/fbabcd00c702728dd0d2ac97b6cf81261ba00295e4cd3d3032c9f5f86a877da8): Assessed by 97 security vendors with **0 malicious detections**. Canonical HTTP root redirect.

2. **Domain & Subdomain Structure:**
   * The apex domain [leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/leithschoolofart.ac.uk) and associated host [www.leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/www.leithschoolofart.ac.uk) exhibit clear operational continuity with standard corporate domain configuration practices.

3. **Conclusion:**
   The assets analyzed present a clean security profile. No further corrective action is required beyond standard perimeter defense maintenance and continuous CTI monitoring.

---

## Target (DOMAIN): [leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/leithschoolofart.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.leithschoolofart.ac.uk/](https://www.virustotal.com/gui/url/967f3a8069e51fb15adf75dc1e39b1f0749cb0d7df2f3c9f05afe72200516ee0) *(Verdict: 0/92 malicious)*
  - [https://www.leithschoolofart.ac.uk/](https://www.virustotal.com/gui/url/d5fd403ca1db1e9ca199a0df2c5a73cd7abea812f6ab2113407e133174bc6f48) *(Verdict: 0/98 malicious)*
  - [http://leithschoolofart.ac.uk/](https://www.virustotal.com/gui/url/fbabcd00c702728dd0d2ac97b6cf81261ba00295e4cd3d3032c9f5f86a877da8) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [95.138.173.212](https://www.virustotal.com/gui/ip-address/95.138.173.212) *(Date: 2026-01-15)*
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2025-03-18)*
- **Subdomains**:
  - [www.leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/www.leithschoolofart.ac.uk)
  - [leithschoolofart.ac.uk](https://www.virustotal.com/gui/domain/leithschoolofart.ac.uk)
---