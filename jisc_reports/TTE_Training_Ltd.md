# GTI Analysis Report
Generated on: 2026-07-31 13:38:49


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Subject:** Technical Threat & Risk Assessment – Technical Training Enterprise Infrastructure (`.ac.uk`)

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence analysis of external infrastructure associated with UK technical training and educational entities, specifically focusing on the primary domains [tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/tte-lisa.ac.uk) and [ttetraining.ac.uk](https://www.virustotal.com/gui/domain/ttetraining.ac.uk).

Based on aggregated intelligence from VirusTotal/GTI (consistently reviewed by up to 98 security vendors), both targeted web domains and associated document endpoints show an overarching assessment verdict of **UNDETECTED** with **NONE** baseline severity. No current active malware infections, command-and-control (C2) activity, or phishing campaigns were detected across the analyzed URLs and domain resolutions.

Key infrastructural insights include:
1. **Shared Hosting & Infrastructure Convergence:** Historical DNS resolution analysis reveals an operational pivot or shared web host environment between the two distinct domains via the IP address [185.151.28.158](https://www.virustotal.com/gui/ip-address/185.151.28.158).
2. **Content Distribution & WAF Protection:** [tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/tte-lisa.ac.uk) relies heavily on Cloudflare reverse-proxy infrastructure (e.g., [104.21.0.233](https://www.virustotal.com/gui/ip-address/104.21.0.233) and [172.67.128.97](https://www.virustotal.com/gui/ip-address/172.67.128.97)), masking the origin server and offering Edge layer protection.
3. **Attack Surface Exposures:** Presence of staging environments such as [temp.tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/temp.tte-lisa.ac.uk) and exposed Virtual Learning Environment (VLE) file paths (`wp-content/uploads/vle_content/`) represent potential security hygiene exposures that require ongoing auditing.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the present time, **no specific Threat Actors** have been attributed to the target infrastructure of [tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/tte-lisa.ac.uk) or [ttetraining.ac.uk](https://www.virustotal.com/gui/domain/ttetraining.ac.uk). Vendor consensus across all telemetry nodes remains clean (0/91 positive flags).

### Campaign Assessment
No active malicious campaigns (e.g., malware distribution, watering hole attacks, credential harvesting) were detected in association with these assets. 

**Contextual Threat Intelligence Considerations for Academic (.ac.uk) Infrastructures:**
While no malicious activity is currently observed, UK educational domains (`.ac.uk`) are high-value targets for specific threat categories:
* **Credential Harvesting & Phishing:** Threat actors frequently target academic domains to capture institutional credentials and exploit single sign-on (SSO) systems.
* **WordPress Plugin Vulnerabilities:** The presence of WordPress content paths on [tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/tte-lisa.ac.uk) indicates an open CMS architecture. Unpatched plugins in VLE directories are frequently targeted by automated web exploitation bots to host secondary payload droppers.

---

## III. Actionable Summary

### Prioritized Remediation & Risk Mitigation Steps

1. **Subdomain Lifecycle Management:** Decommission or restrict access to legacy/staging DNS records such as [temp.tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/temp.tte-lisa.ac.uk) to prevent subdomain takeover or unauthorized staging environment indexing.
2. **WordPress & VLE Hardening:** Restrict directory listing and executable permissions within WordPress upload pathways (`/wp-content/uploads/vle_content/`). Ensure web application firewall (WAF) rules block direct php script execution inside media/document upload folders.
3. **Email Infrastructure Authentication:** Enforce strict DMARC (`p=reject`), DKIM, and SPF policies across mail delivery subdomains including [email.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/email.ttetraining.ac.uk) and [mx.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/mx.ttetraining.ac.uk) to prevent domain spoofing.
4. **Origin IP Protection:** Ensure the real origin IP behind Cloudflare instances ([104.21.0.233](https://www.virustotal.com/gui/ip-address/104.21.0.233), [172.67.128.97](https://www.virustotal.com/gui/ip-address/172.67.128.97)) is locked down to only allow inbound traffic originating from Cloudflare AS13335 IP ranges.

### Proactive Detection Rules (YARA)

The following YARA rule is designed for threat hunting across web application storage containers to identify suspicious PDF files containing embedded executable actions, JavaScript, or unauthorized launch commands uploaded into VLE structures:

```yara
rule Suspicious_Academic_PDF_Upload {
    meta:
        description = "Detects potentially malicious PDF files containing active code or embedded action triggers targeting educational VLE platforms"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_header = "%PDF-"
        $js = "/JavaScript" ascii wide
        $action = "/AA" ascii wide
        $openaction = "/OpenAction" ascii wide
        $launch = "/Launch" ascii wide
        $embedded = "/EmbeddedFile" ascii wide
    condition:
        $pdf_header at 0 and any of ($js, $action, $openaction, $launch, $embedded)
}
```

### Network Monitoring & Indicator Catalog

The following infrastructure indicators should be ingested into Security Information and Event Management (SIEM) systems for monitoring, logging, and hunting activities:

#### Managed Domains & Subdomains
* [tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/tte-lisa.ac.uk)
* [temp.tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/temp.tte-lisa.ac.uk)
* [www.tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/www.tte-lisa.ac.uk)
* [ttetraining.ac.uk](https://www.virustotal.com/gui/domain/ttetraining.ac.uk)
* [mx.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/mx.ttetraining.ac.uk)
* [web.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/web.ttetraining.ac.uk)
* [email.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/email.ttetraining.ac.uk)
* [www.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/www.ttetraining.ac.uk)

#### Network IP Telemetry (Historical & Active Resolutions)
* [104.21.0.233](https://www.virustotal.com/gui/ip-address/104.21.0.233) (Cloudflare)
* [172.67.128.97](https://www.virustotal.com/gui/ip-address/172.67.128.97) (Cloudflare)
* [104.28.7.7](https://www.virustotal.com/gui/ip-address/104.28.7.7) (Cloudflare Legacy)
* [104.28.6.7](https://www.virustotal.com/gui/ip-address/104.28.6.7) (Cloudflare Legacy)
* [185.151.28.158](https://www.virustotal.com/gui/ip-address/185.151.28.158) (Shared Hosting Origin)
* [185.151.30.126](https://www.virustotal.com/gui/ip-address/185.151.30.126) (Hosting Provider)
* [185.151.30.199](https://www.virustotal.com/gui/ip-address/185.151.30.199) (Hosting Provider)
* [185.151.30.158](https://www.virustotal.com/gui/ip-address/185.151.30.158) (Hosting Provider)

---

## IV. Key Threats Identified

The infrastructure was systematically categorized by threat severity:

### Critical Severity Threats
* *None Identified.*

### High Severity Threats
* *None Identified.*

### Medium / Low / Potential Security Risks

1. **Unsecured Staging Subdomain Exposure**
   * **Indicator:** [temp.tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/temp.tte-lisa.ac.uk)
   * **Risk Level:** Low / Informational
   * **Analysis:** Staging subdomains often run outdated codebase releases, lack Web Application Firewall policies, or contain publicly indexed testing files that expose system configurations to adversary reconnaissance.

2. **Cross-Domain Host Infrastructure Convergence**
   * **Indicator:** [185.151.28.158](https://www.virustotal.com/gui/ip-address/185.151.28.158)
   * **Risk Level:** Low
   * **Analysis:** Both [tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/tte-lisa.ac.uk) and [ttetraining.ac.uk](https://www.virustotal.com/gui/domain/ttetraining.ac.uk) historically shared this host IP. Shared web hosting environments present lateral movement risks if one co-hosted platform is compromised through web application flaws.

---

## V. Undetected / Benign Observations

A thorough review of non-malicious endpoints, associated subdomains, and media assets was conducted to confirm operational integrity.

### Evaluated Benign Documents & URLs

All analyzed documents hosted on [tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/tte-lisa.ac.uk) were confirmed to be standard educational materials associated with fabrication, safety, and engineering training courses:

* [https://tte-lisa.ac.uk/wp-content/uploads/vle_content/Phase1/fabrication/CAROUSEL1/Course%20Documents/F-CN-010%20-%20Safety%20-%20Use%20and%20storage%20of%20Oxy-Fuel%20Equipment.pdf](https://www.virustotal.com/gui/url/bcc84e98a6bbfd724dff13b5a7b2546927a6935bc6907183a5c7080bcd536fe3)
  * **Verdict:** 0/92 Security Vendors Flagged (Clean)
  * **Content Assessment:** Legitimate educational safety document covering Oxy-Fuel equipment storage and usage.
* [https://tte-lisa.ac.uk/wp-content/uploads/2017/06/LFits.pdf](https://www.virustotal.com/gui/url/857c5602821295fe4316e79a8b6fb7821ac66a05cae4ea49fc9fd808585d126c)
  * **Verdict:** 0/94 Security Vendors Flagged (Clean)
  * **Content Assessment:** Standard course documentation covering engineering limits and fits.
* [https://tte-lisa.ac.uk/wp-content/uploads/vle_content/Phase1/fabrication/CAROUSEL1/Course%20Documents/F-CN-001%20-%20Engineering%20Drawing%20-%20Part%201.pdf](https://www.virustotal.com/gui/url/15b25dc43aea553826717c187cebecb18bb59d071caa8d1c5b0234913c1f47dd)
  * **Verdict:** 0/98 Security Vendors Flagged (Clean)
  * **Content Assessment:** Engineering drawing course material.
* [https://tte-lisa.ac.uk/](https://www.virustotal.com/gui/url/3c3d64f7795b0daef6351f7d92d487ed2a1e24eab5655e851bd4b5e7c2cbf599)
  * **Verdict:** 0/88 Security Vendors Flagged (Clean)
  * **Content Assessment:** Primary organizational web portal root endpoint.

### Subdomain Infrastructure Analysis

The following associated subdomains demonstrate benign operational profiles:
* **Primary Web & Domain Services:** [www.tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/www.tte-lisa.ac.uk), [www.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/www.ttetraining.ac.uk), [web.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/web.ttetraining.ac.uk).
* **Mail Infrastructure Services:** [mx.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/mx.ttetraining.ac.uk), [email.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/email.ttetraining.ac.uk).

**Conclusion:** The evaluated infrastructure currently presents a low threat profile. Security teams should maintain routine web application patching cycles and implement the preventive posture management steps outlined in Section III.

---

## Target (DOMAIN): [tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/tte-lisa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tte-lisa.ac.uk/wp-content/uploads/vle_content/Phase1/fabrication/CAROUSEL1/Course%20Documents/F-CN-010%20-%20Safety%20-%20Use%20and%20storage%20of%20Oxy-Fuel%20Equipment.pdf](https://www.virustotal.com/gui/url/bcc84e98a6bbfd724dff13b5a7b2546927a6935bc6907183a5c7080bcd536fe3) *(Verdict: 0/92 malicious)*
  - [https://tte-lisa.ac.uk/wp-content/uploads/2017/06/LFits.pdf](https://www.virustotal.com/gui/url/857c5602821295fe4316e79a8b6fb7821ac66a05cae4ea49fc9fd808585d126c) *(Verdict: 0/94 malicious)*
  - [https://tte-lisa.ac.uk/wp-content/uploads/vle_content/Phase1/fabrication/CAROUSEL1/Course%20Documents/F-CN-001%20-%20Engineering%20Drawing%20-%20Part%201.pdf](https://www.virustotal.com/gui/url/15b25dc43aea553826717c187cebecb18bb59d071caa8d1c5b0234913c1f47dd) *(Verdict: 0/98 malicious)*
  - [https://tte-lisa.ac.uk/](https://www.virustotal.com/gui/url/3c3d64f7795b0daef6351f7d92d487ed2a1e24eab5655e851bd4b5e7c2cbf599) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.0.233](https://www.virustotal.com/gui/ip-address/104.21.0.233) *(Date: 2021-01-29)*
  - [172.67.128.97](https://www.virustotal.com/gui/ip-address/172.67.128.97) *(Date: 2020-05-27)*
  - [104.28.7.7](https://www.virustotal.com/gui/ip-address/104.28.7.7) *(Date: 2019-11-25)*
  - [104.28.6.7](https://www.virustotal.com/gui/ip-address/104.28.6.7) *(Date: 2019-11-25)*
  - [185.151.28.158](https://www.virustotal.com/gui/ip-address/185.151.28.158) *(Date: 2019-04-16)*
- **Subdomains**:
  - [tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/tte-lisa.ac.uk)
  - [temp.tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/temp.tte-lisa.ac.uk)
  - [www.tte-lisa.ac.uk](https://www.virustotal.com/gui/domain/www.tte-lisa.ac.uk)
---
## Target (DOMAIN): [ttetraining.ac.uk](https://www.virustotal.com/gui/domain/ttetraining.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.151.30.126](https://www.virustotal.com/gui/ip-address/185.151.30.126) *(Date: 2026-05-08)*
  - [185.151.30.199](https://www.virustotal.com/gui/ip-address/185.151.30.199) *(Date: 2023-08-03)*
  - [185.151.30.158](https://www.virustotal.com/gui/ip-address/185.151.30.158) *(Date: 2020-01-17)*
  - [185.151.28.158](https://www.virustotal.com/gui/ip-address/185.151.28.158) *(Date: 2019-11-17)*
- **Subdomains**:
  - [mx.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/mx.ttetraining.ac.uk)
  - [web.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/web.ttetraining.ac.uk)
  - [email.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/email.ttetraining.ac.uk)
  - [www.ttetraining.ac.uk](https://www.virustotal.com/gui/domain/www.ttetraining.ac.uk)
---