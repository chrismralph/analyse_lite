# GTI Analysis Report
Generated on: 2026-07-31 12:56:27


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Telemetry & Attack Surface Assessment

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** Academic Domains & Associated Infrastructure (`.ac.uk`)  

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence analysis of eight primary academic infrastructure domains associated with UK higher and further education organizations, primarily centered around Cardiff and Vale College (CAVC) and historical legacy entities in Wales. 

The overall security posture across the assessed apex domains remains **Low Risk / Uncompromised** from an apex perspective, with all primary domain targets returning an aggregate security engine detection score of **0/91 (UNDETECTED)** on VirusTotal/GTI. However, granular telemetry reveals **15 specific URLs** under [cavc.ac.uk](https://www.virustotal.com/gui/domain/cavc.ac.uk) that triggered isolated security vendor flags (ranging from `1/71` to `1/93` malicious detections). While single-engine detections are frequently categorized as false positives or minor web reputation anomalies (e.g., historical web scrapers, dynamic content flags, or third-party web resource inclusions), they warrant targeted web application reviews.

Furthermore, operational exposure analysis reveals an extensive external attack surface spanning remote access gateways (e.g., Cisco ASA appliances, remote desktop portals), internal identity management services (Shibboleth SSO), and legacy webmail/NAS servers across linked domains such as [barry.ac.uk](https://www.virustotal.com/gui/domain/barry.ac.uk) and [glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/glan-hafren.ac.uk).

---

## II. Threat Actors and Campaigns

Based on current VirusTotal/GTI global threat telemetry and correlated indicator analysis, **no specific Threat Actors or Advanced Persistent Threat (APT) campaigns** have been explicitly attributed to the target infrastructure or associated URLs evaluated in this dataset.

### Contextual Threat Landscape Analysis
While active threat campaign activity is absent in the current dataset, academic infrastructure of this profile historically faces two primary threat vectors:
1. **Opportunistic Web Exploitation & Malicious Content Injection:** Legacy Content Management Systems (CMS) hosting course pages or media files (e.g., `.ashx` handlers, PDF/document portals) are frequently targeted by automated scanning tools for SEO spam, redirect injection, or malicious document distribution.
2. **Credential Harvesting & Perimeter Intrusion:** Exposed subdomains dedicated to authentication (e.g., [shibboleth.barry.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.barry.ac.uk)) and remote management (e.g., [ciscoasa.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/ciscoasa.glan-hafren.ac.uk), [remote.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote.cavc.ac.uk)) represent primary vectors for brute-force attacks and vulnerability exploitation targeting perimeter edge devices.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Web Application Security Audit (High Priority):**
   * Perform an immediate web application security scan on the 15 flagged URL endpoints under [cavc.ac.uk](https://www.virustotal.com/gui/domain/cavc.ac.uk). Verify page content integrity, inspect `.ashx` media handlers (e.g., dynamic media downloaders), and confirm that no malicious JavaScript injection or rogue redirects are taking place.
2. **Attack Surface Reduction & Decommissioning (Medium Priority):**
   * Review legacy infrastructure DNS records for decommissioned institutions, specifically subdomains under [glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/glan-hafren.ac.uk) (e.g., [citybackup.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/citybackup.glan-hafren.ac.uk), [ciscoasa.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/ciscoasa.glan-hafren.ac.uk)) and [barry.ac.uk](https://www.virustotal.com/gui/domain/barry.ac.uk) (e.g., [gnatbox.barry.ac.uk](https://www.virustotal.com/gui/domain/gnatbox.barry.ac.uk)). Decommission unused subdomains to prevent DNS hijacking or sub-domain takeover.
3. **Multi-Factor Authentication & Edge Appliance Patching (High Priority):**
   * Enforce MFA on all identified remote login gateways ([remote.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote.cavc.ac.uk), [remote1a.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote1a.cavc.ac.uk), [remote2a.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote2a.cavc.ac.uk)). Ensure firewall edge interfaces (e.g., Cisco ASA devices) are patched against active CVEs.

---

### Detection Artifacts & YARA Rule Syntax

The following draft YARA rule is tailored to detect traffic or file content referencing suspicious URI paths identified within the intelligence dataset:

```yara
rule Risk_CAVC_Flagged_Web_Paths {
    meta:
        description = "Detects web traffic, script objects, or raw HTTP streams matching security-flagged paths on CAVC domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low-Medium"
        reference = "VirusTotal Flagged Telemetry"

    strings:
        $domain = "cavc.ac.uk" ascii wide nocase
        $path1 = "/en/about-cavc/sites-facilities/our-sites/site-landing-pages/barry" ascii wide
        $path2 = "/en/cavc-for/apprenticeships" ascii wide
        $path3 = "/en/courses/art/design-for-multimedia" ascii wide
        $path4 = "/en/about-cavc/sites-facilities/our-sites/site-landing-pages/icat" ascii wide
        $path5 = "/en/ccf" ascii wide
        $path6 = "/parttimefunding" ascii wide
        $path7 = "/en/higher-education/he-courses" ascii wide
        $path8 = "enterprise-annual-impact-review-2019-english.ashx" ascii wide
        $path9 = "/en/courses/pla/retrofit-coordinator" ascii wide
        $path10 = "/en/coronavirus" ascii wide
        $path11 = "/en/courses/python-programming" ascii wide
        $path12 = "/en/about-cavc/jobs" ascii wide

    condition:
        $domain and 1 of ($path*)
}
```

---

### Network Blocklist / Monitoring Candidates

The following IP addresses and URLs are recommended for enhanced security monitoring and inspection within SIEM/Proxy logs:

#### Suspicious URL Indicators for Inspection:
* [https://cavc.ac.uk/en/about-cavc/sites-facilities/our-sites/site-landing-pages/barry](https://www.virustotal.com/gui/url/d95f2ba82144bbc573c1296beb58c81568e5a87b9eb18e23be057c3c0c3f8c0a)
* [https://cavc.ac.uk/en/cavc-for/apprenticeships](https://www.virustotal.com/gui/url/6c88a49f03475f1b8cd1a158b42800d735d20d888d170b0a50b74107c1684b5a)
* [https://cavc.ac.uk/en/courses/art/design-for-multimedia](https://www.virustotal.com/gui/url/21c043616cd9a6f2bded0aea3234742d5cb9f935f5a7994dc2aee53c76192e72)
* [https://cavc.ac.uk/en/about-cavc/sites-facilities/our-sites/site-landing-pages/icat](https://www.virustotal.com/gui/url/60822f743dd6e02740d75a6c662342b7c7e1af47c963f89e5f55e46c89daf1c6)
* [https://cavc.ac.uk/en/ccf](https://www.virustotal.com/gui/url/e7a04b3a626bda4903eb0ff4ea0f7c80a8bcb44b72b99040983a0e047de18f70)
* [https://cavc.ac.uk/parttimefunding](https://www.virustotal.com/gui/url/da40940e1f4e5831c460884895f49c155f659205ca001e431122ec887960b8d8)
* [http://cavc.ac.uk/cy/parttimefunding](https://www.virustotal.com/gui/url/f565de948422e20375b91b25778aebe5d904f9051d339ebee5360e7c10940d02)
* [https://cavc.ac.uk/en/higher-education/he-courses](https://www.virustotal.com/gui/url/1d30d6876f7a7d45b436540ce14bb9fb131364a1c34bc0f5278c9d4a29e1f181)
* [http://cavc.ac.uk/-/media/portals/careers-and-ideas/j17390-cavc-enterprise-annual-impact-review-2019-english.ashx?la=en](https://www.virustotal.com/gui/url/4e458b5a5fcb61913faa35162acff0fffa3950662533cd4364a1ab27a3a64418)
* [https://cavc.ac.uk/en/courses/pla/retrofit-coordinator](https://www.virustotal.com/gui/url/8e9cec58c02455f76c94bb3371c0b9e83ed58b2bdf28f5671cb27afcc1b17035)
* [https://cavc.ac.uk/en/coronavirus](https://www.virustotal.com/gui/url/a91edec549e28240f38775c924dfc4fb1c38b218c6c761425bb9f59e247f90c3)
* [https://cavc.ac.uk/en](https://www.virustotal.com/gui/url/98a8c2ae970b8a4f02d6a79ecca1e77d2842ce8ebeb5d7dca6fed02600b740c0)
* [https://cavc.ac.uk/en/](https://www.virustotal.com/gui/url/4786014b65be3a85091589d9c3fe5268d1bef997912cd19ad834a98226e97726)
* [https://cavc.ac.uk/en/courses/python-programming](https://www.virustotal.com/gui/url/1d0bad9a759d7bf60ccde3256ae85e168070bef6492101182b783a28bd50a023)
* [https://cavc.ac.uk/en/about-cavc/jobs](https://www.virustotal.com/gui/url/88463c6c312f34ba8bbd6f770cf6d024388d4191f8592187cf6a458c7cc717cf)

#### Associated Operational & Infrastructure IP Addresses:
* [52.142.190.205](https://www.virustotal.com/gui/ip-address/52.142.190.205) (Microsoft Azure Hosted Infrastructure - CAVC)
* [51.141.46.86](https://www.virustotal.com/gui/ip-address/51.141.46.86) (Microsoft Azure Infrastructure - CAVC)
* [109.169.68.248](https://www.virustotal.com/gui/ip-address/109.169.68.248) (Hosting Infrastructure - CAVC / Cardiff & Vale College)
* [5.133.182.209](https://www.virustotal.com/gui/ip-address/5.133.182.209) (Historical IP Resolution - CAVC)
* [213.246.101.96](https://www.virustotal.com/gui/ip-address/213.246.101.96) (Barry College Resolution)
* [194.83.157.52](https://www.virustotal.com/gui/ip-address/194.83.157.52) (JANET Academic Network Resolution - Glan Hafren)

---

## IV. Key Threats Identified

Although no malicious files or hashes were identified in the telemetry, the primary targets under observation exhibit specific URL-level anomalies categorized below by risk severity.

### Low Severity: Single-Vendor Flagged URLs (Anomalous Web Resources)
A total of 15 associated web resources hosted under [cavc.ac.uk](https://www.virustotal.com/gui/domain/cavc.ac.uk) were flagged by isolated security vendors. In most enterprise scenarios, 1-vendor detections out of 70+ engines represent low-confidence telemetry (such as heuristic web reputation scoring or false positives). However, they require verification to rule out compromised sub-pages or unpatched CMS dynamic content endpoints.

| Target Resource / URL | Detection Ratio | Risk Analysis |
| :--- | :--- | :--- |
| [https://cavc.ac.uk/en/about-cavc/sites-facilities/our-sites/site-landing-pages/barry](https://www.virustotal.com/gui/url/d95f2ba82144bbc573c1296beb58c81568e5a87b9eb18e23be057c3c0c3f8c0a) | **1/90** | Static content / location landing page flag |
| [https://cavc.ac.uk/en/cavc-for/apprenticeships](https://www.virustotal.com/gui/url/6c88a49f03475f1b8cd1a158b42800d735d20d888d170b0a50b74107c1684b5a) | **1/90** | Course portal page heuristic flag |
| [https://cavc.ac.uk/en/courses/art/design-for-multimedia](https://www.virustotal.com/gui/url/21c043616cd9a6f2bded0aea3234742d5cb9f935f5a7994dc2aee53c76192e72) | **1/90** | Course details page flag |
| [https://cavc.ac.uk/en/about-cavc/sites-facilities/our-sites/site-landing-pages/icat](https://www.virustotal.com/gui/url/60822f743dd6e02740d75a6c662342b7c7e1af47c963f89e5f55e46c89daf1c6) | **1/90** | Campus facilities landing page flag |
| [https://cavc.ac.uk/en/ccf](https://www.virustotal.com/gui/url/e7a04b3a626bda4903eb0ff4ea0f7c80a8bcb44b72b99040983a0e047de18f70) | **1/91** | Web redirect / shortcut page flag |
| [https://cavc.ac.uk/parttimefunding](https://www.virustotal.com/gui/url/da40940e1f4e5831c460884895f49c155f659205ca001e431122ec887960b8d8) | **1/88** | Student funding portal link flag |
| [http://cavc.ac.uk/cy/parttimefunding](https://www.virustotal.com/gui/url/f565de948422e20375b91b25778aebe5d904f9051d339ebee5360e7c10940d02) | **1/88** | Unencrypted (HTTP) Welsh funding link |
| [https://cavc.ac.uk/en/higher-education/he-courses](https://www.virustotal.com/gui/url/1d30d6876f7a7d45b436540ce14bb9fb131364a1c34bc0f5278c9d4a29e1f181) | **1/92** | Higher Ed course listing page |
| [http://cavc.ac.uk/-/media/portals/careers-and-ideas/j17390-cavc-enterprise-annual-impact-review-2019-english.ashx?la=en](https://www.virustotal.com/gui/url/4e458b5a5fcb61913faa35162acff0fffa3950662533cd4364a1ab27a3a64418) | **1/93** | ASP.NET `.ashx` dynamic document handler link |
| [https://cavc.ac.uk/en/courses/pla/retrofit-coordinator](https://www.virustotal.com/gui/url/8e9cec58c02455f76c94bb3371c0b9e83ed58b2bdf28f5671cb27afcc1b17035) | **1/93** | Special course portal page flag |
| [https://cavc.ac.uk/en/coronavirus](https://www.virustotal.com/gui/url/a91edec549e28240f38775c924dfc4fb1c38b218c6c761425bb9f59e247f90c3) | **1/93** | Legacy public advisory page |
| [https://cavc.ac.uk/en](https://www.virustotal.com/gui/url/98a8c2ae970b8a4f02d6a79ecca1e77d2842ce8ebeb5d7dca6fed02600b740c0) | **1/93** | Root language path redirect |
| [https://cavc.ac.uk/en/](https://www.virustotal.com/gui/url/4786014b65be3a85091589d9c3fe5268d1bef997912cd19ad834a98226e97726) | **1/93** | Main localized index page |
| [https://cavc.ac.uk/en/courses/python-programming](https://www.virustotal.com/gui/url/1d0bad9a759d7bf60ccde3256ae85e168070bef6492101182b783a28bd50a023) | **1/80** | Course page flag |
| [https://cavc.ac.uk/en/about-cavc/jobs](https://www.virustotal.com/gui/url/88463c6c312f34ba8bbd6f770cf6d024388d4191f8592187cf6a458c7cc717cf) | **1/71** | Recruitment landing page flag |

---

## V. Undetected/Benign Observations

All 8 primary root domains assessed returned a completely clean verdict across VirusTotal security vendors. However, an infrastructure assessment of their communicating subdomains and IPs highlights operational considerations regarding attack surface management:

### 1. Primary Academic Domains Analyzed
* **[aerospace-training-wales.ac.uk](https://www.virustotal.com/gui/domain/aerospace-training-wales.ac.uk):** Clean (`0/91` vendors). No additional subdomains or IP mappings detected in this dataset.
* **[cci.ac.uk](https://www.virustotal.com/gui/domain/cci.ac.uk):** Clean (`0/91` vendors). Hosts standard Web front-end [www.cci.ac.uk](https://www.virustotal.com/gui/domain/www.cci.ac.uk).
* **[cgh.ac.uk](https://www.virustotal.com/gui/domain/cgh.ac.uk):** Clean (`0/91` vendors). Associated with clean URL [http://cgh.ac.uk/](https://www.virustotal.com/gui/url/0bbee14ac8a8f9be989cc4407f2f5c6e74a54e2c69768b754f1c8f5761bd9a19) (`0/96` malicious).
* **[vgta.ac.uk](https://www.virustotal.com/gui/domain/vgta.ac.uk):** Clean (`0/91` vendors). Associated with [www.vgta.ac.uk](https://www.virustotal.com/gui/domain/www.vgta.ac.uk).

### 2. Infrastructure & Exposure Profile: [barry.ac.uk](https://www.virustotal.com/gui/domain/barry.ac.uk)
* **Verdict:** Clean (`0/91` vendors). Resolves to IP [213.246.101.96](https://www.virustotal.com/gui/ip-address/213.246.101.96).
* **Subdomain Assessment:** Demonstrates significant operational web assets:
  * Identity / SSO: [shibboleth.barry.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.barry.ac.uk)
  * Mail Infrastructure: [mail.barry.ac.uk](https://www.virustotal.com/gui/domain/mail.barry.ac.uk), [mail1.barry.ac.uk](https://www.virustotal.com/gui/domain/mail1.barry.ac.uk), [webmail.barry.ac.uk](https://www.virustotal.com/gui/domain/webmail.barry.ac.uk), [mhs.barry.ac.uk](https://www.virustotal.com/gui/domain/mhs.barry.ac.uk), [mhs1.barry.ac.uk](https://www.virustotal.com/gui/domain/mhs1.barry.ac.uk).
  * Learning & Internal Portals: [moodle.barry.ac.uk](https://www.virustotal.com/gui/domain/moodle.barry.ac.uk), [mle.barry.ac.uk](https://www.virustotal.com/gui/domain/mle.barry.ac.uk), [intranet.barry.ac.uk](https://www.virustotal.com/gui/domain/intranet.barry.ac.uk), [learningzonebooksearch.barry.ac.uk](https://www.virustotal.com/gui/domain/learningzonebooksearch.barry.ac.uk).
  * Network/Perimeter Services: [dns0.barry.ac.uk](https://www.virustotal.com/gui/domain/dns0.barry.ac.uk), [gnatbox.barry.ac.uk](https://www.virustotal.com/gui/domain/gnatbox.barry.ac.uk), [www.barry.ac.uk](https://www.virustotal.com/gui/domain/www.barry.ac.uk).

### 3. Infrastructure & Exposure Profile: [cardiffandvalecollege.ac.uk](https://www.virustotal.com/gui/domain/cardiffandvalecollege.ac.uk) & [cavc.ac.uk](https://www.virustotal.com/gui/domain/cavc.ac.uk)
* **Verdict:** Apex domain clean (`0/91` vendors). Resolves to [109.169.68.248](https://www.virustotal.com/gui/ip-address/109.169.68.248).
* **[cavc.ac.uk](https://www.virustotal.com/gui/domain/cavc.ac.uk) Subdomains:** 
  * Remote Access Gateways: [remote.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote.cavc.ac.uk), [remote1a.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote1a.cavc.ac.uk), [remote1b.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote1b.cavc.ac.uk), [remote2a.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote2a.cavc.ac.uk), [remote2b.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote2b.cavc.ac.uk).
  * Institutional & Student Portals: [studenthub.cavc.ac.uk](https://www.virustotal.com/gui/domain/studenthub.cavc.ac.uk), [etrack.cavc.ac.uk](https://www.virustotal.com/gui/domain/etrack.cavc.ac.uk), [reviewprogress.cavc.ac.uk](https://www.virustotal.com/gui/domain/reviewprogress.cavc.ac.uk), [revprog.cavc.ac.uk](https://www.virustotal.com/gui/domain/revprog.cavc.ac.uk), [apprenticeship.cavc.ac.uk](https://www.virustotal.com/gui/domain/apprenticeship.cavc.ac.uk), [careers.cavc.ac.uk](https://www.virustotal.com/gui/domain/careers.cavc.ac.uk), [sfwagreements.cavc.ac.uk](https://www.virustotal.com/gui/domain/sfwagreements.cavc.ac.uk), [onefile.cavc.ac.uk](https://www.virustotal.com/gui/domain/onefile.cavc.ac.uk), [makerspace.cavc.ac.uk](https://www.virustotal.com/gui/domain/makerspace.cavc.ac.uk), [china.cavc.ac.uk](https://www.virustotal.com/gui/domain/china.cavc.ac.uk).
  * Resolving Cloud & Network IPs: [52.142.190.205](https://www.virustotal.com/gui/ip-address/52.142.190.205), [51.141.46.86](https://www.virustotal.com/gui/ip-address/51.141.46.86), [109.169.68.248](https://www.virustotal.com/gui/ip-address/109.169.68.248), [5.133.182.209](https://www.virustotal.com/gui/ip-address/5.133.182.209).

### 4. Legacy Exposure: [glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/glan-hafren.ac.uk)
* **Verdict:** Apex domain clean (`0/91` vendors). Resolves to JANET IP [194.83.157.52](https://www.virustotal.com/gui/ip-address/194.83.157.52).
* **Subdomain Assessment:** Reveals legacy infrastructure assets:
  * Network / Hardware Security: [ciscoasa.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/ciscoasa.glan-hafren.ac.uk) (exposes security appliance hostnames), [citynas.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/citynas.glan-hafren.ac.uk) (Network Attached Storage), [citybackup.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/citybackup.glan-hafren.ac.uk) (Backup Server).
  * Webmail & Financials: [webmail.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/webmail.glan-hafren.ac.uk), [fin1.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/fin1.glan-hafren.ac.uk), [efin2.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/efin2.glan-hafren.ac.uk), [ebs4.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/ebs4.glan-hafren.ac.uk).
  * Operational Nodes: [trow.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow.glan-hafren.ac.uk), [trow3.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow3.glan-hafren.ac.uk), [trow4.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow4.glan-hafren.ac.uk), [trow9.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow9.glan-hafren.ac.uk), [trow-academic.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow-academic.glan-hafren.ac.uk), [trow-admin.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow-admin.glan-hafren.ac.uk), [sus-trow.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/sus-trow.glan-hafren.ac.uk), [cityrd.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/cityrd.glan-hafren.ac.uk).

---

## Target (DOMAIN): [aerospace-training-wales.ac.uk](https://www.virustotal.com/gui/domain/aerospace-training-wales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [barry.ac.uk](https://www.virustotal.com/gui/domain/barry.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [213.246.101.96](https://www.virustotal.com/gui/ip-address/213.246.101.96) *(Date: 2018-06-03)*
- **Subdomains**:
  - [mhs1.barry.ac.uk](https://www.virustotal.com/gui/domain/mhs1.barry.ac.uk)
  - [dns0.barry.ac.uk](https://www.virustotal.com/gui/domain/dns0.barry.ac.uk)
  - [gnatbox.barry.ac.uk](https://www.virustotal.com/gui/domain/gnatbox.barry.ac.uk)
  - [shibboleth.barry.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.barry.ac.uk)
  - [mle.barry.ac.uk](https://www.virustotal.com/gui/domain/mle.barry.ac.uk)
  - [learningzonebooksearch.barry.ac.uk](https://www.virustotal.com/gui/domain/learningzonebooksearch.barry.ac.uk)
  - [mhs.barry.ac.uk](https://www.virustotal.com/gui/domain/mhs.barry.ac.uk)
  - [mail.barry.ac.uk](https://www.virustotal.com/gui/domain/mail.barry.ac.uk)
  - [webmail.barry.ac.uk](https://www.virustotal.com/gui/domain/webmail.barry.ac.uk)
  - [moodle.barry.ac.uk](https://www.virustotal.com/gui/domain/moodle.barry.ac.uk)
  - [mail1.barry.ac.uk](https://www.virustotal.com/gui/domain/mail1.barry.ac.uk)
  - [intranet.barry.ac.uk](https://www.virustotal.com/gui/domain/intranet.barry.ac.uk)
  - [www.barry.ac.uk](https://www.virustotal.com/gui/domain/www.barry.ac.uk)
---
## Target (DOMAIN): [cardiffandvalecollege.ac.uk](https://www.virustotal.com/gui/domain/cardiffandvalecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.cardiffandvalecollege.ac.uk/](https://www.virustotal.com/gui/url/e6d01d184a322a7c433a7a7f4b8084b98a0e0728936eee0b80f31e2158c8818e) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [109.169.68.248](https://www.virustotal.com/gui/ip-address/109.169.68.248) *(Date: 2019-09-14)*
- **Subdomains**:
  - [www.cardiffandvalecollege.ac.uk](https://www.virustotal.com/gui/domain/www.cardiffandvalecollege.ac.uk)
  - [cardiffandvalecollege.ac.uk](https://www.virustotal.com/gui/domain/cardiffandvalecollege.ac.uk)
---
## Target (DOMAIN): [cavc.ac.uk](https://www.virustotal.com/gui/domain/cavc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cavc.ac.uk/en/about-cavc/sites-facilities/our-sites/site-landing-pages/barry](https://www.virustotal.com/gui/url/d95f2ba82144bbc573c1296beb58c81568e5a87b9eb18e23be057c3c0c3f8c0a) *(Verdict: 1/90 malicious)*
  - [https://cavc.ac.uk/en/cavc-for/apprenticeships](https://www.virustotal.com/gui/url/6c88a49f03475f1b8cd1a158b42800d735d20d888d170b0a50b74107c1684b5a) *(Verdict: 1/90 malicious)*
  - [https://cavc.ac.uk/en/courses/art/design-for-multimedia](https://www.virustotal.com/gui/url/21c043616cd9a6f2bded0aea3234742d5cb9f935f5a7994dc2aee53c76192e72) *(Verdict: 1/90 malicious)*
  - [https://cavc.ac.uk/en/about-cavc/sites-facilities/our-sites/site-landing-pages/icat](https://www.virustotal.com/gui/url/60822f743dd6e02740d75a6c662342b7c7e1af47c963f89e5f55e46c89daf1c6) *(Verdict: 1/90 malicious)*
  - [https://cavc.ac.uk/en/ccf](https://www.virustotal.com/gui/url/e7a04b3a626bda4903eb0ff4ea0f7c80a8bcb44b72b99040983a0e047de18f70) *(Verdict: 1/91 malicious)*
  - [https://cavc.ac.uk/parttimefunding](https://www.virustotal.com/gui/url/da40940e1f4e5831c460884895f49c155f659205ca001e431122ec887960b8d8) *(Verdict: 1/88 malicious)*
  - [http://cavc.ac.uk/cy/parttimefunding](https://www.virustotal.com/gui/url/f565de948422e20375b91b25778aebe5d904f9051d339ebee5360e7c10940d02) *(Verdict: 1/88 malicious)*
  - [https://cavc.ac.uk/en/higher-education/he-courses](https://www.virustotal.com/gui/url/1d30d6876f7a7d45b436540ce14bb9fb131364a1c34bc0f5278c9d4a29e1f181) *(Verdict: 1/92 malicious)*
  - [http://cavc.ac.uk/-/media/portals/careers-and-ideas/j17390-cavc-enterprise-annual-impact-review-2019-english.ashx?la=en](https://www.virustotal.com/gui/url/4e458b5a5fcb61913faa35162acff0fffa3950662533cd4364a1ab27a3a64418) *(Verdict: 1/93 malicious)*
  - [https://cavc.ac.uk/en/courses/pla/retrofit-coordinator](https://www.virustotal.com/gui/url/8e9cec58c02455f76c94bb3371c0b9e83ed58b2bdf28f5671cb27afcc1b17035) *(Verdict: 1/93 malicious)*
  - [https://cavc.ac.uk/en/coronavirus](https://www.virustotal.com/gui/url/a91edec549e28240f38775c924dfc4fb1c38b218c6c761425bb9f59e247f90c3) *(Verdict: 1/93 malicious)*
  - [https://cavc.ac.uk/en](https://www.virustotal.com/gui/url/98a8c2ae970b8a4f02d6a79ecca1e77d2842ce8ebeb5d7dca6fed02600b740c0) *(Verdict: 1/93 malicious)*
  - [https://cavc.ac.uk/en/](https://www.virustotal.com/gui/url/4786014b65be3a85091589d9c3fe5268d1bef997912cd19ad834a98226e97726) *(Verdict: 1/93 malicious)*
  - [https://cavc.ac.uk/en/courses/python-programming](https://www.virustotal.com/gui/url/1d0bad9a759d7bf60ccde3256ae85e168070bef6492101182b783a28bd50a023) *(Verdict: 1/80 malicious)*
  - [https://cavc.ac.uk/en/about-cavc/jobs](https://www.virustotal.com/gui/url/88463c6c312f34ba8bbd6f770cf6d024388d4191f8592187cf6a458c7cc717cf) *(Verdict: 1/71 malicious)*
- **IP / Domain Resolutions**:
  - [52.142.190.205](https://www.virustotal.com/gui/ip-address/52.142.190.205) *(Date: 2023-08-21)*
  - [51.141.46.86](https://www.virustotal.com/gui/ip-address/51.141.46.86) *(Date: 2019-11-08)*
  - [109.169.68.248](https://www.virustotal.com/gui/ip-address/109.169.68.248) *(Date: 2019-06-09)*
  - [5.133.182.209](https://www.virustotal.com/gui/ip-address/5.133.182.209) *(Date: 2015-03-14)*
- **Subdomains**:
  - [studenthub.cavc.ac.uk](https://www.virustotal.com/gui/domain/studenthub.cavc.ac.uk)
  - [remote2a.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote2a.cavc.ac.uk)
  - [remote.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote.cavc.ac.uk)
  - [etrack.cavc.ac.uk](https://www.virustotal.com/gui/domain/etrack.cavc.ac.uk)
  - [remote2b.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote2b.cavc.ac.uk)
  - [remote1a.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote1a.cavc.ac.uk)
  - [remote1b.cavc.ac.uk](https://www.virustotal.com/gui/domain/remote1b.cavc.ac.uk)
  - [reviewprogress.cavc.ac.uk](https://www.virustotal.com/gui/domain/reviewprogress.cavc.ac.uk)
  - [revprog.cavc.ac.uk](https://www.virustotal.com/gui/domain/revprog.cavc.ac.uk)
  - [apprenticeship.cavc.ac.uk](https://www.virustotal.com/gui/domain/apprenticeship.cavc.ac.uk)
  - [china.cavc.ac.uk](https://www.virustotal.com/gui/domain/china.cavc.ac.uk)
  - [sfwagreements.cavc.ac.uk](https://www.virustotal.com/gui/domain/sfwagreements.cavc.ac.uk)
  - [careers.cavc.ac.uk](https://www.virustotal.com/gui/domain/careers.cavc.ac.uk)
  - [onefile.cavc.ac.uk](https://www.virustotal.com/gui/domain/onefile.cavc.ac.uk)
  - [makerspace.cavc.ac.uk](https://www.virustotal.com/gui/domain/makerspace.cavc.ac.uk)
---
## Target (DOMAIN): [cci.ac.uk](https://www.virustotal.com/gui/domain/cci.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.cci.ac.uk](https://www.virustotal.com/gui/domain/www.cci.ac.uk)
---
## Target (DOMAIN): [cgh.ac.uk](https://www.virustotal.com/gui/domain/cgh.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cgh.ac.uk/](https://www.virustotal.com/gui/url/0bbee14ac8a8f9be989cc4407f2f5c6e74a54e2c69768b754f1c8f5761bd9a19) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/glan-hafren.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.83.157.52](https://www.virustotal.com/gui/ip-address/194.83.157.52) *(Date: 2019-09-09)*
- **Subdomains**:
  - [sus-trow.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/sus-trow.glan-hafren.ac.uk)
  - [citybackup.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/citybackup.glan-hafren.ac.uk)
  - [trow-academic.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow-academic.glan-hafren.ac.uk)
  - [trow-admin.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow-admin.glan-hafren.ac.uk)
  - [trow3.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow3.glan-hafren.ac.uk)
  - [trow9.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow9.glan-hafren.ac.uk)
  - [ebs4.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/ebs4.glan-hafren.ac.uk)
  - [trow.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow.glan-hafren.ac.uk)
  - [ciscoasa.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/ciscoasa.glan-hafren.ac.uk)
  - [trow4.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/trow4.glan-hafren.ac.uk)
  - [fin1.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/fin1.glan-hafren.ac.uk)
  - [cityrd.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/cityrd.glan-hafren.ac.uk)
  - [efin2.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/efin2.glan-hafren.ac.uk)
  - [citynas.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/citynas.glan-hafren.ac.uk)
  - [webmail.glan-hafren.ac.uk](https://www.virustotal.com/gui/domain/webmail.glan-hafren.ac.uk)
---
## Target (DOMAIN): [vgta.ac.uk](https://www.virustotal.com/gui/domain/vgta.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.vgta.ac.uk](https://www.virustotal.com/gui/domain/www.vgta.ac.uk)
---