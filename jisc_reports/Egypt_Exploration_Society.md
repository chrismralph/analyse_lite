# GTI Analysis Report
Generated on: 2026-07-31 13:03:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `ees.ac.uk`

**Date of Analysis:** July 31, 2026  
**Target Domain:** [ees.ac.uk](https://www.virustotal.com/gui/domain/ees.ac.uk)  
**Overall Threat Assessment:** **UNDETECTED (Severity: NONE)**  
**Security Vendor Consensus:** 0/91 Vendors Flagged as Malicious  

---

## I. Executive Summary

A comprehensive threat intelligence investigation was conducted on the domain [ees.ac.uk](https://www.virustotal.com/gui/domain/ees.ac.uk), representing an academic institution registered under the UK higher education `.ac.uk` top-level domain (TLD). Aggregate security telemetry from VirusTotal and Google Threat Intelligence (GTI) yields a verdict of **UNDETECTED** with a threat severity rating of **NONE** (0 out of 91 security vendors flagged the primary domain as malicious).

Analysis of infrastructure telemetry reveals that [ees.ac.uk](https://www.virustotal.com/gui/domain/ees.ac.uk) is currently fronted by Cloudflare CDN/DDoS protection infrastructure, utilizing IP addresses including [104.21.15.95](https://www.virustotal.com/gui/ip-address/104.21.15.95), [172.67.162.24](https://www.virustotal.com/gui/ip-address/172.67.162.24), and [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1). Historical resolutions span legacy hosting providers and cloud platforms such as Azure ([40.115.55.251](https://www.virustotal.com/gui/ip-address/40.115.55.251)) and SendGrid ([50.31.0.12](https://www.virustotal.com/gui/ip-address/50.31.0.12)). 

No active malicious hosting, command-and-control (C2) activity, phishing campaigns, or malware distributions were identified across the surveyed endpoints, subdomains, or hosted assets. However, operational security monitoring is recommended to safeguard exposed services such as [autodiscover.ees.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ees.ac.uk) against potential credential harvesting or Exchange targeting.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no threat actors or tracked Advanced Persistent Threat (APT) groups** are explicitly associated with [ees.ac.uk](https://www.virustotal.com/gui/domain/ees.ac.uk) or its affiliated infrastructure. Furthermore, no active cyber campaigns (e.g., targeted phishing, ransomware staging, or watering hole attacks) were detected operating through this domain.

### Operational Context & Risk Analysis
While no malicious campaigns are active, academic institutions (.ac.uk / .edu) remain high-value targets for threat actors seeking:
1. **Initial Access & Phishing Relays:** Hijacking trusted academic domains to bypass email security filters and deliver spear-phishing payloads.
2. **Credential Harvesting:** Targeting Microsoft Exchange services via autodiscover endpoints ([autodiscover.ees.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ees.ac.uk)).
3. **Intellectual Property Theft:** Unauthorized access to research data hosted on subdomains like [deltasurvey.ees.ac.uk](https://www.virustotal.com/gui/domain/deltasurvey.ees.ac.uk).

Continuous monitoring is advised to ensure malicious actors do not attempt to establish persistence or misuse subdomains.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Email & Endpoint Authentication Setup:**
   - Enforce multi-factor authentication (MFA) across all user accounts attempting authentication via [autodiscover.ees.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ees.ac.uk).
   - Ensure stringent SPF, DKIM, and DMARC (`p=reject`) policies are enforced for [ees.ac.uk](https://www.virustotal.com/gui/domain/ees.ac.uk) to prevent email spoofing.

2. **Web Application & Asset Security:**
   - Audit statically hosted content (such as [https://ees.ac.uk/static/bb629f9c-f423-4e03-92907804a7f31677/DSC9PosterSoulimanGranaries.pdf](https://www.virustotal.com/gui/url/adb811a2e4396b9eeeb318007f0e3cf636d1c0789eb74201dc7bc7eab44be27c)) to ensure public upload directories cannot be exploited for hosting arbitrary malicious files.

3. **Cloudflare Security & WAF Configuration:**
   - Maintain active Web Application Firewall (WAF) rules on Cloudflare edge IPs ([104.21.15.95](https://www.virustotal.com/gui/ip-address/104.21.15.95), [172.67.162.24](https://www.virustotal.com/gui/ip-address/172.67.162.24), [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1)) to block zero-day exploit attempts against subdomains.

### Detection Engineering (YARA Rule)

To proactively detect potential document-based abuse on academic servers (such as malicious PDF injection or embedded script execution in uploaded files), the following YARA rule has been authored for endpoint and network security scanning:

```yara
rule Suspicious_Academic_PDF_Payload {
    meta:
        description = "Detects PDF documents containing embedded JavaScript or launch actions indicative of malicious delivery via academic portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "ees.ac.uk"
    strings:
        $pdf_magic = { 25 50 44 46 2d } // %PDF-
        $js1 = "/JavaScript" ascii nocase
        $js2 = "/JS" ascii nocase
        $action = "/OpenAction" ascii nocase
        $launch = "/Launch" ascii nocase
    condition:
        $pdf_magic at 0 and ($js1 or $js2) and ($action or $launch)
}
```

### Network Monitoring & Infrastructure Candidates

The following IPs and domains should be included in network telemetry baseline monitoring. While currently verified as clean or shared infrastructure, legacy IPs should be cross-referenced against threat feeds for historical context:

#### Domains for Whitelist/Baseline Monitoring:
- [ees.ac.uk](https://www.virustotal.com/gui/domain/ees.ac.uk)
- [www.ees.ac.uk](https://www.virustotal.com/gui/domain/www.ees.ac.uk)
- [autodiscover.ees.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ees.ac.uk)
- [deltasurvey.ees.ac.uk](https://www.virustotal.com/gui/domain/deltasurvey.ees.ac.uk)

#### Network IP Resolutions for Traffic Inspection:
- [104.21.15.95](https://www.virustotal.com/gui/ip-address/104.21.15.95) *(Cloudflare - Active 2024-05-06)*
- [172.67.162.24](https://www.virustotal.com/gui/ip-address/172.67.162.24) *(Cloudflare - Active 2024-03-13)*
- [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) *(Cloudflare - Active 2023-12-22)*
- [50.31.0.12](https://www.virustotal.com/gui/ip-address/50.31.0.12) *(SendGrid Email Infrastructure - Historical 2020-08-04)*
- [40.115.55.251](https://www.virustotal.com/gui/ip-address/40.115.55.251) *(Microsoft Azure - Historical 2019-08-07)*
- [95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194) *(Legacy Resolution - Historical 2015-04-23)*
- [89.200.138.127](https://www.virustotal.com/gui/ip-address/89.200.138.127) *(Legacy Resolution - Historical 2014-09-24)*

---

## IV. Key Threats Identified

No malicious binaries, malware samples, or active threat campaigns were discovered in the dataset. Severity assessment categories are categorized below:

| Severity Level | Threat Description / Asset | Status | Vendor Verdict |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None Identified | N/A | N/A |
| **HIGH** | None Identified | N/A | N/A |
| **MEDIUM** | Potential Exchange Autodiscover Abuse ([autodiscover.ees.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ees.ac.uk)) | Exposure Risk | Unflagged |
| **LOW / INFORMATIONAL** | Cloudflare Shared Infrastructure IPs ([104.21.15.95](https://www.virustotal.com/gui/ip-address/104.21.15.95), [172.67.162.24](https://www.virustotal.com/gui/ip-address/172.67.162.24)) | Multi-tenant CDN | Benign |

---

## V. Undetected/Benign Observations

All inspected endpoints, URLs, subdomains, and historical resolution records returned benign security verdicts. Detailed breakdown of analyzed benign entities:

### 1. Web Endpoints & Hosted Assets
- [https://ees.ac.uk/](https://www.virustotal.com/gui/url/1a713bc41c1bab7f6b2acbe178a5d0b0a1d66884375a79785ab058e770f198af) *(0/92 Malicious)* — Primary HTTPS portal.
- [http://www.ees.ac.uk/](https://www.virustotal.com/gui/url/79b93d6fed7b5f5ac5291f4f4d46a67f05f0ac9dd40f8ba602bfb7c7871a6427) *(0/92 Malicious)* — Standard HTTP redirect endpoint.
- [https://www.ees.ac.uk/](https://www.virustotal.com/gui/url/e99f5edac6b538718b9f54b2c57b772b03836fa6427284d7b010e7903db0424b) *(0/91 Malicious)* — Secure Web Portal endpoint.
- [http://ees.ac.uk/](https://www.virustotal.com/gui/url/fd9edaddbd9bb82ff6a80313cf107fc4e0def18a1197a07e15392ea6e10073e8) *(0/92 Malicious)* — Apex HTTP endpoint.
- [http://ees.ac.uk/research/delta-survey.html](https://www.virustotal.com/gui/url/d544b7c61f4367caef4b75e69ec55f95efcbb8a16775b4822bf3d2fc100b9b9f) *(0/90 Malicious)* — Research project page (Delta Survey).
- [https://ees.ac.uk/static/bb629f9c-f423-4e03-92907804a7f31677/DSC9PosterSoulimanGranaries.pdf](https://www.virustotal.com/gui/url/adb811a2e4396b9eeeb318007f0e3cf636d1c0789eb74201dc7bc7eab44be27c) *(0/94 Malicious)* — Legitimate PDF document asset hosted statically.

### 2. Infrastructure & Subdomains
- [ees.ac.uk](https://www.virustotal.com/gui/domain/ees.ac.uk) & [www.ees.ac.uk](https://www.virustotal.com/gui/domain/www.ees.ac.uk) — Main domain services.
- [deltasurvey.ees.ac.uk](https://www.virustotal.com/gui/domain/deltasurvey.ees.ac.uk) — Dedicated research project subdomain.
- [autodiscover.ees.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ees.ac.uk) — Standard Microsoft Exchange autodiscover configuration entry.

**Conclusion:** The subject domain [ees.ac.uk](https://www.virustotal.com/gui/domain/ees.ac.uk) exhibits a clean security posture with no indications of current or historical malicious compromise within the evaluated dataset. Continuous standard web-security controls and periodic asset audits remain recommended.

---

## Target (DOMAIN): [ees.ac.uk](https://www.virustotal.com/gui/domain/ees.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ees.ac.uk/](https://www.virustotal.com/gui/url/1a713bc41c1bab7f6b2acbe178a5d0b0a1d66884375a79785ab058e770f198af) *(Verdict: 0/92 malicious)*
  - [http://www.ees.ac.uk/](https://www.virustotal.com/gui/url/79b93d6fed7b5f5ac5291f4f4d46a67f05f0ac9dd40f8ba602bfb7c7871a6427) *(Verdict: 0/92 malicious)*
  - [https://www.ees.ac.uk/](https://www.virustotal.com/gui/url/e99f5edac6b538718b9f54b2c57b772b03836fa6427284d7b010e7903db0424b) *(Verdict: 0/91 malicious)*
  - [http://ees.ac.uk/](https://www.virustotal.com/gui/url/fd9edaddbd9bb82ff6a80313cf107fc4e0def18a1197a07e15392ea6e10073e8) *(Verdict: 0/92 malicious)*
  - [https://ees.ac.uk/static/bb629f9c-f423-4e03-92907804a7f31677/DSC9PosterSoulimanGranaries.pdf](https://www.virustotal.com/gui/url/adb811a2e4396b9eeeb318007f0e3cf636d1c0789eb74201dc7bc7eab44be27c) *(Verdict: 0/94 malicious)*
  - [http://ees.ac.uk/research/delta-survey.html](https://www.virustotal.com/gui/url/d544b7c61f4367caef4b75e69ec55f95efcbb8a16775b4822bf3d2fc100b9b9f) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.15.95](https://www.virustotal.com/gui/ip-address/104.21.15.95) *(Date: 2024-05-06)*
  - [172.67.162.24](https://www.virustotal.com/gui/ip-address/172.67.162.24) *(Date: 2024-03-13)*
  - [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) *(Date: 2023-12-22)*
  - [50.31.0.12](https://www.virustotal.com/gui/ip-address/50.31.0.12) *(Date: 2020-08-04)*
  - [40.115.55.251](https://www.virustotal.com/gui/ip-address/40.115.55.251) *(Date: 2019-08-07)*
  - [95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194) *(Date: 2015-04-23)*
  - [89.200.138.127](https://www.virustotal.com/gui/ip-address/89.200.138.127) *(Date: 2014-09-24)*
- **Subdomains**:
  - [autodiscover.ees.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ees.ac.uk)
  - [deltasurvey.ees.ac.uk](https://www.virustotal.com/gui/domain/deltasurvey.ees.ac.uk)
  - [ees.ac.uk](https://www.virustotal.com/gui/domain/ees.ac.uk)
  - [www.ees.ac.uk](https://www.virustotal.com/gui/domain/www.ees.ac.uk)
---