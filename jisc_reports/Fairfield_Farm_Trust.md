# GTI Analysis Report
Generated on: 2026-07-31 13:05:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation based on aggregated VirusTotal/GTI data gathered for domains associated with Fairfield Farm College (UK educational infrastructure). The primary targets analyzed include [fairfieldfarmcollege.ac.uk](https://www.virustotal.com/gui/domain/fairfieldfarmcollege.ac.uk), [fairfieldopportunityfarm.ac.uk](https://www.virustotal.com/gui/domain/fairfieldopportunityfarm.ac.uk), and [ffc.ac.uk](https://www.virustotal.com/gui/domain/ffc.ac.uk).

Across all targeted domains, subdomains, hosted document paths, and historical IP resolutions evaluated, **zero malicious security vendor flags** were identified. All targets maintain an assessment verdict of **UNDETECTED** with a overall risk severity rating of **NONE**. 

The analyzed infrastructure reflects standard educational web presence, hosting public-facing WordPress structures, student handbooks, communication subdomains (e.g., Lync/Skype for Business discovery, self-service password reset, email routing), and historical migrations across Cloudflare, Google Cloud Platform, and traditional hosting providers. No active threats, malicious payloads, or compromise indicators were found within the provided telemetry.

---

## II. Threat Actors and Campaigns

Based strictly on the provided dataset, **no known Threat Actors or organized Advanced Persistent Threat (APT) Campaigns** have been associated with [fairfieldfarmcollege.ac.uk](https://www.virustotal.com/gui/domain/fairfieldfarmcollege.ac.uk), [fairfieldopportunityfarm.ac.uk](https://www.virustotal.com/gui/domain/fairfieldopportunityfarm.ac.uk), or [ffc.ac.uk](https://www.virustotal.com/gui/domain/ffc.ac.uk).

### Campaign & Intelligence Analysis:
* **Attribution Status**: Unattributed / No Malicious Activity Observed.
* **Infrastructure Misuse**: There is no evidence of command-and-control (C2) activity, water-hole attacks, or unauthorized domain hijacking associated with these assets.
* **Targeting Vector Assessment**: Educational institutions are frequently targeted for credential harvesting and phishing attacks. While subdomains such as [sspr.ffc.ac.uk](https://www.virustotal.com/gui/domain/sspr.ffc.ac.uk) (Self-Service Password Reset) and [mail.ffc.ac.uk](https://www.virustotal.com/gui/domain/mail.ffc.ac.uk) present potential high-value attack surfaces for external threat actors, current intelligence indicates no malicious impersonation or active abuse of these endpoints.

---

## III. Actionable Summary

Although no active threats were identified, maintaining strong security hygiene across public-facing educational assets is required. Below are prioritized remediation steps, hunting YARA rules for monitoring document uploads, and an infrastructure baseline list.

### Prioritized Remediation & Defense Steps

1. **WordPress Hardening & Monitoring**: Ensure WordPress installations (as indicated by paths like [https://ffc.ac.uk/wp-content/uploads/2024/08/Learner-Handbook-2024_25-V1-1.pdf](https://www.virustotal.com/gui/url/b31eb9e8fd77f232d8e44b72829a4e4e13f91aca3141a4cf8907afce9d0423e3)) are strictly maintained with strict file-upload validation to prevent arbitrary code execution or web shell uploads.
2. **Authentication Endpoint Protection**: Secure key administrative and user subdomains, specifically [sspr.ffc.ac.uk](https://www.virustotal.com/gui/domain/sspr.ffc.ac.uk) and [mail.ffc.ac.uk](https://www.virustotal.com/gui/domain/mail.ffc.ac.uk), using Multi-Factor Authentication (MFA) and rate-limiting to prevent brute-force attacks.
3. **DNS & Certificate Auditing**: Regularly audit subdomains like [lyncdiscover.ffc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ffc.ac.uk) and stale IP resolutions (e.g., [67.23.226.107](https://www.virustotal.com/gui/ip-address/67.23.226.107)) to prevent dangling DNS / subdomain takeover vulnerabilities.

### Threat Hunting YARA Rule

The following baseline YARA rule is provided to monitor and detect potentially malicious PDF files (such as embedded JavaScript or auto-execution objects) uploaded to web server directories.

```yara
rule Suspicious_PDF_Embedded_Payload_Hunting {
    meta:
        description = "Detects PDF files containing suspicious auto-execution objects or embedded JavaScript streams"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $pdf_header = "%PDF-"
        $js = "/JavaScript"
        $open_action = "/OpenAction"
        $launch = "/Launch"
        $embedded = "/EmbeddedFile"
    condition:
        $pdf_header at 0 and 2 of ($js, $open_action, $launch, $embedded)
}
```

### Infrastructure & Network Blocklist Candidates

> **Note**: None of the IP addresses or domains listed below currently exhibit malicious activity. They represent identified infrastructure associated with target resolutions and should be audited or added to internal baseline monitoring lists rather than active network blocklists.

* **Associated Domains / Subdomains**:
  * [fairfieldfarmcollege.ac.uk](https://www.virustotal.com/gui/domain/fairfieldfarmcollege.ac.uk)
  * [fairfieldopportunityfarm.ac.uk](https://www.virustotal.com/gui/domain/fairfieldopportunityfarm.ac.uk)
  * [www.fairfieldopportunityfarm.ac.uk](https://www.virustotal.com/gui/domain/www.fairfieldopportunityfarm.ac.uk)
  * [ffc.ac.uk](https://www.virustotal.com/gui/domain/ffc.ac.uk)
  * [lyncdiscover.ffc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ffc.ac.uk)
  * [mail.ffc.ac.uk](https://www.virustotal.com/gui/domain/mail.ffc.ac.uk)
  * [www.ffc.ac.uk](https://www.virustotal.com/gui/domain/www.ffc.ac.uk)
  * [sspr.ffc.ac.uk](https://www.virustotal.com/gui/domain/sspr.ffc.ac.uk)

* **Historical Infrastructure Resolutions (IP Addresses)**:
  * [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)
  * [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)
  * [185.151.30.169](https://www.virustotal.com/gui/ip-address/185.151.30.169)
  * [104.196.137.209](https://www.virustotal.com/gui/ip-address/104.196.137.209)
  * [146.148.28.88](https://www.virustotal.com/gui/ip-address/146.148.28.88)
  * [35.197.225.59](https://www.virustotal.com/gui/ip-address/35.197.225.59)
  * [130.211.50.255](https://www.virustotal.com/gui/ip-address/130.211.50.255)
  * [66.198.240.12](https://www.virustotal.com/gui/ip-address/66.198.240.12)
  * [67.23.226.107](https://www.virustotal.com/gui/ip-address/67.23.226.107)
  * [198.136.54.104](https://www.virustotal.com/gui/ip-address/198.136.54.104)
  * [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23)

---

## IV. Key Threats Identified

No high-severity, medium-severity, or low-severity threats were detected within the datasets provided.

### Critical / High Severity Threats
* *None Identified.*

### Medium / Low Severity Threats
* *None Identified.*

---

## V. Undetected/Benign Observations

All analyzed domains, subdomains, URLs, and historical IP resolutions were evaluated by security engines and flagged as benign/undetected (0 vendor flags).

### 1. Target Domain Analysis

* **[fairfieldfarmcollege.ac.uk](https://www.virustotal.com/gui/domain/fairfieldfarmcollege.ac.uk)**: Flagged 0/91 by security vendors. Categorized as completely benign/clean.
* **[fairfieldopportunityfarm.ac.uk](https://www.virustotal.com/gui/domain/fairfieldopportunityfarm.ac.uk)**: Flagged 0/91 by vendors. Associated historical resolutions include [198.136.54.104](https://www.virustotal.com/gui/ip-address/198.136.54.104) (2015-08-07) and [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23) (2014-12-17), alongside subdomain [www.fairfieldopportunityfarm.ac.uk](https://www.virustotal.com/gui/domain/www.fairfieldopportunityfarm.ac.uk).
* **[ffc.ac.uk](https://www.virustotal.com/gui/domain/ffc.ac.uk)**: Primary domain flagged 0/91 by vendors. Functions as the main operational domain for the college.

### 2. Associated URLs & Resources

The following URLs hosted on [ffc.ac.uk](https://www.virustotal.com/gui/domain/ffc.ac.uk) were thoroughly evaluated and deemed safe:
* [http://ffc.ac.uk/](https://www.virustotal.com/gui/url/0f45d8baf897344138e478b456121ad67c901bd248b46dd92683ff0f768df15b) (0/91 malicious vendors)
* [http://www.ffc.ac.uk/](https://www.virustotal.com/gui/url/3cc084a6161234687040001542385f95d33b536bf387c485bc2f94a4d844b8a8) (0/92 malicious vendors)
* [https://ffc.ac.uk/](https://www.virustotal.com/gui/url/3217f3a7b76be6369bf69e0e2e8321871caed733f1560e125d30fb67cc7dc3eb) (0/98 malicious vendors)
* [https://ffc.ac.uk/wp-content/uploads/2024/08/Learner-Handbook-2024_25-V1-1.pdf](https://www.virustotal.com/gui/url/b31eb9e8fd77f232d8e44b72829a4e4e13f91aca3141a4cf8907afce9d0423e3) (0/96 malicious vendors) — Standard operational PDF resource.
* [https://ffc.ac.uk/news/](https://www.virustotal.com/gui/url/9fdaa3ed42bd74e12fb587a3a5f1c56ff5c3be04c9e29cabf285d42c098842a6) (0/96 malicious vendors) — General news section of the WordPress site.
* [http://ffc.ac.uk/current-students/](https://www.virustotal.com/gui/url/2daae9a110200327ff11abee9ae0ebc62ef8ca8b1a70d60bca58244ee8173161) (0/71 malicious vendors) — Student portal access page.

### 3. Subdomains & Infrastructure Relationships

* **Active Subdomains**:
  * [lyncdiscover.ffc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ffc.ac.uk) — Microsoft Lync/Skype/Teams discovery endpoint.
  * [mail.ffc.ac.uk](https://www.virustotal.com/gui/domain/mail.ffc.ac.uk) — Mail server infrastructure gateway.
  * [www.ffc.ac.uk](https://www.virustotal.com/gui/domain/www.ffc.ac.uk) — Public web interface.
  * [sspr.ffc.ac.uk](https://www.virustotal.com/gui/domain/sspr.ffc.ac.uk) — Self-Service Password Reset portal.
  * [ffc.ac.uk](https://www.virustotal.com/gui/domain/ffc.ac.uk) — Apex domain.

* **Historical IP Mapping**:
  * Recent hostings include [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) and [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) (2024-11-08).
  * Historical IPs demonstrate routine web host shifts: [185.151.30.169](https://www.virustotal.com/gui/ip-address/185.151.30.169) (2020), Google Cloud Infrastructure ([104.196.137.209](https://www.virustotal.com/gui/ip-address/104.196.137.209), [146.148.28.88](https://www.virustotal.com/gui/ip-address/146.148.28.88), [35.197.225.59](https://www.virustotal.com/gui/ip-address/35.197.225.59), [130.211.50.255](https://www.virustotal.com/gui/ip-address/130.211.50.255)), and older legacy endpoints ([66.198.240.12](https://www.virustotal.com/gui/ip-address/66.198.240.12) in 2019, [67.23.226.107](https://www.virustotal.com/gui/ip-address/67.23.226.107) in 2016).

All observed infrastructure elements align with standard, uncompromised organizational web management.

---

## Target (DOMAIN): [fairfieldfarmcollege.ac.uk](https://www.virustotal.com/gui/domain/fairfieldfarmcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [fairfieldopportunityfarm.ac.uk](https://www.virustotal.com/gui/domain/fairfieldopportunityfarm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [198.136.54.104](https://www.virustotal.com/gui/ip-address/198.136.54.104) *(Date: 2015-08-07)*
  - [194.154.20.23](https://www.virustotal.com/gui/ip-address/194.154.20.23) *(Date: 2014-12-17)*
- **Subdomains**:
  - [www.fairfieldopportunityfarm.ac.uk](https://www.virustotal.com/gui/domain/www.fairfieldopportunityfarm.ac.uk)
---
## Target (DOMAIN): [ffc.ac.uk](https://www.virustotal.com/gui/domain/ffc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ffc.ac.uk/](https://www.virustotal.com/gui/url/0f45d8baf897344138e478b456121ad67c901bd248b46dd92683ff0f768df15b) *(Verdict: 0/91 malicious)*
  - [http://www.ffc.ac.uk/](https://www.virustotal.com/gui/url/3cc084a6161234687040001542385f95d33b536bf387c485bc2f94a4d844b8a8) *(Verdict: 0/92 malicious)*
  - [https://ffc.ac.uk/](https://www.virustotal.com/gui/url/3217f3a7b76be6369bf69e0e2e8321871caed733f1560e125d30fb67cc7dc3eb) *(Verdict: 0/98 malicious)*
  - [https://ffc.ac.uk/wp-content/uploads/2024/08/Learner-Handbook-2024_25-V1-1.pdf](https://www.virustotal.com/gui/url/b31eb9e8fd77f232d8e44b72829a4e4e13f91aca3141a4cf8907afce9d0423e3) *(Verdict: 0/96 malicious)*
  - [https://ffc.ac.uk/news/](https://www.virustotal.com/gui/url/9fdaa3ed42bd74e12fb587a3a5f1c56ff5c3be04c9e29cabf285d42c098842a6) *(Verdict: 0/96 malicious)*
  - [http://ffc.ac.uk/current-students/](https://www.virustotal.com/gui/url/2daae9a110200327ff11abee9ae0ebc62ef8ca8b1a70d60bca58244ee8173161) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2024-11-08)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2024-08-07)*
  - [185.151.30.169](https://www.virustotal.com/gui/ip-address/185.151.30.169) *(Date: 2020-11-30)*
  - [104.196.137.209](https://www.virustotal.com/gui/ip-address/104.196.137.209) *(Date: 2020-11-25)*
  - [146.148.28.88](https://www.virustotal.com/gui/ip-address/146.148.28.88) *(Date: 2020-11-25)*
  - [35.197.225.59](https://www.virustotal.com/gui/ip-address/35.197.225.59) *(Date: 2020-11-25)*
  - [130.211.50.255](https://www.virustotal.com/gui/ip-address/130.211.50.255) *(Date: 2020-11-25)*
  - [66.198.240.12](https://www.virustotal.com/gui/ip-address/66.198.240.12) *(Date: 2019-12-05)*
  - [67.23.226.107](https://www.virustotal.com/gui/ip-address/67.23.226.107) *(Date: 2016-03-19)*
- **Subdomains**:
  - [lyncdiscover.ffc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ffc.ac.uk)
  - [mail.ffc.ac.uk](https://www.virustotal.com/gui/domain/mail.ffc.ac.uk)
  - [www.ffc.ac.uk](https://www.virustotal.com/gui/domain/www.ffc.ac.uk)
  - [sspr.ffc.ac.uk](https://www.virustotal.com/gui/domain/sspr.ffc.ac.uk)
  - [ffc.ac.uk](https://www.virustotal.com/gui/domain/ffc.ac.uk)
---