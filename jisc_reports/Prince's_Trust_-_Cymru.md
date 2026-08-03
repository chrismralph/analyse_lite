# GTI Analysis Report
Generated on: 2026-07-31 13:28:20


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target:** [princes-trust.ac.uk](https://www.virustotal.com/gui/domain/princes-trust.ac.uk)  
**Evaluated On:** 2026-07-31  
**Assessment Verdict:** UNDETECTED / BENIGN (0/91 Security Vendors Flagged)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [princes-trust.ac.uk](https://www.virustotal.com/gui/domain/princes-trust.ac.uk) using aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). 

The target infrastructure represents a legitimate educational/charitable institution within the UK domain namespace (`.ac.uk`). Out of 91 security vendors evaluated, **0 vendors flagged the domain as malicious**, yielding a threat severity score of **NONE**. 

All associated network infrastructure resolutions resolve to major content delivery networks (CDNs)—specifically Amazon Web Services (AWS CloudFront)—and display consistent operational patterns. Telemetry evaluated across historical IP resolutions, associated web resource paths, and subdomains indicates no current active compromise, command-and-control (C2) activity, or malvertising distribution stemming from these assets.

---

## II. Threat Actors and Campaigns

Based on the provided threat intelligence telemetry, **no explicit Threat Actors or organized Advanced Persistent Threat (APT) campaigns** were found associated with [princes-trust.ac.uk](https://www.virustotal.com/gui/domain/princes-trust.ac.uk). 

### Historical & Structural Context
While no active campaigns target or leverage this domain within the provided dataset, educational and non-profit organization domains (`.ac.uk`) are historically targeted by opportunistic threat actors for two primary vectors:
1. **Brand Impersonation & Credential Harvesting:** Threat actors often craft lookalike phishing domains mirroring official web portals like [https://princes-trust.ac.uk/registration/enterprise](https://www.virustotal.com/gui/url/a34e4b0c76302618a9de8cbb965fee59d9b096128e4bdab36729f1775c3c0cb0) to target applicants or enterprise partners.
2. **Subdomain Hijacking:** Staging and User Acceptance Testing (UAT) assets such as [course-importer-uat.princes-trust.ac.uk](https://www.virustotal.com/gui/domain/course-importer-uat.princes-trust.ac.uk) can become vulnerable to dangling CNAME takeover if backing AWS services are decommissioned without updating DNS records.

At present, no indicators of compromise (IoCs) link these assets to known adversary infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation & Governance Steps
1. **Access Controls on Staging Subdomains:** Ensure that non-production subdomains such as [course-importer-uat.princes-trust.ac.uk](https://www.virustotal.com/gui/domain/course-importer-uat.princes-trust.ac.uk) are protected by IP whitelisting or robust HTTP basic/SSO authentication to prevent external discovery and potential data exposure.
2. **DNS & Subdomain Hygiene:** Continuously monitor DNS records for [course-importer.princes-trust.ac.uk](https://www.virustotal.com/gui/domain/course-importer.princes-trust.ac.uk) and associated endpoints to safeguard against potential dangling DNS pointing to cloud infrastructure.
3. **Proactive Brand Monitoring:** Implement typosquatting and domain monitoring rules targeting mutations of `princes-trust.ac.uk` to detect external phishing infrastructure targeting stakeholders.

### Threat Hunting YARA Rule
Although no malicious files were identified in the telemetry, the following proactive YARA rule is provided to detect potential landing page spoofs or credential harvesting files targeting the organization:

```yara
rule ThreatHunting_Phishing_PrincesTrust_Brand
{
    meta:
        author = "Senior CTI Analyst"
        description = "Detects potential phishing and brand spoofing pages targeting Prince's Trust infrastructure"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $domain = "princes-trust.ac.uk" ascii wide nocase
        $brand_name = "Prince's Trust" ascii wide nocase
        $phish_form1 = "type=\"password\"" ascii wide nocase
        $phish_form2 = "action=\"http" ascii wide nocase

    condition:
        all of ($brand*) and any of ($phish_form*)
}
```

### Network Blocklist Candidates
* **Active Blocklist Candidates:** **None.** Blocklisting the domain [princes-trust.ac.uk](https://www.virustotal.com/gui/domain/princes-trust.ac.uk) or its resolved IP addresses is **not recommended**, as all resolved IPs belong to multi-tenant CloudFront edge nodes hosting legitimate services. Blocking them could cause collateral operational impact.
* **IP Safelist / Monitoring Candidates:**
  * AWS CloudFront Nodes: [3.170.91.5](https://www.virustotal.com/gui/ip-address/3.170.91.5), [3.170.91.86](https://www.virustotal.com/gui/ip-address/3.170.91.86), [3.170.91.11](https://www.virustotal.com/gui/ip-address/3.170.91.11), [3.170.91.29](https://www.virustotal.com/gui/ip-address/3.170.91.29), [3.171.171.115](https://www.virustotal.com/gui/ip-address/3.171.171.115), [3.171.171.120](https://www.virustotal.com/gui/ip-address/3.171.171.120), [3.171.171.64](https://www.virustotal.com/gui/ip-address/3.171.171.64), [3.171.171.3](https://www.virustotal.com/gui/ip-address/3.171.171.3), [18.238.136.2](https://www.virustotal.com/gui/ip-address/18.238.136.2), [18.238.136.9](https://www.virustotal.com/gui/ip-address/18.238.136.9), [18.238.136.70](https://www.virustotal.com/gui/ip-address/18.238.136.70), [18.238.136.47](https://www.virustotal.com/gui/ip-address/18.238.136.47), [108.156.201.82](https://www.virustotal.com/gui/ip-address/108.156.201.82), [108.156.201.18](https://www.virustotal.com/gui/ip-address/108.156.201.18), [108.156.201.111](https://www.virustotal.com/gui/ip-address/108.156.201.111).

---

## IV. Key Threats Identified

A breakdown of potential threat vectors based on infrastructure risk evaluation:

### Critical Severity Threats
* *None identified.*

### High Severity Threats
* *None identified.*

### Medium Severity Threats
* *None identified.*

### Low / Informational Severity Threats
* **Exposed Staging Subdomain:** The presence of [course-importer-uat.princes-trust.ac.uk](https://www.virustotal.com/gui/domain/course-importer-uat.princes-trust.ac.uk) indicates an externally resolvable User Acceptance Testing (UAT) instance. Staging environments frequently contain unpatched software, verbose error messages, or weak authentication bounds compared to production environments.

---

## V. Undetected/Benign Observations

### Analysis of Associated URLs
Multiple specific resource paths under [princes-trust.ac.uk](https://www.virustotal.com/gui/domain/princes-trust.ac.uk) were analyzed across engine vendors. All yielded 100% benign results:
* [https://princes-trust.ac.uk/357624-get-into-digital-careers-wales-july-2023](https://www.virustotal.com/gui/url/2b19a73213fc97f16f0ef669f46dc77fb89084064cd3a91c58805c9deea01d42) (0/96 malicious) – Public educational course page.
* [https://princes-trust.ac.uk/explore-enterprise-course-greater-manchester](https://www.virustotal.com/gui/url/2f864fb5097f4585cbc828da89200e019046add1a8243a8c05c415a1b35d4405) (0/96 malicious) – Enterprise course outreach page.
* [https://princes-trust.ac.uk/code-of-conduct](https://www.virustotal.com/gui/url/fbf9a2c1703c5a77d4dcb175b9c90c7a23de57bd79a11e6cafe26fe33974ab3e) (0/96 malicious) – Organizational policy page.
* [https://princes-trust.ac.uk/help](https://www.virustotal.com/gui/url/b00788e56f9fb817032cfe7b55a62822c7011453f707832e92ba3ab55efb815e) (0/94 malicious) – Standard help desk path.
* [http://princes-trust.ac.uk/](https://www.virustotal.com/gui/url/f53e3b3a01d276cd57fa164f552360668b27b97ddd532a3bbe6ab35eb0c7b4ae) (0/93 malicious) – Standard HTTP apex domain redirect path.
* [https://princes-trust.ac.uk/](https://www.virustotal.com/gui/url/6233d0592648af968d8efd107b789e555ba0b330b6768000d8ea0e16fbc19dd6) (0/90 malicious) – Standard HTTPS web root portal.
* [https://princes-trust.ac.uk/registration/enterprise](https://www.virustotal.com/gui/url/a34e4b0c76302618a9de8cbb965fee59d9b096128e4bdab36729f1775c3c0cb0) (0/90 malicious) – Standard user registration endpoint.

### Infrastructure & Subdomain Mapping
The domain relies on AWS CloudFront network infrastructure, demonstrating healthy rotation across global edge nodes:
* **2025 Resolutions:** [3.170.91.5](https://www.virustotal.com/gui/ip-address/3.170.91.5), [3.170.91.86](https://www.virustotal.com/gui/ip-address/3.170.91.86), [3.170.91.11](https://www.virustotal.com/gui/ip-address/3.170.91.11), [3.170.91.29](https://www.virustotal.com/gui/ip-address/3.170.91.29), [3.171.171.115](https://www.virustotal.com/gui/ip-address/3.171.171.115), [3.171.171.120](https://www.virustotal.com/gui/ip-address/3.171.171.120), [3.171.171.64](https://www.virustotal.com/gui/ip-address/3.171.171.64), [3.171.171.3](https://www.virustotal.com/gui/ip-address/3.171.171.3).
* **2024 Historical Resolutions:** [18.238.136.2](https://www.virustotal.com/gui/ip-address/18.238.136.2), [18.238.136.9](https://www.virustotal.com/gui/ip-address/18.238.136.9), [18.238.136.70](https://www.virustotal.com/gui/ip-address/18.238.136.70), [18.238.136.47](https://www.virustotal.com/gui/ip-address/18.238.136.47), [108.156.201.82](https://www.virustotal.com/gui/ip-address/108.156.201.82), [108.156.201.18](https://www.virustotal.com/gui/ip-address/108.156.201.18), [108.156.201.111](https://www.virustotal.com/gui/ip-address/108.156.201.111).

Associated primary subdomains identified include [www.princes-trust.ac.uk](https://www.virustotal.com/gui/domain/www.princes-trust.ac.uk), [course-importer.princes-trust.ac.uk](https://www.virustotal.com/gui/domain/course-importer.princes-trust.ac.uk), and [course-importer-uat.princes-trust.ac.uk](https://www.virustotal.com/gui/domain/course-importer-uat.princes-trust.ac.uk). All subdomains align with standard operational behavior.

---

## Target (DOMAIN): [princes-trust.ac.uk](https://www.virustotal.com/gui/domain/princes-trust.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://princes-trust.ac.uk/357624-get-into-digital-careers-wales-july-2023](https://www.virustotal.com/gui/url/2b19a73213fc97f16f0ef669f46dc77fb89084064cd3a91c58805c9deea01d42) *(Verdict: 0/96 malicious)*
  - [https://princes-trust.ac.uk/explore-enterprise-course-greater-manchester](https://www.virustotal.com/gui/url/2f864fb5097f4585cbc828da89200e019046add1a8243a8c05c415a1b35d4405) *(Verdict: 0/96 malicious)*
  - [https://princes-trust.ac.uk/code-of-conduct](https://www.virustotal.com/gui/url/fbf9a2c1703c5a77d4dcb175b9c90c7a23de57bd79a11e6cafe26fe33974ab3e) *(Verdict: 0/96 malicious)*
  - [https://princes-trust.ac.uk/help](https://www.virustotal.com/gui/url/b00788e56f9fb817032cfe7b55a62822c7011453f707832e92ba3ab55efb815e) *(Verdict: 0/94 malicious)*
  - [http://princes-trust.ac.uk/](https://www.virustotal.com/gui/url/f53e3b3a01d276cd57fa164f552360668b27b97ddd532a3bbe6ab35eb0c7b4ae) *(Verdict: 0/93 malicious)*
  - [https://princes-trust.ac.uk/](https://www.virustotal.com/gui/url/6233d0592648af968d8efd107b789e555ba0b330b6768000d8ea0e16fbc19dd6) *(Verdict: 0/90 malicious)*
  - [https://princes-trust.ac.uk/registration/enterprise](https://www.virustotal.com/gui/url/a34e4b0c76302618a9de8cbb965fee59d9b096128e4bdab36729f1775c3c0cb0) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [3.170.91.5](https://www.virustotal.com/gui/ip-address/3.170.91.5) *(Date: 2025-03-09)*
  - [3.170.91.86](https://www.virustotal.com/gui/ip-address/3.170.91.86) *(Date: 2025-03-09)*
  - [3.170.91.11](https://www.virustotal.com/gui/ip-address/3.170.91.11) *(Date: 2025-03-09)*
  - [3.170.91.29](https://www.virustotal.com/gui/ip-address/3.170.91.29) *(Date: 2025-03-08)*
  - [3.171.171.115](https://www.virustotal.com/gui/ip-address/3.171.171.115) *(Date: 2025-03-04)*
  - [3.171.171.120](https://www.virustotal.com/gui/ip-address/3.171.171.120) *(Date: 2025-03-04)*
  - [3.171.171.64](https://www.virustotal.com/gui/ip-address/3.171.171.64) *(Date: 2025-03-04)*
  - [3.171.171.3](https://www.virustotal.com/gui/ip-address/3.171.171.3) *(Date: 2025-03-04)*
  - [18.238.136.2](https://www.virustotal.com/gui/ip-address/18.238.136.2) *(Date: 2024-12-02)*
  - [18.238.136.9](https://www.virustotal.com/gui/ip-address/18.238.136.9) *(Date: 2024-12-02)*
  - [18.238.136.70](https://www.virustotal.com/gui/ip-address/18.238.136.70) *(Date: 2024-12-02)*
  - [18.238.136.47](https://www.virustotal.com/gui/ip-address/18.238.136.47) *(Date: 2024-10-25)*
  - [108.156.201.82](https://www.virustotal.com/gui/ip-address/108.156.201.82) *(Date: 2024-05-24)*
  - [108.156.201.18](https://www.virustotal.com/gui/ip-address/108.156.201.18) *(Date: 2024-05-24)*
  - [108.156.201.111](https://www.virustotal.com/gui/ip-address/108.156.201.111) *(Date: 2024-05-24)*
- **Subdomains**:
  - [course-importer-uat.princes-trust.ac.uk](https://www.virustotal.com/gui/domain/course-importer-uat.princes-trust.ac.uk)
  - [course-importer.princes-trust.ac.uk](https://www.virustotal.com/gui/domain/course-importer.princes-trust.ac.uk)
  - [www.princes-trust.ac.uk](https://www.virustotal.com/gui/domain/www.princes-trust.ac.uk)
---