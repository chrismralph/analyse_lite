# GTI Analysis Report
Generated on: 2026-07-31 12:34:35


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Data Source:** VirusTotal / Google Threat Intelligence (GTI) Aggregated Telemetry  

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation of primary digital infrastructure targets within the UK Higher Education procurement and shared services domain space. The analysis encompasses four main domain targets:
* [apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/apuc-scot.ac.uk) (Advanced Procurement for Universities and Colleges Scotland)
* [sustain.ac.uk](https://www.virustotal.com/gui/domain/sustain.ac.uk) (UK Higher Education Sustainability Portal)
* [ucsp.ac.uk](https://www.virustotal.com/gui/domain/ucsp.ac.uk) (University & College Shared Services Procurement)
* [ucss.ac.uk](https://www.virustotal.com/gui/domain/ucss.ac.uk) (University & College Shared Services)

### Key Findings & Trends
1. **Zero Malicious Detections:** Security vendor evaluations across all targeted domains resulted in **0/91 security vendor flags**, yielding a cumulative **UNDETECTED** assessment with a threat severity rating of **NONE**.
2. **Infrastructure Convergence:** The telemetry reveals notable IP overlap among the evaluated organizations. Specifically, IP addresses [185.26.149.20](https://www.virustotal.com/gui/ip-address/185.26.149.20) and [185.26.149.140](https://www.virustotal.com/gui/ip-address/185.26.149.140) bridge [apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/apuc-scot.ac.uk) and [ucss.ac.uk](https://www.virustotal.com/gui/domain/ucss.ac.uk). Similarly, IP address [178.62.127.59](https://www.virustotal.com/gui/ip-address/178.62.127.59) links [sustain.ac.uk](https://www.virustotal.com/gui/domain/sustain.ac.uk) and [ucsp.ac.uk](https://www.virustotal.com/gui/domain/ucsp.ac.uk). Furthermore, IP block `185.43.77.x` ([185.43.77.38](https://www.virustotal.com/gui/ip-address/185.43.77.38), [185.43.77.40](https://www.virustotal.com/gui/ip-address/185.43.77.40), [185.43.77.46](https://www.virustotal.com/gui/ip-address/185.43.77.46)) hosts multiple services across these academic entities.
3. **Legitimate Transactional Endpoints:** The detailed URL path analysis for [ucsp.ac.uk](https://www.virustotal.com/gui/domain/ucsp.ac.uk) indicates active usage of automated, tokenized acceptance endpoints containing UUIDs and AWS SES transaction signatures (e.g., [https://ucsp.ac.uk/accept/3cc0c080-ab07-4acb-95f1-3c0d4175204a/1/010b019f7ef82218-bf0c4357-f8c3-4897-9744-15723b0a487b-000000/b40LckbjdinuBIokhnqJQt5BJe8=258](https://www.virustotal.com/gui/url/351a11c4adb58b40de4dda46c996299435b827c58eff766093e3d2d1ec389d1d)). All evaluated URL endpoints show zero malicious detections.

---

## II. Threat Actors and Campaigns

### Deep Threat Actor & Campaign Analysis
A rigorous correlation against global GTI threat repositories indicates **no active threat actor attribution** or **malicious cyber campaign link** associated with any of the evaluated assets:
* **Attribution Status:** Unattributed / None Identified.
* **Target Domains Analyzed:** [apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/apuc-scot.ac.uk), [sustain.ac.uk](https://www.virustotal.com/gui/domain/sustain.ac.uk), [ucsp.ac.uk](https://www.virustotal.com/gui/domain/ucsp.ac.uk), and [ucss.ac.uk](https://www.virustotal.com/gui/domain/ucss.ac.uk).
* **Historical Campaign Overlap:** No historical domain-hijacking, typosquatting, command-and-control (C2) beaconing, or spear-phishing campaigns have been associated with these domains or their resolving IP infrastructure ([138.68.153.93](https://www.virustotal.com/gui/ip-address/138.68.153.93), [178.62.127.59](https://www.virustotal.com/gui/ip-address/178.62.127.59), [134.209.185.165](https://www.virustotal.com/gui/ip-address/134.209.185.165), etc.).

### Contextual Sector Threat Assessment
Although no malicious actor activity was detected, academic procurement portals remain attractive targets for external threat groups seeking supply-chain insertion, corporate credential theft, or fraud via business email compromise (BEC). Strategic defense measures should focus on maintaining domain integrity and enforcing rigorous authentication on sensitive subdomains such as [admin.ucsp.ac.uk](https://www.virustotal.com/gui/domain/admin.ucsp.ac.uk), [remote.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/remote.apuc-scot.ac.uk), and [helpdesk.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.apuc-scot.ac.uk).

---

## III. Actionable Summary

### Remediation & Defensive Recommendations
1. **Maintain Continuous DNS and Infrastructure Auditing:** Regularly monitor DNS resolutions across public cloud providers (DigitalOcean and UK hosting ranges) to prevent stale DNS records that could lead to subdomain takeover attacks on development subdomains such as [dev.sustain.ac.uk](https://www.virustotal.com/gui/domain/dev.sustain.ac.uk) or [test.ucsp.ac.uk](https://www.virustotal.com/gui/domain/test.ucsp.ac.uk).
2. **Access Control Enforcement:** Restrict access to administrative and remote endpoints ([admin.ucsp.ac.uk](https://www.virustotal.com/gui/domain/admin.ucsp.ac.uk), [remote.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/remote.apuc-scot.ac.uk), [webmail.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/webmail.apuc-scot.ac.uk)) behind multi-factor authentication (MFA) and IP-restricted VPN gateways.
3. **Web Application Security Scanning:** Continuously inspect transaction processing paths like [https://ucsp.ac.uk/accept/a8390257-706d-452f-a56b-7961774d1db5](https://www.virustotal.com/gui/url/6b81c28cacc8a7f98c13429ab353e4196e56810ba8df29efd6503033f78c773d) against automated URL token brute-forcing or parameter tampering.

### YARA Detection Rules
The following YARA rule is drafted for proactive threat hunting to monitor server logs and web traffic for unauthorized access patterns or token manipulations targeting academic procurement portals:

```yara
rule Hunt_Academic_Procurement_Portal_Artifacts {
    meta:
        description = "Proactive rule to hunt for transactional request patterns and parameters associated with UK academic procurement platforms"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
        reference = "GTI-AGGR-20260731"

    strings:
        $token_path = "/accept/" ascii wide
        $aws_ses_pattern = /[0-9a-f]{16}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/ ascii wide
        $domain_apuc = "apuc-scot.ac.uk" ascii wide
        $domain_ucsp = "ucsp.ac.uk" ascii wide
        $domain_sustain = "sustain.ac.uk" ascii wide
        $domain_ucss = "ucss.ac.uk" ascii wide

    condition:
        ($token_path and $aws_ses_pattern) or any of ($domain_*)
}
```

### Network Watchlist Candidates
*Note: None of the following infrastructure items are currently flagged as malicious. They are documented here for baseline telemetry logging and security visibility.*

#### Infrastructure IP Addresses
* [138.68.153.93](https://www.virustotal.com/gui/ip-address/138.68.153.93)
* [185.26.149.20](https://www.virustotal.com/gui/ip-address/185.26.149.20)
* [185.26.149.140](https://www.virustotal.com/gui/ip-address/185.26.149.140)
* [185.43.77.40](https://www.virustotal.com/gui/ip-address/185.43.77.40)
* [85.234.146.230](https://www.virustotal.com/gui/ip-address/85.234.146.230)
* [178.62.127.59](https://www.virustotal.com/gui/ip-address/178.62.127.59)
* [62.233.77.116](https://www.virustotal.com/gui/ip-address/62.233.77.116)
* [134.209.185.165](https://www.virustotal.com/gui/ip-address/134.209.185.165)
* [178.62.58.204](https://www.virustotal.com/gui/ip-address/178.62.58.204)
* [185.43.77.38](https://www.virustotal.com/gui/ip-address/185.43.77.38)
* [185.43.77.46](https://www.virustotal.com/gui/ip-address/185.43.77.46)

#### Key Domain Identifiers
* [apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/apuc-scot.ac.uk)
* [sustain.ac.uk](https://www.virustotal.com/gui/domain/sustain.ac.uk)
* [ucsp.ac.uk](https://www.virustotal.com/gui/domain/ucsp.ac.uk)
* [ucss.ac.uk](https://www.virustotal.com/gui/domain/ucss.ac.uk)

---

## IV. Key Threats Identified

A structured severity analysis was conducted across all assets provided in the telemetry set.

### 1. Critical Severity
* **Identified Threats:** None.
* **Analysis:** No malicious files, malware binaries, C2 communications, or active exploit attempts were identified in the telemetry.

### 2. High Severity
* **Identified Threats:** None.
* **Analysis:** No active phish-hosting, malware distribution, or credential harvesting activities were flagged by any vendor engines.

### 3. Medium Severity
* **Identified Threats:** None.
* **Analysis:** No suspicious administrative misconfigurations or domain reputation flags were identified.

### 4. Low Severity
* **Identified Threats:** None.
* **Analysis:** No ad-network associations or low-confidence telemetry anomalies were observed.

### 5. Informational Severity
* **Identified Items:** Operational subdomains handling sensitive operational roles:
  * Remote and Administrative Portals: [remote.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/remote.apuc-scot.ac.uk), [admin.ucsp.ac.uk](https://www.virustotal.com/gui/domain/admin.ucsp.ac.uk), [helpdesk.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.apuc-scot.ac.uk).
  * Mail Infrastructure: [webmail.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/webmail.apuc-scot.ac.uk), [mailserver.sustain.ac.uk](https://www.virustotal.com/gui/domain/mailserver.sustain.ac.uk), [mail.ucsp.ac.uk](https://www.virustotal.com/gui/domain/mail.ucsp.ac.uk).
  * File Transfer / Telephony: [ftp.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/ftp.apuc-scot.ac.uk), [sip.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/sip.apuc-scot.ac.uk).
  * Staging and Development Enclaves: [dev.sustain.ac.uk](https://www.virustotal.com/gui/domain/dev.sustain.ac.uk), [devcb.sustain.ac.uk](https://www.virustotal.com/gui/domain/devcb.sustain.ac.uk), [test.ucsp.ac.uk](https://www.virustotal.com/gui/domain/test.ucsp.ac.uk), [midev.ucsp.ac.uk](https://www.virustotal.com/gui/domain/midev.ucsp.ac.uk).
* **Assessment:** These endpoints represent standard benign infrastructure. Security monitoring should ensure dev/test environments remain strictly segregated from production user data.

---

## V. Undetected/Benign Observations

All target infrastructure, URLs, subdomains, and IP resolutions analyzed in this evaluation returned clean security ratings with 0 security vendor detections.

### Domain Assessment 1: [apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/apuc-scot.ac.uk)
* **Verdict:** UNDETECTED (0/91 vendors) | Severity: NONE
* **Associated Web Endpoints:**
  * [http://www.apuc-scot.ac.uk/](https://www.virustotal.com/gui/url/b1512debb9893d6a2e72f42a80b99332b0c9dae64d05eef4274faddc58a04115) (0/92 malicious)
  * [https://apuc-scot.ac.uk/become-a-supplier/](https://www.virustotal.com/gui/url/9ce1a16640e1f9135308b571fc331a49e4b5d13cdf5be5171c3188d4a1e11e75) (0/92 malicious)
  * [http://apuc-scot.ac.uk/](https://www.virustotal.com/gui/url/f5aa77ec1417496607f2308c0d850a2e5971fb5740d5ba43e152d7cdb66ed9e0) (0/92 malicious)
  * [https://www.apuc-scot.ac.uk/](https://www.virustotal.com/gui/url/9049cac07a14b674425c5f69cc68e0e3585e0a196de85a5f7dd68e431d32e935) (0/92 malicious)
  * [https://apuc-scot.ac.uk/](https://www.virustotal.com/gui/url/cbb35fa272e453deb7c6ecf2d45c7a3b6ae5f9dfe1e04ba329be7027bdfd50f2) (0/92 malicious)
* **Historical IP Resolutions:**
  * [138.68.153.93](https://www.virustotal.com/gui/ip-address/138.68.153.93) (Active: 2026-04-17)
  * [185.26.149.20](https://www.virustotal.com/gui/ip-address/185.26.149.20) (Active: 2025-08-25)
  * [185.26.149.140](https://www.virustotal.com/gui/ip-address/185.26.149.140) (Active: 2022-05-09)
  * [185.43.77.40](https://www.virustotal.com/gui/ip-address/185.43.77.40) (Active: 2019-12-04)
  * [85.234.146.230](https://www.virustotal.com/gui/ip-address/85.234.146.230) (Active: 2014-09-27)
* **Mapped Subdomains:**
  * [helpdesk.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.apuc-scot.ac.uk)
  * [connect.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/connect.apuc-scot.ac.uk)
  * [ftp.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/ftp.apuc-scot.ac.uk)
  * [sip.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/sip.apuc-scot.ac.uk)
  * [webmail.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/webmail.apuc-scot.ac.uk)
  * [remote.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/remote.apuc-scot.ac.uk)
  * [hunter.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/hunter.apuc-scot.ac.uk)
  * [apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/apuc-scot.ac.uk)
  * [www.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/www.apuc-scot.ac.uk)

### Domain Assessment 2: [sustain.ac.uk](https://www.virustotal.com/gui/domain/sustain.ac.uk)
* **Verdict:** UNDETECTED (0/91 vendors) | Severity: NONE
* **Associated Web Endpoints:**
  * [http://sustain.ac.uk/](https://www.virustotal.com/gui/url/5b95d57d0f03bec22c84e7a73c6c4b05a3f5eb7349c3a636706dc75ccb46aeca) (0/71 malicious)
* **Historical IP Resolutions:**
  * [178.62.127.59](https://www.virustotal.com/gui/ip-address/178.62.127.59) (Active: 2020-11-02)
  * [62.233.77.116](https://www.virustotal.com/gui/ip-address/62.233.77.116) (Active: 2019-09-29)
* **Mapped Subdomains:**
  * [mailserver.sustain.ac.uk](https://www.virustotal.com/gui/domain/mailserver.sustain.ac.uk)
  * [svr1.sustain.ac.uk](https://www.virustotal.com/gui/domain/svr1.sustain.ac.uk)
  * [training.sustain.ac.uk](https://www.virustotal.com/gui/domain/training.sustain.ac.uk)
  * [devcb.sustain.ac.uk](https://www.virustotal.com/gui/domain/devcb.sustain.ac.uk)
  * [dev.sustain.ac.uk](https://www.virustotal.com/gui/domain/dev.sustain.ac.uk)
  * [www.sustain.ac.uk](https://www.virustotal.com/gui/domain/www.sustain.ac.uk)

### Domain Assessment 3: [ucsp.ac.uk](https://www.virustotal.com/gui/domain/ucsp.ac.uk)
* **Verdict:** UNDETECTED (0/91 vendors) | Severity: NONE
* **Associated Web Endpoints:**
  * [https://ucsp.ac.uk/accept/3cc0c080-ab07-4acb-95f1-3c0d4175204a/1/010b019f7ef82218-bf0c4357-f8c3-4897-9744-15723b0a487b-000000/b40LckbjdinuBIokhnqJQt5BJe8=258](https://www.virustotal.com/gui/url/351a11c4adb58b40de4dda46c996299435b827c58eff766093e3d2d1ec389d1d) (0/92 malicious)
  * [https://ucsp.ac.uk/accept/a8390257-706d-452f-a56b-7961774d1db5](https://www.virustotal.com/gui/url/6b81c28cacc8a7f98c13429ab353e4196e56810ba8df29efd6503033f78c773d) (0/92 malicious)
  * [https://ucsp.ac.uk/accept/fd84900e-2e2a-43be-8611-4cdcdbd1bae4/1/010b019d4dff7d2c-7bf08994-deed-4b6b-b7e1-df20b7d8a9b0-000000/Q5eDNHEkZhPL19-dkfn69NOsrGA=257](https://www.virustotal.com/gui/url/4d1128e3db671ee5d3c8ed6067e25a5cbde8b6d57241617a7720ab7dbe237f24) (0/95 malicious)
  * [http://ucsp.ac.uk/](https://www.virustotal.com/gui/url/f1b8411a5c5197d384074520567822fad22db9dc5da1a710bc5c460b4867dd08) (0/95 malicious)
  * [https://www.ucsp.ac.uk/](https://www.virustotal.com/gui/url/a462c3c7042e04ea63c74f6e64a62b1ff1b503981890085fd0001462409cde25) (0/95 malicious)
  * [https://ucsp.ac.uk/accept/762877bf-ab2c-4429-95aa-ecfa7ddbd319](https://www.virustotal.com/gui/url/4e90a3f18ec4a866344b50c38c1587b446ded29996a2df678ca1293dd6d22963) (0/95 malicious)
  * [https://ucsp.ac.uk/accept/762877bf-ab2c-4429-95aa-ecfa7ddbd319/1/010b019cb3fa4849-793e6eed-d282-4abf-b330-a76e8cf61207-000000/0dKFNZBNOirHgkhjToCsohjhQQg=252](https://www.virustotal.com/gui/url/dafc6c4ca9bf3194b4f730009510a534c2e5f6cecbbbcbfaf0c3c8b945a26056) (0/95 malicious)
  * [https://ucsp.ac.uk/](https://www.virustotal.com/gui/url/00ca73301291f8f15fce4b6a662bc2805cdab55b0435b2bfab8dab6a291eeeb5) (0/94 malicious)
  * [https://ucsp.ac.uk/accept/8983f1a8-12aa-4ddc-91ee-e3631124db48](https://www.virustotal.com/gui/url/7f797a1feb7c7b7cfca6addde2461f5c6f3a5250b32979858c88ab26cda4ca00) (0/94 malicious)
  * [https://ucsp.ac.uk/accept/8983f1a8-12aa-4ddc-91ee-e3631124db48/1/010b019c2968ed3f-7e7c3b45-b243-490d-992a-f242e1eedbf0-000000/ftDXWgm9fGSiH-T5YJniwpHcMMw=248](https://www.virustotal.com/gui/url/5f1363b25080e9b84d90a26a0d017882a9f2ab41da02990841901078b4baf785) (0/94 malicious)
* **Historical IP Resolutions:**
  * [134.209.185.165](https://www.virustotal.com/gui/ip-address/134.209.185.165) (Active: 2026-02-04)
  * [178.62.58.204](https://www.virustotal.com/gui/ip-address/178.62.58.204) (Active: 2021-03-19)
  * [178.62.127.59](https://www.virustotal.com/gui/ip-address/178.62.127.59) (Active: 2019-11-21)
  * [185.43.77.38](https://www.virustotal.com/gui/ip-address/185.43.77.38) (Active: 2018-10-24)
* **Mapped Subdomains:**
  * [ucsp.ac.uk](https://www.virustotal.com/gui/domain/ucsp.ac.uk)
  * [test.ucsp.ac.uk](https://www.virustotal.com/gui/domain/test.ucsp.ac.uk)
  * [ukupc.ucsp.ac.uk](https://www.virustotal.com/gui/domain/ukupc.ucsp.ac.uk)
  * [midev.ucsp.ac.uk](https://www.virustotal.com/gui/domain/midev.ucsp.ac.uk)
  * [mail.ucsp.ac.uk](https://www.virustotal.com/gui/domain/mail.ucsp.ac.uk)
  * [profile.ucsp.ac.uk](https://www.virustotal.com/gui/domain/profile.ucsp.ac.uk)
  * [admin.ucsp.ac.uk](https://www.virustotal.com/gui/domain/admin.ucsp.ac.uk)
  * [www.ucsp.ac.uk](https://www.virustotal.com/gui/domain/www.ucsp.ac.uk)

### Domain Assessment 4: [ucss.ac.uk](https://www.virustotal.com/gui/domain/ucss.ac.uk)
* **Verdict:** UNDETECTED (0/91 vendors) | Severity: NONE
* **Associated Web Endpoints:**
  * [http://www.ucss.ac.uk/](https://www.virustotal.com/gui/url/7e5405a00cfc222d8afe7766c50910985e7912ed297ca246c12736b8af10ab30) (0/98 malicious)
  * [https://ucss.ac.uk/](https://www.virustotal.com/gui/url/4cbcc7d29245521183fa7a0837d123254c978ff0ee0c772d78a7daac0c6fbcdf) (0/96 malicious)
* **Historical IP Resolutions:**
  * [185.26.149.20](https://www.virustotal.com/gui/ip-address/185.26.149.20) (Active: 2025-12-04)
  * [185.26.149.140](https://www.virustotal.com/gui/ip-address/185.26.149.140) (Active: 2023-08-03)
  * [185.43.77.46](https://www.virustotal.com/gui/ip-address/185.43.77.46) (Active: 2019-10-24)
  * [185.43.77.40](https://www.virustotal.com/gui/ip-address/185.43.77.40) (Active: 2018-10-30)
* **Mapped Subdomains:**
  * [www.ucss.ac.uk](https://www.virustotal.com/gui/domain/www.ucss.ac.uk)

---

## Target (DOMAIN): [apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/apuc-scot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.apuc-scot.ac.uk/](https://www.virustotal.com/gui/url/b1512debb9893d6a2e72f42a80b99332b0c9dae64d05eef4274faddc58a04115) *(Verdict: 0/92 malicious)*
  - [https://apuc-scot.ac.uk/become-a-supplier/](https://www.virustotal.com/gui/url/9ce1a16640e1f9135308b571fc331a49e4b5d13cdf5be5171c3188d4a1e11e75) *(Verdict: 0/92 malicious)*
  - [http://apuc-scot.ac.uk/](https://www.virustotal.com/gui/url/f5aa77ec1417496607f2308c0d850a2e5971fb5740d5ba43e152d7cdb66ed9e0) *(Verdict: 0/92 malicious)*
  - [https://www.apuc-scot.ac.uk/](https://www.virustotal.com/gui/url/9049cac07a14b674425c5f69cc68e0e3585e0a196de85a5f7dd68e431d32e935) *(Verdict: 0/92 malicious)*
  - [https://apuc-scot.ac.uk/](https://www.virustotal.com/gui/url/cbb35fa272e453deb7c6ecf2d45c7a3b6ae5f9dfe1e04ba329be7027bdfd50f2) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [138.68.153.93](https://www.virustotal.com/gui/ip-address/138.68.153.93) *(Date: 2026-04-17)*
  - [185.26.149.20](https://www.virustotal.com/gui/ip-address/185.26.149.20) *(Date: 2025-08-25)*
  - [185.26.149.140](https://www.virustotal.com/gui/ip-address/185.26.149.140) *(Date: 2022-05-09)*
  - [185.43.77.40](https://www.virustotal.com/gui/ip-address/185.43.77.40) *(Date: 2019-12-04)*
  - [85.234.146.230](https://www.virustotal.com/gui/ip-address/85.234.146.230) *(Date: 2014-09-27)*
- **Subdomains**:
  - [helpdesk.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.apuc-scot.ac.uk)
  - [connect.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/connect.apuc-scot.ac.uk)
  - [ftp.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/ftp.apuc-scot.ac.uk)
  - [sip.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/sip.apuc-scot.ac.uk)
  - [webmail.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/webmail.apuc-scot.ac.uk)
  - [remote.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/remote.apuc-scot.ac.uk)
  - [hunter.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/hunter.apuc-scot.ac.uk)
  - [apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/apuc-scot.ac.uk)
  - [www.apuc-scot.ac.uk](https://www.virustotal.com/gui/domain/www.apuc-scot.ac.uk)
---
## Target (DOMAIN): [sustain.ac.uk](https://www.virustotal.com/gui/domain/sustain.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sustain.ac.uk/](https://www.virustotal.com/gui/url/5b95d57d0f03bec22c84e7a73c6c4b05a3f5eb7349c3a636706dc75ccb46aeca) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [178.62.127.59](https://www.virustotal.com/gui/ip-address/178.62.127.59) *(Date: 2020-11-02)*
  - [62.233.77.116](https://www.virustotal.com/gui/ip-address/62.233.77.116) *(Date: 2019-09-29)*
- **Subdomains**:
  - [mailserver.sustain.ac.uk](https://www.virustotal.com/gui/domain/mailserver.sustain.ac.uk)
  - [svr1.sustain.ac.uk](https://www.virustotal.com/gui/domain/svr1.sustain.ac.uk)
  - [training.sustain.ac.uk](https://www.virustotal.com/gui/domain/training.sustain.ac.uk)
  - [devcb.sustain.ac.uk](https://www.virustotal.com/gui/domain/devcb.sustain.ac.uk)
  - [dev.sustain.ac.uk](https://www.virustotal.com/gui/domain/dev.sustain.ac.uk)
  - [www.sustain.ac.uk](https://www.virustotal.com/gui/domain/www.sustain.ac.uk)
---
## Target (DOMAIN): [ucsp.ac.uk](https://www.virustotal.com/gui/domain/ucsp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ucsp.ac.uk/accept/3cc0c080-ab07-4acb-95f1-3c0d4175204a/1/010b019f7ef82218-bf0c4357-f8c3-4897-9744-15723b0a487b-000000/b40LckbjdinuBIokhnqJQt5BJe8=258](https://www.virustotal.com/gui/url/351a11c4adb58b40de4dda46c996299435b827c58eff766093e3d2d1ec389d1d) *(Verdict: 0/92 malicious)*
  - [https://ucsp.ac.uk/accept/a8390257-706d-452f-a56b-7961774d1db5](https://www.virustotal.com/gui/url/6b81c28cacc8a7f98c13429ab353e4196e56810ba8df29efd6503033f78c773d) *(Verdict: 0/92 malicious)*
  - [https://ucsp.ac.uk/accept/fd84900e-2e2a-43be-8611-4cdcdbd1bae4/1/010b019d4dff7d2c-7bf08994-deed-4b6b-b7e1-df20b7d8a9b0-000000/Q5eDNHEkZhPL19-dkfn69NOsrGA=257](https://www.virustotal.com/gui/url/4d1128e3db671ee5d3c8ed6067e25a5cbde8b6d57241617a7720ab7dbe237f24) *(Verdict: 0/95 malicious)*
  - [http://ucsp.ac.uk/](https://www.virustotal.com/gui/url/f1b8411a5c5197d384074520567822fad22db9dc5da1a710bc5c460b4867dd08) *(Verdict: 0/95 malicious)*
  - [https://www.ucsp.ac.uk/](https://www.virustotal.com/gui/url/a462c3c7042e04ea63c74f6e64a62b1ff1b503981890085fd0001462409cde25) *(Verdict: 0/95 malicious)*
  - [https://ucsp.ac.uk/accept/762877bf-ab2c-4429-95aa-ecfa7ddbd319](https://www.virustotal.com/gui/url/4e90a3f18ec4a866344b50c38c1587b446ded29996a2df678ca1293dd6d22963) *(Verdict: 0/95 malicious)*
  - [https://ucsp.ac.uk/accept/762877bf-ab2c-4429-95aa-ecfa7ddbd319/1/010b019cb3fa4849-793e6eed-d282-4abf-b330-a76e8cf61207-000000/0dKFNZBNOirHgkhjToCsohjhQQg=252](https://www.virustotal.com/gui/url/dafc6c4ca9bf3194b4f730009510a534c2e5f6cecbbbcbfaf0c3c8b945a26056) *(Verdict: 0/95 malicious)*
  - [https://ucsp.ac.uk/](https://www.virustotal.com/gui/url/00ca73301291f8f15fce4b6a662bc2805cdab55b0435b2bfab8dab6a291eeeb5) *(Verdict: 0/94 malicious)*
  - [https://ucsp.ac.uk/accept/8983f1a8-12aa-4ddc-91ee-e3631124db48](https://www.virustotal.com/gui/url/7f797a1feb7c7b7cfca6addde2461f5c6f3a5250b32979858c88ab26cda4ca00) *(Verdict: 0/94 malicious)*
  - [https://ucsp.ac.uk/accept/8983f1a8-12aa-4ddc-91ee-e3631124db48/1/010b019c2968ed3f-7e7c3b45-b243-490d-992a-f242e1eedbf0-000000/ftDXWgm9fGSiH-T5YJniwpHcMMw=248](https://www.virustotal.com/gui/url/5f1363b25080e9b84d90a26a0d017882a9f2ab41da02990841901078b4baf785) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [134.209.185.165](https://www.virustotal.com/gui/ip-address/134.209.185.165) *(Date: 2026-02-04)*
  - [178.62.58.204](https://www.virustotal.com/gui/ip-address/178.62.58.204) *(Date: 2021-03-19)*
  - [178.62.127.59](https://www.virustotal.com/gui/ip-address/178.62.127.59) *(Date: 2019-11-21)*
  - [185.43.77.38](https://www.virustotal.com/gui/ip-address/185.43.77.38) *(Date: 2018-10-24)*
- **Subdomains**:
  - [ucsp.ac.uk](https://www.virustotal.com/gui/domain/ucsp.ac.uk)
  - [test.ucsp.ac.uk](https://www.virustotal.com/gui/domain/test.ucsp.ac.uk)
  - [ukupc.ucsp.ac.uk](https://www.virustotal.com/gui/domain/ukupc.ucsp.ac.uk)
  - [midev.ucsp.ac.uk](https://www.virustotal.com/gui/domain/midev.ucsp.ac.uk)
  - [mail.ucsp.ac.uk](https://www.virustotal.com/gui/domain/mail.ucsp.ac.uk)
  - [profile.ucsp.ac.uk](https://www.virustotal.com/gui/domain/profile.ucsp.ac.uk)
  - [admin.ucsp.ac.uk](https://www.virustotal.com/gui/domain/admin.ucsp.ac.uk)
  - [www.ucsp.ac.uk](https://www.virustotal.com/gui/domain/www.ucsp.ac.uk)
---
## Target (DOMAIN): [ucss.ac.uk](https://www.virustotal.com/gui/domain/ucss.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.ucss.ac.uk/](https://www.virustotal.com/gui/url/7e5405a00cfc222d8afe7766c50910985e7912ed297ca246c12736b8af10ab30) *(Verdict: 0/98 malicious)*
  - [https://ucss.ac.uk/](https://www.virustotal.com/gui/url/4cbcc7d29245521183fa7a0837d123254c978ff0ee0c772d78a7daac0c6fbcdf) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.26.149.20](https://www.virustotal.com/gui/ip-address/185.26.149.20) *(Date: 2025-12-04)*
  - [185.26.149.140](https://www.virustotal.com/gui/ip-address/185.26.149.140) *(Date: 2023-08-03)*
  - [185.43.77.46](https://www.virustotal.com/gui/ip-address/185.43.77.46) *(Date: 2019-10-24)*
  - [185.43.77.40](https://www.virustotal.com/gui/ip-address/185.43.77.40) *(Date: 2018-10-30)*
- **Subdomains**:
  - [www.ucss.ac.uk](https://www.virustotal.com/gui/domain/www.ucss.ac.uk)
---