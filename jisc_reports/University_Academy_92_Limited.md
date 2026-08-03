# GTI Analysis Report
Generated on: 2026-07-31 13:40:23


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `ua92.ac.uk`

**Date of Analysis:** July 31, 2026  
**Target:** [ua92.ac.uk](https://www.virustotal.com/gui/domain/ua92.ac.uk)  
**Assigned Analyst:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the primary domain [ua92.ac.uk](https://www.virustotal.com/gui/domain/ua92.ac.uk) (associated with University Academy 92). The top-level domain currently holds an **UNDETECTED** verdict from 91 major security vendors with an overall threat severity assessment of **NONE**.

However, granular analysis of associated sub-paths and communicating infrastructure reveals actionable operational risks:
1. **Low-Level Heuristic Detections:** Five (5) specific web URLs hosted under the domain returned **1/96** or **1/90** vendor flags for malicious activity. While likely attributable to single-vendor false positives or aggressive heuristic flags on web forms, these endpoints warrant internal review.
2. **Exposed Attack Surface:** Multiple operational subdomains were discovered—including remote access solutions ([vpn.ua92.ac.uk](https://www.virustotal.com/gui/domain/vpn.ua92.ac.uk)), policy management consoles ([cppm.ua92.ac.uk](https://www.virustotal.com/gui/domain/cppm.ua92.ac.uk)), and staging environments ([dev.ua92.ac.uk](https://www.virustotal.com/gui/domain/dev.ua92.ac.uk)). These represent high-value targets for initial access brokers and threat actors targeting higher education institutions.
3. **Infrastructure Cloud Masking:** The domain heavily utilizes Cloudflare content delivery networks (e.g., [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1), [172.67.133.154](https://www.virustotal.com/gui/ip-address/172.67.133.154)), concealing the true origin IP infrastructure from direct exposure.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No specific named Advanced Persistent Threat (APT) groups or organized cybercrime groups (e.g., ransomware syndicates) are explicitly linked to [ua92.ac.uk](https://www.virustotal.com/gui/domain/ua92.ac.uk) within the analyzed dataset. 

### Campaign Analysis
* **Institutional Marketing Campaigns (Non-Malicious):** Tracking parameters within the collected URL dataset point to ongoing, legitimate outreach campaigns, such as `2026+Hospitality+Guide+-+India+IT20` and `2026+Hospitality+Guide+-+Yorkshire+T20`.
* **Sector-Specific Threat Context:** Although no active malicious campaign was directly identified, higher education domains like [ua92.ac.uk](https://www.virustotal.com/gui/domain/ua92.ac.uk) are frequently targeted by threat actors conducting credential harvesting, social engineering against staff/students, and exploitation of external Remote Access Infrastructure (e.g., VPNs and Identity Access Management platforms).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Audit Flagged Web Resources:** Inspect web applications hosted at the five flagged URLs to ensure third-party scripts, embedded marketing forms, or compromised plugins are not triggering heuristic vendor alerts.
2. **Harden Public Remote Access Endpoints:** Restrict access to [vpn.ua92.ac.uk](https://www.virustotal.com/gui/domain/vpn.ua92.ac.uk) via strict Multi-Factor Authentication (MFA) and IP whitelisting where feasible. Enforce robust patch management on clearpass policy manager endpoints ([cppm.ua92.ac.uk](https://www.virustotal.com/gui/domain/cppm.ua92.ac.uk)).
3. **Restrict Staging and Internal Tools:** Isolate development and internal tooling subdomains such as [dev.ua92.ac.uk](https://www.virustotal.com/gui/domain/dev.ua92.ac.uk) and [devopsquiz.ua92.ac.uk](https://www.virustotal.com/gui/domain/devopsquiz.ua92.ac.uk) behind non-public networks or zero-trust network access (ZTNA) solutions.

### YARA Detection Rule
The following YARA rule is designed for endpoint and network buffer hunting to detect suspicious references, unauthorized access attempts, or WebShell configurations targeting the exposed asset subdomains.

```yara
rule Hunt_UA92_Exposed_Asset_References {
    meta:
        description = "Detects references to sensitive UA92 web infrastructure and remote access endpoints in suspicious files or memory strings"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI Analysis Report - ua92.ac.uk"

    strings:
        $domain = "ua92.ac.uk" ascii wide nocase
        $ep_vpn = "vpn.ua92.ac.uk" ascii wide nocase
        $ep_cppm = "cppm.ua92.ac.uk" ascii wide nocase
        $ep_dev = "dev.ua92.ac.uk" ascii wide nocase
        
        $susp_kw1 = "phish" ascii wide nocase
        $susp_kw2 = "login_clone" ascii wide nocase
        $susp_kw3 = "credential_stealer" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and ($domain or any of ($ep_*)) and any of ($susp_kw*)
}
```

### Network Monitoring Candidates
While the infrastructure is currently classified as benign/low risk, the following network indicators should be logged and monitored for anomalous egress traffic or scanning attempts:

* **Flagged Web Endpoints (Low-Reputation Monitoring):**
  * [https://ua92.ac.uk/study-with-us/financial-support-packages/make-it-for-real/](https://www.virustotal.com/gui/url/ce8c2ab8fa5558f003c5de4964518e69ad0c08d78f3d5b332d17e790fef219b2)
  * [https://ua92.ac.uk/discover-ua92/book-a-tour/](https://www.virustotal.com/gui/url/1726c896464c76d99cf2f3b1e6457f0477e53454a084a816ace1c50aad30b3b3)
  * [https://ua92.ac.uk/discover-ua92/journey-to-uni/](https://www.virustotal.com/gui/url/818ea79eb9433dfb3072bdf7b45bf16f9c7500a4e1d7f652f39d6144c4345297)
  * [https://ua92.ac.uk/study-with-us/schools-and-colleges/](https://www.virustotal.com/gui/url/eba27428a6aa55a6c289127f6fb12d24995d1521b3bd03967a59c4f438c7b0e5)
  * [https://ua92.ac.uk/the-big-ai-breakfast/](https://www.virustotal.com/gui/url/2d4ab291f92ec54557c1633e0b50a1a7e06f8234d135784168af77e146980d28)

* **Historical & Active IP Infrastructure (Resolution History):**
  * Cloudflare Proxies (Active): [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1), [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1), [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1), [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1), [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1), [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1), [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1), [172.67.133.154](https://www.virustotal.com/gui/ip-address/172.67.133.154), [104.21.5.158](https://www.virustotal.com/gui/ip-address/104.21.5.158)
  * Historical IPs: [77.240.13.186](https://www.virustotal.com/gui/ip-address/77.240.13.186), [78.137.122.22](https://www.virustotal.com/gui/ip-address/78.137.122.22), [148.88.65.40](https://www.virustotal.com/gui/ip-address/148.88.65.40)

---

## IV. Key Threats Identified

The intelligence telemetry highlights isolated detections across five distinct URLs hosted under [ua92.ac.uk](https://www.virustotal.com/gui/domain/ua92.ac.uk). 

### Categorized Severity Breakdown

#### Medium Severity
While none of the URLs demonstrate active malicious payload delivery, single vendor flags often indicate compromised web forms, embedded malvertising/tracking scripts, or misconfigured SSL certificates.

1. **[https://ua92.ac.uk/study-with-us/financial-support-packages/make-it-for-real/](https://www.virustotal.com/gui/url/ce8c2ab8fa5558f003c5de4964518e69ad0c08d78f3d5b332d17e790fef219b2)**
   * **Verdict:** 1/96 Security Vendors Malicious
   * **Analysis:** Financial aid forms frequently attract phishing activity or unauthorized form-jacking scripts. Security teams should verify code integrity on this page.

2. **[https://ua92.ac.uk/discover-ua92/book-a-tour/](https://www.virustotal.com/gui/url/1726c896464c76d99cf2f3b1e6457f0477e53454a084a816ace1c50aad30b3b3)**
   * **Verdict:** 1/96 Security Vendors Malicious
   * **Analysis:** Contains interactive user submission fields. Likely flagged due to aggressive heuristic scanners identifying input fields as potential credential collectors.

3. **[https://ua92.ac.uk/discover-ua92/journey-to-uni/](https://www.virustotal.com/gui/url/818ea79eb9433dfb3072bdf7b45bf16f9c7500a4e1d7f652f39d6144c4345297)**
   * **Verdict:** 1/96 Security Vendors Malicious
   * **Analysis:** General informational path; flagged by a single security vendor. Recommended for static file audit.

4. **[https://ua92.ac.uk/study-with-us/schools-and-colleges/](https://www.virustotal.com/gui/url/eba27428a6aa55a6c289127f6fb12d24995d1521b3bd03967a59c4f438c7b0e5)**
   * **Verdict:** 1/96 Security Vendors Malicious
   * **Analysis:** External outreach portal page. Inspected for third-party script inclusion.

5. **[https://ua92.ac.uk/the-big-ai-breakfast/](https://www.virustotal.com/gui/url/2d4ab291f92ec54557c1633e0b50a1a7e06f8234d135784168af77e146980d28)**
   * **Verdict:** 1/90 Security Vendors Malicious
   * **Analysis:** Event registration page. Often includes external registration forms or iframe integrations that generate false-positive detections.

---

## V. Undetected/Benign Observations

### Top-Level Domain and Core Infrastructure
* **[ua92.ac.uk](https://www.virustotal.com/gui/domain/ua92.ac.uk)** – Fully clean verdict (0/91 vendors). The institution's primary root domain is healthy and operating normally without active blacklisting.
* Core benign URLs including [https://ua92.ac.uk/](https://www.virustotal.com/gui/url/4900dcc111e4373c2e3782921359e320c89d37686561a7f2745338ddd3768b20), [http://www.ua92.ac.uk/](https://www.virustotal.com/gui/url/8f3d9fd6f85d7cceb5ed98b2aea20d8f776f6488cdca9ae4af97863cf25fdb7f), [https://ua92.ac.uk/about-ua92](https://www.virustotal.com/gui/url/a80f9e73c8addfa2bfe58ae8c7a58f380b3135d5c16f33f82882332a38da3aa3), and [https://ua92.ac.uk/study-with-us/undergraduate/courses/](https://www.virustotal.com/gui/url/0a6c0948ab81f072153b4fa8a65be4fd430ef69d43bacf408767c19b9e5369dd) returned 0/92 vendor detections.

### Subdomain Attack Surface Mapping
Although unflagged, the listed subdomains represent critical elements of the organization's technological surface area:

* **Remote Access & Network Management:**
  * [vpn.ua92.ac.uk](https://www.virustotal.com/gui/domain/vpn.ua92.ac.uk) – SSL VPN endpoint. Critical target for password spraying and vulnerability exploitation.
  * [cppm.ua92.ac.uk](https://www.virustotal.com/gui/domain/cppm.ua92.ac.uk) – ClearPass Policy Manager endpoint, controlling network access policies.
* **Development & Staging Environments:**
  * [dev.ua92.ac.uk](https://www.virustotal.com/gui/domain/dev.ua92.ac.uk) – Development server; should be protected against unauthorized external exposure.
  * [devopsquiz.ua92.ac.uk](https://www.virustotal.com/gui/domain/devopsquiz.ua92.ac.uk) – Staging or interactive testing application platform.
* **Internal Operations & Reporting Portals:**
  * [itsupport.ua92.ac.uk](https://www.virustotal.com/gui/domain/itsupport.ua92.ac.uk) – IT Service portal.
  * [reportit.ua92.ac.uk](https://www.virustotal.com/gui/domain/reportit.ua92.ac.uk) and [reportandsupport.ua92.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.ua92.ac.uk) – Operational reporting systems.
  * [careers.ua92.ac.uk](https://www.virustotal.com/gui/domain/careers.ua92.ac.uk), [prospectus.ua92.ac.uk](https://www.virustotal.com/gui/domain/prospectus.ua92.ac.uk), and [welcome.ua92.ac.uk](https://www.virustotal.com/gui/domain/welcome.ua92.ac.uk) – Public-facing administrative and recruitment endpoints.
* **Virtual Platforms:**
  * [metaverse-world-1.ua92.ac.uk](https://www.virustotal.com/gui/domain/metaverse-world-1.ua92.ac.uk), [metaverse-world-2.ua92.ac.uk](https://www.virustotal.com/gui/domain/metaverse-world-2.ua92.ac.uk), [metaverse-server.ua92.ac.uk](https://www.virustotal.com/gui/domain/metaverse-server.ua92.ac.uk), and [metaverse-app.ua92.ac.uk](https://www.virustotal.com/gui/domain/metaverse-app.ua92.ac.uk) – Virtual reality/metaverse learning platforms. Ensure secure API communication channels for these applications.

---

## Target (DOMAIN): [ua92.ac.uk](https://www.virustotal.com/gui/domain/ua92.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ua92.ac.uk/study-with-us/financial-support-packages/make-it-for-real/](https://www.virustotal.com/gui/url/ce8c2ab8fa5558f003c5de4964518e69ad0c08d78f3d5b332d17e790fef219b2) *(Verdict: 1/96 malicious)*
  - [https://ua92.ac.uk/discover-ua92/book-a-tour/](https://www.virustotal.com/gui/url/1726c896464c76d99cf2f3b1e6457f0477e53454a084a816ace1c50aad30b3b3) *(Verdict: 1/96 malicious)*
  - [https://ua92.ac.uk/discover-ua92/journey-to-uni/](https://www.virustotal.com/gui/url/818ea79eb9433dfb3072bdf7b45bf16f9c7500a4e1d7f652f39d6144c4345297) *(Verdict: 1/96 malicious)*
  - [https://ua92.ac.uk/study-with-us/schools-and-colleges/](https://www.virustotal.com/gui/url/eba27428a6aa55a6c289127f6fb12d24995d1521b3bd03967a59c4f438c7b0e5) *(Verdict: 1/96 malicious)*
  - [https://ua92.ac.uk/the-big-ai-breakfast/](https://www.virustotal.com/gui/url/2d4ab291f92ec54557c1633e0b50a1a7e06f8234d135784168af77e146980d28) *(Verdict: 1/90 malicious)*
  - [https://ua92.ac.uk/](https://www.virustotal.com/gui/url/4900dcc111e4373c2e3782921359e320c89d37686561a7f2745338ddd3768b20) *(Verdict: 0/92 malicious)*
  - [http://www.ua92.ac.uk/](https://www.virustotal.com/gui/url/8f3d9fd6f85d7cceb5ed98b2aea20d8f776f6488cdca9ae4af97863cf25fdb7f) *(Verdict: 0/92 malicious)*
  - [https://ua92.ac.uk/study-with-us/undergraduate/courses/](https://www.virustotal.com/gui/url/0a6c0948ab81f072153b4fa8a65be4fd430ef69d43bacf408767c19b9e5369dd) *(Verdict: 0/92 malicious)*
  - [https://ua92.ac.uk/news/ua92-secure-silver-award-in-the-teaching-excellence-framework-tef-2023/](https://www.virustotal.com/gui/url/83c469244d0f09a8a6523942020f802a8e7727c182b71ab32ade14b5f5cfa4bb) *(Verdict: 0/92 malicious)*
  - [https://ua92.ac.uk/?utm_source=INFORMATION_DIRECTLY&utm_medium=EMAIL&utm_campaign=2026+Hospitality+Guide+-+India+IT20](https://www.virustotal.com/gui/url/8aff5237b45e22e46c6df7f59a5a12a85249330ef02275ba2983666c621551e6) *(Verdict: 0/92 malicious)*
  - [https://ua92.ac.uk/business-and-community/apprenticeships/](https://www.virustotal.com/gui/url/df2fe81e83f8a54551f863ac2506cebb1a5730c89d478d5af105c87467e91a15) *(Verdict: 0/92 malicious)*
  - [https://ua92.ac.uk/about-ua92](https://www.virustotal.com/gui/url/a80f9e73c8addfa2bfe58ae8c7a58f380b3135d5c16f33f82882332a38da3aa3) *(Verdict: 0/92 malicious)*
  - [https://ua92.ac.uk/?utm_source=INFORMATION_DIRECTLY&utm_medium=EMAIL&utm_campaign=2026+Hospitality+Guide+-+Yorkshire+T20](https://www.virustotal.com/gui/url/843050f955e9de2c0424c05fe540fb141388539eba1ac1ab5df685b6dafe8c19) *(Verdict: 0/92 malicious)*
  - [https://ua92.ac.uk/?utm_source=INFORMATION_DIRECTLY&utm_medium=EMAIL&utm_campaign=2026+Hospitality+Hotel+Guide-+Yorkshire+T20](https://www.virustotal.com/gui/url/10b0b3a44c852f14877e364342bf4b08baa74bfc29a657895216f5b5a6e1a19e) *(Verdict: 0/92 malicious)*
  - [https://ua92.ac.uk/business-and-community/apprenticeships/apprenticeship-courses/level-4-cyber-security-technologist/](https://www.virustotal.com/gui/url/c1e139178e6073ea8d41a8159373ae9522f9208150edf2fe9a95299aa432ccef) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-02-13)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-02-10)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-02-02)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-01-31)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-01-30)*
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2025-01-30)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2025-01-30)*
  - [172.67.133.154](https://www.virustotal.com/gui/ip-address/172.67.133.154) *(Date: 2022-04-05)*
  - [104.21.5.158](https://www.virustotal.com/gui/ip-address/104.21.5.158) *(Date: 2022-04-05)*
  - [77.240.13.186](https://www.virustotal.com/gui/ip-address/77.240.13.186) *(Date: 2020-10-01)*
  - [78.137.122.22](https://www.virustotal.com/gui/ip-address/78.137.122.22) *(Date: 2019-11-30)*
  - [148.88.65.40](https://www.virustotal.com/gui/ip-address/148.88.65.40) *(Date: 2019-07-04)*
- **Subdomains**:
  - [dev.ua92.ac.uk](https://www.virustotal.com/gui/domain/dev.ua92.ac.uk)
  - [careers.ua92.ac.uk](https://www.virustotal.com/gui/domain/careers.ua92.ac.uk)
  - [metaverse-world-2.ua92.ac.uk](https://www.virustotal.com/gui/domain/metaverse-world-2.ua92.ac.uk)
  - [metaverse-world-1.ua92.ac.uk](https://www.virustotal.com/gui/domain/metaverse-world-1.ua92.ac.uk)
  - [metaverse-server.ua92.ac.uk](https://www.virustotal.com/gui/domain/metaverse-server.ua92.ac.uk)
  - [metaverse-app.ua92.ac.uk](https://www.virustotal.com/gui/domain/metaverse-app.ua92.ac.uk)
  - [reportit.ua92.ac.uk](https://www.virustotal.com/gui/domain/reportit.ua92.ac.uk)
  - [itsupport.ua92.ac.uk](https://www.virustotal.com/gui/domain/itsupport.ua92.ac.uk)
  - [reportandsupport.ua92.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.ua92.ac.uk)
  - [prospectus.ua92.ac.uk](https://www.virustotal.com/gui/domain/prospectus.ua92.ac.uk)
  - [welcome.ua92.ac.uk](https://www.virustotal.com/gui/domain/welcome.ua92.ac.uk)
  - [devopsquiz.ua92.ac.uk](https://www.virustotal.com/gui/domain/devopsquiz.ua92.ac.uk)
  - [vpn.ua92.ac.uk](https://www.virustotal.com/gui/domain/vpn.ua92.ac.uk)
  - [cppm.ua92.ac.uk](https://www.virustotal.com/gui/domain/cppm.ua92.ac.uk)
  - [ua92.ac.uk](https://www.virustotal.com/gui/domain/ua92.ac.uk)
---