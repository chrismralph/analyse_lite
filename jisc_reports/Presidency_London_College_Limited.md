# GTI Analysis Report
Generated on: 2026-07-31 13:28:11


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the academic domain [presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/presidencylondoncollege.ac.uk) using aggregated Global Threat Intelligence (GTI) data as of July 31, 2026. The evaluation indicates a overall assessment verdict of **UNDETECTED** with **0/91 security vendors** flagging the target domain as malicious. The overall risk severity assigned to this entity is **NONE**.

The telemetry review encompasses associated subdomains, historic IP resolutions spanning from October 2019 to May 2025, and communicated URLs related to the target domain. All evaluated web resources resolve to standard educational course offerings (e.g., electrical installation, nursing, and IT traineeships) with zero security detections across automated scanning engines. While no active malicious campaigns or malicious payloads were identified in the telemetry, standard attack surface management practices are recommended to protect administrative control panels ([cpanel.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.presidencylondoncollege.ac.uk)) and webmail interfaces ([webmail.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.presidencylondoncollege.ac.uk)) against potential credential harvesting or unauthorized exposure.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated threat intelligence dataset, **no Advanced Persistent Threat (APT) groups, threat actors, or active malicious campaigns** have been identified as linked to [presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/presidencylondoncollege.ac.uk) or its historical infrastructure.

The domain exhibits normal characteristics of an educational institution (`.ac.uk` top-level domain) without signatures indicating command-and-control (C2) hosting, waterhole attacks, or malware distribution campaigns. Continuous monitoring remains advised to detect any future domain spoofing or unauthorized subdomain creation.

---

## III. Actionable Summary

### Priority Remediation & Security Controls
1. **Attack Surface Management**: Secure accessible management interfaces, specifically [cpanel.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.presidencylondoncollege.ac.uk), [webmail.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.presidencylondoncollege.ac.uk), and [webdisk.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/webdisk.presidencylondoncollege.ac.uk), using Multi-Factor Authentication (MFA) and IP whitelisting.
2. **Infrastructure Monitoring**: Monitor dynamic IP resolutions and DNS changes across historical hosting providers to prevent domain hijacking or unauthorized sub-domain takeovers.
3. **Email Protocol Enforcement**: Ensure strict SPF, DKIM, and DMARC enforcement for mail services linked to [mail.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.presidencylondoncollege.ac.uk) and [autodiscover.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.presidencylondoncollege.ac.uk) to prevent phishing impersonation.

### Threat Hunting YARA Rule
Although no malicious files were extracted from the dataset, the following threat hunting YARA rule is provided to detect potential phishing lures or malicious documents referencing the institutional infrastructure:

```yara
rule ThreatHunt_PresidencyLondonCollege_Impersonation {
    meta:
        author = "Senior CTI Analyst"
        description = "Detects documents or scripts embedding references to target infrastructure indicators"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $domain = "presidencylondoncollege.ac.uk" ascii wide nocase
        $sub1 = "cpanel.presidencylondoncollege.ac.uk" ascii wide nocase
        $sub2 = "webmail.presidencylondoncollege.ac.uk" ascii wide nocase
        $sub3 = "mail.presidencylondoncollege.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Monitoring Candidates (Infrastructure Indicators)
While currently unflagged by security vendors, the following infrastructure resolutions associated with [presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/presidencylondoncollege.ac.uk) should be kept in network telemetry logs for context:

* **Domains/Subdomains for Monitoring**:
  * [presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/presidencylondoncollege.ac.uk)
  * [www.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/www.presidencylondoncollege.ac.uk)
  * [cpanel.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.presidencylondoncollege.ac.uk)
  * [webmail.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.presidencylondoncollege.ac.uk)
  * [mail.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.presidencylondoncollege.ac.uk)
  * [autodiscover.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.presidencylondoncollege.ac.uk)
  * [cpcalendars.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.presidencylondoncollege.ac.uk)
  * [webdisk.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/webdisk.presidencylondoncollege.ac.uk)

* **Historical IP Address Resolutions**:
  * [46.202.192.142](https://www.virustotal.com/gui/ip-address/46.202.192.142)
  * [147.93.16.235](https://www.virustotal.com/gui/ip-address/147.93.16.235)
  * [93.127.192.50](https://www.virustotal.com/gui/ip-address/93.127.192.50)
  * [141.136.43.202](https://www.virustotal.com/gui/ip-address/141.136.43.202)
  * [172.67.201.167](https://www.virustotal.com/gui/ip-address/172.67.201.167)
  * [104.21.21.253](https://www.virustotal.com/gui/ip-address/104.21.21.253)
  * [153.92.7.208](https://www.virustotal.com/gui/ip-address/153.92.7.208)
  * [192.111.147.210](https://www.virustotal.com/gui/ip-address/192.111.147.210)
  * [95.217.142.125](https://www.virustotal.com/gui/ip-address/95.217.142.125)
  * [172.66.43.140](https://www.virustotal.com/gui/ip-address/172.66.43.140)
  * [172.66.40.116](https://www.virustotal.com/gui/ip-address/172.66.40.116)
  * [172.67.71.137](https://www.virustotal.com/gui/ip-address/172.67.71.137)
  * [104.26.2.214](https://www.virustotal.com/gui/ip-address/104.26.2.214)
  * [104.26.3.214](https://www.virustotal.com/gui/ip-address/104.26.3.214)
  * [192.185.88.152](https://www.virustotal.com/gui/ip-address/192.185.88.152)

---

## IV. Key Threats Identified

No malicious files or malicious payloads were identified in association with [presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/presidencylondoncollege.ac.uk). Below is the breakdown by severity level:

* **Critical Severity**: None identified.
* **High Severity**: None identified.
* **Medium Severity**: None identified.
* **Low Severity**: None identified.

---

## V. Undetected/Benign Observations

All sampled endpoints, subdomains, and associated web URLs present clean vendor verdicts and appear entirely consistent with legitimate academic web administration and curriculum distribution.

### Analyzed Web Endpoints
The following URLs were evaluated in vendor engines and received complete clean verdicts (0 Malicious Detections):
* Root and core pages: [https://presidencylondoncollege.ac.uk/](https://www.virustotal.com/gui/url/f81af7c4cb92efc053b6da9b42bc206095fc0270d84f3847a1f6335a45e53abf) *(0/96)* and [http://www.presidencylondoncollege.ac.uk/](https://www.virustotal.com/gui/url/bbde4a23bf89d27852216b91818c0b7e40bb4aefa74ec051161851d5fad43472) *(0/95)*
* Operational information: [https://presidencylondoncollege.ac.uk/fee-structure/](https://www.virustotal.com/gui/url/149bab9a671fb1facb6d774148a9cb5687bebba85e5da8947d5f1443f34b68ef) *(0/95)* and [https://presidencylondoncollege.ac.uk/training-courses/](https://www.virustotal.com/gui/url/aa92e172bfe6d58fad22ad711acc2b9b8bb345262d1a9ec5e9d29834c789f821) *(0/95)*
* Course specific listings:
  * [https://presidencylondoncollege.ac.uk/nvq-2346-03-level-3-electrotechnical-experienced-worker-qualification-electrical-installation-city-and-guilds/](https://www.virustotal.com/gui/url/4635d9fd971457b809256c1673d159e90d60ed31725d11d3d961685848628f91) *(0/97)*
  * [https://presidencylondoncollege.ac.uk/dental-nursing/](https://www.virustotal.com/gui/url/f3d4fae7ced8757489d9ede2ca4a5c75b1c49bfe8a262945dcfb66456efbf92f) *(0/96)*
  * [https://presidencylondoncollege.ac.uk/level-2-diploma-in-electrical-installation-training-courses-in-london-2365-02-city-and-guilds/](https://www.virustotal.com/gui/url/7f1d834cac3123dbb881f0311fa87aee64252ca75c1e043bcd0fb55c2141b396) *(0/95)*
  * [https://presidencylondoncollege.ac.uk/level-3-phlebotomy-training/](https://www.virustotal.com/gui/url/37f00326839f8d9f96dcbb3366a5138dca80dc7ec9c6123d48c3e492a60b40cf) *(0/94)*
  * [https://presidencylondoncollege.ac.uk/city-guilds-2391-52-inspection-testing-course-3/](https://www.virustotal.com/gui/url/d4187962a24e66b2c66b32729274f9a630c7e01905cf9880ace3b4adf866f965) *(0/95)*
  * [https://presidencylondoncollege.ac.uk/city-guilds-level-2-diploma-in-electrical-installations/](https://www.virustotal.com/gui/url/2e6e18cccc9c47503eba27e30ffc2f640d43c34c5a4bf78444ff6c3bf6078530) *(0/95)*
  * [https://presidencylondoncollege.ac.uk/traineeship-in-information-technology/](https://www.virustotal.com/gui/url/372a63b03ea9354241aa55210b095f43a28e96b93180ad4f54c15c581be10975) *(0/93)*
  * [https://presidencylondoncollege.ac.uk/city-and-guilds-2377-77-pat-testing-training-courses-in-london/](https://www.virustotal.com/gui/url/8c24684891e7bfc5a9ef838e8ae9bd23533344d06dcbe294aecbed87b7ffd6c9) *(0/91)*
  * [https://presidencylondoncollege.ac.uk/level-3-diploma-in-nvq-electrical-course-2357-44-city-and-guilds/](https://www.virustotal.com/gui/url/2e61bb66e9b4f436902be65cf7b8671d74b242767d2d2c488474b663c8b2ad70) *(0/90)*
  * [https://presidencylondoncollege.ac.uk/pat-testing-courses-in-london/](https://www.virustotal.com/gui/url/34e33e084b68537d9b10d5550a12106c295d452890e41942de73bc4ce5e1b718) *(0/91)*
  * [https://presidencylondoncollege.ac.uk/city-guilds-2391-52-inspection-testing-course/](https://www.virustotal.com/gui/url/9dd4760ccabe84a81a72dba3232f7208e036e0082df59a7985ec515149368b33) *(0/93)*

### Operational Infrastructure Findings
The target infrastructure uses cPanel administration and standard mail services. DNS resolution history reveals transitions across web hosting and Content Delivery Network (CDN) providers such as Cloudflare (e.g., [172.67.201.167](https://www.virustotal.com/gui/ip-address/172.67.201.167), [104.21.21.253](https://www.virustotal.com/gui/ip-address/104.21.21.253), [172.66.43.140](https://www.virustotal.com/gui/ip-address/172.66.43.140)), alongside dedicated hosting IPs such as [46.202.192.142](https://www.virustotal.com/gui/ip-address/46.202.192.142) (May 2025) and [147.93.16.235](https://www.virustotal.com/gui/ip-address/147.93.16.235) (January 2025). No anomalous infrastructure pivots or suspicious dynamic DNS linkages were identified.

---

## Target (DOMAIN): [presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/presidencylondoncollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://presidencylondoncollege.ac.uk/fee-structure/](https://www.virustotal.com/gui/url/149bab9a671fb1facb6d774148a9cb5687bebba85e5da8947d5f1443f34b68ef) *(Verdict: 0/95 malicious)*
  - [http://www.presidencylondoncollege.ac.uk/](https://www.virustotal.com/gui/url/bbde4a23bf89d27852216b91818c0b7e40bb4aefa74ec051161851d5fad43472) *(Verdict: 0/95 malicious)*
  - [https://presidencylondoncollege.ac.uk/nvq-2346-03-level-3-electrotechnical-experienced-worker-qualification-electrical-installation-city-and-guilds/](https://www.virustotal.com/gui/url/4635d9fd971457b809256c1673d159e90d60ed31725d11d3d961685848628f91) *(Verdict: 0/97 malicious)*
  - [https://presidencylondoncollege.ac.uk/dental-nursing/](https://www.virustotal.com/gui/url/f3d4fae7ced8757489d9ede2ca4a5c75b1c49bfe8a262945dcfb66456efbf92f) *(Verdict: 0/96 malicious)*
  - [https://presidencylondoncollege.ac.uk/level-2-diploma-in-electrical-installation-training-courses-in-london-2365-02-city-and-guilds/](https://www.virustotal.com/gui/url/7f1d834cac3123dbb881f0311fa87aee64252ca75c1e043bcd0fb55c2141b396) *(Verdict: 0/95 malicious)*
  - [https://presidencylondoncollege.ac.uk/](https://www.virustotal.com/gui/url/f81af7c4cb92efc053b6da9b42bc206095fc0270d84f3847a1f6335a45e53abf) *(Verdict: 0/96 malicious)*
  - [https://presidencylondoncollege.ac.uk/level-3-phlebotomy-training/](https://www.virustotal.com/gui/url/37f00326839f8d9f96dcbb3366a5138dca80dc7ec9c6123d48c3e492a60b40cf) *(Verdict: 0/94 malicious)*
  - [https://presidencylondoncollege.ac.uk/city-guilds-2391-52-inspection-testing-course-3/](https://www.virustotal.com/gui/url/d4187962a24e66b2c66b32729274f9a630c7e01905cf9880ace3b4adf866f965) *(Verdict: 0/95 malicious)*
  - [https://presidencylondoncollege.ac.uk/city-guilds-level-2-diploma-in-electrical-installations/](https://www.virustotal.com/gui/url/2e6e18cccc9c47503eba27e30ffc2f640d43c34c5a4bf78444ff6c3bf6078530) *(Verdict: 0/95 malicious)*
  - [https://presidencylondoncollege.ac.uk/traineeship-in-information-technology/](https://www.virustotal.com/gui/url/372a63b03ea9354241aa55210b095f43a28e96b93180ad4f54c15c581be10975) *(Verdict: 0/93 malicious)*
  - [https://presidencylondoncollege.ac.uk/city-and-guilds-2377-77-pat-testing-training-courses-in-london/](https://www.virustotal.com/gui/url/8c24684891e7bfc5a9ef838e8ae9bd23533344d06dcbe294aecbed87b7ffd6c9) *(Verdict: 0/91 malicious)*
  - [https://presidencylondoncollege.ac.uk/level-3-diploma-in-nvq-electrical-course-2357-44-city-and-guilds/](https://www.virustotal.com/gui/url/2e61bb66e9b4f436902be65cf7b8671d74b242767d2d2c488474b663c8b2ad70) *(Verdict: 0/90 malicious)*
  - [https://presidencylondoncollege.ac.uk/pat-testing-courses-in-london/](https://www.virustotal.com/gui/url/34e33e084b68537d9b10d5550a12106c295d452890e41942de73bc4ce5e1b718) *(Verdict: 0/91 malicious)*
  - [https://presidencylondoncollege.ac.uk/training-courses/](https://www.virustotal.com/gui/url/aa92e172bfe6d58fad22ad711acc2b9b8bb345262d1a9ec5e9d29834c789f821) *(Verdict: 0/95 malicious)*
  - [https://presidencylondoncollege.ac.uk/city-guilds-2391-52-inspection-testing-course/](https://www.virustotal.com/gui/url/9dd4760ccabe84a81a72dba3232f7208e036e0082df59a7985ec515149368b33) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [46.202.192.142](https://www.virustotal.com/gui/ip-address/46.202.192.142) *(Date: 2025-05-01)*
  - [147.93.16.235](https://www.virustotal.com/gui/ip-address/147.93.16.235) *(Date: 2025-01-23)*
  - [93.127.192.50](https://www.virustotal.com/gui/ip-address/93.127.192.50) *(Date: 2024-06-25)*
  - [141.136.43.202](https://www.virustotal.com/gui/ip-address/141.136.43.202) *(Date: 2023-08-02)*
  - [172.67.201.167](https://www.virustotal.com/gui/ip-address/172.67.201.167) *(Date: 2022-12-11)*
  - [104.21.21.253](https://www.virustotal.com/gui/ip-address/104.21.21.253) *(Date: 2022-12-11)*
  - [153.92.7.208](https://www.virustotal.com/gui/ip-address/153.92.7.208) *(Date: 2022-05-26)*
  - [192.111.147.210](https://www.virustotal.com/gui/ip-address/192.111.147.210) *(Date: 2022-05-02)*
  - [95.217.142.125](https://www.virustotal.com/gui/ip-address/95.217.142.125) *(Date: 2022-03-02)*
  - [172.66.43.140](https://www.virustotal.com/gui/ip-address/172.66.43.140) *(Date: 2021-10-20)*
  - [172.66.40.116](https://www.virustotal.com/gui/ip-address/172.66.40.116) *(Date: 2021-10-20)*
  - [172.67.71.137](https://www.virustotal.com/gui/ip-address/172.67.71.137) *(Date: 2021-10-12)*
  - [104.26.2.214](https://www.virustotal.com/gui/ip-address/104.26.2.214) *(Date: 2021-10-12)*
  - [104.26.3.214](https://www.virustotal.com/gui/ip-address/104.26.3.214) *(Date: 2021-10-12)*
  - [192.185.88.152](https://www.virustotal.com/gui/ip-address/192.185.88.152) *(Date: 2019-10-15)*
- **Subdomains**:
  - [presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/presidencylondoncollege.ac.uk)
  - [cpanel.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.presidencylondoncollege.ac.uk)
  - [autodiscover.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.presidencylondoncollege.ac.uk)
  - [cpcalendars.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.presidencylondoncollege.ac.uk)
  - [webmail.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.presidencylondoncollege.ac.uk)
  - [www.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/www.presidencylondoncollege.ac.uk)
  - [mail.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.presidencylondoncollege.ac.uk)
  - [webdisk.presidencylondoncollege.ac.uk](https://www.virustotal.com/gui/domain/webdisk.presidencylondoncollege.ac.uk)
---