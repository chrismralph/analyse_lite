# GTI Analysis Report
Generated on: 2026-07-31 13:16:03


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Assessment of London Higher Academic Web Infrastructure

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence analysis of nine primary academic web infrastructure targets associated with London Higher Education initiatives in the United Kingdom. The assessment relies on telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI) as of **July 31, 2026**.

### Key Findings & Trends
1. **Infrastructure Health & Verdicts**: Across all nine evaluated primary domains—including [accessheonline.ac.uk](https://www.virustotal.com/gui/domain/accessheonline.ac.uk), [creativeldn.ac.uk](https://www.virustotal.com/gui/domain/creativeldn.ac.uk), [londonhealthhe.ac.uk](https://www.virustotal.com/gui/domain/londonhealthhe.ac.uk), [londonhigher.ac.uk](https://www.virustotal.com/gui/domain/londonhigher.ac.uk), [londonmedicine.ac.uk](https://www.virustotal.com/gui/domain/londonmedicine.ac.uk), [londonp4p.ac.uk](https://www.virustotal.com/gui/domain/londonp4p.ac.uk), [podium.ac.uk](https://www.virustotal.com/gui/domain/podium.ac.uk), [studylondon.ac.uk](https://www.virustotal.com/gui/domain/studylondon.ac.uk), and [universitiesinlondon.ac.uk](https://www.virustotal.com/gui/domain/universitiesinlondon.ac.uk)—**0 out of 91 security vendors** flagged any component as malicious. The global assessment verdict is **UNDETECTED**, resulting in an overall severity score of **NONE**.
2. **Associated Subdomains and Web Endpoints**: Intelligence queries resolved dozens of subdomains and associated URLs (e.g., WordPress media upload PDFs, portal logins, and API endpoints). Vendor detection across all queried URLs ranged consistently between `0/71` and `0/98` malicious detections, indicating clean hosting practices and low risk of compromised web assets or malicious payload delivery.
3. **Infrastructure & Hosting Architecture**: Historical and active DNS resolutions demonstrate reliance on established cloud service providers and content delivery networks (CDNs), including Cloudflare IPs ([104.21.40.254](https://www.virustotal.com/gui/ip-address/104.21.40.254), [172.67.141.14](https://www.virustotal.com/gui/ip-address/172.67.141.14)), Google Cloud infrastructure ([35.189.95.176](https://www.virustotal.com/gui/ip-address/35.189.95.176)), Microsoft Azure / Office 365 services ([13.107.226.41](https://www.virustotal.com/gui/ip-address/13.107.226.41), [40.90.64.228](https://www.virustotal.com/gui/ip-address/40.90.64.228)), and standard UK hosting providers (e.g., [85.92.70.85](https://www.virustotal.com/gui/ip-address/85.92.70.85), [5.134.11.12](https://www.virustotal.com/gui/ip-address/5.134.11.12), [62.182.20.45](https://www.virustotal.com/gui/ip-address/62.182.20.45)).
4. **Strategic Risk Profile**: Higher education domains (`.ac.uk`) represent high-value targets for credential harvesting, spear-phishing, and OAuth consent-grant abuse. While no malicious activity was observed in this dataset, proactive exposure management is essential for sensitive endpoints like [login.studylondon.ac.uk](https://www.virustotal.com/gui/domain/login.studylondon.ac.uk), [wellbeingconnectapi.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/wellbeingconnectapi.londonhigher.ac.uk), and [staging.creativeldn.ac.uk](https://www.virustotal.com/gui/domain/staging.creativeldn.ac.uk).

---

## II. Threat Actors and Campaigns

### Deep Threat Actor & Campaign Analysis
Current dataset telemetry yields **no evidence of known Threat Actor attribution or active malicious Campaigns** associated with the subject infrastructure. 

* **Attribution Status**: Unattributed / Zero Active Campaign Indicators.
* **Geopolitical & Sector Vulnerability Context**: Although no threat actor (e.g., APT28, Cobalt Strike operators, or threat groups targeting academia) was identified in the analyzed dataset, higher education institutions frequently face targeting by advanced persistent threat (APT) groups for intellectual property theft and student/staff credential theft.
* **Malicious File Linkages**: There are no active malicious binaries, malicious macros, web shells, or C2 implant configurations mapped to any of the domains, subdomains, or IP addresses evaluated.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Management (ASM)**: Restrict public visibility of pre-production and administrative endpoints such as [staging.creativeldn.ac.uk](https://www.virustotal.com/gui/domain/staging.creativeldn.ac.uk) and [test.studylondon.ac.uk](https://www.virustotal.com/gui/domain/test.studylondon.ac.uk) behind Web Application Firewalls (WAF) or Zero Trust Network Access (ZTNA) policies.
2. **Subdomain Hijacking & DNS Hygiene**: Perform routine DNS audits on legacy CNAME and A record pointers (e.g., legacy IPs such as [78.136.29.121](https://www.virustotal.com/gui/ip-address/78.136.29.121) or [31.222.175.205](https://www.virustotal.com/gui/ip-address/31.222.175.205)) to prevent dangling DNS entries and potential subdomain takeover attacks.
3. **API & Authentication Endpoint Hardening**: Ensure strict rate limiting, multi-factor authentication (MFA), and modern TLS policies on endpoints such as [login.studylondon.ac.uk](https://www.virustotal.com/gui/domain/login.studylondon.ac.uk) and [wellbeingconnectapi.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/wellbeingconnectapi.londonhigher.ac.uk).

### YARA Detection Syntax
While no malicious binaries were present in the source telemetry, defensive teams should deploy proactive hunting rules to monitor weaponized PDF documents hosted on or impersonating academic web servers.

```yara
rule Hunt_Academic_PDF_Weaponization {
    meta:
        description = "Detects suspicious PDF files containing embedded JavaScript, launch actions, or URI redirects targeting academic domains"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_header = { 25 50 44 46 2D }
        $js1 = "/JavaScript" ascii wide nocase
        $js2 = "/JS" ascii wide nocase
        $launch = "/Launch" ascii wide nocase
        $openaction = "/OpenAction" ascii wide nocase
        $uri = "/URI" ascii wide nocase
    condition:
        $pdf_header at 0 and
        ($openaction or $launch) and
        (any of ($js*)) and
        $uri
}
```

### Network Blocklist Candidates
* **Malicious IPs**: None currently identified. All resolved IPs appear to belong to legitimate hosting providers, Cloudflare, Google Cloud, and Microsoft Azure infrastructure.
* **Malicious Domains**: None currently identified. All domains evaluated are legitimate educational sites.

---

## IV. Key Threats Identified

A breakdown of threat severity across all target assets evaluated during this threat analysis cycle:

| Severity Level | Threat Description | Affected Asset / Hash | Status / Vendor Detection |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None Identified | N/A | Clean (0 Security Vendor Flags) |
| **HIGH** | None Identified | N/A | Clean (0 Security Vendor Flags) |
| **MEDIUM** | Potential Staging/Dev Exposure | [staging.creativeldn.ac.uk](https://www.virustotal.com/gui/domain/staging.creativeldn.ac.uk), [test.studylondon.ac.uk](https://www.virustotal.com/gui/domain/test.studylondon.ac.uk) | Informational / Operational Risk |
| **LOW / INFO** | Unencrypted HTTP Endpoints | [http://accessheonline.ac.uk/](https://www.virustotal.com/gui/url/71bb0fcffa770f93a5b907db8fe4da6e4bb51f87c47d6b7a344c9378b9a6abf7), [http://creativeldn.ac.uk/](https://www.virustotal.com/gui/url/5ff66d5ed0b5be668ad7218bb9a10b3e4a0106c048d33c8228a3e6d83508d887), [http://londonhigher.ac.uk/](https://www.virustotal.com/gui/url/6f8857b04fc630bab8a45ff41d08da1592688556016e1a03ea055d80dcc7f94b), [http://londonmedicine.ac.uk/](https://www.virustotal.com/gui/url/f051db8115794a73770101404a606f81dc867771d734c168bc94fe86dbecf83d), [http://podium.ac.uk/](https://www.virustotal.com/gui/url/934f4756a86c1610abc2dd780dbb600d80fe1852ee08b1b5d7a5f312720a30f5), [http://studylondon.ac.uk/](https://www.virustotal.com/gui/url/2973d0b86deae72f8e69d65da0abdb819744c4fd3c6285e62069df657653e196) | Low / Clean (0/91-0/98 Flags) |

### Detailed Analysis of Subdomain Exposure Risks
While vendor detection remains at `0/91`, pre-production subdomains like [staging.creativeldn.ac.uk](https://www.virustotal.com/gui/domain/staging.creativeldn.ac.uk) and [test.studylondon.ac.uk](https://www.virustotal.com/gui/domain/test.studylondon.ac.uk) pose operational risk if left unauthenticated or indexable by web crawlers, as non-production environments frequently suffer from weaker patch management and configuration controls.

---

## V. Undetected/Benign Observations

All assets evaluated within the GTI telemetry report are benign legitimate sites supporting higher education initiatives, university admissions, regional strategy reports, and health education networks in London.

### Evaluated Domains & Subdomains
* **[accessheonline.ac.uk](https://www.virustotal.com/gui/domain/accessheonline.ac.uk)**: Undetected (0/91).
  * Associated subdomains: [mail.accessheonline.ac.uk](https://www.virustotal.com/gui/domain/mail.accessheonline.ac.uk), [www.accessheonline.ac.uk](https://www.virustotal.com/gui/domain/www.accessheonline.ac.uk).
  * Communicating URLs: [https://www.accessheonline.ac.uk/](https://www.virustotal.com/gui/url/f202d36543fb84a5ba32af089a1465d9d3b28619c4f871ce6471d818d9f2d468) (0/97), [http://accessheonline.ac.uk/](https://www.virustotal.com/gui/url/71bb0fcffa770f93a5b907db8fe4da6e4bb51f87c47d6b7a344c9378b9a6abf7) (0/98).
  * Historical IPs: [85.92.70.85](https://www.virustotal.com/gui/ip-address/85.92.70.85), [5.134.11.12](https://www.virustotal.com/gui/ip-address/5.134.11.12).
* **[creativeldn.ac.uk](https://www.virustotal.com/gui/domain/creativeldn.ac.uk)**: Undetected (0/91).
  * Associated subdomains: [staging.creativeldn.ac.uk](https://www.virustotal.com/gui/domain/staging.creativeldn.ac.uk), [www.creativeldn.ac.uk](https://www.virustotal.com/gui/domain/www.creativeldn.ac.uk).
  * Communicating URLs: [http://creativeldn.ac.uk/](https://www.virustotal.com/gui/url/5ff66d5ed0b5be668ad7218bb9a10b3e4a0106c048d33c8228a3e6d83508d887) (0/91).
  * Resolved IPs: [104.21.40.254](https://www.virustotal.com/gui/ip-address/104.21.40.254), [172.67.141.14](https://www.virustotal.com/gui/ip-address/172.67.141.14), [85.92.70.85](https://www.virustotal.com/gui/ip-address/85.92.70.85).
* **[londonhealthhe.ac.uk](https://www.virustotal.com/gui/domain/londonhealthhe.ac.uk)**: Undetected (0/91).
  * Associated subdomains: [www.londonhealthhe.ac.uk](https://www.virustotal.com/gui/domain/www.londonhealthhe.ac.uk).
  * Resolved IPs: [35.189.95.176](https://www.virustotal.com/gui/ip-address/35.189.95.176).
* **[londonhigher.ac.uk](https://www.virustotal.com/gui/domain/londonhigher.ac.uk)**: Undetected (0/91).
  * Associated subdomains: [londonhigher.ac.uk](https://www.virustotal.com/gui/domain/londonhigher.ac.uk), [wellbeingconnectapi.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/wellbeingconnectapi.londonhigher.ac.uk), [sip.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/sip.londonhigher.ac.uk), [wellbeingconnect.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/wellbeingconnect.londonhigher.ac.uk), [lyncdiscover.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.londonhigher.ac.uk), [www.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/www.londonhigher.ac.uk).
  * Evaluated PDF Documents & Web Resources (All 0/91 to 0/97):
    * [https://londonhigher.ac.uk/wp-content/uploads/2023/06/Powering-London_FINAL_160623.pdf](https://www.virustotal.com/gui/url/509a8222fdacdf70a6bac46612c11c3dbcc7f01519ce2488fbf31aeda2af42aa)
    * [https://londonhigher.ac.uk/wp-content/uploads/2024/06/EMBARGOED-Opportunity-Cost.pdf](https://www.virustotal.com/gui/url/4cfbf98ffb1c736da48cf7648caa7106057df84c0aba824151b6da476f29734a)
    * [https://londonhigher.ac.uk/wp-content/uploads/2022/10/International-Education-Strategy-for-London-FINAL.pdf](https://www.virustotal.com/gui/url/259375d34733f41e72cc44c3458bcb7fd0022084df1fc2b4e57e80869c538150)
    * [https://londonhigher.ac.uk/resource/accesshe-report-2026/](https://www.virustotal.com/gui/url/717617eb1962732e67a107a9cff3705ac5042a7b781e1d17c0bb7b6de6b83336)
    * [https://londonhigher.ac.uk/initiative/global-majority-mentoring-programme-2025-26/&gt](https://www.virustotal.com/gui/url/48b85a347b7b7e3aeb3d56cfe2704b4fb8c72ae55dcd6a62ccb9d11ab212d50d)
    * [https://londonhigher.ac.uk/londons-universities-and-businesses-should-work-together-better-says-new-report/](https://www.virustotal.com/gui/url/8438d1c11a715e45c6da8f33d649ebfda574dd395cd14c5018b6a3dfef1b1035)
    * [https://londonhigher.ac.uk/bsu-london-university-centre-joins-london-higher/](https://www.virustotal.com/gui/url/a6805abe0ada63b3f102cd7c3875505821268aad7cecafac3081e78a2f5aa761)
    * [https://londonhigher.ac.uk/london-higher-relaunches-study-london-campaign-to-boost-the-uks-international-competitiveness/](https://www.virustotal.com/gui/url/e7fddb3ae099c6b8668a06fb8485a8c0844024038b6ef64c8d8cc738794fb027)
    * [https://londonhigher.ac.uk/london-students-most-satisfied-with-student-experience-out-of-all-english-regions/](https://www.virustotal.com/gui/url/e136e34e312bd07e1fbe622fdd641936ef76776687bb2c3b67feab4a9ecf6807)
    * [https://londonhigher.ac.uk/london-higher-responds-to-the-sutton-trusts-pre-election-briefing-on-student-maintenance/](https://www.virustotal.com/gui/url/9cb114649714059c6f96d74f2eba62b120e94593d9b7adad43935b9f6b818df6)
    * [https://londonhigher.ac.uk/blog/the-whatuni-student-choice-awards-taking-a-first-look-in-to-the-2024-results-for-london-institutions/](https://www.virustotal.com/gui/url/6b365f228ae054cf8580666843e0bd03170622ed6e6b1850d79ea971a3892064)
    * [https://londonhigher.ac.uk/team/dr-diana-beech/](https://www.virustotal.com/gui/url/9091b78229d5ab7fee947fad64703d982175001dac499c739cb32c1d62fe5fb4)
    * [https://londonhigher.ac.uk/about/jobs/](https://www.virustotal.com/gui/url/5c0dde24b93f7915ac4411fbb57a58d5ed26b1f4061d04d5b49641724ca1f259)
    * [https://londonhigher.ac.uk/](https://www.virustotal.com/gui/url/54425cbaeaed138bf40aeae5588afc8251242f54ada8744152e573b1ba8bbb69)
    * [http://londonhigher.ac.uk/](https://www.virustotal.com/gui/url/6f8857b04fc630bab8a45ff41d08da1592688556016e1a03ea055d80dcc7f94b)
  * Resolved IPs: [62.182.20.45](https://www.virustotal.com/gui/ip-address/62.182.20.45), [5.134.11.12](https://www.virustotal.com/gui/ip-address/5.134.11.12).
* **[londonmedicine.ac.uk](https://www.virustotal.com/gui/domain/londonmedicine.ac.uk)**: Undetected (0/91).
  * Associated subdomains: [sip.londonmedicine.ac.uk](https://www.virustotal.com/gui/domain/sip.londonmedicine.ac.uk), [www.londonmedicine.ac.uk](https://www.virustotal.com/gui/domain/www.londonmedicine.ac.uk).
  * Communicating URLs: [http://londonmedicine.ac.uk/](https://www.virustotal.com/gui/url/f051db8115794a73770101404a606f81dc867771d734c168bc94fe86dbecf83d) (0/71).
  * Resolved IPs: [35.189.95.176](https://www.virustotal.com/gui/ip-address/35.189.95.176), [78.136.29.121](https://www.virustotal.com/gui/ip-address/78.136.29.121).
* **[londonp4p.ac.uk](https://www.virustotal.com/gui/domain/londonp4p.ac.uk)**: Undetected (0/91).
* **[podium.ac.uk](https://www.virustotal.com/gui/domain/podium.ac.uk)**: Undetected (0/91).
  * Associated subdomains: [podium.ac.uk](https://www.virustotal.com/gui/domain/podium.ac.uk), [mail.podium.ac.uk](https://www.virustotal.com/gui/domain/mail.podium.ac.uk), [ns.podium.ac.uk](https://www.virustotal.com/gui/domain/ns.podium.ac.uk), [www.podium.ac.uk](https://www.virustotal.com/gui/domain/www.podium.ac.uk).
  * Communicating URLs: [https://podium.ac.uk/](https://www.virustotal.com/gui/url/47d740179c57a79d096ef587ad1fd34c182b9cc7039967f473befabde04d5fc7) (0/92), [http://podium.ac.uk/](https://www.virustotal.com/gui/url/934f4756a86c1610abc2dd780dbb600d80fe1852ee08b1b5d7a5f312720a30f5) (0/92).
  * Resolved IPs: [92.48.74.33](https://www.virustotal.com/gui/ip-address/92.48.74.33).
* **[studylondon.ac.uk](https://www.virustotal.com/gui/domain/studylondon.ac.uk)**: Undetected (0/91).
  * Associated subdomains: [www-sc.studylondon.ac.uk](https://www.virustotal.com/gui/domain/www-sc.studylondon.ac.uk), [enterpriseenrollment.studylondon.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.studylondon.ac.uk), [test.studylondon.ac.uk](https://www.virustotal.com/gui/domain/test.studylondon.ac.uk), [login.studylondon.ac.uk](https://www.virustotal.com/gui/domain/login.studylondon.ac.uk), [afd.studylondon.ac.uk](https://www.virustotal.com/gui/domain/afd.studylondon.ac.uk), [blog.studylondon.ac.uk](https://www.virustotal.com/gui/domain/blog.studylondon.ac.uk), [studylondon.ac.uk](https://www.virustotal.com/gui/domain/studylondon.ac.uk), [www.studylondon.ac.uk](https://www.virustotal.com/gui/domain/www.studylondon.ac.uk).
  * Associated URLs (All 0/92 to 0/98):
    * [http://studylondon.ac.uk/](https://www.virustotal.com/gui/url/2973d0b86deae72f8e69d65da0abdb819744c4fd3c6285e62069df657653e196)
    * [https://studylondon.ac.uk/](https://www.virustotal.com/gui/url/d69b9f061ccbc43c8f2f5f73be00bc2173df297d37dcba15b3c9ee221fa7f33b)
    * [https://studylondon.ac.uk/home/universities/brunel-university-london/](https://www.virustotal.com/gui/url/a06ca1d3b8912f27e44ee009bed59b981af410930a797b758f6cccb9410971b2)
    * [https://studylondon.ac.uk/home/universities/london-contemporary-dance/](https://www.virustotal.com/gui/url/fb2a31add4070581a9d23c0440b976da5304bafd6c4e24b88286d61a22009ac2)
    * [https://studylondon.ac.uk/home/universities/university-of-greenwich/](https://www.virustotal.com/gui/url/eb3b625780326c134f0a1507931b08c54924e943d28af179575d14b0989d831b)
    * [https://studylondon.ac.uk/home/universities/rose-bruford-college/](https://www.virustotal.com/gui/url/25363244b86c641fc108575ebb294a5657973ce931d9ef8c8580dc77802e7b95)
    * [https://studylondon.ac.uk/home/universities/royal-veterinary-college/](https://www.virustotal.com/gui/url/4f4e08a81419fc017c7f298b5840bb1526e7b82417f596b9502eef4d1b85dd5d)
    * [https://studylondon.ac.uk/home/universities/trinity-laban-conservatoire-of-music-and-dance/](https://www.virustotal.com/gui/url/19f8eb63fe0ccfc079c5688caeea6cc4d6a0c1971da4376bc312c4fa55515eca)
  * Resolved IPs: [83.136.66.233](https://www.virustotal.com/gui/ip-address/83.136.66.233), [83.136.67.233](https://www.virustotal.com/gui/ip-address/83.136.67.233), [13.107.226.41](https://www.virustotal.com/gui/ip-address/13.107.226.41), [13.107.253.41](https://www.virustotal.com/gui/ip-address/13.107.253.41), [13.105.221.20](https://www.virustotal.com/gui/ip-address/13.105.221.20), [13.105.221.2](https://www.virustotal.com/gui/ip-address/13.105.221.2), [13.105.221.21](https://www.virustotal.com/gui/ip-address/13.105.221.21), [40.90.64.228](https://www.virustotal.com/gui/ip-address/40.90.64.228), [40.90.64.61](https://www.virustotal.com/gui/ip-address/40.90.64.61), [104.212.68.145](https://www.virustotal.com/gui/ip-address/104.212.68.145), [104.212.68.127](https://www.virustotal.com/gui/ip-address/104.212.68.127), [13.107.238.40](https://www.virustotal.com/gui/ip-address/13.107.238.40), [13.107.246.67](https://www.virustotal.com/gui/ip-address/13.107.246.67), [13.107.213.40](https://www.virustotal.com/gui/ip-address/13.107.213.40), [13.107.246.40](https://www.virustotal.com/gui/ip-address/13.107.246.40).
* **[universitiesinlondon.ac.uk](https://www.virustotal.com/gui/domain/universitiesinlondon.ac.uk)**: Undetected (0/91).
  * Resolved IPs: [31.222.175.205](https://www.virustotal.com/gui/ip-address/31.222.175.205).

### Conclusion
The target web ecosystem maintains a **clean security posture** with no current malicious indicators. Continuing to apply standard web security hygiene, enforcing automated DNS tracking, and enforcing HTTPS across all HTTP endpoints will ensure this infrastructure remains resilient against emerging threat activity.

---

## Target (DOMAIN): [accessheonline.ac.uk](https://www.virustotal.com/gui/domain/accessheonline.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.accessheonline.ac.uk/](https://www.virustotal.com/gui/url/f202d36543fb84a5ba32af089a1465d9d3b28619c4f871ce6471d818d9f2d468) *(Verdict: 0/97 malicious)*
  - [http://accessheonline.ac.uk/](https://www.virustotal.com/gui/url/71bb0fcffa770f93a5b907db8fe4da6e4bb51f87c47d6b7a344c9378b9a6abf7) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.70.85](https://www.virustotal.com/gui/ip-address/85.92.70.85) *(Date: 2020-09-07)*
  - [5.134.11.12](https://www.virustotal.com/gui/ip-address/5.134.11.12) *(Date: 2019-08-28)*
- **Subdomains**:
  - [mail.accessheonline.ac.uk](https://www.virustotal.com/gui/domain/mail.accessheonline.ac.uk)
  - [www.accessheonline.ac.uk](https://www.virustotal.com/gui/domain/www.accessheonline.ac.uk)
---
## Target (DOMAIN): [creativeldn.ac.uk](https://www.virustotal.com/gui/domain/creativeldn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://creativeldn.ac.uk/](https://www.virustotal.com/gui/url/5ff66d5ed0b5be668ad7218bb9a10b3e4a0106c048d33c8228a3e6d83508d887) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.40.254](https://www.virustotal.com/gui/ip-address/104.21.40.254) *(Date: 2026-05-21)*
  - [172.67.141.14](https://www.virustotal.com/gui/ip-address/172.67.141.14) *(Date: 2026-03-23)*
  - [85.92.70.85](https://www.virustotal.com/gui/ip-address/85.92.70.85) *(Date: 2023-12-21)*
- **Subdomains**:
  - [staging.creativeldn.ac.uk](https://www.virustotal.com/gui/domain/staging.creativeldn.ac.uk)
  - [www.creativeldn.ac.uk](https://www.virustotal.com/gui/domain/www.creativeldn.ac.uk)
---
## Target (DOMAIN): [londonhealthhe.ac.uk](https://www.virustotal.com/gui/domain/londonhealthhe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [35.189.95.176](https://www.virustotal.com/gui/ip-address/35.189.95.176) *(Date: 2020-04-14)*
- **Subdomains**:
  - [www.londonhealthhe.ac.uk](https://www.virustotal.com/gui/domain/www.londonhealthhe.ac.uk)
---
## Target (DOMAIN): [londonhigher.ac.uk](https://www.virustotal.com/gui/domain/londonhigher.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://londonhigher.ac.uk/](https://www.virustotal.com/gui/url/6f8857b04fc630bab8a45ff41d08da1592688556016e1a03ea055d80dcc7f94b) *(Verdict: 0/92 malicious)*
  - [https://londonhigher.ac.uk/wp-content/uploads/2023/06/Powering-London_FINAL_160623.pdf](https://www.virustotal.com/gui/url/509a8222fdacdf70a6bac46612c11c3dbcc7f01519ce2488fbf31aeda2af42aa) *(Verdict: 0/92 malicious)*
  - [https://londonhigher.ac.uk/](https://www.virustotal.com/gui/url/54425cbaeaed138bf40aeae5588afc8251242f54ada8744152e573b1ba8bbb69) *(Verdict: 0/92 malicious)*
  - [https://londonhigher.ac.uk/resource/accesshe-report-2026/](https://www.virustotal.com/gui/url/717617eb1962732e67a107a9cff3705ac5042a7b781e1d17c0bb7b6de6b83336) *(Verdict: 0/94 malicious)*
  - [https://londonhigher.ac.uk/initiative/global-majority-mentoring-programme-2025-26/&gt](https://www.virustotal.com/gui/url/48b85a347b7b7e3aeb3d56cfe2704b4fb8c72ae55dcd6a62ccb9d11ab212d50d) *(Verdict: 0/97 malicious)*
  - [https://londonhigher.ac.uk/londons-universities-and-businesses-should-work-together-better-says-new-report/](https://www.virustotal.com/gui/url/8438d1c11a715e45c6da8f33d649ebfda574dd395cd14c5018b6a3dfef1b1035) *(Verdict: 0/97 malicious)*
  - [https://londonhigher.ac.uk/wp-content/uploads/2024/06/EMBARGOED-Opportunity-Cost.pdf](https://www.virustotal.com/gui/url/4cfbf98ffb1c736da48cf7648caa7106057df84c0aba824151b6da476f29734a) *(Verdict: 0/96 malicious)*
  - [https://londonhigher.ac.uk/wp-content/uploads/2022/10/International-Education-Strategy-for-London-FINAL.pdf](https://www.virustotal.com/gui/url/259375d34733f41e72cc44c3458bcb7fd0022084df1fc2b4e57e80869c538150) *(Verdict: 0/96 malicious)*
  - [https://londonhigher.ac.uk/bsu-london-university-centre-joins-london-higher/](https://www.virustotal.com/gui/url/a6805abe0ada63b3f102cd7c3875505821268aad7cecafac3081e78a2f5aa761) *(Verdict: 0/96 malicious)*
  - [https://londonhigher.ac.uk/london-higher-relaunches-study-london-campaign-to-boost-the-uks-international-competitiveness/](https://www.virustotal.com/gui/url/e7fddb3ae099c6b8668a06fb8485a8c0844024038b6ef64c8d8cc738794fb027) *(Verdict: 0/95 malicious)*
  - [https://londonhigher.ac.uk/london-students-most-satisfied-with-student-experience-out-of-all-english-regions/](https://www.virustotal.com/gui/url/e136e34e312bd07e1fbe622fdd641936ef76776687bb2c3b67feab4a9ecf6807) *(Verdict: 0/92 malicious)*
  - [https://londonhigher.ac.uk/london-higher-responds-to-the-sutton-trusts-pre-election-briefing-on-student-maintenance/](https://www.virustotal.com/gui/url/9cb114649714059c6f96d74f2eba62b120e94593d9b7adad43935b9f6b818df6) *(Verdict: 0/92 malicious)*
  - [https://londonhigher.ac.uk/blog/the-whatuni-student-choice-awards-taking-a-first-look-in-to-the-2024-results-for-london-institutions/](https://www.virustotal.com/gui/url/6b365f228ae054cf8580666843e0bd03170622ed6e6b1850d79ea971a3892064) *(Verdict: 0/93 malicious)*
  - [https://londonhigher.ac.uk/team/dr-diana-beech/](https://www.virustotal.com/gui/url/9091b78229d5ab7fee947fad64703d982175001dac499c739cb32c1d62fe5fb4) *(Verdict: 0/93 malicious)*
  - [https://londonhigher.ac.uk/about/jobs/](https://www.virustotal.com/gui/url/5c0dde24b93f7915ac4411fbb57a58d5ed26b1f4061d04d5b49641724ca1f259) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [62.182.20.45](https://www.virustotal.com/gui/ip-address/62.182.20.45) *(Date: 2022-09-01)*
  - [5.134.11.12](https://www.virustotal.com/gui/ip-address/5.134.11.12) *(Date: 2019-11-13)*
- **Subdomains**:
  - [londonhigher.ac.uk](https://www.virustotal.com/gui/domain/londonhigher.ac.uk)
  - [wellbeingconnectapi.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/wellbeingconnectapi.londonhigher.ac.uk)
  - [sip.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/sip.londonhigher.ac.uk)
  - [wellbeingconnect.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/wellbeingconnect.londonhigher.ac.uk)
  - [lyncdiscover.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.londonhigher.ac.uk)
  - [www.londonhigher.ac.uk](https://www.virustotal.com/gui/domain/www.londonhigher.ac.uk)
---
## Target (DOMAIN): [londonmedicine.ac.uk](https://www.virustotal.com/gui/domain/londonmedicine.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://londonmedicine.ac.uk/](https://www.virustotal.com/gui/url/f051db8115794a73770101404a606f81dc867771d734c168bc94fe86dbecf83d) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [35.189.95.176](https://www.virustotal.com/gui/ip-address/35.189.95.176) *(Date: 2019-12-06)*
  - [78.136.29.121](https://www.virustotal.com/gui/ip-address/78.136.29.121) *(Date: 2015-08-08)*
- **Subdomains**:
  - [sip.londonmedicine.ac.uk](https://www.virustotal.com/gui/domain/sip.londonmedicine.ac.uk)
  - [www.londonmedicine.ac.uk](https://www.virustotal.com/gui/domain/www.londonmedicine.ac.uk)
---
## Target (DOMAIN): [londonp4p.ac.uk](https://www.virustotal.com/gui/domain/londonp4p.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [podium.ac.uk](https://www.virustotal.com/gui/domain/podium.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://podium.ac.uk/](https://www.virustotal.com/gui/url/47d740179c57a79d096ef587ad1fd34c182b9cc7039967f473befabde04d5fc7) *(Verdict: 0/92 malicious)*
  - [http://podium.ac.uk/](https://www.virustotal.com/gui/url/934f4756a86c1610abc2dd780dbb600d80fe1852ee08b1b5d7a5f312720a30f5) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [92.48.74.33](https://www.virustotal.com/gui/ip-address/92.48.74.33) *(Date: 2019-11-27)*
- **Subdomains**:
  - [podium.ac.uk](https://www.virustotal.com/gui/domain/podium.ac.uk)
  - [mail.podium.ac.uk](https://www.virustotal.com/gui/domain/mail.podium.ac.uk)
  - [ns.podium.ac.uk](https://www.virustotal.com/gui/domain/ns.podium.ac.uk)
  - [www.podium.ac.uk](https://www.virustotal.com/gui/domain/www.podium.ac.uk)
---
## Target (DOMAIN): [studylondon.ac.uk](https://www.virustotal.com/gui/domain/studylondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://studylondon.ac.uk/](https://www.virustotal.com/gui/url/2973d0b86deae72f8e69d65da0abdb819744c4fd3c6285e62069df657653e196) *(Verdict: 0/92 malicious)*
  - [https://studylondon.ac.uk/](https://www.virustotal.com/gui/url/d69b9f061ccbc43c8f2f5f73be00bc2173df297d37dcba15b3c9ee221fa7f33b) *(Verdict: 0/92 malicious)*
  - [https://studylondon.ac.uk/home/universities/brunel-university-london/](https://www.virustotal.com/gui/url/a06ca1d3b8912f27e44ee009bed59b981af410930a797b758f6cccb9410971b2) *(Verdict: 0/98 malicious)*
  - [https://studylondon.ac.uk/home/universities/london-contemporary-dance/](https://www.virustotal.com/gui/url/fb2a31add4070581a9d23c0440b976da5304bafd6c4e24b88286d61a22009ac2) *(Verdict: 0/97 malicious)*
  - [https://studylondon.ac.uk/home/universities/university-of-greenwich/](https://www.virustotal.com/gui/url/eb3b625780326c134f0a1507931b08c54924e943d28af179575d14b0989d831b) *(Verdict: 0/97 malicious)*
  - [https://studylondon.ac.uk/home/universities/rose-bruford-college/](https://www.virustotal.com/gui/url/25363244b86c641fc108575ebb294a5657973ce931d9ef8c8580dc77802e7b95) *(Verdict: 0/96 malicious)*
  - [https://studylondon.ac.uk/home/universities/royal-veterinary-college/](https://www.virustotal.com/gui/url/4f4e08a81419fc017c7f298b5840bb1526e7b82417f596b9502eef4d1b85dd5d) *(Verdict: 0/96 malicious)*
  - [https://studylondon.ac.uk/home/universities/trinity-laban-conservatoire-of-music-and-dance/](https://www.virustotal.com/gui/url/19f8eb63fe0ccfc079c5688caeea6cc4d6a0c1971da4376bc312c4fa55515eca) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [83.136.66.233](https://www.virustotal.com/gui/ip-address/83.136.66.233) *(Date: 2025-09-10)*
  - [83.136.67.233](https://www.virustotal.com/gui/ip-address/83.136.67.233) *(Date: 2024-07-06)*
  - [13.107.226.41](https://www.virustotal.com/gui/ip-address/13.107.226.41) *(Date: 2024-05-27)*
  - [13.107.253.41](https://www.virustotal.com/gui/ip-address/13.107.253.41) *(Date: 2024-05-27)*
  - [13.105.221.20](https://www.virustotal.com/gui/ip-address/13.105.221.20) *(Date: 2024-04-14)*
  - [13.105.221.2](https://www.virustotal.com/gui/ip-address/13.105.221.2) *(Date: 2024-04-13)*
  - [13.105.221.21](https://www.virustotal.com/gui/ip-address/13.105.221.21) *(Date: 2024-04-03)*
  - [40.90.64.228](https://www.virustotal.com/gui/ip-address/40.90.64.228) *(Date: 2024-02-09)*
  - [40.90.64.61](https://www.virustotal.com/gui/ip-address/40.90.64.61) *(Date: 2024-02-07)*
  - [104.212.68.145](https://www.virustotal.com/gui/ip-address/104.212.68.145) *(Date: 2024-02-07)*
  - [104.212.68.127](https://www.virustotal.com/gui/ip-address/104.212.68.127) *(Date: 2024-01-13)*
  - [13.107.238.40](https://www.virustotal.com/gui/ip-address/13.107.238.40) *(Date: 2022-11-24)*
  - [13.107.246.67](https://www.virustotal.com/gui/ip-address/13.107.246.67) *(Date: 2021-12-30)*
  - [13.107.213.40](https://www.virustotal.com/gui/ip-address/13.107.213.40) *(Date: 2021-10-01)*
  - [13.107.246.40](https://www.virustotal.com/gui/ip-address/13.107.246.40) *(Date: 2021-10-01)*
- **Subdomains**:
  - [www-sc.studylondon.ac.uk](https://www.virustotal.com/gui/domain/www-sc.studylondon.ac.uk)
  - [enterpriseenrollment.studylondon.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.studylondon.ac.uk)
  - [test.studylondon.ac.uk](https://www.virustotal.com/gui/domain/test.studylondon.ac.uk)
  - [login.studylondon.ac.uk](https://www.virustotal.com/gui/domain/login.studylondon.ac.uk)
  - [afd.studylondon.ac.uk](https://www.virustotal.com/gui/domain/afd.studylondon.ac.uk)
  - [blog.studylondon.ac.uk](https://www.virustotal.com/gui/domain/blog.studylondon.ac.uk)
  - [studylondon.ac.uk](https://www.virustotal.com/gui/domain/studylondon.ac.uk)
  - [www.studylondon.ac.uk](https://www.virustotal.com/gui/domain/www.studylondon.ac.uk)
---
## Target (DOMAIN): [universitiesinlondon.ac.uk](https://www.virustotal.com/gui/domain/universitiesinlondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [31.222.175.205](https://www.virustotal.com/gui/ip-address/31.222.175.205) *(Date: 2019-09-01)*
---