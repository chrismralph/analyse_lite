# GTI Analysis Report
Generated on: 2026-07-31 13:19:25


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk)

---

## I. Executive Summary

This report provides a comprehensive threat intelligence evaluation of the domain [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk), an official UK higher education association web property. According to aggregated global threat intelligence telemetry from VirusTotal/GTI generated on July 31, 2026, the target domain maintains an overall assessment verdict of **UNDETECTED** with a severity rating of **NONE** (0 out of 91 security vendors flagging active malicious activity).

Although no active malware campaigns, malicious file hashes, or nation-state Threat Actor infrastructure are directly attributed to [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk) at this time, deep protocol and URL path analysis reveals potentially exploitable operational anomalies. Specifically, telemetry indicates historical URL parameters featuring potential **Unvalidated Open Redirects** or web parameter abuse (e.g., query strings appending third-party URLs). Such vectors are frequently leveraged by threat actors for SEO poisoning, phishing link obfuscation, or routing victims through legitimate domain authority to bypass secure email gateways (SEGs).

The infrastructure associated with [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk) relies on historical IP address resolutions spanning European hosting providers, alongside standard subdomains including [www.millionplus.ac.uk](https://www.virustotal.com/gui/domain/www.millionplus.ac.uk) and [autodiscover.millionplus.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.millionplus.ac.uk). Continued security monitoring and strict web application parameter validation are recommended to prevent potential reputation abuse.

---

## II. Threat Actors and Campaigns

Based on the dataset analyzed:
* **Identified Threat Actors**: **None** (No threat actors have been explicitly linked to this domain in the provided dataset).
* **Identified Campaigns**: **None** (No active malicious campaigns or malware distribution operations are registered).

### Threat Context and Potential Exploitation Vectors
While no APTs or cybercrime syndicates are associated with [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk), threat actors commonly monitor authoritative `.ac.uk` and academic domains to exploit open redirect vulnerabilities or unpatched CMS plugins (e.g., WordPress content hosted under `/wp-content/`). 

Parameters observed in telemetry, such as requests passing external URLs via parameters like `?url=https:/...`, resemble vectors used in **Phishing-as-a-Service (PaaS)** campaigns. In these scenarios, threat actors misuse high-reputation domain query strings to pass initial security controls before executing client-side redirects to external credential harvesting portals.

---

## III. Actionable Summary

### Prioritized Remediation & Mitigation Steps

1. **Input Validation & Open Redirect Remediation**: Audit the web application routing logic on [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk) to ensure external URL query parameters (e.g., `?url=`) are strictly validated against an explicit whitelist of allowed internal domains.
2. **Subdomain Hardening**: Review exposure and access policies for the exchange service subdomain [autodiscover.millionplus.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.millionplus.ac.uk) to prevent Autodiscover enumeration or password-spraying attacks.
3. **Web Application Firewall (WAF) Rule Enforcement**: Deploy rules to drop or challenge incoming HTTP GET requests containing nested protocol specifiers (e.g., `?url=http:` or nested redirect parameters) within URL query strings.
4. **Historical IP Audit**: Validate ownership and security posture for active hosting environments corresponding to historical resolutions: [109.228.48.159](https://www.virustotal.com/gui/ip-address/109.228.48.159) and [87.106.67.99](https://www.virustotal.com/gui/ip-address/87.106.67.99).

---

### Detection Artifacts & YARA Rule Syntax

The following YARA rule is designed to inspect web application source code or web access logs for parameter structures that indicate unvalidated open redirect attempts or embedded phishing redirect parameters:

```yara
rule Web_OpenRedirect_QueryParameter_Hunting {
    meta:
        description = "Detects potential open redirect query parameter patterns in web application requests or scripts"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "https://www.virustotal.com/gui/domain/millionplus.ac.uk"
    strings:
        $re1 = /\?url=(https?|ftp):\/\/[^\s"']+/ ascii wide nocase
        $re2 = /redirect=(https?|ftp):\/\/[^\s"']+/ ascii wide nocase
        $re3 = /returnurl=(https?|ftp):\/\/[^\s"']+/ ascii wide nocase
        $re4 = /goto=(https?|ftp):\/\/[^\s"']+/ ascii wide nocase
    condition:
        any of ($re*)
}
```

---

### Network Blocklist Candidates & Infrastructure Indicators

Although these assets are currently unflagged (0-count detection), monitoring or policy enforcement is recommended for suspicious query parameters and historical IP infrastructure associated with [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk):

* **Target Domain**: [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk)
* **Associated Subdomains**:
  * [www.millionplus.ac.uk](https://www.virustotal.com/gui/domain/www.millionplus.ac.uk)
  * [autodiscover.millionplus.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.millionplus.ac.uk)
* **Historical IP Resolutions**:
  * [109.228.48.159](https://www.virustotal.com/gui/ip-address/109.228.48.159) (2024-12-18)
  * [87.106.67.99](https://www.virustotal.com/gui/ip-address/87.106.67.99) (2024-11-26)
  * [93.114.86.98](https://www.virustotal.com/gui/ip-address/93.114.86.98) (2019-11-15)
  * [91.109.13.46](https://www.virustotal.com/gui/ip-address/91.109.13.46) (2018-05-18)
* **Suspicious Query String / Redirect URLs**:
  * [http://millionplus.ac.uk/?url=https:/www.hayward-pool.ca/webapp/wcs/stores/servlet/compareproductsdisplayview?storeid=11201&catalogid=11551&langid=-2&comparereturnname&searchterm&returnurl=http:/tourism.net.nz&event2&event3&goto=https:/apps.thinkhr.com/api/v1/throne/sso.json?ssoid=flex&authcode=fa93f344fdcb60d46f089f99a5fa3569mtg3nji0&thrsso=1&redirect=https:/hamgooma.com/member/login.html?nomemberorder=](https://www.virustotal.com/gui/url/c32deb8937f0aaf1dba187bc75a2e82632237d8cb801e877e0b66a19b9faa10f)
  * [http://millionplus.ac.uk/?url=http:/enlyside.dk/imodul/redirect/554/https:/fashionveroshop.medium.com/unveiling-the-ultimate-knuckle-puck-forest-green-ddb9a646c392?source=rss-7fa1a9efc3e3------2](https://www.virustotal.com/gui/url/e82010a600df3bacd92a89d5137777d011278fb71f3fb87bb98690f5250b3828)

---

## IV. Key Threats Identified

The threat spectrum for [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk) is categorized by risk severity below:

```
+-------------------------------------------------------------------------+
|                       SEVERITY RATING MATRIX                            |
+------------+------------------------------------------------------------+
| Critical   | None Identified                                            |
| High       | None Identified                                            |
| Medium     | Potential Unvalidated Open Redirect Parameter Exposure     |
| Low / Info | Exposed Autodiscover Service & Historical Resolution Drift |
+------------+------------------------------------------------------------+
```

### 1. Critical & High Severity Threats
* **None Identified**: No malicious files, malware delivery endpoints, command-and-control (C2) nodes, or active exploit kits were observed in the telemetry.

### 2. Medium Severity Threats: Potential Open Redirect Parameters
Two specific URLs in the telemetry demonstrate abnormal query string chaining:
* **Indicator**: [http://millionplus.ac.uk/?url=https:/www.hayward-pool.ca/webapp/wcs/stores/servlet/compareproductsdisplayview?storeid=11201&catalogid=11551&langid=-2&comparereturnname&searchterm&returnurl=http:/tourism.net.nz&event2&event3&goto=https:/apps.thinkhr.com/api/v1/throne/sso.json?ssoid=flex&authcode=fa93f344fdcb60d46f089f99a5fa3569mtg3nji0&thrsso=1&redirect=https:/hamgooma.com/member/login.html?nomemberorder=](https://www.virustotal.com/gui/url/c32deb8937f0aaf1dba187bc75a2e82632237d8cb801e877e0b66a19b9faa10f)
  * *Verdict*: 0/96 security vendors flagged as malicious.
  * *Analysis*: Contains multiple nested parameters (`returnurl=`, `goto=`, `redirect=`) attempting to route traffic to third-party domains (`tourism.net.nz`, `apps.thinkhr.com`, `hamgooma.com`). This behavior is consistent with automated link-crawling or URI-parameter manipulation attempts.
* **Indicator**: [http://millionplus.ac.uk/?url=http:/enlyside.dk/imodul/redirect/554/https:/fashionveroshop.medium.com/unveiling-the-ultimate-knuckle-puck-forest-green-ddb9a646c392?source=rss-7fa1a9efc3e3------2](https://www.virustotal.com/gui/url/e82010a600df3bacd92a89d5137777d011278fb71f3fb87bb98690f5250b3828)
  * *Verdict*: 0/96 security vendors flagged as malicious.
  * *Analysis*: Demonstrates query parameter linking to external redirection pathways and blog platforms (`medium.com`), indicative of SEO indexing manipulation or referral spam.

### 3. Low / Informational Severity Threats: Exposure of Subdomains
* **Indicator**: [autodiscover.millionplus.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.millionplus.ac.uk)
  * *Analysis*: Public exposure of Exchange Autodiscover subdomains allows external actors to map internal mail tenant configurations, which can facilitate targeted spear-phishing or password-spraying attacks against institutional user accounts.

---

## V. Undetected/Benign Observations

All remaining endpoints, associated URLs, and subdomains evaluated in this assessment represent legitimate, non-malicious administrative and academic resources for [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk):

### Legitimate Domain Infrastructure
* [https://millionplus.ac.uk/](https://www.virustotal.com/gui/url/e953198bbf91c0a9257367a30877646d49b780182041e06b9dabff0956bad15b) (0/92 Vendors) – HTTPS Apex Domain Root.
* [http://millionplus.ac.uk/](https://www.virustotal.com/gui/url/a52b281b74e0fd1bdcdc8b85cd580b2ad4c30e5c5045298b8cdd845afe8a111e) (0/92 Vendors) – HTTP Apex Domain Root.
* [http://www.millionplus.ac.uk/](https://www.virustotal.com/gui/url/8732f6aa79905616f72b80e60141e433db7c707fca4cb970fe3a99ebffb16c67) (0/97 Vendors) – World Wide Web Subdomain Root.
* [www.millionplus.ac.uk](https://www.virustotal.com/gui/domain/www.millionplus.ac.uk) – Primary Web Host.

### Legitimate Educational & Policy Documentation (Benign PDFs & Content)
The following resources were queried and confirmed clean (0-vendor detection flags across 96–97 security engines), representing standard policy briefings, higher education research publications, and press releases:

* **Degree Value Research**:
  * [http://millionplus.ac.uk/documents/reports/value_of_a_uk_degree_full_report.pdf](https://www.virustotal.com/gui/url/b4e00a11c8320863105e1bb77de530143759ee840ad238b5a60cb6195eedf53d) (0/97 Vendors)
  * [http://millionplus.ac.uk/documents/reports/value_of_a_uk_degree_full_report.pdf%20](https://www.virustotal.com/gui/url/820cbecf76825ae5f658fdf843f44799c2a4cb4750bc7e348dba4d6b55d881c5) (0/97 Vendors)
* **Student Cost of Living Reports**:
  * [http://millionplus.ac.uk/wp-content/uploads/2022/01/learning_with_the_lights_off_-_students_and_the_cost_of_living_crisis.pdf](https://www.virustotal.com/gui/url/a481f1cbf1bac45e92657be8cdbdfbf237190bb541faa97278e64f4ae8ae7141) (0/97 Vendors)
* **Mature Learning & Policy Reports**:
  * [http://millionplus.ac.uk/research/never-too-late-to-learn](https://www.virustotal.com/gui/url/f49471f26d832344c376ed9bcdec5b48d88f3e10376508002f1c50a3ca1f7db5) (0/96 Vendors)
  * [http://millionplus.ac.uk/policy/reports/never-too-late-to-learn](https://www.virustotal.com/gui/url/bdf91fc3aff792761c5d9666f7c606c535095d0d3f7d47578ca63d3d7857524a) (0/96 Vendors)
  * [http://millionplus.ac.uk/documents/forgotten_learners_building_a_system_that_works_for_mature_students.pdf](https://www.virustotal.com/gui/url/5c681861be56f2b9100a6900761536916bd80aeaeb401d07032e5f420f50abe0) (0/96 Vendors)
  * [http://millionplus.ac.uk/policy/reports/forgotten-learners-building-a-system-that-works-for-mature-students](https://www.virustotal.com/gui/url/14bb6f9c44ded03ac30dde6a29c46155bf36145826f0340225d150dd6fad69ea) (0/96 Vendors)
* **Healthcare & Academic Staff Briefings**:
  * [http://millionplus.ac.uk/documents/policy_briefing_-_who_trains_the_nurses_-_universities_and_the_placements_shortfall_feb23.pdf](https://www.virustotal.com/gui/url/d64d3d612b390bedc9bc9d3804195991f631a63657c21112273bf65d32606812) (0/96 Vendors)
  * [http://millionplus.ac.uk/deans-of-education](https://www.virustotal.com/gui/url/0f44af995468d21316bf0c921a1a8865901a67117a95e801f7f57df476359a09) (0/96 Vendors)
  * [http://millionplus.ac.uk/press-releases/latest-press-releases/million-launches-manifesto-for-health-education](https://www.virustotal.com/gui/url/cd9d744eb8852d1cee52bd0aea2a6679bff22d9fe2ade097a0ab214a079034c9) (0/96 Vendors)

**Conclusion**: The domain [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk) poses no immediate risk to enterprise networks. Regular maintenance of query parameter sanitization and subdomain access control will ensure continued protection against latent web abuse vectors.

---

## Target (DOMAIN): [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://millionplus.ac.uk/](https://www.virustotal.com/gui/url/e953198bbf91c0a9257367a30877646d49b780182041e06b9dabff0956bad15b) *(Verdict: 0/92 malicious)*
  - [http://millionplus.ac.uk/](https://www.virustotal.com/gui/url/a52b281b74e0fd1bdcdc8b85cd580b2ad4c30e5c5045298b8cdd845afe8a111e) *(Verdict: 0/92 malicious)*
  - [http://www.millionplus.ac.uk/](https://www.virustotal.com/gui/url/8732f6aa79905616f72b80e60141e433db7c707fca4cb970fe3a99ebffb16c67) *(Verdict: 0/97 malicious)*
  - [http://millionplus.ac.uk/documents/reports/value_of_a_uk_degree_full_report.pdf](https://www.virustotal.com/gui/url/b4e00a11c8320863105e1bb77de530143759ee840ad238b5a60cb6195eedf53d) *(Verdict: 0/97 malicious)*
  - [http://millionplus.ac.uk/wp-content/uploads/2022/01/learning_with_the_lights_off_-_students_and_the_cost_of_living_crisis.pdf](https://www.virustotal.com/gui/url/a481f1cbf1bac45e92657be8cdbdfbf237190bb541faa97278e64f4ae8ae7141) *(Verdict: 0/97 malicious)*
  - [http://millionplus.ac.uk/documents/reports/value_of_a_uk_degree_full_report.pdf%20](https://www.virustotal.com/gui/url/820cbecf76825ae5f658fdf843f44799c2a4cb4750bc7e348dba4d6b55d881c5) *(Verdict: 0/97 malicious)*
  - [http://millionplus.ac.uk/?url=https:/www.hayward-pool.ca/webapp/wcs/stores/servlet/compareproductsdisplayview?storeid=11201&catalogid=11551&langid=-2&comparereturnname&searchterm&returnurl=http:/tourism.net.nz&event2&event3&goto=https:/apps.thinkhr.com/api/v1/throne/sso.json?ssoid=flex&authcode=fa93f344fdcb60d46f089f99a5fa3569mtg3nji0&thrsso=1&redirect=https:/hamgooma.com/member/login.html?nomemberorder=](https://www.virustotal.com/gui/url/c32deb8937f0aaf1dba187bc75a2e82632237d8cb801e877e0b66a19b9faa10f) *(Verdict: 0/96 malicious)*
  - [http://millionplus.ac.uk/research/never-too-late-to-learn](https://www.virustotal.com/gui/url/f49471f26d832344c376ed9bcdec5b48d88f3e10376508002f1c50a3ca1f7db5) *(Verdict: 0/96 malicious)*
  - [http://millionplus.ac.uk/documents/policy_briefing_-_who_trains_the_nurses_-_universities_and_the_placements_shortfall_feb23.pdf](https://www.virustotal.com/gui/url/d64d3d612b390bedc9bc9d3804195991f631a63657c21112273bf65d32606812) *(Verdict: 0/96 malicious)*
  - [http://millionplus.ac.uk/deans-of-education](https://www.virustotal.com/gui/url/0f44af995468d21316bf0c921a1a8865901a67117a95e801f7f57df476359a09) *(Verdict: 0/96 malicious)*
  - [http://millionplus.ac.uk/policy/reports/never-too-late-to-learn](https://www.virustotal.com/gui/url/bdf91fc3aff792761c5d9666f7c606c535095d0d3f7d47578ca63d3d7857524a) *(Verdict: 0/96 malicious)*
  - [http://millionplus.ac.uk/press-releases/latest-press-releases/million-launches-manifesto-for-health-education](https://www.virustotal.com/gui/url/cd9d744eb8852d1cee52bd0aea2a6679bff22d9fe2ade097a0ab214a079034c9) *(Verdict: 0/96 malicious)*
  - [http://millionplus.ac.uk/?url=http:/enlyside.dk/imodul/redirect/554/https:/fashionveroshop.medium.com/unveiling-the-ultimate-knuckle-puck-forest-green-ddb9a646c392?source=rss-7fa1a9efc3e3------2](https://www.virustotal.com/gui/url/e82010a600df3bacd92a89d5137777d011278fb71f3fb87bb98690f5250b3828) *(Verdict: 0/96 malicious)*
  - [http://millionplus.ac.uk/documents/forgotten_learners_building_a_system_that_works_for_mature_students.pdf](https://www.virustotal.com/gui/url/5c681861be56f2b9100a6900761536916bd80aeaeb401d07032e5f420f50abe0) *(Verdict: 0/96 malicious)*
  - [http://millionplus.ac.uk/policy/reports/forgotten-learners-building-a-system-that-works-for-mature-students](https://www.virustotal.com/gui/url/14bb6f9c44ded03ac30dde6a29c46155bf36145826f0340225d150dd6fad69ea) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [109.228.48.159](https://www.virustotal.com/gui/ip-address/109.228.48.159) *(Date: 2024-12-18)*
  - [87.106.67.99](https://www.virustotal.com/gui/ip-address/87.106.67.99) *(Date: 2024-11-26)*
  - [93.114.86.98](https://www.virustotal.com/gui/ip-address/93.114.86.98) *(Date: 2019-11-15)*
  - [91.109.13.46](https://www.virustotal.com/gui/ip-address/91.109.13.46) *(Date: 2018-05-18)*
- **Subdomains**:
  - [millionplus.ac.uk](https://www.virustotal.com/gui/domain/millionplus.ac.uk)
  - [autodiscover.millionplus.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.millionplus.ac.uk)
  - [www.millionplus.ac.uk](https://www.virustotal.com/gui/domain/www.millionplus.ac.uk)
---