# GTI Analysis Report
Generated on: 2026-07-31 12:55:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Report Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence Analyst  
**Assessed Assets**: [brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklands.ac.uk), [spelthorne.ac.uk](https://www.virustotal.com/gui/domain/spelthorne.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on primary educational domain assets, specifically [brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklands.ac.uk) and [spelthorne.ac.uk](https://www.virustotal.com/gui/domain/spelthorne.ac.uk). Both primary domain targets demonstrate a overall **UNDETECTED** security posture, receiving **0/91 malicious verdicts** across major security vendors on VirusTotal/GTI platform metrics.

Despite the benign vendor verdicts on the root domains, intelligence data indicates automated exploitation attempts targeting web infrastructure components. Specifically, automated spam syndicates are performing **Search Engine Optimization (SEO) Poisoning / Search Parameter Abuse** via WordPress on [brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklands.ac.uk). Furthermore, passive DNS telemetry reveals potential external attack surface vulnerabilities, including publicly resolved internal Active Directory structures ([_msdcs.brooklands.ac.uk](https://www.virustotal.com/gui/domain/_msdcs.brooklands.ac.uk)) and remote web access gateways ([rdweb.brooklands.ac.uk](https://www.virustotal.com/gui/domain/rdweb.brooklands.ac.uk)).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No specific Advanced Persistent Threat (APT) group or known threat actor collective (e.g., nation-state actors, ransomware syndicates) was identified as actively operating against these domains in the available telemetry.

### Campaign Analysis: Blackhat SEO & Search Query Poisoning
* **Campaign Type**: Automated Blackhat SEO / Referral Spam Injection.
* **Targeting**: WordPress search endpoints hosted on educational domain infrastructure.
* **Vector**: Abuse of the open search parameter `?s=` on [brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklands.ac.uk).
* **Observed Activity**: Threat actors submitted heavily obfuscated URIs containing high-frequency spam keywords, external dating site URLs (`www.datebest.xyz`), and UTF-8 emoji strings. This technique forces search engines to index dynamic search result pages, leveraging the higher domain authority of academic domains (`.ac.uk`) to boost the search engine rankings of malicious or spammy external destinations.
* **Key Evidence URL**:
  * [https://brooklands.ac.uk/?s=tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+www.datebest.xyz+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+BEST+DATING+SITE%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+www.datebest.xyz+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+BEST+DATING+SITE%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F](https://www.virustotal.com/gui/url/63efdd296435b3fdd2f3fc5a3ccacbc30ba7f55889d0b236de9690acee63e4a5)

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Implement Web Application Firewall (WAF) Filtering**:
   * Block incoming web requests containing known spam domains, excessive URI lengths, or invalid special characters (e.g., emojis) in the `?s=` search string parameter.
   * Add `noindex, follow` or `noindex, nofollow` HTTP meta tags to search results pages on [brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklands.ac.uk) to prevent search engine indexing of malicious queries.
2. **Harden External Network Exposure**:
   * Restrict access to public Active Directory DNS records ([_msdcs.brooklands.ac.uk](https://www.virustotal.com/gui/domain/_msdcs.brooklands.ac.uk)) so internal naming schemes are not publicly exposed via external DNS resolvers.
   * Ensure robust Multi-Factor Authentication (MFA) and access control policies are enforced on remote gateways such as [rdweb.brooklands.ac.uk](https://www.virustotal.com/gui/domain/rdweb.brooklands.ac.uk).
3. **Audit Development Infrastructure**:
   * Review staging domains like [brooklandsdev.brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklandsdev.brooklands.ac.uk) and [brooklandscoursedev.brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklandscoursedev.brooklands.ac.uk) to prevent deployment of unpatched or non-hardened pre-production environments.

### Draft YARA Rule
The following YARA rule is drafted to detect web application log entries or raw network payloads containing SEO search parameter injection patterns associated with this activity:

```yara
rule Web_WordPress_SEO_Spam_Injection {
    meta:
        description = "Detects web log requests or payloads containing WordPress SEO search parameter poisoning"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
        reference = "GTI-Analysis-Brooklands"
    strings:
        $wp_search = "/?s=" ascii wide
        $spam_domain = "datebest.xyz" ascii wide nocase
        $spam_phrase = "BEST DATING SITE" ascii wide nocase
    condition:
        $wp_search and 1 of ($spam_domain, $spam_phrase)
}
```

### Network Blocklist Candidates
* **Malicious External Spam Domains**:
  * `www.datebest.xyz` (Injected external landing page)
* **Historical Infrastructure IPs** *(Recommend monitoring; apply caution regarding Cloudflare/Sucuri shared IPs)*:
  * [172.67.145.176](https://www.virustotal.com/gui/ip-address/172.67.145.176) *(Cloudflare reverse proxy)*
  * [104.21.89.178](https://www.virustotal.com/gui/ip-address/104.21.89.178) *(Cloudflare reverse proxy)*
  * [192.124.249.169](https://www.virustotal.com/gui/ip-address/192.124.249.169) *(Sucuri Web Application Firewall Proxy)*
  * [85.92.72.3](https://www.virustotal.com/gui/ip-address/85.92.72.3) *(Historical IP resolution)*
  * [185.145.200.52](https://www.virustotal.com/gui/ip-address/185.145.200.52) *(Historical IP resolution)*
  * [109.234.193.0](https://www.virustotal.com/gui/ip-address/109.234.193.0) *(Historical IP resolution)*
  * [212.219.11.0](https://www.virustotal.com/gui/ip-address/212.219.11.0) *(Historical IP resolution)*

---

## IV. Key Threats Identified

The identified findings are categorized below by severity level based on potential operational and security impacts:

```
+-------------------------------------------------------------------------------+
|                             SEVERITY MATRIX                                   |
+-------------------+-----------------------------------------------------------+
| Critical / High   | None Observed                                             |
+-------------------+-----------------------------------------------------------+
| Medium            | Public Exposure of Administrative & Internal Subdomains   |
+-------------------+-----------------------------------------------------------+
| Low / Info        | Search Query Poisoning / SEO Keyword Injection            |
+-------------------+-----------------------------------------------------------+
```

### 1. Medium Severity: External Attack Surface & Subdomain Exposure
* **Target Domain**: [brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklands.ac.uk)
* **Exposed Subdomains of Interest**:
  * [_msdcs.brooklands.ac.uk](https://www.virustotal.com/gui/domain/_msdcs.brooklands.ac.uk): Reveals Microsoft Active Directory infrastructure routing data to external DNS enumerators.
  * [rdweb.brooklands.ac.uk](https://www.virustotal.com/gui/domain/rdweb.brooklands.ac.uk): Remote Desktop Web Access interface exposed directly to the internet, presenting a vector for credential brute-forcing, password spraying, or exploitation of RDP vulnerability suites.
  * [alcatelotms.brooklands.ac.uk](https://www.virustotal.com/gui/domain/alcatelotms.brooklands.ac.uk): Telecom/PBX management server endpoint exposed on external DNS.
* **Risk**: Public visibility of internal management interfaces aids threat actor reconnaissance and lowers the barrier for targeted perimeter penetration attempts.

### 2. Low / Informational Severity: Search Engine Parameter Abuse
* **Target Domain**: [brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklands.ac.uk)
* **Abused URL**: [https://brooklands.ac.uk/?s=tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+www.datebest.xyz+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+BEST+DATING+SITE%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+www.datebest.xyz+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+BEST+DATING+SITE%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F](https://www.virustotal.com/gui/url/63efdd296435b3fdd2f3fc5a3ccacbc30ba7f55889d0b236de9690acee63e4a5)
* **Assessment**: Unsanitized search input processed by web scripts. While not directly delivering malicious code execution or compromising the web server, it negatively affects web domain reputation, SEO metrics, and log hygiene.

---

## V. Undetected/Benign Observations

Analysis confirmed several legitimate infrastructure endpoints, web portals, subdomains, and media files displaying clean vendor detection profiles across all security engines.

### 1. Benign Primary URLs & Web Properties
The following core website endpoints recorded 0 vendor flags:
* [https://brooklands.ac.uk/](https://www.virustotal.com/gui/url/7a411512b0c5c05820e72b790a5a3f1cf6aace08d0b7445b264b62205cc97c2f)
* [http://www.brooklands.ac.uk/](https://www.virustotal.com/gui/url/f977057e870b8c06ac607ab1a2d7af972825a6e238e389f45c014d24dada80e2)
* [http://brooklands.ac.uk/](https://www.virustotal.com/gui/url/4afc4cde4da6bc3830f87db65f4fb65734d5c3c75a1ab8303c2f961e1faa2e95)
* [https://www.brooklands.ac.uk/](https://www.virustotal.com/gui/url/63710091bba5df99b49f95185077f838d014a11fb4f55442a1cfaede0790de8f)
* [https://careers.brooklands.ac.uk/](https://www.virustotal.com/gui/url/2f9e0b92ba742d394a0b9b4a6b490e136173a0b1e4a22f750c36f8fcddec5280)
* [https://apply.brooklands.ac.uk/](https://www.virustotal.com/gui/url/f26cb03a729f6110d458009b6f188c84e16c0273734cc301bd15d6a5e7949abe)
* [https://www.brooklandscourse.brooklands.ac.uk/](https://www.virustotal.com/gui/url/c505584ce77f9d54c6e54ae5780c035c1d37effe4a0a1a1db04aaba7c58a2f4d)

### 2. Benign Subdomains
Standard service and application portals verified clean across DNS telemetry:
* [autoconfig.brooklands.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.brooklands.ac.uk)
* [knowledgeflow.brooklands.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.brooklands.ac.uk)
* [latest.brooklands.ac.uk](https://www.virustotal.com/gui/domain/latest.brooklands.ac.uk)
* [parentportal.brooklands.ac.uk](https://www.virustotal.com/gui/domain/parentportal.brooklands.ac.uk)
* [remsportal.brooklands.ac.uk](https://www.virustotal.com/gui/domain/remsportal.brooklands.ac.uk)
* [careers.brooklands.ac.uk](https://www.virustotal.com/gui/domain/careers.brooklands.ac.uk)
* [online.brooklands.ac.uk](https://www.virustotal.com/gui/domain/online.brooklands.ac.uk)
* [mail3.brooklands.ac.uk](https://www.virustotal.com/gui/domain/mail3.brooklands.ac.uk)
* [e3dce72e798c4f86b4c5929b850896b2.brooklands.ac.uk](https://www.virustotal.com/gui/domain/e3dce72e798c4f86b4c5929b850896b2.brooklands.ac.uk)
* [brooklandscoursedev.brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklandscoursedev.brooklands.ac.uk)
* [brooklandsdev.brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklandsdev.brooklands.ac.uk)

### 3. Hosted File Assets
* **URL**: [https://brooklands.ac.uk/wp-content/uploads/2023/08/Rapid-Read_New-GCSE-grades-explained_compressed.pdf](https://www.virustotal.com/gui/url/d40039e660cec4d049776f1884279f38cd6af1dffc6e255834abd17d896e5c8c)
* **Verdict**: 0/92 vendor flags.
* **Purpose**: A legitimate educational document ("Rapid Read: New GCSE grades explained") stored in the WordPress media uploads library.

### 4. Target Domain Analysis: [spelthorne.ac.uk](https://www.virustotal.com/gui/domain/spelthorne.ac.uk)
* **Assessment Verdict**: UNDETECTED (0/91 security vendors flagged).
* **Associated URL**: [http://spelthorne.ac.uk/](https://www.virustotal.com/gui/url/b970a74e88159376abdacb2abc8516cc942bd974cf74fa76f8298645be22b886) (0/71 vendor flags).
* **Subdomains**: [ns0.spelthorne.ac.uk](https://www.virustotal.com/gui/domain/ns0.spelthorne.ac.uk).
* **Observation**: Fully benign infrastructure serving basic web routing and primary name server duties with no malicious indicators detected.

---

## Target (DOMAIN): [brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklands.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://careers.brooklands.ac.uk/](https://www.virustotal.com/gui/url/2f9e0b92ba742d394a0b9b4a6b490e136173a0b1e4a22f750c36f8fcddec5280) *(Verdict: 0/92 malicious)*
  - [https://brooklands.ac.uk/wp-content/uploads/2023/08/Rapid-Read_New-GCSE-grades-explained_compressed.pdf](https://www.virustotal.com/gui/url/d40039e660cec4d049776f1884279f38cd6af1dffc6e255834abd17d896e5c8c) *(Verdict: 0/92 malicious)*
  - [https://brooklands.ac.uk/](https://www.virustotal.com/gui/url/7a411512b0c5c05820e72b790a5a3f1cf6aace08d0b7445b264b62205cc97c2f) *(Verdict: 0/92 malicious)*
  - [http://www.brooklands.ac.uk/](https://www.virustotal.com/gui/url/f977057e870b8c06ac607ab1a2d7af972825a6e238e389f45c014d24dada80e2) *(Verdict: 0/92 malicious)*
  - [http://brooklands.ac.uk/](https://www.virustotal.com/gui/url/4afc4cde4da6bc3830f87db65f4fb65734d5c3c75a1ab8303c2f961e1faa2e95) *(Verdict: 0/92 malicious)*
  - [https://www.brooklands.ac.uk/](https://www.virustotal.com/gui/url/63710091bba5df99b49f95185077f838d014a11fb4f55442a1cfaede0790de8f) *(Verdict: 0/98 malicious)*
  - [https://www.brooklandscourse.brooklands.ac.uk/](https://www.virustotal.com/gui/url/c505584ce77f9d54c6e54ae5780c035c1d37effe4a0a1a1db04aaba7c58a2f4d) *(Verdict: 0/98 malicious)*
  - [https://apply.brooklands.ac.uk/](https://www.virustotal.com/gui/url/f26cb03a729f6110d458009b6f188c84e16c0273734cc301bd15d6a5e7949abe) *(Verdict: 0/96 malicious)*
  - [https://brooklands.ac.uk/?s=tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+www.datebest.xyz+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+BEST+DATING+SITE%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+tomi+lahren+dating+black+guy+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+www.datebest.xyz+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+BEST+DATING+SITE%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F](https://www.virustotal.com/gui/url/63efdd296435b3fdd2f3fc5a3ccacbc30ba7f55889d0b236de9690acee63e4a5) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.145.176](https://www.virustotal.com/gui/ip-address/172.67.145.176) *(Date: 2026-07-29)*
  - [104.21.89.178](https://www.virustotal.com/gui/ip-address/104.21.89.178) *(Date: 2026-07-29)*
  - [85.92.72.3](https://www.virustotal.com/gui/ip-address/85.92.72.3) *(Date: 2022-07-20)*
  - [192.124.249.169](https://www.virustotal.com/gui/ip-address/192.124.249.169) *(Date: 2019-12-04)*
  - [185.145.200.52](https://www.virustotal.com/gui/ip-address/185.145.200.52) *(Date: 2018-10-17)*
  - [109.234.193.0](https://www.virustotal.com/gui/ip-address/109.234.193.0) *(Date: 2015-07-02)*
  - [212.219.11.0](https://www.virustotal.com/gui/ip-address/212.219.11.0) *(Date: 2014-08-06)*
- **Subdomains**:
  - [autoconfig.brooklands.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.brooklands.ac.uk)
  - [knowledgeflow.brooklands.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.brooklands.ac.uk)
  - [brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklands.ac.uk)
  - [latest.brooklands.ac.uk](https://www.virustotal.com/gui/domain/latest.brooklands.ac.uk)
  - [parentportal.brooklands.ac.uk](https://www.virustotal.com/gui/domain/parentportal.brooklands.ac.uk)
  - [remsportal.brooklands.ac.uk](https://www.virustotal.com/gui/domain/remsportal.brooklands.ac.uk)
  - [careers.brooklands.ac.uk](https://www.virustotal.com/gui/domain/careers.brooklands.ac.uk)
  - [online.brooklands.ac.uk](https://www.virustotal.com/gui/domain/online.brooklands.ac.uk)
  - [_msdcs.brooklands.ac.uk](https://www.virustotal.com/gui/domain/_msdcs.brooklands.ac.uk)
  - [mail3.brooklands.ac.uk](https://www.virustotal.com/gui/domain/mail3.brooklands.ac.uk)
  - [e3dce72e798c4f86b4c5929b850896b2.brooklands.ac.uk](https://www.virustotal.com/gui/domain/e3dce72e798c4f86b4c5929b850896b2.brooklands.ac.uk)
  - [brooklandscoursedev.brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklandscoursedev.brooklands.ac.uk)
  - [brooklandsdev.brooklands.ac.uk](https://www.virustotal.com/gui/domain/brooklandsdev.brooklands.ac.uk)
  - [rdweb.brooklands.ac.uk](https://www.virustotal.com/gui/domain/rdweb.brooklands.ac.uk)
  - [alcatelotms.brooklands.ac.uk](https://www.virustotal.com/gui/domain/alcatelotms.brooklands.ac.uk)
---
## Target (DOMAIN): [spelthorne.ac.uk](https://www.virustotal.com/gui/domain/spelthorne.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://spelthorne.ac.uk/](https://www.virustotal.com/gui/url/b970a74e88159376abdacb2abc8516cc942bd974cf74fa76f8298645be22b886) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [ns0.spelthorne.ac.uk](https://www.virustotal.com/gui/domain/ns0.spelthorne.ac.uk)
---