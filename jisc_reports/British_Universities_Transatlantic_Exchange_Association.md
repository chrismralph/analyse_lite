# GTI Analysis Report
Generated on: 2026-07-31 12:55:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Infrastructure & Assessment for [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk)

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the target domain [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk) using aggregated Global Threat Intelligence (GTI) and VirusTotal telemetry. 

The primary domain serves the British Universities Transatlantic Exchange Association. Current security vendor consensus across 91 engines yields a verdict of **UNDETECTED** with a overall risk **Severity of NONE**. No active malicious telemetry, host-based malware associations, or network-level malicious detections were observed across historical or current host infrastructure. 

Analysis of infrastructure dynamics reveals a legitimate academic web presence utilizing WordPress CMS architecture (evidenced by media upload paths such as [https://butex.ac.uk/wp-content/uploads/2022/05/BUTEX-Members-at-NAFSA-2022.pdf](https://www.virustotal.com/gui/url/1706eca04f0829f3a9498a59a3e1211d6f3ffed869c466ad38e8b3159b83ad5c)), supported by an extensive network of mail transport, authentication, and transfer subdomains. Historical DNS resolution tracks infrastructure hosting across several IP blocks, most recently resolving to [194.1.147.63](https://www.virustotal.com/gui/ip-address/194.1.147.63) and [194.1.147.49](https://www.virustotal.com/gui/ip-address/194.1.147.49) in 2026. While the domain currently displays no malicious indicators, its extensive public-facing email and authentication subdomains present a surface area that requires standard security hardening and proactive monitoring against phishing spoofing or credential harvesting.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or Advanced Persistent Threat (APT) Groups** are explicitly tied to [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk) or its subdomains. Additionally, no ongoing malware or targeted cyber campaigns were identified leveraging this infrastructure.

### Sector Risk Context
Although no threat actor involvement is present in the current dataset, higher education and academic exchange organizations operating under `.ac.uk` domains represent common targets for regional threat actors specializing in:
1. **Business Email Compromise (BEC) and Phishing:** Targeting educational scholarship systems and administrative portals such as [auth.butex.ac.uk](https://www.virustotal.com/gui/domain/auth.butex.ac.uk).
2. **CMS Exploitation:** Target selection focused on unpatched WordPress plugins and public upload paths (e.g., `wp-content/uploads`) to establish web shells for search engine optimization (SEO) spam or malware distribution.

---

## III. Actionable Summary

To maintain the clean posture of [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk) and safeguard associated infrastructure, security teams should execute the following prioritized remediation and detection tasks.

### Prioritized Remediation Steps
1. **Email Infrastructure Hardening:** Ensure strict SPF, DKIM, and DMARC (`p=reject`) policies are established across all subdomains handling mail routing, including [mail9.butex.ac.uk](https://www.virustotal.com/gui/domain/mail9.butex.ac.uk), [mail10.butex.ac.uk](https://www.virustotal.com/gui/domain/mail10.butex.ac.uk), [mx1.butex.ac.uk](https://www.virustotal.com/gui/domain/mx1.butex.ac.uk), [mx4.butex.ac.uk](https://www.virustotal.com/gui/domain/mx4.butex.ac.uk), [mx7.butex.ac.uk](https://www.virustotal.com/gui/domain/mx7.butex.ac.uk), [outmail.butex.ac.uk](https://www.virustotal.com/gui/domain/outmail.butex.ac.uk), [vmail.butex.ac.uk](https://www.virustotal.com/gui/domain/vmail.butex.ac.uk), [post.butex.ac.uk](https://www.virustotal.com/gui/domain/post.butex.ac.uk), [mta.butex.ac.uk](https://www.virustotal.com/gui/domain/mta.butex.ac.uk), and [smtps.butex.ac.uk](https://www.virustotal.com/gui/domain/smtps.butex.ac.uk).
2. **CMS Access Controls & Monitoring:** Restrict PHP execution privileges within public upload directories (e.g., `/wp-content/uploads/`) to prevent potential web shell execution.
3. **Authentication Endpoint Security:** Implement Multi-Factor Authentication (MFA) and rate limiting on [auth.butex.ac.uk](https://www.virustotal.com/gui/domain/auth.butex.ac.uk) to prevent automated credential stuffing attempts.

### Threat Detection Syntax (YARA)
Because no active malicious files were identified in the data set, the following proactive YARA rule is provided for security monitoring teams to detect common PHP web shell deployments targeting public WordPress upload directories on academic servers.

```yara
rule Hunt_Academic_CMS_Webshell_PHP
{
    meta:
        description = "Proactive detection for malicious PHP web shell scripts uploaded to academic WordPress structures"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"

    strings:
        $wp_dir = "wp-content/uploads" ascii wide
        $func_eval = "eval(base64_decode(" ascii wide
        $func_system = "system($_POST[" ascii wide
        $func_passthru = "passthru($_REQUEST[" ascii wide

    condition:
        $wp_dir and ($func_eval or $func_system or $func_passthru)
}
```

### Network Blocklist Candidates
*Note: Currently, none of the associated IPs or domains are flagged as malicious by security engines. They should **not** be blocked outright in network firewalls to avoid breaking legitimate access to the BUTEX portal, but rather monitored in DNS/NetFlow logs for anomalous spikes.*

* **Infrastructure Domains (Monitor):**
  * [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk)
  * [auth.butex.ac.uk](https://www.virustotal.com/gui/domain/auth.butex.ac.uk)
* **IP Resolutions (Monitor):**
  * [194.1.147.63](https://www.virustotal.com/gui/ip-address/194.1.147.63)
  * [194.1.147.49](https://www.virustotal.com/gui/ip-address/194.1.147.49)
  * [194.1.147.12](https://www.virustotal.com/gui/ip-address/194.1.147.12)
  * [194.1.147.48](https://www.virustotal.com/gui/ip-address/194.1.147.48)
  * [185.151.30.162](https://www.virustotal.com/gui/ip-address/185.151.30.162)
  * [185.151.28.162](https://www.virustotal.com/gui/ip-address/185.151.28.162)
  * [91.102.64.132](https://www.virustotal.com/gui/ip-address/91.102.64.132)
  * [91.102.64.134](https://www.virustotal.com/gui/ip-address/91.102.64.134)

---

## IV. Key Threats Identified

Threat findings categorized strictly by severity level:

### Critical & High Severity
* **No threats found.** Zero malicious files, hashes, or active vector exploits were discovered in the dataset.

### Medium Severity
* **No active threats found.** 

### Low / Informational Severity
* **Attack Surface Exposure – Authentication & Infrastructure Naming:**
  * Endpoint [auth.butex.ac.uk](https://www.virustotal.com/gui/domain/auth.butex.ac.uk) represents an authentication surface. If left unprotected by Multi-Factor Authentication (MFA), it may become a target for credential brute-forcing.
  * Internal network naming conventions (e.g., [sniper.butex.ac.uk](https://www.virustotal.com/gui/domain/sniper.butex.ac.uk)) are publicly visible via DNS telemetry, providing reconnaissance intelligence to external observers.

---

## V. Undetected/Benign Observations

Analysis of the provided GTI telemetry confirms that all evaluated endpoints, resolution records, subdomains, and associated web content are benign and undetected by security vendors.

### Benign Web Endpoints Analyzed
All tested web pages and PDF attachments scored **0/9X malicious** verdicts across security vendors:
* Primary Domain Root: [http://butex.ac.uk/](https://www.virustotal.com/gui/url/f83ca75c9608770d6d7e1c286794b9432c3078730c3245a260c774f1fdc73a6b) (0/93), [https://butex.ac.uk/](https://www.virustotal.com/gui/url/1395e69822ca75bf823b113548d251f557e8d876de07c85c45f28e349d0e6934) (0/93)
* Subdomain / Host Variants: [http://www.butex.ac.uk/](https://www.virustotal.com/gui/url/76edcdc2658421be48feb3be1c2dd52d0b636c51e6cc860e47179eab15b4d418) (0/95), [https://www.butex.ac.uk/](https://www.virustotal.com/gui/url/b2c76c5eb53b494a717d5e99c26ce77503295455629f50f34bb6f8eb307a2397) (0/98)
* Organizational Pages: [https://butex.ac.uk/about/](https://www.virustotal.com/gui/url/922fc1f647340da5afee62e0287605186bee9f9ac8f3a6467d1002d31bf01d14) (0/96), [https://butex.ac.uk/full-members/](https://www.virustotal.com/gui/url/f51c16baac38a548585ba3318d76317aa0d4b71624bb778d8de3740cf051bd1b) (0/96)
* Scholarship Content: [https://butex.ac.uk/scholarships](https://www.virustotal.com/gui/url/ba7d8cea62b2ca96558e497e7d17aaea9d7976a5d57e084dedd6618245324d65) (0/98), [https://butex.ac.uk/scholarships/](https://www.virustotal.com/gui/url/085e73a371391faf79fd783dd8c9c8bec11b7c7a7b2939825380db4c73caea30) (0/89), [https://butex.ac.uk/butex-scholarship/a-sustainable-journey/](https://www.virustotal.com/gui/url/9299c5ddecf5f4d4a8aafe6635835e6456c237a863cf0ecb03555a701c2cc78b) (0/95), [https://butex.ac.uk/2022-winners/](https://www.virustotal.com/gui/url/7bb87b21ec223dc8cc9d619a4401aa70b1799854e027a7e1bbd7aa9772475135) (0/90)
* Stored Document Assets: [https://butex.ac.uk/wp-content/uploads/2022/05/BUTEX-Members-at-NAFSA-2022.pdf](https://www.virustotal.com/gui/url/1706eca04f0829f3a9498a59a3e1211d6f3ffed869c466ad38e8b3159b83ad5c) (0/90)

### Historical DNS Resolutions Overview
Historical IP mapping reflects clean hosting migrations:
* **2026 Active IPs:** [194.1.147.63](https://www.virustotal.com/gui/ip-address/194.1.147.63) (March 2026) and [194.1.147.49](https://www.virustotal.com/gui/ip-address/194.1.147.49) (February 2026).
* **2021 Historical IPs:** [194.1.147.12](https://www.virustotal.com/gui/ip-address/194.1.147.12) and [194.1.147.48](https://www.virustotal.com/gui/ip-address/194.1.147.48).
* **Legacy IPs (2015–2020):** [185.151.30.162](https://www.virustotal.com/gui/ip-address/185.151.30.162), [185.151.28.162](https://www.virustotal.com/gui/ip-address/185.151.28.162), [91.102.64.132](https://www.virustotal.com/gui/ip-address/91.102.64.132), and [91.102.64.134](https://www.virustotal.com/gui/ip-address/91.102.64.134).

### Full Subdomain Inventory
The complete list of mapped subdomains under [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk) includes:
* [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk)
* [auth.butex.ac.uk](https://www.virustotal.com/gui/domain/auth.butex.ac.uk)
* [email.butex.ac.uk](https://www.virustotal.com/gui/domain/email.butex.ac.uk)
* [mailhost.butex.ac.uk](https://www.virustotal.com/gui/domain/mailhost.butex.ac.uk)
* [mail9.butex.ac.uk](https://www.virustotal.com/gui/domain/mail9.butex.ac.uk)
* [mail10.butex.ac.uk](https://www.virustotal.com/gui/domain/mail10.butex.ac.uk)
* [mta.butex.ac.uk](https://www.virustotal.com/gui/domain/mta.butex.ac.uk)
* [mx1.butex.ac.uk](https://www.virustotal.com/gui/domain/mx1.butex.ac.uk)
* [mx4.butex.ac.uk](https://www.virustotal.com/gui/domain/mx4.butex.ac.uk)
* [mx7.butex.ac.uk](https://www.virustotal.com/gui/domain/mx7.butex.ac.uk)
* [outmail.butex.ac.uk](https://www.virustotal.com/gui/domain/outmail.butex.ac.uk)
* [post.butex.ac.uk](https://www.virustotal.com/gui/domain/post.butex.ac.uk)
* [smtps.butex.ac.uk](https://www.virustotal.com/gui/domain/smtps.butex.ac.uk)
* [sniper.butex.ac.uk](https://www.virustotal.com/gui/domain/sniper.butex.ac.uk)
* [vmail.butex.ac.uk](https://www.virustotal.com/gui/domain/vmail.butex.ac.uk)

**Conclusion:** [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk) exhibits a standard operational profile for a university exchange entity. Regular vulnerability management and continuous monitoring are recommended to maintain this benign security posture.

---

## Target (DOMAIN): [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://butex.ac.uk/](https://www.virustotal.com/gui/url/f83ca75c9608770d6d7e1c286794b9432c3078730c3245a260c774f1fdc73a6b) *(Verdict: 0/93 malicious)*
  - [http://www.butex.ac.uk/](https://www.virustotal.com/gui/url/76edcdc2658421be48feb3be1c2dd52d0b636c51e6cc860e47179eab15b4d418) *(Verdict: 0/95 malicious)*
  - [https://www.butex.ac.uk/](https://www.virustotal.com/gui/url/b2c76c5eb53b494a717d5e99c26ce77503295455629f50f34bb6f8eb307a2397) *(Verdict: 0/98 malicious)*
  - [https://butex.ac.uk/](https://www.virustotal.com/gui/url/1395e69822ca75bf823b113548d251f557e8d876de07c85c45f28e349d0e6934) *(Verdict: 0/93 malicious)*
  - [https://butex.ac.uk/scholarships](https://www.virustotal.com/gui/url/ba7d8cea62b2ca96558e497e7d17aaea9d7976a5d57e084dedd6618245324d65) *(Verdict: 0/98 malicious)*
  - [https://butex.ac.uk/about/](https://www.virustotal.com/gui/url/922fc1f647340da5afee62e0287605186bee9f9ac8f3a6467d1002d31bf01d14) *(Verdict: 0/96 malicious)*
  - [https://butex.ac.uk/full-members/](https://www.virustotal.com/gui/url/f51c16baac38a548585ba3318d76317aa0d4b71624bb778d8de3740cf051bd1b) *(Verdict: 0/96 malicious)*
  - [https://butex.ac.uk/butex-scholarship/a-sustainable-journey/](https://www.virustotal.com/gui/url/9299c5ddecf5f4d4a8aafe6635835e6456c237a863cf0ecb03555a701c2cc78b) *(Verdict: 0/95 malicious)*
  - [https://butex.ac.uk/wp-content/uploads/2022/05/BUTEX-Members-at-NAFSA-2022.pdf](https://www.virustotal.com/gui/url/1706eca04f0829f3a9498a59a3e1211d6f3ffed869c466ad38e8b3159b83ad5c) *(Verdict: 0/90 malicious)*
  - [https://butex.ac.uk/2022-winners/](https://www.virustotal.com/gui/url/7bb87b21ec223dc8cc9d619a4401aa70b1799854e027a7e1bbd7aa9772475135) *(Verdict: 0/90 malicious)*
  - [https://butex.ac.uk/scholarships/](https://www.virustotal.com/gui/url/085e73a371391faf79fd783dd8c9c8bec11b7c7a7b2939825380db4c73caea30) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [194.1.147.63](https://www.virustotal.com/gui/ip-address/194.1.147.63) *(Date: 2026-03-03)*
  - [194.1.147.49](https://www.virustotal.com/gui/ip-address/194.1.147.49) *(Date: 2026-02-16)*
  - [194.1.147.12](https://www.virustotal.com/gui/ip-address/194.1.147.12) *(Date: 2021-11-05)*
  - [194.1.147.48](https://www.virustotal.com/gui/ip-address/194.1.147.48) *(Date: 2021-11-05)*
  - [185.151.30.162](https://www.virustotal.com/gui/ip-address/185.151.30.162) *(Date: 2020-01-18)*
  - [185.151.28.162](https://www.virustotal.com/gui/ip-address/185.151.28.162) *(Date: 2019-11-19)*
  - [91.102.64.132](https://www.virustotal.com/gui/ip-address/91.102.64.132) *(Date: 2018-08-21)*
  - [91.102.64.134](https://www.virustotal.com/gui/ip-address/91.102.64.134) *(Date: 2015-04-10)*
- **Subdomains**:
  - [butex.ac.uk](https://www.virustotal.com/gui/domain/butex.ac.uk)
  - [mail9.butex.ac.uk](https://www.virustotal.com/gui/domain/mail9.butex.ac.uk)
  - [mailhost.butex.ac.uk](https://www.virustotal.com/gui/domain/mailhost.butex.ac.uk)
  - [mx7.butex.ac.uk](https://www.virustotal.com/gui/domain/mx7.butex.ac.uk)
  - [outmail.butex.ac.uk](https://www.virustotal.com/gui/domain/outmail.butex.ac.uk)
  - [mx1.butex.ac.uk](https://www.virustotal.com/gui/domain/mx1.butex.ac.uk)
  - [mx4.butex.ac.uk](https://www.virustotal.com/gui/domain/mx4.butex.ac.uk)
  - [vmail.butex.ac.uk](https://www.virustotal.com/gui/domain/vmail.butex.ac.uk)
  - [email.butex.ac.uk](https://www.virustotal.com/gui/domain/email.butex.ac.uk)
  - [auth.butex.ac.uk](https://www.virustotal.com/gui/domain/auth.butex.ac.uk)
  - [post.butex.ac.uk](https://www.virustotal.com/gui/domain/post.butex.ac.uk)
  - [mail10.butex.ac.uk](https://www.virustotal.com/gui/domain/mail10.butex.ac.uk)
  - [sniper.butex.ac.uk](https://www.virustotal.com/gui/domain/sniper.butex.ac.uk)
  - [smtps.butex.ac.uk](https://www.virustotal.com/gui/domain/smtps.butex.ac.uk)
  - [mta.butex.ac.uk](https://www.virustotal.com/gui/domain/mta.butex.ac.uk)
---