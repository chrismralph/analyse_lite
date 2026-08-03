# GTI Analysis Report
Generated on: 2026-07-31 12:58:23


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis of `cityofbristol.ac.uk`

---

## I. Executive Summary

This report provides an in-depth threat intelligence evaluation of the domain [cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/cityofbristol.ac.uk) and its associated digital infrastructure based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI).

The root domain [cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/cityofbristol.ac.uk) maintains an overall benign assessment with a detection verdict of **0/91** across security vendors, placing its direct domain risk level at **NONE**. However, detailed telemetry reveals two primary vectors of security concern:

1. **Malicious File Network Activity**: A highly malicious executable payload, [d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c.vir (d0807a02931e...)](https://www.virustotal.com/gui/file/d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c) (flagged by **42 out of 54** security engines), was observed communicating directly with the target infrastructure.
2. **Web Application Exploitation / Search Engine Poisoning**: The web application's search functionality is actively targeted by automated Blackhat SEO (Search Engine Optimization) and query injection campaigns promoting online pharmaceutical scams and fraudulent dating services.

Furthermore, historical IP resolutions—including [13.41.86.228](https://www.virustotal.com/gui/ip-address/13.41.86.228), [93.114.185.196](https://www.virustotal.com/gui/ip-address/93.114.185.196), [195.195.220.113](https://www.virustotal.com/gui/ip-address/195.195.220.113), and [195.195.220.93](https://www.virustotal.com/gui/ip-address/195.195.220.93)—along with subdomains revealing internal infrastructure (e.g., Microsoft Exchange servers, Virtual Desktop Infrastructure, and Moodle platforms), indicate an expanded attack surface that requires continuous monitoring and hardened controls.

---

## II. Threat Actors and Campaigns

While no specific named Advanced Persistent Threat (APT) group is explicitly attributed in the immediate dataset, the observed telemetry highlights two distinct operational threat activities:

### 1. Blackhat SEO & Query Injection Spam Campaign
Threat actors are leveraging automated tools to inject malicious search queries into the web application search endpoints of educational domains (`.ac.uk`). By generating dynamically rendered search result pages containing keywords and external hyperlinked domains, actors exploit the high domain authority of academic institutions to manipulate search engine rankings.
* **Observed Exploitation Vectors**:
  * **Pharmaceutical Spam**: Query strings containing links to illegitimate online pharmacies (e.g., `www.Ivermectin-Stromectol.com`).
  * **Dating / Phishing Scams**: Query strings containing repetitive spam promoting redirectors such as `www.datebest.xyz`.

### 2. Payload Communication Activity
An active campaign involves binary payloads communicating with [cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/cityofbristol.ac.uk). File [d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c.vir (d0807a02931e...)](https://www.virustotal.com/gui/file/d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c) initiates network traffic to the target infrastructure. This indicates either malware using academic domains for domain fronting/C2 connectivity checks, or compromised local host activity attempting to reach internal institutional assets.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Web Application Hardening**:
   * Implement input sanitization and strict URL query parameter filtering on the main website search functionality (`/?s=`).
   * Add `NOINDEX, NOFOLLOW` meta tags to dynamically generated search pages to prevent search engines from indexing injected queries.
   * Configure Web Application Firewall (WAF) rules to block HTTP GET requests containing URL patterns associated with external scam domains or emoji spam.

2. **Endpoint & Network Detection**:
   * Deploy the YARA rule provided below across Endpoint Detection and Response (EDR) platforms to detect and isolate instances of the communicating malicious binary.
   * Block outbound egress traffic to external suspicious domains embedded within the search injection parameters.

3. **Subdomain & Attack Surface Management**:
   * Review access controls and security posture for exposed administrative, Exchange, and VDI subdomains (e.g., [ad-ex-mbox2019.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/ad-ex-mbox2019.cityofbristol.ac.uk), [view7.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/view7.cityofbristol.ac.uk)).

---

### YARA Detection Rule

```yara
rule Malware_Communicating_CityOfBristol
{
    meta:
        description = "Detects malicious binaries communicating with target educational infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Telemetry Analysis"
        hash1 = "d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c"
        severity = "High"

    strings:
        $s1 = "cityofbristol.ac.uk" ascii wide nocase
        $mz = { 4D 5A }

    condition:
        $mz at 0 and $s1 and filesize < 10MB
}
```

---

### Network Blocklist Candidates

#### Malicious & Suspicious IPs / Domain Indicators
* **Communicating Payload**: [d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c.vir (d0807a02931e...)](https://www.virustotal.com/gui/file/d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c)
* **Associated IP Addresses**:
  * [13.41.86.228](https://www.virustotal.com/gui/ip-address/13.41.86.228) (Resolution date: 2024-03-23)
  * [93.114.185.196](https://www.virustotal.com/gui/ip-address/93.114.185.196) (Resolution date: 2020-01-20)
  * [195.195.220.113](https://www.virustotal.com/gui/ip-address/195.195.220.113) (Resolution date: 2019-11-04)
  * [195.195.220.93](https://www.virustotal.com/gui/ip-address/195.195.220.93) (Resolution date: 2013-11-17)
* **Embedded Malicious/Spam Domains (Extracted from query injections)**:
  * `www.Ivermectin-Stromectol.com`
  * `www.datebest.xyz`

---

## IV. Key Threats Identified

### High Severity Threats

* **Malicious Communicating File**:
  * **File Reference**: [d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c.vir (d0807a02931e...)](https://www.virustotal.com/gui/file/d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c)
  * **Detection Verdict**: **42/54** Security Vendors Flagged as Malicious.
  * **Analysis**: This executable file maintains active communication with [cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/cityofbristol.ac.uk). Given the high vendor detection rate (77.7%), this file represents a critical threat indicator. It likely serves as a trojanized downloader or information stealer attempting connectivity back to institutional infrastructure or exploiting domain trust.

---

### Medium / Low Severity Threats (SEO Injection Attacks)

* **Pharmaceutical Query Injection URL**:
  * **URL**: [http://cityofbristol.ac.uk/?s=ComprarFexofenadine180-www.Ivermectin-Stromectol.com-DescuentoFarmaciaOnlineComprarFexofenadine180](https://www.virustotal.com/gui/url/8c981235b3328faf76603d6d560dbab63fb7f9c4e76c0c948dd799b7dc348dcb)
  * **Verdict**: 0/88 malicious engines (Unsanitized web input).
  * **Impact**: Exploits site search to index illicit online pharmacy links, damaging domain reputation and potential SEO ranking penalties.

* **Dating / Phishing Fraud Query Injection URL**:
  * **URL**: [http://cityofbristol.ac.uk/?s=+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+www.datebest.xyz+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+BEST+DATING+SITE%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F++%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+www.datebest.xyz+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+BEST+DATING+SITE%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+](https://www.virustotal.com/gui/url/782302a4b852a2b4617bd4e7b909d04f532f587a02798aa7cfb2fbfcf5aa12d8)
  * **Verdict**: 0/87 malicious engines (Unsanitized web input).
  * **Impact**: Injects malicious dating site redirects into public search engine indexing pipelines.

---

## V. Undetected/Benign Observations

### Root Domain & Legitimate Web Endpoints
The core infrastructure of [cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/cityofbristol.ac.uk) is benign and clean across security engines. Key official endpoints evaluated include:
* [https://cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/5831883016ea3ce5f8d6cb264bb818ce05f24af0bc0b4f33b1229377d42563ad) (0/92 malicious)
* [http://cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/bab4cbe260dd98a803ff97e8696d0ed046e36be2dc39bf9d613459a78036c7db) (0/92 malicious)
* [http://www.cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/ef7fd20ba3a4434718b02ea2e710b203ed3d171d25d76f11e6633ad02a144bc7) (0/91 malicious)
* [https://www.cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/e8dd2db5f7383c159001c2ed56f8a59223d4040dc612201f32af4002ed17e691) (0/95 malicious)
* [https://prospectus.cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/2cee7ce78488d217cbd61f9421eb7c0582b1d44358b3d8766d43a9b3982a7533) (0/92 malicious)
* [https://mydocuments.cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/94aaf41b03f461079a506a74eab60bb5c14d9d9ca1e56c1c1be7cf422545d6de) (0/92 malicious)
* [http://stumail.cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/d5c73ec314538f10a6a5b5c8ad9014f05a71757be40790e0976502d4b88dc8ad) (0/97 malicious)
* [https://cityofbristol.ac.uk/news](https://www.virustotal.com/gui/url/a6ba14c28a7b8a37fd8f09af9eeea7fb7601ef147e0793a4860d0bce7b484125) (0/93 malicious)

### Subdomain Attack Surface Analysis
Telemetry identifies 15 subdomains that map out internal organizational infrastructure. While currently clean, these endpoints represent potential targets for external reconnaissance or brute-force attacks:
* **Mail & Exchange Infrastructure**: [ad-ex-mbox2019.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/ad-ex-mbox2019.cityofbristol.ac.uk), [sb-ex-mbox2016.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/sb-ex-mbox2016.cityofbristol.ac.uk), [cg-ex-mbox2016.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/cg-ex-mbox2016.cityofbristol.ac.uk), [autodiscover.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cityofbristol.ac.uk), [ad-expe2.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/ad-expe2.cityofbristol.ac.uk).
* **Virtualization & Remote Access**: [view7.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/view7.cityofbristol.ac.uk) (VMware Horizon/View access node).
* **Learning & Student Platforms**: [cobcmoodle.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/cobcmoodle.cityofbristol.ac.uk), [studentinduction.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/studentinduction.cityofbristol.ac.uk), [guardianportal.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/guardianportal.cityofbristol.ac.uk).
* **Internal Web & Management Applications**: [ad-apps-web-liv.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/ad-apps-web-liv.cityofbristol.ac.uk), [updates.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/updates.cityofbristol.ac.uk), [ns0.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/ns0.cityofbristol.ac.uk), [pro1.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/pro1.cityofbristol.ac.uk), [proengage.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/proengage.cityofbristol.ac.uk), [reportstest.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/reportstest.cityofbristol.ac.uk).

---

## Target (DOMAIN): [cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/cityofbristol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/5831883016ea3ce5f8d6cb264bb818ce05f24af0bc0b4f33b1229377d42563ad) *(Verdict: 0/92 malicious)*
  - [http://cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/bab4cbe260dd98a803ff97e8696d0ed046e36be2dc39bf9d613459a78036c7db) *(Verdict: 0/92 malicious)*
  - [http://www.cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/ef7fd20ba3a4434718b02ea2e710b203ed3d171d25d76f11e6633ad02a144bc7) *(Verdict: 0/91 malicious)*
  - [https://prospectus.cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/2cee7ce78488d217cbd61f9421eb7c0582b1d44358b3d8766d43a9b3982a7533) *(Verdict: 0/92 malicious)*
  - [https://mydocuments.cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/94aaf41b03f461079a506a74eab60bb5c14d9d9ca1e56c1c1be7cf422545d6de) *(Verdict: 0/92 malicious)*
  - [https://www.cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/e8dd2db5f7383c159001c2ed56f8a59223d4040dc612201f32af4002ed17e691) *(Verdict: 0/95 malicious)*
  - [http://stumail.cityofbristol.ac.uk/](https://www.virustotal.com/gui/url/d5c73ec314538f10a6a5b5c8ad9014f05a71757be40790e0976502d4b88dc8ad) *(Verdict: 0/97 malicious)*
  - [https://cityofbristol.ac.uk/news](https://www.virustotal.com/gui/url/a6ba14c28a7b8a37fd8f09af9eeea7fb7601ef147e0793a4860d0bce7b484125) *(Verdict: 0/93 malicious)*
  - [http://cityofbristol.ac.uk/?s=ComprarFexofenadine180-www.Ivermectin-Stromectol.com-DescuentoFarmaciaOnlineComprarFexofenadine180](https://www.virustotal.com/gui/url/8c981235b3328faf76603d6d560dbab63fb7f9c4e76c0c948dd799b7dc348dcb) *(Verdict: 0/88 malicious)*
  - [http://cityofbristol.ac.uk/?s=+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+www.datebest.xyz+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+BEST+DATING+SITE%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+Online+dating+is+not+for+men+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F++%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+www.datebest.xyz+%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+BEST+DATING+SITE%F0%9F%AA%80%E2%9D%A4%EF%B8%8F%EF%B8%8F+](https://www.virustotal.com/gui/url/782302a4b852a2b4617bd4e7b909d04f532f587a02798aa7cfb2fbfcf5aa12d8) *(Verdict: 0/87 malicious)*
- **Communicating Malicious Files**:
  - [d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c.vir (d0807a02931e...)](https://www.virustotal.com/gui/file/d0807a02931e76b6f1c21b7f1d482c00579c103fc87bde9ba356fd63b9e50a2c) *(Verdict: 42/54 malicious)*
- **IP / Domain Resolutions**:
  - [13.41.86.228](https://www.virustotal.com/gui/ip-address/13.41.86.228) *(Date: 2024-03-23)*
  - [93.114.185.196](https://www.virustotal.com/gui/ip-address/93.114.185.196) *(Date: 2020-01-20)*
  - [195.195.220.113](https://www.virustotal.com/gui/ip-address/195.195.220.113) *(Date: 2019-11-04)*
  - [195.195.220.93](https://www.virustotal.com/gui/ip-address/195.195.220.93) *(Date: 2013-11-17)*
- **Subdomains**:
  - [ad-ex-mbox2019.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/ad-ex-mbox2019.cityofbristol.ac.uk)
  - [guardianportal.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/guardianportal.cityofbristol.ac.uk)
  - [ad-apps-web-liv.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/ad-apps-web-liv.cityofbristol.ac.uk)
  - [updates.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/updates.cityofbristol.ac.uk)
  - [autodiscover.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cityofbristol.ac.uk)
  - [sb-ex-mbox2016.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/sb-ex-mbox2016.cityofbristol.ac.uk)
  - [cobcmoodle.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/cobcmoodle.cityofbristol.ac.uk)
  - [ns0.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/ns0.cityofbristol.ac.uk)
  - [pro1.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/pro1.cityofbristol.ac.uk)
  - [cg-ex-mbox2016.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/cg-ex-mbox2016.cityofbristol.ac.uk)
  - [view7.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/view7.cityofbristol.ac.uk)
  - [ad-expe2.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/ad-expe2.cityofbristol.ac.uk)
  - [proengage.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/proengage.cityofbristol.ac.uk)
  - [studentinduction.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/studentinduction.cityofbristol.ac.uk)
  - [reportstest.cityofbristol.ac.uk](https://www.virustotal.com/gui/domain/reportstest.cityofbristol.ac.uk)
---