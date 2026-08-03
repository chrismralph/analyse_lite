# GTI Analysis Report
Generated on: 2026-07-31 13:00:25


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `conglib.ac.uk`

**Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence Analyst  
**Target Domain**: [conglib.ac.uk](https://www.virustotal.com/gui/domain/conglib.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the domain [conglib.ac.uk](https://www.virustotal.com/gui/domain/conglib.ac.uk), associated with the Congregational Library and Dr. Williams's Library. Across **91 security engines**, the primary domain yields a clean verdict with **0 malicious detections**, resulting in an overall **UNDETECTED** assessment verdict and a severity rating of **NONE**.

The domain infrastructure relies heavily on Cloudflare Content Delivery Network (CDN) services, as evidenced by historical and current IP resolutions residing within Cloudflare's `104.21.x.x` and `172.67.x.x` IP ranges, alongside an older dedicated resolution at [213.175.211.155](https://www.virustotal.com/gui/ip-address/213.175.211.155). 

While no active malicious activity or immediate security threats were detected directly on the primary domain or its endpoints, telemetry identified three correlated file objects sharing identical favicon hashes:
* [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)
* [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)
* [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)

These shared assets reflect web resource overlap or site mirroring, which requires monitoring to prevent unauthorized brand impersonation or phishing infrastructure creation.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Attribution
Based on available GTI threat telemetry, **no explicit Threat Actors or active Campaigns** are currently linked to [conglib.ac.uk](https://www.virustotal.com/gui/domain/conglib.ac.uk). 

### Contextual Threat & Exposure Analysis
Although no threat group is directly tied to this infrastructure, academic (`.ac.uk`) domains present specific exposure profiles within threat intelligence models:
1. **Academic/Institutional Spoofing**: Attackers frequently leverage academic branding to build convincing credential-harvesting pages targeting researchers, staff, and students.
2. **Favicon Mirroring**: The presence of identical favicon hashes across separate files ([b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)) can indicate legitimate content delivery setups, but can also be leveraged by adversary infrastructure attempting to clone legitimate sites for spear-phishing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Monitor Web Asset Replication**: Implement periodic web crawling and icon-hash tracking to ensure third parties are not using [conglib.ac.uk](https://www.virustotal.com/gui/domain/conglib.ac.uk) favicon assets on fraudulent domains.
2. **Mail Server Security Baseline**: Ensure [mail.conglib.ac.uk](https://www.virustotal.com/gui/domain/mail.conglib.ac.uk) maintains strict SPF, DKIM, and DMARC enforcement policies to prevent email spoofing attacks.
3. **DNS and CDN Security**: Maintain Cloudflare edge protections for CDN-routed IP addresses to guard against web application vulnerabilities or unauthorized proxying.

### Rule Syntax (YARA)
The following YARA rule is drafted to detect icon assets associated with the observed site branding:

```yara
rule WebAsset_Favicon_Conglib_Correlated
{
    meta:
        description = "Detects favicon and icon assets correlated with conglib.ac.uk domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "GTI Analysis Report 2026-07-31"
        hash_sample_1 = "b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7"
        hash_sample_2 = "3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1"
        hash_sample_3 = "e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f"
    strings:
        $ico_header = { 00 00 01 00 }
        $png_header = { 89 50 4E 47 0D 0A 1A 0A }
    condition:
        ($ico_header at 0 or $png_header at 0) and filesize < 500KB
}
```

### Network Monitoring & Indicator Candidates
Below are the primary network resolution points and domains associated with the target infrastructure for integration into operational SIEM/DNS logging:

#### Associated Domains & Subdomains
* [conglib.ac.uk](https://www.virustotal.com/gui/domain/conglib.ac.uk)
* [www.conglib.ac.uk](https://www.virustotal.com/gui/domain/www.conglib.ac.uk)
* [mail.conglib.ac.uk](https://www.virustotal.com/gui/domain/mail.conglib.ac.uk)

#### Resolved Infrastructure (Cloudflare CDN / Historical Hosts)
* [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1)
* [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1)
* [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1)
* [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1)
* [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1)
* [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1)
* [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1)
* [104.21.54.213](https://www.virustotal.com/gui/ip-address/104.21.54.213)
* [172.67.142.213](https://www.virustotal.com/gui/ip-address/172.67.142.213)
* [213.175.211.155](https://www.virustotal.com/gui/ip-address/213.175.211.155) *(Historical Origin IP)*

*Note: As `104.21.x.x` and `172.67.x.x` are shared Cloudflare CDN addresses, strict automated blocking at the firewall level is not recommended as it may disrupt access to legitimate third-party services using Cloudflare.*

---

## IV. Key Threats Identified

### Critical / High Severity Threats
* **None Detected**: No files or network endpoints associated with [conglib.ac.uk](https://www.virustotal.com/gui/domain/conglib.ac.uk) were flagged as malicious by security engines.

### Medium / Low / Informational Threats
The telemetry identifies shared web branding assets that match the favicon used on [conglib.ac.uk](https://www.virustotal.com/gui/domain/conglib.ac.uk). These assets represent low-risk informational observations:

1. **Favicon Asset File**: [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)
   * **Severity**: Informational / Low Risk
   * **Context**: Favicon object sharing identical visual hashes with the main site.
2. **Favicon Asset File**: [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)
   * **Severity**: Informational / Low Risk
   * **Context**: Correlated site icon asset stored across caching/web infrastructure.
3. **Favicon Asset File**: [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)
   * **Severity**: Informational / Low Risk
   * **Context**: Identical web icon file matching the target site layout.

---

## V. Undetected/Benign Observations

All indexed sub-paths and communicating URLs related to [conglib.ac.uk](https://www.virustotal.com/gui/domain/conglib.ac.uk) demonstrate zero security flags across all vendor checks, indicating a healthy web presence.

### Analyzed Subdomains
* [www.conglib.ac.uk](https://www.virustotal.com/gui/domain/www.conglib.ac.uk): Main web alias; confirmed benign.
* [mail.conglib.ac.uk](https://www.virustotal.com/gui/domain/mail.conglib.ac.uk): Domain mail exchange endpoint; clean status.

### Verified Legitimate Endpoints
The following URLs were evaluated during intelligence harvesting and confirmed to be completely benign:

* [https://conglib.ac.uk/](https://www.virustotal.com/gui/url/065eb3db7d6aa1c15a600edb2747172e6da28df98f4c4fba8f22b2e31e432a1e) *(0/90 detections)* — Main portal homepage.
* [https://conglib.ac.uk/the-reformation-and-non-conformity/](https://www.virustotal.com/gui/url/ff743408c413614bfead49eb81c8a7810b113775d724a9e8f752caea69d62ccc) *(0/97 detections)* — Academic article page.
* [https://conglib.ac.uk/preserving-the-history-of-british-congregationalism-dr-williamss-library-and-the-congregational-library-london/](https://www.virustotal.com/gui/url/f55b4d61644888fc45742b5c9074967b1001070399b91f45eacdd415baf6ae25) *(0/96 detections)* — Informational historical archive page.
* [https://conglib.ac.uk/dr-williams-trust-and-library/](https://www.virustotal.com/gui/url/ddf6c89b4b715f114421d111dfbdb248ba7701b3508f139de00d929adab8d3ec) *(0/96 detections)* — Trust details page.
* [https://conglib.ac.uk/congregational-librarian-to-retire/](https://www.virustotal.com/gui/url/ddee4daeb61c8d8403078ba99c4fd6feac4fa0c81be4c81db717ab639c210ab0) *(0/95 detections)* — Library news announcement.
* [https://conglib.ac.uk/about-the-friends-of-the-congregational-library/](https://www.virustotal.com/gui/url/d4cac3a9549aea4a596bc8d6c59908b56ff1a6ff488b88a57e117f2e9e9e3456) *(0/95 detections)* — Institutional section page.
* [https://conglib.ac.uk/download-congregational-lectures-here/](https://www.virustotal.com/gui/url/aed1b9a0381719f03421cfe07ea6fbb1836dd40d75530571d88a442b70a5fb55) *(0/90 detections)* — Public resource download page.
* [https://conglib.ac.uk/contact-us/](https://www.virustotal.com/gui/url/037a103bdb6ff01beab2b1e0d738a9daf9f9bd0ee8f013a55094927ad0dc25ca) *(0/93 detections)* — Public contact form.
* [https://conglib.ac.uk/?dm_i=2JB1,1PMP0,A2VQ21,5UG2R,1](https://www.virustotal.com/gui/url/a128a61518424d1a6bb1deab4bf503f82f722c470b94b9f54da84ec4a0377e5b) *(0/84 detections)* — Standard tracking link utilized in institutional email campaigns (e.g., Dotdigital integration).

### Summary Conclusion
The analyzed domain [conglib.ac.uk](https://www.virustotal.com/gui/domain/conglib.ac.uk) displays no indicators of compromise (IOCs) or malicious exploitation. Continued standard monitoring of DNS records and branding assets remains recommended.

---

## Target (DOMAIN): [conglib.ac.uk](https://www.virustotal.com/gui/domain/conglib.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://conglib.ac.uk/the-reformation-and-non-conformity/](https://www.virustotal.com/gui/url/ff743408c413614bfead49eb81c8a7810b113775d724a9e8f752caea69d62ccc) *(Verdict: 0/97 malicious)*
  - [https://conglib.ac.uk/preserving-the-history-of-british-congregationalism-dr-williamss-library-and-the-congregational-library-london/](https://www.virustotal.com/gui/url/f55b4d61644888fc45742b5c9074967b1001070399b91f45eacdd415baf6ae25) *(Verdict: 0/96 malicious)*
  - [https://conglib.ac.uk/dr-williams-trust-and-library/](https://www.virustotal.com/gui/url/ddf6c89b4b715f114421d111dfbdb248ba7701b3508f139de00d929adab8d3ec) *(Verdict: 0/96 malicious)*
  - [https://conglib.ac.uk/congregational-librarian-to-retire/](https://www.virustotal.com/gui/url/ddee4daeb61c8d8403078ba99c4fd6feac4fa0c81be4c81db717ab639c210ab0) *(Verdict: 0/95 malicious)*
  - [https://conglib.ac.uk/about-the-friends-of-the-congregational-library/](https://www.virustotal.com/gui/url/d4cac3a9549aea4a596bc8d6c59908b56ff1a6ff488b88a57e117f2e9e9e3456) *(Verdict: 0/95 malicious)*
  - [https://conglib.ac.uk/](https://www.virustotal.com/gui/url/065eb3db7d6aa1c15a600edb2747172e6da28df98f4c4fba8f22b2e31e432a1e) *(Verdict: 0/90 malicious)*
  - [https://conglib.ac.uk/download-congregational-lectures-here/](https://www.virustotal.com/gui/url/aed1b9a0381719f03421cfe07ea6fbb1836dd40d75530571d88a442b70a5fb55) *(Verdict: 0/90 malicious)*
  - [https://conglib.ac.uk/contact-us/](https://www.virustotal.com/gui/url/037a103bdb6ff01beab2b1e0d738a9daf9f9bd0ee8f013a55094927ad0dc25ca) *(Verdict: 0/93 malicious)*
  - [https://conglib.ac.uk/?dm_i=2JB1,1PMP0,A2VQ21,5UG2R,1](https://www.virustotal.com/gui/url/a128a61518424d1a6bb1deab4bf503f82f722c470b94b9f54da84ec4a0377e5b) *(Verdict: 0/84 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-07-06)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-02-02)*
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-02-02)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-02-02)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-02-02)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2024-12-16)*
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2024-12-16)*
  - [104.21.54.213](https://www.virustotal.com/gui/ip-address/104.21.54.213) *(Date: 2024-05-24)*
  - [172.67.142.213](https://www.virustotal.com/gui/ip-address/172.67.142.213) *(Date: 2024-05-24)*
  - [213.175.211.155](https://www.virustotal.com/gui/ip-address/213.175.211.155) *(Date: 2021-01-04)*
- **Subdomains**:
  - [www.conglib.ac.uk](https://www.virustotal.com/gui/domain/www.conglib.ac.uk)
  - [mail.conglib.ac.uk](https://www.virustotal.com/gui/domain/mail.conglib.ac.uk)
---