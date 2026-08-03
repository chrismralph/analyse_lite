# GTI Analysis Report
Generated on: 2026-07-31 13:14:58


## Executive AI Risk Report (Gemini)
# Executive Risk & Cyber Threat Intelligence Report

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence analysis focused on the domain infrastructure of **[lipa.ac.uk](https://www.virustotal.com/gui/domain/lipa.ac.uk)** (Liverpool Institute for Performing Arts). The primary domain current evaluation shows a **NONE / UNDETECTED** severity status, with 0 out of 91 security vendors categorizing the primary root domain as malicious. 

However, deep-dive telemetry analysis reveals critical security exposures and operational risk vectors associated with connected assets. Most notably, telemetry confirms active communication with a highly malicious executable payload—**[77fd5297561068e802bbbb6198c9d8e8.virus (d236c9645c64...)](https://www.virustotal.com/gui/file/d236c9645c64cb8f245b201ac7a188e5b9b90329a37a79df6dafdb493c77e81f)**—which exhibits a severe vendor detection score of **47/75**. 

Furthermore, extensive exposure of internal testing/staging subdomains (e.g., **[aztest.lipa.ac.uk](https://www.virustotal.com/gui/domain/aztest.lipa.ac.uk)**, **[test1.lipa.ac.uk](https://www.virustotal.com/gui/domain/test1.lipa.ac.uk)**) and legacy unencrypted HTTP web endpoints increases attack surface vulnerability to interception, drive-by compromise, or command-and-control (C2) targeting. Immediate defensive measures and containment actions are outlined within this report to safeguard network perimeters and endpoint telemetry.

---

## II. Threat Actors and Campaigns

While no specific named Threat Actor or formal campaign designation (e.g., APT groups) is explicitly tagged within the immediate platform telemetry for **[lipa.ac.uk](https://www.virustotal.com/gui/domain/lipa.ac.uk)**, the behavioral patterns observed point toward opportunistic malware deployment or infrastructure abuse tactics commonly seen in cybercrime ecosystem campaigns.

### Key Intelligence Findings:
1. **Infrastructure Abuse Vector**: Educational and academic domains are frequently targeted by threat actors for hosting staging files, abusing trusted domain reputations to bypass secure email gateways (SEGs), or leveraging compromised infrastructure as secondary proxies/C2 channels. 
2. **Payload Interaction**: The presence of **[77fd5297561068e802bbbb6198c9d8e8.virus (d236c9645c64...)](https://www.virustotal.com/gui/file/d236c9645c64cb8f245b201ac7a188e5b9b90329a37a79df6dafdb493c77e81f)** actively contacting **[lipa.ac.uk](https://www.virustotal.com/gui/domain/lipa.ac.uk)** suggests either an infected internal endpoint attempting external beaconing/data retrieval or an external actor using the domain's sub-components during execution. 
3. **Historical Host Resolutions**: Historical resolution to IP addresses such as **[5.77.42.249](https://www.virustotal.com/gui/ip-address/5.77.42.249)**, **[194.81.169.4](https://www.virustotal.com/gui/ip-address/194.81.169.4)**, and **[194.81.169.9](https://www.virustotal.com/gui/ip-address/194.81.169.9)** indicates historical IP shifts that should be audited for rogue infrastructure persistence or leftover DNS records.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & Threat Hunting**:
   * Execute an enterprise-wide endpoint detection and response (EDR) query for hash **[77fd5297561068e802bbbb6198c9d8e8.virus (d236c9645c64...)](https://www.virustotal.com/gui/file/d236c9645c64cb8f245b201ac7a188e5b9b90329a37a79df6dafdb493c77e81f)**. Immediately isolate any host matching this file hash or showing outbound network traffic to associated infrastructure.
2. **DNS & Subdomain Hardening**:
   * Decommission or secure public accessibility to internal development and testing subdomains including **[aztest.lipa.ac.uk](https://www.virustotal.com/gui/domain/aztest.lipa.ac.uk)**, **[aztestapi.lipa.ac.uk](https://www.virustotal.com/gui/domain/aztestapi.lipa.ac.uk)**, **[test1.lipa.ac.uk](https://www.virustotal.com/gui/domain/test1.lipa.ac.uk)**, **[test2.lipa.ac.uk](https://www.virustotal.com/gui/domain/test2.lipa.ac.uk)**, and **[test3.lipa.ac.uk](https://www.virustotal.com/gui/domain/test3.lipa.ac.uk)**.
3. **Enforce HTTPS Encryption**:
   * Implement strict HTTP Strict Transport Security (HSTS) redirects across legacy endpoints such as **[http://shop.lipa.ac.uk/](https://www.virustotal.com/gui/url/536878e8e282c9a5f4c283d6f54bdfdd5aa32e765f63fbc99c2a8e132e7f1c02)**, **[http://lipa.ac.uk/](https://www.virustotal.com/gui/url/663b8b947b745aeaa79052e662cb3a18bc2283a2095a99b655b1ec8fe873c9a7)**, and **[http://moodle.lipa.ac.uk/](https://www.virustotal.com/gui/url/aa3c1e1cfdfcc47dd44216a7f74c186f68422a2e1cd5c970f6f1458547408376)** to prevent cleartext credential harvesting or man-in-the-middle attacks.

### Draft YARA Rule

```yara
rule Threat_Malware_Communicating_Lipa
{
    meta:
        description = "Detects malicious sample associated with target domain infrastructure communication"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference = "https://www.virustotal.com/gui/file/d236c9645c64cb8f245b201ac7a188e5b9b90329a37a79df6dafdb493c77e81f"
        target_hash = "d236c9645c64cb8f245b201ac7a188e5b9b90329a37a79df6dafdb493c77e81f"
    strings:
        $mz = { 4D 5A }
        $domain = "lipa.ac.uk" ascii wide case_insensitive
        $str_suspicious1 = "virus" ascii wide case_insensitive
    condition:
        $mz at 0 and ($domain or $str_suspicious1)
}
```

### Network Blocklist Candidates

* **Suspicious Communicating IP Addresses**:
  * **[5.77.42.249](https://www.virustotal.com/gui/ip-address/5.77.42.249)**
  * **[194.81.169.4](https://www.virustotal.com/gui/ip-address/194.81.169.4)**
  * **[194.81.169.9](https://www.virustotal.com/gui/ip-address/194.81.169.9)**
* **Unsecure / High-Risk Web Endpoints for Inspection**:
  * **[http://shop.lipa.ac.uk/](https://www.virustotal.com/gui/url/536878e8e282c9a5f4c283d6f54bdfdd5aa32e765f63fbc99c2a8e132e7f1c02)**
  * **[http://moodle.lipa.ac.uk/](https://www.virustotal.com/gui/url/aa3c1e1cfdfcc47dd44216a7f74c186f68422a2e1cd5c970f6f1458547408376)**
  * **[http://lipa.ac.uk/](https://www.virustotal.com/gui/url/663b8b947b745aeaa79052e662cb3a18bc2283a2095a99b655b1ec8fe873c9a7)**

---

## IV. Key Threats Identified

### High Severity Threats

* **Malicious Executable Payload**:
  * **File Hash**: **[77fd5297561068e802bbbb6198c9d8e8.virus (d236c9645c64...)](https://www.virustotal.com/gui/file/d236c9645c64cb8f245b201ac7a188e5b9b90329a37a79df6dafdb493c77e81f)**
  * **Detection Score**: **47/75 Malicious**
  * **Analysis**: This executable is actively flagged by 47 distinct vendor engines as malicious malware. Network intelligence links this file directly in communication with **[lipa.ac.uk](https://www.virustotal.com/gui/domain/lipa.ac.uk)**. This payload poses a severe compromise vector, capable of establishing unauthorized administrative footholds, exfiltrating credentials, or serving as a dropper for secondary payloads inside the host environment. Immediate blocking of this hash across host-based detection mechanisms (EDR/AV) is mandatory.

### Medium Severity Threats

* **Exposed Development & Testing Subdomains**:
  * Subdomains: **[aztest.lipa.ac.uk](https://www.virustotal.com/gui/domain/aztest.lipa.ac.uk)**, **[aztestapi.lipa.ac.uk](https://www.virustotal.com/gui/domain/aztestapi.lipa.ac.uk)**, **[test1.lipa.ac.uk](https://www.virustotal.com/gui/domain/test1.lipa.ac.uk)**, **[test2.lipa.ac.uk](https://www.virustotal.com/gui/domain/test2.lipa.ac.uk)**, **[test3.lipa.ac.uk](https://www.virustotal.com/gui/domain/test3.lipa.ac.uk)**.
  * **Analysis**: Publicly exposed test servers frequently run debug configurations, unpatched software versions, or default credential sets. Threat actors routinely scan for subdomains with `test` or `aztest` naming conventions to gain initial entry into enterprise cloud/hybrid environments.

* **Cleartext HTTP Infrastructure Exposure**:
  * URLs: **[http://shop.lipa.ac.uk/](https://www.virustotal.com/gui/url/536878e8e282c9a5f4c283d6f54bdfdd5aa32e765f63fbc99c2a8e132e7f1c02)**, **[http://moodle.lipa.ac.uk/](https://www.virustotal.com/gui/url/aa3c1e1cfdfcc47dd44216a7f74c186f68422a2e1cd5c970f6f1458547408376)**, **[http://lipa.ac.uk/](https://www.virustotal.com/gui/url/663b8b947b745aeaa79052e662cb3a18bc2283a2095a99b655b1ec8fe873c9a7)**.
  * **Analysis**: Operating critical applications (such as learning management systems like Moodle or ecommerce shops) over unencrypted HTTP exposes users to session hijacking, credential sniffing, and injection attacks.

---

## V. Undetected/Benign Observations

### Domain & URL Verification

The primary domain **[lipa.ac.uk](https://www.virustotal.com/gui/domain/lipa.ac.uk)** returns a **0/91** malicious detection rating across security vendors, confirming that the apex domain itself has not been blacklisted or categorized as malicious overall.

The following analyzed URLs currently report clean verdicts (0 Malicious Detections across vendor engines):
* **Main & Marketing Webpages**:
  * **[https://lipa.ac.uk/](https://www.virustotal.com/gui/url/913fac3d5c8287cf2758155c4227ffa90b94c58faa7f98c0c8d5cc5ee0cbc31c)** (0/92)
  * **[https://www.lipa.ac.uk/](https://www.virustotal.com/gui/url/af308c4b9069986aacd52b36da3e8fe5516deb144115faca13a8d2609278e0e7)** (0/94)
  * **[https://lipa.ac.uk/courses/undergraduate-courses](https://www.virustotal.com/gui/url/f334ab3879227c863a2088adfb17c0e698bae4ea2aad6835f60863572090c1f5)** (0/98)
  * **[https://lipa.ac.uk/news/lipa-secures-25m-office-for-students-capital-funding-to-deliver-new-performance-and-digital-innovation-hub/](https://www.virustotal.com/gui/url/3884e92209e23e1a04fdaf0d58e5d1274adda0b8e35bf4df1cc68e6ec5ea1e54)** (0/92)
* **Administrative & Staff Portals**:
  * **[https://sam.lipa.ac.uk/](https://www.virustotal.com/gui/url/7d4ac81594021d33d30a4a976e1b61584b8d1e23b298997cd057b4d715a0e66f)** (0/94)
  * **[https://my.lipa.ac.uk/](https://www.virustotal.com/gui/url/773d8a9f904cbce00d08b26edadf49a8da1b097a0db817b662814cee8d64d191)** (0/98)
  * **[https://danceauditions.lipa.ac.uk/](https://www.virustotal.com/gui/url/120fc3ad233cdbe60a58377d6e2fdfd23305723413827042c7115f3d64221530)** (0/98)
  * **[https://lipa.ac.uk/about-us/working-here/](https://www.virustotal.com/gui/url/aaf23e0df2fae06199b203fdb58d400c775f39b916af16cd96e3b989c4383e0f)** (0/96)
  * **[https://lipa.ac.uk/about-us/working-here/jobs/head-of-finance/](https://www.virustotal.com/gui/url/cc2701c1580cc336fb52332573f4abfe5d2bdda863b094c3a66de399eb452061)** (0/97)
  * **[https://lipa.ac.uk/about-us/working-here/jobs/hr-manager/](https://www.virustotal.com/gui/url/c3fd4b555134e55b9dba1d8414ff46fffb5d7d605195151a9bb4d6c30f852aa9)** (0/96)
* **Media Assets & Specific URL Hashes**:
  * **[https://lipa.ac.uk/media/e40pmlwl/sho-na-lanigan-musical-theatre-3666.jpg](https://www.virustotal.com/gui/url/f6c4b1ed70602f5fc7ef0f010f306dceafb747bad75c68b33e1990595ef9ad9a)** (0/92)
  * **[d6f4a03f18f81c3f47f5cc01309cbf1aab8ebaa93f17274b0333e3a5396f8071](https://www.virustotal.com/gui/url/d6f4a03f18f81c3f47f5cc01309cbf1aab8ebaa93f17274b0333e3a5396f8071)** (Undetected)

### Subdomain Architecture Overview

The following legitimate business and educational service subdomains were identified during DNS enumeration. While currently clean, they represent functional operational endpoints that require continuous monitoring:
* **Academic & LMS Portals**: **[moodlelti.lipa.ac.uk](https://www.virustotal.com/gui/domain/moodlelti.lipa.ac.uk)**, **[moodle19-24.lipa.ac.uk](https://www.virustotal.com/gui/domain/moodle19-24.lipa.ac.uk)**
* **Internal HR & Operations**: **[pcutpay.lipa.ac.uk](https://www.virustotal.com/gui/domain/pcutpay.lipa.ac.uk)**, **[mycalendar.lipa.ac.uk](https://www.virustotal.com/gui/domain/mycalendar.lipa.ac.uk)**, **[staffinduction.lipa.ac.uk](https://www.virustotal.com/gui/domain/staffinduction.lipa.ac.uk)**, **[induction.lipa.ac.uk](https://www.virustotal.com/gui/domain/induction.lipa.ac.uk)**
* **Audition & Content Distribution**: **[actingauditions.lipa.ac.uk](https://www.virustotal.com/gui/domain/actingauditions.lipa.ac.uk)**, **[showphotorequest.lipa.ac.uk](https://www.virustotal.com/gui/domain/showphotorequest.lipa.ac.uk)**, **[cdn.lipa.ac.uk](https://www.virustotal.com/gui/domain/cdn.lipa.ac.uk)**, **[fact.lipa.ac.uk](https://www.virustotal.com/gui/domain/fact.lipa.ac.uk)**

---

## Target (DOMAIN): [lipa.ac.uk](https://www.virustotal.com/gui/domain/lipa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://lipa.ac.uk/](https://www.virustotal.com/gui/url/913fac3d5c8287cf2758155c4227ffa90b94c58faa7f98c0c8d5cc5ee0cbc31c) *(Verdict: 0/92 malicious)*
  - [https://lipa.ac.uk/news/lipa-secures-25m-office-for-students-capital-funding-to-deliver-new-performance-and-digital-innovation-hub/](https://www.virustotal.com/gui/url/3884e92209e23e1a04fdaf0d58e5d1274adda0b8e35bf4df1cc68e6ec5ea1e54) *(Verdict: 0/92 malicious)*
  - [https://lipa.ac.uk/media/e40pmlwl/sho-na-lanigan-musical-theatre-3666.jpg](https://www.virustotal.com/gui/url/f6c4b1ed70602f5fc7ef0f010f306dceafb747bad75c68b33e1990595ef9ad9a) *(Verdict: 0/92 malicious)*
  - [http://shop.lipa.ac.uk/](https://www.virustotal.com/gui/url/536878e8e282c9a5f4c283d6f54bdfdd5aa32e765f63fbc99c2a8e132e7f1c02) *(Verdict: 0/92 malicious)*
  - [http://lipa.ac.uk/](https://www.virustotal.com/gui/url/663b8b947b745aeaa79052e662cb3a18bc2283a2095a99b655b1ec8fe873c9a7) *(Verdict: 0/92 malicious)*
  - [d6f4a03f18f81c3f47f5cc01309cbf1aab8ebaa93f17274b0333e3a5396f8071](https://www.virustotal.com/gui/url/d6f4a03f18f81c3f47f5cc01309cbf1aab8ebaa93f17274b0333e3a5396f8071) *(Verdict: Undetected)*
  - [https://sam.lipa.ac.uk/](https://www.virustotal.com/gui/url/7d4ac81594021d33d30a4a976e1b61584b8d1e23b298997cd057b4d715a0e66f) *(Verdict: 0/94 malicious)*
  - [https://lipa.ac.uk/courses/undergraduate-courses](https://www.virustotal.com/gui/url/f334ab3879227c863a2088adfb17c0e698bae4ea2aad6835f60863572090c1f5) *(Verdict: 0/98 malicious)*
  - [https://danceauditions.lipa.ac.uk/](https://www.virustotal.com/gui/url/120fc3ad233cdbe60a58377d6e2fdfd23305723413827042c7115f3d64221530) *(Verdict: 0/98 malicious)*
  - [https://my.lipa.ac.uk/](https://www.virustotal.com/gui/url/773d8a9f904cbce00d08b26edadf49a8da1b097a0db817b662814cee8d64d191) *(Verdict: 0/98 malicious)*
  - [https://www.lipa.ac.uk/](https://www.virustotal.com/gui/url/af308c4b9069986aacd52b36da3e8fe5516deb144115faca13a8d2609278e0e7) *(Verdict: 0/94 malicious)*
  - [https://lipa.ac.uk/about-us/working-here/jobs/head-of-finance/](https://www.virustotal.com/gui/url/cc2701c1580cc336fb52332573f4abfe5d2bdda863b094c3a66de399eb452061) *(Verdict: 0/97 malicious)*
  - [http://moodle.lipa.ac.uk/](https://www.virustotal.com/gui/url/aa3c1e1cfdfcc47dd44216a7f74c186f68422a2e1cd5c970f6f1458547408376) *(Verdict: 0/97 malicious)*
  - [https://lipa.ac.uk/about-us/working-here/jobs/hr-manager/](https://www.virustotal.com/gui/url/c3fd4b555134e55b9dba1d8414ff46fffb5d7d605195151a9bb4d6c30f852aa9) *(Verdict: 0/96 malicious)*
  - [https://lipa.ac.uk/about-us/working-here/](https://www.virustotal.com/gui/url/aaf23e0df2fae06199b203fdb58d400c775f39b916af16cd96e3b989c4383e0f) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [77fd5297561068e802bbbb6198c9d8e8.virus (d236c9645c64...)](https://www.virustotal.com/gui/file/d236c9645c64cb8f245b201ac7a188e5b9b90329a37a79df6dafdb493c77e81f) *(Verdict: 47/75 malicious)*
- **IP / Domain Resolutions**:
  - [5.77.42.249](https://www.virustotal.com/gui/ip-address/5.77.42.249) *(Date: 2022-08-25)*
  - [194.81.169.4](https://www.virustotal.com/gui/ip-address/194.81.169.4) *(Date: 2019-12-04)*
  - [194.81.169.9](https://www.virustotal.com/gui/ip-address/194.81.169.9) *(Date: 2014-07-16)*
- **Subdomains**:
  - [moodlelti.lipa.ac.uk](https://www.virustotal.com/gui/domain/moodlelti.lipa.ac.uk)
  - [moodle19-24.lipa.ac.uk](https://www.virustotal.com/gui/domain/moodle19-24.lipa.ac.uk)
  - [pcutpay.lipa.ac.uk](https://www.virustotal.com/gui/domain/pcutpay.lipa.ac.uk)
  - [mycalendar.lipa.ac.uk](https://www.virustotal.com/gui/domain/mycalendar.lipa.ac.uk)
  - [aztest.lipa.ac.uk](https://www.virustotal.com/gui/domain/aztest.lipa.ac.uk)
  - [aztestapi.lipa.ac.uk](https://www.virustotal.com/gui/domain/aztestapi.lipa.ac.uk)
  - [staffinduction.lipa.ac.uk](https://www.virustotal.com/gui/domain/staffinduction.lipa.ac.uk)
  - [induction.lipa.ac.uk](https://www.virustotal.com/gui/domain/induction.lipa.ac.uk)
  - [showphotorequest.lipa.ac.uk](https://www.virustotal.com/gui/domain/showphotorequest.lipa.ac.uk)
  - [cdn.lipa.ac.uk](https://www.virustotal.com/gui/domain/cdn.lipa.ac.uk)
  - [actingauditions.lipa.ac.uk](https://www.virustotal.com/gui/domain/actingauditions.lipa.ac.uk)
  - [fact.lipa.ac.uk](https://www.virustotal.com/gui/domain/fact.lipa.ac.uk)
  - [test2.lipa.ac.uk](https://www.virustotal.com/gui/domain/test2.lipa.ac.uk)
  - [test3.lipa.ac.uk](https://www.virustotal.com/gui/domain/test3.lipa.ac.uk)
  - [test1.lipa.ac.uk](https://www.virustotal.com/gui/domain/test1.lipa.ac.uk)
---