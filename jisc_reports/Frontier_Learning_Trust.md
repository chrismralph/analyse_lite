# GTI Analysis Report
Generated on: 2026-07-31 13:06:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Assessment

## I. Executive Summary

This Executive Risk Report provides a comprehensive Threat Intelligence analysis of the digital infrastructure associated with educational targets: **[frontierlearningtrust.ac.uk](https://www.virustotal.com/gui/domain/frontierlearningtrust.ac.uk)**, **[iclms.ac.uk](https://www.virustotal.com/gui/domain/iclms.ac.uk)**, **[imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/imperialmathsschool.ac.uk)**, and **[woodhouse.ac.uk](https://www.virustotal.com/gui/domain/woodhouse.ac.uk)**.

### Key Intelligence Findings:
* **Clean Security Posture Across Assessment Target**: Across all 91+ security vendor engines evaluated on VirusTotal/GTI, 100% of the primary target domains and sub-resources returned a verdict of **UNDETECTED** with a severity rating of **NONE**.
* **Hosting Infrastructure Consolidation**: The primary targets resolve to shared underlying IP infrastructure, primarily hosted on **[46.17.91.240](https://www.virustotal.com/gui/ip-address/46.17.91.240)**. Secondary resolving IPs include **[46.17.91.171](https://www.virustotal.com/gui/ip-address/46.17.91.171)**, **[46.17.89.166](https://www.virustotal.com/gui/ip-address/46.17.89.166)**, **[46.17.89.147](https://www.virustotal.com/gui/ip-address/46.17.89.147)**, and **[34.248.224.29](https://www.virustotal.com/gui/ip-address/34.248.224.29)**.
* **Shared Web Branding & Asset Overlaps**: **[iclms.ac.uk](https://www.virustotal.com/gui/domain/iclms.ac.uk)** and **[imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/imperialmathsschool.ac.uk)** exhibit identical favicon resource hash correlations across eight tracked file artifacts. This confirms shared web Content Management Systems (CMS) or centralized branding templates across the trust.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on current VirusTotal and GTI telemetry, **no specific APT groups, threat actors, or active malicious campaigns** are attributed to these target domains or their resolving infrastructure. 

### Risk Analysis & Potential Campaign Exposure
While no malicious activity is currently detected, institutional educational domains face persistent targeting risks:
1. **Phishing & Brand Impersonation**: Because **[iclms.ac.uk](https://www.virustotal.com/gui/domain/iclms.ac.uk)** and **[imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/imperialmathsschool.ac.uk)** share favicon assets, threat actors targeting student or staff credentials could clone these site assets to deploy convincing credential harvesting portals.
2. **Infrastructure Co-location Risk**: Multi-tenant shared infrastructure (such as IP **[46.17.91.240](https://www.virustotal.com/gui/ip-address/46.17.91.240)**) presents collateral risk if neighboring hosted sites on the same provider subnet are compromised.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Brand Protection & Favicon Monitoring**: Implement proactive web-scraping and domain registration monitoring for lookalike domains copying the shared favicon hashes.
2. **Subdomain Hardening**: Review public access and authentication mechanisms for administrative subdomains such as **[dashboard.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/dashboard.woodhouse.ac.uk)**, **[autodiscover.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.woodhouse.ac.uk)**, and **[enroltest.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/enroltest.woodhouse.ac.uk)**.
3. **Continuous Monitoring of Infrastructure**: Set up alert triggers on firewall and EDR solutions for unexpected traffic anomalies involving resolving IPs.

### YARA Detection Rule
The following rule detects correlated favicon and asset artifacts associated with these educational entities to protect against unauthorized web-site cloning or typosquatting:

```yara
rule Educational_Trust_Branding_Asset_Detection {
    meta:
        description = "Detects web assets and favicon files linked to Frontier Learning Trust educational domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational / Asset Monitoring"
    strings:
        $fav_hash_1 = "e93c163ff9cd14788f0775d4fc66d9331d0936e0d0f186f3f7aa1d3138dc9902" ascii wide
        $fav_hash_2 = "6e26719f304d02a988c5af519e852064928f82b802b8fa10114a571a85929a5a" ascii wide
        $fav_hash_3 = "9bcc34801c41dd67d73e1bb7324ef21b68421dc4b394a23476b5a7b9cc5130fb" ascii wide
        $fav_hash_4 = "35362cdd4a38076dd63a6f45dce67078eee999c5442ec310ff73cb5749197b6e" ascii wide
        $domain_1 = "frontierlearningtrust.ac.uk" ascii wide
        $domain_2 = "iclms.ac.uk" ascii wide
        $domain_3 = "imperialmathsschool.ac.uk" ascii wide
        $domain_4 = "woodhouse.ac.uk" ascii wide
    condition:
        any of ($fav_hash_*) or any of ($domain_*)
}
```

### Network Monitoring & Blocklist Candidates

#### Associated Infrastructure IPs:
* **[46.17.91.240](https://www.virustotal.com/gui/ip-address/46.17.91.240)** (Shared Primary Web Server)
* **[46.17.91.171](https://www.virustotal.com/gui/ip-address/46.17.91.171)** (Historical / Secondary Resolution)
* **[46.17.89.166](https://www.virustotal.com/gui/ip-address/46.17.89.166)** (Historical Resolution)
* **[46.17.89.147](https://www.virustotal.com/gui/ip-address/46.17.89.147)** (Historical Resolution)
* **[34.248.224.29](https://www.virustotal.com/gui/ip-address/34.248.224.29)** (Secondary Web Infrastructure)

#### Assessed Domains and Subdomains:
* **[frontierlearningtrust.ac.uk](https://www.virustotal.com/gui/domain/frontierlearningtrust.ac.uk)**
  * **[www.frontierlearningtrust.ac.uk](https://www.virustotal.com/gui/domain/www.frontierlearningtrust.ac.uk)**
  * **[2025.frontierlearningtrust.ac.uk](https://www.virustotal.com/gui/domain/2025.frontierlearningtrust.ac.uk)**
* **[iclms.ac.uk](https://www.virustotal.com/gui/domain/iclms.ac.uk)**
  * **[www.iclms.ac.uk](https://www.virustotal.com/gui/domain/www.iclms.ac.uk)**
* **[imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/imperialmathsschool.ac.uk)**
  * **[www.imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/www.imperialmathsschool.ac.uk)**
  * **[2025.imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/2025.imperialmathsschool.ac.uk)**
* **[woodhouse.ac.uk](https://www.virustotal.com/gui/domain/woodhouse.ac.uk)**
  * **[college.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/college.woodhouse.ac.uk)**
  * **[lettings.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/lettings.woodhouse.ac.uk)**
  * **[enrol.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/enrol.woodhouse.ac.uk)**
  * **[enroltest.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/enroltest.woodhouse.ac.uk)**
  * **[parents.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/parents.woodhouse.ac.uk)**
  * **[dashboard.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/dashboard.woodhouse.ac.uk)**
  * **[gw.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/gw.woodhouse.ac.uk)**
  * **[autodiscover.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.woodhouse.ac.uk)**
  * **[edu1.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/edu1.woodhouse.ac.uk)**
  * **[inetcom1.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/inetcom1.woodhouse.ac.uk)**
  * **[workshop2.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/workshop2.woodhouse.ac.uk)**
  * **[url7490.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/url7490.woodhouse.ac.uk)**
  * **[url195.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/url195.woodhouse.ac.uk)**
  * **[2025.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/2025.woodhouse.ac.uk)**

---

## IV. Key Threats Identified

No file artifacts within the evaluated telemetry were flagged as malicious by vendor security engines. However, for threat hunting and brand protection, eight correlated lookalike site files (favicon/branding assets) associated with **[iclms.ac.uk](https://www.virustotal.com/gui/domain/iclms.ac.uk)** and **[imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/imperialmathsschool.ac.uk)** have been categorized below:

### High Risk Threats
* *None Identified*

### Medium Risk Threats
* *None Identified*

### Low / Informational Risk (Correlated Site Assets)
The following files represent web favicons and site resources. While benign, they serve as unique identity indicators for monitoring spoofing attempts:
1. **[e93c163ff9cd14788f0775d4fc66d9331d0936e0d0f186f3f7aa1d3138dc9902](https://www.virustotal.com/gui/file/e93c163ff9cd14788f0775d4fc66d9331d0936e0d0f186f3f7aa1d3138dc9902)** (Favicon Asset)
2. **[6e26719f304d02a988c5af519e852064928f82b802b8fa10114a571a85929a5a](https://www.virustotal.com/gui/file/6e26719f304d02a988c5af519e852064928f82b802b8fa10114a571a85929a5a)** (Favicon Asset)
3. **[9bcc34801c41dd67d73e1bb7324ef21b68421dc4b394a23476b5a7b9cc5130fb](https://www.virustotal.com/gui/file/9bcc34801c41dd67d73e1bb7324ef21b68421dc4b394a23476b5a7b9cc5130fb)** (Favicon Asset)
4. **[35362cdd4a38076dd63a6f45dce67078eee999c5442ec310ff73cb5749197b6e](https://www.virustotal.com/gui/file/35362cdd4a38076dd63a6f45dce67078eee999c5442ec310ff73cb5749197b6e)** (Favicon Asset)
5. **[d6bee4c9bc2606c546c57566f573162a55af49c17e3518c41199a23d5a73cafd](https://www.virustotal.com/gui/file/d6bee4c9bc2606c546c57566f573162a55af49c17e3518c41199a23d5a73cafd)** (Favicon Asset)
6. **[278e564346c3fc7dfb4aeaad6c0eff0d053cded1b7f08b3ac872167b62f579f0](https://www.virustotal.com/gui/file/278e564346c3fc7dfb4aeaad6c0eff0d053cded1b7f08b3ac872167b62f579f0)** (Favicon Asset)
7. **[0bc36fe7779ee315e6b1c133ff60b8b65932a52b08642b6ab8e2433ad8f1c2bf](https://www.virustotal.com/gui/file/0bc36fe7779ee315e6b1c133ff60b8b65932a52b08642b6ab8e2433ad8f1c2bf)** (Favicon Asset)
8. **[1efa336b69a4f17ed02106e5a6888eea9dc5d8ca438cc846e00bcb915c67bda9](https://www.virustotal.com/gui/file/1efa336b69a4f17ed02106e5a6888eea9dc5d8ca438cc846e00bcb915c67bda9)** (Favicon Asset)

---

## V. Undetected/Benign Observations

### Analysis of Assessed Domains & Web Endpoint URLs

All contacted HTTP/HTTPS web endpoints mapped to these domains are assessed as clean/benign:

1. **Frontier Learning Trust Infrastructure**:
   * Domain: **[frontierlearningtrust.ac.uk](https://www.virustotal.com/gui/domain/frontierlearningtrust.ac.uk)** (Verdict: 0/91)
   * Main URL: **[https://www.frontierlearningtrust.ac.uk/](https://www.virustotal.com/gui/url/b6f01311d76a4ec7f290226ee931ede866575aa4e68a89fd9ee263b8a174486f)** (Verdict: 0/96)

2. **Imperial College London Mathematics School Infrastructure**:
   * Domain: **[iclms.ac.uk](https://www.virustotal.com/gui/domain/iclms.ac.uk)** (Verdict: 0/91)
   * Domain: **[imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/imperialmathsschool.ac.uk)** (Verdict: 0/91)
   * HTTP Endpoints:
     * **[http://www.iclms.ac.uk/](https://www.virustotal.com/gui/url/bdbf033e764e111ba0d731e8dd673e3f71e6dbb40b87e826006c66eecbe6097f)** (0/92)
     * **[http://iclms.ac.uk/](https://www.virustotal.com/gui/url/b4c1b7932fd7acc577556727f99a4fd609c8988ea67b00d8f8e839bd01b69dd7)** (0/97)
     * **[https://www.imperialmathsschool.ac.uk/](https://www.virustotal.com/gui/url/fbacfd609b2b81640e97c88028ee7e668398da4110c16282a4cfc84ea2ef2eb9)** (0/92)
     * **[http://www.imperialmathsschool.ac.uk/](https://www.virustotal.com/gui/url/9961d62afdb8697aaebb052069fb4c3fc91573c3bfc4614bd41d8777e9b1a8a1)** (0/94)
     * **[https://imperialmathsschool.ac.uk/](https://www.virustotal.com/gui/url/2e70689c859f3986fb0b9b372f7ffa2cab29aa20c119edecbb7aa30358b0a539)** (0/98)
     * **[http://imperialmathsschool.ac.uk/](https://www.virustotal.com/gui/url/74aef71da6759515a926c6566e63168aaf7961e6ac641af3c423a1102e6d370d)** (0/96)

3. **Woodhouse College Infrastructure**:
   * Domain: **[woodhouse.ac.uk](https://www.virustotal.com/gui/domain/woodhouse.ac.uk)** (Verdict: 0/91)
   * Main Portals & Sub-Services:
     * **[https://www.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/7c742555dc4199f2c8dd28188968f45ceb1332019966641e9b48e3e79d3c569b)** (0/92)
     * **[https://woodhouse.ac.uk/](https://www.virustotal.com/gui/url/5a7db8d89a7c2ff6c10ca50323f54b9af9ddd173434a845ee78f11269f9dd196)** (0/93)
     * **[https://college.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/35a80f895db8567148d5bf6ff19062805003a5bf83e51c0bd1d1da0f841c09ee)** (0/92)
     * **[https://lettings.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/576285179fe9496a9154e6b4aa75a9a855b33c8294b666b5d90eed46553537f2)** (0/94)
     * **[http://www.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/0edce14c9e1a572841339fb3d3aad3b3ec62ded4502c6f47331cecec9eccd577)** (0/98)
     * **[http://woodhouse.ac.uk/](https://www.virustotal.com/gui/url/25f0a6fbf0b4e852c37e1086812836644dfae243b330f9b34eb3bb356760e90d)** (0/93)
     * **[https://parents.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/bf4ba9effdf3b2862fc4e2ad8b61170a1b9b5c8ecab0f81227b0e5240a9ecd11)** (0/97)
     * **[http://parents.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/cf99cdedb0802db2990b294a19b31c1a7c3008758453d3ddd421f359c47f9f59)** (0/97)
     * **[https://dashboard.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/34ccd5b530970ea9929910b4d27a0433886879ea7814bc218524d865f72d80e9)** (0/96)
     * **[https://est.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/c00b2950d7043fee33e5c1db3d823090e51c6bf649ba8bda134db40cb2f5f0ae)** (0/96)

### Conclusion
The target educational domains exhibit a healthy security baseline with zero security vendor detections. Continuous monitoring using the provided YARA rule and network IOC list is recommended to maintain threat vigilance and prevent brand spoofing against students and staff.

---

## Target (DOMAIN): [frontierlearningtrust.ac.uk](https://www.virustotal.com/gui/domain/frontierlearningtrust.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.frontierlearningtrust.ac.uk/](https://www.virustotal.com/gui/url/b6f01311d76a4ec7f290226ee931ede866575aa4e68a89fd9ee263b8a174486f) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [46.17.91.240](https://www.virustotal.com/gui/ip-address/46.17.91.240) *(Date: 2025-06-17)*
  - [46.17.89.166](https://www.virustotal.com/gui/ip-address/46.17.89.166) *(Date: 2020-11-11)*
- **Subdomains**:
  - [2025.frontierlearningtrust.ac.uk](https://www.virustotal.com/gui/domain/2025.frontierlearningtrust.ac.uk)
  - [www.frontierlearningtrust.ac.uk](https://www.virustotal.com/gui/domain/www.frontierlearningtrust.ac.uk)
---
## Target (DOMAIN): [iclms.ac.uk](https://www.virustotal.com/gui/domain/iclms.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [e93c163ff9cd14788f0775d4fc66d9331d0936e0d0f186f3f7aa1d3138dc9902](https://www.virustotal.com/gui/file/e93c163ff9cd14788f0775d4fc66d9331d0936e0d0f186f3f7aa1d3138dc9902) (Type: FILE)
  - [6e26719f304d02a988c5af519e852064928f82b802b8fa10114a571a85929a5a](https://www.virustotal.com/gui/file/6e26719f304d02a988c5af519e852064928f82b802b8fa10114a571a85929a5a) (Type: FILE)
  - [9bcc34801c41dd67d73e1bb7324ef21b68421dc4b394a23476b5a7b9cc5130fb](https://www.virustotal.com/gui/file/9bcc34801c41dd67d73e1bb7324ef21b68421dc4b394a23476b5a7b9cc5130fb) (Type: FILE)
  - [35362cdd4a38076dd63a6f45dce67078eee999c5442ec310ff73cb5749197b6e](https://www.virustotal.com/gui/file/35362cdd4a38076dd63a6f45dce67078eee999c5442ec310ff73cb5749197b6e) (Type: FILE)
  - [d6bee4c9bc2606c546c57566f573162a55af49c17e3518c41199a23d5a73cafd](https://www.virustotal.com/gui/file/d6bee4c9bc2606c546c57566f573162a55af49c17e3518c41199a23d5a73cafd) (Type: FILE)
  - [278e564346c3fc7dfb4aeaad6c0eff0d053cded1b7f08b3ac872167b62f579f0](https://www.virustotal.com/gui/file/278e564346c3fc7dfb4aeaad6c0eff0d053cded1b7f08b3ac872167b62f579f0) (Type: FILE)
  - [0bc36fe7779ee315e6b1c133ff60b8b65932a52b08642b6ab8e2433ad8f1c2bf](https://www.virustotal.com/gui/file/0bc36fe7779ee315e6b1c133ff60b8b65932a52b08642b6ab8e2433ad8f1c2bf) (Type: FILE)
  - [1efa336b69a4f17ed02106e5a6888eea9dc5d8ca438cc846e00bcb915c67bda9](https://www.virustotal.com/gui/file/1efa336b69a4f17ed02106e5a6888eea9dc5d8ca438cc846e00bcb915c67bda9) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.iclms.ac.uk/](https://www.virustotal.com/gui/url/bdbf033e764e111ba0d731e8dd673e3f71e6dbb40b87e826006c66eecbe6097f) *(Verdict: 0/92 malicious)*
  - [http://iclms.ac.uk/](https://www.virustotal.com/gui/url/b4c1b7932fd7acc577556727f99a4fd609c8988ea67b00d8f8e839bd01b69dd7) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [46.17.91.240](https://www.virustotal.com/gui/ip-address/46.17.91.240) *(Date: 2025-10-07)*
  - [46.17.91.171](https://www.virustotal.com/gui/ip-address/46.17.91.171) *(Date: 2020-12-17)*
- **Subdomains**:
  - [www.iclms.ac.uk](https://www.virustotal.com/gui/domain/www.iclms.ac.uk)
---
## Target (DOMAIN): [imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/imperialmathsschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [e93c163ff9cd14788f0775d4fc66d9331d0936e0d0f186f3f7aa1d3138dc9902](https://www.virustotal.com/gui/file/e93c163ff9cd14788f0775d4fc66d9331d0936e0d0f186f3f7aa1d3138dc9902) (Type: FILE)
  - [6e26719f304d02a988c5af519e852064928f82b802b8fa10114a571a85929a5a](https://www.virustotal.com/gui/file/6e26719f304d02a988c5af519e852064928f82b802b8fa10114a571a85929a5a) (Type: FILE)
  - [9bcc34801c41dd67d73e1bb7324ef21b68421dc4b394a23476b5a7b9cc5130fb](https://www.virustotal.com/gui/file/9bcc34801c41dd67d73e1bb7324ef21b68421dc4b394a23476b5a7b9cc5130fb) (Type: FILE)
  - [35362cdd4a38076dd63a6f45dce67078eee999c5442ec310ff73cb5749197b6e](https://www.virustotal.com/gui/file/35362cdd4a38076dd63a6f45dce67078eee999c5442ec310ff73cb5749197b6e) (Type: FILE)
  - [d6bee4c9bc2606c546c57566f573162a55af49c17e3518c41199a23d5a73cafd](https://www.virustotal.com/gui/file/d6bee4c9bc2606c546c57566f573162a55af49c17e3518c41199a23d5a73cafd) (Type: FILE)
  - [278e564346c3fc7dfb4aeaad6c0eff0d053cded1b7f08b3ac872167b62f579f0](https://www.virustotal.com/gui/file/278e564346c3fc7dfb4aeaad6c0eff0d053cded1b7f08b3ac872167b62f579f0) (Type: FILE)
  - [0bc36fe7779ee315e6b1c133ff60b8b65932a52b08642b6ab8e2433ad8f1c2bf](https://www.virustotal.com/gui/file/0bc36fe7779ee315e6b1c133ff60b8b65932a52b08642b6ab8e2433ad8f1c2bf) (Type: FILE)
  - [1efa336b69a4f17ed02106e5a6888eea9dc5d8ca438cc846e00bcb915c67bda9](https://www.virustotal.com/gui/file/1efa336b69a4f17ed02106e5a6888eea9dc5d8ca438cc846e00bcb915c67bda9) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.imperialmathsschool.ac.uk/](https://www.virustotal.com/gui/url/fbacfd609b2b81640e97c88028ee7e668398da4110c16282a4cfc84ea2ef2eb9) *(Verdict: 0/92 malicious)*
  - [http://www.imperialmathsschool.ac.uk/](https://www.virustotal.com/gui/url/9961d62afdb8697aaebb052069fb4c3fc91573c3bfc4614bd41d8777e9b1a8a1) *(Verdict: 0/94 malicious)*
  - [https://imperialmathsschool.ac.uk/](https://www.virustotal.com/gui/url/2e70689c859f3986fb0b9b372f7ffa2cab29aa20c119edecbb7aa30358b0a539) *(Verdict: 0/98 malicious)*
  - [http://imperialmathsschool.ac.uk/](https://www.virustotal.com/gui/url/74aef71da6759515a926c6566e63168aaf7961e6ac641af3c423a1102e6d370d) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [46.17.91.240](https://www.virustotal.com/gui/ip-address/46.17.91.240) *(Date: 2025-10-07)*
  - [46.17.91.171](https://www.virustotal.com/gui/ip-address/46.17.91.171) *(Date: 2024-09-12)*
- **Subdomains**:
  - [2025.imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/2025.imperialmathsschool.ac.uk)
  - [www.imperialmathsschool.ac.uk](https://www.virustotal.com/gui/domain/www.imperialmathsschool.ac.uk)
---
## Target (DOMAIN): [woodhouse.ac.uk](https://www.virustotal.com/gui/domain/woodhouse.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/7c742555dc4199f2c8dd28188968f45ceb1332019966641e9b48e3e79d3c569b) *(Verdict: 0/92 malicious)*
  - [https://woodhouse.ac.uk/](https://www.virustotal.com/gui/url/5a7db8d89a7c2ff6c10ca50323f54b9af9ddd173434a845ee78f11269f9dd196) *(Verdict: 0/93 malicious)*
  - [https://college.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/35a80f895db8567148d5bf6ff19062805003a5bf83e51c0bd1d1da0f841c09ee) *(Verdict: 0/92 malicious)*
  - [https://lettings.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/576285179fe9496a9154e6b4aa75a9a855b33c8294b666b5d90eed46553537f2) *(Verdict: 0/94 malicious)*
  - [http://www.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/0edce14c9e1a572841339fb3d3aad3b3ec62ded4502c6f47331cecec9eccd577) *(Verdict: 0/98 malicious)*
  - [http://woodhouse.ac.uk/](https://www.virustotal.com/gui/url/25f0a6fbf0b4e852c37e1086812836644dfae243b330f9b34eb3bb356760e90d) *(Verdict: 0/93 malicious)*
  - [https://parents.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/bf4ba9effdf3b2862fc4e2ad8b61170a1b9b5c8ecab0f81227b0e5240a9ecd11) *(Verdict: 0/97 malicious)*
  - [http://parents.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/cf99cdedb0802db2990b294a19b31c1a7c3008758453d3ddd421f359c47f9f59) *(Verdict: 0/97 malicious)*
  - [https://dashboard.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/34ccd5b530970ea9929910b4d27a0433886879ea7814bc218524d865f72d80e9) *(Verdict: 0/96 malicious)*
  - [https://est.woodhouse.ac.uk/](https://www.virustotal.com/gui/url/c00b2950d7043fee33e5c1db3d823090e51c6bf649ba8bda134db40cb2f5f0ae) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [34.248.224.29](https://www.virustotal.com/gui/ip-address/34.248.224.29) *(Date: 2025-11-16)*
  - [46.17.91.240](https://www.virustotal.com/gui/ip-address/46.17.91.240) *(Date: 2025-05-20)*
  - [46.17.89.147](https://www.virustotal.com/gui/ip-address/46.17.89.147) *(Date: 2019-06-23)*
- **Subdomains**:
  - [woodhouse.ac.uk](https://www.virustotal.com/gui/domain/woodhouse.ac.uk)
  - [url7490.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/url7490.woodhouse.ac.uk)
  - [lettings.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/lettings.woodhouse.ac.uk)
  - [college.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/college.woodhouse.ac.uk)
  - [enrol.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/enrol.woodhouse.ac.uk)
  - [enroltest.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/enroltest.woodhouse.ac.uk)
  - [2025.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/2025.woodhouse.ac.uk)
  - [url195.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/url195.woodhouse.ac.uk)
  - [edu1.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/edu1.woodhouse.ac.uk)
  - [parents.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/parents.woodhouse.ac.uk)
  - [dashboard.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/dashboard.woodhouse.ac.uk)
  - [workshop2.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/workshop2.woodhouse.ac.uk)
  - [gw.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/gw.woodhouse.ac.uk)
  - [autodiscover.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.woodhouse.ac.uk)
  - [inetcom1.woodhouse.ac.uk](https://www.virustotal.com/gui/domain/inetcom1.woodhouse.ac.uk)
---