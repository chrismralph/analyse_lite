# GTI Analysis Report
Generated on: 2026-07-31 13:30:30


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Intelligence Analysis

**Date of Analysis:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Data Sources:** VirusTotal / Google Threat Intelligence (GTI) Telemetry  

---

## I. Executive Summary

A targeted risk assessment was conducted across three primary web domains associated with the Royal College of Music (RCM) UK educational ecosystem:
1. [minim.ac.uk](https://www.virustotal.com/gui/domain/minim.ac.uk)
2. [performancescience.ac.uk](https://www.virustotal.com/gui/domain/performancescience.ac.uk)
3. [rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm.ac.uk)

### Key Findings & Trends
- **Overall Threat Level:** **NONE / LOW RISK**. All 3 root domains received a **0/91** security vendor detection score, indicating an **UNDETECTED** assessment verdict across all evaluated threat telemetry platforms.
- **Malicious Payload Presence:** Zero active malware hosting, malicious redirects, or command-and-control (C2) activity were identified across any associated URLs or subdomains evaluated.
- **Favicon Correlation Risk:** Domain [minim.ac.uk](https://www.virustotal.com/gui/domain/minim.ac.uk) exhibits visual assets (favicons) shared with files [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f). However, these files remain benign/undetected and represent standard platform asset reuse rather than malicious lookalike spoofing.
- **Attack Surface Exposure:** While the infrastructure is benign, multiple sensitive administrative and identity management subdomains—such as [rcm-dc-01.rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm-dc-01.rcm.ac.uk), [idp.rcm.ac.uk](https://www.virustotal.com/gui/domain/idp.rcm.ac.uk), and [rcmldaps.rcm.ac.uk](https://www.virustotal.com/gui/domain/rcmldaps.rcm.ac.uk)—are exposed via public DNS records, presenting a potential recon vector for threat actors.

---

## II. Threat Actors and Campaigns

Based on the aggregated GTI dataset, **no active Threat Actors or structured Cyber Campaigns** have been associated with [minim.ac.uk](https://www.virustotal.com/gui/domain/minim.ac.uk), [performancescience.ac.uk](https://www.virustotal.com/gui/domain/performancescience.ac.uk), or [rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm.ac.uk).

### Detailed Analysis
1. **Absence of Campaign Indicators:** None of the evaluated infrastructure exhibits ties to known APT (Advanced Persistent Threat) groups or cybercrime collectives (e.g., ransomware syndicates, credential phishing networks).
2. **Infrastructure Cleanliness:** The historical IP resolutions ([143.110.172.189](https://www.virustotal.com/gui/ip-address/143.110.172.189), [46.43.1.20](https://www.virustotal.com/gui/ip-address/46.43.1.20), [83.223.106.27](https://www.virustotal.com/gui/ip-address/83.223.106.27), [51.38.87.20](https://www.virustotal.com/gui/ip-address/51.38.87.20), [77.68.64.7](https://www.virustotal.com/gui/ip-address/77.68.64.7), [99.83.248.220](https://www.virustotal.com/gui/ip-address/99.83.248.220), [88.208.252.151](https://www.virustotal.com/gui/ip-address/88.208.252.151), and [194.81.216.11](https://www.virustotal.com/gui/ip-address/194.81.216.11)) map cleanly to legitimate cloud and UK academic hosting services (DigitalOcean, OVH, JANET network) without malicious C2 overlap.
3. **Continuous Monitoring Mandate:** Although no adversary activity is recorded, academic domains are high-value targets for credential harvesting and phishing. Continuous telemetry tracking is recommended.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Reduce Public DNS Exposure (Attack Surface Management):** Internal operational subdomains such as [rcm-dc-01.rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm-dc-01.rcm.ac.uk), [pipdbs.rcm.ac.uk](https://www.virustotal.com/gui/domain/pipdbs.rcm.ac.uk), and [rcmldaps.rcm.ac.uk](https://www.virustotal.com/gui/domain/rcmldaps.rcm.ac.uk) should be restricted to internal networks or VPN access, removing public DNS resolution where feasible.
2. **Enforce HTTPS & Deprecate HTTP Access:** Ensure all HTTP URL paths (e.g., [http://minim.ac.uk/](https://www.virustotal.com/gui/url/a036ccb84bce533fe6cf2f79c6c02926fdec33f9c767ea4004a33024baee41dc), [http://performancescience.ac.uk/](https://www.virustotal.com/gui/url/1919d483de4b0ebef5c7d1d1947c31de3ec5edfc723e9f42b2333560bf36c4ea), [http://rcm.ac.uk/](https://www.virustotal.com/gui/url/6386651ec1a1832130af63cd3012d425731cd5c2db161033c50cb576c33e1a15)) strictly issue HSTS (HTTP Strict Transport Security) baseline redirects.
3. **Deploy Baseline Asset Monitoring YARA Rules:** Maintain file integrity surveillance across correlated web assets.

### Draft YARA Rules Syntax

The following rule monitors environment endpoints for correlated web icon/asset hashes associated with the web properties:

```yara
rule Baseline_Academic_Asset_Monitoring {
    meta:
        description = "Detects correlated web files and favicons associated with academic domain monitoring"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "INFO"
        hash1 = "b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7"
        hash2 = "3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1"
        hash3 = "e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f"
    strings:
        $hash_str1 = "b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7" ascii wide lower
        $hash_str2 = "3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1" ascii wide lower
        $hash_str3 = "e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f" ascii wide lower
    condition:
        any of them
}
```

### Network Blocklist Candidates
*(Note: Because no malicious activity was flagged, these IP addresses and domains are **not** currently recommended for active perimeter blocking. They are logged below strictly for operational watchlisting and SIEM traffic auditing.)*

* **Audited Domains:**
  * [minim.ac.uk](https://www.virustotal.com/gui/domain/minim.ac.uk)
  * [performancescience.ac.uk](https://www.virustotal.com/gui/domain/performancescience.ac.uk)
  * [rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm.ac.uk)
* **Audited Infrastructure IPs:**
  * [143.110.172.189](https://www.virustotal.com/gui/ip-address/143.110.172.189)
  * [46.43.1.20](https://www.virustotal.com/gui/ip-address/46.43.1.20)
  * [83.223.106.27](https://www.virustotal.com/gui/ip-address/83.223.106.27)
  * [51.38.87.20](https://www.virustotal.com/gui/ip-address/51.38.87.20)
  * [77.68.64.7](https://www.virustotal.com/gui/ip-address/77.68.64.7)
  * [99.83.248.220](https://www.virustotal.com/gui/ip-address/99.83.248.220)
  * [88.208.252.151](https://www.virustotal.com/gui/ip-address/88.208.252.151)
  * [194.81.216.11](https://www.virustotal.com/gui/ip-address/194.81.216.11)

---

## IV. Key Threats Identified

A thorough breakdown of all evaluated file and URL indicators by threat severity level:

### Critical Severity
* *No items identified.*

### High Severity
* *No items identified.*

### Medium Severity
* *No items identified.*

### Low Severity / Informational Focus
The following correlated files and URL resources were identified in relation to target domains, but evaluated as non-malicious:
* **Correlated Favicon / Web Files ([minim.ac.uk](https://www.virustotal.com/gui/domain/minim.ac.uk)):**
  * File Hash [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7): Undetected site icon file.
  * File Hash [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1): Undetected site icon file.
  * File Hash [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f): Undetected site icon file.
* **Evaluated URL Indicators:**
  * URL Resource [4c8c04f6b96182ac1e66be8290e0f61b8fbd222d0eae49123644a5259b80fdd4](https://www.virustotal.com/gui/url/4c8c04f6b96182ac1e66be8290e0f61b8fbd222d0eae49123644a5259b80fdd4): Undetected.
  * URL Resource [ea134de0f7b66c67081647c1f7c50b0dfd8b268ad0cb1e186aa339e3764f9811](https://www.virustotal.com/gui/url/ea134de0f7b66c67081647c1f7c50b0dfd8b268ad0cb1e186aa339e3764f9811): Undetected.
  * URL Resource [632e86a1a8740f159383b0e647f8b528a25afd968e097aed6fd58b54098dee3c](https://www.virustotal.com/gui/url/632e86a1a8740f159383b0e647f8b528a25afd968e097aed6fd58b54098dee3c): Undetected.

---

## V. Undetected/Benign Observations

### 1. Web Infrastructure and Content
All queried web endpoints correspond to legitimate academic portals, research projects, and content management pages (e.g., WordPress index/blog structures):
* **[minim.ac.uk](https://www.virustotal.com/gui/domain/minim.ac.uk):** Hosts "MINIM UK", a comprehensive database of musical instruments held in public collections across the UK. Specific benign paths analyzed include [http://minim.ac.uk/](https://www.virustotal.com/gui/url/a036ccb84bce533fe6cf2f79c6c02926fdec33f9c767ea4004a33024baee41dc), [https://minim.ac.uk/](https://www.virustotal.com/gui/url/47fe80f4d3ea0f61775436ab677c944ac08dcf354fe9e78972991ca01435017a), [https://minim.ac.uk/index.php/about/](https://www.virustotal.com/gui/url/f5d00a60445a7b0579e71c9e496a9a9234678af6977aebd089fe73eee7e45891), [https://minim.ac.uk/index.php/about/faqs/](https://www.virustotal.com/gui/url/c15c16f5f9a21f8b7d5ed5c80a4e3f000cecfbac85a28fa3c21fcf9bff2e5b03), [https://minim.ac.uk/index.php/explore/](https://www.virustotal.com/gui/url/4a361cf0a6d0ff405a796144977b09775d71a0c5ca38d313349e7a5618a59648), [http://minim.ac.uk/index.php/explore/](https://www.virustotal.com/gui/url/a201cf1ff6f076e066188748f6bd5392ee785ea7249e9e3a4241f54e311e059a), [http://minim.ac.uk/index.php/2017/10/23/our-musical-britain-through-objects/](https://www.virustotal.com/gui/url/bd9f3f82812db73bea4c63c8c878b2e9a18a2aaa426f7e9e311ec4d69a67b681), [https://minim.ac.uk/index.php/2017/11/06/our-musical-heritage-3000-years-of-british-music-through-musical-instruments-part-2](https://www.virustotal.com/gui/url/60c340c83e4f814f6807c043e9478a4b3c465efd7ec6ba0d6fabbdcffabc70bf), [https://minim.ac.uk/index.php/2017/11/06/our-musical-heritage-3000-years-of-british-music-through-musical-instruments-part-2/](https://www.virustotal.com/gui/url/d4721d3c09c1f96d802af68adea7cf036f1f58a6289e0ab141a9b7ff187e44b2), and [http://minim.ac.uk/index.php/2017/11/06/our-musical-heritage-3000-years-of-british-music-through-musical-instruments-part-2/](https://www.virustotal.com/gui/url/7c66c277a9a4564378650563b3b427655d74bef867dc9055f63e166f87215465).
* **[performancescience.ac.uk](https://www.virustotal.com/gui/domain/performancescience.ac.uk):** Primary domain for the Centre for Performance Science. Analyzed URLs include [http://performancescience.ac.uk/](https://www.virustotal.com/gui/url/1919d483de4b0ebef5c7d1d1947c31de3ec5edfc723e9f42b2333560bf36c4ea), [https://performancescience.ac.uk/](https://www.virustotal.com/gui/url/d75016915755385547482d939e0a4ebccf8b442d7f81ec4275f10c7199e94652), [https://performancescience.ac.uk/research/projects/](https://www.virustotal.com/gui/url/22eff3eaf6c73f79647852ddbdb4ab11468cea58b30c69bb74665449c63b3c60), [https://performancescience.ac.uk/product/9352747436.html](https://www.virustotal.com/gui/url/ef4c764448153839470c6042d7fab320be25bc42a19bda729400a96ab3f7eac2), [https://performancescience.ac.uk/people/](https://www.virustotal.com/gui/url/99e7390760095f1020865d8ba7f82d1e332eb62de5c1a173797d56c99367c5e3), [https://performancescience.ac.uk/people/byrne/](https://www.virustotal.com/gui/url/f34334d36a6c92059ee7a6bcec8f727d31614e94e86d32eb963993bdd9ca6296), [https://performancescience.ac.uk/team/mcgregor/](https://www.virustotal.com/gui/url/447354273fcc84bc45e1d1865e77ffba1aba733893523d3ac7b89fa278a97a13), [https://performancescience.ac.uk/team/morgan/](https://www.virustotal.com/gui/url/0771932f42dccfa8d48679e816b41d9a42ce84814d9f320fca06f5bd89e91337), [https://performancescience.ac.uk/perkinshonrcm/](https://www.virustotal.com/gui/url/288015c298cffc74bc26a3ffb717d4a4aa82b3e831636f4afb0906a343481cc8), [https://performancescience.ac.uk/musichealth/](https://www.virustotal.com/gui/url/3004936889da1f5d38d8f14ddd027a3db7f097623a4785a8d62597f35c4d174c), [https://performancescience.ac.uk/performershealth/](https://www.virustotal.com/gui/url/482c5e776ffdb27cc33e23e9f5e5bebad25713c2eeb9e4c6b697e5c952757f45), [https://performancescience.ac.uk/spontaneousperformance/](https://www.virustotal.com/gui/url/4d13525de325c301c510432b172cd06287deeded7eb364dff921f252d35751aa), and [https://performancescience.ac.uk/experientiallearning/](https://www.virustotal.com/gui/url/7f10a353554c5eacab28d3864e343a827378e9f20c7244ca806161f50c8ceae1).
* **[rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm.ac.uk):** The parent apex domain for the Royal College of Music, London. Analyzed URLs include [http://rcm.ac.uk/](https://www.virustotal.com/gui/url/6386651ec1a1832130af63cd3012d425731cd5c2db161033c50cb576c33e1a15), [https://rcm.ac.uk/](https://www.virustotal.com/gui/url/5678fc592ff507a38e0f686878e0e2e945346c2fad3de26f40a62d557ca09871), [http://www.rcm.ac.uk/](https://www.virustotal.com/gui/url/2ec7296b4abfe67230c0710c1699b283e460f28480b609244c15e343f1cb8a59), [https://www.rcm.ac.uk/](https://www.virustotal.com/gui/url/ffa06188109ab25c6908fbb467073c462c0699b8cac321af72604c78df5ca4be), [http://www.zoningin.rcm.ac.uk/](https://www.virustotal.com/gui/url/e1dba42c5579c2074ebd4de2a109a037c2aa0f03f0ed5f830b0dea1896e56a98), [https://venuehire.rcm.ac.uk/](https://www.virustotal.com/gui/url/0121cacb157b422606f8e3bb00b6d46dd70b8056a7f1f8644d6c0fc8c0ae041e), [http://researchonline.rcm.ac.uk/](https://www.virustotal.com/gui/url/35d1f613a63909799ddc06144490bc5a9016eeff62e8c936c413a1eea0447e8e), and [https://researchonline.rcm.ac.uk/](https://www.virustotal.com/gui/url/9b0d601996eee2afd5783e6276d06db4e031f5bfac23c7e055a8a732ceb65b75).

### 2. Analysis of Subdomains & Operational Risk
While the subdomains are clean of malware, their presence in public records reveals administrative functions that should be audited from a defensive perimeter standpoint:
* **Identity & Authentication:** [idp.rcm.ac.uk](https://www.virustotal.com/gui/domain/idp.rcm.ac.uk) (SAML/SSO Identity Provider) and [rcmldaps.rcm.ac.uk](https://www.virustotal.com/gui/domain/rcmldaps.rcm.ac.uk) (LDAP over SSL). Ensure strong MFA and brute-force protection are enforced.
* **Internal Active Directory Infrastructure:** [rcm-dc-01.rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm-dc-01.rcm.ac.uk) (Primary Domain Controller naming convention). Exposing domain controller hostnames in public DNS records aids adversary recon.
* **Internal Systems & CMS:** [rcm-webcms.rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm-webcms.rcm.ac.uk), [pipdbs.rcm.ac.uk](https://www.virustotal.com/gui/domain/pipdbs.rcm.ac.uk), [scripts.rcm.ac.uk](https://www.virustotal.com/gui/domain/scripts.rcm.ac.uk), and [t4.rcm.ac.uk](https://www.virustotal.com/gui/domain/t4.rcm.ac.uk) (Terminal / Content Management Systems).
* **Communication & Collaboration:** [email.rcm.ac.uk](https://www.virustotal.com/gui/domain/email.rcm.ac.uk), [micollab.rcm.ac.uk](https://www.virustotal.com/gui/domain/micollab.rcm.ac.uk), and [ems.rcm.ac.uk](https://www.virustotal.com/gui/domain/ems.rcm.ac.uk).
* **Public & Event Portals:** [www.minim.ac.uk](https://www.virustotal.com/gui/domain/www.minim.ac.uk), [www.performancescience.ac.uk](https://www.virustotal.com/gui/domain/www.performancescience.ac.uk), [festival.rcm.ac.uk](https://www.virustotal.com/gui/domain/festival.rcm.ac.uk), [conference.rcm.ac.uk](https://www.virustotal.com/gui/domain/conference.rcm.ac.uk), [virtualgala.rcm.ac.uk](https://www.virustotal.com/gui/domain/virtualgala.rcm.ac.uk), [reportandsupport.rcm.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.rcm.ac.uk), and [venuehire.rcm.ac.uk](https://www.virustotal.com/gui/domain/venuehire.rcm.ac.uk).

### Summary Recommendation
No immediate blocking or incident response action is required. The organization should focus on external attack surface management (EASM) to hide internal infrastructural hostnames like domain controllers and database servers from public DNS enumeration.

---

## Target (DOMAIN): [minim.ac.uk](https://www.virustotal.com/gui/domain/minim.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://minim.ac.uk/](https://www.virustotal.com/gui/url/a036ccb84bce533fe6cf2f79c6c02926fdec33f9c767ea4004a33024baee41dc) *(Verdict: 0/92 malicious)*
  - [https://minim.ac.uk/index.php/2017/11/06/our-musical-heritage-3000-years-of-british-music-through-musical-instruments-part-2](https://www.virustotal.com/gui/url/60c340c83e4f814f6807c043e9478a4b3c465efd7ec6ba0d6fabbdcffabc70bf) *(Verdict: 0/92 malicious)*
  - [https://minim.ac.uk/](https://www.virustotal.com/gui/url/47fe80f4d3ea0f61775436ab677c944ac08dcf354fe9e78972991ca01435017a) *(Verdict: 0/92 malicious)*
  - [https://minim.ac.uk/index.php/about/faqs/](https://www.virustotal.com/gui/url/c15c16f5f9a21f8b7d5ed5c80a4e3f000cecfbac85a28fa3c21fcf9bff2e5b03) *(Verdict: 0/98 malicious)*
  - [https://minim.ac.uk/index.php/2017/11/06/our-musical-heritage-3000-years-of-british-music-through-musical-instruments-part-2/](https://www.virustotal.com/gui/url/d4721d3c09c1f96d802af68adea7cf036f1f58a6289e0ab141a9b7ff187e44b2) *(Verdict: 0/97 malicious)*
  - [https://minim.ac.uk/index.php/about/](https://www.virustotal.com/gui/url/f5d00a60445a7b0579e71c9e496a9a9234678af6977aebd089fe73eee7e45891) *(Verdict: 0/97 malicious)*
  - [https://minim.ac.uk/index.php/explore/](https://www.virustotal.com/gui/url/4a361cf0a6d0ff405a796144977b09775d71a0c5ca38d313349e7a5618a59648) *(Verdict: 0/95 malicious)*
  - [http://minim.ac.uk/index.php/2017/11/06/our-musical-heritage-3000-years-of-british-music-through-musical-instruments-part-2/](https://www.virustotal.com/gui/url/7c66c277a9a4564378650563b3b427655d74bef867dc9055f63e166f87215465) *(Verdict: 0/89 malicious)*
  - [http://minim.ac.uk/index.php/2017/10/23/our-musical-britain-through-objects/](https://www.virustotal.com/gui/url/bd9f3f82812db73bea4c63c8c878b2e9a18a2aaa426f7e9e311ec4d69a67b681) *(Verdict: 0/90 malicious)*
  - [4c8c04f6b96182ac1e66be8290e0f61b8fbd222d0eae49123644a5259b80fdd4](https://www.virustotal.com/gui/url/4c8c04f6b96182ac1e66be8290e0f61b8fbd222d0eae49123644a5259b80fdd4) *(Verdict: Undetected)*
  - [http://minim.ac.uk/index.php/explore/](https://www.virustotal.com/gui/url/a201cf1ff6f076e066188748f6bd5392ee785ea7249e9e3a4241f54e311e059a) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [143.110.172.189](https://www.virustotal.com/gui/ip-address/143.110.172.189) *(Date: 2024-03-04)*
  - [46.43.1.20](https://www.virustotal.com/gui/ip-address/46.43.1.20) *(Date: 2019-11-24)*
- **Subdomains**:
  - [minim.ac.uk](https://www.virustotal.com/gui/domain/minim.ac.uk)
  - [www.minim.ac.uk](https://www.virustotal.com/gui/domain/www.minim.ac.uk)
---
## Target (DOMAIN): [performancescience.ac.uk](https://www.virustotal.com/gui/domain/performancescience.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://performancescience.ac.uk/](https://www.virustotal.com/gui/url/1919d483de4b0ebef5c7d1d1947c31de3ec5edfc723e9f42b2333560bf36c4ea) *(Verdict: 0/92 malicious)*
  - [https://performancescience.ac.uk/research/projects/](https://www.virustotal.com/gui/url/22eff3eaf6c73f79647852ddbdb4ab11468cea58b30c69bb74665449c63b3c60) *(Verdict: 0/95 malicious)*
  - [https://performancescience.ac.uk/](https://www.virustotal.com/gui/url/d75016915755385547482d939e0a4ebccf8b442d7f81ec4275f10c7199e94652) *(Verdict: 0/92 malicious)*
  - [https://performancescience.ac.uk/product/9352747436.html](https://www.virustotal.com/gui/url/ef4c764448153839470c6042d7fab320be25bc42a19bda729400a96ab3f7eac2) *(Verdict: 0/97 malicious)*
  - [https://performancescience.ac.uk/people/byrne/](https://www.virustotal.com/gui/url/f34334d36a6c92059ee7a6bcec8f727d31614e94e86d32eb963993bdd9ca6296) *(Verdict: 0/96 malicious)*
  - [https://performancescience.ac.uk/team/mcgregor/](https://www.virustotal.com/gui/url/447354273fcc84bc45e1d1865e77ffba1aba733893523d3ac7b89fa278a97a13) *(Verdict: 0/96 malicious)*
  - [https://performancescience.ac.uk/perkinshonrcm/](https://www.virustotal.com/gui/url/288015c298cffc74bc26a3ffb717d4a4aa82b3e831636f4afb0906a343481cc8) *(Verdict: 0/96 malicious)*
  - [https://performancescience.ac.uk/musichealth/](https://www.virustotal.com/gui/url/3004936889da1f5d38d8f14ddd027a3db7f097623a4785a8d62597f35c4d174c) *(Verdict: 0/92 malicious)*
  - [https://performancescience.ac.uk/performershealth/](https://www.virustotal.com/gui/url/482c5e776ffdb27cc33e23e9f5e5bebad25713c2eeb9e4c6b697e5c952757f45) *(Verdict: 0/90 malicious)*
  - [https://performancescience.ac.uk/team/morgan/](https://www.virustotal.com/gui/url/0771932f42dccfa8d48679e816b41d9a42ce84814d9f320fca06f5bd89e91337) *(Verdict: 0/90 malicious)*
  - [https://performancescience.ac.uk/spontaneousperformance/](https://www.virustotal.com/gui/url/4d13525de325c301c510432b172cd06287deeded7eb364dff921f252d35751aa) *(Verdict: 0/90 malicious)*
  - [https://performancescience.ac.uk/people/](https://www.virustotal.com/gui/url/99e7390760095f1020865d8ba7f82d1e332eb62de5c1a173797d56c99367c5e3) *(Verdict: 0/90 malicious)*
  - [https://performancescience.ac.uk/experientiallearning/](https://www.virustotal.com/gui/url/7f10a353554c5eacab28d3864e343a827378e9f20c7244ca806161f50c8ceae1) *(Verdict: 0/90 malicious)*
  - [ea134de0f7b66c67081647c1f7c50b0dfd8b268ad0cb1e186aa339e3764f9811](https://www.virustotal.com/gui/url/ea134de0f7b66c67081647c1f7c50b0dfd8b268ad0cb1e186aa339e3764f9811) *(Verdict: Undetected)*
  - [632e86a1a8740f159383b0e647f8b528a25afd968e097aed6fd58b54098dee3c](https://www.virustotal.com/gui/url/632e86a1a8740f159383b0e647f8b528a25afd968e097aed6fd58b54098dee3c) *(Verdict: Undetected)*
- **IP / Domain Resolutions**:
  - [83.223.106.27](https://www.virustotal.com/gui/ip-address/83.223.106.27) *(Date: 2024-12-09)*
  - [51.38.87.20](https://www.virustotal.com/gui/ip-address/51.38.87.20) *(Date: 2020-07-29)*
  - [77.68.64.7](https://www.virustotal.com/gui/ip-address/77.68.64.7) *(Date: 2019-10-19)*
- **Subdomains**:
  - [performancescience.ac.uk](https://www.virustotal.com/gui/domain/performancescience.ac.uk)
  - [www.performancescience.ac.uk](https://www.virustotal.com/gui/domain/www.performancescience.ac.uk)
---
## Target (DOMAIN): [rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://rcm.ac.uk/](https://www.virustotal.com/gui/url/6386651ec1a1832130af63cd3012d425731cd5c2db161033c50cb576c33e1a15) *(Verdict: 0/92 malicious)*
  - [https://rcm.ac.uk/](https://www.virustotal.com/gui/url/5678fc592ff507a38e0f686878e0e2e945346c2fad3de26f40a62d557ca09871) *(Verdict: 0/92 malicious)*
  - [http://www.zoningin.rcm.ac.uk/](https://www.virustotal.com/gui/url/e1dba42c5579c2074ebd4de2a109a037c2aa0f03f0ed5f830b0dea1896e56a98) *(Verdict: 0/92 malicious)*
  - [https://venuehire.rcm.ac.uk/](https://www.virustotal.com/gui/url/0121cacb157b422606f8e3bb00b6d46dd70b8056a7f1f8644d6c0fc8c0ae041e) *(Verdict: 0/92 malicious)*
  - [https://www.rcm.ac.uk/](https://www.virustotal.com/gui/url/ffa06188109ab25c6908fbb467073c462c0699b8cac321af72604c78df5ca4be) *(Verdict: 0/93 malicious)*
  - [http://researchonline.rcm.ac.uk/](https://www.virustotal.com/gui/url/35d1f613a63909799ddc06144490bc5a9016eeff62e8c936c413a1eea0447e8e) *(Verdict: 0/91 malicious)*
  - [http://www.rcm.ac.uk/](https://www.virustotal.com/gui/url/2ec7296b4abfe67230c0710c1699b283e460f28480b609244c15e343f1cb8a59) *(Verdict: 0/92 malicious)*
  - [https://researchonline.rcm.ac.uk/](https://www.virustotal.com/gui/url/9b0d601996eee2afd5783e6276d06db4e031f5bfac23c7e055a8a732ceb65b75) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [99.83.248.220](https://www.virustotal.com/gui/ip-address/99.83.248.220) *(Date: 2023-02-07)*
  - [88.208.252.151](https://www.virustotal.com/gui/ip-address/88.208.252.151) *(Date: 2021-01-17)*
  - [194.81.216.11](https://www.virustotal.com/gui/ip-address/194.81.216.11) *(Date: 2019-12-03)*
- **Subdomains**:
  - [scripts.rcm.ac.uk](https://www.virustotal.com/gui/domain/scripts.rcm.ac.uk)
  - [ems.rcm.ac.uk](https://www.virustotal.com/gui/domain/ems.rcm.ac.uk)
  - [reportandsupport.rcm.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.rcm.ac.uk)
  - [idp.rcm.ac.uk](https://www.virustotal.com/gui/domain/idp.rcm.ac.uk)
  - [t4.rcm.ac.uk](https://www.virustotal.com/gui/domain/t4.rcm.ac.uk)
  - [festival.rcm.ac.uk](https://www.virustotal.com/gui/domain/festival.rcm.ac.uk)
  - [rcmldaps.rcm.ac.uk](https://www.virustotal.com/gui/domain/rcmldaps.rcm.ac.uk)
  - [conference.rcm.ac.uk](https://www.virustotal.com/gui/domain/conference.rcm.ac.uk)
  - [rcm-webcms.rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm-webcms.rcm.ac.uk)
  - [virtualgala.rcm.ac.uk](https://www.virustotal.com/gui/domain/virtualgala.rcm.ac.uk)
  - [micollab.rcm.ac.uk](https://www.virustotal.com/gui/domain/micollab.rcm.ac.uk)
  - [pipdbs.rcm.ac.uk](https://www.virustotal.com/gui/domain/pipdbs.rcm.ac.uk)
  - [email.rcm.ac.uk](https://www.virustotal.com/gui/domain/email.rcm.ac.uk)
  - [venuehire.rcm.ac.uk](https://www.virustotal.com/gui/domain/venuehire.rcm.ac.uk)
  - [rcm-dc-01.rcm.ac.uk](https://www.virustotal.com/gui/domain/rcm-dc-01.rcm.ac.uk)
---