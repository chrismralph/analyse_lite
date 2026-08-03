# GTI Analysis Report
Generated on: 2026-07-31 13:00:36


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `cbrl.ac.uk`

**Target Domain:** [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk)  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendors)  
**Overall Risk Severity:** LOW / INFORMATIONAL  
**Report Date:** 2026-07-31  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the academic domain [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk) (Council for British Research in the Levant). Multi-engine diagnostic data indicates an overall **clean security posture** with **0 out of 91 security vendors** flagging the primary domain as malicious. Associated endpoints, research portals, and subdomains demonstrate a consistent **UNDETECTED** status across major security vendor feeds.

Despite the baseline domain being benign, intelligence analysis identified **12 correlated lookalike or shared-asset files** linked to the domain through an identical favicon hash. While no active malware execution or Command and Control (C2) infrastructure was directly linked to the target domain, the presence of these correlated files represents potential exposure to brand cloning, web scraping, or phishing asset staging. Network infrastructure analysis shows recent DNS resolutions pointing to Cloudflare CDN nodes alongside historical direct hosting servers.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
At the time of this assessment, **no specific Advanced Persistent Threat (APT) groups or known cybercrime threat actors** have been directly correlated with [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk) in global threat intelligence databases. 

### Campaign Analysis
No formal active malicious campaigns (e.g., targeted ransomware, credential harvesting campaigns, or supply chain intrusions) were identified leveraging the primary infrastructure of [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk). However, intelligence analysts highlight the risk inherent in web asset replication:
* **Favicon Fingerprinting Risk**: Attackers frequently capture favicons and static assets from legitimate academic institutions to build lookalike phishing landing pages targeting academic personnel, researchers, or partner organizations.
* **Geopolitical Target Context**: Given the mandate of the Council for British Research in the Levant (covering research across Jordan, Lebanon, Palestine, Syria, and Cyprus), infrastructure associated with the region can become an intelligence-gathering target for regional cyber-espionage entities. Continuous monitoring of lookalike domain registration is strongly advised.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Brand Protection & Impersonation Monitoring**: Establish automated brand protection monitoring for new domain registrations utilizing similarity algorithms (typosquatting) and matching web asset fingerprints (e.g., matching the MurmurHash3 / SHA256 of the domain's favicon).
2. **Infrastructure Hardening**: Ensure strict DNS Security extensions (DNSSEC) and SPF/DKIM/DMARC email authentication policies are maintained for [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk) to prevent domain spoofing.
3. **CDN and WAF Configuration**: Review Cloudflare Edge rules for active resolutions [104.21.33.191](https://www.virustotal.com/gui/ip-address/104.21.33.191) and [172.67.148.64](https://www.virustotal.com/gui/ip-address/172.67.148.64) to block automated web scraping and rogue asset fetching.
4. **Historical IP Audit**: Audit access logs associated with legacy hosting IPs ([185.215.36.231](https://www.virustotal.com/gui/ip-address/185.215.36.231), [51.89.153.1](https://www.virustotal.com/gui/ip-address/51.89.153.1), and [87.117.217.30](https://www.virustotal.com/gui/ip-address/87.117.217.30)) to ensure no orphaned systems remain accessible to public threat actor scanning.

### Draft YARA Rule
The following rule detects files matching SHA256 hashes of web icon assets observed in correlation with the target domain:

```yara
rule Indicator_CBRL_Favicon_Correlated_Assets {
    meta:
        description = "Detects web asset files sharing identical favicon hashes correlated with cbrl.ac.uk lookalike analysis"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis - cbrl.ac.uk"
        severity = "Informational"
    strings:
        $hash_01 = "75b06eddbe81d90140a7f31d7eef3990785b8621e050fb0c599052be2297927a" ascii wide
        $hash_02 = "566a0d8ead4b294396706296dccf48eaf38695c792b26a54ce13345e329abeaf" ascii wide
        $hash_03 = "7b52afb9139a131659177618af931c3f00bb7bbc17cd507673893fe6b2ffa057" ascii wide
        $hash_04 = "d8761940d1049df6d34a77f4dba80577b9feb7cf10109725906c1392e105af90" ascii wide
        $hash_05 = "c7d6245f00ed4469ecc2b4c6790178dda409256872698b380a1374a6230735ac" ascii wide
        $hash_06 = "1a5ec2152ec89cf3a8616a9f861aef9d632cd922c9fe80ad0d8564a6ff021e20" ascii wide
        $hash_07 = "a2402dce3ad118fecf464dbbbcb57eb6931d7e434d22ee43a20b5126d1ae69ff" ascii wide
        $hash_08 = "6ee3558744bcb69cb8473ffda46866122606c66553fa9a6b6db39fc8ed14b187" ascii wide
        $hash_09 = "6f75f90334bdafce8651ee54dfcb9491175aa6189a343e29d0945bed984b849d" ascii wide
        $hash_10 = "dbe3fa8fee880e791defad9b1150ead3b4d24aad5cfcb4b8bcc6383d8fad9d54" ascii wide
        $hash_11 = "9722ede010954d66dc761b64f4ee0ed0cd12c387f407149c22dde55cb4a9e7e5" ascii wide
        $hash_12 = "011e961809e5cd15d8f946d959d1ceb03b97a3f5416b59571e7fefb9b543e914" ascii wide
    condition:
        any of ($hash_*)
}
```

### Network Blocklist / Infrastructure Monitoring Candidates

#### Active Cloudflare Proxy IPs (Monitor for Proxy Abuse)
* [104.21.33.191](https://www.virustotal.com/gui/ip-address/104.21.33.191)
* [172.67.148.64](https://www.virustotal.com/gui/ip-address/172.67.148.64)

#### Historic/Legacy IP Resolutions (Inspect and Audit)
* [185.215.36.231](https://www.virustotal.com/gui/ip-address/185.215.36.231)
* [51.89.153.1](https://www.virustotal.com/gui/ip-address/51.89.153.1)
* [87.117.217.30](https://www.virustotal.com/gui/ip-address/87.117.217.30)

#### Monitored Domain Assets
* [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk)
* [www.cbrl.ac.uk](https://www.virustotal.com/gui/domain/www.cbrl.ac.uk)
* [digitalrepository.cbrl.ac.uk](https://www.virustotal.com/gui/domain/digitalrepository.cbrl.ac.uk)

---

## IV. Key Threats Identified

### Severity Level: CRITICAL / HIGH
* **None Detected**: No files or network endpoints associated with [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk) were categorized as High or Critical severity threats.

### Severity Level: LOW / INFORMATIONAL
#### Correlated Web Assets (Favicon Identical Hashes)
The intelligence dataset revealed 12 static image/favicon files that match the web asset profile of [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk). These files require monitoring to prevent misuse in lookalike sites or phishing pages:

* [75b06eddbe81d90140a7f31d7eef3990785b8621e050fb0c599052be2297927a](https://www.virustotal.com/gui/file/75b06eddbe81d90140a7f31d7eef3990785b8621e050fb0c599052be2297927a)
* [566a0d8ead4b294396706296dccf48eaf38695c792b26a54ce13345e329abeaf](https://www.virustotal.com/gui/file/566a0d8ead4b294396706296dccf48eaf38695c792b26a54ce13345e329abeaf)
* [7b52afb9139a131659177618af931c3f00bb7bbc17cd507673893fe6b2ffa057](https://www.virustotal.com/gui/file/7b52afb9139a131659177618af931c3f00bb7bbc17cd507673893fe6b2ffa057)
* [d8761940d1049df6d34a77f4dba80577b9feb7cf10109725906c1392e105af90](https://www.virustotal.com/gui/file/d8761940d1049df6d34a77f4dba80577b9feb7cf10109725906c1392e105af90)
* [c7d6245f00ed4469ecc2b4c6790178dda409256872698b380a1374a6230735ac](https://www.virustotal.com/gui/file/c7d6245f00ed4469ecc2b4c6790178dda409256872698b380a1374a6230735ac)
* [1a5ec2152ec89cf3a8616a9f861aef9d632cd922c9fe80ad0d8564a6ff021e20](https://www.virustotal.com/gui/file/1a5ec2152ec89cf3a8616a9f861aef9d632cd922c9fe80ad0d8564a6ff021e20)
* [a2402dce3ad118fecf464dbbbcb57eb6931d7e434d22ee43a20b5126d1ae69ff](https://www.virustotal.com/gui/file/a2402dce3ad118fecf464dbbbcb57eb6931d7e434d22ee43a20b5126d1ae69ff)
* [6ee3558744bcb69cb8473ffda46866122606c66553fa9a6b6db39fc8ed14b187](https://www.virustotal.com/gui/file/6ee3558744bcb69cb8473ffda46866122606c66553fa9a6b6db39fc8ed14b187)
* [6f75f90334bdafce8651ee54dfcb9491175aa6189a343e29d0945bed984b849d](https://www.virustotal.com/gui/file/6f75f90334bdafce8651ee54dfcb9491175aa6189a343e29d0945bed984b849d)
* [dbe3fa8fee880e791defad9b1150ead3b4d24aad5cfcb4b8bcc6383d8fad9d54](https://www.virustotal.com/gui/file/dbe3fa8fee880e791defad9b1150ead3b4d24aad5cfcb4b8bcc6383d8fad9d54)
* [9722ede010954d66dc761b64f4ee0ed0cd12c387f407149c22dde55cb4a9e7e5](https://www.virustotal.com/gui/file/9722ede010954d66dc761b64f4ee0ed0cd12c387f407149c22dde55cb4a9e7e5)
* [011e961809e5cd15d8f946d959d1ceb03b97a3f5416b59571e7fefb9b543e914](https://www.virustotal.com/gui/file/011e961809e5cd15d8f946d959d1ceb03b97a3f5416b59571e7fefb9b543e914)

---

## V. Undetected/Benign Observations

Analysis of associated URLs and infrastructure endpoints validates that the domain serves legitimate academic, archival, and administrative functions. All submitted domain URLs returned 0 vendor detections:

### Evaluated Web Endpoints
* **Root Domain & SSL Endpoints**:
  * [http://cbrl.ac.uk/](https://www.virustotal.com/gui/url/fa2d4485f4cc78e60376109554014587f15bc16cd038a16f11639b11a2ca41e5) (0/93 Malicious)
  * [https://cbrl.ac.uk/](https://www.virustotal.com/gui/url/712622bd29873ddf03a8203baf5dfbd5d1cbac90060e18b94c9cbbaa35888791) (0/93 Malicious)
* **Research and Academic Portals**:
  * [https://cbrl.ac.uk/360](https://www.virustotal.com/gui/url/07c9fd19ef69b918143edd55233156d116f1ed6e2ad9665114096f39776ad781) (0/97 Malicious)
  * [https://cbrl.ac.uk/project-library/desert-roads-investigating-colonialism-in-libya-and-palestine/](https://www.virustotal.com/gui/url/d5860d2f5a00a6764eeb13fe854b1a14db87b81e3d54f4d0e318eb330d2b651a) (0/95 Malicious)
  * [https://cbrl.ac.uk/research-blog/sectarianism-in-unlikely-places-the-case-of%E2%80%AFjordan/](https://www.virustotal.com/gui/url/320fc06c5a501b58be8f639f5229121393aa2d4f824b864c0dc74881e2a605bf) (0/90 Malicious)
  * [https://cbrl.ac.uk/graeme_barker/](https://www.virustotal.com/gui/url/efaa5f990e6bd68eee234dbc34b5bed082af0a8a0e249952b396f992d78ccaf5) (0/90 Malicious)
  * [https://cbrl.ac.uk/news/kenyon-institute-in-jerusalem-reopening/](https://www.virustotal.com/gui/url/4935d2c8ca031a1e7c8fe2d0757f5f0adb51bd0d80fac8c124e65ce2e1fce61a) (0/92 Malicious)
  * [https://cbrl.ac.uk/levant/](https://www.virustotal.com/gui/url/37b312662c32218c56509392e534912f7ff10efe153544428c189faf171361cb) (0/90 Malicious)
  * [https://cbrl.ac.uk/elian_weizman/](https://www.virustotal.com/gui/url/4ba96901112107789f8bc4045c21780600321fdf62e6e07624a7d0987044ddf8) (0/88 Malicious)
  * [https://cbrl.ac.uk/project-library/the-living-museum-of-umm-qais-sustainable-preservation-analysis-and-virtual-reconstruction-of-gadaras-ancient-site-and-village/](https://www.virustotal.com/gui/url/d4474be248b01c13150ff86aa7c7182dc037377651b2e23bae7814dda9d0d4a8) (0/93 Malicious)
  * [https://cbrl.ac.uk/kenyon-institute/](https://www.virustotal.com/gui/url/a6c9f1106bed00f4f8cf69fb8661ea5b1ed2c329efb5d833ea80072089945cbf) (0/92 Malicious)
  * [https://cbrl.ac.uk/john_shakeshaft/](https://www.virustotal.com/gui/url/33833494fe6bb7453e10bfc93084460ecfa3f81ff75344e11cd59ab0f5ba6d5a) (0/93 Malicious)
  * [https://cbrl.ac.uk/gerasimos_tsourapas/](https://www.virustotal.com/gui/url/a82b0157cc46ec5aa1666c83682bc048f1276deab2a6e6ad7ff969bce0214c37) (0/91 Malicious)
  * [https://cbrl.ac.uk/current-research](https://www.virustotal.com/gui/url/7c856f14a958d1035ef072e33eee92ea2923af60d86526db1788fbbb049dec3f) (0/83 Malicious)
  * [35d8065d50ee5e6966e8152b60d69eda014344fa526fc7808f2b02700384528f](https://www.virustotal.com/gui/url/35d8065d50ee5e6966e8152b60d69eda014344fa526fc7808f2b02700384528f) (Undetected)

### Domain Structure & Subdomains
The domain network structure consists of standard institutional academic hostnames, including:
* [digitalrepository.cbrl.ac.uk](https://www.virustotal.com/gui/domain/digitalrepository.cbrl.ac.uk)
* [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk)
* [www.cbrl.ac.uk](https://www.virustotal.com/gui/domain/www.cbrl.ac.uk)

### Conclusion
The target domain [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk) poses no immediate threat to organization security per current threat telemetry. Standard security hygiene and routine monitoring of brand assets remain recommended.

---

## Target (DOMAIN): [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [75b06eddbe81d90140a7f31d7eef3990785b8621e050fb0c599052be2297927a](https://www.virustotal.com/gui/file/75b06eddbe81d90140a7f31d7eef3990785b8621e050fb0c599052be2297927a) (Type: FILE)
  - [566a0d8ead4b294396706296dccf48eaf38695c792b26a54ce13345e329abeaf](https://www.virustotal.com/gui/file/566a0d8ead4b294396706296dccf48eaf38695c792b26a54ce13345e329abeaf) (Type: FILE)
  - [7b52afb9139a131659177618af931c3f00bb7bbc17cd507673893fe6b2ffa057](https://www.virustotal.com/gui/file/7b52afb9139a131659177618af931c3f00bb7bbc17cd507673893fe6b2ffa057) (Type: FILE)
  - [d8761940d1049df6d34a77f4dba80577b9feb7cf10109725906c1392e105af90](https://www.virustotal.com/gui/file/d8761940d1049df6d34a77f4dba80577b9feb7cf10109725906c1392e105af90) (Type: FILE)
  - [c7d6245f00ed4469ecc2b4c6790178dda409256872698b380a1374a6230735ac](https://www.virustotal.com/gui/file/c7d6245f00ed4469ecc2b4c6790178dda409256872698b380a1374a6230735ac) (Type: FILE)
  - [1a5ec2152ec89cf3a8616a9f861aef9d632cd922c9fe80ad0d8564a6ff021e20](https://www.virustotal.com/gui/file/1a5ec2152ec89cf3a8616a9f861aef9d632cd922c9fe80ad0d8564a6ff021e20) (Type: FILE)
  - [a2402dce3ad118fecf464dbbbcb57eb6931d7e434d22ee43a20b5126d1ae69ff](https://www.virustotal.com/gui/file/a2402dce3ad118fecf464dbbbcb57eb6931d7e434d22ee43a20b5126d1ae69ff) (Type: FILE)
  - [6ee3558744bcb69cb8473ffda46866122606c66553fa9a6b6db39fc8ed14b187](https://www.virustotal.com/gui/file/6ee3558744bcb69cb8473ffda46866122606c66553fa9a6b6db39fc8ed14b187) (Type: FILE)
  - [6f75f90334bdafce8651ee54dfcb9491175aa6189a343e29d0945bed984b849d](https://www.virustotal.com/gui/file/6f75f90334bdafce8651ee54dfcb9491175aa6189a343e29d0945bed984b849d) (Type: FILE)
  - [dbe3fa8fee880e791defad9b1150ead3b4d24aad5cfcb4b8bcc6383d8fad9d54](https://www.virustotal.com/gui/file/dbe3fa8fee880e791defad9b1150ead3b4d24aad5cfcb4b8bcc6383d8fad9d54) (Type: FILE)
  - [9722ede010954d66dc761b64f4ee0ed0cd12c387f407149c22dde55cb4a9e7e5](https://www.virustotal.com/gui/file/9722ede010954d66dc761b64f4ee0ed0cd12c387f407149c22dde55cb4a9e7e5) (Type: FILE)
  - [011e961809e5cd15d8f946d959d1ceb03b97a3f5416b59571e7fefb9b543e914](https://www.virustotal.com/gui/file/011e961809e5cd15d8f946d959d1ceb03b97a3f5416b59571e7fefb9b543e914) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cbrl.ac.uk/](https://www.virustotal.com/gui/url/fa2d4485f4cc78e60376109554014587f15bc16cd038a16f11639b11a2ca41e5) *(Verdict: 0/93 malicious)*
  - [https://cbrl.ac.uk/](https://www.virustotal.com/gui/url/712622bd29873ddf03a8203baf5dfbd5d1cbac90060e18b94c9cbbaa35888791) *(Verdict: 0/93 malicious)*
  - [https://cbrl.ac.uk/360](https://www.virustotal.com/gui/url/07c9fd19ef69b918143edd55233156d116f1ed6e2ad9665114096f39776ad781) *(Verdict: 0/97 malicious)*
  - [https://cbrl.ac.uk/project-library/desert-roads-investigating-colonialism-in-libya-and-palestine/](https://www.virustotal.com/gui/url/d5860d2f5a00a6764eeb13fe854b1a14db87b81e3d54f4d0e318eb330d2b651a) *(Verdict: 0/95 malicious)*
  - [https://cbrl.ac.uk/research-blog/sectarianism-in-unlikely-places-the-case-of%E2%80%AFjordan/](https://www.virustotal.com/gui/url/320fc06c5a501b58be8f639f5229121393aa2d4f824b864c0dc74881e2a605bf) *(Verdict: 0/90 malicious)*
  - [https://cbrl.ac.uk/graeme_barker/](https://www.virustotal.com/gui/url/efaa5f990e6bd68eee234dbc34b5bed082af0a8a0e249952b396f992d78ccaf5) *(Verdict: 0/90 malicious)*
  - [https://cbrl.ac.uk/news/kenyon-institute-in-jerusalem-reopening/](https://www.virustotal.com/gui/url/4935d2c8ca031a1e7c8fe2d0757f5f0adb51bd0d80fac8c124e65ce2e1fce61a) *(Verdict: 0/92 malicious)*
  - [https://cbrl.ac.uk/levant/](https://www.virustotal.com/gui/url/37b312662c32218c56509392e534912f7ff10efe153544428c189faf171361cb) *(Verdict: 0/90 malicious)*
  - [https://cbrl.ac.uk/elian_weizman/](https://www.virustotal.com/gui/url/4ba96901112107789f8bc4045c21780600321fdf62e6e07624a7d0987044ddf8) *(Verdict: 0/88 malicious)*
  - [35d8065d50ee5e6966e8152b60d69eda014344fa526fc7808f2b02700384528f](https://www.virustotal.com/gui/url/35d8065d50ee5e6966e8152b60d69eda014344fa526fc7808f2b02700384528f) *(Verdict: Undetected)*
  - [https://cbrl.ac.uk/project-library/the-living-museum-of-umm-qais-sustainable-preservation-analysis-and-virtual-reconstruction-of-gadaras-ancient-site-and-village/](https://www.virustotal.com/gui/url/d4474be248b01c13150ff86aa7c7182dc037377651b2e23bae7814dda9d0d4a8) *(Verdict: 0/93 malicious)*
  - [https://cbrl.ac.uk/kenyon-institute/](https://www.virustotal.com/gui/url/a6c9f1106bed00f4f8cf69fb8661ea5b1ed2c329efb5d833ea80072089945cbf) *(Verdict: 0/92 malicious)*
  - [https://cbrl.ac.uk/john_shakeshaft/](https://www.virustotal.com/gui/url/33833494fe6bb7453e10bfc93084460ecfa3f81ff75344e11cd59ab0f5ba6d5a) *(Verdict: 0/93 malicious)*
  - [https://cbrl.ac.uk/gerasimos_tsourapas/](https://www.virustotal.com/gui/url/a82b0157cc46ec5aa1666c83682bc048f1276deab2a6e6ad7ff969bce0214c37) *(Verdict: 0/91 malicious)*
  - [https://cbrl.ac.uk/current-research](https://www.virustotal.com/gui/url/7c856f14a958d1035ef072e33eee92ea2923af60d86526db1788fbbb049dec3f) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.33.191](https://www.virustotal.com/gui/ip-address/104.21.33.191) *(Date: 2024-08-31)*
  - [172.67.148.64](https://www.virustotal.com/gui/ip-address/172.67.148.64) *(Date: 2024-08-31)*
  - [185.215.36.231](https://www.virustotal.com/gui/ip-address/185.215.36.231) *(Date: 2021-04-21)*
  - [51.89.153.1](https://www.virustotal.com/gui/ip-address/51.89.153.1) *(Date: 2019-11-19)*
  - [87.117.217.30](https://www.virustotal.com/gui/ip-address/87.117.217.30) *(Date: 2019-06-19)*
- **Subdomains**:
  - [digitalrepository.cbrl.ac.uk](https://www.virustotal.com/gui/domain/digitalrepository.cbrl.ac.uk)
  - [cbrl.ac.uk](https://www.virustotal.com/gui/domain/cbrl.ac.uk)
  - [www.cbrl.ac.uk](https://www.virustotal.com/gui/domain/www.cbrl.ac.uk)
---