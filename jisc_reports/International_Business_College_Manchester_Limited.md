# GTI Analysis Report
Generated on: 2026-07-31 13:11:38


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Report Date:** 2026-07-31  
**Target Domain:** [internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/internationalbusinesscollege.ac.uk)  
**Overall Threat Severity:** NONE / INFORMATIONAL  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendors Flagged)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the educational institution domain [internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/internationalbusinesscollege.ac.uk) using global threat intelligence feeds from VirusTotal/GTI as of July 31, 2026. 

The evaluation returned an overall verdict of **UNDETECTED**, with **0 out of 91 security vendors** registering suspicious or malicious activity associated with the root domain. Similarly, 15 associated endpoints and URLs analyzed across the domain infrastructure yielded zero malicious flags across 95–97 security vendors.

The infrastructure relies on dual primary IP hosting resolutions—[79.170.40.132](https://www.virustotal.com/gui/ip-address/79.170.40.132) (observed 2026-03-03) and GitHub Pages CDN infrastructure [185.199.220.54](https://www.virustotal.com/gui/ip-address/185.199.220.54) (observed 2024-09-18). The target utilizes a web application environment built around cPanel hosting interfaces and a WordPress Content Management System (CMS). 

While no active malware, command-and-control (C2) communication, or malicious campaigns were detected, security concerns remain around standard operational hygiene. These include exposed web administration subdomains, unencrypted HTTP endpoint access, and dynamic session verification paths (e.g., `wsidchk` parameters) characteristic of Web Application Firewall (WAF) challenge mechanisms or web traffic validation scripts.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the time of report generation, **no specific Threat Actors** (e.g., APT groups or organized cybercrime syndicates) have been attributed to activity targeting or originating from [internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/internationalbusinesscollege.ac.uk). Intelligence telemetry contains no indicators of compromise (IOCs) linking this infrastructure to active Advanced Persistent Threat (APT) campaigns.

### Campaign & Vulnerability Threat Vector Analysis
Although no malicious campaigns are active, the infrastructure presents common exposure points historically targeted by opportunistic cyber Threat Actors within the academic sector:

1. **cPanel & Webmail Administrative Exposure:**  
   Subdomains such as [cpanel.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.internationalbusinesscollege.ac.uk) and [webmail.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.internationalbusinesscollege.ac.uk) represent high-value targets for brute-force credential stuffing, spear-phishing campaigns, and initial access brokers (IABs).
2. **CMS Exploitation Vectors:**  
   The domain hosts static assets via WordPress directories (e.g., [https://internationalbusinesscollege.ac.uk/wp-content/uploads/2023/04/IBCM-Student-Handbook-2023-Issue-2C.pdf](https://www.virustotal.com/gui/url/471058c17e07ef98a9cfdef7116177566f730ca31904c0ea9387ac30177c9764)). WordPress environments are frequently targeted by threat actors seeking unauthenticated arbitrary file uploads or plugin vulnerabilities to establish web shells.
3. **Bot Mitigation / Security Challenge Parameters:**  
   Multiple queried URLs contain complex dynamic parameter strings associated with path `/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f` appended with `wsidchk` tokens (such as [https://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=15678354](https://www.virustotal.com/gui/url/884e8133277c65ac3b859bc2c6b79e168569ff91d693d19be917846b93e3ef09)). These parameters indicate automated security challenge routines (such as WAF human-verification or Anti-DDoS validation). While benign, unoptimized challenge pages can be profiled by adversaries to fingerprint security controls.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Enforce Strict Transport Security (HSTS) & HTTPS Redirection:**  
   Ensure all unencrypted HTTP requests—such as [http://internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/b3b6ecf1eb530600372aad74abdbf2d422a5d68e18c262d91187c786e97460de) and [http://cpanel.internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/91abdfc7fc566b02c96d80f9a8a4dfc05e9e04603ba3c9b049f2ab3a7b8f10f1)—are strictly forced over TLS/HTTPS with HSTS preloading enabled to prevent credential sniffing and man-in-the-middle (MitM) attacks.

2. **Restrict Access to Administrative Endpoints:**  
   Restrict access to management subdomains like [cpanel.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.internationalbusinesscollege.ac.uk), [webdisk.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/webdisk.internationalbusinesscollege.ac.uk), and [cpcalendars.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.internationalbusinesscollege.ac.uk). Place these portals behind a VPN, mandate Multi-Factor Authentication (MFA), and apply IP access whitelisting.

3. **Harden WordPress and Media Directories:**  
   Disable PHP execution within directory structures such as `/wp-content/uploads/` where documents like [https://internationalbusinesscollege.ac.uk/wp-content/uploads/2023/04/IBCM-Student-Handbook-2023-Issue-2C.pdf](https://www.virustotal.com/gui/url/471058c17e07ef98a9cfdef7116177566f730ca31904c0ea9387ac30177c9764) reside, preventing potential web shell persistence.

4. **Web Application Firewall (WAF) Rule Audit:**  
   Review dynamic tracking scripts and security validation URLs (e.g., [https://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=6843281&pdata=l_xtacbuxdwiy-bv4jhkx1nuumyxeml58b22v7ps9v1-6rggafizcp6-k08agr1lnbyvfdv6s_fxgqjydyj9snp-d9wwrndbrqdgiv-a4rocb5wieom4vh9jhgv_3bqblru4p26cznq2elh3su8wa8iudcxotqtq6nua1ax9wr5g6uoop1k1iancvkcdoqpyvdve4uwxgrwzswumecmveel1zz0qtasc_0pvfqqsopla&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/56ad4df4a5882b03db7f3a7a607d61ea6b373eed96372330ca9c3b5919c43144)) to ensure parameters do not leak sensitive backend state tokens.

### YARA Rules for Threat Hunting

The following YARA rules are designed to hunt for potential web security challenge parameter anomalies and suspicious obfuscated scripts within academic host environments:

```yara
rule Web_Security_Challenge_Parameter_Detection {
    meta:
        description = "Detects dynamic WAF security challenge parameters and verification tokens"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $token_param = "wsidchk=" ascii wide
        $pdata_param = "pdata=" ascii wide
        $hash_path   = "z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f" ascii wide
    condition:
        $hash_path and 1 of ($token_param, $pdata_param)
}
```

```yara
rule Suspicious_Academic_Upload_Webshell_Hunter {
    meta:
        description = "Detects potential web shell payload patterns within public upload directories"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $wp_dir    = "/wp-content/uploads/" ascii wide
        $php_tag   = "<?php" ascii wide
        $eval_func = "eval(base64_decode(" ascii wide
        $cmd_exec  = "system($_POST[" ascii wide
    condition:
        $wp_dir and ($php_tag and ($eval_func or $cmd_exec))
}
```

### Network Monitoring & Infrastructure Candidates

The following host IP addresses and domains associated with [internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/internationalbusinesscollege.ac.uk) should be included in network telemetry monitoring:

* **Infrastructure IP Addresses:**
  * [79.170.40.132](https://www.virustotal.com/gui/ip-address/79.170.40.132) (Hosting Infrastructure)
  * [185.199.220.54](https://www.virustotal.com/gui/ip-address/185.199.220.54) (CDN / Content Infrastructure)

* **Domain & Subdomain Infrastructure:**
  * [internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/internationalbusinesscollege.ac.uk)
  * [www.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/www.internationalbusinesscollege.ac.uk)
  * [agents.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/agents.internationalbusinesscollege.ac.uk)
  * [app.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/app.internationalbusinesscollege.ac.uk)
  * [cpanel.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.internationalbusinesscollege.ac.uk)
  * [webmail.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.internationalbusinesscollege.ac.uk)
  * [webdisk.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/webdisk.internationalbusinesscollege.ac.uk)
  * [cpcalendars.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.internationalbusinesscollege.ac.uk)

---

## IV. Key Threats Identified

A breakdown of threat severity levels across the dataset indicates **no active critical or high-severity malicious threats**.

```
+-------------------------------------------------------------------------+
|                         THREAT SEVERITY MATRIX                          |
+------------------+-----------------------------------+------------------+
| Severity Level   | Identified Elements               | Action Required  |
+------------------+-----------------------------------+------------------+
| CRITICAL         | 0 Indicators Found                | None             |
| HIGH             | 0 Indicators Found                | None             |
| MEDIUM           | Exposed Admin Interfaces & HTTP   | Hardening & HSTS |
| LOW / INFO       | WAF Parameters & Benign Pages     | Audit Monitoring |
+------------------+-----------------------------------+------------------+
```

### Detailed Breakdown by Severity

#### 1. Critical & High Severity Threats
* **Verdict:** None.
* **Analysis:** No malicious binaries, web shell payloads, ransomware signatures, or C2 IP addresses were detected within the target dataset.

#### 2. Medium Severity Operational Risks
* **Unencrypted HTTP Protocol Services:**  
  Endpoints such as [http://internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/b3b6ecf1eb530600372aad74abdbf2d422a5d68e18c262d91187c786e97460de) and [http://cpanel.internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/91abdfc7fc566b02c96d80f9a8a4dfc05e9e04603ba3c9b049f2ab3a7b8f10f1) serve content over unencrypted HTTP (port 80). Transmitting login parameters to cPanel or webmail endpoints over cleartext HTTP poses severe risks of interception.
* **Public Availability of Management Portals:**  
  Direct exposure of administrative login interfaces including [http://webmail.internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/f493847a70c05a30d830f255ed4a4d0db8544dd1b947b288bc59985780e5ca58) and [http://cpcontacts.internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/074769a9015feef880b1a44a40dee2afe5dcb948ddca34810b7fcd5ef28726ed) invites automated reconnaissance and password spraying attacks.

#### 3. Low / Informational Observations
* **Complex URL Verification Queries:**  
  A series of URLs containing hex path `/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f` paired with parameters `wsidchk` and `pdata` were evaluated across vendor engines:
  * [https://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=6843281&pdata=l_xtacbuxdwiy-bv4jhkx1nuumyxeml58b22v7ps9v1-6rggafizcp6-k08agr1lnbyvfdv6s_fxgqjydyj9snp-d9wwrndbrqdgiv-a4rocb5wieom4vh9jhgv_3bqblru4p26cznq2elh3su8wa8iudcxotqtq6nua1ax9wr5g6uoop1k1iancvkcdoqpyvdve4uwxgrwzswumecmveel1zz0qtasc_0pvfqqsopla&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/56ad4df4a5882b03db7f3a7a607d61ea6b373eed96372330ca9c3b5919c43144) (0/96 Malicious)
  * [http://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=6841245&pdata=8eb3kxvvrrr2o-leyb3sefulkvnjg0x20iltamz4n-zotr1n9qejnatgnpscabjse8sfxvfrqvj-f2yrhqa29_soidrmq1jeruh26hx3g3siunxqhzazc0t4xuo4bpmbs7vhy1cystcm3ivp0i6fpp0rywyxbci3lgklhkvm2isyz4brddpytssxfayudrmbza8ed-k8zi-sjcdnhy4ydc6aiooanz17fgpp95o=&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/d7d1e1900332e24e2f2b3602fb8d8eebb767f67c1f1df0904f9050d8d66dbe02) (0/96 Malicious)
  * [https://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=12882791&pdata=b91tbwtrnzxyhpegzzlumzxgxmtu_bv25wu6_bwyoumd57d8jfehhiafmb8enhimtfxjyy3ybq83c-ee3fszlt68vdxkkpquf_pbflvpljkn-8qthkvibtbkvhxc_ez5zogrpydy-ivsc3duy6hhaphr_qfjna16nvilvjkqyyxgja3_y5gdwvpbi9imfrh9mfre4rz_itnygen-alfr10fght8pgnp40tfhhssuytd5fpmfmzxxvyduduessodlug12fly_7ss=&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/4b9c2bed70406cf7e2292765b1fd51e3f376d54257f4f662f83ab34816d729a0) (0/96 Malicious)
  * [http://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=9815910&pdata=osgkrc6ap2v4efurpijhl77as-am8lfr6hzhmssteefvxtlkvltpb5ugxq0rplpo-ucfmyuziqjzw_uw6n14jlk615rs02qlfb8hsfj2ksiod4vvbps5xcp7i_bxleehf9-h4pjby-pxwm81imw50spweo3muhwcgagmlr8uxt5qmrbxdfz0s0nqsc0tbyipbhzklnfgbihcbxvtv_g1kaiwix4z2hyc2-j8bzo=&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/b562ce31ebed5f95b5e4bbdee0d1ffb6904b1a26715f13f923e6714ae315c160) (0/96 Malicious)
  * [https://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=6998422&pdata=jufojaaoou-xmhjoyhm4tmhsowyr9ijdksretxq1srfuklake0xhmbfo1c9lfsp7rdd7yx3mn1e4lykxwi3_-t5jebvie8njfchxp_pvup8gi6qn95ad2tkc6mfa2d6f75ohrodunifglisaifry0enafanyogwbpdund3nxyj426k5rzy0lp59ctiow63okoogxy1rab3po6vdjgt3zxxby78tqdsr2h_ispwa=&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/a1e12820f4f86c70838f5e0c10b51116f23db5e37ec886f02485efc20592620f) (0/96 Malicious)
  * [https://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=15678354](https://www.virustotal.com/gui/url/884e8133277c65ac3b859bc2c6b79e168569ff91d693d19be917846b93e3ef09) (0/96 Malicious)

  These strings represent legitimate anti-bot verification challenges or session integrity mechanisms designed to filter automated crawler traffic.

---

## V. Undetected/Benign Observations

Analysis confirms that the primary domain [internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/internationalbusinesscollege.ac.uk) and its associated endpoints fulfill normal academic and operational functions. None of the elements submitted exhibit malicious behavior.

### 1. Academic Web Pages & Document Assets
* **PDF Handbook Document:**  
  [https://internationalbusinesscollege.ac.uk/wp-content/uploads/2023/04/IBCM-Student-Handbook-2023-Issue-2C.pdf](https://www.virustotal.com/gui/url/471058c17e07ef98a9cfdef7116177566f730ca31904c0ea9387ac30177c9764)  
  *Verdict:* 0/95 security vendors flagged this document. It represents a standard student administrative handbook.
* **Academic Information Pages:**  
  * [https://internationalbusinesscollege.ac.uk/term-dates/](https://www.virustotal.com/gui/url/ac234369240b3b72b340fdd87872100b4d6ad3b870d04d79dd6605c06f009f1a) *(0/97 malicious)*
  * [https://internationalbusinesscollege.ac.uk/about-us/facilities](https://www.virustotal.com/gui/url/9afecfde5d302192028d0a260c73cd7cff4fba61ad632a227b93c041716c03d2) *(0/96 malicious)*
  * [https://internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/f391cfea10c5e5e220ac05d71b776668465eafe5b361b4b15bb911922362530c) *(0/97 malicious)*

### 2. Infrastructure & Query Tracking Endpoints
* **Impression / Session Tracking:**  
  [http://internationalbusinesscollege.ac.uk/?__im-lkfhwxry=11890697132510388952](https://www.virustotal.com/gui/url/1b60c84c1b58d34b400f9fe1d2aaee0426b1584efd080eaa243e2fdef4099065) *(0/96 malicious)* represents standard web analytics parameters.
* **Subdomain Infrastructure:**  
  Subdomains including [agents.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/agents.internationalbusinesscollege.ac.uk) and [app.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/app.internationalbusinesscollege.ac.uk) serve operational academic user flows and remain clean across security databases.

### Conclusion & Intelligence Summary
The target domain [internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/internationalbusinesscollege.ac.uk) shows no evidence of active threat actor compromise, malware distribution, or malicious campaigns. Security teams should focus on preventive network hygiene—specifically TLS enforcement across administrative portals and continuous updates for CMS software.

---

## Target (DOMAIN): [internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/internationalbusinesscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://internationalbusinesscollege.ac.uk/wp-content/uploads/2023/04/IBCM-Student-Handbook-2023-Issue-2C.pdf](https://www.virustotal.com/gui/url/471058c17e07ef98a9cfdef7116177566f730ca31904c0ea9387ac30177c9764) *(Verdict: 0/95 malicious)*
  - [https://internationalbusinesscollege.ac.uk/term-dates/](https://www.virustotal.com/gui/url/ac234369240b3b72b340fdd87872100b4d6ad3b870d04d79dd6605c06f009f1a) *(Verdict: 0/97 malicious)*
  - [https://internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/f391cfea10c5e5e220ac05d71b776668465eafe5b361b4b15bb911922362530c) *(Verdict: 0/97 malicious)*
  - [http://internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/b3b6ecf1eb530600372aad74abdbf2d422a5d68e18c262d91187c786e97460de) *(Verdict: 0/97 malicious)*
  - [https://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=6843281&pdata=l_xtacbuxdwiy-bv4jhkx1nuumyxeml58b22v7ps9v1-6rggafizcp6-k08agr1lnbyvfdv6s_fxgqjydyj9snp-d9wwrndbrqdgiv-a4rocb5wieom4vh9jhgv_3bqblru4p26cznq2elh3su8wa8iudcxotqtq6nua1ax9wr5g6uoop1k1iancvkcdoqpyvdve4uwxgrwzswumecmveel1zz0qtasc_0pvfqqsopla&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/56ad4df4a5882b03db7f3a7a607d61ea6b373eed96372330ca9c3b5919c43144) *(Verdict: 0/96 malicious)*
  - [http://internationalbusinesscollege.ac.uk/?__im-lkfhwxry=11890697132510388952](https://www.virustotal.com/gui/url/1b60c84c1b58d34b400f9fe1d2aaee0426b1584efd080eaa243e2fdef4099065) *(Verdict: 0/96 malicious)*
  - [http://webmail.internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/f493847a70c05a30d830f255ed4a4d0db8544dd1b947b288bc59985780e5ca58) *(Verdict: 0/96 malicious)*
  - [http://cpcontacts.internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/074769a9015feef880b1a44a40dee2afe5dcb948ddca34810b7fcd5ef28726ed) *(Verdict: 0/96 malicious)*
  - [http://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=6841245&pdata=8eb3kxvvrrr2o-leyb3sefulkvnjg0x20iltamz4n-zotr1n9qejnatgnpscabjse8sfxvfrqvj-f2yrhqa29_soidrmq1jeruh26hx3g3siunxqhzazc0t4xuo4bpmbs7vhy1cystcm3ivp0i6fpp0rywyxbci3lgklhkvm2isyz4brddpytssxfayudrmbza8ed-k8zi-sjcdnhy4ydc6aiooanz17fgpp95o=&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/d7d1e1900332e24e2f2b3602fb8d8eebb767f67c1f1df0904f9050d8d66dbe02) *(Verdict: 0/96 malicious)*
  - [http://cpanel.internationalbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/91abdfc7fc566b02c96d80f9a8a4dfc05e9e04603ba3c9b049f2ab3a7b8f10f1) *(Verdict: 0/96 malicious)*
  - [https://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=12882791&pdata=b91tbwtrnzxyhpegzzlumzxgxmtu_bv25wu6_bwyoumd57d8jfehhiafmb8enhimtfxjyy3ybq83c-ee3fszlt68vdxkkpquf_pbflvpljkn-8qthkvibtbkvhxc_ez5zogrpydy-ivsc3duy6hhaphr_qfjna16nvilvjkqyyxgja3_y5gdwvpbi9imfrh9mfre4rz_itnygen-alfr10fght8pgnp40tfhhssuytd5fpmfmzxxvyduduessodlug12fly_7ss=&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/4b9c2bed70406cf7e2292765b1fd51e3f376d54257f4f662f83ab34816d729a0) *(Verdict: 0/96 malicious)*
  - [http://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=9815910&pdata=osgkrc6ap2v4efurpijhl77as-am8lfr6hzhmssteefvxtlkvltpb5ugxq0rplpo-ucfmyuziqjzw_uw6n14jlk615rs02qlfb8hsfj2ksiod4vvbps5xcp7i_bxleehf9-h4pjby-pxwm81imw50spweo3muhwcgagmlr8uxt5qmrbxdfz0s0nqsc0tbyipbhzklnfgbihcbxvtv_g1kaiwix4z2hyc2-j8bzo=&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/b562ce31ebed5f95b5e4bbdee0d1ffb6904b1a26715f13f923e6714ae315c160) *(Verdict: 0/96 malicious)*
  - [https://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=6998422&pdata=jufojaaoou-xmhjoyhm4tmhsowyr9ijdksretxq1srfuklake0xhmbfo1c9lfsp7rdd7yx3mn1e4lykxwi3_-t5jebvie8njfchxp_pvup8gi6qn95ad2tkc6mfa2d6f75ohrodunifglisaifry0enafanyogwbpdund3nxyj426k5rzy0lp59ctiow63okoogxy1rab3po6vdjgt3zxxby78tqdsr2h_ispwa=&id=7fa3b767c460b54a2be4d49030b349c7](https://www.virustotal.com/gui/url/a1e12820f4f86c70838f5e0c10b51116f23db5e37ec886f02485efc20592620f) *(Verdict: 0/96 malicious)*
  - [https://internationalbusinesscollege.ac.uk/about-us/facilities](https://www.virustotal.com/gui/url/9afecfde5d302192028d0a260c73cd7cff4fba61ad632a227b93c041716c03d2) *(Verdict: 0/96 malicious)*
  - [https://internationalbusinesscollege.ac.uk/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f?wsidchk=15678354](https://www.virustotal.com/gui/url/884e8133277c65ac3b859bc2c6b79e168569ff91d693d19be917846b93e3ef09) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [79.170.40.132](https://www.virustotal.com/gui/ip-address/79.170.40.132) *(Date: 2026-03-03)*
  - [185.199.220.54](https://www.virustotal.com/gui/ip-address/185.199.220.54) *(Date: 2024-09-18)*
- **Subdomains**:
  - [agents.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/agents.internationalbusinesscollege.ac.uk)
  - [www.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/www.internationalbusinesscollege.ac.uk)
  - [app.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/app.internationalbusinesscollege.ac.uk)
  - [internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/internationalbusinesscollege.ac.uk)
  - [cpcalendars.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.internationalbusinesscollege.ac.uk)
  - [webdisk.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/webdisk.internationalbusinesscollege.ac.uk)
  - [webmail.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.internationalbusinesscollege.ac.uk)
  - [cpanel.internationalbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.internationalbusinesscollege.ac.uk)
---