# GTI Analysis Report
Generated on: 2026-07-31 12:47:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Telemetry & Vulnerability Assessment

## I. Executive Summary

This Executive Risk Report evaluates the threat landscape and operational posture of two interconnected domains associated with UK higher education administrative bodies: [ahep.ac.uk](https://www.virustotal.com/gui/domain/ahep.ac.uk) (Association of Higher Education Professionals) and [aua.ac.uk](https://www.virustotal.com/gui/domain/aua.ac.uk) (Association of University Administrators).

Based on threat intelligence telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI), both primary domain assets maintain a **NONE / UNDETECTED** severity verdict, with **0/91 security vendors** flagging either primary domain as malicious. The overall operational threat landscape for these web properties is evaluated as low risk. However, detailed behavioral and network analysis reveals structural infrastructure overlap, legacy DNS resolution paths, and minor exposure vectors:

1. **Infrastructure Cohesion & Migration**: Telemetry confirms a shared infrastructure history between [ahep.ac.uk](https://www.virustotal.com/gui/domain/ahep.ac.uk) and [aua.ac.uk](https://www.virustotal.com/gui/domain/aua.ac.uk), reflecting an organizational rebranding and infrastructure transition. Both entities previously resolved to host IP [134.209.18.46](https://www.virustotal.com/gui/ip-address/134.209.18.46). [ahep.ac.uk](https://www.virustotal.com/gui/domain/ahep.ac.uk) currently resolves to [164.92.83.242](https://www.virustotal.com/gui/ip-address/164.92.83.242).
2. **WordPress Core & Path Vulnerability Probing**: While no malicious binaries or active malware campaigns were directly observed, a low-severity vendor detection (1/92) was recorded against [https://ahep.ac.uk/wp-includes/Requests/](https://www.virustotal.com/gui/url/17f56b48ee47c38845e43d8cca1e9a1e60b6fe46673ed72aa42a1c051551067d). This highlights potential directory indexing or sensitive endpoint scanning targeting the underlying WordPress Content Management System (CMS).
3. **Subdomain Surface Area**: A substantial legacy subdomain surface area persists under [aua.ac.uk](https://www.virustotal.com/gui/domain/aua.ac.uk) (including administrative portals, mobile interfaces, and staging/pilot environments), expanding the potential attack surface if decommissioned systems remain online without ongoing monitoring.

---

## II. Threat Actors and Campaigns

At the time of report generation, **no explicit Advanced Persistent Threat (APT) groups, threat actors, or named adversary campaigns** have been directly linked to [ahep.ac.uk](https://www.virustotal.com/gui/domain/ahep.ac.uk) or [aua.ac.uk](https://www.virustotal.com/gui/domain/aua.ac.uk) across public or private threat intelligence databases.

### Threat Threat Vector Analysis
Although no targeted cyber espionage or financially motivated campaigns were identified, the infrastructure displays characteristics typical of automated opportunistic targeting:
* **Opportunistic Reconnaissance**: Web applications deployed on WordPress architectures (as evidenced by endpoints like [https://ahep.ac.uk/wp-includes/js/tinymce/plugins/compat3x/](https://www.virustotal.com/gui/url/85ba17f4de6ad9bcca1b57a9c4f9312fc7a3a4ed3f9c74a724da8e28c998873b) and [https://aua.ac.uk/wp-content/uploads/sites/37/2019/04/204-AUA-2019Enhancing-public.pdf](https://www.virustotal.com/gui/url/1279593a93fcec5332ddc18002e48516a3fb694948ffca2b739d9b905af133b9)) are routinely subjected to automated scanning by threat actors seeking vulnerable plugins, exposed directory listings, or unpatched PHP libraries (e.g., WordPress `Requests` HTTP library).
* **Credential Harvesting Risk**: Authenticated endpoints such as [https://ahep.ac.uk/member-login/](https://www.virustotal.com/gui/url/9ee0b942bff5f4525de90b34877d2505315d4e41b2f38e5ffc4fad5ef7879844), [https://aua.ac.uk/member-login/](https://www.virustotal.com/gui/url/a265824b0115e6aeb620f933575e5b75e8180a0a2b1d8d4080a59cab08ed17e1), [portal.aua.ac.uk](https://www.virustotal.com/gui/domain/portal.aua.ac.uk), and [members.aua.ac.uk](https://www.virustotal.com/gui/domain/members.aua.ac.uk) present prime targets for credential stuffing, brute-forcing, and spear-phishing campaigns if non-essential subdomains remain unmaintained.

---

## III. Actionable Summary

### 1. Remediation & Hardening Steps

* **Disable WordPress Directory Indexing**: Ensure directory listing is disabled across all web server configuration files (e.g., `.htaccess`, Nginx `autoindex off;`) to prevent automated scanners from enumerating core paths such as [https://ahep.ac.uk/wp-includes/Requests/](https://www.virustotal.com/gui/url/17f56b48ee47c38845e43d8cca1e9a1e60b6fe46673ed72aa42a1c051551067d) and [https://ahep.ac.uk/wp-includes/Requests/src/Cookie/?C=D;O=A](https://www.virustotal.com/gui/url/14ecd70d6825f05b4c556beb4623fe1175c56b09b845c21b2ac606bd6af60146).
* **Subdomain Decommissioning & Audit**: Conduct a comprehensive DNS audit of legacy subdomains associated with [aua.ac.uk](https://www.virustotal.com/gui/domain/aua.ac.uk) (e.g., [pilot.aua.ac.uk](https://www.virustotal.com/gui/domain/pilot.aua.ac.uk), [pgcertadmin.aua.ac.uk](https://www.virustotal.com/gui/domain/pgcertadmin.aua.ac.uk), [pgcertassessor.aua.ac.uk](https://www.virustotal.com/gui/domain/pgcertassessor.aua.ac.uk)). Unused records should be removed to mitigate subdomain takeover risks.
* **Authentication Hardening**: Enforce Multi-Factor Authentication (MFA) and rate limiting on all login interfaces including [https://ahep.ac.uk/member-login/](https://www.virustotal.com/gui/url/9ee0b942bff5f4525de90b34877d2505315d4e41b2f38e5ffc4fad5ef7879844) and [https://aua.ac.uk/member-login/](https://www.virustotal.com/gui/url/a265824b0115e6aeb620f933575e5b75e8180a0a2b1d8d4080a59cab08ed17e1).
* **IP Infrastructure Review**: Review host binding and firewall rules for IP addresses [164.92.83.242](https://www.virustotal.com/gui/ip-address/164.92.83.242) and legacy IP [134.209.18.46](https://www.virustotal.com/gui/ip-address/134.209.18.46).

### 2. Draft YARA Rule

The following draft YARA rule is designed for deployment on web servers or Web Application Firewalls (WAF) to detect directory browsing probes or exposure of internal WordPress core request paths:

```yara
rule Web_WordPress_Directory_Listing_Probe {
    meta:
        description = "Detects HTTP requests targeting internal WordPress Requests paths and directory listing queries"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $wp_req = "/wp-includes/Requests/" ascii wide
        $wp_cookie = "/wp-includes/Requests/src/Cookie/" ascii wide
        $dir_sort = "?C=D;O=A" ascii wide
        $tinymce = "/wp-includes/js/tinymce/plugins/" ascii wide
    condition:
        any of ($wp_req, $wp_cookie, $tinymce) and $dir_sort
}
```

### 3. Network Monitoring & Blocklist Candidates

While active malicious activity is minimal, security operational teams should monitor or restrict unauthorized inbound traffic from legacy or unverified IP resolutions:

| Asset Type | Indicator Value / URL | Classification / Action |
| :--- | :--- | :--- |
| **IP Address** | [164.92.83.242](https://www.virustotal.com/gui/ip-address/164.92.83.242) | Current Host IP - Monitor for unauthorized access |
| **IP Address** | [134.209.18.46](https://www.virustotal.com/gui/ip-address/134.209.18.46) | Shared Legacy Host IP - Audit active firewall rules |
| **IP Address** | [85.159.210.77](https://www.virustotal.com/gui/ip-address/85.159.210.77) | Legacy Resolution IP (2019) - Retain for historical logs |
| **IP Address** | [78.109.168.79](https://www.virustotal.com/gui/ip-address/78.109.168.79) | Legacy Resolution IP (2014) - Retain for historical logs |
| **URL Endpoint** | [https://ahep.ac.uk/wp-includes/Requests/](https://www.virustotal.com/gui/url/17f56b48ee47c38845e43d8cca1e9a1e60b6fe46673ed72aa42a1c051551067d) | Low Severity Flag (1/92) - Restrict public access |

---

## IV. Key Threats Identified

A detailed telemetry evaluation of all flagged indicators categorized by severity level reveals limited explicit threat indicators across the evaluated scope.

```
+-------------------------------------------------------------------+
|                     SEVERITY DISTRIBUTION                         |
+-------------------------------------------------------------------+
|  CRITICAL :  [0]                                                  |
|  HIGH     :  [0]                                                  |
|  MEDIUM   :  [0]                                                  |
|  LOW      :  [1]  wp-includes/Requests/ (1/92 Vendors)           |
|  NONE     :  [95+] Domain Infrastructure & Legitimate URLs        |
+-------------------------------------------------------------------+
```

### 1. Critical & High Severity Threats
* **None Identified**: No files, URLs, or infrastructure associated with [ahep.ac.uk](https://www.virustotal.com/gui/domain/ahep.ac.uk) or [aua.ac.uk](https://www.virustotal.com/gui/domain/aua.ac.uk) trigger critical or high-severity threat verdicts.

### 2. Medium Severity Threats
* **None Identified**: No active exploit payloads, reverse shells, or C2 beacons were discovered.

### 3. Low Severity Threats

* **Exposed WordPress Request Subdirectory**:
  * **URL**: [https://ahep.ac.uk/wp-includes/Requests/](https://www.virustotal.com/gui/url/17f56b48ee47c38845e43d8cca1e9a1e60b6fe46673ed72aa42a1c051551067d)
  * **Verdict**: Flagged by **1/92 security vendors** as suspicious/malicious.
  * **Analysis**: This endpoint corresponds to the native HTTP request processing engine bundled within core WordPress installations. An isolated engine flagging this path typically indicates directory browsing parameters or exposed repository indexes (such as [https://ahep.ac.uk/wp-includes/Requests/src/Cookie/?C=D;O=A](https://www.virustotal.com/gui/url/14ecd70d6825f05b4c556beb4623fe1175c56b09b845c21b2ac606bd6af60146)). It presents low immediate risk but represents an information disclosure vector if directory browsing remains enabled.

---

## V. Undetected/Benign Observations

The vast majority of infrastructure, subdomains, and web paths associated with [ahep.ac.uk](https://www.virustotal.com/gui/domain/ahep.ac.uk) and [aua.ac.uk](https://www.virustotal.com/gui/domain/aua.ac.uk) exhibit clean security profiles with zero vendor detections.

### 1. Primary Target Domains & Main Web Infrastructure
* [ahep.ac.uk](https://www.virustotal.com/gui/domain/ahep.ac.uk) (Verdict: 0/91, UNDETECTED)
* [aua.ac.uk](https://www.virustotal.com/gui/domain/aua.ac.uk) (Verdict: 0/91, UNDETECTED)

Both primary domains serve legitimate web resources for UK higher education administration.

### 2. Verified Benign Web Endpoints & Resources
The following evaluated web URLs returned clean verdicts across vendor engines (0/88 to 0/98 vendor detections):

* **Main Root & Canonical Web Pages**:
  * [https://ahep.ac.uk/](https://www.virustotal.com/gui/url/f037ae040f5f5e3415083afacc1d55d5d1e40c1b61fccc2ffdfec7eceaf3ec89)
  * [http://ahep.ac.uk/](https://www.virustotal.com/gui/url/9d531bcca0614f59931b35897fbad74b1b477c25d38738da80eeb48fda5c6e2d)
  * [http://www.ahep.ac.uk/](https://www.virustotal.com/gui/url/7fbeb8b892b5cbd212452490e4dec2860c47d661791b0fc6416b41e8b12cb1ef)
  * [https://aua.ac.uk/](https://www.virustotal.com/gui/url/23a3d2272b26ed34d43ce8277909d39cb020d75f6ac04cb9c78e463b6fc3f64b)
  * [http://aua.ac.uk/](https://www.virustotal.com/gui/url/ed4baf1be8d4fbca9179dcfe141c4285de8dc47d0d214b6342a32510490d5a86)

* **Functional Content Pages & Portal Endpoints**:
  * [https://ahep.ac.uk/member-login/](https://www.virustotal.com/gui/url/9ee0b942bff5f4525de90b34877d2505315d4e41b2f38e5ffc4fad5ef7879844)
  * [https://aua.ac.uk/member-login/](https://www.virustotal.com/gui/url/a265824b0115e6aeb620f933575e5b75e8180a0a2b1d8d4080a59cab08ed17e1)
  * [https://ahep.ac.uk/compassionate-communication-in-higher-education-leading-with-empathy-in-challenging-times](https://www.virustotal.com/gui/url/0246ba612be4214ec3ceca8a946ba40dfe2513b35d0e2ce2677e1120287276af)
  * [https://ahep.ac.uk/jisc-blog](https://www.virustotal.com/gui/url/6762647d843c10f9aa02c979b2f0782f4adc1e41c839e55c8a53a6a8038a5ed4)
  * [https://ahep.ac.uk/consultant-profile-amanda-owen-meehan/](https://www.virustotal.com/gui/url/cf9164299631ed41f2d4c45e34c595488b8ab637aef0971aada159ebe5a0b1b4)
  * [https://ahep.ac.uk/events/planning-your-next-he-career-steps/](https://www.virustotal.com/gui/url/f7a825cbf93c0c42b1d01fac84c53cd75ae643a1017d4691727aeddeeeaed9c8)
  * [https://ahep.ac.uk/events/aspiring-governance-professionals/](https://www.virustotal.com/gui/url/25b1b863b5e0455e6bc1fbe7a984a8459e4c64ecf47d8f431ee12e269cb31c5d)
  * [https://ahep.ac.uk/ai-event-series-2025/](https://www.virustotal.com/gui/url/871842ecddb30b11dd77b9a1a36ceb063b493f72d34664a4c7c7d1ece9e460d0)
  * [https://ahep.ac.uk/events/ahep-conference-2025/](https://www.virustotal.com/gui/url/e7457e2c3898067a8742c17052fe49b07da294cd9dfe726a7ad7deef0133b24c)
  * [https://ahep.ac.uk/events/presenting-yourself-with-impact/](https://www.virustotal.com/gui/url/2c38bc275ed3278868d89e9a751a1264648ee412021bae83108f1bc345dd3e6e)
  * [https://aua.ac.uk/aua-membership/](https://www.virustotal.com/gui/url/1cb1c0e086a0262657a5b6c81affff798e8cf8f0f8b1c7c1e2a87af22137c76a)
  * [https://aua.ac.uk/events/intro-to-he-november-2023/](https://www.virustotal.com/gui/url/c0b59f687bbaae5b5f2825ee544a6ac2d5dc360ca40cfbe010fbf260157839e9)
  * [https://aua.ac.uk/events/brand-you/](https://www.virustotal.com/gui/url/7543685b7d48216fd9e0dd85c3e9b2a77541ee931c8f6970d658d04ce24bbb83)
  * [https://aua.ac.uk/students-as-change-agents/](https://www.virustotal.com/gui/url/8e1009ac5b3a562f0928c54bfd0389c423c8aeb4526c1e0914996335ea0c697d)
  * [https://aua.ac.uk/category/professional-development/cpd-framework/](https://www.virustotal.com/gui/url/93441b7b147d40fd7ad18fe72382ad0f22be5d6a4d9e5b3391c86338e4f5002e)
  * [https://aua.ac.uk/about/](https://www.virustotal.com/gui/url/7670117b723f565145be34525375eab97ff048514fd118d2449e8c7e8997e873)
  * [https://aua.ac.uk/events/aua-2022/](https://www.virustotal.com/gui/url/f5d088d478e2e5366e55b63ac4df4de81fda3c32689d2436592fa2a1dbf42044)

* **Static Assets & Core WordPress Resources**:
  * [https://aua.ac.uk/wp-content/uploads/sites/37/2019/04/204-AUA-2019Enhancing-public.pdf](https://www.virustotal.com/gui/url/1279593a93fcec5332ddc18002e48516a3fb694948ffca2b739d9b905af133b9)
  * [https://ahep.ac.uk/wp-includes/js/tinymce/plugins/compat3x/](https://www.virustotal.com/gui/url/85ba17f4de6ad9bcca1b57a9c4f9312fc7a3a4ed3f9c74a724da8e28c998873b)
  * [https://ahep.ac.uk/wp-includes/Requests/src/Cookie/?C=D;O=A](https://www.virustotal.com/gui/url/14ecd70d6825f05b4c556beb4623fe1175c56b09b845c21b2ac606bd6af60146)

* **Raw SHA-256 URL Identifier Queries (Undetected)**:
  * [063cde12a668bbaf84c578eec4411388af226ed19921d3e61948d7d79fcc3ae8](https://www.virustotal.com/gui/url/063cde12a668bbaf84c578eec4411388af226ed19921d3e61948d7d79fcc3ae8)
  * [5381fd2f69b2cb12033fc653c0a88ca5308638065e4c027e04d6d35d007da04b](https://www.virustotal.com/gui/url/5381fd2f69b2cb12033fc653c0a88ca5308638065e4c027e04d6d35d007da04b)
  * [13498013168a784c66fca7fa43b15e09b3ac2812e64baa0cfdf5381adddf8ca3](https://www.virustotal.com/gui/url/13498013168a784c66fca7fa43b15e09b3ac2812e64baa0cfdf5381adddf8ca3)
  * [6909239badd08bdf9f388f1c00576dfadd56d43f6dd82bc4120549831dc929db](https://www.virustotal.com/gui/url/6909239badd08bdf9f388f1c00576dfadd56d43f6dd82bc4120549831dc929db)

### 3. Enumerated Subdomains
All observed subdomains are registered under legitimate institutional structures:
* [www.ahep.ac.uk](https://www.virustotal.com/gui/domain/www.ahep.ac.uk)
* [m.aua.ac.uk](https://www.virustotal.com/gui/domain/m.aua.ac.uk)
* [pilot.aua.ac.uk](https://www.virustotal.com/gui/domain/pilot.aua.ac.uk)
* [secure.aua.ac.uk](https://www.virustotal.com/gui/domain/secure.aua.ac.uk)
* [blogs.aua.ac.uk](https://www.virustotal.com/gui/domain/blogs.aua.ac.uk)
* [pgcertadmin.aua.ac.uk](https://www.virustotal.com/gui/domain/pgcertadmin.aua.ac.uk)
* [pgcertassessor.aua.ac.uk](https://www.virustotal.com/gui/domain/pgcertassessor.aua.ac.uk)
* [portal.aua.ac.uk](https://www.virustotal.com/gui/domain/portal.aua.ac.uk)
* [professionaldevelopment.aua.ac.uk](https://www.virustotal.com/gui/domain/professionaldevelopment.aua.ac.uk)
* [services.aua.ac.uk](https://www.virustotal.com/gui/domain/services.aua.ac.uk)
* [www.aua.ac.uk](https://www.virustotal.com/gui/domain/www.aua.ac.uk)
* [cpdframework.aua.ac.uk](https://www.virustotal.com/gui/domain/cpdframework.aua.ac.uk)
* [members.aua.ac.uk](https://www.virustotal.com/gui/domain/members.aua.ac.uk)

---

## Target (DOMAIN): [ahep.ac.uk](https://www.virustotal.com/gui/domain/ahep.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ahep.ac.uk/wp-includes/Requests/](https://www.virustotal.com/gui/url/17f56b48ee47c38845e43d8cca1e9a1e60b6fe46673ed72aa42a1c051551067d) *(Verdict: 1/92 malicious)*
  - [http://www.ahep.ac.uk/](https://www.virustotal.com/gui/url/7fbeb8b892b5cbd212452490e4dec2860c47d661791b0fc6416b41e8b12cb1ef) *(Verdict: 0/92 malicious)*
  - [https://ahep.ac.uk/member-login/](https://www.virustotal.com/gui/url/9ee0b942bff5f4525de90b34877d2505315d4e41b2f38e5ffc4fad5ef7879844) *(Verdict: 0/95 malicious)*
  - [https://ahep.ac.uk/](https://www.virustotal.com/gui/url/f037ae040f5f5e3415083afacc1d55d5d1e40c1b61fccc2ffdfec7eceaf3ec89) *(Verdict: 0/98 malicious)*
  - [https://ahep.ac.uk/compassionate-communication-in-higher-education-leading-with-empathy-in-challenging-times](https://www.virustotal.com/gui/url/0246ba612be4214ec3ceca8a946ba40dfe2513b35d0e2ce2677e1120287276af) *(Verdict: 0/98 malicious)*
  - [https://ahep.ac.uk/jisc-blog](https://www.virustotal.com/gui/url/6762647d843c10f9aa02c979b2f0782f4adc1e41c839e55c8a53a6a8038a5ed4) *(Verdict: 0/98 malicious)*
  - [https://ahep.ac.uk/wp-includes/Requests/src/Cookie/?C=D;O=A](https://www.virustotal.com/gui/url/14ecd70d6825f05b4c556beb4623fe1175c56b09b845c21b2ac606bd6af60146) *(Verdict: 0/97 malicious)*
  - [https://ahep.ac.uk/consultant-profile-amanda-owen-meehan/](https://www.virustotal.com/gui/url/cf9164299631ed41f2d4c45e34c595488b8ab637aef0971aada159ebe5a0b1b4) *(Verdict: 0/97 malicious)*
  - [https://ahep.ac.uk/wp-includes/js/tinymce/plugins/compat3x/](https://www.virustotal.com/gui/url/85ba17f4de6ad9bcca1b57a9c4f9312fc7a3a4ed3f9c74a724da8e28c998873b) *(Verdict: 0/97 malicious)*
  - [https://ahep.ac.uk/events/planning-your-next-he-career-steps/](https://www.virustotal.com/gui/url/f7a825cbf93c0c42b1d01fac84c53cd75ae643a1017d4691727aeddeeeaed9c8) *(Verdict: 0/96 malicious)*
  - [https://ahep.ac.uk/events/aspiring-governance-professionals/](https://www.virustotal.com/gui/url/25b1b863b5e0455e6bc1fbe7a984a8459e4c64ecf47d8f431ee12e269cb31c5d) *(Verdict: 0/96 malicious)*
  - [https://ahep.ac.uk/ai-event-series-2025/](https://www.virustotal.com/gui/url/871842ecddb30b11dd77b9a1a36ceb063b493f72d34664a4c7c7d1ece9e460d0) *(Verdict: 0/96 malicious)*
  - [https://ahep.ac.uk/events/ahep-conference-2025/](https://www.virustotal.com/gui/url/e7457e2c3898067a8742c17052fe49b07da294cd9dfe726a7ad7deef0133b24c) *(Verdict: 0/96 malicious)*
  - [https://ahep.ac.uk/events/presenting-yourself-with-impact/](https://www.virustotal.com/gui/url/2c38bc275ed3278868d89e9a751a1264648ee412021bae83108f1bc345dd3e6e) *(Verdict: 0/96 malicious)*
  - [http://ahep.ac.uk/](https://www.virustotal.com/gui/url/9d531bcca0614f59931b35897fbad74b1b477c25d38738da80eeb48fda5c6e2d) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [164.92.83.242](https://www.virustotal.com/gui/ip-address/164.92.83.242) *(Date: 2026-06-09)*
  - [134.209.18.46](https://www.virustotal.com/gui/ip-address/134.209.18.46) *(Date: 2023-09-13)*
- **Subdomains**:
  - [ahep.ac.uk](https://www.virustotal.com/gui/domain/ahep.ac.uk)
  - [www.ahep.ac.uk](https://www.virustotal.com/gui/domain/www.ahep.ac.uk)
---
## Target (DOMAIN): [aua.ac.uk](https://www.virustotal.com/gui/domain/aua.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://aua.ac.uk/](https://www.virustotal.com/gui/url/ed4baf1be8d4fbca9179dcfe141c4285de8dc47d0d214b6342a32510490d5a86) *(Verdict: 0/92 malicious)*
  - [https://aua.ac.uk/](https://www.virustotal.com/gui/url/23a3d2272b26ed34d43ce8277909d39cb020d75f6ac04cb9c78e463b6fc3f64b) *(Verdict: 0/92 malicious)*
  - [https://aua.ac.uk/aua-membership/](https://www.virustotal.com/gui/url/1cb1c0e086a0262657a5b6c81affff798e8cf8f0f8b1c7c1e2a87af22137c76a) *(Verdict: 0/96 malicious)*
  - [https://aua.ac.uk/events/intro-to-he-november-2023/](https://www.virustotal.com/gui/url/c0b59f687bbaae5b5f2825ee544a6ac2d5dc360ca40cfbe010fbf260157839e9) *(Verdict: 0/96 malicious)*
  - [https://aua.ac.uk/events/brand-you/](https://www.virustotal.com/gui/url/7543685b7d48216fd9e0dd85c3e9b2a77541ee931c8f6970d658d04ce24bbb83) *(Verdict: 0/91 malicious)*
  - [https://aua.ac.uk/wp-content/uploads/sites/37/2019/04/204-AUA-2019Enhancing-public.pdf](https://www.virustotal.com/gui/url/1279593a93fcec5332ddc18002e48516a3fb694948ffca2b739d9b905af133b9) *(Verdict: 0/90 malicious)*
  - [https://aua.ac.uk/member-login/](https://www.virustotal.com/gui/url/a265824b0115e6aeb620f933575e5b75e8180a0a2b1d8d4080a59cab08ed17e1) *(Verdict: 0/90 malicious)*
  - [063cde12a668bbaf84c578eec4411388af226ed19921d3e61948d7d79fcc3ae8](https://www.virustotal.com/gui/url/063cde12a668bbaf84c578eec4411388af226ed19921d3e61948d7d79fcc3ae8) *(Verdict: Undetected)*
  - [https://aua.ac.uk/students-as-change-agents/](https://www.virustotal.com/gui/url/8e1009ac5b3a562f0928c54bfd0389c423c8aeb4526c1e0914996335ea0c697d) *(Verdict: 0/90 malicious)*
  - [https://aua.ac.uk/category/professional-development/cpd-framework/](https://www.virustotal.com/gui/url/93441b7b147d40fd7ad18fe72382ad0f22be5d6a4d9e5b3391c86338e4f5002e) *(Verdict: 0/88 malicious)*
  - [5381fd2f69b2cb12033fc653c0a88ca5308638065e4c027e04d6d35d007da04b](https://www.virustotal.com/gui/url/5381fd2f69b2cb12033fc653c0a88ca5308638065e4c027e04d6d35d007da04b) *(Verdict: Undetected)*
  - [13498013168a784c66fca7fa43b15e09b3ac2812e64baa0cfdf5381adddf8ca3](https://www.virustotal.com/gui/url/13498013168a784c66fca7fa43b15e09b3ac2812e64baa0cfdf5381adddf8ca3) *(Verdict: Undetected)*
  - [https://aua.ac.uk/about/](https://www.virustotal.com/gui/url/7670117b723f565145be34525375eab97ff048514fd118d2449e8c7e8997e873) *(Verdict: 0/88 malicious)*
  - [6909239badd08bdf9f388f1c00576dfadd56d43f6dd82bc4120549831dc929db](https://www.virustotal.com/gui/url/6909239badd08bdf9f388f1c00576dfadd56d43f6dd82bc4120549831dc929db) *(Verdict: Undetected)*
  - [https://aua.ac.uk/events/aua-2022/](https://www.virustotal.com/gui/url/f5d088d478e2e5366e55b63ac4df4de81fda3c32689d2436592fa2a1dbf42044) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [134.209.18.46](https://www.virustotal.com/gui/ip-address/134.209.18.46) *(Date: 2024-01-13)*
  - [85.159.210.77](https://www.virustotal.com/gui/ip-address/85.159.210.77) *(Date: 2019-11-04)*
  - [78.109.168.79](https://www.virustotal.com/gui/ip-address/78.109.168.79) *(Date: 2014-06-02)*
- **Subdomains**:
  - [m.aua.ac.uk](https://www.virustotal.com/gui/domain/m.aua.ac.uk)
  - [pilot.aua.ac.uk](https://www.virustotal.com/gui/domain/pilot.aua.ac.uk)
  - [secure.aua.ac.uk](https://www.virustotal.com/gui/domain/secure.aua.ac.uk)
  - [blogs.aua.ac.uk](https://www.virustotal.com/gui/domain/blogs.aua.ac.uk)
  - [pgcertadmin.aua.ac.uk](https://www.virustotal.com/gui/domain/pgcertadmin.aua.ac.uk)
  - [pgcertassessor.aua.ac.uk](https://www.virustotal.com/gui/domain/pgcertassessor.aua.ac.uk)
  - [portal.aua.ac.uk](https://www.virustotal.com/gui/domain/portal.aua.ac.uk)
  - [professionaldevelopment.aua.ac.uk](https://www.virustotal.com/gui/domain/professionaldevelopment.aua.ac.uk)
  - [services.aua.ac.uk](https://www.virustotal.com/gui/domain/services.aua.ac.uk)
  - [aua.ac.uk](https://www.virustotal.com/gui/domain/aua.ac.uk)
  - [www.aua.ac.uk](https://www.virustotal.com/gui/domain/www.aua.ac.uk)
  - [cpdframework.aua.ac.uk](https://www.virustotal.com/gui/domain/cpdframework.aua.ac.uk)
  - [members.aua.ac.uk](https://www.virustotal.com/gui/domain/members.aua.ac.uk)
---