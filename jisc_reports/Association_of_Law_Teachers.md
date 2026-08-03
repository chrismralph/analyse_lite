# GTI Analysis Report
Generated on: 2026-07-31 12:47:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `lawteacher.ac.uk`

**Date**: July 31, 2026  
**Prepared by**: Senior Cyber Threat Intelligence Analyst  
**Target Domain**: [lawteacher.ac.uk](https://www.virustotal.com/gui/domain/lawteacher.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the educational resource domain [lawteacher.ac.uk](https://www.virustotal.com/gui/domain/lawteacher.ac.uk). Based on aggregated multi-vendor telemetry from VirusTotal/GTI, the domain currently maintains a **0/91 benign verdict** with an overall assessment verdict of **UNDETECTED** and a baseline security risk rating of **NONE**.

However, deep-dive forensic telemetry and correlation analysis reveal several notable risk vectors and infrastructure operational patterns:
1. **CMS Compromise & SEO Poisoning Indicators**: The presence of historical or residual anomalous URL paths (e.g., containing spam/magic spell solicitation keywords beneath `/wp-content/pages/`) indicates that WordPress hosting environments associated with [lawteacher.ac.uk](https://www.virustotal.com/gui/domain/lawteacher.ac.uk) may have suffered localized Content Management System (CMS) compromise or unauthorized content injection.
2. **Iconography & Favicon Correlation**: Shared favicon hashes tie the domain to files [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f). While these files are benign assets (such as icon files), tracking favicon hashes is critical to monitoring potential brand spoofing or phishing sites targeting academic platforms.
3. **Infrastructure Dynamic Migration**: Historical IP resolution records show recurring shifts across hosting infrastructure, ranging from GoDaddy/Wix IPs (e.g., [160.153.0.8](https://www.virustotal.com/gui/ip-address/160.153.0.8), [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)) to shared cloud servers ([92.205.2.52](https://www.virustotal.com/gui/ip-address/92.205.2.52), [185.119.173.76](https://www.virustotal.com/gui/ip-address/185.119.173.76)). Exposed management endpoints ([cpanel.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lawteacher.ac.uk) and [webdisk.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lawteacher.ac.uk)) represent potential entry points for brute-force or credential stuffing attacks.

---

## II. Threat Actors and Campaigns

While no specific Advanced Persistent Threat (APT) group or tracked Cybercrime syndicate (e.g., FIN/TA actors) is currently directly attributed to [lawteacher.ac.uk](https://www.virustotal.com/gui/domain/lawteacher.ac.uk) in vendor telemetry, operational patterns indicate exposure to automated web exploitation campaigns:

### 1. Blackhat SEO & Search Engine Poisoning Campaigns
- **Modus Operandi**: Opportunistic threat actors scan for vulnerable WordPress plugins or weak cPanel credentials on academic (.ac.uk) and educational domains. Once access is gained, actors upload hidden static HTML files or modify existing templates to host high-volume spam links (e.g., commercial spells, essay mills, or illicit pharmaceuticals).
- **Target Path Evidence**: The existence of `http://lawteacher.ac.uk/wp-content/pages/need_a_powerful_spell_to_bring_a_lover_back_to_you__here_s_how_to_do_it_.html` is characteristic of automated SEO poisoning artifacts designed to abuse academic domain authority to boost rogue search engine rankings.

### 2. Infrastructure Hijacking and Brand Impersonation Risks
- **Favicon Pivoting**: Correlation with files [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) allows intelligence teams to hunt for lookalike sites using identical branding assets. Phishing campaigns targeting law students or academic credentials frequently copy brand favicons to bypass superficial user scrutiny.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **CMS Integrity Audit & Cleanup**: Audit all directories under `/wp-content/` and `/wp-content/pages/` on [lawteacher.ac.uk](https://www.virustotal.com/gui/domain/lawteacher.ac.uk). Remove unapproved static HTML pages and scan for webshells or backdoors.
2. **Access Control Hardening**: Restrict external administrative access to sensitive administrative subdomains, including [cpanel.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lawteacher.ac.uk) and [webdisk.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lawteacher.ac.uk), behind MFA and IP allowlists.
3. **Content Security Policy (CSP) & Header Management**: Enforce strict CSP headers to prevent unauthorized script execution and malicious iframe injection.
4. **Active Threat Hunting**: Deploy detection logic to monitor for unauthorized icon asset reuse or suspicious inbound web traffic referencing legacy injection paths.

### Draft YARA Rule
The following YARA rule is designed to detect web server compromise artifacts and SEO spam injection files containing typical spam pattern keywords embedded within WordPress directories:

```yara
rule Web_SEO_Poisoning_Artifact {
    meta:
        description = "Detects web spam and SEO injection artifacts observed in compromised WordPress directories"
        author = "CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "lawteacher.ac.uk threat assessment"
    strings:
        $wp_dir1 = "/wp-content/pages/" ascii lower
        $wp_dir2 = "/wp-content/plugins/" ascii lower
        $spam_phrase1 = "powerful spell to bring a lover back" ascii nocase
        $spam_phrase2 = "bring back lost lover" ascii nocase
        $html_tag1 = "<title>" ascii lower
        $html_tag2 = "</title>" ascii lower
    condition:
        uint32(0) == 0x6d74683c or uint32(0) == 0x213f3c3f or any of ($wp_dir*) and (any of ($spam_phrase*)) and (all of ($html_tag*))
}
```

### Network Blocklist Candidates
The following network infrastructure should be monitored or restricted based on threat telemetry correlation:

* **Historical IP Resolutions**:
  * [160.153.0.8](https://www.virustotal.com/gui/ip-address/160.153.0.8)
  * [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)
  * [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)
  * [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186)
  * [92.205.2.52](https://www.virustotal.com/gui/ip-address/92.205.2.52)
  * [185.119.173.76](https://www.virustotal.com/gui/ip-address/185.119.173.76)
  * [79.170.44.203](https://www.virustotal.com/gui/ip-address/79.170.44.203)

* **High-Risk Subdomains**:
  * [cpanel.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lawteacher.ac.uk)
  * [webdisk.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lawteacher.ac.uk)
  * [webmail.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/webmail.lawteacher.ac.uk)

---

## IV. Key Threats Identified

Although security vendors have not issued malicious flags against primary target files, intelligence correlation highlights key operational and lookalike assets categorized by severity risk below:

### Low / Informational Severity: Correlated Lookalike Favicon Files

| File Hash / Identifier | Classification | Severity | Analysis & Correlation Details |
| :--- | :--- | :--- | :--- |
| [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) | Favicon Image File | Informational | Shared favicon asset matching [lawteacher.ac.uk](https://www.virustotal.com/gui/domain/lawteacher.ac.uk). Used to track infrastructure correlation and detect potential typosquatted/phishing sites copying the platform's visual identity. |
| [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) | Favicon / Icon File | Informational | Identical branding asset correlate. Used in cross-referencing lookalike domains across threat intelligence feeds. |
| [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) | Favicon / Icon File | Informational | Additional related icon file tied to the primary web server configuration. |

### Medium Severity: Anomalous & Injected Path Telemetry
- **Anomalous URL**: `http://lawteacher.ac.uk/wp-content/pages/need_a_powerful_spell_to_bring_a_lover_back_to_you__here_s_how_to_do_it_.html`
  - **Verdict**: 0/89 Malicious (Vendor Undetected)
  - **Context**: Although security engines do not flag this URL as active malware delivery, the path structure strongly indicates SEO injection or unauthorized file upload within the WordPress installation directory (`/wp-content/pages/`). Such pages are frequently used to abuse target domain authority for search engine manipulation or affiliate redirection schemes.

---

## V. Undetected/Benign Observations

### 1. Main Domain and Operational Web Infrastructure
The core host [lawteacher.ac.uk](https://www.virustotal.com/gui/domain/lawteacher.ac.uk) and its main public domain entry [www.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/www.lawteacher.ac.uk) present no vendor detections across 91 security engines. Standard operational URLs, including academic content and resource pages, reflect benign status:
- `http://lawteacher.ac.uk/` *(0/92 malicious)*
- `https://lawteacher.ac.uk/` *(0/92 malicious)*
- `https://lawteacher.ac.uk/online-learning/` *(0/94 malicious)*
- `https://lawteacher.ac.uk/journal/` *(0/92 malicious)*
- `http://lawteacher.ac.uk/journal/?COLLCC=283857419` *(0/92 malicious)*
- `https://lawteacher.ac.uk/journal.asp` *(0/90 malicious)*
- `http://lawteacher.ac.uk/alt-blog-2/` *(0/90 malicious)*
- `http://lawteacher.ac.uk/?COLLCC=611012043` *(0/90 malicious)*
- `http://lawteacher.ac.uk/connecting-legal-education/connect-legal-education-belonging-and-community-the-magna-carta-law-and-criminology-gazette/` *(0/90 malicious)*
- `https://lawteacher.ac.uk/careers/whats-really-lacking-from-the-academic-curriculum-is-that-practical-skill-which-you-can-take-forward-in-your-legal-career-embedding-employability-skills-a-student-perspective/` *(0/90 malicious)*
- `http://lawteacher.ac.uk/wp-content/pages/the-capital-asset-pricing-model.html` *(0/93 malicious)*
- `http://lawteacher.ac.uk/connecting-legal-education/connecting-legal-education-staff-wellbeing/` *(0/93 malicious)*
- `http://lawteacher.ac.uk/connecting-legal-education/legally-bound-the-escape-room-concept/` *(0/93 malicious)*

### 2. Service Subdomains & Exposure
Analysis of mapped subdomains shows standard hosting management endpoints associated with cPanel configurations:
- [mail.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/mail.lawteacher.ac.uk) & [webmail.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/webmail.lawteacher.ac.uk): Active mail delivery interfaces.
- [cpanel.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lawteacher.ac.uk) & [webdisk.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lawteacher.ac.uk): Administrative portals. While benign in vendor scoring, these public endpoints require strict authentication policies to prevent unauthorized access.

### 3. IP Infrastructure History
Historical DNS resolutions indicate dynamic web host management over time:
- [160.153.0.8](https://www.virustotal.com/gui/ip-address/160.153.0.8) ( GoDaddy Hosting, resolved October 2025 )
- [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107), [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171), [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186) ( Wix / Cloud Infrastructure, resolved April–May 2024 )
- [92.205.2.52](https://www.virustotal.com/gui/ip-address/92.205.2.52) ( April 2022 )
- [185.119.173.76](https://www.virustotal.com/gui/ip-address/185.119.173.76) ( January 2020 )
- [79.170.44.203](https://www.virustotal.com/gui/ip-address/79.170.44.203) ( December 2019 )

None of these IP resolutions present active malware distribution flags directly associated with [lawteacher.ac.uk](https://www.virustotal.com/gui/domain/lawteacher.ac.uk), confirming that the platform currently operates as a clean educational web service with minimal ambient threat risk.

---

## Target (DOMAIN): [lawteacher.ac.uk](https://www.virustotal.com/gui/domain/lawteacher.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lawteacher.ac.uk/](https://www.virustotal.com/gui/url/39ca720cea1a31f9a5556e1be3da52109a61a86a9fd3b1542fee744556f06f59) *(Verdict: 0/92 malicious)*
  - [https://lawteacher.ac.uk/](https://www.virustotal.com/gui/url/72544e8b1c80e72cacf9a7c20816efcbd218a5571589f31530c60ae9bb24bc6f) *(Verdict: 0/92 malicious)*
  - [https://lawteacher.ac.uk/online-learning/](https://www.virustotal.com/gui/url/b5f36a876018a516b6cadad462aecffd643a88ace235b95401dc657a2fe6e7a2) *(Verdict: 0/94 malicious)*
  - [http://lawteacher.ac.uk/journal/?COLLCC=283857419](https://www.virustotal.com/gui/url/cc4ce6cf282d51ccc6b626096b33561f89f28268fdad4a29089790835accc1ac) *(Verdict: 0/92 malicious)*
  - [https://lawteacher.ac.uk/journal/](https://www.virustotal.com/gui/url/9ccc7861aa446d5c4c81daf9ffc2e1af1a40154334f22f7ecdcf6566277725ec) *(Verdict: 0/92 malicious)*
  - [https://lawteacher.ac.uk/journal.asp](https://www.virustotal.com/gui/url/414ee426e55fca5961cf4fab7e5d93f18387e1bc34aeeab4c3fb03e35cd1b5d6) *(Verdict: 0/90 malicious)*
  - [http://lawteacher.ac.uk/wp-content/pages/need_a_powerful_spell_to_bring_a_lover_back_to_you__here_s_how_to_do_it_.html](https://www.virustotal.com/gui/url/00354b56216c7da93fc58e4589b219cbc34d8f420af93d5b98d3d70c6a01f4d2) *(Verdict: 0/89 malicious)*
  - [http://lawteacher.ac.uk/alt-blog-2/](https://www.virustotal.com/gui/url/3f0b0e3629457783c9de455701afcf01bbd229fdab1f36febabd8b6399dcea52) *(Verdict: 0/90 malicious)*
  - [http://lawteacher.ac.uk/?COLLCC=611012043](https://www.virustotal.com/gui/url/526ff4e2f646294baf5d4641768d6da94f0a958b92f2f5b00eca8b8413030ac1) *(Verdict: 0/90 malicious)*
  - [http://lawteacher.ac.uk/connecting-legal-education/connect-legal-education-belonging-and-community-the-magna-carta-law-and-criminology-gazette/](https://www.virustotal.com/gui/url/f61798a177931ad0eb0f624cf481fa3631de11a7e2fb420d3ccaaf48c8458d6d) *(Verdict: 0/90 malicious)*
  - [https://lawteacher.ac.uk/careers/whats-really-lacking-from-the-academic-curriculum-is-that-practical-skill-which-you-can-take-forward-in-your-legal-career-embedding-employability-skills-a-student-perspective/](https://www.virustotal.com/gui/url/5c42890d5d1e5f489ad6c0a1c13c663ac688b8a7e3638684bf78c4ece14d5e1c) *(Verdict: 0/90 malicious)*
  - [http://lawteacher.ac.uk/journal/](https://www.virustotal.com/gui/url/e601126429892546452d2f23b69ebb955d65548ac5bd78adb76880fa34a75bee) *(Verdict: 0/89 malicious)*
  - [http://lawteacher.ac.uk/wp-content/pages/the-capital-asset-pricing-model.html](https://www.virustotal.com/gui/url/33f45608b8ae904adaa01966e889a2b0e86dc14d66526c153c400311946b6b87) *(Verdict: 0/93 malicious)*
  - [http://lawteacher.ac.uk/connecting-legal-education/connecting-legal-education-staff-wellbeing/](https://www.virustotal.com/gui/url/4811216161d6a429611529fc07387f384aabdb6fccea06061eb9a82d2651d085) *(Verdict: 0/93 malicious)*
  - [http://lawteacher.ac.uk/connecting-legal-education/legally-bound-the-escape-room-concept/](https://www.virustotal.com/gui/url/94b1da2cbdda3fe5703c7d44a0cb1fb9229a7dd0f95afd7604fdd4eed0e359e5) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [160.153.0.8](https://www.virustotal.com/gui/ip-address/160.153.0.8) *(Date: 2025-10-19)*
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2024-05-19)*
  - [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171) *(Date: 2024-04-24)*
  - [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186) *(Date: 2024-04-21)*
  - [92.205.2.52](https://www.virustotal.com/gui/ip-address/92.205.2.52) *(Date: 2022-04-07)*
  - [185.119.173.76](https://www.virustotal.com/gui/ip-address/185.119.173.76) *(Date: 2020-01-30)*
  - [79.170.44.203](https://www.virustotal.com/gui/ip-address/79.170.44.203) *(Date: 2019-12-01)*
- **Subdomains**:
  - [webdisk.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/webdisk.lawteacher.ac.uk)
  - [cpanel.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/cpanel.lawteacher.ac.uk)
  - [mail.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/mail.lawteacher.ac.uk)
  - [webmail.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/webmail.lawteacher.ac.uk)
  - [lawteacher.ac.uk](https://www.virustotal.com/gui/domain/lawteacher.ac.uk)
  - [www.lawteacher.ac.uk](https://www.virustotal.com/gui/domain/www.lawteacher.ac.uk)
---