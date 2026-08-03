# GTI Analysis Report
Generated on: 2026-07-31 13:07:46


## Executive AI Risk Report (Gemini)
# Executive Risk Report: UK Higher Education Sector Infrastructure Analysis

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Data Source:** VirusTotal / GTI Aggregated Telemetry  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on four primary UK higher education and research infrastructure domain targets: [crest.ac.uk](https://www.virustotal.com/gui/domain/crest.ac.uk), [guildhe.ac.uk](https://www.virustotal.com/gui/domain/guildhe.ac.uk), [scop.ac.uk](https://www.virustotal.com/gui/domain/scop.ac.uk), and [ukadia.ac.uk](https://www.virustotal.com/gui/domain/ukadia.ac.uk). All four main domain assets currently hold an overall assessment verdict of **UNDETECTED** with **NONE** severity across security vendor engines (0/91 detections).

However, an in-depth relationship and infrastructure graph analysis reveals key risk factors that warrant attention:
1. **Shared Multi-Domain Infrastructure**: Historical and active DNS resolutions demonstrate heavy shared hosting consolidation across [35.233.33.93](https://www.virustotal.com/gui/ip-address/35.233.33.93), [213.138.109.152](https://www.virustotal.com/gui/ip-address/213.138.109.152), and [34.90.204.253](https://www.virustotal.com/gui/ip-address/34.90.204.253). Compromise of shared hosting environments creates centralized exposure for multiple institutional bodies.
2. **Low-Level Endpoint Detections**: Cleartext HTTP endpoints associated with [crest.ac.uk](https://www.virustotal.com/gui/domain/crest.ac.uk) (specifically [http://www.crest.ac.uk/](https://www.virustotal.com/gui/url/a55240ca686fff82c362922ef6d7cdb73ede2635057d51ecb9ccfaf8f3c56e8d) and [http://crest.ac.uk/](https://www.virustotal.com/gui/url/574ff57489961bc1bac20f5d8a87413ab1e5c7e1e32ef4718768fe5a95ac1f08)) are currently flagged by security vendors (1/96), presenting potential risk of traffic interception or reputation degradation.
3. **Sensitive Document Exposure**: A communicating procurement document, [GuildHE Mini Tender for Banking Services.docx (51c34990251d...)](https://www.virustotal.com/gui/file/51c34990251db6ab0e0e111cbc33bf1b537da453a7da4a45a4c0c5b0ab87a36c), is associated with [guildhe.ac.uk](https://www.virustotal.com/gui/domain/guildhe.ac.uk). While showing 0/76 malicious detections, financial tender documents are high-value targets for spear-phishing, business email compromise (BEC), and macro-based malware lure templates.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
* **Identified Threat Actors**: **None Explicitly Identified**  
Currently, no known Advanced Persistent Threat (APT) groups or cybercrime syndicates are definitively tied to the target domains or associated telemetry provided in this report.

### Campaign Analysis
* **Identified Campaigns**: **None Explicitly Identified**  
There is no telemetry indicating an active malware campaign, extortion attempt, or coordinated phishing push targeting these specific domains at this time.

### Infrastructure & Supply Chain Analysis
Despite the absence of active threat actor attribution, structural risk exists within shared hosting infrastructure. Domain resolution histories show overlap across distinct academic organizations:
* [35.233.33.93](https://www.virustotal.com/gui/ip-address/35.233.33.93) (Google Cloud Platform) served as an IP endpoint for [crest.ac.uk](https://www.virustotal.com/gui/domain/crest.ac.uk), [guildhe.ac.uk](https://www.virustotal.com/gui/domain/guildhe.ac.uk), and [ukadia.ac.uk](https://www.virustotal.com/gui/domain/ukadia.ac.uk) simultaneously around December 2019.
* [213.138.109.152](https://www.virustotal.com/gui/ip-address/213.138.109.152) hosted [crest.ac.uk](https://www.virustotal.com/gui/domain/crest.ac.uk), [guildhe.ac.uk](https://www.virustotal.com/gui/domain/guildhe.ac.uk), and [ukadia.ac.uk](https://www.virustotal.com/gui/domain/ukadia.ac.uk) during late 2018.
* [34.90.204.253](https://www.virustotal.com/gui/ip-address/34.90.204.253) hosted both [guildhe.ac.uk](https://www.virustotal.com/gui/domain/guildhe.ac.uk) and [ukadia.ac.uk](https://www.virustotal.com/gui/domain/ukadia.ac.uk) in late 2020.

*Risk Impact*: Concentrated shared infrastructure increases supply-chain risk. A vulnerability or compromise in a single webserver or content management system (CMS) deployment on these shared IP nodes could impact multiple academic entities.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Enforce Strict HTTPS & HSTS**: Enforce mandatory SSL/TLS redirection across [crest.ac.uk](https://www.virustotal.com/gui/domain/crest.ac.uk) to mitigate vendor flags on cleartext HTTP endpoints [http://www.crest.ac.uk/](https://www.virustotal.com/gui/url/a55240ca686fff82c362922ef6d7cdb73ede2635057d51ecb9ccfaf8f3c56e8d) and [http://crest.ac.uk/](https://www.virustotal.com/gui/url/574ff57489961bc1bac20f5d8a87413ab1e5c7e1e32ef4718768fe5a95ac1f08).
2. **Audit Procurement Document Assets**: Perform internal data loss prevention (DLP) and security integrity audits on public document assets, specifically [GuildHE Mini Tender for Banking Services.docx (51c34990251d...)](https://www.virustotal.com/gui/file/51c34990251db6ab0e0e111cbc33bf1b537da453a7da4a45a4c0c5b0ab87a36c), ensuring no sensitive internal banking metadata or payload structures are embedded.
3. **Deploy YARA Detection Rules**: Implement endpoint detection rules across email gateways and host agents to monitor docx files mimicking organizational tender templates.

### Detection Engineering: YARA Rules Syntax

```yara
rule Suspicious_Academic_Procurement_Document {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects DOCX files matching academic banking tender structures to guard against spear-phishing lure templates"
        reference = "https://www.virustotal.com/gui/file/51c34990251db6ab0e0e111cbc33bf1b537da453a7da4a45a4c0c5b0ab87a36c"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $zip_header = { 50 4B 03 04 }
        $doc_word = "word/" ascii
        $str_guild = "GuildHE" ascii wide nocase
        $str_tender = "Mini Tender" ascii wide nocase
        $str_banking = "Banking Services" ascii wide nocase
    condition:
        $zip_header at 0 and $doc_word and all of ($str_*)
}
```

### Network Blocklist Candidates

#### URLs Flagged / Requiring Monitoring:
* [http://www.crest.ac.uk/](https://www.virustotal.com/gui/url/a55240ca686fff82c362922ef6d7cdb73ede2635057d51ecb9ccfaf8f3c56e8d)
* [http://crest.ac.uk/](https://www.virustotal.com/gui/url/574ff57489961bc1bac20f5d8a87413ab1e5c7e1e32ef4718768fe5a95ac1f08)

#### IP Resolution Node Candidates for Audit:
* [35.187.173.105](https://www.virustotal.com/gui/ip-address/35.187.173.105)
* [35.233.33.93](https://www.virustotal.com/gui/ip-address/35.233.33.93)
* [213.138.109.152](https://www.virustotal.com/gui/ip-address/213.138.109.152)
* [212.110.188.254](https://www.virustotal.com/gui/ip-address/212.110.188.254)
* [23.185.0.4](https://www.virustotal.com/gui/ip-address/23.185.0.4)
* [172.67.174.14](https://www.virustotal.com/gui/ip-address/172.67.174.14)
* [104.21.80.39](https://www.virustotal.com/gui/ip-address/104.21.80.39)
* [34.90.204.253](https://www.virustotal.com/gui/ip-address/34.90.204.253)
* [172.67.130.230](https://www.virustotal.com/gui/ip-address/172.67.130.230)
* [104.21.3.154](https://www.virustotal.com/gui/ip-address/104.21.3.154)

---

## IV. Key Threats Identified

### Critical & High Severity Threats
* *No Critical or High severity threats were identified in the current GTI dataset.*

### Medium Severity Threats
* **Communicating Procurement Document**:  
  * **File Asset**: [GuildHE Mini Tender for Banking Services.docx (51c34990251d...)](https://www.virustotal.com/gui/file/51c34990251db6ab0e0e111cbc33bf1b537da453a7da4a45a4c0c5b0ab87a36c)  
  * **Verdict**: 0/76 Malicious (Undetected).  
  * **Analysis**: Although vendor scores are clean, financial procurement documents hosted or communicated via academic domains represent high-risk attack surfaces. Threat actors regularly utilize legitimate tender themes to build convincing lure documents or compromise public uploads to serve malicious macros/external template injections. Continuous monitoring is required.

### Low Severity Threats
* **Unencrypted HTTP Endpoint Flags**:  
  * **URL Assets**: [http://www.crest.ac.uk/](https://www.virustotal.com/gui/url/a55240ca686fff82c362922ef6d7cdb73ede2635057d51ecb9ccfaf8f3c56e8d) and [http://crest.ac.uk/](https://www.virustotal.com/gui/url/574ff57489961bc1bac20f5d8a87413ab1e5c7e1e32ef4718768fe5a95ac1f08)  
  * **Verdict**: 1/96 Malicious.  
  * **Analysis**: Low-level detection likely driven by security vendors penalizing non-HTTPS scheme implementations or legacy HTTP redirect configurations. Requires technical remediation to enforce TLS.

---

## V. Undetected/Benign Observations

The vast majority of infrastructure objects across all target domains exhibit clean security scores and standard academic operating patterns.

### Target Domain Verifications
* [crest.ac.uk](https://www.virustotal.com/gui/domain/crest.ac.uk) - **0/91 Malicious** (Undetected). Subdomains include [collaborate.crest.ac.uk](https://www.virustotal.com/gui/domain/collaborate.crest.ac.uk), [www.crest.ac.uk](https://www.virustotal.com/gui/domain/www.crest.ac.uk), and [collections.crest.ac.uk](https://www.virustotal.com/gui/domain/collections.crest.ac.uk). Associated secure endpoints such as [https://marjon.collections.crest.ac.uk/](https://www.virustotal.com/gui/url/92d5b0a43c438aba85a8a84e20f5517bdb86cc164e530d30f936351add2cf2d4) (0/92) and [http://marjon.collections.crest.ac.uk/](https://www.virustotal.com/gui/url/f8caeaf5cab52fcba9c200d5702674ad54d28c8875765ba1834d3b62f93ed990) (0/92) are fully benign.
* [guildhe.ac.uk](https://www.virustotal.com/gui/domain/guildhe.ac.uk) - **0/91 Malicious** (Undetected). Subdomains include [research.guildhe.ac.uk](https://www.virustotal.com/gui/domain/research.guildhe.ac.uk), [repository.guildhe.ac.uk](https://www.virustotal.com/gui/domain/repository.guildhe.ac.uk), [guildhe.ac.uk](https://www.virustotal.com/gui/domain/guildhe.ac.uk), and [www.guildhe.ac.uk](https://www.virustotal.com/gui/domain/www.guildhe.ac.uk).
* [scop.ac.uk](https://www.virustotal.com/gui/domain/scop.ac.uk) - **0/91 Malicious** (Undetected). Subdomains include [www.scop.ac.uk](https://www.virustotal.com/gui/domain/www.scop.ac.uk).
* [ukadia.ac.uk](https://www.virustotal.com/gui/domain/ukadia.ac.uk) - **0/91 Malicious** (Undetected). Subdomains include [www.ukadia.ac.uk](https://www.virustotal.com/gui/domain/www.ukadia.ac.uk) and [ukadia.ac.uk](https://www.virustotal.com/gui/domain/ukadia.ac.uk).

### Verified Safe URLs & Academic Repository Assets
Numerous academic publishing, repository, and informational URLs were evaluated and confirmed benign across 90+ security engines:
* **GuildHE Network Endpoints**:
  * [http://guildhe.ac.uk/](https://www.virustotal.com/gui/url/cfbb414cd5020f558e8bd337d196c27add94303308011b734825b5bfbf1a551a) (0/92)
  * [https://guildhe.ac.uk/](https://www.virustotal.com/gui/url/77d3e412a1cd6f130cac05ba7c13338a8bfaa2528e3aefe3d54302fcb7f8a494) (0/92)
  * [http://www.guildhe.ac.uk/](https://www.virustotal.com/gui/url/ea50aeffe2645ca6da8f31830aba1089d5ddca45906d48e58c3bde24dc0ec4bd) (0/92)
  * [https://guildhe.ac.uk/events/guildhe-joint-admissions-and-marketing-and-communications-networks](https://www.virustotal.com/gui/url/4082bdb7f10cab9b3680dd70f895b5f642ad7c3a5ea709bac4efda8588b25553) (0/92)
  * [https://bnu.repository.guildhe.ac.uk/](https://www.virustotal.com/gui/url/d83b9096c5a33eb2e30bb7755708c7f3e2cb324c9840029fc1316d64a9adb850) (0/93)
  * [https://nul.repository.guildhe.ac.uk/](https://www.virustotal.com/gui/url/98e24fabd9d1fb8993c50925935730482c202c524f4f8cdbc8ee648733af4cad) (0/95)
  * [https://rau.repository.guildhe.ac.uk/](https://www.virustotal.com/gui/url/783716c4e78ae42a54c20212ef8a94b3d0f4a51a4c6c557a0ebed3ac8b427be1) (0/98)
  * [https://bruford.repository.guildhe.ac.uk/](https://www.virustotal.com/gui/url/1dd95e7a1e58505a05d55a6dd3c8585395b61f0d286839cb346ac79bdb42a781) (0/98)
  * [http://wrexham.repository.guildhe.ac.uk/](https://www.virustotal.com/gui/url/37c7075b2ac3d9fa516f1697123941dd13cdc4d09722c53a8fc804b725178c1d) (0/97)
  * [https://guildhe.ac.uk/our-membership/our-members/walbrook-institute-london](https://www.virustotal.com/gui/url/ff3a2f6006ab4473bd1914af4ef0bd73e51cf53826cce9c2bc6d25ccb7025357) (0/97)
  * [https://research.guildhe.ac.uk/](https://www.virustotal.com/gui/url/9a5ac49e10efbebb419d57239ca9819784ea361b3c014ca74cb6edadf8ab695c) (0/96)
  * [https://guildhe.ac.uk/new-crest-director-announced-2/](https://www.virustotal.com/gui/url/92b1bde3025d01993a8f5cb45ff8371c0c6ea1718dd2b087cf1452a01a151f69) (0/96)
  * [https://guildhe.ac.uk/practice-informed-learning-the-rise-of-the-dual-professional/](https://www.virustotal.com/gui/url/b746e281c5d08bfeffb1e7f5f8caf98b7cef6d32d7e63f814d4316a701eff080) (0/96)
  * [https://guildhe.ac.uk/wp-content/uploads/2018/02/HEAR-Update-2018FINAL-1.pdf](https://www.virustotal.com/gui/url/2bd6ef9b9dc7fde2ceb4466676eddf22600a3e76ca6c9e26fb79e2581faea308) (0/96)
  * [d64329fdc0199ce56a15b4f4757461107fff86010d2d723340e109b205f69449](https://www.virustotal.com/gui/url/d64329fdc0199ce56a15b4f4757461107fff86010d2d723340e109b205f69449) (Undetected)

* **UKADIA Network Endpoints**:
  * [https://ukadia.ac.uk/2021/09/28/trends-in-creative-arts-qualifications/](https://www.virustotal.com/gui/url/6bbda64189124d33d0796a6239ae7947b1cfbd7255d27bcd4710e3821113e707) (0/96)
  * [https://ukadia.ac.uk/about/](https://www.virustotal.com/gui/url/f86977ee429742ffdcb009ab65e1572aefae546afbe8f1cf44a51413f0cb267f) (0/96)
  * [https://ukadia.ac.uk/](https://www.virustotal.com/gui/url/b7ce8db2799cc4ee7c39464cee853d50991197c1f4b2524c091bebeff0e7e55c) (0/96)
  * [http://ukadia.ac.uk/](https://www.virustotal.com/gui/url/c68e111053498e6df58e2acc83859fb714628fc9c7c580e47c9d7cfd2af1ecbe) (0/71)
  * [https://ukadia.ac.uk/wp-content/uploads/2021/09/HEAD-Trust-Arts-Quals-report-FINAL.pdf](https://www.virustotal.com/gui/url/f49bea1c944dff2e86a31035121cb94a1fed861f5be79e234506eee5e38ea253) (0/91)
  * [https://ukadia.ac.uk/wp-content/uploads/2014/03/UAL-Awarding-Body.pdf](https://www.virustotal.com/gui/url/c4fde4ecc80533b0619341e5583671a4f1cd630138088d8b24eaa7379564272a) (0/88)
  * [https://ukadia.ac.uk/wp-content/uploads/2013/11/Inclusive_Practices_Inclusive_Pedagogies.pdf](https://www.virustotal.com/gui/url/cbb10bfd304bedb3741e99883c5ecbd682d45ff71c8abfe9618d31b7745eaa61) (0/93)
  * [https://ukadia.ac.uk/wp-content/uploads/2014/03/Lucy-Kimbell-transcript-260214.pdf](https://www.virustotal.com/gui/url/02a35681eebbb83d4b24a25672155d1d2c3fecb81fdfb2ab840dd155a8991feb) (0/92)

---

## Target (DOMAIN): [crest.ac.uk](https://www.virustotal.com/gui/domain/crest.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.crest.ac.uk/](https://www.virustotal.com/gui/url/a55240ca686fff82c362922ef6d7cdb73ede2635057d51ecb9ccfaf8f3c56e8d) *(Verdict: 1/96 malicious)*
  - [http://crest.ac.uk/](https://www.virustotal.com/gui/url/574ff57489961bc1bac20f5d8a87413ab1e5c7e1e32ef4718768fe5a95ac1f08) *(Verdict: 1/96 malicious)*
  - [https://marjon.collections.crest.ac.uk/](https://www.virustotal.com/gui/url/92d5b0a43c438aba85a8a84e20f5517bdb86cc164e530d30f936351add2cf2d4) *(Verdict: 0/92 malicious)*
  - [http://marjon.collections.crest.ac.uk/](https://www.virustotal.com/gui/url/f8caeaf5cab52fcba9c200d5702674ad54d28c8875765ba1834d3b62f93ed990) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [35.187.173.105](https://www.virustotal.com/gui/ip-address/35.187.173.105) *(Date: 2019-12-07)*
  - [35.233.33.93](https://www.virustotal.com/gui/ip-address/35.233.33.93) *(Date: 2019-02-18)*
  - [213.138.109.152](https://www.virustotal.com/gui/ip-address/213.138.109.152) *(Date: 2018-11-08)*
  - [212.110.188.254](https://www.virustotal.com/gui/ip-address/212.110.188.254) *(Date: 2014-12-24)*
- **Subdomains**:
  - [collaborate.crest.ac.uk](https://www.virustotal.com/gui/domain/collaborate.crest.ac.uk)
  - [www.crest.ac.uk](https://www.virustotal.com/gui/domain/www.crest.ac.uk)
  - [collections.crest.ac.uk](https://www.virustotal.com/gui/domain/collections.crest.ac.uk)
---
## Target (DOMAIN): [guildhe.ac.uk](https://www.virustotal.com/gui/domain/guildhe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://guildhe.ac.uk/](https://www.virustotal.com/gui/url/cfbb414cd5020f558e8bd337d196c27add94303308011b734825b5bfbf1a551a) *(Verdict: 0/92 malicious)*
  - [https://guildhe.ac.uk/events/guildhe-joint-admissions-and-marketing-and-communications-networks](https://www.virustotal.com/gui/url/4082bdb7f10cab9b3680dd70f895b5f642ad7c3a5ea709bac4efda8588b25553) *(Verdict: 0/92 malicious)*
  - [https://bnu.repository.guildhe.ac.uk/](https://www.virustotal.com/gui/url/d83b9096c5a33eb2e30bb7755708c7f3e2cb324c9840029fc1316d64a9adb850) *(Verdict: 0/93 malicious)*
  - [http://www.guildhe.ac.uk/](https://www.virustotal.com/gui/url/ea50aeffe2645ca6da8f31830aba1089d5ddca45906d48e58c3bde24dc0ec4bd) *(Verdict: 0/92 malicious)*
  - [https://nul.repository.guildhe.ac.uk/](https://www.virustotal.com/gui/url/98e24fabd9d1fb8993c50925935730482c202c524f4f8cdbc8ee648733af4cad) *(Verdict: 0/95 malicious)*
  - [d64329fdc0199ce56a15b4f4757461107fff86010d2d723340e109b205f69449](https://www.virustotal.com/gui/url/d64329fdc0199ce56a15b4f4757461107fff86010d2d723340e109b205f69449) *(Verdict: Undetected)*
  - [https://guildhe.ac.uk/](https://www.virustotal.com/gui/url/77d3e412a1cd6f130cac05ba7c13338a8bfaa2528e3aefe3d54302fcb7f8a494) *(Verdict: 0/92 malicious)*
  - [https://rau.repository.guildhe.ac.uk/](https://www.virustotal.com/gui/url/783716c4e78ae42a54c20212ef8a94b3d0f4a51a4c6c557a0ebed3ac8b427be1) *(Verdict: 0/98 malicious)*
  - [https://bruford.repository.guildhe.ac.uk/](https://www.virustotal.com/gui/url/1dd95e7a1e58505a05d55a6dd3c8585395b61f0d286839cb346ac79bdb42a781) *(Verdict: 0/98 malicious)*
  - [http://wrexham.repository.guildhe.ac.uk/](https://www.virustotal.com/gui/url/37c7075b2ac3d9fa516f1697123941dd13cdc4d09722c53a8fc804b725178c1d) *(Verdict: 0/97 malicious)*
  - [https://guildhe.ac.uk/our-membership/our-members/walbrook-institute-london](https://www.virustotal.com/gui/url/ff3a2f6006ab4473bd1914af4ef0bd73e51cf53826cce9c2bc6d25ccb7025357) *(Verdict: 0/97 malicious)*
  - [https://research.guildhe.ac.uk/](https://www.virustotal.com/gui/url/9a5ac49e10efbebb419d57239ca9819784ea361b3c014ca74cb6edadf8ab695c) *(Verdict: 0/96 malicious)*
  - [https://guildhe.ac.uk/new-crest-director-announced-2/](https://www.virustotal.com/gui/url/92b1bde3025d01993a8f5cb45ff8371c0c6ea1718dd2b087cf1452a01a151f69) *(Verdict: 0/96 malicious)*
  - [https://guildhe.ac.uk/practice-informed-learning-the-rise-of-the-dual-professional/](https://www.virustotal.com/gui/url/b746e281c5d08bfeffb1e7f5f8caf98b7cef6d32d7e63f814d4316a701eff080) *(Verdict: 0/96 malicious)*
  - [https://guildhe.ac.uk/wp-content/uploads/2018/02/HEAR-Update-2018FINAL-1.pdf](https://www.virustotal.com/gui/url/2bd6ef9b9dc7fde2ceb4466676eddf22600a3e76ca6c9e26fb79e2581faea308) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [GuildHE Mini Tender for Banking Services.docx (51c34990251d...)](https://www.virustotal.com/gui/file/51c34990251db6ab0e0e111cbc33bf1b537da453a7da4a45a4c0c5b0ab87a36c) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [23.185.0.4](https://www.virustotal.com/gui/ip-address/23.185.0.4) *(Date: 2024-11-28)*
  - [172.67.174.14](https://www.virustotal.com/gui/ip-address/172.67.174.14) *(Date: 2024-11-21)*
  - [104.21.80.39](https://www.virustotal.com/gui/ip-address/104.21.80.39) *(Date: 2024-11-21)*
  - [34.90.204.253](https://www.virustotal.com/gui/ip-address/34.90.204.253) *(Date: 2020-11-08)*
  - [35.233.33.93](https://www.virustotal.com/gui/ip-address/35.233.33.93) *(Date: 2019-12-07)*
  - [213.138.109.152](https://www.virustotal.com/gui/ip-address/213.138.109.152) *(Date: 2018-10-31)*
- **Subdomains**:
  - [research.guildhe.ac.uk](https://www.virustotal.com/gui/domain/research.guildhe.ac.uk)
  - [repository.guildhe.ac.uk](https://www.virustotal.com/gui/domain/repository.guildhe.ac.uk)
  - [guildhe.ac.uk](https://www.virustotal.com/gui/domain/guildhe.ac.uk)
  - [www.guildhe.ac.uk](https://www.virustotal.com/gui/domain/www.guildhe.ac.uk)
---
## Target (DOMAIN): [scop.ac.uk](https://www.virustotal.com/gui/domain/scop.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.scop.ac.uk](https://www.virustotal.com/gui/domain/www.scop.ac.uk)
---
## Target (DOMAIN): [ukadia.ac.uk](https://www.virustotal.com/gui/domain/ukadia.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ukadia.ac.uk/2021/09/28/trends-in-creative-arts-qualifications/](https://www.virustotal.com/gui/url/6bbda64189124d33d0796a6239ae7947b1cfbd7255d27bcd4710e3821113e707) *(Verdict: 0/96 malicious)*
  - [https://ukadia.ac.uk/about/](https://www.virustotal.com/gui/url/f86977ee429742ffdcb009ab65e1572aefae546afbe8f1cf44a51413f0cb267f) *(Verdict: 0/96 malicious)*
  - [https://ukadia.ac.uk/](https://www.virustotal.com/gui/url/b7ce8db2799cc4ee7c39464cee853d50991197c1f4b2524c091bebeff0e7e55c) *(Verdict: 0/96 malicious)*
  - [https://ukadia.ac.uk/wp-content/uploads/2021/09/HEAD-Trust-Arts-Quals-report-FINAL.pdf](https://www.virustotal.com/gui/url/f49bea1c944dff2e86a31035121cb94a1fed861f5be79e234506eee5e38ea253) *(Verdict: 0/91 malicious)*
  - [https://ukadia.ac.uk/wp-content/uploads/2014/03/UAL-Awarding-Body.pdf](https://www.virustotal.com/gui/url/c4fde4ecc80533b0619341e5583671a4f1cd630138088d8b24eaa7379564272a) *(Verdict: 0/88 malicious)*
  - [https://ukadia.ac.uk/wp-content/uploads/2013/11/Inclusive_Practices_Inclusive_Pedagogies.pdf](https://www.virustotal.com/gui/url/cbb10bfd304bedb3741e99883c5ecbd682d45ff71c8abfe9618d31b7745eaa61) *(Verdict: 0/93 malicious)*
  - [https://ukadia.ac.uk/wp-content/uploads/2014/03/Lucy-Kimbell-transcript-260214.pdf](https://www.virustotal.com/gui/url/02a35681eebbb83d4b24a25672155d1d2c3fecb81fdfb2ab840dd155a8991feb) *(Verdict: 0/92 malicious)*
  - [http://ukadia.ac.uk/](https://www.virustotal.com/gui/url/c68e111053498e6df58e2acc83859fb714628fc9c7c580e47c9d7cfd2af1ecbe) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.130.230](https://www.virustotal.com/gui/ip-address/172.67.130.230) *(Date: 2026-04-17)*
  - [104.21.3.154](https://www.virustotal.com/gui/ip-address/104.21.3.154) *(Date: 2026-04-17)*
  - [34.90.204.253](https://www.virustotal.com/gui/ip-address/34.90.204.253) *(Date: 2020-11-08)*
  - [35.233.33.93](https://www.virustotal.com/gui/ip-address/35.233.33.93) *(Date: 2019-12-07)*
  - [213.138.109.152](https://www.virustotal.com/gui/ip-address/213.138.109.152) *(Date: 2018-08-27)*
- **Subdomains**:
  - [www.ukadia.ac.uk](https://www.virustotal.com/gui/domain/www.ukadia.ac.uk)
  - [ukadia.ac.uk](https://www.virustotal.com/gui/domain/ukadia.ac.uk)
---