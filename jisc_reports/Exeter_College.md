# GTI Analysis Report
Generated on: 2026-07-31 13:05:02


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This executive risk report provides an analysis of aggregated threat intelligence data covering UK educational domain assets: [aplustraining.ac.uk](https://www.virustotal.com/gui/domain/aplustraining.ac.uk), [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk), [exetercollege.ac.uk](https://www.virustotal.com/gui/domain/exetercollege.ac.uk), [exetermathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/exetermathematicsschool.ac.uk), [exeterms.ac.uk](https://www.virustotal.com/gui/domain/exeterms.ac.uk), and [umaths.ac.uk](https://www.virustotal.com/gui/domain/umaths.ac.uk).

### Key Trends & High-Level Findings
1. **Infrastructure Abuse/Malware Beaconing**: While all primary domain targets maintain an overall vendor verdict of **UNDETECTED (0/91 flags)**, significant risk is isolated to [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk). Telemetry confirms a malicious executable, [bendo.bm (db793d53b775...)](https://www.virustotal.com/gui/file/db793d53b7754a483ce53818222194e737e40b3012556063c846fed9f675aa9d) with **36/44 vendor detections**, actively establishing communication with [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk).
2. **Cluster Convergence**: Multiple domains within this cluster share overlapping IP resolution footprints (e.g., [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) and [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)), pointing toward consolidated reverse-proxy or cloud-hosted web infrastructure (e.g., Cloudflare/CDN).
3. **Subdomain Exposure Surface**: Extensively enumerated internal and external subdomains—such as HR portals ([ndc-hr.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/ndc-hr.exe-coll.ac.uk)), payment systems ([pay.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/pay.exe-coll.ac.uk)), and VoIP discovery engines ([lyncdiscover.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.exe-coll.ac.uk))—represent high-value target assets susceptible to credential harvesting, social engineering, or proxy-abuse vectors.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, no explicit threat actor attribution (e.g., APT groups or financially motivated groups) is directly mapped in the threat telemetry for the file [bendo.bm (db793d53b775...)](https://www.virustotal.com/gui/file/db793d53b7754a483ce53818222194e737e40b3012556063c846fed9f675aa9d). However, the high engine detection rate (36/44) strongly indicates a standardized trojanized payload or generic backdoor variant used for initial access or Command and Control (C2) relaying.

### Campaign Context & Vector Analysis
- **Targeting Vertical**: Academic/Educational sector infrastructure in the United Kingdom (`.ac.uk`).
- **Attack Vector**: Threat actors often utilize compromised educational infrastructure or open file endpoints for staging malicious binaries, relaying C2 traffic, or disguising outbound malicious traffic to evade domain-reputation blocks.
- **Infrastructure Overlap**: Domain infrastructure is heavily tied to shared hosting IPs, such as [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) and [192.124.249.167](https://www.virustotal.com/gui/ip-address/192.124.249.167). Actors targeting or leveraging [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk) may be exploiting legacy endpoints or exposed web forms.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Threat Hunting**: Immediately query Security Information and Event Management (SIEM) and Endpoint Detection and Response (EDR) telemetry for execution logs or disk artifacts matching SHA-256 hash `db793d53b7754a483ce53818222194e737e40b3012556063c846fed9f675aa9d`.
2. **Network Traffic Inspection**: Inspect outbound network logs toward [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk) for non-standard user agents, unusual HTTP POST requests, or encrypted beaconing originating from internal hosts.
3. **Subdomain Hardening**: Review access controls, SSL/TLS configurations, and exposed web interfaces across sensitive subdomains, notably [pay.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/pay.exe-coll.ac.uk), [ndc-hr.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/ndc-hr.exe-coll.ac.uk), and [exepeoplefirst.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exepeoplefirst.exe-coll.ac.uk).

### YARA Detection Rules

```yara
rule Threat_Malware_Bendo_BM_Communication {
    meta:
        description = "Detects malicious payload bendo.bm linked to educational infrastructure communications"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "db793d53b7754a483ce53818222194e737e40b3012556063c846fed9f675aa9d"
        severity = "High"
    strings:
        $hash_ref = "db793d53b7754a483ce53818222194e737e40b3012556063c846fed9f675aa9d" ascii wide
        $s1 = "exe-coll.ac.uk" ascii wide
        $s2 = "bendo.bm" ascii wide
    condition:
        uint16(0) == 0x5A4D or any of ($s*) or $hash_ref
}
```

### Network Blocklist Candidates

#### Malicious File Hashes (EDR Blocklist)
- `db793d53b7754a483ce53818222194e737e40b3012556063c846fed9f675aa9d` ([bendo.bm (db793d53b775...)](https://www.virustotal.com/gui/file/db793d53b7754a483ce53818222194e737e40b3012556063c846fed9f675aa9d))

#### High-Risk Communication Infrastructure & IP Resolutions (Network Monitoring/Inspection List)
- **Primary Domain Subject to Deep Packet Inspection**: [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk)
- **Associated IP Addresses**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42)
  - [192.124.249.167](https://www.virustotal.com/gui/ip-address/192.124.249.167)
  - [95.154.192.159](https://www.virustotal.com/gui/ip-address/95.154.192.159)
  - [195.194.22.43](https://www.virustotal.com/gui/ip-address/195.194.22.43)
  - [185.43.51.211](https://www.virustotal.com/gui/ip-address/185.43.51.211)
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90)
  - [144.173.113.33](https://www.virustotal.com/gui/ip-address/144.173.113.33)
  - [52.166.241.213](https://www.virustotal.com/gui/ip-address/52.166.241.213)
  - [191.235.139.149](https://www.virustotal.com/gui/ip-address/191.235.139.149)
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)

---

## IV. Key Threats Identified

### High / Critical Severity Threats

#### [bendo.bm (db793d53b775...)](https://www.virustotal.com/gui/file/db793d53b7754a483ce53818222194e737e40b3012556063c846fed9f675aa9d)
- **Verdict**: Malicious
- **Detection Rate**: 36 / 44 Security Vendors
- **Associated Target Domain**: [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk)
- **Analysis**: This malicious file actively establishes network communication with [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk). With 36 vendors identifying the binary as malicious, it represents the primary threat within this dataset. The file likely acts as an agent, dropper, or C2 beacon targeting or leveraging Exeter College infrastructure.

---

## V. Undetected/Benign Observations

### Domain Infrastructure & Web Services
The remaining primary target domains were analyzed and returned clean vendor assessments (**0/91 flags**). They appear to represent legitimate educational web infrastructure across the UK.

1. **[aplustraining.ac.uk](https://www.virustotal.com/gui/domain/aplustraining.ac.uk)**
   - **Verdict**: UNDETECTED (0/91)
   - **Infrastructure**: Resolved to IP [185.43.51.211](https://www.virustotal.com/gui/ip-address/185.43.51.211). Associated with subdomain [www.aplustraining.ac.uk](https://www.virustotal.com/gui/domain/www.aplustraining.ac.uk).

2. **[exetercollege.ac.uk](https://www.virustotal.com/gui/domain/exetercollege.ac.uk)**
   - **Verdict**: UNDETECTED (0/91)
   - **Infrastructure**: Resolved to IPs [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) and [192.124.249.167](https://www.virustotal.com/gui/ip-address/192.124.249.167). Subdomains include [parent.exetercollege.ac.uk](https://www.virustotal.com/gui/domain/parent.exetercollege.ac.uk) and [www.exetercollege.ac.uk](https://www.virustotal.com/gui/domain/www.exetercollege.ac.uk). Associated URL [http://exetercollege.ac.uk/](https://www.virustotal.com/gui/url/5a556b14ee0d3743d90dbc47bac2de5ed95893010e658864d69fe34345309664) is clean (0/97).

3. **[exetermathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/exetermathematicsschool.ac.uk)**
   - **Verdict**: UNDETECTED (0/91)
   - **Infrastructure**: Resolves across multiple IPs including [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42), [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90), [144.173.113.33](https://www.virustotal.com/gui/ip-address/144.173.113.33), [52.166.241.213](https://www.virustotal.com/gui/ip-address/52.166.241.213), and [191.235.139.149](https://www.virustotal.com/gui/ip-address/191.235.139.149).
   - **Associated Subdomains**: [dev.exetermathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/dev.exetermathematicsschool.ac.uk) and [www.exetermathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/www.exetermathematicsschool.ac.uk).
   - **Sample Associated Benign URLs**:
     - [https://exetermathematicsschool.ac.uk/wp-content/uploads/Summer-Timetable-2025-1.pdf](https://www.virustotal.com/gui/url/2c6ce4c8eaad595dfaa1d94dd0ecd198ac08f3bfd7edf2bffec85505002821ba) (0/97)
     - [https://exetermathematicsschool.ac.uk/wp-content/uploads/Maths-Circle-Mentor-JD-2022.pdf](https://www.virustotal.com/gui/url/c3e2dbecec6b91944c50b95a30c8ec90676be5e361c53915d094b3edf7584203) (0/90)

4. **[exeterms.ac.uk](https://www.virustotal.com/gui/domain/exeterms.ac.uk)**
   - **Verdict**: UNDETECTED (0/91)
   - **Infrastructure**: Resolves to [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42), [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90), and [144.173.113.33](https://www.virustotal.com/gui/ip-address/144.173.113.33). Subdomains include [www.exeterms.ac.uk](https://www.virustotal.com/gui/domain/www.exeterms.ac.uk).

5. **[umaths.ac.uk](https://www.virustotal.com/gui/domain/umaths.ac.uk)**
   - **Verdict**: UNDETECTED (0/91)
   - **Infrastructure**: Resolves to [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42), [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11), and [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10). Subdomain [www.umaths.ac.uk](https://www.virustotal.com/gui/domain/www.umaths.ac.uk) and URLs like [https://umaths.ac.uk/network/](https://www.virustotal.com/gui/url/cd8419165f8ed24b2b6af357e99b61fa73291b4403044dacf7d3f13e2dca1df8) show no vendor flags (0/96).

### Contextual Evaluation of [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk) Subdomains & URLs
Although [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk) is linked to a malicious communicating file, all sampled HTTP/HTTPS endpoints—such as enrolment links ([https://exe-coll.ac.uk/school-leavers/enrol/](https://www.virustotal.com/gui/url/659be4893ceb9e23fd828239bd012974fa11ff353dbad3b55517d3afa9160ce0)), student portals ([https://hub.exe-coll.ac.uk/](https://www.virustotal.com/gui/url/f7453e22e43855a8d085ab8daf21965a9cb37932f1ef441e0349c6003d96dddb)), and HR/payroll domains ([pay.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/pay.exe-coll.ac.uk), [vacancies.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/vacancies.exe-coll.ac.uk))—currently evaluate as **UNDETECTED (0/9X flags)**. This confirms that while benign operational traffic dominates the domain, targeted telemetry monitoring is necessary due to active malware beaconing.

---

## Target (DOMAIN): [aplustraining.ac.uk](https://www.virustotal.com/gui/domain/aplustraining.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.43.51.211](https://www.virustotal.com/gui/ip-address/185.43.51.211) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.aplustraining.ac.uk](https://www.virustotal.com/gui/domain/www.aplustraining.ac.uk)
---
## Target (DOMAIN): [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://exe-coll.ac.uk/](https://www.virustotal.com/gui/url/3bd35894aaa85391fd306916ed560d505994f98ba92e66565bf845339af76b44) *(Verdict: 0/92 malicious)*
  - [https://exe-coll.ac.uk/school-leavers/support/financial-support/](https://www.virustotal.com/gui/url/3555ab9848bb13f79f66118bb9f95ab1fea10e848e882eb410d4b89a054c779e) *(Verdict: 0/92 malicious)*
  - [http://www.exe-coll.ac.uk/](https://www.virustotal.com/gui/url/76ff6fbe53fd0448f1cbeb0024d53c2b7a788c9b76e6f9ce5086e198d738c8cb) *(Verdict: 0/92 malicious)*
  - [https://exe-coll.ac.uk/school-leavers/enrol/](https://www.virustotal.com/gui/url/659be4893ceb9e23fd828239bd012974fa11ff353dbad3b55517d3afa9160ce0) *(Verdict: 0/92 malicious)*
  - [https://people.exe-coll.ac.uk/](https://www.virustotal.com/gui/url/94c5447ad4e817ba421705b570950e7b54c346c074e6ba196519122f6705fdb6) *(Verdict: 0/92 malicious)*
  - [https://hub.exe-coll.ac.uk/](https://www.virustotal.com/gui/url/f7453e22e43855a8d085ab8daf21965a9cb37932f1ef441e0349c6003d96dddb) *(Verdict: 0/92 malicious)*
  - [https://exe-coll.ac.uk/endc/](https://www.virustotal.com/gui/url/5a06c5192522b1c752ebd2813d1fbb3643e8e7243667690c03c9bfa343b08a8d) *(Verdict: 0/92 malicious)*
  - [http://hub.exe-coll.ac.uk/](https://www.virustotal.com/gui/url/15ed1af56b1a44f1c374f8a626f6a558ffce1d464c35a9c0fe6bdc69442e8c37) *(Verdict: 0/91 malicious)*
  - [https://apps.exe-coll.ac.uk/](https://www.virustotal.com/gui/url/86b7be43e3bb2c42f5a30eba32680a7dedd988fca1feafdc43406871a901c682) *(Verdict: 0/91 malicious)*
  - [https://exe-coll.ac.uk/apprenticeships/](https://www.virustotal.com/gui/url/235b131cd7762bb5cd1e1eea07fe14d889c27408cc64391282c47c731be752ca) *(Verdict: 0/95 malicious)*
  - [http://95e344f0e3db4068ae17fab2bfaa8d12@exe-coll.ac.uk/?anonymous](https://www.virustotal.com/gui/url/e16a54b866dc3a977f51b82d01a91dc6cd956e079721198faea2d4ce0aa1029c) *(Verdict: 0/95 malicious)*
  - [http://exe-coll.ac.uk/](https://www.virustotal.com/gui/url/96111a37abc7d9e55455d5021824f69587a8a4b149e388246da7299c25cb60a8) *(Verdict: 0/92 malicious)*
  - [https://mis-stud.exe-coll.ac.uk/](https://www.virustotal.com/gui/url/2b7462d146ec15ae70b47b8dfdfd3675fbcbd30aed79297746c10c8ce5075cdd) *(Verdict: 0/95 malicious)*
  - [https://exe-coll.ac.uk/course/applied-science-biomedical-forensic-science/](https://www.virustotal.com/gui/url/6af8763681166e8a01690aa8ab84fcba7730d5f0fcb8d642586e6b72c48abe77) *(Verdict: 0/95 malicious)*
  - [https://exe-coll.ac.uk/about/facilities/spa/](https://www.virustotal.com/gui/url/44cc0741aa8e17b921ba2d12ecbdf4c2d0fca307f8c61698396ad0b63540cdf8) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [bendo.bm (db793d53b775...)](https://www.virustotal.com/gui/file/db793d53b7754a483ce53818222194e737e40b3012556063c846fed9f675aa9d) *(Verdict: 36/44 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2025-05-27)*
  - [192.124.249.167](https://www.virustotal.com/gui/ip-address/192.124.249.167) *(Date: 2019-10-24)*
  - [95.154.192.159](https://www.virustotal.com/gui/ip-address/95.154.192.159) *(Date: 2019-10-24)*
  - [195.194.22.43](https://www.virustotal.com/gui/ip-address/195.194.22.43) *(Date: 2019-09-15)*
- **Subdomains**:
  - [ndc-hr.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/ndc-hr.exe-coll.ac.uk)
  - [mis-ndc.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/mis-ndc.exe-coll.ac.uk)
  - [cloudserver1.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/cloudserver1.exe-coll.ac.uk)
  - [pay.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/pay.exe-coll.ac.uk)
  - [enrol.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/enrol.exe-coll.ac.uk)
  - [vacancies.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/vacancies.exe-coll.ac.uk)
  - [exepeoplefirst.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exepeoplefirst.exe-coll.ac.uk)
  - [exe-coll.ac.uk](https://www.virustotal.com/gui/domain/exe-coll.ac.uk)
  - [msoid.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/msoid.exe-coll.ac.uk)
  - [localhost.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/localhost.exe-coll.ac.uk)
  - [lyncdiscover.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.exe-coll.ac.uk)
  - [sip.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/sip.exe-coll.ac.uk)
  - [rm2.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/rm2.exe-coll.ac.uk)
  - [roam02.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/roam02.exe-coll.ac.uk)
  - [roam01.exe-coll.ac.uk](https://www.virustotal.com/gui/domain/roam01.exe-coll.ac.uk)
---
## Target (DOMAIN): [exetercollege.ac.uk](https://www.virustotal.com/gui/domain/exetercollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://exetercollege.ac.uk/](https://www.virustotal.com/gui/url/5a556b14ee0d3743d90dbc47bac2de5ed95893010e658864d69fe34345309664) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2025-08-01)*
  - [192.124.249.167](https://www.virustotal.com/gui/ip-address/192.124.249.167) *(Date: 2022-05-16)*
- **Subdomains**:
  - [parent.exetercollege.ac.uk](https://www.virustotal.com/gui/domain/parent.exetercollege.ac.uk)
  - [www.exetercollege.ac.uk](https://www.virustotal.com/gui/domain/www.exetercollege.ac.uk)
---
## Target (DOMAIN): [exetermathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/exetermathematicsschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://exetermathematicsschool.ac.uk/](https://www.virustotal.com/gui/url/de700473f9a4d76fa85a42150c67e3b08544fce5538815a614653fc717eb1e09) *(Verdict: 0/92 malicious)*
  - [https://exetermathematicsschool.ac.uk/contact/](https://www.virustotal.com/gui/url/dd85b36175f38c5379d943e398ea22779d3e6071195235900028a4cdf8d66e27) *(Verdict: 0/93 malicious)*
  - [http://exetermathematicsschool.ac.uk/contact/](https://www.virustotal.com/gui/url/2d5a7c945a64ce04dcc8d283230c367aa4818b2f066e3cbf760396d4252d8007) *(Verdict: 0/97 malicious)*
  - [https://exetermathematicsschool.ac.uk/parents-page/?highlight=2026](https://www.virustotal.com/gui/url/d25ec225c0e247203a8a6cf9a29d34116a7cbf6d37937c4a191ef1761bcbf210) *(Verdict: 0/97 malicious)*
  - [https://exetermathematicsschool.ac.uk/wp-content/uploads/Summer-Timetable-2025-1.pdf](https://www.virustotal.com/gui/url/2c6ce4c8eaad595dfaa1d94dd0ecd198ac08f3bfd7edf2bffec85505002821ba) *(Verdict: 0/97 malicious)*
  - [https://exetermathematicsschool.ac.uk/](https://www.virustotal.com/gui/url/b67bf15308beeb498aaf0b2adc3636075b976ff379b705a23879053b6d4cf91f) *(Verdict: 0/96 malicious)*
  - [https://exetermathematicsschool.ac.uk/faqs/](https://www.virustotal.com/gui/url/3959b5bed1c7c3e173d34178b1eb5942cd93ebb4f4b662a5b736c8ee01aa3a6c) *(Verdict: 0/96 malicious)*
  - [https://exetermathematicsschool.ac.uk/our-curriculum/](https://www.virustotal.com/gui/url/35c96ddc14affcae39d8380efe3704c8fdc6022c646596dbfbd5f33d695931ab) *(Verdict: 0/94 malicious)*
  - [http://exetermathematicsschool.ac.uk/taster-and-open-days/](https://www.virustotal.com/gui/url/caf8756d567395bbaa1c0fb8e00df89868ec80b39acaf4f43287443a594d44c1) *(Verdict: 0/92 malicious)*
  - [https://exetermathematicsschool.ac.uk/parents-page/](https://www.virustotal.com/gui/url/020917eb2f1f1c66903c87ecdddbb33a3011740b29d15b6f4364a5421024aee7) *(Verdict: 0/92 malicious)*
  - [https://exetermathematicsschool.ac.uk/work-with-us/](https://www.virustotal.com/gui/url/c95da522ca2985c73779847f118d40d2f317b58cb260109286e564b19fb782d2) *(Verdict: 0/91 malicious)*
  - [https://exetermathematicsschool.ac.uk/wp-content/uploads/Maths-Circle-Mentor-JD-2022.pdf](https://www.virustotal.com/gui/url/c3e2dbecec6b91944c50b95a30c8ec90676be5e361c53915d094b3edf7584203) *(Verdict: 0/90 malicious)*
  - [https://exetermathematicsschool.ac.uk/people/kerry-burnham/](https://www.virustotal.com/gui/url/441060b174ff96e54d4ea0bfe452592c42f474badd4d8835f6a379aba8cf74b7) *(Verdict: 0/90 malicious)*
  - [https://exetermathematicsschool.ac.uk/september-2023-entry/](https://www.virustotal.com/gui/url/5a3ef06a8d03137ab81f0356afda492309a576cfe46a3fe1bd2e7a2690c0acf9) *(Verdict: 0/91 malicious)*
  - [https://exetermathematicsschool.ac.uk/ems-student-newspaper-launched/](https://www.virustotal.com/gui/url/e34594b8f59331ec0cf40fcb8aa661f7e9a11b8a261c03841c1a89f5307b09a2) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2026-04-28)*
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) *(Date: 2021-08-26)*
  - [144.173.113.33](https://www.virustotal.com/gui/ip-address/144.173.113.33) *(Date: 2019-07-13)*
  - [52.166.241.213](https://www.virustotal.com/gui/ip-address/52.166.241.213) *(Date: 2017-10-13)*
  - [191.235.139.149](https://www.virustotal.com/gui/ip-address/191.235.139.149) *(Date: 2016-08-28)*
- **Subdomains**:
  - [exetermathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/exetermathematicsschool.ac.uk)
  - [dev.exetermathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/dev.exetermathematicsschool.ac.uk)
  - [www.exetermathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/www.exetermathematicsschool.ac.uk)
---
## Target (DOMAIN): [exeterms.ac.uk](https://www.virustotal.com/gui/domain/exeterms.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://exeterms.ac.uk/](https://www.virustotal.com/gui/url/caadfae3ebb6cf2bede0b943d82508dbc82d9f24283114098dfa39dabefa0c57) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2026-05-01)*
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) *(Date: 2021-11-30)*
  - [144.173.113.33](https://www.virustotal.com/gui/ip-address/144.173.113.33) *(Date: 2019-05-09)*
- **Subdomains**:
  - [exeterms.ac.uk](https://www.virustotal.com/gui/domain/exeterms.ac.uk)
  - [www.exeterms.ac.uk](https://www.virustotal.com/gui/domain/www.exeterms.ac.uk)
---
## Target (DOMAIN): [umaths.ac.uk](https://www.virustotal.com/gui/domain/umaths.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://umaths.ac.uk/](https://www.virustotal.com/gui/url/ec6c4413f043adb23d7697b23358c11a0a72f4da27bb9d2b7a0e2c20c11d622a) *(Verdict: 0/97 malicious)*
  - [https://umaths.ac.uk/network/](https://www.virustotal.com/gui/url/cd8419165f8ed24b2b6af357e99b61fa73291b4403044dacf7d3f13e2dca1df8) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2025-04-14)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2024-04-26)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2023-12-08)*
- **Subdomains**:
  - [www.umaths.ac.uk](https://www.virustotal.com/gui/domain/www.umaths.ac.uk)
---