# GTI Analysis Report
Generated on: 2026-07-31 12:46:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report: UK Higher Education Domain & Infrastructure Assessment

**Generated on:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Scope:** Evaluation of primary domains, associated infrastructure, communicating URLs, subdomains, and correlated lookalike assets for UK academic targets: [acu.ac.uk](https://www.virustotal.com/gui/domain/acu.ac.uk), [cscuk.ac.uk](https://www.virustotal.com/gui/domain/cscuk.ac.uk), [hedg.ac.uk](https://www.virustotal.com/gui/domain/hedg.ac.uk), [obhe.ac.uk](https://www.virustotal.com/gui/domain/obhe.ac.uk), and [seda.ac.uk](https://www.virustotal.com/gui/domain/seda.ac.uk).

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted across aggregated VirusTotal / GTI dataset telemetry evaluating five core United Kingdom higher education and related academic organizational domains. All evaluated primary targets—[acu.ac.uk](https://www.virustotal.com/gui/domain/acu.ac.uk), [cscuk.ac.uk](https://www.virustotal.com/gui/domain/cscuk.ac.uk), [hedg.ac.uk](https://www.virustotal.com/gui/domain/hedg.ac.uk), [obhe.ac.uk](https://www.virustotal.com/gui/domain/obhe.ac.uk), and [seda.ac.uk](https://www.virustotal.com/gui/domain/seda.ac.uk)—return an assessment verdict of **UNDETECTED** with a **0/91** vendor detection ratio, confirming a **NONE** threat severity rating across current baseline telemetry.

### Strategic Observations & Key Trends
1. **Clean Infrastructure Baseline:** None of the active web endpoints, root domain infrastructure, or primary communicative URLs show active infection, hosting of malicious payloads, or correlation with active command-and-control (C2) servers.
2. **Icon & Brand Identity Correlations:** The domain [hedg.ac.uk](https://www.virustotal.com/gui/domain/hedg.ac.uk) shares a unique favicon correlation with external file objects [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f). While currently unflagged, shared visual identifiers across disparate web resources frequently indicate shared web templates, staging artifacts, or potential brand spoofing/phishing vectors targeting academic networks.
3. **Attack Surface & Operational Hygiene:** Telemetry reveals exposed subdomains used for administrative, staging, and remote access purposes across several entities (e.g., [credentials.acu.ac.uk](https://www.virustotal.com/gui/domain/credentials.acu.ac.uk), [uat-crm.acu.ac.uk](https://www.virustotal.com/gui/domain/uat-crm.acu.ac.uk), [rdstest.acu.ac.uk](https://www.virustotal.com/gui/domain/rdstest.acu.ac.uk), [dev.hedg.ac.uk](https://www.virustotal.com/gui/domain/dev.hedg.ac.uk), and [dev.seda.ac.uk](https://www.virustotal.com/gui/domain/dev.seda.ac.uk)). While clean, these entry points expand the perimeter attack surface and require strict access controls.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated GTI threat intelligence dataset provided, **no explicit Threat Actors or active Cyberattack Campaigns** are attributed to or observed targeting these specific assets. 

### Contextual Threat Assessment
Although direct attribution to Advanced Persistent Threat (APT) groups or cybercrime syndicates is currently absent from this dataset, higher education institutions remain highly prized targets for cyber espionage and credential harvesting campaigns (such as Silent Librarian/Cobalt Dickens). The exposed infrastructure elements—specifically email routing assets like [mx01.acu.ac.uk](https://www.virustotal.com/gui/domain/mx01.acu.ac.uk), Exchange portals like [xchange.acu.ac.uk](https://www.virustotal.com/gui/domain/xchange.acu.ac.uk), and remote connectivity nodes like [rdstest.acu.ac.uk](https://www.virustotal.com/gui/domain/rdstest.acu.ac.uk)—are primary targets for initial access brokers (IABs) performing spear-phishing or credential stuffing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Attack Surface Reduction & Subdomain Hygiene:**
   * Restrict public access to non-production environments such as [uat-crm.acu.ac.uk](https://www.virustotal.com/gui/domain/uat-crm.acu.ac.uk), [dev.hedg.ac.uk](https://www.virustotal.com/gui/domain/dev.hedg.ac.uk), [sandbox.seda.ac.uk](https://www.virustotal.com/gui/domain/sandbox.seda.ac.uk), and [dev.seda.ac.uk](https://www.virustotal.com/gui/domain/dev.seda.ac.uk) via IP whitelisting or VPN controls.
   * Verify authentication hardening (MFA enforced) on critical service endpoints including [credentials.acu.ac.uk](https://www.virustotal.com/gui/domain/credentials.acu.ac.uk), [xchange.acu.ac.uk](https://www.virustotal.com/gui/domain/xchange.acu.ac.uk), and [rdstest.acu.ac.uk](https://www.virustotal.com/gui/domain/rdstest.acu.ac.uk).

2. **Monitoring Lookalike & Favicon Associations:**
   * Continuously monitor third-party web deployments utilizing identical visual icons to [hedg.ac.uk](https://www.virustotal.com/gui/domain/hedg.ac.uk) to prevent potential typosquatting or phishing sites from masquerading as authentic institutional portals.

### Draft YARA Rule Syntax

The following YARA rule is drafted to hunt for and detect file artifacts corresponding to the correlated lookalike hash objects associated with target brand assets:

```yara
rule Academic_Brand_Lookalike_Artifact_Detection {
    meta:
        description = "Detects correlated file artifacts and lookalike site assets sharing favicons with academic domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        version = "1.0"
        reference = "GTI Analysis - UK Academic Infrastructure"
    strings:
        $hash_ref1 = "b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7" ascii wide case_insensitive
        $hash_ref2 = "3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1" ascii wide case_insensitive
        $hash_ref3 = "e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f" ascii wide case_insensitive
    condition:
        any of them
}
```

### Network Blocklist & Watchlist Candidates

While no IPs or domains currently demonstrate malicious verdicts, the historical IP resolutions and staging assets should be maintained on an internal SIEM/EDR threat hunting watchlist for baseline anomaly monitoring:

* **Watchlist Domains / Subdomains:**
  * [dev.hedg.ac.uk](https://www.virustotal.com/gui/domain/dev.hedg.ac.uk)
  * [framework.hedg.ac.uk](https://www.virustotal.com/gui/domain/framework.hedg.ac.uk)
  * [sandbox.seda.ac.uk](https://www.virustotal.com/gui/domain/sandbox.seda.ac.uk)
  * [dev.seda.ac.uk](https://www.virustotal.com/gui/domain/dev.seda.ac.uk)
  * [uat-crm.acu.ac.uk](https://www.virustotal.com/gui/domain/uat-crm.acu.ac.uk)
  * [rdstest.acu.ac.uk](https://www.virustotal.com/gui/domain/rdstest.acu.ac.uk)
* **Infrastructure IP Watchlist:**
  * [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) (Historical resolution for [hedg.ac.uk](https://www.virustotal.com/gui/domain/hedg.ac.uk))
  * [13.40.250.233](https://www.virustotal.com/gui/ip-address/13.40.250.233) (Historical resolution for [seda.ac.uk](https://www.virustotal.com/gui/domain/seda.ac.uk))
  * [178.62.16.8](https://www.virustotal.com/gui/ip-address/178.62.16.8) (Historical resolution for [obhe.ac.uk](https://www.virustotal.com/gui/domain/obhe.ac.uk))
  * [194.80.105.142](https://www.virustotal.com/gui/ip-address/194.80.105.142) (Shared infrastructure node between [cscuk.ac.uk](https://www.virustotal.com/gui/domain/cscuk.ac.uk) and [hedg.ac.uk](https://www.virustotal.com/gui/domain/hedg.ac.uk))

---

## IV. Key Threats Identified

The dataset yields **zero active malware detections** across all security vendors. Consequently, items are categorized by prospective risk and environmental exposure rather than confirmed malicious activity.

### Critical Severity Threats
* *None identified in current dataset.*

### High Severity Threats
* *None identified in current dataset.*

### Medium Severity / Potential Risk Indicators

1. **Correlated Favicon / Lookalike Web Artifacts**
   * **Associated Domain:** [hedg.ac.uk](https://www.virustotal.com/gui/domain/hedg.ac.uk)
   * **Identified File Artifacts:**
     * [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)
     * [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)
     * [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)
   * **Impact:** Potential brand impersonation or reuse of domain assets on untrusted external sites.

### Low / Informational Indicators

1. **Exposed Staging, Testing, and Administrative Services**
   * **Targets:** 
     * [acu.ac.uk](https://www.virustotal.com/gui/domain/acu.ac.uk): Subdomains [credentials.acu.ac.uk](https://www.virustotal.com/gui/domain/credentials.acu.ac.uk), [uat-crm.acu.ac.uk](https://www.virustotal.com/gui/domain/uat-crm.acu.ac.uk), [rdstest.acu.ac.uk](https://www.virustotal.com/gui/domain/rdstest.acu.ac.uk), [xchange.acu.ac.uk](https://www.virustotal.com/gui/domain/xchange.acu.ac.uk), [dialin.acu.ac.uk](https://www.virustotal.com/gui/domain/dialin.acu.ac.uk), [conf.acu.ac.uk](https://www.virustotal.com/gui/domain/conf.acu.ac.uk), and [ftp.acu.ac.uk](https://www.virustotal.com/gui/domain/ftp.acu.ac.uk).
     * [hedg.ac.uk](https://www.virustotal.com/gui/domain/hedg.ac.uk): Subdomains [dev.hedg.ac.uk](https://www.virustotal.com/gui/domain/dev.hedg.ac.uk) and [framework.hedg.ac.uk](https://www.virustotal.com/gui/domain/framework.hedg.ac.uk).
     * [obhe.ac.uk](https://www.virustotal.com/gui/domain/obhe.ac.uk): Subdomains [enterpriseenrollment.obhe.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.obhe.ac.uk) and [meet.obhe.ac.uk](https://www.virustotal.com/gui/domain/meet.obhe.ac.uk).
     * [seda.ac.uk](https://www.virustotal.com/gui/domain/seda.ac.uk): Subdomains [sandbox.seda.ac.uk](https://www.virustotal.com/gui/domain/sandbox.seda.ac.uk), [dev.seda.ac.uk](https://www.virustotal.com/gui/domain/dev.seda.ac.uk), and [moodle.seda.ac.uk](https://www.virustotal.com/gui/domain/moodle.seda.ac.uk).
   * **Impact:** Increased attack surface inviting automated vulnerability scanning and brute-force probing.

---

## V. Undetected/Benign Observations

All remaining endpoints, domain resolutions, and associated URLs analyzed within the dataset returned clean statuses across vendors.

### Evaluated Infrastructure & Legitimate Outlets

1. **[acu.ac.uk](https://www.virustotal.com/gui/domain/acu.ac.uk)**
   * **Verdict:** Clean (0/91 vendors).
   * **Communicating URLs:** [http://www.acu.ac.uk/](https://www.virustotal.com/gui/url/5e88e1e85fa44675b1ac88471420ffec2b112802cb0d0e8243b37aa29a2165de), [https://acu.ac.uk/](https://www.virustotal.com/gui/url/5de54dd3122c44b760110b8b8b92ac1eec5bdaf73b8aac043521fa475c75feb6), [https://crm.acu.ac.uk/](https://www.virustotal.com/gui/url/6432e4c35f0ebc2e0ce6784cfb56c6da2af39fa72f2effa3a74e07421ed06664), [https://www.acu.ac.uk/](https://www.virustotal.com/gui/url/21d21c564ad78fa9e217cf747dcb8fea783b1b59ee54c742f489264b2d1b53c5), [http://acu.ac.uk/](https://www.virustotal.com/gui/url/3008331668c6d184d67555f73687042c81a0421f17fd58bbe2eebf1e10afbc45), and [http://acu.ac.uk/publication](https://www.virustotal.com/gui/url/df54087eabed968d15e398f730c1996aaded57f8365def9a7c8625630e3cffde) (All 0-detection).
   * **IP Routing:** Cloudflare distribution IPs ([104.26.10.63](https://www.virustotal.com/gui/ip-address/104.26.10.63), [104.26.11.63](https://www.virustotal.com/gui/ip-address/104.26.11.63), [172.67.69.198](https://www.virustotal.com/gui/ip-address/172.67.69.198), [104.21.71.58](https://www.virustotal.com/gui/ip-address/104.21.71.58), [172.67.169.250](https://www.virustotal.com/gui/ip-address/172.67.169.250)), AWS ([54.228.153.193](https://www.virustotal.com/gui/ip-address/54.228.153.193)), and Azure ([51.140.37.241](https://www.virustotal.com/gui/ip-address/51.140.37.241), [51.141.98.162](https://www.virustotal.com/gui/ip-address/51.141.98.162)).

2. **[cscuk.ac.uk](https://www.virustotal.com/gui/domain/cscuk.ac.uk)**
   * **Verdict:** Clean (0/91 vendors).
   * **Resolution & Subdomains:** Connected to IP [194.80.105.142](https://www.virustotal.com/gui/ip-address/194.80.105.142) alongside [www.cscuk.ac.uk](https://www.virustotal.com/gui/domain/www.cscuk.ac.uk).

3. **[hedg.ac.uk](https://www.virustotal.com/gui/domain/hedg.ac.uk)**
   * **Verdict:** Clean (0/91 vendors).
   * **Communicating URLs:** Official staff member and membership pages (e.g., [https://hedg.ac.uk/our-members/chris-mitchell/](https://www.virustotal.com/gui/url/395ade06de2baee2947ecaca3518e3893addf437801a510d57d12fd87e0fa729), [https://hedg.ac.uk/our-members/dr-kerry-gough/](https://www.virustotal.com/gui/url/23f910906c164fbb457cd9e1e7fbe8eb7ec7944e93446aacf6e044f784a840e8), [https://hedg.ac.uk/our-members/stephen-powell/](https://www.virustotal.com/gui/url/1603fae5859e2506aa669a1dfeeb73ba681605bfe54f78a0611f513a7fa624f2), [https://hedg.ac.uk/hedg-membership/](https://www.virustotal.com/gui/url/eef568b536911e4c3f635f927359ebc38e1c896b6df882d09af9bba165b6addf), [https://hedg.ac.uk/our-members/alison-nimmo/](https://www.virustotal.com/gui/url/d543ee57a1940f9618f60019207e27632853ea626cf281e76ccccc19db239377)).

4. **[obhe.ac.uk](https://www.virustotal.com/gui/domain/obhe.ac.uk)**
   * **Verdict:** Clean (0/91 vendors).
   * **Communicating URLs:** [http://obhe.ac.uk/](https://www.virustotal.com/gui/url/013c8dc1a644a9df2258ad31a73e4cff273a1a30cb05aed67094d23528eab770), [https://obhe.ac.uk/](https://www.virustotal.com/gui/url/df7bca08f996fa37b5470d938d6f60a0751e8f7c2b1d2f5311deee2ea75c72e5), and [http://obhe.ac.uk/index.html](https://www.virustotal.com/gui/url/a0b74f2ca5d75542717a3e2e3ffbeb924b93aa104f0e7880cd69b341e0468c62).

5. **[seda.ac.uk](https://www.virustotal.com/gui/domain/seda.ac.uk)**
   * **Verdict:** Clean (0/91 vendors).
   * **Communicating URLs & Endpoints:** [https://seda.ac.uk/product/reflective-practice/](https://www.virustotal.com/gui/url/4dac417bed1e9de579fbc35b56e8f01b90b4df64d7b376a10ed5561382009fad), [https://seda.ac.uk/ieti](https://www.virustotal.com/gui/url/f5f8bcf21122a4ff5e0621522ff10b32d282fc9af3bd9d6abeac340752ba4e81), as well as unflagged reference URLs [1863f4b617e297364255f89e99a2c9b1ed0bb1ec76c91186e103046fbb0f3127](https://www.virustotal.com/gui/url/1863f4b617e297364255f89e99a2c9b1ed0bb1ec76c91186e103046fbb0f3127) and [0833a55b132af015c466ccf52d3be828267fa78faa7750e943bf7dfe63a5deeb](https://www.virustotal.com/gui/url/0833a55b132af015c466ccf52d3be828267fa78faa7750e943bf7dfe63a5deeb).

### Conclusion
The target academic organizations currently exhibit an uncompromised external posture. Cyber risk is overwhelmingly limited to perimeter surface exposure (staging endpoints and administrative infrastructure) and general operational identity risks (lookalike file associations). Adherence to the recommended attack surface reduction measures will maintain this strong security baseline.

---

## Target (DOMAIN): [acu.ac.uk](https://www.virustotal.com/gui/domain/acu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.acu.ac.uk/](https://www.virustotal.com/gui/url/5e88e1e85fa44675b1ac88471420ffec2b112802cb0d0e8243b37aa29a2165de) *(Verdict: 0/92 malicious)*
  - [https://acu.ac.uk/](https://www.virustotal.com/gui/url/5de54dd3122c44b760110b8b8b92ac1eec5bdaf73b8aac043521fa475c75feb6) *(Verdict: 0/92 malicious)*
  - [https://crm.acu.ac.uk/](https://www.virustotal.com/gui/url/6432e4c35f0ebc2e0ce6784cfb56c6da2af39fa72f2effa3a74e07421ed06664) *(Verdict: 0/91 malicious)*
  - [https://www.acu.ac.uk/](https://www.virustotal.com/gui/url/21d21c564ad78fa9e217cf747dcb8fea783b1b59ee54c742f489264b2d1b53c5) *(Verdict: 0/91 malicious)*
  - [http://acu.ac.uk/](https://www.virustotal.com/gui/url/3008331668c6d184d67555f73687042c81a0421f17fd58bbe2eebf1e10afbc45) *(Verdict: 0/92 malicious)*
  - [http://acu.ac.uk/publication](https://www.virustotal.com/gui/url/df54087eabed968d15e398f730c1996aaded57f8365def9a7c8625630e3cffde) *(Verdict: 0/70 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.10.63](https://www.virustotal.com/gui/ip-address/104.26.10.63) *(Date: 2025-10-05)*
  - [104.26.11.63](https://www.virustotal.com/gui/ip-address/104.26.11.63) *(Date: 2025-10-02)*
  - [172.67.69.198](https://www.virustotal.com/gui/ip-address/172.67.69.198) *(Date: 2025-10-02)*
  - [104.21.71.58](https://www.virustotal.com/gui/ip-address/104.21.71.58) *(Date: 2025-09-12)*
  - [172.67.169.250](https://www.virustotal.com/gui/ip-address/172.67.169.250) *(Date: 2025-09-12)*
  - [54.228.153.193](https://www.virustotal.com/gui/ip-address/54.228.153.193) *(Date: 2021-04-12)*
  - [51.140.37.241](https://www.virustotal.com/gui/ip-address/51.140.37.241) *(Date: 2019-11-05)*
  - [51.141.98.162](https://www.virustotal.com/gui/ip-address/51.141.98.162) *(Date: 2019-10-20)*
  - [104.25.129.118](https://www.virustotal.com/gui/ip-address/104.25.129.118) *(Date: 2019-04-02)*
  - [104.25.130.118](https://www.virustotal.com/gui/ip-address/104.25.130.118) *(Date: 2019-04-02)*
  - [194.80.105.157](https://www.virustotal.com/gui/ip-address/194.80.105.157) *(Date: 2019-01-07)*
  - [194.80.105.133](https://www.virustotal.com/gui/ip-address/194.80.105.133) *(Date: 2018-08-02)*
- **Subdomains**:
  - [link.acu.ac.uk](https://www.virustotal.com/gui/domain/link.acu.ac.uk)
  - [mta-sts.acu.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.acu.ac.uk)
  - [acu.ac.uk](https://www.virustotal.com/gui/domain/acu.ac.uk)
  - [credentials.acu.ac.uk](https://www.virustotal.com/gui/domain/credentials.acu.ac.uk)
  - [uat-crm.acu.ac.uk](https://www.virustotal.com/gui/domain/uat-crm.acu.ac.uk)
  - [secured.acu.ac.uk](https://www.virustotal.com/gui/domain/secured.acu.ac.uk)
  - [was.acu.ac.uk](https://www.virustotal.com/gui/domain/was.acu.ac.uk)
  - [mx01.acu.ac.uk](https://www.virustotal.com/gui/domain/mx01.acu.ac.uk)
  - [xchange.acu.ac.uk](https://www.virustotal.com/gui/domain/xchange.acu.ac.uk)
  - [dialin.acu.ac.uk](https://www.virustotal.com/gui/domain/dialin.acu.ac.uk)
  - [conf.acu.ac.uk](https://www.virustotal.com/gui/domain/conf.acu.ac.uk)
  - [ftp.acu.ac.uk](https://www.virustotal.com/gui/domain/ftp.acu.ac.uk)
  - [rdstest.acu.ac.uk](https://www.virustotal.com/gui/domain/rdstest.acu.ac.uk)
  - [ns0.acu.ac.uk](https://www.virustotal.com/gui/domain/ns0.acu.ac.uk)
  - [test.acu.ac.uk](https://www.virustotal.com/gui/domain/test.acu.ac.uk)
---
## Target (DOMAIN): [cscuk.ac.uk](https://www.virustotal.com/gui/domain/cscuk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.80.105.142](https://www.virustotal.com/gui/ip-address/194.80.105.142) *(Date: 2019-09-29)*
- **Subdomains**:
  - [www.cscuk.ac.uk](https://www.virustotal.com/gui/domain/www.cscuk.ac.uk)
---
## Target (DOMAIN): [hedg.ac.uk](https://www.virustotal.com/gui/domain/hedg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.hedg.ac.uk/](https://www.virustotal.com/gui/url/3c974101dcc75543e4293a3571ffc141e002a3f1aa84327463ae11d47731268b) *(Verdict: 0/92 malicious)*
  - [https://www.hedg.ac.uk/](https://www.virustotal.com/gui/url/007ca0336c33097754e763b57ce6b8e9f880184fc3571f164494b48041e0ef02) *(Verdict: 0/97 malicious)*
  - [https://hedg.ac.uk/](https://www.virustotal.com/gui/url/0b0a4509cf428697faaaac818a2cad3dac9edf8262d8a5c1020d81c040c24d6b) *(Verdict: 0/95 malicious)*
  - [https://hedg.ac.uk/our-members/chris-mitchell/](https://www.virustotal.com/gui/url/395ade06de2baee2947ecaca3518e3893addf437801a510d57d12fd87e0fa729) *(Verdict: 0/91 malicious)*
  - [https://hedg.ac.uk/our-members/dr-kerry-gough/](https://www.virustotal.com/gui/url/23f910906c164fbb457cd9e1e7fbe8eb7ec7944e93446aacf6e044f784a840e8) *(Verdict: 0/90 malicious)*
  - [https://hedg.ac.uk/our-members/stephen-powell/](https://www.virustotal.com/gui/url/1603fae5859e2506aa669a1dfeeb73ba681605bfe54f78a0611f513a7fa624f2) *(Verdict: 0/90 malicious)*
  - [https://hedg.ac.uk/hedg-membership/](https://www.virustotal.com/gui/url/eef568b536911e4c3f635f927359ebc38e1c896b6df882d09af9bba165b6addf) *(Verdict: 0/90 malicious)*
  - [https://hedg.ac.uk/our-members/alison-nimmo/](https://www.virustotal.com/gui/url/d543ee57a1940f9618f60019207e27632853ea626cf281e76ccccc19db239377) *(Verdict: 0/89 malicious)*
  - [http://hedg.ac.uk/](https://www.virustotal.com/gui/url/72ed4e6a983b156fa78bd3a1ca45905b16b60d57d87dffb22c2571cf319df319) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) *(Date: 2026-06-10)*
  - [35.176.220.181](https://www.virustotal.com/gui/ip-address/35.176.220.181) *(Date: 2024-09-19)*
  - [82.196.241.37](https://www.virustotal.com/gui/ip-address/82.196.241.37) *(Date: 2021-01-14)*
  - [216.21.13.173](https://www.virustotal.com/gui/ip-address/216.21.13.173) *(Date: 2021-01-01)*
  - [216.59.63.91](https://www.virustotal.com/gui/ip-address/216.59.63.91) *(Date: 2019-11-05)*
  - [194.80.105.142](https://www.virustotal.com/gui/ip-address/194.80.105.142) *(Date: 2015-08-07)*
- **Subdomains**:
  - [dev.hedg.ac.uk](https://www.virustotal.com/gui/domain/dev.hedg.ac.uk)
  - [framework.hedg.ac.uk](https://www.virustotal.com/gui/domain/framework.hedg.ac.uk)
  - [www.hedg.ac.uk](https://www.virustotal.com/gui/domain/www.hedg.ac.uk)
---
## Target (DOMAIN): [obhe.ac.uk](https://www.virustotal.com/gui/domain/obhe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://obhe.ac.uk/](https://www.virustotal.com/gui/url/013c8dc1a644a9df2258ad31a73e4cff273a1a30cb05aed67094d23528eab770) *(Verdict: 0/92 malicious)*
  - [https://obhe.ac.uk/](https://www.virustotal.com/gui/url/df7bca08f996fa37b5470d938d6f60a0751e8f7c2b1d2f5311deee2ea75c72e5) *(Verdict: 0/92 malicious)*
  - [http://obhe.ac.uk/index.html](https://www.virustotal.com/gui/url/a0b74f2ca5d75542717a3e2e3ffbeb924b93aa104f0e7880cd69b341e0468c62) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [178.62.16.8](https://www.virustotal.com/gui/ip-address/178.62.16.8) *(Date: 2022-01-27)*
  - [195.99.165.213](https://www.virustotal.com/gui/ip-address/195.99.165.213) *(Date: 2019-08-13)*
- **Subdomains**:
  - [enterpriseenrollment.obhe.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.obhe.ac.uk)
  - [meet.obhe.ac.uk](https://www.virustotal.com/gui/domain/meet.obhe.ac.uk)
  - [www.obhe.ac.uk](https://www.virustotal.com/gui/domain/www.obhe.ac.uk)
---
## Target (DOMAIN): [seda.ac.uk](https://www.virustotal.com/gui/domain/seda.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://seda.ac.uk/](https://www.virustotal.com/gui/url/350174d67b202f59158fa26e008db3b6d6cd5faf7ea74d6cc408f3b48aed7eb6) *(Verdict: 0/92 malicious)*
  - [http://www.seda.ac.uk/](https://www.virustotal.com/gui/url/d7bb307500bdf2824f26748b7a3511836db665145c903bbe1dddbb4a4f9ef1ed) *(Verdict: 0/92 malicious)*
  - [https://www.seda.ac.uk/](https://www.virustotal.com/gui/url/74291f971c924651167a14b7d2c49ef5d7b42467e6c19bb391888302b8467851) *(Verdict: 0/95 malicious)*
  - [https://seda.ac.uk/](https://www.virustotal.com/gui/url/1f32ecb5c7027acc9ef2f73955d680c249ff918fb8a48f45826be8963752d76b) *(Verdict: 0/92 malicious)*
  - [https://seda.ac.uk/product/reflective-practice/](https://www.virustotal.com/gui/url/4dac417bed1e9de579fbc35b56e8f01b90b4df64d7b376a10ed5561382009fad) *(Verdict: 0/98 malicious)*
  - [1863f4b617e297364255f89e99a2c9b1ed0bb1ec76c91186e103046fbb0f3127](https://www.virustotal.com/gui/url/1863f4b617e297364255f89e99a2c9b1ed0bb1ec76c91186e103046fbb0f3127) *(Verdict: Undetected)*
  - [0833a55b132af015c466ccf52d3be828267fa78faa7750e943bf7dfe63a5deeb](https://www.virustotal.com/gui/url/0833a55b132af015c466ccf52d3be828267fa78faa7750e943bf7dfe63a5deeb) *(Verdict: Undetected)*
  - [https://seda.ac.uk/ieti](https://www.virustotal.com/gui/url/f5f8bcf21122a4ff5e0621522ff10b32d282fc9af3bd9d6abeac340752ba4e81) *(Verdict: 0/80 malicious)*
- **IP / Domain Resolutions**:
  - [13.40.250.233](https://www.virustotal.com/gui/ip-address/13.40.250.233) *(Date: 2024-09-12)*
  - [82.196.241.37](https://www.virustotal.com/gui/ip-address/82.196.241.37) *(Date: 2021-04-14)*
  - [80.194.255.105](https://www.virustotal.com/gui/ip-address/80.194.255.105) *(Date: 2021-02-27)*
  - [104.153.197.11](https://www.virustotal.com/gui/ip-address/104.153.197.11) *(Date: 2019-07-20)*
  - [216.59.63.91](https://www.virustotal.com/gui/ip-address/216.59.63.91) *(Date: 2016-10-18)*
  - [162.13.203.192](https://www.virustotal.com/gui/ip-address/162.13.203.192) *(Date: 2014-10-27)*
- **Subdomains**:
  - [sandbox.seda.ac.uk](https://www.virustotal.com/gui/domain/sandbox.seda.ac.uk)
  - [seda.ac.uk](https://www.virustotal.com/gui/domain/seda.ac.uk)
  - [dev.seda.ac.uk](https://www.virustotal.com/gui/domain/dev.seda.ac.uk)
  - [moodle.seda.ac.uk](https://www.virustotal.com/gui/domain/moodle.seda.ac.uk)
  - [www.seda.ac.uk](https://www.virustotal.com/gui/domain/www.seda.ac.uk)
---