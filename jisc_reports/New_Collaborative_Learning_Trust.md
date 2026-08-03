# GTI Analysis Report
Generated on: 2026-07-31 13:22:26


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Multi-Domain Infrastructure Analysis

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [ncbradford.ac.uk](https://www.virustotal.com/gui/domain/ncbradford.ac.uk), [ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/ncdoncaster.ac.uk), [nckeighley.ac.uk](https://www.virustotal.com/gui/domain/nckeighley.ac.uk), [nclt.ac.uk](https://www.virustotal.com/gui/domain/nclt.ac.uk), [ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpontefract.ac.uk), and [newcollpont.ac.uk](https://www.virustotal.com/gui/domain/newcollpont.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on six interconnected academic domain targets managed under the New College Learning Trust (NCLT) ecosystem: [ncbradford.ac.uk](https://www.virustotal.com/gui/domain/ncbradford.ac.uk), [ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/ncdoncaster.ac.uk), [nckeighley.ac.uk](https://www.virustotal.com/gui/domain/nckeighley.ac.uk), [nclt.ac.uk](https://www.virustotal.com/gui/domain/nclt.ac.uk), [ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpontefract.ac.uk), and [newcollpont.ac.uk](https://www.virustotal.com/gui/domain/newcollpont.ac.uk).

The macro-level analysis indicates a **benign security posture** across all target apex domains, each registering an overall verdict of `0/91` (Undetected) with `NONE` severity. Analysis of associated web resources, subdomains, and host infrastructure indicates legitimate UK higher education and academy trust activity hosted predominantly on shared educational network infrastructure ([195.195.18.19](https://www.virustotal.com/gui/ip-address/195.195.18.19) and [195.195.18.18](https://www.virustotal.com/gui/ip-address/195.195.18.18)).

However, targeted intelligence scanning identified minor anomalies isolated to developmental endpoints. Specifically, URLs under the [www-dev.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/www-dev.ncpontefract.ac.uk) subdomain ([https://www-dev.ncpontefract.ac.uk/](https://www-dev.ncpontefract.ac.uk/) and [http://www-dev.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/83dc062db4a0b85756e8fa4412c314f01d64533e4697128cc6567445669d9bfc)) triggered low-confidence security vendor flags (`1/92` malicious). While likely attributable to single-engine false positives or unencrypted development exposure, these assets represent an increased operational attack surface that warrants proactive remediation and monitoring.

---

## II. Threat Actors and Campaigns

Based on current multi-engine threat intelligence telemetry, **no active Threat Actors or structured Cyber Campaigns** have been observed targeting or utilizing the analyzed infrastructure. 

### Key Findings:
* **Infrastructure Clustering:** Cross-domain resolution mapping shows that [ncbradford.ac.uk](https://www.virustotal.com/gui/domain/ncbradford.ac.uk), [ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/ncdoncaster.ac.uk), [nckeighley.ac.uk](https://www.virustotal.com/gui/domain/nckeighley.ac.uk), [nclt.ac.uk](https://www.virustotal.com/gui/domain/nclt.ac.uk), [ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpontefract.ac.uk), and [newcollpont.ac.uk](https://www.virustotal.com/gui/domain/newcollpont.ac.uk) resolve consistently to unified JANET/UK academic IP blocks, notably [195.195.18.19](https://www.virustotal.com/gui/ip-address/195.195.18.19) and [195.195.18.18](https://www.virustotal.com/gui/ip-address/195.195.18.18). This infrastructure alignment confirms benign centralized administration by NCLT rather than malicious infrastructure overlap.
* **Malicious Attribution:** Telemetry reveals zero evidence of Command and Control (C2) operations, phishing campaigns, data exfiltration channels, or connection to known Advanced Persistent Threat (APT) groups.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Audit and Restrict Staging Infrastructure:** Secure or decommission publicly accessible development endpoints, specifically [www-dev.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/www-dev.ncpontefract.ac.uk), [www-dev.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/www-dev.ncdoncaster.ac.uk), and [www-dev.nclt.ac.uk](https://www.virustotal.com/gui/domain/www-dev.nclt.ac.uk). Ensure standard HTTP-to-HTTPS redirection and IP access control lists (ACLs) are strictly enforced.
2. **Review Remote Access Services:** Enforce Multi-Factor Authentication (MFA) and strict access governance on exposed subdomains serving administrative or virtualization platforms, including [vdi.nclt.ac.uk](https://www.virustotal.com/gui/domain/vdi.nclt.ac.uk), [ncpvdi.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpvdi.ncpontefract.ac.uk), [ncdvdi.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/ncdvdi.ncdoncaster.ac.uk), [papercut.nclt.ac.uk](https://www.virustotal.com/gui/domain/papercut.nclt.ac.uk), and [cedar.nclt.ac.uk] endpoints ([cedar.ncbradford.ac.uk](https://www.virustotal.com/gui/domain/cedar.ncbradford.ac.uk), [cedar.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/cedar.ncdoncaster.ac.uk)).
3. **Vendor Re-assessment Request:** Request re-categorization from the flagging vendor regarding [https://www-dev.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/db259161517389df2899b9e3ac9d8db5b4aeda67703f037c7fef5484b409df37) to clear low-confidence false positive detections.

### Detection Engineering: Draft YARA Rule
The following YARA rule is designed to flag configuration references or web artifacts pointing to unverified or developmental endpoints associated with the trust's web properties:

```yara
rule Suspicious_Dev_Subdomain_Artifact {
    meta:
        description = "Detects developmental or staging subdomain strings associated with potential web exposure anomalies"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $str_dev1 = "www-dev.ncpontefract.ac.uk" ascii wide
        $str_dev2 = "www-dev.ncdoncaster.ac.uk" ascii wide
        $str_dev3 = "www-dev.nclt.ac.uk" ascii wide
    condition:
        any of ($str_dev*)
}
```

### Network Monitoring & Blocklist Candidates
*Note: Due to the high likelihood of a false positive on legitimate academic infrastructure, blocklisting should be limited to strict internal security monitoring and access logging rather than immediate edge dropping.*

* **Low Severity / Staging URLs (Monitor/Audit):**
  * [https://www-dev.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/db259161517389df2899b9e3ac9d8db5b4aeda67703f037c7fef5484b409df37)
  * [http://www-dev.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/83dc062db4a0b85756e8fa4412c314f01d64533e4697128cc6567445669d9bfc)
* **Development Subdomain Candidates (Restrict Access):**
  * [www-dev.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/www-dev.ncpontefract.ac.uk)
  * [www-dev.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/www-dev.ncdoncaster.ac.uk)
  * [www-dev.nclt.ac.uk](https://www.virustotal.com/gui/domain/www-dev.nclt.ac.uk)
* **Core Associated Network Infrastructure (Legitimate / Monitor):**
  * [195.195.18.19](https://www.virustotal.com/gui/ip-address/195.195.18.19)
  * [195.195.18.18](https://www.virustotal.com/gui/ip-address/195.195.18.18)
  * [194.75.225.185](https://www.virustotal.com/gui/ip-address/194.75.225.185)
  * [81.138.119.188](https://www.virustotal.com/gui/ip-address/81.138.119.188)

---

## IV. Key Threats Identified

No critical or high-severity malicious file payloads or domains were discovered in the dataset. The identified threats are categorized under **Low Risk** and **Informational Risk** operational concerns:

### 1. Low Risk Threats

* **Flagged Development Endpoints ([www-dev.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/www-dev.ncpontefract.ac.uk)):**
  * **Resource:** [https://www-dev.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/db259161517389df2899b9e3ac9d8db5b4aeda67703f037c7fef5484b409df37) (`Verdict: 1/92 malicious`)
  * **Resource:** [http://www-dev.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/83dc062db4a0b85756e8fa4412c314f01d64533e4697128cc6567445669d9bfc) (`Verdict: 1/92 malicious`)
  * **Analysis:** A single vendor engine flagged these developmental URLs as malicious. Development instances often trigger heuristic alerts due to self-signed SSL certificates, unencrypted HTTP bindings, debug outputs, or incomplete security header controls. While low severity, publicly facing development environments increase organizational exposure to reconnaissance.

### 2. Informational Risk Threats

* **Exposed Subdomain Surface (Virtualization and Administration):**
  * Key operational endpoints including [vdi.nclt.ac.uk](https://www.virustotal.com/gui/domain/vdi.nclt.ac.uk), [ncpvdi.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpvdi.ncpontefract.ac.uk), [ncdvdi.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/ncdvdi.ncdoncaster.ac.uk), [papercut.nclt.ac.uk](https://www.virustotal.com/gui/domain/papercut.nclt.ac.uk), and [mail.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/mail.ncpontefract.ac.uk) present an expanded external attack surface. Unpatched remote access endpoints are prime targets for brute-force attacks and credential stuffing.

---

## V. Undetected/Benign Observations

All primary domain targets and associated web assets demonstrated overwhelmingly benign behavior, scoring `0/90+` across security vendor scans:

### 1. Primary Apex Domains
* [ncbradford.ac.uk](https://www.virustotal.com/gui/domain/ncbradford.ac.uk) — Verdict: `0/91` (Undetected, Severity: NONE)
* [ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/ncdoncaster.ac.uk) — Verdict: `0/91` (Undetected, Severity: NONE)
* [nckeighley.ac.uk](https://www.virustotal.com/gui/domain/nckeighley.ac.uk) — Verdict: `0/91` (Undetected, Severity: NONE)
* [nclt.ac.uk](https://www.virustotal.com/gui/domain/nclt.ac.uk) — Verdict: `0/91` (Undetected, Severity: NONE)
* [ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpontefract.ac.uk) — Verdict: `0/91` (Undetected, Severity: NONE)
* [newcollpont.ac.uk](https://www.virustotal.com/gui/domain/newcollpont.ac.uk) — Verdict: `0/91` (Undetected, Severity: NONE)

### 2. Verified Benign Web Resources & Documents
Numerous administrative URLs, PDF forms, course guides, and portals were scanned and confirmed clean:
* **PDF Documentation:**
  * [https://ncbradford.ac.uk/wp-content/uploads/2026/06/Parental-Letter-June-2026.pdf](https://www.virustotal.com/gui/url/fc7a56a27a2b686bdd54d8d4d1b308242a5651aafc4b74a66147851c0cdd1bda) (`0/92`)
  * [https://ncdoncaster.ac.uk/wp-content/uploads/2022/09/Teams-Student-Guide.pdf](https://www.virustotal.com/gui/url/84876b872921ae771fcd4a3e3658e2f9bd5470d6e266c5d867138e763d1adebf) (`0/96`)
  * [https://ncdoncaster.ac.uk/wp-content/uploads/2021/09/NCD-Bus-Timetable-2.pdf](https://www.virustotal.com/gui/url/8a7778a06f65eb15022df2f798a6c4bbbfed57b943ad2df6e6a445f8d243cdc5) (`0/96`)
  * [https://ncdoncaster.ac.uk/wp-content/uploads/2023/11/Alevel-Fine-Art-Portfolio-Guide.pdf](https://www.virustotal.com/gui/url/d2abdbeee69b7264d5c03441ae6bacd355fa04fbc22637c02ac7029ecee7054c) (`0/94`)
  * [https://ncdoncaster.ac.uk/wp-content/uploads/2023/06/SIL-Y13-BTEC-Ex-Dip-Sport-2023-24.pdf](https://www.virustotal.com/gui/url/28d3338dff3bdb4f61f1ce03950a4bed06112ab8926cf89b21824263e0c9f95a) (`0/90`)
  * [https://nclt.ac.uk/wp-content/uploads/2022/02/Job-Description-and-Person-Specification-Exam-Invigilators.pdf](https://www.virustotal.com/gui/url/04a9983407f166c62d32bb2e1d7d7fab0826a6619a5dd82af63b6f04c47445fc) (`0/96`)
  * [https://nclt.ac.uk/wp-content/uploads/2022/01/Job-Description-and-Person-Specification-Student-Counsellor.pdf](https://www.virustotal.com/gui/url/2d716a916de5f76aeee5d71493cbb20a0cf1acb36ba560993b6b5bec725b9094) (`0/96`)
  * [https://nclt.ac.uk/wp-content/uploads/2021/09/Scheme-of-Delegation-Academies.pdf](https://www.virustotal.com/gui/url/98fdf6072124327c1297a79e08b166127ac94477181e3caac1ffa6880da69eb6) (`0/90`)

* **Educational & Student Portals:**
  * [https://cedar.ncbradford.ac.uk/](https://www.virustotal.com/gui/url/6b616b544ed93311ff173d8b6aff7be29c5325914159c4eb4c75da783f30d184) (`0/95`), [http://cedar.ncdoncaster.ac.uk/](https://www.virustotal.com/gui/url/3cba823d0eb3697f9bc3974655b66494b56d28ed316b45212c3e2de55562a089) (`0/92`), [https://cedar.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/5373cacb34df2a0ac8f7057a9d1e3c5c4d2da3685657e25c969a4be3626e9135) (`0/97`)
  * [https://openevent.ncbradford.ac.uk/](https://www.virustotal.com/gui/url/e42b536fb637ba5e1b753640cf1432bf40c829286791347e776f55059b1bb0f3) (`0/98`), [https://openevent.ncdoncaster.ac.uk/](https://www.virustotal.com/gui/url/c83798cdc2817735d7abf271b9a2f8f22907285139962f7568ffd2f127612359) (`0/97`), [https://openevent.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/94cf6a1145f336142b53cda5d39292827703f7a06f3984cf55b1c9480a527762) (`0/97`)
  * [https://quals.nclt.ac.uk/](https://www.virustotal.com/gui/url/fb25b2020942a472648850523b800df048fe194e489f31ec063ea6846551c16a) (`0/95`)

### 3. IP Resolution Topology
Historical and active DNS resolution patterns align cleanly with legitimate network providers:
* **[195.195.18.19](https://www.virustotal.com/gui/ip-address/195.195.18.19):** Primary active hosting server shared across all six domains.
* **[195.195.18.18](https://www.virustotal.com/gui/ip-address/195.195.18.18):** Secondary hosting IP shared across Bradford, Doncaster, NCLT, Pontefract, and Newcollpont targets.
* **[194.75.225.185](https://www.virustotal.com/gui/ip-address/194.75.225.185):** Resolved by [ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/ncdoncaster.ac.uk).
* **[81.138.119.188](https://www.virustotal.com/gui/ip-address/81.138.119.188):** Resolved by [nclt.ac.uk](https://www.virustotal.com/gui/domain/nclt.ac.uk) and [ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpontefract.ac.uk).

**Conclusion:** The infrastructure evaluated presents minimal risk to operations. Security teams should focus on securing publicly accessible development subdomains and implementing access management controls across virtual desktop (VDI) and administrative endpoints.

---

## Target (DOMAIN): [ncbradford.ac.uk](https://www.virustotal.com/gui/domain/ncbradford.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ncbradford.ac.uk/wp-content/uploads/2026/06/Parental-Letter-June-2026.pdf](https://www.virustotal.com/gui/url/fc7a56a27a2b686bdd54d8d4d1b308242a5651aafc4b74a66147851c0cdd1bda) *(Verdict: 0/92 malicious)*
  - [https://ncbradford.ac.uk/](https://www.virustotal.com/gui/url/0302a91910ef99d05cd7b2c939983485305dead5374b0e3acc1bd0a32d94feea) *(Verdict: 0/92 malicious)*
  - [https://cedar.ncbradford.ac.uk/](https://www.virustotal.com/gui/url/6b616b544ed93311ff173d8b6aff7be29c5325914159c4eb4c75da783f30d184) *(Verdict: 0/95 malicious)*
  - [https://openevent.ncbradford.ac.uk/](https://www.virustotal.com/gui/url/e42b536fb637ba5e1b753640cf1432bf40c829286791347e776f55059b1bb0f3) *(Verdict: 0/98 malicious)*
  - [https://ncbradford.ac.uk/subject-equipment-list/](https://www.virustotal.com/gui/url/39c26f29664beacac34af66f1142b18ac75128779d6ea2da6b2d3ae0f234fabb) *(Verdict: 0/96 malicious)*
  - [http://ncbradford.ac.uk/](https://www.virustotal.com/gui/url/36e03aa28fce1dd49f0ad3192932a54723b09e4eff84ebdbfe1a14f3c22c66e6) *(Verdict: 0/96 malicious)*
  - [https://ncbradford.ac.uk/supporting-you-financially/](https://www.virustotal.com/gui/url/ff8eb1ca38e20d05916fcf755de45a06767508e32bb818993293d07306eb3dd6) *(Verdict: 0/96 malicious)*
  - [https://ncbradford.ac.uk/2017/10/24/new-college-bradford-to-open-in-city-centre-in-2019/](https://www.virustotal.com/gui/url/4347d32423687d30e50854b5477f308bdcd6bce8681217d912420743349f1037) *(Verdict: 0/95 malicious)*
  - [https://ncbradford.ac.uk/teaching-for-learning-the-new-college-way/](https://www.virustotal.com/gui/url/58fe67a43bed45de860b913ddb806721ef2aa7935f80c7992b162293637195cf) *(Verdict: 0/92 malicious)*
  - [https://ncbradford.ac.uk/apply/](https://www.virustotal.com/gui/url/cb025bacae7a3aaebcbfeb2ca857763c38871324d427eb5b71802b571736e594) *(Verdict: 0/91 malicious)*
  - [https://ncbradford.ac.uk/careers-newsletters/](https://www.virustotal.com/gui/url/9d749c4938a488881638c49e308bda1a48238de4459aab2b4b2e198e38e65554) *(Verdict: 0/93 malicious)*
  - [https://ncbradford.ac.uk/childcare/](https://www.virustotal.com/gui/url/f8aeefc202c4532ea8f4b88d8a1366c300174390ac7010b53a3b753624872215) *(Verdict: 0/85 malicious)*
  - [https://ncbradford.ac.uk/contact-information/](https://www.virustotal.com/gui/url/021b4a91462cb02ac4689f711c2c0c7d5183d7138d15086019f3cd0faa6b00ec) *(Verdict: 0/82 malicious)*
  - [https://ncbradford.ac.uk/courses/btecs/btec-games-design/](https://www.virustotal.com/gui/url/a39ed3b912de654362dea52977bfbef24cde1a857e9564afa872796f3bc0edab) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.18.19](https://www.virustotal.com/gui/ip-address/195.195.18.19) *(Date: 2021-10-08)*
  - [195.195.18.18](https://www.virustotal.com/gui/ip-address/195.195.18.18) *(Date: 2019-11-29)*
- **Subdomains**:
  - [ncbradford.ac.uk](https://www.virustotal.com/gui/domain/ncbradford.ac.uk)
  - [mta-sts.ncbradford.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ncbradford.ac.uk)
  - [openevent.ncbradford.ac.uk](https://www.virustotal.com/gui/domain/openevent.ncbradford.ac.uk)
  - [www.ncbradford.ac.uk](https://www.virustotal.com/gui/domain/www.ncbradford.ac.uk)
  - [cedar.ncbradford.ac.uk](https://www.virustotal.com/gui/domain/cedar.ncbradford.ac.uk)
---
## Target (DOMAIN): [ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/ncdoncaster.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cedar.ncdoncaster.ac.uk/](https://www.virustotal.com/gui/url/3cba823d0eb3697f9bc3974655b66494b56d28ed316b45212c3e2de55562a089) *(Verdict: 0/92 malicious)*
  - [https://ncdoncaster.ac.uk/travel/](https://www.virustotal.com/gui/url/4c20e2bc1c99184c8f33fbb6cdc6c14b42e34f4097c69976517223e2c8392fd6) *(Verdict: 0/92 malicious)*
  - [https://ncdoncaster.ac.uk/](https://www.virustotal.com/gui/url/fb3c970dd85d08fc1637826ac0dda47daab596c184c243700a3282f9254169ca) *(Verdict: 0/91 malicious)*
  - [https://openevent.ncdoncaster.ac.uk/](https://www.virustotal.com/gui/url/c83798cdc2817735d7abf271b9a2f8f22907285139962f7568ffd2f127612359) *(Verdict: 0/97 malicious)*
  - [http://ncdoncaster.ac.uk/](https://www.virustotal.com/gui/url/8b786ee5e03703e1f057b1d31c7a77c524001832a1e5b120c0edb639d54cdf1f) *(Verdict: 0/96 malicious)*
  - [https://ncdoncaster.ac.uk/wp-content/uploads/2022/09/Teams-Student-Guide.pdf](https://www.virustotal.com/gui/url/84876b872921ae771fcd4a3e3658e2f9bd5470d6e266c5d867138e763d1adebf) *(Verdict: 0/96 malicious)*
  - [https://ncdoncaster.ac.uk/ofsted-report/](https://www.virustotal.com/gui/url/33583f24435030c29b35b1e622ad792359cf363e268b98e3f085cc329c9f3dee) *(Verdict: 0/96 malicious)*
  - [https://ncdoncaster.ac.uk/nc-official-clothing-range/](https://www.virustotal.com/gui/url/c6b6e8c14b86716e331a5d2e67cd9e2bb05ee69cb071e4519abb2a9549bbe123) *(Verdict: 0/96 malicious)*
  - [https://ncdoncaster.ac.uk/summer-independent-learning/](https://www.virustotal.com/gui/url/deb21a11a7c11828f51d801b01bd117be7e9038d1e251866d66d5422b91a7524) *(Verdict: 0/96 malicious)*
  - [https://ncdoncaster.ac.uk/wp-content/uploads/2021/09/NCD-Bus-Timetable-2.pdf](https://www.virustotal.com/gui/url/8a7778a06f65eb15022df2f798a6c4bbbfed57b943ad2df6e6a445f8d243cdc5) *(Verdict: 0/96 malicious)*
  - [https://ncdoncaster.ac.uk/wp-content/uploads/2023/11/Alevel-Fine-Art-Portfolio-Guide.pdf](https://www.virustotal.com/gui/url/d2abdbeee69b7264d5c03441ae6bacd355fa04fbc22637c02ac7029ecee7054c) *(Verdict: 0/94 malicious)*
  - [https://ncdoncaster.ac.uk/wp-content/uploads/2023/06/SIL-Y13-BTEC-Ex-Dip-Sport-2023-24.pdf](https://www.virustotal.com/gui/url/28d3338dff3bdb4f61f1ce03950a4bed06112ab8926cf89b21824263e0c9f95a) *(Verdict: 0/90 malicious)*
  - [https://ncdoncaster.ac.uk/available-courses/](https://www.virustotal.com/gui/url/fd7aaf4eb14ffacba73df46e580dd82528d6d370c84e2830533eea52de97ecc2) *(Verdict: 0/90 malicious)*
  - [https://ncdoncaster.ac.uk/parents-evening-booking-system/](https://www.virustotal.com/gui/url/ae3267eea043b9bce4b1cf31f7e075d00be91c676a2f8b2f75e3641da2046fee) *(Verdict: 0/90 malicious)*
  - [https://ncdoncaster.ac.uk/courses/](https://www.virustotal.com/gui/url/7f1e4e8980ef1249798aecf7b5626d66a527c5770d9815b483552feecc3d23cc) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [194.75.225.185](https://www.virustotal.com/gui/ip-address/194.75.225.185) *(Date: 2026-07-12)*
  - [195.195.18.19](https://www.virustotal.com/gui/ip-address/195.195.18.19) *(Date: 2021-09-12)*
  - [195.195.18.18](https://www.virustotal.com/gui/ip-address/195.195.18.18) *(Date: 2019-11-14)*
- **Subdomains**:
  - [mta-sts.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ncdoncaster.ac.uk)
  - [www-dev.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/www-dev.ncdoncaster.ac.uk)
  - [webmail.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/webmail.ncdoncaster.ac.uk)
  - [openevent.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/openevent.ncdoncaster.ac.uk)
  - [ncdvdi.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/ncdvdi.ncdoncaster.ac.uk)
  - [www.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/www.ncdoncaster.ac.uk)
  - [autodiscover.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ncdoncaster.ac.uk)
  - [mail.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/mail.ncdoncaster.ac.uk)
  - [cedar.ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/cedar.ncdoncaster.ac.uk)
  - [ncdoncaster.ac.uk](https://www.virustotal.com/gui/domain/ncdoncaster.ac.uk)
---
## Target (DOMAIN): [nckeighley.ac.uk](https://www.virustotal.com/gui/domain/nckeighley.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [195.195.18.19](https://www.virustotal.com/gui/ip-address/195.195.18.19) *(Date: 2024-03-12)*
- **Subdomains**:
  - [mta-sts.nckeighley.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.nckeighley.ac.uk)
  - [www.nckeighley.ac.uk](https://www.virustotal.com/gui/domain/www.nckeighley.ac.uk)
---
## Target (DOMAIN): [nclt.ac.uk](https://www.virustotal.com/gui/domain/nclt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nclt.ac.uk/](https://www.virustotal.com/gui/url/d31ed293b176c671f95422f9915dde953c29907a8614d7d93dad80f77414f3e2) *(Verdict: 0/92 malicious)*
  - [http://nclt.ac.uk/](https://www.virustotal.com/gui/url/f75121ef27a37c9179e11ec5a2b95f79b9fd95e10fa61e1a0a98cdc8008cfd7c) *(Verdict: 0/92 malicious)*
  - [https://quals.nclt.ac.uk/](https://www.virustotal.com/gui/url/fb25b2020942a472648850523b800df048fe194e489f31ec063ea6846551c16a) *(Verdict: 0/95 malicious)*
  - [https://www.nclt.ac.uk/](https://www.virustotal.com/gui/url/b08398952af41d98cbcfe59abb3e94d07b844daf2fb26727178b1ba7d8264976) *(Verdict: 0/95 malicious)*
  - [https://nclt.ac.uk/vacancies/](https://www.virustotal.com/gui/url/e73c9413773880cbdb9a575ad92d506167113d343fa80cd45967c4d233fb8831) *(Verdict: 0/97 malicious)*
  - [https://nclt.ac.uk/wp-content/uploads/2022/02/Job-Description-and-Person-Specification-Exam-Invigilators.pdf](https://www.virustotal.com/gui/url/04a9983407f166c62d32bb2e1d7d7fab0826a6619a5dd82af63b6f04c47445fc) *(Verdict: 0/96 malicious)*
  - [https://nclt.ac.uk/wp-content/uploads/2022/01/Job-Description-and-Person-Specification-Student-Counsellor.pdf](https://www.virustotal.com/gui/url/2d716a916de5f76aeee5d71493cbb20a0cf1acb36ba560993b6b5bec725b9094) *(Verdict: 0/96 malicious)*
  - [https://nclt.ac.uk/about-our-academy/](https://www.virustotal.com/gui/url/112834ec5c25e7a17995b01dbdfbacc2c5bb9a1cc03b14c861d2f65192d6c185) *(Verdict: 0/96 malicious)*
  - [https://nclt.ac.uk/nclt-welcomes-leap-schools/](https://www.virustotal.com/gui/url/16cbed9c86ed1d4fcf4c5b2f6c94274d9c275859a675af5cbd899e172873d2d5) *(Verdict: 0/96 malicious)*
  - [https://nclt.ac.uk/information-for-applicants/](https://www.virustotal.com/gui/url/69e6e3a58b4c7b4b32660ad8b115a6f4e0a28370ca19fe8e42e107970b165f21) *(Verdict: 0/92 malicious)*
  - [https://nclt.ac.uk/wp-content/uploads/2021/09/Scheme-of-Delegation-Academies.pdf](https://www.virustotal.com/gui/url/98fdf6072124327c1297a79e08b166127ac94477181e3caac1ffa6880da69eb6) *(Verdict: 0/90 malicious)*
  - [https://nclt.ac.uk/emailsignature/nclt-signature-justWFA@3x.png](https://www.virustotal.com/gui/url/eea145adae02348e299f70e6133ebc925f2ad14372db654f5d9e13f661e15647) *(Verdict: 0/89 malicious)*
  - [https://nclt.ac.uk/board-of-directors/](https://www.virustotal.com/gui/url/6769adec0af16897081b70d9391be3cc24656f1fa8a253c3cd618b5258cff57a) *(Verdict: 0/90 malicious)*
  - [https://nclt.ac.uk/it-faqs/](https://www.virustotal.com/gui/url/c6826e6e0025087dc0e16cae9c400b26eb1ecb674e07a729e1744c97c1ef9b6d) *(Verdict: 0/91 malicious)*
  - [https://nclt.ac.uk/vacancies/?vacancyid=173](https://www.virustotal.com/gui/url/f08f300fa8d8408d1cb8a84b4f3b82e4bf6a2b9ee2dcece299fb902f388e53b1) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.18.19](https://www.virustotal.com/gui/ip-address/195.195.18.19) *(Date: 2021-10-29)*
  - [81.138.119.188](https://www.virustotal.com/gui/ip-address/81.138.119.188) *(Date: 2020-05-15)*
  - [195.195.18.18](https://www.virustotal.com/gui/ip-address/195.195.18.18) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www-dev.nclt.ac.uk](https://www.virustotal.com/gui/domain/www-dev.nclt.ac.uk)
  - [papercut.nclt.ac.uk](https://www.virustotal.com/gui/domain/papercut.nclt.ac.uk)
  - [foundation.nclt.ac.uk](https://www.virustotal.com/gui/domain/foundation.nclt.ac.uk)
  - [byod.nclt.ac.uk](https://www.virustotal.com/gui/domain/byod.nclt.ac.uk)
  - [idphoto.nclt.ac.uk](https://www.virustotal.com/gui/domain/idphoto.nclt.ac.uk)
  - [mta-sts.nclt.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.nclt.ac.uk)
  - [connect.nclt.ac.uk](https://www.virustotal.com/gui/domain/connect.nclt.ac.uk)
  - [forms.nclt.ac.uk](https://www.virustotal.com/gui/domain/forms.nclt.ac.uk)
  - [talk.nclt.ac.uk](https://www.virustotal.com/gui/domain/talk.nclt.ac.uk)
  - [helpdesk.nclt.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.nclt.ac.uk)
  - [spocs.nclt.ac.uk](https://www.virustotal.com/gui/domain/spocs.nclt.ac.uk)
  - [quals.nclt.ac.uk](https://www.virustotal.com/gui/domain/quals.nclt.ac.uk)
  - [mail.nclt.ac.uk](https://www.virustotal.com/gui/domain/mail.nclt.ac.uk)
  - [portal.nclt.ac.uk](https://www.virustotal.com/gui/domain/portal.nclt.ac.uk)
  - [vdi.nclt.ac.uk](https://www.virustotal.com/gui/domain/vdi.nclt.ac.uk)
---
## Target (DOMAIN): [ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpontefract.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www-dev.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/db259161517389df2899b9e3ac9d8db5b4aeda67703f037c7fef5484b409df37) *(Verdict: 1/92 malicious)*
  - [http://www-dev.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/83dc062db4a0b85756e8fa4412c314f01d64533e4697128cc6567445669d9bfc) *(Verdict: 1/92 malicious)*
  - [http://ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/cff3d1350ed629f23b6f13c565943fa7cf752b0a5116de724901f47a484ba247) *(Verdict: 0/92 malicious)*
  - [https://ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/02a77f8fb59901569a4047a2f2df097dca08829c45b2c5795c3cf2818eb61071) *(Verdict: 0/92 malicious)*
  - [http://cedar.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/86b3087c4b496fecbce2ec40e4cf57dc76bc8a90e230afcc777a269751d23407) *(Verdict: 0/95 malicious)*
  - [https://openevent.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/94cf6a1145f336142b53cda5d39292827703f7a06f3984cf55b1c9480a527762) *(Verdict: 0/97 malicious)*
  - [https://cedar.ncpontefract.ac.uk/](https://www.virustotal.com/gui/url/5373cacb34df2a0ac8f7057a9d1e3c5c4d2da3685657e25c969a4be3626e9135) *(Verdict: 0/97 malicious)*
  - [https://ncpontefract.ac.uk/term-key-dates/](https://www.virustotal.com/gui/url/23fd5fc82d8072f87447ebb809063c4bce99800fce5c19c364375ee98dd935ce) *(Verdict: 0/95 malicious)*
  - [https://ncpontefract.ac.uk/application](https://www.virustotal.com/gui/url/a23209721995a50742eb20a241289e2141408bc3228cd50571a2cfe16103ccf8) *(Verdict: 0/94 malicious)*
  - [https://ncpontefract.ac.uk/cedar/](https://www.virustotal.com/gui/url/6f86f4798648f255e627af3760190058038e25aa00d04c998a5702b50139293d) *(Verdict: 0/95 malicious)*
  - [https://ncpontefract.ac.uk/study-support/](https://www.virustotal.com/gui/url/24eccbc13c62ea0f6d4963e8c8ee8b57114c4494f1dba18f3d708f887ae60db0) *(Verdict: 0/93 malicious)*
  - [https://ncpontefract.ac.uk/courses/](https://www.virustotal.com/gui/url/2ede0a3bd5ffb697bf5cb06c97f18ae6ea9b43282378333b9b0ad185e0f2cdf8) *(Verdict: 0/90 malicious)*
  - [https://ncpontefract.ac.uk/how-to-apply/](https://www.virustotal.com/gui/url/271023b5c5876226d02800173d7ce8e4423b6faf9af94a7e29b01f26f386bab7) *(Verdict: 0/90 malicious)*
  - [https://ncpontefract.ac.uk/careers/](https://www.virustotal.com/gui/url/11ddd412070c92bd49f8525121398b4f9b7092f6fe9006694bf0a0849192ea8e) *(Verdict: 0/90 malicious)*
  - [https://ncpontefract.ac.uk/psychology/](https://www.virustotal.com/gui/url/21039dee5a01c3c266453096bee7c5479c9defa198421042c70d108674519760) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.18.19](https://www.virustotal.com/gui/ip-address/195.195.18.19) *(Date: 2021-09-08)*
  - [195.195.18.18](https://www.virustotal.com/gui/ip-address/195.195.18.18) *(Date: 2019-11-21)*
  - [81.138.119.188](https://www.virustotal.com/gui/ip-address/81.138.119.188) *(Date: 2019-09-14)*
- **Subdomains**:
  - [mta-sts.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.ncpontefract.ac.uk)
  - [www-dev.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/www-dev.ncpontefract.ac.uk)
  - [ncpdns.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpdns.ncpontefract.ac.uk)
  - [ncpvdi.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpvdi.ncpontefract.ac.uk)
  - [vdi.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/vdi.ncpontefract.ac.uk)
  - [ext-ns1.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ext-ns1.ncpontefract.ac.uk)
  - [ext-mx1.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ext-mx1.ncpontefract.ac.uk)
  - [openevent.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/openevent.ncpontefract.ac.uk)
  - [ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/ncpontefract.ac.uk)
  - [blogs.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/blogs.ncpontefract.ac.uk)
  - [doncaster.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/doncaster.ncpontefract.ac.uk)
  - [firefly.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/firefly.ncpontefract.ac.uk)
  - [mail.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/mail.ncpontefract.ac.uk)
  - [mxgw01.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/mxgw01.ncpontefract.ac.uk)
  - [survey.ncpontefract.ac.uk](https://www.virustotal.com/gui/domain/survey.ncpontefract.ac.uk)
---
## Target (DOMAIN): [newcollpont.ac.uk](https://www.virustotal.com/gui/domain/newcollpont.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://newcollpont.ac.uk/](https://www.virustotal.com/gui/url/6147c19df7fac1e251cbcf00468f95465c389a70959f95d8dd5336d57f0ada40) *(Verdict: 0/92 malicious)*
  - [https://newcollpont.ac.uk/](https://www.virustotal.com/gui/url/4d6cf1f340d536edce3863b834986ae2df26407e1649c1854928bed0615088fa) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.18.19](https://www.virustotal.com/gui/ip-address/195.195.18.19) *(Date: 2021-12-10)*
  - [195.195.18.18](https://www.virustotal.com/gui/ip-address/195.195.18.18) *(Date: 2019-10-26)*
- **Subdomains**:
  - [newcollpont.ac.uk](https://www.virustotal.com/gui/domain/newcollpont.ac.uk)
  - [www.newcollpont.ac.uk](https://www.virustotal.com/gui/domain/www.newcollpont.ac.uk)
---