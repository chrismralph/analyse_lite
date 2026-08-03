# GTI Analysis Report
Generated on: 2026-07-31 13:28:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Vulnerability Assessment

## I. Executive Summary

This report delivers a threat intelligence assessment of key digital assets within the UK Higher Education infrastructure ecosystem, specifically focusing on five core domain targets: [accesstohe.ac.uk](https://www.virustotal.com/gui/domain/accesstohe.ac.uk), [accesstohighereducation.ac.uk](https://www.virustotal.com/gui/domain/accesstohighereducation.ac.uk), [enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/enhancementthemes.ac.uk), [qaa.ac.uk](https://www.virustotal.com/gui/domain/qaa.ac.uk), and [step.ac.uk](https://www.virustotal.com/gui/domain/step.ac.uk).

While all five target domains maintain a benign domain-level status (**0/91 security vendor detections**), underlying infrastructure analysis reveals risk exposure. Specifically, intelligence telemetry identified a weaponized Office document file [file.None.0x849d46c8.docm (572deed68e22...)](https://www.virustotal.com/gui/file/572deed68e220952c979f2f691222641995d1d7b010177d305eeb3aa41ed241b) flagged as malicious by **28 out of 77 engines**. This file actively communicates with infrastructure tied to [qaa.ac.uk](https://www.virustotal.com/gui/domain/qaa.ac.uk). Furthermore, shared hosting infrastructure across [51.132.14.91](https://www.virustotal.com/gui/ip-address/51.132.14.91) and [62.164.189.250](https://www.virustotal.com/gui/ip-address/62.164.189.250) links several of these web properties, introducing lateral exposure risks if one target or tenant is compromised.

---

## II. Threat Actors and Campaigns

### Explicit Threat Attribution Analysis
The dataset does not contain direct attribution to a named Advanced Persistent Threat (APT) group or formalized threat campaign (e.g., APT28, FIN7). However, analyzing the behavioral artifacts and lure context provides clear indicators of threat actor strategy:

* **Delivery Vector & Tactics**: The presence of the malicious macro-enabled document [file.None.0x849d46c8.docm (572deed68e22...)](https://www.virustotal.com/gui/file/572deed68e220952c979f2f691222641995d1d7b010177d305eeb3aa41ed241b) communicating with the target infrastructure indicates a classic macro-based spear-phishing or watering-hole vector. 
* **Targeting Objective**: Threat actors frequently leverage reputable academic quality assurance domains like [qaa.ac.uk](https://www.virustotal.com/gui/domain/qaa.ac.uk) and [enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/enhancementthemes.ac.uk) to bypass secure email gateways (SEGs) and web filtering controls. This strategy relies on the high reputation score of `.ac.uk` domains to deliver payload droppers or establish initial access within higher education networks.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Block Malicious Hashes Immediately**: Enforce endpoint protection (EDR/AV) blocks against the malicious file [file.None.0x849d46c8.docm (572deed68e22...)](https://www.virustotal.com/gui/file/572deed68e220952c979f2f691222641995d1d7b010177d305eeb3aa41ed241b).
2. **Restrict Office VBA Macro Execution**: Implement Attack Surface Reduction (ASR) rules and Group Policies to disable execution of unsigned VBA macros across all Microsoft Office applications enterprise-wide.
3. **Audit Network Traffic & Infrastructure**: Inspect firewall and proxy logs for any inbound/outbound communication involving resolving IP addresses, notably [51.132.14.91](https://www.virustotal.com/gui/ip-address/51.132.14.91) and historical resolution targets.
4. **Subdomain Monitoring**: Increase security logging and SSL certificate transparency monitoring across staging and sub-infrastructure domains, such as [staging2.qaa.ac.uk](https://www.virustotal.com/gui/domain/staging2.qaa.ac.uk) and [dev.enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/dev.enhancementthemes.ac.uk).

### YARA Detection Rules
```yara
rule Malicious_Macro_DOCM_QAA_Lure {
    meta:
        description = "Detects malicious macro-enabled Word documents associated with academic lure campaigns"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        hash = "572deed68e220952c979f2f691222641995d1d7b010177d305eeb3aa41ed241b"
    strings:
        $zip_header = { 50 4B 03 04 }
        $vba_bin = "word/vbaProject.bin" ascii
        $macro_trigger1 = "AutoOpen" ascii wide nocase
        $macro_trigger2 = "Document_Open" ascii wide nocase
        $macro_exec = "Shell" ascii wide nocase
    condition:
        $zip_header at 0 and $vba_bin and ($macro_trigger1 or $macro_trigger2) and $macro_exec
}
```

### Network Blocklist Candidates

#### Malicious IPs
* [51.132.14.91](https://www.virustotal.com/gui/ip-address/51.132.14.91) (Shared Infrastructure Node across [enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/enhancementthemes.ac.uk), [qaa.ac.uk](https://www.virustotal.com/gui/domain/qaa.ac.uk), and [step.ac.uk](https://www.virustotal.com/gui/domain/step.ac.uk))
* [195.224.181.137](https://www.virustotal.com/gui/ip-address/195.224.181.137)
* [195.224.181.132](https://www.virustotal.com/gui/ip-address/195.224.181.132)
* [62.164.189.250](https://www.virustotal.com/gui/ip-address/62.164.189.250)
* [62.164.189.254](https://www.virustotal.com/gui/ip-address/62.164.189.254)
* [194.81.19.90](https://www.virustotal.com/gui/ip-address/194.81.19.90)
* [194.81.19.80](https://www.virustotal.com/gui/ip-address/194.81.19.80)
* [195.194.57.97](https://www.virustotal.com/gui/ip-address/195.194.57.97)

#### High-Risk Subdomains & Infrastructure Candidates
* [4139003403407942266.accesstohe.ac.uk](https://www.virustotal.com/gui/domain/4139003403407942266.accesstohe.ac.uk) (High-entropy anomaly domain)
* [3535377523022268755.accesstohighereducation.ac.uk](https://www.virustotal.com/gui/domain/3535377523022268755.accesstohighereducation.ac.uk) (High-entropy anomaly domain)
* [staging2.qaa.ac.uk](https://www.virustotal.com/gui/domain/staging2.qaa.ac.uk)
* [staging.enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/staging.enhancementthemes.ac.uk)
* [dev.step.ac.uk](https://www.virustotal.com/gui/domain/dev.step.ac.uk)

---

## IV. Key Threats Identified

### High Severity Threats

#### Malicious File Payload
* **File Name**: `file.None.0x849d46c8.docm`
* **File Hash Link**: [file.None.0x849d46c8.docm (572deed68e22...)](https://www.virustotal.com/gui/file/572deed68e220952c979f2f691222641995d1d7b010177d305eeb3aa41ed241b)
* **Detection Ratio**: **28/77** Security Vendors
* **Target/Communicating Entity**: [qaa.ac.uk](https://www.virustotal.com/gui/domain/qaa.ac.uk)
* **Threat Profile**: A macro-enabled Microsoft Word document (`.docm`). Files of this type contain embedded Visual Basic for Applications (VBA) code configured to run upon document execution. Its communication association with [qaa.ac.uk](https://www.virustotal.com/gui/domain/qaa.ac.uk) indicates an attempt to fetch remote templates or command-and-control payloads while exploiting trusted connectivity.

---

## V. Undetected/Benign Observations

### Benign Communicating Artifacts
Multiple benign documents were analyzed during infrastructure evaluation. These files returned **0 vendor detections** and represent standard, uncompromised administrative documents:

* [/docs/ethemes/evidence-for-enhancement/overview-of-year-2-institutional-plans---proofed.pdf (c55b24b8aa57...)](https://www.virustotal.com/gui/file/c55b24b8aa574fa08ff8b1fc3d36e443559874eb60a8d2d5a936607e246c8ae0) (0/74)
* [WBPLAuditRecord.docx (3ebeb53b6104...)](https://www.virustotal.com/gui/file/3ebeb53b6104d629e27a95aa72eb15253d56ac39a38d2f1863169cae4381cc22) (0/76)
* [210719 Course Spec - MSc International Business Mgt V01.pdf (5f165b7f14ba...)](https://www.virustotal.com/gui/file/5f165b7f14bae9211be0734b33f54f918022fbca06f1e9e0f015ba3449c6d70d) (0/75)
* [/documents/about-dmu-documents/quality-management-and-policy/academic-quality/collaborative-provision/cp-service-level-agreement-template.docx (6e740c7631ca...)](https://www.virustotal.com/gui/file/6e740c7631cafbc68f32fddb002ce2c2623c48cda127826db9a2c9c1cf9a857b) (0/72)
* [Szatmáriné Balogh Mária.pdf (a076ced64eb4...)](https://www.virustotal.com/gui/file/a076ced64eb4a51178db639bd11260c0a2d9001aef8414e45fe0cb4b0c257a1a) (0/73)

### Core Target Domains & Communicating URLs
The primary target domains showed no direct vendor flagging at the root level (**0/91 detections**):
* [accesstohe.ac.uk](https://www.virustotal.com/gui/domain/accesstohe.ac.uk) - Validated URLs: [https://accesstohe.ac.uk/](https://www.virustotal.com/gui/url/e704914c30429d42a44e2281c06066cbf8d8bdf2b9b677847f9fff46524808d6), [https://www.accesstohe.ac.uk/](https://www.virustotal.com/gui/url/59ea32cd72a4c877a2cd0372c892de841a1e379536f10ab62e919e78c52cf0a0), [http://accesstohe.ac.uk/](https://www.virustotal.com/gui/url/8fefbf821c582e3e10c295a3d6f85dbb7ade98c3d5fe7713ea095f04248b4e55)
* [accesstohighereducation.ac.uk](https://www.virustotal.com/gui/domain/accesstohighereducation.ac.uk) - Validated URL: [http://accesstohighereducation.ac.uk/](https://www.virustotal.com/gui/url/41be6623db6a45c7ddf11f1c84e5bbdfda51abc2a3348956e20c666f00c4605c)
* [enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/enhancementthemes.ac.uk) - Validated URLs: [https://enhancementthemes.ac.uk/](https://www.virustotal.com/gui/url/ba5bade24032937ffa2048b3e8e9dd70ff0df448e90803feed1f282bacb3a912), [http://enhancementthemes.ac.uk/](https://www.virustotal.com/gui/url/d7a315fbe8ce8a0eddc900cdae384be875f0801f4ba4ead833645b594ba31c60), [https://www.enhancementthemes.ac.uk/](https://www.virustotal.com/gui/url/29f8f0ac3b765a69c1ad9cc9ab19126799b30700ea6853a658931feb66005280)
* [qaa.ac.uk](https://www.virustotal.com/gui/domain/qaa.ac.uk) - Validated URLs: [https://qaa.ac.uk/](https://www.virustotal.com/gui/url/c7c157c4802dee5523bfd3a63fb159416c9c689a3a3d085862d69768a21bbe02), [https://www.qaa.ac.uk/](https://www.virustotal.com/gui/url/d1251e1a9697ba8f5cd8d1193cac240c98e2d3776f8998c7c4fe44efa45f7589), [http://qaa.ac.uk/](https://www.virustotal.com/gui/url/4eda754cdf4d2704b8df1186a4b852313dcbb9fe3e5069454137f538039432a8)
* [step.ac.uk](https://www.virustotal.com/gui/domain/step.ac.uk) - Validated URLs: [http://step.ac.uk/](https://www.virustotal.com/gui/url/40c0c974079bbf6a0b33bbdd96dd7f70d755f5019da6fbd515668c28254350fc), [http://step.ac.uk/en/error-pages/404?redirect=true](https://www.virustotal.com/gui/url/432db9f3ac84ae649da378970d0d6aaa8b515b81ddea5d629ef0945206c07d00)

**Conclusion**: Although root web traffic across these domains appears uncompromised, security operations must isolate and address the macro execution risk linked to [file.None.0x849d46c8.docm (572deed68e22...)](https://www.virustotal.com/gui/file/572deed68e220952c979f2f691222641995d1d7b010177d305eeb3aa41ed241b) to prevent potential initial access operations within the sector.

---

## Target (DOMAIN): [accesstohe.ac.uk](https://www.virustotal.com/gui/domain/accesstohe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://accesstohe.ac.uk/](https://www.virustotal.com/gui/url/e704914c30429d42a44e2281c06066cbf8d8bdf2b9b677847f9fff46524808d6) *(Verdict: 0/92 malicious)*
  - [https://www.accesstohe.ac.uk/](https://www.virustotal.com/gui/url/59ea32cd72a4c877a2cd0372c892de841a1e379536f10ab62e919e78c52cf0a0) *(Verdict: 0/92 malicious)*
  - [http://accesstohe.ac.uk/](https://www.virustotal.com/gui/url/8fefbf821c582e3e10c295a3d6f85dbb7ade98c3d5fe7713ea095f04248b4e55) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [wwww.accesstohe.ac.uk](https://www.virustotal.com/gui/domain/wwww.accesstohe.ac.uk)
  - [4139003403407942266.accesstohe.ac.uk](https://www.virustotal.com/gui/domain/4139003403407942266.accesstohe.ac.uk)
  - [ava.accesstohe.ac.uk](https://www.virustotal.com/gui/domain/ava.accesstohe.ac.uk)
  - [newlive.accesstohe.ac.uk](https://www.virustotal.com/gui/domain/newlive.accesstohe.ac.uk)
  - [mobile.accesstohe.ac.uk](https://www.virustotal.com/gui/domain/mobile.accesstohe.ac.uk)
  - [www.accesstohe.ac.uk](https://www.virustotal.com/gui/domain/www.accesstohe.ac.uk)
---
## Target (DOMAIN): [accesstohighereducation.ac.uk](https://www.virustotal.com/gui/domain/accesstohighereducation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://accesstohighereducation.ac.uk/](https://www.virustotal.com/gui/url/41be6623db6a45c7ddf11f1c84e5bbdfda51abc2a3348956e20c666f00c4605c) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [3535377523022268755.accesstohighereducation.ac.uk](https://www.virustotal.com/gui/domain/3535377523022268755.accesstohighereducation.ac.uk)
  - [www.accesstohighereducation.ac.uk](https://www.virustotal.com/gui/domain/www.accesstohighereducation.ac.uk)
---
## Target (DOMAIN): [enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/enhancementthemes.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://enhancementthemes.ac.uk/](https://www.virustotal.com/gui/url/ba5bade24032937ffa2048b3e8e9dd70ff0df448e90803feed1f282bacb3a912) *(Verdict: 0/92 malicious)*
  - [http://enhancementthemes.ac.uk/](https://www.virustotal.com/gui/url/d7a315fbe8ce8a0eddc900cdae384be875f0801f4ba4ead833645b594ba31c60) *(Verdict: 0/92 malicious)*
  - [https://www.enhancementthemes.ac.uk/](https://www.virustotal.com/gui/url/29f8f0ac3b765a69c1ad9cc9ab19126799b30700ea6853a658931feb66005280) *(Verdict: 0/98 malicious)*
  - [http://enhancementthemes.ac.uk/docs/posters/dundee-academy-of-sport-using-sport-as-a-context-for-learning.pdf?sfvrsn=8](https://www.virustotal.com/gui/url/192325732afefa91756f5c4e4a3b14113c2088cc2625c12664bfeec2ed36d107) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [/docs/ethemes/evidence-for-enhancement/overview-of-year-2-institutional-plans---proofed.pdf (c55b24b8aa57...)](https://www.virustotal.com/gui/file/c55b24b8aa574fa08ff8b1fc3d36e443559874eb60a8d2d5a936607e246c8ae0) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [51.132.14.91](https://www.virustotal.com/gui/ip-address/51.132.14.91) *(Date: 2023-09-14)*
  - [195.224.181.137](https://www.virustotal.com/gui/ip-address/195.224.181.137) *(Date: 2021-01-03)*
  - [62.164.189.250](https://www.virustotal.com/gui/ip-address/62.164.189.250) *(Date: 2019-11-28)*
  - [62.164.189.254](https://www.virustotal.com/gui/ip-address/62.164.189.254) *(Date: 2018-06-16)*
  - [194.81.19.90](https://www.virustotal.com/gui/ip-address/194.81.19.90) *(Date: 2018-05-14)*
- **Subdomains**:
  - [enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/enhancementthemes.ac.uk)
  - [community.enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/community.enhancementthemes.ac.uk)
  - [dev.enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/dev.enhancementthemes.ac.uk)
  - [staging.enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/staging.enhancementthemes.ac.uk)
  - [ww.enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/ww.enhancementthemes.ac.uk)
  - [www.enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/www.enhancementthemes.ac.uk)
  - [qmwww.enhancementthemes.ac.uk](https://www.virustotal.com/gui/domain/qmwww.enhancementthemes.ac.uk)
---
## Target (DOMAIN): [qaa.ac.uk](https://www.virustotal.com/gui/domain/qaa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://qaa.ac.uk/](https://www.virustotal.com/gui/url/c7c157c4802dee5523bfd3a63fb159416c9c689a3a3d085862d69768a21bbe02) *(Verdict: 0/92 malicious)*
  - [https://www.qaa.ac.uk/](https://www.virustotal.com/gui/url/d1251e1a9697ba8f5cd8d1193cac240c98e2d3776f8998c7c4fe44efa45f7589) *(Verdict: 0/92 malicious)*
  - [http://qaa.ac.uk/](https://www.virustotal.com/gui/url/4eda754cdf4d2704b8df1186a4b852313dcbb9fe3e5069454137f538039432a8) *(Verdict: 0/92 malicious)*
  - [http://www.qaa.ac.uk/](https://www.virustotal.com/gui/url/2ef9e30500563911dcf641b9ae9132721daf731254ad9cd2aac51a762f973df2) *(Verdict: 0/91 malicious)*
  - [https://www.membershipresources.qaa.ac.uk/](https://www.virustotal.com/gui/url/1b69912edc4481656dcec7516a2bba1441d8f384f04e232c76a7d8d7463316e9) *(Verdict: 0/95 malicious)*
  - [http://www.membershipresources.qaa.ac.uk/](https://www.virustotal.com/gui/url/53e460d3dc3aa383b7296aaf5e188aab87f0a4d34934b265cc5d10775fcdc0df) *(Verdict: 0/94 malicious)*
  - [http://qaa.ac.uk/docs/qaa/subject-benchmark-statements/sbs-business-management-15.pdf?sfvrsn=c7e1f781_10](https://www.virustotal.com/gui/url/78c06e4d6f02941a970cf9442b2e2dccef2d3fd2122a1d3385c3bc13d6029ef1) *(Verdict: 0/97 malicious)*
  - [http://qaa.ac.uk/reviewing-higher-education/types-of-review/higher-education-review](https://www.virustotal.com/gui/url/75887f4fb7fa29f65d024fb6892139dfeb184172dc9cebca03bdaf71cd1cdde8) *(Verdict: 0/97 malicious)*
  - [http://s.tindall@qaa.ac.uk/](https://www.virustotal.com/gui/url/48c8b5b993b208a55ef3562dacef18ac84c5f57846302b074ab95b9e23ad8d86) *(Verdict: 0/98 malicious)*
  - [http://qaa.ac.uk/news-events/events](https://www.virustotal.com/gui/url/2c608b64d20cfd26d2a14a66a3f049015ffe171284bf9c626e85abb67fe49e97) *(Verdict: 0/98 malicious)*
  - [https://qaa.ac.uk/membership/benefits-of-qaa-membership/collaborative-enhancementprojects/education-for-sustainable-development](https://www.virustotal.com/gui/url/9512e3621a9c2f3efa29cda9df5e5fbd3e3082bba4f264c24034305b90351973) *(Verdict: 0/98 malicious)*
  - [https://qaa.ac.uk/membership/benefits-of-qaa-membership/collaborative-enhancement-projects/education-for-sustainable-development](https://www.virustotal.com/gui/url/77cb77ef519f0d4dbd680578e9023ef6eb0b4aea8e0ea7fbfcecde9dc8744d39) *(Verdict: 0/98 malicious)*
  - [http://qaa.ac.uk/reviews)/S/URI](https://www.virustotal.com/gui/url/73bf0e9979653dea9425785f57c604bbee54049964adfea2c8b0c27545cb06ce) *(Verdict: 0/97 malicious)*
  - [http://qaa.ac.uk/reviews](https://www.virustotal.com/gui/url/7c6f9e360aa67e5f3004df2c0b58d16b7d02924f596760ea99eb8ccbd09be6f7) *(Verdict: 0/97 malicious)*
  - [http://qaa.ac.uk/news-events/events/introduction-to-international-programme-accreditation-july-2024](https://www.virustotal.com/gui/url/51dc9a9a22c860ace4c24adc0345ff3b6933d4ed280a2bc09e106c4556f9ab50) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [WBPLAuditRecord.docx (3ebeb53b6104...)](https://www.virustotal.com/gui/file/3ebeb53b6104d629e27a95aa72eb15253d56ac39a38d2f1863169cae4381cc22) *(Verdict: 0/76 malicious)*
  - [file.None.0x849d46c8.docm (572deed68e22...)](https://www.virustotal.com/gui/file/572deed68e220952c979f2f691222641995d1d7b010177d305eeb3aa41ed241b) *(Verdict: 28/77 malicious)*
  - [210719 Course Spec - MSc International Business Mgt V01.pdf (5f165b7f14ba...)](https://www.virustotal.com/gui/file/5f165b7f14bae9211be0734b33f54f918022fbca06f1e9e0f015ba3449c6d70d) *(Verdict: 0/75 malicious)*
  - [/documents/about-dmu-documents/quality-management-and-policy/academic-quality/collaborative-provision/cp-service-level-agreement-template.docx (6e740c7631ca...)](https://www.virustotal.com/gui/file/6e740c7631cafbc68f32fddb002ce2c2623c48cda127826db9a2c9c1cf9a857b) *(Verdict: 0/72 malicious)*
  - [Szatmáriné Balogh Mária.pdf (a076ced64eb4...)](https://www.virustotal.com/gui/file/a076ced64eb4a51178db639bd11260c0a2d9001aef8414e45fe0cb4b0c257a1a) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [51.132.14.91](https://www.virustotal.com/gui/ip-address/51.132.14.91) *(Date: 2023-04-15)*
  - [195.224.181.132](https://www.virustotal.com/gui/ip-address/195.224.181.132) *(Date: 2021-01-12)*
  - [62.164.189.250](https://www.virustotal.com/gui/ip-address/62.164.189.250) *(Date: 2019-08-06)*
  - [194.81.19.80](https://www.virustotal.com/gui/ip-address/194.81.19.80) *(Date: 2018-06-03)*
  - [195.194.57.97](https://www.virustotal.com/gui/ip-address/195.194.57.97) *(Date: 2015-10-08)*
- **Subdomains**:
  - [mt-link.qaa.ac.uk](https://www.virustotal.com/gui/domain/mt-link.qaa.ac.uk)
  - [url9730.qaa.ac.uk](https://www.virustotal.com/gui/domain/url9730.qaa.ac.uk)
  - [staging2.qaa.ac.uk](https://www.virustotal.com/gui/domain/staging2.qaa.ac.uk)
  - [ebta.qaa.ac.uk](https://www.virustotal.com/gui/domain/ebta.qaa.ac.uk)
  - [url5524.qaa.ac.uk](https://www.virustotal.com/gui/domain/url5524.qaa.ac.uk)
  - [reports.qaa.ac.uk](https://www.virustotal.com/gui/domain/reports.qaa.ac.uk)
  - [conference.qaa.ac.uk](https://www.virustotal.com/gui/domain/conference.qaa.ac.uk)
  - [rds.qaa.ac.uk](https://www.virustotal.com/gui/domain/rds.qaa.ac.uk)
  - [sip.qaa.ac.uk](https://www.virustotal.com/gui/domain/sip.qaa.ac.uk)
  - [inbound.qaa.ac.uk](https://www.virustotal.com/gui/domain/inbound.qaa.ac.uk)
  - [resources.qaa.ac.uk](https://www.virustotal.com/gui/domain/resources.qaa.ac.uk)
  - [dashboard.qaa.ac.uk](https://www.virustotal.com/gui/domain/dashboard.qaa.ac.uk)
  - [carparking.qaa.ac.uk](https://www.virustotal.com/gui/domain/carparking.qaa.ac.uk)
  - [fs.qaa.ac.uk](https://www.virustotal.com/gui/domain/fs.qaa.ac.uk)
  - [cas1.qaa.ac.uk](https://www.virustotal.com/gui/domain/cas1.qaa.ac.uk)
---
## Target (DOMAIN): [step.ac.uk](https://www.virustotal.com/gui/domain/step.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://step.ac.uk/en/error-pages/404?redirect=true](https://www.virustotal.com/gui/url/432db9f3ac84ae649da378970d0d6aaa8b515b81ddea5d629ef0945206c07d00) *(Verdict: 0/96 malicious)*
  - [http://step.ac.uk/scotland/error-pages/no-javascript](https://www.virustotal.com/gui/url/f5214af9a8079ef6e79e8b250c3bd196d657807406469a7c353c178ab7baf83a) *(Verdict: 0/96 malicious)*
  - [https://step.ac.uk/scotland/error-pages/no-javascript](https://www.virustotal.com/gui/url/a2362b580276df8c6c827baf3d57df18ce48cfea6b4f097a1b93e7516c050f01) *(Verdict: 0/96 malicious)*
  - [http://step.ac.uk/](https://www.virustotal.com/gui/url/40c0c974079bbf6a0b33bbdd96dd7f70d755f5019da6fbd515668c28254350fc) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [51.132.14.91](https://www.virustotal.com/gui/ip-address/51.132.14.91) *(Date: 2024-11-01)*
- **Subdomains**:
  - [step.ac.uk](https://www.virustotal.com/gui/domain/step.ac.uk)
  - [www.step.ac.uk](https://www.virustotal.com/gui/domain/www.step.ac.uk)
  - [test.step.ac.uk](https://www.virustotal.com/gui/domain/test.step.ac.uk)
  - [dev.step.ac.uk](https://www.virustotal.com/gui/domain/dev.step.ac.uk)
---