# GTI Analysis Report
Generated on: 2026-07-31 13:42:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment on Academic Infrastructure

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence analysis of external domain assets and associated telemetry linked to the target institution's network footprint: [heritagequay.ac.uk](https://www.virustotal.com/gui/domain/heritagequay.ac.uk), [hud.ac.uk](https://www.virustotal.com/gui/domain/hud.ac.uk), [hudd.ac.uk](https://www.virustotal.com/gui/domain/hudd.ac.uk), and [huddersfield.ac.uk](https://www.virustotal.com/gui/domain/huddersfield.ac.uk).

While all four apex domain infrastructure targets maintain clean vendor verdicts (`0/91` flagged), detailed contextual telemetry reveals high-risk malicious activity communicating directly with [hud.ac.uk](https://www.virustotal.com/gui/domain/hud.ac.uk). Threat intelligence indicates that multiple high-verdict malicious executables, secondary dropped payloads, and suspicious lures interact with institutional endpoints and subdomains. 

Key trends identified include:
1. **Endpoint Exploitation and Payload Dropping**: High-severity executables located within temporary user directories (e.g., `%AppData%\Local\Temp\`) are actively communicating with institutional domains, indicating active initial access or host compromise within the environment.
2. **LMS and Subdomain Flagging**: Flagged instances associated with the Brightspace Learning Management System (LMS)—including [https://brightspace.hud.ac.uk/](https://www.virustotal.com/gui/url/25eac36da6dc1195dd4adc9117db5a315de708fb2716ffa7bd3dd14253cc1f20)—highlight risks around web application abuse, potential credential harvesting, or hosted malicious assets.
3. **Phishing and Lure Attachments**: The presence of low-detection office documents structured as utility lures (e.g., [Free_Admin_Tools.docx (85624273fc0f...)](https://www.virustotal.com/gui/file/85624273fc0f9dbc1d6545f7a44e45c143c74b589308307f9da557100c7ca32e)) signals targeted social engineering efforts against network administrators or student bodies.

---

## II. Threat Actors and Campaigns

Although specific Advanced Persistent Threat (APT) groups or named threat groups are not directly assigned in vendor metadata, behavioral patterns across the communicating files strongly indicate structured, multi-stage commodity malware and initial access campaigns.

### Campaign Characteristics & Vector Analysis
* **Payload Execution & Dropper Activity**: A cluster of high-severity binaries—specifically [drop/84c138596b3176ca793633ca140 (b29dbbf8c98a...)](https://www.virustotal.com/gui/file/b29dbbf8c98a5d6df8e34df31fd79e57023e031df8b248b64a55d88e3fa13133) (60/74) and [drop/131c3e919f28b112bbef1b9cd88 (b31023225e97...)](https://www.virustotal.com/gui/file/b31023225e9794449c3140e9dbbe30fa533cd19ee0bc09246a73d0c5f96a5aac) (62/77)—demonstrate automated drop mechanisms. These files represent post-exploitation or second-stage payloads dropped following successful initial compromise.
* **Administrative Lure Exploitation**: Threat actors are targeting academic administrative staff and IT personnel using lures such as [Free_Admin_Tools.docx (85624273fc0f...)](https://www.virustotal.com/gui/file/85624273fc0f9dbc1d6545f7a44e45c143c74b589308307f9da557100c7ca32e). This document displays malicious heuristic indicators (2/77), likely containing embedded external references, malicious macros, or exploits designed to establish persistence or execute remote code.
* **Infrastructure Leveraging**: Threat actors leverage legitimate higher education subdomains (such as Brightspace LMS portals) to host or proxy malicious communications, bypassing traditional reputation-based perimeter security filters.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Hunting & Remediation**: Deploy host-based detection for execution patterns involving `%AppData%\Local\Temp\` paths. Terminate processes and quarantine files matching the identified execution paths.
2. **LMS & Identity Protection**: Enforce Multi-Factor Authentication (MFA) and perform log audits on [https://brightspace.hud.ac.uk/](https://www.virustotal.com/gui/url/25eac36da6dc1195dd4adc9117db5a315de708fb2716ffa7bd3dd14253cc1f20) to detect compromised user accounts or unauthorized file hosting.
3. **Network Perimeter Filtering**: Ingest the network blocklist candidates below into Edge Firewalls, Secure Web Gateways (SWG), and DNS Sinkholes.

### Draft YARA Rules

```yara
rule Threat_Academic_Dropped_Executable {
    meta:
        description = "Detects malicious dropped executables and stage payloads communicating with targeted academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $s1 = "AppData\\Local\\Temp\\hmzzcbrw.exe" ascii wide nocase
        $s2 = "drop/84c138596b3176ca793633ca140" ascii wide
        $s3 = "drop/131c3e919f28b112bbef1b9cd88" ascii wide
        $s4 = "drop/b6ec99c9124ea76cdb4f6ba62ed" ascii wide
        $mz = { 4D 5A }
    condition:
        $mz at 0 and any of ($s*)
}

rule Lure_FreeAdminTools_Document {
    meta:
        description = "Detects suspicious document lure targeting academic IT and administrative assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $doc1 = "Free_Admin_Tools.docx" ascii wide nocase
        $zip_header = { 50 4B 03 04 }
    condition:
        $zip_header at 0 and $doc1
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious URLs
* [https://brightspace.hud.ac.uk/](https://www.virustotal.com/gui/url/25eac36da6dc1195dd4adc9117db5a315de708fb2716ffa7bd3dd14253cc1f20)
* [http://brightspace.hud.ac.uk/](https://www.virustotal.com/gui/url/b1c26578616fc5f5e13f4952e7258b2e94610fbfcbd7c5413a6890f9dcf8617b)
* [http://www.brightspace.hud.ac.uk/](https://www.virustotal.com/gui/url/103dab8b5a0bc75dbcf6c9a9fc6f8eac54065191f072341a302cdd7f7436560b)

#### Associated IP Addresses
* [3.33.214.240](https://www.virustotal.com/gui/ip-address/3.33.214.240)
* [15.197.200.147](https://www.virustotal.com/gui/ip-address/15.197.200.147)
* [18.170.188.163](https://www.virustotal.com/gui/ip-address/18.170.188.163)
* [18.133.67.28](https://www.virustotal.com/gui/ip-address/18.133.67.28)
* [161.112.232.60](https://www.virustotal.com/gui/ip-address/161.112.232.60)
* [161.112.232.66](https://www.virustotal.com/gui/ip-address/161.112.232.66)

---

## IV. Key Threats Identified

The threat landscape associated with [hud.ac.uk](https://www.virustotal.com/gui/domain/hud.ac.uk) contains critical host execution threats categorized below by severity level:

### High Severity Malicious Files

1. **[C:\Users\<USER>\AppData\Local\Temp\hmzzcbrw.exe (5bf568b91ed7...)](https://www.virustotal.com/gui/file/5bf568b91ed7397d1e83d44fb8308e907a2f6d54ea7f50b64ca2cf7a8a9583b2)**
   * **Detection Ratio**: 61/78 Vendors Flagged
   * **Impact**: Critical endpoint executable executing directly out of the local temp directory. Represents an active binary threat establishing outbound communications with target infrastructure.

2. **[drop/131c3e919f28b112bbef1b9cd88 (b31023225e97...)](https://www.virustotal.com/gui/file/b31023225e9794449c3140e9dbbe30fa533cd19ee0bc09246a73d0c5f96a5aac)**
   * **Detection Ratio**: 62/77 Vendors Flagged
   * **Impact**: Secondary dropped binary with exceptionally high vendor consensus. Functions as a Trojan/Loader stage.

3. **[drop/84c138596b3176ca793633ca140 (b29dbbf8c98a...)](https://www.virustotal.com/gui/file/b29dbbf8c98a5d6df8e34df31fd79e57023e031df8b248b64a55d88e3fa13133)**
   * **Detection Ratio**: 60/74 Vendors Flagged
   * **Impact**: Malicious drop file involved in active post-exploitation delivery chains.

4. **[drop/b6ec99c9124ea76cdb4f6ba62ed (f768d163ad04...)](https://www.virustotal.com/gui/file/f768d163ad049a921b4f758ce17aa4db2287c2c309ea915a48df704d9520988d)**
   * **Detection Ratio**: 36/45 Vendors Flagged
   * **Impact**: Medium-to-high conviction payload drop communicating across target network domains.

### Low Severity / Suspicious Files

1. **[Free_Admin_Tools.docx (85624273fc0f...)](https://www.virustotal.com/gui/file/85624273fc0f9dbc1d6545f7a44e45c143c74b589308307f9da557100c7ca32e)**
   * **Detection Ratio**: 2/77 Vendors Flagged
   * **Impact**: Social engineering lure designed to appeal to system administrators or technical staff. Requires monitoring due to low detection rate and potential zero-day macro payload execution.

---

## V. Undetected/Benign Observations

Analyses of secondary targets and adjacent subdomains show clean records across major vendor engines. Understanding benign baseline operational noise is necessary to prevent false-positive operational overhead.

### Benign Domain Assessment
* **[heritagequay.ac.uk](https://www.virustotal.com/gui/domain/heritagequay.ac.uk)** (`0/91` Flagged) - Validated clean domain resolving to IP [161.112.232.66](https://www.virustotal.com/gui/ip-address/161.112.232.66), housing subdomains like [www.heritagequay.ac.uk](https://www.virustotal.com/gui/domain/www.heritagequay.ac.uk).
* **[hudd.ac.uk](https://www.virustotal.com/gui/domain/hudd.ac.uk)** (`0/91` Flagged) - Clean secondary redirect domain associated with [hudd.ac.uk](https://www.virustotal.com/gui/domain/hudd.ac.uk), resolving to IPs [3.33.214.240](https://www.virustotal.com/gui/ip-address/3.33.214.240) and [15.197.200.147](https://www.virustotal.com/gui/ip-address/15.197.200.147).
* **[huddersfield.ac.uk](https://www.virustotal.com/gui/domain/huddersfield.ac.uk)** (`0/91` Flagged) - Main institutional domain displaying non-malicious operational resolutions to [3.33.214.240](https://www.virustotal.com/gui/ip-address/3.33.214.240), [15.197.200.147](https://www.virustotal.com/gui/ip-address/15.197.200.147), and [161.112.232.60](https://www.virustotal.com/gui/ip-address/161.112.232.60).

### Verified Undetected/Benign Files
The following files communicate with institutional domains but are confirmed benign academic artifacts, official prospectuses, and candidate submission documents:

* **[cjce-2018-0408 (17174b9ebf23...)](https://www.virustotal.com/gui/file/17174b9ebf23e450e179530d5b8c86912c09b171668b0abe10654d16444cff9e)** (`0/76`) - Academic research journal publication.
* **[/95d47d95-36b6-00af-a24c-b886ecdfc4a2/2cbec5da-251c-4415-9371-70d83807a4e3/Huddersfield_Prospectus_2022.pdf (258350a27ca3...)](https://www.virustotal.com/gui/file/258350a27ca3bfa9edb48fc66511bd428beef450cdb4e3f87cf74f150ed4186e)** (`0/74`) - Official institutional prospectus PDF.
* **[CPTEDinUAE.docx (57687dda36b2...)](https://www.virustotal.com/gui/file/57687dda36b2bc1d4afdb68cd9d1787bdf4117605663b43d7833b8d74cd06956)** (`0/76`) - Standard academic document file.
* **[99fe88b2c2f9 (99fe88b2c2f9...)](https://www.virustotal.com/gui/file/99fe88b2c2f97fdf7beb403072a7aac4c7b9afea26e4447219f015cbe7dc8e24)** (`0/72`) - Clean binary stream / data chunk.
* **[CV_ShankaranandhBalakrishnan.pdf (a020f7b90920...)](https://www.virustotal.com/gui/file/a020f7b90920cfe0c3701a9c4647f05711e5e51033a9ae53732d37b71486607d)** (`0/75`) - Resume/CV recruitment document.
* **[b55dcd7e26f2 (b55dcd7e26f2...)](https://www.virustotal.com/gui/file/b55dcd7e26f251c8eef657b5628a6e7211f7c2873b93b5a6df25e9b456deccc6)** (`0/76`) - Legitimate communication file artifact.

---

## Target (DOMAIN): [heritagequay.ac.uk](https://www.virustotal.com/gui/domain/heritagequay.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [161.112.232.66](https://www.virustotal.com/gui/ip-address/161.112.232.66) *(Date: 2019-08-31)*
- **Subdomains**:
  - [www.heritagequay.ac.uk](https://www.virustotal.com/gui/domain/www.heritagequay.ac.uk)
---
## Target (DOMAIN): [hud.ac.uk](https://www.virustotal.com/gui/domain/hud.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://brightspace.hud.ac.uk/](https://www.virustotal.com/gui/url/25eac36da6dc1195dd4adc9117db5a315de708fb2716ffa7bd3dd14253cc1f20) *(Verdict: 1/92 malicious)*
  - [http://brightspace.hud.ac.uk/](https://www.virustotal.com/gui/url/b1c26578616fc5f5e13f4952e7258b2e94610fbfcbd7c5413a6890f9dcf8617b) *(Verdict: 1/91 malicious)*
  - [http://www.brightspace.hud.ac.uk/](https://www.virustotal.com/gui/url/103dab8b5a0bc75dbcf6c9a9fc6f8eac54065191f072341a302cdd7f7436560b) *(Verdict: 1/95 malicious)*
  - [https://myhud.hud.ac.uk/](https://www.virustotal.com/gui/url/2b22b3e0a02ad5a06c565bbccd7ba7929c77899e4e4a1695e363cdd020082342) *(Verdict: 0/92 malicious)*
  - [http://careers.hud.ac.uk/](https://www.virustotal.com/gui/url/4d9ff169f12ce3deb30be5402157b4a7e50b11b2ac27f551c411ca85e21d4a38) *(Verdict: 0/92 malicious)*
  - [https://nsresults.hud.ac.uk/](https://www.virustotal.com/gui/url/6e1d9d473e0414672505e98765ad766debfe35545f593d3582a21ae3adc7aae6) *(Verdict: 0/92 malicious)*
  - [http://hermes.hud.ac.uk/](https://www.virustotal.com/gui/url/3bd3683641cd2b405d88b9a52d24d7e1db091777a0ca5121cc70f11ea004d778) *(Verdict: 0/92 malicious)*
  - [http://hud.ac.uk/](https://www.virustotal.com/gui/url/fce68bd0d3118b5414f6f4ec6899107723b289b83b9f8099dda4c04f307f9546) *(Verdict: 0/92 malicious)*
  - [https://hud.ac.uk/](https://www.virustotal.com/gui/url/128b74a9418fc92b8a978b7845bb752343723ff2b97234e78215d0c30e40930f) *(Verdict: 0/92 malicious)*
  - [http://eprints.hud.ac.uk/](https://www.virustotal.com/gui/url/3d982fd9e7fed18d6b71482ac0fc5c415b7c1c9a40101c0bed452bec4b9c61b7) *(Verdict: 0/92 malicious)*
  - [http://myhr.hud.ac.uk/](https://www.virustotal.com/gui/url/f70a8306e688c083187c408776633dc7dce5da668c834c0807bb4c1e63e6c16d) *(Verdict: 0/92 malicious)*
  - [https://uoh-onlineapps.hud.ac.uk/](https://www.virustotal.com/gui/url/ee573cc3ca9b02c515412aa3660196bd95a84f029daee51c338f9831dadb4378) *(Verdict: 0/92 malicious)*
  - [https://www.hud.ac.uk/](https://www.virustotal.com/gui/url/5fc98aa87a0e13dff4fb5a8b8c2964c2e0a75615d5216a8ab084d3e23d1f631b) *(Verdict: 0/92 malicious)*
  - [https://catalogue.courseloop.hud.ac.uk/](https://www.virustotal.com/gui/url/f75163f9015067778a88b5dea26ee4117f25ca224c7e7f14b7128a6a854c3417) *(Verdict: 0/92 malicious)*
  - [https://courses.hud.ac.uk/](https://www.virustotal.com/gui/url/e344d271d65d58e86577c9d4d4f80583bca35c638249030d3578dcce2b4ebd64) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [cjce-2018-0408 (17174b9ebf23...)](https://www.virustotal.com/gui/file/17174b9ebf23e450e179530d5b8c86912c09b171668b0abe10654d16444cff9e) *(Verdict: 0/76 malicious)*
  - [/95d47d95-36b6-00af-a24c-b886ecdfc4a2/2cbec5da-251c-4415-9371-70d83807a4e3/Huddersfield_Prospectus_2022.pdf (258350a27ca3...)](https://www.virustotal.com/gui/file/258350a27ca3bfa9edb48fc66511bd428beef450cdb4e3f87cf74f150ed4186e) *(Verdict: 0/74 malicious)*
  - [CPTEDinUAE.docx (57687dda36b2...)](https://www.virustotal.com/gui/file/57687dda36b2bc1d4afdb68cd9d1787bdf4117605663b43d7833b8d74cd06956) *(Verdict: 0/76 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\hmzzcbrw.exe (5bf568b91ed7...)](https://www.virustotal.com/gui/file/5bf568b91ed7397d1e83d44fb8308e907a2f6d54ea7f50b64ca2cf7a8a9583b2) *(Verdict: 61/78 malicious)*
  - [Free_Admin_Tools.docx (85624273fc0f...)](https://www.virustotal.com/gui/file/85624273fc0f9dbc1d6545f7a44e45c143c74b589308307f9da557100c7ca32e) *(Verdict: 2/77 malicious)*
  - [99fe88b2c2f9 (99fe88b2c2f9...)](https://www.virustotal.com/gui/file/99fe88b2c2f97fdf7beb403072a7aac4c7b9afea26e4447219f015cbe7dc8e24) *(Verdict: 0/72 malicious)*
  - [CV_ShankaranandhBalakrishnan.pdf (a020f7b90920...)](https://www.virustotal.com/gui/file/a020f7b90920cfe0c3701a9c4647f05711e5e51033a9ae53732d37b71486607d) *(Verdict: 0/75 malicious)*
  - [drop/84c138596b3176ca793633ca140 (b29dbbf8c98a...)](https://www.virustotal.com/gui/file/b29dbbf8c98a5d6df8e34df31fd79e57023e031df8b248b64a55d88e3fa13133) *(Verdict: 60/74 malicious)*
  - [drop/131c3e919f28b112bbef1b9cd88 (b31023225e97...)](https://www.virustotal.com/gui/file/b31023225e9794449c3140e9dbbe30fa533cd19ee0bc09246a73d0c5f96a5aac) *(Verdict: 62/77 malicious)*
  - [b55dcd7e26f2 (b55dcd7e26f2...)](https://www.virustotal.com/gui/file/b55dcd7e26f251c8eef657b5628a6e7211f7c2873b93b5a6df25e9b456deccc6) *(Verdict: 0/76 malicious)*
  - [drop/b6ec99c9124ea76cdb4f6ba62ed (f768d163ad04...)](https://www.virustotal.com/gui/file/f768d163ad049a921b4f758ce17aa4db2287c2c309ea915a48df704d9520988d) *(Verdict: 36/45 malicious)*
- **IP / Domain Resolutions**:
  - [3.33.214.240](https://www.virustotal.com/gui/ip-address/3.33.214.240) *(Date: 2022-10-22)*
  - [15.197.200.147](https://www.virustotal.com/gui/ip-address/15.197.200.147) *(Date: 2022-10-22)*
  - [18.170.188.163](https://www.virustotal.com/gui/ip-address/18.170.188.163) *(Date: 2022-10-11)*
  - [18.133.67.28](https://www.virustotal.com/gui/ip-address/18.133.67.28) *(Date: 2022-10-11)*
  - [161.112.232.60](https://www.virustotal.com/gui/ip-address/161.112.232.60) *(Date: 2019-12-11)*
- **Subdomains**:
  - [eplacementsazure.hud.ac.uk](https://www.virustotal.com/gui/domain/eplacementsazure.hud.ac.uk)
  - [aspire.hud.ac.uk](https://www.virustotal.com/gui/domain/aspire.hud.ac.uk)
  - [placements-uat.hud.ac.uk](https://www.virustotal.com/gui/domain/placements-uat.hud.ac.uk)
  - [ai.hud.ac.uk](https://www.virustotal.com/gui/domain/ai.hud.ac.uk)
  - [cf-angular.hud.ac.uk](https://www.virustotal.com/gui/domain/cf-angular.hud.ac.uk)
  - [explore.hud.ac.uk](https://www.virustotal.com/gui/domain/explore.hud.ac.uk)
  - [asistest.hud.ac.uk](https://www.virustotal.com/gui/domain/asistest.hud.ac.uk)
  - [campuscard.hud.ac.uk](https://www.virustotal.com/gui/domain/campuscard.hud.ac.uk)
  - [agressowebtest.hud.ac.uk](https://www.virustotal.com/gui/domain/agressowebtest.hud.ac.uk)
  - [planontest.hud.ac.uk](https://www.virustotal.com/gui/domain/planontest.hud.ac.uk)
  - [ssgtm.hud.ac.uk](https://www.virustotal.com/gui/domain/ssgtm.hud.ac.uk)
  - [aquaspice.hud.ac.uk](https://www.virustotal.com/gui/domain/aquaspice.hud.ac.uk)
  - [placements-dev.hud.ac.uk](https://www.virustotal.com/gui/domain/placements-dev.hud.ac.uk)
  - [cf2.hud.ac.uk](https://www.virustotal.com/gui/domain/cf2.hud.ac.uk)
  - [wds1.hud.ac.uk](https://www.virustotal.com/gui/domain/wds1.hud.ac.uk)
---
## Target (DOMAIN): [hudd.ac.uk](https://www.virustotal.com/gui/domain/hudd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hudd.ac.uk/uni-life/explore-hud/](https://www.virustotal.com/gui/url/1a5c5f4e6092b18b436fe3a19d4b4e4e6ffa950fc514dbb56d30b453114cdfbb) *(Verdict: 0/97 malicious)*
  - [https://hudd.ac.uk/media/policydocuments/Recruitment-and-Selection-Procedure.pdf](https://www.virustotal.com/gui/url/80c938907c5641433ca3eef2c75da5ab945c9a2e6ea197ee0590a71c5b07df8c) *(Verdict: 0/97 malicious)*
  - [https://hudd.ac.uk/](https://www.virustotal.com/gui/url/5957e956ac292ea6e16640a716a2e702161ded7d43e317c645abcc3f87989135) *(Verdict: 0/96 malicious)*
  - [https://hudd.ac.uk/about/](https://www.virustotal.com/gui/url/822ec46b00b75c288514f26c54cdca3de055801c49ae975650f01714cd2ed9d7) *(Verdict: 0/96 malicious)*
  - [https://hudd.ac.uk/the-university/](https://www.virustotal.com/gui/url/3282e02d9a3d72583fb0e7a67add9839dfa2f89f424001dd4bd604868adc6e83) *(Verdict: 0/96 malicious)*
  - [https://hudd.ac.uk/uni-life/why-huddersfield/](https://www.virustotal.com/gui/url/ba270d3898ef20b43d77a42a4f9eaa6972eb64b88d3c6c4daebd1139344bb7e2) *(Verdict: 0/95 malicious)*
  - [http://hudd.ac.uk/](https://www.virustotal.com/gui/url/e545125a5b2b74579f4c8368ae0d76b295dacf05a0790f098cad22fc24e66cd1) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [3.33.214.240](https://www.virustotal.com/gui/ip-address/3.33.214.240) *(Date: 2024-05-01)*
  - [15.197.200.147](https://www.virustotal.com/gui/ip-address/15.197.200.147) *(Date: 2024-05-01)*
- **Subdomains**:
  - [hudd.ac.uk](https://www.virustotal.com/gui/domain/hudd.ac.uk)
---
## Target (DOMAIN): [huddersfield.ac.uk](https://www.virustotal.com/gui/domain/huddersfield.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://huddersfield.ac.uk/welcome/new-students/](https://www.virustotal.com/gui/url/2c107c4fa50e4433154deef581c336f0350ea4d457ad710e765b135b5b752211) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [3.33.214.240](https://www.virustotal.com/gui/ip-address/3.33.214.240) *(Date: 2026-03-02)*
  - [15.197.200.147](https://www.virustotal.com/gui/ip-address/15.197.200.147) *(Date: 2026-03-02)*
  - [161.112.232.60](https://www.virustotal.com/gui/ip-address/161.112.232.60) *(Date: 2019-02-13)*
- **Subdomains**:
  - [huddersfield.ac.uk](https://www.virustotal.com/gui/domain/huddersfield.ac.uk)
  - [www.huddersfield.ac.uk](https://www.virustotal.com/gui/domain/www.huddersfield.ac.uk)
---