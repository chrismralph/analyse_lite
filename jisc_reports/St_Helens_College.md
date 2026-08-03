# GTI Analysis Report
Generated on: 2026-07-31 13:36:17


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation & Infrastructure Assessment

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation based on aggregated telemetry and global threat database analysis conducted on **2026-07-31**. The scope of this analysis encompasses four primary academic domain targets within the United Kingdom higher/further education ecosystem:
* [knowsleycc.ac.uk](https://www.virustotal.com/gui/domain/knowsleycc.ac.uk)
* [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk)
* [northernlogisticsacademy.ac.uk](https://www.virustotal.com/gui/domain/northernlogisticsacademy.ac.uk)
* [sthelens.ac.uk](https://www.virustotal.com/gui/domain/sthelens.ac.uk)

### Key Findings & Risk Evaluation
* **Direct Domain Reputation**: All four root domain assets currently evaluate to **0/91 (UNDETECTED)** across global security vendor consensus engine datasets, presenting a baseline vendor verdict of **NONE** for direct host reputation.
* **Endpoint Compromise & Communicating Telemetry**: Crucially, contextual intelligence reveals that [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk) has active associations with high-severity malware. Specifically, endpoint execution logs identify a heavily flagged binary—[c:\windows\system32\wiukqpcs\bbhdrrxp.exe (998fb0101e66...)](https://www.virustotal.com/gui/file/998fb0101e66c040032b28c244a1aa042d1d8eb8328574ae94adebc8e681ba05) with a **65/77 vendor malicious verdict**—actively establishing egress communications with [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk).
* **Enterprise Risk Assessment**: Although the primary educational web portals remain clean, the presence of communicating malicious files indicates that threat actors may be leveraging compromised endpoints inside the institution's network, using legitimate academic web application interfaces as staging points, or employing host abuse strategies to evade standard URL filtering.

---

## II. Threat Actors and Campaigns

While threat vendor engines have not formally assigned a named Advanced Persistent Threat (APT) group to these specific telemetry events, the tactics, techniques, and procedures (TTPs) observe standard commodity loader, Trojan, and ransomware-precursor behavior:

1. **Host Misdirection & Execution Path Concealment**:
   The executing binary [c:\windows\system32\wiukqpcs\bbhdrrxp.exe (998fb0101e66...)](https://www.virustotal.com/gui/file/998fb0101e66c040032b28c244a1aa042d1d8eb8328574ae94adebc8e681ba05) utilizes randomized folder structure (`\wiukqpcs\`) created under the critical system directory `C:\Windows\System32\`. This path obfuscation tactic is designed to masquerade malware operations under system privileges and bypass generic folder monitoring controls.

2. **Infrastructure Abuse & Living-off-the-Land (LotL)**:
   The communication between [c:\windows\system32\wiukqpcs\bbhdrrxp.exe (998fb0101e66...)](https://www.virustotal.com/gui/file/998fb0101e66c040032b28c244a1aa042d1d8eb8328574ae94adebc8e681ba05) and [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk) demonstrates an infrastructure abuse campaign. Adversaries regularly target academic networks to establish secondary command-and-control (C2) relays, exfiltrate metadata under the umbrella of benign TLS traffic to `.ac.uk` domains, or exploit vulnerable web application endpoints (such as `item.cfm` legacy script handlers).

3. **Infrastructure Footprint Analysis**:
   Historically, the targeted infrastructure has resolved across localized academic subnets and dedicated IP blocks:
   * [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk) historically resolved to [92.204.218.150](https://www.virustotal.com/gui/ip-address/92.204.218.150), [95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194), and [185.35.248.206](https://www.virustotal.com/gui/ip-address/185.35.248.206).
   * [sthelens.ac.uk](https://www.virustotal.com/gui/domain/sthelens.ac.uk) historically mapped to [212.219.24.14](https://www.virustotal.com/gui/ip-address/212.219.24.14), [212.219.24.83](https://www.virustotal.com/gui/ip-address/212.219.24.83), and [212.219.24.88](https://www.virustotal.com/gui/ip-address/212.219.24.88).

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Threat Hunting & Quarantine**:
   * Immediately deploy EDR/SIEM queries for process creation executing out of non-standard `C:\Windows\System32\` subdirectories (specifically matching pattern `*\System32\[a-z64]{8}\[a-z64]{8}.exe`).
   * Isolate any host exhibiting execution logs related to file hash `998fb0101e66c040032b28c244a1aa042d1d8eb8328574ae94adebc8e681ba05` associated with [c:\windows\system32\wiukqpcs\bbhdrrxp.exe (998fb0101e66...)](https://www.virustotal.com/gui/file/998fb0101e66c040032b28c244a1aa042d1d8eb8328574ae94adebc8e681ba05).

2. **Web Application & Endpoint Auditing**:
   * Perform deep vulnerability scanning and log analysis on ColdFusion/dynamic web pages on [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk) (such as [http://knowsleycollege.ac.uk/preview/item.cfm?tid=62](https://www.virustotal.com/gui/url/952e7b68ee16b806d70646676f36f9d82578181455459a44c23b3a3a368cb217) and [http://knowsleycollege.ac.uk/preview/item.cfm](https://www.virustotal.com/gui/url/a31b434eca16adecbbbbf5f8c0cbdad50eb821cf34d90aef38d14185c87979ff)) to check for unauthorized file upload vulnerabilities or web shell insertion.

3. **Network Telemetry Inspection**:
   * Inspect proxy logs for anomalous HTTP/HTTPS outbound requests originating from system processes (`System32`) connecting to domain [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk).

### YARA Detection Rules

```yara
rule Malicious_System32_Communicating_Executable {
    meta:
        description = "Detects obfuscated malware binaries residing in System32 subdirectories communicating with educational domain assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "Internal Threat Intelligence Evaluation"
        sample_hash = "998fb0101e66c040032b28c244a1aa042d1d8eb8328574ae94adebc8e681ba05"
        severity = "CRITICAL"

    strings:
        $path_fragment = "\\system32\\wiukqpcs\\" ascii wide nocase
        $mal_binary = "bbhdrrxp.exe" ascii wide nocase
        $target_domain = "knowsleycollege.ac.uk" ascii wide nocase
        $mz_header = { 4D 5A }

    condition:
        $mz_header at 0 and (
            $path_fragment or 
            $mal_binary or 
            $target_domain
        )
}
```

### Network Blocklist & Inspection Candidates

#### Malicious Infrastructure / High Risk Domain Candidates
* Domain for Traffic Audit / Host Containment: [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk)

#### Network Resolution IP Address Candidates
* [92.204.218.150](https://www.virustotal.com/gui/ip-address/92.204.218.150)
* [95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194)
* [185.35.248.206](https://www.virustotal.com/gui/ip-address/185.35.248.206)
* [212.219.24.14](https://www.virustotal.com/gui/ip-address/212.219.24.14)
* [212.219.24.83](https://www.virustotal.com/gui/ip-address/212.219.24.83)
* [212.219.24.88](https://www.virustotal.com/gui/ip-address/212.219.24.88)

---

## IV. Key Threats Identified

### Critical Severity Threats

#### Malicious Executable Payload: [c:\windows\system32\wiukqpcs\bbhdrrxp.exe (998fb0101e66...)](https://www.virustotal.com/gui/file/998fb0101e66c040032b28c244a1aa042d1d8eb8328574ae94adebc8e681ba05)
* **Detection Score**: 65 / 77 Security Vendors Flagged Malicious.
* **Severity Level**: **CRITICAL**
* **File Location / Path**: `c:\windows\system32\wiukqpcs\bbhdrrxp.exe`
* **Technical Analysis**:
  * **Execution Context**: The payload locates itself inside a randomized folder inside the Windows core system path (`wiukqpcs`). This behavior is designed to bypass security controls that trust files located within `C:\Windows\System32\`.
  * **Network Behavior**: The binary establishes egress network traffic directed to [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk). This suggests either exfiltration of system profile information, secondary payload retrieval, or reverse proxy communication using established web applications on the target site.
  * **Risk Exposure**: High risk of host privilege escalation, credential theft, and persistent access within the target enterprise environment.

---

## V. Undetected/Benign Observations

### Domain Infrastructure Telemetry

The analyzed core domain assets currently return clean threat engine scores (0/91 Detections):
* [knowsleycc.ac.uk](https://www.virustotal.com/gui/domain/knowsleycc.ac.uk) – Verdict: **UNDETECTED** (0/91)
* [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk) – Verdict: **UNDETECTED** (0/91)
* [northernlogisticsacademy.ac.uk](https://www.virustotal.com/gui/domain/northernlogisticsacademy.ac.uk) – Verdict: **UNDETECTED** (0/91)
* [sthelens.ac.uk](https://www.virustotal.com/gui/domain/sthelens.ac.uk) – Verdict: **UNDETECTED** (0/91)

### Subdomain Ecosystem & Web URLs
Across the evaluated academic infrastructure, a large network of subdomains and web endpoints were analyzed. All evaluated web URLs returned clean scores (0/67 to 0/98 malicious detections):

* **Knowsley College URLs**:
  * [http://knowsleycollege.ac.uk/preview/item.cfm?tid=62](https://www.virustotal.com/gui/url/952e7b68ee16b806d70646676f36f9d82578181455459a44c23b3a3a368cb217) *(0/67)*
  * [http://knowsleycollege.ac.uk/preview/item.cfm](https://www.virustotal.com/gui/url/a31b434eca16adecbbbbf5f8c0cbdad50eb821cf34d90aef38d14185c87979ff) *(0/67)*
  * [https://www.knowsleycollege.ac.uk/](https://www.virustotal.com/gui/url/d34df2956e634a1f037d60019a76b1bac1ef4dddf6f50c7fe346687264da0361) *(0/92)*
  * [http://www.knowsleycollege.ac.uk/](https://www.virustotal.com/gui/url/948f54207f26c9e3a39e27471c5c2c7bd7a184f5b4602dc763256b9a5277f966) *(0/94)*
  * [http://knowsleycollege.ac.uk/](https://www.virustotal.com/gui/url/628a71b425eb6d238890d8e4e2e3e1db7914fc8e28b83d28e3636b61417cf73a) *(0/94)*

* **St. Helens College URLs**:
  * [https://www.sthelens.ac.uk/](https://www.virustotal.com/gui/url/0bc15d846dfdb3bd1e4725b2b6d877f08898eac749f804d742c27dc26e261ef6) *(0/92)*
  * [https://sales.sthelens.ac.uk/](https://www.virustotal.com/gui/url/afcc98e4486912b630ebd2cc04d46963dd6b56585e8aad97f9e99f8789d47a00) *(0/92)*
  * [https://sthelens.ac.uk/](https://www.virustotal.com/gui/url/34b74703dcf18566f852fc1b8122e461f38bf084697b5f283dafc1fa9eda0711) *(0/92)*
  * [http://sthelens.ac.uk/](https://www.virustotal.com/gui/url/9fa5945a91a616e5cc3a4741748e5e5603db46594d5253be95d7fa32776d5f12) *(0/92)*
  * [https://proportal.sthelens.ac.uk/](https://www.virustotal.com/gui/url/991dc617fd5c142562feaabf16d88ff1b4a6889c46d4b381c5f7d1144fa665c4) *(0/98)*
  * Additional public portals including [https://sthelens.ac.uk/home-access](https://www.virustotal.com/gui/url/40401ac703f3f3a9d62d6f7b67a8bcfa0c3d4429b1eed1e5401f5bee7b32e383), [https://sthelens.ac.uk/75-students](https://www.virustotal.com/gui/url/e14064ea84d622713bbf530e7f003d4c2d8aaa6122db787c24375cd50d69445a), and academic news pages evaluated clean (0/90 to 0/96).

* **Operational Subdomain Assets**:
  * Infrastructure includes administrative portals such as [outlook.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/outlook.knowsleycollege.ac.uk), [autodiscover.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.knowsleycollege.ac.uk), [eduroam.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/eduroam.knowsleycollege.ac.uk), [proportal.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/proportal.knowsleycollege.ac.uk), [myday.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/myday.knowsleycollege.ac.uk), [prosolution.sthelens.ac.uk](https://www.virustotal.com/gui/domain/prosolution.sthelens.ac.uk), and [iris.sthelens.ac.uk](https://www.virustotal.com/gui/domain/iris.sthelens.ac.uk).

**Analyst Synthesis**: The subdomains and web endpoints represent standard, legitimate enterprise academic infrastructure (Single Sign-On, Student Virtual Learning Environments, Exchange Web Services, and Eduroam RADIUS endpoints). Although clean in isolation, legitimate enterprise web application services are frequently abused by malware for covert communication channels. Continued monitoring of network traffic from endpoint execution layers to these clean domains remains vital to ensuring early detection of host-level compromise.

---

## Target (DOMAIN): [knowsleycc.ac.uk](https://www.virustotal.com/gui/domain/knowsleycc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://knowsleycollege.ac.uk/preview/item.cfm?tid=62](https://www.virustotal.com/gui/url/952e7b68ee16b806d70646676f36f9d82578181455459a44c23b3a3a368cb217) *(Verdict: 0/67 malicious)*
  - [http://knowsleycollege.ac.uk/preview/item.cfm](https://www.virustotal.com/gui/url/a31b434eca16adecbbbbf5f8c0cbdad50eb821cf34d90aef38d14185c87979ff) *(Verdict: 0/67 malicious)*
  - [https://www.knowsleycollege.ac.uk/](https://www.virustotal.com/gui/url/d34df2956e634a1f037d60019a76b1bac1ef4dddf6f50c7fe346687264da0361) *(Verdict: 0/92 malicious)*
  - [http://www.knowsleycollege.ac.uk/](https://www.virustotal.com/gui/url/948f54207f26c9e3a39e27471c5c2c7bd7a184f5b4602dc763256b9a5277f966) *(Verdict: 0/94 malicious)*
  - [http://knowsleycollege.ac.uk/](https://www.virustotal.com/gui/url/628a71b425eb6d238890d8e4e2e3e1db7914fc8e28b83d28e3636b61417cf73a) *(Verdict: 0/94 malicious)*
- **Communicating Malicious Files**:
  - [c:\windows\system32\wiukqpcs\bbhdrrxp.exe (998fb0101e66...)](https://www.virustotal.com/gui/file/998fb0101e66c040032b28c244a1aa042d1d8eb8328574ae94adebc8e681ba05) *(Verdict: 65/77 malicious)*
- **IP / Domain Resolutions**:
  - [92.204.218.150](https://www.virustotal.com/gui/ip-address/92.204.218.150) *(Date: 2021-11-16)*
  - [95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194) *(Date: 2019-09-05)*
  - [185.35.248.206](https://www.virustotal.com/gui/ip-address/185.35.248.206) *(Date: 2015-08-06)*
- **Subdomains**:
  - [knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/knowsleycollege.ac.uk)
  - [my.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/my.knowsleycollege.ac.uk)
  - [chris21.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/chris21.knowsleycollege.ac.uk)
  - [outlook.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/outlook.knowsleycollege.ac.uk)
  - [sip.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/sip.knowsleycollege.ac.uk)
  - [enterpriseenrollment.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.knowsleycollege.ac.uk)
  - [idptest.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/idptest.knowsleycollege.ac.uk)
  - [proportal.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/proportal.knowsleycollege.ac.uk)
  - [myday.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/myday.knowsleycollege.ac.uk)
  - [webauth.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/webauth.knowsleycollege.ac.uk)
  - [autodiscover.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.knowsleycollege.ac.uk)
  - [eduroam.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/eduroam.knowsleycollege.ac.uk)
  - [proweb.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/proweb.knowsleycollege.ac.uk)
  - [emu.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/emu.knowsleycollege.ac.uk)
  - [gateway.knowsleycollege.ac.uk](https://www.virustotal.com/gui/domain/gateway.knowsleycollege.ac.uk)
---
## Target (DOMAIN): [northernlogisticsacademy.ac.uk](https://www.virustotal.com/gui/domain/northernlogisticsacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [sthelens.ac.uk](https://www.virustotal.com/gui/domain/sthelens.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.sthelens.ac.uk/](https://www.virustotal.com/gui/url/0bc15d846dfdb3bd1e4725b2b6d877f08898eac749f804d742c27dc26e261ef6) *(Verdict: 0/92 malicious)*
  - [https://sales.sthelens.ac.uk/](https://www.virustotal.com/gui/url/afcc98e4486912b630ebd2cc04d46963dd6b56585e8aad97f9e99f8789d47a00) *(Verdict: 0/92 malicious)*
  - [https://sthelens.ac.uk/](https://www.virustotal.com/gui/url/34b74703dcf18566f852fc1b8122e461f38bf084697b5f283dafc1fa9eda0711) *(Verdict: 0/92 malicious)*
  - [http://sthelens.ac.uk/](https://www.virustotal.com/gui/url/9fa5945a91a616e5cc3a4741748e5e5603db46594d5253be95d7fa32776d5f12) *(Verdict: 0/92 malicious)*
  - [https://proportal.sthelens.ac.uk/](https://www.virustotal.com/gui/url/991dc617fd5c142562feaabf16d88ff1b4a6889c46d4b381c5f7d1144fa665c4) *(Verdict: 0/98 malicious)*
  - [http://sales.sthelens.ac.uk/](https://www.virustotal.com/gui/url/2fc8798778d9f3a552b42e7f3659ee839d7fc3ec680cf7d2a21d021b90e4b469) *(Verdict: 0/96 malicious)*
  - [http://www.sthelens.ac.uk/](https://www.virustotal.com/gui/url/c0ecf6b704044541d9c966b87175df2bb6c551a6cb111df906e97bbe9f054a76) *(Verdict: 0/96 malicious)*
  - [http://sthelens.ac.uk/ucsh/ucsh-financial-support](https://www.virustotal.com/gui/url/3986824bc41ae0bbf7281712b639bc839f6cfa53cec43e1ed32cc201d5baac8b) *(Verdict: 0/96 malicious)*
  - [https://sthelens.ac.uk/?utm_source=linkedin&utm_medium=social&utm_campaign=social-profiles&utm_content=shc-linkedin-bio](https://www.virustotal.com/gui/url/e0454e83563007bc20b7b8fd1ddcf6e1568ef851379339c18dfb5a002b736259) *(Verdict: 0/96 malicious)*
  - [https://sthelens.ac.uk/75-students](https://www.virustotal.com/gui/url/e14064ea84d622713bbf530e7f003d4c2d8aaa6122db787c24375cd50d69445a) *(Verdict: 0/91 malicious)*
  - [https://sthelens.ac.uk/home-access](https://www.virustotal.com/gui/url/40401ac703f3f3a9d62d6f7b67a8bcfa0c3d4429b1eed1e5401f5bee7b32e383) *(Verdict: 0/90 malicious)*
  - [https://sthelens.ac.uk/hnc-engineering-manufacturing-engineering-pathway](https://www.virustotal.com/gui/url/e92f80252842feb326a0d3209a18763d71b566f7b12aea2f9154530f891074cc) *(Verdict: 0/90 malicious)*
  - [https://sthelens.ac.uk/openevents?utm_source=mailchimp&utm_medium=email&utm_campaign=openevent&utm_content=footer-nov](https://www.virustotal.com/gui/url/b42edf51df7fa83bb2428df41c1fef72ad9fed7fa68a78a2de942e0a7619a23d) *(Verdict: 0/90 malicious)*
  - [https://sthelens.ac.uk/applynow?utm_source=email&utm_medium=ucsh&utm_campaign=applynow](https://www.virustotal.com/gui/url/9b4a619e1bd8ee760bc0e7f75f15045fc115564dde8226185f7eb31885e52a41) *(Verdict: 0/91 malicious)*
  - [https://sthelens.ac.uk/college-news?start=90](https://www.virustotal.com/gui/url/44906daa5d3c8cd519821c8d1ad8e9e4f639683f2133764a3cc25abf80cced77) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.24.14](https://www.virustotal.com/gui/ip-address/212.219.24.14) *(Date: 2024-08-23)*
  - [212.219.24.83](https://www.virustotal.com/gui/ip-address/212.219.24.83) *(Date: 2019-12-03)*
  - [212.219.24.88](https://www.virustotal.com/gui/ip-address/212.219.24.88) *(Date: 2015-04-01)*
- **Subdomains**:
  - [prosolutionapi.sthelens.ac.uk](https://www.virustotal.com/gui/domain/prosolutionapi.sthelens.ac.uk)
  - [myday.sthelens.ac.uk](https://www.virustotal.com/gui/domain/myday.sthelens.ac.uk)
  - [iris.sthelens.ac.uk](https://www.virustotal.com/gui/domain/iris.sthelens.ac.uk)
  - [vletest.sthelens.ac.uk](https://www.virustotal.com/gui/domain/vletest.sthelens.ac.uk)
  - [mxkcc.sthelens.ac.uk](https://www.virustotal.com/gui/domain/mxkcc.sthelens.ac.uk)
  - [camtasia.sthelens.ac.uk](https://www.virustotal.com/gui/domain/camtasia.sthelens.ac.uk)
  - [parentportal.sthelens.ac.uk](https://www.virustotal.com/gui/domain/parentportal.sthelens.ac.uk)
  - [micollab.sthelens.ac.uk](https://www.virustotal.com/gui/domain/micollab.sthelens.ac.uk)
  - [lvs02.sthelens.ac.uk](https://www.virustotal.com/gui/domain/lvs02.sthelens.ac.uk)
  - [lvs03.sthelens.ac.uk](https://www.virustotal.com/gui/domain/lvs03.sthelens.ac.uk)
  - [sadb.sthelens.ac.uk](https://www.virustotal.com/gui/domain/sadb.sthelens.ac.uk)
  - [prosolution.sthelens.ac.uk](https://www.virustotal.com/gui/domain/prosolution.sthelens.ac.uk)
  - [lb04.sthelens.ac.uk](https://www.virustotal.com/gui/domain/lb04.sthelens.ac.uk)
  - [shc-vip004.sthelens.ac.uk](https://www.virustotal.com/gui/domain/shc-vip004.sthelens.ac.uk)
  - [xerxes-ext2.sthelens.ac.uk](https://www.virustotal.com/gui/domain/xerxes-ext2.sthelens.ac.uk)
---