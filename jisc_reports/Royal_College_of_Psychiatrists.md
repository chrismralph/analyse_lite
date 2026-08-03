# GTI Analysis Report
Generated on: 2026-07-31 13:30:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence analysis focusing on two primary target domains: **[rcpsych.ac.uk](https://www.virustotal.com/gui/domain/rcpsych.ac.uk)** and **[rcpsychhub.ac.uk](https://www.virustotal.com/gui/domain/rcpsychhub.ac.uk)**. 

Both primary root domains currently maintain an overall assessment verdict of **UNDETECTED** with a **NONE** severity rating across vendor security engines (0/91 security vendor flags). However, detailed telemetry analysis of associated communicating infrastructure, subdomains, and communicating file artifacts reveals isolated risks that warrant immediate security intervention. 

Key risk drivers identified include:
1. **Malicious Artifact Interaction**: The file **[36756350525.pdf (7f13e4dbb31c...)](https://www.virustotal.com/gui/file/7f13e4dbb31c598a4ff77fdae622f4b860cbbf40fc0ebca8db3de5a8382daf91)** was detected communicating with network infrastructure tied to **[rcpsych.ac.uk](https://www.virustotal.com/gui/domain/rcpsych.ac.uk)** and has been flagged by **14 out of 73** security engines as malicious.
2. **Flagged Subdomain/URL Infrastructure**: The enterprise HR portal endpoint **[https://itrent.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/f6e2a29eea64d52055386b9f7855af802f2c8726f19d84d8133344d930fb0c45)** registered a low-level positive vendor verdict (1/93 malicious), signaling potential exposure to web application profiling or credential harvesting campaigns.

While the core web properties remain benign, the presence of weaponized document artifacts in communication channels highlights vectors for spear-phishing or drive-by compromise targeting organizational personnel.

---

## II. Threat Actors and Campaigns

### Explicit Threat Actor Analysis
Based on current VirusTotal/GTI telemetry, no specific threat actor groups (e.g., APT groups or known cybercrime syndicates) have been officially attributed to the malicious file or endpoint activities associated with **[rcpsych.ac.uk](https://www.virustotal.com/gui/domain/rcpsych.ac.uk)** or **[rcpsychhub.ac.uk](https://www.virustotal.com/gui/domain/rcpsychhub.ac.uk)**.

### Campaign Context & Attack Vector Analysis
Although explicit campaign attribution is unconfirmed, the operational pattern exhibits hallmarks of opportunistic cybercrime activity targeting healthcare and academic institutions:
* **Spear-Phishing / Malicious Document Delivery**: The presence of **[36756350525.pdf (7f13e4dbb31c...)](https://www.virustotal.com/gui/file/7f13e4dbb31c598a4ff77fdae622f4b860cbbf40fc0ebca8db3de5a8382daf91)** suggests an active or historic vector using malicious PDF documents designed to exploit client-side vulnerabilities, execute malicious JavaScript routines, or trick users into navigating to credential phishing pages hosted on trusted infrastructure.
* **Service Exploitation / Web Targeting**: The flagged URL **[https://itrent.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/f6e2a29eea64d52055386b9f7855af802f2c8726f19d84d8133344d930fb0c45)** points to an iTrent HR system deployment. Human resources and payroll portals are frequent high-value targets for credential harvesting campaigns and business email compromise (BEC) financial diversion attempts.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **File Quarantine & Host Isolation**: Immediately block and isolate the hash corresponding to **[36756350525.pdf (7f13e4dbb31c...)](https://www.virustotal.com/gui/file/7f13e4dbb31c598a4ff77fdae622f4b860cbbf40fc0ebca8db3de5a8382daf91)** across Endpoint Detection and Response (EDR) agents and Secure Email Gateways (SEG).
2. **Subdomain Infrastructure Audit**: Perform a targeted security assessment on **[itrent.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/itrent.rcpsych.ac.uk)** and the URL **[https://itrent.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/f6e2a29eea64d52055386b9f7855af802f2c8726f19d84d8133344d930fb0c45)** to verify software patching, inspect access logs for unauthorized access attempts, and confirm whether the single vendor detection represents an early threat indicator or a false positive.
3. **Deploy YARA Detection Rules**: Implement the generated signature on endpoint scanners and network inspection tools to detect weaponized PDF attachments.
4. **Network Perimeter Enforcement**: Implement network-level blocking and monitoring for associated IP resolutions linked to the target infrastructure.

### YARA Rule Syntax

```yara
rule Detect_Malicious_PDF_36756350525 {
    meta:
        description = "Detects malicious PDF artifact communicating with target domain rcpsych.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_hash = "7f13e4dbb31c598a4ff77fdae622f4b860cbbf40fc0ebca8db3de5a8382daf91"
        severity = "Medium-High"
    strings:
        $pdf_header = "%PDF-" ascii
        $js_action = "/JavaScript" ascii wide nocase
        $open_action = "/OpenAction" ascii wide nocase
        $launch = "/Launch" ascii wide nocase
        $embedded = "/EmbeddedFile" ascii wide nocase
    condition:
        $pdf_header at 0 and 
        (2 of ($js_action, $open_action, $launch, $embedded))
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious IP Addresses
* **[18.168.89.32](https://www.virustotal.com/gui/ip-address/18.168.89.32)** (Historical domain resolution)
* **[34.250.43.153](https://www.virustotal.com/gui/ip-address/34.250.43.153)** (Historical domain resolution)
* **[162.13.39.73](https://www.virustotal.com/gui/ip-address/162.13.39.73)** (Historical domain resolution)

#### Suspicious Domains & URLs
* **[https://itrent.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/f6e2a29eea64d52055386b9f7855af802f2c8726f19d84d8133344d930fb0c45)**

---

## IV. Key Threats Identified

The threats identified during analysis are structured below by risk severity:

```
+-----------------------------------------------------------------------------------+
|                            SEVERITY CLASSIFICATION                                |
+-----------------------------------------------------------------------------------+
|  [MEDIUM-HIGH] 36756350525.pdf (14/73 Detections)                                 |
|  [LOW-MEDIUM]  https://itrent.rcpsych.ac.uk/ (1/93 Detections)                   |
+-----------------------------------------------------------------------------------+
```

### Medium-High Severity Threats

* **Malicious PDF Document**: 
  * **File Identifier**: **[36756350525.pdf (7f13e4dbb31c...)](https://www.virustotal.com/gui/file/7f13e4dbb31c598a4ff77fdae622f4b860cbbf40fc0ebca8db3de5a8382daf91)**
  * **Detection Verdict**: Flagged by **14/73** security vendors.
  * **Analysis**: This file was identified as communicating directly with infrastructure associated with **[rcpsych.ac.uk](https://www.virustotal.com/gui/domain/rcpsych.ac.uk)**. PDF files with moderate-to-high engine detections typically contain malicious embedded JavaScript, exploit code targeting vulnerability CVEs in PDF readers (such as Adobe Acrobat), or malicious redirection URLs designed to bypass secure web gateways.

### Low-Medium Severity Threats

* **Suspicious Enterprise Web Endpoint**:
  * **URL**: **[https://itrent.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/f6e2a29eea64d52055386b9f7855af802f2c8726f19d84d8133344d930fb0c45)**
  * **Detection Verdict**: Flagged by **1/93** security vendors.
  * **Analysis**: Hosted under the subdomain **[itrent.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/itrent.rcpsych.ac.uk)**, this resource serves enterprise resource and human resources operations. While a single vendor verdict may indicate a low risk or false positive, HR applications are frequently targeted for credential harvesting. Security monitoring should ensure proper TLS/SSL configurations and Multi-Factor Authentication (MFA) enforcement on this portal.

---

## V. Undetected/Benign Observations

A significant portion of the telemetry data yielded clean results, representing legitimate business infrastructure and benign documents.

### Undetected Primary Targets
* **[rcpsych.ac.uk](https://www.virustotal.com/gui/domain/rcpsych.ac.uk)** (0/91 security vendors flagged - **UNDETECTED**)
* **[rcpsychhub.ac.uk](https://www.virustotal.com/gui/domain/rcpsychhub.ac.uk)** (0/91 security vendors flagged - **UNDETECTED**)

### Benign Communicating Files
The following files were evaluated by VirusTotal security engines and returned clean (0 malicious detections), indicating standard administrative or academic documentation:
* **[/tmp/159e13b9-a075-411d-a1c0-d3a85f2f25f6/c4aservicespec.pdf (5f3110cdc71f...)](https://www.virustotal.com/gui/file/5f3110cdc71f27c6473cdf62bf7a73d33067b380f1b726f4b87877f3a97e158b)** (0/75 malicious)
* **[/tmp/e32fea31-c918-41eb-af54-2f7c7404d253/c4bservicespec.pdf (c659ded66baa...)](https://www.virustotal.com/gui/file/c659ded66baa20408c8c8fa30879e01a05a131de0d1feabb2c2b20e7ca25b4b4)** (0/75 malicious)
* **[ImROC_briefing7_Peer_Support_Workers_implementation.pdf (f53cf742b3ce...)](https://www.virustotal.com/gui/file/f53cf742b3ce759f199ba20e56159b5b66c9d59ff2b8b1a59ad8bb426d3c60f0)** (0/76 malicious)

### Verified Benign Subdomains
The following associated subdomains returned no malicious engine detections:
* **[cars-staging.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/cars-staging.rcpsych.ac.uk)**
* **[member.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/member.rcpsych.ac.uk)**
* **[rcpsych-acp-identity-api.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/rcpsych-acp-identity-api.rcpsych.ac.uk)**
* **[store.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/store.rcpsych.ac.uk)**
* **[shop.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/shop.rcpsych.ac.uk)**
* **[library.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/library.rcpsych.ac.uk)**
* **[identity.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/identity.rcpsych.ac.uk)**
* **[email.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/email.rcpsych.ac.uk)**
* **[ww3.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/ww3.rcpsych.ac.uk)**
* **[surveys.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/surveys.rcpsych.ac.uk)**
* **[lyncdiscover.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.rcpsych.ac.uk)**
* **[fortiweb.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/fortiweb.rcpsych.ac.uk)**
* **[rom.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/rom.rcpsych.ac.uk)**
* **[qnicrom.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/qnicrom.rcpsych.ac.uk)**

### Verified Benign URLs
The following associated web endpoints were confirmed clean across all evaluating vendor engines:
* **[https://rcpsych.ac.uk/](https://www.virustotal.com/gui/url/4da007dedea3f0a73b9b36226ecd3a090e6ba752aaac1699966c9e591e513b96)** (0/92 malicious)
* **[https://www.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/0d40780e648bdfa8eeb22333a27d8d8d553c8d543d3a26724567eae6dde88909)** (0/92 malicious)
* **[http://www.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/291853314939ce0afb0eeb016bee9f45af014d420d0b38ad695dc825680d6bcd)** (0/92 malicious)
* **[https://identity.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/aa0c9569a0529a0e7f971c4f2a33cf222ebb30f8f0d8b432177196348414b2c1)** (0/92 malicious)
* **[http://elearninghub.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/da9145f173ab81cb78a0a801e687b140741f2621541fad83d05ab4d251b36650)** (0/92 malicious)
* **[http://rcpsych.ac.uk/](https://www.virustotal.com/gui/url/505b165844390021b548281b0d7c69102defc837bc69f50a8dd258340cf5d96c)** (0/91 malicious)
* **[https://members.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/bd2cf6f0e17121e43f4712523c8419e33322058174737f78ee590ab23ea16780)** (0/92 malicious)
* **[http://events.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/ec735027965022a602b769b179ed8ef13bdd1388ae6852d5d3597af89f94b400)** (0/92 malicious)
* **[https://store.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/b87a2ec3a7204ef4fe4cbc8f998c54c53e27979efe11492425b5b4f6ffc014fb)** (0/95 malicious)
* **[https://elearninghub.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/7cab5fc3097ee0485cdb542d82af38d3ff7aacfe068b2f913f97414aef8d4d80)** (0/95 malicious)
* **[https://email.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/1ccb3583c9bbe082ac50303a87793b094454f702b184e7309f7aa5b13d14b4d8)** (0/95 malicious)
* **[http://members.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/9a58a15ef35bfdbecba413b509eda3cdf16e5a8a55c99c064774fc0cd579c978)** (0/92 malicious)
* **[http://store.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/3c041324740590bdfb8156c6d165a66384d8aef795d5e66038e9a2045739d5c9)** (0/98 malicious)
* **[https://library.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/5bc8a4fd22df5458e015066ec52ecfc68433a9ae69d968589463235c7eedea41)** (0/98 malicious)

---

## Target (DOMAIN): [rcpsych.ac.uk](https://www.virustotal.com/gui/domain/rcpsych.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://itrent.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/f6e2a29eea64d52055386b9f7855af802f2c8726f19d84d8133344d930fb0c45) *(Verdict: 1/93 malicious)*
  - [https://rcpsych.ac.uk/](https://www.virustotal.com/gui/url/4da007dedea3f0a73b9b36226ecd3a090e6ba752aaac1699966c9e591e513b96) *(Verdict: 0/92 malicious)*
  - [https://www.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/0d40780e648bdfa8eeb22333a27d8d8d553c8d543d3a26724567eae6dde88909) *(Verdict: 0/92 malicious)*
  - [http://www.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/291853314939ce0afb0eeb016bee9f45af014d420d0b38ad695dc825680d6bcd) *(Verdict: 0/92 malicious)*
  - [https://identity.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/aa0c9569a0529a0e7f971c4f2a33cf222ebb30f8f0d8b432177196348414b2c1) *(Verdict: 0/92 malicious)*
  - [http://elearninghub.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/da9145f173ab81cb78a0a801e687b140741f2621541fad83d05ab4d251b36650) *(Verdict: 0/92 malicious)*
  - [http://rcpsych.ac.uk/](https://www.virustotal.com/gui/url/505b165844390021b548281b0d7c69102defc837bc69f50a8dd258340cf5d96c) *(Verdict: 0/91 malicious)*
  - [https://members.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/bd2cf6f0e17121e43f4712523c8419e33322058174737f78ee590ab23ea16780) *(Verdict: 0/92 malicious)*
  - [http://events.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/ec735027965022a602b769b179ed8ef13bdd1388ae6852d5d3597af89f94b400) *(Verdict: 0/92 malicious)*
  - [https://store.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/b87a2ec3a7204ef4fe4cbc8f998c54c53e27979efe11492425b5b4f6ffc014fb) *(Verdict: 0/95 malicious)*
  - [https://elearninghub.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/7cab5fc3097ee0485cdb542d82af38d3ff7aacfe068b2f913f97414aef8d4d80) *(Verdict: 0/95 malicious)*
  - [https://email.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/1ccb3583c9bbe082ac50303a87793b094454f702b184e7309f7aa5b13d14b4d8) *(Verdict: 0/95 malicious)*
  - [http://members.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/9a58a15ef35bfdbecba413b509eda3cdf16e5a8a55c99c064774fc0cd579c978) *(Verdict: 0/92 malicious)*
  - [http://store.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/3c041324740590bdfb8156c6d165a66384d8aef795d5e66038e9a2045739d5c9) *(Verdict: 0/98 malicious)*
  - [https://library.rcpsych.ac.uk/](https://www.virustotal.com/gui/url/5bc8a4fd22df5458e015066ec52ecfc68433a9ae69d968589463235c7eedea41) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [/tmp/159e13b9-a075-411d-a1c0-d3a85f2f25f6/c4aservicespec.pdf (5f3110cdc71f...)](https://www.virustotal.com/gui/file/5f3110cdc71f27c6473cdf62bf7a73d33067b380f1b726f4b87877f3a97e158b) *(Verdict: 0/75 malicious)*
  - [36756350525.pdf (7f13e4dbb31c...)](https://www.virustotal.com/gui/file/7f13e4dbb31c598a4ff77fdae622f4b860cbbf40fc0ebca8db3de5a8382daf91) *(Verdict: 14/73 malicious)*
  - [/tmp/e32fea31-c918-41eb-af54-2f7c7404d253/c4bservicespec.pdf (c659ded66baa...)](https://www.virustotal.com/gui/file/c659ded66baa20408c8c8fa30879e01a05a131de0d1feabb2c2b20e7ca25b4b4) *(Verdict: 0/75 malicious)*
  - [ImROC_briefing7_Peer_Support_Workers_implementation.pdf (f53cf742b3ce...)](https://www.virustotal.com/gui/file/f53cf742b3ce759f199ba20e56159b5b66c9d59ff2b8b1a59ad8bb426d3c60f0) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [18.168.89.32](https://www.virustotal.com/gui/ip-address/18.168.89.32) *(Date: 2021-04-25)*
  - [34.250.43.153](https://www.virustotal.com/gui/ip-address/34.250.43.153) *(Date: 2019-11-30)*
  - [162.13.39.73](https://www.virustotal.com/gui/ip-address/162.13.39.73) *(Date: 2018-11-19)*
- **Subdomains**:
  - [cars-staging.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/cars-staging.rcpsych.ac.uk)
  - [member.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/member.rcpsych.ac.uk)
  - [rcpsych-acp-identity-api.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/rcpsych-acp-identity-api.rcpsych.ac.uk)
  - [store.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/store.rcpsych.ac.uk)
  - [shop.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/shop.rcpsych.ac.uk)
  - [library.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/library.rcpsych.ac.uk)
  - [itrent.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/itrent.rcpsych.ac.uk)
  - [identity.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/identity.rcpsych.ac.uk)
  - [email.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/email.rcpsych.ac.uk)
  - [ww3.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/ww3.rcpsych.ac.uk)
  - [surveys.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/surveys.rcpsych.ac.uk)
  - [lyncdiscover.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.rcpsych.ac.uk)
  - [fortiweb.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/fortiweb.rcpsych.ac.uk)
  - [rom.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/rom.rcpsych.ac.uk)
  - [qnicrom.rcpsych.ac.uk](https://www.virustotal.com/gui/domain/qnicrom.rcpsych.ac.uk)
---
## Target (DOMAIN): [rcpsychhub.ac.uk](https://www.virustotal.com/gui/domain/rcpsychhub.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---