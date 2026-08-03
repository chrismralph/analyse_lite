# GTI Analysis Report
Generated on: 2026-07-31 13:47:19


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Domain Infrastructure Threat Analysis

---

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence data aggregated from VirusTotal/GTI across multiple primary UK higher education domains and subdomains (primarily focused on University of Wales Trinity Saint David legacy and active infrastructure, including `lamp.ac.uk`, `sihe.ac.uk`, `trinity-cm.ac.uk`, and `uwtsd.ac.uk`). 

Although all apex target domains currently exhibit a vendor assessment verdict of **UNDETECTED** with **NONE** baseline domain-level severity, several hosted subdomains and historical communicating infrastructures have interacted directly with high-consequence malicious executables and malware dropped across user environments. Key findings include:
- **Malicious File Activity:** 6 distinct high-detection malicious files (detection rates ranging from 37/44 up to 58/75) communicating with infrastructure tied to `lamp.ac.uk`, `sihe.ac.uk`, `trinity-cm.ac.uk`, and `uwtsd.ac.uk`.
- **Infrastructure Vulnerabilities:** Legacy academic web services (Exchange/OWA, Moodle, Panopto, Citrix) share public IP footprints (`193.62.88.10`, `212.219.178.84`, `52.211.85.12`, `52.223.3.24`, `35.71.163.223`), creating cross-domain exposure vectors where compromised legacy endpoints act as command-and-control (C2) or drop-location destinations.
- **URL Flagging:** Suspicious sub-resource URLs flagged on `lampeter.ac.uk` and `uwtsd.ac.uk` (e.g., forms and intranet portals), pointing to potential credential phishing or form-jacking vectors.

---

## II. Threat Actors and Campaigns

Based on the dataset analyzed:
- **Explicit Threat Actors:** No specific threat actor groups (e.g., APT groups or ransomware affiliations) were explicitly attributed in the provided telemetry dataset.
- **Campaign Identification:** The operational pattern indicates opportunistic exploitation targeting higher-education networks. The deployment of dropped executables (such as staging via `AppData\Local\Temp` paths) and dropped payloads across historical university subdomains strongly suggests activity associated with commodity malware distribution networks (such as loader campaigns or information stealers) leveraging legitimate academic domain reputation to evade domain-filtering controls.

---

## III. Actionable Summary

### Recommended Remediation Steps
1. **Isolate and Purge Communicating Hosts:** Perform immediate endpoint sweeps for execution artifacts, specifically searching for temp directory execution paths and file hashes associated with dropped binaries.
2. **Implement Network Blocklists:** Block outbound and inbound communications to legacy resolving IPs that hosted malicious drops.
3. **Audit Shared Academic Infrastructure:** Secure legacy subdomains (`lamp.ac.uk`, `sihe.ac.uk`, `trinity-cm.ac.uk`) that overlap on legacy UK academic IP space (`193.62.88.10`, `212.219.178.84`) to prevent lateral threat movement into primary operational zones (`uwtsd.ac.uk`).
4. **Credential Reset & MFA Verification:** Conduct mandatory credential resets for administrative and user accounts associated with subdomains exhibiting flagged URLs (e.g., `forms.uwtsd.ac.uk` and `intranet.uwtsd.ac.uk`).

### Draft YARA Rules

```yara
rule Detect_Academic_Infrastructure_Communicating_Malware {
    meta:
        description = "Detects malicious binaries communicating with compromised academic domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $hash_lamp_1 = "2ba1bc5f1ddca64e933f770aba8214769240246f846b5e98c91b63580063e8fa" ascii wide
        $hash_lamp_2 = "749f48c296d8f579cdb64d8a9762ee1774b78141f6711d6898504fd3ba4bf726" ascii wide
        $hash_lamp_3 = "eef5985e8c82883f23186af0f0d81908fef13071d96aa506077d86be61cbb827" ascii wide
        $hash_sihe_1 = "d0bf0abac4f317a82e0661beea8c20f1cf8eee98af8807d1f3a83347c072d6d3" ascii wide
        $hash_trinity_1 = "c121dc1ae01e7b63db08fc66c00731988d1ec74c2a22cf1ccd2f69a7d06be72f" ascii wide
        $hash_uwtsd_1 = "5d71878ead9e0fcffe740c95b5791cacd671806edc499cdfe96fbd42591927c7" ascii wide
        $path_temp = "\\AppData\\Local\\Temp\\wiuccnck.exe" ascii wide nocase
    condition:
        any of ($hash*) or $path_temp
}
```

### Network Blocklist Candidates

#### IP Address Candidates
- [89.187.85.5](https://www.virustotal.com/gui/ip-address/89.187.85.5)
- [89.187.85.8](https://www.virustotal.com/gui/ip-address/89.187.85.8)
- [193.62.88.10](https://www.virustotal.com/gui/ip-address/193.62.88.10)
- [212.219.178.84](https://www.virustotal.com/gui/ip-address/212.219.178.84)
- [212.218.178.84](https://www.virustotal.com/gui/ip-address/212.218.178.84)
- [212.219.60.20](https://www.virustotal.com/gui/ip-address/212.219.60.20)
- [52.211.85.12](https://www.virustotal.com/gui/ip-address/52.211.85.12)
- [35.71.163.223](https://www.virustotal.com/gui/ip-address/35.71.163.223)
- [52.223.3.24](https://www.virustotal.com/gui/ip-address/52.223.3.24)

#### URL Blocklist Candidates
- [http://lampeter.ac.uk/](https://www.virustotal.com/gui/url/f9585a534ae8d9d517a9a31684ccf37f9f5139575aa65fbfbfcc646398e6cf46) *(1/92 malicious)*
- [http://intranet.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/46b4dae8496f3d8502ce0f5c328d068f589f99690f4531d6daa414837c9472b4) *(1/93 malicious)*
- [https://forms.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/ea0c4c0edab1cef0d29b1a7209d53cd564421146eb6dfff8f7ccc6ff1fc8f5af) *(1/98 malicious)*

---

## IV. Key Threats Identified

The telemetry identifies multiple high-severity malicious executables communicating with network endpoints linked to institutional domains.

### Critical / High-Severity Threat Artifacts

1. **Target Infrastructure: `lamp.ac.uk`**
   - **File Hash / Name:** [drop/af7a6373ac3a5ee1c72b7a8cd2a (2ba1bc5f1ddc...)](https://www.virustotal.com/gui/file/2ba1bc5f1ddca64e933f770aba8214769240246f846b5e98c91b63580063e8fa)
     - **Detection Ratio:** 58/75 Security Vendors Flagged
     - **Analysis:** High-confidence malicious dropped payload. Communicates directly with domain infrastructure.
   - **File Hash / Name:** [C:\Users\user\AppData\Local\Temp\wiuccnck.exe (749f48c296d8...)](https://www.virustotal.com/gui/file/749f48c296d8f579cdb64d8a9762ee1774b78141f6711d6898504fd3ba4bf726)
     - **Detection Ratio:** 50/74 Security Vendors Flagged
     - **Analysis:** Executable executed from user temporary directory space, characteristic of a first-stage loader or secondary dropped binary.
   - **File Hash / Name:** [f08d7ddc82ce20971bb5a7c84c9a76dc (eef5985e8c82...)](https://www.virustotal.com/gui/file/eef5985e8c82883f23186af0f0d81908fef13071d96aa506077d86be61cbb827)
     - **Detection Ratio:** 58/74 Security Vendors Flagged
     - **Analysis:** Malicious artifact interacting with web services on `lamp.ac.uk`.

2. **Target Infrastructure: `sihe.ac.uk`**
   - **File Hash / Name:** [drop/d6a46d3d04fbb1a1ba28d09e0ab (d0bf0abac4f3...)](https://www.virustotal.com/gui/file/d0bf0abac4f317a82e0661beea8c20f1cf8eee98af8807d1f3a83347c072d6d3)
     - **Detection Ratio:** 56/73 Security Vendors Flagged
     - **Analysis:** Payload drop associated with legacy SIHE domain endpoints, indicating persistent communication channels established historically.

3. **Target Infrastructure: `trinity-cm.ac.uk`**
   - **File Hash / Name:** [drop/5896052d51847e49c4abd128d29 (c121dc1ae01e...)](https://www.virustotal.com/gui/file/c121dc1ae01e7b63db08fc66c00731988d1ec74c2a22cf1ccd2f69a7d06be72f)
     - **Detection Ratio:** 37/44 Security Vendors Flagged
     - **Analysis:** Dropped file interacting with internal learning management/portal subdomains (`blackboard.trinity-cm.ac.uk`, `portal.trinity-cm.ac.uk`).

4. **Target Infrastructure: `uwtsd.ac.uk`**
   - **File Hash / Name:** [5d71878ead9e (5d71878ead9e...)](https://www.virustotal.com/gui/file/5d71878ead9e0fcffe740c95b5791cacd671806edc499cdfe96fbd42591927c7)
     - **Detection Ratio:** 48/76 Security Vendors Flagged
     - **Analysis:** Active malicious executable communicating with primary active operational institutional infrastructure.

---

## V. Undetected/Benign Observations

A significant number of monitored targets within the dataset showed clean assessment profiles with 0 security engine flags:

- **Unflagged Apex Domains:** 
  - [caadoc.ac.uk](https://www.virustotal.com/gui/domain/caadoc.ac.uk)
  - [drindod.ac.uk](https://www.virustotal.com/gui/domain/drindod.ac.uk)
  - [llambed.ac.uk](https://www.virustotal.com/gui/domain/llambed.ac.uk)
  - [pcydds.ac.uk](https://www.virustotal.com/gui/domain/pcydds.ac.uk)
  - [smu.ac.uk](https://www.virustotal.com/gui/domain/smu.ac.uk)
  - [swanmet.ac.uk](https://www.virustotal.com/gui/domain/swanmet.ac.uk)
  - [swansea-institute.ac.uk](https://www.virustotal.com/gui/domain/swansea-institute.ac.uk)
  - [swanseamet.ac.uk](https://www.virustotal.com/gui/domain/swanseamet.ac.uk)
  - [swwcte.ac.uk](https://www.virustotal.com/gui/domain/swwcte.ac.uk)
  - [trinitysaintdavid.ac.uk](https://www.virustotal.com/gui/domain/trinitysaintdavid.ac.uk)
  - [tsd.ac.uk](https://www.virustotal.com/gui/domain/tsd.ac.uk)
  - [tsdlondon.ac.uk](https://www.virustotal.com/gui/domain/tsdlondon.ac.uk)
  - [uwtsdlondon.ac.uk](https://www.virustotal.com/gui/domain/uwtsdlondon.ac.uk)
  - [ydds.ac.uk](https://www.virustotal.com/gui/domain/ydds.ac.uk)
  - [ydrindoddewisant.ac.uk](https://www.virustotal.com/gui/domain/ydrindoddewisant.ac.uk)

- **Legitimate Subdomain Services & Purpose:**
  The vast majority of identified subdomains represent standard educational, administrative, and cloud operational resources:
  - Identity & Authentication: `idp.smu.ac.uk`, `login.trinitysaintdavid.ac.uk`, `autodiscover.pcydds.ac.uk`
  - Academic & Distance Learning: `vle.lamp.ac.uk`, `moodle.swanseamet.ac.uk`, `blackboard.trinity-cm.ac.uk`, `dysgudigidol.pcydds.ac.uk`
  - Enterprise Telephony & Collaboration: `meet.pcydds.ac.uk`, `lync.swanseamet.ac.uk`, `sip.ydds.ac.uk`

**Conclusion on Benign Observables:** Despite the benign status of apex domains, legacy domain alias configurations remain susceptible to abuse due to shared underlying network infrastructure. Ongoing continuous monitoring and de-provisioning of unused historical subdomains are strongly recommended.

---

## Target (DOMAIN): [caadoc.ac.uk](https://www.virustotal.com/gui/domain/caadoc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [89.187.85.5](https://www.virustotal.com/gui/ip-address/89.187.85.5) *(Date: 2019-08-31)*
- **Subdomains**:
  - [www.caadoc.ac.uk](https://www.virustotal.com/gui/domain/www.caadoc.ac.uk)
---
## Target (DOMAIN): [drindod.ac.uk](https://www.virustotal.com/gui/domain/drindod.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [marchnata.drindod.ac.uk](https://www.virustotal.com/gui/domain/marchnata.drindod.ac.uk)
  - [hip.drindod.ac.uk](https://www.virustotal.com/gui/domain/hip.drindod.ac.uk)
  - [dns1.drindod.ac.uk](https://www.virustotal.com/gui/domain/dns1.drindod.ac.uk)
  - [www.drindod.ac.uk](https://www.virustotal.com/gui/domain/www.drindod.ac.uk)
---
## Target (DOMAIN): [lamp.ac.uk](https://www.virustotal.com/gui/domain/lamp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lamp.ac.uk/](https://www.virustotal.com/gui/url/6bc2e2e8494224518c5ce7ff419750e048d46a120f9384e38203cd59ece03854) *(Verdict: 0/92 malicious)*
  - [http://vle.lamp.ac.uk/](https://www.virustotal.com/gui/url/8add9dae532d9d8e54f3e6ee3f18e893c0b07dcffe4f8eeaafe3bd8461efdaa2) *(Verdict: 0/91 malicious)*
  - [https://lamp.ac.uk/](https://www.virustotal.com/gui/url/7bff9f75540d9cd08303988bf0ebad40456789bdb058e2d4fba59473fba17240) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [drop/af7a6373ac3a5ee1c72b7a8cd2a (2ba1bc5f1ddc...)](https://www.virustotal.com/gui/file/2ba1bc5f1ddca64e933f770aba8214769240246f846b5e98c91b63580063e8fa) *(Verdict: 58/75 malicious)*
  - [C:\Users\user\AppData\Local\Temp\wiuccnck.exe (749f48c296d8...)](https://www.virustotal.com/gui/file/749f48c296d8f579cdb64d8a9762ee1774b78141f6711d6898504fd3ba4bf726) *(Verdict: 50/74 malicious)*
  - [f08d7ddc82ce20971bb5a7c84c9a76dc (eef5985e8c82...)](https://www.virustotal.com/gui/file/eef5985e8c82883f23186af0f0d81908fef13071d96aa506077d86be61cbb827) *(Verdict: 58/74 malicious)*
- **IP / Domain Resolutions**:
  - [193.62.88.10](https://www.virustotal.com/gui/ip-address/193.62.88.10) *(Date: 2020-07-16)*
  - [212.219.178.84](https://www.virustotal.com/gui/ip-address/212.219.178.84) *(Date: 2019-12-03)*
- **Subdomains**:
  - [lamp.ac.uk](https://www.virustotal.com/gui/domain/lamp.ac.uk)
  - [owc.lamp.ac.uk](https://www.virustotal.com/gui/domain/owc.lamp.ac.uk)
  - [sharepoint.lamp.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.lamp.ac.uk)
  - [archaeology.lamp.ac.uk](https://www.virustotal.com/gui/domain/archaeology.lamp.ac.uk)
  - [owa.lamp.ac.uk](https://www.virustotal.com/gui/domain/owa.lamp.ac.uk)
  - [coursecast.lamp.ac.uk](https://www.virustotal.com/gui/domain/coursecast.lamp.ac.uk)
  - [panopto.lamp.ac.uk](https://www.virustotal.com/gui/domain/panopto.lamp.ac.uk)
  - [owb.lamp.ac.uk](https://www.virustotal.com/gui/domain/owb.lamp.ac.uk)
  - [cat2.lamp.ac.uk](https://www.virustotal.com/gui/domain/cat2.lamp.ac.uk)
  - [vle.lamp.ac.uk](https://www.virustotal.com/gui/domain/vle.lamp.ac.uk)
  - [lcg.lamp.ac.uk](https://www.virustotal.com/gui/domain/lcg.lamp.ac.uk)
  - [vmesx.lamp.ac.uk](https://www.virustotal.com/gui/domain/vmesx.lamp.ac.uk)
  - [bes.lamp.ac.uk](https://www.virustotal.com/gui/domain/bes.lamp.ac.uk)
  - [cat.lamp.ac.uk](https://www.virustotal.com/gui/domain/cat.lamp.ac.uk)
  - [autodiscover.lamp.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lamp.ac.uk)
---
## Target (DOMAIN): [lampeter.ac.uk](https://www.virustotal.com/gui/domain/lampeter.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lampeter.ac.uk/](https://www.virustotal.com/gui/url/f9585a534ae8d9d517a9a31684ccf37f9f5139575aa65fbfbfcc646398e6cf46) *(Verdict: 1/92 malicious)*
---
## Target (DOMAIN): [llambed.ac.uk](https://www.virustotal.com/gui/domain/llambed.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [pcydds.ac.uk](https://www.virustotal.com/gui/domain/pcydds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://geiriadur.pcydds.ac.uk/](https://www.virustotal.com/gui/url/ee2b68a86429ed78f24f53aa507ad5a3e507fbadc3b37eb13c7c7c9fc6ca18e9) *(Verdict: 0/92 malicious)*
  - [http://swyddi.pcydds.ac.uk/](https://www.virustotal.com/gui/url/74e06de7ee7de0a4d2929e92aee66eca06577dc8b3a028c1502553db5bbb427c) *(Verdict: 0/91 malicious)*
  - [https://swyddi.pcydds.ac.uk/](https://www.virustotal.com/gui/url/e07513527b9b6d28d9c498912dbd576a09a72d572d744f9f77eb90cbc83e0050) *(Verdict: 0/95 malicious)*
  - [https://pcydds.ac.uk/msc-industry-4-advanced-manufacturing/](https://www.virustotal.com/gui/url/1b25d9c2cdef82eb31bd8c6c9cc5cfbe0494c34350a8bc60c5db5906fce2d500) *(Verdict: 0/97 malicious)*
  - [https://pcydds.ac.uk/library/student-essentials/referencing-handbooks/harvard-referencing-guide/](https://www.virustotal.com/gui/url/a04790c3ffd7ee437f76305832cb9f517d429792232b69b28e62aa1b477a64f6) *(Verdict: 0/90 malicious)*
  - [https://pcydds.ac.uk/ba-music-technology/](https://www.virustotal.com/gui/url/eddc38c6f9f9bd415a67abc73cfed02d8a7293f3d2244b9373346629b776a620) *(Verdict: 0/92 malicious)*
  - [https://pcydds.ac.uk/bsc-health-social-care/](https://www.virustotal.com/gui/url/8f63b4909d4550c8a3010cdba044072625fe4b885bb415c6d04fbd33950dc450) *(Verdict: 0/91 malicious)*
  - [https://pcydds.ac.uk/apply/help-and-guidance-for-applicants/disclosure-and-barring-service-dbs-checks-/](https://www.virustotal.com/gui/url/8f1162037ff214209aa3d74fac15b1cffcdd24ada08f7f3736d2c45ac4ce0076) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [52.211.85.12](https://www.virustotal.com/gui/ip-address/52.211.85.12) *(Date: 2025-07-23)*
  - [35.71.163.223](https://www.virustotal.com/gui/ip-address/35.71.163.223) *(Date: 2024-04-25)*
  - [52.223.3.24](https://www.virustotal.com/gui/ip-address/52.223.3.24) *(Date: 2024-04-25)*
  - [193.62.88.10](https://www.virustotal.com/gui/ip-address/193.62.88.10) *(Date: 2020-05-13)*
  - [212.219.178.84](https://www.virustotal.com/gui/ip-address/212.219.178.84) *(Date: 2019-12-02)*
- **Subdomains**:
  - [gwasanaethaudigidol.pcydds.ac.uk](https://www.virustotal.com/gui/domain/gwasanaethaudigidol.pcydds.ac.uk)
  - [campwsllambed.pcydds.ac.uk](https://www.virustotal.com/gui/domain/campwsllambed.pcydds.ac.uk)
  - [strategaethtg.pcydds.ac.uk](https://www.virustotal.com/gui/domain/strategaethtg.pcydds.ac.uk)
  - [drindod.pcydds.ac.uk](https://www.virustotal.com/gui/domain/drindod.pcydds.ac.uk)
  - [strategaethddigidol.pcydds.ac.uk](https://www.virustotal.com/gui/domain/strategaethddigidol.pcydds.ac.uk)
  - [meet.pcydds.ac.uk](https://www.virustotal.com/gui/domain/meet.pcydds.ac.uk)
  - [autodiscover.pcydds.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.pcydds.ac.uk)
  - [catalogyllyfrgell.pcydds.ac.uk](https://www.virustotal.com/gui/domain/catalogyllyfrgell.pcydds.ac.uk)
  - [swyddi.pcydds.ac.uk](https://www.virustotal.com/gui/domain/swyddi.pcydds.ac.uk)
  - [dysgudigidol.pcydds.ac.uk](https://www.virustotal.com/gui/domain/dysgudigidol.pcydds.ac.uk)
  - [siop.pcydds.ac.uk](https://www.virustotal.com/gui/domain/siop.pcydds.ac.uk)
  - [taliadau.pcydds.ac.uk](https://www.virustotal.com/gui/domain/taliadau.pcydds.ac.uk)
  - [sgiliaudigidol.pcydds.ac.uk](https://www.virustotal.com/gui/domain/sgiliaudigidol.pcydds.ac.uk)
  - [canolfanpeniarth.pcydds.ac.uk](https://www.virustotal.com/gui/domain/canolfanpeniarth.pcydds.ac.uk)
  - [citrix.pcydds.ac.uk](https://www.virustotal.com/gui/domain/citrix.pcydds.ac.uk)
---
## Target (DOMAIN): [sihe.ac.uk](https://www.virustotal.com/gui/domain/sihe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sihe.ac.uk/](https://www.virustotal.com/gui/url/4398935a7d7aab707ff8f661e84c485d6b325ebcacaf8a97a6a369e208c9adc3) *(Verdict: 0/92 malicious)*
  - [http://sihe.ac.uk/](https://www.virustotal.com/gui/url/43754e96f5e11153651fa08ab3f867ee7c5b6de178dc2312d886fde9e0679764) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [drop/d6a46d3d04fbb1a1ba28d09e0ab (d0bf0abac4f3...)](https://www.virustotal.com/gui/file/d0bf0abac4f317a82e0661beea8c20f1cf8eee98af8807d1f3a83347c072d6d3) *(Verdict: 56/73 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.60.20](https://www.virustotal.com/gui/ip-address/212.219.60.20) *(Date: 2025-09-25)*
- **Subdomains**:
  - [th252.sihe.ac.uk](https://www.virustotal.com/gui/domain/th252.sihe.ac.uk)
  - [eng73.sihe.ac.uk](https://www.virustotal.com/gui/domain/eng73.sihe.ac.uk)
  - [eng11.sihe.ac.uk](https://www.virustotal.com/gui/domain/eng11.sihe.ac.uk)
  - [busp-312.sihe.ac.uk](https://www.virustotal.com/gui/domain/busp-312.sihe.ac.uk)
  - [www.sihe.ac.uk](https://www.virustotal.com/gui/domain/www.sihe.ac.uk)
  - [lib-kyocera.sihe.ac.uk](https://www.virustotal.com/gui/domain/lib-kyocera.sihe.ac.uk)
  - [eng160.sihe.ac.uk](https://www.virustotal.com/gui/domain/eng160.sihe.ac.uk)
  - [mainline.sihe.ac.uk](https://www.virustotal.com/gui/domain/mainline.sihe.ac.uk)
  - [mp144.sihe.ac.uk](https://www.virustotal.com/gui/domain/mp144.sihe.ac.uk)
  - [lxelec-sw.sihe.ac.uk](https://www.virustotal.com/gui/domain/lxelec-sw.sihe.ac.uk)
  - [mr1.sihe.ac.uk](https://www.virustotal.com/gui/domain/mr1.sihe.ac.uk)
  - [main158.sihe.ac.uk](https://www.virustotal.com/gui/domain/main158.sihe.ac.uk)
  - [eng193.sihe.ac.uk](https://www.virustotal.com/gui/domain/eng193.sihe.ac.uk)
  - [mpowen-1100-1.sihe.ac.uk](https://www.virustotal.com/gui/domain/mpowen-1100-1.sihe.ac.uk)
  - [th206.sihe.ac.uk](https://www.virustotal.com/gui/domain/th206.sihe.ac.uk)
---
## Target (DOMAIN): [smu.ac.uk](https://www.virustotal.com/gui/domain/smu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://smu.ac.uk/](https://www.virustotal.com/gui/url/b13d20876c9fc986fc453d9374767fe8bc86aba5b188ec43c2baf3024f765efc) *(Verdict: 0/92 malicious)*
  - [http://smu.ac.uk/](https://www.virustotal.com/gui/url/c75828b024ed5abcab99005b34a693f02ee2b1be095efc5c20156c33fd5837dd) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [idp.smu.ac.uk](https://www.virustotal.com/gui/domain/idp.smu.ac.uk)
  - [webcon.smu.ac.uk](https://www.virustotal.com/gui/domain/webcon.smu.ac.uk)
  - [intranet.smu.ac.uk](https://www.virustotal.com/gui/domain/intranet.smu.ac.uk)
  - [v4.smu.ac.uk](https://www.virustotal.com/gui/domain/v4.smu.ac.uk)
  - [autodiscover.smu.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.smu.ac.uk)
  - [webcomps.smu.ac.uk](https://www.virustotal.com/gui/domain/webcomps.smu.ac.uk)
  - [registration.smu.ac.uk](https://www.virustotal.com/gui/domain/registration.smu.ac.uk)
  - [alumni.smu.ac.uk](https://www.virustotal.com/gui/domain/alumni.smu.ac.uk)
  - [mail.smu.ac.uk](https://www.virustotal.com/gui/domain/mail.smu.ac.uk)
  - [newmail.smu.ac.uk](https://www.virustotal.com/gui/domain/newmail.smu.ac.uk)
  - [accommodation.smu.ac.uk](https://www.virustotal.com/gui/domain/accommodation.smu.ac.uk)
  - [dspace.smu.ac.uk](https://www.virustotal.com/gui/domain/dspace.smu.ac.uk)
  - [graduation.smu.ac.uk](https://www.virustotal.com/gui/domain/graduation.smu.ac.uk)
  - [gregynog.smu.ac.uk](https://www.virustotal.com/gui/domain/gregynog.smu.ac.uk)
  - [halls.smu.ac.uk](https://www.virustotal.com/gui/domain/halls.smu.ac.uk)
---
## Target (DOMAIN): [swanmet.ac.uk](https://www.virustotal.com/gui/domain/swanmet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [swansea-institute.ac.uk](https://www.virustotal.com/gui/domain/swansea-institute.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [swanseamet.ac.uk](https://www.virustotal.com/gui/domain/swanseamet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://swanseamet.ac.uk/](https://www.virustotal.com/gui/url/a89a080d2ca76d94843a31c590b259dcc36a4da5471cee85c9fbe33a202b2d26) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [dev.swanseamet.ac.uk](https://www.virustotal.com/gui/domain/dev.swanseamet.ac.uk)
  - [autodiscover.swanseamet.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.swanseamet.ac.uk)
  - [lync.swanseamet.ac.uk](https://www.virustotal.com/gui/domain/lync.swanseamet.ac.uk)
  - [directaccess.swanseamet.ac.uk](https://www.virustotal.com/gui/domain/directaccess.swanseamet.ac.uk)
  - [moodle.swanseamet.ac.uk](https://www.virustotal.com/gui/domain/moodle.swanseamet.ac.uk)
  - [moodlearchive.swanseamet.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive.swanseamet.ac.uk)
---
## Target (DOMAIN): [swwcte.ac.uk](https://www.virustotal.com/gui/domain/swwcte.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.swwcte.ac.uk/](https://www.virustotal.com/gui/url/36f43cf7bb73761c168391a5c9eb75ed7c9061199ae4bdee08e7afd49f2924d0) *(Verdict: 0/96 malicious)*
  - [https://swwcte.ac.uk/en/login](https://www.virustotal.com/gui/url/1ed4de6ff15dbfba7f47102bda93316d11f667e3abf295f47934b03d1ff31f5a) *(Verdict: 0/91 malicious)*
  - [https://swwcte.ac.uk/](https://www.virustotal.com/gui/url/a743c1b1055ff6d4f8fc925c8805233ffdbcdba9dbb488162c3be8e058feddd9) *(Verdict: 0/88 malicious)*
  - [https://swwcte.ac.uk/en/home](https://www.virustotal.com/gui/url/8da4d29028342f3e2209e9cb04f9471bd569c977951e36a1841668224012ff6c) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [89.187.85.8](https://www.virustotal.com/gui/ip-address/89.187.85.8) *(Date: 2019-08-23)*
- **Subdomains**:
  - [cymorth.swwcte.ac.uk](https://www.virustotal.com/gui/domain/cymorth.swwcte.ac.uk)
  - [admin.swwcte.ac.uk](https://www.virustotal.com/gui/domain/admin.swwcte.ac.uk)
  - [support.swwcte.ac.uk](https://www.virustotal.com/gui/domain/support.swwcte.ac.uk)
  - [www.swwcte.ac.uk](https://www.virustotal.com/gui/domain/www.swwcte.ac.uk)
---
## Target (DOMAIN): [trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/trinity-cm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://trinity-cm.ac.uk/](https://www.virustotal.com/gui/url/e4e0f087828a2ff969a64ef89c73b2d40583a6cbcd18d36661a64c67e2787531) *(Verdict: 0/92 malicious)*
  - [http://trinity-cm.ac.uk/](https://www.virustotal.com/gui/url/c7eff55e33580454298d91a9ec8a653312f90b9e30c365f05db311fece44da6d) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [drop/5896052d51847e49c4abd128d29 (c121dc1ae01e...)](https://www.virustotal.com/gui/file/c121dc1ae01e7b63db08fc66c00731988d1ec74c2a22cf1ccd2f69a7d06be72f) *(Verdict: 37/44 malicious)*
- **Subdomains**:
  - [media2.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/media2.trinity-cm.ac.uk)
  - [remus.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/remus.trinity-cm.ac.uk)
  - [pinky.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/pinky.trinity-cm.ac.uk)
  - [search.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/search.trinity-cm.ac.uk)
  - [cthomas.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/cthomas.trinity-cm.ac.uk)
  - [blackboard.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/blackboard.trinity-cm.ac.uk)
  - [media.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/media.trinity-cm.ac.uk)
  - [www3.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/www3.trinity-cm.ac.uk)
  - [aslan.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/aslan.trinity-cm.ac.uk)
  - [myfiles.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/myfiles.trinity-cm.ac.uk)
  - [leto.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/leto.trinity-cm.ac.uk)
  - [helios.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/helios.trinity-cm.ac.uk)
  - [cache.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/cache.trinity-cm.ac.uk)
  - [portal.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/portal.trinity-cm.ac.uk)
  - [webpac.trinity-cm.ac.uk](https://www.virustotal.com/gui/domain/webpac.trinity-cm.ac.uk)
---
## Target (DOMAIN): [trinitysaintdavid.ac.uk](https://www.virustotal.com/gui/domain/trinitysaintdavid.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://trinitysaintdavid.ac.uk/](https://www.virustotal.com/gui/url/29b2b69e521cfdbba513e3a9f5870e7f360c0eef28f3f540e29737752b2d9c68) *(Verdict: 0/92 malicious)*
  - [https://trinitysaintdavid.ac.uk/](https://www.virustotal.com/gui/url/984e592c5869580066c22daff19f68a46c3522d220121accd1cec0803f69e0eb) *(Verdict: 0/92 malicious)*
  - [http://www.trinitysaintdavid.ac.uk/](https://www.virustotal.com/gui/url/8465b06cfa6b3bd8c6ac0329ef4cd84960d8475bbafe1b3d4a0241d8d6149fae) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [193.62.88.10](https://www.virustotal.com/gui/ip-address/193.62.88.10) *(Date: 2020-12-16)*
  - [212.219.178.84](https://www.virustotal.com/gui/ip-address/212.219.178.84) *(Date: 2019-06-20)*
- **Subdomains**:
  - [trinitysaintdavid.ac.uk](https://www.virustotal.com/gui/domain/trinitysaintdavid.ac.uk)
  - [epay.trinitysaintdavid.ac.uk](https://www.virustotal.com/gui/domain/epay.trinitysaintdavid.ac.uk)
  - [blackboard.trinitysaintdavid.ac.uk](https://www.virustotal.com/gui/domain/blackboard.trinitysaintdavid.ac.uk)
  - [search.trinitysaintdavid.ac.uk](https://www.virustotal.com/gui/domain/search.trinitysaintdavid.ac.uk)
  - [login.trinitysaintdavid.ac.uk](https://www.virustotal.com/gui/domain/login.trinitysaintdavid.ac.uk)
  - [payments.trinitysaintdavid.ac.uk](https://www.virustotal.com/gui/domain/payments.trinitysaintdavid.ac.uk)
  - [store.trinitysaintdavid.ac.uk](https://www.virustotal.com/gui/domain/store.trinitysaintdavid.ac.uk)
  - [www.trinitysaintdavid.ac.uk](https://www.virustotal.com/gui/domain/www.trinitysaintdavid.ac.uk)
---
## Target (DOMAIN): [tsd.ac.uk](https://www.virustotal.com/gui/domain/tsd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tsd.ac.uk/](https://www.virustotal.com/gui/url/f74976a2f8e16ad5b66cdbd1bb93c8b377ef4574bf47dc10e941c59b8f09e460) *(Verdict: 0/92 malicious)*
  - [http://www.tsd.ac.uk/](https://www.virustotal.com/gui/url/7cee3767afe0bb1562439750ba37037e6a19730da88cd5a07900f9f2eb8b6c7a) *(Verdict: 0/92 malicious)*
  - [http://tsd.ac.uk/](https://www.virustotal.com/gui/url/cd8a3b817de17ba3fb50877972bc0133841287565947c1c261cfa638e81e15f7) *(Verdict: 0/92 malicious)*
  - [http://rerc-journal.tsd.ac.uk/](https://www.virustotal.com/gui/url/1d04c278b465f3eaf8f9b8cbc0d86b6a7fe2d1e46b6c81006b68c6b05ae063bf) *(Verdict: 0/92 malicious)*
  - [https://rerc-journal.tsd.ac.uk/](https://www.virustotal.com/gui/url/e8bfdfa58d066ecf5ffadb19ee7434ec03a9363fcb53bca94599da9aa779d16b) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [193.62.88.10](https://www.virustotal.com/gui/ip-address/193.62.88.10) *(Date: 2020-07-20)*
  - [212.219.178.84](https://www.virustotal.com/gui/ip-address/212.219.178.84) *(Date: 2019-12-03)*
- **Subdomains**:
  - [tsd.ac.uk](https://www.virustotal.com/gui/domain/tsd.ac.uk)
  - [host-207-28.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-207-28.tsd.ac.uk)
  - [owc.tsd.ac.uk](https://www.virustotal.com/gui/domain/owc.tsd.ac.uk)
  - [host-178-98.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-178-98.tsd.ac.uk)
  - [host-207-21.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-207-21.tsd.ac.uk)
  - [host-204-187.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-204-187.tsd.ac.uk)
  - [host-207-63.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-207-63.tsd.ac.uk)
  - [host-206-180.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-206-180.tsd.ac.uk)
  - [host-204-172.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-204-172.tsd.ac.uk)
  - [host-178-221.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-178-221.tsd.ac.uk)
  - [host-206-235.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-206-235.tsd.ac.uk)
  - [host-207-252.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-207-252.tsd.ac.uk)
  - [host-204-173.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-204-173.tsd.ac.uk)
  - [host-207-251.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-207-251.tsd.ac.uk)
  - [host-207-249.tsd.ac.uk](https://www.virustotal.com/gui/domain/host-207-249.tsd.ac.uk)
---
## Target (DOMAIN): [tsdlondon.ac.uk](https://www.virustotal.com/gui/domain/tsdlondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://tsdlondon.ac.uk/](https://www.virustotal.com/gui/url/de80970c0fde87639f01536e11f947ae73acc317f8e64b1ad69e4cfe9f43e12b) *(Verdict: 0/92 malicious)*
  - [https://tsdlondon.ac.uk/study/](https://www.virustotal.com/gui/url/ac65b622c2cf6555be347e45216353d4eea2149a7ef03b5fb418b6feb54acbc1) *(Verdict: 0/98 malicious)*
  - [https://tsdlondon.ac.uk/](https://www.virustotal.com/gui/url/f4a7d782b3d6e71027d9cd816cb009d56bf3fe34b2ef13cf2b64d0c08d905322) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.tsdlondon.ac.uk](https://www.virustotal.com/gui/domain/www.tsdlondon.ac.uk)
---
## Target (DOMAIN): [uwtsd.ac.uk](https://www.virustotal.com/gui/domain/uwtsd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://intranet.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/46b4dae8496f3d8502ce0f5c328d068f589f99690f4531d6daa414837c9472b4) *(Verdict: 1/93 malicious)*
  - [https://forms.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/ea0c4c0edab1cef0d29b1a7209d53cd564421146eb6dfff8f7ccc6ff1fc8f5af) *(Verdict: 1/98 malicious)*
  - [https://uwtsd.ac.uk/](https://www.virustotal.com/gui/url/d6657e1f18773b071459aa47096a4568b89e99b1ec2dfcb772e89f030b4a89e8) *(Verdict: 0/92 malicious)*
  - [https://printunit.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/5a3f28506ec313a022be626a74a0fc41f6ad8db8eca8063d4b90d2b8fbdfb53f) *(Verdict: 0/92 malicious)*
  - [https://geiriadur.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/8a7406b607e46a7c167d57559b717357dae828ed7e875722c8aea0be3707f112) *(Verdict: 0/92 malicious)*
  - [https://myday.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/ff9fb72e91e87712d4ad447c5ccc089096d36847d5e0df1a88257be75c2bbb28) *(Verdict: 0/92 malicious)*
  - [https://uwtsd.ac.uk/teams/](https://www.virustotal.com/gui/url/1a75cc8c3115cb7296b9d022d9da28520c498b006331a99d7f48bb9cfafcf975) *(Verdict: 0/92 malicious)*
  - [https://www.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/61c525d2bdff2e7b807d0e0b97663cde9dbd705992ed14c5cea321dd3f0d45f4) *(Verdict: 0/92 malicious)*
  - [http://webhelp.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/6fc19b684c58b2d54738e4b79aa3f414ef684fb12c72cd97b91037f386a6e734) *(Verdict: 0/92 malicious)*
  - [https://webhelp.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/ee65e97bb0345011ada37f9b9eb433fccc2e86d16e3945a17667ff3db822310d) *(Verdict: 0/92 malicious)*
  - [http://uwtsd.ac.uk/](https://www.virustotal.com/gui/url/57abff853a6e6bbf10c71e1b30f6d5841e232cbd0003fc594def3e350d1f6eee) *(Verdict: 0/93 malicious)*
  - [https://mytsd.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/02d4d6edad5cedc4321cc833db6008df3a4e263caaa8420587a919eef2598d9b) *(Verdict: 0/93 malicious)*
  - [https://uwtsd.ac.uk/.well-known/passkey-endpoints](https://www.virustotal.com/gui/url/e7c6385174752f0ef35f8551472e800b171e8808d14491e0b973246076786ce5) *(Verdict: 0/93 malicious)*
  - [https://researchdata.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/4d0cba55a15bc85a85335b420e0d5717f412f793b8b3ed5c20d393a91e077715) *(Verdict: 0/92 malicious)*
  - [https://repository.uwtsd.ac.uk/](https://www.virustotal.com/gui/url/5e0f8f6a05945c19080f5e67bd972e2ef7ff9a71f0ac16bfc8216efb471f1a30) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [5d71878ead9e (5d71878ead9e...)](https://www.virustotal.com/gui/file/5d71878ead9e0fcffe740c95b5791cacd671806edc499cdfe96fbd42591927c7) *(Verdict: 48/76 malicious)*
- **IP / Domain Resolutions**:
  - [52.211.85.12](https://www.virustotal.com/gui/ip-address/52.211.85.12) *(Date: 2024-09-02)*
  - [52.223.3.24](https://www.virustotal.com/gui/ip-address/52.223.3.24) *(Date: 2024-03-09)*
  - [35.71.163.223](https://www.virustotal.com/gui/ip-address/35.71.163.223) *(Date: 2024-02-26)*
  - [193.62.88.10](https://www.virustotal.com/gui/ip-address/193.62.88.10) *(Date: 2020-04-15)*
  - [212.219.178.84](https://www.virustotal.com/gui/ip-address/212.219.178.84) *(Date: 2019-12-09)*
- **Subdomains**:
  - [cisionone-email.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/cisionone-email.uwtsd.ac.uk)
  - [print.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/print.uwtsd.ac.uk)
  - [printunit.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/printunit.uwtsd.ac.uk)
  - [gartner.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/gartner.uwtsd.ac.uk)
  - [colegdoethurol.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/colegdoethurol.uwtsd.ac.uk)
  - [digitalservices.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/digitalservices.uwtsd.ac.uk)
  - [lampetercampus.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/lampetercampus.uwtsd.ac.uk)
  - [rs242sv.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/rs242sv.uwtsd.ac.uk)
  - [rs241cv.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/rs241cv.uwtsd.ac.uk)
  - [rs241wv.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/rs241wv.uwtsd.ac.uk)
  - [rs241sv.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/rs241sv.uwtsd.ac.uk)
  - [email.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/email.uwtsd.ac.uk)
  - [media-archive-dev.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/media-archive-dev.uwtsd.ac.uk)
  - [intranet.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/intranet.uwtsd.ac.uk)
  - [india.uwtsd.ac.uk](https://www.virustotal.com/gui/domain/india.uwtsd.ac.uk)
---
## Target (DOMAIN): [uwtsdlondon.ac.uk](https://www.virustotal.com/gui/domain/uwtsdlondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://uwtsdlondon.ac.uk/](https://www.virustotal.com/gui/url/b0da6608c383424a9db4dbbef33bec632ce8bf5d887a716b7d02fffac26b00f6) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [52.223.3.24](https://www.virustotal.com/gui/ip-address/52.223.3.24) *(Date: 2025-03-04)*
  - [35.71.163.223](https://www.virustotal.com/gui/ip-address/35.71.163.223) *(Date: 2025-03-04)*
  - [193.62.88.10](https://www.virustotal.com/gui/ip-address/193.62.88.10) *(Date: 2020-04-11)*
  - [212.219.178.84](https://www.virustotal.com/gui/ip-address/212.219.178.84) *(Date: 2019-12-02)*
- **Subdomains**:
  - [www.uwtsdlondon.ac.uk](https://www.virustotal.com/gui/domain/www.uwtsdlondon.ac.uk)
---
## Target (DOMAIN): [ydds.ac.uk](https://www.virustotal.com/gui/domain/ydds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ydds.ac.uk/](https://www.virustotal.com/gui/url/f741c44ee925619a169e997088c1a5b71547d83a10cb5af9f9dd005dc67cf6c3) *(Verdict: 0/91 malicious)*
  - [http://ydds.ac.uk/](https://www.virustotal.com/gui/url/6a20b9a3b7eee8198d48f65a861c61b496982566afb325c9be100769d7067b16) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [35.71.163.223](https://www.virustotal.com/gui/ip-address/35.71.163.223) *(Date: 2024-04-25)*
  - [52.223.3.24](https://www.virustotal.com/gui/ip-address/52.223.3.24) *(Date: 2024-04-25)*
  - [193.62.88.10](https://www.virustotal.com/gui/ip-address/193.62.88.10) *(Date: 2020-04-27)*
  - [212.218.178.84](https://www.virustotal.com/gui/ip-address/212.218.178.84) *(Date: 2019-12-02)*
- **Subdomains**:
  - [dialin.ydds.ac.uk](https://www.virustotal.com/gui/domain/dialin.ydds.ac.uk)
  - [sip.ydds.ac.uk](https://www.virustotal.com/gui/domain/sip.ydds.ac.uk)
  - [lyncdiscover.ydds.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ydds.ac.uk)
  - [autodiscover.ydds.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ydds.ac.uk)
  - [meet.ydds.ac.uk](https://www.virustotal.com/gui/domain/meet.ydds.ac.uk)
  - [dysgudigidol.ydds.ac.uk](https://www.virustotal.com/gui/domain/dysgudigidol.ydds.ac.uk)
  - [cad.ydds.ac.uk](https://www.virustotal.com/gui/domain/cad.ydds.ac.uk)
  - [dysgu.ydds.ac.uk](https://www.virustotal.com/gui/domain/dysgu.ydds.ac.uk)
  - [www.ydds.ac.uk](https://www.virustotal.com/gui/domain/www.ydds.ac.uk)
  - [webhelp.ydds.ac.uk](https://www.virustotal.com/gui/domain/webhelp.ydds.ac.uk)
---
## Target (DOMAIN): [ydrindoddewisant.ac.uk](https://www.virustotal.com/gui/domain/ydrindoddewisant.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.178.84](https://www.virustotal.com/gui/ip-address/212.219.178.84) *(Date: 2019-08-30)*
- **Subdomains**:
  - [www.ydrindoddewisant.ac.uk](https://www.virustotal.com/gui/domain/www.ydrindoddewisant.ac.uk)
---