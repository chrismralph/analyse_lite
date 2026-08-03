# GTI Analysis Report
Generated on: 2026-07-31 13:23:18


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Infrastructure

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation based on telemetry collected from VirusTotal/GTI regarding primary educational domains within the UK academic landscape: [hungerford.ac.uk](https://www.virustotal.com/gui/domain/hungerford.ac.uk), [itnow.ac.uk](https://www.virustotal.com/gui/domain/itnow.ac.uk), [newbury-college.ac.uk](https://www.virustotal.com/gui/domain/newbury-college.ac.uk), [thatcham.ac.uk](https://www.virustotal.com/gui/domain/thatcham.ac.uk), and [ucn.ac.uk](https://www.virustotal.com/gui/domain/ucn.ac.uk).

While all top-level target domains maintain clean vendor detection scores (0/91 security vendors flagging, evaluated as **UNDETECTED**), multi-layered telemetry reveals high-risk malicious artifacts directly communicating with infrastructure associated with [newbury-college.ac.uk](https://www.virustotal.com/gui/domain/newbury-college.ac.uk). Specifically, executable malware payloads—including user temp execution files and dropped binary payloads—were observed actively interacting with the network footprint of this academic institution. 

The overall threat posture demonstrates that while target web properties are not currently flagged as malicious hosting sites on major reputation engines, underlying or associated endpoint assets remain exposed to active malware execution and staging. Immediate proactive containment and host-level threat hunting are required to eliminate lingering compromise vectors.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis
No specific named Threat Actors (e.g., APT groups) or structured, named Campaigns are explicitly linked in the provided engine telemetry. However, analysis of the observed artifacts and behavioral patterns highlights key adversary Tactics, Techniques, and Procedures (TTPs):

* **Payload Execution in Temporary Directories (T1036 / T1543):** The detection of [C:\Users\user\AppData\Local\Temp\zayileju.exe (7338286a5920...)](https://www.virustotal.com/gui/file/7338286a59200ff1adf1d21f91e0111f68973656465106b88268d1e644f6e63c) highlights adversary activity staging executables within unprivileged user write locations (`%TEMP%`). This is a classic indicator of initial access via phishing emails, malicious web downloads, or secondary payload drop operations.
* **Payload Dropping & Staging (T1105):** The secondary artifact [drop/8919c3ef08ecd21c55a7af41b6d (90b76f70219e...)](https://www.virustotal.com/gui/file/90b76f70219e6933c94aaf53d8e795e9dc7fff31fa3aa357a26c23ed775adf5a) signifies a multi-stage execution flow where primary loaders drop secondary binary payloads to execute modular malware components (such as info-stealers or remote access trojans).
* **Domain Trust Abuse / Living-off-the-Land Infrastructure:** Adversaries routinely target high-reputation `.ac.uk` educational domains to bypass email gateway filters, conduct drive-by downloads, or leverage institutional systems for command-and-control (C2) or staging operations.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Threat Hunting & Containment:**
   * Query EDR / SIEM solutions immediately for execution paths involving `zayileju.exe` or temporary dropped files under `%APPDATA%\Local\Temp\`.
   * Isolate any hosts where binary hashes matching [C:\Users\user\AppData\Local\Temp\zayileju.exe (7338286a5920...)](https://www.virustotal.com/gui/file/7338286a59200ff1adf1d21f91e0111f68973656465106b88268d1e644f6e63c) or [drop/8919c3ef08ecd21c55a7af41b6d (90b76f70219e...)](https://www.virustotal.com/gui/file/90b76f70219e6933c94aaf53d8e795e9dc7fff31fa3aa357a26c23ed775adf5a) are discovered.

2. **Perimeter Network & Web Server Audit:**
   * Audit IIS/Apache web logs for [newbury-college.ac.uk](https://www.virustotal.com/gui/domain/newbury-college.ac.uk) for unauthorized POST requests, file upload attempts, or webshell installations.
   * Inspect endpoints communicating out to non-academic IP resolutions that historically resolved to target domain infrastructure (e.g., [103.77.224.70](https://www.virustotal.com/gui/ip-address/103.77.224.70) and [37.220.92.246](https://www.virustotal.com/gui/ip-address/37.220.92.246)).

3. **YARA Rule Deployment:**
   Deploy the custom YARA rules below across enterprise endpoints and email gateway attachment scanners to detect active malware variants.

### YARA Rules Syntax

```yara
rule Detect_Malicious_Exe_Zayileju {
    meta:
        description = "Detects zayileju.exe executable associated with compromised endpoint activity"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "7338286a59200ff1adf1d21f91e0111f68973656465106b88268d1e644f6e63c"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $str1 = "zayileju.exe" ascii wide nocase
    condition:
        $mz at 0 and $str1
}

rule Detect_Dropped_Malware_Payload {
    meta:
        description = "Detects dropped secondary binary payload artifact identified in domain communication telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "90b76f70219e6933c94aaf53d8e795e9dc7fff31fa3aa357a26c23ed775adf5a"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $drop_path = "drop/8919c3ef08ecd21c55a7af41b6d" ascii wide
    condition:
        $mz at 0 or $drop_path
}
```

### Network Blocklist Candidates

#### IP Address Indicators
* [103.77.224.70](https://www.virustotal.com/gui/ip-address/103.77.224.70) *(Historical domain resolution)*
* [37.220.92.246](https://www.virustotal.com/gui/ip-address/37.220.92.246) *(Historical domain resolution)*
* [212.219.143.103](https://www.virustotal.com/gui/ip-address/212.219.143.103) *(JANET Infrastructure resolution)*
* [212.219.143.99](https://www.virustotal.com/gui/ip-address/212.219.143.99)
* [212.219.143.98](https://www.virustotal.com/gui/ip-address/212.219.143.98)
* [212.219.143.100](https://www.virustotal.com/gui/ip-address/212.219.143.100)
* [212.219.143.108](https://www.virustotal.com/gui/ip-address/212.219.143.108)
* [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)
* [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)
* [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)
* [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144)

---

## IV. Key Threats Identified

The following malicious files were observed communicating with domain infrastructure analyzed in this report:

### High / Critical Severity Threats

1. **[C:\Users\user\AppData\Local\Temp\zayileju.exe (7338286a5920...)](https://www.virustotal.com/gui/file/7338286a59200ff1adf1d21f91e0111f68973656465106b88268d1e644f6e63c)**
   * **Verdict / Severity:** Malicious (**47/72** vendor detection ratio) — **HIGH / CRITICAL**
   * **File Path / Context:** Executing from user Local Temp directory (`C:\Users\user\AppData\Local\Temp\zayileju.exe`).
   * **Associated Infrastructure:** Communicating directly with network channels tied to [newbury-college.ac.uk](https://www.virustotal.com/gui/domain/newbury-college.ac.uk).
   * **Threat Analysis:** High detection rates across leading security vendors confirm this file as a core malicious executable. Staging within `%TEMP%` indicates automated dropping or user-assisted execution via web browser download or spear-phishing payload execution.

2. **[drop/8919c3ef08ecd21c55a7af41b6d (90b76f70219e...)](https://www.virustotal.com/gui/file/90b76f70219e6933c94aaf53d8e795e9dc7fff31fa3aa357a26c23ed775adf5a)**
   * **Verdict / Severity:** Malicious (**39/44** vendor detection ratio) — **HIGH / CRITICAL**
   * **File Path / Context:** Staged/dropped artifact path (`drop/8919c3ef08ecd21c55a7af41b6d`).
   * **Associated Infrastructure:** Communicating artifact tied to [newbury-college.ac.uk](https://www.virustotal.com/gui/domain/newbury-college.ac.uk).
   * **Threat Analysis:** With 39 vendor flags, this dropped file constitutes a secondary payload dropped during malware execution routines. It likely functions as a persistence mechanism, stealer module, or backdoor component.

---

## V. Undetected/Benign Observations

### Primary Target Domains
All primary domain targets evaluated in this investigation yielded a vendor verdict of **0/91** security vendor flags (Severity: **NONE**):
* [hungerford.ac.uk](https://www.virustotal.com/gui/domain/hungerford.ac.uk)
* [itnow.ac.uk](https://www.virustotal.com/gui/domain/itnow.ac.uk)
* [newbury-college.ac.uk](https://www.virustotal.com/gui/domain/newbury-college.ac.uk)
* [thatcham.ac.uk](https://www.virustotal.com/gui/domain/thatcham.ac.uk)
* [ucn.ac.uk](https://www.virustotal.com/gui/domain/ucn.ac.uk)

### Verified Benign Artifacts & Web Resources
* **Public Institutional Document:** [/documents-and-transparency-information/235-annual-accountability-statement/file (386937e19986...)](https://www.virustotal.com/gui/file/386937e19986202a6ce09984c2f6fb85fa3033afadaa521d955046bf1ac404dc) — Flagged **0/76** malicious. This file represents an institutional PDF/accountability report hosted legitimately on [newbury-college.ac.uk](https://www.virustotal.com/gui/domain/newbury-college.ac.uk).
* **Target URLs Analyzed:** Standard institutional web pages associated with course listings, transparency reports, and visitor portals were verified clean, including:
  * [https://newbury-college.ac.uk/news-events/events](https://www.virustotal.com/gui/url/031ab53a2f493541b995caab997154b7378a42a5237cb9c1ab88d7f0d6c92cc6) (0/92)
  * [https://www.newbury-college.ac.uk/](https://www.virustotal.com/gui/url/847390b96f8fffc4c522b57e33194e82d99f5961a4cfebe43ad159665a210c09) (0/92)
  * [https://newbury-college.ac.uk/](https://www.virustotal.com/gui/url/ddb68ef556ba77cde354150ba6e1e8d9c86dc8e62c565d89c0406654f325405b) (0/92)
  * [http://newbury-college.ac.uk/](https://www.virustotal.com/gui/url/f3ecf9f51efed9ad68a394d85aad39d6d42f4c757a606400a48efc00fce8d212) (0/92)
  * [https://newbury-college.ac.uk/facilities](https://www.virustotal.com/gui/url/707378a552a0a2436197235bac348b1a1049e655fa620a64aa775be43ddb6b30) (0/95)
  * [http://www.newbury-college.ac.uk/](https://www.virustotal.com/gui/url/183a0c9029a42496bf6dd1c66c8e1141e94967076d69421b7f7d09a76c4ddb05) (0/95)
  * [https://newbury-college.ac.uk/visitors](https://www.virustotal.com/gui/url/3826134fcaacd0a27e9baec9987ba4c4ecf3924629182374a5bae3e34f1721b2) (0/98)
  * [https://newbury-college.ac.uk/courses/health-social-care-and-counselling/access-to-he-nursing-and-midwifery-level-3-diploma](https://www.virustotal.com/gui/url/b98b10f8d6b8cbfea295af529732cf42b0e89d5559a2aad1391af20cd26f5399) (0/96)
  * [https://newbury-college.ac.uk/higher/apprenticeships/degree-apprenticeships?highlight=WyJkZWdyZWUiLCJkZWdyZWUncyIsImFwcHJlbnRpY2VzaGlwcyIsIidhcHByZW50aWNlc2hpcHMiLCJkZWdyZWUgYXBwcmVudGljZXNoaXBzIl0=&utm_source=linkedin&utm_medium=message&utm_campaign=business](https://www.virustotal.com/gui/url/92bd66318ec9f87a080c5307f9042e7f54618a9d49b529a5bd4122811e428d54) (0/96)
  * [https://newbury-college.ac.uk/news-events/events/event/232-elevate-your-workforce](https://www.virustotal.com/gui/url/48d97a6afe7610d8e6b528307d2e2fb773c24bd7da7a16be68094ff31156b3c6) (0/96)
  * [https://newbury-college.ac.uk/documents-and-transparency-information/247-strategy-2021-2024-summary/](https://www.virustotal.com/gui/url/06c7d0d68f1b0f847015ab76b2e220e5fe2f6d6736a648f234f56977df22ee74) (0/94)
  * [https://newbury-college.ac.uk/documents-and-transparency-information/247-strategy-2021-2024-summary/file](https://www.virustotal.com/gui/url/bb8ddc91a08aeab5d8d20f2a87f9c0fb941f374fdda556e5b455808476a180b4) (0/94)
  * [https://newbury-college.ac.uk/courses/engineering/product-design-and-development-engineer-degree-apprenticeship-level-6](https://www.virustotal.com/gui/url/446093e2481c83553d9656ced10143147d2d066b83870c0124787a582e6572b3) (0/95)
  * [https://newbury-college.ac.uk/policies/77-conflict-of-interest-policy](https://www.virustotal.com/gui/url/4bb3be7a279ab8ed8e7d951a6ecd37e43b511ac9a6b4eb05bee7c155e0d49bb1) (0/92)
  * [https://newbury-college.ac.uk/audited-financial-statements/182-audited-financial-statements-2021-202](https://www.virustotal.com/gui/url/a44575a51227fe19292494a18c7737346afb79535f576d0aacb10fe7ab4c303f) (0/93)
  * [http://ucn.ac.uk/](https://www.virustotal.com/gui/url/5e7adc7770ea9795d046e259cf1e03131366aecf808e2e8b485df4235ce637a5) (0/93)

### Institutional Subdomains
Subdomain enumerations for [newbury-college.ac.uk](https://www.virustotal.com/gui/domain/newbury-college.ac.uk) and [ucn.ac.uk](https://www.virustotal.com/gui/domain/ucn.ac.uk) represent standard academic administrative, identity, and remote learning infrastructure:
* [dashboard.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/dashboard.newbury-college.ac.uk)
* [3871227.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/3871227.newbury-college.ac.uk)
* [sp.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/sp.newbury-college.ac.uk)
* [myhrhub.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/myhrhub.newbury-college.ac.uk)
* [studyonline.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/studyonline.newbury-college.ac.uk)
* [ls.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/ls.newbury-college.ac.uk)
* [lyncdiscover.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.newbury-college.ac.uk)
* [enterpriseenrollment.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.newbury-college.ac.uk)
* [sip.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/sip.newbury-college.ac.uk)
* [link.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/link.newbury-college.ac.uk)
* [autodiscover.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.newbury-college.ac.uk)
* [wf.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/wf.newbury-college.ac.uk)
* [nps.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/nps.newbury-college.ac.uk)
* [365.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/365.newbury-college.ac.uk)
* [pages.ucn.ac.uk](https://www.virustotal.com/gui/domain/pages.ucn.ac.uk)
* [www.ucn.ac.uk](https://www.virustotal.com/gui/domain/www.ucn.ac.uk)

---

## Target (DOMAIN): [hungerford.ac.uk](https://www.virustotal.com/gui/domain/hungerford.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.143.103](https://www.virustotal.com/gui/ip-address/212.219.143.103) *(Date: 2020-12-03)*
---
## Target (DOMAIN): [itnow.ac.uk](https://www.virustotal.com/gui/domain/itnow.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [newbury-college.ac.uk](https://www.virustotal.com/gui/domain/newbury-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://newbury-college.ac.uk/news-events/events](https://www.virustotal.com/gui/url/031ab53a2f493541b995caab997154b7378a42a5237cb9c1ab88d7f0d6c92cc6) *(Verdict: 0/92 malicious)*
  - [https://www.newbury-college.ac.uk/](https://www.virustotal.com/gui/url/847390b96f8fffc4c522b57e33194e82d99f5961a4cfebe43ad159665a210c09) *(Verdict: 0/92 malicious)*
  - [https://newbury-college.ac.uk/](https://www.virustotal.com/gui/url/ddb68ef556ba77cde354150ba6e1e8d9c86dc8e62c565d89c0406654f325405b) *(Verdict: 0/92 malicious)*
  - [http://newbury-college.ac.uk/](https://www.virustotal.com/gui/url/f3ecf9f51efed9ad68a394d85aad39d6d42f4c757a606400a48efc00fce8d212) *(Verdict: 0/92 malicious)*
  - [https://newbury-college.ac.uk/facilities](https://www.virustotal.com/gui/url/707378a552a0a2436197235bac348b1a1049e655fa620a64aa775be43ddb6b30) *(Verdict: 0/95 malicious)*
  - [http://www.newbury-college.ac.uk/](https://www.virustotal.com/gui/url/183a0c9029a42496bf6dd1c66c8e1141e94967076d69421b7f7d09a76c4ddb05) *(Verdict: 0/95 malicious)*
  - [https://newbury-college.ac.uk/visitors](https://www.virustotal.com/gui/url/3826134fcaacd0a27e9baec9987ba4c4ecf3924629182374a5bae3e34f1721b2) *(Verdict: 0/98 malicious)*
  - [https://newbury-college.ac.uk/courses/health-social-care-and-counselling/access-to-he-nursing-and-midwifery-level-3-diploma](https://www.virustotal.com/gui/url/b98b10f8d6b8cbfea295af529732cf42b0e89d5559a2aad1391af20cd26f5399) *(Verdict: 0/96 malicious)*
  - [https://newbury-college.ac.uk/higher/apprenticeships/degree-apprenticeships?highlight=WyJkZWdyZWUiLCJkZWdyZWUncyIsImFwcHJlbnRpY2VzaGlwcyIsIidhcHByZW50aWNlc2hpcHMiLCJkZWdyZWUgYXBwcmVudGljZXNoaXBzIl0=&utm_source=linkedin&utm_medium=message&utm_campaign=business](https://www.virustotal.com/gui/url/92bd66318ec9f87a080c5307f9042e7f54618a9d49b529a5bd4122811e428d54) *(Verdict: 0/96 malicious)*
  - [https://newbury-college.ac.uk/news-events/events/event/232-elevate-your-workforce](https://www.virustotal.com/gui/url/48d97a6afe7610d8e6b528307d2e2fb773c24bd7da7a16be68094ff31156b3c6) *(Verdict: 0/96 malicious)*
  - [https://newbury-college.ac.uk/documents-and-transparency-information/247-strategy-2021-2024-summary/](https://www.virustotal.com/gui/url/06c7d0d68f1b0f847015ab76b2e220e5fe2f6d6736a648f234f56977df22ee74) *(Verdict: 0/94 malicious)*
  - [https://newbury-college.ac.uk/documents-and-transparency-information/247-strategy-2021-2024-summary/file](https://www.virustotal.com/gui/url/bb8ddc91a08aeab5d8d20f2a87f9c0fb941f374fdda556e5b455808476a180b4) *(Verdict: 0/94 malicious)*
  - [https://newbury-college.ac.uk/courses/engineering/product-design-and-development-engineer-degree-apprenticeship-level-6](https://www.virustotal.com/gui/url/446093e2481c83553d9656ced10143147d2d066b83870c0124787a582e6572b3) *(Verdict: 0/95 malicious)*
  - [https://newbury-college.ac.uk/policies/77-conflict-of-interest-policy](https://www.virustotal.com/gui/url/4bb3be7a279ab8ed8e7d951a6ecd37e43b511ac9a6b4eb05bee7c155e0d49bb1) *(Verdict: 0/92 malicious)*
  - [https://newbury-college.ac.uk/audited-financial-statements/182-audited-financial-statements-2021-202](https://www.virustotal.com/gui/url/a44575a51227fe19292494a18c7737346afb79535f576d0aacb10fe7ab4c303f) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [/documents-and-transparency-information/235-annual-accountability-statement/file (386937e19986...)](https://www.virustotal.com/gui/file/386937e19986202a6ce09984c2f6fb85fa3033afadaa521d955046bf1ac404dc) *(Verdict: 0/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\zayileju.exe (7338286a5920...)](https://www.virustotal.com/gui/file/7338286a59200ff1adf1d21f91e0111f68973656465106b88268d1e644f6e63c) *(Verdict: 47/72 malicious)*
  - [drop/8919c3ef08ecd21c55a7af41b6d (90b76f70219e...)](https://www.virustotal.com/gui/file/90b76f70219e6933c94aaf53d8e795e9dc7fff31fa3aa357a26c23ed775adf5a) *(Verdict: 39/44 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.70](https://www.virustotal.com/gui/ip-address/103.77.224.70) *(Date: 2021-05-25)*
  - [37.220.92.246](https://www.virustotal.com/gui/ip-address/37.220.92.246) *(Date: 2019-12-01)*
  - [212.219.143.99](https://www.virustotal.com/gui/ip-address/212.219.143.99) *(Date: 2016-05-31)*
  - [212.219.143.98](https://www.virustotal.com/gui/ip-address/212.219.143.98) *(Date: 2015-08-06)*
  - [212.219.143.100](https://www.virustotal.com/gui/ip-address/212.219.143.100) *(Date: 2015-06-12)*
- **Subdomains**:
  - [dashboard.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/dashboard.newbury-college.ac.uk)
  - [3871227.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/3871227.newbury-college.ac.uk)
  - [newbury-college.ac.uk](https://www.virustotal.com/gui/domain/newbury-college.ac.uk)
  - [sp.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/sp.newbury-college.ac.uk)
  - [myhrhub.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/myhrhub.newbury-college.ac.uk)
  - [studyonline.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/studyonline.newbury-college.ac.uk)
  - [ls.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/ls.newbury-college.ac.uk)
  - [lyncdiscover.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.newbury-college.ac.uk)
  - [enterpriseenrollment.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.newbury-college.ac.uk)
  - [sip.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/sip.newbury-college.ac.uk)
  - [link.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/link.newbury-college.ac.uk)
  - [autodiscover.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.newbury-college.ac.uk)
  - [wf.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/wf.newbury-college.ac.uk)
  - [nps.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/nps.newbury-college.ac.uk)
  - [365.newbury-college.ac.uk](https://www.virustotal.com/gui/domain/365.newbury-college.ac.uk)
---
## Target (DOMAIN): [thatcham.ac.uk](https://www.virustotal.com/gui/domain/thatcham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ucn.ac.uk](https://www.virustotal.com/gui/domain/ucn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ucn.ac.uk/](https://www.virustotal.com/gui/url/5e7adc7770ea9795d046e259cf1e03131366aecf808e2e8b485df4235ce637a5) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.143.108](https://www.virustotal.com/gui/ip-address/212.219.143.108) *(Date: 2021-05-07)*
  - [212.219.143.103](https://www.virustotal.com/gui/ip-address/212.219.143.103) *(Date: 2021-05-04)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2019-12-11)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2019-12-11)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2019-12-11)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2019-12-11)*
- **Subdomains**:
  - [pages.ucn.ac.uk](https://www.virustotal.com/gui/domain/pages.ucn.ac.uk)
  - [www.ucn.ac.uk](https://www.virustotal.com/gui/domain/www.ucn.ac.uk)
---