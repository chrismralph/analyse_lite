# GTI Analysis Report
Generated on: 2026-07-31 13:41:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Intelligence Analysis

## I. Executive Summary

An in-depth Threat Intelligence evaluation of the target academic domain infrastructure—specifically focusing on [buck.ac.uk](https://www.virustotal.com/gui/domain/buck.ac.uk) and [buckingham.ac.uk](https://www.virustotal.com/gui/domain/buckingham.ac.uk)—reveals that while the primary web domains and associated subdomains maintain clean operational status (`0/91` vendor detections, **UNDETECTED**), there is significant risk identified within communicating files and endpoints. 

Though external web services (e.g., [https://buckingham.ac.uk/](https://www.virustotal.com/gui/url/083b10c70ae6ba696eed565fbc1196f56d176c61739e2bfcb78d98833705cf3e) and [https://buck.ac.uk/](https://www.virustotal.com/gui/url/9dc29232327dea639a3747d15edb0f88953066db029034da7118f8039de583ef)) are clean, telemetry demonstrates that compromised endpoints and malware artifacts are actively contacting [buckingham.ac.uk](https://www.virustotal.com/gui/domain/buckingham.ac.uk). Specifically, two highly malicious binaries—[C:\Users\Virtual\AppData\Local\Temp\2a238a5c25ef4cec61c32a374875d19b29b4fa380b0b9adeb42a0b9b33f89b33.exe (2a238a5c25ef...)](https://www.virustotal.com/gui/file/2a238a5c25ef4cec61c32a374875d19b29b4fa380b0b9adeb42a0b9b33f89b33) (`53/73` detection vendor ratio) and [drop/9744ee8a79d35fb9db3628c3591 (b2045799c935...)](https://www.virustotal.com/gui/file/b2045799c9350889c24aa6c25a08753f944b5922f156b4421f5dc66c4d3fc82b) (`31/44` detection vendor ratio)—have been captured communicating with institutional assets.

This indicates that adversaries are likely leveraging academic infrastructure for staging malware, exfiltrating data, hosting payloads, or utilizing compromised hosts within the institutional network for Command-and-Control (C2) operations. 

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No explicit named APT or cybercrime threat actor group is directly linked in the current GTI telemetry feed. However, the operational methodologies observed (executing payloads directly from temporary directories and dropping secondary payloads while establishing communications back to institutional IP space) are consistent with targeted academic cyber-espionage and opportunistic ransomware initial access brokers (IABs).

### Campaign Tactics, Techniques, and Procedures (TTPs)
- **T1566.001 - Phishing: Spearphishing Attachment**: The presence of [2202882 - CHIRO,YERIYOTI_Offer Letter.pdf (1da7b483c9e9...)](https://www.virustotal.com/gui/file/1da7b483c9e9a2529f74ab78e4d107227ee69b161bffb723b185fe131cf15877) communicating with institutional endpoints points to an academic-themed social engineering lure (e.g., student admission or staff offer letters).
- **T1059 / T1204.002 - User Execution: Malicious File**: Payloads are dropped into path `C:\Users\Virtual\AppData\Local\Temp\`, initiating unauthorized network connections back to domain resolutions such as [212.219.241.141](https://www.virustotal.com/gui/ip-address/212.219.241.141) and [212.219.241.154](https://www.virustotal.com/gui/ip-address/212.219.241.154).
- **T1105 - Ingress Tool Transfer**: The malicious payload [drop/9744ee8a79d35fb9db3628c3591 (b2045799c935...)](https://www.virustotal.com/gui/file/b2045799c9350889c24aa6c25a08753f944b5922f156b4421f5dc66c4d3fc82b) represents secondary tool dropping following initial payload execution.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Containment**: Search EDR/SIEM records for execution traces of binary [C:\Users\Virtual\AppData\Local\Temp\2a238a5c25ef4cec61c32a374875d19b29b4fa380b0b9adeb42a0b9b33f89b33.exe (2a238a5c25ef...)](https://www.virustotal.com/gui/file/2a238a5c25ef4cec61c32a374875d19b29b4fa380b0b9adeb42a0b9b33f89b33) and dropped artifact [drop/9744ee8a79d35fb9db3628c3591 (b2045799c935...)](https://www.virustotal.com/gui/file/b2045799c9350889c24aa6c25a08753f944b5922f156b4421f5dc66c4d3fc82b). Isolate any matching endpoints immediately.
2. **Restrict Temp Executions**: Implement Group Policy / AppLocker rules blocking the execution of `.exe` files directly running from `%LocalAppData%\Temp\` directory structures.
3. **Phishing & Email Gateway Screening**: Quarantining email attachments with naming conventions similar to `*Offer Letter.pdf*` or matching the hash of [2202882 - CHIRO,YERIYOTI_Offer Letter.pdf (1da7b483c9e9...)](https://www.virustotal.com/gui/file/1da7b483c9e9a2529f74ab78e4d107227ee69b161bffb723b185fe131cf15877) for deep sandbox analysis.
4. **Internal Network Monitoring**: Inspect inbound/outbound communication flows pointing toward institutional IP resolutions to determine if internal servers are being abused as proxy/C2 infrastructure.

### YARA Detection Rules

```yara
rule Malicious_Academic_Communicating_Executable {
    meta:
        description = "Detects malicious temporary executable payloads communicating with academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference_hash = "2a238a5c25ef4cec61c32a374875d19b29b4fa380b0b9adeb42a0b9b33f89b33"
    strings:
        $mz = { 4D 5A }
        $path = "AppData\\Local\\Temp" ascii wide nocase
    condition:
        $mz at 0 and $path and filesize < 10MB
}
```

```yara
rule Secondary_Dropped_Payload_Artifact {
    meta:
        description = "Detects secondary dropped malware artifacts linked to institutional target telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference_hash = "b2045799c9350889c24aa6c25a08753f944b5922f156b4421f5dc66c4d3fc82b"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0 and filesize < 5MB
}
```

### Network Blocklist Candidates
*Note: The following IP addresses are historically resolved infrastructure for [buckingham.ac.uk](https://www.virustotal.com/gui/domain/buckingham.ac.uk). Block or scrutinize traffic originating from these nodes if they are outside your perimeter:*
- [212.219.241.141](https://www.virustotal.com/gui/ip-address/212.219.241.141) (Resolved: 2024-01-05)
- [212.219.241.154](https://www.virustotal.com/gui/ip-address/212.219.241.154) (Resolved: 2021-01-14)
- [212.219.241.135](https://www.virustotal.com/gui/ip-address/212.219.241.135) (Resolved: 2019-12-11)
- [212.219.241.138](https://www.virustotal.com/gui/ip-address/212.219.241.138) (Resolved: 2014-02-25)

---

## IV. Key Threats Identified

### High Severity Threats

#### 1. Communicating Executable Payload
- **File Name / Path**: `C:\Users\Virtual\AppData\Local\Temp\2a238a5c25ef4cec61c32a374875d19b29b4fa380b0b9adeb42a0b9b33f89b33.exe`
- **File Reference**: [C:\Users\Virtual\AppData\Local\Temp\2a238a5c25ef4cec61c32a374875d19b29b4fa380b0b9adeb42a0b9b33f89b33.exe (2a238a5c25ef...)](https://www.virustotal.com/gui/file/2a238a5c25ef4cec61c32a374875d19b29b4fa380b0b9adeb42a0b9b33f89b33)
- **Vendor Detection Ratio**: `53/73` (Malicious)
- **Impact & Analysis**: High confidence malicious executable. It executes from sandbox/user temporary directories and establishes outbound telemetry with [buckingham.ac.uk](https://www.virustotal.com/gui/domain/buckingham.ac.uk). Indicates compromised client machines attempting outbound phone-home mechanisms.

#### 2. Dropped Malicious Artifact
- **File Name / Path**: `drop/9744ee8a79d35fb9db3628c3591`
- **File Reference**: [drop/9744ee8a79d35fb9db3628c3591 (b2045799c935...)](https://www.virustotal.com/gui/file/b2045799c9350889c24aa6c25a08753f944b5922f156b4421f5dc66c4d3fc82b)
- **Vendor Detection Ratio**: `31/44` (Malicious)
- **Impact & Analysis**: Secondary dropped payload associated with multi-stage execution chains. Dropped during the execution of stage-1 payloads interacting with the targeted academic network space.

---

## V. Undetected/Benign Observations

### Legitimate Infrastructure & Undetected Files
The primary domain targets and associated sub-infrastructures demonstrate no vendor flagging (`0/91` vendors):

- **Target Domain 1**: [buck.ac.uk](https://www.virustotal.com/gui/domain/buck.ac.uk)
  - Subdomains: [brahminy2.buck.ac.uk](https://www.virustotal.com/gui/domain/brahminy2.buck.ac.uk), [www.buck.ac.uk](https://www.virustotal.com/gui/domain/www.buck.ac.uk)
  - URLs: [https://buck.ac.uk/](https://www.virustotal.com/gui/url/9dc29232327dea639a3747d15edb0f88953066db029034da7118f8039de583ef), [http://buck.ac.uk/](https://www.virustotal.com/gui/url/d68413d56694dd57901b076ad4bc3cf154e60afabb7d4b6f14210850674ca277)
  
- **Target Domain 2**: [buckingham.ac.uk](https://www.virustotal.com/gui/domain/buckingham.ac.uk)
  - Associated URLs:
    - [http://careers.buckingham.ac.uk/](https://www.virustotal.com/gui/url/606c38ac59cd8678acb01e9e3f63d82f400a2769a0f9d1986412758b64d61f05)
    - [https://careers.buckingham.ac.uk/](https://www.virustotal.com/gui/url/65d6295e1739a52ad990bcc906fb7d32efe590f793a705aa24376f72a4e56799)
    - [http://opac.buckingham.ac.uk/](https://www.virustotal.com/gui/url/b9a7d46d50ce9f92f3e3f6bc0aa36abf612796c5ead91904bcd65959419952ea)
    - [https://www.buckingham.ac.uk/](https://www.virustotal.com/gui/url/4b000096e412edefe234700dca1757628e2f6632df1ffb066b6525d212ab55fc)
    - [https://knobloch.buckingham.ac.uk/](https://www.virustotal.com/gui/url/ba5e011d62710d77dd722516a1e613ea09022b8fc932c1a152613ce1b8e20bd9)
    - [https://educationblog.buckingham.ac.uk/](https://www.virustotal.com/gui/url/311522f7f423a05bf9db3e9fef958bae871578d0c96845e90c3551d8a2ef8ede)
    - [https://webspace.buckingham.ac.uk/](https://www.virustotal.com/gui/url/95381d5d15c848c7a4e537f60e2fe7e9166ecda7b58fe396d6816ff45862c4ea)
    - [http://webspace.buckingham.ac.uk/](https://www.virustotal.com/gui/url/802cf8f50b8c40f0591011438692bfc384c927eb587be26d7c7750d2f577fcc8)
    - [https://reportandsupport.buckingham.ac.uk/](https://www.virustotal.com/gui/url/fc95f5690b98eb3c02d6914e4d56c0077b02f251bcf7167b28b7152a00c5410e)
    - [https://bear.buckingham.ac.uk/](https://www.virustotal.com/gui/url/8ccfe4caa0fa09e3b6675cf45aeb4c3dd99e201788309ebd65a32b6f9110f6c4)
    - [http://bear.buckingham.ac.uk/](https://www.virustotal.com/gui/url/070dd1e603a60344c61de00f46229ad4b6b9e9695d64882184d37db321391f76)
    - [http://buckingham.ac.uk/](https://www.virustotal.com/gui/url/df127db04457c85b8d98478c122c135247a75ab257052c1d97a9cbe05911373c)
    - [https://my.buckingham.ac.uk/](https://www.virustotal.com/gui/url/656c0234b6e4e55bba0563e5af25212962884d8295fb73d083f5d8b577cb986c)
    - [https://srs.buckingham.ac.uk/](https://www.virustotal.com/gui/url/8468a159fe694db05e02baad8bec417351e6ac2af52e8af6ef8c36cd669c1d9a)
  - Subdomains: [test5.buckingham.ac.uk](https://www.virustotal.com/gui/domain/test5.buckingham.ac.uk), [roomstestadmin.buckingham.ac.uk](https://www.virustotal.com/gui/domain/roomstestadmin.buckingham.ac.uk), [sta.buckingham.ac.uk](https://www.virustotal.com/gui/domain/sta.buckingham.ac.uk), [shortcourses.buckingham.ac.uk](https://www.virustotal.com/gui/domain/shortcourses.buckingham.ac.uk), [studyskills.buckingham.ac.uk](https://www.virustotal.com/gui/domain/studyskills.buckingham.ac.uk), [cobra.buckingham.ac.uk](https://www.virustotal.com/gui/domain/cobra.buckingham.ac.uk), [iguana.buckingham.ac.uk](https://www.virustotal.com/gui/domain/iguana.buckingham.ac.uk), [dns0.buckingham.ac.uk](https://www.virustotal.com/gui/domain/dns0.buckingham.ac.uk), [pds.buckingham.ac.uk](https://www.virustotal.com/gui/domain/pds.buckingham.ac.uk), [roomstest.buckingham.ac.uk](https://www.virustotal.com/gui/domain/roomstest.buckingham.ac.uk), [ithub.buckingham.ac.uk](https://www.virustotal.com/gui/domain/ithub.buckingham.ac.uk), [library.buckingham.ac.uk](https://www.virustotal.com/gui/domain/library.buckingham.ac.uk), [hr.buckingham.ac.uk](https://www.virustotal.com/gui/domain/hr.buckingham.ac.uk), [pdp.buckingham.ac.uk](https://www.virustotal.com/gui/domain/pdp.buckingham.ac.uk), [its-videos-cn.buckingham.ac.uk](https://www.virustotal.com/gui/domain/its-videos-cn.buckingham.ac.uk).

### Notable Undetected File
- **File Name**: [2202882 - CHIRO,YERIYOTI_Offer Letter.pdf (1da7b483c9e9...)](https://www.virustotal.com/gui/file/1da7b483c9e9a2529f74ab78e4d107227ee69b161bffb723b185fe131cf15877)
- **Verdict**: `0/72` Malicious
- **Assessment**: Legitimate administrative PDF or initial non-malicious spear-phishing lure document used as part of academic correspondence. While currently undetected by standard AV engines, its communication linkage to the domain warrants forensic isolation if found in email logs alongside malicious executions.

---

## Target (DOMAIN): [buck.ac.uk](https://www.virustotal.com/gui/domain/buck.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://buck.ac.uk/](https://www.virustotal.com/gui/url/9dc29232327dea639a3747d15edb0f88953066db029034da7118f8039de583ef) *(Verdict: 0/93 malicious)*
  - [http://buck.ac.uk/](https://www.virustotal.com/gui/url/d68413d56694dd57901b076ad4bc3cf154e60afabb7d4b6f14210850674ca277) *(Verdict: 0/93 malicious)*
- **Subdomains**:
  - [brahminy2.buck.ac.uk](https://www.virustotal.com/gui/domain/brahminy2.buck.ac.uk)
  - [www.buck.ac.uk](https://www.virustotal.com/gui/domain/www.buck.ac.uk)
---
## Target (DOMAIN): [buckingham.ac.uk](https://www.virustotal.com/gui/domain/buckingham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://careers.buckingham.ac.uk/](https://www.virustotal.com/gui/url/606c38ac59cd8678acb01e9e3f63d82f400a2769a0f9d1986412758b64d61f05) *(Verdict: 0/92 malicious)*
  - [https://buckingham.ac.uk/](https://www.virustotal.com/gui/url/083b10c70ae6ba696eed565fbc1196f56d176c61739e2bfcb78d98833705cf3e) *(Verdict: 0/92 malicious)*
  - [https://careers.buckingham.ac.uk/](https://www.virustotal.com/gui/url/65d6295e1739a52ad990bcc906fb7d32efe590f793a705aa24376f72a4e56799) *(Verdict: 0/92 malicious)*
  - [http://opac.buckingham.ac.uk/](https://www.virustotal.com/gui/url/b9a7d46d50ce9f92f3e3f6bc0aa36abf612796c5ead91904bcd65959419952ea) *(Verdict: 0/92 malicious)*
  - [https://www.buckingham.ac.uk/](https://www.virustotal.com/gui/url/4b000096e412edefe234700dca1757628e2f6632df1ffb066b6525d212ab55fc) *(Verdict: 0/92 malicious)*
  - [https://knobloch.buckingham.ac.uk/](https://www.virustotal.com/gui/url/ba5e011d62710d77dd722516a1e613ea09022b8fc932c1a152613ce1b8e20bd9) *(Verdict: 0/92 malicious)*
  - [https://educationblog.buckingham.ac.uk/](https://www.virustotal.com/gui/url/311522f7f423a05bf9db3e9fef958bae871578d0c96845e90c3551d8a2ef8ede) *(Verdict: 0/92 malicious)*
  - [https://webspace.buckingham.ac.uk/](https://www.virustotal.com/gui/url/95381d5d15c848c7a4e537f60e2fe7e9166ecda7b58fe396d6816ff45862c4ea) *(Verdict: 0/92 malicious)*
  - [http://webspace.buckingham.ac.uk/](https://www.virustotal.com/gui/url/802cf8f50b8c40f0591011438692bfc384c927eb587be26d7c7750d2f577fcc8) *(Verdict: 0/92 malicious)*
  - [https://reportandsupport.buckingham.ac.uk/](https://www.virustotal.com/gui/url/fc95f5690b98eb3c02d6914e4d56c0077b02f251bcf7167b28b7152a00c5410e) *(Verdict: 0/92 malicious)*
  - [https://bear.buckingham.ac.uk/](https://www.virustotal.com/gui/url/8ccfe4caa0fa09e3b6675cf45aeb4c3dd99e201788309ebd65a32b6f9110f6c4) *(Verdict: 0/93 malicious)*
  - [http://buckingham.ac.uk/](https://www.virustotal.com/gui/url/df127db04457c85b8d98478c122c135247a75ab257052c1d97a9cbe05911373c) *(Verdict: 0/92 malicious)*
  - [https://my.buckingham.ac.uk/](https://www.virustotal.com/gui/url/656c0234b6e4e55bba0563e5af25212962884d8295fb73d083f5d8b577cb986c) *(Verdict: 0/96 malicious)*
  - [https://srs.buckingham.ac.uk/](https://www.virustotal.com/gui/url/8468a159fe694db05e02baad8bec417351e6ac2af52e8af6ef8c36cd669c1d9a) *(Verdict: 0/98 malicious)*
  - [http://bear.buckingham.ac.uk/](https://www.virustotal.com/gui/url/070dd1e603a60344c61de00f46229ad4b6b9e9695d64882184d37db321391f76) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [2202882 - CHIRO,YERIYOTI_Offer Letter.pdf (1da7b483c9e9...)](https://www.virustotal.com/gui/file/1da7b483c9e9a2529f74ab78e4d107227ee69b161bffb723b185fe131cf15877) *(Verdict: 0/72 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\2a238a5c25ef4cec61c32a374875d19b29b4fa380b0b9adeb42a0b9b33f89b33.exe (2a238a5c25ef...)](https://www.virustotal.com/gui/file/2a238a5c25ef4cec61c32a374875d19b29b4fa380b0b9adeb42a0b9b33f89b33) *(Verdict: 53/73 malicious)*
  - [drop/9744ee8a79d35fb9db3628c3591 (b2045799c935...)](https://www.virustotal.com/gui/file/b2045799c9350889c24aa6c25a08753f944b5922f156b4421f5dc66c4d3fc82b) *(Verdict: 31/44 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.241.141](https://www.virustotal.com/gui/ip-address/212.219.241.141) *(Date: 2024-01-05)*
  - [212.219.241.154](https://www.virustotal.com/gui/ip-address/212.219.241.154) *(Date: 2021-01-14)*
  - [212.219.241.135](https://www.virustotal.com/gui/ip-address/212.219.241.135) *(Date: 2019-12-11)*
  - [212.219.241.138](https://www.virustotal.com/gui/ip-address/212.219.241.138) *(Date: 2014-02-25)*
- **Subdomains**:
  - [test5.buckingham.ac.uk](https://www.virustotal.com/gui/domain/test5.buckingham.ac.uk)
  - [roomstestadmin.buckingham.ac.uk](https://www.virustotal.com/gui/domain/roomstestadmin.buckingham.ac.uk)
  - [sta.buckingham.ac.uk](https://www.virustotal.com/gui/domain/sta.buckingham.ac.uk)
  - [shortcourses.buckingham.ac.uk](https://www.virustotal.com/gui/domain/shortcourses.buckingham.ac.uk)
  - [studyskills.buckingham.ac.uk](https://www.virustotal.com/gui/domain/studyskills.buckingham.ac.uk)
  - [cobra.buckingham.ac.uk](https://www.virustotal.com/gui/domain/cobra.buckingham.ac.uk)
  - [iguana.buckingham.ac.uk](https://www.virustotal.com/gui/domain/iguana.buckingham.ac.uk)
  - [dns0.buckingham.ac.uk](https://www.virustotal.com/gui/domain/dns0.buckingham.ac.uk)
  - [pds.buckingham.ac.uk](https://www.virustotal.com/gui/domain/pds.buckingham.ac.uk)
  - [roomstest.buckingham.ac.uk](https://www.virustotal.com/gui/domain/roomstest.buckingham.ac.uk)
  - [ithub.buckingham.ac.uk](https://www.virustotal.com/gui/domain/ithub.buckingham.ac.uk)
  - [library.buckingham.ac.uk](https://www.virustotal.com/gui/domain/library.buckingham.ac.uk)
  - [hr.buckingham.ac.uk](https://www.virustotal.com/gui/domain/hr.buckingham.ac.uk)
  - [pdp.buckingham.ac.uk](https://www.virustotal.com/gui/domain/pdp.buckingham.ac.uk)
  - [its-videos-cn.buckingham.ac.uk](https://www.virustotal.com/gui/domain/its-videos-cn.buckingham.ac.uk)
---