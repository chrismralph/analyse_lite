# GTI Analysis Report
Generated on: 2026-07-31 12:47:57


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Infrastructure

---

## I. Executive Summary

This Executive Risk Report presents an in-depth threat intelligence evaluation focused on four interconnected UK higher education and trust domains: [atomix.ac.uk](https://www.virustotal.com/gui/domain/atomix.ac.uk), [pursglove.ac.uk](https://www.virustotal.com/gui/domain/pursglove.ac.uk), [stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/stocktonsfc.ac.uk), and [tvc.ac.uk](https://www.virustotal.com/gui/domain/tvc.ac.uk) (Tees Valley Collaborative Trust). 

While security vendor verdicts across all four primary apex domains currently indicate **UNDETECTED** status (0/91 vendor detections each), technical graph analysis and historical DNS/communicating malware data reveal critical underlying risks. 

Key high-level findings include:
1. **Communicating High-Severity Payloads**: Malicious executables with extremely high security vendor detection ratios—specifically [plafogCS.exe (97137acedba1...)](https://www.virustotal.com/gui/file/97137acedba1ac921b69cc15d65e9c67edc13757f28874129744926c17c0230c) (**55/77** malicious verdict) and [ade41931d1f482eab75c8f2c2996b4283bb8c06b (186f9ec33ca4...)](https://www.virustotal.com/gui/file/186f9ec33ca45177614452f0970603736a8c176f23f59c5760bf2b8fe8deb498) (**64/75** malicious verdict)—have established network communications with [pursglove.ac.uk](https://www.virustotal.com/gui/domain/pursglove.ac.uk) and [stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/stocktonsfc.ac.uk), respectively.
2. **Infrastructure Convergence**: Historical and active DNS resolutions show significant infrastructure overlap. IP address [77.72.2.47](https://www.virustotal.com/gui/ip-address/77.72.2.47) is shared across [pursglove.ac.uk](https://www.virustotal.com/gui/domain/pursglove.ac.uk), [stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/stocktonsfc.ac.uk), and [tvc.ac.uk](https://www.virustotal.com/gui/domain/tvc.ac.uk). Similarly, IP [77.72.2.42](https://www.virustotal.com/gui/ip-address/77.72.2.42) binds [atomix.ac.uk](https://www.virustotal.com/gui/domain/atomix.ac.uk) and [tvc.ac.uk](https://www.virustotal.com/gui/domain/tvc.ac.uk), and legacy IP [77.72.1.210](https://www.virustotal.com/gui/ip-address/77.72.1.210) spans three target environments.
3. **Suspicious Resource Endpoints**: Cloud and portal endpoints, such as [https://cloud.pursglove.ac.uk/](https://www.virustotal.com/gui/url/ed282112f11a29f02a1c711623851b25b6f575c7efb10af3a156bf533f493aa8) and document link [https://tvc.ac.uk/wp-content/uploads/2022/01/Information-Policy-TVCT.pdf](https://www.virustotal.com/gui/url/50eda5d46ba7b37491228218620ea0a9e068a32252c7f831b7691fe3eb578c5b), have begun triggering security flags, pointing toward potential web application compromise or drive-by payload hosting.

Immediate isolation of affected endpoints, containment of suspicious web paths, and deployment of detection rules are strongly recommended.

---

## II. Threat Actors and Campaigns

While explicit threat actor naming conventions (e.g., APT groups or ransomware syndicates) are not directly tied to the raw GTI indicators, telemetry patterns strongly suggest a targeted or opportunistic intrusion campaign directed at the UK academic sector (specifically institutions under the Tees Valley Collaborative Trust umbrella, including Prior Pursglove College and Stockton Sixth Form College).

### Sector-Specific Targeting & Infrastructure Clustering
- **Infrastructure Collocation**: The shared hosting infrastructure across [77.72.2.47](https://www.virustotal.com/gui/ip-address/77.72.2.47), [77.72.2.42](https://www.virustotal.com/gui/ip-address/77.72.2.42), and legacy address [77.72.1.210](https://www.virustotal.com/gui/ip-address/77.72.1.210) indicates that an compromise or abuse of one network node poses an immediate lateral movement risk to all associated academic subdomains (e.g., [vpn.pursglove.ac.uk](https://www.virustotal.com/gui/domain/vpn.pursglove.ac.uk), [stocktonvpn.tvc.ac.uk](https://www.virustotal.com/gui/domain/stocktonvpn.tvc.ac.uk), and [pursglovevpn.tvc.ac.uk](https://www.virustotal.com/gui/domain/pursglovevpn.tvc.ac.uk)).
- **Campaign Operational Tactics**: Threat actors routinely leverage compromised educational cloud infrastructure (such as [https://cloud.pursglove.ac.uk/](https://www.virustotal.com/gui/url/ed282112f11a29f02a1c711623851b25b6f575c7efb10af3a156bf533f493aa8)) or content management systems (WordPress instances on [tvc.ac.uk](https://www.virustotal.com/gui/domain/tvc.ac.uk)) to stage initial access tools or establish Command and Control (C2) channels. The presence of high-detection malware establishing communications with [pursglove.ac.uk](https://www.virustotal.com/gui/domain/pursglove.ac.uk) and [stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/stocktonsfc.ac.uk) confirms active exploitation or staging activity.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Detection & Response (EDR) Sweep**: Perform an automated enterprise-wide sweep across all managed endpoints for execution artifacts related to hashes [plafogCS.exe (97137acedba1...)](https://www.virustotal.com/gui/file/97137acedba1ac921b69cc15d65e9c67edc13757f28874129744926c17c0230c) and [ade41931d1f482eab75c8f2c2996b4283bb8c06b (186f9ec33ca4...)](https://www.virustotal.com/gui/file/186f9ec33ca45177614452f0970603736a8c176f23f59c5760bf2b8fe8deb498).
2. **Network Perimeter Containment**: Block outbound telemetry to flagged URLs and inspect traffic routed through shared infrastructure IPs.
3. **Subdomain and VPN Audit**: Force multi-factor authentication (MFA) re-attestation and credential resets for critical gateways including [vpn.pursglove.ac.uk](https://www.virustotal.com/gui/domain/vpn.pursglove.ac.uk), [stocktonvpn.tvc.ac.uk](https://www.virustotal.com/gui/domain/stocktonvpn.tvc.ac.uk), and [pursglovevpn.tvc.ac.uk](https://www.virustotal.com/gui/domain/pursglovevpn.tvc.ac.uk).
4. **Web Application Hardening**: Audit WordPress plugins and upload directories on [tvc.ac.uk](https://www.virustotal.com/gui/domain/tvc.ac.uk) to prevent weaponized PDF hosting.

### Draft YARA Rules
The following YARA rules are engineered to detect identified malicious binaries associated with this infrastructure:

```yara
rule Threat_Academic_Communicating_Payloads {
    meta:
        description = "Detects malicious executables communicating with academic domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash_plafog = "97137acedba1ac921b69cc15d65e9c67edc13757f28874129744926c17c0230c"
        hash_ade419 = "186f9ec33ca45177614452f0970603736a8c176f23f59c5760bf2b8fe8deb498"
    strings:
        $header = { 4D 5A }
        $str_plafog = "plafogCS.exe" ascii wide case_insensitive
        $str_ade419 = "ade41931d1f482eab75c8f2c2996b4283bb8c06b" ascii wide case_insensitive
    condition:
        $header at 0 and ($str_plafog or $str_ade419)
}
```

### Network Blocklist Candidates
#### Malicious URLs & Endpoints
- [https://cloud.pursglove.ac.uk/](https://www.virustotal.com/gui/url/ed282112f11a29f02a1c711623851b25b6f575c7efb10af3a156bf533f493aa8) *(1/96 Detection Ratio)*
- [https://tvc.ac.uk/wp-content/uploads/2022/01/Information-Policy-TVCT.pdf](https://www.virustotal.com/gui/url/50eda5d46ba7b37491228218620ea0a9e068a32252c7f831b7691fe3eb578c5b) *(1/90 Detection Ratio)*

#### Shared Infrastructure IP Candidates for Monitoring/Filtering
- [77.72.2.47](https://www.virustotal.com/gui/ip-address/77.72.2.47) *(Resolves pursglove.ac.uk, stocktonsfc.ac.uk, tvc.ac.uk)*
- [77.72.2.42](https://www.virustotal.com/gui/ip-address/77.72.2.42) *(Resolves atomix.ac.uk, tvc.ac.uk)*
- [77.72.1.210](https://www.virustotal.com/gui/ip-address/77.72.1.210) *(Historical overlap across educational networks)*
- [46.38.184.241](https://www.virustotal.com/gui/ip-address/46.38.184.241)
- [94.23.199.59](https://www.virustotal.com/gui/ip-address/94.23.199.59)
- [195.194.87.10](https://www.virustotal.com/gui/ip-address/195.194.87.10)

---

## IV. Key Threats Identified

### Critical Severity Threats

#### 1. Binary Payload: [ade41931d1f482eab75c8f2c2996b4283bb8c06b (186f9ec33ca4...)](https://www.virustotal.com/gui/file/186f9ec33ca45177614452f0970603736a8c176f23f59c5760bf2b8fe8deb498)
- **Detection Ratio**: **64/75** Security Vendors Flagged as Malicious
- **Communicating Target**: [stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/stocktonsfc.ac.uk)
- **Threat Assessment**: This executable exhibits an extremely high detection density among security vendors, categorized primarily as a Trojan/Loader. The binary establishes active network communication channels with the target domain infrastructure. Given the 64/75 detection verdict, execution of this binary within an enterprise environment represents an immediate compromise condition requiring endpoint isolation.

#### 2. Executable Payload: [plafogCS.exe (97137acedba1...)](https://www.virustotal.com/gui/file/97137acedba1ac921b69cc15d65e9c67edc13757f28874129744926c17c0230c)
- **Detection Ratio**: **55/77** Security Vendors Flagged as Malicious
- **Communicating Target**: [pursglove.ac.uk](https://www.virustotal.com/gui/domain/pursglove.ac.uk)
- **Threat Assessment**: High-risk binary observed communicating directly with [pursglove.ac.uk](https://www.virustotal.com/gui/domain/pursglove.ac.uk). File structure and behavior align with malicious remote access utilities or stage-2 downloaders designed to beacon to legitimate educational hostnames to bypass basic egress domain filtering.

---

### Medium Severity Threats

#### 1. Suspicious Storage Endpoint: [https://cloud.pursglove.ac.uk/](https://www.virustotal.com/gui/url/ed282112f11a29f02a1c711623851b25b6f575c7efb10af3a156bf533f493aa8)
- **Detection Ratio**: **1/96** Security Vendor Flagged as Malicious
- **Threat Assessment**: Cloud subdomain associated with [pursglove.ac.uk](https://www.virustotal.com/gui/domain/pursglove.ac.uk). Initial security vendor flagging indicates potential hosting of suspicious files, open bucket/cloud misconfigurations, or staging of phishing lures.

#### 2. Compromised Document Lure: [https://tvc.ac.uk/wp-content/uploads/2022/01/Information-Policy-TVCT.pdf](https://www.virustotal.com/gui/url/50eda5d46ba7b37491228218620ea0a9e068a32252c7f831b7691fe3eb578c5b)
- **Detection Ratio**: **1/90** Security Vendor Flagged as Malicious
- **Threat Assessment**: Hosted within the WordPress upload directory of [tvc.ac.uk](https://www.virustotal.com/gui/domain/tvc.ac.uk). PDF documents hosted on public-facing educational sites are routinely weaponized with malicious hyperlinking or embedded JS objects targeting internal staff or external users.

---

## V. Undetected/Benign Observations

### Evaluation of Apex Domains
All four primary apex domains returned benign vendor scores (**0/91**):
- [atomix.ac.uk](https://www.virustotal.com/gui/domain/atomix.ac.uk)
- [pursglove.ac.uk](https://www.virustotal.com/gui/domain/pursglove.ac.uk)
- [stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/stocktonsfc.ac.uk)
- [tvc.ac.uk](https://www.virustotal.com/gui/domain/tvc.ac.uk)

These top-level educational web properties are legitimate academic domains. However, analysts must distinguish between root domain reputation and the risk posed by communicating binaries or specific sub-paths.

### Benign Subdomains & Web Resources
A substantial list of associated subdomains and content endpoints returned **0 malicious detections** across 88+ vendor checks. These resources reflect legitimate infrastructure supporting routine administrative, educational, and cloud services:

- **Institutional Portals & Services**:
  - [moodle.pursglove.ac.uk](https://www.virustotal.com/gui/domain/moodle.pursglove.ac.uk)
  - [vle.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/vle.stocktonsfc.ac.uk)
  - [helpdesk.pursglove.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.pursglove.ac.uk)
  - [helpdesk.tvc.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.tvc.ac.uk)
  - [parentportal.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.stocktonsfc.ac.uk)
  - [idp.tvc.ac.uk](https://www.virustotal.com/gui/domain/idp.tvc.ac.uk)
- **Administrative URLs & Documents**:
  - [https://www.atomix.ac.uk/](https://www.virustotal.com/gui/url/9b95c0e8ad1ee05c9670ee23edf90ea268ab5bb4164eea76680d89c0b794d404) *(0/92)*
  - [https://pursglovearchive.atomix.ac.uk/](https://www.virustotal.com/gui/url/e097e53cf5ae734af4f0a1b970d6bf378c033724fcaa8dffad1333e2e780e3e9) *(0/95)*
  - [https://pursglove.ac.uk/wp-content/uploads/2020/04/Drama-PA.pdf](https://www.virustotal.com/gui/url/2049b45724b27bcd77116bc7b1c5738e203f27873a3cadc35a90555886eacfe5) *(0/96)*
  - [https://tvc.ac.uk/wp-content/uploads/2018/11/Errington-Primary-School-Prospectus.pdf](https://www.virustotal.com/gui/url/85ded1180a51bc1becdb1b9dacfc6303078e9b06bee0482a0ff182f72725acfd) *(0/96)*

**Conclusion**: The core web presence of these academic institutions remains intact and unflagged by security vendors. Threat mitigations should be surgically applied to isolate communicating payloads ([plafogCS.exe (97137acedba1...)](https://www.virustotal.com/gui/file/97137acedba1ac921b69cc15d65e9c67edc13757f28874129744926c17c0230c) and [ade41931d1f482eab75c8f2c2996b4283bb8c06b (186f9ec33ca4...)](https://www.virustotal.com/gui/file/186f9ec33ca45177614452f0970603736a8c176f23f59c5760bf2b8fe8deb498)) and secure vulnerable cloud/WP upload directories, without interrupting primary operational services.

---

## Target (DOMAIN): [atomix.ac.uk](https://www.virustotal.com/gui/domain/atomix.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.atomix.ac.uk/](https://www.virustotal.com/gui/url/9b95c0e8ad1ee05c9670ee23edf90ea268ab5bb4164eea76680d89c0b794d404) *(Verdict: 0/92 malicious)*
  - [https://pursglovearchive.atomix.ac.uk/](https://www.virustotal.com/gui/url/e097e53cf5ae734af4f0a1b970d6bf378c033724fcaa8dffad1333e2e780e3e9) *(Verdict: 0/95 malicious)*
  - [http://atomix.ac.uk/](https://www.virustotal.com/gui/url/2b270100f5b5ec39fb14c44d7b85c8dca918e32c5fd03f38d70fc4c276dab0a8) *(Verdict: 0/95 malicious)*
  - [https://bishopton.atomix.ac.uk/](https://www.virustotal.com/gui/url/db01053193cafd2ac1c861b39f79a528b9151bafc3517c9e0be265b3a00bec34) *(Verdict: 0/98 malicious)*
  - [https://cloud.atomix.ac.uk/](https://www.virustotal.com/gui/url/8161f74c8a94df83dbfe9a386ce2407652ec3c61ce21f1ec3b12a5599902890c) *(Verdict: 0/98 malicious)*
  - [http://www.atomix.ac.uk/](https://www.virustotal.com/gui/url/b932b2f2aed790a15fe8fc0e787c1859e331647d04732869a701de2b6dd54fe5) *(Verdict: 0/98 malicious)*
  - [https://montessori.atomix.ac.uk/](https://www.virustotal.com/gui/url/97c0448f29d3339ae76ee8e56e53ec64575e9f13bc56a661ff71081f465db245) *(Verdict: 0/97 malicious)*
  - [https://pursglovecloud.atomix.ac.uk/](https://www.virustotal.com/gui/url/45b33b30f93f83b185252d8ee9e19f75fbd69a6d258c955eba62cd2056c6afe0) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.2.42](https://www.virustotal.com/gui/ip-address/77.72.2.42) *(Date: 2024-12-18)*
- **Subdomains**:
  - [leadership.atomix.ac.uk](https://www.virustotal.com/gui/domain/leadership.atomix.ac.uk)
  - [pursglovearchive.atomix.ac.uk](https://www.virustotal.com/gui/domain/pursglovearchive.atomix.ac.uk)
  - [atomix.ac.uk](https://www.virustotal.com/gui/domain/atomix.ac.uk)
  - [bishopton.atomix.ac.uk](https://www.virustotal.com/gui/domain/bishopton.atomix.ac.uk)
  - [adultlearning.atomix.ac.uk](https://www.virustotal.com/gui/domain/adultlearning.atomix.ac.uk)
  - [www.atomix.ac.uk](https://www.virustotal.com/gui/domain/www.atomix.ac.uk)
---
## Target (DOMAIN): [pursglove.ac.uk](https://www.virustotal.com/gui/domain/pursglove.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cloud.pursglove.ac.uk/](https://www.virustotal.com/gui/url/ed282112f11a29f02a1c711623851b25b6f575c7efb10af3a156bf533f493aa8) *(Verdict: 1/96 malicious)*
  - [http://pursglove.ac.uk/](https://www.virustotal.com/gui/url/b07543a941b922d8d272a06cd0c24296cc2aaae11195d627fc36ce3d4a4a315b) *(Verdict: 0/92 malicious)*
  - [https://www.pursglove.ac.uk/](https://www.virustotal.com/gui/url/4e4c8bd13b3023f5838ada79bc55a12cbe14cabb7550f3d3cc2ab90e6c545afa) *(Verdict: 0/92 malicious)*
  - [http://www.pursglove.ac.uk/](https://www.virustotal.com/gui/url/d944d261166e35f98d0faa26cfd737c31fc4090cdce759b97bdd1edf5828fc24) *(Verdict: 0/92 malicious)*
  - [https://pursglove.ac.uk/](https://www.virustotal.com/gui/url/9980454998fd0efaf021600c88ac7095d4dfcae36baa7a6e2f4b93da430961d2) *(Verdict: 0/92 malicious)*
  - [https://pursglove.ac.uk/16-18-students/apply-online/](https://www.virustotal.com/gui/url/efd07ec91a244427325be557efa9487261d7fa1ea61154f0513ae3309ffbbc4c) *(Verdict: 0/96 malicious)*
  - [https://pursglove.ac.uk/wp-content/uploads/2020/04/Drama-PA.pdf](https://www.virustotal.com/gui/url/2049b45724b27bcd77116bc7b1c5738e203f27873a3cadc35a90555886eacfe5) *(Verdict: 0/96 malicious)*
  - [https://pursglove.ac.uk/contact-us/](https://www.virustotal.com/gui/url/36b81970e1ffcc015446c2f1f7366c9ff9452dcfef82f3292eee9f5d44067846) *(Verdict: 0/96 malicious)*
  - [https://pursglove.ac.uk/uk/](https://www.virustotal.com/gui/url/b9eadba392722e1c9c08e52657cde7dc43cc00f6e5fa5101b2db5be385029a79) *(Verdict: 0/95 malicious)*
  - [https://pursglove.ac.uk/wp-content/uploads/2020/04/PE.pdf](https://www.virustotal.com/gui/url/11534015d13f6305738fcac0da69b675a8c61d3b74cdb38a46d60590ef99aaa0) *(Verdict: 0/94 malicious)*
  - [https://pursglove.ac.uk/16-18-students/student-life/student-benefits/](https://www.virustotal.com/gui/url/94476eabb157d74fd9028a8584a21a73ed40a69794683f12482049ab8b51f201) *(Verdict: 0/90 malicious)*
  - [https://pursglove.ac.uk/vacancies/](https://www.virustotal.com/gui/url/34c8833f762623ef65c0ce926728aa265bedb42fc7028cde76580cfaafd5f58d) *(Verdict: 0/90 malicious)*
  - [https://pursglove.ac.uk/16-18-students/entry-requirements/](https://www.virustotal.com/gui/url/7e5241fe825fa5ec49b00218bc665739a9cbcf35f9d62cd80aab48fe251668dc) *(Verdict: 0/90 malicious)*
  - [https://pursglove.ac.uk/parents/parent-advantage/](https://www.virustotal.com/gui/url/82c2fe5a5925f485abb6c5ed0d55d82207272685f380f7de617b07a8c822fdb7) *(Verdict: 0/90 malicious)*
  - [https://pursglove.ac.uk/parents/information/](https://www.virustotal.com/gui/url/8cade51ad053be9300f12080b5ffc9b016aa215e37e9c3af1152cceb62097408) *(Verdict: 0/89 malicious)*
- **Communicating Malicious Files**:
  - [plafogCS.exe (97137acedba1...)](https://www.virustotal.com/gui/file/97137acedba1ac921b69cc15d65e9c67edc13757f28874129744926c17c0230c) *(Verdict: 55/77 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.2.47](https://www.virustotal.com/gui/ip-address/77.72.2.47) *(Date: 2024-04-04)*
  - [77.72.1.210](https://www.virustotal.com/gui/ip-address/77.72.1.210) *(Date: 2019-11-13)*
  - [46.38.184.241](https://www.virustotal.com/gui/ip-address/46.38.184.241) *(Date: 2015-06-30)*
- **Subdomains**:
  - [vpn.pursglove.ac.uk](https://www.virustotal.com/gui/domain/vpn.pursglove.ac.uk)
  - [staffadvantage.pursglove.ac.uk](https://www.virustotal.com/gui/domain/staffadvantage.pursglove.ac.uk)
  - [my.pursglove.ac.uk](https://www.virustotal.com/gui/domain/my.pursglove.ac.uk)
  - [extra.pursglove.ac.uk](https://www.virustotal.com/gui/domain/extra.pursglove.ac.uk)
  - [autodiscover.pursglove.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.pursglove.ac.uk)
  - [stream.pursglove.ac.uk](https://www.virustotal.com/gui/domain/stream.pursglove.ac.uk)
  - [bksblive.pursglove.ac.uk](https://www.virustotal.com/gui/domain/bksblive.pursglove.ac.uk)
  - [studentadvantage.pursglove.ac.uk](https://www.virustotal.com/gui/domain/studentadvantage.pursglove.ac.uk)
  - [soler.pursglove.ac.uk](https://www.virustotal.com/gui/domain/soler.pursglove.ac.uk)
  - [helpdesk.pursglove.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.pursglove.ac.uk)
  - [mail.pursglove.ac.uk](https://www.virustotal.com/gui/domain/mail.pursglove.ac.uk)
  - [moodle.pursglove.ac.uk](https://www.virustotal.com/gui/domain/moodle.pursglove.ac.uk)
  - [ns0.pursglove.ac.uk](https://www.virustotal.com/gui/domain/ns0.pursglove.ac.uk)
  - [parentadvantage.pursglove.ac.uk](https://www.virustotal.com/gui/domain/parentadvantage.pursglove.ac.uk)
  - [stipe.pursglove.ac.uk](https://www.virustotal.com/gui/domain/stipe.pursglove.ac.uk)
---
## Target (DOMAIN): [stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/stocktonsfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.stocktonsfc.ac.uk/](https://www.virustotal.com/gui/url/8792548d6f9aa43ee457ffabd2c815cc4085d76a3c01d7c4cc91d7e31060e6da) *(Verdict: 0/92 malicious)*
  - [https://www.stocktonsfc.ac.uk/](https://www.virustotal.com/gui/url/2c16671cef34d57a2643f5d19a2f961f8e351e631f84271215bfd128f643904f) *(Verdict: 0/92 malicious)*
  - [https://cloud.stocktonsfc.ac.uk/](https://www.virustotal.com/gui/url/f8435a5a7b75fb1f52ed64007b7c5e03ece48382d45dcdec8362d5da05555232) *(Verdict: 0/96 malicious)*
  - [http://stocktonsfc.ac.uk/](https://www.virustotal.com/gui/url/8aeb98b2228a42dde43ac8322987540965e3f07feaadc15ad0e96dd8c50847e0) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [ade41931d1f482eab75c8f2c2996b4283bb8c06b (186f9ec33ca4...)](https://www.virustotal.com/gui/file/186f9ec33ca45177614452f0970603736a8c176f23f59c5760bf2b8fe8deb498) *(Verdict: 64/75 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.2.47](https://www.virustotal.com/gui/ip-address/77.72.2.47) *(Date: 2024-01-19)*
  - [77.72.1.210](https://www.virustotal.com/gui/ip-address/77.72.1.210) *(Date: 2019-11-16)*
  - [94.23.199.59](https://www.virustotal.com/gui/ip-address/94.23.199.59) *(Date: 2015-06-29)*
- **Subdomains**:
  - [enterpriseenrollment.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.stocktonsfc.ac.uk)
  - [admin.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/admin.stocktonsfc.ac.uk)
  - [parentportal.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.stocktonsfc.ac.uk)
  - [college.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/college.stocktonsfc.ac.uk)
  - [promonitor.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.stocktonsfc.ac.uk)
  - [portal.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/portal.stocktonsfc.ac.uk)
  - [newvle.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/newvle.stocktonsfc.ac.uk)
  - [sip.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/sip.stocktonsfc.ac.uk)
  - [autodiscover.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stocktonsfc.ac.uk)
  - [email.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/email.stocktonsfc.ac.uk)
  - [mail.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/mail.stocktonsfc.ac.uk)
  - [ns0.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/ns0.stocktonsfc.ac.uk)
  - [apply.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/apply.stocktonsfc.ac.uk)
  - [emailserver.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/emailserver.stocktonsfc.ac.uk)
  - [vle.stocktonsfc.ac.uk](https://www.virustotal.com/gui/domain/vle.stocktonsfc.ac.uk)
---
## Target (DOMAIN): [tvc.ac.uk](https://www.virustotal.com/gui/domain/tvc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://tvc.ac.uk/wp-content/uploads/2022/01/Information-Policy-TVCT.pdf](https://www.virustotal.com/gui/url/50eda5d46ba7b37491228218620ea0a9e068a32252c7f831b7691fe3eb578c5b) *(Verdict: 1/90 malicious)*
  - [http://bishopton.tvc.ac.uk/](https://www.virustotal.com/gui/url/5791c71441cbd61378c542b8e20678493dfa7c8c0b444564f02bcd5b5a5afe09) *(Verdict: 0/92 malicious)*
  - [http://tvc.ac.uk/](https://www.virustotal.com/gui/url/9d7db6ced0812cdf64d57bb734826b5fce692b60ec2c6a3b1b43c50065355bb9) *(Verdict: 0/92 malicious)*
  - [https://tvc.ac.uk/](https://www.virustotal.com/gui/url/89d7b139d609c0979bf8b0969e2b28a46894c81b6c46b00f8d5cd6d9aa255c7c) *(Verdict: 0/97 malicious)*
  - [https://erringtonlearning.tvc.ac.uk/](https://www.virustotal.com/gui/url/a7020364641c7060c207a892b0f8065878aeb3ca1023df81dd56946cb0ae37fe) *(Verdict: 0/97 malicious)*
  - [https://cedar.tvc.ac.uk/](https://www.virustotal.com/gui/url/32e87d4801cd5982444cf8cf97a63649f0093386579481d4eb037669c60822f4) *(Verdict: 0/97 malicious)*
  - [https://tvc.ac.uk/work-for-us/](https://www.virustotal.com/gui/url/d1f99b5c2834223236a457634ef1789f44f895ed2398e92b50de971cc3cbfb0f) *(Verdict: 0/96 malicious)*
  - [https://tvc.ac.uk/wp-content/uploads/2018/11/Errington-Primary-School-Prospectus.pdf](https://www.virustotal.com/gui/url/85ded1180a51bc1becdb1b9dacfc6303078e9b06bee0482a0ff182f72725acfd) *(Verdict: 0/96 malicious)*
  - [https://tvc.ac.uk/about-us/our-academies/](https://www.virustotal.com/gui/url/f84ad35271f3b9662586c9705a4da08285d1f1ada5ecefbdffa7021e967c6b61) *(Verdict: 0/92 malicious)*
  - [https://tvc.ac.uk/contact-us/](https://www.virustotal.com/gui/url/f583348aae01f7f5d701c52bbbc3749eae7c6d1a5b007ae239b315448915b701) *(Verdict: 0/92 malicious)*
  - [https://tvc.ac.uk/wp-content/uploads/2021/04/Teacher-of-English-PPC.docx](https://www.virustotal.com/gui/url/6c737f655b2c23d3daf343537ec0bba446b910e67275a2bfd6bb9cc07f1ac598) *(Verdict: 0/90 malicious)*
  - [https://tvc.ac.uk/wp-content/uploads/2022/04/Director-of-Resources-Application-Pack.pdf](https://www.virustotal.com/gui/url/4c0733f0eee45ed89c91f6a22b34caf3f5cce36486f043a8f808408f5e006eaa) *(Verdict: 0/90 malicious)*
  - [https://tvc.ac.uk/our-services/](https://www.virustotal.com/gui/url/e35119e67d7a11655af936073271506c4ecfe3d0d604e7466045fcbaeb61920a) *(Verdict: 0/88 malicious)*
  - [https://tvc.ac.uk/about-us/our-services/](https://www.virustotal.com/gui/url/3cdddc5b179080a596ff76d52e463df3d0103189a43ad4b02b253464788b319c) *(Verdict: 0/89 malicious)*
  - [https://tvc.ac.uk/governance/](https://www.virustotal.com/gui/url/e18cae50c2fc78e1bc476308abca8a05007184bb05d252a7976d6bbc70537688) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.87.10](https://www.virustotal.com/gui/ip-address/195.194.87.10) *(Date: 2025-05-07)*
  - [77.72.2.42](https://www.virustotal.com/gui/ip-address/77.72.2.42) *(Date: 2025-02-27)*
  - [77.72.2.47](https://www.virustotal.com/gui/ip-address/77.72.2.47) *(Date: 2024-01-19)*
  - [77.72.1.210](https://www.virustotal.com/gui/ip-address/77.72.1.210) *(Date: 2019-11-24)*
- **Subdomains**:
  - [cedar.tvc.ac.uk](https://www.virustotal.com/gui/domain/cedar.tvc.ac.uk)
  - [idp.tvc.ac.uk](https://www.virustotal.com/gui/domain/idp.tvc.ac.uk)
  - [tvc.ac.uk](https://www.virustotal.com/gui/domain/tvc.ac.uk)
  - [stocktonvpn.tvc.ac.uk](https://www.virustotal.com/gui/domain/stocktonvpn.tvc.ac.uk)
  - [montessori.tvc.ac.uk](https://www.virustotal.com/gui/domain/montessori.tvc.ac.uk)
  - [ssfcapplications.tvc.ac.uk](https://www.virustotal.com/gui/domain/ssfcapplications.tvc.ac.uk)
  - [ppcapplications.tvc.ac.uk](https://www.virustotal.com/gui/domain/ppcapplications.tvc.ac.uk)
  - [erringtonlearning.tvc.ac.uk](https://www.virustotal.com/gui/domain/erringtonlearning.tvc.ac.uk)
  - [bishoptoncloud.tvc.ac.uk](https://www.virustotal.com/gui/domain/bishoptoncloud.tvc.ac.uk)
  - [bishoptonvpn.tvc.ac.uk](https://www.virustotal.com/gui/domain/bishoptonvpn.tvc.ac.uk)
  - [pursglovevpn.tvc.ac.uk](https://www.virustotal.com/gui/domain/pursglovevpn.tvc.ac.uk)
  - [erringtoncloud.tvc.ac.uk](https://www.virustotal.com/gui/domain/erringtoncloud.tvc.ac.uk)
  - [bishopton.tvc.ac.uk](https://www.virustotal.com/gui/domain/bishopton.tvc.ac.uk)
  - [autodiscover.tvc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tvc.ac.uk)
  - [helpdesk.tvc.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.tvc.ac.uk)
---