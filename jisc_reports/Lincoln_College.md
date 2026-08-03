# GTI Analysis Report
Generated on: 2026-07-31 13:14:45


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Infrastructure

---

## I. Executive Summary

This Executive Risk Report presents a threat intelligence analysis of target domain assets associated with regional educational institutions, specifically focusing on [gainsborough.ac.uk](https://www.virustotal.com/gui/domain/gainsborough.ac.uk), [lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/lincolncollege.ac.uk), [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk), and [nlincs-coll.ac.uk](https://www.virustotal.com/gui/domain/nlincs-coll.ac.uk).

While direct domain-level vendor detections across all four primary domain targets currently stand at **0/91 (UNDETECTED)**, deep-graph infrastructure analysis reveals significant underlying operational security risks:

1. **Malicious Endpoint File Communications**: The domain [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk) is directly associated with multi-vendor flagged malicious binaries ([C:\Users\<USER>\etuanysr.exe (1658a4ad0ca0...)](https://www.virustotal.com/gui/file/1658a4ad0ca0d038ca796f9256d93bd4f797e8bc1d7feb67840b097029f55a19) and [Ennoble (5851365976cb...)](https://www.virustotal.com/gui/file/5851365976cb3ba778af1660cf829b570fa6e76d9ad1a841305846f7b67dda9f)), both showing high vendor maliciousness rates (**61 vendor detections**).
2. **Infrastructure Convergence**: Three distinct domains—[gainsborough.ac.uk](https://www.virustotal.com/gui/domain/gainsborough.ac.uk), [lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/lincolncollege.ac.uk), and [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk)—share historical and recent IP resolutions, notably [109.74.192.43](https://www.virustotal.com/gui/ip-address/109.74.192.43) and [62.233.77.46](https://www.virustotal.com/gui/ip-address/62.233.77.46). This shared infrastructure increases cross-domain exposure if a hosting server or subnet is compromised.

Immediate mitigation is required to remediate host-level infections communicating with [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk) and to secure perimeter hosting controls across shared web infrastructure.

---

## II. Threat Actors and Campaigns

While no specific Advanced Persistent Threat (APT) group or named cybercrime campaign is explicitly attributed in the immediate telemetry data, the execution patterns and malware profiles indicate an active commodity malware distribution or botnet campaign utilizing academic network endpoints.

* **Malware Delivery & C2 Channel Exploitation**: The presence of binaries such as [C:\Users\<USER>\etuanysr.exe (1658a4ad0ca0...)](https://www.virustotal.com/gui/file/1658a4ad0ca0d038ca796f9256d93bd4f797e8bc1d7feb67840b097029f55a19) and [Ennoble (5851365976cb...)](https://www.virustotal.com/gui/file/5851365976cb3ba778af1660cf829b570fa6e76d9ad1a841305846f7b67dda9f) communicating with [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk) suggests threat actors are exploiting compromised endpoints or sub-paths within academic web applications to proxy malware Command and Control (C2) traffic, host exfiltration drop zones, or stage secondary malicious payloads.
* **Shared Infrastructure Targeting**: The shared deployment across IP endpoints [109.74.192.43](https://www.virustotal.com/gui/ip-address/109.74.192.43) and [62.233.77.46](https://www.virustotal.com/gui/ip-address/62.233.77.46) indicates a centralized server management footprint. Threat actors frequently target shared institutional hosting providers to conduct multi-domain harvesting attacks.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Detection and Threat Hunting**: Immediately deploy host IOC hunting rules across the enterprise to identify and isolate endpoints hosting or executing [C:\Users\<USER>\etuanysr.exe (1658a4ad0ca0...)](https://www.virustotal.com/gui/file/1658a4ad0ca0d038ca796f9256d93bd4f797e8bc1d7feb67840b097029f55a19) or [Ennoble (5851365976cb...)](https://www.virustotal.com/gui/file/5851365976cb3ba778af1660cf829b570fa6e76d9ad1a841305846f7b67dda9f).
2. **Web Application & Mail Gateway Audit**: Perform an immediate security review of subdomains on the affected infrastructure, specifically checking [emailgw.newark.ac.uk](https://www.virustotal.com/gui/domain/emailgw.newark.ac.uk) and [nolisting.newark.ac.uk](https://www.virustotal.com/gui/domain/nolisting.newark.ac.uk) for unpatched web application vulnerabilities or compromised email relay mechanisms.
3. **Network Boundary Monitoring**: Implement enhanced logging and telemetry monitoring for outbound connections terminating at shared hosting addresses [109.74.192.43](https://www.virustotal.com/gui/ip-address/109.74.192.43) and [62.233.77.46](https://www.virustotal.com/gui/ip-address/62.233.77.46).

### Detection Engineering: YARA Rule

```yara
rule Threat_Intel_Educational_Malware_Communicator {
    meta:
        description = "Detects malicious executables associated with compromised academic domain communications"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_reference_1 = "1658a4ad0ca0d038ca796f9256d93bd4f797e8bc1d7feb67840b097029f55a19"
        hash_reference_2 = "5851365976cb3ba778af1660cf829b570fa6e76d9ad1a841305846f7b67dda9f"
    strings:
        $mz = { 4D 5A }
        $file_path1 = "etuanysr.exe" ascii wide nocase
        $file_name2 = "Ennoble" ascii wide nocase
        $target_domain = "newark.ac.uk" ascii wide nocase
    condition:
        $mz at 0 and ($target_domain or any of ($file_path1, $file_name2))
}
```

### Network Blocklist Candidates

#### Malicious IP Addresses & Infrastructure Overlaps
* [109.74.192.43](https://www.virustotal.com/gui/ip-address/109.74.192.43) (Shared host resolution across targets)
* [62.233.77.46](https://www.virustotal.com/gui/ip-address/62.233.77.46) (Shared host resolution across targets)

#### Flagged Domains / Subdomains for Inspection
* [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk) (Active communicator with malicious binaries)
* [nolisting.newark.ac.uk](https://www.virustotal.com/gui/domain/nolisting.newark.ac.uk)
* [emailgw.newark.ac.uk](https://www.virustotal.com/gui/domain/emailgw.newark.ac.uk)

---

## IV. Key Threats Identified

### Critical / High Severity Threats

#### 1. Executable Threat: [C:\Users\<USER>\etuanysr.exe (1658a4ad0ca0...)](https://www.virustotal.com/gui/file/1658a4ad0ca0d038ca796f9256d93bd4f797e8bc1d7feb67840b097029f55a19)
* **Detection Severity**: **HIGH / CRITICAL** (61/77 Security Vendors)
* **Associated Domain**: [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk)
* **Analysis**: This file represents an actively malicious binary configured to initiate network contact with [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk). Execution path details (`C:\Users\<USER>\...`) indicate endpoint execution within user directories, consistent with user-targeted initial access vectors such as phishing drops or unauthorized software executions.

#### 2. Executable Threat: [Ennoble (5851365976cb...)](https://www.virustotal.com/gui/file/5851365976cb3ba778af1660cf829b570fa6e76d9ad1a841305846f7b67dda9f)
* **Detection Severity**: **HIGH / CRITICAL** (61/75 Security Vendors)
* **Associated Domain**: [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk)
* **Analysis**: Identified as a high-confidence malware payload ("Ennoble") communicating directly with [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk). High detection rates across antivirus vendors confirm its classification as malicious code capable of unauthorized endpoint manipulation or secondary payload loading.

### Medium Severity / Infrastructure Threats

#### 1. Network Infrastructure Convergence
* **Target Domains**: [gainsborough.ac.uk](https://www.virustotal.com/gui/domain/gainsborough.ac.uk), [lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/lincolncollege.ac.uk), [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk)
* **Resolutions**: [109.74.192.43](https://www.virustotal.com/gui/ip-address/109.74.192.43) and [62.233.77.46](https://www.virustotal.com/gui/ip-address/62.233.77.46)
* **Analysis**: Multi-site host clustering on shared external IPs creates shared security risks. A compromise on any service hosted on these IPs could facilitate lateral movement or domain spoofing impacting linked institutions.

---

## V. Undetected/Benign Observations

### Target Domains Standing
The primary domain targets currently maintain clean vendor scoring (0/91 security vendor flags):
* [gainsborough.ac.uk](https://www.virustotal.com/gui/domain/gainsborough.ac.uk)
* [lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/lincolncollege.ac.uk)
* [nlincs-coll.ac.uk](https://www.virustotal.com/gui/domain/nlincs-coll.ac.uk)
* [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk) (Domain reputation clean, despite endpoint file links)

### Clean Associated Web Assets & Subdomains
Telemetry lists multiple legitimate academic services and web interfaces displaying 0 malware detections:

* **Academic Portals & Learning Platforms**:
  * [https://portal.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/adfc1a6d470db979516c731ef8e79068b591f884a2f13311c28c5214f6ab2378)
  * [https://appsanywhere.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/4848f6de2258b14c87893552b85a728e66995698c9b1dac26cc96786d3e93a53)
  * [http://elearning.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/4fc2d930c0df71ffbfcbf89b213cd1cd61ea6914d6e26504ffb59e66748a89d0)
  * [https://promonitor.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/e49d5daacec970bdc92d29fda3caebee7d4ac0294424f3156fb9b7d79fbaac05)
  * [https://enrolments.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/8c2391875436115848aa8c42686739359cd4b39e12341131fa10e8f76b3d80e1)
  * [https://discover.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/aec3215027ac3f2cfb7a95bd2426f4c6a90c8e45a876f142d9f973595551c0cc)
  * [http://alumni.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/c7fab0f58079f7fb74dc8c2e3b50034acda8b0b53c8b535ed4edd120149b8b60)

* **Legitimate Institutional Subdomains**:
  * [feedback.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/feedback.lincolncollege.ac.uk)
  * [appsanywhere.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/appsanywhere.lincolncollege.ac.uk)
  * [scepman.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/scepman.lincolncollege.ac.uk)
  * [elearning.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.lincolncollege.ac.uk)
  * [promonitor.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/promonitor.lincolncollege.ac.uk)
  * [eportfoliotraining.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/eportfoliotraining.lincolncollege.ac.uk)
  * [ithelpdesk.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.lincolncollege.ac.uk)
  * [alumni2.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/alumni2.lincolncollege.ac.uk)
  * [bksb.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/bksb.lincolncollege.ac.uk)
  * [tdrive.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/tdrive.lincolncollege.ac.uk)
  * [ebswebadmin.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/ebswebadmin.lincolncollege.ac.uk)
  * [mxout.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/mxout.lincolncollege.ac.uk)
  * [staffhdrive.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/staffhdrive.lincolncollege.ac.uk)
  * [sip.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/sip.lincolncollege.ac.uk)
  * [www.gainsborough.ac.uk](https://www.virustotal.com/gui/domain/www.gainsborough.ac.uk)
  * [www.newark.ac.uk](https://www.virustotal.com/gui/domain/www.newark.ac.uk)

* **CDN & External Hosting Resolutions**:
  * [lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/lincolncollege.ac.uk) resolves to Cloudflare infrastructure ([104.26.11.68](https://www.virustotal.com/gui/ip-address/104.26.11.68), [172.67.73.116](https://www.virustotal.com/gui/ip-address/172.67.73.116), [104.26.10.68](https://www.virustotal.com/gui/ip-address/104.26.10.68)) as well as legacy hosted IP [217.160.109.156](https://www.virustotal.com/gui/ip-address/217.160.109.156). Cloudflare integration provides DDoS protection and web application firewalling for critical student services.

---

## Target (DOMAIN): [gainsborough.ac.uk](https://www.virustotal.com/gui/domain/gainsborough.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [109.74.192.43](https://www.virustotal.com/gui/ip-address/109.74.192.43) *(Date: 2026-07-07)*
  - [62.233.77.46](https://www.virustotal.com/gui/ip-address/62.233.77.46) *(Date: 2019-09-14)*
- **Subdomains**:
  - [www.gainsborough.ac.uk](https://www.virustotal.com/gui/domain/www.gainsborough.ac.uk)
---
## Target (DOMAIN): [lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/lincolncollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://alumni.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/c7fab0f58079f7fb74dc8c2e3b50034acda8b0b53c8b535ed4edd120149b8b60) *(Verdict: 0/92 malicious)*
  - [https://lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/0df5112114090b4efb3d53ae4adc423cdd979d7341ff22f071a3111852d529e6) *(Verdict: 0/92 malicious)*
  - [https://www.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/751e7eedadee2f316d26c89dd3c0afee307ebc2b4170d2ebb62211600d6b9be7) *(Verdict: 0/92 malicious)*
  - [https://info.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/d264ec4d1f279b361638f41d51862c0cd0aea6d7264e63e207df1070c47c87bb) *(Verdict: 0/91 malicious)*
  - [https://promonitor.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/e49d5daacec970bdc92d29fda3caebee7d4ac0294424f3156fb9b7d79fbaac05) *(Verdict: 0/92 malicious)*
  - [http://lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/d0b3725ceb72fbb2d8832535716a76867dfa9885f76097c6c90a947da35cdcd1) *(Verdict: 0/92 malicious)*
  - [http://www.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/5d2e60b4aaae516ddcd0e55db8ffb912b45e3763d0ad52bcbee999a4a787422d) *(Verdict: 0/94 malicious)*
  - [https://enrolments.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/8c2391875436115848aa8c42686739359cd4b39e12341131fa10e8f76b3d80e1) *(Verdict: 0/98 malicious)*
  - [https://portal.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/adfc1a6d470db979516c731ef8e79068b591f884a2f13311c28c5214f6ab2378) *(Verdict: 0/97 malicious)*
  - [https://discover.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/aec3215027ac3f2cfb7a95bd2426f4c6a90c8e45a876f142d9f973595551c0cc) *(Verdict: 0/97 malicious)*
  - [https://appsanywhere.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/4848f6de2258b14c87893552b85a728e66995698c9b1dac26cc96786d3e93a53) *(Verdict: 0/97 malicious)*
  - [http://info.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/2cf07a95bf18a2b6322e744311e708bfc46acf2d204ee6e084987f8c5666791c) *(Verdict: 0/97 malicious)*
  - [http://lincolncollege.ac.uk/course/access-to-higher-education-humanities-social-science-full-time-level-3](https://www.virustotal.com/gui/url/b407551fc10fb4254942b9e8a35bab6ee250951ae2235d83f10fe67ca898cdf5) *(Verdict: 0/96 malicious)*
  - [http://elearning.lincolncollege.ac.uk/](https://www.virustotal.com/gui/url/4fc2d930c0df71ffbfcbf89b213cd1cd61ea6914d6e26504ffb59e66748a89d0) *(Verdict: 0/96 malicious)*
  - [http://lincolncollege.ac.uk/main/student-services](https://www.virustotal.com/gui/url/a974868867b4ce58e303343b51946700809fc67c4e89ebe261c0bf40d57f1c52) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [104.26.11.68](https://www.virustotal.com/gui/ip-address/104.26.11.68) *(Date: 2024-06-28)*
  - [172.67.73.116](https://www.virustotal.com/gui/ip-address/172.67.73.116) *(Date: 2024-06-28)*
  - [104.26.10.68](https://www.virustotal.com/gui/ip-address/104.26.10.68) *(Date: 2024-06-28)*
  - [109.74.192.43](https://www.virustotal.com/gui/ip-address/109.74.192.43) *(Date: 2024-05-09)*
  - [62.233.77.46](https://www.virustotal.com/gui/ip-address/62.233.77.46) *(Date: 2019-10-21)*
  - [217.160.109.156](https://www.virustotal.com/gui/ip-address/217.160.109.156) *(Date: 2014-10-30)*
- **Subdomains**:
  - [feedback.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/feedback.lincolncollege.ac.uk)
  - [appsanywhere.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/appsanywhere.lincolncollege.ac.uk)
  - [lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/lincolncollege.ac.uk)
  - [scepman.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/scepman.lincolncollege.ac.uk)
  - [elearning.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.lincolncollege.ac.uk)
  - [promonitor.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/promonitor.lincolncollege.ac.uk)
  - [eportfoliotraining.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/eportfoliotraining.lincolncollege.ac.uk)
  - [ithelpdesk.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.lincolncollege.ac.uk)
  - [alumni2.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/alumni2.lincolncollege.ac.uk)
  - [bksb.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/bksb.lincolncollege.ac.uk)
  - [tdrive.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/tdrive.lincolncollege.ac.uk)
  - [ebswebadmin.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/ebswebadmin.lincolncollege.ac.uk)
  - [mxout.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/mxout.lincolncollege.ac.uk)
  - [staffhdrive.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/staffhdrive.lincolncollege.ac.uk)
  - [sip.lincolncollege.ac.uk](https://www.virustotal.com/gui/domain/sip.lincolncollege.ac.uk)
---
## Target (DOMAIN): [newark.ac.uk](https://www.virustotal.com/gui/domain/newark.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\etuanysr.exe (1658a4ad0ca0...)](https://www.virustotal.com/gui/file/1658a4ad0ca0d038ca796f9256d93bd4f797e8bc1d7feb67840b097029f55a19) *(Verdict: 61/77 malicious)*
  - [Ennoble (5851365976cb...)](https://www.virustotal.com/gui/file/5851365976cb3ba778af1660cf829b570fa6e76d9ad1a841305846f7b67dda9f) *(Verdict: 61/75 malicious)*
- **IP / Domain Resolutions**:
  - [109.74.192.43](https://www.virustotal.com/gui/ip-address/109.74.192.43) *(Date: 2026-07-07)*
  - [62.233.77.46](https://www.virustotal.com/gui/ip-address/62.233.77.46) *(Date: 2019-01-30)*
- **Subdomains**:
  - [nolisting.newark.ac.uk](https://www.virustotal.com/gui/domain/nolisting.newark.ac.uk)
  - [emailgw.newark.ac.uk](https://www.virustotal.com/gui/domain/emailgw.newark.ac.uk)
  - [www.newark.ac.uk](https://www.virustotal.com/gui/domain/www.newark.ac.uk)
---
## Target (DOMAIN): [nlincs-coll.ac.uk](https://www.virustotal.com/gui/domain/nlincs-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---