# GTI Analysis Report
Generated on: 2026-07-31 13:49:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of target domain `wilberforce.ac.uk`

**Date of Analysis:** July 31, 2026  
**Target Assessed:** [wilberforce.ac.uk](https://www.virustotal.com/gui/domain/wilberforce.ac.uk)  
**Overall Verdict:** Undetected / Clean (0/91 Security Vendors Flagged)  
**Assessed Risk Level:** Low / Informational  

---

## I. Executive Summary

A comprehensive threat intelligence review was performed on the educational domain [wilberforce.ac.uk](https://www.virustotal.com/gui/domain/wilberforce.ac.uk) utilizing multi-engine telemetry and threat correlation data from VirusTotal/GTI. The evaluation indicates **zero malicious indicators** associated with the target domain. Out of 91 global security vendor analysis engines, none categorized [wilberforce.ac.uk](https://www.virustotal.com/gui/domain/wilberforce.ac.uk) as malicious, suspicious, or compromised, resulting in an overall assessment verdict of **UNDETECTED** and a severity rating of **NONE**.

Analysis of associated telemetry—encompassing 15 distinct URLs, 6 historical IP address resolutions, and 15 subdomains—revealed a standard digital footprint typical of a UK higher education/further education institution. While no active malicious activity, active malware hosting, or C2 (Command & Control) communications were observed, the exposure of core institutional infrastructure (such as authentication portals, virtual desktop interfaces, and administrative webmail) necessitates ongoing attack surface management to prevent credential harvesting or perimeter compromise.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
* **Identified Actors:** None.
* **Analysis:** Querying cross-engine correlation datasets yielded no direct links between [wilberforce.ac.uk](https://www.virustotal.com/gui/domain/wilberforce.ac.uk) and known Advanced Persistent Threat (APT) groups, threat groups, or cybercrime syndicates.

### Threat Campaigns
* **Identified Campaigns:** None.
* **Analysis:** No active phishing campaigns, ransomware staging, or malware distribution campaigns were linked to the target infrastructure at the time of telemetry generation.

### Contextual Sector Threat Assessment
Although no threat actor activity was detected, academic institutions using domain structures like [wilberforce.ac.uk](https://www.virustotal.com/gui/domain/wilberforce.ac.uk) remain frequent targets for opportunists and cybercrime groups focusing on:
1. **Credential Harvesting:** Targeting centralized single sign-on services such as [adfs.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/adfs.wilberforce.ac.uk) and [webmail.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/webmail.wilberforce.ac.uk).
2. **Initial Access Brokerage:** Attempting brute-force or exploitation against exposed remote desktop/virtualization entry points such as [vdi.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/vdi.wilberforce.ac.uk).
3. **Content Management System Exploitation:** Exploiting web content management platforms hosting documents or media (e.g., public upload pathways under WordPress).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce Multi-Factor Authentication (MFA):** Ensure strict, phishing-resistant MFA policies are mandated across critical gateway subdomains, specifically [adfs.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/adfs.wilberforce.ac.uk), [vdi.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/vdi.wilberforce.ac.uk), and [mail.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/mail.wilberforce.ac.uk).
2. **Attack Surface Management & Subdomain Auditing:** Periodically audit non-standard subdomains and legacy/test environments (e.g., [cedartest.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/cedartest.wilberforce.ac.uk), [237.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/237.wilberforce.ac.uk), [238.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/238.wilberforce.ac.uk), [242.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/242.wilberforce.ac.uk), and [234.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/234.wilberforce.ac.uk)) to prevent stale DNS records and unauthorized exposure.
3. **Web Application Firewall (WAF) & Upload Controls:** Ensure WordPress content management components (hosting static uploads such as [https://wilberforce.ac.uk/wp-content/uploads/2024/04/THEMES-OF-THE-WEEK-1.pdf](https://www.virustotal.com/gui/url/7bc05e32bfc7d4e7ddf4f3acd2aca6f59489aab91d761ce96845550118e25d7e)) enforce strict extension controls and scan for embedded script injection.

### Proactive Threat Hunting & YARA Detection Rules
Because no malicious binaries were present in the provided telemetry, defensive YARA rules are provided to proactively detect potential web application backdoors and malicious PDF constructs targeting web endpoints:

```yara
rule Generic_PHP_Webshell_Detection {
    meta:
        description = "Proactive detection for PHP webshells on web server upload directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii case-insensitive
        $eval = "eval(" ascii case-insensitive
        $base64 = "base64_decode(" ascii case-insensitive
        $exec1 = "system(" ascii case-insensitive
        $exec2 = "passthru(" ascii case-insensitive
        $exec3 = "shell_exec(" ascii case-insensitive
        $exec4 = "proc_open(" ascii case-insensitive
    condition:
        $php_tag at 0 and ($eval or $base64) and 1 of ($exec*)
}

rule Suspicious_PDF_Embedded_JavaScript {
    meta:
        description = "Detects PDF documents with embedded JavaScript or automatic execution triggers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_magic = "%PDF-" ascii
        $js1 = "/JS" ascii
        $js2 = "/JavaScript" ascii
        $open_action = "/OpenAction" ascii
        $auto_action = "/AA" ascii
    condition:
        $pdf_magic at 0 and ($js1 or $js2) and ($open_action or $auto_action)
}
```

### Network Blocklist Candidates
* **Active Blocking Recommendation:** **None.** No domain, URL, or IP address in the provided dataset exhibited malicious scoring.
* **Baseline Logging & Monitoring Candidates:** Historical IP resolutions should be retained in Security Information and Event Management (SIEM) threat hunting baselines:
  * [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)
  * [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)
  * [92.205.25.19](https://www.virustotal.com/gui/ip-address/92.205.25.19)
  * [78.109.172.148](https://www.virustotal.com/gui/ip-address/78.109.172.148)
  * [77.104.181.197](https://www.virustotal.com/gui/ip-address/77.104.181.197)
  * [178.62.67.61](https://www.virustotal.com/gui/ip-address/178.62.67.61)

---

## IV. Key Threats Identified

An analysis of the dataset categorizes potential threat severity as follows:

### Critical Severity Threats
* **Count:** 0
* **Details:** No critical malware, extortion threats, or active exploitations detected.

### High Severity Threats
* **Count:** 0
* **Details:** No high-risk command-and-control servers or active malicious payloads detected.

### Medium / Low Operational Exposure Risks
While no files or URLs tested positive for malicious content, structural exposure creates potential operational threat vectors:

1. **Authentication Infrastructure Exposure:**
   * **Domain Asset:** [adfs.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/adfs.wilberforce.ac.uk)
   * **Risk:** Public exposure of Active Directory Federation Services (ADFS) endpoints provides attackers with a target for password spraying and credential stuffing attacks.

2. **Remote Access Services Exposure:**
   * **Domain Asset:** [vdi.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/vdi.wilberforce.ac.uk)
   * **Risk:** Exposed Virtual Desktop Infrastructure (VDI) portals represent high-value targets for initial network entry if vulnerabilities or weak user credentials exist.

3. **Public Document Repository Management:**
   * **Associated URLs:** [https://wilberforce.ac.uk/wp-content/uploads/2024/04/THEMES-OF-THE-WEEK-1.pdf](https://www.virustotal.com/gui/url/7bc05e32bfc7d4e7ddf4f3acd2aca6f59489aab91d761ce96845550118e25d7e) and [https://wilberforce.ac.uk/wp-content/uploads/2024/04/THEMES-OF-THE-WEEK-2.pdf](https://www.virustotal.com/gui/url/dd270e7c6bd7662f1652a7dfaeb69861aca34adda1f8d0cc445dc124ad51f551)
   * **Risk:** Evaluated at 0/96 malicious detections. Public upload paths within WordPress structures (`wp-content/uploads/`) must maintain strict upload policies to avoid staging unauthorized executable content.

---

## V. Undetected/Benign Observations

All assets evaluated within the GTI telemetry dataset returned clean verdicts. The detailed breakdown of benign observations is organized below:

### 1. Web Endpoints and Content Resources (0 Malicious Flags)
The following web resources were analyzed across 90+ security engines and confirmed benign:
* Main institution URLs: [https://www.wilberforce.ac.uk/](https://www.virustotal.com/gui/url/f84e91217a9d1303c35322a0c96ae6e0761165cb6169bf4ca1bd1950c79dfa6c) (0/92), [http://wilberforce.ac.uk/](https://www.virustotal.com/gui/url/78c48e28edd90a191ea0f6107a80b1c270cdb418f00ce9fec23920511145dc0b) (0/92), and [https://wilberforce.ac.uk/](https://www.virustotal.com/gui/url/9167623baabc3395763e3d15c4c2692b44bfe12823110ff91be9efe10d2801ce) (0/92).
* Portal & Internal Services: [http://cedar.wilberforce.ac.uk/](https://www.virustotal.com/gui/url/9c48bb52c479c67c98b00fa703db3eff3eaaf30f23f7ba4c062c215064181a51) (0/92) and [https://servicedesk.wilberforce.ac.uk/](https://www.virustotal.com/gui/url/3a3fc3c6ca78c3255163785a5bd97e15bd08e4a86f9d73d73b41f92bb0ea4c86) (0/95).
* Email Link Handler: [http://mailto:enquiries@wilberforce.ac.uk/](https://www.virustotal.com/gui/url/460edb1be4b9d3345b5c74dfa337289fb28ceec5bd0cf09e82afc3759782e42c) (0/97).
* Media Assets & Documents: [https://wilberforce.ac.uk/wp-content/themes/wilberforce/images/svgs/socials/yt.svg](https://www.virustotal.com/gui/url/cf4617dc49049ae1e260af33aa4bb562ea8df9b0516cb12b1d4e0a84d7fb877b) (0/95), [https://wilberforce.ac.uk/wp-content/uploads/2024/04/THEMES-OF-THE-WEEK-1.pdf](https://www.virustotal.com/gui/url/7bc05e32bfc7d4e7ddf4f3acd2aca6f59489aab91d761ce96845550118e25d7e) (0/96), and [https://wilberforce.ac.uk/wp-content/uploads/2024/04/THEMES-OF-THE-WEEK-2.pdf](https://www.virustotal.com/gui/url/dd270e7c6bd7662f1652a7dfaeb69861aca34adda1f8d0cc445dc124ad51f551) (0/96).
* Course & Information Pages: 
  * [https://wilberforce.ac.uk/courses/l3-uniformed-protective-services-policing-crime-punishment-pathway/](https://www.virustotal.com/gui/url/ad7c20b15153f03146ae81dc0be42ae5c5d4536db07846133fd0c29cc94a1d82) (0/97)
  * [https://wilberforce.ac.uk/term-dates/](https://www.virustotal.com/gui/url/6c55cda94500bd26d1475772361ddf9989d9d407305efb5b0e132f781cf9643f) (0/96)
  * [https://wilberforce.ac.uk/news/why-wilberforce-new-college-video-now-live/](https://www.virustotal.com/gui/url/3136c1b0102e40e34d500ae994de6af12eecca06a3fb42af27078959a7126b9f) (0/96)
  * [https://wilberforce.ac.uk/prospective-students/why-wilberforce/](https://www.virustotal.com/gui/url/1da88b519adec235e35148cbcd2c3a76ff281324c78ecaaba6d4cad9b1b25ab8) (0/93)
  * [https://wilberforce.ac.uk/courses/criminology-wjec-l3-applied-diploma/](https://www.virustotal.com/gui/url/92e68b56a5697da851db50c90fb794bacbb9f803898a62bf5db2a79f6af2cb4f) (0/91)
  * [https://wilberforce.ac.uk/students/](https://www.virustotal.com/gui/url/0a64f7f5f93fec40b329eb4f1ae4dcd26573febe1f16265f282663e0d4d9bca9) (0/90)

### 2. Subdomain Infrastructure Assessment
The identified subdomains correlate with standard operational functions of an educational establishment:
* Communication & Mail Services: [mail.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/mail.wilberforce.ac.uk), [webmail.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/webmail.wilberforce.ac.uk).
* Student & Administrative Services: [cedar.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/cedar.wilberforce.ac.uk), [launchpad.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/launchpad.wilberforce.ac.uk), [servicedesk.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.wilberforce.ac.uk), [sharepoint.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.wilberforce.ac.uk).
* Identity & Virtualization Portals: [adfs.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/adfs.wilberforce.ac.uk), [vdi.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/vdi.wilberforce.ac.uk).
* Media & Development Hosts: [radio.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/radio.wilberforce.ac.uk), [video.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/video.wilberforce.ac.uk), [cedartest.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/cedartest.wilberforce.ac.uk).
* Operational / Numeric Identifiers: [234.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/234.wilberforce.ac.uk), [237.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/237.wilberforce.ac.uk), [238.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/238.wilberforce.ac.uk), [242.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/242.wilberforce.ac.uk).

### 3. Historical IP Resolutions
Historical DNS mapping indicates hosting infrastructure across standard cloud and hosting provider blocks:
* Cloud/Hosting IPs (2023): [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10), [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11).
* Legacy Server IPs (2019–2022): [92.205.25.19](https://www.virustotal.com/gui/ip-address/92.205.25.19), [78.109.172.148](https://www.virustotal.com/gui/ip-address/78.109.172.148), [77.104.181.197](https://www.virustotal.com/gui/ip-address/77.104.181.197), [178.62.67.61](https://www.virustotal.com/gui/ip-address/178.62.67.61).

**Conclusion:** The domain [wilberforce.ac.uk](https://www.virustotal.com/gui/domain/wilberforce.ac.uk) is assessed as **BENIGN**. Continuous monitoring of exposed user access points is recommended to maintain posture against external threats.

---

## Target (DOMAIN): [wilberforce.ac.uk](https://www.virustotal.com/gui/domain/wilberforce.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.wilberforce.ac.uk/](https://www.virustotal.com/gui/url/f84e91217a9d1303c35322a0c96ae6e0761165cb6169bf4ca1bd1950c79dfa6c) *(Verdict: 0/92 malicious)*
  - [http://wilberforce.ac.uk/](https://www.virustotal.com/gui/url/78c48e28edd90a191ea0f6107a80b1c270cdb418f00ce9fec23920511145dc0b) *(Verdict: 0/92 malicious)*
  - [https://wilberforce.ac.uk/](https://www.virustotal.com/gui/url/9167623baabc3395763e3d15c4c2692b44bfe12823110ff91be9efe10d2801ce) *(Verdict: 0/92 malicious)*
  - [http://cedar.wilberforce.ac.uk/](https://www.virustotal.com/gui/url/9c48bb52c479c67c98b00fa703db3eff3eaaf30f23f7ba4c062c215064181a51) *(Verdict: 0/92 malicious)*
  - [https://wilberforce.ac.uk/wp-content/themes/wilberforce/images/svgs/socials/yt.svg](https://www.virustotal.com/gui/url/cf4617dc49049ae1e260af33aa4bb562ea8df9b0516cb12b1d4e0a84d7fb877b) *(Verdict: 0/95 malicious)*
  - [https://servicedesk.wilberforce.ac.uk/](https://www.virustotal.com/gui/url/3a3fc3c6ca78c3255163785a5bd97e15bd08e4a86f9d73d73b41f92bb0ea4c86) *(Verdict: 0/95 malicious)*
  - [http://mailto:enquiries@wilberforce.ac.uk/](https://www.virustotal.com/gui/url/460edb1be4b9d3345b5c74dfa337289fb28ceec5bd0cf09e82afc3759782e42c) *(Verdict: 0/97 malicious)*
  - [https://wilberforce.ac.uk/courses/l3-uniformed-protective-services-policing-crime-punishment-pathway/](https://www.virustotal.com/gui/url/ad7c20b15153f03146ae81dc0be42ae5c5d4536db07846133fd0c29cc94a1d82) *(Verdict: 0/97 malicious)*
  - [https://wilberforce.ac.uk/wp-content/uploads/2024/04/THEMES-OF-THE-WEEK-1.pdf](https://www.virustotal.com/gui/url/7bc05e32bfc7d4e7ddf4f3acd2aca6f59489aab91d761ce96845550118e25d7e) *(Verdict: 0/96 malicious)*
  - [https://wilberforce.ac.uk/term-dates/](https://www.virustotal.com/gui/url/6c55cda94500bd26d1475772361ddf9989d9d407305efb5b0e132f781cf9643f) *(Verdict: 0/96 malicious)*
  - [https://wilberforce.ac.uk/wp-content/uploads/2024/04/THEMES-OF-THE-WEEK-2.pdf](https://www.virustotal.com/gui/url/dd270e7c6bd7662f1652a7dfaeb69861aca34adda1f8d0cc445dc124ad51f551) *(Verdict: 0/96 malicious)*
  - [https://wilberforce.ac.uk/news/why-wilberforce-new-college-video-now-live/](https://www.virustotal.com/gui/url/3136c1b0102e40e34d500ae994de6af12eecca06a3fb42af27078959a7126b9f) *(Verdict: 0/96 malicious)*
  - [https://wilberforce.ac.uk/prospective-students/why-wilberforce/](https://www.virustotal.com/gui/url/1da88b519adec235e35148cbcd2c3a76ff281324c78ecaaba6d4cad9b1b25ab8) *(Verdict: 0/93 malicious)*
  - [https://wilberforce.ac.uk/courses/criminology-wjec-l3-applied-diploma/](https://www.virustotal.com/gui/url/92e68b56a5697da851db50c90fb794bacbb9f803898a62bf5db2a79f6af2cb4f) *(Verdict: 0/91 malicious)*
  - [https://wilberforce.ac.uk/students/](https://www.virustotal.com/gui/url/0a64f7f5f93fec40b329eb4f1ae4dcd26573febe1f16265f282663e0d4d9bca9) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2023-08-26)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2023-08-26)*
  - [92.205.25.19](https://www.virustotal.com/gui/ip-address/92.205.25.19) *(Date: 2022-10-13)*
  - [78.109.172.148](https://www.virustotal.com/gui/ip-address/78.109.172.148) *(Date: 2020-01-23)*
  - [77.104.181.197](https://www.virustotal.com/gui/ip-address/77.104.181.197) *(Date: 2020-01-14)*
  - [178.62.67.61](https://www.virustotal.com/gui/ip-address/178.62.67.61) *(Date: 2019-11-19)*
- **Subdomains**:
  - [webmail.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/webmail.wilberforce.ac.uk)
  - [radio.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/radio.wilberforce.ac.uk)
  - [237.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/237.wilberforce.ac.uk)
  - [cedartest.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/cedartest.wilberforce.ac.uk)
  - [cedar.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/cedar.wilberforce.ac.uk)
  - [242.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/242.wilberforce.ac.uk)
  - [launchpad.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/launchpad.wilberforce.ac.uk)
  - [238.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/238.wilberforce.ac.uk)
  - [sharepoint.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.wilberforce.ac.uk)
  - [234.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/234.wilberforce.ac.uk)
  - [adfs.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/adfs.wilberforce.ac.uk)
  - [servicedesk.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.wilberforce.ac.uk)
  - [video.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/video.wilberforce.ac.uk)
  - [vdi.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/vdi.wilberforce.ac.uk)
  - [mail.wilberforce.ac.uk](https://www.virustotal.com/gui/domain/mail.wilberforce.ac.uk)
---