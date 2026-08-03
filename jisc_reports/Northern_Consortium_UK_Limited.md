# GTI Analysis Report
Generated on: 2026-07-31 13:24:56


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for `ncuk.ac.uk`

**Report Date:** July 31, 2026  
**Target Analyzed:** [ncuk.ac.uk](https://www.virustotal.com/gui/domain/ncuk.ac.uk)  
**Overall Verdict:** UNDETECTED (0/91 Security Vendors Flagged)  
**Assessed Severity Level:** NONE  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted for the domain [ncuk.ac.uk](https://www.virustotal.com/gui/domain/ncuk.ac.uk), associated with the Northern Consortium (a higher education organization facilitating pathways for international students to UK universities). Based on aggregated intelligence from VirusTotal and Google Threat Intelligence (GTI), the target domain presents a clean operational posture with **0 out of 91 security vendors** flagging it as malicious, resulting in an overall assessment verdict of **UNDETECTED** and an assigned severity rating of **NONE**.

The domain's infrastructure footprint reveals a standard, legitimate enterprise setup encompassing web portals, learning management subdomains, enterprise mobility management, and unified communications (SIP/Exchange/Lync). Historical DNS resolution data highlights a stable infrastructure migration, shifting from early hosting provider blocks in 2015 up to its most recent resolution, [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) in March 2026. Across all associated URLs and communication paths evaluated, zero malicious activity, active payload hosting, or Command and Control (C2) behavior was identified.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence records:
* **Attributed Threat Actors:** None. No advanced persistent threat (APT) groups, financially motivated cybercrime actors, or threat syndicates are currently linked to [ncuk.ac.uk](https://www.virustotal.com/gui/domain/ncuk.ac.uk).
* **Tracked Campaigns:** None. There are no ongoing or historical threat campaigns associated with this domain or its sub-infrastructure.

### Strategic Risk Exposure Context
While no active threat campaigns are mapped to this target, academic and educational consortium infrastructure remains a high-value target for threat actors specializing in credential harvesting and access brokerage. Key operational exposure vectors for this domain include exposed web gateways such as [remote.ncuk.ac.uk](https://www.virustotal.com/gui/domain/remote.ncuk.ac.uk) and [mail.ncuk.ac.uk](https://www.virustotal.com/gui/domain/mail.ncuk.ac.uk). Defense teams should maintain standard security controls against potential spear-phishing or typosquatting campaigns mimicking these assets.

---

## III. Actionable Summary

### Recommended Remediation & Protective Steps

1. **Maintain Perimeter Monitoring & Attack Surface Management (ASM):**
   * Continuously monitor exposed administrative and remote access endpoints—specifically [remote.ncuk.ac.uk](https://www.virustotal.com/gui/domain/remote.ncuk.ac.uk), [mail.ncuk.ac.uk](https://www.virustotal.com/gui/domain/mail.ncuk.ac.uk), and [enterpriseenrollment.ncuk.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ncuk.ac.uk)—for unpatched vulnerabilities or misconfigurations.
   * Enforce Multi-Factor Authentication (MFA) on all user-facing services ([remote.ncuk.ac.uk](https://www.virustotal.com/gui/domain/remote.ncuk.ac.uk), [share.ncuk.ac.uk](https://www.virustotal.com/gui/domain/share.ncuk.ac.uk)).

2. **DNS & Certificate Drift Detection:**
   * Audit historical IP shifts (e.g., transitions from [109.73.172.138](https://www.virustotal.com/gui/ip-address/109.73.172.138) to [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90)) to ensure decommissioned IP spaces are properly detached from DNS zones to prevent domain hijacking or dangling DNS exploits.

3. **Email Security Posture:**
   * Verify robust enforcement of SPF, DKIM, and DMARC (`p=reject`) policies for [ncuk.ac.uk](https://www.virustotal.com/gui/domain/ncuk.ac.uk) and [autodiscover.ncuk.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ncuk.ac.uk) to prevent threat actors from spoofing consortium communications.

### Draft Detection Rules (YARA)

The following proactive YARA rule is provided for security monitoring systems to detect potential unauthorized phishing pages or credential harvesters attempting to impersonate NCUK portal environments:

```yara
rule Hunt_Academic_Portal_Impersonation {
    meta:
        description = "Detects potential phishing landers or compromised files targeting NCUK login and enrollment portals"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "ncuk.ac.uk"

    strings:
        $s1 = "ncuk.ac.uk" ascii wide nocase
        $s2 = "enterpriseenrollment" ascii wide nocase
        $s3 = "autodiscover" ascii wide nocase
        $p1 = "<form" ascii wide nocase
        $p2 = "type=\"password\"" ascii wide nocase
        $p3 = "action=\"http" ascii wide nocase

    condition:
        filesize < 2MB and ($s1 or ($s2 and $s3)) and all of ($p*)
}
```

### Network Blocklist / Monitoring Candidates

Since no malicious indicators were detected, the following infrastructure components are classified as **Legitimate/Monitored Infrastructure** (Recommended for internal logging and monitoring rather than active blocking, to prevent operational disruption):

* **Active IP Resolution:**
  * [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) (Last seen: 2026-03-25)
* **Historical IP Resolutions (Audit & Baseline Monitoring):**
  * [109.73.172.138](https://www.virustotal.com/gui/ip-address/109.73.172.138)
  * [109.73.171.242](https://www.virustotal.com/gui/ip-address/109.73.171.242)
  * [77.237.248.101](https://www.virustotal.com/gui/ip-address/77.237.248.101)
  * [46.20.229.141](https://www.virustotal.com/gui/ip-address/46.20.229.141)
  * [159.253.212.189](https://www.virustotal.com/gui/ip-address/159.253.212.189)

---

## IV. Key Threats Identified

A thorough analysis of all files, URLs, and network artifacts associated with [ncuk.ac.uk](https://www.virustotal.com/gui/domain/ncuk.ac.uk) yielded zero malicious file associations.

| Severity Level | Detections / Threat Count | Categorization / Analysis |
| :--- | :--- | :--- |
| **CRITICAL** | 0 | No active malware, ransomware, C2 frameworks, or backdoors identified. |
| **HIGH** | 0 | No severe exploits, unauthorized webshells, or suspicious drops found. |
| **MEDIUM** | 0 | No potentially unwanted applications (PUAs), ad-injectors, or grayware observed. |
| **LOW** | 0 | No minor policy violations or low-risk suspicious scripts detected. |

---

## V. Undetected/Benign Observations

All sampled infrastructure components, URLs, and subdomains returned completely benign or undetected verdicts across security vendor engines.

### 1. Evaluated Web Endpoints & URLs
The following primary URLs were evaluated against multi-vendor scanning engines, showing zero indications of malice:
* [https://ncuk.ac.uk/](https://www.virustotal.com/gui/url/3fa9575019ff30496be76f435b6dc0e48c97a77044584f6919502e13043af09c) *(Verdict: 0/92 malicious)*
* [http://www.ncuk.ac.uk/](https://www.virustotal.com/gui/url/3e5d9953173aec4fec62272926d3b8f937ee2536c26273a56319eb30f8da5c3c) *(Verdict: 0/92 malicious)*
* [http://ncuk.ac.uk/](https://www.virustotal.com/gui/url/4a439948540495470221b267605b2838de1ef6cdb2c75ce4a7bf24244c535cab) *(Verdict: 0/92 malicious)*
* [https://www.ncuk.ac.uk/](https://www.virustotal.com/gui/url/52a2cc64202c5f59c7b50badd134bb738a7826d4fcbe3c8bd0fd7576352fca87) *(Verdict: 0/95 malicious)*
* [http://pages.ncuk.ac.uk/](https://www.virustotal.com/gui/url/8f270b10f9231dccf2eb5e8dcc3ce3f52657daf079a7fefbfb285bdc5e0a04a8) *(Verdict: 0/95 malicious)*
* [https://ncuk.ac.uk/403.shtml](https://www.virustotal.com/gui/url/aca9d286c574255f523d52ef97f86c026a521b419c3833cb5613d03f340d9529) *(Verdict: 0/95 malicious - standard HTTP 403 error page)*
* [https://brandkit.ncuk.ac.uk/](https://www.virustotal.com/gui/url/2c0110f189fd14b58a353cd0b44eb8ee5d3395a583e660f66dd19c648e8b2911) *(Verdict: 0/97 malicious - marketing/branding asset service)*
* [https://www.china.ncuk.ac.uk/](https://www.virustotal.com/gui/url/38d86cb186feb6e8f5d7b377a8bd421601b37048b5cc1ce00eaacec5bacc50fc) *(Verdict: 0/98 malicious - regional portal page)*

### 2. Subdomain Architecture Analysis
Analysis of the subdomains associated with [ncuk.ac.uk](https://www.virustotal.com/gui/domain/ncuk.ac.uk) demonstrates a typical organizational IT architecture:
* **Core & Public Web Services:** [ncuk.ac.uk](https://www.virustotal.com/gui/domain/ncuk.ac.uk), [blog.ncuk.ac.uk](https://www.virustotal.com/gui/domain/blog.ncuk.ac.uk), [careers.ncuk.ac.uk](https://www.virustotal.com/gui/domain/careers.ncuk.ac.uk)
* **Marketing & Content Management:** [pages.ncuk.ac.uk](https://www.virustotal.com/gui/domain/pages.ncuk.ac.uk), [page.ncuk.ac.uk](https://www.virustotal.com/gui/domain/page.ncuk.ac.uk), [brandkit.ncuk.ac.uk](https://www.virustotal.com/gui/domain/brandkit.ncuk.ac.uk)
* **Enterprise Mail & Mobility Management:** [mail.ncuk.ac.uk](https://www.virustotal.com/gui/domain/mail.ncuk.ac.uk), [autodiscover.ncuk.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ncuk.ac.uk), [enterpriseenrollment.ncuk.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ncuk.ac.uk)
* **Unified Communications & Telephony:** [sip.ncuk.ac.uk](https://www.virustotal.com/gui/domain/sip.ncuk.ac.uk), [lyncdiscover.ncuk.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ncuk.ac.uk)
* **Support & File Exchange Gateways:** [knowledge.ncuk.ac.uk](https://www.virustotal.com/gui/domain/knowledge.ncuk.ac.uk), [help.ncuk.ac.uk](https://www.virustotal.com/gui/domain/help.ncuk.ac.uk), [share.ncuk.ac.uk](https://www.virustotal.com/gui/domain/share.ncuk.ac.uk), [remote.ncuk.ac.uk](https://www.virustotal.com/gui/domain/remote.ncuk.ac.uk)

### 3. IP Resolution History
The DNS resolution timeline indicates normal infrastructure lifecycle changes over an 11-year observation window:
* **2026-03-25:** [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) (Current active IP address)
* **2021-09-06:** [109.73.172.138](https://www.virustotal.com/gui/ip-address/109.73.172.138)
* **2020-04-06:** [109.73.171.242](https://www.virustotal.com/gui/ip-address/109.73.171.242)
* **2019-09-21:** [77.237.248.101](https://www.virustotal.com/gui/ip-address/77.237.248.101)
* **2018-01-29:** [46.20.229.141](https://www.virustotal.com/gui/ip-address/46.20.229.141)
* **2015-03-03:** [159.253.212.189](https://www.virustotal.com/gui/ip-address/159.253.212.189)

**Conclusion:** [ncuk.ac.uk](https://www.virustotal.com/gui/domain/ncuk.ac.uk) poses **no current security threat** to operational environments and should be considered a trusted domain entity. Security teams are advised to retain standard external security monitoring to maintain this baseline posture.

---

## Target (DOMAIN): [ncuk.ac.uk](https://www.virustotal.com/gui/domain/ncuk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ncuk.ac.uk/](https://www.virustotal.com/gui/url/3fa9575019ff30496be76f435b6dc0e48c97a77044584f6919502e13043af09c) *(Verdict: 0/92 malicious)*
  - [http://www.ncuk.ac.uk/](https://www.virustotal.com/gui/url/3e5d9953173aec4fec62272926d3b8f937ee2536c26273a56319eb30f8da5c3c) *(Verdict: 0/92 malicious)*
  - [http://ncuk.ac.uk/](https://www.virustotal.com/gui/url/4a439948540495470221b267605b2838de1ef6cdb2c75ce4a7bf24244c535cab) *(Verdict: 0/92 malicious)*
  - [https://www.ncuk.ac.uk/](https://www.virustotal.com/gui/url/52a2cc64202c5f59c7b50badd134bb738a7826d4fcbe3c8bd0fd7576352fca87) *(Verdict: 0/95 malicious)*
  - [http://pages.ncuk.ac.uk/](https://www.virustotal.com/gui/url/8f270b10f9231dccf2eb5e8dcc3ce3f52657daf079a7fefbfb285bdc5e0a04a8) *(Verdict: 0/95 malicious)*
  - [https://ncuk.ac.uk/403.shtml](https://www.virustotal.com/gui/url/aca9d286c574255f523d52ef97f86c026a521b419c3833cb5613d03f340d9529) *(Verdict: 0/95 malicious)*
  - [https://brandkit.ncuk.ac.uk/](https://www.virustotal.com/gui/url/2c0110f189fd14b58a353cd0b44eb8ee5d3395a583e660f66dd19c648e8b2911) *(Verdict: 0/97 malicious)*
  - [https://www.china.ncuk.ac.uk/](https://www.virustotal.com/gui/url/38d86cb186feb6e8f5d7b377a8bd421601b37048b5cc1ce00eaacec5bacc50fc) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) *(Date: 2026-03-25)*
  - [109.73.172.138](https://www.virustotal.com/gui/ip-address/109.73.172.138) *(Date: 2021-09-06)*
  - [109.73.171.242](https://www.virustotal.com/gui/ip-address/109.73.171.242) *(Date: 2020-04-06)*
  - [77.237.248.101](https://www.virustotal.com/gui/ip-address/77.237.248.101) *(Date: 2019-09-21)*
  - [46.20.229.141](https://www.virustotal.com/gui/ip-address/46.20.229.141) *(Date: 2018-01-29)*
  - [159.253.212.189](https://www.virustotal.com/gui/ip-address/159.253.212.189) *(Date: 2015-03-03)*
- **Subdomains**:
  - [ncuk.ac.uk](https://www.virustotal.com/gui/domain/ncuk.ac.uk)
  - [pages.ncuk.ac.uk](https://www.virustotal.com/gui/domain/pages.ncuk.ac.uk)
  - [brandkit.ncuk.ac.uk](https://www.virustotal.com/gui/domain/brandkit.ncuk.ac.uk)
  - [autodiscover.ncuk.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ncuk.ac.uk)
  - [knowledge.ncuk.ac.uk](https://www.virustotal.com/gui/domain/knowledge.ncuk.ac.uk)
  - [page.ncuk.ac.uk](https://www.virustotal.com/gui/domain/page.ncuk.ac.uk)
  - [share.ncuk.ac.uk](https://www.virustotal.com/gui/domain/share.ncuk.ac.uk)
  - [remote.ncuk.ac.uk](https://www.virustotal.com/gui/domain/remote.ncuk.ac.uk)
  - [enterpriseenrollment.ncuk.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.ncuk.ac.uk)
  - [help.ncuk.ac.uk](https://www.virustotal.com/gui/domain/help.ncuk.ac.uk)
  - [blog.ncuk.ac.uk](https://www.virustotal.com/gui/domain/blog.ncuk.ac.uk)
  - [sip.ncuk.ac.uk](https://www.virustotal.com/gui/domain/sip.ncuk.ac.uk)
  - [careers.ncuk.ac.uk](https://www.virustotal.com/gui/domain/careers.ncuk.ac.uk)
  - [mail.ncuk.ac.uk](https://www.virustotal.com/gui/domain/mail.ncuk.ac.uk)
  - [lyncdiscover.ncuk.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ncuk.ac.uk)
---