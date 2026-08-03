# GTI Analysis Report
Generated on: 2026-07-31 13:48:39


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** Academic Domains ([walcat.ac.uk](https://www.virustotal.com/gui/domain/walcat.ac.uk) & [walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/walsallcollege.ac.uk))

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted using VirusTotal / Google Threat Intelligence (GTI) data targeting infrastructure associated with UK higher education entities: [walcat.ac.uk](https://www.virustotal.com/gui/domain/walcat.ac.uk) and [walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/walsallcollege.ac.uk). 

### Key Findings & Trends:
* **Clean Security Verdicts:** Neither target domain shows malicious activity, returning **0/91 security vendor detections** (**UNDETECTED**, Severity: **NONE**). All associated URLs, subdomains, and historical IP resolutions currently present no direct threat indicators or vendor flags.
* **Attack Surface & Critical Infrastructure Exposure:** The intelligence dataset outlines a typical educational enterprise infrastructure layout. Subdomains highlight exposed web services including Identity Providers ([idp.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.walsallcollege.ac.uk)), Learning Management Systems ([moodle.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle.walsallcollege.ac.uk)), Remote Desktop Farms ([rdfarm.walcat.ac.uk](https://www.virustotal.com/gui/domain/rdfarm.walcat.ac.uk), [waccrdfarm.walcat.ac.uk](https://www.virustotal.com/gui/domain/waccrdfarm.walcat.ac.uk)), and administrative staff/student portals ([staffportal.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/staffportal.walsallcollege.ac.uk), [preenrolment.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/preenrolment.walsallcollege.ac.uk)).
* **Security Posture & Legacy Vulnerabilities:** Multiple non-TLS HTTP endpoints (such as [http://applicationportal.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/04f55dc4ae248eec0bb439417f77889760ec7c84db9d814558075d200d924867) and [http://rdfarm.walcat.ac.uk/](https://www.virustotal.com/gui/url/d176f1e1935f62d8af300a59cc696cb2d6da5b6035d5b198ff3886033fbf1d6e)) represent a potential configuration risk (e.g., Man-in-the-Middle risk) if strict HTTPS enforcement and HSTS (HTTP Strict Transport Security) are not universally applied.

Overall, the risk profile for the analyzed telemetry is low from an active compromise standpoint, but requires ongoing surface management regarding authentication portals and legacy remote access services.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated VirusTotal/GTI telemetry analyzed as of 2026-07-31:
* **No Active Threat Actors Identified:** There is no intelligence linking [walcat.ac.uk](https://www.virustotal.com/gui/domain/walcat.ac.uk) or [walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/walsallcollege.ac.uk) to specific Advanced Persistent Threat (APT) groups or cybercrime syndicates.
* **No Correlated Malicious Campaigns:** No active phishing, malware delivery, or ransomware infrastructure was observed operating under these domains.

### Sector Threat Intelligence Context:
While no threat actors were explicitly linked in this data, academic and educational institutions (`.ac.uk`) represent high-value targets for threat actors focusing on:
1. **Credential Harvesting:** Targeting Single Sign-On (SSO) and Identity Provider assets such as [idp.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.walsallcollege.ac.uk) via spear-phishing campaigns.
2. **Initial Access via Remote Desktop Services:** RDP infrastructure such as [rdfarm.walcat.ac.uk](https://www.virustotal.com/gui/domain/rdfarm.walcat.ac.uk) and [waccrdfarm.walcat.ac.uk](https://www.virustotal.com/gui/domain/waccrdfarm.walcat.ac.uk) are common attack targets for brute-force attacks and vulnerability exploitation (e.g., BlueKeep, MS17-010).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps:
1. **Enforce HTTPS and HTTP Strict Transport Security (HSTS):** Configure mandatory 301 redirects to HTTPS for unencrypted URLs ([http://walcat.ac.uk/](https://www.virustotal.com/gui/url/9374db13e19ddb1d671510de9bbce6a9b2ad8bac2bfa9547f0886cdd8b0cdefb), [http://applicationportal.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/04f55dc4ae248eec0bb439417f77889760ec7c84db9d814558075d200d924867), [http://cis.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/889a94f4b61c692dc76a4c7c1e09b715faa7644c2b381513aac38f352963a91f), [http://walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/08e196ab8661372b6e63976fbb38da0c3b341473817a619f1fa1c1a3c856d67d), and [http://www.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/f3e0b94748dbb69721298bb8fbd0a38e80336e063a10cad5fad9d552ac7841d9)) to safeguard user credentials.
2. **Harden Identity and Portal Endpoints:** Implement robust Multi-Factor Authentication (MFA) and rate limiting on SSO and learning infrastructure like [idp.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.walsallcollege.ac.uk), [moodle.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle.walsallcollege.ac.uk), and [staffportal.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/staffportal.walsallcollege.ac.uk).
3. **Secure Remote Services:** Restrict direct internet exposure of Remote Desktop Services on [rdfarm.walcat.ac.uk](https://www.virustotal.com/gui/domain/rdfarm.walcat.ac.uk) and [waccrdfarm.walcat.ac.uk](https://www.virustotal.com/gui/domain/waccrdfarm.walcat.ac.uk) behind a VPN or Zero Trust Network Access (ZTNA) gateway.

### Proactive Threat Hunting YARA Rule Syntax
The following YARA rule is drafted to hunt for malicious credential harvesting artifacts or phishing kits attempting to impersonate or target these academic portals:

```yara
rule Hunt_Academic_Portal_Phishing_Artifacts {
    meta:
        description = "Detects credential harvesting scripts targeting specific academic institution web portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"

    strings:
        $domain1 = "walsallcollege.ac.uk" ascii case_insensitive
        $domain2 = "walcat.ac.uk" ascii case_insensitive
        
        $form_user = "username" ascii case_insensitive
        $form_pass = "password" ascii case_insensitive
        $form_action = "action=" ascii case_insensitive
        $post_method = "method=\"post\"" ascii case_insensitive

    condition:
        any of ($domain*) and all of ($form_*) and $post_method
}
```

### Network Blocklist Candidates:
* **Active Malicious Candidates:** None (0 IPs or domains currently exhibit malicious vendor consensus).
* **Monitoring / Verification IPs:** Historical IP resolutions tied to these academic services should be routinely audited against network firewall rules to ensure stale hosting IPs are decommissioned:
  * [54.75.234.33](https://www.virustotal.com/gui/ip-address/54.75.234.33)
  * [195.195.46.238](https://www.virustotal.com/gui/ip-address/195.195.46.238)
  * [195.195.47.19](https://www.virustotal.com/gui/ip-address/195.195.47.19)
  * [195.195.47.20](https://www.virustotal.com/gui/ip-address/195.195.47.20)
  * [162.13.184.102](https://www.virustotal.com/gui/ip-address/162.13.184.102)
  * [134.213.56.222](https://www.virustotal.com/gui/ip-address/134.213.56.222)
  * [82.147.20.132](https://www.virustotal.com/gui/ip-address/82.147.20.132)

---

## IV. Key Threats Identified

### Critical Severity Threats
* *None identified in the analyzed dataset.*

### High Severity Threats
* *None identified in the analyzed dataset.*

### Medium / Low Risk Attack Surface Vectors

#### Unencrypted HTTP Protocol Exposure
* **Affected Assets:** 
  * [http://walcat.ac.uk/](https://www.virustotal.com/gui/url/9374db13e19ddb1d671510de9bbce6a9b2ad8bac2bfa9547f0886cdd8b0cdefb)
  * [http://rdfarm.walcat.ac.uk/](https://www.virustotal.com/gui/url/d176f1e1935f62d8af300a59cc696cb2d6da5b6035d5b198ff3886033fbf1d6e)
  * [http://applicationportal.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/04f55dc4ae248eec0bb439417f77889760ec7c84db9d814558075d200d924867)
  * [http://cis.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/889a94f4b61c692dc76a4c7c1e09b715faa7644c2b381513aac38f352963a91f)
  * [http://walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/08e196ab8661372b6e63976fbb38da0c3b341473817a619f1fa1c1a3c856d67d)
  * [http://www.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/f3e0b94748dbb69721298bb8fbd0a38e80336e063a10cad5fad9d552ac7841d9)
* **Risk Evaluation:** Although security engines list these endpoints as benign, transmitting traffic over plain HTTP leaves communication vulnerable to interception, session hijacking, or automated credential sniffing on local networks.

---

## V. Undetected/Benign Observations

All assets in the provided dataset were evaluated and confirmed to be undetected and benign by VirusTotal security vendors.

### Target Domain 1: [walcat.ac.uk](https://www.virustotal.com/gui/domain/walcat.ac.uk)
* **Vendor Verdict:** 0/91 Malicious Flags (Undetected / Benign)
* **Associated Infrastructure & Subdomains:**
  * **Core Name Servers & Network Operations:** [dns0.walcat.ac.uk](https://www.virustotal.com/gui/domain/dns0.walcat.ac.uk), [dns1.walcat.ac.uk](https://www.virustotal.com/gui/domain/dns1.walcat.ac.uk), [dns2.walcat.ac.uk](https://www.virustotal.com/gui/domain/dns2.walcat.ac.uk), [externaldns1.walcat.ac.uk](https://www.virustotal.com/gui/domain/externaldns1.walcat.ac.uk), [externaldns2.walcat.ac.uk](https://www.virustotal.com/gui/domain/externaldns2.walcat.ac.uk). These serve standard authoritative DNS mapping functions.
  * **Remote Access Infrastructure:** [rdfarm.walcat.ac.uk](https://www.virustotal.com/gui/domain/rdfarm.walcat.ac.uk) and [waccrdfarm.walcat.ac.uk](https://www.virustotal.com/gui/domain/waccrdfarm.walcat.ac.uk). These hosts manage Remote Desktop Services (RDS).
  * **Internal/Host Systems:** [hml.walcat.ac.uk](https://www.virustotal.com/gui/domain/hml.walcat.ac.uk).
* **Associated URLs:**
  * [https://walcat.ac.uk/](https://www.virustotal.com/gui/url/56711e6b0f9d03bf90145b6549fb30f60a465e7bb01c144649a89d941686eb50) (0/95 malicious)
  * [http://rdfarm.walcat.ac.uk/](https://www.virustotal.com/gui/url/d176f1e1935f62d8af300a59cc696cb2d6da5b6035d5b198ff3886033fbf1d6e) (0/98 malicious)
  * [http://walcat.ac.uk/](https://www.virustotal.com/gui/url/9374db13e19ddb1d671510de9bbce6a9b2ad8bac2bfa9547f0886cdd8b0cdefb) (0/96 malicious)
* **Historical IP Mapping:**
  * [54.75.234.33](https://www.virustotal.com/gui/ip-address/54.75.234.33) (AWS EU-West Cloud Infrastructure, recorded 2015-07-01).

### Target Domain 2: [walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/walsallcollege.ac.uk)
* **Vendor Verdict:** 0/91 Malicious Flags (Undetected / Benign)
* **Associated Infrastructure & Subdomains:**
  * **Identity & Authentication:** [idp.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.walsallcollege.ac.uk) (SAML/Shibboleth/SSO Identity Provider).
  * **Learning & Student Services:** [moodle.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle.walsallcollege.ac.uk), [preenrolment.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/preenrolment.walsallcollege.ac.uk), [acceptance.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/acceptance.walsallcollege.ac.uk), [cis.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/cis.walsallcollege.ac.uk), [wcgevents.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/wcgevents.walsallcollege.ac.uk).
  * **Administrative & Staff Web Systems:** [staffportal.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/staffportal.walsallcollege.ac.uk), [sharepoint.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.walsallcollege.ac.uk), [teams.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/teams.walsallcollege.ac.uk), [sip.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.walsallcollege.ac.uk), [safecom.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/safecom.walsallcollege.ac.uk), [qoe.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/qoe.walsallcollege.ac.uk), [utm-ncb.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/utm-ncb.walsallcollege.ac.uk), [wcg.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/wcg.walsallcollege.ac.uk), [walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/walsallcollege.ac.uk).
* **Associated Secure Web Endpoints (0 Vendor Detections):**
  * [https://applicationportal.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/5aabb54d6acc216c78e33b83d0a4206619e60b9a1917478f4cd3d1ebe9b6c85f) (0/92 malicious)
  * [https://walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/a349ddef0a9cdf6bdef50612973c8d291528959ebb048e1fc6127217fba018ce) (0/93 malicious)
  * [https://courseinfo.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/6623d7313a048fa26f46258b84893491c58c21a249358fa0796b41c37f590c29) (0/92 malicious)
  * [https://moodle.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/fe2e4740393caf122891b6f9d5c9f436c7cd3405cf36a341d44bffb96401563a) (0/95 malicious)
  * [https://staffportal.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/c5110935271ecfad33048f83dd1c9a9a95c94a28898a20cd897045d87ce3e346) (0/98 malicious)
  * [https://preenrolment.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/9d5fa4dd6ee9c0ff0ddf45115007e5ff55c99d78941062773e2b73f9f5836a89) (0/98 malicious)
  * [https://www.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/b1abc9b1e83963060a5765c1cbb8f8a5106a43e061bcc9bee018b6d28c7c66b9) (0/98 malicious)
  * [https://wcghome.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/d0c796e628348ca6211b470ba82f7c2f5cd932a10faaeebaa93e52f34a429da1) (0/97 malicious)
  * [https://cis.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/4916805c6816b3de62458a16007fd592e1c80a64dd77459b344cc2b8f7cad35f) (0/96 malicious)
* **Historical IP Address Resolutions:**
  * [195.195.46.238](https://www.virustotal.com/gui/ip-address/195.195.46.238) (JANET Academic Network, 2020-01-07)
  * [195.195.47.19](https://www.virustotal.com/gui/ip-address/195.195.47.19) (JANET Academic Network, 2019-10-09)
  * [195.195.47.20](https://www.virustotal.com/gui/ip-address/195.195.47.20) (JANET Academic Network, 2017-03-13)
  * [162.13.184.102](https://www.virustotal.com/gui/ip-address/162.13.184.102) (Rackspace Infrastructure, 2016-03-02)
  * [134.213.56.222](https://www.virustotal.com/gui/ip-address/134.213.56.222) (Rackspace Infrastructure, 2015-06-30)
  * [82.147.20.132](https://www.virustotal.com/gui/ip-address/82.147.20.132) (2014-07-16)

### Conclusion:
The current telemetry reflects a clean external posture with zero active security flags. Regular routine attack surface monitoring is recommended to preserve institutional integrity.

---

## Target (DOMAIN): [walcat.ac.uk](https://www.virustotal.com/gui/domain/walcat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://walcat.ac.uk/](https://www.virustotal.com/gui/url/56711e6b0f9d03bf90145b6549fb30f60a465e7bb01c144649a89d941686eb50) *(Verdict: 0/95 malicious)*
  - [http://rdfarm.walcat.ac.uk/](https://www.virustotal.com/gui/url/d176f1e1935f62d8af300a59cc696cb2d6da5b6035d5b198ff3886033fbf1d6e) *(Verdict: 0/98 malicious)*
  - [http://walcat.ac.uk/](https://www.virustotal.com/gui/url/9374db13e19ddb1d671510de9bbce6a9b2ad8bac2bfa9547f0886cdd8b0cdefb) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [54.75.234.33](https://www.virustotal.com/gui/ip-address/54.75.234.33) *(Date: 2015-07-01)*
- **Subdomains**:
  - [dns2.walcat.ac.uk](https://www.virustotal.com/gui/domain/dns2.walcat.ac.uk)
  - [hml.walcat.ac.uk](https://www.virustotal.com/gui/domain/hml.walcat.ac.uk)
  - [dns1.walcat.ac.uk](https://www.virustotal.com/gui/domain/dns1.walcat.ac.uk)
  - [waccrdfarm.walcat.ac.uk](https://www.virustotal.com/gui/domain/waccrdfarm.walcat.ac.uk)
  - [rdfarm.walcat.ac.uk](https://www.virustotal.com/gui/domain/rdfarm.walcat.ac.uk)
  - [externaldns2.walcat.ac.uk](https://www.virustotal.com/gui/domain/externaldns2.walcat.ac.uk)
  - [dns0.walcat.ac.uk](https://www.virustotal.com/gui/domain/dns0.walcat.ac.uk)
  - [externaldns1.walcat.ac.uk](https://www.virustotal.com/gui/domain/externaldns1.walcat.ac.uk)
---
## Target (DOMAIN): [walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/walsallcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://applicationportal.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/04f55dc4ae248eec0bb439417f77889760ec7c84db9d814558075d200d924867) *(Verdict: 0/92 malicious)*
  - [http://cis.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/889a94f4b61c692dc76a4c7c1e09b715faa7644c2b381513aac38f352963a91f) *(Verdict: 0/92 malicious)*
  - [https://applicationportal.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/5aabb54d6acc216c78e33b83d0a4206619e60b9a1917478f4cd3d1ebe9b6c85f) *(Verdict: 0/92 malicious)*
  - [http://walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/08e196ab8661372b6e63976fbb38da0c3b341473817a619f1fa1c1a3c856d67d) *(Verdict: 0/92 malicious)*
  - [http://www.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/f3e0b94748dbb69721298bb8fbd0a38e80336e063a10cad5fad9d552ac7841d9) *(Verdict: 0/92 malicious)*
  - [https://walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/a349ddef0a9cdf6bdef50612973c8d291528959ebb048e1fc6127217fba018ce) *(Verdict: 0/93 malicious)*
  - [https://courseinfo.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/6623d7313a048fa26f46258b84893491c58c21a249358fa0796b41c37f590c29) *(Verdict: 0/92 malicious)*
  - [https://moodle.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/fe2e4740393caf122891b6f9d5c9f436c7cd3405cf36a341d44bffb96401563a) *(Verdict: 0/95 malicious)*
  - [https://staffportal.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/c5110935271ecfad33048f83dd1c9a9a95c94a28898a20cd897045d87ce3e346) *(Verdict: 0/98 malicious)*
  - [https://preenrolment.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/9d5fa4dd6ee9c0ff0ddf45115007e5ff55c99d78941062773e2b73f9f5836a89) *(Verdict: 0/98 malicious)*
  - [https://www.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/b1abc9b1e83963060a5765c1cbb8f8a5106a43e061bcc9bee018b6d28c7c66b9) *(Verdict: 0/98 malicious)*
  - [https://wcghome.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/d0c796e628348ca6211b470ba82f7c2f5cd932a10faaeebaa93e52f34a429da1) *(Verdict: 0/97 malicious)*
  - [https://cis.walsallcollege.ac.uk/](https://www.virustotal.com/gui/url/4916805c6816b3de62458a16007fd592e1c80a64dd77459b344cc2b8f7cad35f) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.46.238](https://www.virustotal.com/gui/ip-address/195.195.46.238) *(Date: 2020-01-07)*
  - [195.195.47.19](https://www.virustotal.com/gui/ip-address/195.195.47.19) *(Date: 2019-10-09)*
  - [195.195.47.20](https://www.virustotal.com/gui/ip-address/195.195.47.20) *(Date: 2017-03-13)*
  - [162.13.184.102](https://www.virustotal.com/gui/ip-address/162.13.184.102) *(Date: 2016-03-02)*
  - [134.213.56.222](https://www.virustotal.com/gui/ip-address/134.213.56.222) *(Date: 2015-06-30)*
  - [82.147.20.132](https://www.virustotal.com/gui/ip-address/82.147.20.132) *(Date: 2014-07-16)*
- **Subdomains**:
  - [teams.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/teams.walsallcollege.ac.uk)
  - [preenrolment.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/preenrolment.walsallcollege.ac.uk)
  - [cis.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/cis.walsallcollege.ac.uk)
  - [acceptance.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/acceptance.walsallcollege.ac.uk)
  - [qoe.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/qoe.walsallcollege.ac.uk)
  - [utm-ncb.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/utm-ncb.walsallcollege.ac.uk)
  - [wcgevents.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/wcgevents.walsallcollege.ac.uk)
  - [wcg.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/wcg.walsallcollege.ac.uk)
  - [safecom.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/safecom.walsallcollege.ac.uk)
  - [idp.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.walsallcollege.ac.uk)
  - [sharepoint.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.walsallcollege.ac.uk)
  - [moodle.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/moodle.walsallcollege.ac.uk)
  - [walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/walsallcollege.ac.uk)
  - [staffportal.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/staffportal.walsallcollege.ac.uk)
  - [sip.walsallcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.walsallcollege.ac.uk)
---