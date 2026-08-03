# GTI Analysis Report
Generated on: 2026-07-31 13:03:02


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Intelligence Analysis

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Portfolio:** East Durham College Digital Infrastructure & Domain Assets

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across five domain assets associated with East Durham College: [eastdurham.ac.uk](https://www.virustotal.com/gui/domain/eastdurham.ac.uk), [ed6.ac.uk](https://www.virustotal.com/gui/domain/ed6.ac.uk), [edc.ac.uk](https://www.virustotal.com/gui/domain/edc.ac.uk), [edhcc.ac.uk](https://www.virustotal.com/gui/domain/edhcc.ac.uk), and [houghall.ac.uk](https://www.virustotal.com/gui/domain/houghall.ac.uk).

Overall, the analyzed infrastructure maintains a clean posture with a **NONE / UNDETECTED** overall severity rating across all major domain targets. Security engine consensus from 91 distinct vendors confirmed no malicious flagging on the root domains themselves. 

Key Findings:
* **Infrastructure Consolidation:** Significant historical and operational overlap exists across domains, sharing IP resolution points such as [77.72.2.34](https://www.virustotal.com/gui/ip-address/77.72.2.34) and [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1).
* **Minor Anomaly Detected:** A single security vendor flagged [http://houghall.ac.uk/](https://www.virustotal.com/gui/url/ffdaa27ad49a6e0ec768928c30bcb4479a55fcf770163a290aada632ae60114b) as malicious (1/90 vendor verdict). This is evaluated as a low-confidence detection or false positive, though continuous inspection of legacy HTTP endpoints is recommended.
* **Attack Surface Surface Area:** Operational subdomains related to Identity Provider services ([idp.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/idp.eastdurham.ac.uk)), Password Resets ([pwdreset.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/pwdreset.eastdurham.ac.uk)), and Remote Support ([helpdesk.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.eastdurham.ac.uk)) present prime targets for targeted phishing and credential-harvesting campaigns common in the higher education vertical.

---

## II. Threat Actors and Campaigns

Based on the aggregated threat telemetry gathered from VirusTotal / GTI, **no specific APT groups, cybercrime threat actors, or named active malware campaigns** are directly linked to these assets at this time.

However, from a CTI sector analysis perspective, academic institutions exhibiting extended public identity infrastructures (e.g., [idp.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/idp.eastdurham.ac.uk) and [fs.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/fs.eastdurham.ac.uk)) are frequently targeted by financially motivated threat actors (e.g., initial access brokers, ransomware affiliates) and adversary-in-the-middle (AiTM) phishing kits (e.g., Evilginx2). 

Analysts should treat identity endpoints as high-value assets and monitor external communication paths resolving back to [77.72.2.34](https://www.virustotal.com/gui/ip-address/77.72.2.34) and [192.124.249.130](https://www.virustotal.com/gui/ip-address/192.124.249.130) for unauthorized domain squatting or impersonation campaigns targeting staff and students.

---

## III. Actionable Summary

### Priority Remediation & Security Recommendations
1. **HTTP to HTTPS Enforcement:** Force HSTS across all HTTP endpoints (notably [http://houghall.ac.uk/](https://www.virustotal.com/gui/url/ffdaa27ad49a6e0ec768928c30bcb4479a55fcf770163a290aada632ae60114b), [http://self.eastdurham.ac.uk/](https://www.virustotal.com/gui/url/33c585a8204d35f3d364df9feadfb549920f0da971a9509039545308a7132fff), [http://eastdurham.ac.uk/](https://www.virustotal.com/gui/url/dc2a13a7a03ad8428b162251af41d4f9fbce3b21cd6947d6665649409e9ddd84), and [http://edc.ac.uk/](https://www.virustotal.com/gui/url/525587cc711e33dd5264259f04bc882fe486caadc784b7b9f3e5465328f677e0)) to eliminate unencrypted data transit and clear low-confidence vendor flags.
2. **Identity Portal Monitoring:** Apply enhanced MFA and conditional access controls to [idp.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/idp.eastdurham.ac.uk), [pwdreset.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/pwdreset.eastdurham.ac.uk), and [fs.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/fs.eastdurham.ac.uk).
3. **Subdomain Hygiene:** Conduct an audit of development and legacy subdomains such as [dev.edc.ac.uk](https://www.virustotal.com/gui/domain/dev.edc.ac.uk) and [statos.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/statos.eastdurham.ac.uk) to prevent subdomain takeover risks.

### Proactive Detection Rules

#### YARA Signature: Academic Portal Phishing Detection
The following YARA rule is engineered to detect malicious landing pages or payloads attempting to impersonate East Durham College portals:

```yara
rule Suspicious_Academic_Phishing_Landing {
    meta:
        description = "Detects credential phishing kits spoofing East Durham College identity assets"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $brand_name = "East Durham" ascii wide nocase
        $domain_ref = "eastdurham.ac.uk" ascii wide nocase
        $idp_string = "idp.eastdurham.ac.uk" ascii wide nocase
        $pwd_reset = "pwdreset.eastdurham.ac.uk" ascii wide nocase
        
        $login_kw1 = "Sign in with your organizational account" ascii wide nocase
        $login_kw2 = "User Name" ascii wide nocase
        $login_kw3 = "Password" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and
        (($brand_name or $domain_ref) and ($idp_string or $pwd_reset)) and
        any of ($login_kw*)
}
```

### Network Monitoring Candidates

The following network indicators reflect historical and active IP allocations for the institution. Network operations should benchmark these for baseline traffic filtering:

* **Associated Domain Indicators for SIEM Threat Hunting:**
  * Target Domains: [eastdurham.ac.uk](https://www.virustotal.com/gui/domain/eastdurham.ac.uk), [ed6.ac.uk](https://www.virustotal.com/gui/domain/ed6.ac.uk), [edc.ac.uk](https://www.virustotal.com/gui/domain/edc.ac.uk), [edhcc.ac.uk](https://www.virustotal.com/gui/domain/edhcc.ac.uk), [houghall.ac.uk](https://www.virustotal.com/gui/domain/houghall.ac.uk)
  * Suspicious Endpoint Flagged: [http://houghall.ac.uk/](https://www.virustotal.com/gui/url/ffdaa27ad49a6e0ec768928c30bcb4479a55fcf770163a290aada632ae60114b)

* **Infrastructure IP Candidates:**
  * [192.124.249.130](https://www.virustotal.com/gui/ip-address/192.124.249.130) (Active hosting for [edc.ac.uk](https://www.virustotal.com/gui/domain/edc.ac.uk) as of 2025)
  * [77.72.2.34](https://www.virustotal.com/gui/ip-address/77.72.2.34) (Shared historical hosting across multiple college domains)
  * [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1) (Shared historical proxy/CDN routing node)
  * [192.237.224.60](https://www.virustotal.com/gui/ip-address/192.237.224.60) (Historical IP - [eastdurham.ac.uk](https://www.virustotal.com/gui/domain/eastdurham.ac.uk))
  * [83.166.171.181](https://www.virustotal.com/gui/ip-address/83.166.171.181) (Historical IP - [ed6.ac.uk](https://www.virustotal.com/gui/domain/ed6.ac.uk))
  * [195.194.74.130](https://www.virustotal.com/gui/ip-address/195.194.74.130) (Historical IP - [edc.ac.uk](https://www.virustotal.com/gui/domain/edc.ac.uk))

---

## IV. Key Threats Identified

Threat analysis of the provided dataset shows no critical or high-severity malware files, active C2 channels, or ransomware deployment indicators. Threat findings are categorized below by severity level:

### Low Severity Anomalies

#### 1. Singular Endpoint Detection Flag
* **Indicator:** [http://houghall.ac.uk/](https://www.virustotal.com/gui/url/ffdaa27ad49a6e0ec768928c30bcb4479a55fcf770163a290aada632ae60114b)
* **Verdict:** 1/90 Security Vendors Flagged Malicious
* **Severity:** LOW
* **Analysis:** A single vendor out of 90 marked the cleartext HTTP endpoint for [houghall.ac.uk](https://www.virustotal.com/gui/domain/houghall.ac.uk) as malicious. This typically occurs when a domain serves unencrypted traffic, contains broken redirects, or shares an IP address that previously hosted malicious content. No associated malicious file payload hash was reported in relation to this URL.

### Informational / Exposure Surface Findings

#### 1. High-Value Identity and Infrastructure Subdomains
* **Domain Context:** [eastdurham.ac.uk](https://www.virustotal.com/gui/domain/eastdurham.ac.uk)
* **Subdomains Identified:**
  * [idp.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/idp.eastdurham.ac.uk) (Identity Provider)
  * [pwdreset.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/pwdreset.eastdurham.ac.uk) (Self-Service Password Reset)
  * [fs.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/fs.eastdurham.ac.uk) (Federation Services / File System)
  * [helpdesk.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.eastdurham.ac.uk) (IT Helpdesk Portal)
  * [bb.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/bb.eastdurham.ac.uk) (Blackboard Learning Management System)
  * [mta-sts.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.eastdurham.ac.uk) (Mail Transfer Agent Strict Transport Security)
* **Severity:** INFORMATIONAL
* **Analysis:** These subdomains expose administrative login mechanisms and core services. While currently uncompromised (0 vendor flags), public exposure of services like SSO identity providers (`idp`) and password reset mechanisms (`pwdreset`) makes them prime targets for password spraying, brute-forcing, and AiTM phishing campaigns.

---

## V. Undetected/Benign Observations

All root target domains and the vast majority of associated communication URLs, IP resolutions, and subdomains returned **UNDETECTED** verdicts with a severity rating of **NONE**.

### Clean Root Domains
* [eastdurham.ac.uk](https://www.virustotal.com/gui/domain/eastdurham.ac.uk) (0/91 vendors flagged)
* [ed6.ac.uk](https://www.virustotal.com/gui/domain/ed6.ac.uk) (0/91 vendors flagged)
* [edc.ac.uk](https://www.virustotal.com/gui/domain/edc.ac.uk) (0/91 vendors flagged)
* [edhcc.ac.uk](https://www.virustotal.com/gui/domain/edhcc.ac.uk) (0/91 vendors flagged)
* [houghall.ac.uk](https://www.virustotal.com/gui/domain/houghall.ac.uk) (0/91 vendors flagged)

### Verified Benign Web Resources & URLs
The following sampled web URLs returned 0 malicious flags across all testing security engines:
* Main Portal Links: [https://eastdurham.ac.uk/](https://www.virustotal.com/gui/url/f6df4d3cb33b802efd740e51aba2872c9a0aabcc0982c02d8cfee8cb05a5f575), [http://www.eastdurham.ac.uk/](https://www.virustotal.com/gui/url/0a6ecf9068b0f77de35ef7db41720fea011c669e8389f3fb2e2b85dc0b1148e4), [https://edc.ac.uk/](https://www.virustotal.com/gui/url/b24d811c717712635d2c427e9651d2b909beb9c3a5349d8332ba087a39b3f359), and [https://www.edc.ac.uk/](https://www.virustotal.com/gui/url/01c05d70ab6519dfe75887b0a6295f0cd31635a3c1472b5aad3dbbe05c9908a7).
* Internal/Functional Services: [https://start.eastdurham.ac.uk/](https://www.virustotal.com/gui/url/85a1b337f428f6109f33a139e0baedccdd8e81fe60070c36054345fab68a0fea), [http://self.eastdurham.ac.uk/](https://www.virustotal.com/gui/url/33c585a8204d35f3d364df9feadfb549920f0da971a9509039545308a7132fff), and [https://self.eastdurham.ac.uk/](https://www.virustotal.com/gui/url/4c4e3a5b3d9ead6007bbc119fea0294ad9130b327c7502f1bf3b9e929a3fdaa9).
* Academic Outreach & Knowledgebase URLs:
  * [https://edc.ac.uk/knowledge-base/topic/a-quick-guide-to-higher-technical-qualifications-htqs](https://www.virustotal.com/gui/url/44915d00421d0018f1e8a1fe7359323a24853d959f83cfb0ee95045f9df09fa7)
  * [https://edc.ac.uk/discover/updates/news-archive/robertson-homes-east-durham-college-partnership-to-develop-amazing](https://www.virustotal.com/gui/url/b1d429995ed030fc11bae2cac0909f0d53bb4753b2041663e1832d81a1a1762a)
  * [https://edc.ac.uk/discover/events/peterlee-campustechnical-academy-come-to-college-open-evening-4th-june-2025?utm_source=spotify&utm_campaign=spotify-final-plee-open-evening&utm_id=spotify-final-plee-open-evening](https://www.virustotal.com/gui/url/385b54b386e92f6553028c21a9e261c19b7b64aae41787731428a1dc140fa936)

### Benign Subdomain & Infrastructure Entities
Additional legitimate subdomains identified within standard operational parameters include:
* [start.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/start.eastdurham.ac.uk)
* [compass.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/compass.eastdurham.ac.uk)
* [lyncdiscover.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.eastdurham.ac.uk)
* [gw.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/gw.eastdurham.ac.uk)
* [sip.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/sip.eastdurham.ac.uk)
* [enterpriseenrollment.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.eastdurham.ac.uk)
* [cdc.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/cdc.eastdurham.ac.uk)
* [www.ed6.ac.uk](https://www.virustotal.com/gui/domain/www.ed6.ac.uk)
* [dev.edc.ac.uk](https://www.virustotal.com/gui/domain/dev.edc.ac.uk)
* [dns0.edc.ac.uk](https://www.virustotal.com/gui/domain/dns0.edc.ac.uk)
* [www.edc.ac.uk](https://www.virustotal.com/gui/domain/www.edc.ac.uk)

**Conclusion:** The infrastructure evaluated presents a clean security baseline with no active threat campaigns or severe malware detections. Security teams should focus on routine access control maintenance across identity subdomains and standard web security posture enforcement.

---

## Target (DOMAIN): [eastdurham.ac.uk](https://www.virustotal.com/gui/domain/eastdurham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://self.eastdurham.ac.uk/](https://www.virustotal.com/gui/url/33c585a8204d35f3d364df9feadfb549920f0da971a9509039545308a7132fff) *(Verdict: 0/92 malicious)*
  - [http://eastdurham.ac.uk/](https://www.virustotal.com/gui/url/dc2a13a7a03ad8428b162251af41d4f9fbce3b21cd6947d6665649409e9ddd84) *(Verdict: 0/93 malicious)*
  - [https://eastdurham.ac.uk/](https://www.virustotal.com/gui/url/f6df4d3cb33b802efd740e51aba2872c9a0aabcc0982c02d8cfee8cb05a5f575) *(Verdict: 0/93 malicious)*
  - [http://www.eastdurham.ac.uk/](https://www.virustotal.com/gui/url/0a6ecf9068b0f77de35ef7db41720fea011c669e8389f3fb2e2b85dc0b1148e4) *(Verdict: 0/97 malicious)*
  - [https://start.eastdurham.ac.uk/](https://www.virustotal.com/gui/url/85a1b337f428f6109f33a139e0baedccdd8e81fe60070c36054345fab68a0fea) *(Verdict: 0/97 malicious)*
  - [https://self.eastdurham.ac.uk/](https://www.virustotal.com/gui/url/4c4e3a5b3d9ead6007bbc119fea0294ad9130b327c7502f1bf3b9e929a3fdaa9) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.2.34](https://www.virustotal.com/gui/ip-address/77.72.2.34) *(Date: 2022-05-09)*
  - [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1) *(Date: 2019-12-11)*
  - [192.237.224.60](https://www.virustotal.com/gui/ip-address/192.237.224.60) *(Date: 2018-05-08)*
- **Subdomains**:
  - [eastdurham.ac.uk](https://www.virustotal.com/gui/domain/eastdurham.ac.uk)
  - [mta-sts.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.eastdurham.ac.uk)
  - [start.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/start.eastdurham.ac.uk)
  - [idp.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/idp.eastdurham.ac.uk)
  - [compass.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/compass.eastdurham.ac.uk)
  - [lyncdiscover.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.eastdurham.ac.uk)
  - [gw.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/gw.eastdurham.ac.uk)
  - [sip.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/sip.eastdurham.ac.uk)
  - [enterpriseenrollment.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.eastdurham.ac.uk)
  - [cdc.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/cdc.eastdurham.ac.uk)
  - [bb.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/bb.eastdurham.ac.uk)
  - [fs.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/fs.eastdurham.ac.uk)
  - [helpdesk.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.eastdurham.ac.uk)
  - [pwdreset.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/pwdreset.eastdurham.ac.uk)
  - [statos.eastdurham.ac.uk](https://www.virustotal.com/gui/domain/statos.eastdurham.ac.uk)
---
## Target (DOMAIN): [ed6.ac.uk](https://www.virustotal.com/gui/domain/ed6.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [77.72.2.34](https://www.virustotal.com/gui/ip-address/77.72.2.34) *(Date: 2022-05-12)*
  - [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1) *(Date: 2019-12-08)*
  - [83.166.171.181](https://www.virustotal.com/gui/ip-address/83.166.171.181) *(Date: 2015-08-07)*
- **Subdomains**:
  - [www.ed6.ac.uk](https://www.virustotal.com/gui/domain/www.ed6.ac.uk)
---
## Target (DOMAIN): [edc.ac.uk](https://www.virustotal.com/gui/domain/edc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://edc.ac.uk/](https://www.virustotal.com/gui/url/525587cc711e33dd5264259f04bc882fe486caadc784b7b9f3e5465328f677e0) *(Verdict: 0/92 malicious)*
  - [https://edc.ac.uk/](https://www.virustotal.com/gui/url/b24d811c717712635d2c427e9651d2b909beb9c3a5349d8332ba087a39b3f359) *(Verdict: 0/92 malicious)*
  - [http://www.edc.ac.uk/](https://www.virustotal.com/gui/url/0ea10f5beec055e97139b0bde5e4e4fec504051d4eed2d11c3bed599e5d37d3d) *(Verdict: 0/93 malicious)*
  - [https://edc.ac.uk/knowledge-base/topic/a-quick-guide-to-higher-technical-qualifications-htqs](https://www.virustotal.com/gui/url/44915d00421d0018f1e8a1fe7359323a24853d959f83cfb0ee95045f9df09fa7) *(Verdict: 0/93 malicious)*
  - [https://edc.ac.uk/discover/updates/news-archive/robertson-homes-east-durham-college-partnership-to-develop-amazing](https://www.virustotal.com/gui/url/b1d429995ed030fc11bae2cac0909f0d53bb4753b2041663e1832d81a1a1762a) *(Verdict: 0/95 malicious)*
  - [https://www.edc.ac.uk/](https://www.virustotal.com/gui/url/01c05d70ab6519dfe75887b0a6295f0cd31635a3c1472b5aad3dbbe05c9908a7) *(Verdict: 0/98 malicious)*
  - [https://edc.ac.uk/discover/events/peterlee-campustechnical-academy-come-to-college-open-evening-4th-june-2025?utm_source=spotify&utm_campaign=spotify-final-plee-open-evening&utm_id=spotify-final-plee-open-evening](https://www.virustotal.com/gui/url/385b54b386e92f6553028c21a9e261c19b7b64aae41787731428a1dc140fa936) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.130](https://www.virustotal.com/gui/ip-address/192.124.249.130) *(Date: 2025-03-06)*
  - [77.72.2.34](https://www.virustotal.com/gui/ip-address/77.72.2.34) *(Date: 2022-04-22)*
  - [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1) *(Date: 2019-12-09)*
  - [195.194.74.130](https://www.virustotal.com/gui/ip-address/195.194.74.130) *(Date: 2019-02-13)*
- **Subdomains**:
  - [edc.ac.uk](https://www.virustotal.com/gui/domain/edc.ac.uk)
  - [dev.edc.ac.uk](https://www.virustotal.com/gui/domain/dev.edc.ac.uk)
  - [dns0.edc.ac.uk](https://www.virustotal.com/gui/domain/dns0.edc.ac.uk)
  - [www.edc.ac.uk](https://www.virustotal.com/gui/domain/www.edc.ac.uk)
---
## Target (DOMAIN): [edhcc.ac.uk](https://www.virustotal.com/gui/domain/edhcc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [houghall.ac.uk](https://www.virustotal.com/gui/domain/houghall.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://houghall.ac.uk/](https://www.virustotal.com/gui/url/ffdaa27ad49a6e0ec768928c30bcb4479a55fcf770163a290aada632ae60114b) *(Verdict: 1/90 malicious)*
---