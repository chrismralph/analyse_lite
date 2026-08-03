# GTI Analysis Report
Generated on: 2026-07-31 13:40:25


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Report Date:** 2026-07-31  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [quayside.ac.uk](https://www.virustotal.com/gui/domain/quayside.ac.uk) and [ucq.ac.uk](https://www.virustotal.com/gui/domain/ucq.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the UK higher education web assets and domain infrastructure for [quayside.ac.uk](https://www.virustotal.com/gui/domain/quayside.ac.uk) and [ucq.ac.uk](https://www.virustotal.com/gui/domain/ucq.ac.uk). Across all major scanning engines (0/91 security vendors flagging both target domains), no active malware hosting, malicious redirects, or command-and-control (C2) activity was observed in the evaluated telemetry.

Despite the benign security verdict (**UNDETECTED / NONE**), an operational security risk analysis of the domain topology reveals significant exposure surfaces typical of academic institutions. These include public-facing Identity Provider (IdP) authentication endpoints (e.g., [https://ucq.ac.uk/idp](https://www.virustotal.com/gui/url/b15bbd18366da09db1044162a79b052a5910e4c4494fb9178015ade4243ce3ca)), Learning Management Systems ([https://moodle.ucq.ac.uk/](https://www.virustotal.com/gui/url/025e01ca978a217691d1cf86ed2e37f57f5da65da37bca06e99dcb178dd6a6e6)), and remote administrative subdomains ([remote.ucq.ac.uk](https://www.virustotal.com/gui/domain/remote.ucq.ac.uk), [admin.quayside.ac.uk](https://www.virustotal.com/gui/domain/admin.quayside.ac.uk)). In addition, the presence of cleartext HTTP endpoints poses potential Person-in-the-Middle (PitM) risks. Security teams must treat these high-value infrastructure targets as primary hardening priorities.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
The aggregated dataset does not contain direct attribution to named advanced persistent threat (APT) groups, financial cybercrime syndicates, or active threat campaigns targeting [quayside.ac.uk](https://www.virustotal.com/gui/domain/quayside.ac.uk) or [ucq.ac.uk](https://www.virustotal.com/gui/domain/ucq.ac.uk). 

### Strategic Risk Context & Threat Vectors
While explicit threat actor activity is absent in the current telemetry, academic institutions operating similar footprints face recurring operational threats:
* **Credential Harvesting & IdP Exploitation:** Target infrastructure hosting Shibboleth/SAML single sign-on (SSO) endpoints like [http://idp.ucq.ac.uk/](https://www.virustotal.com/gui/url/f1ac90b11382a217a15fcc746f00ab0b52ec43bbf73984adc749c5a5350562a6) and [https://ucq.ac.uk/idp](https://www.virustotal.com/gui/url/b15bbd18366da09db1044162a79b052a5910e4c4494fb9178015ade4243ce3ca) are primary targets for phishing actors attempting to compromise student and staff accounts.
* **Initial Access Operations:** Subdomains dedicated to remote access and administration, such as [remote.ucq.ac.uk](https://www.virustotal.com/gui/domain/remote.ucq.ac.uk), [gate.ucq.ac.uk](https://www.virustotal.com/gui/domain/gate.ucq.ac.uk), and [admin.quayside.ac.uk](https://www.virustotal.com/gui/domain/admin.quayside.ac.uk), are frequently probed by Initial Access Brokers (IABs) looking for unpatched VPN/RDP vulnerabilities or weak authentication controls.
* **Subdomain Hijacking / Staging Surface Risk:** Pre-production environments like [staging3.ucq.ac.uk](https://www.virustotal.com/gui/domain/staging3.ucq.ac.uk) can present risks if left unmonitored or if pointing to stale cloud resources.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Enforce HTTPS Encryption & HSTS:** Enforce HTTP Strict Transport Security (HSTS) across all web endpoints, specifically enforcing redirects from insecure HTTP URLs such as [http://student.quayside.ac.uk/](https://www.virustotal.com/gui/url/4a56ec6b806b92c93ca40c97bae406377f69c4e5046aed0a76a9e7d11f94e764), [http://www.ucq.ac.uk/](https://www.virustotal.com/gui/url/9a3de5dfd49f9443d2668d9c26e99ab44ddd9e535257ee7da9e1ba8da8c29480), [http://moodle.ucq.ac.uk/](https://www.virustotal.com/gui/url/ca8f824085043698429d50f0db1daf17623abfe89ed64dd2efe84dcc605964ed), and [http://ucq.ac.uk/](https://www.virustotal.com/gui/url/bfaf05687baac6200811153c43adea7322ed357a4d1fd72ef9b3824ab4b09ac3) to encrypted HTTPS equivalents.
2. **Harden Identity Provider Endpoints:** Ensure Multi-Factor Authentication (MFA) is strictly enforced for all authentication traffic hitting [https://ucq.ac.uk/idp](https://www.virustotal.com/gui/url/b15bbd18366da09db1044162a79b052a5910e4c4494fb9178015ade4243ce3ca) and [http://idp.ucq.ac.uk/](https://www.virustotal.com/gui/url/f1ac90b11382a217a15fcc746f00ab0b52ec43bbf73984adc749c5a5350562a6).
3. **Restrict Remote Access Services:** Limit public exposure of administrative gateways like [remote.ucq.ac.uk](https://www.virustotal.com/gui/domain/remote.ucq.ac.uk), [gate.ucq.ac.uk](https://www.virustotal.com/gui/domain/gate.ucq.ac.uk), and [admin.quayside.ac.uk](https://www.virustotal.com/gui/domain/admin.quayside.ac.uk) behind IP allowlists, Zero Trust Network Access (ZTNA), or VPN security gateways.
4. **Decommission Staging Assets:** Audit [staging3.ucq.ac.uk](https://www.virustotal.com/gui/domain/staging3.ucq.ac.uk) to confirm it does not expose sensitive source code, database dumps, or unauthenticated development environments.

### Proactive Detection Rules
The following YARA rule can be deployed to detect suspicious documents or phishing kits impersonating institutional infrastructure assets:

```yara
rule ThreatIntel_Academic_Phishing_Or_Spoofing_Target
{
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Detects phishing templates, credential harvesters, or malicious documents targeting academic infrastructure"
        date = "2026-07-31"
        reference = "GTI Analysis Report - Academic Domains"
        severity = "Medium"

    strings:
        $domain_quayside = "quayside.ac.uk" ascii wide nocase
        $domain_ucq = "ucq.ac.uk" ascii wide nocase
        $endpoint_idp = "/idp" ascii wide nocase
        $endpoint_moodle = "moodle" ascii wide nocase
        $endpoint_student = "student" ascii wide nocase

    condition:
        uint16(0) != 0x5A4D and
        any of ($domain_*) and
        1 of ($endpoint_*)
}
```

### Infrastructure Monitoring & Audit Candidates
While not actively flagged as malicious, the following historical IP resolutions and sensitive subdomains should be monitored within SIEM and network boundary logs for anomalous traffic:

* **Domain & Subdomain Watchlist:**
  * [staging3.ucq.ac.uk](https://www.virustotal.com/gui/domain/staging3.ucq.ac.uk)
  * [remote.ucq.ac.uk](https://www.virustotal.com/gui/domain/remote.ucq.ac.uk)
  * [admin.quayside.ac.uk](https://www.virustotal.com/gui/domain/admin.quayside.ac.uk)
  * [gate.ucq.ac.uk](https://www.virustotal.com/gui/domain/gate.ucq.ac.uk)
  * [server.ucq.ac.uk](https://www.virustotal.com/gui/domain/server.ucq.ac.uk)
* **Historical IP Address Watchlist:**
  * [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)
  * [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9)
  * [46.32.240.39](https://www.virustotal.com/gui/ip-address/46.32.240.39)
  * [35.214.123.110](https://www.virustotal.com/gui/ip-address/35.214.123.110)
  * [46.32.240.41](https://www.virustotal.com/gui/ip-address/46.32.240.41)

---

## IV. Key Threats Identified

The provided VirusTotal/GTI telemetry contains **no malicious binaries or payload files** directly linked to either target domain. All current vendor verdicts evaluate the domain infrastructure as clean. 

To provide enterprise risk visibility, the infrastructure attack surface is categorized below by inherent exposure severity:

```
+-----------------------------------------------------------------------------------+
|                        INFRASTRUCTURE RISK EVALUATION                             |
+-----------------------------------------------------------------------------------+
|  CRITICAL SEVERITY  | None (0 Malicious File/URL Flagged)                         |
+---------------------+-------------------------------------------------------------+
|  HIGH SEVERITY      | Authentication & Remote Access Infrastructure Exposure      |
|                     | - Identity Provider Endpoints                               |
|                     | - Remote Management Subdomains                              |
+---------------------+-------------------------------------------------------------+
|  MEDIUM SEVERITY    | Unencrypted Protocols & Staging Systems                     |
|                     | - Cleartext HTTP Endpoints                                  |
|                     | - Staging Web Servers                                       |
+---------------------+-------------------------------------------------------------+
|  LOW SEVERITY       | Public Marketing & Static Content Subdomains                |
|                     | - Public Portal & Media Assets                              |
+-----------------------------------------------------------------------------------+
```

### High Severity Attack Surfaces (Critical Control Points)
* **Identity Infrastructure:** Endpoints [https://ucq.ac.uk/idp](https://www.virustotal.com/gui/url/b15bbd18366da09db1044162a79b052a5910e4c4494fb9178015ade4243ce3ca) and [http://idp.ucq.ac.uk/](https://www.virustotal.com/gui/url/f1ac90b11382a217a15fcc746f00ab0b52ec43bbf73984adc749c5a5350562a6) represent institutional single sign-on entry points. Compromise of these gateways compromises downstream cloud and enterprise applications.
* **Remote Access Interfaces:** Subdomains [remote.ucq.ac.uk](https://www.virustotal.com/gui/domain/remote.ucq.ac.uk), [gate.ucq.ac.uk](https://www.virustotal.com/gui/domain/gate.ucq.ac.uk), [server.ucq.ac.uk](https://www.virustotal.com/gui/domain/server.ucq.ac.uk), and [admin.quayside.ac.uk](https://www.virustotal.com/gui/domain/admin.quayside.ac.uk) represent high-value administrative entry points requiring strict access management.

### Medium Severity Exposure Risks (Protocol & Configuration Vulnerabilities)
* **Insecure HTTP Usage:** Portals operating over unencrypted HTTP—such as [http://student.quayside.ac.uk/](https://www.virustotal.com/gui/url/4a56ec6b806b92c93ca40c97bae406377f69c4e5046aed0a76a9e7d11f94e764), [http://www.ucq.ac.uk/](https://www.virustotal.com/gui/url/9a3de5dfd49f9443d2668d9c26e99ab44ddd9e535257ee7da9e1ba8da8c29480), [http://moodle.ucq.ac.uk/](https://www.virustotal.com/gui/url/ca8f824085043698429d50f0db1daf17623abfe89ed64dd2efe84dcc605964ed), and [http://ucq.ac.uk/](https://www.virustotal.com/gui/url/bfaf05687baac6200811153c43adea7322ed357a4d1fd72ef9b3824ab4b09ac3)—expose user traffic to session hijacking and credential eavesdropping on untrusted networks.
* **Development Subdomains:** Subdomains like [staging3.ucq.ac.uk](https://www.virustotal.com/gui/domain/staging3.ucq.ac.uk) often lack the baseline security logging and web application firewall protection present on production sites.

---

## V. Undetected/Benign Observations

All active resources linked to [quayside.ac.uk](https://www.virustotal.com/gui/domain/quayside.ac.uk) and [ucq.ac.uk](https://www.virustotal.com/gui/domain/ucq.ac.uk) in the evaluated dataset are confirmed benign across multi-vendor security checks.

### Verified Benign Content & Media Assets
* **PDF Specifications & Regulatory Documentation:**
  * [https://ucq.ac.uk/wp-content/uploads/2025/07/UCQ-CMI-SLA-Level-7-Programme-Specification-v2.pdf](https://www.virustotal.com/gui/url/b2300915048efbe0abe44ace5ac82bab086f34656590fb2cb6be7aa198b973ef) *(0/98 vendors)*
  * [https://ucq.ac.uk/wp-content/uploads/2024/05/UCQ-CMI-SLA-Level-7-Programme-Specification-v1-2.pdf](https://www.virustotal.com/gui/url/a3d0afa6e56ef626feb3b5925815ba7fbbc3f37601834ff68f323a4e2f2b525c) *(0/97 vendors)*
  * [https://ucq.ac.uk/wp-content/uploads/2021/07/Prevent_Duty_Guidance_For_Higher_Education__England__Wales_.pdf](https://www.virustotal.com/gui/url/b44c771585e5109503d52e15969eeb4b7c08864a9b21a80157f59f6996aa14d6) *(0/91 vendors)*
* **Media Assets:**
  * [https://ucq.ac.uk/wp-content/uploads/2023/02/UCQ-Graduation-20-January-2023.mp4](https://www.virustotal.com/gui/url/b7dcdec6a07e4561eeeee74704ffc356de253935d8787997430212d69bcf586c) *(0/95 vendors)*
* **Web Pages & Defensive Challenge Endpoints:**
  * Main Portal: [https://ucq.ac.uk/](https://www.virustotal.com/gui/url/0afb81fc6a3225ea7c61c921d2f9bfb62ce7d4a90412977689068e9811621524) *(0/92 vendors)*
  * About Page: [https://ucq.ac.uk/about-ucq/](https://www.virustotal.com/gui/url/0574454d59a5eb04a41ebc7d68c341303c1805908c40c15c44460c3489e6b1b1) *(0/96 vendors)*
  * Academic Course Page: [https://ucq.ac.uk/biochem](https://www.virustotal.com/gui/url/6b03a562d0cccc7ddfed29115c399edb1ade04ad1f9bfa61a7c49c90e6da707e) *(0/96 vendors)*
  * Degree Apprenticeships: [https://ucq.ac.uk/chartered-manager-degree-apprenticeship/](https://www.virustotal.com/gui/url/6fcdc83165429d7bfbb2568df4084028741a98955b72e76ebd596cf6cdbbc3e2) *(0/89 vendors)*
  * Security Captcha Route: [https://ucq.ac.uk/.well-known/sgcaptcha/?r=/degree-apprenticeships/&y=ipr:35.243.23.7:1737039435.753](https://www.virustotal.com/gui/url/2e10dfaf757060cafaa8239915bb1f89286001d5b9f0d3d12a983022cdd55e36) *(0/96 vendors - SiteGround Web Application Firewall verification)*
  * Learning Platform: [https://moodle.ucq.ac.uk/](https://www.virustotal.com/gui/url/025e01ca978a217691d1cf86ed2e37f57f5da65da37bca06e99dcb178dd6a6e6) *(0/97 vendors)*

### Subdomain Architecture & Email Infrastructure
The mapping of subdomains illustrates standard academic IT operation across web portals and mail relays:

* **Quayside Infrastructure Subdomains:**
  * [student.quayside.ac.uk](https://www.virustotal.com/gui/domain/student.quayside.ac.uk)
  * [admin.quayside.ac.uk](https://www.virustotal.com/gui/domain/admin.quayside.ac.uk)
  * [post.quayside.ac.uk](https://www.virustotal.com/gui/domain/post.quayside.ac.uk)
  * [relay2.quayside.ac.uk](https://www.virustotal.com/gui/domain/relay2.quayside.ac.uk)
  * [mail.quayside.ac.uk](https://www.virustotal.com/gui/domain/mail.quayside.ac.uk)
  * [www.quayside.ac.uk](https://www.virustotal.com/gui/domain/www.quayside.ac.uk)
  * Target Domain: [quayside.ac.uk](https://www.virustotal.com/gui/domain/quayside.ac.uk)

* **UCQ Infrastructure Subdomains:**
  * [moodle.ucq.ac.uk](https://www.virustotal.com/gui/domain/moodle.ucq.ac.uk)
  * [gmail.ucq.ac.uk](https://www.virustotal.com/gui/domain/gmail.ucq.ac.uk)
  * [mxs.ucq.ac.uk](https://www.virustotal.com/gui/domain/mxs.ucq.ac.uk)
  * [mail4.ucq.ac.uk](https://www.virustotal.com/gui/domain/mail4.ucq.ac.uk)
  * [posta.ucq.ac.uk](https://www.virustotal.com/gui/domain/posta.ucq.ac.uk)
  * [mail11.ucq.ac.uk](https://www.virustotal.com/gui/domain/mail11.ucq.ac.uk)
  * [mailgw.ucq.ac.uk](https://www.virustotal.com/gui/domain/mailgw.ucq.ac.uk)
  * [mailhost.ucq.ac.uk](https://www.virustotal.com/gui/domain/mailhost.ucq.ac.uk)
  * [mail.ucq.ac.uk](https://www.virustotal.com/gui/domain/mail.ucq.ac.uk)
  * [smtp1.ucq.ac.uk](https://www.virustotal.com/gui/domain/smtp1.ucq.ac.uk)
  * [mx1.ucq.ac.uk](https://www.virustotal.com/gui/domain/mx1.ucq.ac.uk)

### Historical IP Resolutions
* **Resolutions for [quayside.ac.uk](https://www.virustotal.com/gui/domain/quayside.ac.uk):**
  * [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Resolved: 2020-01-08)*
  * [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Resolved: 2019-11-06)*
  * [46.32.240.39](https://www.virustotal.com/gui/ip-address/46.32.240.39) *(Resolved: 2017-07-14)*
* **Resolutions for [ucq.ac.uk](https://www.virustotal.com/gui/domain/ucq.ac.uk):**
  * [35.214.123.110](https://www.virustotal.com/gui/ip-address/35.214.123.110) *(Resolved: 2020-08-18)*
  * [46.32.240.41](https://www.virustotal.com/gui/ip-address/46.32.240.41) *(Resolved: 2019-09-30)*

---

## Target (DOMAIN): [quayside.ac.uk](https://www.virustotal.com/gui/domain/quayside.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://student.quayside.ac.uk/](https://www.virustotal.com/gui/url/4a56ec6b806b92c93ca40c97bae406377f69c4e5046aed0a76a9e7d11f94e764) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2020-01-08)*
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2019-11-06)*
  - [46.32.240.39](https://www.virustotal.com/gui/ip-address/46.32.240.39) *(Date: 2017-07-14)*
- **Subdomains**:
  - [student.quayside.ac.uk](https://www.virustotal.com/gui/domain/student.quayside.ac.uk)
  - [admin.quayside.ac.uk](https://www.virustotal.com/gui/domain/admin.quayside.ac.uk)
  - [post.quayside.ac.uk](https://www.virustotal.com/gui/domain/post.quayside.ac.uk)
  - [relay2.quayside.ac.uk](https://www.virustotal.com/gui/domain/relay2.quayside.ac.uk)
  - [mail.quayside.ac.uk](https://www.virustotal.com/gui/domain/mail.quayside.ac.uk)
  - [www.quayside.ac.uk](https://www.virustotal.com/gui/domain/www.quayside.ac.uk)
  - [quayside.ac.uk](https://www.virustotal.com/gui/domain/quayside.ac.uk)
---
## Target (DOMAIN): [ucq.ac.uk](https://www.virustotal.com/gui/domain/ucq.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ucq.ac.uk/](https://www.virustotal.com/gui/url/0afb81fc6a3225ea7c61c921d2f9bfb62ce7d4a90412977689068e9811621524) *(Verdict: 0/92 malicious)*
  - [https://ucq.ac.uk/idp](https://www.virustotal.com/gui/url/b15bbd18366da09db1044162a79b052a5910e4c4494fb9178015ade4243ce3ca) *(Verdict: 0/93 malicious)*
  - [https://ucq.ac.uk/wp-content/uploads/2023/02/UCQ-Graduation-20-January-2023.mp4](https://www.virustotal.com/gui/url/b7dcdec6a07e4561eeeee74704ffc356de253935d8787997430212d69bcf586c) *(Verdict: 0/95 malicious)*
  - [http://www.ucq.ac.uk/](https://www.virustotal.com/gui/url/9a3de5dfd49f9443d2668d9c26e99ab44ddd9e535257ee7da9e1ba8da8c29480) *(Verdict: 0/94 malicious)*
  - [https://ucq.ac.uk/wp-content/uploads/2025/07/UCQ-CMI-SLA-Level-7-Programme-Specification-v2.pdf](https://www.virustotal.com/gui/url/b2300915048efbe0abe44ace5ac82bab086f34656590fb2cb6be7aa198b973ef) *(Verdict: 0/98 malicious)*
  - [http://idp.ucq.ac.uk/](https://www.virustotal.com/gui/url/f1ac90b11382a217a15fcc746f00ab0b52ec43bbf73984adc749c5a5350562a6) *(Verdict: 0/98 malicious)*
  - [https://ucq.ac.uk/wp-content/uploads/2024/05/UCQ-CMI-SLA-Level-7-Programme-Specification-v1-2.pdf](https://www.virustotal.com/gui/url/a3d0afa6e56ef626feb3b5925815ba7fbbc3f37601834ff68f323a4e2f2b525c) *(Verdict: 0/97 malicious)*
  - [https://moodle.ucq.ac.uk/](https://www.virustotal.com/gui/url/025e01ca978a217691d1cf86ed2e37f57f5da65da37bca06e99dcb178dd6a6e6) *(Verdict: 0/97 malicious)*
  - [http://moodle.ucq.ac.uk/](https://www.virustotal.com/gui/url/ca8f824085043698429d50f0db1daf17623abfe89ed64dd2efe84dcc605964ed) *(Verdict: 0/97 malicious)*
  - [http://ucq.ac.uk/](https://www.virustotal.com/gui/url/bfaf05687baac6200811153c43adea7322ed357a4d1fd72ef9b3824ab4b09ac3) *(Verdict: 0/97 malicious)*
  - [https://ucq.ac.uk/biochem](https://www.virustotal.com/gui/url/6b03a562d0cccc7ddfed29115c399edb1ade04ad1f9bfa61a7c49c90e6da707e) *(Verdict: 0/96 malicious)*
  - [https://ucq.ac.uk/about-ucq/](https://www.virustotal.com/gui/url/0574454d59a5eb04a41ebc7d68c341303c1805908c40c15c44460c3489e6b1b1) *(Verdict: 0/96 malicious)*
  - [https://ucq.ac.uk/.well-known/sgcaptcha/?r=/degree-apprenticeships/&y=ipr:35.243.23.7:1737039435.753](https://www.virustotal.com/gui/url/2e10dfaf757060cafaa8239915bb1f89286001d5b9f0d3d12a983022cdd55e36) *(Verdict: 0/96 malicious)*
  - [https://ucq.ac.uk/chartered-manager-degree-apprenticeship/](https://www.virustotal.com/gui/url/6fcdc83165429d7bfbb2568df4084028741a98955b72e76ebd596cf6cdbbc3e2) *(Verdict: 0/89 malicious)*
  - [https://ucq.ac.uk/wp-content/uploads/2021/07/Prevent_Duty_Guidance_For_Higher_Education__England__Wales_.pdf](https://www.virustotal.com/gui/url/b44c771585e5109503d52e15969eeb4b7c08864a9b21a80157f59f6996aa14d6) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.123.110](https://www.virustotal.com/gui/ip-address/35.214.123.110) *(Date: 2020-08-18)*
  - [46.32.240.41](https://www.virustotal.com/gui/ip-address/46.32.240.41) *(Date: 2019-09-30)*
- **Subdomains**:
  - [moodle.ucq.ac.uk](https://www.virustotal.com/gui/domain/moodle.ucq.ac.uk)
  - [gmail.ucq.ac.uk](https://www.virustotal.com/gui/domain/gmail.ucq.ac.uk)
  - [staging3.ucq.ac.uk](https://www.virustotal.com/gui/domain/staging3.ucq.ac.uk)
  - [mxs.ucq.ac.uk](https://www.virustotal.com/gui/domain/mxs.ucq.ac.uk)
  - [mail4.ucq.ac.uk](https://www.virustotal.com/gui/domain/mail4.ucq.ac.uk)
  - [posta.ucq.ac.uk](https://www.virustotal.com/gui/domain/posta.ucq.ac.uk)
  - [mail11.ucq.ac.uk](https://www.virustotal.com/gui/domain/mail11.ucq.ac.uk)
  - [gate.ucq.ac.uk](https://www.virustotal.com/gui/domain/gate.ucq.ac.uk)
  - [server.ucq.ac.uk](https://www.virustotal.com/gui/domain/server.ucq.ac.uk)
  - [mailgw.ucq.ac.uk](https://www.virustotal.com/gui/domain/mailgw.ucq.ac.uk)
  - [mailhost.ucq.ac.uk](https://www.virustotal.com/gui/domain/mailhost.ucq.ac.uk)
  - [mail.ucq.ac.uk](https://www.virustotal.com/gui/domain/mail.ucq.ac.uk)
  - [remote.ucq.ac.uk](https://www.virustotal.com/gui/domain/remote.ucq.ac.uk)
  - [smtp1.ucq.ac.uk](https://www.virustotal.com/gui/domain/smtp1.ucq.ac.uk)
  - [mx1.ucq.ac.uk](https://www.virustotal.com/gui/domain/mx1.ucq.ac.uk)
---