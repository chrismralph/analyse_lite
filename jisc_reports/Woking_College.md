# GTI Analysis Report
Generated on: 2026-07-31 13:50:13


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Security Assessment

**Target Domain:** [woking.ac.uk](https://www.virustotal.com/gui/domain/woking.ac.uk)  
**Assessment Date:** July 31, 2026  
**Verdict:** UNDETECTED (0/91 Security Vendors)  
**Assessed Threat Severity:** NONE / INFORMATIONAL ATTACK SURFACE  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the primary web domain for Woking College, [woking.ac.uk](https://www.virustotal.com/gui/domain/woking.ac.uk). Based on telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI), the target domain maintains an overall verdict of **UNDETECTED** with **0 out of 91 security vendors flagging the domain as malicious**. 

Analysis of associated network relationships, historical IP resolutions, and communicating URLs indicates that the domain represents legitimate educational enterprise infrastructure. None of the sampled associated URLs or resolved IP addresses exhibit malicious verdicts or actively detected cyber threats.

However, from an attack surface management perspective, the intelligence dataset reveals notable exposures. The domain hosts several high-value enterprise endpoints directly exposed to the public internet, including Active Directory Federation Services ([adfs.woking.ac.uk](https://www.virustotal.com/gui/domain/adfs.woking.ac.uk)), Keycloak Identity Management ([keycloak.woking.ac.uk](https://www.virustotal.com/gui/domain/keycloak.woking.ac.uk)), Apple Device Management ([jamf.woking.ac.uk](https://www.virustotal.com/gui/domain/jamf.woking.ac.uk)), and Remote Desktop Web Access ([https://woking.ac.uk/rdweb/pages/en-us/login.aspx](https://www.virustotal.com/gui/url/1b4cc8c8bacf877eb0ad168e8db85bd70e206438bb70bf0e21289b1c320ec620)). While no malicious activity is currently recorded, these authentication and management portals represent prime targets for credential harvesting, password spraying, and initial access attempts typical in the higher education sector.

---

## II. Threat Actors and Campaigns

**Active Threat Actors Identified:** None  
**Active Campaigns Identified:** None  

### Sector Threat Intelligence Context
While no threat actors or active malicious campaigns are directly tied to [woking.ac.uk](https://www.virustotal.com/gui/domain/woking.ac.uk) in the evaluated dataset, educational institutions in the UK are persistently targeted by opportunistic cybercriminals and threat actors operating Ransomware-as-a-Service (RaaS) models (e.g., Vice Society, LockBit, BlackCat). 

The primary vector for these threat actors against academic targets includes:
1. **Credential Harvesting / Phishing:** Exploiting exposed identity providers like [adfs.woking.ac.uk](https://www.virustotal.com/gui/domain/adfs.woking.ac.uk) and [idp.woking.ac.uk](https://www.virustotal.com/gui/domain/idp.woking.ac.uk).
2. **Remote Access Exploitation:** Password spraying or unauthenticated vulnerability exploitation against public Remote Desktop Web portals such as [https://woking.ac.uk/rdweb/pages/en-us/login.aspx](https://www.virustotal.com/gui/url/1b4cc8c8bacf877eb0ad168e8db85bd70e206438bb70bf0e21289b1c320ec620).
3. **Mobile/Device Management Exploitation:** Targeting MDM solutions such as [jamf.woking.ac.uk](https://www.virustotal.com/gui/domain/jamf.woking.ac.uk) for elevated execution privileges across managed endpoints.

Continued proactive posture monitoring is required to prevent initial access via these structural exposure points.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Enforce Multi-Factor Authentication (MFA) & Conditional Access:**
   * Require mandatory phishing-resistant MFA across all Single Sign-On (SSO) interfaces, specifically [adfs.woking.ac.uk](https://www.virustotal.com/gui/domain/adfs.woking.ac.uk), [keycloak.woking.ac.uk](https://www.virustotal.com/gui/domain/keycloak.woking.ac.uk), and [idp.woking.ac.uk](https://www.virustotal.com/gui/domain/idp.woking.ac.uk).
2. **Restrict Remote Access Portals:**
   * Restrict access to [https://woking.ac.uk/rdweb/pages/en-us/login.aspx](https://www.virustotal.com/gui/url/1b4cc8c8bacf877eb0ad168e8db85bd70e206438bb70bf0e21289b1c320ec620) behind a secure VPN or Zero Trust Network Access (ZTNA) gateway rather than exposing the login interface directly to the open web.
3. **Audit and Secure Endpoint Management Systems:**
   * Perform regular security patching and restrict administrative interfaces for [jamf.woking.ac.uk](https://www.virustotal.com/gui/domain/jamf.woking.ac.uk) and enterprise enrollment endpoints ([enterpriseenrollment.woking.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.woking.ac.uk)).
4. **Content Management System (CMS) Hardening:**
   * Maintain active patch management on WordPress core, themes, and plugins associated with [https://woking.ac.uk/](https://www.virustotal.com/gui/url/778e08063abca345efb45f0a47bb76b20b135c4e328631dace37f8764f2dac60) to prevent web shell injection.

---

### Detection Artifacts (YARA Rules)

Because no specific malicious binaries were present in the provided dataset, the following proactive rule is authored to detect generic web shell deployment attempts or suspicious code execution targeting exposed educational WordPress and RDWeb infrastructure assets:

```yara
rule Suspicious_WebShell_Execution_Academic_Portal {
    meta:
        description = "Detects generic web shell keywords and backdoor command patterns targeting IIS/WordPress server environments"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
        reference = "Internal Risk Assessment - woking.ac.uk"

    strings:
        $passthru = "passthru(" ascii case_insensitive
        $shell_exec = "shell_exec(" ascii case_insensitive
        $system = "system(" ascii case_insensitive
        $eval = "eval(base64_decode(" ascii case_insensitive
        $cmd_execution = "cmd.exe /c" ascii case_insensitive
        $powershell = "powershell.exe -ExecutionPolicy Bypass" ascii case_insensitive

    condition:
        uint16(0) == 0x3F3C or uint16(0) == 0x253C or uint32(0) == 0x61707378  /* <?php, <%asp, or .aspx headers */
        and 2 of ($passthru, $shell_exec, $system, $eval, $cmd_execution, $powershell)
}
```

---

### Network Indicators & Monitoring Candidates

No active malicious IPs or domains requiring strict outbound blocking were detected in this dataset. However, security operations centers (SOC) should log, monitor, and baseline traffic associated with the institution's public infrastructure IPs and core domains:

#### IP Resolutions (Historical / Active Infrastructure)
* [46.32.230.168](https://www.virustotal.com/gui/ip-address/46.32.230.168) (Last Observed: 2025-03-11)
* [92.205.105.254](https://www.virustotal.com/gui/ip-address/92.205.105.254) (Last Observed: 2023-04-12)
* [79.170.44.148](https://www.virustotal.com/gui/ip-address/79.170.44.148) (Last Observed: 2019-11-29)
* [212.219.90.211](https://www.virustotal.com/gui/ip-address/212.219.90.211) (Last Observed: 2015-09-18)

#### Key Infrastructure Domains to Monitor for Impersonation / Typosquatting
* [woking.ac.uk](https://www.virustotal.com/gui/domain/woking.ac.uk)
* [adfs.woking.ac.uk](https://www.virustotal.com/gui/domain/adfs.woking.ac.uk)
* [idp.woking.ac.uk](https://www.virustotal.com/gui/domain/idp.woking.ac.uk)
* [keycloak.woking.ac.uk](https://www.virustotal.com/gui/domain/keycloak.woking.ac.uk)

---

## IV. Key Threats Identified

A breakdown of threat findings across severity levels based on dataset analysis:

### 🔴 Critical Severity Threats
* **None Identified:** No active malware payloads, C2 servers, or exploited host files were detected in association with [woking.ac.uk](https://www.virustotal.com/gui/domain/woking.ac.uk).

### 🟠 High Severity Threats
* **None Identified:** No high-risk compromised software components or unauthorized remote access payloads were detected.

### 🟡 Medium Severity Threats
* **Exposure Vector - Public Remote Access Endpoint:**
  * **Resource:** [https://woking.ac.uk/rdweb/pages/en-us/login.aspx](https://www.virustotal.com/gui/url/1b4cc8c8bacf877eb0ad168e8db85bd70e206438bb70bf0e21289b1c320ec620)
  * **Verdict:** 0/98 malicious (Clean).
  * **Risk Note:** Public availability of Microsoft RDWeb login pages increases exposure to brute-force attacks and zero-day vulnerabilities in Remote Desktop Services.

### 🔵 Low / Informational Observations
* **Public Educational Documents & CMS Downloads:**
  * **URL:** [https://woking.ac.uk/wp-content/uploads/Yr-11-letter-28th-April.pdf](https://www.virustotal.com/gui/url/c2e1aa4c5f2244146893bcbca1d86bf60387d3f7cad4fcae7d57144786aad7ee) *(0/96 malicious)*
  * **URL:** [https://woking.ac.uk/?smd_process_download=1&download_id=6417](https://www.virustotal.com/gui/url/fce632fb1b36952ec9ba332ea5cac33be9dc54d7280cf653a13ded6582ff3134) *(0/91 malicious)*
  * **Risk Note:** Standard academic file hosting and WordPress download process calls; verified benign.

---

## V. Undetected / Benign Observations

A total of 15 subdomains, 15 associated URLs, and 4 historical IP resolutions were analyzed. All evaluated assets were categorized as **BENIGN / UNDETECTED**. Below is an operational breakdown of these observed infrastructure components:

### 1. Identity Management & Authentication Infrastructure
These services provide single sign-on (SSO), user authentication, and access control for staff and students:
* [adfs.woking.ac.uk](https://www.virustotal.com/gui/domain/adfs.woking.ac.uk) - Active Directory Federation Services endpoint.
* [idp.woking.ac.uk](https://www.virustotal.com/gui/domain/idp.woking.ac.uk) - Identity Provider service.
* [keycloak.woking.ac.uk](https://www.virustotal.com/gui/domain/keycloak.woking.ac.uk) - Open-source identity and access management endpoint.

### 2. Device Management & Directory Services
* [jamf.woking.ac.uk](https://www.virustotal.com/gui/domain/jamf.woking.ac.uk) - Mobile Device Management (MDM) portal for enterprise Apple devices.
* [enterpriseenrollment.woking.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.woking.ac.uk) - Enterprise device onboarding service.
* [autodiscover.woking.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.woking.ac.uk) - Microsoft Exchange/Outlook auto-configuration domain.
* [graph.woking.ac.uk](https://www.virustotal.com/gui/domain/graph.woking.ac.uk) - Integration point likely related to Microsoft Graph API services.

### 3. Student Record Systems & Portals
* [promonitor.woking.ac.uk](https://www.virustotal.com/gui/domain/promonitor.woking.ac.uk) & [proportal.woking.ac.uk](https://www.virustotal.com/gui/domain/proportal.woking.ac.uk) - Academic progress monitoring systems.
* [rems.woking.ac.uk](https://www.virustotal.com/gui/domain/rems.woking.ac.uk) - Student records management system.
* [apply.woking.ac.uk](https://www.virustotal.com/gui/domain/apply.woking.ac.uk) & Associated URL [https://apply.woking.ac.uk/](https://www.virustotal.com/gui/url/3bde39924fd348ff70ce0824e05013cd8578e9a2b51521545e1c615e939435a5) *(0/94 malicious)* - Student application portal.
* [alumni.woking.ac.uk](https://www.virustotal.com/gui/domain/alumni.woking.ac.uk) & Associated URL [https://www.alumni.woking.ac.uk/](https://www.virustotal.com/gui/url/522256882f7e0a85e17d18ae365861aa33f8aea7ac03b82737734da0ef31b254) *(0/92 malicious)* - Former student network portal.

### 4. Enterprise Communications & Miscellaneous
* [sip.woking.ac.uk](https://www.virustotal.com/gui/domain/sip.woking.ac.uk) - Session Initiation Protocol endpoint for VoIP telecommunications.
* [link.woking.ac.uk](https://www.virustotal.com/gui/domain/link.woking.ac.uk) - Internal link redirection / tracking domain.

### 5. Public Website Pages & Resources
All evaluated web paths reflect normal educational website operations and show 0 vendor detections:
* Primary Domain Root: [http://woking.ac.uk/](https://www.virustotal.com/gui/url/e92472a5f0ddb6d50c9ab4bcd9bc6a98662f4c004ccbbdfa2c818904e03d48c8) *(0/94)*, [http://www.woking.ac.uk/](https://www.virustotal.com/gui/url/a7726ad6f54ddfb5b4c0bf272e6cefd7ac09597b1094c4c7c7bbcbc7a35c7421) *(0/95)*, and [https://woking.ac.uk/](https://www.virustotal.com/gui/url/778e08063abca345efb45f0a47bb76b20b135c4e328631dace37f8764f2dac60) *(0/97)*
* Institutional Content Pages:
  * [https://woking.ac.uk/woking-college-ofsted-report-november-2022/](https://www.virustotal.com/gui/url/4f6e86320ec3259074024642e1d0ce3c2d9c7048a13f4c95995bae6ae71c61c7) *(0/95)*
  * [https://woking.ac.uk/meet-the-teachers-2/](https://www.virustotal.com/gui/url/dc91ffa2e7816852405e83a03311b63717282f05a0b6b300aab0754cf5cf5b2d) *(0/96)*
  * [https://woking.ac.uk/applying-for-a-prospectus/](https://www.virustotal.com/gui/url/50907bb800901ba459cb0fdf0237729b585400d9dc0e413e688d7972b1abd16a) *(0/96)*
  * [https://woking.ac.uk/english-language-and-literature-and-classical-civilisation/](https://www.virustotal.com/gui/url/22a55bf3a14cd4b72f63468cd21584177d417307c040e1dfcc950fe6d71740bf) *(0/96)*
  * [https://woking.ac.uk/student-life/term-dates/](https://www.virustotal.com/gui/url/0cc2b35693c4390a98c1b17923cb93e16ef5812c124dc64dc383010deebe91cb) *(0/95)*
  * [https://woking.ac.uk/news-and-events/fantastic-a-level-results-again-for-woking-college/](https://www.virustotal.com/gui/url/ebbff0e6abd5abfe596dba7d25787878c44d51003c70d43277fb1e3af046007b) *(0/95)*
  * [https://woking.ac.uk/respect-charter/](https://www.virustotal.com/gui/url/cfab811caf20f2cac38ffad486cb0d6c4521d59f773b763f6b4ea40e65226e22) *(0/91)*

---

## Target (DOMAIN): [woking.ac.uk](https://www.virustotal.com/gui/domain/woking.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.alumni.woking.ac.uk/](https://www.virustotal.com/gui/url/522256882f7e0a85e17d18ae365861aa33f8aea7ac03b82737734da0ef31b254) *(Verdict: 0/92 malicious)*
  - [http://www.woking.ac.uk/](https://www.virustotal.com/gui/url/a7726ad6f54ddfb5b4c0bf272e6cefd7ac09597b1094c4c7c7bbcbc7a35c7421) *(Verdict: 0/95 malicious)*
  - [https://woking.ac.uk/woking-college-ofsted-report-november-2022/](https://www.virustotal.com/gui/url/4f6e86320ec3259074024642e1d0ce3c2d9c7048a13f4c95995bae6ae71c61c7) *(Verdict: 0/95 malicious)*
  - [http://woking.ac.uk/](https://www.virustotal.com/gui/url/e92472a5f0ddb6d50c9ab4bcd9bc6a98662f4c004ccbbdfa2c818904e03d48c8) *(Verdict: 0/94 malicious)*
  - [https://apply.woking.ac.uk/](https://www.virustotal.com/gui/url/3bde39924fd348ff70ce0824e05013cd8578e9a2b51521545e1c615e939435a5) *(Verdict: 0/94 malicious)*
  - [https://woking.ac.uk/rdweb/pages/en-us/login.aspx](https://www.virustotal.com/gui/url/1b4cc8c8bacf877eb0ad168e8db85bd70e206438bb70bf0e21289b1c320ec620) *(Verdict: 0/98 malicious)*
  - [https://woking.ac.uk/](https://www.virustotal.com/gui/url/778e08063abca345efb45f0a47bb76b20b135c4e328631dace37f8764f2dac60) *(Verdict: 0/97 malicious)*
  - [https://woking.ac.uk/wp-content/uploads/Yr-11-letter-28th-April.pdf](https://www.virustotal.com/gui/url/c2e1aa4c5f2244146893bcbca1d86bf60387d3f7cad4fcae7d57144786aad7ee) *(Verdict: 0/96 malicious)*
  - [https://woking.ac.uk/meet-the-teachers-2/](https://www.virustotal.com/gui/url/dc91ffa2e7816852405e83a03311b63717282f05a0b6b300aab0754cf5cf5b2d) *(Verdict: 0/96 malicious)*
  - [https://woking.ac.uk/applying-for-a-prospectus/](https://www.virustotal.com/gui/url/50907bb800901ba459cb0fdf0237729b585400d9dc0e413e688d7972b1abd16a) *(Verdict: 0/96 malicious)*
  - [https://woking.ac.uk/english-language-and-literature-and-classical-civilisation/](https://www.virustotal.com/gui/url/22a55bf3a14cd4b72f63468cd21584177d417307c040e1dfcc950fe6d71740bf) *(Verdict: 0/96 malicious)*
  - [https://woking.ac.uk/student-life/term-dates/](https://www.virustotal.com/gui/url/0cc2b35693c4390a98c1b17923cb93e16ef5812c124dc64dc383010deebe91cb) *(Verdict: 0/95 malicious)*
  - [https://woking.ac.uk/news-and-events/fantastic-a-level-results-again-for-woking-college/](https://www.virustotal.com/gui/url/ebbff0e6abd5abfe596dba7d25787878c44d51003c70d43277fb1e3af046007b) *(Verdict: 0/95 malicious)*
  - [https://woking.ac.uk/?smd_process_download=1&download_id=6417](https://www.virustotal.com/gui/url/fce632fb1b36952ec9ba332ea5cac33be9dc54d7280cf653a13ded6582ff3134) *(Verdict: 0/91 malicious)*
  - [https://woking.ac.uk/respect-charter/](https://www.virustotal.com/gui/url/cfab811caf20f2cac38ffad486cb0d6c4521d59f773b763f6b4ea40e65226e22) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [46.32.230.168](https://www.virustotal.com/gui/ip-address/46.32.230.168) *(Date: 2025-03-11)*
  - [92.205.105.254](https://www.virustotal.com/gui/ip-address/92.205.105.254) *(Date: 2023-04-12)*
  - [79.170.44.148](https://www.virustotal.com/gui/ip-address/79.170.44.148) *(Date: 2019-11-29)*
  - [212.219.90.211](https://www.virustotal.com/gui/ip-address/212.219.90.211) *(Date: 2015-09-18)*
- **Subdomains**:
  - [woking.ac.uk](https://www.virustotal.com/gui/domain/woking.ac.uk)
  - [link.woking.ac.uk](https://www.virustotal.com/gui/domain/link.woking.ac.uk)
  - [keycloak.woking.ac.uk](https://www.virustotal.com/gui/domain/keycloak.woking.ac.uk)
  - [alumni.woking.ac.uk](https://www.virustotal.com/gui/domain/alumni.woking.ac.uk)
  - [rems.woking.ac.uk](https://www.virustotal.com/gui/domain/rems.woking.ac.uk)
  - [apply.woking.ac.uk](https://www.virustotal.com/gui/domain/apply.woking.ac.uk)
  - [enterpriseenrollment.woking.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.woking.ac.uk)
  - [promonitor.woking.ac.uk](https://www.virustotal.com/gui/domain/promonitor.woking.ac.uk)
  - [proportal.woking.ac.uk](https://www.virustotal.com/gui/domain/proportal.woking.ac.uk)
  - [sip.woking.ac.uk](https://www.virustotal.com/gui/domain/sip.woking.ac.uk)
  - [jamf.woking.ac.uk](https://www.virustotal.com/gui/domain/jamf.woking.ac.uk)
  - [adfs.woking.ac.uk](https://www.virustotal.com/gui/domain/adfs.woking.ac.uk)
  - [autodiscover.woking.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.woking.ac.uk)
  - [graph.woking.ac.uk](https://www.virustotal.com/gui/domain/graph.woking.ac.uk)
  - [idp.woking.ac.uk](https://www.virustotal.com/gui/domain/idp.woking.ac.uk)
---