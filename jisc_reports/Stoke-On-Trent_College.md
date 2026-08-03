# GTI Analysis Report
Generated on: 2026-07-31 13:37:01


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Intelligence Analysis

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stokecoll.ac.uk), [stokecollege.ac.uk](https://www.virustotal.com/gui/domain/stokecollege.ac.uk), and [traintogainstoke.ac.uk](https://www.virustotal.com/gui/domain/traintogainstoke.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across three domains belonging to UK educational institutions: [stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stokecoll.ac.uk), [stokecollege.ac.uk](https://www.virustotal.com/gui/domain/stokecollege.ac.uk), and [traintogainstoke.ac.uk](https://www.virustotal.com/gui/domain/traintogainstoke.ac.uk). Across all standard VirusTotal/GTI threat feeds and 91 security vendor engines, **zero security vendors flagged any of these targets or their associated infrastructure as malicious**, resulting in an overall **UNDETECTED** verdict and a **NONE / LOW** risk severity rating.

Despite the absence of active malicious flags or payload hostings, passive DNS telemetry and subdomain enumeration reveal significant operational attack surface exposure. Infrastructure components, such as identity providers, directory endpoints, remote desktop servers, legacy servers, and staff exchange portals, are actively exposed via public DNS records. While no active compromise or ongoing threat campaign is present in this dataset, these public-facing endpoints present structural surface vectors that demand continuous monitoring, robust identity enforcement, and attack surface reduction.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no specific Threat Actors** (e.g., APT groups or ransomware affiliations) are associated with the evaluated domain infrastructure in the provided data.

### Campaign Analysis
No active adversary campaigns (such as credential harvesting campaigns, waterhole attacks, or malware distribution drives) were identified leveraging [stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stokecoll.ac.uk), [stokecollege.ac.uk](https://www.virustotal.com/gui/domain/stokecollege.ac.uk), or [traintogainstoke.ac.uk](https://www.virustotal.com/gui/domain/traintogainstoke.ac.uk). 

### Vulnerability & Exploitation Vector Assessment
Although no campaign is linked to these entities, academic institutions remain high-priority targets for initial access brokers (IABs) and ransomware operators. The exposure of sensitive infrastructure endpoints—such as [staff-ldap.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/staff-ldap.stokecoll.ac.uk), [stu-ldap.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stu-ldap.stokecoll.ac.uk), [student-rds.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/student-rds.stokecoll.ac.uk), and [staff-exchange.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/staff-exchange.stokecoll.ac.uk)—presents notable risk factors. Threat actors commonly target exposed LDAP, RDP (RDS), and Exchange services for password-spraying, credential stuffing, and remote code execution (e.g., via ProxyShell/ProxyNotShell vulnerabilities on Exchange endpoints).

---

## III. Actionable Summary

### Prioritized Remediation & Attack Surface Hardening Steps
1. **Decommission and Internalize Sensitive Subdomains:** Restrict public DNS resolution and direct internet access to administrative services, specifically directory services ([staff-ldap.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/staff-ldap.stokecoll.ac.uk), [stu-ldap.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stu-ldap.stokecoll.ac.uk)) and remote desktop services ([student-rds.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/student-rds.stokecoll.ac.uk)). Place these services behind an Enterprise VPN or Zero Trust Network Access (ZTNA) gateway.
2. **Audit Legacy Systems:** Audit and retire legacy hosting instances such as [old.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/old.stokecoll.ac.uk) and [intranet-old.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/intranet-old.stokecoll.ac.uk) to prevent unpatched legacy vulnerabilities from serving as entry points.
3. **Enforce Phishing-Resistant MFA:** Apply Multi-Factor Authentication (MFA) across all web authentication portals, including [https://stokecoll.ac.uk/applications/login/](https://www.virustotal.com/gui/url/01bc72bcd828dd96cb744870e4166881e31aaee26e67a14b47ffa6501b7ebdba), [https://parentportal.stokecoll.ac.uk/](https://www.virustotal.com/gui/url/ceb02f3f843ef59e048f178bb439411afcd29128d7ec116f809e4262db8306e1), and [idpv3.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/idpv3.stokecoll.ac.uk).
4. **Exchange and Mail Gateway Patching:** Ensure [staff-exchange.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/staff-exchange.stokecoll.ac.uk) and [mail.stokecollege.ac.uk](https://www.virustotal.com/gui/domain/mail.stokecollege.ac.uk) are fully patched against recent Exchange Server CVEs and configured with standard mail security controls (SPF, DKIM, DMARC with `p=reject`).

### Proactive Threat Hunting YARA Rules
Because no malicious binaries were present in the dataset, the following detection rules are generated to hunt for generic web phishing forms impersonating educational portal logins or unauthorized web shell deployments on institutional servers.

```yara
rule Hunt_Academic_Phishing_Credential_Form {
    meta:
        description = "Detects generic credential harvesting forms spoofing educational portal login interfaces"
        author = "Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $p1 = "type=\"password\"" ascii case_insensitive
        $p2 = "action=" ascii case_insensitive
        $s1 = "login" ascii case_insensitive
        $s2 = "student" ascii case_insensitive
        $s3 = "portal" ascii case_insensitive
        $s4 = "parentportal" ascii case_insensitive
    condition:
        all of ($p*) and 2 of ($s*)
}

rule Hunt_Generic_WebShell_PHP {
    meta:
        description = "Detects suspicious PHP webshell constructs deployed on web infrastructure"
        author = "Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php = "<?php" ascii
        $s1 = "eval(base64_decode(" ascii
        $s2 = "system($_POST[" ascii
        $s3 = "shell_exec($_POST[" ascii
        $s4 = "passthru($_GET[" ascii
    condition:
        $php and 1 of ($s*)
}
```

### Infrastructure Monitoring & Blocklist Candidates
*(Note: The IPs and domains listed below represent legitimate, unflagged infrastructure identified during intelligence gathering. While not malicious, these IPs/domains should be added to asset-tracking inventories or baseline monitoring rules rather than active network drops unless unauthorized external connections are observed.)*

* **Monitored Domains:**
  * [stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stokecoll.ac.uk)
  * [stokecollege.ac.uk](https://www.virustotal.com/gui/domain/stokecollege.ac.uk)
  * [traintogainstoke.ac.uk](https://www.virustotal.com/gui/domain/traintogainstoke.ac.uk)
* **Resolved Infrastructure IPs:**
  * [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) (Cloudflare edge node)
  * [18.133.72.105](https://www.virustotal.com/gui/ip-address/18.133.72.105) (AWS Cloud Infrastructure - London)
  * [194.82.139.21](https://www.virustotal.com/gui/ip-address/194.82.139.21) (JANET / Academic Network UK)
  * [194.82.139.122](https://www.virustotal.com/gui/ip-address/194.82.139.122) (JANET / Academic Network UK)
  * [78.136.20.131](https://www.virustotal.com/gui/ip-address/78.136.20.131) (UK Hosting Services)

---

## IV. Key Threats Identified

### Malicious Files Analysis
* **Critical Severity Files:** None identified (0 files reported).
* **High Severity Files:** None identified (0 files reported).
* **Medium/Low Severity Files:** None identified (0 files reported).

### Attack Surface Risk Analysis
Although no malicious payloads were observed, the active DNS exposure of infrastructure endpoints poses operational risks:

| Exposed Subdomain / Endpoint | Category | Associated Risk Analysis |
| :--- | :--- | :--- |
| [staff-ldap.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/staff-ldap.stokecoll.ac.uk) | Directory Services | Direct exposure of Lightweight Directory Access Protocol endpoints allows external password spraying and LDAP enumeration attacks. |
| [stu-ldap.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stu-ldap.stokecoll.ac.uk) | Directory Services | Student directory endpoint accessible publicly, increasing vulnerability to credential discovery. |
| [student-rds.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/student-rds.stokecoll.ac.uk) | Remote Access | Public Remote Desktop Services (RDS) host; prime target for RDP brute-forcing and network entry. |
| [staff-exchange.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/staff-exchange.stokecoll.ac.uk) | Mail Server | Microsoft Exchange exposure requires constant patching against critical remote code execution flaws. |
| [idpv3.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/idpv3.stokecoll.ac.uk) | Authentication | Shibboleth/SAML Identity Provider endpoint; target for Single Sign-On credential harvesting. |
| [old.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/old.stokecoll.ac.uk) | Legacy Asset | Unmaintained software stacks on legacy web hosts often contain unpatched vulnerabilities. |
| [intranet-old.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/intranet-old.stokecoll.ac.uk) | Legacy Asset | Legacy intranet endpoint risking exposure of sensitive archived web applications. |

---

## V. Undetected/Benign Observations

All assets evaluated within this report returned clean verdicts (0 vendor detections). A contextual review confirms that all associated URLs and subdomains align with standard operational educational services:

### 1. Main Domains
* [stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stokecoll.ac.uk): Main web portal for Stoke-on-Trent College (0/91 vendor detections).
* [stokecollege.ac.uk](https://www.virustotal.com/gui/domain/stokecollege.ac.uk): Secondary domain/alias (0/91 vendor detections).
* [traintogainstoke.ac.uk](https://www.virustotal.com/gui/domain/traintogainstoke.ac.uk): Legacy vocational training program domain (0/91 vendor detections).

### 2. Operational & Marketing URLs
The evaluated URLs correspond to normal academic operations, recruitment campaigns, and portal services:
* **Web Landing Pages:** [https://stokecoll.ac.uk/](https://www.virustotal.com/gui/url/f259077c6286c205923db72117c768fb46f26f670ae3cd92c1226652c149f33f), [http://stokecoll.ac.uk/](https://www.virustotal.com/gui/url/a6e0540dc70ee626111364fd6e6a36cae6b98f3e39376b7d30726b59c2b1665e), [http://www.stokecoll.ac.uk/](https://www.virustotal.com/gui/url/12abd0df21362b115eaa64c23acea98630f839dd4eb5d78586f482c6cd8fb46d), [http://stokecollege.ac.uk/](https://www.virustotal.com/gui/url/a2a65e4a9be0d0a8f7ebb2d328771ed4ea3f1e5f8359ba5c0f5b395b71c106c7), [https://www.stokecollege.ac.uk/](https://www.virustotal.com/gui/url/29438c73af5417b505d3823572552200f1595bd4b6fb9ba24e995d1c42b2baab), [http://www.stokecollege.ac.uk/](https://www.virustotal.com/gui/url/db2c0599675072dd5153e9964261a1ad54798e7e4efe6a694f9d6423b7267df2).
* **Portals & Login Endpoints:** [https://stokecoll.ac.uk/applications/login/](https://www.virustotal.com/gui/url/01bc72bcd828dd96cb744870e4166881e31aaee26e67a14b47ffa6501b7ebdba), [https://parentportal.stokecoll.ac.uk/](https://www.virustotal.com/gui/url/ceb02f3f843ef59e048f178bb439411afcd29128d7ec116f809e4262db8306e1), [https://recruitment.stokecoll.ac.uk/](https://www.virustotal.com/gui/url/9b6a14d953f496a715be801a27eec424799755b19370b100d674d4fdaf34f9a0), [http://stokecoll.ac.uk/sbrc](https://www.virustotal.com/gui/url/39a417e9188c7d9ee05816abd5e341ffe5a89a8da69cb00ee3222704cdaecd07).
* **Marketing & Course Information:**
  * [https://stokecoll.ac.uk/find-your-course-shape-your-future/?utm_source=SF+Paid&utm_medium=Audio&utm_campaign=Summer+2026&spclid=%25%25CLICK_ID%25%25](https://www.virustotal.com/gui/url/b438580e907ec719361773f393b2f653c364d5421083e539180cdd9a7abc03d7)
  * [https://stokecoll.ac.uk/course/dl4040g1a-ncfe-l2-cert-in-understanding-retail-operations/](https://www.virustotal.com/gui/url/05abd4e1509c5a8d7bad6065ad3f00e9876602586fdd401dde4c4afe7aad83e9)
  * [https://stokecoll.ac.uk/news-events-sign-up/](https://www.virustotal.com/gui/url/0154e6026e011d7cf1469db7e337cfbcf67b298edb01aedc1a1af22b10bfcb87)
  * [https://stokecoll.ac.uk/alumni/?utm_source=Spotify&utm_medium=Audio&utm_campaign=Alumni](https://www.virustotal.com/gui/url/6b258fd59eefc7b09f5e3c2aa87cece120c08a8d1543a394c81036580fd74086)
  * [https://stokecoll.ac.uk/find-your-course-shape-your-future/?utm_source=Spotify+Paid&utm_medium=Adult+Learners&utm_campaign=Summer+2025](https://www.virustotal.com/gui/url/ca868e10461beb42a77da04e3d65d800c9251a91fbf5d8e2b4c6a061298813c5)
  * [https://stokecoll.ac.uk/course/water-regulations-training-assessment-bpec-level-1/](https://www.virustotal.com/gui/url/5ddb1c29e01c01a48017c60ae47883006b0b538a08eb50819aea70d178c2a64a)
  * [https://stokecoll.ac.uk/find-your-course-shape-your-future/?utm_source=Spotify+Paid&utm_medium=Summer+Enrolment&utm_campaign=Summer+2025](https://www.virustotal.com/gui/url/45681cb7592ac590fcbb7d55429abf7b71c55172d81e02f775535cedae5e5ae4)
  * [https://stokecoll.ac.uk/college-courses-for-september/?utm_source=Spotify+Paid&utm_medium=School+Leavers&utm_campaign=Summer+2025](https://www.virustotal.com/gui/url/9187df843f37a060aabcd564031b6767e78a018db9f0f4fe367d37924f31b801)

### 3. Core Functional Subdomains
Additional subdomains identified support core institutional operations:
* [enrolment.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/enrolment.stokecoll.ac.uk) - Student admissions and enrolment portal.
* [ithelpdesk.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.stokecoll.ac.uk) / [freshdesk.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/freshdesk.stokecoll.ac.uk) - Support ticketing integration.
* [cashless.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/cashless.stokecoll.ac.uk) - On-campus payment system portal.
* [sharepoint.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.stokecoll.ac.uk) - Internal intranet and documentation hub.
* [testing.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/testing.stokecoll.ac.uk) - Development/Staging environment.
* [intranet.stokecollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.stokecollege.ac.uk) / [www.stokecollege.ac.uk](https://www.virustotal.com/gui/domain/www.stokecollege.ac.uk) - Secondary web infrastructure nodes.

### Conclusion
The target domains currently demonstrate a clean security posture with no indicator of compromised hosts or active threat delivery. Security personnel should focus efforts on reducing the external visibility of sensitive backend components (LDAP, RDP, Exchange) to maintain this baseline posture.

---

## Target (DOMAIN): [stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stokecoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://stokecoll.ac.uk/find-your-course-shape-your-future/?utm_source=SF+Paid&utm_medium=Audio&utm_campaign=Summer+2026&spclid=%25%25CLICK_ID%25%25](https://www.virustotal.com/gui/url/b438580e907ec719361773f393b2f653c364d5421083e539180cdd9a7abc03d7) *(Verdict: 0/92 malicious)*
  - [http://stokecoll.ac.uk/](https://www.virustotal.com/gui/url/a6e0540dc70ee626111364fd6e6a36cae6b98f3e39376b7d30726b59c2b1665e) *(Verdict: 0/92 malicious)*
  - [https://stokecoll.ac.uk/applications/login/](https://www.virustotal.com/gui/url/01bc72bcd828dd96cb744870e4166881e31aaee26e67a14b47ffa6501b7ebdba) *(Verdict: 0/92 malicious)*
  - [http://www.stokecoll.ac.uk/](https://www.virustotal.com/gui/url/12abd0df21362b115eaa64c23acea98630f839dd4eb5d78586f482c6cd8fb46d) *(Verdict: 0/92 malicious)*
  - [https://stokecoll.ac.uk/course/dl4040g1a-ncfe-l2-cert-in-understanding-retail-operations/](https://www.virustotal.com/gui/url/05abd4e1509c5a8d7bad6065ad3f00e9876602586fdd401dde4c4afe7aad83e9) *(Verdict: 0/93 malicious)*
  - [http://stokecoll.ac.uk/sbrc](https://www.virustotal.com/gui/url/39a417e9188c7d9ee05816abd5e341ffe5a89a8da69cb00ee3222704cdaecd07) *(Verdict: 0/92 malicious)*
  - [https://parentportal.stokecoll.ac.uk/](https://www.virustotal.com/gui/url/ceb02f3f843ef59e048f178bb439411afcd29128d7ec116f809e4262db8306e1) *(Verdict: 0/91 malicious)*
  - [https://stokecoll.ac.uk/](https://www.virustotal.com/gui/url/f259077c6286c205923db72117c768fb46f26f670ae3cd92c1226652c149f33f) *(Verdict: 0/92 malicious)*
  - [https://stokecoll.ac.uk/news-events-sign-up/](https://www.virustotal.com/gui/url/0154e6026e011d7cf1469db7e337cfbcf67b298edb01aedc1a1af22b10bfcb87) *(Verdict: 0/95 malicious)*
  - [https://stokecoll.ac.uk/alumni/?utm_source=Spotify&utm_medium=Audio&utm_campaign=Alumni](https://www.virustotal.com/gui/url/6b258fd59eefc7b09f5e3c2aa87cece120c08a8d1543a394c81036580fd74086) *(Verdict: 0/94 malicious)*
  - [https://stokecoll.ac.uk/find-your-course-shape-your-future/?utm_source=Spotify+Paid&utm_medium=Adult+Learners&utm_campaign=Summer+2025](https://www.virustotal.com/gui/url/ca868e10461beb42a77da04e3d65d800c9251a91fbf5d8e2b4c6a061298813c5) *(Verdict: 0/97 malicious)*
  - [https://stokecoll.ac.uk/course/water-regulations-training-assessment-bpec-level-1/](https://www.virustotal.com/gui/url/5ddb1c29e01c01a48017c60ae47883006b0b538a08eb50819aea70d178c2a64a) *(Verdict: 0/97 malicious)*
  - [https://stokecoll.ac.uk/find-your-course-shape-your-future/?utm_source=Spotify+Paid&utm_medium=Summer+Enrolment&utm_campaign=Summer+2025](https://www.virustotal.com/gui/url/45681cb7592ac590fcbb7d55429abf7b71c55172d81e02f775535cedae5e5ae4) *(Verdict: 0/97 malicious)*
  - [https://stokecoll.ac.uk/college-courses-for-september/?utm_source=Spotify+Paid&utm_medium=School+Leavers&utm_campaign=Summer+2025](https://www.virustotal.com/gui/url/9187df843f37a060aabcd564031b6767e78a018db9f0f4fe367d37924f31b801) *(Verdict: 0/97 malicious)*
  - [https://recruitment.stokecoll.ac.uk/](https://www.virustotal.com/gui/url/9b6a14d953f496a715be801a27eec424799755b19370b100d674d4fdaf34f9a0) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2024-05-20)*
  - [18.133.72.105](https://www.virustotal.com/gui/ip-address/18.133.72.105) *(Date: 2023-10-30)*
  - [194.82.139.21](https://www.virustotal.com/gui/ip-address/194.82.139.21) *(Date: 2019-11-29)*
  - [194.82.139.122](https://www.virustotal.com/gui/ip-address/194.82.139.122) *(Date: 2019-11-29)*
- **Subdomains**:
  - [enrolment.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/enrolment.stokecoll.ac.uk)
  - [stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stokecoll.ac.uk)
  - [ithelpdesk.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.stokecoll.ac.uk)
  - [freshdesk.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/freshdesk.stokecoll.ac.uk)
  - [parentportal.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/parentportal.stokecoll.ac.uk)
  - [old.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/old.stokecoll.ac.uk)
  - [student-rds.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/student-rds.stokecoll.ac.uk)
  - [staff-ldap.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/staff-ldap.stokecoll.ac.uk)
  - [intranet-old.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/intranet-old.stokecoll.ac.uk)
  - [stu-ldap.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/stu-ldap.stokecoll.ac.uk)
  - [cashless.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/cashless.stokecoll.ac.uk)
  - [idpv3.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/idpv3.stokecoll.ac.uk)
  - [sharepoint.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.stokecoll.ac.uk)
  - [testing.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/testing.stokecoll.ac.uk)
  - [staff-exchange.stokecoll.ac.uk](https://www.virustotal.com/gui/domain/staff-exchange.stokecoll.ac.uk)
---
## Target (DOMAIN): [stokecollege.ac.uk](https://www.virustotal.com/gui/domain/stokecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.stokecollege.ac.uk/](https://www.virustotal.com/gui/url/db2c0599675072dd5153e9964261a1ad54798e7e4efe6a694f9d6423b7267df2) *(Verdict: 0/92 malicious)*
  - [https://www.stokecollege.ac.uk/](https://www.virustotal.com/gui/url/29438c73af5417b505d3823572552200f1595bd4b6fb9ba24e995d1c42b2baab) *(Verdict: 0/95 malicious)*
  - [http://stokecollege.ac.uk/](https://www.virustotal.com/gui/url/a2a65e4a9be0d0a8f7ebb2d328771ed4ea3f1e5f8359ba5c0f5b395b71c106c7) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [18.133.72.105](https://www.virustotal.com/gui/ip-address/18.133.72.105) *(Date: 2024-08-02)*
  - [78.136.20.131](https://www.virustotal.com/gui/ip-address/78.136.20.131) *(Date: 2019-12-01)*
- **Subdomains**:
  - [intranet.stokecollege.ac.uk](https://www.virustotal.com/gui/domain/intranet.stokecollege.ac.uk)
  - [mail.stokecollege.ac.uk](https://www.virustotal.com/gui/domain/mail.stokecollege.ac.uk)
  - [www.stokecollege.ac.uk](https://www.virustotal.com/gui/domain/www.stokecollege.ac.uk)
---
## Target (DOMAIN): [traintogainstoke.ac.uk](https://www.virustotal.com/gui/domain/traintogainstoke.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---