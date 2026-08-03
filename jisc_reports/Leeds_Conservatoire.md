# GTI Analysis Report
Generated on: 2026-07-31 13:13:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Entities Evaluated:** [lcm.ac.uk](https://www.virustotal.com/gui/domain/lcm.ac.uk), [lcmpa.ac.uk](https://www.virustotal.com/gui/domain/lcmpa.ac.uk), and [leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/leedsconservatoire.ac.uk)

---

## I. Executive Summary

This Executive Risk Report delivers a comprehensive threat intelligence evaluation based on telemetry gathered from VirusTotal / Google Threat Intelligence (GTI). The analysis assesses the risk posture, external infrastructure exposure, domain integrity, and threat associations for the digital assets associated with Leeds Conservatoire (formerly Leeds College of Music).

### Key Findings Overview
* **Overall Assessment Verdict:** **UNDETECTED / CLEAN** across all target domain nodes.
* **Malicious Detection Rate:** **0/91** security vendor detections for all core targets ([lcm.ac.uk](https://www.virustotal.com/gui/domain/lcm.ac.uk), [lcmpa.ac.uk](https://www.virustotal.com/gui/domain/lcmpa.ac.uk), and [leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/leedsconservatoire.ac.uk)).
* **Severity Assessment:** **NONE / LOW RESIDUAL**. No immediate active indicators of compromise (IOCs), malicious file distribution, or active C2 channels were discovered.
* **Infrastructure Footprint:** The organization leverages Content Delivery Network (CDN) protection via Cloudflare, Microsoft Azure infrastructure for backend/cloud hosting, and self-hosted/cloud academic services including Moodle, Mahara, and CELCAT timetable management systems.
* **Brand Migration Footprint:** Evidence indicates domain migration and parallel usage between legacy domains ([lcm.ac.uk](https://www.virustotal.com/gui/domain/lcm.ac.uk)) and current brand domains ([leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/leedsconservatoire.ac.uk)).

While the infrastructure is uncompromised according to security vendors, academic institutions remain prime targets for credential harvesting, phishing campaigns, and unauthorized resource access. Continuous monitoring of public-facing endpoints (such as staging and test portals) is strongly advised.

---

## II. Threat Actors and Campaigns

### Deep-Dive Analysis
Based on the current threat intelligence telemetry provided in the GTI report, **no explicit Threat Actors or organized Advanced Persistent Threat (APT) campaigns** are directly attributed to these assets, files, or infrastructure nodes.

* **Attribution Status:** Unattributed / No Active Threat Actor Campaigns Identified.
* **Campaign Associations:** None. Associated URLs, endpoints, and IP resolutions show no linkages to active malware distribution or known threat group infrastructure.

### Threat Context & Risk Exposure
Although no specific threat actors are currently active within this telemetry dataset, higher education networks are frequently targeted by threat groups specializing in:
1. **Initial Access Brokers (IABs) & Phishing:** Exploiting academic SSO and Moodle login instances (e.g., [lconmoodle2526.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2526.leedsconservatoire.ac.uk)) to steal user credentials.
2. **Infrastructure Abuse:** Targeting exposed Exchange/Management subdomains (e.g., [lc-exc-mgt01.lcm.ac.uk](https://www.virustotal.com/gui/domain/lc-exc-mgt01.lcm.ac.uk)) and SMTP interfaces (e.g., [lconsmtp.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/lconsmtp.leedsconservatoire.ac.uk)) for relaying spam or lateral movement.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Decommission/Secure Legacy and Test Subdomains:** Decommission exposed testing and staging subdomains such as [staging.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/staging.leedsconservatoire.ac.uk), [spacetest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/spacetest.leedsconservatoire.ac.uk), and [portfoliotest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/portfoliotest.leedsconservatoire.ac.uk) if they are no longer required, or place them behind IP whitelisting and Multi-Factor Authentication (MFA).
2. **Restrict Access to Internal Infrastructure Endpoints:** Restrict external exposure of management nodes such as [lc-exc-mgt01.lcm.ac.uk](https://www.virustotal.com/gui/domain/lc-exc-mgt01.lcm.ac.uk) via a VPN or Zero Trust Network Access (ZTNA) solution.
3. **Hardening Authentication Services:** Enforce MFA on all Moodle, Mahara, and Student Portal services across both legacy and primary domains.
4. **Email Security Alignment:** Verify that [lconsmtp.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/lconsmtp.leedsconservatoire.ac.uk) strictly enforces SPF, DKIM, and DMARC `reject` policies to mitigate spoofing risks.

### Proactive Threat Hunting YARA Rule
The following YARA rule is drafted for proactive threat hunting within enterprise security tools (EDR/SIEM/Network Monitors) to identify potential phishing landing pages or rogue scripts mimicking Leeds Conservatoire assets:

```yara
rule ThreatHunt_Academic_Phishing_LeedsConservatoire {
    meta:
        description = "Detects potential credential harvesting pages and rogue web forms targeting Leeds Conservatoire portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI-Analysis-2026-07-31"
    strings:
        $brand1 = "leedsconservatoire" ascii nocase
        $brand2 = "lcm.ac.uk" ascii nocase
        $login1 = "moodle" ascii nocase
        $login2 = "celcat" ascii nocase
        $form1 = "type=\"password\"" ascii nocase
        $form2 = "action=\"http" ascii nocase
    condition:
        any of ($brand*) and any of ($login*) and all of ($form*)
}
```

### Network Blocklist Candidates
Because **0/91 vendors** flagged the targets as malicious, **no active blocking** is recommended for the primary domains or active Cloudflare/Azure IPs. Blocking Cloudflare or Azure IPs could cause service disruption.

* **Domains to Block:** None at this time.
* **IPs to Block:** None at this time.
* **Telemetry Monitoring List (Observe Only):**
  * Cloudflare Edge IPs: [172.67.71.124](https://www.virustotal.com/gui/ip-address/172.67.71.124), [104.26.13.69](https://www.virustotal.com/gui/ip-address/104.26.13.69), [104.26.12.69](https://www.virustotal.com/gui/ip-address/104.26.12.69), [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127), [172.66.0.125](https://www.virustotal.com/gui/ip-address/172.66.0.125), [104.19.208.28](https://www.virustotal.com/gui/ip-address/104.19.208.28)
  * Microsoft Cloud Services IP: [20.90.134.19](https://www.virustotal.com/gui/ip-address/20.90.134.19)

---

## IV. Key Threats Identified

### Malicious Files Assessment
* **Critical Severity:** None identified. No malicious files, binaries, or payloads were reported in the dataset.
* **High Severity:** None identified.
* **Medium Severity:** None identified.

### Low Severity / Informational Attack Surface Exposure
While no malicious payloads were identified, the domain structure exposes informational attack surfaces that should be managed to prevent prospective reconnaissance:

1. **Exposed Test & Staging Environments (Informational Risk)**
   * **Associated Infrastructure:** [staging.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/staging.leedsconservatoire.ac.uk), [spacetest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/spacetest.leedsconservatoire.ac.uk), [showtest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/showtest.leedsconservatoire.ac.uk), [portfoliotest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/portfoliotest.leedsconservatoire.ac.uk), [musicmechanicstest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/musicmechanicstest.leedsconservatoire.ac.uk), [studentstest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/studentstest.leedsconservatoire.ac.uk)
   * **Impact:** Publicly accessible staging and testing environments often lack the strict controls of production, potentially revealing debugging information, unpatched code, or soft entry points for adversaries.

2. **Management Infrastructure Subdomains (Informational Risk)**
   * **Associated Infrastructure:** [lc-exc-mgt01.lcm.ac.uk](https://www.virustotal.com/gui/domain/lc-exc-mgt01.lcm.ac.uk)
   * **Impact:** Naming conventions pointing directly to management servers (`lc-exc-mgt01`) assist malicious actors during internal network mapping and targeted brute-force phases.

---

## V. Undetected/Benign Observations

All evaluated target domains, URLs, subdomains, and IP addresses within the telemetry report returned benign verdicts. Below is the structured breakdown of validated infrastructure:

### Target Domains
* [lcm.ac.uk](https://www.virustotal.com/gui/domain/lcm.ac.uk) — **Verdict: UNDETECTED (0/91)**
* [lcmpa.ac.uk](https://www.virustotal.com/gui/domain/lcmpa.ac.uk) — **Verdict: UNDETECTED (0/91)**
* [leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/leedsconservatoire.ac.uk) — **Verdict: UNDETECTED (0/91)**

### Associated Web Endpoints & URLs
All associated URLs checked across vendor engines returned clean verdicts (0 flags):
* Legacy Domain Home Page: [http://lcm.ac.uk/](https://www.virustotal.com/gui/url/29a26854df498f7094dd72378674011cc091f3fa00b4bd8a92a55727497ebb35) *(0/92)* & [https://lcm.ac.uk/](https://www.virustotal.com/gui/url/4149595e289170f73b777da96b4815fab842f39fb1c54e68c153a411d12b9c39) *(0/92)*
* Student Services Page: [https://lcm.ac.uk/student-services/](https://www.virustotal.com/gui/url/0bff5eb645205b53a5bbe07cc22355da09d1ca9f66fc798c5154838896abaf02) *(0/96)*
* E-Learning Instance: [https://elearning.lcm.ac.uk/](https://www.virustotal.com/gui/url/9348fb868191e7d3c2e3596880040102ad8a239bc6a22f94dd4eefd19789188a) *(0/97)*
* Timetabling Service: [http://lcmcelcat.lcm.ac.uk/](https://www.virustotal.com/gui/url/36dddabb8ce5815d3135cb77ca7e4586a4c2a3cde6dc3589cde1e82b2173da31) *(0/92)*
* Direct Email URL Schema: [http://mailto:b.gaunt@lcm.ac.uk/](https://www.virustotal.com/gui/url/97b87730c7f785dc4eaddf1eb3fe0e90b351f89287a085a3733f14b3a804bef2) *(0/89)*
* Domain Park Endpoint: [http://lcmpa.ac.uk/](https://www.virustotal.com/gui/url/41cb1e25a3e3f3bf12a17573fa557f8c81eba1dfad3adfa58d545e112e1c2653) *(0/97)*
* Primary Conservatoire Web Root: [https://leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/57af64a3b454491644de3995f9ec416c4b41fbd5fb7643f6f04c1682764a8d8f) *(0/92)*, [http://leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/3c4c9a2c2dd2a4ebe3823847d8d0e34b39059ba13e5a276084ae39e568d79fee) *(0/92)*, [https://www.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/b8a28d16f30be0a634361a9c3692465344f437841539559f6adb1729ffa3d335) *(0/98)*, [http://www.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/5a466d91c597f0c7fcd50a30d3fe6d6ffb1458ad6dd3432bc26a78790fb05e18) *(0/92)*
* Portals & Library Services: [https://portal.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/a802a0822763659cf70d9dbebadf0e0e911edc6986295d52898a07c8ab7127da) *(0/92)*, [http://portal.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/3e22554c1742c3e9806e7040dd4165dd403b397d0ae50a6ffdd61893e713a71a) *(0/92)*, [http://portfolio.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/1c164bbeac8daec614b65974f1c34a612d567e69e94716e1cdad9fe4773d5268) *(0/93)*, [https://library.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/acaaf895df22a8165fcae2665eb0549a3bd75f4717d81c89ff45851414fbd6d2) *(0/97)*
* Marketing & Governance Links: [https://leedsconservatoire.ac.uk/?utm_source=spotify&utm_medium=social_paid&utm_campaign=jan_deadline&utm_content=audio](https://www.virustotal.com/gui/url/9abe1194e5aad96d22e24393cbd1a7992e96b69a13a58f4021ee3d278ac69a26) *(0/98)*, [http://leedsconservatoire.ac.uk/about-us/progression-portal/employability-careers-further-study](https://www.virustotal.com/gui/url/0230603156b022158e319cb3923e66ba2389387d43aff4c5403d9b836e700635) *(0/95)*, [https://leedsconservatoire.ac.uk/about-us/about-leeds-conservatoire/corporate/freedom-of-information-data-protection/](https://www.virustotal.com/gui/url/ad6cb14d1472e92e32e094019f535b5532f46cc04fdb1e31a4efb690b08cbd80) *(0/93)*

### Validated IP Resolutions
The target domains resolve to CDN proxies, cloud service providers, and historic institutional network ranges:
* **Active Cloudflare CDNs (Current Routing):** [172.67.71.124](https://www.virustotal.com/gui/ip-address/172.67.71.124), [104.26.13.69](https://www.virustotal.com/gui/ip-address/104.26.13.69), [104.26.12.69](https://www.virustotal.com/gui/ip-address/104.26.12.69)
* **Microsoft Azure Infrastructure:** [20.90.134.19](https://www.virustotal.com/gui/ip-address/20.90.134.19)
* **Historical Cloudflare & Infrastructure IP Resolutions:** [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127), [172.66.0.125](https://www.virustotal.com/gui/ip-address/172.66.0.125), [104.19.208.28](https://www.virustotal.com/gui/ip-address/104.19.208.28), [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28), [23.100.15.180](https://www.virustotal.com/gui/ip-address/23.100.15.180), [185.65.43.245](https://www.virustotal.com/gui/ip-address/185.65.43.245), [212.64.131.73](https://www.virustotal.com/gui/ip-address/212.64.131.73), [162.13.227.97](https://www.virustotal.com/gui/ip-address/162.13.227.97), [195.224.12.17](https://www.virustotal.com/gui/ip-address/195.224.12.17)

### Validated Subdomains
The following subdomains represent legitimate educational, administration, and learning platforms used across academic years:

#### Legacy Domain ([lcm.ac.uk](https://www.virustotal.com/gui/domain/lcm.ac.uk)) Infrastructure:
* Timetabling & Management: [celcat.lcm.ac.uk](https://www.virustotal.com/gui/domain/celcat.lcm.ac.uk), [lc-exc-mgt01.lcm.ac.uk](https://www.virustotal.com/gui/domain/lc-exc-mgt01.lcm.ac.uk)
* Academic Portals & Induction: [induction.lcm.ac.uk](https://www.virustotal.com/gui/domain/induction.lcm.ac.uk)
* Moodle LMS instances: [lconmoodle2526.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2526.lcm.ac.uk), [lconmoodle2425.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2425.lcm.ac.uk), [lconmoodle2324.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2324.lcm.ac.uk), [lconmoodle2223.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2223.lcm.ac.uk)
* Mahara Portfolios & Space instances: [lconmahara2425.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmahara2425.lcm.ac.uk), [lconmahara2324.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmahara2324.lcm.ac.uk), [lconmahara2223.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmahara2223.lcm.ac.uk), [portfolio2324.lcm.ac.uk](https://www.virustotal.com/gui/domain/portfolio2324.lcm.ac.uk), [portfolio2223.lcm.ac.uk](https://www.virustotal.com/gui/domain/portfolio2223.lcm.ac.uk), [space2324.lcm.ac.uk](https://www.virustotal.com/gui/domain/space2324.lcm.ac.uk), [space2223.lcm.ac.uk](https://www.virustotal.com/gui/domain/space2223.lcm.ac.uk)

#### Primary Domain ([leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/leedsconservatoire.ac.uk)) Infrastructure:
* Production Academic Services: [lcelearning.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/lcelearning.leedsconservatoire.ac.uk), [lconmoodle2526.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2526.leedsconservatoire.ac.uk), [students.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/students.leedsconservatoire.ac.uk), [space2425.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/space2425.leedsconservatoire.ac.uk), [portfolio2425.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/portfolio2425.leedsconservatoire.ac.uk), [show.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/show.leedsconservatoire.ac.uk), [musicmechanics.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/musicmechanics.leedsconservatoire.ac.uk)
* System Protocols & Mail Handling: [autodiscover.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.leedsconservatoire.ac.uk), [lconsmtp.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/lconsmtp.leedsconservatoire.ac.uk)
* Testing & Staging Environment Instances: [staging.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/staging.leedsconservatoire.ac.uk), [showtest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/showtest.leedsconservatoire.ac.uk), [spacetest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/spacetest.leedsconservatoire.ac.uk), [portfoliotest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/portfoliotest.leedsconservatoire.ac.uk), [musicmechanicstest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/musicmechanicstest.leedsconservatoire.ac.uk), [studentstest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/studentstest.leedsconservatoire.ac.uk)

---

## Target (DOMAIN): [lcm.ac.uk](https://www.virustotal.com/gui/domain/lcm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://lcm.ac.uk/](https://www.virustotal.com/gui/url/4149595e289170f73b777da96b4815fab842f39fb1c54e68c153a411d12b9c39) *(Verdict: 0/92 malicious)*
  - [http://lcmcelcat.lcm.ac.uk/](https://www.virustotal.com/gui/url/36dddabb8ce5815d3135cb77ca7e4586a4c2a3cde6dc3589cde1e82b2173da31) *(Verdict: 0/92 malicious)*
  - [http://lcm.ac.uk/](https://www.virustotal.com/gui/url/29a26854df498f7094dd72378674011cc091f3fa00b4bd8a92a55727497ebb35) *(Verdict: 0/92 malicious)*
  - [https://elearning.lcm.ac.uk/](https://www.virustotal.com/gui/url/9348fb868191e7d3c2e3596880040102ad8a239bc6a22f94dd4eefd19789188a) *(Verdict: 0/97 malicious)*
  - [https://lcm.ac.uk/student-services/](https://www.virustotal.com/gui/url/0bff5eb645205b53a5bbe07cc22355da09d1ca9f66fc798c5154838896abaf02) *(Verdict: 0/96 malicious)*
  - [http://mailto:b.gaunt@lcm.ac.uk/](https://www.virustotal.com/gui/url/97b87730c7f785dc4eaddf1eb3fe0e90b351f89287a085a3733f14b3a804bef2) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.71.124](https://www.virustotal.com/gui/ip-address/172.67.71.124) *(Date: 2025-07-21)*
  - [104.26.13.69](https://www.virustotal.com/gui/ip-address/104.26.13.69) *(Date: 2025-07-21)*
  - [104.26.12.69](https://www.virustotal.com/gui/ip-address/104.26.12.69) *(Date: 2025-07-21)*
  - [20.90.134.19](https://www.virustotal.com/gui/ip-address/20.90.134.19) *(Date: 2025-04-17)*
  - [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127) *(Date: 2024-07-25)*
  - [172.66.0.125](https://www.virustotal.com/gui/ip-address/172.66.0.125) *(Date: 2024-07-01)*
  - [104.19.208.28](https://www.virustotal.com/gui/ip-address/104.19.208.28) *(Date: 2024-05-06)*
  - [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28) *(Date: 2021-01-23)*
  - [23.100.15.180](https://www.virustotal.com/gui/ip-address/23.100.15.180) *(Date: 2020-04-07)*
  - [185.65.43.245](https://www.virustotal.com/gui/ip-address/185.65.43.245) *(Date: 2019-08-14)*
  - [212.64.131.73](https://www.virustotal.com/gui/ip-address/212.64.131.73) *(Date: 2016-06-16)*
  - [162.13.227.97](https://www.virustotal.com/gui/ip-address/162.13.227.97) *(Date: 2015-07-27)*
  - [195.224.12.17](https://www.virustotal.com/gui/ip-address/195.224.12.17) *(Date: 2015-03-14)*
- **Subdomains**:
  - [celcat.lcm.ac.uk](https://www.virustotal.com/gui/domain/celcat.lcm.ac.uk)
  - [lcm.ac.uk](https://www.virustotal.com/gui/domain/lcm.ac.uk)
  - [lconmoodle2526.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2526.lcm.ac.uk)
  - [lconmahara2425.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmahara2425.lcm.ac.uk)
  - [lconmahara2324.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmahara2324.lcm.ac.uk)
  - [lc-exc-mgt01.lcm.ac.uk](https://www.virustotal.com/gui/domain/lc-exc-mgt01.lcm.ac.uk)
  - [lconmoodle2425.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2425.lcm.ac.uk)
  - [space2324.lcm.ac.uk](https://www.virustotal.com/gui/domain/space2324.lcm.ac.uk)
  - [lconmoodle2324.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2324.lcm.ac.uk)
  - [lconmoodle2223.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2223.lcm.ac.uk)
  - [lconmahara2223.lcm.ac.uk](https://www.virustotal.com/gui/domain/lconmahara2223.lcm.ac.uk)
  - [portfolio2324.lcm.ac.uk](https://www.virustotal.com/gui/domain/portfolio2324.lcm.ac.uk)
  - [portfolio2223.lcm.ac.uk](https://www.virustotal.com/gui/domain/portfolio2223.lcm.ac.uk)
  - [space2223.lcm.ac.uk](https://www.virustotal.com/gui/domain/space2223.lcm.ac.uk)
  - [induction.lcm.ac.uk](https://www.virustotal.com/gui/domain/induction.lcm.ac.uk)
---
## Target (DOMAIN): [lcmpa.ac.uk](https://www.virustotal.com/gui/domain/lcmpa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lcmpa.ac.uk/](https://www.virustotal.com/gui/url/41cb1e25a3e3f3bf12a17573fa557f8c81eba1dfad3adfa58d545e112e1c2653) *(Verdict: 0/97 malicious)*
---
## Target (DOMAIN): [leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/leedsconservatoire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/5a466d91c597f0c7fcd50a30d3fe6d6ffb1458ad6dd3432bc26a78790fb05e18) *(Verdict: 0/92 malicious)*
  - [https://leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/57af64a3b454491644de3995f9ec416c4b41fbd5fb7643f6f04c1682764a8d8f) *(Verdict: 0/92 malicious)*
  - [http://portal.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/3e22554c1742c3e9806e7040dd4165dd403b397d0ae50a6ffdd61893e713a71a) *(Verdict: 0/92 malicious)*
  - [http://portfolio.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/1c164bbeac8daec614b65974f1c34a612d567e69e94716e1cdad9fe4773d5268) *(Verdict: 0/93 malicious)*
  - [http://leedsconservatoire.ac.uk/about-us/progression-portal/employability-careers-further-study](https://www.virustotal.com/gui/url/0230603156b022158e319cb3923e66ba2389387d43aff4c5403d9b836e700635) *(Verdict: 0/95 malicious)*
  - [https://leedsconservatoire.ac.uk/?utm_source=spotify&utm_medium=social_paid&utm_campaign=jan_deadline&utm_content=audio](https://www.virustotal.com/gui/url/9abe1194e5aad96d22e24393cbd1a7992e96b69a13a58f4021ee3d278ac69a26) *(Verdict: 0/98 malicious)*
  - [https://www.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/b8a28d16f30be0a634361a9c3692465344f437841539559f6adb1729ffa3d335) *(Verdict: 0/98 malicious)*
  - [https://library.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/acaaf895df22a8165fcae2665eb0549a3bd75f4717d81c89ff45851414fbd6d2) *(Verdict: 0/97 malicious)*
  - [http://leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/3c4c9a2c2dd2a4ebe3823847d8d0e34b39059ba13e5a276084ae39e568d79fee) *(Verdict: 0/92 malicious)*
  - [https://portal.leedsconservatoire.ac.uk/](https://www.virustotal.com/gui/url/a802a0822763659cf70d9dbebadf0e0e911edc6986295d52898a07c8ab7127da) *(Verdict: 0/92 malicious)*
  - [https://leedsconservatoire.ac.uk/about-us/about-leeds-conservatoire/corporate/freedom-of-information-data-protection/](https://www.virustotal.com/gui/url/ad6cb14d1472e92e32e094019f535b5532f46cc04fdb1e31a4efb690b08cbd80) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.71.124](https://www.virustotal.com/gui/ip-address/172.67.71.124) *(Date: 2025-05-12)*
  - [104.26.12.69](https://www.virustotal.com/gui/ip-address/104.26.12.69) *(Date: 2025-05-12)*
  - [104.26.13.69](https://www.virustotal.com/gui/ip-address/104.26.13.69) *(Date: 2025-05-12)*
  - [20.90.134.19](https://www.virustotal.com/gui/ip-address/20.90.134.19) *(Date: 2025-04-23)*
  - [162.159.140.127](https://www.virustotal.com/gui/ip-address/162.159.140.127) *(Date: 2024-09-14)*
  - [172.66.0.125](https://www.virustotal.com/gui/ip-address/172.66.0.125) *(Date: 2024-06-07)*
  - [104.19.208.28](https://www.virustotal.com/gui/ip-address/104.19.208.28) *(Date: 2024-04-25)*
  - [104.19.191.28](https://www.virustotal.com/gui/ip-address/104.19.191.28) *(Date: 2021-01-22)*
  - [23.100.15.180](https://www.virustotal.com/gui/ip-address/23.100.15.180) *(Date: 2020-07-29)*
- **Subdomains**:
  - [lcelearning.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/lcelearning.leedsconservatoire.ac.uk)
  - [lconmoodle2526.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/lconmoodle2526.leedsconservatoire.ac.uk)
  - [showtest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/showtest.leedsconservatoire.ac.uk)
  - [students.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/students.leedsconservatoire.ac.uk)
  - [spacetest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/spacetest.leedsconservatoire.ac.uk)
  - [portfoliotest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/portfoliotest.leedsconservatoire.ac.uk)
  - [musicmechanicstest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/musicmechanicstest.leedsconservatoire.ac.uk)
  - [studentstest.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/studentstest.leedsconservatoire.ac.uk)
  - [lconsmtp.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/lconsmtp.leedsconservatoire.ac.uk)
  - [space2425.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/space2425.leedsconservatoire.ac.uk)
  - [portfolio2425.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/portfolio2425.leedsconservatoire.ac.uk)
  - [show.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/show.leedsconservatoire.ac.uk)
  - [autodiscover.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.leedsconservatoire.ac.uk)
  - [musicmechanics.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/musicmechanics.leedsconservatoire.ac.uk)
  - [staging.leedsconservatoire.ac.uk](https://www.virustotal.com/gui/domain/staging.leedsconservatoire.ac.uk)
---