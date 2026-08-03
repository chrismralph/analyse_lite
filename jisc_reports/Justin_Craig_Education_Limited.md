# GTI Analysis Report
Generated on: 2026-07-31 13:12:35


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Target Domain:** [justincraig.ac.uk](https://www.virustotal.com/gui/domain/justincraig.ac.uk)  
**Date of Assessment:** July 31, 2026  
**Overall Severity Assessment:** **NONE / UNDETECTED**  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the educational infrastructure target [justincraig.ac.uk](https://www.virustotal.com/gui/domain/justincraig.ac.uk). Current global threat intelligence telemetry indicates **zero threat detections** across 91 vendor engine inspections, yielding an overall assessment verdict of **UNDETECTED** and a severity level of **NONE**. 

All associated network URLs, historic and current IP address resolutions, and child subdomains demonstrate standard web hosting operational behaviors without indicators of compromise (IOCs), malicious activity, or active exposure to malware delivery networks. The domain relies on Cloudflare content delivery network (CDN) services for its primary front-end web operations, mitigating direct origin server exposure. 

Despite the lack of active malicious activity, organizations operating or interacting with academic platforms must maintain continuous posture management due to risks surrounding web application portals and development subdomains.

---

## II. Threat Actors and Campaigns

Based on current dataset telemetry:
* **Identified Threat Actors:** **None** associated with the target domain.
* **Active Campaigns:** **None** linked to [justincraig.ac.uk](https://www.virustotal.com/gui/domain/justincraig.ac.uk) or its child assets.

### Threat Context & Potential Attack Vectors
While no advanced persistent threat (APT) or cybercrime groups are actively targeting or leveraging this domain according to the telemetry, academic institutions and UK-based `.ac.uk` domains regularly face sector-specific risks:
1. **Credential Harvesting:** Specific authentication portals such as [student.justincraig.ac.uk](https://www.virustotal.com/gui/domain/student.justincraig.ac.uk) and [tutor.justincraig.ac.uk](https://www.virustotal.com/gui/domain/tutor.justincraig.ac.uk) present attractive spoofing targets for phishing campaigns designed to harvest academic/staff credentials.
2. **Development Endpoint Exposure:** Subdomains such as [dev.justincraig.ac.uk](https://www.virustotal.com/gui/domain/dev.justincraig.ac.uk) represent high-value targets for reconnaissance. Unhedged development environments often contain unpatched vulnerabilities, staging code, or exposed sensitive configuration files.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Secure Development Subdomains:** Restrict external access to [dev.justincraig.ac.uk](https://www.virustotal.com/gui/domain/dev.justincraig.ac.uk) using IP whitelisting, VPN requirements, or strict HTTP authentication to prevent pre-production information disclosure.
2. **Implement Brand Protection & Domain Monitoring:** Continuously monitor typosquatting variants and potential phishing clones targeting login portals such as [student.justincraig.ac.uk](https://www.virustotal.com/gui/domain/student.justincraig.ac.uk) and [tutor.justincraig.ac.uk](https://www.virustotal.com/gui/domain/tutor.justincraig.ac.uk).
3. **Enforce Email Security Standards:** Ensure strict SPF, DKIM, and DMARC (`p=reject`) policies are enforced for `justincraig.ac.uk` to mitigate domain spoofing in mail-based phishing campaigns.

### Draft YARA Rule
The following baseline detection rule can be utilized in endpoint detection (EDR) or network inspection systems to identify artifacts or memory buffers attempting to target or impersonate internal Justin Craig domain strings.

```yara
rule Hunt_JustinCraig_Domain_References {
    meta:
        description = "Detects references to Justin Craig Education domains in memory or files"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $d1 = "justincraig.ac.uk" ascii wide nocase
        $d2 = "dev.justincraig.ac.uk" ascii wide nocase
        $d3 = "student.justincraig.ac.uk" ascii wide nocase
        $d4 = "tutor.justincraig.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist Candidates
> **Operational Note:** **No IP addresses or domains qualify for immediate blocklisting** at this time, as all evaluated assets returned clean scores across security vendors. 

**DO NOT BLOCK wholesale:** The active IPs identified ([104.21.14.152](https://www.virustotal.com/gui/ip-address/104.21.14.152), [172.67.159.183](https://www.virustotal.com/gui/ip-address/172.67.159.183), [104.28.31.244](https://www.virustotal.com/gui/ip-address/104.28.31.244), and [104.28.30.244](https://www.virustotal.com/gui/ip-address/104.28.30.244)) belong to Cloudflare's shared proxy/CDN network. Blocking these shared addresses could inadvertently disrupt legitimate traffic to unrelated third-party websites.

---

## IV. Key Threats Identified

A granular assessment of the primary domain and associated sub-components shows zero malicious artifacts:

| Asset / File / Entity | Risk Level | Vendor Score | Status / Categorization |
| :--- | :--- | :--- | :--- |
| [justincraig.ac.uk](https://www.virustotal.com/gui/domain/justincraig.ac.uk) | **NONE** | 0/91 | Clean Academic Domain |
| [www.justincraig.ac.uk](https://www.virustotal.com/gui/domain/www.justincraig.ac.uk) | **NONE** | 0/91 | Clean Web Endpoint |
| [dev.justincraig.ac.uk](https://www.virustotal.com/gui/domain/dev.justincraig.ac.uk) | **INFORMATIONAL** | 0/91 | Active Staging/Dev Subdomain |
| [student.justincraig.ac.uk](https://www.virustotal.com/gui/domain/student.justincraig.ac.uk) | **INFORMATIONAL** | 0/91 | Active Student Portal |
| [tutor.justincraig.ac.uk](https://www.virustotal.com/gui/domain/tutor.justincraig.ac.uk) | **INFORMATIONAL** | 0/91 | Active Staff Portal |

---

## V. Undetected/Benign Observations

### 1. Web Endpoints & URLs Analyzed
Five specific primary URL paths were subjected to threat detection analysis:
* [https://justincraig.ac.uk/](https://www.virustotal.com/gui/url/70ef52c423a057831d7ee0988d3d5523a52ae5f7e65d7f505a369c573365c527) (0/92 malicious score)
* [http://justincraig.ac.uk/](https://www.virustotal.com/gui/url/9b7ebfb731231e914865348abc6199680bac08a6167c46a747297f8e7293ad8c) (0/92 malicious score)
* [https://www.justincraig.ac.uk/](https://www.virustotal.com/gui/url/ff4aea8c6892b7a7750f6e4e777dfc564bfe7db101f859679b51b2a0e11c4bba) (0/98 malicious score)
* [http://www.justincraig.ac.uk/](https://www.virustotal.com/gui/url/9ff28ee36fd3ccbcd23ba3554bae4780a67da22fe5aeb3233c1018d695ea7464) (0/98 malicious score)
* [http://static1.justincraig.ac.uk/](https://www.virustotal.com/gui/url/8eb69519daf3aac65191d1d2957f2a0075398fd9e592e3f61c2d7c5a47c8d2ac) (0/96 malicious score)

All endpoints reflect standard HTTP/HTTPS redirection configurations serving legitimate content.

### 2. Infrastructure & IP Resolution Analysis
Historical DNS tracking displays a migration toward cloud protection services:
* **Current Proxied Infrastructure (Cloudflare):**
  * [104.21.14.152](https://www.virustotal.com/gui/ip-address/104.21.14.152) (Resolved 2021-01-13)
  * [172.67.159.183](https://www.virustotal.com/gui/ip-address/172.67.159.183) (Resolved 2020-05-27)
  * [104.28.31.244](https://www.virustotal.com/gui/ip-address/104.28.31.244) (Resolved 2019-12-07)
  * [104.28.30.244](https://www.virustotal.com/gui/ip-address/104.28.30.244) (Resolved 2019-12-07)
* **Legacy IP Infrastructure:**
  * [69.174.115.36](https://www.virustotal.com/gui/ip-address/69.174.115.36) (Historical: 2018-07-04)
  * [159.253.214.83](https://www.virustotal.com/gui/ip-address/159.253.214.83) (Historical: 2015-08-07)

### 3. Subdomain Ecosystem Analysis
The main domain utilizes several subdomains designed for segregated operational tasks:
* [prospectus.justincraig.ac.uk](https://www.virustotal.com/gui/domain/prospectus.justincraig.ac.uk) - Content delivery / Marketing prospectus
* [student.justincraig.ac.uk](https://www.virustotal.com/gui/domain/student.justincraig.ac.uk) - Student login portal
* [tutor.justincraig.ac.uk](https://www.virustotal.com/gui/domain/tutor.justincraig.ac.uk) - Educator login portal
* [dev.justincraig.ac.uk](https://www.virustotal.com/gui/domain/dev.justincraig.ac.uk) - Staging and development site
* [static1.justincraig.ac.uk](https://www.virustotal.com/gui/domain/static1.justincraig.ac.uk) & [static2.justincraig.ac.uk](https://www.virustotal.com/gui/domain/static2.justincraig.ac.uk) - Static image/asset distribution servers
* [www.justincraig.ac.uk](https://www.virustotal.com/gui/domain/www.justincraig.ac.uk) & [justincraig.ac.uk](https://www.virustotal.com/gui/domain/justincraig.ac.uk) - Primary web frontends

---

## Target (DOMAIN): [justincraig.ac.uk](https://www.virustotal.com/gui/domain/justincraig.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://justincraig.ac.uk/](https://www.virustotal.com/gui/url/70ef52c423a057831d7ee0988d3d5523a52ae5f7e65d7f505a369c573365c527) *(Verdict: 0/92 malicious)*
  - [http://justincraig.ac.uk/](https://www.virustotal.com/gui/url/9b7ebfb731231e914865348abc6199680bac08a6167c46a747297f8e7293ad8c) *(Verdict: 0/92 malicious)*
  - [https://www.justincraig.ac.uk/](https://www.virustotal.com/gui/url/ff4aea8c6892b7a7750f6e4e777dfc564bfe7db101f859679b51b2a0e11c4bba) *(Verdict: 0/98 malicious)*
  - [http://www.justincraig.ac.uk/](https://www.virustotal.com/gui/url/9ff28ee36fd3ccbcd23ba3554bae4780a67da22fe5aeb3233c1018d695ea7464) *(Verdict: 0/98 malicious)*
  - [http://static1.justincraig.ac.uk/](https://www.virustotal.com/gui/url/8eb69519daf3aac65191d1d2957f2a0075398fd9e592e3f61c2d7c5a47c8d2ac) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.14.152](https://www.virustotal.com/gui/ip-address/104.21.14.152) *(Date: 2021-01-13)*
  - [172.67.159.183](https://www.virustotal.com/gui/ip-address/172.67.159.183) *(Date: 2020-05-27)*
  - [104.28.31.244](https://www.virustotal.com/gui/ip-address/104.28.31.244) *(Date: 2019-12-07)*
  - [104.28.30.244](https://www.virustotal.com/gui/ip-address/104.28.30.244) *(Date: 2019-12-07)*
  - [69.174.115.36](https://www.virustotal.com/gui/ip-address/69.174.115.36) *(Date: 2018-07-04)*
  - [159.253.214.83](https://www.virustotal.com/gui/ip-address/159.253.214.83) *(Date: 2015-08-07)*
- **Subdomains**:
  - [justincraig.ac.uk](https://www.virustotal.com/gui/domain/justincraig.ac.uk)
  - [prospectus.justincraig.ac.uk](https://www.virustotal.com/gui/domain/prospectus.justincraig.ac.uk)
  - [student.justincraig.ac.uk](https://www.virustotal.com/gui/domain/student.justincraig.ac.uk)
  - [tutor.justincraig.ac.uk](https://www.virustotal.com/gui/domain/tutor.justincraig.ac.uk)
  - [dev.justincraig.ac.uk](https://www.virustotal.com/gui/domain/dev.justincraig.ac.uk)
  - [static1.justincraig.ac.uk](https://www.virustotal.com/gui/domain/static1.justincraig.ac.uk)
  - [static2.justincraig.ac.uk](https://www.virustotal.com/gui/domain/static2.justincraig.ac.uk)
  - [www.justincraig.ac.uk](https://www.virustotal.com/gui/domain/www.justincraig.ac.uk)
---