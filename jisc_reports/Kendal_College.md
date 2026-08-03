# GTI Analysis Report
Generated on: 2026-07-31 13:12:45


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for Institutional Domain Assets

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on primary domain assets associated with Kendal College, specifically focusing on [kendal.ac.uk](https://www.virustotal.com/gui/domain/kendal.ac.uk) and [kendalcollege.ac.uk](https://www.virustotal.com/gui/domain/kendalcollege.ac.uk). Aggregated intelligence from VirusTotal and Google Threat Intelligence (GTI) indicates a **CLEAN / UNDETECTED** overall posture (0/91 vendor detections across primary domains) with **NONE** overall risk severity for active malicious content.

Key findings from the analysis:
- **Zero Malicious Detections**: Neither [kendal.ac.uk](https://www.virustotal.com/gui/domain/kendal.ac.uk) nor [kendalcollege.ac.uk](https://www.virustotal.com/gui/domain/kendalcollege.ac.uk) were flagged by any of the 91 evaluated security vendors.
- **URL & Content Health**: All 15 associated endpoints and content paths evaluated (including [https://kendal.ac.uk/](https://www.virustotal.com/gui/url/02679ef462670d2c1b9f7f6e25a9ead225a28cb554a64d1a797146829ac4a9e6) and [https://yourbrightfuture.kendal.ac.uk/](https://www.virustotal.com/gui/url/010f7fdb155edad22b06356f60415d94c5d42bd2427aa605aa1ee3e23a8d7067)) maintained a 0% malicious detection rate.
- **Infrastructure Surface Area**: The primary domain maps to 15 subdomains (e.g., [filedrop.kendal.ac.uk](https://www.virustotal.com/gui/domain/filedrop.kendal.ac.uk), [itrent.kendal.ac.uk](https://www.virustotal.com/gui/domain/itrent.kendal.ac.uk), and [mykc.kendal.ac.uk](https://www.virustotal.com/gui/domain/mykc.kendal.ac.uk)) and historical IP resolutions across UK-based cloud and educational network infrastructure (Amazon AWS, JANET/JISC).
- **Minor Operational Risks**: Reliance on unencrypted HTTP legacy endpoints such as [http://kendal.ac.uk/](https://www.virustotal.com/gui/url/b424f66636bf0f2435ac0ba323bf23ba0fe0006955a8cd3f487eda13e8a9dfd9) and sensitive public file-transfer interfaces ([filedrop.kendal.ac.uk](https://www.virustotal.com/gui/domain/filedrop.kendal.ac.uk)) represent potential attack vectors if not properly secured with HSTS and strict authentication controls.

---

## II. Threat Actors and Campaigns

### Direct Attribution Analysis
Based on current telemetry and GTI dataset records, **no active Threat Actors or specific malicious Campaigns** have been directly observed utilizing or compromising [kendal.ac.uk](https://www.virustotal.com/gui/domain/kendal.ac.uk) or [kendalcollege.ac.uk](https://www.virustotal.com/gui/domain/kendalcollege.ac.uk).

### Threat Context & Sector Risk Assessment
While no direct attribution exists in the current telemetry, educational institutions operating `.ac.uk` domains remain high-value targets for specific adversary types:

1. **Ransomware & Initial Access Brokers (IABs)**: UK Further and Higher Education domains are frequently targeted by threat groups (e.g., Vice Society, BlackCat/ALPHV variants) seeking unpatched web applications or weak credential policies on remote access portals like [mykc.kendal.ac.uk](https://www.virustotal.com/gui/domain/mykc.kendal.ac.uk) or portal endpoints like [itrent.kendal.ac.uk](https://www.virustotal.com/gui/domain/itrent.kendal.ac.uk).
2. **Credential Harvesting Campaigns**: Adversaries often leverage public file exchange solutions (such as [filedrop.kendal.ac.uk](https://www.virustotal.com/gui/domain/filedrop.kendal.ac.uk)) or landing pages to host phishing templates or spoof institutional SSO login pages.
3. **Infrastructure Abuse**: Subdomains like [wiki.kendal.ac.uk](https://www.virustotal.com/gui/domain/wiki.kendal.ac.uk) and [hosting.kendal.ac.uk](https://www.virustotal.com/gui/domain/hosting.kendal.ac.uk) could present risks for arbitrary code upload or open redirects if content management systems are inadequately maintained.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Enforce HTTPS & HSTS Policy**: Mandate HTTP Strict Transport Security (HSTS) across all web interfaces. Automatically redirect legacy unencrypted calls from [http://kendal.ac.uk/](https://www.virustotal.com/gui/url/b424f66636bf0f2435ac0ba323bf23ba0fe0006955a8cd3f487eda13e8a9dfd9) and [http://kendal.ac.uk/apprenticeships](https://www.virustotal.com/gui/url/3846884524eac6fe4a8a6f93b7e6e393a3b8ed473ce96c8761dcdb6a1b0fed95) to their HTTPS equivalents.
2. **Hardening File Upload & Transfer Services**: Conduct regular security audits of [filedrop.kendal.ac.uk](https://www.virustotal.com/gui/domain/filedrop.kendal.ac.uk) to prevent unauthenticated file staging or webshell persistence. Enforce strict MIME-type checks and anti-malware sandboxing on all uploaded content.
3. **Subdomain Security & DNS Hygiene**: Implement continuous monitoring for external subdomains such as [artemis.kendal.ac.uk](https://www.virustotal.com/gui/domain/artemis.kendal.ac.uk), [seal.kendal.ac.uk](https://www.virustotal.com/gui/domain/seal.kendal.ac.uk), and [pf.kendal.ac.uk](https://www.virustotal.com/gui/domain/pf.kendal.ac.uk) to ensure dormant subdomains are retired and DNS records cannot be hijacked.
4. **MTA-STS & Email Security Enforcement**: Ensure full deployment of DNS standards aligned with [mta-sts.kendal.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.kendal.ac.uk) along with strict SPF, DKIM, and DMARC (`p=reject`) policies to mitigate domain spoofing.

### Threat Hunting YARA Rules Syntax

The following YARA rules are designed for proactive threat hunting across endpoint and web-server file systems associated with institutional infrastructure:

```yara
rule ThreatHunt_Educational_Webshell_Detection {
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Detects generic PHP/ASPX web shell signatures hosted on web assets or file-drop endpoints"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $php_tag = "<?php" ascii wide case_insensitive
        $eval = "eval(base64_decode(" ascii wide
        $system = "system($_POST[" ascii wide
        $passthru = "passthru(" ascii wide
        $cmd = "cmd.exe /c" ascii wide
        $shell = "/bin/sh -c" ascii wide
    condition:
        $php_tag at 0 and (2 of ($eval, $system, $passthru, $cmd, $shell))
}

rule ThreatHunt_Institutional_Phishing_Staging {
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Detects suspicious credential harvesting forms referencing institutional domain patterns"
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $s1 = "kendal.ac.uk" ascii wide case_insensitive
        $s2 = "login" ascii wide case_insensitive
        $s3 = "type=\"password\"" ascii wide case_insensitive
        $s4 = "action=\"http" ascii wide case_insensitive
    condition:
        all of ($s*)
}
```

### Network Observability & Monitoring Candidates

No IPs or domains currently demonstrate malicious activity. However, operational monitoring of historical IP resolutions is recommended for network telemetry baseline validation:

| Infrastructure Artifact | Context / Type | Action |
| :--- | :--- | :--- |
| [18.132.158.151](https://www.virustotal.com/gui/ip-address/18.132.158.151) | AWS EU (London) Resolution (2024-04-29) | Monitor network traffic |
| [3.10.29.8](https://www.virustotal.com/gui/ip-address/3.10.29.8) | AWS EU (London) Resolution (2023-01-02) | Telemetry baseline |
| [45.11.218.139](https://www.virustotal.com/gui/ip-address/45.11.218.139) | Hosting Infrastructure (2021-06-07) | Historic IP baseline |
| [45.11.218.138](https://www.virustotal.com/gui/ip-address/45.11.218.138) | Hosting Infrastructure (2020-07-08) | Historic IP baseline |
| [195.194.158.86](https://www.virustotal.com/gui/ip-address/195.194.158.86) | JANET Educational Network (2020-07-15) | Internal/Trust Zone verification |
| [195.194.158.89](https://www.virustotal.com/gui/ip-address/195.194.158.89) | JANET Educational Network (2019-03-07) | Historic IP baseline |
| [162.13.169.84](https://www.virustotal.com/gui/ip-address/162.13.169.84) | Hosting Infrastructure (2019-11-05) | Historic IP baseline |

---

## IV. Key Threats Identified

A granular assessment of evaluating items categorizes risk exposure based on structural severity levels:

```
[ CRITICAL ] - 0 Identified
[ HIGH     ] - 0 Identified
[ MEDIUM   ] - 0 Identified
[ LOW/INFO ] - Evaluated Legacy / Unencrypted Endpoints
[ BENIGN   ] - Primary Infrastructure Assets
```

### Critical & High Severity Threats
* **None Detected.** Zero security vendors out of 91 flagged any analyzed files, domains, or URLs as malicious.

### Medium Severity Threat Indicators
* **None Detected.**

### Low / Informational Risk Indicators

#### Unencrypted HTTP Service Endpoints
- **Endpoints**:
  - [http://kendal.ac.uk/](https://www.virustotal.com/gui/url/b424f66636bf0f2435ac0ba323bf23ba0fe0006955a8cd3f487eda13e8a9dfd9) (0/92 vendor flags)
  - [http://kendal.ac.uk/apprenticeships](https://www.virustotal.com/gui/url/3846884524eac6fe4a8a6f93b7e6e393a3b8ed473ce96c8761dcdb6a1b0fed95) (0/90 vendor flags)
  - [http://kendal.ac.uk/covid-19/](https://www.virustotal.com/gui/url/85efd8d8acae9794d4fb487bd9a2a0bb3acb6904a47ae3d11f528982da55e44e) (0/92 vendor flags)
- **Risk Characterization**: While clean of malware, cleartext HTTP protocols expose user session traffic to potential Man-in-the-Middle (MitM) eavesdropping or credential interception if credentials or sensitive form data are submitted via unencrypted connections.

---

## V. Undetected / Benign Observations

### Domain & Subdomain Ecosystem Analysis
All evaluated domains and subdomains demonstrate clean security posture with 0/91 vendor verdicts. The asset landscape comprises typical higher education infrastructure components:

1. **Core Domains**:
   - [kendal.ac.uk](https://www.virustotal.com/gui/domain/kendal.ac.uk): Primary institutional domain (0/91 malicious).
   - [kendalcollege.ac.uk](https://www.virustotal.com/gui/domain/kendalcollege.ac.uk): Secondary domain redirect / placeholder (0/91 malicious).

2. **Subdomain Infrastructure Breakdown**:
   - **User & Student Portals**: [mykc.kendal.ac.uk](https://www.virustotal.com/gui/domain/mykc.kendal.ac.uk), [join.kendal.ac.uk](https://www.virustotal.com/gui/domain/join.kendal.ac.uk), [link.kendal.ac.uk](https://www.virustotal.com/gui/domain/link.kendal.ac.uk), [yourbrightfuture.kendal.ac.uk](https://www.virustotal.com/gui/url/010f7fdb155edad22b06356f60415d94c5d42bd2427aa605aa1ee3e23a8d7067).
   - **Administrative & Enterprise Resource Services**: [itrent.kendal.ac.uk](https://www.virustotal.com/gui/domain/itrent.kendal.ac.uk) (HR/Payroll application portal), [support.kendal.ac.uk](https://www.virustotal.com/gui/domain/support.kendal.ac.uk), [wiki.kendal.ac.uk](https://www.virustotal.com/gui/domain/wiki.kendal.ac.uk).
   - **Data Transfer & Technical Services**: [filedrop.kendal.ac.uk](https://www.virustotal.com/gui/domain/filedrop.kendal.ac.uk) (secure file sharing portal), [assets.kendal.ac.uk](https://www.virustotal.com/gui/domain/assets.kendal.ac.uk), [hosting.kendal.ac.uk](https://www.virustotal.com/gui/domain/hosting.kendal.ac.uk), [infrastructure.kendal.ac.uk](https://www.virustotal.com/gui/domain/infrastructure.kendal.ac.uk).
   - **Internal Systems & Mail Security**: [artemis.kendal.ac.uk](https://www.virustotal.com/gui/domain/artemis.kendal.ac.uk), [seal.kendal.ac.uk](https://www.virustotal.com/gui/domain/seal.kendal.ac.uk), [pf.kendal.ac.uk](https://www.virustotal.com/gui/domain/pf.kendal.ac.uk), and [mta-sts.kendal.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.kendal.ac.uk) (Mail Transfer Agent Strict Transport Security configuration endpoint).

3. **HTTPS Public Web Endpoints**:
   - Primary website root: [https://kendal.ac.uk/](https://www.virustotal.com/gui/url/02679ef462670d2c1b9f7f6e25a9ead225a28cb554a64d1a797146829ac4a9e6) (0/92 vendor flags) and [https://www.kendal.ac.uk/](https://www.virustotal.com/gui/url/33fc8af6cb860c917999dd235bf2c0cfdabca7c072b31844a143520962e18640) (0/96 vendor flags).
   - Academic & Facility pages:
     - [https://kendal.ac.uk/courses/56828](https://www.virustotal.com/gui/url/0b0cba7a8efe1ca5a4751df704e33fe864cec750549e6355489be9553c5bc921) (0/97)
     - [https://kendal.ac.uk/courses/51600](https://www.virustotal.com/gui/url/f2245f047eff1a1177c1d6a7b23a44b00f787e33038821efca172932909db68d) (0/96)
     - [https://kendal.ac.uk/courses/51598](https://www.virustotal.com/gui/url/9d080ac93bacc4e41c09672a65585231fd96008f54993e5149a73bfb15358577) (0/92)
     - [https://kendal.ac.uk/courses/departments/agriculture](https://www.virustotal.com/gui/url/d82b3d13e5c9ed0e3322a1234213adf6133b807cc3653450b9d4f7ad8e433ec6) (0/90)
     - [https://kendal.ac.uk/apprenticeships](https://www.virustotal.com/gui/url/9305f2806b6b6ab20e73b57a6ccfa89c4f1913c057ddf45e4288e9059c32f6d4) (0/92)
     - [https://kendal.ac.uk/construction](https://www.virustotal.com/gui/url/9aae28e67df0697c87ef2e1dfaaf2d5bc4634640661cd0349315795b174652dd) (0/90)
     - [https://kendal.ac.uk/life-at-kendal-college/transport](https://www.virustotal.com/gui/url/b97d83ee3cd43f34ff419b0776c0903c97d9d1b37aaf0d235ba9844819a823a0) (0/96)
     - [https://kendal.ac.uk/public-facilities/the-restaurant/sample-menus](https://www.virustotal.com/gui/url/11ce691243af49c9477a0eedc1c3940be1a121f375df46f7a5630c60e418a3ff) (0/94)
     - [https://kendal.ac.uk/public-facilities/the-box/contact-us](https://www.virustotal.com/gui/url/c9d2652cb0f4679ffd1655be2e46229d9f7de494cb5042a8c4e7d11509f3f730) (0/90)

### Conclusion
The target infrastructure shows a clean security baseline across all vendor engine checks. Maintaining routine vulnerability assessments, enforcing HTTPS redirects, and monitoring public file exchange portals will ensure sustained security resilience.

---

## Target (DOMAIN): [kendal.ac.uk](https://www.virustotal.com/gui/domain/kendal.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://kendal.ac.uk/](https://www.virustotal.com/gui/url/02679ef462670d2c1b9f7f6e25a9ead225a28cb554a64d1a797146829ac4a9e6) *(Verdict: 0/92 malicious)*
  - [https://kendal.ac.uk/public-facilities/the-restaurant/sample-menus](https://www.virustotal.com/gui/url/11ce691243af49c9477a0eedc1c3940be1a121f375df46f7a5630c60e418a3ff) *(Verdict: 0/94 malicious)*
  - [http://kendal.ac.uk/](https://www.virustotal.com/gui/url/b424f66636bf0f2435ac0ba323bf23ba0fe0006955a8cd3f487eda13e8a9dfd9) *(Verdict: 0/92 malicious)*
  - [https://kendal.ac.uk/courses/56828](https://www.virustotal.com/gui/url/0b0cba7a8efe1ca5a4751df704e33fe864cec750549e6355489be9553c5bc921) *(Verdict: 0/97 malicious)*
  - [https://www.kendal.ac.uk/](https://www.virustotal.com/gui/url/33fc8af6cb860c917999dd235bf2c0cfdabca7c072b31844a143520962e18640) *(Verdict: 0/96 malicious)*
  - [https://yourbrightfuture.kendal.ac.uk/](https://www.virustotal.com/gui/url/010f7fdb155edad22b06356f60415d94c5d42bd2427aa605aa1ee3e23a8d7067) *(Verdict: 0/96 malicious)*
  - [https://kendal.ac.uk/life-at-kendal-college/transport](https://www.virustotal.com/gui/url/b97d83ee3cd43f34ff419b0776c0903c97d9d1b37aaf0d235ba9844819a823a0) *(Verdict: 0/96 malicious)*
  - [https://kendal.ac.uk/courses/51600](https://www.virustotal.com/gui/url/f2245f047eff1a1177c1d6a7b23a44b00f787e33038821efca172932909db68d) *(Verdict: 0/96 malicious)*
  - [https://kendal.ac.uk/courses/51598](https://www.virustotal.com/gui/url/9d080ac93bacc4e41c09672a65585231fd96008f54993e5149a73bfb15358577) *(Verdict: 0/92 malicious)*
  - [https://kendal.ac.uk/apprenticeships](https://www.virustotal.com/gui/url/9305f2806b6b6ab20e73b57a6ccfa89c4f1913c057ddf45e4288e9059c32f6d4) *(Verdict: 0/92 malicious)*
  - [https://kendal.ac.uk/construction](https://www.virustotal.com/gui/url/9aae28e67df0697c87ef2e1dfaaf2d5bc4634640661cd0349315795b174652dd) *(Verdict: 0/90 malicious)*
  - [http://kendal.ac.uk/apprenticeships](https://www.virustotal.com/gui/url/3846884524eac6fe4a8a6f93b7e6e393a3b8ed473ce96c8761dcdb6a1b0fed95) *(Verdict: 0/90 malicious)*
  - [https://kendal.ac.uk/public-facilities/the-box/contact-us](https://www.virustotal.com/gui/url/c9d2652cb0f4679ffd1655be2e46229d9f7de494cb5042a8c4e7d11509f3f730) *(Verdict: 0/90 malicious)*
  - [https://kendal.ac.uk/courses/departments/agriculture](https://www.virustotal.com/gui/url/d82b3d13e5c9ed0e3322a1234213adf6133b807cc3653450b9d4f7ad8e433ec6) *(Verdict: 0/90 malicious)*
  - [http://kendal.ac.uk/covid-19/](https://www.virustotal.com/gui/url/85efd8d8acae9794d4fb487bd9a2a0bb3acb6904a47ae3d11f528982da55e44e) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [18.132.158.151](https://www.virustotal.com/gui/ip-address/18.132.158.151) *(Date: 2024-04-29)*
  - [3.10.29.8](https://www.virustotal.com/gui/ip-address/3.10.29.8) *(Date: 2023-01-02)*
  - [45.11.218.139](https://www.virustotal.com/gui/ip-address/45.11.218.139) *(Date: 2021-06-07)*
  - [195.194.158.86](https://www.virustotal.com/gui/ip-address/195.194.158.86) *(Date: 2020-07-15)*
  - [45.11.218.138](https://www.virustotal.com/gui/ip-address/45.11.218.138) *(Date: 2020-07-08)*
  - [162.13.169.84](https://www.virustotal.com/gui/ip-address/162.13.169.84) *(Date: 2019-11-05)*
  - [195.194.158.89](https://www.virustotal.com/gui/ip-address/195.194.158.89) *(Date: 2019-03-07)*
- **Subdomains**:
  - [hosting.kendal.ac.uk](https://www.virustotal.com/gui/domain/hosting.kendal.ac.uk)
  - [link.kendal.ac.uk](https://www.virustotal.com/gui/domain/link.kendal.ac.uk)
  - [assets.kendal.ac.uk](https://www.virustotal.com/gui/domain/assets.kendal.ac.uk)
  - [infrastructure.kendal.ac.uk](https://www.virustotal.com/gui/domain/infrastructure.kendal.ac.uk)
  - [itrent.kendal.ac.uk](https://www.virustotal.com/gui/domain/itrent.kendal.ac.uk)
  - [wiki.kendal.ac.uk](https://www.virustotal.com/gui/domain/wiki.kendal.ac.uk)
  - [support.kendal.ac.uk](https://www.virustotal.com/gui/domain/support.kendal.ac.uk)
  - [seal.kendal.ac.uk](https://www.virustotal.com/gui/domain/seal.kendal.ac.uk)
  - [pf.kendal.ac.uk](https://www.virustotal.com/gui/domain/pf.kendal.ac.uk)
  - [join.kendal.ac.uk](https://www.virustotal.com/gui/domain/join.kendal.ac.uk)
  - [kendal.ac.uk](https://www.virustotal.com/gui/domain/kendal.ac.uk)
  - [filedrop.kendal.ac.uk](https://www.virustotal.com/gui/domain/filedrop.kendal.ac.uk)
  - [artemis.kendal.ac.uk](https://www.virustotal.com/gui/domain/artemis.kendal.ac.uk)
  - [mta-sts.kendal.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.kendal.ac.uk)
  - [mykc.kendal.ac.uk](https://www.virustotal.com/gui/domain/mykc.kendal.ac.uk)
---
## Target (DOMAIN): [kendalcollege.ac.uk](https://www.virustotal.com/gui/domain/kendalcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---