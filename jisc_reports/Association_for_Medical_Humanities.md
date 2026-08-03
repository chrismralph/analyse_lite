# GTI Analysis Report
Generated on: 2026-07-31 12:45:57


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence & Risk Report

## I. Executive Summary

This report delivers an executive-level threat evaluation based on aggregated threat intelligence telemetry covering two primary target domains: [amh.ac.uk](https://www.virustotal.com/gui/domain/amh.ac.uk) (Association for Medical Humanities, UK) and [amhh.ac.uk](https://www.virustotal.com/gui/domain/amhh.ac.uk). 

Based on multi-engine analysis across 91 distinct security vendors, both target domains currently maintain an assessment verdict of **UNDETECTED** with a **NONE** severity rating. None of the analyzed infrastructure elements—including endpoints, subdomains, or communication URLs—exhibit indications of active malware distribution, command-and-control (C2) activity, or phishing hosting.

While the primary assets show no active threat markers, an operational attack surface review highlights key architectural considerations common to academic infrastructure: public exposure of administrative/login endpoints (e.g., [https://amh.ac.uk/membership-login/](https://www.virustotal.com/gui/url/31d41232549a61aec467096afe1ffba96997ddfe2d855e178f375579ca9145e2)), presence of legacy infrastructure subdomains such as [old.amh.ac.uk](https://www.virustotal.com/gui/domain/old.amh.ac.uk) and [ftp.amh.ac.uk](https://www.virustotal.com/gui/domain/ftp.amh.ac.uk), and the typo-adjacent domain [amhh.ac.uk](https://www.virustotal.com/gui/domain/amhh.ac.uk) which presents potential typosquatting risk.

---

## II. Threat Actors and Campaigns

Comprehensive analysis of the telemetry associated with [amh.ac.uk](https://www.virustotal.com/gui/domain/amh.ac.uk) and [amhh.ac.uk](https://www.virustotal.com/gui/domain/amhh.ac.uk) reveals **no direct correlation to known Advanced Persistent Threat (APT) actors or named active cyber campaigns**. 

* **Actor Profiling & Context:** Higher Education and Academic Research institutions are historically targeted by opportunistic actors (for credential theft) and state-sponsored groups (for intellectual property theft). However, there is currently no evidence of infrastructure hijacking, drive-by compromise, or malicious redirection associated with [amh.ac.uk](https://www.virustotal.com/gui/domain/amh.ac.uk).
* **Typosquatting Risk:** The domain [amhh.ac.uk](https://www.virustotal.com/gui/domain/amhh.ac.uk) reflects a common typographical variance of the main academic domain. While currently clean and non-malicious, unmonitored lookalike domains are frequently acquired or targeted by threat actors in credential phishing campaigns targeting university personnel.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Subdomain Attack Surface Management:** Conduct a forensic and configuration audit of legacy subdomains, specifically [old.amh.ac.uk](https://www.virustotal.com/gui/domain/old.amh.ac.uk) and exposed service hosts [ftp.amh.ac.uk](https://www.virustotal.com/gui/domain/ftp.amh.ac.uk). Unmaintained subdomains represent prime targets for subdomain takeover or vulnerable software exploitation.
2. **Authentication Interface Hardening:** Implement Multi-Factor Authentication (MFA) and rate-limiting on sensitive member and administrative portals such as [https://amh.ac.uk/membership-login/](https://www.virustotal.com/gui/url/31d41232549a61aec467096afe1ffba96997ddfe2d855e178f375579ca9145e2) and email access points such as [webmail.amh.ac.uk](https://www.virustotal.com/gui/domain/webmail.amh.ac.uk).
3. **Domain Brand Protection:** Monitor or secure registration rights for typo domains like [amhh.ac.uk](https://www.virustotal.com/gui/domain/amhh.ac.uk) to prevent malicious redirection or phishing setup targeting academic staff.

### Draft YARA Rule
The following YARA detection logic is designed for threat hunting and perimeter web application firewall (WAF) rule sets to detect unauthorized web shell activity or rogue login pages impersonating the academic portal:

```yara
rule ThreatIntel_Academic_Portal_Monitoring {
    meta:
        description = "Detects potential web shells or suspicious page modifications on academic infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        reference = "Internal Threat Hunt - AMH Infrastructure"
        severity = "Medium"
    strings:
        $str_login = "membership-login" ascii wide
        $str_wp = "wp-login.php" ascii wide
        $shell_1 = "eval(base64_decode(" ascii wide
        $shell_2 = "passthru(" ascii wide
        $shell_3 = "shell_exec(" ascii wide
    condition:
        any of ($str_*) and any of ($shell_*)
}
```

### Network Monitoring Candidates
While no assets are currently blocked or designated malicious by threat feeds, the following infrastructure components are recommended for passive monitoring within network detection tools:

* **IP Address Resolutions:**
  * [104.19.210.76](https://www.virustotal.com/gui/ip-address/104.19.210.76) (Cloudflare CDN Node - Historical Resolution 2022)
  * [69.90.163.10](https://www.virustotal.com/gui/ip-address/69.90.163.10) (Historical Resolution 2019)
  * [69.28.199.140](https://www.virustotal.com/gui/ip-address/69.28.199.140) (Historical Resolution 2018)
* **Domain Watchlist:**
  * Target Domain: [amh.ac.uk](https://www.virustotal.com/gui/domain/amh.ac.uk)
  * Typo Variant: [amhh.ac.uk](https://www.virustotal.com/gui/domain/amhh.ac.uk)

---

## IV. Key Threats Identified

The analysis did not yield any active malicious binaries, payloads, or malicious file hashes associated with either target domain. Threat categorization is structured below by architectural exposure risk:

### Critical Severity Threats
* *No threats identified in this tier.*

### High Severity Threats
* *No threats identified in this tier.*

### Medium Severity Risks (Attack Surface & Configuration Exposure)
* **Legacy Subdomain Exposure:** The presence of [old.amh.ac.uk](https://www.virustotal.com/gui/domain/old.amh.ac.uk) and [ftp.amh.ac.uk](https://www.virustotal.com/gui/domain/ftp.amh.ac.uk) indicates potential legacy hosting environments that may run unpatched content management systems (CMS) or insecure file transfer protocols.
* **Typo Domain Registration Risk:** The domain [amhh.ac.uk](https://www.virustotal.com/gui/domain/amhh.ac.uk) poses a low-to-medium risk if controlled by an external third party without restrictive SPF/DMARC email policies, enabling potential spear-phishing campaigns targeting academic partners.

### Low Severity Observations
* Public access to administrative endpoints, including [https://amh.ac.uk/membership-login/](https://www.virustotal.com/gui/url/31d41232549a61aec467096afe1ffba96997ddfe2d855e178f375579ca9145e2) and webmail endpoints [webmail.amh.ac.uk](https://www.virustotal.com/gui/domain/webmail.amh.ac.uk), exposing them to automated password-spraying attacks.

---

## V. Undetected/Benign Observations

All sampled communication infrastructure and URLs for [amh.ac.uk](https://www.virustotal.com/gui/domain/amh.ac.uk) returned standard benign responses across security vendors. 

### Evaluated Web Resources
The following URLs were evaluated with a **0-detection baseline**:
* **Root & Core Pages:** [https://amh.ac.uk/](https://www.virustotal.com/gui/url/7c5c24bf37c7d06c31f13ffbe08b56824c839dbae722021fae389446b0f063ca) (0/98), [http://amh.ac.uk/](https://www.virustotal.com/gui/url/395e93a84e319ae4d5c4ac02781a16f65dbc690c74a651aa1f2ffdf8cd72dc0b) (0/71), [https://amh.ac.uk/about](https://www.virustotal.com/gui/url/e2a0cb161a330b0184c291d5030123490ac4237317c2dd3b54e92434ee14dd04) (0/90), [https://amh.ac.uk/about-us/mission-statement/](https://www.virustotal.com/gui/url/cc52802c75c1a3b6feac406de7f3a4444d4525127bc13bfe6e052ac30d81d79d) (0/89), and [https://amh.ac.uk/about-us/council/](https://www.virustotal.com/gui/url/42d2ee20df3e1eaaa1b6bf02daf942a47b59bd9916145b48af8f32f61143c2ba) (0/93).
* **Resource & Publishing Pages:** [https://amh.ac.uk/resources/uk-based-university-medical-humanities-provision/](https://www.virustotal.com/gui/url/3c7635cc109b4730a9bfaae55a8e8420e608cc7187877eb6b8d5ac12305a8a34) (0/92), [https://amh.ac.uk/resources/journals/](https://www.virustotal.com/gui/url/f99dcb13cba2ef3935852b77ca2d23e54137cd42fbad14d6fca32d428dee06c3) (0/96), [https://amh.ac.uk/resources/publishers/](https://www.virustotal.com/gui/url/c96e880ec9177557b9e3f946899616fe7f67ad55b5872a195b313247a8e2e647) (0/87), and [https://amh.ac.uk/members-area/useful-documents/](https://www.virustotal.com/gui/url/e71bccaf524712d0d69bf0bc7a3c645e3b9c50a1356cda1d5b8757d1c68d55ca) (0/83).
* **Conference & Blog Outlets:** [https://amh.ac.uk/conferences-2/](https://www.virustotal.com/gui/url/f393bc8111dbdc185470084a0940aa98f2a59e23d2b0110b68c99fad5efd4475) (0/92), [https://amh.ac.uk/blog/kcl-x-imperial-x-cambridge-medical-humanities-conference-2024-changing-identities-in-healthcare-date-saturday-9th-march-2024-900-1730-gmt/](https://www.virustotal.com/gui/url/d30d5fc6a51bee8fa4c65ce84f65f52fb93fa3073d5a500c44568959b67a0ad4) (0/95), [https://amh.ac.uk/blog/the-health-of-the-land-is-the-health-of-peoples-watch-leonor-zalabata-the-first-indigenous-woman-from-the-arhuaco-people-representing-columbia-as-ambassador-to-the-un/](https://www.virustotal.com/gui/url/14a87cd121caf1a3b1af09cd105e14709aff7136cdf3e5ff714a8e78b223c801) (0/92), [https://amh.ac.uk/events/events-from-our-friends/dementia-a-cultural-history-professor-joanna-bourkes-gresham-lectures-barnards-inn-hall-thursday-11-may-2023-1800-or-online/](https://www.virustotal.com/gui/url/9ec3a52f330515b27d532b8a554251c7e6c2c7a0ef5ea9cdf49220618d923fc6) (0/89), and [https://amh.ac.uk/events/conferences/amh-conference-2022-fevers-frets-and-futures-uncertainties-and-new-ecologies-for-post-covid-healthcare-12-16th-september/](https://www.virustotal.com/gui/url/0b4fbb716f7343420806730ab1707c2ef655353203739c3d5cc0b2d63d53c878) (0/87).
* **Authentication Interface:** [https://amh.ac.uk/membership-login/](https://www.virustotal.com/gui/url/31d41232549a61aec467096afe1ffba96997ddfe2d855e178f375579ca9145e2) (0/88).

### Subdomain Architecture
The subdomains associated with [amh.ac.uk](https://www.virustotal.com/gui/domain/amh.ac.uk) represent standard organizational IT deployment patterns:
* Main Web Services: [www.amh.ac.uk](https://www.virustotal.com/gui/domain/www.amh.ac.uk) and [amh.ac.uk](https://www.virustotal.com/gui/domain/amh.ac.uk)
* Mail Exchange Infrastructure: [mail.amh.ac.uk](https://www.virustotal.com/gui/domain/mail.amh.ac.uk) and [webmail.amh.ac.uk](https://www.virustotal.com/gui/domain/webmail.amh.ac.uk)
* Administrative & Legacy Resources: [ftp.amh.ac.uk](https://www.virustotal.com/gui/domain/ftp.amh.ac.uk) and [old.amh.ac.uk](https://www.virustotal.com/gui/domain/old.amh.ac.uk)

**Conclusion:** The evaluated infrastructure currently presents a clean threat posture. Security teams should focus on routine security hygiene, subdomain governance, and monitoring access to public login portals.

---

## Target (DOMAIN): [amh.ac.uk](https://www.virustotal.com/gui/domain/amh.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://amh.ac.uk/resources/uk-based-university-medical-humanities-provision/](https://www.virustotal.com/gui/url/3c7635cc109b4730a9bfaae55a8e8420e608cc7187877eb6b8d5ac12305a8a34) *(Verdict: 0/92 malicious)*
  - [https://amh.ac.uk/](https://www.virustotal.com/gui/url/7c5c24bf37c7d06c31f13ffbe08b56824c839dbae722021fae389446b0f063ca) *(Verdict: 0/98 malicious)*
  - [https://amh.ac.uk/resources/journals/](https://www.virustotal.com/gui/url/f99dcb13cba2ef3935852b77ca2d23e54137cd42fbad14d6fca32d428dee06c3) *(Verdict: 0/96 malicious)*
  - [https://amh.ac.uk/blog/kcl-x-imperial-x-cambridge-medical-humanities-conference-2024-changing-identities-in-healthcare-date-saturday-9th-march-2024-900-1730-gmt/](https://www.virustotal.com/gui/url/d30d5fc6a51bee8fa4c65ce84f65f52fb93fa3073d5a500c44568959b67a0ad4) *(Verdict: 0/95 malicious)*
  - [https://amh.ac.uk/conferences-2/](https://www.virustotal.com/gui/url/f393bc8111dbdc185470084a0940aa98f2a59e23d2b0110b68c99fad5efd4475) *(Verdict: 0/92 malicious)*
  - [https://amh.ac.uk/blog/the-health-of-the-land-is-the-health-of-peoples-watch-leonor-zalabata-the-first-indigenous-woman-from-the-arhuaco-people-representing-columbia-as-ambassador-to-the-un/](https://www.virustotal.com/gui/url/14a87cd121caf1a3b1af09cd105e14709aff7136cdf3e5ff714a8e78b223c801) *(Verdict: 0/92 malicious)*
  - [https://amh.ac.uk/about](https://www.virustotal.com/gui/url/e2a0cb161a330b0184c291d5030123490ac4237317c2dd3b54e92434ee14dd04) *(Verdict: 0/90 malicious)*
  - [https://amh.ac.uk/events/events-from-our-friends/dementia-a-cultural-history-professor-joanna-bourkes-gresham-lectures-barnards-inn-hall-thursday-11-may-2023-1800-or-online/](https://www.virustotal.com/gui/url/9ec3a52f330515b27d532b8a554251c7e6c2c7a0ef5ea9cdf49220618d923fc6) *(Verdict: 0/89 malicious)*
  - [https://amh.ac.uk/events/conferences/amh-conference-2022-fevers-frets-and-futures-uncertainties-and-new-ecologies-for-post-covid-healthcare-12-16th-september/](https://www.virustotal.com/gui/url/0b4fbb716f7343420806730ab1707c2ef655353203739c3d5cc0b2d63d53c878) *(Verdict: 0/87 malicious)*
  - [https://amh.ac.uk/about-us/council/](https://www.virustotal.com/gui/url/42d2ee20df3e1eaaa1b6bf02daf942a47b59bd9916145b48af8f32f61143c2ba) *(Verdict: 0/93 malicious)*
  - [https://amh.ac.uk/about-us/mission-statement/](https://www.virustotal.com/gui/url/cc52802c75c1a3b6feac406de7f3a4444d4525127bc13bfe6e052ac30d81d79d) *(Verdict: 0/89 malicious)*
  - [https://amh.ac.uk/membership-login/](https://www.virustotal.com/gui/url/31d41232549a61aec467096afe1ffba96997ddfe2d855e178f375579ca9145e2) *(Verdict: 0/88 malicious)*
  - [https://amh.ac.uk/resources/publishers/](https://www.virustotal.com/gui/url/c96e880ec9177557b9e3f946899616fe7f67ad55b5872a195b313247a8e2e647) *(Verdict: 0/87 malicious)*
  - [https://amh.ac.uk/members-area/useful-documents/](https://www.virustotal.com/gui/url/e71bccaf524712d0d69bf0bc7a3c645e3b9c50a1356cda1d5b8757d1c68d55ca) *(Verdict: 0/83 malicious)*
  - [http://amh.ac.uk/](https://www.virustotal.com/gui/url/395e93a84e319ae4d5c4ac02781a16f65dbc690c74a651aa1f2ffdf8cd72dc0b) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [104.19.210.76](https://www.virustotal.com/gui/ip-address/104.19.210.76) *(Date: 2022-02-03)*
  - [69.90.163.10](https://www.virustotal.com/gui/ip-address/69.90.163.10) *(Date: 2019-12-04)*
  - [69.28.199.140](https://www.virustotal.com/gui/ip-address/69.28.199.140) *(Date: 2018-06-26)*
- **Subdomains**:
  - [ftp.amh.ac.uk](https://www.virustotal.com/gui/domain/ftp.amh.ac.uk)
  - [webmail.amh.ac.uk](https://www.virustotal.com/gui/domain/webmail.amh.ac.uk)
  - [old.amh.ac.uk](https://www.virustotal.com/gui/domain/old.amh.ac.uk)
  - [www.amh.ac.uk](https://www.virustotal.com/gui/domain/www.amh.ac.uk)
  - [mail.amh.ac.uk](https://www.virustotal.com/gui/domain/mail.amh.ac.uk)
  - [amh.ac.uk](https://www.virustotal.com/gui/domain/amh.ac.uk)
---
## Target (DOMAIN): [amhh.ac.uk](https://www.virustotal.com/gui/domain/amhh.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---