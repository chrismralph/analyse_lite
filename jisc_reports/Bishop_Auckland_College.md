# GTI Analysis Report
Generated on: 2026-07-31 12:51:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Assessment

## I. Executive Summary

This Executive Risk Report provides a comprehensive Threat Intelligence analysis based on VirusTotal/GTI evaluation data for two primary UK academic domain assets: [[bacoll.ac.uk](https://www.virustotal.com/gui/domain/bacoll.ac.uk)] and [[bishopaucklandcollege.ac.uk](https://www.virustotal.com/gui/domain/bishopaucklandcollege.ac.uk)]. Both targets represent official web infrastructure belonging to Bishop Auckland College.

Across all evaluated telemetry, both primary domains returned an overall assessment verdict of **UNDETECTED** with **0/91 security vendors** flagging them as malicious, resulting in an overall technical severity assessment of **NONE**. Analysis of associated URLs, communication telemetry, and subdomains reveals standard legitimate educational web operations, course portals, learning management systems (Moodle), single sign-on (SSO/IDP) endpoints, and administrative infrastructure. 

While zero active malicious files or malicious hosting indicators were identified within the provided data, the external attack surface includes high-value target assets such as identity providers, Active Directory Federation Services (ADFS), Virtual Desktop Infrastructure (VDI), webmail, and core firewall management endpoints. Defensive focus should concentrate on preventative attack surface management, credential protection, and monitoring for potential typo-squaffing/phishing campaigns targeting students and faculty.

---

## II. Threat Actors and Campaigns

Based strictly on the provided dataset, **no Threat Actors or active Cyber Campaigns** have been observed, attributed, or associated with either [[bacoll.ac.uk](https://www.virustotal.com/gui/domain/bacoll.ac.uk)] or [[bishopaucklandcollege.ac.uk](https://www.virustotal.com/gui/domain/bishopaucklandcollege.ac.uk)].

### Analytical Perspective: Threat Landscape for Academic Identity Assets
Although no malicious actor activity is observed, the presence of public-facing authentication and remote-access portals—specifically [[https://bacoll.ac.uk/idp](https://www.virustotal.com/gui/url/6d98601a74177d865e33311943d15fa7d838065e09dec9dac1abca2bbafea8d8)], [[adfs.bacoll.ac.uk](https://www.virustotal.com/gui/domain/adfs.bacoll.ac.uk)], [[webmail.bacoll.ac.uk](https://www.virustotal.com/gui/domain/webmail.bacoll.ac.uk)], and [[vdi.bacoll.ac.uk](https://www.virustotal.com/gui/domain/vdi.bacoll.ac.uk)]—makes the institution a potential target for external adversary groups specializing in:
1. **Credential Harvesting & Phishing Campaigns**: Adversaries cloning IDP/ADFS login templates to compromise staff or student accounts.
2. **Initial Access Brokerage (IAB)**: Exploiting exposed remote desktop (VDI) or webmail services for lateral movement.
3. **Moodle/LMS Exploitation**: Targeting LMS instances such as [[http://moodle.bacoll.ac.uk/](https://www.virustotal.com/gui/url/063bcbfd99fbba8d60319f9267492513e6f6f191be78e27591af382cedcc83c8)] or [[https://moodle.bacoll.ac.uk/](https://www.virustotal.com/gui/url/4930c583a842b62a908243408949293301dc17797758b071e648834bdb59a6a8)] to gain foothold into student records or internal databases.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Restrict & Shield Sensitive Management Subdomains**: Restrict access to administrative endpoints such as [[firewall.bacoll.ac.uk](https://www.virustotal.com/gui/domain/firewall.bacoll.ac.uk)], [[ldap.bacoll.ac.uk](https://www.virustotal.com/gui/domain/ldap.bacoll.ac.uk)], and [[ftp.bacoll.ac.uk](https://www.virustotal.com/gui/domain/ftp.bacoll.ac.uk)] via IP whitelisting or corporate VPN rather than exposing them directly to the public Internet.
2. **Identity Endpoint Hardening**: Ensure strict Multi-Factor Authentication (MFA) and conditional access rules are enforced on [[adfs.bacoll.ac.uk](https://www.virustotal.com/gui/domain/adfs.bacoll.ac.uk)], [[https://bacoll.ac.uk/idp](https://www.virustotal.com/gui/url/6d98601a74177d865e33311943d15fa7d838065e09dec9dac1abca2bbafea8d8)], and [[webmail.bacoll.ac.uk](https://www.virustotal.com/gui/domain/webmail.bacoll.ac.uk)].
3. **Development Environment Segregation**: Verify that [[dev.bacoll.ac.uk](https://www.virustotal.com/gui/domain/dev.bacoll.ac.uk)] and [[v3.bacoll.ac.uk](https://www.virustotal.com/gui/domain/v3.bacoll.ac.uk)] do not contain production database backups or exposed secrets/API keys.

### Network Blocklist Candidates
*Note: Neither domain nor their historical resolved IPs showed malicious vendor flags in this scan. The following IPs represent legitimate institutional hosting infrastructure; they should be monitored for anomalous outbound traffic rather than blindly blocked.*

*   **Primary Academic Infrastructure IPs**:
    *   [[185.194.90.30](https://www.virustotal.com/gui/ip-address/185.194.90.30)] (Shared web host for [[bacoll.ac.uk](https://www.virustotal.com/gui/domain/bacoll.ac.uk)] and [[bishopaucklandcollege.ac.uk](https://www.virustotal.com/gui/domain/bishopaucklandcollege.ac.uk)])
    *   [[20.117.229.242](https://www.virustotal.com/gui/ip-address/20.117.229.242)] (Azure Cloud infrastructure endpoint for [[bacoll.ac.uk](https://www.virustotal.com/gui/domain/bacoll.ac.uk)])
    *   [[212.219.119.219](https://www.virustotal.com/gui/ip-address/212.219.119.219)] (Janet UK / Academic network infrastructure)

### Detection Engineering (YARA Rules)

The following YARA rule is designed to detect localized phishing templates, malicious scripts, or malicious configuration files attempting to impersonate or target the identified academic identity infrastructure.

```yara
rule Suspicious_Academic_Identity_Spoofing
{
    meta:
        description = "Detects potential phishing landing pages or malicious scripts referencing Bishop Auckland College SSO and identity infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI Attack Surface Analysis"

    strings:
        $dom1 = "bacoll.ac.uk" ascii wide nocase
        $dom2 = "bishopaucklandcollege.ac.uk" ascii wide nocase
        
        $path_idp = "/idp" ascii wide nocase
        $path_adfs = "adfs.bacoll.ac.uk" ascii wide nocase
        $path_moodle = "moodle.bacoll.ac.uk" ascii wide nocase
        
        $phish1 = "login" ascii wide nocase
        $phish2 = "password" ascii wide nocase
        $phish3 = "single sign-on" ascii wide nocase

    condition:
        uint16(0) != 0x5A4D and
        any of ($dom*) and
        any of ($path_*) and
        2 of ($phish*)
}
```

---

## IV. Key Threats Identified

The analysis revealed **zero malicious files, binaries, or URLs** associated with the target domain telemetry. Below is the breakdown categorized by threat severity:

### Critical Severity
*   *No threats identified.*

### High Severity
*   *No threats identified.*

### Medium Severity
*   *No threats identified.*

### Low / Informational Severity (Attack Surface Exposures)
While no malicious threats were detected, the public DNS profile discloses sensitive organizational subdomains that increase the exposure surface for potential reconnaissance:
*   **Identity & Authentication Points**:
    *   [[adfs.bacoll.ac.uk](https://www.virustotal.com/gui/domain/adfs.bacoll.ac.uk)]
    *   [[ldap.bacoll.ac.uk](https://www.virustotal.com/gui/domain/ldap.bacoll.ac.uk)]
    *   [[msoid.bacoll.ac.uk](https://www.virustotal.com/gui/domain/msoid.bacoll.ac.uk)]
*   **Remote Access & Administration Systems**:
    *   [[firewall.bacoll.ac.uk](https://www.virustotal.com/gui/domain/firewall.bacoll.ac.uk)]
    *   [[vdi.bacoll.ac.uk](https://www.virustotal.com/gui/domain/vdi.bacoll.ac.uk)]
    *   [[webmail.bacoll.ac.uk](https://www.virustotal.com/gui/domain/webmail.bacoll.ac.uk)]
    *   [[ftp.bacoll.ac.uk](https://www.virustotal.com/gui/domain/ftp.bacoll.ac.uk)]
*   **Operational & Collaboration Subdomains**:
    *   [[etrackr.bacoll.ac.uk](https://www.virustotal.com/gui/domain/etrackr.bacoll.ac.uk)]
    *   [[dg.bacoll.ac.uk](https://www.virustotal.com/gui/domain/dg.bacoll.ac.uk)]
    *   [[sip.bacoll.ac.uk](https://www.virustotal.com/gui/domain/sip.bacoll.ac.uk)]
    *   [[lyncdiscover.bacoll.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.bacoll.ac.uk)]
    *   [[proengage.bacoll.ac.uk](https://www.virustotal.com/gui/domain/proengage.bacoll.ac.uk)]
    *   [[portal.bacoll.ac.uk](https://www.virustotal.com/gui/domain/portal.bacoll.ac.uk)]
    *   [[dev.bacoll.ac.uk](https://www.virustotal.com/gui/domain/dev.bacoll.ac.uk)]
    *   [[v3.bacoll.ac.uk](https://www.virustotal.com/gui/domain/v3.bacoll.ac.uk)]

---

## V. Undetected/Benign Observations

All analyzed URLs and hosting records reflect legitimate institutional operations and demonstrate a clean security posture across vendor engines.

### Primary Academic Domains
*   [[bacoll.ac.uk](https://www.virustotal.com/gui/domain/bacoll.ac.uk)]: **0/91 Malicious Detections**. Fully undetected, serving as the main college portal domain.
*   [[bishopaucklandcollege.ac.uk](https://www.virustotal.com/gui/domain/bishopaucklandcollege.ac.uk)]: **0/91 Malicious Detections**. Undetected main domain alias, with secondary subdomain [[www.bishopaucklandcollege.ac.uk](https://www.virustotal.com/gui/domain/www.bishopaucklandcollege.ac.uk)].

### Analyzed Associated Web Links (All Undetected)
The following institutional web resources were evaluated with 0 vendor detections:
*   **Institutional Homepages & General Information**:
    *   [[http://bacoll.ac.uk/](https://www.virustotal.com/gui/url/394e96fb420a7579c6bab046b82926c90e8ba3e370056fa3bdd1dca498b71483)] *(0/92)*
    *   [[https://bacoll.ac.uk/](https://www.virustotal.com/gui/url/44815698ffca282283e5d6221e7153dac16767f85c3026cfbfa44bed1da4a3eb)] *(0/92)*
    *   [[http://www.bacoll.ac.uk/](https://www.virustotal.com/gui/url/df1ac8e979e72ef9826ff87164d55d09fd15d05fcec5399df03df6ecf33b857d)] *(0/92)*
*   **Identity & Authentication Endpoint**:
    *   [[https://bacoll.ac.uk/idp](https://www.virustotal.com/gui/url/6d98601a74177d865e33311943d15fa7d838065e09dec9dac1abca2bbafea8d8)] *(0/93)* - Identity Provider service interface.
*   **Learning Management Systems (Moodle)**:
    *   [[http://moodle.bacoll.ac.uk/](https://www.virustotal.com/gui/url/063bcbfd99fbba8d60319f9267492513e6f6f191be78e27591af382cedcc83c8)] *(0/97)*
    *   [[https://moodle.bacoll.ac.uk/](https://www.virustotal.com/gui/url/4930c583a842b62a908243408949293301dc17797758b071e648834bdb59a6a8)] *(0/96)*
*   **Course & Administrative Portals**:
    *   [[https://bacoll.ac.uk/Data-Protection](https://www.virustotal.com/gui/url/5efad180795a4002a3434c3e68fbf7bae0761535451a227aa67899a6f37276e8)] *(0/97)*
    *   [[https://bacoll.ac.uk/students/student-support/student-finance](https://www.virustotal.com/gui/url/3c9de56cf90c339b30e5a301f6e9a7312b726cb86f5b30c963ed8b27154308a9)] *(0/97)*
    *   [[https://bacoll.ac.uk/apprenticeship/junior-technical-consultant-degree-apprenticeship/](https://www.virustotal.com/gui/url/c83534dbb559ef5d73a5e54e98bda0c7b3d5f69cc395840c87520794bdc23770)] *(0/97)*
    *   [[https://bacoll.ac.uk/Safeguarding](https://www.virustotal.com/gui/url/16c2676f5803a60fcf3e5124539c5958ab4d0522fb4856c14fa5df8fade81194)] *(0/96)*
    *   [[https://bacoll.ac.uk/Courses/BACF4612-25A](https://www.virustotal.com/gui/url/8fbc31471aad08d89c831d7faad6d20ac0ee939f781cd7f209331b3150ec2b25)] *(0/96)*
    *   [[https://bacoll.ac.uk/howtoapply](https://www.virustotal.com/gui/url/392de00083658670011695ae2eccd94edf6f44ef049b640d504079249d580ab7)] *(0/95)*
    *   [[https://bacoll.ac.uk/Auckland-Academy](https://www.virustotal.com/gui/url/e05bb658309fde8589183068a32dac30b7353aea28b5b5eac3a09eb6e2c60517)] *(0/95)*
    *   [[https://bacoll.ac.uk/Courses/BACP4653-23A](https://www.virustotal.com/gui/url/bc5764e3f44aed5e51a6f78f4f7bca517a00133c2546dafbc03b22c5a7501405)] *(0/95)*
*   **Media & Image Assets**:
    *   [[https://bacoll.ac.uk/images/email/campaigns/CAREER_Rainbow_600x123.png](https://www.virustotal.com/gui/url/b6316e806c18e7b9edd0dddff383b9342f46f6daf39765d2f6286ff1202f5dda)] *(0/90)*

### Infrastructure Resolution Mapping
*   **IP Address [[185.194.90.30](https://www.virustotal.com/gui/ip-address/185.194.90.30)]**: Host resolved by [[bacoll.ac.uk](https://www.virustotal.com/gui/domain/bacoll.ac.uk)] (March 2025) and [[bishopaucklandcollege.ac.uk](https://www.virustotal.com/gui/domain/bishopaucklandcollege.ac.uk)] (April 2025).
*   **IP Address [[20.117.229.242](https://www.virustotal.com/gui/ip-address/20.117.229.242)]**: Microsoft Azure hosting address resolved by [[bacoll.ac.uk](https://www.virustotal.com/gui/domain/bacoll.ac.uk)] in May 2024.
*   **IP Address [[212.219.119.219](https://www.virustotal.com/gui/ip-address/212.219.119.219)]**: Historical resolution endpoint associated with both domains on the UK academic network (Janet/JISC).

---

## Target (DOMAIN): [bacoll.ac.uk](https://www.virustotal.com/gui/domain/bacoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bacoll.ac.uk/](https://www.virustotal.com/gui/url/394e96fb420a7579c6bab046b82926c90e8ba3e370056fa3bdd1dca498b71483) *(Verdict: 0/92 malicious)*
  - [https://bacoll.ac.uk/idp](https://www.virustotal.com/gui/url/6d98601a74177d865e33311943d15fa7d838065e09dec9dac1abca2bbafea8d8) *(Verdict: 0/93 malicious)*
  - [http://www.bacoll.ac.uk/](https://www.virustotal.com/gui/url/df1ac8e979e72ef9826ff87164d55d09fd15d05fcec5399df03df6ecf33b857d) *(Verdict: 0/92 malicious)*
  - [https://bacoll.ac.uk/](https://www.virustotal.com/gui/url/44815698ffca282283e5d6221e7153dac16767f85c3026cfbfa44bed1da4a3eb) *(Verdict: 0/92 malicious)*
  - [https://bacoll.ac.uk/Data-Protection](https://www.virustotal.com/gui/url/5efad180795a4002a3434c3e68fbf7bae0761535451a227aa67899a6f37276e8) *(Verdict: 0/97 malicious)*
  - [https://bacoll.ac.uk/students/student-support/student-finance](https://www.virustotal.com/gui/url/3c9de56cf90c339b30e5a301f6e9a7312b726cb86f5b30c963ed8b27154308a9) *(Verdict: 0/97 malicious)*
  - [http://moodle.bacoll.ac.uk/](https://www.virustotal.com/gui/url/063bcbfd99fbba8d60319f9267492513e6f6f191be78e27591af382cedcc83c8) *(Verdict: 0/97 malicious)*
  - [https://bacoll.ac.uk/apprenticeship/junior-technical-consultant-degree-apprenticeship/](https://www.virustotal.com/gui/url/c83534dbb559ef5d73a5e54e98bda0c7b3d5f69cc395840c87520794bdc23770) *(Verdict: 0/97 malicious)*
  - [https://bacoll.ac.uk/Safeguarding](https://www.virustotal.com/gui/url/16c2676f5803a60fcf3e5124539c5958ab4d0522fb4856c14fa5df8fade81194) *(Verdict: 0/96 malicious)*
  - [https://moodle.bacoll.ac.uk/](https://www.virustotal.com/gui/url/4930c583a842b62a908243408949293301dc17797758b071e648834bdb59a6a8) *(Verdict: 0/96 malicious)*
  - [https://bacoll.ac.uk/Courses/BACF4612-25A](https://www.virustotal.com/gui/url/8fbc31471aad08d89c831d7faad6d20ac0ee939f781cd7f209331b3150ec2b25) *(Verdict: 0/96 malicious)*
  - [https://bacoll.ac.uk/howtoapply](https://www.virustotal.com/gui/url/392de00083658670011695ae2eccd94edf6f44ef049b640d504079249d580ab7) *(Verdict: 0/95 malicious)*
  - [https://bacoll.ac.uk/Auckland-Academy](https://www.virustotal.com/gui/url/e05bb658309fde8589183068a32dac30b7353aea28b5b5eac3a09eb6e2c60517) *(Verdict: 0/95 malicious)*
  - [https://bacoll.ac.uk/Courses/BACP4653-23A](https://www.virustotal.com/gui/url/bc5764e3f44aed5e51a6f78f4f7bca517a00133c2546dafbc03b22c5a7501405) *(Verdict: 0/95 malicious)*
  - [https://bacoll.ac.uk/images/email/campaigns/CAREER_Rainbow_600x123.png](https://www.virustotal.com/gui/url/b6316e806c18e7b9edd0dddff383b9342f46f6daf39765d2f6286ff1202f5dda) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.194.90.30](https://www.virustotal.com/gui/ip-address/185.194.90.30) *(Date: 2025-03-10)*
  - [20.117.229.242](https://www.virustotal.com/gui/ip-address/20.117.229.242) *(Date: 2024-05-27)*
  - [212.219.119.219](https://www.virustotal.com/gui/ip-address/212.219.119.219) *(Date: 2019-11-07)*
- **Subdomains**:
  - [etrackr.bacoll.ac.uk](https://www.virustotal.com/gui/domain/etrackr.bacoll.ac.uk)
  - [dg.bacoll.ac.uk](https://www.virustotal.com/gui/domain/dg.bacoll.ac.uk)
  - [ldap.bacoll.ac.uk](https://www.virustotal.com/gui/domain/ldap.bacoll.ac.uk)
  - [sip.bacoll.ac.uk](https://www.virustotal.com/gui/domain/sip.bacoll.ac.uk)
  - [msoid.bacoll.ac.uk](https://www.virustotal.com/gui/domain/msoid.bacoll.ac.uk)
  - [firewall.bacoll.ac.uk](https://www.virustotal.com/gui/domain/firewall.bacoll.ac.uk)
  - [lyncdiscover.bacoll.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.bacoll.ac.uk)
  - [ftp.bacoll.ac.uk](https://www.virustotal.com/gui/domain/ftp.bacoll.ac.uk)
  - [proengage.bacoll.ac.uk](https://www.virustotal.com/gui/domain/proengage.bacoll.ac.uk)
  - [portal.bacoll.ac.uk](https://www.virustotal.com/gui/domain/portal.bacoll.ac.uk)
  - [adfs.bacoll.ac.uk](https://www.virustotal.com/gui/domain/adfs.bacoll.ac.uk)
  - [dev.bacoll.ac.uk](https://www.virustotal.com/gui/domain/dev.bacoll.ac.uk)
  - [v3.bacoll.ac.uk](https://www.virustotal.com/gui/domain/v3.bacoll.ac.uk)
  - [vdi.bacoll.ac.uk](https://www.virustotal.com/gui/domain/vdi.bacoll.ac.uk)
  - [webmail.bacoll.ac.uk](https://www.virustotal.com/gui/domain/webmail.bacoll.ac.uk)
---
## Target (DOMAIN): [bishopaucklandcollege.ac.uk](https://www.virustotal.com/gui/domain/bishopaucklandcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.194.90.30](https://www.virustotal.com/gui/ip-address/185.194.90.30) *(Date: 2025-04-03)*
  - [212.219.119.219](https://www.virustotal.com/gui/ip-address/212.219.119.219) *(Date: 2019-09-13)*
- **Subdomains**:
  - [www.bishopaucklandcollege.ac.uk](https://www.virustotal.com/gui/domain/www.bishopaucklandcollege.ac.uk)
---