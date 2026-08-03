# GTI Analysis Report
Generated on: 2026-07-31 13:31:23


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence telemetry associated with the academic domain [royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/royalmarsdenschool.ac.uk). Based on aggregated VirusTotal and Google Threat Intelligence (GTI) data evaluated on July 31, 2026, the overall threat assessment verdict for [royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/royalmarsdenschool.ac.uk) is **UNDETECTED**, with a severity rating of **NONE** (0 out of 91 security vendors flagging the domain as malicious).

A comprehensive audit of the domain's subdomains, historic IP resolutions, and communicating endpoints reveals standard educational IT operations, including single sign-on (SSO) authentication systems, admissions portals, email infrastructure, and content management development environments. No active exploitation, malware staging, or malicious command-and-control (C2) associations were identified across any of the evaluated endpoints.

## II. Threat Actors and Campaigns

Based on the dataset analyzed:
* **Identified Threat Actors**: None.
* **Identified Campaigns**: None.

There is currently no intelligence linking [royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/royalmarsdenschool.ac.uk) or its subdomains to active advanced persistent threat (APT) groups, cybercrime syndicates, or coordinated credential harvesting campaigns. The infrastructure shows consistent benign usage indicators aligned with legitimate academic administration.

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Management (ASM)**: Restrict public access to non-production web environments such as [d8uat1.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8uat1.royalmarsdenschool.ac.uk), [d8uat2.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8uat2.royalmarsdenschool.ac.uk), [d8uat3.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8uat3.royalmarsdenschool.ac.uk), and [d8prelive.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8prelive.royalmarsdenschool.ac.uk) via IP whitelisting or corporate VPN access to mitigate opportunistic scanning.
2. **Authentication Protection**: Ensure Multi-Factor Authentication (MFA) is strictly enforced on identity provider assets such as [shibboleth.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.royalmarsdenschool.ac.uk).
3. **Continuous Monitoring**: Deploy proactive hunting rules to monitor potential typosquatting or brand impersonation attacks targeting institutional portals like [apply.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/apply.royalmarsdenschool.ac.uk).

### YARA Rule Syntax
Below is a proactive threat hunting YARA rule designed to detect suspicious web pages or phishing landing pages attempting to spoof the institution's authentication portals:

```yara
rule Hunt_RoyalMarsdenSchool_Spoofing
{
    meta:
        description = "Detects potential phishing landing pages or unauthorized portals spoofing Royal Marsden School login infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"

    strings:
        $domain = "royalmarsdenschool.ac.uk" ascii wide nocase
        $auth1 = "shibboleth" ascii wide nocase
        $auth2 = "SAMLRequest" ascii wide nocase
        $auth3 = "login" ascii wide nocase

    condition:
        uint16(0) == 0x3C21 or uint16(0) == 0x6874 // Starts with '<!' or 'ht' (HTML)
        and $domain
        and 2 of ($auth1, $auth2, $auth3)
}
```

### Network Blocklist Candidates
* **Malicious IPs**: None identified in current telemetry.
* **Malicious Domains**: None identified in current telemetry.

*(Note: Standard monitoring is recommended for historic IP resolutions, but blocklisting is not recommended at this time as the IP addresses correspond to cloud hosting providers like AWS and Cloudflare).*

## IV. Key Threats Identified

### High / Critical Severity Threats
* **Malicious Files**: 0 files detected.
* **Malicious URLs/Domains**: 0 endpoints flagged.

### Medium / Low Severity Threats
* **Malicious Files**: 0 files detected.

No malicious files, payloads, or exploit scripts were associated with [royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/royalmarsdenschool.ac.uk) during this intelligence cycle.

## V. Undetected/Benign Observations

All communicating infrastructure and subdomains associated with [royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/royalmarsdenschool.ac.uk) were verified as benign or undetected by security vendors:

### 1. Authenticated & Core Services
* **Apex Domain & Web Root**: Both [royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/royalmarsdenschool.ac.uk) and [www.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/www.royalmarsdenschool.ac.uk) return 0/91 malicious vendor verdicts. Evaluated URLs include [http://royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/3b725fb4957287df0eb7b374460ec0982f9316f0df0c439bb2ff8bc2fef32b78) (0/91) and [http://www.royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/6c61006481353655e6867ef6c5c99ebe7c38da868223a719f68a6309e1fb95c5) (0/92).
* **Identity Provider (SSO)**: The subdomain [shibboleth.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.royalmarsdenschool.ac.uk) hosts Shibboleth federated identity middleware. Communicating URLs [https://shibboleth.royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/da25f8c99bd06a821be14fec4a3f7609eb4c2ff2aa443be2726d8cf21b8d2def) (0/98) and [http://shibboleth.royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/b79f2a5b71672c958a21d82c733c1919a47bcae4494bc92ec7e3e5612c23b108) (0/97) were verified clean.
* **Admissions Portal**: The subdomain [apply.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/apply.royalmarsdenschool.ac.uk) along with URLs [https://apply.royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/89fd19cd092405d02d97e3b32e4edf07b8636e52a2b28cf46bc823752b3fbe8c) (0/95) and [http://apply.royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/80e2096180e61cd7b1d4fe3dd155be749f50e65cca74c30890352a72fdb39bed) (0/92) showed clean reputations.
* **Mail Infrastructure**: Subdomains [mail.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/mail.royalmarsdenschool.ac.uk), [pop.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/pop.royalmarsdenschool.ac.uk), and [communications.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/communications.royalmarsdenschool.ac.uk) handle institutional email delivery.

### 2. CMS & Development Environments (Drupal)
The presence of "d8" subdomains indicates a Drupal 8 Content Management System staging environment:
* [d8live.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8live.royalmarsdenschool.ac.uk) (Production environment)
* [d8prelive.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8prelive.royalmarsdenschool.ac.uk) (Pre-production testing environment)
* [d8uat1.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8uat1.royalmarsdenschool.ac.uk) (User Acceptance Testing environment 1)
* [d8uat2.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8uat2.royalmarsdenschool.ac.uk) (User Acceptance Testing environment 2)
* [d8uat3.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8uat3.royalmarsdenschool.ac.uk) (User Acceptance Testing environment 3)

### 3. Historical Hosting Infrastructure
Resolutions over time demonstrate standard migration between Amazon Web Services (AWS) and Cloudflare infrastructure:
* **AWS IP Range**: [54.228.43.215](https://www.virustotal.com/gui/ip-address/54.228.43.215), [108.129.5.93](https://www.virustotal.com/gui/ip-address/108.129.5.93), [108.128.238.137](https://www.virustotal.com/gui/ip-address/108.128.238.137), [34.242.62.110](https://www.virustotal.com/gui/ip-address/34.242.62.110), and [34.242.60.53](https://www.virustotal.com/gui/ip-address/34.242.60.53).
* **Cloudflare IP Range**: [104.25.242.15](https://www.virustotal.com/gui/ip-address/104.25.242.15), [104.25.243.15](https://www.virustotal.com/gui/ip-address/104.25.243.15), [104.25.230.30](https://www.virustotal.com/gui/ip-address/104.25.230.30), and [104.25.231.30](https://www.virustotal.com/gui/ip-address/104.25.231.30).

---

## Target (DOMAIN): [royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/royalmarsdenschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://apply.royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/80e2096180e61cd7b1d4fe3dd155be749f50e65cca74c30890352a72fdb39bed) *(Verdict: 0/92 malicious)*
  - [http://www.royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/6c61006481353655e6867ef6c5c99ebe7c38da868223a719f68a6309e1fb95c5) *(Verdict: 0/92 malicious)*
  - [http://royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/3b725fb4957287df0eb7b374460ec0982f9316f0df0c439bb2ff8bc2fef32b78) *(Verdict: 0/91 malicious)*
  - [https://apply.royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/89fd19cd092405d02d97e3b32e4edf07b8636e52a2b28cf46bc823752b3fbe8c) *(Verdict: 0/95 malicious)*
  - [https://shibboleth.royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/da25f8c99bd06a821be14fec4a3f7609eb4c2ff2aa443be2726d8cf21b8d2def) *(Verdict: 0/98 malicious)*
  - [http://shibboleth.royalmarsdenschool.ac.uk/](https://www.virustotal.com/gui/url/b79f2a5b71672c958a21d82c733c1919a47bcae4494bc92ec7e3e5612c23b108) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [54.228.43.215](https://www.virustotal.com/gui/ip-address/54.228.43.215) *(Date: 2021-08-04)*
  - [108.129.5.93](https://www.virustotal.com/gui/ip-address/108.129.5.93) *(Date: 2019-11-28)*
  - [108.128.238.137](https://www.virustotal.com/gui/ip-address/108.128.238.137) *(Date: 2019-11-28)*
  - [34.242.62.110](https://www.virustotal.com/gui/ip-address/34.242.62.110) *(Date: 2019-06-10)*
  - [34.242.60.53](https://www.virustotal.com/gui/ip-address/34.242.60.53) *(Date: 2019-06-10)*
  - [104.25.242.15](https://www.virustotal.com/gui/ip-address/104.25.242.15) *(Date: 2017-06-04)*
  - [104.25.243.15](https://www.virustotal.com/gui/ip-address/104.25.243.15) *(Date: 2016-12-29)*
  - [104.25.230.30](https://www.virustotal.com/gui/ip-address/104.25.230.30) *(Date: 2015-12-12)*
  - [104.25.231.30](https://www.virustotal.com/gui/ip-address/104.25.231.30) *(Date: 2015-11-25)*
- **Subdomains**:
  - [communications.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/communications.royalmarsdenschool.ac.uk)
  - [mail.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/mail.royalmarsdenschool.ac.uk)
  - [pop.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/pop.royalmarsdenschool.ac.uk)
  - [d8prelive.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8prelive.royalmarsdenschool.ac.uk)
  - [apply.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/apply.royalmarsdenschool.ac.uk)
  - [d8live.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8live.royalmarsdenschool.ac.uk)
  - [d8uat2.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8uat2.royalmarsdenschool.ac.uk)
  - [d8uat3.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8uat3.royalmarsdenschool.ac.uk)
  - [d8uat1.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/d8uat1.royalmarsdenschool.ac.uk)
  - [shibboleth.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.royalmarsdenschool.ac.uk)
  - [www.royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/www.royalmarsdenschool.ac.uk)
  - [royalmarsdenschool.ac.uk](https://www.virustotal.com/gui/domain/royalmarsdenschool.ac.uk)
---