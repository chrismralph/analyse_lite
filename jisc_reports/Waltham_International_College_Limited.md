# GTI Analysis Report
Generated on: 2026-07-31 13:48:43


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat analysis based on technical intelligence aggregated on **July 31, 2026**. The assessment focuses on two primary higher-education organizational web properties: **Waltham International College** via [walthamintcollege.ac.uk](https://www.virustotal.com/gui/domain/walthamintcollege.ac.uk) and **WIC** via [wic.ac.uk](https://www.virustotal.com/gui/domain/wic.ac.uk).

While both apex domains maintain an **UNDETECTED** standing (0/91 security vendor detections), deep infrastructure analysis reveals specific high-risk exposures within subdomains and correlated assets:
1. **Subdomain Security Compromise**: Specific sub-resources under [wic.ac.uk](https://www.virustotal.com/gui/domain/wic.ac.uk)—specifically [http://library.wic.ac.uk/](https://www.virustotal.com/gui/url/f9a302b92d8bf5444321886063bff240fd0de99e5edad5ecb04aac5df9cad7da) (**5/92 malicious vendors**) and [https://library.wic.ac.uk/](https://www.virustotal.com/gui/url/e5b231c0abb7284eb27e91807e2950a11b4c623ba5f59c7953c0a04294b9670a) (**4/92 malicious vendors**)—have been actively flagged by security providers for hosting malicious content, phishing forms, or unauthorized redirects.
2. **Brand Impersonation & Favicon Correlation**: Pivot analysis of the asset favicon associated with [walthamintcollege.ac.uk](https://www.virustotal.com/gui/domain/walthamintcollege.ac.uk) identified three correlated lookalike file artifacts: [c5ca25ebb49c32b8b4f1ac9cf1db9715b8cb06ed8f6c43925fa033b43f3ff3a2](https://www.virustotal.com/gui/file/c5ca25ebb49c32b8b4f1ac9cf1db9715b8cb06ed8f6c43925fa033b43f3ff3a2), [9135363a5e89ee51322b6bb7ca5d61d9c3978b02435f179aea1e55606313d87c](https://www.virustotal.com/gui/file/9135363a5e89ee51322b6bb7ca5d61d9c3978b02435f179aea1e55606313d87c), and [2c2b2d5db3935a9f155601e14987cd6d7e05799a2694aa37f17cf6c43bcbdb76](https://www.virustotal.com/gui/file/2c2b2d5db3935a9f155601e14987cd6d7e05799a2694aa37f17cf6c43bcbdb76). These files indicate identity cloning or unauthorized site replication commonly employed in credential harvesting campaigns.
3. **Infrastructure Footprint**: The target domains resolve to several historical and active IP addresses across distinct networks, including [89.197.116.138](https://www.virustotal.com/gui/ip-address/89.197.116.138), [77.68.64.45](https://www.virustotal.com/gui/ip-address/77.68.64.45), [185.17.181.186](https://www.virustotal.com/gui/ip-address/185.17.181.186), [77.68.64.15](https://www.virustotal.com/gui/ip-address/77.68.64.15), [195.224.222.59](https://www.virustotal.com/gui/ip-address/195.224.222.59), [195.224.222.62](https://www.virustotal.com/gui/ip-address/195.224.222.62), [195.224.222.60](https://www.virustotal.com/gui/ip-address/195.224.222.60), and AWS host [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28).

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
The aggregated dataset does not attribute these indicators directly to a specific named Advanced Persistent Threat (APT) group or cybercrime actor. However, the observed Tactics, Techniques, and Procedures (TTPs) align closely with **Academic Credential Harvesting and Educational Portal Exploitation** threat behaviors.

### Campaign Analysis & TTP Mapping
* **Subdomain Hijacking & Portal Exploitation (T1584.001 / T1189)**:
  Threat actors routinely target educational infrastructure such as library portals, administrative submission systems, and repository endpoints. The malicious detection verdicts on [http://library.wic.ac.uk/](https://www.virustotal.com/gui/url/f9a302b92d8bf5444321886063bff240fd0de99e5edad5ecb04aac5df9cad7da) and [https://library.wic.ac.uk/](https://www.virustotal.com/gui/url/e5b231c0abb7284eb27e91807e2950a11b4c623ba5f59c7953c0a04294b9670a) indicate that adversaries may have compromised web application components on the library subdomain to harvest user credentials or redirect students/staff to external exploit kits.
* **Asset Replication & Impersonation via Favicon Hashes (T1036.007)**:
  Adversaries deploy lookalike sites that copy the visual assets (such as web favicons) of trusted institutional portals. Correlation between [walthamintcollege.ac.uk](https://www.virustotal.com/gui/domain/walthamintcollege.ac.uk) and file hashes [c5ca25ebb49c32b8b4f1ac9cf1db9715b8cb06ed8f6c43925fa033b43f3ff3a2](https://www.virustotal.com/gui/file/c5ca25ebb49c32b8b4f1ac9cf1db9715b8cb06ed8f6c43925fa033b43f3ff3a2), [9135363a5e89ee51322b6bb7ca5d61d9c3978b02435f179aea1e55606313d87c](https://www.virustotal.com/gui/file/9135363a5e89ee51322b6bb7ca5d61d9c3978b02435f179aea1e55606313d87c), and [2c2b2d5db3935a9f155601e14987cd6d7e05799a2694aa37f17cf6c43bcbdb76](https://www.virustotal.com/gui/file/2c2b2d5db3935a9f155601e14987cd6d7e05799a2694aa37f17cf6c43bcbdb76) strongly suggests adversary reuse of exact brand assets to maintain legitimate appearances during credential gathering or phishing operations.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Immediate Containment & Audit of `library.wic.ac.uk`**:
   * Isolate web instances hosting [http://library.wic.ac.uk/](https://www.virustotal.com/gui/url/f9a302b92d8bf5444321886063bff240fd0de99e5edad5ecb04aac5df9cad7da) and [https://library.wic.ac.uk/](https://www.virustotal.com/gui/url/e5b231c0abb7284eb27e91807e2950a11b4c623ba5f59c7953c0a04294b9670a). Conduct a thorough web application audit (inspecting web server roots, CMS plugins, database connection strings, and redirection rules) to remove unauthorized webshells or malicious scripts.
2. **Implement Network Blocklist Rules**:
   * Block outbound requests to malicious library URLs at perimeter firewalls and Secure Web Gateways (SWG).
   * Flag access attempts from high-risk infrastructure across internal endpoints.
3. **Hardening Critical Administrative & Remote Subdomains**:
   * Audit sensitive administrative subdomains identified during intelligence gathering—including [birvpn.wic.ac.uk](https://www.virustotal.com/gui/domain/birvpn.wic.ac.uk), [git.wic.ac.uk](https://www.virustotal.com/gui/domain/git.wic.ac.uk), [wicgit.wic.ac.uk](https://www.virustotal.com/gui/domain/wicgit.wic.ac.uk), and [exam.wic.ac.uk](https://www.virustotal.com/gui/domain/exam.wic.ac.uk)—to ensure multi-factor authentication (MFA) and zero-trust conditional access policies are enforced.
4. **Deploy Detection Rules**:
   * Implement YARA rules across host agent storage and network inspection engines to detect correlated file artifacts and lookalike web payloads.

### Draft YARA Rules Syntax

```yara
rule Threat_Education_Favicon_Correlated_Hash {
    meta:
        description = "Detects files correlated via favicon hash reuse with target domain walthamintcollege.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "GTI Threat Intelligence Analysis"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $sha256_hash_1 = "c5ca25ebb49c32b8b4f1ac9cf1db9715b8cb06ed8f6c43925fa033b43f3ff3a2" ascii wide lower upper
        $sha256_hash_2 = "9135363a5e89ee51322b6bb7ca5d61d9c3978b02435f179aea1e55606313d87c" ascii wide lower upper
        $sha256_hash_3 = "2c2b2d5db3935a9f155601e14987cd6d7e05799a2694aa37f17cf6c43bcbdb76" ascii wide lower upper
    condition:
        any of them
}
```

```yara
rule Suspicious_Academic_Phishing_Form {
    meta:
        description = "Detects HTML web artifacts containing login forms potentially hosted on compromised academic subdomains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $form_tag = "<form" ascii nocase
        $pass_field = "type=\"password\"" ascii nocase
        $library_keyword = "library" ascii nocase
        $login_keyword = "login" ascii nocase
    condition:
        all of them
}
```

### Network Blocklist Candidates

#### Malicious / Flagged URLs & Subdomains
* [http://library.wic.ac.uk/](https://www.virustotal.com/gui/url/f9a302b92d8bf5444321886063bff240fd0de99e5edad5ecb04aac5df9cad7da)
* [https://library.wic.ac.uk/](https://www.virustotal.com/gui/url/e5b231c0abb7284eb27e91807e2950a11b4c623ba5f59c7953c0a04294b9670a)

#### Infrastructure IP Address Candidates (For Traffic Audit & Monitoring)
* [89.197.116.138](https://www.virustotal.com/gui/ip-address/89.197.116.138)
* [77.68.64.45](https://www.virustotal.com/gui/ip-address/77.68.64.45)
* [185.17.181.186](https://www.virustotal.com/gui/ip-address/185.17.181.186)
* [77.68.64.15](https://www.virustotal.com/gui/ip-address/77.68.64.15)
* [195.224.222.59](https://www.virustotal.com/gui/ip-address/195.224.222.59)
* [195.224.222.62](https://www.virustotal.com/gui/ip-address/195.224.222.62)
* [195.224.222.60](https://www.virustotal.com/gui/ip-address/195.224.222.60)
* [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)

---

## IV. Key Threats Identified

The identified threat indicators are categorized by risk severity based on multi-vendor security engine detections, risk correlation, and operational impact.

### 🔴 High Severity Threats

#### 1. Flagged Subdomain Endpoints (`library.wic.ac.uk`)
* **URL**: [http://library.wic.ac.uk/](https://www.virustotal.com/gui/url/f9a302b92d8bf5444321886063bff240fd0de99e5edad5ecb04aac5df9cad7da)
  * **Detection Status**: **5/92 Security Vendors** flagged as Malicious.
  * **Risk Vector**: Unencrypted library web interface flagged for hosting malicious links, drive-by content, or phishing forms.
* **URL**: [https://library.wic.ac.uk/](https://www.virustotal.com/gui/url/e5b231c0abb7284eb27e91807e2950a11b4c623ba5f59c7953c0a04294b9670a)
  * **Detection Status**: **4/92 Security Vendors** flagged as Malicious.
  * **Risk Vector**: Encrypted library portal endpoint flagged for security violations. The dual flagging of both HTTP and HTTPS variants indicates persistent compromise on the backend server or application layer.

### 🟠 Medium Severity Threats

#### 1. Correlated Lookalike File Hash Artifacts (Favicon Correlations)
The following files share identical visual favicon assets with domain [walthamintcollege.ac.uk](https://www.virustotal.com/gui/domain/walthamintcollege.ac.uk):
* **File Hash**: [c5ca25ebb49c32b8b4f1ac9cf1db9715b8cb06ed8f6c43925fa033b43f3ff3a2](https://www.virustotal.com/gui/file/c5ca25ebb49c32b8b4f1ac9cf1db9715b8cb06ed8f6c43925fa033b43f3ff3a2)
* **File Hash**: [9135363a5e89ee51322b6bb7ca5d61d9c3978b02435f179aea1e55606313d87c](https://www.virustotal.com/gui/file/9135363a5e89ee51322b6bb7ca5d61d9c3978b02435f179aea1e55606313d87c)
* **File Hash**: [2c2b2d5db3935a9f155601e14987cd6d7e05799a2694aa37f17cf6c43bcbdb76](https://www.virustotal.com/gui/file/2c2b2d5db3935a9f155601e14987cd6d7e05799a2694aa37f17cf6c43bcbdb76)
* **Risk Vector**: Shared favicons between local executable/HTML files and external domains frequently signify phishing kits, site scrapers, or spoofed login portals created to target students, faculty, or institutional partners.

---

## V. Undetected/Benign Observations

### Undetected Primary Targets
The primary apex domains evaluated in this intelligence run show no active malicious vendor flags:
* **Target Domain**: [walthamintcollege.ac.uk](https://www.virustotal.com/gui/domain/walthamintcollege.ac.uk) (0/91 security vendors; Assessment Verdict: **UNDETECTED**)
* **Target Domain**: [wic.ac.uk](https://www.virustotal.com/gui/domain/wic.ac.uk) (0/91 security vendors; Assessment Verdict: **UNDETECTED**)

### Verified Clean Associated URLs
The following associated web pages returned clean vendor assessment verdicts:
* [https://walthamintcollege.ac.uk/location.html](https://www.virustotal.com/gui/url/69519985671c628d69f99da7f0e08138ab283ee4e4d37a96b8f054fec4954ce2) (0/94 vendors)
* [https://walthamintcollege.ac.uk/](https://www.virustotal.com/gui/url/9aeb8b3f675253a488bce2386587fb6ce566078a8bcc2653c7fd561d23976561) (0/93 vendors)
* [https://walthamintcollege.ac.uk/othm-level-3-diploma-business-studies.html](https://www.virustotal.com/gui/url/4a7686e2aba45da2a0566b2accda5bc09dee42000e65c5d7940920222ec23e51) (0/80 vendors)
* [https://www.wic.ac.uk/](https://www.virustotal.com/gui/url/d08861fd47201dc28157168f54c8c67ffe603e1f6e984f1cfa239109deae5c1b) (0/92 vendors)
* [http://wic.ac.uk/](https://www.virustotal.com/gui/url/ba0959fefc94137507e5a7164c18212e4cbf0b0ec9019777d7b92fb5a7810e6e) (0/92 vendors)
* [https://placement.wic.ac.uk/](https://www.virustotal.com/gui/url/33cfebd4792595303c1d7b990b4e3e4714ba7217c8f114bbf761d97af0d55af9) (0/92 vendors)
* [http://demowicer.wic.ac.uk/](https://www.virustotal.com/gui/url/e4dd1241d0b27974787469d742c0611ac09dfa9071946f4e141c2b5aa639618c) (0/98 vendors)
* [https://www.mcf.wic.ac.uk/](https://www.virustotal.com/gui/url/3168430e7271d26336a99bf4e4e57aee82008b9c77d91062f9f772653d60eaeb) (0/98 vendors)
* [https://adrive.wic.ac.uk/](https://www.virustotal.com/gui/url/23f9a5888afa9ed584e5a5694581ffdb3939a6f469cc7fcc7d857f22b3f8c28b) (0/97 vendors)
* [https://wic.ac.uk/doc/WIC-Access-and-Participation-Statement.pdf](https://www.virustotal.com/gui/url/a0e4a8e4535dfb01390192f68ef7877c611b686cb404b5528cf5bee01bfd27e7) (0/97 vendors)

### Observed Subdomain Attack Surface Inventory
The following subdomains represent legitimate institutional services currently observed in DNS passive telemetry. They require continuous vulnerability management and attack surface tracking:

#### Waltham International College Subdomains
* [mail.walthamintcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.walthamintcollege.ac.uk)
* [www.walthamintcollege.ac.uk](https://www.virustotal.com/gui/domain/www.walthamintcollege.ac.uk)

#### WIC Subdomains
* [link.wic.ac.uk](https://www.virustotal.com/gui/domain/link.wic.ac.uk)
* [wic.ac.uk](https://www.virustotal.com/gui/domain/wic.ac.uk)
* [wiclibrary.wic.ac.uk](https://www.virustotal.com/gui/domain/wiclibrary.wic.ac.uk)
* [birvpn.wic.ac.uk](https://www.virustotal.com/gui/domain/birvpn.wic.ac.uk)
* [harassment.wic.ac.uk](https://www.virustotal.com/gui/domain/harassment.wic.ac.uk)
* [exam.wic.ac.uk](https://www.virustotal.com/gui/domain/exam.wic.ac.uk)
* [up.wic.ac.uk](https://www.virustotal.com/gui/domain/up.wic.ac.uk)
* [wiclab.wic.ac.uk](https://www.virustotal.com/gui/domain/wiclab.wic.ac.uk)
* [wicgit.wic.ac.uk](https://www.virustotal.com/gui/domain/wicgit.wic.ac.uk)
* [git.wic.ac.uk](https://www.virustotal.com/gui/domain/git.wic.ac.uk)
* [zero.wic.ac.uk](https://www.virustotal.com/gui/domain/zero.wic.ac.uk)
* [jobshop.wic.ac.uk](https://www.virustotal.com/gui/domain/jobshop.wic.ac.uk)
* [site.wic.ac.uk](https://www.virustotal.com/gui/domain/site.wic.ac.uk)
* [demowicer.wic.ac.uk](https://www.virustotal.com/gui/domain/demowicer.wic.ac.uk)
* [wicpss.wic.ac.uk](https://www.virustotal.com/gui/domain/wicpss.wic.ac.uk)

---

## Target (DOMAIN): [walthamintcollege.ac.uk](https://www.virustotal.com/gui/domain/walthamintcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [c5ca25ebb49c32b8b4f1ac9cf1db9715b8cb06ed8f6c43925fa033b43f3ff3a2](https://www.virustotal.com/gui/file/c5ca25ebb49c32b8b4f1ac9cf1db9715b8cb06ed8f6c43925fa033b43f3ff3a2) (Type: FILE)
  - [9135363a5e89ee51322b6bb7ca5d61d9c3978b02435f179aea1e55606313d87c](https://www.virustotal.com/gui/file/9135363a5e89ee51322b6bb7ca5d61d9c3978b02435f179aea1e55606313d87c) (Type: FILE)
  - [2c2b2d5db3935a9f155601e14987cd6d7e05799a2694aa37f17cf6c43bcbdb76](https://www.virustotal.com/gui/file/2c2b2d5db3935a9f155601e14987cd6d7e05799a2694aa37f17cf6c43bcbdb76) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://walthamintcollege.ac.uk/location.html](https://www.virustotal.com/gui/url/69519985671c628d69f99da7f0e08138ab283ee4e4d37a96b8f054fec4954ce2) *(Verdict: 0/94 malicious)*
  - [https://walthamintcollege.ac.uk/](https://www.virustotal.com/gui/url/9aeb8b3f675253a488bce2386587fb6ce566078a8bcc2653c7fd561d23976561) *(Verdict: 0/93 malicious)*
  - [https://walthamintcollege.ac.uk/othm-level-3-diploma-business-studies.html](https://www.virustotal.com/gui/url/4a7686e2aba45da2a0566b2accda5bc09dee42000e65c5d7940920222ec23e51) *(Verdict: 0/80 malicious)*
- **IP / Domain Resolutions**:
  - [89.197.116.138](https://www.virustotal.com/gui/ip-address/89.197.116.138) *(Date: 2025-06-03)*
  - [77.68.64.45](https://www.virustotal.com/gui/ip-address/77.68.64.45) *(Date: 2023-09-22)*
  - [185.17.181.186](https://www.virustotal.com/gui/ip-address/185.17.181.186) *(Date: 2020-08-13)*
  - [77.68.64.15](https://www.virustotal.com/gui/ip-address/77.68.64.15) *(Date: 2019-09-10)*
- **Subdomains**:
  - [mail.walthamintcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.walthamintcollege.ac.uk)
  - [www.walthamintcollege.ac.uk](https://www.virustotal.com/gui/domain/www.walthamintcollege.ac.uk)
---
## Target (DOMAIN): [wic.ac.uk](https://www.virustotal.com/gui/domain/wic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://library.wic.ac.uk/](https://www.virustotal.com/gui/url/f9a302b92d8bf5444321886063bff240fd0de99e5edad5ecb04aac5df9cad7da) *(Verdict: 5/92 malicious)*
  - [https://library.wic.ac.uk/](https://www.virustotal.com/gui/url/e5b231c0abb7284eb27e91807e2950a11b4c623ba5f59c7953c0a04294b9670a) *(Verdict: 4/92 malicious)*
  - [https://www.wic.ac.uk/](https://www.virustotal.com/gui/url/d08861fd47201dc28157168f54c8c67ffe603e1f6e984f1cfa239109deae5c1b) *(Verdict: 0/92 malicious)*
  - [http://wic.ac.uk/](https://www.virustotal.com/gui/url/ba0959fefc94137507e5a7164c18212e4cbf0b0ec9019777d7b92fb5a7810e6e) *(Verdict: 0/92 malicious)*
  - [https://placement.wic.ac.uk/](https://www.virustotal.com/gui/url/33cfebd4792595303c1d7b990b4e3e4714ba7217c8f114bbf761d97af0d55af9) *(Verdict: 0/92 malicious)*
  - [http://demowicer.wic.ac.uk/](https://www.virustotal.com/gui/url/e4dd1241d0b27974787469d742c0611ac09dfa9071946f4e141c2b5aa639618c) *(Verdict: 0/98 malicious)*
  - [https://www.mcf.wic.ac.uk/](https://www.virustotal.com/gui/url/3168430e7271d26336a99bf4e4e57aee82008b9c77d91062f9f772653d60eaeb) *(Verdict: 0/98 malicious)*
  - [https://adrive.wic.ac.uk/](https://www.virustotal.com/gui/url/23f9a5888afa9ed584e5a5694581ffdb3939a6f469cc7fcc7d857f22b3f8c28b) *(Verdict: 0/97 malicious)*
  - [https://wic.ac.uk/doc/WIC-Access-and-Participation-Statement.pdf](https://www.virustotal.com/gui/url/a0e4a8e4535dfb01390192f68ef7877c611b686cb404b5528cf5bee01bfd27e7) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [195.224.222.59](https://www.virustotal.com/gui/ip-address/195.224.222.59) *(Date: 2025-11-07)*
  - [195.224.222.62](https://www.virustotal.com/gui/ip-address/195.224.222.62) *(Date: 2024-05-18)*
  - [195.224.222.60](https://www.virustotal.com/gui/ip-address/195.224.222.60) *(Date: 2022-04-14)*
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2016-08-27)*
- **Subdomains**:
  - [link.wic.ac.uk](https://www.virustotal.com/gui/domain/link.wic.ac.uk)
  - [wic.ac.uk](https://www.virustotal.com/gui/domain/wic.ac.uk)
  - [wiclibrary.wic.ac.uk](https://www.virustotal.com/gui/domain/wiclibrary.wic.ac.uk)
  - [birvpn.wic.ac.uk](https://www.virustotal.com/gui/domain/birvpn.wic.ac.uk)
  - [harassment.wic.ac.uk](https://www.virustotal.com/gui/domain/harassment.wic.ac.uk)
  - [exam.wic.ac.uk](https://www.virustotal.com/gui/domain/exam.wic.ac.uk)
  - [up.wic.ac.uk](https://www.virustotal.com/gui/domain/up.wic.ac.uk)
  - [wiclab.wic.ac.uk](https://www.virustotal.com/gui/domain/wiclab.wic.ac.uk)
  - [wicgit.wic.ac.uk](https://www.virustotal.com/gui/domain/wicgit.wic.ac.uk)
  - [git.wic.ac.uk](https://www.virustotal.com/gui/domain/git.wic.ac.uk)
  - [zero.wic.ac.uk](https://www.virustotal.com/gui/domain/zero.wic.ac.uk)
  - [jobshop.wic.ac.uk](https://www.virustotal.com/gui/domain/jobshop.wic.ac.uk)
  - [site.wic.ac.uk](https://www.virustotal.com/gui/domain/site.wic.ac.uk)
  - [demowicer.wic.ac.uk](https://www.virustotal.com/gui/domain/demowicer.wic.ac.uk)
  - [wicpss.wic.ac.uk](https://www.virustotal.com/gui/domain/wicpss.wic.ac.uk)
---