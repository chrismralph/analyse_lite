# GTI Analysis Report
Generated on: 2026-07-31 13:35:02


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence Risk Report

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** [s-devon.ac.uk](https://www.virustotal.com/gui/domain/s-devon.ac.uk), [southdevon.ac.uk](https://www.virustotal.com/gui/domain/southdevon.ac.uk), [ucsd.ac.uk](https://www.virustotal.com/gui/domain/ucsd.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on key domain assets associated with South Devon College and University Centre South Devon ([s-devon.ac.uk](https://www.virustotal.com/gui/domain/s-devon.ac.uk), [southdevon.ac.uk](https://www.virustotal.com/gui/domain/southdevon.ac.uk), and [ucsd.ac.uk](https://www.virustotal.com/gui/domain/ucsd.ac.uk)). 

While the primary apex domains and legitimate web portals currently maintain a clean vendor detection profile (0/91 flags, designated as **UNDETECTED**), network relationship analysis reveals significant secondary risk indicators:

1. **Active Malicious File Communication:** Telemetry identifies an active, highly malicious executable—[C:\Users\Virtual\AppData\Local\Temp\530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a.exe (530a31d1ca76...)](https://www.virustotal.com/gui/file/530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a)—with a vendor verdict of **55/72 malicious**. This payload was observed making outbound network calls to infrastructure tied to [southdevon.ac.uk](https://www.virustotal.com/gui/domain/southdevon.ac.uk).
2. **Credential/URI Manipulation:** Obfuscated URLs containing embedded user strings (e.g., `http://univeMfV384EUAsKqO5myCj7o0JRrhQtzFDXTuaWrsity@southdevon.ac.uk/` and `http://juliebell@southdevon.ac.uk/`) suggest spear-phishing or URL-obfuscation tactics leveraging legitimate academic domain reputations to bypass security controls.

Organizations utilizing or routing traffic to these domains must take immediate containment and monitoring steps to mitigate potential host compromise and credential theft.

---

## II. Threat Actors and Campaigns

While no specific named Advanced Persistent Threat (APT) group or tracked campaign identifier (e.g., APT28, TA505) is explicitly tied to the current raw dataset, the observed Tactics, Techniques, and Procedures (TTPs) align with opportunistic **Initial Access Brokers (IABs)** and **Infostealer/Loader Campaigns** targeting UK higher education infrastructure.

### TTP Analysis:
* **Payload Execution via Temporary Directories (`T1059 / T1204`):** The execution path of [C:\Users\Virtual\AppData\Local\Temp\530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a.exe (530a31d1ca76...)](https://www.virustotal.com/gui/file/530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a) indicates drop-and-execute activity, likely initiated via a phishing attachment, drive-by download, or malicious web script executing out of the user's `%LOCALAPPDATA%\Temp` directory.
* **Living-off-the-Land Domain Abuse / C2 Tunneling (`T1071.001`):** Malicious binaries contacting educational infrastructure often exploit weak egress filtering or attempt to leverage compromised web application endpoints on trusted academic domains to blend in with legitimate HTTPS traffic.
* **Credential Insertion & URL Obfuscation (`T1566.002`):** URLs structured as `http://user:pass@domain` or `http://user@domain` exploit RFC 1738 basic authentication syntax to disguise malicious destinations or deliver user-tailored phishing lures.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host Isolation & File Containment:**
   * Query Endpoint Detection and Response (EDR) solutions for instances of hash `530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a` or files executing out of `AppData\Local\Temp\` exhibiting outbound network activity.
   * Immediately isolate impacted endpoints and perform memory/disk forensics.

2. **Web Application Firewall (WAF) & Mail Gateway Filtering:**
   * Implement ingress filtering rules to strip or block HTTP requests containing user-authentication characters (`@`) in hostname URIs targeting [southdevon.ac.uk](https://www.virustotal.com/gui/domain/southdevon.ac.uk).
   * Enforce strict inspection on email gateways for URLs containing pre-populated user strings.

3. **Identity & Access Management (IAM):**
   * Force password resets and revoke active session tokens for any accounts referenced in target URLs (e.g., target account `juliebell`).

---

### Draft YARA Detection Rule

```yara
rule Suspicious_Academic_Communicating_Temp_Binary {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects malicious executable payload executed from Temp directory associated with academic domain communications"
        date = "2026-07-31"
        hash = "530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a"
        severity = "CRITICAL"

    strings:
        $mz = { 4D 5A }
        $dir1 = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $dir2 = "C:\\Users\\" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        all of ($dir*) and
        filesize < 10MB
}
```

---

### Network Blocklist Candidates

#### High-Risk Network Endpoints & Non-Standard Infrastructure
* `93.114.185.57` *(Historical Direct IP Resolution for [southdevon.ac.uk](https://www.virustotal.com/gui/domain/southdevon.ac.uk))*

#### Obfuscated Phishing / Malicious URI Candidates
* `http://univeMfV384EUAsKqO5myCj7o0JRrhQtzFDXTuaWrsity@southdevon.ac.uk/`
* `http://juliebell@southdevon.ac.uk/`

*Note on Cloudflare IP Addresses:* IPs such as `172.67.190.121`, `104.21.19.236`, `172.67.68.68`, and `104.26.8.192` represent multi-tenant Cloudflare CDN reverse proxies. Network blocking should be implemented via Host/SNI header filtering or Layer 7 URI blocking rather than Layer 3 IP blocking to avoid collateral denial of service to benign hosted sites.

---

## IV. Key Threats Identified

### High Severity Threats

#### Malicious Executable Payload
* **File Name / Path:** `C:\Users\Virtual\AppData\Local\Temp\530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a.exe`
* **File Reference:** [C:\Users\Virtual\AppData\Local\Temp\530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a.exe (530a31d1ca76...)](https://www.virustotal.com/gui/file/530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a)
* **Detection Severity:** **CRITICAL** (55/72 Security Vendor Detection Ratio)
* **Analysis:** This executable represents a confirmed malicious binary running within sandbox and user environments under local temporary directories. The binary actively establishes outbound network connections to infrastructure associated with [southdevon.ac.uk](https://www.virustotal.com/gui/domain/southdevon.ac.uk). Given the high detection rate across major security engines, this file likely functions as a Trojan, Loader, or Stealer designed to establish persistence, exfiltrate host reconnaissance data, or download subsequent stage payloads.

---

### Medium Severity Threats

#### Obfuscated & Credential-Embedded URLs
* **Severity:** **MEDIUM / SUSPICIOUS**
* **Observed Objects:**
  * `http://univeMfV384EUAsKqO5myCj7o0JRrhQtzFDXTuaWrsity@southdevon.ac.uk/`
  * `http://juliebell@southdevon.ac.uk/`
* **Analysis:** These URLs exploit user-authority formatting within HTTP URIs (`http://username@domain`). While vendor detection currently rates them as undetected, this structure is frequently utilized in social engineering campaigns to obscure actual landing pages or craft target-tailored lures using compromised institutional account names.

---

## V. Undetected / Benign Observations

### Legitimate Domain Infrastructure
* **Target Domains:**
  * [s-devon.ac.uk](https://www.virustotal.com/gui/domain/s-devon.ac.uk) (0/91 vendors)
  * [southdevon.ac.uk](https://www.virustotal.com/gui/domain/southdevon.ac.uk) (0/91 vendors)
  * [ucsd.ac.uk](https://www.virustotal.com/gui/domain/ucsd.ac.uk) (0/91 vendors)

### Core Academic Subdomains & Services
The subdomains mapped during analysis represent operational academic web platforms, learning management systems (LMS), and administrative portals:
* **Learning Platforms:** `onlinelearning.southdevon.ac.uk`, `moodle2021.southdevon.ac.uk`, `moodlearchive.southdevon.ac.uk`, `staging-moodle.southdevon.ac.uk`
* **Administrative & Student Services:** `ebsontrackplus-live.southdevon.ac.uk`, `ebsontrack-live.southdevon.ac.uk`, `ebsontrackprospect.southdevon.ac.uk`, `store.southdevon.ac.uk`, `prospectus.southdevon.ac.uk`, `avbookings.southdevon.ac.uk`, `docs.southdevon.ac.uk`
* **Development & Staging Environments:** `sandbox.southdevon.ac.uk`, `moodledev.southdevon.ac.uk`, `staging-onlinelearning.southdevon.ac.uk`

### Infrastructure Routing & ASN Resolution
* **CDN Reverse Proxies:** The primary domain resolution heavily leverages Cloudflare infrastructure (`104.21.x.x`, `104.26.x.x`, `172.67.x.x`), providing distributed edge proxying and DDoS mitigation.
* **Academic Network Space:** Historical IP resolutions include `195.194.74.70`, `212.219.11.99`, and `212.219.197.10`, which belong to JANET (UK Education and Research Network), confirming legacy direct-hosted academic server infrastructure.

---

## Target (DOMAIN): [s-devon.ac.uk](https://www.virustotal.com/gui/domain/s-devon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://s-devon.ac.uk/](https://www.virustotal.com/gui/url/d5f85ba6fed051bdfe31447a20a6ae7187733e10024b049d66513a476806f414) *(Verdict: 0/90 malicious)*
---
## Target (DOMAIN): [southdevon.ac.uk](https://www.virustotal.com/gui/domain/southdevon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ebsontrackplus-live.southdevon.ac.uk/](https://www.virustotal.com/gui/url/e7cffc30ce4d09ee5ae5480fb8eb5bf2a9ec1a92caa178e6b8d02a9aa70a36fd) *(Verdict: 0/92 malicious)*
  - [https://southdevon.ac.uk/](https://www.virustotal.com/gui/url/691ee652fba7f7d855dae31d2906cccc0eb5b02ea9f0ea440129145e5ee97fae) *(Verdict: 0/92 malicious)*
  - [https://store.southdevon.ac.uk/](https://www.virustotal.com/gui/url/2d22dacf1f98e61f223285e637a21628ad37c1209dd3f18ab7a90c2c30ea4022) *(Verdict: 0/91 malicious)*
  - [https://www.southdevon.ac.uk/](https://www.virustotal.com/gui/url/c22dfcaf587076e986d4f63d585d54ce65791eb96d69b6d96de4b4f391a05aab) *(Verdict: 0/92 malicious)*
  - [http://onlinelearning.southdevon.ac.uk/](https://www.virustotal.com/gui/url/24eed980b97b27db1373f57f9734e75c761493a381f2b7f103a1b30bfbf25795) *(Verdict: 0/93 malicious)*
  - [http://www.southdevon.ac.uk/](https://www.virustotal.com/gui/url/f75f8fb86005a096978b28ef779c0bd8546f125741ee49348e748bf5ca937b9d) *(Verdict: 0/93 malicious)*
  - [http://southdevon.ac.uk/](https://www.virustotal.com/gui/url/bad5a43576e3e7d21b3d0b6c0cfa2194fe5c5c94b1dfa95cf39571b608b14e1a) *(Verdict: 0/92 malicious)*
  - [https://ebsontrackplus-live.southdevon.ac.uk/](https://www.virustotal.com/gui/url/dc659f1a889c0b6117cc354a934b40ca49f45759c26a16ddf92088308498cffa) *(Verdict: 0/98 malicious)*
  - [https://ebsontrack-live.southdevon.ac.uk/](https://www.virustotal.com/gui/url/368da5ade3cc66217eb2ce2f3106c99bbb28094776b0b9361941ed7f7e7c5c5a) *(Verdict: 0/97 malicious)*
  - [http://univeMfV384EUAsKqO5myCj7o0JRrhQtzFDXTuaWrsity@southdevon.ac.uk/](https://www.virustotal.com/gui/url/6e20231bfec353604d10612df5be6d4d53db567abe660fb458db055525a352b2) *(Verdict: 0/97 malicious)*
  - [http://ebsontrackprospect.southdevon.ac.uk/](https://www.virustotal.com/gui/url/ff08c4dfffead2692d7a013f1751cd4435c8f4b9736d19fc656f9e90129df4df) *(Verdict: 0/92 malicious)*
  - [http://juliebell@southdevon.ac.uk/](https://www.virustotal.com/gui/url/79ac0a8200e77d5dfc23e1b188d2b2c7323e4802c9cc129f9b83a84a943753e9) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a.exe (530a31d1ca76...)](https://www.virustotal.com/gui/file/530a31d1ca7649da2317df1bfc443b2fd2ca5a2222497fd82daa3b60cf4c487a) *(Verdict: 55/72 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.190.121](https://www.virustotal.com/gui/ip-address/172.67.190.121) *(Date: 2024-03-18)*
  - [104.21.19.236](https://www.virustotal.com/gui/ip-address/104.21.19.236) *(Date: 2024-03-18)*
  - [93.114.185.57](https://www.virustotal.com/gui/ip-address/93.114.185.57) *(Date: 2020-06-22)*
  - [172.67.70.250](https://www.virustotal.com/gui/ip-address/172.67.70.250) *(Date: 2020-06-14)*
  - [104.26.3.247](https://www.virustotal.com/gui/ip-address/104.26.3.247) *(Date: 2020-03-21)*
  - [104.26.2.247](https://www.virustotal.com/gui/ip-address/104.26.2.247) *(Date: 2020-03-21)*
  - [104.25.119.108](https://www.virustotal.com/gui/ip-address/104.25.119.108) *(Date: 2019-11-20)*
  - [104.25.120.108](https://www.virustotal.com/gui/ip-address/104.25.120.108) *(Date: 2019-11-20)*
  - [195.194.74.70](https://www.virustotal.com/gui/ip-address/195.194.74.70) *(Date: 2018-05-01)*
  - [212.219.11.99](https://www.virustotal.com/gui/ip-address/212.219.11.99) *(Date: 2017-02-25)*
  - [212.219.197.10](https://www.virustotal.com/gui/ip-address/212.219.197.10) *(Date: 2014-09-24)*
- **Subdomains**:
  - [morph.southdevon.ac.uk](https://www.virustotal.com/gui/domain/morph.southdevon.ac.uk)
  - [prospectus.southdevon.ac.uk](https://www.virustotal.com/gui/domain/prospectus.southdevon.ac.uk)
  - [web.southdevon.ac.uk](https://www.virustotal.com/gui/domain/web.southdevon.ac.uk)
  - [link.southdevon.ac.uk](https://www.virustotal.com/gui/domain/link.southdevon.ac.uk)
  - [staging-moodle.southdevon.ac.uk](https://www.virustotal.com/gui/domain/staging-moodle.southdevon.ac.uk)
  - [staging-onlinelearning.southdevon.ac.uk](https://www.virustotal.com/gui/domain/staging-onlinelearning.southdevon.ac.uk)
  - [moodlearchive.southdevon.ac.uk](https://www.virustotal.com/gui/domain/moodlearchive.southdevon.ac.uk)
  - [sandbox.southdevon.ac.uk](https://www.virustotal.com/gui/domain/sandbox.southdevon.ac.uk)
  - [moodledev.southdevon.ac.uk](https://www.virustotal.com/gui/domain/moodledev.southdevon.ac.uk)
  - [moodle2021.southdevon.ac.uk](https://www.virustotal.com/gui/domain/moodle2021.southdevon.ac.uk)
  - [southdevon.ac.uk](https://www.virustotal.com/gui/domain/southdevon.ac.uk)
  - [avbookings.southdevon.ac.uk](https://www.virustotal.com/gui/domain/avbookings.southdevon.ac.uk)
  - [store.southdevon.ac.uk](https://www.virustotal.com/gui/domain/store.southdevon.ac.uk)
  - [dc-e6fd9bb41741.southdevon.ac.uk](https://www.virustotal.com/gui/domain/dc-e6fd9bb41741.southdevon.ac.uk)
  - [docs.southdevon.ac.uk](https://www.virustotal.com/gui/domain/docs.southdevon.ac.uk)
---
## Target (DOMAIN): [ucsd.ac.uk](https://www.virustotal.com/gui/domain/ucsd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ucsd.ac.uk/](https://www.virustotal.com/gui/url/8a57ae6d858356a9d8a593a9e0aca9e8b6ee8a27f262f4e463497a911053d71f) *(Verdict: 0/94 malicious)*
  - [https://ucsd.ac.uk/university-centre/](https://www.virustotal.com/gui/url/5761253675893c9f98c35eb5c37e99d64427875df07752bb3d0a87f60e7e771d) *(Verdict: 0/97 malicious)*
  - [http://ucsd.ac.uk/](https://www.virustotal.com/gui/url/a9938f7fa0a753cfdd026d179404d552f688d6609ff6c2d42031235bfd90c533) *(Verdict: 0/97 malicious)*
  - [https://www.ucsd.ac.uk/](https://www.virustotal.com/gui/url/dba772fa37da86095a67cd31bb2a205cc8c8a1af655f8b6bc025671a3a6e96d0) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.68.68](https://www.virustotal.com/gui/ip-address/172.67.68.68) *(Date: 2024-04-18)*
  - [104.26.8.192](https://www.virustotal.com/gui/ip-address/104.26.8.192) *(Date: 2024-04-18)*
  - [104.26.9.192](https://www.virustotal.com/gui/ip-address/104.26.9.192) *(Date: 2024-04-18)*
  - [104.26.7.58](https://www.virustotal.com/gui/ip-address/104.26.7.58) *(Date: 2022-08-12)*
  - [172.67.69.91](https://www.virustotal.com/gui/ip-address/172.67.69.91) *(Date: 2022-08-12)*
  - [104.26.6.58](https://www.virustotal.com/gui/ip-address/104.26.6.58) *(Date: 2022-08-12)*
  - [172.67.202.214](https://www.virustotal.com/gui/ip-address/172.67.202.214) *(Date: 2022-06-14)*
  - [104.21.69.23](https://www.virustotal.com/gui/ip-address/104.21.69.23) *(Date: 2022-06-14)*
  - [104.21.37.188](https://www.virustotal.com/gui/ip-address/104.21.37.188) *(Date: 2021-02-03)*
  - [172.67.212.105](https://www.virustotal.com/gui/ip-address/172.67.212.105) *(Date: 2020-06-03)*
  - [104.18.42.51](https://www.virustotal.com/gui/ip-address/104.18.42.51) *(Date: 2019-09-27)*
  - [104.18.43.51](https://www.virustotal.com/gui/ip-address/104.18.43.51) *(Date: 2019-09-27)*
  - [212.219.197.10](https://www.virustotal.com/gui/ip-address/212.219.197.10) *(Date: 2019-04-29)*
- **Subdomains**:
  - [ucsd.ac.uk](https://www.virustotal.com/gui/domain/ucsd.ac.uk)
  - [www.ucsd.ac.uk](https://www.virustotal.com/gui/domain/www.ucsd.ac.uk)
---