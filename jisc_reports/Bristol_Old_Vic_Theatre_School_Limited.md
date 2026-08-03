# GTI Analysis Report
Generated on: 2026-07-31 12:52:27


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Target Subject:** [oldvic.ac.uk](https://www.virustotal.com/gui/domain/oldvic.ac.uk)  
**Date of Assessment:** July 31, 2026  
**Assessment Status:** UNDETECTED | **Severity:** NONE  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation of the domain [oldvic.ac.uk](https://www.virustotal.com/gui/domain/oldvic.ac.uk) was conducted based on aggregated security telemetry from VirusTotal and Google Threat Intelligence (GTI). The primary domain evaluated—associated with the Bristol Old Vic Theatre School / educational infrastructure—currently holds a security verdict of **UNDETECTED**, with **0 out of 91 security vendors** flagging the domain as malicious or suspicious. The overall assessed technical severity risk is rated as **NONE**.

An analysis of the associated infrastructure indicates a standard, well-maintained web hosting environment leveraging Cloudflare CDN services for DDoS mitigation, caching, and performance optimization. Resolved IP addresses over time show a transition from dedicated web hosts (e.g., [109.169.84.187](https://www.virustotal.com/gui/ip-address/109.169.84.187) and [95.154.254.25](https://www.virustotal.com/gui/ip-address/95.154.254.25)) to Cloudflare-managed IP ranges such as [172.67.140.191](https://www.virustotal.com/gui/ip-address/172.67.140.191) and [104.21.46.168](https://www.virustotal.com/gui/ip-address/104.21.46.168). 

While no active malware, command-and-control (C2) activity, or phishing campaigns were detected across any of the evaluated endpoints, the domain's external attack surface includes subdomains such as [remote.oldvic.ac.uk](https://www.virustotal.com/gui/domain/remote.oldvic.ac.uk), [dev.oldvic.ac.uk](https://www.virustotal.com/gui/domain/dev.oldvic.ac.uk), and [staging.oldvic.ac.uk](https://www.virustotal.com/gui/domain/staging.oldvic.ac.uk). These administrative and staging endpoints represent standard exposure risks that require routine security controls to prevent unauthorized access or accidental configuration leaks.

---

## II. Threat Actors and Campaigns

Based strictly on the provided threat intelligence telemetry:
* **Identified Threat Actors:** No advanced persistent threat (APT) groups, state-sponsored actors, or financial cybercrime groups are currently observed or correlated with [oldvic.ac.uk](https://www.virustotal.com/gui/domain/oldvic.ac.uk).
* **Tracked Campaigns:** No active cyber campaigns, spam distribution networks, or credential harvesting operations were identified targeting or utilizing [oldvic.ac.uk](https://www.virustotal.com/gui/domain/oldvic.ac.uk) or its subdomains.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps
1. **Subdomain Security Controls:** Enforce Multi-Factor Authentication (MFA) and IP whitelisting on remote access access gateways such as [remote.oldvic.ac.uk](https://www.virustotal.com/gui/domain/remote.oldvic.ac.uk).
2. **Attack Surface Decommissioning:** Ensure development and staging environments like [dev.oldvic.ac.uk](https://www.virustotal.com/gui/domain/dev.oldvic.ac.uk) and [staging.oldvic.ac.uk](https://www.virustotal.com/gui/domain/staging.oldvic.ac.uk) are restricted from public indexers or placed behind authentication barriers to prevent information disclosure.
3. **Application Portal Monitoring:** Secure web form processing on [apply.oldvic.ac.uk](https://www.virustotal.com/gui/domain/apply.oldvic.ac.uk) to prevent SQL injection (SQLi) or cross-site scripting (XSS) vulnerabilities.

### Draft YARA Syntax
Although no malicious payloads were identified during this assessment, the following proactive threat hunting YARA rule can be deployed within endpoint or network inspection tools to detect potential unauthorized web shell deployments or configuration leaks referencing target infrastructure string patterns:

```yara
rule Hunt_OldVic_Infrastructure_Anomalies {
    meta:
        description = "Detects anomalous references or embedded metadata referencing oldvic.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "oldvic.ac.uk" ascii wide nocase
        $sub_remote = "remote.oldvic.ac.uk" ascii wide nocase
        $sub_dev = "dev.oldvic.ac.uk" ascii wide nocase
        $sub_staging = "staging.oldvic.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified.
* **Malicious Domains:** None identified.

*Note on Network Controls:* **Do NOT block** the resolved Cloudflare IP addresses ([172.67.140.191](https://www.virustotal.com/gui/ip-address/172.67.140.191), [104.21.46.168](https://www.virustotal.com/gui/ip-address/104.21.46.168), [172.67.71.108](https://www.virustotal.com/gui/ip-address/172.67.71.108), [104.26.1.214](https://www.virustotal.com/gui/ip-address/104.26.1.214), [104.26.0.214](https://www.virustotal.com/gui/ip-address/104.26.0.214), [104.24.14.55](https://www.virustotal.com/gui/ip-address/104.24.14.55), [104.24.15.55](https://www.virustotal.com/gui/ip-address/104.24.15.55), [104.28.25.76](https://www.virustotal.com/gui/ip-address/104.28.25.76), [104.28.24.76](https://www.virustotal.com/gui/ip-address/104.28.24.76)). These are shared proxy IP ranges utilized by Cloudflare; blocking them at perimeter firewalls will cause legitimate traffic disruption.

---

## IV. Key Threats Identified

A breakdown of identified risks categorized by severity level:

### Critical Severity Threats
* *No threats identified.* No malicious executables, ransomware, command-and-control servers, or active exploit kits were discovered associated with [oldvic.ac.uk](https://www.virustotal.com/gui/domain/oldvic.ac.uk).

### High Severity Threats
* *No threats identified.*

### Medium Severity Threats
* *No threats identified.*

### Low / Operational Risk Exposure
* **Exposed Staging and Development Enclaves:**  
  Subdomains such as [staging.oldvic.ac.uk](https://www.virustotal.com/gui/domain/staging.oldvic.ac.uk) and [dev.oldvic.ac.uk](https://www.virustotal.com/gui/domain/dev.oldvic.ac.uk) represent standard attack surface areas. Unsecured staging servers frequently contain debugging code, unpatched software, or exposed database backups.
* **Remote Management Entry Point:**  
  The existence of [remote.oldvic.ac.uk](https://www.virustotal.com/gui/domain/remote.oldvic.ac.uk) indicates an external interface for staff or administrator access, which can become a target for password spraying or brute-force campaigns.

---

## V. Undetected/Benign Observations

All sampled network resources, subdomains, and communicators associated with [oldvic.ac.uk](https://www.virustotal.com/gui/domain/oldvic.ac.uk) returned clean assessments across security vendor scans:

### 1. Evaluated URLs (All 0 Detection Flags)
* **Main Web Applications:**
  * [https://oldvic.ac.uk/](https://www.virustotal.com/gui/url/65f596c13206c9b9680ac46c1cb3de5dfe8da873f119f5a98516dbfe20e6b2b8) *(0/92 malicious)*
  * [http://www.oldvic.ac.uk/](https://www.virustotal.com/gui/url/e053160736d72e6c7795682814553b15a518d1a9caa6625a79d341484c45c267) *(0/92 malicious)*
  * [http://oldvic.ac.uk/](https://www.virustotal.com/gui/url/c1cfd4039804e06c97f53b6bbbb7e2549dbb67081ba28d7cb1fe6593747f629f) *(0/92 malicious)*
  * [https://www.oldvic.ac.uk/](https://www.virustotal.com/gui/url/fffba9321f3d9046bc9389086495a55acf4d7856ceac2dcf57fdc5a6a88087ca) *(0/98 malicious)*
* **Content and Educational Sub-Pages:**
  * [https://oldvic.ac.uk/alumni/daniel-day-lewis](https://www.virustotal.com/gui/url/c2cad6db8198e7a6e91562cd36d9254c526b30d0d6f4ff8d51466c8315986a7b) *(0/92 malicious)*
  * [https://oldvic.ac.uk/alumni/daniel-day-lewis/?utm_source=thetoday100.com&utm_medium=newsletter&utm_campaign=april-29-peace-roses-hbcus-shrimp-scampi&_bhlid=730bec79a86c2446e82e8577a55fb983a056c06f](https://www.virustotal.com/gui/url/d8c277a561ed9adeb668bd7d976d271cc975f66b064d42a92a21f97ef7f768eb) *(0/92 malicious)*
  * [https://oldvic.ac.uk/support-us/](https://www.virustotal.com/gui/url/17d92af105874447a74d691d2e768733a84cfc61847648ecc77a722dc2076b84) *(0/96 malicious)*
  * [https://oldvic.ac.uk/alumni/maggie-steed/](https://www.virustotal.com/gui/url/e488334cae1299c10839bc41ef227500f1ae3fba9ef2c361673e621dd7608cea) *(0/97 malicious)*
  * [https://oldvic.ac.uk/news/bovts-student-david-banks-performers-fund/12249/](https://www.virustotal.com/gui/url/bba3797197ce374f652326fad867fd87760b23858548ca074895ac7decd7cc06) *(0/97 malicious)*
  * [https://oldvic.ac.uk/virtual-tour/](https://www.virustotal.com/gui/url/d83091e4646cd6fe79005e4b8a50872b4078bb2d4a403b784cc4d7bf96448e6f) *(0/96 malicious)*
  * [https://oldvic.ac.uk/course/mfa-professional-acting/](https://www.virustotal.com/gui/url/ba6124e3ba7bf31e31b893bed091af092ccbb0b8cbba01b5eb21bf7e59eb499c) *(0/91 malicious)*
  * [http://staging.oldvic.ac.uk/](https://www.virustotal.com/gui/url/4384a16456b19b86e08349585d60fdb6726a5013c30348cfe8b3368dedbde55e) *(0/97 malicious)*

### 2. Discovered Subdomains
* [oldvic.ac.uk](https://www.virustotal.com/gui/domain/oldvic.ac.uk)
* [www.oldvic.ac.uk](https://www.virustotal.com/gui/domain/www.oldvic.ac.uk)
* [staging.oldvic.ac.uk](https://www.virustotal.com/gui/domain/staging.oldvic.ac.uk)
* [dev.oldvic.ac.uk](https://www.virustotal.com/gui/domain/dev.oldvic.ac.uk)
* [apply.oldvic.ac.uk](https://www.virustotal.com/gui/domain/apply.oldvic.ac.uk)
* [remote.oldvic.ac.uk](https://www.virustotal.com/gui/domain/remote.oldvic.ac.uk)
* [stats.oldvic.ac.uk](https://www.virustotal.com/gui/domain/stats.oldvic.ac.uk)

### 3. IP Infrastructure Resolutions
Historical and current IP resolutions demonstrate cloud reverse proxy usage and traditional hosting environments:
* **Cloudflare Anycast Proxy Network IPs:**  
  [172.67.140.191](https://www.virustotal.com/gui/ip-address/172.67.140.191), [104.21.46.168](https://www.virustotal.com/gui/ip-address/104.21.46.168), [172.67.71.108](https://www.virustotal.com/gui/ip-address/172.67.71.108), [104.26.1.214](https://www.virustotal.com/gui/ip-address/104.26.1.214), [104.26.0.214](https://www.virustotal.com/gui/ip-address/104.26.0.214), [104.24.14.55](https://www.virustotal.com/gui/ip-address/104.24.14.55), [104.24.15.55](https://www.virustotal.com/gui/ip-address/104.24.15.55), [104.28.25.76](https://www.virustotal.com/gui/ip-address/104.28.25.76), [104.28.24.76](https://www.virustotal.com/gui/ip-address/104.28.24.76)
* **Legacy/Direct Hosting IPs:**  
  [109.169.84.187](https://www.virustotal.com/gui/ip-address/109.169.84.187), [95.154.254.25](https://www.virustotal.com/gui/ip-address/95.154.254.25)

---

## Target (DOMAIN): [oldvic.ac.uk](https://www.virustotal.com/gui/domain/oldvic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://oldvic.ac.uk/](https://www.virustotal.com/gui/url/65f596c13206c9b9680ac46c1cb3de5dfe8da873f119f5a98516dbfe20e6b2b8) *(Verdict: 0/92 malicious)*
  - [http://www.oldvic.ac.uk/](https://www.virustotal.com/gui/url/e053160736d72e6c7795682814553b15a518d1a9caa6625a79d341484c45c267) *(Verdict: 0/92 malicious)*
  - [https://oldvic.ac.uk/alumni/daniel-day-lewis/?utm_source=thetoday100.com&utm_medium=newsletter&utm_campaign=april-29-peace-roses-hbcus-shrimp-scampi&_bhlid=730bec79a86c2446e82e8577a55fb983a056c06f](https://www.virustotal.com/gui/url/d8c277a561ed9adeb668bd7d976d271cc975f66b064d42a92a21f97ef7f768eb) *(Verdict: 0/92 malicious)*
  - [https://oldvic.ac.uk/alumni/daniel-day-lewis](https://www.virustotal.com/gui/url/c2cad6db8198e7a6e91562cd36d9254c526b30d0d6f4ff8d51466c8315986a7b) *(Verdict: 0/92 malicious)*
  - [https://oldvic.ac.uk/support-us/](https://www.virustotal.com/gui/url/17d92af105874447a74d691d2e768733a84cfc61847648ecc77a722dc2076b84) *(Verdict: 0/96 malicious)*
  - [http://oldvic.ac.uk/](https://www.virustotal.com/gui/url/c1cfd4039804e06c97f53b6bbbb7e2549dbb67081ba28d7cb1fe6593747f629f) *(Verdict: 0/92 malicious)*
  - [https://www.oldvic.ac.uk/](https://www.virustotal.com/gui/url/fffba9321f3d9046bc9389086495a55acf4d7856ceac2dcf57fdc5a6a88087ca) *(Verdict: 0/98 malicious)*
  - [https://oldvic.ac.uk/alumni/maggie-steed/](https://www.virustotal.com/gui/url/e488334cae1299c10839bc41ef227500f1ae3fba9ef2c361673e621dd7608cea) *(Verdict: 0/97 malicious)*
  - [https://oldvic.ac.uk/news/bovts-student-david-banks-performers-fund/12249/](https://www.virustotal.com/gui/url/bba3797197ce374f652326fad867fd87760b23858548ca074895ac7decd7cc06) *(Verdict: 0/97 malicious)*
  - [http://staging.oldvic.ac.uk/](https://www.virustotal.com/gui/url/4384a16456b19b86e08349585d60fdb6726a5013c30348cfe8b3368dedbde55e) *(Verdict: 0/97 malicious)*
  - [https://oldvic.ac.uk/virtual-tour/](https://www.virustotal.com/gui/url/d83091e4646cd6fe79005e4b8a50872b4078bb2d4a403b784cc4d7bf96448e6f) *(Verdict: 0/96 malicious)*
  - [https://oldvic.ac.uk/course/mfa-professional-acting/](https://www.virustotal.com/gui/url/ba6124e3ba7bf31e31b893bed091af092ccbb0b8cbba01b5eb21bf7e59eb499c) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.140.191](https://www.virustotal.com/gui/ip-address/172.67.140.191) *(Date: 2021-05-10)*
  - [104.21.46.168](https://www.virustotal.com/gui/ip-address/104.21.46.168) *(Date: 2021-05-10)*
  - [172.67.71.108](https://www.virustotal.com/gui/ip-address/172.67.71.108) *(Date: 2020-06-26)*
  - [104.26.1.214](https://www.virustotal.com/gui/ip-address/104.26.1.214) *(Date: 2019-12-04)*
  - [104.26.0.214](https://www.virustotal.com/gui/ip-address/104.26.0.214) *(Date: 2019-12-04)*
  - [104.24.14.55](https://www.virustotal.com/gui/ip-address/104.24.14.55) *(Date: 2019-11-04)*
  - [104.24.15.55](https://www.virustotal.com/gui/ip-address/104.24.15.55) *(Date: 2019-11-04)*
  - [104.28.25.76](https://www.virustotal.com/gui/ip-address/104.28.25.76) *(Date: 2018-06-05)*
  - [104.28.24.76](https://www.virustotal.com/gui/ip-address/104.28.24.76) *(Date: 2018-06-05)*
  - [109.169.84.187](https://www.virustotal.com/gui/ip-address/109.169.84.187) *(Date: 2018-05-06)*
  - [95.154.254.25](https://www.virustotal.com/gui/ip-address/95.154.254.25) *(Date: 2015-08-08)*
- **Subdomains**:
  - [staging.oldvic.ac.uk](https://www.virustotal.com/gui/domain/staging.oldvic.ac.uk)
  - [oldvic.ac.uk](https://www.virustotal.com/gui/domain/oldvic.ac.uk)
  - [stats.oldvic.ac.uk](https://www.virustotal.com/gui/domain/stats.oldvic.ac.uk)
  - [apply.oldvic.ac.uk](https://www.virustotal.com/gui/domain/apply.oldvic.ac.uk)
  - [dev.oldvic.ac.uk](https://www.virustotal.com/gui/domain/dev.oldvic.ac.uk)
  - [remote.oldvic.ac.uk](https://www.virustotal.com/gui/domain/remote.oldvic.ac.uk)
  - [www.oldvic.ac.uk](https://www.virustotal.com/gui/domain/www.oldvic.ac.uk)
---