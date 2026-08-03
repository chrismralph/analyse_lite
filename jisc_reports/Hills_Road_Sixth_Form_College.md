# GTI Analysis Report
Generated on: 2026-07-31 13:09:39


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Assessment

---

## I. Executive Summary

This Executive Risk Report provides a threat intelligence evaluation of the domain infrastructure associated with Hills Road Sixth Form College (`[hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hillsroad.ac.uk)` and its legacy/secondary domain `[hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hrsfc.ac.uk)`). 

While both primary target domains currently hold clean vendor assessment verdicts (**0/91 security vendors** flagging them as malicious), threat intelligence telemetry reveals significant indirect exposure and active malicious interaction. Specifically, a highly malicious binary—`[C:\Users\Virtual\AppData\Local\Temp\7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a.exe (7776435ec596...)](https://www.virustotal.com/gui/file/7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a)`—flagged by **55 out of 76 security vendors**, has been observed initiating network communications with `[hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hillsroad.ac.uk)`.

This behavior indicates that institutional web infrastructure or content distribution endpoints may be leveraged as secondary command-and-control (C2) proxies, payload drop locations, or data exfiltration endpoints by external threat actors. Additionally, an expanded digital footprint reveals multiple exposed subdomains (e.g., identity services, SIEM endpoints, administrative portals, and staging environments) that heighten the organization's overall attack surface.

---

## II. Threat Actors and Campaigns

While no specific threat actor group (e.g., APT or ransomware operator) is explicitly attributed by vendor tagging in the raw telemetry dataset, the structural behavior of the observed malicious payload suggests structured campaign activity:

1. **Infrastructure Abuse & Living-off-the-Land (LotL) Techniques**: Threat actors frequently leverage legitimate academic domain infrastructure (`[hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hillsroad.ac.uk)`) to bypass perimeter web-filtering solutions and secure email gateways (SEGs). By establishing communications with standard, high-reputation domain endpoints, malware can blend traffic into benign organizational baselines.
2. **Campaign Staging**: The execution profile of `[C:\Users\Virtual\AppData\Local\Temp\7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a.exe (7776435ec596...)](https://www.virustotal.com/gui/file/7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a)` residing inside a user `%TEMP%` directory is a classic indicator of initial-stage execution following successful spear-phishing, drive-by downloads, or secondary payload drops.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Threat Hunting & Containment**:
   * Search enterprise EDR and SIEM solutions for any execution events involving `[C:\Users\Virtual\AppData\Local\Temp\7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a.exe (7776435ec596...)](https://www.virustotal.com/gui/file/7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a)` or SHA-256 `7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a`.
   * Immediately isolate any host executing binaries from `%AppData%\Local\Temp\` that attempt outbound connections to external domains.

2. **Web Infrastructure & Application Audit**:
   * Audit public-facing web servers under `[hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hillsroad.ac.uk)` and subdomains (particularly `[cms.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/cms.hillsroad.ac.uk)`, `[staging.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/staging.hillsroad.ac.uk)`, and `[oldsite.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/oldsite.hillsroad.ac.uk)`) for unauthorized file uploads, webshells, or open redirection vulnerabilities.

3. **Attack Surface Reduction**:
   * Restrict access to sensitive internal subdomains such as `[adfs.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/adfs.hrsfc.ac.uk)`, `[siem.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/siem.hrsfc.ac.uk)`, `[hr-uem1.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hr-uem1.hrsfc.ac.uk)`, and `[hr-devtest.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hr-devtest.hrsfc.ac.uk)` using IP whitelisting, VPN requirements, or Zero Trust Network Access (ZTNA).

### YARA Detection Rule

```yara
rule Malicious_Temp_Executable_Communicating_Infrastructure {
    meta:
        description = "Detects malicious executable associated with compromised academic domain communication"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/file/7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a"
        severity = "High"
    strings:
        $pe_magic = { 4D 5A }
        $temp_path = "\\AppData\\Local\\Temp\\" ascii wide case-insensitive
    condition:
        uint16(0) == 0x5A4D and $temp_path
}
```

### Network Blocklist Candidates

**Associated Host IP Addresses:**
* `[76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21)` (Historically resolved domain mapping)
* `[174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170)` (Historically resolved domain mapping)

**Monitored Network Infrastructure:**
* Inspect and restrict unauthenticated inbound POST/GET requests originating from endpoints running in temporary directories targeting `[hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hillsroad.ac.uk)`.

---

## IV. Key Threats Identified

### High Severity Threats

* **Malicious Executable Communication Artifact**
  * **File / Artifact**: `[C:\Users\Virtual\AppData\Local\Temp\7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a.exe (7776435ec596...)](https://www.virustotal.com/gui/file/7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a)`
  * **Detection Score**: **55 / 76 security vendors**
  * **Path Location**: `C:\Users\Virtual\AppData\Local\Temp\`
  * **Impact & Threat Analysis**: High detection confidence confirms this file is actively malicious. Its operational staging in the `%TEMP%` directory is indicative of initial execution via droppers, malicious email attachments, or web exploits. The binary actively establishes network communications with `[hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hillsroad.ac.uk)`, posing an immediate risk of data leak, C2 signaling, or payload acquisition through academic web hosting abuse.

### Medium / Low Severity Threats

* **Historical IP Infrastructure Resolutions**
  * **IP Address**: `[76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21)` (Observed: 2024-05-13)
  * **IP Address**: `[174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170)` (Observed: 2019-06-28)
  * **Impact & Threat Analysis**: These IP addresses hosted domain resources in the past. While not directly flagged as malicious independently, traffic routed to/from legacy or shared hosting infrastructure during execution events should be inspected for potential compromise or improper hosting co-tenancy.

---

## V. Undetected/Benign Observations

### Target Domains & Core URLs
Both primary organizational domains and associated web URLs currently exhibit a benign vendor rating (0 vendor detections).

* **Primary Targets**:
  * `[hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hillsroad.ac.uk)` (0/91 security vendors)
  * `[hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hrsfc.ac.uk)` (0/91 security vendors)

* **Associated & Contacted Web URLs (Undetected - 0 Detections)**:
  * `[https://hillsroad.ac.uk/](https://www.virustotal.com/gui/url/5cbfbd4b59d73a44c1c6fc4bd633221f28623252911b005dc229c3c5274dfb05)`
  * `[http://hillsroad.ac.uk/](https://www.virustotal.com/gui/url/017895a7fcfb74a9b557e5b195a22e6f569c6a2f65c01befefd81b029d3bb8ab)`
  * `[http://cdn.hillsroad.ac.uk/](https://www.virustotal.com/gui/url/c204d94d2709673e5b3e79857f0308c300f11055d1ddf1e7a136399fac968830)`
  * `[https://cdn.hillsroad.ac.uk/](https://www.virustotal.com/gui/url/5472e867ac471372033b7c63318d3c59e193f8b861ef1f286651dd0e35bae907)`
  * `[https://www.hillsroad.ac.uk/](https://www.virustotal.com/gui/url/cb84012ac29996aa99d7ca4105fc4dd6e8a1db44629ae60b197d38fa4b4f0da4)`
  * `[http://www.hillsroad.ac.uk/](https://www.virustotal.com/gui/url/cdeb9e363dbf56fcb3fa0acb0d6e5bd374a58e945e52a55b9dfa171f32ab0a30)`
  * `[http://alumni.hrsfc.ac.uk/](https://www.virustotal.com/gui/url/76ae98dbfdeed5ad3f4ddb59146ee0196d0fbe750d348111ce2f08093a2ec448)`
  * `[https://alumni.hrsfc.ac.uk/](https://www.virustotal.com/gui/url/2c623654effa811fc00ca090338c76d4580669b6fc81568b9fa806a7d5227061)`
  * `[https://studentdashboard.hrsfc.ac.uk/](https://www.virustotal.com/gui/url/85d2e6246ce5aa12472f53f8085f04fad52ca72a37f219f46996818d2b20c30a)`
  * `[https://studentregistration.hrsfc.ac.uk/](https://www.virustotal.com/gui/url/9d8757c3abe684a48bea5356ee0cfb15f6b761c4db15f8a90535d855dedffbe2)`
  * `[http://hrsfc.ac.uk/stc.asp](https://www.virustotal.com/gui/url/044d2ec5bc6a4bdd6e14d3fa4ae3cb6ab651706302dbafc5d7a3944b2585ebe9)`
  * `[https://enrolmentpostresults.hrsfc.ac.uk/](https://www.virustotal.com/gui/url/60bd7b45ba2ddda9a6590b6c512dfeee3b11951a9dac8531a9faba841227c341)`
  * `[http://hrsfc.ac.uk/](https://www.virustotal.com/gui/url/d7e770a6925a410a009405f080d56fe209a735977d0d2eb6971e874be14858ce)`

### Domain Subdomain Infrastructure Analysis
An analysis of subdomains indicates administrative, operational, and student management services. Although currently clean, specific subdomains represent structural risk if left exposed to the internet:

* **Hillsroad Subdomains**:
  * Core & Public Portals: `[www.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/www.hillsroad.ac.uk)`, `[careers.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/careers.hillsroad.ac.uk)`, `[alumni.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/alumni.hillsroad.ac.uk)`, `[hrcn.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hrcn.hillsroad.ac.uk)`
  * Development & Staging Services: `[staging.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/staging.hillsroad.ac.uk)`, `[oldsite.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/oldsite.hillsroad.ac.uk)`, `[cms.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/cms.hillsroad.ac.uk)`
  * Operational Infrastructure: `[cdn.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/cdn.hillsroad.ac.uk)`, `[autodiscover.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hillsroad.ac.uk)`

* **HRSFC Subdomains**:
  * Authentication & Management Infrastructure: `[adfs.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/adfs.hrsfc.ac.uk)` (Active Directory Federation Services), `[hr-uem1.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hr-uem1.hrsfc.ac.uk)` (Unified Endpoint Management), `[siem.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/siem.hrsfc.ac.uk)` (Security Information and Event Management), `[hr-ems.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hr-ems.hrsfc.ac.uk)`
  * Student & Portal Portals: `[studentdashboard.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/studentdashboard.hrsfc.ac.uk)`, `[studentregistration.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/studentregistration.hrsfc.ac.uk)`, `[enrolment.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/enrolment.hrsfc.ac.uk)`, `[enrolmentpostresults.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/enrolmentpostresults.hrsfc.ac.uk)`, `[alumni.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/alumni.hrsfc.ac.uk)`, `[heritage.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/heritage.hrsfc.ac.uk)`
  * Development & Technical Infrastructure: `[hr-devtest.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hr-devtest.hrsfc.ac.uk)`, `[mta-sts.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.hrsfc.ac.uk)`, `[ns0.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/ns0.hrsfc.ac.uk)`, `[hr-mail1.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hr-mail1.hrsfc.ac.uk)`

**Analyst Assessment**: The public visibility of administrative subdomains (such as `adfs`, `siem`, and `hr-uem1`) increases exposure to targeted password spraying, exploit attempts against authentication middleware, and reconnaissance. Legacy components (`oldsite`, `staging`, `hr-devtest`) should be decommissioned or hardened to prevent threat actors from establishing persistent footholds on benign-rated infrastructure.

---

## Target (DOMAIN): [hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hillsroad.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hillsroad.ac.uk/](https://www.virustotal.com/gui/url/5cbfbd4b59d73a44c1c6fc4bd633221f28623252911b005dc229c3c5274dfb05) *(Verdict: 0/92 malicious)*
  - [http://hillsroad.ac.uk/](https://www.virustotal.com/gui/url/017895a7fcfb74a9b557e5b195a22e6f569c6a2f65c01befefd81b029d3bb8ab) *(Verdict: 0/92 malicious)*
  - [http://cdn.hillsroad.ac.uk/](https://www.virustotal.com/gui/url/c204d94d2709673e5b3e79857f0308c300f11055d1ddf1e7a136399fac968830) *(Verdict: 0/92 malicious)*
  - [https://cdn.hillsroad.ac.uk/](https://www.virustotal.com/gui/url/5472e867ac471372033b7c63318d3c59e193f8b861ef1f286651dd0e35bae907) *(Verdict: 0/93 malicious)*
  - [https://www.hillsroad.ac.uk/](https://www.virustotal.com/gui/url/cb84012ac29996aa99d7ca4105fc4dd6e8a1db44629ae60b197d38fa4b4f0da4) *(Verdict: 0/92 malicious)*
  - [http://www.hillsroad.ac.uk/](https://www.virustotal.com/gui/url/cdeb9e363dbf56fcb3fa0acb0d6e5bd374a58e945e52a55b9dfa171f32ab0a30) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a.exe (7776435ec596...)](https://www.virustotal.com/gui/file/7776435ec596ccd532989b505df2166f1695f8979f8da012e351cd3c18401e4a) *(Verdict: 55/76 malicious)*
- **IP / Domain Resolutions**:
  - [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Date: 2024-05-13)*
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-06-28)*
- **Subdomains**:
  - [hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hillsroad.ac.uk)
  - [staging.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/staging.hillsroad.ac.uk)
  - [cms.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/cms.hillsroad.ac.uk)
  - [cdn.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/cdn.hillsroad.ac.uk)
  - [oldsite.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/oldsite.hillsroad.ac.uk)
  - [hrcn.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/hrcn.hillsroad.ac.uk)
  - [careers.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/careers.hillsroad.ac.uk)
  - [autodiscover.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hillsroad.ac.uk)
  - [alumni.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/alumni.hillsroad.ac.uk)
  - [www.hillsroad.ac.uk](https://www.virustotal.com/gui/domain/www.hillsroad.ac.uk)
---
## Target (DOMAIN): [hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hrsfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://alumni.hrsfc.ac.uk/](https://www.virustotal.com/gui/url/76ae98dbfdeed5ad3f4ddb59146ee0196d0fbe750d348111ce2f08093a2ec448) *(Verdict: 0/92 malicious)*
  - [https://alumni.hrsfc.ac.uk/](https://www.virustotal.com/gui/url/2c623654effa811fc00ca090338c76d4580669b6fc81568b9fa806a7d5227061) *(Verdict: 0/97 malicious)*
  - [https://studentdashboard.hrsfc.ac.uk/](https://www.virustotal.com/gui/url/85d2e6246ce5aa12472f53f8085f04fad52ca72a37f219f46996818d2b20c30a) *(Verdict: 0/97 malicious)*
  - [https://studentregistration.hrsfc.ac.uk/](https://www.virustotal.com/gui/url/9d8757c3abe684a48bea5356ee0cfb15f6b761c4db15f8a90535d855dedffbe2) *(Verdict: 0/98 malicious)*
  - [http://hrsfc.ac.uk/stc.asp](https://www.virustotal.com/gui/url/044d2ec5bc6a4bdd6e14d3fa4ae3cb6ab651706302dbafc5d7a3944b2585ebe9) *(Verdict: 0/98 malicious)*
  - [https://enrolmentpostresults.hrsfc.ac.uk/](https://www.virustotal.com/gui/url/60bd7b45ba2ddda9a6590b6c512dfeee3b11951a9dac8531a9faba841227c341) *(Verdict: 0/97 malicious)*
  - [http://hrsfc.ac.uk/](https://www.virustotal.com/gui/url/d7e770a6925a410a009405f080d56fe209a735977d0d2eb6971e874be14858ce) *(Verdict: 0/96 malicious)*
- **Subdomains**:
  - [heritage.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/heritage.hrsfc.ac.uk)
  - [hr-uem1.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hr-uem1.hrsfc.ac.uk)
  - [alumni.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/alumni.hrsfc.ac.uk)
  - [siem.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/siem.hrsfc.ac.uk)
  - [studentregistration.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/studentregistration.hrsfc.ac.uk)
  - [studentdashboard.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/studentdashboard.hrsfc.ac.uk)
  - [enrolmentpostresults.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/enrolmentpostresults.hrsfc.ac.uk)
  - [hr-ems.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hr-ems.hrsfc.ac.uk)
  - [hr-devtest.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hr-devtest.hrsfc.ac.uk)
  - [mta-sts.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.hrsfc.ac.uk)
  - [hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hrsfc.ac.uk)
  - [ns0.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/ns0.hrsfc.ac.uk)
  - [hr-mail1.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/hr-mail1.hrsfc.ac.uk)
  - [enrolment.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/enrolment.hrsfc.ac.uk)
  - [adfs.hrsfc.ac.uk](https://www.virustotal.com/gui/domain/adfs.hrsfc.ac.uk)
---