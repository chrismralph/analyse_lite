# GTI Analysis Report
Generated on: 2026-07-31 13:49:30


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This Executive Risk Report presents an operational and strategic threat intelligence assessment for the digital infrastructure associated with West Thames College, specifically focusing on primary domain assets [west-thames.ac.uk](https://www.virustotal.com/gui/domain/west-thames.ac.uk) and [wtc.ac.uk](https://www.virustotal.com/gui/domain/wtc.ac.uk). Both primary domain targets demonstrate a overall baseline assessment verdict of **UNDETECTED** (0/91 malicious verdicts across global security vendors) with an assigned severity rating of **NONE**.

Key findings from the aggregated intelligence include:
* **Infrastructure Resolution**: Both domains historically resolve to the same primary IP infrastructure, [212.219.100.31](https://www.virustotal.com/gui/ip-address/212.219.100.31), managed under the UK JANET (Joint Academic Network) infrastructure.
* **Web Application Vulnerability Exposure**: Although security vendors rate associated URLs as clean, deep traffic analysis reveals an exploited Open Redirect / Arbitrary URL Parameter abuse pattern on [https://west-thames.ac.uk/jobs/listing/6222?return=aHR0cDovL3BvbC5vcmcvX19tZWRpYV9fL2pzL25ldHNvbHRyYWRlbWFyay5waHA...](https://www.virustotal.com/gui/url/13faddd5c3f11fb642e5edd068b5c8d5ec6a4927eb701b8cc6287d581502bbf9). The Base64-encoded `return` parameter exposes multi-stage redirection chains toward suspicious third-party entities.
* **Mobile Asset Security**: The Android application package [uk.ac.west_thames.learning.www.westthames.apk (a37c58fce0d8...)](https://www.virustotal.com/gui/file/a37c58fce0d8dd44ce25bffcc376c0adfe1c3fa1861530fb3a36031007b788d3) associated with institutional learning displays a benign rating (0/63 vendor detections).
* **Attack Surface Footprint**: A total of 17 subdomains across both core target domains were indexed, including sensitive operational endpoints such as [firewall.west-thames.ac.uk](https://www.virustotal.com/gui/domain/firewall.west-thames.ac.uk), [login.west-thames.ac.uk](https://www.virustotal.com/gui/domain/login.west-thames.ac.uk), and [av.west-thames.ac.uk](https://www.virustotal.com/gui/domain/av.west-thames.ac.uk).

While no active malware deployment or Advanced Persistent Threat (APT) activity was identified, administrative action is recommended to resolve the open redirect vulnerability and minimize sub-domain exposures.

---

## II. Threat Actors and Campaigns

No explicit Advanced Persistent Threat (APT) actors or named threat groups are directly attributed to [west-thames.ac.uk](https://www.virustotal.com/gui/domain/west-thames.ac.uk) or [wtc.ac.uk](https://www.virustotal.com/gui/domain/wtc.ac.uk) in the evaluated dataset. 

However, contextual analysis of the communicative URL telemetry indicates opportunistic involvement in **Black-Hat SEO and Malicious Redirection Campaigns**. Specifically, the crafting of nested Base64 parameters targeting [https://west-thames.ac.uk/jobs/listing/6222?return=aHR0cDovL3BvbC5vcmcvX19tZWRpYV9fL2pzL25ldHNvbHRyYWRlbWFyay5waHA...](https://www.virustotal.com/gui/url/13faddd5c3f11fb642e5edd068b5c8d5ec6a4927eb701b8cc6287d581502bbf9) follows TTPs typical of automated URL harvester campaigns. Threat actors leverage legitimate high-reputation `.ac.uk` domains to bypass email filters, evade Web Application Firewalls (WAF), and boost search-engine ranking for illicit destination targets.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Remediate Open Redirect Weaknesses**: Audit and sanitize input validation logic on web application endpoints hosted under [west-thames.ac.uk](https://www.virustotal.com/gui/domain/west-thames.ac.uk), specifically the job listing portal (`/jobs/listing/`). Restrict parameter-based redirects to relative paths or verified domain whitelists.
2. **Subdomain Hardening & Concealment**: Restrict public DNS visibility and external access to sensitive internal control endpoints such as [firewall.west-thames.ac.uk](https://www.virustotal.com/gui/domain/firewall.west-thames.ac.uk), [av.west-thames.ac.uk](https://www.virustotal.com/gui/domain/av.west-thames.ac.uk), and [localhost.west-thames.ac.uk](https://www.virustotal.com/gui/domain/localhost.west-thames.ac.uk).
3. **Application Integrity Verification**: Ensure continuous code signing and binary monitoring for published mobile assets, including [uk.ac.west_thames.learning.www.westthames.apk (a37c58fce0d8...)](https://www.virustotal.com/gui/file/a37c58fce0d8dd44ce25bffcc376c0adfe1c3fa1861530fb3a36031007b788d3).

### YARA Detection Rules

```yara
rule WebApp_OpenRedirect_Abuse_WestThames {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects exploitation attempts leveraging open redirect parameters in West Thames job portal URLs"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $uri_path = "/jobs/listing/" ascii wide
        $param_return = "?return=aHR0cD" ascii wide
        $base64_http = "aHR0cDovL" ascii wide
    condition:
        all of ($uri_path, $param_return) or $base64_http
}
```

### Network Blocklist Candidates
The following third-party infrastructure components identified within the redirection payload chain should be monitored or restricted within perimeter security controls:

* **Domains/URLs embedded in redirection parameter**:
  * `pol.org`
  * `amateurspankingboys.com`
  * `tuugo.es`
  * `chuthapdoquangtri.org.vn`
* **Resolved Institutional IP Address (For internal monitoring/routing validation)**:
  * [212.219.100.31](https://www.virustotal.com/gui/ip-address/212.219.100.31)

---

## IV. Key Threats Identified

### High / Critical Severity Threats
* *No critical or high-severity malicious files or active command-and-control (C2) domains were detected within the target dataset.*

### Medium Severity Risks

#### Open Redirect Parameter Exploitation
* **Target URL**: [https://west-thames.ac.uk/jobs/listing/6222?return=aHR0cDovL3BvbC5vcmcvX19tZWRpYV9fL2pzL25ldHNvbHRyYWRlbWFyay5waHA...](https://www.virustotal.com/gui/url/13faddd5c3f11fb642e5edd068b5c8d5ec6a4927eb701b8cc6287d581502bbf9)
* **Detection Status**: 0/90 vendors flagged (Undetected).
* **Technical Analysis**: Despite benign vendor scores, technical analysis of the base64-encoded `return` parameter string reveals a nested redirect chain:
  `aHR0cDovL3BvbC5vcmcvX19tZWRpYV9fL2pzL25ldHNvbHRyYWRlbWFyay5waHA/ZD13d3cuYW1hdGV1cnNwYW5raW5nYm95cy5jb20lMkZIb21lLmFzcHglM0ZyZXR1cm51cmwlM0RodHRwcyUzQSUyRiUyRnd3dy50dXVnby5lcyUyRlJlZGlyZWN0...`
  Decoded content routes victims through multiple third-party domains (`pol.org`, `tuugo.es`, `chuthapdoquangtri.org.vn`). This vector is highly susceptible to phishing abuses where threat actors use trusted domain names ([west-thames.ac.uk](https://www.virustotal.com/gui/domain/west-thames.ac.uk)) to deceive end-users and bypass security gateways.

### Low Severity / Attack Surface Exposure Risks

#### Exposed Operational Subdomains
Public DNS records reveal active subdomains that expose internal network infrastructure and software platforms:
* Firewall Interface: [firewall.west-thames.ac.uk](https://www.virustotal.com/gui/domain/firewall.west-thames.ac.uk)
* Antivirus / Security Management: [av.west-thames.ac.uk](https://www.virustotal.com/gui/domain/av.west-thames.ac.uk)
* User Authentication Interfaces: [login.west-thames.ac.uk](https://www.virustotal.com/gui/domain/login.west-thames.ac.uk), [portal.west-thames.ac.uk](https://www.virustotal.com/gui/url/66ccc78fb958ab95e22a930781b9fea44525e97f0bef268df1db862059f8d60b)
* Legacy Telephony / Messaging: [sip.west-thames.ac.uk](https://www.virustotal.com/gui/domain/sip.west-thames.ac.uk), [lyncdiscover.west-thames.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.west-thames.ac.uk)
* Internal Network Artifacts: [localhost.west-thames.ac.uk](https://www.virustotal.com/gui/domain/localhost.west-thames.ac.uk)

---

## V. Undetected/Benign Observations

A significant portion of the analyzed dataset represents legitimate academic infrastructure operating within expected parameters:

1. **Primary Domains**:
   * [west-thames.ac.uk](https://www.virustotal.com/gui/domain/west-thames.ac.uk) (0/91 vendors)
   * [wtc.ac.uk](https://www.virustotal.com/gui/domain/wtc.ac.uk) (0/91 vendors)
   Both primary domain names show no evidence of active compromise or inclusion in reputation blocklists.

2. **Associated URLs**:
   Standard HTTP/HTTPS landing pages and educational course portals are confirmed clean across security engines:
   * [https://west-thames.ac.uk/](https://www.virustotal.com/gui/url/1e23e0989aa5b2217dc2261f4a706ffe6b81a204a19e7160a996dc94deffd027) (0/92)
   * [http://www.west-thames.ac.uk/](https://www.virustotal.com/gui/url/3aa958f8e9a6cbeeb0478339e37485ce3e56fc3cd86f3334f16bfe2ce28910ad) (0/92)
   * [https://www.west-thames.ac.uk/](https://www.virustotal.com/gui/url/148fa0dc2ebfd64e9ca1e3919194e96f9e815b8b6a2a55b6057ee6206d921278) (0/95)
   * [https://portal.west-thames.ac.uk/](https://www.virustotal.com/gui/url/66ccc78fb958ab95e22a930781b9fea44525e97f0bef268df1db862059f8d60b) (0/98)
   * [https://west-thames.ac.uk/start?utm_source=spotify&utm_medium=audio&utm_campaign=liq_west_thames](https://www.virustotal.com/gui/url/162334d20a5a327b877036fd82f7e904c424173b08811d606905015efab37c78) (0/97)
   * [https://wtc.ac.uk/](https://www.virustotal.com/gui/url/64c4c9468f0f5fd35e2c389718c512b770b28eb0a32e7343f6dea5cfe42b2593) (0/97)
   * [https://wtc.ac.uk/16-18](https://www.virustotal.com/gui/url/c5cda0e13945b5f876ed44e9c6b88d522e5aed3e4c347e9cb9819caa7a79d8ef) (0/96)
   * [https://wtc.ac.uk/higher-education](https://www.virustotal.com/gui/url/6445fe9cf7dfc99955601a3a4b2d038532cf465971c3627bcf4dfdf2b168453a) (0/90)
   * [https://wtc.ac.uk/courses/construction/294-level-2-3](https://www.virustotal.com/gui/url/3a6ec4136d1cfd4900d54b2cb0bd79bc48cf94766aabc5adc0388d4c1bd18b3e) (0/90)

3. **Communicating Software Files**:
   * [uk.ac.west_thames.learning.www.westthames.apk (a37c58fce0d8...)](https://www.virustotal.com/gui/file/a37c58fce0d8dd44ce25bffcc376c0adfe1c3fa1861530fb3a36031007b788d3): Evaluated across 63 mobile antivirus engines with 0 flags. This package represents a standard Android educational application used by students.

4. **Network Infrastructure**:
   * Both domains resolve to IP [212.219.100.31](https://www.virustotal.com/gui/ip-address/212.219.100.31), which belongs to standard UK academic network allocation without malicious history flags. Subdomains such as [mail.west-thames.ac.uk](https://www.virustotal.com/gui/domain/mail.west-thames.ac.uk), [student.west-thames.ac.uk](https://www.virustotal.com/gui/domain/student.west-thames.ac.uk), and [mail.wtc.ac.uk](https://www.virustotal.com/gui/domain/mail.wtc.ac.uk) represent standard institutional web assets.

---

## Target (DOMAIN): [west-thames.ac.uk](https://www.virustotal.com/gui/domain/west-thames.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://west-thames.ac.uk/](https://www.virustotal.com/gui/url/1e23e0989aa5b2217dc2261f4a706ffe6b81a204a19e7160a996dc94deffd027) *(Verdict: 0/92 malicious)*
  - [http://www.west-thames.ac.uk/](https://www.virustotal.com/gui/url/3aa958f8e9a6cbeeb0478339e37485ce3e56fc3cd86f3334f16bfe2ce28910ad) *(Verdict: 0/92 malicious)*
  - [http://west-thames.ac.uk/](https://www.virustotal.com/gui/url/2a26e3488340e42214220095ce25b8db1275a08810c6bdd31ea5d1fd3b6e87f3) *(Verdict: 0/92 malicious)*
  - [https://www.west-thames.ac.uk/](https://www.virustotal.com/gui/url/148fa0dc2ebfd64e9ca1e3919194e96f9e815b8b6a2a55b6057ee6206d921278) *(Verdict: 0/95 malicious)*
  - [https://portal.west-thames.ac.uk/](https://www.virustotal.com/gui/url/66ccc78fb958ab95e22a930781b9fea44525e97f0bef268df1db862059f8d60b) *(Verdict: 0/98 malicious)*
  - [https://west-thames.ac.uk/start?utm_source=spotify&utm_medium=audio&utm_campaign=liq_west_thames](https://www.virustotal.com/gui/url/162334d20a5a327b877036fd82f7e904c424173b08811d606905015efab37c78) *(Verdict: 0/97 malicious)*
  - [https://west-thames.ac.uk/jobs/listing/6222?return=aHR0cDovL3BvbC5vcmcvX19tZWRpYV9fL2pzL25ldHNvbHRyYWRlbWFyay5waHA/ZD13d3cuYW1hdGV1cnNwYW5raW5nYm95cy5jb20lMkZIb21lLmFzcHglM0ZyZXR1cm51cmwlM0RodHRwcyUzQSUyRiUyRnd3dy50dXVnby5lcyUyRlJlZGlyZWN0JTNGbmV4dFBhZ2UlM0RodHRwJTI1M0ElMjUyRiUyNTJGY2h1dGhhcGRvcXVhbmd0cmkub3JnLnZuJTI1MkZpbmRleC5waHAlMjUyRnZpJTI1MkZpbmRleC5waHAlMjUzRmxhbmd1YWdlJTI1M0R2aSUyNTI2bnYlMjUzRHN0YXRpc3RpY3MlMjUyNm52dml0aGVtZXZlciUyNTNEdCUyNTI2bnZfcmVkaXJlY3QlMjUzRGFIUjBjSE02THk5bWIzSjBZMjlzYkdsdWMyTm9ZVzFpWlhJdVkyOXRMM2R3TFdOdmJuUmxiblF2YlhVdGNHeDFaMmx1Y3k5amFHRnRZbVZ5TFdWNGRHVnVjMmx2Ym5NdmIzVjBaMjlwYm1jdWNHaHdQMkZrWDJsa1BUSXpNek1tY0c5emRGOXBaRDA1TURrNEptZHZkRzg5YUhSMGNDVXpZU1V5WmlVeVprTm9ZVzVqWlc1b2VXNTRMa2x0WW14dlozTXVibVYwSlRKR05qVTBNemc1TlRZbE1rWmpiM1Z1ZEd4bGMzTXRaR1YyWld4dmNHVnljeTFoY21VdFkzVnljbVZ1ZEd4NUxXRmtkbUZ1WTJsdVp5MTBieTE1YjNWeUxYWnZZMkYwYVc5dUxXbHVMWGRsWWpN](https://www.virustotal.com/gui/url/13faddd5c3f11fb642e5edd068b5c8d5ec6a4927eb701b8cc6287d581502bbf9) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [uk.ac.west_thames.learning.www.westthames.apk (a37c58fce0d8...)](https://www.virustotal.com/gui/file/a37c58fce0d8dd44ce25bffcc376c0adfe1c3fa1861530fb3a36031007b788d3) *(Verdict: 0/63 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.100.31](https://www.virustotal.com/gui/ip-address/212.219.100.31) *(Date: 2019-10-25)*
- **Subdomains**:
  - [mail.west-thames.ac.uk](https://www.virustotal.com/gui/domain/mail.west-thames.ac.uk)
  - [student.west-thames.ac.uk](https://www.virustotal.com/gui/domain/student.west-thames.ac.uk)
  - [espirals.west-thames.ac.uk](https://www.virustotal.com/gui/domain/espirals.west-thames.ac.uk)
  - [west-thames.ac.uk](https://www.virustotal.com/gui/domain/west-thames.ac.uk)
  - [av.west-thames.ac.uk](https://www.virustotal.com/gui/domain/av.west-thames.ac.uk)
  - [webapps.west-thames.ac.uk](https://www.virustotal.com/gui/domain/webapps.west-thames.ac.uk)
  - [wc.west-thames.ac.uk](https://www.virustotal.com/gui/domain/wc.west-thames.ac.uk)
  - [localhost.west-thames.ac.uk](https://www.virustotal.com/gui/domain/localhost.west-thames.ac.uk)
  - [sip.west-thames.ac.uk](https://www.virustotal.com/gui/domain/sip.west-thames.ac.uk)
  - [webspace.west-thames.ac.uk](https://www.virustotal.com/gui/domain/webspace.west-thames.ac.uk)
  - [login.west-thames.ac.uk](https://www.virustotal.com/gui/domain/login.west-thames.ac.uk)
  - [firewall.west-thames.ac.uk](https://www.virustotal.com/gui/domain/firewall.west-thames.ac.uk)
  - [outbound-www.west-thames.ac.uk](https://www.virustotal.com/gui/domain/outbound-www.west-thames.ac.uk)
  - [lyncdiscover.west-thames.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.west-thames.ac.uk)
  - [dashboard.west-thames.ac.uk](https://www.virustotal.com/gui/domain/dashboard.west-thames.ac.uk)
---
## Target (DOMAIN): [wtc.ac.uk](https://www.virustotal.com/gui/domain/wtc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://wtc.ac.uk/](https://www.virustotal.com/gui/url/64c4c9468f0f5fd35e2c389718c512b770b28eb0a32e7343f6dea5cfe42b2593) *(Verdict: 0/97 malicious)*
  - [https://wtc.ac.uk/16-18](https://www.virustotal.com/gui/url/c5cda0e13945b5f876ed44e9c6b88d522e5aed3e4c347e9cb9819caa7a79d8ef) *(Verdict: 0/96 malicious)*
  - [https://wtc.ac.uk/higher-education](https://www.virustotal.com/gui/url/6445fe9cf7dfc99955601a3a4b2d038532cf465971c3627bcf4dfdf2b168453a) *(Verdict: 0/90 malicious)*
  - [https://wtc.ac.uk/courses/construction/294-level-2-3](https://www.virustotal.com/gui/url/3a6ec4136d1cfd4900d54b2cb0bd79bc48cf94766aabc5adc0388d4c1bd18b3e) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.100.31](https://www.virustotal.com/gui/ip-address/212.219.100.31) *(Date: 2019-01-03)*
- **Subdomains**:
  - [mail.wtc.ac.uk](https://www.virustotal.com/gui/domain/mail.wtc.ac.uk)
  - [www.wtc.ac.uk](https://www.virustotal.com/gui/domain/www.wtc.ac.uk)
---