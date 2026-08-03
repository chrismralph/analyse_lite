# GTI Analysis Report
Generated on: 2026-07-31 13:20:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Date of Report:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Targets:** Target Domains [`ceruk.ac.uk`](https://www.virustotal.com/gui/domain/ceruk.ac.uk) & [`nfer.ac.uk`](https://www.virustotal.com/gui/domain/nfer.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on target domains belonging to the UK educational and research ecosystem: [`ceruk.ac.uk`](https://www.virustotal.com/gui/domain/ceruk.ac.uk) (Culture, Education and Research UK domain registry) and [`nfer.ac.uk`](https://www.virustotal.com/gui/domain/nfer.ac.uk) (National Foundation for Educational Research).

While direct security vendor scans categorise both apex domains as **UNDETECTED** (0/91 malicious vendor verdicts) with an overall severity rating of **NONE**, contextual graph analysis reveals significant operational security risks. Infrastructure belonging to [`nfer.ac.uk`](https://www.virustotal.com/gui/domain/nfer.ac.uk) has active communication channels linked with high-severity malicious payloads and dropped binary artifacts. 

Specifically, three distinct malware binaries—with vendor detection rates as high as **57/77**—have been identified actively communicating with or being dropped by endpoints linked to [`nfer.ac.uk`](https://www.virustotal.com/gui/domain/nfer.ac.uk). This suggests that while the root institutional websites are clean, legitimate academic infrastructure may be compromised, proxied, or abused as command-and-control (C2) secondary channels, malware staging vectors, or data exfiltration points.

---

## II. Threat Actors and Campaigns

While no specific threat actor group (e.g., APT or organized cybercrime group) or campaign name is explicitly attributed within the raw dataset, the Tactics, Techniques, and Procedures (TTPs) observed indicate opportunistic or targeted exploitation of legitimate educational infrastructure:

1. **Infrastructure Abuse / C2 Proxying:**
   Threat actors frequently target trusted academic networks (`.ac.uk`) due to their high domain reputation, which allows malicious egress traffic to bypass standard network security filtering. The presence of high-conviction malicious files communicating with [`nfer.ac.uk`](https://www.virustotal.com/gui/domain/nfer.ac.uk) indicates that threat actors may be exploiting unpatched web applications, open redirects, or compromised user sessions on subdomains.

2. **Payload Delivery & Staging:**
   The identification of dropped files such as [`drop/975aa609554883afaa3532f77d2 (145ae1860a46...)`](https://www.virustotal.com/gui/file/145ae1860a462248986d9d2fded3215344cae08880fa775710b18e02eec322dd) and [`drop/a39f9b85be2455ee2b72832213d (69373cb4b374...)`](https://www.virustotal.com/gui/file/69373cb4b374af20e656a764b059f7229f3b44eb9a45cc1e1e47693e131add38) points to multi-stage loader activity. This technique is designed to evade initial boundary controls by dropping secondary payloads post-compromise.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint & Perimeter Blocking:** Immediately block all communication to the identified malicious binary hashes across Endpoint Detection and Response (EDR) platforms and Secure Web Gateways (SWG).
2. **Infrastructure Auditing:** Perform an urgent forensic audit on web servers hosting [`nfer.ac.uk`](https://www.virustotal.com/gui/domain/nfer.ac.uk) services, specifically examining web server access logs for anomalous POST requests or unauthorized file drops matching the identified file hashes.
3. **Network Boundary Controls:** Monitor and restrict outbound/inbound traffic to historical resolution IPs associated with the targeted domains during incident windows, specifically inspecting traffic routed to [`89.31.210.141`](https://www.virustotal.com/gui/ip-address/89.31.210.141).

### YARA Detection Rules
The following draft YARA rule is designed to detect executable payloads linked to these specific threat artifacts on enterprise endpoints:

```yara
rule ThreatIntel_Malicious_Academic_Communicating_Payloads {
    meta:
        description = "Detects malicious dropped and communicating binaries associated with academic domain abuse"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        reference = "GTI Analysis Report"
    strings:
        // Key binary markers / specific dropped artifact signatures
        $hash_drop1 = { 14 5a e1 86 0a 46 22 48 98 6d 9d 2f de d3 21 53 }
        $hash_main  = { 3e b2 59 c4 f7 ec 11 24 d7 73 f7 13 79 83 d5 fb }
        $hash_drop2 = { 69 37 3c b4 b3 74 af 20 e6 56 a7 64 b0 59 f7 22 }
        $domain_ref = "nfer.ac.uk" ascii wide
    condition:
        uint16(0) == 0x5A4D and (any of ($hash_*) or $domain_ref)
}
```

### Network Blocklist Candidates
* **Malicious IP Candidates:**
  * [`104.17.99.18`](https://www.virustotal.com/gui/ip-address/104.17.99.18) (Cloudflare Resolution Node - Monitor/Inspect)
  * [`89.31.210.141`](https://www.virustotal.com/gui/ip-address/89.31.210.141) (Direct Domain Hosting IP - High Priority Review)

* **Associated High-Risk Domain & Subdomain Candidates:**
  * [`nfer.ac.uk`](https://www.virustotal.com/gui/domain/nfer.ac.uk) (Flagged for deeper traffic inspection due to communicating malware)

---

## IV. Key Threats Identified

The primary risk identified in this dataset comes from communicating and dropped malicious files linked to [`nfer.ac.uk`](https://www.virustotal.com/gui/domain/nfer.ac.uk). Below is the structured breakdown categorized by threat severity:

### Critical Severity

* **Payload Identifier:** [`3eb259c4f7ec (3eb259c4f7ec...)`](https://www.virustotal.com/gui/file/3eb259c4f7ec1124d773f7137983d5fb997cd020ce25be763ebf1f4b02bec0b2)
  * **Detection Verdict:** **57/77 Security Vendors Flagged As Malicious**
  * **Analysis:** This file represents the highest risk artifact in the dataset. It maintains active communication capabilities with institutional infrastructure. The high vendor detection ratio confirms high-conviction malicious behavior, likely acting as a Trojan loader or C2 beacon agent targeting or utilizing educational network endpoints.

### High Severity

* **Payload Identifier:** [`drop/a39f9b85be2455ee2b72832213d (69373cb4b374...)`](https://www.virustotal.com/gui/file/69373cb4b374af20e656a764b059f7229f3b44eb9a45cc1e1e47693e131add38)
  * **Detection Verdict:** **41/45 Security Vendors Flagged As Malicious**
  * **Analysis:** Identified as a dropped malware artifact. This payload is delivered directly onto host systems during execution of primary vectors, indicating multi-stage installation routines.

* **Payload Identifier:** [`drop/975aa609554883afaa3532f77d2 (145ae1860a46...)`](https://www.virustotal.com/gui/file/145ae1860a462248986d9d2fded3215344cae08880fa775710b18e02eec322dd)
  * **Detection Verdict:** **34/41 Security Vendors Flagged As Malicious**
  * **Analysis:** A secondary dropped artifact observed in connection with network communications involving [`nfer.ac.uk`](https://www.virustotal.com/gui/domain/nfer.ac.uk). It represents significant malicious intent and requires immediate quarantine upon detection on internal hosts.

---

## V. Undetected/Benign Observations

Multiple root domains, subdomains, and associated URLs returned a **0/9x UNDETECTED** verdict from security engines. These assets represent legitimate institutional services, web portals, survey platforms, and document repositories:

### 1. Root & Subdomains
* [`ceruk.ac.uk`](https://www.virustotal.com/gui/domain/ceruk.ac.uk) & [`www.ceruk.ac.uk`](https://www.virustotal.com/gui/domain/www.ceruk.ac.uk) — (0/91 vendors)
* [`servicedesk.nfer.ac.uk`](https://www.virustotal.com/gui/domain/servicedesk.nfer.ac.uk) — Internal/external IT support services endpoint.
* [`remote.nfer.ac.uk`](https://www.virustotal.com/gui/domain/remote.nfer.ac.uk) — Remote access portal (requires strict authentication monitoring).
* [`tracking.nfer.ac.uk`](https://www.virustotal.com/gui/domain/tracking.nfer.ac.uk), [`associates.nfer.ac.uk`](https://www.virustotal.com/gui/domain/associates.nfer.ac.uk), [`forms.nfer.ac.uk`](https://www.virustotal.com/gui/domain/forms.nfer.ac.uk)
* Developer & Assessment Subdomains: [`noa-tests-authoring.nfer.ac.uk`](https://www.virustotal.com/gui/domain/noa-tests-authoring.nfer.ac.uk), [`pio.nfer.ac.uk`](https://www.virustotal.com/gui/domain/pio.nfer.ac.uk), [`resources.nfer.ac.uk`](https://www.virustotal.com/gui/domain/resources.nfer.ac.uk), [`noa-learner.nfer.ac.uk`](https://www.virustotal.com/gui/domain/noa-learner.nfer.ac.uk), [`noa-admin.nfer.ac.uk`](https://www.virustotal.com/gui/domain/noa-admin.nfer.ac.uk), [`noa-cdn.nfer.ac.uk`](https://www.virustotal.com/gui/domain/noa-cdn.nfer.ac.uk), [`wgsm2019.nfer.ac.uk`](https://www.virustotal.com/gui/domain/wgsm2019.nfer.ac.uk), [`noa-tests.nfer.ac.uk`](https://www.virustotal.com/gui/domain/noa-tests.nfer.ac.uk), [`noa-ids.nfer.ac.uk`](https://www.virustotal.com/gui/domain/noa-ids.nfer.ac.uk), [`noa-api.nfer.ac.uk`](https://www.virustotal.com/gui/domain/noa-api.nfer.ac.uk).

### 2. Verified Benign Web Endpoints (0 Detection Verdicts)
The following URLs were evaluated and confirmed benign by vendors:
* [`https://nfer.ac.uk/`](https://www.virustotal.com/gui/url/916a29294f406da433b0021cb4a6bf24892dc7d49efdc6c2d472979dfcd5a139) (0/92)
* [`https://www.nfer.ac.uk/`](https://www.virustotal.com/gui/url/af84186bc36d8c2c1c3eb1a2904ee81437d57c84187103481f3a12ab3b93a5b2) (0/92)
* [`http://careers.nfer.ac.uk/`](https://www.virustotal.com/gui/url/326a5e082c0b0d664cdf91da3ff1e0f320874c1a89b0003b00587cf9912ca602) (0/91)
* [`http://www.nfer.ac.uk/`](https://www.virustotal.com/gui/url/d54c35c325c982f1df534121a68f11870b982cd37adc93860d7ab2834cf7b519) (0/92)
* [`http://news.nfer.ac.uk/`](https://www.virustotal.com/gui/url/3aa7c12efb41653f4d250af5b3312ab5823f070257f00e4ac4aff4d1ad4d9feb) (0/93)
* [`https://www.resources.nfer.ac.uk/`](https://www.virustotal.com/gui/url/c328169fb3b18b26da2bd10a87cc2b22dc2b2dd9326bfbbc088b255e467febf2) (0/93)
* [`https://hub.nfer.ac.uk/`](https://www.virustotal.com/gui/url/d37c0271d4bc666e4e4d5e8a027bc17a638895f544f9e649356a00f242c1a6af) (0/93)
* [`http://nfer.ac.uk/`](https://www.virustotal.com/gui/url/a8dbb90112f25df5767a880411ecc63aa415addb5e6a70cd9f7c76082c6ded33) (0/92)
* [`https://noa.nfer.ac.uk/`](https://www.virustotal.com/gui/url/729e70849d2494aad8da7f99bb15536db72103ebea84af8666bf92e6e57cbd18) (0/95)
* [`http://nfer.ac.uk/publications/tel01`](https://www.virustotal.com/gui/url/9897fba20eb465e128934ae90b4415e51d121647e7ed4059430241ef958db1bc) (0/98)
* [`https://surveys.nfer.ac.uk/`](https://www.virustotal.com/gui/url/96ff2096c48effa7b0ba17394ca44b3c0a10367afc03565c2c8f871197d4f35a) (0/98)
* [`https://noa.dev.nfer.ac.uk/`](https://www.virustotal.com/gui/url/7b2213b4448370d1e13ce534897fbbbf1383a74f4fdb02e1165e2e71e755a34b) (0/98)
* [`https://www.administrators.nfer.ac.uk/`](https://www.virustotal.com/gui/url/7a5600b318b39c11de46ac7cce515a11219892ad7f2dc96df928b516f8862499) (0/98)
* [`https://careers.nfer.ac.uk/`](https://www.virustotal.com/gui/url/ec862ed579d4e327a5029f6f81c49f86b24af1891b04762dfef5df84cb88314f) (0/94)
* [`https://apps.nfer.ac.uk/`](https://www.virustotal.com/gui/url/fc28c5281b75a27ebbd3a769a700af1e8d9245c6d140eab2fcb7b110c725bb4a) (0/97)

**Assessment of Benign Endpoints:**  
While these public-facing URLs serve standard operational functions (such as hosting research publications, job portals, survey tools, and internal applications), security administrators should remain vigilant. Malicious files like [`3eb259c4f7ec (3eb259c4f7ec...)`](https://www.virustotal.com/gui/file/3eb259c4f7ec1124d773f7137983d5fb997cd020ce25be763ebf1f4b02bec0b2) often attempt to blend in with legitimate web traffic to these benign endpoints to evade detection.

---

## Target (DOMAIN): [ceruk.ac.uk](https://www.virustotal.com/gui/domain/ceruk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.ceruk.ac.uk](https://www.virustotal.com/gui/domain/www.ceruk.ac.uk)
---
## Target (DOMAIN): [nfer.ac.uk](https://www.virustotal.com/gui/domain/nfer.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nfer.ac.uk/](https://www.virustotal.com/gui/url/916a29294f406da433b0021cb4a6bf24892dc7d49efdc6c2d472979dfcd5a139) *(Verdict: 0/92 malicious)*
  - [https://www.nfer.ac.uk/](https://www.virustotal.com/gui/url/af84186bc36d8c2c1c3eb1a2904ee81437d57c84187103481f3a12ab3b93a5b2) *(Verdict: 0/92 malicious)*
  - [http://careers.nfer.ac.uk/](https://www.virustotal.com/gui/url/326a5e082c0b0d664cdf91da3ff1e0f320874c1a89b0003b00587cf9912ca602) *(Verdict: 0/91 malicious)*
  - [http://www.nfer.ac.uk/](https://www.virustotal.com/gui/url/d54c35c325c982f1df534121a68f11870b982cd37adc93860d7ab2834cf7b519) *(Verdict: 0/92 malicious)*
  - [http://news.nfer.ac.uk/](https://www.virustotal.com/gui/url/3aa7c12efb41653f4d250af5b3312ab5823f070257f00e4ac4aff4d1ad4d9feb) *(Verdict: 0/93 malicious)*
  - [https://www.resources.nfer.ac.uk/](https://www.virustotal.com/gui/url/c328169fb3b18b26da2bd10a87cc2b22dc2b2dd9326bfbbc088b255e467febf2) *(Verdict: 0/93 malicious)*
  - [https://hub.nfer.ac.uk/](https://www.virustotal.com/gui/url/d37c0271d4bc666e4e4d5e8a027bc17a638895f544f9e649356a00f242c1a6af) *(Verdict: 0/93 malicious)*
  - [http://nfer.ac.uk/](https://www.virustotal.com/gui/url/a8dbb90112f25df5767a880411ecc63aa415addb5e6a70cd9f7c76082c6ded33) *(Verdict: 0/92 malicious)*
  - [https://noa.nfer.ac.uk/](https://www.virustotal.com/gui/url/729e70849d2494aad8da7f99bb15536db72103ebea84af8666bf92e6e57cbd18) *(Verdict: 0/95 malicious)*
  - [http://nfer.ac.uk/publications/tel01](https://www.virustotal.com/gui/url/9897fba20eb465e128934ae90b4415e51d121647e7ed4059430241ef958db1bc) *(Verdict: 0/98 malicious)*
  - [https://surveys.nfer.ac.uk/](https://www.virustotal.com/gui/url/96ff2096c48effa7b0ba17394ca44b3c0a10367afc03565c2c8f871197d4f35a) *(Verdict: 0/98 malicious)*
  - [https://noa.dev.nfer.ac.uk/](https://www.virustotal.com/gui/url/7b2213b4448370d1e13ce534897fbbbf1383a74f4fdb02e1165e2e71e755a34b) *(Verdict: 0/98 malicious)*
  - [https://www.administrators.nfer.ac.uk/](https://www.virustotal.com/gui/url/7a5600b318b39c11de46ac7cce515a11219892ad7f2dc96df928b516f8862499) *(Verdict: 0/98 malicious)*
  - [https://careers.nfer.ac.uk/](https://www.virustotal.com/gui/url/ec862ed579d4e327a5029f6f81c49f86b24af1891b04762dfef5df84cb88314f) *(Verdict: 0/94 malicious)*
  - [https://apps.nfer.ac.uk/](https://www.virustotal.com/gui/url/fc28c5281b75a27ebbd3a769a700af1e8d9245c6d140eab2fcb7b110c725bb4a) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [drop/975aa609554883afaa3532f77d2 (145ae1860a46...)](https://www.virustotal.com/gui/file/145ae1860a462248986d9d2fded3215344cae08880fa775710b18e02eec322dd) *(Verdict: 34/41 malicious)*
  - [3eb259c4f7ec (3eb259c4f7ec...)](https://www.virustotal.com/gui/file/3eb259c4f7ec1124d773f7137983d5fb997cd020ce25be763ebf1f4b02bec0b2) *(Verdict: 57/77 malicious)*
  - [drop/a39f9b85be2455ee2b72832213d (69373cb4b374...)](https://www.virustotal.com/gui/file/69373cb4b374af20e656a764b059f7229f3b44eb9a45cc1e1e47693e131add38) *(Verdict: 41/45 malicious)*
- **IP / Domain Resolutions**:
  - [104.17.99.18](https://www.virustotal.com/gui/ip-address/104.17.99.18) *(Date: 2023-10-06)*
  - [89.31.210.141](https://www.virustotal.com/gui/ip-address/89.31.210.141) *(Date: 2019-10-14)*
- **Subdomains**:
  - [servicedesk.nfer.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.nfer.ac.uk)
  - [remote.nfer.ac.uk](https://www.virustotal.com/gui/domain/remote.nfer.ac.uk)
  - [tracking.nfer.ac.uk](https://www.virustotal.com/gui/domain/tracking.nfer.ac.uk)
  - [associates.nfer.ac.uk](https://www.virustotal.com/gui/domain/associates.nfer.ac.uk)
  - [forms.nfer.ac.uk](https://www.virustotal.com/gui/domain/forms.nfer.ac.uk)
  - [noa-tests-authoring.nfer.ac.uk](https://www.virustotal.com/gui/domain/noa-tests-authoring.nfer.ac.uk)
  - [pio.nfer.ac.uk](https://www.virustotal.com/gui/domain/pio.nfer.ac.uk)
  - [resources.nfer.ac.uk](https://www.virustotal.com/gui/domain/resources.nfer.ac.uk)
  - [noa-learner.nfer.ac.uk](https://www.virustotal.com/gui/domain/noa-learner.nfer.ac.uk)
  - [noa-admin.nfer.ac.uk](https://www.virustotal.com/gui/domain/noa-admin.nfer.ac.uk)
  - [noa-cdn.nfer.ac.uk](https://www.virustotal.com/gui/domain/noa-cdn.nfer.ac.uk)
  - [wgsm2019.nfer.ac.uk](https://www.virustotal.com/gui/domain/wgsm2019.nfer.ac.uk)
  - [noa-tests.nfer.ac.uk](https://www.virustotal.com/gui/domain/noa-tests.nfer.ac.uk)
  - [noa-ids.nfer.ac.uk](https://www.virustotal.com/gui/domain/noa-ids.nfer.ac.uk)
  - [noa-api.nfer.ac.uk](https://www.virustotal.com/gui/domain/noa-api.nfer.ac.uk)
---