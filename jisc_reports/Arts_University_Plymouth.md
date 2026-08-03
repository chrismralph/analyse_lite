# GTI Analysis Report
Generated on: 2026-07-31 12:45:50


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report

**Date**: July 31, 2026  
**Prepared by**: Senior Cyber Threat Intelligence Analyst  
**Subject**: Infrastructure & Risk Assessment for Arts University Plymouth (AUP) Domain Ecosystem

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across the digital ecosystem of Arts University Plymouth (formerly Plymouth College of Art). The assessment covered primary and legacy domain assets, including [aup.ac.uk](https://www.virustotal.com/gui/domain/aup.ac.uk), [fablabplymouth.ac.uk](https://www.virustotal.com/gui/domain/fablabplymouth.ac.uk), [pca.ac.uk](https://www.virustotal.com/gui/domain/pca.ac.uk), [pcad.ac.uk](https://www.virustotal.com/gui/domain/pcad.ac.uk), and [plymouthart.ac.uk](https://www.virustotal.com/gui/domain/plymouthart.ac.uk).

While all direct domain verdicts are currently classified as **UNDETECTED** (0/91 flags across security vendors), telemetry reveals significant operational risk stemming from malicious endpoints actively communicating with institutional infrastructure. Specifically, a high-severity malicious executable—[C:\Users\<USER>\AppData\Local\Temp\tldkjals.exe (c6efe4160e2d...)](https://www.virustotal.com/gui/file/c6efe4160e2d5734f624aa8ae6073b0f862bd9fb772e38f2dce5e3bedfe854e2)—with a **46/72** vendor detection ratio, was identified establishing active contact with [plymouthart.ac.uk](https://www.virustotal.com/gui/domain/plymouthart.ac.uk). 

Analysis of infrastructure telemetry reveals substantial historical IP convergence (e.g., shared hosting via [194.80.135.58](https://www.virustotal.com/gui/ip-address/194.80.135.58) and Vercel infrastructure [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21)). Legacy domain migration (from `pcad` to `pca`, `plymouthart`, and ultimately `aup`) presents an expanded attack surface. The presence of single-sign-on (SSO), self-service password reset ([ssprmfa.aup.ac.uk](https://www.virustotal.com/gui/domain/ssprmfa.aup.ac.uk)), virtual desktop ([citrix.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/citrix.plymouthart.ac.uk)), and mobile device management ([jamf.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/jamf.plymouthart.ac.uk)) subdomains underscores the necessity of strict perimeter controls to prevent credential harvesting or secondary execution leverage.

---

## II. Threat Actors and Campaigns

No explicit Threat Actors or named Campaigns were attributed directly within the analyzed GTI dataset. However, behavioral patterns and artifact interactions point to clear operational tactics, techniques, and procedures (TTPs):

* **Execution from Temporary Paths**: The file [C:\Users\<USER>\AppData\Local\Temp\tldkjals.exe (c6efe4160e2d...)](https://www.virustotal.com/gui/file/c6efe4160e2d5734f624aa8ae6073b0f862bd9fb772e38f2dce5e3bedfe854e2) executes from user-level `%TEMP%` directories. This is a common TTP used by commodity trojans, infostealers, and loaders to bypass standard permissions before escalating privileges.
* **Abuse of Trusted Academic Infrastructure**: Malware contacting benign academic infrastructure such as [plymouthart.ac.uk](https://www.virustotal.com/gui/domain/plymouthart.ac.uk) often indicates either command-and-control (C2) communication masking, domain fronting, or malicious payload distribution hosted on compromised university subdomains/assets.
* **Targeting Legacy Domains**: As organizations rebrand, older domains like [plymouthart.ac.uk](https://www.virustotal.com/gui/domain/plymouthart.ac.uk) and [pca.ac.uk](https://www.virustotal.com/gui/domain/pca.ac.uk) may suffer from reduced security monitoring compared to primary domains like [aup.ac.uk](https://www.virustotal.com/gui/domain/aup.ac.uk), making them attractive targets for adversary infrastructure squatting or compromise.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Isolation & Incident Response**: Immediately query EDR and SIEM tools for any process execution involving the hash [C:\Users\<USER>\AppData\Local\Temp\tldkjals.exe (c6efe4160e2d...)](https://www.virustotal.com/gui/file/c6efe4160e2d5734f624aa8ae6073b0f862bd9fb772e38f2dce5e3bedfe854e2) or file path execution matching `*\AppData\Local\Temp\tldkjals.exe`. Isolate impacted hosts immediately.
2. **Subdomain Infrastructure Audit**: Conduct a thorough audit of all subdomains associated with [plymouthart.ac.uk](https://www.virustotal.com/gui/domain/plymouthart.ac.uk) (such as [portal.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/portal.plymouthart.ac.uk) and [citrix.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/citrix.plymouthart.ac.uk)) to ensure legacy endpoints are not serving malware or proxying threat actor traffic.
3. **Network Boundary Rules**: Implement egress traffic controls restricting process execution from temporary user directories (`AppData\Local\Temp`) from communicating with external or legacy network zones.

### YARA Rule Syntax

The following rule is drafted to detect instances of the malicious executable associated with this investigation:

```yara
rule Executable_Malicious_Temp_Communication {
    meta:
        description = "Detects malicious executable tldkjals.exe communicating with educational infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "c6efe4160e2d5734f624aa8ae6073b0f862bd9fb772e38f2dce5e3bedfe854e2"
        severity = "High"
    strings:
        $s1 = "tldkjals.exe" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and $s1
}
```

### Network Blocklist Candidates

While primary domain spaces belong to the educational institution, specific resolution points and communicating paths require heightened logging, monitoring, or containment:

* **High-Risk Communicating Artifact**:
  * [C:\Users\<USER>\AppData\Local\Temp\tldkjals.exe (c6efe4160e2d...)](https://www.virustotal.com/gui/file/c6efe4160e2d5734f624aa8ae6073b0f862bd9fb772e38f2dce5e3bedfe854e2)
* **Associated Historical IPs for Inspection**:
  * [194.80.135.58](https://www.virustotal.com/gui/ip-address/194.80.135.58) (Shared across legacy domains)
  * [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) (Vercel CDN Infrastructure)
  * [70.32.90.216](https://www.virustotal.com/gui/ip-address/70.32.90.216)
  * [216.70.112.33](https://www.virustotal.com/gui/ip-address/216.70.112.33)
  * [142.250.152.27](https://www.virustotal.com/gui/ip-address/142.250.152.27)
  * [142.250.152.26](https://www.virustotal.com/gui/ip-address/142.250.152.26)
  * [74.125.199.27](https://www.virustotal.com/gui/ip-address/74.125.199.27)
  * [172.253.113.26](https://www.virustotal.com/gui/ip-address/172.253.113.26)

---

## IV. Key Threats Identified

### High Severity Threats

* **File Name / Path**: `C:\Users\<USER>\AppData\Local\Temp\tldkjals.exe`
* **File Hash & Link**: [C:\Users\<USER>\AppData\Local\Temp\tldkjals.exe (c6efe4160e2d...)](https://www.virustotal.com/gui/file/c6efe4160e2d5734f624aa8ae6073b0f862bd9fb772e38f2dce5e3bedfe854e2)
* **Detection Ratio**: 46/72 (Highly Malicious)
* **Impact & Context**: This binary was observed actively attempting or establishing communication with the domain [plymouthart.ac.uk](https://www.virustotal.com/gui/domain/plymouthart.ac.uk). Executables operating out of user-level `%TEMP%` paths without legitimate administrative installation patterns indicate drive-by downloads, malicious email attachment staging, or secondary payload drop actions. 

---

## V. Undetected/Benign Observations

### Domain Infrastructure Evaluation

All target domains reviewed evaluated as benign/undetected across major threat feeds, reflecting proper domain ownership and valid infrastructure status:

1. **[aup.ac.uk](https://www.virustotal.com/gui/domain/aup.ac.uk)** (Verdict: 0/91, Undetected)
   * Primary active domain for Arts University Plymouth.
   * Associated Web Resources:
     * [https://aup.ac.uk/](https://www.virustotal.com/gui/url/23bc2f049e326452a00841991291ad28ca1d12a00359468a92cdd9bac1da7528) (0/92)
     * [http://aup.ac.uk/](https://www.virustotal.com/gui/url/ed3ffd5cf11ed420fab1fcb15e7cd033d41efa3efa04b85308855023a0fb816e) (0/92)
     * [https://www.aup.ac.uk/](https://www.virustotal.com/gui/url/2fdf70d32f8eb7223a57068df48f4c8cbd38758fd3d773e0d69d177245eb9fcd) (0/91)
     * [http://www.aup.ac.uk/](https://www.virustotal.com/gui/url/ac1a67f5b2b9e596e6797c5f54690dd2aa9c88290201d608d462aebcef2ecf64) (0/94)
   * Subdomain Analysis: Host essential student/staff portals ([students.aup.ac.uk](https://www.virustotal.com/gui/domain/students.aup.ac.uk), [staff.aup.ac.uk](https://www.virustotal.com/gui/domain/staff.aup.ac.uk)), MFA services ([ssprmfa.aup.ac.uk](https://www.virustotal.com/gui/domain/ssprmfa.aup.ac.uk)), and Content Management Systems ([cms.aup.ac.uk](https://www.virustotal.com/gui/domain/cms.aup.ac.uk), [cms-new.aup.ac.uk](https://www.virustotal.com/gui/domain/cms-new.aup.ac.uk), [staging.aup.ac.uk](https://www.virustotal.com/gui/domain/staging.aup.ac.uk)).

2. **[fablabplymouth.ac.uk](https://www.virustotal.com/gui/domain/fablabplymouth.ac.uk)** (Verdict: 0/91, Undetected)
   * Dedicated sub-entity domain associated with digital fabrication facilities.

3. **[pca.ac.uk](https://www.virustotal.com/gui/domain/pca.ac.uk)** (Verdict: 0/91, Undetected)
   * Legacy domain (Plymouth College of Art). Shares IP [194.80.135.58](https://www.virustotal.com/gui/ip-address/194.80.135.58).
   * Subdomains include administrative endpoints: [webmail.pca.ac.uk](https://www.virustotal.com/gui/domain/webmail.pca.ac.uk), [ssprmfa.pca.ac.uk](https://www.virustotal.com/gui/domain/ssprmfa.pca.ac.uk), [staff.pca.ac.uk](https://www.virustotal.com/gui/domain/staff.pca.ac.uk).

4. **[pcad.ac.uk](https://www.virustotal.com/gui/domain/pcad.ac.uk)** (Verdict: 0/91, Undetected)
   * Older legacy domain structure resolving to [194.80.0.0](https://www.virustotal.com/gui/ip-address/194.80.0.0) and [194.80.135.58](https://www.virustotal.com/gui/ip-address/194.80.135.58). Subdomains include [artifax.pcad.ac.uk](https://www.virustotal.com/gui/domain/artifax.pcad.ac.uk) and [webmail.pcad.ac.uk](https://www.virustotal.com/gui/domain/webmail.pcad.ac.uk).

5. **[plymouthart.ac.uk](https://www.virustotal.com/gui/domain/plymouthart.ac.uk)** (Verdict: 0/91, Undetected)
   * Legacy institutional domain hosting active student services ([classof2021.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/classof2021.plymouthart.ac.uk), [citrix.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/citrix.plymouthart.ac.uk), [jamf.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/jamf.plymouthart.ac.uk), [papercut.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/papercut.plymouthart.ac.uk)).
   * Associated Benign URLs:
     * [http://plymouthart.ac.uk/](https://www.virustotal.com/gui/url/fdd798ce4f359d89a9c89dd53f0e1fb8b327c4b8cba7e11ffaf0215738a3091a) (0/92)
     * [https://plymouthart.ac.uk/](https://www.virustotal.com/gui/url/aaa5aea8546e542b6f94a8a56e47c1dadaa518d423e8bb2f16e966b872d46de8) (0/92)
     * [https://somis.plymouthart.ac.uk/](https://www.virustotal.com/gui/url/98b3af1742766f8162f35d85113bf7c4194c1f382e6d6393eed3ecfe6c58e4ef) (0/97)
     * [https://classof2021.plymouthart.ac.uk/](https://www.virustotal.com/gui/url/58c73cfaaa19d57f8b8bafd37d1d359645e3dd3a270e8ffdc16b01530c961471) (0/96)

**Summary Observation**: While the domains themselves remain uncompromised from a reputation perspective, legacy subdomains present a critical attack surface vector due to their connection with high-severity malware artifacts like [C:\Users\<USER>\AppData\Local\Temp\tldkjals.exe (c6efe4160e2d...)](https://www.virustotal.com/gui/file/c6efe4160e2d5734f624aa8ae6073b0f862bd9fb772e38f2dce5e3bedfe854e2).

---

## Target (DOMAIN): [aup.ac.uk](https://www.virustotal.com/gui/domain/aup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://aup.ac.uk/](https://www.virustotal.com/gui/url/23bc2f049e326452a00841991291ad28ca1d12a00359468a92cdd9bac1da7528) *(Verdict: 0/92 malicious)*
  - [http://aup.ac.uk/](https://www.virustotal.com/gui/url/ed3ffd5cf11ed420fab1fcb15e7cd033d41efa3efa04b85308855023a0fb816e) *(Verdict: 0/92 malicious)*
  - [https://www.aup.ac.uk/](https://www.virustotal.com/gui/url/2fdf70d32f8eb7223a57068df48f4c8cbd38758fd3d773e0d69d177245eb9fcd) *(Verdict: 0/91 malicious)*
  - [http://www.aup.ac.uk/](https://www.virustotal.com/gui/url/ac1a67f5b2b9e596e6797c5f54690dd2aa9c88290201d608d462aebcef2ecf64) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Date: 2022-06-28)*
  - [194.80.135.58](https://www.virustotal.com/gui/ip-address/194.80.135.58) *(Date: 2022-06-28)*
- **Subdomains**:
  - [tracking.aup.ac.uk](https://www.virustotal.com/gui/domain/tracking.aup.ac.uk)
  - [hrefsst.aup.ac.uk](https://www.virustotal.com/gui/domain/hrefsst.aup.ac.uk)
  - [assets.aup.ac.uk](https://www.virustotal.com/gui/domain/assets.aup.ac.uk)
  - [aup.ac.uk](https://www.virustotal.com/gui/domain/aup.ac.uk)
  - [staging.aup.ac.uk](https://www.virustotal.com/gui/domain/staging.aup.ac.uk)
  - [ssprmfa.aup.ac.uk](https://www.virustotal.com/gui/domain/ssprmfa.aup.ac.uk)
  - [mbg.aup.ac.uk](https://www.virustotal.com/gui/domain/mbg.aup.ac.uk)
  - [makingfuturesarchive.aup.ac.uk](https://www.virustotal.com/gui/domain/makingfuturesarchive.aup.ac.uk)
  - [cms-new.aup.ac.uk](https://www.virustotal.com/gui/domain/cms-new.aup.ac.uk)
  - [lte.aup.ac.uk](https://www.virustotal.com/gui/domain/lte.aup.ac.uk)
  - [students.aup.ac.uk](https://www.virustotal.com/gui/domain/students.aup.ac.uk)
  - [staff.aup.ac.uk](https://www.virustotal.com/gui/domain/staff.aup.ac.uk)
  - [makingfutures.aup.ac.uk](https://www.virustotal.com/gui/domain/makingfutures.aup.ac.uk)
  - [clearing.aup.ac.uk](https://www.virustotal.com/gui/domain/clearing.aup.ac.uk)
  - [cms.aup.ac.uk](https://www.virustotal.com/gui/domain/cms.aup.ac.uk)
---
## Target (DOMAIN): [fablabplymouth.ac.uk](https://www.virustotal.com/gui/domain/fablabplymouth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [pca.ac.uk](https://www.virustotal.com/gui/domain/pca.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.80.135.58](https://www.virustotal.com/gui/ip-address/194.80.135.58) *(Date: 2019-12-07)*
- **Subdomains**:
  - [makingfuturesarchive.pca.ac.uk](https://www.virustotal.com/gui/domain/makingfuturesarchive.pca.ac.uk)
  - [blogs.pca.ac.uk](https://www.virustotal.com/gui/domain/blogs.pca.ac.uk)
  - [tracking.pca.ac.uk](https://www.virustotal.com/gui/domain/tracking.pca.ac.uk)
  - [dns2.pca.ac.uk](https://www.virustotal.com/gui/domain/dns2.pca.ac.uk)
  - [grads.pca.ac.uk](https://www.virustotal.com/gui/domain/grads.pca.ac.uk)
  - [webmail.pca.ac.uk](https://www.virustotal.com/gui/domain/webmail.pca.ac.uk)
  - [ssprmfa.pca.ac.uk](https://www.virustotal.com/gui/domain/ssprmfa.pca.ac.uk)
  - [staff.pca.ac.uk](https://www.virustotal.com/gui/domain/staff.pca.ac.uk)
  - [welcome.pca.ac.uk](https://www.virustotal.com/gui/domain/welcome.pca.ac.uk)
  - [students.pca.ac.uk](https://www.virustotal.com/gui/domain/students.pca.ac.uk)
  - [makingfutures.pca.ac.uk](https://www.virustotal.com/gui/domain/makingfutures.pca.ac.uk)
  - [lte.pca.ac.uk](https://www.virustotal.com/gui/domain/lte.pca.ac.uk)
  - [referral.pca.ac.uk](https://www.virustotal.com/gui/domain/referral.pca.ac.uk)
---
## Target (DOMAIN): [pcad.ac.uk](https://www.virustotal.com/gui/domain/pcad.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.80.0.0](https://www.virustotal.com/gui/ip-address/194.80.0.0) *(Date: 2019-09-29)*
  - [194.80.135.58](https://www.virustotal.com/gui/ip-address/194.80.135.58) *(Date: 2019-09-29)*
- **Subdomains**:
  - [www.pcad.ac.uk](https://www.virustotal.com/gui/domain/www.pcad.ac.uk)
  - [webmail.pcad.ac.uk](https://www.virustotal.com/gui/domain/webmail.pcad.ac.uk)
  - [playfestival.pcad.ac.uk](https://www.virustotal.com/gui/domain/playfestival.pcad.ac.uk)
  - [artifax.pcad.ac.uk](https://www.virustotal.com/gui/domain/artifax.pcad.ac.uk)
  - [dns2.pcad.ac.uk](https://www.virustotal.com/gui/domain/dns2.pcad.ac.uk)
  - [makingfutures.pcad.ac.uk](https://www.virustotal.com/gui/domain/makingfutures.pcad.ac.uk)
---
## Target (DOMAIN): [plymouthart.ac.uk](https://www.virustotal.com/gui/domain/plymouthart.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://plymouthart.ac.uk/](https://www.virustotal.com/gui/url/fdd798ce4f359d89a9c89dd53f0e1fb8b327c4b8cba7e11ffaf0215738a3091a) *(Verdict: 0/92 malicious)*
  - [https://plymouthart.ac.uk/](https://www.virustotal.com/gui/url/aaa5aea8546e542b6f94a8a56e47c1dadaa518d423e8bb2f16e966b872d46de8) *(Verdict: 0/92 malicious)*
  - [https://somis.plymouthart.ac.uk/](https://www.virustotal.com/gui/url/98b3af1742766f8162f35d85113bf7c4194c1f382e6d6393eed3ecfe6c58e4ef) *(Verdict: 0/97 malicious)*
  - [https://classof2021.plymouthart.ac.uk/](https://www.virustotal.com/gui/url/58c73cfaaa19d57f8b8bafd37d1d359645e3dd3a270e8ffdc16b01530c961471) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\tldkjals.exe (c6efe4160e2d...)](https://www.virustotal.com/gui/file/c6efe4160e2d5734f624aa8ae6073b0f862bd9fb772e38f2dce5e3bedfe854e2) *(Verdict: 46/72 malicious)*
- **IP / Domain Resolutions**:
  - [142.250.152.27](https://www.virustotal.com/gui/ip-address/142.250.152.27) *(Date: 2021-11-16)*
  - [74.125.199.27](https://www.virustotal.com/gui/ip-address/74.125.199.27) *(Date: 2021-11-16)*
  - [142.250.152.26](https://www.virustotal.com/gui/ip-address/142.250.152.26) *(Date: 2021-11-16)*
  - [172.253.113.26](https://www.virustotal.com/gui/ip-address/172.253.113.26) *(Date: 2021-11-16)*
  - [76.76.21.21](https://www.virustotal.com/gui/ip-address/76.76.21.21) *(Date: 2020-10-04)*
  - [70.32.90.216](https://www.virustotal.com/gui/ip-address/70.32.90.216) *(Date: 2019-10-15)*
  - [216.70.112.33](https://www.virustotal.com/gui/ip-address/216.70.112.33) *(Date: 2014-10-29)*
- **Subdomains**:
  - [plymouthart.ac.uk](https://www.virustotal.com/gui/domain/plymouthart.ac.uk)
  - [mytimetable-acc.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/mytimetable-acc.plymouthart.ac.uk)
  - [kimharrison.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/kimharrison.plymouthart.ac.uk)
  - [mx1.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/mx1.plymouthart.ac.uk)
  - [clearing.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/clearing.plymouthart.ac.uk)
  - [smtps.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/smtps.plymouthart.ac.uk)
  - [out.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/out.plymouthart.ac.uk)
  - [classof2021.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/classof2021.plymouthart.ac.uk)
  - [poczta.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/poczta.plymouthart.ac.uk)
  - [portal.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/portal.plymouthart.ac.uk)
  - [citrix.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/citrix.plymouthart.ac.uk)
  - [accman2.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/accman2.plymouthart.ac.uk)
  - [mdletest.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/mdletest.plymouthart.ac.uk)
  - [jamf.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/jamf.plymouthart.ac.uk)
  - [papercut.plymouthart.ac.uk](https://www.virustotal.com/gui/domain/papercut.plymouthart.ac.uk)
---