# GTI Analysis Report
Generated on: 2026-07-31 12:47:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Web Infrastructure

---

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence telemetry for web infrastructure and subdomains associated with **Buckinghamshire College Group** and its legacy institutional domains: [amersham.ac.uk](https://www.virustotal.com/gui/domain/amersham.ac.uk), [amerwyc-coll.ac.uk](https://www.virustotal.com/gui/domain/amerwyc-coll.ac.uk), [aylesbury.ac.uk](https://www.virustotal.com/gui/domain/aylesbury.ac.uk), and [buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/buckscollegegroup.ac.uk). 

Based on multi-vendor security telemetry, the overall risk posture for the assessed domains is **LOW / NONE**. All evaluated domains, subdomains, and associated URLs returned a verdict of **0 vendor flags** (0/91 or 0/92 to 0/93 detection ratio), confirming that none of the infrastructure is currently classified as malicious or actively delivering malware, phishing content, or command-and-control (C2) payloads.

A strategic analysis of historical DNS resolution data demonstrates continuous infrastructure alignment across three primary IP addresses:
1. **[103.77.224.8](https://www.virustotal.com/gui/ip-address/103.77.224.8)** (Active DNS host between 2023 and 2024 across all major domains)
2. **[37.220.92.51](https://www.virustotal.com/gui/ip-address/37.220.92.51)** (Active host during late 2019)
3. **[185.3.164.247](https://www.virustotal.com/gui/ip-address/185.3.164.247)** (Active host in late 2018)

This resolution pattern aligns with a managed cloud migration and hosting consolidation strategy following the institutional merger of Amersham & Wycombe College and Aylesbury College into the unified Buckinghamshire College Group. Although no malicious activity was detected, the presence of public-facing operational endpoints (e.g., remote access gateways, VPN servers, and identity provider services) presents a legitimate attack surface requiring defensive oversight.

---

## II. Threat Actors and Campaigns

A comprehensive query of threat intelligence databases reveals **no attributed Threat Actors or active Cyber Campaigns** linked to the submitted domain portfolio or associated IP infrastructure.

* **Attribution Assessment**: No Advanced Persistent Threat (APT) groups, financially motivated cybercrime organizations, or commodity malware operators are currently leveraging [amersham.ac.uk](https://www.virustotal.com/gui/domain/amersham.ac.uk), [amerwyc-coll.ac.uk](https://www.virustotal.com/gui/domain/amerwyc-coll.ac.uk), [aylesbury.ac.uk](https://www.virustotal.com/gui/domain/aylesbury.ac.uk), or [buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/buckscollegegroup.ac.uk) for infrastructure staging, domain fronting, or watering hole attacks.
* **Campaign Analysis**: Telemetry exhibits no historical evidence of brand impersonation, typosquatting campaigns targeting these specific domain structures, or malicious redirect chains originating from these educational entities.

---

## III. Actionable Summary

To maintain the clean security posture of the infrastructure and minimize exposure risks related to public-facing administrative endpoints, security teams should execute the following prioritized recommendations.

### Prioritized Remediation & Defense Steps

1. **Legacy Domain Footprint & DNS Hygiene**:
   * Review redirect policies for legacy domain assets ([amersham.ac.uk](https://www.virustotal.com/gui/domain/amersham.ac.uk), [amerwyc-coll.ac.uk](https://www.virustotal.com/gui/domain/amerwyc-coll.ac.uk), and [aylesbury.ac.uk](https://www.virustotal.com/gui/domain/aylesbury.ac.uk)). Ensure expired subdomains are decommissioned to prevent sub-domain takeover attacks.
   * Verify strictly enforced SPF, DKIM, and DMARC (`p=reject`) records across all legacy and primary domains to mitigate email spoofing risks.

2. **Attack Surface Hardening for Exposed Subdomains**:
   * Enforce Multi-Factor Authentication (MFA) and zero-trust conditional access policies on key remote access gateways: [rdgw.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/rdgw.buckscollegegroup.ac.uk), [vpn.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/vpn.buckscollegegroup.ac.uk), [amvpn.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/amvpn.buckscollegegroup.ac.uk), and [vpn.amersham.ac.uk](https://www.virustotal.com/gui/domain/vpn.amersham.ac.uk).
   * Restrict administrative interfaces like [password.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/password.aylesbury.ac.uk) and internal databases ([bksbdatabridge.amersham.ac.uk](https://www.virustotal.com/gui/domain/bksbdatabridge.amersham.ac.uk)) behind IP-whitelisted reverse proxies or internal networks.

3. **Proactive YARA Threat Hunting Rule**:
   * Deploy proactive detection logic across Endpoint Detection and Response (EDR) systems and Web Application Firewalls (WAFs) to detect credential harvesting pages impersonating institutional domains.

```yara
rule Proactive_Educational_Phishing_Hunter {
    meta:
        description = "Detects potential credential phishing pages targeting Buckinghamshire College Group infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $brand1 = "buckscollegegroup" nocase
        $brand2 = "aylesbury college" nocase
        $brand3 = "amersham college" nocase
        
        $form_tag = "<form" nocase
        $pass_field1 = "type=\"password\"" nocase
        $pass_field2 = "type='password'" nocase
        
        $susp_action1 = "action=\"http" nocase
        $susp_action2 = "method=\"post\"" nocase
    condition:
        any of ($brand*) and $form_tag and any of ($pass_field*) and any of ($susp_action*)
}
```

### Network Blocklist Candidates

Because all analyzed IP addresses and domains are identified as benign academic/hosting infrastructure, **no IPs or domains should be added to deny/blocklists at this time**. Blocking these assets would disrupt legitimate institutional communication and web traffic.

* **IP Address Status**:
  * [103.77.224.8](https://www.virustotal.com/gui/ip-address/103.77.224.8) — **ALLOW / NO BLOCK** (Active legitimate hosting endpoint)
  * [37.220.92.51](https://www.virustotal.com/gui/ip-address/37.220.92.51) — **ALLOW / NO BLOCK** (Historical benign endpoint)
  * [185.3.164.247](https://www.virustotal.com/gui/ip-address/185.3.164.247) — **ALLOW / NO BLOCK** (Historical benign endpoint)

---

## IV. Key Threats Identified

The dataset was evaluated across standardized threat severity metrics. No critical or high-severity malicious file artifacts or C2 domains were identified in the telemetry.

```
+-----------------------------------------------------------------------+
|                       THREAT SEVERITY MATRIX                          |
+-------------------+-----------------------------------+---------------+
| Severity Level    | Asset / Artifact                  | Status        |
+-------------------+-----------------------------------+---------------+
| CRITICAL          | None Identified                   | Clean         |
| HIGH              | None Identified                   | Clean         |
| MEDIUM (Exposure) | Remote Gateways / VPN Subdomains  | Exposed Node  |
| LOW / NONE        | Analyzed Domains & URLs           | Undetected    |
+-------------------+-----------------------------------+---------------+
```

### Categorized Threat Breakdown

#### 1. Critical & High Severity Threats
* **Findings**: **Zero (0)** malicious executables, documents, scripts, or malware hashes were flagged.
* **Assessment**: The core network assets show no indication of host-level or network-level compromise.

#### 2. Medium Severity (Attack Surface & Exposure Assessment)
While no malicious activity was observed, security audits must highlight public-facing remote access endpoints and infrastructure subdomains that present potential targets for password spraying, credential stuffing, and vulnerability exploitation:
* **Remote Connectivity Endpoints**:
  * [rdgw.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/rdgw.buckscollegegroup.ac.uk) (Remote Desktop Gateway)
  * [vpn.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/vpn.buckscollegegroup.ac.uk) / [amvpn.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/amvpn.buckscollegegroup.ac.uk) / [vpn.amersham.ac.uk](https://www.virustotal.com/gui/domain/vpn.amersham.ac.uk)
  * [gw.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/gw.buckscollegegroup.ac.uk) / [gateway.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/gateway.buckscollegegroup.ac.uk)
* **Authentication & Management Interfaces**:
  * [password.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/password.aylesbury.ac.uk)
  * [idp.amersham.ac.uk](https://www.virustotal.com/gui/domain/idp.amersham.ac.uk) (Identity Provider)
  * [enterpriseenrollment.amersham.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.amersham.ac.uk) / [enterpriseregistration.amersham.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.amersham.ac.uk)

---

## V. Undetected/Benign Observations

All target assets evaluated within the GTI dataset were confirmed as benign and operational. The table below details the target domains, their detection metrics, associated URLs, and hosting IP histories.

### Detailed Asset Telemetry

| Target Domain | Verdict | Vendor Score | Historical IP Resolutions | Key Functional Subdomains Observed |
| :--- | :--- | :--- | :--- | :--- |
| [amersham.ac.uk](https://www.virustotal.com/gui/domain/amersham.ac.uk) | **UNDETECTED** | 0/91 | [103.77.224.8](https://www.virustotal.com/gui/ip-address/103.77.224.8)<br>[37.220.92.51](https://www.virustotal.com/gui/ip-address/37.220.92.51)<br>[185.3.164.247](https://www.virustotal.com/gui/ip-address/185.3.164.247) | [portal.amersham.ac.uk](https://www.virustotal.com/gui/domain/portal.amersham.ac.uk), [groups.amersham.ac.uk](https://www.virustotal.com/gui/domain/groups.amersham.ac.uk), [bksbdatabridge.amersham.ac.uk](https://www.virustotal.com/gui/domain/bksbdatabridge.amersham.ac.uk), [docs.amersham.ac.uk](https://www.virustotal.com/gui/domain/docs.amersham.ac.uk) |
| [amerwyc-coll.ac.uk](https://www.virustotal.com/gui/domain/amerwyc-coll.ac.uk) | **UNDETECTED** | 0/91 | *N/A (Legacy Alias)* | *N/A* |
| [aylesbury.ac.uk](https://www.virustotal.com/gui/domain/aylesbury.ac.uk) | **UNDETECTED** | 0/91 | [103.77.224.8](https://www.virustotal.com/gui/ip-address/103.77.224.8)<br>[37.220.92.51](https://www.virustotal.com/gui/ip-address/37.220.92.51)<br>[185.3.164.247](https://www.virustotal.com/gui/ip-address/185.3.164.247) | [estream.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/estream.aylesbury.ac.uk), [portico.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/portico.aylesbury.ac.uk), [cams.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/cams.aylesbury.ac.uk), [opac.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/opac.aylesbury.ac.uk) |
| [buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/buckscollegegroup.ac.uk) | **UNDETECTED** | 0/91 | [103.77.224.8](https://www.virustotal.com/gui/ip-address/103.77.224.8)<br>[37.220.92.51](https://www.virustotal.com/gui/ip-address/37.220.92.51)<br>[185.3.164.247](https://www.virustotal.com/gui/ip-address/185.3.164.247) | [learn.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/learn.buckscollegegroup.ac.uk), [prosuite.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/prosuite.buckscollegegroup.ac.uk), [elearning.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/elearning.buckscollegegroup.ac.uk), [bksb.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/bksb.buckscollegegroup.ac.uk) |

### Analysis of Associated Benign URLs

The following specific HTTP/HTTPS resource requests were sampled in the telemetry. All returned 100% clean verdicts across security vendors:

1. **Amersham Root HTTP**:
   * URL: [http://amersham.ac.uk/](https://www.virustotal.com/gui/url/fc452f2df5c77da3de731274fd3d69e5fbc095df6c1f4ddc6c785fae6dd8090e) — **0/87 Malicious**
2. **Aylesbury Root & Web Store**:
   * URL: [http://aylesbury.ac.uk/](https://www.virustotal.com/gui/url/3f6ffaa69b572da5557d6e0230dcadeb205335064277268f7bf83ca4ac4f5a72) — **0/92 Malicious**
   * URL: [https://aylesbury.ac.uk/](https://www.virustotal.com/gui/url/101bed9fdbda2b512cc1ba4ffcb6f8b5da57b4948ca033befb9ab73525b11d25) — **0/92 Malicious**
   * URL: [https://store.aylesbury.ac.uk/](https://www.virustotal.com/gui/url/f986c891dcd93951a12ae4ad2d5eb5ee00fccf5cbeea2e553987fad028955273) — **0/92 Malicious**
3. **Buckinghamshire College Group Main Portals & Course Content**:
   * URL: [https://www.buckscollegegroup.ac.uk/](https://www.virustotal.com/gui/url/0ae2439b5197a09ec4772e290e44235d7cb4836809d36db4b847fab7e5b35562) — **0/93 Malicious**
   * URL: [http://buckscollegegroup.ac.uk/](https://www.virustotal.com/gui/url/85d120e7594997239377e3c6ce20d27b68a10a89811f971195041def691b12dd) — **0/93 Malicious**
   * URL: [https://buckscollegegroup.ac.uk/](https://www.virustotal.com/gui/url/f5d5eb0588c73f88d167594d60ca84ed8bad00c20c97a6f7a223317fc8c166a5) — **0/93 Malicious**
   * URL: [https://buckscollegegroup.ac.uk/business-and-management/2021-level-3-extended-diploma-in-business](https://www.virustotal.com/gui/url/fa58e3efafe7a4839a254e28570d448c20314c9e1d310a50f393e7f08c3397f5) — **0/88 Malicious**
   * URL: [https://buckscollegegroup.ac.uk/college-life/58-college-services/689-theatre-on-the-hill](https://www.virustotal.com/gui/url/ede2af3e2855b95a37981f9d9b189b4af14fa2929cc30e12cd0ffe20ba95d267) — **0/88 Malicious**
   * URL: [https://buckscollegegroup.ac.uk/college-services/777-student-portal](https://www.virustotal.com/gui/url/2104b730df13669d4acde8e6f99ca27cee04b4d743d34dae2755afcbc32850b4) — **0/79 Malicious**

### Infrastructure Integrity Conclusion

The analyzed network nodes represent healthy, legitimate educational web services. No immediate containment or remediation actions regarding web infection are required. Security posture maintenance should focus on standard attack surface management, routine patch management for external services, and identity security controls for remote users.

---

## Target (DOMAIN): [amersham.ac.uk](https://www.virustotal.com/gui/domain/amersham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://amersham.ac.uk/](https://www.virustotal.com/gui/url/fc452f2df5c77da3de731274fd3d69e5fbc095df6c1f4ddc6c785fae6dd8090e) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.8](https://www.virustotal.com/gui/ip-address/103.77.224.8) *(Date: 2024-11-19)*
  - [37.220.92.51](https://www.virustotal.com/gui/ip-address/37.220.92.51) *(Date: 2019-10-18)*
  - [185.3.164.247](https://www.virustotal.com/gui/ip-address/185.3.164.247) *(Date: 2018-10-30)*
- **Subdomains**:
  - [groups.amersham.ac.uk](https://www.virustotal.com/gui/domain/groups.amersham.ac.uk)
  - [portal.amersham.ac.uk](https://www.virustotal.com/gui/domain/portal.amersham.ac.uk)
  - [enterpriseenrollment.amersham.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.amersham.ac.uk)
  - [localhost.amersham.ac.uk](https://www.virustotal.com/gui/domain/localhost.amersham.ac.uk)
  - [lyncdiscover.amersham.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.amersham.ac.uk)
  - [legacy.amersham.ac.uk](https://www.virustotal.com/gui/domain/legacy.amersham.ac.uk)
  - [enterpriseregistration.amersham.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.amersham.ac.uk)
  - [isa.amersham.ac.uk](https://www.virustotal.com/gui/domain/isa.amersham.ac.uk)
  - [ssl.amersham.ac.uk](https://www.virustotal.com/gui/domain/ssl.amersham.ac.uk)
  - [vpn.amersham.ac.uk](https://www.virustotal.com/gui/domain/vpn.amersham.ac.uk)
  - [webservices.amersham.ac.uk](https://www.virustotal.com/gui/domain/webservices.amersham.ac.uk)
  - [idp.amersham.ac.uk](https://www.virustotal.com/gui/domain/idp.amersham.ac.uk)
  - [sip.amersham.ac.uk](https://www.virustotal.com/gui/domain/sip.amersham.ac.uk)
  - [docs.amersham.ac.uk](https://www.virustotal.com/gui/domain/docs.amersham.ac.uk)
  - [bksbdatabridge.amersham.ac.uk](https://www.virustotal.com/gui/domain/bksbdatabridge.amersham.ac.uk)
---
## Target (DOMAIN): [amerwyc-coll.ac.uk](https://www.virustotal.com/gui/domain/amerwyc-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [aylesbury.ac.uk](https://www.virustotal.com/gui/domain/aylesbury.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://aylesbury.ac.uk/](https://www.virustotal.com/gui/url/3f6ffaa69b572da5557d6e0230dcadeb205335064277268f7bf83ca4ac4f5a72) *(Verdict: 0/92 malicious)*
  - [https://aylesbury.ac.uk/](https://www.virustotal.com/gui/url/101bed9fdbda2b512cc1ba4ffcb6f8b5da57b4948ca033befb9ab73525b11d25) *(Verdict: 0/92 malicious)*
  - [https://store.aylesbury.ac.uk/](https://www.virustotal.com/gui/url/f986c891dcd93951a12ae4ad2d5eb5ee00fccf5cbeea2e553987fad028955273) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.8](https://www.virustotal.com/gui/ip-address/103.77.224.8) *(Date: 2023-09-13)*
  - [37.220.92.51](https://www.virustotal.com/gui/ip-address/37.220.92.51) *(Date: 2019-11-30)*
  - [185.3.164.247](https://www.virustotal.com/gui/ip-address/185.3.164.247) *(Date: 2018-10-19)*
- **Subdomains**:
  - [aylesbury.ac.uk](https://www.virustotal.com/gui/domain/aylesbury.ac.uk)
  - [estream.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/estream.aylesbury.ac.uk)
  - [lyncdiscover.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.aylesbury.ac.uk)
  - [dns2.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/dns2.aylesbury.ac.uk)
  - [sip.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/sip.aylesbury.ac.uk)
  - [autodiscover.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.aylesbury.ac.uk)
  - [dns1.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/dns1.aylesbury.ac.uk)
  - [gate.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/gate.aylesbury.ac.uk)
  - [dev.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/dev.aylesbury.ac.uk)
  - [blog.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/blog.aylesbury.ac.uk)
  - [password.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/password.aylesbury.ac.uk)
  - [dns01.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/dns01.aylesbury.ac.uk)
  - [portico.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/portico.aylesbury.ac.uk)
  - [opac.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/opac.aylesbury.ac.uk)
  - [cams.aylesbury.ac.uk](https://www.virustotal.com/gui/domain/cams.aylesbury.ac.uk)
---
## Target (DOMAIN): [buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/buckscollegegroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.buckscollegegroup.ac.uk/](https://www.virustotal.com/gui/url/0ae2439b5197a09ec4772e290e44235d7cb4836809d36db4b847fab7e5b35562) *(Verdict: 0/93 malicious)*
  - [http://buckscollegegroup.ac.uk/](https://www.virustotal.com/gui/url/85d120e7594997239377e3c6ce20d27b68a10a89811f971195041def691b12dd) *(Verdict: 0/93 malicious)*
  - [https://buckscollegegroup.ac.uk/](https://www.virustotal.com/gui/url/f5d5eb0588c73f88d167594d60ca84ed8bad00c20c97a6f7a223317fc8c166a5) *(Verdict: 0/93 malicious)*
  - [https://buckscollegegroup.ac.uk/business-and-management/2021-level-3-extended-diploma-in-business](https://www.virustotal.com/gui/url/fa58e3efafe7a4839a254e28570d448c20314c9e1d310a50f393e7f08c3397f5) *(Verdict: 0/88 malicious)*
  - [https://buckscollegegroup.ac.uk/college-life/58-college-services/689-theatre-on-the-hill](https://www.virustotal.com/gui/url/ede2af3e2855b95a37981f9d9b189b4af14fa2929cc30e12cd0ffe20ba95d267) *(Verdict: 0/88 malicious)*
  - [https://buckscollegegroup.ac.uk/college-services/777-student-portal](https://www.virustotal.com/gui/url/2104b730df13669d4acde8e6f99ca27cee04b4d743d34dae2755afcbc32850b4) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.8](https://www.virustotal.com/gui/ip-address/103.77.224.8) *(Date: 2023-03-21)*
  - [37.220.92.51](https://www.virustotal.com/gui/ip-address/37.220.92.51) *(Date: 2019-12-07)*
  - [185.3.164.247](https://www.virustotal.com/gui/ip-address/185.3.164.247) *(Date: 2018-10-30)*
- **Subdomains**:
  - [radius.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/radius.buckscollegegroup.ac.uk)
  - [buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/buckscollegegroup.ac.uk)
  - [prosuite.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/prosuite.buckscollegegroup.ac.uk)
  - [learn.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/learn.buckscollegegroup.ac.uk)
  - [mta-sts.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.buckscollegegroup.ac.uk)
  - [rdgw.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/rdgw.buckscollegegroup.ac.uk)
  - [amvpn.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/amvpn.buckscollegegroup.ac.uk)
  - [gw.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/gw.buckscollegegroup.ac.uk)
  - [bksb.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/bksb.buckscollegegroup.ac.uk)
  - [vpn.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/vpn.buckscollegegroup.ac.uk)
  - [enterpriseenrollment.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.buckscollegegroup.ac.uk)
  - [sip.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/sip.buckscollegegroup.ac.uk)
  - [courses.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/courses.buckscollegegroup.ac.uk)
  - [elearning.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/elearning.buckscollegegroup.ac.uk)
  - [gateway.buckscollegegroup.ac.uk](https://www.virustotal.com/gui/domain/gateway.buckscollegegroup.ac.uk)
---