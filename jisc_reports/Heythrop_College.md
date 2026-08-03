# GTI Analysis Report
Generated on: 2026-07-31 13:09:28


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of Heythrop Academic Infrastructure

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Source Telemetry:** VirusTotal / Global Threat Intelligence (GTI) Aggregated Data  

---

### I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the core external network domains associated with the former Heythrop College (University of London): [heythrop.ac.uk](https://www.virustotal.com/gui/domain/heythrop.ac.uk) and [heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/heythropcollege.ac.uk). 

The evaluation aggregated security vendor intelligence, infrastructure relationships, historical IP address resolutions, and sub-domain topology. Across both domains and all associated endpoints, **0 out of 91+ security vendors** flagged any malicious activity, resulting in an overall assessment verdict of **UNDETECTED** and an assigned risk severity of **NONE**.

Both root domains share historical IP infrastructure within the UK Joint Academic Network (JANET), notably resolving to IP address [128.86.237.41](https://www.virustotal.com/gui/ip-address/128.86.237.41) as well as legacy resolution to [128.86.238.182](https://www.virustotal.com/gui/ip-address/128.86.238.182). While active malicious operations, command-and-control (C2) servers, or malware hosting were **not** detected in the current telemetry, legacy educational domains represent prime targets for domain hijacking, typosquatting, sub-domain takeover, and credential harvesting if DNS records and host infrastructure remain unmonitored following operational closures.

---

### II. Threat Actors and Campaigns

Based on current multi-engine threat telemetry, **no explicit Threat Actors or active Cyber Threat Campaigns** are linked to [heythrop.ac.uk](https://www.virustotal.com/gui/domain/heythrop.ac.uk) or [heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/heythropcollege.ac.uk). 

#### Threat Landscape & Strategic Analysis:
* **Target Vulnerability Profile:** Inactive or decommissioned academic infrastructure often suffers from decaying DNS hygiene, orphaned subdomains, and unmaintained web endpoints. Advanced Persistent Threat (APT) groups and opportunistic threat actors frequently hunt for dormant academic subdomains to conduct spear-phishing campaigns or leverage high-reputation domains (such as `.ac.uk` TLDs) to bypass secure email gateways (SEGs) and web content filters.
* **Potential Risk Vectors:** Subdomains like [helios-sandbox.heythrop.ac.uk](https://www.virustotal.com/gui/url/14407108937d1daa1945a510c42e36b28ccc110144ad199d3ad273e9d140f99d) and [mail.heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.heythropcollege.ac.uk) present elevated theoretical risk for takeover if CNAME/DNS records point to unallocated cloud resources or legacy mail servers.

---

### III. Actionable Summary

#### Prioritized Remediation & Defense Steps:
1. **DNS & Subdomain Hardening:** Audit all DNS zone files for [heythrop.ac.uk](https://www.virustotal.com/gui/domain/heythrop.ac.uk) and [heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/heythropcollege.ac.uk). Remove dangling DNS CNAME entries pointing to external hosting platforms to prevent Subdomain Takeover attacks.
2. **Email Authentication Deployment:** Ensure strict `SPF` (`v=spf1 -all`), `DKIM`, and `DMARC` (`p=reject`) policies are published across both domains to mitigate unauthorized email spoofing and phishing risks using legitimate academic identities.
3. **Infrastructure Sunsetting:** Deprecate host resolutions for historical infrastructure IPs such as [128.86.237.41](https://www.virustotal.com/gui/ip-address/128.86.237.41) and [128.86.238.182](https://www.virustotal.com/gui/ip-address/128.86.238.182) if the server assets are no longer operational.

#### Threat Hunting & Detection Syntax (YARA)
The following YARA rule can be deployed across endpoint monitoring (EDR) and network inspection systems to detect potential memory strings, file artifacts, or suspicious network traffic referencing these domain structures:

```yara
rule Hunt_Heythrop_Infrastructure_References {
    meta:
        description = "Detects IOC references to Heythrop domain infrastructure in memory or binary payloads"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_entity = "Heythrop Academic Network"

    strings:
        $dom1 = "heythrop.ac.uk" ascii wide nocase
        $dom2 = "heythropcollege.ac.uk" ascii wide nocase
        $sub1 = "helios-sandbox.heythrop.ac.uk" ascii wide nocase
        $sub2 = "mail.heythropcollege.ac.uk" ascii wide nocase
        $ip1 = "128.86.237.41" ascii wide
        $ip2 = "128.86.238.182" ascii wide

    condition:
        any of them
}
```

#### Network Blocklist & Sentinel Candidates:
*While currently rated as benign/undetected, monitoring network connections to the following domain assets and IPs is recommended during threat-hunting exercises to identify unauthorized operational legacy traffic:*

* **Domains:**
  * [heythrop.ac.uk](https://www.virustotal.com/gui/domain/heythrop.ac.uk)
  * [heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/heythropcollege.ac.uk)
  * [mail.heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.heythropcollege.ac.uk)
  * [help.heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/help.heythropcollege.ac.uk)
* **IP Addresses:**
  * [128.86.237.41](https://www.virustotal.com/gui/ip-address/128.86.237.41)
  * [128.86.238.182](https://www.virustotal.com/gui/ip-address/128.86.238.182)

---

### IV. Key Threats Identified

A granular categorization of identified threats based on engine detection metrics and telemetry analysis:

#### 1. Critical Severity Threats
* *No file hashes, malware samples, or active exploits met the threshold for Critical Severity in this dataset.*

#### 2. High Severity Threats
* *No high-severity malicious payloads, ransomware, or active C2 channels were identified.*

#### 3. Medium / Low Severity Threats (Attack Surface Vulnerability Exposure)
* **Legacy Endpoint & Sandbox Exposure:**  
  * **Target:** [https://helios-sandbox.heythrop.ac.uk/](https://www.virustotal.com/gui/url/14407108937d1daa1945a510c42e36b28ccc110144ad199d3ad273e9d140f99d)  
  * **Analysis:** The presence of an exposed test/sandbox subdomain infrastructure (`helios-sandbox`) poses operational security risks if development assets or debug features remain internet-facing without authentication.

---

### V. Undetected / Benign Observations

All evaluated domains, subdomains, URLs, and associated IP addresses were confirmed as **0/91+ Undetected** across standard engine scans. Below is a detailed breakdown of the benign academic assets analyzed:

#### Evaluated URLs
* [http://heythrop.ac.uk/](https://www.virustotal.com/gui/url/5ae2d9342e1bf6667164a78b771a3204c8a9d157efebb4826b18600f875292e7) — Clean (0/92)
* [https://heythrop.ac.uk/](https://www.virustotal.com/gui/url/b03421283c9d9514f2b322016bb5d23c46b2ae8a40d1eb2824ec1585facad9c0) — Clean (0/92)
* [https://helios-sandbox.heythrop.ac.uk/](https://www.virustotal.com/gui/url/14407108937d1daa1945a510c42e36b28ccc110144ad199d3ad273e9d140f99d) — Clean (0/97)
* [http://heythrop.ac.uk/study/postgraduate-taught-programmes/mres-christianity-and-interreligious-relations](https://www.virustotal.com/gui/url/6c8319e2132956f787906f07a3395bc905910fbdfb2104ca803244ca6fccd14f) — Clean (0/89)
* [http://mail.heythropcollege.ac.uk/](https://www.virustotal.com/gui/url/c7553fce9c62e4806fbbc9c89b663a35baebd4739f3eb0af8739f412b0137e9b) — Clean (0/92)
* [http://heythropcollege.ac.uk/](https://www.virustotal.com/gui/url/d2802fec528aa2c0a028b7e6d0c2f9161c2b16526e1577f44e91172b3022201c) — Clean (0/92)

#### Subdomains Analyzed (Academic Infrastructure Network)
* **Under [heythrop.ac.uk](https://www.virustotal.com/gui/domain/heythrop.ac.uk):**
  * Core Domain: [heythrop.ac.uk](https://www.virustotal.com/gui/domain/heythrop.ac.uk)
  * Institutional Systems: [gerald.heythrop.ac.uk](https://www.virustotal.com/gui/domain/gerald.heythrop.ac.uk), [carna.heythrop.ac.uk](https://www.virustotal.com/gui/domain/carna.heythrop.ac.uk), [plato.heythrop.ac.uk](https://www.virustotal.com/gui/domain/plato.heythrop.ac.uk), [ceannanas-mor.heythrop.ac.uk](https://www.virustotal.com/gui/domain/ceannanas-mor.heythrop.ac.uk), [stanislaus.heythrop.ac.uk](https://www.virustotal.com/gui/domain/stanislaus.heythrop.ac.uk), [padraig.heythrop.ac.uk](https://www.virustotal.com/gui/domain/padraig.heythrop.ac.uk), [wood.heythrop.ac.uk](https://www.virustotal.com/gui/domain/wood.heythrop.ac.uk), [barlow.heythrop.ac.uk](https://www.virustotal.com/gui/domain/barlow.heythrop.ac.uk), [dewi.heythrop.ac.uk](https://www.virustotal.com/gui/domain/dewi.heythrop.ac.uk)
  * Network Infrastructure & DHCP Nodes: [dhcp6.heythrop.ac.uk](https://www.virustotal.com/gui/domain/dhcp6.heythrop.ac.uk), [dhcp9.heythrop.ac.uk](https://www.virustotal.com/gui/domain/dhcp9.heythrop.ac.uk), [dhcp13.heythrop.ac.uk](https://www.virustotal.com/gui/domain/dhcp13.heythrop.ac.uk), [foxtrot.heythrop.ac.uk](https://www.virustotal.com/gui/domain/foxtrot.heythrop.ac.uk), [uniform.heythrop.ac.uk](https://www.virustotal.com/gui/domain/uniform.heythrop.ac.uk)
* **Under [heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/heythropcollege.ac.uk):**
  * Portal Services: [www.heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/www.heythropcollege.ac.uk), [help.heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/help.heythropcollege.ac.uk), [mail.heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.heythropcollege.ac.uk)

#### Historical IP Resolutions
* [128.86.237.41](https://www.virustotal.com/gui/ip-address/128.86.237.41) — Last resolved for [heythrop.ac.uk](https://www.virustotal.com/gui/domain/heythrop.ac.uk) on 2019-08-22 and [heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/heythropcollege.ac.uk) on 2019-09-13.
* [128.86.238.182](https://www.virustotal.com/gui/ip-address/128.86.238.182) — Historical resolution recorded 2014-09-26.

---

## Target (DOMAIN): [heythrop.ac.uk](https://www.virustotal.com/gui/domain/heythrop.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://heythrop.ac.uk/](https://www.virustotal.com/gui/url/5ae2d9342e1bf6667164a78b771a3204c8a9d157efebb4826b18600f875292e7) *(Verdict: 0/92 malicious)*
  - [https://heythrop.ac.uk/](https://www.virustotal.com/gui/url/b03421283c9d9514f2b322016bb5d23c46b2ae8a40d1eb2824ec1585facad9c0) *(Verdict: 0/92 malicious)*
  - [https://helios-sandbox.heythrop.ac.uk/](https://www.virustotal.com/gui/url/14407108937d1daa1945a510c42e36b28ccc110144ad199d3ad273e9d140f99d) *(Verdict: 0/97 malicious)*
  - [http://heythrop.ac.uk/study/postgraduate-taught-programmes/mres-christianity-and-interreligious-relations](https://www.virustotal.com/gui/url/6c8319e2132956f787906f07a3395bc905910fbdfb2104ca803244ca6fccd14f) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [128.86.237.41](https://www.virustotal.com/gui/ip-address/128.86.237.41) *(Date: 2019-08-22)*
  - [128.86.238.182](https://www.virustotal.com/gui/ip-address/128.86.238.182) *(Date: 2014-09-26)*
- **Subdomains**:
  - [heythrop.ac.uk](https://www.virustotal.com/gui/domain/heythrop.ac.uk)
  - [gerald.heythrop.ac.uk](https://www.virustotal.com/gui/domain/gerald.heythrop.ac.uk)
  - [carna.heythrop.ac.uk](https://www.virustotal.com/gui/domain/carna.heythrop.ac.uk)
  - [plato.heythrop.ac.uk](https://www.virustotal.com/gui/domain/plato.heythrop.ac.uk)
  - [dhcp9.heythrop.ac.uk](https://www.virustotal.com/gui/domain/dhcp9.heythrop.ac.uk)
  - [dhcp13.heythrop.ac.uk](https://www.virustotal.com/gui/domain/dhcp13.heythrop.ac.uk)
  - [foxtrot.heythrop.ac.uk](https://www.virustotal.com/gui/domain/foxtrot.heythrop.ac.uk)
  - [dewi.heythrop.ac.uk](https://www.virustotal.com/gui/domain/dewi.heythrop.ac.uk)
  - [dhcp6.heythrop.ac.uk](https://www.virustotal.com/gui/domain/dhcp6.heythrop.ac.uk)
  - [ceannanas-mor.heythrop.ac.uk](https://www.virustotal.com/gui/domain/ceannanas-mor.heythrop.ac.uk)
  - [uniform.heythrop.ac.uk](https://www.virustotal.com/gui/domain/uniform.heythrop.ac.uk)
  - [stanislaus.heythrop.ac.uk](https://www.virustotal.com/gui/domain/stanislaus.heythrop.ac.uk)
  - [padraig.heythrop.ac.uk](https://www.virustotal.com/gui/domain/padraig.heythrop.ac.uk)
  - [wood.heythrop.ac.uk](https://www.virustotal.com/gui/domain/wood.heythrop.ac.uk)
  - [barlow.heythrop.ac.uk](https://www.virustotal.com/gui/domain/barlow.heythrop.ac.uk)
---
## Target (DOMAIN): [heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/heythropcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://mail.heythropcollege.ac.uk/](https://www.virustotal.com/gui/url/c7553fce9c62e4806fbbc9c89b663a35baebd4739f3eb0af8739f412b0137e9b) *(Verdict: 0/92 malicious)*
  - [http://heythropcollege.ac.uk/](https://www.virustotal.com/gui/url/d2802fec528aa2c0a028b7e6d0c2f9161c2b16526e1577f44e91172b3022201c) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [128.86.237.41](https://www.virustotal.com/gui/ip-address/128.86.237.41) *(Date: 2019-09-13)*
- **Subdomains**:
  - [help.heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/help.heythropcollege.ac.uk)
  - [mail.heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.heythropcollege.ac.uk)
  - [www.heythropcollege.ac.uk](https://www.virustotal.com/gui/domain/www.heythropcollege.ac.uk)
---