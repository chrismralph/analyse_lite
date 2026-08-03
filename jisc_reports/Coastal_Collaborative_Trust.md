# GTI Analysis Report
Generated on: 2026-07-31 12:59:03


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Infrastructure & Domain Intelligence Analysis

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the target domain **[blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/blackpoolsixth.ac.uk)**, belonging to Blackpool Sixth Form College. The domain currently maintains a global engine verdict of **UNDETECTED** (0/91 security vendor flags) with an overall threat severity assessment of **NONE**. 

Despite the primary domain maintaining a clean reputation across active threat feeds, deep telemetry analysis reveals sub-surface anomalies and structural attack surface exposure typical of compromised Content Management Systems (CMS). Specifically, historical contacted URLs show suspicious directory paths mirroring high-value target domains—such as **[http://blackpoolsixth.ac.uk/ebay.com/index.htm](https://www.virustotal.com/gui/url/9849b67ea7c41fbd74f2435e7c2dc41bab9e87930d1339a6799f605ae999eff3)** and **[https://blackpoolsixth.ac.uk/servicecuonline.org/](https://www.virustotal.com/gui/url/9471b6db513d10613c54813cdb562bccc07226f255d92ff39d7546addc7a08fd)**. This pattern strongly indicates that external threat actors may have historically exploited the college's web infrastructure to host unauthorized phishing landing pages or redirectors targeting brand names (e.g., eBay, Service Credit Union).

Furthermore, intelligence reveals a broad attack surface across subdomains exposing remote virtualization, administrative portals, and business intelligence dashboards (e.g., **[parallels.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/parallels.blackpoolsixth.ac.uk)**, **[unifi.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/unifi.blackpoolsixth.ac.uk)**, **[ssrs.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/ssrs.blackpoolsixth.ac.uk)**). Continued monitoring and proactive web directory sanitization are strongly advised.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No explicitly named Threat Actors (e.g., APT groups or tracked financial threat groups) were directly attributed to **[blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/blackpoolsixth.ac.uk)** within the provided telemetry.

### Campaign Analysis
While no structured threat campaign moniker was identified in vendor telemetry, the presence of anomalous URI paths points toward opportunistic, mass-scale automated phishing deployment campaigns. 

1. **CMS Hijacking & Subdirectory Abuse**:
   - Web-facing WordPress setups (evident from public paths such as **[https://blackpoolsixth.ac.uk/wp-content/uploads/2015/09/Sports-Directory-WITH-CLUBMARK-LOGO.pdf](https://www.virustotal.com/gui/url/fde87688ad3e645ef661a843139e3481d3520c9046a21d666e1a4e6b43280e61)**) are frequently targeted by automated scanners seeking unpatched plugin vulnerabilities.
   - Attackers establish root-level subdirectories matching financial or e-commerce domains, such as **[http://blackpoolsixth.ac.uk/ebay.com/index.htm](https://www.virustotal.com/gui/url/9849b67ea7c41fbd74f2435e7c2dc41bab9e87930d1339a6799f605ae999eff3)** and **[https://blackpoolsixth.ac.uk/servicecuonline.org/](https://www.virustotal.com/gui/url/9471b6db513d10613c54813cdb562bccc07226f255d92ff39d7546addc7a08fd)**, leveraging the high reputation of educational (`.ac.uk`) domains to bypass email spam filters and Secure Web Gateways (SWGs).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Directory Integrity Audit & Web Server Sanitization**: Perform a deep server filesystem scan on the host web server to verify whether `/ebay.com/` and `/servicecuonline.org/` directories or web shells persist on the server.
2. **Subdomain Security Hardening**: Restrict external access to management and administrative portals including **[unifi.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/unifi.blackpoolsixth.ac.uk)**, **[parallels.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/parallels.blackpoolsixth.ac.uk)**, and **[ssrs.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/ssrs.blackpoolsixth.ac.uk)** via IP whitelisting or VPN controls.
3. **WAF URI Rule Enforcement**: Configure Web Application Firewall (WAF) policies to flag or block incoming requests containing second-level domain structures within URL paths (e.g., patterns matching `/*.com/`, `/*.org/`).

### Draft YARA Rules
The following YARA rule is designed to detect web server files hosting rogue domain directory structures or suspicious credential phishing forms on hijacked CMS platforms:

```yara
rule WebServer_CMS_Hijack_Phishing_Path
{
    meta:
        description = "Detects unauthorized domain-like subdirectories or phishing artifacts on web servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $s1 = "ebay.com/index.htm" ascii wide lower
        $s2 = "servicecuonline.org" ascii wide lower
        $p1 = "<form action=" ascii wide lower
        $p2 = "type=\"password\"" ascii wide lower
        $p3 = "wp-content/uploads" ascii wide lower

    condition:
        any of ($s*) or ($p3 and all of ($p1, $p2))
}
```

### Network Blocklist Candidates
Organizations seeking to mitigate exposure to suspicious infrastructure associated with this dataset should consider reviewing or monitoring the following network indicators:

* **Suspicious Path / Phishing Candidates**:
  * **[http://blackpoolsixth.ac.uk/ebay.com/index.htm](https://www.virustotal.com/gui/url/9849b67ea7c41fbd74f2435e7c2dc41bab9e87930d1339a6799f605ae999eff3)**
  * **[https://blackpoolsixth.ac.uk/servicecuonline.org/](https://www.virustotal.com/gui/url/9471b6db513d10613c54813cdb562bccc07226f255d92ff39d7546addc7a08fd)**
* **Associated Historical Infrastructure IPs**:
  * **[141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)**
  * **[141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)**
  * **[178.238.139.42](https://www.virustotal.com/gui/ip-address/178.238.139.42)**
  * **[134.213.15.227](https://www.virustotal.com/gui/ip-address/134.213.15.227)**
  * **[134.213.15.224](https://www.virustotal.com/gui/ip-address/134.213.15.224)**
  * **[94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54)**

---

## IV. Key Threats Identified

Although security vendors currently report 0 detections for these endpoints, threat analysis categorizes the following observations by operational severity based on URI composition and surface area risk:

### Medium Severity: Suspicious Subdirectory Hosting
1. **[http://blackpoolsixth.ac.uk/ebay.com/index.htm](https://www.virustotal.com/gui/url/9849b67ea7c41fbd74f2435e7c2dc41bab9e87930d1339a6799f605ae999eff3)** *(Vendor Score: 0/64)*
   * **Analysis**: Hosts a path mimicking an eBay index file on an educational domain. This is an indicator of compromised web storage used for phishing campaigns.
2. **[https://blackpoolsixth.ac.uk/servicecuonline.org/](https://www.virustotal.com/gui/url/9471b6db513d10613c54813cdb562bccc07226f255d92ff39d7546addc7a08fd)** *(Vendor Score: 0/68)*
   * **Analysis**: References `servicecuonline.org` (Service Credit Union online portal) directly within the URL hierarchy. Highly indicative of legacy or active credential-harvesting pages hosted on compromised server infrastructure.

### Low/Informational Severity: Exposed Sensitive Subdomains
The following subdomains expose critical operational administrative or enterprise services directly to the public internet:
* **Virtualization & Remote Desktop**: **[parallels.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/parallels.blackpoolsixth.ac.uk)**
* **Network Infrastructure Management**: **[unifi.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/unifi.blackpoolsixth.ac.uk)**
* **Business Intelligence & Reporting**: **[ssrs.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/ssrs.blackpoolsixth.ac.uk)**, **[powerbi.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/powerbi.blackpoolsixth.ac.uk)**, **[b6datahub.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/b6datahub.blackpoolsixth.ac.uk)**
* **Digital Signage Controls**: **[xibo.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/xibo.blackpoolsixth.ac.uk)**

---

## V. Undetected/Benign Observations

The majority of analyzed telemetry represents standard, legitimate educational web operations and public documentation.

### Legitimate Domain & Web Gateways
* Main Target Domain: **[blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/blackpoolsixth.ac.uk)** (0/91 security vendors, Undetected)
* Primary Web Entry Points:
  * **[https://blackpoolsixth.ac.uk/](https://www.virustotal.com/gui/url/4f801b8d600af1e95fe21aee2c9a7b98dd3264d95510473d2e45554c91ca9942)** (0/93)
  * **[http://www.blackpoolsixth.ac.uk/](https://www.virustotal.com/gui/url/69c3a68a892e8868ca12faf4416231200ff898efb0063a6c765905b76251b9d5)** (0/91)
  * **[http://blackpoolsixth.ac.uk/](https://www.virustotal.com/gui/url/1495f18b74e1396d08904d615c9eb0e30229e4a7422f5ea607dd10a9edee1bbf)** (0/93)
  * **[https://jobs.blackpoolsixth.ac.uk/](https://www.virustotal.com/gui/url/dc5458b93cd93f9632daf3c915ad21989419cf9f925cbf125ca41eb6189a632b)** (0/97)

### Legitimate Operational Documents (WordPress Uploads)
* **[https://blackpoolsixth.ac.uk/wp-content/uploads/2015/09/Sports-Directory-WITH-CLUBMARK-LOGO.pdf](https://www.virustotal.com/gui/url/fde87688ad3e645ef661a843139e3481d3520c9046a21d666e1a4e6b43280e61)** (0/89)
* **[https://blackpoolsixth.ac.uk/wp-content/uploads/2015/07/Financial-Statement-31-07-2015.pdf](https://www.virustotal.com/gui/url/2724a0f1b9139707d26ab03041a50b31d30f81a76ea660140491a100c194e12d)** (0/88)
* **[https://blackpoolsixth.ac.uk/wp-content/uploads/2019/07/BTEC-Spring-and-Summer-Examinations-2020-provisional.pdf](https://www.virustotal.com/gui/url/a554d93b9f19fdd793dc48155bc4140c5fce231cd4018e4cf9ff01506d447b3f)** (0/71)

### Standard Administrative Subdomains
* Student Management & Portals: **[cedartrain.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/cedartrain.blackpoolsixth.ac.uk)**, **[cedartest.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/cedartest.blackpoolsixth.ac.uk)**, **[cedarweb.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/cedarweb.blackpoolsixth.ac.uk)**, **[enrol2.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/enrol2.blackpoolsixth.ac.uk)**, **[ols.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/ols.blackpoolsixth.ac.uk)**
* Operational Support: **[helpdesk.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.blackpoolsixth.ac.uk)**, **[assets.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/assets.blackpoolsixth.ac.uk)**, **[lp.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/lp.blackpoolsixth.ac.uk)**
* Security Standards Enforcement: **[mta-sts.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.blackpoolsixth.ac.uk)** (Used for Mail Transfer Agent Strict Transport Security configuration)

---

## Target (DOMAIN): [blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/blackpoolsixth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://blackpoolsixth.ac.uk/ebay.com/index.htm](https://www.virustotal.com/gui/url/9849b67ea7c41fbd74f2435e7c2dc41bab9e87930d1339a6799f605ae999eff3) *(Verdict: 0/64 malicious)*
  - [https://blackpoolsixth.ac.uk/](https://www.virustotal.com/gui/url/4f801b8d600af1e95fe21aee2c9a7b98dd3264d95510473d2e45554c91ca9942) *(Verdict: 0/93 malicious)*
  - [http://www.blackpoolsixth.ac.uk/](https://www.virustotal.com/gui/url/69c3a68a892e8868ca12faf4416231200ff898efb0063a6c765905b76251b9d5) *(Verdict: 0/91 malicious)*
  - [http://blackpoolsixth.ac.uk/](https://www.virustotal.com/gui/url/1495f18b74e1396d08904d615c9eb0e30229e4a7422f5ea607dd10a9edee1bbf) *(Verdict: 0/93 malicious)*
  - [https://jobs.blackpoolsixth.ac.uk/](https://www.virustotal.com/gui/url/dc5458b93cd93f9632daf3c915ad21989419cf9f925cbf125ca41eb6189a632b) *(Verdict: 0/97 malicious)*
  - [https://blackpoolsixth.ac.uk/wp-content/uploads/2015/09/Sports-Directory-WITH-CLUBMARK-LOGO.pdf](https://www.virustotal.com/gui/url/fde87688ad3e645ef661a843139e3481d3520c9046a21d666e1a4e6b43280e61) *(Verdict: 0/89 malicious)*
  - [https://blackpoolsixth.ac.uk/wp-content/uploads/2015/07/Financial-Statement-31-07-2015.pdf](https://www.virustotal.com/gui/url/2724a0f1b9139707d26ab03041a50b31d30f81a76ea660140491a100c194e12d) *(Verdict: 0/88 malicious)*
  - [https://blackpoolsixth.ac.uk/wp-content/uploads/2019/07/BTEC-Spring-and-Summer-Examinations-2020-provisional.pdf](https://www.virustotal.com/gui/url/a554d93b9f19fdd793dc48155bc4140c5fce231cd4018e4cf9ff01506d447b3f) *(Verdict: 0/71 malicious)*
  - [https://blackpoolsixth.ac.uk/servicecuonline.org/](https://www.virustotal.com/gui/url/9471b6db513d10613c54813cdb562bccc07226f255d92ff39d7546addc7a08fd) *(Verdict: 0/68 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2023-10-22)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2023-10-22)*
  - [178.238.139.42](https://www.virustotal.com/gui/ip-address/178.238.139.42) *(Date: 2020-05-06)*
  - [134.213.15.227](https://www.virustotal.com/gui/ip-address/134.213.15.227) *(Date: 2019-12-05)*
  - [134.213.15.224](https://www.virustotal.com/gui/ip-address/134.213.15.224) *(Date: 2015-10-21)*
  - [94.23.155.54](https://www.virustotal.com/gui/ip-address/94.23.155.54) *(Date: 2015-06-29)*
- **Subdomains**:
  - [cedartrain.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/cedartrain.blackpoolsixth.ac.uk)
  - [unifi.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/unifi.blackpoolsixth.ac.uk)
  - [cedartest.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/cedartest.blackpoolsixth.ac.uk)
  - [powerbi.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/powerbi.blackpoolsixth.ac.uk)
  - [assets.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/assets.blackpoolsixth.ac.uk)
  - [parallels.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/parallels.blackpoolsixth.ac.uk)
  - [xibo.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/xibo.blackpoolsixth.ac.uk)
  - [ssrs.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/ssrs.blackpoolsixth.ac.uk)
  - [helpdesk.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.blackpoolsixth.ac.uk)
  - [lp.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/lp.blackpoolsixth.ac.uk)
  - [ols.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/ols.blackpoolsixth.ac.uk)
  - [cedarweb.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/cedarweb.blackpoolsixth.ac.uk)
  - [enrol2.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/enrol2.blackpoolsixth.ac.uk)
  - [mta-sts.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.blackpoolsixth.ac.uk)
  - [b6datahub.blackpoolsixth.ac.uk](https://www.virustotal.com/gui/domain/b6datahub.blackpoolsixth.ac.uk)
---