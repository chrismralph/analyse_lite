# GTI Analysis Report
Generated on: 2026-07-31 13:20:38


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Generated Date:** 2026-07-31  
**Assessment Subject:** National Army Museum Infrastructure Analysis ([nam.ac.uk](https://www.virustotal.com/gui/domain/nam.ac.uk) & [national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/national-army-museum.ac.uk))  
**Assessed Risk Level:** **NONE / UNDETECTED**

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the core web domains associated with the National Army Museum (UK): [nam.ac.uk](https://www.virustotal.com/gui/domain/nam.ac.uk) and [national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/national-army-museum.ac.uk). 

Across both domains, associated URLs, and historical IP resolutions, zero security vendors have identified any malicious activity (**0/91 security vendors flagged both domains**). The overall verdict across all evaluated indicators is **UNDETECTED**, resulting in an threat severity assessment of **NONE**.

Key findings from the intelligence dataset include:
- **Clean Reputation:** All 14 associated URLs across both domains yielded completely clean scanning results (0 malicious flags out of 91–98 engines).
- **Shared Infrastructure:** Historical DNS resolutions show both domains sharing infrastructure, notably resolving to [83.138.191.101](https://www.virustotal.com/gui/ip-address/83.138.191.101). Additional historical resolutions include [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1) and [198.101.129.181](https://www.virustotal.com/gui/ip-address/198.101.129.181).
- **Attack Surface Exposure:** Subdomain enumeration revealed sensitive authentication and management interfaces exposed on public DNS, including [vpn.nam.ac.uk](https://www.virustotal.com/gui/domain/vpn.nam.ac.uk), [ldaps.nam.ac.uk](https://www.virustotal.com/gui/domain/ldaps.nam.ac.uk), [intranet.nam.ac.uk](https://www.virustotal.com/gui/domain/intranet.nam.ac.uk), and [intra.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/intra.national-army-museum.ac.uk). Furthermore, a potentially automated or dynamic subdomain, [yzt3mwmnbyc4u824fkbzby.nam.ac.uk](https://www.virustotal.com/gui/domain/yzt3mwmnbyc4u824fkbzby.nam.ac.uk), was observed.

---

## II. Threat Actors and Campaigns

### Deep Threat Analysis
Based on the aggregated VirusTotal/GTI threat intelligence dataset, **no Advanced Persistent Threat (APT) groups, threat actors, or active cyber campaigns** are currently linked to either [nam.ac.uk](https://www.virustotal.com/gui/domain/nam.ac.uk) or [national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/national-army-museum.ac.uk).

There is no evidence indicating that these domain assets are currently serving as command-and-control (C2) nodes, hosting malware payloads, or delivering phishing kits. However, threat actors targeting UK educational/academic (`.ac.uk`) and cultural heritage sectors frequently monitor domain subdomains for accessible login portals. Interfaces such as [vpn.nam.ac.uk](https://www.virustotal.com/gui/domain/vpn.nam.ac.uk) and [outlook.nam.ac.uk](https://www.virustotal.com/gui/domain/outlook.nam.ac.uk) represent high-value vectors for future brute-force or credential-stuffing campaigns if proper access controls (such as MFA) are not strictly enforced.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Reduce Attack Surface via DNS & Gateway Hardening:**
   - Audit and restrict public access to internal administrative subdomains such as [intranet.nam.ac.uk](https://www.virustotal.com/gui/domain/intranet.nam.ac.uk), [intra.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/intra.national-army-museum.ac.uk), and directory services like [ldaps.nam.ac.uk](https://www.virustotal.com/gui/domain/ldaps.nam.ac.uk). Place these endpoints behind Zero Trust Network Access (ZTNA) or internal VPNs.
2. **Review Dynamic/Automated Subdomains:**
   - Inspect the purpose of [yzt3mwmnbyc4u824fkbzby.nam.ac.uk](https://www.virustotal.com/gui/domain/yzt3mwmnbyc4u824fkbzby.nam.ac.uk) to verify whether it is an automated SSL/TLS challenge string, dynamic DNS artifact, or orphan entry requiring removal.
3. **Enforce Multi-Factor Authentication (MFA):**
   - Ensure mandatory MFA on remote access points, specifically [vpn.nam.ac.uk](https://www.virustotal.com/gui/domain/vpn.nam.ac.uk), [outlook.nam.ac.uk](https://www.virustotal.com/gui/domain/outlook.nam.ac.uk), and [mailgate.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/mailgate.national-army-museum.ac.uk).

### Proactive Detection Rules (YARA)
Because no malicious files were discovered in the dataset, the following proactive hunting YARA rule is generated to detect potential web-spoofing or brand-impersonation artifacts targeting the National Army Museum assets across endpoint and web intelligence environments.

```yara
rule Hunt_NationalArmyMuseum_BrandImpersonation {
    meta:
        description = "Detects web content or malicious scripts attempting brand spoofing or credential harvesting against National Army Museum domain assets."
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain1 = "nam.ac.uk" ascii wide nocase
        $domain2 = "national-army-museum.ac.uk" ascii wide nocase
        $sub_vpn = "vpn.nam.ac.uk" ascii wide nocase
        $sub_mail = "outlook.nam.ac.uk" ascii wide nocase
        $title = "National Army Museum" ascii wide nocase
    condition:
        ($title and (any of ($domain*) or any of ($sub*)))
}
```

### Network Blocklist Candidates
* **Current Status:** **NO BLOCKLIST ACTION REQUIRED.**
* **Analysis:** None of the evaluated domain names or IP resolutions ([23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1), [198.101.129.181](https://www.virustotal.com/gui/ip-address/198.101.129.181), and [83.138.191.101](https://www.virustotal.com/gui/ip-address/83.138.191.101)) exhibit malicious behavior or vendor alerts. Blocking these IP addresses or domains would cause severe operational disruptions to legitimate business operations and public access to the National Army Museum sites.

---

## IV. Key Threats Identified

### Critical Severity Threats
* *None Identified.*

### High Severity Threats
* *None Identified.*

### Medium Severity Threats
* *None Identified.*

### Low / Informational Exposure Risks
While no active threats were identified, intelligence analysis highlights several operational exposure vectors across subdomains:

1. **Remote Identity & LDAP Interfaces:**
   - **Target Endpoints:** [vpn.nam.ac.uk](https://www.virustotal.com/gui/domain/vpn.nam.ac.uk), [ldaps.nam.ac.uk](https://www.virustotal.com/gui/domain/ldaps.nam.ac.uk), [outlook.nam.ac.uk](https://www.virustotal.com/gui/domain/outlook.nam.ac.uk), [mail.nam.ac.uk](https://www.virustotal.com/gui/domain/mail.nam.ac.uk), [mailgate.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/mailgate.national-army-museum.ac.uk)
   - **Risk Assessment:** Public accessibility of VPN endpoints and LDAPS names provides threat actors with initial target targets for password spraying, brute-forcing, and vulnerability exploitation targeting enterprise remote infrastructure.

2. **Internal Management Portals:**
   - **Target Endpoints:** [intranet.nam.ac.uk](https://www.virustotal.com/gui/domain/intranet.nam.ac.uk), [intra.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/intra.national-army-museum.ac.uk), [pay.nam.ac.uk](https://www.virustotal.com/gui/domain/pay.nam.ac.uk), [webservices.nam.ac.uk](https://www.virustotal.com/gui/domain/webservices.nam.ac.uk)
   - **Risk Assessment:** Publicly discoverable internal intranet portals can assist adversaries during the intelligence-gathering stage of the Cyber Kill Chain.

3. **High-Entropy Subdomain Endpoint:**
   - **Target Endpoint:** [yzt3mwmnbyc4u824fkbzby.nam.ac.uk](https://www.virustotal.com/gui/domain/yzt3mwmnbyc4u824fkbzby.nam.ac.uk)
   - **Risk Assessment:** High-entropy string subdomains are frequently generated by domain verification tools, automated CDN services, or dynamic DNS setups, but can also indicate unauthorized third-party integration if unmonitored.

---

## V. Undetected/Benign Observations

All assessed assets demonstrate a completely clean threat profile across the global vendor ecosystem. Below is the detailed breakdown of benign elements:

### 1. Evaluated Domains
- [nam.ac.uk](https://www.virustotal.com/gui/domain/nam.ac.uk): Flagged 0/91 times by security vendors (Verdict: **UNDETECTED**). Primary public web domain for the museum.
- [national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/national-army-museum.ac.uk): Flagged 0/91 times by security vendors (Verdict: **UNDETECTED**). Secondary/Legacy web domain for the museum.

### 2. Communicating URLs
All evaluated web links passed security checks without flags:
- [https://nam.ac.uk/](https://www.virustotal.com/gui/url/eca2a473839efc184569cb26725b50592804642c8c6f9a1114da5cfc63c5dab8) *(0/92 malicious)*
- [https://www.nam.ac.uk/](https://www.virustotal.com/gui/url/0f9e6105ca910200dec322331964d4ae3cb4e37338089e80b9558813d82a52a1) *(0/92 malicious)*
- [http://nam.ac.uk/](https://www.virustotal.com/gui/url/e566829175cb24db6219cb071368b92f869354a933e729da63ad17087ae7529e) *(0/92 malicious)*
- [http://www.nam.ac.uk/](https://www.virustotal.com/gui/url/25e72d91217ad09dbac8614121baaa6ed1b862eec61af1e63d7684b3799d797e) *(0/91 malicious)*
- [https://tickets.nam.ac.uk/](https://www.virustotal.com/gui/url/9dce4cd2c6b8d407a525c53b77875cb36ed17f6b05992782ca3774764f86f948) *(0/92 malicious)* - Operational ticketing system.
- [https://collection.nam.ac.uk/](https://www.virustotal.com/gui/url/124fb2d1a7a2a3b3478349d7d304d7a095ee263744dfe3fb8fdf2126a9ebe6a3) *(0/92 malicious)* - Museum collection catalog.
- [http://collection.nam.ac.uk/](https://www.virustotal.com/gui/url/608ec3b603f633fda020a197cb920e5700aba6e97d8065b63518a07c6d19d751) *(0/92 malicious)*
- [https://ww1.nam.ac.uk/](https://www.virustotal.com/gui/url/c957a6a44b842447608a4677c4915b073166f17774e35ce40e425530baedc60f) *(0/93 malicious)* - WWI historical content portal.
- [http://shop.nam.ac.uk/](https://www.virustotal.com/gui/url/9fed8078d782380dd346a0c97ccc83a6943cb350d10aba3374f908571369d14c) *(0/97 malicious)* - E-commerce store.
- [https://shop.nam.ac.uk/](https://www.virustotal.com/gui/url/6b55549e2a7d612f2b8db53fbe58a58026a8d9afb9776e4b35cb90c3ae3bec26) *(0/98 malicious)*
- [http://nam.ac.uk/explore/d-day](https://www.virustotal.com/gui/url/deccc721aca8f17696f495094559167a51d5f1c6de94d26586b2abc2d6db5a15) *(0/96 malicious)* - Educational exhibition page.
- [http://national-army-museum.ac.uk/](https://www.virustotal.com/gui/url/9a6f0b5d0e3385cb2199d81eaf5990c026358a31697cdf94ba609d3db6aa6567) *(0/92 malicious)*
- [http://national-army-museum.ac.uk/oldresearch](https://www.virustotal.com/gui/url/1c682ca124357c567bc9f00ed1074a80013af11f66607d1d2be7e88889456c0b) *(0/92 malicious)* - Legacy research index.
- [https://national-army-museum.ac.uk/](https://www.virustotal.com/gui/url/d2b5a935386acf81dfe2e36d194863a0ab04fcf2d45180fa9bfdaba3ecf117a8) *(0/92 malicious)*

### 3. IP Address Mapping
Historical DNS resolutions map to benign infrastructure providers:
- [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1) *(Observed 2019-12-13)*
- [198.101.129.181](https://www.virustotal.com/gui/ip-address/198.101.129.181) *(Observed 2017-02-28)*
- [83.138.191.101](https://www.virustotal.com/gui/ip-address/83.138.191.101) *(Observed 2014-11-12 & 2019-08-07)*

### 4. Fully Discovered Subdomains
The following subdomains fulfill valid organizational functions (e.g., e-commerce, digital archives, communication) and exhibit no threat markers:
- [link.nam.ac.uk](https://www.virustotal.com/gui/domain/link.nam.ac.uk)
- [go.nam.ac.uk](https://www.virustotal.com/gui/domain/go.nam.ac.uk)
- [viewer.nam.ac.uk](https://www.virustotal.com/gui/domain/viewer.nam.ac.uk)
- [blogs.nam.ac.uk](https://www.virustotal.com/gui/domain/blogs.nam.ac.uk)
- [books.nam.ac.uk](https://www.virustotal.com/gui/domain/books.nam.ac.uk)
- [tickets.nam.ac.uk](https://www.virustotal.com/gui/domain/tickets.nam.ac.uk)
- [books.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/books.national-army-museum.ac.uk)
- [shop.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/shop.national-army-museum.ac.uk)
- [prints.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/prints.national-army-museum.ac.uk)
- [www.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/www.national-army-museum.ac.uk)

---

## Target (DOMAIN): [nam.ac.uk](https://www.virustotal.com/gui/domain/nam.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nam.ac.uk/](https://www.virustotal.com/gui/url/eca2a473839efc184569cb26725b50592804642c8c6f9a1114da5cfc63c5dab8) *(Verdict: 0/92 malicious)*
  - [https://www.nam.ac.uk/](https://www.virustotal.com/gui/url/0f9e6105ca910200dec322331964d4ae3cb4e37338089e80b9558813d82a52a1) *(Verdict: 0/92 malicious)*
  - [https://tickets.nam.ac.uk/](https://www.virustotal.com/gui/url/9dce4cd2c6b8d407a525c53b77875cb36ed17f6b05992782ca3774764f86f948) *(Verdict: 0/92 malicious)*
  - [http://nam.ac.uk/](https://www.virustotal.com/gui/url/e566829175cb24db6219cb071368b92f869354a933e729da63ad17087ae7529e) *(Verdict: 0/92 malicious)*
  - [https://collection.nam.ac.uk/](https://www.virustotal.com/gui/url/124fb2d1a7a2a3b3478349d7d304d7a095ee263744dfe3fb8fdf2126a9ebe6a3) *(Verdict: 0/92 malicious)*
  - [http://collection.nam.ac.uk/](https://www.virustotal.com/gui/url/608ec3b603f633fda020a197cb920e5700aba6e97d8065b63518a07c6d19d751) *(Verdict: 0/92 malicious)*
  - [https://ww1.nam.ac.uk/](https://www.virustotal.com/gui/url/c957a6a44b842447608a4677c4915b073166f17774e35ce40e425530baedc60f) *(Verdict: 0/93 malicious)*
  - [http://www.nam.ac.uk/](https://www.virustotal.com/gui/url/25e72d91217ad09dbac8614121baaa6ed1b862eec61af1e63d7684b3799d797e) *(Verdict: 0/91 malicious)*
  - [http://shop.nam.ac.uk/](https://www.virustotal.com/gui/url/9fed8078d782380dd346a0c97ccc83a6943cb350d10aba3374f908571369d14c) *(Verdict: 0/97 malicious)*
  - [https://shop.nam.ac.uk/](https://www.virustotal.com/gui/url/6b55549e2a7d612f2b8db53fbe58a58026a8d9afb9776e4b35cb90c3ae3bec26) *(Verdict: 0/98 malicious)*
  - [http://nam.ac.uk/explore/d-day](https://www.virustotal.com/gui/url/deccc721aca8f17696f495094559167a51d5f1c6de94d26586b2abc2d6db5a15) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [23.185.0.1](https://www.virustotal.com/gui/ip-address/23.185.0.1) *(Date: 2019-12-13)*
  - [198.101.129.181](https://www.virustotal.com/gui/ip-address/198.101.129.181) *(Date: 2017-02-28)*
  - [83.138.191.101](https://www.virustotal.com/gui/ip-address/83.138.191.101) *(Date: 2014-11-12)*
- **Subdomains**:
  - [yzt3mwmnbyc4u824fkbzby.nam.ac.uk](https://www.virustotal.com/gui/domain/yzt3mwmnbyc4u824fkbzby.nam.ac.uk)
  - [intranet.nam.ac.uk](https://www.virustotal.com/gui/domain/intranet.nam.ac.uk)
  - [link.nam.ac.uk](https://www.virustotal.com/gui/domain/link.nam.ac.uk)
  - [ldaps.nam.ac.uk](https://www.virustotal.com/gui/domain/ldaps.nam.ac.uk)
  - [nam.ac.uk](https://www.virustotal.com/gui/domain/nam.ac.uk)
  - [pay.nam.ac.uk](https://www.virustotal.com/gui/domain/pay.nam.ac.uk)
  - [go.nam.ac.uk](https://www.virustotal.com/gui/domain/go.nam.ac.uk)
  - [outlook.nam.ac.uk](https://www.virustotal.com/gui/domain/outlook.nam.ac.uk)
  - [webservices.nam.ac.uk](https://www.virustotal.com/gui/domain/webservices.nam.ac.uk)
  - [vpn.nam.ac.uk](https://www.virustotal.com/gui/domain/vpn.nam.ac.uk)
  - [viewer.nam.ac.uk](https://www.virustotal.com/gui/domain/viewer.nam.ac.uk)
  - [blogs.nam.ac.uk](https://www.virustotal.com/gui/domain/blogs.nam.ac.uk)
  - [books.nam.ac.uk](https://www.virustotal.com/gui/domain/books.nam.ac.uk)
  - [mail.nam.ac.uk](https://www.virustotal.com/gui/domain/mail.nam.ac.uk)
  - [tickets.nam.ac.uk](https://www.virustotal.com/gui/domain/tickets.nam.ac.uk)
---
## Target (DOMAIN): [national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/national-army-museum.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://national-army-museum.ac.uk/](https://www.virustotal.com/gui/url/9a6f0b5d0e3385cb2199d81eaf5990c026358a31697cdf94ba609d3db6aa6567) *(Verdict: 0/92 malicious)*
  - [http://national-army-museum.ac.uk/oldresearch](https://www.virustotal.com/gui/url/1c682ca124357c567bc9f00ed1074a80013af11f66607d1d2be7e88889456c0b) *(Verdict: 0/92 malicious)*
  - [https://national-army-museum.ac.uk/](https://www.virustotal.com/gui/url/d2b5a935386acf81dfe2e36d194863a0ab04fcf2d45180fa9bfdaba3ecf117a8) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [83.138.191.101](https://www.virustotal.com/gui/ip-address/83.138.191.101) *(Date: 2019-08-07)*
- **Subdomains**:
  - [national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/national-army-museum.ac.uk)
  - [mailgate.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/mailgate.national-army-museum.ac.uk)
  - [intra.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/intra.national-army-museum.ac.uk)
  - [books.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/books.national-army-museum.ac.uk)
  - [shop.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/shop.national-army-museum.ac.uk)
  - [prints.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/prints.national-army-museum.ac.uk)
  - [www.national-army-museum.ac.uk](https://www.virustotal.com/gui/domain/www.national-army-museum.ac.uk)
---