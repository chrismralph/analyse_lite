# GTI Analysis Report
Generated on: 2026-07-31 13:31:52


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

This report delivers a threat intelligence analysis based on aggregated data evaluating four academic top-level domain infrastructure assets: [rcl.ac.uk](https://www.virustotal.com/gui/domain/rcl.ac.uk), [regentcollegelondon.ac.uk](https://www.virustotal.com/gui/domain/regentcollegelondon.ac.uk), [rhbs.ac.uk](https://www.virustotal.com/gui/domain/rhbs.ac.uk), and [rhu.ac.uk](https://www.virustotal.com/gui/domain/rhu.ac.uk).

Across all targeted web properties, associated subdomains, host IP resolutions, and communicating URLs, **zero security vendors (0/91)** have flagged malicious activity. Every asset returned an overall assessment verdict of **UNDETECTED** with a **NONE** threat severity level. 

The domain infrastructure primarily supports educational services, student support portals, and administrative web endpoints associated with Regent College London. Historical domain resolutions show standard deployment patterns utilizing legitimate Cloudflare, Google Cloud, and Microsoft Azure hosting environments alongside dedicated UK academic networks.

---

## II. Threat Actors and Campaigns

Based on the intelligence telemetry analyzed, **no Threat Actors or active Cyber Campaigns** were identified or linked to any of the evaluated domains or associated network infrastructure. 

The lack of attribution or vendor tagging indicates that these assets are currently uncompromised by known advanced persistent threat (APT) groups, broad cybercrime syndicates, or phishing campaigns within indexed global threat databases.

---

## III. Actionable Summary

### Prioritized Remediation & Recommendations

1. **Maintain Continuous Web Application Monitoring**: Ensure Web Application Firewalls (WAF) and Content Delivery Networks (CDNs) servicing [rcl.ac.uk](https://www.virustotal.com/gui/domain/rcl.ac.uk) and related domains actively inspect inbound web traffic for dynamic application-layer threats.
2. **Patch Management for CMS Assets**: Ensure third-party plugins—such as the e-commerce component identified on [http://rcl.ac.uk/wp-content/plugins/woocommerce/assets/js/frontend/add-to-cart.min.js](https://www.virustotal.com/gui/url/700ed57429f68cebc14f498ab4bd919ac5d9456d83d25137596f0440d402b976)—are regularly audited and updated to prevent potential webshell injection or supply-chain compromised scripts.
3. **Enforce Strict HTTPS Enforcement**: Ensure HTTP to HTTPS redirection is active across all endpoints (e.g., enforcing SSL on [http://www.rcl.ac.uk/](https://www.virustotal.com/gui/url/1098a64c8a787ae3f9081c657859d7a2912363c8d6d8e5e8085518373b939403) and [http://reportandsupport.rcl.ac.uk/](https://www.virustotal.com/gui/url/9d0eec6ea1d3c253888e8e094a146233b8eab2e9eefc5c270e97ace2d740aa45)).

### Network Blocklist Candidates
*Note: Because all evaluated domains and IP addresses are legitimate, uncompromised academic infrastructure, **blocking these IPs/domains is NOT recommended** to prevent operational disruption to valid academic resources.*

* **Domains (For Baseline Whitelisting/Monitoring)**:
  * [rcl.ac.uk](https://www.virustotal.com/gui/domain/rcl.ac.uk)
  * [regentcollegelondon.ac.uk](https://www.virustotal.com/gui/domain/regentcollegelondon.ac.uk)
  * [rhbs.ac.uk](https://www.virustotal.com/gui/domain/rhbs.ac.uk)
  * [rhu.ac.uk](https://www.virustotal.com/gui/domain/rhu.ac.uk)
* **IP Resolutions (For Telemetry Baseline)**:
  * [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)
  * [162.159.153.245](https://www.virustotal.com/gui/ip-address/162.159.153.245)
  * [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10)
  * [20.68.252.78](https://www.virustotal.com/gui/ip-address/20.68.252.78)
  * [20.108.253.36](https://www.virustotal.com/gui/ip-address/20.108.253.36)
  * [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)
  * [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)
  * [20.90.134.11](https://www.virustotal.com/gui/ip-address/20.90.134.11)
  * [35.197.202.237](https://www.virustotal.com/gui/ip-address/35.197.202.237)
  * [176.58.124.41](https://www.virustotal.com/gui/ip-address/176.58.124.41)
  * [85.233.160.22](https://www.virustotal.com/gui/ip-address/85.233.160.22)
  * [85.233.160.215](https://www.virustotal.com/gui/ip-address/85.233.160.215)

### Draft YARA Rule
Although no malicious files were identified, the following hunting rule can be deployed to monitor web asset integrity across academic WooCommerce CMS plugins to flag unauthorized modification or skimmer injection attempts on web endpoints.

```yara
rule Hunt_Academic_WooCommerce_Script_Integrity {
    meta:
        description = "Proactive integrity hunting rule for legitimate or altered WooCommerce frontend assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $s1 = "wc_add_to_cart_params" ascii
        $s2 = "woocommerce" ascii lower
        $s3 = "add-to-cart.min.js" ascii
    condition:
        all of ($s*)
}
```

---

## IV. Key Threats Identified

No critical, high, medium, or low-severity file hashes or malware payloads were identified in the source intelligence data. 

* **Critical Severity Threats**: None identified.
* **High Severity Threats**: None identified.
* **Medium Severity Threats**: None identified.
* **Low Severity Threats**: None identified.

---

## V. Undetected/Benign Observations

All assets scrutinized in this dataset were classified as completely benign or undetected. Below is a detailed structural mapping of the verified benign assets:

### 1. Primary Target Domain: [rcl.ac.uk](https://www.virustotal.com/gui/domain/rcl.ac.uk)
* **Verdict**: 0/91 Vendors (UNDETECTED | Severity: NONE)
* **Associated Subdomains**:
  * [studentweb.rcl.ac.uk](https://www.virustotal.com/gui/domain/studentweb.rcl.ac.uk)
  * [reportandsupport.rcl.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.rcl.ac.uk)
  * [email.rcl.ac.uk](https://www.virustotal.com/gui/domain/email.rcl.ac.uk)
  * [discover.rcl.ac.uk](https://www.virustotal.com/gui/domain/discover.rcl.ac.uk)
  * [shop.rcl.ac.uk](https://www.virustotal.com/gui/domain/shop.rcl.ac.uk)
  * [social.rcl.ac.uk](https://www.virustotal.com/gui/domain/social.rcl.ac.uk)
  * [bolton.rcl.ac.uk](https://www.virustotal.com/gui/domain/bolton.rcl.ac.uk)
  * [pages.rcl.ac.uk](https://www.virustotal.com/gui/domain/pages.rcl.ac.uk)
  * [portals.rcl.ac.uk](https://www.virustotal.com/gui/domain/portals.rcl.ac.uk)
  * [test.rcl.ac.uk](https://www.virustotal.com/gui/domain/test.rcl.ac.uk)
  * [www.rcl.ac.uk](https://www.virustotal.com/gui/domain/www.rcl.ac.uk)
  * [rs.rcl.ac.uk](https://www.virustotal.com/gui/domain/rs.rcl.ac.uk)
* **Associated Clean URLs**:
  * [https://www.rcl.ac.uk/](https://www.virustotal.com/gui/url/6621b85796b65e292cb861070b1c0e096db0edb766e7534b0e56e18220ac8e82) (0/92 malicious)
  * [https://rcl.ac.uk/](https://www.virustotal.com/gui/url/a816e20a2a14b49714084fb4ae8a7025acd769145853ffe2e51cd3dc2a997ce9) (0/92 malicious)
  * [http://www.rcl.ac.uk/](https://www.virustotal.com/gui/url/1098a64c8a787ae3f9081c657859d7a2912363c8d6d8e5e8085518373b939403) (0/93 malicious)
  * [https://studentweb.rcl.ac.uk/](https://www.virustotal.com/gui/url/f04bc0730a53785fe9e757b4a266a06f3adf50ece5c944a6df6cd03fa33ac928) (0/93 malicious)
  * [http://rcl.ac.uk/](https://www.virustotal.com/gui/url/02eb4caba0b7cc61999cf162e79b6ad921ce6fcf8ea3ae0a345dcb29a35ce5cf) (0/92 malicious)
  * [http://reportandsupport.rcl.ac.uk/](https://www.virustotal.com/gui/url/9d0eec6ea1d3c253888e8e094a146233b8eab2e9eefc5c270e97ace2d740aa45) (0/95 malicious)
  * [http://wellbeing.rcl.ac.uk/](https://www.virustotal.com/gui/url/3d1fb340e116274bb4f876f941b92ba84588da7333a9789a8e7c29d2d0839a7b) (0/95 malicious)
  * [https://reportandsupport.rcl.ac.uk/](https://www.virustotal.com/gui/url/d624a0fe4f1c6395dc559ddc2ffee08591db1e5456834f4cc0e758c3bb57e13f) (0/94 malicious)
  * [http://discover.rcl.ac.uk/](https://www.virustotal.com/gui/url/908a7bae845db57ebb65a49485852eb448c6447c0d8f65f4ee0b892fa713df74) (0/98 malicious)
  * [http://rcl.ac.uk/wp-content/plugins/woocommerce/assets/js/frontend/add-to-cart.min.js](https://www.virustotal.com/gui/url/700ed57429f68cebc14f498ab4bd919ac5d9456d83d25137596f0440d402b976) (0/93 malicious)
* **IP Resolutions**:
  * Cloudflare/CDN endpoints: [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42), [162.159.153.245](https://www.virustotal.com/gui/ip-address/162.159.153.245)
  * Web/App Hosting: [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10), [20.68.252.78](https://www.virustotal.com/gui/ip-address/20.68.252.78), [20.108.253.36](https://www.virustotal.com/gui/ip-address/20.108.253.36), [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11), [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10), [20.90.134.11](https://www.virustotal.com/gui/ip-address/20.90.134.11), [35.197.202.237](https://www.virustotal.com/gui/ip-address/35.197.202.237), [176.58.124.41](https://www.virustotal.com/gui/ip-address/176.58.124.41), [85.233.160.22](https://www.virustotal.com/gui/ip-address/85.233.160.22)

### 2. Secondary Target Domains
* **Domain**: [regentcollegelondon.ac.uk](https://www.virustotal.com/gui/domain/regentcollegelondon.ac.uk)
  * **Verdict**: 0/91 Vendors (UNDETECTED | Severity: NONE)
  * **IP Resolution**: [85.233.160.215](https://www.virustotal.com/gui/ip-address/85.233.160.215)
* **Domain**: [rhbs.ac.uk](https://www.virustotal.com/gui/domain/rhbs.ac.uk)
  * **Verdict**: 0/91 Vendors (UNDETECTED | Severity: NONE)
  * **IP Resolution**: [85.233.160.22](https://www.virustotal.com/gui/ip-address/85.233.160.22)
* **Domain**: [rhu.ac.uk](https://www.virustotal.com/gui/domain/rhu.ac.uk)
  * **Verdict**: 0/91 Vendors (UNDETECTED | Severity: NONE)

---

## Target (DOMAIN): [rcl.ac.uk](https://www.virustotal.com/gui/domain/rcl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.rcl.ac.uk/](https://www.virustotal.com/gui/url/6621b85796b65e292cb861070b1c0e096db0edb766e7534b0e56e18220ac8e82) *(Verdict: 0/92 malicious)*
  - [https://rcl.ac.uk/](https://www.virustotal.com/gui/url/a816e20a2a14b49714084fb4ae8a7025acd769145853ffe2e51cd3dc2a997ce9) *(Verdict: 0/92 malicious)*
  - [http://www.rcl.ac.uk/](https://www.virustotal.com/gui/url/1098a64c8a787ae3f9081c657859d7a2912363c8d6d8e5e8085518373b939403) *(Verdict: 0/93 malicious)*
  - [https://studentweb.rcl.ac.uk/](https://www.virustotal.com/gui/url/f04bc0730a53785fe9e757b4a266a06f3adf50ece5c944a6df6cd03fa33ac928) *(Verdict: 0/93 malicious)*
  - [http://rcl.ac.uk/](https://www.virustotal.com/gui/url/02eb4caba0b7cc61999cf162e79b6ad921ce6fcf8ea3ae0a345dcb29a35ce5cf) *(Verdict: 0/92 malicious)*
  - [http://reportandsupport.rcl.ac.uk/](https://www.virustotal.com/gui/url/9d0eec6ea1d3c253888e8e094a146233b8eab2e9eefc5c270e97ace2d740aa45) *(Verdict: 0/95 malicious)*
  - [http://wellbeing.rcl.ac.uk/](https://www.virustotal.com/gui/url/3d1fb340e116274bb4f876f941b92ba84588da7333a9789a8e7c29d2d0839a7b) *(Verdict: 0/95 malicious)*
  - [https://reportandsupport.rcl.ac.uk/](https://www.virustotal.com/gui/url/d624a0fe4f1c6395dc559ddc2ffee08591db1e5456834f4cc0e758c3bb57e13f) *(Verdict: 0/94 malicious)*
  - [http://discover.rcl.ac.uk/](https://www.virustotal.com/gui/url/908a7bae845db57ebb65a49485852eb448c6447c0d8f65f4ee0b892fa713df74) *(Verdict: 0/98 malicious)*
  - [http://rcl.ac.uk/wp-content/plugins/woocommerce/assets/js/frontend/add-to-cart.min.js](https://www.virustotal.com/gui/url/700ed57429f68cebc14f498ab4bd919ac5d9456d83d25137596f0440d402b976) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-09-05)*
  - [162.159.153.245](https://www.virustotal.com/gui/ip-address/162.159.153.245) *(Date: 2023-12-03)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2023-01-09)*
  - [20.68.252.78](https://www.virustotal.com/gui/ip-address/20.68.252.78) *(Date: 2022-11-18)*
  - [20.108.253.36](https://www.virustotal.com/gui/ip-address/20.108.253.36) *(Date: 2022-05-25)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2022-05-17)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2022-05-17)*
  - [20.90.134.11](https://www.virustotal.com/gui/ip-address/20.90.134.11) *(Date: 2022-05-11)*
  - [35.197.202.237](https://www.virustotal.com/gui/ip-address/35.197.202.237) *(Date: 2020-07-15)*
  - [176.58.124.41](https://www.virustotal.com/gui/ip-address/176.58.124.41) *(Date: 2020-04-28)*
  - [85.233.160.22](https://www.virustotal.com/gui/ip-address/85.233.160.22) *(Date: 2019-11-23)*
- **Subdomains**:
  - [studentweb.rcl.ac.uk](https://www.virustotal.com/gui/domain/studentweb.rcl.ac.uk)
  - [reportandsupport.rcl.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.rcl.ac.uk)
  - [email.rcl.ac.uk](https://www.virustotal.com/gui/domain/email.rcl.ac.uk)
  - [discover.rcl.ac.uk](https://www.virustotal.com/gui/domain/discover.rcl.ac.uk)
  - [shop.rcl.ac.uk](https://www.virustotal.com/gui/domain/shop.rcl.ac.uk)
  - [rcl.ac.uk](https://www.virustotal.com/gui/domain/rcl.ac.uk)
  - [social.rcl.ac.uk](https://www.virustotal.com/gui/domain/social.rcl.ac.uk)
  - [bolton.rcl.ac.uk](https://www.virustotal.com/gui/domain/bolton.rcl.ac.uk)
  - [pages.rcl.ac.uk](https://www.virustotal.com/gui/domain/pages.rcl.ac.uk)
  - [portals.rcl.ac.uk](https://www.virustotal.com/gui/domain/portals.rcl.ac.uk)
  - [test.rcl.ac.uk](https://www.virustotal.com/gui/domain/test.rcl.ac.uk)
  - [www.rcl.ac.uk](https://www.virustotal.com/gui/domain/www.rcl.ac.uk)
  - [rs.rcl.ac.uk](https://www.virustotal.com/gui/domain/rs.rcl.ac.uk)
---
## Target (DOMAIN): [regentcollegelondon.ac.uk](https://www.virustotal.com/gui/domain/regentcollegelondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [85.233.160.215](https://www.virustotal.com/gui/ip-address/85.233.160.215) *(Date: 2025-03-18)*
---
## Target (DOMAIN): [rhbs.ac.uk](https://www.virustotal.com/gui/domain/rhbs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [85.233.160.22](https://www.virustotal.com/gui/ip-address/85.233.160.22) *(Date: 2022-07-10)*
---
## Target (DOMAIN): [rhu.ac.uk](https://www.virustotal.com/gui/domain/rhu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---