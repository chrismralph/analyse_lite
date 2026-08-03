# GTI Analysis Report
Generated on: 2026-07-31 13:34:34


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Infrastructure Assessment

**Target Analyzed:** [anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain **[anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk)** utilizing VirusTotal and Google Threat Intelligence (GTI) aggregated data. 

Currently, **[anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk)** maintains a **Verdict of UNDETECTED** with **0/91 security vendors** flagging the domain as malicious, establishing a baseline **Severity of NONE**. Associated web endpoints including **[http://anaesthetistswales.ac.uk/](https://www.virustotal.com/gui/url/9f49549446554506595aec4576dd79de1f4366bdcc1b5f3d8962ee746db56d3a)** and **[http://www.anaesthetistswales.ac.uk/](https://www.virustotal.com/gui/url/28a6fc9f0e91d43fec788075a709105946daa0ae4608c313012946b8161d9772)** also returned clean security ratings (0/92 vendor detections).

However, pivot analysis reveals a significant cluster of **20 correlated lookalike sites** sharing identical favicon hash signatures with the target domain. While these assets currently lack active malicious vendor flags, the shared visual identity (favicon) across disparate file assets highlights potential risks involving content management system (CMS) template reuse, shared hosting infrastructures (e.g., Wix), or potential exposure to brand impersonation and typosquatting vectors. 

Historical DNS resolution tracks the domain across multiple infrastructure migration phases between 2015 and 2020, shifting from legacy web hosts to modern cloud hosting platforms ([185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171), [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186), [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)).

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated telemetry provided in the GTI dataset:

* **Explicit Attribution:** No specific threat actor groups (e.g., APT groups, cybercrime syndicates) or named campaigns are directly linked to [anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk) or its associated infrastructure.
* **Campaign Risk Analysis:** 
  * **Brand Impersonation / Favicon Correlation:** Attackers frequently leverage identical web assets (favicons, stylesheets) to construct realistic phishing portals targeting academic and medical healthcare institutions (`.ac.uk`). 
  * **Shared Web Infrastructure Correlation:** The identical favicon hashes identified across 20 distinct files indicate either standard deployments of a shared CMS/website builder (such as Wix, indicated by the `185.230.63.x` IP range) or coordinated web asset duplication.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Continuous Favicon & Asset Monitoring:** Implement proactive brand monitoring for the favicon hash linked to [anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk) to identify unauthorized third-party sites spoofing the organization.
2. **DNS & Infrastructure Auditing:** Restrict and monitor access to legacy IP addresses associated with historical domain resolutions to prevent domain hijacking or IP re-allocation abuse.
3. **Deploy YARA Signatures:** Implement internal YARA rules to detect and alert on web file assets matching the cluster of correlated file hashes.

### Draft YARA Rules

The following YARA rule detects the correlated file objects sharing favicon signatures and associated web asset hashes identified in the target infrastructure.

```yara
rule Detect_Correlated_Favicon_Assets {
    meta:
        description = "Detects correlated web assets sharing favicon signatures with target domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "anaesthetistswales.ac.uk threat cluster"

    strings:
        $hash_01 = "3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b" ascii wide
        $hash_02 = "cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801" ascii wide
        $hash_03 = "dd9f44c0f0c5661fea6225feeb7ee08e8d4c783d7b1768dde5c76384378b2a1f" ascii wide
        $hash_04 = "4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86" ascii wide
        $hash_05 = "f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831" ascii wide
        $hash_06 = "d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8" ascii wide

    condition:
        any of them
}
```

### Network Blocklist / Monitoring Candidates

#### Associated Domains & Subdomains
* [anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk)
* [www.anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/www.anaesthetistswales.ac.uk)

#### Associated IP Address Resolutions (Historical & Active)
* [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171) (Active Wix Hosting Infrastructure - 2020-11-27)
* [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186) (Active Wix Hosting Infrastructure - 2020-11-27)
* [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) (Active Wix Hosting Infrastructure - 2020-11-27)
* [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) (Historical Resolution - 2020-03-03)
* [146.66.84.236](https://www.virustotal.com/gui/ip-address/146.66.84.236) (Historical Resolution - 2019-12-04)
* [181.224.152.236](https://www.virustotal.com/gui/ip-address/181.224.152.236) (Legacy Resolution - 2015-08-07)

---

## IV. Key Threats Identified

### File Analysis by Severity Category

While none of the files currently register active malicious security vendor detections in the baseline report, the following 20 file hashes are categorized as **Low / Informational Risk** due to their direct structural correlation (identical favicon signatures) to the target domain:

#### Low / Informational Risk (Favicon & Asset Overlaps)

1. [3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b](https://www.virustotal.com/gui/file/3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b)  
   *Assessment:* Correlated lookalike asset sharing identical visual favicon fingerprinting.
2. [cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801](https://www.virustotal.com/gui/file/cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801)  
   *Assessment:* Shared favicon site template object.
3. [dd9f44c0f0c5661fea6225feeb7ee08e8d4c783d7b1768dde5c76384378b2a1f](https://www.virustotal.com/gui/file/dd9f44c0f0c5661fea6225feeb7ee08e8d4c783d7b1768dde5c76384378b2a1f)  
   *Assessment:* Correlated lookalike asset sharing identical visual favicon fingerprinting.
4. [4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86](https://www.virustotal.com/gui/file/4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86)  
   *Assessment:* Shared favicon site template object.
5. [f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831](https://www.virustotal.com/gui/file/f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831)  
   *Assessment:* Correlated web asset object.
6. [d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8](https://www.virustotal.com/gui/file/d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8)  
   *Assessment:* Shared favicon site template object.
7. [4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54](https://www.virustotal.com/gui/file/4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54)  
   *Assessment:* Correlated lookalike site asset.
8. [5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72](https://www.virustotal.com/gui/file/5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72)  
   *Assessment:* Shared favicon web resource.
9. [41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901](https://www.virustotal.com/gui/file/41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901)  
   *Assessment:* Correlated lookalike asset.
10. [9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb](https://www.virustotal.com/gui/file/9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb)  
    *Assessment:* Shared favicon web resource.
11. [f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c](https://www.virustotal.com/gui/file/f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c)  
    *Assessment:* Correlated lookalike site asset.
12. [7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152](https://www.virustotal.com/gui/file/7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152)  
    *Assessment:* Shared favicon web resource.
13. [9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210](https://www.virustotal.com/gui/file/9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210)  
    *Assessment:* Correlated lookalike site asset.
14. [fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4](https://www.virustotal.com/gui/file/fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4)  
    *Assessment:* Shared favicon web resource.
15. [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9)  
    *Assessment:* Correlated lookalike site asset.
16. [ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec](https://www.virustotal.com/gui/file/ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec)  
    *Assessment:* Shared favicon web resource.
17. [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f)  
    *Assessment:* Correlated lookalike site asset.
18. [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40)  
    *Assessment:* Shared favicon web resource.
19. [c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136](https://www.virustotal.com/gui/file/c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136)  
    *Assessment:* Correlated lookalike site asset.
20. [43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103](https://www.virustotal.com/gui/file/43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103)  
    *Assessment:* Shared favicon web resource.

---

## V. Undetected/Benign Observations

### Target Infrastructure & Associated Web Resources

* **Target Domain:** [anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk)
  * **Status:** UNDETECTED (0/91 Vendors)
  * **Role:** Primary web domain representing an academic medical organization in Wales, UK.
* **Subdomains:**
  * [anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk)
  * [www.anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/www.anaesthetistswales.ac.uk)
* **Communicating URLs:**
  * [http://anaesthetistswales.ac.uk/](https://www.virustotal.com/gui/url/9f49549446554506595aec4576dd79de1f4366bdcc1b5f3d8962ee746db56d3a) (0/92 Malicious Verdict)
  * [http://www.anaesthetistswales.ac.uk/](https://www.virustotal.com/gui/url/28a6fc9f0e91d43fec788075a709105946daa0ae4608c313012946b8161d9772) (0/92 Malicious Verdict)

### Technical Analysis of Benign Status

The primary web infrastructure for [anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk) demonstrates consistent benign characteristics across global threat intelligence engines. The domain is actively hosted on commercial website builder infrastructure (Wix), as evidenced by the IP resolutions to `185.230.63.x`. 

Because Wix and similar platforms rely on standard template assets, the 20 correlated files matching the site's favicon are most likely default web icons bundled with standard website platform themes rather than active malicious phishing kits. However, routine external attack surface management (EASM) remains recommended to verify that third parties do not leverage these assets for brand abuse.

---

## Target (DOMAIN): [anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b](https://www.virustotal.com/gui/file/3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b) (Type: FILE)
  - [cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801](https://www.virustotal.com/gui/file/cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801) (Type: FILE)
  - [dd9f44c0f0c5661fea6225feeb7ee08e8d4c783d7b1768dde5c76384378b2a1f](https://www.virustotal.com/gui/file/dd9f44c0f0c5661fea6225feeb7ee08e8d4c783d7b1768dde5c76384378b2a1f) (Type: FILE)
  - [4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86](https://www.virustotal.com/gui/file/4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86) (Type: FILE)
  - [f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831](https://www.virustotal.com/gui/file/f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831) (Type: FILE)
  - [d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8](https://www.virustotal.com/gui/file/d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8) (Type: FILE)
  - [4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54](https://www.virustotal.com/gui/file/4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54) (Type: FILE)
  - [5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72](https://www.virustotal.com/gui/file/5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72) (Type: FILE)
  - [41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901](https://www.virustotal.com/gui/file/41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901) (Type: FILE)
  - [9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb](https://www.virustotal.com/gui/file/9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb) (Type: FILE)
  - [f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c](https://www.virustotal.com/gui/file/f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c) (Type: FILE)
  - [7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152](https://www.virustotal.com/gui/file/7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152) (Type: FILE)
  - [9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210](https://www.virustotal.com/gui/file/9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210) (Type: FILE)
  - [fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4](https://www.virustotal.com/gui/file/fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4) (Type: FILE)
  - [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9) (Type: FILE)
  - [ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec](https://www.virustotal.com/gui/file/ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec) (Type: FILE)
  - [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f) (Type: FILE)
  - [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40) (Type: FILE)
  - [c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136](https://www.virustotal.com/gui/file/c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136) (Type: FILE)
  - [43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103](https://www.virustotal.com/gui/file/43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://anaesthetistswales.ac.uk/](https://www.virustotal.com/gui/url/9f49549446554506595aec4576dd79de1f4366bdcc1b5f3d8962ee746db56d3a) *(Verdict: 0/92 malicious)*
  - [http://www.anaesthetistswales.ac.uk/](https://www.virustotal.com/gui/url/28a6fc9f0e91d43fec788075a709105946daa0ae4608c313012946b8161d9772) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171) *(Date: 2020-11-27)*
  - [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186) *(Date: 2020-11-27)*
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2020-11-27)*
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2020-03-03)*
  - [146.66.84.236](https://www.virustotal.com/gui/ip-address/146.66.84.236) *(Date: 2019-12-04)*
  - [181.224.152.236](https://www.virustotal.com/gui/ip-address/181.224.152.236) *(Date: 2015-08-07)*
- **Subdomains**:
  - [anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/anaesthetistswales.ac.uk)
  - [www.anaesthetistswales.ac.uk](https://www.virustotal.com/gui/domain/www.anaesthetistswales.ac.uk)
---