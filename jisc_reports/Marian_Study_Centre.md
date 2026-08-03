# GTI Analysis Report
Generated on: 2026-07-31 13:18:19


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain target **[marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)** utilizing global threat telemetry. Based on analysis across 91 security vendors, the domain carries an overall assessment verdict of **UNDETECTED** with a threat severity rating of **NONE**. 

Key analytical findings include:
- **Clean Vendor Verdict**: 0 out of 91 security vendors flagged **[marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)** as malicious or suspicious.
- **Infrastructure Footprint**: The domain resolves to shared web hosting IP infrastructure, with historical resolutions spanning provider ranges such as **[185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)**, **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)**, **[185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186)**, **[23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)**, **[185.25.241.23](https://www.virustotal.com/gui/ip-address/185.25.241.23)**, and **[46.18.172.10](https://www.virustotal.com/gui/ip-address/46.18.172.10)**.
- **Favicon Similarity Clustering**: 20 correlated web asset files share identical favicon hashes with the domain. This pattern typically indicates common platform usage (e.g., standard CMS template favicons or default cloud hosting icons) rather than active credential harvesting or phishing operations.

Currently, **[marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)** poses a negligible operational threat to the enterprise. Standard perimeter monitoring and passive domain tracking are recommended.

---

## II. Threat Actors and Campaigns

Direct analysis of telemetry confirms that **no active Threat Actors or specific Cyber Campaigns** are associated with **[marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)** or its immediate subdomains at this time. 

### Strategic Considerations & Lookalike Risk
While no advanced persistent threat (APT) groups or financially motivated threat actors have been tied to this asset:
- **Favicon Overlaps**: Shared favicon signatures across multiple domains can occasionally be leveraged by threat actors conducting typosquatting or brand imitation campaigns.
- **Multi-Tenant Infrastructure**: The historical IP infrastructure—specifically ranges associated with **[185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)** and **[23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)**—represents shared web hosting nodes. While hosting benign domain assets, multi-tenant environments carry inherent risk of IP co-location with malicious neighbors.

---

## III. Actionable Summary

To maintain defensive readiness and continuously validate the benign posture of this infrastructure, the following prioritized remediation and hunting actions should be implemented.

### Prioritized Defensive Actions
1. **Passive DNS & IP Monitoring**: Implement passive DNS logging for **[marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)** and associated hostnames to detect any sudden hosting transitions or DNS poisoning attempts.
2. **Favicon Hash Tracking**: Track changes to web application favicons across enterprise assets to prevent lookalike deployment in phishing schemes.

### Draft YARA Detection Syntax
The following YARA rule is drafted to identify and hunt for generic web favicon asset files associated with default platform web templates across endpoint and network storage repositories:

```yara
rule Web_Asset_Favicon_Generic_Header {
    meta:
        description = "Detects standard web favicon asset files based on magic header bytes"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "marianstudies.ac.uk"
    strings:
        $ico_magic = { 00 00 01 00 }
        $png_magic = { 89 50 4E 47 0D 0A 1A 0A }
    condition:
        ($ico_magic at 0 or $png_magic at 0) and filesize < 100KB
}
```

### Network Blocklist / Telemetry Candidates
The following network indicators have been analyzed. While currently unflagged as malicious, they represent historical and active infrastructure touchpoints for monitoring systems:

- **Domains & Subdomains**:
  - **[marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)**
  - **[www.marianstudies.ac.uk](https://www.virustotal.com/gui/domain/www.marianstudies.ac.uk)**
- **Contacted URLs**:
  - **[http://marianstudies.ac.uk/](https://www.virustotal.com/gui/url/5aa0106c199a203c6044786847ba964814aea1a9422907b24734d070151cce95)**
- **Historical IP Addresses**:
  - **[185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)**
  - **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)**
  - **[185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186)**
  - **[23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)**
  - **[185.25.241.23](https://www.virustotal.com/gui/ip-address/185.25.241.23)**
  - **[46.18.172.10](https://www.virustotal.com/gui/ip-address/46.18.172.10)**

---

## IV. Key Threats Identified

A breakdown of findings categorized by severity level:

### Critical Severity
*No malicious files or critical threats identified.*

### High Severity
*No high-severity malicious samples or active exploits identified.*

### Medium Severity
*No medium-severity threats identified.*

### Low / Informational Severity
- **Infrastructure Co-Location Risk**: The primary domain **[marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)** historically resolves across shared cloud providers (e.g., **[185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)** and **[23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)**). Multi-tenant hosting environments present minimal operational risk related to shared IP reputations.

---

## V. Undetected / Benign Observations

A thorough investigation of the correlated telemetry confirms that the majority of identified indicators are entirely benign web components and legitimate infrastructure.

### Target Domain & Subdomains
- **[marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)**: Evaluated by 91 security engines with zero detection flags (Verdict: UNDETECTED).
- **[www.marianstudies.ac.uk](https://www.virustotal.com/gui/domain/www.marianstudies.ac.uk)**: Canonical web host subdomain functioning normally without security anomalies.
- **[http://marianstudies.ac.uk/](https://www.virustotal.com/gui/url/5aa0106c199a203c6044786847ba964814aea1a9422907b24734d070151cce95)**: Contacted HTTP endpoint evaluated by 71 vendors with 0 detections.

### Favicon File Correlations
Telemetry revealed 20 file objects sharing identical favicon hashes with **[marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)**. These files represent non-malicious image and web asset binaries deployed across standardized website templates:

1. **[cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801](https://www.virustotal.com/gui/file/cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801)**
2. **[f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831](https://www.virustotal.com/gui/file/f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831)**
3. **[d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8](https://www.virustotal.com/gui/file/d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8)**
4. **[4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54](https://www.virustotal.com/gui/file/4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54)**
5. **[5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72](https://www.virustotal.com/gui/file/5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72)**
6. **[41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901](https://www.virustotal.com/gui/file/41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901)**
7. **[9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb](https://www.virustotal.com/gui/file/9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb)**
8. **[f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c](https://www.virustotal.com/gui/file/f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c)**
9. **[7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152](https://www.virustotal.com/gui/file/7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152)**
10. **[9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210](https://www.virustotal.com/gui/file/9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210)**
11. **[fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4](https://www.virustotal.com/gui/file/fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4)**
12. **[fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9)**
13. **[ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec](https://www.virustotal.com/gui/file/ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec)**
14. **[3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f)**
15. **[cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40)**
16. **[c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136](https://www.virustotal.com/gui/file/c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136)**
17. **[43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103](https://www.virustotal.com/gui/file/43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103)**
18. **[4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4](https://www.virustotal.com/gui/file/4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4)**
19. **[6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175](https://www.virustotal.com/gui/file/6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175)**
20. **[91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9](https://www.virustotal.com/gui/file/91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9)**

### Infrastructure Analysis
Historical IP resolutions for **[marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)** showcase migration across standard cloud hosting subnets:
- **[185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)**, **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)**, and **[185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186)** (Active since late 2020).
- **[23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)** (Resolved in 2019).
- **[185.25.241.23](https://www.virustotal.com/gui/ip-address/185.25.241.23)** (Resolved in early 2019).
- **[46.18.172.10](https://www.virustotal.com/gui/ip-address/46.18.172.10)** (Resolved in late 2016).

All historical hosting providers exhibit normal usage profiles without active malicious listings. No further blocking actions are recommended at present.

---

## Target (DOMAIN): [marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801](https://www.virustotal.com/gui/file/cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801) (Type: FILE)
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
  - [4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4](https://www.virustotal.com/gui/file/4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4) (Type: FILE)
  - [6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175](https://www.virustotal.com/gui/file/6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175) (Type: FILE)
  - [91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9](https://www.virustotal.com/gui/file/91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://marianstudies.ac.uk/](https://www.virustotal.com/gui/url/5aa0106c199a203c6044786847ba964814aea1a9422907b24734d070151cce95) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171) *(Date: 2020-11-17)*
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2020-11-17)*
  - [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186) *(Date: 2020-11-17)*
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2019-09-13)*
  - [185.25.241.23](https://www.virustotal.com/gui/ip-address/185.25.241.23) *(Date: 2019-02-11)*
  - [46.18.172.10](https://www.virustotal.com/gui/ip-address/46.18.172.10) *(Date: 2016-12-25)*
- **Subdomains**:
  - [marianstudies.ac.uk](https://www.virustotal.com/gui/domain/marianstudies.ac.uk)
  - [www.marianstudies.ac.uk](https://www.virustotal.com/gui/domain/www.marianstudies.ac.uk)
---