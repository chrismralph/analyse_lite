# GTI Analysis Report
Generated on: 2026-07-31 12:37:11


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk)

**Date of Analysis:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Domain:** [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain infrastructure belonging to the Architectural Association School of Architecture, [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk). Aggregated security vendor scans across **91 engines** yielded **0 malicious detections**, establishing an overall security assessment verdict of **UNDETECTED** with a overall risk severity rating of **NONE**.

Key findings from the global threat intelligence data include:
- **Domain Standing & Clean Profile:** The apex domain [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk) and its evaluated sub-resources display no malicious indicators or association with known malicious campaigns across 91 enterprise security engines.
- **Communicating Artifacts:** Telemetry identified an Android application package, [uk.ac.aaschool.AAapp.apk (38c93c6cdcb0...)](https://www.virustotal.com/gui/file/38c93c6cdcb011cf2550f2f824d88ce9c5e6f0486be6a819bbadeb094e085c6e), communicating with the target infrastructure. Multi-engine evaluation returned a **0/72 malicious score**, confirming the file is benign and represents legitimate mobile application software.
- **Infrastructure Dynamics:** Historical IP resolution analysis reveals DNS shifts across three main IP addresses: [216.150.1.1](https://www.virustotal.com/gui/ip-address/216.150.1.1) (most recent, March 2026), [83.244.229.94](https://www.virustotal.com/gui/ip-address/83.244.229.94) (July 2020), and [83.244.229.75](https://www.virustotal.com/gui/ip-address/83.244.229.75) (August 2019).
- **Attack Surface Exposure:** Analysis identified 15 distinct subdomains containing administrative interfaces, intranet portals, CMS endpoints (e.g., Strapi), and development domains. While clean, these subdomains represent potential attack surface vectors requiring standard security posture management.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no active Threat Actors or organized Advanced Persistent Threat (APT) campaigns** were found associated with [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk), its subdomains, or its communicating file artifacts.

### Contextual Threat Assessment
1. **Infrastructure Spoofing / Typosquatting:** There is no evidence in current datasets indicating that [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk) is currently involved in or compromised by phishing actors hosting credential harvesters.
2. **Command & Control (C2) Activity:** None of the historical host resolutions or communicating binaries show telemetry linking the domain to active C2 channels or malware distribution campaigns.
3. **Exploitation Activity:** The absence of vendor flags indicates the domain is not actively being leveraged as a malicious proxy or watering hole targeting visitors.

---

## III. Actionable Summary

Although no active threats were identified, proactive defense measures are recommended to maintain security posture and reduce attack surface vulnerability.

### Prioritized Remediation & Defense Steps
1. **Audit Exposed Technical Subdomains:** Review access controls and security configurations on sensitive infrastructure endpoints such as [dev.aaschool.ac.uk](https://www.virustotal.com/gui/domain/dev.aaschool.ac.uk), [strapi.aaschool.ac.uk](https://www.virustotal.com/gui/domain/strapi.aaschool.ac.uk), and [intranet.aaschool.ac.uk](https://www.virustotal.com/gui/domain/intranet.aaschool.ac.uk). Ensure staging/development servers are protected behind Enterprise Single Sign-On (SSO) or VPNs.
2. **Enforce HTTPS Redirects across Legacy URLs:** Migration and TLS enforcement should be applied to plain HTTP URL entries (e.g., [http://www.aaschool.ac.uk/](https://www.virustotal.com/gui/url/613e9d07514a2ae20cdc3a7395efa3301cc6f6b482cd5f7ba54c04bb3c81da0f) and [http://collectionsblog.aaschool.ac.uk/](https://www.virustotal.com/gui/url/cf59b732bc65ac4a5c3d34659a5e8ed027c231033f87a1160b81edf79129c8fe)) to prevent potential man-in-the-middle (MitM) eavesdropping.
3. **Application Integrity Verification:** Implement code-signing verification and monitor the distribution channels of legitimate institutional mobile applications like [uk.ac.aaschool.AAapp.apk (38c93c6cdcb0...)](https://www.virustotal.com/gui/file/38c93c6cdcb011cf2550f2f824d88ce9c5e6f0486be6a819bbadeb094e085c6e) to prevent tampering or unauthorized repackaging.

### Proactive YARA Signature
The following YARA rule is provided to monitor network endpoints or file systems for the official institutional Android package [uk.ac.aaschool.AAapp.apk (38c93c6cdcb0...)](https://www.virustotal.com/gui/file/38c93c6cdcb011cf2550f2f824d88ce9c5e6f0486be6a819bbadeb094e085c6e):

```yara
rule Hunt_AAapp_Android_Package {
    meta:
        description = "Proactive threat hunting signature for AAapp Android package associated with aaschool.ac.uk domain"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "38c93c6cdcb011cf2550f2f824d88ce9c5e6f0486be6a819bbadeb094e085c6e"
        severity = "Informational"
    strings:
        $pkg_name = "uk.ac.aaschool.AAapp" ascii wide
        $zip_header = { 50 4B 03 04 }
    condition:
        $zip_header at 0 and $pkg_name
}
```

### Network Blocklist Candidates
* **Malicious Network Blocklist:** **None.** No IPs or domains in the telemetry data meet the threshold for malicious blocking. Blocking these assets would disrupt legitimate operational and academic traffic.
* **Monitoring & Baseline Candidates:** The following legitimate infrastructure IPs associated with [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk) should be retained in SOC SIEM logging profiles for behavioral anomaly tracking:
  - [216.150.1.1](https://www.virustotal.com/gui/ip-address/216.150.1.1) (Active Resolution)
  - [83.244.229.94](https://www.virustotal.com/gui/ip-address/83.244.229.94) (Historical)
  - [83.244.229.75](https://www.virustotal.com/gui/ip-address/83.244.229.75) (Historical)

---

## IV. Key Threats Identified

The threat dataset was evaluated across multiple categories of malicious severity:

### Critical Severity Threats
* **None Identified.** No files or network resources achieved high-confidence malicious flags.

### High / Medium Severity Threats
* **None Identified.** No malicious loaders, trojans, ransomware, or phishing landing pages were identified.

### Threat Breakdown Table

| Category | Indicator / Object | Detection Ratio | Risk Level |
| :--- | :--- | :--- | :--- |
| **Domain** | [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk) | 0/91 | **NONE** |
| **Communicating Binary** | [uk.ac.aaschool.AAapp.apk (38c93c6cdcb0...)](https://www.virustotal.com/gui/file/38c93c6cdcb011cf2550f2f824d88ce9c5e6f0486be6a819bbadeb094e085c6e) | 0/72 | **NONE** |
| **IP Infrastructure** | [216.150.1.1](https://www.virustotal.com/gui/ip-address/216.150.1.1) | Clean | **NONE** |

---

## V. Undetected/Benign Observations

All evaluated items within the target dataset returned clean verdicts across standard antivirus engines and threat intelligence platform feeds.

### 1. Evaluated Sub-URLs
All evaluated web paths linked to [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk) passed scanning without malicious findings:
- Main Institutional Sites: [https://aaschool.ac.uk/](https://www.virustotal.com/gui/url/089b25f8f3e9612b6f3016b86e859ded797dd6dc1a09cab81a087b4f0bdf0ed6) (0/92), [http://www.aaschool.ac.uk/](https://www.virustotal.com/gui/url/613e9d07514a2ae20cdc3a7395efa3301cc6f6b482cd5f7ba54c04bb3c81da0f) (0/92), [http://aaschool.ac.uk/](https://www.virustotal.com/gui/url/f7cf809129150e10233cdc1eb126a7af0f8f640a96166efbf7bafb1cf1ac93f4) (0/92)
- Academic & E-Commerce Portals: [https://bookshop.aaschool.ac.uk/](https://www.virustotal.com/gui/url/b0c492050f045b4538316771ab2920e6ce14ccb5539aab11d69c91ad197d76ad) (0/92), [https://visitingschool.aaschool.ac.uk/](https://www.virustotal.com/gui/url/cac927736e5e043b593575bd7b474110053b3429eeeb14594b6f7b6b775e71c9) (0/92)
- Academic Projects & Archives: [https://pr2025.aaschool.ac.uk/](https://www.virustotal.com/gui/url/cd1d8cce448e69266a1d2dc8d0a10d2b6bca36fb3f3b0df3aac50170267e68f3) (0/92), [http://projectsreview2011.aaschool.ac.uk/](https://www.virustotal.com/gui/url/f20fef7c5a1a03c9195eca99b7931ae3b96f1bff755a6d6699c6433cfb0e3090) (0/92), [https://projectsreview2011.aaschool.ac.uk/](https://www.virustotal.com/gui/url/236940f2c4f51e249d1f6800fc3f7a53576e55658255e89ba809422d85a4b9f1) (0/92), [http://pr2014.aaschool.ac.uk/](https://www.virustotal.com/gui/url/191720b6b4741a8c78b616e016541c18f154416c1036c55bf1d4648985c1e4d8) (0/95)
- Collections & Events: [https://groundlab.aaschool.ac.uk/](https://www.virustotal.com/gui/url/daa8c9b30698bf747ee64d5158be84faabb428562e53cbc188f43bef87b12105) (0/92), [https://collectionsblog.aaschool.ac.uk/](https://www.virustotal.com/gui/url/2d269de3170ee24b7f15b98f43c21eb736c58a29eedfe242a137960446b818c7) (0/92), [http://collectionsblog.aaschool.ac.uk/](https://www.virustotal.com/gui/url/cf59b732bc65ac4a5c3d34659a5e8ed027c231033f87a1160b81edf79129c8fe) (0/92), [https://memberevents.aaschool.ac.uk/](https://www.virustotal.com/gui/url/8bb64b5f642cfc9079534e17ff398b7f4bd0b8db556dc8cddae7adc8f525b146) (0/92), [http://memberevents.aaschool.ac.uk/](https://www.virustotal.com/gui/url/8d149778837ffedfa82b9fc541f7775e764fa322a6094fd0f72ee212f5ae2b8c) (0/92), [https://archives.aaschool.ac.uk/](https://www.virustotal.com/gui/url/2f9a195639b134f456fc99466efa4446c3859e363f79e82dc201e99f4436013c) (0/92)

### 2. Communicating Application File
- [uk.ac.aaschool.AAapp.apk (38c93c6cdcb0...)](https://www.virustotal.com/gui/file/38c93c6cdcb011cf2550f2f824d88ce9c5e6f0486be6a819bbadeb094e085c6e)
  - **Detection Score:** 0/72 engines flagged this binary.
  - **Analysis:** This artifact is an Android Application Package (APK) serving as a mobile client interface for students and staff. It communicates legitimately with backend servers under [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk).

### 3. Subdomain Map & Infrastructure Overview
The domain hosts active subdomains representing core functions:
- **Internal / User Access:** [intranet.aaschool.ac.uk](https://www.virustotal.com/gui/domain/intranet.aaschool.ac.uk), [member.aaschool.ac.uk](https://www.virustotal.com/gui/domain/member.aaschool.ac.uk), [aamembers.aaschool.ac.uk](https://www.virustotal.com/gui/domain/aamembers.aaschool.ac.uk), [members.aaschool.ac.uk](https://www.virustotal.com/gui/domain/members.aaschool.ac.uk)
- **Application & Development:** [apps.aaschool.ac.uk](https://www.virustotal.com/gui/domain/apps.aaschool.ac.uk), [dev.aaschool.ac.uk](https://www.virustotal.com/gui/domain/dev.aaschool.ac.uk), [strapi.aaschool.ac.uk](https://www.virustotal.com/gui/domain/strapi.aaschool.ac.uk), [assetportal.aaschool.ac.uk](https://www.virustotal.com/gui/domain/assetportal.aaschool.ac.uk)
- **Academic Program Portals:** [metropolitanlandscapes.aaschool.ac.uk](https://www.virustotal.com/gui/domain/metropolitanlandscapes.aaschool.ac.uk), [pr2026.aaschool.ac.uk](https://www.virustotal.com/gui/domain/pr2026.aaschool.ac.uk), [conservationandreuse.aaschool.ac.uk](https://www.virustotal.com/gui/domain/conservationandreuse.aaschool.ac.uk), [trove.aaschool.ac.uk](https://www.virustotal.com/gui/domain/trove.aaschool.ac.uk), [dpvoice.aaschool.ac.uk](https://www.virustotal.com/gui/domain/dpvoice.aaschool.ac.uk), [pr2025.aaschool.ac.uk](https://www.virustotal.com/gui/domain/pr2025.aaschool.ac.uk), [margherissima.aaschool.ac.uk](https://www.virustotal.com/gui/domain/margherissima.aaschool.ac.uk)

### Historical Infrastructure Mapping
- [216.150.1.1](https://www.virustotal.com/gui/ip-address/216.150.1.1) — Observed in March 2026.
- [83.244.229.94](https://www.virustotal.com/gui/ip-address/83.244.229.94) — Observed in July 2020.
- [83.244.229.75](https://www.virustotal.com/gui/ip-address/83.244.229.75) — Observed in August 2019.

---

## Target (DOMAIN): [aaschool.ac.uk](https://www.virustotal.com/gui/domain/aaschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://aaschool.ac.uk/](https://www.virustotal.com/gui/url/089b25f8f3e9612b6f3016b86e859ded797dd6dc1a09cab81a087b4f0bdf0ed6) *(Verdict: 0/92 malicious)*
  - [https://bookshop.aaschool.ac.uk/](https://www.virustotal.com/gui/url/b0c492050f045b4538316771ab2920e6ce14ccb5539aab11d69c91ad197d76ad) *(Verdict: 0/92 malicious)*
  - [http://www.aaschool.ac.uk/](https://www.virustotal.com/gui/url/613e9d07514a2ae20cdc3a7395efa3301cc6f6b482cd5f7ba54c04bb3c81da0f) *(Verdict: 0/92 malicious)*
  - [https://pr2025.aaschool.ac.uk/](https://www.virustotal.com/gui/url/cd1d8cce448e69266a1d2dc8d0a10d2b6bca36fb3f3b0df3aac50170267e68f3) *(Verdict: 0/92 malicious)*
  - [https://groundlab.aaschool.ac.uk/](https://www.virustotal.com/gui/url/daa8c9b30698bf747ee64d5158be84faabb428562e53cbc188f43bef87b12105) *(Verdict: 0/92 malicious)*
  - [http://projectsreview2011.aaschool.ac.uk/](https://www.virustotal.com/gui/url/f20fef7c5a1a03c9195eca99b7931ae3b96f1bff755a6d6699c6433cfb0e3090) *(Verdict: 0/92 malicious)*
  - [https://collectionsblog.aaschool.ac.uk/](https://www.virustotal.com/gui/url/2d269de3170ee24b7f15b98f43c21eb736c58a29eedfe242a137960446b818c7) *(Verdict: 0/92 malicious)*
  - [https://memberevents.aaschool.ac.uk/](https://www.virustotal.com/gui/url/8bb64b5f642cfc9079534e17ff398b7f4bd0b8db556dc8cddae7adc8f525b146) *(Verdict: 0/92 malicious)*
  - [http://collectionsblog.aaschool.ac.uk/](https://www.virustotal.com/gui/url/cf59b732bc65ac4a5c3d34659a5e8ed027c231033f87a1160b81edf79129c8fe) *(Verdict: 0/92 malicious)*
  - [http://memberevents.aaschool.ac.uk/](https://www.virustotal.com/gui/url/8d149778837ffedfa82b9fc541f7775e764fa322a6094fd0f72ee212f5ae2b8c) *(Verdict: 0/92 malicious)*
  - [https://archives.aaschool.ac.uk/](https://www.virustotal.com/gui/url/2f9a195639b134f456fc99466efa4446c3859e363f79e82dc201e99f4436013c) *(Verdict: 0/92 malicious)*
  - [https://visitingschool.aaschool.ac.uk/](https://www.virustotal.com/gui/url/cac927736e5e043b593575bd7b474110053b3429eeeb14594b6f7b6b775e71c9) *(Verdict: 0/92 malicious)*
  - [http://aaschool.ac.uk/](https://www.virustotal.com/gui/url/f7cf809129150e10233cdc1eb126a7af0f8f640a96166efbf7bafb1cf1ac93f4) *(Verdict: 0/92 malicious)*
  - [http://pr2014.aaschool.ac.uk/](https://www.virustotal.com/gui/url/191720b6b4741a8c78b616e016541c18f154416c1036c55bf1d4648985c1e4d8) *(Verdict: 0/95 malicious)*
  - [https://projectsreview2011.aaschool.ac.uk/](https://www.virustotal.com/gui/url/236940f2c4f51e249d1f6800fc3f7a53576e55658255e89ba809422d85a4b9f1) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [uk.ac.aaschool.AAapp.apk (38c93c6cdcb0...)](https://www.virustotal.com/gui/file/38c93c6cdcb011cf2550f2f824d88ce9c5e6f0486be6a819bbadeb094e085c6e) *(Verdict: 0/72 malicious)*
- **IP / Domain Resolutions**:
  - [216.150.1.1](https://www.virustotal.com/gui/ip-address/216.150.1.1) *(Date: 2026-03-12)*
  - [83.244.229.94](https://www.virustotal.com/gui/ip-address/83.244.229.94) *(Date: 2020-07-17)*
  - [83.244.229.75](https://www.virustotal.com/gui/ip-address/83.244.229.75) *(Date: 2019-08-27)*
- **Subdomains**:
  - [metropolitanlandscapes.aaschool.ac.uk](https://www.virustotal.com/gui/domain/metropolitanlandscapes.aaschool.ac.uk)
  - [intranet.aaschool.ac.uk](https://www.virustotal.com/gui/domain/intranet.aaschool.ac.uk)
  - [pr2026.aaschool.ac.uk](https://www.virustotal.com/gui/domain/pr2026.aaschool.ac.uk)
  - [member.aaschool.ac.uk](https://www.virustotal.com/gui/domain/member.aaschool.ac.uk)
  - [conservationandreuse.aaschool.ac.uk](https://www.virustotal.com/gui/domain/conservationandreuse.aaschool.ac.uk)
  - [trove.aaschool.ac.uk](https://www.virustotal.com/gui/domain/trove.aaschool.ac.uk)
  - [aamembers.aaschool.ac.uk](https://www.virustotal.com/gui/domain/aamembers.aaschool.ac.uk)
  - [dpvoice.aaschool.ac.uk](https://www.virustotal.com/gui/domain/dpvoice.aaschool.ac.uk)
  - [assetportal.aaschool.ac.uk](https://www.virustotal.com/gui/domain/assetportal.aaschool.ac.uk)
  - [pr2025.aaschool.ac.uk](https://www.virustotal.com/gui/domain/pr2025.aaschool.ac.uk)
  - [strapi.aaschool.ac.uk](https://www.virustotal.com/gui/domain/strapi.aaschool.ac.uk)
  - [dev.aaschool.ac.uk](https://www.virustotal.com/gui/domain/dev.aaschool.ac.uk)
  - [margherissima.aaschool.ac.uk](https://www.virustotal.com/gui/domain/margherissima.aaschool.ac.uk)
  - [apps.aaschool.ac.uk](https://www.virustotal.com/gui/domain/apps.aaschool.ac.uk)
  - [members.aaschool.ac.uk](https://www.virustotal.com/gui/domain/members.aaschool.ac.uk)
---