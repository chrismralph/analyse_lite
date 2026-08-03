# GTI Analysis Report
Generated on: 2026-07-31 12:55:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of the infrastructure assets associated with educational domain entities: **[adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)** and **[adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)**. Telemetry gathered from VirusTotal and Google Threat Intelligence (GTI) as of July 31, 2026, indicates an overall **UNDETECTED / BENIGN** security posture with **NONE** baseline severity across the apex domain targets.

Key findings from the aggregated intelligence data include:
1. **Target Infrastructure Integrity**: Both primary domains—**[adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)** (0/91 vendor flags) and **[adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)** (0/91 vendor flags)—show no direct malicious categorization from security vendors.
2. **Low-Confidence Anomaly on Sub-path**: A single sub-path endpoint, **[https://adultlearningbc.ac.uk/policies/](https://www.virustotal.com/gui/url/dc83e256024ed8bade897ebe34d9fab92c54dbd604f466ab4e3b4fdaaaa6f8af)**, generated a single low-confidence malicious vendor detection (1/96). This is currently assessed as a potential false positive or minor web policy detection, though it requires routine web application auditing.
3. **Shared Infrastructure & Infrastructure Clustering**: Both domain targets share historical IP resolutions, notably hosting IP **[217.19.242.117](https://www.virustotal.com/gui/ip-address/217.19.242.117)** (associated with **[adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)** in April 2020 and **[adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)** in September 2019). Additionally, **[adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)** resolved to **[217.19.242.100](https://www.virustotal.com/gui/ip-address/217.19.242.100)** in January 2019.
4. **Content & Document Assets**: Legitimate educational content paths, course registration endpoints, and administrative subdomains (such as **[learner.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/learner.adultlearningbc.ac.uk)** and **[tutor.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/tutor.adultlearningbc.ac.uk)**) exhibit zero security flags across all vendor telemetry.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based on the current telemetry provided in the GTI dataset, **no specific Advanced Persistent Threat (APT) groups or known threat actor entities** (e.g., nation-state APTs, ransomware syndicates) are explicitly linked to these infrastructure assets. 

### Campaign Analysis
- **Domain Typo-Squatting / Alias Assessment**: The presence of both **[adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)** and **[adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)** sharing historical resolution to **[217.19.242.117](https://www.virustotal.com/gui/ip-address/217.19.242.117)** suggests either an official domain migration, defensive domain registration by the operating educational institution, or a legacy typo-alias. No active phishing or active adversary infrastructure campaign was observed targeting these specific assets.
- **Web Application Vulnerability Exploitation (Risk Factor)**: The lone flagged endpoint **[https://adultlearningbc.ac.uk/policies/](https://www.virustotal.com/gui/url/dc83e256024ed8bade897ebe34d9fab92c54dbd604f466ab4e3b4fdaaaa6f8af)** resides on a WordPress CMS installation (evident from associated asset paths like **[https://adultlearningbc.ac.uk/wp-content/uploads/Early-Years-Educator-as-of-April-1st-2024.pdf](https://www.virustotal.com/gui/url/9e81477e98bcbdcdd8ee48c988d79d8c4f173e84a9557e9463e173a139f98b8d)**). Public-facing WordPress sites often present targets for opportunistic exploitation (e.g., compromised plugins, injection attacks). However, no malicious payload deployment or campaign footprint was confirmed.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Web Content & CMS Audit**: Inspect the server directory and web application code corresponding to **[https://adultlearningbc.ac.uk/policies/](https://www.virustotal.com/gui/url/dc83e256024ed8bade897ebe34d9fab92c54dbd604f466ab4e3b4fdaaaa6f8af)** to verify that no unauthorized scripts, redirect mechanisms, or malicious WordPress plugins have been injected. Submit a false positive re-assessment request to security vendors if clean.
2. **Infrastructure Alignment & DNS Management**: Audit DNS records for legacy domains such as **[adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)** and associated subdomains (**[host.adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/host.adultlearningbcc.ac.uk)**). Ensure non-active domains strictly implement defensive DNS policies (e.g., `SPF v=spf1 -all`, strict DMARC `p=reject`, and DNS SEC).
3. **Web Application Firewall (WAF) & Monitoring**: Verify that WAF policies protect the active subdomains **[learner.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/learner.adultlearningbc.ac.uk)** and **[tutor.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/tutor.adultlearningbc.ac.uk)** against common web application threat vectors (SQLi, XSS, file upload exploits).

### Threat Detection Rules (YARA Syntax)

The following draft YARA rule is designed to scan web server directories (such as WordPress CMS policy subfolders) for suspicious PHP injection patterns or malicious redirects that could compromise educational policy pages:

```yara
rule Web_Compromise_Educational_Policy_Inject {
    meta:
        description = "Detects potential PHP web shell or suspicious script injection in CMS policy directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Analysis of adultlearningbc.ac.uk policies path"
    strings:
        $php_tag = "<?php" ascii wide
        $s1 = "eval(base64_decode(" ascii wide
        $s2 = "gzinflate(base64_decode(" ascii wide
        $s3 = "system($_GET[" ascii wide
        $s4 = "passthru($_POST[" ascii wide
        $policy_str = "policies" ascii wide nocase
    condition:
        $php_tag and $policy_str and 1 of ($s1, $s2, $s3, $s4)
}
```

### Network Blocklist & Sentinel Candidates

The following network indicators should be added to organizational SIEM/EDR watchlists for monitoring and threat hunting purposes:

#### Suspicious URL / Endpoint Watchlist
- **[https://adultlearningbc.ac.uk/policies/](https://www.virustotal.com/gui/url/dc83e256024ed8bade897ebe34d9fab92c54dbd604f466ab4e3b4fdaaaa6f8af)** *(Detection: 1/96)*

#### Host Infrastructure Monitoring Candidates (Historic IPs)
- **[217.19.242.117](https://www.virustotal.com/gui/ip-address/217.19.242.117)** *(Historical resolution for **[adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)** and **[adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)**)*
- **[217.19.242.100](https://www.virustotal.com/gui/ip-address/217.19.242.100)** *(Historical resolution for **[adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)**)*

#### Domain Watchlist (Typo-Squatting / Secondary Infrastructure Verification)
- **[adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)**
- **[adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)**
- **[host.adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/host.adultlearningbcc.ac.uk)**

---

## IV. Key Threats Identified

### Critical Severity Threats
*No Critical severity threats were identified in the telemetry.*

### High Severity Threats
*No High severity threats were identified in the telemetry.*

### Medium Severity Threats
*No Medium severity threats were identified in the telemetry.*

### Low / Suspicious Severity Threats

#### 1. Low-Confidence Anomaly: **[https://adultlearningbc.ac.uk/policies/](https://www.virustotal.com/gui/url/dc83e256024ed8bade897ebe34d9fab92c54dbd604f466ab4e3b4fdaaaa6f8af)**
- **Severity**: Low / Suspicious
- **Detection Verdict**: 1/96 Security Vendors Flagged Malicious
- **Technical Context**: This URL represents an organizational policies endpoint hosted on **[adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)**. A single vendor flag out of 96 engines strongly indicates either a false positive caused by automated web heuristic scanning (e.g., misinterpreting JavaScript policies or cookie banners) or a minor localized configuration flag.
- **Risk Impact**: Minimal operational impact. Remediation involves inspecting page source for unintended dynamic script inclusions.

---

## V. Undetected / Benign Observations

The analysis revealed extensive benign infrastructure assets associated with legitimate operational activities of the UK educational domain:

### Primary Infrastructure & Subdomains
- **[adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)** (0/91 Malicious): Clean apex domain posture.
- **[www.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/www.adultlearningbc.ac.uk)**: Official web portal.
- **[learner.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/learner.adultlearningbc.ac.uk)**: Student portal endpoint.
- **[tutor.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/tutor.adultlearningbc.ac.uk)**: Academic staff portal endpoint.
- **[ns1.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/ns1.adultlearningbc.ac.uk)** & **[ns2.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/ns2.adultlearningbc.ac.uk)**: Authoritative Name Servers.
- **[adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)** (0/91 Malicious): Legacy/secondary domain asset along with **[www.adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/www.adultlearningbcc.ac.uk)** and **[host.adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/host.adultlearningbcc.ac.uk)**.

### Verified Educational Resources & Content Endpoints (0 Flags)
The following URLs were evaluated across security vendors and confirmed to be completely benign:
- **[https://adultlearningbc.ac.uk/](https://www.virustotal.com/gui/url/f33b5d2c913b48088004ca2118ec97861a144344dbc5967ff5d12e22c00e848a)** *(0/92 Malicious)*
- **[https://www.adultlearningbc.ac.uk/](https://www.virustotal.com/gui/url/3af9b9d5e8afb89cb0dfb9b2432a9c2fe5ddea411dfc4feb332f16ec11d7a45e)** *(0/92 Malicious)*
- **[https://adultlearningbc.ac.uk/home-3/](https://www.virustotal.com/gui/url/60ddc6c3060e54a84cd72783aae263b2d70e3d5d5832d100199383afffd684d2)** *(0/92 Malicious)*
- **[https://learner.adultlearningbc.ac.uk/](https://www.virustotal.com/gui/url/cfa41811bb2d55c2198d9b48d102a3388dfd601d987274e5818cab2a4b76f18f)** *(0/97 Malicious)*
- **[https://adultlearningbcc.ac.uk/](https://www.virustotal.com/gui/url/6b32b74c39fdedb322f66fd9ff0730deeb867bbbdf8a837c39fa3804cfacf652)** *(0/92 Malicious)*
- **[http://adultlearningbcc.ac.uk/](https://www.virustotal.com/gui/url/8a94ae45c679faff6e435fd1f9b90becb57ae316fea3cd066c2956c87691ba00)** *(0/92 Malicious)*

#### Validated Course Catalog Pages & PDF Documents
- **[https://adultlearningbc.ac.uk/wp-content/uploads/Early-Years-Educator-as-of-April-1st-2024.pdf](https://www.virustotal.com/gui/url/9e81477e98bcbdcdd8ee48c988d79d8c4f173e84a9557e9463e173a139f98b8d)** *(0/97 Malicious - Official Document)*
- **[https://adultlearningbc.ac.uk/courses/fun-with-numbers-eyem05025262ofd/](https://www.virustotal.com/gui/url/b239bfb19f469b152a235d15a0c0ded951d897284baa894bcf016b291aa98cc4)** *(0/94 Malicious)*
- **[https://adultlearningbc.ac.uk/courses/y12-support-your-child-with-phonics-and-reading-fmpr06425262ona/](https://www.virustotal.com/gui/url/a6dece514ef9a9a68193f38db2ce607b271f8942035ab280989db85c9caf754b)** *(0/97 Malicious)*
- **[https://adultlearningbc.ac.uk/courses/science-exploring-sound-workshop-y34-fmsc07724253ona/](https://www.virustotal.com/gui/url/79473b26320e776fb63d2e9f6853110b76a3aec6a03921b9cc7fe58e377216a9)** *(0/97 Malicious)*
- **[https://adultlearningbc.ac.uk/courses/active-maths-workshop-fmmn02724253ofc/](https://www.virustotal.com/gui/url/028dd293cf6a25d05fb1637dabf547ff39bae02bf2948a6155085bb326a34511)** *(0/97 Malicious)*
- **[https://adultlearningbc.ac.uk/courses/science-solids-liquids-and-gases-workshop-y34-fmsc07624253ona/](https://www.virustotal.com/gui/url/f101d2bc21be7f4e7d744d63c56a27a040a24142d084bf372c88d111364b3c74)** *(0/97 Malicious)*
- **[https://adultlearningbc.ac.uk/courses/ehe-spark-a-love-for-science-fmhe13624253ofa/](https://www.virustotal.com/gui/url/d6b7045ce47139edd7e89792b5c7379ce0968c6296e39498b23bf61dc3fee8e2)** *(0/97 Malicious)*
- **[https://adultlearningbc.ac.uk/courses/support-your-child-with-science-y34-fmsc07524253ona/](https://www.virustotal.com/gui/url/b22f3148163327980758bd7fd93d51c7d346f926d97040949871a7f564319ee1)** *(0/97 Malicious)*
- **[https://adultlearningbc.ac.uk/courses/readingwriting-skills-workshop-revolting-rhymes-fmrr01024253ofa/](https://www.virustotal.com/gui/url/8dd4751647358256970b09c10bb093dbce6cca53570b4713d56b3f71e06ff85f)** *(0/97 Malicious)*
- **[https://adultlearningbc.ac.uk/courses/spring-crafts-workshop-fmcr00524253mba/](https://www.virustotal.com/gui/url/6001fbc20749184fd4116be2660a329c6e8c3843eae94fa82d77df87530449fb)** *(0/97 Malicious)*

### Summary Assessment
The benign nature of all course endpoints and PDF assets confirms that **[adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)** operates as an active educational platform. Regular web application patch management and monitoring of legacy endpoints remain the recommended posture.

---

## Target (DOMAIN): [adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://adultlearningbc.ac.uk/policies/](https://www.virustotal.com/gui/url/dc83e256024ed8bade897ebe34d9fab92c54dbd604f466ab4e3b4fdaaaa6f8af) *(Verdict: 1/96 malicious)*
  - [https://adultlearningbc.ac.uk/home-3/](https://www.virustotal.com/gui/url/60ddc6c3060e54a84cd72783aae263b2d70e3d5d5832d100199383afffd684d2) *(Verdict: 0/92 malicious)*
  - [https://www.adultlearningbc.ac.uk/](https://www.virustotal.com/gui/url/3af9b9d5e8afb89cb0dfb9b2432a9c2fe5ddea411dfc4feb332f16ec11d7a45e) *(Verdict: 0/92 malicious)*
  - [https://adultlearningbc.ac.uk/](https://www.virustotal.com/gui/url/f33b5d2c913b48088004ca2118ec97861a144344dbc5967ff5d12e22c00e848a) *(Verdict: 0/92 malicious)*
  - [https://adultlearningbc.ac.uk/courses/fun-with-numbers-eyem05025262ofd/](https://www.virustotal.com/gui/url/b239bfb19f469b152a235d15a0c0ded951d897284baa894bcf016b291aa98cc4) *(Verdict: 0/94 malicious)*
  - [https://adultlearningbc.ac.uk/courses/y12-support-your-child-with-phonics-and-reading-fmpr06425262ona/](https://www.virustotal.com/gui/url/a6dece514ef9a9a68193f38db2ce607b271f8942035ab280989db85c9caf754b) *(Verdict: 0/97 malicious)*
  - [https://adultlearningbc.ac.uk/wp-content/uploads/Early-Years-Educator-as-of-April-1st-2024.pdf](https://www.virustotal.com/gui/url/9e81477e98bcbdcdd8ee48c988d79d8c4f173e84a9557e9463e173a139f98b8d) *(Verdict: 0/97 malicious)*
  - [https://adultlearningbc.ac.uk/courses/science-exploring-sound-workshop-y34-fmsc07724253ona/](https://www.virustotal.com/gui/url/79473b26320e776fb63d2e9f6853110b76a3aec6a03921b9cc7fe58e377216a9) *(Verdict: 0/97 malicious)*
  - [https://adultlearningbc.ac.uk/courses/active-maths-workshop-fmmn02724253ofc/](https://www.virustotal.com/gui/url/028dd293cf6a25d05fb1637dabf547ff39bae02bf2948a6155085bb326a34511) *(Verdict: 0/97 malicious)*
  - [https://adultlearningbc.ac.uk/courses/science-solids-liquids-and-gases-workshop-y34-fmsc07624253ona/](https://www.virustotal.com/gui/url/f101d2bc21be7f4e7d744d63c56a27a040a24142d084bf372c88d111364b3c74) *(Verdict: 0/97 malicious)*
  - [https://adultlearningbc.ac.uk/courses/ehe-spark-a-love-for-science-fmhe13624253ofa/](https://www.virustotal.com/gui/url/d6b7045ce47139edd7e89792b5c7379ce0968c6296e39498b23bf61dc3fee8e2) *(Verdict: 0/97 malicious)*
  - [https://adultlearningbc.ac.uk/courses/support-your-child-with-science-y34-fmsc07524253ona/](https://www.virustotal.com/gui/url/b22f3148163327980758bd7fd93d51c7d346f926d97040949871a7f564319ee1) *(Verdict: 0/97 malicious)*
  - [https://adultlearningbc.ac.uk/courses/readingwriting-skills-workshop-revolting-rhymes-fmrr01024253ofa/](https://www.virustotal.com/gui/url/8dd4751647358256970b09c10bb093dbce6cca53570b4713d56b3f71e06ff85f) *(Verdict: 0/97 malicious)*
  - [https://learner.adultlearningbc.ac.uk/](https://www.virustotal.com/gui/url/cfa41811bb2d55c2198d9b48d102a3388dfd601d987274e5818cab2a4b76f18f) *(Verdict: 0/97 malicious)*
  - [https://adultlearningbc.ac.uk/courses/spring-crafts-workshop-fmcr00524253mba/](https://www.virustotal.com/gui/url/6001fbc20749184fd4116be2660a329c6e8c3843eae94fa82d77df87530449fb) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [217.19.242.117](https://www.virustotal.com/gui/ip-address/217.19.242.117) *(Date: 2020-04-09)*
- **Subdomains**:
  - [adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbc.ac.uk)
  - [learner.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/learner.adultlearningbc.ac.uk)
  - [tutor.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/tutor.adultlearningbc.ac.uk)
  - [ns2.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/ns2.adultlearningbc.ac.uk)
  - [ns1.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/ns1.adultlearningbc.ac.uk)
  - [www.adultlearningbc.ac.uk](https://www.virustotal.com/gui/domain/www.adultlearningbc.ac.uk)
---
## Target (DOMAIN): [adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://adultlearningbcc.ac.uk/](https://www.virustotal.com/gui/url/8a94ae45c679faff6e435fd1f9b90becb57ae316fea3cd066c2956c87691ba00) *(Verdict: 0/92 malicious)*
  - [https://adultlearningbcc.ac.uk/](https://www.virustotal.com/gui/url/6b32b74c39fdedb322f66fd9ff0730deeb867bbbdf8a837c39fa3804cfacf652) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [217.19.242.117](https://www.virustotal.com/gui/ip-address/217.19.242.117) *(Date: 2019-09-28)*
  - [217.19.242.100](https://www.virustotal.com/gui/ip-address/217.19.242.100) *(Date: 2019-01-10)*
- **Subdomains**:
  - [adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/adultlearningbcc.ac.uk)
  - [host.adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/host.adultlearningbcc.ac.uk)
  - [www.adultlearningbcc.ac.uk](https://www.virustotal.com/gui/domain/www.adultlearningbcc.ac.uk)
---