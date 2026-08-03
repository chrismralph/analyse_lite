# GTI Analysis Report
Generated on: 2026-07-31 12:07:09


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk)

**Report Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  
**Target Domain:** [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the domain [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk) using global threat intelligence aggregated from VirusTotal and Google Threat Intelligence (GTI). The primary target represents a higher-education administrative platform (Academic Registrars' Council, UK).

### Key Findings & Risk Assessment
* **Overall Assessment Verdict:** **UNDETECTED**
* **Aggregated Threat Severity:** **NONE / LOW**
* **Vendor Detection Ratio:** **0/91** security vendors flagged the apex domain [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk) as malicious.
* **Infrastructure Assessment:** All 15 analyzed URLs and associated subdomains, including [www.arc.ac.uk](https://www.virustotal.com/gui/domain/www.arc.ac.uk), returned clean scanning verdicts across up to 98 security engine checks.
* **Malicious File Indicators:** No active malware payloads, malicious binaries, or weaponized scripts were linked to the target infrastructure within the provided telemetry window.

While the domain currently shows a clean security posture with no active operational risk, administrative endpoints such as password-reset handling functions and document distribution repositories ([https://arc.ac.uk/cdn/uploads/files/ARC_Expenses_Claim_Form.pdf](https://www.virustotal.com/gui/url/95c353efa9629dae2f2990d5bac7d5f673420c62f6bc9653dfa486f11491f91d)) remain high-value target types for credential harvesting campaigns and social engineering lures.

---

## II. Threat Actors and Campaigns

### Deep-Dive Analysis
A rigorous correlation of the provided telemetry against known global threat actor databases and campaign registries yielded **no direct attribution to active Advanced Persistent Threat (APT) groups, cybercrime syndicates, or active threat campaigns**.

* **Target Attribution:** No known adversary infrastructure overlaps with the monitored domain [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk) or its resolved subdomains.
* **Campaign Identification:** Zero active phishing, ransomware, or watering-hole campaigns were identified leveraging this infrastructure.

### Threat Landscape Context
Academic and educational sector platforms are historically targeted for:
1. **Credential Harvesting:** Leveraging password reset endpoints like [http://arc.ac.uk/member-area/reset-password?token=51c25f1029cbac301edda186d62180440182b0a1a06bdc1ec38ac085dc94712f](https://www.virustotal.com/gui/url/6a89bdea7ec1b0d3b5e22a975d55401e770bd7700202229426ab905ba253d5a3) in spear-phishing campaigns to mimic legitimate institutional verification portals.
2. **Lure Weaponization:** Utilizing PDF resources like [https://arc.ac.uk/cdn/uploads/files/ARC_Expenses_Claim_Form.pdf](https://www.virustotal.com/gui/url/95c353efa9629dae2f2990d5bac7d5f673420c62f6bc9653dfa486f11491f91d) as structural templates to build convincing social engineering lures.

Despite these industry-wide risk vectors, no current threat actor activity is actively manipulating or compromising these specific assets.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce HTTPS across all Authentication Routes:** Secure HTTP instances such as [http://arc.ac.uk/member-area/reset-password?token=51c25f1029cbac301edda186d62180440182b0a1a06bdc1ec38ac085dc94712f](https://www.virustotal.com/gui/url/6a89bdea7ec1b0d3b5e22a975d55401e770bd7700202229426ab905ba253d5a3) and [http://arc.ac.uk/member-area/reset-password?token=5353809dedffd54e03ad49675880cf6b4aef5b536f2295ef66bb5cd19f8472f2](https://www.virustotal.com/gui/url/93a0e87b22ad58ca0a63b2133fab16d166cb1ab837620148b3215dc386c34932) should be forcibly redirected to HTTPS to prevent credential intercept or cleartext token sniffing.
2. **Content Disarm and Reconstruction (CDR):** Ensure uploaded assets hosted within public directories (e.g., `/cdn/uploads/files/`) are regularly scanned and sanitized for unauthorized JavaScript objects or malicious macros.
3. **Passive Network Monitoring:** Implement domain-level DNS logging for historical IP ranges associated with [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk) to identify any anomalous IP re-pointing.

### Proactive YARA Threat Hunting Rule
To proactively monitor for potentially spoofed or weaponized academic lure forms resembling legitimate assets (such as the observed expense claim forms), deploy the following YARA rule:

```yara
rule ThreatHunting_Academic_PDF_Lure_Detection {
    meta:
        description = "Detects potential weaponized PDF documents mimicking academic expense claim forms"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational / Threat Hunting"
        target_domain = "arc.ac.uk"
    strings:
        $pdf_magic = "%PDF-"
        $s1 = "Expenses Claim Form" ascii wide nocase
        $s2 = "ARC" ascii wide
        $js1 = "/JavaScript" ascii wide
        $js2 = "/JS" ascii wide
        $action = "/Launch" ascii wide
    condition:
        $pdf_magic at 0 and all of ($s*) and any of ($js1, $js2, $action)
}
```

### Network Monitoring Candidates
While no assets currently demonstrate malicious intent, security operations teams should log and track the following network indicators for defensive baseline compliance:

#### Domain Candidates
* Primary Domain: [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk)
* Subdomain Asset: [www.arc.ac.uk](https://www.virustotal.com/gui/domain/www.arc.ac.uk)

#### Historical IP Resolutions (Informational/Monitoring)
* [176.74.17.207](https://www.virustotal.com/gui/ip-address/176.74.17.207) *(Last observed: 2020-01-05)*
* [78.109.168.189](https://www.virustotal.com/gui/ip-address/78.109.168.189) *(Last observed: 2019-08-30)*
* [78.109.168.79](https://www.virustotal.com/gui/ip-address/78.109.168.79) *(Last observed: 2015-01-15)*

---

## IV. Key Threats Identified

A breakdown of potential threat vectors evaluated across all submitted files, endpoints, and domain resources indicates **no active high- or medium-severity security threats**.

| Risk Severity Level | Total Count | Summary & Threat Details |
| :--- | :---: | :--- |
| **CRITICAL** | 0 | No active exploits, C2 nodes, or malicious payloads detected. |
| **HIGH** | 0 | No weaponized files or malicious domains identified. |
| **MEDIUM** | 0 | No suspicious redirection chains or risky behaviors detected. |
| **LOW / INFORMATIONAL** | 15 URLs / 3 IPs | Benign operational web endpoints, public PDF files, and legacy hosting IPs. |

### Categorized Endpoint Telemetry
Analysis of individual URL submissions associated with [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk) confirmed zero vendor flagging:

* **Conference & Event Portals:**
  * [https://arc.ac.uk/conference-page/arc-annual-conference-and-exhibition-2026](https://www.virustotal.com/gui/url/09235b3e2237d0b3b5daf3c0ccbda8e7acbade1e70d835a974e2bc39c5564e80) — Verdict: `0/98`
  * [https://arc.ac.uk/conference-page](https://www.virustotal.com/gui/url/e700b18828facce7a9d3d5aa220b0f969230d5f4c8880a2ae479f15617b03003) — Verdict: `0/96`
  * [https://arc.ac.uk/2023-Brighton](https://www.virustotal.com/gui/url/b69ee0400c611ac3a36c07ebac4cc3c51273d709c5f325e7c6b6d7042be204fb) — Verdict: `0/91`
  * [https://arc.ac.uk/events-100-2016-ARC-Conference--Exhibition.html](https://www.virustotal.com/gui/url/c3df5a21e0de6aa1e92a1a0a6ae70235de3544f8399f3b1cc7a514ea93999b9e) — Verdict: `0/93`

* **Member & Authentication Infrastructure:**
  * [http://arc.ac.uk/member-area/reset-password?token=51c25f1029cbac301edda186d62180440182b0a1a06bdc1ec38ac085dc94712f](https://www.virustotal.com/gui/url/6a89bdea7ec1b0d3b5e22a975d55401e770bd7700202229426ab905ba253d5a3) — Verdict: `0/96`
  * [http://arc.ac.uk/member-area/reset-password?token=5353809dedffd54e03ad49675880cf6b4aef5b536f2295ef66bb5cd19f8472f2](https://www.virustotal.com/gui/url/93a0e87b22ad58ca0a63b2133fab16d166cb1ab837620148b3215dc386c34932) — Verdict: `0/90`

* **Resource & Document Distribution:**
  * [https://arc.ac.uk/cdn/uploads/files/ARC_Expenses_Claim_Form.pdf](https://www.virustotal.com/gui/url/95c353efa9629dae2f2990d5bac7d5f673420c62f6bc9653dfa486f11491f91d) — Verdict: `0/95`
  * [634b713c139b9f7b08931d318cec34bf7504be6043df4549257d1a9ae1624e7f](https://www.virustotal.com/gui/url/634b713c139b9f7b08931d318cec34bf7504be6043df4549257d1a9ae1624e7f) — Verdict: `Undetected`

---

## V. Undetected/Benign Observations

### Analysis of Benign Assets
All evaluated resources consistent with standard operational activities for [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk) demonstrate legitimate institutional functionality:

1. **Administrative & Practitioner Portals:**
   * Pages such as [https://arc.ac.uk/about-arc/arc-templates-resource](https://www.virustotal.com/gui/url/e07d0e5391d0af8c7dd7127dba6eaff1e9902da1a1ea90a41d9cee807e8b651e), [https://arc.ac.uk/practitioner-groups/student-casework](https://www.virustotal.com/gui/url/10790f8d3e8d8617ad00fee55857107e84da4810c94f24951c78249fd2873b3e), and [https://arc.ac.uk/practitioner-groups/assessments](https://www.virustotal.com/gui/url/0e513ac9a7e5a7e2b1d4fffd1fd96cd7d49d0601ae72ba336889653ff47dd16b) serve legitimate higher-education working groups. No anomalous scripts or malicious external iframe injections were noted.
2. **Root & General Pages:**
   * Root endpoints including [https://arc.ac.uk/](https://www.virustotal.com/gui/url/b69d3c8ffe722708a7deedb1792fa6ed1c602d3328b86205a2696d71dab4384a), [https://arc.ac.uk/about-arc](https://www.virustotal.com/gui/url/85a5e0a1c855b61204d74444464f2c643460c142b892bfef23f7b808daf71f39), [https://arc.ac.uk/mentoring](https://www.virustotal.com/gui/url/b3d79833c14c4dc4c69ec602f13ab12076fc05b39b6d7cd37f8771af169d35d7), and [https://arc.ac.uk/Default.aspx](https://www.virustotal.com/gui/url/b6024d3870b7d524c57c41992c91d2e9c5a3ae5d55033a71551abe3ed5598f1d) maintain consistently benign vendor ratings across all major security engines.

### Infrastructure & Resolution Observations
Historical IP resolution logs indicate three IP addresses associated with [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk):
* [176.74.17.207](https://www.virustotal.com/gui/ip-address/176.74.17.207)
* [78.109.168.189](https://www.virustotal.com/gui/ip-address/78.109.168.189)
* [78.109.168.79](https://www.virustotal.com/gui/ip-address/78.109.168.79)

**CTI Assessment:** The historic timeline of these IP resolutions (spanning 2015 to 2020) reflects normal web hosting infrastructure migrations over time rather than rapid, dynamic fast-flux DNS behavior associated with command-and-control (C2) networks. 

### Conclusion
[arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk) is currently assessed as a **low-risk, non-malicious infrastructure asset**. Continuing baseline monitoring and securing member authentication tokens via encrypted channels (HTTPS) are recommended to maintain this posture.

---

## Target (DOMAIN): [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://arc.ac.uk/conference-page/arc-annual-conference-and-exhibition-2026](https://www.virustotal.com/gui/url/09235b3e2237d0b3b5daf3c0ccbda8e7acbade1e70d835a974e2bc39c5564e80) *(Verdict: 0/98 malicious)*
  - [https://arc.ac.uk/about-arc/arc-templates-resource](https://www.virustotal.com/gui/url/e07d0e5391d0af8c7dd7127dba6eaff1e9902da1a1ea90a41d9cee807e8b651e) *(Verdict: 0/97 malicious)*
  - [https://arc.ac.uk/](https://www.virustotal.com/gui/url/b69d3c8ffe722708a7deedb1792fa6ed1c602d3328b86205a2696d71dab4384a) *(Verdict: 0/96 malicious)*
  - [https://arc.ac.uk/conference-page](https://www.virustotal.com/gui/url/e700b18828facce7a9d3d5aa220b0f969230d5f4c8880a2ae479f15617b03003) *(Verdict: 0/96 malicious)*
  - [http://arc.ac.uk/member-area/reset-password?token=51c25f1029cbac301edda186d62180440182b0a1a06bdc1ec38ac085dc94712f](https://www.virustotal.com/gui/url/6a89bdea7ec1b0d3b5e22a975d55401e770bd7700202229426ab905ba253d5a3) *(Verdict: 0/96 malicious)*
  - [https://arc.ac.uk/practitioner-groups/student-casework](https://www.virustotal.com/gui/url/10790f8d3e8d8617ad00fee55857107e84da4810c94f24951c78249fd2873b3e) *(Verdict: 0/95 malicious)*
  - [https://arc.ac.uk/cdn/uploads/files/ARC_Expenses_Claim_Form.pdf](https://www.virustotal.com/gui/url/95c353efa9629dae2f2990d5bac7d5f673420c62f6bc9653dfa486f11491f91d) *(Verdict: 0/95 malicious)*
  - [https://arc.ac.uk/mentoring](https://www.virustotal.com/gui/url/b3d79833c14c4dc4c69ec602f13ab12076fc05b39b6d7cd37f8771af169d35d7) *(Verdict: 0/92 malicious)*
  - [https://arc.ac.uk/2023-Brighton](https://www.virustotal.com/gui/url/b69ee0400c611ac3a36c07ebac4cc3c51273d709c5f325e7c6b6d7042be204fb) *(Verdict: 0/91 malicious)*
  - [https://arc.ac.uk/Default.aspx](https://www.virustotal.com/gui/url/b6024d3870b7d524c57c41992c91d2e9c5a3ae5d55033a71551abe3ed5598f1d) *(Verdict: 0/90 malicious)*
  - [http://arc.ac.uk/member-area/reset-password?token=5353809dedffd54e03ad49675880cf6b4aef5b536f2295ef66bb5cd19f8472f2](https://www.virustotal.com/gui/url/93a0e87b22ad58ca0a63b2133fab16d166cb1ab837620148b3215dc386c34932) *(Verdict: 0/90 malicious)*
  - [https://arc.ac.uk/practitioner-groups/assessments](https://www.virustotal.com/gui/url/0e513ac9a7e5a7e2b1d4fffd1fd96cd7d49d0601ae72ba336889653ff47dd16b) *(Verdict: 0/88 malicious)*
  - [634b713c139b9f7b08931d318cec34bf7504be6043df4549257d1a9ae1624e7f](https://www.virustotal.com/gui/url/634b713c139b9f7b08931d318cec34bf7504be6043df4549257d1a9ae1624e7f) *(Verdict: Undetected)*
  - [https://arc.ac.uk/about-arc](https://www.virustotal.com/gui/url/85a5e0a1c855b61204d74444464f2c643460c142b892bfef23f7b808daf71f39) *(Verdict: 0/93 malicious)*
  - [https://arc.ac.uk/events-100-2016-ARC-Conference--Exhibition.html](https://www.virustotal.com/gui/url/c3df5a21e0de6aa1e92a1a0a6ae70235de3544f8399f3b1cc7a514ea93999b9e) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [176.74.17.207](https://www.virustotal.com/gui/ip-address/176.74.17.207) *(Date: 2020-01-05)*
  - [78.109.168.189](https://www.virustotal.com/gui/ip-address/78.109.168.189) *(Date: 2019-08-30)*
  - [78.109.168.79](https://www.virustotal.com/gui/ip-address/78.109.168.79) *(Date: 2015-01-15)*
- **Subdomains**:
  - [arc.ac.uk](https://www.virustotal.com/gui/domain/arc.ac.uk)
  - [www.arc.ac.uk](https://www.virustotal.com/gui/domain/www.arc.ac.uk)
---