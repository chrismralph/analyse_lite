# GTI Analysis Report
Generated on: 2026-07-31 13:02:10


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Asset Assessment

## I. Executive Summary

This Executive Risk Report provides a threat intelligence assessment of the target domain [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk). Based on aggregated security engine detections from VirusTotal/GTI as of July 31, 2026, the primary target domain currently holds an **UNDETECTED** verdict (0/91 security vendors flagging it as malicious) with a overall severity rating of **NONE**. 

The target asset represents an educational and veterinary training platform ("Dick White Academy"). Operational telemetry reveals an extensive history of dynamic cloud hosting—primarily utilizing Amazon Web Services (AWS) infrastructure—demonstrated by historical IP resolution across multiple global AWS regions (e.g., `us-east-1`, `eu-central-1`, `us-west-1`). 

While the domain itself shows no direct malicious activity, technical analysis identified **20 correlated file artifacts** that share an identical favicon hash (MMH3/MD5 icon correlation). In threat intelligence workflows, shared favicons are a key indicator used to discover lookalike sites, phishing portals, brand impersonation attempts, or mirrored site templates. Security operations must evaluate these correlated files to ensure external threat actors are not hosting credential harvesting campaigns mimicking internal assets such as [moodle.dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.dickwhiteacademy.ac.uk).

---

## II. Threat Actors and Campaigns

Based on the provided threat intelligence dataset, **no specific APT (Advanced Persistent Threat) group, criminal syndicate, or named malware campaign** has been directly attributed to [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk) or its associated infrastructure.

### Threat Landscape & Vulnerability Vector Analysis
1. **Brand Impersonation & Cloned Portal Risk**: The presence of 20 correlated files matching the domain's favicon signature indicates potential template sharing or web scraping. Adversaries targeting academic and veterinary platforms frequently scrape legitimate favicons to build convincing login lures (e.g., targeting Moodle LMS users).
2. **Infrastructure Hopping**: The infrastructure associated with [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk) shows widespread historic migration across public cloud IP space (e.g., [75.2.60.5](https://www.virustotal.com/gui/ip-address/75.2.60.5), [98.84.224.111](https://www.virustotal.com/gui/ip-address/98.84.224.111), [18.208.88.157](https://www.virustotal.com/gui/ip-address/18.208.88.157)). While typical for modern cloud hosting, shared multi-tenant cloud environments require continuous monitoring to prevent IP address hijacking or unauthorized DNS pointing.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Implement Favicon & Portal Monitoring**: Continually audit external assets matching the specific web icon of [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk) to detect typosquatted or phishing domains early.
2. **Secure Educational Subdomains**: Ensure strict Multi-Factor Authentication (MFA) and SSL/TLS configuration on key learning management systems such as [moodle.dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.dickwhiteacademy.ac.uk).
3. **Deploy Threat Detection Content**: Implement network signature detection and the YARA rule provided below to flag potential impersonation artifacts in corporate web proxy logs and endpoint inspection.

### Draft YARA Detection Rule

```yara
rule ThreatIntel_Brand_Impersonation_DickWhiteAcademy {
    meta:
        description = "Detects web artifacts and HTML files referencing Dick White Academy branding and learning portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "dickwhiteacademy.ac.uk"
    strings:
        $domain = "dickwhiteacademy.ac.uk" ascii nocase
        $subdomain = "moodle.dickwhiteacademy.ac.uk" ascii nocase
        $brand = "Dick White Academy" ascii nocase
        $path_team = "/team/" ascii nocase
        $path_social = "/social" ascii nocase
    condition:
        any of ($domain, $subdomain) or 
        ($brand and 1 of ($path_team, $path_social))
}
```

### Network Monitoring & Blocklist Candidates
*Note: The following infrastructure components are associated with the target domain. They should be integrated into SIEM/EDR telemetry for traffic baseline monitoring rather than outright hard blocking, unless suspicious traffic is observed.*

* **Associated Domains & Subdomains**:
  * [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk)
  * [www.dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/www.dickwhiteacademy.ac.uk)
  * [moodle.dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.dickwhiteacademy.ac.uk)
* **Historical IP Infrastructure Candidates**:
  * [75.2.60.5](https://www.virustotal.com/gui/ip-address/75.2.60.5)
  * [98.84.224.111](https://www.virustotal.com/gui/ip-address/98.84.224.111)
  * [18.208.88.157](https://www.virustotal.com/gui/ip-address/18.208.88.157)
  * [50.19.214.227](https://www.virustotal.com/gui/ip-address/50.19.214.227)
  * [100.28.201.155](https://www.virustotal.com/gui/ip-address/100.28.201.155)
  * [34.234.106.80](https://www.virustotal.com/gui/ip-address/34.234.106.80)
  * [3.72.140.173](https://www.virustotal.com/gui/ip-address/3.72.140.173)
  * [18.192.94.96](https://www.virustotal.com/gui/ip-address/18.192.94.96)
  * [3.70.101.28](https://www.virustotal.com/gui/ip-address/3.70.101.28)
  * [54.161.234.33](https://www.virustotal.com/gui/ip-address/54.161.234.33)
  * [18.213.222.111](https://www.virustotal.com/gui/ip-address/18.213.222.111)
  * [35.169.59.174](https://www.virustotal.com/gui/ip-address/35.169.59.174)
  * [52.9.166.110](https://www.virustotal.com/gui/ip-address/52.9.166.110)
  * [50.18.142.31](https://www.virustotal.com/gui/ip-address/50.18.142.31)
  * [50.18.215.94](https://www.virustotal.com/gui/ip-address/50.18.215.94)

---

## IV. Key Threats Identified

The assets identified in this dataset primarily consist of web resources and file artifacts correlated via identical favicon hashes. None of these files currently present active vendor flags; however, they require monitoring as potential lookalike or duplicated site assets.

### Categorized Threat / Artifact Analysis

#### Low to Informational Severity: Correlated Lookalike / Favicon-Matched Files
The following 20 file hashes match the favicon hash of [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk). These files are categorized as potential lookalikes, template mirrors, or archived site downloads:

1. [96629b77e63f1d0f7c02cba13bcee3a0c985fccfbcb68d66b94c1ee2e42d1f05](https://www.virustotal.com/gui/file/96629b77e63f1d0f7c02cba13bcee3a0c985fccfbcb68d66b94c1ee2e42d1f05)
2. [bb0fd4741715de283750a967841dbeb0564a42205926a87d0fbb8738cbdf8e20](https://www.virustotal.com/gui/file/bb0fd4741715de283750a967841dbeb0564a42205926a87d0fbb8738cbdf8e20)
3. [76930110236a548bb0285aa17de19eb25d5249d9d1a865a5e41cf7c21080ad1c](https://www.virustotal.com/gui/file/76930110236a548bb0285aa17de19eb25d5249d9d1a865a5e41cf7c21080ad1c)
4. [2aec34413dd8c7f3c8fc5adaebe66c6afc71a78d811c4724c906e4c2854149a1](https://www.virustotal.com/gui/file/2aec34413dd8c7f3c8fc5adaebe66c6afc71a78d811c4724c906e4c2854149a1)
5. [f6ed5e21efefaa3be673152f01ddd9e081375bb068e33c31e654e7149b7765c1](https://www.virustotal.com/gui/file/f6ed5e21efefaa3be673152f01ddd9e081375bb068e33c31e654e7149b7765c1)
6. [d52adffb57cfd02c051bdee9035a77e45d7399285a32b0caca5b9d68b0c13933](https://www.virustotal.com/gui/file/d52adffb57cfd02c051bdee9035a77e45d7399285a32b0caca5b9d68b0c13933)
7. [d3be4270bcf4506dca77fb30282fda9ff0d794c3c1cc6ea95306faa40da17595](https://www.virustotal.com/gui/file/d3be4270bcf4506dca77fb30282fda9ff0d794c3c1cc6ea95306faa40da17595)
8. [f3f250c3a64f42ae4cb27f314648e6e2a10526dbb6edecb79fa00390e957e848](https://www.virustotal.com/gui/file/f3f250c3a64f42ae4cb27f314648e6e2a10526dbb6edecb79fa00390e957e848)
9. [a8dadff8bc0686acb69862f978e6cec401e0a546cdf2009f5c6b1ed780329ccd](https://www.virustotal.com/gui/file/a8dadff8bc0686acb69862f978e6cec401e0a546cdf2009f5c6b1ed780329ccd)
10. [c09be392fb2f2eaf1334bbe3d9f7071db7fc1cbfa4fbea853a8a08a8f7ba17d8](https://www.virustotal.com/gui/file/c09be392fb2f2eaf1334bbe3d9f7071db7fc1cbfa4fbea853a8a08a8f7ba17d8)
11. [c968ecd9c5405dde2fb66b584f5d44d4365b15b7f8616b4163ef496970b63659](https://www.virustotal.com/gui/file/c968ecd9c5405dde2fb66b584f5d44d4365b15b7f8616b4163ef496970b63659)
12. [f5718c9f23414270e687ce1fde6ff3918fb5765d0dd3e561b6c74f09710a7875](https://www.virustotal.com/gui/file/f5718c9f23414270e687ce1fde6ff3918fb5765d0dd3e561b6c74f09710a7875)
13. [5dbc0b41f34d8275e12b2e9ce8444c767067767a9a41d1bd93de8ce71cfddcd1](https://www.virustotal.com/gui/file/5dbc0b41f34d8275e12b2e9ce8444c767067767a9a41d1bd93de8ce71cfddcd1)
14. [4b1bc0c5211c7ed942dc4e63eec1a7877516436c9d51ae66978f4d1af94d0365](https://www.virustotal.com/gui/file/4b1bc0c5211c7ed942dc4e63eec1a7877516436c9d51ae66978f4d1af94d0365)
15. [cd8e37c3979365a95fc71c69902d849c26f1634997c3f175b8501844c26409ef](https://www.virustotal.com/gui/file/cd8e37c3979365a95fc71c69902d849c26f1634997c3f175b8501844c26409ef)
16. [c9cdc87ffe0e2d371c86441f8fe81b607a186e1bceb8491f6768ed2016e4d0ba](https://www.virustotal.com/gui/file/c9cdc87ffe0e2d371c86441f8fe81b607a186e1bceb8491f6768ed2016e4d0ba)
17. [1be76977c02cb451d09329ce609f6fb1e89d35f45cdc9a48fdd15b60eff7ae2c](https://www.virustotal.com/gui/file/1be76977c02cb451d09329ce609f6fb1e89d35f45cdc9a48fdd15b60eff7ae2c)
18. [e9b727e12d3566b33f62183e6611d07745c51e945b3026634e08506a5acdac36](https://www.virustotal.com/gui/file/e9b727e12d3566b33f62183e6611d07745c51e945b3026634e08506a5acdac36)
19. [065054e011a2f538f59e4227724769a80b156a84e30a1372159f08765775e36d](https://www.virustotal.com/gui/file/065054e011a2f538f59e4227724769a80b156a84e30a1372159f08765775e36d)
20. [0adce92eed1763813f06cd5a3e11b9c19c4cbfd1bf2f3ea5abb665b2095aae68](https://www.virustotal.com/gui/file/0adce92eed1763813f06cd5a3e11b9c19c4cbfd1bf2f3ea5abb665b2095aae68)

---

## V. Undetected/Benign Observations

Analysis of the target domain and associated web endpoints confirms clean vendor assessments across the board. The system functions as a legitimate institutional platform.

### Evaluated Benign Endpoints & URLs
* **Root Domain Target**: [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk) — Verdict: **0/91** security vendors flagged this domain.
* **Primary Homepage URL**: [https://dickwhiteacademy.ac.uk/](https://www.virustotal.com/gui/url/ab4956a14f9ce15f26db900b63283f1590a24e4032136ac8a13b23db310942e5) — Verdict: **0/97** malicious detections.
* **Team Section URL**: [https://dickwhiteacademy.ac.uk/team/](https://www.virustotal.com/gui/url/f71db2472c46605cb42f918737a21bc41007f150b2634b8c383f11277e008080) — Verdict: **0/96** malicious detections.
* **Social Landing URL**: [http://dickwhiteacademy.ac.uk/social](https://www.virustotal.com/gui/url/c4886938c6c087325c8de633f95c43ea864f4ef5803c9d3a3ad675b4221317fa) — Verdict: **0/89** malicious detections.

### Validated Subdomain Infrastructure
* [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk) (Apex Domain)
* [www.dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/www.dickwhiteacademy.ac.uk) (Web Portal Host)
* [moodle.dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.dickwhiteacademy.ac.uk) (Educational LMS Portal)

### Conclusion
The asset [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk) exhibits a benign posture with no indicators of compromise or current malware hosting. Security operations should maintain standard operational hygiene, including monitoring for lookalike domains matching the academy's branding and tracking updates to the [moodle.dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.dickwhiteacademy.ac.uk) service.

---

## Target (DOMAIN): [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [96629b77e63f1d0f7c02cba13bcee3a0c985fccfbcb68d66b94c1ee2e42d1f05](https://www.virustotal.com/gui/file/96629b77e63f1d0f7c02cba13bcee3a0c985fccfbcb68d66b94c1ee2e42d1f05) (Type: FILE)
  - [bb0fd4741715de283750a967841dbeb0564a42205926a87d0fbb8738cbdf8e20](https://www.virustotal.com/gui/file/bb0fd4741715de283750a967841dbeb0564a42205926a87d0fbb8738cbdf8e20) (Type: FILE)
  - [76930110236a548bb0285aa17de19eb25d5249d9d1a865a5e41cf7c21080ad1c](https://www.virustotal.com/gui/file/76930110236a548bb0285aa17de19eb25d5249d9d1a865a5e41cf7c21080ad1c) (Type: FILE)
  - [2aec34413dd8c7f3c8fc5adaebe66c6afc71a78d811c4724c906e4c2854149a1](https://www.virustotal.com/gui/file/2aec34413dd8c7f3c8fc5adaebe66c6afc71a78d811c4724c906e4c2854149a1) (Type: FILE)
  - [f6ed5e21efefaa3be673152f01ddd9e081375bb068e33c31e654e7149b7765c1](https://www.virustotal.com/gui/file/f6ed5e21efefaa3be673152f01ddd9e081375bb068e33c31e654e7149b7765c1) (Type: FILE)
  - [d52adffb57cfd02c051bdee9035a77e45d7399285a32b0caca5b9d68b0c13933](https://www.virustotal.com/gui/file/d52adffb57cfd02c051bdee9035a77e45d7399285a32b0caca5b9d68b0c13933) (Type: FILE)
  - [d3be4270bcf4506dca77fb30282fda9ff0d794c3c1cc6ea95306faa40da17595](https://www.virustotal.com/gui/file/d3be4270bcf4506dca77fb30282fda9ff0d794c3c1cc6ea95306faa40da17595) (Type: FILE)
  - [f3f250c3a64f42ae4cb27f314648e6e2a10526dbb6edecb79fa00390e957e848](https://www.virustotal.com/gui/file/f3f250c3a64f42ae4cb27f314648e6e2a10526dbb6edecb79fa00390e957e848) (Type: FILE)
  - [a8dadff8bc0686acb69862f978e6cec401e0a546cdf2009f5c6b1ed780329ccd](https://www.virustotal.com/gui/file/a8dadff8bc0686acb69862f978e6cec401e0a546cdf2009f5c6b1ed780329ccd) (Type: FILE)
  - [c09be392fb2f2eaf1334bbe3d9f7071db7fc1cbfa4fbea853a8a08a8f7ba17d8](https://www.virustotal.com/gui/file/c09be392fb2f2eaf1334bbe3d9f7071db7fc1cbfa4fbea853a8a08a8f7ba17d8) (Type: FILE)
  - [c968ecd9c5405dde2fb66b584f5d44d4365b15b7f8616b4163ef496970b63659](https://www.virustotal.com/gui/file/c968ecd9c5405dde2fb66b584f5d44d4365b15b7f8616b4163ef496970b63659) (Type: FILE)
  - [f5718c9f23414270e687ce1fde6ff3918fb5765d0dd3e561b6c74f09710a7875](https://www.virustotal.com/gui/file/f5718c9f23414270e687ce1fde6ff3918fb5765d0dd3e561b6c74f09710a7875) (Type: FILE)
  - [5dbc0b41f34d8275e12b2e9ce8444c767067767a9a41d1bd93de8ce71cfddcd1](https://www.virustotal.com/gui/file/5dbc0b41f34d8275e12b2e9ce8444c767067767a9a41d1bd93de8ce71cfddcd1) (Type: FILE)
  - [4b1bc0c5211c7ed942dc4e63eec1a7877516436c9d51ae66978f4d1af94d0365](https://www.virustotal.com/gui/file/4b1bc0c5211c7ed942dc4e63eec1a7877516436c9d51ae66978f4d1af94d0365) (Type: FILE)
  - [cd8e37c3979365a95fc71c69902d849c26f1634997c3f175b8501844c26409ef](https://www.virustotal.com/gui/file/cd8e37c3979365a95fc71c69902d849c26f1634997c3f175b8501844c26409ef) (Type: FILE)
  - [c9cdc87ffe0e2d371c86441f8fe81b607a186e1bceb8491f6768ed2016e4d0ba](https://www.virustotal.com/gui/file/c9cdc87ffe0e2d371c86441f8fe81b607a186e1bceb8491f6768ed2016e4d0ba) (Type: FILE)
  - [1be76977c02cb451d09329ce609f6fb1e89d35f45cdc9a48fdd15b60eff7ae2c](https://www.virustotal.com/gui/file/1be76977c02cb451d09329ce609f6fb1e89d35f45cdc9a48fdd15b60eff7ae2c) (Type: FILE)
  - [e9b727e12d3566b33f62183e6611d07745c51e945b3026634e08506a5acdac36](https://www.virustotal.com/gui/file/e9b727e12d3566b33f62183e6611d07745c51e945b3026634e08506a5acdac36) (Type: FILE)
  - [065054e011a2f538f59e4227724769a80b156a84e30a1372159f08765775e36d](https://www.virustotal.com/gui/file/065054e011a2f538f59e4227724769a80b156a84e30a1372159f08765775e36d) (Type: FILE)
  - [0adce92eed1763813f06cd5a3e11b9c19c4cbfd1bf2f3ea5abb665b2095aae68](https://www.virustotal.com/gui/file/0adce92eed1763813f06cd5a3e11b9c19c4cbfd1bf2f3ea5abb665b2095aae68) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://dickwhiteacademy.ac.uk/](https://www.virustotal.com/gui/url/ab4956a14f9ce15f26db900b63283f1590a24e4032136ac8a13b23db310942e5) *(Verdict: 0/97 malicious)*
  - [https://dickwhiteacademy.ac.uk/team/](https://www.virustotal.com/gui/url/f71db2472c46605cb42f918737a21bc41007f150b2634b8c383f11277e008080) *(Verdict: 0/96 malicious)*
  - [http://dickwhiteacademy.ac.uk/social](https://www.virustotal.com/gui/url/c4886938c6c087325c8de633f95c43ea864f4ef5803c9d3a3ad675b4221317fa) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [75.2.60.5](https://www.virustotal.com/gui/ip-address/75.2.60.5) *(Date: 2026-01-08)*
  - [98.84.224.111](https://www.virustotal.com/gui/ip-address/98.84.224.111) *(Date: 2025-07-02)*
  - [18.208.88.157](https://www.virustotal.com/gui/ip-address/18.208.88.157) *(Date: 2025-07-02)*
  - [50.19.214.227](https://www.virustotal.com/gui/ip-address/50.19.214.227) *(Date: 2024-12-04)*
  - [100.28.201.155](https://www.virustotal.com/gui/ip-address/100.28.201.155) *(Date: 2024-11-20)*
  - [34.234.106.80](https://www.virustotal.com/gui/ip-address/34.234.106.80) *(Date: 2024-11-20)*
  - [3.72.140.173](https://www.virustotal.com/gui/ip-address/3.72.140.173) *(Date: 2024-09-28)*
  - [18.192.94.96](https://www.virustotal.com/gui/ip-address/18.192.94.96) *(Date: 2024-09-28)*
  - [3.70.101.28](https://www.virustotal.com/gui/ip-address/3.70.101.28) *(Date: 2024-09-28)*
  - [54.161.234.33](https://www.virustotal.com/gui/ip-address/54.161.234.33) *(Date: 2024-05-28)*
  - [18.213.222.111](https://www.virustotal.com/gui/ip-address/18.213.222.111) *(Date: 2024-05-20)*
  - [35.169.59.174](https://www.virustotal.com/gui/ip-address/35.169.59.174) *(Date: 2024-01-01)*
  - [52.9.166.110](https://www.virustotal.com/gui/ip-address/52.9.166.110) *(Date: 2023-11-27)*
  - [50.18.142.31](https://www.virustotal.com/gui/ip-address/50.18.142.31) *(Date: 2023-11-27)*
  - [50.18.215.94](https://www.virustotal.com/gui/ip-address/50.18.215.94) *(Date: 2023-11-27)*
- **Subdomains**:
  - [dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/dickwhiteacademy.ac.uk)
  - [moodle.dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/moodle.dickwhiteacademy.ac.uk)
  - [www.dickwhiteacademy.ac.uk](https://www.virustotal.com/gui/domain/www.dickwhiteacademy.ac.uk)
---