# GTI Analysis Report
Generated on: 2026-07-31 13:39:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of `union.ac.uk`

## I. Executive Summary

A comprehensive assessment of the domain [union.ac.uk](https://www.virustotal.com/gui/domain/union.ac.uk) was conducted using telemetry derived from VirusTotal and Google Threat Intelligence (GTI) as of July 31, 2026. 

The target domain—an academic domain registered under the United Kingdom (`.ac.uk`) top-level domain space—currently demonstrates a **NONE** threat severity level, receiving an **UNDETECTED** assessment verdict. Zero out of 91 security vendors flagged [union.ac.uk](https://www.virustotal.com/gui/domain/union.ac.uk) or its active communications as malicious. 

Although no immediate active threats, malware binaries, or command-and-control (C2) operations were identified directly linked to [union.ac.uk](https://www.virustotal.com/gui/domain/union.ac.uk), analysis of its subdomains and historical IP resolutions reveals an attack surface typical of higher education institutions. Known services such as webmail, student portals, library catalogues, and staging environments present potential surface area for credential harvesting, phishing campaigns, and target exploitation if left unmonitored.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence data, **no specific Threat Actors or active malicious Campaigns** have been directly associated with [union.ac.uk](https://www.virustotal.com/gui/domain/union.ac.uk) or its resolved infrastructure.

### Strategic Intelligence Context
While no attribution to advanced persistent threat (APT) groups or cybercrime syndicates exists in the dataset for [union.ac.uk](https://www.virustotal.com/gui/domain/union.ac.uk), academic and educational domains (`.ac.uk`) are historically targeted by threat actors for:
1. **Credential Phishing**: Targeting student and staff single sign-on (SSO) portals like [portal.union.ac.uk](https://www.virustotal.com/gui/domain/portal.union.ac.uk) and [mail.union.ac.uk](https://www.virustotal.com/gui/domain/mail.union.ac.uk).
2. **Resource Misuse**: Exploiting unpatched staging environments such as [staging.union.ac.uk](https://www.virustotal.com/gui/domain/staging.union.ac.uk) to host malicious payloads or leverage institutional email reputation.
3. **Intellectual Property Theft**: Attempting unauthorized access into research infrastructure via services mapped through [resources.union.ac.uk](https://www.virustotal.com/gui/domain/resources.union.ac.uk) and [libcat.union.ac.uk](https://www.virustotal.com/gui/domain/libcat.union.ac.uk).

Continuous monitoring of these assets is recommended despite the absence of observed campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Management**: Audit and restrict public exposure of [staging.union.ac.uk](https://www.virustotal.com/gui/domain/staging.union.ac.uk). Staging and non-production systems must be kept behind strict VPNs/zero-trust network access controls to avoid exposing vulnerable code.
2. **Mail Security & Authentication**: Ensure robust SPF, DKIM, and DMARC policies (`p=reject`) are enforced across [mail.union.ac.uk](https://www.virustotal.com/gui/domain/mail.union.ac.uk) and [autodiscover.union.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.union.ac.uk) to prevent domain spoofing in spear-phishing campaigns.
3. **Multi-Factor Authentication (MFA)**: Enforce phishing-resistant MFA across all authentication endpoints connected to [portal.union.ac.uk](https://www.virustotal.com/gui/domain/portal.union.ac.uk) and [student.union.ac.uk](https://www.virustotal.com/gui/domain/student.union.ac.uk).

### Draft YARA Detection Rules
To proactively detect potential credential harvester templates or malicious web shells deployed against hosting environments tied to this domain, the following YARA rule has been authored:

```yara
rule Hunt_Academic_Domain_Phishing_Kit {
    meta:
        description = "Detects phishing templates or web kits targeting union.ac.uk portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain = "union.ac.uk" ascii wide lower
        $auth_1 = "autodiscover.union.ac.uk" ascii wide lower
        $auth_2 = "portal.union.ac.uk" ascii wide lower
        $phish_pattern1 = "password" ascii wide nocase
        $phish_pattern2 = "login" ascii wide nocase
        $phish_pattern3 = "redirect_url" ascii wide nocase
    condition:
        $domain and (1 of ($auth_*)) and (2 of ($phish_pattern*))
}
```

### Network Monitoring & Infrastructure Logging Candidates
Although none of the resolved IP addresses currently exhibit malicious verdicts, logging network traffic to the following historical infrastructure candidates is recommended for anomaly detection:

* **Current Active Resolution**:
  * [116.202.181.135](https://www.virustotal.com/gui/ip-address/116.202.181.135) (Hetzner Online GmbH / Resolved 2026-03-16)
* **Historical Resolutions**:
  * [54.155.92.207](https://www.virustotal.com/gui/ip-address/54.155.92.207) (AWS EU-West-1 / 2022-06-21)
  * [52.30.176.65](https://www.virustotal.com/gui/ip-address/52.30.176.65) (AWS EU-West-1 / 2019-11-22)
  * [79.171.152.10](https://www.virustotal.com/gui/ip-address/79.171.152.10) (2018-09-18)
  * [50.19.220.154](https://www.virustotal.com/gui/ip-address/50.19.220.154) (AWS US-East-1 / 2015-08-06)

---

## IV. Key Threats Identified

No malicious files or malicious software artifacts were present in the provided dataset. Threats are categorized by organizational exposure level:

### Critical & High Severity Threats
* **None Identified**: No active execution vectors, C2 beacons, ransomware, or weaponized documents were discovered.

### Medium & Low Severity Threats (Attack Surface Vulnerabilities)
* **Exposure of Development/Testing Infrastructure**:
  * Asset: [staging.union.ac.uk](https://www.virustotal.com/gui/domain/staging.union.ac.uk)
  * *Impact*: Staging servers frequently run unpatched software versions or default credentials, serving as an initial access vector for adversaries seeking access to main production networks.
* **Authentication Subdomains**:
  * Assets: [portal.union.ac.uk](https://www.virustotal.com/gui/domain/portal.union.ac.uk), [mail.union.ac.uk](https://www.virustotal.com/gui/domain/mail.union.ac.uk), [autodiscover.union.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.union.ac.uk)
  * *Impact*: High-value targets for brute-force attacks, password spraying, and adversary-in-the-middle (AiTM) phishing proxies.

---

## V. Undetected/Benign Observations

All infrastructure components associated with [union.ac.uk](https://www.virustotal.com/gui/domain/union.ac.uk) currently display clear verdicts across security vendor evaluations. 

### Benign Domains and Subdomains
The domain architecture exhibits legitimate operational endpoints typical of an academic institution:
* **Primary Domain**: [union.ac.uk](https://www.virustotal.com/gui/domain/union.ac.uk) (0/91 Malicious Flags)
* **Web Endpoints**:
  * [www.union.ac.uk](https://www.virustotal.com/gui/domain/www.union.ac.uk)
  * [student.union.ac.uk](https://www.virustotal.com/gui/domain/student.union.ac.uk)
* **Services & Resources**:
  * [mail.union.ac.uk](https://www.virustotal.com/gui/domain/mail.union.ac.uk) & [autodiscover.union.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.union.ac.uk) (Email Services)
  * [portal.union.ac.uk](https://www.virustotal.com/gui/domain/portal.union.ac.uk) (Student/Staff Web Portal)
  * [libcat.union.ac.uk](https://www.virustotal.com/gui/domain/libcat.union.ac.uk) (Library Catalogue System)
  * [resources.union.ac.uk](https://www.virustotal.com/gui/domain/resources.union.ac.uk) (Institutional Resource Gateway)

### Verified Benign URLs
The HTTP/HTTPS root endpoints show a clean consensus across 92 security engines:
* [https://union.ac.uk/](https://www.virustotal.com/gui/url/f75c93a5a602be739b31169a5e42975884565e71d06881f936a4e90993677fd7) (0/92)
* [http://union.ac.uk/](https://www.virustotal.com/gui/url/5265438d20b27f0bfa3fd6ac37b87a45dc9b21fc33dbb73e90a76c0e28b2ab9f) (0/92)
* [http://www.union.ac.uk/](https://www.virustotal.com/gui/url/cc90d3ca630ecd701727d5b8df20b9a34b78a33d20ccdd2b69bb7e8082c85c89) (0/92)
* [https://www.union.ac.uk/](https://www.virustotal.com/gui/url/0f97350ef4531797fe512a02789e33267b4045c3317b8eed5add622e73f66bd2) (0/92)

### Conclusion
[union.ac.uk](https://www.virustotal.com/gui/domain/union.ac.uk) maintains a healthy security posture with no indicator of current compromise. Threat intelligence teams should maintain standard boundary monitoring, continuous patch management, and periodic threat hunting focused on authentication endpoints.

---

## Target (DOMAIN): [union.ac.uk](https://www.virustotal.com/gui/domain/union.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://union.ac.uk/](https://www.virustotal.com/gui/url/f75c93a5a602be739b31169a5e42975884565e71d06881f936a4e90993677fd7) *(Verdict: 0/92 malicious)*
  - [http://union.ac.uk/](https://www.virustotal.com/gui/url/5265438d20b27f0bfa3fd6ac37b87a45dc9b21fc33dbb73e90a76c0e28b2ab9f) *(Verdict: 0/92 malicious)*
  - [http://www.union.ac.uk/](https://www.virustotal.com/gui/url/cc90d3ca630ecd701727d5b8df20b9a34b78a33d20ccdd2b69bb7e8082c85c89) *(Verdict: 0/92 malicious)*
  - [https://www.union.ac.uk/](https://www.virustotal.com/gui/url/0f97350ef4531797fe512a02789e33267b4045c3317b8eed5add622e73f66bd2) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [116.202.181.135](https://www.virustotal.com/gui/ip-address/116.202.181.135) *(Date: 2026-03-16)*
  - [54.155.92.207](https://www.virustotal.com/gui/ip-address/54.155.92.207) *(Date: 2022-06-21)*
  - [52.30.176.65](https://www.virustotal.com/gui/ip-address/52.30.176.65) *(Date: 2019-11-22)*
  - [79.171.152.10](https://www.virustotal.com/gui/ip-address/79.171.152.10) *(Date: 2018-09-18)*
  - [50.19.220.154](https://www.virustotal.com/gui/ip-address/50.19.220.154) *(Date: 2015-08-06)*
- **Subdomains**:
  - [staging.union.ac.uk](https://www.virustotal.com/gui/domain/staging.union.ac.uk)
  - [union.ac.uk](https://www.virustotal.com/gui/domain/union.ac.uk)
  - [student.union.ac.uk](https://www.virustotal.com/gui/domain/student.union.ac.uk)
  - [autodiscover.union.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.union.ac.uk)
  - [mail.union.ac.uk](https://www.virustotal.com/gui/domain/mail.union.ac.uk)
  - [portal.union.ac.uk](https://www.virustotal.com/gui/domain/portal.union.ac.uk)
  - [libcat.union.ac.uk](https://www.virustotal.com/gui/domain/libcat.union.ac.uk)
  - [resources.union.ac.uk](https://www.virustotal.com/gui/domain/resources.union.ac.uk)
  - [www.union.ac.uk](https://www.virustotal.com/gui/domain/www.union.ac.uk)
---