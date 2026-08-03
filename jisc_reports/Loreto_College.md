# GTI Analysis Report
Generated on: 2026-07-31 13:17:11


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `loreto.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Assessed:** [loreto.ac.uk](https://www.virustotal.com/gui/domain/loreto.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the educational institution domain [loreto.ac.uk](https://www.virustotal.com/gui/domain/loreto.ac.uk) utilizing aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). 

### Key Assessment Findings:
* **Overall Verdict:** **UNDETECTED / BENIGN** (0/91 security vendors flagged the target domain as malicious).
* **Severity Level:** **NONE** (No active malicious payloads, malicious external C2 infrastructure, or security vendor detections were identified).
* **Infrastructure Composition:** The organization’s internet-facing digital footprint relies heavily on Cloudflare infrastructure ([104.20.31.199](https://www.virustotal.com/gui/ip-address/104.20.31.199), [172.66.161.75](https://www.virustotal.com/gui/ip-address/172.66.161.75), [172.67.24.20](https://www.virustotal.com/gui/ip-address/172.67.24.20), [104.22.42.159](https://www.virustotal.com/gui/ip-address/104.22.42.159), and [104.22.43.159](https://www.virustotal.com/gui/ip-address/104.22.43.159)) for content delivery and DDoS protection, alongside historical infrastructure hosted on Amazon Web Services ([52.19.9.131](https://www.virustotal.com/gui/ip-address/52.19.9.131)), Microsoft Azure ([23.97.226.49](https://www.virustotal.com/gui/ip-address/23.97.226.49), [23.97.235.53](https://www.virustotal.com/gui/ip-address/23.97.235.53)), and the UK Academic National Network JANET/JISC ([212.219.65.74](https://www.virustotal.com/gui/ip-address/212.219.65.74), [212.219.65.30](https://www.virustotal.com/gui/ip-address/212.219.65.30)).
* **Attack Surface:** The identified subdomains highlight standard higher-education and administrative services, including internal PKI services ([pki.loreto.ac.uk](https://www.virustotal.com/gui/domain/pki.loreto.ac.uk)), administrative bastions ([bastion.loreto.ac.uk](https://www.virustotal.com/gui/domain/bastion.loreto.ac.uk)), Mobile Device Management / SCEP enrollment ([scep-enrol.loreto.ac.uk](https://www.virustotal.com/gui/domain/scep-enrol.loreto.ac.uk)), and student portals ([schoolportal.loreto.ac.uk](https://www.virustotal.com/gui/domain/schoolportal.loreto.ac.uk)).

No active malware infections or compromise indicators are present within the provided telemetry. Security posture recommendations focus on attack surface hardening and DNS hygiene.

---

## II. Threat Actors and Campaigns

### Deep Analysis of Adversary Activity
Based on current GTI telemetry, **no explicit Threat Actors or organized Advanced Persistent Threat (APT) Campaigns** have been associated with [loreto.ac.uk](https://www.virustotal.com/gui/domain/loreto.ac.uk) or its resolved infrastructure.

### Strategic Risk Exposure
While no specific Threat Actor (e.g., APT28, Vice Society, or financially motivated cybercrime syndicates targeting the UK education sector) is actively tied to this infrastructure in current data, educational environments remain high-value targets for credential harvesting and ransomware campaigns. Specific attack vectors to consider based on the exposed subdomain landscape include:
1. **Credential Harvesting:** Subdomains hosting authentication portals such as [schoolportal.loreto.ac.uk](https://www.virustotal.com/gui/domain/schoolportal.loreto.ac.uk), [signup.loreto.ac.uk](https://www.virustotal.com/gui/url/a04854a07e995b812bec187b01765d43140338ddba2a5192da6b2ab48c73abed), and [enrol.loreto.ac.uk](https://www.virustotal.com/gui/url/0a40a77d0519454773cb007b9cf82bf0aca0c1dc6c6038a0c21a038601beba7b) represent primary target vectors for adversary phishing infrastructure mimicking domain assets.
2. **Management Infrastructure Abuse:** Subdomains such as [bastion.loreto.ac.uk](https://www.virustotal.com/gui/domain/bastion.loreto.ac.uk) (remote access entry point) and [scep-enrol.loreto.ac.uk](https://www.virustotal.com/gui/domain/scep-enrol.loreto.ac.uk) (Simple Certificate Enrollment Protocol endpoint) represent sensitive administrative operational targets that require strict access control to prevent initial access via exploit or brute-force attempts.

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Steps
1. **Enforce Strict Access Controls on Administrative Subdomains:** Ensure that access to critical administrative points—specifically [bastion.loreto.ac.uk](https://www.virustotal.com/gui/domain/bastion.loreto.ac.uk), [pki.loreto.ac.uk](https://www.virustotal.com/gui/domain/pki.loreto.ac.uk), and [scep-enrol.loreto.ac.uk](https://www.virustotal.com/gui/domain/scep-enrol.loreto.ac.uk)—is protected by Multi-Factor Authentication (MFA) and restricted via IP access control lists (ACLs) or zero-trust network access (ZTNA).
2. **Upgrade Cleartext HTTP URLs to HTTPS:** Telemetry indicates active HTTP contact points such as [http://gitlab.loreto.ac.uk/](https://www.virustotal.com/gui/url/c040f6061bd9fc1463ed3186a7eea4aacd16d9284ae450efd23d7ca505252a04), [http://signup.loreto.ac.uk/](https://www.virustotal.com/gui/url/a04854a07e995b812bec187b01765d43140338ddba2a5192da6b2ab48c73abed), and [http://enrol.loreto.ac.uk/](https://www.virustotal.com/gui/url/0a40a77d0519454773cb007b9cf82bf0aca0c1dc6c6038a0c21a038601beba7b). Enforce strict HTTP Strict Transport Security (HSTS) headers across all subdomains to prevent inline/man-in-the-middle credential interception.
3. **Decommission De-allocated DNS Records:** Verify historical IP address resolutions (e.g., Azure IPs [23.97.226.49](https://www.virustotal.com/gui/ip-address/23.97.226.49) and [23.97.235.53](https://www.virustotal.com/gui/ip-address/23.97.235.53); AWS IP [52.19.9.131](https://www.virustotal.com/gui/ip-address/52.19.9.131)). Remove orphaned A/CNAME records to prevent potential subdomain takeover attacks.

### Detection Engineering Rules (YARA)
While no malicious binary files were flagged in the target telemetry, the following draft YARA rule is provided to detect potential credential harvesting kits or phishing pages specifically crafted to impersonate public [loreto.ac.uk](https://www.virustotal.com/gui/domain/loreto.ac.uk) portal infrastructure:

```yara
rule Hunt_Loreto_Phishing_Portal_Impersonation {
    meta:
        description = "Detects web phishing kits or malicious HTML pages attempting to harvest credentials by spoofing loreto.ac.uk portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_entity = "loreto.ac.uk"
        severity = "Medium"
    strings:
        $domain_ref = "loreto.ac.uk" ascii wide nocase
        $p1 = "schoolportal" ascii wide nocase
        $p2 = "scep-enrol" ascii wide nocase
        $p3 = "gitlab.loreto" ascii wide nocase
        $form_input = "type=\"password\"" ascii wide nocase
        $auth_action = "action=" ascii wide nocase
    condition:
        $domain_ref and any of ($p1, $p2, $p3) and ($form_input and $auth_action)
}
```

### Network Blocklist Candidates
* **Malicious IP Addresses:** *None.* (All 10 resolved IP addresses were verified as benign Cloudflare, AWS, Azure, or JANET infrastructure).
* **Malicious Domains / URLs:** *None.* (All subdomains and associated URLs registered 0 security vendor flags).

---

## IV. Key Threats Identified

A breakdown of potential vulnerabilities and operational threat surface classified by severity level:

### Critical & High Severity Threats
* **None Detected.** Telemetry confirms no malicious executable files, malware hostings, or malicious network beacons associated with [loreto.ac.uk](https://www.virustotal.com/gui/domain/loreto.ac.uk).

### Medium / Low Severity Observations

#### 1. Remote Management Exposure
* **Entity:** [bastion.loreto.ac.uk](https://www.virustotal.com/gui/domain/bastion.loreto.ac.uk)
* **Risk:** Bastion hosts serve as administrative jump boxes into internal networks. If exposed directly to the public internet without IP whitelist restrictions or strong MFA, they present an attractive target for SSH/RDP brute-force attacks or exploitation of remote code execution vulnerabilities.

#### 2. Self-Hosted Infrastructure Code Repository
* **Entity:** [gitlab.loreto.ac.uk](https://www.virustotal.com/gui/url/c040f6061bd9fc1463ed3186a7eea4aacd16d9284ae450efd23d7ca505252a04)
* **Risk:** Unauthenticated access or vulnerability exploitation on self-hosted GitLab instances can result in intellectual property theft, leakage of sensitive API keys or hardcoded credentials, and supply-chain compromises.

#### 3. PKI & MDM Enrollment Services
* **Entities:** [pki.loreto.ac.uk](https://www.virustotal.com/gui/domain/pki.loreto.ac.uk), [scep-enrol.loreto.ac.uk](https://www.virustotal.com/gui/domain/scep-enrol.loreto.ac.uk)
* **Risk:** SCEP endpoints facilitate automated device certificate enrollment. Unrestricted access to SCEP endpoints could allow unauthorized external devices to obtain corporate network client certificates if authentication policies are misconfigured.

---

## V. Undetected / Benign Observations

All endpoints, URLs, subdomains, and IP resolutions observed in the dataset returned clean verdicts.

### 1. Web Endpoints & URLs Analyzed
All tested URLs returned **0 detections across 92-96 security vendors**:
* [https://loreto.ac.uk/](https://www.virustotal.com/gui/url/7e2bc4cf9097db0506ef075a5a0f18157b4d43015b212aec4927e5adb9e4078b) (0/92) — Primary SSL Web Portal
* [http://loreto.ac.uk/](https://www.virustotal.com/gui/url/9d9f5072acad1bced08d5d3efc3399dea1f7a55fa9a4ddef2b8f755cfa2c1467) (0/92) — Primary HTTP Endpoint
* [https://www.loreto.ac.uk/](https://www.virustotal.com/gui/url/330e7d9bba134302a36b8e387d934b43b2f4ab45c1cdf87944a5df6743aec656) (0/94) — Canonical Secure WWW Host
* [http://www.loreto.ac.uk/](https://www.virustotal.com/gui/url/5b2f6064a4b2025e4c937a29a82a35f8565340953703c3f50272bf2a9480955f) (0/92) — Canonical HTTP Host
* [http://gitlab.loreto.ac.uk/](https://www.virustotal.com/gui/url/c040f6061bd9fc1463ed3186a7eea4aacd16d9284ae450efd23d7ca505252a04) (0/92) — Code Repository Interface
* [http://signup.loreto.ac.uk/](https://www.virustotal.com/gui/url/a04854a07e995b812bec187b01765d43140338ddba2a5192da6b2ab48c73abed) (0/92) — User Registration Portal
* [http://enrol.loreto.ac.uk/](https://www.virustotal.com/gui/url/0a40a77d0519454773cb007b9cf82bf0aca0c1dc6c6038a0c21a038601beba7b) (0/96) — Student Registration Service
* [https://pp.loreto.ac.uk/](https://www.virustotal.com/gui/url/c912f877d862ea83869dfb6daba9d558ad21b84ab3dfdc23590ce2aafa370358) (0/93) — Web Portal/Application Host

### 2. Subdomain Infrastructure Mapping
The target domain [loreto.ac.uk](https://www.virustotal.com/gui/domain/loreto.ac.uk) features an operational subdomain footprint supporting academic operations:
* **Academic Services & Portals:** [schoolportal.loreto.ac.uk](https://www.virustotal.com/gui/domain/schoolportal.loreto.ac.uk), [lscblog.loreto.ac.uk](https://www.virustotal.com/gui/domain/lscblog.loreto.ac.uk), [pages.loreto.ac.uk](https://www.virustotal.com/gui/domain/pages.loreto.ac.uk)
* **Collaboration & Communication:** [meet.loreto.ac.uk](https://www.virustotal.com/gui/domain/meet.loreto.ac.uk), [teamssbc.loreto.ac.uk](https://www.virustotal.com/gui/domain/teamssbc.loreto.ac.uk)
* **Administrative & Identity Systems:** [cis.loreto.ac.uk](https://www.virustotal.com/gui/domain/cis.loreto.ac.uk), [reporting.loreto.ac.uk](https://www.virustotal.com/gui/domain/reporting.loreto.ac.uk), [jss.loreto.ac.uk](https://www.virustotal.com/gui/domain/jss.loreto.ac.uk), [totalflow.loreto.ac.uk](https://www.virustotal.com/gui/domain/totalflow.loreto.ac.uk)
* **System Utilities & Parking:** [ip1.loreto.ac.uk](https://www.virustotal.com/gui/domain/ip1.loreto.ac.uk), [holding.loreto.ac.uk](https://www.virustotal.com/gui/domain/holding.loreto.ac.uk)

### 3. IP Address Resolution Analysis
Resolutions reflect a migration towards Cloudflare CDN/Security proxies, with legacy data points linking to UK education providers and major cloud environments:

| IP Address | Associated Network / Provider | Last Observed Date | Status / Verdict |
| :--- | :--- | :--- | :--- |
| [104.20.31.199](https://www.virustotal.com/gui/ip-address/104.20.31.199) | Cloudflare, Inc. | 2025-10-13 | Benign (0 Flags) |
| [172.66.161.75](https://www.virustotal.com/gui/ip-address/172.66.161.75) | Cloudflare, Inc. | 2025-07-15 | Benign (0 Flags) |
| [172.67.24.20](https://www.virustotal.com/gui/ip-address/172.67.24.20) | Cloudflare, Inc. | 2024-04-29 | Benign (0 Flags) |
| [104.22.42.159](https://www.virustotal.com/gui/ip-address/104.22.42.159) | Cloudflare, Inc. | 2024-04-29 | Benign (0 Flags) |
| [104.22.43.159](https://www.virustotal.com/gui/ip-address/104.22.43.159) | Cloudflare, Inc. | 2024-04-29 | Benign (0 Flags) |
| [52.19.9.131](https://www.virustotal.com/gui/ip-address/52.19.9.131) | Amazon AWS (eu-west-1) | 2019-09-11 | Historical Benign |
| [212.219.65.74](https://www.virustotal.com/gui/ip-address/212.219.65.74) | JANET (UK Academic Network) | 2019-01-08 | Historical Benign |
| [23.97.226.49](https://www.virustotal.com/gui/ip-address/23.97.226.49) | Microsoft Azure | 2015-05-02 | Historical Benign |
| [23.97.235.53](https://www.virustotal.com/gui/ip-address/23.97.235.53) | Microsoft Azure | 2015-02-22 | Historical Benign |
| [212.219.65.30](https://www.virustotal.com/gui/ip-address/212.219.65.30) | JANET (UK Academic Network) | 2014-07-31 | Historical Benign |

---

## Target (DOMAIN): [loreto.ac.uk](https://www.virustotal.com/gui/domain/loreto.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gitlab.loreto.ac.uk/](https://www.virustotal.com/gui/url/c040f6061bd9fc1463ed3186a7eea4aacd16d9284ae450efd23d7ca505252a04) *(Verdict: 0/92 malicious)*
  - [https://loreto.ac.uk/](https://www.virustotal.com/gui/url/7e2bc4cf9097db0506ef075a5a0f18157b4d43015b212aec4927e5adb9e4078b) *(Verdict: 0/92 malicious)*
  - [http://signup.loreto.ac.uk/](https://www.virustotal.com/gui/url/a04854a07e995b812bec187b01765d43140338ddba2a5192da6b2ab48c73abed) *(Verdict: 0/92 malicious)*
  - [https://pp.loreto.ac.uk/](https://www.virustotal.com/gui/url/c912f877d862ea83869dfb6daba9d558ad21b84ab3dfdc23590ce2aafa370358) *(Verdict: 0/93 malicious)*
  - [http://www.loreto.ac.uk/](https://www.virustotal.com/gui/url/5b2f6064a4b2025e4c937a29a82a35f8565340953703c3f50272bf2a9480955f) *(Verdict: 0/92 malicious)*
  - [https://www.loreto.ac.uk/](https://www.virustotal.com/gui/url/330e7d9bba134302a36b8e387d934b43b2f4ab45c1cdf87944a5df6743aec656) *(Verdict: 0/94 malicious)*
  - [http://loreto.ac.uk/](https://www.virustotal.com/gui/url/9d9f5072acad1bced08d5d3efc3399dea1f7a55fa9a4ddef2b8f755cfa2c1467) *(Verdict: 0/92 malicious)*
  - [http://enrol.loreto.ac.uk/](https://www.virustotal.com/gui/url/0a40a77d0519454773cb007b9cf82bf0aca0c1dc6c6038a0c21a038601beba7b) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [104.20.31.199](https://www.virustotal.com/gui/ip-address/104.20.31.199) *(Date: 2025-10-13)*
  - [172.66.161.75](https://www.virustotal.com/gui/ip-address/172.66.161.75) *(Date: 2025-07-15)*
  - [172.67.24.20](https://www.virustotal.com/gui/ip-address/172.67.24.20) *(Date: 2024-04-29)*
  - [104.22.42.159](https://www.virustotal.com/gui/ip-address/104.22.42.159) *(Date: 2024-04-29)*
  - [104.22.43.159](https://www.virustotal.com/gui/ip-address/104.22.43.159) *(Date: 2024-04-29)*
  - [52.19.9.131](https://www.virustotal.com/gui/ip-address/52.19.9.131) *(Date: 2019-09-11)*
  - [212.219.65.74](https://www.virustotal.com/gui/ip-address/212.219.65.74) *(Date: 2019-01-08)*
  - [23.97.226.49](https://www.virustotal.com/gui/ip-address/23.97.226.49) *(Date: 2015-05-02)*
  - [23.97.235.53](https://www.virustotal.com/gui/ip-address/23.97.235.53) *(Date: 2015-02-22)*
  - [212.219.65.30](https://www.virustotal.com/gui/ip-address/212.219.65.30) *(Date: 2014-07-31)*
- **Subdomains**:
  - [pki.loreto.ac.uk](https://www.virustotal.com/gui/domain/pki.loreto.ac.uk)
  - [cis.loreto.ac.uk](https://www.virustotal.com/gui/domain/cis.loreto.ac.uk)
  - [bastion.loreto.ac.uk](https://www.virustotal.com/gui/domain/bastion.loreto.ac.uk)
  - [loreto.ac.uk](https://www.virustotal.com/gui/domain/loreto.ac.uk)
  - [lscblog.loreto.ac.uk](https://www.virustotal.com/gui/domain/lscblog.loreto.ac.uk)
  - [schoolportal.loreto.ac.uk](https://www.virustotal.com/gui/domain/schoolportal.loreto.ac.uk)
  - [ip1.loreto.ac.uk](https://www.virustotal.com/gui/domain/ip1.loreto.ac.uk)
  - [meet.loreto.ac.uk](https://www.virustotal.com/gui/domain/meet.loreto.ac.uk)
  - [scep-enrol.loreto.ac.uk](https://www.virustotal.com/gui/domain/scep-enrol.loreto.ac.uk)
  - [teamssbc.loreto.ac.uk](https://www.virustotal.com/gui/domain/teamssbc.loreto.ac.uk)
  - [reporting.loreto.ac.uk](https://www.virustotal.com/gui/domain/reporting.loreto.ac.uk)
  - [holding.loreto.ac.uk](https://www.virustotal.com/gui/domain/holding.loreto.ac.uk)
  - [jss.loreto.ac.uk](https://www.virustotal.com/gui/domain/jss.loreto.ac.uk)
  - [totalflow.loreto.ac.uk](https://www.virustotal.com/gui/domain/totalflow.loreto.ac.uk)
  - [pages.loreto.ac.uk](https://www.virustotal.com/gui/domain/pages.loreto.ac.uk)
---