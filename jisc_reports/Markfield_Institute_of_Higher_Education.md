# GTI Analysis Report
Generated on: 2026-07-31 13:18:20


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

An intelligence analysis was conducted on the academic root domain [mihe.ac.uk](https://www.virustotal.com/gui/domain/mihe.ac.uk) and its associated digital infrastructure based on aggregated data from VirusTotal and Google Threat Intelligence (GTI). The core domain currently maintains an **UNDETECTED** verdict with a **NONE** overall severity rating across 91 security vendors.

Key findings include:
* **Domain Security Posture:** Neither the primary domain [mihe.ac.uk](https://www.virustotal.com/gui/domain/mihe.ac.uk) nor its main entry endpoints—[https://www.mihe.ac.uk/](https://www.virustotal.com/gui/url/0acfd9c6505146a06c7b642e7df757df1854af490698e234b49adf69af2b9a7a), [http://www.mihe.ac.uk/](https://www.virustotal.com/gui/url/ab87427b739c865675f18acb93fe76c5e3155bec931369035ffa39e2b3be24a0), and [http://mihe.ac.uk/](https://www.virustotal.com/gui/url/1e1bb8c8d52b774b3e31517be3d639deabbf4f3cb7103013b16a6f1c1a614165)—show active malicious flags across security vendors (0/95, 0/97, and 0/96 malicious verdicts respectively).
* **Infrastructure Footprint:** Historical IP resolutions span multiple hosting providers and cloud environments, ranging from DigitalOcean ([159.203.163.105](https://www.virustotal.com/gui/ip-address/159.203.163.105), [167.99.0.236](https://www.virustotal.com/gui/ip-address/167.99.0.236), [159.65.232.168](https://www.virustotal.com/gui/ip-address/159.65.232.168)) and AWS CloudFront/EC2 ([52.29.114.155](https://www.virustotal.com/gui/ip-address/52.29.114.155), [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75), [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102)) to recent infrastructure at [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1).
* **Attack Surface Risk:** Six active subdomains were mapped, including critical administrative and educational web services such as learning management portals ([moodle.mihe.ac.uk](https://www.virustotal.com/gui/domain/moodle.mihe.ac.uk)), student management systems ([mihesms.mihe.ac.uk](https://www.virustotal.com/gui/domain/mihesms.mihe.ac.uk)), cloud storage endpoints ([storage.mihe.ac.uk](https://www.virustotal.com/gui/domain/storage.mihe.ac.uk)), application endpoints ([applications.mihe.ac.uk](https://www.virustotal.com/gui/domain/applications.mihe.ac.uk)), and management portals ([mas.mihe.ac.uk](https://www.virustotal.com/gui/domain/mas.mihe.ac.uk)). While no active malware payloads are observed, these high-value web assets present classic attack vectors for credential harvesting and web-shell deployment.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no active Threat Actors** are explicitly linked in the provided telemetry for [mihe.ac.uk](https://www.virustotal.com/gui/domain/mihe.ac.uk). 

### Campaign Analysis
No named malicious campaigns are directly associated with [mihe.ac.uk](https://www.virustotal.com/gui/domain/mihe.ac.uk) within this specific dataset. 

**Contextual Threat Intelligence Note:** Academic institutions hosting Learning Management Systems like [moodle.mihe.ac.uk](https://www.virustotal.com/gui/domain/moodle.mihe.ac.uk) and student management databases like [mihesms.mihe.ac.uk](https://www.virustotal.com/gui/domain/mihesms.mihe.ac.uk) are routinely targeted by initial access brokers (IABs), phishing campaigns, and automated web vulnerability scanners searching for unpatched CMS flaws or exposed storage buckets ([storage.mihe.ac.uk](https://www.virustotal.com/gui/domain/storage.mihe.ac.uk)).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Web Application & Endpoint Security:** Enforce Multi-Factor Authentication (MFA) across all authentication endpoints associated with [moodle.mihe.ac.uk](https://www.virustotal.com/gui/domain/moodle.mihe.ac.uk), [applications.mihe.ac.uk](https://www.virustotal.com/gui/domain/applications.mihe.ac.uk), and [mihesms.mihe.ac.uk](https://www.virustotal.com/gui/domain/mihesms.mihe.ac.uk).
2. **DNS & Hosting Hardening:** Review active A/AAAA records for subdomains such as [storage.mihe.ac.uk](https://www.virustotal.com/gui/domain/storage.mihe.ac.uk) and [mas.mihe.ac.uk](https://www.virustotal.com/gui/domain/mas.mihe.ac.uk) to ensure retired hosting IPs (such as historical resolution endpoints [159.203.163.105](https://www.virustotal.com/gui/ip-address/159.203.163.105) or [167.99.0.236](https://www.virustotal.com/gui/ip-address/167.99.0.236)) do not leave dangling DNS records vulnerable to subdomain takeover.
3. **HTTP Encrypted Transport Enforcement:** Configure strict HTTP-to-HTTPS redirects across all endpoints to prevent cleartext HTTP access via endpoints like [http://mihe.ac.uk/](https://www.virustotal.com/gui/url/1e1bb8c8d52b774b3e31517be3d639deabbf4f3cb7103013b16a6f1c1a614165) and [http://www.mihe.ac.uk/](https://www.virustotal.com/gui/url/ab87427b739c865675f18acb93fe76c5e3155bec931369035ffa39e2b3be24a0).

### Proactive Defensive Detection (YARA Syntax)
The following YARA rule is designed to monitor server file uploads and detect potential PHP web shell deployments targeting academic platforms like Moodle or web application portals:

```yara
rule Suspicious_Academic_Webshell_Deploy
{
    meta:
        description = "Detects web shells uploaded to educational portals such as Moodle or application management systems"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $php_tag = "<?php" ascii nocase
        $eval = "eval(base64_decode(" ascii nocase
        $cmd1 = "system($_GET[" ascii nocase
        $cmd2 = "passthru($_POST[" ascii nocase
        $cmd3 = "shell_exec(" ascii nocase
        $moodle_ref = "moodle" ascii nocase
    condition:
        $php_tag and (any of ($cmd*) or $eval)
}
```

### Network Monitoring & Blocklist Candidates
*Note: The following infrastructure endpoints associated with [mihe.ac.uk](https://www.virustotal.com/gui/domain/mihe.ac.uk) are currently benign/undetected; network administrators should log traffic to these resolution IPs for anomaly detection rather than blocking active production endpoints.*

* Historical Resolution Endpoints:
  * [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) (Active 2026-04-12)
  * [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102) (Active 2023-11-04)
  * [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75) (Active 2023-10-04)
  * [52.29.114.155](https://www.virustotal.com/gui/ip-address/52.29.114.155) (Active 2021-10-22)
  * [152.44.40.175](https://www.virustotal.com/gui/ip-address/152.44.40.175) (Active 2021-04-06)
  * [159.65.232.168](https://www.virustotal.com/gui/ip-address/159.65.232.168) (Active 2019-11-30)
  * [167.99.0.236](https://www.virustotal.com/gui/ip-address/167.99.0.236) (Active 2019-07-24)
  * [159.203.163.105](https://www.virustotal.com/gui/ip-address/159.203.163.105) (Active 2017-08-13)

---

## IV. Key Threats Identified

### High / Critical Severity Threats
* **No Critical/High Malicious Artifacts Identified:** Analysis of the dataset revealed zero flagged malicious files, malicious network payloads, or blacklisted domains linked directly to [mihe.ac.uk](https://www.virustotal.com/gui/domain/mihe.ac.uk).

### Medium Severity Threats
* **Unencrypted Web Transports:**
  * Endpoints [http://mihe.ac.uk/](https://www.virustotal.com/gui/url/1e1bb8c8d52b774b3e31517be3d639deabbf4f3cb7103013b16a6f1c1a614165) and [http://www.mihe.ac.uk/](https://www.virustotal.com/gui/url/ab87427b739c865675f18acb93fe76c5e3155bec931369035ffa39e2b3be24a0) allow unencrypted HTTP sessions, exposing users to potential Man-in-the-Middle (MitM) eavesdropping or session hijacking if HTTP Strict Transport Security (HSTS) is not rigorously enforced.

### Low Severity / Informational Threats
* **Expanded Attack Surface via Exposed Subdomains:**
  * [moodle.mihe.ac.uk](https://www.virustotal.com/gui/domain/moodle.mihe.ac.uk) - Web LMS asset, prone to credential harvesting attacks.
  * [mihesms.mihe.ac.uk](https://www.virustotal.com/gui/domain/mihesms.mihe.ac.uk) - Student Management System endpoint holding PII.
  * [applications.mihe.ac.uk](https://www.virustotal.com/gui/domain/applications.mihe.ac.uk) - Application submission portal.
  * [storage.mihe.ac.uk](https://www.virustotal.com/gui/domain/storage.mihe.ac.uk) - Storage server requiring access controls to prevent directory listing.
  * [mas.mihe.ac.uk](https://www.virustotal.com/gui/domain/mas.mihe.ac.uk) - Administrative management system.

---

## V. Undetected/Benign Observations

### Domain & URL Evaluation
The target domain [mihe.ac.uk](https://www.virustotal.com/gui/domain/mihe.ac.uk) represents an legitimate UK academic institution (.ac.uk). VirusTotal inspection returned 0/91 vendor detections. 

Associated web URLs analyzed:
* [https://www.mihe.ac.uk/](https://www.virustotal.com/gui/url/0acfd9c6505146a06c7b642e7df757df1854af490698e234b49adf69af2b9a7a) — Verdict: **0/95 Malicious** (Clean HTTPS entry point)
* [http://www.mihe.ac.uk/](https://www.virustotal.com/gui/url/ab87427b739c865675f18acb93fe76c5e3155bec931369035ffa39e2b3be24a0) — Verdict: **0/97 Malicious** (Clean HTTP entry point)
* [http://mihe.ac.uk/](https://www.virustotal.com/gui/url/1e1bb8c8d52b774b3e31517be3d639deabbf4f3cb7103013b16a6f1c1a614165) — Verdict: **0/96 Malicious** (Clean root HTTP entry point)

### Subdomain Architecture Analysis
All discovered subdomains serve core administrative, educational, and storage infrastructure functions for [mihe.ac.uk](https://www.virustotal.com/gui/domain/mihe.ac.uk):
* [www.mihe.ac.uk](https://www.virustotal.com/gui/domain/www.mihe.ac.uk)
* [moodle.mihe.ac.uk](https://www.virustotal.com/gui/domain/moodle.mihe.ac.uk)
* [mihesms.mihe.ac.uk](https://www.virustotal.com/gui/domain/mihesms.mihe.ac.uk)
* [storage.mihe.ac.uk](https://www.virustotal.com/gui/domain/storage.mihe.ac.uk)
* [applications.mihe.ac.uk](https://www.virustotal.com/gui/domain/applications.mihe.ac.uk)
* [mas.mihe.ac.uk](https://www.virustotal.com/gui/domain/mas.mihe.ac.uk)

### Historical IP Resolution Assessment
The historical IP resolution chain illustrates standard cloud infrastructure migration over time:
* **2017–2019 (DigitalOcean Infrastructure):** IPs [159.203.163.105](https://www.virustotal.com/gui/ip-address/159.203.163.105), [167.99.0.236](https://www.virustotal.com/gui/ip-address/167.99.0.236), and [159.65.232.168](https://www.virustotal.com/gui/ip-address/159.65.232.168).
* **2021 (Hosting/Cloud Migration):** IPs [152.44.40.175](https://www.virustotal.com/gui/ip-address/152.44.40.175) and AWS infrastructure [52.29.114.155](https://www.virustotal.com/gui/ip-address/52.29.114.155).
* **2023–2026 (Modern Cloud Fronting & IP Hosting):** AWS Global Accelerator/CloudFront endpoints [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75) and [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102), transitioning to [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) in mid-2026. None of these IP nodes exhibit vendor detections or malicious indicator associations at present.

---

## Target (DOMAIN): [mihe.ac.uk](https://www.virustotal.com/gui/domain/mihe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.mihe.ac.uk/](https://www.virustotal.com/gui/url/0acfd9c6505146a06c7b642e7df757df1854af490698e234b49adf69af2b9a7a) *(Verdict: 0/95 malicious)*
  - [http://www.mihe.ac.uk/](https://www.virustotal.com/gui/url/ab87427b739c865675f18acb93fe76c5e3155bec931369035ffa39e2b3be24a0) *(Verdict: 0/97 malicious)*
  - [http://mihe.ac.uk/](https://www.virustotal.com/gui/url/1e1bb8c8d52b774b3e31517be3d639deabbf4f3cb7103013b16a6f1c1a614165) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) *(Date: 2026-04-12)*
  - [99.83.190.102](https://www.virustotal.com/gui/ip-address/99.83.190.102) *(Date: 2023-11-04)*
  - [75.2.70.75](https://www.virustotal.com/gui/ip-address/75.2.70.75) *(Date: 2023-10-04)*
  - [52.29.114.155](https://www.virustotal.com/gui/ip-address/52.29.114.155) *(Date: 2021-10-22)*
  - [152.44.40.175](https://www.virustotal.com/gui/ip-address/152.44.40.175) *(Date: 2021-04-06)*
  - [159.65.232.168](https://www.virustotal.com/gui/ip-address/159.65.232.168) *(Date: 2019-11-30)*
  - [167.99.0.236](https://www.virustotal.com/gui/ip-address/167.99.0.236) *(Date: 2019-07-24)*
  - [159.203.163.105](https://www.virustotal.com/gui/ip-address/159.203.163.105) *(Date: 2017-08-13)*
- **Subdomains**:
  - [applications.mihe.ac.uk](https://www.virustotal.com/gui/domain/applications.mihe.ac.uk)
  - [mas.mihe.ac.uk](https://www.virustotal.com/gui/domain/mas.mihe.ac.uk)
  - [storage.mihe.ac.uk](https://www.virustotal.com/gui/domain/storage.mihe.ac.uk)
  - [mihesms.mihe.ac.uk](https://www.virustotal.com/gui/domain/mihesms.mihe.ac.uk)
  - [moodle.mihe.ac.uk](https://www.virustotal.com/gui/domain/moodle.mihe.ac.uk)
  - [www.mihe.ac.uk](https://www.virustotal.com/gui/domain/www.mihe.ac.uk)
---