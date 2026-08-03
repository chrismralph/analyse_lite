# GTI Analysis Report
Generated on: 2026-07-31 13:12:03


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Target Domain:** [ired.ac.uk](https://www.virustotal.com/gui/domain/ired.ac.uk)  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendors Flagged)  
**Overall Risk Severity:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the domain [ired.ac.uk](https://www.virustotal.com/gui/domain/ired.ac.uk), an educational and specialized drone training platform based in the United Kingdom. Based on aggregated security telemetry from VirusTotal and Google Threat Intelligence (GTI), the target domain maintains a clean reputation with **0 out of 91 security vendors** reporting malicious activity.

The infrastructure relies heavily on Cloudflare’s Content Delivery Network (CDN) and web application firewall services, supported historically by hosting infrastructure on OVH SAS. Analysis of associated web endpoints—including course materials, accreditation pages, and portal links—reveals no active malicious payloads, phishing campaigns, or command-and-control (C2) activity. 

However, external attack surface evaluation identified several exposed development, staging, and legacy subdomains (e.g., [staging.ired.ac.uk](https://www.virustotal.com/gui/domain/staging.ired.ac.uk), [old.ired.ac.uk](https://www.virustotal.com/gui/domain/old.ired.ac.uk), and personal developer subdomains). While currently benign, unmanaged development infrastructure presents residual operational risk, as legacy systems are frequent targets for opportunistic threat actors seeking initial access or web application exploitation.

---

## II. Threat Actors and Campaigns

At the time of analysis, **no known Threat Actors or cyberespionage/cybercrime Campaigns** are directly linked to [ired.ac.uk](https://www.virustotal.com/gui/domain/ired.ac.uk) or its associated infrastructure.

### Sector Threat Intelligence Perspective
While no active attribution exists within this dataset, academic and technical training institutions operating under `.ac.uk` TLDs remain attractive targets for specific threat actor profiles:
* **Credential Harvesting Campaigns:** Educational portals such as [learn.ired.ac.uk](https://www.virustotal.com/gui/domain/learn.ired.ac.uk) and [students.ired.ac.uk](https://www.virustotal.com/gui/domain/students.ired.ac.uk) are potential targets for spear-phishing or credential stuffing attacks aimed at compromising student/instructor accounts.
* **Supply Chain & Subdomain Hijacking:** Unmonitored subdomains (such as [dev.ired.ac.uk](https://www.virustotal.com/gui/domain/dev.ired.ac.uk) or [jack123.ired.ac.uk](https://www.virustotal.com/gui/domain/jack123.ired.ac.uk)) if pointed to deallocated third-party services, could become vulnerable to Dangling CNAME / Subdomain Hijacking campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Subdomain Attack Surface Management (High Priority):**
   * Audit and decommission non-essential or obsolete subdomains, specifically [staging.ired.ac.uk](https://www.virustotal.com/gui/domain/staging.ired.ac.uk), [dev.ired.ac.uk](https://www.virustotal.com/gui/domain/dev.ired.ac.uk), [dev2.ired.ac.uk](https://www.virustotal.com/gui/domain/dev2.ired.ac.uk), [beta.ired.ac.uk](https://www.virustotal.com/gui/domain/beta.ired.ac.uk), [old.ired.ac.uk](https://www.virustotal.com/gui/domain/old.ired.ac.uk), [jack.ired.ac.uk](https://www.virustotal.com/gui/domain/jack.ired.ac.uk), and [jack123.ired.ac.uk](https://www.virustotal.com/gui/domain/jack123.ired.ac.uk).
   * Ensure strict IP whitelisting or authentication requirements on staging environments to prevent unintended public exposure.

2. **DNS & Hosting Monitoring (Medium Priority):**
   * Continuously monitor active Cloudflare IP resolutions ([104.21.88.126](https://www.virustotal.com/gui/ip-address/104.21.88.126) and [172.67.179.95](https://www.virustotal.com/gui/ip-address/172.67.179.95)) for DNS hijacking or unauthorized configuration changes.

3. **Authentication & Web Application Security (Medium Priority):**
   * Enforce Multi-Factor Authentication (MFA) on learning portals including [learn.ired.ac.uk](https://www.virustotal.com/gui/domain/learn.ired.ac.uk) and [students.ired.ac.uk](https://www.virustotal.com/gui/domain/students.ired.ac.uk).

---

### Detection Artifacts (YARA Rule)

Although no malware binaries were identified in this telemetry, the following proactive YARA rule is provided to detect potential web shell backdoors on web servers hosting PHP environments (common in academic CMS platforms):

```yara
rule Threat_Detection_Generic_PHP_Webshell {
    meta:
        description = "Proactive detection rule for generic PHP web shells on compromised web hosting endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"

    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(base64_decode(" ascii
        $system = "system($_POST[" ascii
        $passthru = "passthru(" ascii
        $shell_exec = "shell_exec(" ascii
        $proc_open = "proc_open(" ascii

    condition:
        $php_tag at 0 and 2 of ($eval, $system, $passthru, $shell_exec, $proc_open)
}
```

---

### Network Monitoring & Blocklist Candidates

*Note: The IPs and domains listed below represent the infrastructure associated with [ired.ac.uk](https://www.virustotal.com/gui/domain/ired.ac.uk). Because the current verdict is clean, these should be placed on **Watchlists / Telemetry Monitoring** rather than hard blocklists, unless strict enterprise policy mandates restricting external academic endpoints.*

#### Domain Watchlist:
* Primary Domain: [ired.ac.uk](https://www.virustotal.com/gui/domain/ired.ac.uk)
* Web Host: [www.ired.ac.uk](https://www.virustotal.com/gui/domain/www.ired.ac.uk)
* Portal Host: [learn.ired.ac.uk](https://www.virustotal.com/gui/domain/learn.ired.ac.uk)
* Student Portal: [students.ired.ac.uk](https://www.virustotal.com/gui/domain/students.ired.ac.uk)
* Cordex Subdomain: [cordex.ired.ac.uk](https://www.virustotal.com/gui/domain/cordex.ired.ac.uk)
* Staging/Dev Subdomains:
  * [staging.ired.ac.uk](https://www.virustotal.com/gui/domain/staging.ired.ac.uk)
  * [dev.ired.ac.uk](https://www.virustotal.com/gui/domain/dev.ired.ac.uk)
  * [dev2.ired.ac.uk](https://www.virustotal.com/gui/domain/dev2.ired.ac.uk)
  * [beta.ired.ac.uk](https://www.virustotal.com/gui/domain/beta.ired.ac.uk)
  * [old.ired.ac.uk](https://www.virustotal.com/gui/domain/old.ired.ac.uk)
  * [jack.ired.ac.uk](https://www.virustotal.com/gui/domain/jack.ired.ac.uk)
  * [jack123.ired.ac.uk](https://www.virustotal.com/gui/domain/jack123.ired.ac.uk)

#### IP Address Watchlist:
* Active Cloudflare CDN Nodes (2026):
  * [104.21.88.126](https://www.virustotal.com/gui/ip-address/104.21.88.126)
  * [172.67.179.95](https://www.virustotal.com/gui/ip-address/172.67.179.95)
* Historical Cloudflare Resolvers:
  * [172.67.141.117](https://www.virustotal.com/gui/ip-address/172.67.141.117)
  * [104.21.27.54](https://www.virustotal.com/gui/ip-address/104.21.27.54)
  * [104.21.55.181](https://www.virustotal.com/gui/ip-address/104.21.55.181)
  * [172.67.172.27](https://www.virustotal.com/gui/ip-address/172.67.172.27)
  * [104.24.106.202](https://www.virustotal.com/gui/ip-address/104.24.106.202)
  * [104.24.107.202](https://www.virustotal.com/gui/ip-address/104.24.107.202)
* Historical Direct Hosting Nodes (OVH SAS):
  * [145.239.4.64](https://www.virustotal.com/gui/ip-address/145.239.4.64)
  * [51.255.80.52](https://www.virustotal.com/gui/ip-address/51.255.80.52)

---

## IV. Key Threats Identified

### Malicious File Analysis
* **Critical / High Severity:** None.
* **Medium Severity:** None.
* **Low / Informational Risk:** Attack surface exposure due to legacy and staging subdomains.

No malicious executables, documents, scripts, or embedded exploits were observed in the current threat intelligence footprint for [ired.ac.uk](https://www.virustotal.com/gui/domain/ired.ac.uk).

---

## V. Undetected/Benign Observations

All endpoints, subdomains, and IP addresses associated with [ired.ac.uk](https://www.virustotal.com/gui/domain/ired.ac.uk) demonstrate legitimate operational behavior context.

### 1. Legitimate Web Endpoints
The following associated URLs were scanned by up to 83 security engines and showed zero malicious flags (0/83 or 0/79 clean verdict):
* Root Web Interfaces: [https://ired.ac.uk/](https://www.virustotal.com/gui/url/05686a4f51cedff3c74f10935e45e323f268f1aafad5e8266d484e76cfd71641) and [http://ired.ac.uk/](https://www.virustotal.com/gui/url/c80eae51692aaebdf43c3f8c270d1d5633f594bf79e41ea1b7ab2c59930e67c0)
* Regulatory / Operational Drone Codes: [https://ired.ac.uk/drone-code/](https://www.virustotal.com/gui/url/33237d9f77179d6e367cc4f8f0ebef53c859ce30b35072e6d4bbec63fb894b02)
* Training & Educational Course Offerings:
  * [https://ired.ac.uk/course/pfco-online-elearning-course/](https://www.virustotal.com/gui/url/a4f84517a99d98f2d09f1f0a1a77b563a5c56da1c21d75f03002458ba547489a)
  * [https://ired.ac.uk/course/caa-a2-cofc-certificate/](https://www.virustotal.com/gui/url/680e09ee73cbd40488ffd58f163fc11239adf909ac345084a3b60a3aea7d5547)
  * [https://ired.ac.uk/course/drone-multispectral-training/](https://www.virustotal.com/gui/url/94963dfdb7a03fd588ffe7f9bf5e69f32fa9f9f35d3b28a5254654d50dbd2b1a)
* Enhanced Learning Credits Administration Services (ELCAS) military funding portal: [https://ired.ac.uk/elcas/](https://www.virustotal.com/gui/url/efa846ac3db96cf59de762b9a089b529c6fe1314b5c74829897ef4664198e0ec)

### 2. Infrastructure Evolution & Subdomains
Analysis of historical resolutions indicates that [ired.ac.uk](https://www.virustotal.com/gui/domain/ired.ac.uk) transitioned from dedicated web hosting servers on OVH ([51.255.80.52](https://www.virustotal.com/gui/ip-address/51.255.80.52) in 2017 and [145.239.4.64](https://www.virustotal.com/gui/ip-address/145.239.4.64) in 2020) to a Cloudflare proxy topology ([104.24.106.202](https://www.virustotal.com/gui/ip-address/104.24.106.202), [104.21.55.181](https://www.virustotal.com/gui/ip-address/104.21.55.181), [172.67.141.117](https://www.virustotal.com/gui/ip-address/172.67.141.117), up through current active nodes [104.21.88.126](https://www.virustotal.com/gui/ip-address/104.21.88.126) and [172.67.179.95](https://www.virustotal.com/gui/ip-address/172.67.179.95)). This Cloudflare configuration provides active DDoS protection and TLS termination.

The subdomains identified reflect typical institutional deployment patterns:
* **Production Services:** [www.ired.ac.uk](https://www.virustotal.com/gui/domain/www.ired.ac.uk), [learn.ired.ac.uk](https://www.virustotal.com/gui/domain/learn.ired.ac.uk), [students.ired.ac.uk](https://www.virustotal.com/gui/domain/students.ired.ac.uk), and [cordex.ired.ac.uk](https://www.virustotal.com/gui/domain/cordex.ired.ac.uk).
* **Development / Test Sites:** [staging.ired.ac.uk](https://www.virustotal.com/gui/domain/staging.ired.ac.uk), [dev.ired.ac.uk](https://www.virustotal.com/gui/domain/dev.ired.ac.uk), [dev2.ired.ac.uk](https://www.virustotal.com/gui/domain/dev2.ired.ac.uk), [beta.ired.ac.uk](https://www.virustotal.com/gui/domain/beta.ired.ac.uk), [old.ired.ac.uk](https://www.virustotal.com/gui/domain/old.ired.ac.uk), [jack.ired.ac.uk](https://www.virustotal.com/gui/domain/jack.ired.ac.uk), and [jack123.ired.ac.uk](https://www.virustotal.com/gui/domain/jack123.ired.ac.uk).

**Conclusion:** The subject domain poses **no immediate threat** to enterprise operations. Security posture management should focus on basic attack surface hygiene regarding staging subdomains.

---

## Target (DOMAIN): [ired.ac.uk](https://www.virustotal.com/gui/domain/ired.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ired.ac.uk/drone-code/](https://www.virustotal.com/gui/url/33237d9f77179d6e367cc4f8f0ebef53c859ce30b35072e6d4bbec63fb894b02) *(Verdict: 0/83 malicious)*
  - [https://ired.ac.uk/course/pfco-online-elearning-course/](https://www.virustotal.com/gui/url/a4f84517a99d98f2d09f1f0a1a77b563a5c56da1c21d75f03002458ba547489a) *(Verdict: 0/79 malicious)*
  - [https://ired.ac.uk/elcas/](https://www.virustotal.com/gui/url/efa846ac3db96cf59de762b9a089b529c6fe1314b5c74829897ef4664198e0ec) *(Verdict: 0/79 malicious)*
  - [https://ired.ac.uk/course/caa-a2-cofc-certificate/](https://www.virustotal.com/gui/url/680e09ee73cbd40488ffd58f163fc11239adf909ac345084a3b60a3aea7d5547) *(Verdict: 0/79 malicious)*
  - [https://ired.ac.uk/course/drone-multispectral-training/](https://www.virustotal.com/gui/url/94963dfdb7a03fd588ffe7f9bf5e69f32fa9f9f35d3b28a5254654d50dbd2b1a) *(Verdict: 0/79 malicious)*
  - [http://ired.ac.uk/](https://www.virustotal.com/gui/url/c80eae51692aaebdf43c3f8c270d1d5633f594bf79e41ea1b7ab2c59930e67c0) *(Verdict: 0/72 malicious)*
  - [https://ired.ac.uk/](https://www.virustotal.com/gui/url/05686a4f51cedff3c74f10935e45e323f268f1aafad5e8266d484e76cfd71641) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.88.126](https://www.virustotal.com/gui/ip-address/104.21.88.126) *(Date: 2026-04-09)*
  - [172.67.179.95](https://www.virustotal.com/gui/ip-address/172.67.179.95) *(Date: 2026-04-09)*
  - [172.67.141.117](https://www.virustotal.com/gui/ip-address/172.67.141.117) *(Date: 2024-11-14)*
  - [104.21.27.54](https://www.virustotal.com/gui/ip-address/104.21.27.54) *(Date: 2024-11-14)*
  - [104.21.55.181](https://www.virustotal.com/gui/ip-address/104.21.55.181) *(Date: 2021-11-21)*
  - [145.239.4.64](https://www.virustotal.com/gui/ip-address/145.239.4.64) *(Date: 2020-09-27)*
  - [172.67.172.27](https://www.virustotal.com/gui/ip-address/172.67.172.27) *(Date: 2020-05-30)*
  - [104.24.106.202](https://www.virustotal.com/gui/ip-address/104.24.106.202) *(Date: 2019-12-07)*
  - [104.24.107.202](https://www.virustotal.com/gui/ip-address/104.24.107.202) *(Date: 2019-12-07)*
  - [51.255.80.52](https://www.virustotal.com/gui/ip-address/51.255.80.52) *(Date: 2017-06-29)*
- **Subdomains**:
  - [cordex.ired.ac.uk](https://www.virustotal.com/gui/domain/cordex.ired.ac.uk)
  - [staging.ired.ac.uk](https://www.virustotal.com/gui/domain/staging.ired.ac.uk)
  - [dev2.ired.ac.uk](https://www.virustotal.com/gui/domain/dev2.ired.ac.uk)
  - [jack.ired.ac.uk](https://www.virustotal.com/gui/domain/jack.ired.ac.uk)
  - [old.ired.ac.uk](https://www.virustotal.com/gui/domain/old.ired.ac.uk)
  - [dev.ired.ac.uk](https://www.virustotal.com/gui/domain/dev.ired.ac.uk)
  - [jack123.ired.ac.uk](https://www.virustotal.com/gui/domain/jack123.ired.ac.uk)
  - [www.ired.ac.uk](https://www.virustotal.com/gui/domain/www.ired.ac.uk)
  - [beta.ired.ac.uk](https://www.virustotal.com/gui/domain/beta.ired.ac.uk)
  - [learn.ired.ac.uk](https://www.virustotal.com/gui/domain/learn.ired.ac.uk)
  - [students.ired.ac.uk](https://www.virustotal.com/gui/domain/students.ired.ac.uk)
---