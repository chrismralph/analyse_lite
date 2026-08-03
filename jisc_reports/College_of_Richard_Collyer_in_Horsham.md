# GTI Analysis Report
Generated on: 2026-07-31 13:00:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis of [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk)

**Date of Analysis:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Entity:** [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted for the target domain [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk). As of the assessment date, 0 out of 91 security vendors have flagged the apex domain as malicious, yielding an overall assessment verdict of **UNDETECTED** with a threat severity rating of **NONE** for the core domain itself.

However, granular technical telemetry reveals indirect risk exposure. A highly malicious binary file, [C:\Users\user\AppData\Roaming\cejfabd (d36b6f0b859b...)](https://www.virustotal.com/gui/file/d36b6f0b859b7a0491f3f2a994ef23e9975979a8c95ea46ca97d2daf8004cca2), detected by 62 out of 76 security engines, has been observed initiating network communications with the target infrastructure. Furthermore, the domain maintains several publicly accessible subdomains—including remote access portals ([vpn.collyers.ac.uk](https://www.virustotal.com/gui/domain/vpn.collyers.ac.uk), [remote.collyers.ac.uk](https://www.virustotal.com/gui/domain/remote.collyers.ac.uk)) and identity endpoints ([idp.collyers.ac.uk](https://www.virustotal.com/gui/domain/idp.collyers.ac.uk))—alongside multiple staging/test environments.

While the primary infrastructure of [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk) shows no signs of hosting malware directly, the activity of communicating infected endpoints poses operational risks, including credential theft, lateral movement via remote access subdomains, and network abuse.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
At the present time, no explicit Threat Actor group (e.g., APT or Advanced Persistent Threat groups) or named cybercrime entity in the dataset has been deterministically attributed to the infrastructure associated with [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk). 

### Campaign Analysis & TTPs
Despite the lack of direct group attribution, the technical artifacts highlight specific Tactics, Techniques, and Procedures (TTPs):
* **Execution & Persistence via Hidden Paths:** The malicious file [C:\Users\user\AppData\Roaming\cejfabd (d36b6f0b859b...)](https://www.virustotal.com/gui/file/d36b6f0b859b7a0491f3f2a994ef23e9975979a8c95ea46ca97d2daf8004cca2) executes from the `%AppData%\Roaming\` user profile directory using a randomly generated or pseudo-obfuscated directory name (`cejfabd`). This aligns with **MITRE ATT&CK T1036 (Masquerading)** and **T1547 (Boot or Logon Autostart Execution)**, common in commodity Trojan and info-stealer campaigns.
* **Infrastructure Leveraging / Domain Probing:** The malware's communication with [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk) indicates either:
  1. An infected endpoint originating from within the institution's network reaching out to internal resources or resolving host connectivity.
  2. Threat actors leveraging educational domains for connectivity checks (e.g., checking for active internet access by pinging reputable domains) to evade firewall blocklists.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Hunting & Isolation (Immediate - Priority 1):**
   * Conduct enterprise-wide Threat Hunting across all endpoints for the execution path `%AppData%\Roaming\cejfabd` or the file hash associated with [C:\Users\user\AppData\Roaming\cejfabd (d36b6f0b859b...)](https://www.virustotal.com/gui/file/d36b6f0b859b7a0491f3f2a994ef23e9975979a8c95ea46ca97d2daf8004cca2).
   * Immediately isolate any host executing this binary and initiate full incident response remediation.

2. **Perimeter Hardening & Remote Endpoint Security (Priority 2):**
   * Enforce Multi-Factor Authentication (MFA) and strict access control policies on identity and gateway subdomains, specifically [idp.collyers.ac.uk](https://www.virustotal.com/gui/domain/idp.collyers.ac.uk), [vpn.collyers.ac.uk](https://www.virustotal.com/gui/domain/vpn.collyers.ac.uk), and [remote.collyers.ac.uk](https://www.virustotal.com/gui/domain/remote.collyers.ac.uk).

3. **Attack Surface Management & Test Environment Scrutiny (Priority 3):**
   * Audit exposed test subdomains ([testmyjob.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmyjob.collyers.ac.uk), [testmystudent.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmystudent.collyers.ac.uk), [testmyapplication.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmyapplication.collyers.ac.uk), and [testmyprogress.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmyprogress.collyers.ac.uk)). Ensure these development environments do not expose sensitive internal data or administrative credentials to the public internet.

---

### Detection Artifacts: Draft YARA Rule

The following draft YARA rule is designed to detect instances of the identified malicious payload operating within local file systems or memory:

```yara
rule Malicious_File_Communicating_Collyers {
    meta:
        description = "Detects malicious binary file communicating with or executing within paths linked to collyers.ac.uk intelligence"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Critical"
        file_hash = "d36b6f0b859b7a0491f3f2a994ef23e9975979a8c95ea46ca97d2daf8004cca2"
    strings:
        $mz = { 4D 5A }
        $path_fragment = "AppData\\Roaming\\cejfabd" ascii wide
        $sec_string1 = "cejfabd" ascii wide
    condition:
        $mz at 0 and ($path_fragment or $sec_string1)
}
```

---

### Network & Indicator Blocklist Candidates

#### Malicious File Indicators (IOCs)
* **File Sample:** [C:\Users\user\AppData\Roaming\cejfabd (d36b6f0b859b...)](https://www.virustotal.com/gui/file/d36b6f0b859b7a0491f3f2a994ef23e9975979a8c95ea46ca97d2daf8004cca2)
* **SHA-256 Hash:** `d36b6f0b859b7a0491f3f2a994ef23e9975979a8c95ea46ca97d2daf8004cca2`

#### Historical IP Resolutions for Monitoring/Auditing
The following IP addresses have historically resolved for [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk). Security Operations Center (SOC) teams should cross-reference network logs targeting these addresses for anomalous traffic during corresponding operational windows:
* [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) (Resolution Date: 2020-06-16)
* [146.66.115.124](https://www.virustotal.com/gui/ip-address/146.66.115.124) (Resolution Date: 2019-11-22)
* [185.35.248.218](https://www.virustotal.com/gui/ip-address/185.35.248.218) (Resolution Date: 2019-11-04)
* [185.35.248.192](https://www.virustotal.com/gui/ip-address/185.35.248.192) (Resolution Date: 2015-08-07)
* [188.65.35.170](https://www.virustotal.com/gui/ip-address/188.65.35.170) (Resolution Date: 2015-03-25)

---

## IV. Key Threats Identified

### Critical Severity Threats

#### Malicious Communicating Binary
* **Sample:** [C:\Users\user\AppData\Roaming\cejfabd (d36b6f0b859b...)](https://www.virustotal.com/gui/file/d36b6f0b859b7a0491f3f2a994ef23e9975979a8c95ea46ca97d2daf8004cca2)
* **Detection Score:** 62/76 Security Vendors Flagged as Malicious
* **Severity Category:** CRITICAL
* **Analysis:** This binary represents a severe threat. It executes out of a non-standard execution path within the `%AppData%` directory (`C:\Users\user\AppData\Roaming\cejfabd`). The high vendor detection rate confirms high-confidence malicious capability, typically indicative of keyloggers, information stealers, or generic Trojan droppers. The file has been recorded actively establishing outbound network requests to [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk). Presence of this hash on any host signifies total compromise of that endpoint.

---

## V. Undetected/Benign Observations

### Domain & URL Infrastructure
The apex domain [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk) and its queried associated URLs show clean security vendor ratings across all evaluations:

* [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk) (0/91 malicious - UNDETECTED)
* [http://www.collyers.ac.uk/](https://www.virustotal.com/gui/url/e754c111f0f9e766fa2cd35482ad1e689963773ceff921b16068252a37298e3d) (0/92 malicious)
* [https://www.collyers.ac.uk/](https://www.virustotal.com/gui/url/9e0dce7699f16d737c13796dc1e2dd5e107f1ed57d8d266c5fcf64d3e807f702) (0/92 malicious)
* [http://myjob.collyers.ac.uk/](https://www.virustotal.com/gui/url/53ca1ccce120a1009410ffd378cf9a89d8b63cc3b3c5766a26d9296ff12d1ad2) (0/91 malicious)
* [http://eapplication.collyers.ac.uk/](https://www.virustotal.com/gui/url/60605257f229a8e3f2784e454f52cdccfe4bbbeacabce8642f714c737b1ef8b4) (0/91 malicious)
* [https://collyers.ac.uk/](https://www.virustotal.com/gui/url/1038d93813e546168c3d4d994e7459f048851d7d6a5541f049630c3c0b9b4e33) (0/95 malicious)
* [http://collyers.ac.uk/collyers-college-prospectus/files/assets/basic-html/](https://www.virustotal.com/gui/url/c7ca019ee5d32889ca02ca5cac32701320d5dbe415b4db7cf6c0b3aae38f185d) (0/91 malicious)
* [http://collyers.ac.uk/](https://www.virustotal.com/gui/url/eb433a1b5eb58327480fa0e17009bda2e6a7b595970b28941e08574f35869502) (0/90 malicious)
* [http://collyers.ac.uk/?trk=public_post_main-feed-card-text](https://www.virustotal.com/gui/url/d9615e54fe8e5c7326bb52738da5fbb45fcd96d919d3cbd4eaf489b241c000bf) (0/89 malicious)

### Subdomain Architecture & Exposure
The mapped subdomains align with standard operational functions of an educational institution:
* **Identity & Remote Access:** [idp.collyers.ac.uk](https://www.virustotal.com/gui/domain/idp.collyers.ac.uk), [vpn.collyers.ac.uk](https://www.virustotal.com/gui/domain/vpn.collyers.ac.uk), [remote.collyers.ac.uk](https://www.virustotal.com/gui/domain/remote.collyers.ac.uk).
* **Communication & Management:** [lyncdiscover.collyers.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.collyers.ac.uk), [sip.collyers.ac.uk](https://www.virustotal.com/gui/domain/sip.collyers.ac.uk), [enterpriseenrollment.collyers.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.collyers.ac.uk), [reports.collyers.ac.uk](https://www.virustotal.com/gui/domain/reports.collyers.ac.uk).
* **Administrative Services:** [myjob.collyers.ac.uk](https://www.virustotal.com/gui/domain/myjob.collyers.ac.uk), [mysurvey.collyers.ac.uk](https://www.virustotal.com/gui/domain/mysurvey.collyers.ac.uk), [mypimport.collyers.ac.uk](https://www.virustotal.com/gui/domain/mypimport.collyers.ac.uk).
* **Staging / Testing Subdomains:** [testmyjob.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmyjob.collyers.ac.uk), [testmystudent.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmystudent.collyers.ac.uk), [testmyapplication.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmyapplication.collyers.ac.uk), [testmyprogress.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmyprogress.collyers.ac.uk).

**Analyst Assessment:** While these URLs and subdomains show no malicious detections, public-facing administrative portals and staging environments represent an expanded attack surface. Development and test subdomains often lack the strict monitoring applied to production systems and should be restricted to internal network ranges or secured behind strong authentication solutions.

---

## Target (DOMAIN): [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.collyers.ac.uk/](https://www.virustotal.com/gui/url/e754c111f0f9e766fa2cd35482ad1e689963773ceff921b16068252a37298e3d) *(Verdict: 0/92 malicious)*
  - [https://www.collyers.ac.uk/](https://www.virustotal.com/gui/url/9e0dce7699f16d737c13796dc1e2dd5e107f1ed57d8d266c5fcf64d3e807f702) *(Verdict: 0/92 malicious)*
  - [http://myjob.collyers.ac.uk/](https://www.virustotal.com/gui/url/53ca1ccce120a1009410ffd378cf9a89d8b63cc3b3c5766a26d9296ff12d1ad2) *(Verdict: 0/91 malicious)*
  - [http://eapplication.collyers.ac.uk/](https://www.virustotal.com/gui/url/60605257f229a8e3f2784e454f52cdccfe4bbbeacabce8642f714c737b1ef8b4) *(Verdict: 0/91 malicious)*
  - [https://collyers.ac.uk/](https://www.virustotal.com/gui/url/1038d93813e546168c3d4d994e7459f048851d7d6a5541f049630c3c0b9b4e33) *(Verdict: 0/95 malicious)*
  - [http://collyers.ac.uk/collyers-college-prospectus/files/assets/basic-html/](https://www.virustotal.com/gui/url/c7ca019ee5d32889ca02ca5cac32701320d5dbe415b4db7cf6c0b3aae38f185d) *(Verdict: 0/91 malicious)*
  - [http://collyers.ac.uk/](https://www.virustotal.com/gui/url/eb433a1b5eb58327480fa0e17009bda2e6a7b595970b28941e08574f35869502) *(Verdict: 0/90 malicious)*
  - [http://collyers.ac.uk/?trk=public_post_main-feed-card-text](https://www.virustotal.com/gui/url/d9615e54fe8e5c7326bb52738da5fbb45fcd96d919d3cbd4eaf489b241c000bf) *(Verdict: 0/89 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\user\AppData\Roaming\cejfabd (d36b6f0b859b...)](https://www.virustotal.com/gui/file/d36b6f0b859b7a0491f3f2a994ef23e9975979a8c95ea46ca97d2daf8004cca2) *(Verdict: 62/76 malicious)*
- **IP / Domain Resolutions**:
  - [185.53.56.90](https://www.virustotal.com/gui/ip-address/185.53.56.90) *(Date: 2020-06-16)*
  - [146.66.115.124](https://www.virustotal.com/gui/ip-address/146.66.115.124) *(Date: 2019-11-22)*
  - [185.35.248.218](https://www.virustotal.com/gui/ip-address/185.35.248.218) *(Date: 2019-11-04)*
  - [185.35.248.192](https://www.virustotal.com/gui/ip-address/185.35.248.192) *(Date: 2015-08-07)*
  - [188.65.35.170](https://www.virustotal.com/gui/ip-address/188.65.35.170) *(Date: 2015-03-25)*
- **Subdomains**:
  - [idp.collyers.ac.uk](https://www.virustotal.com/gui/domain/idp.collyers.ac.uk)
  - [collyers.ac.uk](https://www.virustotal.com/gui/domain/collyers.ac.uk)
  - [myjob.collyers.ac.uk](https://www.virustotal.com/gui/domain/myjob.collyers.ac.uk)
  - [testmyjob.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmyjob.collyers.ac.uk)
  - [lyncdiscover.collyers.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.collyers.ac.uk)
  - [sip.collyers.ac.uk](https://www.virustotal.com/gui/domain/sip.collyers.ac.uk)
  - [remote.collyers.ac.uk](https://www.virustotal.com/gui/domain/remote.collyers.ac.uk)
  - [reports.collyers.ac.uk](https://www.virustotal.com/gui/domain/reports.collyers.ac.uk)
  - [vpn.collyers.ac.uk](https://www.virustotal.com/gui/domain/vpn.collyers.ac.uk)
  - [enterpriseenrollment.collyers.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.collyers.ac.uk)
  - [mysurvey.collyers.ac.uk](https://www.virustotal.com/gui/domain/mysurvey.collyers.ac.uk)
  - [mypimport.collyers.ac.uk](https://www.virustotal.com/gui/domain/mypimport.collyers.ac.uk)
  - [testmystudent.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmystudent.collyers.ac.uk)
  - [testmyapplication.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmyapplication.collyers.ac.uk)
  - [testmyprogress.collyers.ac.uk](https://www.virustotal.com/gui/domain/testmyprogress.collyers.ac.uk)
---