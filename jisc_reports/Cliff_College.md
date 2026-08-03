# GTI Analysis Report
Generated on: 2026-07-31 12:58:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target Evaluation**: [cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/cliffcollege.ac.uk)  
**Report Date**: July 31, 2026  
**Assessment Verdict**: UNDETECTED (0/91 Security Vendors Flagged)  
**Overall Threat Severity**: NONE  

---

### I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain [cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/cliffcollege.ac.uk) using aggregated Global Threat Intelligence (GTI) and VirusTotal dataset feeds. 

The evaluation reveals an overall **UNDETECTED** security posture with a severity rating of **NONE**. Out of 91 independent security vendors and endpoint detection engines, zero vendors identified malicious activity, malicious hosting, or active command-and-control (C2) operations associated with the primary domain. 

The analyzed footprint comprises 15 subdomains, 11 communicated URLs, and 4 historical IP address resolutions spanning multi-cloud and UK regional infrastructure. Key subdomains represent typical higher-education functions, including virtual learning environments, remote access gateways, and Microsoft enterprise services. While no active threats or compromised assets were observed, exposed administrative and access endpoints require ongoing monitoring to prevent opportunistic credential harvesting and targeted attacks.

---

### II. Threat Actors and Campaigns

Based on the aggregated intelligence dataset, **no specific Threat Actors or active Threat Campaigns** are linked to [cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/cliffcollege.ac.uk). 

* **Adversary Attribution**: No indicators of compromise (IOCs) tie this domain or its subdomains to known Advanced Persistent Threat (APT) groups or cybercrime syndicates.
* **Campaign Analysis**: Telemetry indicates no association with active malware distribution, phishing campaigns, or ransomware staging infrastructure.
* **Contextual Threat Landscape**: Although no specific threat campaign was observed in the data, educational institutions maintaining publicly exposed webmail and remote access services—such as [webmail.cliffcollege.ac.uk](https://www.virustotal.com/gui/url/a7eaf284fb8a2a4ddf848948439b239d7b7731064cbfc8f137ba4c1fa05f7614), [remote.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/remote.cliffcollege.ac.uk), and [remote2.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/remote2.cliffcollege.ac.uk)—frequently serve as targets for initial access brokers seeking student and staff credentials via social engineering.

---

### III. Actionable Summary

#### Prioritized Remediation & Defense Recommendations

1. **Authentication Endpoint Security**: Secure exposed access portals such as [webmail.cliffcollege.ac.uk](https://www.virustotal.com/gui/url/a7eaf284fb8a2a4ddf848948439b239d7b7731064cbfc8f137ba4c1fa05f7614), [remote.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/remote.cliffcollege.ac.uk), and [remote2.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/remote2.cliffcollege.ac.uk) by enforcing strict Multi-Factor Authentication (MFA) and Conditional Access policies.
2. **Exposed Service Audit**: Audit legacy services such as [ftp.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.cliffcollege.ac.uk) and SIP endpoints [sip.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.cliffcollege.ac.uk) to ensure unencrypted protocols are disabled and access is restricted.
3. **Subdomain Hygiene & DNS Monitoring**: Monitor non-standard subdomains like [new.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/new.cliffcollege.ac.uk) and [domain.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/domain.cliffcollege.ac.uk) for unintended public exposure or configuration drift.

#### Draft Threat Hunting YARA Rule

Although no malicious files were identified in this dataset, the following YARA rule can be deployed in enterprise detection tools (e.g., SIEM, EDR, email gateway sandboxes) to detect credential phishing kits or spoofed artifacts attempting to impersonate the target domain infrastructure:

```yara
rule ThreatHunting_CliffCollege_Impersonation {
    meta:
        description = "Detects phishing templates, spoofed portals, or artifacts referencing target infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"

    strings:
        $domain = "cliffcollege.ac.uk" ascii wide nocase
        $sub1 = "vle.cliffcollege.ac.uk" ascii wide nocase
        $sub2 = "webmail.cliffcollege.ac.uk" ascii wide nocase
        $sub3 = "remote.cliffcollege.ac.uk" ascii wide nocase

    condition:
        any of ($domain, $sub1, $sub2, $sub3)
}
```

#### Network Blocklist & Telemetry Candidates

Because all resolutions currently display clean vendor reputations, these addresses are **not recommended for active blocking** (to avoid impacting legitimate connectivity), but should be cataloged for historical passive DNS and SIEM logging:

* **Historical IP Resolutions**:
  * [52.18.136.112](https://www.virustotal.com/gui/ip-address/52.18.136.112) (AWS - Last Seen: 2022-04-27)
  * [82.196.235.119](https://www.virustotal.com/gui/ip-address/82.196.235.119) (Last Seen: 2020-04-22)
  * [198.20.112.19](https://www.virustotal.com/gui/ip-address/198.20.112.19) (Last Seen: 2019-11-15)
  * [77.73.3.116](https://www.virustotal.com/gui/ip-address/77.73.3.116) (Last Seen: 2014-07-24)

---

### IV. Key Threats Identified

A rigorous analysis of all submitted URLs, hostnames, and files associated with [cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/cliffcollege.ac.uk) yielded no threat items across all severity tiers.

* **Critical Severity**: 0 Threats Identified.
* **High Severity**: 0 Threats Identified.
* **Medium Severity**: 0 Threats Identified.
* **Low Severity**: 0 Threats Identified.

No malicious payloads, web shells, malware droppers, or C2 configuration files were identified in connection with this environment.

---

### V. Undetected/Benign Observations

All communications, URLs, and subdomains analyzed in this report were verified as clean or undetected across vendor security engines.

#### 🌐 Evaluated URLs & Web Infrastructure

The following associated web resources were evaluated and confirmed benign across security engines:

* **Primary Domain**: [cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/cliffcollege.ac.uk) *(Verdict: 0/91 malicious)*
* **Apex Web Endpoints**:
  * [https://cliffcollege.ac.uk/](https://www.virustotal.com/gui/url/d32c3926e8a62c0dc3ec214a8f4f6e27d5225a8f43fa70290ed4dc2a278f5033) *(Verdict: 0/93 malicious)*
  * [http://cliffcollege.ac.uk/](https://www.virustotal.com/gui/url/c142f93cfad08e14d58bc6afb953c97aff0ffd608ba4397f164f54b8f213241c) *(Verdict: 0/93 malicious)*
  * [https://www.cliffcollege.ac.uk/](https://www.virustotal.com/gui/url/102cf2adee9f87ac2457635254679dfd44e2e0b35d1e0de9ef51cb87b24fc93a) *(Verdict: 0/97 malicious)*
* **Webmail Portal**: [https://webmail.cliffcollege.ac.uk/](https://www.virustotal.com/gui/url/a7eaf284fb8a2a4ddf848948439b239d7b7731064cbfc8f137ba4c1fa05f7614) *(Verdict: 0/97 malicious)*
* **Educational Pages & Events**:
  * [https://cliffcollege.ac.uk/study/courses/](https://www.virustotal.com/gui/url/a4a66e2e6e186c0bad76c8c51f12b18fa09cb9f06868546a885e4957b3183da6) *(Verdict: 0/93 malicious)*
  * [https://cliffcollege.ac.uk/cliff-festival](https://www.virustotal.com/gui/url/6b3d08533017b5807dcb399de5ea06b64c6c0716de6e11b32c5910280f4ef958) *(Verdict: 0/93 malicious)*
  * [https://cliffcollege.ac.uk/news-events/bgc-seminar-nov21](https://www.virustotal.com/gui/url/8215723514a4f86406dda03dd9f4f5f46220b018fac3d56a254d0418ba4ddee6) *(Verdict: 0/89 malicious)*
  * [https://cliffcollege.ac.uk/people/ashley-cooper](https://www.virustotal.com/gui/url/7816ec4f771393a96a98eda4f561de6f8a1d55a7d20e8e57cf4f0707657bfae2) *(Verdict: 0/89 malicious)*
  * [https://cliffcollege.ac.uk/courses/undergraduate/ba-theology-and-ministry](https://www.virustotal.com/gui/url/9b41d61afb835e904e27c4432daa82f4b914b94a62244a2f80f373c1e0c93a9d) *(Verdict: 0/85 malicious)*
  * [https://cliffcollege.ac.uk/courses/short-course-mid-week](https://www.virustotal.com/gui/url/482290ca8911e2e1b95db3c2c2cc6720f73d197f071bc4f4cf98325f11ab1693) *(Verdict: 0/80 malicious)*
* **Referenced Hash URL Object**: [0ed04d1bc4f1df5ba4abc8264801ebaf446a2216f2d4bd00aebb530b29c7c2c7](https://www.virustotal.com/gui/url/0ed04d1bc4f1df5ba4abc8264801ebaf446a2216f2d4bd00aebb530b29c7c2c7) *(Verdict: Undetected)*

#### 🏗️ Subdomain Map & Functional Purpose Analysis

The organizational subdomains demonstrate standard administrative, learning, and enterprise operational roles:

* **Enterprise & Authentication Infrastructure**:
  * [autodiscover.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cliffcollege.ac.uk) & [msoid.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/msoid.cliffcollege.ac.uk) (Microsoft 365 / Exchange autodiscovery and identity federation)
  * [enterpriseenrollment.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cliffcollege.ac.uk) & [enterpriseregistration.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.cliffcollege.ac.uk) (Mobile Device Management / Intune device enrollment)
  * [lyncdiscover.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.cliffcollege.ac.uk) & [sip.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.cliffcollege.ac.uk) (Skype for Business / VoIP signaling endpoints)
* **Remote Management & File Transfer**:
  * [remote.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/remote.cliffcollege.ac.uk) & [remote2.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/remote2.cliffcollege.ac.uk) (Remote access portals / VPN gateways)
  * [ftp.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.cliffcollege.ac.uk) (File Transfer Protocol service endpoint)
* **Learning & Domain Operations**:
  * [vle.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/vle.cliffcollege.ac.uk) (Virtual Learning Environment portal)
  * [ns1.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.cliffcollege.ac.uk) & [ns2.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/ns2.cliffcollege.ac.uk) (Authoritative Domain Name Servers)
  * [new.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/new.cliffcollege.ac.uk) & [domain.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/domain.cliffcollege.ac.uk) (Staging and internal routing subdomains)

---

## Target (DOMAIN): [cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/cliffcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cliffcollege.ac.uk/](https://www.virustotal.com/gui/url/d32c3926e8a62c0dc3ec214a8f4f6e27d5225a8f43fa70290ed4dc2a278f5033) *(Verdict: 0/93 malicious)*
  - [http://cliffcollege.ac.uk/](https://www.virustotal.com/gui/url/c142f93cfad08e14d58bc6afb953c97aff0ffd608ba4397f164f54b8f213241c) *(Verdict: 0/93 malicious)*
  - [https://webmail.cliffcollege.ac.uk/](https://www.virustotal.com/gui/url/a7eaf284fb8a2a4ddf848948439b239d7b7731064cbfc8f137ba4c1fa05f7614) *(Verdict: 0/97 malicious)*
  - [https://www.cliffcollege.ac.uk/](https://www.virustotal.com/gui/url/102cf2adee9f87ac2457635254679dfd44e2e0b35d1e0de9ef51cb87b24fc93a) *(Verdict: 0/97 malicious)*
  - [https://cliffcollege.ac.uk/study/courses/](https://www.virustotal.com/gui/url/a4a66e2e6e186c0bad76c8c51f12b18fa09cb9f06868546a885e4957b3183da6) *(Verdict: 0/93 malicious)*
  - [0ed04d1bc4f1df5ba4abc8264801ebaf446a2216f2d4bd00aebb530b29c7c2c7](https://www.virustotal.com/gui/url/0ed04d1bc4f1df5ba4abc8264801ebaf446a2216f2d4bd00aebb530b29c7c2c7) *(Verdict: Undetected)*
  - [https://cliffcollege.ac.uk/cliff-festival](https://www.virustotal.com/gui/url/6b3d08533017b5807dcb399de5ea06b64c6c0716de6e11b32c5910280f4ef958) *(Verdict: 0/93 malicious)*
  - [https://cliffcollege.ac.uk/news-events/bgc-seminar-nov21](https://www.virustotal.com/gui/url/8215723514a4f86406dda03dd9f4f5f46220b018fac3d56a254d0418ba4ddee6) *(Verdict: 0/89 malicious)*
  - [https://cliffcollege.ac.uk/people/ashley-cooper](https://www.virustotal.com/gui/url/7816ec4f771393a96a98eda4f561de6f8a1d55a7d20e8e57cf4f0707657bfae2) *(Verdict: 0/89 malicious)*
  - [https://cliffcollege.ac.uk/courses/undergraduate/ba-theology-and-ministry](https://www.virustotal.com/gui/url/9b41d61afb835e904e27c4432daa82f4b914b94a62244a2f80f373c1e0c93a9d) *(Verdict: 0/85 malicious)*
  - [https://cliffcollege.ac.uk/courses/short-course-mid-week](https://www.virustotal.com/gui/url/482290ca8911e2e1b95db3c2c2cc6720f73d197f071bc4f4cf98325f11ab1693) *(Verdict: 0/80 malicious)*
- **IP / Domain Resolutions**:
  - [52.18.136.112](https://www.virustotal.com/gui/ip-address/52.18.136.112) *(Date: 2022-04-27)*
  - [82.196.235.119](https://www.virustotal.com/gui/ip-address/82.196.235.119) *(Date: 2020-04-22)*
  - [198.20.112.19](https://www.virustotal.com/gui/ip-address/198.20.112.19) *(Date: 2019-11-15)*
  - [77.73.3.116](https://www.virustotal.com/gui/ip-address/77.73.3.116) *(Date: 2014-07-24)*
- **Subdomains**:
  - [cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/cliffcollege.ac.uk)
  - [msoid.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/msoid.cliffcollege.ac.uk)
  - [domain.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/domain.cliffcollege.ac.uk)
  - [new.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/new.cliffcollege.ac.uk)
  - [lyncdiscover.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.cliffcollege.ac.uk)
  - [ns2.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/ns2.cliffcollege.ac.uk)
  - [autodiscover.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cliffcollege.ac.uk)
  - [enterpriseenrollment.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cliffcollege.ac.uk)
  - [ftp.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.cliffcollege.ac.uk)
  - [enterpriseregistration.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.cliffcollege.ac.uk)
  - [sip.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.cliffcollege.ac.uk)
  - [ns1.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.cliffcollege.ac.uk)
  - [remote2.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/remote2.cliffcollege.ac.uk)
  - [remote.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/remote.cliffcollege.ac.uk)
  - [vle.cliffcollege.ac.uk](https://www.virustotal.com/gui/domain/vle.cliffcollege.ac.uk)
---