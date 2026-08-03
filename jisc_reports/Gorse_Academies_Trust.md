# GTI Analysis Report
Generated on: 2026-07-31 13:07:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This Executive Risk Report presents a comprehensive Cyber Threat Intelligence (CTI) assessment of the domain infrastructure associated with the educational institution Leeds Mathematics School, specifically examining the primary domain [leedsmathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/leedsmathematicsschool.ac.uk) and its abbreviated domain [lmas.ac.uk](https://www.virustotal.com/gui/domain/lmas.ac.uk). 

Based on multi-engine telemetry from VirusTotal and Google Threat Intelligence (GTI), both evaluated target domains currently maintain a **Clean / Undetected** status with a **NONE** severity rating (0/91 security vendors flagging suspicious or malicious behavior). The underlying web presence is hosted behind standard Content Delivery Network (CDN) and cloud infrastructure, primarily Cloudflare and Google Cloud Platform (GCP).

### Key Findings Summary:
* **Target Security Posture**: Uncompromised. No security engines detected active malware, phishing, or malicious hosting across evaluated domains, subdomains, or associated URLs.
* **Infrastructure Footprint**: The infrastructure relies heavily on Cloudflare reverse proxies (e.g., [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1), [172.67.192.178](https://www.virustotal.com/gui/ip-address/172.67.192.178)) and historic Google Cloud endpoints ([35.214.100.19](https://www.virustotal.com/gui/ip-address/35.214.100.19)).
* **Threat Activity**: Zero active threat campaigns, known threat actors, or malicious payload distributions were tied directly to these targets in the dataset.

---

## II. Threat Actors and Campaigns

A deep-dive analysis of the provided threat intelligence reveals **no evidence of Threat Actor activity or coordinated threat campaigns** referencing [leedsmathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/leedsmathematicsschool.ac.uk) or [lmas.ac.uk](https://www.virustotal.com/gui/domain/lmas.ac.uk). 

### Analysis Breakdown:
1. **Attribution & Adversary Tracking**: No Advanced Persistent Threat (APT) groups, cybercrime syndicates, or opportunistic threat actors have been mapped to the IP infrastructure or domain endpoints.
2. **Campaign Correlation**: The associated infrastructure exhibits standard web hosting behaviors characteristic of legitimate academic institutions. The historical IP resolutions (e.g., Cloudflare nodes like [162.159.140.104](https://www.virustotal.com/gui/ip-address/162.159.140.104) and [172.66.0.158](https://www.virustotal.com/gui/ip-address/172.66.0.158)) reflect standard web traffic proxying rather than adversary C2 (Command and Control) infrastructure or bulletproof hosting networks.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce HTTPS Encryption across all Endpoints**: Ensure HTTP endpoints like [http://www.lmas.ac.uk/](https://www.virustotal.com/gui/url/eac859471f59dec58ccca2d450f81a0a617c9be5969b3fd882c03510570c87c1) and [http://lmas.ac.uk/](https://www.virustotal.com/gui/url/badf82d6419d577bb5f9ce51ff078635b26d0dde020c3d1985862339490c0058) immediately force HSTS (HTTP Strict Transport Security) to prevent potential adversary-in-the-middle (AiTM) or downgrade attacks.
2. **Subdomain Hijacking & Monitoring**: Maintain strict DNS management for administrative subdomains such as [apply.lmas.ac.uk](https://www.virustotal.com/gui/domain/apply.lmas.ac.uk) and [www.leedsmathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/www.leedsmathematicsschool.ac.uk) to prevent dangling DNS records or unauthorized cloud resource takeovers.
3. **Brand Protection & Typosquatting Sentinel**: Monitor newly registered domains targeting the brand names ("Leeds Mathematics School" / "LMAS") to preemptively block potential phishing campaigns mimicking legitimate resources like [https://lmas.ac.uk/courses/](https://www.virustotal.com/gui/url/ddc2816a4f3075fa7c3d9a43ffd98c996e8886337e627a070ed76882658ee712).

### Draft YARA Rules
Because no malicious payloads were identified in this dataset, the following proactive YARA rule is designed for threat-hunting engines to detect external HTML page impersonation or spoofing attempts targeting the school's assets:

```yara
rule Proactive_Educational_Portal_Spoofing_Hunting {
    meta:
        description = "Detects potential external web pages or files spoofing Leeds Mathematics School infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $brand1 = "Leeds Mathematics School" nocase
        $domain1 = "leedsmathematicsschool.ac.uk" nocase
        $domain2 = "lmas.ac.uk" nocase
        $subdomain1 = "apply.lmas.ac.uk" nocase
    condition:
        uint32(0) == 0x6d74683c or uint32(0) == 0x213f3c3c // '<htm' or '<<?!' HTML header tags
        and any of ($brand1, $domain1, $domain2, $subdomain1)
}
```

### Network Blocklist Candidates
* **Blocklist Recommendation**: **None.** 
* **Analyst Note**: All identified IP addresses—including [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1), [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1), [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1), [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1), [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1), [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1), [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1), [162.159.140.104](https://www.virustotal.com/gui/ip-address/162.159.140.104), [172.66.0.158](https://www.virustotal.com/gui/ip-address/172.66.0.158), [162.159.140.160](https://www.virustotal.com/gui/ip-address/162.159.140.160), [172.66.0.102](https://www.virustotal.com/gui/ip-address/172.66.0.102), [104.21.40.171](https://www.virustotal.com/gui/ip-address/104.21.40.171), [172.67.155.22](https://www.virustotal.com/gui/ip-address/172.67.155.22), [104.26.12.243](https://www.virustotal.com/gui/ip-address/104.26.12.243), [172.67.192.178](https://www.virustotal.com/gui/ip-address/172.67.192.178), [104.21.60.59](https://www.virustotal.com/gui/ip-address/104.21.60.59), and Google host [35.214.100.19](https://www.virustotal.com/gui/ip-address/35.214.100.19)—represent shared infrastructure operated by Cloudflare and Google Cloud. Blocking these IPs at perimeter firewalls would disrupt legitimate third-party services and cause significant false positives.

---

## IV. Key Threats Identified

A thorough evaluation of the target dataset confirms that **no malicious files or payloads were detected**. 

### Severity Categorization:
* **CRITICAL SEVERITY**: None observed.
* **HIGH SEVERITY**: None observed.
* **MEDIUM SEVERITY**: None observed.
* **LOW / INFORMATIONAL SEVERITY**: None observed.

Both [leedsmathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/leedsmathematicsschool.ac.uk) and [lmas.ac.uk](https://www.virustotal.com/gui/domain/lmas.ac.uk) returned clean assessments across 91 security engines, indicating no active malware hosting, exploit kit delivery, or malicious redirection scripts.

---

## V. Undetected/Benign Observations

All observed domains, subdomains, URLs, and IP resolution records present benign signatures associated with standard institutional web administration.

### Benign Domains & Subdomains
* [leedsmathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/leedsmathematicsschool.ac.uk): Primary apex domain for the institution.
* [www.leedsmathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/www.leedsmathematicsschool.ac.uk): Web host subdomain alias.
* [lmas.ac.uk](https://www.virustotal.com/gui/domain/lmas.ac.uk): Shortened secondary domain.
* [www.lmas.ac.uk](https://www.virustotal.com/gui/domain/www.lmas.ac.uk): Secondary web subdomain host.
* [apply.lmas.ac.uk](https://www.virustotal.com/gui/domain/apply.lmas.ac.uk): Student application portal endpoint.

### Benign Web Resources & URLs
The associated web paths evaluated clean (0/90 to 0/97 vendor detections), serving standard public academic resources:
* [https://lmas.ac.uk/](https://www.virustotal.com/gui/url/9a777384328eafecc7b1d5914d10be0b5b35db8c130a04ed57e84d3248104ac6): Secure homepage landing resource.
* [https://lmas.ac.uk/term-dates-2024-25/](https://www.virustotal.com/gui/url/67308153a3542076f854c632e8696efa501a6d07ab921e06e2c375d8d64d8a89): Academic calendar information page.
* [https://lmas.ac.uk/school-life/](https://www.virustotal.com/gui/url/2a0be25cb540549f637983d43b9c9813a50c1da1e100c0ce4b12a819f875862f): General institutional information.
* [https://lmas.ac.uk/courses/](https://www.virustotal.com/gui/url/ddc2816a4f3075fa7c3d9a43ffd98c996e8886337e627a070ed76882658ee712): Curriculum details.
* Unencrypted HTTP entry points [http://www.lmas.ac.uk/](https://www.virustotal.com/gui/url/eac859471f59dec58ccca2d450f81a0a617c9be5969b3fd882c03510570c87c1) and [http://lmas.ac.uk/](https://www.virustotal.com/gui/url/badf82d6419d577bb5f9ce51ff078635b26d0dde020c3d1985862339490c0058): Standard unencrypted traffic entry points, recommended for HTTPS redirection.

### Infrastructure & IP Resolution Analysis
The historical resolution mappings reveal robust CDN deployment:
* **Cloudflare IP Pool**: [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1), [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1), [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1), [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1), [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1), [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1), [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1), [162.159.140.104](https://www.virustotal.com/gui/ip-address/162.159.140.104), [172.66.0.158](https://www.virustotal.com/gui/ip-address/172.66.0.158), [162.159.140.160](https://www.virustotal.com/gui/ip-address/162.159.140.160), [172.66.0.102](https://www.virustotal.com/gui/ip-address/172.66.0.102), [104.21.40.171](https://www.virustotal.com/gui/ip-address/104.21.40.171), [172.67.155.22](https://www.virustotal.com/gui/ip-address/172.67.155.22), [104.26.12.243](https://www.virustotal.com/gui/ip-address/104.26.12.243), [172.67.192.178](https://www.virustotal.com/gui/ip-address/172.67.192.178), and [104.21.60.59](https://www.virustotal.com/gui/ip-address/104.21.60.59).
* **Google Cloud Platform Node**: [35.214.100.19](https://www.virustotal.com/gui/ip-address/35.214.100.19) (Historical resolution from May 2022).

These hostings provide resilience, DDoS protection, and SSL termination for legitimate organizational traffic. No anomalies were observed within these infrastructure mappings.

---

## Target (DOMAIN): [leedsmathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/leedsmathematicsschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2024-12-10)*
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2024-12-10)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2024-12-10)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2024-12-10)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2024-12-10)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2024-12-10)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2024-12-10)*
  - [162.159.140.104](https://www.virustotal.com/gui/ip-address/162.159.140.104) *(Date: 2024-11-26)*
  - [172.66.0.158](https://www.virustotal.com/gui/ip-address/172.66.0.158) *(Date: 2024-11-26)*
  - [162.159.140.160](https://www.virustotal.com/gui/ip-address/162.159.140.160) *(Date: 2024-11-26)*
  - [172.66.0.102](https://www.virustotal.com/gui/ip-address/172.66.0.102) *(Date: 2024-11-26)*
  - [104.21.40.171](https://www.virustotal.com/gui/ip-address/104.21.40.171) *(Date: 2024-05-13)*
  - [172.67.155.22](https://www.virustotal.com/gui/ip-address/172.67.155.22) *(Date: 2024-05-13)*
  - [35.214.100.19](https://www.virustotal.com/gui/ip-address/35.214.100.19) *(Date: 2022-05-23)*
  - [104.26.12.243](https://www.virustotal.com/gui/ip-address/104.26.12.243) *(Date: 2022-05-20)*
- **Subdomains**:
  - [www.leedsmathematicsschool.ac.uk](https://www.virustotal.com/gui/domain/www.leedsmathematicsschool.ac.uk)
---
## Target (DOMAIN): [lmas.ac.uk](https://www.virustotal.com/gui/domain/lmas.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.lmas.ac.uk/](https://www.virustotal.com/gui/url/eac859471f59dec58ccca2d450f81a0a617c9be5969b3fd882c03510570c87c1) *(Verdict: 0/91 malicious)*
  - [https://lmas.ac.uk/](https://www.virustotal.com/gui/url/9a777384328eafecc7b1d5914d10be0b5b35db8c130a04ed57e84d3248104ac6) *(Verdict: 0/97 malicious)*
  - [https://lmas.ac.uk/term-dates-2024-25/](https://www.virustotal.com/gui/url/67308153a3542076f854c632e8696efa501a6d07ab921e06e2c375d8d64d8a89) *(Verdict: 0/96 malicious)*
  - [https://lmas.ac.uk/school-life/](https://www.virustotal.com/gui/url/2a0be25cb540549f637983d43b9c9813a50c1da1e100c0ce4b12a819f875862f) *(Verdict: 0/91 malicious)*
  - [https://lmas.ac.uk/courses/](https://www.virustotal.com/gui/url/ddc2816a4f3075fa7c3d9a43ffd98c996e8886337e627a070ed76882658ee712) *(Verdict: 0/90 malicious)*
  - [http://lmas.ac.uk/](https://www.virustotal.com/gui/url/badf82d6419d577bb5f9ce51ff078635b26d0dde020c3d1985862339490c0058) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.192.178](https://www.virustotal.com/gui/ip-address/172.67.192.178) *(Date: 2022-03-24)*
  - [104.21.60.59](https://www.virustotal.com/gui/ip-address/104.21.60.59) *(Date: 2022-03-24)*
- **Subdomains**:
  - [lmas.ac.uk](https://www.virustotal.com/gui/domain/lmas.ac.uk)
  - [apply.lmas.ac.uk](https://www.virustotal.com/gui/domain/apply.lmas.ac.uk)
  - [www.lmas.ac.uk](https://www.virustotal.com/gui/domain/www.lmas.ac.uk)
---