# GTI Analysis Report
Generated on: 2026-07-31 13:14:25


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for `leverhulme.ac.uk`

**Target Domain:** [leverhulme.ac.uk](https://www.virustotal.com/gui/domain/leverhulme.ac.uk)  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendors)  
**Severity:** NONE  
**Report Date:** 2026-07-31  

---

## I. Executive Summary

A comprehensive threat intelligence analysis was conducted on the domain [leverhulme.ac.uk](https://www.virustotal.com/gui/domain/leverhulme.ac.uk) leveraging VirusTotal and Google Threat Intelligence (GTI) aggregated datasets. The overall posture of the apex domain is clean, with 0 out of 91 security vendors flagging the root domain or its associated core infrastructure as malicious.

The host infrastructure actively utilizes Cloudflare proxy servers, identified via active IP resolutions [172.67.129.139](https://www.virustotal.com/gui/ip-address/172.67.129.139) and [104.21.2.183](https://www.virustotal.com/gui/ip-address/104.21.2.183). Historical resolution data shows transitions from dedicated hosting IP ranges ([194.176.69.62](https://www.virustotal.com/gui/ip-address/194.176.69.62), [194.168.19.93](https://www.virustotal.com/gui/ip-address/194.168.19.93), and [194.168.19.90](https://www.virustotal.com/gui/ip-address/194.168.19.90)) to modern CDN edge routing.

Analysis of communicating files revealed a low-severity anomaly involving a single file artifact, [9f8ea721951b (9f8ea721951b...)](https://www.virustotal.com/gui/file/9f8ea721951b0b347d66b047c7aafe9a29d93ddc5bb710adeecf7ed12f7b5b88), which flagged 1/74 vendor engines. Other associated communicating artifacts, such as [80853c30dad2 (80853c30dad2...)](https://www.virustotal.com/gui/file/80853c30dad28a07c633b5a2192cdfcdbed9d66cb61fc12f1430d8871861d479) and document [Elsby-Disclosure.docx (9b7eaf7aa6d1...)](https://www.virustotal.com/gui/file/9b7eaf7aa6d1b208bad67ffe054430d2ad90c9ac0070cfc4939c6d1898c00058), show clean security ratings (0/76). No active cyber espionage or targeted ransomware campaigns were linked to this environment.

---

## II. Threat Actors and Campaigns

Based on the aggregated threat intelligence telemetry provided, there are currently **no explicit Threat Actors or structured threat Campaigns** attributed to [leverhulme.ac.uk](https://www.virustotal.com/gui/domain/leverhulme.ac.uk) or its subdomains.

### Risk Assessment & Exposure Profile
Although no Advanced Persistent Threat (APT) groups have been directly tied to this infrastructure in the current dataset, academic and research grant portals—such as [grants.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/grants.leverhulme.ac.uk) and [portal.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/portal.leverhulme.ac.uk)—frequently present high-value targets for opportunistic credential harvesting and phishing attacks. Malicious actors routinely target trust funds and higher education institutions to compromise research data or financial management workflows.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Endpoint Detection & Sandbox Inspection:** Perform automated payload analysis on any inbound files establishing outbound HTTP/HTTPS sessions to public grant portals or subdomains.
2. **Subdomain Security Posture Review:** Ensure strict authentication standards (MFA, DMARC/DKIM/SPF) across high-risk communication portals, including [email.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/email.leverhulme.ac.uk) and [mailgate.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/mailgate.leverhulme.ac.uk).
3. **Network Telemetry Monitoring:** Monitor network traffic destined for historical or Cloudflare-proxied IPs to detect misconfigurations or unintended host exposure.

### Draft YARA Rule
The following YARA rule is drafted to detect executable or binary artifacts exhibiting communication signatures targeting the target domain infrastructure, specifically referencing the low-confidence suspicious artifact [9f8ea721951b (9f8ea721951b...)](https://www.virustotal.com/gui/file/9f8ea721951b0b347d66b047c7aafe9a29d93ddc5bb710adeecf7ed12f7b5b88).

```yara
rule Suspicious_Leverhulme_Communicating_Artifact {
    meta:
        description = "Detects binary files referencing Leverhulme domain endpoints associated with suspicious telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "GTI Telemetry - 9f8ea721951b0b347d66b047c7aafe9a29d93ddc5bb710adeecf7ed12f7b5b88"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $domain = "leverhulme.ac.uk" ascii wide nocase
        $http = "http://" ascii wide
        $https = "https://" ascii wide
        $mz = { 4D 5A }
    condition:
        $mz at 0 and $domain and ($http or $https)
}
```

### Network Monitoring & Blocklist Candidates
#### Domains and Subdomains for Infrastructure Monitoring:
* [leverhulme.ac.uk](https://www.virustotal.com/gui/domain/leverhulme.ac.uk)
* [www.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/www.leverhulme.ac.uk)
* [portal.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/portal.leverhulme.ac.uk)
* [media.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/media.leverhulme.ac.uk)
* [research.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/research.leverhulme.ac.uk)
* [mailgate.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/mailgate.leverhulme.ac.uk)
* [email.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/email.leverhulme.ac.uk)
* [grants.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/grants.leverhulme.ac.uk)

#### IP Address Resolutions (Audit / Logging Filters):
* Active Cloudflare CDN IPs:
  * [172.67.129.139](https://www.virustotal.com/gui/ip-address/172.67.129.139)
  * [104.21.2.183](https://www.virustotal.com/gui/ip-address/104.21.2.183)
* Legacy / Historical Infrastructure IPs:
  * [194.176.69.62](https://www.virustotal.com/gui/ip-address/194.176.69.62)
  * [194.168.19.93](https://www.virustotal.com/gui/ip-address/194.168.19.93)
  * [194.168.19.90](https://www.virustotal.com/gui/ip-address/194.168.19.90)

---

## IV. Key Threats Identified

### Critical / High Severity Threats
* *None identified.* No files or URLs associated with [leverhulme.ac.uk](https://www.virustotal.com/gui/domain/leverhulme.ac.uk) evaluated to Critical or High severity levels.

### Medium Severity Threats
* *None identified.*

### Low / Suspicious Severity Threats
* **File Sample:** [9f8ea721951b (9f8ea721951b...)](https://www.virustotal.com/gui/file/9f8ea721951b0b347d66b047c7aafe9a29d93ddc5bb710adeecf7ed12f7b5b88)
  * **Verdict:** 1/74 Malicious Security Vendors
  * **Severity:** Low / Suspicious
  * **Analysis:** This file was observed establishing communication network traffic to the domain infrastructure. Given the 1/74 vendor detection ratio, this likely represents a heuristic low-confidence flag or non-malicious tool triggering a single engine signature. However, precautionary monitoring of endpoints executing this specific hash is recommended.

---

## V. Undetected/Benign Observations

Multiple communication URLs, subdomains, and communicating file artifacts were evaluated and verified as clean or undetected across standard anti-virus engines:

### Communicating Files Evaluated Clean:
* [80853c30dad2 (80853c30dad2...)](https://www.virustotal.com/gui/file/80853c30dad28a07c633b5a2192cdfcdbed9d66cb61fc12f1430d8871861d479) — Verdict: 0/76 malicious.
* [Elsby-Disclosure.docx (9b7eaf7aa6d1...)](https://www.virustotal.com/gui/file/9b7eaf7aa6d1b208bad67ffe054430d2ad90c9ac0070cfc4939c6d1898c00058) — Verdict: 0/76 malicious. This document appears to be a benign administrative disclosure document related to trust operations.

### Associated Web Endpoints & URLs (All 0-Vendor Detections):
* Main Web Server & Redirections:
  * [http://leverhulme.ac.uk/](https://www.virustotal.com/gui/url/882ceea7ed1d584726ec89f2fb1d2091b8a491999b82e30577a72614927b9d4f) (0/92)
  * [https://leverhulme.ac.uk/](https://www.virustotal.com/gui/url/b72757d191d950d33f5f42b961740f58f34bf3df239ec01284c16089f35654c8) (0/92)
  * [http://www.leverhulme.ac.uk/](https://www.virustotal.com/gui/url/8174f136c1ce54b6ef01568cc7ee1cbe1a0b4a82811b92a3bde65275db0324ea) (0/92)
  * [https://www.leverhulme.ac.uk/](https://www.virustotal.com/gui/url/3673d65c779950e867867618b7aaae2807e7cd805109cecba2e69d0fbdfca40c) (0/94)
* Grants & Portal Infrastructure:
  * [http://grants.leverhulme.ac.uk/](https://www.virustotal.com/gui/url/7cbc8a657b824d0f9a7906614512c1aca2712d23aea1eecba681d1f04697097c) (0/92)
  * [https://grants.leverhulme.ac.uk/](https://www.virustotal.com/gui/url/049f242d7d5b9a6d897773d74a46657b133cd9aabf28c8a612c46196598d9110) (0/96)
* Subpaths and Resource Pages:
  * [https://media.leverhulme.ac.uk/](https://www.virustotal.com/gui/url/80d36a1655e062299e0ddb91412ce40394246f65bf56c544dc427244fa9eabf9) (0/92)
  * [http://leverhulme.ac.uk/about-us/history-trust](https://www.virustotal.com/gui/url/25ccd7904e27aa2cb4dda077a8b5d6f8fea70add7af47a5c98ac483b97b000df) (0/97)
  * [http://leverhulme.ac.uk/about/history.cfm](https://www.virustotal.com/gui/url/ca65245dd1e639d6562a74e74717606a46965edf8480b1e8de4a977e481cf6ab) (0/97)
  * [https://leverhulme.ac.uk/trust-board](https://www.virustotal.com/gui/url/f61f18932fe4e5ea2f32c1e0ff5b6e3a96a9d5165723777efbda2c2b5f7e521d) (0/96)
  * [0b063434c89a4d57bd3c607ac606e31bed6978bfb595beb747cd1ef6057745ee](https://www.virustotal.com/gui/url/0b063434c89a4d57bd3c607ac606e31bed6978bfb595beb747cd1ef6057745ee) (Undetected)

**Conclusion:** The infrastructure supporting [leverhulme.ac.uk](https://www.virustotal.com/gui/domain/leverhulme.ac.uk) presents no immediate critical threat vector. Standard perimeter defensive hygiene and monitoring of the low-suspicion artifact [9f8ea721951b (9f8ea721951b...)](https://www.virustotal.com/gui/file/9f8ea721951b0b347d66b047c7aafe9a29d93ddc5bb710adeecf7ed12f7b5b88) are recommended.

---

## Target (DOMAIN): [leverhulme.ac.uk](https://www.virustotal.com/gui/domain/leverhulme.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://leverhulme.ac.uk/](https://www.virustotal.com/gui/url/882ceea7ed1d584726ec89f2fb1d2091b8a491999b82e30577a72614927b9d4f) *(Verdict: 0/92 malicious)*
  - [https://leverhulme.ac.uk/](https://www.virustotal.com/gui/url/b72757d191d950d33f5f42b961740f58f34bf3df239ec01284c16089f35654c8) *(Verdict: 0/92 malicious)*
  - [https://media.leverhulme.ac.uk/](https://www.virustotal.com/gui/url/80d36a1655e062299e0ddb91412ce40394246f65bf56c544dc427244fa9eabf9) *(Verdict: 0/92 malicious)*
  - [http://www.leverhulme.ac.uk/](https://www.virustotal.com/gui/url/8174f136c1ce54b6ef01568cc7ee1cbe1a0b4a82811b92a3bde65275db0324ea) *(Verdict: 0/92 malicious)*
  - [http://grants.leverhulme.ac.uk/](https://www.virustotal.com/gui/url/7cbc8a657b824d0f9a7906614512c1aca2712d23aea1eecba681d1f04697097c) *(Verdict: 0/92 malicious)*
  - [https://www.leverhulme.ac.uk/](https://www.virustotal.com/gui/url/3673d65c779950e867867618b7aaae2807e7cd805109cecba2e69d0fbdfca40c) *(Verdict: 0/94 malicious)*
  - [http://leverhulme.ac.uk/about-us/history-trust](https://www.virustotal.com/gui/url/25ccd7904e27aa2cb4dda077a8b5d6f8fea70add7af47a5c98ac483b97b000df) *(Verdict: 0/97 malicious)*
  - [http://leverhulme.ac.uk/about/history.cfm](https://www.virustotal.com/gui/url/ca65245dd1e639d6562a74e74717606a46965edf8480b1e8de4a977e481cf6ab) *(Verdict: 0/97 malicious)*
  - [https://leverhulme.ac.uk/trust-board](https://www.virustotal.com/gui/url/f61f18932fe4e5ea2f32c1e0ff5b6e3a96a9d5165723777efbda2c2b5f7e521d) *(Verdict: 0/96 malicious)*
  - [https://grants.leverhulme.ac.uk/](https://www.virustotal.com/gui/url/049f242d7d5b9a6d897773d74a46657b133cd9aabf28c8a612c46196598d9110) *(Verdict: 0/96 malicious)*
  - [0b063434c89a4d57bd3c607ac606e31bed6978bfb595beb747cd1ef6057745ee](https://www.virustotal.com/gui/url/0b063434c89a4d57bd3c607ac606e31bed6978bfb595beb747cd1ef6057745ee) *(Verdict: Undetected)*
- **Communicating Malicious Files**:
  - [80853c30dad2 (80853c30dad2...)](https://www.virustotal.com/gui/file/80853c30dad28a07c633b5a2192cdfcdbed9d66cb61fc12f1430d8871861d479) *(Verdict: 0/76 malicious)*
  - [Elsby-Disclosure.docx (9b7eaf7aa6d1...)](https://www.virustotal.com/gui/file/9b7eaf7aa6d1b208bad67ffe054430d2ad90c9ac0070cfc4939c6d1898c00058) *(Verdict: 0/76 malicious)*
  - [9f8ea721951b (9f8ea721951b...)](https://www.virustotal.com/gui/file/9f8ea721951b0b347d66b047c7aafe9a29d93ddc5bb710adeecf7ed12f7b5b88) *(Verdict: 1/74 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.129.139](https://www.virustotal.com/gui/ip-address/172.67.129.139) *(Date: 2024-03-29)*
  - [104.21.2.183](https://www.virustotal.com/gui/ip-address/104.21.2.183) *(Date: 2024-03-29)*
  - [194.176.69.62](https://www.virustotal.com/gui/ip-address/194.176.69.62) *(Date: 2019-11-16)*
  - [194.168.19.93](https://www.virustotal.com/gui/ip-address/194.168.19.93) *(Date: 2015-04-24)*
  - [194.168.19.90](https://www.virustotal.com/gui/ip-address/194.168.19.90) *(Date: 2015-02-05)*
- **Subdomains**:
  - [portal.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/portal.leverhulme.ac.uk)
  - [media.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/media.leverhulme.ac.uk)
  - [research.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/research.leverhulme.ac.uk)
  - [mailgate.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/mailgate.leverhulme.ac.uk)
  - [email.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/email.leverhulme.ac.uk)
  - [grants.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/grants.leverhulme.ac.uk)
  - [leverhulme.ac.uk](https://www.virustotal.com/gui/domain/leverhulme.ac.uk)
  - [www.leverhulme.ac.uk](https://www.virustotal.com/gui/domain/www.leverhulme.ac.uk)
---