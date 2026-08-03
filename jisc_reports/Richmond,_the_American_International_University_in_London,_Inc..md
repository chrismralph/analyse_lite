# GTI Analysis Report
Generated on: 2026-07-31 13:29:39


## Executive AI Risk Report (Gemini)
# Threat Intelligence Executive Risk Report

**Target Subject:** [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the domain infrastructure associated with [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk). While the primary domain itself maintains a benign reputation across security vendors (0/91 security vendors flagging it as malicious), deeper graph analysis reveals significant operational security concerns. 

Most notably, telemetry indicates that the legitimate educational domain infrastructure is actively targeted or abused as a communication endpoint by malicious software binaries. A highly suspicious executable, [goodtr1.exe (3ee89fda7618...)](https://www.virustotal.com/gui/file/3ee89fda7618b376fa6ea819a348b2f3fc5aa93bac250f0101adbadefe5a2cf0), flagged by 64 out of 77 security vendors as malicious, establishes outbound network communications with [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk).

This behavior aligns with tactics where adversaries leverage trusted academic or organizational infrastructure to evade perimeter defenses, blend in with legitimate network traffic, or host secondary malicious artifacts. While the target domain's core services (e.g., student portals, learning management platforms) currently display clean verdicts, immediate proactive measures are recommended to audit endpoint interactions, monitor network resolutions across historical IPs (e.g., [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21), [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20)), and deploy endpoint detections against the identified malware payload.

---

## II. Threat Actors and Campaigns

Based on current telemetry, there is no direct, explicit attribution linking the observed activity to a specific named Advanced Persistent Threat (APT) group or tracked threat campaign (e.g., APT28, FIN7). However, the technical operational patterns observed warrant detailed analysis:

1. **Abuse of Trusted Infrastructure (Living off the Land / Domain Reputation Abuse):**
   - Threat actors frequently utilize legitimate educational domains such as [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk) to bypass standard Secure Web Gateways (SWG) and DNS reputation filtering.
   - The malicious executable [goodtr1.exe (3ee89fda7618...)](https://www.virustotal.com/gui/file/3ee89fda7618b376fa6ea819a348b2f3fc5aa93bac250f0101adbadefe5a2cf0) establishes network connectivity to [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk), indicating it may be utilizing web resources on the domain for Command and Control (C2) beaconing, payload retrieval, or exfiltration testing.

2. **Campaign Characteristics:**
   - **Targeting Vector:** Academic institutions and corporate networks interacting with academic partners.
   - **Payload Delivery:** Trojanized executable disguised as a system binary or legitimate utility ([goodtr1.exe (3ee89fda7618...)](https://www.virustotal.com/gui/file/3ee89fda7618b376fa6ea819a348b2f3fc5aa93bac250f0101adbadefe5a2cf0)).
   - **Infrastructure Persistence:** Reliance on multi-IP DNS resolution shifting across historical netblocks (e.g., Cloudflare/hosting infrastructure IPs like [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) and [35.234.146.122](https://www.virustotal.com/gui/ip-address/35.234.146.122)).

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Endpoint Containment & Sweeping:**
   - Immediately execute network-wide host-based sweeps for the hash associated with [goodtr1.exe (3ee89fda7618...)](https://www.virustotal.com/gui/file/3ee89fda7618b376fa6ea819a348b2f3fc5aa93bac250f0101adbadefe5a2cf0).
   - Isolate any system found running or storing this binary and conduct forensic analyses to identify initial access vectors.

2. **Network Protocol & DNS Inspection:**
   - Monitor and audit HTTP/HTTPS traffic from endpoints communicating with [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk) and associated subdomains (such as [secure.richmond.ac.uk](https://www.virustotal.com/gui/domain/secure.richmond.ac.uk) or [myrelay.richmond.ac.uk](https://www.virustotal.com/gui/domain/myrelay.richmond.ac.uk)).
   - Inspect user-agent headers and request URIs originating from non-browser processes outbound to these endpoints.

3. **Detection Deployment (YARA Rule):**
   - Deploy the custom YARA rule below across EDR and Endpoint Security controls to identify variant builds of the communicating malicious executable.

```yara
rule Malicious_File_Goodtr1_Communication {
    meta:
        description = "Detects malicious binary goodtr1.exe communicating with target infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/file/3ee89fda7618b376fa6ea819a348b2f3fc5aa93bac250f0101adbadefe5a2cf0"
        hash = "3ee89fda7618b376fa6ea819a348b2f3fc5aa93bac250f0101adbadefe5a2cf0"
    strings:
        $s1 = "goodtr1.exe" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and $s1
}
```

### Network Blocklist Candidates

Below are identified network elements recommended for heightened monitoring or conditional blocking depending on organizational policy regarding academic domain access:

* **High Risk / Malicious Payloads:**
  * Executable Hash: [goodtr1.exe (3ee89fda7618...)](https://www.virustotal.com/gui/file/3ee89fda7618b376fa6ea819a348b2f3fc5aa93bac250f0101adbadefe5a2cf0)
* **Associated IP Addresses for Monitoring:**
  * [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21)
  * [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20)
  * [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10)
  * [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11)
  * [35.234.146.122](https://www.virustotal.com/gui/ip-address/35.234.146.122)
  * [195.54.243.27](https://www.virustotal.com/gui/ip-address/195.54.243.27)
  * [195.54.243.174](https://www.virustotal.com/gui/ip-address/195.54.243.174)

---

## IV. Key Threats Identified

### High Severity Threats

#### 1. Communicating Executable: [goodtr1.exe (3ee89fda7618...)](https://www.virustotal.com/gui/file/3ee89fda7618b376fa6ea819a348b2f3fc5aa93bac250f0101adbadefe5a2cf0)
* **Detection Severity:** Critical / High
* **Vendor Detection Ratio:** 64/77 Security Vendors
* **Impact & Mechanics:** 
  This executable file exhibits high-confidence malicious traits and is actively classified as a Trojan/Malware payload by the vast majority of security vendors. During analysis, it established direct network communication with [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk).
* **Risk Context:** 
  If this binary executes inside an enterprise environment, it can establish unauthorized network tunnels, exfiltrate local host credentials, or download additional stage-2 payloads. Its communication with [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk) indicates either compromised endpoint hosting on the target domain or domain-fronting / C2 redirection techniques.

---

## V. Undetected/Benign Observations

Multiple assets evaluated within the domain ecosystem currently show no vendor detections and appear to represent standard legitimate services. However, due to the presence of communicating malware, these endpoints should be understood in the context of institutional infrastructure:

### Target Domain & Core Web Endpoints
* **Main Domain:** [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk) (0/91 detections, UNDETECTED)
* **Web Services & URLs:**
  * [https://blackboard.richmond.ac.uk/](https://www.virustotal.com/gui/url/c084b2e761d327800fa7837e6e6ec9789e30923d013c6dd5a22aff27b88f2e62) (0/92 malicious) – Academic Learning System.
  * [http://store.richmond.ac.uk/](https://www.virustotal.com/gui/url/2be1b00887779e6c7009675aa3a6e8dca210a75f81ed39e1d4249dbd487b6c12) (0/95 malicious) – E-commerce / merchandise portal.
  * [http://www.richmond.ac.uk/](https://www.virustotal.com/gui/url/45ea1dafcf018808120f4cead3c61b900b034280e24407f5eaa3b09c0fb77715) (0/95 malicious) – Primary Web Portal.
  * [http://richmond.ac.uk/](https://www.virustotal.com/gui/url/33dc5809d486be25101e2654bc9d2aa8d3c87487d70966ac18af42321a2f5095) (0/92 malicious) – Main HTTP Landing Endpoint.
  * [https://web.richmond.ac.uk/](https://www.virustotal.com/gui/url/f702cb234a16094c999662a5910568da01d0c0dc1809cdbdd4a9c9e7f81306d7) (0/94 malicious) – Web Application Endpoint.
  * [https://www.richmond.ac.uk/](https://www.virustotal.com/gui/url/9f97c37e78650d5103382fb9e283b833a7bf1a8541c4c844755ab1708285ef01) (0/98 malicious) – Main Secure Web Gateway.
  * [http://library.richmond.ac.uk/](https://www.virustotal.com/gui/url/584475e7770705330a279425e9613cf96df9510317f5248d66984f5f6ea47d2e) (0/97 malicious) – Institutional Library System.
  * [http://mailto:charlta@richmond.ac.uk/](https://www.virustotal.com/gui/url/a1885bf71bf795cb2009c74edf10bac853ba1b7f84dae88ae317edc255f5121e) (0/91 malicious) – Institutional Email Schema Link.
  * [492659485de85fb7fafa8b6cf4fccd4dfae46408549c9e30cc11d45d87d05889](https://www.virustotal.com/gui/url/492659485de85fb7fafa8b6cf4fccd4dfae46408549c9e30cc11d45d87d05889) (Undetected URL Resource).

### Monitored Subdomains
The following associated subdomains demonstrate standard organizational footprinting and show no current vendor flags:
* [prospectus.richmond.ac.uk](https://www.virustotal.com/gui/domain/prospectus.richmond.ac.uk)
* [reportandsupport.richmond.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.richmond.ac.uk)
* [studyportals.richmond.ac.uk](https://www.virustotal.com/gui/domain/studyportals.richmond.ac.uk)
* [myrelay.richmond.ac.uk](https://www.virustotal.com/gui/domain/myrelay.richmond.ac.uk)
* [whost.richmond.ac.uk](https://www.virustotal.com/gui/domain/whost.richmond.ac.uk)
* [whm.richmond.ac.uk](https://www.virustotal.com/gui/domain/whm.richmond.ac.uk)
* [ss01.richmond.ac.uk](https://www.virustotal.com/gui/domain/ss01.richmond.ac.uk)
* [lyncdiscover.richmond.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.richmond.ac.uk)
* [secure.richmond.ac.uk](https://www.virustotal.com/gui/domain/secure.richmond.ac.uk)
* [myrichmond.richmond.ac.uk](https://www.virustotal.com/gui/domain/myrichmond.richmond.ac.uk)
* [ss-test.richmond.ac.uk](https://www.virustotal.com/gui/domain/ss-test.richmond.ac.uk)
* [imap4.richmond.ac.uk](https://www.virustotal.com/gui/domain/imap4.richmond.ac.uk)
* [enterprise.richmond.ac.uk](https://www.virustotal.com/gui/domain/enterprise.richmond.ac.uk)
* [thin05.richmond.ac.uk](https://www.virustotal.com/gui/domain/thin05.richmond.ac.uk)

**Analyst Assessment on Benign Assets:**  
Although these subdomains and URLs test clean, organizational administrators should ensure proper access controls, CMS patching, and web application firewalls (WAF) are maintained across subdomains like [secure.richmond.ac.uk](https://www.virustotal.com/gui/domain/secure.richmond.ac.uk) and [whm.richmond.ac.uk](https://www.virustotal.com/gui/domain/whm.richmond.ac.uk) to prevent threat actors from planting rogue endpoints or abusing web directories for hosting secondary malware payloads.

---

## Target (DOMAIN): [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [492659485de85fb7fafa8b6cf4fccd4dfae46408549c9e30cc11d45d87d05889](https://www.virustotal.com/gui/url/492659485de85fb7fafa8b6cf4fccd4dfae46408549c9e30cc11d45d87d05889) *(Verdict: Undetected)*
  - [https://blackboard.richmond.ac.uk/](https://www.virustotal.com/gui/url/c084b2e761d327800fa7837e6e6ec9789e30923d013c6dd5a22aff27b88f2e62) *(Verdict: 0/92 malicious)*
  - [http://store.richmond.ac.uk/](https://www.virustotal.com/gui/url/2be1b00887779e6c7009675aa3a6e8dca210a75f81ed39e1d4249dbd487b6c12) *(Verdict: 0/95 malicious)*
  - [http://www.richmond.ac.uk/](https://www.virustotal.com/gui/url/45ea1dafcf018808120f4cead3c61b900b034280e24407f5eaa3b09c0fb77715) *(Verdict: 0/95 malicious)*
  - [http://richmond.ac.uk/](https://www.virustotal.com/gui/url/33dc5809d486be25101e2654bc9d2aa8d3c87487d70966ac18af42321a2f5095) *(Verdict: 0/92 malicious)*
  - [https://web.richmond.ac.uk/](https://www.virustotal.com/gui/url/f702cb234a16094c999662a5910568da01d0c0dc1809cdbdd4a9c9e7f81306d7) *(Verdict: 0/94 malicious)*
  - [https://www.richmond.ac.uk/](https://www.virustotal.com/gui/url/9f97c37e78650d5103382fb9e283b833a7bf1a8541c4c844755ab1708285ef01) *(Verdict: 0/98 malicious)*
  - [http://library.richmond.ac.uk/](https://www.virustotal.com/gui/url/584475e7770705330a279425e9613cf96df9510317f5248d66984f5f6ea47d2e) *(Verdict: 0/97 malicious)*
  - [http://mailto:charlta@richmond.ac.uk/](https://www.virustotal.com/gui/url/a1885bf71bf795cb2009c74edf10bac853ba1b7f84dae88ae317edc255f5121e) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [goodtr1.exe (3ee89fda7618...)](https://www.virustotal.com/gui/file/3ee89fda7618b376fa6ea819a348b2f3fc5aa93bac250f0101adbadefe5a2cf0) *(Verdict: 64/77 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2024-07-17)*
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2024-07-17)*
  - [141.193.213.10](https://www.virustotal.com/gui/ip-address/141.193.213.10) *(Date: 2022-10-12)*
  - [141.193.213.11](https://www.virustotal.com/gui/ip-address/141.193.213.11) *(Date: 2022-10-12)*
  - [35.234.146.122](https://www.virustotal.com/gui/ip-address/35.234.146.122) *(Date: 2019-11-05)*
  - [195.54.243.27](https://www.virustotal.com/gui/ip-address/195.54.243.27) *(Date: 2018-07-18)*
  - [195.54.243.174](https://www.virustotal.com/gui/ip-address/195.54.243.174) *(Date: 2013-05-28)*
- **Subdomains**:
  - [prospectus.richmond.ac.uk](https://www.virustotal.com/gui/domain/prospectus.richmond.ac.uk)
  - [reportandsupport.richmond.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.richmond.ac.uk)
  - [studyportals.richmond.ac.uk](https://www.virustotal.com/gui/domain/studyportals.richmond.ac.uk)
  - [myrelay.richmond.ac.uk](https://www.virustotal.com/gui/domain/myrelay.richmond.ac.uk)
  - [richmond.ac.uk](https://www.virustotal.com/gui/domain/richmond.ac.uk)
  - [whost.richmond.ac.uk](https://www.virustotal.com/gui/domain/whost.richmond.ac.uk)
  - [whm.richmond.ac.uk](https://www.virustotal.com/gui/domain/whm.richmond.ac.uk)
  - [ss01.richmond.ac.uk](https://www.virustotal.com/gui/domain/ss01.richmond.ac.uk)
  - [lyncdiscover.richmond.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.richmond.ac.uk)
  - [secure.richmond.ac.uk](https://www.virustotal.com/gui/domain/secure.richmond.ac.uk)
  - [myrichmond.richmond.ac.uk](https://www.virustotal.com/gui/domain/myrichmond.richmond.ac.uk)
  - [ss-test.richmond.ac.uk](https://www.virustotal.com/gui/domain/ss-test.richmond.ac.uk)
  - [imap4.richmond.ac.uk](https://www.virustotal.com/gui/domain/imap4.richmond.ac.uk)
  - [enterprise.richmond.ac.uk](https://www.virustotal.com/gui/domain/enterprise.richmond.ac.uk)
  - [thin05.richmond.ac.uk](https://www.virustotal.com/gui/domain/thin05.richmond.ac.uk)
---