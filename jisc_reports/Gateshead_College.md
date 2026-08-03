# GTI Analysis Report
Generated on: 2026-07-31 13:06:21


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report presents a threat intelligence analysis of target domain infrastructures associated with UK higher educational entities, specifically [gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk) and [gatesheadcollege.ac.uk](https://www.virustotal.com/gui/domain/gatesheadcollege.ac.uk). 

Overall, primary web portals and subdomains across both domains are flagged as **UNDETECTED** with a **NONE** severity rating by security vendors (0/91 engine flags). However, critical risk indicators emerge within the communicating infrastructure of [gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk). Telemetry reveals that a heavily malicious payload—[p9AeEvemPKZl9C (2f5c67149f8f...)](https://www.virustotal.com/gui/file/2f5c67149f8fc99ea0059c37fb2b569c2a6ed107b4ba08a3b8908fa020cf24b1)—actively established network communications with [gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk). With 48 out of 72 security vendors categorizing this file as malicious, there is a strong probability that compromised host endpoints, payload staging, or proxying behaviors are intersecting with the institution's public infrastructure.

Additionally, sub-domain mapping exposes sensitive internal network assets—such as domain controllers ([gc-dc1.gateshead.ac.uk](https://www.virustotal.com/gui/domain/gc-dc1.gateshead.ac.uk)), identity provider gateways ([idp.gateshead.ac.uk](https://www.virustotal.com/gui/domain/idp.gateshead.ac.uk)), and remote access endpoints ([vpn2.gateshead.ac.uk](https://www.virustotal.com/gui/domain/vpn2.gateshead.ac.uk)). This broad exposure increases the potential blast radius should initial access vectors be exploited.

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis
While no specific Threat Actor group (e.g., APT or organized ransomware operator) or named Campaign is formally designated within the raw dataset metadata, the tactical pattern observed—malware communicating with educational domains—aligns closely with broader threat trends targeting the academic sector:

1. **Infrastructure Misuse for Command and Control (C2) / Staging**: Advanced threat groups and Initial Access Brokers (IABs) frequently compromise legitimate educational websites to proxy C2 traffic, bypass reputational web filtering, or host malicious payloads. The outbound or inbound network traffic between [p9AeEvemPKZl9C (2f5c67149f8f...)](https://www.virustotal.com/gui/file/2f5c67149f8fc99ea0059c37fb2b569c2a6ed107b4ba08a3b8908fa020cf24b1) and [gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk) fits this operational profile.
2. **Reconnaissance & Initial Access Profiling**: Educational institutions maintain complex environments with legacy domain structures. Adversaries exploit public DNS structures—such as discovering [gc-dc1.gateshead.ac.uk](https://www.virustotal.com/gui/domain/gc-dc1.gateshead.ac.uk) and [vpn2.gateshead.ac.uk](https://www.virustotal.com/gui/domain/vpn2.gateshead.ac.uk)—to target authentication systems directly via credential stuffing or targeted phishing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Endpoint Isolation & Forensics**:
   * Search network logs (EDR/SIEM/NSM) for any internal host attempting communication with file [p9AeEvemPKZl9C (2f5c67149f8f...)](https://www.virustotal.com/gui/file/2f5c67149f8fc99ea0059c37fb2b569c2a6ed107b4ba08a3b8908fa020cf24b1).
   * Isolate impacted hosts immediately and perform full memory and disk forensic imaging.

2. **Perimeter and DNS Hardening**:
   * Review web server logs for [gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk) to identify unexpected POST/GET requests or web shell artifacts linked to malware communications.
   * Restrict public DNS visibility of internal infrastructure hostnames (e.g., [gc-dc1.gateshead.ac.uk](https://www.virustotal.com/gui/domain/gc-dc1.gateshead.ac.uk)) by implementing split-horizon DNS.

3. **Detection Deployment**:
   * Deploy the YARA rule below across endpoint detection tools to scan for traces of the malicious binary.

### YARA Rule Syntax

```yara
rule Malicious_File_Communicating_Gateshead {
    meta:
        description = "Detects malicious sample p9AeEvemPKZl9C communicating with educational domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        sample_hash = "2f5c67149f8fc99ea0059c37fb2b569c2a6ed107b4ba08a3b8908fa020cf24b1"
    strings:
        $s1 = "p9AeEvemPKZl9C" ascii wide
        $domain = "gateshead.ac.uk" ascii wide
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($s1 or $domain)
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious IP Address Candidates
*Note: Shared CDN IPs (Cloudflare) should be evaluated carefully in proxy logs rather than hard-blocked at boundary firewalls to avoid blocking benign web traffic.*

* **Direct/Non-CDN Historical Resolutions (High Priority Inspection)**:
  * [80.6.91.150](https://www.virustotal.com/gui/ip-address/80.6.91.150)
  * [95.179.190.110](https://www.virustotal.com/gui/ip-address/95.179.190.110)
  * [54.229.225.128](https://www.virustotal.com/gui/ip-address/54.229.225.128)
  * [209.97.130.203](https://www.virustotal.com/gui/ip-address/209.97.130.203)
  * [194.66.199.46](https://www.virustotal.com/gui/ip-address/194.66.199.46)
* **Cloudflare / Proxy Shared IPs (Contextual Filtering)**:
  * [104.21.7.136](https://www.virustotal.com/gui/ip-address/104.21.7.136)
  * [172.67.135.246](https://www.virustotal.com/gui/ip-address/172.67.135.246)
  * [104.21.52.16](https://www.virustotal.com/gui/ip-address/104.21.52.16)
  * [172.67.193.239](https://www.virustotal.com/gui/ip-address/172.67.193.239)

---

## IV. Key Threats Identified

### Malicious Files Analysis

#### High Severity / Critical
* **File Identifier**: [p9AeEvemPKZl9C (2f5c67149f8f...)](https://www.virustotal.com/gui/file/2f5c67149f8fc99ea0059c37fb2b569c2a6ed107b4ba08a3b8908fa020cf24b1)
  * **Detection Score**: 48/72 security vendors flagging as malicious.
  * **Associated Target**: Communicates directly with domain [gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk).
  * **Risk Profile**: High engine detection consensus indicates active malicious code capability (e.g., Trojan/Dropper/C2 Beacon). The association with [gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk) indicates that this domain is actively referenced within the payload's operational workflow, posing severe reputational and security risks to the institution.

---

## V. Undetected/Benign Observations

### Domains and Subdomains
The primary domains and associated subdomains evaluated show no direct vendor flags (0/91 vendor detections). However, public DNS enumerations present significant operational intelligence:

* **Primary Targets**:
  * [gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk) (Verdict: UNDETECTED)
  * [gatesheadcollege.ac.uk](https://www.virustotal.com/gui/domain/gatesheadcollege.ac.uk) (Verdict: UNDETECTED)
* **Subdomains Identified**:
  * [www.gatesheadcollege.ac.uk](https://www.virustotal.com/gui/domain/www.gatesheadcollege.ac.uk)
  * [vpn2.gateshead.ac.uk](https://www.virustotal.com/gui/domain/vpn2.gateshead.ac.uk) *(VPN Endpoint - High Attractiveness for Initial Access)*
  * [mta-sts.gateshead.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.gateshead.ac.uk)
  * [link.gateshead.ac.uk](https://www.virustotal.com/gui/domain/link.gateshead.ac.uk)
  * [mylearning.gateshead.ac.uk](https://www.virustotal.com/gui/domain/mylearning.gateshead.ac.uk)
  * [view2.gateshead.ac.uk](https://www.virustotal.com/gui/domain/view2.gateshead.ac.uk)
  * [idp.gateshead.ac.uk](https://www.virustotal.com/gui/domain/idp.gateshead.ac.uk) *(Identity Provider - Critical Target for Credential Harvesting)*
  * [web2.gateshead.ac.uk](https://www.virustotal.com/gui/domain/web2.gateshead.ac.uk)
  * [web.gateshead.ac.uk](https://www.virustotal.com/gui/domain/web.gateshead.ac.uk)
  * [ns1.gateshead.ac.uk](https://www.virustotal.com/gui/domain/ns1.gateshead.ac.uk)
  * [progo.gateshead.ac.uk](https://www.virustotal.com/gui/domain/progo.gateshead.ac.uk)
  * [gc-dc1.gateshead.ac.uk](https://www.virustotal.com/gui/domain/gc-dc1.gateshead.ac.uk) *(Domain Controller naming convention - High Reconnaissance Risk)*
  * [3rdparty.gateshead.ac.uk](https://www.virustotal.com/gui/domain/3rdparty.gateshead.ac.uk)
  * [host.gateshead.ac.uk](https://www.virustotal.com/gui/domain/host.gateshead.ac.uk)
  * [linkup.gateshead.ac.uk](https://www.virustotal.com/gui/domain/linkup.gateshead.ac.uk)

### Contacted / Associated URLs
All analyzed URLs currently present a clean reputation score across vendor checks, serving standard web content, login portals, or recruitment services:

* **[gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk) Associated URLs**:
  * [https://gateshead.ac.uk/](https://www.virustotal.com/gui/url/4c3600e2fb9ffc646041b311eeadb1ad46a7a2b2619d220802af498dee714d9e) (0/92)
  * [https://www.gateshead.ac.uk/](https://www.virustotal.com/gui/url/120ccefb9329af01651277674f17e8d17b23a7708c00309845e612f6fddd4d89) (0/91)
  * [http://gateshead.ac.uk/](https://www.virustotal.com/gui/url/2c84555dbbc24801bc728eb214f0a5d7d4b5e7225559abd1f12d42d4dfa42450) (0/92)
  * [http://web.gateshead.ac.uk/](https://www.virustotal.com/gui/url/4ced6a61146ae3a6784875419eb12390a7048f1dd7324e6f71d81374298f8fe7) (0/94)
  * [http://webrecruitment.gateshead.ac.uk/](https://www.virustotal.com/gui/url/e63a0ae61cef69aeb0f3d4f3deeaed6d8f140be3cce2b1c3de05e186cc56d8f4) (0/96)
  * [https://gateshead.ac.uk/planbee/](https://www.virustotal.com/gui/url/89dba943f825eaadd5383ea021e570f1f570ef7b0d003a0036f85114a52a210e) (0/77)

* **[gatesheadcollege.ac.uk](https://www.virustotal.com/gui/domain/gatesheadcollege.ac.uk) Associated URLs**:
  * [https://gatesheadcollege.ac.uk/ontrack/Identity/Account/Login](https://www.virustotal.com/gui/url/3506c8157f1e584288528d6971a8c4cb03d12703d6cf0149984c74815b985db7) (0/95)
  * [http://gatesheadcollege.ac.uk/LinkUp/home/Contact](https://www.virustotal.com/gui/url/7c199d0bb82c6a98a4d529f7042fa91d120bbe92436106f66b32bff954597640) (0/87)
  * [http://gatesheadcollege.ac.uk/linkup](https://www.virustotal.com/gui/url/71eaff3129ff77bb30e4ae4652a8d82c796954dfc44ef29be2fce33a774189aa) (0/92)
  * [http://gatesheadcollege.ac.uk/LinkUp/home/About](https://www.virustotal.com/gui/url/3f93eafc31c9aec8d7029035f4e9812b126b6a9156a3618185c53d501dcfc5ce) (0/93)
  * [https://gatesheadcollege.ac.uk/LinkUp/home/Contact](https://www.virustotal.com/gui/url/4ab5b7e42b78a5297fd18203c9e251510441cd8ac0a03939d0de7a92afed8939) (0/88)
  * [https://gatesheadcollege.ac.uk/LinkUp/home/Partners](https://www.virustotal.com/gui/url/6efad2b704f9308d5b292d16d61f29710b8429e364a9db714bd8459664d25bc8) (0/88)
  * [http://gatesheadcollege.ac.uk/linkup/home/staff](https://www.virustotal.com/gui/url/6a5338f90b7fdd229767602cfbd50b4615f953b293cc7fa0c0546b7f93511f80) (0/85)
  * [http://gatesheadcollege.ac.uk/](https://www.virustotal.com/gui/url/a62f97fc044db7f4d62e6ae8c047222f89ba7eaeac5c0ae8bf510cbf1895c8df) (0/71)

**Analyst Assessment**: While these URLs are currently benign, public endpoints that support authentication (e.g., `ontrack/Identity/Account/Login`) should be strictly monitored for credential brute-forcing, password spraying, and web application vulnerabilities.

---

## Target (DOMAIN): [gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://gateshead.ac.uk/](https://www.virustotal.com/gui/url/4c3600e2fb9ffc646041b311eeadb1ad46a7a2b2619d220802af498dee714d9e) *(Verdict: 0/92 malicious)*
  - [https://www.gateshead.ac.uk/](https://www.virustotal.com/gui/url/120ccefb9329af01651277674f17e8d17b23a7708c00309845e612f6fddd4d89) *(Verdict: 0/91 malicious)*
  - [http://gateshead.ac.uk/](https://www.virustotal.com/gui/url/2c84555dbbc24801bc728eb214f0a5d7d4b5e7225559abd1f12d42d4dfa42450) *(Verdict: 0/92 malicious)*
  - [http://web.gateshead.ac.uk/](https://www.virustotal.com/gui/url/4ced6a61146ae3a6784875419eb12390a7048f1dd7324e6f71d81374298f8fe7) *(Verdict: 0/94 malicious)*
  - [http://webrecruitment.gateshead.ac.uk/](https://www.virustotal.com/gui/url/e63a0ae61cef69aeb0f3d4f3deeaed6d8f140be3cce2b1c3de05e186cc56d8f4) *(Verdict: 0/96 malicious)*
  - [https://gateshead.ac.uk/planbee/](https://www.virustotal.com/gui/url/89dba943f825eaadd5383ea021e570f1f570ef7b0d003a0036f85114a52a210e) *(Verdict: 0/77 malicious)*
- **Communicating Malicious Files**:
  - [p9AeEvemPKZl9C (2f5c67149f8f...)](https://www.virustotal.com/gui/file/2f5c67149f8fc99ea0059c37fb2b569c2a6ed107b4ba08a3b8908fa020cf24b1) *(Verdict: 48/72 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.7.136](https://www.virustotal.com/gui/ip-address/104.21.7.136) *(Date: 2023-10-07)*
  - [172.67.135.246](https://www.virustotal.com/gui/ip-address/172.67.135.246) *(Date: 2023-10-07)*
  - [80.6.91.150](https://www.virustotal.com/gui/ip-address/80.6.91.150) *(Date: 2023-04-24)*
  - [95.179.190.110](https://www.virustotal.com/gui/ip-address/95.179.190.110) *(Date: 2019-11-12)*
  - [54.229.225.128](https://www.virustotal.com/gui/ip-address/54.229.225.128) *(Date: 2015-05-27)*
- **Subdomains**:
  - [gateshead.ac.uk](https://www.virustotal.com/gui/domain/gateshead.ac.uk)
  - [vpn2.gateshead.ac.uk](https://www.virustotal.com/gui/domain/vpn2.gateshead.ac.uk)
  - [mta-sts.gateshead.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.gateshead.ac.uk)
  - [link.gateshead.ac.uk](https://www.virustotal.com/gui/domain/link.gateshead.ac.uk)
  - [mylearning.gateshead.ac.uk](https://www.virustotal.com/gui/domain/mylearning.gateshead.ac.uk)
  - [view2.gateshead.ac.uk](https://www.virustotal.com/gui/domain/view2.gateshead.ac.uk)
  - [idp.gateshead.ac.uk](https://www.virustotal.com/gui/domain/idp.gateshead.ac.uk)
  - [web2.gateshead.ac.uk](https://www.virustotal.com/gui/domain/web2.gateshead.ac.uk)
  - [web.gateshead.ac.uk](https://www.virustotal.com/gui/domain/web.gateshead.ac.uk)
  - [ns1.gateshead.ac.uk](https://www.virustotal.com/gui/domain/ns1.gateshead.ac.uk)
  - [progo.gateshead.ac.uk](https://www.virustotal.com/gui/domain/progo.gateshead.ac.uk)
  - [gc-dc1.gateshead.ac.uk](https://www.virustotal.com/gui/domain/gc-dc1.gateshead.ac.uk)
  - [3rdparty.gateshead.ac.uk](https://www.virustotal.com/gui/domain/3rdparty.gateshead.ac.uk)
  - [host.gateshead.ac.uk](https://www.virustotal.com/gui/domain/host.gateshead.ac.uk)
  - [linkup.gateshead.ac.uk](https://www.virustotal.com/gui/domain/linkup.gateshead.ac.uk)
---
## Target (DOMAIN): [gatesheadcollege.ac.uk](https://www.virustotal.com/gui/domain/gatesheadcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://gatesheadcollege.ac.uk/ontrack/Identity/Account/Login](https://www.virustotal.com/gui/url/3506c8157f1e584288528d6971a8c4cb03d12703d6cf0149984c74815b985db7) *(Verdict: 0/95 malicious)*
  - [http://gatesheadcollege.ac.uk/LinkUp/home/Contact](https://www.virustotal.com/gui/url/7c199d0bb82c6a98a4d529f7042fa91d120bbe92436106f66b32bff954597640) *(Verdict: 0/87 malicious)*
  - [http://gatesheadcollege.ac.uk/linkup](https://www.virustotal.com/gui/url/71eaff3129ff77bb30e4ae4652a8d82c796954dfc44ef29be2fce33a774189aa) *(Verdict: 0/92 malicious)*
  - [http://gatesheadcollege.ac.uk/LinkUp/home/About](https://www.virustotal.com/gui/url/3f93eafc31c9aec8d7029035f4e9812b126b6a9156a3618185c53d501dcfc5ce) *(Verdict: 0/93 malicious)*
  - [https://gatesheadcollege.ac.uk/LinkUp/home/Contact](https://www.virustotal.com/gui/url/4ab5b7e42b78a5297fd18203c9e251510441cd8ac0a03939d0de7a92afed8939) *(Verdict: 0/88 malicious)*
  - [https://gatesheadcollege.ac.uk/LinkUp/home/Partners](https://www.virustotal.com/gui/url/6efad2b704f9308d5b292d16d61f29710b8429e364a9db714bd8459664d25bc8) *(Verdict: 0/88 malicious)*
  - [http://gatesheadcollege.ac.uk/linkup/home/staff](https://www.virustotal.com/gui/url/6a5338f90b7fdd229767602cfbd50b4615f953b293cc7fa0c0546b7f93511f80) *(Verdict: 0/85 malicious)*
  - [http://gatesheadcollege.ac.uk/](https://www.virustotal.com/gui/url/a62f97fc044db7f4d62e6ae8c047222f89ba7eaeac5c0ae8bf510cbf1895c8df) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.52.16](https://www.virustotal.com/gui/ip-address/104.21.52.16) *(Date: 2025-04-17)*
  - [172.67.193.239](https://www.virustotal.com/gui/ip-address/172.67.193.239) *(Date: 2025-04-17)*
  - [209.97.130.203](https://www.virustotal.com/gui/ip-address/209.97.130.203) *(Date: 2024-11-25)*
  - [194.66.199.46](https://www.virustotal.com/gui/ip-address/194.66.199.46) *(Date: 2021-03-22)*
- **Subdomains**:
  - [www.gatesheadcollege.ac.uk](https://www.virustotal.com/gui/domain/www.gatesheadcollege.ac.uk)
---